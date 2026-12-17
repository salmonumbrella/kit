package blobxfer_test

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.kenn.io/kit/blobxfer"
)

func assertFile(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, want, string(data))
}

func TestAppendRecoversUncommittedTail(t *testing.T) {
	f := newFixture(t)
	s := f.start(t, "abcdef", "ab")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.store.beforeSave = func(next blobxfer.Session) error {
		assert.Equal(t, int64(6), next.Offset)
		assertFile(t, f.path(s), "abjunk")
		cancel()
		return nil
	}
	_, err := f.Append(ctx, s.ID, s.Offset, []byte("junk"))
	require.ErrorIs(t, err, context.Canceled)
	require.NoError(t, f.spool.Close())
	// Reopen with only the persisted row and the file left on disk.
	f.store = &memStore{rows: map[string]*row{s.ID: {session: f.store.lookup(s.ID).load()}}}
	f.open(t)
	current, err := f.Status(t.Context(), s.ID)
	require.NoError(t, err)
	assert.Equal(t, s, current)
	_, err = f.Append(t.Context(), s.ID, current.Offset, []byte("cd"))
	require.NoError(t, err)
	assertFile(t, f.path(s), "abcd")
}

func TestAppendRejectsDamagedSpool(t *testing.T) {
	for _, damage := range []string{"short", "missing", "directory", "symlink"} {
		t.Run(damage, func(t *testing.T) {
			f := newFixture(t)
			s := f.start(t, "abcdef", "abc")
			path := f.path(s)
			require.NoError(t, os.Remove(path))
			switch damage {
			case "short":
				require.NoError(t, os.WriteFile(path, []byte("a"), 0o600))
			case "directory":
				require.NoError(t, os.Mkdir(path, 0o700))
			case "symlink":
				other := f.start(t, "xyz", "xyz")
				if err := os.Symlink(filepath.Base(f.path(other)), path); err != nil {
					t.Skipf("symlinks unavailable: %v", err)
				}
			}
			_, err := f.Append(t.Context(), s.ID, s.Offset, []byte("def"))
			require.Error(t, err)
			current, err := f.Status(t.Context(), s.ID)
			require.NoError(t, err)
			assert.Equal(t, s, current)
		})
	}
}

func TestExpiryPersistsBeforeRemoval(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	s := f.start(t, "abc", "ab")
	f.now = s.ExpiresAt
	f.store.beforeSave = func(next blobxfer.Session) error {
		assert.Equal(t, blobxfer.Expired, next.State)
		return io.ErrUnexpectedEOF
	}
	_, err := f.Status(ctx, s.ID)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	assertFile(t, f.path(s), "ab")
	f.store.beforeSave = nil
	_, err = f.Append(ctx, s.ID, s.Offset, []byte("c"))
	require.ErrorIs(t, err, blobxfer.ErrExpired)
	assert.NoFileExists(t, f.path(s))
	current, err := f.store.Load(ctx, s.ID)
	require.NoError(t, err)
	assert.Equal(t, blobxfer.Expired, current.State)
	assert.Equal(t, s.Offset, current.Offset)
}

func TestSweepIgnoresTenantAndDeadline(t *testing.T) {
	f := newFixture(t)
	a := context.WithValue(t.Context(), tenantKey{}, "A")
	b := context.WithValue(t.Context(), tenantKey{}, "B")
	s, err := f.Start(b, object("body"))
	require.NoError(t, err)
	s, err = f.Append(b, s.ID, 0, []byte("body"))
	require.NoError(t, err)
	_, err = f.Status(a, s.ID)
	require.ErrorIs(t, err, blobxfer.ErrNotFound)
	f.now = s.ExpiresAt
	for _, ctx := range []context.Context{a, t.Context()} {
		n, err := f.Sweep(ctx, 10)
		require.NoError(t, err)
		assert.Zero(t, n)
		assertFile(t, f.path(s), "body")
	}
	current, err := f.store.Load(b, s.ID)
	require.NoError(t, err)
	assert.Equal(t, s, current)
	_, err = f.Status(b, s.ID)
	require.ErrorIs(t, err, blobxfer.ErrExpired)
	assert.NoFileExists(t, f.path(s))
}

func TestSweepReclaimsOnlyDeadFiles(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	done := f.start(t, "a", "a")
	_, err := f.Finalize(ctx, done.ID, checkCommit(t, "a"))
	require.NoError(t, err)
	expired := f.start(t, "b", "b")
	require.NoError(t, f.Abort(ctx, expired.ID))
	old := f.start(t, "c", "x")
	reset, err := f.Finalize(ctx, old.ID, checkCommit(t, "c"))
	require.Error(t, err)
	current, err := f.Append(ctx, reset.ID, 0, []byte("c"))
	require.NoError(t, err)
	future := current
	future.Generation++
	id := strings.Repeat("A", 22)
	orphan := filepath.Join(f.dir, id+"-0.part")
	dead := []string{orphan, f.path(done), f.path(expired), f.path(old)}
	keep := []string{f.path(future), filepath.Join(f.dir, "other.part"),
		filepath.Join(f.dir, id+"-01.part"), filepath.Join(f.dir, id+"-0.txt"),
		filepath.Join(f.dir, id[:21]+"B-0.part")}
	for _, paths := range [][]string{dead, keep} {
		for _, path := range paths {
			require.NoError(t, os.WriteFile(path, []byte("test"), 0o600))
		}
	}
	n, err := f.Sweep(ctx, 100)
	require.NoError(t, err)
	assert.Equal(t, len(dead), n)
	for _, path := range dead {
		assert.NoFileExists(t, path)
	}
	for _, path := range keep {
		assertFile(t, path, "test")
	}
	assertFile(t, f.path(current), "c")
}

func TestSweepResumesAndKeepsFilesOnPeekError(t *testing.T) {
	f := newFixture(t)
	a := f.start(t, "a", "a")
	b := f.start(t, "b", "b")
	f.store.beforePeek = func(string) error { return io.ErrUnexpectedEOF }
	_, err := f.Sweep(t.Context(), 10)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	assertFile(t, f.path(a), "a")
	assertFile(t, f.path(b), "b")

	// Keep both files in place so restarting at the first entry cannot pass.
	var seen []string
	f.store.beforePeek = func(id string) error {
		seen = append(seen, id)
		return nil
	}
	for i := range 2 {
		n, err := f.Sweep(t.Context(), 1)
		require.NoError(t, err)
		assert.Zero(t, n)
		require.Len(t, seen, i+1)
	}
	assert.ElementsMatch(t, []string{a.ID, b.ID}, seen)
}

func TestSweepContinuesAfterEntryErrors(t *testing.T) {
	f := newFixture(t)
	invalid := f.start(t, "a", "a")
	broken := f.start(t, "b", "b")
	orphan := f.start(t, "c", "c")
	f.store.lookup(invalid.ID).session.ExpiresAt = invalid.CreatedAt
	delete(f.store.rows, broken.ID)
	delete(f.store.rows, orphan.ID)
	f.store.beforePeek = func(id string) error {
		if id == broken.ID {
			// Replace the regular entry after ReadDir so removal fails safely.
			require.NoError(t, os.Remove(f.path(broken)))
			require.NoError(t, os.Mkdir(f.path(broken), 0o700))
		}
		return nil
	}
	n, err := f.Sweep(t.Context(), 100)
	require.ErrorIs(t, err, blobxfer.ErrInvalid)
	joined, ok := err.(interface{ Unwrap() []error })
	require.True(t, ok)
	assert.Len(t, joined.Unwrap(), 2)
	assert.Equal(t, 1, n)
	assertFile(t, f.path(invalid), "a")
	assert.DirExists(t, f.path(broken))
	assert.NoFileExists(t, f.path(orphan))
}

func TestSweepPreservesEntryErrorsWhenStopped(t *testing.T) {
	for _, stop := range []string{"peek", "context"} {
		t.Run(stop, func(t *testing.T) {
			f := newFixture(t)
			for _, body := range []string{"a", "b", "c"} {
				f.start(t, body, body)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var seen []string
			f.store.beforePeek = func(id string) error {
				seen = append(seen, id)
				if len(seen) == 1 {
					r := f.store.lookup(id)
					r.session.ExpiresAt = r.session.CreatedAt
					if stop == "context" {
						cancel()
					}
					return nil
				}
				return io.ErrUnexpectedEOF
			}
			n, err := f.Sweep(ctx, 100)
			assert.Zero(t, n)
			assert.ErrorIs(t, err, blobxfer.ErrInvalid)
			if stop == "context" {
				assert.ErrorIs(t, err, context.Canceled)
				assert.Len(t, seen, 1)
			} else {
				assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
				assert.Len(t, seen, 2)
			}
		})
	}
}
