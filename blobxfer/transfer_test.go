package blobxfer_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.kenn.io/kit/blobxfer"
)

type fixture struct {
	*blobxfer.Transfer
	dir   string
	store *memStore
	spool *blobxfer.Spool
	now   time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{dir: filepath.Join(t.TempDir(), "spool"), store: &memStore{}, now: time.Unix(100, 0)}
	f.open(t)
	t.Cleanup(func() { assert.NoError(t, f.spool.Close()) })
	return f
}

func (f *fixture) open(t *testing.T) {
	t.Helper()
	spool, err := blobxfer.OpenSpool(f.dir)
	require.NoError(t, err)
	f.spool = spool
	f.Transfer, err = blobxfer.New(blobxfer.Options{
		Spool: spool, Store: f.store, MaxChunk: 4, TTL: time.Hour,
		Now: func() time.Time { return f.now },
	})
	require.NoError(t, err)
}

func object(data string) blobxfer.Object {
	return blobxfer.Object{SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(data))), Length: int64(len(data))}
}

func (f *fixture) path(s blobxfer.Session) string {
	return filepath.Join(f.dir, fmt.Sprintf("%s-%d.part", s.ID, s.Generation))
}

func (f *fixture) start(t *testing.T, data, first string) blobxfer.Session {
	t.Helper()
	s, err := f.Start(t.Context(), object(data))
	require.NoError(t, err)
	if first != "" {
		s, err = f.Append(t.Context(), s.ID, 0, []byte(first))
		require.NoError(t, err)
	}
	return s
}

func checkCommit(t *testing.T, want string) blobxfer.CommitFunc {
	t.Helper()
	return func(_ context.Context, obj blobxfer.Object, r io.Reader) error {
		data, err := io.ReadAll(r)
		require.NoError(t, err)
		assert.Equal(t, object(want), obj)
		assert.Equal(t, want, string(data))
		return nil
	}
}

func TestStartValidatesIdentityAndLimits(t *testing.T) {
	f := newFixture(t)
	for _, obj := range []blobxfer.Object{
		{SHA256: object("").SHA256, Length: -1},
		{SHA256: strings.ToUpper(object("").SHA256)},
		{SHA256: "abc"},
	} {
		_, err := f.Start(t.Context(), obj)
		require.ErrorIs(t, err, blobxfer.ErrInvalid)
	}
	_, err := f.Status(t.Context(), "../outside")
	require.ErrorIs(t, err, blobxfer.ErrInvalid)
	for _, opts := range []blobxfer.Options{
		{Store: f.store, Spool: f.spool, MaxChunk: 1},
		{Store: f.store, Spool: f.spool, TTL: time.Hour},
		{Store: f.store, MaxChunk: 1, TTL: time.Hour},
		{Spool: f.spool, MaxChunk: 1, TTL: time.Hour},
	} {
		_, err := blobxfer.New(opts)
		require.ErrorIs(t, err, blobxfer.ErrInvalid)
	}
	assert.Empty(t, f.store.rows)
}

func TestStartReplacesLazilyExpiredSession(t *testing.T) {
	f := newFixture(t)
	old := f.start(t, "abc", "ab")
	f.now = old.ExpiresAt
	current, err := f.Start(t.Context(), old.Object)
	require.NoError(t, err)
	assert.NotEqual(t, old.ID, current.ID)
	assert.Equal(t, blobxfer.Open, current.State)
	assert.Equal(t, f.now, current.CreatedAt)
	assert.Equal(t, f.now.Add(time.Hour), current.ExpiresAt)
	assert.Zero(t, current.Offset)
	stored, err := f.store.Load(t.Context(), old.ID)
	require.NoError(t, err)
	assert.Equal(t, blobxfer.Expired, stored.State)
	assert.NoFileExists(t, f.path(old))
}

type createHookStore struct {
	blobxfer.Store
	afterCreate func()
}

func (s createHookStore) Create(ctx context.Context, proposed blobxfer.Session) (blobxfer.Session, bool, error) {
	current, created, err := s.Store.Create(ctx, proposed)
	if err == nil && !created {
		s.afterCreate()
	}
	return current, created, err
}

func TestStartConflictsWhenFinalizerCompletesAfterCreate(t *testing.T) {
	f := newFixture(t)
	s := f.start(t, "abc", "abc")
	committing := make(chan struct{})
	resume := make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		_, err := f.Finalize(t.Context(), s.ID, func(_ context.Context, _ blobxfer.Object, r io.Reader) error {
			_, err := io.Copy(io.Discard, r)
			close(committing)
			<-resume
			return err
		})
		finished <- err
	}()
	<-committing
	f.now = s.ExpiresAt
	store := createHookStore{Store: f.store, afterCreate: func() {
		close(resume)
		require.NoError(t, <-finished)
	}}
	transfer, err := blobxfer.New(blobxfer.Options{
		Store: store, Spool: f.spool, MaxChunk: 4, TTL: time.Hour,
		Now: func() time.Time { return f.now },
	})
	require.NoError(t, err)
	_, err = transfer.Start(t.Context(), s.Object)
	require.ErrorIs(t, err, blobxfer.ErrConflict)
}

func TestAppendFencesOffsetsAndLengths(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	s := f.start(t, "abcdefg", "ab")
	require.Equal(t, int64(2), s.Offset)
	_, err := f.Finalize(ctx, s.ID, checkCommit(t, "abcdefg"))
	require.ErrorIs(t, err, blobxfer.ErrInvalid)
	for _, tc := range []struct {
		name   string
		offset int64
		chunk  string
		want   error
	}{
		{"identical", 0, "ab", blobxfer.ErrConflict},
		{"conflicting", 0, "xy", blobxfer.ErrConflict},
		{"gap", 3, "d", blobxfer.ErrConflict},
		{"empty", 2, "", blobxfer.ErrInvalid},
		{"above limit", 2, "cdefg", blobxfer.ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.Append(t.Context(), s.ID, tc.offset, []byte(tc.chunk))
			require.ErrorIs(t, err, tc.want)
			if errors.Is(tc.want, blobxfer.ErrConflict) {
				offset, ok := errors.AsType[*blobxfer.OffsetError](err)
				require.True(t, ok)
				assert.Equal(t, s.Offset, offset.Current)
			}
			assertFile(t, f.path(s), "ab")
		})
	}
	current, err := f.Start(ctx, s.Object)
	require.NoError(t, err)
	require.Equal(t, s, current)
	s, err = f.Append(ctx, s.ID, s.Offset, []byte("cdef"))
	require.NoError(t, err)
	_, err = f.Append(ctx, s.ID, s.Offset, []byte("gh"))
	require.ErrorIs(t, err, blobxfer.ErrInvalid)
	assertFile(t, f.path(s), "abcdef")
}

func TestChunkedResumeAndFinalize(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	s := f.start(t, "abcde", "abc")
	_, err := f.Append(ctx, s.ID, 0, []byte("abc"))
	offset, ok := errors.AsType[*blobxfer.OffsetError](err)
	require.True(t, ok)
	_, err = f.Append(ctx, s.ID, offset.Current, []byte("de"))
	require.NoError(t, err)
	// The adapter translates an empty final request to Finalize.
	done, err := f.Finalize(ctx, s.ID, checkCommit(t, "abcde"))
	require.NoError(t, err)
	assert.Equal(t, blobxfer.Complete, done.State)
	assert.NoFileExists(t, f.path(s))
	retry, err := f.Finalize(ctx, s.ID, func(context.Context, blobxfer.Object, io.Reader) error {
		return errors.New("unexpected second commit")
	})
	require.NoError(t, err)
	assert.Equal(t, done, retry)
	_, err = f.Append(ctx, s.ID, done.Offset, []byte("f"))
	offset, ok = errors.AsType[*blobxfer.OffsetError](err)
	require.True(t, ok)
	assert.Equal(t, int64(5), offset.Current)
	require.ErrorIs(t, f.Abort(ctx, s.ID), blobxfer.ErrConflict)
}

func TestStreamAndFinalize(t *testing.T) {
	for _, data := range []string{"", "one", "several chunks"} {
		t.Run(data, func(t *testing.T) {
			f := newFixture(t)
			s := f.start(t, data, "")
			assert.NoFileExists(t, f.path(s))
			body := strings.NewReader(data)
			buf := make([]byte, 4)
			for body.Len() > 0 {
				n, err := body.Read(buf)
				require.NoError(t, err)
				s, err = f.Append(t.Context(), s.ID, s.Offset, buf[:n])
				require.NoError(t, err)
			}
			done, err := f.Finalize(t.Context(), s.ID, checkCommit(t, data))
			require.NoError(t, err)
			assert.Equal(t, blobxfer.Complete, done.State)
		})
	}
}

func TestFinalizeResetsOnlyAfterPersistence(t *testing.T) {
	for _, tc := range []struct {
		content string
		kind    blobxfer.VerifyKind
	}{
		{"abc", blobxfer.Digest},
		{"xy", blobxfer.Length},
		{"xyzz", blobxfer.Length},
	} {
		t.Run(tc.content, func(t *testing.T) {
			f := newFixture(t)
			s := f.start(t, "xyz", "xyz")
			require.NoError(t, os.WriteFile(f.path(s), []byte(tc.content), 0o600))
			calls := 0
			commit := func(context.Context, blobxfer.Object, io.Reader) error {
				calls++
				return nil
			}
			f.store.beforeSave = func(next blobxfer.Session) error {
				if next.Generation != s.Generation {
					return io.ErrClosedPipe
				}
				return nil
			}
			_, err := f.Finalize(t.Context(), s.ID, commit)
			require.ErrorIs(t, err, io.ErrClosedPipe)
			assertFile(t, f.path(s), tc.content)
			f.store.beforeSave = nil
			reset, err := f.Finalize(t.Context(), s.ID, commit)
			verify, ok := errors.AsType[*blobxfer.VerifyError](err)
			require.True(t, ok)
			assert.Equal(t, tc.kind, verify.Kind)
			assert.Zero(t, calls)
			assert.Zero(t, reset.Offset)
			assert.Equal(t, s.Generation+1, reset.Generation)
			assert.NoFileExists(t, f.path(s))
			_, err = f.Append(t.Context(), s.ID, 0, []byte("xyz"))
			require.NoError(t, err)
			assertFile(t, f.path(reset), "xyz")
			_, err = f.Finalize(t.Context(), s.ID, checkCommit(t, "xyz"))
			require.NoError(t, err)
		})
	}
}

func TestFinalizeRetriesAfterCommitOrStoreFailure(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	s := f.start(t, "data", "data")
	_, err := f.Finalize(ctx, s.ID, func(context.Context, blobxfer.Object, io.Reader) error {
		return io.ErrClosedPipe
	})
	require.ErrorIs(t, err, io.ErrClosedPipe)
	current, err := f.Status(ctx, s.ID)
	require.NoError(t, err)
	assert.Equal(t, s, current)

	custody := filepath.Join(t.TempDir(), "committed")
	calls := 0
	commit := func(_ context.Context, _ blobxfer.Object, r io.Reader) error {
		calls++
		data, err := io.ReadAll(r)
		require.NoError(t, err)
		return os.WriteFile(custody, data, 0o600)
	}
	f.store.beforeSave = func(next blobxfer.Session) error {
		if next.State == blobxfer.Complete {
			return io.ErrUnexpectedEOF
		}
		return nil
	}
	_, err = f.Finalize(ctx, s.ID, commit)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	assertFile(t, custody, "data")
	assertFile(t, f.path(s), "data")
	f.store.beforeSave = nil
	require.NoError(t, f.spool.Close())
	f.open(t)
	done, err := f.Finalize(ctx, s.ID, commit)
	require.NoError(t, err)
	assert.Equal(t, blobxfer.Complete, done.State)
	assert.Equal(t, 2, calls)
	_, err = f.Sweep(ctx, 10)
	require.NoError(t, err)
	assertFile(t, custody, "data")
}

func TestFinalizeInterleavings(t *testing.T) {
	t.Run("abort during commit", func(t *testing.T) {
		f := newFixture(t)
		s := f.start(t, "abc", "abc")
		_, err := f.Finalize(t.Context(), s.ID, func(ctx context.Context, obj blobxfer.Object, r io.Reader) error {
			require.NoError(t, f.Abort(ctx, s.ID))
			return checkCommit(t, "abc")(ctx, obj, r)
		})
		require.ErrorIs(t, err, blobxfer.ErrExpired)
		_, err = f.Status(t.Context(), s.ID)
		require.ErrorIs(t, err, blobxfer.ErrNotFound)
		next := f.start(t, "abc", "")
		assert.NotEqual(t, s.ID, next.ID)
	})
	t.Run("stale generation", func(t *testing.T) {
		f := newFixture(t)
		s := f.start(t, "abc", "abc")
		_, err := f.Finalize(t.Context(), s.ID, func(ctx context.Context, obj blobxfer.Object, r io.Reader) error {
			// Simulate another finalizer persisting a reset and a fresh upload.
			_, err := f.store.Update(ctx, s.ID, func(current *blobxfer.Session) error {
				current.Generation++
				current.Offset = 0
				return nil
			})
			require.NoError(t, err)
			_, err = f.Append(ctx, s.ID, 0, []byte("xyz"))
			require.NoError(t, err)
			return checkCommit(t, "abc")(ctx, obj, r)
		})
		require.ErrorIs(t, err, blobxfer.ErrConflict)
		current, err := f.Status(t.Context(), s.ID)
		require.NoError(t, err)
		assert.Equal(t, blobxfer.Open, current.State)
		assertFile(t, f.path(current), "xyz")
	})
	t.Run("another finalizer completes", func(t *testing.T) {
		f := newFixture(t)
		s := f.start(t, "abc", "abc")
		done, err := f.Finalize(t.Context(), s.ID, func(ctx context.Context, obj blobxfer.Object, r io.Reader) error {
			_, err := f.Finalize(ctx, s.ID, checkCommit(t, "abc"))
			require.NoError(t, err)
			f.now = s.ExpiresAt
			return checkCommit(t, "abc")(ctx, obj, r)
		})
		require.NoError(t, err)
		assert.Equal(t, blobxfer.Complete, done.State)
	})
	t.Run("deadline passes during commit", func(t *testing.T) {
		f := newFixture(t)
		s := f.start(t, "abc", "abc")
		done, err := f.Finalize(t.Context(), s.ID, func(ctx context.Context, obj blobxfer.Object, r io.Reader) error {
			f.now = s.ExpiresAt
			return checkCommit(t, "abc")(ctx, obj, r)
		})
		require.NoError(t, err)
		assert.Equal(t, blobxfer.Complete, done.State)
	})
	t.Run("canceled reader", func(t *testing.T) {
		f := newFixture(t)
		s := f.start(t, "abc", "abc")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		_, err := f.Finalize(ctx, s.ID, func(_ context.Context, _ blobxfer.Object, r io.Reader) error {
			cancel()
			_, err := io.ReadAll(r)
			require.ErrorIs(t, err, context.Canceled)
			return nil
		})
		require.ErrorIs(t, err, context.Canceled)
		current, err := f.Status(t.Context(), s.ID)
		require.NoError(t, err)
		assert.Equal(t, s, current)
	})
}

func TestConcurrentAppendHasOneWinner(t *testing.T) {
	f := newFixture(t)
	s := f.start(t, "aaa", "")
	chunks := []string{"aaa", "bbb"}
	errs := make([]error, len(chunks))
	var wg sync.WaitGroup
	for i, chunk := range chunks {
		wg.Go(func() {
			_, errs[i] = f.Append(t.Context(), s.ID, 0, []byte(chunk))
		})
	}
	wg.Wait()
	winner := 0
	if errs[0] != nil {
		winner = 1
	}
	require.NoError(t, errs[winner])
	require.ErrorIs(t, errs[1-winner], blobxfer.ErrConflict)
	assertFile(t, f.path(s), chunks[winner])
}
