package blobxfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"go.kenn.io/kit/atomicfile"
	"go.kenn.io/kit/internal/contextio"
	"go.kenn.io/kit/safefileio"
)

// Spool holds uncommitted bytes for exactly one store.
type Spool struct {
	root *os.Root
	mu   sync.Mutex
	scan *os.File
}

// OpenSpool opens or creates a private directory dedicated to this store.
// Keep the directory in place and exclusively managed by blobxfer.
func OpenSpool(dir string) (*Spool, error) {
	if dir == "" {
		return nil, ErrInvalid
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := safefileio.EnsurePrivateDir(dir); err != nil {
		return nil, err
	}
	if err := atomicfile.SyncDir(filepath.Dir(dir)); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &Spool{root: root}, nil
}

// Close releases the directory handles after the last transfer operation.
// Sessions and their files survive Close.
func (p *Spool) Close() error {
	return errors.Join(p.closeScan(), p.root.Close())
}

func (s Session) name() string {
	return s.ID + "-" + strconv.FormatUint(s.Generation, 10) + ".part"
}

func parseName(name string) (Session, bool) {
	id, ok := strings.CutSuffix(name, ".part")
	if !ok {
		return Session{}, false
	}
	i := strings.LastIndexByte(id, '-')
	if i < 0 || !validID(id[:i]) {
		return Session{}, false
	}
	g, err := strconv.ParseUint(id[i+1:], 10, 64)
	s := Session{ID: id[:i], Generation: g}
	return s, err == nil && s.name() == name
}

// Check before opening so a FIFO cannot block the caller and a symlink
// cannot redirect one session to another file inside the root.
func (p *Spool) size(name string) (int64, error) {
	info, err := p.root.Lstat(name)
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() {
		return 0, fmt.Errorf("%w: %s is not a regular file", ErrInvalid, name)
	}
	return info.Size(), nil
}

func (p *Spool) write(s Session, chunk []byte) (err error) {
	flags := os.O_WRONLY
	size, err := p.size(s.name())
	if err != nil {
		if s.Offset != 0 || !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := p.root.OpenFile(s.name(), flags, 0o600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if size < s.Offset {
		return fmt.Errorf("blobxfer: %s shorter than durable offset %d", s.name(), s.Offset)
	}
	if size > s.Offset {
		if err := f.Truncate(s.Offset); err != nil {
			return err
		}
	}
	if _, err := f.WriteAt(chunk, s.Offset); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	// A previous attempt at offset zero may have failed before syncing
	// the directory, leaving a file behind.
	if s.Offset == 0 {
		return atomicfile.SyncDir(p.root.Name())
	}
	return nil
}

// Keep verification failures separate from I/O and application errors.
// Only a mismatch detected here can reset a session.
func (p *Spool) verifyAndCommit(ctx context.Context, s Session, commit CommitFunc) (*VerifyError, error) {
	var src io.ReadSeeker = bytes.NewReader(nil)
	size, err := p.size(s.name())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if size != s.Object.Length {
		return &VerifyError{Kind: Length}, nil
	}
	if size != 0 {
		f, err := p.root.Open(s.name())
		if errors.Is(err, fs.ErrNotExist) {
			return &VerifyError{Kind: Length}, nil
		}
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		src = f
	}
	h := sha256.New()
	reader := &contextio.Reader{Context: ctx, Reader: src}
	n, err := io.Copy(h, reader)
	if err != nil {
		return nil, err
	}
	if n != s.Object.Length {
		return &VerifyError{Kind: Length}, nil
	}
	if hex.EncodeToString(h.Sum(nil)) != s.Object.SHA256 {
		return &VerifyError{Kind: Digest}, nil
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, commit(ctx, s.Object, struct{ io.Reader }{reader})
}

func (p *Spool) remove(s Session) error {
	_, err := p.size(s.name())
	if err == nil {
		err = p.root.Remove(s.name())
	}
	if err != nil {
		return err
	}
	return atomicfile.SyncDir(p.root.Name())
}

func (p *Spool) closeScan() error {
	if p.scan == nil {
		return nil
	}
	err := p.scan.Close()
	p.scan = nil
	return err
}

func (p *Spool) next(limit int) ([]os.DirEntry, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.scan == nil {
		f, err := p.root.Open(".")
		if err != nil {
			return nil, err
		}
		p.scan = f
	}
	entries, err := p.scan.ReadDir(limit)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	if err != nil || len(entries) < limit {
		err = errors.Join(err, p.closeScan())
	}
	return entries, err
}

// Sweep inspects at most limit directory entries, resuming across calls.
// It returns the number of files removed, which does not signal the end of a
// scan. It never expires or modifies rows.
func (t *Transfer) Sweep(ctx context.Context, limit int) (int, error) {
	if limit <= 0 {
		return 0, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	entries, err := t.opts.Spool.next(limit)
	if err != nil {
		return 0, err
	}
	removed := 0
	var entryErrors []error
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return removed, errors.Join(append(entryErrors, err)...)
		}
		file, ok := parseName(entry.Name())
		if !ok || !entry.Type().IsRegular() {
			continue
		}
		s, err := t.opts.Store.Peek(ctx, file.ID)
		switch {
		case errors.Is(err, ErrNotFound):
		case err != nil:
			return removed, errors.Join(append(entryErrors, err)...)
		default:
			if err := s.validate(file.ID); err != nil {
				entryErrors = append(entryErrors, err)
				continue
			}
			if s.State == Open && file.Generation >= s.Generation {
				continue
			}
		}
		if err := t.opts.Spool.remove(file); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			entryErrors = append(entryErrors, err)
			continue
		}
		removed++
	}
	return removed, errors.Join(entryErrors...)
}
