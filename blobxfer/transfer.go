package blobxfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"time"
)

// Options configures a Transfer. Only Now is optional and defaults to time.Now.
type Options struct {
	Store    Store
	Spool    *Spool
	MaxChunk int
	TTL      time.Duration
	Now      func() time.Time
}

// Transfer coordinates sessions. Concurrent calls are safe when the store
// and clock are safe for concurrent use.
type Transfer struct {
	opts Options
}

// New binds the store to its dedicated spool. The caller owns the spool.
func New(opts Options) (*Transfer, error) {
	if opts.Store == nil || opts.Spool == nil || opts.Spool.root == nil || opts.MaxChunk <= 0 || opts.TTL <= 0 {
		return nil, fmt.Errorf("%w: store, spool, positive chunk limit and TTL required", ErrInvalid)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Transfer{opts: opts}, nil
}

// Start creates a session without allocating a file. The store may resume
// an existing open session for the same object.
func (t *Transfer) Start(ctx context.Context, obj Object) (Session, error) {
	if err := obj.validate(); err != nil {
		return Session{}, err
	}
	if err := ctx.Err(); err != nil {
		return Session{}, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		s, created, err := t.create(ctx, obj)
		if err != nil || created || t.opts.Now().Before(s.ExpiresAt) {
			return s, err
		}
		s, err = t.Status(ctx, s.ID)
		if err == nil && s.State != Open {
			return Session{}, ErrConflict
		}
		if !errors.Is(err, ErrExpired) || attempt == 1 {
			return s, err
		}
	}
	return Session{}, ErrExpired
}

func (t *Transfer) create(ctx context.Context, obj Object) (Session, bool, error) {
	now := t.opts.Now().UTC()
	s, created, err := t.opts.Store.Create(ctx, Session{
		ID: newID(), Object: obj, State: Open, CreatedAt: now, ExpiresAt: now.Add(t.opts.TTL),
	})
	if err != nil {
		return Session{}, false, err
	}
	if s.Object != obj || s.State != Open {
		return Session{}, false, ErrConflict
	}
	if err := s.validate(s.ID); err != nil {
		return Session{}, false, err
	}
	return s, created, nil
}

// Status returns the durable session, expiring it if its deadline has passed.
func (t *Transfer) Status(ctx context.Context, id string) (Session, error) {
	if !validID(id) {
		return Session{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return Session{}, err
	}
	s, err := t.opts.Store.Load(ctx, id)
	if err != nil {
		return Session{}, err
	}
	if err := s.validate(id); err != nil {
		return Session{}, err
	}
	if s.State == Expired {
		return Session{}, ErrExpired
	}
	if s.State == Open && !t.opts.Now().Before(s.ExpiresAt) {
		return t.update(ctx, id, true, func(*Session) error { return nil })
	}
	return s, nil
}

// update checks expiry under the same exclusion as the mutation. Once commit
// has run, only a persisted expiry can supersede it, not a tick of the clock.
func (t *Transfer) update(ctx context.Context, id string, checkDeadline bool, fn func(*Session) error) (Session, error) {
	if !validID(id) {
		return Session{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return Session{}, err
	}
	s, err := t.opts.Store.Update(ctx, id, func(s *Session) error {
		if err := s.validate(id); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.State == Expired {
			return ErrExpired
		}
		if checkDeadline && s.State == Open && !t.opts.Now().Before(s.ExpiresAt) {
			s.State = Expired
			return nil
		}
		if err := fn(s); err != nil {
			return err
		}
		return ctx.Err()
	})
	if err != nil {
		return Session{}, err
	}
	if s.State == Expired {
		_ = t.opts.Spool.remove(s)
		return Session{}, ErrExpired
	}
	return s, nil
}

// Append durably writes one nonempty chunk at the exact current offset.
func (t *Transfer) Append(ctx context.Context, id string, offset int64, chunk []byte) (Session, error) {
	return t.update(ctx, id, true, func(s *Session) error {
		if s.State == Complete || offset != s.Offset {
			return &OffsetError{Current: s.Offset}
		}
		if len(chunk) == 0 || len(chunk) > t.opts.MaxChunk || int64(len(chunk)) > s.Object.Length-offset {
			return fmt.Errorf("%w: chunk length %d at offset %d", ErrInvalid, len(chunk), offset)
		}
		if err := t.opts.Spool.write(*s, chunk); err != nil {
			return err
		}
		s.Offset += int64(len(chunk))
		return nil
	})
}

// CommitFunc takes durable custody of the verified bytes before returning nil.
// Consume the reader within the call. Concurrent or retried calls for the same
// content must be idempotent, including after a crash or a lost response.
type CommitFunc func(context.Context, Object, io.Reader) error

// Finalize verifies a full session and calls commit outside the store lock.
// Repeating Finalize after completion returns the session without calling commit.
func (t *Transfer) Finalize(ctx context.Context, id string, commit CommitFunc) (Session, error) {
	s, err := t.update(ctx, id, true, func(s *Session) error {
		if s.State == Open && (s.Offset != s.Object.Length || commit == nil) {
			return fmt.Errorf("%w: full session and commit required", ErrInvalid)
		}
		return nil
	})
	if err != nil || s.State == Complete {
		return s, err
	}

	// Full generations are immutable. A concurrent reset, abort or completion
	// can unlink the name, but cannot change the bytes on our open handle.
	mismatch, err := t.opts.Spool.verifyAndCommit(ctx, s, commit)
	if err != nil {
		return Session{}, err
	}
	result, err := t.update(ctx, id, false, func(current *Session) error {
		if current.Generation != s.Generation {
			return ErrConflict
		}
		if current.State == Complete {
			return nil
		}
		if mismatch == nil {
			current.State = Complete
			return nil
		}
		if current.Generation == math.MaxUint64 {
			return ErrConflict
		}
		current.Offset = 0
		current.Generation++
		return nil
	})
	if err != nil {
		return Session{}, err
	}
	_ = t.opts.Spool.remove(s)
	if result.State == Complete {
		return result, nil
	}
	return result, mismatch
}

// Abort expires an open session and succeeds if it is already expired.
// Start a new session to restart from scratch.
func (t *Transfer) Abort(ctx context.Context, id string) error {
	_, err := t.update(ctx, id, true, func(s *Session) error {
		if s.State == Complete {
			return ErrConflict
		}
		s.State = Expired
		return nil
	})
	if errors.Is(err, ErrExpired) {
		return nil
	}
	return err
}
