package blobxfer

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"go.kenn.io/kit/packstore"
)

var (
	ErrInvalid  = errors.New("blobxfer: invalid argument or session")
	ErrNotFound = errors.New("blobxfer: session not found")
	ErrExpired  = fmt.Errorf("%w: expired", ErrNotFound)
	ErrConflict = errors.New("blobxfer: session conflict")
)

// OffsetError reports the durable offset to use on retry.
type OffsetError struct {
	Current int64
}

func (e *OffsetError) Error() string {
	return fmt.Sprintf("blobxfer: expected offset %d", e.Current)
}

func (*OffsetError) Unwrap() error { return ErrConflict }

// VerifyKind identifies the failed check.
type VerifyKind string

const (
	Length VerifyKind = "length"
	Digest VerifyKind = "SHA-256"
)

// VerifyError means verification failed and the session was reset to offset zero.
type VerifyError struct {
	Kind VerifyKind
}

func (e *VerifyError) Error() string {
	return fmt.Sprintf("blobxfer: %s mismatch, restart at offset zero", e.Kind)
}

// Object binds a transfer to its byte length and lowercase hexadecimal SHA-256.
type Object struct {
	SHA256 string
	Length int64
}

func (o Object) validate() error {
	if o.Length < 0 {
		return fmt.Errorf("%w: negative length", ErrInvalid)
	}
	if _, err := packstore.ParseHash(o.SHA256); err != nil {
		return fmt.Errorf("%w: invalid SHA-256", ErrInvalid)
	}
	return nil
}

// State is a session's durable transfer state.
type State string

const (
	Open     State = "open"
	Complete State = "complete"
	Expired  State = "expired"
)

// Session records progress. Only Offset, Generation and State may change.
type Session struct {
	ID         string
	Object     Object
	Offset     int64
	Generation uint64
	State      State
	CreatedAt  time.Time
	ExpiresAt  time.Time
}

// Store persists sessions. Create, Load and Update are scoped to the caller's
// namespace from ctx. IDs are globally unique across namespaces and never reused.
// Load and Update return ErrNotFound for absent or inaccessible sessions.
type Store interface {
	// Create persists the proposed session or returns an existing open
	// session for the same object in this namespace with created=false.
	Create(ctx context.Context, proposed Session) (session Session, created bool, err error)
	Load(ctx context.Context, id string) (Session, error)

	// Update holds exclusive access to the ID across all processes from
	// reading the current session through durable commit. Call fn once on
	// a private copy and persist only on nil. Never replay fn automatically.
	// Return the committed session on success.
	Update(ctx context.Context, id string, fn func(*Session) error) (Session, error)

	// Peek reads current committed state globally, ignoring caller identity.
	// Return ErrNotFound only if no namespace has this ID. A stale read
	// or a namespace filter could cause Sweep to delete live data.
	Peek(ctx context.Context, id string) (Session, error)
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read always fills the buffer.
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func validID(id string) bool {
	if len(id) != 22 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(id)
	return err == nil && base64.RawURLEncoding.EncodeToString(b) == id
}

func (s Session) validate(id string) error {
	if s.ID != id || !validID(id) || s.Offset < 0 || s.Offset > s.Object.Length ||
		!s.ExpiresAt.After(s.CreatedAt) || (s.State == Complete && s.Offset != s.Object.Length) ||
		(s.State != Open && s.State != Expired && s.State != Complete) {
		return ErrInvalid
	}
	return s.Object.validate()
}
