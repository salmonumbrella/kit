// Package devicecred issues and verifies scoped device credentials.
//
// Applications authorize enrollment, rotation and revocation, implement Store
// on their own tables, and decide what each scope permits. Use Grant for the
// authenticated identity and permissions. Never take them from a request or
// from a display name.
//
// Mint once, then Create or Rotate. An ambiguous rotation can be retried only
// while the original Minted remains in memory. Deliver its secret only after
// success. If the Minted is lost, revoke the replacement and enroll again;
// a digest cannot recover its secret.
// Clients can ReserveFile before enrollment and read the committed value
// through secretref.Ref{File: reservation.Path()}.Resolve(). Use NoRedirect
// for requests carrying credentials.
package devicecred

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	"go.kenn.io/kit/secretref"
)

var (
	ErrUnauthorized = errors.New("devicecred: unauthorized")
	ErrNotFound     = errors.New("devicecred: credential or token not found")
	ErrConflict     = errors.New("devicecred: credential conflict")
	ErrInvalid      = errors.New("devicecred: invalid input")
)

// Record is the persistent part of a credential. ID and Subject are immutable.
// Devices may share a Subject. DisplayName is metadata only. Digest covers
// the entire secret, including its prefix. Zero ExpiresAt means no expiry,
// zero RevokedAt means unrevoked, and the application maintains LastUsedAt.
type Record struct {
	ID          string
	Subject     string
	DisplayName string
	Scopes      []string
	Digest      [sha256.Size]byte
	CreatedAt   time.Time
	ExpiresAt   time.Time
	RevokedAt   time.Time
	LastUsedAt  time.Time
}

// TokenRecord binds a short-lived token to one credential.
type TokenRecord struct {
	Digest       [sha256.Size]byte
	CredentialID string
	Scopes       []string
	IssuedAt     time.Time
	ExpiresAt    time.Time
}

// Grant identifies the authenticated device and its effective scopes.
type Grant struct {
	ID      string
	Subject string
	Scopes  []string
}

// Minted holds the only copy of a new secret returned by the service.
// Deliver Secret.Value once. Keep it out of storage and logs.
type Minted struct {
	Secret secretref.Secret
	record Record
}

// Record returns an independent copy of the record prepared by Mint.
func (m Minted) Record() Record {
	r := m.record
	r.Scopes = slices.Clone(r.Scopes)
	return r
}

// Token is the one-time result of a successful exchange.
type Token struct {
	Secret    secretref.Secret
	ExpiresAt time.Time
}

// Store persists digests only. Lookups return current snapshots or ErrNotFound.
// Never reuse credential IDs or digests, even after revocation. Keep enough
// history to reject stale retries. Credential and token lookups are separate.
type Store interface {
	// Create and CreateToken insert only, returning ErrConflict on collision.
	Create(ctx context.Context, record Record) error
	Lookup(ctx context.Context, id string) (Record, error)
	LookupDigest(ctx context.Context, digest [sha256.Size]byte) (Record, error)

	// Rotate is one transaction. First check the replacement digest. An
	// exact retry returns the same still-active replacement without writes.
	// A revoked, expired or mismatched replacement is ErrConflict.
	// Otherwise require an active predecessor with the same subject, revoke
	// only replaces, and insert the new record. Return ErrNotFound for an
	// unknown predecessor and ErrConflict for an inactive one, a different
	// subject or an ID collision. On conflict change nothing.
	Rotate(ctx context.Context, replaces string, record Record) (Record, error)

	// Revoke marks only id revoked and reports whether it changed.
	Revoke(ctx context.Context, id string, at time.Time) (bool, error)
	// Applications own retention and cleanup of expired token records.
	CreateToken(ctx context.Context, token TokenRecord) error
	LookupToken(ctx context.Context, digest [sha256.Size]byte) (TokenRecord, error)
}
