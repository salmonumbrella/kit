package devicecred

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.kenn.io/kit/secretref"
)

const maxSecretBytes = 512

// Options configures issuance and verification. Prefixes may be empty; a
// nonempty prefix must contain only visible ASCII characters.
// Verification accepts secrets with the configured prefix and at most 512
// bytes; use a separate service or an empty prefix for other legacy prefixes.
// A zero MaxTokenTTL disables exchange and token verification.
// Now defaults to time.Now.
type Options struct {
	CredentialPrefix string
	TokenPrefix      string
	MaxTokenTTL      time.Duration
	Now              func() time.Time
}

// Service issues credentials and checks them against the application's store.
type Service struct {
	store Store
	opts  Options
}

// New constructs a service with the given store and issuance policy.
func New(store Store, opts Options) (*Service, error) {
	if store == nil || opts.MaxTokenTTL < 0 {
		return nil, fmt.Errorf("%w: store required and token lifetime must be nonnegative", ErrInvalid)
	}
	for _, prefix := range []string{opts.CredentialPrefix, opts.TokenPrefix} {
		if len(prefix)+base64.RawURLEncoding.EncodedLen(32) > maxSecretBytes ||
			strings.IndexFunc(prefix, func(r rune) bool { return r <= ' ' || r >= 0x7f }) != -1 {
			return nil, fmt.Errorf("%w: invalid secret prefix", ErrInvalid)
		}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Service{store: store, opts: opts}, nil
}

func randomValue(size int) string {
	b := make([]byte, size)
	_, _ = rand.Read(b) // crypto/rand.Read always fills b or terminates the process.
	return base64.RawURLEncoding.EncodeToString(b)
}

func validName(value string) bool {
	return value != "" && utf8.ValidString(value) && strings.TrimSpace(value) == value &&
		strings.IndexFunc(value, unicode.IsControl) == -1
}

func scopeSet(scopes []string) ([]string, error) {
	if len(scopes) == 0 || slices.ContainsFunc(scopes, func(scope string) bool { return !validName(scope) }) {
		return nil, fmt.Errorf("%w: nonempty scopes required", ErrInvalid)
	}
	set := slices.Clone(scopes)
	slices.Sort(set)
	return slices.Compact(set), nil
}

func subset(requested, allowed []string) bool {
	for _, scope := range requested {
		if !slices.Contains(allowed, scope) {
			return false
		}
	}
	return true
}

// Mint prepares a credential without writing to the store. The application
// supplies the authorized subject and scopes. A zero expiresAt never expires.
func (s *Service) Mint(subject, name string, scopes []string, expiresAt time.Time) (Minted, error) {
	now := s.opts.Now().UTC()
	if !validName(subject) || !validName(name) || len(name) > 256 {
		return Minted{}, fmt.Errorf("%w: invalid subject or display name", ErrInvalid)
	}
	if !expiresAt.IsZero() && !expiresAt.After(now) {
		return Minted{}, fmt.Errorf("%w: expiry must be in the future", ErrInvalid)
	}
	set, err := scopeSet(scopes)
	if err != nil {
		return Minted{}, err
	}
	secret := s.opts.CredentialPrefix + randomValue(32)
	return Minted{
		Secret: secretref.Secret{Value: secret, Source: "device credential"},
		record: Record{
			ID: randomValue(16), Subject: subject, DisplayName: name, Scopes: set,
			Digest: sha256.Sum256([]byte(secret)), CreatedAt: now, ExpiresAt: expiresAt.UTC(),
		},
	}, nil
}

func digestOf(secret, prefix string) ([sha256.Size]byte, bool) {
	if len(secret) <= len(prefix) || len(secret) > maxSecretBytes || !strings.HasPrefix(secret, prefix) {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256([]byte(secret)), true
}

func (m Minted) valid(prefix string) bool {
	sum, ok := digestOf(m.Secret.Value, prefix)
	return ok && m.record.ID != "" && subtle.ConstantTimeCompare(sum[:], m.record.Digest[:]) == 1
}

// Create persists a newly minted credential without its secret.
// It is not idempotent: retrying the same Minted returns ErrConflict.
func (s *Service) Create(ctx context.Context, m Minted) error {
	if !m.valid(s.opts.CredentialPrefix) || !m.record.active(s.opts.Now()) {
		return ErrInvalid
	}
	return s.store.Create(ctx, m.Record())
}

// Rotate replaces one credential atomically. Retry with the original
// predecessor ID and the original Minted while it remains in memory, even if
// the first result was lost. If the Minted is lost, including after a restart,
// revoke the replacement and enroll again; the store cannot recover its secret.
func (s *Service) Rotate(ctx context.Context, replaces string, m Minted) (Record, error) {
	if replaces == "" || !m.valid(s.opts.CredentialPrefix) || !m.record.active(s.opts.Now()) {
		return Record{}, ErrInvalid
	}
	return s.store.Rotate(ctx, replaces, m.Record())
}

// Revoke invalidates a credential and its tokens and reports whether it changed.
func (s *Service) Revoke(ctx context.Context, id string) (bool, error) {
	if id == "" {
		return false, ErrInvalid
	}
	return s.store.Revoke(ctx, id, s.opts.Now().UTC())
}

func (r Record) active(now time.Time) bool {
	return r.ID != "" && r.Subject != "" && r.RevokedAt.IsZero() &&
		(r.ExpiresAt.IsZero() || r.ExpiresAt.After(now))
}

// Verify accepts an optional ID. If supplied it must match the record found
// by digest. Credential-check failures return ErrUnauthorized; store failures
// are returned wrapped.
func (s *Service) Verify(ctx context.Context, id, secret string) (Grant, error) {
	r, err := s.authenticate(ctx, id, secret)
	if err != nil {
		return Grant{}, err
	}
	return Grant{ID: r.ID, Subject: r.Subject, Scopes: slices.Clone(r.Scopes)}, nil
}

func (s *Service) authenticate(ctx context.Context, id, secret string) (Record, error) {
	sum, ok := digestOf(secret, s.opts.CredentialPrefix)
	if !ok {
		return Record{}, ErrUnauthorized
	}
	r, err := s.store.LookupDigest(ctx, sum)
	if errors.Is(err, ErrNotFound) {
		return Record{}, ErrUnauthorized
	}
	if err != nil {
		return Record{}, fmt.Errorf("devicecred: lookup credential digest: %w", err)
	}
	if subtle.ConstantTimeCompare(sum[:], r.Digest[:]) != 1 ||
		(id != "" && id != r.ID) || !r.active(s.opts.Now()) {
		return Record{}, ErrUnauthorized
	}
	return r, nil
}

// Exchange authenticates as in Verify and issues a token limited to scopes,
// the requested lifetime and the remaining lifetime of the parent.
func (s *Service) Exchange(ctx context.Context, id, secret string, scopes []string, ttl time.Duration) (Token, error) {
	if ttl <= 0 || ttl > s.opts.MaxTokenTTL {
		return Token{}, fmt.Errorf("%w: invalid token lifetime", ErrInvalid)
	}
	r, err := s.authenticate(ctx, id, secret)
	if err != nil {
		return Token{}, err
	}
	set, err := scopeSet(scopes)
	if err != nil {
		return Token{}, err
	}
	if !subset(set, r.Scopes) {
		return Token{}, ErrUnauthorized
	}
	now := s.opts.Now().UTC()
	expires := now.Add(ttl)
	if !r.ExpiresAt.IsZero() && r.ExpiresAt.Before(expires) {
		expires = r.ExpiresAt
	}
	if !expires.After(now) {
		return Token{}, ErrUnauthorized
	}
	value := s.opts.TokenPrefix + randomValue(32)
	err = s.store.CreateToken(ctx, TokenRecord{
		Digest: sha256.Sum256([]byte(value)), CredentialID: r.ID, Scopes: set,
		IssuedAt: now, ExpiresAt: expires,
	})
	if err != nil {
		return Token{}, err
	}
	return Token{Secret: secretref.Secret{Value: value, Source: "device token"}, ExpiresAt: expires}, nil
}

// VerifyToken requires a scope selected by the application. It checks the
// parent on every use, including whether it still permits all token scopes.
func (s *Service) VerifyToken(ctx context.Context, token, required string) (Grant, error) {
	sum, ok := digestOf(token, s.opts.TokenPrefix)
	if !ok || s.opts.MaxTokenTTL == 0 || !validName(required) {
		return Grant{}, ErrUnauthorized
	}
	t, err := s.store.LookupToken(ctx, sum)
	if errors.Is(err, ErrNotFound) {
		return Grant{}, ErrUnauthorized
	}
	if err != nil {
		return Grant{}, fmt.Errorf("devicecred: lookup token: %w", err)
	}
	if subtle.ConstantTimeCompare(sum[:], t.Digest[:]) != 1 ||
		t.CredentialID == "" || !slices.Contains(t.Scopes, required) {
		return Grant{}, ErrUnauthorized
	}
	parent, err := s.store.Lookup(ctx, t.CredentialID)
	if errors.Is(err, ErrNotFound) {
		return Grant{}, ErrUnauthorized
	}
	if err != nil {
		return Grant{}, fmt.Errorf("devicecred: lookup token parent: %w", err)
	}
	now := s.opts.Now()
	if parent.ID != t.CredentialID || !parent.active(now) ||
		!t.ExpiresAt.After(now) || !subset(t.Scopes, parent.Scopes) {
		return Grant{}, ErrUnauthorized
	}
	return Grant{ID: parent.ID, Subject: parent.Subject, Scopes: slices.Clone(t.Scopes)}, nil
}
