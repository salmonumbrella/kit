package devicecred_test

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.kenn.io/kit/devicecred"
)

// memoryStore models each transaction as one step in a single-threaded test.
type memoryStore struct {
	now      time.Time
	records  map[string]devicecred.Record
	byDigest map[[sha256.Size]byte]string
	replaces map[string]string
	tokens   map[[sha256.Size]byte]devicecred.TokenRecord
}

func setup(t *testing.T) (*devicecred.Service, *memoryStore) {
	t.Helper()
	store := &memoryStore{
		now:      time.Unix(1000, 0).UTC(),
		records:  make(map[string]devicecred.Record),
		byDigest: make(map[[sha256.Size]byte]string),
		replaces: make(map[string]string),
		tokens:   make(map[[sha256.Size]byte]devicecred.TokenRecord),
	}
	s, err := devicecred.New(store, devicecred.Options{
		CredentialPrefix: "dev_", TokenPrefix: "tok_", MaxTokenTTL: time.Hour,
		Now: func() time.Time { return store.now },
	})
	require.NoError(t, err)
	return s, store
}

func (m *memoryStore) Create(_ context.Context, r devicecred.Record) error {
	if _, ok := m.records[r.ID]; ok || m.byDigest[r.Digest] != "" {
		return devicecred.ErrConflict
	}
	m.records[r.ID] = r
	m.byDigest[r.Digest] = r.ID
	return nil
}

func (m *memoryStore) Lookup(_ context.Context, id string) (devicecred.Record, error) {
	r, ok := m.records[id]
	if !ok {
		return devicecred.Record{}, devicecred.ErrNotFound
	}
	return r, nil
}

func (m *memoryStore) LookupDigest(ctx context.Context, digest [sha256.Size]byte) (devicecred.Record, error) {
	return m.Lookup(ctx, m.byDigest[digest])
}

func (m *memoryStore) active(r devicecred.Record) bool {
	return r.RevokedAt.IsZero() && (r.ExpiresAt.IsZero() || r.ExpiresAt.After(m.now))
}

func (m *memoryStore) Rotate(ctx context.Context, replaces string, r devicecred.Record) (devicecred.Record, error) {
	if existing, ok := m.byDigest[r.Digest]; ok {
		stored := m.records[existing]
		if existing != r.ID || stored.Subject != r.Subject || m.replaces[existing] != replaces || !m.active(stored) {
			return devicecred.Record{}, devicecred.ErrConflict
		}
		return stored, nil
	}
	old, err := m.Lookup(ctx, replaces)
	if err != nil {
		return devicecred.Record{}, err
	}
	if !m.active(old) || old.Subject != r.Subject || !m.active(r) {
		return devicecred.Record{}, devicecred.ErrConflict
	}
	if err := m.Create(ctx, r); err != nil {
		return devicecred.Record{}, err
	}
	m.replaces[r.ID] = replaces
	old.RevokedAt = m.now
	m.records[replaces] = old
	return r, nil
}

func (m *memoryStore) Revoke(ctx context.Context, id string, at time.Time) (bool, error) {
	r, err := m.Lookup(ctx, id)
	if err != nil || !r.RevokedAt.IsZero() {
		return false, err
	}
	r.RevokedAt = at
	m.records[id] = r
	return true, nil
}

func (m *memoryStore) CreateToken(_ context.Context, r devicecred.TokenRecord) error {
	if _, ok := m.tokens[r.Digest]; ok {
		return devicecred.ErrConflict
	}
	m.tokens[r.Digest] = r
	return nil
}

func (m *memoryStore) LookupToken(_ context.Context, digest [sha256.Size]byte) (devicecred.TokenRecord, error) {
	r, ok := m.tokens[digest]
	if !ok {
		return devicecred.TokenRecord{}, devicecred.ErrNotFound
	}
	return r, nil
}
