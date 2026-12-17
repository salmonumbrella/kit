package blobxfer_test

import (
	"context"
	"sync"

	"go.kenn.io/kit/blobxfer"
)

type tenantKey struct{}

type row struct {
	mu      sync.Mutex
	tenant  any
	session blobxfer.Session
}

type memStore struct {
	mu   sync.Mutex
	rows map[string]*row

	// Simulate a transaction failing after the callback has made file changes.
	beforeSave func(blobxfer.Session) error
	beforePeek func(string) error
}

func (m *memStore) Create(ctx context.Context, s blobxfer.Session) (blobxfer.Session, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rows == nil {
		m.rows = make(map[string]*row)
	}
	tenant := ctx.Value(tenantKey{})
	for _, r := range m.rows {
		if r.tenant == tenant {
			existing := r.load()
			if existing.Object == s.Object && existing.State == blobxfer.Open {
				return existing, false, nil
			}
		}
	}
	m.rows[s.ID] = &row{tenant: tenant, session: s}
	return s, true, nil
}

func (m *memStore) lookup(id string) *row {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rows[id]
}

func (r *row) load() blobxfer.Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.session
}

func (m *memStore) Load(ctx context.Context, id string) (blobxfer.Session, error) {
	r := m.lookup(id)
	if r == nil || r.tenant != ctx.Value(tenantKey{}) {
		return blobxfer.Session{}, blobxfer.ErrNotFound
	}
	return r.load(), nil
}

func (m *memStore) Peek(_ context.Context, id string) (blobxfer.Session, error) {
	if m.beforePeek != nil {
		if err := m.beforePeek(id); err != nil {
			return blobxfer.Session{}, err
		}
	}
	r := m.lookup(id)
	if r == nil {
		return blobxfer.Session{}, blobxfer.ErrNotFound
	}
	return r.load(), nil
}

func (m *memStore) Update(ctx context.Context, id string, fn func(*blobxfer.Session) error) (blobxfer.Session, error) {
	r := m.lookup(id)
	if r == nil || r.tenant != ctx.Value(tenantKey{}) {
		return blobxfer.Session{}, blobxfer.ErrNotFound
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.session
	if err := fn(&s); err != nil {
		return blobxfer.Session{}, err
	}
	if m.beforeSave != nil {
		if err := m.beforeSave(s); err != nil {
			return blobxfer.Session{}, err
		}
	}
	if err := ctx.Err(); err != nil {
		return blobxfer.Session{}, err
	}
	r.session = s
	return s, nil
}
