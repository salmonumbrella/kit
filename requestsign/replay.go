package requestsign

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// Entry describes a signed nonce and its admission window.
type Entry struct {
	KeyID, Nonce                  string
	Created, Expires, RetainUntil time.Time
}

// Replay must atomically reject expired entries (RetainUntil <= its clock)
// with ErrInvalid and duplicate (KeyID, Nonce) pairs with ErrReplay. It must
// keep every accepted pair until RetainUntil and fail closed on storage errors.
type Replay interface {
	Admit(context.Context, Entry) error
}

// MemoryReplay is a bounded single-process store. Construct it at startup
// with NewMemoryReplay. Do not copy it or replace it while serving.
type MemoryReplay struct {
	mu             sync.Mutex
	now            func() time.Time
	cutoff, latest time.Time
	capacity       int
	seen           map[[2]string]time.Time
}

// NewMemoryReplay starts a restart cutoff. Signatures created through the
// first five seconds may have been admitted before startup and are refused.
// A zero capacity selects 8192 entries; a negative capacity is invalid.
// Capacity is the number of live nonces, roughly requests per second times
// (Lifetime + BodyGrace + 5 seconds of skew); a full store returns ErrUnavailable.
func NewMemoryReplay(capacity int) (*MemoryReplay, error) {
	if capacity < 0 {
		return nil, fmt.Errorf("%w: negative replay capacity %d", ErrInvalid, capacity)
	}
	return newMemoryReplay(capacity, time.Now), nil
}

func newMemoryReplay(capacity int, now func() time.Time) *MemoryReplay {
	if capacity == 0 {
		capacity = 8192
	}
	start := now().UTC()
	return &MemoryReplay{now: now, cutoff: start.Add(skew), latest: start,
		capacity: capacity, seen: make(map[[2]string]time.Time)}
}

// Admit consumes one nonce. It never evicts a live entry to make space.
func (m *MemoryReplay) Admit(ctx context.Context, e Entry) error {
	if m == nil || m.now == nil {
		return ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	// Strip the monotonic reading to detect wall-clock rollback.
	now := m.now().UTC()
	if now.Before(m.latest) {
		return ErrUnavailable
	}
	m.latest = now
	if !now.Before(e.RetainUntil) || e.Created.After(now.Add(skew)) {
		return ErrInvalid
	}
	if !e.Created.After(m.cutoff) {
		return ErrUnavailable
	}
	id := [2]string{e.KeyID, e.Nonce}
	if now.Before(m.seen[id]) {
		return ErrReplay
	}
	if len(m.seen) >= m.capacity {
		for key, until := range m.seen {
			if !now.Before(until) {
				delete(m.seen, key)
			}
		}
		if len(m.seen) >= m.capacity {
			return ErrUnavailable
		}
	}
	m.seen[id] = e.RetainUntil
	return nil
}
