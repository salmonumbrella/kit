package requestsign

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func warmStore(capacity int, now func() time.Time) *MemoryReplay {
	m := newMemoryReplay(capacity, func() time.Time { return now().Add(-time.Minute) })
	m.now = now
	return m
}

func TestNewMemoryReplayCapacity(t *testing.T) {
	for _, capacity := range []int{0, 1} {
		m, err := NewMemoryReplay(capacity)
		require.NoError(t, err)
		require.NotNil(t, m)
	}
	m, err := NewMemoryReplay(-1)
	assert.Nil(t, m)
	assert.ErrorIs(t, err, ErrInvalid)
	assert.ErrorContains(t, err, "-1")
}

func TestMemoryReplay(t *testing.T) {
	now := instant
	clock := func() time.Time { return now }
	m := warmStore(1, clock)
	e := Entry{KeyID: "one", Nonce: nonce, Created: instant, Expires: instant.Add(30 * time.Second), RetainUntil: instant.Add(40 * time.Second)}
	require.NoError(t, m.Admit(t.Context(), e))
	other := e
	other.KeyID = "two"
	other.RetainUntil = instant.Add(time.Minute)
	assert.ErrorIs(t, m.Admit(t.Context(), other), ErrUnavailable)
	now = e.Expires
	assert.ErrorIs(t, m.Admit(t.Context(), e), ErrReplay)
	now = e.RetainUntil
	assert.ErrorIs(t, m.Admit(t.Context(), e), ErrInvalid)
	require.NoError(t, m.Admit(t.Context(), other))
	now = instant
	assert.ErrorIs(t, m.Admit(t.Context(), e), ErrUnavailable)

	restarted := newMemoryReplay(0, clock)
	now = instant.Add(6 * time.Second)
	assert.ErrorIs(t, restarted.Admit(t.Context(), e), ErrUnavailable)
	e.Created = instant.Add(5 * time.Second)
	assert.ErrorIs(t, restarted.Admit(t.Context(), e), ErrUnavailable)
	e.Created = now
	require.NoError(t, restarted.Admit(t.Context(), e))
}

func TestVerifyConcurrentReplay(t *testing.T) {
	checkConcurrentAdmission(t, verifier(), ErrReplay)
}

func TestVerifyRetentionRace(t *testing.T) {
	// Both copies finish verification in time. Advance the store's clock
	// under its lock so the second admission hits the retention deadline.
	v := verifier()
	v.Profile.BodyGrace = 10 * time.Second
	m := warmStore(1, func() time.Time { return instant })
	now := instant.Add(40*time.Second - 2*time.Nanosecond)
	m.now = func() time.Time {
		now = now.Add(time.Nanosecond)
		return now
	}
	v.Replay = m
	checkConcurrentAdmission(t, v, ErrInvalid)
}

func checkConcurrentAdmission(t *testing.T, v Verifier, rejection error) {
	t.Helper()
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make(chan error, 2)
	for range 2 {
		r := incoming(t)
		wg.Go(func() {
			<-start
			got, err := v.Verify(t.Context(), r)
			if err != nil {
				assert.Zero(t, got)
			}
			results <- err
		})
	}
	close(start)
	wg.Wait()
	assert.ElementsMatch(t, []error{nil, rejection}, []error{<-results, <-results})
}
