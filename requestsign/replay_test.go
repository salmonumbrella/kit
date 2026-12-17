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
	m, err := NewMemoryReplay(-1)
	assert.Nil(t, m)
	require.ErrorIs(t, err, ErrInvalid)
	require.ErrorContains(t, err, "-1")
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
	require.ErrorIs(t, m.Admit(t.Context(), other), ErrUnavailable)
	now = e.Expires
	require.ErrorIs(t, m.Admit(t.Context(), e), ErrReplay)
	now = e.RetainUntil
	require.ErrorIs(t, m.Admit(t.Context(), e), ErrInvalid)
	require.NoError(t, m.Admit(t.Context(), other))
	now = instant
	require.ErrorIs(t, m.Admit(t.Context(), e), ErrUnavailable)

	restarted := newMemoryReplay(0, clock)
	now = instant.Add(6 * time.Second)
	require.ErrorIs(t, restarted.Admit(t.Context(), e), ErrUnavailable)
	e = Entry{KeyID: "one", Nonce: nonce, Created: instant.Add(5 * time.Second), Expires: instant.Add(35 * time.Second), RetainUntil: instant.Add(45 * time.Second)}
	require.ErrorIs(t, restarted.Admit(t.Context(), e), ErrUnavailable)
	e.Created = now
	e.Expires = now.Add(30 * time.Second)
	e.RetainUntil = now.Add(40 * time.Second)
	require.NoError(t, restarted.Admit(t.Context(), e))
}

func TestVerifyConcurrentReplay(t *testing.T) {
	v := verifier()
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
	assert.ElementsMatch(t, []error{nil, ErrReplay}, []error{<-results, <-results})
}
