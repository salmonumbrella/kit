package devicecred_test

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.kenn.io/kit/devicecred"
)

func TestNoRedirect(t *testing.T) {
	var followed atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		followed.Store(true)
	}))
	t.Cleanup(target.Close)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/target", http.StatusTemporaryRedirect)
		case "/cross":
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
		default:
			followed.Store(true)
		}
	}))
	t.Cleanup(origin.Close)

	var called bool
	original := origin.Client()
	original.Timeout = 5 * time.Second
	original.CheckRedirect = func(*http.Request, []*http.Request) error {
		called = true
		return nil
	}
	client := devicecred.NoRedirect(original)
	assert.Equal(t, original.Timeout, client.Timeout)
	for _, path := range []string{"/same", "/cross"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin.URL+path, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer fixture")
		resp, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		assert.Equal(t, http.StatusTemporaryRedirect, resp.StatusCode)
	}
	assert.False(t, followed.Load())
	assert.False(t, called)
	require.NoError(t, original.CheckRedirect(nil, nil))
	assert.True(t, called)
}

func TestNoRedirectNilClient(t *testing.T) {
	client := devicecred.NoRedirect(nil)
	require.Equal(t, 30*time.Second, client.Timeout)
	require.ErrorIs(t, client.CheckRedirect(nil, nil), http.ErrUseLastResponse)
}
