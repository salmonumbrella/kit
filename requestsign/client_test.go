package requestsign

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadKey(context.Context) (Key, error) { return fixtureKey(), nil }

func TestClientRoundTrip(t *testing.T) {
	v := verifier()
	v.Now = time.Now
	v.Replay = warmStore(0, time.Now)
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		got, err := v.Verify(r.Context(), r)
		if !assert.NoError(t, err) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		assert.Equal(t, "key-1", got.KeyID)
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		assert.Equal(t, "payload", string(body))
		assert.Equal(t, []string{""}, r.Header.Values("Authorization"))
		assert.Equal(t, []string{""}, r.Header.Values("Content-Type"))
		w.Header().Set("Location", "/v1/redirect")
		w.WriteHeader(http.StatusFound)
	}))
	v.ExternalURL = "https://" + server.Listener.Addr().String()
	server.StartTLS()
	t.Cleanup(server.Close)
	c, err := Client(server.Client(), server.URL+"/v1", v.Profile, loadKey)
	require.NoError(t, err)
	c.Timeout = 5 * time.Second
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+uri, strings.NewReader("payload"))
	require.NoError(t, err)
	resp, err := c.Do(r)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, http.StatusFound, resp.StatusCode)
	assert.EqualValues(t, 1, calls.Load())
	assert.Empty(t, r.Header.Get("Signature"))
	assert.NotNil(t, r.GetBody)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type trackedBody struct {
	io.Reader
	closed bool
}

func (b *trackedBody) Close() error { b.closed = true; return nil }

func TestClientPinning(t *testing.T) {
	for _, base := range []string{"http://localhost", origin + "?", origin + "#", origin + "?a=1", origin + "#frag",
		"https://user@example.test", origin + "/v1//", origin + "/./", origin + "/../", origin + "/%2F", origin + "/a\\b"} {
		_, err := Client(nil, base, Profile{}, loadKey)
		assert.ErrorIs(t, err, ErrInvalid, base)
	}
	next := roundTripFunc(func(*http.Request) (*http.Response, error) {
		assert.Fail(t, "request escaped confinement")
		return nil, ErrInvalid
	})
	tr, err := Transport(next, origin+"/v1", Profile{}, loadKey)
	require.NoError(t, err)
	for _, target := range []string{"http://example.test/v1", "https://other.test/v1", origin + ":444/v1",
		origin + "/v10", origin + "/v1/../other", origin + "/v1/%2e", origin + "/v1//other", origin + "/v1#frag", origin + "/v1"} {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		require.NoError(t, err)
		if target == origin+"/v1" {
			r.Host = "other.test"
		}
		body := &trackedBody{Reader: strings.NewReader("")}
		r.Body = body
		r.GetBody = func() (io.ReadCloser, error) { return http.NoBody, nil }
		resp, err := tr.RoundTrip(r)
		if resp != nil {
			_ = resp.Body.Close()
		}
		require.ErrorIs(t, err, ErrInvalid, target)
		assert.True(t, body.closed, target)
	}
}

func TestTransportAttempts(t *testing.T) {
	var inputs []string
	next := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		assert.Nil(t, r.GetBody)
		assert.NotNil(t, r.Body)
		assert.NotEqual(t, http.NoBody, r.Body)
		assert.Equal(t, "example.test", r.Host)
		assert.Equal(t, "example.test", r.URL.Host)
		inputs = append(inputs, r.Header.Get("Signature-Input"))
		_ = r.Body.Close()
		return nil, io.ErrUnexpectedEOF
	})
	tr, err := Transport(next, origin, Profile{}, loadKey)
	require.NoError(t, err)
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://EXAMPLE.test:443/", nil)
	require.NoError(t, err)
	for range 2 {
		resp, err := tr.RoundTrip(r)
		if resp != nil {
			_ = resp.Body.Close()
		}
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	}
	require.Len(t, inputs, 2)
	first, _, err := (Profile{}).parse(inputs[0])
	require.NoError(t, err)
	second, _, err := (Profile{}).parse(inputs[1])
	require.NoError(t, err)
	assert.NotEqual(t, first.Nonce, second.Nonce)
	assert.Empty(t, r.Header.Get("Signature"))
}
