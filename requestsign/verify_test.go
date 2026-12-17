package requestsign

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type replayFunc func(context.Context, Entry) error

func (f replayFunc) Admit(ctx context.Context, e Entry) error { return f(ctx, e) }

type readFunc func([]byte) (int, error)

func (f readFunc) Read(b []byte) (int, error) { return f(b) }

func TestVerifyRejectsTampering(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
	}{
		{"method", func(r *http.Request) { r.Method = http.MethodPut }},
		{"URI disagreement", func(r *http.Request) { r.URL.Path = "/other" }},
		{"absolute form", func(r *http.Request) { r.RequestURI = origin + uri }},
		{"query", func(r *http.Request) { r.URL.RawQuery = "a=%2F&z=2"; r.RequestURI = r.URL.RequestURI() }},
		{"path", func(r *http.Request) { r.URL.Path = "/other"; r.RequestURI = r.URL.RequestURI() }},
		{"type", func(r *http.Request) { r.Header.Set("Content-Type", "text/html") }},
		{"digest", func(r *http.Request) { r.Header.Set("Content-Digest", "sha-256=:AAAA:") }},
		{"extra field", func(r *http.Request) { r.Header.Set("Authorization", "Bearer other") }},
		{"missing field", func(r *http.Request) { r.Header.Del("Authorization") }},
		{"selector", func(r *http.Request) {
			r.Header.Set("Signature-Input", strings.Replace("sig1="+params, "key-1", "key-2", 1))
		}},
		{"MAC", func(r *http.Request) { r.Header.Set("Signature", strings.Replace(wireSignature, "waM", "waN", 1)) }},
		{"two members", func(r *http.Request) { r.Header.Set("Signature", wireSignature+", "+wireSignature) }},
		{"duplicate", func(r *http.Request) { r.Header.Add("Content-Type", "text/plain") }},
		{"case alias", func(r *http.Request) { r.Header["authorization"] = []string{"different"} }},
		{"line break", func(r *http.Request) { r.Header.Set("Authorization", "a\r\nb") }},
		{"size", func(r *http.Request) { r.Header.Set("X-Pad", strings.Repeat("x", maxHeaders)) }},
		{"encoding", func(r *http.Request) { r.Header.Set("Content-Encoding", "") }},
		{"trailers", func(r *http.Request) { r.Trailer = http.Header{"Trailer-Field": nil} }},
		{"trailer header", func(r *http.Request) { r.Header.Set("Trailer", "Other") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := incoming(t)
			tc.change(r)
			r.Body = io.NopCloser(readFunc(func([]byte) (int, error) {
				assert.Fail(t, "body read before header authentication")
				return 0, io.EOF
			}))
			got, err := verifier().Verify(t.Context(), r)
			require.ErrorIs(t, err, ErrInvalid)
			assert.Zero(t, got)
		})
	}
}

func TestVerifyExternalURL(t *testing.T) {
	r := incoming(t)
	r.Host = "untrusted.test"
	r.Header.Set("X-Forwarded-Host", "untrusted.test")
	r.Header.Set("Forwarded", "host=untrusted.test")
	v := verifier()
	v.ExternalURL = "https://untrusted.test"
	got, err := v.Verify(t.Context(), r)
	require.ErrorIs(t, err, ErrInvalid)
	assert.Zero(t, got)

	v.ExternalURL = "https://EXAMPLE.test:443/v1/"
	r.URL.Path = "/items"
	r.RequestURI = r.URL.RequestURI()
	got, err = v.Verify(t.Context(), r)
	require.NoError(t, err)
	assert.Equal(t, "key-1", got.KeyID)
}

func TestVerifyBodyBeforeAdmission(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
	}{
		{"length mismatch", func(r *http.Request) { r.ContentLength = 6 }},
		{"tamper", func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("changed")) }},
		{"oversize", func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("payload!")); r.ContentLength = -1 }},
		{"read error", func(r *http.Request) {
			r.Body = io.NopCloser(readFunc(func([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }))
		}},
		{"late trailer", func(r *http.Request) {
			body := r.Body
			r.Body = io.NopCloser(readFunc(func(b []byte) (int, error) {
				n, err := body.Read(b)
				if err == io.EOF {
					r.Trailer = http.Header{"X-Late": {"value"}}
				}
				return n, err
			}))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := incoming(t)
			tc.change(r)
			v := verifier()
			got, err := v.Verify(t.Context(), r)
			require.Error(t, err)
			assert.Zero(t, got)
			good := incoming(t)
			_, err = v.Verify(t.Context(), good)
			require.NoError(t, err)
			body, err := io.ReadAll(good.Body)
			require.NoError(t, err)
			assert.Equal(t, "payload", string(body))
			got, err = v.Verify(t.Context(), incoming(t))
			require.ErrorIs(t, err, ErrReplay)
			assert.Zero(t, got)
		})
	}
}

func TestVerifyKeyAndStore(t *testing.T) {
	for _, failure := range []string{"revoked", "rotated", "wrong ID", "replay store", "missing store", "missing keys", "canceled"} {
		t.Run(failure, func(t *testing.T) {
			v := verifier()
			calls := 0
			v.Keys = func(_ context.Context, id string) (Key, error) {
				calls++
				assert.Equal(t, "key-1", id)
				k := fixtureKey()
				if calls == 2 {
					switch failure {
					case "revoked":
						return Key{}, ErrInvalid
					case "rotated":
						k.Secret[0]++
					}
				}
				if failure == "wrong ID" {
					k.ID = "key-2"
				}
				return k, nil
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch failure {
			case "replay store":
				v.Replay = replayFunc(func(context.Context, Entry) error { return ErrUnavailable })
			case "missing store":
				v.Replay = nil
			case "missing keys":
				v.Keys = nil
			case "canceled":
				cancel()
			}
			got, err := v.Verify(ctx, incoming(t))
			require.Error(t, err)
			assert.Zero(t, got)
		})
	}
}

func TestVerifyKeyLookupErrors(t *testing.T) {
	for _, call := range []int{1, 2} {
		for _, invalid := range []bool{false, true} {
			v := verifier()
			cause := errors.New("key store failure")
			if invalid {
				cause = fmt.Errorf("revoked: %w", ErrInvalid)
			}
			calls := 0
			v.Keys = func(context.Context, string) (Key, error) {
				calls++
				if calls == call {
					return Key{}, cause
				}
				return fixtureKey(), nil
			}
			got, err := v.Verify(t.Context(), incoming(t))
			require.ErrorIs(t, err, cause)
			assert.Zero(t, got)
			if invalid {
				assert.ErrorIs(t, err, ErrInvalid)
				assert.NotErrorIs(t, err, ErrUnavailable)
			} else {
				assert.ErrorIs(t, err, ErrUnavailable)
			}
		}
	}
}

func TestVerifyWindow(t *testing.T) {
	const second = time.Second
	for _, tc := range []struct {
		name               string
		received, finished time.Duration
		accepted           bool
	}{
		{"skew", -5 * second, 0, true},
		{"future", -5*second - time.Nanosecond, 0, false},
		{"expiry", 30 * second, 30 * second, false},
		{"grace", 30*second - time.Nanosecond, 40*second - time.Nanosecond, true},
		{"retention", 0, 40 * second, false},
		{"past retention", 0, 41 * second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := verifier()
			v.Profile.BodyGrace = 10 * second
			now := instant.Add(tc.received)
			v.Now = func() time.Time { return now }
			r := incoming(t)
			body := r.Body
			r.Body = io.NopCloser(readFunc(func(b []byte) (int, error) {
				now = instant.Add(tc.finished)
				return body.Read(b)
			}))
			admitted := false
			v.Replay = replayFunc(func(_ context.Context, e Entry) error {
				assert.Equal(t, instant.Add(40*second), e.RetainUntil)
				admitted = true
				return nil
			})
			got, err := v.Verify(t.Context(), r)
			if tc.accepted {
				require.NoError(t, err)
				assert.Equal(t, "key-1", got.KeyID)
			} else {
				require.ErrorIs(t, err, ErrInvalid)
				assert.Zero(t, got)
			}
			assert.Equal(t, tc.accepted, admitted)
		})
	}
}

func TestVerifyAmbiguousTarget(t *testing.T) {
	for _, target := range []string{"/v1/%69tems", "/v1/../items", "/v1/./items", "/v1//items", "/v1/items?bad=%", "/v1/items?x=1;y=2"} {
		u, err := url.ParseRequestURI(target)
		require.NoError(t, err)
		r := incoming(t)
		r.URL, r.RequestURI = u, target
		assert.ErrorIs(t, fixtureProfile().checkRequest(r, false), ErrInvalid, target)
	}
}

func TestVerifyMissingCoveredEmptyField(t *testing.T) {
	out, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin, nil)
	require.NoError(t, err)
	require.NoError(t, Sign(t.Context(), out, Profile{}, fixtureKey(), instant))
	require.Equal(t, []string{""}, out.Header.Values("Content-Type"))

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	r.Header = out.Header.Clone()
	v := verifier()
	v.Profile = Profile{}
	got, err := v.Verify(t.Context(), r)
	require.NoError(t, err)
	assert.Equal(t, "key-1", got.KeyID)

	r.Header.Del("Content-Type")
	got, err = v.Verify(t.Context(), r)
	require.ErrorIs(t, err, ErrInvalid)
	assert.Zero(t, got)
}

func TestVerifyEmptyBody(t *testing.T) {
	out, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin, nil)
	require.NoError(t, err)
	require.NoError(t, Sign(t.Context(), out, Profile{}, fixtureKey(), instant))
	v := verifier()
	v.Profile = Profile{}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", strings.NewReader("x"))
	r.Header = out.Header
	r.ContentLength = -1
	got, err := v.Verify(t.Context(), r)
	require.ErrorIs(t, err, ErrInvalid)
	assert.Zero(t, got)
	r.Body = http.NoBody
	got, err = v.Verify(t.Context(), r)
	require.NoError(t, err)
	assert.Equal(t, "key-1", got.KeyID)
}
