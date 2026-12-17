package requestsign

import (
	"bytes"
	"context"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	origin        = "https://example.test"
	uri           = "/v1/items?z=2&a=%2F"
	nonce         = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYX"
	components    = `("@method" "@target-uri" "content-digest" "content-type" "authorization")`
	params        = components + `;created=1700000000;expires=1700000030;nonce="` + nonce + `";keyid="key-1";alg="hmac-sha256"`
	contentDigest = "sha-256=:I59Z7VXnN8dxR89VrQwbAwttfudIp0JpUvm4UtWpNeU=:"
	wireSignature = "sig1=:waMbO7RhXa/ZqEFKrWx9Q2JmIDB1FMftn+Mvxb9mbA4=:"
)

var instant = time.Unix(1700000000, 0).UTC()

func fixtureKey() Key {
	secret := make([]byte, 64)
	for i := range secret {
		secret[i] = byte(i)
	}
	return Key{ID: "key-1", Secret: secret}
}

func fixtureProfile() Profile {
	return Profile{Headers: []string{"Authorization"}, MaxBodyBytes: 7}
}

func incoming(t *testing.T) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, uri, strings.NewReader("payload"))
	r.Header.Set("Content-Type", "text/plain")
	r.Header.Set("Authorization", "Bearer fixture")
	r.Header.Set("Content-Digest", contentDigest)
	r.Header.Set("Signature-Input", "sig1="+params)
	r.Header.Set("Signature", wireSignature)
	return r
}

func verifier() Verifier {
	return Verifier{
		ExternalURL: origin, Profile: fixtureProfile(),
		Keys:   func(context.Context, string) (Key, error) { return fixtureKey(), nil },
		Replay: warmStore(0, func() time.Time { return instant }),
		Now:    func() time.Time { return instant },
	}
}

func TestSignatureVector(t *testing.T) {
	// Independent Python hmac.digest(bytes(range(64)), base.encode(), "sha256")
	// over these literal RFC 9421 lines, with no final newline.
	const base = `"@method": POST
"@target-uri": https://example.test/v1/items?z=2&a=%2F
"content-digest": sha-256=:I59Z7VXnN8dxR89VrQwbAwttfudIp0JpUvm4UtWpNeU=:
"content-type": text/plain
"authorization": Bearer fixture
"@signature-params": ` + params
	r := incoming(t)
	p := fixtureProfile()
	assert.Equal(t, base, p.signatureBase(r, origin+uri, params))
	r.Header.Del("Signature")
	r.Header.Del("Signature-Input")
	require.NoError(t, p.sign(r, fixtureKey(), origin+uri, contentDigest, nonce, instant))
	assert.Equal(t, "sig1="+params, r.Header.Get("Signature-Input"))
	assert.Equal(t, wireSignature, r.Header.Get("Signature"))

	for _, tc := range []struct{ input, sig string }{
		{params, wireSignature},
		{
			strings.Replace(params, `keyid="key-1";alg="hmac-sha256"`, `alg="hmac-sha256";keyid="key-1"`, 1),
			"sig1=:YynktCInwweIrI1Rvs1kPsa/n6fvAFwnEza0qhWSKvI=:",
		},
	} {
		r := incoming(t)
		r.Header.Set("Signature-Input", "sig1="+tc.input)
		r.Header.Set("Signature", tc.sig)
		got, err := verifier().Verify(t.Context(), r)
		require.NoError(t, err)
		assert.Equal(t, "key-1", got.KeyID)
	}
}

func TestSignatureInput(t *testing.T) {
	for _, tc := range []struct{ old, replacement string }{
		{"sig1=", "sig2="},
		{"@method", "@path"},
		{"authorization", "extra"},
		{";expires=", ";created="},
		{";expires=", ";other="},
		{"1700000000", "01700000000"},
		{"1700000000", "+1700000000"},
		{"1700000030", "1700000091"},
		{nonce, nonce[1:]},
		{nonce, nonce[1:] + "/"},
		{"key-1", "key 1"},
		{"key-1", strings.Repeat("k", 129)},
		{"hmac-sha256", "rsa-sha256"},
		{";alg=", "; alg="},
		{";alg=", ";unknown=?1;alg="},
		{`"hmac-sha256"`, `"hmac-sha256", sig2=()`},
	} {
		input := strings.Replace("sig1="+params, tc.old, tc.replacement, 1)
		_, _, err := fixtureProfile().parse(input)
		require.ErrorIs(t, err, ErrInvalid, input)
	}
	longTimes := strings.Replace("sig1="+params, "1700000000", "1000000000000000", 1)
	longTimes = strings.Replace(longTimes, "1700000030", "1000000000000030", 1)
	_, _, err := fixtureProfile().parse(longTimes)
	require.ErrorIs(t, err, ErrInvalid)
}

func TestProfileLimits(t *testing.T) {
	require.NoError(t, Profile{Lifetime: 90 * time.Second}.Validate())
	for _, p := range []Profile{
		{Lifetime: 91 * time.Second},
		{Lifetime: -time.Second},
		{Lifetime: time.Millisecond},
		{MaxBodyBytes: -1},
		{MaxBodyBytes: math.MaxInt64},
		{BodyGrace: -time.Second},
		{Headers: []string{"Foo", "foo"}},
		{Headers: []string{"signature-input"}},
		{Headers: []string{"Content-Type"}},
		{Headers: []string{"@method"}},
		{Headers: []string{"bad header"}},
		{Headers: []string{"host"}},
	} {
		require.ErrorIs(t, p.Validate(), ErrInvalid)
	}
	require.ErrorIs(t, Key{ID: "a", Secret: make([]byte, 63)}.Validate(), ErrInvalid)
	require.ErrorIs(t, Key{ID: "a/b", Secret: make([]byte, 64)}.Validate(), ErrInvalid)
}

func TestSignBodyAndDuplicateHeader(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
	}{
		{"not repeatable", func(r *http.Request) { r.GetBody = nil }},
		{"too large", func(r *http.Request) { r.ContentLength = 8 }},
		{"unknown length", func(r *http.Request) {
			r.ContentLength = -1
			r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("payload!")), nil }
		}},
		{"reopen error", func(r *http.Request) { r.GetBody = func() (io.ReadCloser, error) { return nil, io.ErrUnexpectedEOF } }},
		{"duplicate", func(r *http.Request) { r.Header["Authorization"] = []string{"first", "second"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+uri, bytes.NewBufferString("payload"))
			require.NoError(t, err)
			tc.change(r)
			want := ErrInvalid
			if tc.name == "reopen error" {
				want = io.ErrUnexpectedEOF
			}
			require.ErrorIs(t, Sign(t.Context(), r, fixtureProfile(), fixtureKey(), instant), want)
			assert.Empty(t, r.Header.Get("Signature"))
		})
	}
}

func TestSignTransportManagedCoveredHeaders(t *testing.T) {
	for _, name := range []string{"User-Agent", "Accept-Encoding"} {
		for _, value := range []string{"missing", "empty", "explicit"} {
			t.Run(name+"/"+value, func(t *testing.T) {
				p := Profile{Headers: []string{strings.ToLower(name)}}
				r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin+"/", nil)
				require.NoError(t, err)
				if value != "missing" {
					header := ""
					if value == "explicit" {
						header = "fixture"
					}
					r.Header.Set(name, header)
				}
				err = Sign(t.Context(), r, p, fixtureKey(), instant)
				if value != "explicit" {
					require.ErrorIs(t, err, ErrInvalid)
					assert.Empty(t, r.Header.Get("Signature"))
					return
				}
				require.NoError(t, err)
				in := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				in.Header = r.Header.Clone()
				v := verifier()
				v.Profile = p
				_, err = v.Verify(t.Context(), in)
				require.NoError(t, err)
			})
		}
	}
}
