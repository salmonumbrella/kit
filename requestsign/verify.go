package requestsign

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Verifier checks incoming requests for one configured HTTPS endpoint.
// ExternalURL includes any prefix stripped by a trusted reverse proxy.
// Keys must look up an active key by its exact ID. The lookup argument is
// untrusted. Return ErrInvalid for an unknown or revoked key.
// Now defaults to time.Now. Share Replay across all requests for the keys.
type Verifier struct {
	ExternalURL string
	Profile     Profile
	Keys        func(context.Context, string) (Key, error)
	Replay      Replay
	Now         func() time.Time
}

// Verified identifies the stored key that authenticated the complete request.
type Verified struct {
	KeyID string
}

// Verify checks the signature before reading the body, rechecks the active
// key after reading it, and atomically consumes the nonce. Only success
// returns an identity and replaces r.Body with the verified bytes.
func (v Verifier) Verify(ctx context.Context, r *http.Request) (Verified, error) {
	if v.Keys == nil || v.Replay == nil {
		return Verified{}, ErrUnavailable
	}
	if v.Now == nil {
		v.Now = time.Now
	}
	received := v.Now()
	p := v.Profile
	if err := p.Validate(); err != nil {
		return Verified{}, err
	}
	base, err := endpoint(v.ExternalURL)
	if err != nil {
		return Verified{}, err
	}
	if p.checkRequest(r, false) != nil || r.URL.IsAbs() || r.URL.Host != "" || r.RequestURI != r.URL.RequestURI() {
		return Verified{}, ErrInvalid
	}
	entry, params, err := p.parse(r.Header.Get("Signature-Input"))
	if err != nil || entry.Created.After(received.Add(skew)) || !received.Before(entry.Expires) {
		return Verified{}, ErrInvalid
	}
	k, err := v.lookup(ctx, entry.KeyID)
	if err != nil {
		return Verified{}, err
	}
	want := signature(k.Secret, p.signatureBase(r, base.String()+r.RequestURI, params))
	if !hmac.Equal([]byte(want), []byte(r.Header.Get("Signature"))) {
		return Verified{}, ErrInvalid
	}
	original := sha256.Sum256(k.Secret)
	signedDigest := r.Header.Get("Content-Digest")
	var body bytes.Buffer
	digest, err := p.digest(ctx, r.Body, &body)
	if err != nil {
		return Verified{}, err
	}
	// net/http may populate previously unannounced trailers only at EOF.
	if len(r.Trailer) != 0 || digest != signedDigest ||
		r.ContentLength >= 0 && r.ContentLength != int64(body.Len()) {
		return Verified{}, ErrInvalid
	}
	current, err := v.lookup(ctx, k.ID)
	if err != nil {
		return Verified{}, err
	}
	active := sha256.Sum256(current.Secret)
	if !hmac.Equal(original[:], active[:]) || !v.Now().Before(entry.RetainUntil) {
		return Verified{}, ErrInvalid
	}
	if err := v.Replay.Admit(ctx, entry); err != nil {
		return Verified{}, err
	}
	if r.Body != nil {
		_ = r.Body.Close()
	}
	r.Body = io.NopCloser(&body)
	return Verified{KeyID: current.ID}, nil
}

func (v Verifier) lookup(ctx context.Context, id string) (Key, error) {
	if err := ctx.Err(); err != nil {
		return Key{}, err
	}
	k, err := v.Keys(ctx, id)
	if err != nil {
		if errors.Is(err, ErrInvalid) {
			return Key{}, err
		}
		return Key{}, fmt.Errorf("%w: look up key: %w", ErrUnavailable, err)
	}
	if k.ID != id || k.Validate() != nil {
		return Key{}, ErrInvalid
	}
	return k, nil
}
