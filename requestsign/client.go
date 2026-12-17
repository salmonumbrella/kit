package requestsign

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.kenn.io/kit/endpointpolicy"
)

func endpoint(raw string) (*url.URL, error) {
	_, authorityPath, _ := strings.Cut(raw, "://")
	if strings.ContainsAny(raw, "?#%\\") || strings.Contains(authorityPath, "//") {
		return nil, ErrInvalid
	}
	canonical, err := endpointpolicy.CanonicalEndpoint(raw, false, "")
	if err != nil || !strings.HasPrefix(canonical, "https://") {
		return nil, fmt.Errorf("%w: expected an HTTPS base with an optional path prefix", ErrInvalid)
	}
	u, err := url.Parse(canonical)
	if err != nil || !validPath(u) || !fieldValue.MatchString(u.Host) {
		return nil, ErrInvalid
	}
	return u, nil
}

// Client copies c, signs each attempt and refuses all redirects. A redirect
// returns the original response with its body open. Configure timeouts on c
// or set a deadline on each request.
func Client(c *http.Client, base string, p Profile, key func(context.Context) (Key, error)) (*http.Client, error) {
	if c == nil {
		c = &http.Client{}
	}
	t, err := Transport(c.Transport, base, p, key)
	if err != nil {
		return nil, err
	}
	client := *c
	client.Transport = t
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client, nil
}

// Transport signs only requests within base. Wrap the final sending transport
// so nothing downstream retries or rewrites a signed request. Prefer Client
// to also prevent same-origin redirects.
func Transport(next http.RoundTripper, base string, p Profile, key func(context.Context) (Key, error)) (http.RoundTripper, error) {
	u, err := endpoint(base)
	if err != nil {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if key == nil {
		return nil, ErrUnavailable
	}
	if next == nil {
		next = http.DefaultTransport
	}
	p.Headers = slices.Clone(p.Headers)
	return &transport{next, u, p, key}, nil
}

type transport struct {
	next    http.RoundTripper
	base    *url.URL
	profile Profile
	key     func(context.Context) (Key, error)
}

func (t *transport) RoundTrip(r *http.Request) (*http.Response, error) {
	sent := false
	defer func() {
		if !sent && r.Body != nil {
			_ = r.Body.Close()
		}
	}()
	u := r.URL
	if u == nil || u.Scheme != "https" || !validPath(u) || r.Host != "" && r.Host != u.Host ||
		!fieldValue.MatchString(u.Host) ||
		u.Path != t.base.Path && !strings.HasPrefix(u.Path, t.base.Path+"/") {
		return nil, ErrInvalid
	}
	host := strings.ToLower(u.Host)
	if host != t.base.Host && (t.base.Port() != "" || host != t.base.Host+":443") {
		return nil, ErrInvalid
	}
	k, err := t.key(r.Context())
	if err != nil {
		return nil, err
	}
	clone := r.Clone(r.Context())
	clone.Host, clone.URL.Host = t.base.Host, t.base.Host
	if err := Sign(r.Context(), clone, t.profile, k, time.Now()); err != nil {
		return nil, err
	}
	// net/http treats nil and NoBody as replayable even without GetBody.
	clone.GetBody = nil
	if clone.Body == nil || clone.Body == http.NoBody {
		clone.Body = io.NopCloser(bytes.NewReader(nil))
	}
	sent = true
	return t.next.RoundTrip(clone)
}
