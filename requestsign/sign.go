package requestsign

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func validPath(u *url.URL) bool {
	path := u.EscapedPath()
	if u.Opaque != "" || u.User != nil || u.Fragment != "" || u.RawFragment != "" ||
		strings.ContainsAny(path, "%\\") || strings.Contains(path, "//") {
		return false
	}
	for segment := range strings.SplitSeq(path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func (p Profile) checkRequest(r *http.Request, signing bool) error {
	u := r.URL
	if u == nil || !validPath(u) ||
		strings.ContainsAny(u.RawQuery, "# \t\\") || !fieldValue.MatchString(u.RawQuery) ||
		!token.MatchString(r.Method) || r.Method == http.MethodConnect ||
		len(r.Trailer) != 0 || r.ContentLength > p.MaxBodyBytes ||
		r.ContentLength > 0 && (r.Body == nil || r.Body == http.NoBody) {
		return ErrInvalid
	}
	target := u.RequestURI()
	if !strings.HasPrefix(target, "/") || len(target) > maxHeaders {
		return ErrInvalid
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		return ErrInvalid
	}
	size := len(r.Method) + len(target) + len(r.Host)
	for name, values := range r.Header {
		if name != http.CanonicalHeaderKey(name) || name == "Content-Encoding" || name == "Trailer" {
			return ErrInvalid
		}
		for _, v := range values {
			size += len(name) + len(v) + 4
		}
	}
	if size > maxHeaders {
		return ErrInvalid
	}
	for _, name := range append(p.fields(), "Signature-Input", "Signature") {
		values := r.Header.Values(name)
		if signing && len(values) == 0 {
			continue
		}
		if len(values) != 1 || !fieldValue.MatchString(values[0]) || strings.Trim(values[0], " \t") != values[0] {
			return ErrInvalid
		}
	}
	return nil
}

// Sign signs a trusted outgoing HTTPS request in place. Use Client for
// destination pinning and redirect and retry protection. A nonempty body
// requires GetBody and is hashed without consuming the outgoing stream.
func Sign(ctx context.Context, r *http.Request, p Profile, k Key, now time.Time) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if err := k.Validate(); err != nil {
		return err
	}
	if p.checkRequest(r, true) != nil || r.URL.Scheme != "https" || r.RequestURI != "" ||
		r.Host != "" && r.Host != r.URL.Host || strings.Contains(r.URL.Host, "/") {
		return ErrInvalid
	}
	base, err := endpoint("https://" + r.URL.Host)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var body io.ReadCloser
	if r.Body != nil && r.Body != http.NoBody {
		if r.GetBody == nil {
			return fmt.Errorf("%w: signing requires GetBody", ErrInvalid)
		}
		body, err = r.GetBody()
		if err != nil {
			return fmt.Errorf("requestsign: reopen body: %w", err)
		}
		if body == nil {
			return ErrInvalid
		}
		defer func() { _ = body.Close() }()
	}
	digest, err := p.digest(ctx, body, io.Discard)
	if err != nil {
		return err
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	r.Host, r.URL.Host = base.Host, base.Host
	return p.sign(r, k, base.String()+r.URL.RequestURI(), digest, base64.RawURLEncoding.EncodeToString(nonce[:]), now)
}

func (p Profile) sign(r *http.Request, k Key, target, digest, nonce string, now time.Time) error {
	params := fmt.Sprintf(`%s;created=%d;expires=%d;nonce="%s";keyid="%s";alg="hmac-sha256"`,
		p.components(), now.Unix(), now.Add(p.lifetime()).Unix(), nonce, k.ID)
	if _, _, err := p.parse("sig1=" + params); err != nil {
		return err
	}
	if r.Header == nil {
		r.Header = make(http.Header)
	}
	for _, name := range p.fields() {
		canonical := http.CanonicalHeaderKey(name)
		if (canonical == "User-Agent" || canonical == "Accept-Encoding") && r.Header.Get(name) == "" {
			return fmt.Errorf("%w: covered %s must be nonempty", ErrInvalid, canonical)
		}
		if len(r.Header.Values(name)) == 0 {
			r.Header.Set(name, "")
		}
	}
	r.Header.Set("Content-Digest", digest)
	r.Header.Set("Signature-Input", "sig1="+params)
	r.Header.Set("Signature", signature(k.Secret, p.signatureBase(r, target, params)))
	return p.checkRequest(r, false)
}

func (p Profile) digest(ctx context.Context, body io.Reader, dst io.Writer) (string, error) {
	h := sha256.New()
	if body != nil {
		reader := &bodyReader{ctx, io.LimitReader(body, p.MaxBodyBytes+1)}
		n, err := io.Copy(io.MultiWriter(h, dst), reader)
		if err != nil {
			return "", fmt.Errorf("requestsign: read body: %w", err)
		}
		if n > p.MaxBodyBytes {
			return "", ErrInvalid
		}
	}
	return "sha-256=:" + base64.StdEncoding.EncodeToString(h.Sum(nil)) + ":", ctx.Err()
}

type bodyReader struct {
	ctx context.Context
	src io.Reader
}

func (b *bodyReader) Read(buf []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	return b.src.Read(buf)
}
