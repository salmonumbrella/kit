package requestsign

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	maxHeaders = 16 << 10
	skew       = 5 * time.Second
)

var (
	// ErrInvalid reports an invalid request, key, signature or admission time.
	ErrInvalid = errors.New("requestsign: invalid request signature")
	// ErrReplay reports a previously admitted key and nonce.
	ErrReplay = errors.New("requestsign: repeated nonce")
	// ErrUnavailable reports unavailable key or replay state.
	ErrUnavailable = errors.New("requestsign: verification unavailable")

	keyID      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	nonceValue = regexp.MustCompile(`^"[A-Za-z0-9_-]{32}"$`)
	token      = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
	fieldValue = regexp.MustCompile(`^[\t -~]*$`)
)

// Key binds a public lookup ID to an independent random HMAC secret.
type Key struct {
	ID     string
	Secret []byte
}

// Validate checks the ID alphabet and minimum secret length.
func (k Key) Validate() error {
	if !keyID.MatchString(k.ID) || len(k.Secret) < 64 {
		return fmt.Errorf("%w: expected a safe key ID and at least 64 secret bytes", ErrInvalid)
	}
	return nil
}

// Profile must agree at both ends. Headers lists extra singleton fields in
// signing order. Lifetime defaults to 30 seconds. BodyGrace extends admission
// and nonce retention after expiry only for requests received while fresh.
// MaxBodyBytes limits the body buffered by Verify. Zero permits only empty bodies.
type Profile struct {
	Headers      []string
	Lifetime     time.Duration
	BodyGrace    time.Duration
	MaxBodyBytes int64
}

func (p Profile) lifetime() time.Duration {
	if p.Lifetime == 0 {
		return 30 * time.Second
	}
	return p.Lifetime
}

// Validate rejects ambiguous components and unusable limits.
func (p Profile) Validate() error {
	if p.Lifetime < 0 || p.Lifetime > 90*time.Second || p.Lifetime%time.Second != 0 ||
		p.BodyGrace < 0 || p.MaxBodyBytes < 0 || p.MaxBodyBytes == math.MaxInt64 {
		return fmt.Errorf("%w: invalid profile limits", ErrInvalid)
	}
	seen := map[string]bool{
		"Content-Type": true, "Content-Digest": true, "Signature": true, "Signature-Input": true,
		"Host": true, "Trailer": true, "Content-Encoding": true, "Transfer-Encoding": true, "Content-Length": true,
	}
	for _, name := range p.Headers {
		name = http.CanonicalHeaderKey(name)
		if !token.MatchString(name) || seen[name] {
			return fmt.Errorf("%w: invalid or duplicate covered header", ErrInvalid)
		}
		seen[name] = true
	}
	return nil
}

func (p Profile) fields() []string {
	return append([]string{"content-digest", "content-type"}, p.Headers...)
}

func (p Profile) components() string {
	var b strings.Builder
	b.WriteString(`("@method" "@target-uri"`)
	for _, name := range p.fields() {
		fmt.Fprintf(&b, ` "%s"`, strings.ToLower(name))
	}
	b.WriteByte(')')
	return b.String()
}

// Preserve the transmitted parameter order, excluding the dictionary label.
// Every accepted value is already in canonical Structured Fields syntax.
func (p Profile) parse(input string) (Entry, string, error) {
	params, ok := strings.CutPrefix(input, "sig1=")
	parts := strings.SplitN(params, ";", 7)
	if !ok || len(parts) != 6 || parts[0] != p.components() {
		return Entry{}, "", ErrInvalid
	}
	values := make(map[string]string, 5)
	for _, part := range parts[1:] {
		name, value, _ := strings.Cut(part, "=")
		values[name] = value
	}
	// All five named values are mandatory, leaving no room for repeats or extras.
	id := strings.Trim(values["keyid"], `"`)
	if !keyID.MatchString(id) || values["keyid"] != `"`+id+`"` ||
		!nonceValue.MatchString(values["nonce"]) || values["alg"] != `"hmac-sha256"` {
		return Entry{}, "", ErrInvalid
	}
	created, ok := timestamp(values["created"])
	expires, valid := timestamp(values["expires"])
	if !ok || !valid || !expires.Equal(created.Add(p.lifetime())) {
		return Entry{}, "", ErrInvalid
	}
	return Entry{
		KeyID: id, Nonce: values["nonce"][1:33], Created: created, Expires: expires,
		RetainUntil: expires.Add(p.BodyGrace),
	}, params, nil
}

func timestamp(s string) (time.Time, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	return time.Unix(n, 0).UTC(), err == nil && len(s) <= 15 && n >= 0 && s == strconv.FormatInt(n, 10)
}

func (p Profile) signatureBase(r *http.Request, target, params string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\"@method\": %s\n\"@target-uri\": %s\n", r.Method, target)
	for _, name := range p.fields() {
		fmt.Fprintf(&b, "\"%s\": %s\n", strings.ToLower(name), r.Header.Get(name))
	}
	b.WriteString(`"@signature-params": `)
	b.WriteString(params)
	return b.String()
}

// Compare the complete canonical field with hmac.Equal so alternate encodings,
// extra dictionary members and incorrect MACs all fail the same check.
func signature(secret []byte, base string) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(base))
	return "sig1=:" + base64.StdEncoding.EncodeToString(mac.Sum(nil)) + ":"
}
