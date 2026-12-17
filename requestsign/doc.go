// Package requestsign signs and verifies HTTPS requests with a bounded
// [RFC 9421] HMAC-SHA256 profile.
//
// Both sides configure the same Profile. The single sig1 signature covers
// @method, @target-uri, content-digest (SHA-256), content-type and the
// configured headers in order. Each covered field must occur once, with
// an ASCII value free of surrounding whitespace. Signing supplies an empty
// value for absent fields. Request paths must be unescaped, with no percent
// signs, backslashes, double slashes or dot segments. Queries must contain no
// spaces, # or backslashes and must parse with url.ParseQuery; invalid targets
// return ErrInvalid. Cover headers that a transport may add, drop or rewrite,
// such as User-Agent or Accept-Encoding, only when explicitly set to a
// nonempty value; signing rejects these covered fields otherwise.
// Include Authorization and any application headers whose integrity matters.
// Trailers and content encodings are unsupported.
// Signature parameters are created, expires, nonce (24 random bytes in raw
// base64url), keyid and alg. Lifetime is a whole number of seconds up to 90.
// Headers and request target together are limited to 16 KiB.
//
// Use [Client] with a trusted HTTPS base and final transport. Retry by making
// a new request so each attempt gets its own nonce. Use an independent random
// secret per key ID. The application owns secret encoding and storage.
//
// Call [Verifier.Verify] before parsing the body or rewriting the request.
// Configure ExternalURL from trusted settings. For a public request to
// https://example.test/api/items, use https://example.test if the server
// receives /api/items, or https://example.test/api if a trusted proxy strips
// /api. If the proxy maps both /api and /api/ to /, sign /api/ or avoid an
// authenticated route at the bare prefix: the verifier reconstructs /api/.
// The proxy must preserve every covered field, including empty values;
// a missing covered field fails verification. Host and forwarding headers never
// supply the signed origin. Restrict access to that listener and enforce TLS
// at the public boundary. Set request
// deadlines and size limits appropriate to the application's memory budget.
//
// Only a successful Verify authenticates a key. Resolve permissions from that
// key's stored record. A signature alone grants no access. Share one [Replay]
// store across all verifiers accepting a key. [MemoryReplay] covers one
// process with a restart cutoff and rejects clock rollback while running.
// A [Verifier] and its [MemoryReplay] should read the same clock.
// Multiple replicas or clock rollback across restarts require a shared durable
// implementation that persists replay state and its clock high-water mark.
//
// [RFC 9421]: https://www.rfc-editor.org/rfc/rfc9421#section-2.5
package requestsign
