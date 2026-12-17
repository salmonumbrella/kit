# Request signing invariants

- Keep the RFC 9421 signature base byte-exact. Preserve the received parameter
  order and check both directions against independent fixed vectors.
- Derive the public target from trusted configuration and the original request
  target. Never trust forwarded headers or a request-supplied identity.
- Reject covered User-Agent and Accept-Encoding fields that are missing or
  empty when signing; verification still requires every covered field.
- Return a stored key ID only after checking the MAC, bounded body, trailers,
  current key and atomic nonce admission. Both verifier and replay store must
  refuse admission at or after the end of retention.
- Keep client attempts pinned to HTTPS origin and path. Each attempt gets a
  new nonce. Never follow redirects or resend a signed request automatically.
- Keep authorization, key storage and durable replay implementations in apps.
