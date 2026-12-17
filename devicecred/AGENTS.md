# Device credentials

- Persist only the SHA-256 digest of the exact presented bytes, prefix included.
  Compare fixed-size digests in constant time. Accept existing secret formats.
- Derive identity and scopes from verified records. A supplied ID adds a
  constraint. Request metadata and display names never confer authority.
- Rotate only the named credential in one store transaction. Retry with the
  same minted replacement. Never revive a revoked record or invalidate a
  newer replacement on retry. Devices sharing a subject remain independent.
- Return lookup failures other than ErrNotFound wrapped, not as unauthorized.
- Check the parent on every token use. Return only the token's scopes and
  reject tokens whose scopes exceed the parent's current grant.
- Reserve private files exclusively through safefileio. Never replace an entry
  or remove a substitute. Keep committed values round-trippable through
  secretref and refuse all credential-bearing redirects.
