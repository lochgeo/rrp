# Verified-token cache

rrp implements gorp's opt-in verified-token cache with the same safeguards and the same default: **off**. Full compact-JWS verification on every authenticated request remains the default behaviour; enabling `token.verified_cache` trades a bounded key-rotation/revocation lag for skipping signature re-verification of token-reusing workloads.

## Semantics

- **Key:** SHA-256 of the compact token (never the raw token), scoped by issuer and a fingerprint of the verification policy (per-issuer audiences/effective algorithms, clock skew, max lifetime, token size limit, RSA floor, extra-claims mapping). A policy change can never serve entries admitted under the old policy — and a hot reload builds a fresh verifier with an empty cache anyway.
- **Admission:** successful verifications only. Invalid, expired, weak-key, or otherwise rejected tokens always go through full verification and are never cached.
- **TTL:** `min(configured cap (default 30s), exp + clock_skew − now)`; entries at/after their deadline are not served (the caller falls through to full verification, which stays authoritative at the boundary). No sliding renewal.
- **Staleness gate:** hits are served only while the issuer's JWKS is usable (within `max_key_age` when configured), so the cache cannot extend trust beyond the existing fail-closed bound.
- **Bounds:** hard entry cap (default 10,000) and byte cap (default 16 MiB) with LRU eviction; an entry larger than the byte cap is never admitted. Expired entries are removed lazily on access and count against the caps until then, so memory stays bounded under a valid-token flood.
- **Per-request policy still applies:** route-level `allowed_issuers` / `allowed_audiences` / `required_scopes` checks run on the cached identity for every request.
- **Visibility:** hit/miss/eviction counters only (`gorp_verified_token_cache_*` metrics and `/admin/status` counts) — never token hashes or identity values.

## When it helps

Cache hit fraction for a client reusing one token at rate `r` requests/second with cap `C` seconds is approximately `h = 1 − 1/(r × C)` (with `C` clamped to remaining token validity). Service-to-service clients reusing a 5-minute token at 1–10 req/s therefore hit at ~96–99% with a 30s cap; one-shot tokens (a new token per request) never hit. Invalid/expired-token floods also always pay full verification — admission limits and rate limiting are the controls there, not the cache.

Whether the saving matters for your deployment depends on verification's share of per-request CPU at your algorithm mix — gorp's evaluation (same cache design) measured verification at roughly 16–27% of total per-request CPU in its lab, with absolute savings bounded by that share. Measure with the cache off and on (`gorp_verified_token_cache_hits_total` vs verified requests) before leaving it enabled.

## Configuration

```yaml
token:
  verified_cache:
    enabled: true
    max_entries: 10000   # 0 = default
    max_bytes: 16777216  # 0 = default (16 MiB)
    ttl: 30s             # 0 = default; clamped to token expiry
```

Environment equivalents: `GORP_TOKEN_VERIFIED_CACHE_ENABLED`, `GORP_TOKEN_VERIFIED_CACHE_MAX_ENTRIES`, `GORP_TOKEN_VERIFIED_CACHE_MAX_BYTES`, `GORP_TOKEN_VERIFIED_CACHE_TTL` (or the `RRP_` prefixed names).

## Security analysis (summary)

Caching changes two guarantees, bounded by configuration: a revoked/rotated key's tokens may keep verifying until the entry expires (at most `min(ttl, remaining token validity)`), and cache-memory bounds must hold under adversarial valid-token floods (hard caps above; entry size is estimated conservatively from bounded identity fields). The full evaluation that motivated the default-off design lives in the Go implementation's documentation: [gorp verified-token cache evaluation](https://github.com/lochgeo/gorp/blob/main/docs/verified-token-cache-evaluation.md).
