# Differences from gorp

rrp is a feature-compatible port of [gorp](https://github.com/lochgeo/gorp): same YAML configuration, endpoints, error `reason`s, metric names, and header rules, verified against gorp-lab (54/54 e2e checks) and gorp's jose interop vectors (9 positive, 8 negative). This page records where rrp diverges anyway — mostly consequences of the Rust/hyper substrate rather than deliberate behaviour changes. Items already listed under [Known deviations](https://github.com/lochgeo/rrp#known-deviations-from-gorp) in the repository README are repeated here for completeness; everything else was identified by comparing the two implementations (source inspection, plus the lab measurements in [Performance and sizing](performance.md)).

## Documented deviations

- **pprof:** `/debug/pprof/*` is loopback-gated but returns `404` when `admin.pprof_enabled` is true — Go-style profiles are not ported. With pprof disabled (default) both return 404.
- **Upstream HTTP/2:** rrp's upstream client speaks HTTP/1.1 to `http://` upstreams and HTTP/1.1-over-TLS to `https://` upstreams; it does not negotiate HTTP/2 to https upstreams the way Go's transport does. Ingress h2c prior knowledge works when `server.http2_enabled` is set.
- **Runtime metrics:** only the `gorp_*` application series are emitted; there are no Go/process collector series.
- **Pool knobs:** `max_idle_conns_per_host` and a 90s idle timeout are applied to hyper's pool; total `max_idle_conns` and `max_conns_per_host` are parsed, validated, and part of the transport-cache key, but hyper's pool has no direct knob for them.
- **`server.idle_timeout`** is validated but not enforced (hyper's auto connection builder exposes no idle-timeout knob).

## Network environment

These matter most operationally:

- **TLS roots.** rrp verifies HTTPS (JWKS and upstreams) against bundled Mozilla WebPKI roots. Gorp uses the OS certificate store (and respects `SSL_CERT_FILE`/`SSL_CERT_DIR`). A private/internal CA installed in the OS store works with gorp but fails in rrp today; public-CA endpoints work in both.
- **Proxy environment variables.** Gorp's transports clone `http.DefaultTransport`, so `HTTP_PROXY`/`HTTPS_PROXY` are honoured for both JWKS fetches and upstream requests. rrp's hyper connector dials directly and ignores proxy environment variables entirely — relevant in corporate egress setups.
- **JWKS fetch timeout scope.** In gorp the per-issuer `refresh_timeout` context covers redirects and body reading. In rrp the timeout wraps each request hop up to response headers; body streaming afterwards is not deadline-bound. A slow-trickling JWKS endpoint can therefore hold a refresh longer than `refresh_timeout` — request-path lookups are unaffected (unknown-`kid` refresh uses try-lock and fails fast), but background rotation for that issuer stalls until the body completes or the connection drops.

## HTTP/protocol edges (hyper vs `net/http`)

- **Header count cap.** rrp sets hyper's `max_headers(1000)` on ingress listeners; a request with more than 1,000 headers is rejected regardless of total size. Gorp imposes no count cap beyond `max_header_bytes`.
- **Header casing on the wire.** Hyper serialises header names lowercase; Go writes canonical MIME casing (`Content-Type`, `X-Request-Id`). Semantics are identical (names are case-insensitive); raw captures differ.
- **Automatic gzip.** Go's transport adds `Accept-Encoding: gzip` when the client sent none (and certain conditions hold) and transparently decompresses such responses. Hyper does neither: rrp forwards the client's headers as filtered and passes upstream response bytes through unchanged.
- **Informational (1xx) responses.** Go's `ReverseProxy` forwards upstream 1xx responses (e.g. `103 Early\u00a0Hints`) to the client via its `Got1xxResponse` hook. Hyper's client handles most 1xx internally; rrp does not forward them.
- **Protocol-error responses.** Malformed requests (bad framing, oversized header blocks, slowloris trips at the hyper layer) get hyper-generated `400`/`431` responses and connection teardown, not Go `net/http`'s generated text bodies.
- **Transport-cache eviction on reload.** Go closes evicted transports' idle connections immediately (`CloseIdleConnections`). Rrp drops its pool reference, so pooled connections close only when the last in-flight request using that client finishes.
- **Panic behaviour.** `net/http` recovers handler panics per connection (logs and closes). A panic in rrp's request handling aborts that Tokio connection task — the connection is dropped without a response.

## Key/JWK handling edges

- **`x5c`/`x5t` validation.** go-jose parses the `x5c` certificate chain, cross-checks its leaf against the explicit key fields, and validates `x5t`/`x5t#S256` thumbprints — an inconsistent chain rejects the whole JWKS document in gorp. Rrp ignores `x5c`/`x5t`/`x5u` members entirely, so a document gorp rejects for a mismatched chain loads and verifies in rrp. (Neither implementation sources key material from `x5c` alone; explicit public fields are required on both sides.)
- **Malformed RSA parameter granularity.** The RustCrypto `rsa` crate rejects even moduli/exponents and out-of-range exponents at JWKS load time, failing the whole document refresh. Go-jose accepts some of those shapes at parse time (its checks are presence/range based) and fails per-verification instead. The 4,096-bit modulus ceiling is the same on both sides.

## Text and observability surfaces

- **Error wording.** Library-generated strings differ: config parse errors (serde_yaml vs yaml.v3 — unknown-field errors mimic Go's format, most type errors don't), `last_reload_error` text, JWKS/upstream error strings in logs and `--check-config-deep` output.
- **`/admin/status` key order.** Keys are alphabetical in rrp (serde maps) vs Go struct field order in gorp. JSON parsers are unaffected; raw-text comparisons are.
- **`/metrics` content type.** Rrp serves a fixed `text/plain; version=0.0.4; charset=utf-8`; Go's promhttp negotiates the exposition format.
- **CLI identity.** Error prefix is `rrp:` and `--version` prints `rrp <version> (commit …, built …)`. Rrp additionally accepts `RRP_*` environment aliases alongside `GORP_*`.

## Platform and build

- **Binary and image.** Rrp is a dynamically linked glibc binary shipped on distroless-cc; gorp is a static binary on distroless-static. Rrp's image is larger and carries glibc in its CVE surface.
- **Releases.** There are no published release binaries or cross-build CI matrix yet (see [Roadmap](roadmap.md)); gorp publishes static binaries for six targets per tag.
- **Toolchain floor.** Rust 1.89 (locked dependencies) vs Go 1.27.5.
- **Signals on Windows.** Reload-on-`SIGHUP` is Unix-only in both; elsewhere shutdown is interrupt-driven.

## Performance shape

From the lab measurements in [Performance and sizing](performance.md): baseline (no-token) proxying is equivalent (~0.19 ms p50 both); rrp is faster on ML-DSA-65 (0.27 ms vs 0.35 ms p50 in spot checks) and roughly 1.5–1.8× Go's latency on RSA/ECDSA mixes at 1k–5k RPS on the shared test laptop. Both are far from saturation at the lab's default 1,000 RPS; use the sizing model in [Performance and sizing](performance.md#sizing-model) rather than these spot rows for capacity decisions.
