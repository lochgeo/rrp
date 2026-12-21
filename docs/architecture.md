# Architecture

This page explains how rrp is put together so you can reason about behavior under load, during reloads, and while debugging. rrp is a single Rust binary built on Tokio and hyper; the module layout in `src/` mirrors gorp's package boundaries.

## Process and module layout

| Module | Responsibility |
|---|---|
| `src/main.rs` (`rrp`) | CLI flags (`--config`, `--check-config`, `--check-config-deep`, `--version`), listener wiring for the proxy/metrics/admin servers, signal handling (`SIGINT`/`SIGTERM`, `SIGHUP` on Unix), graceful drain and shutdown |
| `src/config.rs` | Strict YAML loading, defaults, `GORP_*`/`RRP_*` environment overrides, validation, inline allowlist normalization, unknown-field rejection |
| `src/timeutil.rs` | Go-compatible duration parsing/formatting and RFC 3339 timestamps |
| `src/auth.rs` | Token verification, claims validation, auth error reasons, verified-token cache integration |
| `src/jwks.rs` | JWKS HTTP source (conditional requests, same-origin redirect policy), prepared key cache, background refresh, unknown-`kid` refresh |
| `src/verified_cache.rs` | Bounded LRU cache of successful verifications (opt-in) |
| `src/proxy.rs` | Route compilation and first-segment route index, request limits, concurrency admission, per-IP rate limiting, auth policy enforcement, header handling, upstream transport with pooling/balancing/retries/half-open probe, shared transport cache, response header application, access logging |
| `src/netclient.rs` | Shared hyper/rustls HTTP client construction and bounded body collection |
| `src/metrics.rs` | Prometheus registry, counters/gauges/histograms, exposition rendering |
| `src/app.rs` | Immutable runtime `State` (config + JWKS manager + verifier + proxy handler), App-owned transport cache and rate limiter shared across reloads, atomic swap, file-watch reload, admin endpoints, readiness/drain state, deep config check |
| `src/golog.rs` | Structured JSON logging to stdout |

There is no database, control plane, or clustering. Runtime state that survives a hot reload lives in the `App`: the transport cache (pooled upstream connections) and the per-IP rate limiter buckets.

## Request lifecycle (proxy listener)

Every proxied request goes through the same pipeline in `proxy::Handler::handle`. Steps that reject a request short-circuit with a JSON error body, a stable `reason` string, and a metrics increment.

1. **Route resolution.** The request ID is computed first (reuse a valid inbound value, otherwise generate `<prefix>-<counter hex>`). The percent-decoded path is checked for `.`/`..` segments (split on `/` and `\`, ignoring `;path-params` suffixes) and matched against routes by longest prefix, using a first-path-segment index so only same-segment routes plus the root fallback are scanned. No match → `404 {"error":"not_found"}` (labelled route `unmatched`); dot segment → `400 dot_segment`.
2. **Rate limiting.** If `server.rate_limit_per_second` is set, a token bucket keyed by the direct TCP peer IP (never `X-Forwarded-For`) gates *every* request — including unmatched and dot-segment floods — before any other work. Rejection → `429` + `Retry-After: 1`, reason `rate_limited`.
3. **Request limits.** URL length (`server.max_url_length`) → `414 uri_too_long`. If `max_request_body_bytes` is set, a larger `Content-Length` is rejected immediately with `413 payload_too_large`; unknown-length/chunked bodies are counted by a body tap while streaming, and overflow becomes `413` through the proxy error path.
4. **Concurrency admission.** Global then per-route in-flight slots are acquired (atomic counters). Failure → `503` + `Retry-After: 1`, reason `overloaded`. Slots are held until the response body finishes streaming: release closures live in the response finalizer, which fires when the body stream is dropped.
5. **Authentication (auth routes).** Duplicate `Authorization` headers are rejected; the `Bearer` scheme is parsed (`missing_token` / `invalid_token`); the token is verified (below); then route `allowed_issuers` / `allowed_audiences` (`403 issuer_not_allowed` / `audience_not_allowed`) and `required_scopes` (`403 insufficient_scope`) are enforced against the verified identity.
6. **Header processing.** Trusted headers are stripped (any `X-Gorp-*` name including underscore variants, `Authorization`, `Proxy-Authorization`, and every configured identity/extra-claim header). With an allowlist (route-level overrides global), only listed client headers survive; trailers get the same treatment. `forward_authorization` routes then re-add the first inbound `Authorization` value. The request ID header is set, and identity headers are injected for authenticated identities. Hop-by-hop headers (plus any named by `Connection`) are removed for the upstream hop; `TE: trailers` is re-added when the client asked for trailers; `Connection`/`Upgrade` are re-added for protocol upgrades; `X-Forwarded-For` appends the peer IP.
7. **Proxy.** The request is sent to a selected upstream (below) with method, rewritten URL (scheme/host, target base-path join, query merge), filtered headers, and the streaming body. The response returns with hop-by-hop headers removed; for status ≥ 200 the configured response strip/set headers and request ID are applied, and the body streams back with byte counting for metrics. Upstream `101 Switching Protocols` responses are validated against the requested upgrade type and tunnelled bidirectionally (see [WebSocket upgrades](#websocket-upgrades)).
8. **Errors.** Upstream failures map to `502 bad_gateway`, header/body timeouts to `504 gateway_timeout`, and request-body overflow to `413 payload_too_large`, with rate-limited upstream error logging (one line per route per 10s window).

Metrics are recorded by a per-request finalizer that fires when the response body stream is dropped: request count/duration by route, response bytes, and the sampled access log line. This matches gorp's deferred-observation semantics for both error responses and streamed bodies.

## Token verification

Verification runs inline on the Tokio worker (signature checks are short CPU bursts):

1. Split the compact JWS into three segments; reject oversized tokens (`token.max_size_bytes` → `token_too_large`).
2. Decode the header without requiring canonical encoding yet; require `alg`.
3. Decode the payload and read the unverified `iss` only to select the issuer policy. Unknown issuer → `unknown_issuer`; algorithm not in the issuer's effective set (issuer ∩ global `token.algorithms`) → `unsupported_alg`.
4. Reject `crit`/`b64` extensions, then require all three segments to be canonical raw base64url (URL alphabet, zero trailing bits).
5. Consult the verified-token cache if enabled (only after the policy checks above, and only while the issuer's keys are usable).
6. Require `kid`, decode the signature, and look up the prepared key (unknown-`kid` refresh rules below). Key `alg` mismatch → `key_algorithm_mismatch`; `use` other than `sig` → `invalid_token`; per-algorithm key validation (RSA modulus ≥ `token.min_rsa_bits`, curve/parameter-set match) → `weak_key` / `invalid_token` / `unsupported_alg`.
7. Verify the signature with RustCrypto crates over the exact received `header.payload` signing input: `rsa` (PKCS#1 v1.5 and PSS with salt length equal to the hash), `p256`/`p384` ECDSA, `ed25519-dalek`, and `ml-dsa` (pure ML-DSA, empty context, per RFC 9964). Failure → `bad_signature`.
8. Validate claims: issuer match, non-empty/control-free `sub`, `exp` required and not past `exp + skew` (`expired`), `nbf`/`iat` not in the future beyond skew (`not_yet_valid`), optional `max_lifetime` ceiling (`token_too_long_lived`), audience parse + issuer audience match (`wrong_audience`), scope parse (`invalid_claims` on control characters), `client_id` falling back to `azp`, and extra-claim-to-header mapping (string/number/bool/array values, space-joined).

`kid` is required — rrp, like gorp, does not try every cached key.

## JWKS caching and refresh

- **Initial fetch:** startup fetches all issuers concurrently within a shared 10s budget, each bounded by its own `refresh_timeout`. Failures leave readiness false (`jwks_unavailable`) and log a warning per issuer; the process keeps running and background refresh retries.
- **Background loop:** every 15s each issuer is checked (`MaybeRefresh`); due issuers refresh concurrently. A per-issuer async mutex serializes refreshes.
- **Scheduling:** the next refresh is `refresh_interval` (default 5m) adjusted by ±15% jitter. A `Cache-Control: max-age` from the JWKS response may shorten the interval (capped at the configured TTL, floored at 30s unless the TTL is shorter). When `max_key_age` is set the delay is additionally capped so keys never go staler than the bound. Failures schedule a jittered retry after 5s.
- **Conditional requests:** `ETag`/`If-None-Match` and `Last-Modified`/`If-Modified-Since` are stored and replayed; a `304` counts as `not_modified` and refreshes the success timestamp without replacing keys.
- **Redirects:** at most 3 redirects, same-origin only (scheme/host/port of the original URL), and https→http downgrades are rejected.
- **Document rules:** at most 1 MiB, at least one key, every key public (private members such as `d`, `p`, `priv` anywhere reject the document), no duplicate `kid`s, at least one key with a `kid`. Keys are pre-validated per algorithm at load time, so the request path does no key parsing.
- **Unknown `kid`:** triggers one synchronous refresh if ≥10s elapsed since the last attempt. If a refresh is already in flight, lookups fail fast with `unknown_kid` (`try_lock`) instead of queueing — a bogus-`kid` flood cannot force fetches or pile up tasks.
- **Staleness:** with `max_key_age` set, lookups fail closed (`unknown_kid`) once the last successful refresh is older than the bound, until a refresh succeeds. Readiness uses the same usable check.

## Upstream transport

Each route has a transport wrapper around a pooled hyper client (rustls for https):

- **Selection:** round-robin starting point per attempt, skipping targets marked down after a transport error until their cooldown (`upstream_cooldown`, default 5s) expires.
- **All-down probe gate:** when every target is down, at most one half-open probe is admitted per cooldown window; other requests fail fast with `502 bad_gateway` instead of piling onto dead upstreams. A successful probe marks the target up.
- **Retries:** up to `retries` (0–3) additional attempts on another target, only for bodyless `GET`/`HEAD`/`OPTIONS`/`TRACE` requests. Bodies are never replayed.
- **Timeouts:** `upstream_timeout` (default 30s) bounds waiting for response headers per attempt; `request_timeout` bounds the whole route request (including body streaming).
- **Pool sharing:** clients are cached by transport-relevant config (effective upstreams, header timeout, pool sizes) in an App-owned cache shared across routes and reload generations, so pooled connections survive reloads when transport config is unchanged and are evicted when it disappears. hyper's pool applies `max_idle_conns_per_host` and a 90s idle timeout; total idle and per-host connection caps have no hyper knob (see [Known deviations](https://github.com/lochgeo/rrp#known-deviations-from-gorp)).

## WebSocket upgrades

In pass-through header mode (no allowlist on the route), an HTTP/1.1 `Connection: Upgrade` request is forwarded with its `Upgrade` headers intact. If the upstream replies `101` with a matching upgrade type, rrp keeps a server-side and client-side `hyper::upgrade::OnUpgrade` future and copies bytes bidirectionally between the upgraded connections. With a header allowlist the hop-by-hop upgrade headers are stripped and upgrades are not supported, matching gorp. Upgrade requests with a non-printable protocol token are rejected `502` before dialing.

## HTTP/2 (h2c) ingress

With `server.http2_enabled: true` (startup-only, not reloadable), the proxy listener serves HTTP/2 prior knowledge alongside HTTP/1.1 via hyper's auto connection builder, with `max_concurrent_streams = 100` as in gorp. Cleartext (h2c) upstreams still receive HTTP/1.1 requests. The metrics and admin listeners remain HTTP/1.1 only.

## Hot reload

Runtime state is an immutable `State` snapshot (config, JWKS manager, verifier, proxy handler, generation) behind a lock; request handlers clone the current `Arc<State>` per connection. Reload:

1. Serialize with other reloads; load and validate the new config file (including env overrides).
2. Reject changes to immutable fields (listeners, `http2_enabled`, `admin.pprof_enabled`, `logging.level`).
3. Build the new state: fresh JWKS manager with required initial fetches (failures abort the reload), fresh verifier (empty verified-token cache), proxy handler reusing the transport cache (rolled back if the build fails), warnings for missing allowlist / plaintext non-loopback JWKS URLs.
4. On success: commit rate-limiter reconfiguration, swap state atomically, cancel the old generation's background loop, evict transport-cache entries whose routes disappeared or changed, and record generation/reload metrics. On any failure the old state keeps serving and the error is logged and exposed via `/admin/status` (`last_reload_error`).

Change detection is by SHA-256 signature over the exact config file bytes last attempted (success or failure), polled every 2s, plus `SIGHUP` on Unix which forces a reload attempt.

## Graceful shutdown

On `SIGINT`/`SIGTERM` (or a fatal listener error): readiness flips to draining (`503 draining`), the process waits `server.drain_delay` while still serving, stops the background watcher, then closes listeners and drains connections concurrently under a single `server.shutdown_timeout` budget (default 10s) before exiting.

## Extending rrp

1. Add fields to `src/config.rs` structs (serde rename matches the YAML/Python-style snake_case names) and validate them in `Config::validate`.
2. Surface the setting in `/admin/status` if operators need it.
3. Decide hot-path behavior in `src/proxy.rs` or `src/auth.rs` so per-request work stays bounded; update the config reference page.

## Performance notes

- Token verification, claims JSON decoding, and header handling allocate per request; the proxy does not buffer request or response bodies in memory (bodies stream through tap combinators that count/limit and forward trailers).
- Signature verification runs inline on Tokio workers; there is no per-request task spawn beyond hyper's connection handling.
- Client and upstream connections are pooled per transport key; JWKS fetches reuse a dedicated client.
- See [Performance and sizing](performance.md) for measurements and the sizing model.
