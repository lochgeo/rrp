# rrp

**rrp — Rust Reverse Proxy** — is a feature-compatible Rust port of [gorp](https://github.com/lochgeo/gorp): a lightweight, single-binary HTTP reverse proxy that sits behind a TLS-terminating ingress or load balancer inside your trusted network, verifies compact JWS access tokens locally against the issuer's cached JWKS keys, enforces issuer/audience/scope policy per route, and only then forwards the request upstream — replacing the client's credentials with trusted identity headers your services can rely on.

Like gorp, rrp deliberately does one job with a tiny surface: one static-ish binary, one YAML config, no database, no control plane, no clustering, no plugins, and no per-request introspection call to an identity provider. Listeners are plain HTTP/1.1 (cleartext); terminate TLS at an ingress, load balancer, or service mesh. Optional HTTP/2 prior knowledge (h2c) ingress is available via `server.http2_enabled`.

**Documentation:** <https://lochgeo.github.io/rrp/> ([source](docs/README.md))

## Features

- HTTP reverse proxy with longest-prefix routing
- Compact JWS verification: `PS256`, `PS384`, `RS256`, `ES256`, `ES384`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `EdDSA`
- Per-issuer algorithm and audience policy, plus optional route-level `allowed_issuers` / `allowed_audiences`
- JWKS discovery with conditional refresh (`ETag` / `If-None-Match`, `Last-Modified`, `Cache-Control: max-age` capped at TTL with a 30s floor), background refresh, non-blocking unknown-`kid` refresh with cooldown, pre-validated key cache, and admin/metrics visibility
- Claims validation (`iss`, `aud`, `exp`, `nbf`, `iat`, clock skew, optional `token.max_lifetime`) and required scopes per route
- Opt-in bounded verified-token cache (`token.verified_cache`, default off) mirroring gorp's semantics
- Configurable inbound header allowlist (global or per-route, inline in the main YAML config), configurable identity header names, extra claim-to-header mappings, and response header strip/set hygiene
- Protocol limits: max header bytes, max URL length, max request body size, read/write timeouts, request ID propagation/generation
- Multiple upstreams per route with round-robin balancing, passive health tracking, half-open all-down probe gate, pooled transports shared across reloads, and bounded retries for bodyless idempotent requests
- Global and per-route max-in-flight limits with `503` + `Retry-After`, plus optional per-client-IP rate limiting
- Atomic hot reload via `SIGHUP` (Unix) or config file watcher (~2s), with last-good config retained on errors
- Graceful drain: readiness flips to `503` on shutdown, optional `drain_delay` before shutdown
- Prometheus metrics (same `gorp_*` series names), optional admin/control listener, sampled access logs
- YAML configuration with `GORP_*` environment overrides (also accepted as `RRP_*`)
- WebSocket `Upgrade` passthrough in pass-through header mode

> **FIPS note:** ML-DSA support implements the FIPS 204 algorithm (via the RustCrypto `ml-dsa` crate); rrp itself is not a FIPS 140-3 validated cryptographic module.

## Build and test

```sh
cargo build --release
cargo test
cargo clippy --all-targets
```

Version stamping follows gorp's defaults (`dev` / `unknown` / `unknown`) unless the build environment sets `RRP_VERSION`, `RRP_COMMIT`, and `RRP_BUILD_DATE`:

```sh
RRP_VERSION=0.1.0 RRP_COMMIT=$(git rev-parse --short HEAD) cargo build --release
./target/release/rrp --version
```

## Usage

```sh
rrp --config /path/to/config.yaml
rrp --config /path/to/config.yaml --check-config
rrp --config /path/to/config.yaml --check-config-deep
rrp --version
```

`--check-config` validates YAML, semantic rules, and the allowlist offline. `--check-config-deep` additionally fetches every issuer's JWKS (bounded by per-issuer `refresh_timeout` and a 10s wall clock), requires at least one usable key per issuer for its configured algorithms and the RSA floor, and constructs the verifier and proxy handler without binding listeners; use it for deploy gating.

See [`configs/rrp.example.yaml`](configs/rrp.example.yaml) for a complete example. The configuration format is identical to current gorp (including rejection of the removed `headers.allowlist_file` field). Environment overrides:

- `GORP_SERVER_LISTEN`
- `GORP_SERVER_HTTP2_ENABLED`
- `GORP_METRICS_LISTEN`
- `GORP_ADMIN_LISTEN`
- `GORP_LOG_LEVEL`
- `GORP_TOKEN_CLOCK_SKEW`
- `GORP_TOKEN_MAX_SIZE_BYTES`
- `GORP_TOKEN_MIN_RSA_BITS`
- `GORP_TOKEN_VERIFIED_CACHE_ENABLED`
- `GORP_TOKEN_VERIFIED_CACHE_MAX_ENTRIES`
- `GORP_TOKEN_VERIFIED_CACHE_MAX_BYTES`
- `GORP_TOKEN_VERIFIED_CACHE_TTL`

Each is also accepted with an `RRP_` prefix (which takes precedence).

### Hot reload and graceful shutdown

- Configuration is reloaded atomically when the main config file changes (polled about every 2s) or on `SIGHUP` on Unix.
- Listener addresses (`server.listen`, `metrics.listen`, `admin.listen`), `server.http2_enabled`, `admin.pprof_enabled`, and `logging.level` are immutable on reload; changes are rejected and the active config remains in place.
- On reload, the new config must pass validation and initial JWKS fetches; on failure the previous state stays active. The result is logged and exposed via `gorp_config_reloads_total{result=...}`, `gorp_config_generation`, and `/admin/status`.
- On shutdown signal, readiness immediately returns `503 {"status":"not_ready","reason":"draining"}`, rrp waits `server.drain_delay`, then gracefully shuts down within `server.shutdown_timeout`.

### Endpoints

- **Proxy listener:** configured routes plus `/health/live` and `/health/ready`
- **Metrics listener:** `/metrics`, `/health/live`, `/health/ready`
- **Admin listener (optional):** `/admin/status`, `/admin/jwks`, `/health/live`, `/health/ready`. Bind it to loopback or protect it with network policy; it has no built-in authentication.

### Metrics

rrp emits the same metric families as gorp: `gorp_http_requests_total`, `gorp_http_request_duration_seconds`, `gorp_http_response_bytes_total`, `gorp_inflight_requests{,_global}`, `gorp_auth_failures_total`, `gorp_requests_rejected_total`, `gorp_jwks_refreshes_total`, `gorp_jwks_cached_keys`, `gorp_jwks_age_seconds`, `gorp_jwks_last_success_timestamp_seconds`, `gorp_upstream_request_duration_seconds`, `gorp_upstream_errors_total`, `gorp_config_reloads_total`, `gorp_config_last_reload_success_timestamp_seconds`, `gorp_config_generation`, `gorp_build_info`, and the `gorp_verified_token_cache_*` series when the verified-token cache is enabled.

## Testing with gorp-lab

rrp is a drop-in binary for the companion [`gorp-lab`](https://github.com/lochgeo/gorp-lab) helper repo (JWKS server, token generator, header-echo resource server, load generator):

```sh
cargo build --release
cd ../gorp-lab
GORP_BIN=/path/to/rrp/target/release/rrp make lab-up
make e2e        # 54-check end-to-end token/header/policy matrix
make benchmark  # 1,000 RPS default scenarios -> results/benchmark.csv
make lab-down
```

Or from this repo, with the lab checked out as a sibling:

```sh
make lab-up     # builds release rrp, starts lab with GORP_BIN=rrp
make e2e
make benchmark
make lab-down
```

## Known deviations from gorp

rrp aims for behavioural parity, with these documented exceptions:

- **pprof:** when `admin.pprof_enabled` is true the `/debug/pprof/*` routes exist and stay loopback-gated (non-loopback peers get `403 {"reason":"loopback_only"}`), but profile endpoints return `404` — Go-style pprof profiles are not ported. With pprof disabled (the default) the routes are `404`, matching gorp.
- **Upstream HTTP/2:** the upstream client speaks cleartext HTTP/1.1 to `http://` upstreams and HTTP/1.1 over TLS to `https://` upstreams; it does not negotiate HTTP/2 to https upstreams the way Go's transport does. Ingress h2c (prior knowledge) is supported when `server.http2_enabled` is set.
- **Runtime metrics:** the Go/process collector series (`go_*`, `process_*`) are not emitted; only the `gorp_*` application series are.
- **Pool limits:** `max_idle_conns_per_host` and a 90s idle timeout are applied to the hyper connection pool; the total `max_idle_conns` and `max_conns_per_host` fields are parsed, validated, and part of the transport-cache key, but hyper's pool has no direct knob for them.
- **Idle timeout:** `server.idle_timeout` is validated but hyper's auto connection builder exposes no idle-timeout knob, so it is not enforced on ingress connections. Header-read, read (as a body deadline), and write (as a body deadline) timeouts are enforced.

See [`docs/differences-from-gorp.md`](docs/differences-from-gorp.md) for the fuller comparison, including TLS-root, proxy-environment, protocol-edge, and JWK-handling differences.

## License

This project is licensed under the [MIT License](LICENSE).
