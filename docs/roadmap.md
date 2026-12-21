# Roadmap

rrp's first release is a parity port of gorp v0.1/v0.2 behaviour (including the opt-in verified-token cache and h2c ingress). This page records the known gaps against gorp and the likely next steps, in priority order. Nothing here is a commitment; the config surface stays stable unless a change is called out as breaking.

## Parity gaps to close

1. **pprof profiles.** `/debug/pprof/*` exists only as a loopback-gated stub returning `404` when `admin.pprof_enabled` is true. Porting Go-style CPU/heap profiles to Rust (e.g. via the `pprof` crate's protobuf format on admin-scrape) is possible but has no exact equivalent; treat as best-effort diagnostics, not parity.
2. **HTTP/2 to https upstreams.** Go's transport negotiates HTTP/2 over TLS with https upstreams. rrp's upstream client is HTTP/1.1-only (hyper-rustls with `http1`); ALPN-negotiated h2 via hyper-util's auto client is the likely path. Cleartext upstreams and ingress h2c already work.
3. **Pool knobs.** `max_idle_conns` (total) and `max_conns_per_host` are validated and bound the transport-cache key, but hyper's pool exposes only `max_idle_conns_per_host` + idle timeout. Enforcing the other two needs a semaphore/pool wrapper.
4. **`server.idle_timeout` enforcement.** hyper's auto builder has no idle-timeout knob; long-lived idle keep-alive connections are not reaped at the configured value. A socket-level idle wrapper is the likely fix.
5. **Go/process Prometheus series.** Only the `gorp_*` application series are emitted. Adding `process_*` equivalents (CPU/RSS from `/proc` or platform APIs) is possible if operators ask.

## Likely next steps

- **Release automation:** tagged releases building release binaries for Linux/macOS/Windows on amd64/arm64 with checksums, mirroring gorp's release workflow (the `RRP_VERSION`/`RRP_COMMIT`/`RRP_BUILD_DATE` build-env stamping is already in place).
- **Native roots option:** offer rustls-native-certs alongside the bundled WebPKI roots for JWKS/upstream HTTPS in enterprise PKI environments.
- **Verified-cache tuning:** publish hit-rate guidance from lab runs with token-reuse patterns; consider per-issuer TTL overrides only if measurements justify new config surface.
- **Benchmark harness:** a Criterion microbenchmark suite for `Verifier::verify` per algorithm, complementing the lab's end-to-end scenarios.

## Explicit non-goals (inherited from gorp)

- No TLS termination, no JWE/introspection, no consumer management, no clustering/control plane, no plugins.
- WS passthrough stays HTTP/1.1-Upgrade based; gRPC remains out of scope (it needs HTTP/2 end-to-end).
