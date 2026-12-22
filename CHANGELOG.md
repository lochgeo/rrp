# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
with pre-1.0 (`0.x`) semantics: minor releases may include breaking changes.

## [Unreleased]

### Added

- Initial Rust port of gorp: single-binary HTTP reverse proxy with local compact JWS verification (`PS256`, `PS384`, `RS256`, `ES256`, `ES384`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `EdDSA`) against cached JWKS keys, per-issuer algorithm/audience policy, route-level issuer/audience/scope enforcement, conditional JWKS refresh with background rotation pickup, inline global and per-route header allowlists, identity header injection with extra claim mapping, response header hygiene, multi-upstream round-robin with passive health and half-open probe gate, bounded retries, global/per-route in-flight limits, per-IP rate limiting, opt-in verified-token cache, atomic hot reload (`SIGHUP` + file watcher), graceful drain, Prometheus `gorp_*` metrics, admin endpoints, optional h2c ingress, WebSocket upgrade passthrough, and `--check-config` / `--check-config-deep` modes. Configuration, endpoints, error reasons, and metric names are compatible with current gorp.

### Fixed

- Hot reload now applies `server.max_header_bytes`, `read_header_timeout`, `read_timeout`, `write_timeout`, `drain_delay`, and `shutdown_timeout` to new connections, requests, and shutdown, matching the documented reload matrix.
- `server.http2_enabled: false` no longer serves h2c prior knowledge: the proxy listener stays HTTP/1.1 unless enabled, and the metrics/admin listeners are HTTP/1.1 only, as documented.
- TCP_NODELAY is set on accepted connections and upstream client sockets (Go's net package enables it by default), avoiding Nagle/delayed-ACK latency.
- Upstreams are no longer marked unhealthy for client-caused failures: a tripped request-body limit or an already-expired request deadline.
- Removed a deep `Config` clone per connection and per request from the listener hot path.
- Token payloads are parsed once per request and reused for issuer selection and claims validation (was up to three full JSON parses).
- Numeric claim dates and Go-duration parsing use checked arithmetic instead of overflowing on absurd values (debug panic / wrapped release values).
- Mutex/RwLock use is poison-tolerant: a panic in one request path no longer permanently breaks shared metrics, JWKS, cache, or state locks.
- Verified-token-cache metric series are only emitted when the cache is enabled, matching the documentation.
- Docker builds no longer copy the host `target/` directory into the image build (added `.dockerignore`).
- The Kubernetes reference manifest no longer uses a `preStop` shell hook that cannot run in the shipped distroless image; `drain_delay` (5s) covers endpoint propagation instead.
- The JOSE interop-vector and lab-JWKS tests now read vendored fixtures under `testdata/` and always run in CI instead of silently skipping.
