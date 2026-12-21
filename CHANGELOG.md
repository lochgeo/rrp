# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
with pre-1.0 (`0.x`) semantics: minor releases may include breaking changes.

## [Unreleased]

### Added

- Initial Rust port of gorp: single-binary HTTP reverse proxy with local compact JWS verification (`PS256`, `PS384`, `RS256`, `ES256`, `ES384`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `EdDSA`) against cached JWKS keys, per-issuer algorithm/audience policy, route-level issuer/audience/scope enforcement, conditional JWKS refresh with background rotation pickup, inline global and per-route header allowlists, identity header injection with extra claim mapping, response header hygiene, multi-upstream round-robin with passive health and half-open probe gate, bounded retries, global/per-route in-flight limits, per-IP rate limiting, opt-in verified-token cache, atomic hot reload (`SIGHUP` + file watcher), graceful drain, Prometheus `gorp_*` metrics, admin endpoints, optional h2c ingress, WebSocket upgrade passthrough, and `--check-config` / `--check-config-deep` modes. Configuration, endpoints, error reasons, and metric names are compatible with current gorp.
