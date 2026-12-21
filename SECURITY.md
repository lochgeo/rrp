# Security Policy

## Reporting a vulnerability

Please report suspected security vulnerabilities **privately** using GitHub Private Vulnerability Reporting:

1. Open the repository's [Security tab](https://github.com/lochgeo/rrp/security).
2. Click **Report a vulnerability** (direct link: <https://github.com/lochgeo/rrp/security/advisories/new>).

Do **not** open a public GitHub issue, pull request, or discussion for a suspected vulnerability.

Please include as much of the following as you can:

- a description of the issue and its security impact
- the affected version, tag, or commit (`rrp --version` and/or the git SHA)
- minimal reproduction steps (configuration, commands, requests/responses, logs, or a failing test)
- any known mitigations or preconditions
- whether you plan to publish or have already disclosed the issue elsewhere

Redact real bearer tokens, signing keys, and production hostnames or secrets. Never send private signing keys.

### What to expect

rrp is maintained on a best-effort basis. Response targets are:

| Stage | Target |
|---|---|
| Acknowledgement of the report | within 3 business days |
| Initial assessment and severity triage | within 10 business days |
| Fix or mitigation plan communicated | within 30 days |
| Coordinated public disclosure | within 90 days of the report, or sooner if a fix is released |

These are targets, not guarantees; we will keep you informed if a fix takes longer and coordinate disclosure timing with you. Please allow a reasonable opportunity to release a fix before public disclosure. Credit is given in the advisory unless you ask to remain anonymous.

## Scope

### In scope

Security issues in the code and artifacts in this repository, including:

- the `rrp` binary and its handling of untrusted input: JWS/JWT verification, claims validation, JWKS fetching and caching, inbound header sanitization and identity header injection, response header hygiene, routing/proxying, rate limiting, request limits, timeouts, admin and metrics endpoints, config reload, and graceful shutdown
- configuration parsing, validation, environment overrides, and allowlist loading
- bundled example configurations, deployment manifests, and documentation where an error could lead users into an insecure deployment

### Out of scope

- The companion repository [`lochgeo/gorp-lab`](https://github.com/lochgeo/gorp-lab) (local development/benchmark services; report issues in that repository).
- Vulnerabilities in third-party identity providers, JWKS endpoints, upstream services, ingress controllers, or Kubernetes itself. Issues are in scope only where rrp itself handles their output insecurely.
- Deployments that contradict the documented security model, such as exposing the unauthenticated admin/metrics listeners or pprof to untrusted networks, or serving rrp's plaintext HTTP listeners directly on the public internet without TLS termination in front.
- Reports that require physical access to the host, a compromised host, or a compromised Rust toolchain.

## Supported versions

rrp is pre-1.0 (`0.x`) and under active development. Releases follow `0.x` semantic versioning: minor releases may include breaking changes, and patch releases contain fixes. Security fixes are developed on `main` and, once tagged releases exist, applied to the **latest `0.x` release** only. Older `0.x` tags are not maintained; upgrade to the latest release to receive security fixes. Until the first tagged release, no binaries are published; build from `main`.

| Version | Supported |
|---|---|
| Latest `0.x` release | ✅ Security fixes |
| `main` (unreleased) | ✅ Fixes land here first; not a production support commitment |
| Older `0.x` releases | ❌ Upgrade to the latest release |

### Rust toolchain

rrp requires a Rust toolchain at or newer than the `rust-version` floor in `Cargo.toml` (1.89; some locked dependencies require 1.89). Security fixes are built and tested with current stable Rust in CI. Reports against older toolchains are out of scope.

## Security model and deployment assumptions

rrp is designed to run on a trusted network behind a TLS-terminating ingress or service mesh. Its listeners are plain HTTP; the admin and metrics listeners have no built-in authentication; upstream services must accept rrp identity headers only from rrp. rrp never handles private signing keys. See [Operations → Security operations](docs/operations.md#security-operations) and [Architecture](docs/architecture.md) for the documented deployment model.

## Dependency vulnerabilities

Rust dependencies are pinned in `Cargo.lock`. Please also report vulnerabilities in third-party dependencies upstream; if a dependency issue is exploitable through rrp, a private report here is welcome.
