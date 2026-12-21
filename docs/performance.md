# Performance and sizing

This page records how rrp was measured, what the numbers mean, and how to turn them into a pod size for your workload. The headline: at the lab's default 1,000 RPS every scenario is far from saturation on a laptop; capacity is bounded by signature-verification CPU, so size from CPU seconds per verified request at your algorithm mix.

## Benchmark methodology

Measurements use the companion [`gorp-lab`](https://github.com/lochgeo/gorp-lab) repository with rrp substituted for gorp (`GORP_BIN`):

```sh
cargo build --release
cd ../gorp-lab
GORP_BIN=/path/to/rrp/target/release/rrp make lab-up
make e2e        # sanity first: 54 checks must pass
make benchmark  # -> results/benchmark.csv
```

Properties of the lab methodology (inherited from gorp-lab):

- **Tokens are pre-signed** into a pool (16 per algorithm) before the timed run and round-robined; signing cost is never in the loop. Per-request work measured is exactly rrp's: parse, verify, claims/policy checks, header handling, proxying.
- **Plain HTTP on loopback, one machine.** rrp, the resource server, and the load generator share CPU, so results are *conservative* relative to a dedicated pod — and exclude TLS, ingress, CNI, and real network costs.
- **Gate on readiness:** benchmarks wait for `/health/ready` = 200; `errors` must be 0 for a row to mean anything. `rps` is achieved throughput (`completed / elapsed`), not the target — if achieved < target, the generator waited on its concurrency semaphore and you measured the machine, not the offer.
- **Latency** is nearest-rank p50/p95/p99 over completed attempts. Watch p99 for the saturation knee: flat p99 as rate/concurrency rises = headroom; p99 climbing = you found the ceiling.
- Only compare rows with identical `RATE`/`DURATION`/`CONCURRENCY`, same machine state, and the same binary profile (**always benchmark the release build** — debug builds of the RSA/ECDSA math are an order of magnitude slower). Laptop noise is roughly ±10–15%; run at least twice.

`make benchmark` runs twenty-five 5-second scenarios back to back at the default 1,000 RPS / concurrency 100: a no-token baseline, one scenario per algorithm against `/whoami`, a 1 KiB fat-JWT variant per algorithm, a mixed run, mixed at concurrency 100/500/1000, and mixed with loadgen connection caps.

## Measured results (rrp release)

Measured 2026-12-21 on an Apple-silicon macOS laptop (arm64), rrp release build, gorp-lab defaults (RATE=1000, DURATION=5s, CONCURRENCY=100). All scenarios completed with **0 errors** at the full offered rate:

| Scenario | Achieved RPS | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---|---|---|---|
| `baseline-no-token` | 1000.1 | 0.189 | 0.215 | 0.229 |
| `PS256` | 1000.1 | 0.451 | 0.491 | 0.521 |
| `PS384` | 1000.1 | 0.570 | 0.604 | 0.626 |
| `RS256` | 1000.1 | 0.450 | 0.496 | 0.519 |
| `ES256` | 1000.1 | 0.395 | 0.435 | 0.462 |
| `ES384` | 1000.1 | 0.672 | 0.717 | 0.741 |
| `ML-DSA-44` | 1000.1 | 0.257 | 0.289 | 0.307 |
| `ML-DSA-65` | 1000.1 | 0.266 | 0.297 | 0.313 |
| `ML-DSA-87` | 1000.1 | 0.287 | 0.319 | 0.336 |
| `EdDSA` | 1000.1 | 0.238 | 0.269 | 0.288 |
| `fat-*` (1 KiB `app_data`, per algorithm) | 1000.1 | within ~0.01 ms of the unfat row | — | ≤ 0.77 |
| `mixed` (equal weights, 9 algorithms) | 1000.1 | 0.369 | 0.941 | 0.986 |
| `mixed-concurrency-500` | 1000.1 | 0.371 | 0.951 | 1.028 |
| `mixed-concurrency-1000` | 1000.1 | 0.376 | 0.955 | 1.030 |

The fat-JWT rows are the interesting null result: adding 1 KiB of payload per token changes p50 by about 0.01 ms — payload parsing/copying is not the cost; signature verification is.

### Head-to-head spot checks vs gorp (same lab, same machine)

Same spot scenarios (5s, concurrency 100 unless noted), Go gorp vs rrp release:

| Scenario | gorp p50 / mean | rrp p50 / mean |
|---|---|---|
| baseline (no token) | 0.193 ms | 0.189 ms |
| `PS256` @1k | 0.302 ms | 0.451 ms |
| `PS384` @1k | 0.355 ms | 0.570 ms |
| `ES384` @1k | 0.548 ms | 0.672 ms |
| `ML-DSA-65` @1k | 0.353 ms | 0.266 ms |
| `mixed` @1k | p50 0.310 ms, p99 0.773 ms | p50 0.369 ms, p99 0.986 ms |
| `mixed` @5k, concurrency 500 | mean 0.209 ms, 0 errors | mean 0.379 ms, 0 errors |

At 20,000 RPS offered (mixed, concurrency 1000) rrp achieved ~19.2k RPS with latency climbing (p50 ~36 ms) and a handful of loadgen-side errors — the shared laptop (proxy + upstream + generator on one machine) saturates before a clean proxy-only ceiling can be attributed. Treat that as a machine knee, not an rrp constant.

Reading: baseline proxying costs are equivalent; rrp is faster on ML-DSA-65 (RustCrypto `ml-dsa`) and roughly 1.5–1.8× Go's per-request latency on RSA/ECDSA mixes at these rates — all far below saturation at lab defaults. If your mix is RSA-heavy, budget CPU from your own measurement (next section) rather than these spot rows.

## Sizing model

Derive capacity from CPU, not RPS alone:

1. Measure rrp process CPU delta over a representative run (`cpu_seconds_per_request = ΔCPU / completed_requests`).
2. Size with:

```text
required_vCPU = target_RPS × cpu_seconds_per_request / target_utilization
```

Use a target utilization around 0.5–0.7 for verification-heavy mixes so p99 has headroom for key-size variance (e.g. RSA-4096 PS384 costs more than RSA-2048 PS256) and JWKS refresh bursts. Per-algorithm verification cost dominates: measure at your real algorithm mix and RSA modulus sizes — the lab's PS384 key is 4096-bit, PS256/RS256 are 3072-bit.

Worked example: at 5,000 RPS mixed with ~0.4 ms total CPU per request and 60% target utilization, `required_vCPU ≈ 5000 × 0.0004 / 0.6 ≈ 3.3` vCPU per replica — then verify with your own load test below the knee (latency flat, errors 0).

## Tuning checklist

- **Release build, always.** `cargo build --release` (LTO, thin; codegen-units=1). Debug-profile binaries are not representative.
- **Verified-token cache:** if clients reuse tokens for minutes (service-to-service), enabling `token.verified_cache` trades a bounded revocation/rotation lag (TTL clamped to token expiry) for skipping signature re-verification. Measure hit rate via `gorp_verified_token_cache_*` metrics; leave it off for one-shot-token workloads. See [Authentication](authentication.md) and the cache fields in [Configuration](configuration.md).
- **Concurrency limits as backpressure:** set `server.max_in_flight` / per-route `max_in_flight` so overload sheds with `503 + Retry-After` instead of queueing latency into clients.
- **Pool sizing:** per-route `max_idle_conns_per_host` should cover your concurrency per upstream host; watch `gorp_upstream_request_duration_seconds` for connection-wait symptoms.
- **JWKS refresh:** `refresh_interval` trades key-rotation pickup latency for issuer load; unknown-`kid` refresh picks up rotations within the 10s cooldown regardless.
- **Header allowlist:** configuring `headers.allowlist` both reduces upstream header work and is the production recommendation in rrp's startup warning.

## Regression tracking

- CI runs `cargo test`, clippy with `-D warnings`, `cargo fmt --check`, a release build, and `--check-config` on the example config. Sibling-dependent tests (gorp-lab JWKS, gorp interop fixture) skip cleanly when those checkouts are absent.
- For verifier-level regressions, re-run the lab per-algorithm scenarios at fixed parameters and compare CSV rows (keep dated copies with the rrp commit and lab settings, e.g. `results/benchmark-2026-12-21-<sha>.csv`; the lab's `results/` is git-ignored).
- Treat any p99 climb at fixed offered load, non-zero errors, or achieved < target RPS as a stop-and-investigate signal, not noise to average away.
