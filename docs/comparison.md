# Comparing rrp with other reverse proxies

rrp is an *auth proxy*: a deliberately narrow reverse proxy whose one job is to verify a compact JWS access token, enforce issuer/audience/scope policy, and forward only authenticated requests upstream with trusted identity headers. It is a Rust port of [gorp](https://github.com/lochgeo/gorp) with the same configuration and behaviour. Most products it gets compared with are much broader — general-purpose proxies, ingress controllers, or full API gateways that happen to include authentication among dozens of features.

This page exists to help you decide whether that narrowness is what you want. It is not a league table: there is no head-to-head benchmark of rrp against these products in this repository, and the published numbers below come from different hardware, configurations, and workloads — in most cases with no token verification at all. Section [Benchmarks](#benchmarks) explains what can and cannot be concluded from them.

## At a glance

| Solution | Token authentication | Where auth runs | What else you run / adopt | Protocols and TLS |
|---|---|---|---|---|
| **rrp** | Local compact JWS verification against cached JWKS; per-issuer algorithm/audience policy plus per-route issuer, audience, and scope checks | In-process, on the request path; JWKS fetched in the background, no per-request call to the issuer | Nothing else: one binary, one YAML file, no database, control plane, or clustering | HTTP/1.1 cleartext, optional HTTP/2 prior-knowledge (h2c) ingress; TLS termination is delegated to the ingress/load balancer in front of it (HTTPS upstreams supported) |
| **Envoy** | `jwt_authn` filter verifies JWTs locally against a JWKS; `ext_authz` delegates fine-grained authorization to an external service | Local verification, optionally plus a per-request call to your `ext_authz` service | A full L7 proxy, usually driven by a control plane (Gateway API, Istio, or static/xDS config) | HTTP/1.1, HTTP/2, gRPC, TLS and mTLS termination |
| **NGINX (open source)** | No built-in JWT verification; the standard pattern is `auth_request`, which subrequests an auth service per request (or a third-party module) | Per-request subrequest to a separate auth service | A mature web server/reverse proxy with a static config file; the auth service is a component you own | TLS termination, HTTP/2 |
| **Traefik** | The core open-source pattern is `ForwardAuth`, which delegates each request to an external auth server; JWT/JWKS middleware is offered in the commercial Hub product | Per-request call to your auth service in the open-source pattern | Dynamic discovery from Docker/Kubernetes providers; a general ingress/router | TLS termination (including ACME), HTTP/2, gRPC |
| **Kong Gateway** | JWT, key-auth, basic-auth, and OIDC plugins verify locally against consumer credentials | In-gateway plugin check per request | An API gateway: Admin API, DB-less declarative config or a database, optional Konnect control plane, large plugin ecosystem | TLS termination, HTTP/2 and gRPC via its NGINX data plane |
| **Apache APISIX** | `jwt-auth`, `key-auth`, and other auth plugins verify locally against consumer credentials | In-gateway plugin check per request | An API gateway on NGINX + etcd, optional dashboard, Lua/WASM plugin ecosystem | TLS termination, HTTP/2 and gRPC via its NGINX data plane |
| **oauth2-proxy** | Browser OIDC login flow producing a session cookie; also usable as an auth endpoint for a front proxy such as NGINX | Identity-provider flow at login; session checked per request | Minimal: one binary, no database (cookie-based sessions) | HTTP reverse proxy; TLS typically at itself or the front proxy |
| **Pomerium** | Identity-provider authentication plus a policy engine (PPL/Rego-style rules) evaluated per request | Per-request policy evaluation on an Envoy-based data plane | Identity-aware access platform: control/data plane split (or all-in-one mode), directory/IdP integrations | HTTP/1.1, HTTP/2, gRPC, TCP tunnels, TLS/mTLS |

Two structural differences matter more than any feature checklist:

1. **Where verification happens.** rrp (and Envoy's `jwt_authn`) verify the signature locally from cached keys, so the hot path has no network call to an issuer or auth service and cannot fail because that service is down. The `auth_request`/`ForwardAuth`/`ext_authz` patterns instead add a network round trip to another component *per request* — that component's latency and availability become yours, and it must be scaled and secured like any other service in the path.
2. **What else comes with it.** Kong, APISIX, Envoy, and Pomerium are platforms: control planes, stores (Postgres, etcd), plugin runtimes, and dynamic configuration. That machinery buys consumer management, quotas, transforms, WAF integrations, and mesh-wide policy — and it is also the operational and security surface you now own. rrp trades all of it away on purpose (see [Scope and non-goals](README.md#scope-and-non-goals)).

## The tiny-surface trade-off, concretely

rrp's surface is small in ways an auditor can check rather than take on faith:

- **RustCrypto for all signature verification** (`rsa`, `p256`, `p384`, `ed25519-dalek`, `ml-dsa`), hyper for serving and proxying, rustls for TLS upstream/JWKS fetches, serde for config/JSON — see `Cargo.toml`. There is no plugin/extension mechanism that loads third-party code into the process.
- **One release binary**, shipped on a distroless `nonroot` image with no shell or package manager; one YAML config file, strictly validated with unknown fields rejected.
- **No stateful dependencies:** no database, etcd, Redis, message queue, or control plane; state is config plus in-memory JWKS caches, so replicas are interchangeable and stateless (see [Architecture](architecture.md)).
- **Predictable failure behaviour:** invalid tokens, untrusted keys, and rejected reloads fail closed — the previous configuration keeps serving rather than a half-applied one (see [Operations](operations.md#hot-reload)).
- **Bounded everything:** header/URL/body limits, in-flight caps, a bounded rate-limiter map, and bounded metric label cardinality, so a hostile client cannot grow process memory without bound (see [Routing and resilience](routing-and-resilience.md)).

What you give up for that surface is equally explicit: plain HTTP/1.1 ingress by default (optional h2c prior knowledge, no TLS termination, no gRPC — see [Protocol scope](README.md#protocol-scope)), no HTTP/2 negotiation to https upstreams, no token introspection or JWE, no weighted/least-connections balancing or active health checks, no response caching or WAF/body inspection, and no consumer/credential management — issuers and audiences are declared in config, not administered through an API. If any of those are requirements, rrp is the wrong tool and the table above points at the right one. One surface item to keep in mind in the other direction: rrp's optional admin listener has no built-in authentication, so it must be bound to loopback or protected by network policy — see [Operations](operations.md).

## Benchmarks

> **Read this first.** No benchmark here — rrp's included — was run against another product in this table on the same machine with the same workload. The competitor figures are vendor- or third-party-published results from their own setups, most of them *without* JWT verification, on hardware ranging from one shared laptop to dedicated 16-vCPU cloud instances. Treat them as evidence about each product's design centre and about how much methodology moves the numbers — not as a ranking. rrp's own measured numbers, with full methodology, are in [Performance and sizing](performance.md).

### rrp (measured, this repository)

Measured on an Apple-silicon macOS laptop with rrp, the upstream, and the load generator sharing one machine over loopback, plain HTTP, pre-generated tokens — deliberately conservative conditions. Full tables and caveats: [Performance and sizing](performance.md).

| Measurement | Result |
|---|---|
| End-to-end at 1,000 RPS, every supported algorithm, 5 s each (25 scenarios) | 0 errors in all scenarios at the full offered rate; p99 ≤ ~1.04 ms (mixed), ≤ 0.77 ms per single algorithm |
| Mixed 9-algorithm workload at 5,000 RPS, concurrency 500 | 0 errors; mean latency 0.379 ms |
| Saturation probe (mixed, 20,000 RPS offered, shared laptop) | Achieved ~19.2k RPS with climbing latency — the machine (proxy + upstream + generator on one host), not a clean per-process ceiling |
| Spot comparison vs gorp (same lab/machine) | Baseline proxying equal (~0.19 ms p50); rrp faster on ML-DSA-65 (0.27 vs 0.35 ms p50), ~1.5× Go latency on RSA mixes at 1k RPS, ~1.8× mean latency at 5k RPS mixed — all far from saturation at lab defaults |

The planning-relevant number is CPU seconds per verified request for *your* algorithm mix: divide your per-pod CPU budget by it to get a per-pod request-rate ceiling (worked examples in [Performance and sizing → Sizing model](performance.md#sizing-model)).

### Published benchmarks for the other products

| Source | Setup (as published) | Published result | Auth included? |
|---|---|---|---|
| [Kong Gateway official benchmarks](https://developer.konghq.com/gateway/performance/benchmarks) (3.16, accessed Dec 2026) | Kubernetes on AWS; Kong alone on a dedicated `c5.4xlarge` (16 workers), load generators on separate `c5.metal` nodes, HTTPS, each case averaged over 5 × 15 min runs | No plugins: **144,274 RPS**, p99 4.5 ms (1 route). Rate-limit + key-auth: **102,089 RPS**, p99 8.5 ms (1 route/consumer); 97,290 RPS at 100 routes/consumers | Key-auth (API-key lookup), **not** JWT signature verification |
| [APISIX vs Kong 3.0, by API7](https://api7.ai/blog/apisix-kong-3-0-performance-comparison) (2022, vendor-run) | One worker only; gateway, upstream (OpenResty), and `wrk2` load generator all on one 8-vCPU/32 GiB cloud VM | Pure proxy, 1 route: APISIX **14,104** vs Kong **9,857** QPS (10-round average). Rate-limit + key-auth: **8,933 vs 3,977**. 5,000 routes: **13,787 vs 9,840** | Key-auth only |
| [HAProxy Kubernetes Ingress Controller benchmark](https://www.haproxy.com/company/news/haproxy-kubernetes-ingress-controller-twice-as-fast-with-lowest-cpu-vs-four-competitors) (2020, vendor-run by HAProxy Technologies) | Five ingress controllers at default config; five load-generator pods × 50 concurrent requests; pods scaled and headers/rewrites changed during the run | Average RPS: HAProxy ~42,000; Traefik ~19,000; Envoy ~18,500; NGINX Inc. ~15,200; NGINX ~11,700 | None — plain ingress proxying |
| [NGINX / NGINX Plus official performance testing](https://blog.nginx.org/blog/testing-the-performance-of-nginx-and-nginx-plus-web-servers) | NGINX as a *web server* serving static responses, scaling CPU count | HTTP, 0 KB / 1 KB responses: 1 CPU **145,551 / 74,091 RPS**; 8 CPUs **1,048,421 / 524,745 RPS** | None — static file serving, not proxied auth |
| [Envoy benchmarking guidance](https://www.envoyproxy.io/docs/envoy/latest/faq/performance/how_to_benchmark_envoy) | — | Envoy publishes **no canonical QPS or latency figure**; its official guidance is that a single number cannot characterise a proxy and recommends measuring with Nighthawk, below the knee of the QPS/latency curve, with a configuration specific to your workload | — |
| oauth2-proxy, Pomerium | — | No reproducible official benchmark with a stated methodology was found in their documentation (Dec 2026); treat third-party blog numbers for these two with particular care | — |

### How to read those numbers

- **Methodology swamps product differences.** Kong appears at 144,274 RPS in its own 16-worker, dedicated-node test and at 9,857 QPS in API7's single-worker, everything-on-one-VM test — a ~15× swing for the *same product*. Workers, cores, whether the load generator shares the CPU, TLS on/off, and connection reuse matter more than the logo.
- **Unauthenticated proxying is not authenticated proxying.** Every competitor figure above either skips auth or uses a key-auth lookup. JWT verification is real CPU work per request: at a fixed CPU budget, verified throughput is bounded by that cost no matter which gateway does it. Compare *CPU seconds per verified request at your algorithm mix*, not headline RPS.
- **TLS placement moves numbers too.** Kong's figures are HTTPS end-to-end (rrp's exclude TLS intentionally — it sits behind the terminator); NGINX's are static serving with no upstream at all. A fair test puts TLS termination in the same place for every candidate.

## Choosing

- **Choose rrp** if your ingress already terminates TLS, your clients present Bearer compact JWS tokens, you need local verification against known issuers (without a per-request introspection call), and you would rather operate one auditable binary than a gateway platform. HTTP/1.1 APIs, multi-issuer setups, and post-quantum (ML-DSA) token migration are the sweet spot — see [Enterprise recipes](enterprise-recipes.md).
- **Choose Envoy** if you need HTTP/2/gRPC, TLS/mTLS termination, mesh-wide L7 routing and observability, or `ext_authz`-style external policy — and you are prepared to operate a control plane.
- **Choose NGINX / Traefik / Caddy-class proxies** if your primary jobs are TLS termination, static serving, and general reverse proxying, with authentication handled by a service you already run (`auth_request`/`ForwardAuth`) rather than verified locally in the proxy.
- **Choose Kong or APISIX** if you need a full API-gateway surface: consumer/credential management, many auth schemes, quotas, transforms, plugin ecosystems, and the admin tooling around them.
- **Choose oauth2-proxy** if the problem is browser sign-in — OIDC login flows and session cookies in front of web apps — rather than Bearer-token verification for APIs.
- **Choose Pomerium** if you need identity-aware, per-request policy authorization (device, directory group, context) and Envoy-grade protocol coverage as a platform.

## Benchmarking rrp fairly in your environment

If you evaluate rrp against a candidate from the table above, run the comparison on your own terms:

1. Use the same token size, algorithm mix, and key sizes (especially RSA modulus) for every candidate; report CPU seconds per verified request per candidate, not just RPS.
2. Put TLS termination in the same place, use the same upstream and payload, and put the load generator on separate CPU from the proxy under test.
3. Measure *below* saturation, and record p50/p95/p99 plus error rate at your target rate — the methodology Envoy's own guidance recommends.
4. Reuse rrp's lab rather than inventing a harness: [`lochgeo/gorp-lab`](https://github.com/lochgeo/gorp-lab) provides the JWKS server, token pools, and load generator behind the numbers in [Performance and sizing](performance.md#benchmark-methodology).

## References

- rrp: [Performance and sizing](performance.md) (methodology, sizing model), [Architecture](architecture.md); Go implementation: [gorp](https://github.com/lochgeo/gorp).
- Kong Gateway performance benchmarks and methodology: <https://developer.konghq.com/gateway/performance/benchmarks>
- API7, “Performances of the Open-Source API Gateway: APISIX 3.0 and Kong 3.0” (2022): <https://api7.ai/blog/apisix-kong-3-0-performance-comparison>
- HAProxy Technologies, ingress-controller benchmark announcement and methodology (2020): <https://www.haproxy.com/company/news/haproxy-kubernetes-ingress-controller-twice-as-fast-with-lowest-cpu-vs-four-competitors>
- NGINX official performance testing blog: <https://blog.nginx.org/blog/testing-the-performance-of-nginx-and-nginx-plus-web-servers>
- Envoy, “What are best practices for benchmarking Envoy?”: <https://www.envoyproxy.io/docs/envoy/latest/faq/performance/how_to_benchmark_envoy>
