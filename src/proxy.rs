use crate::auth::{
    AuthError, Identity, Verifier, REASON_AUDIENCE_NOT_ALLOWED, REASON_INSUFFICIENT_SCOPE,
    REASON_INVALID_TOKEN, REASON_ISSUER_NOT_ALLOWED, REASON_MISSING_TOKEN, REASON_OVERLOADED,
};
use crate::config::{canonical_header_key, Config, GDuration, RouteConfig};
use crate::golog::{LogVal, Logger};
use crate::locks::LockExt;
use crate::metrics::{Metrics, RouteMetrics};
use crate::netclient::{box_body, empty_body, BoxBody, BoxError, HttpsClient};
use crate::timeutil::now_unix_nanos;
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use http::header::HeaderName;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body::Frame;
use http_body_util::BodyStream;
use hyper::body::Incoming;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DEFAULT_UPSTREAM_TIMEOUT_NS: i128 = 30_000_000_000;
const DEFAULT_UPSTREAM_COOLDOWN_NS: i128 = 5_000_000_000;
const DEFAULT_MAX_IDLE_CONNS: i64 = 256;
const DEFAULT_MAX_IDLE_PER_HOST: i64 = 128;
const MAX_RETRIES: i64 = 3;

pub struct HandleOutcome {
    pub response: Response<BoxBody>,
    pub upgrade: Option<(hyper::upgrade::OnUpgrade, hyper::upgrade::OnUpgrade)>,
}

impl HandleOutcome {
    fn plain(response: Response<BoxBody>) -> Self {
        HandleOutcome {
            response,
            upgrade: None,
        }
    }
}

// ---------- helpers ----------

fn normalize_collision(name: &str) -> String {
    name.to_lowercase().replace('_', "-")
}

fn parse_header_name(s: &str) -> Option<HeaderName> {
    HeaderName::from_bytes(s.to_lowercase().as_bytes()).ok()
}

fn header_values_contains_token(values: Vec<String>, token: &str) -> bool {
    for v in values {
        for part in v.split(',') {
            if part.trim().eq_ignore_ascii_case(token) {
                return true;
            }
        }
    }
    false
}

fn collect_header_strings(map: &HeaderMap, name: &str) -> Vec<String> {
    match map
        .get_all(name)
        .iter()
        .map(|v| v.to_str().map(|s| s.to_string()))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(v) => v,
        Err(_) => map
            .get_all(name)
            .iter()
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
            .collect(),
    }
}

fn is_trusted_header_name(name: &str) -> bool {
    let n = normalize_collision(name);
    n.starts_with("x-gorp-") || n == "authorization" || n == "proxy-authorization"
}

fn percent_decode_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn has_dot_segment(path: &str) -> bool {
    for seg in path.split(['/', '\\']) {
        let seg = match seg.find(';') {
            Some(idx) => &seg[..idx],
            None => seg,
        };
        if seg == "." || seg == ".." {
            return true;
        }
    }
    false
}

fn first_path_segment(path: &str) -> String {
    let rest = path.strip_prefix('/').unwrap_or(path);
    match rest.find('/') {
        Some(idx) => rest[..idx].to_string(),
        None => rest.to_string(),
    }
}

fn sanitize_header_value(v: &str) -> String {
    v.chars()
        .filter(|c| (*c as u32) >= 0x20 && *c as u32 != 0x7f)
        .collect()
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f)
}

// ---------- rate limiter ----------

const RATE_LIMITER_MAX_ENTRIES: usize = 65536;
const RATE_LIMITER_IDLE_TTL_NS: i128 = 600_000_000_000;
const RATE_LIMITER_SWEEP_NS: i128 = 60_000_000_000;
const RATE_LIMITER_SHARDS: usize = 64;
const RATE_LIMITER_EVICT_SAMPLE: usize = 8;

struct TokenBucket {
    tokens: f64,
    last_ns: i128,
    last_seen_ns: i128,
}

struct LimiterShard {
    entries: HashMap<IpAddr, TokenBucket>,
    last_sweep_ns: i128,
    capacity: usize,
}

pub struct IpRateLimiter {
    config: Mutex<(f64, f64)>,
    shards: Vec<Mutex<LimiterShard>>,
}

impl IpRateLimiter {
    pub fn new(rate_per_second: f64, burst: f64) -> Self {
        let shard_count = RATE_LIMITER_SHARDS.min(RATE_LIMITER_MAX_ENTRIES);
        let base = RATE_LIMITER_MAX_ENTRIES / shard_count;
        let remainder = RATE_LIMITER_MAX_ENTRIES % shard_count;
        let mut shards = Vec::with_capacity(shard_count);
        for i in 0..shard_count {
            let capacity = base + if i < remainder { 1 } else { 0 };
            shards.push(Mutex::new(LimiterShard {
                entries: HashMap::new(),
                last_sweep_ns: 0,
                capacity,
            }));
        }
        IpRateLimiter {
            config: Mutex::new((rate_per_second, burst)),
            shards,
        }
    }

    pub fn reconfigure(&self, rate: f64, burst: f64) {
        *self.config.lock_recover() = (rate, burst);
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        let (rate, burst) = *self.config.lock_recover();
        if rate <= 0.0 {
            return true;
        }
        let shard_idx = shard_index(&ip, self.shards.len());
        let now_ns = now_unix_nanos();
        let mut shard = self.shards[shard_idx].lock_recover();
        if shard.last_sweep_ns == 0 {
            shard.last_sweep_ns = now_ns;
        } else if now_ns - shard.last_sweep_ns >= RATE_LIMITER_SWEEP_NS {
            shard.last_sweep_ns = now_ns;
            shard
                .entries
                .retain(|_, b| now_ns - b.last_seen_ns <= RATE_LIMITER_IDLE_TTL_NS);
        }
        if !shard.entries.contains_key(&ip) {
            if shard.entries.len() >= shard.capacity {
                evict_sample(&mut shard.entries);
            }
            shard.entries.insert(
                ip,
                TokenBucket {
                    tokens: burst,
                    last_ns: now_ns,
                    last_seen_ns: now_ns,
                },
            );
        }
        let bucket = shard.entries.get_mut(&ip).unwrap();
        let elapsed_secs = (now_ns - bucket.last_ns) as f64 / 1e9;
        if elapsed_secs > 0.0 {
            bucket.tokens += elapsed_secs * rate;
        }
        if bucket.tokens > burst {
            bucket.tokens = burst;
        }
        bucket.last_ns = now_ns;
        bucket.last_seen_ns = now_ns;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn shard_index(ip: &IpAddr, shards: usize) -> usize {
    const OFFSET: u32 = 2166136261;
    const PRIME: u32 = 16777619;
    let mut h = OFFSET;
    match ip {
        IpAddr::V4(v4) => {
            for b in v4.octets() {
                h = (h ^ b as u32).wrapping_mul(PRIME);
            }
        }
        IpAddr::V6(v6) => {
            for b in v6.octets() {
                h = (h ^ b as u32).wrapping_mul(PRIME);
            }
        }
    }
    (h % shards as u32) as usize
}

fn evict_sample(entries: &mut HashMap<IpAddr, TokenBucket>) {
    let mut victim: Option<IpAddr> = None;
    let mut oldest: i128 = i128::MAX;
    for (ip, b) in entries.iter().take(RATE_LIMITER_EVICT_SAMPLE) {
        if b.last_seen_ns < oldest {
            oldest = b.last_seen_ns;
            victim = Some(*ip);
        }
    }
    if let Some(v) = victim {
        entries.remove(&v);
    }
}

pub fn client_ip(peer: Option<SocketAddr>) -> IpAddr {
    match peer {
        Some(addr) => match addr.ip() {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            other => other,
        },
        None => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    }
}

// ---------- error log limiter ----------

const ERROR_LOG_WINDOW_NS: i128 = 10_000_000_000;

pub struct ErrorLogLimiter {
    state: Mutex<(i128, u64)>, // last_log_ns, suppressed
}

impl ErrorLogLimiter {
    pub fn new() -> Self {
        ErrorLogLimiter {
            state: Mutex::new((0, 0)),
        }
    }
    pub fn allow(&self) -> (bool, u64) {
        let now = now_unix_nanos();
        let mut st = self.state.lock_recover();
        if st.0 == 0 || now - st.0 >= ERROR_LOG_WINDOW_NS {
            let suppressed = st.1;
            st.1 = 0;
            st.0 = now;
            (true, suppressed)
        } else {
            st.1 += 1;
            (false, 0)
        }
    }
}

// ---------- transport cache ----------

pub struct TransportCache {
    map: Mutex<HashMap<String, HttpsClient>>,
}

impl TransportCache {
    pub fn new() -> Self {
        TransportCache {
            map: Mutex::new(HashMap::new()),
        }
    }
    fn get_or_create(&self, key: &str, make: impl FnOnce() -> HttpsClient) -> HttpsClient {
        let mut m = self.map.lock_recover();
        if let Some(c) = m.get(key) {
            return c.clone();
        }
        let c = make();
        m.insert(key.to_string(), c.clone());
        c
    }
    pub fn snapshot(&self) -> HashSet<String> {
        self.map.lock_recover().keys().cloned().collect()
    }
    pub fn retain(&self, want: &HashSet<String>) {
        let mut m = self.map.lock_recover();
        m.retain(|k, _| want.contains(k));
    }
}

fn upstream_timeout_or_default(rc: &RouteConfig) -> GDuration {
    if rc.upstream_timeout.nanos() <= 0 {
        GDuration(DEFAULT_UPSTREAM_TIMEOUT_NS)
    } else {
        rc.upstream_timeout
    }
}
fn max_idle_conns_or_default(rc: &RouteConfig) -> i64 {
    if rc.max_idle_conns <= 0 {
        DEFAULT_MAX_IDLE_CONNS
    } else {
        rc.max_idle_conns
    }
}
fn max_idle_per_host_or_default(rc: &RouteConfig) -> i64 {
    if rc.max_idle_conns_per_host <= 0 {
        DEFAULT_MAX_IDLE_PER_HOST
    } else {
        rc.max_idle_conns_per_host
    }
}

pub fn transport_key(rc: &RouteConfig) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        rc.effective_upstreams().join("\u{0}"),
        upstream_timeout_or_default(rc).nanos(),
        max_idle_conns_or_default(rc),
        max_idle_per_host_or_default(rc),
        rc.max_conns_per_host
    )
}

// ---------- upstream targets / route transport ----------

pub struct UpstreamTarget {
    pub url_str: String,
    scheme: String,
    authority: String,
    path: String,
    raw_query: String,
    down_until_ns: AtomicI64,
}

impl UpstreamTarget {
    fn parse(raw: &str) -> Result<Self, String> {
        let u = url::Url::parse(raw).map_err(|e| format!("parse upstream {raw:?}: {e}"))?;
        let authority = u.authority().to_string();
        Ok(UpstreamTarget {
            url_str: raw.to_string(),
            scheme: u.scheme().to_string(),
            authority,
            path: u.path().to_string(),
            raw_query: u.query().unwrap_or("").to_string(),
            down_until_ns: AtomicI64::new(0),
        })
    }
    fn mark_down(&self, now_ns: i128, cooldown_ns: i128) {
        if cooldown_ns <= 0 {
            return;
        }
        self.down_until_ns.store(
            (now_ns + cooldown_ns).min(i64::MAX as i128) as i64,
            Ordering::Relaxed,
        );
    }
    fn mark_up(&self) {
        self.down_until_ns.store(0, Ordering::Relaxed);
    }
    fn healthy(&self, now_ns: i128) -> bool {
        let down = self.down_until_ns.load(Ordering::Relaxed);
        down == 0 || now_ns >= down as i128
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct TargetHealth {
    pub url: String,
    pub healthy: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub down_until: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub down_for: String,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct RouteHealth {
    pub targets: Vec<TargetHealth>,
    pub probe_in_flight: bool,
}

#[derive(Debug)]
pub enum UpstreamFailure {
    Timeout,
    BodyTooLarge,
    Other(String),
    AllDown,
}

pub struct RouteTransport {
    client: HttpsClient,
    targets: Vec<Arc<UpstreamTarget>>,
    rr: AtomicU64,
    retries: i64,
    cooldown_ns: i128,
    upstream_timeout: Duration,
    metrics: RouteMetrics,
    probe_in_flight: AtomicBool,
    last_probe_ns: AtomicI64,
}

impl RouteTransport {
    fn pick_target(&self, now_ns: i128) -> Arc<UpstreamTarget> {
        let start = (self.rr.fetch_add(1, Ordering::Relaxed) % self.targets.len() as u64) as usize;
        for i in 0..self.targets.len() {
            let t = &self.targets[(start + i) % self.targets.len()];
            if t.healthy(now_ns) {
                return t.clone();
            }
        }
        self.targets[start].clone()
    }

    fn all_targets_down(&self, now_ns: i128) -> bool {
        self.targets.iter().all(|t| !t.healthy(now_ns))
    }

    fn try_acquire_probe(&self, now_ns: i128) -> bool {
        if self.probe_in_flight.load(Ordering::Relaxed) {
            return false;
        }
        let last = self.last_probe_ns.load(Ordering::Relaxed);
        if last != 0 && self.cooldown_ns > 0 && now_ns - (last as i128) < self.cooldown_ns {
            return false;
        }
        if !self
            .probe_in_flight
            .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
            .unwrap_or(false)
        {
            return false;
        }
        let last = self.last_probe_ns.load(Ordering::Relaxed);
        if last != 0 && self.cooldown_ns > 0 && now_ns - (last as i128) < self.cooldown_ns {
            self.probe_in_flight.store(false, Ordering::Relaxed);
            return false;
        }
        self.last_probe_ns
            .store(now_ns.min(i64::MAX as i128) as i64, Ordering::Relaxed);
        true
    }

    fn release_probe(&self) {
        self.probe_in_flight.store(false, Ordering::Relaxed);
    }

    pub fn health_snapshot(&self) -> RouteHealth {
        let now = now_unix_nanos();
        let mut snap = RouteHealth {
            targets: Vec::with_capacity(self.targets.len()),
            probe_in_flight: self.probe_in_flight.load(Ordering::Relaxed),
        };
        for target in &self.targets {
            let down = target.down_until_ns.load(Ordering::Relaxed);
            if down != 0 && now < down as i128 {
                snap.targets.push(TargetHealth {
                    url: target.url_str.clone(),
                    healthy: false,
                    down_until: crate::timeutil::format_rfc3339_nano(down as i128),
                    down_for: crate::timeutil::format_go_duration_ns((down as i128 - now).max(0)),
                });
            } else {
                snap.targets.push(TargetHealth {
                    url: target.url_str.clone(),
                    healthy: true,
                    down_until: String::new(),
                    down_for: String::new(),
                });
            }
        }
        snap
    }
}

// ---------- compiled route / handler ----------

pub struct CompiledRoute {
    pub path: String,
    pub config: RouteConfig,
    requires_auth: bool,
    forward_authorization: bool,
    allowed_issuers: HashSet<String>,
    allowed_audiences: HashSet<String>,
    required_scopes: Vec<String>,
    allowed_headers: Option<HashSet<String>>,
    max_in_flight: i64,
    inflight: Arc<AtomicI64>,
    request_timeout: GDuration,
    transport: Arc<RouteTransport>,
    metrics: RouteMetrics,
    error_log_limiter: Arc<ErrorLogLimiter>,
}

#[derive(Clone)]
struct IdentityNames {
    authenticated: String,
    subject: String,
    issuer: String,
    client_id: String,
    audience: String,
    scope: String,
    token_expiry: String,
}

struct Finalizer {
    fired: AtomicBool,
    metrics: RouteMetrics,
    route_label: String,
    method: String,
    status_atomic: std::sync::atomic::AtomicU16,
    started: tokio::time::Instant,
    bytes: Arc<AtomicI64>,
    request_id: String,
    sample_every: u64,
    sample_counter: Arc<AtomicU64>,
    logger: Arc<Logger>,
    // Release closures for global/route in-flight slots, executed when the
    // finalizer is dropped (i.e. after the response body finishes
    // streaming), mirroring gorp's deferred releases in ServeHTTP.
    guards: Mutex<Vec<Box<dyn FnOnce() + Send>>>,
}

impl Finalizer {
    fn add_guard<F: FnOnce() + Send + 'static>(&self, guard: F) {
        self.guards.lock_recover().push(Box::new(guard));
    }

    fn fire(&self) {
        if self.fired.swap(true, Ordering::SeqCst) {
            return;
        }
        let duration = self.started.elapsed();
        let bytes = self.bytes.load(Ordering::Relaxed);
        let status = self.current_status();
        self.metrics
            .observe_request(&self.method, status, duration.as_secs_f64());
        self.metrics.add_response_bytes(bytes);
        if self.sample_every > 0 {
            let n = self.sample_counter.fetch_add(1, Ordering::Relaxed) + 1;
            if n.is_multiple_of(self.sample_every) {
                self.logger.info(
                    "access",
                    &[
                        ("request_id", LogVal::from(self.request_id.clone())),
                        ("route", LogVal::from(self.route_label.clone())),
                        ("method", LogVal::from(self.method.clone())),
                        ("status", LogVal::from(status as i64)),
                        (
                            "duration_ms",
                            LogVal::Float(duration.as_micros() as f64 / 1000.0),
                        ),
                        ("bytes", LogVal::from(bytes)),
                    ],
                );
            }
        }
    }
}

impl Drop for Finalizer {
    fn drop(&mut self) {
        self.fire();
        let guards = std::mem::take(&mut *self.guards.lock_recover());
        for guard in guards {
            guard();
        }
    }
}

pub struct Handler {
    routes: Vec<Arc<CompiledRoute>>,
    by_segment: HashMap<String, Vec<Arc<CompiledRoute>>>,
    verifier: Arc<Verifier>,
    metrics: Arc<Metrics>,
    unmatched_metrics: RouteMetrics,
    logger: Arc<Logger>,
    rate_limiter: Option<Arc<IpRateLimiter>>,
    global_max_in_flight: i64,
    global_inflight: Arc<AtomicI64>,
    max_request_body_bytes: i64,
    max_url_length: i64,
    request_id_header: String,
    identity: IdentityNames,
    reserved_normalized: HashSet<String>,
    extra_header_names: HashSet<String>,
    response_strip: Vec<String>,
    response_set: Vec<(String, String)>,
    req_id_prefix: String,
    req_id_counter: AtomicU64,
    access_log_sample_every: u64,
    access_log_counter: Arc<AtomicU64>,
}

fn random_prefix_hex() -> String {
    let mut buf = [0u8; 4];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| {
            use std::io::Read;
            f.read_exact(&mut buf)
        })
        .is_ok();
    if !filled {
        let seed = (now_unix_nanos() as u64) ^ (std::process::id() as u64).rotate_left(32);
        buf.copy_from_slice(&seed.to_be_bytes()[..4]);
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn compile_allowlist(names: &[String]) -> HashSet<String> {
    names
        .iter()
        .map(|n| canonical_header_key(n).to_lowercase())
        .collect()
}

impl Handler {
    pub fn new(
        cfg: &Config,
        verifier: Arc<Verifier>,
        metrics: Arc<Metrics>,
        logger: Arc<Logger>,
        transport_cache: &Arc<TransportCache>,
        shared_limiter: Option<Arc<IpRateLimiter>>,
    ) -> Result<Arc<Self>, String> {
        let global_allowed = cfg
            .effective_header_allowlist()
            .map(|l| compile_allowlist(l));
        let id_cfg = &cfg.headers.identity;
        let identity = IdentityNames {
            authenticated: id_cfg.authenticated.clone(),
            subject: id_cfg.subject.clone(),
            issuer: id_cfg.issuer.clone(),
            client_id: id_cfg.client_id.clone(),
            audience: id_cfg.audience.clone(),
            scope: id_cfg.scope.clone(),
            token_expiry: id_cfg.token_expiry.clone(),
        };
        let mut reserved_normalized: HashSet<String> = HashSet::new();
        let mut extra_header_names: HashSet<String> = HashSet::new();
        for name in [
            &identity.authenticated,
            &identity.subject,
            &identity.issuer,
            &identity.client_id,
            &identity.audience,
            &identity.scope,
            &identity.token_expiry,
        ] {
            if !name.is_empty() {
                reserved_normalized.insert(normalize_collision(&canonical_header_key(name)));
            }
        }
        for header in id_cfg.extra_claims.keys() {
            let canonical = canonical_header_key(header);
            extra_header_names.insert(canonical.clone());
            reserved_normalized.insert(normalize_collision(&canonical));
        }
        let request_id_header = if cfg.server.request_id_header.is_empty() {
            String::new()
        } else {
            canonical_header_key(&cfg.server.request_id_header)
        };
        let response_strip: Vec<String> = cfg
            .headers
            .response_headers
            .strip
            .iter()
            .map(|n| canonical_header_key(n))
            .collect();
        let mut response_set: Vec<(String, String)> = cfg
            .headers
            .response_headers
            .set
            .iter()
            .map(|(k, v)| (canonical_header_key(k), v.clone()))
            .collect();
        response_set.sort_by(|a, b| a.0.cmp(&b.0));

        let mut routes: Vec<Arc<CompiledRoute>> = Vec::new();
        for rc in &cfg.routes {
            let route_metrics = metrics.route(&rc.path);
            let transport = Self::build_transport(rc, route_metrics.clone(), transport_cache)?;
            let allowed_headers = if let Some(list) = &rc.header_allowlist {
                Some(compile_allowlist(list))
            } else {
                global_allowed.clone()
            };
            routes.push(Arc::new(CompiledRoute {
                path: rc.path.clone(),
                config: rc.clone(),
                requires_auth: rc.requires_auth(),
                forward_authorization: rc.forward_authorization,
                allowed_issuers: rc.allowed_issuers.iter().cloned().collect(),
                allowed_audiences: rc.allowed_audiences.iter().cloned().collect(),
                required_scopes: rc.required_scopes.clone(),
                allowed_headers,
                max_in_flight: rc.max_in_flight,
                inflight: Arc::new(AtomicI64::new(0)),
                request_timeout: rc.request_timeout,
                transport,
                metrics: route_metrics,
                error_log_limiter: Arc::new(ErrorLogLimiter::new()),
            }));
        }
        routes.sort_by_key(|a| std::cmp::Reverse(a.path.len()));
        let mut by_segment: HashMap<String, Vec<Arc<CompiledRoute>>> = HashMap::new();
        for r in &routes {
            by_segment
                .entry(first_path_segment(&r.path))
                .or_default()
                .push(r.clone());
        }

        let sample_every: u64 = if cfg.logging.access_log_sample_rate > 0.0 {
            if cfg.logging.access_log_sample_rate >= 1.0 {
                1
            } else {
                let v = (1.0 / cfg.logging.access_log_sample_rate) as u64;
                if v == 0 {
                    1
                } else {
                    v
                }
            }
        } else {
            0
        };
        let rate_limiter = if cfg.server.rate_limit_per_second > 0.0 {
            Some(shared_limiter.unwrap_or_else(|| {
                Arc::new(IpRateLimiter::new(
                    cfg.server.rate_limit_per_second,
                    cfg.server.burst as f64,
                ))
            }))
        } else {
            None
        };
        Ok(Arc::new(Handler {
            routes,
            by_segment,
            verifier,
            unmatched_metrics: metrics.route("unmatched"),
            metrics,
            logger,
            rate_limiter,
            global_max_in_flight: cfg.server.max_in_flight,
            global_inflight: Arc::new(AtomicI64::new(0)),
            max_request_body_bytes: cfg.server.max_request_body_bytes,
            max_url_length: cfg.server.max_url_length,
            request_id_header,
            identity,
            reserved_normalized,
            extra_header_names,
            response_strip,
            response_set,
            req_id_prefix: random_prefix_hex(),
            req_id_counter: AtomicU64::new(0),
            access_log_sample_every: sample_every,
            access_log_counter: Arc::new(AtomicU64::new(0)),
        }))
    }

    fn build_transport(
        rc: &RouteConfig,
        route_metrics: RouteMetrics,
        cache: &Arc<TransportCache>,
    ) -> Result<Arc<RouteTransport>, String> {
        let mut targets = Vec::new();
        for raw in rc.effective_upstreams() {
            targets.push(Arc::new(UpstreamTarget::parse(&raw)?));
        }
        let max_idle_per_host = max_idle_per_host_or_default(rc).max(0) as usize;
        let key = transport_key(rc);
        let client = cache.get_or_create(&key, || {
            crate::netclient::build_client(max_idle_per_host.max(1))
        });
        let cooldown_ns = if rc.upstream_cooldown.nanos() <= 0 {
            DEFAULT_UPSTREAM_COOLDOWN_NS
        } else {
            rc.upstream_cooldown.nanos()
        };
        let retries = rc.retries.clamp(0, MAX_RETRIES);
        Ok(Arc::new(RouteTransport {
            client,
            targets,
            rr: AtomicU64::new(0),
            retries,
            cooldown_ns,
            upstream_timeout: upstream_timeout_or_default(rc).to_duration(),
            metrics: route_metrics,
            probe_in_flight: AtomicBool::new(false),
            last_probe_ns: AtomicI64::new(0),
        }))
    }

    pub fn route_health(&self) -> HashMap<String, RouteHealth> {
        let mut out = HashMap::new();
        for r in &self.routes {
            out.insert(r.path.clone(), r.transport.health_snapshot());
        }
        out
    }

    fn match_route(&self, path: &str) -> Option<Arc<CompiledRoute>> {
        fn matches(route: &CompiledRoute, path: &str) -> bool {
            route.path == "/" || path == route.path || path.starts_with(&format!("{}/", route.path))
        }
        let seg = first_path_segment(path);
        if let Some(bucket) = self.by_segment.get(&seg) {
            for r in bucket {
                if matches(r, path) {
                    return Some(r.clone());
                }
            }
        }
        if !seg.is_empty() {
            if let Some(bucket) = self.by_segment.get("") {
                for r in bucket {
                    if matches(r, path) {
                        return Some(r.clone());
                    }
                }
            }
        }
        None
    }

    fn next_request_id(&self, headers: &HeaderMap) -> String {
        if self.request_id_header.is_empty() {
            return String::new();
        }
        let name = self.request_id_header.to_lowercase();
        if let Some(v) = headers.get(&name) {
            let s = String::from_utf8_lossy(v.as_bytes()).trim().to_string();
            if !s.is_empty() && s.len() <= 128 && !has_control_chars(&s) {
                return s;
            }
        }
        let n = self.req_id_counter.fetch_add(1, Ordering::Relaxed) + 1;
        format!("{}-{:x}", self.req_id_prefix, n)
    }

    fn apply_response_headers(&self, headers: &mut HeaderMap, request_id: &str) {
        for name in &self.response_strip {
            if let Some(hn) = parse_header_name(name) {
                headers.remove(hn);
            }
        }
        for (name, value) in &self.response_set {
            if let (Some(hn), Ok(hv)) = (parse_header_name(name), HeaderValue::from_str(value)) {
                headers.insert(hn, hv);
            }
        }
        if !self.request_id_header.is_empty() && !request_id.is_empty() {
            if let (Some(hn), Ok(hv)) = (
                parse_header_name(&self.request_id_header),
                HeaderValue::from_str(request_id),
            ) {
                headers.insert(hn, hv);
            }
        }
    }

    fn strip_trusted_headers(&self, headers: &mut HeaderMap) {
        let keys: Vec<HeaderName> = headers.keys().cloned().collect();
        for k in keys {
            let name = k.as_str();
            if is_trusted_header_name(name)
                || self
                    .reserved_normalized
                    .contains(&normalize_collision(name))
            {
                headers.remove(&k);
            }
        }
    }

    fn prune_headers(&self, headers: &mut HeaderMap, allowed: &HashSet<String>) {
        let keys: Vec<HeaderName> = headers.keys().cloned().collect();
        for k in keys {
            if !allowed.contains(&k.as_str().to_lowercase()) {
                headers.remove(&k);
            }
        }
    }

    fn inject_identity_headers(&self, headers: &mut HeaderMap, id: &Identity) {
        let set = |headers: &mut HeaderMap, name: &str, value: &str| {
            if name.is_empty() {
                return;
            }
            let clean = sanitize_header_value(value);
            if let (Some(hn), Ok(hv)) = (parse_header_name(name), HeaderValue::from_str(&clean)) {
                headers.insert(hn, hv);
            }
        };
        set(headers, &self.identity.authenticated, "true");
        set(headers, &self.identity.subject, &id.subject);
        set(headers, &self.identity.issuer, &id.issuer);
        if !id.client_id.is_empty() {
            set(headers, &self.identity.client_id, &id.client_id);
        }
        if !id.audiences.is_empty() {
            let v = id.audiences.join(" ");
            set(headers, &self.identity.audience, &v);
        }
        if !id.scopes.is_empty() {
            let v = id.scopes.join(" ");
            set(headers, &self.identity.scope, &v);
        }
        set(
            headers,
            &self.identity.token_expiry,
            &crate::timeutil::format_rfc3339(id.token_expiry_ns),
        );
        for (header, value) in &id.extra_headers {
            if self.extra_header_names.contains(header) {
                set(headers, header, value);
            }
        }
    }

    fn trailer_filter(
        &self,
        route: &CompiledRoute,
    ) -> Arc<dyn Fn(HeaderMap) -> HeaderMap + Send + Sync> {
        let reserved = self.reserved_normalized.clone();
        let allowed = route.allowed_headers.clone();
        Arc::new(move |mut trailers: HeaderMap| {
            let keys: Vec<HeaderName> = trailers.keys().cloned().collect();
            for k in keys {
                let name = k.as_str();
                if is_trusted_header_name(name) || reserved.contains(&normalize_collision(name)) {
                    trailers.remove(&k);
                    continue;
                }
                if let Some(allow) = &allowed {
                    if !allow.contains(&name.to_lowercase()) {
                        trailers.remove(&k);
                    }
                }
            }
            trailers
        })
    }
}

// In-flight slots are released by closures stored in the response
// Finalizer (see Finalizer::add_guard), so streaming responses hold their
// slot until the body finishes, mirroring gorp's deferred releases.

#[derive(Clone)]
struct TapSpec {
    limit: Option<i64>,
    exceeded: Option<Arc<AtomicBool>>,
    deadline: Option<tokio::time::Instant>,
    count: Option<Arc<AtomicI64>>,
    // Held only so the finalizer lives as long as the body stream; fired on
    // drop of the enclosing TapState.
    #[allow(dead_code)]
    finalizer: Option<Arc<Finalizer>>,
    trailer_filter: Option<Arc<dyn Fn(HeaderMap) -> HeaderMap + Send + Sync>>,
}

type FrameStream = std::pin::Pin<Box<dyn Stream<Item = Result<Frame<Bytes>, BoxError>> + Send>>;

struct TapState {
    stream: FrameStream,
    seen: i64,
    done: bool,
    spec: TapSpec,
}

/// A `StreamBody` behind a mutex so it can satisfy the `Sync` bound hyper
/// places on request/response bodies. Polling only ever happens from the
/// owning task; the lock is held solely for the duration of one poll.
pub struct SyncStreamBody {
    stream: Mutex<FrameStream>,
    // Exact length captured from the wrapped body before tapping (the tap
    // never alters data bytes), so hyper can frame known-length bodies
    // with Content-Length instead of chunked encoding.
    exact_len: Option<u64>,
}

impl SyncStreamBody {
    fn new(stream: FrameStream, exact_len: Option<u64>) -> Self {
        SyncStreamBody {
            stream: Mutex::new(stream),
            exact_len,
        }
    }
}

impl http_body::Body for SyncStreamBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut guard = self.stream.lock_recover();
        guard.as_mut().poll_next(cx)
    }

    fn is_end_stream(&self) -> bool {
        false
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match self.exact_len {
            Some(len) => http_body::SizeHint::with_exact(len),
            None => http_body::SizeHint::default(),
        }
    }
}

fn tap_body<B>(body: B, spec: TapSpec) -> SyncStreamBody
where
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    let exact_len = body.size_hint().exact();
    let stream: std::pin::Pin<Box<dyn Stream<Item = Result<Frame<Bytes>, BoxError>> + Send>> =
        Box::pin(BodyStream::new(body).map(|r| r.map_err(|e| -> BoxError { e.into() })));
    let state = TapState {
        stream,
        seen: 0,
        done: false,
        spec,
    };
    let tapped = futures_util::stream::unfold(state, |mut st| async move {
        if st.done {
            return None;
        }
        loop {
            let next = if let Some(deadline) = st.spec.deadline {
                tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(deadline) => {
                        st.done = true;
                        let err: BoxError = Box::new(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "deadline exceeded",
                        ));
                        return Some((Err(err), st));
                    }
                    item = st.stream.next() => item,
                }
            } else {
                st.stream.next().await
            };
            let item = next?;
            match item {
                Err(e) => {
                    st.done = true;
                    return Some((Err(e), st));
                }
                Ok(frame) => {
                    if frame.is_data() {
                        let data = frame.into_data().unwrap_or_default();
                        let len = data.len() as i64;
                        st.seen += len;
                        if let Some(limit) = st.spec.limit {
                            if st.seen > limit {
                                if let Some(flag) = &st.spec.exceeded {
                                    flag.store(true, Ordering::Relaxed);
                                }
                                st.done = true;
                                let err: BoxError = Box::new(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "payload too large",
                                ));
                                return Some((Err(err), st));
                            }
                        }
                        if let Some(counter) = &st.spec.count {
                            counter.fetch_add(len, Ordering::Relaxed);
                        }
                        return Some((Ok(Frame::data(data)), st));
                    }
                    if frame.is_trailers() {
                        let trailers = frame.into_trailers().unwrap_or_default();
                        if let Some(filter) = &st.spec.trailer_filter {
                            let filtered = filter(trailers);
                            if filtered.is_empty() {
                                continue;
                            }
                            return Some((Ok(Frame::trailers(filtered)), st));
                        }
                        return Some((Ok(Frame::trailers(trailers)), st));
                    }
                    // Unknown frame type: nothing to forward, keep polling.
                    continue;
                }
            }
        }
    });
    SyncStreamBody::new(Box::pin(tapped), exact_len)
}

fn error_is_timeout(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = current {
        if let Some(h) = e.downcast_ref::<hyper::Error>() {
            if h.is_timeout() {
                return true;
            }
        }
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            if io.kind() == std::io::ErrorKind::TimedOut {
                return true;
            }
        }
        current = e.source();
    }
    false
}

fn json_bytes(value: serde_json::Value) -> Bytes {
    Bytes::from(serde_json::to_vec(&value).unwrap())
}

fn err_json(error: &str, reason: Option<&str>) -> Bytes {
    let mut obj = serde_json::Map::new();
    obj.insert(
        "error".to_string(),
        serde_json::Value::String(error.to_string()),
    );
    if let Some(r) = reason {
        obj.insert(
            "reason".to_string(),
            serde_json::Value::String(r.to_string()),
        );
    }
    json_bytes(serde_json::Value::Object(obj))
}

impl Handler {
    fn finalize_body(&self, body_bytes: Bytes, finalizer: &Arc<Finalizer>) -> BoxBody {
        let spec = TapSpec {
            limit: None,
            exceeded: None,
            deadline: None,
            count: Some(finalizer.bytes.clone()),
            finalizer: Some(finalizer.clone()),
            trailer_filter: None,
        };
        box_body(tap_body(http_body_util::Full::new(body_bytes), spec))
    }

    fn error_response(
        &self,
        status: StatusCode,
        body: Bytes,
        extra_headers: &[(HeaderName, HeaderValue)],
        finalizer: &Arc<Finalizer>,
    ) -> Response<BoxBody> {
        set_finalizer_status(finalizer, status.as_u16());
        // Gorp's status recorder applies response strip/set headers and the
        // request ID to every final response (its condition is numeric
        // `status >= 200`, which includes 4xx/5xx error responses).
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        for (k, v) in extra_headers {
            headers.insert(k.clone(), v.clone());
        }
        self.apply_response_headers(&mut headers, &finalizer.request_id);
        let mut builder = Response::builder().status(status);
        for (k, v) in headers.iter() {
            builder = builder.header(k.clone(), v.clone());
        }
        builder.body(self.finalize_body(body, finalizer)).unwrap()
    }

    fn auth_error_response(
        &self,
        err: &AuthError,
        finalizer: &Arc<Finalizer>,
    ) -> Response<BoxBody> {
        let status = if err.status == 0 { 401 } else { err.status };
        let mut extra: Vec<(HeaderName, HeaderValue)> = Vec::new();
        if status == 401 {
            extra.push((
                HeaderName::from_static("www-authenticate"),
                HeaderValue::from_static("Bearer error=\"invalid_token\""),
            ));
        }
        let error_name = match status {
            403 => "forbidden",
            401 => "unauthorized",
            400..=499 => "client_error",
            _ => "unauthorized",
        };
        let reason = if err.reason.is_empty() {
            REASON_INVALID_TOKEN
        } else {
            &err.reason
        };
        self.error_response(
            StatusCode::from_u16(status).unwrap_or(StatusCode::UNAUTHORIZED),
            err_json(error_name, Some(reason)),
            &extra,
            finalizer,
        )
    }

    fn upstream_error_response(
        &self,
        route: &CompiledRoute,
        failure: &UpstreamFailure,
        finalizer: &Arc<Finalizer>,
    ) -> Response<BoxBody> {
        let (status, code) = match failure {
            UpstreamFailure::BodyTooLarge => {
                route.metrics.inc_rejected("body_too_large");
                (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large")
            }
            UpstreamFailure::Timeout => {
                route.metrics.inc_upstream_error();
                (StatusCode::GATEWAY_TIMEOUT, "gateway_timeout")
            }
            _ => {
                route.metrics.inc_upstream_error();
                (StatusCode::BAD_GATEWAY, "bad_gateway")
            }
        };
        let (emit, suppressed) = route.error_log_limiter.allow();
        if emit {
            let detail = match failure {
                UpstreamFailure::Timeout => "timeout".to_string(),
                UpstreamFailure::BodyTooLarge => "body_too_large".to_string(),
                UpstreamFailure::AllDown => "all_upstreams_down".to_string(),
                UpstreamFailure::Other(msg) => msg.clone(),
            };
            let mut fields: Vec<(&str, LogVal)> = vec![
                ("route", LogVal::from(route.path.clone())),
                ("error", LogVal::from(detail)),
            ];
            if suppressed > 0 {
                fields.push(("suppressed", LogVal::from(suppressed)));
            }
            self.logger.warn("upstream proxy error", &fields);
        }
        self.error_response(status, err_json(code, None), &[], finalizer)
    }

    pub async fn handle(
        &self,
        mut req: Request<Incoming>,
        peer: Option<SocketAddr>,
        server_read_timeout: GDuration,
        server_write_timeout: GDuration,
    ) -> HandleOutcome {
        let started = tokio::time::Instant::now();
        let method_str = req.method().as_str().to_string();
        let request_id = self.next_request_id(req.headers());
        let raw_path = req.uri().path().to_string();
        let decoded_path = percent_decode_path(&raw_path);
        let dot_segment = has_dot_segment(&decoded_path);
        let route_opt: Option<Arc<CompiledRoute>> = if dot_segment {
            None
        } else {
            self.match_route(&decoded_path)
        };
        let (finalizer_metrics, route_label) = match &route_opt {
            Some(r) => (r.metrics.clone(), r.path.clone()),
            None => (self.unmatched_metrics.clone(), "unmatched".to_string()),
        };
        let finalizer = Arc::new(Finalizer {
            fired: AtomicBool::new(false),
            metrics: finalizer_metrics,
            route_label: route_label.clone(),
            method: method_str.clone(),
            status_atomic: std::sync::atomic::AtomicU16::new(0),
            started,
            bytes: Arc::new(AtomicI64::new(0)),
            request_id: request_id.clone(),
            sample_every: self.access_log_sample_every,
            sample_counter: self.access_log_counter.clone(),
            logger: self.logger.clone(),
            guards: Mutex::new(Vec::new()),
        });
        let respond = |status: StatusCode,
                       body: Bytes,
                       extra: &[(HeaderName, HeaderValue)],
                       finalizer: &Arc<Finalizer>|
         -> Response<BoxBody> {
            self.error_response(status, body, extra, finalizer)
        };

        // Rate limiting (before dot-segment/route rejection).
        if let Some(limiter) = &self.rate_limiter {
            if !limiter.allow(client_ip(peer)) {
                let rm = match &route_opt {
                    Some(r) => r.metrics.clone(),
                    None => self.unmatched_metrics.clone(),
                };
                rm.inc_rejected("rate_limited");
                return HandleOutcome::plain(respond(
                    StatusCode::TOO_MANY_REQUESTS,
                    err_json("too_many_requests", Some("rate_limited")),
                    &[(
                        HeaderName::from_static("retry-after"),
                        HeaderValue::from_static("1"),
                    )],
                    &finalizer,
                ));
            }
        }
        if dot_segment {
            return HandleOutcome::plain(respond(
                StatusCode::BAD_REQUEST,
                err_json("bad_request", Some("dot_segment")),
                &[],
                &finalizer,
            ));
        }
        let Some(route) = route_opt else {
            return HandleOutcome::plain(respond(
                StatusCode::NOT_FOUND,
                err_json("not_found", None),
                &[],
                &finalizer,
            ));
        };

        // Request limits.
        if self.max_url_length > 0 {
            let uri_len = req.uri().to_string().len() as i64;
            if uri_len > self.max_url_length {
                route.metrics.inc_rejected("uri_too_long");
                return HandleOutcome::plain(respond(
                    StatusCode::URI_TOO_LONG,
                    err_json("uri_too_long", None),
                    &[],
                    &finalizer,
                ));
            }
        }
        if self.max_request_body_bytes > 0 {
            if let Some(cl) = req.headers().get(http::header::CONTENT_LENGTH) {
                if let Ok(s) = cl.to_str() {
                    if let Ok(n) = s.trim().parse::<i64>() {
                        if n > self.max_request_body_bytes {
                            route.metrics.inc_rejected("body_too_large");
                            return HandleOutcome::plain(respond(
                                StatusCode::PAYLOAD_TOO_LARGE,
                                err_json("payload_too_large", None),
                                &[],
                                &finalizer,
                            ));
                        }
                    }
                }
            }
        }

        // Concurrency limits.
        if !self.acquire_global() {
            route.metrics.inc_rejected(REASON_OVERLOADED);
            return HandleOutcome::plain(respond(
                StatusCode::SERVICE_UNAVAILABLE,
                err_json("service_unavailable", Some(REASON_OVERLOADED)),
                &[(
                    HeaderName::from_static("retry-after"),
                    HeaderValue::from_static("1"),
                )],
                &finalizer,
            ));
        }
        {
            let counter = self.global_inflight.clone();
            let metrics = self.metrics.clone();
            finalizer.add_guard(move || {
                counter.fetch_add(-1, Ordering::Relaxed);
                metrics.global_inflight_dec();
            });
        }
        if !route.acquire_inflight() {
            route.metrics.inc_rejected(REASON_OVERLOADED);
            return HandleOutcome::plain(respond(
                StatusCode::SERVICE_UNAVAILABLE,
                err_json("service_unavailable", Some(REASON_OVERLOADED)),
                &[(
                    HeaderName::from_static("retry-after"),
                    HeaderValue::from_static("1"),
                )],
                &finalizer,
            ));
        }
        route.metrics.inflight_inc();
        {
            let counter = route.inflight.clone();
            let route_metrics = route.metrics.clone();
            finalizer.add_guard(move || {
                route_metrics.inflight_dec();
                counter.fetch_add(-1, Ordering::Relaxed);
            });
        }

        let ctx_start = tokio::time::Instant::now();
        let request_deadline: Option<tokio::time::Instant> = if route.request_timeout.nanos() > 0 {
            Some(ctx_start + route.request_timeout.to_duration())
        } else {
            None
        };

        // Server on-upgrade future (for WebSocket passthrough).
        let client_on_upgrade = hyper::upgrade::on(&mut req);

        let mut identity: Option<Identity> = None;
        if route.requires_auth {
            let auth_values: Vec<String> = collect_header_strings(req.headers(), "authorization");
            if auth_values.len() > 1 {
                let err = AuthError::new(
                    401,
                    REASON_INVALID_TOKEN,
                    "multiple Authorization headers are not allowed",
                );
                self.metrics.inc_auth_failure("", "", REASON_INVALID_TOKEN);
                return HandleOutcome::plain(self.auth_error_response(&err, &finalizer));
            }
            let auth_header = auth_values.into_iter().next().unwrap_or_default();
            let token = match extract_bearer(&auth_header) {
                Ok(t) => t,
                Err(e) => {
                    self.metrics.inc_auth_failure("", "", &e.reason);
                    return HandleOutcome::plain(self.auth_error_response(&e, &finalizer));
                }
            };
            match self.verifier.verify(&token).await {
                Ok(id) => identity = Some(id),
                Err(e) => {
                    return HandleOutcome::plain(self.auth_error_response(&e, &finalizer));
                }
            }
            let id = identity.as_ref().unwrap();
            if !route.allowed_issuers.is_empty() && !route.allowed_issuers.contains(&id.issuer) {
                self.metrics
                    .inc_auth_failure(&id.issuer, &id.algorithm, REASON_ISSUER_NOT_ALLOWED);
                let err = AuthError::new(
                    403,
                    REASON_ISSUER_NOT_ALLOWED,
                    "token issuer is not allowed for this route",
                );
                return HandleOutcome::plain(self.auth_error_response(&err, &finalizer));
            }
            if !route.allowed_audiences.is_empty()
                && !id
                    .audiences
                    .iter()
                    .any(|a| route.allowed_audiences.contains(a))
            {
                self.metrics.inc_auth_failure(
                    &id.issuer,
                    &id.algorithm,
                    REASON_AUDIENCE_NOT_ALLOWED,
                );
                let err = AuthError::new(
                    403,
                    REASON_AUDIENCE_NOT_ALLOWED,
                    "token audience is not allowed for this route",
                );
                return HandleOutcome::plain(self.auth_error_response(&err, &finalizer));
            }
            if !id.has_scopes(&route.required_scopes) {
                self.metrics
                    .inc_auth_failure(&id.issuer, &id.algorithm, REASON_INSUFFICIENT_SCOPE);
                return HandleOutcome::plain(respond(
                    StatusCode::FORBIDDEN,
                    err_json("forbidden", Some(REASON_INSUFFICIENT_SCOPE)),
                    &[],
                    &finalizer,
                ));
            }
        }

        // Forwarded authorization capture (first value only).
        let forwarded_authorization: Option<HeaderValue> = if route.forward_authorization {
            req.headers().get(http::header::AUTHORIZATION).cloned()
        } else {
            None
        };

        // Body presence comes from hyper's framing (decoded length), not
        // from CL/TE headers: HTTP/2 DATA frames without a content-length
        // have neither header, and header sniffing would drop such bodies
        // and wrongly treat the request as retryable. Exact(0) is the only
        // known-empty case; unknown length (chunked / h2 without CL) is
        // treated as a body, matching Go's Body != NoBody rule.
        let has_body = body_present(<Incoming as http_body::Body>::size_hint(req.body()).exact());
        let original_host: Option<String> =
            req.uri().authority().map(|a| a.to_string()).or_else(|| {
                req.headers()
                    .get(http::header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string())
            });
        let method = req.method().clone();
        let req_uri_path = req.uri().path().to_string();
        let req_uri_query = req.uri().query().unwrap_or("").to_string();

        let mut headers = req.headers().clone();
        self.strip_trusted_headers(&mut headers);
        if let Some(allowed) = &route.allowed_headers {
            self.prune_headers(&mut headers, allowed);
        }
        if let Some(v) = &forwarded_authorization {
            headers.insert(http::header::AUTHORIZATION, v.clone());
        }
        if !self.request_id_header.is_empty() && !request_id.is_empty() {
            if let (Some(hn), Ok(hv)) = (
                parse_header_name(&self.request_id_header),
                HeaderValue::from_str(&request_id),
            ) {
                headers.insert(hn, hv);
            }
        }
        if let Some(id) = &identity {
            self.inject_identity_headers(&mut headers, id);
        }

        // Upgrade type detection (after filtering, before hop-by-hop removal).
        let req_up_type = upgrade_type(&headers);
        if !req_up_type.is_empty() && !req_up_type.chars().all(|c| (' '..='~').contains(&c)) {
            let failure =
                UpstreamFailure::Other("client tried to switch to invalid protocol".to_string());
            return HandleOutcome::plain(
                self.upstream_error_response(&route, &failure, &finalizer),
            );
        }

        // Hop-by-hop removal + TE trailers + upgrade re-add + XFF.
        let te_trailers =
            header_values_contains_token(collect_header_strings(&headers, "te"), "trailers");
        remove_hop_by_hop(&mut headers);
        if te_trailers {
            headers.insert(
                HeaderName::from_static("te"),
                HeaderValue::from_static("trailers"),
            );
        }
        if !req_up_type.is_empty() {
            headers.insert(
                HeaderName::from_static("connection"),
                HeaderValue::from_static("Upgrade"),
            );
            if let Ok(hv) = HeaderValue::from_str(&req_up_type) {
                headers.insert(HeaderName::from_static("upgrade"), hv);
            }
        }
        if let Some(peer_addr) = peer {
            let ip_str = match peer_addr.ip() {
                IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                    Some(v4) => v4.to_string(),
                    None => v6.to_string(),
                },
                other => other.to_string(),
            };
            let prior = collect_header_strings(&headers, "x-forwarded-for");
            let value = if prior.is_empty() {
                ip_str
            } else {
                format!("{}, {}", prior.join(", "), ip_str)
            };
            if let Ok(hv) = HeaderValue::from_str(&value) {
                headers.insert(HeaderName::from_static("x-forwarded-for"), hv);
            }
        }

        if method == Method::CONNECT {
            let failure =
                UpstreamFailure::Other("client sent unsupported CONNECT request".to_string());
            return HandleOutcome::plain(
                self.upstream_error_response(&route, &failure, &finalizer),
            );
        }

        // Body tap spec for the upstream request.
        let exceeded = Arc::new(AtomicBool::new(false));
        let read_deadline: Option<tokio::time::Instant> = if server_read_timeout.nanos() > 0 {
            Some(started + server_read_timeout.to_duration())
        } else {
            None
        };
        let body_deadline = match (read_deadline, request_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let incoming_body = req.into_body();
        let trailer_filter = self.trailer_filter(&route);
        let tap_spec_req = TapSpec {
            limit: if self.max_request_body_bytes > 0 && has_body {
                Some(self.max_request_body_bytes)
            } else {
                None
            },
            exceeded: Some(exceeded.clone()),
            deadline: body_deadline,
            count: None,
            finalizer: None,
            trailer_filter: Some(trailer_filter),
        };
        let tapped_request_body = tap_body(incoming_body, tap_spec_req);
        // The (single-use) request body sits behind an Option slot that the
        // round-trip builder takes on its attempt.
        let body_slot: Arc<Mutex<Option<BoxBody>>> =
            Arc::new(Mutex::new(Some(box_body(tapped_request_body))));

        let preserve_host = route.config.preserves_host();
        let transport = route.transport.clone();
        let base_headers = headers.clone();
        let orig_host = original_host.clone();
        let req_path = req_uri_path.clone();
        let req_query = req_uri_query.clone();

        let make_request =
            |target: &UpstreamTarget, use_body: bool| -> Result<Request<BoxBody>, String> {
                let path = join_target_path(&target.path, &req_path);
                let query = if target.raw_query.is_empty() {
                    req_query.clone()
                } else if req_query.is_empty() {
                    target.raw_query.clone()
                } else {
                    format!("{}&{}", target.raw_query, req_query)
                };
                let mut uri_str = format!("{}://{}{}", target.scheme, target.authority, path);
                if !query.is_empty() {
                    uri_str.push('?');
                    uri_str.push_str(&query);
                }
                let uri: Uri = uri_str
                    .parse()
                    .map_err(|e: http::uri::InvalidUri| e.to_string())?;
                let mut hdrs = base_headers.clone();
                if !preserve_host {
                    hdrs.remove(http::header::HOST);
                } else if let Some(host) = &orig_host {
                    if let Ok(hv) = HeaderValue::from_str(host) {
                        hdrs.insert(http::header::HOST, hv);
                    }
                }
                let body: BoxBody = if use_body {
                    body_slot.lock_recover().take().unwrap_or_else(empty_body)
                } else {
                    empty_body()
                };
                let mut builder = Request::builder().method(method.clone()).uri(uri);
                for (k, v) in hdrs.iter() {
                    builder = builder.header(k.clone(), v.clone());
                }
                builder.body(body).map_err(|e| e.to_string())
            };

        let result = round_trip(
            &transport,
            &make_request,
            has_body,
            can_retry(&method, has_body),
            request_deadline,
            &exceeded,
        )
        .await;

        let (upstream_resp, upstream_on_upgrade) = match result {
            Ok(v) => v,
            Err(failure) => {
                return HandleOutcome::plain(
                    self.upstream_error_response(&route, &failure, &finalizer),
                );
            }
        };

        let status = upstream_resp.status();
        let mut resp_headers = upstream_resp.headers().clone();
        let resp_body = upstream_resp.into_body();
        set_finalizer_status(&finalizer, status.as_u16());

        if status.as_u16() == 101 {
            // Validate protocol switch compatibility.
            let res_up_type = upgrade_type(&resp_headers);
            let valid = res_up_type.chars().all(|c| (' '..='~').contains(&c))
                && res_up_type.eq_ignore_ascii_case(&req_up_type);
            if !valid {
                let failure =
                    UpstreamFailure::Other("backend tried to switch protocol".to_string());
                return HandleOutcome::plain(
                    self.upstream_error_response(&route, &failure, &finalizer),
                );
            }
            if status.as_u16() >= 200 {
                self.apply_response_headers(&mut resp_headers, &request_id);
            }
            let response = Response::builder()
                .status(status)
                .body(self.finalize_body(Bytes::new(), &finalizer))
                .unwrap();
            let mut response = response;
            *response.headers_mut() = resp_headers;
            return HandleOutcome {
                response,
                upgrade: Some((client_on_upgrade, upstream_on_upgrade.unwrap())),
            };
        }

        remove_hop_by_hop(&mut resp_headers);
        if status.as_u16() >= 200 {
            self.apply_response_headers(&mut resp_headers, &request_id);
        }
        let write_deadline: Option<tokio::time::Instant> = if server_write_timeout.nanos() > 0 {
            Some(started + server_write_timeout.to_duration())
        } else {
            None
        };
        let resp_deadline = match (write_deadline, request_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let tap_spec_resp = TapSpec {
            limit: None,
            exceeded: None,
            deadline: resp_deadline,
            count: Some(finalizer.bytes.clone()),
            finalizer: Some(finalizer.clone()),
            trailer_filter: None,
        };
        let body = box_body(tap_body(resp_body, tap_spec_resp));
        let mut builder = Response::builder().status(status);
        for (k, v) in resp_headers.iter() {
            builder = builder.header(k.clone(), v.clone());
        }
        match builder.body(body) {
            Ok(r) => HandleOutcome::plain(r),
            Err(_) => HandleOutcome::plain(self.upstream_error_response(
                &route,
                &UpstreamFailure::Other("invalid upstream response".to_string()),
                &finalizer,
            )),
        }
    }

    fn acquire_global(&self) -> bool {
        let n = self.global_inflight.fetch_add(1, Ordering::Relaxed) + 1;
        if self.global_max_in_flight > 0 && n > self.global_max_in_flight {
            self.global_inflight.fetch_add(-1, Ordering::Relaxed);
            return false;
        }
        self.metrics.global_inflight_inc();
        true
    }
}

impl CompiledRoute {
    fn acquire_inflight(&self) -> bool {
        let n = self.inflight.fetch_add(1, Ordering::Relaxed) + 1;
        if self.max_in_flight > 0 && n > self.max_in_flight {
            self.inflight.fetch_add(-1, Ordering::Relaxed);
            return false;
        }
        true
    }
}

fn set_finalizer_status(finalizer: &Arc<Finalizer>, status: u16) {
    finalizer.status_atomic.store(status, Ordering::Relaxed);
}

fn extract_bearer(header: &str) -> Result<String, AuthError> {
    if header.trim().is_empty() {
        return Err(AuthError::unauthorized(
            REASON_MISSING_TOKEN,
            "authorization bearer token is required",
        ));
    }
    let parts: Vec<&str> = header.split_whitespace().collect();
    if parts.len() != 2 || !parts[0].eq_ignore_ascii_case("Bearer") || parts[1].is_empty() {
        return Err(AuthError::unauthorized(
            REASON_INVALID_TOKEN,
            "authorization header must use the Bearer scheme",
        ));
    }
    Ok(parts[1].to_string())
}

fn upgrade_type(headers: &HeaderMap) -> String {
    let conn = collect_header_strings(headers, "connection");
    if !header_values_contains_token(conn, "Upgrade") {
        return String::new();
    }
    headers
        .get(http::header::UPGRADE)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .unwrap_or_default()
}

fn remove_hop_by_hop(headers: &mut HeaderMap) {
    let conn_values = collect_header_strings(headers, "connection");
    for v in &conn_values {
        for token in v.split(',') {
            let token = token.trim();
            if !token.is_empty() {
                if let Some(hn) = parse_header_name(token) {
                    headers.remove(hn);
                }
            }
        }
    }
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        if let Some(hn) = parse_header_name(name) {
            headers.remove(hn);
        }
    }
}

/// Whether an incoming body framed with decoded length `exact` counts as
/// present: only a known zero length is bodyless.
fn body_present(exact: Option<u64>) -> bool {
    exact != Some(0)
}

fn can_retry(method: &Method, has_body: bool) -> bool {
    matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE") && !has_body
}

pub fn redacted_url(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut u) => {
            if u.password().is_some() {
                let _ = u.set_password(Some("xxxxx"));
            }
            if !u.username().is_empty() {
                let _ = u.set_username("");
            }
            u.to_string()
        }
        Err(_) => raw.to_string(),
    }
}

fn join_target_path(target_path: &str, req_path: &str) -> String {
    if target_path.is_empty() || target_path == "/" {
        if req_path.is_empty() {
            "/".to_string()
        } else {
            req_path.to_string()
        }
    } else if req_path.is_empty() {
        target_path.to_string()
    } else {
        let a_slash = target_path.ends_with('/');
        let b_slash = req_path.starts_with('/');
        match (a_slash, b_slash) {
            (true, true) => format!("{}{}", target_path, &req_path[1..]),
            (false, false) => format!("{target_path}/{req_path}"),
            _ => format!("{target_path}{req_path}"),
        }
    }
}

async fn round_trip<F>(
    transport: &RouteTransport,
    make_request: &F,
    has_body: bool,
    retryable: bool,
    request_deadline: Option<tokio::time::Instant>,
    exceeded: &Arc<AtomicBool>,
) -> Result<(Response<Incoming>, Option<hyper::upgrade::OnUpgrade>), UpstreamFailure>
where
    F: Fn(&UpstreamTarget, bool) -> Result<Request<BoxBody>, String>,
{
    if transport.targets.is_empty() {
        return Err(UpstreamFailure::AllDown);
    }
    let now = now_unix_nanos();
    // All-down half-open probe gate.
    if transport.all_targets_down(now) {
        if !transport.try_acquire_probe(now) {
            return Err(UpstreamFailure::AllDown);
        }
        let result = attempt_once(
            transport,
            make_request,
            has_body,
            request_deadline,
            exceeded,
        )
        .await;
        transport.release_probe();
        return result;
    }
    let mut attempts = 1i64;
    if transport.retries > 0 && retryable {
        attempts += transport.retries;
    }
    let mut last_err = UpstreamFailure::Other("no upstream target available".to_string());
    for _ in 0..attempts {
        match attempt_once(
            transport,
            make_request,
            has_body,
            request_deadline,
            exceeded,
        )
        .await
        {
            Ok(v) => return Ok(v),
            Err(f) => {
                last_err = f;
            }
        }
    }
    Err(last_err)
}

async fn attempt_once<F>(
    transport: &RouteTransport,
    make_request: &F,
    has_body: bool,
    request_deadline: Option<tokio::time::Instant>,
    exceeded: &Arc<AtomicBool>,
) -> Result<(Response<Incoming>, Option<hyper::upgrade::OnUpgrade>), UpstreamFailure>
where
    F: Fn(&UpstreamTarget, bool) -> Result<Request<BoxBody>, String>,
{
    let target = transport.pick_target(now_unix_nanos());
    let use_body = has_body;
    let req = make_request(&target, use_body).map_err(UpstreamFailure::Other)?;
    let now = tokio::time::Instant::now();
    let deadline_expired = request_deadline.is_some_and(|d| d <= now);
    let mut timeout_dur = transport.upstream_timeout;
    if let Some(deadline) = request_deadline {
        let remaining = deadline.saturating_duration_since(now);
        if remaining < timeout_dur {
            timeout_dur = remaining;
        }
    }
    let start = tokio::time::Instant::now();
    let result = tokio::time::timeout(timeout_dur, transport.client.request(req)).await;
    transport
        .metrics
        .observe_upstream(start.elapsed().as_secs_f64());
    match result {
        Err(_elapsed) => {
            // A tripped body limit or an already-expired request deadline is
            // the client's fault, not the upstream's: don't eject a healthy
            // target from rotation for it.
            if exceeded.load(Ordering::Relaxed) {
                return Err(UpstreamFailure::BodyTooLarge);
            }
            if !deadline_expired {
                target.mark_down(now_unix_nanos(), transport.cooldown_ns);
            }
            Err(UpstreamFailure::Timeout)
        }
        Ok(Err(e)) => {
            if exceeded.load(Ordering::Relaxed) {
                return Err(UpstreamFailure::BodyTooLarge);
            }
            target.mark_down(now_unix_nanos(), transport.cooldown_ns);
            if error_is_timeout(&e) {
                Err(UpstreamFailure::Timeout)
            } else {
                Err(UpstreamFailure::Other(e.to_string()))
            }
        }
        Ok(Ok(mut resp)) => {
            target.mark_up();
            let is_upgrade = resp.status().as_u16() == 101;
            let on_upgrade = if is_upgrade {
                Some(hyper::upgrade::on(&mut resp))
            } else {
                None
            };
            Ok((resp, on_upgrade))
        }
    }
}

impl Finalizer {
    fn current_status(&self) -> u16 {
        let atomic = self.status_atomic.load(Ordering::Relaxed);
        if atomic != 0 {
            atomic
        } else {
            200
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_segments() {
        assert!(has_dot_segment("/a/../b"));
        assert!(has_dot_segment("/a/..;/b"));
        assert!(has_dot_segment("/a/./b"));
        assert!(has_dot_segment("/a\\..\\b"));
        assert!(!has_dot_segment("/report..pdf"));
        assert!(!has_dot_segment("/a/b"));
        assert!(!has_dot_segment("/"));
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode_path("/%2e%2e/admin"), "/../admin");
        assert_eq!(percent_decode_path("/a%2fb"), "/a/b");
        assert_eq!(percent_decode_path("/100%/x"), "/100%/x");
        assert_eq!(percent_decode_path("/plain"), "/plain");
    }

    #[test]
    fn target_path_joining() {
        assert_eq!(join_target_path("/base", "/x"), "/base/x");
        assert_eq!(join_target_path("/base/", "/x"), "/base/x");
        assert_eq!(join_target_path("", "/x"), "/x");
        assert_eq!(join_target_path("/", "/x"), "/x");
        assert_eq!(join_target_path("/base", ""), "/base");
        assert_eq!(join_target_path("", ""), "/");
    }

    #[test]
    fn hop_by_hop_removal() {
        let mut headers = HeaderMap::new();
        headers.insert("connection", HeaderValue::from_static("X-Foo, keep-alive"));
        headers.insert("x-foo", HeaderValue::from_static("1"));
        headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        headers.insert("x-ok", HeaderValue::from_static("1"));
        headers.insert("transfer-encoding", HeaderValue::from_static("chunked"));
        remove_hop_by_hop(&mut headers);
        assert!(!headers.contains_key("connection"));
        assert!(!headers.contains_key("x-foo"));
        assert!(!headers.contains_key("keep-alive"));
        assert!(!headers.contains_key("transfer-encoding"));
        assert!(headers.contains_key("x-ok"));
    }

    #[test]
    fn upgrade_detection() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "connection",
            HeaderValue::from_static("keep-alive, Upgrade"),
        );
        headers.insert("upgrade", HeaderValue::from_static("websocket"));
        assert_eq!(upgrade_type(&headers), "websocket");

        let mut headers = HeaderMap::new();
        headers.insert("upgrade", HeaderValue::from_static("websocket"));
        assert_eq!(upgrade_type(&headers), "");
    }

    #[test]
    fn bearer_extraction() {
        assert_eq!(extract_bearer("Bearer abc").unwrap(), "abc");
        assert_eq!(extract_bearer("bearer abc").unwrap(), "abc");
        assert_eq!(extract_bearer("").unwrap_err().reason, "missing_token");
        assert_eq!(
            extract_bearer("Basic abc").unwrap_err().reason,
            "invalid_token"
        );
        assert_eq!(
            extract_bearer("Bearer a b").unwrap_err().reason,
            "invalid_token"
        );
        assert_eq!(
            extract_bearer("Bearer").unwrap_err().reason,
            "invalid_token"
        );
    }

    #[test]
    fn first_segment() {
        assert_eq!(first_path_segment("/"), "");
        assert_eq!(first_path_segment("/api/v1"), "api");
        assert_eq!(first_path_segment("/api"), "api");
        assert_eq!(first_path_segment(""), "");
    }

    #[test]
    fn body_presence_from_size_hint() {
        assert!(!body_present(Some(0)));
        assert!(body_present(Some(12)));
        assert!(body_present(None));
    }

    #[test]
    fn trusted_header_names() {
        assert!(is_trusted_header_name("X-Gorp-Subject"));
        assert!(is_trusted_header_name("x_gorp_subject"));
        assert!(is_trusted_header_name("Authorization"));
        assert!(is_trusted_header_name("proxy-authorization"));
        assert!(!is_trusted_header_name("X-Request-Id"));
    }
}
