use crate::locks::LockExt;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const DEF_BUCKETS: [f64; 11] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

fn atomic_add_u64(a: &AtomicU64, v: u64) {
    a.fetch_add(v, Ordering::Relaxed);
}

fn atomic_f64_add(a: &AtomicU64, delta: f64) {
    let mut cur = a.load(Ordering::Relaxed);
    loop {
        let new = f64::from_bits(cur) + delta;
        match a.compare_exchange_weak(cur, new.to_bits(), Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

fn atomic_f64_set(a: &AtomicU64, v: f64) {
    a.store(v.to_bits(), Ordering::Relaxed);
}

fn atomic_f64_get(a: &AtomicU64) -> f64 {
    f64::from_bits(a.load(Ordering::Relaxed))
}

#[derive(Debug)]
pub struct HistogramData {
    buckets: Vec<AtomicU64>,
    sum: AtomicU64,
    count: AtomicU64,
}

impl HistogramData {
    fn new() -> Self {
        HistogramData {
            buckets: DEF_BUCKETS.iter().map(|_| AtomicU64::new(0)).collect(),
            sum: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }
    fn observe(&self, v: f64) {
        for (i, bound) in DEF_BUCKETS.iter().enumerate() {
            if v <= *bound {
                atomic_add_u64(&self.buckets[i], 1);
                break;
            }
        }
        atomic_f64_add(&self.sum, v);
        atomic_add_u64(&self.count, 1);
    }
}

type CounterMap<K> = Mutex<HashMap<K, Arc<AtomicU64>>>;

fn counter_inc<K: Eq + std::hash::Hash + Clone>(map: &CounterMap<K>, key: K) {
    let cell = {
        let mut m = map.lock_recover();
        m.entry(key)
            .or_insert_with(|| Arc::new(AtomicU64::new(0)))
            .clone()
    };
    atomic_add_u64(&cell, 1);
}

fn counter_get_or_create<K: Eq + std::hash::Hash + Clone>(
    map: &CounterMap<K>,
    key: K,
) -> Arc<AtomicU64> {
    let mut m = map.lock_recover();
    m.entry(key)
        .or_insert_with(|| Arc::new(AtomicU64::new(0)))
        .clone()
}

#[derive(Debug)]
pub struct Metrics {
    version: String,
    requests: CounterMap<(String, String, String)>,
    request_duration: Mutex<HashMap<String, Arc<HistogramData>>>,
    response_bytes: CounterMap<String>,
    inflight: Mutex<HashMap<String, Arc<AtomicI64>>>,
    inflight_global: AtomicI64,
    auth_failures: CounterMap<(String, String, String)>,
    rejected: CounterMap<(String, String)>,
    jwks_refreshes: CounterMap<(String, String)>,
    jwks_cached_keys: CounterMap<String>,
    jwks_age: CounterMap<String>,
    jwks_last_success: CounterMap<String>,
    upstream_errors: CounterMap<String>,
    upstream_duration: Mutex<HashMap<String, Arc<HistogramData>>>,
    config_reloads: CounterMap<String>,
    config_last_reload_success: AtomicU64,
    config_generation: AtomicU64,
    verified_cache_hits: CounterMap<String>,
    verified_cache_misses: CounterMap<String>,
    verified_cache_evictions: CounterMap<String>,
    verified_cache_entries: AtomicU64,
    verified_cache_bytes: AtomicU64,
    verified_cache_enabled: AtomicBool,
}

impl Metrics {
    pub fn new(version: &str) -> Arc<Self> {
        Arc::new(Metrics {
            version: version.to_string(),
            requests: Mutex::new(HashMap::new()),
            request_duration: Mutex::new(HashMap::new()),
            response_bytes: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
            inflight_global: AtomicI64::new(0),
            auth_failures: Mutex::new(HashMap::new()),
            rejected: Mutex::new(HashMap::new()),
            jwks_refreshes: Mutex::new(HashMap::new()),
            jwks_cached_keys: Mutex::new(HashMap::new()),
            jwks_age: Mutex::new(HashMap::new()),
            jwks_last_success: Mutex::new(HashMap::new()),
            upstream_errors: Mutex::new(HashMap::new()),
            upstream_duration: Mutex::new(HashMap::new()),
            config_reloads: Mutex::new(HashMap::new()),
            config_last_reload_success: AtomicU64::new(0),
            config_generation: AtomicU64::new(0),
            verified_cache_hits: Mutex::new(HashMap::new()),
            verified_cache_misses: Mutex::new(HashMap::new()),
            verified_cache_evictions: Mutex::new(HashMap::new()),
            verified_cache_entries: AtomicU64::new(0),
            verified_cache_bytes: AtomicU64::new(0),
            verified_cache_enabled: AtomicBool::new(false),
        })
    }

    pub fn route(self: &Arc<Self>, route: &str) -> RouteMetrics {
        // Pre-create the series gorp creates in Route() so zero-valued
        // route series are visible after handler construction.
        RouteMetrics {
            metrics: self.clone(),
            route: route.to_string(),
            request_duration: self.histogram_get(&self.request_duration, route),
            response_bytes: counter_get_or_create(&self.response_bytes, route.to_string()),
            inflight: {
                let mut m = self.inflight.lock_recover();
                m.entry(route.to_string())
                    .or_insert_with(|| Arc::new(AtomicI64::new(0)))
                    .clone()
            },
            upstream_errors: counter_get_or_create(&self.upstream_errors, route.to_string()),
            upstream_duration: self.histogram_get(&self.upstream_duration, route),
        }
    }

    fn histogram_get(
        &self,
        map: &Mutex<HashMap<String, Arc<HistogramData>>>,
        key: &str,
    ) -> Arc<HistogramData> {
        let mut m = map.lock_recover();
        m.entry(key.to_string())
            .or_insert_with(|| Arc::new(HistogramData::new()))
            .clone()
    }

    pub fn inc_auth_failure(&self, issuer: &str, alg: &str, reason: &str) {
        counter_inc(
            &self.auth_failures,
            (issuer.to_string(), alg_label(alg), reason.to_string()),
        );
    }

    pub fn global_inflight_inc(&self) {
        self.inflight_global.fetch_add(1, Ordering::Relaxed);
    }
    pub fn global_inflight_dec(&self) {
        self.inflight_global.fetch_add(-1, Ordering::Relaxed);
    }

    pub fn observe_jwks(&self, issuer: &str, success: bool, key_count: i64) {
        if success {
            counter_inc(
                &self.jwks_refreshes,
                (issuer.to_string(), "success".to_string()),
            );
            let cell = counter_get_or_create(&self.jwks_cached_keys, issuer.to_string());
            atomic_f64_set(&cell, key_count as f64);
        } else {
            counter_inc(
                &self.jwks_refreshes,
                (issuer.to_string(), "error".to_string()),
            );
        }
    }

    pub fn observe_jwks_not_modified(&self, issuer: &str, key_count: i64) {
        counter_inc(
            &self.jwks_refreshes,
            (issuer.to_string(), "not_modified".to_string()),
        );
        let cell = counter_get_or_create(&self.jwks_cached_keys, issuer.to_string());
        atomic_f64_set(&cell, key_count as f64);
    }

    pub fn set_jwks_metrics(&self, issuer: &str, age_seconds: f64, last_success_ns: i128) {
        let age = counter_get_or_create(&self.jwks_age, issuer.to_string());
        atomic_f64_set(&age, age_seconds.max(0.0));
        let ls = counter_get_or_create(&self.jwks_last_success, issuer.to_string());
        atomic_f64_set(&ls, last_success_ns as f64 / 1e9);
    }

    pub fn inc_config_reload(&self, success: bool) {
        if success {
            counter_inc(&self.config_reloads, "success".to_string());
            atomic_f64_set(
                &self.config_last_reload_success,
                crate::timeutil::now_unix_nanos() as f64 / 1e9,
            );
        } else {
            counter_inc(&self.config_reloads, "error".to_string());
        }
    }

    pub fn set_config_generation(&self, generation: f64) {
        atomic_f64_set(&self.config_generation, generation);
    }

    pub fn inc_verified_cache_hit(&self, issuer: &str) {
        counter_inc(&self.verified_cache_hits, issuer.to_string());
    }
    pub fn inc_verified_cache_miss(&self, issuer: &str) {
        counter_inc(&self.verified_cache_misses, issuer.to_string());
    }
    pub fn inc_verified_cache_eviction(&self, issuer: &str) {
        counter_inc(&self.verified_cache_evictions, issuer.to_string());
    }
    pub fn set_verified_cache_size(&self, entries: i64, bytes: i64) {
        atomic_f64_set(&self.verified_cache_entries, entries as f64);
        atomic_f64_set(&self.verified_cache_bytes, bytes as f64);
    }
    pub fn set_verified_cache_enabled(&self, enabled: bool) {
        self.verified_cache_enabled
            .store(enabled, Ordering::Relaxed);
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(4096);
        // gorp_http_requests_total
        push_help(
            &mut out,
            "gorp_http_requests_total",
            "counter",
            "Total HTTP requests handled by Gorp.",
        );
        for ((route, method, status), v) in sorted_counter(&self.requests) {
            push_sample(
                &mut out,
                "gorp_http_requests_total",
                &[("route", &route), ("method", &method), ("status", &status)],
                v as f64,
            );
        }
        push_help(
            &mut out,
            "gorp_http_request_duration_seconds",
            "histogram",
            "HTTP request duration in seconds.",
        );
        render_histograms(
            &self.request_duration,
            "gorp_http_request_duration_seconds",
            &mut out,
        );
        push_help(
            &mut out,
            "gorp_http_response_bytes_total",
            "counter",
            "Total response body bytes written.",
        );
        for (route, v) in sorted_gauge(&self.response_bytes) {
            push_sample(
                &mut out,
                "gorp_http_response_bytes_total",
                &[("route", &route)],
                v,
            );
        }
        push_help(
            &mut out,
            "gorp_inflight_requests",
            "gauge",
            "Current in-flight proxy requests per route.",
        );
        {
            let m = self.inflight.lock_recover();
            let mut rows: Vec<_> = m.iter().collect();
            rows.sort_by(|a, b| a.0.cmp(b.0));
            for (route, v) in rows {
                push_sample(
                    &mut out,
                    "gorp_inflight_requests",
                    &[("route", route)],
                    v.load(Ordering::Relaxed) as f64,
                );
            }
        }
        push_help(
            &mut out,
            "gorp_inflight_requests_global",
            "gauge",
            "Current in-flight proxy requests across all routes.",
        );
        push_sample(
            &mut out,
            "gorp_inflight_requests_global",
            &[],
            self.inflight_global.load(Ordering::Relaxed) as f64,
        );
        push_help(
            &mut out,
            "gorp_auth_failures_total",
            "counter",
            "Total authentication and authorization failures.",
        );
        for ((issuer, alg, reason), v) in sorted_counter(&self.auth_failures) {
            push_sample(
                &mut out,
                "gorp_auth_failures_total",
                &[("issuer", &issuer), ("alg", &alg), ("reason", &reason)],
                v as f64,
            );
        }
        push_help(
            &mut out,
            "gorp_requests_rejected_total",
            "counter",
            "Total requests rejected before proxying due to overload or limits.",
        );
        for ((route, reason), v) in sorted_counter(&self.rejected) {
            push_sample(
                &mut out,
                "gorp_requests_rejected_total",
                &[("route", &route), ("reason", &reason)],
                v as f64,
            );
        }
        push_help(
            &mut out,
            "gorp_jwks_refreshes_total",
            "counter",
            "Total JWKS refresh attempts by result.",
        );
        for ((issuer, result), v) in sorted_counter(&self.jwks_refreshes) {
            push_sample(
                &mut out,
                "gorp_jwks_refreshes_total",
                &[("issuer", &issuer), ("result", &result)],
                v as f64,
            );
        }
        push_help(
            &mut out,
            "gorp_jwks_cached_keys",
            "gauge",
            "Number of public keys currently cached for an issuer.",
        );
        for (issuer, v) in sorted_gauge(&self.jwks_cached_keys) {
            push_sample(&mut out, "gorp_jwks_cached_keys", &[("issuer", &issuer)], v);
        }
        push_help(
            &mut out,
            "gorp_jwks_age_seconds",
            "gauge",
            "Seconds since the last successful JWKS refresh for an issuer.",
        );
        for (issuer, v) in sorted_gauge(&self.jwks_age) {
            push_sample(&mut out, "gorp_jwks_age_seconds", &[("issuer", &issuer)], v);
        }
        push_help(
            &mut out,
            "gorp_jwks_last_success_timestamp_seconds",
            "gauge",
            "Unix timestamp of the last successful JWKS refresh.",
        );
        for (issuer, v) in sorted_gauge(&self.jwks_last_success) {
            push_sample(
                &mut out,
                "gorp_jwks_last_success_timestamp_seconds",
                &[("issuer", &issuer)],
                v,
            );
        }
        push_help(
            &mut out,
            "gorp_upstream_errors_total",
            "counter",
            "Total upstream proxy errors.",
        );
        for (route, v) in sorted_counter(&self.upstream_errors) {
            push_sample(
                &mut out,
                "gorp_upstream_errors_total",
                &[("route", &route)],
                v as f64,
            );
        }
        push_help(
            &mut out,
            "gorp_upstream_request_duration_seconds",
            "histogram",
            "Upstream round-trip attempt duration in seconds.",
        );
        render_histograms(
            &self.upstream_duration,
            "gorp_upstream_request_duration_seconds",
            &mut out,
        );
        push_help(
            &mut out,
            "gorp_config_reloads_total",
            "counter",
            "Total configuration reload attempts by result.",
        );
        for (result, v) in sorted_counter(&self.config_reloads) {
            push_sample(
                &mut out,
                "gorp_config_reloads_total",
                &[("result", &result)],
                v as f64,
            );
        }
        push_help(
            &mut out,
            "gorp_config_last_reload_success_timestamp_seconds",
            "gauge",
            "Unix timestamp of the last successful configuration reload.",
        );
        push_sample(
            &mut out,
            "gorp_config_last_reload_success_timestamp_seconds",
            &[],
            atomic_f64_get(&self.config_last_reload_success),
        );
        push_help(
            &mut out,
            "gorp_config_generation",
            "gauge",
            "Current in-memory configuration generation.",
        );
        push_sample(
            &mut out,
            "gorp_config_generation",
            &[],
            atomic_f64_get(&self.config_generation),
        );
        push_help(
            &mut out,
            "gorp_build_info",
            "gauge",
            "Gorp build information.",
        );
        push_sample(
            &mut out,
            "gorp_build_info",
            &[("version", &self.version)],
            1.0,
        );
        if self.verified_cache_enabled.load(Ordering::Relaxed) {
            push_help(&mut out, "gorp_verified_token_cache_hits_total", "counter", "Total verified-token cache hits by issuer (only when token.verified_cache is enabled).");
            for (issuer, v) in sorted_counter(&self.verified_cache_hits) {
                push_sample(
                    &mut out,
                    "gorp_verified_token_cache_hits_total",
                    &[("issuer", &issuer)],
                    v as f64,
                );
            }
            push_help(&mut out, "gorp_verified_token_cache_misses_total", "counter", "Total verified-token cache misses by issuer (only when token.verified_cache is enabled).");
            for (issuer, v) in sorted_counter(&self.verified_cache_misses) {
                push_sample(
                    &mut out,
                    "gorp_verified_token_cache_misses_total",
                    &[("issuer", &issuer)],
                    v as f64,
                );
            }
            push_help(&mut out, "gorp_verified_token_cache_evictions_total", "counter", "Total verified-token cache evictions by issuer (only when token.verified_cache is enabled).");
            for (issuer, v) in sorted_counter(&self.verified_cache_evictions) {
                push_sample(
                    &mut out,
                    "gorp_verified_token_cache_evictions_total",
                    &[("issuer", &issuer)],
                    v as f64,
                );
            }
            push_help(
                &mut out,
                "gorp_verified_token_cache_entries",
                "gauge",
                "Current number of entries in the verified-token cache.",
            );
            push_sample(
                &mut out,
                "gorp_verified_token_cache_entries",
                &[],
                atomic_f64_get(&self.verified_cache_entries),
            );
            push_help(
                &mut out,
                "gorp_verified_token_cache_bytes",
                "gauge",
                "Current estimated bytes held by the verified-token cache.",
            );
            push_sample(
                &mut out,
                "gorp_verified_token_cache_bytes",
                &[],
                atomic_f64_get(&self.verified_cache_bytes),
            );
        }
        out
    }
}

#[derive(Clone)]
pub struct RouteMetrics {
    metrics: Arc<Metrics>,
    route: String,
    request_duration: Arc<HistogramData>,
    response_bytes: Arc<AtomicU64>,
    inflight: Arc<AtomicI64>,
    upstream_errors: Arc<AtomicU64>,
    upstream_duration: Arc<HistogramData>,
}

impl RouteMetrics {
    pub fn observe_request(&self, method: &str, status: u16, duration_secs: f64) {
        counter_inc(
            &self.metrics.requests,
            (
                self.route.clone(),
                method_label(method),
                status_label(status),
            ),
        );
        self.request_duration.observe(duration_secs);
    }
    pub fn add_response_bytes(&self, n: i64) {
        if n > 0 {
            atomic_f64_add(&self.response_bytes, n as f64);
        }
    }
    pub fn inflight_inc(&self) {
        self.inflight.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inflight_dec(&self) {
        self.inflight.fetch_add(-1, Ordering::Relaxed);
    }
    pub fn inc_rejected(&self, reason: &str) {
        counter_inc(
            &self.metrics.rejected,
            (self.route.clone(), reason.to_string()),
        );
    }
    pub fn inc_upstream_error(&self) {
        atomic_add_u64(&self.upstream_errors, 1);
    }
    pub fn observe_upstream(&self, duration_secs: f64) {
        self.upstream_duration.observe(duration_secs);
    }
}

pub fn method_label(method: &str) -> String {
    match method {
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "TRACE" => {
            method.to_string()
        }
        _ => "OTHER".to_string(),
    }
}

pub fn status_label(status: u16) -> String {
    if status == 0 {
        "unknown".to_string()
    } else {
        status.to_string()
    }
}

pub fn alg_label(alg: &str) -> String {
    if crate::config::is_supported_alg(alg) {
        alg.to_string()
    } else {
        "unknown".to_string()
    }
}

fn sorted_counter<K: Clone + Ord + Eq + std::hash::Hash>(map: &CounterMap<K>) -> Vec<(K, u64)> {
    let m = map.lock_recover();
    let mut rows: Vec<(K, u64)> = m
        .iter()
        .map(|(k, v)| (k.clone(), v.load(Ordering::Relaxed)))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

fn sorted_gauge(map: &CounterMap<String>) -> Vec<(String, f64)> {
    let m = map.lock_recover();
    let mut rows: Vec<(String, f64)> = m
        .iter()
        .map(|(k, v)| (k.clone(), atomic_f64_get(v)))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

fn render_histograms(
    map: &Mutex<HashMap<String, Arc<HistogramData>>>,
    name: &str,
    out: &mut String,
) {
    let m = map.lock_recover();
    let mut rows: Vec<_> = m.iter().collect();
    rows.sort_by(|a, b| a.0.cmp(b.0));
    for (route, h) in rows {
        let mut cumulative: u64 = 0;
        for (i, bound) in DEF_BUCKETS.iter().enumerate() {
            cumulative += h.buckets[i].load(Ordering::Relaxed);
            push_sample(
                out,
                &format!("{name}_bucket"),
                &[("route", route), ("le", &format_float(*bound))],
                cumulative as f64,
            );
        }
        let total_count = h.count.load(Ordering::Relaxed);
        push_sample(
            out,
            &format!("{name}_bucket"),
            &[("route", route), ("le", "+Inf")],
            total_count as f64,
        );
        push_sample(
            out,
            &format!("{name}_sum"),
            &[("route", route)],
            atomic_f64_get(&h.sum),
        );
        push_sample(
            out,
            &format!("{name}_count"),
            &[("route", route)],
            total_count as f64,
        );
    }
}

fn push_help(out: &mut String, name: &str, ty: &str, help: &str) {
    out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} {ty}\n"));
}

fn escape_label(v: &str) -> String {
    let mut s = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => s.push_str("\\\\"),
            '"' => s.push_str("\\\""),
            '\n' => s.push_str("\\n"),
            _ => s.push(c),
        }
    }
    s
}

pub fn format_float(v: f64) -> String {
    if v == v.trunc() && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

fn push_sample(out: &mut String, name: &str, labels: &[(&str, &str)], v: f64) {
    out.push_str(name);
    if !labels.is_empty() {
        out.push('{');
        for (i, (k, val)) in labels.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(k);
            out.push_str("=\"");
            out.push_str(&escape_label(val));
            out.push('"');
        }
        out.push('}');
    }
    out.push(' ');
    out.push_str(&format_float(v));
    out.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_and_counts() {
        let m = Metrics::new("dev");
        let r = m.route("/api");
        r.observe_request("GET", 200, 0.01);
        r.inc_rejected("overloaded");
        m.inc_auth_failure("iss", "PS256", "expired");
        let text = m.render();
        assert!(text.contains("gorp_build_info{version=\"dev\"} 1"));
        assert!(text
            .contains("gorp_http_requests_total{route=\"/api\",method=\"GET\",status=\"200\"} 1"));
        assert!(text.contains(
            "gorp_auth_failures_total{issuer=\"iss\",alg=\"PS256\",reason=\"expired\"} 1"
        ));
        assert!(text
            .contains("gorp_http_request_duration_seconds_bucket{route=\"/api\",le=\"0.01\"} 1"));
    }

    #[test]
    fn verified_cache_series_only_when_enabled() {
        let m = Metrics::new("dev");
        assert!(!m.render().contains("gorp_verified_token_cache_"));
        m.set_verified_cache_enabled(true);
        m.set_verified_cache_size(2, 1024);
        let text = m.render();
        assert!(text.contains("gorp_verified_token_cache_entries 2"));
        assert!(text.contains("gorp_verified_token_cache_bytes 1024"));
    }
}
