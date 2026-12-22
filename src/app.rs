use crate::auth::Verifier;
use crate::config::{load_with_files, signature, Config, WatchedFile};
use crate::golog::{LogVal, Logger};
use crate::jwks::{IssuerSpec, IssuerStatus, JWKSManager};
use crate::locks::{LockExt, RwLockExt};
use crate::metrics::Metrics;
use crate::netclient::HttpsClient;
use crate::proxy::{Handler, IpRateLimiter, TransportCache};
use crate::timeutil::{format_rfc3339, now_unix_nanos};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::{watch, Mutex as AsyncMutex};

pub struct State {
    pub config: Config,
    pub jwks: Arc<JWKSManager>,
    pub verifier: Arc<Verifier>,
    pub proxy: Arc<Handler>,
    pub generation: u64,
    pub loaded_at_ns: i128,
    pub cancel_tx: watch::Sender<bool>,
}

pub struct App {
    config_path: String,
    version: String,
    commit: String,
    build_date: String,
    logger: Arc<Logger>,
    metrics: Arc<Metrics>,
    jwks_client: Arc<HttpsClient>,
    transports: Arc<TransportCache>,
    rate_limiter: Mutex<Option<Arc<IpRateLimiter>>>,
    state: RwLock<Option<Arc<State>>>,
    draining: AtomicBool,
    reload_mu: AsyncMutex<()>,
    watch_sig: Mutex<String>,
    last_reload_at_ns: AtomicI64,
    last_reload_err: Mutex<String>,
}

fn is_plain_http_non_loopback(raw: &str) -> bool {
    let Ok(u) = url::Url::parse(raw) else {
        return false;
    };
    if !u.scheme().eq_ignore_ascii_case("http") {
        return false;
    }
    let host = u.host_str().unwrap_or("").to_lowercase();
    if host == "localhost" || host.ends_with(".localhost") {
        return false;
    }
    match host.parse::<IpAddr>() {
        Ok(addr) => {
            let ip = match addr {
                IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                    Some(v4) => IpAddr::V4(v4),
                    None => IpAddr::V6(v6),
                },
                other => other,
            };
            !ip.is_loopback()
        }
        Err(_) => true,
    }
}

fn format_fetch_errors(errs: &HashMap<String, String>) -> String {
    let mut keys: Vec<&String> = errs.keys().collect();
    keys.sort();
    keys.iter()
        .map(|k| format!("{k}: {}", errs[*k]))
        .collect::<Vec<_>>()
        .join("; ")
}

impl App {
    #[allow(clippy::too_many_arguments)]
    pub async fn new_with_config(
        cfg: Config,
        config_path: &str,
        version: &str,
        commit: &str,
        build_date: &str,
        logger: Arc<Logger>,
        metrics: Arc<Metrics>,
    ) -> Result<Arc<Self>, String> {
        let initial_limiter = if cfg.server.rate_limit_per_second > 0.0 {
            Some(Arc::new(IpRateLimiter::new(
                cfg.server.rate_limit_per_second,
                cfg.server.burst as f64,
            )))
        } else {
            None
        };
        let app = Arc::new(App {
            config_path: config_path.to_string(),
            version: version.to_string(),
            commit: commit.to_string(),
            build_date: build_date.to_string(),
            logger: logger.clone(),
            metrics: metrics.clone(),
            jwks_client: Arc::new(crate::netclient::build_client(2)),
            transports: Arc::new(TransportCache::new()),
            rate_limiter: Mutex::new(initial_limiter.clone()),
            state: RwLock::new(None),
            draining: AtomicBool::new(false),
            reload_mu: AsyncMutex::new(()),
            watch_sig: Mutex::new(String::new()),
            last_reload_at_ns: AtomicI64::new(0),
            last_reload_err: Mutex::new(String::new()),
        });
        let state = app
            .build_state(cfg.clone(), 1, false, initial_limiter)
            .await?;
        let loaded_at = state.loaded_at_ns;
        let generation = state.generation;
        *app.state.write_recover() = Some(state);
        let sig = if !cfg.load_signature.is_empty() {
            cfg.load_signature.clone()
        } else {
            app.config_signature()
        };
        *app.watch_sig.lock_recover() = sig;
        metrics.set_config_generation(generation as f64);
        app.last_reload_at_ns
            .store(loaded_at.min(i64::MAX as i128) as i64, Ordering::Relaxed);
        Ok(app)
    }

    async fn build_state(
        &self,
        cfg: Config,
        generation: u64,
        enforce_ready: bool,
        rate_limiter: Option<Arc<IpRateLimiter>>,
    ) -> Result<Arc<State>, String> {
        let specs: Vec<IssuerSpec> = cfg
            .issuers
            .iter()
            .map(|iss| IssuerSpec {
                issuer: iss.issuer.clone(),
                jwks_url: iss.jwks_url.clone(),
                refresh_interval: iss.refresh_interval,
                refresh_timeout: iss.refresh_timeout,
                max_key_age: iss.max_key_age,
            })
            .collect();
        let mgr = JWKSManager::new(
            &specs,
            self.jwks_client.clone(),
            cfg.token.effective_min_rsa_bits(),
            self.metrics.clone(),
        );
        let start_result = tokio::time::timeout(Duration::from_secs(10), mgr.start()).await;
        let errs: HashMap<String, String> = match start_result {
            Ok(e) => e,
            Err(_) => {
                let mut m = HashMap::new();
                for s in &specs {
                    m.insert(
                        s.issuer.clone(),
                        "initial JWKS fetch timed out after 10s".to_string(),
                    );
                }
                m
            }
        };
        if !errs.is_empty() {
            if enforce_ready {
                return Err(format!(
                    "initial JWKS fetch failed: {}",
                    format_fetch_errors(&errs)
                ));
            }
            let mut keys: Vec<&String> = errs.keys().collect();
            keys.sort();
            for issuer in keys {
                self.logger.warn(
                    "initial JWKS fetch failed",
                    &[
                        ("issuer", LogVal::from(issuer.clone())),
                        ("error", LogVal::from(errs[issuer].clone())),
                    ],
                );
            }
        }
        let verifier = Verifier::new(&cfg, mgr.clone(), self.metrics.clone());
        let cache_stats = verifier.verified_cache_stats();
        self.metrics
            .set_verified_cache_size(cache_stats.entries, cache_stats.bytes);
        self.metrics.set_verified_cache_enabled(cache_stats.enabled);
        let pre_build = self.transports.snapshot();
        let proxy = match Handler::new(
            &cfg,
            verifier.clone(),
            self.metrics.clone(),
            self.logger.clone(),
            &self.transports,
            rate_limiter.clone(),
        ) {
            Ok(h) => h,
            Err(e) => {
                self.transports.retain(&pre_build);
                return Err(e);
            }
        };
        if cfg.effective_header_allowlist().is_none() {
            self.logger.warn(
                "headers.allowlist not configured: non-reserved client headers are forwarded upstream; consider an allowlist for production",
                &[("generation", LogVal::from(generation))],
            );
        }
        for iss in &cfg.issuers {
            if is_plain_http_non_loopback(&iss.jwks_url) {
                self.logger.warn(
                    "issuer JWKS URL uses plaintext http with a non-loopback host; use https for remote JWKS endpoints",
                    &[
                        ("issuer", LogVal::from(iss.issuer.clone())),
                        ("jwks_url", LogVal::from(crate::proxy::redacted_url(&iss.jwks_url))),
                        ("generation", LogVal::from(generation)),
                    ],
                );
            }
        }
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let mgr_run = mgr.clone();
        tokio::spawn(async move {
            mgr_run.run(cancel_rx, Duration::from_secs(15)).await;
        });
        Ok(Arc::new(State {
            config: cfg,
            jwks: mgr,
            verifier,
            proxy,
            generation,
            loaded_at_ns: now_unix_nanos(),
            cancel_tx,
        }))
    }

    pub fn state(&self) -> Arc<State> {
        self.state
            .read_recover()
            .clone()
            .expect("app state initialized")
    }

    pub fn ready(&self) -> (u16, &'static str) {
        if self.draining.load(Ordering::Relaxed) {
            return (503, "draining");
        }
        let st = self.state();
        if !st.jwks.ready() {
            return (503, "jwks_unavailable");
        }
        (200, "ready")
    }

    pub fn begin_drain(&self) {
        self.draining.store(true, Ordering::Relaxed);
    }

    pub fn draining(&self) -> bool {
        self.draining.load(Ordering::Relaxed)
    }

    pub fn observe_jwks_metrics(&self) {
        self.state().jwks.observe_metrics();
    }

    pub fn render_metrics(&self) -> String {
        self.metrics.render()
    }

    pub fn warn_connection_error(&self, server: &str, error: &str) {
        self.logger.warn(
            "http server error",
            &[
                ("server", LogVal::from(server.to_string())),
                ("error", LogVal::from(error.to_string())),
            ],
        );
    }

    pub async fn reload(&self) -> Result<(), String> {
        let _guard = self.reload_mu.lock().await;
        let (sig, err) = self.reload_locked().await;
        if !sig.is_empty() {
            *self.watch_sig.lock_recover() = sig;
        }
        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    async fn reload_locked(&self) -> (String, Option<String>) {
        let old = self.state();
        let (files, cfg_result) = load_with_files(&self.config_path);
        let cfg = match cfg_result {
            Ok(c) => c,
            Err(e) => {
                let sig = failed_attempt_signature(&files, &self.config_path);
                self.record_reload(&e);
                return (sig, Some(e));
            }
        };
        if !same_immutable_config(&old.config, &cfg) {
            let e = "reload cannot change listeners, server.http2_enabled, admin.pprof_enabled, or logging.level".to_string();
            let sig = failed_attempt_signature(&files, &self.config_path);
            self.record_reload(&e);
            return (sig, Some(e));
        }
        let limiter_candidate: Option<Arc<IpRateLimiter>> =
            if cfg.server.rate_limit_per_second <= 0.0 {
                None
            } else {
                match self.rate_limiter.lock_recover().clone() {
                    Some(existing) => Some(existing),
                    None => Some(Arc::new(IpRateLimiter::new(
                        cfg.server.rate_limit_per_second,
                        cfg.server.burst as f64,
                    ))),
                }
            };
        let next = match self
            .build_state(cfg, old.generation + 1, true, limiter_candidate.clone())
            .await
        {
            Ok(s) => s,
            Err(e) => {
                let sig = failed_attempt_signature(&files, &self.config_path);
                self.record_reload(&e);
                return (sig, Some(e));
            }
        };
        // Commit limiter changes only after a successful build.
        {
            let mut slot = self.rate_limiter.lock_recover();
            if next.config.server.rate_limit_per_second > 0.0 {
                match slot.clone() {
                    None => *slot = limiter_candidate,
                    Some(existing) => existing.reconfigure(
                        next.config.server.rate_limit_per_second,
                        next.config.server.burst as f64,
                    ),
                }
            } else {
                *slot = None;
            }
        }
        let generation = next.generation;
        *self.state.write_recover() = Some(next.clone());
        let _ = old.cancel_tx.send(true);
        let want: HashSet<String> = next
            .config
            .routes
            .iter()
            .map(crate::proxy::transport_key)
            .collect();
        self.transports.retain(&want);
        self.metrics.inc_config_reload(true);
        self.metrics.set_config_generation(generation as f64);
        self.last_reload_at_ns.store(
            now_unix_nanos().min(i64::MAX as i128) as i64,
            Ordering::Relaxed,
        );
        *self.last_reload_err.lock_recover() = String::new();
        (signature(&files), None)
    }

    fn record_reload(&self, err: &str) {
        self.metrics.inc_config_reload(false);
        self.last_reload_at_ns.store(
            now_unix_nanos().min(i64::MAX as i128) as i64,
            Ordering::Relaxed,
        );
        *self.last_reload_err.lock_recover() = err.to_string();
    }

    pub async fn reload_and_log(&self, source: &str) {
        match self.reload().await {
            Err(e) => {
                self.logger.error(
                    "config reload failed",
                    &[
                        ("source", LogVal::from(source.to_string())),
                        ("error", LogVal::from(e)),
                    ],
                );
            }
            Ok(()) => {
                let generation = self.state().generation;
                self.logger.info(
                    "config reloaded",
                    &[
                        ("source", LogVal::from(source.to_string())),
                        ("generation", LogVal::from(generation)),
                    ],
                );
            }
        }
    }

    pub async fn watch_config(self: Arc<Self>, mut cancelled: watch::Receiver<bool>) {
        let mut ticker = tokio::time::interval(Duration::from_secs(2));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip the immediate first tick (Go's ticker does not fire immediately).
        ticker.tick().await;
        loop {
            tokio::select! {
                _changed = cancelled.changed() => {
                    return;
                }
                _ = ticker.tick() => {
                    let sig = self.config_signature();
                    {
                        let last = self.watch_sig.lock_recover().clone();
                        if last == sig {
                            continue;
                        }
                    }
                    match self.reload().await {
                        Err(e) => {
                            self.logger.error(
                                "config reload failed",
                                &[("source", LogVal::from("file-watch")), ("error", LogVal::from(e))],
                            );
                        }
                        Ok(()) => {
                            let generation = self.state().generation;
                            self.logger.info(
                                "config reloaded",
                                &[("source", LogVal::from("file-watch")), ("generation", LogVal::from(generation))],
                            );
                        }
                    }
                }
            }
        }
    }

    fn config_signature(&self) -> String {
        signature(&[read_watched_file(&self.config_path)])
    }

    pub fn admin_status(&self) -> Value {
        let st = self.state();
        let cfg = &st.config;
        let header_allowlist = cfg.effective_header_allowlist();
        let route_health = st.proxy.route_health();
        let mut routes_json: Vec<Value> = Vec::with_capacity(cfg.routes.len());
        for route in &cfg.routes {
            let mut obj = serde_json::Map::new();
            obj.insert("path".into(), json!(route.path));
            obj.insert("auth".into(), json!(route.requires_auth()));
            obj.insert("upstreams".into(), json!(route.effective_upstreams()));
            if !route.required_scopes.is_empty() {
                obj.insert("required_scopes".into(), json!(route.required_scopes));
            }
            if !route.allowed_issuers.is_empty() {
                obj.insert("allowed_issuers".into(), json!(route.allowed_issuers));
            }
            if !route.allowed_audiences.is_empty() {
                obj.insert("allowed_audiences".into(), json!(route.allowed_audiences));
            }
            obj.insert(
                "header_allowlist_override".into(),
                json!(route.header_allowlist.is_some()),
            );
            if route.max_in_flight != 0 {
                obj.insert("max_in_flight".into(), json!(route.max_in_flight));
            }
            if route.request_timeout.nanos() > 0 {
                obj.insert(
                    "request_timeout".into(),
                    json!(route.request_timeout.go_string()),
                );
            }
            if route.retries != 0 {
                obj.insert("retries".into(), json!(route.retries));
            }
            let (targets_json, probe) = match route_health.get(&route.path) {
                Some(h) => (
                    h.targets
                        .iter()
                        .map(|t| serde_json::to_value(t).unwrap())
                        .collect::<Vec<Value>>(),
                    h.probe_in_flight,
                ),
                None => (Vec::new(), false),
            };
            obj.insert("upstream_health".into(), Value::Array(targets_json));
            obj.insert("probe_in_flight".into(), json!(probe));
            routes_json.push(Value::Object(obj));
        }
        let mut obj = serde_json::Map::new();
        obj.insert("status".into(), json!("ok"));
        obj.insert("version".into(), json!(self.version));
        obj.insert("commit".into(), json!(self.commit));
        obj.insert("build_date".into(), json!(self.build_date));
        obj.insert("generation".into(), json!(st.generation));
        obj.insert("loaded_at".into(), json!(format_rfc3339(st.loaded_at_ns)));
        obj.insert("draining".into(), json!(self.draining()));
        obj.insert("config_path".into(), json!(self.config_path));
        let last_reload_at = self.last_reload_at_ns.load(Ordering::Relaxed);
        if last_reload_at > 0 {
            obj.insert(
                "last_reload_at".into(),
                json!(format_rfc3339(last_reload_at as i128)),
            );
        }
        let last_err = self.last_reload_err.lock_recover().clone();
        if !last_err.is_empty() {
            obj.insert("last_reload_error".into(), json!(last_err));
        }
        obj.insert(
            "listeners".into(),
            json!({
                "proxy": cfg.server.listen,
                "metrics": cfg.metrics.listen,
                "admin": cfg.admin.listen,
            }),
        );
        obj.insert("http2_enabled".into(), json!(cfg.server.http2_enabled));
        obj.insert("issuers".into(), json!(st.jwks.issuers()));
        obj.insert("jwks_ready".into(), json!(st.jwks.ready()));
        obj.insert(
            "header_allowlist_configured".into(),
            json!(header_allowlist.is_some()),
        );
        obj.insert(
            "header_allowlist_count".into(),
            json!(header_allowlist.map(|l| l.len()).unwrap_or(0)),
        );
        obj.insert("algorithms".into(), json!(cfg.token.algorithms));
        obj.insert("routes".into(), Value::Array(routes_json));
        let cache_stats = st.verifier.verified_cache_stats();
        if cache_stats.enabled {
            obj.insert(
                "verified_token_cache".into(),
                serde_json::to_value(&cache_stats).unwrap(),
            );
        }
        Value::Object(obj)
    }

    pub fn admin_jwks(&self) -> Value {
        let st = self.state();
        json!({ "issuers": st.jwks.status() })
    }
}

fn read_watched_file(path: &str) -> WatchedFile {
    match std::fs::read(path) {
        Ok(data) => WatchedFile {
            path: path.to_string(),
            data,
            err: None,
        },
        Err(e) => WatchedFile {
            path: path.to_string(),
            data: Vec::new(),
            err: Some(e.to_string()),
        },
    }
}

fn failed_attempt_signature(files: &[WatchedFile], config_path: &str) -> String {
    if let Some(first) = files.first() {
        if first.path == config_path {
            return signature(&files[..1]);
        }
    }
    signature(&[read_watched_file(config_path)])
}

fn same_immutable_config(a: &Config, b: &Config) -> bool {
    a.server.listen == b.server.listen
        && a.server.http2_enabled == b.server.http2_enabled
        && a.metrics.listen == b.metrics.listen
        && a.admin.listen == b.admin.listen
        && a.admin.pprof_enabled == b.admin.pprof_enabled
        && a.logging.level == b.logging.level
}

#[derive(Serialize)]
pub struct IssuerCheck {
    pub issuer: String,
    pub jwks_url: String,
    pub ok: bool,
    pub key_count: usize,
    pub usable_key_count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub kids: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub usable_kids: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Serialize)]
pub struct DeepCheckResult {
    pub issuers: Vec<IssuerCheck>,
}

/// Deep configuration check mirroring gorp's app.DeepCheck. Returns the
/// per-issuer result plus an error string on failure.
pub async fn deep_check(
    cfg: &Config,
    metrics: Arc<Metrics>,
    logger: Arc<Logger>,
) -> (DeepCheckResult, Option<String>) {
    let client = Arc::new(crate::netclient::build_client(2));
    let specs: Vec<IssuerSpec> = cfg
        .issuers
        .iter()
        .map(|iss| IssuerSpec {
            issuer: iss.issuer.clone(),
            jwks_url: iss.jwks_url.clone(),
            refresh_interval: iss.refresh_interval,
            refresh_timeout: iss.refresh_timeout,
            max_key_age: iss.max_key_age,
        })
        .collect();
    let mgr = JWKSManager::new(
        &specs,
        client,
        cfg.token.effective_min_rsa_bits(),
        metrics.clone(),
    );
    let fetch_errs: HashMap<String, String> =
        match tokio::time::timeout(Duration::from_secs(10), mgr.start()).await {
            Ok(e) => e,
            Err(_) => {
                let mut m = HashMap::new();
                for s in &specs {
                    m.insert(
                        s.issuer.clone(),
                        "initial JWKS fetch timed out after 10s".to_string(),
                    );
                }
                m
            }
        };
    let mut result = DeepCheckResult {
        issuers: Vec::new(),
    };
    let mut failures: Vec<String> = Vec::new();
    for iss in &cfg.issuers {
        let mut ic = IssuerCheck {
            issuer: iss.issuer.clone(),
            jwks_url: iss.jwks_url.clone(),
            ok: false,
            key_count: 0,
            usable_key_count: 0,
            kids: Vec::new(),
            usable_kids: Vec::new(),
            error: String::new(),
        };
        match mgr.issuer_cache(&iss.issuer) {
            None => {
                ic.error = "issuer cache was not created".to_string();
            }
            Some(cache) => {
                let status: IssuerStatus = cache.status();
                ic.key_count = status.key_count;
                ic.kids = status.kids.clone();
                ic.kids.sort();
                let mut reasons: std::collections::BTreeSet<String> =
                    std::collections::BTreeSet::new();
                for key in cache.prepared_keys() {
                    let kid = key.kid.clone();
                    if let Some(u) = &key.use_token {
                        if u != "sig" {
                            reasons.insert(format!("key_use_not_sig (key {kid} has use={u})"));
                            continue;
                        }
                    }
                    let mut usable = false;
                    for alg in &iss.algorithms {
                        if let Some(declared) = &key.declared_alg {
                            if declared != alg {
                                reasons.insert(format!(
                                    "key_algorithm_mismatch (key {kid} is {declared})"
                                ));
                                continue;
                            }
                        }
                        if let Err(key_err) = key.validate(alg) {
                            reasons.insert(format!(
                                "{}: {} (key {kid}, {alg})",
                                key_err.reason, key_err.message
                            ));
                            continue;
                        }
                        usable = true;
                        break;
                    }
                    if usable {
                        ic.usable_kids.push(kid);
                    }
                }
                ic.usable_key_count = ic.usable_kids.len();
                if let Some(fetch_err) = fetch_errs.get(&iss.issuer) {
                    ic.error = fetch_err.clone();
                } else if ic.usable_kids.is_empty() {
                    let mut msg = format!(
                        "jwks for {} has no usable keys for configured algorithms [{}] (token.min_rsa_bits={})",
                        iss.issuer,
                        iss.algorithms.join(", "),
                        cfg.token.effective_min_rsa_bits()
                    );
                    if !reasons.is_empty() {
                        let items: Vec<String> = reasons.into_iter().collect();
                        msg.push_str("; ");
                        msg.push_str(&items.join("; "));
                    }
                    ic.error = msg;
                }
                ic.ok = ic.error.is_empty();
            }
        }
        if !ic.ok {
            failures.push(format!("issuer {:?}: {}", ic.issuer, ic.error));
        }
        result.issuers.push(ic);
    }
    if failures.is_empty() {
        let verifier = Verifier::new(cfg, mgr.clone(), metrics.clone());
        let transports = Arc::new(TransportCache::new());
        if let Err(e) = Handler::new(
            cfg,
            verifier,
            metrics.clone(),
            logger.clone(),
            &transports,
            None,
        ) {
            failures.push(format!("build runtime state: {e}"));
        }
    }
    if failures.is_empty() {
        (result, None)
    } else {
        (
            result,
            Some(format!("deep config check failed: {}", failures.join("; "))),
        )
    }
}
