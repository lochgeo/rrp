use crate::golog::Level;
use crate::timeutil::{parse_go_duration_signed, signed_ns_to_duration};
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

pub const SUPPORTED_ALGS: [&str; 9] = [
    "PS256",
    "PS384",
    "RS256",
    "ES256",
    "ES384",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "EdDSA",
];

pub fn is_supported_alg(alg: &str) -> bool {
    SUPPORTED_ALGS.contains(&alg)
}

pub const DEFAULT_MIN_RSA_BITS: i64 = 2048;
pub const MINIMUM_ALLOWED_RSA_BITS: i64 = 2048;
pub const DEFAULT_VERIFIED_CACHE_MAX_ENTRIES: i64 = 10000;
pub const DEFAULT_VERIFIED_CACHE_MAX_BYTES: i64 = 16 << 20;
pub const DEFAULT_VERIFIED_CACHE_TTL_NS: i128 = 30_000_000_000;

/// A signed duration in nanoseconds, mirroring Go's time.Duration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct GDuration(pub i128);

impl GDuration {
    pub fn seconds(s: i64) -> Self {
        GDuration(s as i128 * 1_000_000_000)
    }
    pub fn nanos(&self) -> i128 {
        self.0
    }
    pub fn is_negative(&self) -> bool {
        self.0 < 0
    }
    pub fn to_duration(self) -> Duration {
        signed_ns_to_duration(self.0)
    }
    pub fn go_string(&self) -> String {
        crate::timeutil::format_go_duration_ns(self.0)
    }
}

impl<'de> Deserialize<'de> for GDuration {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = GDuration;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a duration string like \"30s\"")
            }
            fn visit_str<E>(self, v: &str) -> Result<GDuration, E>
            where
                E: serde::de::Error,
            {
                parse_go_duration_signed(v)
                    .map(GDuration)
                    .map_err(|e| serde::de::Error::custom(format!("invalid duration {v:?}: {e}")))
            }
            fn visit_string<E>(self, v: String) -> Result<GDuration, E>
            where
                E: serde::de::Error,
            {
                self.visit_str(&v)
            }
            // YAML scalars like `max_lifetime: 0` arrive as numbers when
            // deserializing from a serde_yaml::Value; Go's yaml decoder
            // passes their literal text to the duration parser, so do the
            // same ("0" parses, other bare numbers fail unit checks).
            fn visit_i64<E>(self, v: i64) -> Result<GDuration, E>
            where
                E: serde::de::Error,
            {
                self.visit_str(&v.to_string())
            }
            fn visit_u64<E>(self, v: u64) -> Result<GDuration, E>
            where
                E: serde::de::Error,
            {
                self.visit_str(&v.to_string())
            }
            fn visit_f64<E>(self, v: f64) -> Result<GDuration, E>
            where
                E: serde::de::Error,
            {
                self.visit_str(&v.to_string())
            }
        }
        deserializer.deserialize_any(V)
    }
}

pub fn parse_log_level(raw: &str) -> Result<Level, String> {
    match raw.trim().to_lowercase().as_str() {
        "debug" => Ok(Level::Debug),
        "info" => Ok(Level::Info),
        "warn" => Ok(Level::Warn),
        "error" => Ok(Level::Error),
        _ => Err(format!(
            "invalid log level {raw:?} (expected debug, info, warn, or error)"
        )),
    }
}

pub fn parse_go_bool(raw: &str) -> Result<bool, String> {
    match raw {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(format!(
            "strconv.ParseBool: parsing {raw:?}: invalid syntax"
        )),
    }
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub metrics: MetricsConfig,
    pub admin: AdminConfig,
    pub logging: LoggingConfig,
    pub token: TokenConfig,
    pub headers: HeadersConfig,
    pub issuers: Vec<IssuerConfig>,
    pub routes: Vec<RouteConfig>,
    #[serde(skip)]
    pub load_signature: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: String,
    pub http2_enabled: bool,
    pub max_header_bytes: i64,
    pub max_request_body_bytes: i64,
    pub max_url_length: i64,
    pub max_in_flight: i64,
    pub rate_limit_per_second: f64,
    pub burst: i64,
    pub request_id_header: String,
    pub drain_delay: GDuration,
    pub shutdown_timeout: GDuration,
    pub read_header_timeout: GDuration,
    pub idle_timeout: GDuration,
    pub read_timeout: GDuration,
    pub write_timeout: GDuration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            listen: ":8080".to_string(),
            http2_enabled: false,
            max_header_bytes: 1 << 20,
            max_request_body_bytes: 10 << 20,
            max_url_length: 8192,
            max_in_flight: 0,
            rate_limit_per_second: 0.0,
            burst: 0,
            request_id_header: "X-Request-Id".to_string(),
            drain_delay: GDuration::default(),
            shutdown_timeout: GDuration::seconds(10),
            read_header_timeout: GDuration::seconds(10),
            idle_timeout: GDuration::seconds(120),
            read_timeout: GDuration::default(),
            write_timeout: GDuration::default(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsConfig {
    pub listen: String,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        MetricsConfig {
            listen: ":9090".to_string(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct AdminConfig {
    pub listen: String,
    pub pprof_enabled: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    pub level: String,
    pub access_log_sample_rate: f64,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        LoggingConfig {
            level: "info".to_string(),
            access_log_sample_rate: 0.0,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct VerifiedCacheConfig {
    pub enabled: bool,
    pub max_entries: i64,
    pub max_bytes: i64,
    pub ttl: GDuration,
}

impl Default for VerifiedCacheConfig {
    fn default() -> Self {
        VerifiedCacheConfig {
            enabled: false,
            max_entries: DEFAULT_VERIFIED_CACHE_MAX_ENTRIES,
            max_bytes: DEFAULT_VERIFIED_CACHE_MAX_BYTES,
            ttl: GDuration(DEFAULT_VERIFIED_CACHE_TTL_NS),
        }
    }
}

impl VerifiedCacheConfig {
    pub fn effective_max_entries(&self) -> i64 {
        if self.max_entries <= 0 {
            DEFAULT_VERIFIED_CACHE_MAX_ENTRIES
        } else {
            self.max_entries
        }
    }
    pub fn effective_max_bytes(&self) -> i64 {
        if self.max_bytes <= 0 {
            DEFAULT_VERIFIED_CACHE_MAX_BYTES
        } else {
            self.max_bytes
        }
    }
    pub fn effective_ttl(&self) -> GDuration {
        if self.ttl.nanos() <= 0 {
            GDuration(DEFAULT_VERIFIED_CACHE_TTL_NS)
        } else {
            self.ttl
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct TokenConfig {
    pub clock_skew: GDuration,
    pub max_lifetime: GDuration,
    pub max_size_bytes: i64,
    pub min_rsa_bits: i64,
    pub algorithms: Vec<String>,
    pub verified_cache: VerifiedCacheConfig,
}

impl Default for TokenConfig {
    fn default() -> Self {
        TokenConfig {
            clock_skew: GDuration::seconds(30),
            max_lifetime: GDuration::default(),
            max_size_bytes: 12288,
            min_rsa_bits: DEFAULT_MIN_RSA_BITS,
            algorithms: Vec::new(),
            verified_cache: VerifiedCacheConfig::default(),
        }
    }
}

impl TokenConfig {
    pub fn effective_min_rsa_bits(&self) -> i64 {
        if self.min_rsa_bits == 0 {
            DEFAULT_MIN_RSA_BITS
        } else {
            self.min_rsa_bits
        }
    }
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct IssuerConfig {
    pub issuer: String,
    pub jwks_url: String,
    pub audiences: Vec<String>,
    pub algorithms: Vec<String>,
    pub refresh_interval: GDuration,
    pub refresh_timeout: GDuration,
    pub max_key_age: GDuration,
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct RouteConfig {
    pub path: String,
    pub upstream: String,
    pub upstreams: Vec<String>,
    pub auth: Option<bool>,
    pub forward_authorization: bool,
    pub preserve_host: Option<bool>,
    pub required_scopes: Vec<String>,
    pub allowed_issuers: Vec<String>,
    pub allowed_audiences: Vec<String>,
    pub header_allowlist: Option<Vec<String>>,
    pub upstream_timeout: GDuration,
    pub request_timeout: GDuration,
    pub upstream_cooldown: GDuration,
    pub retries: i64,
    pub max_in_flight: i64,
    pub max_idle_conns: i64,
    pub max_idle_conns_per_host: i64,
    pub max_conns_per_host: i64,
}

impl RouteConfig {
    pub fn requires_auth(&self) -> bool {
        self.auth.unwrap_or(true)
    }
    pub fn preserves_host(&self) -> bool {
        self.preserve_host.unwrap_or(true)
    }
    pub fn effective_upstreams(&self) -> Vec<String> {
        if !self.upstream.is_empty() {
            vec![self.upstream.clone()]
        } else {
            self.upstreams.clone()
        }
    }
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct HeadersConfig {
    pub allowlist: Option<Vec<String>>,
    pub identity: IdentityHeadersConfig,
    pub response_headers: ResponseHeadersConfig,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct IdentityHeadersConfig {
    pub authenticated: String,
    pub subject: String,
    pub issuer: String,
    pub client_id: String,
    pub audience: String,
    pub scope: String,
    pub token_expiry: String,
    pub extra_claims: BTreeMap<String, String>,
}

impl Default for IdentityHeadersConfig {
    fn default() -> Self {
        IdentityHeadersConfig {
            authenticated: "X-Gorp-Authenticated".to_string(),
            subject: "X-Gorp-Subject".to_string(),
            issuer: "X-Gorp-Issuer".to_string(),
            client_id: "X-Gorp-Client-Id".to_string(),
            audience: "X-Gorp-Audience".to_string(),
            scope: "X-Gorp-Scope".to_string(),
            token_expiry: "X-Gorp-Token-Expiry".to_string(),
            extra_claims: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Default, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ResponseHeadersConfig {
    pub strip: Vec<String>,
    pub set: BTreeMap<String, String>,
}

impl Config {
    pub fn effective_header_allowlist(&self) -> Option<&Vec<String>> {
        self.headers.allowlist.as_ref()
    }

    fn env_var(base: &str) -> Option<String> {
        // RRP_* takes precedence over the gorp-compatible GORP_* name.
        if let Some(v) = std::env::var_os(format!("RRP_{base}")) {
            return Some(v.to_string_lossy().into_owned());
        }
        std::env::var_os(format!("GORP_{base}")).map(|v| v.to_string_lossy().into_owned())
    }

    pub fn apply_env(&mut self) -> Result<(), String> {
        if let Some(v) = Self::env_var("SERVER_LISTEN") {
            self.server.listen = v;
        }
        if let Some(v) = Self::env_var("SERVER_HTTP2_ENABLED") {
            self.server.http2_enabled = parse_go_bool(&v)
                .map_err(|e| format!("GORP_SERVER_HTTP2_ENABLED: must be a boolean: {e}"))?;
        }
        if let Some(v) = Self::env_var("METRICS_LISTEN") {
            self.metrics.listen = v;
        }
        if let Some(v) = Self::env_var("ADMIN_LISTEN") {
            self.admin.listen = v;
        }
        if let Some(v) = Self::env_var("LOG_LEVEL") {
            parse_log_level(&v).map_err(|e| format!("GORP_LOG_LEVEL: {e}"))?;
            self.logging.level = v;
        }
        if let Some(v) = Self::env_var("TOKEN_CLOCK_SKEW") {
            let ns =
                parse_go_duration_signed(&v).map_err(|e| format!("GORP_TOKEN_CLOCK_SKEW: {e}"))?;
            self.token.clock_skew = GDuration(ns);
        }
        if let Some(v) = Self::env_var("TOKEN_MAX_SIZE_BYTES") {
            let parsed: i64 = v.parse().ok().filter(|p| *p > 0).ok_or_else(|| {
                "GORP_TOKEN_MAX_SIZE_BYTES: must be a positive integer".to_string()
            })?;
            self.token.max_size_bytes = parsed;
        }
        if let Some(v) = Self::env_var("TOKEN_MIN_RSA_BITS") {
            let parsed: i64 = v
                .parse()
                .map_err(|_| "GORP_TOKEN_MIN_RSA_BITS: must be an integer".to_string())?;
            self.token.min_rsa_bits = parsed;
        }
        if let Some(v) = Self::env_var("TOKEN_VERIFIED_CACHE_ENABLED") {
            self.token.verified_cache.enabled = parse_go_bool(&v).map_err(|e| {
                format!("GORP_TOKEN_VERIFIED_CACHE_ENABLED: must be a boolean: {e}")
            })?;
        }
        if let Some(v) = Self::env_var("TOKEN_VERIFIED_CACHE_MAX_ENTRIES") {
            let parsed: i64 = v.parse().ok().filter(|p| *p > 0).ok_or_else(|| {
                "GORP_TOKEN_VERIFIED_CACHE_MAX_ENTRIES: must be a positive integer".to_string()
            })?;
            self.token.verified_cache.max_entries = parsed;
        }
        if let Some(v) = Self::env_var("TOKEN_VERIFIED_CACHE_MAX_BYTES") {
            let parsed: i64 = v.parse().ok().filter(|p| *p > 0).ok_or_else(|| {
                "GORP_TOKEN_VERIFIED_CACHE_MAX_BYTES: must be a positive integer".to_string()
            })?;
            self.token.verified_cache.max_bytes = parsed;
        }
        if let Some(v) = Self::env_var("TOKEN_VERIFIED_CACHE_TTL") {
            let ns = parse_go_duration_signed(&v)
                .map_err(|e| format!("GORP_TOKEN_VERIFIED_CACHE_TTL: {e}"))?;
            if ns <= 0 {
                return Err(
                    "GORP_TOKEN_VERIFIED_CACHE_TTL: must be a positive duration".to_string()
                );
            }
            self.token.verified_cache.ttl = GDuration(ns);
        }
        Ok(())
    }

    pub fn validate(&mut self) -> Result<(), String> {
        if self.server.listen.trim().is_empty() {
            return Err("server.listen must not be empty".to_string());
        }
        if self.metrics.listen.trim().is_empty() {
            return Err("metrics.listen must not be empty".to_string());
        }
        if self.server.max_header_bytes < 0 {
            return Err("server.max_header_bytes must not be negative".to_string());
        }
        if self.server.max_request_body_bytes < 0 {
            return Err("server.max_request_body_bytes must not be negative".to_string());
        }
        if self.server.max_url_length < 0 {
            return Err("server.max_url_length must not be negative".to_string());
        }
        if self.server.max_in_flight < 0 {
            return Err("server.max_in_flight must not be negative".to_string());
        }
        let rps = self.server.rate_limit_per_second;
        if rps.is_nan() || rps.is_infinite() || rps < 0.0 {
            return Err(
                "server.rate_limit_per_second must be a finite non-negative number".to_string(),
            );
        }
        if self.server.burst < 0 {
            return Err("server.burst must not be negative".to_string());
        }
        if rps > 0.0 && self.server.burst <= 0 {
            return Err(
                "server.burst must be positive when server.rate_limit_per_second is set"
                    .to_string(),
            );
        }
        if !self.server.request_id_header.is_empty() {
            let name = self.server.request_id_header.trim();
            if !valid_header_field_name(name) {
                return Err(format!(
                    "server.request_id_header {:?} is not a valid HTTP header name",
                    self.server.request_id_header
                ));
            }
            if is_gorp_reserved_header_name(name) || is_non_allowlistable_header_name(name) {
                return Err(format!(
                    "server.request_id_header {:?} is reserved",
                    self.server.request_id_header
                ));
            }
            self.server.request_id_header = canonical_header_key(name);
        }
        if self.server.drain_delay.is_negative() {
            return Err("server.drain_delay must not be negative".to_string());
        }
        if self.server.shutdown_timeout.nanos() <= 0 {
            return Err("server.shutdown_timeout must be positive".to_string());
        }
        if self.server.read_header_timeout.nanos() <= 0 {
            return Err("server.read_header_timeout must be positive".to_string());
        }
        if self.server.idle_timeout.is_negative() {
            return Err("server.idle_timeout must not be negative".to_string());
        }
        if self.server.read_timeout.is_negative() {
            return Err("server.read_timeout must not be negative".to_string());
        }
        if self.server.write_timeout.is_negative() {
            return Err("server.write_timeout must not be negative".to_string());
        }

        if !self.admin.listen.is_empty() {
            split_host_port(&self.admin.listen)
                .map_err(|e| format!("admin.listen must be host:port: {e}"))?;
        } else if self.admin.pprof_enabled {
            return Err("admin.pprof_enabled requires admin.listen".to_string());
        }
        parse_log_level(&self.logging.level).map_err(|e| format!("logging.level: {e}"))?;
        self.logging.level = self.logging.level.trim().to_lowercase();
        if self.logging.access_log_sample_rate < 0.0 || self.logging.access_log_sample_rate > 1.0 {
            return Err("logging.access_log_sample_rate must be between 0 and 1".to_string());
        }

        if self.token.clock_skew.is_negative() {
            return Err("token.clock_skew must not be negative".to_string());
        }
        if self.token.max_lifetime.is_negative() {
            return Err("token.max_lifetime must not be negative".to_string());
        }
        if self.token.max_size_bytes <= 0 {
            return Err("token.max_size_bytes must be positive".to_string());
        }
        if self.token.min_rsa_bits < 0
            || (self.token.min_rsa_bits > 0 && self.token.min_rsa_bits < MINIMUM_ALLOWED_RSA_BITS)
        {
            return Err(format!(
                "token.min_rsa_bits must be at least {MINIMUM_ALLOWED_RSA_BITS} (or 0 for the default {DEFAULT_MIN_RSA_BITS})"
            ));
        }
        if self.token.verified_cache.max_entries < 0 {
            return Err(format!(
                "token.verified_cache.max_entries must not be negative (0 uses the default {DEFAULT_VERIFIED_CACHE_MAX_ENTRIES})"
            ));
        }
        if self.token.verified_cache.max_bytes < 0 {
            return Err(format!(
                "token.verified_cache.max_bytes must not be negative (0 uses the default {DEFAULT_VERIFIED_CACHE_MAX_BYTES})"
            ));
        }
        if self.token.verified_cache.ttl.is_negative() {
            return Err(
                "token.verified_cache.ttl must not be negative (0 uses the default 30s)"
                    .to_string(),
            );
        }
        let global = validate_algorithm_list("token.algorithms", &self.token.algorithms)?;
        if self.issuers.is_empty() {
            return Err("at least one issuer must be configured".to_string());
        }
        let mut seen_issuers: HashSet<String> = HashSet::new();
        for (i, iss) in self.issuers.iter().enumerate() {
            let prefix = format!("issuers[{i}]");
            if iss.issuer.trim().is_empty() {
                return Err(format!("{prefix}.issuer must not be empty"));
            }
            if !seen_issuers.insert(iss.issuer.clone()) {
                return Err(format!("{prefix}.issuer {:?} is duplicated", iss.issuer));
            }
            validate_http_url(&format!("{prefix}.jwks_url"), &iss.jwks_url)?;
            if iss.audiences.is_empty() {
                return Err(format!("{prefix}.audiences must not be empty"));
            }
            let mut seen_aud: HashSet<&str> = HashSet::new();
            for (j, aud) in iss.audiences.iter().enumerate() {
                if aud.trim().is_empty() {
                    return Err(format!("{prefix}.audiences[{j}] must not be empty"));
                }
                if !seen_aud.insert(aud.as_str()) {
                    return Err(format!("{prefix}.audiences[{j}] {aud:?} is duplicated"));
                }
            }
            if iss.algorithms.is_empty() {
                return Err(format!(
                    "{prefix}.algorithms must not be empty; algorithm policy is issuer-specific"
                ));
            }
            let issuer_algs =
                validate_algorithm_list(&format!("{prefix}.algorithms"), &iss.algorithms)?;
            for alg in &issuer_algs {
                if !global.contains(alg) {
                    return Err(format!(
                        "{prefix}.algorithms contains {alg:?} which is not in token.algorithms"
                    ));
                }
            }
            if iss.refresh_interval.is_negative() {
                return Err(format!("{prefix}.refresh_interval must not be negative"));
            }
            if iss.refresh_timeout.is_negative() {
                return Err(format!("{prefix}.refresh_timeout must not be negative"));
            }
            if iss.max_key_age.is_negative() {
                return Err(format!("{prefix}.max_key_age must not be negative"));
            }
        }

        self.validate_headers()?;

        if self.routes.is_empty() {
            return Err("at least one route must be configured".to_string());
        }
        let mut seen_paths: HashSet<String> = HashSet::new();
        for i in 0..self.routes.len() {
            validate_route_path(&self.routes[i].path)
                .map_err(|e| format!("routes[{i}].path: {e}"))?;
            let prefix = format!("routes[{i}]");
            if !seen_paths.insert(self.routes[i].path.clone()) {
                return Err(format!(
                    "{prefix}.path {:?} is duplicated",
                    self.routes[i].path
                ));
            }
            if !self.routes[i].upstream.is_empty() && !self.routes[i].upstreams.is_empty() {
                return Err(format!(
                    "{prefix}: use either upstream or upstreams, not both"
                ));
            }
            let upstreams = self.routes[i].effective_upstreams();
            if upstreams.is_empty() {
                return Err(format!("{prefix} must configure upstream or upstreams"));
            }
            let mut seen_up: HashSet<String> = HashSet::new();
            for (j, up) in upstreams.iter().enumerate() {
                validate_http_url(&format!("{prefix}.upstreams[{j}]"), up)?;
                if !seen_up.insert(up.clone()) {
                    return Err(format!("{prefix}.upstreams[{j}] {:?} is duplicated", up));
                }
            }
            let requires_auth = self.routes[i].requires_auth();
            if !requires_auth && !self.routes[i].required_scopes.is_empty() {
                return Err(format!(
                    "{prefix}.required_scopes cannot be set when auth is false"
                ));
            }
            if !requires_auth
                && (!self.routes[i].allowed_issuers.is_empty()
                    || !self.routes[i].allowed_audiences.is_empty())
            {
                return Err(format!(
                    "{prefix}.allowed_issuers/allowed_audiences cannot be set when auth is false"
                ));
            }
            for (j, scope) in self.routes[i].required_scopes.iter().enumerate() {
                if scope.trim().is_empty() {
                    return Err(format!("{prefix}.required_scopes[{j}] must not be empty"));
                }
            }
            for (j, issuer) in self.routes[i].allowed_issuers.iter().enumerate() {
                if issuer.trim().is_empty() {
                    return Err(format!("{prefix}.allowed_issuers[{j}] must not be empty"));
                }
                if !seen_issuers.contains(issuer) {
                    return Err(format!(
                        "{prefix}.allowed_issuers[{j}] {:?} is not a configured issuer",
                        issuer
                    ));
                }
            }
            for (j, aud) in self.routes[i].allowed_audiences.iter().enumerate() {
                if aud.trim().is_empty() {
                    return Err(format!("{prefix}.allowed_audiences[{j}] must not be empty"));
                }
            }
            if let Some(allowlist) = self.routes[i].header_allowlist.clone() {
                let normalized = normalize_allowlist(&allowlist)
                    .map_err(|e| format!("{prefix}.header_allowlist: {e}"))?;
                self.routes[i].header_allowlist = Some(normalized);
            }
            let r = &self.routes[i];
            if r.upstream_timeout.is_negative() {
                return Err(format!("{prefix}.upstream_timeout must not be negative"));
            }
            if r.request_timeout.is_negative() {
                return Err(format!("{prefix}.request_timeout must not be negative"));
            }
            if r.upstream_cooldown.is_negative() {
                return Err(format!("{prefix}.upstream_cooldown must not be negative"));
            }
            if r.retries < 0 || r.retries > 3 {
                return Err(format!("{prefix}.retries must be between 0 and 3"));
            }
            if r.max_in_flight < 0 {
                return Err(format!("{prefix}.max_in_flight must not be negative"));
            }
            if r.max_idle_conns < 0 || r.max_idle_conns_per_host < 0 || r.max_conns_per_host < 0 {
                return Err(format!(
                    "{prefix} connection pool limits must not be negative"
                ));
            }
        }
        Ok(())
    }

    fn validate_headers(&mut self) -> Result<(), String> {
        if let Some(allowlist) = self.headers.allowlist.clone() {
            let normalized =
                normalize_allowlist(&allowlist).map_err(|e| format!("headers.allowlist: {e}"))?;
            self.headers.allowlist = Some(normalized);
        }
        // Identity fields.
        let id = &mut self.headers.identity;
        let fields: [(String, &mut String); 7] = [
            ("authenticated".into(), &mut id.authenticated),
            ("subject".into(), &mut id.subject),
            ("issuer".into(), &mut id.issuer),
            ("client_id".into(), &mut id.client_id),
            ("audience".into(), &mut id.audience),
            ("scope".into(), &mut id.scope),
            ("token_expiry".into(), &mut id.token_expiry),
        ];
        let mut identity_names: HashSet<String> = HashSet::new();
        for (fname, value) in fields {
            let name = value.trim().to_string();
            if name.is_empty() {
                return Err(format!("headers.identity.{fname} must not be empty"));
            }
            if !valid_header_field_name(&name) {
                return Err(format!(
                    "headers.identity.{fname} {name:?} is not a valid HTTP header name"
                ));
            }
            let canonical = canonical_header_key(&name);
            if is_non_allowlistable_header_name(&canonical) {
                return Err(format!("headers.identity.{fname} {name:?} is reserved"));
            }
            let normalized = normalize_collision_name(&canonical);
            if !identity_names.insert(normalized) {
                return Err(format!(
                    "headers.identity header {canonical:?} is duplicated after dash/underscore normalization"
                ));
            }
            *value = canonical;
        }
        // Extra claims: rebuild map with canonical header names.
        let old_extra = std::mem::take(&mut self.headers.identity.extra_claims);
        let mut extra: BTreeMap<String, String> = BTreeMap::new();
        for (raw_header, claim) in old_extra {
            let header = raw_header.trim().to_string();
            if !valid_header_field_name(&header) {
                return Err(format!(
                    "headers.identity.extra_claims {raw_header:?} is not a valid HTTP header name"
                ));
            }
            let canonical = canonical_header_key(&header);
            if is_non_allowlistable_header_name(&canonical) {
                return Err(format!(
                    "headers.identity.extra_claims {raw_header:?} is reserved"
                ));
            }
            let normalized = normalize_collision_name(&canonical);
            if identity_names.contains(&normalized) {
                return Err(format!(
                    "headers.identity.extra_claims header {canonical:?} collides with another identity header after dash/underscore normalization"
                ));
            }
            let claim = claim.trim().to_string();
            if claim.is_empty() || claim.chars().any(|c| matches!(c, ' ' | '\t' | '\r' | '\n')) {
                return Err(format!(
                    "headers.identity.extra_claims[{raw_header:?}] has an invalid claim name"
                ));
            }
            identity_names.insert(normalized);
            extra.insert(canonical, claim);
        }
        self.headers.identity.extra_claims = extra;

        if !self.server.request_id_header.is_empty()
            && identity_names.contains(&normalize_collision_name(&self.server.request_id_header))
        {
            return Err(format!(
                "server.request_id_header {:?} collides with a headers.identity header after dash/underscore normalization",
                self.server.request_id_header
            ));
        }

        // Response headers.
        let mut strip_set: HashSet<String> = HashSet::new();
        let mut strip: Vec<String> = Vec::new();
        for (i, raw) in self
            .headers
            .response_headers
            .strip
            .clone()
            .iter()
            .enumerate()
        {
            let name = raw.trim();
            if !valid_header_field_name(name) {
                return Err(format!(
                    "headers.response_headers.strip[{i}] {:?} is not a valid HTTP header name",
                    raw
                ));
            }
            let canonical = canonical_header_key(name);
            if strip_set.insert(canonical.clone()) {
                strip.push(canonical);
            }
        }
        self.headers.response_headers.strip = strip;
        let old_set = std::mem::take(&mut self.headers.response_headers.set);
        let mut set: BTreeMap<String, String> = BTreeMap::new();
        for (raw_header, value) in old_set {
            let header = raw_header.trim().to_string();
            if !valid_header_field_name(&header) {
                return Err(format!(
                    "headers.response_headers.set {raw_header:?} is not a valid HTTP header name"
                ));
            }
            let canonical = canonical_header_key(&header);
            if is_hop_by_hop_header_name(&canonical) {
                return Err(format!(
                    "headers.response_headers.set {raw_header:?} is a hop-by-hop header"
                ));
            }
            if !valid_header_value(&value) {
                return Err(format!(
                    "headers.response_headers.set[{raw_header:?}] has an invalid header value"
                ));
            }
            set.insert(canonical, value);
        }
        self.headers.response_headers.set = set;
        Ok(())
    }
}

/// One watched file (content or read error) for reload change detection.
#[derive(Clone, Debug)]
pub struct WatchedFile {
    pub path: String,
    pub data: Vec<u8>,
    pub err: Option<String>,
}

pub fn signature(files: &[WatchedFile]) -> String {
    let mut h = Sha256::new();
    for f in files {
        if f.path.is_empty() {
            continue;
        }
        h.update(f.path.as_bytes());
        h.update([0u8]);
        if let Some(err) = &f.err {
            h.update(format!("ERR:{err}").as_bytes());
        } else {
            h.update(&f.data);
        }
        h.update([0u8]);
    }
    hex_lower(&h.finalize())
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Load a config, returning the watched files (for signatures) alongside the
/// result, mirroring gorp's LoadWithFiles.
pub fn load_with_files(path: &str) -> (Vec<WatchedFile>, Result<Config, String>) {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            let files = vec![WatchedFile {
                path: path.to_string(),
                data: Vec::new(),
                err: Some(e.to_string()),
            }];
            return (files, Err(format!("read config {path:?}: {e}")));
        }
    };
    let files = vec![WatchedFile {
        path: path.to_string(),
        data: data.clone(),
        err: None,
    }];
    let value: serde_yaml::Value = match serde_yaml::from_slice(&data) {
        Ok(v) => v,
        Err(e) => return (files, Err(format!("parse config {path:?}: {e}"))),
    };
    if let Some((field, type_name)) = find_unknown_field(&value) {
        let line = yaml_field_line(&data, &field);
        return (
            files,
            Err(format!(
                "parse config {path:?}: yaml: unmarshal errors:\n  line {line}: field {field} not found in type config.{type_name}"
            )),
        );
    }
    let mut cfg: Config = match serde_yaml::from_value(value) {
        Ok(c) => c,
        Err(e) => return (files, Err(format!("parse config {path:?}: {e}"))),
    };
    if let Err(e) = cfg.apply_env() {
        return (files, Err(e));
    }
    if let Err(e) = cfg.validate() {
        return (files, Err(format!("invalid config {path:?}: {e}")));
    }
    cfg.load_signature = signature(&files);
    (files, Ok(cfg))
}

pub fn load(path: &str) -> Result<Config, String> {
    load_with_files(path).1
}

fn yaml_field_line(data: &[u8], field: &str) -> usize {
    let text = String::from_utf8_lossy(data);
    for (i, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix(field) {
            if rest.starts_with(':') {
                return i + 1;
            }
        }
    }
    1
}

/// serde_yaml 0.9 does not enforce deny_unknown_fields, so walk the parsed
/// document and report the first unknown key (in document order) with the
/// Go type name gorp's yaml decoder would report.
fn find_unknown_field(value: &serde_yaml::Value) -> Option<(String, &'static str)> {
    use serde_yaml::Value as Y;
    fn keys_of(value: &serde_yaml::Value) -> Option<Vec<String>> {
        let mapping = value.as_mapping()?;
        let mut out = Vec::with_capacity(mapping.len());
        for k in mapping.keys() {
            match k {
                Y::String(s) => out.push(s.clone()),
                _ => return None,
            }
        }
        Some(out)
    }
    fn check(
        value: &serde_yaml::Value,
        allowed: &[&str],
        type_name: &'static str,
    ) -> Option<(String, &'static str)> {
        let keys = keys_of(value)?;
        for k in &keys {
            if !allowed.contains(&k.as_str()) {
                return Some((k.clone(), type_name));
            }
        }
        None
    }
    fn get<'a>(value: &'a serde_yaml::Value, key: &str) -> Option<&'a serde_yaml::Value> {
        value
            .as_mapping()
            .and_then(|m| m.get(Y::String(key.to_string())))
    }

    if let Some(found) = check(
        value,
        &[
            "server", "metrics", "admin", "logging", "token", "headers", "issuers", "routes",
        ],
        "Config",
    ) {
        return Some(found);
    }
    if let Some(v) = get(value, "server") {
        if let Some(found) = check(
            v,
            &[
                "listen",
                "http2_enabled",
                "max_header_bytes",
                "max_request_body_bytes",
                "max_url_length",
                "max_in_flight",
                "rate_limit_per_second",
                "burst",
                "request_id_header",
                "drain_delay",
                "shutdown_timeout",
                "read_header_timeout",
                "idle_timeout",
                "read_timeout",
                "write_timeout",
            ],
            "ServerConfig",
        ) {
            return Some(found);
        }
    }
    if let Some(v) = get(value, "metrics") {
        if let Some(found) = check(v, &["listen"], "MetricsConfig") {
            return Some(found);
        }
    }
    if let Some(v) = get(value, "admin") {
        if let Some(found) = check(v, &["listen", "pprof_enabled"], "AdminConfig") {
            return Some(found);
        }
    }
    if let Some(v) = get(value, "logging") {
        if let Some(found) = check(v, &["level", "access_log_sample_rate"], "LoggingConfig") {
            return Some(found);
        }
    }
    if let Some(v) = get(value, "token") {
        if let Some(found) = check(
            v,
            &[
                "clock_skew",
                "max_lifetime",
                "max_size_bytes",
                "min_rsa_bits",
                "algorithms",
                "verified_cache",
            ],
            "TokenConfig",
        ) {
            return Some(found);
        }
        if let Some(vc) = get(v, "verified_cache") {
            if let Some(found) = check(
                vc,
                &["enabled", "max_entries", "max_bytes", "ttl"],
                "VerifiedCacheConfig",
            ) {
                return Some(found);
            }
        }
    }
    if let Some(v) = get(value, "headers") {
        if let Some(found) = check(
            v,
            &["allowlist", "identity", "response_headers"],
            "HeadersConfig",
        ) {
            return Some(found);
        }
        if let Some(id) = get(v, "identity") {
            if let Some(found) = check(
                id,
                &[
                    "authenticated",
                    "subject",
                    "issuer",
                    "client_id",
                    "audience",
                    "scope",
                    "token_expiry",
                    "extra_claims",
                ],
                "IdentityHeadersConfig",
            ) {
                return Some(found);
            }
        }
        if let Some(rh) = get(v, "response_headers") {
            if let Some(found) = check(rh, &["strip", "set"], "ResponseHeadersConfig") {
                return Some(found);
            }
        }
    }
    if let Some(Y::Sequence(items)) = get(value, "issuers") {
        for item in items {
            if let Some(found) = check(
                item,
                &[
                    "issuer",
                    "jwks_url",
                    "audiences",
                    "algorithms",
                    "refresh_interval",
                    "refresh_timeout",
                    "max_key_age",
                ],
                "IssuerConfig",
            ) {
                return Some(found);
            }
        }
    }
    if let Some(Y::Sequence(items)) = get(value, "routes") {
        for item in items {
            if let Some(found) = check(
                item,
                &[
                    "path",
                    "upstream",
                    "upstreams",
                    "auth",
                    "forward_authorization",
                    "preserve_host",
                    "required_scopes",
                    "allowed_issuers",
                    "allowed_audiences",
                    "header_allowlist",
                    "upstream_timeout",
                    "request_timeout",
                    "upstream_cooldown",
                    "retries",
                    "max_in_flight",
                    "max_idle_conns",
                    "max_idle_conns_per_host",
                    "max_conns_per_host",
                ],
                "RouteConfig",
            ) {
                return Some(found);
            }
        }
    }
    None
}

// ---------- header name helpers ----------

const NON_ALLOWLISTABLE: [&str; 10] = [
    "authorization",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub fn normalize_collision_name(s: &str) -> String {
    s.to_lowercase().replace('_', "-")
}

pub fn is_gorp_reserved_header_name(name: &str) -> bool {
    normalize_collision_name(name).starts_with("x-gorp-")
}

pub fn is_non_allowlistable_header_name(name: &str) -> bool {
    NON_ALLOWLISTABLE.contains(&normalize_collision_name(name).as_str())
}

pub fn is_hop_by_hop_header_name(name: &str) -> bool {
    HOP_BY_HOP.contains(&normalize_collision_name(name).as_str())
}

pub fn valid_header_field_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    name.bytes().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    })
}

pub fn valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|c| (c >= 0x20 || c == b'\t') && c != 0x7f)
}

/// Go textproto.CanonicalMIMEHeaderKey.
pub fn canonical_header_key(s: &str) -> String {
    if !valid_header_field_name(s) {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut upper = true;
    for &b in bytes {
        if upper && b.is_ascii_lowercase() {
            out.push((b - 32) as char);
        } else if !upper && b.is_ascii_uppercase() {
            out.push((b + 32) as char);
        } else {
            out.push(b as char);
        }
        upper = b == b'-';
    }
    out
}

pub fn normalize_allowlist(names: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (i, raw) in names.iter().enumerate() {
        let name = raw.trim();
        if name.is_empty() {
            return Err(format!("entry {i} is empty"));
        }
        if !valid_header_field_name(name) {
            return Err(format!("entry {i} {raw:?} is not a valid HTTP header name"));
        }
        let canonical = canonical_header_key(name);
        if is_gorp_reserved_header_name(&canonical) {
            return Err(format!(
                "entry {raw:?} is reserved for Gorp identity headers"
            ));
        }
        if is_non_allowlistable_header_name(&canonical) {
            return Err(format!(
                "entry {raw:?} is an authorization or hop-by-hop header and cannot be allowlisted"
            ));
        }
        if seen.insert(canonical.clone()) {
            out.push(canonical);
        }
    }
    Ok(out)
}

fn validate_algorithm_list(field: &str, algs: &[String]) -> Result<HashSet<String>, String> {
    if algs.is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    let mut out: HashSet<String> = HashSet::new();
    for (i, raw) in algs.iter().enumerate() {
        let alg = raw.trim();
        if alg.is_empty() {
            return Err(format!("{field}[{i}] must not be empty"));
        }
        if !is_supported_alg(alg) {
            return Err(format!("{field}[{i}] {alg:?} is not supported"));
        }
        if !out.insert(alg.to_string()) {
            return Err(format!("{field}[{i}] {alg:?} is duplicated"));
        }
    }
    Ok(out)
}

fn validate_route_path(path: &str) -> Result<(), String> {
    if path.is_empty() || !path.starts_with('/') {
        return Err("must start with /".to_string());
    }
    if path.contains('?') || path.contains('#') {
        return Err("must not contain query or fragment characters".to_string());
    }
    if path.len() > 1 && path.ends_with('/') {
        return Err("must not end with / unless it is the root path".to_string());
    }
    Ok(())
}

fn validate_http_url(field: &str, raw: &str) -> Result<(), String> {
    let u = url::Url::parse(raw).map_err(|_| format!("{field} must be an absolute URL"))?;
    if u.scheme().is_empty() || u.host().is_none() {
        return Err(format!("{field} must be an absolute URL"));
    }
    if u.scheme() != "http" && u.scheme() != "https" {
        return Err(format!("{field} must use http or https"));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(format!(
            "{field} must not contain userinfo (embedded credentials)"
        ));
    }
    if let Some(frag) = u.fragment() {
        if !frag.is_empty() {
            return Err(format!("{field} must not contain a fragment"));
        }
    }
    Ok(())
}

/// Split "host:port" like Go's net.SplitHostPort (subset sufficient for
/// validation and listening).
pub fn split_host_port(s: &str) -> Result<(String, String), String> {
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| "missing ']' in address".to_string())?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = after
            .strip_prefix(':')
            .ok_or_else(|| "missing port in address".to_string())?;
        if port.is_empty() {
            return Err("missing port in address".to_string());
        }
        return Ok((host.to_string(), port.to_string()));
    }
    let colon_count = s.matches(':').count();
    if colon_count == 0 {
        return Err("missing port in address".to_string());
    }
    if colon_count > 1 {
        return Err("too many colons in address".to_string());
    }
    let idx = s.rfind(':').unwrap();
    let (host, port) = (&s[..idx], &s[idx + 1..]);
    if port.is_empty() {
        return Err("missing port in address".to_string());
    }
    Ok((host.to_string(), port.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_field_walk() {
        let v: serde_yaml::Value =
            serde_yaml::from_str("headers:\n  allowlist_file: x.yaml\n").unwrap();
        let found = find_unknown_field(&v);
        assert_eq!(
            found,
            Some(("allowlist_file".to_string(), "HeadersConfig")),
            "value={v:?}"
        );
    }

    fn write_tmp_yaml(name: &str, content: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join("rrp-config-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("{name}-{}-{n}.yaml", std::process::id()));
        std::fs::write(&path, content).unwrap();
        path
    }

    fn minimal_yaml(extra_token: &str, extra_headers: &str, routes: &str) -> String {
        format!(
            "token:\n  algorithms: [ES256]\n{extra_token}issuers:\n  - issuer: \"http://localhost:9001\"\n    jwks_url: \"http://127.0.0.1:9001/.well-known/jwks.json\"\n    audiences: [resource-api]\n    algorithms: [ES256]\nheaders:\n{extra_headers}  response_headers:\n    strip: []\nroutes:\n{routes}"
        )
    }

    fn valid_routes() -> &'static str {
        "  - path: \"/\"\n    upstream: \"http://127.0.0.1:9002\"\n    auth: false\n"
    }

    #[test]
    fn defaults_from_minimal_yaml() {
        let path = write_tmp_yaml("minimal", &minimal_yaml("", "", valid_routes()));
        let cfg = load(path.to_str().unwrap()).expect("load minimal");
        assert_eq!(cfg.server.listen, ":8080");
        assert_eq!(cfg.metrics.listen, ":9090");
        assert_eq!(cfg.logging.level, "info");
        assert_eq!(cfg.token.clock_skew.nanos(), 30_000_000_000);
        assert_eq!(cfg.token.max_size_bytes, 12288);
        assert_eq!(cfg.headers.identity.subject, "X-Gorp-Subject");
        assert!(cfg.headers.allowlist.is_none());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn numeric_zero_duration_accepted_bare_number_rejected() {
        let ok = minimal_yaml("  max_lifetime: 0\n", "", valid_routes());
        let path = write_tmp_yaml("dur0", &ok);
        let cfg = load(path.to_str().unwrap()).expect("zero duration");
        assert_eq!(cfg.token.max_lifetime.nanos(), 0);
        let _ = std::fs::remove_file(&path);

        let bad = minimal_yaml("  clock_skew: 30\n", "", valid_routes());
        let path = write_tmp_yaml("durbad", &bad);
        let err = load(path.to_str().unwrap()).expect_err("bare number duration must fail");
        assert!(
            err.contains("missing unit") || err.contains("invalid duration"),
            "err={err}"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn unknown_fields_rejected() {
        let root_unknown = format!("{}\nbogus_root: 1\n", minimal_yaml("", "", valid_routes()));
        let path = write_tmp_yaml("rootunknown", &root_unknown);
        let err = load(path.to_str().unwrap()).expect_err("unknown root field");
        assert!(
            err.contains("field bogus_root not found in type config.Config"),
            "err={err}"
        );
        let _ = std::fs::remove_file(&path);

        let legacy = minimal_yaml("", "  allowlist_file: \"x.yaml\"\n", valid_routes());
        let path = write_tmp_yaml("legacy", &legacy);
        let err = load(path.to_str().unwrap()).expect_err("allowlist_file must be rejected");
        assert!(
            err.contains("field allowlist_file not found in type config.HeadersConfig"),
            "err={err}"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn allowlist_reserved_headers_rejected() {
        let auth = minimal_yaml("", "  allowlist: [Authorization]\n", valid_routes());
        let path = write_tmp_yaml("allowauth", &auth);
        let err = load(path.to_str().unwrap()).expect_err("Authorization in allowlist");
        assert!(err.contains("cannot be allowlisted"), "err={err}");
        let _ = std::fs::remove_file(&path);

        let gorp = minimal_yaml("", "  allowlist: [X-Gorp-Foo]\n", valid_routes());
        let path = write_tmp_yaml("allowgorp", &gorp);
        let err = load(path.to_str().unwrap()).expect_err("X-Gorp in allowlist");
        assert!(
            err.contains("reserved for Gorp identity headers"),
            "err={err}"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn route_validation_rules() {
        let dup = "  - path: \"/\"\n    upstream: \"http://127.0.0.1:9002\"\n    auth: false\n  - path: \"/\"\n    upstream: \"http://127.0.0.1:9003\"\n    auth: false\n";
        let path = write_tmp_yaml("duproute", &minimal_yaml("", "", dup));
        let err = load(path.to_str().unwrap()).expect_err("duplicate route path");
        assert!(err.contains("is duplicated"), "err={err}");
        let _ = std::fs::remove_file(&path);

        let scopes_no_auth = "  - path: \"/\"\n    upstream: \"http://127.0.0.1:9002\"\n    auth: false\n    required_scopes: [read]\n";
        let path = write_tmp_yaml("scopesnoauth", &minimal_yaml("", "", scopes_no_auth));
        let err = load(path.to_str().unwrap()).expect_err("scopes with auth false");
        assert!(
            err.contains("cannot be set when auth is false"),
            "err={err}"
        );
        let _ = std::fs::remove_file(&path);

        let bad_issuer = "  - path: \"/\"\n    upstream: \"http://127.0.0.1:9002\"\n    auth: true\n    allowed_issuers: [\"https://nope.example\"]\n";
        let path = write_tmp_yaml("badissuer", &minimal_yaml("", "", bad_issuer));
        let err = load(path.to_str().unwrap()).expect_err("unconfigured allowed issuer");
        assert!(err.contains("is not a configured issuer"), "err={err}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn env_override_and_canonicalization() {
        std::env::set_var("GORP_TOKEN_CLOCK_SKEW", "45s");
        let mut cfg = Config::default();
        let result = cfg.apply_env();
        std::env::remove_var("GORP_TOKEN_CLOCK_SKEW");
        result.expect("apply env");
        assert_eq!(cfg.token.clock_skew.nanos(), 45_000_000_000);

        // Identity header names are canonicalized (Go CanonicalMIMEHeaderKey).
        let yaml = minimal_yaml(
            "",
            "  identity:\n    subject: \"x-gorp-subject\"\n",
            valid_routes(),
        );
        let path = write_tmp_yaml("canon", &yaml);
        let cfg = load(path.to_str().unwrap()).expect("canonicalize");
        assert_eq!(cfg.headers.identity.subject, "X-Gorp-Subject");
        let _ = std::fs::remove_file(path);
    }
}
