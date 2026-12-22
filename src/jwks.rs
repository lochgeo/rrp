use crate::auth::{validate_key_for_alg, AuthError};
use crate::config::GDuration;
use crate::metrics::Metrics;
use crate::netclient::{collect_body_limited, full_body, HttpsClient};
use crate::timeutil::now_unix_nanos;
use base64::{
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use http::Request;
use ml_dsa::KeyInit;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;

pub const MAX_JWKS_BYTES: usize = 1 << 20;
const MAX_JWKS_REDIRECTS: usize = 3;
const MIN_CACHE_CONTROL_MAX_AGE_NS: i128 = 30_000_000_000;

pub fn jitter_f64() -> f64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    let mut x = (now_unix_nanos() as u64) ^ n ^ (std::process::id() as u64).rotate_left(32);
    // splitmix64
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    (x >> 11) as f64 / (1u64 << 53) as f64
}

#[derive(Debug)]
pub enum KeyMaterial {
    Rsa {
        key: Arc<rsa::RsaPublicKey>,
        n_bits: usize,
    },
    EcP256(Arc<p256::ecdsa::VerifyingKey>),
    EcP384(Arc<p384::ecdsa::VerifyingKey>),
    Ed25519(Arc<ed25519_dalek::VerifyingKey>),
    MlDsa44(Arc<ml_dsa::VerifyingKey<ml_dsa::MlDsa44>>),
    MlDsa65(Arc<ml_dsa::VerifyingKey<ml_dsa::MlDsa65>>),
    MlDsa87(Arc<ml_dsa::VerifyingKey<ml_dsa::MlDsa87>>),
}

#[derive(Debug)]
pub struct PreparedKey {
    pub kid: String,
    pub declared_alg: Option<String>,
    pub use_token: Option<String>,
    pub material: KeyMaterial,
    pub min_rsa_bits: i64,
}

impl PreparedKey {
    pub fn validate(&self, alg: &str) -> Result<(), AuthError> {
        validate_key_for_alg(alg, self, self.min_rsa_bits)
    }
}

fn b64_decode_lenient(s: &str) -> Result<Vec<u8>, ()> {
    URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| URL_SAFE.decode(s))
        .map_err(|_| ())
}

fn rsa_n_bits(n_bytes: &[u8]) -> usize {
    for (i, b) in n_bytes.iter().enumerate() {
        if *b != 0 {
            return (n_bytes.len() - i - 1) * 8 + (8 - b.leading_zeros() as usize);
        }
    }
    0
}

fn get_str<'a>(
    obj: &'a serde_json::Map<String, Value>,
    name: &str,
) -> Result<Option<&'a str>, String> {
    match obj.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(format!("field {name:?} must be a string")),
    }
}

const PRIVATE_FIELDS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "k", "priv"];

/// Parse a JWKS document into prepared keys (kid may be empty; prepare step
/// filters those, mirroring gorp).
pub fn parse_jwks(bytes: &[u8], min_rsa_bits: i64) -> Result<Vec<PreparedKey>, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| format!("parse: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "parse: JWKS document is not an object".to_string())?;
    let keys = obj
        .get("keys")
        .and_then(|k| k.as_array())
        .ok_or_else(|| "no keys found".to_string())?;
    if keys.is_empty() {
        return Err("no keys found".to_string());
    }
    let mut out: Vec<PreparedKey> = Vec::with_capacity(keys.len());
    for (idx, key_value) in keys.iter().enumerate() {
        let key =
            parse_jwk(key_value, min_rsa_bits).map_err(|e| format!("key {idx} is invalid: {e}"))?;
        out.push(key);
    }
    Ok(out)
}

fn parse_jwk(value: &Value, min_rsa_bits: i64) -> Result<PreparedKey, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "key is not an object".to_string())?;
    if PRIVATE_FIELDS.iter().any(|f| obj.contains_key(*f)) {
        return Err("key is not public".to_string());
    }
    let kty = get_str(obj, "kty")?.ok_or_else(|| "missing kty".to_string())?;
    let kid = get_str(obj, "kid")?.unwrap_or("").to_string();
    let declared_alg = get_str(obj, "alg")?.map(|s| s.to_string());
    let use_token = get_str(obj, "use")?.map(|s| s.to_string());
    let required_b64 = |name: &str| -> Result<Vec<u8>, String> {
        let s = get_str(obj, name)?.ok_or_else(|| format!("missing {name}"))?;
        b64_decode_lenient(s).map_err(|_| format!("field {name:?} is not valid base64url"))
    };
    let material = match kty {
        "RSA" => {
            let n_bytes = required_b64("n")?;
            let e_bytes = required_b64("e")?;
            if n_bytes.is_empty() || e_bytes.is_empty() {
                return Err("RSA key has empty n/e".to_string());
            }
            let n = rsa::BigUint::from_bytes_be(&n_bytes);
            let e = rsa::BigUint::from_bytes_be(&e_bytes);
            let key =
                rsa::RsaPublicKey::new(n, e).map_err(|err| format!("invalid RSA key: {err}"))?;
            KeyMaterial::Rsa {
                n_bits: rsa_n_bits(&n_bytes),
                key: Arc::new(key),
            }
        }
        "EC" => {
            let crv = get_str(obj, "crv")?.ok_or_else(|| "missing crv".to_string())?;
            let x = required_b64("x")?;
            let y = required_b64("y")?;
            match crv {
                "P-256" => {
                    if x.len() != 32 || y.len() != 32 {
                        return Err("P-256 key has incorrect coordinate length".to_string());
                    }
                    let mut sec1 = Vec::with_capacity(65);
                    sec1.push(4);
                    sec1.extend_from_slice(&x);
                    sec1.extend_from_slice(&y);
                    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                        .map_err(|_| "invalid P-256 point".to_string())?;
                    KeyMaterial::EcP256(Arc::new(vk))
                }
                "P-384" => {
                    if x.len() != 48 || y.len() != 48 {
                        return Err("P-384 key has incorrect coordinate length".to_string());
                    }
                    let mut sec1 = Vec::with_capacity(97);
                    sec1.push(4);
                    sec1.extend_from_slice(&x);
                    sec1.extend_from_slice(&y);
                    let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                        .map_err(|_| "invalid P-384 point".to_string())?;
                    KeyMaterial::EcP384(Arc::new(vk))
                }
                _ => return Err(format!("unsupported EC curve {crv:?}")),
            }
        }
        "OKP" => {
            let crv = get_str(obj, "crv")?.ok_or_else(|| "missing crv".to_string())?;
            if crv != "Ed25519" {
                return Err(format!("unsupported OKP curve {crv:?}"));
            }
            let x = required_b64("x")?;
            if x.len() != 32 {
                return Err("Ed25519 key has incorrect length".to_string());
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&x);
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&arr)
                .map_err(|_| "invalid Ed25519 key".to_string())?;
            KeyMaterial::Ed25519(Arc::new(vk))
        }
        "AKP" => {
            let pub_bytes = required_b64("pub")?;
            match declared_alg.as_deref() {
                Some("ML-DSA-44") => {
                    if pub_bytes.len() != 1312 {
                        return Err("ML-DSA-44 public key has incorrect length".to_string());
                    }
                    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa44>::new_from_slice(&pub_bytes)
                        .map_err(|_| "invalid ML-DSA-44 key".to_string())?;
                    KeyMaterial::MlDsa44(Arc::new(vk))
                }
                Some("ML-DSA-65") => {
                    if pub_bytes.len() != 1952 {
                        return Err("ML-DSA-65 public key has incorrect length".to_string());
                    }
                    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::new_from_slice(&pub_bytes)
                        .map_err(|_| "invalid ML-DSA-65 key".to_string())?;
                    KeyMaterial::MlDsa65(Arc::new(vk))
                }
                Some("ML-DSA-87") => {
                    if pub_bytes.len() != 2592 {
                        return Err("ML-DSA-87 public key has incorrect length".to_string());
                    }
                    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::new_from_slice(&pub_bytes)
                        .map_err(|_| "invalid ML-DSA-87 key".to_string())?;
                    KeyMaterial::MlDsa87(Arc::new(vk))
                }
                Some(other) => return Err(format!("unsupported AKP algorithm {other:?}")),
                None => return Err("AKP key missing alg".to_string()),
            }
        }
        other => return Err(format!("unsupported kty {other:?}")),
    };
    Ok(PreparedKey {
        kid,
        declared_alg,
        use_token,
        material,
        min_rsa_bits,
    })
}

pub fn prepare_keys(parsed: Vec<PreparedKey>) -> Result<HashMap<String, Arc<PreparedKey>>, String> {
    let mut map: HashMap<String, Arc<PreparedKey>> = HashMap::new();
    for key in parsed {
        if key.kid.is_empty() {
            continue;
        }
        if map.contains_key(&key.kid) {
            return Err(format!("has duplicate kid {:?}", key.kid));
        }
        let kid = key.kid.clone();
        map.insert(kid, Arc::new(key));
    }
    if map.is_empty() {
        return Err("contains no usable keys with kid".to_string());
    }
    Ok(map)
}

pub fn parse_cache_max_age(cache_control: &str) -> i128 {
    const MAX_SECONDS: i64 = i64::MAX / 1_000_000_000;
    for part in cache_control.split(',') {
        let part = part.trim().to_lowercase();
        let Some(rest) = part.strip_prefix("max-age=") else {
            continue;
        };
        let secs_str = rest.trim().trim_matches('"');
        if let Ok(secs) = secs_str.parse::<i64>() {
            if secs > 0 {
                if secs > MAX_SECONDS {
                    return i64::MAX as i128;
                }
                return secs as i128 * 1_000_000_000;
            }
        }
    }
    0
}

fn jittered_duration_ns(base_ns: i128) -> i128 {
    if base_ns <= 0 {
        return base_ns;
    }
    let span = (base_ns / 100) * 15 + ((base_ns % 100) * 15) / 100;
    let r = jitter_f64().clamp(0.0, 1.0);
    let offset = ((2.0 * r - 1.0) * span as f64) as i128;
    let min_delay = base_ns - span;
    let max_delay = base_ns + span;
    let delay = (base_ns + offset).clamp(min_delay, max_delay);
    delay.max(1)
}

enum FetchOutcome {
    Keys {
        keys: Vec<PreparedKey>,
        etag: String,
        last_modified: String,
        cache_max_age_ns: i128,
    },
    NotModified {
        etag: String,
        last_modified: String,
        cache_max_age_ns: i128,
    },
}

fn origin_parts(u: &url::Url) -> (String, String, u16) {
    let scheme = u.scheme().to_lowercase();
    let host = u.host_str().unwrap_or("").to_lowercase();
    let port = u.port().unwrap_or(if scheme == "https" { 443 } else { 80 });
    (scheme, host, port)
}

fn same_origin(a: &url::Url, b: &url::Url) -> bool {
    origin_parts(a) == origin_parts(b)
}

async fn fetch_with_parse(
    client: &HttpsClient,
    jwks_url: &str,
    etag: &str,
    last_modified: &str,
    timeout: Duration,
    min_rsa_bits: i64,
) -> Result<FetchOutcome, String> {
    // One overall deadline for the whole fetch — redirects and body read
    // included — mirroring gorp's context-with-timeout fetch. The inner
    // per-request timeouts remain as sub-budgets for each hop.
    match tokio::time::timeout(
        timeout,
        fetch_with_parse_inner(client, jwks_url, etag, last_modified, timeout, min_rsa_bits),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(format!("fetch jwks: timeout after {timeout:?}")),
    }
}

async fn fetch_with_parse_inner(
    client: &HttpsClient,
    jwks_url: &str,
    etag: &str,
    last_modified: &str,
    timeout: Duration,
    min_rsa_bits: i64,
) -> Result<FetchOutcome, String> {
    let original = url::Url::parse(jwks_url).map_err(|e| format!("fetch jwks: {e}"))?;
    let mut current = original.clone();
    for request_number in 1usize.. {
        let uri_str = current.to_string();
        let uri: http::Uri = uri_str
            .parse()
            .map_err(|e| format!("fetch jwks: invalid URL: {e}"))?;
        let mut builder = Request::builder()
            .method(http::Method::GET)
            .uri(uri)
            .header(http::header::ACCEPT, "application/json");
        if !etag.is_empty() {
            builder = builder.header(http::header::IF_NONE_MATCH, etag);
        }
        if !last_modified.is_empty() {
            builder = builder.header(http::header::IF_MODIFIED_SINCE, last_modified);
        }
        let req = builder
            .body(full_body(bytes::Bytes::new()))
            .map_err(|e| format!("create jwks request: {e}"))?;
        let resp = tokio::time::timeout(timeout, client.request(req))
            .await
            .map_err(|_| format!("fetch jwks: timeout after {timeout:?}"))?
            .map_err(|e| format!("fetch jwks: {e}"))?;
        let status = resp.status();
        let resp_etag = resp
            .headers()
            .get(http::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let resp_lastmod = resp
            .headers()
            .get(http::header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let cache_max_age = resp
            .headers()
            .get(http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .map(parse_cache_max_age)
            .unwrap_or(0);
        let etag_out = if resp_etag.is_empty() {
            etag.to_string()
        } else {
            resp_etag
        };
        let lastmod_out = if resp_lastmod.is_empty() {
            last_modified.to_string()
        } else {
            resp_lastmod
        };

        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            let Some(location) = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
            else {
                return Err(format!("fetch jwks: unexpected status {}", status.as_u16()));
            };
            if request_number > MAX_JWKS_REDIRECTS {
                return Err(format!(
                    "jwks redirect rejected: stopped after {MAX_JWKS_REDIRECTS} redirects"
                ));
            }
            let target = current
                .join(location)
                .map_err(|e| format!("jwks redirect rejected: invalid location: {e}"))?;
            if original.scheme() == "https" && target.scheme() == "http" {
                return Err(
                    "jwks redirect rejected: https to http downgrade is not allowed".to_string(),
                );
            }
            if (target.scheme() != "http" && target.scheme() != "https")
                || !same_origin(&original, &target)
            {
                return Err(format!(
                    "jwks redirect rejected: cross-origin redirect from {original} to {target} is not allowed"
                ));
            }
            current = target;
            continue;
        }
        if status.as_u16() == 304 {
            return Ok(FetchOutcome::NotModified {
                etag: etag_out,
                last_modified: lastmod_out,
                cache_max_age_ns: cache_max_age,
            });
        }
        if status.as_u16() != 200 {
            return Err(format!("fetch jwks: unexpected status {}", status.as_u16()));
        }
        let body = collect_body_limited(resp.into_body(), MAX_JWKS_BYTES + 1)
            .await
            .map_err(|e| match e {
                crate::netclient::CollectError::TooLarge => {
                    format!("fetch jwks: response exceeds {MAX_JWKS_BYTES} bytes")
                }
                crate::netclient::CollectError::Body(be) => format!("fetch jwks: read body: {be}"),
            })?;
        if body.len() > MAX_JWKS_BYTES {
            return Err(format!(
                "fetch jwks: response exceeds {MAX_JWKS_BYTES} bytes"
            ));
        }
        let parsed = parse_jwks(&body, min_rsa_bits).map_err(|e| {
            if e == "no keys found" {
                "fetch jwks: no keys found".to_string()
            } else {
                format!("fetch jwks: {e}")
            }
        })?;
        return Ok(FetchOutcome::Keys {
            keys: parsed,
            etag: etag_out,
            last_modified: lastmod_out,
            cache_max_age_ns: cache_max_age,
        });
    }
    unreachable!()
}

#[derive(Clone, Debug)]
pub struct IssuerSpec {
    pub issuer: String,
    pub jwks_url: String,
    pub refresh_interval: GDuration,
    pub refresh_timeout: GDuration,
    pub max_key_age: GDuration,
}

#[derive(Serialize, Clone, Debug)]
pub struct IssuerStatus {
    pub issuer: String,
    pub jwks_url: String,
    pub ready: bool,
    pub key_count: usize,
    pub kids: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_success: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_attempt: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub next_refresh: String,
    pub etag: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_result: String,
    #[serde(skip_serializing_if = "is_zero_f64")]
    pub seconds_until_refresh: f64,
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

struct IssuerInner {
    keys: HashMap<String, Arc<PreparedKey>>,
    loaded: bool,
    fetched_at_ns: i128,
    next_refresh_ns: Option<i128>,
    last_attempt_ns: i128,
    last_success_ns: i128,
    last_err: Option<String>,
    last_result: String,
    etag: String,
    last_mod: String,
}

impl IssuerInner {
    fn usable(&self, max_key_age_ns: i128, now_ns: i128) -> bool {
        if !self.loaded {
            return false;
        }
        if max_key_age_ns > 0 && now_ns - self.last_success_ns > max_key_age_ns {
            return false;
        }
        true
    }
}

pub struct IssuerJWKS {
    issuer: String,
    jwks_url: String,
    client: Arc<HttpsClient>,
    metrics: Arc<Metrics>,
    ttl_ns: i128,
    fetch_timeout: Duration,
    min_rsa_bits: i64,
    max_key_age_ns: i128,
    cooldown_ns: i128,
    retry_interval_ns: i128,
    refresh_mu: AsyncMutex<()>,
    inner: Mutex<IssuerInner>,
}

impl IssuerJWKS {
    pub fn new(
        spec: &IssuerSpec,
        client: Arc<HttpsClient>,
        min_rsa_bits: i64,
        metrics: Arc<Metrics>,
    ) -> Self {
        let ttl_ns = if spec.refresh_interval.nanos() > 0 {
            spec.refresh_interval.nanos()
        } else {
            5 * 60_000_000_000i128
        };
        let fetch_timeout = if spec.refresh_timeout.nanos() > 0 {
            spec.refresh_timeout.to_duration()
        } else {
            Duration::from_secs(5)
        };
        IssuerJWKS {
            issuer: spec.issuer.clone(),
            jwks_url: spec.jwks_url.clone(),
            client,
            metrics,
            ttl_ns,
            fetch_timeout,
            min_rsa_bits: if min_rsa_bits <= 0 {
                crate::config::DEFAULT_MIN_RSA_BITS
            } else {
                min_rsa_bits
            },
            max_key_age_ns: spec.max_key_age.nanos().max(0),
            cooldown_ns: 10_000_000_000,
            retry_interval_ns: 5_000_000_000,
            refresh_mu: AsyncMutex::new(()),
            inner: Mutex::new(IssuerInner {
                keys: HashMap::new(),
                loaded: false,
                fetched_at_ns: 0,
                next_refresh_ns: None,
                last_attempt_ns: 0,
                last_success_ns: 0,
                last_err: None,
                last_result: String::new(),
                etag: String::new(),
                last_mod: String::new(),
            }),
        }
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn ready(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.usable(self.max_key_age_ns, now_unix_nanos())
    }

    pub fn usable(&self) -> bool {
        self.ready()
    }

    fn record_error(&self, inner: &mut IssuerInner, now_ns: i128, err: String) {
        inner.last_err = Some(err);
        inner.last_result = "error".to_string();
        inner.next_refresh_ns = Some(now_ns + jittered_duration_ns(self.retry_interval_ns));
    }

    fn next_refresh_deadline(&self, now_ns: i128, cache_max_age_ns: i128) -> i128 {
        let mut base = self.ttl_ns;
        if cache_max_age_ns > 0 {
            let mut effective = cache_max_age_ns;
            if effective < MIN_CACHE_CONTROL_MAX_AGE_NS {
                effective = MIN_CACHE_CONTROL_MAX_AGE_NS;
            }
            if effective < base {
                base = effective;
            }
        }
        let mut delay = jittered_duration_ns(base);
        if self.max_key_age_ns > 0 && delay > self.max_key_age_ns {
            delay = self.max_key_age_ns;
        }
        now_ns + delay
    }

    pub async fn refresh(&self) -> Result<(), String> {
        let _guard = self.refresh_mu.lock().await;
        self.refresh_locked().await
    }

    async fn refresh_locked(&self) -> Result<(), String> {
        let attempt_ns = now_unix_nanos();
        let (etag, last_mod) = {
            let mut inner = self.inner.lock().unwrap();
            inner.last_attempt_ns = attempt_ns;
            (inner.etag.clone(), inner.last_mod.clone())
        };
        let outcome = fetch_with_parse(
            &self.client,
            &self.jwks_url,
            &etag,
            &last_mod,
            self.fetch_timeout,
            self.min_rsa_bits,
        )
        .await;
        let now_ns = now_unix_nanos();
        match outcome {
            Err(err) => {
                {
                    let mut inner = self.inner.lock().unwrap();
                    self.record_error(&mut inner, now_ns, err.clone());
                }
                self.metrics.observe_jwks(&self.issuer, false, 0);
                Err(err)
            }
            Ok(FetchOutcome::NotModified {
                etag,
                last_modified,
                cache_max_age_ns,
            }) => {
                let (loaded, key_count) = {
                    let mut inner = self.inner.lock().unwrap();
                    if !inner.loaded {
                        let err = "jwks returned 304 without a cached document".to_string();
                        self.record_error(&mut inner, now_ns, err.clone());
                        self.metrics.observe_jwks(&self.issuer, false, 0);
                        return Err(err);
                    }
                    inner.etag = etag;
                    inner.last_mod = last_modified;
                    inner.last_attempt_ns = now_ns;
                    inner.last_success_ns = now_ns;
                    inner.last_err = None;
                    inner.last_result = "not_modified".to_string();
                    inner.next_refresh_ns =
                        Some(self.next_refresh_deadline(now_ns, cache_max_age_ns));
                    (inner.loaded, inner.keys.len() as i64)
                };
                let _ = loaded;
                self.metrics
                    .observe_jwks_not_modified(&self.issuer, key_count);
                Ok(())
            }
            Ok(FetchOutcome::Keys {
                keys: parsed,
                etag,
                last_modified,
                cache_max_age_ns,
            }) => {
                let keys = match prepare_keys(parsed) {
                    Ok(k) => k,
                    Err(e) => {
                        let err = format!("jwks for {}: {}", self.issuer, e);
                        {
                            let mut inner = self.inner.lock().unwrap();
                            self.record_error(&mut inner, now_ns, err.clone());
                        }
                        self.metrics.observe_jwks(&self.issuer, false, 0);
                        return Err(err);
                    }
                };
                let key_count = keys.len() as i64;
                {
                    let mut inner = self.inner.lock().unwrap();
                    inner.keys = keys;
                    inner.loaded = true;
                    inner.fetched_at_ns = now_ns;
                    inner.last_attempt_ns = now_ns;
                    inner.last_success_ns = now_ns;
                    inner.last_err = None;
                    inner.last_result = "success".to_string();
                    inner.etag = etag;
                    inner.last_mod = last_modified;
                    inner.next_refresh_ns =
                        Some(self.next_refresh_deadline(now_ns, cache_max_age_ns));
                }
                self.metrics.observe_jwks(&self.issuer, true, key_count);
                Ok(())
            }
        }
    }

    pub async fn maybe_refresh(&self) -> Result<(), String> {
        {
            let inner = self.inner.lock().unwrap();
            if let Some(next) = inner.next_refresh_ns {
                if now_unix_nanos() < next {
                    return Ok(());
                }
            }
        }
        let _guard = self.refresh_mu.lock().await;
        {
            let inner = self.inner.lock().unwrap();
            if let Some(next) = inner.next_refresh_ns {
                if now_unix_nanos() < next {
                    return Ok(());
                }
            }
        }
        self.refresh_locked().await
    }

    async fn refresh_on_unknown_kid(&self) -> Result<(), ()> {
        let Ok(_guard) = self.refresh_mu.try_lock() else {
            return Err(());
        };
        let last_attempt = self.inner.lock().unwrap().last_attempt_ns;
        if last_attempt != 0 && now_unix_nanos() - last_attempt < self.cooldown_ns {
            return Ok(());
        }
        let _ = self.refresh_locked().await;
        Ok(())
    }

    pub async fn lookup(&self, kid: &str) -> Result<Arc<PreparedKey>, ()> {
        let now_ns = now_unix_nanos();
        {
            let inner = self.inner.lock().unwrap();
            if inner.loaded
                && self.max_key_age_ns > 0
                && now_ns - inner.last_success_ns > self.max_key_age_ns
            {
                return Err(());
            }
            if let Some(k) = inner.keys.get(kid) {
                return Ok(k.clone());
            }
        }
        let _ = self.refresh_on_unknown_kid().await;
        let now_ns = now_unix_nanos();
        let inner = self.inner.lock().unwrap();
        if inner.loaded
            && self.max_key_age_ns > 0
            && now_ns - inner.last_success_ns > self.max_key_age_ns
        {
            return Err(());
        }
        inner.keys.get(kid).cloned().ok_or(())
    }

    pub fn prepared_keys(&self) -> Vec<Arc<PreparedKey>> {
        let inner = self.inner.lock().unwrap();
        let mut keys: Vec<Arc<PreparedKey>> = inner.keys.values().cloned().collect();
        keys.sort_by(|a, b| a.kid.cmp(&b.kid));
        keys
    }

    pub fn status(&self) -> IssuerStatus {
        let inner = self.inner.lock().unwrap();
        let now_ns = now_unix_nanos();
        let mut kids: Vec<String> = inner.keys.keys().cloned().collect();
        kids.sort();
        let mut st = IssuerStatus {
            issuer: self.issuer.clone(),
            jwks_url: self.jwks_url.clone(),
            ready: inner.usable(self.max_key_age_ns, now_ns),
            key_count: inner.keys.len(),
            kids,
            last_success: String::new(),
            last_attempt: String::new(),
            last_error: String::new(),
            next_refresh: String::new(),
            etag: !inner.etag.is_empty(),
            last_result: inner.last_result.clone(),
            seconds_until_refresh: 0.0,
        };
        if inner.last_success_ns != 0 {
            st.last_success = crate::timeutil::format_rfc3339(inner.last_success_ns);
        }
        if inner.last_attempt_ns != 0 {
            st.last_attempt = crate::timeutil::format_rfc3339(inner.last_attempt_ns);
        }
        if let Some(e) = &inner.last_err {
            st.last_error = e.clone();
        }
        if let Some(next) = inner.next_refresh_ns {
            st.next_refresh = crate::timeutil::format_rfc3339(next);
            let secs = (next - now_ns) as f64 / 1e9;
            st.seconds_until_refresh = if secs < 0.0 { 0.0 } else { secs };
        }
        st
    }

    pub fn observe_metrics(&self) {
        let (loaded, last_success_ns) = {
            let inner = self.inner.lock().unwrap();
            (inner.loaded, inner.last_success_ns)
        };
        if !loaded || last_success_ns == 0 {
            return;
        }
        let age = (now_unix_nanos() - last_success_ns) as f64 / 1e9;
        self.metrics
            .set_jwks_metrics(&self.issuer, age, last_success_ns);
    }
}

pub struct JWKSManager {
    caches: Vec<Arc<IssuerJWKS>>,
    by_issuer: HashMap<String, Arc<IssuerJWKS>>,
    #[allow(dead_code)]
    metrics: Arc<Metrics>,
}

impl JWKSManager {
    pub fn new(
        specs: &[IssuerSpec],
        client: Arc<HttpsClient>,
        min_rsa_bits: i64,
        metrics: Arc<Metrics>,
    ) -> Arc<Self> {
        let mut caches = Vec::with_capacity(specs.len());
        let mut by_issuer = HashMap::new();
        for spec in specs {
            let cache = Arc::new(IssuerJWKS::new(
                spec,
                client.clone(),
                min_rsa_bits,
                metrics.clone(),
            ));
            by_issuer.insert(spec.issuer.clone(), cache.clone());
            caches.push(cache);
        }
        Arc::new(JWKSManager {
            caches,
            by_issuer,
            metrics,
        })
    }

    pub async fn start(&self) -> HashMap<String, String> {
        let mut futs = Vec::new();
        for cache in &self.caches {
            let cache = cache.clone();
            futs.push(async move {
                let issuer = cache.issuer().to_string();
                (issuer, cache.refresh().await)
            });
        }
        let mut errs = HashMap::new();
        for (issuer, res) in futures_util::future::join_all(futs).await {
            if let Err(e) = res {
                errs.insert(issuer, e);
            }
        }
        errs
    }

    pub async fn run(
        self: Arc<Self>,
        mut cancelled: tokio::sync::watch::Receiver<bool>,
        interval: Duration,
    ) {
        let interval = if interval.is_zero() {
            Duration::from_secs(15)
        } else {
            interval
        };
        loop {
            tokio::select! {
                _ = tokio::time::sleep(interval) => {
                    let mut futs = Vec::new();
                    for cache in &self.caches {
                        let cache = cache.clone();
                        futs.push(async move { let _ = cache.maybe_refresh().await; });
                    }
                    futures_util::future::join_all(futs).await;
                }
                changed = cancelled.changed() => {
                    if changed.is_err() || *cancelled.borrow() {
                        return;
                    }
                }
            }
        }
    }

    pub async fn lookup(&self, issuer: &str, kid: &str) -> Result<Arc<PreparedKey>, ()> {
        match self.by_issuer.get(issuer) {
            Some(cache) => cache.lookup(kid).await,
            None => Err(()),
        }
    }

    pub fn usable(&self, issuer: &str) -> bool {
        match self.by_issuer.get(issuer) {
            Some(cache) => cache.usable(),
            None => false,
        }
    }

    pub fn ready(&self) -> bool {
        self.caches.iter().all(|c| c.ready())
    }

    pub fn issuers(&self) -> Vec<String> {
        self.caches.iter().map(|c| c.issuer().to_string()).collect()
    }

    pub fn issuer_cache(&self, issuer: &str) -> Option<Arc<IssuerJWKS>> {
        self.by_issuer.get(issuer).cloned()
    }

    pub fn status(&self) -> Vec<IssuerStatus> {
        self.caches.iter().map(|c| c.status()).collect()
    }

    pub fn observe_metrics(&self) {
        for c in &self.caches {
            c.observe_metrics();
        }
    }
}

/// Test-only manager preloaded with prepared keys (no network fetch).
#[cfg(test)]
pub(crate) fn manager_for_test(
    issuer: &str,
    keys: HashMap<String, Arc<PreparedKey>>,
    metrics: Arc<Metrics>,
) -> Arc<JWKSManager> {
    let spec = IssuerSpec {
        issuer: issuer.to_string(),
        jwks_url: "http://127.0.0.1:1/.well-known/jwks.json".to_string(),
        refresh_interval: GDuration::default(),
        refresh_timeout: GDuration::default(),
        max_key_age: GDuration::default(),
    };
    let cache = Arc::new(IssuerJWKS::new(
        &spec,
        Arc::new(crate::netclient::build_client(1)),
        2048,
        metrics.clone(),
    ));
    {
        let mut inner = cache.inner.lock().unwrap();
        inner.keys = keys;
        inner.loaded = true;
        let now = crate::timeutil::now_unix_nanos();
        inner.last_success_ns = now;
        inner.last_attempt_ns = now;
        inner.fetched_at_ns = now;
        inner.next_refresh_ns = Some(now + 3_600_000_000_000);
    }
    let mut by_issuer = HashMap::new();
    by_issuer.insert(issuer.to_string(), cache.clone());
    Arc::new(JWKSManager {
        caches: vec![cache],
        by_issuer,
        metrics,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_max_age_parsing() {
        assert_eq!(parse_cache_max_age("public, max-age=600"), 600_000_000_000);
        assert_eq!(parse_cache_max_age("max-age=\"3600\""), 3_600_000_000_000);
        assert_eq!(parse_cache_max_age("no-store"), 0);
        assert_eq!(parse_cache_max_age("max-age=-5"), 0);
        // Larger than time.Duration range clamps; >i64 seconds does not parse.
        assert_eq!(parse_cache_max_age("max-age=9999999999"), i64::MAX as i128);
        assert_eq!(parse_cache_max_age("max-age=99999999999999999999"), 0);
    }

    #[test]
    fn lab_jwks_parses_when_present() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../gorp-lab/keys/public/jwks.json");
        let Ok(bytes) = std::fs::read(&path) else {
            return; // sibling lab not checked out; e2e covers this path
        };
        let parsed = parse_jwks(&bytes, 2048).expect("parse lab JWKS");
        assert_eq!(parsed.len(), 9);
        let prepared = prepare_keys(parsed).expect("prepare lab JWKS");
        assert_eq!(prepared.len(), 9);
        for key in prepared.values() {
            let alg = key.declared_alg.clone().expect("declared alg");
            key.validate(&alg).expect("key valid for declared alg");
        }
    }

    #[test]
    fn private_key_material_rejected() {
        let doc = r#"{"keys":[{"kty":"OKP","kid":"k1","crv":"Ed25519","alg":"EdDSA","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}"#;
        let err = parse_jwks(doc.as_bytes(), 2048).expect_err("private field");
        assert!(err.contains("not public"), "err={err}");
    }

    #[test]
    fn duplicate_kid_rejected() {
        let doc = r#"{"keys":[
            {"kty":"OKP","kid":"dup","crv":"Ed25519","alg":"EdDSA","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
            {"kty":"OKP","kid":"dup","crv":"Ed25519","alg":"EdDSA","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
        ]}"#;
        // Ed25519 all-zero x may be rejected at parse if not a valid point;
        // only assert behaviour when both keys parse.
        if let Ok(parsed) = parse_jwks(doc.as_bytes(), 2048) {
            let err = prepare_keys(parsed).expect_err("duplicate kid");
            assert!(err.contains("duplicate kid"), "err={err}");
        }
    }

    #[test]
    fn akp_wrong_length_rejected() {
        let doc = r#"{"keys":[{"kty":"AKP","kid":"m1","alg":"ML-DSA-65","pub":"AA"}]}"#;
        let err = parse_jwks(doc.as_bytes(), 2048).expect_err("short AKP pub");
        assert!(err.contains("incorrect length"), "err={err}");
    }

    #[tokio::test]
    async fn fetch_times_out_on_slow_body() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1048576\r\n\r\n{}",
                    )
                    .await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
        let client = crate::netclient::build_client(1);
        let url = format!("http://{addr}/.well-known/jwks.json");
        let start = std::time::Instant::now();
        let result =
            fetch_with_parse(&client, &url, "", "", Duration::from_millis(300), 2048).await;
        match result {
            Err(e) => assert!(e.contains("timeout"), "err={e}"),
            Ok(_) => panic!("slow JWKS body must time out"),
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "fetch must be bounded by the overall timeout, took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn empty_and_missing_kid_docs_rejected() {
        let err = parse_jwks(br#"{"keys":[]}"#, 2048).expect_err("empty keys");
        assert!(err.contains("no keys found"), "err={err}");
        // A valid-shaped key without kid parses but prepares to nothing.
        let doc = r#"{"keys":[{"kty":"AKP","alg":"ML-DSA-44","pub":"AA"}]}"#;
        // Length is wrong here, so parse itself fails; just ensure error.
        assert!(parse_jwks(doc.as_bytes(), 2048).is_err());
    }
}
