use crate::config::{is_supported_alg, Config, GDuration, SUPPORTED_ALGS};
use crate::jwks::{JWKSManager, KeyMaterial, PreparedKey};
use crate::metrics::Metrics;
use crate::timeutil::now_unix_nanos;
use crate::verified_cache::{VerifiedCacheKey, VerifiedTokenCache};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

pub const REASON_MISSING_TOKEN: &str = "missing_token";
pub const REASON_TOKEN_TOO_LARGE: &str = "token_too_large";
pub const REASON_INVALID_TOKEN: &str = "invalid_token";
pub const REASON_UNKNOWN_ISSUER: &str = "unknown_issuer";
pub const REASON_WRONG_ISSUER: &str = "wrong_issuer";
pub const REASON_UNSUPPORTED_ALG: &str = "unsupported_alg";
pub const REASON_UNKNOWN_KID: &str = "unknown_kid";
pub const REASON_KEY_ALGORITHM_MISMATCH: &str = "key_algorithm_mismatch";
pub const REASON_WEAK_KEY: &str = "weak_key";
pub const REASON_BAD_SIGNATURE: &str = "bad_signature";
pub const REASON_EXPIRED: &str = "expired";
pub const REASON_NOT_YET_VALID: &str = "not_yet_valid";
pub const REASON_WRONG_AUDIENCE: &str = "wrong_audience";
pub const REASON_TOKEN_TOO_LONG_LIVED: &str = "token_too_long_lived";
pub const REASON_INVALID_CLAIMS: &str = "invalid_claims";
pub const REASON_INSUFFICIENT_SCOPE: &str = "insufficient_scope";
pub const REASON_ISSUER_NOT_ALLOWED: &str = "issuer_not_allowed";
pub const REASON_AUDIENCE_NOT_ALLOWED: &str = "audience_not_allowed";
pub const REASON_OVERLOADED: &str = "overloaded";

#[derive(Clone, Debug)]
pub struct AuthError {
    pub status: u16,
    pub reason: String,
    pub message: String,
    pub algorithm: String,
}

impl AuthError {
    pub fn new(status: u16, reason: &str, message: &str) -> Self {
        AuthError {
            status,
            reason: reason.to_string(),
            message: message.to_string(),
            algorithm: String::new(),
        }
    }
    pub fn unauthorized(reason: &str, message: &str) -> Self {
        AuthError::new(401, reason, message)
    }
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if !self.message.is_empty() {
            write!(f, "{}", self.message)
        } else {
            write!(f, "{}", self.reason)
        }
    }
}

impl std::error::Error for AuthError {}

pub fn auth_error(reason: &str, message: &str) -> AuthError {
    AuthError::unauthorized(reason, message)
}

#[derive(Clone, Debug)]
pub struct Identity {
    pub subject: String,
    pub issuer: String,
    pub client_id: String,
    pub audiences: Vec<String>,
    pub scopes: Vec<String>,
    pub token_expiry_ns: i128,
    pub algorithm: String,
    pub key_id: String,
    pub extra_headers: BTreeMap<String, String>,
    pub valid_from_ns: Option<i128>,
}

impl Identity {
    pub fn has_scopes(&self, required: &[String]) -> bool {
        if required.is_empty() {
            return true;
        }
        let have: HashSet<&str> = self.scopes.iter().map(|s| s.as_str()).collect();
        required.iter().all(|r| have.contains(r.as_str()))
    }
}

fn has_control(s: &str) -> bool {
    s.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f)
}

fn numeric_date_ns(v: f64) -> Option<i128> {
    if v.is_nan() || v.is_infinite() {
        return None;
    }
    let sec = v.floor();
    // Reject magnitudes whose nanosecond value cannot be represented before
    // casting (float-to-int casts saturate, and the multiply below would
    // then overflow: a debug panic or a wrapped value in release).
    const MAX_SECS: f64 = (i128::MAX / 4) as f64 / 1e9;
    if sec.abs() > MAX_SECS {
        return None;
    }
    let mut sec_i = sec as i128;
    let mut nsec = ((v - sec) * 1e9).round() as i64;
    if nsec >= 1_000_000_000 {
        sec_i += 1;
        nsec -= 1_000_000_000;
    }
    sec_i.checked_mul(1_000_000_000)?.checked_add(nsec as i128)
}

struct TypedClaims {
    issuer: String,
    subject: String,
    expiry: Option<f64>,
    not_before: Option<f64>,
    issued_at: Option<f64>,
    client_id: String,
    azp: String,
    audience_raw: Option<Value>,
    scope_raw: Option<Value>,
}

fn typed_claims(value: &Value) -> Result<TypedClaims, AuthError> {
    let invalid = || {
        auth_error(
            REASON_INVALID_CLAIMS,
            "token payload is not valid JSON claims",
        )
    };
    if value.is_null() {
        // Go unmarshals JSON null into a zero struct without error; the
        // issuer check then fails as wrong_issuer.
        return Ok(TypedClaims {
            issuer: String::new(),
            subject: String::new(),
            expiry: None,
            not_before: None,
            issued_at: None,
            client_id: String::new(),
            azp: String::new(),
            audience_raw: None,
            scope_raw: None,
        });
    }
    let obj = value.as_object().ok_or_else(invalid)?;
    let get_str = |name: &str| -> Result<String, AuthError> {
        match obj.get(name) {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::String(s)) => Ok(s.clone()),
            Some(_) => Err(invalid()),
        }
    };
    let get_num = |name: &str| -> Result<Option<f64>, AuthError> {
        match obj.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Number(n)) => n.as_f64().map(Some).ok_or_else(invalid),
            Some(_) => Err(invalid()),
        }
    };
    Ok(TypedClaims {
        issuer: get_str("iss")?,
        subject: get_str("sub")?,
        expiry: get_num("exp")?,
        not_before: get_num("nbf")?,
        issued_at: get_num("iat")?,
        client_id: get_str("client_id")?,
        azp: get_str("azp")?,
        audience_raw: obj.get("aud").cloned(),
        scope_raw: obj.get("scope").cloned(),
    })
}

fn parse_audiences(raw: Option<&Value>) -> Result<Vec<String>, AuthError> {
    let invalid = || {
        auth_error(
            REASON_INVALID_CLAIMS,
            "token audience is missing or invalid",
        )
    };
    match raw {
        Some(Value::String(s)) => {
            if s.is_empty() {
                Err(invalid())
            } else {
                Ok(vec![s.clone()])
            }
        }
        Some(Value::Array(items)) => {
            if items.is_empty() {
                return Err(invalid());
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::String(s) if !s.is_empty() => out.push(s.clone()),
                    _ => return Err(invalid()),
                }
            }
            Ok(out)
        }
        _ => Err(invalid()),
    }
}

fn append_scope_fields(out: &mut Vec<String>, s: &str) {
    let mut start: Option<usize> = None;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b' ' | b',' | b'\t' => {
                if let Some(st) = start.take() {
                    out.push(s[st..i].to_string());
                }
            }
            _ => {
                if start.is_none() {
                    start = Some(i);
                }
            }
        }
    }
    if let Some(st) = start {
        out.push(s[st..].to_string());
    }
}

fn dedupe_scopes(in_: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in in_ {
        let t = s.trim().to_string();
        if t.is_empty() || out.contains(&t) {
            continue;
        }
        out.push(t);
    }
    out
}

fn parse_scopes(raw: Option<&Value>) -> Result<Vec<String>, AuthError> {
    let invalid = || auth_error(REASON_INVALID_CLAIMS, "token scope is invalid");
    match raw {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) => {
            let mut fields = Vec::new();
            append_scope_fields(&mut fields, s);
            Ok(dedupe_scopes(fields))
        }
        Some(Value::Array(items)) => {
            let mut fields: Vec<String> = Vec::new();
            for item in items {
                match item {
                    Value::String(s) => append_scope_fields(&mut fields, s),
                    _ => return Err(invalid()),
                }
            }
            Ok(dedupe_scopes(fields))
        }
        _ => Err(invalid()),
    }
}

fn claim_value_to_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Array(items) => {
            let mut parts: Vec<String> = Vec::with_capacity(items.len());
            for item in items {
                parts.push(claim_value_to_string(item)?);
            }
            Some(parts.join(" "))
        }
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Null | Value::Object(_) => None,
    }
}

#[cfg(test)]
pub fn parse_and_validate_claims(
    payload: &[u8],
    expected_issuer: &str,
    allowed_audiences: &HashSet<String>,
    skew: GDuration,
    max_lifetime: GDuration,
    now_ns: i128,
    extra_claims: &BTreeMap<String, String>,
) -> Result<Identity, AuthError> {
    let value: Value = serde_json::from_slice(payload).map_err(|_| {
        auth_error(
            REASON_INVALID_CLAIMS,
            "token payload is not valid JSON claims",
        )
    })?;
    parse_and_validate_claims_value(
        &value,
        expected_issuer,
        allowed_audiences,
        skew,
        max_lifetime,
        now_ns,
        extra_claims,
    )
}

pub fn parse_and_validate_claims_value(
    value: &Value,
    expected_issuer: &str,
    allowed_audiences: &HashSet<String>,
    skew: GDuration,
    max_lifetime: GDuration,
    now_ns: i128,
    extra_claims: &BTreeMap<String, String>,
) -> Result<Identity, AuthError> {
    let raw = typed_claims(value)?;
    if raw.issuer != expected_issuer {
        return Err(auth_error(
            REASON_WRONG_ISSUER,
            "token issuer does not match configuration",
        ));
    }
    if raw.subject.trim().is_empty() || has_control(&raw.subject) {
        return Err(auth_error(
            REASON_INVALID_CLAIMS,
            "token subject is missing or invalid",
        ));
    }
    let Some(exp_f) = raw.expiry else {
        return Err(auth_error(REASON_INVALID_CLAIMS, "token expiry is missing"));
    };
    let Some(exp_ns) = numeric_date_ns(exp_f) else {
        return Err(auth_error(REASON_INVALID_CLAIMS, "token expiry is invalid"));
    };
    let skew_ns = skew.nanos();
    if now_ns > exp_ns + skew_ns {
        return Err(auth_error(REASON_EXPIRED, "token is expired"));
    }
    let mut valid_from: Option<i128> = None;
    if let Some(nbf_f) = raw.not_before {
        let Some(nbf_ns) = numeric_date_ns(nbf_f) else {
            return Err(auth_error(
                REASON_INVALID_CLAIMS,
                "token not-before is invalid",
            ));
        };
        if now_ns + skew_ns < nbf_ns {
            return Err(auth_error(REASON_NOT_YET_VALID, "token is not yet valid"));
        }
        let vf = nbf_ns - skew_ns;
        valid_from = Some(valid_from.map_or(vf, |cur| cur.max(vf)));
    }
    let mut issued_at_ns: Option<i128> = None;
    if let Some(iat_f) = raw.issued_at {
        let Some(iat_ns) = numeric_date_ns(iat_f) else {
            return Err(auth_error(
                REASON_INVALID_CLAIMS,
                "token issued-at is invalid",
            ));
        };
        if now_ns + skew_ns < iat_ns {
            return Err(auth_error(
                REASON_NOT_YET_VALID,
                "token issued-at is in the future",
            ));
        }
        issued_at_ns = Some(iat_ns);
        let vf = iat_ns - skew_ns;
        valid_from = Some(valid_from.map_or(vf, |cur| cur.max(vf)));
    }
    if max_lifetime.nanos() > 0 {
        let Some(iat_ns) = issued_at_ns else {
            return Err(auth_error(
                REASON_INVALID_CLAIMS,
                "token issued-at is required when max_lifetime is configured",
            ));
        };
        if exp_ns - iat_ns > max_lifetime.nanos() + skew_ns {
            return Err(auth_error(
                REASON_TOKEN_TOO_LONG_LIVED,
                "token lifetime exceeds the configured maximum",
            ));
        }
    }

    let audiences = parse_audiences(raw.audience_raw.as_ref())?;
    for aud in &audiences {
        if has_control(aud) {
            return Err(auth_error(
                REASON_INVALID_CLAIMS,
                "token audience contains invalid characters",
            ));
        }
    }
    if !audiences.iter().any(|a| allowed_audiences.contains(a)) {
        return Err(auth_error(
            REASON_WRONG_AUDIENCE,
            "token audience is not allowed",
        ));
    }

    let scopes = parse_scopes(raw.scope_raw.as_ref())?;
    for scope in &scopes {
        if has_control(scope) {
            return Err(auth_error(
                REASON_INVALID_CLAIMS,
                "token scope contains invalid characters",
            ));
        }
    }

    let client_id = if !raw.client_id.is_empty() {
        raw.client_id.clone()
    } else {
        raw.azp.clone()
    };
    if has_control(&client_id) {
        return Err(auth_error(
            REASON_INVALID_CLAIMS,
            "token client_id contains invalid characters",
        ));
    }

    let mut identity = Identity {
        subject: raw.subject.clone(),
        issuer: raw.issuer.clone(),
        client_id,
        audiences,
        scopes,
        token_expiry_ns: exp_ns,
        algorithm: String::new(),
        key_id: String::new(),
        extra_headers: BTreeMap::new(),
        valid_from_ns: valid_from,
    };

    if !extra_claims.is_empty() {
        let all = value.as_object().ok_or_else(|| {
            auth_error(
                REASON_INVALID_CLAIMS,
                "token payload is not valid JSON claims",
            )
        })?;
        for (header, claim) in extra_claims {
            let Some(claim_value) = all.get(claim) else {
                continue;
            };
            if claim_value.is_null() {
                continue;
            }
            let Some(value) = claim_value_to_string(claim_value) else {
                return Err(auth_error(
                    REASON_INVALID_CLAIMS,
                    "token extra claim is invalid",
                ));
            };
            if has_control(&value) {
                return Err(auth_error(
                    REASON_INVALID_CLAIMS,
                    "token extra claim is invalid",
                ));
            }
            if value.is_empty() {
                continue;
            }
            identity.extra_headers.insert(header.clone(), value);
        }
    }
    Ok(identity)
}

pub fn validate_key_for_alg(
    alg: &str,
    key: &PreparedKey,
    min_rsa_bits: i64,
) -> Result<(), AuthError> {
    let min_bits = if min_rsa_bits <= 0 {
        crate::config::DEFAULT_MIN_RSA_BITS
    } else {
        min_rsa_bits
    };
    match alg {
        "PS256" | "PS384" | "RS256" => match &key.material {
            KeyMaterial::Rsa { n_bits, .. } => {
                if (*n_bits as i64) < min_bits {
                    Err(auth_error(
                        REASON_WEAK_KEY,
                        &format!("RSA key is weaker than {min_bits} bits"),
                    ))
                } else {
                    Ok(())
                }
            }
            _ => Err(auth_error(
                REASON_INVALID_TOKEN,
                "key type does not match algorithm",
            )),
        },
        "ES256" => match &key.material {
            KeyMaterial::EcP256(_) => Ok(()),
            _ => Err(auth_error(
                REASON_INVALID_TOKEN,
                "key type or curve does not match ES256",
            )),
        },
        "ES384" => match &key.material {
            KeyMaterial::EcP384(_) => Ok(()),
            _ => Err(auth_error(
                REASON_INVALID_TOKEN,
                "key type or curve does not match ES384",
            )),
        },
        "ML-DSA-44" => match &key.material {
            KeyMaterial::MlDsa44(_) => Ok(()),
            _ => Err(auth_error(
                REASON_INVALID_TOKEN,
                "key type or parameters do not match ML-DSA-44",
            )),
        },
        "ML-DSA-65" => match &key.material {
            KeyMaterial::MlDsa65(_) => Ok(()),
            _ => Err(auth_error(
                REASON_INVALID_TOKEN,
                "key type or parameters do not match ML-DSA-65",
            )),
        },
        "ML-DSA-87" => match &key.material {
            KeyMaterial::MlDsa87(_) => Ok(()),
            _ => Err(auth_error(
                REASON_INVALID_TOKEN,
                "key type or parameters do not match ML-DSA-87",
            )),
        },
        "EdDSA" => match &key.material {
            KeyMaterial::Ed25519(_) => Ok(()),
            _ => Err(auth_error(
                REASON_INVALID_TOKEN,
                "key type does not match EdDSA",
            )),
        },
        _ => Err(auth_error(REASON_UNSUPPORTED_ALG, "unsupported algorithm")),
    }
}

pub fn verify_signature(
    alg: &str,
    key: &PreparedKey,
    signing_input: &str,
    signature: &[u8],
) -> bool {
    use rsa::pkcs1v15::Pkcs1v15Sign;
    use rsa::pss::Pss;
    match alg {
        "RS256" => {
            let KeyMaterial::Rsa { key, .. } = &key.material else {
                return false;
            };
            let digest = Sha256::digest(signing_input.as_bytes());
            key.verify(Pkcs1v15Sign::new::<Sha256>(), &digest, signature)
                .is_ok()
        }
        "PS256" => {
            let KeyMaterial::Rsa { key, .. } = &key.material else {
                return false;
            };
            let digest = Sha256::digest(signing_input.as_bytes());
            key.verify(Pss::new::<Sha256>(), &digest, signature).is_ok()
        }
        "PS384" => {
            let KeyMaterial::Rsa { key, .. } = &key.material else {
                return false;
            };
            let digest = Sha384::digest(signing_input.as_bytes());
            key.verify(Pss::new::<Sha384>(), &digest, signature).is_ok()
        }
        "ES256" => {
            use p256::ecdsa::signature::Verifier;
            let KeyMaterial::EcP256(vk) = &key.material else {
                return false;
            };
            if signature.len() != 64 {
                return false;
            }
            let Ok(sig) = p256::ecdsa::Signature::from_slice(signature) else {
                return false;
            };
            vk.verify(signing_input.as_bytes(), &sig).is_ok()
        }
        "ES384" => {
            use p384::ecdsa::signature::Verifier;
            let KeyMaterial::EcP384(vk) = &key.material else {
                return false;
            };
            if signature.len() != 96 {
                return false;
            }
            let Ok(sig) = p384::ecdsa::Signature::from_slice(signature) else {
                return false;
            };
            vk.verify(signing_input.as_bytes(), &sig).is_ok()
        }
        "EdDSA" => {
            use ed25519_dalek::Verifier as _;
            let KeyMaterial::Ed25519(vk) = &key.material else {
                return false;
            };
            let Ok(sig_bytes) = <[u8; 64]>::try_from(signature) else {
                return false;
            };
            let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
            vk.verify(signing_input.as_bytes(), &sig).is_ok()
        }
        "ML-DSA-44" => {
            let KeyMaterial::MlDsa44(vk) = &key.material else {
                return false;
            };
            let Ok(sig) = ml_dsa::Signature::<ml_dsa::MlDsa44>::try_from(signature) else {
                return false;
            };
            vk.verify_with_context(signing_input.as_bytes(), &[], &sig)
        }
        "ML-DSA-65" => {
            let KeyMaterial::MlDsa65(vk) = &key.material else {
                return false;
            };
            let Ok(sig) = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(signature) else {
                return false;
            };
            vk.verify_with_context(signing_input.as_bytes(), &[], &sig)
        }
        "ML-DSA-87" => {
            let KeyMaterial::MlDsa87(vk) = &key.material else {
                return false;
            };
            let Ok(sig) = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(signature) else {
                return false;
            };
            vk.verify_with_context(signing_input.as_bytes(), &[], &sig)
        }
        _ => false,
    }
}

pub fn canonical_base64url_segment(seg: &str) -> bool {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    for b in seg.bytes() {
        if val(b).is_none() {
            return false;
        }
    }
    if seg.is_empty() {
        return true;
    }
    let last = val(seg.as_bytes()[seg.len() - 1]).unwrap();
    match seg.len() % 4 {
        2 => last & 0x0f == 0,
        3 => last & 0x03 == 0,
        _ => true,
    }
}

fn decode_raw_url(seg: &str) -> Result<Vec<u8>, ()> {
    URL_SAFE_NO_PAD.decode(seg).map_err(|_| ())
}

#[derive(Debug)]
pub struct IssuerPolicy {
    pub issuer: String,
    pub audiences: HashSet<String>,
    pub allowed: HashSet<String>,
}

pub struct Verifier {
    jwks: Arc<JWKSManager>,
    metrics: Arc<Metrics>,
    policies: HashMap<String, IssuerPolicy>,
    skew: GDuration,
    max_lifetime: GDuration,
    max_size: i64,
    extra_claims: BTreeMap<String, String>,
    verified_cache: Option<Arc<VerifiedTokenCache>>,
}

impl Verifier {
    pub fn new(cfg: &Config, jwks: Arc<JWKSManager>, metrics: Arc<Metrics>) -> Arc<Self> {
        let mut global: HashSet<String> = HashSet::new();
        for alg in &cfg.token.algorithms {
            if is_supported_alg(alg) {
                global.insert(alg.clone());
            }
        }
        let mut policies: HashMap<String, IssuerPolicy> = HashMap::new();
        for iss in &cfg.issuers {
            let mut effective: HashSet<String> = HashSet::new();
            for alg in &iss.algorithms {
                if global.contains(alg) && is_supported_alg(alg) {
                    effective.insert(alg.clone());
                }
            }
            let mut allowed: HashSet<String> = HashSet::new();
            for alg in SUPPORTED_ALGS {
                if effective.contains(alg) {
                    allowed.insert(alg.to_string());
                }
            }
            policies.insert(
                iss.issuer.clone(),
                IssuerPolicy {
                    issuer: iss.issuer.clone(),
                    audiences: iss.audiences.iter().cloned().collect(),
                    allowed,
                },
            );
        }
        let verified_cache = if cfg.token.verified_cache.enabled {
            let generation = policy_generation(cfg, &policies);
            Some(Arc::new(VerifiedTokenCache::new(
                &cfg.token.verified_cache,
                generation,
                metrics.clone(),
            )))
        } else {
            None
        };
        Arc::new(Verifier {
            jwks,
            metrics,
            policies,
            skew: cfg.token.clock_skew,
            max_lifetime: cfg.token.max_lifetime,
            max_size: cfg.token.max_size_bytes,
            extra_claims: cfg.headers.identity.extra_claims.clone(),
            verified_cache,
        })
    }

    pub fn verified_cache_stats(&self) -> crate::verified_cache::VerifiedCacheStats {
        match &self.verified_cache {
            Some(c) => c.stats(),
            None => crate::verified_cache::VerifiedCacheStats {
                enabled: false,
                entries: 0,
                bytes: 0,
                max_entries: 0,
                max_bytes: 0,
                hits: 0,
                misses: 0,
                evictions: 0,
                expirations: 0,
            },
        }
    }

    fn failure(&self, issuer: &str, alg: &str, reason: &str, message: &str) -> AuthError {
        self.metrics.inc_auth_failure(issuer, alg, reason);
        AuthError::unauthorized(reason, message)
    }

    pub async fn verify(&self, token: &str) -> Result<Identity, AuthError> {
        if token.is_empty() {
            return Err(self.failure("", "", REASON_INVALID_TOKEN, "token is empty"));
        }
        if token.len() as i64 > self.max_size {
            return Err(self.failure(
                "",
                "",
                REASON_TOKEN_TOO_LARGE,
                "token exceeds maximum allowed size",
            ));
        }
        let Some(dot1) = token.find('.') else {
            return Err(self.failure("", "", REASON_INVALID_TOKEN, "token is not a compact JWS"));
        };
        let rest = &token[dot1 + 1..];
        let Some(rel_dot2) = rest.find('.') else {
            return Err(self.failure("", "", REASON_INVALID_TOKEN, "token is not a compact JWS"));
        };
        let dot2 = dot1 + 1 + rel_dot2;
        if token[dot2 + 1..].contains('.') {
            return Err(self.failure("", "", REASON_INVALID_TOKEN, "token is not a compact JWS"));
        }

        let header_seg = &token[..dot1];
        let payload_seg = &token[dot1 + 1..dot2];
        let sig_seg = &token[dot2 + 1..];
        let signing_input = &token[..dot2];

        let header_bytes = match decode_raw_url(header_seg) {
            Ok(b) => b,
            Err(()) => {
                return Err(self.failure(
                    "",
                    "",
                    REASON_INVALID_TOKEN,
                    "token header is not valid base64url",
                ));
            }
        };
        // Parse header: alg (string, required), kid (string), crit/b64 presence.
        let (alg, kid, has_crit_or_b64) = match parse_header(&header_bytes) {
            Some(v) => v,
            None => {
                // Go reports the alg label when the header struct partially
                // decoded; we can still best-effort extract a string alg.
                let partial = best_effort_alg(&header_bytes);
                return Err(self.failure(
                    "",
                    &partial,
                    REASON_INVALID_TOKEN,
                    "token header is invalid",
                ));
            }
        };
        if alg.is_empty() {
            return Err(self.failure("", &alg, REASON_INVALID_TOKEN, "token header is invalid"));
        }

        let payload_bytes = match decode_raw_url(payload_seg) {
            Ok(b) => b,
            Err(()) => {
                return Err(self.failure(
                    "",
                    &alg,
                    REASON_INVALID_TOKEN,
                    "token payload is not valid base64url",
                ));
            }
        };
        // Parse the payload once: the unverified issuer selects the policy,
        // and the same parsed value is reused for claims validation.
        let payload_value: Value = match serde_json::from_slice(&payload_bytes) {
            Ok(v) => v,
            Err(_) => {
                return Err(self.failure(
                    "",
                    &alg,
                    REASON_INVALID_TOKEN,
                    "token payload has no issuer",
                ));
            }
        };
        let Some(unverified_issuer) = payload_value
            .get("iss")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
        else {
            return Err(self.failure(
                "",
                &alg,
                REASON_INVALID_TOKEN,
                "token payload has no issuer",
            ));
        };

        let Some(policy) = self.policies.get(&unverified_issuer) else {
            return Err(self.failure(
                "",
                &alg,
                REASON_UNKNOWN_ISSUER,
                "token issuer is not configured",
            ));
        };
        if !policy.allowed.contains(&alg) {
            return Err(self.failure(
                &policy.issuer,
                &alg,
                REASON_UNSUPPORTED_ALG,
                "token algorithm is not allowed for this issuer",
            ));
        }
        if has_crit_or_b64 {
            return Err(self.failure(
                &policy.issuer,
                &alg,
                REASON_INVALID_TOKEN,
                "unsupported crit/b64 header extension",
            ));
        }
        if !canonical_base64url_segment(header_seg)
            || !canonical_base64url_segment(payload_seg)
            || !canonical_base64url_segment(sig_seg)
        {
            return Err(self.failure(
                &policy.issuer,
                &alg,
                REASON_INVALID_TOKEN,
                "token segments are not canonically encoded",
            ));
        }

        let mut cache_key: Option<VerifiedCacheKey> = None;
        if let Some(cache) = &self.verified_cache {
            let key = cache.key_for(token, &policy.issuer);
            let now_ns = now_unix_nanos();
            if self.jwks.usable(&policy.issuer) {
                if let Some(mut cached) = cache.get(&key, now_ns) {
                    // Re-check the time window on a hit for backwards clocks:
                    // get() already refuses pre-validFrom entries; expiry is
                    // handled there too. Algorithm/kid are already in identity.
                    cached.algorithm = alg.clone();
                    return Ok(cached);
                }
            } else {
                cache.record_miss(&policy.issuer);
            }
            cache_key = Some(key);
        }

        if kid.is_empty() {
            return Err(self.failure(
                &policy.issuer,
                &alg,
                REASON_INVALID_TOKEN,
                "token key id is missing",
            ));
        }
        let signature = match decode_raw_url(sig_seg) {
            Ok(s) => s,
            Err(()) => {
                return Err(self.failure(
                    &policy.issuer,
                    &alg,
                    REASON_INVALID_TOKEN,
                    "token JWS is invalid",
                ));
            }
        };

        let prepared = match self.jwks.lookup(&policy.issuer, &kid).await {
            Ok(p) => p,
            Err(_) => {
                return Err(self.failure(
                    &policy.issuer,
                    &alg,
                    REASON_UNKNOWN_KID,
                    "token key id is unknown",
                ));
            }
        };
        if let Some(declared) = &prepared.declared_alg {
            if declared != &alg {
                return Err(self.failure(
                    &policy.issuer,
                    &alg,
                    REASON_KEY_ALGORITHM_MISMATCH,
                    "key algorithm does not match token algorithm",
                ));
            }
        }
        if let Some(u) = &prepared.use_token {
            if u != "sig" {
                return Err(self.failure(
                    &policy.issuer,
                    &alg,
                    REASON_INVALID_TOKEN,
                    "key is not a signing key",
                ));
            }
        }
        if let Err(key_err) = prepared.validate(&alg) {
            return Err(self.failure(&policy.issuer, &alg, &key_err.reason, &key_err.message));
        }

        if !verify_signature(&alg, &prepared, signing_input, &signature) {
            return Err(self.failure(
                &policy.issuer,
                &alg,
                REASON_BAD_SIGNATURE,
                "token signature verification failed",
            ));
        }

        let now_ns = now_unix_nanos();
        let mut identity = match parse_and_validate_claims_value(
            &payload_value,
            &policy.issuer,
            &policy.audiences,
            self.skew,
            self.max_lifetime,
            now_ns,
            &self.extra_claims,
        ) {
            Ok(id) => id,
            Err(mut claim_err) => {
                claim_err.algorithm = alg.clone();
                self.metrics
                    .inc_auth_failure(&policy.issuer, &alg, &claim_err.reason);
                return Err(claim_err);
            }
        };
        identity.algorithm = alg.clone();
        identity.key_id = kid.clone();

        if let (Some(cache), Some(key)) = (&self.verified_cache, &cache_key) {
            let mut deadline = now_ns + cache.ttl().nanos();
            let exp_deadline = identity.token_expiry_ns + self.skew.nanos();
            if exp_deadline < deadline {
                deadline = exp_deadline;
            }
            if deadline > now_ns {
                cache.put(key.clone(), &identity, deadline);
            }
        }
        Ok(identity)
    }
}

fn parse_header(bytes: &[u8]) -> Option<(String, String, bool)> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let obj = value.as_object()?;
    let alg = match obj.get("alg") {
        Some(Value::String(s)) => s.clone(),
        _ => return None,
    };
    let kid = match obj.get("kid") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(_) => return None,
    };
    let has_ext = obj.contains_key("crit") || obj.contains_key("b64");
    Some((alg, kid, has_ext))
}

fn best_effort_alg(bytes: &[u8]) -> String {
    if let Ok(v) = serde_json::from_slice::<Value>(bytes) {
        if let Some(s) = v.get("alg").and_then(|a| a.as_str()) {
            return s.to_string();
        }
    }
    String::new()
}

/// Fingerprint of the verification policy, mirroring gorp's layout:
/// length-prefixed fields in deterministic order.
pub fn policy_generation(cfg: &Config, policies: &HashMap<String, IssuerPolicy>) -> [u8; 32] {
    let mut h = Sha256::new();
    let w = |h: &mut Sha256, b: &[u8]| {
        h.update((b.len() as u64).to_be_bytes());
        h.update(b);
    };
    let w_int = |h: &mut Sha256, v: i64| w(h, &v.to_be_bytes());
    let w_dur = |h: &mut Sha256, v: i128| w(h, &(v as i64).to_be_bytes());
    w_int(&mut h, cfg.token.effective_min_rsa_bits());
    w_dur(&mut h, cfg.token.clock_skew.nanos());
    w_dur(&mut h, cfg.token.max_lifetime.nanos());
    w_int(&mut h, cfg.token.max_size_bytes);

    let mut issuers: Vec<&String> = policies.keys().collect();
    issuers.sort();
    for issuer in issuers {
        let policy = &policies[issuer];
        w(&mut h, b"issuer");
        w(&mut h, policy.issuer.as_bytes());
        let mut audiences: Vec<&String> = policy.audiences.iter().collect();
        audiences.sort();
        for aud in audiences {
            w(&mut h, b"aud");
            w(&mut h, aud.as_bytes());
        }
        for alg in SUPPORTED_ALGS {
            if policy.allowed.contains(alg) {
                w(&mut h, b"alg");
                w(&mut h, alg.as_bytes());
            }
        }
    }
    let mut headers: Vec<&String> = cfg.headers.identity.extra_claims.keys().collect();
    headers.sort();
    for header in headers {
        w(&mut h, b"extra");
        w(&mut h, header.as_bytes());
        w(&mut h, cfg.headers.identity.extra_claims[header].as_bytes());
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW_S: i64 = 1_700_000_000;

    fn run(
        payload: &Value,
        skew_s: i64,
        max_lifetime_s: i64,
        extra: &[(&str, &str)],
    ) -> Result<Identity, AuthError> {
        let bytes = serde_json::to_vec(payload).unwrap();
        let audiences: HashSet<String> = ["resource-api".to_string()].into_iter().collect();
        let extra_map: BTreeMap<String, String> = extra
            .iter()
            .map(|(h, c)| (h.to_string(), c.to_string()))
            .collect();
        parse_and_validate_claims(
            &bytes,
            "http://localhost:9001",
            &audiences,
            GDuration::seconds(skew_s),
            GDuration::seconds(max_lifetime_s),
            NOW_S as i128 * 1_000_000_000,
            &extra_map,
        )
    }

    fn valid_payload() -> Value {
        json!({
            "iss": "http://localhost:9001",
            "sub": "lochan",
            "aud": "resource-api",
            "exp": NOW_S + 900,
            "nbf": NOW_S - 60,
            "iat": NOW_S - 60,
            "scope": ["read", "write"],
            "client_id": "test-client"
        })
    }

    fn reason(err: &AuthError) -> &str {
        &err.reason
    }

    #[test]
    fn valid_and_scope_forms() {
        let id = run(&valid_payload(), 30, 0, &[]).unwrap();
        assert_eq!(id.subject, "lochan");
        assert_eq!(id.scopes, vec!["read", "write"]);

        // String scope: splits on space/comma/tab and dedupes.
        let mut p = valid_payload();
        p["scope"] = json!("read write read,write\tadmin");
        let id = run(&p, 30, 0, &[]).unwrap();
        assert_eq!(id.scopes, vec!["read", "write", "admin"]);

        // Array scope items are themselves split.
        let mut p = valid_payload();
        p["scope"] = json!(["read write", "admin"]);
        let id = run(&p, 30, 0, &[]).unwrap();
        assert_eq!(id.scopes, vec!["read", "write", "admin"]);

        // client_id falls back to azp.
        let mut p = valid_payload();
        p.as_object_mut().unwrap().remove("client_id");
        p["azp"] = json!("azp-client");
        let id = run(&p, 30, 0, &[]).unwrap();
        assert_eq!(id.client_id, "azp-client");

        // Array audience.
        let mut p = valid_payload();
        p["aud"] = json!(["other", "resource-api"]);
        assert!(run(&p, 30, 0, &[]).is_ok());
    }

    #[test]
    fn claim_failures() {
        let mut p = valid_payload();
        p["exp"] = json!(NOW_S - 100);
        assert_eq!(reason(&run(&p, 30, 0, &[]).unwrap_err()), "expired");

        // Within skew is accepted.
        let mut p = valid_payload();
        p["exp"] = json!(NOW_S - 10);
        assert!(run(&p, 30, 0, &[]).is_ok());

        let mut p = valid_payload();
        p["nbf"] = json!(NOW_S + 600);
        assert_eq!(reason(&run(&p, 30, 0, &[]).unwrap_err()), "not_yet_valid");

        let mut p = valid_payload();
        p["aud"] = json!("wrong");
        assert_eq!(reason(&run(&p, 30, 0, &[]).unwrap_err()), "wrong_audience");

        let mut p = valid_payload();
        p.as_object_mut().unwrap().remove("exp");
        assert_eq!(reason(&run(&p, 30, 0, &[]).unwrap_err()), "invalid_claims");

        let mut p = valid_payload();
        p["sub"] = json!(123);
        assert_eq!(reason(&run(&p, 30, 0, &[]).unwrap_err()), "invalid_claims");

        // Absurd numeric dates must be rejected, not overflow.
        let mut p = valid_payload();
        p["exp"] = json!(1e300);
        assert_eq!(reason(&run(&p, 30, 0, &[]).unwrap_err()), "invalid_claims");
        let mut p = valid_payload();
        p["nbf"] = json!(-1e300);
        assert_eq!(reason(&run(&p, 30, 0, &[]).unwrap_err()), "invalid_claims");

        let mut p = valid_payload();
        p["sub"] = json!("a\u{1}b");
        assert_eq!(reason(&run(&p, 30, 0, &[]).unwrap_err()), "invalid_claims");
    }

    #[test]
    fn max_lifetime_rules() {
        // exp - iat = 960s; cap 300s + skew 30s exceeded.
        assert_eq!(
            reason(&run(&valid_payload(), 30, 300, &[]).unwrap_err()),
            "token_too_long_lived"
        );
        assert!(run(&valid_payload(), 30, 3600, &[]).is_ok());

        let mut p = valid_payload();
        p.as_object_mut().unwrap().remove("iat");
        assert_eq!(
            reason(&run(&p, 30, 300, &[]).unwrap_err()),
            "invalid_claims"
        );
    }

    #[test]
    fn extra_claims_mapping() {
        let mut p = valid_payload();
        p["tenant_id"] = json!("acme");
        p["level"] = json!(42);
        p["ratio"] = json!(1.50);
        p["flag"] = json!(true);
        p["tags"] = json!(["a", "b"]);
        p["nested"] = json!([[1, 2], "x"]);
        p["nothing"] = Value::Null;
        let id = run(
            &p,
            30,
            0,
            &[
                ("X-Gorp-Tenant", "tenant_id"),
                ("X-Gorp-Level", "level"),
                ("X-Gorp-Ratio", "ratio"),
                ("X-Gorp-Flag", "flag"),
                ("X-Gorp-Tags", "tags"),
                ("X-Gorp-Nested", "nested"),
                ("X-Gorp-Nothing", "nothing"),
                ("X-Gorp-Missing", "nope"),
            ],
        )
        .unwrap();
        assert_eq!(
            id.extra_headers.get("X-Gorp-Tenant").map(|s| s.as_str()),
            Some("acme")
        );
        assert_eq!(
            id.extra_headers.get("X-Gorp-Level").map(|s| s.as_str()),
            Some("42")
        );
        assert_eq!(
            id.extra_headers.get("X-Gorp-Ratio").map(|s| s.as_str()),
            Some("1.5")
        );
        assert_eq!(
            id.extra_headers.get("X-Gorp-Flag").map(|s| s.as_str()),
            Some("true")
        );
        assert_eq!(
            id.extra_headers.get("X-Gorp-Tags").map(|s| s.as_str()),
            Some("a b")
        );
        assert_eq!(
            id.extra_headers.get("X-Gorp-Nested").map(|s| s.as_str()),
            Some("1 2 x")
        );
        assert!(!id.extra_headers.contains_key("X-Gorp-Nothing"));
        assert!(!id.extra_headers.contains_key("X-Gorp-Missing"));

        // Object-valued extra claim is invalid.
        let mut p = valid_payload();
        p["tenant_id"] = json!({"x": 1});
        assert_eq!(
            reason(&run(&p, 30, 0, &[("X-Gorp-Tenant", "tenant_id")]).unwrap_err()),
            "invalid_claims"
        );
    }

    #[tokio::test]
    async fn interop_vectors_from_jose_fixture() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/interop/vectors.json");
        let bytes = std::fs::read(&path).expect("read vendored interop vectors");
        let fx: Value = serde_json::from_slice(&bytes).expect("parse fixture");
        let issuer = fx["issuer"].as_str().unwrap().to_string();
        let audience = fx["audience"].as_str().unwrap().to_string();
        let jwks_bytes = serde_json::to_vec(&fx["jwks"]).unwrap();
        let parsed = crate::jwks::parse_jwks(&jwks_bytes, 2048).expect("parse fixture JWKS");
        let keys = crate::jwks::prepare_keys(parsed).expect("prepare fixture JWKS");
        assert_eq!(keys.len(), 9);

        let metrics = Metrics::new("test");
        let mgr = crate::jwks::manager_for_test(&issuer, keys, metrics.clone());
        let mut cfg = Config::default();
        cfg.token.algorithms = SUPPORTED_ALGS.iter().map(|s| s.to_string()).collect();
        // Tokens were minted around 2026-12-19 with exp in 2100; a wide skew
        // makes the vectors valid regardless of the test machine's clock.
        cfg.token.clock_skew = GDuration::seconds(400 * 86_400);
        cfg.token.max_size_bytes = 16384;
        cfg.issuers = vec![crate::config::IssuerConfig {
            issuer: issuer.clone(),
            jwks_url: "http://127.0.0.1:1/.well-known/jwks.json".to_string(),
            audiences: vec![audience.clone()],
            algorithms: SUPPORTED_ALGS.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }];
        let verifier = Verifier::new(&cfg, mgr, metrics);

        let vectors = fx["vectors"].as_array().expect("vectors array");
        assert_eq!(vectors.len(), 9);
        for v in vectors {
            let token = v["token"].as_str().unwrap();
            let id = verifier
                .verify(token)
                .await
                .unwrap_or_else(|e| panic!("valid {} vector must verify: {e:?}", v["algorithm"]));
            let expected = &v["expected"];
            assert_eq!(id.subject, expected["subject"].as_str().unwrap());
            assert_eq!(id.issuer, expected["issuer"].as_str().unwrap());
            assert_eq!(id.client_id, expected["client_id"].as_str().unwrap());
            assert_eq!(
                id.audiences,
                vec![expected["audience"].as_str().unwrap().to_string()]
            );
            let want_scopes: Vec<String> = expected["scopes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_str().unwrap().to_string())
                .collect();
            assert_eq!(id.scopes, want_scopes);
            assert_eq!(
                crate::timeutil::format_rfc3339(id.token_expiry_ns),
                expected["token_expiry"].as_str().unwrap()
            );
            assert_eq!(id.algorithm, v["algorithm"].as_str().unwrap());
            assert_eq!(id.key_id, v["kid"].as_str().unwrap());
        }

        let negatives = fx["negative_vectors"].as_array().expect("negative vectors");
        assert_eq!(negatives.len(), 8);
        for nv in negatives {
            let token = nv["token"].as_str().unwrap();
            let err = verifier
                .verify(token)
                .await
                .expect_err("negative vector must fail");
            assert_eq!(
                err.reason,
                nv["expected_reason"].as_str().unwrap(),
                "negative vector {}",
                nv["name"]
            );
        }
    }

    #[test]
    fn canonical_segments() {
        assert!(canonical_base64url_segment("QQ"));
        assert!(!canonical_base64url_segment("QR"));
        assert!(canonical_base64url_segment("QUI"));
        assert!(!canonical_base64url_segment("QUJ"));
        assert!(!canonical_base64url_segment("QQ=="));
        assert!(!canonical_base64url_segment("QQ\n"));
        assert!(canonical_base64url_segment(""));
        assert!(canonical_base64url_segment("QUJD"));
    }
}
