use crate::auth::Identity;
use crate::config::GDuration;
use crate::locks::LockExt;
use crate::metrics::Metrics;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, Serialize)]
pub struct VerifiedCacheStats {
    pub enabled: bool,
    pub entries: i64,
    pub bytes: i64,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub max_entries: i64,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub max_bytes: i64,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub expirations: u64,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedCacheKey {
    pub hash: [u8; 32],
    pub issuer: String,
    pub generation: [u8; 32],
}

struct Node {
    key: VerifiedCacheKey,
    identity: Identity,
    expires_at_ns: i128,
    valid_from_ns: Option<i128>,
    size: i64,
    prev: Option<usize>,
    next: Option<usize>,
}

struct Inner {
    map: HashMap<VerifiedCacheKey, usize>,
    nodes: Vec<Option<Node>>,
    free: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    bytes: i64,
    hits: u64,
    misses: u64,
    evictions: u64,
    expirations: u64,
}

impl Inner {
    fn new() -> Self {
        Inner {
            map: HashMap::new(),
            nodes: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
            bytes: 0,
            hits: 0,
            misses: 0,
            evictions: 0,
            expirations: 0,
        }
    }

    fn detach(&mut self, idx: usize) {
        let (prev, next) = {
            let node = self.nodes[idx].as_ref().unwrap();
            (node.prev, node.next)
        };
        if let Some(p) = prev {
            self.nodes[p].as_mut().unwrap().next = next;
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            self.nodes[n].as_mut().unwrap().prev = prev;
        } else {
            self.tail = prev;
        }
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        {
            let node = self.nodes[idx].as_mut().unwrap();
            node.prev = None;
            node.next = old_head;
        }
        if let Some(h) = old_head {
            self.nodes[h].as_mut().unwrap().prev = Some(idx);
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn move_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.detach(idx);
        self.push_front(idx);
    }

    fn remove_idx(&mut self, idx: usize) {
        self.detach(idx);
        let node = self.nodes[idx].take().unwrap();
        self.bytes -= node.size;
        if self.bytes < 0 {
            self.bytes = 0;
        }
        self.map.remove(&node.key);
        self.free.push(idx);
    }

    fn alloc(&mut self, node: Node) -> usize {
        if let Some(idx) = self.free.pop() {
            self.nodes[idx] = Some(node);
            idx
        } else {
            self.nodes.push(Some(node));
            self.nodes.len() - 1
        }
    }
}

pub struct VerifiedTokenCache {
    generation: [u8; 32],
    max_entries: i64,
    max_bytes: i64,
    ttl: GDuration,
    metrics: Arc<Metrics>,
    inner: Mutex<Inner>,
}

impl VerifiedTokenCache {
    pub fn new(
        cfg: &crate::config::VerifiedCacheConfig,
        generation: [u8; 32],
        metrics: Arc<Metrics>,
    ) -> Self {
        VerifiedTokenCache {
            generation,
            max_entries: cfg.effective_max_entries(),
            max_bytes: cfg.effective_max_bytes(),
            ttl: cfg.effective_ttl(),
            metrics,
            inner: Mutex::new(Inner::new()),
        }
    }

    pub fn ttl(&self) -> GDuration {
        self.ttl
    }

    pub fn key_for(&self, token: &str, issuer: &str) -> VerifiedCacheKey {
        VerifiedCacheKey {
            hash: Sha256::digest(token.as_bytes()).into(),
            issuer: issuer.to_string(),
            generation: self.generation,
        }
    }

    pub fn get(&self, key: &VerifiedCacheKey, now_ns: i128) -> Option<Identity> {
        let mut inner = self.inner.lock_recover();
        let idx = match inner.map.get(key) {
            Some(&i) => i,
            None => {
                inner.misses += 1;
                self.metrics.inc_verified_cache_miss(&key.issuer);
                return None;
            }
        };
        let expired = {
            let node = inner.nodes[idx].as_ref().unwrap();
            (node.valid_from_ns.is_some_and(|vf| now_ns < vf)) || now_ns >= node.expires_at_ns
        };
        if expired {
            inner.remove_idx(idx);
            inner.expirations += 1;
            inner.misses += 1;
            self.metrics.inc_verified_cache_miss(&key.issuer);
            self.metrics
                .set_verified_cache_size(inner.map.len() as i64, inner.bytes);
            return None;
        }
        inner.hits += 1;
        self.metrics.inc_verified_cache_hit(&key.issuer);
        inner.move_front(idx);
        Some(inner.nodes[idx].as_ref().unwrap().identity.clone())
    }

    pub fn put(&self, key: VerifiedCacheKey, identity: &Identity, expires_at_ns: i128) {
        let size = estimate_identity_size(identity);
        if size > self.max_bytes {
            return;
        }
        let mut inner = self.inner.lock_recover();
        if let Some(&idx) = inner.map.get(&key) {
            let old_size = inner.nodes[idx].as_ref().unwrap().size;
            inner.bytes -= old_size;
            {
                let node = inner.nodes[idx].as_mut().unwrap();
                node.identity = identity.clone();
                node.expires_at_ns = expires_at_ns;
                node.valid_from_ns = identity.valid_from_ns;
                node.size = size;
            }
            inner.bytes += size;
            inner.move_front(idx);
        } else {
            let idx = inner.alloc(Node {
                key: key.clone(),
                identity: identity.clone(),
                expires_at_ns,
                valid_from_ns: identity.valid_from_ns,
                size,
                prev: None,
                next: None,
            });
            inner.map.insert(key, idx);
            inner.push_front(idx);
            inner.bytes += size;
        }
        while (inner.map.len() as i64) > self.max_entries || inner.bytes > self.max_bytes {
            let Some(back) = inner.tail else { break };
            let evicted_issuer = inner.nodes[back].as_ref().unwrap().key.issuer.clone();
            inner.remove_idx(back);
            inner.evictions += 1;
            self.metrics.inc_verified_cache_eviction(&evicted_issuer);
        }
        self.metrics
            .set_verified_cache_size(inner.map.len() as i64, inner.bytes);
    }

    pub fn record_miss(&self, issuer: &str) {
        let mut inner = self.inner.lock_recover();
        inner.misses += 1;
        self.metrics.inc_verified_cache_miss(issuer);
    }

    pub fn stats(&self) -> VerifiedCacheStats {
        let inner = self.inner.lock_recover();
        VerifiedCacheStats {
            enabled: true,
            entries: inner.map.len() as i64,
            bytes: inner.bytes,
            max_entries: self.max_entries,
            max_bytes: self.max_bytes,
            hits: inner.hits,
            misses: inner.misses,
            evictions: inner.evictions,
            expirations: inner.expirations,
        }
    }
}

fn estimate_identity_size(id: &Identity) -> i64 {
    let mut size: i64 = 512;
    size += (id.subject.len()
        + id.issuer.len()
        + id.client_id.len()
        + id.algorithm.len()
        + id.key_id.len()) as i64;
    for s in &id.audiences {
        size += s.len() as i64 + 16;
    }
    for s in &id.scopes {
        size += s.len() as i64 + 16;
    }
    for (h, v) in &id.extra_headers {
        size += (h.len() + v.len()) as i64 + 32;
    }
    size
}
