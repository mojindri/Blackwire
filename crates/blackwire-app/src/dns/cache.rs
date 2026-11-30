//! DNS resolution cache with per-entry TTL and LRU eviction.
//!
//! `DnsCache` stores resolved IP addresses keyed by domain name. Each entry
//! has an expiry timestamp. Stale entries are removed on lookup.
//!
//! Eviction policy: when the cache is at capacity, the **least recently used**
//! entry is evicted — matching xray's `app/dns/fakedns` which uses an LRU map
//! (`lru.New(poolSize)`) with the same eviction semantics.

use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use lru::LruCache;

/// A single cached DNS entry.
enum CacheEntry {
    /// A successful DNS result.
    Positive {
        /// The resolved IP addresses.
        ips: Vec<IpAddr>,
        /// When this entry expires.
        expires: Instant,
    },
    /// A short-lived failed DNS result.
    Negative {
        reason: String,
        /// When this entry expires.
        expires: Instant,
    },
}

impl CacheEntry {
    fn expires(&self) -> Instant {
        match self {
            CacheEntry::Positive { expires, .. } | CacheEntry::Negative { expires, .. } => *expires,
        }
    }
}

/// A thread-safe DNS cache with per-entry TTL and LRU eviction.
///
/// Internally uses a `Mutex<LruCache>` so that `get` can promote entries to
/// "most recently used" — something a shared reference cannot do.
pub struct DnsCache {
    inner: Mutex<LruCache<String, CacheEntry>>,
}

impl DnsCache {
    /// Create a new cache with the given maximum capacity.
    pub fn new(capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).expect("capacity >= 1");
        Self {
            inner: Mutex::new(LruCache::new(cap)),
        }
    }

    /// Look up successful addresses, preserving any cached negative result.
    pub fn get(&self, domain: &str) -> Option<Vec<IpAddr>> {
        self.get_result(domain)?.ok()
    }

    /// Return whether the domain has an unexpired negative cache entry.
    pub fn is_negative_cached(&self, domain: &str) -> bool {
        matches!(self.get_result(domain), Some(Err(_)))
    }

    /// Read a positive or negative result in one cache operation.
    pub(crate) fn get_result(&self, domain: &str) -> Option<Result<Vec<IpAddr>, String>> {
        let key = cache_key(domain);
        let mut cache = self.inner.lock().unwrap();
        if cache.peek(&key)?.expires() <= Instant::now() {
            cache.pop(&key);
            return None;
        }
        Some(match cache.get(&key)? {
            CacheEntry::Positive { ips, .. } => Ok(ips.clone()),
            CacheEntry::Negative { reason, .. } => Err(reason.clone()),
        })
    }

    /// Insert addresses with the supplied TTL; zero TTL invalidates any old entry.
    pub fn insert(&self, domain: &str, ips: Vec<IpAddr>, ttl_secs: u64) {
        self.insert_result(
            domain,
            Ok(ips),
            Instant::now() + Duration::from_secs(ttl_secs),
        );
    }

    /// Cache a negative DNS result for the supplied TTL in seconds.
    pub fn insert_negative(&self, domain: &str, ttl_secs: u64) {
        self.insert_result(
            domain,
            Err("negative cache".into()),
            Instant::now() + Duration::from_secs(ttl_secs),
        );
    }

    /// Store an absolute expiry so time spent resolving is never added to a TTL.
    pub(crate) fn insert_result(
        &self,
        domain: &str,
        result: Result<Vec<IpAddr>, String>,
        expires: Instant,
    ) {
        let key = cache_key(domain);
        let mut cache = self.inner.lock().unwrap();
        if expires <= Instant::now() {
            cache.pop(&key);
            return;
        }
        let entry = match result {
            Ok(ips) => CacheEntry::Positive { ips, expires },
            Err(reason) => CacheEntry::Negative { reason, expires },
        };
        cache.put(key, entry);
    }

    /// Remove all expired entries.
    ///
    /// Not required for correctness (TTL is checked on every `get`), but can
    /// be called periodically to reclaim memory from entries that were inserted
    /// but never read after their TTL elapsed.
    pub fn evict_expired(&self) {
        let now = Instant::now();
        let mut cache = self.inner.lock().unwrap();
        let expired: Vec<String> = cache
            .iter()
            .filter(|(_, v)| v.expires() <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired {
            cache.pop(key.as_str());
        }
    }

    /// Returns the number of entries currently stored (including not-yet-expired).
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }

    /// Returns `true` if the cache has no entries.
    pub fn is_empty(&self) -> bool {
        self.inner.lock().unwrap().is_empty()
    }
}

/// Canonical name shared by real caches, FakeIP mappings, and bypass matching.
pub(super) fn cache_key(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn miss_on_empty_cache() {
        let cache = DnsCache::new(100);
        assert!(cache.get("example.com").is_none());
    }

    #[test]
    fn hit_after_insert() {
        let cache = DnsCache::new(100);
        let ips = vec![ip(1, 1, 1, 1)];
        cache.insert("example.com", ips.clone(), 60);
        assert_eq!(cache.get("example.com").unwrap(), ips);
    }

    #[test]
    fn expired_entry_returns_none_and_is_removed() {
        let cache = DnsCache::new(100);
        let ips = vec![ip(8, 8, 8, 8)];
        cache.insert("old.example.com", ips, 0);
        std::thread::sleep(std::time::Duration::from_millis(1));
        assert!(cache.get("old.example.com").is_none());
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn negative_entry_is_reported_until_expiry() {
        let cache = DnsCache::new(100);
        cache.insert_negative("missing.example.com", 60);

        assert!(cache.is_negative_cached("missing.example.com"));
        assert!(cache.get("missing.example.com").is_none());
        assert!(cache.is_negative_cached("MISSING.EXAMPLE.COM."));
    }

    #[test]
    fn expired_negative_entry_is_removed() {
        let cache = DnsCache::new(100);
        cache.insert_negative("old-missing.example.com", 0);
        std::thread::sleep(std::time::Duration::from_millis(1));

        assert!(!cache.is_negative_cached("old-missing.example.com"));
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn evict_expired_removes_stale() {
        let cache = DnsCache::new(100);
        cache.insert("fresh.com", vec![ip(1, 2, 3, 4)], 3600);
        cache.insert("stale.com", vec![ip(5, 6, 7, 8)], 0);
        std::thread::sleep(std::time::Duration::from_millis(1));

        cache.evict_expired();

        assert!(cache.get("fresh.com").is_some());
        assert!(cache.get("stale.com").is_none());
    }

    #[test]
    fn overwrite_existing_entry() {
        let cache = DnsCache::new(100);
        cache.insert("example.com", vec![ip(1, 1, 1, 1)], 60);
        cache.insert("example.com", vec![ip(2, 2, 2, 2)], 60);
        assert_eq!(cache.get("example.com").unwrap(), vec![ip(2, 2, 2, 2)]);
    }

    #[test]
    fn canonical_keys_and_zero_ttl_replacement_do_not_leave_stale_results() {
        let cache = DnsCache::new(2);
        let ips = vec![ip(192, 0, 2, 42)];
        cache.insert("Example.COM.", ips.clone(), 60);
        assert_eq!(cache.get("example.com"), Some(ips));
        assert_eq!(cache.len(), 1);
        cache.insert_negative("EXAMPLE.COM", 0);
        assert!(cache.get("example.com").is_none());
        assert!(!cache.is_negative_cached("example.com"));
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn capacity_is_enforced_lru() {
        let cache = DnsCache::new(2);
        cache.insert("a.com", vec![ip(1, 0, 0, 1)], 60);
        cache.insert("b.com", vec![ip(1, 0, 0, 2)], 60);
        // Access a.com to make it MRU; b.com becomes LRU.
        assert!(cache.get("a.com").is_some());
        // Insert c.com — should evict b.com (LRU), not a.com.
        cache.insert("c.com", vec![ip(1, 0, 0, 3)], 60);
        assert!(cache.len() <= 2);
        assert!(cache.get("c.com").is_some());
        assert!(cache.get("a.com").is_some());
        assert!(cache.get("b.com").is_none()); // evicted
    }
}
