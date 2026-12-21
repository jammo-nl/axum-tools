//! Small in-memory rate limiter: so many times per key within a window.
//!
//! ```
//! use rate_limit::{client_key, Limit, RateLimiter};
//!
//! let limiter = RateLimiter::default();          // clones share the counters
//! let client = client_key("2001:db8:1:2:3:4:5:6");
//! assert!(limiter.allow(&format!("contact:{client}"), Limit::per_hour(5)));
//! ```
//!
//! - The counters are in the memory of the process: they start over after a restart, and with several instances the limit
//!   applies per instance.
//! - Fixed window: around the end of a window up to twice the limit can get through.
//! - The keys themselves are not kept, only a hash. So there are no addresses in memory.
#![forbid(unsafe_code)]

use std::{
    collections::{hash_map::RandomState, HashMap},
    hash::BuildHasher,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

/// How often something is allowed within a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    pub max: u32,
    pub window: Duration,
}

impl Limit {
    /// No limit.
    pub const NONE: Limit = Limit { max: u32::MAX, window: Duration::ZERO };

    pub const fn new(max: u32, window: Duration) -> Self {
        Self { max, window }
    }

    pub const fn per_minute(max: u32) -> Self {
        Self::per_minutes(max, 1)
    }

    pub const fn per_minutes(max: u32, minutes: u64) -> Self {
        Self::new(max, Duration::from_secs(minutes * 60))
    }

    pub const fn per_hour(max: u32) -> Self {
        Self::per_minutes(max, 60)
    }
}

/// What an attempt resulted in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    /// The first attempt above the limit: the moment to report it once.
    JustBlocked,
    Blocked,
}

impl Verdict {
    pub fn allowed(self) -> bool {
        self == Verdict::Allowed
    }
}

struct Count {
    n: u32,
    ends: Instant,
}

struct Shared {
    capacity: usize,
    hashers: (RandomState, RandomState),
    counts: Mutex<HashMap<u128, Count>>,
}

/// A clone shares the counters with the original.
#[derive(Clone)]
pub struct RateLimiter {
    shared: Arc<Shared>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::with_capacity(100_000)
    }
}

impl RateLimiter {
    /// At most this many keys at once. When full, expired counters go first, and then those that expire soonest.
    pub fn with_capacity(capacity: usize) -> Self {
        Self { shared: Arc::new(Shared { capacity: capacity.max(1), hashers: Default::default(), counts: Mutex::default() }) }
    }

    /// Counts an attempt for `key`; `false` = over the limit.
    pub fn allow(&self, key: &str, limit: Limit) -> bool {
        self.check(key, limit).allowed()
    }

    /// Several limits one after the other, stopping at the first that is used up: what comes after it is not counted. So put the
    /// limit per visitor first, then one visitor cannot fill the counter of somebody else (an account, an e-mail address).
    pub fn allow_all<K: AsRef<str>>(&self, limits: impl IntoIterator<Item = (K, Limit)>) -> bool {
        self.check_all(limits).allowed()
    }

    /// Like [`Self::allow`], but also tells whether this is the first refused attempt.
    pub fn check(&self, key: &str, limit: Limit) -> Verdict {
        self.check_at(key, limit, Instant::now())
    }

    /// Like [`Self::allow_all`], with the verdict of the limit that was used up.
    pub fn check_all<K: AsRef<str>>(&self, limits: impl IntoIterator<Item = (K, Limit)>) -> Verdict {
        limits.into_iter().map(|(key, limit)| self.check(key.as_ref(), limit)).find(|v| !v.allowed()).unwrap_or(Verdict::Allowed)
    }

    /// Starts the count for `key` over (after a successful login, for example).
    pub fn reset(&self, key: &str) {
        let key = self.hash(key);
        self.counts().remove(&key);
    }

    fn check_at(&self, key: &str, limit: Limit, now: Instant) -> Verdict {
        if limit.max == u32::MAX {
            return Verdict::Allowed;
        }
        let key = self.hash(key);
        let mut counts = self.counts();
        if counts.len() >= self.shared.capacity && !counts.contains_key(&key) {
            make_room(&mut counts, self.shared.capacity, now);
        }
        let count = counts.entry(key).or_insert(Count { n: 0, ends: now + limit.window });
        if now >= count.ends {
            *count = Count { n: 0, ends: now + limit.window };
        }
        count.n = count.n.saturating_add(1);
        match count.n {
            n if n <= limit.max => Verdict::Allowed,
            n if n == limit.max + 1 => Verdict::JustBlocked,
            _ => Verdict::Blocked,
        }
    }

    fn hash(&self, key: &str) -> u128 {
        let (a, b) = &self.shared.hashers;
        (u128::from(a.hash_one(key)) << 64) | u128::from(b.hash_one(key))
    }

    fn counts(&self) -> MutexGuard<'_, HashMap<u128, Count>> {
        self.shared.counts.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Refusing everybody when full would turn an attack into an outage. A tenth at a time, so this rarely happens.
fn make_room(counts: &mut HashMap<u128, Count>, capacity: usize, now: Instant) {
    counts.retain(|_, c| c.ends > now);
    if counts.len() < capacity {
        return;
    }
    let mut ends: Vec<(Instant, u128)> = counts.iter().map(|(k, c)| (c.ends, *k)).collect();
    ends.sort_unstable();
    for (_, key) in ends.iter().take((capacity / 10).max(1)) {
        counts.remove(key);
    }
}

/// The address of a visitor, the way to count it. For IPv6 that is the network (/64): one connection has billions of
/// addresses in it, so counting per address stops nobody. Something that is not an address stays as it is.
///
/// Pass the real address here: that of the connection, or what your own proxy added. The rest of `X-Forwarded-For` can be
/// made up by the visitor.
pub fn client_key(addr: &str) -> String {
    match addr.trim().parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V6(ip)) => {
            let s = ip.segments();
            format!("{}/64", Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        Ok(ip) => ip.to_string(),
        Err(_) => addr.trim().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const THREE: Limit = Limit::per_minute(3);

    #[test]
    fn blocks_after_the_limit_and_resets() {
        let r = RateLimiter::default();
        assert!((0..3).all(|_| r.allow("a", THREE)));
        assert_eq!(r.check("a", THREE), Verdict::JustBlocked);
        assert_eq!(r.clone().check("a", THREE), Verdict::Blocked, "a clone counts too");
        assert!(r.allow("b", THREE), "another key is separate");
        r.reset("a");
        assert!(r.allow("a", THREE));
        assert!((0..100).all(|_| r.allow("c", Limit::NONE)));
        assert!(!r.allow("d", Limit::per_hour(0)));
    }

    #[test]
    fn starts_again_after_the_window() {
        let (r, t) = (RateLimiter::default(), Instant::now());
        assert!((0..3).all(|_| r.check_at("a", THREE, t).allowed()));
        assert!(!r.check_at("a", THREE, t + Duration::from_secs(59)).allowed());
        assert!(r.check_at("a", THREE, t + Duration::from_secs(60)).allowed());
    }

    #[test]
    fn who_is_blocked_does_not_use_up_the_count_of_others() {
        let r = RateLimiter::default();
        let attempt = |ip: &str| r.allow_all([(format!("ip:{ip}"), THREE), ("account:anna".to_string(), Limit::per_minute(5))]);
        assert_eq!((0..50).filter(|_| attempt("1")).count(), 3);
        assert!(attempt("2"), "anna can still get in from another address");
        assert!(attempt("3"));
        assert!(!attempt("4"), "together they are limited as well");
    }

    #[test]
    fn a_full_table_keeps_the_counts_that_last_longest() {
        let (r, t) = (RateLimiter::with_capacity(20), Instant::now());
        let hour = Limit::per_hour(1);
        assert!(r.check_at("long", hour, t).allowed());
        for i in 0..500 {
            assert!(r.check_at(&format!("x{i}"), Limit::per_minute(1), t).allowed());
        }
        assert!(r.counts().len() <= 20);
        assert!(!r.check_at("long", hour, t + Duration::from_secs(120)).allowed(), "a short window does not clean up a long one");
    }

    #[test]
    fn ipv6_counts_per_network() {
        assert_eq!(client_key("2001:db8:1:2:3:4:5:6"), client_key("2001:db8:1:2::9"));
        assert_ne!(client_key("2001:db8:1:2::9"), client_key("2001:db8:1:3::9"));
        assert_eq!(client_key("::ffff:192.0.2.7"), "192.0.2.7");
        assert_eq!(client_key(" 192.0.2.7 "), "192.0.2.7");
        assert_eq!(client_key(""), "");
    }
}
