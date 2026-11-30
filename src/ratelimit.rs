//! Per-subject quota for VPN profile issuance.
//!
//! A fixed window counter is stored in the same Redis DB 0 as session records,
//! using the validated `REDIS_URL` endpoint (TLS and credentials included).
//! The subject is hashed before it becomes a key, so no identity value is
//! written to Redis or logged. Every attempt consumes one unit; denied attempts
//! are counted too and failures fail closed.

#[cfg(test)]
use std::collections::HashMap;
#[cfg(test)]
use std::sync::Mutex;
#[cfg(test)]
use std::time::Instant;

use anyhow::Result;
use async_trait::async_trait;
use sha2::{Digest, Sha256};

use crate::config::RedisEndpoint;

/// Issuance budget: `limit` attempts in any `window_secs` window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
    pub limit: u32,
    pub window_secs: u64,
}

/// Outcome of one issuance attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allowed,
    RateLimited { retry_after_secs: u64 },
}

/// A fail-closed issuance limiter. Transport/configuration errors are returned
/// to the caller, which maps them to `500` without contacting Vault.
#[async_trait]
pub trait IssuanceLimiter: Send + Sync {
    async fn try_consume(&self, sub: &str) -> Result<Decision>;
}

/// Returns the Redis key for a subject without exposing the subject itself.
fn quota_key(sub: &str) -> String {
    let digest = Sha256::digest(sub.as_bytes());
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        encoded.push_str(&format!("{byte:02x}"));
    }
    format!("vsm:issue:{encoded}")
}

/// Redis-backed fixed-window limiter. The counter uses the same connection
/// settings as the session store; no separate endpoint is constructed.
pub struct RedisIssuanceLimiter {
    client: redis::Client,
    quota: Quota,
}

impl RedisIssuanceLimiter {
    pub fn new(endpoint: &RedisEndpoint, quota: Quota, ca_pem: Option<&str>) -> Result<Self> {
        let client = endpoint.client(ca_pem)?;
        Ok(Self { client, quota })
    }
}

#[async_trait]
impl IssuanceLimiter for RedisIssuanceLimiter {
    async fn try_consume(&self, sub: &str) -> Result<Decision> {
        let mut connection = self.client.get_multiplexed_async_connection().await?;
        let key = quota_key(sub);
        let (count, ttl): (i64, i64) = SCRIPT
            .prepare_invoke()
            .key(&key)
            .arg(self.quota.limit)
            .arg(self.quota.window_secs)
            .invoke_async(&mut connection)
            .await?;
        if count > i64::from(self.quota.limit) {
            Ok(Decision::RateLimited {
                retry_after_secs: ttl.max(1) as u64,
            })
        } else {
            Ok(Decision::Allowed)
        }
    }
}

/// INCR and TTL repair in one atomic step; the expiry is the sole bound on the
/// key's lifetime, so even an interrupted writer cannot leave a stale counter.
static SCRIPT: std::sync::LazyLock<redis::Script> = std::sync::LazyLock::new(|| {
    redis::Script::new(
        r#"
    local count = redis.call('INCR', KEYS[1])
    if count == 1 then
        redis.call('EXPIRE', KEYS[1], ARGV[2])
    elseif redis.call('TTL', KEYS[1]) < 0 then
        redis.call('EXPIRE', KEYS[1], ARGV[2])
    end
    if count > tonumber(ARGV[1]) then
        local ttl = redis.call('TTL', KEYS[1])
        return { count, ttl > 0 and ttl or tonumber(ARGV[2]) }
    end
    return { count, 0 }
        "#,
    )
});

/// Process-local limiter used by unit tests; never compiled into the binary.
#[cfg(test)]
pub(crate) struct MemoryIssuanceLimiter {
    quota: Quota,
    attempts: Mutex<HashMap<String, Vec<Instant>>>,
}

#[cfg(test)]
impl MemoryIssuanceLimiter {
    pub(crate) fn new(quota: Quota) -> Self {
        Self {
            quota,
            attempts: Mutex::new(HashMap::new()),
        }
    }

    /// Counts attempts already consumed for `sub`, for handler assertions.
    pub(crate) fn consumed(&self, sub: &str) -> usize {
        self.attempts
            .lock()
            .expect("limiter lock is not poisoned")
            .get(sub)
            .map_or(0, Vec::len)
    }
}

#[cfg(test)]
#[async_trait]
impl IssuanceLimiter for MemoryIssuanceLimiter {
    async fn try_consume(&self, sub: &str) -> Result<Decision> {
        let mut attempts = self.attempts.lock().expect("limiter lock is not poisoned");
        let now = Instant::now();
        let window = std::time::Duration::from_secs(self.quota.window_secs);
        let entries = attempts.entry(sub.to_owned()).or_default();
        entries.retain(|when| now.duration_since(*when) < window);
        entries.push(now);
        if entries.len() > self.quota.limit as usize {
            let oldest = entries.first().copied().unwrap_or(now);
            let elapsed = now.duration_since(oldest).as_secs();
            let retry = self.quota.window_secs.saturating_sub(elapsed).max(1);
            return Ok(Decision::RateLimited {
                retry_after_secs: retry,
            });
        }
        Ok(Decision::Allowed)
    }
}

/// A limiter that always fails, for the fail-closed handler test.
#[cfg(test)]
pub(crate) struct FailingIssuanceLimiter;

#[cfg(test)]
#[async_trait]
impl IssuanceLimiter for FailingIssuanceLimiter {
    async fn try_consume(&self, _sub: &str) -> Result<Decision> {
        anyhow::bail!("limiter unavailable")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_key_is_a_stable_hash_without_the_subject() {
        let key = quota_key("subject-alice");
        assert_eq!(key, quota_key("subject-alice"));
        assert_ne!(key, quota_key("subject-bob"));
        assert!(!key.contains("subject-alice"));
        assert!(
            key.starts_with("vsm:issue:"),
            "unexpected key prefix: {key}"
        );
        let hex = &key["vsm:issue:".len()..];
        assert_eq!(hex.len(), 64);
        assert!(hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn memory_limiter_allows_only_the_configured_number_of_attempts() {
        let limiter = MemoryIssuanceLimiter::new(Quota {
            limit: 3,
            window_secs: 3600,
        });
        for _ in 0..3 {
            assert_eq!(
                limiter.try_consume("alice").await.expect("count succeeds"),
                Decision::Allowed
            );
        }
        let denied = limiter
            .try_consume("alice")
            .await
            .expect("denial is a decision, not an error");
        assert!(matches!(
            denied,
            Decision::RateLimited {
                retry_after_secs: 1..=3600
            }
        ));
        assert_eq!(limiter.consumed("alice"), 4, "denied attempts are consumed");
    }

    #[tokio::test]
    async fn memory_limiter_isolates_subjects() {
        let limiter = MemoryIssuanceLimiter::new(Quota {
            limit: 1,
            window_secs: 3600,
        });
        assert_eq!(
            limiter.try_consume("alice").await.expect("first succeeds"),
            Decision::Allowed
        );
        assert!(matches!(
            limiter
                .try_consume("alice")
                .await
                .expect("second is denied"),
            Decision::RateLimited { .. }
        ));
        assert_eq!(
            limiter.try_consume("bob").await.expect("bob succeeds"),
            Decision::Allowed
        );
    }

    #[test]
    fn redis_limiter_uses_the_validated_endpoint() {
        // Plain `redis://` keeps this test independent of the optional TLS
        // feature; the endpoint type already owns scheme validation.
        let endpoint =
            crate::config::RedisEndpoint::for_tests("redis://user:pass@example.com:6380/0");
        let limiter = RedisIssuanceLimiter::new(
            &endpoint,
            Quota {
                limit: 10,
                window_secs: 3600,
            },
            None,
        )
        .expect("endpoint builds a client");
        assert_eq!(limiter.quota.limit, 10);
        assert_eq!(limiter.quota.window_secs, 3600);
    }
}
