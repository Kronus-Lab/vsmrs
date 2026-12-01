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
        // Redis stores expiry as i64 milliseconds since epoch. The window in
        // seconds must leave room for `now_ms + window_ms` without overflowing,
        // and must also fit in the signed 32-bit range `EXPIRE` accepts for its
        // seconds argument on older servers. Bound conservatively at
        // `i64::MAX / 1000` so neither computation can wrap.
        let max_window_secs = (i64::MAX / 1000) as u64;
        if quota.window_secs > max_window_secs {
            anyhow::bail!(
                "ISSUE_WINDOW_SECS {} exceeds the maximum supported value {max_window_secs}",
                quota.window_secs
            );
        }
        let client = endpoint.client(ca_pem)?;
        Ok(Self { client, quota })
    }
}

#[async_trait]
impl IssuanceLimiter for RedisIssuanceLimiter {
    async fn try_consume(&self, sub: &str) -> Result<Decision> {
        let mut connection = self.client.get_multiplexed_async_connection().await?;
        let key = quota_key(sub);
        let (count, pttl): (i64, i64) = SCRIPT
            .prepare_invoke()
            .key(&key)
            .arg(self.quota.limit)
            .arg(self.quota.window_secs)
            .invoke_async(&mut connection)
            .await?;
        if count > i64::from(self.quota.limit) {
            // PTTL returns milliseconds; round up to whole seconds, minimum 1.
            // Negative sentinels (-1 no expiry, -2 missing key) fall back to the
            // full window so a transient Redis state cannot skip the wait.
            let retry_after_secs = if pttl > 0 {
                (pttl as u64).div_ceil(1000)
            } else {
                self.quota.window_secs
            };
            Ok(Decision::RateLimited {
                retry_after_secs: retry_after_secs.max(1),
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
        local pttl = redis.call('PTTL', KEYS[1])
        return { count, pttl > 0 and pttl or (tonumber(ARGV[2]) * 1000) }
    end
    return { count, 0 }
        "#,
    )
});

/// Process-local limiter used by unit tests; never compiled into the binary.
/// Uses fixed-window semantics: each subject has a window start and count,
/// the window resets only on expiry, and denied attempts do not extend it.
#[cfg(test)]
pub(crate) struct MemoryIssuanceLimiter {
    quota: Quota,
    windows: Mutex<HashMap<String, WindowEntry>>,
}

#[cfg(test)]
struct WindowEntry {
    started_at: Instant,
    count: u32,
}

#[cfg(test)]
impl MemoryIssuanceLimiter {
    pub(crate) fn new(quota: Quota) -> Self {
        Self {
            quota,
            windows: Mutex::new(HashMap::new()),
        }
    }

    /// Counts attempts already consumed for `sub`, for handler assertions.
    pub(crate) fn consumed(&self, sub: &str) -> usize {
        self.windows
            .lock()
            .expect("limiter lock is not poisoned")
            .get(sub)
            .map_or(0, |entry| entry.count as usize)
    }
}

#[cfg(test)]
#[async_trait]
impl IssuanceLimiter for MemoryIssuanceLimiter {
    async fn try_consume(&self, sub: &str) -> Result<Decision> {
        let mut windows = self.windows.lock().expect("limiter lock is not poisoned");
        let now = Instant::now();
        let window = std::time::Duration::from_secs(self.quota.window_secs);
        let entry = windows.entry(sub.to_owned()).or_insert(WindowEntry {
            started_at: now,
            count: 0,
        });

        // Fixed-window: reset only when the window has fully elapsed.
        if now.duration_since(entry.started_at) >= window {
            entry.started_at = now;
            entry.count = 0;
        }

        entry.count += 1;

        if entry.count > self.quota.limit {
            let elapsed = now.duration_since(entry.started_at).as_secs();
            let retry = self.quota.window_secs.saturating_sub(elapsed).max(1);
            Ok(Decision::RateLimited {
                retry_after_secs: retry,
            })
        } else {
            Ok(Decision::Allowed)
        }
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

    #[tokio::test]
    async fn memory_limiter_fixed_window_resets_after_expiry() {
        let limiter = MemoryIssuanceLimiter::new(Quota {
            limit: 1,
            window_secs: 1,
        });
        // t≈0: first attempt allowed, opens the fixed window.
        assert_eq!(
            limiter.try_consume("alice").await.expect("first succeeds"),
            Decision::Allowed
        );
        // t≈0.1s: still within the window, second attempt denied.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(matches!(
            limiter
                .try_consume("alice")
                .await
                .expect("denial is a decision"),
            Decision::RateLimited { .. }
        ));
        assert_eq!(
            limiter.consumed("alice"),
            2,
            "denied attempts increment the count without extending the window"
        );
        // t≈1.1s: window has elapsed, fixed window resets, third attempt allowed.
        tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
        assert_eq!(
            limiter.try_consume("alice").await.expect("reset succeeds"),
            Decision::Allowed
        );
        assert_eq!(limiter.consumed("alice"), 1, "count resets with the window");
    }

    #[test]
    fn redis_limiter_rejects_window_that_overflows_redis_deadline() {
        let endpoint =
            crate::config::RedisEndpoint::for_tests("redis://user:pass@example.com:6380/0");
        let huge = (i64::MAX / 1000) as u64 + 1;
        let result = RedisIssuanceLimiter::new(
            &endpoint,
            Quota {
                limit: 10,
                window_secs: huge,
            },
            None,
        );
        assert!(
            result.is_err(),
            "window_secs that would overflow Redis expiry must be rejected"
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
