//! Session state: authenticated Redis token records, encrypted pending logins,
//! the signed session cookie and read-time expiry.
//!
//! Redis (DB 0) holds the OIDC token set under the bare session UUID, which is
//! also the only value carried by the `session` cookie. A record is a versioned
//! envelope whose body is AES-256-GCM encrypted and whose context (version and
//! UUID), ciphertext and key are bound by an HMAC-SHA256 tag. Pending logins
//! never touch Redis: the whole login is serialized into an encrypted
//! `oidc_pending` cookie with a server-checked age. One `SessionCrypto` provider
//! supplies the AES key shared by records and private cookies; `SESSION_SECRET`
//! remains the unrelated signing key for the `session` cookie. Nothing here
//! logs key values, token records or cookie contents.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use async_trait::async_trait;
use cookie::{Cookie, SameSite};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// Cookie name, kept from the Flask app.
const SESSION_COOKIE_NAME: &str = "session";

/// Private cookie carrying the entire pending login back to the browser.
pub const PENDING_COOKIE_NAME: &str = "oidc_pending";

/// Lifetime of a pending login and of the cookie that binds it to a browser.
pub const PENDING_LOGIN_TTL_SECS: u64 = 600;

/// Random bytes behind the session UUID, rendered as 32 lowercase hex chars.
const SESSION_ID_BYTES: usize = 16;

/// `cookie::Key` needs exactly 64 bytes of keying material.
const SIGNING_KEY_BYTES: usize = 64;

/// Domain separation for the HKDF expansion of `SESSION_SECRET`.
const SIGNING_KEY_INFO: &[u8] = b"vsm session cookie signing key v1";

/// Domain separation for the shared record/private-cookie key.
const SHARED_KEY_INFO: &[u8] = b"vsm record and pending cookie key v1";

/// Distinct HKDF label for the Redis envelope tag.
const RECORD_MAC_KEY_INFO: &[u8] = b"vsm redis record envelope mac key v1";

/// Current Redis envelope version.
const RECORD_VERSION: u8 = 1;

/// The token set stored in Redis under the session UUID.
#[derive(Clone, Serialize, Deserialize)]
pub struct TokenRecord {
    pub access_token: String,
    /// Unix timestamp after which the record is no longer valid.
    pub expires_at: f64,
    pub userinfo: serde_json::Value,
    pub csrf_token: String,
}

/// The one-time state kept between `GET /auth/login` and the callback.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingLogin {
    pub state: String,
    pub nonce: String,
    pub pkce_verifier: String,
    /// Unix seconds when the browser received this login.
    pub issued_at: u64,
}

impl PendingLogin {
    /// Strict server-side age check, independent of the browser's `Max-Age`.
    pub fn is_fresh_at(&self, now: u64) -> bool {
        now >= self.issued_at && now - self.issued_at <= PENDING_LOGIN_TTL_SECS
    }
}

/// Newtype supplying the shared provider's key to `PrivateCookieJar`.
#[derive(Clone)]
pub struct PendingCookieKey(pub(crate) cookie::Key);

impl From<PendingCookieKey> for cookie::Key {
    fn from(key: PendingCookieKey) -> Self {
        key.0
    }
}

/// Versioned, authenticated envelope written to Redis.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordEnvelope {
    v: u8,
    nonce: String,
    ct: String,
    mac: String,
}

/// One provider for Redis record encryption and pending-cookie encryption.
/// Raw key bytes are never exposed outside tests; the cookie jar's encryption
/// half is also the AES-256-GCM key used for token records.
pub struct SessionCrypto {
    cookie_key: cookie::Key,
    record_cipher: Aes256Gcm,
    record_mac_key: [u8; 32],
    /// Consumed pending-login states, bounded by the pending-cookie TTL.
    /// Each digest maps to the `Instant` at which it expires; on every
    /// insert the map is pruned of entries past their expiry so a long-lived
    /// process cannot accumulate state indefinitely.
    consumed_states: Mutex<HashMap<String, Instant>>,
}

impl SessionCrypto {
    /// Derives all key material from a configured long-lived root secret.
    pub fn from_secret(secret: &[u8]) -> Self {
        let cookie_key = derive_cookie_key(secret, SHARED_KEY_INFO);
        let aes_key = cookie_key.encryption();
        let record_cipher = Aes256Gcm::new_from_slice(aes_key)
            .expect("the cookie encryption half is a 256-bit AES key");
        let hkdf = Hkdf::<Sha256>::new(None, secret);
        let mut record_mac_key = [0u8; 32];
        hkdf.expand(RECORD_MAC_KEY_INFO, &mut record_mac_key)
            .expect("HKDF-SHA256 expands any length up to 8160 bytes");
        Self {
            cookie_key,
            record_cipher,
            record_mac_key,
            consumed_states: Mutex::new(HashMap::new()),
        }
    }

    /// Per-process random secret: records and cookies do not survive a restart.
    pub fn ephemeral() -> Self {
        let mut secret = [0u8; 32];
        rand::rng().fill_bytes(&mut secret);
        Self::from_secret(&secret)
    }

    /// Key for the `PrivateCookieJar<PendingCookieKey>` extractor.
    pub fn cookie_key(&self) -> &cookie::Key {
        &self.cookie_key
    }

    #[cfg(test)]
    pub(crate) fn aead_key_for_tests(&self) -> &[u8] {
        self.cookie_key.encryption()
    }

    /// Seals `record` for `uuid`. The AEAD AAD and the MAC input both include
    /// the version and UUID, so a record cannot be copied to another key.
    pub fn seal_record(&self, uuid: &str, record: &TokenRecord) -> anyhow::Result<String> {
        let body = serde_json::to_vec(record)?;
        let context = record_context(uuid);
        let mut nonce = [0u8; 12];
        rand::rng().fill_bytes(&mut nonce);
        let ciphertext = self
            .record_cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &body,
                    aad: &context,
                },
            )
            .map_err(|_| anyhow::anyhow!("failed to encrypt token record"))?;
        let encoded_ciphertext = hex::encode(&ciphertext);
        let body = serde_json::to_string(&serde_json::json!({
            "nonce": hex::encode(nonce),
            "ct": encoded_ciphertext,
        }))?;
        let mac = self.record_mac(uuid, &body);
        Ok(serde_json::to_string(&RecordEnvelope {
            v: RECORD_VERSION,
            nonce: hex::encode(nonce),
            ct: encoded_ciphertext,
            mac: hex::encode(mac),
        })?)
    }

    /// Opens a record only if version, context, tag and ciphertext all match.
    /// Any malformed, legacy or tampered value is indistinguishable from a
    /// missing record to callers.
    pub fn open_record(&self, uuid: &str, payload: &str) -> Option<TokenRecord> {
        let envelope: RecordEnvelope = serde_json::from_str(payload).ok()?;
        if envelope.v != RECORD_VERSION {
            return None;
        }
        let nonce = hex::decode(&envelope.nonce).ok()?;
        let ciphertext = hex::decode(&envelope.ct).ok()?;
        let expected_mac = hex::decode(&envelope.mac).ok()?;
        let body = serde_json::to_string(&serde_json::json!({
            "nonce": envelope.nonce,
            "ct": envelope.ct,
        }))
        .ok()?;
        let actual_mac = self.record_mac(uuid, &body);
        if expected_mac.len() != actual_mac.len() || !bool::from(expected_mac.ct_eq(&actual_mac)) {
            return None;
        }
        let plaintext = self
            .record_cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &record_context(uuid),
                },
            )
            .ok()?;
        serde_json::from_slice(&plaintext).ok()
    }

    fn record_mac(&self, uuid: &str, body: &str) -> Vec<u8> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.record_mac_key)
            .expect("HMAC accepts any key length");
        mac.update(&record_context(uuid));
        mac.update(&[0]);
        mac.update(uuid.as_bytes());
        mac.update(&[0]);
        mac.update(body.as_bytes());
        mac.finalize().into_bytes().to_vec()
    }

    /// Marks `state` consumed. Returns `false` for a replayed pending login.
    /// Expired entries (older than the pending-cookie TTL) are pruned on every
    /// call so the cache stays bounded for the process lifetime.
    pub fn consume_state(&self, state: &str) -> bool {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.record_mac_key)
            .expect("HMAC accepts any key length");
        mac.update(b"vsm consumed pending state v1");
        mac.update(&[0]);
        mac.update(state.as_bytes());
        let digest = hex::encode(mac.finalize().into_bytes());
        let now = Instant::now();
        let expires_at = now + Duration::from_secs(PENDING_LOGIN_TTL_SECS);
        let mut states = self
            .consumed_states
            .lock()
            .expect("consumed-state lock is not poisoned");
        // Prune expired entries before checking/inserting.
        states.retain(|_, expiry| *expiry > now);
        states.insert(digest, expires_at).is_none()
    }
}

fn record_context(uuid: &str) -> Vec<u8> {
    format!("vsm redis token record v{RECORD_VERSION}:{uuid}").into_bytes()
}

/// Encrypts the entire pending login into an opaque cookie value. The private
/// jar authenticates the cookie name, so values cannot be moved between names.
pub fn seal_pending(crypto: &SessionCrypto, pending: &PendingLogin) -> String {
    let body = serde_json::to_string(pending).expect("pending login serializes");
    let mut jar = cookie::CookieJar::new();
    jar.private_mut(crypto.cookie_key())
        .add((PENDING_COOKIE_NAME.to_owned(), body));
    jar.get(PENDING_COOKIE_NAME)
        .expect("private cookie is present")
        .value()
        .to_owned()
}

/// Decrypts and validates a pending cookie, rejecting stale or future logins.
/// Used by the callback to open the value carried by `PrivateCookieJar` (which
/// already removed the jar's own encryption layer).
pub fn open_pending(crypto: &SessionCrypto, value: &str) -> Option<PendingLogin> {
    let mut jar = cookie::CookieJar::new();
    jar.add(cookie::Cookie::new(PENDING_COOKIE_NAME, value.to_owned()));
    let body = jar.private(crypto.cookie_key()).get(PENDING_COOKIE_NAME)?;
    let pending: PendingLogin = serde_json::from_str(body.value()).ok()?;
    if pending.is_fresh_at(unix_now() as u64) {
        Some(pending)
    } else {
        None
    }
}

/// The session state a web handler needs, shared by the Redis-backed store and
/// the in-memory store used by tests.
#[async_trait]
pub trait SessionStore: Send + Sync {
    /// Returns the token record for `uuid`, or `None` when it is missing,
    /// unreadable, or already past `expires_at` (expired records are removed).
    async fn get(&self, uuid: &str) -> Option<TokenRecord>;

    /// Stores `record` under `uuid` with a `ttl_secs` Redis TTL.
    async fn put(&self, uuid: &str, record: &TokenRecord, ttl_secs: u64) -> anyhow::Result<()>;

    /// Removes `uuid`, if present. Errors are returned to the caller so a
    /// logout or session rotation is never reported as successful while the
    /// old record is still live.
    async fn delete(&self, uuid: &str) -> anyhow::Result<()>;
}

/// Session store backed by Redis DB 0.
pub struct RedisStore {
    connection: redis::aio::MultiplexedConnection,
    crypto: std::sync::Arc<SessionCrypto>,
}

impl RedisStore {
    /// Connects to the validated Redis endpoint with the shared crypto provider.
    pub async fn connect(
        endpoint: &crate::config::RedisEndpoint,
        crypto: std::sync::Arc<SessionCrypto>,
        ca_pem: Option<&str>,
    ) -> anyhow::Result<Self> {
        let client = endpoint.client(ca_pem)?;
        let connection = client.get_multiplexed_async_connection().await?;

        Ok(Self { connection, crypto })
    }
}

#[async_trait]
impl SessionStore for RedisStore {
    async fn get(&self, uuid: &str) -> Option<TokenRecord> {
        let mut connection = self.connection.clone();
        let payload: Option<String> = match connection.get(uuid).await {
            Ok(payload) => payload,
            Err(error) => {
                tracing::warn!(%error, "failed to read session record");
                return None;
            }
        };

        let record = match payload {
            Some(payload) => match self.crypto.open_record(uuid, &payload) {
                Some(record) => record,
                None => {
                    tracing::warn!("session record failed authentication or decryption");
                    return None;
                }
            },
            None => return None,
        };

        if is_expired(&record, unix_now()) {
            // The TTL should have removed this already; delete it anyway so a
            // clock skew or an externally written key cannot keep it alive.
            // Cleanup is best-effort: an expired record is never treated as a
            // valid session, even when Redis refuses the delete.
            if let Err(error) = self.delete(uuid).await {
                tracing::warn!(%error, "failed to delete expired session record");
            }
            return None;
        }

        Some(record)
    }

    async fn put(&self, uuid: &str, record: &TokenRecord, ttl_secs: u64) -> anyhow::Result<()> {
        let payload = self.crypto.seal_record(uuid, record)?;
        let mut connection = self.connection.clone();
        // SETEX is Redis' atomic `SET key value EX seconds`; the TTL is the
        // outer bound and `expires_at` remains authoritative at read time.
        connection
            .set_ex::<_, _, ()>(uuid, payload, ttl_secs.max(1))
            .await?;

        Ok(())
    }

    async fn delete(&self, uuid: &str) -> anyhow::Result<()> {
        let mut connection = self.connection.clone();
        match connection.del::<_, ()>(uuid).await {
            Ok(()) => Ok(()),
            Err(error) => {
                tracing::warn!(%error, "failed to delete session record");
                Err(error.into())
            }
        }
    }
}

/// One stored value plus the instant at which it stops being visible.
#[cfg(test)]
struct Entry<T> {
    value: T,
    expires_at: Instant,
}

/// In-memory session store with the same visibility rules as the Redis store.
#[cfg(test)]
#[derive(Default)]
pub struct MemoryStore {
    tokens: Mutex<HashMap<String, Entry<TokenRecord>>>,
}

#[cfg(test)]
impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(test)]
fn memory_insert<T>(map: &Mutex<HashMap<String, Entry<T>>>, key: &str, value: T, ttl_secs: u64) {
    let mut map = map.lock().expect("memory store lock is not poisoned");
    map.insert(
        key.to_owned(),
        Entry {
            value,
            expires_at: Instant::now() + Duration::from_secs(ttl_secs.max(1)),
        },
    );
}

#[cfg(test)]
fn memory_load<T: Clone>(map: &Mutex<HashMap<String, Entry<T>>>, key: &str) -> Option<T> {
    let mut map = map.lock().expect("memory store lock is not poisoned");
    let expired = match map.get(key) {
        Some(entry) => entry.expires_at <= Instant::now(),
        None => return None,
    };

    if expired {
        map.remove(key);
        return None;
    }

    map.get(key).map(|entry| entry.value.clone())
}

#[cfg(test)]
fn memory_remove<T>(map: &Mutex<HashMap<String, Entry<T>>>, key: &str) {
    map.lock()
        .expect("memory store lock is not poisoned")
        .remove(key);
}

#[cfg(test)]
#[async_trait]
impl SessionStore for MemoryStore {
    async fn get(&self, uuid: &str) -> Option<TokenRecord> {
        let record = memory_load(&self.tokens, uuid)?;

        if is_expired(&record, unix_now()) {
            memory_remove(&self.tokens, uuid);
            return None;
        }

        Some(record)
    }

    async fn put(&self, uuid: &str, record: &TokenRecord, ttl_secs: u64) -> anyhow::Result<()> {
        memory_insert(&self.tokens, uuid, record.clone(), ttl_secs);
        Ok(())
    }

    async fn delete(&self, uuid: &str) -> anyhow::Result<()> {
        memory_remove(&self.tokens, uuid);
        Ok(())
    }
}

/// Generates a session UUID: 32 lowercase hex characters, like `uuid4().hex`.
pub fn new_uuid() -> String {
    let mut bytes = [0u8; SESSION_ID_BYTES];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Whether `record` has reached `now`; validity is strict (`expires_at > now`).
pub fn is_expired(record: &TokenRecord, now: f64) -> bool {
    record.expires_at <= now
}

/// Derives the 64-byte `cookie::Key` used by the signed cookie jar from
/// `SESSION_SECRET`, so every replica sharing the secret accepts the same
/// cookies. Changing `SIGNING_KEY_INFO` invalidates existing cookies.
pub fn signing_key(secret: &str) -> cookie::Key {
    derive_cookie_key(secret.as_bytes(), SIGNING_KEY_INFO)
}

/// HKDF-SHA256 expansion into a `cookie::Key`, with a caller-supplied label.
fn derive_cookie_key(secret: &[u8], info: &[u8]) -> cookie::Key {
    let hkdf = Hkdf::<Sha256>::new(None, secret);
    let mut key_material = [0u8; SIGNING_KEY_BYTES];
    hkdf.expand(info, &mut key_material)
        .expect("HKDF-SHA256 expands any length up to 8160 bytes");

    cookie::Key::from(&key_material)
}

/// Builds the session cookie holding only the opaque UUID.
///
/// `HttpOnly`, `SameSite=Strict` and `Path=/` always apply; `Secure` and
/// `Domain=HOSTNAME` are added outside development, where the app is served
/// over HTTPS on the public hostname.
pub fn build_session_cookie(development: bool, hostname: &str, value: &str) -> Cookie<'static> {
    let mut builder = Cookie::build((SESSION_COOKIE_NAME, value.to_owned()))
        .http_only(true)
        .same_site(SameSite::Strict)
        .path("/")
        .secure(!development);

    if !development {
        builder = builder.domain(hostname.to_owned());
    }

    builder.build()
}

/// Builds the short-lived private cookie carrying an encrypted pending login.
/// Its `Max-Age` matches the server-side freshness bound, and all other
/// attributes mirror the session cookie.
pub fn build_pending_cookie(development: bool, hostname: &str, value: &str) -> Cookie<'static> {
    let mut builder = Cookie::build((PENDING_COOKIE_NAME, value.to_owned()))
        .http_only(true)
        .same_site(SameSite::Strict)
        .path("/")
        .secure(!development)
        .max_age(time::Duration::seconds(PENDING_LOGIN_TTL_SECS as i64));

    if !development {
        builder = builder.domain(hostname.to_owned());
    }

    builder.build()
}

/// Current Unix time as fractional seconds, matching the OIDC `expires_at`.
fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before the unix epoch")
        .as_secs_f64()
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum_extra::extract::cookie::SignedCookieJar;
    use cookie::SameSite;
    use serde_json::json;

    const HOSTNAME: &str = "vsm.local.kronus.network";
    const EXPIRES_AT: f64 = 1_700_000_000.0;
    const SECRET: &[u8] = b"a-long-lived-record-secret-for-tests-1234";

    fn token_record(expires_at: f64) -> TokenRecord {
        TokenRecord {
            access_token: "access-token-value".to_owned(),
            expires_at,
            userinfo: serde_json::json!({
                "preferred_username": "testuser",
                "groups": ["/example"],
            }),
            csrf_token: "csrf-token-value".to_owned(),
        }
    }

    fn pending_login(issued_at: u64) -> PendingLogin {
        PendingLogin {
            state: "state-value".to_owned(),
            nonce: "nonce-value".to_owned(),
            pkce_verifier: "verifier-value".to_owned(),
            issued_at,
        }
    }

    fn now_u64() -> u64 {
        unix_now() as u64
    }

    #[test]
    fn cookie_has_hardened_attributes_in_production() {
        let cookie = build_session_cookie(false, HOSTNAME, "abc");

        assert_eq!(cookie.name(), "session");
        assert_eq!(cookie.value(), "abc");
        assert_eq!(cookie.http_only(), Some(true));
        assert_eq!(cookie.same_site(), Some(SameSite::Strict));
        assert_eq!(cookie.path(), Some("/"));
        assert_eq!(cookie.secure(), Some(true));
        assert_eq!(cookie.domain(), Some(HOSTNAME));
    }

    #[test]
    fn cookie_is_host_only_in_development() {
        let cookie = build_session_cookie(true, HOSTNAME, "abc");

        assert_eq!(cookie.name(), "session");
        assert_eq!(cookie.value(), "abc");
        assert_eq!(cookie.http_only(), Some(true));
        assert_eq!(cookie.same_site(), Some(SameSite::Strict));
        assert_eq!(cookie.path(), Some("/"));
        assert_eq!(cookie.secure(), Some(false));
        assert_eq!(cookie.domain(), None);
    }

    #[test]
    fn pending_cookie_is_hardened_and_short_lived() {
        let cookie = build_pending_cookie(false, HOSTNAME, "opaque-ciphertext");

        assert_eq!(cookie.name(), PENDING_COOKIE_NAME);
        assert_eq!(cookie.value(), "opaque-ciphertext");
        assert_eq!(cookie.http_only(), Some(true));
        assert_eq!(cookie.same_site(), Some(SameSite::Strict));
        assert_eq!(cookie.path(), Some("/"));
        assert_eq!(cookie.secure(), Some(true));
        assert_eq!(cookie.domain(), Some(HOSTNAME));
        assert_eq!(
            cookie.max_age(),
            Some(time::Duration::seconds(PENDING_LOGIN_TTL_SECS as i64))
        );

        let development_cookie = build_pending_cookie(true, HOSTNAME, "opaque-ciphertext");
        assert_eq!(development_cookie.secure(), Some(false));
        assert_eq!(development_cookie.domain(), None);
    }

    #[test]
    fn expiry_is_strict() {
        let record = token_record(EXPIRES_AT);

        assert!(!is_expired(&record, EXPIRES_AT - 0.01));
        assert!(is_expired(&record, EXPIRES_AT));
        assert!(is_expired(&record, EXPIRES_AT + 0.01));
    }

    /// Guards the contract the router depends on: the derived key must be the
    /// same `cookie` version `axum-extra`'s signed jar signs with.
    #[test]
    fn signing_key_is_accepted_by_signed_cookie_jar() {
        let jar = SignedCookieJar::new(signing_key("itsasecret"));
        let jar = jar.add(build_session_cookie(true, HOSTNAME, "abc"));

        assert_eq!(
            jar.get(SESSION_COOKIE_NAME)
                .map(|cookie| cookie.value().to_owned()),
            Some("abc".to_owned())
        );
    }

    #[test]
    fn new_uuid_is_32_lowercase_hex() {
        let uuid = new_uuid();

        assert_eq!(uuid.len(), 32);
        assert!(
            uuid.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "not lowercase hex: {uuid}"
        );
        assert_ne!(new_uuid(), uuid);
    }

    #[tokio::test]
    async fn memory_store_roundtrip_and_expiry() {
        let store = MemoryStore::new();
        assert!(store.get("missing").await.is_none());

        let record = token_record(unix_now() + 3600.0);
        store
            .put("uuid", &record, 60)
            .await
            .expect("memory store write succeeds");

        let loaded = store.get("uuid").await.expect("record is stored");
        assert_eq!(loaded.access_token, record.access_token);
        assert_eq!(loaded.expires_at, record.expires_at);
        assert_eq!(loaded.userinfo, record.userinfo);
        assert_eq!(loaded.csrf_token, record.csrf_token);

        store
            .delete("uuid")
            .await
            .expect("memory store delete succeeds");
        assert!(store.get("uuid").await.is_none());

        store
            .put("expired", &token_record(unix_now() - 1.0), 60)
            .await
            .expect("memory store write succeeds");
        assert!(store.get("expired").await.is_none());
        assert!(
            store
                .tokens
                .lock()
                .expect("token map is not poisoned")
                .is_empty(),
            "an expired record must be deleted from the store"
        );
    }

    #[test]
    fn configured_secret_roundtrip_survives_provider_rebuild() {
        let first = SessionCrypto::from_secret(SECRET);
        let envelope = first
            .seal_record("uuid-1", &token_record(unix_now() + 3600.0))
            .expect("record seals");
        let rebuilt = SessionCrypto::from_secret(SECRET);

        let opened = rebuilt
            .open_record("uuid-1", &envelope)
            .expect("record opens");
        assert_eq!(opened.access_token, "access-token-value");
        assert_eq!(opened.csrf_token, "csrf-token-value");
        assert_eq!(opened.userinfo["preferred_username"], json!("testuser"));

        let cookie = seal_pending(&first, &pending_login(now_u64()));
        let pending = open_pending(&rebuilt, &cookie).expect("pending cookie opens after rebuild");
        assert_eq!(pending.state, "state-value");
        assert_eq!(pending.nonce, "nonce-value");
    }

    #[test]
    fn fresh_ephemeral_providers_cannot_open_each_others_state() {
        let first = SessionCrypto::ephemeral();
        let second = SessionCrypto::ephemeral();
        let envelope = first
            .seal_record("uuid-1", &token_record(unix_now() + 3600.0))
            .expect("record seals");
        let cookie = seal_pending(&first, &pending_login(now_u64()));

        assert!(second.open_record("uuid-1", &envelope).is_none());
        assert!(open_pending(&second, &cookie).is_none());
    }

    #[test]
    fn tampered_relocated_and_legacy_records_are_rejected() {
        let crypto = SessionCrypto::from_secret(SECRET);
        let envelope = crypto
            .seal_record("uuid-1", &token_record(unix_now() + 3600.0))
            .expect("record seals");
        let mut value: serde_json::Value =
            serde_json::from_str(&envelope).expect("envelope is JSON");

        assert!(crypto.open_record("uuid-2", &envelope).is_none());

        let legacy = serde_json::to_string(&token_record(unix_now() + 3600.0))
            .expect("legacy plaintext serializes");
        assert!(crypto.open_record("uuid-1", &legacy).is_none());

        let mut bad_mac = value.clone();
        let mac = bad_mac["mac"].as_str().expect("mac is present").to_owned();
        let first = u8::from_str_radix(&mac[..2], 16).expect("mac is hex");
        bad_mac["mac"] = format!("{:02x}{}", first ^ 0x01, &mac[2..]).into();
        assert!(crypto
            .open_record("uuid-1", &serde_json::to_string(&bad_mac).expect("JSON"))
            .is_none());

        let mut bad_ct = value.clone();
        let ciphertext = bad_ct["ct"].as_str().expect("ct is present").to_owned();
        let mut bytes = hex::decode(&ciphertext).expect("ct is hex");
        bytes[0] ^= 0x01;
        bad_ct["ct"] = hex::encode(bytes).into();
        assert!(crypto
            .open_record("uuid-1", &serde_json::to_string(&bad_ct).expect("JSON"))
            .is_none());

        value["v"] = serde_json::json!(99);
        assert!(crypto
            .open_record("uuid-1", &serde_json::to_string(&value).expect("JSON"))
            .is_none());
    }

    #[test]
    fn record_aead_binds_ciphertext_to_uuid_aad() {
        let crypto = SessionCrypto::from_secret(SECRET);
        // The AEAD key is shared between records and pending cookies, but the
        // AAD (which includes the UUID) binds each ciphertext to its context.
        assert_eq!(
            crypto.cookie_key().encryption(),
            crypto.aead_key_for_tests()
        );

        let envelope = crypto
            .seal_record("uuid-1", &token_record(unix_now() + 3600.0))
            .expect("record seals");
        // Valid ciphertext authenticates with the original AAD (uuid-1).
        assert!(
            crypto.open_record("uuid-1", &envelope).is_some(),
            "record opens with the UUID it was sealed under"
        );
        // Altering only the AAD (uuid-2) causes authentication failure, even
        // though the ciphertext and key are unchanged.
        assert!(
            crypto.open_record("uuid-2", &envelope).is_none(),
            "a different UUID changes the AAD and breaks authentication"
        );
    }

    #[test]
    fn pending_cookie_ciphertext_hides_state_and_nonce() {
        let crypto = SessionCrypto::from_secret(SECRET);
        let pending = pending_login(now_u64());
        let cookie = seal_pending(&crypto, &pending);

        assert!(!cookie.contains("state-value"));
        assert!(!cookie.contains("nonce-value"));
        assert!(!cookie.contains("verifier-value"));
        let opened = open_pending(&crypto, &cookie).expect("cookie decrypts");
        assert_eq!(opened.state, pending.state);
        assert_eq!(opened.nonce, pending.nonce);
        assert_eq!(opened.pkce_verifier, pending.pkce_verifier);
    }

    #[test]
    fn pending_cookie_rejects_stale_future_wrong_key_and_replay() {
        let crypto = SessionCrypto::from_secret(SECRET);
        let now = now_u64();

        // 601s ago is outside the 600s window.
        assert!(open_pending(&crypto, &seal_pending(&crypto, &pending_login(now - 601))).is_none());
        // Future timestamps are rejected.
        assert!(open_pending(&crypto, &seal_pending(&crypto, &pending_login(now + 60))).is_none());
        // 599s ago is clearly within the window; avoid the exact 600s boundary
        // for the round-trip test to prevent timing-sensitive failures.
        assert!(open_pending(&crypto, &seal_pending(&crypto, &pending_login(now - 599))).is_some());
        // The exact boundary (600s) is accepted by the strict `<=` check.
        assert!(open_pending(&crypto, &seal_pending(&crypto, &pending_login(now - 600))).is_some());

        let other = SessionCrypto::from_secret(b"a-different-record-secret-value-12345");
        assert!(open_pending(&other, &seal_pending(&crypto, &pending_login(now))).is_none());

        let state = pending_login(now).state;
        assert!(crypto.consume_state(&state));
        assert!(!crypto.consume_state(&state));
    }
}
