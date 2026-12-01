//! OIDC login, callback and logout handlers.

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::{PrivateCookieJar, SignedCookieJar};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use time::Duration;
use tracing::debug;

use crate::error::{AppError, PageError};
use crate::session::{
    build_pending_cookie, build_session_cookie, new_uuid, open_pending, seal_pending,
    PendingCookieKey, TokenRecord, PENDING_COOKIE_NAME,
};
use crate::state::AppState;

/// Redis TTL for a token record: the provider's remaining lifetime, in whole
/// seconds rounded up. `expires_at` remains authoritative at read time.
fn token_ttl_secs(expires_at: f64, now: f64) -> u64 {
    let remaining = expires_at - now;
    if remaining.is_nan() || remaining <= 0.0 {
        return 1;
    }
    remaining.ceil() as u64
}

/// Fractional Unix seconds, so the TTL uses the same clock as `expires_at`.
fn unix_now() -> f64 {
    time::OffsetDateTime::now_utc().unix_timestamp_nanos() as f64 / 1_000_000_000.0
}

/// A 302 response. Axum 0.8 only exposes 303/307/308 `Redirect` constructors,
/// so the status is overridden on a redirect carrying the `Location` header.
fn found(uri: &str) -> Response {
    let mut response = Redirect::temporary(uri).into_response();
    *response.status_mut() = StatusCode::FOUND;
    response
}

/// `GET /auth/login`: build the authorization request, encrypt the entire
/// pending login into a short-lived private cookie, and redirect to the IdP.
/// No store operation happens before authentication succeeds.
pub async fn login(
    State(state): State<AppState>,
    jar: PrivateCookieJar<PendingCookieKey>,
) -> Response {
    // Building the authorization request retries discovery when startup's
    // attempt failed, so a provider that comes back online needs no restart.
    let Ok((url, pending)) = state.oidc.authorization_request().await else {
        // No provider error detail is logged: upstream responses may carry
        // token material that must not reach the logs.
        debug!("OIDC discovery is unavailable");
        return PageError(AppError::Upstream).into_response();
    };
    // The private jar binds the ciphertext to `oidc_pending` and encrypts the
    // state, nonce and PKCE verifier with the shared AEAD key.
    let value = seal_pending(&state.crypto, &pending);
    let cookie = build_pending_cookie(
        state.config.is_development(),
        &state.config.hostname,
        &value,
    );
    (jar.add(cookie), found(url.as_str())).into_response()
}

/// Callback query: only `state` and `code` are used; `error`/`session_state`
/// from the identity provider are ignored.
#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub state: Option<String>,
    pub code: Option<String>,
}

/// `GET /auth/callback`: decrypt and check the pending cookie, then exchange
/// the code and start a session. Every failure short-circuits without issuing
/// a session cookie or token record.
pub async fn callback(
    Query(query): Query<CallbackQuery>,
    State(state): State<AppState>,
    jar: PrivateCookieJar<PendingCookieKey>,
    signed_jar: SignedCookieJar,
) -> Response {
    let Some(query_state) = query.state else {
        return PageError(AppError::BadState).into_response();
    };
    // The private jar removes its own encryption layer, leaving the inner
    // sealed pending login. Opening it authenticates the ciphertext and
    // enforces the age bound independently of the browser's Max-Age.
    let Some(pending_cookie) = jar
        .get(PENDING_COOKIE_NAME)
        .map(|cookie| cookie.value().to_owned())
    else {
        debug!("OIDC callback has no pending-login cookie");
        return PageError(AppError::BadState).into_response();
    };
    let Some(pending) = open_pending(&state.crypto, &pending_cookie) else {
        debug!("OIDC callback pending-login cookie is invalid or stale");
        return PageError(AppError::BadState).into_response();
    };
    if !bool::from(pending.state.as_bytes().ct_eq(query_state.as_bytes())) {
        debug!("OIDC callback pending-login cookie does not match state");
        return PageError(AppError::BadState).into_response();
    }
    // One-shot in process memory: no Redis write is needed before login and a
    // replayed callback cannot reuse the same pending state.
    if !state.crypto.consume_state(&query_state) {
        debug!("OIDC callback pending login was already consumed");
        return PageError(AppError::BadState).into_response();
    }

    let Some(code) = query.code else {
        // No authorization code: the provider did not issue a token.
        return found("/").into_response();
    };
    let user_info = match state
        .oidc
        .complete(&code, &pending.nonce, &pending.pkce_verifier)
        .await
    {
        Ok(user_info) => user_info,
        Err(_) => {
            // Deliberately log no error detail: upstream responses may carry
            // token material and must never reach the logs.
            debug!("OIDC callback failed");
            return PageError(AppError::Unauthenticated).into_response();
        }
    };

    let uuid = new_uuid();
    let record: TokenRecord = user_info.into_token_record(new_uuid());
    let ttl_secs = token_ttl_secs(record.expires_at, unix_now());
    if state.store.put(&uuid, &record, ttl_secs).await.is_err() {
        return PageError(AppError::Internal).into_response();
    }

    // Rotate: invalidate the previous session only after the new record is
    // safely stored, so a failed put cannot destroy a live session.
    if let Some(old) = signed_jar.get("session") {
        if old.value() != uuid && state.store.delete(old.value()).await.is_err() {
            // The new record must not survive a failed rotation: without this
            // rollback a rejected callback could still be replayed with the
            // issued cookie.
            let _ = state.store.delete(&uuid).await;
            debug!("session rotation failed");
            return PageError(AppError::Internal).into_response();
        }
    }

    let cookie = build_session_cookie(state.config.is_development(), &state.config.hostname, &uuid);
    // Clear the pending cookie only once a session has been issued. A replay
    // is rejected server-side even if a client resends the old ciphertext.
    let mut removal =
        build_pending_cookie(state.config.is_development(), &state.config.hostname, "");
    removal.set_max_age(Duration::ZERO);
    (signed_jar.add(cookie), jar.remove(removal), found("/")).into_response()
}

/// `POST /auth/logout`: an anonymous logout is a no-op; an authenticated one
/// validates CSRF, deletes the token and clears the cookie. The body is read
/// as raw bytes so an anonymous POST with no form content-type still succeeds.
pub async fn logout(State(state): State<AppState>, jar: SignedCookieJar, body: Bytes) -> Response {
    let Some(cookie) = jar.get("session") else {
        return found("/").into_response();
    };
    let uuid = cookie.value().to_owned();
    let Some(record) = state.store.get(&uuid).await else {
        return found("/").into_response();
    };

    let supplied = url::form_urlencoded::parse(&body)
        .find(|(key, _)| key == "csrf_token")
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default();
    if !bool::from(supplied.as_bytes().ct_eq(record.csrf_token.as_bytes())) {
        return PageError(AppError::BadCsrf).into_response();
    }

    if let Err(error) = state.store.delete(&uuid).await {
        // Keep the cookie and report the failure: otherwise the browser would
        // drop a session that is still live in Redis.
        tracing::warn!(%error, "failed to delete session on logout");
        return PageError(AppError::Internal).into_response();
    }
    let mut removal =
        build_session_cookie(state.config.is_development(), &state.config.hostname, "");
    removal.set_max_age(Duration::ZERO);
    (jar.remove(removal), found("/")).into_response()
}

/// `GET /auth/logout` is not supported; the browser must POST with CSRF.
pub async fn logout_get() -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use anyhow::Result;
    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::{header, Method, Request, StatusCode};
    use axum::response::Response;
    use axum::Router;
    use serde_json::json;
    use subtle::ConstantTimeEq;
    use tower::ServiceExt;
    use url::Url;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::config::{AppConfig, Mapping};
    use crate::oidc::OidcClient;
    use crate::session::{
        seal_pending, MemoryStore, PendingLogin, SessionCrypto, SessionStore, TokenRecord,
        PENDING_COOKIE_NAME, PENDING_LOGIN_TTL_SECS,
    };
    use crate::state::AppState;

    /// Wraps a `MemoryStore` and counts writes so a rejected callback can be
    /// proven not to have issued a token record.
    struct CountingStore {
        inner: MemoryStore,
        puts: AtomicUsize,
        ops: AtomicUsize,
        last_ttl: AtomicU64,
    }

    impl CountingStore {
        fn new() -> Self {
            Self {
                inner: MemoryStore::new(),
                puts: AtomicUsize::new(0),
                ops: AtomicUsize::new(0),
                last_ttl: AtomicU64::new(0),
            }
        }

        fn last_ttl(&self) -> u64 {
            self.last_ttl.load(Ordering::SeqCst)
        }

        fn ops(&self) -> usize {
            self.ops.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl SessionStore for CountingStore {
        async fn get(&self, uuid: &str) -> Option<TokenRecord> {
            self.ops.fetch_add(1, Ordering::SeqCst);
            self.inner.get(uuid).await
        }

        async fn put(&self, uuid: &str, record: &TokenRecord, ttl_secs: u64) -> Result<()> {
            self.puts.fetch_add(1, Ordering::SeqCst);
            self.ops.fetch_add(1, Ordering::SeqCst);
            self.last_ttl.store(ttl_secs, Ordering::SeqCst);
            self.inner.put(uuid, record, ttl_secs).await
        }

        async fn delete(&self, uuid: &str) -> Result<()> {
            self.ops.fetch_add(1, Ordering::SeqCst);
            self.inner.delete(uuid).await
        }
    }

    fn test_config() -> AppConfig {
        AppConfig {
            session_secret: "itsasecret".to_owned(),
            env: "development".to_owned(),
            hostname: "localhost".to_owned(),
            redis_endpoint: crate::config::RedisEndpoint::for_tests("redis://localhost:6379/0"),
            record_secret: Some("itsasecret-record-value-0123456789".to_owned()),
            vault_url: Url::parse("http://hcv.local.kronus.network").expect("valid url"),
            vault_ca: None,
            redis_ca: None,
            auth_issuer: Url::parse("http://kc.local.kronus.network/realms/devel")
                .expect("valid url"),
            auth_client_id: "vsm".to_owned(),
            auth_client_secret: "devel1234".to_owned(),
            auth_username_field: "preferred_username".to_owned(),
            auth_groups_field: "groups".to_owned(),
            issue_quota: crate::ratelimit::Quota {
                limit: 10,
                window_secs: 3600,
            },
            trust_proxy: false,
        }
    }

    fn test_vault() -> Arc<crate::vault::VaultClient> {
        Arc::new(
            crate::vault::VaultClient::new(
                Url::parse("http://hcv.local.kronus.network").expect("valid url"),
                None,
                true,
            )
            .expect("Vault client builds"),
        )
    }

    fn app(store: Arc<dyn SessionStore>, crypto: &Arc<SessionCrypto>) -> Router {
        let state = AppState {
            crypto: Arc::clone(crypto),
            config: Arc::new(test_config()),
            mappings: Arc::new(Vec::<Mapping>::new()),
            store,
            limiter: Arc::new(crate::ratelimit::MemoryIssuanceLimiter::new(
                crate::ratelimit::Quota {
                    limit: 10,
                    window_secs: 3600,
                },
            )),
            oidc: Arc::new(OidcClient::from_parts(
                Url::parse(
                    "http://kc.local.kronus.network/realms/devel/protocol/openid-connect/auth",
                )
                .expect("valid authorize URL"),
                "vsm".to_owned(),
                Url::parse("http://localhost/auth/callback").expect("valid callback URL"),
            )),
            vault: test_vault(),
        };

        crate::web::router(state)
    }

    /// Builds the router with a real `OidcClient` discovered from a mock provider.
    async fn app_with_provider(
        store: Arc<dyn SessionStore>,
        server: &MockServer,
        crypto: &Arc<SessionCrypto>,
    ) -> Router {
        let config = crate::oidc::test_support::config(&server.uri());
        let oidc = Arc::new(OidcClient::new(&config).await.expect("discovery succeeds"));
        let state = AppState {
            crypto: Arc::clone(crypto),
            config: Arc::new(config),
            mappings: Arc::new(Vec::<Mapping>::new()),
            store,
            limiter: Arc::new(crate::ratelimit::MemoryIssuanceLimiter::new(
                crate::ratelimit::Quota {
                    limit: 10,
                    window_secs: 3600,
                },
            )),
            oidc,
            vault: test_vault(),
        };
        crate::web::router(state)
    }

    /// Builds the router with a client whose startup discovery failed.
    /// `retry_backoff` controls how soon login may retry discovery.
    async fn app_with_failed_discovery(
        store: Arc<dyn SessionStore>,
        server: &MockServer,
        retry_backoff: Duration,
        crypto: &Arc<SessionCrypto>,
    ) -> Router {
        let config = crate::oidc::test_support::config(&server.uri());
        let oidc = Arc::new(
            OidcClient::new_with_retry_backoff_for_tests(&config, retry_backoff)
                .await
                .expect("discovery failure must not abort startup"),
        );
        let state = AppState {
            crypto: Arc::clone(crypto),
            config: Arc::new(config),
            mappings: Arc::new(Vec::<Mapping>::new()),
            store,
            limiter: Arc::new(crate::ratelimit::MemoryIssuanceLimiter::new(
                crate::ratelimit::Quota {
                    limit: 10,
                    window_secs: 3600,
                },
            )),
            oidc,
            vault: test_vault(),
        };
        crate::web::router(state)
    }

    async fn send(router: Router, method: Method, uri: &str) -> Response {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .expect("valid request");
        router.oneshot(request).await.expect("handler responds")
    }

    /// Signs a cookie value with the key the router derives from SESSION_SECRET.
    fn signed_cookie_value(name: &str, value: &str) -> String {
        let mut jar = cookie::CookieJar::new();
        jar.signed_mut(&crate::session::signing_key("itsasecret"))
            .add((name.to_owned(), value.to_owned()));
        jar.get(name)
            .expect("signed cookie is present")
            .value()
            .to_owned()
    }

    async fn send_with_cookie(
        router: Router,
        method: Method,
        uri: &str,
        name: &str,
        value: &str,
    ) -> Response {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, format!("{name}={value}"))
            .body(Body::empty())
            .expect("valid request");
        router.oneshot(request).await.expect("handler responds")
    }

    const TEST_RECORD_SECRET: &str = "itsasecret-record-value-0123456789";

    fn test_crypto() -> Arc<SessionCrypto> {
        Arc::new(SessionCrypto::from_secret(TEST_RECORD_SECRET.as_bytes()))
    }

    fn now_u64() -> u64 {
        unix_now() as u64
    }

    /// Builds the value of `oidc_pending` as the browser receives it from
    /// `/auth/login`: the sealed pending login is added to the private jar,
    /// which encrypts it a second time. Mirroring both layers here keeps the
    /// handler tests faithful to the real redirect flow.
    fn pending_cookie_value_at(crypto: &SessionCrypto, issued_at: u64, state: &str) -> String {
        let sealed = seal_pending(
            crypto,
            &PendingLogin {
                state: state.to_owned(),
                nonce: "some-nonce".to_owned(),
                pkce_verifier: "some-verifier".to_owned(),
                issued_at,
            },
        );
        let mut jar = cookie::CookieJar::new();
        jar.private_mut(crypto.cookie_key())
            .add((PENDING_COOKIE_NAME.to_owned(), sealed));
        jar.get(PENDING_COOKIE_NAME)
            .expect("private cookie is present")
            .value()
            .to_owned()
    }

    fn pending_cookie_value(crypto: &SessionCrypto) -> String {
        pending_cookie_value_at(crypto, now_u64(), "good-state")
    }

    /// Sends one `Cookie` header with several signed cookies and a raw body,
    /// mirroring the form POST the browser sends for logout.
    async fn send_with_cookies_and_body(
        router: Router,
        method: Method,
        uri: &str,
        cookies: &[(&str, &str)],
        body: &str,
    ) -> Response {
        let mut builder = Request::builder().method(method).uri(uri);
        if !cookies.is_empty() {
            let header_value = cookies
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("; ");
            builder = builder.header(header::COOKIE, header_value);
        }
        let request = builder
            .body(Body::from(body.to_owned()))
            .expect("valid request");
        router.oneshot(request).await.expect("handler responds")
    }

    fn set_cookies(response: &Response) -> Vec<String> {
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().expect("cookie header is text").to_owned())
            .collect()
    }

    /// Counts token endpoint calls, so a rejected callback can be proven to
    /// have failed before any code exchange with the provider.
    async fn token_requests(server: &MockServer) -> usize {
        server
            .received_requests()
            .await
            .expect("wiremock records requests")
            .iter()
            .filter(|request| request.url.path() == "/token")
            .count()
    }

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

    fn unix_now() -> f64 {
        time::OffsetDateTime::now_utc().unix_timestamp_nanos() as f64 / 1_000_000_000.0
    }

    #[tokio::test]
    async fn callback_rejects_bad_state() {
        let crypto = test_crypto();
        let store = Arc::new(CountingStore::new());

        let response = send(
            app(store.clone(), &crypto),
            Method::GET,
            "/auth/callback?state=bad-state&code=some-code",
        )
        .await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().get(header::SET_COOKIE).is_none());
        assert_eq!(store.puts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn callback_rejects_token_response_without_id_token() {
        let crypto = test_crypto();
        let server = MockServer::start().await;
        crate::oidc::test_support::mount_provider(
            &server,
            json!({
                "access_token": "access-token-value",
                "token_type": "Bearer",
                "expires_in": 3600,
            }),
            0,
        )
        .await;
        let store = Arc::new(CountingStore::new());

        let response = send_with_cookie(
            app_with_provider(store.clone(), &server, &crypto).await,
            Method::GET,
            "/auth/callback?state=good-state&code=some-code",
            PENDING_COOKIE_NAME,
            &pending_cookie_value(&crypto),
        )
        .await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().get(header::SET_COOKIE).is_none());
        assert_eq!(store.puts.load(Ordering::SeqCst), 0);
        server.verify().await;
    }

    #[tokio::test]
    async fn callback_with_mismatched_pending_cookie_is_rejected() {
        let crypto = test_crypto();
        let store = Arc::new(CountingStore::new());

        let response = send_with_cookie(
            app(store.clone(), &crypto),
            Method::GET,
            "/auth/callback?state=good-state&code=some-code",
            PENDING_COOKIE_NAME,
            &pending_cookie_value_at(&crypto, now_u64(), "another-state"),
        )
        .await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().get(header::SET_COOKIE).is_none());
        assert_eq!(store.puts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn callback_with_tampered_pending_cookie_is_rejected() {
        let crypto = test_crypto();
        let server = MockServer::start().await;
        let base = server.uri();
        crate::oidc::test_support::mount_provider(
            &server,
            json!({
                "access_token": "access-token-value",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": crate::oidc::test_support::signed_id_token(&base, "some-nonce"),
            }),
            0,
        )
        .await;
        let store = Arc::new(CountingStore::new());

        // Sealed with a different key: the router cannot authenticate or
        // decrypt it, so it must never reach the code exchange.
        let other = SessionCrypto::from_secret(b"a-different-record-secret-value-12345");
        let tampered = pending_cookie_value_at(&other, now_u64(), "good-state");

        let response = send_with_cookie(
            app_with_provider(store.clone(), &server, &crypto).await,
            Method::GET,
            "/auth/callback?state=good-state&code=some-code",
            PENDING_COOKIE_NAME,
            &tampered,
        )
        .await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(set_cookies(&response).is_empty());
        assert_eq!(store.puts.load(Ordering::SeqCst), 0);
        assert_eq!(
            token_requests(&server).await,
            0,
            "a tampered pending cookie must not trigger a code exchange"
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn login_sets_encrypted_pending_cookie() {
        let crypto = test_crypto();
        let store = Arc::new(CountingStore::new());

        let response = send(app(store.clone(), &crypto), Method::GET, "/auth/login").await;

        assert_eq!(response.status(), StatusCode::FOUND);
        let set_cookie = response
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .expect("login sets a pending cookie")
            .to_owned();
        assert!(set_cookie.starts_with("oidc_pending="), "{set_cookie}");
        assert!(set_cookie.contains("HttpOnly"), "{set_cookie}");
        assert!(set_cookie.contains("SameSite=Strict"), "{set_cookie}");
        assert!(set_cookie.contains("Path=/"), "{set_cookie}");
        assert!(set_cookie.contains("Max-Age=600"), "{set_cookie}");
        assert_eq!(store.ops(), 0, "login must not touch the session store");

        let location = response
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .expect("login redirects to the provider");
        let query = Url::parse(location).expect("valid authorization URL");
        let state = query
            .query_pairs()
            .find(|(key, _)| key == "state")
            .map(|(_, value)| value.into_owned())
            .expect("authorization request carries state");
        let cookie_value = set_cookie
            .split(';')
            .next()
            .expect("cookie pair")
            .strip_prefix("oidc_pending=")
            .expect("cookie name");
        assert!(
            !cookie_value.contains(&state) && cookie_value.len() > 32,
            "the pending cookie must be opaque ciphertext: {cookie_value}"
        );
    }

    #[tokio::test]
    async fn callback_with_matching_cookie_creates_session_and_clears_pending_cookie() {
        let crypto = test_crypto();
        let server = MockServer::start().await;
        let base = server.uri();
        crate::oidc::test_support::mount_provider(
            &server,
            json!({
                "access_token": "access-token-value",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": crate::oidc::test_support::signed_id_token(&base, "some-nonce"),
            }),
            1,
        )
        .await;
        let store = Arc::new(CountingStore::new());

        let response = send_with_cookie(
            app_with_provider(store.clone(), &server, &crypto).await,
            Method::GET,
            "/auth/callback?state=good-state&code=some-code",
            PENDING_COOKIE_NAME,
            &pending_cookie_value(&crypto),
        )
        .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok()),
            Some("/")
        );
        let cookies = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().expect("cookie header is text").to_owned())
            .collect::<Vec<String>>();
        assert!(
            cookies.iter().any(|cookie| cookie.starts_with("session=")),
            "a successful callback must issue a session: {cookies:?}"
        );
        assert!(
            cookies
                .iter()
                .any(|cookie| cookie.starts_with("oidc_pending=") && cookie.contains("Max-Age=0")),
            "a successful callback must clear the pending cookie: {cookies:?}"
        );
        assert_eq!(store.puts.load(Ordering::SeqCst), 1);
        let ttl = store.last_ttl();
        assert!((3598..=3600).contains(&ttl), "unexpected token TTL: {ttl}");
        server.verify().await;
    }

    /// End-to-end through the handlers: the cookie issued by `/auth/login`
    /// must open in `/auth/callback`, exactly as in a browser redirect. The
    /// token stub is mounted after login because the nonce is generated there.
    #[tokio::test]
    async fn login_cookie_is_accepted_by_callback() {
        let crypto = test_crypto();
        let server = MockServer::start().await;
        let base = server.uri();
        crate::oidc::test_support::mount_provider(&server, json!({}), 1).await;
        let store = Arc::new(CountingStore::new());
        let router = app_with_provider(store.clone(), &server, &crypto).await;

        let login = send(router.clone(), Method::GET, "/auth/login").await;
        assert_eq!(login.status(), StatusCode::FOUND);
        let set_cookie = set_cookies(&login)
            .into_iter()
            .find(|value| value.starts_with("oidc_pending="))
            .expect("login sets a pending cookie");
        let pending_value = set_cookie
            .split(';')
            .next()
            .expect("cookie pair")
            .strip_prefix("oidc_pending=")
            .expect("cookie name")
            .to_owned();
        let location = login
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .expect("login redirects to the provider")
            .to_owned();
        let authorize = Url::parse(&location).expect("valid authorization URL");
        let state = authorize
            .query_pairs()
            .find(|(key, _)| key == "state")
            .map(|(_, value)| value.into_owned())
            .expect("authorization request carries state");
        let nonce = authorize
            .query_pairs()
            .find(|(key, _)| key == "nonce")
            .map(|(_, value)| value.into_owned())
            .expect("authorization request carries nonce");

        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "access-token-value",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": crate::oidc::test_support::signed_id_token(&base, &nonce),
            })))
            .with_priority(1)
            .mount(&server)
            .await;

        let response = send_with_cookie(
            router,
            Method::GET,
            &format!("/auth/callback?state={state}&code=some-code"),
            PENDING_COOKIE_NAME,
            &pending_value,
        )
        .await;

        assert_eq!(
            response.status(),
            StatusCode::FOUND,
            "the cookie from /auth/login must pass the pending-login stage"
        );
        assert!(
            set_cookies(&response)
                .iter()
                .any(|value| value.starts_with("session=")),
            "a successful callback must issue a session"
        );
        assert_eq!(store.puts.load(Ordering::SeqCst), 1);
        server.verify().await;
    }

    #[test]
    fn token_ttl_uses_expires_at_minus_now() {
        assert_eq!(super::token_ttl_secs(1_000.0, 990.0), 10);
        assert_eq!(super::token_ttl_secs(1_000.0, 990.5), 10);
        assert_eq!(super::token_ttl_secs(1_000.25, 990.0), 11);
        assert_eq!(super::token_ttl_secs(990.0, 1_000.0), 1);
        assert_eq!(super::token_ttl_secs(1_000.0, 1_000.0), 1);
        assert_eq!(super::token_ttl_secs(f64::NAN, 1_000.0), 1);
    }

    #[test]
    fn csrf_comparison_accepts_only_exact_tokens() {
        let expected = "csrf-token-value";
        assert!(bool::from(
            expected.as_bytes().ct_eq("csrf-token-value".as_bytes())
        ));
        assert!(!bool::from(
            "wrong-token".as_bytes().ct_eq(expected.as_bytes())
        ));
        assert!(!bool::from("".as_bytes().ct_eq(expected.as_bytes())));
    }

    #[tokio::test]
    async fn login_returns_502_when_discovery_failed() {
        let crypto = test_crypto();
        let server = MockServer::start().await;
        crate::oidc::test_support::mount_failing_discovery(&server).await;
        let store = Arc::new(CountingStore::new());

        let response = send(
            app_with_failed_discovery(store.clone(), &server, Duration::from_secs(5), &crypto)
                .await,
            Method::GET,
            "/auth/login",
        )
        .await;

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert!(response.headers().get(header::SET_COOKIE).is_none());
        assert_eq!(store.ops.load(Ordering::SeqCst), 0);
        assert_eq!(store.puts.load(Ordering::SeqCst), 0);
        server.verify().await;
    }

    #[tokio::test]
    async fn login_recovers_when_discovery_succeeds_after_startup_failure() {
        let crypto = test_crypto();
        let server = MockServer::start().await;
        crate::oidc::test_support::mount_failing_discovery(&server).await;
        let store = Arc::new(CountingStore::new());
        // Zero backoff: the provider becomes reachable immediately after boot.
        let router =
            app_with_failed_discovery(store.clone(), &server, Duration::ZERO, &crypto).await;
        server.verify().await;

        crate::oidc::test_support::mount_provider(&server, json!({}), 0).await;
        let response = send(router, Method::GET, "/auth/login").await;

        assert_eq!(response.status(), StatusCode::FOUND);
        let location = response
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .expect("login redirects to the provider");
        assert!(
            location.starts_with(&format!("{}/auth?", server.uri())),
            "unexpected authorization URL: {location}"
        );
        assert!(response.headers().get(header::SET_COOKIE).is_some());
        assert_eq!(store.ops(), 0, "login performs no store operations");
        server.verify().await;
    }

    #[tokio::test]
    async fn logout_get_is_405() {
        let crypto = test_crypto();
        let response = send(
            app(Arc::new(CountingStore::new()), &crypto),
            Method::GET,
            "/auth/logout",
        )
        .await;

        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            response
                .headers()
                .get(header::ALLOW)
                .and_then(|value| value.to_str().ok()),
            Some("POST")
        );
    }

    #[tokio::test]
    async fn anonymous_logout_is_idempotent() {
        let crypto = test_crypto();
        let response = send(
            app(Arc::new(CountingStore::new()), &crypto),
            Method::POST,
            "/auth/logout",
        )
        .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok()),
            Some("/")
        );
    }

    #[tokio::test]
    async fn logout_with_wrong_csrf_token_is_forbidden_and_preserves_session() {
        let crypto = test_crypto();
        let store = Arc::new(CountingStore::new());
        let uuid = "session-with-wrong-csrf";
        store
            .put(uuid, &token_record(unix_now() + 3600.0), 3600)
            .await
            .expect("seed succeeds");
        let cookie = signed_cookie_value("session", uuid);

        let response = send_with_cookies_and_body(
            app(store.clone(), &crypto),
            Method::POST,
            "/auth/logout",
            &[("session", &cookie)],
            "csrf_token=not-the-csrf-token",
        )
        .await;

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(
            set_cookies(&response).is_empty(),
            "a rejected logout must not clear the session cookie"
        );
        assert!(
            store.get(uuid).await.is_some(),
            "a rejected logout must preserve the token record"
        );
    }

    #[tokio::test]
    async fn logout_without_csrf_token_is_forbidden() {
        let crypto = test_crypto();
        let store = Arc::new(CountingStore::new());
        let uuid = "session-without-csrf";
        store
            .put(uuid, &token_record(unix_now() + 3600.0), 3600)
            .await
            .expect("seed succeeds");
        let cookie = signed_cookie_value("session", uuid);

        // Both a form without the field and an entirely empty body fail.
        for body in ["other=value", ""] {
            let response = send_with_cookies_and_body(
                app(store.clone(), &crypto),
                Method::POST,
                "/auth/logout",
                &[("session", &cookie)],
                body,
            )
            .await;

            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "unexpected status for body {body:?}"
            );
            assert!(set_cookies(&response).is_empty());
            assert!(store.get(uuid).await.is_some());
        }
    }

    #[tokio::test]
    async fn logout_with_valid_csrf_deletes_record_and_clears_cookie() {
        let crypto = test_crypto();
        let store = Arc::new(CountingStore::new());
        let uuid = "session-with-valid-csrf";
        store
            .put(uuid, &token_record(unix_now() + 3600.0), 3600)
            .await
            .expect("seed succeeds");
        let cookie = signed_cookie_value("session", uuid);

        let response = send_with_cookies_and_body(
            app(store.clone(), &crypto),
            Method::POST,
            "/auth/logout",
            &[("session", &cookie)],
            "csrf_token=csrf-token-value",
        )
        .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok()),
            Some("/")
        );
        let cookies = set_cookies(&response);
        assert!(
            cookies
                .iter()
                .any(|value| value.starts_with("session=") && value.contains("Max-Age=0")),
            "logout must clear the session cookie: {cookies:?}"
        );
        assert!(
            store.get(uuid).await.is_none(),
            "logout must delete the token record"
        );
    }

    #[tokio::test]
    async fn logout_with_missing_or_expired_session_is_idempotent() {
        let crypto = test_crypto();
        let store = Arc::new(CountingStore::new());

        // A signed cookie with no matching store record is treated as logged out.
        let missing_uuid = "session-with-no-record";
        let missing_cookie = signed_cookie_value("session", missing_uuid);
        let response = send_with_cookies_and_body(
            app(store.clone(), &crypto),
            Method::POST,
            "/auth/logout",
            &[("session", &missing_cookie)],
            "",
        )
        .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok()),
            Some("/")
        );
        assert!(set_cookies(&response).is_empty());

        // An expired record is invisible to the store, so even a wrong CSRF
        // token cannot make this anything other than a no-op redirect.
        let expired_uuid = "session-with-expired-record";
        store
            .put(expired_uuid, &token_record(unix_now() - 1.0), 60)
            .await
            .expect("seed succeeds");
        let expired_cookie = signed_cookie_value("session", expired_uuid);
        let response = send_with_cookies_and_body(
            app(store.clone(), &crypto),
            Method::POST,
            "/auth/logout",
            &[("session", &expired_cookie)],
            "csrf_token=not-the-csrf-token",
        )
        .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok()),
            Some("/")
        );
        assert!(set_cookies(&response).is_empty());
        assert!(store.get(expired_uuid).await.is_none());
    }

    #[tokio::test]
    async fn callback_rejects_replayed_pending_login() {
        let crypto = test_crypto();
        let server = MockServer::start().await;
        let base = server.uri();
        crate::oidc::test_support::mount_provider(
            &server,
            json!({
                "access_token": "access-token-value",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": crate::oidc::test_support::signed_id_token(&base, "some-nonce"),
            }),
            1,
        )
        .await;
        let store = Arc::new(CountingStore::new());
        let router = app_with_provider(store.clone(), &server, &crypto).await;
        let cookie = pending_cookie_value(&crypto);
        let uri = "/auth/callback?state=good-state&code=some-code";

        let first = send_with_cookie(
            router.clone(),
            Method::GET,
            uri,
            PENDING_COOKIE_NAME,
            &cookie,
        )
        .await;
        assert_eq!(first.status(), StatusCode::FOUND);
        assert_eq!(store.puts.load(Ordering::SeqCst), 1);

        let replay = send_with_cookie(router, Method::GET, uri, PENDING_COOKIE_NAME, &cookie).await;

        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
        assert!(
            set_cookies(&replay).is_empty(),
            "a replay must not issue a session cookie"
        );
        assert_eq!(
            store.puts.load(Ordering::SeqCst),
            1,
            "a replay must not create a second session"
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn callback_rejects_expired_pending_login() {
        let crypto = test_crypto();
        let server = MockServer::start().await;
        let base = server.uri();
        crate::oidc::test_support::mount_provider(
            &server,
            json!({
                "access_token": "access-token-value",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": crate::oidc::test_support::signed_id_token(&base, "some-nonce"),
            }),
            0,
        )
        .await;
        let store = Arc::new(CountingStore::new());

        let stale = pending_cookie_value_at(
            &crypto,
            now_u64() - PENDING_LOGIN_TTL_SECS - 1,
            "good-state",
        );
        let response = send_with_cookie(
            app_with_provider(store.clone(), &server, &crypto).await,
            Method::GET,
            "/auth/callback?state=good-state&code=some-code",
            PENDING_COOKIE_NAME,
            &stale,
        )
        .await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(set_cookies(&response).is_empty());
        assert_eq!(store.puts.load(Ordering::SeqCst), 0);
        assert_eq!(
            token_requests(&server).await,
            0,
            "a stale pending cookie must not trigger a code exchange"
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn callback_with_pending_cookie_but_no_state_is_rejected() {
        let crypto = test_crypto();
        let store = Arc::new(CountingStore::new());

        let response = send_with_cookie(
            app(store.clone(), &crypto),
            Method::GET,
            "/auth/callback?code=some-code",
            PENDING_COOKIE_NAME,
            &pending_cookie_value(&crypto),
        )
        .await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(set_cookies(&response).is_empty());
        assert_eq!(store.puts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn callback_without_code_redirects_and_consumes_pending_login() {
        let crypto = test_crypto();
        let store = Arc::new(CountingStore::new());

        let response = send_with_cookie(
            app(store.clone(), &crypto),
            Method::GET,
            "/auth/callback?state=good-state",
            PENDING_COOKIE_NAME,
            &pending_cookie_value(&crypto),
        )
        .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok()),
            Some("/")
        );
        assert_eq!(store.puts.load(Ordering::SeqCst), 0);
    }

    /// CONTRACT.MD §3.3: every callback mints a fresh session UUID and invalidates the session named by the incoming cookie (Tier 2 #8).
    #[tokio::test]
    async fn callback_rotates_session_uuid_and_deletes_old_session() {
        let crypto = test_crypto();
        let server = MockServer::start().await;
        let base = server.uri();
        crate::oidc::test_support::mount_provider(
            &server,
            json!({
                "access_token": "access-token-value",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": crate::oidc::test_support::signed_id_token(&base, "some-nonce"),
            }),
            1,
        )
        .await;
        let store = Arc::new(CountingStore::new());
        let existing_uuid = "existing-session-uuid";
        store
            .put(existing_uuid, &token_record(unix_now() + 3600.0), 3600)
            .await
            .expect("seed succeeds");

        let pending_cookie = pending_cookie_value(&crypto);
        let session_cookie = signed_cookie_value("session", existing_uuid);
        let cookies: [(&str, &str); 2] = [
            (PENDING_COOKIE_NAME, &pending_cookie),
            ("session", &session_cookie),
        ];

        let puts_before = store.puts.load(Ordering::SeqCst);
        let response = send_with_cookies_and_body(
            app_with_provider(store.clone(), &server, &crypto).await,
            Method::GET,
            "/auth/callback?state=good-state&code=some-code",
            &cookies,
            "",
        )
        .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        let issued = set_cookies(&response)
            .into_iter()
            .find(|value| value.starts_with("session="))
            .expect("callback issues a session cookie");
        let pair = issued.split(';').next().expect("cookie pair");
        let value = pair.strip_prefix("session=").expect("session value");
        let new_uuid = &value[value.len() - 32..];
        assert_ne!(
            new_uuid, existing_uuid,
            "the callback must mint a fresh UUID"
        );
        assert!(
            store.get(new_uuid).await.is_some(),
            "the new session record must be stored"
        );
        assert!(
            store.get(existing_uuid).await.is_none(),
            "the previous session must be invalidated"
        );
        assert_eq!(
            store.puts.load(Ordering::SeqCst),
            puts_before + 1,
            "the callback must store exactly one token record"
        );
        server.verify().await;
    }

    /// A signed cookie naming an already-expired or deleted session must not
    /// break a fresh login: deleting a missing record is a no-op.
    #[tokio::test]
    async fn callback_with_stale_session_cookie_still_succeeds() {
        let crypto = test_crypto();
        let server = MockServer::start().await;
        let base = server.uri();
        crate::oidc::test_support::mount_provider(
            &server,
            json!({
                "access_token": "access-token-value",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": crate::oidc::test_support::signed_id_token(&base, "some-nonce"),
            }),
            1,
        )
        .await;
        let store = Arc::new(CountingStore::new());
        // No record is seeded for this UUID.
        let stale_uuid = "gone-session-uuid";

        let pending_cookie = pending_cookie_value(&crypto);
        let session_cookie = signed_cookie_value("session", stale_uuid);
        let cookies: [(&str, &str); 2] = [
            (PENDING_COOKIE_NAME, &pending_cookie),
            ("session", &session_cookie),
        ];

        let puts_before = store.puts.load(Ordering::SeqCst);
        let response = send_with_cookies_and_body(
            app_with_provider(store.clone(), &server, &crypto).await,
            Method::GET,
            "/auth/callback?state=good-state&code=some-code",
            &cookies,
            "",
        )
        .await;

        assert_eq!(response.status(), StatusCode::FOUND);
        let issued = set_cookies(&response)
            .into_iter()
            .find(|value| value.starts_with("session="))
            .expect("callback issues a session cookie");
        let pair = issued.split(';').next().expect("cookie pair");
        let value = pair.strip_prefix("session=").expect("session value");
        let new_uuid = &value[value.len() - 32..];
        assert_ne!(new_uuid, stale_uuid);
        assert!(
            store.get(new_uuid).await.is_some(),
            "the new session record must be stored"
        );
        assert_eq!(
            store.puts.load(Ordering::SeqCst),
            puts_before + 1,
            "the callback must store exactly one token record"
        );
        server.verify().await;
    }

    /// A store whose token-record write always fails, to prove the old
    /// session is only deleted after a successful put.
    struct FailPutStore(CountingStore);

    #[async_trait]
    impl SessionStore for FailPutStore {
        async fn get(&self, uuid: &str) -> Option<TokenRecord> {
            self.0.get(uuid).await
        }

        async fn put(&self, _uuid: &str, _record: &TokenRecord, _ttl_secs: u64) -> Result<()> {
            Err(anyhow::anyhow!("token record store failed"))
        }

        async fn delete(&self, uuid: &str) -> Result<()> {
            self.0.delete(uuid).await
        }
    }

    /// CONTRACT.MD §3.3: a failed store must leave the current session alive.
    #[tokio::test]
    async fn callback_put_failure_preserves_existing_session() {
        let crypto = test_crypto();
        let server = MockServer::start().await;
        let base = server.uri();
        crate::oidc::test_support::mount_provider(
            &server,
            json!({
                "access_token": "access-token-value",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": crate::oidc::test_support::signed_id_token(&base, "some-nonce"),
            }),
            1,
        )
        .await;
        let store = Arc::new(FailPutStore(CountingStore::new()));
        let existing_uuid = "existing-session-uuid";
        store
            .0
            .put(existing_uuid, &token_record(unix_now() + 3600.0), 3600)
            .await
            .expect("seed succeeds");

        let pending_cookie = pending_cookie_value(&crypto);
        let session_cookie = signed_cookie_value("session", existing_uuid);
        let cookies: [(&str, &str); 2] = [
            (PENDING_COOKIE_NAME, &pending_cookie),
            ("session", &session_cookie),
        ];

        let response = send_with_cookies_and_body(
            app_with_provider(store.clone(), &server, &crypto).await,
            Method::GET,
            "/auth/callback?state=good-state&code=some-code",
            &cookies,
            "",
        )
        .await;

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            store.get(existing_uuid).await.is_some(),
            "a failed put must not invalidate the existing session"
        );
        server.verify().await;
    }

    /// Deletes fail for one chosen key. Every attempted delete is recorded so
    /// tests can prove that a failed rotation rolled the new record back.
    struct FailDeleteStore {
        inner: CountingStore,
        failing_key: String,
        deleted: std::sync::Mutex<Vec<String>>,
    }

    impl FailDeleteStore {
        fn new(failing_key: &str) -> Self {
            Self {
                inner: CountingStore::new(),
                failing_key: failing_key.to_owned(),
                deleted: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn deleted(&self) -> Vec<String> {
            self.deleted
                .lock()
                .expect("delete log lock is not poisoned")
                .clone()
        }
    }

    #[async_trait]
    impl SessionStore for FailDeleteStore {
        async fn get(&self, uuid: &str) -> Option<TokenRecord> {
            self.inner.get(uuid).await
        }

        async fn put(&self, uuid: &str, record: &TokenRecord, ttl_secs: u64) -> Result<()> {
            self.inner.put(uuid, record, ttl_secs).await
        }

        async fn delete(&self, uuid: &str) -> Result<()> {
            self.deleted
                .lock()
                .expect("delete log lock is not poisoned")
                .push(uuid.to_owned());
            if uuid == self.failing_key {
                return Err(anyhow::anyhow!("session delete failed"));
            }
            self.inner.delete(uuid).await
        }
    }

    /// A failed old-session delete must not issue a cookie or leave the new
    /// record behind: the user keeps the existing session instead.
    #[tokio::test]
    async fn callback_delete_failure_rolls_back_rotation() {
        let crypto = test_crypto();
        let server = MockServer::start().await;
        let base = server.uri();
        crate::oidc::test_support::mount_provider(
            &server,
            json!({
                "access_token": "access-token-value",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": crate::oidc::test_support::signed_id_token(&base, "some-nonce"),
            }),
            1,
        )
        .await;
        let existing_uuid = "existing-session-uuid";
        let store = Arc::new(FailDeleteStore::new(existing_uuid));
        store
            .inner
            .put(existing_uuid, &token_record(unix_now() + 3600.0), 3600)
            .await
            .expect("seed succeeds");

        let pending_cookie = pending_cookie_value(&crypto);
        let session_cookie = signed_cookie_value("session", existing_uuid);
        let cookies: [(&str, &str); 2] = [
            (PENDING_COOKIE_NAME, &pending_cookie),
            ("session", &session_cookie),
        ];

        let response = send_with_cookies_and_body(
            app_with_provider(store.clone(), &server, &crypto).await,
            Method::GET,
            "/auth/callback?state=good-state&code=some-code",
            &cookies,
            "",
        )
        .await;

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            set_cookies(&response)
                .iter()
                .all(|value| !value.starts_with("session=")),
            "a failed rotation must not issue a session cookie"
        );
        assert!(
            store.get(existing_uuid).await.is_some(),
            "the old session must survive a failed rotation"
        );
        let deleted = store.deleted();
        assert_eq!(deleted.len(), 2, "old and new records must both be deleted");
        assert_eq!(deleted[0], existing_uuid);
        assert_ne!(deleted[1], existing_uuid);
        assert!(
            store.get(&deleted[1]).await.is_none(),
            "the new record must be rolled back"
        );
        server.verify().await;
    }

    /// A failed logout delete must not clear the cookie or report success.
    #[tokio::test]
    async fn logout_delete_failure_preserves_session() {
        let crypto = test_crypto();
        let store = Arc::new(FailDeleteStore::new("session-with-failing-delete"));
        let uuid = "session-with-failing-delete";
        store
            .inner
            .put(uuid, &token_record(unix_now() + 3600.0), 3600)
            .await
            .expect("seed succeeds");
        let cookie = signed_cookie_value("session", uuid);

        let response = send_with_cookies_and_body(
            app(store.clone(), &crypto),
            Method::POST,
            "/auth/logout",
            &[("session", &cookie)],
            "csrf_token=csrf-token-value",
        )
        .await;

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            set_cookies(&response)
                .iter()
                .all(|value| !value.starts_with("session=")),
            "a failed delete must not clear the session cookie"
        );
        assert!(
            store.get(uuid).await.is_some(),
            "a failed delete must leave the session live"
        );
    }

    /// Userinfo that does not match the verified ID token subject must not
    /// produce a session at the handler boundary either.
    #[tokio::test]
    async fn callback_rejects_userinfo_with_mismatched_subject() {
        let crypto = test_crypto();
        let server = MockServer::start().await;
        let base = server.uri();
        crate::oidc::test_support::mount_provider_with_userinfo(
            &server,
            json!({
                "access_token": "access-token-value",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": crate::oidc::test_support::signed_id_token(&base, "some-nonce"),
            }),
            json!({
                "sub": "other-subject",
                "preferred_username": "testuser",
                "groups": ["/example"],
            }),
            1,
        )
        .await;
        let store = Arc::new(CountingStore::new());
        let pending_cookie = pending_cookie_value(&crypto);

        let response = send_with_cookie(
            app_with_provider(store.clone(), &server, &crypto).await,
            Method::GET,
            "/auth/callback?state=good-state&code=some-code",
            PENDING_COOKIE_NAME,
            &pending_cookie,
        )
        .await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(store.puts.load(Ordering::SeqCst), 0, "no session is issued");
        assert!(
            set_cookies(&response)
                .iter()
                .all(|value| !value.starts_with("session=")),
            "no session cookie is issued"
        );
        server.verify().await;
    }
}
