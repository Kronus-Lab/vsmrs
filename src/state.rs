//! Shared application state for the web handlers.

use std::sync::Arc;

use axum::extract::FromRef;
use cookie::Key;

use crate::config::{AppConfig, Mapping};
use crate::oidc::OidcClient;
use crate::ratelimit::IssuanceLimiter;
use crate::session::{PendingCookieKey, SessionCrypto, SessionStore};
use crate::vault::VaultClient;

/// State shared by the web handlers and both cookie key sources.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub crypto: Arc<SessionCrypto>,
    pub mappings: Arc<Vec<Mapping>>,
    pub store: Arc<dyn SessionStore>,
    /// Shared per-subject issuance quota, backed by the same Redis endpoint.
    pub limiter: Arc<dyn IssuanceLimiter>,
    pub oidc: Arc<OidcClient>,
    pub vault: Arc<VaultClient>,
}

/// The `session` cookie keeps its SESSION_SECRET-derived signing key.
impl FromRef<AppState> for Key {
    fn from_ref(state: &AppState) -> Self {
        crate::session::signing_key(&state.config.session_secret)
    }
}

/// Pending logins use the shared provider's encryption half.
impl FromRef<AppState> for PendingCookieKey {
    fn from_ref(state: &AppState) -> Self {
        PendingCookieKey(state.crypto.cookie_key().clone())
    }
}
