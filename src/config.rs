//! Loads and validates the VSM configuration files.
//!
//! Both files are read from paths supplied by the caller; `main` passes the
//! app-root-relative defaults (`config/vsm/app.json` and
//! `config/vsm/vpn_group_mapping.json`).

use std::collections::HashSet;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde_json::{Map, Value};
use url::Url;

use crate::ratelimit::Quota;

/// Minimum `SESSION_SECRET` length outside development, in bytes.
const MIN_PRODUCTION_SECRET_BYTES: usize = 32;

/// Validated Redis endpoint. Only DB 0 is supported; credentials and the
/// original URL never appear in logs or `Debug` output.
#[derive(Clone)]
pub struct RedisEndpoint {
    url: Url,
    redacted: String,
}

impl RedisEndpoint {
    /// Scheme used by the configured endpoint (`redis` or `rediss`).
    pub fn scheme(&self) -> &str {
        self.url.scheme()
    }

    /// Endpoint safe to log: scheme, host, port and DB, without userinfo.
    pub fn redacted(&self) -> &str {
        &self.redacted
    }

    /// Full URL for the Redis client. Never logged or formatted directly.
    pub fn connection_url(&self) -> &Url {
        &self.url
    }

    /// Builds the Redis client, using the validated PEM as the only trusted
    /// root when a custom CA is configured. Without one, the default trust
    /// store is used and hostname verification stays enabled in both cases.
    pub fn client(&self, ca_pem: Option<&str>) -> Result<redis::Client> {
        match ca_pem {
            Some(pem) => redis::Client::build_with_tls(
                self.connection_url().as_str(),
                redis::TlsCertificates {
                    root_cert: Some(pem.as_bytes().to_vec()),
                    client_tls: None,
                },
            )
            .map_err(|_| anyhow::anyhow!("failed to build the Redis TLS client")),
            None => redis::Client::open(self.connection_url().as_str())
                .map_err(|_| anyhow::anyhow!("failed to open the Redis client")),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_tests(url: &str) -> Self {
        let url = Url::parse(url).expect("valid test Redis URL");
        let redacted = format!(
            "{}://{}:{}/0",
            url.scheme(),
            url.host_str().expect("test host"),
            url.port().unwrap_or(6379)
        );
        Self { url, redacted }
    }
}

impl std::fmt::Debug for RedisEndpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.redacted)
    }
}

impl std::fmt::Display for RedisEndpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.redacted)
    }
}

/// Settings read from `config/vsm/app.json`.
#[derive(Clone)]
pub struct AppConfig {
    pub session_secret: String,
    pub env: String,
    pub hostname: String,
    pub redis_endpoint: RedisEndpoint,
    /// Long-lived root secret for token records and pending cookies. `None`
    /// means an ephemeral, per-process secret is generated at startup.
    pub record_secret: Option<String>,
    pub vault_url: Url,
    pub vault_ca: Option<String>,
    pub redis_ca: Option<String>,
    pub auth_issuer: Url,
    pub auth_client_id: String,
    pub auth_client_secret: String,
    pub auth_username_field: String,
    pub auth_groups_field: String,
    /// Number of profile issuances allowed per subject in one fixed window.
    pub issue_quota: Quota,
    /// Whether the first `X-Forwarded-For` hop may be used as the client IP.
    pub trust_proxy: bool,
}

impl AppConfig {
    /// Whether the app runs in the development environment.
    pub fn is_development(&self) -> bool {
        self.env == "development"
    }
}

/// Redacted `Debug`: secrets must never reach logs through a debug print.
impl std::fmt::Debug for AppConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AppConfig")
            .field("session_secret", &"<redacted>")
            .field("env", &self.env)
            .field("hostname", &self.hostname)
            .field("redis_endpoint", &self.redis_endpoint)
            .field(
                "record_secret",
                &self.record_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("vault_url", &self.vault_url)
            .field("vault_ca", &self.vault_ca.as_ref().map(|_| "<redacted>"))
            .field("redis_ca", &self.redis_ca.as_ref().map(|_| "<redacted>"))
            .field("auth_issuer", &self.auth_issuer)
            .field("auth_client_id", &self.auth_client_id)
            .field("auth_client_secret", &"<redacted>")
            .field("auth_username_field", &self.auth_username_field)
            .field("auth_groups_field", &self.auth_groups_field)
            .field("issue_quota", &self.issue_quota)
            .field("trust_proxy", &self.trust_proxy)
            .finish()
    }
}

/// One group-to-VPN-server mapping from `config/vsm/vpn_group_mapping.json`.
///
/// The `vault_*` fields are consumed by the download route; they are validated
/// here so a bad mapping aborts startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub vpn_server: String,
    pub idp_group: String,
    pub vault_metadata_mountpoint: String,
    pub vault_metadata_path: String,
    pub vault_pki_mountpoint: String,
    pub vault_jwt_role: String,
    pub vault_jwt_path: String,
}

/// Reads and validates the app config and the VPN group mappings.
///
/// Returns an error when either file is unreadable, is not valid JSON, is
/// missing a required key, contains an empty required value, has an invalid
/// port or absolute URL, or maps two servers to the same `vpn_server`.
pub fn load(app_path: &Path, mappings_path: &Path) -> Result<(AppConfig, Vec<Mapping>)> {
    let app_value = read_json(app_path)?;
    let app_object = app_value
        .as_object()
        .with_context(|| format!("{} must contain a JSON object", app_path.display()))?;
    let config = parse_app_config(app_object)?;

    let mappings_value = read_json(mappings_path)?;
    let entries = mappings_value
        .as_array()
        .with_context(|| format!("{} must contain a JSON array", mappings_path.display()))?;

    let mut mappings = Vec::with_capacity(entries.len());
    let mut seen_servers = HashSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let mapping = parse_mapping(entry).with_context(|| format!("mapping at index {index}"))?;
        if !seen_servers.insert(mapping.vpn_server.clone()) {
            bail!(
                "duplicate vpn_server `{}` in {}",
                mapping.vpn_server,
                mappings_path.display()
            );
        }
        tracing::info!(
            vpn_server = %mapping.vpn_server,
            idp_group = %mapping.idp_group,
            "loaded mapping"
        );
        mappings.push(mapping);
    }

    Ok((config, mappings))
}

fn parse_app_config(raw: &Map<String, Value>) -> Result<AppConfig> {
    let env = required_string(raw, "ENV")?;
    let is_development = env == "development";

    let session_secret = required_string(raw, "SESSION_SECRET")?;
    if session_secret.len() < MIN_PRODUCTION_SECRET_BYTES {
        if is_development {
            tracing::warn!(
                "SESSION_SECRET is shorter than {MIN_PRODUCTION_SECRET_BYTES} bytes; \
                 this is only acceptable in development"
            );
        } else {
            bail!(
                "SESSION_SECRET must be at least {MIN_PRODUCTION_SECRET_BYTES} bytes \
                 when ENV is not development"
            );
        }
    }

    Ok(AppConfig {
        session_secret,
        env,
        hostname: required_string(raw, "HOSTNAME")?,
        redis_endpoint: redis_endpoint(raw, is_development)?,
        record_secret: optional_string(raw, "REDIS_RECORD_SECRET")?,
        vault_url: absolute_url(raw, "VAULT_URL", !is_development)?,
        vault_ca: optional_ca_string(raw, "VAULT_CA")?,
        redis_ca: optional_ca_string(raw, "REDIS_CA")?,
        auth_issuer: absolute_url(raw, "AUTH_ISSUER", !is_development)?,
        auth_client_id: required_string(raw, "AUTH_CLIENT_ID")?,
        auth_client_secret: required_string(raw, "AUTH_CLIENT_SECRET")?,
        auth_username_field: required_string(raw, "AUTH_USERNAME_FIELD")?,
        auth_groups_field: required_string(raw, "AUTH_GROUPS_FIELD")?,
        issue_quota: Quota {
            limit: required_positive_u32(raw, "ISSUE_LIMIT_PER_HOUR")?,
            window_secs: required_positive_u64(raw, "ISSUE_WINDOW_SECS")?,
        },
        trust_proxy: optional_bool(raw, "TRUST_PROXY")?.unwrap_or(false),
    })
}

fn parse_mapping(entry: &Value) -> Result<Mapping> {
    let raw = entry
        .as_object()
        .context("mapping must contain a JSON object")?;

    Ok(Mapping {
        vpn_server: required_string(raw, "vpn_server")?,
        idp_group: required_string(raw, "idp_group")?,
        vault_metadata_mountpoint: required_string(raw, "vault_metadata_mountpoint")?,
        vault_metadata_path: required_string(raw, "vault_metadata_path")?,
        vault_pki_mountpoint: required_string(raw, "vault_pki_mountpoint")?,
        vault_jwt_role: required_string(raw, "vault_jwt_role")?,
        vault_jwt_path: required_string(raw, "vault_jwt_path")?,
    })
}

fn read_json(path: &Path) -> Result<Value> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read config file {}", path.display()))?;
    serde_json::from_str(&text)
        .with_context(|| format!("failed to parse config file {} as JSON", path.display()))
}

fn required_string(raw: &Map<String, Value>, key: &str) -> Result<String> {
    let value = raw
        .get(key)
        .with_context(|| format!("missing required key `{key}`"))?;
    let text = value
        .as_str()
        .with_context(|| format!("key `{key}` must be a string"))?;

    if text.trim().is_empty() {
        bail!("key `{key}` must not be empty");
    }

    Ok(text.to_owned())
}

fn optional_string(raw: &Map<String, Value>, key: &str) -> Result<Option<String>> {
    match raw.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.trim().is_empty() => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => bail!("key `{key}` must be a string"),
    }
}

/// Optional CA values treat an absent key as default trust, but an explicitly
/// configured empty value is a mistake: silently ignoring it would fail open.
/// The error names only the key so no configured value is echoed.
fn optional_ca_string(raw: &Map<String, Value>, key: &str) -> Result<Option<String>> {
    match raw.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.trim().is_empty() => {
            bail!("key `{key}` must not be empty")
        }
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => bail!("key `{key}` must be a string"),
    }
}

/// Resolves an optional custom CA from either inline PEM or a file path.
///
/// A trimmed value containing the certificate BEGIN marker is used as PEM;
/// anything else is read from the filesystem. The PEM is validated before it
/// is returned, and no error message includes the value or its contents.
pub(crate) fn ca_pem(value: Option<&str>) -> Result<Option<String>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let value = value.trim();
    let pem = if value.contains("-----BEGIN CERTIFICATE-----") {
        value.to_owned()
    } else {
        std::fs::read_to_string(value).context("failed to read the custom CA file")?
    };

    let mut certificates = 0usize;
    for certificate in rustls_pemfile::certs(&mut pem.as_bytes()) {
        certificate.map_err(|_| anyhow::anyhow!("invalid PEM in the custom CA"))?;
        certificates += 1;
    }
    if certificates == 0 {
        bail!("the configured custom CA contains no PEM certificates");
    }
    Ok(Some(pem))
}

fn required_positive_u32(raw: &Map<String, Value>, key: &str) -> Result<u32> {
    let value = raw
        .get(key)
        .with_context(|| format!("missing required key `{key}`"))?;
    let number = value
        .as_u64()
        .with_context(|| format!("key `{key}` must be a positive integer"))?;
    if number == 0 || number > u32::MAX as u64 {
        bail!("key `{key}` must be a positive integer");
    }
    Ok(number as u32)
}

fn required_positive_u64(raw: &Map<String, Value>, key: &str) -> Result<u64> {
    let value = raw
        .get(key)
        .with_context(|| format!("missing required key `{key}`"))?;
    let number = value
        .as_u64()
        .with_context(|| format!("key `{key}` must be a positive integer"))?;
    if number == 0 {
        bail!("key `{key}` must be a positive integer");
    }
    Ok(number)
}

fn optional_bool(raw: &Map<String, Value>, key: &str) -> Result<Option<bool>> {
    match raw.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => bail!("key `{key}` must be a boolean"),
    }
}

/// Validates `REDIS_URL` without ever echoing it: it may carry credentials.
/// Only DB 0, no query/fragment, and TLS plus credentials outside development.
fn redis_endpoint(raw: &Map<String, Value>, is_development: bool) -> Result<RedisEndpoint> {
    let text = required_string(raw, "REDIS_URL")?;
    let url = Url::parse(&text).with_context(|| "REDIS_URL is invalid")?;

    if !matches!(url.scheme(), "redis" | "rediss") {
        bail!("REDIS_URL must use the redis or rediss scheme");
    }
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("REDIS_URL must contain a host"))?;
    if !matches!(url.path(), "" | "/0") {
        bail!("REDIS_URL must use database 0 only");
    }
    if url.query().is_some() || url.fragment().is_some() {
        bail!("REDIS_URL must not contain a query or fragment");
    }
    if !is_development
        && (url.scheme() != "rediss" || url.username().is_empty() || url.password().is_none())
    {
        bail!("REDIS_URL must use rediss with credentials outside development");
    }

    let port = url.port().unwrap_or(6379);
    let redacted = format!("{}://{}:{}/0", url.scheme(), host, port);
    Ok(RedisEndpoint { url, redacted })
}

fn absolute_url(raw: &Map<String, Value>, key: &str, require_https: bool) -> Result<Url> {
    let text = required_string(raw, key)?;
    let url = Url::parse(&text).with_context(|| format!("`{key}` is not a valid URL: `{text}`"))?;

    if !url.has_host() {
        bail!("`{key}` must be an absolute URL with a host: `{text}`");
    }

    if require_https && url.scheme() != "https" {
        bail!("`{key}` must use HTTPS when ENV is not development: `{text}`");
    }

    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// The same self-signed EC CA used by the Vault tests: inline values must
    /// be parsed as PEM rather than mistaken for a filesystem path.
    const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
        MIIBbDCCARKgAwIBAgIUO023fiG5B/sykfylcl6sqJaDTlQwCgYIKoZIzj0EAwIw\n\
        HDEaMBgGA1UEAwwRVlNNIFRlc3QgVmF1bHQgQ0EwHhcNMjYxMTI2MTU0MzE4WhcN\n\
        MzYxMTIzMTU0MzE4WjAcMRowGAYDVQQDDBFWU00gVGVzdCBWYXVsdCBDQTBZMBMG\n\
        ByqGSM49AgEGCCqGSM49AwEHA0IABGjn4UydI9FBnMo2zivVY5603xAboskGzZ4Z\n\
        sjpppDXQDOn8/gLxJYMvbjV/TZ5fF/+Po9yjHcjcimX3JIiLqeujMjAwMB0GA1Ud\n\
        DgQWBBQpp0ak7u0xmCWSbuo7bCof1cKi2DAPBgNVHRMBAf8EBTADAQH/MAoGCCqG\n\
        SM49BAMCA0gAMEUCIGM5RTycZnwu2q7Pnu6BKY1MZGTefoBjBqdkqT52ojotAiEA\n\
        w/c6vpMjMgW1newC6V20GvazQXNZbrs0aEhWhyVElcM=\n\
        -----END CERTIFICATE-----\n";

    fn unique_ca_path(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock is after the unix epoch")
            .as_nanos();
        std::env::temp_dir().join(format!("vsm-ca-{label}-{}-{nanos}.pem", std::process::id()))
    }

    #[test]
    fn ca_pem_from_inline_value() {
        let value = format!("  {TEST_CA_PEM}  ");
        let pem = ca_pem(Some(&value)).expect("whitespace-wrapped inline PEM resolves");
        let pem = pem.as_deref().expect("inline PEM is present");
        assert!(
            pem.contains("-----BEGIN CERTIFICATE-----"),
            "unexpected PEM: {pem}"
        );
    }

    #[test]
    fn ca_pem_from_file_path() {
        let path = unique_ca_path("valid");
        std::fs::write(&path, TEST_CA_PEM).expect("test CA file written");
        let path_text = path.to_str().expect("UTF-8 temp path");

        let pem = ca_pem(Some(path_text)).expect("CA path resolves");
        assert!(pem
            .as_deref()
            .expect("file PEM is present")
            .contains("-----BEGIN CERTIFICATE-----"));

        std::fs::remove_file(&path).expect("test CA file removed");
    }

    #[test]
    fn ca_pem_rejects_missing_path() {
        let path = unique_ca_path("missing");
        let path_text = path.to_str().expect("UTF-8 temp path");

        let error = ca_pem(Some(path_text)).expect_err("missing CA path is rejected");
        let message = format!("{error:#}");
        assert!(
            !message.contains(path_text),
            "error echoes the path: {message}"
        );
        assert!(message.contains("custom CA"), "unexpected error: {message}");
    }

    #[test]
    fn ca_pem_rejects_value_without_certificates() {
        for value in [
            "not a pem",
            "-----BEGIN CERTIFICATE-----\nnot-base64!\n-----END CERTIFICATE-----",
        ] {
            let error = ca_pem(Some(value)).expect_err("a CA without certificates is rejected");
            let message = format!("{error:#}");
            assert!(message.contains("custom CA"), "unexpected error: {message}");
            assert!(
                !message.contains(value),
                "error echoes the value: {message}"
            );
        }
    }

    #[test]
    fn ca_pem_rejects_malformed_section_without_echoing_material() {
        const SENTINEL: &str = "SECRET_SENTINEL";
        let value = format!("{TEST_CA_PEM}-----BEGIN {SENTINEL}-----X\n");

        let error = ca_pem(Some(&value)).expect_err("malformed PEM section is rejected");
        let message = format!("{error:#}");
        assert!(
            !message.contains(SENTINEL),
            "error echoes PEM material: {message}"
        );
        assert!(
            message.contains("invalid PEM in the custom CA"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn config_reads_vault_ca_and_redis_ca() {
        let app = REFERENCE_APP.replace(
            "\"SESSION_SECRET\": \"itsasecret\"",
            "\"SESSION_SECRET\": \"itsasecret\",\n        \
             \"VAULT_CA\": \"-----BEGIN CERTIFICATE-----...\",\n        \
             \"REDIS_CA\": \"/tmp/ca.pem\"",
        );
        let (app_path, mappings_path) = write_fixtures("ca-keys", &app, REFERENCE_MAPPINGS);
        let (config, _) = load(&app_path, &mappings_path).expect("CA keys load");
        assert!(config.vault_ca.is_some(), "VAULT_CA is read");
        assert!(config.redis_ca.is_some(), "REDIS_CA is read");

        // The old key is not an alias: it must not populate either field.
        let legacy = REFERENCE_APP.replace(
            "\"SESSION_SECRET\": \"itsasecret\"",
            "\"SESSION_SECRET\": \"itsasecret\",\n        \
             \"CUSTOM_VAULT_CA\": \"/tmp/legacy.pem\"",
        );
        let (app_path, mappings_path) =
            write_fixtures("legacy-ca-key", &legacy, REFERENCE_MAPPINGS);
        let (config, _) = load(&app_path, &mappings_path).expect("legacy key is ignored");
        assert_eq!(config.vault_ca, None);
        assert_eq!(config.redis_ca, None);
    }

    #[test]
    fn config_rejects_empty_ca_values() {
        for key in ["VAULT_CA", "REDIS_CA"] {
            for (label, value) in [("empty", ""), ("whitespace", "   ")] {
                let app = REFERENCE_APP.replace(
                    "\"SESSION_SECRET\": \"itsasecret\"",
                    &format!("\"SESSION_SECRET\": \"itsasecret\",\n        \"{key}\": \"{value}\""),
                );
                let (app_path, mappings_path) = write_fixtures(
                    &format!("empty-{}-{}", key.to_lowercase(), label),
                    &app,
                    REFERENCE_MAPPINGS,
                );
                let error =
                    load(&app_path, &mappings_path).expect_err("empty CA values are rejected");
                let message = format!("{error:#}");
                assert!(message.contains(key), "error must name `{key}`: {message}");
                assert!(
                    message.contains("must not be empty"),
                    "unexpected error: {message}"
                );
                assert!(
                    !message.contains(&format!("\"{key}\": \"{value}\"")),
                    "error echoes the CA value: {message}"
                );
            }
        }
    }

    const REFERENCE_APP: &str = r#"{
        "HOSTNAME": "vsm.local.kronus.network",
        "REDIS_URL": "redis://localhost:6379/0",
        "REDIS_RECORD_SECRET": "devel-record-secret-value",
        "VAULT_URL": "http://hcv.local.kronus.network",
        "AUTH_ISSUER": "http://kc.local.kronus.network/realms/devel",
        "AUTH_CLIENT_ID": "vsm",
        "AUTH_CLIENT_SECRET": "devel1234",
        "AUTH_USERNAME_FIELD": "preferred_username",
        "AUTH_GROUPS_FIELD": "groups",
        "ISSUE_LIMIT_PER_HOUR": 10,
        "ISSUE_WINDOW_SECS": 3600,
        "TRUST_PROXY": false,
        "ENV": "development",
        "SESSION_SECRET": "itsasecret"
    }"#;

    /// Production variant of the reference fixture: HTTPS URLs and a
    /// sufficiently long session secret, so only the scheme is under test.
    fn production_app() -> String {
        REFERENCE_APP
            .replace("\"ENV\": \"development\"", "\"ENV\": \"production\"")
            .replace(
                "\"SESSION_SECRET\": \"itsasecret\"",
                "\"SESSION_SECRET\": \"production-session-secret-0123456789abcdef\"",
            )
            .replace(
                "redis://localhost:6379/0",
                "rediss://user:password@redis.example.com:6379/0",
            )
            .replace(
                "http://hcv.local.kronus.network",
                "https://hcv.local.kronus.network",
            )
            .replace(
                "http://kc.local.kronus.network",
                "https://kc.local.kronus.network",
            )
    }

    const REFERENCE_MAPPINGS: &str = r#"[
        {
            "vpn_server": "myserver",
            "idp_group": "/example",
            "vault_metadata_mountpoint": "vpnmeta",
            "vault_metadata_path": "develmeta",
            "vault_pki_mountpoint": "vpn/devel",
            "vault_jwt_role": "test-role",
            "vault_jwt_path": "jwt"
        },
        {
            "vpn_server": "myserver2",
            "idp_group": "/example",
            "vault_metadata_mountpoint": "vpnmeta",
            "vault_metadata_path": "develmeta",
            "vault_pki_mountpoint": "vpn/devel",
            "vault_jwt_role": "test-role",
            "vault_jwt_path": "jwt"
        }
    ]"#;

    /// Writes the two config files into a uniquely named temp directory so the
    /// four tests can run in parallel.
    fn write_fixtures(tag: &str, app_json: &str, mappings_json: &str) -> (PathBuf, PathBuf) {
        let unique = format!(
            "vsm-config-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock is before the unix epoch")
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).expect("create fixture directory");

        let app_path = dir.join("app.json");
        let mappings_path = dir.join("vpn_group_mapping.json");
        std::fs::write(&app_path, app_json).expect("write app fixture");
        std::fs::write(&mappings_path, mappings_json).expect("write mappings fixture");

        (app_path, mappings_path)
    }

    #[test]
    fn accepts_reference_config() {
        let (app_path, mappings_path) =
            write_fixtures("accepts", REFERENCE_APP, REFERENCE_MAPPINGS);

        let (config, mappings) = load(&app_path, &mappings_path).expect("reference config loads");

        assert_eq!(config.redis_endpoint.redacted(), "redis://localhost:6379/0");
        assert_eq!(
            config.record_secret.as_deref(),
            Some("devel-record-secret-value")
        );
        assert_eq!(mappings.len(), 2);
        assert!(config.is_development());
        assert_eq!(config.auth_username_field, "preferred_username");
        assert_eq!(config.auth_groups_field, "groups");
        assert_eq!(config.issue_quota.limit, 10);
        assert_eq!(config.issue_quota.window_secs, 3600);
        assert!(!config.trust_proxy);
    }

    #[test]
    fn development_allows_http_urls() {
        let (app_path, mappings_path) =
            write_fixtures("development-http", REFERENCE_APP, REFERENCE_MAPPINGS);

        let (config, _) = load(&app_path, &mappings_path).expect("development HTTP URLs load");

        assert!(config.is_development());
        assert_eq!(config.vault_url.scheme(), "http");
        assert_eq!(config.auth_issuer.scheme(), "http");
    }

    #[test]
    fn accepts_https_urls_outside_development() {
        let app = production_app();
        let (app_path, mappings_path) =
            write_fixtures("production-https", &app, REFERENCE_MAPPINGS);

        let (config, _) = load(&app_path, &mappings_path).expect("production HTTPS URLs load");

        assert!(!config.is_development());
        assert_eq!(config.vault_url.scheme(), "https");
        assert_eq!(config.auth_issuer.scheme(), "https");
        assert_eq!(config.redis_endpoint.scheme(), "rediss");
    }

    #[test]
    fn rejects_http_vault_url_outside_development() {
        let app = production_app().replace(
            "https://hcv.local.kronus.network",
            "http://hcv.local.kronus.network",
        );
        let (app_path, mappings_path) =
            write_fixtures("production-http-vault", &app, REFERENCE_MAPPINGS);

        let error = load(&app_path, &mappings_path).expect_err("HTTP VAULT_URL is rejected");

        let message = format!("{error:#}");
        assert!(
            message.contains("VAULT_URL") && message.contains("HTTPS"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn rejects_http_auth_issuer_outside_development() {
        let app = production_app().replace(
            "https://kc.local.kronus.network",
            "http://kc.local.kronus.network",
        );
        let (app_path, mappings_path) =
            write_fixtures("production-http-issuer", &app, REFERENCE_MAPPINGS);

        let error = load(&app_path, &mappings_path).expect_err("HTTP AUTH_ISSUER is rejected");

        let message = format!("{error:#}");
        assert!(
            message.contains("AUTH_ISSUER") && message.contains("HTTPS"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn rejects_duplicate_vpn_server() {
        let duplicate_mappings = r#"[
            {
                "vpn_server": "myserver",
                "idp_group": "/example",
                "vault_metadata_mountpoint": "vpnmeta",
                "vault_metadata_path": "develmeta",
                "vault_pki_mountpoint": "vpn/devel",
                "vault_jwt_role": "test-role",
                "vault_jwt_path": "jwt"
            },
            {
                "vpn_server": "myserver",
                "idp_group": "/example2",
                "vault_metadata_mountpoint": "vpnmeta",
                "vault_metadata_path": "develmeta",
                "vault_pki_mountpoint": "vpn/devel",
                "vault_jwt_role": "test-role",
                "vault_jwt_path": "jwt"
            }
        ]"#;
        let (app_path, mappings_path) =
            write_fixtures("duplicate", REFERENCE_APP, duplicate_mappings);

        let error = load(&app_path, &mappings_path).expect_err("duplicate servers are rejected");

        let message = format!("{error:#}");
        assert!(message.contains("duplicate"), "unexpected error: {message}");
    }

    #[test]
    fn rejects_missing_groups_field() {
        let app_without_groups = REFERENCE_APP.replace("\"AUTH_GROUPS_FIELD\": \"groups\",", "");
        let (app_path, mappings_path) =
            write_fixtures("missing-groups", &app_without_groups, REFERENCE_MAPPINGS);

        let error = load(&app_path, &mappings_path).expect_err("missing groups field is rejected");

        let message = format!("{error:#}");
        assert!(
            message.contains("AUTH_GROUPS_FIELD"),
            "unexpected error: {message}"
        );
    }

    /// Each invalid URL is rejected with a generic message that never echoes
    /// the value (which may contain credentials).
    #[test]
    fn validates_redis_url() {
        let cases = [
            ("http://localhost:6379/0", "scheme"),
            ("redis://", "host"),
            ("redis://localhost:6379/1", "database"),
            ("redis://localhost:6379/0?db=1", "query or fragment"),
            ("redis://localhost:6379/0#frag", "query or fragment"),
            ("not-a-url", "invalid"),
        ];
        for (url, expected) in cases {
            let app = REFERENCE_APP.replace("redis://localhost:6379/0", url);
            let (app_path, mappings_path) =
                write_fixtures(&format!("bad-url-{expected}"), &app, REFERENCE_MAPPINGS);
            let error = load(&app_path, &mappings_path).expect_err("invalid REDIS_URL is rejected");
            let message = format!("{error:#}");
            assert!(
                message.contains("REDIS_URL") && message.contains(expected),
                "unexpected error for {url}: {message}"
            );
            assert!(!message.contains(url), "error echoes the URL: {message}");
        }
    }

    #[test]
    fn production_redis_requires_tls_and_credentials() {
        let insecure = production_app().replace(
            "rediss://user:password@redis.example.com:6379/0",
            "redis://localhost:6379/0",
        );
        let (app_path, mappings_path) =
            write_fixtures("production-redis-insecure", &insecure, REFERENCE_MAPPINGS);
        let error = load(&app_path, &mappings_path).expect_err("insecure REDIS_URL is rejected");
        assert!(
            format!("{error:#}").contains("REDIS_URL"),
            "unexpected error: {error:#}"
        );

        let no_credentials = production_app().replace(
            "rediss://user:password@redis.example.com:6379/0",
            "rediss://redis.example.com:6379/0",
        );
        let (app_path, mappings_path) = write_fixtures(
            "production-redis-no-credentials",
            &no_credentials,
            REFERENCE_MAPPINGS,
        );
        let error = load(&app_path, &mappings_path).expect_err("missing credentials are rejected");
        assert!(
            format!("{error:#}").contains("REDIS_URL"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn redis_client_accepts_rediss_endpoint() {
        let endpoint = RedisEndpoint::for_tests("rediss://user:password@example.com:6379/0");
        let result = redis::Client::open(endpoint.connection_url().as_str());
        assert!(
            result.is_ok(),
            "rediss endpoint must be accepted by the Redis client: {:?}",
            result.err()
        );
    }

    #[test]
    fn redis_client_with_custom_ca_accepts_rediss() {
        let endpoint = RedisEndpoint::for_tests("rediss://user:pass@example.com:6379/0");
        let result = endpoint.client(Some(TEST_CA_PEM));
        assert!(
            result.is_ok(),
            "a validated custom CA must build a rediss client: {:?}",
            result.err()
        );
    }

    #[test]
    fn redis_client_build_error_drops_ca_material() {
        const SENTINEL: &str = "REDIS_CA_SECRET_SENTINEL";
        let endpoint = RedisEndpoint::for_tests("rediss://user:pass@example.com:6379/0");
        let pem = format!("-----BEGIN CERTIFICATE-----\n{SENTINEL}\n-----END CERTIFICATE-----\n");

        let error = endpoint
            .client(Some(&pem))
            .expect_err("an invalid CA PEM is rejected");
        let message = format!("{error:#}");
        assert!(
            !message.contains(SENTINEL),
            "error echoes CA material: {message}"
        );
        assert!(
            message.contains("failed to build the Redis TLS client"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn optional_record_secret_can_be_absent() {
        let app = REFERENCE_APP.replace(
            ",\n        \"REDIS_RECORD_SECRET\": \"devel-record-secret-value\"",
            "",
        );
        let (app_path, mappings_path) =
            write_fixtures("no-record-secret", &app, REFERENCE_MAPPINGS);
        let (config, _) = load(&app_path, &mappings_path).expect("absent secret is allowed");
        assert_eq!(config.record_secret, None);
    }

    /// Both quota values must be positive; a zero would either deny everyone
    /// or make the hash key immortal depending on which field was accepted.
    #[test]
    fn rejects_invalid_issue_quota() {
        for (label, replacement) in [
            ("limit", "\"ISSUE_LIMIT_PER_HOUR\": 0"),
            ("window", "\"ISSUE_WINDOW_SECS\": 0"),
            ("negative", "\"ISSUE_LIMIT_PER_HOUR\": -1"),
        ] {
            let app = match label {
                "limit" => REFERENCE_APP.replace("\"ISSUE_LIMIT_PER_HOUR\": 10", replacement),
                "window" => REFERENCE_APP.replace("\"ISSUE_WINDOW_SECS\": 3600", replacement),
                _ => REFERENCE_APP.replace("\"ISSUE_LIMIT_PER_HOUR\": 10", replacement),
            };
            let (app_path, mappings_path) =
                write_fixtures(&format!("bad-quota-{label}"), &app, REFERENCE_MAPPINGS);
            let error = load(&app_path, &mappings_path).expect_err("invalid quota is rejected");
            assert!(
                format!("{error:#}").contains("ISSUE_"),
                "unexpected error: {error:#}"
            );
        }
    }

    #[test]
    fn trust_proxy_defaults_to_false() {
        let app = REFERENCE_APP.replace("\"TRUST_PROXY\": false,\n", "");
        let (app_path, mappings_path) = write_fixtures("no-trust-proxy", &app, REFERENCE_MAPPINGS);
        let (config, _) =
            load(&app_path, &mappings_path).expect("config loads without TRUST_PROXY");
        assert!(!config.trust_proxy);
    }

    #[test]
    fn config_debug_and_endpoint_are_redacted() {
        let app = production_app();
        let (app_path, mappings_path) = write_fixtures("redaction", &app, REFERENCE_MAPPINGS);
        let (config, _) = load(&app_path, &mappings_path).expect("config loads");

        let endpoint_debug = format!("{:?}", config.redis_endpoint);
        let endpoint_display = format!("{}", config.redis_endpoint);
        let config_debug = format!("{config:?}");
        for rendered in [&endpoint_debug, &endpoint_display, &config_debug] {
            assert!(
                !rendered.contains("user:password@"),
                "leaked credentials: {rendered}"
            );
            assert!(!rendered.contains("user@"), "leaked username: {rendered}");
            assert!(
                !rendered.contains("production-session-secret"),
                "leaked SESSION_SECRET: {rendered}"
            );
            assert!(rendered.contains("rediss://redis.example.com:6379/0"));
        }
        assert!(!config_debug.contains("devel1234"), "leaked client secret");
        assert!(!config_debug.contains("devel-record-secret-value"));
    }

    #[test]
    fn redis_url_defaults_to_6379_when_port_is_omitted() {
        let app = REFERENCE_APP.replace("redis://localhost:6379/0", "redis://localhost/0");
        let (app_path, mappings_path) = write_fixtures("default-port", &app, REFERENCE_MAPPINGS);
        let (config, _) = load(&app_path, &mappings_path).expect("default port loads");
        assert_eq!(config.redis_endpoint.redacted(), "redis://localhost:6379/0");
    }

    #[test]
    fn shipped_app_config_fixtures_parse() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        for directory in ["vsm", "vsm-e2e"] {
            let app_path = root.join("config").join(directory).join("app.json");
            let mappings_path = root
                .join("config")
                .join(directory)
                .join("vpn_group_mapping.json");
            let (config, mappings) = load(&app_path, &mappings_path)
                .unwrap_or_else(|error| panic!("{} fails to load: {error:#}", app_path.display()));
            assert!(config.is_development());
            assert!(!mappings.is_empty());
            assert_eq!(config.vault_ca, None);
            assert_eq!(config.redis_ca, None);

            // The shipped fixtures document the default explicitly: `null`
            // means no custom CA (default trust), never an inline certificate.
            let text = std::fs::read_to_string(&app_path).expect("fixture is readable");
            assert!(
                text.contains("\"VAULT_CA\": null"),
                "{} must declare VAULT_CA: null",
                app_path.display()
            );
            assert!(
                text.contains("\"REDIS_CA\": null"),
                "{} must declare REDIS_CA: null",
                app_path.display()
            );
        }
    }
}
