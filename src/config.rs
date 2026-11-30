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

/// Minimum `SESSION_SECRET` length outside development, in bytes.
const MIN_PRODUCTION_SECRET_BYTES: usize = 32;

/// Settings read from `config/vsm/app.json`.
#[derive(Clone)]
pub struct AppConfig {
    pub session_secret: String,
    pub env: String,
    pub hostname: String,
    pub redis_host: String,
    pub redis_port: u16,
    pub vault_url: Url,
    pub vault_ca: Option<String>,
    pub redis_ca: Option<String>,
    pub auth_issuer: Url,
    pub auth_client_id: String,
    pub auth_client_secret: String,
    pub auth_username_field: String,
    pub auth_groups_field: String,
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
            .field("redis_host", &self.redis_host)
            .field("redis_port", &self.redis_port)
            .field("vault_url", &self.vault_url)
            .field("vault_ca", &self.vault_ca.as_ref().map(|_| "<redacted>"))
            .field("redis_ca", &self.redis_ca.as_ref().map(|_| "<redacted>"))
            .field("auth_issuer", &self.auth_issuer)
            .field("auth_client_id", &self.auth_client_id)
            .field("auth_client_secret", &"<redacted>")
            .field("auth_username_field", &self.auth_username_field)
            .field("auth_groups_field", &self.auth_groups_field)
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

    let redis_port_text = required_string(raw, "REDIS_PORT")?;
    let redis_port = redis_port_text
        .parse::<u16>()
        .with_context(|| format!("REDIS_PORT `{redis_port_text}` is not a valid port"))?;

    Ok(AppConfig {
        session_secret,
        env,
        hostname: required_string(raw, "HOSTNAME")?,
        redis_host: required_string(raw, "REDIS_HOST")?,
        redis_port,
        vault_url: absolute_url(raw, "VAULT_URL", !is_development)?,
        vault_ca: optional_string(raw, "VAULT_CA")?,
        redis_ca: optional_string(raw, "REDIS_CA")?,
        auth_issuer: absolute_url(raw, "AUTH_ISSUER", !is_development)?,
        auth_client_id: required_string(raw, "AUTH_CLIENT_ID")?,
        auth_client_secret: required_string(raw, "AUTH_CLIENT_SECRET")?,
        auth_username_field: required_string(raw, "AUTH_USERNAME_FIELD")?,
        auth_groups_field: required_string(raw, "AUTH_GROUPS_FIELD")?,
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

    const REFERENCE_APP: &str = r#"{
        "HOSTNAME": "vsm.local.kronus.network",
        "REDIS_HOST": "localhost",
        "REDIS_PORT": "6379",
        "VAULT_URL": "http://hcv.local.kronus.network",
        "AUTH_ISSUER": "http://kc.local.kronus.network/realms/devel",
        "AUTH_CLIENT_ID": "vsm",
        "AUTH_CLIENT_SECRET": "devel1234",
        "AUTH_USERNAME_FIELD": "preferred_username",
        "AUTH_GROUPS_FIELD": "groups",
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

        assert_eq!(config.redis_port, 6379);
        assert_eq!(mappings.len(), 2);
        assert!(config.is_development());
        assert_eq!(config.auth_username_field, "preferred_username");
        assert_eq!(config.auth_groups_field, "groups");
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

    #[test]
    fn rejects_bad_port() {
        let app_with_bad_port =
            REFERENCE_APP.replace("\"REDIS_PORT\": \"6379\"", "\"REDIS_PORT\": \"not-a-port\"");
        let (app_path, mappings_path) =
            write_fixtures("bad-port", &app_with_bad_port, REFERENCE_MAPPINGS);

        let error = load(&app_path, &mappings_path).expect_err("invalid port is rejected");

        let message = format!("{error:#}");
        assert!(
            message.contains("REDIS_PORT"),
            "unexpected error: {message}"
        );
    }
}
