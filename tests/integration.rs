mod support;

use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use support::TestSession;

fn base_url() -> String {
    std::env::var("VSM_BASE_URL").unwrap_or_else(|_| "http://localhost:3000".to_string())
}

/// Client key type the integration stack is configured to issue.
///
/// The Vault role issues one key type for every server, so the stack and the
/// test run must agree before a download can be asserted deterministically.
/// `test/presetup/main.tf` defaults to RSA; stacks configured with
/// `client_key_type = "ec"` must export `CLIENT_KEY_TYPE=ec` (the same
/// convention the Cypress suite uses). `VSM_CLIENT_KEY_TYPE` is accepted as
/// an integration-specific alias.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientKeyType {
    Rsa,
    Ec,
}

impl ClientKeyType {
    fn from_env() -> Self {
        let value = ["VSM_CLIENT_KEY_TYPE", "CLIENT_KEY_TYPE"]
            .iter()
            .find_map(|name| std::env::var(name).ok())
            .unwrap_or_else(|| "rsa".to_owned());
        match value.trim().to_ascii_lowercase().as_str() {
            "rsa" => Self::Rsa,
            "ec" | "ecdsa" | "p256" => Self::Ec,
            other => panic!(
                "unsupported client key type `{other}`; set CLIENT_KEY_TYPE to `rsa` or `ec`"
            ),
        }
    }
}

/// Returns `false` when the stack issues the other key type, so the caller can
/// skip instead of asserting a contradictory expectation.
fn stack_issues(expected: ClientKeyType) -> bool {
    let actual = ClientKeyType::from_env();
    if actual != expected {
        eprintln!(
            "skipping: stack client key type is {actual:?}, not {expected:?} \
             (set CLIENT_KEY_TYPE to match the stack)"
        );
        return false;
    }
    true
}

/// Extract one complete PEM block from a rendered profile.
fn private_key_pem<'a>(profile: &'a str, label: &str) -> &'a str {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = profile
        .find(&begin)
        .unwrap_or_else(|| panic!("profile has no `{begin}` block: {profile}"));
    let block = &profile[start..];
    let finish = block
        .find(&end)
        .unwrap_or_else(|| panic!("profile has no `{end}` terminator: {profile}"));
    &block[..finish + end.len()]
}

#[tokio::test]
#[ignore = "requires the integration stack"]
async fn harness_login_and_logout() {
    let mut session = TestSession::new(Some(&base_url()));
    let mut idp = TestSession::new(None);
    support::login(&mut session, &mut idp).await;
    assert_eq!(session.get("/").await.status(), reqwest::StatusCode::OK);
    support::logout(&mut session).await;
    assert!(session.cookie("session").is_none());
}

#[tokio::test]
#[ignore = "requires the integration stack"]
async fn index_lists_allowed_servers() {
    let mut s = TestSession::new(Some(&base_url()));
    let mut idp = TestSession::new(None);
    support::login(&mut s, &mut idp).await;
    let response = s.get("/").await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = response.text().await.unwrap();
    assert!(body.contains("Logged in as: testuser"));
    assert!(body.contains("Download VPN Server Configuration"));
    for server in ["myserver", "myserver2", "myserver3"] {
        assert!(body.contains(server), "missing {server}");
    }
    assert!(!body.contains("myserver4"));
    support::logout(&mut s).await;
}

#[tokio::test]
#[ignore = "requires the integration stack"]
async fn index_expired_redirects_to_login() {
    let mut s = TestSession::new(Some(&base_url()));
    let mut idp = TestSession::new(None);
    support::login(&mut s, &mut idp).await;
    support::expire_session(&mut s).await;
    let r = s.get("/").await;
    assert_eq!(r.status(), reqwest::StatusCode::FOUND);
    assert_eq!(r.headers()[reqwest::header::LOCATION], "/auth/login");
    support::logout(&mut s).await;
}

#[tokio::test]
#[ignore = "requires the integration stack"]
async fn logout_when_anonymous_is_idempotent() {
    let mut s = TestSession::new(Some(&base_url()));
    assert!(s.cookie("session").is_none());
    let r = s.post_form("/auth/logout", &[("csrf_token", "")]).await;
    assert_eq!(r.status(), reqwest::StatusCode::FOUND);
    assert_eq!(r.headers()[reqwest::header::LOCATION], "/");
}

#[tokio::test]
#[ignore = "requires the integration stack"]
async fn whoami_requires_login() {
    let mut s = TestSession::new(Some(&base_url()));
    assert_eq!(
        s.get("/api/whoami").await.status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
#[ignore = "requires the integration stack"]
async fn whoami_returns_user_and_servers() {
    let mut s = TestSession::new(Some(&base_url()));
    let mut idp = TestSession::new(None);
    support::login(&mut s, &mut idp).await;
    let response = s.get("/api/whoami").await;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = response.text().await.unwrap();
    assert!(body.contains("testuser"));
    for server in ["myserver", "myserver2", "myserver3"] {
        assert!(body.contains(server), "missing {server}");
    }
    assert!(!body.contains("myserver4"));
    support::logout(&mut s).await;
}

#[tokio::test]
#[ignore = "requires the integration stack"]
async fn whoami_expired_is_unauthorized() {
    let mut s = TestSession::new(Some(&base_url()));
    let mut idp = TestSession::new(None);
    support::login(&mut s, &mut idp).await;
    support::expire_session(&mut s).await;
    assert_eq!(
        s.get("/api/whoami").await.status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    support::logout(&mut s).await;
}

#[tokio::test]
#[ignore = "requires the integration stack"]
async fn download_returns_ovpn_rsa_4096() {
    if !stack_issues(ClientKeyType::Rsa) {
        return;
    }
    let mut s = TestSession::new(Some(&base_url()));
    let mut idp = TestSession::new(None);
    support::login(&mut s, &mut idp).await;
    let token = s.csrf_token.clone().unwrap();
    let r = s
        .post_form("/api/servers/myserver", &[("csrf_token", &token)])
        .await;
    assert_eq!(r.status(), reqwest::StatusCode::OK);
    let disposition = r.headers()[reqwest::header::CONTENT_DISPOSITION].clone();
    let body = r.text().await.unwrap();
    assert!(body.contains("dev tun"));
    let key = private_key_pem(&body, "RSA PRIVATE KEY");
    let (label, der) = pem_rfc7468::decode_vec(key.as_bytes())
        .unwrap_or_else(|error| panic!("RSA private key is not valid PEM: {error}"));
    assert_eq!(label, "RSA PRIVATE KEY");
    let key = rsa::RsaPrivateKey::from_pkcs1_der(&der)
        .unwrap_or_else(|error| panic!("RSA private key is not PKCS#1: {error}"));
    assert_eq!(
        key.n().bits(),
        4096,
        "the reference stack's default client_key_type=rsa must render a 4096-bit RSA modulus"
    );
    assert_eq!(disposition, "attachment; filename=\"myserver.ovpn\"");
    support::logout(&mut s).await;
}

#[tokio::test]
#[ignore = "requires the integration stack"]
async fn download_returns_ovpn_ecdsa_p256() {
    if !stack_issues(ClientKeyType::Ec) {
        return;
    }
    let mut s = TestSession::new(Some(&base_url()));
    let mut idp = TestSession::new(None);
    support::login(&mut s, &mut idp).await;
    let token = s.csrf_token.clone().unwrap();
    let r = s
        .post_form("/api/servers/myserver", &[("csrf_token", &token)])
        .await;
    assert_eq!(r.status(), reqwest::StatusCode::OK);
    let body = r.text().await.unwrap();
    let key = private_key_pem(&body, "EC PRIVATE KEY");
    let (label, der) = pem_rfc7468::decode_vec(key.as_bytes())
        .unwrap_or_else(|error| panic!("EC private key is not valid PEM: {error}"));
    assert_eq!(label, "EC PRIVATE KEY");
    let key = p256::SecretKey::from_sec1_der(&der)
        .unwrap_or_else(|error| panic!("EC private key is not a P-256 SEC1 key: {error}"));
    assert_eq!(
        key.to_bytes().len(),
        32,
        "client_key_type=ec must render a 256-bit P-256 private scalar"
    );
    support::logout(&mut s).await;
}

#[tokio::test]
#[ignore = "requires the integration stack"]
async fn download_expired_is_unauthorized() {
    let mut s = TestSession::new(Some(&base_url()));
    let mut idp = TestSession::new(None);
    support::login(&mut s, &mut idp).await;
    support::expire_session(&mut s).await;
    let token = s.csrf_token.clone().unwrap();
    let r = s
        .post_form("/api/servers/myserver", &[("csrf_token", &token)])
        .await;
    assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED);
    support::logout(&mut s).await;
}

#[tokio::test]
#[ignore = "requires the integration stack"]
async fn download_anonymous_is_unauthorized() {
    let mut s = TestSession::new(Some(&base_url()));
    let r = s
        .post_form("/api/servers/myserver", &[("csrf_token", "")])
        .await;
    assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "requires the integration stack"]
async fn download_unknown_server_is_forbidden() {
    let mut s = TestSession::new(Some(&base_url()));
    let mut idp = TestSession::new(None);
    support::login(&mut s, &mut idp).await;
    let token = s.csrf_token.clone().unwrap();
    let r = s
        .post_form("/api/servers/mybadserver", &[("csrf_token", &token)])
        .await;
    assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);
    let content_type = r.headers()[reqwest::header::CONTENT_TYPE].clone();
    assert!(content_type.to_str().unwrap().starts_with("text/html"));
    assert!(r.text().await.unwrap().contains("Forbidden"));
    support::logout(&mut s).await;
}

#[tokio::test]
#[ignore = "requires the integration stack"]
async fn download_denied_server_is_forbidden() {
    let mut s = TestSession::new(Some(&base_url()));
    let mut idp = TestSession::new(None);
    support::login(&mut s, &mut idp).await;
    let token = s.csrf_token.clone().unwrap();
    let r = s
        .post_form("/api/servers/myserver4", &[("csrf_token", &token)])
        .await;
    assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);
    let content_type = r.headers()[reqwest::header::CONTENT_TYPE].clone();
    assert!(content_type.to_str().unwrap().starts_with("text/html"));
    assert!(r.text().await.unwrap().contains("Forbidden"));
    support::logout(&mut s).await;
}

#[tokio::test]
#[ignore = "requires the integration stack"]
async fn keycloak_enforces_pkce() {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let auth_url = "http://kc.local.kronus.network/realms/devel/protocol/openid-connect/auth";
    let redirect_uri = "http://vsm.local.kronus.network/auth/callback";
    let base_params = [
        ("client_id", "vsm"),
        ("response_type", "code"),
        ("scope", "openid email profile"),
        ("redirect_uri", redirect_uri),
        ("state", "pkce-enforcement-probe"),
        ("nonce", "pkce-enforcement-probe"),
    ];

    async fn assert_rejected(client: &reqwest::Client, url: reqwest::Url) {
        let resp = client.get(url).send().await.unwrap();
        assert_eq!(
            resp.status(),
            302,
            "invalid-PKCE probe must not reach the login form"
        );
        let location = resp.headers()["location"].to_str().unwrap();
        assert!(location.starts_with("http://vsm.local.kronus.network/auth/callback"));
        assert!(
            location.contains("error=invalid_request"),
            "expected OAuth error redirect, got {location}"
        );
        assert!(
            reqwest::Url::parse(location)
                .unwrap()
                .query_pairs()
                .all(|(k, _)| k != "code"),
            "no authorization code may be issued"
        );
    }

    // Probe 1: no code_challenge at all.
    let url = reqwest::Url::parse_with_params(auth_url, base_params).unwrap();
    assert_rejected(&client, url).await;

    // Probe 2: downgrade to plain — S256 is the only permitted method.
    let mut plain = base_params.to_vec();
    plain.push((
        "code_challenge",
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    ));
    plain.push(("code_challenge_method", "plain"));
    let url = reqwest::Url::parse_with_params(auth_url, plain).unwrap();
    assert_rejected(&client, url).await;

    // Probe 3: method present without a challenge — isolates the missing-challenge case with the method present.
    let mut missing_challenge = base_params.to_vec();
    missing_challenge.push(("code_challenge_method", "S256"));
    let url = reqwest::Url::parse_with_params(auth_url, missing_challenge).unwrap();
    assert_rejected(&client, url).await;

    // Positive control: valid S256 challenge reaches the login form.
    // Challenge = S256 of RFC 7636 App. B verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".
    let mut s256 = base_params.to_vec();
    s256.push((
        "code_challenge",
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    ));
    s256.push(("code_challenge_method", "S256"));
    let url = reqwest::Url::parse_with_params(auth_url, s256).unwrap();
    let resp = client.get(url).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.text().await.unwrap().contains("kc-login"));
}
