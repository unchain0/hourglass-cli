#![expect(
    clippy::expect_used,
    reason = "integration tests fail fast when fixtures cannot be created"
)]

use std::os::unix::fs::PermissionsExt as _;
use std::process::Output;

use hourglass::auth::Authenticator;
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::process::Command;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn run_binary(
    binary: &str,
    args: &[&str],
    envs: &[(&str, String)],
    stdin: Option<&str>,
) -> Output {
    let mut command = Command::new(binary);
    command.args(args);
    for key in [
        "HOURGLASS_URL",
        "HOURGLASS_HGLOGIN_COOKIE",
        "HOURGLASS_XSRF_TOKEN",
        "WEBAUTHN_CREDENTIALS_PATH",
        "WEBAUTHN_TOKENS_PATH",
        "TOKENS_PATH",
        "CHROME_PROFILE_DIR",
        "CHROME_BIN",
        "CHROME_PATH",
        "DB_TYPE",
        "DB_PATH",
        "DATABASE_URL",
        "AUTO_REFRESH_TOKENS",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "TELEGRAM_BOT_TOKEN",
        "TELEGRAM_WHITELIST",
        "REFRESH_INTERVAL",
        "LOG_LEVEL",
    ] {
        command.env_remove(key);
    }
    for (key, value) in envs {
        command.env(key, value);
    }
    if stdin.is_some() {
        command.stdin(std::process::Stdio::piped());
    }
    command.stdout(std::process::Stdio::piped());
    command.stderr(std::process::Stdio::piped());
    let mut child = command.spawn().expect("spawn binary");
    if let Some(input) = stdin {
        use tokio::io::AsyncWriteExt as _;
        if let Some(mut handle) = child.stdin.take() {
            handle.write_all(input.as_bytes()).await.expect("stdin");
        }
    }
    child.wait_with_output().await.expect("wait binary")
}

#[tokio::test]
async fn setup_auth_bootstraps_from_environment_without_browser() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/auth/webauthn/register/begin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "publicKey": {
                "rp": {"id": "hourglass-app.com"},
                "user": {"id": "dXNlci1lbnY"},
                "challenge": "env-challenge"
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v0.2/auth/webauthn/register/finish"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let home = tempdir().expect("home");
    let output = run_binary(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[
            ("HOME", home.path().to_string_lossy().to_string()),
            ("HOURGLASS_URL", server.uri()),
            ("HOURGLASS_HGLOGIN_COOKIE", "env-login".into()),
            ("HOURGLASS_XSRF_TOKEN", "env-xsrf".into()),
        ],
        Some("no\n"),
    )
    .await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stdout={stdout}\nstderr={stderr}");
    assert!(
        stdout.contains("WebAuthn credential registered"),
        "{stdout}"
    );
    let config_dir = home.path().join(".hourglass-cli");
    let tokens_path = config_dir.join("auth-tokens.json");
    let credentials_path = config_dir.join("webauthn-credentials.json");
    assert!(tokens_path.exists());
    assert!(credentials_path.exists());
    for path in [&tokens_path, &credentials_path] {
        let mode = std::fs::metadata(path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{} mode", path.display());
    }
    let tokens: Value =
        serde_json::from_slice(&std::fs::read(&tokens_path).expect("tokens")).expect("json");
    assert_eq!(tokens["hg_login"], "env-login");
    assert_eq!(tokens["xsrf_token"], "env-xsrf");
    let creds: Value =
        serde_json::from_slice(&std::fs::read(&credentials_path).expect("creds")).expect("json");
    assert_eq!(creds["credentials"].as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn token_refresh_renews_expired_tokens() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/auth/webauthn/register/begin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "publicKey": {
                "rp": {"id": "hourglass-app.com"},
                "user": {"id": "dXNlci1yZWY"},
                "challenge": "c"
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v0.2/auth/webauthn/register/finish"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/auth/webauthn/login/begin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "publicKey": {"challenge": "refresh-challenge", "rpId": "hourglass-app.com"}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v0.2/auth/webauthn/login/finish"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("set-cookie", "hglogin=refresh-login; Path=/")
                .append_header("set-cookie", "X-Hourglass-XSRF-Token=refresh-xsrf; Path=/"),
        )
        .mount(&server)
        .await;
    let home = tempdir().expect("home");
    let config_dir = home.path().join(".hourglass-cli");
    std::fs::create_dir_all(&config_dir).expect("config");
    let credentials_path = config_dir.join("webauthn-credentials.json");
    let authenticator = Authenticator::new(&credentials_path, &server.uri()).expect("auth");
    authenticator
        .register("Hourglass CLI")
        .await
        .expect("register");
    let tokens_path = config_dir.join("auth-tokens.json");
    let expired = hourglass::Tokens {
        hg_login: "old-login".into(),
        xsrf_token: "old-xsrf".into(),
        expires_at: Some(chrono::Utc::now() - chrono::Duration::hours(1)),
        origin: Some(server.uri()),
    };
    std::fs::write(&tokens_path, serde_json::to_vec(&expired).expect("json")).expect("write");
    std::fs::set_permissions(&tokens_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");

    let output = run_binary(
        env!("CARGO_BIN_EXE_token-refresh"),
        &[],
        &[
            ("HOME", home.path().to_string_lossy().to_string()),
            ("HOURGLASS_URL", server.uri()),
            ("REFRESH_INTERVAL", "6h".into()),
        ],
        None,
    )
    .await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("Tokens renovados com sucesso"), "{stdout}");
    let tokens: Value =
        serde_json::from_slice(&std::fs::read(&tokens_path).expect("tokens")).expect("json");
    assert_eq!(tokens["hg_login"], "refresh-login");
    assert_eq!(tokens["xsrf_token"], "refresh-xsrf");
    let mode = std::fs::metadata(&tokens_path)
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[tokio::test]
async fn cli_once_reports_unimplemented_and_help_exits_zero() {
    let home = tempdir().expect("home");
    let db_path = home.path().join("prefs.db");
    let output = run_binary(
        env!("CARGO_BIN_EXE_cli"),
        &["-once"],
        &[
            ("HOME", home.path().to_string_lossy().to_string()),
            ("DB_TYPE", "sqlite".into()),
            ("DB_PATH", db_path.to_string_lossy().to_string()),
            ("AUTO_REFRESH_TOKENS", "false".into()),
            ("LOG_LEVEL", "error".into()),
        ],
        None,
    )
    .await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stdout.contains("runOnce not implemented") || stderr.contains("runOnce not implemented"),
        "stdout={stdout}\nstderr={stderr}"
    );
    assert!(db_path.exists());
    let mode = std::fs::metadata(&db_path)
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let output = run_binary(env!("CARGO_BIN_EXE_cli"), &["--help"], &[], None).await;
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Usage of cli"));
}

#[tokio::test]
async fn save_tokens_reports_missing_chrome_without_touching_secrets() {
    let home = tempdir().expect("home");
    let output = run_binary(
        env!("CARGO_BIN_EXE_save-tokens"),
        &[],
        &[
            ("HOME", home.path().to_string_lossy().to_string()),
            ("CHROME_BIN", "/nonexistent/chrome-binary".into()),
        ],
        None,
    )
    .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr.contains("failed to launch manual browser"),
        "{stderr}"
    );
    let mode = std::fs::metadata(home.path().join(".hourglass-cli"))
        .expect("dir")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);
}
