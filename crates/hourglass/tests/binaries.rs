//! Binary integration tests for the authentication utilities.

#![expect(
    clippy::expect_used,
    reason = "integration tests fail fast when fixtures cannot be created"
)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Output;

use hourglass::XSRF_HEADER;
use hourglass::auth::Authenticator;
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::process::Command;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const FAKE_CHROME_SCRIPT: &str = r#"#!/usr/bin/python3
import base64
import hashlib
import json
import os
import socket
import struct
import sys
import threading

def arg_value(prefix):
    for arg in sys.argv[1:]:
        if arg.startswith(prefix):
            return arg[len(prefix):]
    return None

if "--version" in sys.argv:
    print(os.environ.get("FAKE_CHROME_VERSION", "Google Chrome 131.0.0.0"))
    sys.exit(0)
if "--new-window" in sys.argv:
    blocker = os.environ.get("FAKE_CHROME_BLOCK_TOKENS")
    if blocker:
        os.makedirs(blocker, exist_ok=True)
    sys.exit(0)
raw_port = arg_value("--remote-debugging-port=")
if not raw_port:
    sys.exit(0)
port = int(raw_port)

def recv_exact(conn, size):
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            return None
        data += chunk
    return data

def ws_send(conn, payload):
    data = payload.encode()
    header = bytearray([0x81])
    if len(data) < 126:
        header.append(len(data))
    elif len(data) < 65536:
        header.append(126)
        header.extend(struct.pack("!H", len(data)))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", len(data)))
    conn.sendall(bytes(header) + data)

def ws_recv(conn):
    hdr = recv_exact(conn, 2)
    if not hdr:
        return None, None
    opcode = hdr[0] & 0x0F
    masked = hdr[1] & 0x80
    length = hdr[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", recv_exact(conn, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", recv_exact(conn, 8))[0]
    mask = recv_exact(conn, 4) if masked else b""
    payload = recv_exact(conn, length) or b""
    if masked:
        payload = bytes(payload[i] ^ mask[i % 4] for i in range(len(payload)))
    return opcode, payload

def ws_loop(conn):
    while True:
        opcode, payload = ws_recv(conn)
        if opcode is None or opcode == 8:
            return
        if opcode != 1:
            continue
        msg = json.loads(payload.decode())
        method = msg.get("method", "")
        result = {}
        if method == "Runtime.evaluate":
            expr = msg.get("params", {}).get("expression", "")
            if "authButtonSelectors" in expr:
                value = {
                    "url": "https://app.hourglass-app.com/v2/page/app",
                    "hasAuthButton": False,
                    "hasWebAuthnPrompt": False,
                    "isAuthenticatedUrl": True,
                }
                result = {"result": {"type": "object", "value": value}}
            else:
                result = {"result": {"type": "boolean", "value": True}}
        elif method == "Network.getAllCookies":
            expires = float(os.environ.get("FAKE_CHROME_EXPIRES", "1900000000"))
            cookies = []
            login = os.environ.get("FAKE_CHROME_HGLOGIN", "browser-login")
            xsrf = os.environ.get("FAKE_CHROME_XSRF", "browser-xsrf")
            xsrf_name = os.environ.get("FAKE_CHROME_XSRF_NAME", "")
            cookies.append({
                "name": "hglogin",
                "value": login,
                "session": False,
                "expires": expires,
            })
            if xsrf_name:
                cookies.append({
                    "name": xsrf_name,
                    "value": xsrf,
                    "session": False,
                    "expires": expires,
                })
            result = {"cookies": cookies}
        ws_send(conn, json.dumps({"id": msg.get("id"), "result": result}))

def handle(conn):
    try:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk
        text = data.decode("latin1")
        if "websocket" in text.lower():
            key = ""
            for line in text.split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            magic = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            accept = base64.b64encode(hashlib.sha1(magic.encode()).digest()).decode()
            conn.sendall((
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
            ).encode())
            ws_loop(conn)
        else:
            target = f"ws://127.0.0.1:{port}/devtools/page/1"
            body = json.dumps([{"type": "page", "webSocketDebuggerUrl": target}]).encode()
            conn.sendall((
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                + str(len(body)).encode() + b"\r\n\r\n" + body
            ))
    except Exception:
        pass
    finally:
        conn.close()

server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", port))
server.listen(8)
while True:
    client, _ = server.accept()
    threading.Thread(target=handle, args=(client,), daemon=True).start()
"#;

const FAKE_SCP_SCRIPT: &str = r#"#!/bin/sh
{
  printf '%s\n' "$@"
} >> "${FAKE_SCP_LOG:-/dev/null}"
if [ -n "${FAKE_SCP_FAIL_MATCH:-}" ]; then
  case "$*" in
    *"$FAKE_SCP_FAIL_MATCH"*) exit 1 ;;
  esac
fi
exit "${FAKE_SCP_STATUS:-0}"
"#;

fn write_fake_chrome(dir: &Path) -> String {
    let path = dir.join("fake-chrome");
    std::fs::write(&path, FAKE_CHROME_SCRIPT).expect("chrome script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path.to_string_lossy().to_string()
}

/// Wiremock responder that creates a directory before replying.
struct CreateDirOnFinish(std::path::PathBuf);

impl Respond for CreateDirOnFinish {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        std::fs::create_dir_all(&self.0).expect("create blocker");
        ResponseTemplate::new(200)
    }
}

fn write_fake_scp(dir: &Path) -> String {
    let path = dir.join("scp");
    std::fs::write(&path, FAKE_SCP_SCRIPT).expect("scp script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    format!(
        "{}:{}",
        dir.display(),
        std::env::var("PATH").unwrap_or_default()
    )
}

fn binary_command(binary: &str, args: &[&str], envs: &[(&str, String)], unset: &[&str]) -> Command {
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
        "REFRESH_INTERVAL",
        "LOG_LEVEL",
        "DISPLAY",
        "HOME",
        "FAKE_CHROME_VERSION",
        "FAKE_CHROME_EXPIRES",
        "FAKE_CHROME_HGLOGIN",
        "FAKE_CHROME_XSRF",
        "FAKE_CHROME_XSRF_NAME",
        "FAKE_CHROME_BLOCK_TOKENS",
        "FAKE_SCP_LOG",
        "FAKE_SCP_STATUS",
        "FAKE_SCP_FAIL_MATCH",
        "TMPDIR",
    ] {
        command.env_remove(key);
    }
    for (key, value) in envs {
        command.env(key, value);
    }
    for key in unset {
        command.env_remove(key);
    }
    command.stdout(std::process::Stdio::piped());
    command.stderr(std::process::Stdio::piped());
    command
}

async fn run_binary_full(
    binary: &str,
    args: &[&str],
    envs: &[(&str, String)],
    unset: &[&str],
    stdin: Option<&str>,
) -> Output {
    let mut command = binary_command(binary, args, envs, unset);
    if stdin.is_some() {
        command.stdin(std::process::Stdio::piped());
    }
    let mut child = command.spawn().expect("spawn binary");
    if let Some(input) = stdin {
        use tokio::io::AsyncWriteExt as _;
        if let Some(mut handle) = child.stdin.take() {
            handle.write_all(input.as_bytes()).await.expect("stdin");
        }
    }
    child.wait_with_output().await.expect("wait binary")
}

async fn run_binary(
    binary: &str,
    args: &[&str],
    envs: &[(&str, String)],
    stdin: Option<&str>,
) -> Output {
    run_binary_full(binary, args, envs, &[], stdin).await
}

async fn run_binary_str(
    binary: &str,
    args: &[&str],
    envs: &[(&str, &str)],
    unset: &[&str],
    stdin: Option<&str>,
) -> Output {
    let owned: Vec<(&str, String)> = envs
        .iter()
        .map(|(key, value)| (*key, (*value).to_string()))
        .collect();
    run_binary_full(binary, args, &owned, unset, stdin).await
}

async fn run_binary_write_only_stdin(
    binary: &str,
    args: &[&str],
    envs: &[(&str, String)],
) -> Output {
    let dir = tempdir().expect("stdin dir");
    let file = std::fs::File::open(dir.path()).expect("stdin dir handle");
    let mut command = binary_command(binary, args, envs, &[]);
    command.stdin(std::process::Stdio::from(file));
    let child = command.spawn().expect("spawn binary");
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
        .register("hourglass-cli")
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
    assert!(stdout.contains("Tokens renewed successfully"), "{stdout}");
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

async fn mount_register(server: &MockServer, begin_status: u16) {
    let body = if begin_status == 200 {
        json!({
            "publicKey": {
                "rp": {"id": "hourglass-app.com"},
                "user": {"id": "dXNlci1lbnY"},
                "challenge": "env-challenge"
            }
        })
    } else {
        json!({"error": "boom"})
    };
    Mock::given(method("GET"))
        .and(path("/api/v0.2/auth/webauthn/register/begin"))
        .respond_with(ResponseTemplate::new(begin_status).set_body_json(body))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v0.2/auth/webauthn/register/finish"))
        .respond_with(ResponseTemplate::new(200))
        .mount(server)
        .await;
}

fn path_str(path: &Path) -> String {
    path.to_string_lossy().to_string()
}

fn write_auth_tokens(home: &Path, body: &str) {
    let config_dir = home.join(".hourglass-cli");
    std::fs::create_dir_all(&config_dir).expect("config");
    std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod dir");
    let path = config_dir.join("auth-tokens.json");
    std::fs::write(&path, body).expect("tokens");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

#[tokio::test]
async fn setup_auth_environment_bootstrap_failures() {
    let server = MockServer::start().await;
    mount_register(&server, 500).await;
    let home = tempdir().expect("home");
    let output = run_binary(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[
            ("HOME", path_str(home.path())),
            ("HOURGLASS_URL", server.uri()),
            ("HOURGLASS_HGLOGIN_COOKIE", "env-login".into()),
            ("HOURGLASS_XSRF_TOKEN", "env-xsrf".into()),
        ],
        Some("no\n"),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("failed to bootstrap automatic renewal")
    );
    let ok_server = MockServer::start().await;
    mount_register(&ok_server, 200).await;
    let home = tempdir().expect("home");
    let config_dir = home.path().join(".hourglass-cli");
    std::fs::create_dir_all(config_dir.join("auth-tokens.json")).expect("tokens dir");
    let output = run_binary(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[
            ("HOME", path_str(home.path())),
            ("HOURGLASS_URL", ok_server.uri()),
            ("HOURGLASS_HGLOGIN_COOKIE", "env-login".into()),
            ("HOURGLASS_XSRF_TOKEN", "env-xsrf".into()),
        ],
        Some("no\n"),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to check existing tokens"));
}

#[tokio::test]
async fn setup_auth_home_and_directory_errors() {
    let output = run_binary_str(env!("CARGO_BIN_EXE_setup-auth"), &[], &[], &["HOME"], None).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("HOME not set"));
    let home = tempdir().expect("home");
    std::fs::write(home.path().join(".hourglass-cli"), b"blocker").expect("blocker");
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[("HOME", &home_str), ("HOURGLASS_URL", "")],
        &[],
        None,
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to create config directory"));
    let home = tempdir().expect("home");
    let blocker = home.path().join("profile-file");
    std::fs::write(&blocker, b"x").expect("blocker");
    let home_str = path_str(home.path());
    let blocker_str = path_str(&blocker);
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[("HOME", &home_str), ("CHROME_PROFILE_DIR", &blocker_str)],
        &[],
        None,
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("failed to create chrome profile directory")
    );
}

#[tokio::test]
async fn setup_auth_existing_token_file_errors() {
    let home = tempdir().expect("home");
    write_auth_tokens(home.path(), "{");
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[("HOME", &home_str)],
        &[],
        None,
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to check existing tokens"));
    let home = tempdir().expect("home");
    let config_dir = home.path().join(".hourglass-cli");
    std::fs::create_dir_all(config_dir.join("auth-tokens.json")).expect("tokens dir");
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[("HOME", &home_str)],
        &[],
        None,
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to check existing tokens"));
}

#[tokio::test]
async fn setup_auth_existing_token_prompts_and_confirm_errors() {
    let home = tempdir().expect("home");
    write_auth_tokens(
        home.path(),
        r#"{"hg_login":"old-login","xsrf_token":"old-xsrf","expires_at":"2020-01-01T00:00:00Z"}"#,
    );
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[("HOME", &home_str), ("CHROME_BIN", "/nonexistent/chrome")],
        &[],
        None,
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to launch manual browser"));
    let home = tempdir().expect("home");
    write_auth_tokens(
        home.path(),
        r#"{"hg_login":"old-login","xsrf_token":"old-xsrf"}"#,
    );
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[("HOME", &home_str)],
        &[],
        Some("no\n"),
    )
    .await;
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Using existing tokens"));
    let future = (chrono::Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
    let home = tempdir().expect("home");
    write_auth_tokens(
        home.path(),
        &format!(r#"{{"hg_login":"old-login","xsrf_token":"old-xsrf","expires_at":"{future}"}}"#),
    );
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[("HOME", &home_str)],
        &[],
        Some("no\n"),
    )
    .await;
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("h2m0s")
            || String::from_utf8_lossy(&output.stdout).contains('h')
    );
    let soon = (chrono::Utc::now() + chrono::Duration::minutes(30)).to_rfc3339();
    let home = tempdir().expect("home");
    write_auth_tokens(
        home.path(),
        &format!(r#"{{"hg_login":"old-login","xsrf_token":"old-xsrf","expires_at":"{soon}"}}"#),
    );
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[("HOME", &home_str)],
        &[],
        Some("no\n"),
    )
    .await;
    assert!(output.status.success());
}

#[tokio::test]
async fn setup_auth_valid_tokens_reauth_yes_launches_browser() {
    let future = (chrono::Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
    let home = tempdir().expect("home");
    write_auth_tokens(
        home.path(),
        &format!(
            r#"{{"hg_login":"old-login","xsrf_token":"{{old-xsrf}}","expires_at":"{future}"}}"#
        ),
    );
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[("HOME", &home_str), ("CHROME_BIN", "/nonexistent/chrome")],
        &[],
        Some("yes\n"),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to launch manual browser"));
}

#[tokio::test]
async fn setup_auth_existing_token_confirm_errors_and_eof() {
    let future = (chrono::Utc::now() + chrono::Duration::hours(2)).to_rfc3339();
    let home = tempdir().expect("home");
    write_auth_tokens(
        home.path(),
        &format!(r#"{{"hg_login":"old-login","xsrf_token":"old-xsrf","expires_at":"{future}"}}"#),
    );
    let home_str = path_str(home.path());
    let envs = vec![("HOME", home_str)];
    let output = run_binary_write_only_stdin(env!("CARGO_BIN_EXE_setup-auth"), &[], &envs).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("failed to read re-authentication confirmation")
    );
    let home = tempdir().expect("home");
    write_auth_tokens(
        home.path(),
        &format!(r#"{{"hg_login":"old-login","xsrf_token":"old-xsrf","expires_at":"{future}"}}"#),
    );
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[("HOME", &home_str)],
        &[],
        Some(""),
    )
    .await;
    assert!(output.status.success());
}

#[tokio::test]
async fn setup_auth_manual_browser_success_saves_tokens_and_profile() {
    let server = MockServer::start().await;
    mount_register(&server, 200).await;
    let dir = tempdir().expect("bin");
    let chrome = write_fake_chrome(dir.path());
    let home = tempdir().expect("home");
    let profile = home.path().join("custom-profile");
    let home_str = path_str(home.path());
    let chrome_str = path_str(Path::new(&chrome));
    let profile_str = path_str(&profile);
    let url = server.uri();
    let url_str = url.as_str();
    let long_xsrf = "x".repeat(40);
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[
            ("HOME", &home_str),
            ("HOURGLASS_URL", url_str),
            ("CHROME_BIN", &chrome_str),
            ("CHROME_PROFILE_DIR", &profile_str),
            ("FAKE_CHROME_HGLOGIN", "short"),
            ("FAKE_CHROME_XSRF", &long_xsrf),
            ("FAKE_CHROME_XSRF_NAME", XSRF_HEADER),
        ],
        &[],
        Some("\nno\n"),
    )
    .await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("Authentication successful"), "{stdout}");
    assert!(stdout.contains("Tokens saved successfully"), "{stdout}");
    assert!(stdout.contains("Setup complete!"), "{stdout}");
    assert!(profile.is_dir());
    let tokens_path = home.path().join(".hourglass-cli/auth-tokens.json");
    let tokens: Value =
        serde_json::from_slice(&std::fs::read(&tokens_path).expect("tokens")).expect("json");
    assert_eq!(tokens["hg_login"], json!("short"));
    assert_eq!(tokens["xsrf_token"], json!(long_xsrf));
    assert_eq!(tokens["origin"], json!(url));
    let mode = std::fs::metadata(&tokens_path)
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[tokio::test]
async fn setup_auth_manual_browser_skips_registration_and_handles_expired_tokens() {
    let server = MockServer::start().await;
    mount_register(&server, 500).await;
    let dir = tempdir().expect("bin");
    let chrome = write_fake_chrome(dir.path());
    let home = tempdir().expect("home");
    let home_str = path_str(home.path());
    let url = server.uri();
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[
            ("HOME", &home_str),
            ("HOURGLASS_URL", &url),
            ("CHROME_BIN", &chrome),
            ("FAKE_CHROME_EXPIRES", "1000"),
            ("FAKE_CHROME_XSRF_NAME", XSRF_HEADER),
        ],
        &[],
        Some("\nno\n"),
    )
    .await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("WebAuthn registration skipped"), "{stdout}");
    assert!(stdout.contains("Valid for:"), "{stdout}");
    assert!(stdout.contains('-'), "{stdout}");
    assert!(home.path().join(".hourglass-cli/auth-tokens.json").exists());
}

#[tokio::test]
async fn setup_auth_manual_browser_failure_paths() {
    let dir = tempdir().expect("bin");
    let chrome = write_fake_chrome(dir.path());
    let home = tempdir().expect("home");
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[
            ("HOME", &home_str),
            ("CHROME_BIN", &chrome),
            ("FAKE_CHROME_VERSION", "Google Chrome 100.0.0.0"),
        ],
        &[],
        Some("\n"),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unsupported browser"));
    let home = tempdir().expect("home");
    let envs = vec![
        ("HOME", path_str(home.path())),
        ("CHROME_BIN", chrome.clone()),
    ];
    let output = run_binary_write_only_stdin(env!("CARGO_BIN_EXE_setup-auth"), &[], &envs).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("manual browser confirmation failed"));
    let home = tempdir().expect("home");
    let tokens_dir = home.path().join(".hourglass-cli/auth-tokens.json");
    let tokens_dir_str = path_str(&tokens_dir);
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[
            ("HOME", &home_str),
            ("CHROME_BIN", &chrome),
            ("FAKE_CHROME_BLOCK_TOKENS", &tokens_dir_str),
            ("FAKE_CHROME_XSRF_NAME", XSRF_HEADER),
        ],
        &[],
        Some("\n"),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to save tokens"));
}

#[tokio::test]
async fn setup_auth_vps_upload_prompts_and_default_targets() {
    let server = MockServer::start().await;
    mount_register(&server, 200).await;
    let url = server.uri();
    let bins = tempdir().expect("bin");
    let path_with_scp = write_fake_scp(bins.path());
    let logs = tempdir().expect("logs");
    let log_path = logs.path().join("scp.log");
    let log_str = path_str(&log_path);
    let home = tempdir().expect("home");
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[
            ("HOME", &home_str),
            ("HOURGLASS_URL", &url),
            ("HOURGLASS_HGLOGIN_COOKIE", "env-login"),
            ("HOURGLASS_XSRF_TOKEN", "env-xsrf"),
            ("PATH", &path_with_scp),
        ],
        &[],
        Some("yes\n\n"),
    )
    .await;
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("VPS host cannot be empty"));
    let home = tempdir().expect("home");
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[
            ("HOME", &home_str),
            ("HOURGLASS_URL", &url),
            ("HOURGLASS_HGLOGIN_COOKIE", "env-login"),
            ("HOURGLASS_XSRF_TOKEN", "env-xsrf"),
            ("PATH", &path_with_scp),
            ("FAKE_SCP_LOG", &log_str),
        ],
        &[],
        Some("yes\nuser@host\n\n"),
    )
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("Authentication files transferred successfully!")
    );
    let log = std::fs::read_to_string(&log_path).expect("log");
    assert!(
        log.contains("user@host:~/.hourglass-cli/auth-tokens.json"),
        "{log}"
    );
    assert!(
        log.contains("user@host:~/.hourglass-cli/webauthn-credentials.json"),
        "{log}"
    );
}

#[tokio::test]
async fn setup_auth_vps_upload_custom_target_and_failures() {
    let server = MockServer::start().await;
    mount_register(&server, 200).await;
    let url = server.uri();
    let bins = tempdir().expect("bin");
    let path_with_scp = write_fake_scp(bins.path());
    let logs = tempdir().expect("logs");
    let log_path = logs.path().join("custom.log");
    let log_str = path_str(&log_path);
    let home = tempdir().expect("home");
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[
            ("HOME", &home_str),
            ("HOURGLASS_URL", &url),
            ("HOURGLASS_HGLOGIN_COOKIE", "env-login"),
            ("HOURGLASS_XSRF_TOKEN", "env-xsrf"),
            ("PATH", &path_with_scp),
            ("FAKE_SCP_LOG", &log_str),
        ],
        &[],
        Some("yes\nuser@host\nremote-tokens.json\n"),
    )
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let log = std::fs::read_to_string(&log_path).expect("log");
    assert!(log.contains("user@host:remote-tokens.json"), "{log}");
    assert!(log.contains("user@host:webauthn-credentials.json"), "{log}");
    let home = tempdir().expect("home");
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[
            ("HOME", &home_str),
            ("HOURGLASS_URL", &url),
            ("HOURGLASS_HGLOGIN_COOKIE", "env-login"),
            ("HOURGLASS_XSRF_TOKEN", "env-xsrf"),
            ("PATH", &path_with_scp),
            ("FAKE_SCP_STATUS", "1"),
        ],
        &[],
        Some("yes\nuser@host\n\n"),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to transfer tokens"));
    let home = tempdir().expect("home");
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[
            ("HOME", &home_str),
            ("HOURGLASS_URL", &url),
            ("HOURGLASS_HGLOGIN_COOKIE", "env-login"),
            ("HOURGLASS_XSRF_TOKEN", "env-xsrf"),
            ("PATH", "/nonexistent"),
        ],
        &[],
        Some("yes\nuser@host\n\n"),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to transfer tokens"));
}

#[tokio::test]
async fn setup_auth_bootstrap_vps_confirm_stdin_error() {
    let server = MockServer::start().await;
    mount_register(&server, 200).await;
    let home = tempdir().expect("home");
    let envs = vec![
        ("HOME", path_str(home.path())),
        ("HOURGLASS_URL", server.uri()),
        ("HOURGLASS_HGLOGIN_COOKIE", "env-login".into()),
        ("HOURGLASS_XSRF_TOKEN", "env-xsrf".into()),
    ];
    let output = run_binary_write_only_stdin(env!("CARGO_BIN_EXE_setup-auth"), &[], &envs).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to read input"));
}

#[tokio::test]
async fn setup_auth_bootstrap_persist_failure_reports_error() {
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
    let home = tempdir().expect("home");
    let tokens_path = home.path().join(".hourglass-cli/auth-tokens.json");
    Mock::given(method("POST"))
        .and(path("/api/v0.2/auth/webauthn/register/finish"))
        .respond_with(CreateDirOnFinish(tokens_path))
        .mount(&server)
        .await;
    let home_str = path_str(home.path());
    let url = server.uri();
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[
            ("HOME", &home_str),
            ("HOURGLASS_URL", &url),
            ("HOURGLASS_HGLOGIN_COOKIE", "env-login"),
            ("HOURGLASS_XSRF_TOKEN", "env-xsrf"),
        ],
        &[],
        Some("no\n"),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to save bootstrap tokens"));
}

#[tokio::test]
async fn setup_auth_vps_credential_scp_failure_reports_error() {
    let server = MockServer::start().await;
    mount_register(&server, 200).await;
    let bins = tempdir().expect("bin");
    let path_with_scp = write_fake_scp(bins.path());
    let home = tempdir().expect("home");
    let home_str = path_str(home.path());
    let url = server.uri();
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[
            ("HOME", &home_str),
            ("HOURGLASS_URL", &url),
            ("HOURGLASS_HGLOGIN_COOKIE", "env-login"),
            ("HOURGLASS_XSRF_TOKEN", "env-xsrf"),
            ("PATH", &path_with_scp),
            ("FAKE_SCP_FAIL_MATCH", "webauthn"),
        ],
        &[],
        Some("yes\nuser@host\n\n"),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to transfer tokens"));
}

#[tokio::test]
async fn setup_auth_bootstrap_env_fallback_branches() {
    let home = tempdir().expect("home");
    let home_str = path_str(home.path());
    let envs_variants: Vec<Vec<(&str, &str)>> = vec![
        vec![
            ("HOME", home_str.as_str()),
            ("HOURGLASS_XSRF_TOKEN", "env-xsrf"),
            ("CHROME_BIN", "/nonexistent/chrome"),
        ],
        vec![
            ("HOME", home_str.as_str()),
            ("HOURGLASS_HGLOGIN_COOKIE", "env-login"),
            ("CHROME_BIN", "/nonexistent/chrome"),
        ],
        vec![
            ("HOME", home_str.as_str()),
            ("HOURGLASS_HGLOGIN_COOKIE", ""),
            ("HOURGLASS_XSRF_TOKEN", "env-xsrf"),
            ("CHROME_BIN", "/nonexistent/chrome"),
        ],
        vec![
            ("HOME", home_str.as_str()),
            ("HOURGLASS_HGLOGIN_COOKIE", "env-login"),
            ("HOURGLASS_XSRF_TOKEN", ""),
            ("CHROME_BIN", "/nonexistent/chrome"),
        ],
    ];
    for envs in envs_variants {
        let output = run_binary_str(env!("CARGO_BIN_EXE_setup-auth"), &[], &envs, &[], None).await;
        assert_eq!(output.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("failed to launch manual browser")
        );
    }
}

#[tokio::test]
async fn setup_auth_bootstrap_env_skips_when_credentials_exist() {
    let home = tempdir().expect("home");
    let config_dir = home.path().join(".hourglass-cli");
    std::fs::create_dir_all(&config_dir).expect("config");
    std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let credentials = config_dir.join("webauthn-credentials.json");
    std::fs::write(&credentials, b"{}").expect("creds");
    std::fs::set_permissions(&credentials, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_setup-auth"),
        &[],
        &[
            ("HOME", &home_str),
            ("HOURGLASS_HGLOGIN_COOKIE", "env-login"),
            ("HOURGLASS_XSRF_TOKEN", "env-xsrf"),
            ("CHROME_BIN", "/nonexistent/chrome"),
        ],
        &[],
        None,
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to launch manual browser"));
}

#[tokio::test]
async fn save_tokens_success_extracts_profile_tokens() {
    let bins = tempdir().expect("bin");
    let chrome = write_fake_chrome(bins.path());
    let home = tempdir().expect("home");
    let profile = home.path().join("custom-profile");
    let long_xsrf = "y".repeat(40);
    let home_str = path_str(home.path());
    let profile_str = path_str(&profile);
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_save-tokens"),
        &[],
        &[
            ("HOME", &home_str),
            ("CHROME_BIN", &chrome),
            ("CHROME_PROFILE_DIR", &profile_str),
            ("FAKE_CHROME_HGLOGIN", "short"),
            ("FAKE_CHROME_XSRF", &long_xsrf),
            ("FAKE_CHROME_XSRF_NAME", XSRF_HEADER),
        ],
        &[],
        Some("\n"),
    )
    .await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("SUCCESS!"), "{stdout}");
    assert!(stdout.contains("HGLogin:  short"), "{stdout}");
    assert!(stdout.contains("yyyy...yyyy"), "{stdout}");
    assert!(profile.is_dir());
    let path = home.path().join(".hourglass-cli/auth-tokens.json");
    let tokens: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("tokens")).expect("json");
    assert_eq!(tokens["hg_login"], json!("short"));
    assert_eq!(tokens["xsrf_token"], json!(long_xsrf));
    assert_eq!(tokens["origin"], json!("https://app.hourglass-app.com"));
    let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[tokio::test]
async fn save_tokens_home_and_directory_errors() {
    let output = run_binary_str(env!("CARGO_BIN_EXE_save-tokens"), &[], &[], &["HOME"], None).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("HOME not set"));
    let home = tempdir().expect("home");
    std::fs::write(home.path().join(".hourglass-cli"), b"x").expect("blocker");
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_save-tokens"),
        &[],
        &[("HOME", &home_str)],
        &[],
        None,
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to create config directory"));
    let home = tempdir().expect("home");
    let profile_file = home.path().join("profile-file");
    std::fs::write(&profile_file, b"x").expect("blocker");
    let home_str = path_str(home.path());
    let profile_str = path_str(&profile_file);
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_save-tokens"),
        &[],
        &[("HOME", &home_str), ("CHROME_PROFILE_DIR", &profile_str)],
        &[],
        None,
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("failed to create chrome profile directory")
    );
}

#[tokio::test]
async fn save_tokens_confirmation_extraction_and_save_errors() {
    let bins = tempdir().expect("bin");
    let chrome = write_fake_chrome(bins.path());
    let home = tempdir().expect("home");
    let home_str = path_str(home.path());
    let envs = vec![("HOME", home_str.clone()), ("CHROME_BIN", chrome.clone())];
    let output = run_binary_write_only_stdin(env!("CARGO_BIN_EXE_save-tokens"), &[], &envs).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("manual browser confirmation failed"));
    let home = tempdir().expect("home");
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_save-tokens"),
        &[],
        &[
            ("HOME", &home_str),
            ("CHROME_BIN", &chrome),
            ("FAKE_CHROME_VERSION", "Google Chrome 100.0.0.0"),
        ],
        &[],
        Some("\n"),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("profile token extraction failed"));
    let home = tempdir().expect("home");
    let config_dir = home.path().join(".hourglass-cli");
    std::fs::create_dir_all(config_dir.join("auth-tokens.json")).expect("tokens dir");
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_save-tokens"),
        &[],
        &[
            ("HOME", &home_str),
            ("CHROME_BIN", &chrome),
            ("FAKE_CHROME_XSRF_NAME", XSRF_HEADER),
        ],
        &[],
        Some("\n"),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to save tokens"));
}

fn write_refresh_tokens(path: &Path, origin: &str, expires_at: Option<&str>) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("tokens parent");
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .expect("parent chmod");
    }
    let mut tokens = json!({
        "hg_login": "login-ok",
        "xsrf_token": "xsrf-ok",
        "origin": origin
    });
    if let Some(expires) = expires_at {
        tokens["expires_at"] = Value::String(expires.into());
    }
    std::fs::write(path, serde_json::to_vec(&tokens).expect("tokens json")).expect("tokens");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

async fn mount_refresh_login(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/api/v0.2/auth/webauthn/login/begin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "publicKey": {"challenge": "refresh-challenge", "rpId": "hourglass-app.com"}
        })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v0.2/auth/webauthn/login/finish"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("set-cookie", "hglogin=refresh-login; Path=/")
                .append_header("set-cookie", format!("{XSRF_HEADER}=refresh-xsrf; Path=/")),
        )
        .mount(server)
        .await;
}

#[tokio::test]
async fn token_refresh_default_base_url_and_overflow_threshold() {
    let home = tempdir().expect("home");
    let tokens_path = home.path().join(".hourglass-cli/auth-tokens.json");
    write_refresh_tokens(&tokens_path, "https://app.hourglass-app.com", None);
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_token-refresh"),
        &[],
        &[
            ("HOME", &home_str),
            ("REFRESH_INTERVAL", "100000000000000h"),
        ],
        &[],
        None,
    )
    .await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stdout={stdout}\nstderr={stderr}");
    assert!(stdout.contains("21600s"), "{stdout}");
    assert!(stdout.contains("already valid"), "{stdout}");
}

#[tokio::test]
async fn token_refresh_already_valid_thresholds_and_profile() {
    let cases: [(&str, Option<&str>, &str); 5] = [
        ("", None, "21600s"),
        ("", Some(""), "21600s"),
        ("", Some("0s"), "21600s"),
        ("", Some("bad"), "21600s"),
        ("", Some("1h"), "3600s"),
    ];
    for (_, interval, expected) in cases {
        let home = tempdir().expect("home");
        let tokens_path = home.path().join(".hourglass-cli/auth-tokens.json");
        write_refresh_tokens(&tokens_path, "http://127.0.0.1:9", None);
        let home_str = path_str(home.path());
        let profile = home.path().join("profile");
        let profile_str = path_str(&profile);
        let mut envs = vec![
            ("HOME", home_str.as_str()),
            ("CHROME_PROFILE_DIR", profile_str.as_str()),
            ("HOURGLASS_URL", "http://127.0.0.1:9"),
        ];
        if let Some(value) = interval {
            envs.push(("REFRESH_INTERVAL", value));
        }
        let output =
            run_binary_str(env!("CARGO_BIN_EXE_token-refresh"), &[], &envs, &[], None).await;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "stdout={stdout}\nstderr={stderr}");
        assert!(stdout.contains(expected), "{stdout}");
        assert!(stdout.contains("Chrome profile"), "{stdout}");
        assert!(
            stdout.contains("already valid; no renewal was needed"),
            "{stdout}"
        );
        assert!(stdout.contains("0001-01-01 00:00:00"), "{stdout}");
    }
}

#[tokio::test]
async fn token_refresh_renews_from_environment_cookies() {
    let server = MockServer::start().await;
    mount_register(&server, 200).await;
    let home = tempdir().expect("home");
    let config_dir = home.path().join(".hourglass-cli");
    std::fs::create_dir_all(&config_dir).expect("config");
    std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let credentials = config_dir.join("webauthn-credentials.json");
    let authenticator = Authenticator::new(&credentials, &server.uri()).expect("auth");
    authenticator
        .register("hourglass-cli")
        .await
        .expect("register");
    mount_refresh_login(&server).await;
    let home_str = path_str(home.path());
    let url = server.uri();
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_token-refresh"),
        &[],
        &[
            ("HOME", &home_str),
            ("HOURGLASS_URL", &url),
            ("HOURGLASS_HGLOGIN_COOKIE", "env-login"),
            ("HOURGLASS_XSRF_TOKEN", "env-xsrf"),
            ("DISPLAY", ""),
        ],
        &[],
        None,
    )
    .await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stdout={stdout}\nstderr={stderr}");
    assert!(
        stdout.contains("Using token and cookie from environment as bootstrap session."),
        "{stdout}"
    );
    assert!(stdout.contains("Tokens renewed successfully!"), "{stdout}");
    let tokens_path = config_dir.join("auth-tokens.json");
    let tokens: Value =
        serde_json::from_slice(&std::fs::read(&tokens_path).expect("tokens")).expect("json");
    assert_eq!(tokens["hg_login"], json!("refresh-login"));
    assert_eq!(tokens["xsrf_token"], json!("refresh-xsrf"));
}

#[tokio::test]
async fn token_refresh_renews_without_prior_tokens() {
    let server = MockServer::start().await;
    mount_register(&server, 200).await;
    let home = tempdir().expect("home");
    let config_dir = home.path().join(".hourglass-cli");
    std::fs::create_dir_all(&config_dir).expect("config");
    std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let credentials = config_dir.join("webauthn-credentials.json");
    let authenticator = Authenticator::new(&credentials, &server.uri()).expect("auth");
    authenticator
        .register("hourglass-cli")
        .await
        .expect("register");
    mount_refresh_login(&server).await;
    let home_str = path_str(home.path());
    let url = server.uri();
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_token-refresh"),
        &[],
        &[
            ("HOME", &home_str),
            ("HOURGLASS_URL", &url),
            ("DISPLAY", ""),
        ],
        &[],
        None,
    )
    .await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stdout={stdout}\nstderr={stderr}");
    assert!(
        stdout.contains("No persisted tokens or configured session found."),
        "{stdout}"
    );
    assert!(stdout.contains("Tokens renewed successfully!"), "{stdout}");
}

#[tokio::test]
async fn token_refresh_renewal_failure_outputs() {
    let home = tempdir().expect("home");
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_token-refresh"),
        &[],
        &[
            ("HOME", &home_str),
            ("HOURGLASS_URL", "http://127.0.0.1:9"),
            ("DISPLAY", ""),
        ],
        &[],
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
        stdout.contains("No persisted tokens or configured session found."),
        "{stdout}"
    );
    assert!(stdout.contains("For automatic renewal to work"), "{stdout}");
    assert!(stderr.contains("token renewal failed"), "{stderr}");
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_token-refresh"),
        &[],
        &[
            ("HOME", &home_str),
            ("HOURGLASS_URL", "http://127.0.0.1:9"),
            ("DISPLAY", ""),
            ("HOURGLASS_HGLOGIN_COOKIE", "env-login"),
        ],
        &[],
        None,
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("token renewal failed"));
}

#[tokio::test]
async fn token_refresh_errors_on_config_and_manager_creation() {
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_token-refresh"),
        &[],
        &[],
        &["HOME"],
        None,
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to get config directory"));
    let home = tempdir().expect("home");
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_token-refresh"),
        &[],
        &[
            ("HOME", &home_str),
            ("HOURGLASS_URL", "http://127.0.0.1:9"),
            ("WEBAUTHN_CREDENTIALS_PATH", "/proc/nope/credentials.json"),
        ],
        &[],
        None,
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to create token manager"));
    let home = tempdir().expect("home");
    let tokens_path = home.path().join(".hourglass-cli/auth-tokens.json");
    write_refresh_tokens(&tokens_path, "http://127.0.0.1:9", None);
    std::fs::write(&tokens_path, b"{").expect("corrupt");
    std::fs::set_permissions(&tokens_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let home_str = path_str(home.path());
    let output = run_binary_str(
        env!("CARGO_BIN_EXE_token-refresh"),
        &[],
        &[
            ("HOME", &home_str),
            ("HOURGLASS_URL", "http://127.0.0.1:9"),
            ("DISPLAY", ""),
        ],
        &[],
        None,
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to load current tokens"));
}

#[tokio::test]
async fn token_refresh_path_overrides_and_threshold_percent_json() {
    let home = tempdir().expect("home");
    let custom_tokens = home.path().join("custom-tokens.json");
    write_refresh_tokens(&custom_tokens, "http://127.0.0.1:9", None);
    let home_str = path_str(home.path());
    let custom_str = path_str(&custom_tokens);
    for envs in [
        vec![
            ("HOME", home_str.as_str()),
            ("HOURGLASS_URL", "http://127.0.0.1:9"),
            ("WEBAUTHN_TOKENS_PATH", custom_str.as_str()),
        ],
        vec![
            ("HOME", home_str.as_str()),
            ("HOURGLASS_URL", "http://127.0.0.1:9"),
            ("WEBAUTHN_TOKENS_PATH", ""),
            ("TOKENS_PATH", custom_str.as_str()),
        ],
        vec![
            ("HOME", home_str.as_str()),
            ("HOURGLASS_URL", "http://127.0.0.1:9"),
            ("WEBAUTHN_CREDENTIALS_PATH", custom_str.as_str()),
            ("WEBAUTHN_TOKENS_PATH", custom_str.as_str()),
        ],
    ] {
        let output =
            run_binary_str(env!("CARGO_BIN_EXE_token-refresh"), &[], &envs, &[], None).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
