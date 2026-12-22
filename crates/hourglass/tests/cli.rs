//! CLI integration tests for the `hourglass` binary.

#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration tests assert with panicking helpers"
)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};

use hourglass::XSRF_HEADER;
use hourglass::auth::Authenticator;
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::process::Command;
use wiremock::matchers::{method, path, path_regex, query_param};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const fn hourglass_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hourglass")
}

async fn run_cli(
    args: &[&str],
    server_url: Option<&str>,
    extra_env: &[(&str, &str)],
    stdin: Option<&str>,
) -> Output {
    run_cli_full(args, server_url, extra_env, &[], stdin).await
}

async fn run_cli_full(
    args: &[&str],
    server_url: Option<&str>,
    extra_env: &[(&str, &str)],
    unset_env: &[&str],
    stdin: Option<&str>,
) -> Output {
    let mut command = Command::new(hourglass_bin());
    command.args(args);
    for key in [
        "HOURGLASS_URL",
        "HOURGLASS_DATA_DIR",
        "HOURGLASS_ALLOW_SEND",
        "HOURGLASS_ALLOW_ASSIGN",
        "HOURGLASS_ALLOW_CART",
        "HOURGLASS_XSRF_TOKEN",
        "HOURGLASS_HGLOGIN_COOKIE",
        "WEBAUTHN_CREDENTIALS_PATH",
        "WEBAUTHN_TOKENS_PATH",
        "TOKENS_PATH",
        "CHROME_PROFILE_DIR",
    ] {
        command.env_remove(key);
    }
    let temp = tempdir().expect("tempdir");
    command.env("HOME", temp.path());
    command.env("HOURGLASS_DATA_DIR", temp.path());
    if let Some(url) = server_url {
        command.env("HOURGLASS_URL", url);
    }
    for (key, value) in extra_env {
        command.env(key, value);
    }
    for key in unset_env {
        command.env_remove(key);
    }
    if stdin.is_some() {
        command.stdin(std::process::Stdio::piped());
    }
    command.stdout(std::process::Stdio::piped());
    command.stderr(std::process::Stdio::piped());
    let mut child = command.spawn().expect("spawn hourglass");
    if let Some(input) = stdin {
        use tokio::io::AsyncWriteExt as _;
        if let Some(mut handle) = child.stdin.take() {
            handle
                .write_all(input.as_bytes())
                .await
                .expect("write stdin");
        }
    }
    child.wait_with_output().await.expect("wait hourglass")
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

fn json_stdout(output: &Output) -> Value {
    serde_json::from_str(stdout_text(output).trim()).expect("stdout json")
}

async fn mount_json(server: &MockServer, http_method: &str, route: &str, status: u16, body: Value) {
    Mock::given(method(http_method))
        .and(path(route))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(server)
        .await;
}

async fn mount_error(server: &MockServer, http_method: &str, route: &str) {
    mount_json(server, http_method, route, 500, json!({"error": "boom"})).await;
}

fn write_fake_soffice(dir: &Path) -> String {
    let path = dir.join("soffice");
    let script = r#"#!/bin/sh
fmt=""
outdir=""
input=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --convert-to) shift; fmt="$1" ;;
    --outdir) shift; outdir="$1" ;;
    --headless) ;;
    *) input="$1" ;;
  esac
  shift
done
if [ "$FAKE_SOFFICE_FAIL" = "1" ]; then
  echo "mock conversion failure"
  exit 1
fi
if [ "$FAKE_SOFFICE_SILENT" = "1" ]; then
  exit 0
fi
base=$(basename "$input")
stem=${base%.*}
cp "$input" "$outdir/$stem.$fmt"
"#;
    std::fs::write(&path, script).expect("script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    format!(
        "{}:{}",
        dir.display(),
        std::env::var("PATH").unwrap_or_default()
    )
}

fn write_tokens_file(path: &Path, server_url: &str, expires_at: Option<&str>) {
    let mut tokens = json!({
        "hg_login": "login-ok",
        "xsrf_token": "xsrf-ok",
        "origin": server_url
    });
    if let Some(expires) = expires_at {
        tokens["expires_at"] = Value::String(expires.into());
    }
    std::fs::write(path, serde_json::to_vec(&tokens).expect("json")).expect("write tokens");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

async fn expect_ok(args: &[&str], uri: Option<&str>, env: &[(&str, &str)]) -> Output {
    let output = run_cli(args, uri, env, None).await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    output
}

async fn expect_error(
    args: &[&str],
    uri: Option<&str>,
    env: &[(&str, &str)],
    code: i32,
    needle: &str,
) -> Output {
    let output = run_cli(args, uri, env, None).await;
    assert_eq!(output.status.code(), Some(code), "{}", stderr_text(&output));
    assert!(
        stderr_text(&output).contains(needle),
        "{}",
        stderr_text(&output)
    );
    output
}

async fn schedule_error(uri: &str, sub: &str, from: &str, to: &str, needle: &str) {
    expect_error(
        &["schedule", sub, "--from", from, "--to", to, "--json"],
        Some(uri),
        &[],
        1,
        needle,
    )
    .await;
}

async fn expect_webauthn_error(
    uri: &str,
    credentials: &str,
    tokens_out: &str,
    env: &[(&str, &str)],
    needle: &str,
) {
    expect_error(
        &[
            "auth",
            "webauthn",
            "--credentials",
            credentials,
            "--tokens-out",
            tokens_out,
        ],
        Some(uri),
        env,
        1,
        needle,
    )
    .await;
}

async fn swap_dry_run_error(uri: &str, to: &str, env: &[(&str, &str)], needle: &str) {
    expect_error(
        &[
            "assign",
            "swap",
            "--slot",
            "9",
            "--to",
            to,
            "--from",
            "2026-03-01",
            "--until",
            "2026-03-31",
            "--dry-run",
        ],
        Some(uri),
        env,
        1,
        needle,
    )
    .await;
}

/// Wiremock responder returning one JSON response and then HTTP 500.
struct FirstThenError {
    /// Number of requests received so far.
    calls: AtomicUsize,
    /// JSON body returned for the first request.
    first: Value,
}

impl Respond for FirstThenError {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            ResponseTemplate::new(200).set_body_json(self.first.clone())
        } else {
            ResponseTemplate::new(500).set_body_json(json!({"error": "boom"}))
        }
    }
}

async fn expect_bad_url(args: &[&str], env: &[(&str, &str)]) {
    expect_error(args, Some("not a url"), env, 1, "invalid base URL").await;
}

async fn cart_stage_server(
    location_status: u16,
    user_status: u16,
    schedule_status: u16,
) -> MockServer {
    let server = MockServer::start().await;
    let locations = if location_status == 200 {
        json!([{"id": 1, "name": "Plaza", "disabled": false, "notes": ""}])
    } else {
        json!({"error": "boom"})
    };
    let users = if user_status == 200 {
        json!({"users": [{"id": 2, "descriptor": "Ana"}]})
    } else {
        json!({"error": "boom"})
    };
    let schedule = if schedule_status == 200 {
        json!([])
    } else {
        json!({"error": "boom"})
    };
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/pw/locations",
        location_status,
        locations,
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/fsreport/users",
        user_status,
        users,
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/pw/schedule/2026-12-01_2026-12-31",
        schedule_status,
        schedule,
    )
    .await;
    server
}

async fn expect_cart_stage_errors(args: &[&str], cases: &[(u16, u16, u16)]) {
    for &(locations, users, schedule) in cases {
        let server = cart_stage_server(locations, users, schedule).await;
        expect_error(args, Some(&server.uri()), &[], 1, "500").await;
    }
}

async fn swap_with_confirm(uri: &str, confirm: &str, as_json: bool) -> Output {
    let mut args = vec![
        "assign",
        "swap",
        "--slot",
        "9",
        "--to",
        "Target",
        "--from",
        "2026-03-01",
        "--until",
        "2026-03-31",
        "--confirm",
        confirm,
    ];
    if as_json {
        args.push("--json");
    }
    run_cli(&args, Some(uri), &[("HOURGLASS_ALLOW_ASSIGN", "1")], None).await
}

async fn users_schedule_server() -> MockServer {
    let server = MockServer::start().await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/fsreport/users",
        200,
        json!({
            "users": [
                {"id": 1, "descriptor": "Alice"},
                {"id": 2, "firstname": "Bob", "lastname": "Silva"}
            ]
        }),
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/scheduling/mm/meeting/2026-03-01_2026-03-31"))
        .and(query_param("lgroup", "4"))
        .and(query_param("no_subs", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"date": "2026-03-05", "lgroup": 4, "tgw": [{"id": 7, "title": "Bible Reading"}], "fm": [], "lac": []}
        ])))
        .mount(&server)
        .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-03-01_2026-03-31/mm",
        200,
        json!([
            {"id": 1, "date": "2026-03-05", "type": "mm", "part": 7, "classroom": 0, "flag": 10, "status": "declined", "assignee": 1},
            {"id": 2, "date": "2026-03-05", "type": "mm", "part": 7, "classroom": 0, "flag": 10, "status": "complete", "assignee": 2}
        ]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-03-01_2026-03-31",
        200,
        json!([
            {"id": 10, "type": "video", "assignee": 2, "slot": 1, "date": "2026-03-06", "status": "Aceito", "updated_at": "2026-03-01T10:00:00Z"}
        ]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-03-01_2026-03-31/fm",
        200,
        json!([
            {"id": 3, "date": "2026-03-07", "part": 21, "flag": 0, "status": "pending", "assignee": 1}
        ]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/privileges",
        200,
        json!([
            {"id": 5, "type": "reader", "assignee": 1, "status": "Aceito", "date": "2026-03-08"}
        ]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/check-rules",
        200,
        json!([
            {"id": 6, "rule": "max-hours", "status": "pending", "part": 2, "assignment": "reader"}
        ]),
    )
    .await;
    server
}

#[tokio::test]
async fn cli_users_schedule_and_error_paths() {
    let server = users_schedule_server().await;
    let output = run_cli(&["users", "--json"], Some(&server.uri()), &[], None).await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let users: Value = serde_json::from_str(stdout_text(&output).trim()).expect("users json");
    assert_eq!(users[0]["descriptor"], "Alice");
    assert_eq!(users[1]["lastname"], "Silva");

    let output = run_cli(&["users"], Some(&server.uri()), &[], None).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).contains("missing --json flag"),
        "{}",
        stderr_text(&output)
    );

    let output = run_cli(&["nope"], Some(&server.uri()), &[], None).await;
    assert_eq!(output.status.code(), Some(1));
    assert_ne!(stderr_text(&output), "");

    let output = run_cli(
        &["auth", "login"],
        Some(&server.uri()),
        &[("WEBAUTHN_CREDENTIALS_PATH", "/nonexistent/credentials.json")],
        None,
    )
    .await;
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr_text(&output).contains("passkey not registered: run setup-auth"));

    let output = run_cli(&["auth", "status"], Some(&server.uri()), &[], None).await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let status: Value = serde_json::from_str(stdout_text(&output).trim()).expect("status json");
    assert_eq!(status["tokens_valid"], false);
    assert_eq!(status["tokens_error"], "no tokens path configured");
}

#[tokio::test]
async fn cli_schedule_read_views() {
    let server = users_schedule_server().await;
    let output = run_cli(
        &[
            "schedule",
            "mm",
            "--from",
            "2026-03-01",
            "--to",
            "2026-03-31",
            "--lgroup",
            "4",
            "--json",
        ],
        Some(&server.uri()),
        &[],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let views: Value = serde_json::from_str(stdout_text(&output).trim()).expect("meetings json");
    assert_eq!(views[0]["assignments"][0]["title"], "Bible Reading");
    assert_eq!(views[0]["assignments"][0]["assignee_name"], "Alice");
    assert_eq!(views[0]["assignments"][1]["status"], "complete");

    let output = run_cli(
        &[
            "schedule",
            "av",
            "--from",
            "2026-03-01",
            "--to",
            "2026-03-31",
            "--json",
        ],
        Some(&server.uri()),
        &[],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let rows: Value = serde_json::from_str(stdout_text(&output).trim()).expect("av json");
    assert_eq!(rows[0]["assignee_name"], "Bob Silva");

    let output = run_cli(
        &[
            "schedule",
            "wm",
            "--from",
            "2026-03-01",
            "--to",
            "2026-03-31",
            "--json",
        ],
        Some(&server.uri()),
        &[],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let rows: Value = serde_json::from_str(stdout_text(&output).trim()).expect("wm json");
    assert_eq!(rows[0]["source"], "av_attendant");
    assert!(
        rows.as_array()
            .unwrap()
            .iter()
            .any(|row| row["source"] == "notifications/fm")
    );
}

#[tokio::test]
async fn cli_schedule_privileges_notifications_and_placeholders() {
    let server = users_schedule_server().await;
    let output = run_cli(
        &["schedule", "privileges", "--json"],
        Some(&server.uri()),
        &[],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let rows: Value = serde_json::from_str(stdout_text(&output).trim()).expect("privileges json");
    assert_eq!(rows[0]["assignee_name"], "Alice");

    let output = run_cli(
        &["schedule", "check-rules", "--json"],
        Some(&server.uri()),
        &[],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let rows: Value = serde_json::from_str(stdout_text(&output).trim()).expect("rules json");
    assert_eq!(rows[0]["rule"], "max-hours");

    let output = run_cli(
        &[
            "schedule",
            "notifications",
            "--from",
            "2026-03-01",
            "--to",
            "2026-03-31",
            "--type",
            "mm",
            "--json",
        ],
        Some(&server.uri()),
        &[],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let rows: Value =
        serde_json::from_str(stdout_text(&output).trim()).expect("notifications json");
    assert_eq!(rows.as_array().map(Vec::len), Some(1));
    assert_eq!(rows[0]["assignment"], "Bible Reading");
    assert_eq!(rows[0]["substitute_assigned"], true);
    assert_eq!(rows[0]["assignee_name"], "Alice");

    let output = run_cli(&["schedule", "assign"], Some(&server.uri()), &[], None).await;
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr_text(&output).contains("not implemented yet: endpoint not discovered"));
    assert!(stderr_text(&output).contains("dry-run"));
    let output = run_cli(
        &["schedule", "unassign", "--apply"],
        Some(&server.uri()),
        &[],
        None,
    )
    .await;
    assert_eq!(output.status.code(), Some(2));
    assert!(!stderr_text(&output).contains("dry-run"));
}

#[tokio::test]
async fn cli_assign_swap_guards_dry_run_and_apply() {
    let server = MockServer::start().await;
    mount_assign_fixture(
        &server,
        200,
        json!({
            "id": 9, "type": "video", "assignee": 5, "slot": 1,
            "date": "2026-03-02", "status": "pending", "updated_at": "2026-03-05T12:00:00Z"
        }),
    )
    .await;
    let output = run_cli(
        &[
            "assign",
            "swap",
            "--slot",
            "9",
            "--to",
            "Target",
            "--from",
            "2026-03-01",
            "--until",
            "2026-03-31",
            "--dry-run",
            "--json",
        ],
        Some(&server.uri()),
        &[],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let preview: Value = serde_json::from_str(stdout_text(&output).trim()).expect("preview");
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["before"]["assignee_id"], Value::Null);
    assert_eq!(preview["after"]["assignee_id"], 5);
    assert_eq!(preview["after"]["assignee_name"], "Target");
    let confirm = preview["confirm"].as_str().expect("confirm").to_string();
    assert_eq!(confirm.len(), 32);

    let output = run_cli(
        &[
            "assign",
            "swap",
            "--slot",
            "9",
            "--to",
            "Target",
            "--from",
            "2026-03-01",
            "--until",
            "2026-03-31",
            "--confirm",
            &confirm,
            "--json",
        ],
        Some(&server.uri()),
        &[],
        None,
    )
    .await;
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr_text(&output).contains("assign swap disabled"));
}

#[tokio::test]
async fn cli_assign_swap_apply_writes_only_assignee() {
    let server = MockServer::start().await;
    mount_assign_fixture(
        &server,
        200,
        json!({
            "id": 9, "type": "video", "assignee": 5, "slot": 1,
            "date": "2026-03-02", "status": "pending", "updated_at": "2026-03-05T12:00:00Z"
        }),
    )
    .await;
    let confirm = assign_preview_confirm(&server.uri()).await;
    let output = run_cli(
        &[
            "assign",
            "swap",
            "--slot",
            "9",
            "--to",
            "Target",
            "--from",
            "2026-03-01",
            "--until",
            "2026-03-31",
            "--confirm",
            &confirm,
            "--json",
        ],
        Some(&server.uri()),
        &[("HOURGLASS_ALLOW_ASSIGN", "1")],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let applied: Value = serde_json::from_str(stdout_text(&output).trim()).expect("applied");
    assert_eq!(applied["applied"], true);
    assert_eq!(applied["dry_run"], false);
    assert!(applied.get("confirm").is_none());
    assert_eq!(applied["after"]["assignee_id"], 5);
    assert_eq!(applied["after"]["updated_at"], "2026-03-05T12:00:00Z");

    let requests = server.received_requests().await.expect("requests");
    let puts: Vec<_> = requests
        .iter()
        .filter(|req| req.method.as_str() == "PUT")
        .collect();
    assert_eq!(puts.len(), 1);
    let body: Value = serde_json::from_slice(&puts[0].body).expect("put body");
    assert_eq!(body["id"], 9);
    assert_eq!(body["assignee"], 5);
    assert!(body.get("published").is_none());
    assert!(body.get("publish").is_none());
}

async fn cleanup_plan_server(put_status: u16) -> MockServer {
    let server = MockServer::start().await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/fsreport/users",
        200,
        json!({"users": [{"id": 1, "descriptor": "One"}, {"id": 2, "descriptor": "Two"}]}),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-02-01_2026-02-28",
        200,
        json!([
            {"id": 1, "type": "video", "assignee": 1, "slot": 1, "date": "2026-02-01", "status": "Aceito"},
            {"id": 2, "type": "audio", "assignee": 1, "slot": 1, "date": "2026-02-02", "status": "Aceito"}
        ]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-03-01_2026-03-31",
        200,
        json!([
            {"id": 10, "type": "video", "assignee": null, "slot": 1, "date": "2026-03-02", "status": "NaoEnviado", "updated_at": "2026-02-20T09:00:00Z"},
            {"id": 11, "type": "video", "assignee": 2, "slot": 2, "date": "2026-03-03", "status": "Aceito", "updated_at": "2026-02-20T09:00:00Z"}
        ]),
    )
    .await;
    let put_body = if put_status == 200 {
        json!({
            "id": 10, "type": "video", "assignee": 2, "slot": 1, "date": "2026-03-02",
            "status": "NaoEnviado", "updated_at": "2026-03-10T00:00:00Z"
        })
    } else {
        json!({"error": "boom"})
    };
    mount_json(
        &server,
        "PUT",
        "/api/v0.2/scheduling/av_attendant/10",
        put_status,
        put_body,
    )
    .await;
    server
}

fn plan_rules(dir: &Path) -> String {
    let rules_path = dir.join("rules.json");
    cleanup_rules(
        &rules_path,
        &json!({
            "eligible_user_ids": [1, 2],
            "types": ["video"],
            "max_assignments_per_user_per_month": 0,
            "disallow_same_date": false
        })
        .to_string(),
    );
    rules_path.to_string_lossy().to_string()
}

#[tokio::test]
async fn cli_cleanup_history_and_plan_apply() {
    let server = cleanup_plan_server(200).await;
    let output = run_cli(
        &[
            "cleanup",
            "history",
            "--from",
            "2026-02-01",
            "--to",
            "2026-02-28",
            "--types",
            "video",
            "--json",
        ],
        Some(&server.uri()),
        &[],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let rows: Value = serde_json::from_str(stdout_text(&output).trim()).expect("history");
    assert_eq!(rows.as_array().map(Vec::len), Some(1));
    assert_eq!(rows[0]["id"], 1);
}

#[tokio::test]
async fn cli_cleanup_plan_dry_run_and_apply() {
    let server = cleanup_plan_server(200).await;
    let dir = tempdir().expect("tempdir");
    let rules_str = plan_rules(dir.path());
    let output = run_cli(
        &[
            "cleanup",
            "plan",
            "--month",
            "2026-03",
            "--rules",
            &rules_str,
            "--types",
            "video",
            "--history-months",
            "1",
            "--json",
        ],
        Some(&server.uri()),
        &[],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let plan: Value = serde_json::from_str(stdout_text(&output).trim()).expect("plan");
    assert_eq!(plan["dry_run"], true);
    assert_eq!(plan["mutations"][0]["slot_id"], 10);
    assert_eq!(plan["mutations"][0]["assignee_id"], 2);
    assert_eq!(plan["skipped"][0]["reason"], "already_assigned");
    let confirm = plan["confirm"].as_str().expect("confirm").to_string();

    let output = run_cli(
        &[
            "cleanup",
            "plan",
            "--month",
            "2026-03",
            "--rules",
            &rules_str,
            "--types",
            "video",
            "--history-months",
            "1",
            "--apply",
            "--confirm",
            &confirm,
            "--json",
        ],
        Some(&server.uri()),
        &[("HOURGLASS_ALLOW_ASSIGN", "1")],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let applied: Value = serde_json::from_str(stdout_text(&output).trim()).expect("applied plan");
    assert_eq!(applied["dry_run"], false);
    assert!(applied.get("confirm").is_none());
    let requests = server.received_requests().await.expect("requests");
    let puts: Vec<_> = requests
        .iter()
        .filter(|req| req.method.as_str() == "PUT")
        .collect();
    assert_eq!(puts.len(), 1);
    let body: Value = serde_json::from_slice(&puts[0].body).expect("put");
    assert_eq!(body["assignee"], 2);
}

async fn cart_export_sync_server() -> MockServer {
    let server = MockServer::start().await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/fsreport/users",
        200,
        json!({"users": [{"id": 2, "descriptor": "Ana"}, {"id": 3, "descriptor": "Bruno"}]}),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/pw/locations",
        200,
        json!([{"id": 1, "name": "Plaza", "disabled": false, "notes": ""}]),
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/scheduling/pw/schedule/2026-12-01_2026-12-31"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id": 50, "location_id": 1, "datetime": "2026-12-01T08:00:00Z", "duration": "1.50", "assignee_id": 3, "status": "ok"},
            {"id": 51, "location_id": 1, "datetime": "2026-12-01T08:00:00Z", "duration": "1.50", "assignee_id": 2, "status": "ok"}
        ])))
        .mount(&server)
        .await;
    mount_json(
        &server,
        "PUT",
        "/api/v0.2/scheduling/pw/schedule",
        201,
        json!({}),
    )
    .await;
    Mock::given(method("DELETE"))
        .and(path("/api/v0.2/scheduling/pw/schedule/50"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/v0.2/scheduling/pw/schedule/51"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn cli_cart_export_sync_and_import() {
    let server = cart_export_sync_server().await;
    let dir = tempdir().expect("tempdir");
    let out_path = dir.path().join("export.csv");
    let out_str = out_path.to_string_lossy().to_string();
    let output = run_cli(
        &[
            "schedule", "cart", "export", "--from", "2026-12", "--to", "2026-12", "--file",
            &out_str,
        ],
        Some(&server.uri()),
        &[],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let result: Value = serde_json::from_str(stdout_text(&output).trim()).expect("export");
    assert_eq!(result["rows"], 1);
    let csv = std::fs::read_to_string(&out_path).expect("csv");
    assert!(
        csv.starts_with("local,data,inicio,fim,publicador1,publicador2"),
        "{csv}"
    );
    assert!(
        csv.contains("Plaza,01/12/2026,08:00,09:30,Ana,Bruno"),
        "{csv}"
    );

    let overlap_path = dir.path().join("overlap.csv");
    std::fs::write(
        &overlap_path,
        "local,data,inicio,fim,publicador1,publicador2\nPlaza,01/12/2026,08:00,09:00,Ana,\nPlaza,01/12/2026,08:30,09:30,Bruno,\n",
    )
    .expect("overlap csv");
    let overlap_str = overlap_path.to_string_lossy().to_string();
    let output = run_cli(
        &["schedule", "cart", "sync", "--file", &overlap_str],
        Some(&server.uri()),
        &[],
        None,
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    let result: Value = serde_json::from_str(stdout_text(&output).trim()).expect("overlap json");
    assert!(
        result["problems"]
            .as_array()
            .is_some_and(|problems| !problems.is_empty())
    );
    assert!(stderr_text(&output).contains("problem(s)"));
    let requests = server.received_requests().await.expect("requests");
    assert!(
        !requests
            .iter()
            .any(|req| matches!(req.method.as_str(), "PUT" | "DELETE"))
    );
}

#[tokio::test]
async fn cli_cart_sync_apply_prune_and_import() {
    let server = cart_export_sync_server().await;
    let dir = tempdir().expect("tempdir");
    let sheet_path = dir.path().join("sheet.csv");
    std::fs::write(
        &sheet_path,
        "local,data,inicio,fim,publicador1,publicador2\nPlaza,02/12/2026,10:00,11:00,Ana,\n",
    )
    .expect("sheet csv");
    let sheet_str = sheet_path.to_string_lossy().to_string();
    let output = run_cli(
        &[
            "schedule", "cart", "sync", "--file", &sheet_str, "--apply", "--prune",
        ],
        Some(&server.uri()),
        &[("HOURGLASS_ALLOW_CART", "1")],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let result: Value = serde_json::from_str(stdout_text(&output).trim()).expect("sync result");
    assert_eq!(result["applied"], true);
    assert_eq!(result["create"], 1);
    assert_eq!(result["delete"], 2);
    let requests = server.received_requests().await.expect("requests");
    let puts: Vec<_> = requests
        .iter()
        .filter(|req| req.method.as_str() == "PUT")
        .collect();
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].url.query(), Some("locID=1"));
    let body: Value = serde_json::from_slice(&puts[0].body).expect("put body");
    assert_eq!(body["location_id"], 1);
    assert_eq!(body["datetime"], "2026-12-02T10:00:00Z");
    assert_eq!(body["duration"], "1.00");
    assert_eq!(body["assignee_id"], 2);
    let delete_count = requests
        .iter()
        .filter(|req| req.method.as_str() == "DELETE")
        .count();
    assert_eq!(delete_count, 2);

    let import_path = dir.path().join("import.csv");
    std::fs::write(
        &import_path,
        "local,data,inicio,fim,publicador1,publicador2\nPlaza,03/12/2026,12:00,13:00,,\n",
    )
    .expect("import csv");
    let import_str = import_path.to_string_lossy().to_string();
    let output = run_cli(
        &["schedule", "cart", "import", "--file", &import_str],
        Some(&server.uri()),
        &[],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let result: Value = serde_json::from_str(stdout_text(&output).trim()).expect("import result");
    assert_eq!(result["entries"][0]["PublisherID"], 0);
    assert_eq!(result["applied"], false);
}

#[tokio::test]
async fn cli_auth_bootstrap_firefox_reads_sqlite_cookies() {
    let dir = tempdir().expect("tempdir");
    let profile = dir.path().join("firefox");
    std::fs::create_dir_all(&profile).expect("profile");
    let cookies_path = profile.join("cookies.sqlite");
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&cookies_path)
        .create_if_missing(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("sqlite");
    sqlx::query("CREATE TABLE moz_cookies (name TEXT, value TEXT, expiry INTEGER, host TEXT)")
        .execute(&pool)
        .await
        .expect("schema");
    let expiry = (chrono::Utc::now() + chrono::Duration::hours(2)).timestamp();
    sqlx::query("INSERT INTO moz_cookies (name, value, expiry, host) VALUES (?, ?, ?, ?)")
        .bind("hglogin")
        .bind("login-cookie")
        .bind(expiry)
        .bind("app.hourglass-app.com")
        .execute(&pool)
        .await
        .expect("insert");
    sqlx::query("INSERT INTO moz_cookies (name, value, expiry, host) VALUES (?, ?, ?, ?)")
        .bind("X-Hourglass-XSRF-Token")
        .bind("xsrf-cookie")
        .bind(expiry)
        .bind(".app.hourglass-app.com")
        .execute(&pool)
        .await
        .expect("insert");
    pool.close().await;

    let out_path = dir.path().join("tokens").join("auth-tokens.json");
    let out_str = out_path.to_string_lossy().to_string();
    let profile_str = profile.to_string_lossy().to_string();
    let output = run_cli(
        &[
            "auth",
            "bootstrap-firefox",
            "--profile",
            &profile_str,
            "--tokens-out",
            &out_str,
        ],
        None,
        &[],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    assert!(stdout_text(&output).contains("Firefox cookies exported"));
    let tokens: Value =
        serde_json::from_slice(&std::fs::read(&out_path).expect("tokens")).expect("json");
    assert_eq!(tokens["hg_login"], "login-cookie");
    assert_eq!(tokens["xsrf_token"], "xsrf-cookie");
    assert_eq!(tokens["origin"], "https://app.hourglass-app.com");
    let mode = std::fs::metadata(&out_path)
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let _ = Path::new(&out_path);
}

#[tokio::test]
async fn cli_schedule_missing_flags_and_http_errors() {
    for args in [
        vec!["schedule", "mm", "--json"],
        vec!["schedule", "av", "--json"],
        vec!["schedule", "wm", "--json"],
        vec!["schedule", "notifications", "--json"],
    ] {
        let output = run_cli(&args, None, &[], None).await;
        assert_eq!(output.status.code(), Some(1));
        assert!(stderr_text(&output).contains("Usage:"));
    }
    let server = MockServer::start().await;
    mount_error(
        &server,
        "GET",
        "/api/v0.2/scheduling/mm/meeting/2026-01-01_2026-01-31",
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/mm/meeting/2026-02-01_2026-02-28",
        200,
        json!([]),
    )
    .await;
    mount_error(
        &server,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-02-01_2026-02-28/mm",
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/mm/meeting/2026-03-01_2026-03-31",
        200,
        json!([]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-03-01_2026-03-31/mm",
        200,
        json!([]),
    )
    .await;
    mount_error(&server, "GET", "/api/v0.2/fsreport/users").await;
    let uri = server.uri();
    schedule_error(
        &uri,
        "mm",
        "2026-01-01",
        "2026-01-31",
        "failed to get meetings",
    )
    .await;
    schedule_error(
        &uri,
        "mm",
        "2026-02-01",
        "2026-02-28",
        "failed to get mm assignment statuses",
    )
    .await;
    schedule_error(
        &uri,
        "mm",
        "2026-03-01",
        "2026-03-31",
        "failed to get users",
    )
    .await;
}

async fn schedule_av_wm_error_server() -> MockServer {
    let server = MockServer::start().await;
    mount_error(
        &server,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-01-01_2026-01-31",
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-02-01_2026-02-28",
        200,
        json!([]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-03-01_2026-03-31",
        200,
        json!([]),
    )
    .await;
    mount_error(
        &server,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-03-01_2026-03-31/fm",
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-04-01_2026-04-30",
        200,
        json!([]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-04-01_2026-04-30/fm",
        200,
        json!([]),
    )
    .await;
    mount_error(&server, "GET", "/api/v0.2/fsreport/users").await;
    mount_error(&server, "GET", "/api/v0.2/privileges").await;
    server
}

#[tokio::test]
async fn cli_schedule_av_and_wm_error_stages() {
    let server = schedule_av_wm_error_server().await;
    let uri = server.uri();
    schedule_error(
        &uri,
        "av",
        "2026-01-01",
        "2026-01-31",
        "failed to get AV attendants",
    )
    .await;
    schedule_error(
        &uri,
        "av",
        "2026-02-01",
        "2026-02-28",
        "failed to get users",
    )
    .await;
    schedule_error(
        &uri,
        "wm",
        "2026-01-01",
        "2026-01-31",
        "failed to get AV attendants",
    )
    .await;
    schedule_error(
        &uri,
        "wm",
        "2026-03-01",
        "2026-03-31",
        "failed to get weekend part notifications",
    )
    .await;
    schedule_error(
        &uri,
        "wm",
        "2026-04-01",
        "2026-04-30",
        "failed to get users",
    )
    .await;
}

#[tokio::test]
async fn cli_schedule_privileges_and_check_rules_errors() {
    let server = schedule_av_wm_error_server().await;
    let uri = server.uri();
    expect_error(
        &["schedule", "privileges", "--json"],
        Some(&uri),
        &[],
        1,
        "failed to get privileges",
    )
    .await;
    expect_error(
        &["schedule", "check-rules", "--json"],
        Some(&uri),
        &[],
        1,
        "failed to get check rules",
    )
    .await;
}

async fn schedule_notifications_server() -> MockServer {
    let server = MockServer::start().await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-01-01_2026-01-31/ava",
        200,
        json!([
            {"id": 1, "date": "2026-01-05", "type": "ava", "part": 7, "flag": 10, "status": "declined", "assignee": 1},
            {"id": 2, "date": "2026-01-06", "type": "mm", "part": 7, "flag": 10, "status": "complete", "assignee": 2}
        ]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/mm/meeting/2026-01-01_2026-01-31",
        200,
        json!([
            {"date": "2026-01-05", "lgroup": 0, "tgw": [{"id": 7, "title": "Bible Reading"}], "fm": [], "lac": []}
        ]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-02-01_2026-02-28/ava",
        200,
        json!([
            {"id": 3, "date": "2026-02-05", "type": "ava", "part": 1, "status": "declined", "assignee": 1}
        ]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/mm/meeting/2026-03-01_2026-03-31",
        200,
        json!([]),
    )
    .await;
    Mock::given(method("GET"))
        .and(path_regex(
            r"^/api/v0\.2/scheduling/notifications/2026-03-01_2026-03-31/(mm|ava|fm|pubwit)$",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;
    mount_error(
        &server,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-04-01_2026-04-30/ava",
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-05-01_2026-05-31/ava",
        200,
        json!([]),
    )
    .await;
    mount_error(
        &server,
        "GET",
        "/api/v0.2/scheduling/mm/meeting/2026-05-01_2026-05-31",
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/fsreport/users",
        200,
        json!({"users": []}),
    )
    .await;
    server
}

#[tokio::test]
async fn cli_schedule_notifications_part_titles() {
    let server = schedule_notifications_server().await;
    let uri = server.uri();
    let output = expect_ok(
        &[
            "schedule",
            "notifications",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--type",
            "ava",
            "--json",
        ],
        Some(&uri),
        &[],
    )
    .await;
    assert!(json_stdout(&output).as_array().is_some());
    let output = expect_ok(
        &[
            "schedule",
            "notifications",
            "--from",
            "2026-02-01",
            "--to",
            "2026-02-28",
            "--type",
            "ava",
            "--json",
        ],
        Some(&uri),
        &[],
    )
    .await;
    assert_eq!(json_stdout(&output).as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn cli_schedule_notifications_type_and_error_paths() {
    let server = schedule_notifications_server().await;
    let uri = server.uri();
    let output = expect_ok(
        &[
            "schedule",
            "notifications",
            "--from",
            "2026-03-01",
            "--to",
            "2026-03-31",
            "--type",
            "",
            "--json",
        ],
        Some(&uri),
        &[],
    )
    .await;
    assert_eq!(json_stdout(&output), json!([]));
    let output = expect_ok(
        &[
            "schedule",
            "notifications",
            "--from",
            "2026-05-01",
            "--to",
            "2026-05-31",
            "--type",
            "ava",
            "--json",
        ],
        Some(&uri),
        &[],
    )
    .await;
    assert_eq!(json_stdout(&output), json!([]));
    expect_error(
        &[
            "schedule",
            "notifications",
            "--from",
            "2026-04-01",
            "--to",
            "2026-04-30",
            "--type",
            "ava",
        ],
        Some(&uri),
        &[],
        1,
        "failed to get notifications",
    )
    .await;
}

#[tokio::test]
async fn cli_help_version_parity_and_parse_errors() {
    let output = expect_ok(&["--help"], None, &[]).await;
    assert!(stdout_text(&output).contains("Usage"));
    let output = expect_ok(&["--version"], None, &[]).await;
    assert!(stdout_text(&output).contains("hourglass"));
    let output = expect_ok(&["parity", "--json"], None, &[]).await;
    let report = json_stdout(&output);
    assert_eq!(report["total"], json!(343));
    assert_eq!(report["conformant"], json!(343));
    let output = expect_ok(&["parity"], None, &[]).await;
    let text = stdout_text(&output);
    assert!(text.contains("endpoints=343"), "{text}");
    assert!(text.contains("client-side only (no API):"), "{text}");
    assert!(text.contains("note: verified"), "{text}");
    let output = run_cli(&["nope"], None, &[], None).await;
    assert_eq!(output.status.code(), Some(1));
    assert_ne!(stderr_text(&output), "");
}

#[tokio::test]
async fn cli_generated_resources_list_and_unknowns() {
    for args in [
        vec!["scheduling", "--json"],
        vec!["fsreport", "--json"],
        vec!["smpw", "--json"],
        vec!["circuit", "--json"],
        vec!["assistant", "--json"],
        vec!["api", "auth", "--json"],
    ] {
        let output = expect_ok(&args, None, &[]).await;
        assert!(
            json_stdout(&output)
                .as_array()
                .is_some_and(|rows| !rows.is_empty())
        );
    }
    let output = expect_ok(&["assistant"], None, &[]).await;
    assert!(stdout_text(&output).contains("chat"));
    expect_error(
        &["api", "nope", "--json"],
        None,
        &[],
        1,
        "no generated resource `nope`",
    )
    .await;
    let output = expect_error(
        &["scheduling", "nope", "--json"],
        None,
        &[],
        1,
        "unknown action `nope`",
    )
    .await;
    assert!(stderr_text(&output).contains(", ..."));
    let output = expect_error(
        &["circuit", "nope", "--json"],
        None,
        &[],
        1,
        "unknown action `nope`",
    )
    .await;
    assert!(!stderr_text(&output).contains(", ..."));
}

#[tokio::test]
async fn cli_generated_api_dry_runs_and_parse_errors() {
    let dir = tempdir().expect("tempdir");
    let body_path = dir.path().join("body.json");
    std::fs::write(&body_path, r#"{"message":"hi"}"#).expect("body");
    let body_arg = format!("@{}", body_path.display());
    let output = expect_ok(
        &[
            "assistant",
            "chat",
            "--body",
            &body_arg,
            "--dry-run",
            "--json",
        ],
        None,
        &[],
    )
    .await;
    let plan = json_stdout(&output);
    assert_eq!(plan["dry_run"], json!(true));
    assert_eq!(plan["method"], json!("POST"));
    assert_eq!(plan["body"]["message"], json!("hi"));
    let output = expect_ok(
        &["assistant", "chat", "--body", "{}", "--dry-run"],
        None,
        &[],
    )
    .await;
    assert!(stdout_text(&output).contains("dry-run POST"));
    assert!(stdout_text(&output).contains("body:"));
    assert!(stderr_text(&output).contains("pass --yes to execute"));
    expect_error(
        &["assistant", "chat", "--body", "{", "--dry-run"],
        None,
        &[],
        1,
        "invalid JSON body",
    )
    .await;
    expect_error(
        &[
            "assistant",
            "chat",
            "--body",
            "@/no/such/body.json",
            "--dry-run",
        ],
        None,
        &[],
        1,
        "/no/such/body.json",
    )
    .await;
    expect_error(
        &["assistant", "chat", "--dry-run", "--json"],
        None,
        &[],
        1,
        "requires a JSON object body",
    )
    .await;
}

#[tokio::test]
async fn cli_generated_api_executes_and_prints_responses() {
    let server = MockServer::start().await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/circuit",
        200,
        json!({"ok": true, "items": [1, 2]}),
    )
    .await;
    let uri = server.uri();
    let output = expect_ok(
        &["circuit", "get-my-circuit-data", "--json"],
        Some(&uri),
        &[],
    )
    .await;
    let parsed = json_stdout(&output);
    assert_eq!(parsed["status"], json!(200));
    assert_eq!(parsed["body"]["ok"], json!(true));
    let output = expect_ok(&["circuit", "get-my-circuit-data"], Some(&uri), &[]).await;
    assert!(stdout_text(&output).contains("200"));
    assert!(stdout_text(&output).contains("\"ok\""));
    let output = expect_ok(
        &["circuit", "get-my-circuit-data", "--dry-run", "--json"],
        None,
        &[],
    )
    .await;
    assert_eq!(json_stdout(&output)["method"], json!("GET"));
    let output = expect_ok(&["circuit", "get-my-circuit-data", "--dry-run"], None, &[]).await;
    assert!(stdout_text(&output).contains("dry-run GET"));
    let output = expect_ok(&["assistant", "chat", "--body", "{}"], None, &[]).await;
    assert!(stdout_text(&output).contains("dry-run POST"));
    assert!(stderr_text(&output).contains("pass --yes to execute"));
    expect_error(
        &[
            "assistant",
            "chat",
            "--body",
            "{}",
            "--yes",
            "--param",
            "bogus=1",
        ],
        None,
        &[],
        1,
        "unknown param",
    )
    .await;
}

#[tokio::test]
async fn cli_generated_api_writes_and_redacts_invalid_json() {
    let server = MockServer::start().await;
    mount_json(
        &server,
        "POST",
        "/api/v0.2/assistant/chat",
        200,
        json!({"ok": true, "xsrf": "super-secret"}),
    )
    .await;
    let uri = server.uri();
    let output = expect_ok(
        &["assistant", "chat", "--body", "{}", "--yes", "--json"],
        Some(&uri),
        &[],
    )
    .await;
    let parsed = json_stdout(&output);
    assert_eq!(parsed["status"], json!(200));
    assert_eq!(parsed["body"]["ok"], json!(true));
    let text_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/circuit"))
        .respond_with(ResponseTemplate::new(200).set_body_string("plain body"))
        .mount(&text_server)
        .await;
    let output = expect_ok(
        &["circuit", "get-my-circuit-data"],
        Some(&text_server.uri()),
        &[],
    )
    .await;
    assert!(stdout_text(&output).contains("plain body"));
    let output = expect_ok(
        &["circuit", "get-my-circuit-data", "--json"],
        Some(&text_server.uri()),
        &[],
    )
    .await;
    assert_eq!(json_stdout(&output)["body"], json!("plain body"));
    let error_server = MockServer::start().await;
    mount_error(&error_server, "GET", "/api/v0.2/circuit").await;
    expect_error(
        &["circuit", "get-my-circuit-data", "--json"],
        Some(&error_server.uri()),
        &[],
        1,
        "500",
    )
    .await;
}

async fn notifications_cover_server() -> MockServer {
    let server = MockServer::start().await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-01-01_2026-01-31/declined",
        200,
        json!([
            {"id": 1, "date": "2026-01-04", "type": "declined", "status": "declined", "assignee": 42, "part": 3},
            {"id": 2, "date": "2026-01-05", "type": "declined", "status": "pending", "assignee": 43, "part": 4}
        ]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-01-01_2026-01-31/mm",
        200,
        json!([
            {"id": 3, "date": "2026-01-06", "type": "mm", "status": "declined", "assignee": 7, "part": 9}
        ]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-01-01_2026-01-31/ava",
        200,
        json!([
            {"id": 4, "date": "2026-01-07", "type": "ava", "status": "pending", "assignee": 8, "part": 1}
        ]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-01-01_2026-01-31",
        200,
        json!([
            {"id": 5, "date": "2026-01-08", "type": "fm", "status": "pending", "assignee": 9, "part": 2}
        ]),
    )
    .await;
    server
}

#[tokio::test]
async fn cli_rejections_and_notifications_cover_modes() {
    let server = notifications_cover_server().await;
    let uri = server.uri();
    let output = expect_ok(
        &[
            "rejections",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--json",
        ],
        Some(&uri),
        &[],
    )
    .await;
    let rows = json_stdout(&output);
    assert_eq!(rows.as_array().map(Vec::len), Some(1));
    assert_eq!(rows[0]["who"], json!("42"));
    let output = expect_ok(
        &["rejections", "--from", "2026-01-01", "--to", "2026-01-31"],
        Some(&uri),
        &[],
    )
    .await;
    assert!(stdout_text(&output).contains("42"));
    assert!(stderr_text(&output).contains("1 row(s)"));
    let output = expect_ok(
        &[
            "rejections",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--type",
            "mm",
            "--json",
        ],
        Some(&uri),
        &[],
    )
    .await;
    assert_eq!(json_stdout(&output).as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn cli_notifications_modes_and_error_paths() {
    let server = notifications_cover_server().await;
    let uri = server.uri();
    let output = expect_ok(
        &[
            "notifications",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--type",
            "ava",
            "--json",
        ],
        Some(&uri),
        &[],
    )
    .await;
    assert_eq!(json_stdout(&output)[0]["type"], json!("ava"));
    let output = expect_ok(
        &[
            "notifications",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--type",
            "ava",
        ],
        Some(&uri),
        &[],
    )
    .await;
    assert!(stdout_text(&output).contains("2026-01-07"));
    assert!(stderr_text(&output).contains("1 row(s)"));
    let output = expect_ok(
        &[
            "notifications",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--json",
        ],
        Some(&uri),
        &[],
    )
    .await;
    assert_eq!(json_stdout(&output)[0]["type"], json!("fm"));
}

#[tokio::test]
async fn cli_notifications_and_rejections_http_errors() {
    let error_server = MockServer::start().await;
    mount_error(
        &error_server,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-01-01_2026-01-31/declined",
    )
    .await;
    mount_error(
        &error_server,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-01-01_2026-01-31",
    )
    .await;
    expect_error(
        &[
            "rejections",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--json",
        ],
        Some(&error_server.uri()),
        &[],
        1,
        "500",
    )
    .await;
    expect_error(
        &[
            "notifications",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--json",
        ],
        Some(&error_server.uri()),
        &[],
        1,
        "500",
    )
    .await;
}

#[tokio::test]
async fn cli_range_defaults_errors_and_session_token_paths() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;
    let uri = server.uri();
    let output = expect_ok(&["notifications", "--json"], Some(&uri), &[]).await;
    assert_eq!(json_stdout(&output), json!([]));
    expect_error(
        &["rejections", "--from", "bad", "--to", "2026-01-01"],
        None,
        &[],
        1,
        "bad date",
    )
    .await;
    expect_error(
        &["rejections", "--from", "2026-02-01", "--to", "2026-01-01"],
        None,
        &[],
        1,
        "is after",
    )
    .await;
    let dir = tempdir().expect("tokens");
    let tokens_path = dir.path().join("auth-tokens.json");
    write_tokens_file(&tokens_path, &uri, Some("2099-01-01T00:00:00Z"));
    let data_dir = dir.path().to_string_lossy().to_string();
    expect_ok(
        &["rejections", "--from", "2026-01-01", "--to", "2026-01-31"],
        Some(&uri),
        &[("HOURGLASS_DATA_DIR", &data_dir)],
    )
    .await;
    let output = run_cli_full(
        &["notifications", "--json"],
        Some(&uri),
        &[],
        &["HOURGLASS_DATA_DIR"],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
}

#[tokio::test]
async fn cli_users_errors_and_hg_client_auth_modes() {
    let error_server = MockServer::start().await;
    mount_error(&error_server, "GET", "/api/v0.2/fsreport/users").await;
    expect_error(
        &["users", "--json"],
        Some(&error_server.uri()),
        &[],
        1,
        "failed to get users",
    )
    .await;
    let server = MockServer::start().await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/fsreport/users",
        200,
        json!({"users": [{"id": 1, "descriptor": "Alice"}]}),
    )
    .await;
    let uri = server.uri();
    expect_ok(
        &["users", "--json"],
        Some(&uri),
        &[("WEBAUTHN_CREDENTIALS_PATH", "/proc/nope/credentials.json")],
    )
    .await;
    let home = tempdir().expect("home");
    let config_dir = home.path().join(".hourglass-cli");
    std::fs::create_dir_all(&config_dir).expect("config");
    std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let tokens_path = config_dir.join("auth-tokens.json");
    write_tokens_file(&tokens_path, &uri, Some("2099-01-01T00:00:00Z"));
    let profile = home.path().join("profile");
    std::fs::create_dir_all(&profile).expect("profile");
    let home_str = home.path().to_string_lossy().to_string();
    let tokens_str = tokens_path.to_string_lossy().to_string();
    let profile_str = profile.to_string_lossy().to_string();
    expect_ok(
        &["users", "--json"],
        Some(&uri),
        &[
            ("HOME", &home_str),
            ("WEBAUTHN_TOKENS_PATH", &tokens_str),
            ("CHROME_PROFILE_DIR", &profile_str),
        ],
    )
    .await;
    expect_ok(
        &["users", "--json"],
        Some(&uri),
        &[("WEBAUTHN_TOKENS_PATH", ""), ("TOKENS_PATH", &tokens_str)],
    )
    .await;
    let data_dir = tempdir().expect("data");
    write_tokens_file(
        &data_dir.path().join("auth-tokens.json"),
        &uri,
        Some("2099-01-01T00:00:00Z"),
    );
    let data_str = data_dir.path().to_string_lossy().to_string();
    expect_ok(
        &["users", "--json"],
        Some(&uri),
        &[("HOURGLASS_DATA_DIR", &data_str)],
    )
    .await;
}

#[tokio::test]
async fn cli_session_token_validation_errors() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;
    let uri = server.uri();
    let dir = tempdir().expect("data");
    let tokens_path = dir.path().join("auth-tokens.json");
    let data_str = dir.path().to_string_lossy().to_string();
    write_tokens_file(
        &tokens_path,
        "https://evil.example",
        Some("2099-01-01T00:00:00Z"),
    );
    expect_error(
        &["notifications", "--json"],
        Some(&uri),
        &[("HOURGLASS_DATA_DIR", &data_str)],
        1,
        "belongs to",
    )
    .await;
    std::fs::write(&tokens_path, b"not json").expect("write");
    std::fs::set_permissions(&tokens_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    expect_error(
        &["notifications", "--json"],
        Some(&uri),
        &[("HOURGLASS_DATA_DIR", &data_str)],
        1,
        "auth-tokens.json",
    )
    .await;
    write_tokens_file(&tokens_path, &uri, Some("2099-01-01T00:00:00Z"));
    std::fs::set_permissions(&tokens_path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    expect_error(
        &["notifications", "--json"],
        Some(&uri),
        &[("HOURGLASS_DATA_DIR", &data_str)],
        1,
        "chmod 600",
    )
    .await;
    std::fs::remove_file(&tokens_path).expect("remove");
    std::fs::create_dir_all(&tokens_path).expect("dir");
    std::fs::set_permissions(&tokens_path, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    expect_error(
        &["notifications", "--json"],
        Some(&uri),
        &[("HOURGLASS_DATA_DIR", &data_str)],
        1,
        "auth-tokens.json",
    )
    .await;
    std::fs::remove_dir(&tokens_path).expect("rmdir");
    let home = tempdir().expect("home");
    let home_str = home.path().to_string_lossy().to_string();
    let output = run_cli_full(
        &["notifications", "--json"],
        Some(&uri),
        &[("HOME", &home_str)],
        &["HOURGLASS_DATA_DIR"],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let output = run_cli_full(
        &["notifications", "--json"],
        Some(&uri),
        &[],
        &["HOURGLASS_DATA_DIR", "HOME"],
        None,
    )
    .await;
    assert!(output.status.success(), "{}", stderr_text(&output));
}

#[tokio::test]
async fn cli_auth_status_login_and_credential_errors() {
    let server = MockServer::start().await;
    let uri = server.uri();
    let dir = tempdir().expect("auth");
    let tokens_path = dir.path().join("tokens.json");
    let tokens_str = tokens_path.to_string_lossy().to_string();
    let output = expect_ok(
        &[
            "auth",
            "status",
            "--tokens",
            "/no/such/tokens.json",
            "--json",
        ],
        Some(&uri),
        &[("DISPLAY", "")],
    )
    .await;
    let status = json_stdout(&output);
    assert_eq!(status["tokens_valid"], json!(false));
    assert!(
        status["tokens_error"]
            .as_str()
            .is_some_and(|text| !text.is_empty())
    );
    write_tokens_file(&tokens_path, &uri, Some("2099-01-01T00:00:00Z"));
    let output = expect_ok(
        &["auth", "status", "--tokens", &tokens_str, "--json"],
        Some(&uri),
        &[],
    )
    .await;
    let status = json_stdout(&output);
    assert_eq!(status["tokens_valid"], json!(true));
    assert_eq!(status["hglogin_present"], json!(true));
    assert_eq!(status["xsrf_present"], json!(true));
    let output = expect_ok(
        &["auth", "status", "--json"],
        Some(&uri),
        &[("WEBAUTHN_TOKENS_PATH", &tokens_str)],
    )
    .await;
    assert_eq!(json_stdout(&output)["tokens_valid"], json!(true));
}

#[tokio::test]
async fn cli_auth_login_errors_and_zero_expiry() {
    let server = MockServer::start().await;
    let uri = server.uri();
    let dir = tempdir().expect("auth");
    let tokens_path = dir.path().join("tokens.json");
    let tokens_str = tokens_path.to_string_lossy().to_string();
    expect_error(
        &["auth", "login"],
        Some(&uri),
        &[],
        2,
        "passkey not registered",
    )
    .await;
    let credentials_path = dir.path().join("credentials.json");
    std::fs::write(&credentials_path, b"{\"credentials\":[]}").expect("creds");
    std::fs::set_permissions(&credentials_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod");
    let creds_str = credentials_path.to_string_lossy().to_string();
    expect_error(
        &["auth", "login"],
        Some(&uri),
        &[
            ("DISPLAY", ""),
            ("WEBAUTHN_CREDENTIALS_PATH", &creds_str),
            ("WEBAUTHN_TOKENS_PATH", "/no/such/tokens.json"),
        ],
        1,
        "passkey login failed",
    )
    .await;
    write_tokens_file(&tokens_path, &uri, None);
    let output = expect_ok(
        &["auth", "login"],
        Some(&uri),
        &[
            ("DISPLAY", ""),
            ("WEBAUTHN_CREDENTIALS_PATH", &creds_str),
            ("WEBAUTHN_TOKENS_PATH", &tokens_str),
        ],
    )
    .await;
    assert!(stdout_text(&output).contains("0001-01-01T00:00:00Z"));
}

async fn mount_cart_fixture(server: &MockServer, schedule_route: &str, schedule_body: Value) {
    mount_json(
        server,
        "GET",
        "/api/v0.2/fsreport/users",
        200,
        json!({"users": [{"id": 2, "descriptor": "Ana"}]}),
    )
    .await;
    mount_json(
        server,
        "GET",
        "/api/v0.2/scheduling/pw/locations",
        200,
        json!([{"id": 1, "name": "Plaza", "disabled": false, "notes": ""}]),
    )
    .await;
    mount_json(server, "GET", schedule_route, 200, schedule_body).await;
}

#[tokio::test]
async fn cli_cart_import_validation_and_problems() {
    expect_error(
        &["schedule", "cart", "import", "--json"],
        None,
        &[],
        2,
        "missing --file",
    )
    .await;
    expect_error(
        &["schedule", "cart", "import", "--file", "/no/such/file.csv"],
        None,
        &[],
        1,
        "No such file",
    )
    .await;
    let dir = tempdir().expect("cart");
    let bad = dir.path().join("bad.csv");
    std::fs::write(&bad, "bad,header\nonly-one\n").expect("bad");
    let bad_str = bad.to_string_lossy().to_string();
    expect_error(
        &["schedule", "cart", "import", "--file", &bad_str],
        None,
        &[],
        1,
        "header must be",
    )
    .await;
    let empty = dir.path().join("empty.csv");
    std::fs::write(&empty, "local,data,inicio,fim,publicador1,publicador2\n").expect("empty");
    let empty_str = empty.to_string_lossy().to_string();
    expect_error(
        &["schedule", "cart", "import", "--file", &empty_str, "--json"],
        None,
        &[],
        1,
        "spreadsheet has no schedule rows",
    )
    .await;
}

#[tokio::test]
async fn cli_cart_import_problems_and_apply_gate() {
    let dir = tempdir().expect("cart");
    let server = MockServer::start().await;
    mount_cart_fixture(
        &server,
        "/api/v0.2/scheduling/pw/schedule/2026-12-01_2026-12-31",
        json!([]),
    )
    .await;
    let uri = server.uri();
    let overlap = dir.path().join("overlap.csv");
    std::fs::write(
        &overlap,
        "local,data,inicio,fim,publicador1,publicador2\nPlaza,01/12/2026,08:00,09:00,Ana,\nPlaza,01/12/2026,08:30,09:30,Ana,\n",
    )
    .expect("overlap");
    let overlap_str = overlap.to_string_lossy().to_string();
    let output = expect_error(
        &[
            "schedule",
            "cart",
            "import",
            "--file",
            &overlap_str,
            "--json",
        ],
        Some(&uri),
        &[],
        1,
        "problem(s)",
    )
    .await;
    assert!(
        json_stdout(&output)["problems"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
    );
    let clean = dir.path().join("clean.csv");
    std::fs::write(
        &clean,
        "local,data,inicio,fim,publicador1,publicador2\nPlaza,02/12/2026,10:00,11:00,Ana,\n",
    )
    .expect("clean");
    let clean_str = clean.to_string_lossy().to_string();
    expect_error(
        &[
            "schedule", "cart", "import", "--file", &clean_str, "--apply",
        ],
        Some(&uri),
        &[],
        1,
        "write apply is not enabled yet",
    )
    .await;
}

#[tokio::test]
async fn cli_cart_copy_validation_and_dry_run() {
    let copy_args = [
        "schedule", "cart", "copy", "--from", "bad", "--to", "2026-02",
    ];
    expect_error(&copy_args, None, &[], 2, "must be YYYY-MM").await;
    let copy_args = [
        "schedule", "cart", "copy", "--from", "2026-xx", "--to", "2026-02",
    ];
    expect_error(&copy_args, None, &[], 2, "must be YYYY-MM").await;
    let copy_args = [
        "schedule", "cart", "copy", "--from", "2026-13", "--to", "2026-02",
    ];
    expect_error(&copy_args, None, &[], 2, "must be YYYY-MM").await;
    let server = MockServer::start().await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/pw/schedule/2026-12-01_2026-12-31",
        200,
        json!([{
            "id": 10, "location_id": 1, "datetime": "2026-12-01T08:00:00Z",
            "duration": "1.00", "assignee_id": 2, "status": "ok"
        }]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/pw/schedule/2026-01-01_2026-01-31",
        200,
        json!([]),
    )
    .await;
    let uri = server.uri();
    let output = expect_ok(
        &[
            "schedule", "cart", "copy", "--from", "2026-12", "--to", "2026-01", "--json",
        ],
        Some(&uri),
        &[],
    )
    .await;
    let copy = json_stdout(&output);
    assert_eq!(copy["applied"], json!(false));
    assert!(
        copy["entries"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
    );
}

#[tokio::test]
async fn cli_cart_copy_apply_failure_and_empty_plan() {
    let fail_server = MockServer::start().await;
    mount_json(
        &fail_server,
        "GET",
        "/api/v0.2/scheduling/pw/schedule/2026-12-01_2026-12-31",
        200,
        json!([{
            "id": 10, "location_id": 1, "datetime": "2026-12-01T08:00:00Z",
            "duration": "1.00", "assignee_id": 2, "status": "ok"
        }]),
    )
    .await;
    mount_json(
        &fail_server,
        "GET",
        "/api/v0.2/scheduling/pw/schedule/2026-01-01_2026-01-31",
        200,
        json!([]),
    )
    .await;
    mount_error(&fail_server, "PUT", "/api/v0.2/scheduling/pw/schedule").await;
    expect_error(
        &[
            "schedule", "cart", "copy", "--from", "2026-12", "--to", "2026-01", "--apply",
        ],
        Some(&fail_server.uri()),
        &[("HOURGLASS_ALLOW_CART", "1")],
        1,
        "failed to create assignment",
    )
    .await;
    let empty_server = MockServer::start().await;
    mount_json(
        &empty_server,
        "GET",
        "/api/v0.2/scheduling/pw/schedule/2026-11-01_2026-11-30",
        200,
        json!([]),
    )
    .await;
    mount_json(
        &empty_server,
        "GET",
        "/api/v0.2/scheduling/pw/schedule/2026-10-01_2026-10-31",
        200,
        json!([]),
    )
    .await;
    let output = expect_ok(
        &[
            "schedule", "cart", "copy", "--from", "2026-11", "--to", "2026-10", "--apply", "--json",
        ],
        Some(&empty_server.uri()),
        &[],
    )
    .await;
    assert_eq!(json_stdout(&output)["applied"], json!(false));
}

#[tokio::test]
async fn cli_cart_copy_fetch_errors() {
    let error_server = MockServer::start().await;
    mount_error(
        &error_server,
        "GET",
        "/api/v0.2/scheduling/pw/schedule/2026-09-01_2026-09-30",
    )
    .await;
    expect_error(
        &[
            "schedule", "cart", "copy", "--from", "2026-09", "--to", "2026-08",
        ],
        Some(&error_server.uri()),
        &[],
        1,
        "500",
    )
    .await;
    let target_server = MockServer::start().await;
    mount_json(
        &target_server,
        "GET",
        "/api/v0.2/scheduling/pw/schedule/2026-08-01_2026-08-31",
        200,
        json!([]),
    )
    .await;
    mount_error(
        &target_server,
        "GET",
        "/api/v0.2/scheduling/pw/schedule/2026-07-01_2026-07-31",
    )
    .await;
    expect_error(
        &[
            "schedule", "cart", "copy", "--from", "2026-08", "--to", "2026-07",
        ],
        Some(&target_server.uri()),
        &[],
        1,
        "500",
    )
    .await;
}

#[tokio::test]
async fn cli_cart_export_xlsx_and_conversion_errors() {
    let server = MockServer::start().await;
    mount_cart_fixture(
        &server,
        "/api/v0.2/scheduling/pw/schedule/2026-12-01_2026-12-31",
        json!([]),
    )
    .await;
    let uri = server.uri();
    let dir = tempdir().expect("cart");
    let bin_dir = dir.path().join("bin");
    std::fs::create_dir_all(&bin_dir).expect("bin");
    let path_with_fake = write_fake_soffice(&bin_dir);
    let out_path = dir.path().join("export.xlsx");
    let out_str = out_path.to_string_lossy().to_string();
    let output = expect_ok(
        &[
            "schedule", "cart", "export", "--from", "2026-12", "--to", "2026-12", "--file",
            &out_str,
        ],
        Some(&uri),
        &[("PATH", &path_with_fake)],
    )
    .await;
    assert_eq!(json_stdout(&output)["rows"], json!(0));
    assert!(out_path.exists());
    expect_error(
        &[
            "schedule", "cart", "export", "--from", "2026-12", "--to", "2026-12", "--file",
            &out_str,
        ],
        Some(&uri),
        &[("PATH", &path_with_fake), ("FAKE_SOFFICE_FAIL", "1")],
        1,
        "mock conversion failure",
    )
    .await;
    expect_error(
        &[
            "schedule", "cart", "export", "--from", "2026-12", "--to", "2026-12", "--file",
            &out_str,
        ],
        Some(&uri),
        &[("PATH", &path_with_fake), ("FAKE_SOFFICE_SILENT", "1")],
        1,
        "No such file",
    )
    .await;
    expect_error(
        &[
            "schedule", "cart", "export", "--from", "2026-12", "--to", "2026-12", "--file",
            &out_str,
        ],
        Some(&uri),
        &[("PATH", "/nonexistent")],
        1,
        "soffice failed",
    )
    .await;
}

#[tokio::test]
async fn cli_cart_xlsx_import_and_output_dir_errors() {
    let server = MockServer::start().await;
    mount_cart_fixture(
        &server,
        "/api/v0.2/scheduling/pw/schedule/2026-12-01_2026-12-31",
        json!([]),
    )
    .await;
    let uri = server.uri();
    let dir = tempdir().expect("cart");
    let bin_dir = dir.path().join("bin");
    std::fs::create_dir_all(&bin_dir).expect("bin");
    let path_with_fake = write_fake_soffice(&bin_dir);
    let xlsx_path = dir.path().join("import.xlsx");
    std::fs::write(
        &xlsx_path,
        "local,data,inicio,fim,publicador1,publicador2\nPlaza,02/12/2026,10:00,11:00,Ana,\n",
    )
    .expect("xlsx");
    let xlsx_str = xlsx_path.to_string_lossy().to_string();
    let import_output = expect_ok(
        &["schedule", "cart", "import", "--file", &xlsx_str, "--json"],
        Some(&uri),
        &[("PATH", &path_with_fake)],
    )
    .await;
    assert_eq!(json_stdout(&import_output)["applied"], json!(false));
    let dir_target = dir.path().join("outdir");
    std::fs::create_dir_all(&dir_target).expect("outdir");
    let dir_str = dir_target.to_string_lossy().to_string();
    expect_error(
        &[
            "schedule", "cart", "export", "--from", "2026-12", "--to", "2026-12", "--file",
            &dir_str,
        ],
        Some(&uri),
        &[],
        1,
        "Is a directory",
    )
    .await;
}

#[tokio::test]
async fn cli_cart_copy_apply_marks_created() {
    let server = MockServer::start().await;
    let source = json!([{
        "id": 10, "location_id": 1, "datetime": "2026-12-01T08:00:00Z",
        "duration": "1.00", "assignee_id": 2, "status": "ok"
    }]);
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/pw/schedule/2026-12-01_2026-12-31",
        200,
        source,
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/pw/schedule/2026-01-01_2026-01-31",
        200,
        json!([]),
    )
    .await;
    mount_json(
        &server,
        "PUT",
        "/api/v0.2/scheduling/pw/schedule",
        201,
        json!({}),
    )
    .await;
    let output = expect_ok(
        &[
            "schedule", "cart", "copy", "--from", "2026-12", "--to", "2026-01", "--apply", "--json",
        ],
        Some(&server.uri()),
        &[("HOURGLASS_ALLOW_CART", "1")],
    )
    .await;
    let result = json_stdout(&output);
    assert_eq!(result["applied"], json!(true));
    assert_eq!(result["target_after"], json!(0));
    assert!(result["created"].as_u64().is_some_and(|count| count > 0));
}

#[tokio::test]
async fn cli_cart_sync_dry_run_and_empty_diff() {
    let server = MockServer::start().await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/fsreport/users",
        200,
        json!({"users": [{"id": 2, "descriptor": "Ana"}]}),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/pw/locations",
        200,
        json!([{"id": 1, "name": "Plaza", "disabled": false, "notes": ""}]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/pw/schedule/2026-12-01_2026-12-31",
        200,
        json!([{
            "id": 50, "location_id": 1, "datetime": "2026-12-02T10:00:00Z",
            "duration": "1.00", "assignee_id": 2, "status": "ok"
        }]),
    )
    .await;
    let uri = server.uri();
    let dir = tempdir().expect("cart");
    let clean = dir.path().join("clean.csv");
    std::fs::write(
        &clean,
        "local,data,inicio,fim,publicador1,publicador2\nPlaza,02/12/2026,10:00,11:00,Ana,\n",
    )
    .expect("clean");
    let clean_str = clean.to_string_lossy().to_string();
    let output = expect_ok(
        &["schedule", "cart", "sync", "--file", &clean_str, "--json"],
        Some(&uri),
        &[],
    )
    .await;
    let result = json_stdout(&output);
    assert_eq!(result["applied"], json!(false));
    assert_eq!(result["create"], json!(0));
    assert_eq!(result["delete"], json!(0));
    let output = expect_ok(
        &[
            "schedule", "cart", "sync", "--file", &clean_str, "--apply", "--json",
        ],
        Some(&uri),
        &[("HOURGLASS_ALLOW_CART", "1")],
    )
    .await;
    assert_eq!(json_stdout(&output)["applied"], json!(false));
}

fn sync_csv(dir: &Path) -> String {
    let path = dir.join("sync.csv");
    std::fs::write(
        &path,
        "local,data,inicio,fim,publicador1,publicador2\nPlaza,02/12/2026,10:00,11:00,Ana,\n",
    )
    .expect("sync csv");
    path.to_string_lossy().to_string()
}

async fn mount_sync_base(server: &MockServer, schedule_body: Value) {
    mount_json(
        server,
        "GET",
        "/api/v0.2/fsreport/users",
        200,
        json!({"users": [{"id": 2, "descriptor": "Ana"}]}),
    )
    .await;
    mount_json(
        server,
        "GET",
        "/api/v0.2/scheduling/pw/locations",
        200,
        json!([{"id": 1, "name": "Plaza", "disabled": false, "notes": ""}]),
    )
    .await;
    mount_json(
        server,
        "GET",
        "/api/v0.2/scheduling/pw/schedule/2026-12-01_2026-12-31",
        200,
        schedule_body,
    )
    .await;
}

#[tokio::test]
async fn cli_cart_sync_create_failure() {
    let fail_server = MockServer::start().await;
    mount_sync_base(&fail_server, json!([])).await;
    mount_error(&fail_server, "PUT", "/api/v0.2/scheduling/pw/schedule").await;
    let dir = tempdir().expect("cart");
    let create_str = sync_csv(dir.path());
    expect_error(
        &["schedule", "cart", "sync", "--file", &create_str, "--apply"],
        Some(&fail_server.uri()),
        &[],
        1,
        "failed to create assignment",
    )
    .await;
}

#[tokio::test]
async fn cli_cart_sync_prune_failure() {
    let delete_server = MockServer::start().await;
    mount_sync_base(
        &delete_server,
        json!([
            {"id": 50, "location_id": 1, "datetime": "2026-12-02T10:00:00Z", "duration": "1.00", "assignee_id": 2, "status": "ok"},
            {"id": 51, "location_id": 1, "datetime": "2026-12-05T10:00:00Z", "duration": "1.00", "assignee_id": 2, "status": "ok"}
        ]),
    )
    .await;
    mount_error(
        &delete_server,
        "DELETE",
        "/api/v0.2/scheduling/pw/schedule/51",
    )
    .await;
    let dir = tempdir().expect("cart");
    let delete_str = sync_csv(dir.path());
    expect_error(
        &[
            "schedule",
            "cart",
            "sync",
            "--file",
            &delete_str,
            "--apply",
            "--prune",
        ],
        Some(&delete_server.uri()),
        &[],
        1,
        "failed to remove assignment",
    )
    .await;
}

async fn assign_preview_confirm(uri: &str) -> String {
    let output = expect_ok(
        &[
            "assign",
            "swap",
            "--slot",
            "9",
            "--to",
            "Target",
            "--from",
            "2026-03-01",
            "--until",
            "2026-03-31",
            "--dry-run",
            "--json",
        ],
        Some(uri),
        &[],
    )
    .await;
    json_stdout(&output)["confirm"]
        .as_str()
        .expect("confirm")
        .to_string()
}

fn swap_av_rows() -> Value {
    json!([{
        "id": 9, "type": "video", "assignee": null, "slot": 1,
        "date": "2026-03-02", "status": "pending", "updated_at": "2026-03-01T10:00:00Z"
    }])
}

async fn mount_assign_fixture(server: &MockServer, put_status: u16, put_body: Value) {
    mount_json(
        server,
        "GET",
        "/api/v0.2/fsreport/users",
        200,
        json!({"users": [{"id": 5, "descriptor": "Target"}]}),
    )
    .await;
    mount_json(
        server,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-03-01_2026-03-31",
        200,
        swap_av_rows(),
    )
    .await;
    mount_json(
        server,
        "PUT",
        "/api/v0.2/scheduling/av_attendant/9",
        put_status,
        put_body,
    )
    .await;
}

#[tokio::test]
async fn cli_assign_swap_validation_errors() {
    expect_error(
        &[
            "assign",
            "swap",
            "--slot",
            "1",
            "--to",
            "Target",
            "--dry-run",
            "--confirm",
            "abc",
        ],
        None,
        &[],
        1,
        "use either --dry-run or --confirm",
    )
    .await;
    expect_error(
        &["assign", "swap", "--to", "Target", "--dry-run"],
        None,
        &[],
        1,
        "missing required --slot",
    )
    .await;
    expect_error(
        &["assign", "swap", "--slot", "1", "--dry-run"],
        None,
        &[],
        1,
        "missing required --to",
    )
    .await;
    expect_error(
        &[
            "assign",
            "swap",
            "--slot",
            "9",
            "--to",
            "Target",
            "--confirm",
            " ",
        ],
        None,
        &[("HOURGLASS_ALLOW_ASSIGN", "1")],
        2,
        "missing --confirm token",
    )
    .await;
}

#[tokio::test]
async fn cli_assign_swap_server_errors_and_confirm_checks() {
    let av_error = MockServer::start().await;
    mount_error(
        &av_error,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-03-01_2026-03-31",
    )
    .await;
    swap_dry_run_error(&av_error.uri(), "Target", &[], "500").await;
    let users_error = MockServer::start().await;
    mount_json(
        &users_error,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-03-01_2026-03-31",
        200,
        swap_av_rows(),
    )
    .await;
    mount_error(&users_error, "GET", "/api/v0.2/fsreport/users").await;
    swap_dry_run_error(&users_error.uri(), "Target", &[], "failed to get users").await;
    let unknown_user_server = MockServer::start().await;
    mount_assign_fixture(&unknown_user_server, 200, json!({})).await;
    swap_dry_run_error(&unknown_user_server.uri(), "Unknown", &[], "unknown user").await;
}

#[tokio::test]
async fn cli_assign_swap_confirm_checks_and_missing_timestamp() {
    let server = MockServer::start().await;
    mount_assign_fixture(
        &server,
        200,
        json!({
            "id": 9, "type": "video", "assignee": 5, "slot": 1,
            "date": "2026-03-02", "status": "pending", "updated_at": null
        }),
    )
    .await;
    let uri = server.uri();
    let output = expect_ok(
        &[
            "assign",
            "swap",
            "--slot",
            "9",
            "--to",
            "Target",
            "--from",
            "2026-03-01",
            "--until",
            "2026-03-31",
            "--dry-run",
            "--json",
        ],
        Some(&uri),
        &[],
    )
    .await;
    let preview = json_stdout(&output);
    let confirm = preview["confirm"].as_str().expect("confirm").to_string();
    let output = swap_with_confirm(&uri, "wrong", false).await;
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr_text(&output).contains("confirm token mismatch"));
    let output = swap_with_confirm(&uri, &confirm, true).await;
    assert!(output.status.success(), "{}", stderr_text(&output));
    let applied = json_stdout(&output);
    assert_eq!(applied["applied"], json!(true));
    assert_eq!(applied["after"]["assignee_id"], json!(5));
    assert_eq!(
        applied["after"]["updated_at"],
        preview["after"]["updated_at"]
    );
}

#[tokio::test]
async fn cli_assign_swap_apply_put_error() {
    let server = MockServer::start().await;
    mount_assign_fixture(&server, 500, json!({"error": "boom"})).await;
    let uri = server.uri();
    let output = expect_ok(
        &[
            "assign",
            "swap",
            "--slot",
            "9",
            "--to",
            "Target",
            "--from",
            "2026-03-01",
            "--until",
            "2026-03-31",
            "--dry-run",
            "--json",
        ],
        Some(&uri),
        &[],
    )
    .await;
    let confirm = json_stdout(&output)["confirm"]
        .as_str()
        .expect("confirm")
        .to_string();
    expect_error(
        &[
            "assign",
            "swap",
            "--slot",
            "9",
            "--to",
            "Target",
            "--from",
            "2026-03-01",
            "--until",
            "2026-03-31",
            "--confirm",
            &confirm,
        ],
        Some(&uri),
        &[("HOURGLASS_ALLOW_ASSIGN", "1")],
        1,
        "failed to swap assignee",
    )
    .await;
}

fn cleanup_rules(path: &Path, body: &str) {
    std::fs::write(path, body).expect("rules");
}

#[tokio::test]
async fn cli_cleanup_validation_and_rule_errors() {
    expect_error(
        &["cleanup", "history", "--json"],
        None,
        &[],
        1,
        "usage: hourglass cleanup history",
    )
    .await;
    expect_error(
        &[
            "cleanup",
            "history",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--types",
            "",
            "--json",
        ],
        None,
        &[],
        1,
        "usage: hourglass cleanup history",
    )
    .await;
    let server = MockServer::start().await;
    mount_error(
        &server,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-01-01_2026-01-31",
    )
    .await;
    expect_error(
        &[
            "cleanup",
            "history",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--types",
            "video",
            "--json",
        ],
        Some(&server.uri()),
        &[],
        1,
        "failed to get AV history",
    )
    .await;
}

#[tokio::test]
async fn cli_cleanup_plan_rule_errors() {
    expect_error(
        &["cleanup", "plan", "--json"],
        None,
        &[],
        1,
        "usage: hourglass cleanup plan",
    )
    .await;
    let dir = tempdir().expect("cleanup");
    let rules_path = dir.path().join("rules.json");
    let valid_rules = json!({
        "eligible_user_ids": [1, 2],
        "types": ["video"],
        "max_assignments_per_user_per_month": 0,
        "disallow_same_date": false
    })
    .to_string();
    cleanup_rules(&rules_path, &valid_rules);
    let rules_str = rules_path.to_string_lossy().to_string();
    expect_error(
        &[
            "cleanup",
            "plan",
            "--month",
            "2026-03",
            "--rules",
            &rules_str,
            "--types",
            "video",
            "--history-months",
            "0",
        ],
        None,
        &[],
        1,
        "--history-months must be at least 1",
    )
    .await;
    expect_error(
        &[
            "cleanup", "plan", "--month", "bad", "--rules", &rules_str, "--types", "video",
        ],
        None,
        &[],
        1,
        "invalid --month",
    )
    .await;
    expect_error(
        &[
            "cleanup",
            "plan",
            "--month",
            "2026-03",
            "--rules",
            "/no/such/rules.json",
            "--types",
            "video",
        ],
        None,
        &[],
        1,
        "failed to read cleanup rules",
    )
    .await;
    cleanup_rules(&rules_path, "{");
    expect_error(
        &[
            "cleanup", "plan", "--month", "2026-03", "--rules", &rules_str, "--types", "video",
        ],
        None,
        &[],
        1,
        "failed to parse cleanup rules",
    )
    .await;
}

#[tokio::test]
async fn cli_cleanup_plan_stage_errors_and_apply_gates() {
    let dir = tempdir().expect("cleanup");
    let rules_str = plan_rules(dir.path());
    let history_error = MockServer::start().await;
    mount_error(
        &history_error,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-02-01_2026-02-28",
    )
    .await;
    expect_error(
        &[
            "cleanup",
            "plan",
            "--month",
            "2026-03",
            "--rules",
            &rules_str,
            "--types",
            "video",
            "--history-months",
            "1",
        ],
        Some(&history_error.uri()),
        &[],
        1,
        "failed to get cleanup history",
    )
    .await;
    let target_error = MockServer::start().await;
    mount_json(
        &target_error,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-02-01_2026-02-28",
        200,
        json!([]),
    )
    .await;
    mount_error(
        &target_error,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-03-01_2026-03-31",
    )
    .await;
    expect_error(
        &[
            "cleanup",
            "plan",
            "--month",
            "2026-03",
            "--rules",
            &rules_str,
            "--types",
            "video",
            "--history-months",
            "1",
        ],
        Some(&target_error.uri()),
        &[],
        1,
        "failed to get cleanup target",
    )
    .await;
}

#[tokio::test]
async fn cli_cleanup_plan_users_error() {
    let dir = tempdir().expect("cleanup");
    let rules_str = plan_rules(dir.path());
    let users_error = MockServer::start().await;
    mount_json(
        &users_error,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-02-01_2026-02-28",
        200,
        json!([]),
    )
    .await;
    mount_json(
        &users_error,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-03-01_2026-03-31",
        200,
        json!([]),
    )
    .await;
    mount_error(&users_error, "GET", "/api/v0.2/fsreport/users").await;
    expect_error(
        &[
            "cleanup",
            "plan",
            "--month",
            "2026-03",
            "--rules",
            &rules_str,
            "--types",
            "video",
            "--history-months",
            "1",
        ],
        Some(&users_error.uri()),
        &[],
        1,
        "failed to get users",
    )
    .await;
}

#[tokio::test]
async fn cli_cleanup_plan_apply_gates() {
    let dir = tempdir().expect("cleanup");
    let rules_str = plan_rules(dir.path());
    let server = MockServer::start().await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-02-01_2026-02-28",
        200,
        json!([]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-03-01_2026-03-31",
        200,
        json!([]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/fsreport/users",
        200,
        json!({"users": []}),
    )
    .await;
    let uri = server.uri();
    let base_args = [
        "cleanup",
        "plan",
        "--month",
        "2026-03",
        "--rules",
        &rules_str,
        "--types",
        "video",
        "--history-months",
        "1",
        "--apply",
    ];
    expect_error(
        &base_args,
        Some(&uri),
        &[("HOURGLASS_ALLOW_SEND", "1")],
        2,
        "cleanup apply refused while HOURGLASS_ALLOW_SEND=1",
    )
    .await;
    expect_error(&base_args, Some(&uri), &[], 2, "cleanup apply disabled").await;
    expect_error(
        &base_args,
        Some(&uri),
        &[("HOURGLASS_ALLOW_ASSIGN", "1")],
        2,
        "missing --confirm token",
    )
    .await;
    let mut confirm_args = base_args.to_vec();
    confirm_args.extend_from_slice(&["--confirm", "wrong"]);
    expect_error(
        &confirm_args,
        Some(&uri),
        &[("HOURGLASS_ALLOW_ASSIGN", "1")],
        2,
        "confirm token mismatch",
    )
    .await;
}

async fn mount_register_begin(server: &MockServer) {
    mount_json(
        server,
        "GET",
        "/api/v0.2/auth/webauthn/register/begin",
        200,
        json!({
            "publicKey": {
                "rp": {"id": "hourglass-app.com"},
                "user": {"id": "dXNlci1jbGk"},
                "challenge": "reg-challenge"
            }
        }),
    )
    .await;
    mount_json(
        server,
        "POST",
        "/api/v0.2/auth/webauthn/register/finish",
        200,
        json!({}),
    )
    .await;
}

async fn create_credential(server: &MockServer, path: &Path) {
    mount_register_begin(server).await;
    let authenticator = Authenticator::new(path, &server.uri()).expect("authenticator");
    authenticator
        .register("hourglass-cli")
        .await
        .expect("register");
}

async fn mount_login_finish(server: &MockServer, status: u16, cookies: bool) {
    let response = if cookies {
        ResponseTemplate::new(status)
            .append_header("set-cookie", "hglogin=renewed-login; Path=/")
            .append_header("set-cookie", format!("{XSRF_HEADER}=renewed-xsrf; Path=/"))
    } else {
        ResponseTemplate::new(status)
    };
    Mock::given(method("POST"))
        .and(path("/api/v0.2/auth/webauthn/login/finish"))
        .respond_with(response)
        .mount(server)
        .await;
}

#[tokio::test]
async fn cli_auth_webauthn_persists_renewed_tokens_and_sign_count() {
    let server = MockServer::start().await;
    let dir = tempdir().expect("auth");
    let credentials = dir.path().join("credentials.json");
    create_credential(&server, &credentials).await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/auth/webauthn/login/begin",
        200,
        json!({"publicKey": {"challenge": "login-challenge", "rpId": "hourglass-app.com"}}),
    )
    .await;
    mount_login_finish(&server, 200, true).await;
    let tokens_in = dir.path().join("tokens-in.json");
    write_tokens_file(&tokens_in, &server.uri(), Some("2099-01-01T00:00:00Z"));
    let tokens_out = dir.path().join("tokens-out.json");
    let credentials_str = credentials.to_string_lossy().to_string();
    let tokens_in_str = tokens_in.to_string_lossy().to_string();
    let tokens_out_str = tokens_out.to_string_lossy().to_string();
    let output = expect_ok(
        &[
            "auth",
            "webauthn",
            "--credentials",
            &credentials_str,
            "--tokens",
            &tokens_in_str,
            "--tokens-out",
            &tokens_out_str,
        ],
        Some(&server.uri()),
        &[],
    )
    .await;
    assert!(stdout_text(&output).contains("webauthn: ok"));
    let renewed: Value =
        serde_json::from_slice(&std::fs::read(&tokens_out).expect("tokens")).expect("json");
    assert_eq!(renewed["hg_login"], json!("renewed-login"));
    assert_eq!(renewed["xsrf_token"], json!("renewed-xsrf"));
    assert!(renewed["expires_at"].is_string());
    let mode = std::fs::metadata(&tokens_out)
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let stored: Value =
        serde_json::from_slice(&std::fs::read(&credentials).expect("creds")).expect("json");
    assert_eq!(stored["credentials"][0]["sign_count"], json!(1));
}

#[tokio::test]
async fn cli_auth_webauthn_default_paths_and_missing_tokens() {
    let server = MockServer::start().await;
    let source = tempdir().expect("source");
    let source_creds = source.path().join("credentials.json");
    create_credential(&server, &source_creds).await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/auth/webauthn/login/begin",
        200,
        json!({"publicKey": {"challenge": "login-challenge", "rpId": "hourglass-app.com"}}),
    )
    .await;
    mount_login_finish(&server, 200, true).await;
    let data = tempdir().expect("data");
    let default_creds = data.path().join("webauthn-credentials.json");
    std::fs::copy(&source_creds, &default_creds).expect("copy creds");
    std::fs::set_permissions(&default_creds, std::fs::Permissions::from_mode(0o600))
        .expect("chmod");
    let data_str = data.path().to_string_lossy().to_string();
    expect_ok(
        &["auth", "webauthn"],
        Some(&server.uri()),
        &[("HOURGLASS_DATA_DIR", &data_str)],
    )
    .await;
    let default_out = data.path().join("auth-tokens.json");
    assert!(default_out.exists());
    let credentials_str = default_creds.to_string_lossy().to_string();
    let missing_out = data.path().join("missing-out.json");
    let missing_out_str = missing_out.to_string_lossy().to_string();
    expect_ok(
        &[
            "auth",
            "webauthn",
            "--credentials",
            &credentials_str,
            "--tokens",
            "/no/such/tokens.json",
            "--tokens-out",
            &missing_out_str,
        ],
        Some(&server.uri()),
        &[],
    )
    .await;
    assert!(missing_out.exists());
}

#[tokio::test]
async fn cli_auth_webauthn_credential_and_token_file_errors() {
    let server = MockServer::start().await;
    let uri = server.uri();
    let dir = tempdir().expect("auth");
    let missing = dir.path().join("missing.json");
    let missing_str = missing.to_string_lossy().to_string();
    expect_webauthn_error(&uri, &missing_str, &missing_str, &[], "No such file").await;
    let shared = dir.path().join("shared.json");
    std::fs::write(&shared, b"{}").expect("shared");
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let shared_str = shared.to_string_lossy().to_string();
    expect_webauthn_error(&uri, &shared_str, &missing_str, &[], "chmod 600").await;
    let dir_creds = dir.path().join("credentials-dir");
    std::fs::create_dir_all(&dir_creds).expect("dir");
    std::fs::set_permissions(&dir_creds, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let dir_creds_str = dir_creds.to_string_lossy().to_string();
    expect_webauthn_error(&uri, &dir_creds_str, &missing_str, &[], "Is a directory").await;
    let invalid = dir.path().join("invalid.json");
    std::fs::write(&invalid, b"{").expect("invalid");
    std::fs::set_permissions(&invalid, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let invalid_str = invalid.to_string_lossy().to_string();
    expect_webauthn_error(&uri, &invalid_str, &missing_str, &[], "invalid.json").await;
    let empty = dir.path().join("empty.json");
    std::fs::write(&empty, b"{\"credentials\":[]}").expect("empty");
    std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let empty_str = empty.to_string_lossy().to_string();
    expect_webauthn_error(&uri, &empty_str, &missing_str, &[], "no credential in").await;
}

#[tokio::test]
async fn cli_auth_webauthn_token_file_errors() {
    let server = MockServer::start().await;
    let uri = server.uri();
    let dir = tempdir().expect("auth");
    let missing_str = dir
        .path()
        .join("missing-out.json")
        .to_string_lossy()
        .to_string();
    let dummy = dir.path().join("dummy.json");
    std::fs::write(
        &dummy,
        b"{\"credentials\":[{\"id\":\"x\",\"private_key\":\"y\"}]}",
    )
    .expect("dummy");
    std::fs::set_permissions(&dummy, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let dummy_str = dummy.to_string_lossy().to_string();
    let bad_tokens = dir.path().join("bad-tokens.json");
    std::fs::write(&bad_tokens, b"{\"hg_login\":5}").expect("tokens");
    std::fs::set_permissions(&bad_tokens, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let bad_tokens_str = bad_tokens.to_string_lossy().to_string();
    expect_error(
        &[
            "auth",
            "webauthn",
            "--credentials",
            &dummy_str,
            "--tokens",
            &bad_tokens_str,
            "--tokens-out",
            &missing_str,
        ],
        Some(&uri),
        &[],
        1,
        "invalid type",
    )
    .await;
    std::fs::write(&bad_tokens, b"{").expect("tokens");
    expect_error(
        &[
            "auth",
            "webauthn",
            "--credentials",
            &dummy_str,
            "--tokens",
            &bad_tokens_str,
            "--tokens-out",
            &missing_str,
        ],
        Some(&uri),
        &[],
        1,
        "bad-tokens.json",
    )
    .await;
    std::fs::remove_file(&bad_tokens).expect("remove");
    std::fs::create_dir_all(&bad_tokens).expect("dir");
    std::fs::set_permissions(&bad_tokens, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    expect_error(
        &[
            "auth",
            "webauthn",
            "--credentials",
            &dummy_str,
            "--tokens",
            &bad_tokens_str,
            "--tokens-out",
            &missing_str,
        ],
        Some(&uri),
        &[],
        1,
        "Is a directory",
    )
    .await;
}

async fn create_firefox_db(path: &Path, rows: &[(&str, &str, i64)]) {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("sqlite");
    sqlx::query("CREATE TABLE moz_cookies (name TEXT, value TEXT, expiry INTEGER, host TEXT)")
        .execute(&pool)
        .await
        .expect("schema");
    for (name, value, expiry) in rows {
        sqlx::query("INSERT INTO moz_cookies (name, value, expiry, host) VALUES (?, ?, ?, ?)")
            .bind(*name)
            .bind(*value)
            .bind(*expiry)
            .bind("app.hourglass-app.com")
            .execute(&pool)
            .await
            .expect("insert");
    }
    pool.close().await;
}

async fn filtered_firefox_profile(dir: &Path, now: i64) -> String {
    let filtered_profile = dir.join("filtered-profile");
    std::fs::create_dir_all(&filtered_profile).expect("profile");
    create_firefox_db(
        &filtered_profile.join("cookies.sqlite"),
        &[
            ("hglogin", "good-login", now + 100),
            (XSRF_HEADER, "good-xsrf", now + 200),
            ("hglogin", "zero", 0),
            (XSRF_HEADER, "past", now - 100),
            ("hglogin", "huge", i64::MAX),
            (XSRF_HEADER, "negative", -5),
        ],
    )
    .await;
    filtered_profile.to_string_lossy().to_string()
}

#[tokio::test]
async fn cli_auth_bootstrap_firefox_errors_and_expiry_filters() {
    expect_error(
        &["auth", "bootstrap-firefox"],
        None,
        &[],
        1,
        "usage: hourglass auth bootstrap-firefox",
    )
    .await;
    let dir = tempdir().expect("firefox");
    let empty_profile = dir.path().join("empty-profile");
    std::fs::create_dir_all(&empty_profile).expect("profile");
    let out_path = dir.path().join("tokens.json");
    let out_str = out_path.to_string_lossy().to_string();
    let profile_str = empty_profile.to_string_lossy().to_string();
    expect_error(
        &[
            "auth",
            "bootstrap-firefox",
            "--profile",
            &profile_str,
            "--tokens-out",
            &out_str,
        ],
        None,
        &[],
        1,
        "Firefox cookies",
    )
    .await;
    let bad_profile = dir.path().join("bad-profile");
    std::fs::create_dir_all(&bad_profile).expect("profile");
    std::fs::write(bad_profile.join("cookies.sqlite"), b"not a database").expect("db");
    let bad_profile_str = bad_profile.to_string_lossy().to_string();
    expect_error(
        &[
            "auth",
            "bootstrap-firefox",
            "--profile",
            &bad_profile_str,
            "--tokens-out",
            &out_str,
        ],
        None,
        &[],
        1,
        "Firefox cookies",
    )
    .await;
    let empty_db_profile = dir.path().join("no-rows-profile");
    std::fs::create_dir_all(&empty_db_profile).expect("profile");
    create_firefox_db(&empty_db_profile.join("cookies.sqlite"), &[]).await;
    let empty_db_str = empty_db_profile.to_string_lossy().to_string();
    expect_error(
        &[
            "auth",
            "bootstrap-firefox",
            "--profile",
            &empty_db_str,
            "--tokens-out",
            &out_str,
        ],
        None,
        &[],
        1,
        "does not contain required Hourglass cookies",
    )
    .await;
}

#[tokio::test]
async fn cli_auth_bootstrap_firefox_value_type_error() {
    let dir = tempdir().expect("firefox");
    let profile = dir.path().join("bad-value-profile");
    std::fs::create_dir_all(&profile).expect("profile");
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(profile.join("cookies.sqlite"))
        .create_if_missing(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("sqlite");
    sqlx::query("CREATE TABLE moz_cookies (name TEXT, value INTEGER, expiry INTEGER, host TEXT)")
        .execute(&pool)
        .await
        .expect("schema");
    sqlx::query("INSERT INTO moz_cookies (name, value, expiry, host) VALUES (?, ?, ?, ?)")
        .bind("hglogin")
        .bind(42)
        .bind(1_900_000_000i64)
        .bind("app.hourglass-app.com")
        .execute(&pool)
        .await
        .expect("insert");
    pool.close().await;
    let profile_str = profile.to_string_lossy().to_string();
    let out_str = dir.path().join("tokens.json").to_string_lossy().to_string();
    expect_error(
        &[
            "auth",
            "bootstrap-firefox",
            "--profile",
            &profile_str,
            "--tokens-out",
            &out_str,
        ],
        None,
        &[],
        1,
        "failed to read Firefox cookie",
    )
    .await;
}

#[tokio::test]
async fn cli_auth_bootstrap_firefox_row_and_expiry_filters() {
    let dir = tempdir().expect("firefox");
    let out_path = dir.path().join("tokens.json");
    let out_str = out_path.to_string_lossy().to_string();
    let now = chrono::Utc::now().timestamp();
    let null_profile = dir.path().join("null-profile");
    std::fs::create_dir_all(&null_profile).expect("profile");
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(null_profile.join("cookies.sqlite"))
        .create_if_missing(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("sqlite");
    sqlx::query("CREATE TABLE moz_cookies (name TEXT, value TEXT, expiry INTEGER, host TEXT)")
        .execute(&pool)
        .await
        .expect("schema");
    sqlx::query("INSERT INTO moz_cookies (name, value, expiry, host) VALUES (?, ?, ?, ?)")
        .bind("hglogin")
        .bind("good-login")
        .bind("not-an-int")
        .bind("app.hourglass-app.com")
        .execute(&pool)
        .await
        .expect("insert");
    pool.close().await;
    let null_profile_str = null_profile.to_string_lossy().to_string();
    expect_error(
        &[
            "auth",
            "bootstrap-firefox",
            "--profile",
            &null_profile_str,
            "--tokens-out",
            &out_str,
        ],
        None,
        &[],
        1,
        "failed to read Firefox cookie",
    )
    .await;
    let filtered_str = filtered_firefox_profile(dir.path(), now).await;
    let output = expect_ok(
        &[
            "auth",
            "bootstrap-firefox",
            "--profile",
            &filtered_str,
            "--tokens-out",
            &out_str,
        ],
        None,
        &[],
    )
    .await;
    assert!(stdout_text(&output).contains("Firefox cookies exported"));
    let tokens: Value =
        serde_json::from_slice(&std::fs::read(&out_path).expect("tokens")).expect("json");
    assert_eq!(tokens["hg_login"], json!("good-login"));
    assert_eq!(tokens["xsrf_token"], json!("good-xsrf"));
    let expected = chrono::DateTime::from_timestamp(now + 100, 0)
        .expect("time")
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    assert_eq!(tokens["expires_at"], json!(expected));
}

#[tokio::test]
async fn cli_auth_bootstrap_firefox_output_errors() {
    let dir = tempdir().expect("firefox");
    let filtered_str = filtered_firefox_profile(dir.path(), chrono::Utc::now().timestamp()).await;
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, b"x").expect("blocker");
    let bad_out = blocker.join("tokens.json").to_string_lossy().to_string();
    expect_error(
        &[
            "auth",
            "bootstrap-firefox",
            "--profile",
            &filtered_str,
            "--tokens-out",
            &bad_out,
        ],
        None,
        &[],
        1,
        "failed to create token directory",
    )
    .await;
    let dir_out = dir.path().join("tokens-dir");
    std::fs::create_dir_all(&dir_out).expect("dir");
    let dir_out_str = dir_out.to_string_lossy().to_string();
    expect_error(
        &[
            "auth",
            "bootstrap-firefox",
            "--profile",
            &filtered_str,
            "--tokens-out",
            &dir_out_str,
        ],
        None,
        &[],
        1,
        "failed to install token file",
    )
    .await;
}

#[tokio::test]
async fn cli_auth_webauthn_login_protocol_errors() {
    let server = MockServer::start().await;
    let dir = tempdir().expect("auth");
    let credentials = dir.path().join("credentials.json");
    create_credential(&server, &credentials).await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/auth/webauthn/login/begin",
        200,
        json!({"publicKey": {"challenge": "login-challenge", "rpId": "other.example"}}),
    )
    .await;
    let creds_str = credentials.to_string_lossy().to_string();
    let out_str = dir.path().join("out.json").to_string_lossy().to_string();
    expect_error(
        &[
            "auth",
            "webauthn",
            "--credentials",
            &creds_str,
            "--tokens-out",
            &out_str,
        ],
        Some(&server.uri()),
        &[],
        1,
        "site asked for rpId",
    )
    .await;
    expect_error(
        &[
            "auth",
            "webauthn",
            "--credentials",
            &creds_str,
            "--tokens-out",
            &out_str,
        ],
        Some(&server.uri()),
        &[("HOURGLASS_URL", "https://evil.example")],
        1,
        "evil.example",
    )
    .await;
    let begin_error = MockServer::start().await;
    mount_error(&begin_error, "GET", "/api/v0.2/auth/webauthn/login/begin").await;
    expect_error(
        &[
            "auth",
            "webauthn",
            "--credentials",
            &creds_str,
            "--tokens-out",
            &out_str,
        ],
        Some(&begin_error.uri()),
        &[],
        1,
        "500",
    )
    .await;
}

#[tokio::test]
async fn cli_auth_webauthn_finish_and_output_errors() {
    let server = MockServer::start().await;
    let dir = tempdir().expect("auth");
    let credentials = dir.path().join("credentials.json");
    create_credential(&server, &credentials).await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/auth/webauthn/login/begin",
        200,
        json!({"publicKey": {"challenge": "login-challenge", "rpId": "hourglass-app.com"}}),
    )
    .await;
    mount_login_finish(&server, 500, false).await;
    let creds_str = credentials.to_string_lossy().to_string();
    let out_path = dir.path().join("out.json");
    let out_str = out_path.to_string_lossy().to_string();
    expect_webauthn_error(&server.uri(), &creds_str, &out_str, &[], "500").await;
    let no_cookie_server = MockServer::start().await;
    mount_json(
        &no_cookie_server,
        "GET",
        "/api/v0.2/auth/webauthn/login/begin",
        200,
        json!({"publicKey": {"challenge": "login-challenge", "rpId": "hourglass-app.com"}}),
    )
    .await;
    mount_login_finish(&no_cookie_server, 200, false).await;
    expect_webauthn_error(
        &no_cookie_server.uri(),
        &creds_str,
        &out_str,
        &[],
        "no hglogin/XSRF cookies",
    )
    .await;
    let empty_challenge = MockServer::start().await;
    mount_json(
        &empty_challenge,
        "GET",
        "/api/v0.2/auth/webauthn/login/begin",
        200,
        json!({"publicKey": {"challenge": "", "rpId": "hourglass-app.com"}}),
    )
    .await;
    expect_webauthn_error(
        &empty_challenge.uri(),
        &creds_str,
        &out_str,
        &[],
        "challenge",
    )
    .await;
}

#[tokio::test]
async fn cli_auth_webauthn_output_errors() {
    let server = MockServer::start().await;
    let dir = tempdir().expect("auth");
    let credentials = dir.path().join("credentials.json");
    create_credential(&server, &credentials).await;
    let creds_str = credentials.to_string_lossy().to_string();
    let ok_server = MockServer::start().await;
    mount_json(
        &ok_server,
        "GET",
        "/api/v0.2/auth/webauthn/login/begin",
        200,
        json!({"publicKey": {"challenge": "login-challenge", "rpId": "hourglass-app.com"}}),
    )
    .await;
    mount_login_finish(&ok_server, 200, true).await;
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, b"x").expect("blocker");
    let bad_out = blocker.join("tokens.json");
    let bad_out_str = bad_out.to_string_lossy().to_string();
    expect_error(
        &[
            "auth",
            "webauthn",
            "--credentials",
            &creds_str,
            "--tokens-out",
            &bad_out_str,
        ],
        Some(&ok_server.uri()),
        &[],
        1,
        "File exists",
    )
    .await;
    let dir_out = dir.path().join("out-dir");
    std::fs::create_dir_all(&dir_out).expect("dir");
    let dir_out_str = dir_out.to_string_lossy().to_string();
    expect_error(
        &[
            "auth",
            "webauthn",
            "--credentials",
            &creds_str,
            "--tokens-out",
            &dir_out_str,
        ],
        Some(&ok_server.uri()),
        &[],
        1,
        "Is a directory",
    )
    .await;
}

#[tokio::test]
async fn cli_invalid_base_url_read_commands() {
    let dir = tempdir().expect("temp");
    let creds = dir.path().join("creds.json");
    std::fs::write(&creds, b"{}").expect("creds");
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let creds_str = creds.to_string_lossy().to_string();
    expect_bad_url(&["users", "--json"], &[]).await;
    expect_bad_url(&["auth", "status", "--json"], &[]).await;
    expect_bad_url(
        &["auth", "login"],
        &[("WEBAUTHN_CREDENTIALS_PATH", &creds_str)],
    )
    .await;
    for sub in ["mm", "av", "wm"] {
        expect_bad_url(
            &[
                "schedule",
                sub,
                "--from",
                "2026-01-01",
                "--to",
                "2026-01-31",
                "--json",
            ],
            &[],
        )
        .await;
    }
    expect_bad_url(&["schedule", "privileges", "--json"], &[]).await;
    expect_bad_url(&["schedule", "check-rules", "--json"], &[]).await;
    expect_bad_url(
        &[
            "schedule",
            "notifications",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--json",
        ],
        &[],
    )
    .await;
    expect_bad_url(
        &[
            "rejections",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--json",
        ],
        &[],
    )
    .await;
    expect_bad_url(&["circuit", "get-my-circuit-data", "--json"], &[]).await;
}

#[tokio::test]
async fn cli_invalid_base_url_cart_commands() {
    let dir = tempdir().expect("temp");
    let csv = dir.path().join("sheet.csv");
    std::fs::write(
        &csv,
        "local,data,inicio,fim,publicador1,publicador2\nPlaza,02/12/2026,10:00,11:00,Ana,\n",
    )
    .expect("csv");
    let csv_str = csv.to_string_lossy().to_string();
    let out_str = dir.path().join("out.csv").to_string_lossy().to_string();
    expect_bad_url(
        &["schedule", "cart", "import", "--file", &csv_str, "--json"],
        &[],
    )
    .await;
    expect_bad_url(
        &[
            "schedule", "cart", "copy", "--from", "2026-12", "--to", "2026-01", "--json",
        ],
        &[],
    )
    .await;
    expect_bad_url(
        &[
            "schedule", "cart", "export", "--from", "2026-12", "--to", "2026-12", "--file",
            &out_str, "--json",
        ],
        &[],
    )
    .await;
    expect_bad_url(
        &["schedule", "cart", "sync", "--file", &csv_str, "--json"],
        &[],
    )
    .await;
}

#[tokio::test]
async fn cli_invalid_base_url_cleanup_and_assign() {
    let dir = tempdir().expect("temp");
    let rules = plan_rules(dir.path());
    expect_bad_url(
        &[
            "cleanup",
            "history",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
            "--types",
            "video",
            "--json",
        ],
        &[],
    )
    .await;
    expect_bad_url(
        &[
            "cleanup",
            "plan",
            "--month",
            "2026-03",
            "--rules",
            &rules,
            "--types",
            "video",
            "--history-months",
            "1",
            "--json",
        ],
        &[],
    )
    .await;
    expect_bad_url(
        &[
            "assign",
            "swap",
            "--slot",
            "9",
            "--to",
            "Target",
            "--from",
            "2026-03-01",
            "--until",
            "2026-03-31",
            "--dry-run",
        ],
        &[],
    )
    .await;
}

#[tokio::test]
async fn cli_schedule_users_and_notification_stage_errors() {
    let privileges = MockServer::start().await;
    mount_json(&privileges, "GET", "/api/v0.2/privileges", 200, json!([])).await;
    mount_error(&privileges, "GET", "/api/v0.2/fsreport/users").await;
    expect_error(
        &["schedule", "privileges", "--json"],
        Some(&privileges.uri()),
        &[],
        1,
        "failed to get users",
    )
    .await;
    let typed = MockServer::start().await;
    mount_json(
        &typed,
        "GET",
        "/api/v0.2/scheduling/notifications/2026-03-01_2026-03-31/mm",
        200,
        json!([]),
    )
    .await;
    mount_error(&typed, "GET", "/api/v0.2/fsreport/users").await;
    expect_error(
        &[
            "schedule",
            "notifications",
            "--from",
            "2026-03-01",
            "--to",
            "2026-03-31",
            "--type",
            "mm",
            "--json",
        ],
        Some(&typed.uri()),
        &[],
        1,
        "failed to get users",
    )
    .await;
    let untyped = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({"error": "boom"})))
        .mount(&untyped)
        .await;
    expect_error(
        &[
            "schedule",
            "notifications",
            "--from",
            "2026-03-01",
            "--to",
            "2026-03-31",
            "--json",
        ],
        Some(&untyped.uri()),
        &[],
        1,
        "failed to get notifications",
    )
    .await;
}

#[tokio::test]
async fn cli_cart_stage_fetch_errors() {
    let dir = tempdir().expect("cart");
    let csv = sync_csv(dir.path());
    let out = dir.path().join("out.csv").to_string_lossy().to_string();
    let cases = [(500, 200, 200), (200, 500, 200), (200, 200, 500)];
    expect_cart_stage_errors(
        &["schedule", "cart", "import", "--file", &csv, "--json"],
        &cases,
    )
    .await;
    expect_cart_stage_errors(
        &[
            "schedule", "cart", "export", "--from", "2026-12", "--to", "2026-12", "--file", &out,
            "--json",
        ],
        &cases,
    )
    .await;
    expect_cart_stage_errors(
        &["schedule", "cart", "sync", "--file", &csv, "--json"],
        &cases,
    )
    .await;
}

#[tokio::test]
async fn cli_cart_month_missing_file_and_tempdir_errors() {
    let dir = tempdir().expect("cart");
    let out = dir.path().join("out.csv").to_string_lossy().to_string();
    expect_error(
        &[
            "schedule", "cart", "export", "--from", "bad", "--to", "2026-12", "--file", &out,
        ],
        None,
        &[],
        2,
        "must be YYYY-MM",
    )
    .await;
    expect_error(
        &[
            "schedule", "cart", "export", "--from", "2026-12", "--to", "bad", "--file", &out,
        ],
        None,
        &[],
        2,
        "must be YYYY-MM",
    )
    .await;
    expect_error(
        &[
            "schedule", "cart", "copy", "--from", "2026-12", "--to", "bad",
        ],
        None,
        &[],
        2,
        "must be YYYY-MM",
    )
    .await;
    expect_error(
        &["schedule", "cart", "sync", "--file", "/no/such/sheet.csv"],
        None,
        &[],
        1,
        "No such file",
    )
    .await;
    let server = cart_stage_server(200, 200, 200).await;
    let xlsx = dir.path().join("sheet.xlsx");
    std::fs::write(&xlsx, "csv-bytes").expect("xlsx");
    let xlsx_str = xlsx.to_string_lossy().to_string();
    let bad_tmp = [("TMPDIR", "/no/such/tmp")];
    expect_error(
        &[
            "schedule", "cart", "export", "--from", "2026-12", "--to", "2026-12", "--file", &out,
        ],
        Some(&server.uri()),
        &bad_tmp,
        1,
        "No such file",
    )
    .await;
    expect_error(
        &["schedule", "cart", "sync", "--file", &xlsx_str],
        Some(&server.uri()),
        &bad_tmp,
        1,
        "No such file",
    )
    .await;
}

#[tokio::test]
async fn cli_cart_xlsx_sync_converts_and_errors() {
    let server = MockServer::start().await;
    mount_sync_base(&server, json!([])).await;
    let dir = tempdir().expect("cart");
    let bin_dir = dir.path().join("bin");
    std::fs::create_dir_all(&bin_dir).expect("bin");
    let path_with_fake = write_fake_soffice(&bin_dir);
    let xlsx = dir.path().join("sheet.xlsx");
    std::fs::write(
        &xlsx,
        "local,data,inicio,fim,publicador1,publicador2\nPlaza,02/12/2026,10:00,11:00,Ana,\n",
    )
    .expect("xlsx");
    let xlsx_str = xlsx.to_string_lossy().to_string();
    let output = expect_ok(
        &["schedule", "cart", "sync", "--file", &xlsx_str, "--json"],
        Some(&server.uri()),
        &[("PATH", &path_with_fake)],
    )
    .await;
    assert_eq!(json_stdout(&output)["applied"], json!(false));
    expect_error(
        &["schedule", "cart", "sync", "--file", &xlsx_str],
        Some(&server.uri()),
        &[("PATH", &path_with_fake), ("FAKE_SOFFICE_FAIL", "1")],
        1,
        "mock conversion failure",
    )
    .await;
}

#[tokio::test]
async fn cli_cart_export_xlsx_target_directory_error() {
    let server = MockServer::start().await;
    mount_cart_fixture(
        &server,
        "/api/v0.2/scheduling/pw/schedule/2026-12-01_2026-12-31",
        json!([]),
    )
    .await;
    let dir = tempdir().expect("cart");
    let bin_dir = dir.path().join("bin");
    std::fs::create_dir_all(&bin_dir).expect("bin");
    let path_with_fake = write_fake_soffice(&bin_dir);
    let target = dir.path().join("target.xlsx");
    std::fs::create_dir_all(&target).expect("target dir");
    let target_str = target.to_string_lossy().to_string();
    expect_error(
        &[
            "schedule",
            "cart",
            "export",
            "--from",
            "2026-12",
            "--to",
            "2026-12",
            "--file",
            &target_str,
        ],
        Some(&server.uri()),
        &[("PATH", &path_with_fake)],
        1,
        "Is a directory",
    )
    .await;
}

#[tokio::test]
async fn cli_cart_copy_refetch_error_after_apply() {
    let source = MockServer::start().await;
    mount_json(
        &source,
        "GET",
        "/api/v0.2/scheduling/pw/schedule/2026-12-01_2026-12-31",
        200,
        json!([{
            "id": 10, "location_id": 1, "datetime": "2026-12-01T08:00:00Z",
            "duration": "1.00", "assignee_id": 2, "status": "ok"
        }]),
    )
    .await;
    Mock::given(method("GET"))
        .and(path(
            "/api/v0.2/scheduling/pw/schedule/2026-01-01_2026-01-31",
        ))
        .respond_with(FirstThenError {
            calls: AtomicUsize::new(0),
            first: json!([]),
        })
        .mount(&source)
        .await;
    mount_json(
        &source,
        "PUT",
        "/api/v0.2/scheduling/pw/schedule",
        201,
        json!({}),
    )
    .await;
    expect_error(
        &[
            "schedule", "cart", "copy", "--from", "2026-12", "--to", "2026-01", "--apply",
        ],
        Some(&source.uri()),
        &[("HOURGLASS_ALLOW_CART", "1")],
        1,
        "500",
    )
    .await;
}

#[tokio::test]
async fn cli_cart_missing_file_flags_are_rejected() {
    expect_error(
        &["schedule", "cart", "sync"],
        None,
        &[],
        2,
        "missing --file",
    )
    .await;
    expect_error(
        &[
            "schedule", "cart", "export", "--from", "2026-12", "--to", "2026-12",
        ],
        None,
        &[],
        2,
        "missing --file",
    )
    .await;
}

#[tokio::test]
async fn cli_cart_sync_prune_without_deletes() {
    let server = MockServer::start().await;
    mount_sync_base(&server, json!([])).await;
    mount_json(
        &server,
        "PUT",
        "/api/v0.2/scheduling/pw/schedule",
        201,
        json!({}),
    )
    .await;
    let dir = tempdir().expect("cart");
    let csv = sync_csv(dir.path());
    let output = expect_ok(
        &[
            "schedule", "cart", "sync", "--file", &csv, "--apply", "--prune", "--json",
        ],
        Some(&server.uri()),
        &[("HOURGLASS_ALLOW_CART", "1")],
    )
    .await;
    let result = json_stdout(&output);
    assert_eq!(result["applied"], json!(true));
    assert_eq!(result["delete"], json!(0));
    let output = expect_ok(
        &[
            "schedule", "cart", "sync", "--file", &csv, "--apply", "--json",
        ],
        Some(&server.uri()),
        &[("HOURGLASS_ALLOW_CART", "1")],
    )
    .await;
    assert_eq!(json_stdout(&output)["applied"], json!(true));
}

#[tokio::test]
async fn cli_assign_swap_apply_refetch_error() {
    let good = MockServer::start().await;
    mount_assign_fixture(&good, 200, json!({})).await;
    let confirm = assign_preview_confirm(&good.uri()).await;
    let failing = MockServer::start().await;
    mount_json(
        &failing,
        "GET",
        "/api/v0.2/fsreport/users",
        200,
        json!({"users": [{"id": 5, "descriptor": "Target"}]}),
    )
    .await;
    Mock::given(method("GET"))
        .and(path(
            "/api/v0.2/scheduling/av_attendant/2026-03-01_2026-03-31",
        ))
        .respond_with(FirstThenError {
            calls: AtomicUsize::new(0),
            first: swap_av_rows(),
        })
        .mount(&failing)
        .await;
    let output = swap_with_confirm(&failing.uri(), &confirm, false).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr_text(&output).contains("500"));
}

#[tokio::test]
async fn cli_cleanup_apply_plan_fetch_and_put_errors() {
    let dir = tempdir().expect("cleanup");
    let rules = plan_rules(dir.path());
    let good = cleanup_plan_server(200).await;
    let dry = expect_ok(
        &[
            "cleanup",
            "plan",
            "--month",
            "2026-03",
            "--rules",
            &rules,
            "--types",
            "video",
            "--history-months",
            "1",
            "--json",
        ],
        Some(&good.uri()),
        &[],
    )
    .await;
    let confirm = json_stdout(&dry)["confirm"].as_str().unwrap().to_string();
    let failing = cleanup_plan_server(500).await;
    let args = vec![
        "cleanup",
        "plan",
        "--month",
        "2026-03",
        "--rules",
        &rules,
        "--types",
        "video",
        "--history-months",
        "1",
        "--apply",
        "--confirm",
        &confirm,
    ];
    expect_error(
        &args,
        Some(&failing.uri()),
        &[("HOURGLASS_ALLOW_ASSIGN", "1")],
        1,
        "failed to apply cleanup assignment",
    )
    .await;
}

#[tokio::test]
async fn cli_cleanup_apply_refetch_plan_error() {
    let dir = tempdir().expect("cleanup");
    let rules = plan_rules(dir.path());
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/api/v0.2/scheduling/av_attendant/2026-02-01_2026-02-28",
        ))
        .respond_with(FirstThenError {
            calls: AtomicUsize::new(0),
            first: json!([
                {"id": 1, "type": "video", "assignee": 1, "slot": 1, "date": "2026-02-01", "status": "Aceito"}
            ]),
        })
        .mount(&server)
        .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/scheduling/av_attendant/2026-03-01_2026-03-31",
        200,
        json!([]),
    )
    .await;
    mount_json(
        &server,
        "GET",
        "/api/v0.2/fsreport/users",
        200,
        json!({"users": [{"id": 1, "descriptor": "One"}]}),
    )
    .await;
    expect_error(
        &[
            "cleanup",
            "plan",
            "--month",
            "2026-03",
            "--rules",
            &rules,
            "--types",
            "video",
            "--history-months",
            "1",
            "--apply",
            "--confirm",
            "token",
        ],
        Some(&server.uri()),
        &[("HOURGLASS_ALLOW_ASSIGN", "1")],
        1,
        "failed to get cleanup history",
    )
    .await;
}

#[tokio::test]
async fn cli_cart_sheet_month_range_overflow_errors() {
    let dir = tempdir().expect("cart");
    let path = dir.path().join("overflow.csv");
    std::fs::write(
        &path,
        "local,data,inicio,fim,publicador1,publicador2\nPlaza,+262142-12-31,10:00,11:00,Ana,\n",
    )
    .expect("csv");
    let path_str = path.to_string_lossy().to_string();
    expect_error(
        &["schedule", "cart", "import", "--file", &path_str, "--json"],
        None,
        &[],
        1,
        "empty spreadsheet",
    )
    .await;
    let server = cart_stage_server(200, 200, 200).await;
    expect_error(
        &["schedule", "cart", "sync", "--file", &path_str],
        Some(&server.uri()),
        &[],
        1,
        "empty spreadsheet",
    )
    .await;
}

#[tokio::test]
async fn cli_auth_webauthn_token_origin_mismatch() {
    let server = MockServer::start().await;
    let uri = server.uri();
    let dir = tempdir().expect("auth");
    let creds = dir.path().join("dummy.json");
    std::fs::write(
        &creds,
        b"{\"credentials\":[{\"id\":\"x\",\"private_key\":\"y\"}]}",
    )
    .expect("creds");
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let creds_str = creds.to_string_lossy().to_string();
    let tokens = dir.path().join("tokens.json");
    write_tokens_file(
        &tokens,
        "https://evil.example",
        Some("2099-01-01T00:00:00Z"),
    );
    let tokens_str = tokens.to_string_lossy().to_string();
    let out = dir.path().join("out.json").to_string_lossy().to_string();
    expect_error(
        &[
            "auth",
            "webauthn",
            "--credentials",
            &creds_str,
            "--tokens",
            &tokens_str,
            "--tokens-out",
            &out,
        ],
        Some(&uri),
        &[],
        1,
        "belongs to",
    )
    .await;
}

#[tokio::test]
async fn cli_notifications_range_error_and_human_resource_listing() {
    expect_error(
        &["notifications", "--from", "bad", "--to", "2026-01-01"],
        None,
        &[],
        1,
        "bad date",
    )
    .await;
    let output = expect_ok(&["circuit"], None, &[]).await;
    let text = stdout_text(&output);
    assert!(text.contains("read"), "{text}");
    assert!(text.contains("write"), "{text}");
}
