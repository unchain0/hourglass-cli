#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration tests assert with panicking helpers"
)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Output;

use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::process::Command;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const fn hourglass_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hourglass")
}

async fn run_cli(
    args: &[&str],
    server_url: Option<&str>,
    extra_env: &[(&str, &str)],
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
    command.env("HOURGLASS_DATA_DIR", temp.path());
    if let Some(url) = server_url {
        command.env("HOURGLASS_URL", url);
    }
    for (key, value) in extra_env {
        command.env(key, value);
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

#[tokio::test]
async fn cli_users_schedule_and_error_paths() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/fsreport/users"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "users": [
                {"id": 1, "descriptor": "Alice"},
                {"id": 2, "firstname": "Bob", "lastname": "Silva"}
            ]
        })))
        .mount(&server)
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
    Mock::given(method("GET"))
        .and(path("/api/v0.2/scheduling/notifications/2026-03-01_2026-03-31/mm"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id": 1, "date": "2026-03-05", "type": "mm", "part": 7, "classroom": 0, "flag": 10, "status": "declined", "assignee": 1},
            {"id": 2, "date": "2026-03-05", "type": "mm", "part": 7, "classroom": 0, "flag": 10, "status": "complete", "assignee": 2}
        ])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/scheduling/av_attendant/2026-03-01_2026-03-31"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id": 10, "type": "video", "assignee": 2, "slot": 1, "date": "2026-03-06", "status": "Aceito", "updated_at": "2026-03-01T10:00:00Z"}
        ])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/scheduling/notifications/2026-03-01_2026-03-31/fm"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id": 3, "date": "2026-03-07", "part": 21, "flag": 0, "status": "pending", "assignee": 1}
        ])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/privileges"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id": 5, "type": "reader", "assignee": 1, "status": "Aceito", "date": "2026-03-08"}
        ])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/check-rules"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id": 6, "rule": "max-hours", "status": "pending", "part": 2, "assignment": "reader"}
        ])))
        .mount(&server)
        .await;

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
    Mock::given(method("GET"))
        .and(path("/api/v0.2/fsreport/users"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "users": [{"id": 5, "descriptor": "Target"}, {"id": 6, "descriptor": "Other"}]
        })))
        .mount(&server)
        .await;
    let original = json!([{
        "id": 9, "type": "video", "assignee": null, "slot": 1,
        "date": "2026-03-02", "status": "pending", "updated_at": "2026-03-01T10:00:00Z"
    }]);
    Mock::given(method("GET"))
        .and(path(
            "/api/v0.2/scheduling/av_attendant/2026-03-01_2026-03-31",
        ))
        .and(query_param("lgroup", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(original))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v0.2/scheduling/av_attendant/9"))
        .and(query_param("lgroup", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 9, "type": "video", "assignee": 5, "slot": 1,
            "date": "2026-03-02", "status": "pending", "updated_at": "2026-03-05T12:00:00Z"
        })))
        .mount(&server)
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

#[tokio::test]
async fn cli_cleanup_history_and_plan_apply() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/fsreport/users"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "users": [{"id": 1, "descriptor": "One"}, {"id": 2, "descriptor": "Two"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/scheduling/av_attendant/2026-02-01_2026-02-28"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id": 1, "type": "video", "assignee": 1, "slot": 1, "date": "2026-02-01", "status": "Aceito"},
            {"id": 2, "type": "audio", "assignee": 1, "slot": 1, "date": "2026-02-02", "status": "Aceito"}
        ])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/scheduling/av_attendant/2026-03-01_2026-03-31"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id": 10, "type": "video", "assignee": null, "slot": 1, "date": "2026-03-02", "status": "NaoEnviado", "updated_at": "2026-02-20T09:00:00Z"},
            {"id": 11, "type": "video", "assignee": 2, "slot": 2, "date": "2026-03-03", "status": "Aceito", "updated_at": "2026-02-20T09:00:00Z"}
        ])))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v0.2/scheduling/av_attendant/10"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 10, "type": "video", "assignee": 2, "slot": 1, "date": "2026-03-02",
            "status": "NaoEnviado", "updated_at": "2026-03-10T00:00:00Z"
        })))
        .mount(&server)
        .await;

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

    let dir = tempdir().expect("tempdir");
    let rules_path = dir.path().join("rules.json");
    std::fs::write(
        &rules_path,
        json!({
            "eligible_user_ids": [1, 2],
            "types": ["video"],
            "max_assignments_per_user_per_month": 0,
            "disallow_same_date": false
        })
        .to_string(),
    )
    .expect("rules");
    let rules_str = rules_path.to_string_lossy().to_string();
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

#[tokio::test]
async fn cli_cart_export_sync_and_import() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/fsreport/users"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "users": [{"id": 2, "descriptor": "Ana"}, {"id": 3, "descriptor": "Bruno"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/scheduling/pw/locations"))
        .and(query_param("disabled", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id": 1, "name": "Praça", "disabled": false, "notes": ""}
        ])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/scheduling/pw/schedule/2026-12-01_2026-12-31"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id": 50, "location_id": 1, "datetime": "2026-12-01T08:00:00Z", "duration": "1.50", "assignee_id": 3, "status": "ok"},
            {"id": 51, "location_id": 1, "datetime": "2026-12-01T08:00:00Z", "duration": "1.50", "assignee_id": 2, "status": "ok"}
        ])))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v0.2/scheduling/pw/schedule"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({})))
        .mount(&server)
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
        csv.contains("Praça,01/12/2026,08:00,09:30,Ana,Bruno"),
        "{csv}"
    );

    let overlap_path = dir.path().join("overlap.csv");
    std::fs::write(
        &overlap_path,
        "local,data,inicio,fim,publicador1,publicador2\nPraça,01/12/2026,08:00,09:00,Ana,\nPraça,01/12/2026,08:30,09:30,Bruno,\n",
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
    assert!(stderr_text(&output).contains("problema(s)"));
    let requests = server.received_requests().await.expect("requests");
    assert!(
        !requests
            .iter()
            .any(|req| matches!(req.method.as_str(), "PUT" | "DELETE"))
    );

    let sheet_path = dir.path().join("sheet.csv");
    std::fs::write(
        &sheet_path,
        "local,data,inicio,fim,publicador1,publicador2\nPraça,02/12/2026,10:00,11:00,Ana,\n",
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
        "local,data,inicio,fim,publicador1,publicador2\nPraça,03/12/2026,12:00,13:00,,\n",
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
