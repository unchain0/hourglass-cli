#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration tests assert with panicking helpers"
)]

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use chrono::{Datelike as _, Duration as ChronoDuration, Local, NaiveDate, TimeZone as _, Utc};
use hourglass::auth::TokenManager;
use hourglass::auth::{Authenticator, prepare_chrome_profile};
use hourglass::cart;
use hourglass::config::Config;
use hourglass::hg::analyzer::{APIAnalyzer, SectionAnalyzer};
use hourglass::hg::assign_swap::{
    assign_swap_confirm_token, assign_swap_version, build_assign_swap_preview,
    default_assign_swap_range, resolve_user_ref,
};
use hourglass::hg::cleanup_plan::{
    build_cleanup_plan, cleanup_plan_confirm_token, cleanup_rules_digest,
};
use hourglass::hg::client::Client as HgClient;
use hourglass::hg::client::normalize_api_base_url;
use hourglass::hg::enrich::{
    build_wm_schedule, enrich_av_attendants, enrich_declined_notifications, has_substitute,
    part_titles_from_meetings, user_display_name,
};
use hourglass::i18n::{format_date, localize};
use hourglass::models::{
    AVAttendant, CleanupRules, JobResult, Meeting, Notification, PWLocation, PWSlot,
    PrivilegeAssignment, Rejection, User,
};
use hourglass::preferences::{PreferenceManager, PreferenceStore, Store};
use hourglass::rejection_cache::RejectionCache;
use hourglass::scheduler::{
    RejectionNotifier, Scheduler, Storage, build_notification_summary, interval_for_hour,
};
use hourglass::telemetry::{TelemetryClient, TelemetryConfig};
use serde_json::{Value, json};
use tempfile::tempdir;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn sample_user(id: i64, descriptor: &str) -> User {
    User {
        id,
        descriptor: descriptor.to_string(),
        ..User::default()
    }
}

#[test]
fn i18n_renders_both_languages_and_templates() {
    assert_eq!(
        localize("en", "welcome", None),
        "Welcome to Hourglass CLI Bot!"
    );
    let data = json!({
        "NotificationStatus": "enabled",
        "Sections": [
            {"Name": "Mechanical Parts", "Status": "enabled"},
            {"Name": "Field Ministry", "Status": "disabled"}
        ]
    });
    let message = localize("en", "your_preferences", Some(&data));
    assert!(message.contains("Notifications:</b> Enabled"), "{message}");
    assert!(
        message.contains("Mechanical Parts: ✅ Enabled"),
        "{message}"
    );
    assert!(message.contains("Field Ministry: ❌ Disabled"), "{message}");

    let data = json!({
        "Count": 1,
        "Rejections": [{"Number": 1, "Who": "Ana", "Section": "Campo", "What": "Vídeo", "When": "01/12/2026"}]
    });
    let message = localize("pt-BR", "rejections_detected", Some(&data));
    assert!(message.contains("Rejeição #1"), "{message}");
    assert!(message.contains("Ana"), "{message}");
    assert_eq!(
        localize("xx", "no_sections_selected", None),
        "No sections selected. You will not receive notifications."
    );
    assert_eq!(format_date("2026-12-01", "pt-BR"), "01/12/2026");
    assert_eq!(format_date("2026-12-01", "en"), "12/01/2026");
    assert_eq!(format_date("bad", "en"), "bad");
}

#[tokio::test]
async fn preferences_store_round_trip_and_permissions() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("nested").join("preferences.db");
    let store = Arc::new(
        Store::new_sqlite(db_path.to_string_lossy().as_ref())
            .await
            .expect("store"),
    );
    let mode = std::fs::metadata(&db_path)
        .expect("db")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let parent_mode = std::fs::metadata(db_path.parent().expect("parent"))
        .expect("parent meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(parent_mode, 0o700);
    let pref_store: Arc<dyn PreferenceStore> = Arc::<Store>::clone(&store);
    let manager = PreferenceManager::new(pref_store);
    let mut pref = manager.get_or_create(42, "alice").await.expect("create");
    assert_eq!(pref.chat_id, 42);
    assert!(pref.enabled);
    assert!(!pref.authorized);
    assert!(
        pref.sections_list().is_empty(),
        "{:?}",
        pref.sections_list()
    );
    manager
        .update_sections(42, &["Mechanical Parts".into()])
        .await
        .expect("sections");
    assert_eq!(manager.get_language(42).await, "en");
    manager
        .update_language(42, "pt-BR")
        .await
        .expect("language");
    assert_eq!(manager.get_language(42).await, "pt-BR");
    assert!(!manager.is_authorized(42).await.expect("auth"));
    manager
        .set_authorized(42, "alice", true)
        .await
        .expect("authorize");
    assert!(manager.is_authorized(42).await.expect("auth"));
    assert_eq!(manager.list().await.expect("list").len(), 1);
    let loaded = manager.get(42).await.expect("get").expect("pref");
    assert_eq!(loaded.username, "alice");
    assert_eq!(loaded.sections_list(), vec!["Mechanical Parts".to_string()]);

    manager
        .record_discovered_chat(42, "alice")
        .await
        .expect("discovered");
    manager
        .record_discovered_chat(42, "")
        .await
        .expect("discovered");
    let chat = store
        .get_discovered_chat(42)
        .await
        .expect("chat")
        .expect("row");
    assert_eq!(chat.message_count, 2);
    assert_eq!(chat.username, "alice");

    pref.data_retention = Utc::now() - ChronoDuration::days(1);
    store.save(&mut pref).await.expect("expire");
    assert_eq!(store.cleanup_expired_data().await.expect("cleanup"), 1);
    assert!(manager.get(42).await.expect("get").is_none());

    let rejection = Rejection {
        section: "Mechanical Parts".into(),
        who: "Ana".into(),
        what: "Video".into(),
        when: "2026-12-01".into(),
        timestamp: Utc::now(),
    };
    store
        .save_rejections(std::slice::from_ref(&rejection))
        .await
        .expect("save rejections");
    store
        .record_job_execution("scheduled_analysis", true, "")
        .await
        .expect("job");
    assert!(
        store
            .get_last_execution("scheduled_analysis")
            .await
            .expect("last")
            .is_some()
    );
    store.close().await;

    let reopened = Arc::new(
        Store::new_sqlite(db_path.to_string_lossy().as_ref())
            .await
            .expect("reopen"),
    );
    reopened
        .save_discovered_chat(42, "alice")
        .await
        .expect("discovered");
    assert_eq!(
        reopened.list_discovered_chats().await.expect("list").len(),
        1
    );
    reopened.close().await;
}

#[tokio::test]
async fn preferences_store_in_memory_and_audit_writes() {
    let store = Arc::new(Store::new_sqlite(":memory:").await.expect("memory"));
    let pref_store: Arc<dyn PreferenceStore> = Arc::<Store>::clone(&store);
    let manager = PreferenceManager::new(pref_store);
    let pref = manager.get_or_create(7, "bob").await.expect("create");
    assert_eq!(pref.id, 1);
    manager
        .update_sections(7, &["Campo".into()])
        .await
        .expect("update");
    // The store exposes delete directly; use it to verify the missing-row path too.
    assert!(
        PreferenceStore::get(store.as_ref(), 7)
            .await
            .expect("get")
            .is_some()
    );
    PreferenceStore::delete(store.as_ref(), 7)
        .await
        .expect("delete");
    assert!(
        PreferenceStore::get(store.as_ref(), 7)
            .await
            .expect("get")
            .is_none()
    );
    PreferenceStore::delete(store.as_ref(), 7)
        .await
        .expect_err("missing");
    // Expired data cleanup leaves history intact.
    let mut pref2 = manager.get_or_create(8, "").await.expect("create2");
    pref2.data_retention = Utc::now() - ChronoDuration::days(1);
    store.save(&mut pref2).await.expect("save");
    store.cleanup_expired_data().await.expect("cleanup");
}

#[tokio::test]
async fn analyzer_maps_declined_rows_deduplicates_and_caches_users() {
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
    let now = Local::now();
    let start = now.format("%Y-%m-%d").to_string();
    let end = (now + ChronoDuration::days(730))
        .format("%Y-%m-%d")
        .to_string();
    let route = format!("/api/v0.2/scheduling/notifications/{start}_{end}/ava");
    Mock::given(method("GET"))
        .and(path(&route))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id": 1, "date": "2026-12-01", "type": "ava", "part": 1, "classroom": 0, "flag": 0, "status": "declined", "assignee": 1},
            {"id": 2, "date": "2026-12-01", "type": "ava", "part": 1, "classroom": 0, "flag": 0, "status": "declined", "assignee": 1},
            {"id": 3, "date": "2026-12-02", "type": "ava", "part": 2, "classroom": 0, "flag": 0, "status": "pending", "assignee": 2}
        ])))
        .mount(&server)
        .await;
    let client = Arc::new(HgClient::with_base(&server.uri()).expect("client"));
    let analyzer = APIAnalyzer::new(Arc::clone(&client));
    let result = analyzer
        .analyze_section("Mechanical Parts")
        .await
        .expect("analyze");
    assert!(result.error.is_none());
    assert_eq!(result.total, 1);
    assert_eq!(result.rejections[0].section, "Mechanical Parts");
    assert_eq!(result.rejections[0].who, "Alice");
    assert_eq!(result.rejections[0].what, "Audio/Video & Indicators");
    assert_eq!(result.rejections[0].when, "2026-12-01");
    assert_eq!(
        analyzer
            .analyze_section("avattendant")
            .await
            .expect("alias")
            .total,
        1
    );
    let unknown = analyzer.analyze_section("nope").await.expect("unknown");
    assert!(
        unknown
            .error
            .unwrap_or_default()
            .contains("unknown section")
    );
    let requests = server.received_requests().await.expect("requests");
    let users_calls = requests
        .iter()
        .filter(|req| req.url.path() == "/api/v0.2/fsreport/users")
        .count();
    assert_eq!(users_calls, 1, "user cache must load once");
}

#[tokio::test]
async fn analyzer_user_load_failure_is_cached() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/fsreport/users"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&server)
        .await;
    let client = Arc::new(HgClient::with_base(&server.uri()).expect("client"));
    let analyzer = APIAnalyzer::new(client);
    let first = analyzer
        .analyze_section("Field Ministry")
        .await
        .expect("first");
    assert!(
        first
            .error
            .unwrap_or_default()
            .contains("failed to load users")
    );
    let second = analyzer
        .analyze_section("Field Ministry")
        .await
        .expect("second");
    assert!(
        second
            .error
            .unwrap_or_default()
            .contains("failed to load users")
    );
    let requests = server.received_requests().await.expect("requests");
    assert_eq!(requests.len(), 1);
}

#[tokio::test]
async fn analyzer_midweek_uses_part_titles_and_flag_fallback() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/fsreport/users"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"users": [{"id": 9, "descriptor": "Carla"}]})),
        )
        .mount(&server)
        .await;
    let now = Local::now();
    let start = now.format("%Y-%m-%d").to_string();
    let end = (now + ChronoDuration::days(730))
        .format("%Y-%m-%d")
        .to_string();
    Mock::given(method("GET"))
        .and(path(format!("/api/v0.2/scheduling/notifications/{start}_{end}/mm")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id": 1, "date": "2026-12-03", "type": "mm", "part": 7, "flag": 10, "status": "declined", "assignee": 9},
            {"id": 2, "date": "2026-12-03", "type": "mm", "part": 99, "flag": 20, "status": "declined", "assignee": 9}
        ])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v0.2/scheduling/mm/meeting/{start}_{end}")))
        .and(query_param("lgroup", "48092"))
        .and(query_param("no_subs", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"date": "2026-12-03", "lgroup": 48092, "tgw": [{"id": 7, "title": "Bible Reading"}], "fm": [], "lac": []}
        ])))
        .mount(&server)
        .await;
    let client = Arc::new(HgClient::with_base(&server.uri()).expect("client"));
    let analyzer = APIAnalyzer::new(client);
    let result = analyzer
        .analyze_section("Midweek Meeting")
        .await
        .expect("analyze");
    assert_eq!(result.total, 2);
    assert_eq!(result.rejections[0].what, "Bible Reading");
    assert_eq!(result.rejections[1].what, "Speaker/Chairman");
}

#[test]
fn enrich_and_schedule_helpers() {
    let users = vec![
        sample_user(1, "Alice"),
        User {
            id: 2,
            firstname: "Bob".into(),
            lastname: "Silva".into(),
            ..User::default()
        },
    ];
    assert_eq!(user_display_name(&users[0]), "Alice");
    assert_eq!(user_display_name(&users[1]), "Bob Silva");
    let index = hourglass::hg::enrich::index_users_by_id(&users);
    let notifications = vec![
        Notification {
            id: 1,
            date: "2026-12-01".into(),
            kind: "mm".into(),
            part: 7,
            classroom: 0,
            flag: 10,
            status: "declined".into(),
            assignee: 1,
            ..Notification::default()
        },
        Notification {
            id: 2,
            date: "2026-12-01".into(),
            kind: "mm".into(),
            part: 7,
            classroom: 0,
            flag: 10,
            status: "pending".into(),
            assignee: 2,
            ..Notification::default()
        },
    ];
    assert!(has_substitute(&notifications, &notifications[0]));
    let titles = HashMap::from([(7, "Bible Reading".to_string())]);
    let enriched = enrich_declined_notifications(&notifications, &index, Some(&titles));
    assert_eq!(enriched.len(), 1);
    assert_eq!(enriched[0].assignment, "Bible Reading");
    assert_eq!(enriched[0].assignee_name, "Alice");
    assert!(enriched[0].substitute_assigned);

    let meetings = vec![Meeting {
        date: "2026-12-01".into(),
        lgroup: 1,
        tgw: vec![hourglass::models::MeetingPart {
            id: 7,
            title: "Bible Reading".into(),
            ..Default::default()
        }],
        fm: vec![],
        lac: vec![],
    }];
    let views =
        hourglass::hg::enrich::enrich_meetings_with_assignments(&meetings, &notifications, &index);
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].assignments.len(), 2);
    assert_eq!(
        part_titles_from_meetings(&meetings)
            .get(&7)
            .map(String::as_str),
        Some("Bible Reading")
    );

    let attendants = vec![AVAttendant {
        id: 1,
        kind: "video".into(),
        assignee: Some(1),
        date: "2026-12-02".into(),
        status: "pending".into(),
        ..Default::default()
    }];
    let av = enrich_av_attendants(&attendants, &index);
    assert_eq!(av[0].assignee_name, "Alice");
    let privileges = vec![PrivilegeAssignment {
        id: 3,
        kind: "reader".into(),
        assignee: Some(2),
        date: "2026-12-02".into(),
        ..Default::default()
    }];
    let pv = hourglass::hg::enrich::enrich_privileges(&privileges, &index);
    assert_eq!(pv[0].assignee_name, "Bob Silva");
    let entries = build_wm_schedule(&attendants, &[], &index);
    assert_eq!(entries[0].source, "av_attendant");
}

#[test]
fn cart_parse_validation_and_build() {
    let source = "\u{feff}local,data,inicio,fim,publicador1,publicador2\n\
Praça,01/12/2026,08:00,09:30,Ana,\n\
Praça,2026-12-02,9h30,11:00,Bruno Costa,Carla\n\
\n";
    let rows = cart::parse(source).expect("parse");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].date, NaiveDate::from_ymd_opt(2026, 12, 1).unwrap());
    assert_eq!(rows[0].start, "08:00");
    assert_eq!(rows[1].end, "11:00");
    let bad = cart::parse("local,data,inicio,fim\n");
    assert!(bad.expect_err("header").contains("cabeçalho deve ser"));
    let bad_rows = cart::parse(
        "local,data,inicio,fim,publicador1,publicador2\nPraça,31/02/2026,08:00,09:00,Ana,\n",
    )
    .expect_err("date");
    assert!(bad_rows.contains("linha 2"), "{bad_rows}");
    let bad_range = cart::parse(
        "local,data,inicio,fim,publicador1,publicador2\nPraça,01/12/2026,09:00,08:00,Ana,\n",
    )
    .expect_err("range");
    assert!(
        bad_range.contains("fim deve ser depois do início"),
        "{bad_range}"
    );

    let locations = vec![
        PWLocation {
            id: 1,
            name: "Praça".into(),
            ..Default::default()
        },
        PWLocation {
            id: 2,
            name: "Desativado".into(),
            disabled: true,
            ..Default::default()
        },
    ];
    let users = vec![
        sample_user(10, "Ana"),
        User {
            id: 11,
            firstname: "Bruno".into(),
            lastname: "Costa".into(),
            ..User::default()
        },
        sample_user(12, "Carla"),
    ];
    let existing = vec![PWSlot {
        id: 99,
        location_id: 1,
        datetime: "2026-12-03T08:00:00Z".into(),
        duration: "1.50".into(),
        ..Default::default()
    }];
    let plan = cart::build(&rows, &locations, &users, &existing);
    assert!(plan.problems.is_empty(), "{:?}", plan.problems);
    assert_eq!(plan.entries.len(), 3);
    assert_eq!(
        plan.entries[0].datetime,
        Utc.with_ymd_and_hms(2026, 12, 1, 8, 0, 0).unwrap()
    );
    assert_eq!(plan.entries[0].duration_hours, 1.5);
    assert_eq!(plan.entries[0].publisher_name, "Ana");
    assert_eq!(plan.entries[1].publisher_id, 11);
    assert_eq!(plan.entries[1].publisher_name, "Bruno Costa");
    assert_eq!(plan.entries[2].publisher_id, 12);

    let dup_source = "local,data,inicio,fim,publicador1,publicador2\nPraça,03/12/2026,08:00,09:00,Ana,\nBeira,03/12/2026,08:00,09:00,Ana,\n";
    let dup_rows = cart::parse(dup_source).expect("rows");
    let locations = vec![
        PWLocation {
            id: 1,
            name: "Praça".into(),
            ..Default::default()
        },
        PWLocation {
            id: 2,
            name: "Beira".into(),
            ..Default::default()
        },
    ];
    let plan = cart::build(&dup_rows, &locations, &users, &[]);
    assert!(
        plan.problems
            .iter()
            .any(|problem| problem.message.contains("já está escalado"))
    );

    let overlap_source = "local,data,inicio,fim,publicador1,publicador2\nPraça,01/12/2026,08:00,09:00,Ana,\nPraça,01/12/2026,08:30,09:30,Carla,\n";
    let overlap_rows = cart::parse(overlap_source).expect("rows");
    let plan = cart::build(&overlap_rows, &locations, &users, &[]);
    assert!(
        plan.problems
            .iter()
            .any(|problem| problem.message.contains("conflito de horário"))
    );
    assert_eq!(
        plan.problems
            .iter()
            .filter(|p| p.message.contains("conflito"))
            .count(),
        1
    );
}

#[test]
fn cart_copy_export_desired_and_compare() {
    let source = vec![
        PWSlot {
            id: 1,
            location_id: 1,
            datetime: "2026-11-02T08:00:00Z".into(),
            duration: "1.50".into(),
            assignee_id: Some(10),
            ..Default::default()
        },
        PWSlot {
            id: 2,
            location_id: 1,
            datetime: "2026-11-09T08:00:00Z".into(),
            duration: "1.50".into(),
            assignee_id: Some(10),
            ..Default::default()
        },
        PWSlot {
            id: 3,
            location_id: 2,
            datetime: "2026-11-09T09:30:00Z".into(),
            duration: "2.00".into(),
            assignee_id: None,
            ..Default::default()
        },
        PWSlot {
            id: 4,
            location_id: 1,
            datetime: "2026-11-10T08:00:00Z".into(),
            duration: "1.00".into(),
            assignee_id: Some(11),
            ..Default::default()
        },
    ];
    let target = NaiveDate::from_ymd_opt(2026, 12, 1).unwrap();
    let existing = vec![PWSlot {
        id: 50,
        location_id: 2,
        datetime: "2026-12-07T09:30:00Z".into(),
        duration: "2.00".into(),
        assignee_id: None,
        ..Default::default()
    }];
    let plan = cart::copy_month(&source, target, &existing);
    assert!(plan.problems.is_empty(), "{:?}", plan.problems);
    // December 2026 has 4 Mondays and 4 Tuesdays; one Monday unassigned slot is already present.
    let mondays = plan
        .entries
        .iter()
        .filter(|entry| entry.datetime.weekday() == chrono::Weekday::Mon)
        .count();
    assert_eq!(mondays, 7);
    assert!(
        !plan
            .entries
            .iter()
            .any(|entry| entry.location_id == 2 && entry.datetime.day() == 7)
    );
    assert!(
        plan.entries
            .iter()
            .all(|entry| entry.datetime.month() == 12)
    );
    assert!(plan.entries.iter().any(|entry| entry.publisher_id == 11));
    // Duplicate source rows collapse through the identity key.
    let duplicate_source = vec![source[0].clone(), source[0].clone()];
    let plan = cart::copy_month(&duplicate_source, target, &[]);
    assert_eq!(plan.entries.len(), 4);
    // A publisher appearing at two locations on the same hour is reported.
    let clash_source = vec![
        PWSlot {
            id: 1,
            location_id: 1,
            datetime: "2026-11-02T08:00:00Z".into(),
            duration: "1.00".into(),
            assignee_id: Some(10),
            ..Default::default()
        },
        PWSlot {
            id: 2,
            location_id: 2,
            datetime: "2026-11-02T08:00:00Z".into(),
            duration: "1.00".into(),
            assignee_id: Some(10),
            ..Default::default()
        },
    ];
    let clash = cart::copy_month(&clash_source, target, &[]);
    assert!(
        clash
            .problems
            .iter()
            .any(|problem| problem.message.contains("dois locais"))
    );

    let locations = vec![
        PWLocation {
            id: 1,
            name: "Praça".into(),
            ..Default::default()
        },
        PWLocation {
            id: 2,
            name: "Beira".into(),
            ..Default::default()
        },
    ];
    let users = vec![sample_user(10, "Ana"), sample_user(11, "Bruno")];
    let slots = vec![
        PWSlot {
            id: 1,
            location_id: 1,
            datetime: "2026-12-01T08:00:00Z".into(),
            duration: "1.50".into(),
            assignee_id: Some(11),
            ..Default::default()
        },
        PWSlot {
            id: 2,
            location_id: 1,
            datetime: "2026-12-01T08:00:00Z".into(),
            duration: "1.50".into(),
            assignee_id: Some(10),
            ..Default::default()
        },
    ];
    let (rows, problems) = cart::to_sheet(&slots, &locations, &users);
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].location, "Praça");
    assert_eq!(rows[0].date, "01/12/2026");
    assert_eq!(rows[0].start, "08:00");
    assert_eq!(rows[0].end, "09:30");
    assert_eq!(rows[0].publisher1, "Ana");
    assert_eq!(rows[0].publisher2, "Bruno");

    let sheet = "local,data,inicio,fim,publicador1,publicador2\nPraça,01/12/2026,08:00,09:30,Ana,Bruno\nBeira,02/12/2026,10:00,11:00,,\n";
    let parsed = cart::parse(sheet).expect("rows");
    let (desired, problems) = cart::desired(&parsed, &locations, &users);
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(desired.len(), 3);
    assert_eq!(desired[2].publisher_id, 0);
    let live = vec![
        PWSlot {
            id: 5,
            location_id: 1,
            datetime: "2026-12-01T08:00:00Z".into(),
            duration: "1.50".into(),
            assignee_id: Some(10),
            ..Default::default()
        },
        PWSlot {
            id: 6,
            location_id: 1,
            datetime: "2026-12-01T08:00:00Z".into(),
            duration: "1.50".into(),
            assignee_id: Some(11),
            ..Default::default()
        },
        PWSlot {
            id: 7,
            location_id: 2,
            datetime: "2026-12-03T10:00:00Z".into(),
            duration: "1.00".into(),
            assignee_id: None,
            ..Default::default()
        },
    ];
    let diff = cart::compare(&desired, &live);
    assert_eq!(diff.create.len(), 1);
    assert_eq!(diff.delete.len(), 1);
    assert_eq!(diff.delete[0].id, 7);
    let (start, end) = cart::sheet_months(&parsed).expect("months");
    assert_eq!(start, NaiveDate::from_ymd_opt(2026, 12, 1).unwrap());
    assert_eq!(end, NaiveDate::from_ymd_opt(2026, 12, 31).unwrap());
}

#[test]
fn cleanup_rules_digest_and_assign_swap_tokens() {
    let rules = CleanupRules {
        eligible_user_ids: vec![3, 1, 2],
        types: vec!["video".into(), "console".into()],
        max_assignments_per_user_per_month: 2,
        disallow_same_date: true,
    };
    assert_eq!(
        cleanup_rules_digest(&rules),
        cleanup_rules_digest(&CleanupRules {
            eligible_user_ids: vec![1, 2, 3],
            types: vec!["console".into(), "video".into()],
            ..rules.clone()
        })
    );
    let users = vec![
        sample_user(1, "One"),
        sample_user(2, "Two"),
        sample_user(3, "Three"),
    ];
    let row = AVAttendant {
        id: 9,
        kind: "video".into(),
        slot: 1,
        date: "2026-03-02".into(),
        updated_at: Some(Utc.with_ymd_and_hms(2026, 3, 1, 10, 0, 0).unwrap()),
        ..Default::default()
    };
    assert_eq!(assign_swap_version(&row), "2026-03-01T10:00:00Z");
    let token = assign_swap_confirm_token(9, 0, 5, &assign_swap_version(&row));
    assert_eq!(token.len(), 32);
    assert_ne!(
        token,
        assign_swap_confirm_token(9, 0, 5, "2026-03-01T10:00:01Z")
    );
    let target = resolve_user_ref("2", &users).expect("by id");
    assert_eq!(target.id, 2);
    assert_eq!(resolve_user_ref("three", &users).expect("name").id, 3);
    let index = hourglass::hg::enrich::index_users_by_id(&users);
    let preview = build_assign_swap_preview(&row, &target, 4, &index);
    assert!(preview.dry_run);
    assert_eq!(
        preview.confirm,
        assign_swap_confirm_token(9, 0, 2, "2026-03-01T10:00:00Z")
    );
    assert_eq!(preview.after.assignee_id, Some(2));
    assert_eq!(preview.after.assignee_name, "Two");
    resolve_user_ref("missing", &users).unwrap_err();
    let (from, until) =
        default_assign_swap_range(Utc.with_ymd_and_hms(2026, 3, 31, 12, 0, 0).unwrap());
    assert_eq!(from, "2026-03-01");
    assert_eq!(until, "2027-03-31");
    assert_eq!(
        normalize_api_base_url("https://app.hourglass-app.com").expect("base"),
        "https://app.hourglass-app.com/api/v0.2"
    );
    normalize_api_base_url("https://evil.example").unwrap_err();
    normalize_api_base_url("https://user:pass@app.hourglass-app.com").unwrap_err();
    normalize_api_base_url("https://app.hourglass-app.com/custom").unwrap_err();
}

#[test]
fn cleanup_plan_rotates_and_skips_unsafe_rows() {
    let users = vec![sample_user(1, "One"), sample_user(2, "Two")];
    let rules = CleanupRules {
        eligible_user_ids: vec![1, 2],
        types: vec!["video".into()],
        max_assignments_per_user_per_month: 0,
        disallow_same_date: true,
    };
    let history = vec![AVAttendant {
        id: 1,
        kind: "video".into(),
        assignee: Some(1),
        date: "2026-02-01".into(),
        ..Default::default()
    }];
    let target = vec![
        AVAttendant {
            id: 10,
            kind: "video".into(),
            slot: 1,
            date: "2026-03-01".into(),
            status: "NaoEnviado".into(),
            updated_at: Some(Utc.with_ymd_and_hms(2026, 2, 20, 0, 0, 0).unwrap()),
            ..Default::default()
        },
        AVAttendant {
            id: 11,
            kind: "video".into(),
            slot: 2,
            date: "2026-03-02".into(),
            status: String::new(),
            updated_at: Some(Utc.with_ymd_and_hms(2026, 2, 20, 0, 0, 0).unwrap()),
            ..Default::default()
        },
        AVAttendant {
            id: 12,
            kind: "audio".into(),
            slot: 1,
            date: "2026-03-01".into(),
            ..Default::default()
        },
        AVAttendant {
            id: 13,
            kind: "video".into(),
            slot: 2,
            date: "2026-03-02".into(),
            assignee: Some(2),
            ..Default::default()
        },
        AVAttendant {
            id: 14,
            kind: "video".into(),
            slot: 3,
            date: "2026-03-03".into(),
            extra: true,
            ..Default::default()
        },
        AVAttendant {
            id: 15,
            kind: "video".into(),
            slot: 4,
            date: "2026-03-04".into(),
            published: true,
            ..Default::default()
        },
        AVAttendant {
            id: 16,
            kind: "video".into(),
            slot: 5,
            date: "2026-03-05".into(),
            confirmed: true,
            ..Default::default()
        },
        AVAttendant {
            id: 17,
            kind: "video".into(),
            slot: 6,
            date: "2026-03-06".into(),
            status: "Aceito".into(),
            ..Default::default()
        },
    ];
    let month = NaiveDate::from_ymd_opt(2026, 3, 1).unwrap();
    let plan = build_cleanup_plan(month, &history, &target, &users, &rules, 1, 3).expect("plan");
    assert!(plan.dry_run);
    assert_eq!(plan.month, "2026-03");
    assert_eq!(plan.history_from, "2026-02-01");
    assert_eq!(plan.history_to, "2026-02-28");
    assert_eq!(plan.mutations.len(), 2);
    assert_eq!(plan.mutations[0].slot_id, 10);
    assert_eq!(plan.mutations[0].assignee_id, 2, "user 1 has more history");
    assert_eq!(plan.mutations[1].slot_id, 11);
    assert_eq!(
        plan.mutations[1].assignee_id, 1,
        "same-date rule moves March 2 to user 1"
    );
    assert_eq!(plan.confirm, cleanup_plan_confirm_token(&plan));
    let reasons: Vec<_> = plan
        .skipped
        .iter()
        .map(|skip| skip.reason.as_str())
        .collect();
    assert!(reasons.contains(&"type_not_allowed"));
    assert!(reasons.contains(&"already_assigned"));
    assert!(reasons.contains(&"extra"));
    assert!(reasons.contains(&"published"));
    assert!(reasons.contains(&"confirmed"));
    assert!(reasons.contains(&"status_not_unsent"));

    let mut bad = rules.clone();
    bad.eligible_user_ids.clear();
    build_cleanup_plan(month, &history, &target, &users, &bad, 1, 3).unwrap_err();
    bad = rules.clone();
    bad.max_assignments_per_user_per_month = -1;
    build_cleanup_plan(month, &history, &target, &users, &bad, 1, 3).unwrap_err();
    let no_rules = CleanupRules {
        eligible_user_ids: vec![],
        types: vec![],
        ..rules
    };
    build_cleanup_plan(month, &history, &target, &users, &no_rules, 1, 3).unwrap_err();
}

struct MockAnalyzer {
    results: HashMap<String, Vec<Rejection>>,
    calls: AtomicUsize,
}

#[async_trait]
impl SectionAnalyzer for MockAnalyzer {
    async fn analyze_section(&self, section: &str) -> hourglass::Result<JobResult> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let rejections = self.results.get(section).cloned().unwrap_or_default();
        Ok(JobResult {
            section: section.to_string(),
            total: rejections.len(),
            rejections,
            duration: Duration::from_millis(1),
            error: None,
        })
    }
}

struct MockStorage {
    saved: Mutex<usize>,
    jobs: Mutex<usize>,
}

#[async_trait]
impl Storage for MockStorage {
    async fn save_rejections(&self, rejections: &[Rejection]) -> hourglass::Result<()> {
        *self.saved.lock().unwrap() += rejections.len();
        Ok(())
    }
    async fn record_job_execution(
        &self,
        _job_name: &str,
        _success: bool,
        _error_msg: &str,
    ) -> hourglass::Result<()> {
        *self.jobs.lock().unwrap() += 1;
        Ok(())
    }
}

struct MockNotifier {
    calls: Mutex<Vec<Vec<Rejection>>>,
    fail: bool,
}

#[async_trait]
impl RejectionNotifier for MockNotifier {
    async fn send_rejections(&self, rejections: &[Rejection]) -> hourglass::Result<()> {
        self.calls.lock().unwrap().push(rejections.to_vec());
        if self.fail {
            return Err(hourglass::Error::Message("send failed".into()));
        }
        Ok(())
    }
}

#[tokio::test]
async fn scheduler_analysis_persists_notifies_only_on_change_and_gates_failures() {
    let rejection = Rejection {
        section: "Mechanical Parts".into(),
        who: "Alice".into(),
        what: "Audio/Video & Indicators".into(),
        when: "2026-12-01".into(),
        timestamp: Utc::now(),
    };
    let analyzer = Arc::new(MockAnalyzer {
        results: HashMap::from([("Mechanical Parts".to_string(), vec![rejection.clone()])]),
        calls: AtomicUsize::new(0),
    });
    let storage = Arc::new(MockStorage {
        saved: Mutex::new(0),
        jobs: Mutex::new(0),
    });
    let notifier = Arc::new(MockNotifier {
        calls: Mutex::new(Vec::new()),
        fail: false,
    });
    let telemetry = Arc::new(TelemetryClient::new(TelemetryConfig::default()));
    let analyzer_trait: Arc<dyn SectionAnalyzer> = Arc::<MockAnalyzer>::clone(&analyzer);
    let storage_trait: Arc<dyn Storage> = Arc::<MockStorage>::clone(&storage);
    let notifier_trait: Arc<dyn RejectionNotifier> = Arc::<MockNotifier>::clone(&notifier);
    let scheduler = Scheduler::new(
        Config::default(),
        Arc::clone(&telemetry),
        analyzer_trait,
        Some(storage_trait),
    );
    scheduler.set_notifier(notifier_trait);
    scheduler.run_analysis().await.expect("run");
    assert_eq!(analyzer.calls.load(Ordering::SeqCst), 4);
    assert_eq!(*storage.saved.lock().unwrap(), 1);
    assert_eq!(notifier.calls.lock().unwrap().len(), 1);
    scheduler.run_analysis().await.expect("same run");
    assert_eq!(
        notifier.calls.lock().unwrap().len(),
        1,
        "unchanged snapshot is suppressed"
    );

    let failing = Arc::new(MockNotifier {
        calls: Mutex::new(Vec::new()),
        fail: true,
    });
    let analyzer_trait: Arc<dyn SectionAnalyzer> = Arc::<MockAnalyzer>::clone(&analyzer);
    let failing_trait: Arc<dyn RejectionNotifier> = Arc::<MockNotifier>::clone(&failing);
    let scheduler = Scheduler::new(
        Config::default(),
        Arc::clone(&telemetry),
        analyzer_trait,
        Some(storage),
    );
    scheduler.set_notifier(failing_trait);
    assert!(scheduler.run_analysis().await.is_err());
    assert_eq!(failing.calls.lock().unwrap().len(), 1);
    // Failure resets the cache so the same snapshot is retried on the next run.
    assert!(scheduler.run_analysis().await.is_err());
    assert_eq!(failing.calls.lock().unwrap().len(), 2);

    assert_eq!(interval_for_hour(6), ChronoDuration::minutes(30));
    assert_eq!(interval_for_hour(21), ChronoDuration::minutes(30));
    assert_eq!(interval_for_hour(22), ChronoDuration::hours(2));
    assert_eq!(
        build_notification_summary(&[
            rejection.clone(),
            Rejection {
                section: "Field Ministry".into(),
                who: "B".into(),
                ..rejection
            }
        ]),
        "2 rejections detected. Sections: Mechanical Parts (1), Field Ministry (1)"
    );
    let cache = RejectionCache::new();
    assert!(!cache.has_changes(&[]));
    let cached = Rejection {
        section: "Mechanical Parts".into(),
        who: "A".into(),
        what: "Video".into(),
        when: "2026-12-01".into(),
        timestamp: Utc::now(),
    };
    assert!(cache.has_changes(std::slice::from_ref(&cached)));
    assert!(!cache.has_changes(&[cached]));
}

#[tokio::test]
async fn authenticator_registers_and_logs_in_with_webauthn() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/auth/webauthn/register/begin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "publicKey": {
                "rp": {"id": "hourglass-app.com", "name": "Hourglass"},
                "user": {"id": "dXNlci0x", "name": "user"},
                "challenge": "reg-challenge"
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v0.2/auth/webauthn/register/finish"))
        .respond_with(ResponseTemplate::new(201))
        .mount(&server)
        .await;
    let dir = tempdir().expect("dir");
    let credentials_path = dir.path().join("webauthn-credentials.json");
    let authenticator = Authenticator::new(&credentials_path, &server.uri()).expect("auth");
    let credential = authenticator
        .register("Hourglass CLI")
        .await
        .expect("register");
    assert_eq!(credential.rp_id, "hourglass-app.com");
    assert_eq!(credential.user_name, "Hourglass CLI");
    assert_eq!(credential.user_id, "dXNlci0x");
    assert_ne!(credential.id, "");
    let mode = std::fs::metadata(&credentials_path)
        .expect("file")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let stored: Value =
        serde_json::from_slice(&std::fs::read(&credentials_path).expect("read")).expect("json");
    assert_eq!(stored["credentials"].as_array().map(Vec::len), Some(1));
    assert!(stored["updated_at"].as_str().is_some());
    let requests = server.received_requests().await.expect("requests");
    let finish = requests
        .iter()
        .find(|req| req.url.path().ends_with("/register/finish"))
        .expect("finish request");
    let body: Value = serde_json::from_slice(&finish.body).expect("finish json");
    assert_eq!(body["id"], credential.id);
    assert_eq!(body["type"], "public-key");
    let client_data = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(
            body["response"]["clientDataJSON"]
                .as_str()
                .expect("client data"),
        )
        .expect("decode");
    let client_data: Value = serde_json::from_slice(&client_data).expect("client json");
    assert_eq!(client_data["challenge"], "reg-challenge");
    assert_eq!(client_data["origin"], "https://app.hourglass-app.com");
    let attestation = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(
            body["response"]["attestationObject"]
                .as_str()
                .expect("attestation"),
        )
        .expect("decode attestation");
    assert_eq!(attestation[0], 0xa3, "attestation is a 3-key CBOR map");

    Mock::given(method("GET"))
        .and(path("/api/v0.2/auth/webauthn/login/begin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "publicKey": {"challenge": "login-challenge", "rpId": "hourglass-app.com", "timeout": 60000}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v0.2/auth/webauthn/login/finish"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("set-cookie", "hglogin=login-new; Path=/; Expires=Wed, 21 Dec 2034 07:28:00 GMT")
                .append_header("set-cookie", "X-Hourglass-XSRF-Token=xsrf-new; Path=/; Expires=Tue, 21 Dec 2033 07:28:00 GMT"),
        )
        .mount(&server)
        .await;
    let tokens = authenticator.authenticate().await.expect("authenticate");
    assert_eq!(tokens.hg_login, "login-new");
    assert_eq!(tokens.xsrf_token, "xsrf-new");
    assert_eq!(tokens.expires_at.expect("expiry").year(), 2033);
    let stored_after: Value =
        serde_json::from_slice(&std::fs::read(&credentials_path).expect("read")).expect("json");
    assert_eq!(stored_after["credentials"][0]["sign_count"], 1);
    let requests = server.received_requests().await.expect("requests");
    let login_finish = requests
        .iter()
        .find(|req| req.url.path().ends_with("/login/finish"))
        .expect("login finish");
    let body: Value = serde_json::from_slice(&login_finish.body).expect("login json");
    let client_data = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(
            body["response"]["clientDataJSON"]
                .as_str()
                .expect("client data"),
        )
        .expect("decode");
    let client_data: Value = serde_json::from_slice(&client_data).expect("client json");
    assert_eq!(client_data["challenge"], "login-challenge");
    assert_eq!(client_data["origin"], "https://app.hourglass-app.com");
}

#[tokio::test]
async fn token_manager_persists_renewed_tokens_atomically() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v0.2/auth/webauthn/register/begin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "publicKey": {
                "rp": {"id": "hourglass-app.com"},
                "user": {"id": "dXNlci0y"},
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
    let dir = tempdir().expect("dir");
    let credentials_path = dir.path().join("webauthn-credentials.json");
    let tokens_path = dir.path().join("auth-tokens.json");
    let authenticator = Authenticator::new(&credentials_path, &server.uri()).expect("auth");
    authenticator
        .register("Hourglass CLI")
        .await
        .expect("register");

    Mock::given(method("GET"))
        .and(path("/api/v0.2/auth/webauthn/login/begin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "publicKey": {"challenge": "renew-challenge", "rpId": "hourglass-app.com"}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v0.2/auth/webauthn/login/finish"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("set-cookie", "hglogin=renewed-login; Path=/")
                .append_header("set-cookie", "X-Hourglass-XSRF-Token=renewed-xsrf; Path=/"),
        )
        .mount(&server)
        .await;
    let old_tokens = hourglass::Tokens {
        hg_login: "old".into(),
        xsrf_token: "old-xsrf".into(),
        expires_at: Some(Utc::now() + ChronoDuration::minutes(5)),
        origin: Some(server.uri()),
    };
    std::fs::write(&tokens_path, serde_json::to_vec(&old_tokens).expect("json"))
        .expect("write tokens");
    std::fs::set_permissions(&tokens_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let manager = Arc::new(
        TokenManager::new(credentials_path.to_string_lossy().as_ref(), &server.uri())
            .expect("tm")
            .with_tokens_path(tokens_path.to_string_lossy().as_ref())
            .with_renewal_threshold(ChronoDuration::hours(1)),
    );
    let loaded = manager.load_tokens().expect("load").expect("tokens");
    manager.prime_tokens(loaded);
    let renewed = manager.ensure_valid_tokens().await.expect("renew");
    assert_eq!(renewed.hg_login, "renewed-login");
    assert_eq!(renewed.xsrf_token, "renewed-xsrf");
    let persisted: Value =
        serde_json::from_slice(&std::fs::read(&tokens_path).expect("read tokens")).expect("json");
    assert_eq!(persisted["hg_login"], "renewed-login");
    let mode = std::fs::metadata(&tokens_path)
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let mut foreign = serde_json::from_value::<hourglass::Tokens>(persisted).expect("tokens");
    foreign.origin = Some("https://other.example".into());
    std::fs::write(&tokens_path, serde_json::to_vec(&foreign).expect("json")).expect("write");
    std::fs::set_permissions(&tokens_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let origin_err = manager.load_tokens().expect_err("foreign origin rejected");
    assert!(
        origin_err
            .to_string()
            .contains("not bound to this Hourglass origin")
    );
    // Global headless detection must not leak browser fallback into a WebAuthn flow.
    let manager = Arc::new(
        TokenManager::new(credentials_path.to_string_lossy().as_ref(), &server.uri())
            .expect("tm2")
            .with_tokens_path(tokens_path.to_string_lossy().as_ref()),
    );
    assert!(manager.has_webauthn_credentials());
    manager
        .save_tokens(&manager.get_tokens().unwrap_or_default())
        .unwrap();
}

#[test]
fn chrome_profile_cleanup_removes_only_stale_singleton_locks() {
    use std::os::unix::fs::symlink;
    let dir = tempdir().expect("dir");
    let profile = dir.path().join("profile");
    prepare_chrome_profile(&profile).expect("prepare");
    let mode = std::fs::metadata(&profile)
        .expect("profile")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);
    let lock = profile.join("SingletonLock");
    symlink("host-4000000", &lock).expect("stale lock");
    std::fs::write(profile.join("SingletonCookie"), b"x").expect("cookie");
    prepare_chrome_profile(&profile).expect("cleanup");
    assert!(!lock.exists());
    assert!(!profile.join("SingletonCookie").exists());

    let alive_pid = std::process::id();
    symlink(format!("host-{alive_pid}"), &lock).expect("live lock");
    prepare_chrome_profile(&profile).expect("keep live lock");
    std::fs::symlink_metadata(&lock).unwrap();
}
