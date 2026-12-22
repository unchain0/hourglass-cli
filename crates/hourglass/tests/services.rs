//! Service-level integration tests for the `hourglass` library.

#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration tests assert with panicking helpers"
)]

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;

use base64::Engine as _;
use chrono::{Datelike as _, Duration as ChronoDuration, Local, NaiveDate, TimeZone as _, Utc};
use hourglass::auth::TokenManager;
use hourglass::auth::{Authenticator, prepare_chrome_profile};
use hourglass::cart;
use hourglass::hg::analyzer::{APIAnalyzer, SectionAnalyzer as _};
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
use hourglass::models::{
    AVAttendant, CleanupRules, Meeting, Notification, PWLocation, PWSlot, PrivilegeAssignment, User,
};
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

fn sample_users() -> Vec<User> {
    vec![
        sample_user(1, "Alice"),
        User {
            id: 2,
            firstname: "Bob".into(),
            lastname: "Silva".into(),
            ..User::default()
        },
    ]
}

fn sample_notifications() -> Vec<Notification> {
    vec![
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
    ]
}

#[test]
fn enrich_notifications_and_meetings() {
    let users = sample_users();
    assert_eq!(user_display_name(&users[0]), "Alice");
    assert_eq!(user_display_name(&users[1]), "Bob Silva");
    let index = hourglass::hg::enrich::index_users_by_id(&users);
    let notifications = sample_notifications();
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
}

#[test]
fn enrich_attendants_privileges_and_schedule() {
    let users = sample_users();
    let index = hourglass::hg::enrich::index_users_by_id(&users);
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

fn cart_active_locations() -> Vec<PWLocation> {
    vec![
        PWLocation {
            id: 1,
            name: "Plaza".into(),
            ..Default::default()
        },
        PWLocation {
            id: 2,
            name: "Riverside".into(),
            ..Default::default()
        },
    ]
}

fn cart_sample_users() -> Vec<User> {
    vec![
        sample_user(10, "Ana"),
        User {
            id: 11,
            firstname: "Bruno".into(),
            lastname: "Costa".into(),
            ..User::default()
        },
        sample_user(12, "Carla"),
    ]
}

fn cart_sample_source() -> String {
    "\u{feff}local,data,inicio,fim,publicador1,publicador2\n\
Plaza,01/12/2026,08:00,09:30,Ana,\n\
Plaza,2026-12-02,9h30,11:00,Bruno Costa,Carla\n\
\n"
    .to_string()
}

#[test]
fn cart_parse_validates_headers_dates_and_ranges() {
    let rows = cart::parse(&cart_sample_source()).expect("parse");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].date, NaiveDate::from_ymd_opt(2026, 12, 1).unwrap());
    assert_eq!(rows[0].start, "08:00");
    assert_eq!(rows[1].end, "11:00");
    let bad = cart::parse("local,data,inicio,fim\n");
    assert!(bad.expect_err("header").contains("header must be"));
    let bad_rows = cart::parse(
        "local,data,inicio,fim,publicador1,publicador2\nPlaza,31/02/2026,08:00,09:00,Ana,\n",
    )
    .expect_err("date");
    assert!(bad_rows.contains("line 2"), "{bad_rows}");
    let bad_range = cart::parse(
        "local,data,inicio,fim,publicador1,publicador2\nPlaza,01/12/2026,09:00,08:00,Ana,\n",
    )
    .expect_err("range");
    assert!(bad_range.contains("end must be after start"), "{bad_range}");
}

#[test]
fn cart_build_resolves_entities_and_creates_entries() {
    let rows = cart::parse(&cart_sample_source()).expect("parse");
    let locations = vec![
        PWLocation {
            id: 1,
            name: "Plaza".into(),
            ..Default::default()
        },
        PWLocation {
            id: 2,
            name: "Desativado".into(),
            disabled: true,
            ..Default::default()
        },
    ];
    let existing = vec![PWSlot {
        id: 99,
        location_id: 1,
        datetime: "2026-12-03T08:00:00Z".into(),
        duration: "1.50".into(),
        ..Default::default()
    }];
    let plan = cart::build(&rows, &locations, &cart_sample_users(), &existing);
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
}

#[test]
fn cart_build_reports_duplicate_and_overlap_conflicts() {
    let locations = cart_active_locations();
    let users = cart_sample_users();
    let dup_source = "local,data,inicio,fim,publicador1,publicador2\nPlaza,03/12/2026,08:00,09:00,Ana,\nRiverside,03/12/2026,08:00,09:00,Ana,\n";
    let dup_rows = cart::parse(dup_source).expect("rows");
    let plan = cart::build(&dup_rows, &locations, &users, &[]);
    assert!(plan.problems.iter().any(|problem| {
        problem
            .message
            .contains("already scheduled in the same time slot")
    }));
    let overlap_source = "local,data,inicio,fim,publicador1,publicador2\nPlaza,01/12/2026,08:00,09:00,Ana,\nPlaza,01/12/2026,08:30,09:30,Carla,\n";
    let overlap_rows = cart::parse(overlap_source).expect("rows");
    let plan = cart::build(&overlap_rows, &locations, &users, &[]);
    assert!(
        plan.problems
            .iter()
            .any(|problem| problem.message.contains("time conflict"))
    );
    assert_eq!(
        plan.problems
            .iter()
            .filter(|p| p.message.contains("time conflict"))
            .count(),
        1
    );
}

fn cart_copy_source_slots() -> Vec<PWSlot> {
    vec![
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
    ]
}

fn cart_export_users() -> Vec<User> {
    vec![sample_user(10, "Ana"), sample_user(11, "Bruno")]
}

#[test]
fn cart_copy_month_deduplicates_and_detects_clash() {
    let source = cart_copy_source_slots();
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
            .any(|problem| problem.message.contains("two locations"))
    );
}

#[test]
fn cart_exports_sheet_desired_rows_and_months() {
    let locations = cart_active_locations();
    let users = cart_export_users();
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
    assert_eq!(rows[0].location, "Plaza");
    assert_eq!(rows[0].date, "01/12/2026");
    assert_eq!(rows[0].start, "08:00");
    assert_eq!(rows[0].end, "09:30");
    assert_eq!(rows[0].publisher1, "Ana");
    assert_eq!(rows[0].publisher2, "Bruno");

    let sheet = "local,data,inicio,fim,publicador1,publicador2\nPlaza,01/12/2026,08:00,09:30,Ana,Bruno\nRiverside,02/12/2026,10:00,11:00,,\n";
    let parsed = cart::parse(sheet).expect("rows");
    let (desired, problems) = cart::desired(&parsed, &locations, &users);
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(desired.len(), 3);
    assert_eq!(desired[2].publisher_id, 0);
    let (start, end) = cart::sheet_months(&parsed).expect("months");
    assert_eq!(start, NaiveDate::from_ymd_opt(2026, 12, 1).unwrap());
    assert_eq!(end, NaiveDate::from_ymd_opt(2026, 12, 31).unwrap());
}

#[test]
fn cart_compare_reports_create_and_delete() {
    let locations = cart_active_locations();
    let users = cart_export_users();
    let sheet = "local,data,inicio,fim,publicador1,publicador2\nPlaza,01/12/2026,08:00,09:30,Ana,Bruno\nRiverside,02/12/2026,10:00,11:00,,\n";
    let parsed = cart::parse(sheet).expect("rows");
    let (desired, problems) = cart::desired(&parsed, &locations, &users);
    assert!(problems.is_empty(), "{problems:?}");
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

fn cleanup_plan_rules() -> CleanupRules {
    CleanupRules {
        eligible_user_ids: vec![1, 2],
        types: vec!["video".into()],
        max_assignments_per_user_per_month: 0,
        disallow_same_date: true,
    }
}

fn cleanup_plan_history() -> Vec<AVAttendant> {
    vec![AVAttendant {
        id: 1,
        kind: "video".into(),
        assignee: Some(1),
        date: "2026-02-01".into(),
        ..Default::default()
    }]
}

fn cleanup_plan_target_rows() -> Vec<AVAttendant> {
    vec![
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
    ]
}

#[test]
fn cleanup_plan_rotates_and_skips_unsafe_rows() {
    let users = vec![sample_user(1, "One"), sample_user(2, "Two")];
    let rules = cleanup_plan_rules();
    let history = cleanup_plan_history();
    let target = cleanup_plan_target_rows();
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
}

#[test]
fn cleanup_plan_rejects_invalid_rules() {
    let users = vec![sample_user(1, "One"), sample_user(2, "Two")];
    let rules = cleanup_plan_rules();
    let history = cleanup_plan_history();
    let target = cleanup_plan_target_rows();
    let month = NaiveDate::from_ymd_opt(2026, 3, 1).unwrap();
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

async fn register_webauthn_test_credential(
    server: &MockServer,
) -> (
    tempfile::TempDir,
    std::path::PathBuf,
    Authenticator,
    hourglass::Credential,
) {
    Mock::given(method("GET"))
        .and(path("/api/v0.2/auth/webauthn/register/begin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "publicKey": {
                "rp": {"id": "hourglass-app.com", "name": "Hourglass"},
                "user": {"id": "dXNlci0x", "name": "user"},
                "challenge": "reg-challenge"
            }
        })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v0.2/auth/webauthn/register/finish"))
        .respond_with(ResponseTemplate::new(201))
        .mount(server)
        .await;
    let dir = tempdir().expect("dir");
    let credentials_path = dir.path().join("webauthn-credentials.json");
    let authenticator = Authenticator::new(&credentials_path, &server.uri()).expect("auth");
    let credential = authenticator
        .register("hourglass-cli")
        .await
        .expect("register");
    (dir, credentials_path, authenticator, credential)
}

#[tokio::test]
async fn authenticator_registers_webauthn_credential_with_valid_attestation() {
    let server = MockServer::start().await;
    let (_dir, credentials_path, _authenticator, credential) =
        register_webauthn_test_credential(&server).await;
    assert_eq!(credential.rp_id, "hourglass-app.com");
    assert_eq!(credential.user_name, "hourglass-cli");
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
}

#[tokio::test]
async fn authenticator_authenticates_webauthn_login_and_updates_counter() {
    let server = MockServer::start().await;
    let (_dir, credentials_path, authenticator, _credential) =
        register_webauthn_test_credential(&server).await;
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

async fn register_token_manager_credentials(
    server: &MockServer,
    credentials_path: &std::path::Path,
) {
    Mock::given(method("GET"))
        .and(path("/api/v0.2/auth/webauthn/register/begin"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "publicKey": {
                "rp": {"id": "hourglass-app.com"},
                "user": {"id": "dXNlci0y"},
                "challenge": "c"
            }
        })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v0.2/auth/webauthn/register/finish"))
        .respond_with(ResponseTemplate::new(200))
        .mount(server)
        .await;
    let authenticator = Authenticator::new(credentials_path, &server.uri()).expect("auth");
    authenticator
        .register("hourglass-cli")
        .await
        .expect("register");
}

#[tokio::test]
async fn token_manager_persists_renewed_tokens_atomically() {
    let server = MockServer::start().await;
    let dir = tempdir().expect("dir");
    let credentials_path = dir.path().join("webauthn-credentials.json");
    let tokens_path = dir.path().join("auth-tokens.json");
    register_token_manager_credentials(&server, &credentials_path).await;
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
}

#[tokio::test]
async fn token_manager_rejects_tokens_for_foreign_origin() {
    let server = MockServer::start().await;
    let dir = tempdir().expect("dir");
    let credentials_path = dir.path().join("webauthn-credentials.json");
    let tokens_path = dir.path().join("auth-tokens.json");
    register_token_manager_credentials(&server, &credentials_path).await;
    let foreign = hourglass::Tokens {
        hg_login: "renewed-login".into(),
        xsrf_token: "renewed-xsrf".into(),
        expires_at: Some(Utc::now() + ChronoDuration::hours(1)),
        origin: Some("https://other.example".into()),
    };
    std::fs::write(&tokens_path, serde_json::to_vec(&foreign).expect("json")).expect("write");
    std::fs::set_permissions(&tokens_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let manager = Arc::new(
        TokenManager::new(credentials_path.to_string_lossy().as_ref(), &server.uri())
            .expect("tm")
            .with_tokens_path(tokens_path.to_string_lossy().as_ref()),
    );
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
