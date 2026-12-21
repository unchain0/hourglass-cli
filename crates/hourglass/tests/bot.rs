#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::unwrap_in_result,
    reason = "integration tests assert with panicking helpers"
)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{Local, NaiveDate, Utc};
use hourglass::bot::{BotRunner, ManualCheckService};
use hourglass::config::Config;
use hourglass::hg::analyzer::SectionAnalyzer;
use hourglass::models::{JobResult, Rejection};
use hourglass::notify::TelegramNotifier;
use hourglass::notify::telegram::CheckNowCallback;
use hourglass::preferences::{PreferenceManager, PreferenceStore, Store};
use hourglass::telemetry::{TelemetryClient, TelemetryConfig};
use hourglass::{Error, Result};
use serde_json::json;
use tokio_util::sync::CancellationToken;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

struct MockAnalyzer {
    results: HashMap<String, Vec<Rejection>>,
    error_sections: Vec<String>,
    result_error_sections: Vec<String>,
    calls: Mutex<Vec<String>>,
}

#[async_trait]
impl SectionAnalyzer for MockAnalyzer {
    async fn analyze_section(&self, section: &str) -> Result<JobResult> {
        self.calls.lock().unwrap().push(section.to_string());
        if self.error_sections.iter().any(|item| item == section) {
            return Err(Error::Message("analyzer failed".into()));
        }
        if self
            .result_error_sections
            .iter()
            .any(|item| item == section)
        {
            return Ok(JobResult {
                section: section.to_string(),
                total: 0,
                rejections: Vec::new(),
                duration: Duration::from_millis(1),
                error: Some("section result failed".into()),
            });
        }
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

#[async_trait]
impl hourglass::bot::runner::BotNotifier for MockNotifier {
    async fn start_bot(&self, _pref_manager: Arc<PreferenceManager>) -> Result<CancellationToken> {
        *self.started.lock().unwrap() = true;
        Ok(CancellationToken::new())
    }

    async fn run_loop(&self, _cancel: CancellationToken) {}

    fn stop_bot(&self) -> Result<()> {
        *self.stopped.lock().unwrap() = true;
        Ok(())
    }

    fn set_check_now_callback(&self, callback: CheckNowCallback) {
        *self.callback.lock().unwrap() = Some(callback);
    }

    async fn send_no_rejections_message(&self, _chat_id: i64, _message: &str) -> Result<()> {
        Ok(())
    }

    async fn send_rejections_notification(
        &self,
        chat_id: i64,
        rejections: &[Rejection],
    ) -> Result<()> {
        self.sent
            .lock()
            .unwrap()
            .push((chat_id, rejections.to_vec()));
        Ok(())
    }
}

struct MockNotifier {
    sent: Mutex<Vec<(i64, Vec<Rejection>)>>,
    started: Mutex<bool>,
    stopped: Mutex<bool>,
    callback: Mutex<Option<CheckNowCallback>>,
}

impl MockNotifier {
    fn new() -> Self {
        Self {
            sent: Mutex::new(Vec::new()),
            started: Mutex::new(false),
            stopped: Mutex::new(false),
            callback: Mutex::new(None),
        }
    }
}

fn rejection(section: &str, when: &str) -> Rejection {
    Rejection {
        section: section.to_string(),
        who: "Ana".into(),
        what: "Video".into(),
        when: when.to_string(),
        timestamp: Utc::now(),
    }
}

#[tokio::test]
async fn manual_check_handles_empty_sections_no_rejections_and_errors() {
    let store = Arc::new(Store::new_sqlite(":memory:").await.expect("store"));
    let pref_store: Arc<dyn PreferenceStore> = store;
    let manager = Arc::new(PreferenceManager::new(pref_store));
    manager.get_or_create(1, "user").await.expect("pref");
    let telemetry = Arc::new(TelemetryClient::new(TelemetryConfig::default()));
    let analyzer = Arc::new(MockAnalyzer {
        results: HashMap::new(),
        error_sections: Vec::new(),
        result_error_sections: Vec::new(),
        calls: Mutex::new(Vec::new()),
    });
    let no_messages = Arc::new(Mutex::new(Vec::new()));
    let rejected = Arc::new(Mutex::new(Vec::new()));
    let no_messages_clone = Arc::clone(&no_messages);
    let rejected_clone = Arc::clone(&rejected);
    let analyzer_trait: Arc<dyn hourglass::hg::SectionAnalyzer> =
        Arc::<MockAnalyzer>::clone(&analyzer);
    let service = ManualCheckService::new(
        analyzer_trait,
        Arc::clone(&telemetry),
        Arc::clone(&manager),
        Arc::new(move |chat_id, message| {
            let no_messages = Arc::clone(&no_messages_clone);
            Box::pin(async move {
                no_messages.lock().unwrap().push((chat_id, message));
                Ok(())
            })
        }),
        Arc::new(move |chat_id, rejections| {
            let rejected = Arc::clone(&rejected_clone);
            Box::pin(async move {
                rejected.lock().unwrap().push((chat_id, rejections));
                Ok(())
            })
        }),
    );
    let cancel = CancellationToken::new();
    service.run(&cancel, 1).await.expect("no sections");
    assert_eq!(
        no_messages.lock().unwrap()[0].1,
        "No sections selected. You will not receive notifications."
    );
    manager
        .update_sections(1, &["Mechanical Parts".into(), "Field Ministry".into()])
        .await
        .expect("sections");
    service.run(&cancel, 1).await.expect("no rejections");
    assert_eq!(
        no_messages.lock().unwrap()[1].1,
        "✅ No rejections found in configured sections."
    );
    assert_eq!(
        analyzer.calls.lock().unwrap().as_slice(),
        &["Mechanical Parts", "Field Ministry"]
    );

    let missing = service.run(&cancel, 99).await.expect_err("missing prefs");
    assert!(missing.to_string().contains("user preferences not found"));
    service.run(&CancellationToken::new(), 1).await.unwrap();
}

#[tokio::test]
async fn manual_check_skips_section_failures_and_sorts_rejections() {
    let store = Arc::new(Store::new_sqlite(":memory:").await.expect("store"));
    let pref_store: Arc<dyn PreferenceStore> = store;
    let manager = Arc::new(PreferenceManager::new(pref_store));
    manager.get_or_create(1, "user").await.expect("pref");
    manager
        .update_sections(
            1,
            &[
                "Mechanical Parts".into(),
                "Field Ministry".into(),
                "Public Witnessing".into(),
                "Midweek Meeting".into(),
            ],
        )
        .await
        .expect("sections");
    let now = Local::now().date_naive();
    let past_a = (now - chrono::Duration::days(2))
        .format("%Y-%m-%d")
        .to_string();
    let past_b = (now - chrono::Duration::days(5))
        .format("%Y-%m-%d")
        .to_string();
    let future_a = (now + chrono::Duration::days(2))
        .format("%Y-%m-%d")
        .to_string();
    let future_b = (now + chrono::Duration::days(5))
        .format("%Y-%m-%d")
        .to_string();
    let analyzer = Arc::new(MockAnalyzer {
        results: HashMap::from([
            (
                "Mechanical Parts".to_string(),
                vec![
                    rejection("Mechanical Parts", &future_b),
                    rejection("Mechanical Parts", &past_b),
                ],
            ),
            (
                "Public Witnessing".to_string(),
                vec![
                    rejection("Public Witnessing", &future_a),
                    rejection("Public Witnessing", &past_a),
                ],
            ),
        ]),
        error_sections: vec!["Field Ministry".into()],
        result_error_sections: vec!["Midweek Meeting".into()],
        calls: Mutex::new(Vec::new()),
    });
    let delivered = Arc::new(Mutex::new(Vec::new()));
    let delivered_clone = Arc::clone(&delivered);
    let telemetry = Arc::new(TelemetryClient::new(TelemetryConfig::default()));
    let analyzer_trait: Arc<dyn hourglass::hg::SectionAnalyzer> =
        Arc::<MockAnalyzer>::clone(&analyzer);
    let service = ManualCheckService::new(
        analyzer_trait,
        telemetry,
        manager,
        Arc::new(|_, _| Box::pin(async { Ok(()) })),
        Arc::new(move |chat_id, rejections| {
            let delivered = Arc::clone(&delivered_clone);
            Box::pin(async move {
                delivered.lock().unwrap().push((chat_id, rejections));
                Ok(())
            })
        }),
    );
    service
        .run(&CancellationToken::new(), 1)
        .await
        .expect("manual check");
    let delivered = delivered.lock().unwrap();
    assert_eq!(delivered.len(), 1);
    let dates: Vec<&str> = delivered[0].1.iter().map(|row| row.when.as_str()).collect();
    assert_eq!(
        dates,
        vec![
            past_a.as_str(),
            past_b.as_str(),
            future_a.as_str(),
            future_b.as_str()
        ]
    );
    drop(delivered);
    assert_eq!(analyzer.calls.lock().unwrap().len(), 4);
    let _ = NaiveDate::from_ymd_opt(2026, 1, 1);
}

#[tokio::test]
async fn bot_runner_requires_store_before_fanout_and_filters_recipients() {
    let store = Arc::new(Store::new_sqlite(":memory:").await.expect("store"));
    let pref_store: Arc<dyn PreferenceStore> = store;
    let manager = PreferenceManager::new(Arc::clone(&pref_store));
    let mut pref1 = manager.get_or_create(1, "one").await.expect("pref1");
    pref1.authorized = true;
    pref1.set_sections(&["Mechanical Parts".to_string()]);
    pref_store.save(&mut pref1).await.expect("save1");
    let mut pref2 = manager.get_or_create(2, "two").await.expect("pref2");
    pref2.authorized = true;
    pref2.enabled = false;
    pref_store.save(&mut pref2).await.expect("save2");
    let mut pref3 = manager.get_or_create(3, "three").await.expect("pref3");
    pref3.authorized = false;
    pref3.set_sections(&["Field Ministry".to_string()]);
    pref_store.save(&mut pref3).await.expect("save3");

    let telemetry = Arc::new(TelemetryClient::new(TelemetryConfig::default()));
    let analyzer = Arc::new(MockAnalyzer {
        results: HashMap::new(),
        error_sections: Vec::new(),
        result_error_sections: Vec::new(),
        calls: Mutex::new(Vec::new()),
    });
    let notifier = Arc::new(MockNotifier::new());
    let notifier_trait: Arc<dyn hourglass::bot::runner::BotNotifier> =
        Arc::<MockNotifier>::clone(&notifier);
    let config = Config {
        telegram_whitelist: "1".into(),
        ..Config::default()
    };
    let runner = Arc::new(
        BotRunner::new(config, telemetry, analyzer)
            .with_preference_store(pref_store)
            .with_notifier(notifier_trait),
    );
    let rejections = vec![
        rejection("Mechanical Parts", "2026-12-01"),
        rejection("Field Ministry", "2026-12-02"),
    ];
    runner.send_rejections(&rejections).await.expect("fanout");
    {
        let sent = notifier.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, 1);
        assert_eq!(sent[0].1.len(), 1);
        assert_eq!(sent[0].1[0].section, "Mechanical Parts");
    };

    let no_store = Arc::new(BotRunner::new(
        Config::default(),
        Arc::new(TelemetryClient::new(TelemetryConfig::default())),
        Arc::new(MockAnalyzer {
            results: HashMap::new(),
            error_sections: Vec::new(),
            result_error_sections: Vec::new(),
            calls: Mutex::new(Vec::new()),
        }),
    ));
    let err = no_store
        .send_rejections(&rejections)
        .await
        .expect_err("store required");
    assert!(err.to_string().contains("preference store not configured"));
    no_store.send_rejections(&[]).await.unwrap();
}

#[tokio::test]
async fn bot_runner_run_starts_and_stops_notifier() {
    let store = Arc::new(Store::new_sqlite(":memory:").await.expect("store"));
    let pref_store: Arc<dyn PreferenceStore> = store;
    let telemetry = Arc::new(TelemetryClient::new(TelemetryConfig::default()));
    let analyzer = Arc::new(MockAnalyzer {
        results: HashMap::new(),
        error_sections: Vec::new(),
        result_error_sections: Vec::new(),
        calls: Mutex::new(Vec::new()),
    });
    let notifier = Arc::new(MockNotifier::new());
    let notifier_trait: Arc<dyn hourglass::bot::runner::BotNotifier> =
        Arc::<MockNotifier>::clone(&notifier);
    let config = Config {
        telegram_whitelist: "1".into(),
        ..Config::default()
    };
    let runner = Arc::new(
        BotRunner::new(config, telemetry, analyzer)
            .with_preference_store(pref_store)
            .with_notifier(notifier_trait),
    );
    let cancel = CancellationToken::new();
    let runner_clone = Arc::clone(&runner);
    let cancel_clone = cancel.clone();
    let handle = tokio::spawn(async move { runner_clone.run(&cancel_clone).await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(*notifier.started.lock().unwrap());
    cancel.cancel();
    let result = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("timeout")
        .expect("join");
    result.unwrap();
    assert!(*notifier.stopped.lock().unwrap());
    assert!(notifier.callback.lock().unwrap().is_some());
}

#[tokio::test]
async fn telegram_notifier_constructs_http_api_and_rejects_bad_inputs() {
    assert!(TelegramNotifier::new("", 1, Vec::new()).is_err());
    assert!(TelegramNotifier::new("token", 0, Vec::new()).is_err());
    let notifier = TelegramNotifier::new("token", 1, vec![1]).expect("notifier");
    assert!(notifier.is_configured());
    // Exercise the HTTP long-poll/send path against a local Bot API mock.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/bottoken/sendMessage"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ok": true,
            "result": {"message_id": 10, "chat": {"id": 1}}
        })))
        .mount(&server)
        .await;
    let api =
        hourglass::notify::HttpTelegramApi::with_server_url("token", &server.uri()).expect("api");
    let notifier = TelegramNotifier::from_api(Arc::new(api), 1, vec![]);
    notifier
        .send_no_rejections_message(1, "hello")
        .await
        .expect("send");
    let requests = server.received_requests().await.expect("requests");
    assert_eq!(requests.len(), 1);
    let body: serde_json::Value = serde_json::from_slice(&requests[0].body).expect("body");
    assert_eq!(body["chat_id"], 1);
    assert_eq!(body["text"], "hello");
    assert_eq!(body["parse_mode"], "HTML");
}
