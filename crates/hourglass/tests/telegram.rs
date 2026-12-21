#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration tests assert with panicking helpers"
)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use hourglass::Result;
use hourglass::models::Rejection;
use hourglass::notify::telegram::build_rejection_messages;
use hourglass::notify::{
    TelegramApi, TelegramCallbackQuery, TelegramChat, TelegramMessage, TelegramNotifier,
    TelegramUpdate, TelegramUser,
};
use hourglass::preferences::{PreferenceManager, PreferenceStore, Store};
use serde_json::{Value, json};

#[derive(Debug, Clone)]
struct Call {
    method: String,
    payload: Value,
}

#[derive(Default)]
struct MockApi {
    calls: Mutex<Vec<Call>>,
    next_id: Mutex<i64>,
}

impl MockApi {
    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    fn clear(&self) {
        self.calls.lock().unwrap().clear();
    }

    fn record(&self, method: &str, payload: Value) {
        self.calls.lock().unwrap().push(Call {
            method: method.to_string(),
            payload,
        });
    }
}

#[async_trait]
impl TelegramApi for MockApi {
    async fn send_message(
        &self,
        chat_id: i64,
        text: &str,
        parse_mode: Option<&str>,
        reply_markup: Option<Value>,
    ) -> Result<TelegramMessage> {
        let message_id = {
            let mut id = self.next_id.lock().unwrap();
            *id += 1;
            *id
        };
        let mut payload = json!({"chat_id": chat_id, "text": text});
        if let Some(parse_mode) = parse_mode {
            payload["parse_mode"] = json!(parse_mode);
        }
        if let Some(reply_markup) = reply_markup {
            payload["reply_markup"] = reply_markup;
        }
        self.record("sendMessage", payload);
        Ok(TelegramMessage {
            message_id,
            chat: TelegramChat { id: chat_id },
            ..TelegramMessage::default()
        })
    }

    async fn edit_message_text(
        &self,
        chat_id: i64,
        message_id: i64,
        text: &str,
        parse_mode: Option<&str>,
    ) -> Result<()> {
        self.record(
            "editMessageText",
            json!({"chat_id": chat_id, "message_id": message_id, "text": text, "parse_mode": parse_mode}),
        );
        Ok(())
    }

    async fn edit_message_reply_markup(
        &self,
        chat_id: i64,
        message_id: i64,
        reply_markup: Value,
    ) -> Result<()> {
        self.record(
            "editMessageReplyMarkup",
            json!({"chat_id": chat_id, "message_id": message_id, "reply_markup": reply_markup}),
        );
        Ok(())
    }

    async fn answer_callback_query(
        &self,
        callback_query_id: &str,
        text: Option<&str>,
        show_alert: bool,
    ) -> Result<()> {
        self.record(
            "answerCallbackQuery",
            json!({"callback_query_id": callback_query_id, "text": text, "show_alert": show_alert}),
        );
        Ok(())
    }

    async fn delete_message(&self, chat_id: i64, message_id: i64) -> Result<()> {
        self.record(
            "deleteMessage",
            json!({"chat_id": chat_id, "message_id": message_id}),
        );
        Ok(())
    }

    async fn set_my_commands(
        &self,
        commands: &[(String, String)],
        language_code: Option<&str>,
        chat_id: Option<i64>,
    ) -> Result<()> {
        self.record(
            "setMyCommands",
            json!({"commands": commands, "language_code": language_code, "chat_id": chat_id}),
        );
        Ok(())
    }

    async fn get_updates(
        &self,
        _offset: Option<i64>,
        _timeout_seconds: u32,
    ) -> Result<Vec<TelegramUpdate>> {
        Ok(Vec::new())
    }
}

fn message_update(chat_id: i64, from_id: i64, username: &str, text: &str) -> TelegramUpdate {
    TelegramUpdate {
        update_id: 1,
        message: Some(TelegramMessage {
            message_id: 1,
            from: Some(TelegramUser {
                id: from_id,
                username: username.to_string(),
            }),
            chat: TelegramChat { id: chat_id },
            text: text.to_string(),
        }),
        callback_query: None,
    }
}

fn callback_update(from_id: i64, username: &str, data: &str, message_id: i64) -> TelegramUpdate {
    TelegramUpdate {
        update_id: 2,
        message: None,
        callback_query: Some(TelegramCallbackQuery {
            id: format!("cb-{data}"),
            from: TelegramUser {
                id: from_id,
                username: username.to_string(),
            },
            data: data.to_string(),
            message: Some(TelegramMessage {
                message_id,
                chat: TelegramChat { id: from_id },
                ..TelegramMessage::default()
            }),
        }),
    }
}

async fn setup() -> (Arc<MockApi>, Arc<TelegramNotifier>, Arc<PreferenceManager>) {
    let store = Arc::new(Store::new_sqlite(":memory:").await.expect("store"));
    let pref_store: Arc<dyn PreferenceStore> = store;
    let manager = Arc::new(PreferenceManager::new(pref_store));
    let api = Arc::new(MockApi::default());
    let api_trait: Arc<dyn TelegramApi> = Arc::<MockApi>::clone(&api);
    let notifier = Arc::new(TelegramNotifier::from_api(api_trait, 100, Vec::new()));
    notifier.set_preference_manager(Arc::clone(&manager));
    (api, notifier, manager)
}

#[tokio::test]
async fn telegram_authorization_start_and_admin_commands() {
    let (api, notifier, manager) = setup().await;
    assert!(notifier.is_authorized(100).await);
    assert!(!notifier.is_authorized(200).await);

    notifier
        .process_update(&message_update(200, 200, "guest", "/start"))
        .await;
    let calls = api.calls();
    let text = calls[0].payload["text"].as_str().unwrap();
    assert!(text.contains("Welcome to Hourglass CLI Bot"), "{text}");
    assert!(text.contains("200"), "{text}");
    let store = manager.get(200).await.expect("get");
    assert!(store.is_none());
    let discovered = manager.record_discovered_chat(200, "guest").await;
    discovered.unwrap();
    api.clear();

    notifier
        .process_update(&message_update(100, 100, "admin", "/allow 200"))
        .await;
    let calls = api.calls();
    assert!(calls[0].payload["text"].as_str().unwrap().contains("200"));
    assert!(manager.is_authorized(200).await.expect("authorized"));
    api.clear();

    notifier
        .process_update(&message_update(100, 100, "admin", "/users"))
        .await;
    let texts: Vec<String> = api
        .calls()
        .iter()
        .filter_map(|call| call.payload["text"].as_str().map(ToString::to_string))
        .collect();
    assert!(
        texts
            .iter()
            .any(|text| text.contains("Authorized users: 200")),
        "{texts:?}"
    );
    api.clear();

    notifier
        .process_update(&message_update(200, 200, "guest", "/allow 300"))
        .await;
    assert!(
        api.calls()[0].payload["text"]
            .as_str()
            .unwrap()
            .contains("Only the configured administrator")
    );
    assert!(!manager.is_authorized(300).await.expect("not authorized"));
    api.clear();

    notifier
        .process_update(&message_update(100, 100, "admin", "/allow bad"))
        .await;
    assert!(
        api.calls()[0].payload["text"]
            .as_str()
            .unwrap()
            .contains("Usage: /allow")
    );
}

#[tokio::test]
async fn telegram_callbacks_answer_first_and_update_preferences() {
    let (api, notifier, manager) = setup().await;
    manager
        .set_authorized(200, "user", true)
        .await
        .expect("auth");
    notifier
        .process_update(&message_update(200, 200, "user", "/configure"))
        .await;
    let calls = api.calls();
    let keyboard = &calls[0].payload["reply_markup"]["inline_keyboard"];
    assert_eq!(keyboard.as_array().map(Vec::len), Some(5));
    api.clear();

    notifier
        .process_update(&callback_update(200, "user", "section_Field Ministry", 55))
        .await;
    let calls = api.calls();
    assert_eq!(calls[0].method, "answerCallbackQuery");
    assert_eq!(calls[1].method, "editMessageReplyMarkup");
    assert!(
        calls[1].payload["reply_markup"]
            .to_string()
            .contains("✅ Field")
    );
    assert_eq!(
        manager
            .get(200)
            .await
            .expect("get")
            .expect("pref")
            .sections_list(),
        vec!["Field Ministry".to_string()]
    );
    api.clear();

    notifier
        .process_update(&callback_update(200, "user", "save_config", 55))
        .await;
    let calls = api.calls();
    assert_eq!(calls[0].method, "answerCallbackQuery");
    assert_eq!(calls[1].method, "editMessageText");
    assert_eq!(calls[1].payload["text"], "Preferences saved!");
    api.clear();

    notifier
        .process_update(&callback_update(200, "user", "cancel_config", 55))
        .await;
    let calls = api.calls();
    assert_eq!(calls[0].method, "answerCallbackQuery");
    assert_eq!(calls[1].method, "editMessageText");
    assert_eq!(calls[1].payload["text"], "❌ Configuration cancelled.");

    api.clear();
    notifier
        .process_update(&callback_update(300, "guest", "save_config", 56))
        .await;
    let calls = api.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "answerCallbackQuery");
    assert_eq!(calls[0].payload["show_alert"], true);
    assert_eq!(
        calls[0].payload["text"],
        "You are not authorized to use this command. Contact the administrator."
    );
}

#[tokio::test]
async fn telegram_language_selection_updates_preference_and_commands() {
    let (api, notifier, manager) = setup().await;
    manager
        .set_authorized(200, "user", true)
        .await
        .expect("auth");
    notifier
        .process_update(&callback_update(200, "user", "lang_pt-BR", 77))
        .await;
    let calls = api.calls();
    let methods: Vec<&str> = calls.iter().map(|call| call.method.as_str()).collect();
    assert_eq!(
        methods,
        vec!["answerCallbackQuery", "editMessageText", "setMyCommands"]
    );
    assert_eq!(manager.get_language(200).await, "pt-BR");
    assert_eq!(calls[1].payload["text"], "✅ Idioma alterado com sucesso!");
    assert_eq!(calls[1].payload["chat_id"], 200);
    assert_eq!(calls[2].payload["chat_id"], 200);
    api.clear();

    notifier
        .process_update(&callback_update(200, "user", "lang_xx", 77))
        .await;
    let calls = api.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "answerCallbackQuery");
    assert_eq!(
        calls[0].payload["text"],
        "Essa seleção de idioma não é mais válida."
    );
}

#[tokio::test]
async fn telegram_messages_escape_html_and_split_large_snapshots() {
    let (api, notifier, manager) = setup().await;
    manager
        .set_authorized(200, "user", true)
        .await
        .expect("auth");
    let rejection = Rejection {
        section: "Mechanical Parts".into(),
        who: "<Ana&>".into(),
        what: "Video".into(),
        when: "2026-12-01".into(),
        timestamp: chrono::Utc::now(),
    };
    notifier
        .send_no_rejections_message(200, "ok")
        .await
        .expect("send");
    notifier
        .process_update(&message_update(200, 200, "user", "/stats"))
        .await;
    let calls = api.calls();
    let stats = calls
        .iter()
        .rev()
        .find_map(|call| call.payload["text"].as_str())
        .expect("stats text");
    assert!(stats.contains("<b>Total checks:</b> 1"), "{stats}");
    assert!(
        notifier
            .send_no_rejections_message(300, "no")
            .await
            .is_err()
    );
    api.clear();

    notifier
        .send_rejections_notification(200, std::slice::from_ref(&rejection))
        .await
        .expect("rejections");
    let calls = api.calls();
    let text = calls[0].payload["text"].as_str().unwrap();
    assert!(text.contains("&lt;Ana&amp;&gt;"), "{text}");
    assert!(text.contains("12/01/2026"), "{text}");
    assert_eq!(calls[0].payload["parse_mode"], "HTML");

    let mut many = Vec::new();
    for index in 0..60 {
        many.push(Rejection {
            section: "Mechanical Parts".into(),
            who: format!("Person {index}"),
            what: "Audio/Video & Indicators".into(),
            when: "2026-12-01".into(),
            timestamp: chrono::Utc::now(),
        });
    }
    let messages = build_rejection_messages("en", &many);
    assert!(messages.len() > 1);
    assert!(messages.iter().all(|message| message.len() <= 4096));
    assert!(messages[0].contains("Person 0"));
    assert!(messages.last().unwrap().contains("Person 59"));
    let pt = build_rejection_messages("pt-BR", &many[..1]);
    assert!(pt[0].contains("01/12/2026"));
    assert!(pt[0].contains("Partes Mecânicas"));
}

#[tokio::test]
async fn telegram_rate_limiter_and_check_now_spawn() {
    let (api, notifier, manager) = setup().await;
    manager
        .set_authorized(200, "user", true)
        .await
        .expect("auth");
    for _ in 0..30 {
        notifier
            .process_update(&message_update(200, 200, "user", "/help"))
            .await;
    }
    assert_eq!(api.calls().len(), 30);
    notifier
        .process_update(&message_update(200, 200, "user", "/help"))
        .await;
    let last = api.calls().last().cloned().expect("last call");
    assert!(
        last.payload["text"]
            .as_str()
            .unwrap()
            .contains("Rate limit exceeded")
    );
    api.clear();

    let seen = Arc::new(Mutex::new(Vec::<i64>::new()));
    let seen_clone = Arc::clone(&seen);
    notifier.set_check_now_callback(Arc::new(move |chat_id| {
        let seen = Arc::clone(&seen_clone);
        Box::pin(async move {
            seen.lock().unwrap().push(chat_id);
            Ok(())
        })
    }));
    notifier
        .process_update(&message_update(100, 100, "admin", "/checknow"))
        .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if !seen.lock().unwrap().is_empty()
            && api
                .calls()
                .iter()
                .any(|call| call.method == "deleteMessage")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() <= deadline,
            "manual check did not finish: {:?}",
            api.calls()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(seen.lock().unwrap().as_slice(), &[100]);
    let calls = api.calls();
    assert!(calls.iter().any(|call| {
        call.method == "sendMessage"
            && call.payload["text"]
                .as_str()
                .unwrap()
                .contains("Immediate check requested")
    }));
    assert!(calls.iter().any(|call| call.method == "deleteMessage"));
}
