use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Local;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::i18n::{SUPPORTED_LOCALES, format_date, localize};
use crate::models::{ALL_SECTIONS, Rejection};
use crate::notify::escape_html;
use crate::notify::telegram_api::{
    HttpTelegramApi, TelegramApi, TelegramCallbackQuery, TelegramMessage, TelegramUpdate,
};
use crate::preferences::{PreferenceManager, UserPreference};
use crate::{Error, Result};

const TELEGRAM_MESSAGE_LIMIT: usize = 4096;

pub type CheckNowCallback =
    Arc<dyn Fn(i64) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> + Send + Sync>;

#[derive(Default)]
struct RateLimiter {
    attempts: Mutex<HashMap<i64, Vec<Instant>>>,
}

impl RateLimiter {
    fn allow(&self, chat_id: i64) -> bool {
        let Ok(mut attempts) = self.attempts.lock() else {
            return true;
        };
        let now = Instant::now();
        let cutoff = now.checked_sub(Duration::from_secs(60));
        let entries = attempts.entry(chat_id).or_default();
        entries.retain(|instant| cutoff.is_none_or(|cutoff| *instant > cutoff));
        if entries.len() >= 30 {
            return false;
        }
        entries.push(now);
        true
    }
}

struct BotStats {
    total_checks: i64,
    last_reset_date: String,
    rejections_today: i64,
}

impl BotStats {
    fn new() -> Self {
        Self {
            total_checks: 0,
            last_reset_date: Local::now().format("%Y-%m-%d").to_string(),
            rejections_today: 0,
        }
    }

    fn record_check(&mut self, rejections_found: usize) {
        let today = Local::now().format("%Y-%m-%d").to_string();
        if self.last_reset_date != today {
            self.last_reset_date = today;
            self.rejections_today = 0;
        }
        self.total_checks += 1;
        if rejections_found > 0 {
            self.rejections_today += i64::try_from(rejections_found).unwrap_or(i64::MAX);
        }
    }

    const fn snapshot(&self) -> (i64, i64) {
        (self.total_checks, self.rejections_today)
    }
}

/// Telegram bot notifier with interactive preference handlers.
pub struct TelegramNotifier {
    api: Arc<dyn TelegramApi>,
    chat_id: i64,
    admin_id: i64,
    whitelist: Vec<i64>,
    pref_manager: Mutex<Option<Arc<PreferenceManager>>>,
    cancel: Mutex<Option<CancellationToken>>,
    check_now_callback: Mutex<Option<CheckNowCallback>>,
    rate_limiter: RateLimiter,
    stats: Arc<Mutex<BotStats>>,
}

fn telegram_language_code(locale: &str) -> &str {
    if let Some(index) = locale.find(['-', '_']) {
        if index > 0 {
            return &locale[..index];
        }
    }
    locale
}

fn build_bot_commands(lang: &str) -> Vec<(String, String)> {
    let entries = [
        ("start", "cmd_start"),
        ("configure", "cmd_configure"),
        ("status", "cmd_status"),
        ("stats", "cmd_stats"),
        ("whoami", "cmd_whoami"),
        ("language", "cmd_language"),
        ("help", "cmd_help"),
        ("checknow", "cmd_checknow"),
        ("allow", "cmd_allow"),
        ("deny", "cmd_deny"),
        ("users", "cmd_users"),
    ];
    entries
        .iter()
        .map(|(command, key)| ((*command).to_string(), localize(lang, key, None)))
        .collect()
}

fn build_config_keyboard(pref: &UserPreference, lang: &str) -> Value {
    let selected = pref.sections_list();
    let mut rows: Vec<Value> = Vec::new();
    for section in ALL_SECTIONS {
        let translated = translate_section_name(lang, section);
        let label = if selected.iter().any(|item| item == section) {
            format!("✅ {translated}")
        } else {
            format!("❌ {translated}")
        };
        rows.push(json!([{
            "text": label,
            "callback_data": format!("section_{section}"),
        }]));
    }
    rows.push(json!([
        {"text": format!("💾 {}", localize(lang, "btn_save", None)), "callback_data": "save_config"},
        {"text": format!("🚫 {}", localize(lang, "btn_cancel", None)), "callback_data": "cancel_config"},
    ]));
    json!({"inline_keyboard": rows})
}

#[must_use]
pub fn translate_section_name(lang: &str, section_name: &str) -> String {
    let key = match section_name {
        "Partes Mecânicas" | "Mechanical Parts" => "section_partes_mecanicas",
        "Campo" | "Field Ministry" => "section_campo",
        "Testemunho Público" | "Public Witnessing" => "section_testemunho_publico",
        "Reunião Meio de Semana" | "Midweek Meeting" => "section_reuniao_meio_semana",
        _ => return section_name.to_string(),
    };
    localize(lang, key, None)
}

fn translate_assignment_type(lang: &str, assignment_type: &str) -> String {
    let key = match assignment_type {
        "Audio/Video & Indicators" => "assignment_audio_video_indicators",
        "Video" => "assignment_video",
        "Console" => "assignment_console",
        "Microphone" => "assignment_microphone",
        "Attendant" => "assignment_attendant",
        "Public Witnessing" => "assignment_public_witnessing",
        "Field Ministry Meeting" => "assignment_field_ministry_meeting",
        "Bible Reading" => "assignment_bible_reading",
        "Speaker/Chairman" => "assignment_speaker_chairman",
        "Student" => "assignment_student",
        "Assistant" => "assignment_assistant",
        "Special Assignment" => "assignment_special_assignment",
        "Other Assignment" => "assignment_other_assignment",
        _ => return assignment_type.to_string(),
    };
    localize(lang, key, None)
}

#[must_use]
pub fn build_rejection_messages(lang: &str, rejections: &[Rejection]) -> Vec<String> {
    let mut messages = Vec::new();
    let mut current: Vec<Value> = Vec::new();
    for (index, rejection) in rejections.iter().enumerate() {
        let row = json!({
            "Number": index + 1,
            "Who": escape_html(&rejection.who),
            "Section": escape_html(&translate_section_name(lang, &rejection.section)),
            "What": escape_html(&translate_assignment_type(lang, &rejection.what)),
            "When": escape_html(&format_date(&rejection.when, lang)),
        });
        let mut candidate = current.clone();
        candidate.push(row.clone());
        let message = localize(
            lang,
            "rejections_detected",
            Some(&json!({
                "Count": rejections.len(),
                "Rejections": candidate,
            })),
        );
        if message.len() > TELEGRAM_MESSAGE_LIMIT && !current.is_empty() {
            messages.push(localize(
                lang,
                "rejections_detected",
                Some(&json!({
                    "Count": rejections.len(),
                    "Rejections": current,
                })),
            ));
            current = vec![row];
        } else {
            current = candidate;
        }
    }
    if !current.is_empty() {
        messages.push(localize(
            lang,
            "rejections_detected",
            Some(&json!({
                "Count": rejections.len(),
                "Rejections": current,
            })),
        ));
    }
    messages
}

impl TelegramNotifier {
    pub fn new(token: &str, chat_id: i64, whitelist: Vec<i64>) -> Result<Self> {
        if token.is_empty() {
            return Err(Error::Message("telegram bot token is required".into()));
        }
        if chat_id == 0 {
            return Err(Error::Message("telegram chat ID is required".into()));
        }
        let api = HttpTelegramApi::new(token)
            .map_err(|err| Error::Message(format!("failed to create telegram bot: {err}")))?;
        Ok(Self::from_api(Arc::new(api), chat_id, whitelist))
    }

    #[must_use]
    pub fn from_api(api: Arc<dyn TelegramApi>, chat_id: i64, whitelist: Vec<i64>) -> Self {
        Self {
            api,
            chat_id,
            admin_id: chat_id,
            whitelist,
            pref_manager: Mutex::new(None),
            cancel: Mutex::new(None),
            check_now_callback: Mutex::new(None),
            rate_limiter: RateLimiter::default(),
            stats: Arc::new(Mutex::new(BotStats::new())),
        }
    }

    fn pref_manager(&self) -> Option<Arc<PreferenceManager>> {
        let guard = self.pref_manager.lock().ok()?;
        guard.clone()
    }

    const fn is_admin(&self, chat_id: i64) -> bool {
        chat_id == self.admin_id
    }

    const fn is_admin_update(&self, message: &TelegramMessage) -> bool {
        if let Some(from) = &message.from {
            if from.id != 0 {
                return self.is_admin(from.id);
            }
        }
        self.is_admin(message.chat.id)
    }

    pub async fn is_authorized(&self, chat_id: i64) -> bool {
        if self.admin_id == 0 && self.whitelist.is_empty() {
            return true;
        }
        if chat_id == self.admin_id || self.whitelist.contains(&chat_id) {
            return true;
        }
        if let Some(manager) = self.pref_manager() {
            return manager.is_authorized(chat_id).await.unwrap_or(false);
        }
        if self.whitelist.is_empty() {
            return true;
        }
        self.whitelist.contains(&chat_id)
    }

    pub fn set_check_now_callback(&self, callback: CheckNowCallback) {
        if let Ok(mut guard) = self.check_now_callback.lock() {
            *guard = Some(callback);
        }
    }

    async fn get_user_language(&self, chat_id: i64) -> String {
        let Some(manager) = self.pref_manager() else {
            return "en".into();
        };
        manager.get_language(chat_id).await
    }

    async fn send_html(
        &self,
        chat_id: i64,
        text: &str,
        reply_markup: Option<Value>,
    ) -> Result<TelegramMessage> {
        self.api
            .send_message(chat_id, text, Some("HTML"), reply_markup)
            .await
    }

    async fn send_html_ignore(&self, chat_id: i64, text: &str, reply_markup: Option<Value>) {
        let _ = self.send_html(chat_id, text, reply_markup).await;
    }

    pub async fn send_no_rejections_message(&self, chat_id: i64, message: &str) -> Result<()> {
        if !self.is_authorized(chat_id).await {
            return Err(Error::Message(format!("unauthorized chat ID: {chat_id}")));
        }
        self.api
            .send_message(chat_id, message, Some("HTML"), None)
            .await
            .map_err(|err| Error::Message(format!("failed to send telegram message: {err}")))?;
        if let Ok(mut stats) = self.stats.lock() {
            stats.record_check(0);
        }
        Ok(())
    }

    pub async fn send_rejections_notification(
        &self,
        chat_id: i64,
        rejections: &[Rejection],
    ) -> Result<()> {
        if rejections.is_empty() {
            return Ok(());
        }
        if !self.is_authorized(chat_id).await {
            return Err(Error::Message(format!("unauthorized chat ID: {chat_id}")));
        }
        let lang = self.get_user_language(chat_id).await;
        for message in build_rejection_messages(&lang, rejections) {
            self.api
                .send_message(chat_id, &message, Some("HTML"), None)
                .await
                .map_err(|err| Error::Message(format!("failed to send telegram message: {err}")))?;
        }
        if let Ok(mut stats) = self.stats.lock() {
            stats.record_check(rejections.len());
        }
        Ok(())
    }

    #[must_use]
    pub const fn is_configured(&self) -> bool {
        self.chat_id != 0
    }

    /// Installs the preference manager without starting the polling loop.
    pub fn set_preference_manager(&self, pref_manager: Arc<PreferenceManager>) {
        if let Ok(mut guard) = self.pref_manager.lock() {
            *guard = Some(pref_manager);
        }
    }

    pub async fn register_commands(&self) -> Result<()> {
        for lang in SUPPORTED_LOCALES {
            let commands = build_bot_commands(lang);
            let _ = self
                .api
                .set_my_commands(&commands, Some(telegram_language_code(lang)), None)
                .await;
        }
        let commands = build_bot_commands("en");
        self.api
            .set_my_commands(&commands, None, None)
            .await
            .map_err(|err| Error::Message(format!("failed to set default bot commands: {err}")))?;
        Ok(())
    }

    pub async fn start_bot(
        &self,
        pref_manager: Arc<PreferenceManager>,
    ) -> Result<CancellationToken> {
        self.set_preference_manager(pref_manager);
        self.register_commands()
            .await
            .map_err(|err| Error::Message(format!("failed to register bot commands: {err}")))?;
        let token = CancellationToken::new();
        if let Ok(mut guard) = self.cancel.lock() {
            *guard = Some(token.clone());
        }
        Ok(token)
    }

    pub fn stop_bot(&self) -> Result<()> {
        if let Ok(mut guard) = self.cancel.lock() {
            if let Some(token) = guard.take() {
                token.cancel();
            }
        }
        Ok(())
    }

    #[expect(
        clippy::integer_division_remainder_used,
        reason = "tokio::select! expansion performs integer division"
    )]
    pub async fn polling_loop(&self, cancel: CancellationToken) {
        let mut offset: Option<i64> = None;
        loop {
            let updates = tokio::select! {
                () = cancel.cancelled() => break,
                result = self.api.get_updates(offset, 30) => result,
            };
            match updates {
                Ok(updates) => {
                    for update in updates {
                        offset = Some(update.update_id + 1);
                        self.dispatch(&update).await;
                    }
                }
                Err(err) => {
                    if cancel.is_cancelled() {
                        break;
                    }
                    tracing::warn!(error = %err, "telegram polling failed");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }

    /// Processes one update through the command and callback handlers.
    pub async fn process_update(&self, update: &TelegramUpdate) {
        self.dispatch(update).await;
    }

    async fn dispatch(&self, update: &TelegramUpdate) {
        if let Some(message) = &update.message {
            let text = message.text.as_str();
            if text == "/start" {
                self.handle_start(message).await;
            } else if text == "/configure" {
                self.handle_config(message).await;
            } else if text == "/status" {
                self.handle_status(message).await;
            } else if text == "/stats" {
                self.handle_stats(message).await;
            } else if text == "/whoami" {
                self.handle_whoami(message).await;
            } else if text == "/language" {
                self.handle_language(message).await;
            } else if text == "/help" || text.starts_with("/help@") {
                self.handle_help(message).await;
            } else if text == "/checknow" {
                self.handle_check_now(message).await;
            } else if text.starts_with("/allow") {
                self.handle_authorization_change(message, true).await;
            } else if text.starts_with("/deny") {
                self.handle_authorization_change(message, false).await;
            } else if text == "/users" {
                self.handle_users(message).await;
            }
        }
        if let Some(callback) = &update.callback_query {
            let data = callback.data.as_str();
            if data.starts_with("section_") {
                self.handle_section_toggle(callback).await;
            } else if data == "save_config" {
                self.handle_save(callback).await;
            } else if data == "cancel_config" {
                self.handle_cancel(callback).await;
            } else if data.starts_with("lang_") {
                self.handle_language_select(callback).await;
            }
        }
    }

    async fn check_rate_limit(&self, chat_id: i64) -> bool {
        if self.rate_limiter.allow(chat_id) {
            return true;
        }
        let lang = self.get_user_language(chat_id).await;
        self.send_html_ignore(chat_id, &localize(&lang, "rate_limit_exceeded", None), None)
            .await;
        false
    }

    async fn handle_start(&self, message: &TelegramMessage) {
        let chat_id = message.chat.id;
        if !self.check_rate_limit(chat_id).await {
            return;
        }
        let username = message
            .from
            .as_ref()
            .map(|from| from.username.clone())
            .unwrap_or_default();
        if let Some(manager) = self.pref_manager() {
            let _ = manager.record_discovered_chat(chat_id, &username).await;
        }
        let lang = self.get_user_language(chat_id).await;
        if !self.is_authorized(chat_id).await {
            let text = localize(
                &lang,
                "welcome_unauthorized",
                Some(&json!({"ChatID": chat_id.to_string()})),
            );
            self.send_html_ignore(chat_id, &text, None).await;
            return;
        }
        if let Some(manager) = self.pref_manager() {
            let _ = manager.get_or_create(chat_id, &username).await;
        }
        self.send_html_ignore(chat_id, &localize(&lang, "welcome", None), None)
            .await;
    }

    fn parse_chat_id_argument(text: &str) -> Option<i64> {
        let parts: Vec<&str> = text.split_whitespace().collect();
        if parts.len() != 2 {
            return None;
        }
        parts[1].parse::<i64>().ok().filter(|id| *id > 0)
    }

    async fn handle_authorization_change(&self, message: &TelegramMessage, authorized: bool) {
        let chat_id = message.chat.id;
        let lang = self.get_user_language(chat_id).await;
        if !self.is_admin_update(message) {
            self.send_html_ignore(chat_id, &localize(&lang, "admin_only", None), None)
                .await;
            return;
        }
        let Some(target_id) = Self::parse_chat_id_argument(&message.text) else {
            self.send_html_ignore(chat_id, &localize(&lang, "invalid_user_id", None), None)
                .await;
            return;
        };
        let Some(manager) = self.pref_manager() else {
            self.send_html_ignore(chat_id, &localize(&lang, "invalid_user_id", None), None)
                .await;
            return;
        };
        if target_id == self.admin_id {
            self.send_html_ignore(
                chat_id,
                &localize(&lang, "admin_always_authorized", None),
                None,
            )
            .await;
            return;
        }
        if manager
            .set_authorized(target_id, "", authorized)
            .await
            .is_err()
        {
            self.send_html_ignore(
                chat_id,
                &localize(&lang, "user_management_error", None),
                None,
            )
            .await;
            return;
        }
        let key = if authorized {
            "user_allowed"
        } else {
            "user_denied"
        };
        let text = localize(&lang, key, Some(&json!({"ChatID": target_id.to_string()})));
        self.send_html_ignore(chat_id, &text, None).await;
    }

    async fn handle_users(&self, message: &TelegramMessage) {
        let chat_id = message.chat.id;
        let lang = self.get_user_language(chat_id).await;
        if !self.is_admin_update(message) {
            self.send_html_ignore(chat_id, &localize(&lang, "admin_only", None), None)
                .await;
            return;
        }
        let Some(manager) = self.pref_manager() else {
            return;
        };
        let Ok(prefs) = manager.list().await else {
            self.send_html_ignore(
                chat_id,
                &localize(&lang, "user_management_error", None),
                None,
            )
            .await;
            return;
        };
        let ids: Vec<String> = prefs
            .iter()
            .filter(|pref| pref.authorized)
            .map(|pref| pref.chat_id.to_string())
            .collect();
        let text = localize(
            &lang,
            "authorized_users",
            Some(&json!({"Users": ids.join(", ")})),
        );
        self.send_html_ignore(chat_id, &text, None).await;
    }

    async fn handle_config(&self, message: &TelegramMessage) {
        let chat_id = message.chat.id;
        if !self.check_rate_limit(chat_id).await {
            return;
        }
        let username = message
            .from
            .as_ref()
            .map(|from| from.username.clone())
            .unwrap_or_default();
        let lang = self.get_user_language(chat_id).await;
        if !self.is_authorized(chat_id).await {
            self.send_html_ignore(chat_id, &localize(&lang, "unauthorized_config", None), None)
                .await;
            return;
        }
        let Some(manager) = self.pref_manager() else {
            return;
        };
        let Ok(pref) = manager.get_or_create(chat_id, &username).await else {
            self.send_html_ignore(chat_id, &localize(&lang, "configure_error", None), None)
                .await;
            return;
        };
        let keyboard = build_config_keyboard(&pref, &lang);
        self.send_html_ignore(
            chat_id,
            &localize(&lang, "choose_sections", None),
            Some(keyboard),
        )
        .await;
    }

    async fn handle_status(&self, message: &TelegramMessage) {
        let chat_id = message.chat.id;
        if !self.check_rate_limit(chat_id).await {
            return;
        }
        let username = message
            .from
            .as_ref()
            .map(|from| from.username.clone())
            .unwrap_or_default();
        let lang = self.get_user_language(chat_id).await;
        if !self.is_authorized(chat_id).await {
            self.send_html_ignore(chat_id, &localize(&lang, "unauthorized", None), None)
                .await;
            return;
        }
        let Some(manager) = self.pref_manager() else {
            return;
        };
        let Ok(pref) = manager.get_or_create(chat_id, &username).await else {
            self.send_html_ignore(chat_id, &localize(&lang, "configure_error", None), None)
                .await;
            return;
        };
        let selected = pref.sections_list();
        let sections: Vec<Value> = ALL_SECTIONS
            .iter()
            .map(|section| {
                json!({
                    "Name": section,
                    "Status": if selected.iter().any(|item| item == section) { "enabled" } else { "disabled" },
                })
            })
            .collect();
        let notification_status = if pref.enabled { "enabled" } else { "disabled" };
        let msg = localize(
            &lang,
            "your_preferences",
            Some(&json!({
                "Sections": sections,
                "NotificationStatus": notification_status,
            })),
        );
        self.send_html_ignore(chat_id, &msg, None).await;
    }

    async fn handle_help(&self, message: &TelegramMessage) {
        let chat_id = message.chat.id;
        if !self.check_rate_limit(chat_id).await {
            return;
        }
        let lang = self.get_user_language(chat_id).await;
        self.send_html_ignore(chat_id, &localize(&lang, "help_commands", None), None)
            .await;
    }

    async fn handle_stats(&self, message: &TelegramMessage) {
        let chat_id = message.chat.id;
        if !self.check_rate_limit(chat_id).await {
            return;
        }
        let lang = self.get_user_language(chat_id).await;
        let total_users = match self.pref_manager() {
            None => 0,
            Some(manager) => {
                if let Ok(prefs) = manager.list().await {
                    prefs.len()
                } else {
                    self.send_html_ignore(chat_id, &localize(&lang, "configure_error", None), None)
                        .await;
                    return;
                }
            }
        };
        if !self.is_authorized(chat_id).await {
            self.send_html_ignore(chat_id, &localize(&lang, "unauthorized", None), None)
                .await;
            return;
        }
        let (total_checks, rejections_today) =
            self.stats.lock().map_or((0, 0), |stats| stats.snapshot());
        let msg = localize(
            &lang,
            "stats_overview",
            Some(&json!({
                "TotalUsers": total_users,
                "TotalChecks": total_checks,
                "RejectionsToday": rejections_today,
            })),
        );
        self.send_html_ignore(chat_id, &msg, None).await;
    }

    async fn handle_whoami(&self, message: &TelegramMessage) {
        let chat_id = message.chat.id;
        if !self.check_rate_limit(chat_id).await {
            return;
        }
        let lang = self.get_user_language(chat_id).await;
        let authorized_status = if self.is_authorized(chat_id).await {
            localize(&lang, "status_yes", None)
        } else {
            localize(&lang, "status_no", None)
        };
        let mut language_preference = lang.clone();
        let mut sections_display = localize(&lang, "whoami_no_sections", None);
        if let Some(manager) = self.pref_manager() {
            if let Ok(Some(pref)) = manager.get(chat_id).await {
                if !pref.language.is_empty() {
                    language_preference.clone_from(&pref.language);
                }
                let sections = pref.sections_list();
                if !sections.is_empty() {
                    let translated: Vec<String> = sections
                        .iter()
                        .map(|section| translate_section_name(&language_preference, section))
                        .collect();
                    sections_display = translated.join(", ");
                }
            }
        }
        let msg = localize(
            &lang,
            "whoami_info",
            Some(&json!({
                "ChatID": chat_id.to_string(),
                "Authorized": authorized_status,
                "Language": language_preference,
                "Sections": sections_display,
            })),
        );
        self.send_html_ignore(chat_id, &msg, None).await;
    }

    async fn handle_check_now(&self, message: &TelegramMessage) {
        let chat_id = message.chat.id;
        let lang = self.get_user_language(chat_id).await;
        if !self.check_rate_limit(chat_id).await {
            return;
        }
        if !self.is_authorized(chat_id).await {
            self.send_html_ignore(chat_id, &localize(&lang, "unauthorized", None), None)
                .await;
            return;
        }
        let status_message = self
            .send_html(chat_id, &localize(&lang, "check_now_requested", None), None)
            .await
            .ok();
        let callback = self
            .check_now_callback
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        let Some(callback) = callback else {
            self.send_html_ignore(
                chat_id,
                &localize(&lang, "check_now_unavailable", None),
                None,
            )
            .await;
            if let Some(status) = status_message {
                let _ = self.api.delete_message(chat_id, status.message_id).await;
            }
            return;
        };
        let api = Arc::clone(&self.api);
        let stats = Arc::clone(&self.stats);
        let status_id = status_message.map(|message| message.message_id);
        tokio::spawn(async move {
            if let Err(err) = callback(chat_id).await {
                let text = localize(
                    &lang,
                    "verification_error",
                    Some(&json!({"Error": escape_html(&err.to_string())})),
                );
                let _ = api.send_message(chat_id, &text, Some("HTML"), None).await;
                if let Ok(mut stats) = stats.lock() {
                    stats.record_check(0);
                }
            }
            if let Some(message_id) = status_id {
                let _ = api.delete_message(chat_id, message_id).await;
            }
        });
    }

    async fn handle_section_toggle(&self, callback: &TelegramCallbackQuery) {
        let Some(message) = &callback.message else {
            return;
        };
        let chat_id = callback.from.id;
        if !self.check_rate_limit(chat_id).await {
            return;
        }
        let lang = self.get_user_language(chat_id).await;
        if !self.is_authorized(chat_id).await {
            let _ = self
                .api
                .answer_callback_query(
                    &callback.id,
                    Some(&localize(&lang, "unauthorized", None)),
                    true,
                )
                .await;
            return;
        }
        let _ = self
            .api
            .answer_callback_query(&callback.id, None, false)
            .await;
        let Some(manager) = self.pref_manager() else {
            return;
        };
        let section = callback
            .data
            .strip_prefix("section_")
            .unwrap_or(&callback.data);
        if !ALL_SECTIONS.contains(&section) {
            return;
        }
        let Ok(mut pref) = manager
            .get_or_create(chat_id, &callback.from.username)
            .await
        else {
            return;
        };
        let mut sections = pref.sections_list();
        if sections.iter().any(|item| item == section) {
            sections.retain(|item| item != section);
        } else {
            sections.push(section.to_string());
        }
        pref.set_sections(&sections);
        let _ = manager.update_sections(chat_id, &sections).await;
        let keyboard = build_config_keyboard(&pref, &lang);
        let _ = self
            .api
            .edit_message_reply_markup(chat_id, message.message_id, keyboard)
            .await;
    }

    async fn handle_save(&self, callback: &TelegramCallbackQuery) {
        let chat_id = callback.from.id;
        if !self.check_rate_limit(chat_id).await {
            return;
        }
        let lang = self.get_user_language(chat_id).await;
        if !self.is_authorized(chat_id).await {
            let _ = self
                .api
                .answer_callback_query(
                    &callback.id,
                    Some(&localize(&lang, "unauthorized", None)),
                    true,
                )
                .await;
            return;
        }
        let _ = self
            .api
            .answer_callback_query(&callback.id, None, false)
            .await;
        let Some(manager) = self.pref_manager() else {
            return;
        };
        let Ok(pref) = manager
            .get_or_create(chat_id, &callback.from.username)
            .await
        else {
            return;
        };
        let sections = pref.sections_list();
        let msg = localize(
            &lang,
            "preferences_saved",
            Some(&json!({"Sections": sections})),
        );
        if let Some(message) = &callback.message {
            let _ = self
                .api
                .edit_message_text(chat_id, message.message_id, &msg, Some("HTML"))
                .await;
        }
    }

    async fn handle_cancel(&self, callback: &TelegramCallbackQuery) {
        let chat_id = callback.from.id;
        if !self.check_rate_limit(chat_id).await {
            return;
        }
        let lang = self.get_user_language(chat_id).await;
        if !self.is_authorized(chat_id).await {
            let _ = self
                .api
                .answer_callback_query(
                    &callback.id,
                    Some(&localize(&lang, "unauthorized", None)),
                    true,
                )
                .await;
            return;
        }
        let _ = self
            .api
            .answer_callback_query(&callback.id, None, false)
            .await;
        if let Some(message) = &callback.message {
            let _ = self
                .api
                .edit_message_text(
                    chat_id,
                    message.message_id,
                    &localize(&lang, "configuration_cancelled", None),
                    Some("HTML"),
                )
                .await;
        }
    }

    async fn handle_language(&self, message: &TelegramMessage) {
        let chat_id = message.chat.id;
        if !self.check_rate_limit(chat_id).await {
            return;
        }
        let lang = self.get_user_language(chat_id).await;
        if !self.is_authorized(chat_id).await {
            self.send_html_ignore(chat_id, &localize(&lang, "unauthorized", None), None)
                .await;
            return;
        }
        let rows = vec![
            json!([{"text": format!("🇺🇸 {}", localize(&lang, "language_english", None)), "callback_data": "lang_en"}]),
            json!([{"text": format!("🇧🇷 {}", localize(&lang, "language_portuguese", None)), "callback_data": "lang_pt-BR"}]),
            json!([{"text": format!("🇪🇸 {}", localize(&lang, "language_spanish", None)), "callback_data": "lang_es"}]),
            json!([{"text": format!("🇫🇷 {}", localize(&lang, "language_french", None)), "callback_data": "lang_fr"}]),
        ];
        self.send_html_ignore(
            chat_id,
            &localize(&lang, "language_select", None),
            Some(json!({"inline_keyboard": rows})),
        )
        .await;
    }

    async fn handle_language_select(&self, callback: &TelegramCallbackQuery) {
        let chat_id = callback.from.id;
        if !self.check_rate_limit(chat_id).await {
            return;
        }
        let lang = self.get_user_language(chat_id).await;
        if !self.is_authorized(chat_id).await {
            let _ = self
                .api
                .answer_callback_query(
                    &callback.id,
                    Some(&localize(&lang, "unauthorized", None)),
                    true,
                )
                .await;
            return;
        }
        let selected = callback
            .data
            .strip_prefix("lang_")
            .unwrap_or(&callback.data)
            .to_string();
        if !SUPPORTED_LOCALES.contains(&selected.as_str()) {
            let _ = self
                .api
                .answer_callback_query(
                    &callback.id,
                    Some(&localize(&lang, "invalid_language", None)),
                    true,
                )
                .await;
            return;
        }
        if let Some(manager) = self.pref_manager() {
            let _ = manager.update_language(chat_id, &selected).await;
        }
        let _ = self
            .api
            .answer_callback_query(&callback.id, None, false)
            .await;
        if let Some(message) = &callback.message {
            let _ = self
                .api
                .edit_message_text(
                    chat_id,
                    message.message_id,
                    &localize(&selected, "language_changed", None),
                    Some("HTML"),
                )
                .await;
        }
        let commands = build_bot_commands(&selected);
        let _ = self
            .api
            .set_my_commands(&commands, None, Some(chat_id))
            .await;
    }
}
