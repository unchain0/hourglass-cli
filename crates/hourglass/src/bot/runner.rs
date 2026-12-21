use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use async_trait::async_trait;
use chrono::{Local, NaiveDate};
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::hg::analyzer::SectionAnalyzer;
use crate::i18n::localize;
use crate::models::{JobResult, Rejection};
use crate::notify::TelegramNotifier;
use crate::notify::telegram::CheckNowCallback;
use crate::preferences::factory::new_store_from_config;
use crate::preferences::{DatabaseConfig, PreferenceManager, PreferenceStore, Store};
use crate::telemetry::TelemetryClient;
use crate::{Error, Result};

type BoxFuture = Pin<Box<dyn Future<Output = Result<()>> + Send>>;
type NoRejectionsSender = Arc<dyn Fn(i64, String) -> BoxFuture + Send + Sync>;
type RejectionsSender = Arc<dyn Fn(i64, Vec<Rejection>) -> BoxFuture + Send + Sync>;

pub struct ManualCheckService {
    analyzer: Arc<dyn SectionAnalyzer>,
    telemetry: Arc<TelemetryClient>,
    pref_manager: Arc<PreferenceManager>,
    send_no_rejections: NoRejectionsSender,
    send_rejections: RejectionsSender,
}

impl ManualCheckService {
    pub fn new(
        analyzer: Arc<dyn SectionAnalyzer>,
        telemetry: Arc<TelemetryClient>,
        pref_manager: Arc<PreferenceManager>,
        send_no_rejections: NoRejectionsSender,
        send_rejections: RejectionsSender,
    ) -> Self {
        Self {
            analyzer,
            telemetry,
            pref_manager,
            send_no_rejections,
            send_rejections,
        }
    }

    pub async fn run(&self, ctx: &CancellationToken, target_chat_id: i64) -> Result<()> {
        let start = Instant::now();
        let pref = match self.pref_manager.get(target_chat_id).await {
            Ok(pref) => pref,
            Err(err) => {
                tracing::error!(error = %err, "failed to get user preferences");
                self.telemetry.capture_error(
                    &err,
                    &[(
                        "phase",
                        serde_json::Value::String("get_user_preferences".into()),
                    )],
                );
                return Err(Error::Message(format!(
                    "failed to get user preferences: {err}"
                )));
            }
        };
        let Some(pref) = pref else {
            tracing::error!("user preferences not found");
            self.telemetry
                .capture_message("user preferences not found", "error");
            return Err(Error::Message("user preferences not found".into()));
        };
        let lang = self.pref_manager.get_language(target_chat_id).await;
        let user_sections = pref.sections_list();
        tracing::info!(sections = ?user_sections, sections_count = user_sections.len(), "user preferences loaded");
        if user_sections.is_empty() {
            tracing::info!("no sections configured, sending message");
            let send = Arc::clone(&self.send_no_rejections);
            return send(
                target_chat_id,
                localize(&lang, "no_sections_selected", None),
            )
            .await;
        }
        let all_rejections = match self.collect_rejections(ctx, &user_sections).await {
            Ok(rejections) => rejections,
            Err(err) => {
                tracing::error!(error = %err, "manual check failed");
                return Err(err);
            }
        };
        tracing::info!(
            total_rejections = all_rejections.len(),
            duration = ?start.elapsed(),
            "analysis complete"
        );
        if all_rejections.is_empty() {
            tracing::info!("no rejections found, sending message");
            let send = Arc::clone(&self.send_no_rejections);
            return send(target_chat_id, localize(&lang, "no_rejections_found", None)).await;
        }
        let mut sorted = all_rejections;
        sort_rejections_by_date(&mut sorted, Local::now().date_naive());
        tracing::info!(count = sorted.len(), "sending rejections notification");
        let send = Arc::clone(&self.send_rejections);
        send(target_chat_id, sorted).await
    }

    async fn collect_rejections(
        &self,
        ctx: &CancellationToken,
        sections: &[String],
    ) -> Result<Vec<Rejection>> {
        let mut all_rejections = Vec::new();
        for section in sections {
            if ctx.is_cancelled() {
                tracing::info!("context cancelled, stopping analysis");
                return Err(Error::Message("context canceled".into()));
            }
            let section_start = Instant::now();
            tracing::info!(section = %section, "analyzing section for user");
            match self.analyzer.analyze_section(section).await {
                Err(err) => {
                    tracing::error!(section = %section, error = %err, duration = ?section_start.elapsed(), "failed to analyze section");
                    self.capture_analysis_error(
                        &err,
                        section,
                        section_start,
                        "analyze_section_for_user",
                        None,
                    );
                }
                Ok(result) => {
                    if let Some(result_error) = &result.error {
                        tracing::error!(section = %section, error = %result_error, duration = ?section_start.elapsed(), "analysis returned error");
                        self.capture_analysis_error(
                            &Error::Message(result_error.clone()),
                            section,
                            section_start,
                            "analysis_result_for_user",
                            Some(&result),
                        );
                        continue;
                    }
                    tracing::info!(
                        section = %section,
                        rejections_count = result.rejections.len(),
                        duration = ?section_start.elapsed(),
                        "section analyzed"
                    );
                    all_rejections.extend(result.rejections.iter().cloned());
                }
            }
        }
        Ok(all_rejections)
    }

    fn capture_analysis_error(
        &self,
        err: &dyn std::fmt::Display,
        section: &str,
        section_start: Instant,
        phase: &str,
        result: Option<&JobResult>,
    ) {
        let mut extras = vec![
            ("section", serde_json::Value::String(section.to_string())),
            ("phase", serde_json::Value::String(phase.to_string())),
            (
                "duration",
                serde_json::Value::String(format!("{:?}", section_start.elapsed())),
            ),
        ];
        if let Some(result) = result {
            extras.push(("total", serde_json::Value::from(result.total)));
        }
        self.telemetry.capture_error(err, &extras);
    }
}

fn sort_rejections_by_date(rejections: &mut [Rejection], today: NaiveDate) {
    rejections.sort_by(|left, right| {
        let left_date = NaiveDate::parse_from_str(&left.when, "%Y-%m-%d");
        let right_date = NaiveDate::parse_from_str(&right.when, "%Y-%m-%d");
        let (Ok(left_date), Ok(right_date)) = (left_date, right_date) else {
            return match (left_date.is_ok(), right_date.is_ok()) {
                (true, false) => std::cmp::Ordering::Less,
                (false, true) => std::cmp::Ordering::Greater,
                _ => std::cmp::Ordering::Equal,
            };
        };
        let left_is_past = left_date < today;
        let right_is_past = right_date < today;
        if left_is_past != right_is_past {
            return if left_is_past {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            };
        }
        if left_is_past {
            right_date.cmp(&left_date)
        } else {
            left_date.cmp(&right_date)
        }
    });
}

#[async_trait]
pub trait BotNotifier: Send + Sync {
    async fn start_bot(&self, pref_manager: Arc<PreferenceManager>) -> Result<CancellationToken>;
    async fn run_loop(&self, cancel: CancellationToken);
    fn stop_bot(&self) -> Result<()>;
    fn set_check_now_callback(&self, callback: CheckNowCallback);
    async fn send_no_rejections_message(&self, chat_id: i64, message: &str) -> Result<()>;
    async fn send_rejections_notification(
        &self,
        chat_id: i64,
        rejections: &[Rejection],
    ) -> Result<()>;
}

#[async_trait]
impl BotNotifier for TelegramNotifier {
    async fn start_bot(&self, pref_manager: Arc<PreferenceManager>) -> Result<CancellationToken> {
        Self::start_bot(self, pref_manager).await
    }

    async fn run_loop(&self, cancel: CancellationToken) {
        Self::polling_loop(self, cancel).await;
    }

    fn stop_bot(&self) -> Result<()> {
        Self::stop_bot(self)
    }

    fn set_check_now_callback(&self, callback: CheckNowCallback) {
        Self::set_check_now_callback(self, callback);
    }

    async fn send_no_rejections_message(&self, chat_id: i64, message: &str) -> Result<()> {
        Self::send_no_rejections_message(self, chat_id, message).await
    }

    async fn send_rejections_notification(
        &self,
        chat_id: i64,
        rejections: &[Rejection],
    ) -> Result<()> {
        Self::send_rejections_notification(self, chat_id, rejections).await
    }
}

const TELEGRAM_BOT_TOKEN_NOT_CONFIGURED: &str = "TELEGRAM_BOT_TOKEN not configured";

pub struct BotRunner {
    cfg: Config,
    telemetry: Arc<TelemetryClient>,
    analyzer: Arc<dyn SectionAnalyzer>,
    notifier: Mutex<Option<Arc<dyn BotNotifier>>>,
    pref_store: Option<Arc<dyn PreferenceStore>>,
}

impl BotRunner {
    pub fn new(
        cfg: Config,
        telemetry: Arc<TelemetryClient>,
        analyzer: Arc<dyn SectionAnalyzer>,
    ) -> Self {
        Self {
            cfg,
            telemetry,
            analyzer,
            notifier: Mutex::new(None),
            pref_store: None,
        }
    }

    #[must_use]
    pub fn with_notifier(self, notifier: Arc<dyn BotNotifier>) -> Self {
        if let Ok(mut guard) = self.notifier.lock() {
            *guard = Some(notifier);
        }
        self
    }

    #[must_use]
    pub fn with_preference_store(mut self, store: Arc<dyn PreferenceStore>) -> Self {
        self.pref_store = Some(store);
        self
    }

    #[must_use]
    pub fn with_analyzer(mut self, analyzer: Arc<dyn SectionAnalyzer>) -> Self {
        self.analyzer = analyzer;
        self
    }

    fn current_notifier(&self) -> Option<Arc<dyn BotNotifier>> {
        let guard = self.notifier.lock().ok()?;
        guard.clone()
    }

    fn get_bot_token(&self) -> String {
        if !self.cfg.telegram_bot_token.is_empty() {
            return self.cfg.telegram_bot_token.clone();
        }
        std::env::var("TELEGRAM_BOT_TOKEN").unwrap_or_default()
    }

    fn get_whitelist(&self) -> Vec<i64> {
        let raw = if self.cfg.telegram_whitelist.is_empty() {
            std::env::var("TELEGRAM_WHITELIST").unwrap_or_default()
        } else {
            self.cfg.telegram_whitelist.clone()
        };
        let mut whitelist = Vec::new();
        for part in raw.split(',') {
            if let Ok(id) = part.trim().parse::<i64>() {
                whitelist.push(id);
            }
        }
        whitelist
    }

    async fn ensure_preference_store(
        &self,
    ) -> Result<(Arc<dyn PreferenceStore>, Option<Arc<Store>>)> {
        if let Some(store) = &self.pref_store {
            return Ok((Arc::clone(store), None));
        }
        if self.cfg.database_url.is_empty() {
            return Err(Error::Message("DATABASE_URL not configured".into()));
        }
        let cfg = DatabaseConfig {
            kind: "postgres".into(),
            dsn: self.cfg.database_url.clone(),
            ..DatabaseConfig::default()
        };
        let store = Arc::new(new_store_from_config(Some(&cfg)).await?);
        let trait_store: Arc<dyn PreferenceStore> = Arc::<Store>::clone(&store);
        Ok((trait_store, Some(store)))
    }

    fn ensure_notifier(&self) -> Result<Arc<dyn BotNotifier>> {
        if let Some(notifier) = self.current_notifier() {
            return Ok(notifier);
        }
        let token = self.get_bot_token();
        if token.is_empty() {
            return Err(Error::Message(TELEGRAM_BOT_TOKEN_NOT_CONFIGURED.into()));
        }
        let whitelist = self.get_whitelist();
        let chat_id = whitelist.first().copied().unwrap_or(0);
        let notifier = TelegramNotifier::new(&token, chat_id, whitelist)?;
        let notifier: Arc<dyn BotNotifier> = Arc::new(notifier);
        if let Ok(mut guard) = self.notifier.lock() {
            *guard = Some(Arc::clone(&notifier));
        }
        Ok(notifier)
    }

    fn new_transient_notifier(&self, chat_id: i64) -> Result<Arc<dyn BotNotifier>> {
        let token = self.get_bot_token();
        if token.is_empty() {
            return Err(Error::Message(TELEGRAM_BOT_TOKEN_NOT_CONFIGURED.into()));
        }
        let mut whitelist = self.get_whitelist();
        whitelist.push(chat_id);
        tracing::info!("creating temporary notifier");
        let notifier = TelegramNotifier::new(&token, chat_id, whitelist)
            .map_err(|err| Error::Message(format!("failed to create telegram notifier: {err}")))?;
        Ok(Arc::new(notifier))
    }

    pub async fn run(self: &Arc<Self>, ctx: &CancellationToken) -> Result<()> {
        let (pref_store, owned_store) = match self.ensure_preference_store().await {
            Ok(value) => value,
            Err(err) => {
                self.telemetry.capture_error(
                    &err,
                    &[
                        (
                            "phase",
                            serde_json::Value::String("init_preference_store".into()),
                        ),
                        (
                            "database_url_set",
                            serde_json::Value::Bool(!self.cfg.database_url.is_empty()),
                        ),
                    ],
                );
                return Err(Error::Message(format!(
                    "failed to initialize preference store: {err}"
                )));
            }
        };
        let pref_manager = Arc::new(PreferenceManager::new(pref_store));
        let notifier = match self.ensure_notifier() {
            Ok(notifier) => notifier,
            Err(err) => {
                self.telemetry.capture_error(
                    &err,
                    &[
                        ("phase", serde_json::Value::String("create_notifier".into())),
                        (
                            "has_token",
                            serde_json::Value::Bool(!self.get_bot_token().is_empty()),
                        ),
                    ],
                );
                return Err(Error::Message(format!(
                    "failed to create telegram notifier: {err}"
                )));
            }
        };
        let bot = Arc::clone(self);
        let manager = Arc::clone(&pref_manager);
        let cancel_ctx = ctx.clone();
        notifier.set_check_now_callback(Arc::new(move |chat_id| {
            let bot = Arc::clone(&bot);
            let manager = Arc::clone(&manager);
            let cancel = cancel_ctx.clone();
            Box::pin(async move {
                tracing::info!("manual check triggered via bot");
                bot.run_once_for_user(&cancel, &manager, chat_id).await
            })
        }));
        tracing::info!("starting telegram bot");
        let cancel = match notifier.start_bot(Arc::clone(&pref_manager)).await {
            Ok(cancel) => cancel,
            Err(err) => {
                self.telemetry.capture_error(
                    &err,
                    &[("phase", serde_json::Value::String("start_bot".into()))],
                );
                return Err(Error::Message(format!("failed to start bot: {err}")));
            }
        };
        tracing::info!("bot started successfully - send /start to your bot");
        let loop_notifier = Arc::clone(&notifier);
        let loop_cancel = cancel.clone();
        tokio::spawn(async move {
            loop_notifier.run_loop(loop_cancel).await;
        });
        ctx.cancelled().await;
        if let Err(err) = notifier.stop_bot() {
            tracing::error!(error = %err, "error stopping bot");
            self.telemetry.capture_error(
                &err,
                &[("phase", serde_json::Value::String("stop_bot".into()))],
            );
        }
        if let Some(store) = owned_store {
            store.close().await;
        }
        tracing::info!("bot stopped");
        Ok(())
    }

    async fn run_once_for_user(
        self: &Arc<Self>,
        ctx: &CancellationToken,
        pref_manager: &Arc<PreferenceManager>,
        target_chat_id: i64,
    ) -> Result<()> {
        let bot_no = Arc::clone(self);
        let send_no: NoRejectionsSender = Arc::new(move |chat_id, message| {
            let bot = Arc::clone(&bot_no);
            Box::pin(async move { bot.send_no_rejections_message(chat_id, &message).await })
        });
        let bot_yes = Arc::clone(self);
        let send_yes: RejectionsSender = Arc::new(move |chat_id, rejections| {
            let bot = Arc::clone(&bot_yes);
            Box::pin(async move { bot.send_rejections_notification(chat_id, &rejections).await })
        });
        let service = ManualCheckService::new(
            Arc::clone(&self.analyzer),
            Arc::clone(&self.telemetry),
            Arc::clone(pref_manager),
            send_no,
            send_yes,
        );
        service.run(ctx, target_chat_id).await
    }

    pub async fn send_rejections(&self, rejections: &[Rejection]) -> Result<()> {
        if rejections.is_empty() {
            return Ok(());
        }
        if self.pref_store.is_none() && self.cfg.database_url.is_empty() {
            return Err(Error::Message("preference store not configured".into()));
        }
        let (pref_store, owned_store) = self.ensure_preference_store().await?;
        let result = self
            .send_rejections_to_users(&pref_store, rejections, &self.get_whitelist())
            .await;
        if let Some(store) = owned_store {
            store.close().await;
        }
        result
    }

    async fn send_rejections_to_users(
        &self,
        pref_store: &Arc<dyn PreferenceStore>,
        rejections: &[Rejection],
        whitelist: &[i64],
    ) -> Result<()> {
        let prefs = pref_store.list().await.map_err(|err| {
            Error::Message(format!("failed to list notification preferences: {err}"))
        })?;
        let allowed: HashSet<i64> = whitelist.iter().copied().collect();
        let mut send_errors: Vec<String> = Vec::new();
        let mut recipients = 0usize;
        let mut tg_bot: Option<Arc<dyn BotNotifier>> = None;
        for pref in prefs {
            if !pref.enabled || (!pref.authorized && !is_allowed_recipient(pref.chat_id, &allowed))
            {
                continue;
            }
            let selected = filter_rejections_by_sections(rejections, &pref.sections_list());
            if selected.is_empty() {
                continue;
            }
            if tg_bot.is_none() {
                match self.ensure_notifier() {
                    Ok(notifier) => tg_bot = Some(notifier),
                    Err(err) => {
                        send_errors.push(format!("failed to create telegram notifier: {err}"));
                        continue;
                    }
                }
            }
            let Some(notifier) = &tg_bot else {
                continue;
            };
            if let Err(err) = notifier
                .send_rejections_notification(pref.chat_id, &selected)
                .await
            {
                send_errors.push(format!("failed to send scheduled notification: {err}"));
                continue;
            }
            recipients += 1;
        }
        tracing::info!(
            recipients,
            rejections_count = rejections.len(),
            "scheduled notification fan-out complete"
        );
        if send_errors.is_empty() {
            Ok(())
        } else {
            Err(Error::Message(send_errors.join("\n")))
        }
    }

    async fn send_no_rejections_message(&self, chat_id: i64, message: &str) -> Result<()> {
        tracing::info!("sending no rejections message");
        if let Some(existing) = self.current_notifier() {
            tracing::info!("using existing notifier");
            return existing.send_no_rejections_message(chat_id, message).await;
        }
        let tg_bot = match self.new_transient_notifier(chat_id) {
            Ok(bot) => bot,
            Err(err) => {
                tracing::error!("{TELEGRAM_BOT_TOKEN_NOT_CONFIGURED}");
                if err.to_string() != TELEGRAM_BOT_TOKEN_NOT_CONFIGURED {
                    self.telemetry.capture_error(
                        &err,
                        &[(
                            "phase",
                            serde_json::Value::String("create_temp_notifier".into()),
                        )],
                    );
                }
                return Err(err);
            }
        };
        tg_bot.send_no_rejections_message(chat_id, message).await
    }

    async fn send_rejections_notification(
        &self,
        chat_id: i64,
        rejections: &[Rejection],
    ) -> Result<()> {
        if let Some(existing) = self.current_notifier() {
            return existing
                .send_rejections_notification(chat_id, rejections)
                .await;
        }
        let tg_bot = self.new_transient_notifier(chat_id)?;
        tg_bot
            .send_rejections_notification(chat_id, rejections)
            .await
    }
}

fn is_allowed_recipient(chat_id: i64, whitelist: &HashSet<i64>) -> bool {
    whitelist.is_empty() || whitelist.contains(&chat_id)
}

fn filter_rejections_by_sections(rejections: &[Rejection], sections: &[String]) -> Vec<Rejection> {
    let selected: HashSet<&str> = sections.iter().map(String::as_str).collect();
    rejections
        .iter()
        .filter(|rejection| selected.contains(rejection.section.as_str()))
        .cloned()
        .collect()
}

#[async_trait]
impl crate::scheduler::RejectionNotifier for BotRunner {
    async fn send_rejections(&self, rejections: &[Rejection]) -> Result<()> {
        Self::send_rejections(self, rejections).await
    }
}
