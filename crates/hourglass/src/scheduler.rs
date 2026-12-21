use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Local};
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::hg::analyzer::SectionAnalyzer;
use crate::models::{ALL_SECTIONS, Rejection};
use crate::preferences::Store;
use crate::rejection_cache::RejectionCache;
use crate::telemetry::TelemetryClient;
use crate::{Error, Result};

#[async_trait]
pub trait Storage: Send + Sync {
    async fn save_rejections(&self, rejections: &[Rejection]) -> Result<()>;
    async fn record_job_execution(
        &self,
        job_name: &str,
        success: bool,
        error_msg: &str,
    ) -> Result<()>;
}

#[async_trait]
impl Storage for Store {
    async fn save_rejections(&self, rejections: &[Rejection]) -> Result<()> {
        Self::save_rejections(self, rejections).await
    }

    async fn record_job_execution(
        &self,
        job_name: &str,
        success: bool,
        error_msg: &str,
    ) -> Result<()> {
        Self::record_job_execution(self, job_name, success, error_msg).await
    }
}

#[async_trait]
pub trait RejectionNotifier: Send + Sync {
    async fn send_rejections(&self, rejections: &[Rejection]) -> Result<()>;
}

#[must_use]
pub fn interval_for_hour(hour: u32) -> chrono::Duration {
    if (6..22).contains(&hour) {
        chrono::Duration::minutes(30)
    } else {
        chrono::Duration::hours(2)
    }
}

#[must_use]
pub fn build_notification_summary(rejections: &[Rejection]) -> String {
    let (section_counts, section_order) = summarize_sections(rejections);
    let summary = format!("{} rejections detected", rejections.len());
    if section_order.is_empty() {
        return summary;
    }
    let details: Vec<String> = section_order
        .iter()
        .map(|section| {
            format!(
                "{} ({})",
                section,
                section_counts.get(section).copied().unwrap_or(0)
            )
        })
        .collect();
    format!("{summary}. Sections: {}", details.join(", "))
}

#[must_use]
pub fn summarize_sections(rejections: &[Rejection]) -> (HashMap<String, usize>, Vec<String>) {
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for rejection in rejections {
        if !counts.contains_key(&rejection.section) {
            order.push(rejection.section.clone());
        }
        *counts.entry(rejection.section.clone()).or_insert(0) += 1;
    }
    (counts, order)
}

/// Scheduler that drives periodic Hourglass analysis and notifications.
pub struct Scheduler {
    cfg: Config,
    telemetry: Arc<TelemetryClient>,
    analyzer: Arc<dyn SectionAnalyzer>,
    store: Option<Arc<dyn Storage>>,
    cache: Arc<RejectionCache>,
    notifier: Mutex<Option<Arc<dyn RejectionNotifier>>>,
}

impl Scheduler {
    pub fn new(
        cfg: Config,
        telemetry: Arc<TelemetryClient>,
        analyzer: Arc<dyn SectionAnalyzer>,
        store: Option<Arc<dyn Storage>>,
    ) -> Self {
        Self {
            cfg,
            telemetry,
            analyzer,
            store,
            cache: Arc::new(RejectionCache::new()),
            notifier: Mutex::new(None),
        }
    }

    pub fn set_notifier(&self, notifier: Arc<dyn RejectionNotifier>) {
        if let Ok(mut guard) = self.notifier.lock() {
            *guard = Some(notifier);
        }
    }

    fn current_notifier(&self) -> Option<Arc<dyn RejectionNotifier>> {
        let guard = self.notifier.lock().ok()?;
        guard.clone()
    }

    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.cfg
    }

    #[must_use]
    pub const fn cache(&self) -> &Arc<RejectionCache> {
        &self.cache
    }

    #[expect(
        clippy::integer_division_remainder_used,
        reason = "tokio::select! expansion performs integer division"
    )]
    pub async fn run(&self, ctx: &CancellationToken) -> Result<()> {
        tracing::info!(
            business_hours = "30min",
            night_hours = "2h",
            "starting smart scheduler"
        );
        let mut ticker = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(60),
            Duration::from_secs(60),
        );
        let mut next_run = Local::now();
        loop {
            tokio::select! {
                () = ctx.cancelled() => {
                    tracing::info!("scheduler stopped");
                    return Ok(());
                }
                _ = ticker.tick() => {
                    let now_local = Local::now();
                    if now_local < next_run {
                        continue;
                    }
                    let interval = Self::calculate_interval(now_local);
                    tracing::info!(time = %now_local.format("%H:%M"), "running scheduled analysis");
                    let run_result = tokio::time::timeout(
                        Duration::from_secs(600),
                        self.run_analysis(),
                    )
                    .await
                    .unwrap_or_else(|_err| {
                        Err(Error::Message("scheduled analysis timed out".into()))
                    });
                    if let Err(err) = self.record_execution(run_result.as_ref().err()).await {
                        tracing::warn!(error = %err, "failed to record scheduler execution");
                    }
                    if let Err(err) = &run_result {
                        tracing::error!(error = %err, "scheduled analysis failed");
                        self.telemetry.capture_error(
                            err,
                            &[("phase", serde_json::Value::String("scheduled_analysis".into()))],
                        );
                    }
                    next_run = now_local + interval;
                    tracing::info!(at = %next_run.format("%H:%M"), "next check scheduled");
                }
            }
        }
    }

    fn calculate_interval(now: DateTime<Local>) -> chrono::Duration {
        use chrono::Timelike as _;
        let hour = now.hour();
        let interval = interval_for_hour(hour);
        if (6..22).contains(&hour) {
            tracing::info!(hour, next_interval = ?interval, "business hours check");
        } else {
            tracing::info!(hour, next_interval = ?interval, "night hours check");
        }
        interval
    }

    async fn record_execution(&self, run_err: Option<&Error>) -> Result<()> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let error_msg = run_err.map(ToString::to_string).unwrap_or_default();
        store
            .record_job_execution("scheduled_analysis", run_err.is_none(), &error_msg)
            .await
    }

    pub async fn run_analysis(&self) -> Result<()> {
        let start = Instant::now();
        let futures = ALL_SECTIONS.into_iter().map(|section| {
            let analyzer = Arc::clone(&self.analyzer);
            let store = self.store.clone();
            let telemetry = Arc::clone(&self.telemetry);
            async move {
                tracing::info!(section, "analyzing section");
                let result = match analyzer.analyze_section(section).await {
                    Ok(result) => result,
                    Err(err) => {
                        tracing::error!(section, error = %err, "failed to analyze section");
                        telemetry.capture_error(
                            &err,
                            &[
                                ("section", serde_json::Value::String(section.to_string())),
                                ("phase", serde_json::Value::String("analysis".into())),
                            ],
                        );
                        return Vec::new();
                    }
                };
                if let Some(result_error) = &result.error {
                    tracing::error!(section, error = %result_error, "analysis returned error");
                    telemetry.capture_error(
                        &Error::Message(result_error.clone()),
                        &[
                            ("section", serde_json::Value::String(section.to_string())),
                            ("phase", serde_json::Value::String("analysis_result".into())),
                            ("total", serde_json::Value::from(result.total)),
                        ],
                    );
                    return Vec::new();
                }
                tracing::info!(section, total = result.total, "section analysis complete");
                if result.rejections.is_empty() {
                    return result.rejections;
                }
                if let Some(store) = store {
                    if let Err(err) = store.save_rejections(&result.rejections).await {
                        tracing::error!(section, error = %err, "failed to save rejections");
                        telemetry.capture_error(
                            &err,
                            &[
                                ("section", serde_json::Value::String(section.to_string())),
                                ("phase", serde_json::Value::String("save_rejections".into())),
                                ("count", serde_json::Value::from(result.rejections.len())),
                            ],
                        );
                    }
                }
                result.rejections
            }
        });
        let rejections: Vec<Rejection> = futures_util::future::join_all(futures)
            .await
            .into_iter()
            .flatten()
            .collect();
        self.send_notifications(&rejections, start.elapsed()).await
    }

    pub async fn send_notifications(
        &self,
        rejections: &[Rejection],
        duration: Duration,
    ) -> Result<()> {
        if rejections.is_empty() {
            return Ok(());
        }
        if !self.cache.has_changes(rejections) {
            tracing::info!("skipping notification - no changes from last check");
            return Ok(());
        }
        let Some(notifier) = self.current_notifier() else {
            self.cache.reset();
            tracing::warn!("no notifier configured, skipping notification");
            return Ok(());
        };
        if let Err(err) = notifier.send_rejections(rejections).await {
            self.cache.reset();
            tracing::error!(error = %err, "failed to send notification");
            self.telemetry.capture_error(
                &err,
                &[(
                    "phase",
                    serde_json::Value::String("send_notification".into()),
                )],
            );
            return Err(err);
        }
        tracing::info!(
            rejections_count = rejections.len(),
            duration = ?duration,
            "notification sent"
        );
        Ok(())
    }
}
