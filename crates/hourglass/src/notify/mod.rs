pub mod resend;
pub mod telegram;
pub mod telegram_api;

pub use resend::ResendNotifier;
pub use telegram::TelegramNotifier;
pub use telegram_api::{
    HttpTelegramApi, TelegramApi, TelegramCallbackQuery, TelegramChat, TelegramMessage,
    TelegramUpdate, TelegramUser,
};

use crate::Result;
use crate::models::DailyStats;
use async_trait::async_trait;

/// Email notifier contract used by standalone completion/failure reports.
#[async_trait]
pub trait EmailNotifier: Send + Sync {
    async fn send_job_completion(&self, summary: &str, duration: std::time::Duration)
    -> Result<()>;
    async fn send_job_failure(&self, step: &str, err: &str) -> Result<()>;
    async fn send_daily_report(&self, stats: &DailyStats) -> Result<()>;
}

#[must_use]
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&#39;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            other => out.push(other),
        }
    }
    out
}
