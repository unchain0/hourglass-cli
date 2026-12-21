use std::time::Duration;

use async_trait::async_trait;
use chrono::{Local, SecondsFormat, Utc};

use crate::models::DailyStats;
use crate::notify::{EmailNotifier, escape_html};
use crate::{Error, Result};

const RESEND_API_URL: &str = "https://api.resend.com/emails";

/// Sends completion, failure and daily report emails through the Resend API.
pub struct ResendNotifier {
    api_key: String,
    from: String,
    to: String,
    client: reqwest::Client,
}

impl ResendNotifier {
    #[must_use]
    pub fn new(api_key: &str, from: &str, to: &str) -> Self {
        Self {
            api_key: api_key.to_string(),
            from: from.to_string(),
            to: to.to_string(),
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
        }
    }

    async fn send_email(&self, subject: &str, html_body: &str) -> Result<()> {
        let payload = serde_json::json!({
            "from": self.from,
            "to": self.to,
            "subject": subject,
            "html": html_body,
        });
        let response = self
            .client
            .post(RESEND_API_URL)
            .header("Authorization", format!("Bearer {}", self.api_key))
            .header("Content-Type", "application/json")
            .json(&payload)
            .send()
            .await
            .map_err(|err| Error::Message(format!("failed to send email: {err}")))?;
        let status = response.status().as_u16();
        if status != 200 && status != 201 {
            return Err(Error::Message(format!(
                "resend API returned status {status}"
            )));
        }
        Ok(())
    }
}

fn go_duration_string(duration: Duration) -> String {
    format!("{duration:?}")
}

#[async_trait]
impl EmailNotifier for ResendNotifier {
    async fn send_job_completion(&self, summary: &str, duration: Duration) -> Result<()> {
        let subject = "✅ Hourglass CLI - Análise Concluída";
        let body = format!(
            "
<h1>Análise Concluída ✅</h1>

<p><strong>Resumo:</strong> {}</p>
<p><strong>Duração:</strong> {}</p>
<p><strong>Timestamp:</strong> {}</p>

<hr>
<p>Hourglass Rejections CLI</p>
",
            escape_html(summary),
            go_duration_string(duration),
            Local::now().to_rfc3339_opts(SecondsFormat::Secs, false)
        );
        self.send_email(subject, &body).await
    }

    async fn send_job_failure(&self, step: &str, err: &str) -> Result<()> {
        let subject = "❌ Hourglass CLI - Falha na Execução";
        let body = format!(
            "
<h1>Falha na Execução ❌</h1>

<p><strong>Etapa:</strong> {}</p>
<p><strong>Erro:</strong> {}</p>
<p><strong>Timestamp:</strong> {}</p>

<hr>
<p>Hourglass Rejections CLI</p>
",
            escape_html(step),
            escape_html(err),
            Local::now().to_rfc3339_opts(SecondsFormat::Secs, false)
        );
        self.send_email(subject, &body).await
    }

    async fn send_daily_report(&self, stats: &DailyStats) -> Result<()> {
        let mut sections_html = String::new();
        for (section, count) in &stats.sections {
            sections_html.push_str("<li><strong>");
            sections_html.push_str(&escape_html(section));
            sections_html.push_str(":</strong> ");
            sections_html.push_str(&count.to_string());
            sections_html.push_str(" rejections</li>\n");
        }
        let subject = "📊 Hourglass CLI - Relatório Diário";
        let date = stats.date.with_timezone(&Utc).format("%Y-%m-%d");
        let body = format!(
            "
<h1>Relatório Diário 📊</h1>

<p><strong>Date:</strong> {date}</p>
<p><strong>Total Jobs:</strong> {}</p>
<p><strong>Total Rejections:</strong> {}</p>

<h2>By Section:</h2>
<ul>
{sections_html}
</ul>

<hr>
<p>Hourglass Rejections CLI</p>
",
            stats.total_jobs, stats.total_rejections
        );
        self.send_email(subject, &body).await
    }
}
