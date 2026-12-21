use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::logger::{LoggerConfig, init_logging, parse_level};
use crate::{Error, Result};

/// OpenTelemetry export configuration.
#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    pub endpoint: String,
    pub headers: String,
    pub environment: String,
    pub service_name: String,
    pub release: String,
    pub level: String,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            headers: String::new(),
            environment: "production".into(),
            service_name: "hourglass-rejections-cli".into(),
            release: "1.0.0".into(),
            level: "info".into(),
        }
    }
}

struct LogRecord {
    timestamp_nanos: u128,
    level: &'static str,
    message: String,
    attributes: Vec<(String, Value)>,
}

/// Observability client backed by a local structured logger and best-effort
/// OTLP/HTTP export for logs and counters.
pub struct TelemetryClient {
    enabled: bool,
    endpoint: String,
    headers: Vec<(String, String)>,
    service_name: String,
    release: String,
    environment: String,
    error_counter: AtomicU64,
    message_counter: AtomicU64,
    pending: Mutex<Vec<LogRecord>>,
    agent: ureq::Agent,
}

impl std::fmt::Debug for TelemetryClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelemetryClient")
            .field("enabled", &self.enabled)
            .field("endpoint", &self.endpoint)
            .field("headers", &self.headers.len())
            .field("service_name", &self.service_name)
            .field("release", &self.release)
            .field("environment", &self.environment)
            .field("error_counter", &self.error_counter.load(Ordering::Relaxed))
            .field(
                "message_counter",
                &self.message_counter.load(Ordering::Relaxed),
            )
            .field(
                "pending",
                &self.pending.lock().map_or(0, |records| records.len()),
            )
            .field("agent", &"ureq::Agent")
            .finish()
    }
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos())
}

fn parse_headers(raw: &str) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((key, value)) = part.split_once('=') {
            headers.push((key.trim().to_string(), value.trim().to_string()));
        }
    }
    headers
}

impl TelemetryClient {
    #[must_use]
    pub fn new(cfg: TelemetryConfig) -> Self {
        init_logging(&LoggerConfig {
            level: cfg.level.clone(),
            ..LoggerConfig::default()
        });
        let enabled = !cfg.endpoint.is_empty();
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .build();
        Self {
            enabled,
            endpoint: cfg.endpoint.trim_end_matches('/').to_string(),
            headers: parse_headers(&cfg.headers),
            service_name: cfg.service_name,
            release: cfg.release,
            environment: cfg.environment,
            error_counter: AtomicU64::new(0),
            message_counter: AtomicU64::new(0),
            pending: Mutex::new(Vec::new()),
            agent,
        }
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    fn push(&self, level: &'static str, message: String, attributes: Vec<(String, Value)>) {
        if !self.enabled {
            return;
        }
        if let Ok(mut pending) = self.pending.lock() {
            pending.push(LogRecord {
                timestamp_nanos: now_nanos(),
                level,
                message,
                attributes,
            });
        }
    }

    /// Records an error through the structured logger and OTLP metrics.
    pub fn capture_error(&self, err: &dyn std::fmt::Display, extras: &[(&str, Value)]) {
        let message = err.to_string();
        let mut attributes = vec![("error.message".to_string(), json!(message))];
        for (key, value) in extras {
            attributes.push(((*key).to_string(), value.clone()));
        }
        tracing::error!(error.message = %message, extras = ?extras, "captured error");
        if self.enabled {
            self.error_counter.fetch_add(1, Ordering::Relaxed);
            self.push("ERROR", "captured error".into(), attributes);
        }
    }

    /// Records a message at the requested level.
    pub fn capture_message(&self, message: &str, level: &str) {
        if message.is_empty() {
            return;
        }
        match parse_level(level) {
            tracing::Level::DEBUG => tracing::debug!("{message}"),
            tracing::Level::WARN => tracing::warn!("{message}"),
            tracing::Level::ERROR => tracing::error!("{message}"),
            _ => tracing::info!("{message}"),
        }
        if self.enabled {
            self.message_counter.fetch_add(1, Ordering::Relaxed);
            self.push(
                "INFO",
                message.to_string(),
                vec![("level".to_string(), json!(level))],
            );
        }
    }

    fn resource(&self) -> Value {
        json!({
            "attributes": [
                {"key": "service.name", "value": {"stringValue": self.service_name}},
                {"key": "service.version", "value": {"stringValue": self.release}},
                {"key": "deployment.environment.name", "value": {"stringValue": self.environment}},
            ]
        })
    }

    fn post(&self, path: &str, body: &Value) -> Result<()> {
        let url = format!("{}{}", self.endpoint, path);
        let mut request = self
            .agent
            .post(&url)
            .set("Content-Type", "application/json");
        for (key, value) in &self.headers {
            request = request.set(key, value);
        }
        request
            .send_json(body)
            .map_err(|err| Error::Message(format!("otlp export: {err}")))?;
        Ok(())
    }

    /// Flushes buffered telemetry to the configured OTLP endpoint.
    pub fn flush(&self, _timeout: Duration) {
        if !self.enabled {
            return;
        }
        let records: Vec<LogRecord> = {
            let Ok(mut pending) = self.pending.lock() else {
                return;
            };
            std::mem::take(&mut *pending)
        };
        if !records.is_empty() {
            let log_records: Vec<Value> = records
                .iter()
                .map(|record| {
                    let severity = match record.level {
                        "ERROR" => 17,
                        "WARN" => 13,
                        "DEBUG" => 5,
                        _ => 9,
                    };
                    json!({
                        "timeUnixNano": record.timestamp_nanos.to_string(),
                        "severityNumber": severity,
                        "severityText": record.level,
                        "body": {"stringValue": record.message},
                        "attributes": record.attributes.iter().map(|(key, value)| {
                            let encoded = match value {
                                Value::String(text) => json!({"stringValue": text}),
                                Value::Bool(flag) => json!({"boolValue": flag}),
                                Value::Number(number) => json!({"intValue": number.to_string()}),
                                value @ (Value::Null | Value::Array(_) | Value::Object(_)) => {
                                    json!({"stringValue": value.to_string()})
                                }
                            };
                            json!({"key": key, "value": encoded})
                        }).collect::<Vec<_>>(),
                    })
                })
                .collect();
            let payload = json!({
                "resourceLogs": [{
                    "resource": self.resource(),
                    "scopeLogs": [{
                        "scope": {"name": "hourglass-rejections-cli/observability"},
                        "logRecords": log_records,
                    }]
                }]
            });
            let _ = self.post("/v1/logs", &payload);
        }
        let errors = self.error_counter.load(Ordering::Relaxed);
        let messages = self.message_counter.load(Ordering::Relaxed);
        if errors > 0 || messages > 0 {
            let time = now_nanos().to_string();
            let payload = json!({
                "resourceMetrics": [{
                    "resource": self.resource(),
                    "scopeMetrics": [{
                        "scope": {"name": "hourglass-rejections-cli/observability"},
                        "metrics": [
                            {
                                "name": "hourglass.errors.total",
                                "sum": {
                                    "isMonotonic": true,
                                    "aggregationTemporality": 2,
                                    "dataPoints": [{"asInt": errors.to_string(), "timeUnixNano": time}]
                                }
                            },
                            {
                                "name": "hourglass.messages.total",
                                "sum": {
                                    "isMonotonic": true,
                                    "aggregationTemporality": 2,
                                    "dataPoints": [{"asInt": messages.to_string(), "timeUnixNano": time}]
                                }
                            }
                        ]
                    }]
                }]
            });
            let _ = self.post("/v1/metrics", &payload);
        }
    }

    /// Stops telemetry and exports whatever is still buffered.
    pub fn close(&self) {
        self.flush(Duration::from_secs(5));
    }
}
