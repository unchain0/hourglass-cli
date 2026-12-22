use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Local, Utc};
use tokio::sync::OnceCell;

use crate::Result;
use crate::hg::client::Client;
use crate::hg::enrich::{
    friendly_type_name, index_users_by_id, lookup_user_name, midweek_flag_name,
    part_titles_from_meetings,
};
use crate::models::{ALL_SECTIONS, JobResult, Notification, Rejection, User};

/// Analyzes one scheduling section for declined assignments.
#[async_trait]
pub trait SectionAnalyzer: Send + Sync {
    /// Analyzes a canonical or legacy section name into a job result.
    async fn analyze_section(&self, section: &str) -> Result<JobResult>;
}

/// ISO date layout used for API range query bounds.
const ISO_DATE_LAYOUT: &str = "%Y-%m-%d";

/// Uses the Hourglass REST API to detect rejections.
pub struct APIAnalyzer {
    /// HTTP client used for all Hourglass API calls.
    client: Arc<Client>,
    /// Cached user index shared across section analyses.
    users: OnceCell<std::result::Result<HashMap<i64, User>, String>>,
    /// Congregation id used when fetching midweek meetings.
    congregation_id: i64,
    /// Look-ahead window in days for notification queries.
    days_to_look_ahead: i64,
}

impl APIAnalyzer {
    /// Creates an analyzer with the default congregation and a two-year look-ahead.
    #[must_use]
    pub fn new(client: Arc<Client>) -> Self {
        Self {
            client,
            users: OnceCell::new(),
            congregation_id: 48092,
            days_to_look_ahead: 730,
        }
    }

    /// Overrides the congregation id used for midweek meeting lookups.
    pub const fn set_congregation_id(&mut self, id: i64) {
        self.congregation_id = id;
    }

    /// Overrides how many days ahead notification queries extend.
    pub const fn set_days_to_look_ahead(&mut self, days: i64) {
        self.days_to_look_ahead = days;
    }

    /// Fetches the user index once and caches either the index or its error text.
    async fn cached_users(&self) -> std::result::Result<&HashMap<i64, User>, &String> {
        let cell = self
            .users
            .get_or_init(|| async {
                match self.client.get_users().await {
                    Ok(users) => Ok(index_users_by_id(&users)),
                    Err(err) => Err(err.to_string()),
                }
            })
            .await;
        cell.as_ref()
    }

    /// Returns the current date and look-ahead end date as ISO date strings.
    fn analysis_range(&self) -> (String, String) {
        let now = Local::now();
        let start = now.format(ISO_DATE_LAYOUT).to_string();
        let end = (now + ChronoDuration::days(self.days_to_look_ahead))
            .format(ISO_DATE_LAYOUT)
            .to_string();
        (start, end)
    }

    /// Fetches declined notifications of one type and maps them to rejections.
    async fn analyze_generic_notifications(
        &self,
        section_name: &str,
        notification_type: &str,
        users: &HashMap<i64, User>,
    ) -> Result<Vec<Rejection>> {
        let (start, end) = self.analysis_range();
        let notifications = self
            .client
            .get_notifications(&start, &end, notification_type)
            .await?;
        let timestamp = Utc::now();
        Ok(map_declined_notifications(
            &notifications,
            section_name,
            timestamp,
            users,
            &|notification| friendly_type_name(&notification.kind),
        ))
    }

    /// Fetches midweek declines and resolves part titles from the meeting schedule.
    async fn analyze_midweek(&self, users: &HashMap<i64, User>) -> Result<Vec<Rejection>> {
        let (start, end) = self.analysis_range();
        let notifications = self.client.get_notifications(&start, &end, "mm").await?;
        let meetings = self
            .client
            .get_meetings(&start, &end, self.congregation_id)
            .await?;
        let part_titles = part_titles_from_meetings(&meetings);
        let timestamp = Utc::now();
        Ok(map_declined_notifications(
            &notifications,
            "Midweek Meeting",
            timestamp,
            users,
            &|notification| {
                if let Some(title) = part_titles.get(&notification.part)
                    && !title.is_empty()
                {
                    return title.clone();
                }
                midweek_flag_name(notification.flag)
            },
        ))
    }

    /// Analyzes every canonical section, skipping sections whose analysis call errors.
    pub async fn analyze_all_sections(&self) -> Vec<JobResult> {
        let mut results = Vec::new();
        for section in ALL_SECTIONS {
            results.extend(self.analyze_section(section).await);
        }
        results
    }

    /// Dispatches canonical and legacy section aliases to their analyzer.
    async fn analyze_named_section(
        &self,
        section: &str,
        users: &HashMap<i64, User>,
    ) -> Option<Result<Vec<Rejection>>> {
        match section {
            "Mechanical Parts" | "avattendant" | "Partes Mecânicas" => Some(
                self.analyze_generic_notifications("Mechanical Parts", "ava", users)
                    .await,
            ),
            "Field Ministry" | "fsMeeting" | "Campo" => Some(
                self.analyze_generic_notifications("Field Ministry", "fm", users)
                    .await,
            ),
            "Public Witnessing" | "publicWitnessing" | "Testemunho Público" => Some(
                self.analyze_generic_notifications("Public Witnessing", "pubwit", users)
                    .await,
            ),
            "Midweek Meeting" | "midweekMeeting" | "Reunião Meio de Semana" => {
                Some(self.analyze_midweek(users).await)
            }
            _ => None,
        }
    }
}

/// Builds a job result carrying a section-level error.
fn error_result(section: &str, duration: std::time::Duration, error: String) -> JobResult {
    JobResult {
        section: section.to_string(),
        total: 0,
        rejections: Vec::new(),
        duration,
        error: Some(error),
    }
}

#[async_trait]
impl SectionAnalyzer for APIAnalyzer {
    async fn analyze_section(&self, section: &str) -> Result<JobResult> {
        let start = Instant::now();
        let users = match self.cached_users().await {
            Ok(users) => users,
            Err(err) => {
                return Ok(error_result(
                    section,
                    start.elapsed(),
                    format!("failed to load users: {err}"),
                ));
            }
        };
        let Some(outcome) = self.analyze_named_section(section, users).await else {
            return Ok(error_result(
                section,
                start.elapsed(),
                format!("unknown section: {section}"),
            ));
        };
        Ok(match outcome {
            Ok(rejections) => JobResult {
                section: section.to_string(),
                total: rejections.len(),
                rejections,
                duration: start.elapsed(),
                error: None,
            },
            Err(err) => error_result(
                section,
                start.elapsed(),
                format!("failed to analyze section {section}: {err}"),
            ),
        })
    }
}

/// Filters declined notifications, deduplicates them by section/who/what/when, and maps titles.
fn map_declined_notifications(
    notifications: &[Notification],
    section_name: &str,
    timestamp: chrono::DateTime<Utc>,
    users: &HashMap<i64, User>,
    resolve_title: &dyn Fn(&Notification) -> String,
) -> Vec<Rejection> {
    let mut rejections = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for notification in notifications {
        if notification.status != "declined" {
            continue;
        }
        let rejection = Rejection {
            section: section_name.to_string(),
            who: lookup_user_name(users, notification.assignee),
            what: resolve_title(notification),
            when: notification.date.clone(),
            timestamp,
        };
        let key = format!(
            "{}|{}|{}|{}",
            rejection.section, rejection.who, rejection.what, rejection.when
        );
        if seen.insert(key) {
            rejections.push(rejection);
        }
    }
    rejections
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::{method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    const NOTIFICATION_PATTERN: &str = r"^/api/v0\.2/scheduling/notifications/.*$";
    const MEETING_PATTERN: &str = r"^/api/v0\.2/scheduling/mm/meeting/.*$";

    fn client_for(server: &MockServer) -> Arc<Client> {
        Arc::new(Client::with_base(&server.uri()).expect("client"))
    }

    async fn mount_users(server: &MockServer, users: serde_json::Value) {
        Mock::given(method("GET"))
            .and(path("/api/v0.2/fsreport/users"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"users": users})),
            )
            .mount(server)
            .await;
    }

    async fn mount_notifications(server: &MockServer, body: serde_json::Value) {
        Mock::given(method("GET"))
            .and(path_regex(NOTIFICATION_PATTERN))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(server)
            .await;
    }

    async fn mount_meetings(server: &MockServer, body: serde_json::Value) {
        Mock::given(method("GET"))
            .and(path_regex(MEETING_PATTERN))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(server)
            .await;
    }

    fn declined_notifications() -> serde_json::Value {
        serde_json::json!([
            {"id": 1, "date": "2026-03-01", "part": 1, "type": "mm", "flag": 10, "status": "declined", "assignee": 1, "classroom": 1},
            {"id": 2, "date": "2026-03-02", "part": 2, "type": "mm", "flag": 30, "status": "declined", "assignee": 1, "classroom": 1},
            {"id": 3, "date": "2026-03-02", "part": 2, "type": "mm", "flag": 30, "status": "declined", "assignee": 1, "classroom": 1},
            {"id": 4, "date": "2026-03-03", "part": 3, "type": "mm", "flag": 20, "status": "pending", "assignee": 1, "classroom": 1}
        ])
    }

    #[tokio::test]
    async fn analyze_all_sections_returns_every_canonical_section() {
        let server = MockServer::start().await;
        mount_users(&server, serde_json::json!([{"id": 1, "descriptor": "Ana"}])).await;
        mount_notifications(&server, declined_notifications()).await;
        mount_meetings(
            &server,
            serde_json::json!([{
                "date": "2026-03-01",
                "lgroup": 7,
                "tgw": [{"id": 1, "title": "Bible Talk"}, {"id": 2, "title": ""}],
                "fm": [],
                "lac": []
            }]),
        )
        .await;
        let analyzer = APIAnalyzer::new(client_for(&server));
        let results = analyzer.analyze_all_sections().await;
        assert_eq!(results.len(), ALL_SECTIONS.len());
        for (result, expected) in results.iter().zip(ALL_SECTIONS) {
            assert_eq!(result.section, expected);
            assert!(result.error.is_none(), "{result:?}");
            assert!(result.total >= 1);
        }
    }

    #[tokio::test]
    async fn aliases_dispatch_and_setters_override_defaults() {
        let server = MockServer::start().await;
        mount_users(&server, serde_json::json!([])).await;
        mount_notifications(&server, serde_json::json!([])).await;
        mount_meetings(&server, serde_json::json!([])).await;
        let mut analyzer = APIAnalyzer::new(client_for(&server));
        analyzer.set_congregation_id(123);
        analyzer.set_days_to_look_ahead(7);
        assert_eq!(analyzer.congregation_id, 123);
        assert_eq!(analyzer.days_to_look_ahead, 7);
        for section in [
            "Mechanical Parts",
            "avattendant",
            "Partes Mecânicas",
            "Field Ministry",
            "fsMeeting",
            "Campo",
            "Public Witnessing",
            "publicWitnessing",
            "Testemunho Público",
            "Midweek Meeting",
            "midweekMeeting",
            "Reunião Meio de Semana",
        ] {
            let result = analyzer.analyze_section(section).await.expect("result");
            assert_eq!(result.section, section);
            assert!(result.error.is_none(), "{result:?}");
        }
        let unknown = analyzer.analyze_section("unknown").await.expect("result");
        assert_eq!(unknown.error.as_deref(), Some("unknown section: unknown"));
    }

    #[tokio::test]
    async fn reports_user_load_and_notification_errors() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/fsreport/users"))
            .respond_with(ResponseTemplate::new(500).set_body_string("down"))
            .mount(&server)
            .await;
        let analyzer = APIAnalyzer::new(client_for(&server));
        let result = analyzer
            .analyze_section("Mechanical Parts")
            .await
            .expect("result");
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|msg| msg.contains("failed to load users"))
        );
    }

    #[tokio::test]
    async fn reports_notification_fetch_errors() {
        let server = MockServer::start().await;
        mount_users(&server, serde_json::json!([])).await;
        Mock::given(method("GET"))
            .and(path_regex(NOTIFICATION_PATTERN))
            .respond_with(ResponseTemplate::new(500).set_body_string("down"))
            .mount(&server)
            .await;
        let analyzer = APIAnalyzer::new(client_for(&server));
        for section in ["Mechanical Parts", "Field Ministry", "Midweek Meeting"] {
            let result = analyzer.analyze_section(section).await.expect("result");
            let message = result.error.expect("error");
            assert!(message.contains("failed to analyze section"), "{message}");
        }
    }

    #[tokio::test]
    async fn reports_meeting_fetch_errors_for_midweek() {
        let server = MockServer::start().await;
        mount_users(&server, serde_json::json!([])).await;
        mount_notifications(&server, serde_json::json!([])).await;
        Mock::given(method("GET"))
            .and(path_regex(MEETING_PATTERN))
            .respond_with(ResponseTemplate::new(500).set_body_string("down"))
            .mount(&server)
            .await;
        let analyzer = APIAnalyzer::new(client_for(&server));
        let result = analyzer
            .analyze_section("Midweek Meeting")
            .await
            .expect("result");
        let message = result.error.expect("error");
        assert!(message.contains("failed to analyze section"), "{message}");
    }
}
