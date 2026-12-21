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

#[async_trait]
pub trait SectionAnalyzer: Send + Sync {
    async fn analyze_section(&self, section: &str) -> Result<JobResult>;
}

const ISO_DATE_LAYOUT: &str = "%Y-%m-%d";

/// Uses the Hourglass REST API to detect rejections.
pub struct APIAnalyzer {
    client: Arc<Client>,
    users: OnceCell<std::result::Result<HashMap<i64, User>, String>>,
    congregation_id: i64,
    days_to_look_ahead: i64,
}

impl APIAnalyzer {
    #[must_use]
    pub fn new(client: Arc<Client>) -> Self {
        Self {
            client,
            users: OnceCell::new(),
            congregation_id: 48092,
            days_to_look_ahead: 730,
        }
    }

    pub const fn set_congregation_id(&mut self, id: i64) {
        self.congregation_id = id;
    }

    pub const fn set_days_to_look_ahead(&mut self, days: i64) {
        self.days_to_look_ahead = days;
    }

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

    fn analysis_range(&self) -> (String, String) {
        let now = Local::now();
        let start = now.format(ISO_DATE_LAYOUT).to_string();
        let end = (now + ChronoDuration::days(self.days_to_look_ahead))
            .format(ISO_DATE_LAYOUT)
            .to_string();
        (start, end)
    }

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
                if let Some(title) = part_titles.get(&notification.part) {
                    if !title.is_empty() {
                        return title.clone();
                    }
                }
                midweek_flag_name(notification.flag)
            },
        ))
    }

    pub async fn analyze_all_sections(&self) -> Vec<JobResult> {
        let mut results = Vec::new();
        for section in ALL_SECTIONS {
            if let Ok(result) = self.analyze_section(section).await {
                results.push(result);
            }
        }
        results
    }
}

#[async_trait]
impl SectionAnalyzer for APIAnalyzer {
    async fn analyze_section(&self, section: &str) -> Result<JobResult> {
        let start = Instant::now();
        let users = match self.cached_users().await {
            Ok(users) => users,
            Err(err) => {
                return Ok(JobResult {
                    section: section.to_string(),
                    total: 0,
                    rejections: Vec::new(),
                    duration: start.elapsed(),
                    error: Some(format!("failed to load users: {err}")),
                });
            }
        };
        let outcome: std::result::Result<Vec<Rejection>, crate::Error> = match section {
            "Mechanical Parts" | "avattendant" | "Partes Mecânicas" => {
                self.analyze_generic_notifications("Mechanical Parts", "ava", users)
                    .await
            }
            "Field Ministry" | "fsMeeting" | "Campo" => {
                self.analyze_generic_notifications("Field Ministry", "fm", users)
                    .await
            }
            "Public Witnessing" | "publicWitnessing" | "Testemunho Público" => {
                self.analyze_generic_notifications("Public Witnessing", "pubwit", users)
                    .await
            }
            "Midweek Meeting" | "midweekMeeting" | "Reunião Meio de Semana" => {
                self.analyze_midweek(users).await
            }
            _ => {
                return Ok(JobResult {
                    section: section.to_string(),
                    total: 0,
                    rejections: Vec::new(),
                    duration: start.elapsed(),
                    error: Some(format!("unknown section: {section}")),
                });
            }
        };
        match outcome {
            Ok(rejections) => Ok(JobResult {
                section: section.to_string(),
                total: rejections.len(),
                rejections,
                duration: start.elapsed(),
                error: None,
            }),
            Err(err) => Ok(JobResult {
                section: section.to_string(),
                total: 0,
                rejections: Vec::new(),
                duration: start.elapsed(),
                error: Some(format!("failed to analyze section {section}: {err}")),
            }),
        }
    }
}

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
