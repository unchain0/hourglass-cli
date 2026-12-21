use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::time_util::go_time;

/// Canonical configurable sections and the single source of truth for names.
pub const ALL_SECTIONS: [&str; 4] = [
    "Mechanical Parts",
    "Field Ministry",
    "Public Witnessing",
    "Midweek Meeting",
];

/// Default notification feed types used when a caller does not filter.
pub const DEFAULT_NOTIFICATION_TYPES: [&str; 4] = ["mm", "ava", "fm", "pubwit"];

/// One rejection event reported for a person in a section.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Rejection {
    pub section: String,
    pub who: String,
    pub what: String,
    pub when: String,
    #[serde(with = "go_time")]
    pub timestamp: DateTime<Utc>,
}

/// Outcome of analysing one section.
#[derive(Debug, Clone)]
pub struct JobResult {
    pub section: String,
    pub total: usize,
    pub rejections: Vec<Rejection>,
    pub duration: std::time::Duration,
    pub error: Option<String>,
}

/// Daily aggregation used by the email daily report.
#[derive(Debug, Clone)]
pub struct DailyStats {
    pub date: DateTime<Utc>,
    pub total_jobs: usize,
    pub total_rejections: usize,
    pub sections: BTreeMap<String, usize>,
}

/// One row of `GET /scheduling/notifications/{from}_{to}[/{type}]`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
pub struct Notification {
    #[serde(default)]
    pub id: i64,
    #[serde(default, rename = "congregationId")]
    pub congregation_id: i64,
    #[serde(default)]
    pub date: String,
    #[serde(default)]
    pub classroom: i64,
    #[serde(default)]
    pub part: i64,
    #[serde(default, rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub flag: i64,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub assignee: i64,
}

impl Notification {
    #[must_use]
    pub fn is_declined(&self) -> bool {
        self.status.eq_ignore_ascii_case("declined")
    }

    #[must_use]
    pub fn into_rejection(self, section: &str) -> Rejection {
        let what = if self.kind.is_empty() {
            format!("{} {}", self.part, self.date)
        } else {
            format!("{} {} ({})", self.kind, self.part, self.date)
        };
        Rejection {
            section: section.to_string(),
            who: self.assignee.to_string(),
            what,
            when: self.date,
            timestamp: Utc::now(),
        }
    }
}

/// `GET /auth/webauthn/login/begin`.
#[derive(Debug, Clone, Deserialize)]
pub struct BeginResponse {
    #[serde(rename = "publicKey")]
    pub public_key: PublicKeyOptions,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PublicKeyOptions {
    pub challenge: String,
    #[serde(default)]
    pub timeout: i64,
    #[serde(rename = "rpId", default)]
    pub rp_id: String,
}

/// Credential file written by the Go daemon: `private_key` is base64 (std) of
/// a PKCS#8 DER P-256 key; `id` and `user_id` are base64url without padding.
#[derive(Clone, Deserialize, Serialize)]
pub struct Credential {
    pub id: String,
    pub private_key: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub rp_id: String,
    #[serde(default)]
    pub sign_count: u32,
    #[serde(default, with = "go_time_option")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default, with = "go_time_option")]
    pub last_used_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("id", &self.id)
            .field("private_key", &crate::redact::MASK)
            .field("public_key", &self.public_key)
            .field("user_id", &self.user_id)
            .field("user_name", &self.user_name)
            .field("rp_id", &self.rp_id)
            .field("sign_count", &self.sign_count)
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StoredCredentials {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub credentials: Vec<Credential>,
    #[serde(default, with = "go_time_option")]
    pub updated_at: Option<DateTime<Utc>>,
}

const fn default_version() -> u32 {
    1
}

/// Persisted auth cookies (`~/.hourglass-cli/auth-tokens.json`).
#[derive(Clone, Deserialize, Serialize, Default)]
pub struct Tokens {
    #[serde(default)]
    pub hg_login: String,
    #[serde(default)]
    pub xsrf_token: String,
    #[serde(default, with = "go_time_option")]
    pub expires_at: Option<DateTime<Utc>>,
    /// Origin the cookies were issued for; a token file without it is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tokens")
            .field(
                "hg_login",
                &if self.hg_login.is_empty() {
                    ""
                } else {
                    crate::redact::MASK
                },
            )
            .field(
                "xsrf_token",
                &if self.xsrf_token.is_empty() {
                    ""
                } else {
                    crate::redact::MASK
                },
            )
            .field("expires_at", &self.expires_at)
            .field("origin", &self.origin)
            .finish()
    }
}

impl Tokens {
    #[must_use]
    pub fn is_usable(&self) -> bool {
        !self.hg_login.is_empty() && !self.xsrf_token.is_empty()
    }

    #[must_use]
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|expires| now > expires)
    }

    #[must_use]
    pub fn is_near_expiry(&self, threshold: chrono::Duration, now: DateTime<Utc>) -> bool {
        self.expires_at
            .is_some_and(|expires| expires - now < threshold)
    }
}

impl StoredCredentials {
    #[must_use]
    pub fn first(&self) -> Option<&Credential> {
        self.credentials.first()
    }
}

use crate::time_util::go_time_option;

/// User payload from `GET /fsreport/users`.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct User {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub firstname: String,
    #[serde(default)]
    pub lastname: String,
    #[serde(default)]
    pub descriptor: String,
    #[serde(default)]
    pub appt: String,
    #[serde(default, with = "go_time_option")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default, with = "go_time_option")]
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct UsersResponse {
    #[serde(default)]
    pub users: Vec<User>,
}

/// Mechanical assignment row from `GET /scheduling/av_attendant/...`.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct AVAttendant {
    #[serde(default)]
    pub id: i64,
    #[serde(default, rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub assignee: Option<i64>,
    #[serde(default)]
    pub slot: i64,
    #[serde(default)]
    pub date: String,
    #[serde(default)]
    pub extra: bool,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub confirmed: bool,
    #[serde(default)]
    pub published: bool,
    #[serde(default, with = "go_time_option")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default, with = "go_time_option")]
    pub updated_at: Option<DateTime<Utc>>,
}

/// One assignee of a weekend meeting part.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct WeekendNotification {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub date: String,
    #[serde(default)]
    pub part: i64,
    #[serde(default)]
    pub flag: i64,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub assignee: Option<i64>,
}

/// One read-only row of the weekend schedule.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct WMScheduleEntry {
    pub role: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub part_id: i64,
    pub date: String,
    pub assignee_id: Option<i64>,
    pub assignee_name: String,
    pub status: String,
    pub source: String,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if requires a reference predicate"
)]
const fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct WMAssignment {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub assignee: Option<i64>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub date: String,
    #[serde(default)]
    pub extra: bool,
    #[serde(default)]
    pub confirmed: bool,
    #[serde(default)]
    pub published: bool,
    #[serde(default, with = "go_time_option")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default, with = "go_time_option")]
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct PrivilegeAssignment {
    #[serde(default)]
    pub id: i64,
    #[serde(default, rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub assignee: Option<i64>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub date: String,
    #[serde(default)]
    pub confirmed: bool,
    #[serde(default)]
    pub published: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct CheckRule {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub part: i64,
    #[serde(default)]
    pub assignment: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct Meeting {
    #[serde(default)]
    pub date: String,
    #[serde(default)]
    pub lgroup: i64,
    #[serde(default)]
    pub tgw: Vec<MeetingPart>,
    #[serde(default)]
    pub fm: Vec<MeetingPart>,
    #[serde(default)]
    pub lac: Vec<MeetingPart>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct MeetingPart {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub info: String,
    #[serde(default)]
    pub time: String,
    #[serde(default, rename = "type")]
    pub kind: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct DeclinedAssignment {
    pub id: i64,
    #[serde(rename = "type")]
    pub kind: String,
    pub date: String,
    pub part: i64,
    pub classroom: i64,
    pub assignment: String,
    pub assignee_id: i64,
    pub assignee_name: String,
    pub status: String,
    pub substitute_assigned: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct AVAttendantView {
    pub id: i64,
    #[serde(rename = "type")]
    pub kind: String,
    pub assignee_id: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assignee_name: String,
    pub slot: i64,
    pub date: String,
    pub extra: bool,
    pub status: String,
    pub confirmed: bool,
    pub published: bool,
    #[serde(with = "go_time_option")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(with = "go_time_option")]
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct MMAssignmentView {
    pub date: String,
    pub part_id: i64,
    pub title: String,
    pub flag: i64,
    pub assignee_id: i64,
    pub assignee_name: String,
    pub status: String,
    pub classroom: i64,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct MeetingView {
    pub date: String,
    pub lgroup: i64,
    #[serde(default)]
    pub tgw: Vec<MeetingPart>,
    #[serde(default)]
    pub fm: Vec<MeetingPart>,
    #[serde(default)]
    pub lac: Vec<MeetingPart>,
    #[serde(default)]
    pub assignments: Vec<MMAssignmentView>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct WMAssignmentView {
    pub id: i64,
    pub role: String,
    pub assignee_id: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assignee_name: String,
    pub status: String,
    pub date: String,
    pub extra: bool,
    pub confirmed: bool,
    pub published: bool,
    #[serde(with = "go_time_option")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(with = "go_time_option")]
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct PrivilegeAssignmentView {
    pub id: i64,
    #[serde(rename = "type")]
    pub kind: String,
    pub assignee_id: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assignee_name: String,
    pub status: String,
    pub date: String,
    pub confirmed: bool,
    pub published: bool,
}

/// One public witnessing location ("carrinho").
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct PWLocation {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub notes: String,
}

/// One publisher assignment in a public witnessing slot.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct PWSlot {
    #[serde(default)]
    pub id: i64,
    #[serde(default)]
    pub location_id: i64,
    #[serde(default)]
    pub datetime: String,
    #[serde(default)]
    pub duration: String,
    #[serde(default)]
    pub assignee_id: Option<i64>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub status: String,
}

/// Slot payload for `PUT /scheduling/pw/schedule?locID=`.
#[derive(Debug, Clone, Serialize, Default)]
pub struct PWSlotDraft {
    pub id: i64,
    pub location_id: i64,
    pub datetime: String,
    pub duration: String,
    pub assignee_id: Option<i64>,
    pub notes: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct CleanupRules {
    #[serde(default)]
    pub eligible_user_ids: Vec<i64>,
    #[serde(default)]
    pub types: Vec<String>,
    #[serde(default)]
    pub max_assignments_per_user_per_month: i64,
    #[serde(default)]
    pub disallow_same_date: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq, Eq)]
pub struct CleanupMutation {
    pub slot_id: i64,
    pub date: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub slot: i64,
    pub assignee_id: i64,
    pub assignee_name: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq, Eq)]
pub struct CleanupSkipped {
    pub slot_id: i64,
    pub date: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq, Eq)]
pub struct CleanupPlan {
    pub dry_run: bool,
    pub month: String,
    pub history_from: String,
    pub history_to: String,
    pub lgroup: i64,
    pub rules_digest: String,
    pub mutations: Vec<CleanupMutation>,
    pub skipped: Vec<CleanupSkipped>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub confirm: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq, Eq)]
pub struct AssignSwapParty {
    pub assignee_id: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assignee_name: String,
    pub date: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub slot: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq, Eq)]
pub struct AssignSwapResult {
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub applied: bool,
    pub slot_id: i64,
    pub lgroup: i64,
    pub before: AssignSwapParty,
    pub after: AssignSwapParty,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub confirm: String,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if requires a reference predicate"
)]
const fn is_false(value: &bool) -> bool {
    !*value
}
