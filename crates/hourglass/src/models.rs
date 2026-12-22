//! API payload, scheduling, and credential models shared across the crate.
//!
//! Most structs mirror JSON responses from the Hourglass API and use serde
//! defaults so missing fields decode to neutral values.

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
    /// Name of the section that reported the rejection.
    pub section: String,
    /// Identifier of the rejected person as returned by the API.
    pub who: String,
    /// Human-readable summary of the rejected assignment.
    pub what: String,
    /// Date of the assignment the rejection refers to.
    pub when: String,
    /// Instant the rejection was observed.
    #[serde(with = "go_time")]
    pub timestamp: DateTime<Utc>,
}

/// Outcome of analysing one section.
#[derive(Debug, Clone)]
pub struct JobResult {
    /// Section the analysis ran against.
    pub section: String,
    /// Number of assignments examined.
    pub total: usize,
    /// Rejections discovered before the analysis finished.
    pub rejections: Vec<Rejection>,
    /// Wall-clock time spent processing the section.
    pub duration: std::time::Duration,
    /// Fatal error that stopped the section early, if any.
    pub error: Option<String>,
}

/// One row of `GET /scheduling/notifications/{from}_{to}[/{type}]`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
pub struct Notification {
    /// Notification id.
    #[serde(default)]
    pub id: i64,
    /// Congregation the notification belongs to.
    #[serde(default, rename = "congregationId")]
    pub congregation_id: i64,
    /// Date of the meeting or assignment.
    #[serde(default)]
    pub date: String,
    /// Classroom number for midweek parts, or zero when not applicable.
    #[serde(default)]
    pub classroom: i64,
    /// Part number or slot index.
    #[serde(default)]
    pub part: i64,
    /// Notification type such as `mm`, `ava`, or `fm`.
    #[serde(default, rename = "type")]
    pub kind: String,
    /// API-specific numeric flag.
    #[serde(default)]
    pub flag: i64,
    /// Assignment status such as `confirmed` or `declined`.
    #[serde(default)]
    pub status: String,
    /// Person id assigned to the notification.
    #[serde(default)]
    pub assignee: i64,
}

impl Notification {
    /// Returns whether the API marks the assignment as declined.
    #[must_use]
    pub fn is_declined(&self) -> bool {
        self.status.eq_ignore_ascii_case("declined")
    }

    /// Converts the notification into a rejection record attributed to `section`.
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
    /// WebAuthn challenge options returned by the server.
    #[serde(rename = "publicKey")]
    pub public_key: PublicKeyOptions,
}

/// `PublicKeyCredentialRequestOptions` subset returned by the login-begin endpoint.
#[derive(Debug, Clone, Deserialize)]
pub struct PublicKeyOptions {
    /// Base64url-encoded challenge for the authenticator.
    pub challenge: String,
    /// Preferred timeout in milliseconds, or zero when unspecified.
    #[serde(default)]
    pub timeout: i64,
    /// Relying-party id the challenge is bound to.
    #[serde(rename = "rpId", default)]
    pub rp_id: String,
}

/// Credential file written by the Go daemon: `private_key` is base64 (std) of
/// a PKCS#8 DER P-256 key; `id` and `user_id` are base64url without padding.
#[derive(Clone, Deserialize, Serialize)]
pub struct Credential {
    /// Credential id, base64url without padding.
    pub id: String,
    /// Base64 (standard) PKCS#8 DER P-256 private key.
    pub private_key: String,
    /// Companion public key, when the daemon recorded one.
    #[serde(default)]
    pub public_key: String,
    /// User id, base64url without padding.
    #[serde(default)]
    pub user_id: String,
    /// Optional display name of the credential owner.
    #[serde(default)]
    pub user_name: String,
    /// Relying-party id the credential is scoped to.
    #[serde(default)]
    pub rp_id: String,
    /// WebAuthn signature counter.
    #[serde(default)]
    pub sign_count: u32,
    /// Creation time, or `None` for the Go zero instant.
    #[serde(default, with = "go_time_option")]
    pub created_at: Option<DateTime<Utc>>,
    /// Last authentication time, or `None` when never used.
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

/// Collection of WebAuthn credentials persisted by the Go daemon.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StoredCredentials {
    /// Credential store schema version.
    #[serde(default = "default_version")]
    pub version: u32,
    /// Stored credentials in preference order.
    #[serde(default)]
    pub credentials: Vec<Credential>,
    /// Last update time, or `None` for the Go zero instant.
    #[serde(default, with = "go_time_option")]
    pub updated_at: Option<DateTime<Utc>>,
}

/// Returns the schema version assumed when a credential store omits it.
const fn default_version() -> u32 {
    1
}

/// Persisted auth cookies (`~/.hourglass-cli/auth-tokens.json`).
#[derive(Clone, Deserialize, Serialize, Default)]
pub struct Tokens {
    /// `hg_login` session cookie value.
    #[serde(default)]
    pub hg_login: String,
    /// Token sent with requests in the XSRF header.
    #[serde(default)]
    pub xsrf_token: String,
    /// Session expiry, or `None` when the server did not supply one.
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
    /// Returns whether both auth cookies are non-empty.
    #[must_use]
    pub const fn is_usable(&self) -> bool {
        !self.hg_login.is_empty() && !self.xsrf_token.is_empty()
    }

    /// Returns whether the session had expired by `now`.
    #[must_use]
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|expires| now > expires)
    }

    /// Returns whether the session expires less than `threshold` after `now`.
    #[must_use]
    pub fn is_near_expiry(&self, threshold: chrono::Duration, now: DateTime<Utc>) -> bool {
        self.expires_at
            .is_some_and(|expires| expires - now < threshold)
    }
}

impl StoredCredentials {
    /// Returns the first stored credential, if any.
    #[must_use]
    pub fn first(&self) -> Option<&Credential> {
        self.credentials.first()
    }
}

use crate::time_util::go_time_option;

/// User payload from `GET /fsreport/users`.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct User {
    /// User id.
    #[serde(default)]
    pub id: i64,
    /// Given name.
    #[serde(default)]
    pub firstname: String,
    /// Family name.
    #[serde(default)]
    pub lastname: String,
    /// Display descriptor used by the UI.
    #[serde(default)]
    pub descriptor: String,
    /// Appointment or privilege description.
    #[serde(default)]
    pub appt: String,
    /// Creation time, or `None` for the Go zero instant.
    #[serde(default, with = "go_time_option")]
    pub created_at: Option<DateTime<Utc>>,
    /// Last update time, or `None` for the Go zero instant.
    #[serde(default, with = "go_time_option")]
    pub updated_at: Option<DateTime<Utc>>,
}

/// Envelope returned by `GET /fsreport/users`.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct UsersResponse {
    /// Users in the response.
    #[serde(default)]
    pub users: Vec<User>,
}

/// Mechanical assignment row from `GET /scheduling/av_attendant/...`.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct AVAttendant {
    /// Assignment id.
    #[serde(default)]
    pub id: i64,
    /// Assignment type key.
    #[serde(default, rename = "type")]
    pub kind: String,
    /// Assigned person id, or `None` when unassigned.
    #[serde(default)]
    pub assignee: Option<i64>,
    /// Slot index within the meeting.
    #[serde(default)]
    pub slot: i64,
    /// Date of the assignment.
    #[serde(default)]
    pub date: String,
    /// Whether the assignment is an extra one.
    #[serde(default)]
    pub extra: bool,
    /// Assignment status.
    #[serde(default)]
    pub status: String,
    /// Whether the assignment is confirmed.
    #[serde(default)]
    pub confirmed: bool,
    /// Whether the assignment has been published.
    #[serde(default)]
    pub published: bool,
    /// Creation time, or `None` for the Go zero instant.
    #[serde(default, with = "go_time_option")]
    pub created_at: Option<DateTime<Utc>>,
    /// Last update time, or `None` for the Go zero instant.
    #[serde(default, with = "go_time_option")]
    pub updated_at: Option<DateTime<Utc>>,
}

/// One assignee of a weekend meeting part.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct WeekendNotification {
    /// Notification id.
    #[serde(default)]
    pub id: i64,
    /// Date of the weekend meeting.
    #[serde(default)]
    pub date: String,
    /// Part number within the meeting.
    #[serde(default)]
    pub part: i64,
    /// API-specific numeric flag.
    #[serde(default)]
    pub flag: i64,
    /// Assignment status.
    #[serde(default)]
    pub status: String,
    /// Assigned person id, or `None` when unassigned.
    #[serde(default)]
    pub assignee: Option<i64>,
}

/// One read-only row of the weekend schedule.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct WMScheduleEntry {
    /// Role key of the part in the weekend meeting.
    pub role: String,
    /// Part id, omitted from serialized output when zero.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub part_id: i64,
    /// Date of the part.
    pub date: String,
    /// Assigned person id, or `None` when unassigned.
    pub assignee_id: Option<i64>,
    /// Display name of the assigned person.
    pub assignee_name: String,
    /// Assignment status.
    pub status: String,
    /// Origin the row was read from.
    pub source: String,
}

/// Returns whether `value` is zero, for omitting it from serialized output.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if requires a reference predicate"
)]
const fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

/// Weekend meeting assignment row returned by the API.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct WMAssignment {
    /// Assignment id.
    #[serde(default)]
    pub id: i64,
    /// Role key in the weekend meeting.
    #[serde(default)]
    pub role: String,
    /// Assigned person id, or `None` when unassigned.
    #[serde(default)]
    pub assignee: Option<i64>,
    /// Assignment status.
    #[serde(default)]
    pub status: String,
    /// Date of the assignment.
    #[serde(default)]
    pub date: String,
    /// Whether the assignment is an extra one.
    #[serde(default)]
    pub extra: bool,
    /// Whether the assignment is confirmed.
    #[serde(default)]
    pub confirmed: bool,
    /// Whether the assignment has been published.
    #[serde(default)]
    pub published: bool,
    /// Creation time, or `None` for the Go zero instant.
    #[serde(default, with = "go_time_option")]
    pub created_at: Option<DateTime<Utc>>,
    /// Last update time, or `None` for the Go zero instant.
    #[serde(default, with = "go_time_option")]
    pub updated_at: Option<DateTime<Utc>>,
}

/// Privilege assignment row for a meeting or congregation role.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct PrivilegeAssignment {
    /// Assignment id.
    #[serde(default)]
    pub id: i64,
    /// Assignment type key.
    #[serde(default, rename = "type")]
    pub kind: String,
    /// Assigned person id, or `None` when unassigned.
    #[serde(default)]
    pub assignee: Option<i64>,
    /// Assignment status.
    #[serde(default)]
    pub status: String,
    /// Date of the assignment.
    #[serde(default)]
    pub date: String,
    /// Whether the assignment is confirmed.
    #[serde(default)]
    pub confirmed: bool,
    /// Whether the assignment has been published.
    #[serde(default)]
    pub published: bool,
}

/// Rule evaluated when checking meeting assignments.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct CheckRule {
    /// Rule id.
    #[serde(default)]
    pub id: i64,
    /// Rule identifier or expression.
    #[serde(default)]
    pub rule: String,
    /// Rule outcome status.
    #[serde(default)]
    pub status: String,
    /// Meeting part the rule applies to.
    #[serde(default)]
    pub part: i64,
    /// Assignment field or value the rule applies to.
    #[serde(default)]
    pub assignment: String,
}

/// Meeting with its parts grouped by section.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct Meeting {
    /// Meeting date.
    #[serde(default)]
    pub date: String,
    /// Life and ministry meeting group id.
    #[serde(default)]
    pub lgroup: i64,
    /// Treasures from God's Word parts.
    #[serde(default)]
    pub tgw: Vec<MeetingPart>,
    /// Field ministry parts.
    #[serde(default)]
    pub fm: Vec<MeetingPart>,
    /// Living as Christians parts.
    #[serde(default)]
    pub lac: Vec<MeetingPart>,
}

/// One meeting part with its display metadata.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct MeetingPart {
    /// Part id.
    #[serde(default)]
    pub id: i64,
    /// Part title.
    #[serde(default)]
    pub title: String,
    /// Additional part details.
    #[serde(default)]
    pub info: String,
    /// Scheduled time label.
    #[serde(default)]
    pub time: String,
    /// Part type key.
    #[serde(default, rename = "type")]
    pub kind: String,
}

/// Declined assignment row reported by the API.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct DeclinedAssignment {
    /// Assignment id.
    pub id: i64,
    /// Assignment type key.
    #[serde(rename = "type")]
    pub kind: String,
    /// Date of the assignment.
    pub date: String,
    /// Meeting part number.
    pub part: i64,
    /// Classroom number.
    pub classroom: i64,
    /// Assignment label.
    pub assignment: String,
    /// Assigned person id.
    pub assignee_id: i64,
    /// Display name of the assigned person.
    pub assignee_name: String,
    /// Assignment status.
    pub status: String,
    /// Whether a substitute has already been assigned.
    pub substitute_assigned: bool,
}

/// Enriched mechanical assignment view with resolved assignee details.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct AVAttendantView {
    /// Assignment id.
    pub id: i64,
    /// Assignment type key.
    #[serde(rename = "type")]
    pub kind: String,
    /// Assigned person id, or `None` when unassigned.
    pub assignee_id: Option<i64>,
    /// Display name of the assigned person, omitted when empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assignee_name: String,
    /// Slot index within the meeting.
    pub slot: i64,
    /// Date of the assignment.
    pub date: String,
    /// Whether the assignment is an extra one.
    pub extra: bool,
    /// Assignment status.
    pub status: String,
    /// Whether the assignment is confirmed.
    pub confirmed: bool,
    /// Whether the assignment has been published.
    pub published: bool,
    /// Creation time, or `None` for the Go zero instant.
    #[serde(with = "go_time_option")]
    pub created_at: Option<DateTime<Utc>>,
    /// Last update time, or `None` for the Go zero instant.
    #[serde(with = "go_time_option")]
    pub updated_at: Option<DateTime<Utc>>,
}

/// Enriched midweek meeting assignment view with resolved assignee details.
#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq, Eq)]
pub struct MMAssignmentView {
    /// Date of the assignment.
    pub date: String,
    /// Meeting part id.
    pub part_id: i64,
    /// Part title.
    pub title: String,
    /// API-specific numeric flag.
    pub flag: i64,
    /// Assigned person id.
    pub assignee_id: i64,
    /// Display name of the assigned person.
    pub assignee_name: String,
    /// Assignment status.
    pub status: String,
    /// Classroom number.
    pub classroom: i64,
}

/// Midweek meeting with its parts and enriched assignments.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct MeetingView {
    /// Meeting date.
    pub date: String,
    /// Life and ministry meeting group id.
    pub lgroup: i64,
    /// Treasures from God's Word parts.
    #[serde(default)]
    pub tgw: Vec<MeetingPart>,
    /// Field ministry parts.
    #[serde(default)]
    pub fm: Vec<MeetingPart>,
    /// Living as Christians parts.
    #[serde(default)]
    pub lac: Vec<MeetingPart>,
    /// Assignments attached to the meeting.
    #[serde(default)]
    pub assignments: Vec<MMAssignmentView>,
}

/// Enriched weekend meeting assignment view with resolved assignee details.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct WMAssignmentView {
    /// Assignment id.
    pub id: i64,
    /// Role key in the weekend meeting.
    pub role: String,
    /// Assigned person id, or `None` when unassigned.
    pub assignee_id: Option<i64>,
    /// Display name of the assigned person, omitted when empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assignee_name: String,
    /// Assignment status.
    pub status: String,
    /// Date of the assignment.
    pub date: String,
    /// Whether the assignment is an extra one.
    pub extra: bool,
    /// Whether the assignment is confirmed.
    pub confirmed: bool,
    /// Whether the assignment has been published.
    pub published: bool,
    /// Creation time, or `None` for the Go zero instant.
    #[serde(with = "go_time_option")]
    pub created_at: Option<DateTime<Utc>>,
    /// Last update time, or `None` for the Go zero instant.
    #[serde(with = "go_time_option")]
    pub updated_at: Option<DateTime<Utc>>,
}

/// Enriched privilege assignment view with resolved assignee details.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct PrivilegeAssignmentView {
    /// Assignment id.
    pub id: i64,
    /// Assignment type key.
    #[serde(rename = "type")]
    pub kind: String,
    /// Assigned person id, or `None` when unassigned.
    pub assignee_id: Option<i64>,
    /// Display name of the assigned person, omitted when empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assignee_name: String,
    /// Assignment status.
    pub status: String,
    /// Date of the assignment.
    pub date: String,
    /// Whether the assignment is confirmed.
    pub confirmed: bool,
    /// Whether the assignment has been published.
    pub published: bool,
}

/// One public witnessing location ("carrinho").
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct PWLocation {
    /// Location id.
    #[serde(default)]
    pub id: i64,
    /// Location name.
    #[serde(default)]
    pub name: String,
    /// Whether the location is disabled for scheduling.
    #[serde(default)]
    pub disabled: bool,
    /// Free-form location notes.
    #[serde(default)]
    pub notes: String,
}

/// One publisher assignment in a public witnessing slot.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct PWSlot {
    /// Slot id.
    #[serde(default)]
    pub id: i64,
    /// Public witnessing location id.
    #[serde(default)]
    pub location_id: i64,
    /// Slot start date and time.
    #[serde(default)]
    pub datetime: String,
    /// Slot duration as reported by the API.
    #[serde(default)]
    pub duration: String,
    /// Assigned person id, or `None` when unassigned.
    #[serde(default)]
    pub assignee_id: Option<i64>,
    /// Optional slot notes.
    #[serde(default)]
    pub notes: Option<String>,
    /// Slot status.
    #[serde(default)]
    pub status: String,
}

/// Slot payload for `PUT /scheduling/pw/schedule?locID=`.
#[derive(Debug, Clone, Serialize, Default)]
pub struct PWSlotDraft {
    /// Slot id, or zero for a new slot.
    pub id: i64,
    /// Public witnessing location id.
    pub location_id: i64,
    /// Slot start date and time.
    pub datetime: String,
    /// Slot duration.
    pub duration: String,
    /// Assigned person id, or `None` when unassigned.
    pub assignee_id: Option<i64>,
    /// Free-form slot notes.
    pub notes: String,
}

/// Guardrails applied when cleaning up stale assignments.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct CleanupRules {
    /// User ids eligible to receive cleaned-up assignments.
    #[serde(default)]
    pub eligible_user_ids: Vec<i64>,
    /// Assignment type keys considered by the cleanup.
    #[serde(default)]
    pub types: Vec<String>,
    /// Maximum cleanup assignments allowed per user per month.
    #[serde(default)]
    pub max_assignments_per_user_per_month: i64,
    /// Whether two cleaned-up assignments may not fall on the same date.
    #[serde(default)]
    pub disallow_same_date: bool,
}

/// One assignment mutation proposed or applied by a cleanup run.
#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq, Eq)]
pub struct CleanupMutation {
    /// Slot id being updated.
    pub slot_id: i64,
    /// Date of the assignment.
    pub date: String,
    /// Assignment type key.
    #[serde(rename = "type")]
    pub kind: String,
    /// Slot index.
    pub slot: i64,
    /// Person id the slot is assigned to.
    pub assignee_id: i64,
    /// Display name of the assigned person.
    pub assignee_name: String,
    /// Update timestamp reported by the API.
    pub updated_at: String,
}

/// Candidate cleanup skipped together with the reason it was not applied.
#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq, Eq)]
pub struct CleanupSkipped {
    /// Slot id that was skipped.
    pub slot_id: i64,
    /// Date of the skipped assignment.
    pub date: String,
    /// Assignment type key.
    #[serde(rename = "type")]
    pub kind: String,
    /// Human-readable reason the candidate was skipped.
    pub reason: String,
}

/// Full cleanup plan, including mutations, skips, and confirmation token.
#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq, Eq)]
pub struct CleanupPlan {
    /// Whether the plan was computed without applying mutations.
    pub dry_run: bool,
    /// Month the cleanup targets.
    pub month: String,
    /// Start of the history window used for guardrails.
    pub history_from: String,
    /// End of the history window used for guardrails.
    pub history_to: String,
    /// Life and ministry meeting group id.
    pub lgroup: i64,
    /// Digest of the rules used to build the plan.
    pub rules_digest: String,
    /// Mutations proposed by the cleanup.
    pub mutations: Vec<CleanupMutation>,
    /// Candidates skipped by the cleanup.
    pub skipped: Vec<CleanupSkipped>,
    /// Token required to apply the plan, omitted when empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub confirm: String,
}

/// Assignment state before or after a swap.
#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq, Eq)]
pub struct AssignSwapParty {
    /// Assigned person id, or `None` when unassigned.
    pub assignee_id: Option<i64>,
    /// Display name of the assigned person, omitted when empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub assignee_name: String,
    /// Date of the assignment.
    pub date: String,
    /// Assignment type key.
    #[serde(rename = "type")]
    pub kind: String,
    /// Slot index.
    pub slot: i64,
    /// Update timestamp reported by the API.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub updated_at: String,
}

/// Result of previewing or applying an assignment swap.
#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq, Eq)]
pub struct AssignSwapResult {
    /// Whether the swap was previewed without applying it.
    pub dry_run: bool,
    /// Whether the swap was applied, omitted when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub applied: bool,
    /// Slot id affected by the swap.
    pub slot_id: i64,
    /// Life and ministry meeting group id.
    pub lgroup: i64,
    /// Assignment state before the swap.
    pub before: AssignSwapParty,
    /// Assignment state after the swap.
    pub after: AssignSwapParty,
    /// Token required to apply the swap, omitted when empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub confirm: String,
}

/// Returns whether `value` is false, for omitting it from serialized output.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if requires a reference predicate"
)]
const fn is_false(value: &bool) -> bool {
    !*value
}

#[cfg(test)]
mod tests {
    use chrono::Duration as ChronoDuration;
    use serde_json::json;

    use super::*;
    use crate::redact::MASK;

    fn sample_credential() -> Credential {
        let created = DateTime::parse_from_rfc3339("2024-01-02T03:04:05Z")
            .expect("timestamp")
            .with_timezone(&Utc);
        Credential {
            id: "cred-id".into(),
            private_key: "SECRET-PRIVATE-KEY".into(),
            public_key: "public-key".into(),
            user_id: "user-id".into(),
            user_name: "Ada".into(),
            rp_id: crate::RP_ID.into(),
            sign_count: 7,
            created_at: Some(created),
            last_used_at: Some(created + ChronoDuration::seconds(60)),
        }
    }

    fn fixed_now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2024-01-02T03:04:05Z")
            .expect("timestamp")
            .with_timezone(&Utc)
    }

    #[test]
    fn notification_converts_to_rejection_with_and_without_kind() {
        let declined = Notification {
            part: 3,
            date: "2024-01-02".into(),
            kind: String::new(),
            status: "Declined".into(),
            assignee: 42,
            ..Notification::default()
        };
        assert!(declined.is_declined());
        let rejection = declined.into_rejection("Mechanical Parts");
        assert_eq!(rejection.section, "Mechanical Parts");
        assert_eq!(rejection.who, "42");
        assert_eq!(rejection.what, "3 2024-01-02");
        assert_eq!(rejection.when, "2024-01-02");
        assert!(rejection.timestamp > DateTime::<Utc>::UNIX_EPOCH);

        let confirmed = Notification {
            part: 5,
            date: "2024-01-03".into(),
            kind: "mm".into(),
            status: "confirmed".into(),
            assignee: 7,
            ..Notification::default()
        };
        assert!(!confirmed.is_declined());
        let rejection = confirmed.into_rejection("Midweek Meeting");
        assert_eq!(rejection.what, "mm 5 (2024-01-03)");
    }

    #[test]
    fn credential_debug_masks_private_key() {
        let credential = sample_credential();
        let rendered = format!("{credential:?}");
        assert!(rendered.contains("Credential"));
        assert!(rendered.contains(&format!("private_key: \"{MASK}\"")));
        assert!(!rendered.contains("SECRET-PRIVATE-KEY"));
        assert!(rendered.contains("Ada"));
    }

    #[test]
    fn stored_credentials_default_version_and_first() {
        let empty: StoredCredentials = serde_json::from_str("{}").expect("defaults");
        assert_eq!(empty.version, 1);
        assert!(empty.credentials.is_empty());
        assert!(empty.updated_at.is_none());
        assert!(empty.first().is_none());

        let explicit: StoredCredentials =
            serde_json::from_str(r#"{"version":2}"#).expect("explicit version");
        assert_eq!(explicit.version, 2);

        let stored = StoredCredentials {
            version: 1,
            credentials: vec![sample_credential()],
            updated_at: None,
        };
        assert_eq!(stored.first().expect("credential").id, "cred-id");
    }

    #[test]
    fn tokens_debug_masks_empty_and_present_cookies() {
        let empty = Tokens::default();
        let rendered = format!("{empty:?}");
        assert!(rendered.contains("hg_login: \"\""));
        assert!(rendered.contains("xsrf_token: \"\""));

        let tokens = Tokens {
            hg_login: "LOGIN_SECRET".into(),
            xsrf_token: "XSRF_SECRET".into(),
            expires_at: Some(fixed_now()),
            origin: Some("https://example.test".into()),
        };
        let rendered = format!("{tokens:?}");
        assert!(rendered.contains(&format!("hg_login: \"{MASK}\"")));
        assert!(rendered.contains(&format!("xsrf_token: \"{MASK}\"")));
        assert!(!rendered.contains("LOGIN_SECRET"));
        assert!(!rendered.contains("XSRF_SECRET"));
        assert!(rendered.contains("https://example.test"));
    }

    #[test]
    fn tokens_usable_and_expiry_checks_cover_all_states() {
        let now = fixed_now();
        let mut tokens = Tokens::default();
        assert!(!tokens.is_usable());
        assert!(!tokens.is_expired(now));
        assert!(!tokens.is_near_expiry(ChronoDuration::seconds(60), now));

        tokens.hg_login = "login".into();
        assert!(!tokens.is_usable());
        tokens.xsrf_token = "xsrf".into();
        assert!(tokens.is_usable());

        tokens.expires_at = Some(now - ChronoDuration::seconds(1));
        assert!(tokens.is_expired(now));
        tokens.expires_at = Some(now + ChronoDuration::seconds(120));
        assert!(!tokens.is_expired(now));

        tokens.expires_at = Some(now + ChronoDuration::seconds(30));
        assert!(tokens.is_near_expiry(ChronoDuration::seconds(60), now));
        tokens.expires_at = Some(now + ChronoDuration::seconds(120));
        assert!(!tokens.is_near_expiry(ChronoDuration::seconds(60), now));
    }

    #[test]
    fn conditional_serialization_omits_zero_and_false_fields() {
        let mut entry = WMScheduleEntry {
            role: "tgw".into(),
            part_id: 0,
            date: "2024-01-02".into(),
            assignee_id: None,
            assignee_name: String::new(),
            status: "pending".into(),
            source: "schedule".into(),
        };
        let value = serde_json::to_value(&entry).expect("serialize");
        assert!(value.get("part_id").is_none());
        entry.part_id = 4;
        let value = serde_json::to_value(&entry).expect("serialize");
        assert_eq!(value["part_id"], json!(4));

        let party = AssignSwapParty {
            assignee_id: None,
            assignee_name: String::new(),
            date: "2024-01-02".into(),
            kind: "mm".into(),
            slot: 1,
            updated_at: String::new(),
        };
        let result = AssignSwapResult {
            dry_run: true,
            applied: false,
            slot_id: 1,
            lgroup: 2,
            before: party.clone(),
            after: party,
            confirm: String::new(),
        };
        let value = serde_json::to_value(&result).expect("serialize");
        assert!(value.get("applied").is_none());
        assert!(value.get("confirm").is_none());

        let applied = AssignSwapResult {
            applied: true,
            confirm: "token".into(),
            ..result
        };
        let value = serde_json::to_value(&applied).expect("serialize");
        assert_eq!(value["applied"], json!(true));
        assert_eq!(value["confirm"], json!("token"));
    }
}
