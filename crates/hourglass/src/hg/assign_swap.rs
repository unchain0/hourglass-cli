use std::fmt::Write as _;

use chrono::{DateTime, Datelike as _, Duration, Months, NaiveDate, Utc};
use sha2::{Digest as _, Sha256};

use crate::Error;
use crate::hg::enrich::{lookup_optional_user_name, lookup_user_name};
use crate::models::{AVAttendant, AssignSwapParty, AssignSwapResult, User};
use crate::time_util::{is_zero, rfc3339_nano};

#[must_use]
pub fn assign_swap_version(row: &AVAttendant) -> String {
    match row.updated_at {
        Some(updated_at) if !is_zero(&updated_at) => rfc3339_nano(updated_at),
        _ => row.date.clone(),
    }
}

/// Deterministic confirm token derived from slot, assignees and version.
#[must_use]
pub fn assign_swap_confirm_token(
    slot_id: i64,
    current_assignee: i64,
    target_assignee: i64,
    version: &str,
) -> String {
    let payload = format!("{slot_id}|{current_assignee}|{target_assignee}|{version}");
    let digest = Sha256::digest(payload.as_bytes());
    hex_prefix(&digest, 32)
}

#[must_use]
pub fn hex_prefix(bytes: &[u8], chars: usize) -> String {
    let mut out = String::with_capacity(chars);
    for byte in bytes {
        if out.len() >= chars {
            break;
        }
        let _ = write!(out, "{byte:02x}");
    }
    out.truncate(chars);
    out
}

#[must_use]
pub fn build_assign_swap_preview(
    row: &AVAttendant,
    target_user: &User,
    lgroup: i64,
    users: &std::collections::HashMap<i64, User>,
) -> AssignSwapResult {
    let target_id = target_user.id;
    let version = assign_swap_version(row);
    let current_id = row.assignee.unwrap_or(0);
    AssignSwapResult {
        dry_run: true,
        applied: false,
        slot_id: row.id,
        lgroup,
        before: AssignSwapParty {
            assignee_id: row.assignee,
            assignee_name: lookup_optional_user_name(users, row.assignee),
            date: row.date.clone(),
            kind: row.kind.clone(),
            slot: row.slot,
            updated_at: version.clone(),
        },
        after: AssignSwapParty {
            assignee_id: Some(target_id),
            assignee_name: lookup_user_name(users, target_id),
            date: row.date.clone(),
            kind: row.kind.clone(),
            slot: row.slot,
            updated_at: version.clone(),
        },
        confirm: assign_swap_confirm_token(row.id, current_id, target_id, &version),
    }
}

/// Resolves a user id or case-insensitive descriptor/full name.
pub fn resolve_user_ref(reference: &str, users: &[User]) -> std::result::Result<User, Error> {
    let reference = reference.trim();
    if reference.is_empty() {
        return Err(Error::Message("target user is required".into()));
    }
    if let Ok(id) = reference.parse::<i64>() {
        return users
            .iter()
            .find(|user| user.id == id)
            .cloned()
            .ok_or_else(|| Error::Message(format!("unknown user id {id}")));
    }
    let lower = reference.to_lowercase();
    let matches: Vec<&User> = users
        .iter()
        .filter(|user| {
            let full = format!("{} {}", user.firstname, user.lastname)
                .trim()
                .to_lowercase();
            user.descriptor.to_lowercase() == lower || full == lower
        })
        .collect();
    match matches.len() {
        0 => Err(Error::Message(format!("unknown user {reference:?}"))),
        1 => Ok(matches[0].clone()),
        _ => Err(Error::Message(format!("ambiguous user {reference:?}"))),
    }
}

/// Default search window when `--from`/`--until` are omitted.
#[must_use]
pub fn default_assign_swap_range(now: DateTime<Utc>) -> (String, String) {
    let start = now.date_naive() - Duration::days(30);
    let end = now
        .date_naive()
        .checked_add_months(Months::new(12))
        .unwrap_or_else(|| {
            let year = now.date_naive().year() + 1;
            NaiveDate::from_ymd_opt(year, now.date_naive().month(), now.date_naive().day())
                .unwrap_or_else(|| now.date_naive())
        });
    (
        start.format("%Y-%m-%d").to_string(),
        end.format("%Y-%m-%d").to_string(),
    )
}
