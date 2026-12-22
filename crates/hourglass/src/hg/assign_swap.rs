use std::fmt::Write as _;

use chrono::{DateTime, Datelike as _, Duration, Months, NaiveDate, Utc};
use sha2::{Digest as _, Sha256};

use crate::Error;
use crate::hg::enrich::{lookup_optional_user_name, lookup_user_name};
use crate::models::{AVAttendant, AssignSwapParty, AssignSwapResult, User};
use crate::time_util::{is_zero, rfc3339_nano};

/// Returns the row version used to bind writes: RFC 3339 update time when present, else the date.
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

/// Formats the leading `chars` hexadecimal characters of `bytes`.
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

/// Builds a dry-run preview of reassigning a slot to `target_user` with a version-bound token.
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

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use chrono::NaiveDate;

    use super::*;
    use crate::time_util::zero_datetime;

    fn sample_user(id: i64, first: &str, last: &str, descriptor: &str) -> User {
        User {
            id,
            firstname: first.into(),
            lastname: last.into(),
            descriptor: descriptor.into(),
            ..User::default()
        }
    }

    fn sample_row(assignee: Option<i64>, updated_at: Option<DateTime<Utc>>) -> AVAttendant {
        AVAttendant {
            id: 7,
            kind: "ava".into(),
            assignee,
            slot: 2,
            date: "2026-03-01".into(),
            updated_at,
            ..AVAttendant::default()
        }
    }

    #[test]
    fn version_prefers_update_time_and_falls_back_to_date() {
        let stamp = NaiveDate::from_ymd_opt(2026, 3, 2)
            .expect("date")
            .and_hms_opt(4, 5, 6)
            .expect("time")
            .and_utc();
        assert_eq!(
            assign_swap_version(&sample_row(None, Some(stamp))),
            "2026-03-02T04:05:06Z"
        );
        assert_eq!(assign_swap_version(&sample_row(None, None)), "2026-03-01");
        assert_eq!(
            assign_swap_version(&sample_row(None, Some(zero_datetime()))),
            "2026-03-01"
        );
    }

    #[test]
    fn preview_uses_current_and_target_users() {
        let users: HashMap<i64, User> = [
            (1, sample_user(1, "Ana", "Silva", "Ana Silva")),
            (2, sample_user(2, "Bruno", "Costa", "Bruno Costa")),
        ]
        .into_iter()
        .collect();
        let row = sample_row(Some(1), None);
        let preview = build_assign_swap_preview(&row, &users[&2], 12, &users);
        assert!(preview.dry_run);
        assert!(!preview.applied);
        assert_eq!(preview.before.assignee_name, "Ana Silva");
        assert_eq!(preview.after.assignee_name, "Bruno Costa");
        assert_eq!(preview.confirm.len(), 32);

        let empty = HashMap::new();
        let unassigned = build_assign_swap_preview(&sample_row(None, None), &users[&2], 12, &empty);
        assert_eq!(unassigned.before.assignee_name, "");
        assert_eq!(unassigned.after.assignee_name, "User 2");
        assert_eq!(
            unassigned.confirm,
            assign_swap_confirm_token(7, 0, 2, "2026-03-01")
        );
    }

    #[test]
    fn resolve_user_ref_handles_ids_names_and_errors() {
        let users = vec![
            sample_user(1, "Ana", "Silva", "Ana S"),
            sample_user(2, "Bruno", "Costa", "Bruno C"),
            sample_user(3, "Ana", "Silva", "Other"),
        ];
        assert_eq!(resolve_user_ref(" 1 ", &users).expect("id").id, 1);
        assert_eq!(resolve_user_ref("ana s", &users).expect("descriptor").id, 1);
        assert_eq!(resolve_user_ref("BRUNO COSTA", &users).expect("name").id, 2);
        resolve_user_ref("  ", &users).expect_err("empty");
        resolve_user_ref("99", &users).expect_err("unknown id");
        resolve_user_ref("missing", &users).expect_err("unknown name");
        resolve_user_ref("Ana Silva", &users).expect_err("ambiguous");
    }

    #[test]
    fn default_range_handles_regular_and_overflow_dates() {
        let now = NaiveDate::from_ymd_opt(2026, 1, 15)
            .expect("date")
            .and_hms_opt(0, 0, 0)
            .expect("time")
            .and_utc();
        assert_eq!(
            default_assign_swap_range(now),
            ("2025-12-16".to_string(), "2027-01-15".to_string())
        );

        let max = NaiveDate::MAX.and_hms_opt(0, 0, 0).expect("time").and_utc();
        let (start, end) = default_assign_swap_range(max);
        assert_eq!(end, NaiveDate::MAX.format("%Y-%m-%d").to_string());
        assert_eq!(
            start,
            (NaiveDate::MAX - Duration::days(30))
                .format("%Y-%m-%d")
                .to_string()
        );
    }

    #[test]
    fn hex_prefix_handles_short_and_long_limits() {
        assert_eq!(hex_prefix(&[0x0a, 0xff], 4), "0aff");
        assert_eq!(hex_prefix(&[0x0a, 0xff], 1), "0");
        assert_eq!(hex_prefix(&[], 4), "");
        assert_eq!(hex_prefix(&[0xab], 0), "");
    }
}
