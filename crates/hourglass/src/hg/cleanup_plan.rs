use std::collections::{HashMap, HashSet};

use chrono::{Datelike as _, Months, NaiveDate};
use sha2::{Digest as _, Sha256};

use crate::hg::assign_swap::hex_prefix;
use crate::hg::enrich::{index_users_by_id, lookup_user_name};
use crate::models::{
    AVAttendant, CleanupMutation, CleanupPlan, CleanupRules, CleanupSkipped, User,
};
use crate::time_util::{is_zero, rfc3339_nano};
use crate::{Error, Result};

/// Ensures required rule lists are present and the monthly cap is non-negative.
fn validate_cleanup_rules(rules: &CleanupRules) -> Result<()> {
    if rules.eligible_user_ids.is_empty() {
        return Err(Error::Message("eligible_user_ids is required".into()));
    }
    if rules.types.is_empty() {
        return Err(Error::Message("types is required".into()));
    }
    if rules.max_assignments_per_user_per_month < 0 {
        return Err(Error::Message(
            "max_assignments_per_user_per_month cannot be negative".into(),
        ));
    }
    Ok(())
}

/// Returns a stable digest without exposing policy contents in confirm tokens.
#[must_use]
pub fn cleanup_rules_digest(rules: &CleanupRules) -> String {
    let mut users = rules.eligible_user_ids.clone();
    users.sort_unstable();
    let mut types = rules.types.clone();
    types.sort();
    let users_text = users
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    let types_text = types.join(" ");
    let payload = format!(
        "[{users_text}]|[{types_text}]|{}|{}",
        rules.max_assignments_per_user_per_month, rules.disallow_same_date
    );
    let digest = Sha256::digest(payload.as_bytes());
    hex_prefix(&digest, 32)
}

/// Binds a preview to its canonical plan inputs and target mutations.
#[must_use]
pub fn cleanup_plan_confirm_token(plan: &CleanupPlan) -> String {
    let mut fields = vec![
        "cleanup-v1".to_string(),
        plan.month.clone(),
        plan.history_from.clone(),
        plan.history_to.clone(),
        plan.lgroup.to_string(),
        plan.rules_digest.clone(),
    ];
    for mutation in &plan.mutations {
        fields.push(format!(
            "{}|{}|{}|{}|{}|{}",
            mutation.slot_id,
            mutation.date,
            mutation.kind,
            mutation.slot,
            mutation.assignee_id,
            mutation.updated_at
        ));
    }
    let digest = Sha256::digest(fields.join("\n").as_bytes());
    hex_prefix(&digest, 32)
}

/// Reports whether a slot status counts as not yet sent.
fn is_unsent_cleanup_status(status: &str) -> bool {
    let status = status.trim().to_lowercase();
    matches!(
        status.as_str(),
        "" | "naoenviado" | "não enviado" | "pending" | "esperando"
    )
}

/// Returns why a row cannot be cleaned up, or an empty string when eligible.
fn cleanup_skip_reason(row: &AVAttendant, allowed: &HashSet<String>) -> &'static str {
    if !allowed.contains(&row.kind) {
        "type_not_allowed"
    } else if row.assignee.is_some() {
        "already_assigned"
    } else if row.extra {
        "extra"
    } else if row.published {
        "published"
    } else if row.confirmed {
        "confirmed"
    } else if !is_unsent_cleanup_status(&row.status) {
        "status_not_unsent"
    } else {
        ""
    }
}

/// Counts historical assignments per eligible user for allowed slot types.
fn count_eligible(
    rows: &[AVAttendant],
    allowed: &HashSet<String>,
    eligible: &HashSet<i64>,
) -> HashMap<i64, i64> {
    let mut counts = HashMap::new();
    for row in rows {
        if let Some(assignee) = row.assignee
            && allowed.contains(&row.kind)
            && eligible.contains(&assignee)
        {
            *counts.entry(assignee).or_insert(0) += 1;
        }
    }
    counts
}

/// Tracks per-user assignment counts and distinct dates in the target month.
fn monthly_usage(
    rows: &[AVAttendant],
    allowed: &HashSet<String>,
    eligible: &HashSet<i64>,
) -> (HashMap<i64, i64>, HashMap<i64, HashSet<String>>) {
    let mut counts = HashMap::new();
    let mut dates: HashMap<i64, HashSet<String>> = HashMap::new();
    for row in rows {
        let Some(assignee) = row.assignee else {
            continue;
        };
        if !allowed.contains(&row.kind) || !eligible.contains(&assignee) {
            continue;
        }
        *counts.entry(assignee).or_insert(0) += 1;
        dates.entry(assignee).or_default().insert(row.date.clone());
    }
    (counts, dates)
}

/// Picks the least-used eligible user satisfying the monthly cap and same-date rules.
fn choose_cleanup_candidate(
    rules: &CleanupRules,
    historical: &HashMap<i64, i64>,
    monthly: &HashMap<i64, i64>,
    dates_by_user: &HashMap<i64, HashSet<String>>,
    date: &str,
) -> Option<i64> {
    let mut candidates = rules.eligible_user_ids.clone();
    candidates.sort_by_key(|id| {
        (
            historical.get(id).copied().unwrap_or(0),
            monthly.get(id).copied().unwrap_or(0),
            *id,
        )
    });
    for id in candidates {
        let count = monthly.get(&id).copied().unwrap_or(0);
        if rules.max_assignments_per_user_per_month > 0
            && count >= rules.max_assignments_per_user_per_month
        {
            continue;
        }
        if rules.disallow_same_date
            && dates_by_user
                .get(&id)
                .is_some_and(|dates| dates.contains(date))
        {
            continue;
        }
        return Some(id);
    }
    None
}

/// Mutable planning state for one cleanup run.
struct Planner {
    /// Rules controlling eligibility, caps and date constraints.
    rules: CleanupRules,
    /// Allowed slot types derived from the rules.
    allowed: HashSet<String>,
    /// Display names keyed by user id.
    names: HashMap<i64, String>,
    /// Historical assignment counts used for rotation ordering.
    historical: HashMap<i64, i64>,
    /// Assignments already placed this month per user.
    month_counts: HashMap<i64, i64>,
    /// Dates already used this month per user.
    dates_by_user: HashMap<i64, HashSet<String>>,
}

impl Planner {
    /// Records a skipped row with the given reason.
    fn push_skipped(plan: &mut CleanupPlan, row: &AVAttendant, reason: &str) {
        plan.skipped.push(CleanupSkipped {
            slot_id: row.id,
            date: row.date.clone(),
            kind: row.kind.clone(),
            reason: reason.to_string(),
        });
    }

    /// Applies target rows in deterministic date, slot and id order.
    fn apply_rows(&mut self, plan: &mut CleanupPlan, target: &[AVAttendant]) {
        let mut rows = target.to_vec();
        rows.sort_by(|left, right| {
            left.date
                .cmp(&right.date)
                .then_with(|| left.slot.cmp(&right.slot))
                .then_with(|| left.id.cmp(&right.id))
        });
        for row in &rows {
            self.apply_row(plan, row);
        }
    }

    /// Applies one target row, recording a mutation or skip reason.
    fn apply_row(&mut self, plan: &mut CleanupPlan, row: &AVAttendant) {
        let reason = cleanup_skip_reason(row, &self.allowed);
        if !reason.is_empty() {
            Self::push_skipped(plan, row, reason);
            return;
        }
        let Some(candidate) = choose_cleanup_candidate(
            &self.rules,
            &self.historical,
            &self.month_counts,
            &self.dates_by_user,
            &row.date,
        ) else {
            Self::push_skipped(plan, row, "no_eligible_candidate");
            return;
        };
        let Some(updated_at) = row.updated_at.filter(|value| !is_zero(value)) else {
            Self::push_skipped(plan, row, "missing_version");
            return;
        };
        plan.mutations.push(CleanupMutation {
            slot_id: row.id,
            date: row.date.clone(),
            kind: row.kind.clone(),
            slot: row.slot,
            assignee_id: candidate,
            assignee_name: self.names.get(&candidate).cloned().unwrap_or_default(),
            updated_at: rfc3339_nano(updated_at),
        });
        *self.month_counts.entry(candidate).or_insert(0) += 1;
        self.dates_by_user
            .entry(candidate)
            .or_default()
            .insert(row.date.clone());
    }
}

/// Validates rules and resolves the normalized month plus its history window.
fn cleanup_window(
    month: NaiveDate,
    rules: &CleanupRules,
    history_months: i64,
) -> Result<(NaiveDate, NaiveDate, NaiveDate)> {
    validate_cleanup_rules(rules)?;
    if history_months < 1 {
        return Err(Error::Message("history months must be at least 1".into()));
    }
    let month_index = u32::try_from(history_months).unwrap_or(u32::MAX);
    let normalized = NaiveDate::from_ymd_opt(month.year(), month.month(), 1).unwrap_or(month);
    let history_from = normalized
        .checked_sub_months(Months::new(month_index))
        .unwrap_or(normalized);
    let history_to = normalized - chrono::Duration::days(1);
    Ok((normalized, history_from, history_to))
}

/// Creates an empty preview plan for the given month window.
fn new_cleanup_plan(
    normalized: NaiveDate,
    history_from: NaiveDate,
    history_to: NaiveDate,
    lgroup: i64,
    rules: &CleanupRules,
) -> CleanupPlan {
    CleanupPlan {
        dry_run: true,
        month: normalized.format("%Y-%m").to_string(),
        history_from: history_from.format("%Y-%m-%d").to_string(),
        history_to: history_to.format("%Y-%m-%d").to_string(),
        lgroup,
        rules_digest: cleanup_rules_digest(rules),
        mutations: Vec::new(),
        skipped: Vec::new(),
        confirm: String::new(),
    }
}

/// Builds planner state from users, history and target rows.
fn build_planner(
    rules: &CleanupRules,
    history: &[AVAttendant],
    target: &[AVAttendant],
    users: &[User],
) -> Planner {
    let allowed: HashSet<String> = rules.types.iter().cloned().collect();
    let eligible: HashSet<i64> = rules.eligible_user_ids.iter().copied().collect();
    let index = index_users_by_id(users);
    let names: HashMap<i64, String> = users
        .iter()
        .map(|user| (user.id, lookup_user_name(&index, user.id)))
        .collect();
    let historical = count_eligible(history, &allowed, &eligible);
    let (month_counts, dates_by_user) = monthly_usage(target, &allowed, &eligible);
    Planner {
        rules: rules.clone(),
        allowed,
        names,
        historical,
        month_counts,
        dates_by_user,
    }
}

/// Builds a deterministic, preview-first cleanup rotation plan for one month.
pub fn build_cleanup_plan(
    month: NaiveDate,
    history: &[AVAttendant],
    target: &[AVAttendant],
    users: &[User],
    rules: &CleanupRules,
    history_months: i64,
    lgroup: i64,
) -> Result<CleanupPlan> {
    let (normalized, history_from, history_to) = cleanup_window(month, rules, history_months)?;
    let mut plan = new_cleanup_plan(normalized, history_from, history_to, lgroup, rules);
    let mut planner = build_planner(rules, history, target, users);
    planner.apply_rows(&mut plan, target);
    plan.confirm = cleanup_plan_confirm_token(&plan);
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, Utc};

    use super::*;
    use crate::time_util::zero_datetime;

    fn user(id: i64, descriptor: &str) -> User {
        User {
            id,
            descriptor: descriptor.into(),
            ..User::default()
        }
    }

    fn rules(
        eligible_user_ids: Vec<i64>,
        types: Vec<&str>,
        max: i64,
        disallow_same_date: bool,
    ) -> CleanupRules {
        CleanupRules {
            eligible_user_ids,
            types: types.into_iter().map(str::to_string).collect(),
            max_assignments_per_user_per_month: max,
            disallow_same_date,
        }
    }

    fn stamp() -> DateTime<Utc> {
        NaiveDate::from_ymd_opt(2026, 2, 20)
            .expect("date")
            .and_hms_opt(1, 2, 3)
            .expect("time")
            .and_utc()
    }

    fn row(id: i64, date: &str, slot: i64) -> AVAttendant {
        AVAttendant {
            id,
            kind: "ava".into(),
            date: date.into(),
            slot,
            status: "pending".into(),
            updated_at: Some(stamp()),
            ..AVAttendant::default()
        }
    }

    fn month() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 3, 15).expect("date")
    }

    #[test]
    fn validates_rules_history_and_month_window() {
        let target: Vec<AVAttendant> = Vec::new();
        let users: Vec<User> = Vec::new();
        let bad_users = rules(Vec::new(), vec!["ava"], 0, false);
        let err =
            build_cleanup_plan(month(), &[], &target, &users, &bad_users, 1, 1).expect_err("users");
        assert!(err.to_string().contains("eligible_user_ids"), "{err}");
        let bad_types = rules(vec![1], Vec::new(), 0, false);
        let err =
            build_cleanup_plan(month(), &[], &target, &users, &bad_types, 1, 1).expect_err("types");
        assert!(err.to_string().contains("types"), "{err}");
        let negative = rules(vec![1], vec!["ava"], -1, false);
        build_cleanup_plan(month(), &[], &target, &users, &negative, 1, 1).expect_err("negative");
        let valid = rules(vec![1], vec!["ava"], 0, false);
        let err =
            build_cleanup_plan(month(), &[], &target, &users, &valid, 0, 1).expect_err("history");
        assert!(err.to_string().contains("history months"), "{err}");

        let plan =
            build_cleanup_plan(month(), &[], &target, &users, &valid, i64::MAX, 4).expect("plan");
        assert_eq!(plan.month, "2026-03");
        assert_eq!(plan.history_from, "2026-03-01");
        assert_eq!(plan.history_to, "2026-02-28");
        assert_eq!(plan.lgroup, 4);
        assert_eq!(plan.confirm.len(), 32);
    }

    #[test]
    fn helper_predicates_cover_all_skip_reasons() {
        for status in ["", "naoenviado", "não enviado", "pending", "esperando"] {
            assert!(is_unsent_cleanup_status(status), "{status}");
        }
        assert!(!is_unsent_cleanup_status("sent"));
        let allowed: HashSet<String> = HashSet::from(["ava".to_string()]);
        let mut base = row(1, "2026-03-01", 1);
        base.kind = "video".into();
        assert_eq!(cleanup_skip_reason(&base, &allowed), "type_not_allowed");
        let mut assigned = row(2, "2026-03-01", 1);
        assigned.assignee = Some(1);
        assert_eq!(cleanup_skip_reason(&assigned, &allowed), "already_assigned");
        let mut extra = row(3, "2026-03-01", 1);
        extra.extra = true;
        assert_eq!(cleanup_skip_reason(&extra, &allowed), "extra");
        let mut published = row(4, "2026-03-01", 1);
        published.published = true;
        assert_eq!(cleanup_skip_reason(&published, &allowed), "published");
        let mut confirmed = row(5, "2026-03-01", 1);
        confirmed.confirmed = true;
        assert_eq!(cleanup_skip_reason(&confirmed, &allowed), "confirmed");
        let mut sent = row(6, "2026-03-01", 1);
        sent.status = "sent".into();
        assert_eq!(cleanup_skip_reason(&sent, &allowed), "status_not_unsent");
        assert_eq!(cleanup_skip_reason(&row(7, "2026-03-01", 1), &allowed), "");
    }

    #[test]
    fn usage_helpers_count_only_allowed_and_eligible_rows() {
        let allowed: HashSet<String> = HashSet::from(["ava".to_string()]);
        let eligible: HashSet<i64> = HashSet::from([1]);
        let mut wrong_kind = row(1, "2026-03-01", 1);
        wrong_kind.assignee = Some(1);
        wrong_kind.kind = "video".into();
        let mut wrong_user = row(2, "2026-03-01", 1);
        wrong_user.assignee = Some(2);
        let mut good = row(3, "2026-03-01", 1);
        good.assignee = Some(1);
        let mut duplicate = row(4, "2026-03-01", 2);
        duplicate.assignee = Some(1);
        let rows = vec![
            row(0, "2026-03-01", 0),
            wrong_kind,
            wrong_user,
            good,
            duplicate,
        ];
        let counts = count_eligible(&rows, &allowed, &eligible);
        assert_eq!(counts.get(&1), Some(&2));
        assert_eq!(counts.len(), 1);
        let (monthly, dates) = monthly_usage(&rows, &allowed, &eligible);
        assert_eq!(monthly.get(&1), Some(&2));
        assert_eq!(dates.get(&1).map(HashSet::len), Some(1));
    }

    #[test]
    fn candidate_selection_respects_ordering_caps_and_dates() {
        let unlimited = rules(vec![1, 2], vec!["ava"], 0, false);
        let historical: HashMap<i64, i64> = [(1, 2), (2, 1)].into_iter().collect();
        let monthly: HashMap<i64, i64> = [(1, 1), (2, 0)].into_iter().collect();
        let empty_dates = HashMap::new();
        assert_eq!(
            choose_cleanup_candidate(
                &unlimited,
                &historical,
                &monthly,
                &empty_dates,
                "2026-03-01"
            ),
            Some(2)
        );
        assert_eq!(
            choose_cleanup_candidate(
                &unlimited,
                &HashMap::new(),
                &HashMap::new(),
                &empty_dates,
                "d"
            ),
            Some(1)
        );

        let capped = rules(vec![1, 2], vec!["ava"], 1, false);
        let full: HashMap<i64, i64> = [(1, 1), (2, 1)].into_iter().collect();
        assert_eq!(
            choose_cleanup_candidate(&capped, &historical, &full, &empty_dates, "d"),
            None
        );
        let partial: HashMap<i64, i64> = [(1, 1), (2, 0)].into_iter().collect();
        assert_eq!(
            choose_cleanup_candidate(&capped, &historical, &partial, &empty_dates, "d"),
            Some(2)
        );

        let dated = rules(vec![1], vec!["ava"], 0, true);
        let used_dates: HashMap<i64, HashSet<String>> =
            HashMap::from([(1, HashSet::from(["2026-03-01".to_string()]))]);
        assert_eq!(
            choose_cleanup_candidate(
                &dated,
                &HashMap::new(),
                &HashMap::new(),
                &used_dates,
                "2026-03-01"
            ),
            None
        );
        assert_eq!(
            choose_cleanup_candidate(
                &dated,
                &HashMap::new(),
                &HashMap::new(),
                &used_dates,
                "2026-03-02"
            ),
            Some(1)
        );
        assert_eq!(
            choose_cleanup_candidate(&dated, &HashMap::new(), &HashMap::new(), &empty_dates, "d"),
            Some(1)
        );
    }

    #[test]
    fn build_plan_records_mutations_and_skips() {
        let users = vec![user(1, "Ana"), user(2, "Bruno")];
        let rules = rules(vec![1, 2], vec!["ava"], 2, true);
        let mut assigned = row(1, "2026-03-04", 2);
        assigned.assignee = Some(2);
        let mut wrong_kind = row(2, "2026-03-02", 3);
        wrong_kind.kind = "video".into();
        let mut extra = row(3, "2026-03-02", 4);
        extra.extra = true;
        let mut no_version = row(4, "2026-03-02", 1);
        no_version.updated_at = None;
        let mut zero_version = row(5, "2026-03-03", 1);
        zero_version.updated_at = Some(zero_datetime());
        let target = vec![
            row(10, "2026-03-02", 2),
            row(9, "2026-03-02", 1),
            assigned,
            wrong_kind,
            extra,
            no_version,
            zero_version,
        ];
        let plan = build_cleanup_plan(month(), &[], &target, &users, &rules, 2, 9).expect("plan");
        assert_eq!(plan.mutations.len(), 2);
        assert_eq!(plan.mutations[0].slot_id, 9);
        assert_eq!(plan.mutations[0].assignee_name, "Ana");
        assert_eq!(plan.mutations[1].slot_id, 10);
        assert_eq!(plan.mutations[1].assignee_name, "Bruno");
        let reasons: Vec<&str> = plan
            .skipped
            .iter()
            .map(|skip| skip.reason.as_str())
            .collect();
        assert_eq!(
            reasons,
            vec![
                "missing_version",
                "type_not_allowed",
                "extra",
                "missing_version",
                "already_assigned"
            ]
        );
        assert_eq!(
            cleanup_rules_digest(&rules),
            cleanup_rules_digest(&rules.clone())
        );
    }

    #[test]
    fn build_plan_handles_no_candidate_and_missing_name() {
        let rules = rules(vec![99], vec!["ava"], 1, false);
        let target = vec![row(1, "2026-03-02", 1), row(2, "2026-03-03", 1)];
        let plan = build_cleanup_plan(month(), &[], &target, &[], &rules, 1, 1).expect("plan");
        assert_eq!(plan.mutations.len(), 1);
        assert_eq!(plan.mutations[0].assignee_id, 99);
        assert_eq!(plan.mutations[0].assignee_name, "");
        assert_eq!(plan.skipped.len(), 1);
        assert_eq!(plan.skipped[0].reason, "no_eligible_candidate");
    }

    #[test]
    fn confirm_token_changes_with_mutations() {
        let plan = CleanupPlan {
            month: "2026-03".into(),
            history_from: "2026-01-01".into(),
            history_to: "2026-02-28".into(),
            lgroup: 1,
            rules_digest: "abc".into(),
            ..CleanupPlan::default()
        };
        let empty_token = cleanup_plan_confirm_token(&plan);
        let with_mutation = CleanupPlan {
            mutations: vec![CleanupMutation {
                slot_id: 1,
                date: "2026-03-01".into(),
                kind: "ava".into(),
                slot: 2,
                assignee_id: 3,
                updated_at: "2026-02-01T00:00:00Z".into(),
                ..CleanupMutation::default()
            }],
            ..plan
        };
        assert_ne!(empty_token, cleanup_plan_confirm_token(&with_mutation));
    }
}
