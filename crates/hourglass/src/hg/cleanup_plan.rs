use std::collections::{HashMap, HashSet};

use chrono::{Datelike as _, Months, NaiveDate};
use sha2::{Digest as _, Sha256};

use crate::hg::assign_swap::hex_prefix;
use crate::hg::enrich::index_users_by_id;
use crate::models::{
    AVAttendant, CleanupMutation, CleanupPlan, CleanupRules, CleanupSkipped, User,
};
use crate::time_util::{is_zero, rfc3339_nano};
use crate::{Error, Result};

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

fn is_unsent_cleanup_status(status: &str) -> bool {
    let status = status.trim().to_lowercase();
    matches!(
        status.as_str(),
        "" | "naoenviado" | "não enviado" | "pending" | "esperando"
    )
}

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

fn count_eligible(
    rows: &[AVAttendant],
    allowed: &HashSet<String>,
    eligible: &HashSet<i64>,
) -> HashMap<i64, i64> {
    let mut counts = HashMap::new();
    for row in rows {
        if let Some(assignee) = row.assignee {
            if allowed.contains(&row.kind) && eligible.contains(&assignee) {
                *counts.entry(assignee).or_insert(0) += 1;
            }
        }
    }
    counts
}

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

struct Planner {
    rules: CleanupRules,
    allowed: HashSet<String>,
    names: HashMap<i64, String>,
    historical: HashMap<i64, i64>,
    month_counts: HashMap<i64, i64>,
    dates_by_user: HashMap<i64, HashSet<String>>,
}

impl Planner {
    fn apply_row(&mut self, plan: &mut CleanupPlan, row: &AVAttendant) {
        let reason = cleanup_skip_reason(row, &self.allowed);
        if !reason.is_empty() {
            plan.skipped.push(CleanupSkipped {
                slot_id: row.id,
                date: row.date.clone(),
                kind: row.kind.clone(),
                reason: reason.to_string(),
            });
            return;
        }
        let Some(candidate) = choose_cleanup_candidate(
            &self.rules,
            &self.historical,
            &self.month_counts,
            &self.dates_by_user,
            &row.date,
        ) else {
            plan.skipped.push(CleanupSkipped {
                slot_id: row.id,
                date: row.date.clone(),
                kind: row.kind.clone(),
                reason: "no_eligible_candidate".into(),
            });
            return;
        };
        let Some(updated_at) = row.updated_at.filter(|value| !is_zero(value)) else {
            plan.skipped.push(CleanupSkipped {
                slot_id: row.id,
                date: row.date.clone(),
                kind: row.kind.clone(),
                reason: "missing_version".into(),
            });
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
    validate_cleanup_rules(rules)?;
    if history_months < 1 {
        return Err(Error::Message("history months must be at least 1".into()));
    }
    let month_index = u32::try_from(history_months).unwrap_or(u32::MAX);
    let normalized = NaiveDate::from_ymd_opt(month.year(), month.month(), 1)
        .ok_or_else(|| Error::Message("invalid month".into()))?;
    let history_from = normalized
        .checked_sub_months(Months::new(month_index))
        .unwrap_or(normalized);
    let history_to = normalized - chrono::Duration::days(1);
    let mut plan = CleanupPlan {
        dry_run: true,
        month: normalized.format("%Y-%m").to_string(),
        history_from: history_from.format("%Y-%m-%d").to_string(),
        history_to: history_to.format("%Y-%m-%d").to_string(),
        lgroup,
        rules_digest: cleanup_rules_digest(rules),
        mutations: Vec::new(),
        skipped: Vec::new(),
        confirm: String::new(),
    };
    let allowed: HashSet<String> = rules.types.iter().cloned().collect();
    let eligible: HashSet<i64> = rules.eligible_user_ids.iter().copied().collect();
    let index = index_users_by_id(users);
    let names: HashMap<i64, String> = users
        .iter()
        .map(|user| {
            (
                user.id,
                crate::hg::enrich::lookup_user_name(&index, user.id),
            )
        })
        .collect();
    let historical = count_eligible(history, &allowed, &eligible);
    let (month_counts, dates_by_user) = monthly_usage(target, &allowed, &eligible);
    let mut planner = Planner {
        rules: rules.clone(),
        allowed,
        names,
        historical,
        month_counts,
        dates_by_user,
    };
    let mut rows = target.to_vec();
    rows.sort_by(|left, right| {
        left.date
            .cmp(&right.date)
            .then_with(|| left.slot.cmp(&right.slot))
            .then_with(|| left.id.cmp(&right.id))
    });
    for row in &rows {
        planner.apply_row(&mut plan, row);
    }
    plan.confirm = cleanup_plan_confirm_token(&plan);
    Ok(plan)
}
