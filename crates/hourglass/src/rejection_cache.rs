use std::sync::{Mutex, PoisonError};

use chrono::{DateTime, Utc};

use crate::models::Rejection;

#[derive(Default)]
struct State {
    last_result: Vec<Rejection>,
    last_check: Option<DateTime<Utc>>,
}

/// In-memory snapshot cache used to suppress duplicate notifications.
#[derive(Default)]
pub struct RejectionCache {
    state: Mutex<State>,
}

fn canonicalize(rejections: &[Rejection]) -> Vec<Rejection> {
    let mut canonical = rejections.to_vec();
    canonical.sort_by(|left, right| {
        left.section
            .cmp(&right.section)
            .then_with(|| left.who.cmp(&right.who))
            .then_with(|| left.what.cmp(&right.what))
    });
    canonical
}

impl RejectionCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reports whether the provided rejections differ from the cached snapshot.
    pub fn has_changes(&self, new_rejections: &[Rejection]) -> bool {
        let canonical = canonicalize(new_rejections);
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Utc::now();

        if state.last_result.is_empty() && !canonical.is_empty() {
            state.last_result = canonical;
            state.last_check = Some(now);
            return true;
        }

        if canonical.is_empty() && state.last_result.is_empty() {
            state.last_check = Some(now);
            return false;
        }

        if canonical.len() != state.last_result.len() {
            state.last_result = canonical;
            state.last_check = Some(now);
            return true;
        }

        let changed = canonical.iter().zip(&state.last_result).any(|(new, old)| {
            new.section != old.section || new.who != old.who || new.what != old.what
        });
        if changed {
            state.last_result = canonical;
            state.last_check = Some(now);
            return true;
        }

        state.last_check = Some(now);
        drop(state);
        tracing::info!(
            last_check = %now,
            rejections_count = canonical.len(),
            "no changes detected since last check, skipping notification"
        );
        false
    }

    #[must_use]
    pub fn last_check(&self) -> Option<DateTime<Utc>> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_check
    }

    pub fn reset(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.last_result.clear();
    }
}
