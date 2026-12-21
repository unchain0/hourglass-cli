use crate::{Error, Result};

/// Policy for outgoing HTTP calls (mirrors the Go CLI's transport blocklist).
#[derive(Debug, Clone, Copy, Default)]
pub struct BlocklistPolicy {
    pub allow_send: bool,
    pub allow_assign: bool,
    pub allow_cart: bool,
}

impl BlocklistPolicy {
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            allow_send: std::env::var("HOURGLASS_ALLOW_SEND").as_deref() == Ok("1"),
            allow_assign: std::env::var("HOURGLASS_ALLOW_ASSIGN").as_deref() == Ok("1"),
            allow_cart: std::env::var("HOURGLASS_ALLOW_CART").as_deref() == Ok("1"),
        }
    }

    pub fn check(&self, method: &str, path: &str, raw_query: &str) -> Result<()> {
        if is_send_like_path(path) && !self.allow_send {
            return Err(Error::Message(format!(
                "send operation blocked: {method} {path}"
            )));
        }
        if matches!(method, "POST" | "PUT" | "PATCH" | "DELETE") {
            if self.allow_send {
                return Ok(());
            }
            if self.allow_assign && is_assignee_only_write(method, path, raw_query) {
                return Ok(());
            }
            if self.allow_cart && is_cart_write(method, path, raw_query) {
                return Ok(());
            }
            return Err(Error::Message(format!(
                "send operations blocked: {method} {path}"
            )));
        }
        Ok(())
    }
}

/// Matches a path ending with `/scheduling/av_attendant/{digits}`.
fn is_assignee_only_write(method: &str, raw_path: &str, raw_query: &str) -> bool {
    if method != "PUT" {
        return false;
    }
    if !av_assignee_write_path(raw_path) {
        return false;
    }
    let query = raw_query.to_ascii_lowercase();
    !(query.contains("publish") || query.contains("notify") || query.contains("send"))
}

fn av_assignee_write_path(raw_path: &str) -> bool {
    let lower = raw_path.trim_end_matches('/').to_ascii_lowercase();
    let Some(index) = lower.rfind("/av_attendant/") else {
        return false;
    };
    let before = &lower[..index];
    let after = &lower[index + "/av_attendant/".len()..];
    (before.ends_with("/scheduling") || before == "/scheduling" || before == "scheduling")
        && !after.is_empty()
        && after.chars().all(|ch| ch.is_ascii_digit())
}

fn is_cart_write(method: &str, raw_path: &str, raw_query: &str) -> bool {
    let query = raw_query.to_ascii_lowercase();
    if query.contains("publish") || query.contains("notify") || query.contains("send") {
        return false;
    }
    match method {
        "PUT" => cart_write_path(raw_path),
        "DELETE" => cart_delete_path(raw_path),
        _ => false,
    }
}

fn cart_write_path(raw_path: &str) -> bool {
    let lower = raw_path.trim_end_matches('/').to_ascii_lowercase();
    lower.ends_with("/scheduling/pw/schedule") || lower.ends_with("/smpw/schedules")
}

fn cart_delete_path(raw_path: &str) -> bool {
    let lower = raw_path.trim_end_matches('/').to_ascii_lowercase();
    let Some((prefix, last)) = lower.rsplit_once('/') else {
        return false;
    };
    !last.is_empty()
        && last.chars().all(|ch| ch.is_ascii_digit())
        && prefix.ends_with("/scheduling/pw/schedule")
}

/// Send-like paths blocked unless `HOURGLASS_ALLOW_SEND=1`.
#[must_use]
pub fn is_send_like_path(raw_path: &str) -> bool {
    let path = raw_path.trim().trim_matches('/').to_ascii_lowercase();
    if path.is_empty() {
        return false;
    }
    if path == "scheduling/notifications" || path.starts_with("scheduling/notifications/") {
        return false;
    }
    let segments: Vec<&str> = path.split('/').collect();
    for (index, segment) in segments.iter().enumerate() {
        if matches!(*segment, "notify" | "send" | "publish" | "email") {
            return true;
        }
        if *segment == "notification" && segments.get(index + 1) == Some(&"send") {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_send_paths_and_mutations_by_default() {
        let policy = BlocklistPolicy::default();
        policy
            .check(
                "GET",
                "/api/v0.2/scheduling/notifications/2026-01-01_2026-02-01/mm",
                "",
            )
            .unwrap();
        assert!(
            policy
                .check("POST", "/api/v0.2/scheduling/notify", "")
                .is_err()
        );
        assert!(
            policy
                .check("PUT", "/api/v0.2/scheduling/av_attendant/1", "lgroup=1")
                .is_err()
        );
    }

    #[test]
    fn assignee_write_is_allowed_only_with_assign_flag() {
        let policy = BlocklistPolicy {
            allow_assign: true,
            ..BlocklistPolicy::default()
        };
        policy
            .check("PUT", "/api/v0.2/scheduling/av_attendant/12", "lgroup=4")
            .unwrap();
        assert!(
            policy
                .check("PUT", "/api/v0.2/scheduling/av_attendant/12", "notify=1")
                .is_err()
        );
        assert!(
            policy
                .check("PUT", "/api/v0.2/scheduling/av_attendant/x", "")
                .is_err()
        );
    }

    #[test]
    fn cart_writes_are_allowed_only_with_cart_flag() {
        let policy = BlocklistPolicy {
            allow_cart: true,
            ..BlocklistPolicy::default()
        };
        policy
            .check("PUT", "/api/v0.2/scheduling/pw/schedule", "locID=3")
            .unwrap();
        policy
            .check("DELETE", "/api/v0.2/scheduling/pw/schedule/9", "")
            .unwrap();
        assert!(
            policy
                .check("DELETE", "/api/v0.2/scheduling/pw/schedule/x", "")
                .is_err()
        );
    }
}
