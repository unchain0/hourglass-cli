//! Secret redaction for everything the CLI prints or returns in an error.
//!
//! A dry run, `--json` output and an HTTP error body can carry passwords,
//! tokens or a private key. Values are replaced, never truncated, so a leaked
//! prefix cannot survive either.

use serde_json::{Map, Value};

/// Keys whose value is a credential. Matching is case-insensitive and ignores
/// `_`/`-`, so `curPassword`, `cur_password` and `XSFR_TOKEN` all match.
const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "xsrf",
    "xsrftoken",
    "cookie",
    "authorization",
    "otp",
    "private",
    "credential",
    "hglogin",
];

/// Replacement shown instead of a secret.
pub const MASK: &str = "***";

/// Returns whether `key` names a credential field.
fn is_secret(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(|char| !matches!(char, '_' | '-'))
        .flat_map(char::to_lowercase)
        .collect();
    SECRET_KEYS.iter().any(|needle| normalized.contains(needle))
}

/// Return a copy with every secret value replaced by [`MASK`].
#[must_use]
pub fn value(input: &Value) -> Value {
    match input {
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, child) in map {
                if is_secret(key) {
                    out.insert(key.clone(), Value::String(MASK.to_string()));
                } else {
                    out.insert(key.clone(), value(child));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(value).collect()),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Value::clone(input),
    }
}

/// Redact a JSON document; a non-JSON body is returned unchanged because a
/// key cannot be identified without parsing it.
#[must_use]
pub fn text(raw: &str) -> String {
    serde_json::from_str::<Value>(raw)
        .map_or_else(|_err| raw.to_string(), |parsed| value(&parsed).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn masks_password_token_cookie_and_key_values() {
        let raw = json!({
            "curPassword": "old-secret",
            "body": {
                "new_password": "new-secret",
                "user_name": "kept",
                "private_key": "PRIVATE",
                "headers": [{"authorization": "Bearer abc"}],
            },
            "xsrfToken": "xsrf",
            "hglogin": "session",
        });
        let redacted = value(&raw);
        assert_eq!(redacted["curPassword"], MASK);
        assert_eq!(redacted["body"]["new_password"], MASK);
        assert_eq!(redacted["body"]["private_key"], MASK);
        assert_eq!(redacted["body"]["headers"][0]["authorization"], MASK);
        assert_eq!(redacted["xsrfToken"], MASK);
        assert_eq!(redacted["hglogin"], MASK);
        assert_eq!(redacted["body"]["user_name"], "kept");
    }

    #[test]
    fn text_redacts_json_and_leaves_plain_text() {
        assert!(text(r#"{"newPassword":"x"}"#).contains(MASK));
        assert!(!text(r#"{"newPassword":"x"}"#).contains("\"x\""));
        assert_eq!(text("plain body"), "plain body");
    }
}
