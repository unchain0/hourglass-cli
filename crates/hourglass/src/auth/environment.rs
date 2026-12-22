//! Host environment detection used to decide browser fallback availability.

/// Mirrors the Go daemon's headless detection: a non-Windows host with no
/// `DISPLAY` is treated as headless.
#[must_use]
pub fn is_headless_environment() -> bool {
    let display = std::env::var("DISPLAY").ok();
    headless_for_display(display.as_deref(), cfg!(target_os = "windows"))
}

/// Detects headless operation from the display value and target platform.
fn headless_for_display(display: Option<&str>, windows: bool) -> bool {
    !windows && display.is_none_or(str::is_empty)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_headless_from_display_and_platform() {
        assert!(headless_for_display(None, false));
        assert!(headless_for_display(Some(""), false));
        assert!(!headless_for_display(Some(":0"), false));
        assert!(!headless_for_display(Some(":0"), true));
        assert!(!headless_for_display(None, true));
        let _ = is_headless_environment();
    }
}
