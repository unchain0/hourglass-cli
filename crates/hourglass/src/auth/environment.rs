/// Mirrors the Go daemon's headless detection: a non-Windows host with no
/// `DISPLAY` is treated as headless.
#[must_use]
pub fn is_headless_environment() -> bool {
    if !cfg!(target_os = "windows")
        && std::env::var("DISPLAY").map_or(true, |value| value.is_empty())
    {
        return true;
    }
    false
}
