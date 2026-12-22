//! Environment-file loading for CLI configuration.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Loads `.env` files without overriding variables already present in the
/// process environment.
pub fn load_env_files() {
    let home = home_dir(std::env::var_os("HOME"));
    load_env_files_for(&env_file_locations(&home));
}

/// Loads the first matching env file, falling back to `dotenvy::dotenv`.
fn load_env_files_for(locations: &[PathBuf]) {
    if load_first_env_file(locations) {
        return;
    }
    let _ = dotenvy::dotenv();
}

/// Resolves `HOME` into a directory, falling back to the current directory.
fn home_dir(home: Option<OsString>) -> PathBuf {
    home.map_or_else(|| PathBuf::from("."), PathBuf::from)
}

/// Returns the `.env` search order relative to the current directory and home.
fn env_file_locations(home: &Path) -> [PathBuf; 4] {
    [
        PathBuf::from(".env"),
        Path::new("..").join(".env"),
        Path::new("../..").join(".env"),
        home.join(".hourglass-cli").join(".env"),
    ]
}

/// Loads the first readable candidate file, returning whether one succeeded.
fn load_first_env_file(locations: &[PathBuf]) -> bool {
    for location in locations {
        if location.is_file() && dotenvy::from_path(location).is_ok() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_dir_falls_back_to_current_directory() {
        assert_eq!(
            home_dir(Some(OsString::from("/home/test"))),
            PathBuf::from("/home/test")
        );
        assert_eq!(home_dir(None), PathBuf::from("."));
    }

    #[test]
    fn env_file_locations_put_home_last() {
        let locations = env_file_locations(Path::new("/home/test"));
        assert_eq!(
            locations,
            [
                PathBuf::from(".env"),
                PathBuf::from("../.env"),
                PathBuf::from("../../.env"),
                PathBuf::from("/home/test/.hourglass-cli/.env"),
            ]
        );
    }

    #[test]
    fn load_first_env_file_skips_invalid_and_loads_valid() {
        let dir = tempfile::tempdir().expect("tempdir");
        let invalid = dir.path().join("invalid.env");
        std::fs::write(&invalid, "invalid line\n").expect("write invalid");
        let valid = dir.path().join("valid.env");
        std::fs::write(&valid, "# empty env\n").expect("write valid");

        assert!(load_first_env_file(&[invalid, valid]));
        assert!(!load_first_env_file(&[dir.path().join("missing.env")]));
    }

    #[test]
    fn load_env_files_runs_without_error() {
        load_env_files();
    }

    #[test]
    fn load_env_files_for_stops_after_loading_a_candidate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let valid = dir.path().join("valid.env");
        std::fs::write(&valid, "# empty env\n").expect("write valid");
        load_env_files_for(&[valid]);
    }
}
