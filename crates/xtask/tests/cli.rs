//! CLI dispatch tests for the compiled `xtask` binary.

#![expect(
    clippy::expect_used,
    reason = "CLI integration tests fail fast on unexpected process errors"
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Workspace root derived from the xtask crate manifest directory.
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("xtask lives under crates/<name>")
        .to_path_buf()
}

/// Run the compiled xtask binary from the workspace root.
fn run_xtask(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .current_dir(workspace_root())
        .args(args)
        .output()
        .expect("run xtask binary")
}

/// Dispatch scan, gen and check through `main` and propagate their statuses.
#[test]
fn binary_dispatches_parity_commands() {
    let gen_out = run_xtask(&["parity", "gen", "--check"]);
    assert!(gen_out.status.success(), "gen check failed");
    let check_out = run_xtask(&["parity", "check"]);
    assert!(check_out.status.success(), "parity check failed");
    let scan_out = run_xtask(&["parity", "scan", "--sources-dir", "Cargo.toml"]);
    assert!(!scan_out.status.success(), "scanning a file should fail");
}
