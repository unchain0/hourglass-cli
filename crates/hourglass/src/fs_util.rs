use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use tempfile::NamedTempFile;

use crate::{Error, Result};

/// Ensures a directory exists with owner-only (`0700`) permissions.
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Refuses to read a secret file that is group- or world-readable.
pub fn check_private_file(path: &Path) -> Result<()> {
    let mode = fs::metadata(path)?.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(Error::Message(format!(
            "{}: mode {mode:03o} is group/world readable; run `chmod 600 {}`",
            path.display(),
            path.display()
        )));
    }
    Ok(())
}

/// Reads a file as UTF-8 after verifying it is owner-only.
pub fn read_private_string(path: &Path) -> Result<String> {
    check_private_file(path)?;
    Ok(fs::read_to_string(path)?)
}

/// Filesystem operations used by atomic private writes.
trait AtomicWriteOps {
    /// Creates a temporary file in `parent`.
    fn create_temp(&self, parent: &Path) -> io::Result<NamedTempFile>;
    /// Restricts an open temporary file to the given mode.
    fn set_temp_permissions(&self, temp: &NamedTempFile, mode: u32) -> io::Result<()>;
    /// Writes all bytes to the temporary file.
    fn write_all(&self, temp: &mut NamedTempFile, data: &[u8]) -> io::Result<()>;
    /// Flushes the temporary file to durable storage.
    fn sync_all(&self, temp: &mut NamedTempFile) -> io::Result<()>;
    /// Persists the temporary file at `path`.
    fn persist(&self, temp: NamedTempFile, path: &Path) -> io::Result<()>;
    /// Sets the mode of the persisted file.
    fn set_path_permissions(&self, path: &Path, mode: u32) -> io::Result<()>;
}

/// Real filesystem implementation of [`AtomicWriteOps`].
struct FsAtomicWriteOps;

impl AtomicWriteOps for FsAtomicWriteOps {
    fn create_temp(&self, parent: &Path) -> io::Result<NamedTempFile> {
        NamedTempFile::new_in(parent)
    }

    fn set_temp_permissions(&self, temp: &NamedTempFile, mode: u32) -> io::Result<()> {
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))
    }

    fn write_all(&self, temp: &mut NamedTempFile, data: &[u8]) -> io::Result<()> {
        temp.write_all(data)
    }

    fn sync_all(&self, temp: &mut NamedTempFile) -> io::Result<()> {
        temp.as_file_mut().sync_all()
    }

    fn persist(&self, temp: NamedTempFile, path: &Path) -> io::Result<()> {
        temp.persist(path).map(drop).map_err(|err| err.error)
    }

    fn set_path_permissions(&self, path: &Path, mode: u32) -> io::Result<()> {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }
}

/// Atomically writes a secret file through a `0600` temporary file and rename.
pub fn write_private_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let parent = write_parent(path);
    ensure_private_dir(parent)?;
    write_private_atomic_with(path, parent, data, &FsAtomicWriteOps)
}

/// Runs the atomic write sequence through the supplied filesystem operations.
fn write_private_atomic_with(
    path: &Path,
    parent: &Path,
    data: &[u8],
    ops: &dyn AtomicWriteOps,
) -> Result<()> {
    let mut temp = ops.create_temp(parent)?;
    ops.set_temp_permissions(&temp, 0o600)?;
    ops.write_all(&mut temp, data)?;
    ops.sync_all(&mut temp)?;
    ops.persist(temp, path)?;
    ops.set_path_permissions(path, 0o600)?;
    Ok(())
}

/// Returns the parent directory for an atomic write, defaulting to `.`.
fn write_parent(path: &Path) -> &Path {
    path.parent().unwrap_or_else(|| Path::new("."))
}

/// Creates the parent directory of `path` when it is non-empty.
fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

/// File operations used by [`write_file_mode`].
trait FileModeOps {
    /// Writes all bytes to `path`.
    fn write(&self, path: &Path, data: &[u8]) -> io::Result<()>;
    /// Sets the mode of `path`.
    fn set_permissions(&self, path: &Path, mode: u32) -> io::Result<()>;
}

/// Real filesystem implementation of [`FileModeOps`].
struct FsFileModeOps;

impl FileModeOps for FsFileModeOps {
    fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        fs::write(path, data)
    }

    fn set_permissions(&self, path: &Path, mode: u32) -> io::Result<()> {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }
}

/// Appends a line to a file, creating parent directories when needed.
pub fn write_file_mode(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    ensure_parent_dir(path)?;
    write_file_mode_with(path, data, mode, &FsFileModeOps)
}

/// Writes `data` and sets its mode through the supplied file operations.
fn write_file_mode_with(path: &Path, data: &[u8], mode: u32, ops: &dyn FileModeOps) -> Result<()> {
    ops.write(path, data)?;
    ops.set_permissions(path, mode)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }

    #[test]
    fn ensure_private_dir_creates_owner_only_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nested = dir.path().join("nested/private");
        ensure_private_dir(&nested).expect("create dir");
        assert!(nested.is_dir());
        assert_eq!(mode(&nested), 0o700);
        ensure_private_dir(Path::new("")).expect("empty path is a no-op");
    }

    #[test]
    fn ensure_private_dir_reports_create_and_chmod_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, b"x").expect("blocker");
        let error = ensure_private_dir(&blocker.join("child")).expect_err("create fails");
        assert!(matches!(error, Error::Io(_)), "unexpected {error:?}");
        let error = ensure_private_dir(Path::new("/proc/self/fd")).expect_err("chmod fails");
        assert!(matches!(error, Error::Io(_)), "unexpected {error:?}");
    }

    #[test]
    fn check_private_file_checks_mode_and_reports_details() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("secret");
        fs::write(&path, b"x").expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        check_private_file(&path).expect("owner-only file is accepted");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        let error = check_private_file(&path).expect_err("shared file is rejected");
        let message = error.to_string();
        assert!(message.contains("644"), "message was {message}");
        assert!(message.contains("chmod 600"), "message was {message}");

        let error = check_private_file(&dir.path().join("missing")).expect_err("missing fails");
        assert!(matches!(error, Error::Io(_)), "unexpected {error:?}");
    }

    #[test]
    fn read_private_string_reads_owner_only_and_rejects_bad_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("secret");
        fs::write(&path, b"payload").expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        assert_eq!(read_private_string(&path).expect("read"), "payload");

        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("chmod");
        let error = read_private_string(&path).expect_err("shared mode rejected");
        assert!(matches!(error, Error::Message(_)), "unexpected {error:?}");

        let invalid = dir.path().join("invalid");
        fs::write(&invalid, [0xff, 0xfe]).expect("write invalid");
        fs::set_permissions(&invalid, fs::Permissions::from_mode(0o600)).expect("chmod");
        let error = read_private_string(&invalid).expect_err("invalid UTF-8 rejected");
        assert!(matches!(error, Error::Io(_)), "unexpected {error:?}");
    }

    #[test]
    fn write_private_atomic_writes_mode_0600_and_overwrites() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nested/secret.toml");
        write_private_atomic(&path, b"first").expect("first write");
        assert_eq!(fs::read(&path).expect("read"), b"first");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().expect("parent")), 0o700);

        write_private_atomic(&path, b"second").expect("overwrite");
        assert_eq!(fs::read(&path).expect("read"), b"second");
    }

    #[test]
    fn write_private_atomic_maps_persist_failure_to_io_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("existing-dir");
        fs::create_dir_all(&target).expect("target dir");
        let error = write_private_atomic(&target, b"x").expect_err("directory target fails");
        assert!(matches!(error, Error::Io(_)));

        let blocker = dir.path().join("blocker");
        fs::write(&blocker, b"x").expect("blocker");
        let error =
            write_private_atomic(&blocker.join("secret"), b"x").expect_err("blocked parent fails");
        assert!(matches!(error, Error::Io(_)), "unexpected {error:?}");
    }

    #[test]
    fn write_parent_defaults_to_dot_for_root() {
        assert_eq!(write_parent(Path::new("/")), Path::new("."));
        assert_eq!(write_parent(Path::new("dir/file")), Path::new("dir"));
    }

    #[test]
    fn ensure_parent_dir_handles_empty_and_missing_parents() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("a/b/file");
        ensure_parent_dir(&path).expect("create parents");
        assert!(path.parent().expect("parent").is_dir());

        ensure_parent_dir(Path::new("file")).expect("empty parent is skipped");
        ensure_parent_dir(Path::new("/")).expect("root has no parent");

        let blocker = dir.path().join("blocker");
        fs::write(&blocker, b"x").expect("blocker");
        let error = ensure_parent_dir(&blocker.join("child")).expect_err("blocked parent fails");
        assert!(matches!(error, Error::Io(_)), "unexpected {error:?}");
    }

    #[test]
    fn write_file_mode_creates_parents_and_sets_requested_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nested/out.txt");
        write_file_mode(&path, b"hello", 0o640).expect("write");
        assert_eq!(fs::read(&path).expect("read"), b"hello");
        assert_eq!(mode(&path), 0o640);

        let nested_dir = dir.path().join("target-dir");
        fs::create_dir_all(&nested_dir).expect("dir");
        let error = write_file_mode(&nested_dir, b"x", 0o600).expect_err("directory target fails");
        assert!(matches!(error, Error::Io(_)), "unexpected {error:?}");

        let blocker = dir.path().join("blocker");
        fs::write(&blocker, b"x").expect("blocker");
        let error =
            write_file_mode(&blocker.join("child"), b"x", 0o600).expect_err("blocked parent fails");
        assert!(matches!(error, Error::Io(_)), "unexpected {error:?}");
    }

    /// Failure points exercised for atomic writes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum AtomicFail {
        None,
        CreateTemp,
        TempPermissions,
        Write,
        Sync,
        Persist,
        PathPermissions,
    }

    /// Test operations that fail at one chosen atomic-write step.
    struct FailingAtomicOps {
        fail_at: AtomicFail,
    }

    impl AtomicWriteOps for FailingAtomicOps {
        fn create_temp(&self, parent: &Path) -> io::Result<NamedTempFile> {
            if self.fail_at == AtomicFail::CreateTemp {
                Err(io::Error::other("create temp failed"))
            } else {
                FsAtomicWriteOps.create_temp(parent)
            }
        }

        fn set_temp_permissions(&self, temp: &NamedTempFile, mode: u32) -> io::Result<()> {
            if self.fail_at == AtomicFail::TempPermissions {
                Err(io::Error::other("chmod temp failed"))
            } else {
                FsAtomicWriteOps.set_temp_permissions(temp, mode)
            }
        }

        fn write_all(&self, temp: &mut NamedTempFile, data: &[u8]) -> io::Result<()> {
            if self.fail_at == AtomicFail::Write {
                Err(io::Error::other("write failed"))
            } else {
                FsAtomicWriteOps.write_all(temp, data)
            }
        }

        fn sync_all(&self, temp: &mut NamedTempFile) -> io::Result<()> {
            if self.fail_at == AtomicFail::Sync {
                Err(io::Error::other("sync failed"))
            } else {
                FsAtomicWriteOps.sync_all(temp)
            }
        }

        fn persist(&self, temp: NamedTempFile, path: &Path) -> io::Result<()> {
            if self.fail_at == AtomicFail::Persist {
                Err(io::Error::other("persist failed"))
            } else {
                FsAtomicWriteOps.persist(temp, path)
            }
        }

        fn set_path_permissions(&self, path: &Path, mode: u32) -> io::Result<()> {
            if self.fail_at == AtomicFail::PathPermissions {
                Err(io::Error::other("chmod path failed"))
            } else {
                FsAtomicWriteOps.set_path_permissions(path, mode)
            }
        }
    }

    #[test]
    fn atomic_write_seam_exercises_every_error_branch() {
        let cases = [
            AtomicFail::None,
            AtomicFail::CreateTemp,
            AtomicFail::TempPermissions,
            AtomicFail::Write,
            AtomicFail::Sync,
            AtomicFail::Persist,
            AtomicFail::PathPermissions,
        ];
        for fail_at in cases {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("secret.toml");
            let ops = FailingAtomicOps { fail_at };
            let result = write_private_atomic_with(&path, dir.path(), b"payload", &ops);
            if fail_at == AtomicFail::None {
                result.expect("expected success");
                assert_eq!(fs::read(&path).expect("read"), b"payload");
            } else {
                let error = result.expect_err("expected failure");
                assert!(matches!(error, Error::Io(_)), "unexpected {error:?}");
            }
        }
    }

    /// Failure points exercised for mode writes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ModeFail {
        None,
        Write,
        Permissions,
    }

    /// Test operations that fail at one chosen mode-write step.
    struct FailingModeOps {
        fail_at: ModeFail,
    }

    impl FileModeOps for FailingModeOps {
        fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
            if self.fail_at == ModeFail::Write {
                Err(io::Error::other("write failed"))
            } else {
                FsFileModeOps.write(path, data)
            }
        }

        fn set_permissions(&self, path: &Path, mode: u32) -> io::Result<()> {
            if self.fail_at == ModeFail::Permissions {
                Err(io::Error::other("chmod failed"))
            } else {
                FsFileModeOps.set_permissions(path, mode)
            }
        }
    }

    #[test]
    fn file_mode_seam_exercises_every_error_branch() {
        for fail_at in [ModeFail::None, ModeFail::Write, ModeFail::Permissions] {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("out.txt");
            let ops = FailingModeOps { fail_at };
            let result = write_file_mode_with(&path, b"data", 0o600, &ops);
            if fail_at == ModeFail::None {
                result.expect("expected success");
                assert_eq!(fs::read(&path).expect("read"), b"data");
                assert_eq!(mode(&path), 0o600);
            } else {
                let error = result.expect_err("expected failure");
                assert!(matches!(error, Error::Io(_)), "unexpected {error:?}");
            }
        }
    }
}
