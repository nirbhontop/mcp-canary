//! Safe file handling: staged atomic writes, private permissions and symlink refusal.
//!
//! Every file mcp-canary creates is first written to a fresh temporary file in the same
//! directory (created with `create_new`, so an attacker-placed file or symlink at the temp
//! name makes the write fail instead of being followed), flushed to disk, and then renamed
//! over the destination. A rename replaces a symlink at the destination rather than writing
//! through it, and destinations that are symlinks are refused up front anyway.
//!
//! On Unix, private files are created with mode 0600 and private directories with 0700.
//! On Windows, files inherit the ACL of their directory; no extra restriction is applied.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use rand::rngs::OsRng;
use rand::RngCore;

/// Fails when `path` exists and is a symbolic link.
pub fn reject_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => bail!(
            "{} is a symbolic link; refusing to write through or replace it",
            path.display()
        ),
        _ => Ok(()),
    }
}

/// Creates `dir` (and parents) and, on Unix, restricts it to the owner (0700).
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    reject_symlink(dir)?;
    fs::create_dir_all(dir)
        .with_context(|| format!("cannot create directory {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("cannot restrict permissions on {}", dir.display()))?;
    }
    Ok(())
}

/// Opens a new file that must not already exist, private (0600) on Unix when `private` is set.
pub fn create_new_file(path: &Path, private: bool) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    options.open(path)
}

/// A fully written temporary file waiting to be renamed over its destination.
///
/// Dropping a `StagedFile` without calling [`StagedFile::commit`] removes the temporary file,
/// so an aborted multi-file operation leaves no partial output behind.
#[derive(Debug)]
pub struct StagedFile {
    temp: PathBuf,
    dest: PathBuf,
    committed: bool,
}

impl StagedFile {
    /// Writes `bytes` to a new temporary file next to `dest` and syncs it to disk.
    pub fn write(dest: &Path, bytes: &[u8], private: bool) -> Result<Self> {
        reject_symlink(dest)?;
        let dir = parent_dir(dest);
        let name = dest
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".to_string());
        let temp = dir.join(format!(".{name}.tmp-{:016x}", OsRng.next_u64()));
        let staged = StagedFile {
            temp,
            dest: dest.to_path_buf(),
            committed: false,
        };
        let mut file = create_new_file(&staged.temp, private)
            .with_context(|| format!("cannot create temporary file {}", staged.temp.display()))?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .with_context(|| format!("cannot write temporary file {}", staged.temp.display()))?;
        Ok(staged)
    }

    /// Atomically renames the temporary file over the destination.
    pub fn commit(mut self) -> Result<()> {
        reject_symlink(&self.dest)?;
        fs::rename(&self.temp, &self.dest).with_context(|| {
            format!(
                "cannot move {} into place at {}",
                self.temp.display(),
                self.dest.display()
            )
        })?;
        self.committed = true;
        sync_dir(parent_dir(&self.dest));
        Ok(())
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.temp);
        }
    }
}

/// Atomically replaces `dest` with `bytes` (write to temp, sync, rename).
pub fn atomic_write(dest: &Path, bytes: &[u8], private: bool) -> Result<()> {
    StagedFile::write(dest, bytes, private)?.commit()
}

/// Returns the directory that contains `path`, using `.` for bare file names.
pub fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Flushes a directory entry to disk after a rename (best effort, Unix only).
pub fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_replaces_content_and_leaves_no_temp_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("out.json");
        atomic_write(&path, b"first", true).expect("write 1");
        atomic_write(&path, b"second", true).expect("write 2");
        assert_eq!(fs::read(&path).expect("read"), b"second");
        let names: Vec<_> = fs::read_dir(dir.path())
            .expect("list")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
    }

    #[test]
    fn dropped_stage_removes_temp_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("out.json");
        drop(StagedFile::write(&path, b"x", false).expect("stage"));
        assert_eq!(fs::read_dir(dir.path()).expect("list").count(), 0);
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn private_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("secret");
        atomic_write(&path, b"x", true).expect("write");
        let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_destination_is_refused_and_target_untouched() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("victim");
        fs::write(&target, b"keep me").expect("victim");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(atomic_write(&link, b"evil", true).is_err());
        assert_eq!(fs::read(&target).expect("read"), b"keep me");
    }
}
