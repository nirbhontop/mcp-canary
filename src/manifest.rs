//! Reading, writing and validating the canary manifest.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::canary::{is_valid_id, is_valid_value, VALUE_PREFIX};
use crate::events::now_utc;

/// The only manifest format version this build understands.
pub const MANIFEST_VERSION: u32 = 1;
/// Directory that holds the manifest and the events log.
pub const CANARY_DIR: &str = ".canary";
/// File name of the manifest inside [`CANARY_DIR`].
pub const MANIFEST_FILE: &str = "manifest.json";
/// File name of the events log inside [`CANARY_DIR`].
pub const EVENTS_FILE: &str = "events.jsonl";

/// One planted canary: its ID, its fake secret value, and where it was planted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryEntry {
    /// Canary ID such as `cnry_k3f9q2xv7mab`.
    pub id: String,
    /// Fake secret value such as `CANARY-9F2A...`.
    pub value: String,
    /// Where the value was planted, such as `env:DB_PASSWORD`.
    pub location: String,
}

/// The manifest file that maps canary values back to their IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Format version, currently 1.
    pub version: u32,
    /// Creation time as an RFC 3339 UTC timestamp.
    pub created_utc: String,
    /// All canaries planted by `canary init`.
    pub canaries: Vec<CanaryEntry>,
}

impl Manifest {
    /// Builds a manifest for the given canaries, stamped with the current UTC time.
    pub fn new(canaries: Vec<CanaryEntry>) -> Self {
        Self {
            version: MANIFEST_VERSION,
            created_utc: now_utc(),
            canaries,
        }
    }

    /// Loads a manifest from a JSON file and validates it.
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("cannot read manifest {}", path.display()))?;
        let manifest: Manifest = serde_json::from_str(&text)
            .with_context(|| format!("manifest {} is not valid JSON", path.display()))?;
        manifest
            .validate()
            .with_context(|| format!("manifest {} is invalid", path.display()))?;
        Ok(manifest)
    }

    /// Validates the manifest and writes it as pretty JSON, creating parent directories.
    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .with_context(|| format!("cannot create directory {}", parent.display()))?;
        }
        let mut text = serde_json::to_string_pretty(self).context("cannot encode manifest")?;
        text.push('\n');
        fs::write(path, text).with_context(|| format!("cannot write manifest {}", path.display()))
    }

    /// Checks the version, ID and value formats, and that IDs and values are unique.
    pub fn validate(&self) -> Result<()> {
        if self.version != MANIFEST_VERSION {
            bail!(
                "unsupported manifest version {} (expected {MANIFEST_VERSION})",
                self.version
            );
        }
        if self.canaries.is_empty() {
            bail!("manifest contains no canaries");
        }
        let mut ids = HashSet::new();
        let mut values = HashSet::new();
        for entry in &self.canaries {
            if !is_valid_id(&entry.id) {
                bail!("invalid canary id {:?}", entry.id);
            }
            if !entry.value.starts_with(VALUE_PREFIX) || !is_valid_value(&entry.value) {
                bail!(
                    "canary {} has a value that is not {VALUE_PREFIX} followed by 32 uppercase hex characters",
                    entry.id
                );
            }
            if !ids.insert(entry.id.as_str()) {
                bail!("duplicate canary id {}", entry.id);
            }
            if !values.insert(entry.value.as_str()) {
                bail!("duplicate canary value (canary {})", entry.id);
            }
        }
        Ok(())
    }
}

/// Returns the manifest path inside a project directory.
pub fn manifest_path(dir: &Path) -> PathBuf {
    join_in(dir, CANARY_DIR).join(MANIFEST_FILE)
}

/// Joins `name` onto `dir`, leaving out a leading `.` so printed paths stay short.
pub fn join_in(dir: &Path, name: &str) -> PathBuf {
    if dir == Path::new(".") {
        PathBuf::from(name)
    } else {
        dir.join(name)
    }
}

/// Returns the default manifest path relative to the current directory.
pub fn default_manifest_path() -> PathBuf {
    manifest_path(Path::new("."))
}

/// Returns the default events log path relative to the current directory.
pub fn default_events_path() -> PathBuf {
    Path::new(CANARY_DIR).join(EVENTS_FILE)
}

/// Returns the events log path that sits next to the given manifest file.
pub fn events_path_for(manifest: &Path) -> PathBuf {
    manifest
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(EVENTS_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::generate_entries;

    fn sample() -> Manifest {
        Manifest::new(generate_entries(&[
            "env:DB_PASSWORD".to_string(),
            "mcp:tool-description".to_string(),
        ]))
    }

    #[test]
    fn round_trip_preserves_manifest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = manifest_path(dir.path());
        let manifest = sample();
        manifest.save(&path).expect("save");
        let loaded = Manifest::load(&path).expect("load");
        assert_eq!(manifest, loaded);
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        let mut manifest = sample();
        manifest.canaries[1].id = manifest.canaries[0].id.clone();
        let err = manifest.validate().expect_err("should fail");
        assert!(err.to_string().contains("duplicate canary id"));
    }

    #[test]
    fn duplicate_values_are_rejected() {
        let mut manifest = sample();
        manifest.canaries[1].value = manifest.canaries[0].value.clone();
        let err = manifest.validate().expect_err("should fail");
        assert!(err.to_string().contains("duplicate canary value"));
    }

    #[test]
    fn value_without_prefix_is_rejected() {
        let mut manifest = sample();
        manifest.canaries[0].value = "SECRET-9F2A6C0B1E4D7A3F8C5B2E1D9A0F6C7B".to_string();
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn empty_and_wrong_version_are_rejected() {
        let mut manifest = sample();
        manifest.version = 2;
        assert!(manifest.validate().is_err());
        let mut manifest = sample();
        manifest.canaries.clear();
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn load_reports_bad_json() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("manifest.json");
        fs::write(&path, "{not json").expect("write");
        let err = Manifest::load(&path).expect_err("should fail");
        assert!(format!("{err:#}").contains("not valid JSON"));
    }

    #[test]
    fn events_path_sits_next_to_manifest() {
        let path = events_path_for(Path::new("some/dir/manifest.json"));
        assert_eq!(path, Path::new("some/dir").join("events.jsonl"));
    }
}
