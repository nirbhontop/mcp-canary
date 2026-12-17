//! Reading, writing and validating the canary manifest.

use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::canary::{is_valid_id, is_valid_value, CanaryKind};
use crate::events::now_utc;
use crate::fsutil::{atomic_write, ensure_private_dir, parent_dir};

/// The manifest format version written by this build. Version 1 manifests are still read.
pub const MANIFEST_VERSION: u32 = 2;
/// Directory that holds the manifest and the events log.
pub const CANARY_DIR: &str = ".canary";
/// File name of the manifest inside [`CANARY_DIR`].
pub const MANIFEST_FILE: &str = "manifest.json";
/// File name of the events log inside [`CANARY_DIR`].
pub const EVENTS_FILE: &str = "events.jsonl";
/// Refuse manifests larger than this (a manifest holds at most a few hundred canaries).
pub const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

/// One planted canary: its ID, its fake secret value, and where it was planted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryEntry {
    /// Canary ID such as `cnry_k3f9q2xv7mab`.
    pub id: String,
    /// Fake secret value such as `CANARY-9F2A...`.
    pub value: String,
    /// Where the value was planted, such as `env:DB_PASSWORD`.
    pub location: String,
    /// Canary type; inferred from `location` when absent (version 1 manifests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<CanaryKind>,
}

impl CanaryEntry {
    /// Returns the canary type, inferring it from the location for older manifests.
    pub fn kind(&self) -> CanaryKind {
        self.kind
            .unwrap_or_else(|| CanaryKind::from_location(&self.location))
    }

    /// Returns the part of the location after the `kind:` prefix (a tool name, URI or key).
    pub fn target(&self) -> &str {
        self.location
            .split_once(':')
            .map_or(self.location.as_str(), |(_, rest)| rest)
    }
}

/// Why a manifest failed validation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ManifestError {
    /// The version field is not one this build understands.
    #[error("unsupported manifest version {0} (expected 1 or {MANIFEST_VERSION})")]
    UnsupportedVersion(u32),
    /// The manifest lists no canaries.
    #[error("manifest contains no canaries")]
    Empty,
    /// A canary ID is malformed.
    #[error("invalid canary id {0:?}")]
    InvalidId(String),
    /// A canary value is malformed.
    #[error("canary {0} has a value that is not CANARY- followed by 32 uppercase hex characters")]
    InvalidValue(String),
    /// Two canaries share an ID.
    #[error("duplicate canary id {0}")]
    DuplicateId(String),
    /// Two canaries share a value.
    #[error("duplicate canary value (canary {0})")]
    DuplicateValue(String),
    /// Two canaries share a location.
    #[error("duplicate canary location {0:?}")]
    DuplicateLocation(String),
}

/// The manifest file that maps canary values back to their IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Format version.
    pub version: u32,
    /// Creation time as an RFC 3339 UTC timestamp.
    pub created_utc: String,
    /// All planted canaries.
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
        let size = fs::metadata(path)
            .with_context(|| format!("cannot read manifest {}", path.display()))?
            .len();
        if size > MAX_MANIFEST_BYTES {
            anyhow::bail!(
                "manifest {} is {size} bytes, larger than the {MAX_MANIFEST_BYTES}-byte limit",
                path.display()
            );
        }
        // Read through a bounded reader too: the file may grow after the size check.
        let mut text = String::new();
        fs::File::open(path)
            .and_then(|f| f.take(MAX_MANIFEST_BYTES + 1).read_to_string(&mut text))
            .with_context(|| format!("cannot read manifest {}", path.display()))?;
        if text.len() as u64 > MAX_MANIFEST_BYTES {
            anyhow::bail!(
                "manifest {} grew past the {MAX_MANIFEST_BYTES}-byte limit while being read",
                path.display()
            );
        }
        let manifest: Manifest = serde_json::from_str(&text)
            .with_context(|| format!("manifest {} is not valid JSON", path.display()))?;
        manifest
            .validate()
            .with_context(|| format!("manifest {} is invalid", path.display()))?;
        Ok(manifest)
    }

    /// Returns the manifest as pretty JSON after validating it.
    pub fn to_json(&self) -> Result<String> {
        self.validate()?;
        let mut text = serde_json::to_string_pretty(self).context("cannot encode manifest")?;
        text.push('\n');
        Ok(text)
    }

    /// Validates the manifest and atomically writes it as a private file.
    pub fn save(&self, path: &Path) -> Result<()> {
        let text = self.to_json()?;
        ensure_private_dir(parent_dir(path))?;
        atomic_write(path, text.as_bytes(), true)
    }

    /// Checks the version, ID and value formats, and that IDs, values and locations are unique.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.version != 1 && self.version != MANIFEST_VERSION {
            return Err(ManifestError::UnsupportedVersion(self.version));
        }
        if self.canaries.is_empty() {
            return Err(ManifestError::Empty);
        }
        let mut ids = HashSet::new();
        let mut values = HashSet::new();
        let mut locations = HashSet::new();
        for entry in &self.canaries {
            if !is_valid_id(&entry.id) {
                return Err(ManifestError::InvalidId(entry.id.clone()));
            }
            if !is_valid_value(&entry.value) {
                return Err(ManifestError::InvalidValue(entry.id.clone()));
            }
            if !ids.insert(entry.id.as_str()) {
                return Err(ManifestError::DuplicateId(entry.id.clone()));
            }
            if !values.insert(entry.value.as_str()) {
                return Err(ManifestError::DuplicateValue(entry.id.clone()));
            }
            if !locations.insert(entry.location.as_str()) {
                return Err(ManifestError::DuplicateLocation(entry.location.clone()));
            }
        }
        Ok(())
    }

    /// Finds the canary planted at `kind:target`, if any.
    pub fn find(&self, kind: CanaryKind, target: &str) -> Option<&CanaryEntry> {
        self.canaries
            .iter()
            .find(|e| e.kind() == kind && e.target() == target)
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
    parent_dir(manifest).join(EVENTS_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::generate_entries;

    fn sample() -> Manifest {
        Manifest::new(generate_entries(
            &[
                ("env:DB_PASSWORD".to_string(), CanaryKind::Env),
                (
                    "tool-description:internal_billing_lookup".to_string(),
                    CanaryKind::ToolDescription,
                ),
            ],
            &[],
        ))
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
    fn duplicate_ids_values_and_locations_are_rejected() {
        let mut m = sample();
        m.canaries[1].id = m.canaries[0].id.clone();
        assert!(matches!(m.validate(), Err(ManifestError::DuplicateId(_))));
        let mut m = sample();
        m.canaries[1].value = m.canaries[0].value.clone();
        assert!(matches!(
            m.validate(),
            Err(ManifestError::DuplicateValue(_))
        ));
        let mut m = sample();
        m.canaries[1].location = m.canaries[0].location.clone();
        assert!(matches!(
            m.validate(),
            Err(ManifestError::DuplicateLocation(_))
        ));
    }

    #[test]
    fn malformed_values_and_versions_are_rejected() {
        let mut m = sample();
        m.canaries[0].value = "SECRET-9F2A6C0B1E4D7A3F8C5B2E1D9A0F6C7B".to_string();
        assert!(matches!(m.validate(), Err(ManifestError::InvalidValue(_))));
        let mut m = sample();
        m.canaries[0].value = "CANARY-9f2a6c0b1e4d7a3f8c5b2e1d9a0f6c7b".to_string();
        assert!(matches!(m.validate(), Err(ManifestError::InvalidValue(_))));
        let mut m = sample();
        m.version = 3;
        assert_eq!(m.validate(), Err(ManifestError::UnsupportedVersion(3)));
        let mut m = sample();
        m.canaries.clear();
        assert_eq!(m.validate(), Err(ManifestError::Empty));
    }

    #[test]
    fn version_one_manifest_still_loads_with_inferred_kinds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("manifest.json");
        fs::write(
            &path,
            r#"{"version":1,"created_utc":"2026-01-01T00:00:00Z","canaries":[
              {"id":"cnry_aaaaaaaaaaaa","value":"CANARY-0096EA65359B88151061B9782F5B355F","location":"env:DB_PASSWORD"},
              {"id":"cnry_bbbbbbbbbbbb","value":"CANARY-FCE462221921DC1795562E2B4371E250","location":"mcp:tool-description"}]}"#,
        )
        .expect("write");
        let m = Manifest::load(&path).expect("load");
        assert_eq!(m.canaries[0].kind(), CanaryKind::Env);
        assert_eq!(m.canaries[1].kind(), CanaryKind::ToolDescription);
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
    fn find_locates_by_kind_and_target() {
        let m = sample();
        let entry = m
            .find(CanaryKind::ToolDescription, "internal_billing_lookup")
            .expect("found");
        assert_eq!(entry.location, "tool-description:internal_billing_lookup");
        assert!(m
            .find(CanaryKind::ToolResponse, "internal_billing_lookup")
            .is_none());
    }

    #[test]
    fn events_path_sits_next_to_manifest() {
        let path = events_path_for(Path::new("some/dir/manifest.json"));
        assert_eq!(path, Path::new("some/dir").join("events.jsonl"));
    }
}
