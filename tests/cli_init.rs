use std::fs;

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;

fn canary() -> Command {
    Command::cargo_bin("canary").expect("binary")
}

fn manifest(dir: &std::path::Path) -> Value {
    let text = fs::read_to_string(dir.join(".canary/manifest.json")).expect("manifest");
    serde_json::from_str(&text).expect("json")
}

#[test]
fn init_creates_manifest_and_decoys() {
    let dir = tempfile::tempdir().expect("tempdir");
    canary()
        .args(["init", "--dir"])
        .arg(dir.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("Planted 3 canaries."));

    let manifest = manifest(dir.path());
    assert_eq!(manifest["version"], 1);
    let canaries = manifest["canaries"].as_array().expect("array");
    assert_eq!(canaries.len(), 3);

    let env = fs::read_to_string(dir.path().join(".env.canary")).expect("env");
    let decoy = fs::read_to_string(dir.path().join("mcp-canary-decoy.json")).expect("decoy");
    for canary in canaries {
        let value = canary["value"].as_str().expect("value");
        let location = canary["location"].as_str().expect("location");
        if location.starts_with("env:") {
            assert!(env.contains(value));
        } else {
            assert_eq!(location, "mcp:tool-description");
            assert!(decoy.contains(value));
        }
    }
}

#[test]
fn init_refuses_to_overwrite_without_force() {
    let dir = tempfile::tempdir().expect("tempdir");
    canary()
        .args(["init", "--dir"])
        .arg(dir.path())
        .assert()
        .success();
    let before = manifest(dir.path());

    canary()
        .args(["init", "--dir"])
        .arg(dir.path())
        .assert()
        .code(1)
        .stderr(predicate::str::contains("--force"));
    assert_eq!(manifest(dir.path()), before);

    canary()
        .args(["init", "--force", "--dir"])
        .arg(dir.path())
        .assert()
        .success();
    assert_ne!(manifest(dir.path())["canaries"], before["canaries"]);
}

#[test]
fn init_respects_count_and_range() {
    let dir = tempfile::tempdir().expect("tempdir");
    canary()
        .args(["init", "--count", "7", "--dir"])
        .arg(dir.path())
        .assert()
        .success();
    assert_eq!(
        manifest(dir.path())["canaries"].as_array().map(Vec::len),
        Some(7)
    );

    for bad in ["0", "51"] {
        let other = tempfile::tempdir().expect("tempdir");
        canary()
            .args(["init", "--count", bad, "--dir"])
            .arg(other.path())
            .assert()
            .code(1);
        assert!(!other.path().join(".canary").exists());
    }
}

#[test]
fn version_and_help_work() {
    canary()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains(env!("CARGO_PKG_VERSION")));
    for sub in ["init", "scan", "report", "status"] {
        canary()
            .args([sub, "--help"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Example:"));
    }
}
