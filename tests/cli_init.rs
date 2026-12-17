use std::fs;
use std::path::Path;

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;

fn canary() -> Command {
    Command::cargo_bin("canary").expect("binary")
}

fn manifest(dir: &Path) -> Value {
    let text = fs::read_to_string(dir.join(".canary/manifest.json")).expect("manifest");
    serde_json::from_str(&text).expect("json")
}

#[test]
fn init_creates_manifest_env_decoy_and_mcp_config() {
    let dir = tempfile::tempdir().expect("tempdir");
    canary()
        .args(["init", "--dir"])
        .arg(dir.path())
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Planted 13 canaries (3 in the env file, 10 in the decoy MCP server)",
        ));

    let m = manifest(dir.path());
    assert_eq!(m["version"], 2);
    let canaries = m["canaries"].as_array().expect("array");
    assert_eq!(canaries.len(), 13);
    let kinds: Vec<&str> = canaries.iter().filter_map(|c| c["kind"].as_str()).collect();
    for kind in ["env", "tool-description", "tool-response", "resource"] {
        assert!(kinds.contains(&kind), "{kind}");
    }

    let env = fs::read_to_string(dir.path().join(".env.canary")).expect("env");
    for c in canaries.iter().filter(|c| c["kind"] == "env") {
        assert!(env.contains(c["value"].as_str().expect("value")));
    }
    let config: Value = serde_json::from_str(
        &fs::read_to_string(dir.path().join("mcp-canary-decoy.json")).expect("config"),
    )
    .expect("json");
    let server = &config["mcpServers"]["internal-ops-tools"];
    assert_eq!(server["args"][0], "serve");
    assert_eq!(server["args"][1], "--manifest");
    let manifest_arg = server["args"][2].as_str().expect("path");
    assert!(Path::new(manifest_arg).is_absolute());
    assert!(Path::new(manifest_arg).exists());
    assert!(Path::new(server["command"].as_str().expect("command")).exists());
}

#[cfg(unix)]
#[test]
fn init_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    canary()
        .args(["init", "--dir"])
        .arg(dir.path())
        .assert()
        .success();
    for rel in [
        ".canary/manifest.json",
        ".env.canary",
        "mcp-canary-decoy.json",
    ] {
        let mode = fs::metadata(dir.path().join(rel))
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "{rel}");
    }
    let mode = fs::metadata(dir.path().join(".canary"))
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);
}

#[cfg(unix)]
#[test]
fn init_never_writes_through_a_symlink() {
    let dir = tempfile::tempdir().expect("tempdir");
    let victim = dir.path().join("victim.txt");
    fs::write(&victim, "precious").expect("victim");
    std::os::unix::fs::symlink(&victim, dir.path().join(".env.canary")).expect("symlink");
    canary()
        .args(["init", "--force", "--dir"])
        .arg(dir.path())
        .assert()
        .code(1)
        .stderr(predicate::str::contains("symbolic link"));
    assert_eq!(fs::read_to_string(&victim).expect("read"), "precious");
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
fn init_leaves_no_temporary_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    canary()
        .args(["init", "--dir"])
        .arg(dir.path())
        .assert()
        .success();
    canary()
        .args(["init", "--force", "--dir"])
        .arg(dir.path())
        .assert()
        .success();
    for d in [dir.path().to_path_buf(), dir.path().join(".canary")] {
        for entry in fs::read_dir(&d).expect("list") {
            let name = entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned();
            assert!(!name.contains(".tmp-"), "leftover temp file {name}");
        }
    }
}

#[test]
fn init_count_range_is_enforced() {
    for bad in ["0", "51"] {
        let dir = tempfile::tempdir().expect("tempdir");
        canary()
            .args(["init", "--count", bad, "--dir"])
            .arg(dir.path())
            .assert()
            .code(1);
        assert!(!dir.path().join(".canary").exists());
    }
}

#[test]
fn generate_adds_custom_canaries() {
    let dir = tempfile::tempdir().expect("tempdir");
    canary()
        .args(["init", "--dir"])
        .arg(dir.path())
        .assert()
        .success();
    let out = canary()
        .current_dir(dir.path())
        .args(["generate", "--label", "wiki", "--count", "2", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let added: Value = serde_json::from_slice(&out).expect("json");
    assert_eq!(added.as_array().map(Vec::len), Some(2));
    assert_eq!(added[0]["kind"], "custom");
    assert_eq!(
        manifest(dir.path())["canaries"].as_array().map(Vec::len),
        Some(15)
    );
}

#[test]
fn version_and_help_work() {
    canary()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains(env!("CARGO_PKG_VERSION")));
    for sub in [
        "init",
        "generate",
        "serve",
        "scan",
        "monitor",
        "report",
        "status",
        "verify-events",
    ] {
        canary()
            .args([sub, "--help"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Example"));
    }
}
