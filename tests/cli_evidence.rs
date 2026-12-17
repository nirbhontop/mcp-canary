//! End-to-end tests of evidence integrity: checkpoints, signing keys, rotation, startup
//! verification and quarantine, driving the real binary.

use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use mcp_canary::events::{Direction, Event, EventKind, EventLog};
use predicates::prelude::*;

fn canary() -> Command {
    Command::cargo_bin("canary").expect("binary")
}

fn chain(dir: &Path, n: u64) -> PathBuf {
    let path = dir.join(".canary").join("events.jsonl");
    let log = EventLog::open(&path).expect("log");
    for i in 1..=n {
        let mut e = Event::new(EventKind::Detection, Direction::Outbound, i);
        e.canary_id = Some("cnry_abcdefghijkl".to_string());
        log.append(&mut [e]).expect("append");
    }
    path
}

fn verify(events: &Path, extra: &[&str]) -> assert_cmd::assert::Assert {
    canary()
        .args(["verify-events", "--events"])
        .arg(events)
        .args(extra)
        .assert()
}

#[test]
fn signed_checkpoints_detect_truncation_and_forgery() {
    let dir = tempfile::tempdir().expect("tempdir");
    let events = chain(dir.path(), 4);
    let keys = dir.path().join("keys");
    let private = keys.join("canary.key");
    let public = keys.join("canary.key.pub");
    canary()
        .args(["keygen", "--private-key"])
        .arg(&private)
        .assert()
        .success()
        .stdout(predicate::str::contains("key id:"));
    canary()
        .args(["keygen", "--private-key"])
        .arg(&private)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("refusing to replace a key"));
    let checkpoints = dir.path().join("audit").join("checkpoints.jsonl");
    canary()
        .args(["checkpoint", "--events"])
        .arg(&events)
        .arg("--out")
        .arg(&checkpoints)
        .arg("--sign-key")
        .arg(&private)
        .assert()
        .success()
        .stdout(predicate::str::contains("record 4"))
        .stdout(predicate::str::contains("signed by key"));
    let cp = checkpoints.to_str().expect("utf8");
    let pk = public.to_str().expect("utf8");
    verify(
        &events,
        &["--checkpoints", cp, "--public-key", pk, "--require-signed"],
    )
    .success()
    .stdout(predicate::str::contains(
        "1 matched (1 with a verified signature)",
    ));

    // Truncation: still a consistent chain, but shorter than the checkpoint says.
    let text = fs::read_to_string(&events).expect("read");
    let kept: String = text.lines().take(3).map(|l| format!("{l}\n")).collect();
    fs::write(&events, kept).expect("truncate");
    verify(&events, &[]).success();
    verify(&events, &["--checkpoints", cp, "--public-key", pk])
        .code(3)
        .stdout(predicate::str::contains("records removed from the end"));
    fs::write(&events, &text).expect("restore");

    // A forged checkpoint (moved to another head) fails its signature.
    let cp_text = fs::read_to_string(&checkpoints).expect("cp");
    let line: serde_json::Value = serde_json::from_str(cp_text.trim()).expect("json");
    let head = line["head"].as_str().expect("head");
    fs::write(&checkpoints, cp_text.replace(head, &"b".repeat(64))).expect("forge");
    verify(&events, &["--checkpoints", cp, "--public-key", pk])
        .code(3)
        .stdout(predicate::str::contains("invalid signature"));
    // Without a key, a signed checkpoint is not silently trusted.
    fs::write(&checkpoints, &cp_text).expect("restore");
    verify(&events, &["--checkpoints", cp])
        .code(3)
        .stdout(predicate::str::contains("no --public-key"));
    // --require-signed needs a key; clap enforces it.
    verify(&events, &["--checkpoints", cp, "--require-signed"]).code(1);
}

#[test]
fn checkpoint_warns_when_the_key_sits_next_to_the_log() {
    let dir = tempfile::tempdir().expect("tempdir");
    let events = chain(dir.path(), 1);
    let private = dir.path().join(".canary").join("signing.key");
    canary()
        .args(["keygen", "--private-key"])
        .arg(&private)
        .assert()
        .success();
    canary()
        .args(["checkpoint", "--events"])
        .arg(&events)
        .arg("--sign-key")
        .arg(&private)
        .assert()
        .success()
        .stderr(predicate::str::contains("same directory as the events log"));
}

#[test]
fn rotation_keeps_the_chain_verifiable() {
    let dir = tempfile::tempdir().expect("tempdir");
    let events = chain(dir.path(), 3);
    canary()
        .args(["rotate", "--events"])
        .arg(&events)
        .assert()
        .success()
        .stdout(predicate::str::contains("events.000001.jsonl"));
    let log = EventLog::open(&events).expect("open");
    let mut e = Event::new(EventKind::Detection, Direction::Outbound, 9);
    log.append(std::slice::from_mut(&mut e)).expect("append");
    assert_eq!(e.seq, 4, "the chain continues across segments");
    verify(&events, &[])
        .success()
        .stdout(predicate::str::contains("4 records"))
        .stdout(predicate::str::contains("2 files"));
    canary()
        .args(["report", "--json", "--events"])
        .arg(&events)
        .assert()
        .success()
        .stdout(predicate::function(|s: &str| {
            serde_json::from_str::<serde_json::Value>(s)
                .map(|v| v.as_array().map(Vec::len) == Some(4))
                .unwrap_or(false)
        }));
}

#[test]
fn a_tampered_log_is_quarantined_at_startup_not_extended() {
    let dir = tempfile::tempdir().expect("tempdir");
    canary()
        .args(["init", "--dir"])
        .arg(dir.path())
        .assert()
        .success();
    let manifest = dir.path().join(".canary/manifest.json");
    let events = chain(dir.path(), 3);
    let text = fs::read_to_string(&events).expect("read");
    fs::write(&events, text.replacen("\"line_no\":2", "\"line_no\":5", 1)).expect("tamper");
    verify(&events, &[]).code(3);
    canary()
        .args(["scan", "--manifest"])
        .arg(&manifest)
        .write_stdin("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n")
        .assert()
        .success()
        .stderr(predicate::str::contains("failed verification at startup"));
    let quarantined: Vec<_> = fs::read_dir(dir.path().join(".canary"))
        .expect("list")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("events.broken-"))
        .collect();
    assert_eq!(
        quarantined.len(),
        1,
        "evidence is moved aside, never deleted"
    );
    verify(&events, &[])
        .success()
        .stdout(predicate::str::contains("1 records"));
}

#[test]
fn verify_without_a_reference_says_what_it_cannot_detect() {
    let dir = tempfile::tempdir().expect("tempdir");
    let events = chain(dir.path(), 2);
    verify(&events, &[])
        .success()
        .stdout(predicate::str::contains("No trusted reference was checked"));
}
