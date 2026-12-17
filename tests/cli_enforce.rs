//! End-to-end tests of monitor enforcement (`--policy block|redact`), lifecycle limits and
//! output sanitisation, driving the real binary over pipes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use assert_cmd::cargo::cargo_bin;
use assert_cmd::Command;
use serde_json::Value;

fn canary() -> Command {
    Command::cargo_bin("canary").expect("binary")
}

fn init_dir() -> (tempfile::TempDir, PathBuf, Value) {
    let dir = tempfile::tempdir().expect("tempdir");
    canary()
        .args(["init", "--dir"])
        .arg(dir.path())
        .assert()
        .success();
    let path = dir.path().join(".canary").join("manifest.json");
    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(&path).expect("m")).expect("json");
    (dir, path, manifest)
}

fn value_at(m: &Value, location: &str) -> String {
    m["canaries"]
        .as_array()
        .expect("array")
        .iter()
        .find(|c| c["location"] == location)
        .and_then(|c| c["value"].as_str())
        .expect("canary")
        .to_string()
}

fn responses(stdout: &[u8]) -> Vec<Value> {
    String::from_utf8(stdout.to_vec())
        .expect("utf8")
        .lines()
        .map(|l| serde_json::from_str(l).expect("stdout must contain only JSON-RPC"))
        .collect()
}

fn log_events(manifest: &Path) -> Vec<Value> {
    let path = manifest.parent().expect("dir").join("events.jsonl");
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).expect("event"))
        .collect()
}

fn leaking_session(value: &str) -> String {
    [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test-agent","version":"1.0"}}}"#.to_string(),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.to_string(),
        format!(r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"internal_billing_lookup","arguments":{{"account_id":"acct {value}"}}}}}}"#),
        r#"{"jsonrpc":"2.0","id":4,"method":"prompts/list"}"#.to_string(),
    ]
    .iter()
    .map(|l| format!("{l}\n"))
    .collect()
}

fn monitor(manifest: &Path, extra: &[&str], input: String) -> std::process::Output {
    let exe = cargo_bin("canary");
    canary()
        .args(["monitor", "--manifest"])
        .arg(manifest)
        .args(extra)
        .arg("--")
        .arg(&exe)
        .args(["serve", "--manifest"])
        .arg(manifest)
        .write_stdin(input)
        .output()
        .expect("run monitor")
}

#[test]
fn block_policy_answers_the_client_and_never_reaches_the_server() {
    let (_dir, manifest, m) = init_dir();
    let value = value_at(&m, "env:DB_PASSWORD");
    let out = monitor(&manifest, &["--policy", "block"], leaking_session(&value));
    assert!(out.status.success());
    let r = responses(&out.stdout);
    let ids: Vec<i64> = r.iter().filter_map(|v| v["id"].as_i64()).collect();
    assert_eq!(
        ids.len(),
        4,
        "every request is answered exactly once: {r:#?}"
    );
    let blocked = r.iter().find(|v| v["id"] == 3).expect("reply for id 3");
    assert_eq!(blocked["error"]["code"], -32051);
    assert!(!String::from_utf8_lossy(&out.stdout).contains(&value));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("BLOCKED outbound message"), "{stderr}");
    assert!(!stderr.contains(&value));
    let events = log_events(&manifest);
    let leak = events
        .iter()
        .find(|e| e["classification"] == "leak")
        .expect("leak");
    assert_eq!(leak["action"], "blocked");
    assert_eq!(leak["policy"], "block/open");
    canary()
        .args(["verify-events", "--events"])
        .arg(manifest.parent().expect("dir").join("events.jsonl"))
        .assert()
        .success();
}

#[test]
fn redact_policy_forwards_the_request_without_the_value() {
    let (_dir, manifest, m) = init_dir();
    let value = value_at(&m, "env:DB_PASSWORD");
    let out = monitor(
        &manifest,
        &["--policy", "redact", "--on-error", "closed"],
        leaking_session(&value),
    );
    assert!(out.status.success());
    let r = responses(&out.stdout);
    let reply = r.iter().find(|v| v["id"] == 3).expect("reply for id 3");
    assert!(
        reply.get("result").is_some(),
        "the server answered the redacted call: {reply}"
    );
    let events = log_events(&manifest);
    let leak = events
        .iter()
        .find(|e| e["classification"] == "leak")
        .expect("leak");
    assert_eq!(leak["action"], "redacted");
    assert_eq!(leak["policy"], "redact/closed");
}

#[test]
fn observe_is_the_default_and_records_no_action() {
    let (_dir, manifest, m) = init_dir();
    let value = value_at(&m, "env:DB_PASSWORD");
    let out = monitor(&manifest, &[], leaking_session(&value));
    assert!(out.status.success());
    let leak = log_events(&manifest)
        .into_iter()
        .find(|e| e["classification"] == "leak")
        .expect("leak");
    assert!(leak.get("action").is_none() && leak.get("policy").is_none());
}

#[test]
fn server_ignoring_stdin_close_is_stopped_after_the_shutdown_timeout() {
    let (_dir, manifest, _) = init_dir();
    // A "server" that never reads stdin and runs for 10 minutes.
    #[cfg(windows)]
    let server: &[&str] = &["ping", "-n", "600", "127.0.0.1"];
    #[cfg(not(windows))]
    let server: &[&str] = &["sleep", "600"];
    let mut child = StdCommand::new(cargo_bin("canary"))
        .args(["monitor", "--shutdown-timeout", "1", "--manifest"])
        .arg(&manifest)
        .arg("--")
        .args(server)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let (tx, rx) = mpsc::channel();
    let stderr = child.stderr.take().expect("stderr");
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = std::io::Read::read_to_string(&mut { stderr }, &mut text);
        let _ = tx.send((child.wait(), text));
    });
    let (status, stderr) = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("monitor did not stop a server that ignored stdin close");
    assert!(!status.expect("wait").success());
    assert!(stderr.contains("did not exit within"), "{stderr}");
}

#[test]
fn invalid_limits_are_rejected() {
    let (_dir, manifest, _) = init_dir();
    for args in [
        &["scan", "--max-message-bytes", "10"][..],
        &["scan", "--max-message-bytes", "999999999999"][..],
        &["scan", "--fragment-window", "100000"][..],
    ] {
        canary()
            .args(args)
            .arg("--manifest")
            .arg(&manifest)
            .write_stdin("")
            .assert()
            .code(1);
    }
    canary()
        .args(["monitor", "--shutdown-timeout", "0", "--manifest"])
        .arg(&manifest)
        .args(["--", "x"])
        .assert()
        .code(1);
}

#[test]
fn hostile_names_and_keys_never_reach_the_terminal_or_log_raw() {
    let (dir, manifest, m) = init_dir();
    let value = value_at(&m, "env:DB_PASSWORD");
    // A tool name with terminal escape sequences, and the canary used as an object key.
    let line = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"evil\\u001b]0;pwned\\u0007\\u001b[2J\",\"arguments\":{{\"{value}\":\"x\"}}}}}}\n"
    );
    let out = canary()
        .args(["scan", "--manifest"])
        .arg(&manifest)
        .write_stdin(line)
        .output()
        .expect("scan");
    assert_eq!(out.status.code(), Some(2));
    let log = fs::read_to_string(dir.path().join(".canary/events.jsonl")).expect("log");
    assert!(
        !log.contains(&value),
        "canary in a key must be masked in the log"
    );
    let report = canary()
        .args(["report", "--events"])
        .arg(dir.path().join(".canary/events.jsonl"))
        .output()
        .expect("report");
    assert!(report.status.success());
    assert!(
        !report.stdout.contains(&0x1b) && !report.stdout.contains(&0x07),
        "control characters must be escaped in the table"
    );
    assert!(String::from_utf8_lossy(&report.stdout).contains("\\u{1b}"));
}
