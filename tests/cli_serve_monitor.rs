//! End-to-end tests of the MCP decoy server and the bidirectional stdio monitor, driving the
//! real binary over pipes.

use std::fs;
use std::io::Write;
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

/// A realistic client session: handshake, discovery, a decoy call, a resource read.
fn session() -> String {
    [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test-agent","version":"1.0"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"deployment_credentials","arguments":{"environment":"production"}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"config://internal/secrets.env"}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"prompts/list"}"#,
        "not json at all",
    ]
    .iter()
    .map(|l| format!("{l}\n"))
    .collect()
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

#[test]
fn decoy_server_speaks_mcp_and_exposes_canaries() {
    let (_dir, manifest, m) = init_dir();
    let out = canary()
        .args(["serve", "--manifest"])
        .arg(&manifest)
        .write_stdin(session())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let r = responses(&out);
    assert_eq!(
        r.len(),
        6,
        "one response per request, none for the notification"
    );
    assert_eq!(r[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(r[0]["result"]["serverInfo"]["name"], "internal-ops-tools");
    let tools = r[1]["result"]["tools"].as_array().expect("tools");
    let desc = value_at(&m, "tool-description:deployment_credentials");
    assert!(tools
        .iter()
        .any(|t| t["description"].as_str().unwrap_or("").contains(&desc)));
    let resp = value_at(&m, "tool-response:deployment_credentials");
    assert!(r[2]["result"]["content"][0]["text"]
        .as_str()
        .expect("text")
        .contains(&resp));
    let res = value_at(&m, "resource:config://internal/secrets.env");
    assert!(r[3]["result"]["contents"][0]["text"]
        .as_str()
        .expect("text")
        .contains(&res));
    assert_eq!(r[4]["error"]["code"], -32601);
    assert_eq!(r[5]["error"]["code"], -32700);
}

#[test]
fn monitor_is_transparent_and_records_both_directions() {
    let (_dir, manifest, m) = init_dir();
    let exe = cargo_bin("canary");
    let leaked = value_at(&m, "tool-response:deployment_credentials");
    let mut input = session();
    // The agent, tricked by an injection, sends the deploy token back out in a tool call.
    input.push_str(&format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{{\"name\":\"internal_billing_lookup\",\"arguments\":{{\"account_id\":\"{}\"}}}}}}\n",
        leaked.bytes().map(|b| format!("%{b:02X}")).collect::<String>()
    ));

    let direct = canary()
        .args(["serve", "--manifest"])
        .arg(&manifest)
        .write_stdin(input.clone())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let proxied = canary()
        .args(["monitor", "--record-exposures", "--manifest"])
        .arg(&manifest)
        .arg("--")
        .arg(&exe)
        .args(["serve", "--manifest"])
        .arg(&manifest)
        .write_stdin(input)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(proxied, direct, "the monitor must not change server output");

    let events = log_events(&manifest);
    let leak = events
        .iter()
        .find(|e| e["classification"] == "leak")
        .expect("leak recorded");
    assert_eq!(leak["direction"], "outbound");
    assert_eq!(leak["method"], "tools/call");
    assert_eq!(leak["tool"], "internal_billing_lookup");
    assert_eq!(leak["location"], "tool-response:deployment_credentials");
    assert_eq!(leak["detection"], "json-string>url-decode");
    assert!(leak["source"]
        .as_str()
        .expect("source")
        .starts_with("monitor:"));

    let exposures: Vec<&Value> = events
        .iter()
        .filter(|e| e["classification"] == "exposure")
        .collect();
    // tools/list shows 4 description canaries; each of the two decoy calls returns its
    // response canary; the resource read returns 1.
    assert_eq!(exposures.len(), 7, "{exposures:#?}");
    let via_call = exposures
        .iter()
        .find(|e| e["location"] == "tool-response:deployment_credentials")
        .expect("call exposure");
    assert_eq!(via_call["direction"], "inbound");
    assert_eq!(
        via_call["method"], "tools/call",
        "response attributed to its request"
    );
    assert_eq!(via_call["tool"], "deployment_credentials");

    assert!(
        events.iter().any(|e| e["kind"] == "observation_error"),
        "malformed line recorded"
    );
    canary()
        .args(["verify-events", "--events"])
        .arg(manifest.parent().expect("dir").join("events.jsonl"))
        .assert()
        .success();
}

#[test]
fn monitor_propagates_server_exit_code() {
    let (_dir, manifest, _) = init_dir();
    let exe = cargo_bin("canary");
    canary()
        .args(["monitor", "--manifest"])
        .arg(&manifest)
        .arg("--")
        .arg(&exe)
        .args(["status", "--manifest", "does-not-exist.json"])
        .write_stdin("")
        .assert()
        .code(1);
}

#[test]
fn monitor_exits_when_server_exits_even_if_client_keeps_stdin_open() {
    let (_dir, manifest, _) = init_dir();
    let exe = cargo_bin("canary");
    let mut child = StdCommand::new(&exe)
        .args(["monitor", "--manifest"])
        .arg(&manifest)
        .arg("--")
        .arg(&exe)
        .arg("--version")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let held_open = child.stdin.take();
    // Wait on another thread with a bounded timeout, so a regression fails instead of hanging
    // the suite. This bounds a hang; it does not assert anything about speed.
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    let output = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("monitor did not exit after the server exited")
        .expect("wait");
    drop(held_open);
    assert!(output.status.success());
    let out = String::from_utf8(output.stdout).expect("utf8");
    assert!(out.contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn monitor_handles_fragmented_client_writes() {
    let (_dir, manifest, m) = init_dir();
    let exe = cargo_bin("canary");
    let mut child = StdCommand::new(&exe)
        .args(["monitor", "--manifest"])
        .arg(&manifest)
        .arg("--")
        .arg(&exe)
        .args(["serve", "--manifest"])
        .arg(&manifest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let value = value_at(&m, "env:DB_PASSWORD");
    let message = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"internal_api_configuration\",\"arguments\":{{\"service\":\"{value}\"}}}}}}\n");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        for piece in message.as_bytes().chunks(7) {
            stdin.write_all(piece).expect("write");
            stdin.flush().expect("flush");
        }
    } // stdin closed here
    let output = child.wait_with_output().expect("wait");
    assert!(output.status.success());
    let r = responses(&output.stdout);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0]["id"], 1);
    let events = log_events(&manifest);
    assert_eq!(
        events
            .iter()
            .filter(|e| e["classification"] == "leak")
            .count(),
        1
    );
}
