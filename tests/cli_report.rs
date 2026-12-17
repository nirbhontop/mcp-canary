use std::fs;

use assert_cmd::Command;
use predicates::prelude::*;

fn canary() -> Command {
    Command::cargo_bin("canary").expect("binary")
}

fn event_line(ts: &str, id: &str, method: &str) -> String {
    format!(
        "{{\"ts_utc\":\"{ts}\",\"canary_id\":\"{id}\",\"location\":\"env:DB_PASSWORD\",\"line_no\":1,\"direction\":\"outbound\",\"method\":\"{method}\",\"excerpt\":\"CANARY-****\"}}\n"
    )
}

#[test]
fn report_without_events_prints_message() {
    let dir = tempfile::tempdir().expect("tempdir");
    canary()
        .current_dir(dir.path())
        .arg("report")
        .assert()
        .success()
        .stdout("No canary events recorded.\n");
}

#[test]
fn report_prints_newest_first_and_skips_bad_lines() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("events.jsonl");
    let text = [
        event_line("2026-01-01T09:00:00Z", "cnry_oldestaaaaaa", "tools/call"),
        "this line is broken\n".to_string(),
        event_line("2026-01-03T09:00:00Z", "cnry_newestaaaaaa", "tools/call"),
        event_line(
            "2026-01-02T09:00:00Z",
            "cnry_middleaaaaaa",
            "resources/read",
        ),
    ]
    .concat();
    fs::write(&path, text).expect("write");

    let output = canary()
        .args(["report", "--events"])
        .arg(&path)
        .assert()
        .success()
        .stderr(predicate::str::contains("warning: skipping bad line 2"))
        .get_output()
        .stdout
        .clone();
    let stdout = String::from_utf8(output).expect("utf8");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 4);
    assert!(lines[0].starts_with("TIMESTAMP"));
    assert!(lines[1].contains("cnry_newestaaaaaa"));
    assert!(lines[2].contains("cnry_middleaaaaaa"));
    assert!(lines[3].contains("cnry_oldestaaaaaa"));
}

#[test]
fn status_counts_canaries_and_events() {
    let dir = tempfile::tempdir().expect("tempdir");
    canary()
        .args(["init", "--count", "4", "--dir"])
        .arg(dir.path())
        .assert()
        .success();
    canary()
        .current_dir(dir.path())
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("canaries: 4"))
        .stdout(predicate::str::contains("events:   0"));

    fs::write(
        dir.path().join(".canary/events.jsonl"),
        event_line("2026-01-01T09:00:00Z", "cnry_aaaaaaaaaaaa", "tools/call"),
    )
    .expect("write");
    canary()
        .current_dir(dir.path())
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("events:   1"));
}
