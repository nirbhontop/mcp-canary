use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use mcp_canary::events::{Direction, Event, EventKind, EventLog};
use predicates::prelude::*;
use serde_json::Value;

fn canary() -> Command {
    Command::cargo_bin("canary").expect("binary")
}

/// Writes a chain of detection events with the given timestamps and canary IDs.
fn chain(dir: &Path, items: &[(&str, &str)]) -> PathBuf {
    let path = dir.join(".canary").join("events.jsonl");
    let log = EventLog::open(&path).expect("log");
    for (i, (ts, id)) in items.iter().enumerate() {
        let mut e = Event::new(EventKind::Detection, Direction::Outbound, i as u64 + 1);
        e.ts_utc = (*ts).to_string();
        e.canary_id = Some((*id).to_string());
        e.method = Some("tools/call".to_string());
        log.append(&mut [e]).expect("append");
    }
    path
}

fn lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .expect("read")
        .lines()
        .map(str::to_owned)
        .collect()
}

fn rewrite(path: &Path, lines: &[String]) {
    fs::write(
        path,
        lines.iter().map(|l| format!("{l}\n")).collect::<String>(),
    )
    .expect("write");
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
fn report_prints_newest_first_as_table_and_json() {
    let dir = tempfile::tempdir().expect("tempdir");
    chain(
        dir.path(),
        &[
            ("2026-01-01T09:00:00.000Z", "cnry_oldestaaaaaa"),
            ("2026-01-03T09:00:00.000Z", "cnry_newestaaaaaa"),
            ("2026-01-02T09:00:00.000Z", "cnry_middleaaaaaa"),
        ],
    );
    let out = canary()
        .current_dir(dir.path())
        .arg("report")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(out).expect("utf8");
    let rows: Vec<&str> = text.lines().collect();
    assert!(rows[0].starts_with("TIMESTAMP"));
    assert!(rows[1].contains("cnry_newestaaaaaa"));
    assert!(rows[2].contains("cnry_middleaaaaaa"));
    assert!(rows[3].contains("cnry_oldestaaaaaa"));

    let out = canary()
        .current_dir(dir.path())
        .args(["report", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: Value = serde_json::from_slice(&out).expect("json");
    assert_eq!(json[0]["canary_id"], "cnry_newestaaaaaa");
    assert_eq!(json.as_array().map(Vec::len), Some(3));
}

#[test]
fn status_reports_counts_and_chain() {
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
        .stdout(predicate::str::contains("canaries: 14"))
        .stdout(predicate::str::contains("no events log"));
    chain(
        dir.path(),
        &[("2026-01-01T09:00:00.000Z", "cnry_aaaaaaaaaaaa")],
    );
    let out = canary()
        .current_dir(dir.path())
        .args(["status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: Value = serde_json::from_slice(&out).expect("json");
    assert_eq!(json["leaks"], 1);
    assert_eq!(json["chain"]["records"], 1);
    assert_eq!(json["chain"]["failure"], Value::Null);
}

#[test]
fn verify_events_accepts_intact_chain_and_expected_head() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = chain(
        dir.path(),
        &[("2026-01-01T00:00:00.000Z", "cnry_aaaaaaaaaaaa"); 3],
    );
    let out = canary()
        .args(["verify-events", "--json", "--events"])
        .arg(&path)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: Value = serde_json::from_slice(&out).expect("json");
    assert_eq!(json["records"], 3);
    let head = json["head"].as_str().expect("head").to_string();
    canary()
        .args(["verify-events", "--expect-head", &head, "--events"])
        .arg(&path)
        .assert()
        .success();
    canary()
        .args([
            "verify-events",
            "--expect-head",
            &"0".repeat(64),
            "--events",
        ])
        .arg(&path)
        .assert()
        .code(3)
        .stdout(predicate::str::contains("does not match the expected"));
}

type Tamper = Box<dyn Fn(&mut Vec<String>)>;

#[test]
fn verify_events_detects_each_kind_of_tampering() {
    let items = [("2026-01-01T00:00:00.000Z", "cnry_aaaaaaaaaaaa"); 4];
    let cases: Vec<(&str, Tamper, &str)> = vec![
        (
            "modified",
            Box::new(|l: &mut Vec<String>| l[1] = l[1].replace("tools/call", "tools/list")),
            "line 2: hash mismatch",
        ),
        (
            "deleted",
            Box::new(|l: &mut Vec<String>| {
                l.remove(1);
            }),
            "line 2: sequence number 3, expected 2",
        ),
        (
            "reordered",
            Box::new(|l: &mut Vec<String>| l.swap(1, 2)),
            "line 2: sequence number 3, expected 2",
        ),
        (
            "malformed",
            Box::new(|l: &mut Vec<String>| l[2] = "{oops".to_string()),
            "line 3: malformed record",
        ),
        (
            "truncated-head",
            Box::new(|l: &mut Vec<String>| {
                l.remove(0);
            }),
            "line 1: sequence number 2, expected 1",
        ),
    ];
    for (name, tamper, expected) in cases {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = chain(dir.path(), &items);
        let mut l = lines(&path);
        tamper(&mut l);
        rewrite(&path, &l);
        canary()
            .args(["verify-events", "--events"])
            .arg(&path)
            .assert()
            .code(3)
            .stdout(predicate::str::contains(expected).name(name));
    }
}

#[test]
fn verify_events_on_missing_log_is_an_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    canary()
        .current_dir(dir.path())
        .arg("verify-events")
        .assert()
        .code(1);
}
