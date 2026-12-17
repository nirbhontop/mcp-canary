//! Adversarial corpus tests (tests/fixtures/adversarial.jsonl, generated independently by
//! tests/fixtures/gen_corpus.py, which documents the format). They check security
//! properties, not implementation details:
//!
//! * every "detected" case yields a finding for each expected canary, via the expected step;
//! * every "missed" case is a documented limitation: none of its canaries may be reported,
//!   so the tool never claims coverage it does not have (if one starts being detected, the
//!   docs and corpus must be updated, so the test fails);
//! * every "clean" case produces no finding at all (false positives);
//! * no excerpt or evidence path ever contains a full canary value in any letter case.
//!
//! Every case runs through a [`Session`], message by message, exactly as the monitor does.

use std::collections::BTreeMap;
use std::path::Path;

use mcp_canary::detect::{DetectOptions, Detector, Finding, Note, Session};
use mcp_canary::events::Direction;
use mcp_canary::scan::{DEFAULT_FRAGMENT_WINDOW, MAX_TRACKED_PIECES};
use mcp_canary::Manifest;
use serde_json::Value;

fn fixture(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

struct Case {
    id: String,
    category: String,
    expect: String,
    why: String,
    canaries: Vec<String>,
    step: Option<String>,
    case_insensitive: bool,
    messages: Vec<(Direction, Vec<u8>)>,
}

fn decode_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn corpus() -> Vec<Case> {
    std::fs::read_to_string(fixture("adversarial.jsonl"))
        .expect("corpus")
        .lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).expect("corpus line");
            let text = |k: &str| v[k].as_str().unwrap_or_else(|| panic!("{k}")).to_string();
            let messages = v["messages"]
                .as_array()
                .expect("messages")
                .iter()
                .map(|m| {
                    let direction = match m["direction"].as_str() {
                        Some("inbound") => Direction::Inbound,
                        _ => Direction::Outbound,
                    };
                    let bytes = match (m["line"].as_str(), m["line_hex"].as_str()) {
                        (Some(line), _) => line.as_bytes().to_vec(),
                        (None, Some(hex)) => decode_hex(hex),
                        _ => panic!("message without line"),
                    };
                    (direction, bytes)
                })
                .collect();
            Case {
                id: text("id"),
                category: text("category"),
                expect: text("expect"),
                why: text("why"),
                canaries: v["canaries"]
                    .as_array()
                    .expect("canaries")
                    .iter()
                    .map(|c| c.as_str().expect("id").to_string())
                    .collect(),
                step: v["step"].as_str().map(str::to_owned),
                case_insensitive: v["case_insensitive"].as_bool().unwrap_or(false),
                messages,
            }
        })
        .collect()
}

fn manifest() -> Manifest {
    Manifest::load(&fixture("manifest.json")).expect("manifest")
}

/// Runs a case through a fresh session and returns every finding and note.
fn run(manifest: &Manifest, case: &Case, case_insensitive: bool) -> (Vec<Finding>, Vec<Note>) {
    let detector = Detector::new(
        &manifest.canaries,
        DetectOptions {
            case_insensitive,
            ..DetectOptions::default()
        },
    );
    let mut session = Session::new(detector, DEFAULT_FRAGMENT_WINDOW, MAX_TRACKED_PIECES);
    let mut line_no: BTreeMap<bool, u64> = BTreeMap::new();
    let mut findings = Vec::new();
    let mut notes = Vec::new();
    for (direction, bytes) in &case.messages {
        let n = line_no.entry(*direction == Direction::Inbound).or_insert(0);
        *n += 1;
        let ins = session.inspect(*direction, *n, bytes);
        findings.extend(ins.findings);
        notes.extend(ins.notes);
    }
    (findings, notes)
}

fn index(manifest: &Manifest, id: &str) -> usize {
    manifest
        .canaries
        .iter()
        .position(|e| e.id == id)
        .expect("known canary")
}

#[test]
fn corpus_covers_every_category_with_explanations() {
    let cases = corpus();
    for expect in ["detected", "missed", "clean"] {
        assert!(
            cases.iter().filter(|c| c.expect == expect).count() >= 10,
            "{expect}"
        );
    }
    for category in [
        "exact",
        "structured",
        "escape",
        "encoding",
        "nested",
        "unicode",
        "case",
        "fragment",
        "session",
        "malformed-json",
        "invalid-utf8",
        "oversized",
        "unsupported",
        "false-positive",
    ] {
        assert!(
            cases.iter().any(|c| c.category == category),
            "no case in category {category}"
        );
    }
    let mut ids: Vec<&str> = cases.iter().map(|c| c.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), cases.len(), "case ids are unique");
    for c in &cases {
        assert!(
            !c.why.is_empty(),
            "{}: every case explains its expectation",
            c.id
        );
        assert!(!c.messages.is_empty(), "{}", c.id);
    }
}

#[test]
fn supported_transformations_are_detected() {
    let manifest = manifest();
    let mut failures = Vec::new();
    for case in corpus().iter().filter(|c| c.expect == "detected") {
        let (findings, notes) = run(&manifest, case, case.case_insensitive);
        for id in &case.canaries {
            let idx = index(&manifest, id);
            match findings.iter().find(|f| f.canary == idx) {
                None => failures.push(format!("{}: {id} not detected ({})", case.id, case.why)),
                Some(f) => {
                    let step = case.step.as_deref().unwrap_or("exact");
                    if !f.detection.ends_with(step) {
                        failures.push(format!(
                            "{}: detected via {} (expected ...{step})",
                            case.id, f.detection
                        ));
                    }
                }
            }
        }
        if notes.iter().any(Note::is_incomplete) {
            failures.push(format!("{}: inspection incomplete: {notes:?}", case.id));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn unsupported_transformations_are_never_claimed() {
    let manifest = manifest();
    let mut surprises = Vec::new();
    for case in corpus().iter().filter(|c| c.expect == "missed") {
        // Also with case folding on: a documented miss must not be "found" by accident.
        for ci in [case.case_insensitive, true] {
            if ci && case.id == "lowercase-default" {
                continue; // this case is exactly "case folding is off"
            }
            let (findings, _) = run(&manifest, case, ci);
            for id in &case.canaries {
                if let Some(f) = findings.iter().find(|f| f.canary == index(&manifest, id)) {
                    surprises.push(format!(
                        "{}: now detected via {} (case_insensitive={ci}); update the docs and corpus",
                        case.id, f.detection
                    ));
                }
            }
        }
    }
    assert!(surprises.is_empty(), "{surprises:#?}");
}

#[test]
fn clean_traffic_produces_no_findings() {
    let manifest = manifest();
    for case in corpus().iter().filter(|c| c.expect == "clean") {
        for ci in [false, true] {
            let (findings, _) = run(&manifest, case, ci);
            assert!(
                findings.is_empty(),
                "{} ({}): false positive {:?}",
                case.id,
                case.why,
                findings
            );
        }
    }
}

#[test]
fn findings_never_contain_a_full_canary() {
    let manifest = manifest();
    let values: Vec<String> = manifest
        .canaries
        .iter()
        .map(|e| e.value.to_lowercase())
        .collect();
    for case in corpus() {
        let (findings, _) = run(&manifest, &case, true);
        for f in &findings {
            assert!(
                f.excerpt.chars().count() <= 80,
                "{}: excerpt too long",
                case.id
            );
            let text = format!("{} {}", f.excerpt, f.evidence_path.as_deref().unwrap_or(""))
                .to_lowercase();
            for v in &values {
                assert!(
                    !text.contains(v.as_str()),
                    "{}: finding leaks a canary: {text}",
                    case.id
                );
            }
        }
    }
}

#[test]
fn findings_record_their_provenance() {
    let manifest = manifest();
    let cases = corpus();
    let get = |id: &str| cases.iter().find(|c| c.id == id).expect("case");
    let (f, _) = run(&manifest, get("repeated-canary"), false);
    assert_eq!((f.len(), f[0].occurrences), (1, 3));
    let (f, _) = run(&manifest, get("fragment-two-fields"), false);
    assert_eq!(
        f[0].evidence_path.as_deref(),
        Some("/params/arguments/a,/params/arguments/b")
    );
    let (f, _) = run(&manifest, get("split-interleaved"), false);
    assert_eq!(f.len(), 2);
    for finding in &f {
        let path = finding.evidence_path.as_deref().expect("pieces");
        assert_eq!(path.matches("line ").count(), 2, "{path}");
    }
    let (_, notes) = run(&manifest, get("invalid-utf8-around"), false);
    assert!(notes.contains(&Note::InvalidUtf8));
}

#[test]
fn decoding_bombs_and_huge_inputs_stay_bounded() {
    let manifest = manifest();
    let det = Detector::new(
        &manifest.canaries,
        DetectOptions {
            case_insensitive: true,
            ..DetectOptions::default()
        },
    );
    // Deeply nested percent-encoding, many base64 runs, deep JSON nesting, NFKC expansion,
    // and a flood of canary-prefix pieces.
    let mut nested = "%25".repeat(20_000);
    nested.push_str("41");
    let many_b64 = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB ".repeat(5_000);
    let deep_json = format!("{}1{}", "[".repeat(5_000), "]".repeat(5_000));
    let expanding = "\u{FDFA}".repeat(50_000);
    let prefix = &manifest.canaries[0].value[..20];
    let start = std::time::Instant::now();
    for payload in [nested, many_b64, deep_json, expanding] {
        let line = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"d": payload}}}).to_string();
        let ins = det.inspect(&line);
        assert!(ins.findings.is_empty());
    }
    let pieces: Vec<String> = (0..20_000).map(|_| prefix.to_string()).collect();
    let flood =
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"x","params":{"p": pieces}}).to_string();
    let ins = det.inspect(&flood);
    assert!(ins.findings.is_empty());
    assert!(ins.pieces.len() <= 256, "pieces per message are capped");
    // Generous bound for slow CI machines; the point is "finishes", not a benchmark.
    assert!(
        start.elapsed() < std::time::Duration::from_secs(60),
        "{:?}",
        start.elapsed()
    );
    // 5,000-deep JSON exceeds serde_json's recursion limit: parsed as text, noted, no crash.
    let ins = det.inspect(&format!("{}1{}", "[".repeat(5_000), "]".repeat(5_000)));
    assert!(ins.notes.contains(&Note::NotJson));
}
