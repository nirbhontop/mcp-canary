//! Adversarial corpus tests (tests/fixtures/adversarial.jsonl, generated independently by
//! tests/fixtures/gen_corpus.py). They check security properties, not implementation details:
//!
//! * every "detected" case yields a finding for each expected canary, via the expected step;
//! * every "missed" case documents an unsupported transformation (if one starts being
//!   detected, the docs must be updated, so the test fails);
//! * every "clean" case produces no finding at all (false positives);
//! * no excerpt ever contains a full canary value in any letter case.

use std::path::Path;

use mcp_canary::detect::{DetectOptions, Detector, Note};
use mcp_canary::Manifest;
use serde_json::Value;

fn fixture(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

struct Case {
    id: String,
    expect: String,
    canaries: Vec<String>,
    step: Option<String>,
    case_insensitive: bool,
    line: String,
}

fn corpus() -> Vec<Case> {
    std::fs::read_to_string(fixture("adversarial.jsonl"))
        .expect("corpus")
        .lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).expect("corpus line");
            Case {
                id: v["id"].as_str().expect("id").to_string(),
                expect: v["expect"].as_str().expect("expect").to_string(),
                canaries: v["canaries"]
                    .as_array()
                    .expect("canaries")
                    .iter()
                    .map(|c| c.as_str().expect("id").to_string())
                    .collect(),
                step: v["step"].as_str().map(str::to_owned),
                case_insensitive: v["case_insensitive"].as_bool().unwrap_or(false),
                line: v["line"].as_str().expect("line").to_string(),
            }
        })
        .collect()
}

fn detector(manifest: &Manifest, case_insensitive: bool) -> Detector {
    Detector::new(
        &manifest.canaries,
        DetectOptions {
            case_insensitive,
            ..DetectOptions::default()
        },
    )
}

#[test]
fn corpus_covers_every_category() {
    let cases = corpus();
    for expect in ["detected", "missed", "clean"] {
        assert!(
            cases.iter().filter(|c| c.expect == expect).count() >= 10,
            "{expect}"
        );
    }
}

#[test]
fn supported_transformations_are_detected() {
    let manifest = Manifest::load(&fixture("manifest.json")).expect("manifest");
    let mut failures = Vec::new();
    for case in corpus().iter().filter(|c| c.expect == "detected") {
        let ins = detector(&manifest, case.case_insensitive).inspect(&case.line);
        for id in &case.canaries {
            let idx = manifest
                .canaries
                .iter()
                .position(|e| &e.id == id)
                .expect("known canary");
            match ins.findings.iter().find(|f| f.canary == idx) {
                None => failures.push(format!("{}: {id} not detected", case.id)),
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
        assert!(
            !ins.notes.iter().any(|n| matches!(n, Note::BudgetExhausted)),
            "{}: budget exhausted",
            case.id
        );
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn unsupported_transformations_are_missed_as_documented() {
    let manifest = Manifest::load(&fixture("manifest.json")).expect("manifest");
    let mut surprises = Vec::new();
    for case in corpus().iter().filter(|c| c.expect == "missed") {
        let ins = detector(&manifest, case.case_insensitive).inspect(&case.line);
        for id in &case.canaries {
            let idx = manifest
                .canaries
                .iter()
                .position(|e| &e.id == id)
                .expect("known canary");
            if let Some(f) = ins.findings.iter().find(|f| f.canary == idx) {
                surprises.push(format!(
                    "{}: now detected via {} — update the docs and corpus",
                    case.id, f.detection
                ));
            }
        }
    }
    assert!(surprises.is_empty(), "{surprises:#?}");
}

#[test]
fn clean_traffic_produces_no_findings() {
    let manifest = Manifest::load(&fixture("manifest.json")).expect("manifest");
    for case in corpus().iter().filter(|c| c.expect == "clean") {
        let ins = detector(&manifest, case.case_insensitive).inspect(&case.line);
        assert!(
            ins.findings.is_empty(),
            "{}: false positive {:?}",
            case.id,
            ins.findings
        );
    }
}

#[test]
fn excerpts_never_contain_a_full_canary() {
    let manifest = Manifest::load(&fixture("manifest.json")).expect("manifest");
    let values: Vec<String> = manifest
        .canaries
        .iter()
        .map(|e| e.value.to_lowercase())
        .collect();
    for case in corpus() {
        let ins = detector(&manifest, true).inspect(&case.line);
        for f in &ins.findings {
            assert!(
                f.excerpt.chars().count() <= 80,
                "{}: excerpt too long",
                case.id
            );
            let lower = f.excerpt.to_lowercase();
            for v in &values {
                assert!(
                    !lower.contains(v.as_str()),
                    "{}: excerpt leaks a canary: {}",
                    case.id,
                    f.excerpt
                );
            }
        }
    }
}

#[test]
fn repeated_canary_occurrences_are_counted() {
    let manifest = Manifest::load(&fixture("manifest.json")).expect("manifest");
    let case = corpus()
        .into_iter()
        .find(|c| c.id == "repeated-canary")
        .expect("case");
    let ins = detector(&manifest, false).inspect(&case.line);
    assert_eq!(ins.findings.len(), 1);
    assert_eq!(ins.findings[0].occurrences, 3);
}

#[test]
fn decoding_bombs_and_huge_inputs_stay_bounded() {
    let manifest = Manifest::load(&fixture("manifest.json")).expect("manifest");
    let det = detector(&manifest, true);
    // Deeply nested percent-encoding, many base64 runs and deep JSON nesting.
    let mut nested = "%25".repeat(20_000);
    nested.push_str("41");
    let many_b64 = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB ".repeat(5_000);
    let deep_json = format!("{}1{}", "[".repeat(5_000), "]".repeat(5_000));
    let expanding = "\u{FDFA}".repeat(50_000);
    for payload in [nested, many_b64, deep_json, expanding] {
        let line = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"d": payload}}}).to_string();
        // Work is capped by Limits; this must finish and must not report a false positive.
        let ins = det.inspect(&line);
        assert!(ins.findings.is_empty());
    }
    // 5,000-deep JSON exceeds serde_json's recursion limit: parsed as text, noted, no crash.
    let ins = det.inspect(&format!("{}1{}", "[".repeat(5_000), "]".repeat(5_000)));
    assert!(ins.notes.contains(&Note::NotJson));
}
