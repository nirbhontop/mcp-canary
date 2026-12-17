//! Reproducible benchmarks for mcp-canary.
//!
//! Run from the repository root (release mode matters):
//!
//! ```sh
//! cargo build --release
//! cargo run --release --example bench
//! ```
//!
//! Everything is deterministic except wall-clock time: the synthetic clean traffic uses a
//! fixed seed, and the adversarial corpus is tests/fixtures/adversarial.jsonl.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use mcp_canary::detect::{DetectOptions, Detector};
use mcp_canary::events::{verify_log, Direction, Event, EventKind, EventLog};
use mcp_canary::Manifest;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{json, Value};

const CLEAN_MESSAGES: usize = 20_000;
const EVENT_APPENDS: u64 = 1_000;
const STARTUP_RUNS: u32 = 30;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// Realistic clean MCP traffic: requests, tool calls, long text results, base64 blobs.
fn clean_traffic(n: usize) -> Vec<String> {
    let mut rng = StdRng::seed_from_u64(42);
    let words = [
        "deploy", "billing", "user", "report", "token", "error", "status", "query", "invoice",
        "the", "a", "of",
    ];
    let text = |rng: &mut StdRng, len: usize| -> String {
        (0..len)
            .map(|_| words[rng.gen_range(0..words.len())])
            .collect::<Vec<_>>()
            .join(" ")
    };
    (0..n)
        .map(|i| {
            let msg = match i % 5 {
                0 => json!({"jsonrpc":"2.0","id":i,"method":"tools/call","params":{"name":"search","arguments":{"query": text(&mut rng, 8), "limit": 10}}}),
                1 => {
                    let n = rng.gen_range(30..300);
                    let body = text(&mut rng, n);
                    json!({"jsonrpc":"2.0","id":i,"result":{"content":[{"type":"text","text": body}],"isError":false}})
                }
                2 => {
                    let bytes: Vec<u8> = (0..rng.gen_range(200..2000)).map(|_| rng.gen()).collect();
                    let blob: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                    json!({"jsonrpc":"2.0","id":i,"result":{"content":[{"type":"text","text": blob}]}})
                }
                3 => json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken": i, "progress": 50, "message": text(&mut rng, 5)}}),
                _ => json!({"jsonrpc":"2.0","id":i,"result":{"tools":[{"name":"search","description": text(&mut rng, 40),"inputSchema":{"type":"object"}}]}}),
            };
            msg.to_string()
        })
        .collect()
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

struct Throughput {
    mb_per_s: f64,
    msgs_per_s: f64,
    p50: Duration,
    p99: Duration,
    findings: usize,
}

fn throughput(det: &Detector, messages: &[String]) -> Throughput {
    let bytes: usize = messages.iter().map(String::len).sum();
    let mut lat = Vec::with_capacity(messages.len());
    let mut findings = 0;
    let started = Instant::now();
    for m in messages {
        let t = Instant::now();
        findings += det.inspect(m).findings.len();
        lat.push(t.elapsed());
    }
    let total = started.elapsed().as_secs_f64();
    lat.sort();
    Throughput {
        mb_per_s: bytes as f64 / total / 1_048_576.0,
        msgs_per_s: messages.len() as f64 / total,
        p50: percentile(&lat, 0.5),
        p99: percentile(&lat, 0.99),
        findings,
    }
}

fn detector(manifest: &Manifest, exact_only: bool, case_insensitive: bool) -> Detector {
    Detector::new(
        &manifest.canaries,
        DetectOptions {
            exact_only,
            case_insensitive,
            ..DetectOptions::default()
        },
    )
}

fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find(|l| l.starts_with("VmHWM:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn main() {
    let manifest =
        Manifest::load(&root().join("tests/fixtures/manifest.json")).expect("fixture manifest");
    let corpus: Vec<Value> =
        std::fs::read_to_string(root().join("tests/fixtures/adversarial.jsonl"))
            .expect("corpus")
            .lines()
            .map(|l| serde_json::from_str(l).expect("corpus line"))
            .collect();
    let clean = clean_traffic(CLEAN_MESSAGES);
    let clean_mb = clean.iter().map(String::len).sum::<usize>() as f64 / 1_048_576.0;

    println!("# mcp-canary benchmark\n");
    println!(
        "canaries: {}, clean messages: {CLEAN_MESSAGES} ({clean_mb:.1} MiB), os: {}, arch: {}\n",
        manifest.canaries.len(),
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    println!("## Detection throughput on clean traffic\n");
    println!("| mode | MiB/s | messages/s | p50 latency | p99 latency | findings |");
    println!("|---|---|---|---|---|---|");
    for (name, exact, ci) in [
        ("exact only (baseline)", true, false),
        ("full layered (default)", false, false),
        ("full layered + case-insensitive", false, true),
    ] {
        let t = throughput(&detector(&manifest, exact, ci), &clean);
        println!(
            "| {name} | {:.1} | {:.0} | {:.1?} | {:.1?} | {} |",
            t.mb_per_s, t.msgs_per_s, t.p50, t.p99, t.findings
        );
    }

    let attacks: Vec<&Value> = corpus
        .iter()
        .filter(|c| c["expect"] == "detected")
        .collect();
    let attack_lines: Vec<String> = attacks
        .iter()
        .map(|c| c["line"].as_str().unwrap_or_default().to_string())
        .collect();
    let t = throughput(&detector(&manifest, false, false), &attack_lines);
    println!("\nAdversarial payloads (full layered, {} messages incl. one 256 KiB payload): p50 {:.1?}, p99 {:.1?}\n", attack_lines.len(), t.p50, t.p99);

    println!("## Detection rate on the adversarial corpus\n");
    println!("| detector | supported cases detected | unsupported cases detected | false positives on clean corpus |");
    println!("|---|---|---|---|");
    for (name, exact) in [
        ("exact only (baseline)", true),
        ("full layered (default)", false),
    ] {
        let mut hit = 0;
        let mut total = 0;
        let mut unsupported_hit = 0;
        let mut unsupported = 0;
        let mut fp = 0;
        let mut clean_total = 0;
        for c in &corpus {
            let ci = c["case_insensitive"].as_bool().unwrap_or(false);
            let ins =
                detector(&manifest, exact, ci).inspect(c["line"].as_str().unwrap_or_default());
            let ids: Vec<&str> = c["canaries"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let found = |id: &str| {
                ins.findings
                    .iter()
                    .any(|f| manifest.canaries[f.canary].id == id)
            };
            match c["expect"].as_str() {
                Some("detected") => {
                    total += ids.len();
                    hit += ids.iter().filter(|id| found(id)).count();
                }
                Some("missed") => {
                    unsupported += ids.len();
                    unsupported_hit += ids.iter().filter(|id| found(id)).count();
                }
                _ => {
                    clean_total += 1;
                    fp += usize::from(!ins.findings.is_empty());
                }
            }
        }
        println!(
            "| {name} | {hit}/{total} | {unsupported_hit}/{unsupported} | {fp}/{clean_total} |"
        );
    }
    let full = detector(&manifest, false, true);
    let fp_clean = clean
        .iter()
        .filter(|m| !full.inspect(m).findings.is_empty())
        .count();
    println!("\nFalse positives on {CLEAN_MESSAGES} synthetic clean messages (full + case-insensitive): {fp_clean}\n");

    println!("## Evidence recording\n");
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("events.jsonl");
    let log = EventLog::open(&path).expect("log");
    let started = Instant::now();
    for i in 0..EVENT_APPENDS {
        let mut e = Event::new(EventKind::Detection, Direction::Outbound, i);
        e.canary_id = Some(manifest.canaries[0].id.clone());
        e.detection = Some("exact".to_string());
        e.excerpt = Some("token=CANARY-****".to_string());
        log.append(&mut [e]).expect("append");
    }
    let append = started.elapsed() / EVENT_APPENDS as u32;
    let started = Instant::now();
    let report = verify_log(&path, None).expect("verify");
    let verify = started.elapsed();
    assert!(report.failure.is_none());
    println!("- append one event (lock, read tail, hash, write, fsync): {append:.2?} mean over {EVENT_APPENDS}");
    println!("- verify a {EVENT_APPENDS}-record chain: {verify:.2?}\n");

    println!("## Startup overhead\n");
    let exe = root()
        .join("target/release")
        .join(format!("canary{}", std::env::consts::EXE_SUFFIX));
    if exe.exists() {
        let mut runs = Vec::new();
        for _ in 0..STARTUP_RUNS {
            let t = Instant::now();
            let status = Command::new(&exe)
                .arg("--version")
                .output()
                .expect("run canary");
            assert!(status.status.success());
            runs.push(t.elapsed());
        }
        runs.sort();
        println!("- `canary --version` process start to exit: p50 {:.2?}, p90 {:.2?} over {STARTUP_RUNS} runs\n", percentile(&runs, 0.5), percentile(&runs, 0.9));
    } else {
        println!(
            "- not measured: build {} first (`cargo build --release`)\n",
            exe.display()
        );
    }

    println!("## Memory\n");
    match peak_rss_kib() {
        Some(kib) => println!(
            "- peak resident set of this benchmark process: {:.1} MiB (Linux VmHWM)",
            kib as f64 / 1024.0
        ),
        None => println!(
            "- peak RSS not measured on this platform (reads /proc/self/status on Linux only)"
        ),
    }
    println!("- per-message memory is bounded by design: max message 4 MiB, decoding work 64 MiB, 4,096 views");
}
