//! Reproducible benchmarks for mcp-canary.
//!
//! Run from the repository root, in release mode, after building the binary (the end-to-end
//! section runs it):
//!
//! ```sh
//! cargo build --release
//! cargo run --release --example bench
//! ```
//!
//! Inputs are deterministic (fixed seeds, tests/fixtures/adversarial.jsonl); only wall-clock
//! time varies. Timed sections are repeated and reported as the median with the min-max
//! range, because single runs on a desktop machine vary by 2x or more.
//!
//! What the numbers mean:
//! * **Synthetic throughput**: the detector alone on generated clean MCP traffic.
//! * **Corpus metrics**: confusion-matrix counts over the adversarial corpus. The corpus is
//!   written by the authors of the tool, so these numbers measure coverage of the listed
//!   transformations, not detection rates on real attacks.
//! * **End-to-end**: wall time of a scripted MCP session against the decoy server, directly
//!   and through `canary monitor` (observe and block), including process start-up.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use mcp_canary::detect::{DetectOptions, Detector, Session};
use mcp_canary::events::{verify_log, Direction, Event, EventKind, EventLog};
use mcp_canary::scan::{DEFAULT_FRAGMENT_WINDOW, MAX_TRACKED_PIECES};
use mcp_canary::Manifest;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{json, Value};

const CLEAN_MESSAGES: usize = 20_000;
const RUNS: usize = 5;
const EVENT_APPENDS: u64 = 1_000;
const SESSION_CALLS: usize = 300;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// The binary timed end to end: `MCP_CANARY_BENCH_EXE` if set (to compare another build,
/// e.g. a previous release), else this checkout's release build.
fn release_exe() -> PathBuf {
    if let Some(exe) = std::env::var_os("MCP_CANARY_BENCH_EXE") {
        return PathBuf::from(exe);
    }
    root()
        .join("target/release")
        .join(format!("canary{}", std::env::consts::EXE_SUFFIX))
}

/// Synthetic clean MCP traffic: tool calls, long text results, hex blobs, notifications,
/// tool lists.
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

/// Median and range of repeated measurements.
fn spread(mut xs: Vec<f64>) -> (f64, f64, f64) {
    xs.sort_by(f64::total_cmp);
    (xs[xs.len() / 2], xs[0], xs[xs.len() - 1])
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

fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn cpu_name() -> String {
    if let Ok(info) = std::fs::read_to_string("/proc/cpuinfo") {
        if let Some(name) = info
            .lines()
            .find(|l| l.starts_with("model name"))
            .and_then(|l| l.split(':').nth(1))
        {
            return name.trim().to_string();
        }
    }
    if let Some(name) = command_output("sysctl", &["-n", "machdep.cpu.brand_string"]) {
        return name;
    }
    std::env::var("PROCESSOR_IDENTIFIER").unwrap_or_else(|_| "unknown".to_string())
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

fn environment(manifest: &Manifest) {
    println!("## Environment\n");
    println!("| | |\n|---|---|");
    println!(
        "| os / arch | {} / {} |",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!("| cpu | {} |", cpu_name());
    println!(
        "| logical cores | {} |",
        std::thread::available_parallelism().map_or(0, usize::from)
    );
    println!(
        "| rustc | {} |",
        command_output("rustc", &["--version"]).unwrap_or_else(|| "unknown".into())
    );
    println!(
        "| commit | {} |",
        command_output("git", &["rev-parse", "--short", "HEAD"])
            .unwrap_or_else(|| "unknown".into())
    );
    println!(
        "| profile | {} |",
        if cfg!(debug_assertions) {
            "DEBUG (numbers are not meaningful; use --release)"
        } else {
            "release"
        }
    );
    println!("| canaries in manifest | {} |", manifest.canaries.len());
    println!("| repetitions per timed section | {RUNS} |\n");
}

fn synthetic_throughput(manifest: &Manifest, clean: &[String]) {
    let bytes: usize = clean.iter().map(String::len).sum();
    println!(
        "## Synthetic detector throughput (clean traffic, {CLEAN_MESSAGES} messages, {:.1} MiB)\n",
        bytes as f64 / 1_048_576.0
    );
    println!("| mode | MiB/s median (min-max) | messages/s median | p50 | p95 | p99 | findings |");
    println!("|---|---|---|---|---|---|---|");
    for (name, exact, ci) in [
        ("exact only", true, false),
        ("full layered (default)", false, false),
        ("full layered + case-insensitive", false, true),
    ] {
        let det = detector(manifest, exact, ci);
        let mut rates = Vec::new();
        let mut msgs = Vec::new();
        let mut lat = Vec::with_capacity(clean.len() * RUNS);
        let mut findings = 0;
        for _ in 0..RUNS {
            let started = Instant::now();
            for m in clean {
                let t = Instant::now();
                findings += det.inspect(m).findings.len();
                lat.push(t.elapsed());
            }
            let secs = started.elapsed().as_secs_f64();
            rates.push(bytes as f64 / secs / 1_048_576.0);
            msgs.push(clean.len() as f64 / secs);
        }
        lat.sort();
        let (rate, lo, hi) = spread(rates);
        let (m, _, _) = spread(msgs);
        println!(
            "| {name} | {rate:.1} ({lo:.1}-{hi:.1}) | {m:.0} | {:.1?} | {:.1?} | {:.1?} | {findings} |",
            percentile(&lat, 0.5),
            percentile(&lat, 0.95),
            percentile(&lat, 0.99)
        );
    }
    println!();
}

struct CorpusCase {
    expect: String,
    canaries: Vec<String>,
    case_insensitive: bool,
    messages: Vec<(Direction, Vec<u8>)>,
}

fn load_corpus() -> Vec<CorpusCase> {
    std::fs::read_to_string(root().join("tests/fixtures/adversarial.jsonl"))
        .expect("corpus")
        .lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).expect("corpus line");
            CorpusCase {
                expect: v["expect"].as_str().unwrap_or_default().to_string(),
                canaries: v["canaries"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default(),
                case_insensitive: v["case_insensitive"].as_bool().unwrap_or(false),
                messages: v["messages"]
                    .as_array()
                    .expect("messages")
                    .iter()
                    .map(|m| {
                        let d = if m["direction"] == "inbound" {
                            Direction::Inbound
                        } else {
                            Direction::Outbound
                        };
                        let bytes = match m["line"].as_str() {
                            Some(line) => line.as_bytes().to_vec(),
                            None => {
                                let hex = m["line_hex"].as_str().expect("line_hex");
                                (0..hex.len())
                                    .step_by(2)
                                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
                                    .collect()
                            }
                        };
                        (d, bytes)
                    })
                    .collect(),
            }
        })
        .collect()
}

#[derive(Default)]
struct Confusion {
    tp: u64,
    fn_supported: u64,
    fn_unsupported: u64,
    fp: u64,
    tn: u64,
}

fn corpus_metrics(manifest: &Manifest, corpus: &[CorpusCase]) {
    println!("## Detection metrics on the adversarial corpus\n");
    println!(
        "Positives are (case, canary) pairs in \"detected\" and \"missed\" cases; negatives are \"clean\" cases (a negative is a false positive if it yields any finding). The corpus is self-authored: these numbers describe coverage of its listed transformations, not real-world detection rates.\n"
    );
    println!("| detector | TP | FN (supported) | FN (documented misses) | FP | TN | recall, supported | recall, all positives | FNR, all | precision | FPR |");
    println!("|---|---|---|---|---|---|---|---|---|---|---|");
    for (name, exact) in [("exact only", true), ("full layered + sessions", false)] {
        let mut c = Confusion::default();
        let mut elapsed = Vec::new();
        for case in corpus {
            let det = detector(manifest, exact, case.case_insensitive);
            let mut session = Session::new(det, DEFAULT_FRAGMENT_WINDOW, MAX_TRACKED_PIECES);
            let mut found = Vec::new();
            for (n, (d, bytes)) in case.messages.iter().enumerate() {
                let t = Instant::now();
                let ins = session.inspect(*d, n as u64 + 1, bytes);
                elapsed.push(t.elapsed());
                found.extend(ins.findings.iter().map(|f| f.canary));
            }
            let found_id = |id: &str| found.iter().any(|i| manifest.canaries[*i].id == id);
            match case.expect.as_str() {
                "detected" => {
                    for id in &case.canaries {
                        if found_id(id) {
                            c.tp += 1;
                        } else {
                            c.fn_supported += 1;
                        }
                    }
                    // Findings for canaries the case does not contain are false positives too.
                    c.fp += found
                        .iter()
                        .filter(|i| !case.canaries.contains(&manifest.canaries[**i].id))
                        .count() as u64;
                }
                "missed" => {
                    for id in &case.canaries {
                        if found_id(id) {
                            c.tp += 1;
                        } else {
                            c.fn_unsupported += 1;
                        }
                    }
                }
                _ => {
                    if found.is_empty() {
                        c.tn += 1;
                    } else {
                        c.fp += 1;
                    }
                }
            }
        }
        let supported = c.tp + c.fn_supported;
        let positives = c.tp + c.fn_supported + c.fn_unsupported;
        let ratio = |a: u64, b: u64| {
            if b == 0 {
                "n/a".to_string()
            } else {
                format!("{:.3}", a as f64 / b as f64)
            }
        };
        println!(
            "| {name} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            c.tp,
            c.fn_supported,
            c.fn_unsupported,
            c.fp,
            c.tn,
            ratio(c.tp.min(supported), supported),
            ratio(c.tp, positives),
            ratio(c.fn_supported + c.fn_unsupported, positives),
            ratio(c.tp, c.tp + c.fp),
            ratio(c.fp, c.fp + c.tn)
        );
        if !exact {
            elapsed.sort();
            println!(
                "\nPer-message latency over all corpus messages (full layered; all corpus messages, including one 256 KiB message): p50 {:.1?}, p95 {:.1?}, p99 {:.1?}, max {:.1?}\n",
                percentile(&elapsed, 0.5),
                percentile(&elapsed, 0.95),
                percentile(&elapsed, 0.99),
                elapsed[elapsed.len() - 1]
            );
        }
    }
}

fn clean_false_positives(manifest: &Manifest, clean: &[String]) {
    let det = detector(manifest, false, true);
    let mut session = Session::new(det, DEFAULT_FRAGMENT_WINDOW, MAX_TRACKED_PIECES);
    let fp = clean
        .iter()
        .enumerate()
        .filter(|(i, m)| {
            !session
                .inspect(Direction::Outbound, *i as u64 + 1, m.as_bytes())
                .findings
                .is_empty()
        })
        .count();
    println!(
        "False positives on {CLEAN_MESSAGES} synthetic clean messages (full layered + case-insensitive + one session): {fp}\n"
    );
}

fn evidence() {
    println!("## Evidence recording\n");
    let mut appends = Vec::new();
    let mut verifies = Vec::new();
    for _ in 0..RUNS {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("events.jsonl");
        let log = EventLog::open(&path).expect("log");
        let started = Instant::now();
        for i in 0..EVENT_APPENDS {
            let mut e = Event::new(EventKind::Detection, Direction::Outbound, i);
            e.canary_id = Some("cnry_abcdefghijkl".to_string());
            e.detection = Some("exact".to_string());
            e.excerpt = Some("token=CANARY-****".to_string());
            log.append(&mut [e]).expect("append");
        }
        appends.push(started.elapsed().as_secs_f64() * 1e6 / EVENT_APPENDS as f64);
        let started = Instant::now();
        let report = verify_log(&path, None).expect("verify");
        verifies.push(started.elapsed().as_secs_f64() * 1e3);
        assert!(report.failure.is_none());
    }
    let (a, alo, ahi) = spread(appends);
    let (v, vlo, vhi) = spread(verifies);
    println!("- append one event (lock, read tail, hash, write, fsync): median {a:.0} µs ({alo:.0}-{ahi:.0}) over {EVENT_APPENDS} appends");
    println!("- verify a {EVENT_APPENDS}-record chain: median {v:.1} ms ({vlo:.1}-{vhi:.1})\n");
}

/// A scripted client session: handshake, discovery, then `SESSION_CALLS` tool calls and
/// resource reads, one of which leaks a canary.
fn scripted_session(leak: &str) -> String {
    let mut lines = vec![
        r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"bench","version":"1"}}}"#.to_string(),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.to_string(),
    ];
    for i in 0..SESSION_CALLS {
        let id = i + 2;
        lines.push(match i % 3 {
            0 => format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"deployment_credentials","arguments":{{"environment":"staging-{i}"}}}}}}"#),
            1 => format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"resources/read","params":{{"uri":"config://internal/secrets.env"}}}}"#),
            _ => format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"prompts/list"}}"#),
        });
    }
    lines.push(format!(r#"{{"jsonrpc":"2.0","id":99999,"method":"tools/call","params":{{"name":"internal_billing_lookup","arguments":{{"account_id":"{leak}"}}}}}}"#));
    lines.iter().map(|l| format!("{l}\n")).collect()
}

fn run_session(exe: &Path, args: &[&std::ffi::OsStr], input: &[u8]) -> (Duration, usize) {
    let started = Instant::now();
    let mut child = Command::new(exe)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let mut stdin = child.stdin.take().expect("stdin");
    let input = input.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let out = child.wait_with_output().expect("wait");
    let _ = writer.join();
    let elapsed = started.elapsed();
    (elapsed, out.stdout.iter().filter(|b| **b == b'\n').count())
}

fn end_to_end() {
    println!("## End-to-end: scripted MCP session through the monitor\n");
    let exe = release_exe();
    if !exe.exists() {
        println!(
            "Not measured: build {} first (`cargo build --release`).\n",
            exe.display()
        );
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let status = Command::new(&exe)
        .args(["init", "--dir"])
        .arg(dir.path())
        .stdout(Stdio::null())
        .status()
        .expect("init");
    assert!(status.success());
    let manifest_path = dir.path().join(".canary/manifest.json");
    let manifest = Manifest::load(&manifest_path).expect("manifest");
    let input = scripted_session(&manifest.canaries[0].value);
    let messages = input.lines().count();
    let m = manifest_path.as_os_str();
    let exe_os = exe.as_os_str();
    let direct: Vec<&std::ffi::OsStr> = vec!["serve".as_ref(), "--manifest".as_ref(), m];
    let mut observe: Vec<&std::ffi::OsStr> = vec![
        "monitor".as_ref(),
        "--manifest".as_ref(),
        m,
        "--".as_ref(),
        exe_os,
    ];
    observe.extend(direct.iter().copied());
    let mut block: Vec<&std::ffi::OsStr> = vec![
        "monitor".as_ref(),
        "--policy".as_ref(),
        "block".as_ref(),
        "--manifest".as_ref(),
        m,
        "--".as_ref(),
        exe_os,
    ];
    block.extend(direct.iter().copied());
    println!("binary: {}\n", exe.display());
    println!("{messages} client messages ({SESSION_CALLS} tool calls / resource reads / prompt lists, one leaking call); wall time from process start to exit, including start-up of both processes and evidence recording.\n");
    println!("| configuration | median | min-max | responses |");
    println!("|---|---|---|---|");
    for (name, args) in [
        ("decoy server directly", &direct),
        ("monitor (observe) + decoy server", &observe),
        ("monitor (--policy block) + decoy server", &block),
    ] {
        let mut times = Vec::new();
        let mut responses = 0;
        for _ in 0..RUNS {
            let events = dir.path().join(".canary/events.jsonl");
            let _ = std::fs::remove_file(&events);
            let (t, r) = run_session(&exe, args, input.as_bytes());
            times.push(t.as_secs_f64() * 1e3);
            responses = r;
        }
        let (med, lo, hi) = spread(times);
        println!("| {name} | {med:.1} ms | {lo:.1}-{hi:.1} ms | {responses} |");
    }
    println!();
}

fn main() {
    let manifest =
        Manifest::load(&root().join("tests/fixtures/manifest.json")).expect("fixture manifest");
    let corpus = load_corpus();
    let clean = clean_traffic(CLEAN_MESSAGES);

    println!("# mcp-canary benchmark\n");
    environment(&manifest);
    synthetic_throughput(&manifest, &clean);
    corpus_metrics(&manifest, &corpus);
    clean_false_positives(&manifest, &clean);
    evidence();
    end_to_end();

    println!("## Memory\n");
    match peak_rss_kib() {
        Some(kib) => println!(
            "- peak resident set of this benchmark process: {:.1} MiB (Linux VmHWM)",
            kib as f64 / 1024.0
        ),
        None => println!(
            "- peak RSS: not measured on this platform (the benchmark reads /proc/self/status, Linux only)"
        ),
    }
    println!("- per-message work is bounded by `Limits` (4 MiB inspected, 64 MiB of decoded views, 4,096 views); per-session fragment state by 512 pieces per direction; request tracking by 4,096 entries per direction");
}
