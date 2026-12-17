//! `canary monitor`: a transparent stdio proxy that observes both directions of MCP traffic.
//!
//! ```text
//!  MCP client ──stdin──▶ [monitor] ──stdin──▶ MCP server (child process)
//!  MCP client ◀─stdout── [monitor] ◀─stdout── MCP server
//!                            │ copies of complete messages (bounded channel)
//!                            ▼
//!                        analyzer thread ──▶ hash-chained events log
//! ```
//!
//! * Each direction has its own thread that reads raw bytes and writes exactly those bytes
//!   onward; messages are never parsed-and-re-serialized, so nothing is modified.
//! * A complete message is queued for analysis *before* its final bytes are forwarded. The
//!   queue is bounded (256 messages); if analysis falls behind, forwarding waits (normal pipe
//!   backpressure) instead of dropping inspection or buffering without limit.
//! * Per-message buffering is capped; longer messages still get streaming exact matching.
//! * The server's stderr is passed through untouched; monitor diagnostics also go to stderr,
//!   never to stdout, which carries only protocol bytes.
//! * When the client closes stdin, the server's stdin is closed. When the server's stdout
//!   closes, queued messages are analysed, and the monitor exits with the server's exit code.
//!   If the client goes away (stdout write fails), the server is killed.
//! * If recording evidence fails, traffic keeps flowing (fail-open) and the failure is
//!   reported on stderr; the monitor never blocks the agent because of its own faults.

use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::thread;

use anyhow::{Context, Result};

use crate::detect::stream::{Item, LineAssembler};
use crate::events::{Classification, Direction, EventKind};
use crate::scan::{Analyzer, ScanSummary, CHUNK_BYTES};

/// Capacity of the queue between the forwarding threads and the analyzer.
pub const QUEUE_CAPACITY: usize = 256;

/// A message handed from a forwarding thread to the analyzer.
#[derive(Debug)]
pub enum Packet {
    /// A complete (or oversized) message seen in `direction`.
    Message(Direction, u64, Item),
    /// No more messages will be analysed.
    Shutdown,
}

/// Why a forwarding loop stopped.
#[derive(Debug)]
pub enum PumpEnd {
    /// The source reached end of stream.
    SourceClosed,
    /// Reading the source failed.
    SourceError(io::Error),
    /// Writing to the destination failed (the other side went away).
    SinkClosed(io::Error),
}

/// Forwards bytes from `src` to `dst` unchanged, queueing each complete message for analysis.
pub fn pump<R: Read, W: Write>(
    mut src: R,
    mut dst: W,
    needles: &[String],
    max_line: usize,
    direction: Direction,
    tx: &SyncSender<Packet>,
) -> PumpEnd {
    let mut assembler = LineAssembler::new(max_line, needles);
    let mut buf = vec![0u8; CHUNK_BYTES];
    let mut items = Vec::new();
    let mut line_no = 0u64;
    let mut send = |items: &mut Vec<Item>| {
        for item in items.drain(..) {
            line_no += 1;
            // If the analyzer is gone, keep forwarding: traffic must not stop.
            let _ = tx.send(Packet::Message(direction, line_no, item));
        }
    };
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => {
                assembler.finish(&mut items);
                send(&mut items);
                return PumpEnd::SourceClosed;
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                assembler.finish(&mut items);
                send(&mut items);
                return PumpEnd::SourceError(e);
            }
        };
        assembler.push(&buf[..n], &mut items);
        send(&mut items);
        if let Err(e) = dst.write_all(&buf[..n]).and_then(|()| dst.flush()) {
            return PumpEnd::SinkClosed(e);
        }
    }
}

/// Consumes packets until shutdown, recording evidence and printing alerts on stderr.
fn analyze(mut analyzer: Analyzer, rx: Receiver<Packet>) -> (ScanSummary, bool) {
    let mut summary = ScanSummary::default();
    let mut failed = false;
    while let Ok(packet) = rx.recv() {
        let Packet::Message(direction, line_no, item) = packet else {
            break;
        };
        if failed {
            continue; // keep draining so the forwarding threads never block
        }
        match analyzer.process(direction, line_no, &item) {
            Ok((events, s)) => {
                summary.add(&s);
                for e in events.iter().filter(|e| e.kind == EventKind::Detection) {
                    let label = match e.classification {
                        Some(Classification::Exposure) => "EXPOSURE",
                        _ => "LEAK",
                    };
                    eprintln!(
                        "mcp-canary: {label} canary {} ({}) in {} {}{} via {} [confidence {}]",
                        e.canary_id.as_deref().unwrap_or("?"),
                        e.location.as_deref().unwrap_or("?"),
                        e.direction,
                        e.method.as_deref().unwrap_or("message"),
                        e.tool
                            .as_deref()
                            .map(|t| format!(" (tool {t})"))
                            .unwrap_or_default(),
                        e.detection.as_deref().unwrap_or("?"),
                        e.confidence
                            .map_or("unknown", crate::events::Confidence::as_str),
                    );
                }
            }
            Err(err) => {
                failed = true;
                eprintln!(
                    "mcp-canary: ERROR recording evidence failed: {err:#}. Traffic continues but is no longer inspected."
                );
            }
        }
    }
    (summary, failed)
}

/// Result of a monitoring session.
#[derive(Debug, Clone, Copy)]
pub struct MonitorOutcome {
    /// Exit code of the wrapped server (1 if it was killed by a signal).
    pub exit_code: i32,
    /// Totals recorded during the session.
    pub summary: ScanSummary,
    /// True if evidence recording failed at some point.
    pub recording_failed: bool,
}

/// Runs `command args...` as a child, proxying this process's stdin/stdout to it while
/// observing both directions.
pub fn run_monitor(
    command: &str,
    args: &[String],
    analyzer: Analyzer,
    max_line: usize,
) -> Result<MonitorOutcome> {
    let mut child = Command::new(command)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("cannot start MCP server command {command:?}"))?;
    let child_in = child.stdin.take().context("child stdin unavailable")?;
    let child_out = child.stdout.take().context("child stdout unavailable")?;
    let needles = analyzer.needles().to_vec();

    let (tx, rx) = sync_channel::<Packet>(QUEUE_CAPACITY);
    let analyzer_thread = thread::spawn(move || analyze(analyzer, rx));

    let tx_out = tx.clone();
    let needles_out = needles.clone();
    // Client -> server. Not joined: it may be blocked reading our stdin after the server exits.
    thread::spawn(move || {
        let stdin = io::stdin();
        let end = pump(
            stdin.lock(),
            child_in,
            &needles_out,
            max_line,
            Direction::Outbound,
            &tx_out,
        );
        // Dropping child_in (moved into pump) closed the server's stdin.
        if let PumpEnd::SourceError(e) = end {
            eprintln!("mcp-canary: reading from the client failed: {e}");
        }
    });

    let tx_in = tx.clone();
    let server_to_client = thread::spawn(move || {
        let stdout = io::stdout();
        pump(
            child_out,
            stdout.lock(),
            &needles,
            max_line,
            Direction::Inbound,
            &tx_in,
        )
    });

    let end = server_to_client
        .join()
        .unwrap_or_else(|_| PumpEnd::SourceError(io::Error::other("forwarding thread panicked")));
    match &end {
        PumpEnd::SinkClosed(e) => {
            eprintln!("mcp-canary: the client stopped reading ({e}); stopping the server");
            let _ = child.kill();
        }
        PumpEnd::SourceError(e) => eprintln!("mcp-canary: reading from the server failed: {e}"),
        PumpEnd::SourceClosed => {}
    }
    let status = child.wait().context("cannot wait for the MCP server")?;
    let _ = tx.send(Packet::Shutdown);
    drop(tx);
    let (summary, recording_failed) = analyzer_thread
        .join()
        .unwrap_or((ScanSummary::default(), true));
    Ok(MonitorOutcome {
        exit_code: status.code().unwrap_or(1),
        summary,
        recording_failed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader that returns at most `step` bytes per call, to simulate fragmented reads.
    struct Trickle<'a> {
        data: &'a [u8],
        step: usize,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.step.min(buf.len()).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    struct Broken;

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn pump_forwards_exact_bytes_and_frames_messages_under_fragmentation() {
        let mut input = Vec::new();
        input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\r\n");
        input.extend_from_slice(b"\xff\xfe not utf8\n");
        input.extend_from_slice(b"{\"partial\":");
        for step in [1, 2, 5, 4096] {
            let (tx, rx) = sync_channel(QUEUE_CAPACITY);
            let mut out = Vec::new();
            let end = pump(
                Trickle { data: &input, step },
                &mut out,
                &[],
                1 << 20,
                Direction::Outbound,
                &tx,
            );
            drop(tx);
            assert!(matches!(end, PumpEnd::SourceClosed));
            assert_eq!(out, input, "bytes changed with step {step}");
            let lines: Vec<Item> = rx
                .iter()
                .map(|p| match p {
                    Packet::Message(Direction::Outbound, _, item) => item,
                    other => panic!("unexpected {other:?}"),
                })
                .collect();
            assert_eq!(lines.len(), 3);
            assert_eq!(
                lines[0],
                Item::Line(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}".to_vec())
            );
            assert_eq!(lines[2], Item::Line(b"{\"partial\":".to_vec()));
        }
    }

    #[test]
    fn pump_reports_a_closed_sink() {
        let (tx, _rx) = sync_channel(QUEUE_CAPACITY);
        let end = pump(&b"abc\n"[..], Broken, &[], 1024, Direction::Inbound, &tx);
        assert!(matches!(end, PumpEnd::SinkClosed(_)));
    }
}
