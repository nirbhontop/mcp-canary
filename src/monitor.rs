//! `canary monitor`: a stdio proxy that observes both directions of MCP traffic and,
//! optionally, enforces a [`Policy`] on client-to-server messages.
//!
//! ```text
//!  MCP client ──stdin──▶ [outbound thread] ──stdin──▶ MCP server (child process)
//!  MCP client ◀─stdout── [inbound thread]  ◀─stdout── MCP server
//!                     copies of complete messages (bounded channel)
//!                            ▼
//!                        analyzer thread ──▶ hash-chained events log
//! ```
//!
//! **Observe mode (default).** Each direction's thread forwards exactly the bytes it reads;
//! messages are never re-serialized. A complete message is queued for analysis *before* its
//! final bytes are forwarded. The queue is bounded ([`QUEUE_CAPACITY`]); if analysis falls
//! behind, forwarding waits (pipe backpressure) instead of dropping inspection or buffering
//! without limit.
//!
//! **Enforcing modes** (`block`, `redact`). The outbound thread holds each client message
//! until its newline (at most `max_line` bytes), inspects and records it synchronously, then
//! forwards, redacts or blocks it (see [`crate::policy`]). Replies to blocked requests are
//! written to the client only between complete server messages, so JSON-RPC framing on the
//! client's stdout is never corrupted. Server-to-client traffic is observed, not altered.
//!
//! **Faults.** Inspection and alerting continue when recording evidence fails; every failure
//! is reported on stderr. In an enforcing mode the `--on-error` choice decides whether a
//! message whose evidence cannot be recorded, or which cannot be fully inspected, is
//! forwarded (`open`) or blocked (`closed`).
//!
//! **Lifecycle.** The server's stderr is passed through; monitor diagnostics go to stderr,
//! never to stdout. When the client closes stdin, the server's stdin is closed; a server that
//! has not exited `shutdown_timeout` later is killed. When the server exits, its remaining
//! output is drained for a short grace period, queued messages are analysed, and the monitor
//! exits with the server's exit code. If the client stops reading, the server is killed.

use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, sync_channel, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::detect::stream::{Item, LineAssembler};
use crate::events::{Action, Classification, Direction, Event, EventKind};
use crate::policy::{decide, reply_for_blocked, Decision, OnError, Policy, Reply};
use crate::scan::{Analyzer, ScanSummary, CHUNK_BYTES};
use crate::text::display_safe;

/// Capacity of the queue between the forwarding threads and the analyzer.
pub const QUEUE_CAPACITY: usize = 256;
/// Default time a server may take to exit after the client closed its stdin.
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the server's remaining output is drained after it exits.
const DRAIN_GRACE: Duration = Duration::from_secs(2);
/// How often the supervisor checks whether the server has exited.
const POLL_INTERVAL: Duration = Duration::from_millis(5);
/// Most replies waiting for a server message boundary before the oldest is dropped.
const MAX_QUEUED_REPLIES: usize = 1024;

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

/// Monitor settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorConfig {
    /// Enforcement policy for outbound messages.
    pub policy: Policy,
    /// Largest message buffered for full inspection (and held, when enforcing).
    pub max_line: usize,
    /// Time the server gets to exit after the client closed stdin.
    pub shutdown_timeout: Duration,
}

/// Totals for a monitoring session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    /// Messages and events.
    pub summary: ScanSummary,
    /// Times recording evidence failed.
    pub recording_failures: u64,
    /// Outbound messages blocked.
    pub blocked: u64,
    /// Outbound messages forwarded with canaries redacted.
    pub redacted: u64,
}

/// The analyzer and session totals, shared by the threads.
#[derive(Debug)]
pub struct Core {
    analyzer: Analyzer,
    stats: Stats,
}

impl Core {
    /// Wraps an analyzer for sharing between threads.
    pub fn shared(analyzer: Analyzer) -> Arc<Mutex<Core>> {
        Arc::new(Mutex::new(Core {
            analyzer,
            stats: Stats::default(),
        }))
    }

    /// Prints alerts, records the events, and updates totals. Returns false if recording failed.
    fn alert_and_record(&mut self, events: &mut [Event], summary: &ScanSummary) -> bool {
        alert(events);
        self.stats.summary.add(summary);
        match self.analyzer.record(events) {
            Ok(()) => true,
            Err(err) => {
                self.stats.recording_failures += 1;
                if self.stats.recording_failures <= 3
                    || self.stats.recording_failures.is_multiple_of(1000)
                {
                    eprintln!(
                        "mcp-canary: ERROR recording evidence failed ({} so far): {err:#}. Inspection and alerts continue.",
                        self.stats.recording_failures
                    );
                }
                false
            }
        }
    }
}

fn lock(core: &Mutex<Core>) -> MutexGuard<'_, Core> {
    // A panic while holding the lock is a bug; the analyzer state is still usable.
    core.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Prints one stderr line per detection event (never canary values).
fn alert(events: &[Event]) {
    for e in events.iter().filter(|e| e.kind == EventKind::Detection) {
        let label = match e.classification {
            Some(Classification::Exposure) => "EXPOSURE",
            _ => "LEAK",
        };
        eprintln!(
            "mcp-canary: {label} canary {} ({}) in {} {}{} via {} [confidence {}]{}",
            e.canary_id.as_deref().unwrap_or("?"),
            display_safe(e.location.as_deref().unwrap_or("?"), 80),
            e.direction,
            display_safe(e.method.as_deref().unwrap_or("message"), 80),
            e.tool
                .as_deref()
                .map(|t| format!(" (tool {})", display_safe(t, 80)))
                .unwrap_or_default(),
            e.detection.as_deref().unwrap_or("?"),
            e.confidence
                .map_or("unknown", crate::events::Confidence::as_str),
            e.action
                .map(|a| format!(" -> {}", a.as_str()))
                .unwrap_or_default(),
        );
    }
}

/// The client's stdout, shared by the inbound forwarder and the enforcing outbound thread.
///
/// Server bytes are forwarded as they arrive. A reply injected by the monitor is written only
/// at a server message boundary (after a `\n`), and otherwise queued until the next one, so
/// it can never land inside a server message.
#[derive(Debug)]
pub struct ClientWriter<W: Write> {
    inner: W,
    at_boundary: bool,
    queued: Vec<Vec<u8>>,
    dropped: u64,
}

impl<W: Write> ClientWriter<W> {
    /// Wraps the client's output.
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            at_boundary: true,
            queued: Vec::new(),
            dropped: 0,
        }
    }

    /// Forwards server bytes unchanged, releasing queued replies at the first boundary.
    pub fn forward(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        if !self.queued.is_empty() {
            if let Some(pos) = bytes.iter().rposition(|b| *b == b'\n') {
                self.inner.write_all(&bytes[..=pos])?;
                for reply in std::mem::take(&mut self.queued) {
                    self.inner.write_all(&reply)?;
                }
                let rest = &bytes[pos + 1..];
                self.inner.write_all(rest)?;
                self.at_boundary = rest.is_empty();
                return self.inner.flush();
            }
        }
        self.inner.write_all(bytes)?;
        self.at_boundary = bytes.last() == Some(&b'\n');
        self.inner.flush()
    }

    /// Writes `line` plus `\n` now if between server messages, else queues it.
    pub fn inject(&mut self, line: &[u8]) -> io::Result<()> {
        let mut reply = line.to_vec();
        reply.push(b'\n');
        if self.at_boundary {
            self.inner.write_all(&reply)?;
            return self.inner.flush();
        }
        if self.queued.len() >= MAX_QUEUED_REPLIES {
            self.queued.remove(0);
            self.dropped += 1;
        }
        self.queued.push(reply);
        Ok(())
    }

    /// Replies dropped because too many were waiting for a boundary.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Returns the wrapped writer.
    pub fn into_inner(self) -> W {
        self.inner
    }
}

/// A `Write` handle onto a shared [`ClientWriter`], for the inbound forwarder.
#[derive(Debug)]
pub struct SharedClient<W: Write>(pub Arc<Mutex<ClientWriter<W>>>);

impl<W: Write> Clone for SharedClient<W> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<W: Write> SharedClient<W> {
    fn with<T>(&self, f: impl FnOnce(&mut ClientWriter<W>) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl<W: Write> Write for SharedClient<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.with(|c| c.forward(buf))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(()) // forward() flushes
    }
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

/// State of the message an enforcing pump is holding.
enum Held {
    /// Raw bytes of the current message so far (within the limit).
    Buffering(Vec<u8>),
    /// The message exceeded the limit; its bytes are being forwarded (fail-open).
    Passing,
    /// The message exceeded the limit; its bytes are being discarded (fail-closed).
    Discarding,
}

impl Held {
    /// Ends the current message: its held bytes, or `None` if it was not held.
    fn take(&mut self) -> Option<Vec<u8>> {
        match std::mem::replace(self, Held::Buffering(Vec::new())) {
            Held::Buffering(raw) => Some(raw),
            Held::Passing | Held::Discarding => None,
        }
    }
}

/// Forwards client messages to the server one complete message at a time, applying `policy`.
pub fn enforce_pump<R: Read, S: Write, C: Write>(
    mut src: R,
    mut server: S,
    client: &SharedClient<C>,
    core: &Mutex<Core>,
    policy: &Policy,
    max_line: usize,
) -> PumpEnd {
    let needles = lock(core).analyzer.needles().to_vec();
    let mut assembler = LineAssembler::new(max_line, &needles);
    let mut buf = vec![0u8; CHUNK_BYTES];
    let mut items = Vec::new();
    let mut held = Held::Buffering(Vec::new());
    let mut line_no = 0u64;
    loop {
        let (n, read_error) = match src.read(&mut buf) {
            Ok(n) => (n, None),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => (0, Some(e)),
        };
        if n == 0 {
            // A final message without a newline is still a message.
            assembler.finish(&mut items);
            for item in items.drain(..) {
                line_no += 1;
                let raw = held.take();
                if let Err(e) = enforce_one(
                    core,
                    policy,
                    line_no,
                    &item,
                    raw.as_deref(),
                    &mut server,
                    client,
                ) {
                    return PumpEnd::SinkClosed(e);
                }
            }
            return read_error.map_or(PumpEnd::SourceClosed, PumpEnd::SourceError);
        }
        let mut rest = &buf[..n];
        while !rest.is_empty() {
            let (segment, complete) = match rest.iter().position(|b| *b == b'\n') {
                Some(pos) => (&rest[..=pos], true),
                None => (rest, false),
            };
            rest = &rest[segment.len()..];
            assembler.push(segment, &mut items);
            let content = segment.strip_suffix(b"\n").unwrap_or(segment);
            let step = match &mut held {
                Held::Buffering(raw) if raw.len() + content.len() > max_line => {
                    let raw = std::mem::take(raw);
                    if policy.on_error == OnError::Open {
                        held = Held::Passing;
                        server
                            .write_all(&raw)
                            .and_then(|()| server.write_all(segment))
                    } else {
                        held = Held::Discarding;
                        Ok(())
                    }
                }
                Held::Buffering(raw) => {
                    raw.extend_from_slice(segment);
                    Ok(())
                }
                Held::Passing => server.write_all(segment),
                Held::Discarding => Ok(()),
            };
            if let Err(e) = step.and_then(|()| server.flush()) {
                return PumpEnd::SinkClosed(e);
            }
            if complete {
                for item in items.drain(..) {
                    line_no += 1;
                    let raw = held.take();
                    if let Err(e) = enforce_one(
                        core,
                        policy,
                        line_no,
                        &item,
                        raw.as_deref(),
                        &mut server,
                        client,
                    ) {
                        return PumpEnd::SinkClosed(e);
                    }
                }
            }
        }
    }
}

/// Inspects, decides, records and acts on one complete outbound message.
///
/// `raw` is the held message (with its line ending), or `None` if it was too large to hold
/// and has already been forwarded or discarded according to `on_error`.
fn enforce_one<S: Write, C: Write>(
    core: &Mutex<Core>,
    policy: &Policy,
    line_no: u64,
    item: &Item,
    raw: Option<&[u8]>,
    server: &mut S,
    client: &SharedClient<C>,
) -> io::Result<()> {
    let decision = {
        let mut guard = lock(core);
        let core = &mut *guard;
        let mut analysis = core.analyzer.analyze(Direction::Outbound, line_no, item);
        let mut decision = match (item, &analysis.inspection, raw) {
            (Item::Line(content), Some(inspection), Some(_)) => decide(
                policy,
                content,
                inspection,
                core.analyzer.detector(),
                core.analyzer.entries(),
            ),
            // Blank lines carry nothing to inspect.
            (Item::Line(_), None, Some(_)) => Decision::Forward,
            // Not held in full (too large): it was already passed through (open) or discarded
            // (closed). A held message the assembler still reports as oversized is decided
            // the same way.
            _ if policy.on_error == OnError::Open => Decision::Forward,
            _ => Decision::Block(
                "message exceeds the inspection limit and the policy is fail-closed".to_string(),
            ),
        };
        let action = match &decision {
            Decision::Forward => Action::Forwarded,
            Decision::Redact(_) => Action::Redacted,
            Decision::Block(_) => Action::Blocked,
        };
        for e in &mut analysis.events {
            e.policy = Some(policy.label());
            if e.kind == EventKind::Detection {
                e.action = Some(action);
            }
        }
        let recorded = core.alert_and_record(&mut analysis.events, &analysis.summary);
        if !recorded && policy.on_error == OnError::Closed {
            decision = Decision::Block(
                "evidence could not be recorded and the policy is fail-closed".to_string(),
            );
        }
        match &decision {
            Decision::Block(_) => core.stats.blocked += 1,
            Decision::Redact(_) => core.stats.redacted += 1,
            Decision::Forward => {}
        }
        decision
    };
    match decision {
        Decision::Forward => {
            if let Some(raw) = raw {
                server.write_all(raw)?;
                server.flush()?;
            }
        }
        Decision::Redact(line) => {
            eprintln!("mcp-canary: REDACTED outbound message {line_no}");
            server.write_all(&line)?;
            server.write_all(b"\n")?;
            server.flush()?;
        }
        Decision::Block(reason) => {
            eprintln!("mcp-canary: BLOCKED outbound message {line_no}: {reason}");
            let (content, oversized) = match (item, raw) {
                (Item::Line(content), Some(_)) => (content.as_slice(), false),
                _ => (&[][..], true),
            };
            match reply_for_blocked(content, oversized) {
                Reply::ToClient(reply) => client.with(|c| c.inject(&reply))?,
                Reply::ToServer(reply) => {
                    server.write_all(&reply)?;
                    server.write_all(b"\n")?;
                    server.flush()?;
                }
                Reply::Nothing => {}
            }
        }
    }
    Ok(())
}

/// Consumes packets until shutdown, recording evidence and printing alerts on stderr.
fn analyze(core: Arc<Mutex<Core>>, rx: Receiver<Packet>) {
    while let Ok(Packet::Message(direction, line_no, item)) = rx.recv() {
        let mut guard = lock(&core);
        let core = &mut *guard;
        let mut analysis = core.analyzer.analyze(direction, line_no, &item);
        core.alert_and_record(&mut analysis.events, &analysis.summary);
    }
}

/// Result of a monitoring session.
#[derive(Debug, Clone, Copy)]
pub struct MonitorOutcome {
    /// Exit code of the wrapped server (1 if it was killed or ended by a signal).
    pub exit_code: i32,
    /// Totals recorded during the session.
    pub stats: Stats,
    /// True if the monitor had to kill the server.
    pub killed: bool,
}

enum Control {
    ClientClosed,
    ServerOutput(PumpEnd),
}

/// Runs `command args...` as a child, proxying this process's stdin/stdout to it while
/// observing both directions and applying `config.policy` to client messages.
pub fn run_monitor(
    command: &str,
    args: &[String],
    analyzer: Analyzer,
    config: MonitorConfig,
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
    let core = Core::shared(analyzer);
    let client = SharedClient(Arc::new(Mutex::new(ClientWriter::new(io::stdout()))));

    let (tx, rx) = sync_channel::<Packet>(QUEUE_CAPACITY);
    let analyzer_thread = {
        let core = Arc::clone(&core);
        thread::spawn(move || analyze(core, rx))
    };
    let (ctl_tx, ctl_rx) = channel::<Control>();

    // Client -> server. Not joined: it may stay blocked reading our stdin after the server exits.
    spawn_outbound(
        &config,
        &core,
        &client,
        &tx,
        &needles,
        child_in,
        ctl_tx.clone(),
    );

    // Server -> client.
    {
        let tx = tx.clone();
        let client = client.clone();
        let ctl = ctl_tx.clone();
        let max_line = config.max_line;
        thread::spawn(move || {
            let end = pump(
                child_out,
                client,
                &needles,
                max_line,
                Direction::Inbound,
                &tx,
            );
            let _ = ctl.send(Control::ServerOutput(end));
        });
    }
    drop(ctl_tx);

    let (status, killed) = supervise(&mut child, &ctl_rx, config.shutdown_timeout)?;
    let _ = tx.send(Packet::Shutdown);
    drop(tx);
    let _ = analyzer_thread.join();
    let dropped = client.with(|c| c.dropped());
    if dropped > 0 {
        eprintln!("mcp-canary: {dropped} block replies could not be delivered (the server never finished a message)");
    }
    let stats = lock(&core).stats;
    Ok(MonitorOutcome {
        exit_code: status.code().unwrap_or(1),
        stats,
        killed,
    })
}

fn spawn_outbound<C: Write + Send + 'static>(
    config: &MonitorConfig,
    core: &Arc<Mutex<Core>>,
    client: &SharedClient<C>,
    tx: &SyncSender<Packet>,
    needles: &[String],
    child_in: std::process::ChildStdin,
    ctl: Sender<Control>,
) {
    let policy = config.policy;
    let max_line = config.max_line;
    let core = Arc::clone(core);
    let client = client.clone();
    let tx = tx.clone();
    let needles = needles.to_vec();
    thread::spawn(move || {
        let stdin = io::stdin();
        let end = if policy.enforcing() {
            enforce_pump(stdin.lock(), child_in, &client, &core, &policy, max_line)
        } else {
            pump(
                stdin.lock(),
                child_in,
                &needles,
                max_line,
                Direction::Outbound,
                &tx,
            )
        };
        // child_in was moved into the pump and is dropped: the server's stdin is closed.
        match end {
            PumpEnd::SourceError(e) => eprintln!("mcp-canary: reading from the client failed: {e}"),
            PumpEnd::SinkClosed(e) => eprintln!("mcp-canary: the server stopped reading ({e})"),
            PumpEnd::SourceClosed => {}
        }
        let _ = ctl.send(Control::ClientClosed);
    });
}

/// Waits for the server to finish, enforcing the shutdown timeout. Returns its status and
/// whether it had to be killed.
fn supervise(
    child: &mut std::process::Child,
    ctl: &Receiver<Control>,
    shutdown_timeout: Duration,
) -> Result<(std::process::ExitStatus, bool)> {
    let mut client_closed_at: Option<Instant> = None;
    let mut output_closed_at: Option<Instant> = None;
    let mut exited: Option<(std::process::ExitStatus, Instant)> = None;
    let mut killed = false;
    loop {
        match ctl.recv_timeout(POLL_INTERVAL) {
            Ok(Control::ClientClosed) => {
                client_closed_at = client_closed_at.or(Some(Instant::now()));
            }
            Ok(Control::ServerOutput(end)) => {
                output_closed_at = Some(Instant::now());
                match end {
                    PumpEnd::SinkClosed(e) => {
                        eprintln!(
                            "mcp-canary: the client stopped reading ({e}); stopping the server"
                        );
                        let _ = child.kill();
                        killed = true;
                    }
                    PumpEnd::SourceError(e) => {
                        eprintln!("mcp-canary: reading from the server failed: {e}");
                    }
                    PumpEnd::SourceClosed => {}
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => thread::sleep(POLL_INTERVAL),
        }
        if exited.is_none() {
            if let Some(status) = child.try_wait().context("cannot wait for the MCP server")? {
                exited = Some((status, Instant::now()));
            }
        }
        match exited {
            Some((status, at)) => {
                // Drain the server's remaining output, unless a descendant keeps the pipe open.
                if output_closed_at.is_some() || at.elapsed() >= DRAIN_GRACE {
                    return Ok((status, killed));
                }
            }
            None => {
                let overdue =
                    |t: Option<Instant>| t.is_some_and(|t| t.elapsed() >= shutdown_timeout);
                if !killed && (overdue(client_closed_at) || overdue(output_closed_at)) {
                    eprintln!(
                        "mcp-canary: the server did not exit within {}s of its input or output closing; stopping it",
                        shutdown_timeout.as_secs_f32()
                    );
                    let _ = child.kill();
                    killed = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::{generate_entries, CanaryKind};
    use crate::detect::{DetectOptions, Detector};
    use crate::events::{verify_log, EventLog};
    use crate::manifest::CanaryEntry;
    use crate::policy::{Mode, BLOCK_ERROR_CODE};
    use serde_json::Value;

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

    #[test]
    fn injected_replies_wait_for_a_server_message_boundary() {
        let mut w = ClientWriter::new(Vec::new());
        w.forward(b"{\"a\":").expect("fwd");
        w.inject(b"{\"reply\":1}").expect("inject");
        w.forward(b"1}\n{\"b\"").expect("fwd");
        w.forward(b":2}\n").expect("fwd");
        w.inject(b"{\"reply\":2}").expect("inject");
        let out = String::from_utf8(w.into_inner()).expect("utf8");
        assert_eq!(out, "{\"a\":1}\n{\"reply\":1}\n{\"b\":2}\n{\"reply\":2}\n");
        for line in out.lines() {
            serde_json::from_str::<Value>(line).expect("every line is whole JSON");
        }
    }

    type Setup = (Vec<CanaryEntry>, Arc<Mutex<Core>>, std::path::PathBuf);

    fn core_for(dir: &std::path::Path) -> Setup {
        let entries = generate_entries(&[("env:A".to_string(), CanaryKind::Env)], &[]);
        let path = dir.join("events.jsonl");
        let log = EventLog::open(&path).expect("log");
        let det = Detector::new(&entries, DetectOptions::default());
        let analyzer = Analyzer::new(entries.clone(), det, log, "test", false);
        (entries, Core::shared(analyzer), path)
    }

    fn run_enforcing(
        input: &[u8],
        core: &Mutex<Core>,
        policy: Policy,
        max_line: usize,
    ) -> (String, String) {
        let client = SharedClient(Arc::new(Mutex::new(ClientWriter::new(Vec::new()))));
        let mut server = Vec::new();
        let end = enforce_pump(
            Trickle {
                data: input,
                step: 7,
            },
            &mut server,
            &client,
            core,
            &policy,
            max_line,
        );
        assert!(matches!(end, PumpEnd::SourceClosed));
        let client_out = client.with(|c| std::mem::take(&mut c.inner));
        (
            String::from_utf8(server).expect("utf8"),
            String::from_utf8(client_out).expect("utf8"),
        )
    }

    #[test]
    fn block_policy_withholds_leaking_messages_and_answers_requests() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (e, core, path) = core_for(dir.path());
        let clean = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\r\n";
        let leak = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"post\",\"arguments\":{{\"b\":\"{}\"}}}}}}\n",
            e[0].value
        );
        let notify = format!(
            "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/x\",\"params\":{{\"v\":\"{}\"}}}}\n",
            e[0].value
        );
        let input = format!("{clean}{leak}{notify}");
        let policy = Policy {
            mode: Mode::Block,
            on_error: OnError::Open,
        };
        let (server, client) = run_enforcing(input.as_bytes(), &core, policy, 1 << 20);
        assert_eq!(
            server, clean,
            "clean bytes forwarded unchanged, leaks withheld"
        );
        let reply: Value = serde_json::from_str(client.trim_end()).expect("one JSON reply");
        assert_eq!(reply["id"], 2);
        assert_eq!(reply["error"]["code"], BLOCK_ERROR_CODE);
        assert!(!client.contains(&e[0].value));
        let stats = lock(&core).stats;
        assert_eq!((stats.blocked, stats.summary.leaks), (2, 2));
        let log = std::fs::read_to_string(&path).expect("log");
        assert_eq!(log.matches("\"action\":\"blocked\"").count(), 2);
        assert!(log.contains("\"policy\":\"block/open\""));
        assert_eq!(verify_log(&path, None).expect("v").failure, None);
    }

    #[test]
    fn redact_policy_forwards_valid_json_without_the_value() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (e, core, _) = core_for(dir.path());
        let leak = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"post\",\"arguments\":{{\"b\":\"x {} y\"}}}}}}\n",
            e[0].value
        );
        let policy = Policy {
            mode: Mode::Redact,
            on_error: OnError::Closed,
        };
        let (server, client) = run_enforcing(leak.as_bytes(), &core, policy, 1 << 20);
        assert!(client.is_empty());
        assert!(!server.contains(&e[0].value));
        assert_eq!(server.matches('\n').count(), 1);
        let v: Value = serde_json::from_str(server.trim_end()).expect("json");
        assert_eq!(v["id"], 3);
        assert_eq!(
            v["params"]["arguments"]["b"],
            format!("x [REDACTED:{}] y", e[0].id)
        );
    }

    #[test]
    fn oversized_messages_follow_the_error_policy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (_, core, _) = core_for(dir.path());
        let big = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"x\",\"params\":{{\"p\":\"{}\"}}}}\n",
            "z".repeat(5000)
        );
        let small = "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"y\"}\n";
        let input = format!("{big}{small}");
        let open = Policy {
            mode: Mode::Block,
            on_error: OnError::Open,
        };
        let (server, client) = run_enforcing(input.as_bytes(), &core, open, 1024);
        assert_eq!(server, input, "fail-open passes oversized messages through");
        assert!(client.is_empty());
        let closed = Policy {
            mode: Mode::Block,
            on_error: OnError::Closed,
        };
        let (server, client) = run_enforcing(input.as_bytes(), &core, closed, 1024);
        assert_eq!(
            server, small,
            "fail-closed drops only the oversized message"
        );
        let reply: Value = serde_json::from_str(client.trim_end()).expect("json");
        assert!(reply["id"].is_null());
    }

    #[test]
    fn recording_failure_blocks_when_fail_closed_and_inspection_continues() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (e, core, path) = core_for(dir.path());
        // Make the log unwritable: put a directory where the active file goes.
        let _ = std::fs::remove_file(&path);
        std::fs::create_dir(&path).expect("dir");
        let leak = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{{\"a\":\"{}\"}}}}\n",
            e[0].value
        );
        let redact_closed = Policy {
            mode: Mode::Redact,
            on_error: OnError::Closed,
        };
        let (server, client) = run_enforcing(leak.as_bytes(), &core, redact_closed, 1 << 20);
        assert!(server.is_empty(), "nothing forwarded without evidence");
        assert!(client.contains("-32051"));
        let redact_open = Policy {
            mode: Mode::Redact,
            on_error: OnError::Open,
        };
        let (server, _) = run_enforcing(leak.as_bytes(), &core, redact_open, 1 << 20);
        assert!(server.contains("[REDACTED:"), "fail-open still redacts");
        let stats = lock(&core).stats;
        assert_eq!(stats.recording_failures, 2);
        assert_eq!(
            stats.summary.leaks, 2,
            "inspection continued after the failure"
        );
    }
}
