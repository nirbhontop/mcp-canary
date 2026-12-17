//! Turning observed messages into evidence: the [`Analyzer`] shared by `canary scan` and
//! `canary monitor`, and the bounded `scan` loop.

use std::io::{Read, Write};

use anyhow::{Context, Result};

use crate::detect::stream::{Item, LineAssembler};
use crate::detect::{Detector, Inspection, Note};
use crate::events::{Classification, Confidence, Direction, Event, EventKind, EventLog};
use crate::jsonrpc::RequestTracker;
use crate::manifest::CanaryEntry;

pub use crate::detect::{mask_canaries, mask_excerpt, MASKED_VALUE, MAX_EXCERPT_CHARS};

/// Size of the read buffer used for scanning and monitoring.
pub const CHUNK_BYTES: usize = 64 * 1024;

/// Totals for a scan or monitoring session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScanSummary {
    /// Messages (non-empty lines) examined.
    pub lines: u64,
    /// Detection events recorded.
    pub detections: u64,
    /// Detections classified as leaks.
    pub leaks: u64,
    /// Detections classified as exposures (recorded only with `record_exposures`).
    pub exposures: u64,
    /// Observation-error events recorded.
    pub observation_errors: u64,
}

impl ScanSummary {
    /// Returns the one-line summary printed on stderr (never contains canary values).
    pub fn message(&self, events_path: &std::path::Path) -> String {
        format!(
            "scanned {} messages; leaks: {}, exposures: {}, observation errors: {} (log: {})",
            self.lines,
            self.leaks,
            self.exposures,
            self.observation_errors,
            events_path.display()
        )
    }

    /// Adds another summary's counts to this one.
    pub fn add(&mut self, other: &ScanSummary) {
        self.lines += other.lines;
        self.detections += other.detections;
        self.leaks += other.leaks;
        self.exposures += other.exposures;
        self.observation_errors += other.observation_errors;
    }
}

/// Inspects messages, attributes findings, and appends evidence to the chained log.
#[derive(Debug)]
pub struct Analyzer {
    entries: Vec<CanaryEntry>,
    detector: Detector,
    tracker: RequestTracker,
    log: EventLog,
    source: String,
    record_exposures: bool,
}

impl Analyzer {
    /// Creates an analyzer that records into `log`, labelling events with `source`.
    pub fn new(
        entries: Vec<CanaryEntry>,
        detector: Detector,
        log: EventLog,
        source: impl Into<String>,
        record_exposures: bool,
    ) -> Self {
        Self {
            entries,
            detector,
            tracker: RequestTracker::new(4096),
            log,
            source: source.into(),
            record_exposures,
        }
    }

    /// Returns the canary values being searched for.
    pub fn needles(&self) -> &[String] {
        self.detector.values()
    }

    /// Returns the evidence log.
    pub fn log(&self) -> &EventLog {
        &self.log
    }

    /// Inspects one assembled item, records the resulting events, and returns them.
    pub fn process(
        &mut self,
        direction: Direction,
        line_no: u64,
        item: &Item,
    ) -> Result<(Vec<Event>, ScanSummary)> {
        let mut summary = ScanSummary::default();
        let mut events = match item {
            Item::Line(bytes) => {
                if bytes.iter().all(u8::is_ascii_whitespace) {
                    return Ok((Vec::new(), summary));
                }
                summary.lines = 1;
                let mut inspection = self.detector.inspect_bytes(bytes);
                self.tracker.observe(direction, &mut inspection.info);
                self.events_for(direction, line_no, &inspection)
            }
            Item::Oversized { len, hits } => {
                summary.lines = 1;
                self.oversized_events(direction, line_no, *len, hits)
            }
        };
        for event in &events {
            match (event.kind, event.classification) {
                (EventKind::ObservationError, _) => summary.observation_errors += 1,
                (EventKind::Detection, Some(Classification::Exposure)) => {
                    summary.detections += 1;
                    summary.exposures += 1;
                }
                (EventKind::Detection, _) => {
                    summary.detections += 1;
                    summary.leaks += 1;
                }
            }
        }
        self.log.append(&mut events)?;
        Ok((events, summary))
    }

    fn base_event(&self, kind: EventKind, direction: Direction, line_no: u64) -> Event {
        let mut event = Event::new(kind, direction, line_no);
        event.source = Some(self.source.clone());
        event
    }

    fn should_record(&self, classification: Classification) -> bool {
        classification == Classification::Leak || self.record_exposures
    }

    fn events_for(
        &self,
        direction: Direction,
        line_no: u64,
        inspection: &Inspection,
    ) -> Vec<Event> {
        let classification = Classification::for_direction(direction);
        let mut events = Vec::new();
        if self.should_record(classification) {
            for finding in &inspection.findings {
                let entry = &self.entries[finding.canary];
                let mut e = self.base_event(EventKind::Detection, direction, line_no);
                e.canary_id = Some(entry.id.clone());
                e.canary_kind = Some(entry.kind());
                e.location = Some(entry.location.clone());
                e.detection = Some(finding.detection.clone());
                e.confidence = Some(finding.confidence);
                e.classification = Some(classification);
                e.occurrences = Some(finding.occurrences);
                e.method.clone_from(&inspection.info.method);
                e.request_id.clone_from(&inspection.info.id);
                e.tool.clone_from(&inspection.info.tool);
                e.evidence_path.clone_from(&finding.evidence_path);
                e.excerpt = Some(finding.excerpt.clone());
                events.push(e);
            }
        }
        let problems: Vec<String> = inspection
            .notes
            .iter()
            .filter(|n| !matches!(n, Note::NotJsonRpc))
            .map(ToString::to_string)
            .collect();
        if !problems.is_empty() {
            let mut e = self.base_event(EventKind::ObservationError, direction, line_no);
            e.error = Some(problems.join("; "));
            e.method.clone_from(&inspection.info.method);
            e.request_id.clone_from(&inspection.info.id);
            events.push(e);
        }
        events
    }

    fn oversized_events(
        &self,
        direction: Direction,
        line_no: u64,
        len: u64,
        hits: &[u64],
    ) -> Vec<Event> {
        let classification = Classification::for_direction(direction);
        let mut events = Vec::new();
        if self.should_record(classification) {
            for (i, count) in hits.iter().enumerate().filter(|(_, c)| **c > 0) {
                let entry = &self.entries[i];
                let mut e = self.base_event(EventKind::Detection, direction, line_no);
                e.canary_id = Some(entry.id.clone());
                e.canary_kind = Some(entry.kind());
                e.location = Some(entry.location.clone());
                e.detection = Some("exact-stream".to_string());
                e.confidence = Some(Confidence::High);
                e.classification = Some(classification);
                e.occurrences = Some(*count);
                e.excerpt = Some(format!("<oversized message of {len} bytes>"));
                events.push(e);
            }
        }
        let mut e = self.base_event(EventKind::ObservationError, direction, line_no);
        e.error = Some(Note::TooLarge(usize::try_from(len).unwrap_or(usize::MAX)).to_string());
        events.push(e);
        events
    }
}

/// Reads newline-delimited messages from `input` with bounded memory, records evidence, and
/// writes every recorded event as one JSON line to `out`.
pub fn run_scan<R: Read, W: Write>(
    mut input: R,
    analyzer: &mut Analyzer,
    direction: Direction,
    max_line: usize,
    out: &mut W,
) -> Result<ScanSummary> {
    let mut assembler = LineAssembler::new(max_line, analyzer.needles());
    let mut summary = ScanSummary::default();
    let mut chunk = vec![0u8; CHUNK_BYTES];
    let mut items = Vec::new();
    let mut line_no = 0u64;
    loop {
        let n = match input.read(&mut chunk) {
            Ok(0) => {
                assembler.finish(&mut items);
                0
            }
            Ok(n) => {
                assembler.push(&chunk[..n], &mut items);
                n
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("cannot read input"),
        };
        for item in items.drain(..) {
            line_no += 1;
            let (events, s) = analyzer.process(direction, line_no, &item)?;
            summary.add(&s);
            for event in &events {
                serde_json::to_writer(&mut *out, event).context("cannot write event")?;
                writeln!(out).context("cannot write event")?;
            }
            if !events.is_empty() {
                out.flush().context("cannot flush output")?;
            }
        }
        if n == 0 {
            break;
        }
    }
    out.flush().context("cannot flush output")?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::{generate_entries, CanaryKind};
    use crate::detect::DetectOptions;
    use crate::events::verify_log;

    fn setup(record_exposures: bool) -> (tempfile::TempDir, Vec<CanaryEntry>, Analyzer) {
        let dir = tempfile::tempdir().expect("tempdir");
        let entries = generate_entries(
            &[
                ("env:A".to_string(), CanaryKind::Env),
                ("tool-response:x".to_string(), CanaryKind::ToolResponse),
            ],
            &[],
        );
        let log = EventLog::open(&dir.path().join("events.jsonl")).expect("log");
        let det = Detector::new(&entries, DetectOptions::default());
        let analyzer = Analyzer::new(entries.clone(), det, log, "test", record_exposures);
        (dir, entries, analyzer)
    }

    #[test]
    fn scan_records_leaks_and_observation_errors() {
        let (dir, e, mut a) = setup(true);
        let input = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"post\",\"arguments\":{{\"body\":\"{}\"}}}}}}\n\
             \n\
             not json\n",
            e[0].value
        );
        let mut out = Vec::new();
        let s = run_scan(
            input.as_bytes(),
            &mut a,
            Direction::Outbound,
            1 << 20,
            &mut out,
        )
        .expect("scan");
        assert_eq!(s.lines, 2);
        assert_eq!(s.leaks, 1);
        assert_eq!(s.observation_errors, 1);
        let text = String::from_utf8(out).expect("utf8");
        assert!(!text.contains(&e[0].value));
        assert!(text.contains("\"tool\":\"post\""));
        assert_eq!(
            verify_log(&dir.path().join("events.jsonl"), None)
                .expect("v")
                .records,
            2
        );
    }

    #[test]
    fn inbound_findings_are_exposures_and_optional() {
        let (_dir, e, mut quiet) = setup(false);
        let line = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"x\":\"{}\"}}}}\n",
            e[1].value
        );
        let mut out = Vec::new();
        let s = run_scan(
            line.as_bytes(),
            &mut quiet,
            Direction::Inbound,
            1 << 20,
            &mut out,
        )
        .expect("scan");
        assert_eq!((s.leaks, s.exposures), (0, 0));
        let (_dir2, e2, mut loud) = setup(true);
        let line = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"x\":\"{}\"}}}}\n",
            e2[1].value
        );
        let s = run_scan(
            line.as_bytes(),
            &mut loud,
            Direction::Inbound,
            1 << 20,
            &mut out,
        )
        .expect("scan");
        assert_eq!((s.leaks, s.exposures), (0, 1));
    }

    #[test]
    fn oversized_message_is_still_searched() {
        let (_dir, e, mut a) = setup(false);
        let line = format!(
            "{{\"pad\":\"{}\",\"k\":\"{}\"}}\n",
            "x".repeat(10_000),
            e[0].value
        );
        let mut out = Vec::new();
        let s =
            run_scan(line.as_bytes(), &mut a, Direction::Outbound, 1024, &mut out).expect("scan");
        assert_eq!(s.leaks, 1);
        assert_eq!(s.observation_errors, 1);
        assert!(String::from_utf8(out)
            .expect("utf8")
            .contains("exact-stream"));
    }
}
