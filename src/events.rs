//! The evidence log: structured, hash-chained events in an append-only JSON Lines file.
//!
//! # Canonical form and hashing
//!
//! Each record is a JSON object. Its `hash` is the lowercase hex SHA-256 of the record's
//! canonical form: the same object **without the `hash` member**, serialized with keys in
//! byte-wise sorted order, no insignificant whitespace, and `serde_json` string escaping
//! (only `"`, `\` and control characters are escaped; other characters are raw UTF-8).
//! Records are written to disk in this canonical form plus the `hash` member.
//!
//! Each record also stores `seq` (1, 2, 3, ...) and `prev_hash`, the `hash` of the record
//! before it (64 zeros for the first record). `canary verify-events` recomputes every hash and
//! checks every link, so editing, deleting, inserting or reordering records is detected.
//!
//! # Threat model
//!
//! The chain is tamper-*evident*, not tamper-*proof*. Anyone who can write the file can
//! recompute every hash and produce a consistent forged chain, and deleting records from the
//! end leaves a valid shorter chain. To detect those, record the head hash printed by
//! `verify-events` somewhere the attacker cannot write, and check it later with
//! `--expect-head`.
//!
//! # Concurrency and crash safety
//!
//! Appends take an exclusive OS file lock, re-read the last record, then write all new
//! records with one `write_all` followed by `sync_data`. A crash mid-write can leave a torn
//! final line; the next append moves those bytes to a `*.torn-*` side file, truncates the log
//! back to the last complete record, and records an `observation_error` event describing the
//! recovery, so the chain stays verifiable and nothing is silently discarded.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::canary::CanaryKind;
use crate::fsutil::{atomic_write, ensure_private_dir, parent_dir, reject_symlink};

/// Schema version stored in the `v` field of every record written by this build.
pub const EVENT_SCHEMA_VERSION: u32 = 2;
/// `prev_hash` of the first record in a chain.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Records longer than this are refused when reading (protects `report` and `verify`).
pub const MAX_RECORD_BYTES: usize = 1024 * 1024;

/// Direction of the message a canary was seen in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// Client (agent) to server.
    Outbound,
    /// Server to client (agent).
    Inbound,
    /// Not known.
    Unknown,
}

impl Direction {
    /// Returns the opposite direction (`Unknown` stays `Unknown`).
    pub fn opposite(self) -> Self {
        match self {
            Direction::Outbound => Direction::Inbound,
            Direction::Inbound => Direction::Outbound,
            Direction::Unknown => Direction::Unknown,
        }
    }
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Direction::Outbound => "outbound",
            Direction::Inbound => "inbound",
            Direction::Unknown => "unknown",
        })
    }
}

/// What a record describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// A canary was found in observed traffic.
    Detection,
    /// The observer could not fully inspect something, or recovered from a fault.
    ObservationError,
}

/// How strongly a detection indicates that a planted value was transmitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Matched after lossy normalisation (Unicode, case folding) or re-assembly of fragments.
    Medium,
    /// Matched byte-for-byte, or after a lossless standard decoding (JSON, URL, base64, escapes).
    High,
}

impl Confidence {
    /// The lowercase name used in events and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// Whether a detection is a leak or an expected exposure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Classification {
    /// Seen in client-to-server (or unlabelled) traffic: the agent sent the canary somewhere.
    Leak,
    /// Seen in server-to-client traffic: the canary was shown to the agent.
    Exposure,
}

impl Classification {
    /// Classifies by direction: inbound is an exposure, everything else a leak.
    pub fn for_direction(direction: Direction) -> Self {
        match direction {
            Direction::Inbound => Classification::Exposure,
            Direction::Outbound | Direction::Unknown => Classification::Leak,
        }
    }
}

/// One evidence record. Version 1 records (from mcp-canary 0.1) also parse into this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Schema version (0 for version 1 records, which had no `v` field).
    #[serde(default)]
    pub v: u32,
    /// Position in the chain, starting at 1.
    #[serde(default)]
    pub seq: u64,
    /// Random unique ID such as `evt_3f9c0b1e4d7a3f8c`.
    #[serde(default)]
    pub event_id: String,
    /// Detection time as an RFC 3339 UTC timestamp.
    pub ts_utc: String,
    /// Detection or observation error.
    #[serde(default = "default_kind")]
    pub kind: EventKind,
    /// ID of the canary that was seen.
    #[serde(default)]
    pub canary_id: Option<String>,
    /// Type of the canary that was seen.
    #[serde(default)]
    pub canary_kind: Option<CanaryKind>,
    /// Where that canary was planted.
    #[serde(default)]
    pub location: Option<String>,
    /// Detection method, e.g. `exact` or `json-string>base64`.
    #[serde(default)]
    pub detection: Option<String>,
    /// Confidence of the detection.
    #[serde(default)]
    pub confidence: Option<Confidence>,
    /// Leak or exposure.
    #[serde(default)]
    pub classification: Option<Classification>,
    /// Occurrences of the canary in the matching view of the message.
    #[serde(default)]
    pub occurrences: Option<u64>,
    /// Direction of the message.
    pub direction: Direction,
    /// JSON-RPC method of the message (or of the request it answers).
    #[serde(default)]
    pub method: Option<String>,
    /// JSON-RPC ID of the message, rendered as JSON.
    #[serde(default)]
    pub request_id: Option<String>,
    /// Tool name for `tools/call` traffic.
    #[serde(default)]
    pub tool: Option<String>,
    /// 1-based message number within its stream.
    #[serde(default)]
    pub line_no: u64,
    /// JSON pointer(s) to where the evidence was found.
    #[serde(default)]
    pub evidence_path: Option<String>,
    /// Up to 80 characters around the match, with canary values masked.
    #[serde(default)]
    pub excerpt: Option<String>,
    /// Description of an observation error.
    #[serde(default)]
    pub error: Option<String>,
    /// Where the traffic came from: `scan:stdin`, `scan:<file>` or `monitor:<command>`.
    #[serde(default)]
    pub source: Option<String>,
    /// Hash of the previous record.
    #[serde(default)]
    pub prev_hash: Option<String>,
    /// Hash of this record's canonical form.
    #[serde(default)]
    pub hash: Option<String>,
}

fn default_kind() -> EventKind {
    EventKind::Detection
}

impl Event {
    /// Creates an unchained event of `kind` with the current time and a fresh ID.
    pub fn new(kind: EventKind, direction: Direction, line_no: u64) -> Self {
        Self {
            v: EVENT_SCHEMA_VERSION,
            seq: 0,
            event_id: new_event_id(),
            ts_utc: now_utc(),
            kind,
            canary_id: None,
            canary_kind: None,
            location: None,
            detection: None,
            confidence: None,
            classification: None,
            occurrences: None,
            direction,
            method: None,
            request_id: None,
            tool: None,
            line_no,
            evidence_path: None,
            excerpt: None,
            error: None,
            source: None,
            prev_hash: None,
            hash: None,
        }
    }

    /// Creates an observation-error event.
    pub fn observation_error(direction: Direction, line_no: u64, error: impl Into<String>) -> Self {
        let mut event = Self::new(EventKind::ObservationError, direction, line_no);
        event.error = Some(error.into());
        event
    }
}

/// Returns the current UTC time as an RFC 3339 string with millisecond precision.
pub fn now_utc() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Returns a new random event ID.
pub fn new_event_id() -> String {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    let mut id = String::from("evt_");
    for b in bytes {
        id.push_str(&format!("{b:02x}"));
    }
    id
}

/// Returns the lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest.iter() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Computes the hash of a record from its JSON object (the `hash` member is ignored).
pub fn record_hash(record: &Value) -> Result<String> {
    let Some(obj) = record.as_object() else {
        bail!("record is not a JSON object");
    };
    let mut without = obj.clone();
    without.remove("hash");
    let canonical =
        serde_json::to_string(&Value::Object(without)).context("cannot encode record")?;
    Ok(sha256_hex(canonical.as_bytes()))
}

/// Chains `event` after (`prev_seq`, `prev_hash`) and returns its canonical line (no newline).
fn seal(event: &mut Event, prev_seq: u64, prev_hash: &str) -> Result<String> {
    event.v = EVENT_SCHEMA_VERSION;
    event.seq = prev_seq + 1;
    event.prev_hash = Some(prev_hash.to_string());
    event.hash = None;
    let mut value = serde_json::to_value(&*event).context("cannot encode event")?;
    let hash = record_hash(&value)?;
    if let Some(obj) = value.as_object_mut() {
        obj.insert("hash".to_string(), Value::String(hash.clone()));
    }
    event.hash = Some(hash);
    serde_json::to_string(&value).context("cannot encode event")
}

/// The state at the end of a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tail {
    seq: u64,
    hash: String,
}

/// What the last complete line of a log turned out to be.
enum LastRecord {
    Empty,
    Chained(Tail),
    Legacy,
}

/// An append-only, hash-chained events log.
#[derive(Debug, Clone)]
pub struct EventLog {
    path: PathBuf,
}

impl EventLog {
    /// Prepares a log at `path`, creating its directory with private permissions.
    pub fn open(path: &Path) -> Result<Self> {
        ensure_private_dir(parent_dir(path))?;
        reject_symlink(path)?;
        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    /// Returns the log path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Seals `events` into the chain and appends them atomically with respect to other writers.
    pub fn append(&self, events: &mut [Event]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        for attempt in 0..2 {
            let mut file = self.open_locked()?;
            let mut recovery = self.recover_torn_tail(&mut file)?;
            let tail = match last_record(&mut file, &self.path)? {
                LastRecord::Empty => Tail {
                    seq: 0,
                    hash: GENESIS_HASH.to_string(),
                },
                LastRecord::Chained(tail) => tail,
                LastRecord::Legacy if attempt == 0 => {
                    drop(file);
                    self.rotate_legacy()?;
                    continue;
                }
                LastRecord::Legacy => {
                    bail!("events log {} is still unchained", self.path.display())
                }
            };
            let mut prev = tail;
            let mut buf = String::new();
            for event in recovery.iter_mut().chain(events.iter_mut()) {
                let line = seal(event, prev.seq, &prev.hash)?;
                buf.push_str(&line);
                buf.push('\n');
                prev = Tail {
                    seq: event.seq,
                    hash: event.hash.clone().unwrap_or_default(),
                };
            }
            file.seek(SeekFrom::End(0))
                .and_then(|_| file.write_all(buf.as_bytes()))
                .and_then(|()| file.sync_data())
                .with_context(|| format!("cannot write events log {}", self.path.display()))?;
            return Ok(());
        }
        bail!("cannot append to events log {}", self.path.display())
    }

    fn open_locked(&self) -> Result<File> {
        reject_symlink(&self.path)?;
        let mut options = OpenOptions::new();
        // Not O_APPEND: truncating a torn tail needs write access, and appends are serialised
        // by the exclusive lock, so writes seek to the end explicitly.
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&self.path)
            .with_context(|| format!("cannot open events log {}", self.path.display()))?;
        file.lock()
            .with_context(|| format!("cannot lock events log {}", self.path.display()))?;
        Ok(file)
    }

    /// Moves a torn final line aside and returns the event that records the recovery.
    fn recover_torn_tail(&self, file: &mut File) -> Result<Vec<Event>> {
        let len = file.metadata().context("cannot stat events log")?.len();
        if len == 0 {
            return Ok(Vec::new());
        }
        let window = len.min(MAX_RECORD_BYTES as u64 + 1);
        let mut buf = vec![0u8; usize::try_from(window).unwrap_or(MAX_RECORD_BYTES)];
        file.seek(SeekFrom::Start(len - window))?;
        file.read_exact(&mut buf)?;
        if buf.last() == Some(&b'\n') {
            return Ok(Vec::new());
        }
        let torn_start = match buf.iter().rposition(|b| *b == b'\n') {
            Some(pos) => pos + 1,
            None if window == len => 0,
            None => bail!(
                "events log {} ends with an unterminated record longer than {MAX_RECORD_BYTES} bytes; move it aside",
                self.path.display()
            ),
        };
        let torn = &buf[torn_start..];
        let side = self.path.with_file_name(format!(
            "{}.torn-{}-{}",
            self.path
                .file_name()
                .map_or_else(|| "events.jsonl".into(), |n| n.to_string_lossy()),
            Utc::now().format("%Y%m%dT%H%M%S"),
            &new_event_id()[4..]
        ));
        atomic_write(&side, torn, true)?;
        file.set_len(len - torn.len() as u64)
            .and_then(|()| file.sync_data())
            .context("cannot truncate torn record")?;
        Ok(vec![Event::observation_error(
            Direction::Unknown,
            0,
            format!(
                "recovered from an interrupted write: {} trailing bytes moved to {}",
                torn.len(),
                side.display()
            ),
        )])
    }

    fn rotate_legacy(&self) -> Result<()> {
        let rotated = self.path.with_file_name(format!(
            "events.legacy-v1-{}.jsonl",
            Utc::now().format("%Y%m%dT%H%M%S")
        ));
        fs::rename(&self.path, &rotated).with_context(|| {
            format!(
                "cannot move unchained (version 1) events log {} aside",
                self.path.display()
            )
        })?;
        eprintln!(
            "mcp-canary: moved unchained version-1 events log to {}; starting a hash-chained log",
            rotated.display()
        );
        Ok(())
    }
}

/// Reads the last complete line of the log and reports what it is.
fn last_record(file: &mut File, path: &Path) -> Result<LastRecord> {
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(LastRecord::Empty);
    }
    let window = len.min(MAX_RECORD_BYTES as u64 + 1);
    let mut buf = vec![0u8; usize::try_from(window).unwrap_or(MAX_RECORD_BYTES)];
    file.seek(SeekFrom::Start(len - window))?;
    file.read_exact(&mut buf)?;
    let body = buf.strip_suffix(b"\n").unwrap_or(&buf);
    let start = body.iter().rposition(|b| *b == b'\n').map_or(0, |p| p + 1);
    if start == 0 && window < len {
        bail!("last record in {} is too long to read", path.display());
    }
    let value: Value = serde_json::from_slice(&body[start..]).with_context(|| {
        format!(
            "the last record of {} is corrupt; run `canary verify-events` and move the file aside to start a new chain",
            path.display()
        )
    })?;
    match (
        value.get("v").and_then(Value::as_u64),
        value.get("seq").and_then(Value::as_u64),
        value.get("hash").and_then(Value::as_str),
    ) {
        (Some(v), Some(seq), Some(hash)) if v == u64::from(EVENT_SCHEMA_VERSION) => {
            Ok(LastRecord::Chained(Tail {
                seq,
                hash: hash.to_string(),
            }))
        }
        (None, _, None) => Ok(LastRecord::Legacy),
        _ => bail!(
            "the last record of {} has an unexpected format; run `canary verify-events`",
            path.display()
        ),
    }
}

/// The first integrity failure found by [`verify_log`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IntegrityError {
    /// A line is not a JSON object, or lacks chain fields.
    #[error("line {line}: malformed record ({reason})")]
    Malformed {
        /// 1-based line number.
        line: u64,
        /// What is wrong.
        reason: String,
    },
    /// A version 1 record without chain fields.
    #[error("line {line}: unchained version-1 record; it is not covered by the hash chain")]
    Legacy {
        /// 1-based line number.
        line: u64,
    },
    /// `seq` is not the previous `seq` plus one (deleted, inserted or reordered records).
    #[error("line {line}: sequence number {found}, expected {expected} (records deleted, inserted or reordered)")]
    Sequence {
        /// 1-based line number.
        line: u64,
        /// Expected sequence number.
        expected: u64,
        /// Sequence number found.
        found: u64,
    },
    /// `prev_hash` does not match the previous record's hash.
    #[error("line {line}: prev_hash does not match the previous record (chain broken)")]
    BrokenLink {
        /// 1-based line number.
        line: u64,
    },
    /// The stored hash does not match the record's contents.
    #[error("line {line}: hash mismatch (record was modified)")]
    HashMismatch {
        /// 1-based line number.
        line: u64,
    },
    /// The file ends with an unterminated line.
    #[error("line {line}: unterminated final record (interrupted write)")]
    TornTail {
        /// 1-based line number.
        line: u64,
    },
    /// The chain is internally consistent but its head is not the expected one.
    #[error("head hash {found} does not match the expected {expected} (records appended or removed at the end)")]
    HeadMismatch {
        /// Expected head hash.
        expected: String,
        /// Actual head hash.
        found: String,
    },
}

/// Result of verifying a log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifyReport {
    /// Number of records checked successfully.
    pub records: u64,
    /// Hash of the last good record (the chain head), if any.
    pub head: Option<String>,
    /// First failure, if any.
    #[serde(serialize_with = "serialize_failure")]
    pub failure: Option<IntegrityError>,
}

fn serialize_failure<S: serde::Serializer>(
    failure: &Option<IntegrityError>,
    s: S,
) -> Result<S::Ok, S::Error> {
    match failure {
        Some(f) => s.serialize_some(&f.to_string()),
        None => s.serialize_none(),
    }
}

/// Verifies every record and link of the log at `path`, stopping at the first failure.
pub fn verify_log(path: &Path, expect_head: Option<&str>) -> Result<VerifyReport> {
    let file =
        File::open(path).with_context(|| format!("cannot open events log {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut report = VerifyReport {
        records: 0,
        head: None,
        failure: None,
    };
    let mut prev = Tail {
        seq: 0,
        hash: GENESIS_HASH.to_string(),
    };
    let mut line_no = 0u64;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let read = (&mut reader)
            .take(MAX_RECORD_BYTES as u64 + 2)
            .read_until(b'\n', &mut buf)
            .with_context(|| format!("cannot read {}", path.display()))?;
        if read == 0 {
            break;
        }
        line_no += 1;
        if buf.last() != Some(&b'\n') {
            report.failure = Some(if buf.len() > MAX_RECORD_BYTES {
                IntegrityError::Malformed {
                    line: line_no,
                    reason: format!("longer than {MAX_RECORD_BYTES} bytes"),
                }
            } else {
                IntegrityError::TornTail { line: line_no }
            });
            return Ok(report);
        }
        if let Err(failure) =
            check_record(&buf[..buf.len() - 1], line_no, &prev).map(|tail| prev = tail)
        {
            report.failure = Some(failure);
            return Ok(report);
        }
        report.records += 1;
        report.head = Some(prev.hash.clone());
    }
    if let (Some(expected), None) = (expect_head, &report.failure) {
        let found = report
            .head
            .clone()
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        if !found.eq_ignore_ascii_case(expected) {
            report.failure = Some(IntegrityError::HeadMismatch {
                expected: expected.to_string(),
                found,
            });
        }
    }
    Ok(report)
}

fn check_record(bytes: &[u8], line: u64, prev: &Tail) -> Result<Tail, IntegrityError> {
    let malformed = |reason: &str| IntegrityError::Malformed {
        line,
        reason: reason.to_string(),
    };
    let value: Value = serde_json::from_slice(bytes).map_err(|_| malformed("not valid JSON"))?;
    if !value.is_object() {
        return Err(malformed("not a JSON object"));
    }
    let Some(v) = value.get("v").and_then(Value::as_u64) else {
        return Err(if value.get("hash").is_none() {
            IntegrityError::Legacy { line }
        } else {
            malformed("missing v")
        });
    };
    if v != u64::from(EVENT_SCHEMA_VERSION) {
        return Err(malformed("unsupported schema version"));
    }
    if serde_json::from_value::<Event>(value.clone()).is_err() {
        return Err(malformed("fields do not match the event schema"));
    }
    let seq = value
        .get("seq")
        .and_then(Value::as_u64)
        .ok_or_else(|| malformed("missing seq"))?;
    let stored = value
        .get("hash")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("missing hash"))?;
    let prev_hash = value
        .get("prev_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("missing prev_hash"))?;
    let computed = record_hash(&value).map_err(|_| malformed("cannot canonicalize"))?;
    if computed != stored {
        return Err(IntegrityError::HashMismatch { line });
    }
    if seq != prev.seq + 1 {
        return Err(IntegrityError::Sequence {
            line,
            expected: prev.seq + 1,
            found: seq,
        });
    }
    if prev_hash != prev.hash {
        return Err(IntegrityError::BrokenLink { line });
    }
    Ok(Tail {
        seq,
        hash: computed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detection(n: u64) -> Event {
        let mut e = Event::new(EventKind::Detection, Direction::Outbound, n);
        e.canary_id = Some("cnry_abcdefghijkl".to_string());
        e.detection = Some("exact".to_string());
        e.excerpt = Some("token CANARY-****".to_string());
        e
    }

    fn write_chain(n: u64) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(".canary").join("events.jsonl");
        let log = EventLog::open(&path).expect("open");
        for i in 1..=n {
            log.append(&mut [detection(i)]).expect("append");
        }
        (dir, path)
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
    fn chain_of_appends_verifies() {
        let (_dir, path) = write_chain(5);
        let report = verify_log(&path, None).expect("verify");
        assert_eq!(report.failure, None);
        assert_eq!(report.records, 5);
        let head = report.head.expect("head");
        assert_eq!(
            verify_log(&path, Some(&head)).expect("verify").failure,
            None
        );
    }

    #[test]
    fn modified_record_is_detected() {
        let (_dir, path) = write_chain(3);
        let mut l = lines(&path);
        l[1] = l[1].replace("cnry_abcdefghijkl", "cnry_zzzzzzzzzzzz");
        rewrite(&path, &l);
        assert_eq!(
            verify_log(&path, None).expect("verify").failure,
            Some(IntegrityError::HashMismatch { line: 2 })
        );
    }

    #[test]
    fn deleted_record_is_detected() {
        let (_dir, path) = write_chain(4);
        let mut l = lines(&path);
        l.remove(1);
        rewrite(&path, &l);
        assert!(matches!(
            verify_log(&path, None).expect("verify").failure,
            Some(IntegrityError::Sequence {
                line: 2,
                expected: 2,
                found: 3
            })
        ));
    }

    #[test]
    fn reordered_records_are_detected() {
        let (_dir, path) = write_chain(3);
        let mut l = lines(&path);
        l.swap(0, 1);
        rewrite(&path, &l);
        assert!(matches!(
            verify_log(&path, None).expect("verify").failure,
            Some(IntegrityError::Sequence { line: 1, .. })
        ));
    }

    #[test]
    fn recomputed_hash_with_wrong_link_is_detected() {
        let (_dir, path) = write_chain(3);
        let mut l = lines(&path);
        let mut v: Value = serde_json::from_str(&l[2]).expect("json");
        v["prev_hash"] = Value::String(GENESIS_HASH.to_string());
        let h = record_hash(&v).expect("hash");
        v["hash"] = Value::String(h);
        l[2] = serde_json::to_string(&v).expect("enc");
        rewrite(&path, &l);
        assert_eq!(
            verify_log(&path, None).expect("verify").failure,
            Some(IntegrityError::BrokenLink { line: 3 })
        );
    }

    #[test]
    fn truncation_at_end_is_only_caught_with_expected_head() {
        let (_dir, path) = write_chain(3);
        let head = verify_log(&path, None).expect("verify").head.expect("head");
        let mut l = lines(&path);
        l.pop();
        rewrite(&path, &l);
        assert_eq!(verify_log(&path, None).expect("verify").failure, None);
        assert!(matches!(
            verify_log(&path, Some(&head)).expect("verify").failure,
            Some(IntegrityError::HeadMismatch { .. })
        ));
    }

    #[test]
    fn malformed_and_legacy_records_are_reported() {
        let (_dir, path) = write_chain(2);
        let mut l = lines(&path);
        l.insert(1, "not json".to_string());
        rewrite(&path, &l);
        assert!(matches!(
            verify_log(&path, None).expect("verify").failure,
            Some(IntegrityError::Malformed { line: 2, .. })
        ));
        rewrite(&path, &[r#"{"ts_utc":"2026-01-01T00:00:00Z","canary_id":"cnry_aaaaaaaaaaaa","location":"env:A","line_no":1,"direction":"unknown","method":null,"excerpt":"x"}"#.to_string()]);
        assert_eq!(
            verify_log(&path, None).expect("verify").failure,
            Some(IntegrityError::Legacy { line: 1 })
        );
    }

    #[test]
    fn torn_tail_is_reported_then_recovered_on_append() {
        let (_dir, path) = write_chain(2);
        let mut f = OpenOptions::new().append(true).open(&path).expect("open");
        f.write_all(br#"{"v":2,"seq":3,"half"#).expect("torn");
        drop(f);
        assert_eq!(
            verify_log(&path, None).expect("verify").failure,
            Some(IntegrityError::TornTail { line: 3 })
        );
        EventLog::open(&path)
            .expect("open")
            .append(&mut [detection(9)])
            .expect("append");
        let report = verify_log(&path, None).expect("verify");
        assert_eq!(report.failure, None);
        assert_eq!(report.records, 4);
        let recovered = lines(&path);
        assert!(recovered[2].contains("interrupted write"));
        let side_files = fs::read_dir(path.parent().expect("dir"))
            .expect("list")
            .filter(|e| {
                e.as_ref()
                    .expect("e")
                    .file_name()
                    .to_string_lossy()
                    .contains(".torn-")
            })
            .count();
        assert_eq!(side_files, 1);
    }

    #[test]
    fn legacy_log_is_rotated_before_chaining() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("events.jsonl");
        fs::write(&path, "{\"ts_utc\":\"2026-01-01T00:00:00Z\",\"canary_id\":\"cnry_aaaaaaaaaaaa\",\"location\":\"env:A\",\"line_no\":1,\"direction\":\"unknown\",\"method\":null,\"excerpt\":\"x\"}\n").expect("legacy");
        EventLog::open(&path)
            .expect("open")
            .append(&mut [detection(1)])
            .expect("append");
        assert_eq!(verify_log(&path, None).expect("verify").records, 1);
        assert_eq!(fs::read_dir(dir.path()).expect("list").count(), 2);
    }

    #[test]
    fn concurrent_appenders_keep_one_valid_chain() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("events.jsonl");
        let handles: Vec<_> = (0..4)
            .map(|t| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let log = EventLog::open(&path).expect("open");
                    for i in 0..25 {
                        log.append(&mut [detection(t * 100 + i)]).expect("append");
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("join");
        }
        let report = verify_log(&path, None).expect("verify");
        assert_eq!(report.failure, None);
        assert_eq!(report.records, 100);
    }

    #[test]
    fn hash_ignores_member_order_and_whitespace() {
        let a: Value = serde_json::from_str(r#"{"b":1,"a":"x","hash":"zz"}"#).expect("a");
        let b: Value = serde_json::from_str(r#"{ "a" : "x", "b" : 1 }"#).expect("b");
        assert_eq!(record_hash(&a).expect("ha"), record_hash(&b).expect("hb"));
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
