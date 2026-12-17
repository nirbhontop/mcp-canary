//! The evidence log: structured, hash-chained events in append-only JSON Lines files.
//!
//! # Record format and canonical form
//!
//! Each record is one JSON object on one line. Its `hash` is the lowercase hex SHA-256 of the
//! record's **canonical form**: the object without its `hash` member, serialized by
//! [`canonical_json`] (object members sorted by the byte order of their UTF-8 keys, no
//! insignificant whitespace, strings escaped as `serde_json` does: only `"`, `\` and control
//! characters, everything else raw UTF-8; integers in decimal). A record is written as its
//! canonical form with `"hash"` inserted in sorted position, which is itself canonical, and
//! verification rejects any line whose bytes are not exactly that encoding, so re-encoded,
//! reordered or duplicate-key lines are detected even when their parsed content is equal.
//!
//! Each record also stores `seq` (1, 2, 3, ... across the whole chain) and `prev_hash`, the
//! `hash` of the record before it (64 zeros for the very first record). `v` is the record
//! format version: 2 (mcp-canary 0.2) or 3 (adds `action` and `policy`); both verify the same way.
//!
//! # Segments
//!
//! The active file is `events.jsonl`. It is rotated to `events.000001.jsonl`,
//! `events.000002.jsonl`, ... when it grows past a size limit or on `canary rotate`. The chain
//! continues across segments: the first record of a segment links to the last record of the
//! previous one. Verification walks every segment in order.
//!
//! # Threat model
//!
//! The chain is tamper-*evident*, not tamper-*proof*. Anyone who can write the files can
//! recompute every hash and produce a consistent forged chain, and deleting records from the
//! end leaves a valid shorter chain. Detecting those needs a reference kept elsewhere: an
//! expected head hash (`--expect-head`) or a checkpoint ([`crate::checkpoint`]), optionally
//! signed with a key the attacker does not have.
//!
//! # Concurrency and crash safety
//!
//! Writers serialise on an exclusive OS lock of a sibling lock file that is never renamed, so
//! rotation cannot race an append. An append re-reads the chain head under the lock, writes all
//! new records with one `write_all`, and `fsync`s. A crash mid-write can leave a torn final
//! line; the next append moves those bytes to a `*.torn-*` side file, truncates the log back
//! to the last complete record, and records an `observation_error` describing the recovery.

mod log;
mod verify;

use std::fmt;

use anyhow::{bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::canary::CanaryKind;

pub use self::log::{segment_paths, EventLog, DEFAULT_ROTATE_BYTES};
pub use self::verify::{verify_chain, verify_log, Anchor, IntegrityError, VerifyReport};

/// Record format version written by this build.
pub const EVENT_SCHEMA_VERSION: u32 = 3;
/// Record format versions this build can verify and extend.
pub const SUPPORTED_SCHEMA_VERSIONS: [u32; 2] = [2, 3];
/// `prev_hash` of the first record in a chain.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Records longer than this are never written, and refused when reading.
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
    /// Matched after lossy normalisation (Unicode, whitespace, case folding) or re-assembly
    /// of fragments.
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

/// What an enforcing monitor did with the message an event describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// The message was forwarded unchanged.
    Forwarded,
    /// The message was not forwarded.
    Blocked,
    /// The message was forwarded with canary values replaced.
    Redacted,
}

impl Action {
    /// The lowercase name used in events and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Forwarded => "forwarded",
            Action::Blocked => "blocked",
            Action::Redacted => "redacted",
        }
    }
}

/// One evidence record. Version 1 records (from mcp-canary 0.1) also parse into this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Record format version (0 for version 1 records, which had no `v` field).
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
    /// Detection chain, e.g. `exact` or `json-string>base64`.
    #[serde(default)]
    pub detection: Option<String>,
    /// Confidence of the detection.
    #[serde(default)]
    pub confidence: Option<Confidence>,
    /// Leak or exposure.
    #[serde(default)]
    pub classification: Option<Classification>,
    /// What an enforcing monitor did with the message (absent when only observing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<Action>,
    /// Enforcement policy in force, e.g. `block/closed` (absent when only observing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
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
    /// JSON pointer(s) to where the evidence was found, or the pieces of a reassembled canary.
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
            action: None,
            policy: None,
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
    format!("evt_{}", hex_lower(&bytes))
}

/// Lowercase hex encoding.
pub fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

/// Returns the lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

/// Returns the lowercase hex SHA-256 of a file's contents, read in bounded chunks.
pub fn sha256_file(path: &std::path::Path) -> Result<String> {
    use std::io::Read;
    let mut file =
        std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("cannot read {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

/// Serializes `value` canonically: object members sorted by the byte order of their keys, no
/// insignificant whitespace, `serde_json` string escaping, numbers as `serde_json` prints them.
///
/// The ordering is implemented here rather than inherited from `serde_json`'s map type, so the
/// canonical form cannot change if a dependency enables `serde_json/preserve_order`.
///
/// ```
/// use mcp_canary::events::canonical_json;
/// let v: serde_json::Value = serde_json::from_str(r#"{ "b": 1, "a": ["x", null] }"#).unwrap();
/// assert_eq!(canonical_json(&v), r#"{"a":["x",null],"b":1}"#);
/// ```
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut members: Vec<(&String, &Value)> = map.iter().collect();
            members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push('{');
            for (i, (key, item)) in members.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_canonical(item, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::String(s) => write_string(s, out),
        // Null, booleans and numbers have a single serde_json rendering.
        other => out.push_str(&other.to_string()),
    }
}

fn write_string(s: &str, out: &mut String) {
    // Serializing a &str to a String cannot fail.
    out.push_str(&Value::String(s.to_string()).to_string());
}

/// Computes the hash of a record from its JSON object (the `hash` member is ignored).
pub fn record_hash(record: &Value) -> Result<String> {
    let Some(obj) = record.as_object() else {
        bail!("record is not a JSON object");
    };
    let mut without = obj.clone();
    without.remove("hash");
    Ok(sha256_hex(
        canonical_json(&Value::Object(without)).as_bytes(),
    ))
}

/// Chains `event` after (`prev_seq`, `prev_hash`) and returns its line (no newline).
///
/// Fails if the record would be longer than [`MAX_RECORD_BYTES`], which callers prevent by
/// bounding traffic-derived fields; a record the log cannot read back is never written.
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
    let line = canonical_json(&value);
    if line.len() > MAX_RECORD_BYTES {
        bail!(
            "event record of {} bytes exceeds the {MAX_RECORD_BYTES}-byte limit",
            line.len()
        );
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn canonical_json_is_sorted_compact_and_escaped() {
        let v: Value = serde_json::from_str(
            r#"{ "b": [1, {"z": null, "a": true}], "a": "é\"\\\n\u0001", "B": -5 }"#,
        )
        .expect("json");
        assert_eq!(
            canonical_json(&v),
            r#"{"B":-5,"a":"é\"\\\n\u0001","b":[1,{"a":true,"z":null}]}"#
        );
    }

    #[test]
    fn sealed_records_are_canonical_and_bounded() {
        let mut e = Event::new(EventKind::Detection, Direction::Outbound, 1);
        let line = seal(&mut e, 0, GENESIS_HASH).expect("seal");
        let parsed: Value = serde_json::from_str(&line).expect("json");
        assert_eq!(canonical_json(&parsed), line);
        assert!(!line.contains("\"action\""), "absent action is omitted");
        let mut huge = Event::new(EventKind::Detection, Direction::Outbound, 1);
        huge.error = Some("x".repeat(MAX_RECORD_BYTES));
        assert!(seal(&mut huge, 0, GENESIS_HASH).is_err());
    }
}
