//! Offline verification of an evidence chain, across segments and against trusted anchors.

use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::Value;
use thiserror::Error;

use super::log::segment_paths;
use super::{
    canonical_json, record_hash, Event, GENESIS_HASH, MAX_RECORD_BYTES, SUPPORTED_SCHEMA_VERSIONS,
};
use crate::fsutil::reject_symlink;

/// The state at the end of a (partial) chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Tail {
    pub(crate) seq: u64,
    pub(crate) hash: String,
}

impl Tail {
    pub(crate) fn genesis() -> Self {
        Self {
            seq: 0,
            hash: GENESIS_HASH.to_string(),
        }
    }
}

/// A trusted reference point: the record with sequence number `seq` must have hash `hash`.
/// Checkpoints ([`crate::checkpoint`]) and `--expect-head` values become anchors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// Sequence number of the anchored record (at least 1).
    pub seq: u64,
    /// Expected hash of that record.
    pub hash: String,
}

/// The first integrity failure found during verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IntegrityError {
    /// A line is not a JSON object, or lacks chain fields.
    #[error("line {line}: malformed record ({reason})")]
    Malformed {
        /// 1-based line number within its file.
        line: u64,
        /// What is wrong.
        reason: String,
    },
    /// A version 1 record without chain fields.
    #[error("line {line}: unchained version-1 record; it is not covered by the hash chain")]
    Legacy {
        /// 1-based line number within its file.
        line: u64,
    },
    /// `seq` is not the previous `seq` plus one (deleted, inserted or reordered records).
    #[error("line {line}: sequence number {found}, expected {expected} (records deleted, inserted or reordered)")]
    Sequence {
        /// 1-based line number within its file.
        line: u64,
        /// Expected sequence number.
        expected: u64,
        /// Sequence number found.
        found: u64,
    },
    /// `prev_hash` does not match the previous record's hash.
    #[error("line {line}: prev_hash does not match the previous record (chain broken)")]
    BrokenLink {
        /// 1-based line number within its file.
        line: u64,
    },
    /// The stored hash does not match the record's contents.
    #[error("line {line}: hash mismatch (record was modified)")]
    HashMismatch {
        /// 1-based line number within its file.
        line: u64,
    },
    /// The hash matches the parsed content, but the bytes are not the canonical encoding
    /// (re-encoded, reordered or duplicated members, extra whitespace, CRLF line ending).
    #[error("line {line}: record is not in canonical form (bytes were re-encoded or edited)")]
    NonCanonical {
        /// 1-based line number within its file.
        line: u64,
    },
    /// The file ends with an unterminated line.
    #[error("line {line}: unterminated final record (interrupted write)")]
    TornTail {
        /// 1-based line number within its file.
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
    /// The record at an anchored sequence number has a different hash.
    #[error("record {seq} has hash {found}, but the trusted checkpoint says {expected} (history rewritten)")]
    AnchorMismatch {
        /// Anchored sequence number.
        seq: u64,
        /// Hash from the anchor.
        expected: String,
        /// Hash found in the log.
        found: String,
    },
    /// The chain ends before an anchored sequence number.
    #[error("the chain ends at record {last}, but a trusted checkpoint covers record {seq} (records removed from the end)")]
    AnchorBeyondEnd {
        /// Anchored sequence number.
        seq: u64,
        /// Last sequence number in the log.
        last: u64,
    },
}

/// Result of verifying a chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifyReport {
    /// Number of records checked successfully.
    pub records: u64,
    /// Hash of the last good record (the chain head), if any.
    pub head: Option<String>,
    /// Sequence number of the last good record (0 if none).
    pub head_seq: u64,
    /// Files examined, oldest first.
    pub files: Vec<String>,
    /// Anchors (checkpoints, expected head) that were compared and matched.
    pub anchors_matched: usize,
    /// File in which the failure was found, if any.
    pub failed_file: Option<String>,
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

/// Verifies every segment of the log whose active file is `path`, stopping at the first
/// failure. With `expect_head`, the head must also be that hash.
pub fn verify_log(path: &Path, expect_head: Option<&str>) -> Result<VerifyReport> {
    let files = segment_paths(path)?;
    if files.is_empty() {
        bail!("cannot open events log {}: no such file", path.display());
    }
    verify_chain(&files, expect_head, &[])
}

/// Verifies the chain formed by `files` (oldest first), then compares it with the trusted
/// `anchors` and `expect_head`.
pub fn verify_chain(
    files: &[PathBuf],
    expect_head: Option<&str>,
    anchors: &[Anchor],
) -> Result<VerifyReport> {
    let mut anchors: Vec<&Anchor> = anchors.iter().filter(|a| a.seq > 0).collect();
    anchors.sort_by_key(|a| a.seq);
    let mut next_anchor = 0;
    let mut report = VerifyReport {
        records: 0,
        head: None,
        head_seq: 0,
        files: Vec::new(),
        anchors_matched: 0,
        failed_file: None,
        failure: None,
    };
    let mut tail = Tail::genesis();
    for file in files {
        report.files.push(file.display().to_string());
        let mut on_record = |t: &Tail| -> Result<(), IntegrityError> {
            while let Some(anchor) = anchors.get(next_anchor).filter(|a| a.seq <= t.seq) {
                next_anchor += 1;
                if anchor.seq == t.seq && !anchor.hash.eq_ignore_ascii_case(&t.hash) {
                    return Err(IntegrityError::AnchorMismatch {
                        seq: anchor.seq,
                        expected: anchor.hash.clone(),
                        found: t.hash.clone(),
                    });
                }
                report.anchors_matched += 1;
            }
            Ok(())
        };
        let (records, failure) = check_file(file, &mut tail, &mut on_record)?;
        report.records += records;
        if report.records > 0 {
            report.head = Some(tail.hash.clone());
            report.head_seq = tail.seq;
        }
        if failure.is_some() {
            report.failure = failure;
            report.failed_file = Some(file.display().to_string());
            return Ok(report);
        }
    }
    if let Some(anchor) = anchors.get(next_anchor) {
        report.failure = Some(IntegrityError::AnchorBeyondEnd {
            seq: anchor.seq,
            last: tail.seq,
        });
        return Ok(report);
    }
    if let Some(expected) = expect_head {
        if !tail.hash.eq_ignore_ascii_case(expected) {
            report.failure = Some(IntegrityError::HeadMismatch {
                expected: expected.to_string(),
                found: tail.hash.clone(),
            });
        } else {
            report.anchors_matched += 1;
        }
    }
    Ok(report)
}

/// Checks the records of one file, continuing the chain from `tail` and calling `on_record`
/// after each good record. Returns the number of good records and the first failure.
///
/// I/O errors (as opposed to integrity failures) are returned as `Err`.
pub(crate) fn check_file(
    path: &Path,
    tail: &mut Tail,
    on_record: &mut dyn FnMut(&Tail) -> Result<(), IntegrityError>,
) -> Result<(u64, Option<IntegrityError>)> {
    reject_symlink(path)?;
    let file =
        File::open(path).with_context(|| format!("cannot open events log {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut records = 0u64;
    let mut line_no = 0u64;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let read = (&mut reader)
            .take(MAX_RECORD_BYTES as u64 + 2)
            .read_until(b'\n', &mut buf)
            .with_context(|| format!("cannot read {}", path.display()))?;
        if read == 0 {
            return Ok((records, None));
        }
        line_no += 1;
        if buf.last() != Some(&b'\n') {
            let failure = if buf.len() > MAX_RECORD_BYTES {
                IntegrityError::Malformed {
                    line: line_no,
                    reason: format!("longer than {MAX_RECORD_BYTES} bytes"),
                }
            } else {
                IntegrityError::TornTail { line: line_no }
            };
            return Ok((records, Some(failure)));
        }
        match check_record(&buf[..buf.len() - 1], line_no, tail) {
            Ok(next) => *tail = next,
            Err(failure) => return Ok((records, Some(failure))),
        }
        if let Err(failure) = on_record(tail) {
            return Ok((records, Some(failure)));
        }
        records += 1;
    }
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
    if !SUPPORTED_SCHEMA_VERSIONS.iter().any(|s| u64::from(*s) == v) {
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
    if canonical_json(&value).as_bytes() != bytes {
        return Err(IntegrityError::NonCanonical { line });
    }
    let expected = prev
        .seq
        .checked_add(1)
        .ok_or_else(|| malformed("seq overflow"))?;
    if seq != expected {
        return Err(IntegrityError::Sequence {
            line,
            expected,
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
