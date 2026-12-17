//! Writing the evidence log: locking, appending, crash recovery, rotation and the startup
//! integrity check.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde_json::Value;

use super::verify::{check_file, IntegrityError, Tail};
use super::{
    new_event_id, seal, sha256_file, Direction, Event, MAX_RECORD_BYTES, SUPPORTED_SCHEMA_VERSIONS,
};
use crate::fsutil::{atomic_write, ensure_private_dir, parent_dir, reject_symlink, sync_dir};

/// The active file is rotated into a numbered segment once it reaches this size.
pub const DEFAULT_ROTATE_BYTES: u64 = 64 * 1024 * 1024;
const SEGMENT_DIGITS: usize = 6;
const MAX_SEGMENT: u64 = 999_999;

/// What the last complete line of a file turned out to be.
enum LastRecord {
    Empty,
    Chained(Tail),
    Legacy,
}

/// An append-only, hash-chained events log made of numbered segments plus an active file.
#[derive(Debug, Clone)]
pub struct EventLog {
    path: PathBuf,
    lock_path: PathBuf,
    rotate_bytes: u64,
}

impl EventLog {
    /// Opens the log whose active file is `path`, creating its directory with private
    /// permissions, and verifies the active file under the lock.
    ///
    /// A torn final line is moved aside. An active file that fails verification for any other
    /// reason is quarantined (renamed to `<stem>.broken-<time>-<id>.<ext>`, never deleted) and
    /// a new active file continues the chain from the previous segment, starting with an
    /// `observation_error` that names the quarantined file and its SHA-256. A version-1
    /// (unchained) log is moved aside the same way.
    pub fn open(path: &Path) -> Result<Self> {
        ensure_private_dir(parent_dir(path))?;
        reject_symlink(path)?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .with_context(|| format!("events log path {} has no file name", path.display()))?;
        let log = Self {
            path: path.to_path_buf(),
            lock_path: path.with_file_name(format!(".{name}.lock")),
            rotate_bytes: DEFAULT_ROTATE_BYTES,
        };
        log.startup_check()?;
        Ok(log)
    }

    /// Sets the size at which the active file is rotated into a segment (0 disables rotation).
    pub fn with_rotate_bytes(mut self, bytes: u64) -> Self {
        self.rotate_bytes = bytes;
        self
    }

    /// Returns the path of the active file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Seals `events` into the chain and appends them atomically with respect to other writers.
    pub fn append(&self, events: &mut [Event]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let _lock = self.lock()?;
        let mut file = self.open_data()?;
        let mut pending = self.recover_torn_tail(&mut file)?;
        let mut tail = self.active_tail(&mut file)?;
        let len = file.metadata().context("cannot stat events log")?.len();
        if self.rotate_bytes > 0 && len >= self.rotate_bytes {
            drop(file);
            self.rotate_locked()?;
            file = self.open_data()?;
        }
        pending.extend(
            events
                .iter_mut()
                .map(|e| std::mem::replace(e, placeholder())),
        );
        let result = self.write_sealed(&mut file, &mut tail, &mut pending);
        // Hand the sealed events (with seq and hash filled in) back to the caller.
        let recovered = pending.len() - events.len();
        for (slot, sealed) in events.iter_mut().zip(pending.drain(recovered..)) {
            *slot = sealed;
        }
        result
    }

    /// Rotates the active file into the next numbered segment. Returns the segment's path, or
    /// `None` when the active file is missing or empty.
    pub fn rotate(&self) -> Result<Option<PathBuf>> {
        let _lock = self.lock()?;
        match fs::metadata(&self.path) {
            Ok(meta) if meta.len() > 0 => self.rotate_locked().map(Some),
            _ => Ok(None),
        }
    }

    fn lock(&self) -> Result<File> {
        reject_symlink(&self.lock_path)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&self.lock_path)
            .with_context(|| format!("cannot open lock file {}", self.lock_path.display()))?;
        file.lock()
            .with_context(|| format!("cannot lock {}", self.lock_path.display()))?;
        Ok(file)
    }

    fn open_data(&self) -> Result<File> {
        reject_symlink(&self.path)?;
        let mut options = OpenOptions::new();
        // Not O_APPEND: truncating a torn tail needs write access, and writers are serialised
        // by the lock, so writes seek to the end explicitly.
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(&self.path)
            .with_context(|| format!("cannot open events log {}", self.path.display()))
    }

    /// The tail to chain onto: the active file's last record, or else the previous segment's.
    fn active_tail(&self, file: &mut File) -> Result<Tail> {
        match last_record(file, &self.path)? {
            LastRecord::Chained(tail) => Ok(tail),
            LastRecord::Empty => self.previous_tail(),
            LastRecord::Legacy => bail!(
                "events log {} holds unchained version-1 records",
                self.path.display()
            ),
        }
    }

    /// The tail of the newest numbered segment, or genesis when there is none.
    fn previous_tail(&self) -> Result<Tail> {
        let Some((_, segment)) = numbered_segments(&self.path)?.pop() else {
            return Ok(Tail::genesis());
        };
        reject_symlink(&segment)?;
        let mut file = File::open(&segment)
            .with_context(|| format!("cannot open segment {}", segment.display()))?;
        match last_record(&mut file, &segment)? {
            LastRecord::Chained(tail) => Ok(tail),
            LastRecord::Empty => bail!("segment {} is empty", segment.display()),
            LastRecord::Legacy => bail!("segment {} is unchained", segment.display()),
        }
    }

    fn write_sealed(&self, file: &mut File, tail: &mut Tail, events: &mut [Event]) -> Result<()> {
        let mut buf = String::new();
        let mut next = tail.clone();
        for event in events.iter_mut() {
            let line = seal(event, next.seq, &next.hash)?;
            buf.push_str(&line);
            buf.push('\n');
            next = Tail {
                seq: event.seq,
                hash: event.hash.clone().unwrap_or_default(),
            };
        }
        file.seek(SeekFrom::End(0))
            .and_then(|_| file.write_all(buf.as_bytes()))
            .and_then(|()| file.sync_data())
            .with_context(|| format!("cannot write events log {}", self.path.display()))?;
        *tail = next;
        Ok(())
    }

    fn rotate_locked(&self) -> Result<PathBuf> {
        let next = numbered_segments(&self.path)?
            .last()
            .map_or(1, |(n, _)| n + 1);
        if next > MAX_SEGMENT {
            bail!("too many segments next to {}", self.path.display());
        }
        let segment = segment_path(&self.path, next);
        if fs::symlink_metadata(&segment).is_ok() {
            bail!("segment {} already exists", segment.display());
        }
        fs::rename(&self.path, &segment).with_context(|| {
            format!(
                "cannot rotate {} to {}",
                self.path.display(),
                segment.display()
            )
        })?;
        sync_dir(parent_dir(&self.path));
        Ok(segment)
    }

    /// Verifies the active file and repairs what can be repaired without losing evidence.
    fn startup_check(&self) -> Result<()> {
        let _lock = self.lock()?;
        if fs::symlink_metadata(&self.path).is_err() {
            return Ok(());
        }
        let mut file = self.open_data()?;
        let mut pending = self.recover_torn_tail(&mut file)?;
        let start = self.previous_tail()?;
        let mut tail = start.clone();
        let (records, failure) = check_file(&self.path, &mut tail, &mut |_| Ok(()))?;
        let Some(failure) = failure else {
            return self.write_sealed(&mut file, &mut tail, &mut pending);
        };
        drop(file);
        let legacy = matches!(failure, IntegrityError::Legacy { .. });
        let label = if legacy { "legacy-v1" } else { "broken" };
        let moved = self.path.with_file_name(format!(
            "{}.{label}-{}-{}.{}",
            file_stem(&self.path),
            Utc::now().format("%Y%m%dT%H%M%S"),
            &new_event_id()[4..],
            file_ext(&self.path)
        ));
        fs::rename(&self.path, &moved).with_context(|| {
            format!(
                "events log {} failed verification ({failure}) and cannot be moved aside",
                self.path.display()
            )
        })?;
        sync_dir(parent_dir(&self.path));
        let digest = sha256_file(&moved)?;
        let message = if legacy {
            format!(
                "moved an unchained version-1 events log to {} (sha256 {digest}); its records are not covered by the hash chain",
                moved.display()
            )
        } else {
            format!(
                "events log failed verification at startup ({failure}); moved to {} (sha256 {digest}, {records} records verified before the failure); the chain continues from record {}",
                moved.display(),
                start.seq
            )
        };
        eprintln!("mcp-canary: {message}");
        let mut file = self.open_data()?;
        let mut tail = start;
        pending.push(Event::observation_error(Direction::Unknown, 0, message));
        self.write_sealed(&mut file, &mut tail, &mut pending)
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
}

fn placeholder() -> Event {
    Event::new(super::EventKind::ObservationError, Direction::Unknown, 0)
}

fn file_stem(path: &Path) -> String {
    path.file_stem().map_or_else(
        || "events".to_string(),
        |s| s.to_string_lossy().into_owned(),
    )
}

fn file_ext(path: &Path) -> String {
    path.extension()
        .map_or_else(String::new, |s| s.to_string_lossy().into_owned())
}

fn segment_path(active: &Path, n: u64) -> PathBuf {
    let ext = file_ext(active);
    let name = if ext.is_empty() {
        format!("{}.{n:0SEGMENT_DIGITS$}", file_stem(active))
    } else {
        format!("{}.{n:0SEGMENT_DIGITS$}.{ext}", file_stem(active))
    };
    active.with_file_name(name)
}

/// Numbered segments next to `active`, oldest first.
fn numbered_segments(active: &Path) -> Result<Vec<(u64, PathBuf)>> {
    let dir = parent_dir(active);
    let stem = format!("{}.", file_stem(active));
    let ext = file_ext(active);
    let suffix = if ext.is_empty() {
        String::new()
    } else {
        format!(".{ext}")
    };
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(e).with_context(|| format!("cannot list {}", dir.display()));
        }
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("cannot list {}", dir.display()))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(digits) = name
            .strip_prefix(&stem)
            .and_then(|rest| rest.strip_suffix(&suffix))
        else {
            continue;
        };
        if digits.len() == SEGMENT_DIGITS && digits.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(n) = digits.parse::<u64>() {
                found.push((n, entry.path()));
            }
        }
    }
    found.sort_by_key(|(n, _)| *n);
    Ok(found)
}

/// Every existing file of the log whose active file is `active`: numbered segments in
/// order, then the active file.
pub fn segment_paths(active: &Path) -> Result<Vec<PathBuf>> {
    let mut paths: Vec<PathBuf> = numbered_segments(active)?
        .into_iter()
        .map(|(_, p)| p)
        .collect();
    if fs::symlink_metadata(active).is_ok() {
        paths.push(active.to_path_buf());
    }
    Ok(paths)
}

/// Reads the last complete line of a file and reports what it is.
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
            "the last record of {} is corrupt; run `canary verify-events`",
            path.display()
        )
    })?;
    match (
        value.get("v").and_then(Value::as_u64),
        value.get("seq").and_then(Value::as_u64),
        value.get("hash").and_then(Value::as_str),
    ) {
        (Some(v), Some(seq), Some(hash))
            if SUPPORTED_SCHEMA_VERSIONS.iter().any(|s| u64::from(*s) == v) =>
        {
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

#[cfg(test)]
mod tests {
    use super::super::verify::{verify_chain, Anchor};
    use super::super::{verify_log, EventKind};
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

    fn failure(path: &Path) -> Option<IntegrityError> {
        verify_log(path, None).expect("verify").failure
    }

    #[test]
    fn chain_of_appends_verifies_and_returns_sealed_events() {
        let (_dir, path) = write_chain(5);
        let report = verify_log(&path, None).expect("verify");
        assert_eq!(report.records, 5);
        assert_eq!(report.head_seq, 5);
        assert_eq!(report.failure, None);
        let log = EventLog::open(&path).expect("reopen");
        let mut more = [detection(6)];
        log.append(&mut more).expect("append");
        assert_eq!(more[0].seq, 6);
        assert_eq!(
            verify_log(&path, None).expect("verify").head,
            more[0].hash.clone()
        );
    }

    #[test]
    fn modified_record_is_detected() {
        let (_dir, path) = write_chain(3);
        let mut l = lines(&path);
        l[1] = l[1].replace("\"line_no\":2", "\"line_no\":9");
        rewrite(&path, &l);
        assert_eq!(
            failure(&path),
            Some(IntegrityError::HashMismatch { line: 2 })
        );
    }

    #[test]
    fn deleted_record_is_detected() {
        let (_dir, path) = write_chain(3);
        let mut l = lines(&path);
        l.remove(1);
        rewrite(&path, &l);
        assert_eq!(
            failure(&path),
            Some(IntegrityError::Sequence {
                line: 2,
                expected: 2,
                found: 3
            })
        );
    }

    #[test]
    fn reordered_records_are_detected() {
        let (_dir, path) = write_chain(3);
        let mut l = lines(&path);
        l.swap(1, 2);
        rewrite(&path, &l);
        assert!(matches!(
            failure(&path),
            Some(IntegrityError::Sequence { line: 2, .. })
        ));
    }

    #[test]
    fn recomputed_hash_with_wrong_link_is_detected() {
        let (_dir, path) = write_chain(2);
        let mut l = lines(&path);
        let mut v: Value = serde_json::from_str(&l[1]).expect("json");
        v["prev_hash"] = Value::String("1".repeat(64));
        let h = super::super::record_hash(&v).expect("hash");
        v["hash"] = Value::String(h);
        l[1] = super::super::canonical_json(&v);
        rewrite(&path, &l);
        assert_eq!(failure(&path), Some(IntegrityError::BrokenLink { line: 2 }));
    }

    #[test]
    fn re_encoded_and_duplicate_key_records_are_detected() {
        let (_dir, path) = write_chain(2);
        let original = lines(&path);
        // Same parsed content, different bytes: pretty-printed member separator.
        let mut l = original.clone();
        l[0] = l[0].replacen("\":", "\": ", 1);
        rewrite(&path, &l);
        assert_eq!(
            failure(&path),
            Some(IntegrityError::NonCanonical { line: 1 })
        );
        // A duplicate key whose last value equals the original parses identically.
        let mut l = original.clone();
        l[0] = l[0].replacen("{", "{\"canary_id\":\"cnry_zzzzzzzzzzzz\",", 1);
        rewrite(&path, &l);
        assert_eq!(
            failure(&path),
            Some(IntegrityError::NonCanonical { line: 1 })
        );
        // CRLF line endings.
        let mut l = original;
        l[1].push('\r');
        rewrite(&path, &l);
        assert_eq!(
            failure(&path),
            Some(IntegrityError::NonCanonical { line: 2 })
        );
    }

    #[test]
    fn truncation_at_end_is_only_caught_with_an_anchor() {
        let (_dir, path) = write_chain(3);
        let head = verify_log(&path, None).expect("v").head.expect("head");
        let mut l = lines(&path);
        l.pop();
        rewrite(&path, &l);
        assert_eq!(failure(&path), None, "a shorter chain is still consistent");
        assert!(matches!(
            verify_log(&path, Some(&head)).expect("v").failure,
            Some(IntegrityError::HeadMismatch { .. })
        ));
        let anchors = [Anchor { seq: 3, hash: head }];
        assert_eq!(
            verify_chain(std::slice::from_ref(&path), None, &anchors)
                .expect("v")
                .failure,
            Some(IntegrityError::AnchorBeyondEnd { seq: 3, last: 2 })
        );
    }

    #[test]
    fn rewritten_history_is_caught_by_an_anchor() {
        let (_dir, path) = write_chain(3);
        let report = verify_log(&path, None).expect("v");
        let anchor = Anchor {
            seq: 3,
            hash: report.head.clone().expect("head"),
        };
        // An attacker with write access rebuilds a fully consistent chain with other content.
        let forged_dir = tempfile::tempdir().expect("tempdir");
        let forged = forged_dir.path().join("events.jsonl");
        let log = EventLog::open(&forged).expect("open");
        for i in 1..=3 {
            log.append(&mut [detection(100 + i)]).expect("append");
        }
        fs::copy(&forged, &path).expect("replace");
        assert_eq!(failure(&path), None);
        let r = verify_chain(&[path], None, &[anchor]).expect("v");
        assert!(matches!(
            r.failure,
            Some(IntegrityError::AnchorMismatch { seq: 3, .. })
        ));
    }

    #[test]
    fn malformed_and_legacy_records_are_reported() {
        let (_dir, path) = write_chain(1);
        let mut l = lines(&path);
        l.push("not json".to_string());
        rewrite(&path, &l);
        assert!(matches!(
            failure(&path),
            Some(IntegrityError::Malformed { line: 2, .. })
        ));
        rewrite(
            &path,
            &[r#"{"ts_utc":"x","direction":"unknown","line_no":1}"#.to_string()],
        );
        assert_eq!(failure(&path), Some(IntegrityError::Legacy { line: 1 }));
    }

    #[test]
    fn version_2_records_still_verify_and_are_extended() {
        let (_dir, path) = write_chain(1);
        // Rewrite the record as a version-2 record (no action field), resealed.
        let mut v: Value = serde_json::from_str(&lines(&path)[0]).expect("json");
        v["v"] = Value::from(2);
        let obj = v.as_object_mut().expect("object");
        obj.remove("hash");
        let h = super::super::record_hash(&v).expect("hash");
        v["hash"] = Value::String(h);
        rewrite(&path, &[super::super::canonical_json(&v)]);
        let log = EventLog::open(&path).expect("open");
        log.append(&mut [detection(2)]).expect("append");
        let r = verify_log(&path, None).expect("v");
        assert_eq!((r.records, r.failure), (2, None));
    }

    #[test]
    fn torn_tail_is_reported_then_recovered_on_open() {
        let (dir, path) = write_chain(2);
        let mut bytes = fs::read(&path).expect("read");
        bytes.extend_from_slice(b"{\"v\":3,\"seq\":3,\"partial");
        fs::write(&path, &bytes).expect("write");
        assert_eq!(failure(&path), Some(IntegrityError::TornTail { line: 3 }));
        EventLog::open(&path).expect("reopen");
        let r = verify_log(&path, None).expect("v");
        assert_eq!((r.records, r.failure), (3, None));
        assert!(lines(&path)[2].contains("interrupted write"));
        let side_files = fs::read_dir(dir.path().join(".canary"))
            .expect("list")
            .filter(|e| {
                e.as_ref()
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .contains(".torn-")
            })
            .count();
        assert_eq!(side_files, 1);
    }

    #[test]
    fn broken_log_is_quarantined_on_open_and_the_chain_continues() {
        let (dir, path) = write_chain(3);
        let mut l = lines(&path);
        l[1] = l[1].replace("\"line_no\":2", "\"line_no\":7");
        rewrite(&path, &l);
        let tampered = fs::read(&path).expect("read");
        let log = EventLog::open(&path).expect("open quarantines");
        log.append(&mut [detection(4)]).expect("append");
        let r = verify_log(&path, None).expect("v");
        assert_eq!((r.records, r.failure), (2, None));
        let first = &lines(&path)[0];
        assert!(first.contains("failed verification at startup"), "{first}");
        assert!(first.contains(&super::super::sha256_hex(&tampered)));
        let quarantined: Vec<_> = fs::read_dir(dir.path().join(".canary"))
            .expect("list")
            .map(|e| e.expect("entry").path())
            .filter(|p| p.to_string_lossy().contains("events.broken-"))
            .collect();
        assert_eq!(quarantined.len(), 1);
        assert_eq!(fs::read(&quarantined[0]).expect("read"), tampered);
    }

    #[test]
    fn legacy_log_is_moved_aside_and_recorded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("events.jsonl");
        fs::write(&path, "{\"ts_utc\":\"2026-01-01T00:00:00Z\",\"canary_id\":\"cnry_aaaaaaaaaaaa\",\"location\":\"env:A\",\"line_no\":1,\"direction\":\"unknown\",\"method\":null,\"excerpt\":\"x\"}\n").expect("legacy");
        EventLog::open(&path)
            .expect("open")
            .append(&mut [detection(1)])
            .expect("append");
        let r = verify_log(&path, None).expect("verify");
        assert_eq!((r.records, r.failure), (2, None));
        assert!(lines(&path)[0].contains("unchained version-1"));
        let names: Vec<String> = fs::read_dir(dir.path())
            .expect("list")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            names.iter().any(|n| n.starts_with("events.legacy-v1-")),
            "{names:?}"
        );
    }

    #[test]
    fn rotation_keeps_one_chain_across_segments() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("events.jsonl");
        let log = EventLog::open(&path).expect("open").with_rotate_bytes(1500);
        for i in 1..=12 {
            log.append(&mut [detection(i)]).expect("append");
        }
        assert!(log.rotate().expect("rotate").is_some());
        assert_eq!(log.rotate().expect("rotate empty"), None);
        log.append(&mut [detection(13)]).expect("append");
        let files = segment_paths(&path).expect("segments");
        assert!(files.len() >= 3, "{files:?}");
        let r = verify_log(&path, None).expect("v");
        assert_eq!((r.records, r.head_seq, r.failure), (13, 13, None));
        // Removing a middle segment breaks the chain at the next segment's first record.
        fs::remove_file(&files[1]).expect("remove");
        let r = verify_log(&path, None).expect("v");
        assert!(matches!(
            r.failure,
            Some(IntegrityError::Sequence { line: 1, .. })
        ));
        assert_eq!(
            r.failed_file.as_deref(),
            Some(files[2].display().to_string().as_str())
        );
    }

    #[test]
    fn concurrent_appenders_keep_one_valid_chain() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("events.jsonl");
        let handles: Vec<_> = (0..4)
            .map(|t| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let log = EventLog::open(&path)
                        .expect("open")
                        .with_rotate_bytes(8 * 1024);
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
        assert!(report.files.len() > 1, "rotation happened under contention");
    }

    #[test]
    fn segment_names_are_matched_strictly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("events.jsonl");
        for name in [
            "events.000002.jsonl",
            "events.000001.jsonl",
            "events.1.jsonl",
            "events.broken-20260101T000000-abc.jsonl",
            "other.000003.jsonl",
            "events.000004.jsonl.torn-x",
        ] {
            fs::write(dir.path().join(name), "").expect("write");
        }
        let names: Vec<String> = segment_paths(&path)
            .expect("segments")
            .iter()
            .map(|p| p.file_name().expect("name").to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["events.000001.jsonl", "events.000002.jsonl"]);
    }
}
