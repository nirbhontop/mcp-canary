//! `canary report`, `canary status` and `canary verify-events` output.

use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::path::Path;

use crate::text::display_safe;
use anyhow::{Context, Result};
use chrono::{DateTime, FixedOffset};
use serde_json::json;

use crate::events::{
    segment_paths, verify_log, Classification, Event, EventKind, VerifyReport, MAX_RECORD_BYTES,
};
use crate::manifest::{events_path_for, Manifest};

/// Message printed when there are no events to show.
pub const NO_EVENTS: &str = "No canary events recorded.";

/// Loads the events of every segment of the log whose active file is `path` (oldest first),
/// warning on stderr about bad lines; `None` if the log does not exist.
pub fn load_events(path: &Path) -> Result<Option<Vec<Event>>> {
    let files = segment_paths(path)?;
    if files.is_empty() {
        return Ok(None);
    }
    let mut events = Vec::new();
    for file in &files {
        if let Some(mut more) = load_file(file)? {
            events.append(&mut more);
        }
    }
    Ok(Some(events))
}

fn load_file(path: &Path) -> Result<Option<Vec<Event>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| format!("cannot open events log {}", path.display()))
        }
    };
    let mut reader = BufReader::new(file);
    let mut events = Vec::new();
    let mut buf = Vec::new();
    let mut line = 0u64;
    loop {
        buf.clear();
        let n = (&mut reader)
            .take(MAX_RECORD_BYTES as u64 + 1)
            .read_until(b'\n', &mut buf)
            .with_context(|| format!("cannot read events log {}", path.display()))?;
        if n == 0 {
            break;
        }
        line += 1;
        if buf.len() > MAX_RECORD_BYTES {
            eprintln!(
                "warning: skipping oversized line {line} in {}",
                path.display()
            );
            // Skip the remainder of the oversized line.
            loop {
                let chunk = reader.fill_buf()?;
                if chunk.is_empty() {
                    break;
                }
                if let Some(pos) = chunk.iter().position(|b| *b == b'\n') {
                    reader.consume(pos + 1);
                    break;
                }
                let len = chunk.len();
                reader.consume(len);
            }
            continue;
        }
        if buf.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match serde_json::from_slice::<Event>(&buf) {
            Ok(event) => events.push(event),
            Err(err) => eprintln!(
                "warning: skipping bad line {line} in {}: {err}",
                path.display()
            ),
        }
    }
    Ok(Some(events))
}

/// Sorts events newest first; equal timestamps keep the later-recorded event first.
pub fn sort_newest_first(events: &mut [Event]) {
    fn parsed(event: &Event) -> Option<DateTime<FixedOffset>> {
        DateTime::parse_from_rfc3339(&event.ts_utc).ok()
    }
    events.reverse();
    events.sort_by_key(|event| std::cmp::Reverse(parsed(event)));
}

/// Widest table cell, in characters; longer text is cut with `...`.
const MAX_CELL_CHARS: usize = 48;

/// Prints events as an aligned table; every cell is escaped and length-capped for display.
pub fn write_table<W: Write>(events: &[Event], out: &mut W) -> Result<()> {
    let headers = [
        "TIMESTAMP",
        "CLASS",
        "CANARY ID",
        "KIND",
        "DETECTION",
        "CONF",
        "DIR",
        "METHOD",
        "TOOL",
    ];
    let dash = || "-".to_string();
    let rows: Vec<[String; 9]> = events
        .iter()
        .map(|e| {
            let class = match (e.kind, e.classification) {
                (EventKind::ObservationError, _) => "obs-error".to_string(),
                (_, Some(Classification::Exposure)) => "exposure".to_string(),
                (_, Some(Classification::Leak)) => "leak".to_string(),
                (_, None) => "leak(v1)".to_string(),
            };
            [
                e.ts_utc.clone(),
                class,
                e.canary_id.clone().unwrap_or_else(dash),
                e.canary_kind.map_or_else(dash, |k| k.to_string()),
                e.detection.clone().unwrap_or_else(|| {
                    if e.kind == EventKind::ObservationError {
                        dash()
                    } else {
                        "exact".to_string()
                    }
                }),
                e.confidence
                    .map_or_else(dash, |c| format!("{c:?}").to_lowercase()),
                e.direction.to_string(),
                e.method.clone().unwrap_or_else(dash),
                e.tool.clone().unwrap_or_else(dash),
            ]
        })
        // Event files can be edited by anyone: never print their text raw to a terminal.
        .map(|row: [String; 9]| row.map(|cell| display_safe(&cell, MAX_CELL_CHARS)))
        .collect();
    let mut widths = headers.map(str::len);
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let mut write_row = |cells: Vec<&str>| -> Result<()> {
        let line = cells
            .iter()
            .zip(widths)
            .map(|(cell, width)| format!("{cell:<width$}"))
            .collect::<Vec<_>>()
            .join("  ");
        writeln!(out, "{}", line.trim_end()).context("cannot write report")
    };
    write_row(headers.to_vec())?;
    for row in &rows {
        write_row(row.iter().map(String::as_str).collect())?;
    }
    Ok(())
}

/// Prints recorded events newest first (detections only unless `all`), as a table or JSON.
pub fn write_report<W: Write>(
    events_path: &Path,
    all: bool,
    as_json: bool,
    out: &mut W,
) -> Result<()> {
    let mut events: Vec<Event> = load_events(events_path)?
        .unwrap_or_default()
        .into_iter()
        .filter(|e| all || e.kind == EventKind::Detection)
        .collect();
    sort_newest_first(&mut events);
    if as_json {
        serde_json::to_writer_pretty(&mut *out, &events).context("cannot write report")?;
        writeln!(out).context("cannot write report")?;
        return Ok(());
    }
    if events.is_empty() {
        writeln!(out, "{NO_EVENTS}").context("cannot write report")
    } else {
        write_table(&events, out)
    }
}

/// Prints canary counts by kind, event counts by class, and the chain status.
pub fn write_status<W: Write>(manifest_path: &Path, as_json: bool, out: &mut W) -> Result<()> {
    let manifest = Manifest::load(manifest_path)?;
    let events_path = events_path_for(manifest_path);
    let events = load_events(&events_path)?.unwrap_or_default();
    let count = |f: &dyn Fn(&Event) -> bool| events.iter().filter(|e| f(e)).count();
    let leaks = count(&|e| {
        e.kind == EventKind::Detection && e.classification != Some(Classification::Exposure)
    });
    let exposures = count(&|e| e.classification == Some(Classification::Exposure));
    let obs = count(&|e| e.kind == EventKind::ObservationError);
    let chain = if !segment_paths(&events_path)?.is_empty() {
        Some(verify_log(&events_path, None)?)
    } else {
        None
    };
    let mut kinds: Vec<(String, usize)> = Vec::new();
    for entry in &manifest.canaries {
        let k = entry.kind().to_string();
        match kinds.iter_mut().find(|(name, _)| *name == k) {
            Some((_, n)) => *n += 1,
            None => kinds.push((k, 1)),
        }
    }
    let chain_text = match &chain {
        None => "no events log".to_string(),
        Some(VerifyReport {
            failure: None,
            records,
            ..
        }) => format!("intact ({records} records)"),
        Some(VerifyReport {
            failure: Some(f), ..
        }) => format!("BROKEN: {f}"),
    };
    if as_json {
        let doc = json!({
            "manifest": manifest_path.display().to_string(),
            "canaries": manifest.canaries.len(),
            "canaries_by_kind": kinds.iter().map(|(k, n)| (k.clone(), json!(n))).collect::<serde_json::Map<_, _>>(),
            "events_log": events_path.display().to_string(),
            "leaks": leaks,
            "exposures": exposures,
            "observation_errors": obs,
            "chain": chain,
        });
        serde_json::to_writer_pretty(&mut *out, &doc).context("cannot write status")?;
        writeln!(out).context("cannot write status")?;
        return Ok(());
    }
    let by_kind: Vec<String> = kinds.iter().map(|(k, n)| format!("{k} {n}")).collect();
    writeln!(
        out,
        "canaries: {} ({}) [{}]\nevents:   {} leaks, {} exposures, {} observation errors ({})\nchain:    {}",
        manifest.canaries.len(),
        by_kind.join(", "),
        manifest_path.display(),
        leaks,
        exposures,
        obs,
        events_path.display(),
        chain_text
    )
    .context("cannot write status")
}

/// Prints the result of verifying the events log.
///
/// `checkpoints` is `(checkpoints read, signatures verified)` when a checkpoint file was used.
pub fn write_verify<W: Write>(
    report: &VerifyReport,
    path: &Path,
    checkpoints: Option<(usize, usize)>,
    as_json: bool,
    out: &mut W,
) -> Result<()> {
    if as_json {
        let mut doc = serde_json::to_value(report).context("cannot encode result")?;
        if let Some((read, signed)) = checkpoints {
            doc["checkpoints"] = json!({ "read": read, "signature_verified": signed });
        }
        serde_json::to_writer_pretty(&mut *out, &doc).context("cannot write result")?;
        writeln!(out).context("cannot write result")?;
        return Ok(());
    }
    let head = report.head.as_deref().unwrap_or("(empty chain)");
    let files = report.files.len();
    match &report.failure {
        None => {
            writeln!(
                out,
                "OK: {} records in {} ({} file{}), hash chain intact.\nhead: record {} {head}",
                report.records,
                path.display(),
                files,
                if files == 1 { "" } else { "s" },
                report.head_seq
            )?;
            match checkpoints {
                Some((read, signed)) => writeln!(
                    out,
                    "checkpoints: {read} matched ({signed} with a verified signature). Records after the last checkpoint are covered by the hash chain only.",
                ),
                None => writeln!(
                    out,
                    "No trusted reference was checked: truncation or a rewrite of the whole chain is not detectable without one. Record the head with `canary checkpoint` (or keep the hash above) somewhere the monitored host cannot write.",
                ),
            }
        }
        Some(failure) => writeln!(
            out,
            "FAIL: {}: {failure}\n{} records verified before the failure; last good record {} {head}",
            report.failed_file.as_deref().unwrap_or(&path.display().to_string()),
            report.records,
            report.head_seq
        ),
    }
    .context("cannot write result")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::Direction;

    fn event(ts: &str, id: &str) -> Event {
        let mut e = Event::new(EventKind::Detection, Direction::Unknown, 1);
        e.ts_utc = ts.to_string();
        e.canary_id = Some(id.to_string());
        e
    }

    #[test]
    fn sorts_newest_first_with_ties_by_record_order() {
        let mut events = vec![
            event("2026-01-01T10:00:00Z", "a"),
            event("2026-03-01T10:00:00Z", "b"),
            event("2026-02-01T10:00:00Z", "c"),
            event("2026-03-01T10:00:00Z", "d"),
        ];
        sort_newest_first(&mut events);
        let ids: Vec<&str> = events
            .iter()
            .filter_map(|e| e.canary_id.as_deref())
            .collect();
        assert_eq!(ids, ["d", "b", "c", "a"]);
    }

    #[test]
    fn missing_file_reports_no_events() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut out = Vec::new();
        write_report(&dir.path().join("events.jsonl"), false, false, &mut out).expect("report");
        assert_eq!(String::from_utf8(out).expect("utf8").trim(), NO_EVENTS);
    }

    #[test]
    fn bad_and_oversized_lines_are_skipped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("events.jsonl");
        let good = serde_json::to_string(&event("2026-01-01T10:00:00Z", "a")).expect("json");
        let huge = "x".repeat(MAX_RECORD_BYTES + 10);
        std::fs::write(&path, format!("garbage\n{huge}\n{good}\n\n")).expect("write");
        let events = load_events(&path).expect("load").expect("some");
        assert_eq!(events.len(), 1);
    }
}
