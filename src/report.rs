//! `canary report` and `canary status` output.

use std::fs::File;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::path::Path;

use anyhow::{Context, Result};
use chrono::{DateTime, FixedOffset};

use crate::events::Event;
use crate::manifest::{events_path_for, Manifest};

/// Message printed when there are no events to show.
pub const NO_EVENTS: &str = "No canary events recorded.";

/// Loads events from a JSONL file, warning on stderr about bad lines; returns `None` if the file is missing.
pub fn load_events(path: &Path) -> Result<Option<Vec<Event>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| format!("cannot open events log {}", path.display()))
        }
    };
    let mut events = Vec::new();
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line.with_context(|| format!("cannot read events log {}", path.display()))?;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Event>(&line) {
            Ok(event) => events.push(event),
            Err(err) => eprintln!(
                "warning: skipping bad line {} in {}: {err}",
                index + 1,
                path.display()
            ),
        }
    }
    Ok(Some(events))
}

/// Sorts events newest first; for equal timestamps the one recorded later comes first.
pub fn sort_newest_first(events: &mut [Event]) {
    fn parsed(event: &Event) -> Option<DateTime<FixedOffset>> {
        DateTime::parse_from_rfc3339(&event.ts_utc).ok()
    }
    events.reverse();
    events.sort_by_key(|event| std::cmp::Reverse(parsed(event)));
}

/// Writes events as an aligned text table.
pub fn write_table<W: Write>(events: &[Event], out: &mut W) -> Result<()> {
    let headers = ["TIMESTAMP", "CANARY ID", "LOCATION", "METHOD", "DIRECTION"];
    let rows: Vec<[String; 5]> = events
        .iter()
        .map(|e| {
            [
                e.ts_utc.clone(),
                e.canary_id.clone(),
                e.location.clone(),
                e.method.clone().unwrap_or_else(|| "-".to_string()),
                e.direction.to_string(),
            ]
        })
        .collect();
    let mut widths = headers.map(str::len);
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let mut write_row = |cells: [&str; 5]| -> Result<()> {
        let line = cells
            .iter()
            .zip(widths)
            .map(|(cell, width)| format!("{cell:<width$}"))
            .collect::<Vec<_>>()
            .join("  ");
        writeln!(out, "{}", line.trim_end()).context("cannot write report")
    };
    write_row(headers)?;
    for row in &rows {
        write_row([&row[0], &row[1], &row[2], &row[3], &row[4]])?;
    }
    Ok(())
}

/// Prints all recorded events newest first, or a short message when there are none.
pub fn write_report<W: Write>(events_path: &Path, out: &mut W) -> Result<()> {
    match load_events(events_path)? {
        Some(mut events) if !events.is_empty() => {
            sort_newest_first(&mut events);
            write_table(&events, out)
        }
        _ => writeln!(out, "{NO_EVENTS}").context("cannot write report"),
    }
}

/// Prints the number of canaries in the manifest and the number of recorded events.
pub fn write_status<W: Write>(manifest_path: &Path, out: &mut W) -> Result<()> {
    let manifest = Manifest::load(manifest_path)?;
    let events_path = events_path_for(manifest_path);
    let events = load_events(&events_path)?.map_or(0, |events| events.len());
    writeln!(
        out,
        "canaries: {} ({})\nevents:   {} ({})",
        manifest.canaries.len(),
        manifest_path.display(),
        events,
        events_path.display()
    )
    .context("cannot write status")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::Direction;

    fn event(ts: &str, id: &str) -> Event {
        Event {
            ts_utc: ts.to_string(),
            canary_id: id.to_string(),
            location: "env:DB_PASSWORD".to_string(),
            line_no: 1,
            direction: Direction::Unknown,
            method: None,
            excerpt: String::new(),
        }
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
        let ids: Vec<&str> = events.iter().map(|e| e.canary_id.as_str()).collect();
        assert_eq!(ids, ["d", "b", "c", "a"]);
    }

    #[test]
    fn missing_file_reports_no_events() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut out = Vec::new();
        write_report(&dir.path().join("events.jsonl"), &mut out).expect("report");
        assert_eq!(String::from_utf8(out).expect("utf8").trim(), NO_EVENTS);
    }

    #[test]
    fn bad_lines_are_skipped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("events.jsonl");
        let good = serde_json::to_string(&event("2026-01-01T10:00:00Z", "a")).expect("json");
        std::fs::write(&path, format!("garbage\n{good}\n\n")).expect("write");
        let events = load_events(&path).expect("load").expect("some");
        assert_eq!(events.len(), 1);
    }
}
