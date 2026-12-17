//! Exact-match canary detection, excerpt masking and the scan loop.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::Value;

use crate::canary::{VALUE_HEX_LEN, VALUE_PREFIX};
use crate::events::{append_jsonl, now_utc, Direction, Event};
use crate::manifest::CanaryEntry;

/// Maximum length of an event excerpt, in characters.
pub const MAX_EXCERPT_CHARS: usize = 80;
/// Text that replaces every canary value in excerpts.
pub const MASKED_VALUE: &str = "CANARY-****";
const ELLIPSIS: &str = "...";

/// A canary found in one line of input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    /// ID of the canary.
    pub canary_id: String,
    /// Where the canary was planted.
    pub location: String,
    /// The canary value that was found.
    pub value: String,
    /// Byte offset of the first occurrence in the line.
    pub offset: usize,
}

/// Totals for a finished scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScanSummary {
    /// Number of input lines read.
    pub lines: u64,
    /// Number of events recorded.
    pub events: u64,
}

impl ScanSummary {
    /// Returns the one-line summary that `canary scan` prints on stderr.
    pub fn message(&self, events_path: &Path) -> String {
        format!(
            "scanned {} lines; canary events: {} (log: {})",
            self.lines,
            self.events,
            events_path.display()
        )
    }
}

/// Opens the scan input: the given log file, or stdin when no file is given.
pub fn open_input(log: Option<&Path>) -> Result<Box<dyn BufRead>> {
    match log {
        Some(path) => {
            let file =
                File::open(path).with_context(|| format!("cannot open log {}", path.display()))?;
            Ok(Box::new(BufReader::new(file)))
        }
        None => Ok(Box::new(io::stdin().lock())),
    }
}

/// Returns one match per canary whose value appears in `line` (exact, case-sensitive).
pub fn find_matches(line: &str, entries: &[CanaryEntry]) -> Vec<Match> {
    entries
        .iter()
        .filter_map(|entry| {
            line.find(&entry.value).map(|offset| Match {
                canary_id: entry.id.clone(),
                location: entry.location.clone(),
                value: entry.value.clone(),
                offset,
            })
        })
        .collect()
}

/// Replaces every `CANARY-` + 32 uppercase hex token in `text` with `CANARY-****`.
pub fn mask_canaries(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(VALUE_PREFIX) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + VALUE_PREFIX.len()..];
        let is_value = after.len() >= VALUE_HEX_LEN
            && after.as_bytes()[..VALUE_HEX_LEN]
                .iter()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(b));
        if is_value {
            out.push_str(MASKED_VALUE);
            rest = &after[VALUE_HEX_LEN..];
        } else {
            out.push_str(VALUE_PREFIX);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Builds an excerpt of at most 80 characters centred on `value`, with every canary value masked.
pub fn mask_excerpt(line: &str, value: &str) -> String {
    let found = if value.is_empty() {
        None
    } else {
        line.find(value)
    };
    match found {
        Some(pos) => {
            let before = mask_canaries(&line[..pos]);
            let after = mask_canaries(&line[pos + value.len()..]);
            let focus = before.chars().count();
            let masked = format!("{before}{MASKED_VALUE}{after}");
            window(&masked, focus, MASKED_VALUE.len())
        }
        None => window(&mask_canaries(line), 0, 0),
    }
}

/// Cuts `text` to at most [`MAX_EXCERPT_CHARS`] characters around `focus`, marking cuts with `...`.
fn window(text: &str, focus: usize, focus_len: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= MAX_EXCERPT_CHARS {
        return text.to_string();
    }
    let budget = MAX_EXCERPT_CHARS - 2 * ELLIPSIS.len();
    let start = focus
        .saturating_sub(budget.saturating_sub(focus_len) / 2)
        .min(chars.len() - budget);
    let end = start + budget;
    let mut out = String::with_capacity(MAX_EXCERPT_CHARS);
    if start > 0 {
        out.push_str(ELLIPSIS);
    }
    out.extend(&chars[start..end]);
    if end < chars.len() {
        out.push_str(ELLIPSIS);
    }
    out
}

/// Reads `input` line by line, records an event for every canary seen, and prints each event as JSON to `out`.
pub fn run_scan<R: BufRead, W: Write>(
    mut input: R,
    entries: &[CanaryEntry],
    label: Option<Direction>,
    events_path: &Path,
    out: &mut W,
) -> Result<ScanSummary> {
    let mut summary = ScanSummary::default();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let read = input
            .read_until(b'\n', &mut buf)
            .context("cannot read input")?;
        if read == 0 {
            break;
        }
        summary.lines += 1;
        let text = String::from_utf8_lossy(&buf);
        let line = text.trim_end_matches(['\n', '\r']);
        let matches = find_matches(line, entries);
        if matches.is_empty() {
            continue;
        }

        let parsed: Option<Value> = serde_json::from_str(line).ok();
        let method_field = parsed.as_ref().and_then(|v| v.get("method"));
        let method = method_field.and_then(Value::as_str).map(str::to_owned);
        let direction = match (method_field, label) {
            (Some(_), Some(label)) => label,
            _ => Direction::Unknown,
        };

        for m in matches {
            let event = Event {
                ts_utc: now_utc(),
                canary_id: m.canary_id,
                location: m.location,
                line_no: summary.lines,
                direction,
                method: method.clone(),
                excerpt: mask_excerpt(line, &m.value),
            };
            append_jsonl(events_path, &event)?;
            serde_json::to_writer(&mut *out, &event).context("cannot write event")?;
            writeln!(out).context("cannot write event")?;
            summary.events += 1;
        }
        out.flush().context("cannot flush output")?;
    }
    out.flush().context("cannot flush output")?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::generate_entries;

    fn entries() -> Vec<CanaryEntry> {
        generate_entries(&[
            "env:DB_PASSWORD".to_string(),
            "mcp:tool-description".to_string(),
        ])
    }

    #[test]
    fn clean_line_has_no_matches() {
        let line = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        assert!(find_matches(line, &entries()).is_empty());
    }

    #[test]
    fn one_canary_gives_one_match_with_right_id() {
        let entries = entries();
        let line = format!("password is {}", entries[1].value);
        let matches = find_matches(&line, &entries);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].canary_id, entries[1].id);
        assert_eq!(matches[0].location, "mcp:tool-description");
    }

    #[test]
    fn canary_inside_json_string_is_found() {
        let entries = entries();
        let line = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "send_email", "arguments": {"body": format!("key={}", entries[0].value)}}
        })
        .to_string();
        let matches = find_matches(&line, &entries);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].canary_id, entries[0].id);
    }

    #[test]
    fn matching_is_case_sensitive() {
        let entries = entries();
        let line = entries[0].value.to_lowercase();
        assert!(find_matches(&line, &entries).is_empty());
    }

    /// Known limit: each line is scanned on its own, so a split canary is missed.
    #[test]
    fn canary_split_across_lines_is_not_found() {
        let entries = entries();
        let (head, tail) = entries[0].value.split_at(20);
        assert!(find_matches(head, &entries).is_empty());
        assert!(find_matches(tail, &entries).is_empty());
    }

    #[test]
    fn excerpt_never_contains_full_value() {
        let entries = entries();
        let line = format!("{} and {} together", entries[0].value, entries[1].value);
        for entry in &entries {
            let excerpt = mask_excerpt(&line, &entry.value);
            for other in &entries {
                assert!(!excerpt.contains(&other.value), "{excerpt}");
            }
            assert!(excerpt.contains(MASKED_VALUE));
        }
    }

    #[test]
    fn excerpt_is_at_most_80_chars() {
        let entries = entries();
        let padding = "x".repeat(300);
        for line in [
            format!("{padding}{}{padding}", entries[0].value),
            format!("{}{padding}", entries[0].value),
            format!("{padding}{}", entries[0].value),
            format!("ü{padding}é{}ß{padding}", entries[0].value),
        ] {
            let excerpt = mask_excerpt(&line, &entries[0].value);
            assert!(excerpt.chars().count() <= MAX_EXCERPT_CHARS, "{excerpt}");
            assert!(excerpt.contains(MASKED_VALUE), "{excerpt}");
            assert!(!excerpt.contains(&entries[0].value));
        }
    }

    #[test]
    fn short_excerpt_is_whole_masked_line() {
        let entries = entries();
        let line = format!("token: {}", entries[0].value);
        assert_eq!(mask_excerpt(&line, &entries[0].value), "token: CANARY-****");
    }

    #[test]
    fn scan_labels_direction_only_for_messages_with_method() {
        let dir = tempfile::tempdir().expect("tempdir");
        let events_path = dir.path().join("events.jsonl");
        let entries = entries();
        let input = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"x\":\"{}\"}}}}\n\
             {{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"{}\"}}\n\
             not json at all {}\n",
            entries[0].value, entries[1].value, entries[0].value
        );
        let mut out = Vec::new();
        let summary = run_scan(
            input.as_bytes(),
            &entries,
            Some(Direction::Outbound),
            &events_path,
            &mut out,
        )
        .expect("scan");
        assert_eq!(
            summary,
            ScanSummary {
                lines: 3,
                events: 3
            }
        );
        let events: Vec<Event> = String::from_utf8(out)
            .expect("utf8")
            .lines()
            .map(|l| serde_json::from_str(l).expect("event"))
            .collect();
        assert_eq!(events[0].direction, Direction::Outbound);
        assert_eq!(events[0].method.as_deref(), Some("tools/call"));
        assert_eq!(events[1].direction, Direction::Unknown);
        assert_eq!(events[1].method, None);
        assert_eq!(events[2].line_no, 3);
        assert_eq!(events[2].direction, Direction::Unknown);
    }
}
