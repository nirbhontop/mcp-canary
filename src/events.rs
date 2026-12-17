//! The canary event record and the append-only JSON Lines log.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

/// Direction of the message a canary was seen in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// Sent by the agent towards an MCP server.
    Outbound,
    /// Sent by an MCP server towards the agent.
    Inbound,
    /// Not labelled, or not a JSON-RPC request or notification.
    Unknown,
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

/// One detected canary leak.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Detection time as an RFC 3339 UTC timestamp.
    pub ts_utc: String,
    /// ID of the canary that was seen.
    pub canary_id: String,
    /// Where that canary was planted.
    pub location: String,
    /// 1-based line number in the scanned input.
    pub line_no: u64,
    /// Direction of the message.
    pub direction: Direction,
    /// JSON-RPC method of the message, if any.
    pub method: Option<String>,
    /// Up to 80 characters around the match, with canary values masked.
    pub excerpt: String,
}

/// Returns the current UTC time as an RFC 3339 string with second precision.
pub fn now_utc() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Appends one event as a JSON line, creating the file and its parent directories if needed.
pub fn append_jsonl(path: &Path, event: &Event) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create directory {}", parent.display()))?;
    }
    let mut line = serde_json::to_string(event).context("cannot encode event")?;
    line.push('\n');
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("cannot open events log {}", path.display()))?;
    file.write_all(line.as_bytes())
        .with_context(|| format!("cannot write events log {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(line_no: u64) -> Event {
        Event {
            ts_utc: now_utc(),
            canary_id: "cnry_abcdefghijkl".to_string(),
            location: "env:DB_PASSWORD".to_string(),
            line_no,
            direction: Direction::Outbound,
            method: Some("tools/call".to_string()),
            excerpt: "token CANARY-****".to_string(),
        }
    }

    #[test]
    fn two_appends_give_two_lines() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nested").join("events.jsonl");
        append_jsonl(&path, &event(1)).expect("append 1");
        append_jsonl(&path, &event(2)).expect("append 2");
        let text = fs::read_to_string(&path).expect("read");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let second: Event = serde_json::from_str(lines[1]).expect("parse");
        assert_eq!(second.line_no, 2);
    }

    #[test]
    fn event_serializes_with_lowercase_direction_and_null_method() {
        let mut e = event(3);
        e.direction = Direction::Unknown;
        e.method = None;
        let json = serde_json::to_string(&e).expect("encode");
        assert!(json.contains("\"direction\":\"unknown\""));
        assert!(json.contains("\"method\":null"));
        assert!(now_utc().ends_with('Z'));
    }
}
