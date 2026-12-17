//! mcp-canary: plant fake canary secrets for an AI agent and detect when they
//! leak through MCP (Model Context Protocol) JSON-RPC traffic.
//!
//! Detection is exact, case-sensitive substring matching only.

#![forbid(unsafe_code)]

pub mod canary;
pub mod decoy;
pub mod events;
pub mod manifest;
pub mod report;
pub mod scan;

pub use canary::{generate_id, generate_value};
pub use decoy::{init_project, InitReport};
pub use events::{append_jsonl, Direction, Event};
pub use manifest::{CanaryEntry, Manifest};
pub use report::{write_report, write_status};
pub use scan::{find_matches, mask_excerpt, run_scan, Match, ScanSummary};
