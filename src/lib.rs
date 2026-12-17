//! mcp-canary: canary tokens for AI agents.
//!
//! * [`decoy`] and [`server`]: plant fake secrets and serve them from a real MCP decoy server.
//! * [`detect`]: a layered, deterministic detector (exact, JSON-unescaped, decoded,
//!   Unicode-normalised and fragment-joined views) with hard work limits.
//! * [`monitor`]: a stdio proxy that observes both directions of MCP traffic, and
//!   [`policy`]: optional blocking or redaction of outbound messages that carry canaries.
//! * [`events`]: a hash-chained, append-only, segmented evidence log with verification.
//! * [`checkpoint`]: trusted, optionally Ed25519-signed checkpoints of the chain head.
//!
//! Detection is substring matching over bounded, documented transformations; there is no
//! semantic or paraphrase detection.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod canary;
pub mod checkpoint;
pub mod decoy;
pub mod detect;
pub mod events;
pub mod fsutil;
pub mod jsonrpc;
pub mod manifest;
pub mod monitor;
pub mod policy;
pub mod report;
pub mod scan;
pub mod server;
pub mod text;
pub mod time;

pub use canary::{generate_id, generate_value, CanaryKind};
pub use decoy::{generate_custom, init_project, InitReport};
pub use detect::{DetectOptions, Detector, Finding, Inspection, Limits};
pub use events::{verify_log, Direction, Event, EventLog};
pub use manifest::{CanaryEntry, Manifest};
pub use scan::{run_scan, Analyzer, ScanSummary};
pub use server::DecoyServer;
