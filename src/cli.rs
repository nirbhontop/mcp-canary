//! Command-line definitions and dispatch.

use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use mcp_canary::detect::{DetectOptions, Detector, Limits};
use mcp_canary::events::{verify_log, Direction, EventLog};
use mcp_canary::manifest::{default_events_path, default_manifest_path, events_path_for, Manifest};
use mcp_canary::report::{write_report, write_status, write_verify};
use mcp_canary::scan::{run_scan, Analyzer};
use mcp_canary::server::{serve, DecoyServer};
use mcp_canary::{generate_custom, init_project, monitor};

/// Exit code: a leak was detected.
const EXIT_LEAK: u8 = 2;
/// Exit code: the events log failed verification.
const EXIT_INTEGRITY: u8 = 3;
const DEFAULT_MAX_MESSAGE: usize = 4 * 1024 * 1024;

#[derive(Parser)]
#[command(
    name = "canary",
    version,
    about = "Canary tokens for AI agents: plant fake secrets, serve them from an MCP decoy server, and detect when they leak.",
    after_help = "Exit codes: 0 ok, 1 error, 2 leak detected (scan), 3 evidence log failed verification.\n\nExample:\n  canary init && canary monitor -- npx -y @modelcontextprotocol/server-everything"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Plant canaries: writes .canary/manifest.json, .env.canary and an MCP client config for the decoy server.
    #[command(after_help = "Example:\n  canary init --dir ./my-agent --count 5")]
    Init {
        /// Directory to create the files in.
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Number of canaries in the decoy env file (1 to 50); decoy-server canaries are added on top.
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u8).range(1..=50))]
        count: u8,
        /// Replace existing canary files (all canaries change).
        #[arg(long)]
        force: bool,
        /// Command written into the MCP config to start the decoy server (default: this binary's absolute path).
        #[arg(long)]
        server_command: Option<String>,
    },
    /// Add custom canaries to the manifest and print them, for planting anywhere you like.
    #[command(after_help = "Example:\n  canary generate --label wiki-page --count 2")]
    Generate {
        /// Manifest to extend (default: ./.canary/manifest.json).
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Number of canaries to add (1 to 50).
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=50))]
        count: u8,
        /// Label stored in the canary's location (custom:<label>).
        #[arg(long, default_value = "custom")]
        label: String,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Run the MCP decoy server on stdio (started by your MCP client, not by hand).
    #[command(
        after_help = "Example (MCP client config):\n  \"command\": \"canary\", \"args\": [\"serve\", \"--manifest\", \"/abs/path/.canary/manifest.json\"]"
    )]
    Serve {
        /// Manifest holding the decoy-server canaries.
        #[arg(long)]
        manifest: Option<PathBuf>,
    },
    /// Scan a log of JSON-RPC messages (one per line) for canaries. Exit code 2 means a leak.
    #[command(
        after_help = "Example:\n  canary scan --log traffic.jsonl --direction outbound\n  cat traffic.jsonl | canary scan --case-insensitive"
    )]
    Scan {
        /// Manifest to load (default: ./.canary/manifest.json).
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Read this file instead of stdin.
        #[arg(long)]
        log: Option<PathBuf>,
        /// Events log (default: events.jsonl next to the manifest).
        #[arg(long)]
        events: Option<PathBuf>,
        /// Direction of the scanned traffic; inbound findings are exposures, not leaks.
        #[arg(long, value_enum)]
        direction: Option<DirectionArg>,
        #[command(flatten)]
        detect: DetectArgs,
    },
    /// Run an MCP server through a transparent stdio proxy that inspects both directions.
    #[command(
        after_help = "Example (MCP client config):\n  \"command\": \"canary\",\n  \"args\": [\"monitor\", \"--manifest\", \"/abs/.canary/manifest.json\", \"--\", \"npx\", \"-y\", \"@modelcontextprotocol/server-filesystem\", \"/tmp\"]"
    )]
    Monitor {
        /// Manifest to load (default: ./.canary/manifest.json).
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Events log (default: events.jsonl next to the manifest).
        #[arg(long)]
        events: Option<PathBuf>,
        #[command(flatten)]
        detect: DetectArgs,
        /// The MCP server command and its arguments, after `--`.
        #[arg(last = true, required = true, num_args = 1..)]
        command: Vec<String>,
    },
    /// Print recorded events as a table (newest first), or as JSON.
    #[command(after_help = "Example:\n  canary report --all --json")]
    Report {
        /// Events log to read (default: ./.canary/events.jsonl).
        #[arg(long)]
        events: Option<PathBuf>,
        /// Include observation errors, not only detections.
        #[arg(long)]
        all: bool,
        /// Print a JSON array instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Print canary counts, event counts and the evidence chain status.
    #[command(after_help = "Example:\n  canary status --json")]
    Status {
        /// Manifest to load (default: ./.canary/manifest.json).
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Verify the hash chain of the events log. Exit code 3 means it was tampered with or damaged.
    #[command(after_help = "Example:\n  canary verify-events --expect-head 3f9c...e1")]
    VerifyEvents {
        /// Events log to verify (default: ./.canary/events.jsonl).
        #[arg(long)]
        events: Option<PathBuf>,
        /// Fail unless the chain ends at this hash (detects truncation and full rewrites).
        #[arg(long)]
        expect_head: Option<String>,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
}

#[derive(clap::Args)]
pub struct DetectArgs {
    /// Also match canaries regardless of ASCII letter case (medium confidence).
    #[arg(long)]
    case_insensitive: bool,
    /// Only match the raw bytes exactly (disables decoding layers).
    #[arg(long)]
    exact_only: bool,
    /// Also record canaries seen in server-to-client traffic (exposures).
    #[arg(long)]
    record_exposures: bool,
    /// Largest message fully inspected; longer ones get streaming exact matching only.
    #[arg(long, default_value_t = DEFAULT_MAX_MESSAGE)]
    max_message_bytes: usize,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum DirectionArg {
    Outbound,
    Inbound,
}

impl DetectArgs {
    fn analyzer(&self, manifest: Manifest, events: PathBuf, source: String) -> Result<Analyzer> {
        let options = DetectOptions {
            case_insensitive: self.case_insensitive,
            exact_only: self.exact_only,
            limits: Limits {
                max_inspect_bytes: self.max_message_bytes,
                ..Limits::default()
            },
        };
        let detector = Detector::new(&manifest.canaries, options);
        let log = EventLog::open(&events)?;
        Ok(Analyzer::new(
            manifest.canaries,
            detector,
            log,
            source,
            self.record_exposures,
        ))
    }
}

fn load(manifest: Option<PathBuf>) -> Result<(PathBuf, Manifest)> {
    let path = manifest.unwrap_or_else(default_manifest_path);
    let manifest = Manifest::load(&path)?;
    Ok((path, manifest))
}

pub fn run(command: Command) -> Result<ExitCode> {
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    match command {
        Command::Init {
            dir,
            count,
            force,
            server_command,
        } => {
            let report = init_project(&dir, usize::from(count), force, server_command.as_deref())?;
            write!(out, "{}", report.summary())?;
        }
        Command::Generate {
            manifest,
            count,
            label,
            json,
        } => {
            let path = manifest.unwrap_or_else(default_manifest_path);
            let added = generate_custom(&path, usize::from(count), &label)?;
            if json {
                serde_json::to_writer_pretty(&mut out, &added)?;
                writeln!(out)?;
            } else {
                for e in &added {
                    writeln!(out, "{}  {}  {}", e.id, e.location, e.value)?;
                }
                eprintln!(
                    "added {} canaries to {}; plant the values, then monitor or scan as usual",
                    added.len(),
                    path.display()
                );
            }
        }
        Command::Serve { manifest } => {
            drop(out);
            let (path, manifest) = load(manifest)?;
            let server = DecoyServer::from_manifest(&manifest)?;
            eprintln!(
                "canary serve: decoy MCP server ready on stdio (manifest {})",
                path.display()
            );
            let stdin = io::stdin();
            let mut stdout = io::stdout().lock();
            serve(&server, stdin.lock(), &mut stdout)?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::Scan {
            manifest,
            log,
            events,
            direction,
            detect,
        } => {
            let (path, manifest) = load(manifest)?;
            let events = events.unwrap_or_else(|| events_path_for(&path));
            let source = log.as_ref().map_or_else(
                || "scan:stdin".to_string(),
                |p| format!("scan:{}", p.display()),
            );
            let mut analyzer = detect.analyzer(manifest, events.clone(), source)?;
            let input: Box<dyn Read> = match &log {
                Some(p) => Box::new(
                    File::open(p).with_context(|| format!("cannot open log {}", p.display()))?,
                ),
                None => Box::new(io::stdin().lock()),
            };
            let direction = match direction {
                Some(DirectionArg::Outbound) => Direction::Outbound,
                Some(DirectionArg::Inbound) => Direction::Inbound,
                None => Direction::Unknown,
            };
            let summary = run_scan(
                input,
                &mut analyzer,
                direction,
                detect.max_message_bytes,
                &mut out,
            )?;
            eprintln!("{}", summary.message(&events));
            if summary.leaks > 0 {
                return Ok(ExitCode::from(EXIT_LEAK));
            }
        }
        Command::Monitor {
            manifest,
            events,
            detect,
            command,
        } => {
            drop(out);
            let (path, manifest) = load(manifest)?;
            let events = events.unwrap_or_else(|| events_path_for(&path));
            let (program, args) = command.split_first().context("missing server command")?;
            let analyzer =
                detect.analyzer(manifest, events.clone(), format!("monitor:{program}"))?;
            let outcome = monitor::run_monitor(program, args, analyzer, detect.max_message_bytes)?;
            eprintln!("mcp-canary: {}", outcome.summary.message(&events));
            let code = u8::try_from(outcome.exit_code).unwrap_or(1);
            return Ok(ExitCode::from(code));
        }
        Command::Report { events, all, json } => {
            write_report(
                &events.unwrap_or_else(default_events_path),
                all,
                json,
                &mut out,
            )?;
        }
        Command::Status { manifest, json } => {
            write_status(
                &manifest.unwrap_or_else(default_manifest_path),
                json,
                &mut out,
            )?;
        }
        Command::VerifyEvents {
            events,
            expect_head,
            json,
        } => {
            let path = events.unwrap_or_else(default_events_path);
            let report = verify_log(&path, expect_head.as_deref())?;
            write_verify(&report, &path, json, &mut out)?;
            out.flush()?;
            if report.failure.is_some() {
                return Ok(ExitCode::from(EXIT_INTEGRITY));
            }
        }
    }
    out.flush()?;
    Ok(ExitCode::SUCCESS)
}
