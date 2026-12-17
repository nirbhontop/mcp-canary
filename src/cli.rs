//! Command-line definitions and dispatch.

use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use mcp_canary::checkpoint;
use mcp_canary::detect::{DetectOptions, Detector, Limits};
use mcp_canary::events::{segment_paths, verify_chain, Direction, EventLog};
use mcp_canary::manifest::{default_events_path, default_manifest_path, events_path_for, Manifest};
use mcp_canary::policy::{Mode, OnError, Policy};
use mcp_canary::report::{write_report, write_status, write_verify};
use mcp_canary::scan::{run_scan, Analyzer, DEFAULT_FRAGMENT_WINDOW};
use mcp_canary::server::{serve, DecoyServer};
use mcp_canary::{generate_custom, init_project, monitor};

/// Exit code: a leak was detected.
const EXIT_LEAK: u8 = 2;
/// Exit code: the events log failed verification.
const EXIT_INTEGRITY: u8 = 3;
const DEFAULT_MAX_MESSAGE: usize = 4 * 1024 * 1024;
const MIN_MAX_MESSAGE: usize = 1024;
const MAX_MAX_MESSAGE: usize = 64 * 1024 * 1024;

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
        /// What to do with client-to-server messages that contain a canary (opt-in enforcement).
        #[arg(long, value_enum, default_value_t = PolicyArg::Observe)]
        policy: PolicyArg,
        /// When enforcing: forward (open) or block (closed) messages that cannot be fully
        /// inspected or whose evidence cannot be recorded.
        #[arg(long, value_enum, default_value_t = OnErrorArg::Open)]
        on_error: OnErrorArg,
        /// Seconds the server gets to exit after the client closes stdin (1 to 3600).
        #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=3600))]
        shutdown_timeout: u64,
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
        /// Also check the chain against every checkpoint in this file (see `canary checkpoint`).
        #[arg(long)]
        checkpoints: Option<PathBuf>,
        /// Trusted public key (from `canary keygen`) that signed checkpoints must verify against.
        #[arg(long, requires = "checkpoints")]
        public_key: Option<PathBuf>,
        /// Fail if any checkpoint is unsigned (requires --public-key).
        #[arg(long, requires = "public_key")]
        require_signed: bool,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Verify the events log, then record its head in a checkpoint file (optionally signed).
    #[command(
        after_help = "Copy the checkpoint file (or the printed head) somewhere the monitored host cannot write; a checkpoint stored next to the log only helps against accidental damage.

Example:
  canary checkpoint --sign-key ~/keys/canary.key --out /mnt/audit/events.checkpoints.jsonl"
    )]
    Checkpoint {
        /// Events log (default: ./.canary/events.jsonl).
        #[arg(long)]
        events: Option<PathBuf>,
        /// Checkpoint file to append to (default: events.checkpoints.jsonl next to the log).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Private key from `canary keygen` to sign the checkpoint with.
        #[arg(long)]
        sign_key: Option<PathBuf>,
    },
    /// Create an Ed25519 key pair for signing checkpoints (never overwrites existing files).
    #[command(after_help = "Example:
  canary keygen --private-key ~/keys/canary.key")]
    Keygen {
        /// Where to write the private key; the public key is written to the same path plus `.pub`.
        #[arg(long)]
        private_key: PathBuf,
    },
    /// Close the active events file and start a new segment; the chain continues across segments.
    Rotate {
        /// Events log (default: ./.canary/events.jsonl).
        #[arg(long)]
        events: Option<PathBuf>,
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
    /// Messages per direction whose canary pieces are kept for reassembly (0: single messages only; max 4096).
    #[arg(long, default_value_t = DEFAULT_FRAGMENT_WINDOW, value_parser = clap::value_parser!(u64).range(0..=4096))]
    fragment_window: u64,
    /// Largest message fully inspected (1024 to 67108864); longer ones get streaming exact matching only.
    #[arg(long, default_value_t = DEFAULT_MAX_MESSAGE, value_parser = parse_message_limit)]
    max_message_bytes: usize,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum PolicyArg {
    /// Forward everything unchanged; record and alert only.
    Observe,
    /// Do not forward messages containing a canary; answer requests with a JSON-RPC error.
    Block,
    /// Replace literal canary values in JSON strings; block when that is not possible.
    Redact,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum OnErrorArg {
    /// Forward (availability first).
    Open,
    /// Block (containment first).
    Closed,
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
        )
        .with_fragment_window(self.fragment_window))
    }
}

fn parse_message_limit(s: &str) -> Result<usize, String> {
    let n: usize = s
        .parse()
        .map_err(|_| format!("`{s}` is not a byte count"))?;
    if (MIN_MAX_MESSAGE..=MAX_MAX_MESSAGE).contains(&n) {
        Ok(n)
    } else {
        Err(format!(
            "must be between {MIN_MAX_MESSAGE} and {MAX_MAX_MESSAGE} bytes"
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
            policy,
            on_error,
            shutdown_timeout,
            command,
        } => {
            drop(out);
            let (path, manifest) = load(manifest)?;
            let events = events.unwrap_or_else(|| events_path_for(&path));
            let (program, args) = command.split_first().context("missing server command")?;
            let analyzer =
                detect.analyzer(manifest, events.clone(), format!("monitor:{program}"))?;
            let policy = Policy {
                mode: match policy {
                    PolicyArg::Observe => Mode::Observe,
                    PolicyArg::Block => Mode::Block,
                    PolicyArg::Redact => Mode::Redact,
                },
                on_error: match on_error {
                    OnErrorArg::Open => OnError::Open,
                    OnErrorArg::Closed => OnError::Closed,
                },
            };
            if policy.enforcing() {
                eprintln!(
                    "mcp-canary: enforcing policy {} on client-to-server messages",
                    policy.label()
                );
            }
            let config = monitor::MonitorConfig {
                policy,
                max_line: detect.max_message_bytes,
                shutdown_timeout: std::time::Duration::from_secs(shutdown_timeout),
            };
            let outcome = monitor::run_monitor(program, args, analyzer, config)?;
            let stats = &outcome.stats;
            eprintln!("mcp-canary: {}", stats.summary.message(&events));
            if policy.enforcing() {
                eprintln!(
                    "mcp-canary: {} messages blocked, {} redacted",
                    stats.blocked, stats.redacted
                );
            }
            if stats.recording_failures > 0 {
                eprintln!(
                    "mcp-canary: WARNING {} events could not be recorded; the evidence log is incomplete",
                    stats.recording_failures
                );
            }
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
            checkpoints,
            public_key,
            require_signed,
            json,
        } => {
            let path = events.unwrap_or_else(default_events_path);
            let key = public_key
                .as_deref()
                .map(checkpoint::load_verifying_key)
                .transpose()?;
            let mut anchors = Vec::new();
            let mut signed = None;
            if let Some(cp_path) = &checkpoints {
                match checkpoint::read_checkpoints(cp_path, key.as_ref(), require_signed)? {
                    Ok(read) => {
                        signed = Some((read.anchors.len(), read.signed));
                        anchors = read.anchors;
                    }
                    Err(failure) => {
                        writeln!(out, "FAIL: {}: {failure}", cp_path.display())?;
                        out.flush()?;
                        return Ok(ExitCode::from(EXIT_INTEGRITY));
                    }
                }
            }
            let files = segment_paths(&path)?;
            if files.is_empty() {
                anyhow::bail!("cannot open events log {}: no such file", path.display());
            }
            let report = verify_chain(&files, expect_head.as_deref(), &anchors)?;
            write_verify(&report, &path, signed, json, &mut out)?;
            out.flush()?;
            if report.failure.is_some() {
                return Ok(ExitCode::from(EXIT_INTEGRITY));
            }
        }
        Command::Checkpoint {
            events,
            out: cp_out,
            sign_key,
        } => {
            let path = events.unwrap_or_else(default_events_path);
            let cp_path = cp_out.unwrap_or_else(|| checkpoint::default_checkpoint_path(&path));
            let key = sign_key
                .as_deref()
                .map(checkpoint::load_signing_key)
                .transpose()?;
            if let Some(key_path) = &sign_key {
                if same_dir(key_path, &path) {
                    eprintln!(
                        "warning: the signing key is in the same directory as the events log; anyone who can rewrite the log can also read the key, so the signature proves nothing against them"
                    );
                }
            }
            let written = checkpoint::write_checkpoint(&path, &cp_path, key.as_ref())?;
            writeln!(
                out,
                "checkpoint: record {} head {}{}\nwritten to {}",
                written.seq,
                written.head,
                written.key_id.as_deref().map_or_else(
                    || " (unsigned)".to_string(),
                    |id| format!(" signed by key {id}")
                ),
                cp_path.display()
            )?;
        }
        Command::Keygen { private_key } => {
            let (public, id) = checkpoint::keygen(&private_key)?;
            writeln!(
                out,
                "private key: {} (keep it off the monitored host)\npublic key:  {}\nkey id:      {id}",
                private_key.display(),
                public.display()
            )?;
        }
        Command::Rotate { events } => {
            let path = events.unwrap_or_else(default_events_path);
            match EventLog::open(&path)?.rotate()? {
                Some(segment) => {
                    writeln!(out, "rotated {} to {}", path.display(), segment.display())?
                }
                None => writeln!(out, "{} is empty; nothing to rotate", path.display())?,
            }
        }
    }
    out.flush()?;
    Ok(ExitCode::SUCCESS)
}

/// True when both paths are in the same directory (compared after canonicalisation).
fn same_dir(a: &std::path::Path, b: &std::path::Path) -> bool {
    let dir = |p: &std::path::Path| {
        let parent = mcp_canary::fsutil::parent_dir(p);
        std::fs::canonicalize(parent).ok()
    };
    matches!((dir(a), dir(b)), (Some(x), Some(y)) if x == y)
}
