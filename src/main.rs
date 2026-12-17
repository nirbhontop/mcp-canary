//! `canary` command-line interface: argument parsing and wiring only.

use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use mcp_canary::manifest::{default_events_path, default_manifest_path, events_path_for};
use mcp_canary::scan::open_input;
use mcp_canary::{init_project, run_scan, write_report, write_status, Direction, Manifest};

#[derive(Parser)]
#[command(
    name = "canary",
    version,
    about = "Canary tokens for AI agents. Find out when a prompt injection tries to leak your secrets.",
    after_help = "Example:\n  canary init && canary scan --log traffic.jsonl --direction outbound && canary report"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Plant fake canary secrets: writes .canary/manifest.json, .env.canary and mcp-canary-decoy.json.
    #[command(after_help = "Example:\n  canary init --dir ./my-agent --count 5")]
    Init {
        /// Directory to create the files in.
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Number of canaries to plant (1 to 50).
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u8).range(1..=50))]
        count: u8,
        /// Replace an existing manifest and decoys with new canaries.
        #[arg(long)]
        force: bool,
    },
    /// Scan JSON-RPC lines from stdin or a log file for canary values. Exit code 2 means a canary was seen.
    #[command(
        after_help = "Example:\n  canary scan --log traffic.jsonl --direction outbound\n  cat traffic.jsonl | canary scan"
    )]
    Scan {
        /// Manifest to load (default: ./.canary/manifest.json). Events go to events.jsonl next to it.
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Read this file instead of stdin.
        #[arg(long)]
        log: Option<PathBuf>,
        /// Label for messages that carry a JSON-RPC "method" (others are "unknown").
        #[arg(long, value_enum)]
        direction: Option<DirectionArg>,
    },
    /// Print recorded canary events as a table, newest first.
    #[command(after_help = "Example:\n  canary report --events .canary/events.jsonl")]
    Report {
        /// Events log to read (default: ./.canary/events.jsonl).
        #[arg(long)]
        events: Option<PathBuf>,
    },
    /// Print the number of canaries and recorded events.
    #[command(after_help = "Example:\n  canary status --manifest .canary/manifest.json")]
    Status {
        /// Manifest to load (default: ./.canary/manifest.json).
        #[arg(long)]
        manifest: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum DirectionArg {
    Outbound,
    Inbound,
}

impl From<DirectionArg> for Direction {
    fn from(arg: DirectionArg) -> Self {
        match arg {
            DirectionArg::Outbound => Direction::Outbound,
            DirectionArg::Inbound => Direction::Inbound,
        }
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            // Usage errors exit 1 so that exit code 2 always means "canary seen".
            return if err.use_stderr() {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            };
        }
    };
    match run(cli.command) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}

fn run(command: Command) -> Result<ExitCode> {
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    match command {
        Command::Init { dir, count, force } => {
            let report = init_project(&dir, usize::from(count), force)?;
            write!(out, "{}", report.summary())?;
        }
        Command::Scan {
            manifest,
            log,
            direction,
        } => {
            let manifest_path = manifest.unwrap_or_else(default_manifest_path);
            let manifest = Manifest::load(&manifest_path)?;
            let input = open_input(log.as_deref())?;
            let events_path = events_path_for(&manifest_path);
            let label = direction.map(Direction::from);
            let summary = run_scan(input, &manifest.canaries, label, &events_path, &mut out)?;
            eprintln!("{}", summary.message(&events_path));
            if summary.events > 0 {
                return Ok(ExitCode::from(2));
            }
        }
        Command::Report { events } => {
            write_report(&events.unwrap_or_else(default_events_path), &mut out)?;
        }
        Command::Status { manifest } => {
            write_status(&manifest.unwrap_or_else(default_manifest_path), &mut out)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}
