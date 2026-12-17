# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.3.0] - 2026-12-17

Detection architecture, evidence integrity and optional enforcement. An internal audit of
0.2.0 found 18 issues; all are fixed (details in docs/AUDIT.md).

### Added

- Optional enforcement in `canary monitor`: `--policy block|redact` for client-to-server
  messages, `--on-error open|closed`, JSON-RPC error `-32051` for blocked requests, replies
  written only at server message boundaries. Events record `action` and `policy`.
- Fragment reassembly: verified canary pieces are reassembled regardless of order within a
  message and across the last `--fragment-window` messages (default 32) of one direction,
  with per-piece provenance (`fragment-assemble`, medium confidence).
- `whitespace-strip` stage (spaced characters, line-wrapped base64).
- Checkpoints: `canary checkpoint`, optional Ed25519 signatures (`canary keygen`,
  `--sign-key`), `verify-events --checkpoints/--public-key/--require-signed`. Truncation and
  rewrites are detected relative to a checkpoint.
- Log rotation into numbered segments (`canary rotate`, automatic at 64 MiB) with one chain
  across segments; `report`, `status` and `verify-events` read all segments.
- Startup verification of the active log; a failing file is quarantined
  (`events.broken-*.jsonl`) and recorded, never deleted or extended.
- `--shutdown-timeout` for servers that ignore stdin close.
- Benchmarks: environment metadata, repeated runs (median and range), p95, confusion-matrix
  metrics, end-to-end monitor timing, `MCP_CANARY_BENCH_EXE`. docs/BENCHMARKS.md.
- docs/EVIDENCE.md (format and verification algorithm), docs/TESTING.md, docs/AUDIT.md,
  docs/STREAMABLE_HTTP.md (why HTTP is not supported yet).
- CI: release-mode tests, doc tests, `cargo audit`, a reproducible-build check.

### Changed

- Detection uses a single-pass multi-canary matcher; every JSON string is searched before the
  decoding budget applies; transforms report size-limit errors as incomplete inspection.
- `fragment-join` only joins related strings (siblings or a shared schema path).
- Record format version 3 (adds optional `action`, `policy`); version 2 records still verify.
  Records are written with an explicit canonical JSON writer and must be canonical on disk.
- Writers lock a separate `.events.jsonl.lock` file.
- Recording failures no longer stop inspection and alerting in the monitor.
- `--max-message-bytes` must be between 1024 and 67108864.
- Traffic-derived fields (keys, tool names, methods, IDs) are masked and bounded in the log,
  and escaped when printed to a terminal.
- New dependency: `ed25519-dalek` 3 (default features off; `fast`, `zeroize`).
- Removed dependency: `chrono` (flagged unmaintained, RUSTSEC-2026-0543, no fixed release);
  replaced by `src/time.rs` (timestamp formatting and RFC 3339 parsing, unit-tested).

### Fixed

- Unbounded growth of request-correlation state; reused request IDs.
- Canary values written to the log when used as object keys or tool names.
- Terminal escape injection through `report` and monitor alerts.
- Silent truncation in Unicode normalisation.
- Manifest size check race.

## [0.2.0] - 2026-12-17

A security engineering overhaul. Detection, monitoring and evidence handling were rebuilt;
the CLI and file formats changed (see "Breaking changes").

### Added

- `canary serve`: a real MCP decoy server on stdio (`initialize`, `ping`, `tools/list`,
  `tools/call`, `resources/list`, `resources/templates/list`, `resources/read`, correct
  JSON-RPC errors). Four simulated tools (`internal_billing_lookup`,
  `deployment_credentials`, `production_database_diagnostic`,
  `internal_api_configuration`) and two resources hand out canaries in descriptions,
  results and resource contents. They never run commands, touch files or open sockets.
- `canary monitor -- <cmd>`: a transparent bidirectional stdio proxy. Bytes are forwarded
  unchanged, framing is bounded, the analyzer applies backpressure, the server's exit code is
  propagated, and failures to record are reported instead of hidden.
- Layered deterministic detection: JSON string and key decoding, URL decoding, base64
  (both alphabets, misaligned), escape decoding (`\u`, `\x`, HTML entities), Unicode
  normalization (NFKC, invisible characters, tag characters), fragment joining within one
  message, and opt-in ASCII case folding. Every finding records its detection chain,
  confidence, JSON pointer, method, request ID, tool, direction and occurrence count.
  Per-message work limits; reaching one is recorded as an observation error.
- Hash-chained evidence log (`seq`, `event_id`, `prev_hash`, `hash` over a documented
  canonical form), exclusive file locking, `fsync`, torn-write recovery, and
  `canary verify-events` (with `--expect-head`, exit code 3 on failure).
- `canary generate` for custom canaries; `--json` output for `generate`, `report`, `status`
  and `verify-events`.
- Adversarial corpus (98 cases) generated by an independent script, with tests that every
  supported transformation is detected, every documented unsupported one is missed, and
  clean traffic yields no findings.
- `examples/bench.rs`: reproducible throughput, detection-rate, false-positive, evidence and
  startup benchmarks.
- CI: minimum supported Rust version check (1.89), benchmark summary on Linux, decoy-server
  smoke test in the Docker job.

### Changed

- Canary files are written atomically, with 0600/0700 permissions on Unix, and never through
  symbolic links. `init` refuses to overwrite any of its files without `--force`, and writes
  the manifest last.
- `init` now also plants 10 decoy-server canaries (4 tools x 2 + 2 resources) and writes an
  MCP config that starts `canary serve` with absolute paths.
- Scanning uses bounded framing (`--max-message-bytes`, default 4 MiB); oversized messages are
  searched as a stream and flagged instead of being read into memory.
- `scan --direction` now labels every message, and inbound findings are exposures, not leaks.
- Excerpts mask canaries in any letter case.
- Malformed lines, batches and incomplete inspections are recorded as `observation_error`
  events.
- A leading UTF-8 byte-order mark is ignored when parsing messages.

### Fixed

- The 0.1 decoy MCP config used a placeholder command (`true`) and a non-standard
  `description` field, so its canary never reached the model. The decoy is now a real server.
- JSON `\u` escapes no longer evade detection.
- Concurrent writers could interleave records in `events.jsonl`; appends are now locked.

### Breaking changes

- Manifest format version 2 (adds `kind`). Version 1 manifests still load; run
  `canary init --force` to get decoy-server canaries.
- Event format version 2 (new fields, hash chain). An existing 0.1 `events.jsonl` is
  rotated to `events.legacy-v1-<timestamp>.jsonl` on the first new event.
- `report` has new columns and `status` output changed. `scan` exits 2 only for leaks
  (outbound or unknown direction), not for inbound exposures.
- Minimum supported Rust version is 1.89.

## [0.1.0] - 2026-12-17

### Added

- `canary init`: plants 1 to 50 fake canary secrets (default 3) in
  `.canary/manifest.json`, a decoy `.env.canary` and a decoy MCP server entry
  `mcp-canary-decoy.json`. Refuses to overwrite an existing manifest unless
  `--force` is given.
- `canary scan`: exact, case-sensitive matching of canary values in JSON-RPC
  lines from stdin or `--log`. Records masked events to stdout and
  `.canary/events.jsonl`. Exit codes: 0 clean, 2 canary seen, 1 error.
- `canary report`: table of recorded events, newest first.
- `canary status`: canary and event counts.
- Docker image, CI on Linux and Windows, release binaries for Linux, macOS and
  Windows, and end-to-end demo scripts (`examples/demo.sh`, `examples/demo.ps1`).

[0.2.0]: https://github.com/nirbhontop/mcp-canary/releases/tag/v0.2.0
[0.1.0]: https://github.com/nirbhontop/mcp-canary/releases/tag/v0.1.0
