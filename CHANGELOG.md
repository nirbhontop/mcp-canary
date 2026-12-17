# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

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

[0.1.0]: https://github.com/nirbhontop/mcp-canary/releases/tag/v0.1.0
