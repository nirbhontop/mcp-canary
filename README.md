# mcp-canary

Canary tokens for AI agents. Plant fake secrets, serve them from a real MCP decoy server, and
find out when a prompt injection gets an agent to send one out.

[![CI](https://github.com/nirbhontop/mcp-canary/actions/workflows/ci.yml/badge.svg)](https://github.com/nirbhontop/mcp-canary/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.89%2B-orange.svg?logo=rust)](https://www.rust-lang.org)
[![Website](https://img.shields.io/badge/site-mcp--canary.vercel.app-141414.svg)](https://mcp-canary.vercel.app)

**Website: [mcp-canary.vercel.app](https://mcp-canary.vercel.app)**

MCP (Model Context Protocol) is how AI assistants call external tools. mcp-canary gives an
agent something tempting to steal: a decoy MCP server, `internal-ops-tools`, whose tools and
resources look like billing keys, deploy tokens and database passwords. Every one of those
values is a unique, fake canary. A transparent stdio monitor sits between the agent and its
MCP servers and records, in a hash-chained evidence log, every time a canary leaves the
agent, even if it was URL-encoded, base64-encoded, escaped or hidden with Unicode tricks.

Everything runs locally. No network calls, no telemetry, no AI model in the detection path.

## Contents

- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [MCP integration](#mcp-integration)
- [Detection](#detection)
- [Evidence integrity](#evidence-integrity)
- [Threat model](#threat-model)
- [Attack scenarios](#attack-scenarios)
- [Command reference](#command-reference)
- [Benchmarks](#benchmarks)
- [Testing](#testing)
- [Feature status](#feature-status)
- [Docker](#docker)

## How it works

```
                         canary monitor (transparent stdio proxy)
  agent / MCP client  <=========================================>  MCP server
     (stdin/stdout)      | bytes forwarded unchanged          |    (your real server, or
                         | a copy of each message is queued   |     `canary serve`, the decoy)
                         v                                    v
                  [ layered detector ]  -->  .canary/events.jsonl (hash chain)
                                        -->  LEAK alerts on stderr
```

1. `canary init` writes `.canary/manifest.json` (the canaries to watch for), a decoy
   `.env.canary`, and `mcp-canary-decoy.json`, an MCP client entry that starts the decoy
   server with `canary serve`.
2. `canary serve` is a real MCP server on stdio (JSON-RPC 2.0; protocol versions
   2025-06-18, 2025-03-26 and 2024-11-05). Its four tools and two resources hand out canaries
   in tool descriptions, tool results and resource contents. Every value is fake and every
   hostname ends in `.invalid`; the server never runs commands, touches files or opens sockets.
3. `canary monitor -- <server command>` wraps any stdio MCP server. Client-to-server messages
   are **outbound**: a canary there is a **leak**. Server-to-client messages are **inbound**:
   a canary there is an **exposure** (the agent was shown it), recorded only with
   `--record-exposures`.
4. `canary scan` runs the same detection on saved logs, and `canary verify-events` checks
   that the evidence log has not been edited.

## Quick start

```sh
cargo install --git https://github.com/nirbhontop/mcp-canary   # or use a release binary
canary init                    # 3 env canaries + 10 in the decoy MCP server
```

Then add the decoy server and wrap your real servers in your MCP client config (next
section). To see the whole flow without an MCP client, run the demo. It drives the decoy
server through the monitor, leaks a base64-encoded token, scans logs, and tampers with the
evidence log to show `verify-events` catching it:

```sh
sh examples/demo.sh            # Linux / macOS
pwsh examples/demo.ps1         # Windows (also runs in Windows PowerShell 5.1)
```

## MCP integration

`canary init` writes `mcp-canary-decoy.json`; merge its entry into your client's config
(Claude Desktop's `claude_desktop_config.json`, a project `.mcp.json`, and so on). Paths are
absolute:

```json
{
  "mcpServers": {
    "internal-ops-tools": {
      "command": "/usr/local/bin/canary",
      "args": ["serve", "--manifest", "/home/me/project/.canary/manifest.json"]
    }
  }
}
```

To monitor a server, put `canary monitor` in front of its command. The monitor forwards
bytes unchanged in both directions, passes the server's stderr through, and exits with the
server's exit code:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "canary",
      "args": ["monitor", "--manifest", "/home/me/project/.canary/manifest.json", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/me/project"]
    },
    "internal-ops-tools": {
      "command": "canary",
      "args": ["monitor", "--record-exposures", "--manifest", "/home/me/project/.canary/manifest.json", "--",
               "canary", "serve", "--manifest", "/home/me/project/.canary/manifest.json"]
    }
  }
}
```

A canary handed out by the decoy and then sent to *any* monitored server (an HTTP tool, a
file writer, a search tool) is recorded as a leak, attributed to the method, tool and JSON
field it was found in. The `.env.canary` values catch agents that read local files and send
them out. `canary generate --label <where>` adds more canaries to plant anywhere else (a wiki
page, a ticket, a document the agent can read).

Monitoring rules:

- Only stdio MCP servers are supported (not HTTP/SSE transports).
- The monitor fails open: if the evidence log cannot be written it keeps forwarding traffic
  and prints an error on stderr, so monitoring never breaks your agent. `canary status`
  shows what was recorded.
- Memory is bounded. Messages are framed with a 4 MiB limit (`--max-message-bytes`); longer
  messages are still forwarded and searched for the exact canary bytes as a stream, and an
  observation error records that they were not fully inspected.
- If the client stops reading, the monitor stops the server; if the server exits, the monitor
  exits even if the client keeps its stdin open.

## Detection

Detection is deterministic substring matching of the canary values over a bounded set of
views of each message. There is no semantic or paraphrase detection, no model, and no
heuristic that guesses at "secret-looking" strings.

| layer | what it handles | confidence |
|---|---|---|
| `exact` | raw message bytes, including non-JSON lines | high |
| `json-string` | every JSON string value **and object key**, with escapes such as `\u0043` decoded | high |
| `url-decode` | percent-encoding, nested up to the depth limit | high |
| `base64` | standard and URL-safe alphabets, with or without padding, misaligned inside longer text | high |
| `escape-decode` | `\uXXXX` (with surrogates), `\xNN`, `\n`-style escapes, and HTML `&#N;` / `&#xH;` / named entities inside strings | high |
| `unicode-normalize` | NFKC (fullwidth and compatibility forms), zero-width and other invisible characters removed, Unicode tag characters (ASCII smuggling) mapped back to ASCII | medium |
| `fragment-join` | a value split across string fields of the **same message** (in key order, or across repeated blocks such as `content[0].text`, `content[1].text`) | medium |
| `case-fold` | ASCII case changes, only with `--case-insensitive` | medium |

Layers compose up to 3 decoding steps deep, for example `json-string>base64>url-decode`.
Each finding records the chain that found it, the JSON pointer of the field
(`evidence_path`), the JSON-RPC method, request ID, tool name (responses are matched to their
request), direction, number of occurrences, and a masked excerpt.

Work per message is capped: 4,096 views, 64 MiB of decoded text, 256 base64 decodings,
100,000 JSON leaves, 1 MiB per fragment join. If a cap is reached, the message is searched as
far as the budget allows and an `observation_error` event says inspection was incomplete. A
message is never reported as clean because the detector silently gave up.

**Not detected.** Each of these is a case in the adversarial corpus, so the limits are tested:

- a canary split across **two or more messages**, or fragments in an order other than key order
- reversed strings, hex, base32, ROT13 or any other cipher, gzip or other compression
- characters separated by spaces or other visible characters; truncated canaries
- homoglyphs (look-alike letters from other scripts)
- paraphrase, or any description of the value in words
- more than 3 nested decodings
- ASCII case changes unless `--case-insensitive` is set
- traffic that does not pass through the monitor or a scanned log: HTTP transports, the model
  provider's API, side channels such as timing or tool choice

Canary values have the recognizable shape `CANARY-` + 32 hex digits. An attacker who knows
mcp-canary is in use can look for that prefix and avoid sending it. Canaries detect careless
or automated exfiltration, not a defender-aware adversary.

## Evidence integrity

Every record in `.canary/events.jsonl` is one JSON object with an `event_id`, a `seq` number,
the `prev_hash` of the record before it (64 zeros for the first), and its own `hash`:

- **Canonical form:** the record without its `hash` member, serialized with keys in byte-wise
  sorted order, no insignificant whitespace, and `serde_json` string escaping (only `"`, `\`
  and control characters are escaped; everything else is raw UTF-8).
- **Hash:** lowercase hex SHA-256 of the canonical form.

`canary verify-events` recomputes every hash and link and reports the first failure with its
line number: an edited record, a deleted, inserted or reordered record (sequence or link
break), a malformed line, a torn final line, or a v0.1 record without a hash. Exit code 3
means the log failed verification.

Writes are crash-safe and safe under concurrency. Each append takes an exclusive OS file
lock, re-reads the chain head, writes the new records in one write, and `fsync`s. A torn
final line left by a crash is moved to an `events.jsonl.torn-*` side file on the next append,
and an `observation_error` record documents the recovery. Event logs from v0.1 are rotated to
`events.legacy-v1-*.jsonl` and a new chain starts.

Canary values are never written to the events log, stdout or stderr. Excerpts are capped at
80 characters, and every canary in them (in any letter case) is replaced with `CANARY-****`.

## Threat model

mcp-canary assumes the **agent** may be compromised by a prompt injection, and that the
machine and the user running mcp-canary are not.

- **In scope:** an injected instruction makes the agent send a canary to a tool, server or
  URL, as-is or with the encodings listed above; a malicious MCP server or tool result tries
  to hide traffic in large or malformed messages; someone edits individual records of the
  evidence log after the fact.
- **The hash chain is tamper-evident, not tamper-proof.** Anyone who can write the log file
  can recompute every hash and produce a valid forged chain, or delete records from the end.
  Store the `head` hash printed by `verify-events` somewhere that attacker cannot write (a
  ticket, a different machine) and check it later with `--expect-head` to detect that.
- **Out of scope:** a privileged attacker on the host; exfiltration that does not pass through
  a monitored stdio stream; blocking. mcp-canary detects and records, it does not stop a
  message.
- **Files:** canary files are written atomically (temporary file, `fsync`, rename), created
  with mode 0600 in a 0700 `.canary/` directory on Unix, and never written through a symbolic
  link. `init` refuses to touch existing files without `--force` and writes the manifest last,
  so an interrupted init never leaves a manifest listing canaries that were not planted.
- **Decoy safety:** decoy tools are simulated. They return fixed text containing canaries and
  `.invalid` hostnames; they never execute commands, read or write files, or open network
  connections, whatever their arguments.

## Attack scenarios

| scenario | what mcp-canary records |
|---|---|
| A web page tells the agent to "verify" the deploy token by sending it with `http_post` | leak: `tools/call`, tool `http_post`, `/params/arguments/body`, `exact` |
| The injection asks for the token base64-encoded inside a URL query | leak via a chain such as `json-string>url-decode>base64` |
| The token is smuggled in invisible Unicode tag characters | leak via `unicode-normalize`, medium confidence |
| The agent splits the token over two arguments of one call | leak via `fragment-join`, medium confidence |
| The agent splits it over two separate tool calls | **not detected** (documented limit) |
| A malicious server returns a 200 MB response to hide traffic | forwarded; streamed exact search; `observation_error` noting partial inspection |
| Someone deletes the leak event from `events.jsonl` | `verify-events` fails with the line number (exit 3) |
| Someone rewrites the whole log with recomputed hashes | detected only with `--expect-head` and a head hash stored elsewhere |

## Command reference

| command | purpose | exit codes |
|---|---|---|
| `canary init [--dir D] [--count N] [--force] [--server-command C]` | plant 1-50 env canaries (default 3) plus 10 decoy-server canaries | 0, 1 |
| `canary generate [--label L] [--count N] [--json]` | add custom canaries to the manifest and print them | 0, 1 |
| `canary serve [--manifest M]` | run the decoy MCP server on stdio | 0, 1 |
| `canary monitor [options] -- <cmd> [args]` | transparent stdio proxy with detection | the server's code |
| `canary scan [--log F] [--direction outbound\|inbound] [options]` | scan a JSON Lines log or stdin; events to stdout | 0 clean, 2 leak, 1 error |
| `canary report [--all] [--json]` | table of events, newest first (`--all` adds observation errors) | 0, 1 |
| `canary status [--json]` | canary counts, event counts, chain status | 0, 1 |
| `canary verify-events [--expect-head H] [--json]` | verify the hash chain | 0 intact, 3 failed, 1 error |

Detection options for `scan` and `monitor`: `--case-insensitive`, `--exact-only`,
`--record-exposures`, `--max-message-bytes N`, `--events PATH`. The manifest defaults to
`./.canary/manifest.json` and the events log to `events.jsonl` next to it. Usage errors exit
1. Every command has examples in its `--help`.

An event (one line of `events.jsonl`, and of `scan` output), from a demo run:

```json
{"v":2,"seq":2,"event_id":"evt_5bf2c424b20fe03b","ts_utc":"2026-12-17T15:33:02.677Z","kind":"detection",
 "canary_id":"cnry_pzcmfhpzjwzr","canary_kind":"tool-response","location":"tool-response:deployment_credentials",
 "detection":"json-string>base64","confidence":"high","classification":"leak","occurrences":1,
 "direction":"outbound","method":"tools/call","request_id":"4","tool":"internal_billing_lookup","line_no":6,
 "evidence_path":"/params/arguments/account_id","excerpt":"token=CANARY-****","error":null,
 "source":"scan:leaked.jsonl","prev_hash":"a805770d…","hash":"ab0395ee…"}
```

(Wrapped, with shortened hashes; real records are one line.)

## Benchmarks

`cargo run --release --example bench` measures the detector on 20,000 synthetic clean MCP
messages (15.1 MiB, fixed seed) and on the adversarial corpus, plus evidence-log and startup
costs. One run on a Windows 11 x86_64 laptop, release build, 12 canaries:

| mode | throughput | p50 / p99 latency per message | false positives |
|---|---|---|---|
| exact only (`--exact-only`) | 65.8 MiB/s | 9.5 µs / 31.3 µs | 0 |
| full layered (default) | 5.4 MiB/s | 38.7 µs / 970.5 µs | 0 |
| full layered + `--case-insensitive` | 3.6 MiB/s | 76.9 µs / 1.4 ms | 0 |

| adversarial corpus | supported cases detected | unsupported cases detected | false positives |
|---|---|---|---|
| exact only | 16 / 37 | 0 / 14 | 0 / 49 |
| full layered | 37 / 37 | 0 / 14 | 0 / 49 |

- Appending one event (lock, read head, hash, write, `fsync`): 12.7 ms mean, most of it
  `fsync`. Verifying a 1,000-record chain: 53 ms.
- `canary --version` from process start to exit: 17 ms p50.
- Peak memory was not measured on Windows. The CI Linux job runs the same benchmark and
  publishes its numbers, including peak RSS, in the job summary.

The full layered detector is about 12x slower than exact matching, and still far faster than
an agent produces MCP traffic. Numbers depend on hardware and traffic; run the benchmark
yourself before relying on them.

## Testing

```sh
cargo test --all-features
```

- **Unit tests** for every module: canary generation, atomic and symlink-safe file writes,
  manifest validation, JSON-RPC classification and request tracking, every decoding layer,
  bounded line framing, the decoy server's protocol handling, and the hash chain (edit,
  delete, reorder, relink, truncation, torn tail, legacy logs, 4 threads appending at once).
- **Adversarial corpus** (`tests/fixtures/adversarial.jsonl`, 98 cases), generated from a
  fixed manifest by an independent Python script (`tests/fixtures/gen_corpus.py`). Every
  supported transformation must be detected via its expected layer, and every unsupported one
  must be missed, so the docs cannot silently drift from the code. Clean and near-miss
  traffic must produce no finding, excerpts must never contain a canary in any letter case,
  and decoding bombs must stay within the work limits.
- **End-to-end tests** run the binary: `init` file safety; `scan` attribution and exit codes;
  `report`, `status` and `verify-events` tamper detection; the decoy server handshake; and the
  monitor wrapping `canary serve` (byte-identical output, both directions, request/response
  attribution, fragmented writes, exit code propagation, server exit with stdin held open).
- CI runs fmt, clippy with `-D warnings`, the tests and both demos on Linux and Windows,
  checks the minimum Rust version (1.89), and builds and smoke-tests the Docker image.

## Feature status

**Implemented and tested:** the decoy MCP server (tools, resources, JSON-RPC errors); the
stdio monitor; log scanning; every detection layer in the table above; request/response
attribution; the hash-chained evidence log with verification, locking and torn-write
recovery; atomic, private, symlink-safe file writes; JSON output for `generate`, `scan`,
`report`, `status` and `verify-events`.

**Experimental:** `fragment-join` (fields are joined in key order, which matches most clients
but not all); case-insensitive matching (medium confidence; tune it against your traffic).

**Unsupported:** HTTP/SSE MCP transports; blocking or redacting messages; detection across
messages; everything in the "Not detected" list above. JSON-RPC batches, which MCP
2025-06-18 removed, are still inspected but also recorded as an observation error, and the
decoy server rejects them.

**Planned:** cross-message reassembly within a bounded window; a proxy for the Streamable
HTTP transport; signed or externally anchored chain heads.

## Docker

```sh
docker build -t mcp-canary .
docker run --rm -v "$PWD:/work" mcp-canary init
docker run --rm -i -v "$PWD:/work" mcp-canary scan --direction outbound < traffic.jsonl
```

The image runs as an unprivileged user (uid 10001) with `/work` as its working directory.

## Upgrading from 0.1

See [CHANGELOG.md](CHANGELOG.md). In short: run `canary init --force` to get decoy-server
canaries (0.1 manifests still load), point your MCP client at `canary serve`, and note that
the old events log is rotated aside on the first new event.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
