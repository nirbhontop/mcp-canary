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
values is a unique, fake canary. A stdio monitor sits between the agent and its MCP servers
and records, in a hash-chained evidence log, every time a canary leaves the agent, including
after a bounded set of encodings and splits. Optionally, it blocks or redacts those messages.

Everything runs locally. No network calls, no telemetry, no AI model in the detection path.

## Contents

1. [What it does and does not do](#what-it-does-and-does-not-do)
2. [Feature status](#feature-status)
3. [Install and quick start](#install-and-quick-start)
4. [Usage](#usage)
5. [Architecture](#architecture)
6. [Detection pipeline and transformations](#detection-pipeline-and-transformations)
7. [Transport support](#transport-support)
8. [Enforcement](#enforcement)
9. [Evidence integrity and checkpoint authentication](#evidence-integrity-and-checkpoint-authentication)
10. [Threat model](#threat-model)
11. [Limitations](#limitations)
12. [Testing](#testing)
13. [Performance methodology and results](#performance-methodology-and-results)
14. [Security reporting](#security-reporting)

## What it does and does not do

It does:

- generate unique, random, fake canary values (`CANARY-` + 32 hex digits) and plant them in a
  decoy env file, in a real stdio MCP decoy server's tools, responses and resources, and
  anywhere else you choose;
- observe both directions of stdio MCP traffic and report a canary seen client-to-server as a
  **leak** (and, optionally, server-to-client as an **exposure**), attributed to the JSON-RPC
  method, tool, request ID and JSON field;
- find canaries after the transformations listed under
  [Detection](#detection-pipeline-and-transformations), and report when a message could not be
  fully inspected instead of passing it silently;
- keep a tamper-evident evidence log, verifiable offline, with optional Ed25519-signed
  checkpoints;
- optionally block or redact client-to-server messages that contain a canary.

It does not:

- detect secrets it did not plant; it is a tripwire, not a DLP system;
- detect paraphrases, semantic rewrites, encryption, compression, hashing or any encoding not
  listed below (the corpus records the misses);
- guarantee prevention: blocking stops only messages the detector recognises;
- monitor HTTP or SSE MCP transports (see [Transport support](#transport-support));
- prove that a log was not rewritten by someone with write access unless you keep a
  checkpoint or head hash where they cannot write.

## Feature status

Categories: **Implemented and tested**: code exists and automated tests in this repository
exercise it on Linux and Windows CI. **Implemented, not independently evaluated**: tested
here, but nobody outside the project has evaluated it. **Experimental**: works in tests but
the interface or semantics may change. **Unsupported**: not available. **Planned**: designed,
not implemented.

| feature | status |
|---|---|
| Canary generation, decoy env file, decoy stdio MCP server | Implemented and tested |
| stdio monitor (observe), both directions, byte-exact forwarding | Implemented and tested |
| `scan` of JSON Lines logs and stdin | Implemented and tested |
| Detection: exact, JSON-string, url/escape/base64 decoding (depth 3), Unicode normalisation, whitespace stripping, case folding | Implemented and tested; detection coverage not independently evaluated |
| Fragment reassembly within a message and across messages (bounded window) | Implemented and tested; **experimental** (thresholds may change) |
| Hash-chained log, canonical encoding, rotation, startup verification, quarantine | Implemented and tested |
| Checkpoints and Ed25519 signatures (`keygen`, `checkpoint`, `verify-events --checkpoints`) | Implemented and tested; not independently evaluated |
| Enforcement: `--policy block` / `redact`, `--on-error open\|closed` | Implemented and tested; **experimental** |
| Streamable HTTP / SSE transport | **Unsupported**; design notes in [docs/STREAMABLE_HTTP.md](docs/STREAMABLE_HTTP.md) |
| Semantic or paraphrase detection | Unsupported (by design) |
| Peak-memory measurement on Windows/macOS | Unsupported (benchmark reads `/proc`, Linux only) |

## Install and quick start

```sh
cargo install --git https://github.com/nirbhontop/mcp-canary   # or a release binary
canary init                    # 3 env canaries + 10 in the decoy MCP server
```

Release binaries for Linux, macOS and Windows, with SHA-256 checksums, are on the
[releases page](https://github.com/nirbhontop/mcp-canary/releases). Docker:

```sh
docker build -t mcp-canary .
docker run --rm -v "$PWD:/work" mcp-canary init
```

The demo drives the decoy server through the monitor, leaks a base64-encoded token, scans
logs, and tampers with the evidence log to show `verify-events` catching it:

```sh
sh examples/demo.sh            # Linux / macOS
pwsh examples/demo.ps1         # Windows (also Windows PowerShell 5.1)
```

## Usage

`canary init` writes `mcp-canary-decoy.json`; merge its entry into your MCP client's config
(paths are absolute). To monitor a server, put `canary monitor` in front of its command:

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

A canary handed out by the decoy and then sent to *any* monitored server is recorded as a
leak. `canary generate --label <where>` adds canaries to plant elsewhere (a wiki page, a
ticket, a document the agent can read).

| command | purpose | exit codes |
|---|---|---|
| `canary init [--dir D] [--count N] [--force] [--server-command C]` | plant 1-50 env canaries (default 3) plus 10 decoy-server canaries | 0, 1 |
| `canary generate [--label L] [--count N] [--json]` | add custom canaries and print them | 0, 1 |
| `canary serve [--manifest M]` | run the decoy MCP server on stdio | 0, 1 |
| `canary monitor [options] -- <cmd> [args]` | stdio proxy with detection and optional enforcement | the server's code |
| `canary scan [--log F] [--direction outbound\|inbound] [options]` | scan a JSON Lines log or stdin; events to stdout | 0 clean, 2 leak, 1 error |
| `canary report [--all] [--json]` | events, newest first, across all segments | 0, 1 |
| `canary status [--json]` | canary counts, event counts, chain status | 0, 1 |
| `canary verify-events [--expect-head H] [--checkpoints F [--public-key K [--require-signed]]] [--json]` | verify the chain offline | 0 intact, 3 failed, 1 error |
| `canary checkpoint [--out F] [--sign-key K]` | verify the chain, then record its head (optionally signed) | 0, 1 |
| `canary keygen --private-key K` | create an Ed25519 key pair (`K`, `K.pub`); never overwrites | 0, 1 |
| `canary rotate` | close the active log file into a numbered segment | 0, 1 |

Options for `scan` and `monitor`: `--case-insensitive`, `--exact-only`, `--record-exposures`,
`--max-message-bytes N` (1024 to 67108864, default 4 MiB), `--fragment-window N` (0 to 4096,
default 32), `--events PATH`. `monitor` only: `--policy observe|block|redact`,
`--on-error open|closed`, `--shutdown-timeout SECS` (1 to 3600, default 10). Invalid values
are rejected (exit 1). The manifest defaults to `./.canary/manifest.json`, the log to
`events.jsonl` next to it.

## Architecture

```
src/
  canary.rs       canary ID/value generation (OsRng)
  manifest.rs     manifest load/validate (size-capped)
  decoy.rs, server.rs   `init` and the decoy MCP server
  jsonrpc.rs      message classification; bounded request/response correlation
  detect/
    matcher.rs    single-pass search for all canary values (prefix scan + hash lookup)
    transforms.rs bounded decoders (url, escapes, base64, Unicode, whitespace)
    canonical.rs  the decoders as individually testable stages with size limits and errors
    fragments.rs  verified canary pieces and bounded per-direction reassembly
    stream.rs     newline framing with a size cap and streaming exact search
    mod.rs        Detector (stateless, per message) and Session (adds fragment state)
  scan.rs         Analyzer: inspection -> events (inspect and record are separate steps)
  monitor.rs      proxy threads, client writer, enforcement pump, lifecycle supervisor
  policy.rs       enforcement decisions, redaction, JSON-RPC block replies
  events/         record types, canonical JSON, log writer (lock, rotate, recover, quarantine), verifier
  checkpoint.rs   checkpoints, Ed25519 keys and signatures
  text.rs         masking, bounding and terminal-safe display of traffic-derived text
  time.rs         UTC timestamps and RFC 3339 parsing (no date-time dependency)
  report.rs, cli.rs, main.rs
```

Data flow in `monitor` (observe mode): two forwarding threads copy bytes unchanged; complete
messages are queued (bounded, 256) to one analyzer thread that inspects, alerts on stderr, and
appends to the log. In enforcing modes the client-to-server thread holds each message, inspects
and records it synchronously, then forwards, redacts or blocks it.

## Detection pipeline and transformations

For each message, in order (each canary is reported once, from the first view that contains
it, with the chain of steps as provenance):

1. **exact**: the raw bytes.
2. **json-string**: every JSON string and object key, unescaped (catches `\u0043ANARY-...`).
   All strings are searched regardless of the decoding budget.
3. **decoded views**, breadth-first, at most 3 stages deep, from each string (or the raw text if
   the message is not JSON):

| stage | handles | confidence |
|---|---|---|
| `url-decode` | `%XX` percent-encoding | high |
| `escape-decode` | `\xNN`, `\uNNNN` (incl. surrogate pairs), `\n`-style escapes, `&#NN;`, `&#xNN;`, `&amp;`-style entities | high |
| `base64` | standard and URL-safe alphabets, padded or not, all 4 alignments, runs of at least 52 characters | high |
| `unicode-normalize` | NFKC, removal of zero-width/invisible characters, Unicode tag characters mapped to ASCII | medium |
| `whitespace-strip` | spaces, tabs and line breaks between characters (also line-wrapped base64) | medium |

4. **fragment-join** (medium): strings that are siblings (one object's values, one array's
   elements) or share a schema path across array elements (`/content/*/text`) are
   concatenated in order and searched, with their decoded views. Unrelated fields are never
   concatenated.
5. **fragment-assemble** (medium): a string that is a verified piece of a canary (at least 8
   characters including at least 6 of its 32 random hex digits; or a string that ends with a
   canary prefix / starts with a canary suffix) is remembered for the last
   `--fragment-window` messages *in the same direction*. When the remembered pieces of one
   canary cover every character, it is reported, with each contributing piece's message
   number, JSON path and byte range. Order and duplicates do not matter. At most 256 pieces
   per message and 512 per direction are kept; the oldest are evicted first.
6. **case-fold** (medium, opt-in `--case-insensitive`): ASCII case-insensitive matching on
   every view.

Every stage has a maximum input size, a maximum output size (4 MiB), and per-message budgets
(4,096 views, 64 MiB of decoded text, 256 base64 decodings). Messages over
`--max-message-bytes` get streaming exact matching only. Whenever a limit stops a layer, the
event log gets an `observation_error` saying the message was not fully inspected; in an
enforcing monitor with `--on-error closed`, such a message is blocked.

Not detected (each is a case in the corpus that the tests require to stay undetected, so the
tool never claims it): reversed text, hex, base32, ROT13, gzip, homoglyphs, paraphrase, more
than 3 nested encodings, pieces shorter than 8 characters, pieces further apart than the
window, pieces in opposite directions, encoded pieces split across messages, and
lowercased values unless `--case-insensitive` is on.

## Transport support

| transport | status |
|---|---|
| stdio (newline-delimited JSON-RPC, MCP 2024-11-05 to 2025-06-18) | supported: observe, block, redact |
| Streamable HTTP (MCP 2025-03-26+) | **not supported**; plan in [docs/STREAMABLE_HTTP.md](docs/STREAMABLE_HTTP.md) |
| HTTP+SSE (MCP 2024-11-05) | not supported |
| Offline JSON Lines logs (`scan`) | supported |

Framing and lifecycle on stdio: messages are framed on `\n` with a per-message cap; observe
mode forwards bytes unchanged, including invalid UTF-8 and CRLF; backpressure is the pipe's
(bounded queue, no unbounded buffering); the server's stderr is passed through; diagnostics
go to stderr, never stdout. When the client closes stdin the server's stdin is closed and the
server is killed if it has not exited `--shutdown-timeout` seconds later; when the client
stops reading, the server is killed; the monitor exits with the server's exit code.

## Enforcement

Off by default (`--policy observe` forwards everything unchanged). Applies to
client-to-server messages only.

- `--policy block`: a message containing a canary is not forwarded. A request gets a
  JSON-RPC error (`code -32051`, message "message blocked by the mcp-canary monitor policy",
  no detection details) with the request's `id`; a notification is dropped; a response the
  client sends to a server request is replaced by an error response to the server.
- `--policy redact`: literal canary values in JSON strings and keys become
  `[REDACTED:cnry_…]` and the message is re-serialized as one line (member order may change).
  If the redacted message still contains a canary (for example base64-encoded), it is blocked.
- `--on-error open|closed`: a message that could not be fully inspected (size or budget
  limits), or whose evidence could not be recorded, is forwarded (`open`, default) or blocked
  (`closed`). Either way the failure is printed on stderr and, where possible, logged.
- Every detection event records `action` (`forwarded`, `blocked`, `redacted`) and `policy`.
- Replies to the client are written only between complete server messages, so framing on the
  client's stdout is never corrupted.

Enforcing modes hold each client message until its newline, which adds latency proportional
to message size and makes the message cap a hard limit (`closed`) or a bypass (`open`).
Blocking is not prevention: a canary sent in an unsupported encoding is forwarded.

## Evidence integrity and checkpoint authentication

Full specification and verification algorithm: [docs/EVIDENCE.md](docs/EVIDENCE.md). Summary:

- Each record is one canonical JSON object per line (members sorted by key bytes, no
  whitespace). `hash` = SHA-256 of the record without `hash`; `prev_hash` links to the
  previous record (genesis is 64 zeros); `seq` counts from 1; `v` is the format version
  (2 and 3 verify). Verification also requires the bytes on disk to be exactly the canonical
  encoding, so re-encoded or duplicate-key lines fail.
- Writers serialise on a lock file; an append is one `write` plus `fsync`. A torn final line
  from a crash is moved to a side file and recorded. At startup the active file is verified;
  if it fails, it is renamed `events.broken-*.jsonl` (never deleted) and a new file continues
  the chain, starting with an event naming the quarantined file and its SHA-256.
- The active file rotates into `events.000001.jsonl`, ... at 64 MiB or on `canary rotate`; the
  chain continues across segments and `verify-events` checks all of them.

What this gives you, precisely:

| property | without a trusted reference | with a checkpoint/head stored where the attacker cannot write | with a signed checkpoint |
|---|---|---|---|
| a record edited, inserted, deleted or reordered in the middle | detected | detected | detected |
| records removed from the end (truncation) | **not detected** | detected | detected |
| whole chain rewritten with recomputed hashes | **not detected** | detected (for the checkpointed prefix) | detected |
| who vouched for the head | nothing | nothing | the holder of the private key |
| records after the last checkpoint | hash chain only | hash chain only | hash chain only |

The hash chain is integrity, not authenticity. A signature authenticates the *checkpoint*,
not the truth of the events, and is worthless if the private key is readable by the attacker
(`canary checkpoint` warns when the key sits next to the log). Keys are never generated or
replaced during verification, and private keys are never written to the event log.

## Threat model

Assets: the canary manifest (which values are canaries), the evidence log, and the agent's
outbound traffic.

| adversary | in scope | outcome |
|---|---|---|
| Prompt injection steering an agent to exfiltrate a canary through a monitored server | yes | recorded (if the transformation is supported); optionally blocked |
| Injection that knows the detector and uses an unsupported encoding | yes | **missed**; documented |
| Malicious MCP server flooding or sending malformed traffic | yes | bounded memory/CPU, observation errors, no crash (tested) |
| Malicious traffic trying to poison logs/terminals (huge fields, escape sequences, canaries in keys) | yes | fields masked, bounded, escaped on display |
| Local user who can write the log | partly | detected against a checkpoint kept elsewhere; otherwise not |
| Local user who can read the manifest | no | they know the canaries and can avoid them |
| Local administrator / root, compromised monitor binary | no | can do anything |
| Exfiltration through unmonitored channels (other servers, network, HTTP transports) | no | not observed |

## Limitations

- Only stdio; only servers you wrap with `canary monitor`.
- Detection is substring matching over the listed transformations. Anyone who knows that a
  value is a canary, or which transformations are supported, can evade it.
- Fragment reassembly is bounded by window, piece length and direction; it can be defeated by
  splitting more finely or more slowly.
- Large messages (over the cap) get exact matching only; enforcing monitors then forward or
  drop them per `--on-error`.
- Redaction re-serializes JSON (member order and number formatting may change).
- `cargo audit` runs in CI; this repository does not vendor or pin an advisory snapshot.
- Benchmarks on Windows do not include peak memory.
- Detection quality is measured only against the project's own corpus.

## Testing

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features          # unit, integration (real binary over pipes), corpus, doc tests
cargo test --release
python3 tests/fixtures/gen_corpus.py > tests/fixtures/adversarial.jsonl   # regenerate the corpus
```

The adversarial corpus (`tests/fixtures/adversarial.jsonl`, 117 cases) is generated by an
independent Python script and covers: exact, structured, escape, encoding, nested, unicode,
case, fragment, session (multi-message), malformed-json, invalid-utf8, oversized, unsupported
and false-positive cases. Every case states its expected behaviour and why. Details and the
list of security tests: [docs/TESTING.md](docs/TESTING.md).

## Performance methodology and results

`cargo build --release && cargo run --release --example bench` prints the environment
(OS, CPU, cores, rustc, commit, profile) and, with every timed section repeated 5 times
(median and min-max): synthetic detector throughput with p50/p95/p99 latency; confusion-matrix
metrics over the corpus (TP, FN, FP, TN, recall, FNR, precision, FPR); evidence append and
verify cost; and an end-to-end scripted MCP session directly against the decoy server and
through the monitor. `MCP_CANARY_BENCH_EXE=<path>` times another build (for comparisons).
Peak memory is reported on Linux only.

Recorded results, environment and a before/after comparison with v0.2.0:
[docs/BENCHMARKS.md](docs/BENCHMARKS.md). Headline (Windows 11, 20 logical cores, release):
the full layered detector inspects about 4 MiB/s of synthetic clean traffic (exact-only about
56-70 MiB/s); the monitor adds about 30 ms to a 304-message session (mostly process start-up and
one `fsync`). Shared CI runners and desktops vary by 2x; treat single numbers with care.

## Security reporting

See [SECURITY.md](SECURITY.md). Please use GitHub private vulnerability reporting, not public
issues. Audit notes for this release: [docs/AUDIT.md](docs/AUDIT.md).

## License

MIT. See [LICENSE](LICENSE). Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).
