# Testing

## Commands

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features     # on Windows: 117 unit + 43 integration/corpus + 2 doc tests (Linux adds Unix-only tests)
cargo test --release          # same suite, optimised build
cargo test --doc
cargo build --release && cargo run --release --example bench
sh examples/demo.sh           # or: pwsh examples/demo.ps1
python3 tests/fixtures/gen_corpus.py > tests/fixtures/adversarial.jsonl   # regenerate corpus
```

CI (`.github/workflows/ci.yml`) runs all of these on Ubuntu and Windows, plus an MSRV check
(Rust 1.89), `cargo audit`, a Docker build and smoke test, and a reproducibility check
(two clean release builds on the same runner must produce identical binaries).

## Layout

| file | what it tests |
|---|---|
| `src/**` `#[cfg(test)]` | unit tests per module (matcher, stages, fragments, tracker, log, verifier, checkpoints, policy, monitor pumps, text sanitisation, ...) |
| `tests/adversarial.rs` | the adversarial corpus, run through a `Session` exactly like the monitor |
| `tests/cli_scan.rs`, `cli_report.rs`, `cli_init.rs` | the binary: exit codes, masking, tamper detection |
| `tests/cli_serve_monitor.rs` | the decoy server and observe-mode monitor over real pipes |
| `tests/cli_enforce.rs` | block/redact end to end, shutdown timeout, limit validation, hostile names |
| `tests/cli_evidence.rs` | keygen, signed checkpoints, truncation and forgery, rotation, quarantine |

## The adversarial corpus

`tests/fixtures/gen_corpus.py` builds every case with Python's standard library, independent
of the Rust implementation, and records what is *expected* and why. 117 cases: 51 must be
detected (via a specific detection step), 14 must **not** be detected (documented
limitations: the test fails if one starts being reported, so coverage is never claimed
silently), 52 must produce no finding at all (false positives, checked with and without case
folding).

Categories: `exact`, `structured`, `escape`, `encoding`, `nested`, `unicode`, `case`,
`fragment` (within one message: siblings, content blocks, reordered fields, unrelated objects),
`session` (across messages: split, reordered, duplicated, interleaved, four-way, with noise),
`malformed-json`, `invalid-utf8` (raw bytes in `line_hex`), `oversized`, `unsupported`
(reversed, hex, ROT13, base32, gzip, homoglyph, paraphrase, 4x base64, tiny pieces, pieces
beyond the window, pieces in opposite directions, encoded pieces across messages, lowercase
without `--case-insensitive`, truncated) and `false-positive` (near-miss values, random
canary-like values, halves of different canaries, pieces with a gap, the same half twice,
40 random encoded blobs).

Further properties checked over the whole corpus: no excerpt or evidence path contains a full
canary in any letter case; no supported case reports an incomplete inspection; provenance
(occurrence counts, joined JSON paths, per-piece message numbers) is recorded.

## Security tests by threat

| threat | tests |
|---|---|
| decoding bombs, deep nesting, NFKC expansion, piece flooding | `decoding_bombs_and_huge_inputs_stay_bounded`, `stage_limits_are_reported`, `state_is_bounded_under_flooding`, `memory_stays_bounded_for_huge_lines` |
| unbounded correlation state, reused/cancelled IDs | `tracker_*` |
| canaries leaking into logs, excerpts, paths, replies | `findings_never_contain_a_full_canary`, `hostile_names_and_keys_never_reach_the_terminal_or_log_raw`, `masks_full_partial_and_recased_values`, `replies_match_the_message_shape` |
| terminal escape injection | `display_safe_escapes_terminal_controls`, `hostile_names_and_keys_*` |
| log tampering: edit, delete, reorder, relink, re-encode, duplicate keys, CRLF | `events::log::tests::*`, `verify_events_detects_each_kind_of_tampering` |
| truncation and full rewrite | `truncation_at_end_is_only_caught_with_an_anchor`, `rewritten_history_is_caught_by_an_anchor`, `signed_checkpoints_detect_truncation_and_forgery` |
| forged checkpoints, wrong key, missing key | `checkpoint::tests::*` |
| crash recovery and partial writes | `torn_tail_is_reported_then_recovered_on_open`, `broken_log_is_quarantined_*`, `a_tampered_log_is_quarantined_at_startup_not_extended` |
| concurrent writers and rotation | `concurrent_appenders_keep_one_valid_chain` (rotates under contention) |
| symlinks and partial files on init | `init_never_writes_through_a_symlink` and `symlink_destination_is_refused_and_target_untouched` (Unix only, run on Linux CI), `init_leaves_no_temporary_files` |
| framing corruption by injected replies | `injected_replies_wait_for_a_server_message_boundary` |
| silent bypass on internal errors | `recording_failure_blocks_when_fail_closed_and_inspection_continues`, `oversized_messages_follow_the_error_policy`, `fail_closed_blocks_incompletely_inspected_messages` |
| process lifecycle | `server_ignoring_stdin_close_is_stopped_after_the_shutdown_timeout`, `monitor_exits_when_server_exits_even_if_client_keeps_stdin_open`, `pump_reports_a_closed_sink` |

## Not tested

- Fuzzing: there is no fuzz harness yet; `malformed_input_never_panics` and the corpus are
  example-based.
- macOS is built in the release workflow but not tested in CI.
- Real MCP servers other than the decoy server (tested manually only).
- Power loss (crash safety is tested by constructing torn files, not by cutting power).
