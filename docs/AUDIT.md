# Audit notes for 0.3.0

An internal review of mcp-canary 0.2.0 (commit 71dcd4a) before the 0.3.0 changes, and of the
new code during development. It was carried out by the project, not by an independent
auditor. Each finding lists its effect, the fix, and the test that now covers it.

## Findings in 0.2.0

| # | area | finding | effect | fix | test |
|---|---|---|---|---|---|
| 1 | correlation | `RequestTracker` kept an order queue that grew by one entry per request even when every request was answered; reused IDs confused eviction | unbounded memory over a long session; wrong method attribution | generation-tagged entries, compaction, explicit reuse and `notifications/cancelled` handling, reuse reported as an observation error | `tracker_memory_stays_bounded_when_every_request_is_answered`, `tracker_evicts_oldest_and_handles_reused_and_cancelled_ids` |
| 2 | log hygiene | `method`, `request_id`, `tool`, `evidence_path` and `source` were copied from traffic unmasked and unbounded; a canary used as a JSON key or tool name was written to the log in clear | canary values in the evidence log; attacker-sized fields | all traffic-derived fields masked and bounded; JSON pointer segments masked at the detector | `hostile_names_and_keys_never_reach_the_terminal_or_log_raw`, `findings_never_contain_a_full_canary` |
| 3 | log availability | a record built from a huge field could exceed the 1 MiB record limit; it was written anyway and later rejected by the reader | one message could make the log unverifiable | fields bounded; `seal` refuses records over the limit | `sealed_records_are_canonical_and_bounded` |
| 4 | terminal | `report` and monitor alerts printed traffic-derived text raw | ANSI/OSC escape injection into the operator's terminal | `display_safe` escapes control and bidi characters | `display_safe_escapes_terminal_controls` |
| 5 | masking | only complete canaries were masked; an excerpt cut through a value kept the partial value | partial canary values in logs | mask `CANARY-` + 1..32 hex digits, any case | `masks_full_partial_and_recased_values` |
| 6 | manifest | size checked with `metadata`, then read without a bound | TOCTOU; unbounded read | bounded `take` read with a growth check | existing manifest tests |
| 7 | detection | Unicode normalisation silently truncated long outputs | a canary past the cut was missed with no note | stage errors become `StageLimit` notes (incomplete inspection) | `stage_limits_are_reported` |
| 8 | detection | `fragment-join` concatenated every string of a message | false positives from unrelated fields; order-dependent misses | joins restricted to siblings and schema-path groups; order-independent reassembly of verified pieces | `fragment_join_is_limited_to_related_fields`, corpus `fragments-*`, `clean-*` |
| 9 | detection | the decoding budget was spent in string order, so padding could exhaust it before later strings were even searched undecoded | trivially hidden canaries (noted as budget exhaustion) | every string is searched undecoded outside the budget | `budget_exhaustion_is_reported_not_hidden`, corpus |
| 10 | performance | every view was searched once per canary | cost grew with canary count | single-pass prefix scan + hash lookup (`Matcher`) | `agrees_with_naive_search`, `many_canaries_are_attributed_correctly` |
| 11 | monitor | after the first recording failure the analyzer stopped inspecting ("no longer inspected") | silent loss of alerting after e.g. a full disk | inspection and alerts continue; failures counted and reported | `recording_failure_blocks_when_fail_closed_and_inspection_continues` |
| 12 | lifecycle | no limit on how long a server may run after the client closes stdin | monitor hang | `--shutdown-timeout`, supervisor kills the server | `server_ignoring_stdin_close_is_stopped_after_the_shutdown_timeout` |
| 13 | integrity | verification hashed the *parsed* record, so re-encoded lines and duplicate keys verified | two different byte strings with one verification; parser-differential ambiguity | on-disk bytes must equal the canonical encoding | `re_encoded_and_duplicate_key_records_are_detected` |
| 14 | integrity | the canonical form was whatever `serde_json`'s map type produced | enabling `serde_json/preserve_order` anywhere in the dependency graph would silently change every hash | explicit canonical writer | `canonical_json_is_sorted_compact_and_escaped` |
| 15 | integrity | appends read only the last line, so a log corrupted in the middle was silently extended | new evidence chained onto a broken chain | startup verification; broken files quarantined, never deleted | `broken_log_is_quarantined_on_open_and_the_chain_continues` |
| 16 | concurrency | the lock was held on the data file, which legacy rotation renamed | a race between rotation and appends | separate lock file that is never renamed | `concurrent_appenders_keep_one_valid_chain` (rotates under contention) |
| 17 | config | `--max-message-bytes` accepted any value | per-message buffering set by a typo | range 1 KiB to 64 MiB; other limits validated too | `invalid_limits_are_rejected` |
| 18 | integrity | no way to detect truncation or full rewrites except `--expect-head` | | checkpoints, optional Ed25519 signatures, anchors | `checkpoint::tests::*`, `signed_checkpoints_detect_truncation_and_forgery` |

## Found during 0.3.0 development (fixed before release)

- The detector's own `Finding.evidence_path` contained a canary used as an object key (masking
  happened only later, in `scan`). Found by the corpus property test; fixed at the source.
- A corpus case split a canary into a 7-character last piece, below the documented minimum;
  corrected to a valid split instead of lowering the threshold.
- On Windows, locking a file opened for append only fails (`ERROR_ACCESS_DENIED`); the
  checkpoint file is opened read+append.
- `cargo audit` (added to CI in this release) reported `chrono` as unmaintained
  (RUSTSEC-2026-0543, no fixed release). It was used only to format and parse timestamps; it
  was replaced by `src/time.rs` instead of ignoring the advisory.
- The lifecycle supervisor polled every 50 ms, adding up to 50 ms to every session; found by
  the end-to-end benchmark (97.9 ms vs 48.5 ms); now 5 ms.

## Reviewed without changes

- Decoy server: no command execution, file access or network access; tool results come only
  from the manifest.
- `init`: staged writes with `create_new` temp files and rename; symlink refusal; private
  permissions on Unix.
- Stream framing (`LineAssembler`): bounded buffer, streaming exact matching across chunk
  boundaries for oversized lines.

## Known remaining weaknesses

See the README "Limitations" section. Most important: detection is evadable by anyone who
knows the supported transformations; only stdio is monitored; without a checkpoint stored out
of the attacker's reach, truncation and rewrites are undetectable; there is no fuzzing harness.
