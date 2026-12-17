# Evidence log format and verification

This document specifies the evidence log of mcp-canary 0.3 so that it can be verified
independently of this code base (for example with a short script).

## Files

For an active file `D/events.jsonl`:

| file | content |
|---|---|
| `D/events.000001.jsonl`, `D/events.000002.jsonl`, ... | closed segments, oldest first (exactly 6 digits) |
| `D/events.jsonl` | the active segment |
| `D/.events.jsonl.lock` | lock file; writers take an exclusive OS lock on it; never contains data |
| `D/events.jsonl.torn-<time>-<id>` | bytes of an interrupted final write, moved aside |
| `D/events.broken-<time>-<id>.jsonl` | an active file that failed verification at startup, kept as found |
| `D/events.legacy-v1-<time>-<id>.jsonl` | an unchained mcp-canary 0.1 log, kept as found |
| `D/events.checkpoints.jsonl` (default) | checkpoints (see below); should be copied elsewhere |

The chain is the concatenation of all segments in numeric order followed by the active file.

## Records

One record per line, terminated by `\n`, at most 1 MiB. Each record is a JSON object with at
least `v`, `seq`, `prev_hash` and `hash`, and the fields of `src/events/mod.rs::Event`
(`event_id`, `ts_utc`, `kind`, `canary_id`, `canary_kind`, `location`, `detection`,
`confidence`, `classification`, `action`, `policy`, `occurrences`, `direction`, `method`,
`request_id`, `tool`, `line_no`, `evidence_path`, `excerpt`, `error`, `source`).

- `v`: format version. 2 (mcp-canary 0.2) and 3 (0.3; adds the optional `action` and
  `policy`, omitted when absent) are valid.
- `seq`: 1 for the first record of the chain, then +1 per record, across segments.
- `prev_hash`: `hash` of the previous record; 64 `0` characters for `seq` 1.
- `hash`: lowercase hex SHA-256 of the canonical encoding of the record *without* `hash`.

### Canonical encoding

- objects: `{`, members sorted by the byte order of their UTF-8 keys, `"key":value` separated
  by `,`, `}`; arrays: `[`, elements separated by `,`, `]`; no whitespace anywhere;
- strings: `"` ... `"` with `"` as `\"`, `\` as `\\`, `\b \f \n \r \t` as such, other
  control characters below U+0020 as `\u00XX` (lowercase hex), everything else raw UTF-8
  (this is exactly `serde_json`'s string encoding);
- numbers: integers in decimal without leading zeros (records contain no floats);
- `true`, `false`, `null`.

A record line on disk must be byte-for-byte the canonical encoding of the complete record
(including `hash`, in its sorted position).

## Verification algorithm

```
tail = (seq 0, hash "0"*64)
for each file in chain order:
  for each line (n = 1, 2, ...):
    if the line has no terminating \n: fail TornTail (or Malformed if > 1 MiB)
    parse JSON object R                       else fail Malformed
    if R has neither v nor hash: fail Legacy
    require R.v in {2, 3}; R deserializes as an event; R.seq, R.prev_hash, R.hash present
    h = sha256_hex(canonical(R without "hash"))
    if h != R.hash: fail HashMismatch
    if canonical(R) != line bytes: fail NonCanonical
    if R.seq != tail.seq + 1: fail Sequence
    if R.prev_hash != tail.hash: fail BrokenLink
    tail = (R.seq, h)
    for each anchor with anchor.seq == R.seq: if anchor.hash != h: fail AnchorMismatch
if any anchor.seq > tail.seq: fail AnchorBeyondEnd      (records removed from the end)
if an expected head was given and != tail.hash: fail HeadMismatch
```

`canary verify-events` implements exactly this (`src/events/verify.rs`), reports the first
failure with its file and line, and exits 3. It never modifies files.

## Writing, recovery and rotation

- Append: take the lock; open the active file; if its last line is unterminated, move those
  bytes to a `.torn-*` file, truncate, and queue an `observation_error` describing it; read the
  last record (or the last record of the newest segment if the active file is empty); rotate
  if the active file has reached the size limit (64 MiB by default); seal the new records; one
  `write`; `fsync`; release the lock.
- Startup (every `EventLog::open`, i.e. every `scan`, `monitor`, `rotate`): under the lock,
  recover a torn tail, then verify the active file linked to the previous segment. On failure
  the file is renamed to `events.broken-*.jsonl` (or `events.legacy-v1-*.jsonl`), and the new
  active file starts with an `observation_error` naming it, its SHA-256 and the number of
  records verified before the failure, chained to the end of the previous segment. The broken
  records are therefore *outside* the verified chain; a checkpoint covering them will fail
  with `AnchorMismatch`, which is the correct result: that evidence is no longer intact.
- Rotation renames the active file to the next segment number under the lock; it refuses to
  overwrite an existing segment.

## Checkpoints

One canonical JSON object per line:

```
{"head":"<64 hex>","key_id":"<16 hex>","kind":"checkpoint","log":"events.jsonl","seq":N,"sig":"<128 hex>","ts_utc":"...","v":1}
```

`key_id` and `sig` are absent for unsigned checkpoints. `sig` is Ed25519 over the bytes
`mcp-canary checkpoint v1\n` followed by the canonical encoding of the object without `sig`.
`key_id` is the first 16 hex characters of SHA-256 over the 32-byte public key. Verification
uses `verify_strict`.

Key files: `mcp-canary-ed25519-private-v1 <64 hex seed>\n` (created with `create_new`, mode
0600 on Unix, never overwritten) and `mcp-canary-ed25519-public-v1 <64 hex>\n`.

`verify-events --checkpoints F` turns every checkpoint into an anchor. With `--public-key`,
every signed checkpoint must verify against that key and carry its key ID. A signed checkpoint
without `--public-key` is an error rather than being trusted as unsigned.
`--require-signed` rejects unsigned checkpoints.

## Guarantees and non-guarantees

- Integrity relative to a trusted reference: with a checkpoint or head hash that the attacker
  could not modify, any change to the records up to that point is detected.
- Without such a reference, an attacker with write access can truncate the log or rewrite it
  entirely with recomputed hashes; this is not detectable and is not claimed.
- A signature shows that the holder of the private key vouched for a head at a time. It does
  not show that the recorded events are true, and it protects nothing written after the last
  checkpoint.
- Crash safety relies on `fsync` and atomic rename as provided by the OS and file system.
