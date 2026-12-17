# Benchmarks

Reproduce:

```sh
cargo build --release
cargo run --release --example bench
# compare another build end to end:
MCP_CANARY_BENCH_EXE=/path/to/other/canary cargo run --release --example bench
```

Inputs are deterministic (fixed seeds, the committed corpus). Each timed section runs 5 times;
tables show the median and the min-max range. These are measurements of one laptop, not
guarantees; repeated full runs on the same machine differed by up to 1.5x in throughput.

## Environment (recorded 2026-12-17)

| | |
|---|---|
| machine | laptop, 13th Gen Intel Core i7-13650HX, 20 logical cores, 16 GB RAM, on AC power |
| OS | Windows 11 Pro (x86_64) |
| toolchain | rustc 1.100.1, release profile |
| code | commit 6a4ec5a plus the supervisor poll-interval change (5 ms) |
| canaries | 12 (tests/fixtures/manifest.json) |
| peak memory | not measured (the benchmark reads `/proc`, Linux only; CI prints it on Linux) |

## Synthetic detector throughput

20,000 generated clean messages (15.1 MiB): tool calls, text results, hex blobs,
notifications, tool lists. Detector only (no I/O).

| mode | MiB/s, run A | MiB/s, run B | p50 | p95 | p99 | findings |
|---|---|---|---|---|---|---|
| exact only | 56.3 (51.3-60.5) | 70.0 (65.0-76.2) | 8.8-11.8 µs | 13.9-20.0 µs | 32.6-34.6 µs | 0 |
| full layered (default) | 3.8 (3.7-4.6) | 4.1 (4.0-4.3) | 59-62 µs | 796-805 µs | 1.3 ms | 0 |
| full layered + case-insensitive | 4.2 (3.8-4.3) | 5.5 (4.3-7.1) | 42-60 µs | 597-793 µs | 0.95-1.2 ms | 0 |

Before/after (same machine, v0.2.0 benchmark, single run): exact 60.5 MiB/s, full 2.5 MiB/s,
full + case-insensitive 3.3 MiB/s, p99 2.1-4.0 ms. The 0.3 detector does more work per
message (all strings always searched, whitespace stage, piece extraction) and is not slower;
the multi-canary matcher replaced per-canary searches. Given the run-to-run variance, read
this as "no regression", not as a measured speed-up.

## Detection metrics on the adversarial corpus

117 self-authored cases (see docs/TESTING.md). Positives: (case, canary) pairs in
"detected" and "missed" cases (68); negatives: "clean" cases (52).

| detector | TP | FN (supported) | FN (documented misses) | FP | TN | recall, supported | recall, all positives | FNR, all | precision | FPR |
|---|---|---|---|---|---|---|---|---|---|---|
| exact only | 19 | 35 | 14 | 0 | 52 | 0.352 | 0.279 | 0.721 | 1.000 | 0.000 |
| full layered + sessions | 54 | 0 | 14 | 0 | 52 | 1.000 | 0.794 | 0.206 | 1.000 | 0.000 |

"Recall, supported" is 1.000 by construction: the corpus encodes what the tool is designed to
detect, and the test suite fails otherwise. The meaningful numbers are the documented misses
(14 of 68 positives, 20.6%) and the false-positive rate on the clean cases and on 20,000
synthetic clean messages (0 in both). None of this estimates detection of real attacks.

Per-message latency over all corpus messages (full layered, includes one 256 KiB message):
p50 19-22 µs, p95 0.9-1.0 ms, p99 1.2-3.1 ms, max 23-45 ms.

## Evidence recording

| operation | run A | run B |
|---|---|---|
| append one event (lock, recover check, read tail, hash, write, `fsync`) | 12.1 ms (11.9-12.6) | 10.9 ms (10.5-12.0) |
| verify a 1,000-record chain (hash, canonical-bytes check, links) | 47.1 ms (40.3-56.1) | 44.6 ms (27.7-46.9) |

v0.2.0 on the same machine: append 14.2 ms, verify 31.2 ms. Appends are dominated by `fsync`
on Windows/NTFS. Verification is slower than in 0.2 because it now also re-encodes every
record to check its bytes are canonical.

## End to end: scripted MCP session

304 client messages (handshake, `tools/list`, 300 tool calls / resource reads / prompt lists,
one call leaking a canary) piped into the decoy server, directly and through the monitor.
Wall time from process start to exit, including process start-up and evidence recording.

| configuration | this release | v0.2.0 binary |
|---|---|---|
| decoy server directly | 19.5 ms (18.9-36.7) | 21.2 ms (19.0-23.5) |
| monitor (observe) + decoy server | 48.5 ms (46.6-55.1) | 50.5 ms (49.8-52.9) |
| monitor (`--policy block`) + decoy server | 52.0 ms (48.9-72.6) | n/a (no enforcement in 0.2) |

All configurations returned 303 responses (the notification gets none; under `block` the
leaking call is answered by the monitor with a JSON-RPC error).

An earlier run of this release measured 97.9 ms for the observe row: the lifecycle supervisor
polled every 50 ms and lost up to one interval after the server exited. The interval is now
5 ms; the remaining overhead (about 30 ms) is mostly the second process start-up, the startup
log verification, and one `fsync`.

## Second environment: GitHub Actions Linux runner (CI run 50110486520)

Shared `ubuntu-latest` runner, 4 logical cores, rustc 1.100.1, commit 34ff4c6, release. The
CI job prints the full report into the job summary on every push.

| measurement | result |
|---|---|
| exact only | 263.0 MiB/s (258.8-264.1); p50 2.7 µs, p95 4.8 µs, p99 5.5 µs |
| full layered | 10.4 MiB/s (10.2-10.5); p50 25.8 µs, p95 362 µs, p99 449 µs |
| full layered + case-insensitive | 10.5 MiB/s (10.5-10.5) |
| corpus metrics | identical to the table above (deterministic) |
| append one event / verify 1,000 records | 748 µs (535-1226) / 9.9 ms (9.8-14.6) |
| 304-message session: direct / monitor observe / monitor block | 1.8 ms / 8.6 ms (7.7-162.8) / 10.5 ms |
| peak resident set of the benchmark process | 36.4 MiB (VmHWM) |

Same code, different results: the gap reflects the machine and OS (CPU, process creation,
`fsync` cost); it was not investigated further. Compare only numbers from one environment.
