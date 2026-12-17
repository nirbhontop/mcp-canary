# Contributing to mcp-canary

Thanks for helping. Bug reports, docs fixes and small focused pull requests
are all welcome.

## Ground rules

- mcp-canary is a **defensive** tool. It only creates fake values and only
  inspects traffic the user routes through it. Pull requests that add
  network calls, telemetry, scanning of third-party systems, or anything that
  sends canaries off the user's machine will not be accepted.
- Detection is deterministic: exact matching over bounded decoded views (see the README's
  "Detection" section). New layers are welcome if they stay deterministic, offline and
  bounded, and come with cases in `tests/fixtures/gen_corpus.py`. No AI/LLM dependencies in
  the detection path, and no claims of semantic detection.
- If a change makes an "unsupported" corpus case detectable, move it to the supported
  section of the corpus and update the README in the same pull request.
- Follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

You need Rust 1.89 or newer (install with [rustup](https://rustup.rs)). Python 3 is only
needed to regenerate the adversarial corpus:
`python3 tests/fixtures/gen_corpus.py > tests/fixtures/adversarial.jsonl`.

```sh
git clone https://github.com/nirbhontop/mcp-canary.git
cd mcp-canary
cargo build
```

## Before you open a pull request

Run the same checks as CI:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features --locked
cargo build --release
sh examples/demo.sh          # or: powershell -File examples/demo.ps1
```

Code rules:

- No `unwrap()` or `expect()` outside tests; add context with `anyhow::Context`.
- Every public function gets a one-sentence `///` doc comment.
- Keep `src/main.rs` and `src/cli.rs` to CLI wiring only; logic lives in the library modules.
- Never print or log a canary value; use `mask_excerpt` for anything derived from traffic.
- Tests must be deterministic: no sleeps, no network, use `tempfile` for files.
- Add a line to `CHANGELOG.md` under an "Unreleased" heading.

## Reporting security issues

Please do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).
