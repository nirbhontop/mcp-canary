# Contributing to mcp-canary

Thanks for helping. Bug reports, docs fixes and small focused pull requests
are all welcome.

## Ground rules

- mcp-canary is a **defensive** tool. It only creates fake values and only
  inspects traffic the user routes through it. Pull requests that add
  network calls, telemetry, scanning of third-party systems, or anything that
  sends canaries off the user's machine will not be accepted.
- Detection is exact string matching. New detectors (for example base64 or
  URL-encoded canaries) are welcome but must stay deterministic and offline.
- Follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

You need a stable Rust toolchain (install with [rustup](https://rustup.rs)).

```sh
git clone https://github.com/nirbhontop/mcp-canary.git
cd mcp-canary
cargo build
```

## Before you open a pull request

Run the same checks as CI:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
sh examples/demo.sh          # or: powershell -File examples/demo.ps1
```

Code rules:

- No `unwrap()` or `expect()` outside tests; add context with `anyhow::Context`.
- Every public function gets a one-sentence `///` doc comment.
- Keep `src/main.rs` to CLI wiring only; logic lives in the library modules.
- Tests must be deterministic: no sleeps, no network, use `tempfile` for files.
- Add a line to `CHANGELOG.md` under an "Unreleased" heading.

## Reporting security issues

Please do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).
