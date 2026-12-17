# Security Policy

## Supported versions

Only the latest released version of mcp-canary receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private vulnerability
reporting:

<https://github.com/nirbhontop/mcp-canary/security/advisories/new>

Do not open a public issue or pull request for a security problem. Include:

- the version (`canary --version`) and your operating system,
- what you did, what you expected, and what happened,
- a minimal input that reproduces it, if you have one.

You can expect an acknowledgement within 7 days. Once a fix is released, the
advisory will be published with credit to the reporter unless you ask to stay
anonymous.

## Scope

In scope, for example:

- a canary value written unmasked to the events log, stdout or stderr;
- a crash, hang or unbounded memory use on crafted input (to `scan`, `monitor` or `serve`);
- the monitor changing, dropping or reordering forwarded bytes;
- a decoy tool that can be made to run commands, read or write files, or open connections;
- path handling that writes outside the chosen directory, or through a symbolic link;
- a modified, deleted or reordered events record that `verify-events` reports as intact;
- a supported transformation (README, "Detection pipeline") that is not detected;
- an enforcing monitor forwarding a message it detected a canary in, or corrupting JSON-RPC
  framing on either side;
- a checkpoint signature that verifies after the checkpoint or the covered records changed;
- a private key written anywhere other than the path given to `canary keygen`.

Not vulnerabilities: the documented limits in the README's "Limitations" and "Threat model"
sections. In particular, an attacker who can write the events log can forge a whole new
chain; that is detected only against a checkpoint (or `--expect-head`) stored elsewhere.
Blocking (`--policy block|redact`) only stops messages the detector recognises; an
unsupported encoding getting through is a documented limit, not a vulnerability.

## Safe handling

mcp-canary never needs real secrets. Do not put real credentials in a manifest or in a bug
report. Canary values are fake by design, but treat `.canary/manifest.json` as private: it
lists the values to watch for.
