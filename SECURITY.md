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

Examples of issues in scope: a canary value written unmasked to the events log
or stdout, a crash on crafted input, path handling that writes outside the
chosen directory. mcp-canary's documented limits (exact matching only, no
blocking) are not vulnerabilities.
