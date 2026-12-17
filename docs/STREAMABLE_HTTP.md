# Streamable HTTP: not supported (design notes)

Status: **unsupported**. mcp-canary 0.3 monitors stdio MCP servers only. This document explains
why HTTP support was not shipped in this release and what a correct implementation needs, so
that nobody mistakes a partial proxy for coverage.

## Why not now

The MCP Streamable HTTP transport (protocol 2025-03-26 and later) is not "JSON-RPC over a
socket". A proxy that is safe to put in front of a real server has to handle:

1. **POST with two response shapes.** A client POST may be answered with `application/json`
   (one response) or `text/event-stream` (SSE: zero or more server requests/notifications,
   then the response). The proxy must parse SSE incrementally (`data:` lines, multi-line
   events, `id:`, comments, keep-alives), inspect each event, and forward without buffering
   the whole stream.
2. **GET streams.** A long-lived SSE stream for server-initiated messages, with resumption via
   `Last-Event-ID`. Event IDs must be preserved exactly.
3. **Sessions.** `Mcp-Session-Id` assigned by the server and echoed by the client; correlation
   and fragment state must be per session, not per connection; DELETE terminates a session.
4. **Batches and status codes.** 202 for notifications/responses, 4xx/5xx semantics, and
   (2025-03-26) JSON-RPC batches in POST bodies.
5. **Security of the proxy itself.** Origin validation (DNS-rebinding protection), binding to
   loopback by default, authorization headers passed through but never logged, TLS (either
   terminated by the proxy, which needs certificate handling, or not, which limits where the
   proxy can sit), request size limits, slow-loris and connection limits.
6. **Enforcement inside streams.** Blocking one SSE event must not corrupt the stream; a block
   reply has to be framed as an SSE event or an HTTP error depending on where it occurs.

Doing this without an HTTP stack means writing one, which this project will not do; doing it
with one (for example `hyper` + `tokio`) adds an async runtime and a large dependency surface
to a tool whose current dependency set is small and synchronous. Either choice needs its own
review, its own adversarial tests (malformed chunking, oversized events, interleaved
sessions, reconnects), and interoperability tests against the official SDKs. A minimal proxy
that "works for simple examples" would give false assurance, which the project rules forbid.

## What works today for HTTP servers

- Nothing is monitored live. If an MCP client or gateway can log JSON-RPC messages one per
  line, `canary scan --direction outbound` can scan those logs offline.
- A stdio server can often be run instead of the HTTP one; wrap it with `canary monitor`.

## Plan, if implemented

1. A separate binary feature (`--features http`), off by default, so the stdio build keeps its
   current dependencies.
2. Reverse proxy bound to 127.0.0.1 with an explicit upstream URL; Origin allow-list.
3. Incremental SSE parser with per-event and per-stream limits, fuzzed.
4. Reuse `Session`, `Analyzer` and `policy` per `Mcp-Session-Id`.
5. Conformance tests against the TypeScript and Python SDK example servers, plus adversarial
   stream tests, before the feature is marked anything other than experimental.
