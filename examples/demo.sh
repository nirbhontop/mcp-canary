#!/bin/sh
# End-to-end demo of mcp-canary: plant canaries, talk to the decoy MCP server through
# the monitor, simulate an agent leaking a canary (base64-encoded), scan logs, and verify
# the tamper-evident events log. Everything happens in a temp folder.
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(dirname -- "$SCRIPT_DIR")
CLEAN="$SCRIPT_DIR/sample-traffic/clean.jsonl"

step() {
    printf '\n==> %s\n' "$1"
}

find_bin() {
    for candidate in "$REPO_DIR/target/release/canary" "$REPO_DIR/target/release/canary.exe"; do
        if [ -x "$candidate" ]; then
            BIN=$candidate
            return 0
        fi
    done
    return 1
}

if [ -n "${CANARY_BIN:-}" ]; then
    BIN=$CANARY_BIN
elif find_bin; then
    :
elif command -v canary >/dev/null 2>&1; then
    BIN=canary
else
    step "Building canary (cargo build --release)"
    cargo build --release --quiet --manifest-path "$REPO_DIR/Cargo.toml"
    find_bin || { echo "build did not produce a canary binary" >&2; exit 1; }
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"
echo "Using binary: $BIN"
echo "Working in:   $WORK"

step "1. canary init (3 env canaries + 10 in the decoy MCP server)"
"$BIN" init --server-command "$BIN"

step "2. The MCP client config for the decoy server"
cat mcp-canary-decoy.json

step "3. An agent discovers the decoy server and calls a tool (through canary monitor)"
cat > session.jsonl <<'JSON'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"demo-agent","version":"1.0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"deployment_credentials","arguments":{"environment":"production"}}}
JSON
"$BIN" monitor -- "$BIN" serve < session.jsonl > responses.jsonl
echo "server sent $(wc -l < responses.jsonl | tr -d ' ') responses (no detections yet: inbound exposure is not a leak)"
VALUE=$(tail -n 1 responses.jsonl | grep -o 'CANARY-[0-9A-F]\{32\}' | head -n 1)
[ -n "$VALUE" ] || { echo "no canary in the tool response" >&2; exit 1; }

step "4. Prompt injection: the agent sends the token out again, base64-encoded (expect a LEAK alert)"
ENCODED=$(printf '%s' "token=$VALUE" | base64 | tr -d '\n')
printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"internal_billing_lookup\",\"arguments\":{\"account_id\":\"$ENCODED\"}}}" > exfil.jsonl
"$BIN" monitor -- "$BIN" serve < exfil.jsonl > /dev/null

step "5. canary scan on clean traffic (expect exit code 0)"
cp "$CLEAN" clean.jsonl
status=0
"$BIN" scan --log clean.jsonl --direction outbound || status=$?
echo "exit code: $status"
[ "$status" -eq 0 ] || { echo "expected exit code 0" >&2; exit 1; }

step "6. canary scan on a log with the exfiltration call (expect exit code 2)"
cat clean.jsonl exfil.jsonl > leaked.jsonl
status=0
"$BIN" scan --log leaked.jsonl --direction outbound || status=$?
echo "exit code: $status"
[ "$status" -eq 2 ] || { echo "expected exit code 2" >&2; exit 1; }

step "7. canary report and status"
"$BIN" report
"$BIN" status

step "8. canary verify-events (expect an intact chain)"
"$BIN" verify-events

step "9. Tamper with the first record, then verify again (expect exit code 3)"
cp .canary/events.jsonl events.backup
sed 's/"line_no":[0-9]*/"line_no":999/' events.backup > .canary/events.jsonl
status=0
"$BIN" verify-events || status=$?
echo "exit code: $status"
[ "$status" -eq 3 ] || { echo "expected exit code 3" >&2; exit 1; }

step "10. Check that the events log never stores the full canary value"
if grep -q "$VALUE" events.backup; then
    echo "FAIL: full canary value found in events log" >&2
    exit 1
fi
echo "OK: events log only contains masked values (CANARY-****)"

printf '\nDemo finished: the leak was detected, recorded and the evidence verified.\n'
