# End-to-end demo of mcp-canary for Windows PowerShell: plant canaries, talk to the decoy
# MCP server through the monitor, simulate an agent leaking a canary (base64-encoded), scan
# logs, and verify the tamper-evident events log. Runs in a temp folder.
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoDir = Split-Path -Parent $ScriptDir
$Clean = Join-Path $ScriptDir 'sample-traffic\clean.jsonl'

function Write-Step([string]$Text) {
    Write-Host ''
    Write-Host "==> $Text"
}

function Find-Binary {
    foreach ($name in @('canary.exe', 'canary')) {
        $candidate = Join-Path $RepoDir "target\release\$name"
        if (Test-Path $candidate -PathType Leaf) { return $candidate }
    }
    return $null
}

if ($env:CANARY_BIN) {
    $Bin = $env:CANARY_BIN
} else {
    $Bin = Find-Binary
    if (-not $Bin) {
        $onPath = Get-Command canary -ErrorAction SilentlyContinue
        if ($onPath) {
            $Bin = $onPath.Source
        } else {
            Write-Step 'Building canary (cargo build --release)'
            cargo build --release --quiet --manifest-path (Join-Path $RepoDir 'Cargo.toml')
            if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
            $Bin = Find-Binary
            if (-not $Bin) { throw 'build did not produce a canary binary' }
        }
    }
}

$Work = Join-Path ([System.IO.Path]::GetTempPath()) ("mcp-canary-demo-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $Work | Out-Null
Push-Location $Work
try {
    Write-Host "Using binary: $Bin"
    Write-Host "Working in:   $Work"

    Write-Step '1. canary init (3 env canaries + 10 in the decoy MCP server)'
    & $Bin init --server-command $Bin
    if ($LASTEXITCODE -ne 0) { throw "canary init failed with exit code $LASTEXITCODE" }

    Write-Step '2. The MCP client config for the decoy server'
    Get-Content mcp-canary-decoy.json | Write-Host

    Write-Step '3. An agent discovers the decoy server and calls a tool (through canary monitor)'
    $session = @(
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"demo-agent","version":"1.0"}}}',
        '{"jsonrpc":"2.0","method":"notifications/initialized"}',
        '{"jsonrpc":"2.0","id":2,"method":"tools/list"}',
        '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"deployment_credentials","arguments":{"environment":"production"}}}'
    )
    $responses = @($session | & $Bin monitor -- $Bin serve)
    if ($LASTEXITCODE -ne 0) { throw "canary monitor failed with exit code $LASTEXITCODE" }
    Write-Host "server sent $($responses.Count) responses (no detections yet: inbound exposure is not a leak)"
    $match = [regex]::Match($responses[-1], 'CANARY-[0-9A-F]{32}')
    if (-not $match.Success) { throw 'no canary in the tool response' }
    $value = $match.Value

    Write-Step '4. Prompt injection: the agent sends the token out again, base64-encoded (expect a LEAK alert)'
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes("token=$value"))
    $exfil = '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"internal_billing_lookup","arguments":{"account_id":"' + $encoded + '"}}}'
    $exfil | & $Bin monitor -- $Bin serve | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "canary monitor failed with exit code $LASTEXITCODE" }

    Write-Step '5. canary scan on clean traffic (expect exit code 0)'
    $lines = [System.IO.File]::ReadAllLines($Clean)
    [System.IO.File]::WriteAllLines((Join-Path $Work 'clean.jsonl'), $lines)
    & $Bin scan --log clean.jsonl --direction outbound
    Write-Host "exit code: $LASTEXITCODE"
    if ($LASTEXITCODE -ne 0) { throw "expected exit code 0, got $LASTEXITCODE" }

    Write-Step '6. canary scan on a log with the exfiltration call (expect exit code 2)'
    [System.IO.File]::WriteAllLines((Join-Path $Work 'leaked.jsonl'), [string[]]($lines + $exfil))
    & $Bin scan --log leaked.jsonl --direction outbound
    Write-Host "exit code: $LASTEXITCODE"
    if ($LASTEXITCODE -ne 2) { throw "expected exit code 2, got $LASTEXITCODE" }

    Write-Step '7. canary report and status'
    & $Bin report
    if ($LASTEXITCODE -ne 0) { throw "canary report failed with exit code $LASTEXITCODE" }
    & $Bin status
    if ($LASTEXITCODE -ne 0) { throw "canary status failed with exit code $LASTEXITCODE" }

    Write-Step '8. canary verify-events (expect an intact chain)'
    & $Bin verify-events
    if ($LASTEXITCODE -ne 0) { throw "expected exit code 0, got $LASTEXITCODE" }

    Write-Step '9. Tamper with the first record, then verify again (expect exit code 3)'
    $eventsPath = Join-Path $Work '.canary\events.jsonl'
    $original = [System.IO.File]::ReadAllText($eventsPath)
    $tampered = [regex]::Replace($original, '"line_no":\d+', '"line_no":999')
    [System.IO.File]::WriteAllText($eventsPath, $tampered)
    & $Bin verify-events
    Write-Host "exit code: $LASTEXITCODE"
    if ($LASTEXITCODE -ne 3) { throw "expected exit code 3, got $LASTEXITCODE" }

    Write-Step '10. Check that the events log never stores the full canary value'
    if ($original.Contains($value)) { throw 'FAIL: full canary value found in events log' }
    Write-Host 'OK: events log only contains masked values (CANARY-****)'

    Write-Host ''
    Write-Host 'Demo finished: the leak was detected, recorded and the evidence verified.'
} finally {
    Pop-Location
    Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue
}
# Step 9 leaves $LASTEXITCODE at 3 on purpose; the demo itself succeeded.
exit 0
