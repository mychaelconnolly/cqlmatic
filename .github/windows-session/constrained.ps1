# Runs the registered check where PowerShell limits scripts to Constrained Language Mode.
param([Parameter(Mandatory)][string]$Cqlmatic)
$ErrorActionPreference = 'Continue'
$w = Join-Path $env:RUNNER_TEMP ('constrained ' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory $w | Out-Null
foreach ($name in 'HOME', 'USERPROFILE', 'LOCALAPPDATA', 'APPDATA') { Set-Item "Env:$name" $w }
$state = Join-Path $w 'state.json'
$request = '{"schema_version":1,"action":{"kind":"confirm-target","environment":{"cloud":"us1","tenant":"' + ('0' * 32) + '","view":"search-all"},"scope":"selected-sources","context":"Synthetic","expected_sources":[{"repo":"alpha","type":"logs"}]}}'
[IO.File]::WriteAllText("$w\request.json", $request)
& $Cqlmatic env inventory --state $state --request "$w\request.json" --json | Out-Null
"inventory: exit $LASTEXITCODE"
$installed = & $Cqlmatic env capture --client claude-code --server cs-mcp --install --state $state | Out-String | ConvertFrom-Json
"registered: $($installed.command)"
$payload = '{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"mcp__cs-mcp__falcon_search_ngsiem","tool_input":{"repository":"search-all","query_string":"user.name=a | count() | user.name=*","start":"2026-01-01T00:00:00Z","end":"2026-01-01T01:00:00Z"}}'
[IO.File]::WriteAllText("$w\payload.json", $payload)
[IO.File]::WriteAllText("$w\hook.py", @'
import subprocess, sys
command, payload = open(sys.argv[2], encoding="utf-8").read(), open(sys.argv[3], "rb").read()
import os
for name, arguments, extra in [
    ("command as argument", [command], {}),
    ("ScriptBlock::Create", ["& ([ScriptBlock]::Create($env:CQLMATIC_GUARD_COMMAND))"], {"CQLMATIC_GUARD_COMMAND": command}),
    ("Invoke-Expression", ["Invoke-Expression $env:CQLMATIC_GUARD_COMMAND"], {"CQLMATIC_GUARD_COMMAND": command}),
]:
    done = subprocess.run([sys.argv[1], "-NoProfile", "-NonInteractive", "-Command", *arguments], input=payload,
                          capture_output=True, env={**os.environ, **extra})
    print(f"  {name}: exit {done.returncode}, answer {len(done.stdout)} bytes, error {done.stderr[:160]!r}")
'@)
[IO.File]::WriteAllText("$w\command.txt", $installed.command)
function Show([string]$Title) {
    "== $Title"
    foreach ($shell in 'powershell', 'pwsh') {
        "$shell language mode: " + (& $shell -NoProfile -Command '$ExecutionContext.SessionState.LanguageMode')
        python "$w\hook.py" $shell "$w\command.txt" "$w\payload.json"
    }
    $answer = & $Cqlmatic env capture --client claude-code --server cs-mcp --check --state $state 2>&1 | Out-String
    "--check: exit $LASTEXITCODE  $($answer.Trim())"
}
Show 'as usual'
$key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
try {
    Set-ItemProperty $key __PSLockdownPolicy 4
    $env:__PSLockdownPolicy = '4'
    Show 'with __PSLockdownPolicy 4'
} finally {
    Remove-ItemProperty $key __PSLockdownPolicy -ErrorAction SilentlyContinue
    Remove-Item Env:__PSLockdownPolicy -ErrorAction SilentlyContinue
}
exit 0
