# Tries what the guides say about PowerShell. Prints PASS or FAIL for each point.
param([Parameter(Mandatory)][string]$Cqlmatic)
$ErrorActionPreference = 'Continue'
$script:failed = 0
function Report([string]$Name, [bool]$Ok, $Detail) {
    if ($Ok) { "PASS  $Name" } else { $script:failed++; "FAIL  $Name"; ($Detail | Out-String).TrimEnd() }
}
function Run { param([string[]]$Words) $o = & $Cqlmatic @Words 2>&1 | Out-String; @{ Text = $o.Trim(); Code = $LASTEXITCODE } }
$old = $PSVersionTable.PSVersion.Major -lt 7
"PowerShell $($PSVersionTable.PSVersion); console output code page $([Console]::OutputEncoding.CodePage); pipe encoding $($OutputEncoding.WebName); native arguments $PSNativeCommandArgumentPassing"
$w = Join-Path $env:RUNNER_TEMP ("it's a test " + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory $w | Out-Null
$env:LOCALAPPDATA = Join-Path $w 'local'
$env:APPDATA = Join-Path $w 'roaming'

# Double quotes inside an inline query
foreach ($q in 'file.path="C:\Users\*" | count()', 'user.name!="" | count()', 'message="failed login" | count()') {
    $inline = Run @('check', '--json', $q)
    [IO.File]::WriteAllText("$w\q.cql", $q)
    $file = Run @('check', '--json', '--file', "$w\q.cql")
    $same = $inline.Code -eq $file.Code -and $inline.Text -eq $file.Text
    if ($old) { Report "5.1 changes the inline query $q" (-not $same) "inline: $($inline.Text)`nfile: $($file.Text)" }
    else { Report "inline equals --file for $q" $same "inline: $($inline.Text)`nfile: $($file.Text)" }
}

# Files that PowerShell saves
$q = '#event_simpleName=ProcessRollup2 | count()'
Set-Content "$w\ascii.cql" $q -Encoding Ascii
Set-Content "$w\utf8.cql" $q -Encoding UTF8
Set-Content "$w\utf16.cql" $q -Encoding Unicode
$q > "$w\redirect.cql"
$bytes = { param($f) ([IO.File]::ReadAllBytes($f)[0..2] | ForEach-Object { $_.ToString('X2') }) -join ' ' }
"first bytes: utf8 $(& $bytes "$w\utf8.cql"), redirect $(& $bytes "$w\redirect.cql")"
$ascii = Run @('check', '--json', '--file', "$w\ascii.cql")
$utf8 = Run @('check', '--json', '--file', "$w\utf8.cql")
$utf16 = Run @('check', '--json', '--file', "$w\utf16.cql")
$redirect = Run @('check', '--json', '--file', "$w\redirect.cql")
Report 'a UTF-8 file of this PowerShell is read' ($utf8.Code -eq 0 -and $utf8.Text -eq $ascii.Text) "ascii: $($ascii.Text)`nutf8: $($utf8.Text)"
Report 'a UTF-16 file is refused with LOCAL_ENCODING' ($utf16.Code -eq 2 -and $utf16.Text -match 'LOCAL_ENCODING') $utf16.Text
if ($old) { Report '> writes UTF-16, which is refused' ($redirect.Code -eq 2 -and $redirect.Text -match 'LOCAL_ENCODING') $redirect.Text }
else { Report '> writes UTF-8, which is read' ($redirect.Code -eq 0) $redirect.Text }
$request = '{"schema_version":1,"action":{"kind":"confirm-target","environment":{"cloud":"us1","tenant":"' + ('0' * 32) + '","view":"search-all"},"scope":"selected-sources","context":"Synthetic","expected_sources":[{"repo":"alpha","type":"logs"}]}}'
Set-Content "$w\request.json" $request -Encoding UTF8
$made = Run @('env', 'inventory', '--state', "$w\inv\state.json", '--request', "$w\request.json", '--json')
Report 'an inventory request saved with -Encoding UTF8 works' ($made.Code -eq 0) $made.Text

# Letters outside ASCII
$name = 'Jos' + [char]0xE9 + ' M' + [char]0xFC + 'ller'
[IO.File]::WriteAllText("$w\intent.cql", 'user.name="' + $name + '" | count()')
$json = & $Cqlmatic check --json --file "$w\intent.cql"
$read = ($json | Out-String | ConvertFrom-Json)
$found = ($json | Out-String) -match 'Jos\\u00e9 M\\u00fcller'
"check --json has the name escaped: $found"
Report 'JSON output is ASCII' (-not (($json | Out-String) -cmatch '[^\x00-\x7F]')) ($json | Out-String)
$intent = 'count events where user equals "' + $name + '"'
if ($old) { $intent = $intent.Replace('"', '\"') }
$made = & $Cqlmatic generate --json --intent $intent
$query = ($made | Out-String | ConvertFrom-Json).query
Report 'generate --json keeps the name' ("$query".Contains($name)) ($made | Out-String)
& $Cqlmatic check --json --file "$w\intent.cql" > "$w\saved.json"
$saved = Get-Content -Raw "$w\saved.json" | ConvertFrom-Json
Report 'JSON saved with > can be read again' ($null -ne $saved.outcome -or $null -ne $saved.accepted) (Get-Content -Raw "$w\saved.json")
$piped = "user.name=`"$name`" | count()" | & $Cqlmatic check --json - | Out-String
"piped: $($piped.Trim())"
$before = $OutputEncoding
$OutputEncoding = [Text.UTF8Encoding]::new()
$piped2 = "user.name=`"$name`" | count()" | & $Cqlmatic check --json - | Out-String
"piped with OutputEncoding: $($piped2.Trim())"
$OutputEncoding = $before

# Commands that CQLmatic prints
function cqlmatic { & $Cqlmatic @args }
$pack = Join-Path $w "maps of o'brien\pack 1.json"
New-Item -ItemType Directory (Split-Path $pack) | Out-Null
$made = Run @('env', 'import', '--from', 'examples\environment.json', '--out', $pack)
if (-not (Test-Path $pack)) { "env import: $($made.Text)" }
$printed = & $Cqlmatic env inspect --pack $pack --limit 1 2>&1 | Out-String
$commands = [regex]::Matches($printed, '(?m)cqlmatic env inspect[^\r\n`]*') | ForEach-Object { $_.Value.Trim().TrimEnd('.') }
"printed: $($commands -join ' || ')"
Report 'env inspect prints commands' (@($commands).Count -gt 0) $printed
foreach ($command in $commands) {
    $answer = Invoke-Expression "$command 2>&1" | Out-String
    Report "the printed command works: $command" ($LASTEXITCODE -eq 0) $answer
}

# The skill while a guide is open
$skill = Join-Path $w 'skills'
$first = Run @('skill', 'install', '--dir', $skill)
Report 'skill install' ($first.Code -eq 0) $first.Text
$guides = @(Get-ChildItem -Recurse -File $skill | Where-Object Name -ne 'SKILL.md')
$guide = ($guides | Where-Object Name -eq 'INVENTORY.md' | Select-Object -First 1).FullName
$main = (Get-ChildItem -Recurse -File $skill | Where-Object Name -eq 'SKILL.md' | Select-Object -First 1).FullName
foreach ($seconds in 1, 12) {
    [IO.File]::AppendAllText($guide, "`nchanged`n"); [IO.File]::AppendAllText($main, "`nchanged`n")
    $job = Start-Job { param($g, $s) $h = [IO.File]::Open($g, 'Open', 'Read', 'Read'); 'open'; Start-Sleep $s; $h.Close() } -ArgumentList $guide, $seconds
    while (-not (Receive-Job $job -Keep)) { Start-Sleep -Milliseconds 50 }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $again = Run @('skill', 'install', '--dir', $skill)
    "a guide open for $seconds s: exit $($again.Code) after $([math]::Round($clock.Elapsed.TotalSeconds, 1)) s: $($again.Text)"
    if ($seconds -eq 1) { Report 'skill install waits for a guide that is open for a moment' ($again.Code -eq 0) $again.Text }
    else { Report 'a guide that stays open gives an error that names it' ($again.Code -ne 0 -and $again.Text -match 'INVENTORY.md') $again.Text }
    Wait-Job $job | Out-Null; Remove-Job $job
}
$last = Run @('skill', 'install', '--dir', $skill)
Report 'the same command repairs the skill' ($last.Code -eq 0 -and -not (Select-String -Quiet -SimpleMatch 'changed' $main -ErrorAction SilentlyContinue)) $last.Text

"$script:failed failed"
exit 0
