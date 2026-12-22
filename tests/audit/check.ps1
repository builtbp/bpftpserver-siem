# Runs the two scripts of audit/ as a customer would, and compares their output with the events in the
# Windows log. Works in Windows PowerShell 5.1 and in PowerShell 7.
param([int[]]$Needed = (2002, 2003, 2004, 3002, 3003, 3012, 3013, 3021, 3022, 3023, 4002, 4003, 4004, 4005, 4006, 4010, 4011, 4012, 4013, 4015, 4016))
$ErrorActionPreference = 'Stop'
$audit = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'audit'
$work = Join-Path ([IO.Path]::GetTempPath()) ('audit-' + [guid]::NewGuid().ToString('N'))
Set-Location (New-Item -ItemType Directory $work)
"PowerShell $($PSVersionTable.PSVersion)"

# Windows shows an event a moment after it was written, so read until the number stays the same.
$filter = @{ LogName = 'Application'; ProviderName = 'BulletProof FTP Server'; StartTime = (Get-Date).AddDays(-1) }
$events = @()
do { $before = $events.Count; Start-Sleep 4; $events = @(Get-WinEvent -FilterHashtable $filter) } until ($events.Count -eq $before)
$byId = $events | Group-Object Id -AsHashTable
$refusals = @($events | Where-Object { $_.Id -ge 4001 -and $_.Id -le 4016 })
$tried = @($events | Where-Object { $_.Id -eq 2001 })
$bad = 0

# The count: the same Event IDs and numbers.
$shown = @{}
& "$audit\count-events.ps1" | Out-String -Stream | ForEach-Object { $_; if ($_ -match '^\s*(\d+)\s+(\d+)\s*$') { $shown[[int]$Matches[1]] = [int]$Matches[2] } }
foreach ($id in $byId.Keys) { if ($shown[$id] -ne $byId[$id].Count) { $bad++; "WRONG count for $id" } }
if ($shown.Count -ne $byId.Count) { $bad++; 'WRONG number of Event IDs' }

# The export: one row for each event, in the same order, with every value unchanged.
& "$audit\export-events.ps1"
$rows = @(Import-Csv .\bpftpserver-events.csv -Encoding UTF8)
$events = @($events | Where-Object { $_.Id -ge 2002 -and $_.Id -le 4016 })
if ($rows.Count -ne $events.Count) { throw "$($rows.Count) rows for $($events.Count) events" }
$names = 'User', 'ClientIP', 'SessionID', 'Path', 'Detail', 'Result'
$sum = @{}
for ($i = 0; $i -lt $rows.Count; $i++) {
    $r = $rows[$i]
    $xml = [xml]$events[$i].ToXml()
    $value = @{}
    foreach ($data in $xml.GetElementsByTagName('Data')) { $value[$data.GetAttribute('Name')] = $data.InnerText }
    $wanted = @(([string]$xml.Event.System.TimeCreated.SystemTime).Substring(0, 19) + 'Z') + [string]$events[$i].Id + @($names | ForEach-Object { $value[$_] })
    $got = $r.TimeUTC, $r.EventID, $r.User, $r.ClientIP, $r.Session, $r.Path, $r.Detail, $r.Result
    $line = '{0} {1}' -f $r.EventID, $r.Result
    for ($k = 0; $k -lt $wanted.Count; $k++) { if ([string]$got[$k] -cne [string]$wanted[$k]) { $bad++; "WRONG $line, column $($k): [$($got[$k])] for [$($wanted[$k])]" } }
    $sum[$line] = 1 + $sum[$line]
}
$sum.GetEnumerator() | Sort-Object Name | ForEach-Object { '{0,5} rows  {1}' -f $_.Value, $_.Name }
'Transfers, newest first:'
$rows | Where-Object { $_.EventID -in 3002, 3003, 3012, 3013 } | ForEach-Object { '  {0} {1,-8} {2}' -f $_.EventID, $_.Result, (Split-Path $_.Path -Leaf) }
'Refusals, newest first: Event ID, user, address, path, detail'
$refusals | ForEach-Object { $v = @($_.Properties.Value); '  {0}  {1}' -f $_.Id, (($v[0], $v[1], $v[3], $v[4]) -join ' | ') }
'Connections (2001) by address'
$tried | Group-Object { $_.Properties[1].Value } | ForEach-Object { '  {0,3}  {1}' -f $_.Count, $_.Name }
foreach ($id in $Needed) { if (-not $byId.ContainsKey($id)) { $bad++; "WRONG: no event $id" } }
$csv = [IO.File]::ReadAllText((Join-Path $work 'bpftpserver-events.csv'))
if (-not $env:RECIPE_PASSWORD -or $csv.Contains($env:RECIPE_PASSWORD)) { throw 'the password is in the CSV file' }
if ($bad) { throw "$bad wrong" }
"Every one of the $($rows.Count) rows is the same as its event"
