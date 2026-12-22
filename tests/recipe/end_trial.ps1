# Limited mode (5002): sets this throwaway machine's clock forward past the trial, starts the server and
# waits for the event. Then it waits until every event has arrived, and only then sets the clock back:
# after that, Splunk's searches do not return the newest events. -Check is splunk.py or elastic.py.
param([Parameter(Mandatory)][string]$Dir, [Parameter(Mandatory)][string]$Check, [int]$Days = 40)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'This is for a throwaway GitHub Actions machine only.' }
$filter = @{ LogName = 'Application'; ProviderName = 'BulletProof FTP Server'; Id = 5002 }
Set-Date -Adjust (New-TimeSpan -Days $Days) | Out-Null
try {
    $p = Start-Process "$Dir\bpftpserver.exe" -ArgumentList '--storagepath=C:\recipe\server\settings' -PassThru
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do { Start-Sleep 2; $found = Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue }
    until ($found -or $clock.Elapsed.TotalSeconds -gt 90)
    Stop-Process $p -Force
    if (-not $found) { throw 'no limited mode event' }
    "Trial ended, event 5002 after $([int]$clock.Elapsed.TotalSeconds) s: $(([xml]$found[0].ToXml()).Event.EventData.Data.'#text')"
    & "$PSScriptRoot\list_events.ps1"
    python "$PSScriptRoot\$Check" wait C:\recipe
    if ($LASTEXITCODE) { throw 'not every event arrived' }
}
finally { Set-Date -Adjust (New-TimeSpan -Days (-$Days)) | Out-Null }
