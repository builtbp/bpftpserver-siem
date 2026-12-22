# Limited mode (5002): sets this throwaway machine's clock forward past the trial, starts the server,
# waits for the event, and sets the clock back.
param([Parameter(Mandatory)][string]$Dir, [int]$Days = 40)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'This is for a throwaway GitHub Actions machine only.' }
# The Splunk forwarder is stopped while the clock is wrong. When it ran, the last events before the clock
# went back did not always arrive.
$forwarder = Get-Service SplunkForwarder -ErrorAction SilentlyContinue
if ($forwarder) { Stop-Service SplunkForwarder }
$filter = @{ LogName = 'Application'; ProviderName = 'BulletProof FTP Server'; Id = 5002 }
Set-Date -Adjust (New-TimeSpan -Days $Days) | Out-Null
try {
    $p = Start-Process "$Dir\bpftpserver.exe" -ArgumentList '--storagepath=C:\recipe\server\settings' -PassThru
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do { Start-Sleep 2; $found = Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue }
    until ($found -or $clock.Elapsed.TotalSeconds -gt 90)
    Stop-Process $p -Force
}
finally { Set-Date -Adjust (New-TimeSpan -Days (-$Days)) | Out-Null }
if ($forwarder) { Start-Service SplunkForwarder }
if (-not $found) { throw 'no limited mode event' }
"Trial ended, event 5002 after $([int]$clock.Elapsed.TotalSeconds) s: $(([xml]$found[0].ToXml()).Event.EventData.Data.'#text')"
