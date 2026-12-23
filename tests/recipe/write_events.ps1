# Events that this build's trial cannot cause: a ban needs a paid license, FTPS and SFTP are off, and
# admin changes, the state of the logs and the server's own alerts came later. The test writes them to the Windows log itself, in the server's format,
# with made-up values. The allowed address [+...] and the refused SSH keys must not raise an alert.
$ErrorActionPreference = 'Stop'
$log = [Diagnostics.EventLog]::new('Application', '.', 'BulletProof FTP Server')
function Write-One([int]$Id, [int]$Category, [string]$Level, [string[]]$Values) {
    $log.WriteEvent([Diagnostics.EventInstance]::new($Id, $Category, $Level), [object[]]$Values)
    "Written by the test: $Id"
}
Write-One 4015 4 Warning '', '', '', '', 'BAN-IP: [-203.0.113.7] was added to the ban-ip-list.', '', ''
Write-One 4015 4 Warning '', '', '', '', 'BAN-IP: [+203.0.113.8] was added to the ban-ip-list.', '', ''
if ($env:RECIPE_PROTOCOLS -notmatch 'FTPS') { Write-One 6001 6 Error '', '203.0.113.7', '000001', '', 'FTPS-ERROR: the handshake failed', '', 'failure' }
if ($env:RECIPE_PROTOCOLS -notmatch 'SFTP') {
    Write-One 6002 6 Error '', '', '', '', 'SFTP-ERROR: SFTP connection from IP:[203.0.113.7] HostName:[host.example.net] refused by the banned-IP list.', '', 'failure'
    foreach ($user in (@('build') * 10) + @('deploy', 'backup', 'reports', 'mirror')) {
        Write-One 2003 2 Warning $user, '203.0.113.9', '', '', "Invalid Public-Key submitted for user:[$user] IP:[203.0.113.9] Port:[50022]", 'SFTP', 'publickey', 'failure'
    }
}
Write-One 8001 9 Information 'EXAMPLE\administrator', 'EXAMPLE-PC', 'local console', 'console', 'Connections', 'FtpServer/Port', 'changed', '"21"', '"2121"'
Write-One 8002 8 Warning 'Syslog stopped working at 2026-12-22 09:02:11 (connection refused). 12 records are waiting.', 'syslog', 'failed', '8230', '12', '0', '0', '64', 'connection refused', ''
Write-One 8003 8 Information 'Syslog works again. It had stopped at 2026-12-22 09:02:11 for 1 minute (connection refused). No record was lost.', 'syslog', 'working', '8245', '0', '0', '0', '71', 'connection refused', ''
Write-One 8004 8 Information 'Heartbeat: Windows Event Log is working. Since the server started: 1234 written, 0 waiting, 0 lost. Version 2027.0.0.1.', 'eventlog', 'working', '1234', '0', '0', '', '', '', '2027.0.0.1'
Write-One 8005 8 Warning 'Log shipping: the collector refused 2 events (logs.example.com did not accept the request (status 400)). They are kept and tried again later.', 'https', 'working', '8260', '2', '0', '0', '', 'logs.example.com did not accept the request (status 400)', ''
# The server's own alerts, from the samples.
foreach ($line in Get-Content "$PSScriptRoot\..\..\samples\eventlog\security-alerts.xml") {
    $sample = ([xml]$line).Event
    Write-One $sample.System.EventID $sample.System.Task Warning $sample.EventData.Data.InnerText
}
