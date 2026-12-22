# Events that this build's trial cannot cause: a ban needs a paid license, FTPS and SFTP are off, and
# admin changes came later. The test writes them to the Windows log itself, in the server's format,
# with made-up values.
$ErrorActionPreference = 'Stop'
$log = [Diagnostics.EventLog]::new('Application', '.', 'BulletProof FTP Server')
function Write-One([int]$Id, [int]$Category, [string]$Level, [string[]]$Values) {
    $log.WriteEvent([Diagnostics.EventInstance]::new($Id, $Category, $Level), [object[]]$Values)
    "Written by the test: $Id"
}
Write-One 4015 4 Warning '', '', '', '', 'BAN-IP: [-203.0.113.7] was added to the ban-ip-list.', '', ''
if ($env:RECIPE_PROTOCOLS -notmatch 'FTPS') { Write-One 6001 6 Error '', '203.0.113.7', '000001', '', 'FTPS-ERROR: the handshake failed', '', 'failure' }
if ($env:RECIPE_PROTOCOLS -notmatch 'SFTP') { Write-One 6002 6 Error '', '203.0.113.7', '000002', '', 'SFTP-ERROR: the handshake failed', '', 'failure' }
Write-One 8001 9 Information 'EXAMPLE\administrator', 'EXAMPLE-PC', 'local console', 'console', 'Connections', 'FtpServer/Port', 'changed', '"21"', '"2121"'
