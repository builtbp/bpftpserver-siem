# Ends the running server with its own command, so it still sends what waits. A click on the X of its window would ask first.
param([Parameter(Mandatory)][string]$Dir)
$ErrorActionPreference = 'Stop'
$server = Get-Process bpftpserver
Start-Process "$Dir\bpftpserver.exe" -ArgumentList '/exit' -Wait
if (-not $server.WaitForExit(60000)) { throw 'the server did not end' }
'The server has ended.'
