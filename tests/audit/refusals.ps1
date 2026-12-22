# Makes the refusals that the page names, over FTP. Each group needs its own settings, so the throwaway
# server is stopped, its settings files are changed, and it is started again.
param([Parameter(Mandatory)][string]$Dir, [string]$Root = 'C:\recipe\server')
$ErrorActionPreference = 'Stop'
$settings = Join-Path $Root 'settings'

function Stop-Server { Start-Sleep 3; Stop-Process -Name bpftpserver -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }
function Set-Setting([string]$File) {
    python "$PSScriptRoot\set_setting.py" (Join-Path $settings $File) @args
    if ($LASTEXITCODE) { throw 'could not change the settings' }
}
function Start-Traffic([string]$Group) {
    & "$PSScriptRoot\..\recipe\start_server.ps1" -Dir $Dir -Root $Root
    python "$PSScriptRoot\refusals.py" $Group
    if ($LASTEXITCODE) { throw "the refusals of '$Group' are wrong" }
    Stop-Server
}

Stop-Server
Start-Traffic changes

# Now the same account may upload to its top folder and list it, and nothing else.
Set-Setting bpftpserver-users.ini recipe-reader Attr0=WL
Start-Traffic reads

Set-Setting bpftpserver.ini FtpServer MaxUser=1 SameIPconnection=1 Hammer_BlockIP=1 Hammer_MaxConnections=3
Set-Setting bpftpserver.ini BannedIP IP0=-127.0.0.2
Start-Traffic connections

Set-Setting bpftpserver.ini FtpServer Closed=1
Start-Traffic closed
