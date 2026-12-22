# Makes the refusals that the page names, over FTP. Each group needs its own settings, so the throwaway
# server is stopped, its settings file is changed, and it is started again.
param([Parameter(Mandatory)][string]$Dir, [string]$Root = 'C:\recipe\server')
$ErrorActionPreference = 'Stop'
$settings = Join-Path $Root 'settings'

function Stop-Server { Start-Sleep 3; Stop-Process -Name bpftpserver -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }
function Set-Setting {
    python "$PSScriptRoot\set_setting.py" "$settings\bpftpserver.ini" @args
    if ($LASTEXITCODE) { throw 'could not change the settings' }
}
function Start-Traffic([string]$Group) {
    & "$PSScriptRoot\..\recipe\start_server.ps1" -Dir $Dir -Root $Root
    python "$PSScriptRoot\refusals.py" $Group
    if ($LASTEXITCODE) { throw "the refusals of '$Group' are wrong" }
    Stop-Server
}

Stop-Server
# This account may upload to the top folder and list it, and nothing else.
$out = & "$Dir\bpftpserver-adduser.exe" "--storagepath=$settings\" '-name=recipe-drop' -enabled '-login=recipe-drop' "-pswd=$env:RECIPE_PASSWORD" "-access=$Root\home\,WL" 2>&1
if ($LASTEXITCODE) { $out | Select-Object -First 5; throw 'the account recipe-drop was not added' }
Start-Traffic files

Set-Setting FtpServer MaxUser=1 SameIPconnection=1 Hammer_BlockIP=1 Hammer_MaxConnections=3
Set-Setting BannedIP IP0=-127.0.0.2
Start-Traffic connections

Set-Setting FtpServer Closed=1
Start-Traffic closed
