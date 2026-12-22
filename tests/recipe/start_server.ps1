# Starts the server on its own settings folder and waits until it answers.
param([Parameter(Mandatory)][string]$Dir, [string]$Root = 'C:\recipe\server', [string]$User = 'recipe-user')
$ErrorActionPreference = 'Stop'
$settings = Join-Path $Root 'settings'
$wanted = @(26121) + @(if ($env:RECIPE_PROTOCOLS -match 'SFTP') { 26222 })
if (-not (Test-Path $Root)) {
    python "$PSScriptRoot\recipe_settings.py" $Root
    if ($LASTEXITCODE) { throw 'could not write the settings' }
    # The product's own tool adds the account. The password is random and only on this machine.
    $out = & "$Dir\bpftpserver-adduser.exe" "--storagepath=$settings\" "-name=$User" -enabled "-login=$User" "-pswd=$env:RECIPE_PASSWORD" "-access=$Root\home\,RWDAMLSK" 2>&1
    "Add user: exit code $LASTEXITCODE"
    if (-not (Select-String -Path "$settings\bpftpserver-users.ini" -Pattern "^Login=$User$" -Quiet)) { $out | Select-Object -First 5; throw 'the test account was not added' }
}
$p = Start-Process "$Dir\bpftpserver.exe" -ArgumentList "--storagepath=$settings" -PassThru
$clock = [Diagnostics.Stopwatch]::StartNew()
do {
    Start-Sleep 2
    $ports = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object LocalPort -in $wanted | Select-Object -ExpandProperty LocalPort -Unique)
} until ($ports.Count -eq $wanted.Count -or $p.HasExited -or $clock.Elapsed.TotalSeconds -gt 150)
"Program: $Dir\bpftpserver.exe; listening on: $(($ports | Sort-Object) -join ', '); running: $(-not $p.HasExited); waited $([int]$clock.Elapsed.TotalSeconds) s"
if ($ports.Count -ne $wanted.Count) { throw 'the server did not start listening' }
