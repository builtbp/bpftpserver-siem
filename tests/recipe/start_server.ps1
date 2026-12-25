# Starts the server on this settings folder and waits until it answers.
param([Parameter(Mandatory)][string]$Dir, [string]$Root = 'C:\recipe\server', [string]$Settings = "$Root\settings")
$ErrorActionPreference = 'Stop'
$wanted = @(26121) + @(if ($env:RECIPE_PROTOCOLS -match 'SFTP') { 26222 })
if (-not (Test-Path $Root)) {
    python "$PSScriptRoot\recipe_settings.py" $Root $Settings
    if ($LASTEXITCODE) { throw 'could not write the settings' }
    # The product's own tool adds the accounts. The password is random and only on this machine.
    foreach ($user in @('recipe-user', 'RWDAMLSK'), @('recipe-reader', 'RLS')) {
        $out = & "$Dir\bpftpserver-adduser.exe" "--storagepath=$settings\" "-name=$($user[0])" -enabled "-login=$($user[0])" "-pswd=$env:RECIPE_PASSWORD" "-access=$Root\home\,$($user[1])" 2>&1
        if ($LASTEXITCODE -or -not (Select-String -Path "$settings\bpftpserver-users.ini" -Pattern "^Login=$($user[0])$" -Quiet)) { $out | Select-Object -First 5; throw "the account $($user[0]) was not added" }
    }
    # That tool leaves SFTP off. With these lines the accounts take a password there, and a key. They have no key, so every key is a failed login.
    $users, $sftp = "$Settings\bpftpserver-users.ini", @('SFTPEnable=1', 'MethodOptionsPassword=1', 'MethodOptionsPublicKey=1')
    $lines = @(Get-Content $users) -notmatch '^(SFTPEnable|MethodOptionsPassword|MethodOptionsPublicKey)='
    $lines | ForEach-Object { $_; if ($_ -like 'Login=*') { $sftp } } | Set-Content $users
}
$p = Start-Process "$Dir\bpftpserver.exe" -ArgumentList "`"--storagepath=$Settings`"" -PassThru
$clock = [Diagnostics.Stopwatch]::StartNew()
do {
    Start-Sleep 2
    $ports = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object LocalPort -in $wanted | Select-Object -ExpandProperty LocalPort -Unique)
} until ($ports.Count -eq $wanted.Count -or $p.HasExited -or $clock.Elapsed.TotalSeconds -gt 150)
"Program: $Dir\bpftpserver.exe; listening on: $(($ports | Sort-Object) -join ', '); running: $(-not $p.HasExited); waited $([int]$clock.Elapsed.TotalSeconds) s"
if ($ports.Count -ne $wanted.Count) { throw 'the server did not start listening' }
