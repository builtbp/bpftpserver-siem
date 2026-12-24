# Steps 2 to 4 of splunk/README.md: Splunk Enterprise with its trial license, the add-on and a Universal Forwarder.
# Both programs are on this one machine, so the forwarder gets its own management port. The steps of
# splunk/json-log/README.md are the same with another inputs.conf (-Inputs), and splunk/https/README.md needs no forwarder (-Inputs '').
param([string]$Inputs = 'splunk\forwarder\inputs.conf', [string]$Version = '10.9.0.3', [string]$Build = 'ea9017c935fa', [string]$Root = 'C:\recipe\splunk')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'This is for a throwaway GitHub Actions machine only.' }
$repo = Split-Path (Split-Path $PSScriptRoot)
New-Item -ItemType Directory -Force $Root | Out-Null

function Install-Msi([string]$Product, [string]$Name, [string[]]$Options) {
    $file = "$Name-$Version-$Build-windows-x64.msi"
    $url = "https://download.splunk.com/products/$Product/releases/$Version/windows/$file"
    & "$PSScriptRoot\download.ps1" $url "$Root\$file"
    & "$PSScriptRoot\download.ps1" "$url.sha512" "$Root\$file.sha512"
    $wanted = (Get-Content "$Root\$file.sha512" -Raw).Trim().Split(' ')[-1]
    if ((Get-FileHash "$Root\$file" -Algorithm SHA512).Hash -ne $wanted) { throw "wrong checksum: $file" }
    $p = Start-Process msiexec -ArgumentList (@('/i', "$Root\$file", 'AGREETOLICENSE=Yes') + $Options + @('/quiet', '/l*v', "$Root\$Name.log")) -Wait -PassThru
    if ($p.ExitCode) { throw "$file was not installed: $($p.ExitCode)" }
    "Installed, checksum correct: $file"
}
function Invoke-Splunk {
    & 'C:\Program Files\Splunk\bin\splunk.exe' @args -auth "admin:$password"
    if ($LASTEXITCODE) { throw "splunk $($args[0..1]) failed" }
}

$password = -join ((1..24) | ForEach-Object { [char](Get-Random -InputObject (48..57 + 65..90 + 97..122)) })
"::add-mask::$password"
"SPLUNK_PASSWORD=$password" >> $env:GITHUB_ENV
Install-Msi splunk splunk 'SPLUNKUSERNAME=admin', "SPLUNKPASSWORD=$password", 'LAUNCHSPLUNK=1'
$clock = [Diagnostics.Stopwatch]::StartNew()
do { Start-Sleep 3; $up = Get-NetTCPConnection -State Listen -LocalPort 8089 -ErrorAction SilentlyContinue } until ($up -or $clock.Elapsed.TotalSeconds -gt 240)
Invoke-Splunk add index bpftpserver
Invoke-Splunk enable listen 9997

if ($Inputs) {
    Install-Msi universalforwarder splunkforwarder 'GENRANDOMPASSWORD=1', 'LAUNCHSPLUNK=0'
    $forwarder = 'C:\Program Files\SplunkUniversalForwarder\etc'
    $app = "$forwarder\apps\bpftpserver_inputs\local"
    New-Item -ItemType Directory -Force $app | Out-Null
    Copy-Item "$repo\$Inputs" $app
    $output = [regex]::Match((Get-Content "$repo\splunk\README.md" -Raw), '(?ms)^```ini\r?\n(\[tcpout\].*?)^```').Groups[1].Value
    if ($output -notmatch 'SPLUNK-HOST') { throw 'no outputs.conf in splunk/README.md' }
    Set-Content "$app\outputs.conf" $output.Replace('SPLUNK-HOST', 'localhost')
    Set-Content "$forwarder\system\local\web.conf" "[settings]`r`nmgmtHostPort = 127.0.0.1:8090"
}

python "$repo\tools\package_splunk_ta.py" --out-dir "$Root\dist"
if ($LASTEXITCODE) { throw 'no package' }
Invoke-Splunk install app (Get-Item "$Root\dist\TA-bpftpserver-*.tgz").FullName
Restart-Service Splunkd
if ($Inputs) { Start-Service SplunkForwarder }
Get-Service Splunk* | ForEach-Object { "$($_.DisplayName): $($_.Status)" }
