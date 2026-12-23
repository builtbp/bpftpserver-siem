# Starts Elasticsearch on the throwaway machine as it comes: encryption, a private authority and passwords on.
# Also downloads the Beat that sends the events.
param([Parameter(Mandatory)][string]$Beat, [string]$Version = '9.6.0', [string]$Root = 'C:\recipe\elastic')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force $Root | Out-Null
$Beat = $Beat.ToLower()
foreach ($file in "elasticsearch/elasticsearch-$Version-windows-x86_64.zip", "beats/$Beat/$Beat-$Version-windows-x86_64.zip") {
    $zip = Join-Path $Root (Split-Path $file -Leaf)
    & "$PSScriptRoot\download.ps1" "https://artifacts.elastic.co/downloads/$file" $zip
    & "$PSScriptRoot\download.ps1" "https://artifacts.elastic.co/downloads/$file.sha512" "$zip.sha512"
    $wanted = (Get-Content "$zip.sha512" -Raw).Trim().Split(' ')[0]
    if ((Get-FileHash $zip -Algorithm SHA512).Hash -ne $wanted) { throw "wrong checksum: $zip" }
    tar -xf $zip -C $Root
    if ($LASTEXITCODE) { throw "could not extract $zip" }
    "Downloaded, checksum correct: $(Split-Path $zip -Leaf)"
}
$es = Join-Path $Root "elasticsearch-$Version"
Add-Content "$es\config\elasticsearch.yml" "`ncluster.routing.allocation.disk.threshold_enabled: false"
Set-Content "$es\config\jvm.options.d\recipe.options" "-Xms1g`n-Xmx1g"
# Windows starts it, so it keeps running when this step of the workflow ends.
$started = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = "cmd.exe /c `"`"$es\bin\elasticsearch.bat`" > `"$Root\elasticsearch.log`" 2>&1`"" }
if ($started.ReturnValue) { throw "could not start Elasticsearch: $($started.ReturnValue)" }
$clock = [Diagnostics.Stopwatch]::StartNew()
do {
    Start-Sleep 3
    $code = try { (Invoke-WebRequest 'https://localhost:9200' -SkipCertificateCheck -SkipHttpErrorCheck -TimeoutSec 5).StatusCode } catch { 0 }
} until ($code -eq 401 -or $clock.Elapsed.TotalSeconds -gt 240)
if ($code -ne 401) { throw 'Elasticsearch did not start' }
"Elasticsearch answers after $([int]$clock.Elapsed.TotalSeconds) s"
$password = (& "$es\bin\elasticsearch-reset-password.bat" -u elastic -b -s | Select-Object -Last 1)
if ($LASTEXITCODE -or "$password" -notmatch '^\S{12,}$') { throw 'no password for the elastic user' }
"::add-mask::$password"
"ES_PASSWORD=$password" >> $env:GITHUB_ENV
"ES_CA_FILE=$es\config\certs\http_ca.crt" >> $env:GITHUB_ENV
"BEAT_FILES=$Root\$Beat-$Version-windows-x86_64" >> $env:GITHUB_ENV
