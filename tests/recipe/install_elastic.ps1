# Starts Elasticsearch on the throwaway machine as it comes: encryption, a private authority and passwords on.
param([string]$Version = '9.6.0', [string]$Root = 'C:\recipe\elastic')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force $Root | Out-Null
foreach ($file in "elasticsearch/elasticsearch-$Version-windows-x86_64.zip", "beats/winlogbeat/winlogbeat-$Version-windows-x86_64.zip") {
    $zip = Join-Path $Root (Split-Path $file -Leaf)
    Invoke-WebRequest "https://artifacts.elastic.co/downloads/$file" -OutFile $zip
    $wanted = (Invoke-RestMethod "https://artifacts.elastic.co/downloads/$file.sha512").Trim().Split(' ')[0]
    if ((Get-FileHash $zip -Algorithm SHA512).Hash -ne $wanted) { throw "wrong checksum: $zip" }
    tar -xf $zip -C $Root
    if ($LASTEXITCODE) { throw "could not extract $zip" }
    "Downloaded, checksum correct: $(Split-Path $zip -Leaf)"
}
$es = Join-Path $Root "elasticsearch-$Version"
Add-Content "$es\config\elasticsearch.yml" "`ncluster.routing.allocation.disk.threshold_enabled: false"
$env:ES_JAVA_OPTS = '-Xms1g -Xmx1g'
Start-Process "$es\bin\elasticsearch.bat" -WindowStyle Hidden -RedirectStandardOutput "$Root\elasticsearch.log" -RedirectStandardError "$Root\elasticsearch.err"
$clock = [Diagnostics.Stopwatch]::StartNew()
do {
    Start-Sleep 3
    $code = try { (Invoke-WebRequest 'https://localhost:9200' -SkipCertificateCheck -SkipHttpErrorCheck -TimeoutSec 5).StatusCode } catch { 0 }
} until ($code -eq 401 -or $clock.Elapsed.TotalSeconds -gt 240)
if ($code -ne 401) { Get-Content "$Root\elasticsearch.log", "$Root\elasticsearch.err" -Tail 40; throw 'Elasticsearch did not start' }
"Elasticsearch answers after $([int]$clock.Elapsed.TotalSeconds) s"
$password = (& "$es\bin\elasticsearch-reset-password.bat" -u elastic -b -s | Select-Object -Last 1).Trim()
if ($password.Length -lt 12) { throw 'no password for the elastic user' }
"::add-mask::$password"
"ES_PASSWORD=$password" >> $env:GITHUB_ENV
"ES_CA_FILE=$es\config\certs\http_ca.crt" >> $env:GITHUB_ENV
"WINLOGBEAT_FILES=$Root\winlogbeat-$Version-windows-x86_64" >> $env:GITHUB_ENV
