# Steps 2 to 4 of a README: the API keys, the program with our settings, and the keystore.
#   elastic/README.md:           install_beat.ps1 -Beat Winlogbeat -Settings elastic\winlogbeat\winlogbeat.yml -Keys elastic.py
#   elastic/json-log/README.md:  install_beat.ps1 -Beat Filebeat -Settings elastic\json-log\filebeat.yml -Keys elastic_json.py
# "keystore add" normally asks for each value. Here each one comes from a file with no line break,
# read by cmd, because a PowerShell pipe would add a line break to the value.
param([Parameter(Mandatory)][string]$Beat, [Parameter(Mandatory)][string]$Settings, [Parameter(Mandatory)][string]$Keys)
$ErrorActionPreference = 'Stop'
$repo = Split-Path (Split-Path $PSScriptRoot)
$folder = "C:\Program Files\$Beat"
$program = "$folder\$($Beat.ToLower()).exe"
$values = 'C:\recipe\keystore'
New-Item -ItemType Directory -Force $values | Out-Null
python "$PSScriptRoot\$Keys" keys $values
if ($LASTEXITCODE) { throw 'no API keys' }
[IO.File]::WriteAllText("$values\ES_HOST", 'localhost')
$ca = [Security.Cryptography.X509Certificates.X509Certificate2]::new($env:ES_CA_FILE)
[IO.File]::WriteAllText("$values\ES_CA_FINGERPRINT", $ca.GetCertHashString('SHA256'))

Copy-Item $env:BEAT_FILES $folder -Recurse
Copy-Item "$repo\$Settings" $folder
Set-Location $folder
& $program keystore create
foreach ($name in 'ES_HOST', 'ES_API_KEY', 'ES_CA_FINGERPRINT') {
    cmd /c "`"$program`" keystore add $name --stdin < $values\$name"
    if ($LASTEXITCODE) { throw "could not store $name" }
}
Remove-Item "$values\ES_*"  # step 5 of elastic/README.md needs the second key
