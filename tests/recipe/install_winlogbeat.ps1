# Steps 2 to 4 of elastic/README.md: the API keys, the program with our settings, and the keystore.
# "keystore add" normally asks for each value. Here each one comes from a file with no line break,
# read by cmd, because a PowerShell pipe would add a line break to the value.
$ErrorActionPreference = 'Stop'
$repo = Split-Path (Split-Path $PSScriptRoot)
$values = 'C:\recipe\keystore'
New-Item -ItemType Directory -Force $values | Out-Null
python "$PSScriptRoot\elastic.py" keys $values
if ($LASTEXITCODE) { throw 'no API keys' }
[IO.File]::WriteAllText("$values\ES_HOST", 'localhost')
$ca = [Security.Cryptography.X509Certificates.X509Certificate2]::new($env:ES_CA_FILE)
[IO.File]::WriteAllText("$values\ES_CA_FINGERPRINT", $ca.GetCertHashString('SHA256'))

Copy-Item $env:WINLOGBEAT_FILES 'C:\Program Files\Winlogbeat' -Recurse
Copy-Item "$repo\elastic\winlogbeat\winlogbeat.yml" 'C:\Program Files\Winlogbeat\winlogbeat.yml'
Set-Location 'C:\Program Files\Winlogbeat'
.\winlogbeat.exe keystore create
foreach ($name in 'ES_HOST', 'ES_API_KEY', 'ES_CA_FINGERPRINT') {
    cmd /c ".\winlogbeat.exe keystore add $name --stdin < $values\$name"
    if ($LASTEXITCODE) { throw "could not store $name" }
}
Remove-Item "$values\ES_*"  # step 5 needs the second key
