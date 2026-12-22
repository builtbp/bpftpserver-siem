# Installs the BulletProof FTP Server build that customers can download, without prompts.
# Only for a throwaway machine: it installs software and changes the hosts file.
param(
    [string]$Url = 'https://download.builtbp.com/files/bpftpserver_install-2027.0.0.1-BETA-20261205.exe',
    [string]$Sha256 = 'A9DB0DC1D9B1BA8D907262ADA401D50A269D1AF89BE48B9056F8F3D80AF4DA0A',
    [string]$Root = 'C:\recipe'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'This is for a throwaway GitHub Actions machine only.' }

New-Item -ItemType Directory -Force $Root | Out-Null
$setup = Join-Path $Root 'setup.exe'
Invoke-WebRequest $Url -OutFile $setup -UseBasicParsing
$sig = Get-AuthenticodeSignature $setup
"Installer: $(Split-Path $Url -Leaf)"
$hash = (Get-FileHash $setup -Algorithm SHA256).Hash
"SHA-256: $hash"
"Signature: $($sig.Status), signed by $($sig.SignerCertificate.GetNameInfo('SimpleName', $false))"
if ($hash -ne $Sha256) { throw 'this is not the installer this test was written for' }
if ($sig.Status -ne 'Valid') { throw 'the installer is not validly signed' }

# This copy never asks the live site for updates.
Add-Content "$env:windir\System32\drivers\etc\hosts" "`r`n127.0.0.1 bpftpserver.com www.bpftpserver.com beta.bpftpserver.com"

# Setup checks its folders with Windows PowerShell. Started from PowerShell 7 it inherits that version's
# module path, the check cannot run, and Setup stops with a message about folder rights.
$env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
$p = Start-Process $setup -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$Root\setup.log" -PassThru
if (-not $p.WaitForExit(600000)) { throw 'setup did not finish in 10 minutes' }
"Setup exit code: $($p.ExitCode)"
if ($p.ExitCode -ne 0) { Get-Content "$Root\setup.log" -Tail 30; throw 'setup failed' }

$app = (Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -like 'BulletProof FTP Server*' } | Select-Object -First 1)
if (-not $app) { throw 'the installed program is not listed in Windows' }
$dir = $app.InstallLocation.TrimEnd('\')
"Installed: $($app.DisplayName) $($app.DisplayVersion) in $dir"
"Program version: $((Get-Item "$dir\bpftpserver.exe").VersionInfo.FileVersion)"

# The installer registers the event names that Winlogbeat and the other collectors read.
$provider = Get-WinEvent -ListProvider 'BulletProof FTP Server'
$failed = $provider.Events | Where-Object Id -eq 2003 | Select-Object -First 1
"Event provider: $(@($provider.Events).Count) events registered; 2003 has " + (([xml]$failed.Template).template.data.name -join ', ')
"SERVER_DIR=$dir" >> $env:GITHUB_ENV
