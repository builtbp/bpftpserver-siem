# Installs the BulletProof FTP Server build that customers can download, without prompts.
# Only for a throwaway machine: it installs software and changes the hosts file.
param(
    [string]$Url = 'https://download.builtbp.com/files/bpftpserver_install-2027.0.0.1-BETA-20261205.exe',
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
"SHA-256: $((Get-FileHash $setup -Algorithm SHA256).Hash)"
"Signature: $($sig.Status), signed by $($sig.SignerCertificate.GetNameInfo('SimpleName', $false))"
if ($sig.Status -ne 'Valid') { throw 'the installer is not validly signed' }

# GitHub's image lets ordinary users change some system folders, and Setup refuses to install below
# such a folder. Take those rights away again, as on a normal Windows.
$admins = 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$change = [Security.AccessControl.FileSystemRights]'Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
foreach ($folder in 'C:', ${env:ProgramFiles(x86)}) {
    $acl = [IO.DirectoryInfo]::new($folder).GetAccessControl('Access')
    $loose = @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]) |
               Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $admins -and ($_.FileSystemRights -band $change) })
    foreach ($rule in $loose) {
        [void]$acl.RemoveAccessRuleSpecific($rule)
        "Folder rights: $folder no longer gives $($rule.IdentityReference.Translate([Security.Principal.NTAccount]).Value) '$($rule.FileSystemRights)'"
    }
    if ($loose) { [IO.DirectoryInfo]::new($folder).SetAccessControl($acl) } else { "Folder rights: $folder is fine" }
}

# This copy never asks the live site for updates.
Add-Content "$env:windir\System32\drivers\etc\hosts" "`r`n127.0.0.1 bpftpserver.com www.bpftpserver.com beta.bpftpserver.com"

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
"dir=$dir" >> $env:GITHUB_OUTPUT
