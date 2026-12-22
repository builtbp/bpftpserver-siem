# Setup refuses to install below a folder that users other than administrators can rename or replace.
# GitHub's image has such folders. This takes those rights away and leaves read, as on a normal
# Windows. The rule is Setup's own. SetFileSecurity changes the folder alone, not all files below it.
param([Parameter(Mandatory)][string[]]$Folder)
$ErrorActionPreference = 'Stop'
$sid = [Security.Principal.SecurityIdentifier]
$admins = 'S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$loose = { $_.AccessControlType -eq 'Allow' -and -not ($_.PropagationFlags -band 2) -and $_.IdentityReference.Value -notin $admins -and ([int64]$_.FileSystemRights -band 0x500D0040) }
Add-Type -Namespace Recipe -Name Folder -MemberDefinition '[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern bool SetFileSecurity(string name, int info, byte[] descriptor);'
foreach ($path in $Folder) {
    $acl = Get-Acl -LiteralPath $path
    if ($acl.GetOwner($sid).Value -notin $admins) {
        "Folder rights: $path belonged to $($acl.Owner)"
        icacls $path /setowner '*S-1-5-32-544' /Q | Out-Null
        $acl = Get-Acl -LiteralPath $path
    }
    foreach ($rule in @($acl.GetAccessRules($true, $false, $sid) | Where-Object $loose)) {
        "Folder rights: $path gave $($rule.IdentityReference.Value) '$($rule.FileSystemRights)'"
        $acl.RemoveAccessRuleSpecific($rule)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($rule.IdentityReference, 'ReadAndExecute', $rule.InheritanceFlags, $rule.PropagationFlags, 'Allow'))
    }
    if (-not [Recipe.Folder]::SetFileSecurity($path, 4, $acl.GetSecurityDescriptorBinaryForm())) { throw "could not change the rights on $path" }
    $acl = Get-Acl -LiteralPath $path
    if ($acl.GetOwner($sid).Value -notin $admins -or ($acl.GetAccessRules($true, $true, $sid) | Where-Object $loose)) {
        icacls $path
        throw "users other than administrators can still change $path"
    }
    "Folder rights: only administrators can change $path"
}
