# Lists the server's events in the Windows log. Saves them, one per line as XML, and the value names that
# the installer registered. No event may contain the account's password.
param([string]$Out = 'C:\recipe')
$ErrorActionPreference = 'Stop'
# Windows shows an event a moment after it was written, so read until the number stays the same.
$events = @()
do {
    $before = $events.Count
    Start-Sleep 4
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'BulletProof FTP Server' })
} until ($events.Count -eq $before)
$xml = [string[]]($events | ForEach-Object { $_.ToXml() })
[IO.File]::WriteAllLines("$Out\events.xml", $xml)
$events | ForEach-Object {
    $named = @(([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_ -is [Xml.XmlElement] -and $_.HasAttribute('Name') }).Count
    [pscustomobject]@{ Id = $_.Id; Names = if ($named) { 'values with names' } else { 'values without names' } }
} | Group-Object Id, Names | Sort-Object Name | ForEach-Object { '{0,5}  {1}' -f $_.Count, $_.Name }
if (-not $env:RECIPE_PASSWORD -or ($xml -like "*$env:RECIPE_PASSWORD*")) { throw 'an event contains the password' }
"The account's password is in none of the $($events.Count) events"
$registered = (Get-WinEvent -ListProvider 'BulletProof FTP Server').Events | ForEach-Object {
    [pscustomobject]@{ id = $_.Id; names = @(if ($_.Template) { ([xml]$_.Template).template.data.name }) }
}
[IO.File]::WriteAllText("$Out\registered.json", (ConvertTo-Json @($registered) -Depth 4))
