# Lists the server's events in the Windows log, and saves them and the registered value names for elastic.py.
param([string]$Out = 'C:\recipe')
$events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'BulletProof FTP Server' })
[IO.File]::WriteAllLines("$Out\events.xml", [string[]]($events | ForEach-Object { $_.ToXml() }))
$events | ForEach-Object {
    $named = @(([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_ -is [Xml.XmlElement] -and $_.HasAttribute('Name') }).Count
    [pscustomobject]@{ Id = $_.Id; Names = if ($named) { 'values with names' } else { 'values without names' } }
} | Group-Object Id, Names | Sort-Object Name | ForEach-Object { '{0,5}  {1}' -f $_.Count, $_.Name }
$registered = (Get-WinEvent -ListProvider 'BulletProof FTP Server').Events | ForEach-Object {
    [pscustomobject]@{ id = $_.Id; names = @(if ($_.Template) { ([xml]$_.Template).template.data.name }) }
}
[IO.File]::WriteAllText("$Out\registered.json", (ConvertTo-Json @($registered) -Depth 4))
