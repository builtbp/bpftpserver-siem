# Lists the server's events in the Windows log: how many of each Event ID, and whether Windows has names for the values.
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'BulletProof FTP Server' } |
    ForEach-Object {
        $data = @(([xml]$_.ToXml()).Event.EventData.Data)
        [pscustomobject]@{ Id = $_.Id; Names = if ($data[0] -is [Xml.XmlElement] -and $data[0].Name -ne 'Data') { ($data.Name -join ', ') } else { "$($data.Count) values without names" } }
    } | Group-Object Id, Names | Sort-Object Name | ForEach-Object { '{0,5}  {1}' -f $_.Count, $_.Name }
