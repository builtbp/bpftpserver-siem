# Counts the server's events of the last day, by Event ID. Run it on the server. It only reads the Event Log.
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'BulletProof FTP Server'; StartTime = (Get-Date).AddDays(-1) } |
   Group-Object Id | Sort-Object { [int]$_.Name } | Format-Table Name, Count
