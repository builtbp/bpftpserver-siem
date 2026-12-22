# Saves 90 days of logins, failed logins, file activity and refusals as bpftpserver-events.csv in the
# current folder. Run it on the server. It only reads the Event Log.
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'BulletProof FTP Server'; StartTime = (Get-Date).AddDays(-90) } |
   Where-Object { $_.Id -ge 2002 -and $_.Id -le 4016 } |
   ForEach-Object {
      $v = @($_.Properties.Value)
      [pscustomobject]@{
         TimeUTC = $_.TimeCreated.ToUniversalTime().ToString('s') + 'Z'
         EventID = $_.Id; User = $v[0]; ClientIP = $v[1]; Session = $v[2]; Path = $v[3]; Detail = $v[4]; Result = $v[-1]
      }
   } | Export-Csv .\bpftpserver-events.csv -NoTypeInformation -Encoding UTF8
