# Saves 90 days of logins, failed logins, uploads, downloads, deletes, renames and new folders as
# bpftpserver-events.csv in the current folder. Run it on the server. It only reads the Event Log.
$ids = 2002, 2003, 2004, 3002, 3003, 3012, 3013, 3021, 3022, 3023
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'BulletProof FTP Server'; Id = $ids; StartTime = (Get-Date).AddDays(-90) } |
   ForEach-Object {
      $v = @($_.Properties.Value)
      [pscustomobject]@{
         TimeUTC = $_.TimeCreated.ToUniversalTime().ToString('s') + 'Z'
         EventID = $_.Id; User = $v[0]; ClientIP = $v[1]; Session = $v[2]; Path = $v[3]; Detail = $v[4]; Result = $v[-1]
      }
   } | Export-Csv .\bpftpserver-events.csv -NoTypeInformation -Encoding UTF8
