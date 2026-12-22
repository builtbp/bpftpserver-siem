# For a run that failed: the windows, a picture of the screen, and what the server says is wrong.
Get-Process | Where-Object MainWindowTitle | ForEach-Object { "Window: $($_.ProcessName): $($_.MainWindowTitle)" }
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'BulletProof FTP Server'; Id = 1000, 5001, 5002, 9001, 9002, 9003, 9004 } -MaxEvents 20 -ErrorAction SilentlyContinue |
    ForEach-Object { "Event $($_.Id): $((@(([xml]$_.ToXml()).Event.EventData.Data.'#text') -join ' | '))" }
Get-ChildItem C:\recipe\server\settings -Recurse -File -Include *.log -ErrorAction SilentlyContinue | ForEach-Object { "--- $($_.Name)"; Get-Content $_ -Tail 40 }
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$b = [Windows.Forms.SystemInformation]::VirtualScreen
$img = [Drawing.Bitmap]::new($b.Width, $b.Height)
[Drawing.Graphics]::FromImage($img).CopyFromScreen($b.Location, [Drawing.Point]::Empty, $b.Size)
$img.Save('C:\recipe\screen.png')
"Picture: $($b.Width) x $($b.Height)"
