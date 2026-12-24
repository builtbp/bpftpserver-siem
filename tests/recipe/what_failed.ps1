# For a run that failed: the windows, a picture of the screen, and what each program says is wrong.
Get-Process | Where-Object MainWindowTitle | ForEach-Object { "Window: $($_.ProcessName): $($_.MainWindowTitle)" }
Get-Process bpftpserver, java, winlogbeat, filebeat, splunkd -ErrorAction SilentlyContinue | ForEach-Object { "Running: $($_.ProcessName) since $($_.StartTime.ToUniversalTime().ToString('HH:mm:ss'))" }
try {
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'BulletProof FTP Server'; Id = 1000, 5001, 5002, 9001, 9002, 9003, 9004 } -MaxEvents 12 -ErrorAction SilentlyContinue |
        ForEach-Object { "Event $($_.Id): $(($_.Properties.Value | Where-Object { $_ }) -join ' | ')" }
} catch { "No events of the server: $_" } # it is not on this machine
$logs = @(Get-ChildItem C:\recipe\server\settings\bpftpserver.log, 'C:\ProgramData\BulletProof Software\BulletProof FTP Server\bpftpserver.log',
                         C:\recipe\elastic\elasticsearch.log, 'C:\Program Files\Splunk*\var\log\splunk\splunkd.log' -ErrorAction SilentlyContinue) +
        @(Get-ChildItem 'C:\Program Files\*beat-Data\*beat\logs' -Recurse -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1)
foreach ($log in $logs) { "--- $($log.Name)"; Get-Content $log -Tail 25 | ForEach-Object { $_.Substring(0, [Math]::Min(400, $_.Length)) } }
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$b = [Windows.Forms.SystemInformation]::VirtualScreen
$img = [Drawing.Bitmap]::new($b.Width, $b.Height)
[Drawing.Graphics]::FromImage($img).CopyFromScreen($b.Location, [Drawing.Point]::Empty, $b.Size)
$img.Save('C:\recipe\screen.png')
"Picture: $($b.Width) x $($b.Height)"
