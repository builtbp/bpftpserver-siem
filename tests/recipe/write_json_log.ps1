# Writes the lines of a file to a JSON log in the way the server does. It keeps the log open, and lets other
# programs only read it. After -Part lines it renames the log to the next part number and starts a new one.
param([Parameter(Mandatory)][string]$Lines, [Parameter(Mandatory)][string]$Folder, [int]$Part = 100)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Folder | Out-Null
$log = Join-Path $Folder 'bpftpserver.jsonl'
$file = $null
$written = $parts = 0
foreach ($line in [IO.File]::ReadLines($Lines)) {
    if (-not $file) {
        $file = [IO.File]::Open($log, 'OpenOrCreate', 'ReadWrite', 'Read')
        [void]$file.Seek(0, 'End')
    }
    $file.Write([Text.Encoding]::UTF8.GetBytes("$line`n"))
    $file.Flush()
    if (++$written % $Part -eq 0) {
        $file.Close()
        $file = $null
        do { $next = Join-Path $Folder ('bpftpserver.{0:d3}.jsonl' -f ++$parts) } while (Test-Path $next)
        [IO.File]::Move($log, $next)
    }
}
if ($file) { $file.Close() }
"$written lines, $((Get-ChildItem $Folder -Filter bpftpserver*.jsonl).Count) files in $Folder"
