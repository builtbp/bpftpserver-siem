# Downloads a file. A connection breaks off now and then, so it tries three times.
param([Parameter(Mandatory)][string]$Url, [Parameter(Mandatory)][string]$File)
foreach ($pause in 10, 30, 0) {
    try { Invoke-WebRequest $Url -OutFile $File; return }
    catch {
        if (-not $pause) { throw }
        "$(Split-Path $Url -Leaf): $_ Trying again in $pause s"
        Start-Sleep $pause
    }
}
