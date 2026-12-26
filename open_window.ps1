param([int]$Port = 8787, [string]$PortFile = "")

function Test-ZapTune([int]$p) {
    try {
        $r = Invoke-WebRequest -Uri ("http://127.0.0.1:$p/api/ping") -UseBasicParsing -TimeoutSec 1
        return ($r.StatusCode -eq 200 -and $r.Content -match 'ZapTune')
    } catch { return $false }
}

$found = 0
for ($i = 0; $i -lt 90; $i++) {
    if (Test-ZapTune $Port) { $found = $Port; break }
    if ($PortFile -and (Test-Path $PortFile)) {
        try {
            $p2 = [int]((Get-Content -Path $PortFile -Raw -ErrorAction Stop).Trim())
            if ($p2 -ne $Port -and (Test-ZapTune $p2)) { $found = $p2; break }
        } catch { }
    }
    Start-Sleep -Milliseconds 300
}

if ($found -eq 0) {
    Write-Host "ZapTune: server did not start (UAC declined or Python not found?)"
    exit 1
}

$url = "http://127.0.0.1:$found/"
$candidates = @(
    (Join-Path ${env:ProgramFiles(x86)} "Microsoft\Edge\Application\msedge.exe"),
    (Join-Path $env:ProgramFiles "Microsoft\Edge\Application\msedge.exe"),
    (Join-Path ${env:ProgramFiles(x86)} "Google\Chrome\Application\chrome.exe"),
    (Join-Path $env:ProgramFiles "Google\Chrome\Application\chrome.exe")
)
$exe = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if ($exe) {
    Start-Process -FilePath $exe -ArgumentList @("--app=$url", "--window-size=1400,900")
} else {
    Start-Process $url
}
exit 0
