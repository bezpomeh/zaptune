# Останавливает запущенные экземпляры ZapTune (сервер + его winws2).
$ports = New-Object System.Collections.Generic.List[int]
foreach ($p in 8787, 8788) { if (-not $ports.Contains($p)) { $ports.Add($p) } }
foreach ($f in (Join-Path $PSScriptRoot "data\port.txt"), (Join-Path $PSScriptRoot "data_sim\port.txt")) {
    if (Test-Path $f) {
        try {
            $v = [int]((Get-Content $f -Raw).Trim())
            if (-not $ports.Contains($v)) { $ports.Add($v) }
        } catch { }
    }
}

$stopped = $false
foreach ($p in $ports) {
    $base = "http://127.0.0.1:$p"
    $alive = $false
    try {
        $ping = Invoke-WebRequest -Uri ($base + "/api/ping") -UseBasicParsing -TimeoutSec 1
        if ($ping.StatusCode -eq 200 -and $ping.Content -match 'ZapTune') { $alive = $true }
    } catch { }
    if (-not $alive) { continue }
    try {
        $r = Invoke-WebRequest -Uri ($base + "/api/shutdown") -Method Post -ContentType "application/json" -Body "{}" -UseBasicParsing -TimeoutSec 3
        if ($r.StatusCode -eq 200 -and $r.Content -match '"ok"') {
            Write-Host "ZapTune on port $p stopped"
            $stopped = $true
        }
    } catch { }
}
if (-not $stopped) { Write-Host "ZapTune is not running" }
