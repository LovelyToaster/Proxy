[CmdletBinding()]
param(
    [string]$BinaryDirectory = (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'dist/windows-amd64'),
    [string]$ConfigPath = (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'configs/gateway.yaml'),
    [string]$TestURL = 'https://www.baidu.com/',
    [switch]$WaitForExternalDevice
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this gateway smoke test from an administrator PowerShell.'
}

$bin = (Resolve-Path -LiteralPath $BinaryDirectory).Path
$proxy = Join-Path $bin 'proxy.exe'
foreach ($required in @($proxy, (Join-Path $bin 'WinDivert.dll'), (Join-Path $bin 'WinDivert64.sys'))) {
    if (!(Test-Path -LiteralPath $required)) {
        throw "Missing runtime binary: $required"
    }
}

$resolvedConfig = (Resolve-Path -LiteralPath $ConfigPath).Path
& $proxy --config $resolvedConfig config check
if ($LASTEXITCODE -ne 0) {
    throw "Gateway config check failed for $resolvedConfig"
}
Write-Host "Config check ($resolvedConfig): PASS"

$ics = Get-Service -Name SharedAccess -ErrorAction SilentlyContinue
$hotspotAddrs = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -like '192.168.137.*' }
if ($ics -and $ics.Status -eq 'Running' -and $hotspotAddrs) {
    $ifList = ($hotspotAddrs | ForEach-Object { "$($_.InterfaceAlias) ($($_.IPAddress))" }) -join ', '
    Write-Host "Detected active Windows Mobile Hotspot / ICS: $ifList"
} else {
    Write-Host "Note: Windows Mobile Hotspot (SharedAccess / 192.168.137.x) is not currently active; running host self-capture + WinDivert NETWORK_FORWARD handle smoke test."
}

$lab = (New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ('proxy-gateway-' + [guid]::NewGuid()))).FullName
$runtime = Join-Path $lab 'runtime'
$smokeCfg = Join-Path $lab 'gateway-smoke.yaml'
$stdout = Join-Path $lab 'proxy.stdout'
$stderr = Join-Path $lab 'proxy.stderr'
New-Item -ItemType Directory -Path $runtime -Force | Out-Null

@"
version: 1
log: info
capture:
  scope: gateway
  ipv4: true
  ipv6: true
  port: 15080
  udp: true
outbounds:
  direct:
    type: direct
routing:
  rules:
    - outbound: direct
dns:
  enabled: true
  hijack: true
  listen:
    - "127.0.0.1:15353"
    - "[::1]:15353"
  upstreams:
    mainland:
      type: system
  rules:
    - upstream: mainland
"@ | Set-Content -LiteralPath $smokeCfg -Encoding UTF8

$proc = $null
try {
    $proc = Start-Process -FilePath $proxy -ArgumentList @('run', '--config', $smokeCfg, '--runtime', $runtime) `
        -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr

    $ready = $false
    for ($i = 0; $i -lt 100; $i++) {
        if ($proc.HasExited) {
            $errText = if (Test-Path -LiteralPath $stderr) { Get-Content -Raw -LiteralPath $stderr } else { '' }
            $outText = if (Test-Path -LiteralPath $stdout) { Get-Content -Raw -LiteralPath $stdout } else { '' }
            throw "proxy gateway exited unexpectedly ($($proc.ExitCode)):`n$outText`n$errText"
        }
        $combined = ''
        if (Test-Path -LiteralPath $stdout) { $combined += Get-Content -Raw -LiteralPath $stdout }
        if (Test-Path -LiteralPath $stderr) { $combined += Get-Content -Raw -LiteralPath $stderr }
        if ($combined -match 'proxyd ready') {
            $ready = $true
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if (!$ready) {
        throw 'Timed out waiting for proxyd ready'
    }

    $before = (& $proxy --config $smokeCfg --runtime $runtime status --json) | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $before.capture -ne 'windivert' -or $before.capture_state -ne 'active' -or $before.capture_stats.scope -ne 'gateway') {
        throw "Unexpected gateway status: $($before | ConvertTo-Json -Compress)"
    }
    Write-Host "WinDivert gateway (NETWORK + NETWORK_FORWARD + inbound DNS 53) startup: PASS"

    & "$env:SystemRoot\System32\curl.exe" --noproxy '*' --connect-timeout 15 --max-time 30 --fail --silent --show-error --output NUL --write-out 'Host self-capture HTTP %{http_code}\n' $TestURL
    if ($LASTEXITCODE -ne 0) {
        throw "Host self-capture probe failed for $TestURL"
    }

    $after = (& $proxy --config $smokeCfg --runtime $runtime status --json) | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or !$after.connected.direct -or $after.connected.direct -lt 1) {
        throw "Expected direct connection count to increment under gateway self-capture: $($after | ConvertTo-Json -Compress)"
    }
    Write-Host "Host self-capture TCP + DNS hijack: PASS (connected.direct=$($after.connected.direct))"

    if ($WaitForExternalDevice) {
        Write-Host "Gateway is active. Connect a device to your Windows Mobile Hotspot and browse/query DNS, then press Enter to stop and check stats..."
        [void](Read-Host)
        $ext = (& $proxy --config $smokeCfg --runtime $runtime status --json) | ConvertFrom-Json
        Write-Host ($ext | ConvertTo-Json -Depth 5)
    }

    & $proxy --config $smokeCfg --runtime $runtime stop | Out-Null
    if (!$proc.WaitForExit(10000)) {
        $proc.Kill()
        [void]$proc.WaitForExit(3000)
        throw 'proxy did not stop cleanly'
    }
    Write-Host 'Windows gateway clean shutdown: PASS'
} finally {
    if ($proc -and !$proc.HasExited) {
        $proc.Kill()
        [void]$proc.WaitForExit(3000)
    }
    Remove-Item -LiteralPath $lab -Recurse -Force -ErrorAction SilentlyContinue
}
