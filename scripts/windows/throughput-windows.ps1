[CmdletBinding()]
param(
    [string]$BinaryDirectory = (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'dist/windows-amd64'),
    [switch]$SkipBuild,
    [switch]$DiagBuild,
    [ValidateSet('standard', 'layered', 'remote')]
    [string]$Mode = 'standard',
    [string]$RemoteHost = '',
    [int]$Port = 28443,
    [int]$RelayPort = 28444,
    [int]$SizeMiB = 128,
    [int]$Repeats = 5,
    [int[]]$StreamCounts = @(1, 4),
    [string]$OutputDir = '',
    [string]$WorkDir = ''
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw '请以管理员权限运行 PowerShell 后再执行本测速脚本（WinDivert 需要管理员权限）。'
}

if ($Mode -eq 'remote' -and [string]::IsNullOrWhiteSpace($RemoteHost)) {
    throw 'Mode=remote 时必须指定 -RemoteHost（独立对端 IP 或主机名）。'
}

function Assert-PortFree {
    param([int]$TestPort, [string]$Label)
    $existing = Get-NetTCPConnection -LocalPort $TestPort -State Listen -ErrorAction SilentlyContinue
    if ($existing) {
        $pids = ($existing | Select-Object -ExpandProperty OwningProcess -Unique) -join ','
        throw "测试端口 $TestPort ($Label) 已被占用 (PID=$pids)，请先释放或通过 -Port/-RelayPort 指定空闲端口。"
    }
}

Assert-PortFree -TestPort $Port -Label 'target'
if ($Mode -eq 'layered') {
    Assert-PortFree -TestPort $RelayPort -Label 'relay'
}

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$bin = (Resolve-Path -LiteralPath $BinaryDirectory).Path
$proxy = Join-Path $bin 'proxy.exe'

if (!$SkipBuild) {
    $buildArgs = @('build')
    if ($DiagBuild) {
        $buildArgs += @('-tags', 'windivert_diag')
    }
    $buildArgs += @('-o', $proxy, './cmd/proxy')
    Write-Host ("正在编译最新 proxy.exe: go {0}" -f ($buildArgs -join ' '))
    Push-Location $repoRoot
    try {
        & go @buildArgs
        if ($LASTEXITCODE -ne 0) { throw 'go build ./cmd/proxy 失败' }
    } finally {
        Pop-Location
    }
}

if (!(Test-Path -LiteralPath $proxy)) {
    throw "未找到 proxy.exe: $proxy"
}
if (!(Test-Path -LiteralPath (Join-Path $bin 'WinDivert.dll'))) {
    throw "未找到 WinDivert.dll，请确认 $bin 目录完整。"
}

$baseTemp = if (-not [string]::IsNullOrWhiteSpace($WorkDir)) { $WorkDir } else { [IO.Path]::GetTempPath() }
New-Item -ItemType Directory -Path $baseTemp -Force | Out-Null
$lab = (New-Item -ItemType Directory -Path (Join-Path $baseTemp ('proxy-bench-' + [guid]::NewGuid()))).FullName
if (-not [string]::IsNullOrWhiteSpace($OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$fixtureSrc = @'
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

const blockSize = 256 * 1024

type result struct {
	Label     string  `json:"label"`
	Family    string  `json:"family"`
	Direction string  `json:"direction"`
	Streams   int     `json:"streams"`
	Repeat    int     `json:"repeat"`
	Bytes     int64   `json:"bytes"`
	Seconds   float64 `json:"seconds"`
	Mbps      float64 `json:"mbps"`
}

func serve(conn net.Conn, size int64, block []byte) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(120 * time.Second))
	var mode [1]byte
	if _, err := io.ReadFull(conn, mode[:]); err != nil {
		return
	}
	switch mode[0] {
	case 'D':
		for sent := int64(0); sent < size; {
			chunk := block
			if rem := size - sent; rem < int64(len(chunk)) {
				chunk = chunk[:rem]
			}
			n, err := conn.Write(chunk)
			sent += int64(n)
			if err != nil {
				return
			}
		}
	case 'U':
		buf := make([]byte, blockSize)
		for recvd := int64(0); recvd < size; {
			want := len(buf)
			if rem := size - recvd; rem < int64(want) {
				want = int(rem)
			}
			n, err := conn.Read(buf[:want])
			recvd += int64(n)
			if err != nil {
				return
			}
		}
		_, _ = conn.Write([]byte{'K'})
	}
}

func runServers(addrs []string, size int64) error {
	block := make([]byte, blockSize)
	for i := range block {
		block[i] = 'x'
	}
	listeners := make([]net.Listener, 0, len(addrs))
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			for _, l := range listeners {
				l.Close()
			}
			return err
		}
		listeners = append(listeners, ln)
	}
	fmt.Fprintln(os.Stderr, "ready throughput")
	errCh := make(chan error, len(listeners))
	for _, ln := range listeners {
		go func(l net.Listener) {
			for {
				c, err := l.Accept()
				if err != nil {
					errCh <- err
					return
				}
				go serve(c, size, block)
			}
		}(ln)
	}
	return <-errCh
}

func transfer(addr, mode string, size int64, block []byte) error {
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(120 * time.Second))
	if _, err := conn.Write([]byte(mode)); err != nil {
		return err
	}
	if mode == "U" {
		for sent := int64(0); sent < size; {
			chunk := block
			if rem := size - sent; rem < int64(len(chunk)) {
				chunk = chunk[:rem]
			}
			n, err := conn.Write(chunk)
			sent += int64(n)
			if err != nil {
				return err
			}
		}
		var ack [1]byte
		if _, err := io.ReadFull(conn, ack[:]); err != nil || ack[0] != 'K' {
			return fmt.Errorf("missing ack: %v", err)
		}
	} else {
		buf := make([]byte, blockSize)
		for recvd := int64(0); recvd < size; {
			n, err := conn.Read(buf)
			recvd += int64(n)
			if err != nil && recvd < size {
				return err
			}
		}
	}
	return nil
}

func runClientOne(addr, family, label, mode string, streams int, size int64, repeatIdx int) error {
	block := make([]byte, blockSize)
	for i := range block {
		block[i] = 'x'
	}
	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, streams)
	for range streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := transfer(addr, mode, size, block); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		return err
	}
	elapsed := time.Since(start).Seconds()
	totalBytes := size * int64(streams)
	mbps := float64(totalBytes) * 8 / elapsed / 1e6
	line, _ := json.Marshal(result{
		Label:     label,
		Family:    family,
		Direction: mode,
		Streams:   streams,
		Repeat:    repeatIdx,
		Bytes:     totalBytes,
		Seconds:   float64(int(elapsed*10000)) / 10000,
		Mbps:      float64(int(mbps*100)) / 100,
	})
	fmt.Println(string(line))
	return nil
}

func main() {
	if len(os.Args) < 4 {
		os.Exit(2)
	}
	switch os.Args[1] {
	case "server":
		// server <sizeMiB> <addr1> [addr2 ...]
		sizeMiB, _ := strconv.ParseInt(os.Args[2], 10, 64)
		if err := runServers(os.Args[3:], sizeMiB*1024*1024); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "client":
		// client <addr> <family> <label> <dir> <streams> <sizeMiB> <repeatIdx>
		if len(os.Args) < 9 {
			os.Exit(2)
		}
		streams, _ := strconv.Atoi(os.Args[6])
		sizeMiB, _ := strconv.ParseInt(os.Args[7], 10, 64)
		repeatIdx, _ := strconv.Atoi(os.Args[8])
		if err := runClientOne(os.Args[2], os.Args[3], os.Args[4], os.Args[5], streams, sizeMiB*1024*1024, repeatIdx); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		os.Exit(2)
	}
}
'@

$children = [Collections.Generic.List[Diagnostics.Process]]::new()
$records = [Collections.Generic.List[object]]::new()
$diagRecords = [Collections.Generic.List[object]]::new()

function Start-BgProcess {
    param([string]$FilePath, [string[]]$ArgumentList, [string]$ReadyMarker, [string]$Tag)
    $stdout = Join-Path $lab "$Tag.stdout"
    $stderr = Join-Path $lab "$Tag.stderr"
    $p = $null
    for ($attempt = 1; $attempt -le 8; $attempt++) {
        try {
            $p = Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr
            break
        } catch {
            if ($attempt -eq 8) {
                throw "启动 $Tag ($FilePath) 失败: $($_.Exception.Message)"
            }
            Start-Sleep -Milliseconds 300
        }
    }
    $children.Add($p)
    for ($i = 0; $i -lt 150; $i++) {
        if ($p.HasExited) {
            $errText = if (Test-Path $stderr) { Get-Content -Raw -LiteralPath $stderr } else { '' }
            $outText = if (Test-Path $stdout) { Get-Content -Raw -LiteralPath $stdout } else { '' }
            throw "$Tag 提前退出 (code=$($p.ExitCode)):`n$errText`n$outText"
        }
        $hit = $false
        if ((Test-Path $stderr) -and (Select-String -LiteralPath $stderr -SimpleMatch $ReadyMarker -Quiet)) { $hit = $true }
        if ((Test-Path $stdout) -and (Select-String -LiteralPath $stdout -SimpleMatch $ReadyMarker -Quiet)) { $hit = $true }
        if ($hit) { return @{ Process = $p; Stdout = $stdout; Stderr = $stderr } }
        Start-Sleep -Milliseconds 100
    }
    throw "$Tag 启动超时"
}

function Get-Median {
    param([double[]]$Values)
    $sorted = $Values | Sort-Object
    $n = $sorted.Count
    if ($n -eq 0) { return 0.0 }
    if ($n % 2 -eq 1) { return [double]$sorted[[int]($n / 2)] }
    return ([double]$sorted[$n / 2 - 1] + [double]$sorted[$n / 2]) / 2.0
}

function Invoke-ProxyScenario {
    param(
        [string]$Label,
        [string]$ConfigPath,
        [string]$RuntimeDir,
        [array]$Targets,
        [int]$RoundIdx,
        [string]$ClientExe
    )
    New-Item -ItemType Directory -Path $RuntimeDir -Force | Out-Null
    $tag = "proxy-$Label-r$RoundIdx"
    $proxyProc = Start-BgProcess -FilePath $proxy -ArgumentList @('run', '--config', $ConfigPath, '--runtime', $RuntimeDir) -ReadyMarker 'proxyd ready' -Tag $tag
    $cores = [Environment]::ProcessorCount
    try {
        foreach ($t in $Targets) {
            foreach ($dir in @('D', 'U')) {
                foreach ($streams in $StreamCounts) {
                    $statusBefore = (& $proxy --config $ConfigPath --runtime $RuntimeDir status --json) | ConvertFrom-Json
                    $proxyProc.Process.Refresh()
                    $cpuBefore = $proxyProc.Process.TotalProcessorTime
                    $wallBefore = [DateTime]::UtcNow

                    $clientErrFile = Join-Path $lab ("client-$Label-$($t.Family)-$dir-s$streams-r$RoundIdx.err")
                    $prevEAP = $ErrorActionPreference
                    $ErrorActionPreference = 'Continue'
                    $line = & $ClientExe client $t.Addr $t.Family $Label $dir "$streams" "$SizeMiB" "$RoundIdx" 2>$clientErrFile
                    $clientExit = $LASTEXITCODE
                    $ErrorActionPreference = $prevEAP
                    if ($clientExit -ne 0) {
                        $clientErr = if (Test-Path $clientErrFile) { Get-Content -Raw -LiteralPath $clientErrFile } else { '' }
                        $proxyErr = if (Test-Path $proxyProc.Stderr) { Get-Content -Raw -LiteralPath $proxyProc.Stderr } else { '' }
                        $proxyOut = if (Test-Path $proxyProc.Stdout) { Get-Content -Raw -LiteralPath $proxyProc.Stdout } else { '' }
                        throw "测速失败 (exit=$clientExit): $Label $($t.Family) $dir streams=$streams r=$RoundIdx`nclient.stderr: $clientErr`nproxy.stderr: $proxyErr`nproxy.stdout: $proxyOut"
                    }
                    Remove-Item -LiteralPath $clientErrFile -Force -ErrorAction SilentlyContinue

                    $wallAfter = [DateTime]::UtcNow
                    $proxyProc.Process.Refresh()
                    $cpuAfter = $proxyProc.Process.TotalProcessorTime
                    $statusAfter = (& $proxy --config $ConfigPath --runtime $RuntimeDir status --json) | ConvertFrom-Json

                    $rec = $line | ConvertFrom-Json
                    $wallSec = ($wallAfter - $wallBefore).TotalSeconds
                    $cpuSec = ($cpuAfter - $cpuBefore).TotalSeconds
                    $gib = ($rec.bytes / 1073741824.0)
                    $cpuPerGiB = if ($gib -gt 0) { [math]::Round($cpuSec / $gib, 4) } else { 0 }

                    $cs0 = $statusBefore.capture_stats
                    $cs1 = $statusAfter.capture_stats
                    $dRecvBatches = if ($cs1 -and $cs0) { [int64]$cs1.recv_batches - [int64]$cs0.recv_batches } else { 0 }
                    $dRecvPackets = if ($cs1 -and $cs0) { [int64]$cs1.recv_packets - [int64]$cs0.recv_packets } else { 0 }
                    $dSendBatches = if ($cs1 -and $cs0) { [int64]$cs1.send_batches - [int64]$cs0.send_batches } else { 0 }
                    $dSendPackets = if ($cs1 -and $cs0) { [int64]$cs1.send_packets - [int64]$cs0.send_packets } else { 0 }
                    $dDrops = if ($cs1 -and $cs0) { [int64]$cs1.packet_dropped - [int64]$cs0.packet_dropped } else { 0 }
                    $dRelayFail = [int64]$statusAfter.tcp.relay_failed - [int64]$statusBefore.tcp.relay_failed
                    $hasDiag = ($null -ne $cs1) -and ($null -ne $cs0) -and ($null -ne $cs1.PSObject.Properties['diag_recv_bytes'])

                    $enriched = [pscustomobject]@{
                        label               = $rec.label
                        family              = $rec.family
                        direction           = $rec.direction
                        streams             = $rec.streams
                        repeat              = $rec.repeat
                        bytes               = $rec.bytes
                        seconds             = $rec.seconds
                        mbps                = $rec.mbps
                        gbps                = [math]::Round($rec.mbps / 1000.0, 3)
                        proxy_cpu_s         = [math]::Round($cpuSec, 4)
                        cpu_s_per_gib       = $cpuPerGiB
                        wall_s              = [math]::Round($wallSec, 4)
                        rss_mib             = [math]::Round($proxyProc.Process.WorkingSet64 / 1MB, 2)
                        recv_batches        = $dRecvBatches
                        recv_packets        = $dRecvPackets
                        send_batches        = $dSendBatches
                        send_packets        = $dSendPackets
                        packet_dropped      = $dDrops
                        relay_failed        = $dRelayFail
                        diag_recv_bytes     = if ($hasDiag) { [int64]$cs1.diag_recv_bytes - [int64]$cs0.diag_recv_bytes } else { $null }
                        diag_copy_bytes     = if ($hasDiag) { [int64]$cs1.diag_copy_bytes - [int64]$cs0.diag_copy_bytes } else { $null }
                        diag_passthrough    = if ($hasDiag) { [int64]$cs1.diag_passthrough_packets - [int64]$cs0.diag_passthrough_packets } else { $null }
                        diag_rewritten      = if ($hasDiag) { [int64]$cs1.diag_rewritten_packets - [int64]$cs0.diag_rewritten_packets } else { $null }
                        diag_elig_batches   = if ($hasDiag) { [int64]$cs1.diag_eligible_direct_batches - [int64]$cs0.diag_eligible_direct_batches } else { $null }
                        diag_direct_batches = if ($hasDiag) { [int64]$cs1.diag_direct_send_batches - [int64]$cs0.diag_direct_send_batches } else { $null }
                        diag_recv_ns        = if ($hasDiag) { [int64]$cs1.diag_recv_ns - [int64]$cs0.diag_recv_ns } else { $null }
                        diag_process_ns     = if ($hasDiag) { [int64]$cs1.diag_process_ns - [int64]$cs0.diag_process_ns } else { $null }
                        diag_send_ns        = if ($hasDiag) { [int64]$cs1.diag_send_ns - [int64]$cs0.diag_send_ns } else { $null }
                    }
                    $records.Add($enriched)
                    Write-Host ($enriched | ConvertTo-Json -Compress)
                    if ($dDrops -ne 0 -or $dRelayFail -ne 0) {
                        Write-Warning "检测到异常计数: label=$Label family=$($t.Family) dir=$dir drops=$dDrops relay_failed=$dRelayFail"
                    }
                    Start-Sleep -Milliseconds 60
                }
            }
        }
    } finally {
        & $proxy --config $ConfigPath --runtime $RuntimeDir stop | Out-Null
        if (!$proxyProc.Process.WaitForExit(5000)) {
            $proxyProc.Process.Kill()
            [void]$proxyProc.Process.WaitForExit(3000)
        }
    }
}

try {
    $srcPath = Join-Path $lab 'fixture.go'
    Set-Content -LiteralPath $srcPath -Value $fixtureSrc -Encoding UTF8
    $serverExe = Join-Path $lab 'bench-server.exe'
    $clientExe = Join-Path $lab 'bench-client.exe'
    Write-Host '正在编译测速夹具...'
    Push-Location $repoRoot
    try {
        & go build -o $serverExe $srcPath
        if ($LASTEXITCODE -ne 0) { throw '编译 bench-server.exe 失败' }
    } finally {
        Pop-Location
    }
    Copy-Item -LiteralPath $serverExe -Destination $clientExe

    $targets = @()
    if ($Mode -eq 'remote') {
        $hostFmt = if ($RemoteHost.Contains(':')) { "[$RemoteHost]" } else { $RemoteHost }
        $fam = if ($RemoteHost.Contains(':')) { 'v6' } else { 'v4' }
        $targets = @(@{ Addr = "${hostFmt}:${Port}"; Family = $fam })
    } else {
        $null = Start-BgProcess -FilePath $serverExe -ArgumentList @('server', "$SizeMiB", "127.0.0.1:$Port", "[::1]:$Port") -ReadyMarker 'ready throughput' -Tag 'server-dual'
        $targets = @(
            @{ Addr = "127.0.0.1:$Port"; Family = 'v4' },
            @{ Addr = "[::1]:$Port"; Family = 'v6' }
        )
    }

    # Direct baseline
    Write-Host "`n[Direct] 直连基线 (${SizeMiB}MiB/流 x $Repeats 轮)..."
    for ($r = 1; $r -le $Repeats; $r++) {
        foreach ($t in $targets) {
            foreach ($dir in @('D', 'U')) {
                foreach ($streams in $StreamCounts) {
                    $line = & $clientExe client $t.Addr $t.Family 'direct' $dir "$streams" "$SizeMiB" "$r"
                    if ($LASTEXITCODE -ne 0) { throw "直连测速失败: $($t.Family) $dir r=$r" }
                    $rec = $line | ConvertFrom-Json
                    $enriched = [pscustomobject]@{
                        label = $rec.label; family = $rec.family; direction = $rec.direction; streams = $rec.streams; repeat = $rec.repeat
                        bytes = $rec.bytes; seconds = $rec.seconds; mbps = $rec.mbps; gbps = [math]::Round($rec.mbps / 1000.0, 3)
                        proxy_cpu_s = $null; cpu_s_per_gib = $null; wall_s = $rec.seconds; rss_mib = $null
                        recv_batches = 0; recv_packets = 0; send_batches = 0; send_packets = 0; packet_dropped = 0; relay_failed = 0
                        diag_recv_bytes = $null; diag_copy_bytes = $null; diag_passthrough = $null; diag_rewritten = $null
                        diag_elig_batches = $null; diag_direct_batches = $null; diag_recv_ns = $null; diag_process_ns = $null; diag_send_ns = $null
                    }
                    $records.Add($enriched)
                    Write-Host ($enriched | ConvertTo-Json -Compress)
                }
            }
        }
    }

    if ($Mode -eq 'layered') {
        Write-Host "`n[Relay] 纯 proxy.exe explicit listener (stream.Relay) 层 (${SizeMiB}MiB/流 x $Repeats 轮)..."
        $cfgRelayPath = Join-Path $lab 'bench-relay.yaml'
        @"
capture:
  mode: off
listeners:
  - address: "127.0.0.1:$RelayPort"
    target: "127.0.0.1:$Port"
    network: tcp
  - address: "[::1]:$RelayPort"
    target: "[::1]:$Port"
    network: tcp
outbounds:
  direct:
    type: direct
routing:
  rules:
    - outbound: direct
"@ | Set-Content -LiteralPath $cfgRelayPath -Encoding UTF8
        $relayTargets = @(
            @{ Addr = "127.0.0.1:$RelayPort"; Family = 'v4' },
            @{ Addr = "[::1]:$RelayPort"; Family = 'v6' }
        )
        for ($r = 1; $r -le $Repeats; $r++) {
            $rt = Join-Path $lab ("rt-relay-r" + $r)
            Invoke-ProxyScenario -Label 'relay' -ConfigPath $cfgRelayPath -RuntimeDir $rt -Targets $relayTargets -RoundIdx $r -ClientExe $clientExe
        }
    }

    $escapedClient = $clientExe.Replace('\', '\\')
    $cfgFullPath = Join-Path $lab 'bench-full.yaml'
    @"
capture:
  mode: windivert
  scope: application
  windows_application: "$escapedClient"
  ipv4: true
  ipv6: true
  udp: true
outbounds:
  captured:
    type: direct
routing:
  rules:
    - outbound: captured
"@ | Set-Content -LiteralPath $cfgFullPath -Encoding UTF8

    $cfgScopedPath = Join-Path $lab 'bench-scoped.yaml'
    @"
capture:
  mode: windivert
  scope: application
  windows_application: "$escapedClient"
  ports:
    - $Port
  ipv4: true
  ipv6: true
  udp: true
outbounds:
  captured:
    type: direct
routing:
  rules:
    - outbound: captured
"@ | Set-Content -LiteralPath $cfgScopedPath -Encoding UTF8

    if ($Mode -eq 'layered') {
        Write-Host "`n[WinDivert] 交替顺序测试 windivert-scoped (ports=[$Port]) 与 windivert-full (全端口应用模式)..."
        for ($r = 1; $r -le $Repeats; $r++) {
            if ($r % 2 -eq 1) {
                $order = @(
                    @{ Label = 'windivert-scoped'; Cfg = $cfgScopedPath },
                    @{ Label = 'windivert-full'; Cfg = $cfgFullPath }
                )
            } else {
                $order = @(
                    @{ Label = 'windivert-full'; Cfg = $cfgFullPath },
                    @{ Label = 'windivert-scoped'; Cfg = $cfgScopedPath }
                )
            }
            foreach ($item in $order) {
                $rt = Join-Path $lab ("rt-" + $item.Label + "-r" + $r)
                Invoke-ProxyScenario -Label $item.Label -ConfigPath $item.Cfg -RuntimeDir $rt -Targets $targets -RoundIdx $r -ClientExe $clientExe
            }
        }
    } else {
        $label = if ($Mode -eq 'remote') { 'windivert-remote' } else { 'windivert-app' }
        Write-Host "`n[WinDivert] 启动 $label 接管代理并测速 ($Repeats 轮)..."
        for ($r = 1; $r -le $Repeats; $r++) {
            $rt = Join-Path $lab ("rt-$label-r$r")
            Invoke-ProxyScenario -Label $label -ConfigPath $cfgFullPath -RuntimeDir $rt -Targets $targets -RoundIdx $r -ClientExe $clientExe
        }
    }

    Write-Host "`n=== 聚合汇总 (中位数与范围, Gbps) ==="
    $summary = $records | Group-Object label, family, direction, streams | ForEach-Object {
        $g = $_.Group
        $gbpsList = @($g | ForEach-Object { [double]$_.gbps })
        $cpuList = @($g | Where-Object { $null -ne $_.cpu_s_per_gib } | ForEach-Object { [double]$_.cpu_s_per_gib })
        $medGbps = [math]::Round((Get-Median $gbpsList), 3)
        $minGbps = [math]::Round(($gbpsList | Measure-Object -Minimum).Minimum, 3)
        $maxGbps = [math]::Round(($gbpsList | Measure-Object -Maximum).Maximum, 3)
        $medCpuGiB = if ($cpuList.Count -gt 0) { [math]::Round((Get-Median $cpuList), 4) } else { $null }
        $medPkts = [math]::Round((Get-Median @($g | ForEach-Object { [double]$_.recv_packets })), 0)
        $medBatches = [math]::Round((Get-Median @($g | ForEach-Object { [double]$_.recv_batches })), 0)
        [pscustomobject]@{
            Scenario    = $g[0].label
            Family      = $g[0].family
            Dir         = $g[0].direction
            Streams     = $g[0].streams
            MedianGbps  = $medGbps
            MinGbps     = $minGbps
            MaxGbps     = $maxGbps
            CpuPerGiB   = $medCpuGiB
            MedRecvPkts = $medPkts
            MedBatches  = $medBatches
        }
    }
    $summary | Format-Table -AutoSize

    if (-not [string]::IsNullOrWhiteSpace($OutputDir)) {
        $records | Export-Csv -LiteralPath (Join-Path $OutputDir 'tcp-rounds.csv') -NoTypeInformation -Encoding UTF8
        $summary | Export-Csv -LiteralPath (Join-Path $OutputDir 'tcp-summary.csv') -NoTypeInformation -Encoding UTF8
        $records | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $OutputDir 'tcp-rounds.json') -Encoding UTF8
    }
} finally {
    foreach ($p in $children) {
        if (!$p.HasExited) { $p.Kill(); [void]$p.WaitForExit(3000) }
        $p.Dispose()
    }
    if (Test-Path -LiteralPath $lab) {
        Remove-Item -LiteralPath $lab -Recurse -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 200
    foreach ($checkPort in @($Port, $RelayPort)) {
        $leftover = Get-NetTCPConnection -LocalPort $checkPort -State Listen -ErrorAction SilentlyContinue
        if ($leftover) {
            Write-Warning "退出清理检查：端口 $checkPort 仍有监听进程！"
        }
    }
}
