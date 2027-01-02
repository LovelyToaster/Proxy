# Proxy

Proxy 是用于 Linux 与 Windows 的透明代理与网络转发工具，支持 IPv4/IPv6 双栈流量接管、规则分流、DNS 解析与系统服务常驻。Linux 使用 nftables TPROXY 与 cgroup v2 防回环；Windows 使用 WinDivert 驱动捕获网络报文并通过 SCM 管理服务。两个平台保持配置与命令行行为一致。

## 目录

- [特性](#特性)
- [工作原理](#工作原理)
  - [Linux 透明接管（TPROXY + cgroup v2）](#linux-透明接管tproxy--cgroup-v2)
  - [Windows 透明接管（WinDivert）](#windows-透明接管windivert)
  - [DNS 解析与依赖检查](#dns-解析与依赖检查)
  - [分流与出站](#分流与出站)
- [快速上手](#快速上手)
  - [环境要求](#环境要求)
  - [编译构建](#编译构建)
  - [运行与测试](#运行与测试)
- [配置说明](#配置说明)
  - [全局配置示例（global.yaml）](#全局配置示例globalyaml)
  - [DNS 规则语法](#dns-规则语法)
  - [字段参考与默认值](#字段参考与默认值)
- [命令行（CLI）参考](#命令行cli参考)
  - [管理命令](#管理命令)
  - [软件内自动更新与发布工作流](#软件内自动更新与发布工作流)
  - [状态与监控](#状态与监控)
  - [DNS 与 Geo 数据库](#dns-与-geo-数据库)
  - [接管状态与抓包](#接管状态与抓包)
  - [Web 控制台](#web-控制台)
- [系统服务](#系统服务)
  - [Linux（systemd）](#linuxsystemd)
  - [Windows（SCM）](#windowsscm)
- [测试与验证](#测试与验证)
  - [测试脚本](#测试脚本)
  - [平台状态与注意事项](#平台状态与注意事项)
- [开发规范](#开发规范)

## 特性

- 流量接管：支持 TCP 与 UDP 双栈捕获（可指定 CIDR 和端口范围），支持 53 端口 DNS 劫持。提供全局模式（`scope: global`，仅接管本机）、网关模式（`scope: gateway`，Linux 与 Windows 均同时接管外部转发与本机出站流量）与 Windows 单应用模式（`scope: application`）；全局与网关模式下统一旁路内网/保留地址（含 IPv6 ULA）并豁免非目标 53 端口流量。
- 本地上游防回环：Linux 通过 cgroup v2 与 `ss --cgroup` 识别本地 SOCKS5/HTTP 上游服务或 Docker 容器并豁免其出站；Windows 根据监听端点 PID 过滤放行，支持 `exclude_applications` 进程路径白名单。
- 全局或网关接管使用本机上游时，Proxy 服务可以先于上游启动。Proxy 检查上游的所有本地 IPv4 和 IPv6 候选，只绕过已确认的监听者。域名解析到多个本地地址时，允许仅在其中一部分地址监听，并继续检查其余候选。任一本机上游没有可确认的监听者，或已有监听者的归属无法确认时，Proxy 暂停透明 TCP、UDP 和 DNS 接管并等待恢复，流量按系统原有路径传输，可能直出。通过 Web 控制台或 `proxy status --json` 的 `capture_state` 字段查看实际状态（`waiting_upstream` 等待上游、`active` 接管生效、`off` 关闭）。
- 全局或网关接管下，增加、删除或修改代理上游地址后请执行 `proxy restart`，让上游防回环规则与新地址同时生效。
- DNS 引擎：支持 `udp`、`tcp`、`doh`、`doh3`、`dot`、`doq` 与 `system` 上游。支持 `domain`、`domain_suffix` 与 `geosite` 规则分流。包含配置期与运行期依赖循环检测；内置 ARC/LRU 缓存、Serve-Stale 过期可用、冷未命中 SingleFlight 并发合并、`negative_ttl` 负缓存兜底、`system` 上游签名隔离缓存及本地持久化。
- 出站与路由：出站支持 `direct`、`socks5`（含 UDP ASSOCIATE）与 `http`。路由规则支持按 `cidr`、`geoip`、`port` 与 `network` 匹配。`direct` 直连 TCP 默认启用连接级 IPv6→IPv4 Happy Eyeballs 错峰竞速回退，结合内置 DNS 关联和按需 `A` 记录补查。单次 TCP 建连固定使用选路时的路由和 DNS 策略，IPv4 候选必须匹配同一出站。重载使原 DNS 关联失效时，继续尝试原 IPv6 地址。`direct` 直连 UDP 按客户端源端点复用未连接套接字实现 Full-Cone NAT，保留一致的外部端口映射并接收任意对端打洞回包。
- 基础设施和 bootstrap 解析并发查询 A、AAAA，保留可用地址族的结果。普通 UDP/TCP DNS 与经代理的 DoH 将解析和多地址尝试计入上游总超时，并为后续地址预留时间。
- 运维与状态：支持配置热重载（`proxy reload`），进程退出时自动清理路由与防火墙规则，支持分级日志（`debug` / `info` / `warn` / `error`）、内置内存日志缓冲区（`proxy logs -f`）与可选 Web 控制台（`web.enabled`，支持临时切换运行级别）。

## 工作原理

### Linux 透明接管（TPROXY + cgroup v2）

- 接管链路：
  - 本机出站（OUTPUT）：本地出站流量通过 nftables 打上 `fwmark`，策略路由（路由表 100，默认优先级 11000；若宿主机存在更高优先级的非 `local` 策略路由则自动选取其之前的可用优先级）将流量重定向至回环接口 `lo`。
  - 预路由入站（PREROUTING）：`lo` 上的带标本机出站流量通过内核 TPROXY 模块分发给本地接管端口（默认 `15080`），保留原始源地址与目的地址，并支持 TCP `splice` 零拷贝与 UDP 回复套接字复用。启用本机/网关 UDP 接管或 DNS 劫持时，同一自管 nftables 表内额外添加 `priority raw` 的 `raw_output`（匹配 Proxy `bypassMark` 的非本机源 UDP 包）与 `raw_prerouting`（匹配 `lo` 上非本机源 UDP 包）`notrack` 规则，防止 `IP_TRANSPARENT` 回注的 Full-Cone/P2P UDP 包建立反向 conntrack 条目导致后续回包命中 `ct direction reply return` 绕过 TPROXY，并随删表自动清理。
  - 网关模式（`capture.scope: gateway`，示例见 `configs/gateway.yaml`）：在保留上述本机出站接管链的同时，在 PREROUTING 链同步接管外部入口流量（`capture.interfaces` 留空则接管所有非 `lo` 网卡，显式指定时仅接管指定网卡），自动对非 53 端口的本机地址（`fib daddr type local`）与已建立回包（`ct direction reply`）放行以避免误拦截网关管理端口或直连回包。入站与出站 TCP 连接默认使用 Linux 内核 Keep-Alive 参数（`2h / 75s / 9`）与 `1h` 空闲超时，避免 Go 默认 15 秒探测唤醒局域网移动设备。使用网关模式时，需在宿主机自行开启内核 IP 转发（`net.ipv4.ip_forward=1`、`net.ipv6.conf.all.forwarding=1`）及所需的旁路 NAT。
- 上游防回环：
  - 本机全局模式以专用非 root 用户 `proxyd` 运行，代理进程自身的 UID 流量直接跳过。
  - 守护进程每 500ms 检查本地 SOCKS5/HTTP 上游所属的 cgroup v2。上游属于独立 systemd 服务或 Docker 容器时，在 OUTPUT 链打标前予以豁免，避免代理与上游之间的转发死锁。
- 规则清理：守护进程退出时清理所属 nftables 表与策略路由，也可通过 `proxy capture-cleanup` 手动清理。

### Windows 透明接管（WinDivert）

- 报文拦截：使用 WinDivert 驱动（依赖程序目录下的 `WinDivert.dll` 与 `WinDivert64.sys`），拆分收发句柄并在 NETWORK 层捕获重定向本机 IPv4/IPv6 报文，还原真实客户端源地址后注入系统网络栈。
- 网关模式（`capture.scope: gateway`，示例见 `configs/gateway.yaml`）：在保留本机出站透明接管的同时，额外打开 `WINDIVERT_LAYER_NETWORK_FORWARD` 句柄接管外部转发流量（支持可选 `capture.interfaces` 按 Windows 网卡名过滤），并在开启 `dns.hijack` 时通过入站 DNS 53 句柄在 WFP 层优先截获发往热点/网关本机 IP 的 53 端口查询（自动兼容 Windows 移动热点 `SharedAccess`/ICS 服务的 53 端口监听，无需 `bind(:53)`）。局域网单口旁路由需开启系统 IP 转发（移动热点默认已开启）。
- 分片重组：重组 IPv4/IPv6 分片报文，缓冲区上限 256 组、8 MiB，超时时间 15 秒。
- 系统 DNS 出口选择：查询 `type: system` 上游时，根据默认路由 metric 与接口 metric 之和选择对应出口网卡的 DNS 服务器，忽略 `fec0` 占位地址。

### DNS 解析与依赖检查

```
  [客户端 DNS 查询 (UDP/TCP 53 或 15353)]
                    │
                    ▼
            [DNS 规则匹配]
         ┌──────────┬──────────┐
         ▼          ▼          ▼
   domain/suffix  geosite    默认规则
         │          │          │
         ▼          ▼          ▼
     mainland     cn.dat     other
         │                     │
         ▼                     ▼
  [system 上游]           [DoH / SOCKS5]
  (系统物理出口DNS)       (走代理出站)
```

- 依赖循环检测：SOCKS5/HTTP 节点域名、更新下载域名及未配置 bootstrap 的 DoH 域名均由 `dns.rules` 解析。若检测到 DNS 上游与出站代理之间存在循环依赖，加载配置时报错 `DNS dependency cycle`。
- DNS 劫持：配置 `dns.hijack: true` 且 `dns.enabled: true` 时，接管 53 端口请求并转入内置 DNS 引擎处理。启动前会检查本机 53 端口（UDP/TCP）是否已被其他服务（如 `dnsmasq`、`systemd-resolved` 等）占用；若存在冲突将直接报错并中止启动，避免透明回包绑定 53 端口失败导致静默超时。
- DNS 缓存机制：默认启用 `arc` 算法与 Serve-Stale（宽限期 `24h`、返回保护 TTL `5s`，后台 SingleFlight 异步刷新），并每 `1h` 持久化至 `data/dns_cache.dat`；对无状态 EDNS0 选项（Padding/Cookie 等）及 `NODATA`/`NXDOMAIN` 否定响应（默认 `negative_ttl: 60s`，同时作为无 SOA 兜底与含 SOA 时的最大 TTL 上限）正常缓存，但否定响应不启用 Serve-Stale（过期即同步重查上游）且不持久化落盘；上游返回有效的非截断 `NOERROR`/`NXDOMAIN` 应答但不可缓存时（如 TTL=0 记录、SOA 最小 TTL 为 0、`negative_ttl: 0` 下的无 SOA 否定响应或超 16 KiB 上限），不写入新缓存并主动驱逐同键旧/过期缓存，避免 Serve-Stale 滞留陈旧记录（上游超时、`SERVFAIL`/`REFUSED`、截断包及 `fallback` 应答仍保留过期缓存兜底）；缓存容量或 `16 MiB` 字节上限承压时，LRU 与 ARC 均通过索引最小堆优先替换已完全失效条目（按最早失效顺序释放够用即停，不延长 TTL、无定时清扫，ARC 自然失效不写入幽灵列表也不调整冷热目标 `p`），无失效项时沿用原淘汰策略；`type: system` 上游按当前系统 DNS 服务器列表签名隔离缓存，切换网络或重启后自动失效旧网络条目。

### 分流与出站

- 规则按配置顺序依次匹配：`cidr`（IP 或网段）、`geoip`（国家代码库）、`port`（目标端口）、`network`（协议类型）。
- 未命中的流量由末尾未设条件的默认规则处理。
- 热重载（`proxy reload`）不中断已建立的连接，新发起的连接应用新规则。每次重载都会读取配置文件。路径和内容均未变化时复用已验证的 YAML 解析结果，仍会重新加载路由与 Geo 数据、更新 DNS 策略并递增配置版本。变更 `web.enabled`、启用中的 `web.listen`、`capture`、`listeners`、`dns.enabled`、`dns.listen`、`stats.enabled`、`stats.persist.enabled`、`stats.persist.file` 或 `service.status_group` 时，重载会提示字段并保留当前配置，需执行 `proxy restart`。
- UDP 发送队列按缓冲区容量分档（64 B–65536 B，与 Windows WinDivert 捕获队列和回包构造共用 `internal/packetbuf` 分级池），直连与代理共享 8 MiB 预算，含正在发送的包。Windows 捕获路径通过自有缓冲移交至会话发送队列减少用户态载荷拷贝，Linux TPROXY 与显式监听保留单次拷入发送池；双平台 SOCKS5 UDP 出站在同档位余量足够（IPv4 10 B / IPv6 22 B）时原地封装，不越档扩容、余量不足自动回退。接收缓冲、空闲池和其他运行时内存另计。`proxy status --json` 的 `udp` 对象提供 `pending_bytes`、`pending_limit` 和 `budget_dropped`。队列超预算丢包已包含在用户态总丢包数中。内核和捕获层各自计数，支持时提供相应字段。
- TCP 中继在 Linux 对直连 `*net.TCPConn` 优先使用 `splice` 零拷贝，其余用户态复制路径（含 Windows 全部连接与 HTTP 预读连接）采用按需升档的池化缓冲（空闲/小包保持 `4 KiB`，突发读满时按需借用 `128 KiB`，回落小包即归还池中），兼顾高吞吐与低空闲内存占用；UDP 分流在配置启动、热重载与 Geo 更新时按可达 UDP 规则分析依赖（跳过 TCP 专有规则并在首条无条件适用规则处停止）并同代预建只读出站模板：仅固定出站时直接返回快照模板（不分配二级缓存），仅依赖 IP（CIDR/GeoIP/private）或仅依赖端口时分别按规范化 IP（保留 IPv6 区域）或目标端口简化缓存键（未命中、会话与日志始终使用真实目标），其余混合规则保留完整目标键；每个监听协程独享最近键一级缓存，并在可达规则达到 8 条或存在真实 GeoIP 数据库匹配时按需启用 256 组双槽二级缓存（快照切换即失效）。上述优化均无需新增配置项。
- UDP 热重载按当前规则决定直连或代理。已有 SOCKS5 会话匹配同一流且仍走代理时，会沿用建立时的代理，回收后重建或新流使用当前配置。全局和网关接管的上游地址与防回环规则变化仍须重启。
- DNS 过期缓存的后台刷新对同一键合并，最多并发 16 个。满载时仍返回允许使用的过期答案，后续命中可重试。清空缓存和重载后，旧请求不能回填；磁盘缓存删除失败会单独报错。
- 含 EDNS Cookie 的查询在缓存未命中时独立向上游查询，防止共享其他请求的 Cookie。命中时仍使用原有答案缓存，缓存响应已去除 OPT。普通查询和 Padding 查询仍可合并。
- `system` 上游为每次查询使用同一组服务器完成缓存匹配和实际交换。系统 DNS 发现失败时，按最后成功发现的规则匹配当前域名，只读取该服务器组已有的缓存答案。未命中时走原有备用上游或返回查询失败。
- TCP、UDP 的空闲时间按进程单调时钟计算，系统校时期间仍按实际经过的时间续期和回收。
- `udp.capture_dropped` 在同一 Proxy 进程中跨 WinDivert 暂停和恢复累计。进程重启后重新计数。
- `debug` 日志记录接管暂停和恢复、配置重载失败阶段、DNS 合并及刷新失败。WinDivert 还会按已有回收周期汇总映射占用、表满、过期 token 和回收数量。
- DNS 配置和使用的出站配置相同时，重载保留当前内存缓存。DNS 未使用 GeoSite 规则时，GeoSite 更新会保留全部 DNS 缓存。DNS 使用 GeoSite 规则时，更新或热重载按实际加载的 DAT 内容检查每个域名的上游及其 DNS 依赖，只让解析路径变化或无法验证的条目失效。日志记录此次保留和移除的条数。
- 启动时仅恢复策略标识匹配且仍在有效期或 Serve-Stale 宽限期内的持久缓存。启用了 GeoSite 规则的旧版快照缺少内容标识，首次升级需要重新解析这些记录。

## 快速上手

### 环境要求

- 编译工具：Go 1.26.4 或更新版本。
- Linux：内核支持 nftables、TPROXY（`CONFIG_NETFILTER_XT_TARGET_TPROXY`）与 cgroup v2；系统安装有 `iproute2`（支持 `ss --cgroup`）、`nftables`、`systemd`。
- Windows：Windows 10 2004 / Windows Server 2022 或更新版本（x64）；运行目录需放置 `WinDivert.dll` 与 `WinDivert64.sys`。

### 编译构建

从根目录编译：

```sh
# 编译所有程序 (cmd/proxy, cmd/m0, cmd/proxy-probe)
go build ./cmd/...

# 代码检查与单元测试
go vet ./...
go test ./...
```

为 Linux ARM64 交叉编译：

```powershell
$env:GOOS = "linux"
$env:GOARCH = "arm64"
go build -o ./dist/linux-arm64/proxy ./cmd/proxy
Remove-Item Env:GOOS, Env:GOARCH
```

### 运行与测试

1. 校验配置文件：
   ```sh
   go run ./cmd/proxy --config configs/m1.yaml config check
   ```

2. 前台运行：
   ```sh
   go run ./cmd/proxy --config configs/global.yaml run
   ```

3. 检查状态与连接：
   ```sh
   go run ./cmd/proxy status --json
   go run ./cmd/proxy connections list
   go run ./cmd/proxy dns test example.com --type A
   ```

## 配置说明

默认配置文件路径：
- Linux 服务模式：`/etc/proxy/proxy.yaml`
- Linux 前台模式：`~/.proxy/proxy.yaml` 或当前目录
- Windows：`%USERPROFILE%\.proxy\proxy.yaml`

### 全局配置示例（global.yaml）

```yaml
version: 1
log: info

capture:
  scope: global
  ipv4: true
  ipv6: true
  port: 15080
  udp: true

outbounds:
  direct:
    type: direct
  proxy-socks:
    type: socks5
    address: 127.0.0.1:7890
    udp: true

routing:
  rules:
    - cidr:
        - 127.0.0.0/8
        - 10.0.0.0/8
        - 172.16.0.0/12
        - 192.168.0.0/16
        - ::1/128
        - fe80::/10
      outbound: direct
    - geoip: cn
      outbound: direct
    - outbound: proxy-socks

dns:
  enabled: true
  hijack: true
  listen:
    - '127.0.0.1:15353'
    - '[::1]:15353'
  upstreams:
    mainland:
      type: system
    remote-doh:
      type: doh
      address: https://1.1.1.1/dns-query
      outbound: proxy-socks
  rules:
    - geosite: cn
      upstream: mainland
    - domain_suffix: aliyun.com
      upstream: mainland
    - upstream: remote-doh
```

### DNS 规则语法

`dns.rules` 自上而下匹配：
- `domain`：完全匹配域名（如 `api.github.com`）。
- `domain_suffix`：匹配域名及其子域（如 `github.com` 会匹配 `raw.githubusercontent.com`）。
- `geosite`：匹配 DAT 文件分类（如 `cn`）。
- 默认规则：末尾需包含一条不带匹配条件的回退规则（如 `- upstream: remote-doh`）。

### 字段参考与默认值

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `version` | `1` | 配置版本号 |
| `log` | `info` | 日志输出级别：`debug`、`info`、`warn` 或 `error`（不区分大小写） |
| `network.connect_timeout` | `10s` | 出站 TCP 建连超时时间 |
| `network.idle_timeout` | `1h` | TCP 连接应用层空闲超时时间（`0s` 表示禁用硬超时，默认 `1h` 兼容移动端推送长连接）。WinDivert 为已接收的连接保留映射，连接结束后短暂保留映射以改写末尾报文。 |
| `network.max_connections` | `1024` | 并发活动 TCP 连接上限（范围 `1`~`16384`） |
| `network.udp_timeout` | `60s` | UDP 会话空闲回收超时时间（最高 `24h`）。WinDivert 在直连、代理会话或异步 DNS 查询持有回包 token 期间保留映射。 |
| `network.max_udp_sessions` | `1024` | 并发活动 UDP 会话上限（范围 `1`~`16384`） |
| `network.tcp_keepalive.enabled` | `true` | 是否为入站监听与出站拨号启用 TCP Keep-Alive（跨平台统一覆盖 Go 15s 默认值） |
| `network.tcp_keepalive.idle` | `2h` | 首次发送 Keep-Alive 探测前的空闲时长（Linux 内核默认值 `7200s`，范围 `1s`~`24h`） |
| `network.tcp_keepalive.interval` | `75s` | 连续探测包发送间隔（Linux 内核默认值 `75s`，范围 `1s`~`24h`） |
| `network.tcp_keepalive.count` | `9` | 判定断连前的最大未应答探测次数（Linux 内核默认值 `9`，范围 `1`~`100`） |
| `network.ipv6_fallback` | `true` | 是否为 `direct` TCP 出站启用 IPv6→IPv4 Happy Eyeballs 连接级回退 |
| `network.ipv6_fallback_delay` | `300ms` | 发起 IPv6 连接后触发同域名 IPv4 竞速拨号的错峰等待时间（开启回退时需大于 `0` 且小于 `connect_timeout`） |
| `capture.scope` | `off` | 接管范围：`global`（本机全局）、`gateway`（双平台网关：外部转发+本机出站）、`application`（仅 Windows）、`lab` 或 `off` |
| `capture.interfaces` | 空 | 网关模式下可选的外部入口网卡列表（Linux 如 `[eth0]`，Windows 如 `["Wi-Fi"]`）；`scope: gateway` 下留空则接管全部外部/转发流量 |
| `capture.ipv4` / `ipv6` | `true` / `true` | 是否启用对应协议族的接管 |
| `capture.port` | `15080` | 内核重定向的目标监听端口 |
| `capture.udp` | `false` | 是否接管 UDP 流量 |
| `dns.enabled` | `false` | 是否启用内置 DNS 引擎 |
| `dns.hijack` | `false` | 是否接管 53 端口 DNS 请求 |
| `dns.timeout` | `4s` | DNS 上游请求超时时间 |
| `dns.cache.enabled` | `true` | 是否启用 DNS 缓存 |
| `dns.cache.max_entries` | `4096` | DNS 响应缓存条目上限 |
| `dns.cache.algorithm` | `arc` | 缓存替换算法：`arc` 或 `lru` |
| `dns.cache.negative_ttl` | `60s` | 否定/NODATA 响应的兜底与最大缓存时间（`0s` 时仅缓存含 SOA 的否定响应） |
| `dns.cache.stale.enabled` | `true` | 是否启用 Serve-Stale（仅对正向有效记录生效，否定响应过期即同步重查） |
| `dns.cache.stale.stale_ttl` | `24h` | 过期后仍可容忍使用的最大宽限窗口（最高 `24h`） |
| `dns.cache.stale.serve_ttl` | `5s` | 返回过期缓存时重写给客户端的保护 TTL |
| `dns.cache.persist.enabled` | `true` | 是否启用 DNS 缓存本地持久化 |
| `dns.cache.persist.file` | `data/dns_cache.dat` | DNS 缓存持久化文件路径（相对于配置文件目录） |
| `dns.cache.persist.sync_interval` | `1h` | 后台定期落盘间隔（`0s` 仅在正常退出时保存） |
| `routing.geoip_db` | `data/geoip.dat` | GeoIP 数据文件路径（相对于配置文件目录） |
| `dns.geosite_file` | `data/geosite.dat`| GeoSite 数据文件路径（相对于配置文件目录） |
| `geo.geoip.url` | `Loyalsoldier/v2ray-rules-dat` 最新 `geoip.dat` | `proxy geo update` 默认拉取的 GeoIP 数据源，可在配置中覆盖 |
| `geo.geosite.url` | `Loyalsoldier/v2ray-rules-dat` 最新 `geosite.dat` | `proxy geo update` 默认拉取的 GeoSite 数据源，可在配置中覆盖 |
| `update.repo` | `LovelyToaster/Proxy` | `proxy update` 默认检查的 GitHub 仓库（`owner/repo`） |
| `update.base_url` | 空（使用 GitHub Releases） | 可选自定义镜像/发布根地址（仅允许 HTTPS 或本地回环 HTTP） |
| `update.channel` | `stable` | 默认更新通道：`stable` 或 `prerelease` |
| `web.enabled` | `false` | 是否启用内置 Web 状态控制台 |
| `web.listen` | `127.0.0.1:9100` | Web 控制台监听地址（启用 `web.enabled` 时默认） |
| `stats.enabled` | `true` | 是否启用历史统计聚合（按 5 分钟聚合，不统计流量字节） |
| `stats.persist.enabled` | `true` | 是否启用统计数据本地持久化 |
| `stats.persist.file` | `data/stats.dat` | 统计数据持久化文件路径（相对于配置文件目录） |
| `stats.persist.retention_days` | `7` | 历史统计滚动保留天数（范围 `1`~`30`） |
| `stats.persist.sync_interval` | `1h` | 定期保存间隔（`0s` 仅在正常退出时保存，范围 `0s`~`24h`） |

## 命令行（CLI）参考

`proxy` 是管理与排错的主要入口。

### 管理命令

Windows 命名管道和 Linux 管理套接字在接收连接失败时会记录日志并自动重试，等待时间从 10 毫秒逐步增加至 1 秒。成功接收后重置等待时间。主接口连续重试 10 次仍失败，或监听器意外关闭时，代理会报告错误并执行正常退出清理。可选的只读状态接口独立重试，监听器意外关闭时记录错误，主接口和转发继续运行。停止服务会立即打断重试等待。

| 命令 | 参数与选项 | 说明 |
|---|---|---|
| `proxy run` | `--config <path>` | 在前台启动代理进程 |
| `proxy start` | `--config <path>` | 注册并启动后台服务（需要管理员权限） |
| `proxy stop` | 无 | 停止后台服务并清理网络规则 |
| `proxy restart`| 无 | 重启后台服务 |
| `proxy reload` | 无 | 重载分流规则与 DNS 策略 |
| `proxy config check` | `--config <path>` | 检查配置文件语法与依赖关系 |
| `proxy update` | `--check` `--version <tag>` `--force` `--prerelease` `--base-url <url>` `--json` | 自动检查并更新软件、Windows WinDivert 驱动及缺失的内置 Geo 数据 |
| `proxy version`| `--json` | 打印版本信息（`--json` 包含构建 Commit、平台及 Windows 驱动摘要） |

### 软件内自动更新与发布工作流

1. **一键软件内更新（Windows & Linux）**：
   ```sh
   # 自动检查并更新到最新正式版（含 Windows WinDivert 驱动与服务自动恢复）
   proxy update

   # 仅检查新版本与驱动变更（不修改本地文件）
   proxy update --check --json

   # 强制重新下载并覆盖软件与驱动 / 指定版本
   proxy update --force
   proxy update --version v0.2.0
   ```
   - **不断网更新流程**：`proxy update` 先在现有代理服务保持运行期间完成下载、SHA-256 双重校验（对照 `checksums.txt` 与 `release-manifest.json`）、安全解压与新二进制 `version`/`config check` 预检，全部通过后再停服替换。若当前运行的是预发布版（如 `v0.1.0-rc.1`），`proxy update` 会自动跟进后续预发布版直至正式版；升级至正式版后默认回到 `stable` 通道。当仓库尚未发布正式版时，可使用 `proxy update --prerelease` 更新至最新预发布版；本地开发构建（如 `0.1.0-dev`）在未找到正式版时也会自动回退到最新预发布版。
   - **Windows 行为**：若 `ProxyD` 正在运行则自动停止；仅当 `WinDivert.dll` / `WinDivert64.sys` 哈希发生变化、缺失或指定 `--force` 时，自动通过 SCM 停止并卸载 `WinDivert` 驱动再替换文件；替换完成后同步卸载注册表 `DisplayVersion` 并自动恢复 `ProxyD`，失败自动回滚。
   - **Linux 行为**：若检测到当前程序通过 `.deb` 安装（`dpkg -S` 归属 `proxy`），自动下载校验对应 `.deb` 并执行 `dpkg -i` 升级；否则走 `.tar.gz` 原子替换并重启 `proxyd.service`，失败自动回滚（Linux 内核内置 TPROXY/nftables，无需独立驱动文件）。

2. **Git 发布工作流（GitHub Actions）**：
   - 推送代码至 `master` 或提交 Pull Request 会自动触发 `.github/workflows/ci.yml`（运行 Windows/Linux 双平台 `go vet`、`go test` 与多架构交叉编译）。
   - 推送语义化版本标签（如 `git tag v0.2.0 && git push origin v0.2.0`）或在 Actions 页面手动触发 `.github/workflows/release.yml` 时，流水线会自动拉取并强校验 `platform/windows/windivert.json` 指定的官方 WinDivert 驱动与 `Loyalsoldier/v2ray-rules-dat` 的最新 `geoip.dat` / `geosite.dat`，统一打包发布：
     - Windows x64：`Proxy-Setup-<version>-x64.exe`（NSIS 安装包）、`proxy-windows-amd64.zip`
     - Linux amd64 / arm64：`proxy_<version>_{amd64,arm64}.deb`、`proxy-linux-{amd64,arm64}.tar.gz`
     - 通用校验元数据：`checksums.txt`、`release-manifest.json`

### 状态与监控

| 命令 | 参数与选项 | 说明 |
|---|---|---|
| `proxy status` | `--json` | 查看运行时状态、连接数与丢包统计 |
| `proxy stats` | `--range 1h\|24h\|7d\|session` `--json` | 查看滚动历史统计与本次运行汇总（含异常分类） |
| `proxy logs` | `-f, --follow` | 查看并跟踪内存日志缓冲区 |
| `proxy connections list` | `--json` | 列出当前活动连接 |

### DNS 与 Geo 数据库

| 命令 | 参数与选项 | 说明 |
|---|---|---|
| `proxy dns status` | `--json` | 查看上游请求统计与缓存状态 |
| `proxy dns flush` | 无 | 清空 DNS 内存缓存与持久化文件 |
| `proxy dns test <域名>` | `--type A` `--tcp` `--server <IP:PORT>` | 测试指定域名的解析流向 |
| `proxy geo status` | `--json` | 查看当前生效的 Geo 数据库版本 |
| `proxy geo update` | 无 | 检查并拉取最新 Geo 数据库 |

### 接管状态与抓包

| 命令 | 参数与选项 | 说明 |
|---|---|---|
| `proxy capture status` | `--json` | （Windows）检查 WinDivert 驱动状态 |
| `proxy capture sniff` | `--duration 10s --filter <expr>` | （Windows）限时加载驱动抓包并统计数量 |
| `proxy capture-cleanup` | 无 | （Linux）清理当前网络命名空间残留的接管规则 |

Windows 上若 `WinDivertOpen` 报找不到文件，检查 `proxy.exe` 同目录的 `WinDivert64.sys`，以及 `sc.exe qc WinDivert` 显示的已注册驱动路径。已有服务登记时，WinDivert 会尝试启动该服务。

### Web 控制台

在配置文件中启用 `web.enabled: true`（或指定 `web.listen`）后，可通过浏览器访问控制台（默认 `http://127.0.0.1:9100`）：

- 外观可选浅色、深色或跟随系统。页面首次绘制前会恢复浏览器保存的选择。浏览器禁用本地存储时，默认跟随系统，手动选择仅在当前页面生效。
- 实时查看当前驱动/模式、活动连接（含还原后的真实源地址）与 UDP 会话统计；
- 查看 DNS 命中率、缓存条目数、累计平均处理延迟（总体及过期缓存命中、有效缓存命中、上游查询、查询失败各分类耗时，按 `µs`/`ms`/`s` 自适应展示）、各上游请求分布及细分未命中原因（`uncacheable_queries`、`uncacheable_responses`、`negative_no_soa`、`system_bypass`）；
- 查看分级滚动内存日志（支持关键词搜索与按级别筛选），并支持在页面中**临时切换运行期日志级别**（如临时开启 `debug` 排查 TCP/UDP 分流与 DNS 解析路径）；临时调整仅在当前运行期生效，不回写配置文件，点击“恢复默认”、执行重载配置（`Reload`）或重启服务后将自动恢复为配置默认级别；
- 默认进入「总览」，实时展示当前驱动/范围、TCP 活跃连接与连接表、UDP 活跃会话及 DNS 缓存条目数；其余累计指标（TCP 总失败、UDP 总丢包、出站分流（含 TCP 连接与 UDP 会话）、DNS 命中率/延迟/上游分流与查询分布）直接读取「统计」引擎的近 24 小时滚动数据，启用持久化时重启后仍连续保留并与「统计」页保持一致。关闭 `stats.enabled` 后，总览累计指标及分布改为展示本次运行数据。侧栏可进入「统计」「性能」及「日志」（旧书签 `#errors` 自动跳转至「统计」）。
- 「统计」合并展示历史统计与异常分类（不含流量字节统计），支持切换「近 1 小时」「近 24 小时」「近 7 天」及「本次运行」。前三个时段基于本地默认 7 天滚动保存的数据，跨重启连续展示；「本次运行」汇总自启动持续累计（热重载保留、重启重算，趋势图最多显示近 7 天）。页面包含连接/会话与 DNS 趋势、异常与丢包趋势、出站分流与质量（汇总拨号/转发与按会话去重的 UDP 异常）、协议/IP 版本分布与直连 IPv6 回退 IPv4、DNS 上游延迟与未进入缓存原因，以及 TCP/UDP/DNS 异常明细和 UDP 实时发送队列。CLI 可用 `proxy stats --range 24h --json` 查看同类统计，`proxy status --json` 与 `proxy dns status --json` 仍保持原有输出。
- 「性能」展示 Proxy 进程 CPU 占用率、常驻内存、Go 堆使用量与协程数。CPU 按整机逻辑处理器总容量为 100% 计算，常驻内存已包含 Go 堆的驻留部分。后端启动后每 2 秒持续采样并保留最近 5 分钟历史，打开页面即可直接查看近期趋势并支持鼠标悬停查看各采样点明细（常驻内存气泡同步展示 Go 堆使用量），服务重启后重新绘制。
- 数据页每 2 秒刷新当前可见页面，支持手动刷新、配置重载和清空 DNS 缓存。刷新失败时保留上次成功数据并标明过期时间。状态接口为 `GET /api/overview`、`GET /api/stats?range=1h|24h|7d|session`、`GET /api/performance`（并保留 `GET /api/errors` 兼容接口），共用控制台监听地址。
- 验证可运行 `go test ./internal/stats ./internal/dnsengine ./internal/session ./internal/core ./internal/web` 和 `node --test internal/web/overview.test.cjs`。透明接管仍需在对应系统上执行平台验收。

## 系统服务

### Linux（systemd）

1. 启动与注册：
   ```sh
   # 准备 /etc/proxy/proxy.yaml 后执行
   sudo proxy start
   ```
   命令会自动创建受限账号 `proxyd`，生成 systemd 单元文件，授予 `CAP_NET_ADMIN` 能力，并在 `/var/lib/proxyd` 建立运行时目录。

2. 服务管理：
   ```sh
   sudo proxy service enable     # 设置开机自启
   sudo proxy service status     # 查看服务状态
   sudo proxy logs -f            # 查看运行日志
   sudo proxy stop               # 停止服务并释放网络规则
   ```

### Windows（SCM）

1. 安装：
   - 运行安装包 `dist/installer/Proxy-Setup-x64.exe`，安装到 `C:\Program Files\Proxy`（升级或卸载时会自动停止服务并卸载 `WinDivert` 驱动以解除文件锁，安装完成后自动恢复运行）。
   - 配置文件保存在 `%USERPROFILE%\.proxy\proxy.yaml`，运行时数据在 `%USERPROFILE%\.proxy\runtime`。

2. 服务管理（以管理员身份在 PowerShell 中执行）：
   ```powershell
   proxy config check
   proxy service install
   proxy service enable
   proxy service start
   proxy status --json
   proxy service stop
   ```

## 测试与验证

### 测试脚本

- 控制台以 `/app.js` 为 ES 模块入口，首次进入日志页时按需加载独立模块 `/logs.js`。修改时先看 `internal/web/static/`，再看 `internal/web/src/js/` 和 `internal/web/src/css/`。Go 在创建静态资源处理器时按文件名前缀顺序拼接主模块和 `/style.css`，主模块内的片段共享模块作用域。事件通过脚本绑定，重新编译即可生效。
- 控制台请求状态回归测试可在 Windows 和 Linux 运行 `node --test internal/web/overview.test.cjs`，使用 Node.js 内置测试工具，无需安装第三方包。测试在临时目录按服务端顺序组装主脚本，以原生 ES 模块加载，并通过相对路径按需导入日志模块。每个用例结束时清理临时目录。
- TCP 与 UDP 转发、路由及 DNS 缓存微基准与存活堆对照可运行：
  ```sh
  go test -run '^$' -bench 'Relay|UDPRoute|Cache|SOCKS5UDPWrite' -benchmem ./internal/stream ./internal/core ./internal/dnsengine ./internal/session ./internal/windivert ./internal/outbound
  ```
  其中 `internal/windivert` 基准仅在 Windows 编译运行；微基准用于对照本地路径与内存开销，不能替代各平台的真实透明接管验收。

- Windows：
  - `scripts/windows/m1-windows.ps1`：编译并验证回环转发与服务启停。
  - `scripts/windows/windivert-smoke-windows.ps1`：驱动加载、抓包与卸载测试。
  - `scripts/windows/windivert-relay-smoke-windows.ps1`：在管理员 PowerShell 中验证限定应用的双栈 TCP/UDP 转发、退出恢复及 DNS 53 接管。DNS 阶段需要 53 端口在 Proxy 启动前空闲。
  - `scripts/windows/manual-global-test-windows.ps1`：公网分流与 DNS 缓存测试。
  - `scripts/windows/gateway-windows.ps1`：Windows 移动热点/网关模式（`scope: gateway`）驱动接管与本机自捕获测试。
  - `scripts/windows/throughput-windows.ps1`：Windows 双栈与 WinDivert 吞吐测速与 CPU/RSS 采集；支持 `-Mode layered`（直连 / 纯 `stream.Relay` / 交替顺序 `windivert-scoped` 与 `windivert-full` 分层对照，含端口冲突检查、中位数与范围汇总、每 GiB CPU 与退出清理校验）、`-Mode remote -RemoteHost <IP>`（独立对端测试）与 `-DiagBuild`（`-tags windivert_diag` 批次与阶段耗时统计）。
- Linux（在隔离网络命名空间运行，不修改宿主机网络）：
  - `scripts/linux/global-linux.sh`：验证双栈全局接管（含 ULA 旁路）与清理逻辑。
  - `scripts/linux/m2-linux.sh`：验证本机及网关双栈 UDP 多目标复用、超时与清理。使用 Python 3 读取状态 JSON，核对会话和发送队列归零。
  - `scripts/linux/m3-linux.sh`：验证 53 端口 DNS 接管与系统 DNS 解析。
  - `scripts/linux/upstream-bypass-linux.sh`：验证 cgroup v2 本地 SOCKS5/Docker 上游豁免。
  - `scripts/linux/throughput-linux.sh`：Linux 命名空间吞吐与延迟基准测试。

### 平台状态与注意事项

- Linux ARM64：已在树莓派 4 上通过原生编译、配置校验、双栈 TPROXY、cgroup 防回环与服务启停测试。
- Linux amd64：组件编译与单元测试已通过，宿主全局透明接管建议在目标发行版中确认。
- Windows x64：WinDivert 报文捕获、本地转发、应用分流、全局接管及移动热点网关模式（`scope: gateway`）已支持；全局接管建议通过 `scripts/windows/manual-global-test-windows.ps1` 实机测试，网关模式建议通过 `scripts/windows/gateway-windows.ps1` 实机测试（局域网单口旁路由模式未单独实机测试）。

## 开发规范

- 代码风格：使用 `gofmt` 格式化。系统特有逻辑使用 `_linux.go` 或 `_windows.go` 后缀及 `//go:build` 条件编译。
- 平台对等：新功能需在 Windows 与 Linux 两侧提供相同行为。
- 网络安全：全局接管前需确保上游进程或 cgroup 处于豁免范围，并在退出路径中包含清理逻辑。
- 提交规范：使用语义化提交前缀（如 `feat:`、`fix:`、`docs:`），提交时注明测试平台与验证命令。
