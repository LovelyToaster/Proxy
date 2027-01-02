function statsStepText(stepSeconds, rangeKey) {
  if (rangeKey === 'session') return '自启动以来按时段统计';
  if (stepSeconds <= 300) return '每 5 分钟统计';
  if (stepSeconds <= 3600) return '按小时统计';
  return '按 6 小时统计';
}

function formatPointLabel(isoStr, stepSeconds) {
  const d = new Date(isoStr);
  if (!Number.isFinite(d.getTime())) return '';
  if (stepSeconds <= 300) return shortClock(d);
  return shortDateTime(d);
}

function formatOutboundType(type) {
  switch ((type || '').toLowerCase()) {
    case 'direct': return '直连';
    case 'socks5': return 'SOCKS5';
    case 'http': return 'HTTP';
    default: return type || '';
  }
}

function renderStats(data, forceRender = false) {
  if (!data) return;
  const { sampled_at: _ignoredSampledAt, ...stableData } = data;
  const sig = statsMetric + ':' + JSON.stringify(stableData);
  if (!forceRender && sig === lastStatsPayload) return;
  lastStatsPayload = sig;

  const summary = data.summary || {};
  const tcp = summary.tcp || {};
  const tcpErr = tcp.errors || {};
  const udp = summary.udp || {};
  const udpDrops = udp.drops || {};
  const udpFails = udp.failures || {};
  const dns = summary.dns || {};
  const dnsLat = dns.latency || {};
  const points = Array.isArray(data.points) ? data.points : [];
  statsPointsCache = points;

  const rangeKey = data.range || statsRange;
  const retention = data.retention_days || 7;
  const metaText = rangeKey === 'session'
    ? '本次启动于 ' + shortDateTime(data.started_at) + ' · 汇总自启动持续累计' +
      (data.trend_capped ? '，趋势图最多显示近 ' + retention + ' 天' : '')
    : '启动于 ' + shortDateTime(data.started_at) + ' · 历史数据保留近 ' + retention + ' 天' +
      (data.last_saved_at ? '，最近保存于 ' + shortClock(data.last_saved_at) : '');

  const rangeButtons = [
    ['1h', '近 1 小时'],
    ['24h', '近 24 小时'],
    ['7d', '近 7 天'],
    ['session', '本次运行']
  ].map(([k, label]) => '<button class="seg-btn' + (rangeKey === k ? ' active' : '') +
    '" data-range="' + k + '">' + label + '</button>').join('');

  const tcpConn = tcp.connections || 0;
  const tcpErrTotal = tcp.errors_total || 0;
  const tcpErrRate = tcpConn > 0 ? ((tcpErrTotal / tcpConn) * 100).toFixed(2) : '0.00';

  const udpSess = udp.sessions || 0;
  const udpDropTotal = udp.dropped || 0;
  const udpFailTotal = udp.failures_total || 0;

  const dnsQueries = dns.queries || 0;
  const dnsHitVal = Number.isFinite(dns.hit_rate) ? dns.hit_rate.toFixed(1) : '0.0';
  const dnsOverallLat = formatLatencyMs(dnsLat.overall_ms, dnsQueries);

  const ipv4Count = summary.ipv4 || 0;
  const ipv6Count = summary.ipv6 || 0;
  const ipTotal = ipv4Count + ipv6Count;
  const ipv6Pct = ipTotal > 0 ? ((ipv6Count / ipTotal) * 100).toFixed(1) : '0.0';
  const ipv4Pct = ipTotal > 0 ? (100 - Number(ipv6Pct)).toFixed(1) : '0.0';
  const v6Att = summary.ipv6_attempts || 0;
  const v6Fb = summary.ipv6_fallbacks || 0;
  const v6FbPct = v6Att > 0 ? ((v6Fb / v6Att) * 100).toFixed(1) : '0.0';

  const kpiHtml = '<div class="overview-grid overview-grid-3">' +
    diagnosticCard('TCP 连接', tcpConn.toLocaleString(),
      '峰值并发 ' + (tcp.peak_active || 0) + ' · 异常 ' + tcpErrTotal.toLocaleString() + ' 次 (' + tcpErrRate + '%)', '次') +
    diagnosticCard('UDP 会话', udpSess.toLocaleString(),
      '峰值并发 ' + (udp.peak_active || 0) + ' · 丢包 ' + udpDropTotal.toLocaleString() + ' / 失败 ' + udpFailTotal.toLocaleString(), '个') +
    diagnosticCard('DNS 命中率', dns.enabled === false ? '未启用' : dnsHitVal,
      dns.enabled === false ? 'DNS 服务未启用' : dnsQueries.toLocaleString() + ' 次查询 · 平均 ' + dnsOverallLat + ' · 失败 ' + (dns.failures || 0).toLocaleString(),
      dns.enabled === false ? '' : '%') +
    '</div>';

  const chartsHtml = '<div class="dashboard-grid">' +
    buildStatsActivityChart(points, data.step_seconds || 3600, rangeKey) +
    buildStatsErrorChart(points, data.step_seconds || 3600, rangeKey) +
    '</div>';

  // 出站分流与建连质量
  const outbounds = Array.isArray(summary.outbounds) ? summary.outbounds : [];
  const totalConnSess = Math.max(1, tcpConn + udpSess);
  const outboundRows = outbounds.length === 0
    ? '<tr><td colspan="5" class="val-muted" style="text-align:center;padding:16px 0">暂无出站记录</td></tr>'
    : outbounds.map(o => {
      const share = Math.round((((o.tcp || 0) + (o.udp || 0)) / totalConnSess) * 100);
      const rate = Number.isFinite(o.success_rate) ? o.success_rate : 100;
      const failCls = (o.failures || 0) > 0 ? ' val-warn' : ' val-muted';
      const rateCls = rate < 98.5 ? ' val-warn' : '';
      const typeText = formatOutboundType(o.type);
      return '<tr><td><div><strong>' + escapeHtml(o.name) + '</strong>' +
        (typeText ? '<span class="stats-table-type">' + escapeHtml(typeText) + '</span>' : '') +
        '</div><div class="mini-bar-track"><div class="mini-bar-fill" style="width:' + share + '%"></div></div></td>' +
        '<td class="num">' + (o.tcp || 0).toLocaleString() + '</td>' +
        '<td class="num">' + (o.udp || 0).toLocaleString() + '</td>' +
        '<td class="num' + failCls + '">' + (o.failures || 0).toLocaleString() + '</td>' +
        '<td class="num' + rateCls + '">' + rate.toFixed(2) + '%</td></tr>';
    }).join('');

  const tcpPct = (tcpConn + udpSess) > 0 ? ((tcpConn / (tcpConn + udpSess)) * 100).toFixed(1) : '0.0';
  const udpPct = (tcpConn + udpSess) > 0 ? (100 - Number(tcpPct)).toFixed(1) : '0.0';

  const outboundPanel = '<section class="diagnostic-panel">' +
    '<div class="stats-panel-head"><h2>出站分流与质量</h2><span class="stats-panel-sub">当前时段汇总</span></div>' +
    '<div class="stats-table-wrap"><table class="stats-table"><thead><tr>' +
    '<th>出站</th><th class="num">TCP 连接</th><th class="num">UDP 会话</th><th class="num">失败</th><th class="num">成功率</th>' +
    '</tr></thead><tbody>' + outboundRows + '</tbody></table></div>' +
    '<div class="stats-divider-section"><div class="ratio-grid">' +
    '<div><div class="ratio-head"><span>协议分布</span><span>TCP ' + tcpPct + '% / UDP ' + udpPct + '%</span></div>' +
    '<div class="ratio-track"><div style="width:' + tcpPct + '%;background:var(--chart-tcp)"></div><div style="width:' + udpPct + '%;background:var(--chart-udp)"></div></div></div>' +
    '<div><div class="ratio-head"><span>IP 版本分布</span><span>IPv4 ' + ipv4Pct + '% / IPv6 ' + ipv6Pct + '%</span></div>' +
    '<div class="ratio-track"><div style="width:' + ipv4Pct + '%;background:var(--chart-tcp)"></div><div style="width:' + ipv6Pct + '%;background:var(--chart-udp)"></div></div></div>' +
    '</div><div class="v6-fallback-row"><span>直连 IPv6 回退 IPv4</span>' +
    '<span class="' + (Number(v6FbPct) > 3 ? 'val-warn' : '') + '">' + v6Fb.toLocaleString() + ' / ' + v6Att.toLocaleString() + ' 次 (' + v6FbPct + '%)</span>' +
    '</div></div></section>';

  // DNS 解析与上游表现
  const dnsPanel = buildStatsDNSPanel(dns);

  // 异常明细与实时队列
  const hasQueue = Number.isFinite(udp.pending_bytes) && Number.isFinite(udp.pending_limit) && udp.pending_limit > 0;
  const queueText = hasQueue
    ? '当前队列 ' + Math.ceil(udp.pending_bytes / 1024).toLocaleString() + ' / ' + Math.round(udp.pending_limit / 1024).toLocaleString() + ' KiB'
    : '当前队列 不可用';
  const queueProgress = hasQueue
    ? '<progress aria-label="发送队列占用" max="' + udp.pending_limit + '" value="' + udp.pending_bytes + '"></progress>'
    : '';

  const dnsFailRow = dns.enabled === false
    ? '<div><dt>查询失败</dt><dd class="val-muted">未启用</dd></div><div><dt>主上游失败后回退</dt><dd class="val-muted">未启用</dd></div>'
    : diagnosticRow('查询失败', dns.failures, ' 次查询', true) + diagnosticRow('主上游失败后回退', dns.fallbacks, ' 次查询', true);

  const anomalySection = '<div class="stats-section-head"><h2>异常明细与发送队列</h2>' +
    '<span>连接、包、次与查询各自独立计数；UDP 发送队列显示当前实时占用</span></div>' +
    '<div class="dashboard-grid"><div class="diagnostic-stack">' +
    '<section class="diagnostic-panel"><div class="stats-panel-head"><h2>TCP 异常</h2><span class="stats-panel-sub">按连接计数</span></div><dl>' +
    diagnosticRow('连接超限拒绝', tcpErr.limit_rejected, ' 个连接', true) +
    diagnosticRow('路由失败', tcpErr.routing_failed, ' 个连接', true) +
    diagnosticRow('拨号准备失败', tcpErr.prepare_failed, ' 个连接', true) +
    diagnosticRow('拨号失败', tcpErr.dial_failed, ' 个连接', true) +
    diagnosticRow('转发失败', tcpErr.relay_failed, ' 个连接', true) +
    '</dl></section>' +
    '<section class="diagnostic-panel"><div class="stats-panel-head"><h2>DNS 异常</h2><span class="stats-panel-sub">按查询计数</span></div><dl>' +
    dnsFailRow +
    '</dl></section></div>' +
    '<section class="diagnostic-panel"><div class="stats-panel-head"><h2>UDP 发送队列与异常</h2><span class="stats-panel-sub">' + queueText + '</span></div>' +
    queueProgress +
    '<div class="udp-subgrid"><div><div class="udp-subgrid-title">丢包分类</div><dl>' +
    diagnosticRow('用户态总丢包', udp.dropped, ' 个包', true) +
    diagnosticRow('队列超预算', udpDrops.budget, ' 个包', true) +
    diagnosticRow('单会话队列满', udpDrops.queue_full, ' 个包', true) +
    diagnosticRow('会话超限', udpDrops.session_limit, ' 个包', true) +
    diagnosticRow('输入异常', udpDrops.invalid_input, ' 个包', true) +
    diagnosticRow('无可用路由', udpDrops.no_route, ' 个包', true) +
    diagnosticRow('会话退出残留', udpDrops.session_exit, ' 个包', true) +
    '</dl></div><div><div class="udp-subgrid-title">会话收发失败</div><dl>' +
    diagnosticRow('会话建立失败', udpFails.open, ' 次', true) +
    diagnosticRow('回包准备失败', udpFails.reply_setup, ' 次', true) +
    diagnosticRow('发送失败', udpFails.send, ' 次', true) +
    diagnosticRow('接收失败', udpFails.receive, ' 次', true) +
    diagnosticRow('回包写入失败', udpFails.reply_write, ' 次', true) +
    '</dl><div class="stats-divider-section"><div class="udp-subgrid-title">系统与捕获层</div><dl>' +
    diagnosticRow('内核丢包', udp.kernel_dropped, ' 个包', true) +
    diagnosticRow('捕获层丢包', udp.capture_dropped, ' 个包', true) +
    '</dl></div></div></div></section></div>';

  const container = document.getElementById('stats-data');
  if (!container) return;
  container.innerHTML = '<div class="stats-toolbar"><div class="seg-group" role="tablist" aria-label="统计时段">' +
    rangeButtons + '</div><div class="stats-panel-sub">' + metaText + '</div></div>' +
    kpiHtml + chartsHtml + '<div class="dashboard-grid">' + outboundPanel + dnsPanel + '</div>' + anomalySection;

  if (statsActHover && statsActHover.idx < points.length) {
    showStatsActivityTip(statsActHover, statsActHover.idx);
  }
  if (statsErrHover && statsErrHover.idx < points.length) {
    showStatsErrorTip(statsErrHover, statsErrHover.idx, data.step_seconds || 3600);
  }
}

function buildStatsDNSPanel(dns) {
  if (dns.enabled === false) {
    return '<section class="diagnostic-panel"><div class="stats-panel-head"><h2>DNS 解析与上游表现</h2><span class="stats-panel-sub">未启用</span></div>' +
      '<p class="metric-sub">配置文件未启用内置 DNS 服务</p></section>';
  }
  const total = dns.queries || 0;
  const lat = dns.latency || {};
  const hitRate = Number.isFinite(dns.hit_rate) ? dns.hit_rate.toFixed(1) + '%' : '0.0%';
  const summaryText = '总命中率 ' + hitRate + ' · 平均延迟 ' + formatLatencyMs(lat.overall_ms, total);

  const items = [
    { name: '有效缓存命中', count: dns.fresh_hits || 0, color: 'var(--pie-fresh)', ms: lat.fresh_ms },
    { name: '过期缓存命中', count: dns.stale_hits || 0, color: 'var(--pie-stale)', ms: lat.stale_ms },
    { name: '上游查询', count: dns.upstream_queries || 0, color: 'var(--pie-other)', ms: lat.upstream_ms },
    { name: '查询失败', count: dns.failures || 0, color: 'var(--pie-fail)', ms: lat.failure_ms }
  ];
  const barSegs = total > 0
    ? items.map(it => '<div style="width:' + ((it.count / total) * 100).toFixed(2) + '%;background:' + it.color + '"></div>').join('')
    : '';
  const tiles = items.map(it => {
    const pct = total > 0 ? ((it.count / total) * 100).toFixed(1) : '0.0';
    return '<div class="dns-tile"><div class="dns-tile-head"><span class="stats-swatch" style="background:' + it.color + '"></span><span>' + it.name + '</span></div>' +
      '<div class="dns-tile-val">' + it.count.toLocaleString() + ' <span class="val-muted">(' + pct + '%)</span></div>' +
      '<div class="dns-tile-sub">平均 ' + formatLatencyMs(it.ms, it.count) + '</div></div>';
  }).join('');

  const upstreams = Array.isArray(dns.upstreams) ? dns.upstreams : [];
  const upRows = upstreams.length === 0
    ? '<tr><td colspan="4" class="val-muted" style="text-align:center;padding:12px 0">暂无上游查询记录</td></tr>'
    : upstreams.map(u => {
      const failCls = (u.failures || 0) > 0 ? ' val-warn' : ' val-muted';
      return '<tr><td><strong>' + escapeHtml(u.name) + '</strong>' +
        (u.type ? '<span class="stats-table-type">' + escapeHtml(u.type) + '</span>' : '') + '</td>' +
        '<td class="num">' + (u.requests || 0).toLocaleString() + '</td>' +
        '<td class="num' + failCls + '">' + (u.failures || 0).toLocaleString() + '</td>' +
        '<td class="num">' + formatLatencyMs(u.avg_latency_ms, u.requests) + '</td></tr>';
    }).join('');

  const reasons = [
    ['不可缓存查询', dns.uncacheable_queries || 0],
    ['不可缓存响应', dns.uncacheable_responses || 0],
    ['无 SOA 否定响应', dns.negative_no_soa || 0],
    ['系统 DNS 绕过', dns.system_bypass || 0]
  ].map(([label, val]) => '<div class="dns-tile"><div class="dns-tile-head">' + label + '</div><div class="dns-tile-val">' + val.toLocaleString() + ' 次</div></div>').join('');

  return '<section class="diagnostic-panel">' +
    '<div class="stats-panel-head"><h2>DNS 解析与上游表现</h2><span class="stats-panel-sub">' + summaryText + '</span></div>' +
    '<div class="ratio-track">' + barSegs + '</div>' +
    '<div class="dns-outcome-grid">' + tiles + '</div>' +
    '<div class="stats-table-wrap"><table class="stats-table"><thead><tr>' +
    '<th>DNS 上游</th><th class="num">请求数</th><th class="num">失败</th><th class="num">平均延迟</th>' +
    '</tr></thead><tbody>' + upRows + '</tbody></table></div>' +
    '<div class="stats-divider-section"><div class="udp-subgrid-title">未进入缓存原因</div><div class="dns-miss-grid">' + reasons + '</div></div>' +
    '</section>';
}
