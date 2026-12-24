// 主题管理
let currentTheme = 'auto';

function setTheme(mode) {
  currentTheme = mode;
  localStorage.setItem('proxy_theme', mode);
  applyTheme();
}

function applyTheme() {
  const root = document.documentElement;
  const isDarkSystem = window.matchMedia('(prefers-color-scheme: dark)').matches;
  const lightBtn = document.getElementById('btn-theme-light');
  const darkBtn = document.getElementById('btn-theme-dark');
  const autoBtn = document.getElementById('btn-theme-auto');

  [lightBtn, darkBtn, autoBtn].forEach(b => {
    if (b) b.classList.remove('active');
  });

  if (currentTheme === 'dark' || (currentTheme === 'auto' && isDarkSystem)) {
    root.classList.remove('light');
    root.classList.add('dark');
  } else {
    root.classList.remove('dark');
    root.classList.add('light');
  }

  if (currentTheme === 'light' && lightBtn) lightBtn.classList.add('active');
  else if (currentTheme === 'dark' && darkBtn) darkBtn.classList.add('active');
  else if (currentTheme === 'auto' && autoBtn) autoBtn.classList.add('active');

  if (hasLoadedOnce && lastOverviewData && lastOverviewData.dns_stats) {
    renderDNSPieChart(lastOverviewData.dns_stats, true);
  }
}

window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
  if (currentTheme === 'auto') applyTheme();
});

// 侧边栏展开与收起
let sidebarOpen = false;
function toggleSidebar(forceState) {
  const sidebar = document.getElementById('sidebar');
  const overlay = document.getElementById('sidebar-overlay');
  const isMobile = window.innerWidth <= 768;

  if (typeof forceState === 'boolean') {
    sidebarOpen = forceState;
  } else {
    sidebarOpen = !sidebarOpen;
  }

  if (isMobile) {
    if (sidebarOpen) {
      sidebar.classList.add('open');
      overlay.classList.add('active');
    } else {
      sidebar.classList.remove('open');
      overlay.classList.remove('active');
    }
  } else {
    if (sidebar.classList.contains('hidden')) {
      sidebar.classList.remove('hidden');
    } else {
      sidebar.classList.add('hidden');
    }
  }
}

// 标签页切换
const pageTitles = { overview: '系统总览', performance: '性能', errors: '异常', logs: '实时日志' };
let currentTab = 'overview';

function tabFromHash(hash) {
  const tab = hash.slice(1);
  return Object.hasOwn(pageTitles, tab) ? tab : 'overview';
}

function switchTab(tab) {
  window.location.hash = tab;
}

function showTab(tab) {
  cancelPageRequests();
  stopLogStream();
  currentTab = tab;
  for (const key of Object.keys(pageTitles)) {
    document.getElementById('view-' + key).classList.toggle('hidden', key !== tab);
    const button = document.getElementById('nav-' + key);
    button.classList.toggle('active', key === tab);
    if (key === tab) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  }
  document.getElementById('page-title').innerText = pageTitles[tab];
  refreshPage();
  if (tab === 'logs') scrollToBottom();
  if (window.innerWidth <= 768) toggleSidebar(false);
}

function cancelPageRequests() {
  overviewController?.abort();
  overviewController = null;
  overviewInFlight = false;
  diagnosticController?.abort();
  diagnosticController = null;
  if (currentTab === 'performance') performanceGap = true;
}

function refreshPage(force = false) {
  if (document.hidden) return;
  if (currentTab === 'overview') return fetchOverviewData(force);
  if (currentTab === 'logs') {
    if (force || streamMode === 'idle') {
      fetchLogLevel();
      initLogStream();
    }
    return;
  }
  return fetchDiagnostic(currentTab, force);
}

function formatDuration(str) {
  if (!str) return '0秒';
  if (str.includes('秒') || str.includes('分') || str.includes('小时')) return str;
  return str.replace(/h/g, '小时').replace(/m/g, '分').replace(/s/g, '秒');
}

// 总览数据获取与渲染
let overviewInFlight = false;
let overviewController = null;
let hasLoadedOnce = false;
let lastOverviewData = null;
let lastOutboundSig = '';
let lastOverviewTime = '';
let reloading = false;
let lastDNSUpstreamSig = '';
let lastDNSPieSig = '';

function hideInitialPieSkeleton() {
  const pieSkeleton = document.getElementById('dns-pie-skeleton');
  const pieCanvas = document.getElementById('dns-pie-canvas');
  if (pieSkeleton) pieSkeleton.classList.add('hidden');
  if (pieCanvas) pieCanvas.classList.remove('hidden');
}

async function fetchOverviewData(force = false) {
  if (overviewInFlight && !force) return;
  if (force && overviewController) {
    overviewController.abort();
  }

  overviewInFlight = true;
  const controller = new AbortController();
  overviewController = controller;
  const timeoutId = setTimeout(() => controller.abort(), 5000);
  const warning = document.getElementById('overview-warning');
  try {
    const res = await fetch('/api/overview', { signal: controller.signal });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const data = await res.json();
    if (controller !== overviewController) return;
    hideInitialPieSkeleton();
    renderOverview(data, !hasLoadedOnce);
    hasLoadedOnce = true;
    lastOverviewTime = new Date().toLocaleTimeString();
    if (warning) warning.hidden = true;
  } catch (e) {
    if (controller !== overviewController) return;
    if (!hasLoadedOnce) showInitialLoadError();
    if (warning) {
      warning.textContent = hasLoadedOnce
        ? '数据已过期，上次更新于 ' + lastOverviewTime + '，正在重试。'
        : '暂时无法加载数据，正在重试。';
      warning.hidden = false;
    }
  } finally {
    clearTimeout(timeoutId);
    if (controller === overviewController) {
      overviewInFlight = false;
      overviewController = null;
    }
  }
}

function showInitialLoadError() {
  const errHtml = '<div style="color: var(--text-muted); font-size: 14px;">数据加载失败，请等待重试或点击右上角“刷新数据”</div>';
  const outboundList = document.getElementById('outbound-list');
  const tableBody = document.getElementById('active-conns-body');
  const dnsUpstreamList = document.getElementById('dns-upstream-list');
  const legend = document.getElementById('dns-pie-legend');
  if (outboundList) outboundList.innerHTML = errHtml;
  if (dnsUpstreamList) dnsUpstreamList.innerHTML = errHtml;
  if (legend) legend.innerHTML = errHtml;
  if (tableBody) {
    tableBody.innerHTML = '<tr><td colspan="5" style="text-align: center; color: var(--text-muted); padding: 16px 0;">数据加载失败，请等待重试或点击右上角“刷新数据”</td></tr>';
  }
}

function renderOverview(data, forceRender = false) {
  if (!data) return;
  lastOverviewData = data;

  // 卡片 1: 实际驱动
  const driverElem = document.getElementById('metric-driver');
  const scopeElem = document.getElementById('metric-scope');
  if (driverElem) {
    driverElem.innerText = data.capture_state === 'waiting_upstream'
      ? '接管已暂停，等待本机上游'
      : data.driver || '关闭';
  }
  if (scopeElem) scopeElem.innerText = `范围：${data.scope || '未启用'}`;

  // 卡片 2: TCP 连接
  const tcpElem = document.getElementById('metric-tcp');
  const tcpSubElem = document.getElementById('metric-tcp-sub');
  const tcpErrors = data.tcp_errors || {};
  const tcpFailures = (tcpErrors.limit_rejected || 0) + (tcpErrors.routing_failed || 0) +
    (tcpErrors.prepare_failed || 0) + (tcpErrors.dial_failed || 0) + (tcpErrors.relay_failed || 0);
  if (tcpElem) tcpElem.innerText = `${data.active_tcp || 0} 个活跃 / 上限 ${data.max_tcp || 256}`;
  if (tcpSubElem) tcpSubElem.innerText = `总失败 ${tcpFailures.toLocaleString()} 次`;

  // 卡片 3: UDP 传输
  const udpSessionsElem = document.getElementById('metric-udp-sessions');
  const udpDropsElem = document.getElementById('metric-udp-drops');
  if (data.udp_stats) {
    if (udpSessionsElem) udpSessionsElem.innerText = `${data.udp_stats.active || 0} 会话`;
    const drops = (data.udp_stats.dropped || 0) + (data.udp_stats.kernel_dropped || 0) + (data.udp_stats.capture_dropped || 0);
    if (udpDropsElem) udpDropsElem.innerText = `总丢包 ${drops.toLocaleString()}`;
  }

  // 卡片 4: DNS 缓存
  const dnsCachedElem = document.getElementById('metric-dns-cached');
  const dnsSubElem = document.getElementById('metric-dns-sub');
  if (data.dns_stats) {
    const cached = data.dns_stats.cached || 0;
    const maxEntries = data.dns_stats.max_entries || 4096;
    const hitRate = data.dns_stats.hit_rate || '0%';
    const queries = data.dns_stats.queries || 0;
    const latency = data.dns_stats.latency || {};
    const overallLatency = formatLatencyMs(latency.overall_ms, queries);
    if (dnsCachedElem) dnsCachedElem.innerText = `${cached} 条 / ${maxEntries} 条`;
    if (dnsSubElem) dnsSubElem.innerText = `命中率 ${hitRate} · 平均延迟 ${overallLatency}`;
  }

  // 出站分流统计（带进度横条，按数量降序排列）
  const outboundList = document.getElementById('outbound-list');
  const outboundFooter = document.getElementById('outbound-footer');
  if (outboundList) {
    const connected = data.connected || {};
    const outboundSig = JSON.stringify(connected);
    if (forceRender || outboundSig !== lastOutboundSig) {
      lastOutboundSig = outboundSig;
      const keys = Object.keys(connected);
      keys.sort((a, b) => (connected[b] || 0) - (connected[a] || 0));

      let total = 0;
      keys.forEach(k => { total += connected[k] || 0; });

      if (keys.length === 0 || total === 0) {
        outboundList.innerHTML = '<div style="color: var(--text-muted); font-size: 14px;">暂无出站连接数据</div>';
      } else {
        outboundList.innerHTML = keys.map(name => {
          const count = connected[name] || 0;
          const pct = total > 0 ? Math.round((count / total) * 100) : 0;
          return `
            <div class="outbound-item">
              <div class="outbound-header">
                <span class="outbound-name">${escapeHtml(name)}</span>
                <span class="outbound-count">${count.toLocaleString()} 次 (${pct}%)</span>
              </div>
              <div class="progress-track">
                <div class="progress-fill" style="width: ${pct}%;"></div>
              </div>
            </div>
          `;
        }).join('');
      }

      if (outboundFooter) {
        outboundFooter.innerHTML = `
          <span>出站出口总数：${keys.length}</span>
          <span>累计总连接：${total.toLocaleString()}</span>
        `;
      }
    }
  }

  // 活跃连接列表
  const tableBody = document.getElementById('active-conns-body');
  if (tableBody) {
    renderConnections(tableBody, data.active_conns || []);
  }

  // DNS 上游分流统计（按数量降序排列）
  const dnsUpstreamList = document.getElementById('dns-upstream-list');
  const dnsUpstreamFooter = document.getElementById('dns-upstream-footer');
  if (dnsUpstreamList && data.dns_stats) {
    const upstreams = data.dns_stats.upstream_requests || {};
    const upstreamSig = JSON.stringify(upstreams);
    if (forceRender || upstreamSig !== lastDNSUpstreamSig) {
      lastDNSUpstreamSig = upstreamSig;
      const keys = Object.keys(upstreams);
      keys.sort((a, b) => (upstreams[b] || 0) - (upstreams[a] || 0));

      let total = 0;
      keys.forEach(k => { total += upstreams[k] || 0; });

      if (keys.length === 0 || total === 0) {
        dnsUpstreamList.innerHTML = '<div style="color: var(--text-muted); font-size: 14px;">暂无 DNS 上游请求数据</div>';
      } else {
        dnsUpstreamList.innerHTML = keys.map(name => {
          const count = upstreams[name] || 0;
          const pct = total > 0 ? Math.round((count / total) * 100) : 0;
          return `
            <div class="outbound-item">
              <div class="outbound-header">
                <span class="outbound-name">${escapeHtml(name)}</span>
                <span class="outbound-count">${count.toLocaleString()} 次 (${pct}%)</span>
              </div>
              <div class="progress-track">
                <div class="progress-fill-dns" style="width: ${pct}%;"></div>
              </div>
            </div>
          `;
        }).join('');
      }

      if (dnsUpstreamFooter) {
        dnsUpstreamFooter.innerHTML = `
          <span>上游服务器数：${keys.length}</span>
          <span>累计总解析请求：${total.toLocaleString()}</span>
        `;
      }
    }
  }

  // DNS 查询分布饼状图
  renderDNSPieChart(data.dns_stats, forceRender);
}

// Connections are sorted by ID. Retain existing nodes when only duration changes.
function renderConnections(body, conns) {
  if (!conns.length) {
    if (!body.querySelector('.empty-connections')) {
      body.innerHTML = '<tr class="empty-connections"><td colspan="5" style="text-align:center;color:var(--text-muted);padding:16px">当前暂无活跃连接</td></tr>';
    }
    return;
  }
  let row = body.firstElementChild;
  for (const conn of conns) {
    while (row && (!row.connection || row.connection.id < conn.id)) {
      const next = row.nextElementSibling;
      row.remove();
      row = next;
    }
    if (!row || row.connection.id !== conn.id) {
      const created = document.createElement('tr');
      created.innerHTML = '<td class="col-id"></td><td class="col-addr"><span class="cell-text"></span></td>' +
        '<td class="col-addr"><span class="cell-text"></span></td><td class="col-outbound"><span style="color:var(--primary);font-weight:500"></span></td><td class="col-duration"></td>';
      created.cells[0].textContent = conn.id;
      body.insertBefore(created, row);
      row = created;
    }
    const last = row.connection;
    const same = !!last;
    if (!same || last.source !== conn.source) {
      row.cells[1].firstChild.textContent = row.cells[1].title = conn.source;
    }
    if (!same || last.destination !== conn.destination) {
      row.cells[2].firstChild.textContent = row.cells[2].title = conn.destination;
    }
    if (!same || last.outbound !== conn.outbound) row.cells[3].firstChild.textContent = conn.outbound;
    if (!same || last.duration !== conn.duration) row.cells[4].textContent = formatDuration(conn.duration);
    row.connection = { ...conn };
    row = row.nextElementSibling;
  }
  while (row) {
    const next = row.nextElementSibling;
    row.remove();
    row = next;
  }
}

function formatLatencyMs(ms, count) {
  if (!count || count <= 0 || typeof ms !== 'number' || !Number.isFinite(ms)) {
    return '--';
  }
  const val = Math.max(0, ms);
  if (val < 0.99995) {
    const us = val * 1000;
    if (us < 0.1) return '< 0.1 µs';
    return `${us.toFixed(1)} µs`;
  }
  if (val < 999.95) {
    return `${val.toFixed(1)} ms`;
  }
  return `${(val / 1000).toFixed(1)} s`;
}

function renderDNSPieChart(dns, forceRender = false) {
  const canvas = document.getElementById('dns-pie-canvas');
  const legend = document.getElementById('dns-pie-legend');
  if (!canvas || !legend) return;

  const latency = (dns && dns.latency) || {};
  const pieSig = dns
    ? `${dns.queries || 0}:${dns.stale_hits || 0}:${dns.fresh_hits || 0}:${dns.other_queries || 0}:${dns.failures || 0}:${latency.stale_ms || 0}:${latency.fresh_ms || 0}:${latency.upstream_ms || 0}:${latency.failure_ms || 0}`
    : 'empty';
  if (!forceRender && pieSig === lastDNSPieSig) return;
  lastDNSPieSig = pieSig;

  if (!dns || !dns.queries || dns.queries === 0) {
    drawEmptyPie(canvas);
    legend.innerHTML = '<div style="color: var(--text-muted); font-size: 14px;">暂无 DNS 查询数据</div>';
    return;
  }

  const stale = dns.stale_hits || 0;
  const fresh = dns.fresh_hits || 0;
  const other = dns.other_queries || 0;
  const fail = dns.failures || 0;
  const total = dns.queries || (stale + fresh + other + fail);

  const isDark = document.documentElement.classList.contains('dark');
  const items = [
    { name: '过期缓存命中', count: stale, latencyMs: latency.stale_ms, color: isDark ? '#fbbf24' : '#f59e0b' },
    { name: '有效缓存命中', count: fresh, latencyMs: latency.fresh_ms, color: isDark ? '#34d399' : '#10b981' },
    { name: '上游查询', count: other, latencyMs: latency.upstream_ms, color: isDark ? '#60a5fa' : '#3b82f6' },
    { name: '查询失败', count: fail, latencyMs: latency.failure_ms, color: isDark ? '#f87171' : '#ef4444' }
  ];

  drawPieSlices(canvas, items, total);

  legend.innerHTML = items.map(it => {
    const pct = total > 0 ? ((it.count / total) * 100).toFixed(1) : '0.0';
    const latencyText = formatLatencyMs(it.latencyMs, it.count);
    return `
      <div class="legend-row">
        <span class="legend-color" style="background-color: ${it.color};"></span>
        <span class="legend-title">${it.name}</span>
        <span class="legend-stat">${it.count.toLocaleString()} 次 (${pct}%)</span>
        <span class="legend-latency" title="平均处理延迟">${latencyText}</span>
      </div>
    `;
  }).join('');
}

function drawEmptyPie(canvas) {
  const ctx = canvas.getContext('2d');
  const dpr = window.devicePixelRatio || 1;
  canvas.width = 180 * dpr;
  canvas.height = 180 * dpr;
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, 180, 180);

  ctx.beginPath();
  ctx.arc(90, 90, 66, 0, 2 * Math.PI);
  ctx.strokeStyle = document.documentElement.classList.contains('dark') ? '#334155' : '#e2e8f0';
  ctx.lineWidth = 26;
  ctx.stroke();
}

function drawPieSlices(canvas, items, total) {
  const ctx = canvas.getContext('2d');
  const dpr = window.devicePixelRatio || 1;
  canvas.width = 180 * dpr;
  canvas.height = 180 * dpr;
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, 180, 180);

  const cx = 90;
  const cy = 90;
  const radius = 66;
  const lineWidth = 26;
  let startAngle = -Math.PI / 2;

  items.forEach(item => {
    if (item.count <= 0) return;
    const sliceAngle = (item.count / total) * 2 * Math.PI;
    const endAngle = startAngle + sliceAngle;

    ctx.beginPath();
    ctx.arc(cx, cy, radius, startAngle, endAngle);
    ctx.strokeStyle = item.color;
    ctx.lineWidth = lineWidth;
    ctx.stroke();

    startAngle = endAngle;
  });
}


let diagnosticController = null;
const diagnosticSnapshots = {};
let performanceSamples = [];
let performanceStartedAt;
let performanceGap = true;

async function fetchDiagnostic(tab, force) {
  if (diagnosticController && !force) return;
  diagnosticController?.abort();
  const controller = new AbortController();
  diagnosticController = controller;
  const timeout = setTimeout(() => controller.abort(), 5000);
  const warning = document.getElementById(tab + '-warning');
  try {
    const response = await fetch('/api/' + tab, { signal: controller.signal, cache: 'no-store' });
    if (!response.ok) throw new Error('HTTP ' + response.status);
    const data = await response.json();
    if (controller !== diagnosticController) return;
    if (tab === 'performance') renderPerformance(data);
    else renderErrors(data);
    diagnosticSnapshots[tab] = data;
    warning.hidden = true;
  } catch (error) {
    if (controller !== diagnosticController) return;
    if (tab === 'performance') performanceGap = true;
    const previous = diagnosticSnapshots[tab];
    warning.textContent = previous
      ? '数据已过期，上次更新于 ' + localTime(previous.sampled_at) + '，正在重试。'
      : '暂时无法加载数据，正在重试。';
    warning.hidden = false;
    if (!previous) document.getElementById(tab + '-data').textContent = '';
  } finally {
    clearTimeout(timeout);
    if (controller === diagnosticController) diagnosticController = null;
  }
}

function localTime(value) {
  const time = new Date(value);
  return Number.isFinite(time.getTime()) ? time.toLocaleString() : '不可用';
}

function diagnosticValue(value, unit = '') {
  return Number.isFinite(value) ? value.toLocaleString() + unit : '不可用';
}

function formatBytes(bytes) {
  return Number.isFinite(bytes) ? (bytes / 1048576).toFixed(1) + ' MiB' : '不可用';
}

function diagnosticCard(label, value) {
  return '<div class="metric-card"><div class="metric-label">' + label +
    '</div><div class="metric-value">' + value + '</div></div>';
}

function diagnosticRow(label, value, unit) {
  return '<div><dt>' + label + '</dt><dd>' + diagnosticValue(value, unit) + '</dd></div>';
}

function formatUptime(seconds) {
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor(seconds / 60) % 60;
  return (hours ? hours + ' 小时 ' : '') + (minutes ? minutes + ' 分 ' : '') + seconds % 60 + ' 秒';
}

function recordPerformance(data) {
  if (data.started_at !== performanceStartedAt) {
    performanceStartedAt = data.started_at;
    performanceSamples = [];
    performanceGap = true;
  }
  if (Array.isArray(data.samples) && data.samples.length > 0) {
    const merged = [];
    for (const item of data.samples) {
      const time = Date.parse(item.sampled_at);
      if (!Number.isFinite(time)) continue;
      const prev = merged.at(-1);
      if (prev && time <= prev.time) continue;
      merged.push({
        time,
        cpu: item.cpu_percent,
        rss: Number.isFinite(item.rss_bytes) ? item.rss_bytes / 1048576 : null,
        gap: !prev || time - prev.time > 4000
      });
    }
    if (merged.length > 0) {
      const latest = merged.at(-1).time;
      performanceSamples = merged.filter(sample => sample.time >= latest - 300000).slice(-150);
      performanceGap = false;
      return;
    }
  }
  const time = Date.parse(data.sampled_at);
  if (!Number.isFinite(time)) return;
  const last = performanceSamples.at(-1);
  if (last && time <= last.time) return;
  performanceSamples.push({
    time,
    cpu: data.cpu_percent,
    rss: Number.isFinite(data.rss_bytes) ? data.rss_bytes / 1048576 : null,
    gap: performanceGap || (last && time - last.time > 4000)
  });
  performanceGap = false;
  performanceSamples = performanceSamples.filter(sample => sample.time >= time - 300000).slice(-150);
}

function trendChart(title, field, minimumScale, unit) {
  const samples = performanceSamples;
  if (!samples.some(sample => Number.isFinite(sample[field]))) {
    return '<section class="diagnostic-panel"><h2>' + title + '</h2><p class="metric-sub">暂无可用样本</p></section>';
  }
  const end = samples.at(-1).time;
  const scale = Math.ceil(Math.max(minimumScale, ...samples.map(sample => sample[field] ?? 0)));
  const segments = [];
  let points = [];
  for (const sample of samples) {
    const valid = Number.isFinite(sample[field]);
    if ((sample.gap || !valid) && points.length) {
      segments.push(points);
      points = [];
    }
    if (valid) {
      const x = (sample.time - end + 300000) / 300000 * 600;
      const y = 155 - sample[field] / scale * 150;
      points.push([x.toFixed(2), y.toFixed(2)]);
    }
  }
  if (points.length) segments.push(points);
  const lines = segments.map(segment => segment.length > 1
    ? '<polyline points="' + segment.map(point => point.join(',')).join(' ') + '"/>'
    : '<circle cx="' + segment[0][0] + '" cy="' + segment[0][1] + '" r="3"/>').join('');
  return '<section class="diagnostic-panel"><h2>' + title + '</h2>' +
    '<div class="diagnostic-chart"><div class="chart-scale"><span>' + scale + unit +
    '</span><span>0' + unit + '</span></div><div class="chart-plot">' +
    '<svg viewBox="0 0 604 160" preserveAspectRatio="none" role="img" aria-label="' + title + '">' +
    '<path d="M0 5H604 M0 80H604 M0 155H604"/>' + lines +
    '</svg><div class="chart-times"><span>5 分钟前</span><span>最近采样</span></div></div></div></section>';
}

function renderPerformance(data) {
  recordPerformance(data);
  const cpu = Number.isFinite(data.cpu_percent) ? data.cpu_percent.toFixed(1) + '%'
    : data.cpu_state === 'sampling' ? '采样中' : '不可用';
  document.getElementById('performance-data').innerHTML = '<div class="overview-grid">' +
    diagnosticCard('进程 CPU', cpu) + diagnosticCard('常驻内存', formatBytes(data.rss_bytes)) +
    diagnosticCard('Go 堆使用量', formatBytes(data.heap_bytes)) +
    diagnosticCard('协程数', diagnosticValue(data.goroutines)) + '</div>' +
    '<p class="diagnostic-meta">运行时长 ' + formatUptime(data.uptime_seconds) + ' · 最近采样 ' + localTime(data.sampled_at) + '</p>' +
    '<div class="dashboard-grid">' + trendChart('CPU 占用率', 'cpu', 100, '%') +
    trendChart('常驻内存', 'rss', 1, ' MiB') + '</div>';
}

function renderErrors(data) {
  const tcp = data.tcp || {};
  const udp = data.udp || {};
  const drops = udp.drops || {};
  const failures = udp.failures || {};
  const hasQueue = Number.isFinite(udp.pending_bytes) && Number.isFinite(udp.pending_limit) && udp.pending_limit > 0;
  const queue = hasQueue
    ? Math.ceil(udp.pending_bytes / 1024) + ' / ' + udp.pending_limit / 1024 + ' KiB'
    : '不可用';
  const progress = hasQueue ? '<progress aria-label="发送队列占用" max="' + udp.pending_limit +
    '" value="' + udp.pending_bytes + '"></progress>' : '';
  const dns = data.dns_enabled === true ? diagnosticValue(data.dns_failures, ' 次查询')
    : data.dns_enabled === false ? '未启用' : '不可用';
  document.getElementById('errors-data').innerHTML =
    '<p class="diagnostic-meta">服务启动于 ' + localTime(data.started_at) + ' · 最近采样 ' + localTime(data.sampled_at) + '</p>' +
    '<div class="dashboard-grid"><div class="diagnostic-stack">' +
    '<section class="diagnostic-panel"><h2>TCP</h2><dl>' +
    diagnosticRow('连接超限拒绝', tcp.limit_rejected, ' 个连接') +
    diagnosticRow('路由失败', tcp.routing_failed, ' 个连接') +
    diagnosticRow('拨号准备失败', tcp.prepare_failed, ' 个连接') +
    diagnosticRow('最终拨号失败', tcp.dial_failed, ' 个连接') +
    diagnosticRow('转发失败', tcp.relay_failed, ' 个连接') +
    '</dl></section>' +
    '<section class="diagnostic-panel"><h2>DNS</h2><dl><div><dt>查询失败</dt><dd>' + dns +
    '</dd></div></dl></section></div>' +
    '<section class="diagnostic-panel"><h2>UDP</h2><p class="diagnostic-queue">发送队列 ' + queue +
    '</p>' + progress + '<dl>' +
    diagnosticRow('队列超预算丢包', drops.budget, ' 个包') +
    diagnosticRow('用户态丢包', udp.dropped, ' 个包') +
    diagnosticRow('输入异常', drops.invalid_input, ' 个包') +
    diagnosticRow('无路由', drops.no_route, ' 个包') +
    diagnosticRow('会话超限', drops.session_limit, ' 个包') +
    diagnosticRow('单会话队列满', drops.queue_full, ' 个包') +
    diagnosticRow('会话退出残留', drops.session_exit, ' 个包') +
    diagnosticRow('内核丢包', udp.kernel_dropped, ' 个包') +
    diagnosticRow('捕获层丢包', udp.capture_dropped, ' 个包') +
    '</dl><h3>会话收发异常</h3><dl>' +
    diagnosticRow('会话建立失败', failures.open, ' 次') +
    diagnosticRow('回包准备失败', failures.reply_setup, ' 次') +
    diagnosticRow('发送失败', failures.send, ' 次') +
    diagnosticRow('接收失败', failures.receive, ' 次') +
    diagnosticRow('回包发送失败', failures.reply_write, ' 次') +
    '</dl></section></div>';
}

// 快捷操作
async function flushDNS() {
  try {
    const res = await fetch('/api/dns/flush', { method: 'POST' });
    if (res.ok) {
      alert('DNS 缓存已成功清空');
      refreshPage(true);
    } else {
      alert((await res.text()).trim() || '清空 DNS 缓存失败');
    }
  } catch (e) {
    alert('请求失败：' + e.message);
  }
}

async function reloadConfig() {
  if (reloading) return;
  reloading = true;
  const button = document.getElementById('reload-button');
  if (button) button.disabled = true;
  try {
    const res = await fetch('/api/reload', { method: 'POST' });
    if (res.ok) {
      alert('配置重新加载成功');
      refreshPage(true);
    } else {
      alert((await res.text()).trim() || '配置重新加载失败');
    }
  } catch (e) {
    alert('请求失败：' + e.message);
  } finally {
    reloading = false;
    if (button) button.disabled = false;
  }
}

// 日志处理
let logs = [];
let maxLogs = 1000;
let lastLogID = 0;
let autoScroll = true;
let streamActive = true;
let eventSource = null;
let pollTimer = null;
let logPollController = null;
let streamMode = 'idle'; // 'idle' | 'sse' | 'polling'
let pendingRenderLogs = [];
let logFlushScheduled = false;

function stopPollLogs() {
  if (pollTimer !== null) {
    clearTimeout(pollTimer);
    pollTimer = null;
  }
}

function schedulePollLogs(delayMs) {
  stopPollLogs();
  pollTimer = setTimeout(pollLogs, delayMs);
}

function stopLogStream() {
  streamMode = 'idle';
  stopPollLogs();
  logPollController?.abort();
  logPollController = null;
  if (eventSource) {
    eventSource.close();
    eventSource = null;
  }

}

function initLogStream() {
  stopLogStream();
  if (window.EventSource) {
    streamMode = 'sse';
    const source = new EventSource('/api/logs/events?after=' + lastLogID);
    eventSource = source;
    eventSource.onopen = function () {
      if (source !== eventSource) return;
      streamMode = 'sse';
      stopPollLogs();
    };
    eventSource.onmessage = function (event) {
      if (source !== eventSource || !streamActive) return;
      try {
        const entry = JSON.parse(event.data);
        appendLogEntry(entry);
      } catch (e) {
        // 心跳或格式化问题
      }
    };
    eventSource.onerror = function () {
      if (source !== eventSource) return;
      if (streamMode !== 'polling') {
        streamMode = 'polling';
        schedulePollLogs(2000);
      }
    };
  } else {
    streamMode = 'polling';
    pollLogs();
  }
}

async function pollLogs() {
  pollTimer = null;
  if (streamMode !== 'polling') return;
  if (!streamActive) {
    schedulePollLogs(1000);
    return;
  }
  const controller = new AbortController();
  logPollController = controller;
  try {
    const res = await fetch(`/api/logs?after=${lastLogID}`, { signal: controller.signal });
    if (res.ok) {
      const snapshot = await res.json();
      if (controller !== logPollController) return;
      if (snapshot.entries && snapshot.entries.length > 0) {
        snapshot.entries.forEach(entry => appendLogEntry(entry));
      }
      if (snapshot.next) {
        lastLogID = snapshot.next;
      }
    }
  } catch (e) {}
  if (controller !== logPollController) return;
  logPollController = null;
  if (streamMode === 'polling') {
    schedulePollLogs(1000);
  }
}

const LOG_LEVELS = {
  debug: { level: '调试', cls: 'debug', rank: 0 },
  info: { level: '信息', cls: 'info', rank: 1 },
  warn: { level: '警告', cls: 'warn', rank: 2 },
  error: { level: '错误', cls: 'error', rank: 3 }
};

let currentLogLevelStatus = { configured: 'info', current: 'info', temporary: false };

async function fetchLogLevel() {
  try {
    const res = await fetch('/api/logs/level');
    if (!res.ok) return;
    const status = await res.json();
    renderLogLevelStatus(status);
  } catch (e) {
    // 忽略临时网络错误
  }
}

function renderLogLevelStatus(status) {
  if (!status) return;
  currentLogLevelStatus = status;

  const select = document.getElementById('log-runtime-level');
  const resetBtn = document.getElementById('btn-reset-log-level');

  if (select && status.current) {
    select.value = status.current;
  }
  if (resetBtn) {
    resetBtn.classList.toggle('hidden', !status.temporary);
    resetBtn.title = status.configured
      ? `恢复配置文件中的默认日志级别 (${status.configured})`
      : '恢复配置文件中的默认日志级别';
  }
}

async function changeRuntimeLogLevel(level) {
  const select = document.getElementById('log-runtime-level');
  try {
    const res = await fetch('/api/logs/level', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ level })
    });
    if (!res.ok) {
      const msg = await res.text();
      alert('切换日志级别失败：' + (msg || res.statusText));
      if (select) select.value = currentLogLevelStatus.current || 'info';
      return;
    }
    const status = await res.json();
    renderLogLevelStatus(status);
  } catch (e) {
    alert('请求失败：' + e.message);
    if (select) select.value = currentLogLevelStatus.current || 'info';
  }
}

async function resetRuntimeLogLevel() {
  await changeRuntimeLogLevel('reset');
}

function parseLogLevel(text, explicitLevel) {
  const key = (explicitLevel || '').toLowerCase().trim();
  if (LOG_LEVELS[key]) return LOG_LEVELS[key];

  const upper = (text || '').toUpperCase();
  if (upper.includes('ERROR') || upper.includes('FAIL')) return LOG_LEVELS.error;
  if (upper.includes('WARN')) return LOG_LEVELS.warn;
  if (upper.includes('DEBUG')) return LOG_LEVELS.debug;
  return LOG_LEVELS.info;
}

function getFilterState() {
  const searchKey = (document.getElementById('log-search')?.value || '').toLowerCase().trim();
  const filterValue = document.getElementById('log-level-filter')?.value || 'all';
  const minRank = LOG_LEVELS[filterValue] ? LOG_LEVELS[filterValue].rank : 0;
  return { searchKey, filterValue, minRank };
}

function matchesFilter(logItem, filter) {
  if (filter.filterValue !== 'all' && logItem.rank < filter.minRank) return false;
  if (!filter.searchKey) return true;
  return logItem.textLower.includes(filter.searchKey) || logItem.level.includes(filter.searchKey);
}

function buildLogLineElement(l) {
  const line = document.createElement('div');
  line.className = 'log-line';

  const timeSpan = document.createElement('span');
  timeSpan.className = 'log-time';
  timeSpan.textContent = `[${l.time}]`;

  const levelSpan = document.createElement('span');
  levelSpan.className = `log-level ${l.cls}`;
  levelSpan.textContent = `[${l.level}]`;

  const textSpan = document.createElement('span');
  textSpan.className = 'log-text';
  textSpan.textContent = l.text;

  line.appendChild(timeSpan);
  line.appendChild(levelSpan);
  line.appendChild(textSpan);
  return line;
}

function appendLogEntry(entry) {
  if (!entry || !entry.text) return;
  lastLogID = Math.max(lastLogID, entry.id || 0);

  const parsed = parseLogLevel(entry.text, entry.level);
  const timeStr = entry.time || new Date().toTimeString().split(' ')[0];

  const logItem = {
    id: entry.id,
    time: timeStr,
    level: parsed.level,
    cls: parsed.cls,
    rank: parsed.rank,
    text: entry.text,
    textLower: entry.text.toLowerCase()
  };

  logs.push(logItem);
  if (logs.length > maxLogs) {
    logs.shift();
  }

  pendingRenderLogs.push(logItem);
  scheduleLogFlush();
}

function scheduleLogFlush() {
  if (logFlushScheduled) return;
  logFlushScheduled = true;
  requestAnimationFrame(flushPendingLogs);
}

function flushPendingLogs() {
  logFlushScheduled = false;
  if (pendingRenderLogs.length === 0) return;

  const terminal = document.getElementById('log-terminal');
  if (!terminal) return;

  const batch = pendingRenderLogs.splice(0, pendingRenderLogs.length);
  const filter = getFilterState();
  const frag = document.createDocumentFragment();
  let added = 0;

  for (let i = 0; i < batch.length; i++) {
    if (matchesFilter(batch[i], filter)) {
      frag.appendChild(buildLogLineElement(batch[i]));
      added++;
    }
  }

  if (added > 0) {
    terminal.appendChild(frag);
    while (terminal.childElementCount > maxLogs) {
      terminal.removeChild(terminal.firstElementChild);
    }
  }

  if (autoScroll && currentTab === 'logs') {
    scrollToBottom();
  }
}

function renderLogs() {
  pendingRenderLogs = [];
  const terminal = document.getElementById('log-terminal');
  if (!terminal) return;

  const filter = getFilterState();
  const frag = document.createDocumentFragment();

  for (let i = 0; i < logs.length; i++) {
    if (matchesFilter(logs[i], filter)) {
      frag.appendChild(buildLogLineElement(logs[i]));
    }
  }

  terminal.textContent = '';
  terminal.appendChild(frag);

  if (autoScroll && currentTab === 'logs') {
    scrollToBottom();
  }
}

function scrollToBottom() {
  const terminal = document.getElementById('log-terminal');
  if (terminal) {
    terminal.scrollTop = terminal.scrollHeight;
  }
}

function toggleAutoScroll(enabled) {
  autoScroll = enabled;
  if (enabled) scrollToBottom();
}

function filterLogs() {
  renderLogs();
}

function clearLogs() {
  logs = [];
  pendingRenderLogs = [];
  renderLogs();
}

function toggleStream() {
  streamActive = !streamActive;
  const btn = document.getElementById('btn-pause-stream');
  if (btn) btn.innerText = streamActive ? '暂停' : '继续';
}

function exportLogs() {
  const text = logs.map(l => `[${l.time}] [${l.level}] ${l.text}`).join('\n');
  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `proxy_logs_${Date.now()}.txt`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

// 终端内部滚动监听与页面生命周期管理
document.addEventListener('DOMContentLoaded', () => {
  const terminal = document.getElementById('log-terminal');
  if (terminal) {
    terminal.addEventListener('scroll', function () {
      const isAtBottom = terminal.scrollHeight - terminal.scrollTop - terminal.clientHeight < 25;
      const autoScrollCheckbox = document.getElementById('auto-scroll-toggle');
      if (!isAtBottom && autoScroll) {
        autoScroll = false;
        if (autoScrollCheckbox) autoScrollCheckbox.checked = false;
      }
    });
  }

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      cancelPageRequests();
      stopLogStream();
    } else {
      refreshPage();
    }
  });
  window.addEventListener('hashchange', () => showTab(tabFromHash(window.location.hash)));

  // 恢复保存的主题
  const saved = localStorage.getItem('proxy_theme');
  if (saved) currentTheme = saved;
  applyTheme();

  showTab(tabFromHash(window.location.hash));
  setInterval(() => {
    if (currentTab !== 'logs') refreshPage();
  }, 2000);
});
