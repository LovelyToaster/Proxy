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
const pageTitles = { overview: '系统总览', stats: '统计', performance: '性能', logs: '实时日志' };
let currentTab = 'overview';

function tabFromHash(hash) {
  const tab = hash.slice(1);
  if (tab === 'errors') return 'stats';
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
  statsActHover = null;
  statsErrHover = null;
  perfHover.cpu = null;
  perfHover.rss = null;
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
          <span>累计连接与会话：${total.toLocaleString()}</span>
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
let statsRange = '24h';
let statsMetric = 'conn';
let lastStatsPayload = '';
let statsPointsCache = [];
let statsActivityGeo = null;
let statsActHover = null;
let statsErrHover = null;
let performanceSamples = [];
let performanceStartedAt;
let performanceGap = true;
const perfChartGeo = {};
const perfHover = { cpu: null, rss: null };

async function fetchDiagnostic(tab, force) {
  if (diagnosticController && !force) return;
  diagnosticController?.abort();
  const controller = new AbortController();
  diagnosticController = controller;
  const timeout = setTimeout(() => controller.abort(), 5000);
  const warning = document.getElementById(tab + '-warning');
  const url = tab === 'stats'
    ? '/api/stats?range=' + encodeURIComponent(statsRange)
    : '/api/' + tab;
  try {
    const response = await fetch(url, { signal: controller.signal, cache: 'no-store' });
    if (!response.ok) throw new Error('HTTP ' + response.status);
    const data = await response.json();
    if (controller !== diagnosticController) return;
    if (tab === 'performance') renderPerformance(data);
    else if (tab === 'stats') renderStats(data, force);
    diagnosticSnapshots[tab] = data;
    if (warning) warning.hidden = true;
  } catch (error) {
    if (controller !== diagnosticController) return;
    if (tab === 'performance') performanceGap = true;
    const previous = diagnosticSnapshots[tab];
    if (warning) {
      warning.textContent = previous
        ? '数据已过期，上次更新于 ' + localTime(previous.sampled_at) + '，正在重试。'
        : '暂时无法加载数据，正在重试。';
      warning.hidden = false;
    }
    const container = document.getElementById(tab + '-data');
    if (!previous && container) container.textContent = '';
  } finally {
    clearTimeout(timeout);
    if (controller === diagnosticController) diagnosticController = null;
  }
}

function setStatsRange(range) {
  if (statsRange === range) return;
  statsRange = range;
  lastStatsPayload = '';
  statsActHover = null;
  statsErrHover = null;
  fetchDiagnostic('stats', true);
}

function setStatsMetric(metric) {
  if (statsMetric === metric) return;
  statsMetric = metric;
  statsActHover = null;
  const cached = diagnosticSnapshots.stats;
  if (cached) renderStats(cached, true);
}

function localTime(value) {
  const time = new Date(value);
  return Number.isFinite(time.getTime()) ? time.toLocaleString() : '不可用';
}

function shortDateTime(value) {
  const d = new Date(value);
  if (!Number.isFinite(d.getTime())) return '不可用';
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const dd = String(d.getDate()).padStart(2, '0');
  const hh = String(d.getHours()).padStart(2, '0');
  const mi = String(d.getMinutes()).padStart(2, '0');
  return `${mm}-${dd} ${hh}:${mi}`;
}

function shortClock(value) {
  const d = new Date(value);
  if (!Number.isFinite(d.getTime())) return '--:--';
  const hh = String(d.getHours()).padStart(2, '0');
  const mi = String(d.getMinutes()).padStart(2, '0');
  return `${hh}:${mi}`;
}

function fullClock(value) {
  const d = new Date(value);
  if (!Number.isFinite(d.getTime())) return '--:--:--';
  const hh = String(d.getHours()).padStart(2, '0');
  const mi = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${hh}:${mi}:${ss}`;
}

function diagnosticValue(value, unit = '') {
  return Number.isFinite(value) ? value.toLocaleString() + unit : '不可用';
}

function formatBytes(bytes) {
  return Number.isFinite(bytes) ? (bytes / 1048576).toFixed(1) + ' MiB' : '不可用';
}

function diagnosticCard(label, value, sub = '') {
  return '<div class="metric-card"><div class="metric-label">' + label +
    '</div><div class="metric-value">' + value + '</div>' +
    (sub ? '<div class="metric-sub">' + sub + '</div>' : '') + '</div>';
}

function diagnosticRow(label, value, unit, highlight = false) {
  const valid = Number.isFinite(value);
  const cls = !valid ? ' class="val-muted"' : (highlight && value > 0 ? ' class="val-warn"' : '');
  return '<div><dt>' + label + '</dt><dd' + cls + '>' + diagnosticValue(value, unit) + '</dd></div>';
}

function formatUptime(seconds) {
  const safe = Number.isFinite(seconds) ? Math.max(0, Math.floor(seconds)) : 0;
  const days = Math.floor(safe / 86400);
  const hours = Math.floor((safe % 86400) / 3600);
  const minutes = Math.floor((safe % 3600) / 60);
  return (days ? days + ' 天 ' : '') + (hours ? hours + ' 小时 ' : '') + (minutes ? minutes + ' 分 ' : '') + safe % 60 + ' 秒';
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
        heap: Number.isFinite(item.heap_bytes) ? item.heap_bytes / 1048576 : null,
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
    heap: Number.isFinite(data.heap_bytes) ? data.heap_bytes / 1048576 : null,
    gap: performanceGap || (last && time - last.time > 4000)
  });
  performanceGap = false;
  performanceSamples = performanceSamples.filter(sample => sample.time >= time - 300000).slice(-150);
}

function trendChart(title, kind, field, minimumScale, unit, color) {
  const samples = performanceSamples;
  const validValues = samples.filter(sample => Number.isFinite(sample[field])).map(sample => sample[field]);
  if (validValues.length === 0) {
    return '<section class="diagnostic-panel"><div class="stats-panel-head"><div><h2>' + title + '</h2></div></div><p class="metric-sub">暂无可用样本</p></section>';
  }
  const W = 600, H = 160, padT = 6, padB = 6;
  const plotH = H - padT - padB;
  const end = samples.at(-1).time;
  const rawMax = Math.max(minimumScale, ...validValues.map(v => v * 1.12));
  const scale = Math.ceil(rawMax);
  const xOf = t => Math.max(0, Math.min(W, ((t - end + 300000) / 300000) * W));
  const yOf = v => padT + plotH - (v / scale) * plotH;

  const avg = (validValues.reduce((a, b) => a + b, 0) / validValues.length).toFixed(1);
  const peak = Math.max(...validValues).toFixed(1);

  const segments = [];
  let points = [];
  for (const sample of samples) {
    const valid = Number.isFinite(sample[field]);
    if ((sample.gap || !valid) && points.length) {
      segments.push(points);
      points = [];
    }
    if (valid) {
      points.push([xOf(sample.time).toFixed(1), yOf(sample[field]).toFixed(1)]);
    }
  }
  if (points.length) segments.push(points);

  const gridLines = [0, 0.5, 1].map(r => {
    const y = (padT + plotH * (1 - r)).toFixed(1);
    return '<line class="chart-grid-line" x1="0" y1="' + y + '" x2="' + W + '" y2="' + y + '"/>';
  }).join('');

  const yLabels = [1, 0.5, 0].map(r => '<span>' + Math.round(scale * r) + unit + '</span>').join('');

  const lines = segments.map(segment => {
    if (segment.length > 1) {
      const pts = segment.map(point => point.join(',')).join(' ');
      const firstX = segment[0][0];
      const lastX = segment[segment.length - 1][0];
      const baseY = (padT + plotH).toFixed(1);
      return '<polygon points="' + firstX + ',' + baseY + ' ' + pts + ' ' + lastX + ',' + baseY + '" fill="' + color + '" fill-opacity="0.12"/>' +
        '<polyline class="chart-line-stroke" points="' + pts + '" stroke="' + color + '"/>';
    }
    return '<circle cx="' + segment[0][0] + '" cy="' + segment[0][1] + '" r="3" fill="' + color + '"/>';
  }).join('');

  const hitRects = samples.map((sample, idx) => {
    if (!Number.isFinite(sample[field])) return '';
    const cx = xOf(sample.time);
    const prevX = idx > 0 ? xOf(samples[idx - 1].time) : cx - 4;
    const nextX = idx + 1 < samples.length ? xOf(samples[idx + 1].time) : cx + 4;
    const left = Math.max(0, (prevX + cx) / 2);
    const right = Math.min(W, (cx + nextX) / 2);
    const width = Math.max(3, right - left);
    return '<rect class="chart-hit" x="' + left.toFixed(1) + '" y="' + padT + '" width="' + width.toFixed(1) + '" height="' + plotH +
      '" fill="transparent" onmouseenter="showPerfTooltip(event,\'' + kind + '\',' + idx + ')" onmousemove="movePerfTooltip(event,\'' + kind + '\')"/>';
  }).join('');

  perfChartGeo[kind] = { end, scale, field, W, H, padT, plotH };

  return '<section class="diagnostic-panel"><div class="stats-panel-head"><div><h2>' + title + '</h2>' +
    '<div class="stats-panel-sub">最近 5 分钟走势，悬停查看采样明细</div></div>' +
    '<span class="stats-panel-sub">平均 ' + avg + unit + ' · 峰值 ' + peak + unit + '</span></div>' +
    '<div class="chart-wrap" id="perf-wrap-' + kind + '">' +
    '<div id="perf-tip-' + kind + '" class="chart-tooltip"></div>' +
    '<div class="chart-body"><div class="chart-y-axis">' + yLabels + '</div><div class="chart-stage">' +
    '<svg class="stats-svg" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" role="img" aria-label="' + title + '" onmouseleave="hidePerfTooltip(\'' + kind + '\')">' +
    gridLines + lines + hitRects +
    '</svg>' +
    '<div id="perf-guide-' + kind + '" class="chart-guide-v" style="display:none"></div>' +
    '<div id="perf-dot-' + kind + '" class="chart-dot" style="display:none;background:' + color + '"></div>' +
    '</div></div>' +
    '<div class="chart-x-axis"><span>5 分钟前</span><span>最近采样</span></div>' +
    '</div></section>';
}

function showPerfTooltip(event, kind, idx) {
  const sample = performanceSamples[idx];
  const geo = perfChartGeo[kind];
  if (!sample || !geo || !Number.isFinite(sample[geo.field])) return;
  perfHover[kind] = { idx, clientX: event.clientX, clientY: event.clientY };
  const xPct = Math.max(0, Math.min(100, ((sample.time - geo.end + 300000) / 300000) * 100));
  const yPct = ((geo.padT + geo.plotH - (sample[geo.field] / geo.scale) * geo.plotH) / geo.H) * 100;
  const guide = document.getElementById('perf-guide-' + kind);
  const dot = document.getElementById('perf-dot-' + kind);
  if (guide) { guide.style.left = xPct.toFixed(3) + '%'; guide.style.display = ''; }
  if (dot) { dot.style.left = xPct.toFixed(3) + '%'; dot.style.top = yPct.toFixed(3) + '%'; dot.style.display = ''; }
  const tip = document.getElementById('perf-tip-' + kind);
  if (!tip) return;
  const timeText = fullClock(sample.time);
  if (kind === 'cpu') {
    tip.innerHTML = '<div class="chart-tooltip-time">' + timeText + '</div><div>CPU 占用率：<b>' + sample.cpu.toFixed(1) + '%</b></div>';
  } else {
    const heapLine = Number.isFinite(sample.heap)
      ? '<div>Go 堆使用：<b>' + sample.heap.toFixed(1) + ' MiB</b></div>'
      : '';
    tip.innerHTML = '<div class="chart-tooltip-time">' + timeText + '</div><div>常驻内存：<b>' + sample.rss.toFixed(1) + ' MiB</b></div>' + heapLine;
  }
  tip.classList.add('visible');
  moveChartTooltip(event, 'perf-tip-' + kind, 'perf-wrap-' + kind);
}

function movePerfTooltip(event, kind) {
  if (perfHover[kind]) {
    perfHover[kind].clientX = event.clientX;
    perfHover[kind].clientY = event.clientY;
  }
  moveChartTooltip(event, 'perf-tip-' + kind, 'perf-wrap-' + kind);
}

function hidePerfTooltip(kind) {
  perfHover[kind] = null;
  const tip = document.getElementById('perf-tip-' + kind);
  if (tip) tip.classList.remove('visible');
  const guide = document.getElementById('perf-guide-' + kind);
  const dot = document.getElementById('perf-dot-' + kind);
  if (guide) guide.style.display = 'none';
  if (dot) dot.style.display = 'none';
}

function moveChartTooltip(event, tipId, wrapId) {
  const tip = document.getElementById(tipId);
  const wrap = document.getElementById(wrapId);
  if (!tip || !wrap || !wrap.getBoundingClientRect) return;
  const rect = wrap.getBoundingClientRect();
  const tipW = tip.offsetWidth || 176;
  const tipH = tip.offsetHeight || 88;
  let left = event.clientX - rect.left + 12;
  if (left + tipW > rect.width - 4) {
    left = Math.max(4, event.clientX - rect.left - tipW - 12);
  }
  let top = event.clientY - rect.top - tipH - 10;
  if (top < 4) {
    top = Math.min(Math.max(4, rect.height - tipH - 4), event.clientY - rect.top + 12);
  }
  tip.style.left = left + 'px';
  tip.style.top = top + 'px';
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
    '<div class="dashboard-grid">' +
    trendChart('CPU 占用率', 'cpu', 'cpu', 100, '%', 'var(--chart-tcp)') +
    trendChart('常驻内存', 'rss', 'rss', 1, ' MiB', 'var(--chart-dns)') + '</div>';
  for (const kind of ['cpu', 'rss']) {
    const h = perfHover[kind];
    if (h && h.idx < performanceSamples.length) {
      showPerfTooltip(h, kind, h.idx);
    }
  }
}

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
    '" onclick="setStatsRange(\'' + k + '\')">' + label + '</button>').join('');

  const tcpConn = tcp.connections || 0;
  const tcpErrTotal = tcp.errors_total || 0;
  const tcpErrRate = tcpConn > 0 ? ((tcpErrTotal / tcpConn) * 100).toFixed(2) : '0.00';

  const udpSess = udp.sessions || 0;
  const udpDropTotal = udp.dropped || 0;
  const udpFailTotal = udp.failures_total || 0;

  const dnsQueries = dns.queries || 0;
  const dnsHitRate = Number.isFinite(dns.hit_rate) ? dns.hit_rate.toFixed(1) + '%' : '0.0%';
  const dnsOverallLat = formatLatencyMs(dnsLat.overall_ms, dnsQueries);

  const ipv4Count = summary.ipv4 || 0;
  const ipv6Count = summary.ipv6 || 0;
  const ipTotal = ipv4Count + ipv6Count;
  const ipv6Pct = ipTotal > 0 ? ((ipv6Count / ipTotal) * 100).toFixed(1) : '0.0';
  const ipv4Pct = ipTotal > 0 ? (100 - Number(ipv6Pct)).toFixed(1) : '0.0';
  const v6Att = summary.ipv6_attempts || 0;
  const v6Fb = summary.ipv6_fallbacks || 0;
  const v6FbPct = v6Att > 0 ? ((v6Fb / v6Att) * 100).toFixed(1) : '0.0';

  const kpiHtml = '<div class="overview-grid">' +
    diagnosticCard('TCP 连接', tcpConn.toLocaleString() + ' 次',
      '峰值并发 ' + (tcp.peak_active || 0) + ' · 异常 ' + tcpErrTotal.toLocaleString() + ' 次 (' + tcpErrRate + '%)') +
    diagnosticCard('UDP 会话', udpSess.toLocaleString() + ' 个',
      '峰值并发 ' + (udp.peak_active || 0) + ' · 丢包 ' + udpDropTotal.toLocaleString() + ' / 失败 ' + udpFailTotal.toLocaleString()) +
    diagnosticCard('DNS 命中率', dns.enabled === false ? '未启用' : dnsHitRate,
      dns.enabled === false ? 'DNS 服务未启用' : dnsQueries.toLocaleString() + ' 次查询 · 平均 ' + dnsOverallLat + ' · 失败 ' + (dns.failures || 0).toLocaleString()) +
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

function buildStatsActivityChart(points, stepSeconds, rangeKey) {
  const stepDesc = statsStepText(stepSeconds, rangeKey);
  let series, unit = '', sub = '';
  if (statsMetric === 'conn') {
    sub = stepDesc + '新建 TCP 连接与 UDP 会话，悬停查看数值';
    series = [
      { key: 'tcp', name: 'TCP 连接', color: 'var(--chart-tcp)' },
      { key: 'udp', name: 'UDP 会话', color: 'var(--chart-udp)' }
    ];
  } else if (statsMetric === 'peak') {
    sub = stepDesc + '最高并发连接与会话数';
    series = [
      { key: 'tcp_peak', name: 'TCP 峰值并发', color: 'var(--chart-tcp)' },
      { key: 'udp_peak', name: 'UDP 峰值并发', color: 'var(--chart-udp)' }
    ];
  } else if (statsMetric === 'dns') {
    sub = stepDesc + ' DNS 查询量，悬停查看缓存命中率';
    series = [
      { key: 'dns_queries', name: 'DNS 查询量', color: 'var(--chart-dns)' }
    ];
  } else {
    sub = stepDesc + ' DNS 平均处理延迟（ms）';
    unit = ' ms';
    series = [
      { key: 'dns_latency_upstream_ms', name: '上游查询平均延迟', color: 'var(--chart-v6)' },
      { key: 'dns_latency_overall_ms', name: '总体平均延迟', color: 'var(--chart-tcp)' }
    ];
  }

  const tabs = [
    ['conn', '连接/会话'],
    ['peak', '并发峰值'],
    ['dns', 'DNS 查询'],
    ['latency', 'DNS 延迟']
  ].map(([k, label]) => '<button class="seg-btn' + (statsMetric === k ? ' active' : '') +
    '" onclick="setStatsMetric(\'' + k + '\')">' + label + '</button>').join('');

  const legend = series.map(s => '<span class="stats-legend-item"><span class="stats-swatch" style="background:' + s.color + '"></span>' + s.name + '</span>').join('');

  if (!points.length) {
    return '<section class="diagnostic-panel"><div class="stats-panel-head"><div><h2>连接与解析趋势</h2><div class="stats-panel-sub">' + sub + '</div></div><div class="seg-group">' + tabs + '</div></div><p class="metric-sub">暂无走势数据</p></section>';
  }

  const W = 600, H = 160, padT = 6, padB = 6;
  const plotH = H - padT - padB;
  const rawMax = Math.max(4, ...series.flatMap(s => points.map(p => Number(p[s.key]) || 0))) * 1.12;
  const niceMax = Math.ceil(rawMax / 2) * 2;
  const xOf = i => (points.length === 1 ? W / 2 : (i / (points.length - 1)) * W);
  const yOf = v => padT + plotH - ((Number(v) || 0) / niceMax) * plotH;

  const gridLines = [0, 0.5, 1].map(r => {
    const y = (padT + plotH * (1 - r)).toFixed(1);
    return '<line class="chart-grid-line" x1="0" y1="' + y + '" x2="' + W + '" y2="' + y + '"/>';
  }).join('');

  const yLabels = [1, 0.5, 0].map(r => '<span>' + Math.round(niceMax * r) + unit + '</span>').join('');

  const paths = series.map((s, idx) => {
    if (points.length === 1) {
      return '<circle cx="' + xOf(0).toFixed(1) + '" cy="' + yOf(points[0][s.key]).toFixed(1) + '" r="3.5" fill="' + s.color + '"/>';
    }
    const coords = points.map((p, i) => xOf(i).toFixed(1) + ',' + yOf(p[s.key]).toFixed(1)).join(' ');
    const area = idx === 0
      ? '<polygon points="0,' + (padT + plotH) + ' ' + coords + ' ' + W + ',' + (padT + plotH) + '" fill="' + s.color + '" fill-opacity="0.12"/>'
      : '';
    return area + '<polyline class="chart-line-stroke" points="' + coords + '" stroke="' + s.color + '"/>';
  }).join('');

  const focusDots = series.map((s, idx) =>
    '<div id="stats-act-dot-' + idx + '" class="chart-dot" style="display:none;background:' + s.color + '"></div>'
  ).join('');

  const xLabels = buildStatsXLabels(points, stepSeconds);
  const hitRects = points.map((_, i) => {
    const cx = xOf(i);
    const left = i === 0 ? 0 : (xOf(i - 1) + cx) / 2;
    const right = i === points.length - 1 ? W : (cx + xOf(i + 1)) / 2;
    const width = Math.max(4, right - left);
    return '<rect class="chart-hit" x="' + left.toFixed(1) + '" y="' + padT + '" width="' + width.toFixed(1) + '" height="' + plotH +
      '" fill="transparent" onmouseenter="showStatsActivityTip(event,' + i + ')" onmousemove="moveStatsActivityTip(event)"/>';
  }).join('');

  statsActivityGeo = { series, stepSeconds, xOf, yOf, W, H };

  return '<section class="diagnostic-panel"><div class="stats-panel-head"><div><h2>连接与解析趋势</h2><div class="stats-panel-sub">' + sub + '</div></div>' +
    '<div class="seg-group">' + tabs + '</div></div>' +
    '<div class="stats-legend">' + legend + '</div>' +
    '<div class="chart-wrap" id="stats-act-wrap"><div id="stats-act-tip" class="chart-tooltip"></div>' +
    '<div class="chart-body"><div class="chart-y-axis">' + yLabels + '</div><div class="chart-stage">' +
    '<svg class="stats-svg" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" role="img" aria-label="连接与解析趋势" onmouseleave="hideStatsActivityTip()">' +
    gridLines + paths + hitRects +
    '</svg>' +
    '<div id="stats-act-guide" class="chart-guide-v" style="display:none"></div>' +
    focusDots +
    '</div></div>' +
    '<div class="chart-x-axis">' + xLabels + '</div>' +
    '</div></section>';
}

function buildStatsErrorChart(points, stepSeconds, rangeKey) {
  const stepDesc = statsStepText(stepSeconds, rangeKey);
  const totals = points.map(p => (p.tcp_errors || 0) + (p.udp_dropped || 0) + (p.udp_failures || 0) + (p.dns_failures || 0));
  const peak = totals.length ? Math.max(...totals) : 0;
  const sub = peak === 0 ? '当前时段没有异常记录' : stepDesc + '异常分布，悬停可查看各项明细';

  const legend = '<div class="stats-legend">' +
    '<span class="stats-legend-item"><span class="stats-swatch" style="background:var(--chart-err)"></span>TCP 异常</span>' +
    '<span class="stats-legend-item"><span class="stats-swatch" style="background:var(--chart-warn)"></span>UDP 丢包</span>' +
    '<span class="stats-legend-item"><span class="stats-swatch" style="background:var(--chart-udp-fail)"></span>UDP 失败</span>' +
    '<span class="stats-legend-item"><span class="stats-swatch" style="background:var(--chart-dns-fail)"></span>DNS 失败</span>' +
    '</div>';

  if (!points.length) {
    return '<section class="diagnostic-panel"><div class="stats-panel-head"><div><h2>异常与丢包趋势</h2><div class="stats-panel-sub">' + sub + '</div></div></div>' + legend + '<p class="metric-sub">暂无走势数据</p></section>';
  }

  const W = 600, H = 160, padT = 6, padB = 6;
  const plotH = H - padT - padB;
  const niceMax = Math.max(4, Math.ceil((peak * 1.15) / 2) * 2);

  const gridLines = [0, 0.5, 1].map(r => {
    const y = (padT + plotH * (1 - r)).toFixed(1);
    return '<line class="chart-grid-line" x1="0" y1="' + y + '" x2="' + W + '" y2="' + y + '"/>';
  }).join('');

  const yLabels = [1, 0.5, 0].map(r => '<span>' + Math.round(niceMax * r) + '</span>').join('');

  const step = W / points.length;
  const barW = Math.max(6, Math.min(24, step * 0.56));
  const bars = points.map((p, i) => {
    const cx = step * (i + 0.5);
    const x = cx - barW / 2;
    const segs = [
      { val: p.tcp_errors || 0, color: 'var(--chart-err)' },
      { val: p.udp_dropped || 0, color: 'var(--chart-warn)' },
      { val: p.udp_failures || 0, color: 'var(--chart-udp-fail)' },
      { val: p.dns_failures || 0, color: 'var(--chart-dns-fail)' }
    ];
    let yCursor = padT + plotH;
    const rects = segs.map(s => {
      if (s.val <= 0) return '';
      const h = Math.max(2, (s.val / niceMax) * plotH);
      yCursor -= h;
      return '<rect x="' + x.toFixed(1) + '" y="' + yCursor.toFixed(1) + '" width="' + barW.toFixed(1) + '" height="' + h.toFixed(1) + '" fill="' + s.color + '"/>';
    }).join('');
    const hit = '<rect class="chart-hit" x="' + (step * i).toFixed(1) + '" y="' + padT + '" width="' + step.toFixed(1) + '" height="' + plotH +
      '" fill="transparent" onmouseenter="showStatsErrorTip(event,' + i + ',' + stepSeconds + ')" onmousemove="moveStatsErrorTip(event)"/>';
    return rects + hit;
  }).join('');

  const xLabels = buildStatsXLabels(points, stepSeconds);

  return '<section class="diagnostic-panel"><div class="stats-panel-head"><div><h2>异常与丢包趋势</h2><div class="stats-panel-sub">' + sub + '</div></div></div>' +
    legend +
    '<div class="chart-wrap" id="stats-err-wrap"><div id="stats-err-tip" class="chart-tooltip"></div>' +
    '<div class="chart-body"><div class="chart-y-axis">' + yLabels + '</div><div class="chart-stage">' +
    '<svg class="stats-svg" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" role="img" aria-label="异常与丢包趋势" onmouseleave="hideStatsErrorTip()">' +
    gridLines + bars +
    '</svg></div></div>' +
    '<div class="chart-x-axis">' + xLabels + '</div>' +
    '</div></section>';
}

function buildStatsXLabels(points, stepSeconds) {
  if (points.length === 1) {
    return '<span>' + formatPointLabel(points[0].timestamp, stepSeconds) + '</span>';
  }
  const indices = Array.from(new Set([0, Math.floor((points.length - 1) * 0.33), Math.floor((points.length - 1) * 0.66), points.length - 1]));
  return indices.map(idx => '<span>' + formatPointLabel(points[idx].timestamp, stepSeconds) + '</span>').join('');
}

function showStatsActivityTip(event, idx) {
  const p = statsPointsCache[idx];
  const geo = statsActivityGeo;
  if (!p || !geo) return;
  statsActHover = { idx, clientX: event.clientX, clientY: event.clientY };
  const xPct = ((geo.xOf(idx) / geo.W) * 100).toFixed(3) + '%';
  const guide = document.getElementById('stats-act-guide');
  if (guide) { guide.style.left = xPct; guide.style.display = ''; }
  geo.series.forEach((s, si) => {
    const dot = document.getElementById('stats-act-dot-' + si);
    if (dot) {
      dot.style.left = xPct;
      dot.style.top = ((geo.yOf(p[s.key]) / geo.H) * 100).toFixed(3) + '%';
      dot.style.display = '';
    }
  });
  const tip = document.getElementById('stats-act-tip');
  if (!tip) return;
  let body = '';
  if (statsMetric === 'conn') {
    body = '<div>TCP 连接：<b>' + (p.tcp || 0).toLocaleString() + ' 次</b></div>' +
      '<div>UDP 会话：<b>' + (p.udp || 0).toLocaleString() + ' 个</b></div>';
  } else if (statsMetric === 'peak') {
    body = '<div>TCP 峰值并发：<b>' + (p.tcp_peak || 0).toLocaleString() + '</b></div>' +
      '<div>UDP 峰值并发：<b>' + (p.udp_peak || 0).toLocaleString() + '</b></div>';
  } else if (statsMetric === 'dns') {
    body = '<div>DNS 查询：<b>' + (p.dns_queries || 0).toLocaleString() + ' 次</b></div>' +
      '<div>缓存命中率：<b>' + (Number.isFinite(p.dns_hit_rate) ? p.dns_hit_rate.toFixed(1) : '0.0') + '%</b></div>';
  } else {
    body = '<div>上游平均延迟：<b>' + formatLatencyMs(p.dns_latency_upstream_ms, p.dns_queries) + '</b></div>' +
      '<div>总体平均延迟：<b>' + formatLatencyMs(p.dns_latency_overall_ms, p.dns_queries) + '</b></div>' +
      '<div>缓存命中延迟：<b>' + formatLatencyMs(p.dns_latency_fresh_ms, p.dns_queries) + '</b></div>';
  }
  tip.innerHTML = '<div class="chart-tooltip-time">' + formatPointLabel(p.timestamp, geo.stepSeconds) + '</div>' + body;
  tip.classList.add('visible');
  moveChartTooltip(event, 'stats-act-tip', 'stats-act-wrap');
}

function moveStatsActivityTip(event) {
  if (statsActHover) {
    statsActHover.clientX = event.clientX;
    statsActHover.clientY = event.clientY;
  }
  moveChartTooltip(event, 'stats-act-tip', 'stats-act-wrap');
}

function hideStatsActivityTip() {
  statsActHover = null;
  const tip = document.getElementById('stats-act-tip');
  if (tip) tip.classList.remove('visible');
  const guide = document.getElementById('stats-act-guide');
  if (guide) guide.style.display = 'none';
  if (statsActivityGeo) {
    statsActivityGeo.series.forEach((_, si) => {
      const dot = document.getElementById('stats-act-dot-' + si);
      if (dot) dot.style.display = 'none';
    });
  }
}

function showStatsErrorTip(event, idx, stepSeconds) {
  const p = statsPointsCache[idx];
  const tip = document.getElementById('stats-err-tip');
  if (!p || !tip) return;
  statsErrHover = { idx, clientX: event.clientX, clientY: event.clientY };
  tip.innerHTML = '<div class="chart-tooltip-time">' + formatPointLabel(p.timestamp, stepSeconds) + '</div>' +
    '<div>TCP 异常：<b>' + (p.tcp_errors || 0).toLocaleString() + ' 个连接</b></div>' +
    '<div>UDP 丢包：<b>' + (p.udp_dropped || 0).toLocaleString() + ' 个包</b></div>' +
    '<div>UDP 失败：<b>' + (p.udp_failures || 0).toLocaleString() + ' 次</b></div>' +
    '<div>DNS 失败：<b>' + (p.dns_failures || 0).toLocaleString() + ' 次查询</b></div>';
  tip.classList.add('visible');
  moveChartTooltip(event, 'stats-err-tip', 'stats-err-wrap');
}

function moveStatsErrorTip(event) {
  if (statsErrHover) {
    statsErrHover.clientX = event.clientX;
    statsErrHover.clientY = event.clientY;
  }
  moveChartTooltip(event, 'stats-err-tip', 'stats-err-wrap');
}

function hideStatsErrorTip() {
  statsErrHover = null;
  const tip = document.getElementById('stats-err-tip');
  if (tip) tip.classList.remove('visible');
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
