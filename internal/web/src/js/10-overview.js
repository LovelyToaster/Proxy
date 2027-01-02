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

function renderMetricValue(elem, mainText, unitText = '', warn = false) {
  if (!elem) return;
  const numText = mainText === null || mainText === undefined ? '' : String(mainText);
  const numCls = warn ? 'metric-num is-warn' : 'metric-num';
  const unitHtml = unitText ? `<span class="metric-unit">${escapeHtml(String(unitText))}</span>` : '';
  elem.innerHTML = `<span class="${numCls}">${escapeHtml(numText)}</span>${unitHtml}`;
}

function updateCapacityIndicator(pctElem, barElem, fillElem, current, limit, options = {}) {
  const { isDns = false, show = true } = options;
  const valid = show && Number.isFinite(limit) && limit > 0;
  if (!valid) {
    if (pctElem) {
      pctElem.hidden = true;
      pctElem.classList.toggle('is-warn', false);
      pctElem.classList.toggle('is-error', false);
    }
    if (barElem) barElem.hidden = true;
    if (fillElem) fillElem.style.width = '0%';
    return;
  }
  const safeCurrent = Math.max(0, Number(current) || 0);
  const pct = Math.min(100, (safeCurrent / limit) * 100);
  const isError = !isDns && pct >= 90;
  const isWarn = !isDns && !isError && pct >= 75;
  if (pctElem) {
    pctElem.hidden = false;
    pctElem.innerText = `${pct.toFixed(1)}%`;
    pctElem.classList.toggle('is-warn', isWarn);
    pctElem.classList.toggle('is-error', isError);
  }
  if (barElem) barElem.hidden = false;
  if (fillElem) {
    fillElem.style.width = `${pct.toFixed(1)}%`;
    fillElem.classList.toggle('is-dns', isDns);
    fillElem.classList.toggle('is-warn', isWarn);
    fillElem.classList.toggle('is-error', isError);
  }
}

function renderOverview(data, forceRender = false) {
  if (!data) return;
  lastOverviewData = data;
  const rangeLabel = document.getElementById('overview-range');
  if (rangeLabel) rangeLabel.textContent = data.stats_range === 'session'
    ? '累计指标与分布统计展示本次运行数据'
    : '累计指标与分布统计展示近 24 小时数据';

  // 卡片 1: 实际驱动
  const driverElem = document.getElementById('metric-driver');
  const driverStatusElem = document.getElementById('metric-driver-status');
  const scopeElem = document.getElementById('metric-scope');
  const waitingUpstream = data.capture_state === 'waiting_upstream';
  const driverText = data.driver || '关闭';
  const captureOff = data.capture_state === 'off' || (!data.capture_state && (!data.driver || driverText === '关闭'));
  renderMetricValue(driverElem, waitingUpstream ? '等待上游' : driverText, '', waitingUpstream);
  if (driverStatusElem) {
    driverStatusElem.hidden = false;
    driverStatusElem.classList.toggle('is-warn', waitingUpstream);
    driverStatusElem.classList.toggle('is-error', false);
    if (waitingUpstream) {
      driverStatusElem.innerHTML = '<span class="status-dot is-warn"></span><span>已暂停</span>';
    } else if (captureOff) {
      driverStatusElem.innerHTML = '<span class="status-dot"></span><span>未启用</span>';
    } else {
      driverStatusElem.innerHTML = '<span class="status-dot is-ok"></span><span>运行中</span>';
    }
  }
  if (scopeElem) {
    const scopeText = data.scope || '未启用';
    scopeElem.innerText = waitingUpstream ? `接管已暂停 · 范围：${scopeText}` : `范围：${scopeText}`;
  }

  // 卡片 2: 活跃 TCP 连接
  const tcpElem = document.getElementById('metric-tcp');
  const tcpPctElem = document.getElementById('metric-tcp-pct');
  const tcpBarElem = document.getElementById('metric-tcp-bar');
  const tcpBarFillElem = document.getElementById('metric-tcp-bar-fill');
  const tcpSubElem = document.getElementById('metric-tcp-sub');
  const tcpErrors = data.tcp_errors || {};
  const tcpFailures = (tcpErrors.limit_rejected || 0) + (tcpErrors.routing_failed || 0) +
    (tcpErrors.prepare_failed || 0) + (tcpErrors.dial_failed || 0) + (tcpErrors.relay_failed || 0);
  const activeTCP = data.active_tcp || 0;
  const maxTCP = Number.isFinite(data.max_tcp) ? data.max_tcp : 256;
  renderMetricValue(tcpElem, activeTCP.toLocaleString(), maxTCP > 0 ? `/ ${maxTCP.toLocaleString()}` : '');
  updateCapacityIndicator(tcpPctElem, tcpBarElem, tcpBarFillElem, activeTCP, maxTCP);
  if (tcpSubElem) tcpSubElem.innerText = `总失败 ${tcpFailures.toLocaleString()} 次`;

  // 卡片 3: UDP 传输
  const udpSessionsElem = document.getElementById('metric-udp-sessions');
  const udpDropsElem = document.getElementById('metric-udp-drops');
  if (data.udp_stats) {
    renderMetricValue(udpSessionsElem, (data.udp_stats.active || 0).toLocaleString(), '会话');
    const drops = (data.udp_stats.dropped || 0) + (data.udp_stats.kernel_dropped || 0) + (data.udp_stats.capture_dropped || 0);
    if (udpDropsElem) udpDropsElem.innerText = `总丢包 ${drops.toLocaleString()}`;
  }

  // 卡片 4: DNS 缓存
  const dnsCachedElem = document.getElementById('metric-dns-cached');
  const dnsPctElem = document.getElementById('metric-dns-pct');
  const dnsBarElem = document.getElementById('metric-dns-bar');
  const dnsBarFillElem = document.getElementById('metric-dns-bar-fill');
  const dnsSubElem = document.getElementById('metric-dns-sub');
  if (data.dns_stats) {
    if (data.dns_stats.enabled === false) {
      renderMetricValue(dnsCachedElem, '未启用');
      updateCapacityIndicator(dnsPctElem, dnsBarElem, dnsBarFillElem, 0, 0, { isDns: true, show: false });
      if (dnsSubElem) dnsSubElem.innerText = 'DNS 服务未启用';
    } else {
      const cached = data.dns_stats.cached || 0;
      const maxEntries = Number.isFinite(data.dns_stats.max_entries) ? data.dns_stats.max_entries : 4096;
      const hitRate = data.dns_stats.hit_rate || '0%';
      const queries = data.dns_stats.queries || 0;
      const latency = data.dns_stats.latency || {};
      const overallLatency = formatLatencyMs(latency.overall_ms, queries);
      renderMetricValue(dnsCachedElem, cached.toLocaleString(), maxEntries > 0 ? `/ ${maxEntries.toLocaleString()} 条` : '条');
      updateCapacityIndicator(dnsPctElem, dnsBarElem, dnsBarFillElem, cached, maxEntries, { isDns: true });
      if (dnsSubElem) dnsSubElem.innerText = `命中率 ${hitRate} · 平均延迟 ${overallLatency}`;
    }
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
