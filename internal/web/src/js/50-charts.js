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
    '" data-metric="' + k + '">' + label + '</button>').join('');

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
      '" fill="transparent" data-index="' + i + '"/>';
  }).join('');

  statsActivityGeo = { series, stepSeconds, xOf, yOf, W, H };

  return '<section class="diagnostic-panel"><div class="stats-panel-head"><div><h2>连接与解析趋势</h2><div class="stats-panel-sub">' + sub + '</div></div>' +
    '<div class="seg-group">' + tabs + '</div></div>' +
    '<div class="stats-legend">' + legend + '</div>' +
    '<div class="chart-wrap" id="stats-act-wrap"><div id="stats-act-tip" class="chart-tooltip"></div>' +
    '<div class="chart-body"><div class="chart-y-axis">' + yLabels + '</div><div class="chart-stage">' +
    '<svg class="stats-svg" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" role="img" aria-label="连接与解析趋势" data-chart="activity">' +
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
      '" fill="transparent" data-index="' + i + '" data-step="' + stepSeconds + '"/>';
    return rects + hit;
  }).join('');

  const xLabels = buildStatsXLabels(points, stepSeconds);

  return '<section class="diagnostic-panel"><div class="stats-panel-head"><div><h2>异常与丢包趋势</h2><div class="stats-panel-sub">' + sub + '</div></div></div>' +
    legend +
    '<div class="chart-wrap" id="stats-err-wrap"><div id="stats-err-tip" class="chart-tooltip"></div>' +
    '<div class="chart-body"><div class="chart-y-axis">' + yLabels + '</div><div class="chart-stage">' +
    '<svg class="stats-svg" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" role="img" aria-label="异常与丢包趋势" data-chart="error">' +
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

// 图表的 SVG 会随采样替换。将交互绑定在稳定的页面节点上。
function bindChartControls() {
  document.getElementById('stats-data').addEventListener('click', event => {
    const button = event.target.closest('button');
    if (button?.dataset.range) setStatsRange(button.dataset.range);
    if (button?.dataset.metric) setStatsMetric(button.dataset.metric);
  });
  for (const id of ['stats-data', 'performance-data']) {
    const root = document.getElementById(id);
    root.addEventListener('mouseover', event => {
      const hit = event.target.closest('.chart-hit');
      if (!hit) return;
      const chart = hit.ownerSVGElement.dataset.chart;
      const index = Number(hit.dataset.index);
      if (chart === 'activity') showStatsActivityTip(event, index);
      else if (chart === 'error') showStatsErrorTip(event, index, Number(hit.dataset.step));
      else showPerfTooltip(event, chart, index);
    });
    root.addEventListener('mousemove', event => {
      const chart = event.target.closest('svg[data-chart]')?.dataset.chart;
      if (chart === 'activity') moveStatsActivityTip(event);
      else if (chart === 'error') moveStatsErrorTip(event);
      else if (chart) movePerfTooltip(event, chart);
    });
    root.addEventListener('mouseout', event => {
      const svg = event.target.closest('svg[data-chart]');
      if (!svg || svg.contains(event.relatedTarget)) return;
      const chart = svg.dataset.chart;
      if (chart === 'activity') hideStatsActivityTip();
      else if (chart === 'error') hideStatsErrorTip();
      else hidePerfTooltip(chart);
    });
  }
}
