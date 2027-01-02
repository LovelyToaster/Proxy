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
    // 最新样本落在右边界，最小命中区必须完整留在 SVG 内。
    const minWidth = 3;
    const left = Math.min(W - minWidth, Math.max(0, (prevX + cx) / 2));
    const right = Math.min(W, (cx + nextX) / 2);
    const width = Math.max(minWidth, right - left);
    return '<rect class="chart-hit" x="' + left.toFixed(1) + '" y="' + padT + '" width="' + width.toFixed(1) + '" height="' + plotH +
      '" fill="transparent" data-index="' + idx + '"/>';
  }).join('');

  perfChartGeo[kind] = { end, scale, field, W, H, padT, plotH };

  return '<section class="diagnostic-panel"><div class="stats-panel-head"><div><h2>' + title + '</h2>' +
    '<div class="stats-panel-sub">最近 5 分钟走势，悬停查看采样明细</div></div>' +
    '<span class="stats-panel-sub">平均 ' + avg + unit + ' · 峰值 ' + peak + unit + '</span></div>' +
    '<div class="chart-wrap" id="perf-wrap-' + kind + '">' +
    '<div id="perf-tip-' + kind + '" class="chart-tooltip"></div>' +
    '<div class="chart-body"><div class="chart-y-axis">' + yLabels + '</div><div class="chart-stage">' +
    '<svg class="stats-svg" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" role="img" aria-label="' + title + '" data-chart="' + kind + '">' +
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
  const cpuAvailable = Number.isFinite(data.cpu_percent);
  const cpuVal = cpuAvailable ? data.cpu_percent.toFixed(1) : (data.cpu_state === 'sampling' ? '采样中' : '不可用');
  const cpuUnit = cpuAvailable ? '%' : '';
  const [rssVal, rssUnit] = formatBytesParts(data.rss_bytes);
  const [heapVal, heapUnit] = formatBytesParts(data.heap_bytes);
  document.getElementById('performance-data').innerHTML = '<div class="overview-grid">' +
    diagnosticCard('进程 CPU', cpuVal, '', cpuUnit) +
    diagnosticCard('常驻内存', rssVal, '', rssUnit) +
    diagnosticCard('Go 堆使用量', heapVal, '', heapUnit) +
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
