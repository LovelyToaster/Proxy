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

function formatBytesParts(bytes) {
  return Number.isFinite(bytes) ? [(bytes / 1048576).toFixed(1), 'MiB'] : ['不可用', ''];
}

function diagnosticCard(label, value, sub = '', unit = '') {
  const numText = value === null || value === undefined ? '' : String(value);
  const unitHtml = unit ? '<span class="metric-unit">' + escapeHtml(String(unit)) + '</span>' : '';
  return '<div class="metric-card"><div class="metric-head"><div class="metric-label">' + escapeHtml(String(label)) +
    '</div></div><div class="metric-value"><span class="metric-num">' + escapeHtml(numText) + '</span>' + unitHtml + '</div>' +
    (sub ? '<div class="metric-sub">' + escapeHtml(String(sub)) + '</div>' : '') + '</div>';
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
