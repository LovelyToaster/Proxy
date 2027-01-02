const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const os = require('node:os');
const { pathToFileURL } = require('node:url');

function browserGlobals(t, values) {
  for (const [key, value] of Object.entries(values)) {
    const original = Object.getOwnPropertyDescriptor(globalThis, key);
    t.after(() => {
      if (original) Object.defineProperty(globalThis, key, original);
      else delete globalThis[key];
    });
    globalThis[key] = value;
  }
}

// 与 assets.go 的 bundle 顺序一致。每例使用独立模块目录，避免复用模块状态。
function dashboardSource() {
  const dir = path.join(__dirname, 'src/js');
  const parts = [path.join(__dirname, 'static/app.js'),
    ...fs.readdirSync(dir).filter(n => n.endsWith('.js')).sort().map(n => path.join(dir, n))];
  return parts.map(file => fs.readFileSync(file, 'utf8') + '\n').join('');
}

async function loadDashboard(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxy-web-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, 'package.json'), '{"type":"module"}');
  fs.copyFileSync(path.join(__dirname, 'static/logs.js'), path.join(dir, 'logs.js'));
  // 测试副本只追加访问入口，生产页面不暴露内部状态。
  const entry = path.join(dir, 'app.js');
  fs.writeFileSync(entry, dashboardSource() + `
    export { fetchOverviewData, reloadConfig, tabFromHash, renderOverview, renderStats,
      showStatsActivityTip, hideStatsActivityTip, showStatsErrorTip, fetchDiagnostic,
      cancelPageRequests, recordPerformance, renderPerformance, performanceSamples,
      showPerfTooltip, hidePerfTooltip, formatPointLabel, statsActHover, setStatsRange,
      refreshPage, logView };
    export function selectTab(tab) { currentTab = tab; }
    export function stubOverview(fn) { renderOverview = fn; }
    export function stubDiagnostic(fn) { fetchDiagnostic = fn; }
  `);
  return import(pathToFileURL(entry).href);
}

async function dashboard(t, stubOverview = true) {
  const warning = { hidden: true };
  const notices = [];
  const elements = new Map([['overview-warning', warning]]);
  const element = id => {
    if (!elements.has(id)) {
      const classes = new Set();
      elements.set(id, {
        hidden: true,
        style: {},
        attrs: {},
        classList: {
          toggle(name, force) {
            if (force === undefined) {
              if (classes.has(name)) classes.delete(name); else classes.add(name);
            } else if (force) classes.add(name); else classes.delete(name);
          },
          add(name) { classes.add(name); },
          remove(name) { classes.delete(name); },
          contains(name) { return classes.has(name); }
        },
        setAttribute(k, v) { this.attrs[k] = v; },
        removeAttribute(k) { delete this.attrs[k]; },
        getBoundingClientRect() { return { left: 0, top: 0, width: 580, height: 200 }; },
        querySelector() { return null; },
        getContext() { return { scale() {}, clearRect() {}, beginPath() {}, arc() {}, stroke() {} }; }
      });
    }
    return elements.get(id);
  };
  browserGlobals(t, {
    EventSource: undefined,
    fetch: () => { throw Error('未模拟的请求'); },
    window: { matchMedia: () => ({ addEventListener() {} }), devicePixelRatio: 1 },
    document: {
      documentElement: { classList: { contains() { return false; } } },
      addEventListener() {},
      getElementById: element
    },
    alert: message => notices.push(message)
  });
  const ctx = await loadDashboard(t);
  const renders = [];
  if (stubOverview) ctx.stubOverview(value => renders.push(value));
  return { ctx, warning, notices, renders, element };
}

test('首次超时、恢复、再次离线及恢复', async t => {
  const { ctx, warning } = await dashboard(t);
  globalThis.fetch = () => Promise.reject(new DOMException('timeout', 'AbortError'));
  await ctx.fetchOverviewData();
  assert.equal(warning.hidden, false);
  globalThis.fetch = async () => ({ ok: true, json: async () => ({}) });
  await ctx.fetchOverviewData();
  assert.equal(warning.hidden, true);
  const online = globalThis.fetch;
  globalThis.fetch = async () => { throw Error('offline'); };
  await ctx.fetchOverviewData();
  assert.match(warning.textContent, /上次更新/);
  assert.equal(warning.hidden, false);
  globalThis.fetch = online;
  await ctx.fetchOverviewData();
  assert.equal(warning.hidden, true);
});

test('强制刷新后忽略迟到的旧结果，并阻止重叠轮询', async t => {
  const { ctx, renders } = await dashboard(t);
  const requests = [];
  globalThis.fetch = (url, { signal }) => new Promise(resolve => requests.push({ signal, resolve }));
  const older = ctx.fetchOverviewData();
  const newer = ctx.fetchOverviewData(true);
  assert.equal(requests[0].signal.aborted, true);
  requests[0].resolve({ ok: true, json: async () => 'old' });
  await older;
  const poll = ctx.fetchOverviewData();
  assert.equal(requests.length, 2);
  requests[1].resolve({ ok: true, json: async () => 'new' });
  await Promise.all([newer, poll]);
  assert.deepEqual(renders, ['new']);
});

test('重载防重复提交并展示服务返回的重启提示', async t => {
  const { ctx, notices } = await dashboard(t);
  let count = 0;
  globalThis.fetch = async () => {
    count++;
    return { ok: false, text: async () => 'web.listen 请执行 proxy restart' };
  };
  await Promise.all([ctx.reloadConfig(), ctx.reloadConfig()]);
  assert.equal(count, 1);
  assert.deepEqual(notices, ['web.listen 请执行 proxy restart']);
});

test('总览是默认页，异常锚点兼容跳转到统计页', async t => {
  const { ctx } = await dashboard(t);
  for (const [hash, view] of [['', 'overview'], ['#invalid', 'overview'], ['#toString', 'overview'],
    ['#stats', 'stats'], ['#errors', 'stats'], ['#performance', 'performance'], ['#logs', 'logs']]) {
    assert.equal(ctx.tabFromHash(hash), view);
  }
  const html = fs.readFileSync(path.join(__dirname, 'static/index.html'), 'utf8');
  assert.match(html, /nav-overview[\s\S]*nav-stats[\s\S]*nav-performance[\s\S]*nav-logs/);
  assert.match(html, /metric-udp-drops/);
  assert.doesNotMatch(html, /nav-errors|查看异常|udp-budget/);
});

test('总览卡片展示分层主值、状态圆点、容量占比与总丢包', async t => {
  const { ctx, element } = await dashboard(t, false);
  ctx.renderOverview({
    stats_range: 'session',
    driver: 'WinDivert',
    capture_state: 'active',
    scope: '全局透明接管',
    active_tcp: 46,
    max_tcp: 1024,
    tcp_errors: { limit_rejected: 2, routing_failed: 1, prepare_failed: 0, dial_failed: 3, relay_failed: 4 },
    udp_stats: { active: 91, dropped: 5, kernel_dropped: 2, capture_dropped: 1 },
    dns_stats: { enabled: true, cached: 3929, max_entries: 4096, hit_rate: '91.4%', queries: 100 }
  }, true);
  assert.match(element('overview-range').textContent, /本次运行/);
  assert.equal(element('metric-driver').innerHTML, '<span class="metric-num">WinDivert</span>');
  assert.equal(element('metric-driver-status').hidden, false);
  assert.match(element('metric-driver-status').innerHTML, /status-dot is-ok[\s\S]*运行中/);
  assert.equal(element('metric-scope').innerText, '范围：全局透明接管');
  assert.equal(element('metric-tcp').innerHTML, '<span class="metric-num">46</span><span class="metric-unit">/ 1,024</span>');
  assert.equal(element('metric-tcp-pct').hidden, false);
  assert.equal(element('metric-tcp-pct').innerText, '4.5%');
  assert.equal(element('metric-tcp-bar').hidden, false);
  assert.equal(element('metric-tcp-bar-fill').style.width, '4.5%');
  assert.equal(element('metric-tcp-sub').innerText, '总失败 10 次');
  assert.equal(element('metric-udp-sessions').innerHTML, '<span class="metric-num">91</span><span class="metric-unit">会话</span>');
  assert.equal(element('metric-udp-drops').innerText, '总丢包 8');
  assert.equal(element('metric-dns-cached').innerHTML, '<span class="metric-num">3,929</span><span class="metric-unit">/ 4,096 条</span>');
  assert.equal(element('metric-dns-pct').hidden, false);
  assert.equal(element('metric-dns-pct').innerText, '95.9%');
  assert.equal(element('metric-dns-bar-fill').style.width, '95.9%');
  assert.equal(element('metric-dns-bar-fill').classList.contains('is-error'), false);
});

test('总览卡片处理等待上游、高负载阈值、零上限与 DNS 未启用', async t => {
  const { ctx, element } = await dashboard(t, false);
  ctx.renderOverview({
    driver: 'gateway',
    capture_state: 'waiting_upstream',
    scope: '网关透明接管',
    active_tcp: 820,
    max_tcp: 1024,
    udp_stats: { active: 0 },
    dns_stats: { enabled: false }
  }, true);
  assert.equal(element('metric-driver').innerHTML, '<span class="metric-num is-warn">等待上游</span>');
  assert.equal(element('metric-driver-status').classList.contains('is-warn'), true);
  assert.match(element('metric-driver-status').innerHTML, /已暂停/);
  assert.equal(element('metric-scope').innerText, '接管已暂停 · 范围：网关透明接管');
  assert.equal(element('metric-tcp-pct').classList.contains('is-warn'), true);
  assert.equal(element('metric-tcp-pct').classList.contains('is-error'), false);
  assert.equal(element('metric-dns-cached').innerHTML, '<span class="metric-num">未启用</span>');
  assert.equal(element('metric-dns-pct').hidden, true);
  assert.equal(element('metric-dns-bar').hidden, true);
  assert.equal(element('metric-dns-sub').innerText, 'DNS 服务未启用');

  // 超限封顶 100% 并触发告警色
  ctx.renderOverview({
    driver: 'gateway',
    capture_state: 'active',
    scope: '网关透明接管',
    active_tcp: 1200,
    max_tcp: 1024
  }, true);
  assert.equal(element('metric-tcp-pct').innerText, '100.0%');
  assert.equal(element('metric-tcp-pct').classList.contains('is-error'), true);
  assert.equal(element('metric-tcp-bar-fill').style.width, '100.0%');
  assert.equal(element('metric-tcp-bar-fill').classList.contains('is-error'), true);

  // max_tcp 为 0 时防除零且隐藏容量条；关闭态显示未启用圆点
  ctx.renderOverview({
    driver: '关闭',
    capture_state: 'off',
    scope: '未启用',
    active_tcp: 0,
    max_tcp: 0
  }, true);
  assert.match(element('metric-driver-status').innerHTML, /未启用/);
  assert.equal(element('metric-tcp').innerHTML, '<span class="metric-num">0</span>');
  assert.equal(element('metric-tcp-pct').hidden, true);
  assert.equal(element('metric-tcp-bar').hidden, true);
});

test('统计页区分零值、未启用和缺失，使用实际队列预算并支持悬停气泡', async t => {
  const { ctx, element } = await dashboard(t);
  const baseReport = {
    range: '24h',
    step_seconds: 3600,
    started_at: '2026-12-24T09:15:00Z',
    sampled_at: '2026-12-26T17:00:00Z',
    last_saved_at: '2026-12-26T17:00:00Z',
    retention_days: 7,
    persist_enabled: true,
    summary: {
      tcp: { connections: 10, peak_active: 3, max_connections: 1024, errors_total: 0, errors: { limit_rejected: 0, routing_failed: 0, prepare_failed: 0, dial_failed: 0, relay_failed: 0 } },
      udp: { sessions: 4, peak_active: 2, max_sessions: 1024, dropped: 0, drops: { budget: 0, queue_full: 0, session_limit: 0, invalid_input: 0, no_route: 0, session_exit: 0 }, failures_total: 0, failures: { open: 0, reply_setup: 0, send: 0, receive: 0, reply_write: 0 }, pending_limit: 8388608, pending_bytes: 0, kernel_dropped: null, capture_dropped: 0 },
      dns: { enabled: false },
      ipv4: 8,
      ipv6: 6,
      ipv6_attempts: 4,
      ipv6_fallbacks: 1,
      outbounds: [{ name: 'direct', type: 'direct', tcp: 10, udp: 4, failures: 0, success_rate: 100 }]
    },
    points: [
      { timestamp: '2026-12-26T16:00:00Z', tcp: 4, udp: 2, tcp_peak: 2, udp_peak: 1, dns_queries: 0, dns_hit_rate: 0, tcp_errors: 0, udp_dropped: 0, udp_failures: 0, dns_failures: 0 },
      { timestamp: '2026-12-26T17:00:00Z', tcp: 6, udp: 2, tcp_peak: 3, udp_peak: 2, dns_queries: 0, dns_hit_rate: 0, tcp_errors: 1, udp_dropped: 2, udp_failures: 0, dns_failures: 0 }
    ]
  };
  ctx.renderStats(baseReport, true);
  const view = element('stats-data');
  assert.match(view.innerHTML, /overview-grid overview-grid-3/);
  assert.match(view.innerHTML, /<span class="metric-num">10<\/span><span class="metric-unit">次<\/span>/);
  assert.match(view.innerHTML, /当前队列 0 \/ 8,192 KiB/);
  assert.match(view.innerHTML, /内核丢包<\/dt><dd[^>]*>不可用/);
  assert.match(view.innerHTML, /查询失败<\/dt><dd[^>]*>未启用/);
  assert.match(view.innerHTML, /直连 IPv6 回退 IPv4/);
  assert.doesNotMatch(view.innerHTML, /Happy Eyeballs|落盘|分钟桶|少量零星异常|队列实时|（按包计数）|（按次计数）|（独立计数）/);

  ctx.showStatsActivityTip({ clientX: 120, clientY: 60 }, 1);
  assert.equal(element('stats-act-tip').classList.contains('visible'), true);
  assert.match(element('stats-act-tip').innerHTML, /TCP 连接：<b>6 次<\/b>/);
  // 2 秒轮询数据更新后，悬停气泡同步保持可见并刷新数值不闪烁
  const updatedReport = structuredClone(baseReport);
  updatedReport.sampled_at = '2026-12-26T17:00:02Z';
  updatedReport.points[1].tcp = 9;
  ctx.renderStats(updatedReport);
  assert.equal(element('stats-act-tip').classList.contains('visible'), true);
  assert.match(element('stats-act-tip').innerHTML, /TCP 连接：<b>9 次<\/b>/);
  ctx.hideStatsActivityTip();
  assert.equal(element('stats-act-tip').classList.contains('visible'), false);

  ctx.showStatsErrorTip({ clientX: 120, clientY: 60 }, 1, 3600);
  assert.match(element('stats-err-tip').innerHTML, /UDP 丢包：<b>2 个包<\/b>/);

  // 开启 DNS 与非默认队列预算
  const enabledReport = structuredClone(baseReport);
  enabledReport.summary.udp.pending_limit = 3072;
  enabledReport.summary.udp.pending_bytes = 1024;
  enabledReport.summary.dns = { enabled: true, queries: 20, cache_hits: 16, fresh_hits: 15, stale_hits: 1, upstream_queries: 4, failures: 0, fallbacks: 0, hit_rate: 80, latency: { overall_ms: 1.5, fresh_ms: 0.1, stale_ms: 0.2, upstream_ms: 8.0, failure_ms: 0 }, upstreams: [] };
  ctx.renderStats(enabledReport, true);
  assert.match(view.innerHTML, /当前队列 1 \/ 3 KiB/);
  assert.match(view.innerHTML, /查询失败<\/dt><dd[^>]*>0 次查询/);
});

test('切页、时段切换和手动刷新忽略迟到响应，首次失败与过期分别提示', async t => {
  const { ctx, element } = await dashboard(t);
  const requests = [];
  globalThis.fetch = (url, { signal }) => new Promise(resolve => requests.push({ url, signal, resolve }));
  const older = ctx.fetchDiagnostic('performance');
  ctx.cancelPageRequests();
  const statsReq = ctx.fetchDiagnostic('stats', true);
  assert.equal(requests[0].signal.aborted, true);
  assert.match(requests[1].url, /\/api\/stats\?range=24h/);
  requests[0].resolve({ ok: true, json: async () => ({ cpu_percent: 12 }) });
  requests[1].resolve({ ok: false });
  await Promise.all([older, statsReq]);
  assert.notEqual(element('performance-warning').hidden, false);
  assert.match(element('stats-warning').textContent, /暂时无法加载/);
  globalThis.fetch = async () => ({ ok: true, json: async () => ({ range: '24h', sampled_at: '2026-01-01T00:00:00Z', summary: {}, points: [] }) });
  await ctx.fetchDiagnostic('stats', true);
  const view = element('stats-data').innerHTML;
  assert.equal(element('stats-warning').hidden, true);
  globalThis.fetch = async () => ({ ok: false });
  await ctx.fetchDiagnostic('stats', true);
  assert.match(element('stats-warning').textContent, /数据已过期/);
  assert.equal(element('stats-data').innerHTML, view);
});

test('性能趋势有界，重复时间去重，断档不连线，重启清空并支持悬停气泡', async t => {
  const { ctx, element } = await dashboard(t);
  const sample = { started_at: 'first', uptime_seconds: 10, cpu_percent: 0, rss_bytes: 1048576, heap_bytes: 524288, goroutines: 7 };
  for (let i = 0; i < 160; i++) ctx.recordPerformance({ ...sample, sampled_at: new Date(i * 2000).toISOString() });
  assert.equal(ctx.performanceSamples.length, 150);
  ctx.selectTab('performance');
  ctx.cancelPageRequests();
  ctx.renderPerformance({ ...sample, sampled_at: new Date(320000).toISOString() });
  assert.equal(ctx.performanceSamples.at(-1).gap, true);
  assert.match(element('performance-data').innerHTML, /<circle /);
  ctx.recordPerformance({ ...sample, sampled_at: new Date(320000).toISOString() });
  assert.equal(ctx.performanceSamples.at(-1).gap, true);
  ctx.renderPerformance({ ...sample, started_at: "second", sampled_at: new Date(322000).toISOString(), cpu_percent: null, cpu_state: "sampling", rss_bytes: null });
  assert.equal(ctx.performanceSamples.length, 1);
  assert.match(element('performance-data').innerHTML, /采样中/);
  assert.match(element('performance-data').innerHTML, /不可用/);
  assert.doesNotMatch(element('performance-data').innerHTML, /<polyline/);

  // 服务端持续采样返回历史数组时，首次打开直接渲染折线并支持悬停展示 CPU 与常驻内存/Go 堆
  ctx.renderPerformance({
    started_at: 'third',
    sampled_at: new Date(6000).toISOString(),
    uptime_seconds: 6,
    cpu_percent: 12.5,
    cpu_state: 'available',
    rss_bytes: 2097152,
    heap_bytes: 1048576,
    goroutines: 12,
    samples: [
      { sampled_at: new Date(2000).toISOString(), cpu_percent: 5.0, rss_bytes: 1048576, heap_bytes: 524288 },
      { sampled_at: new Date(4000).toISOString(), cpu_percent: 10.0, rss_bytes: 1572864, heap_bytes: 786432 },
      { sampled_at: new Date(6000).toISOString(), cpu_percent: 12.5, rss_bytes: 2097152, heap_bytes: 1048576 }
    ]
  });
  assert.equal(ctx.performanceSamples.length, 3);
  assert.match(element('performance-data').innerHTML, /<span class="metric-num">12\.5<\/span><span class="metric-unit">%<\/span>/);
  assert.match(element('performance-data').innerHTML, /<span class="metric-num">2\.0<\/span><span class="metric-unit">MiB<\/span>/);
  assert.match(element('performance-data').innerHTML, /<polyline /);
  const latest = [...element('performance-data').innerHTML.matchAll(
    /<rect class="chart-hit" x="([\d.]+)"[^>]*width="([\d.]+)"[^>]*data-index="2"/g
  )];
  assert.equal(latest.length, 2);
  for (const [, left, width] of latest) {
    assert.ok(Number(width) >= 3);
    assert.equal(Number(left) + Number(width), 600);
  }

  ctx.showPerfTooltip({ clientX: 150, clientY: 50 }, 'cpu', 2);
  assert.equal(element('perf-tip-cpu').classList.contains('visible'), true);
  assert.match(element('perf-tip-cpu').innerHTML, /12\.5%/);
  ctx.hidePerfTooltip('cpu');
  assert.equal(element('perf-tip-cpu').classList.contains('visible'), false);

  ctx.showPerfTooltip({ clientX: 150, clientY: 50 }, 'rss', 2);
  assert.match(element('perf-tip-rss').innerHTML, /常驻内存：<b>2\.0 MiB<\/b>/);
  assert.match(element('perf-tip-rss').innerHTML, /Go 堆使用：<b>1\.0 MiB<\/b>/);
});

test('首帧在样式加载前恢复主题，存储不可用时跟随系统', () => {
  const html = fs.readFileSync(path.join(__dirname, 'static/index.html'), 'utf8');
  const head = html.slice(0, html.indexOf('<link rel="stylesheet"'));
  const script = head.match(/<script>([\s\S]*?)<\/script>/)[1];
  for (const [saved, dark, expected] of [
    ['dark', false, 'dark'], ['light', true, 'light'], ['auto', true, 'dark'],
    [null, false, 'light'], [undefined, true, 'dark'],
  ]) {
    const root = { className: 'light', dataset: {} };
    vm.runInNewContext(script, {
      document: { documentElement: root },
      matchMedia: () => ({ matches: dark }),
      localStorage: { getItem(key) {
        if (saved === undefined) throw new Error('storage disabled');
        return key === 'proxy_theme' ? saved : null;
      } },
    });
    assert.equal(root.className, expected);
    assert.equal(root.dataset.initialTheme, saved || 'auto');
  }
});

test('模块入口无内联事件，日志模块按需加载', () => {
  const html = fs.readFileSync(path.join(__dirname, 'static/index.html'), 'utf8');
  assert.match(html, /<script type="module" src="app.js">/);
  assert.doesNotMatch(html + dashboardSource() + fs.readFileSync(path.join(__dirname, 'static/logs.js'), 'utf8'), /\son\w+\s*=/i);
  const entry = fs.readFileSync(path.join(__dirname, 'static/app.js'), 'utf8');
  assert.match(entry, /import\('\.\/logs\.js'\)/);
});

test('日志 SSE 恢复时取消轮询，切页后忽略迟到事件', async t => {
  const { ctx, element } = await dashboard(t);
  const handlers = new Map();
  const sources = [];
  for (const id of ['log-search','log-level-filter','log-runtime-level','btn-reset-log-level',
    'auto-scroll-toggle','btn-pause-stream','clearLogs','exportLogs','log-terminal']) {
    element(id).addEventListener = (type, fn) => handlers.set(id, fn);
  }
  let poll;
  class Source {
    constructor() { sources.push(this); }
    close() { this.closed = true; }
  }
  const fake = {
    window: { EventSource: Source }, EventSource: Source,
    fetch(url, options) {
      if (url === '/api/logs/level') return Promise.resolve({ ok: false });
      poll = options.signal;
      return new Promise((resolve, reject) => poll.addEventListener('abort', () => reject(Error('abort'))));
    }
  };
  Object.assign(globalThis, fake);
  ctx.selectTab('logs');
  assert.equal(ctx.logView, undefined);
  await ctx.refreshPage();
  const view = ctx.logView;
  assert.ok(view);
  t.after(view.stopLogStream);
  view.openLogs(false);
  assert.equal(sources.length, 1);
  const source = sources[0];
  source.onerror();
  await new Promise(resolve => setTimeout(resolve, 2100));
  assert.equal(poll.aborted, false);
  source.onopen();
  assert.equal(poll.aborted, true);
  view.stopLogStream();
  assert.equal(source.closed, true);
  source.onopen();
  view.openLogs(false);
  assert.equal(sources.length, 2);
});

test('跨时区标签、切换时段和空趋势不沿用旧悬停', async t => {
  const { ctx, element } = await dashboard(t);
  const original = process.env.TZ;
  t.after(() => {
    if (original === undefined) delete process.env.TZ;
    else process.env.TZ = original;
  });
  const timestamp = '2026-12-31T18:02:00Z';
  for (const [zone, label] of [['UTC', '12-31 18:02'], ['Asia/Shanghai', '01-01 02:02']]) {
    process.env.TZ = zone;
    assert.equal(ctx.formatPointLabel(timestamp, 3600), label);
    assert.equal(ctx.formatPointLabel(timestamp, 300), label.slice(-5));
  }
  ctx.renderStats({ range: '24h', points: [{ timestamp, tcp: 6, udp: 0, dns_queries: 0 }] }, true);
  ctx.showStatsActivityTip({ clientX: 80, clientY: 40 }, 0);
  assert.ok(ctx.statsActHover);
  ctx.stubDiagnostic(() => {});
  ctx.setStatsRange('7d');
  ctx.renderStats({ range: '7d', points: [] }, true);
  assert.equal(ctx.statsActHover, null);
  assert.match(element('stats-data').innerHTML, /暂无走势数据/);
  assert.doesNotMatch(element('stats-data').innerHTML, /NaN|undefined|Infinity/);
});

test('日志级别切换、失败恢复与重置', async t => {
  const { ctx, element, notices } = await dashboard(t);
  const callbacks = new Map();
  const levels = [];
  const fake = {
    document: { getElementById(id) {
      const el = element(id);
      el.addEventListener = (type, fn) => callbacks.set(id, fn);
      return el;
    } },
    async fetch(url, options) {
      if (!options?.body) return { ok: false };
      const { level } = JSON.parse(options.body);
      levels.push(level);
      if (level === 'error') return { ok: false, text: async () => 'rejected' };
      const current = level === 'reset' ? 'info' : level;
      return { ok: true, json: async () => ({ current, configured: 'info', temporary: current !== 'info' }) };
    }
  };
  Object.assign(globalThis, fake);
  ctx.selectTab('logs');
  assert.equal(ctx.logView, undefined);
  await ctx.refreshPage();
  const view = ctx.logView;
  assert.ok(view);
  t.after(view.stopLogStream);
  view.stopLogStream();
  const select = element('log-runtime-level');
  const reset = element('btn-reset-log-level');
  for (const value of ['debug', 'error']) {
    select.value = value;
    await callbacks.get('log-runtime-level')({ target: select });
    assert.equal(select.value, 'debug');
    assert.equal(reset.classList.contains('hidden'), false);
  }
  assert.match(notices[0], /rejected/);
  await callbacks.get('btn-reset-log-level')();
  assert.equal(select.value, 'info');
  assert.equal(reset.classList.contains('hidden'), true);
  assert.deepEqual(levels, ['debug', 'error', 'reset']);
});
