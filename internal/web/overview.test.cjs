const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function dashboard(stubOverview = true) {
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
  const ctx = vm.createContext({
    AbortController, setTimeout, clearTimeout,
    window: { matchMedia: () => ({ addEventListener() {} }), devicePixelRatio: 1 },
    document: {
      documentElement: { classList: { contains() { return false; } } },
      addEventListener() {},
      getElementById: element
    },
    alert: message => notices.push(message)
  });
  const dir = path.join(__dirname, 'src/js');
  const parts = [path.join(__dirname, 'static/app.js'),
    ...fs.readdirSync(dir).filter(n => n.endsWith('.js')).sort().map(n => path.join(dir, n))];
  vm.runInContext(parts.map(p => fs.readFileSync(p, 'utf8')).join('\n'), ctx);
  const renders = [];
  if (stubOverview) ctx.renderOverview = value => renders.push(value);
  return { ctx, warning, notices, renders, element };
}

test('首次超时、恢复、再次离线及恢复', async () => {
  const { ctx, warning } = dashboard();
  ctx.fetch = () => Promise.reject(new DOMException('timeout', 'AbortError'));
  await ctx.fetchOverviewData();
  assert.equal(warning.hidden, false);
  ctx.fetch = async () => ({ ok: true, json: async () => ({}) });
  await ctx.fetchOverviewData();
  assert.equal(warning.hidden, true);
  const online = ctx.fetch;
  ctx.fetch = async () => { throw Error('offline'); };
  await ctx.fetchOverviewData();
  assert.match(warning.textContent, /上次更新/);
  assert.equal(warning.hidden, false);
  ctx.fetch = online;
  await ctx.fetchOverviewData();
  assert.equal(warning.hidden, true);
});

test('强制刷新后忽略迟到的旧结果，并阻止重叠轮询', async () => {
  const { ctx, renders } = dashboard();
  const requests = [];
  ctx.fetch = (url, { signal }) => new Promise(resolve => requests.push({ signal, resolve }));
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

test('重载防重复提交并展示服务返回的重启提示', async () => {
  const { ctx, notices } = dashboard();
  let count = 0;
  ctx.fetch = async () => {
    count++;
    return { ok: false, text: async () => 'web.listen 请执行 proxy restart' };
  };
  await Promise.all([ctx.reloadConfig(), ctx.reloadConfig()]);
  assert.equal(count, 1);
  assert.deepEqual(notices, ['web.listen 请执行 proxy restart']);
});

test('总览是默认页，异常锚点兼容跳转到统计页', () => {
  const { ctx } = dashboard();
  for (const [hash, view] of [['', 'overview'], ['#invalid', 'overview'], ['#toString', 'overview'],
    ['#stats', 'stats'], ['#errors', 'stats'], ['#performance', 'performance'], ['#logs', 'logs']]) {
    assert.equal(ctx.tabFromHash(hash), view);
  }
  const html = fs.readFileSync(path.join(__dirname, 'static/index.html'), 'utf8');
  assert.match(html, /nav-overview[\s\S]*nav-stats[\s\S]*nav-performance[\s\S]*nav-logs/);
  assert.match(html, /metric-udp-drops/);
  assert.doesNotMatch(html, /nav-errors|查看异常|udp-budget/);
});

test('总览卡片展示 TCP 活跃与上限、总失败及 UDP 总丢包', () => {
  const { ctx, element } = dashboard(false);
  vm.runInContext(`
    renderOverview({
      stats_range: 'session',
      driver: 'WinDivert',
      scope: '全局透明接管',
      active_tcp: 46,
      max_tcp: 1024,
      tcp_errors: { limit_rejected: 2, routing_failed: 1, prepare_failed: 0, dial_failed: 3, relay_failed: 4 },
      udp_stats: { active: 91, dropped: 5, kernel_dropped: 2, capture_dropped: 1 },
      dns_stats: { cached: 10, max_entries: 4096, hit_rate: '50%', queries: 0 }
    }, true);
  `, ctx);
  assert.match(element('overview-range').textContent, /本次运行/);
  assert.equal(element('metric-tcp').innerText, '46 个活跃 / 上限 1024');
  assert.equal(element('metric-tcp-sub').innerText, '总失败 10 次');
  assert.equal(element('metric-udp-sessions').innerText, '91 会话');
  assert.equal(element('metric-udp-drops').innerText, '总丢包 8');
});

test('统计页区分零值、未启用和缺失，使用实际队列预算并支持悬停气泡', () => {
  const { ctx, element } = dashboard();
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

test('切页、时段切换和手动刷新忽略迟到响应，首次失败与过期分别提示', async () => {
  const { ctx, element } = dashboard();
  const requests = [];
  ctx.fetch = (url, { signal }) => new Promise(resolve => requests.push({ url, signal, resolve }));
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
  ctx.fetch = async () => ({ ok: true, json: async () => ({ range: '24h', sampled_at: '2026-01-01T00:00:00Z', summary: {}, points: [] }) });
  await ctx.fetchDiagnostic('stats', true);
  const view = element('stats-data').innerHTML;
  assert.equal(element('stats-warning').hidden, true);
  ctx.fetch = async () => ({ ok: false });
  await ctx.fetchDiagnostic('stats', true);
  assert.match(element('stats-warning').textContent, /数据已过期/);
  assert.equal(element('stats-data').innerHTML, view);
});

test('性能趋势有界，重复时间去重，断档不连线，重启清空并支持悬停气泡', () => {
  const { ctx, element } = dashboard();
  ctx.sample = { started_at: 'first', uptime_seconds: 10, cpu_percent: 0, rss_bytes: 1048576, heap_bytes: 524288, goroutines: 7 };
  vm.runInContext('for (let i = 0; i < 160; i++) recordPerformance({ ...sample, sampled_at: new Date(i * 2000).toISOString() })', ctx);
  assert.equal(vm.runInContext('performanceSamples.length', ctx), 150);
  vm.runInContext('currentTab = "performance"; cancelPageRequests();', ctx);
  vm.runInContext('renderPerformance({ ...sample, sampled_at: new Date(320000).toISOString() })', ctx);
  assert.equal(vm.runInContext('performanceSamples.at(-1).gap', ctx), true);
  assert.match(element('performance-data').innerHTML, /<circle /);
  vm.runInContext('recordPerformance({ ...sample, sampled_at: new Date(320000).toISOString() })', ctx);
  assert.equal(vm.runInContext('performanceSamples.at(-1).gap', ctx), true);
  vm.runInContext('renderPerformance({ ...sample, started_at: "second", sampled_at: new Date(322000).toISOString(), cpu_percent: null, cpu_state: "sampling", rss_bytes: null })', ctx);
  assert.equal(vm.runInContext('performanceSamples.length', ctx), 1);
  assert.match(element('performance-data').innerHTML, /采样中/);
  assert.match(element('performance-data').innerHTML, /不可用/);
  assert.doesNotMatch(element('performance-data').innerHTML, /<polyline/);

  // 服务端持续采样返回历史数组时，首次打开直接渲染折线并支持悬停展示 CPU 与常驻内存/Go 堆
  vm.runInContext(`
    renderPerformance({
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
  `, ctx);
  assert.equal(vm.runInContext('performanceSamples.length', ctx), 3);
  assert.match(element('performance-data').innerHTML, /<polyline /);

  ctx.showPerfTooltip({ clientX: 150, clientY: 50 }, 'cpu', 2);
  assert.equal(element('perf-tip-cpu').classList.contains('visible'), true);
  assert.match(element('perf-tip-cpu').innerHTML, /12\.5%/);
  ctx.hidePerfTooltip('cpu');
  assert.equal(element('perf-tip-cpu').classList.contains('visible'), false);

  ctx.showPerfTooltip({ clientX: 150, clientY: 50 }, 'rss', 2);
  assert.match(element('perf-tip-rss').innerHTML, /常驻内存：<b>2\.0 MiB<\/b>/);
  assert.match(element('perf-tip-rss').innerHTML, /Go 堆使用：<b>1\.0 MiB<\/b>/);
});

test('模块入口无内联事件，日志模块按需加载', () => {
  const html = fs.readFileSync(path.join(__dirname, 'static/index.html'), 'utf8');
  assert.match(html, /<script type="module" src="app.js">/);
  assert.doesNotMatch(html, /\son(?:click|input|change)=/);
  const entry = fs.readFileSync(path.join(__dirname, 'static/app.js'), 'utf8');
  assert.match(entry, /import\('\.\/logs\.js'\)/);
});

test('日志 SSE 恢复时取消轮询，切页后忽略迟到事件', async t => {
  const { ctx, element } = dashboard();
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
    document: ctx.document, window: { EventSource: Source }, EventSource: Source,
    fetch(url, options) {
      if (url === '/api/logs/level') return Promise.resolve({ ok: false });
      poll = options.signal;
      return new Promise((resolve, reject) => poll.addEventListener('abort', () => reject(Error('abort'))));
    }
  };
  for (const [key, value] of Object.entries(fake)) {
    const original = Object.getOwnPropertyDescriptor(globalThis, key);
    t.after(() => {
      if (original) Object.defineProperty(globalThis, key, original);
      else delete globalThis[key];
    });
    globalThis[key] = value;
  }
  const code = fs.readFileSync(path.join(__dirname, 'static/logs.js'), 'utf8');
  const view = await import('data:text/javascript;base64,' + Buffer.from(code).toString('base64'));
  t.after(view.stopLogStream);
  view.openLogs(false);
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
