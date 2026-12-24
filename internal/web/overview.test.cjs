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
    if (!elements.has(id)) elements.set(id, {
      hidden: true,
      classList: { toggle() {}, add() {}, remove() {}, contains() { return false; } },
      setAttribute() {}, removeAttribute() {},
      querySelector() { return null; },
      getContext() { return { scale() {}, clearRect() {}, beginPath() {}, arc() {}, stroke() {} }; }
    });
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
  vm.runInContext(fs.readFileSync(path.join(__dirname, 'static/app.js'), 'utf8'), ctx);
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

test('总览是默认页，异常仅通过同级导航进入', () => {
  const { ctx } = dashboard();
  for (const [hash, view] of [['', 'overview'], ['#invalid', 'overview'], ['#toString', 'overview'],
    ['#performance', 'performance'], ['#errors', 'errors'], ['#logs', 'logs']]) {
    assert.equal(ctx.tabFromHash(hash), view);
  }
  const html = fs.readFileSync(path.join(__dirname, 'static/index.html'), 'utf8');
  assert.match(html, /nav-overview[\s\S]*nav-performance[\s\S]*nav-errors[\s\S]*nav-logs/);
  assert.match(html, /metric-udp-drops/);
  assert.doesNotMatch(html, /查看异常|udp-budget/);
});

test('总览卡片展示 TCP 活跃与上限、总失败及 UDP 总丢包', () => {
  const { ctx, element } = dashboard(false);
  vm.runInContext(`
    renderOverview({
      driver: 'WinDivert',
      scope: '全局透明接管',
      active_tcp: 46,
      max_tcp: 1024,
      tcp_errors: { limit_rejected: 2, routing_failed: 1, prepare_failed: 0, dial_failed: 3, relay_failed: 4 },
      udp_stats: { active: 91, dropped: 5, kernel_dropped: 2, capture_dropped: 1 },
      dns_stats: { cached: 10, max_entries: 4096, hit_rate: '50%', queries: 0 }
    }, true);
  `, ctx);
  assert.equal(element('metric-tcp').innerText, '46 个活跃 / 上限 1024');
  assert.equal(element('metric-tcp-sub').innerText, '总失败 10 次');
  assert.equal(element('metric-udp-sessions').innerText, '91 会话');
  assert.equal(element('metric-udp-drops').innerText, '总丢包 8');
});

test('异常页区分零值、未启用和缺失，使用实际队列预算', () => {
  const { ctx, element } = dashboard();
  const udp = { pending_limit: 8388608, pending_bytes: 0, dropped: 0, drops: { budget: 0 }, kernel_dropped: null };
  ctx.renderErrors({ tcp: { limit_rejected: 0 }, udp, dns_enabled: false });
  const view = element('errors-data');
  assert.match(view.innerHTML, /发送队列 0 \/ 8192 KiB<\/p><progress[^>]+><\/progress><dl><div><dt>队列超预算丢包<\/dt><dd>0 个包<\/dd>/);
  assert.match(view.innerHTML, /内核丢包<\/dt><dd>不可用/);
  assert.match(view.innerHTML, /查询失败<\/dt><dd>未启用/);
  ctx.renderErrors({ udp: { ...udp, pending_limit: 3072, pending_bytes: 1024 }, dns_enabled: true, dns_failures: 0 });
  assert.match(view.innerHTML, /发送队列 1 \/ 3 KiB/);
  assert.match(view.innerHTML, /查询失败<\/dt><dd>0 次查询/);
});

test('切页和手动刷新忽略迟到响应，首次失败与过期分别提示', async () => {
  const { ctx, element } = dashboard();
  const requests = [];
  ctx.fetch = (url, { signal }) => new Promise(resolve => requests.push({ url, signal, resolve }));
  const older = ctx.fetchDiagnostic('performance');
  ctx.cancelPageRequests();
  const errors = ctx.fetchDiagnostic('errors', true);
  assert.equal(requests[0].signal.aborted, true);
  requests[0].resolve({ ok: true, json: async () => ({ cpu_percent: 12 }) });
  requests[1].resolve({ ok: false });
  await Promise.all([older, errors]);
  assert.notEqual(element('performance-warning').hidden, false);
  assert.match(element('errors-warning').textContent, /暂时无法加载/);
  ctx.fetch = async () => ({ ok: true, json: async () => ({ sampled_at: '2026-01-01T00:00:00Z' }) });
  await ctx.fetchDiagnostic('errors', true);
  const view = element('errors-data').innerHTML;
  assert.equal(element('errors-warning').hidden, true);
  ctx.fetch = async () => ({ ok: false });
  await ctx.fetchDiagnostic('errors', true);
  assert.match(element('errors-warning').textContent, /数据已过期/);
  assert.equal(element('errors-data').innerHTML, view);
});

test('性能趋势有界，重复时间去重，断档不连线，重启清空', () => {
  const { ctx, element } = dashboard();
  ctx.sample = { started_at: 'first', uptime_seconds: 10, cpu_percent: 0, rss_bytes: 1024, heap_bytes: 0, goroutines: 7 };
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

  // 服务端持续采样返回历史数组时，首次打开直接渲染折线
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
        { sampled_at: new Date(2000).toISOString(), cpu_percent: 5.0, rss_bytes: 1048576 },
        { sampled_at: new Date(4000).toISOString(), cpu_percent: 10.0, rss_bytes: 1572864 },
        { sampled_at: new Date(6000).toISOString(), cpu_percent: 12.5, rss_bytes: 2097152 }
      ]
    });
  `, ctx);
  assert.equal(vm.runInContext('performanceSamples.length', ctx), 3);
  assert.match(element('performance-data').innerHTML, /<polyline /);
});
