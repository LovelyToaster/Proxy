const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function dashboard() {
  const warning = { hidden: true };
  const notices = [];
  const ctx = vm.createContext({
    AbortController, setTimeout, clearTimeout,
    window: { matchMedia: () => ({ addEventListener() {} }) },
    document: {
      addEventListener() {},
      getElementById: id => id === 'overview-warning' ? warning : null
    },
    alert: message => notices.push(message)
  });
  vm.runInContext(fs.readFileSync(path.join(__dirname, 'static/app.js'), 'utf8'), ctx);
  const renders = [];
  ctx.renderOverview = value => renders.push(value);
  return { ctx, warning, notices, renders };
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
