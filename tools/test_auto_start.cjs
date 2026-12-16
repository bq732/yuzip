// 使用真实前端分片，替换 DOM 和 HTTP，核对文件管理器打开后的任务提交次数。
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

function setup() {
  const elements = {};
  const ctx = vm.createContext({
    $: id => elements[id] ||= {
      value: '', dataset: {}, addEventListener() {}, classList: { toggle() {} },
    },
    document: { querySelectorAll: () => [] },
    // 分片顶部的运行环境依赖：11-archive 用 URLSearchParams 读 debug 开关。
    URLSearchParams, location: { search: '' },
    cfg: { settings: { autoStartFromOpen: true } },
    listing: null, listSeq: 0, sessionPassword: '', sessionPasswordPath: '',
    cachedPasswordFor: () => ({ password: '', passwordEncoding: '' }),
    syncArchiveButton() {}, renderListing() {}, toast() {},
    showAlert: assert.fail, asks: [], jobs: [], probe: {}, result: {},
  });
  ctx.askPassword = (message, ok, mode, cancel) => ctx.asks.push({ ok, cancel });
  ctx.setSessionPassword = pwd => { ctx.sessionPassword = pwd; };
  ctx.clearSessionPassword = () => { ctx.sessionPassword = ''; };
  ctx.startJob = async (url, payload) => ctx.jobs.push(payload);
  ctx.api = async url => {
    if (url === '/api/probe') return ctx.probe;
    assert.equal(url, '/api/list');
    if (ctx.result.needPassword) throw ctx.result;
    return { entries: [{ Path: 'hello' }], ...ctx.result };
  };
  for (const mod of ['06-features', '07-listing', '11-archive']) {
    const file = path.join(__dirname, '../src/app_modules', mod + '.js');
    vm.runInContext(fs.readFileSync(file, 'utf8'), ctx, { filename: file });
  }
  ctx.$('open-path').value = '/vol1/test.7z';
  ctx.setAutoStartPending(ctx.$('open-path').value);
  return ctx;
}

test('后缀兜底只预览，重新列出仍不自动启动，手动解压可用', async () => {
  const app = setup();
  app.result = app.probe = { fromSuffix: true };
  await app.doList();
  app.result = {};
  await app.doList();
  assert.equal(app.jobs.length, 0);
  await app.$('btn-extract').onclick();
  assert.equal(app.jobs.length, 1);
});

test('确认格式时只自动启动一次，提交前再次探测到兜底则停止', async () => {
  const app = setup();
  await app.doList();
  await app.doList();
  assert.equal(app.jobs.length, 1);
  const changed = setup();
  changed.probe.fromSuffix = true;
  await changed.doList();
  assert.equal(changed.jobs.length, 0);
});

test('密码弹窗后仍遵守兜底规则，自动命中时清除先前的错误输入', async () => {
  const app = setup();
  app.result = { needPassword: true };
  await app.doList();
  assert.equal(app.asks.length, 1);
  app.result = { fromSuffix: true, autoPassword: { used: true, source: '密码库' } };
  app.asks[0].ok('bad');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(app.sessionPassword, '');
  assert.equal(app.jobs.length, 0);
});

test('旧轮询响应不会移除刚提交任务的密码重试参数', async () => {
  const app = setup();
  const file = path.join(__dirname, '../src/app_modules/10-tasks.js');
  vm.runInContext(fs.readFileSync(file, 'utf8'), app, { filename: file });
  app.jobParams = new Map([['old', {}]]);
  app.$('task-list').children = [];
  app.setStatus = assert.fail;
  let finish;
  app.api = () => new Promise(resolve => { finish = resolve; });
  const refresh = app.refreshTasks();
  app.jobParams.set('new', { payload: { path: '/vol1/test.exe' } });
  finish({ jobs: [] });
  await refresh;
  assert.deepEqual([...app.jobParams.keys()], ['new']);
});

test('勾选目录后取消内层包，只提交剩余文件，重新勾选后恢复目录状态', async () => {
  const app = setup();
  const file = path.join(__dirname, '../src/app_modules/08-tree.js');
  vm.runInContext(fs.readFileSync(file, 'utf8'), app, { filename: file });
  app.$('filelist').querySelectorAll = () => [];
  app.listing = { path: app.$('open-path').value, selected: [],
    entries: [{ Path: 'dir/sub/a.zip' }, { Path: 'dir/sub/b.7z' }, { Path: 'other.txt' }] };
  vm.runInContext(`
    treeRoot = buildEntryTree(listing.entries);
    const dir = treeRoot.children.get('dir');
    const child = dir.children.get('sub').children.get('b.7z');
    setNodeChecked(dir, true);
    setNodeChecked(child, false);
  `, app);
  await app.$('btn-extract').onclick();
  assert.deepEqual([...app.jobs[0].members], ['dir/sub/a.zip']);
  assert.equal(vm.runInContext("treeStates.get('dir')", app), 'partial');
  vm.runInContext('setNodeChecked(child, true)', app);
  assert.equal(vm.runInContext("treeStates.get('dir')", app), 'checked');
  app.$('sel-all').checked = true;
  app.$('sel-all').onchange();
  vm.runInContext('setNodeChecked(child, false)', app);
  assert.deepEqual([...app.listing.selected].sort(), ['dir/sub/a.zip', 'other.txt']);
});
