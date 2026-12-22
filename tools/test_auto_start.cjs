// 使用真实前端分片，替换 DOM 和 HTTP，核对文件管理器打开后的任务提交次数。
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

function setup() {
  const elements = {};
  const ctx = vm.createContext({
    URLSearchParams, location: { search: '' },
    $: id => elements[id] ||= { value: '', dataset: {}, classList: { toggle() {} },
      querySelectorAll: () => [], addEventListener() {}, setAttribute() {} },
    document: { querySelectorAll: () => [], addEventListener() {}, hidden: false },
    cfg: { settings: { autoStartFromOpen: true } },
    listing: null, sessionPassword: '', sessionPasswordPath: '',
    treeRoot: null, treeNodes: new Map(), totalExtractSize: () => 0,
    sourceStats: {}, extractStatKey: '',
    listGuard: (() => { let s = 0; return { next: () => ++s, isCurrent: x => x === s, invalidate: () => { s++; } }; })(),
    normalizePathList: v => String(v || '').split(',').map(s => s.trim()).filter(Boolean),
    mergePaths: (a, b) => [...new Set([...a, ...b])],
    cachedPasswordFor: () => ({ password: '', passwordEncoding: '' }),
    syncArchiveButton() {}, renderListing() {}, toast() {},
    showAlert: assert.fail, asks: [], jobs: [], probe: {}, result: {},
    activeTab: 'extract', tab: null, jobParams: new Map(),
    showTab(name) { ctx.tab = name; ctx.activeTab = name; },
  });
  ctx.askPassword = (message, ok, mode, cancel) => ctx.asks.push({ ok, cancel });
  ctx.setSessionPassword = pwd => { ctx.sessionPassword = pwd; };
  ctx.clearSessionPassword = () => { ctx.sessionPassword = ''; };
  ctx.startJob = async (url, payload, title, onSubmitted) => {
    ctx.jobs.push(payload);
    if (onSubmitted) onSubmitted();
    return 'job-' + ctx.jobs.length;
  };
  ctx.api = async url => {
    if (url === '/api/probe') return ctx.probe;
    assert.equal(url, '/api/list');
    if (ctx.result.needPassword) throw ctx.result;
    return { entries: [{ Path: 'hello' }], ...ctx.result };
  };
  for (const mod of ['06b-features', '07-listing', '11-archive']) {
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
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(app.jobs.length, 1);
  assert.equal(app.tab, 'tasks');
  const changed = setup();
  changed.probe.fromSuffix = true;
  await changed.doList();
  assert.equal(changed.jobs.length, 0);
  assert.equal(changed.tab, null);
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

function setupTasks() {
  const app = setup();
  app.activeTab = 'tasks';
  for (const mod of ['10-downloads', '10-tasks']) {
    const file = path.join(__dirname, '../src/app_modules', mod + '.js');
    vm.runInContext(fs.readFileSync(file, 'utf8'), app, { filename: file });
  }
  return app;
}

test('旧轮询响应不会移除刚提交任务的密码重试参数', async () => {
  const app = setupTasks();
  app.jobParams = new Map([['old', {}]]);
  app.$('task-list').children = [];
  app.setStatus = () => {};
  let finish;
  app.api = () => new Promise(resolve => { finish = resolve; });
  const refresh = app.refreshTasks();
  app.jobParams.set('new', { payload: { path: '/vol1/test.exe' } });
  finish({ jobs: [] });
  await refresh;
  assert.deepEqual([...app.jobParams.keys()], ['new']);
});

test('首刷的待密码任务也弹框，不按历史任务跳过', async () => {
  const app = setupTasks();
  vm.runInContext('var SEEN_JOBS_MAX = 500;', app);   // 09-sources.js 中定义，这里只需常量值
  app.setStatus = () => {};
  app.drawTaskList = () => {};
  app.passwordModeForEndpoint = () => 'extract';   // 04-password.js 中定义，此处只需返回 extract 模式
  app.jobParams = new Map();   // 首刷没有本会话的 jobParams
  const prompts = [];
  app.askPassword = (message, ok, mode, cancel) => prompts.push({ message, ok, mode, cancel });
  app.api = async () => ({ jobs: [
    { id: 'pw-first', done: true, needPassword: true, ok: false, kind: 'extract' }
  ] });
  const jobs = await app.refreshTasks();
  assert.equal(jobs.length, 1);
  assert.equal(prompts.length, 1);
  assert.match(prompts[0].message, /重新输入该任务的密码/);
  assert.equal(prompts[0].mode, 'extract');
  assert.equal(vm.runInContext('seenJobs.has("pw-first")', app), true);
  assert.equal(vm.runInContext('firstTaskSync', app), false);
});

test('待确认任务继续后生成的新任务仍会在首刷弹密码框', async () => {
  const app = setupTasks();
  vm.runInContext('var SEEN_JOBS_MAX = 500;', app);
  app.setStatus = () => {};
  app.drawTaskList = () => {};
  app.passwordModeForEndpoint = () => 'extract';
  app.startMonitor = () => {};
  app.jobParams = new Map();
  const prompts = [];
  app.askPassword = (message, ok, mode, cancel) => prompts.push({ message, ok, mode, cancel });
  app.api = async url => {
    if (url === '/api/resolve-confirm') return { id: 'continued-1' };
    return { jobs: [{ id: 'continued-1', done: true, needPassword: true, ok: false, kind: 'extract' }] };
  };
  await app.resolveSizeConfirm('confirm-1', 'continued');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(prompts.length, 1);
  assert.match(prompts[0].message, /重新输入该任务的密码/);
});

test('勾选目录后取消内层包，只提交剩余文件，重新勾选后恢复目录状态', async () => {
  const app = setup();
  const file = path.join(__dirname, '../src/app_modules/08-tree.js');
  vm.runInContext(fs.readFileSync(file, 'utf8'), app, { filename: file });
  app.$('filelist').querySelectorAll = () => [];
  app.listing = { path: app.$('open-path').value, selected: [],
    entries: [{ Path: 'dir/sub/a.zip' }, { Path: 'dir/sub/b.7z' }, { Path: 'other.txt' },
      { Path: 'empty', Folder: true }] };
  app.document.createElement = () => ({ dataset: {}, style: {}, appendChild() {}, setAttribute() {} });
  vm.runInContext(`
    treeRoot = buildEntryTree(listing.entries);
    const dir = treeRoot.children.get('dir');
    const child = dir.children.get('sub').children.get('b.7z');
  `, app);
  assert.equal(vm.runInContext("makeTreeRow(dir, 0)._sel.disabled", app), false);
  assert.equal(vm.runInContext("makeTreeRow(treeRoot.children.get('empty'), 0)._sel.disabled", app), true);
  vm.runInContext(`
    setNodeChecked(dir, true);
    setNodeChecked(child, false);
  `, app);
  await app.$('btn-extract').onclick();
  assert.deepEqual([...app.jobs[0].members], ['dir/sub/a.zip']);
  assert.equal(vm.runInContext("nodeState(treeRoot.children.get('dir'))", app), 'partial');
  vm.runInContext('setNodeChecked(child, true)', app);
  assert.equal(vm.runInContext("nodeState(treeRoot.children.get('dir'))", app), 'checked');
  app.$('sel-all').checked = true;
  app.$('sel-all').onchange();
  vm.runInContext('setNodeChecked(child, false)', app);
  assert.deepEqual([...app.listing.selected].sort(), ['dir/sub/a.zip', 'other.txt']);
});

test('全选使用标志位提交全部内容，首次取消时才展开成员集合', async () => {
  const app = setup();
  const file = path.join(__dirname, '../src/app_modules/08-tree.js');
  vm.runInContext(fs.readFileSync(file, 'utf8'), app, { filename: file });
  app.$('filelist').querySelectorAll = () => [];
  app.listing = { path: app.$('open-path').value, selected: [],
    entries: [{ Path: 'a/one.txt' }, { Path: 'a/two.txt' }, { Path: 'b.txt' }] };
  vm.runInContext(`
    treeRoot = buildEntryTree(listing.entries);
    $('sel-all').checked = true;
    $('sel-all').onchange();
  `, app);
  assert.equal(app.listing.selectAll, true);
  assert.equal(app.listing.selected.size, 0);
  assert.equal(vm.runInContext("nodeState(treeRoot.children.get('a'))", app), 'checked');
  await app.$('btn-extract').onclick();
  assert.equal(app.jobs[0].members, null);
  vm.runInContext(`
    const a = treeRoot.children.get('a');
    setNodeChecked(a.children.get('one.txt'), false);
  `, app);
  assert.equal(app.listing.selectAll, false);
  assert.deepEqual([...app.listing.selected].sort(), ['a/two.txt', 'b.txt']);
  assert.equal(vm.runInContext("nodeState(treeRoot.children.get('a'))", app), 'partial');
});

test('文件管理器选入的单包在输入框留空时仍可验密、自动解压或手动解压', async () => {
  const app = setup();
  const path = '/vol1/旅行,资料.exe';
  app.$('open-path').value = '';
  app.addExtractPicked([path]);
  app.setAutoStartPending(path);
  app.syncExtractMode();
  assert.equal(app.$('btn-extract').disabled, true);
  app.result = { needPassword: true };
  await app.doList();
  app.result = {};
  app.asks[0].ok('correct');
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(app.jobs.map(job => job.path), [path]);
  assert.equal(app.$('btn-extract').disabled, false);
  await app.$('btn-extract').onclick();
  assert.equal(app.jobs.length, 2);
});

test('单包预览后可手动解压，探测期间增加第二个包不自动提交任何任务', async () => {
  const app = setup();
  app.result = { fromSuffix: true };
  app.renderListing = () => app.syncExtractMode();
  app.syncExtractMode();
  await app.doList();
  assert.equal(app.$('btn-extract').disabled, false);
  assert.equal(app.jobs.length, 0);
  app.listing.fromSuffix = false;
  const pending = app.startExtractNow(true);
  app.addExtractPicked(['/vol1/another.zip']);
  await pending;
  assert.equal(app.jobs.length, 0);
  assert.equal(app.$('btn-extract').textContent, '批量解压(2 个包)');
  assert.equal(app.$('btn-extract').disabled, false);

  // 用户主动点击才进入上游的批量预检和提交逻辑。
  const calls = [];
  app.api = async (url, method, data) => {
    calls.push({ url, data });
    return url === '/api/batch-extract' ? { ids: ['batch-1', 'batch-2'], count: 2 } : {};
  };
  app.startMonitor = () => {};
  app.$('policy').value = 'overwrite';
  await app.$('btn-extract').onclick();
  assert.deepEqual(calls.map(c => c.url), ['/api/batch-precheck', '/api/batch-extract']);
  assert.deepEqual([...calls[1].data.paths], ['/vol1/test.7z', '/vol1/another.zip']);
  assert.equal(calls[1].data.overwrite, true);
  assert.equal(calls[1].data.autoRename, false);
  assert.equal(app.tab, 'tasks');
});

test('批次复用启用后由后台逐包验密，默认仍在预检时询问', async () => {
  for (const share of [false, true]) {
    const ctx = setup();
    ctx.cfg.settings = { autoPassword: true, batchPassword: share };
    ctx.extractSelection = () => ['/one.zip', '/two.zip'];
    ctx.syncExtractMode = ctx.startMonitor = () => {};
    const sent = [];
    ctx.api = async (url, data, payload) => {
      if (url === '/api/batch-precheck') return { needPassword: true };
      assert.equal(url, '/api/batch-extract');
      sent.push(payload);
      return { ids: [] };
    };
    const pending = ctx.onBatchExtract();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(ctx.asks.length, share ? 0 : 1);
    if (!share) ctx.asks[0].ok('legacy', '');
    await pending;
    assert.equal(sent.length, 1);
    assert.equal(sent[0].password, share ? '' : 'legacy');
  }
});

test('任务列表区分等待密码、部分完成和完成', () => {
  const ctx = setupTasks();
  assert.equal(ctx.jobStatus({ passwordPrompt: {} }).text, '等待密码');
  assert.equal(ctx.jobStatus({ done: true, ok: true, result: { nestedPartial: true } }).text, '部分完成');
  assert.equal(ctx.jobStatus({ done: true, ok: true }).text, '完成');
});

test('主题跟随飞牛，手动固定时忽略宿主变化', async () => {
  const ctx = setup();
  let change;
  ctx.app = {
    isWeb: true, isStandaloneWeb: false, ready: async () => {},
    getPlatformConfig: async () => ({ theme: 'dark' }),
    $on: (event, fn) => { assert.equal(event, 'os/theme'); change = fn; }
  };
  Object.assign(ctx, {setTimeout, clearTimeout});
  ctx.window = ctx.document;
  ctx.document.addEventListener = () => {};
  ctx.document.documentElement = { dataset: {} };
  ctx.$('theme-toggle').setAttribute = () => {};
  const file = path.join(__dirname, '../src/app_modules/02-theme.js');
  vm.runInContext(fs.readFileSync(file, 'utf8'), ctx);
  await new Promise(resolve => setImmediate(resolve));
  const state = ctx.document.documentElement.dataset;
  assert.equal(state.theme, 'dark');
  change('light'); assert.equal(state.theme, 'light');
  ctx.$('theme-toggle').onclick(); change('light'); assert.equal(state.theme, 'dark');
  ctx.$('theme-toggle').onclick(); change('dark'); assert.equal(state.theme, 'light');
  ctx.$('theme-toggle').onclick(); assert.equal(state.theme, 'dark');
});

test('飞牛取消选择不补弹，接口失败仍可使用内置浏览器', async () => {
  const ctx = setup();
  ctx.grantBusy = false;
  ctx.app = { pickFile: async () => [] };
  const file = path.join(__dirname, '../src/app_modules/12-browser.js');
  vm.runInContext(fs.readFileSync(file, 'utf8'), ctx);
  let fallback = 0;
  ctx.openBrowser = () => { fallback++; };
  for (const cancel of [undefined, [], null, {code:-1}, 'cancel', {name:'AbortError'}, new Error('用户取消')]) {
    ctx.app.pickFile = async () => { if (Array.isArray(cancel)) return cancel; throw cancel; };
    await ctx.$('btn-pick').onclick();
  }
  assert.equal(fallback, 0);
  ctx.app.pickFile = async () => { throw new Error('unsupported'); };
  await ctx.$('btn-pick').onclick();
  assert.equal(fallback, 1);
});
