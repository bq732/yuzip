// 使用真实 HTTP 缓存。Playwright 的 page.route 会禁用缓存，无法复现升级前已缓存入口的情况。
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const {chromium, webkit} = require('playwright');

const prefix = '/app/com-yu-yuzip/';
const path = '/vol1/1000/中文 + & # %25.7z';
const launch = prefix + '?path=' + encodeURIComponent(path) + '&from=desktop#open';
const read = f => fs.readFileSync('src/' + f, 'utf8');
const template = read('index.html');
const assets = {
  'app.js': read('app.js'), 'style.css': read('style.css'),
  'vendor/trimjs.js': 'export class TrimApp {getPlatformConfig(){return {theme:"dark"}} $on(){}}'
};
let version = 'a'.repeat(64), gate, permissionGate, failed = false, suffix = false;
const settings = {autoStartFromOpen:false,deleteOriginal:true,defaultPolicy:'overwrite'};
const hits = [], jobs = [], errors = [];
const count = name => hits.filter(x => x === name).length;
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/desktop') return res.end('<!doctype html><body></body>');
  if (!url.pathname.startsWith(prefix)) return res.writeHead(404).end();
  const name = url.pathname.slice(prefix.length);
  hits.push(name);
  if (!name) {
    const html = template.replace('data-ui-version=""', 'data-ui-version="' + version + '"')
      .replaceAll('"app.js"', '"app.js?v=' + version + '"');
    return res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'private, max-age=86400'}).end(html);
  }
  if (Object.hasOwn(assets, name)) {
    return res.writeHead(200,{'Content-Type':name.endsWith('js')?'text/javascript':'text/css',
      'Cache-Control':'private, max-age=31536000, immutable'}).end(assets[name]);
  }
  res.setHeader('Cache-Control','no-store');
  res.setHeader('Content-Type','application/json');
  const data = {ok:true};
  if (name === 'api/config') {
    if (gate) await gate;
    if (failed) return res.writeHead(401).end(JSON.stringify({ok:false,error:'请重新登录'}));
    Object.assign(data,{uiVersion:version,canRequestAccess:true,settings,
      codepages:[{label:'自动',value:''}],formats:['7z','zip'],extractOnly:[],deferBrowseRoots:true});
  }
  if (name === 'api/authorizations') {
    if (permissionGate) await permissionGate;
    Object.assign(data,{available:true,items:[{path:'/vol1/1000',personal:true}]});
  }
  if (name === 'api/jobs') data.jobs = [{id:'busy',kind:'extract',state:'running',done:false}];
  if (name === 'api/list') Object.assign(data,{fromSuffix:suffix,count:1,entries:[{Path:'a.txt',Size:1}]});
  if (name === 'api/extract') {
    let body = '';
    for await (const part of req) body += part;
    jobs.push(JSON.parse(body));
    data.id = 'new';
  }
  res.end(JSON.stringify(data));
});

(async () => {
  await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
  const browser = process.env.YUZIP_WEBKIT ? await webkit.launch() :
    await chromium.launch({channel:process.env.YUZIP_CHANNEL || undefined});
  try {
    const page = await browser.newPage();
    page.on('pageerror', e => errors.push(e.message));
    page.setDefaultTimeout(7000);
    await page.goto('http://127.0.0.1:' + server.address().port + '/desktop');
    async function open() {
      await page.evaluate(src => {
        const frame = document.createElement('iframe');
        frame.name = 'app';
        frame.width = 900;
        frame.height = 650;
        frame.src = src;
        document.body.replaceChildren(frame);
      }, launch);
      return page.frameLocator('iframe');
    }
    const visible = (frame, selector) => frame.locator(selector).waitFor({state:'visible'});
    const wait = async check => {
      const end = Date.now() + 7000;
      while (!check() && Date.now() < end) await new Promise(resolve => setTimeout(resolve,20));
      assert(check(), String(check) + ' ' + JSON.stringify([hits,errors]));
    };
    const first = await open();
    await visible(first,'#list-card');
    assert.equal(jobs.length,0);
    assert.equal(count(''),1);
    assert.equal(count('api/config'),1);
    // 再次启动时，不等配置先绘制。模拟更新后旧文档发现新版本，只有新版允许打开文件。
    version = 'b'.repeat(64);
    settings.autoStartFromOpen = true;
    settings.deleteOriginal = false;
    settings.defaultPolicy = 'rename';
    let resume, grant;
    gate = new Promise(resolve => { resume = resolve; });
    permissionGate = new Promise(resolve => { grant = resolve; });
    const next = await open();
    await visible(next,'#panel-extract[inert]');
    await wait(() => count('api/config') === 2);
    assert.equal(count(''),1,'已缓存的入口不应再次访问服务器');
    assert.equal(count('app.js'),1);
    assert.equal(count('api/list'),1);
    const before = count('api/authorizations');
    resume();
    await wait(() => count('api/authorizations') > before);
    await visible(next,'#task-badge');
    assert.equal(count('api/list'),1);
    grant();
    await wait(() => jobs.length === 1);
    await next.locator('#panel-tasks').waitFor({state:'visible'});
    assert.equal(await next.locator('#panel-extract').isHidden(),true);
    assert.equal(count('api/config'),3);
    assert.equal(count('api/list'),2);
    assert.equal(await next.locator('html').getAttribute('data-ui-version'),version);
    const current = new URL(page.frame({name:'app'}).url());
    assert.equal(current.pathname + current.search + current.hash,launch);
    assert.equal(current.searchParams.get('path'),path);
    assert.equal(current.searchParams.get('from'),'desktop');
    assert.equal(current.hash,'#open');
    assert.equal(jobs[0].path,path);
    assert.equal(jobs[0].options.keepOriginal,true);
    assert.equal(jobs[0].overwrite,false);
    // 错误不能降级为按默认设置执行，重试必须读取最新配置。后缀兜底只允许预览。
    failed = true;
    const retry = await open();
    await visible(retry,'#config-retry');
    assert.equal(await retry.locator('html').getAttribute('data-ui-version'),version);
    assert.equal(count('api/list'),2);
    assert.equal(count('api/extract'),1);
    failed = false;
    suffix = true;
    await retry.locator('#config-retry').click();
    await visible(retry,'#list-card');
    assert.equal(count('api/probe'),1);
    // 等配置期间主动切换标签页，迟到的文件关联请求不应重新夺回焦点。
    gate = new Promise(resolve => { resume = resolve; });
    version = 'c'.repeat(64);
    suffix = false;
    const cancelled = await open();
    await cancelled.locator('#tab-create').click();
    resume();
    await visible(cancelled,'#panel-create:not([inert])');
    await visible(cancelled,'#task-badge');
    assert.equal(await cancelled.locator('html').getAttribute('data-ui-version'),version);
    assert.equal(count('api/list'),3);
    assert.equal(count('api/extract'),1);
    assert.equal(count('api/browse-roots'),0);
    assert.deepEqual(errors,[]);
    console.log('PASS cached iframe, upgrade, exact path, account settings, delayed grants, safe retry and cancellation');
    await require('./test_mobile_startup.cjs')(browser);
  } finally {
    await browser.close();
  }
})().catch(e => {console.error(e);process.exitCode = 1;}).finally(() => server.close());
