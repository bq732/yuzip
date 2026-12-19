// 由 test_startup.cjs 在 Chromium / WebKit 中调用。使用项目实际的 TrimJS，只模拟 App 原生桥。
const assert = require('node:assert/strict');
const fs = require('node:fs');
const read = name => fs.readFileSync('src/' + name, 'utf8');

module.exports = async function mobileStartup(browser) {
  const sdk = 'vendor/trimjs.js?v=mobile-test';
  const html = read('index.html').replaceAll('"vendor/trimjs.js"', '"' + sdk + '"');
  const module = read('app.js').replace("'./vendor/trimjs.js'", "'./" + sdk + "'");
  for (const [version, scenario, fixed] of [
    ['1.36.0','fast'], ['1.36.1','slow'], ['1.35.9','legacy'], ['1.36.0','failed'],
    ['1.36.0','fixed','light'], ['1.36.0','fixed','dark'],
    ['1.35.0','fixed','light'], ['1.35.0','fixed','dark']
  ]) {
    const device = scenario === 'slow' ? 'Android 15' : 'iPhone';
    const host = fixed === 'light' ? 'dark' : 'light';
    const page = await browser.newPage({viewport:{width:390,height:844},
      colorScheme:host,
      userAgent:'Mozilla/5.0 (' + device + ') Mobile FNAppVer/' + version});
    page.setDefaultTimeout(6000);
    const errors = [], sdkRequests = [];
    page.on('pageerror', e => errors.push(e.message));
    let release;
    const gate = new Promise(resolve => { release = resolve; });
    try {
      await page.route('**/*', async route => {
        const url = new URL(route.request().url());
        const path = url.pathname.slice(1);
        if (path === 'index.html') return route.fulfill({contentType:'text/html',body:html});
        if (path === 'style.css') return route.fulfill({contentType:'text/css',body:read(path)});
        if (path === 'vendor/trimjs.js') {
          sdkRequests.push(path + url.search);
          return route.fulfill({contentType:'text/javascript',body:read(path)});
        }
        if (path === 'app.js') {
          await gate;
          return route.fulfill({contentType:'text/javascript',body:module});
        }
        if (path.startsWith('api/')) return route.fulfill({json:{ok:true,settings:{},items:[],jobs:[],
          formats:['7z'],codepages:[{value:'',label:'自动'}],extractOnly:[]}});
        return route.abort();
      });
      await page.addInitScript(({scenario,fixed,host}) => {
        localStorage.setItem('com.yu.yuzip.hostTheme',fixed ? host : 'dark');
        if (fixed) localStorage.setItem('com.yu.yuzip.theme',fixed);
        window.calls = [];
        window.flutter_inappwebview = {
          _platformReady:true,
          async callHandler(name) {
            window.calls.push(name);
            const reply = data => JSON.stringify({result:JSON.stringify(data)});
            if (name === 'getAppMessage') return reply(scenario === 'legacy' ? {nightMode:'light'} : {appApi:'v1.0'});
            if (name !== 'getPlatformConfig') return null;
            if (scenario === 'slow') await new Promise(resolve => { window.finishTheme = resolve; });
            if (scenario === 'failed') throw Error('bridge unavailable');
            return reply({theme:host});
          }
        };
        requestAnimationFrame(function sample() {
          if (!document.getElementById('theme-toggle')?.getClientRects().length) return requestAnimationFrame(sample);
          window.firstTheme = document.documentElement.dataset.theme;
        });
      },{scenario,fixed,host});
      await page.goto('http://mobile.test/index.html',{waitUntil:'commit'});
      const modern = version.startsWith('1.36.') && !fixed;
      // 主模块尚未返回时，原生桥已经初始化。固定模式不发起主题请求。
      // WebKit 在主脚本暂停时不一定刷新动画帧，先确认已进入新文档，再独立检查桥接调用。
      await page.locator('link[rel=stylesheet]').waitFor({state:'attached'});
      await page.waitForFunction(n => window.calls?.length >= n && !!document.querySelector('link[rel=stylesheet]')?.sheet,
        fixed ? 1 : 2, {polling:25});
      assert.equal(await page.getAttribute('html','data-starting'),modern ? 'mobile' : 'window');
      const color = await page.evaluate(() => getComputedStyle(document.documentElement).backgroundColor);
      assert.equal(color,modern ? 'rgba(0, 0, 0, 0)' : fixed === 'light' ? 'rgb(244, 246, 250)' : 'rgb(11, 18, 32)');
      release();
      await page.waitForFunction(() => !!window.firstTheme);
      assert.equal(await page.evaluate(() => window.firstTheme),
        fixed || (['slow','failed'].includes(scenario) ? 'dark' : 'light'),version + '/' + scenario);
      assert.notEqual(await page.evaluate(() => getComputedStyle(document.documentElement).backgroundColor),'rgba(0, 0, 0, 0)');
      if (scenario === 'slow') {
        await page.locator('#tab-create').click();
        await page.evaluate(() => window.finishTheme());
        await page.waitForFunction(() => document.documentElement.dataset.theme === 'light');
      }
      const calls = await page.evaluate(() => window.calls.filter(x => ['getAppMessage','getPlatformConfig'].includes(x)));
      assert.deepEqual(calls, fixed ? ['getAppMessage'] :
        ['getAppMessage',scenario === 'legacy' ? 'getAppMessage' : 'getPlatformConfig']);
      assert.deepEqual(sdkRequests,[sdk]);
      assert.deepEqual(errors,[]);
    } finally {
      release();
      await page.close();
    }
  }
  console.log('PASS mobile transparent launch, early single SDK, slow/failed theme, fixed mode and legacy bridge');
};
