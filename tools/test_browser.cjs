// 从仓库根目录运行。依赖 Playwright 与 Chromium，可用 YUZIP_CHANNEL=chrome 选择已安装的浏览器。
const assert = require('node:assert/strict');
const path = require('node:path');

(async () => {
  // 缺少 Playwright 或未安装浏览器时优雅跳过，不阻塞 CI。
  const skip = msg => console.log('SKIP ' + msg);
  let chromium, webkit;
  try {
    ({chromium, webkit} = require('playwright'));
  } catch {
    skip('未安装 Playwright，跳过浏览器测试');
    return;
  }
  let browser;
  try {
    browser = process.env.YUZIP_WEBKIT ? await webkit.launch() : await chromium.launch({channel:process.env.YUZIP_CHANNEL || undefined,ignoreDefaultArgs:['--hide-scrollbars']});
  } catch (e) {
    skip('浏览器不可用，跳过浏览器测试：' + String(e.message).split('\n')[0]);
    return;
  }
  try {
    const page = await browser.newPage({viewport:{width:390,height:844},colorScheme:'light'});
    page.setDefaultTimeout(8000);
    const errors = [];
    let paged = false, recovered = false, taskRows = [];
    let connected = false, monitors = [], monitorSeq = 0, downloadSnapshot, checks = [], checkInterval = 3;
    let autoPoll = false, pollCount = 0;
    const pollTimes = [];
    let probeHold = null, probeHit = null;
    let failResume = false;
    const historyAdded = [];
    let loginURL = '/signin?scope=trim.user.all';
    let downloadLists = 0;
    let submitted, browsed = 0, failConfirmOnce = false;
    const checkConfirmation = async (title, action, sizeLimit = false) => {
      await page.waitForSelector('#size-confirm-modal:visible');
      assert.equal(await page.textContent('#size-confirm-title'),title);
      assert.equal(await page.textContent('#size-confirm-ok'),action);
      assert.equal(await page.textContent('#size-confirm-cancel'),sizeLimit ? '取消解压' : '取消');
      assert.equal(await page.isVisible('#size-confirm-hint'),sizeLimit);
      const text = await page.textContent('#size-confirm-modal');
      if (sizeLimit) assert.match(text,/绕过体积上限.*占满磁盘/);
      else assert.doesNotMatch(text,/绕过体积上限|占满磁盘|继续解压|取消解压/);
    };
    let configGate, moduleGate, styleGate, heldVersion = 0, failConfig = false, configReads = 0, rootReads = 0;
    const settings = {deleteOriginal:true,defaultFormat:'7z',protectResources:true,pairVolumes:true};
    const grants = new Set(), files = new Set(), shared = new Set(['/vol1/shared']), asked = [];
    let admin = false, denyDelete = false, deleteChecks = 0, grantLists = 0;
    const vaultDb = [{id:'ref', label:'常用', password:'库密码', encoding:'utf-8'}];
    const vaultCalls = [];
    const vaultEnc = value => {
      const v = String(value || '').trim().toLowerCase();
      return (!v || v === 'auto' || v === 'utf8' || v === 'utf-8') ? 'utf-8' : v;
    };
    await page.exposeFunction('authorize', (p, explicit, kind) => {
      if (!explicit) asked.push(p);
      if (p.includes('/拒绝')) return false;
      if (!p.includes('/未确认')) {
        const isFile = kind === 'file' || (!kind && /(\.(zip|7z|txt)|\/LICENSE)$/.test(p));
        const target = kind === 'shared' ? shared : isFile ? files : grants;
        target.add(p);
      }
      return true;
    });
    page.on('pageerror', e => {
      errors.push(e.message);
    });
    await page.route('**/*', async r => {
      const url = new URL(r.request().url());
      const name = url.pathname.slice(1);
      if (url.host !== 'yuzip.test') return r.abort();
      if (name.startsWith('api/')) {
        const obj = {ok:true};
        if (name === 'api/config') {
          assert.equal(url.searchParams.get('startup'),'1');
          configReads++;
        }
        if (name === 'api/browse-roots') rootReads++;
        if (name === 'api/config' && failConfig) return r.abort();
        if (name === 'api/config' && configGate) await configGate;
        if (name === 'api/config') Object.assign(obj, {
          canRequestAccess:true,deferBrowseRoots:true,settings,codepages:[{label:'自动',value:''},{label:'GBK',value:'gbk'},{label:'GB18030',value:'gb18030'},{label:'Big5',value:'big5'},{label:'Shift-JIS',value:'cp932'}],formats:['7z','zip'],extractOnly:[]
        });
        if (name === 'api/authorizations') {
          const body = r.request().postDataJSON();
          if (body.action === 'list') grantLists++;
          if (body.action === 'revoke') grants.delete(body.path);
          if (body.action === 'revoke-shared' && admin) shared.delete(body.path);
          if (body.action === 'verify' || body.action === 'check-files') obj.files = body.paths.filter(p => files.has(p));
          if (body.action === 'check-delete') {
            deleteChecks++;
            if (denyDelete) return r.fulfill({status:400,json:{ok:false,error:'原包不可写，请选择「本次保留原包」'}});
          }
          Object.assign(obj,{available:true,admin,sharedAvailable:true,
            items:[...[...grants].map(path=>({path,personal:true})),...[...shared].map(path=>({path,personal:false}))]});
        }
        if (name === 'api/downloads') {
          const arg = r.request().postDataJSON();
          if (arg.action === 'list') {
            downloadLists++;
            if (autoPoll) {
              pollCount++;
              pollTimes.push(Date.now());
              const now = Date.now() / 1000;
              return r.fulfill({json:{ok:true, revision:'poll-' + pollCount, connected:true, sessionSaved:true,
                rules:monitors.map(m => ({...m, checked:now, error:'',
                  summary:'飞牛下载中心 · 轮询 ' + pollCount, last:'本次检查 1 条完成记录'})),
                providerErrors:{}, checkInterval:1, nextCheck:now + 1, serverNow:now}});
            }
          }
          if (arg.action === 'validate') {
            checks.push(arg);
            if (arg.dest === '/vol2/只读') return r.fulfill({status:400,json:{ok:false,error:'输出目录不可写'}});
            return r.fulfill({json:{ok:true,verified:true}});
          }
          if (arg.action === 'interval') {
            const n = Number(arg.seconds);
            if (!Number.isInteger(n) || n < 1 || n > 3600)
              return r.fulfill({status:400,json:{ok:false,error:'检查间隔需在 1–3600 秒之间'}});
            checkInterval = n;
            obj.checkInterval = n;
            return r.fulfill({json:{...obj,connected,rules:monitors,checkInterval}});
          }
          if (arg.action === 'authorize') return r.fulfill({json:{ok:true,url:loginURL}});
          if (arg.action === 'connect') {
            obj.sessionSaved = true;
            obj.providerErrors = {fnos:'任务列表格式无法识别',baidu:'网关拒绝访问（403）'};
          }
          if (arg.action === 'probe') {
            if (probeHold) {
              if (probeHit) probeHit();
              await probeHold;
            }
            connected = true;
            if (arg.provider === 'baidu') {
              obj.probeCount = 7;
              obj.probeSummary = '完成列表返回 7 条，去重后确认完成 5 条。已跳过 重复任务 2 条';
              obj.probeReport = '完成列表：共 7 条（已完成 5 条、其他状态 2 条）\n' +
                '文件核对：可读取压缩包 3 个；无读取权限 2 个；文件已不存在 1 个；无法处理 1 个';
            } else {
              obj.probeCount = 2;
              obj.probeSummary = '任务列表 2 条，确认完成 1 条，历史已登记 0 条，未确认 1 条';
              obj.probeReport = '任务列表：共 2 条（已完成 1 条、出错 1 条）\n' +
                '文件核对：可读取压缩包 1 个；无读取权限 0 个；文件已不存在 0 个；无法处理 0 个';
            }
          }
          if (arg.action === 'history') {
            return r.fulfill({json:{ok:true,history:{
              token:'hist-token',
              lines:['飞牛下载中心 · 发现 2 个可添加的压缩包',
                '共 2 个可添加的压缩包；勾选后点击「添加所选任务」仅提交所选压缩包，并按当前监控策略处理（跟随全局设置；原包解压成功后保留；同名文件自动重命名；BT 做种：等待做种完成后再处理）。'],
              candidates:[{id:'0',provider:'飞牛下载中心',path:'/vol1/收件/待补查.zip',size:2048},
                {id:'1',provider:'飞牛下载中心',path:'/vol1/收件/待补查2.zip',size:4096}]
            }}});
          }
          if (arg.action === 'resume' && failResume) {
            return r.fulfill({status:400,json:{ok:false,error:'启用监控失败：监控目录权限已失效'}});
          }
          if (arg.action === 'history_add') {
            historyAdded.push(arg);
            obj.added = arg.ids.length;
            obj.already = 0;
            obj.errors = '';
          }
          if (arg.action === 'save') {
            const providersA = [...(arg.providers || [])].sort().join(',');
            const dup = monitors.find(m => m.id !== arg.id && m.source === arg.source && m.dest === arg.dest &&
              [...(m.providers || [])].sort().join(',') === providersA);
            if (dup) return r.fulfill({status:400,json:{ok:false,error:'已存在相同的监控任务（监控目录、输出目录和下载器选择完全相同），无法重复添加'}});
            if (arg.id) monitors = monitors.filter(m => m.id !== arg.id);
            monitors.push({...arg,id:arg.id || 'monitor' + (++monitorSeq),enabled:true});
          }
          if (arg.action === 'move') {
            const i = monitors.findIndex(m => m.id === arg.id);
            const j = arg.direction === 'up' ? i - 1 : i + 1;
            if (i >= 0 && j >= 0 && j < monitors.length) [monitors[i],monitors[j]] = [monitors[j],monitors[i]];
          }
          if (arg.action === 'pause') monitors.find(m => m.id === arg.id).enabled = false;
          if (arg.action === 'remove') monitors = monitors.filter(m => m.id !== arg.id);
          Object.assign(obj,{connected,rules:monitors,checkInterval});
        }
        if (name === 'api/jobs') {
          obj.jobs = taskRows;
          if (downloadSnapshot && url.searchParams.has('downloads') &&
              url.searchParams.get('downloads') !== downloadSnapshot.revision) obj.downloads = downloadSnapshot;
        }
        if (name === 'api/resolve-confirm') {
          if (failConfirmOnce) {
            failConfirmOnce = false;
            return r.fulfill({status:503,json:{ok:false,error:'稍后重试'}});
          }
          obj.id = 'continued';
          taskRows = [{id:obj.id,kind:'extract',done:true,ok:false,needPassword:true,state:'waiting'}];
        }
        if (name === 'api/browse') browsed++;
        if (name === 'api/vault') {
          const body = r.request().postDataJSON() || {};
          const action = body.action || 'list';
          vaultCalls.push(body);
          if (action === 'reveal') {
            const item = vaultDb.find(v => v.id === body.id);
            if (!item) return r.fulfill({status:404,json:{ok:false,error:'密码条目已失效'}});
            return r.fulfill({json:{ok:true,password:item.password,encoding:item.encoding}});
          }
          if (action === 'match') {
            const enc = vaultEnc(body.encoding);
            const item = vaultDb.find(v => v.password === body.password && vaultEnc(v.encoding) === enc);
            return r.fulfill({json:{ok:true,item:item ? {id:item.id,label:item.label,encoding:item.encoding} : null}});
          }
          if (action === 'save') {
            const enc = vaultEnc(body.encoding);
            const existed = vaultDb.some(v => v.password === body.password && vaultEnc(v.encoding) === enc);
            if (!existed) vaultDb.push({id:'v' + vaultDb.length,label:body.label || '未命名',
              password:body.password,encoding:enc});
            return r.fulfill({json:{ok:true,existed,capacity:200,
              items:vaultDb.map(({id,label,encoding}) => ({id,label,encoding}))}});
          }
          if (action === 'update') {
            const item = vaultDb.find(v => v.id === body.id);
            if (!item) return r.fulfill({status:400,json:{ok:false,error:'没有找到要修改的密码条目'}});
            item.password = body.password;
            item.label = body.label || '未命名';
            item.encoding = vaultEnc(body.encoding !== undefined ? body.encoding : item.encoding);
            for (let i = vaultDb.length - 1; i >= 0; i--) {
              const other = vaultDb[i];
              if (other !== item && other.password === item.password &&
                  vaultEnc(other.encoding) === item.encoding) vaultDb.splice(i,1);
            }
            return r.fulfill({json:{ok:true,capacity:200,
              items:vaultDb.map(({id,label,encoding}) => ({id,label,encoding}))}});
          }
          if (action === 'delete') {
            const i = vaultDb.findIndex(v => v.id === body.id);
            if (i >= 0) vaultDb.splice(i,1);
            return r.fulfill({json:{ok:true,capacity:200,
              items:vaultDb.map(({id,label,encoding}) => ({id,label,encoding}))}});
          }
          return r.fulfill({json:{ok:true,capacity:200,existed:false,
            items:vaultDb.map(({id,label,encoding}) => ({id,label,encoding}))}});
        }
        if (name === 'api/settings') {
          for (const key of ['navStyle','uiStyle']) assert(!(key in r.request().postDataJSON()));
          Object.assign(settings,r.request().postDataJSON());
          obj.settings = settings;
        }
        if (paged && (name === 'api/list' || name === 'api/list-page')) {
          const args = r.request().postDataJSON();
          const offset = args.offset || 0;
          const query = args.query;
          const entries = Array.from({length:query ? 1 : 200},(_,i) => {
            const id = query ? 3100 : offset+i;
            return {Path:'folder/' + id + '.txt',Size:1,memberId:id};
          });
          Object.assign(obj,{paged:true,listingId:'page-ref',count:3200,matched:query?1:3200,
            fileCount:3200,outputRoot:'folder',totalBytes:3200,offset,entries});
        } else if (name === 'api/list') Object.assign(obj, {
          count:30000,listingId:'test-ref',format:'zip',
          entries:Array.from({length:30000},(_,i) => ({
            Path:'./' + String(i).padStart(6,'0') + '-长文件名'.repeat(8) + '.txt',Size:1024
          }))
        });
        if (name === 'api/preview') Object.assign(obj,{target:'/vol1/1000/folder',count:1,paths:['folder/file.txt']});
        if (name === 'api/recoveries' && paged && !recovered) obj.items = [
          {id:'old',count:1,folder:'backup',paths:['before.txt']}];
        if (name === 'api/recover') { recovered = true; obj.paths = ['before.txt.恢复']; }
        if (name === 'api/extract') {
          submitted = r.request().postDataJSON();
          obj.id = 'pick';
        }
        return r.fulfill({json:obj});
      }
      if (name === 'index.html' && moduleGate) {
        // 使用独立模块地址，防止 WebKit 直接使用上一页已解析的模块。
        const html = require('node:fs').readFileSync('src/index.html','utf8');
        return r.fulfill({contentType:'text/html', body:html.replaceAll('"app.js"',`"app.js?held=${++heldVersion}"`)
          .replaceAll('"style.css"',`"style.css?held=${heldVersion}"`)});
      }
      if (name === 'app.js' && url.searchParams.has('held')) await moduleGate;
      if (name === 'style.css' && url.searchParams.has('held')) await styleGate;
      if (name === 'host.html') {
        const background = url.searchParams.has('dark') ? '#101827' :
          url.searchParams.has('light') ? '#f2f5fb' : url.searchParams.has('clear') ? 'transparent' : '#ff0044';
        const overlay = url.searchParams.has('overlay') ? 'rgba(255,255,255,.65)' : 'transparent';
        const scheme = url.searchParams.has('darkScheme') ? 'dark' : 'light';
        return r.fulfill({contentType:'text/html',
          body:'<!doctype html><style>body{margin:0;background:' + background + '}main{background:' + overlay +
            '}iframe{display:block;border:0;width:100vw;height:100vh;color-scheme:' + scheme + '}</style>' +
            '<main><div><iframe name="app" ' + (moduleGate ? 'data-src' : 'src') +
            '="index.html?startup&slowHost&mobileHost=1"></iframe></div></main>'});
      }
      if (name === 'vendor/trimjs.js') return r.fulfill({
        contentType:'application/javascript',
        body:`export class TrimApp {
          isWeb = !location.search.includes('mobileHost');
          async ready(){ this.isStandaloneWeb = location.search.includes('standalone') }
          getPlatformConfig(){
            window.themeReads = (window.themeReads || 0)+1;
            if (location.search.includes('noHost')) throw Error('unavailable');
            if (location.search.includes('slowHost')) return new Promise(resolve => (window.reads ||= []).push(resolve));
            return {theme:window.mode||'dark'};
          }
          $on(e,f){ window.subscribed=true; if(!this.isWeb) throw Error('mobile'); if(e==='os/theme') window.change=f }
          async openFileManager(path){
            (window.openedFolders ||= []).push(path);
            if (window.refuseFolder) return {code:1,msg:'目录已移动'};
            return {code:0};
          }
          async pickFile(opts){
            if (!window.pick) throw {msg:'Cancelled'};
            window.options = opts;
            return window.pick;
          }
          async authorizeUserFile(path){
            const ok = await window.authorize(path,false);
            return {code:0,data:ok ? (window.legacy ? true : [path]) : false};
          }
          async authorizeSharedFile(path){
            await window.authorize(path,false,'shared');
            return {code:0,data:[path]};
          }
          async pickSharedFile(opts){
            if ('directory' in opts) throw Error('host decides directory');
            if (window.pickResult) return window.pickResult;
            for (const p of window.pick) await window.authorize(p,true,'shared');
            return {code:0,data:window.pick};
          }
          async pickUserFile(opts){
            if (window.legacy) throw Error('pickUserFile requires appApi >= v1.0');
            if (window.pickResult) return window.pickResult;
            if (!window.pick) throw {msg:'Cancelled'};
            window.options = opts;
            if (window.noPickGrant) return {code:0,data:window.pick};
            for (const p of window.pick) {
              if (!await window.authorize(p,true,opts.directory ? 'dir':'file')) return {code:1,msg:'拒绝'};
            }
            return {code:0,data:window.pick};
          }
        }`
      });
      if (['index.html','app.js','style.css'].includes(name)) return r.fulfill({path:path.resolve('src',name)});
      return r.abort();
    });
    // 页面跳转前结束任务/下载轮询及在途请求，避免测试自身跳转中断请求制造 WebKit 访问控制报错。
    const pendingPoll = new Set();
    page.on('request', r => {
      try {
        const u = new URL(r.url());
        if (u.host === 'yuzip.test' &&
            ['/api/jobs', '/api/stat', '/api/downloads', '/api/recoveries'].includes(u.pathname))
          pendingPoll.add(r);
      } catch {}
    });
    const markDone = r => pendingPoll.delete(r);
    page.on('requestfinished', markDone);
    page.on('requestfailed', markDone);
    const rawGoto = page.goto.bind(page);
    const rawReload = page.reload.bind(page);
    async function quiescePolling() {
      for (const frame of page.frames()) {
        try {
          await frame.evaluate(() => {
            if (typeof stopMonitor === 'function') stopMonitor();
            if (typeof clearDownloadPoll === 'function') clearDownloadPoll();
            if (typeof extractStatTimer !== 'undefined' && extractStatTimer) {
              clearTimeout(extractStatTimer);
              extractStatTimer = null;
            }
          });
        } catch {}
      }
      try {
        await page.waitForFunction(() => !(
          (typeof jobsInFlight !== 'undefined' && jobsInFlight) ||
          (typeof downloadPollInFlight !== 'undefined' && downloadPollInFlight) ||
          (typeof downloadBusy !== 'undefined' && downloadBusy)
        ), null, {timeout:3000});
      } catch {}
      const deadline = Date.now() + 3000;
      while (pendingPoll.size && Date.now() < deadline) await new Promise(r => setTimeout(r, 10));
      if (pendingPoll.size) throw new Error('轮询请求未结束，不能开始页面跳转: ' + pendingPoll.size);
    }
    async function gotoUrl(url, options) { await quiescePolling(); return rawGoto(url, options); }
    async function reloadPage(options) { await quiescePolling(); return rawReload(options); }
    // 在首个有可见控件的动画帧取样，避免只检查最终状态而漏掉闪屏。
    await page.addInitScript(() => {
      if (!location.search.includes('startup')) return;
      requestAnimationFrame(function sample() {
        const btn = document.getElementById('theme-toggle');
        if (!btn?.getClientRects().length) return requestAnimationFrame(sample);
        const {theme, navStyle, uiStyle} = document.documentElement.dataset;
        window.firstFrame = [theme, navStyle, uiStyle, btn.dataset.style];
      });
    });
    const initial = async expected => {
      await page.waitForFunction(() => !!window.firstFrame);
      assert.deepEqual(await page.evaluate(() => window.firstFrame),expected);
    };
    settings.uiStyle = 'glass';
    let releaseConfig;
    configGate = new Promise(resolve => { releaseConfig = resolve; });
    await gotoUrl('http://yuzip.test/index.html?startup&mobileHost=1');
    await page.waitForFunction(() => document.documentElement.dataset.theme === 'dark');
    await initial(['dark','flat','flat','flat']);
    assert(await page.locator('#panel-extract[inert]').count());
    await page.click('#tab-settings');
    await page.click('.appearance .fold');
    assert.match(await page.innerText('#appearance-note'),/当前浏览器.*其他浏览器或设备/);
    await page.click('#pref-navStyle button[data-value="glass"]');
    releaseConfig();
    configGate = null;
    await page.waitForSelector('#config-status',{state:'hidden'});
    // 打开前端即预热密码库与授权列表，首次进入设置页前按钮、计数和列表高度已就绪。
    await page.waitForSelector('#grant-add:enabled');
    assert.equal(await page.textContent('#grant-count'),'1 个已授权目录');
    await page.waitForFunction(() => document.getElementById('vault-count').textContent === '1 / 200');
    assert.equal(await page.locator('#vault-list .vault-row').count(),1);
    assert.equal(await page.getAttribute('html','data-nav-style'),'glass');
    assert.equal(await page.getAttribute('html','data-ui-style'),'glass');
    assert(await page.isVisible('#pref-uiStyle'));
    await page.click('#pref-navStyle button[data-value="flat"]');
    await page.click('.appearance .fold');
    await page.setViewportSize({width:1280,height:800});
    await gotoUrl('http://yuzip.test/index.html?startup&slowHost');
    await page.waitForFunction(() => window.reads?.length && document.documentElement.dataset.uiStyle === 'glass');
    await initial(['dark','flat','glass','flat']);
    await page.evaluate(() => {
      window.change('dark');
      window.reads.forEach(resolve => resolve({theme:'light'}));
    });
    assert.equal(await page.getAttribute('html','data-theme'),'dark');
    await page.evaluate(() => localStorage.setItem('com.yu.yuzip.theme','dark'));
    settings.navStyle = 'glass';
    settings.uiStyle = 'flat';
    await gotoUrl('http://yuzip.test/index.html?startup&slowHost');
    await initial(['dark','flat','glass','flat']);
    assert.equal(await page.evaluate(() => window.themeReads || 0),0);
    await page.evaluate(() => localStorage.removeItem('com.yu.yuzip.theme'));
    // 模块下载期间采样真正的 iframe 画布。透明 CSS 在内外 color-scheme 不同时仍可能被补成黑白底。
    const startupPixel = async () => {
      const shot = (await page.screenshot({clip:{x:7,y:7,width:3,height:3}})).toString('base64');
      return page.evaluate(async encoded => {
        const img = new Image();
        img.src = 'data:image/png;base64,' + encoded;
        await img.decode();
        const ctx = document.createElement('canvas').getContext('2d');
        ctx.drawImage(img,0,0);
        const [r,g,b] = ctx.getImageData(1,1,1,1).data;
        return [r,g,b];
      }, shot);
    };
    await page.setViewportSize({width:390,height:844});
    let releaseModule;
    moduleGate = new Promise(resolve => { releaseModule = resolve; });
    await page.emulateMedia({colorScheme:'dark'});
    // 先等宿主页加载完再启动 iframe，避免 WebKit 截图等待被暂停的子页面加载。
    await gotoUrl('http://yuzip.test/host.html');
    await page.locator('iframe').evaluate(el => { el.src = el.dataset.src; });
    await page.waitForFunction(() => {
      const doc = document.querySelector('iframe')?.contentDocument;
      return doc?.documentElement?.dataset.starting === 'frame' && !!doc.querySelector('link[rel=stylesheet]')?.sheet;
    });
    const [r,g,b] = await startupPixel();
    assert(r > 230 && g < 30 && b < 100, '启动画布遮挡了飞牛背景');
    releaseModule();
    moduleGate = null;
    await page.frame({name:'app'}).waitForFunction(() => !!window.firstFrame);
    // 宿主与固定主题相反。分别暂停样式、主模块，核对实际画布而非只看 data-theme。
    for (const [theme, style, rgb, scriptFirst] of [
      ['light','flat',[244,246,250]], ['dark','flat',[11,18,32]],
      ['light','glass',[230,240,255]], ['dark','glass',[11,20,40]],
      ['dark','flat',[11,18,32],true]
    ]) {
      let releaseStyle;
      styleGate = new Promise(resolve => { releaseStyle = resolve; });
      moduleGate = new Promise(resolve => { releaseModule = resolve; });
      try {
        const darkHost = theme === 'light';
        await page.emulateMedia({colorScheme:darkHost ? 'dark' : 'light'});
        await gotoUrl('http://yuzip.test/host.html?' + (darkHost ? 'dark&darkScheme' : 'light'));
        await page.evaluate(([theme,style]) => {
          localStorage.setItem('com.yu.yuzip.theme',theme);
          localStorage.setItem('com.yu.yuzip.uiStyle',style);
          const frame = document.querySelector('iframe');
          frame.src = frame.dataset.src;
        },[theme,style]);
        await page.waitForFunction(() => !!document.querySelector('iframe').contentDocument?.querySelector('link[rel=stylesheet]'));
        if (scriptFirst) {
          const downloaded = page.waitForResponse(response => response.url().includes('/app.js?held='));
          releaseModule();
          await (await downloaded).finished();
        }
        await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
        assert.deepEqual(await startupPixel(),rgb,theme + '/' + style + ' 样式下载时露出了飞牛背景');
        assert.equal(await page.frame({name:'app'}).getAttribute('html','data-starting'),'frame');
        releaseStyle();
        await page.waitForFunction(() => !!document.querySelector('iframe').contentDocument?.querySelector('link[rel=stylesheet]')?.sheet);
        const styled = await startupPixel();
        assert.equal(styled[1] < 128,theme === 'dark','主脚本下载期间应保持固定主题');
        releaseModule();
        const app = page.frame({name:'app'});
        await app.waitForFunction(() => !!window.firstFrame);
        assert.equal(await app.evaluate(() => window.firstFrame[0]),theme);
        assert.equal(await app.evaluate(() => window.themeReads || 0),0);
        assert.deepEqual(await startupPixel(),styled,'显示正文时底色发生变化');
      } finally {
        releaseStyle();
        releaseModule();
        styleGate = moduleGate = null;
      }
    }
    await page.evaluate(() => {
      localStorage.removeItem('com.yu.yuzip.theme');
      localStorage.setItem('com.yu.yuzip.uiStyle','glass');
    });
    console.log('PASS fixed themes over opposite host backgrounds while CSS and JS are loading');
    for (const theme of ['light','light','dark','dark']) {
      // 设备、iframe 配色声明故意与底色相反。飞牛未响应时就应显示正确的第一帧。
      await page.emulateMedia({colorScheme:theme === 'dark' ? 'light' : 'dark'});
      const previous = await page.evaluate(() => localStorage.getItem('com.yu.yuzip.hostTheme'));
      await gotoUrl('http://yuzip.test/host.html?' + (theme === 'dark' ? 'dark' : 'light&darkScheme'));
      const app = page.frame({name:'app'});
      await app.waitForFunction(() => window.reads?.length);
      assert(await app.isVisible('#theme-toggle'), '等待飞牛主题时应能操作界面');
      await app.waitForFunction(() => !!window.firstFrame);
      assert.deepEqual(await app.evaluate(() => window.firstFrame),[theme,'flat','glass','glass']);
      assert.equal(await app.evaluate(() => localStorage.getItem('com.yu.yuzip.hostTheme')),previous);
      await app.evaluate(theme => window.reads.forEach(resolve => resolve({theme})),theme);
      assert.equal(await app.evaluate(() => localStorage.getItem('com.yu.yuzip.hostTheme')),theme);
    }
    for (const [query,expected] of [['dark&overlay&darkScheme','light'],['clear','light'],['clear&darkScheme','dark']]) {
      await gotoUrl('http://yuzip.test/host.html?' + query);
      const app = page.frame({name:'app'});
      await app.waitForFunction(() => !!window.firstFrame);
      assert.equal(await app.evaluate(() => window.firstFrame[0]),expected,query);
    }
    console.log('PASS nonblocking first frame, outer backgrounds, translucent layers, scheme fallback and repeated opens');
    // 飞牛桌面的底板和内容区是兄弟节点。根节点的 class、其他窗口、设备和缓存都可能不匹配。
    let desktop;
    await page.route('http://yuzip.test/fnos.html', r => r.fulfill({contentType:'text/html',body:desktop}));
    for (const [width, mode, plate, expected] of [
      [1280,'dark','#fff','dark'], [390,'light','#0c0c0d','light'],
      // 浅色桌面移除 theme-mode。底板样式未生效或节点尚未挂载时，旧的深色缓存也不能盖过它。
      [1280,'','transparent','light'], [390,'',null,'light'], [1280,'dark','transparent','dark'],
      [1280,'','#0c0c0d','dark'], [390,'auto','#fff','light'],
      [390,'','color(srgb 0 0 0)','dark'], [1280,'','oklch(1 0 0)','light']
    ]) {
      const other = expected === 'dark' ? 'light' : 'dark';
      const wrong = other === 'dark' ? '#000' : '#fff';
      await page.setViewportSize({width,height:800});
      await page.emulateMedia({colorScheme:other});
      await page.evaluate(value => localStorage.setItem('com.yu.yuzip.hostTheme',value),other);
      desktop = `<!doctype html><html class="${other}"><style>
        body{margin:0;background:${wrong}}
        .trim-ui__app-layout--window{position:relative;isolation:isolate}
        .trim-ui__app-layout--background{position:absolute;inset:0;z-index:-1}
        iframe{display:block;width:100vw;height:100vh;border:0}
        </style><body ${mode ? 'theme-mode="'+mode+'"' : ''}>
        <div class="trim-ui__app-layout--window">
          <div class="trim-ui__app-layout--background" style="background:${wrong}"></div>
        </div>
        <div class="trim-ui__app-layout--window">
          ${plate === null ? '' : `<div class="trim-ui__app-layout--background" style="background:${plate}"></div>`}
          <div class="trim-ui__app-layout--body-active"><div>
            <iframe name="app" src="index.html?startup&slowHost${width < 640 ? '&mobileHost=1' : ''}"></iframe>
          </div></div>
        </div>`;
      let releaseFn;
      moduleGate = new Promise(resolve => { releaseFn = resolve; });
      await gotoUrl('http://yuzip.test/fnos.html',{waitUntil:'commit'});
      await page.waitForFunction(() => document.querySelector('iframe')?.contentDocument?.documentElement?.dataset.starting === 'frame');
      const app = page.frame({name:'app'});
      // 模块与外部样式未就绪时，透明 iframe 保持 normal，不跟随系统深色补黑底或跟随系统浅色补白底。
      await app.waitForFunction(() => !!document.querySelector('link[rel=stylesheet]')?.sheet);
      assert.equal(await app.evaluate(() => getComputedStyle(document.documentElement).colorScheme),'normal',
        [width,mode,plate,'启动画布'].join(' '));
      releaseFn();
      moduleGate = null;
      await app.waitForFunction(() => !!window.firstFrame && window.reads?.length);
      assert.equal(await app.evaluate(() => window.firstFrame[0]),expected,[width,mode,plate].join(' '));
      assert.equal(await app.evaluate(() => localStorage.getItem('com.yu.yuzip.hostTheme')),other);
      await app.evaluate(theme => window.reads.forEach(resolve => resolve({theme})),other);
      await app.waitForFunction(theme => document.documentElement.dataset.theme === theme,other);
    }
    console.log('PASS fnOS body theme, window-specific sibling backdrop, modern CSS colors and SDK correction');
    await page.setViewportSize({width:390,height:844});
    // 普通手机嵌入页没有桌面窗口。桌面有未知主题值时也不能把它当成移除了属性。
    await page.evaluate(() => localStorage.setItem('com.yu.yuzip.hostTheme','dark'));
    for (const [body, wrapper] of [['',''], ['theme-mode="auto"','trim-ui__app-layout--window']]) {
      desktop = `<!doctype html><body ${body}><div class="${wrapper}">
        <iframe name="app" src="index.html?startup&mobileHost=1&slowHost"></iframe></div></body>`;
      await gotoUrl('http://yuzip.test/fnos.html');
      const app = page.frame({name:'app'});
      await app.waitForFunction(() => !!window.firstFrame && window.reads?.length);
      assert.equal(await app.evaluate(() => window.firstFrame[0]),'dark','应保留已确认的深色主题');
    }
    console.log('PASS fnOS light fallback with missing styles, mobile cache and unknown theme values');
    // 独立 WebView 没有 frameElement。分别暂停脚本和 SDK，检查加载中、第一帧和最终确认的主题。
    for (const cached of ['dark','light']) {
      const actual = cached === 'dark' ? 'light' : 'dark';
      await page.emulateMedia({colorScheme:actual});
      await page.evaluate(value => localStorage.setItem('com.yu.yuzip.hostTheme',value),cached);
      moduleGate = new Promise(resolve => { releaseModule = resolve; });
      await gotoUrl('http://yuzip.test/index.html?startup&mobileHost=1&slowHost',{waitUntil:'commit'});
      await page.waitForFunction(() => document.querySelector('link[rel=stylesheet]')?.sheet &&
        document.documentElement.dataset.starting === 'window');
      assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).colorScheme),cached);
      releaseModule();
      moduleGate = null;
      await initial([cached,'flat','glass','glass']);
      await page.evaluate(theme => window.reads.forEach(resolve => resolve({theme})),actual);
      await page.waitForFunction(theme => document.documentElement.dataset.theme === theme,actual);
      assert.equal(await page.evaluate(() => localStorage.getItem('com.yu.yuzip.hostTheme')),actual);
    }
    await page.route('http://other.test/mobile.html', r => r.fulfill({contentType:'text/html',
      body:'<body theme-mode="dark"><iframe name="app" src="http://yuzip.test/index.html?startup&mobileHost=1&slowHost"></iframe>'}));
    await gotoUrl('http://other.test/mobile.html');
    const isolated = page.frame({name:'app'});
    await isolated.waitForFunction(() => !!window.firstFrame && window.reads?.length);
    assert(await isolated.evaluate(() => window.parent !== window &&
      !document.documentElement.style.getPropertyValue('--frame-scheme')));
    await isolated.evaluate(() => window.reads.forEach(resolve => resolve({theme:'dark'})));
    await isolated.waitForFunction(() => document.documentElement.dataset.theme === 'dark');
    console.log('PASS standalone mobile startup, slow SDK and cross-origin iframe');
    await gotoUrl('http://yuzip.test/index.html?startup&standalone&noHost');
    await page.waitForFunction(() => !!window.firstFrame);
    assert.equal(await page.evaluate(() => !!window.subscribed),false,'独立网页不能订阅宿主事件');
    // 在配置加载中点进任务页，账号就绪前不能拉取监控，之后无需切页即可看到列表。
    const previousLists = downloadLists;
    configGate = new Promise(resolve => { releaseConfig = resolve; });
    await gotoUrl('http://yuzip.test/index.html?startup&mobileHost=1&slowHost');
    await page.click('#tab-tasks');
    assert.equal(await page.locator('#panel-tasks[inert]').count(),1);
    assert.equal(downloadLists,previousLists);
    const listed = page.waitForResponse('**/api/downloads');
    releaseConfig();
    configGate = null;
    await listed;
    assert.equal(downloadLists,previousLists+1);
    assert.equal(await page.locator('#panel-tasks[inert]').count(),0);
    // 外层为红色，只用于首帧；飞牛返回浅色时以飞牛为准。
    await gotoUrl('http://yuzip.test/host.html');
    const frame = page.frame({name:'app'});
    await frame.waitForFunction(() => window.reads?.length);
    await frame.waitForFunction(() => !!window.firstFrame);
    assert.deepEqual(await frame.evaluate(() => window.firstFrame),['dark','flat','glass','glass']);
    await frame.evaluate(() => window.reads.forEach(resolve => resolve({theme:'light'})));
    await frame.waitForFunction(() => document.documentElement.dataset.theme === 'light');
    // 真正采样 iframe 右侧像素，透明预留区会漏出宿主页的红色背景。
    await page.setViewportSize({width:960,height:900});
    await frame.click('#tab-tasks');
    for (const ui of ['flat','glass']) {
      await frame.evaluate(style => { document.documentElement.dataset.uiStyle = style; }, ui);
      const shot = (await page.screenshot({clip:{x:957,y:400,width:3,height:64}})).toString('base64');
      const leaks = await page.evaluate(async encoded => {
        const img = new Image();
        img.src = 'data:image/png;base64,' + encoded;
        await img.decode();
        const ctx = document.createElement('canvas').getContext('2d');
        ctx.drawImage(img,0,0);
        const data = ctx.getImageData(0,0,3,64).data;
        return data.some((v,i) => i%4 === 0 && v > 230 && data[i+1] < 30 && data[i+2] < 100);
      },shot);
      assert.equal(leaks,false,'预留区域露出宿主背景 ' + ui);
    }
    failConfig = true;
    const readsBefore = [configReads,rootReads];
    await gotoUrl('http://yuzip.test/index.html?startup&noHost');
    await initial(['light','flat','glass','flat']);
    await page.waitForSelector('#config-retry:visible');
    assert(await page.locator('#panel-extract[inert]').count());
    failConfig = false;
    settings.navStyle = 'glass';
    settings.uiStyle = 'flat';
    settings.foldedSettings = 24;
    await page.click('#config-retry');
    await page.waitForSelector('#panel-extract:not([inert])');
    assert.deepEqual([configReads,rootReads],[readsBefore[0]+2,readsBefore[1]]);
    assert.equal(await page.getAttribute('html','data-ui-style'),'glass');
    assert.equal(await page.getAttribute('html','data-nav-style'),'flat');
    await page.evaluate(() => localStorage.clear());
    delete settings.navStyle;
    delete settings.uiStyle;
    await page.setViewportSize({width:390,height:844});
    console.log('PASS static first frame, slow/failed config, retry, migration, browser styles, theme and iframe gutter');
    await gotoUrl('http://yuzip.test/index.html',{waitUntil:'networkidle'});
    const mode = () => page.locator('html').getAttribute('data-theme');
    assert.equal(await mode(),'dark');
    await page.evaluate(() => window.change(window.mode='light'));
    assert.equal(await mode(),'light');
    await page.click('#theme-toggle');
    assert.equal(await mode(),'dark');
    await page.click('#theme-toggle');
    await reloadPage({waitUntil:'networkidle'});
    assert.equal(await mode(),'light');
    await page.click('#theme-toggle');
    assert.equal(await mode(),'dark');
    await page.click('#btn-pick');
    assert(await page.isHidden('#browse-modal'));
    assert.equal(browsed,0);
    assert.equal(await page.textContent('#theme-label'),'跟随系统');
    assert(await page.isVisible('#theme-toggle .half-disc'));
    await page.click('#btn-set-password');
    await page.selectOption('#pwd-saved','ref');
    assert(await page.isVisible('#pwd-clear'));
    await page.click('#pwd-ok');
    await page.click('#btn-set-password');
    await page.click('#pwd-clear');
    assert.equal(await page.inputValue('#pwd-saved'),'');
    await page.click('#pwd-ok');
    // 保留 Chromium 的传统滚动条，比较短任务页和长设置页的布局。
    for (const width of [1366,960,641,390]) {
      await page.setViewportSize({width,height:940});
      // WebKit 改窗口后可能在两个动画帧之后仍沿用旧的 vw。等扁平导航适配新视口，
      // 然后在同一次 evaluate 内连续切页，仍逐项精确比较每次切页后的几何位置。
      await page.waitForFunction(w => innerWidth === w &&
        Math.abs(document.querySelector('.tabs').getBoundingClientRect().width -
          (w > 640 ? Math.min(360, w / 2) : w)) < 1, width);
      const positions = await page.evaluate(() => ['extract','settings','extract'].map(tab => {
        document.getElementById('tab-' + tab).click();
        const geometry = ['.tabs','main','#theme-toggle'].flatMap(selector => {
          const rect = document.querySelector(selector).getBoundingClientRect();
          return [rect.left, rect.width];
        });
        return {overflow:document.body.scrollHeight > document.body.clientHeight,geometry};
      }));
      assert.deepEqual(positions.map(p => p.overflow),[false,true,false], '须覆盖长短两种页面');
      for (const p of positions.slice(1)) assert.deepEqual(p.geometry,positions[0].geometry,'切页布局偏移 ' + width);
    }
    await page.click('#tab-settings');
    await page.evaluate(() => { document.body.scrollTop = 420; });
    assert(await page.evaluate(() => document.body.scrollTop > 0));
    await page.evaluate(() => document.getElementById('tab-extract').click());
    await page.waitForFunction(() => document.body.scrollTop === 0);
    console.log('PASS stable navigation and content across short and scrolling tabs');
    await page.click('#tab-settings');
    assert.equal(await page.locator('#panel-settings .fold').count(),6);
    assert.equal(await page.locator('.card.folded').count(),2);
    await page.click('.defaults .fold');
    await page.click('.appearance .fold');
    const themeButton = new Map();
    const appearance = () => page.evaluate(() => {
      const nav = getComputedStyle(document.querySelector('.tabs'), '::before');
      const card = getComputedStyle(document.querySelector('.appearance'));
      return [nav.content !== 'none', card.backgroundImage !== 'none'];
    });
    assert.deepEqual(await appearance(), [false,false]);
    // 外观风格用分段按钮直接切换，不再使用原生下拉。
    assert.equal(await page.locator('.appearance select').count(),0);
    assert.equal(await page.getAttribute('#pref-navStyle button[data-value="flat"]','aria-pressed'),'true');
    assert.equal(await page.getAttribute('#pref-uiStyle button[data-value="flat"]','aria-pressed'),'true');
    // 自动尝试密码提示不再写死密码库按 UTF-8 尝试。
    assert.doesNotMatch(await page.innerText('#panel-settings'),/密码库里的密码按 UTF-8 尝试/);
    assert.match(await page.innerText('#panel-settings'),/密码库里的密码按各自保存的编码尝试/);
    // 浅色扁平风格主按钮悬浮保持蓝底白字，不能变白。
    await page.hover('#btn-vault-add');
    const primaryHover = await page.locator('#btn-vault-add').evaluate(el => {
      const cs = getComputedStyle(el);
      const m = cs.backgroundColor.match(/\d+/g).map(Number);
      return {bg:cs.backgroundColor,color:cs.color,lum:0.299*m[0]+0.587*m[1]+0.114*m[2]};
    });
    assert(primaryHover.lum < 180,'主按钮悬浮不应变白：' + JSON.stringify(primaryHover));
    assert.equal(primaryHover.color,'rgb(255, 255, 255)');
    await page.mouse.move(1,1);
    for (const [nav,ui] of [['glass','flat'],['glass','glass'],['flat','glass'],['flat','flat']]) {
      await page.click(`#pref-navStyle button[data-value="${nav}"]`);
      await page.click(`#pref-uiStyle button[data-value="${ui}"]`);
      await page.waitForFunction(() => document.querySelector('#appearance-state').textContent.includes('已保存在此浏览器'));
      for (const theme of ['light','dark']) {
        await page.mouse.move(1,1);
        await page.evaluate(theme => window.change(theme),theme);
        for (const width of [320,390,640,641,768,1366]) {
          await page.setViewportSize({width,height:800});
          await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
          assert.deepEqual(await appearance(),[nav === 'glass',ui === 'glass']);
          const topbarFrame = await page.evaluate(() => {
            const tb = document.querySelector('.topbar');
            const pseudo = getComputedStyle(tb, '::before');
            const cs = getComputedStyle(tb);
            return {content: pseudo.content, image: pseudo.backgroundImage,
              bg: cs.backgroundColor, filter: cs.backdropFilter || cs.webkitBackdropFilter};
          });
          if (nav === 'flat' && ui === 'glass') {
            assert.equal(topbarFrame.content,'none','玻璃整体+扁平导航不应有顶栏伪元素背景框');
            assert.equal(topbarFrame.bg,'rgba(0, 0, 0, 0)','玻璃整体+扁平导航顶栏应透明');
            assert(!topbarFrame.filter || topbarFrame.filter === 'none','顶栏不应有模糊滤镜');
          }
          const button = await page.evaluate(() => {
            const style = getComputedStyle(document.querySelector('#theme-toggle'));
            return [style.borderRadius,style.color,style.backgroundColor,style.backgroundImage,
              getComputedStyle(document.querySelector('#theme-toggle svg')).color];
          });
          const buttonStyle = width <= 640 ? ui : nav;
          const key = buttonStyle + theme + width;
          if (themeButton.has(key)) assert.deepEqual(button,themeButton.get(key),'主题按钮不应混入另一项风格');
          themeButton.set(key,button);
          assert.equal(button[0],buttonStyle === 'glass' ? '28px' : '8px');
          assert.equal(button[3] !== 'none',buttonStyle === 'glass');
          if (theme === 'dark' && buttonStyle === 'glass') {
            assert.equal(button[1],'rgb(240, 246, 255)');
            assert.equal(button[4],'rgb(179, 215, 255)');
          }
          const geom = await page.evaluate(() => {
            const bar = document.querySelector('.tabs').getBoundingClientRect();
            const toggle = document.querySelector('#theme-toggle').getBoundingClientRect();
            return [document.body.scrollWidth <= document.body.clientWidth && document.documentElement.scrollWidth <= innerWidth,
              innerWidth <= 640 ? bar.top > toggle.bottom : bar.right <= toggle.left,
              innerWidth > 640 || bar.width === innerWidth];
          });
          assert.deepEqual(geom,[true,true,width > 640 || nav === 'flat'],[width,theme,nav,ui].join(' '));
        }
      }
    }
    await page.click('#pref-navStyle button[data-value="glass"]');
    await page.waitForFunction(() => document.querySelector('#appearance-state').textContent.includes('已保存在此浏览器'));
    await reloadPage({waitUntil:'networkidle'});
    assert.deepEqual(await appearance(),[true,false]);
    await page.click('#tab-settings');
    await page.evaluate(() => {
      window.saveItem = Storage.prototype.setItem;
      Storage.prototype.setItem = function(key,value) {
        if (key === 'com.yu.yuzip.uiStyle') throw Error('storage unavailable');
        return window.saveItem.call(this,key,value);
      };
    });
    await page.click('#pref-uiStyle button[data-value="glass"]');
    await page.waitForFunction(() => document.querySelector('#appearance-state').textContent.includes('失败'));
    assert.deepEqual(await appearance(),[true,true]);
    await page.evaluate(() => { Storage.prototype.setItem = window.saveItem; });
    await page.click('.appearance .fold');
    assert(await page.isVisible('#retry-uiStyle'));
    await page.click('#retry-uiStyle');
    await page.click('.appearance .fold');
    await page.waitForFunction(() => document.querySelector('#appearance-state').textContent.includes('已保存在此浏览器'));
    await page.selectOption('#pref-defaultFormat','zip');
    await page.waitForFunction(() => document.querySelector('#defaults-state').textContent.includes('已保存'));
    await page.locator('#panel-settings .fold').evaluateAll(buttons => buttons.forEach(b=>b.click()));
    assert.match(await page.textContent('.defaults .fold-summary'),/ZIP/);
    assert.match(await page.textContent('.appearance .fold-summary'),/导航栏 液体玻璃 · 界面 液体玻璃/);
    assert(await page.isHidden('#pref-defaultPolicy'));
    for (const width of [320,360,390,430,640,641,768,1024,1366]) {
      await page.setViewportSize({width,height:800});
      const geometry = await page.evaluate(() => ({
        overflow:document.body.scrollWidth-document.body.clientWidth,
        rows:new Set([...document.querySelectorAll('.tab')].map(t=>t.offsetTop)).size,
        hints:[...document.querySelectorAll('#panel-settings .card-head small')].filter(el=>el.offsetHeight).length
      }));
      assert.deepEqual(geometry,{overflow:0,rows:1,hints:6},'folded settings at '+width+' '+JSON.stringify(geometry));
    }
    await page.click('.defaults .fold');
    assert(await page.isVisible('#pref-defaultPolicy'));
    assert(await page.isHidden('.defaults .fold-summary'));
    await page.setViewportSize({width:390,height:844});
    await gotoUrl('http://yuzip.test/index.html?path=/vol1/1000/pick.zip',{waitUntil:'networkidle'});
    await page.waitForSelector('.tree-row');
    assert(await page.locator('.tree-row').count() < 100);
    assert.equal(await page.inputValue('#archive-fmt'),'zip');
    await page.check('#once-keep');
    await page.click('#tab-settings');
    assert.equal(await page.locator('.card.folded').count(),5);
    await page.click('.card:has(#set-auto-password) .fold');
    await page.check('#set-auto-password');
    await page.waitForFunction(() => document.querySelector('#save-state').textContent==='已保存');
    await page.click('#tab-extract');
    assert(await page.isChecked('#once-keep'));
    await page.uncheck('#sel-all');
    assert(await page.isDisabled('#btn-extract'));
    await page.check('#sel-all');
    await page.fill('#tree-search','029999');
    // 本地树搜索改为 120ms 防抖，需等过滤结果应用后再操作全选。
    await page.waitForFunction(() => document.getElementById('select-label').textContent === '全选结果');
    await page.uncheck('#sel-all');
    await page.fill('#tree-search','');
    await page.waitForFunction(() => document.getElementById('select-label').textContent === '全选');
    assert.match(await page.textContent('#sel-count'),/29999/);
    const cta = await page.locator('#btn-extract').boundingBox();
    assert(cta.y + cta.height <= (await page.locator('#tab-extract').boundingBox()).y);
    await page.setViewportSize({width:1366,height:768});
    await Promise.all([page.waitForResponse('**/api/extract'), page.waitForResponse('**/api/jobs?**'),
      page.click('#btn-extract')]);
    await page.waitForSelector('#panel-tasks:not([hidden])');
    assert(await page.isHidden('#panel-extract'));
    assert.equal(await page.textContent('#tab-tasks').then(t => t.includes('任务')), true);
    assert.equal(submitted.options.keepOriginal,true);
    assert.deepEqual(submitted.selection,{id:'test-ref',ids:[29999],exclude:true});
    assert(!('members' in submitted));
    paged = true;
    await page.setViewportSize({width:390,height:844});
    await gotoUrl('http://yuzip.test/index.html?path=/vol1/1000/big.zip',{waitUntil:'networkidle'});
    await page.click('#page-next');
    await page.waitForFunction(() => document.querySelector('#page-range').textContent.startsWith('201'));
    await page.locator('.tree-row input').first().uncheck();
    await page.fill('#tree-search','3100');
    await page.waitForFunction(() => document.querySelectorAll('.tree-row').length === 1);
    await page.click('.path-details');
    assert.match(await page.textContent('#alert-message'),/3100/);
    await page.click('#alert-ok');
    await page.uncheck('.tree-row input');
    assert.match(await page.textContent('#sel-count'),/3198/);
    await page.selectOption('#policy','overwrite');
    await page.click('#preview-files');
    await page.waitForSelector('#alert-modal:not([hidden])');
    assert.match(await page.textContent('#alert-message'),/file.txt/);
    await page.click('#alert-ok');
    await Promise.all([page.waitForResponse('**/api/extract'), page.waitForResponse('**/api/jobs?**'),
      page.click('#btn-extract')]);
    assert.deepEqual(submitted.selection,{id:'page-ref',ids:[200,3100],exclude:true});
    await page.click('#tab-tasks');
    await page.click('#restore-list button');
    await checkConfirmation('核对恢复清单','恢复旧文件');
    assert.equal(recovered,false);
    await page.click('#size-confirm-ok');
    await page.waitForSelector('#alert-modal:not([hidden])');
    assert.match(await page.textContent('#alert-message'),/before.txt.恢复/);
    assert.equal(recovered,true);
    await page.click('#alert-ok');
    await page.click('#tab-extract');
    await page.waitForLoadState('networkidle');
    await page.addInitScript(() => {
      Object.defineProperty(navigator,'userAgent',{value:'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148'});
    });
    // 明确从浅色切换到深色，独立于前面的首屏用例最终使用的设备外观。
    await page.emulateMedia({colorScheme:'light'});
    await gotoUrl('http://yuzip.test/index.html?mobileHost=1',{waitUntil:'networkidle'});
    assert.equal(await mode(),'dark');
    assert.equal(await page.evaluate(() => !!window.subscribed),false,'App 内嵌页不能订阅宿主事件');
    const beforeSwitch = await page.evaluate(() => { window.mode='light'; return window.themeReads; });
    await page.emulateMedia({colorScheme:'dark'});
    await page.waitForFunction(before => window.themeReads > before &&
      document.documentElement.dataset.theme === 'light',beforeSwitch);
    await page.emulateMedia({colorScheme:'light'});
    await page.emulateMedia({colorScheme:'dark'});
    await page.waitForTimeout(450);
    assert.equal(await mode(),'light','固定的飞牛浅色不受设备深色影响');
    await page.evaluate(() => { window.mode='dark'; window.dispatchEvent(new Event('pageshow')); });
    await page.waitForFunction(() => document.documentElement.dataset.theme === 'dark');
    await page.click('#theme-toggle');
    await page.evaluate(() => { window.mode='light'; document.dispatchEvent(new Event('resume')); });
    await page.waitForTimeout(400);
    assert.equal(await mode(),'dark','固定深色不受恢复事件影响');
    await page.click('#theme-toggle');
    await page.click('#theme-toggle');
    assert.equal(await mode(),'light');
    const reads = await page.evaluate(() => { window.mode='dark'; return window.themeReads; });
    await page.waitForTimeout(600);
    assert.equal(await page.evaluate(() => window.themeReads),reads,'前台空闲时不轮询');
    assert.equal(await mode(),'light');
    await page.evaluate(() => document.dispatchEvent(new Event('resume')));
    await page.waitForFunction(() => document.documentElement.dataset.theme === 'dark');
    asked.length = 0;
    grants.clear();
    const pick = async (selector, files) => {
      await page.evaluate(files => { window.pick = files; }, files);
      await page.click(selector);
      await page.waitForSelector(selector+':enabled');
    };
    await page.setViewportSize({width:360,height:750});
    await pick('#btn-pick',['/vol1/u/abc/a.zip','/vol1/u/abc/b.7z','/vol1/shared/c.zip']);
    assert.deepEqual(asked,[]);
    assert.match(await page.textContent('#extract-chips'),/b.7z/);
    await pick('#btn-pick',[]);
    // 真实 fnOS 选择器取消返回通用失败对象：静默取消，不弹报错，也不写入任何路径。
    const chipsBeforeCancel = await page.textContent('#extract-chips');
    await page.evaluate(() => { window.pickResult = {code:1,msg:'Operation failed',data:[]};
      const t = document.getElementById('toast'); t.hidden = true; t.textContent = ''; });
    await pick('#btn-pick',[]);
    assert(await page.isHidden('#toast'),'取消选择器不应弹出报错');
    assert.equal(await page.textContent('#extract-chips'),chipsBeforeCancel);
    await page.evaluate(() => { window.pickResult = null; });
    await pick('#btn-pick',['/vol1/u/拒绝/no.zip']);
    await pick('#btn-pick',['/vol1/u/未确认/no.zip']);
    assert.deepEqual(asked,['/vol1/u/未确认']);
    assert.doesNotMatch(await page.textContent('#extract-chips'),/no.zip/);
    assert(await page.isHidden('#browse-modal'));
    await page.evaluate(()=>{window.legacy=true});
    await pick('#btn-pick',['/vol1/u/abc/a.zip','/vol1/u/abc/b.7z']);
    await pick('#btn-pick',['/vol1/u/abc/sub/d.zip']);
    assert.deepEqual(asked,['/vol1/u/未确认','/vol1/u/abc']);
    await page.evaluate(()=>{window.legacy=false});
    await pick('#btn-pick',['/vol1/u/split/media.7z.001']);
    assert.equal(asked.at(-1),'/vol1/u/split');
    await page.click('#tab-create');
    await pick('#btn-pick-src-dir',['/vol1/u/abcd']);
    assert.deepEqual(await page.evaluate(()=>[window.options.multiple,window.options.directory]),[false,true]);
    await pick('#btn-pick-out',['/vol1/u/拒绝']);
    assert.equal(await page.inputValue('#archive-out'),'');
    await pick('#btn-pick-out',['/vol1/u/out']);
    assert.equal(await page.inputValue('#archive-out'),'/vol1/u/out');
    assert.equal(asked.length,3);
    await page.fill('#src-path','/vol1/u/手输目录\n/vol1/u/文件.txt');
    await page.click('#btn-add-src');
    await page.waitForFunction(()=>document.querySelector('#src-path').value==='');
    assert.deepEqual(asked.slice(3),['/vol1/u']);
    assert(grants.has('/vol1/u') && !files.has('/vol1/u/文件.txt'));
    const manual = ['/vol1/team/Project.2026','/vol1/Backups.2026','/vol1/team/LICENSE','/vol1/LICENSE'];
    const start = asked.length;
    await page.fill('#src-path',manual.join('\n'));
    await page.click('#btn-add-src');
    await page.waitForFunction(()=>document.querySelector('#src-path').value==='');
    assert.deepEqual(asked.slice(start).sort(),['/vol1/team','/vol1/Backups.2026','/vol1/LICENSE'].sort());
    assert(grants.has('/vol1/team') && grants.has(manual[1]) && files.has(manual[3]));
    assert(!asked.includes('/vol1'));
    // 直接开始压缩时，先合并来源与输出目录，不应先弹子目录再补弹父目录。
    const beforeArchive = asked.length;
    await page.fill('#src-path','/vol1/combined/LICENSE\n/vol1/combined/project.2026');
    await page.fill('#archive-out','/vol1/combined/out/archive.zip');
    await Promise.all([page.waitForResponse('**/api/archive'),page.click('#btn-archive')]);
    assert.deepEqual(asked.slice(beforeArchive),['/vol1/combined']);
    await page.waitForSelector('#btn-archive:enabled');
    await Promise.all([page.waitForResponse('**/api/archive'),page.click('#btn-archive')]);
    assert.equal(asked.length,beforeArchive + 1);
    await page.click('#tab-settings');
    assert.equal(await page.locator('#panel-settings .card h2').nth(1).textContent(),'授权管理');
    assert(await page.evaluate(() => {
      const ids = ['set-recursive-depth','set-recursive-limit','set-nested-budget',
        'set-cleanup-nested','set-protect-resources','set-pair-volumes','set-hidden-archives','set-keep-carriers'];
      const nodes = ids.map(id => document.getElementById(id));
      return nodes.every((el,i) => i === 0 ||
        !!(nodes[i-1].compareDocumentPosition(el) & Node.DOCUMENT_POSITION_FOLLOWING));
    }));
    await page.click('.authorizations.folded .fold');
    await page.waitForSelector('#grant-add:enabled');
    // 切回设置时故意卡住列表。已确认的操作仍应可用，迟到的旧快照不能覆盖新增授权。
    await page.click('#tab-tasks');
    const beforeRefresh = grantLists;
    let release;
    const delayed = new Promise(resolve => { release = resolve; });
    await page.route('**/api/authorizations', async route => {
      await delayed;
      await route.fulfill({json:{ok:true,available:false,items:[]}});
    }, {times:1});
    const refreshRequest = page.waitForRequest('**/api/authorizations');
    await page.click('#tab-settings');
    const old = await refreshRequest;
    assert.equal(old.postDataJSON().action,'list');
    assert(await page.isEnabled('#grant-add'),'切回设置不应临时禁用添加个人目录');
    assert(await page.isEnabled('#grant-path'));
    assert(await page.locator('#grant-list button').first().isEnabled());
    await page.click('#tab-create');
    await page.click('#tab-settings');
    const longPath = '/vol1/u/<a>'+'长目录'.repeat(40);
    await pick('#grant-add',[longPath]);
    assert.equal(grantLists,beforeRefresh+1,'连续切回只复用在途请求，添加后必须重新核对');
    const done = page.waitForResponse(response => response.request() === old);
    release();
    await (await done).finished();
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    assert(await page.isEnabled('#grant-add'));
    assert((await page.textContent('#grant-list')).includes(longPath));
    assert.equal(await page.locator('#grant-list a').count(),0);
    assert.equal(await page.locator('#grant-list button').count(),grants.size);
    assert(await page.isHidden('#grant-shared'));
    // 最新列表明确不可用时必须收回操作能力，手动刷新后可恢复。
    await page.route('**/api/authorizations', route =>
      route.fulfill({json:{ok:true,available:false,items:[]}}), {times:1});
    await page.click('#tab-extract');
    await page.click('#tab-settings');
    await page.waitForSelector('#grant-add:disabled');
    assert(await page.isDisabled('#grant-path'));
    console.log('PASS tab refresh preserves grants, coalesces reads, rejects stale snapshots and applies permission changes');
    admin = true;
    await page.click('#grant-refresh');
    await page.waitForSelector('#grant-shared:visible');
    // 设置页个人/共享授权取消同样静默恢复；带具体原因的失败仍要提示。
    await page.evaluate(() => { window.pickResult = {code:1,msg:'Operation failed',data:[]};
      const t = document.getElementById('toast'); t.hidden = true; t.textContent = ''; });
    const grantCount = grants.size;
    await page.click('#grant-add');
    await page.waitForSelector('#grant-add:enabled');
    assert(await page.isHidden('#toast'),'取消个人授权选择不应弹出报错');
    assert.equal(await page.textContent('#grant-status'),'');
    assert.equal(grants.size,grantCount);
    await page.click('#grant-shared');
    await page.waitForSelector('#grant-shared:enabled');
    assert(await page.isHidden('#toast'),'取消共享授权选择不应弹出报错');
    assert.equal(grants.size,grantCount);
    await page.evaluate(() => { window.pickResult = {code:1,msg:'目录不存在',data:[]}; });
    await page.click('#grant-add');
    await page.waitForSelector('#grant-add:enabled');
    await page.waitForSelector('#toast:visible');
    assert.equal(await page.textContent('#toast'),'目录不存在');
    await page.evaluate(() => { window.pickResult = null; });
    await pick('#grant-shared',['/vol1/公共']);
    assert(shared.has('/vol1/公共'));
    await page.fill('#grant-path','/vol1/手动共享');
    await page.click('#grant-shared');
    await page.getByRole('button',{name:'撤销共享授权 /vol1/手动共享',exact:true}).click();
    await checkConfirmation('撤销共享授权','撤销授权');
    await page.click('#size-confirm-ok');
    await page.waitForSelector('#grant-refresh:enabled');
    assert(!shared.has('/vol1/手动共享') && shared.has('/vol1/公共'));
    assert.equal(await page.evaluate(()=>document.body.scrollWidth-document.body.clientWidth),0);
    const revoke = page.getByRole('button',{name:'撤销授权 /vol1/u/abc',exact:true});
    await revoke.click();
    await checkConfirmation('撤销个人授权','撤销授权');
    await page.click('#size-confirm-cancel');
    assert(grants.has('/vol1/u/abc'));
    await revoke.click();
    await page.click('#size-confirm-ok');
    await revoke.waitFor({state:'detached'});
    assert(!grants.has('/vol1/u/abc'));
    assert(grants.has('/vol1/u/abcd'));
    grants.clear(); admin = false;
    await page.click('#grant-refresh');
    await page.waitForSelector('#grant-list button',{state:'detached'});
    await gotoUrl('http://yuzip.test/index.html?path=/vol1/u/来自文件管理器/doc.zip',{waitUntil:'networkidle'});
    assert.equal(asked.at(-1),'/vol1/u/来自文件管理器');
    assert(!asked.includes('/vol1/u/来自文件管理器/doc.zip'));
    assert.match(await page.textContent('#extract-chips'),/doc.zip/);
    await gotoUrl('http://yuzip.test/index.html?path=/vol1/u/拒绝/doc.zip',{waitUntil:'networkidle'});
    assert.equal(await page.textContent('#extract-chips'),'');
    assert.match(await page.textContent('#toast'),/未获得授权，已取消授权/);
    await page.fill('#open-path','/vol1/手输/in.zip');
    await page.click('#btn-list');
    await page.waitForSelector('#btn-extract:enabled');
    assert(grants.has('/vol1/手输') && !files.has('/vol1/手输/in.zip'));
    await page.check('#once-recursive');
    await page.click('#once-nested summary');
    assert(await page.isChecked('#once-protect-resources'));
    assert(await page.isChecked('#once-pair-volumes'));
    assert.match(await page.textContent('#once-nested summary'),/跳过资源目录.*配对分卷/);
    await page.uncheck('#once-protect-resources');
    await page.uncheck('#once-pair-volumes');
    assert.doesNotMatch(await page.textContent('#once-nested summary'),/跳过资源目录|配对分卷/);
    await page.fill('#extract-dest','/vol1/指定输出');
    if (await page.isChecked('#once-keep')) await page.uncheck('#once-keep');
    const before = deleteChecks;
    submitted = null;
    denyDelete = true;
    await page.click('#btn-extract');
    await page.waitForSelector('#alert-modal:not([hidden])');
    assert.match(await page.textContent('#alert-message'),/保留原包/);
    assert.equal(deleteChecks,before + 1);
    assert.equal(submitted,null);
    assert(grants.has('/vol1/指定输出') && grants.has('/vol1/手输'));
    await page.click('#alert-ok');
    await page.check('#once-keep');
    await Promise.all([page.waitForResponse('**/api/extract'), page.waitForResponse('**/api/jobs?**'),
      page.click('#btn-extract')]);
    assert.equal(deleteChecks,before + 1);
    assert(submitted.options.keepOriginal);
    assert.equal(submitted.options.recursiveExtract,true);
    assert.equal(submitted.options.protectResources,false);
    assert.equal(submitted.options.pairVolumes,false);
    // 压缩摘要回归：设压缩密码后 packSummary 必须走 capabilities()，不能抛 archiveCaps ReferenceError。
    await page.click('#tab-create');
    await page.selectOption('#archive-fmt','7z');
    await page.fill('#src-path','/vol1/u/摘要来源.txt');
    await page.click('#btn-add-src');
    await page.waitForFunction(()=>document.querySelector('#src-path').value==='');
    assert.doesNotMatch(await page.textContent('#pack-summary'),/加密并隐藏文件名|加密内容/);
    const errorsBeforeArchivePwd = errors.length;
    await page.click('#btn-archive-pwd');
    await page.fill('#pwd-input','summary-pass');
    await page.click('#pwd-ok');
    assert.match(await page.textContent('#pack-summary'),/加密并隐藏文件名/);
    await page.selectOption('#archive-fmt','zip');
    assert.match(await page.textContent('#pack-summary'),/加密内容/);
    assert.deepEqual(errors.slice(errorsBeforeArchivePwd),[],'压缩密码与摘要不应产生页面错误（原 archiveCaps ReferenceError）');
    console.log('PASS archive password summary for 7z and zip without ReferenceError');
    console.log('PASS direct file and folder grants, manual input, old host, shared administration, revoke, per-task options and delete preflight');
    await page.click('#tab-tasks');
    const downloadIntro = await page.locator('#download-body > p.hint').first().textContent();
    assert.match(downloadIntro, /多个监控同时命中同一压缩包时，按列表从上到下的顺序由排在前面的监控优先处理/);
    assert.match(downloadIntro, /检测按钮用于检测与对应下载器的连接状态/);
    assert.doesNotMatch(downloadIntro, /约每.*秒|全量读取完成记录/);
    assert.equal(await page.locator('#download-refresh').count(),0);
    assert.equal(await page.isVisible('#download-body'),true);
    assert.equal(await page.textContent('#download-toggle'),'收起');
    await page.click('#download-toggle');
    assert.equal(await page.isVisible('#download-body'),false);
    assert.equal(await page.textContent('#download-toggle'),'展开');
    await page.click('#download-toggle');
    assert.equal(await page.isVisible('#download-body'),true);
    assert.equal(await page.textContent('#download-toggle'),'收起');
    await page.click('#download-auth');
    await page.waitForFunction(() => document.querySelector('#download-notice').textContent.includes('授权范围异常'));
    assert.equal(await page.getAttribute('#download-url','href'),null);
    loginURL = '/signin?scope=trim.download.all%20trim.baidu_netdisk.all';
    await page.click('#download-auth');
    await page.waitForSelector('#download-url:visible');
    assert.equal(await page.getAttribute('#download-url','href'),'http://yuzip.test' + loginURL);
    assert.match(await page.innerText('#download-consent'),/飞牛 AI Agent.*按需勾选.*无需授予其他权限/);
    await page.fill('#download-code','test-code');
    await page.click('#download-connect');
    await page.waitForFunction(() => !document.getElementById('download-limited').hidden &&
      document.getElementById('download-unavailable').textContent.includes('任务列表格式'));
    assert.equal(await page.locator('#download-alert').count(),0);
    assert.match(await page.textContent('#download-unavailable'), /飞牛下载中心 · 任务列表格式[\s\S]*百度网盘 · 网关拒绝访问/);
    assert.match(await page.textContent('#download-summary'), /等待检测/);
    assert.equal(await page.isVisible('#download-new'),false);
    assert.equal(await page.isVisible('#download-logout'),true);
    await page.click('#download-logout');
    await checkConfirmation('断开下载联动','断开');
    await page.click('#size-confirm-cancel');
    await page.click('#download-test-baidu');
    await page.waitForFunction(() => document.querySelector('#download-notice').textContent.includes('百度网盘连接正常'));
    assert.match(await page.textContent('#download-notice'), /百度网盘连接正常；检测不会触发解压/);
    assert.doesNotMatch(await page.textContent('#download-notice'), /返回 7 条|确认完成|重复任务|尚未核对路径和文件/);
    const baiduProbeReport = await page.textContent('#download-report');
    assert.match(baiduProbeReport, /完成列表：共 7 条（已完成 5 条、其他状态 2 条）[\s\S]*无读取权限 2 个；文件已不存在 1 个/);
    assert.doesNotMatch(baiduProbeReport, /name 为|targetPath|savePath|size 为|status=|failCode|处理条件/);
    assert.equal(await page.locator('#download-alert').count(),0);
    assert.equal(await page.locator('#download-diagnostics').count(),0);
    assert.equal(await page.locator('#download-diagnose-baidu').count(),0);
    // 检测请求进行中保留已有提示、报告和列表位置，不清空导致闪烁/跳动。
    let releaseProbe;
    probeHold = new Promise(resolve => { releaseProbe = resolve; });
    const probeReached = new Promise(resolve => { probeHit = resolve; });
    const clickingFnos = page.click('#download-test-fnos');
    await probeReached;
    const snapshotProbe = () => page.evaluate(() => {
      const notice = document.getElementById('download-notice');
      const report = document.getElementById('download-report');
      const list = document.getElementById('download-list');
      return {notice:notice.textContent, report:report.textContent,
        noticeHeight:Math.round(notice.getBoundingClientRect().height),
        reportHeight:Math.round(report.getBoundingClientRect().height),
        listTop:Math.round(list.getBoundingClientRect().top)};
    });
    const probeBefore = await snapshotProbe();
    assert.match(probeBefore.notice, /百度网盘连接正常/);
    assert.match(probeBefore.report, /完成列表：共 7 条/);
    assert(probeBefore.noticeHeight > 0 && probeBefore.reportHeight > 0);
    await page.waitForTimeout(120);
    assert.deepEqual(await snapshotProbe(), probeBefore, '检测请求期间不应清空提示/报告或移动列表');
    releaseProbe();
    probeHold = null;
    probeHit = null;
    await clickingFnos;
    await page.waitForFunction(() => document.querySelector('#download-notice').textContent.includes('飞牛下载中心连接正常'));
    assert.match(await page.textContent('#download-notice'), /飞牛下载中心连接正常；检测不会触发解压/);
    const fnosProbeReport = await page.textContent('#download-report');
    assert.match(fnosProbeReport, /任务列表：共 2 条（已完成 1 条、出错 1 条）[\s\S]*可读取压缩包 1 个/);
    assert.doesNotMatch(fnosProbeReport, /name 为|save_dir|completion_time|size 为|state=|error_code|处理条件/);
    assert.equal(await page.isVisible('#download-interval-row'),true);
    await page.fill('#download-interval','9');
    await page.dispatchEvent('#download-interval','change');
    await page.waitForFunction(() => document.querySelector('#download-notice').textContent.includes('检查间隔已保存'));
    assert.equal(checkInterval,9);
    await page.fill('#download-interval','0');
    await page.dispatchEvent('#download-interval','change');
    await page.waitForFunction(() => document.querySelector('#download-interval-status').textContent.includes('检查间隔'));
    assert.equal(checkInterval,9);
    await page.fill('#download-interval','9');
    await page.dispatchEvent('#download-interval','change');
    await page.waitForFunction(() => document.querySelector('#download-notice').textContent.includes('检查间隔已保存') &&
      !document.querySelector('#download-interval-status').textContent);
    assert.equal(monitors.length,0);
    await page.click('#download-new');
    assert.equal(await page.isChecked('#download-follow'),false);
    assert.equal(await page.isChecked('#download-delete'),false);
    assert.equal(await page.isChecked('#download-provider-fnos'),true);
    assert.equal(await page.isChecked('#download-provider-baidu'),true);
    assert.equal(await page.isDisabled('#download-recursive'),true);
    assert.equal(await page.isVisible('#download-full-hint'),true);
    assert.match(await page.innerText('#download-full-hint'),/全部下载.*仅处理当前账号有读写权限的目录/);
    await page.evaluate(() => { window.noPickGrant = true; });
    await pick('#download-pick-source',['/vol1/收件']);
    assert.equal(asked.at(-1),'/vol1/收件');
    assert.equal(checks.at(-1).field,'source');
    await page.evaluate(() => { window.noPickGrant = false; });
    assert.equal(await page.isDisabled('#download-recursive'),false);
    assert.equal(await page.isVisible('#download-full-hint'),false);
    await pick('#download-pick-dest',['/vol2/只读']);
    assert.match(await page.innerText('#download-dest-status'),/不可写/);
    assert.equal(await page.inputValue('#download-dest'),'');
    assert.equal(await page.isVisible('#download-seed-row'),true);
    assert.equal(await page.inputValue('#download-seed-policy'),'keep');
    await page.selectOption('#download-seed-policy','skip');
    await page.check('#download-follow');
    assert.equal(await page.isVisible('#download-custom'),false);
    const beforeSave = asked.length;
    await page.click('#download-save');
    await page.waitForSelector('#download-list article');
    assert.equal(monitors[0].followGlobal,true);
    assert.equal(checks.at(-1).dest,'');
    assert.equal(asked.length,beforeSave);
    assert.equal(monitors[0].dest,'');
    assert.equal(monitors[0].recursive,true);
    assert.deepEqual(monitors[0].providers,['fnos','baidu']);
    assert.equal(monitors[0].seedPolicy,'skip');
    assert.match(await page.locator('#download-list article').first().innerText(),/BT 做种：等待做种完成后再处理/);
    assert.equal(await page.locator('#download-seed-policy option[value=skip]').textContent(),'等待做种完成后再处理');
    assert.equal(await page.locator('#download-seed-policy option[value=normal]').textContent(),'解压并按监控的删除原包设置');
    assert.equal(await page.locator('#download-priority-hint').count(),0);
    await page.locator('#download-list article').first().getByText('编辑').click();
    assert.equal(await page.isVisible('#download-seed-row'),true);
    assert.equal(await page.inputValue('#download-seed-policy'),'skip');
    await page.click('#download-cancel');
    await page.click('#download-new');
    await page.uncheck('#download-provider-fnos');
    assert.equal(await page.isVisible('#download-seed-row'),false);
    assert.equal(await page.isChecked('#download-provider-baidu'),true);
    await page.fill('#download-source','/vol1/网盘');
    await page.fill('#download-dest','/vol2/只读');
    await page.click('#download-save');
    await page.waitForSelector('#download-form-error:visible');
    assert.equal(monitors.length,1);
    await page.fill('#download-dest','/vol2/解包');
    await page.uncheck('#download-recursive');
    await page.check('#download-password');
    await page.check('#download-delete');
    await page.check('#download-nested');
    await page.check('#download-hidden');
    await page.check('[data-dl=keepHiddenCarriers]');
    await page.fill('[data-dl=recursiveLimit]','36');
    await page.selectOption('#download-threads','2');
    assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    await page.click('#download-save');
    await page.waitForFunction(() => document.querySelectorAll('#download-list article').length === 2);
    assert.deepEqual(asked.slice(beforeSave).sort(),['/vol1/网盘','/vol2/解包']);
    assert.deepEqual(monitors[1].providers,['baidu']);
    assert.match(await page.locator('#download-priority-hint').textContent(),/多个监控同时命中同一压缩包.*上移.*下移/);
    assert.match(await page.locator('#download-list article').first().getByText('上移').getAttribute('title'),/提高优先级/);
    assert.equal(monitors[1].recursive,false);
    assert.equal(monitors[1].options.recursiveLimit,36);
    assert.equal(monitors[1].options.keepHiddenCarriers,true);
    assert.equal(monitors[1].options.defaultThreads,'2');
    assert.equal(monitors[1].options.autoPassword,true);
    assert.equal(checks.at(-1).deleteOriginal,true);
    // 相同监控目录、输出目录和下载器选择的项目不能重复添加；重复在本地拦截，不显示权限确认进度或额外校验。
    await page.click('#download-new');
    await page.fill('#download-source','/vol1/收件');
    const duplicateChecks = checks.length, duplicateLists = downloadLists;
    await page.click('#download-save');
    await page.waitForSelector('#download-form-error:visible');
    assert.match(await page.textContent('#download-form-error'), /已存在相同的监控任务/);
    assert.equal(monitors.length,2);
    assert.equal(checks.length,duplicateChecks);
    assert.equal(downloadLists,duplicateLists);
    assert.equal(await page.textContent('#download-notice'),'');
    await page.click('#download-cancel');
    // 上移/下移调整优先级；移动不改变项目内容。
    await page.locator('#download-list article').last().getByText('上移').click();
    await page.waitForFunction(() => document.querySelectorAll('#download-list article')[0].textContent.includes('仅本层'));
    assert.deepEqual(monitors[0].providers,['baidu']);
    await page.locator('#download-list article').first().getByText('下移').click();
    await page.waitForFunction(() => document.querySelectorAll('#download-list article')[1].textContent.includes('仅本层'));
    assert.deepEqual(monitors[0].providers,['fnos','baidu']);
    await page.locator('#download-list article').last().getByText('编辑').click();
    assert.equal(await page.inputValue('[data-dl=recursiveLimit]'),'36');
    assert(await page.isChecked('#download-delete'));
    assert.equal(await page.isChecked('#download-provider-fnos'),false);
    assert.equal(await page.isChecked('#download-provider-baidu'),true);
    assert.equal(await page.isVisible('#download-seed-row'),false);
    await page.click('#download-cancel');
    // 补查历史不先弹确认框；立即扫描后把检测结果和候选压缩包一起放入弹窗，勾选确认后才生成任务。
    await page.locator('#download-list article').first().getByText('补查历史').click();
    await page.waitForSelector('#download-history-modal:visible');
    assert.equal(await page.isVisible('#size-confirm-modal'),false);
    assert.match(await page.textContent('#download-history-report'), /飞牛下载中心 · 发现 2 个可添加的压缩包[\s\S]*共 2 个可添加的压缩包.*按当前监控策略处理/);
    assert.doesNotMatch(await page.textContent('#download-history-report'), /保留原包，重名自动另存|任务列表|文件核对|字段可用性|state=/);
    assert.equal(await page.locator('#download-history-list input[type=checkbox]').count(),2);
    assert(await page.locator('#download-history-list input[type=checkbox]').evaluateAll(els => els.every(el => el.checked)),
      '打开补查历史时默认全选');
    assert.equal(await page.isVisible('#download-history-tools'), true);
    assert.equal(await page.textContent('#download-history-select-all'), '全选');
    assert.equal(await page.textContent('#download-history-select-none'), '取消全选');
    assert.match(await page.textContent('#download-history-list'), /待补查\.zip[\s\S]*待补查2\.zip/);
    const historyBox = await page.locator('#download-history-list .history-item').first().boundingBox();
    const checkBox = await page.locator('#download-history-list .history-item input[type=checkbox]').first().boundingBox();
    const pathBox = await page.locator('#download-history-list .history-item .history-path').first().boundingBox();
    assert(pathBox.x > checkBox.x && pathBox.y < checkBox.y + checkBox.height,
      '补查历史的选择框与路径应在同一行');
    assert(historyBox.height < 48, '补查历史条目不应因选择框换行而增高');
    assert.equal(historyAdded.length,0);
    await page.click('#download-history-select-none');
    assert(await page.locator('#download-history-list input[type=checkbox]').evaluateAll(els => els.every(el => !el.checked)));
    await page.click('#download-history-ok');
    assert.match(await page.textContent('#download-history-error'), /请选择/);
    await page.click('#download-history-select-all');
    assert(await page.locator('#download-history-list input[type=checkbox]').evaluateAll(els => els.every(el => el.checked)));
    await page.locator('#download-history-list input[type=checkbox]').nth(1).uncheck();
    await page.click('#download-history-ok');
    await page.waitForSelector('#download-history-modal',{state:'hidden'});
    assert.equal(historyAdded.length,1);
    assert.deepEqual(historyAdded[0].ids,['0']);
    assert.equal(historyAdded[0].token,'hist-token');
    assert.match(await page.textContent('#download-notice'), /已添加 1 个解压任务/);
    assert.equal(monitors.length,2);
    await page.locator('#download-list article').first().getByText('暂停').click();
    await page.waitForSelector('#download-list button:text("启用")');
    // 启用失败只在浮层提示，不清空原有提示或移动列表。
    failResume = true;
    await page.evaluate(() => {
      window.__resumeSnapshot = () => {
        const notice = document.getElementById('download-notice');
        const list = document.getElementById('download-list');
        return {notice:notice.textContent, noticeHeight:Math.round(notice.getBoundingClientRect().height),
          listTop:Math.round(list.getBoundingClientRect().top)};
      };
      window.__resumeInitial = window.__resumeSnapshot();
      window.__resumeEvents = [];
      window.__resumeMo = new MutationObserver(() => {
        const snap = window.__resumeSnapshot();
        const last = window.__resumeEvents[window.__resumeEvents.length - 1];
        if (!last || JSON.stringify(last) !== JSON.stringify(snap)) window.__resumeEvents.push(snap);
      });
      window.__resumeMo.observe(document.getElementById('download-panel'),
        {subtree:true,childList:true,characterData:true,attributes:true});
    });
    await page.locator('#download-list article').first().getByText('启用').click();
    await page.waitForFunction(() => document.querySelector('#toast').textContent.includes('启用监控失败'));
    await page.waitForTimeout(120);
    const resumeFailure = await page.evaluate(() => {
      window.__resumeMo.disconnect();
      return {initial:window.__resumeInitial, events:window.__resumeEvents,
        toast:document.getElementById('toast').textContent};
    });
    assert.equal(resumeFailure.initial.notice, '');
    assert.match(resumeFailure.toast, /启用监控失败：监控目录权限已失效/);
    assert(resumeFailure.events.every(e => JSON.stringify(e) === JSON.stringify(resumeFailure.initial)),
      '启用失败不应清空提示或移动列表');
    assert.match(await page.locator('#download-list article').first().innerText(), /已暂停/);
    assert.equal(await page.locator('#download-panel[aria-busy]').count(), 0);
    failResume = false;
    await page.locator('#download-list article').first().getByText('移除').click();
    await checkConfirmation('移除监控','移除');
    await page.click('#size-confirm-ok');
    await page.waitForFunction(() => document.querySelectorAll('#download-list article').length === 1);
    await page.click('#download-new');
    await page.fill('#download-source','/vol1/草稿');
    downloadSnapshot = {revision:'expired',connected:true,providerErrors:{fnos:'下载中心未授权'},
      rules:monitors.map(m => ({...m,checked:1710100000,error:'百度网盘 · 飞牛授权失效，请重新授权',
        summary:'飞牛下载中心 · 任务列表 2 条\n百度网盘 · 完成列表返回 1 条',
        last:'本次检查 1 条完成记录'}))};
    await page.waitForFunction(() => !document.getElementById('download-limited').hidden &&
      document.getElementById('download-unavailable').textContent.includes('下载中心未授权'));
    assert.equal(await page.locator('#download-alert').count(),0);
    assert.match(await page.textContent('#download-list article'), /检查失败[\s\S]*百度网盘 · 飞牛授权失效[\s\S]*飞牛下载中心 · 任务列表 2 条/);
    const detailLines = await page.locator('#download-list article').first().locator('.download-detail').evaluateAll(els => els.map(el => ({text:el.textContent, red:el.classList.contains('download-error')})));
    assert.deepEqual(detailLines.map(x => x.text), ['最近检查 ' + new Date(1710100000 * 1000).toLocaleString(),
      '百度网盘 · 飞牛授权失效，请重新授权','飞牛下载中心 · 任务列表 2 条','百度网盘 · 完成列表返回 1 条',
      '本次检查 1 条完成记录']);
    assert.deepEqual(detailLines.map(x => x.red), [false,true,false,false,false]);
    assert.equal(await page.locator('#download-list article').first().locator('.download-details.download-error').count(),0);
    assert.match(await page.textContent('#download-summary'),/1 项异常/);
    assert.equal(await page.inputValue('#download-source'),'/vol1/草稿');
    assert.match(await page.textContent('#download-available'),/百度网盘/);
    assert.equal(await page.isDisabled('#download-provider-fnos'),true);
    assert.equal(await page.isChecked('#download-provider-fnos'),false);
    assert.equal(await page.isChecked('#download-provider-baidu'),true);
    await page.click('#download-cancel');
    await page.click('#download-new');
    assert.equal(await page.isChecked('#download-provider-fnos'),false);
    assert.equal(await page.isDisabled('#download-provider-fnos'),true);
    assert.equal(await page.isChecked('#download-provider-baidu'),true);
    downloadSnapshot = {revision:'ok',connected:true,rules:monitors};
    await page.waitForFunction(() => document.getElementById('download-limited').hidden);
    await page.click('#download-cancel');
    assert.equal(monitors[0].dest,'/vol2/解包');
    console.log('PASS download authorization, picker, manual paths, separate rules and pause/remove');
    // 全盘下载监控：不填监控目录，只处理有读写权限的下载；可选单个或多个下载器。
    await page.click('#download-new');
    assert.equal(await page.isChecked('#download-provider-fnos'),true);
    assert.equal(await page.isChecked('#download-provider-baidu'),true);
    assert.equal(await page.isDisabled('#download-recursive'),true);
    assert.equal(await page.isChecked('#download-recursive'),true);
    assert.equal(await page.isVisible('#download-full-hint'),true);
    await page.uncheck('#download-provider-baidu');
    await page.fill('#download-dest','/vol2/解包');
    await page.click('#download-save');
    await page.waitForFunction(() => document.querySelectorAll('#download-list article').length === 2);
    const fullRule = monitors.at(-1);
    assert.deepEqual(fullRule.providers,['fnos']);
    assert.equal(fullRule.source,'');
    assert.equal(fullRule.recursive,true);
    assert.equal(fullRule.dest,'/vol2/解包');
    assert.equal(checks.at(-1).field,undefined);
    assert.equal(checks.at(-1).source,'');
    assert.match(await page.locator('#download-list article').last().innerText(),/全盘下载/);
    assert.match(await page.locator('#download-list article').last().innerText(),/仅处理有读写权限的目录/);
    await page.locator('#download-list article').last().getByText('移除').click();
    await checkConfirmation('移除监控','移除');
    await page.click('#size-confirm-ok');
    await page.waitForFunction(() => document.querySelectorAll('#download-list article').length === 1);
    // 界面文字按配置的检查间隔与下一轮检查时间刷新，不再落后于任务轮询的空闲退避。
    downloadSnapshot = null;
    autoPoll = true;
    await page.click('#tab-extract');
    await page.click('#tab-tasks');
    await page.waitForFunction(() => document.getElementById('download-list').textContent.includes('轮询 1'));
    await page.waitForFunction(() => document.getElementById('download-list').textContent.includes('轮询 2'));
    assert.equal(pollTimes.length, 2);
    assert(pollTimes[1] - pollTimes[0] >= 900 && pollTimes[1] - pollTimes[0] < 2200,
      '检查间隔 1 秒时界面应在下一轮检查后刷新');
    autoPoll = false;
    await page.click('#tab-extract');
    await page.click('#tab-tasks');
    await page.waitForFunction(() => !document.getElementById('download-list').textContent.includes('轮询 '));
    console.log('PASS download full-disk monitor UI, provider checkboxes and responsive layout');
    const complete = {done:true,ok:true,progress:100,state:'success',clearable:true};
    const dest = '/vol1/解压 结果/资料.2026';
    const archiveDir = '/vol2/归档 #1';
    taskRows = [
      {...complete,id:'unpack',kind:'extract',result:{dest,files:1}},
      {...complete,id:'pack',kind:'archive',result:{output:archiveDir+'/test.7z.001',volumes:2}},
      {...complete,id:'test',kind:'test',result:{output:'7z log'}},
    ];
    for (const mobile of [false,true]) {
      await page.setViewportSize({width:mobile ? 390 : 1366,height:820});
      await gotoUrl('http://yuzip.test/index.html' + (mobile ? '?mobileHost=1' : ''),{waitUntil:'networkidle'});
      await page.click('#tab-tasks');
      const unpack = page.locator('[data-id=unpack] .open-folder');
      const pack = page.locator('[data-id=pack] .open-folder');
      await unpack.waitFor({state:'visible'});
      assert.equal(await page.getByRole('button',{name:'打开文件夹'}).count(),2);
      assert.equal(await page.getByRole('button',{name:'复制路径'}).count(),0);
      await unpack.click();
      await pack.click();
      assert.deepEqual(await page.evaluate(()=>window.openedFolders),[dest,archiveDir]);
      await page.evaluate(()=>{window.refuseFolder=true});
      await unpack.click();
      await page.waitForFunction(()=>document.querySelector('#toast').textContent.includes('目录已移动'));
      assert(await unpack.isEnabled());
    }
    console.log('PASS desktop and mobile file manager, extract folder, archive parent and host refusal');

    // 首次进入设置页不再因密码库/授权晚到而整体下移；批量解压时嵌套选项紧跟外层开关并同列排列。
    await page.setViewportSize({width:1366,height:820});
    await gotoUrl('http://yuzip.test/index.html',{waitUntil:'networkidle'});
    await page.waitForFunction(() => document.getElementById('vault-count').textContent === '1 / 200' &&
      !document.getElementById('grant-add').disabled);
    await page.click('#tab-settings');
    const top1 = await page.evaluate(() => document.querySelector('#panel-settings .authorizations').getBoundingClientRect().top);
    await page.waitForTimeout(150);
    const top2 = await page.evaluate(() => document.querySelector('#panel-settings .authorizations').getBoundingClientRect().top);
    assert.equal(top1,top2,'首次进入设置页授权卡片不应跳变');
    await page.click('#tab-extract');
    await page.fill('#open-path','/vol1/u/批量/一.zip\n/vol1/u/批量/二.zip');
    await page.waitForSelector('#list-card.batch-mode');
    await page.check('#once-recursive');
    await page.click('#once-nested summary');
    const batchLayout = await page.evaluate(() => {
      const rect = id => document.getElementById(id).getBoundingClientRect();
      const recursive = document.getElementById('once-recursive').closest('label').getBoundingClientRect();
      const nested = rect('once-nested'), keep = document.getElementById('once-keep').closest('label').getBoundingClientRect();
      const policy = rect('policy');
      return {recursive:[recursive.left,recursive.top,recursive.right,recursive.bottom],
        nested:[nested.left,nested.top,nested.right,nested.bottom],
        keep:[keep.left,keep.top,keep.right,keep.bottom], policyLeft:policy.left};
    });
    assert(Math.abs(batchLayout.nested[0] - batchLayout.recursive[0]) < 2,'嵌套设置应与解压内层压缩包同列');
    assert(batchLayout.nested[1] >= batchLayout.recursive[3] - 1,'嵌套设置应紧跟在解压内层压缩包下方');
    assert(Math.abs(batchLayout.keep[0] - batchLayout.recursive[0]) < 2,'保留原包开关应与嵌套设置同列');
    assert(batchLayout.keep[1] >= batchLayout.nested[3] - 1,'保留原包开关应在嵌套设置之后');
    assert(batchLayout.policyLeft < batchLayout.recursive[0],'普通字段与嵌套开关应分列');
    console.log('PASS first settings open stays stable and batch nested options stay grouped');

    // 首刷无 jobParams 也要提示待处理任务，等待批次收尾的外包不能提前记为完成。
    const pending = {id:'outer',kind:'extract',title:'外包',done:true,ok:true,clearable:false,state:'settling'};
    const waiting = {kind:'extract',done:true,ok:false,state:'waiting'};
    taskRows = [pending,{...waiting,id:'password',needPassword:true}];
    await gotoUrl('http://yuzip.test/index.html',{waitUntil:'networkidle'});
    await page.waitForSelector('#pwd-modal:visible');
    await page.click('#pwd-cancel');
    const outer = page.locator('[data-id=outer] .task-status');
    assert.equal(await outer.textContent(),'等待批次收尾');
    taskRows = [{...pending,state:'success',clearable:true}];
    await page.waitForFunction(()=>document.querySelector('[data-id=outer] .task-status')?.textContent==='完成');
    assert.match(await page.textContent('#toast'),/任务完成.*外包/);
    taskRows = [{...waiting,id:'size',needConfirm:true,error:'体积超限'}];
    recovered = false;
    failConfirmOnce = true;
    await reloadPage({waitUntil:'networkidle'});
    await checkConfirmation('体积超限提醒','继续解压',true);
    // 在超限窗口尚未关闭时排入普通确认，消息、按钮和说明都要随队列切换。
    await page.locator('#restore-list button').evaluate(btn => btn.click());
    await checkConfirmation('体积超限提醒','继续解压',true);
    await Promise.all([page.waitForResponse('**/api/resolve-confirm'),page.click('#size-confirm-ok')]);
    await checkConfirmation('核对恢复清单','恢复旧文件');
    await page.click('#size-confirm-cancel');
    assert.equal(recovered,false);
    await page.click('#tab-tasks');
    await page.click('[data-id=size] .task-confirm');
    await checkConfirmation('体积超限提醒','继续解压',true);
    console.log('PASS size warning isolated from recovery and permission confirmations, queue and retry');
    await page.click('#size-confirm-ok');
    await page.waitForSelector('#pwd-modal:visible');
    await page.click('#pwd-cancel');
    await page.click('#tab-create');
    await page.selectOption('#archive-fmt','zip');
    await page.click('#btn-archive-pwd');
    await page.fill('#pwd-input','test-only');
    await page.click('#pwd-ok');
    assert.match(await page.textContent('#pack-summary'),/加密内容/);
    await page.selectOption('#archive-fmt','7z');
    assert.match(await page.textContent('#pack-summary'),/加密并隐藏文件名/);
    console.log('PASS first-sync prompts, batch settlement, password after confirmation and encrypted summary');

    // 密码库条目编码、密码弹窗显示模式中文输入与改编码联动。
    vaultDb.push(
      {id:'gbk',label:'GBK常用',password:'库密码',encoding:'gbk'},
      {id:'cn-gbk',label:'中文GBK',password:'中文密码',encoding:'gbk'},
    );
    vaultCalls.length = 0;
    await page.click('#tab-extract');
    await gotoUrl('http://yuzip.test/index.html',{waitUntil:'networkidle'});
    await page.waitForFunction(n => document.getElementById('vault-count').textContent === n + ' / 200',vaultDb.length);
    if (await page.isVisible('#pwd-modal')) await page.click('#pwd-cancel');
    await page.click('#tab-settings');
    const vaultCard = page.locator('#panel-settings .card').filter({has:page.locator('#vault-list')});
    if (await vaultCard.evaluate(el => el.classList.contains('folded'))) await vaultCard.locator('.fold').click();
    const vaultRows = await page.locator('#vault-list .vault-row').allInnerTexts();
    assert(vaultRows.some(t => t.includes('GBK常用') && t.includes('GBK')),'非 UTF-8 条目应显示编码标识');
    await page.fill('#vault-pass','新增中文');
    await page.selectOption('#vault-encoding','big5');
    await page.fill('#vault-label','新增条');
    await page.click('#btn-vault-add');
    await page.waitForFunction(() => [...document.querySelectorAll('#vault-list .vault-row')].some(r => r.textContent.includes('新增条')));
    assert.deepEqual(vaultCalls.find(c => c.action === 'save' && c.label === '新增条'),
      {action:'save',password:'新增中文',label:'新增条',encoding:'big5'});
    await page.locator('#vault-list .vault-row').filter({hasText:'新增条'}).locator('button[title="修改"]').click();
    await page.waitForSelector('#vault-edit-modal:visible');
    assert.equal(await page.inputValue('#vault-edit-encoding'),'big5');
    await page.selectOption('#vault-edit-encoding','gb18030');
    await page.click('#vault-edit-save');
    await page.waitForFunction(() => document.getElementById('vault-edit-modal').hidden);
    assert(vaultCalls.some(c => c.action === 'update' && c.label === '新增条' && c.encoding === 'gb18030'));

    await page.click('#tab-extract');
    await page.click('#btn-set-password');
    await page.waitForSelector('#pwd-modal:visible');
    await page.selectOption('#pwd-saved','gbk');
    await page.waitForFunction(() => document.getElementById('pwd-encoding').value === 'gbk');
    assert.equal(await page.inputValue('#pwd-input'),'');
    await page.selectOption('#pwd-encoding','');
    await page.waitForFunction(() => document.getElementById('pwd-saved').value === 'ref');
    assert.equal(await page.inputValue('#pwd-input'),'');
    await page.selectOption('#pwd-encoding','cp932');
    await page.waitForFunction(() => document.getElementById('pwd-saved').value === '' &&
      document.getElementById('pwd-input').value === '库密码');
    assert.equal(await page.inputValue('#pwd-encoding'),'cp932');
    assert(await page.isVisible('#pwd-save-wrap'));
    await page.click('#pwd-show');
    assert.equal(await page.getAttribute('#pwd-input','type'),'text');
    await page.fill('#pwd-input','手动中文');
    await page.evaluate(() => {
      const el = document.getElementById('pwd-input');
      el.dispatchEvent(new CompositionEvent('compositionstart',{bubbles:true}));
      el.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,isComposing:true}));
    });
    assert(await page.isVisible('#pwd-modal'),'输入法组词期间回车不应提交密码');
    await page.evaluate(() => document.getElementById('pwd-input').dispatchEvent(new CompositionEvent('compositionend',{bubbles:true})));
    await page.selectOption('#pwd-encoding','gbk');
    await page.check('#pwd-save');
    await page.click('#pwd-ok');
    await page.waitForSelector('#pwd-modal',{state:'hidden'});
    for (let i = 0; i < 80 && !vaultCalls.some(c => c.action === 'save' && c.password === '手动中文'); i++) {
      await page.waitForTimeout(25);
    }
    const manualSave = vaultCalls.find(c => c.action === 'save' && c.password === '手动中文');
    assert(manualSave && manualSave.encoding === 'gbk','手动密码写入密码库应携带弹窗编码');
    console.log('PASS vault encoding, password modal encoding sync and visible Chinese input');

    // 密码库默认时间命名、弹窗备注、自有确认框、统一显示按钮与回车不闪回。
    const timePattern = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/;
    const pwdInputs = ['#pwd-input','#vault-pass','#vault-edit-pass','#backup-pass'];
    for (const id of pwdInputs) {
      assert.equal(await page.getAttribute(id,'autocomplete'),'off',id + ' 不应触发浏览器保存/生成密码建议');
      const btn = id.replace('-input','-show').replace('-pass','-pass-show');
      assert(await page.locator(btn + ' svg').count(),id + ' 应始终带显示密码图标');
    }
    await page.click('#tab-settings');
    const vaultCard2 = page.locator('#panel-settings .card').filter({has:page.locator('#vault-list')});
    if (await vaultCard2.evaluate(el => el.classList.contains('folded'))) await vaultCard2.locator('.fold').click();
    vaultCalls.length = 0;
    const rowsBefore = await page.locator('#vault-list .vault-row').count();
    // 密码库设置框带 X 清除按钮，与显示密码按钮同高。
    assert(await page.isHidden('#vault-pass-clear'));
    await page.fill('#vault-pass','待清除');
    assert(await page.isVisible('#vault-pass-clear'));
    const passShowBox = await page.locator('#vault-pass-show').boundingBox();
    const passClearBox = await page.locator('#vault-pass-clear').boundingBox();
    assert.equal(passClearBox.width,passShowBox.width,'密码库 X 与显示密码按钮宽度一致');
    assert.equal(passClearBox.height,passShowBox.height,'密码库 X 与显示密码按钮高度一致');
    assert.equal(passClearBox.y,passShowBox.y,'密码库 X 与显示密码按钮顶部对齐');
    assert(passShowBox.x > passClearBox.x,'显示密码按钮应固定在右侧，X 在左侧');
    await page.click('#vault-pass-clear');
    assert.equal(await page.inputValue('#vault-pass'),'');
    assert(await page.isHidden('#vault-pass-clear'));
    await page.fill('#vault-pass','无备注密码');
    await page.fill('#vault-label','');
    await page.click('#btn-vault-add');
    await page.waitForFunction(n => document.querySelectorAll('#vault-list .vault-row').length === n + 1, rowsBefore);
    const noLabelSave = vaultCalls.find(c => c.action === 'save' && c.password === '无备注密码');
    assert(noLabelSave && timePattern.test(noLabelSave.label),'密码库留空备注应按时间命名：' + JSON.stringify(noLabelSave));
    const newRow = page.locator('#vault-list .vault-row').filter({hasText:noLabelSave.label}).last();
    await newRow.locator('button[title="删除"]').click();
    await page.waitForSelector('#size-confirm-modal:visible');
    assert.equal(await page.textContent('#size-confirm-title'),'删除密码');
    assert.equal(await page.textContent('#size-confirm-ok'),'删除');
    await page.click('#size-confirm-cancel');
    await page.waitForSelector('#size-confirm-modal',{state:'hidden'});
    assert(!vaultCalls.some(c => c.action === 'delete'),'取消删除不应调用接口');
    await newRow.locator('button[title="删除"]').click();
    await page.waitForSelector('#size-confirm-modal:visible');
    await page.click('#size-confirm-ok');
    await page.waitForFunction(n => document.querySelectorAll('#vault-list .vault-row').length === n, rowsBefore);
    assert(vaultCalls.some(c => c.action === 'delete'),'确认删除应调用接口');

    await page.click('#tab-extract');
    await page.click('#btn-set-password');
    await page.waitForSelector('#pwd-modal:visible');
    assert(await page.isHidden('#pwd-save-label-wrap'),'未勾选写入密码库时不显示备注框');
    await page.check('#pwd-save');
    assert(await page.isVisible('#pwd-save-label-wrap'),'勾选写入密码库时应提供备注框');
    await page.fill('#pwd-input','备注密码');
    await page.fill('#pwd-save-label','弹窗备注');
    assert(await page.isVisible('#pwd-clear'));
    const pwdClearBox = await page.locator('#pwd-clear').boundingBox();
    const pwdShowBox = await page.locator('#pwd-show').boundingBox();
    assert.equal(pwdClearBox.height,pwdShowBox.height,'密码弹窗 X 与明文按钮高度一致');
    assert.equal(pwdClearBox.width,pwdShowBox.width,'密码弹窗 X 与明文按钮宽度一致');
    assert(pwdShowBox.x > pwdClearBox.x,'密码弹窗明文按钮应在最右，X 在左');
    const showBox = await page.locator('#pwd-show').boundingBox();
    const showStyleBefore = await page.locator('#pwd-show').evaluate(el => getComputedStyle(el).backgroundColor);
    await page.click('#pwd-show');
    const showBox2 = await page.locator('#pwd-show').boundingBox();
    assert.deepEqual(showBox2,showBox,'显示密码按钮切换时不应位移');
    assert.equal(await page.getAttribute('#pwd-input','type'),'text');
    assert.equal(await page.getAttribute('#pwd-show','aria-pressed'),'true');
    assert.notEqual(await page.locator('#pwd-show').evaluate(el => getComputedStyle(el).backgroundColor),showStyleBefore,
      '明文模式应有明显高亮区分');
    assert(await page.locator('#pwd-show .eye-off').isVisible(),'明文模式应切换为划线图标');
    vaultCalls.length = 0;
    await page.click('#pwd-ok');
    await page.waitForSelector('#pwd-modal',{state:'hidden'});
    for (let i = 0; i < 80 && !vaultCalls.some(c => c.action === 'save' && c.password === '备注密码'); i++) {
      await page.waitForTimeout(25);
    }
    const remarkSave = vaultCalls.find(c => c.action === 'save' && c.password === '备注密码');
    assert(remarkSave && remarkSave.label === '弹窗备注','弹窗备注应随密码写入密码库');

    // 密码框回车：关闭弹窗后不得被同一次回车再次激活触发按钮而闪回。
    await page.click('#btn-set-password');
    await page.waitForSelector('#pwd-modal:visible');
    await page.fill('#pwd-input','回车密码');
    await page.focus('#pwd-input');
    await page.keyboard.press('Enter');
    await page.waitForSelector('#pwd-modal',{state:'hidden'});
    await page.waitForTimeout(180);
    assert(await page.isHidden('#pwd-modal'),'回车确认后弹窗不应重新弹出');

    // 备份口令弹窗同样带显示按钮且不走原生表单提交。
    await page.evaluate(() => Object.defineProperty(window.crypto,'subtle',{value:{},configurable:true}));
    await page.click('#tab-settings');
    await page.click('#vault-export');
    await page.waitForSelector('#backup-modal:visible');
    assert(await page.locator('#backup-pass-show svg').isVisible());
    await page.fill('#backup-pass','1234567890');
    await page.click('#backup-pass-show');
    assert.equal(await page.getAttribute('#backup-pass','type'),'text');
    await page.click('#backup-cancel');
    await page.waitForSelector('#backup-modal',{state:'hidden'});
    console.log('PASS vault time labels, remark input, own confirm, toggle icons and Enter stability');

    assert.deepEqual(errors,[]);
    console.log('PASS four appearance combinations, reload, failed save, fnOS theme, cancel, vault, settings, 9 widths, keep original, 30k tree, paged search, selection, overwrite preview, recovery and mobile theme without event bus');
  } finally {
    await browser.close();
  }
})().catch(e => {console.error(e);process.exitCode = 1;});
