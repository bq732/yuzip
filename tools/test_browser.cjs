// 从仓库根目录运行。依赖 Playwright 与 Chromium，可用 YUZIP_CHANNEL=chrome 选择已安装的浏览器。
const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const path = require('node:path');

(async () => {
  const browser = await chromium.launch({channel:process.env.YUZIP_CHANNEL || undefined});
  try {
    const page = await browser.newPage({viewport:{width:390,height:844},colorScheme:'light'});
    page.setDefaultTimeout(8000);
    const errors = [];
    let submitted, browsed = 0;
    page.on('pageerror', e => errors.push(e.message));
    await page.route('**/*', r => {
      const url = new URL(r.request().url());
      const name = url.pathname.slice(1);
      if (url.host !== 'yuzip.test') return r.abort();
      if (name.startsWith('api/')) {
        const obj = {ok:true};
        if (name === 'api/config') Object.assign(obj, {
          settings:{},codepages:[{label:'自动',value:''}],formats:['7z','zip'],extractOnly:[]
        });
        if (name === 'api/jobs') obj.jobs = [];
        if (name === 'api/browse') browsed++;
        if (name === 'api/vault') obj.items = [];
        if (name === 'api/list') Object.assign(obj, {
          count:30000,listingId:'test-ref',format:'zip',
          entries:Array.from({length:30000},(_,i) => ({
            Path:String(i).padStart(6,'0') + '-长文件名'.repeat(8) + '.txt',Size:1024
          }))
        });
        if (name === 'api/extract') {
          submitted = r.request().postDataJSON();
          obj.id = 'pick';
        }
        return r.fulfill({json:obj});
      }
      if (name === 'vendor/trimjs.js') return r.fulfill({
        contentType:'application/javascript',
        body:`export class TrimApp {
          getPlatformConfig(){ return {theme:window.mode||'dark'} }
          $on(e,f){ if(e==='os/theme') window.change=f }
          async pickFile(){ throw {msg:'Cancelled'} }
        }`
      });
      if (['index.html','app.js','style.css'].includes(name)) return r.fulfill({path:path.resolve('src',name)});
      return r.abort();
    });
    await page.goto('http://yuzip.test/index.html',{waitUntil:'networkidle'});
    const mode = () => page.locator('html').getAttribute('data-theme');
    assert.equal(await mode(),'dark');
    await page.evaluate(() => window.change(window.mode='light'));
    assert.equal(await mode(),'light');
    await page.click('#theme-toggle');
    assert.equal(await mode(),'dark');
    await page.click('#theme-toggle');
    await page.reload({waitUntil:'networkidle'});
    assert.equal(await mode(),'light');
    await page.click('#theme-toggle');
    assert.equal(await mode(),'dark');
    await page.click('#btn-pick');
    assert(await page.isHidden('#browse-modal'));
    assert.equal(browsed,0);
    await page.goto('http://yuzip.test/index.html?path=/vol1/1000/pick.zip',{waitUntil:'networkidle'});
    await page.waitForSelector('.tree-row');
    assert(await page.locator('.tree-row').count() < 100);
    await page.uncheck('#sel-all');
    assert(await page.isDisabled('#btn-extract'));
    await page.check('#sel-all');
    await page.fill('#tree-search','029999');
    await page.uncheck('#sel-all');
    await page.fill('#tree-search','');
    assert.match(await page.textContent('#sel-count'),/29999/);
    const cta = await page.locator('#btn-extract').boundingBox();
    assert(cta.y + cta.height <= (await page.locator('#tab-extract').boundingBox()).y);
    await page.setViewportSize({width:1366,height:768});
    await Promise.all([page.waitForResponse('**/api/extract'),page.click('#btn-extract')]);
    assert.deepEqual(submitted.selection,{id:'test-ref',ids:[29999],exclude:true});
    assert(!('members' in submitted));
    assert.deepEqual(errors,[]);
    console.log('PASS fnOS theme, cancel, mobile CTA, 30k tree, filtered exclusion and compact request');
  } finally {
    await browser.close();
  }
})().catch(e => {console.error(e);process.exitCode = 1;});
