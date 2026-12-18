// —— 职责：解压任务选项、目标预览、压缩摘要与常用设置 ——
function updateDestination() {
  const batch = extractSelection().length > 1;
  $('source-toggle').hidden = !listing || batch;
  if (!listing || batch) $('panel-extract').classList.remove('compact-source');
  $('source-toggle').textContent = $('panel-extract').classList.contains('compact-source') ? '更换或添加' : '收起';
  const src = currentExtractPath();
  const home = $('extract-dest').value.trim() || src.slice(0,src.lastIndexOf('/'));
  const root = treeRoot?.children.size === 1 ? treeRoot.children.values().next().value : null;
  const name = listing?.outputRoot || (root?.folder ? root.name : src.split('/').pop().replace(/(\.tar)?\.[^.]+$/i, ''));
  $('target-preview').textContent = batch ? '分别按包名或顶层文件夹输出' :
    '预计输出　' + home.replace(/\/$/, '') + '/' + name;
  $('overwrite-warning').hidden = $('policy').value !== 'overwrite';
  $('delete-warning').hidden = $('once-keep').checked;
  $('once-nested').hidden = !$('once-recursive').checked;
  $('once-nested').querySelector('summary').textContent = '嵌套选项 · ' +
    ($('once-clean').checked ? '删除中间包' : '保留中间包') +
    ($('once-protect-resources').checked ? ' · 跳过资源目录' : '') +
    ($('once-pair-volumes').checked ? ' · 配对分卷' : '') +
    ($('once-hidden').checked ? ' · 识别隐藏包' : '');
  $('once-carriers').parentElement.hidden = !$('once-hidden').checked;
  $('once-carriers').disabled = !$('once-clean').checked;
}
const onceEdited = new Set();
for (const id of ['once-recursive','once-clean','once-protect-resources','once-pair-volumes',
  'once-hidden','once-carriers','once-keep']) {
  $(id).addEventListener('change', () => onceEdited.add(id));
}
function resetOnceOptions(preserve = false) {
  if (!preserve) onceEdited.clear();
  const s = currentSettings();
  $('once-recursive').dataset.ready = 'yes';
  if (!onceEdited.has('once-recursive')) $('once-recursive').checked = s.recursiveExtract;
  if (!onceEdited.has('once-clean')) $('once-clean').checked = s.cleanupNested;
  if (!onceEdited.has('once-protect-resources')) $('once-protect-resources').checked = s.protectResources;
  if (!onceEdited.has('once-pair-volumes')) $('once-pair-volumes').checked = s.pairVolumes;
  if (!onceEdited.has('once-hidden')) $('once-hidden').checked = s.detectHiddenArchives;
  if (!onceEdited.has('once-carriers')) $('once-carriers').checked = s.keepHiddenCarriers;
  if (!onceEdited.has('once-keep')) $('once-keep').checked = !s.deleteOriginal;
  $('once-keep').disabled = false;
  $('once-keep').title = '';
  $('limit-summary').textContent = '最多 ' + s.recursiveDepth + ' 层 · ' + s.recursiveLimit + ' 个内层包 · ' +
    (s.nestedBudgetMiB ? s.nestedBudgetMiB + ' MiB' : '无额外体积上限');
  updateDestination();
}
$('source-toggle').onclick = () => {
  $('panel-extract').classList.toggle('compact-source');
  updateDestination();
};
$('panel-extract').addEventListener('input',updateDestination);
$('panel-extract').addEventListener('change',updateDestination);
$('check-archive').onclick = async () => {
  if (!listing || extractSelection().length !== 1) return;
  const path = listing.path;
  $('check-archive').disabled = true;
  try {
    await startJob('/api/test', {path,...cachedPasswordFor(path)},'检测 ' + path.split('/').pop());
  } finally { $('check-archive').disabled = false; }
};
function packSummary() {
  const typed = $('src-path').value.trim();
  const size = sources.reduce((s,p) => s + (sourceStats[p]?.size || 0),0);
  const known = !typed && sources.every(p => sourceStats[p] && !sourceStats[p].error);
  const dest = $('archive-out').value.trim() || defaultOut();
  const encrypted = archivePwd && capabilities().password;
  $('pack-summary').textContent = (sources.length || typed ? (known ? humanSize(size) : '大小未知') +
    ' · ' + dest + (selectedVolumeValue() ? '.001 …' : '') : '请先选择来源') +
    (encrypted ? ($('archive-fmt').value === '7z' ? ' · 加密并隐藏文件名' : ' · 加密内容') : ' · 未加密');
}
$('panel-create').addEventListener('input',packSummary);
$('panel-create').addEventListener('change',packSummary);
// 桌面按钮在顶栏内，手机导航移到底部后，按钮留在内容区。
const mobileNavigation = window.matchMedia?.('(max-width:640px)');
function syncThemeButtonStyle() {
  const styles = document.documentElement.dataset;
  $('theme-toggle').dataset.style = (mobileNavigation?.matches ? styles.uiStyle : styles.navStyle) || 'flat';
}
if (mobileNavigation?.addEventListener) mobileNavigation.addEventListener('change', syncThemeButtonStyle);
else mobileNavigation?.addListener?.(syncThemeButtonStyle);

// 只迁移从未设置过的风格。慢响应不能覆盖用户在等待期间的选择。
const appearanceKeys = ['navStyle', 'uiStyle'];
const missingStyles = new Set();
const appearanceLabels = {navStyle:'导航栏风格',uiStyle:'界面风格'};
function normalizeStyle(value) {
  return value === 'glass' ? 'glass' : 'flat';
}
// 分段按钮替代原生下拉：直接显示全部选项，点一次即生效，不依赖下拉展开状态。
function syncStyleButtons(key, value) {
  const group = $('pref-' + key);
  if (!group) return;
  const selected = normalizeStyle(value);
  for (const btn of group.querySelectorAll('button[data-value]')) {
    const on = btn.dataset.value === selected;
    btn.setAttribute('aria-pressed', String(on));
    btn.classList.toggle('active', on);
  }
}
function applyStyle(key, value) {
  const selected = normalizeStyle(value);
  syncStyleButtons(key, selected);
  document.documentElement.dataset[key] = selected;
  syncThemeButtonStyle();
  updateFoldSummaries();
}
function selectAppearance(key, value) {
  const selected = normalizeStyle(value);
  const state = $('appearance-state');
  missingStyles.delete(key);
  applyStyle(key, selected);
  try {
    localStorage.setItem('com.yu.yuzip.' + key, selected);
    saveRetry(key);
    state.textContent = '已保存在此浏览器';
  } catch {
    state.textContent = '保存失败，仅本次窗口生效';
    // 恢复存储后点击重试：再次应用并尝试写入当前浏览器。
    saveRetry(key, appearanceLabels[key], () => selectAppearance(key, selected));
  }
}
function loadAppearance() {
  for (const key of appearanceKeys) {
    const group = $('pref-' + key);
    const value = document.documentElement.dataset[key];
    if (!value) missingStyles.add(key);
    applyStyle(key, value);
    for (const btn of group.querySelectorAll('button[data-value]')) {
      btn.disabled = false;
      btn.onclick = () => {
        if (btn.getAttribute('aria-pressed') === 'true') return;
        selectAppearance(key, btn.dataset.value);
      };
    }
  }
  window.addEventListener('storage', event => {
    for (const key of appearanceKeys) {
      if (event.key !== null && event.key !== 'com.yu.yuzip.' + key) continue;
      missingStyles.delete(key);
      saveRetry(key);
      applyStyle(key, event.newValue);
    }
  });
}
function migrateAppearance(settings) {
  for (const key of missingStyles) {
    const storageKey = 'com.yu.yuzip.' + key;
    let value = settings[key] === 'glass' ? 'glass' : 'flat';
    try {
      const saved = localStorage.getItem(storageKey);
      if (saved === 'flat' || saved === 'glass') value = saved;
      else localStorage.setItem(storageKey, value);
    } catch { /* 禁用本地存储时继续使用本次窗口的外观。 */ }
    applyStyle(key, value);
  }
  missingStyles.clear();
}
function loadDefaults() {
  const s = currentSettings();
  for (const [key, field] of [['defaultFormat','archive-fmt'],['defaultLevel','level'],['defaultPolicy','policy'],['defaultThreads','ex-threads']]) {
    const original = $(field);
    const control = $('pref-' + key);
    control.innerHTML = original.innerHTML;
    original.value = control.value = s[key] || original.value;
    control.onchange = () => {
      const value = control.value;
      $('defaults-state').textContent = '正在保存…';
      settingsSaveChain = settingsSaveChain.then(async () => {
        try {
          const r = await api('/api/settings','POST',{[key]:value});
          if (r.settings?.[key] !== value) throw Error('服务器未保存偏好设置');
          cfg.settings = r.settings;
          saveRetry(key);
          $('defaults-state').textContent = '已保存，下次打开生效';
        } catch(e) {
          if (control.value === value) {
            control.value = currentSettings()[key] || original.value;
            retryPreference(key,control,value);
          }
          $('defaults-state').textContent = '保存失败，请重新选择';
          toast('保存失败 ' + e.message);
        }
        updateFoldSummaries();
      });
    };
  }
  $('ar-threads').value = $('ex-threads').value;
  syncArchiveFormatOptions({quiet:true});
  packSummary();
}
// 折叠摘要与保存状态分开，避免后台返回时覆盖摘要或展开后恢复旧状态。
const foldControls = [];
let appearanceToggled = false;
// 现有五栏的折叠位已持久化，新增栏使用第 6 位，不随显示顺序变化。
const settingCards = [...document.querySelectorAll('#panel-settings .card:not(.authorizations)'),
  document.querySelector('#panel-settings .authorizations')];
function updateFoldSummaries() {
  const s = currentSettings();
  for (const card of settingCards) {
    if (!card.classList.contains('folded')) continue;
    const summary = card.querySelector('.fold-summary');
    if (card.classList.contains('appearance')) {
      const style = key => {
        const btn = $('pref-' + key)?.querySelector('button[aria-pressed="true"]');
        return btn ? btn.textContent : '';
      };
      summary.textContent = '导航栏 ' + style('navStyle') + ' · 界面 ' + style('uiStyle');
    } else if (card.classList.contains('defaults')) {
      summary.textContent = [...card.querySelectorAll('select')].map(el => {
        const text = el.selectedOptions[0]?.textContent || '';
        if (el.id === 'pref-defaultThreads') return '线程 ' + text;
        return el.id === 'pref-defaultFormat' ? text.toUpperCase() : text;
      }).filter(Boolean).join(' · ');
    } else if (card.classList.contains('authorizations')) {
      summary.textContent = $('grant-count').textContent;
    } else if (card.querySelector('#vault-list')) {
      summary.textContent = vaultLoaded ? vault.length + ' 条记录' : '当前账号的密码';
    } else if (card.querySelector('#set-recursive')) {
      summary.textContent = (s.recursiveExtract ? s.recursiveDepth + ' 层 · ' + s.recursiveLimit +
        ' 个包' + (s.cleanupNested ? ' · 清理中间包' : '') : '未开启内层解压') +
        (s.deleteOriginal ? ' · 全部成功后删除原包' : ' · 保留原包');
    } else {
      summary.textContent = (s.autoPassword ? '自动尝试开启' : '自动尝试关闭') +
        (s.autoStartFromOpen ? ' · 自动解压开启' : ' · 自动解压关闭');
    }
  }
}
for (const card of settingCards) {
  const head = card.querySelector('.card-head');
  const summary = document.createElement('small');
  summary.className = 'fold-summary';
  const toggle = document.createElement('button');
  const title = head.querySelector('h2').textContent;
  toggle.type = 'button';
  toggle.className = 'ghost fold';
  const setExpanded = expanded => {
    card.classList.toggle('folded', !expanded);
    toggle.textContent = expanded ? '收起' : '展开';
    toggle.setAttribute('aria-label',toggle.textContent + title);
    toggle.setAttribute('aria-expanded',String(expanded));
  };
  toggle.onclick = () => {
    setExpanded(card.classList.contains('folded'));
    if (cfg) persistFolds();
    else if (card.classList.contains('appearance')) appearanceToggled = true;
    if (card.classList.contains('folded')) {
      if (card.querySelector('#vault-list')) maskVaultPasswords();
      updateFoldSummaries();
    }
  };
  head.append(summary,toggle);
  foldControls.push(setExpanded);
  setExpanded(true);
}


$('preview-files').onclick = async () => {
  const path = currentExtractPath();
  if (!listing || path !== listing.path || extractSelection().length !== 1) return toast('请先打开单个压缩包');
  const selection = listing.paged ? pageSelection() : listing.selectAll ? {} : {members:[...listing.selected]};
  $('preview-files').disabled = true;
  try {
    const dest = $('extract-dest').value.trim();
    // 预览只验证压缩包读取权限，不提前申请目标目录/写入权限。
    if (cfg?.canRequestAccess && !await ensureAccess({files:[path]})) return;
    if (!listing || path !== currentExtractPath() || dest !== $('extract-dest').value.trim()) return;
    const r = await api('/api/preview','POST',{path, dest,
      codepage:$('codepage').value,...cachedPasswordFor(path),...selection},60000);
    const scope = r.limited ? '仅检查前 5000 个文件，至少 ' : '发现 ';
    showAlert('覆盖清单', r.target + '\n' + scope + r.count + ' 个同名文件' +
      (r.count > r.paths.length ? '，仅列前 100 个' : '') + '。仅预览外层，实际以写入时为准。\n' + r.paths.join('\n'));
  } catch (err) { showAlert('无法预览',err.message); }
  finally { $('preview-files').disabled = false; }
};


function saveRetry(id,label,retry) {
  const area = $('save-retries');
  $('retry-' + id)?.remove();
  if (retry) {
    const btn = document.createElement('button');
    btn.id = 'retry-' + id;
    btn.className = 'ghost danger';
    btn.textContent = label + '未保存，点击重试';
    btn.onclick = retry;
    area.appendChild(btn);
  }
  area.hidden = !area.childElementCount;
}
function retryPreference(key,control,value) {
  const labels = {defaultFormat:'压缩格式',defaultLevel:'压缩等级',defaultPolicy:'同名处理',defaultThreads:'线程数'};
  saveRetry(key,labels[key],() => { control.value = value; control.onchange(); });
}
function restoreFolds() {
  const mask = cfg?.settings?.foldedSettings ?? 24;
  foldControls.forEach((apply,i) => {
    if (!appearanceToggled || !settingCards[i].classList.contains('appearance')) apply(!(mask & (1 << i)));
  });
  if (cfg && appearanceToggled) persistFolds();
  updateFoldSummaries();
}
let foldVersion = 0;
function persistFolds() {
  const version = ++foldVersion;
  const foldedSettings = [...settingCards].reduce((mask,card,i) =>
    mask | (card.classList.contains('folded') ? 1 << i : 0),0);
  settingsSaveChain = settingsSaveChain.then(async () => {
    if (version !== foldVersion) return;
    try {
      const r = await api('/api/settings','POST',{foldedSettings});
      if (r.settings?.foldedSettings !== foldedSettings) throw Error();
      cfg.settings = r.settings;
      saveRetry('fold');
    } catch {
      if (version === foldVersion) saveRetry('fold','折叠状态',persistFolds);
    }
  });
}
