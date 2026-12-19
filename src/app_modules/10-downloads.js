// —— 职责：任务页的下载器连接和按目录配置的监控任务 ——
let downloadBusy = false;
let editingDownload = '';
let downloadRevision = 'initial';
const downloadNames = {fnos:'飞牛下载中心', baidu:'百度网盘'};
let downloadEditVersion = 0;
let downloadProviderErrors = {};
let downloadCollapsed = false;
let downloadHistoryPreview = null;
let downloadHistoryRule = '';
let downloadHistoryBusy = false;

function applyDownloadCollapsed() {
  const body = $('download-body'), toggle = $('download-toggle');
  if (!body || !toggle) return;
  body.hidden = downloadCollapsed;
  toggle.textContent = downloadCollapsed ? '展开' : '收起';
  if (typeof toggle.setAttribute === 'function') toggle.setAttribute('aria-expanded', String(!downloadCollapsed));
}

function closeHistoryModal() {
  downloadHistoryPreview = null;
  downloadHistoryRule = '';
  closeModal('download-history-modal');
}

function openHistoryModal(ruleId, preview) {
  downloadHistoryPreview = preview || {token:'', lines:[], candidates:[]};
  downloadHistoryRule = ruleId;
  $('download-history-report').textContent = (downloadHistoryPreview.lines || []).join('\n');
  const list = $('download-history-list');
  list.replaceChildren();
  const items = downloadHistoryPreview.candidates || [];
  list.hidden = !items.length;
  $('download-history-error').textContent = '';
  for (const item of items) {
    const row = document.createElement('label');
    row.className = 'history-item';
    const box = document.createElement('input');
    box.type = 'checkbox'; box.checked = true; box.value = item.id;
    const path = document.createElement('span');
    path.className = 'history-path'; path.textContent = item.path;
    const meta = document.createElement('span');
    meta.className = 'history-meta'; meta.textContent = item.provider + ' · ' + humanSize(item.size);
    row.append(box, path, meta);
    list.append(row);
  }
  const ok = $('download-history-ok');
  ok.hidden = !items.length;
  ok.disabled = false;
  $('download-history-cancel').textContent = items.length ? '取消' : '关闭';
  openModal('download-history-modal', items.length ? '#download-history-ok' : '#download-history-cancel');
}

function selectedDownloadProviders() {
  return Object.keys(downloadNames).filter(key => $('download-provider-' + key).checked);
}

function applyProviderAvailability() {
  for (const key of Object.keys(downloadNames)) {
    const box = $('download-provider-' + key);
    const unavailable = !!downloadProviderErrors[key];
    if (!editingDownload) {
      if (unavailable) box.checked = false;
      box.disabled = unavailable;
    } else {
      box.disabled = unavailable && !box.checked;
    }
  }
}

function syncDownloadOptions() {
  const follow = $('download-follow').checked;
  const fullDisk = !$('download-source').value.trim();
  $('download-recursive').disabled = fullDisk;
  if (fullDisk) $('download-recursive').checked = true;
  $('download-full-hint').hidden = !fullDisk;
  $('download-seed-row').hidden = !$('download-provider-fnos').checked;
  $('download-custom').hidden = follow;
  $('download-follow-hint').hidden = !follow;
  $('download-order-row').hidden = !$('download-password').checked;
  $('download-nested-options').hidden = !$('download-nested').checked;
  $('download-carriers-row').hidden = !$('download-hidden').checked || !$('download-clean').checked;
  const warnings = [];
  if ((follow ? currentSettings().defaultPolicy : $('download-policy').value) === 'overwrite')
    warnings.push('将自动覆盖输出目录中的同名文件。');
  if ($('download-delete').checked)
    warnings.push(fullDisk
      ? '删除原包仅对拥有原包写入、删除和所在目录写入权限的下载生效；无权限的下载不会入队。'
      : '需要原包写入、删除和所在目录写入权限。删除可能影响做种或后续校验。');
  $('download-risk').hidden = !warnings.length;
  $('download-risk').textContent = warnings.join(' ');
}

function downloadConfig() {
  const followGlobal = $('download-follow').checked;
  const options = {};
  for (const field of $('download-custom').querySelectorAll('[data-dl]')) {
    if (field.type === 'number' && !field.validity.valid) {
      if (followGlobal || !$('download-nested').checked) continue;
      field.reportValidity();
      throw Error('请检查嵌套解压的层数、数量和总大小上限');
    }
    options[field.dataset.dl] = field.type === 'checkbox' ? field.checked :
      field.type === 'number' ? field.valueAsNumber : field.value;
  }
  const source = $('download-source').value.trim();
  return {source: source ? grantPath(source) : '',
    dest: $('download-dest').value.trim() ? grantPath($('download-dest').value.trim()) : '',
    providers: selectedDownloadProviders(), recursive: source ? $('download-recursive').checked : true,
    seedPolicy: $('download-seed-policy').value,
    followGlobal, deleteOriginal: $('download-delete').checked, options};
}

async function checkDownloadDirs(data, field) {
  const {source, dest, deleteOriginal} = data;
  const dirs = field ? [data[field]] : [source, dest].filter(Boolean);
  if (dirs.length && !await ensureAccess({dirs, exactDirs:true})) throw Error('未取得目录授权，请检查飞牛授权后重试');
  const result = await api('/api/downloads','POST',{action:'validate',field,source,dest,deleteOriginal});
  if (result.verified !== true) throw Error('未确认目录权限，请更新雨压缩后重试');
}

async function pickDownloadDirectory(target, value) {
  const field = target.id === 'download-source' ? 'source' : 'dest';
  const info = $(target.id + '-status');
  const version = downloadEditVersion;
  const previous = target.value;
  info.classList.remove('download-error');
  info.textContent = '正在检查目录权限…';
  try {
    const path = grantPath(value);
    await checkDownloadDirs({[field]:path},field);
    if (version !== downloadEditVersion || target.value !== previous || $('download-form').hidden) return false;
    target.value = path;
    syncDownloadOptions();
    info.textContent = field === 'source' ? '已确认读取权限' : '已确认写入权限';
    return true;
  } catch (e) {
    if (version === downloadEditVersion && target.value === previous) {
      info.classList.add('download-error');
      info.textContent = e.message;
    }
    return false;
  }
}

function editDownload(rule) {
  downloadEditVersion++;
  editingDownload = rule?.id || '';
  const providers = new Set(rule?.providers || []);
  for (const key of Object.keys(downloadNames)) {
    $('download-provider-' + key).checked = rule ? providers.has(key) : !downloadProviderErrors[key];
  }
  $('download-source').value = rule?.source || '';
  $('download-dest').value = rule?.dest || '';
  $('download-recursive').checked = rule?.recursive ?? true;
  $('download-follow').checked = rule ? rule.followGlobal ?? true : false;
  $('download-delete').checked = rule?.deleteOriginal === true;
  $('download-seed-policy').value = rule?.seedPolicy || 'keep';
  const defaults = {...currentSettings(), ...rule?.options};
  defaults.defaultThreads ??= '0';
  defaults.defaultPolicy ??= 'rename';
  if (!rule && defaults.defaultPolicy === 'overwrite') defaults.defaultPolicy = 'rename';
  for (const field of $('download-custom').querySelectorAll('[data-dl]')) {
    const value = defaults[field.dataset.dl];
    if (field.type === 'checkbox') field.checked = !!value;
    else field.value = value;
  }
  $('download-form-title').textContent = rule ? '编辑监控' : '添加监控';
  $('download-save').textContent = rule ? '保存修改' : '保存并启用';
  for (const id of ['download-source-status','download-dest-status','download-form-error']) $(id).textContent = '';
  applyProviderAvailability();
  syncDownloadOptions();
  $('download-form').hidden = false;
  const first = Object.keys(downloadNames).map(key => $('download-provider-' + key)).find(box => !box.disabled);
  (first || $('download-source')).focus();
}

function hideDownloadLogin() {
  $('download-login').hidden = true;
  $('download-code').value = '';
  $('download-url').removeAttribute('href');
}

function renderDownloads({connected, sessionSaved = connected, rules = [], providerErrors = {}, revision, loginError, checkInterval = 3}) {
  downloadRevision = revision || 'initial';
  downloadProviderErrors = {...providerErrors};
  $('download-test-baidu').hidden = !sessionSaved;
  $('download-test-fnos').hidden = !sessionSaved;
  $('download-interval-row').hidden = !sessionSaved;
  if (sessionSaved && document.activeElement !== $('download-interval')) $('download-interval').value = checkInterval;
  const available = [];
  for (const key of Object.keys(downloadNames)) {
    if (!downloadProviderErrors[key]) available.push(downloadNames[key]);
  }
  applyProviderAvailability();
  $('download-limited').hidden = !Object.keys(providerErrors).length;
  $('download-available').textContent = available.length
    ? '当前可用 · ' + available.join('、') + '（查看其他下载器状态）'
    : '暂无可用下载器（查看状态）';
  $('download-unavailable').textContent = Object.entries(providerErrors)
    .map(([key, error]) => downloadNames[key] + ' · ' + error).join('\n');
  $('download-new').hidden = !connected;
  $('download-logout').hidden = !sessionSaved;
  $('download-auth').textContent = sessionSaved || loginError ? '重新授权' : '连接飞牛账号';
  if (loginError) $('download-notice').textContent = loginError;
  const failures = rules.filter(r => r.enabled && r.error);
  const pending = sessionSaved && !connected;
  $('download-summary').textContent = connected
    ? rules.filter(r => r.enabled && !r.error).length + ' 项已启用' + (failures.length ? ' · ' + failures.length + ' 项异常' : '')
    : pending ? '等待检测' : loginError ? '请重新授权' : '未连接';
  if (!connected) $('download-form').hidden = true;
  const list = $('download-list');
  list.replaceChildren();
  for (const [ruleIndex, rule] of rules.entries()) {
    const row = document.createElement('article');
    const title = document.createElement('strong');
    const names = (rule.providers || []).map(p => downloadNames[p]).filter(Boolean).join(' + ');
    const scope = rule.source ? (rule.recursive ? '含子目录' : '仅本层') : '全盘下载';
    title.textContent = [names, scope,
      rule.enabled ? (rule.error ? '检查失败' : connected ? '已启用' : '等待授权') : '已暂停'].join(' · ');
    const paths = document.createElement('p');
    paths.className = 'download-path';
    paths.textContent = (rule.source
      ? rule.source + '\n→ '
      : '全部下载（仅处理有读写权限的目录）\n→ ') + (rule.dest || '各压缩包所在目录');
    const prefs = document.createElement('p');
    prefs.className = 'hint';
    const seedLabels = {keep:'BT 做种保留原包', skip:'跳过 BT 做种', normal:'BT 做种按设置'};
    prefs.textContent = [rule.followGlobal === false ? '独立设置' : '跟随全局设置',
      rule.deleteOriginal ? '成功后删除原包' : '保留原包',
      (rule.providers || []).includes('fnos') ? seedLabels[rule.seedPolicy || 'keep'] : ''
    ].filter(Boolean).join(' · ');
    const details = document.createElement('p');
    details.className = rule.error ? 'hint download-error' : 'hint';
    details.textContent = (rule.checked ? '最近检查 ' + new Date(rule.checked * 1000).toLocaleString() + ' · ' : '') +
      [rule.error, rule.summary, rule.last].filter(Boolean).join('\n');
    const actions = document.createElement('div');
    actions.className = 'path-row';
    function add(label, click, disabled = false) {
      const b = document.createElement('button');
      b.className = 'ghost';
      b.textContent = label;
      b.disabled = disabled;
      b.onclick = click;
      actions.append(b);
    }
    const run = action => refreshDownloads({action, id:rule.id},rule);
    const scopeText = rule.source
      ? '「' + rule.source + '」' + (rule.recursive ? '及子目录' : '')
      : '全部下载目录';
    if (connected && rule.enabled) add('立即检查', () => run('check'));
    if (connected && rule.enabled) add('补查历史', () => run('history'));
    if (connected) add('编辑', () => editDownload(rule));
    if (connected && rules.length > 1) {
      add('上移', () => refreshDownloads({action:'move', id:rule.id, direction:'up'}), ruleIndex === 0);
      add('下移', () => refreshDownloads({action:'move', id:rule.id, direction:'down'}), ruleIndex === rules.length - 1);
    }
    if (connected || rule.enabled) add(rule.enabled ? '暂停' : '启用', () => run(rule.enabled ? 'pause' : 'resume'));
    add('移除', () => showConfirm('移除对' + scopeText + '的监控？已提交的任务和文件不受影响。',
      () => run('remove'), { title: '移除监控', action: '移除' }));
    row.append(title, paths, prefs, details, actions);
    list.append(row);
  }
}

async function refreshDownloads(request = {action:'list'}, rule) {
  if (downloadBusy) return;
  downloadBusy = true;
  const panel = $('download-panel');
  panel.setAttribute('aria-busy','true');
  const notice = $('download-notice');
  notice.textContent = '';
  notice.classList.remove('download-error');
  const action = request.action;
  try {
    if (action === 'save') {
      $('download-form-error').textContent = '';
      const config = downloadConfig();
      if (!config.providers.length) throw Error('请至少选择一个下载器');
      if (config.providers.some(key => downloadProviderErrors[key])) throw Error('请先授权或检测所选下载器');
      const version = downloadEditVersion;
      notice.textContent = '正在确认监控和输出目录权限…';
      await checkDownloadDirs(config);
      if (version !== downloadEditVersion || request.id !== editingDownload || $('download-form').hidden ||
          JSON.stringify(config) !== JSON.stringify(downloadConfig())) throw Error('配置已变化，请重新保存');
      Object.assign(request, config);
    } else if (rule && ['resume','check'].includes(action)) {
      await checkDownloadDirs({...rule,deleteOriginal:rule.deleteOriginal});
    }
    const result = await api('/api/downloads', 'POST', request, 60000);
    notice.textContent = '';
    if (action === 'history') {
      openHistoryModal(request.id, result.history);
      return;
    }
    if (action === 'authorize') {
      const url = new URL(result.url, location.origin);
      if (url.origin !== location.origin || url.pathname !== '/signin') throw Error('授权地址无效');
      const scopes = url.searchParams.getAll('scope');
      if (scopes.length !== 1 || scopes[0] !== 'trim.download.all trim.baidu_netdisk.all') {
        hideDownloadLogin();
        throw Error('授权范围异常，请刷新页面后重试');
      }
      $('download-url').href = url.href;
      $('download-login').hidden = false;
      return;
    }
    if (action === 'connect' || action === 'disconnect') {
      hideDownloadLogin();
      $('download-report').textContent = '';
    }
    if (action === 'save' || (action === 'remove' && request.id === editingDownload)) {
      $('download-form').hidden = true;
      editingDownload = '';
    }
    renderDownloads(result);
    if (action === 'probe') {
      notice.textContent = (result.probeSummary ||
        downloadNames[request.provider] + '连接正常，读取到 ' + result.probeCount + ' 条已完成记录') +
        '。检测不会触发解压。';
      $('download-report').textContent = result.probeReport || '';
    }
    if (action === 'interval') notice.textContent = '检查间隔已保存';
    if (action === 'check') startMonitor(true);
    if (action === 'save') notice.textContent = '目录权限已确认，监控配置已保存';
  } catch (e) {
    notice.textContent = e.message;
    notice.classList.add('download-error');
    if (action === 'save') $('download-form-error').textContent = e.message;
    if (action === 'interval') $('download-interval-status').textContent = e.message;
    if (action === 'connect') {
      hideDownloadLogin();
      try {
        const state = await api('/api/downloads', 'POST', {action:'list'});
        renderDownloads(state);
        if (state.loginError === e.message) notice.textContent = '';
      } catch (_) { $('download-summary').textContent = '请刷新连接状态'; }
    }
  } finally {
    downloadBusy = false;
    panel.removeAttribute('aria-busy');
  }
}

for (const name of ['source','dest']) {
  $('download-' + name).oninput = () => {
    $('download-' + name + '-status').textContent = '';
    syncDownloadOptions();
  };
}
$('download-form').onchange = syncDownloadOptions;
$('download-toggle').onclick = () => { downloadCollapsed = !downloadCollapsed; applyDownloadCollapsed(); };
$('download-new').onclick = () => editDownload();
$('download-cancel').onclick = () => { $('download-form').hidden = true; editingDownload = ''; applyProviderAvailability(); };
for (const provider of Object.keys(downloadNames)) {
  $('download-test-' + provider).onclick = () => refreshDownloads({action:'probe',provider});
}
$('download-history-cancel').onclick = () => { if (!downloadHistoryBusy) closeHistoryModal(); };
$('download-history-ok').onclick = async () => {
  if (downloadHistoryBusy || !downloadHistoryPreview || !downloadHistoryRule) return;
  const ids = [...$('download-history-list').querySelectorAll('input[type=checkbox]:checked')].map(el => el.value);
  if (!ids.length) { $('download-history-error').textContent = '请选择要添加的压缩包'; return; }
  const ruleId = downloadHistoryRule;
  const token = downloadHistoryPreview.token;
  downloadHistoryBusy = true;
  $('download-history-ok').disabled = true;
  $('download-history-error').textContent = '';
  try {
    const result = await api('/api/downloads', 'POST',
      {action:'history_add', id:ruleId, token, ids}, 60000);
    closeModal('download-history-modal');
    downloadHistoryPreview = null;
    downloadHistoryRule = '';
    if (result.rules) renderDownloads(result);
    const parts = [];
    if (result.added) parts.push('已添加 ' + result.added + ' 个解压任务');
    if (result.already) parts.push(result.already + ' 个已提交过');
    if (result.errors) parts.push(result.errors);
    $('download-notice').textContent = parts.join('；') || '未添加任务';
    startMonitor(true);
  } catch (e) {
    $('download-history-error').textContent = e.message;
  } finally {
    downloadHistoryBusy = false;
    $('download-history-ok').disabled = false;
  }
};
applyDownloadCollapsed();
$('download-interval').onchange = () => {
  $('download-interval-status').textContent = '';
  refreshDownloads({action:'interval', seconds: $('download-interval').value.trim()});
};
$('download-save').onclick = () => refreshDownloads({action:'save', id:editingDownload});
$('download-auth').onclick = () => refreshDownloads({action:'authorize'});
$('download-cancel-auth').onclick = hideDownloadLogin;
$('download-connect').onclick = () => {
  const code = $('download-code').value.trim();
  if (!code) return toast('请先粘贴一次性授权码');
  $('download-code').value = '';
  refreshDownloads({action:'connect',code});
};
$('download-logout').onclick = () => showConfirm('断开后停止查询所有下载器，保留监控配置。可在飞牛授权管理中撤销设备授权。',
  () => refreshDownloads({action:'disconnect'}), { title: '断开下载联动', action: '断开' });
