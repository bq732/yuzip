// —— 职责：任务页的下载器连接和按目录配置的监控任务 ——
let downloadBusy = false;
let editingDownload = '';
let downloadRevision = 'initial';
const downloadNames = {fnos:'飞牛下载中心', baidu:'百度网盘'};

function editDownload(rule) {
  editingDownload = rule?.id || '';
  const provider = $('download-provider');
  provider.value = rule?.provider || [...provider.options].find(option => !option.disabled)?.value || '';
  $('download-source').value = rule?.source || '';
  $('download-dest').value = rule?.dest || '';
  $('download-recursive').checked = rule?.recursive ?? true;
  $('download-form').hidden = false;
  $('download-provider').focus();
}

function hideDownloadLogin() {
  $('download-login').hidden = true;
  $('download-code').value = '';
  $('download-url').removeAttribute('href');
}

function renderDownloads({connected, sessionSaved = connected, rules = [], providerErrors = {}, revision, loginError}) {
  downloadRevision = revision || 'initial';
  $('download-test-baidu').hidden = !sessionSaved;
  $('download-test-fnos').hidden = !sessionSaved;
  const available = [];
  for (const option of $('download-provider').options) {
    option.disabled = !!providerErrors[option.value];
    if (!option.disabled) available.push(downloadNames[option.value]);
  }
  $('download-limited').hidden = !connected || !Object.keys(providerErrors).length;
  $('download-available').textContent = '当前可用 · ' + available.join('、') + '（查看其他下载器状态）';
  $('download-unavailable').textContent = Object.entries(providerErrors)
    .map(([key, error]) => downloadNames[key] + ' · ' + error).join('\n');
  $('download-new').hidden = !connected;
  $('download-logout').hidden = !sessionSaved;
  $('download-auth').textContent = sessionSaved || loginError ? '重新授权' : '连接飞牛账号';
  const failures = rules.filter(r => r.enabled && r.error);
  const warnings = new Set(failures.map(r => downloadNames[r.provider] + ' · ' + r.error));
  const pending = sessionSaved && !connected;
  const alert = pending ? '授权会话已保存，两个下载器暂时都无法查询。可点击下方检测按钮分别重试。\n' +
    $('download-unavailable').textContent : loginError || [...warnings].join('\n');
  if ($('download-alert').textContent !== alert) $('download-alert').textContent = alert;
  $('download-summary').textContent = connected
    ? rules.filter(r => r.enabled && !r.error).length + ' 项已启用' + (failures.length ? ' · ' + failures.length + ' 项异常' : '')
    : pending ? '等待检测' : loginError ? '请重新授权' : '未连接';
  if (!connected) $('download-form').hidden = true;
  const list = $('download-list');
  list.replaceChildren();
  for (const rule of rules) {
    const row = document.createElement('article');
    const title = document.createElement('strong');
    const name = downloadNames[rule.provider];
    title.textContent = [name, rule.recursive ? '含子目录' : '仅本层',
      rule.enabled ? (rule.error ? '检查失败' : connected ? '已启用' : '等待授权') : '已暂停'].join(' · ');
    const paths = document.createElement('p');
    paths.className = 'download-path';
    paths.textContent = rule.source + '\n→ ' + (rule.dest || '各压缩包所在目录');
    const details = document.createElement('p');
    details.className = rule.error ? 'hint download-error' : 'hint';
    details.textContent = (rule.checked ? '最近检查 ' + new Date(rule.checked * 1000).toLocaleString() + ' · ' : '') +
      (rule.error || [rule.summary, rule.last].filter(Boolean).join('\n'));
    const actions = document.createElement('div');
    actions.className = 'path-row';
    function add(label, click) {
      const b = document.createElement('button');
      b.className = 'ghost';
      b.textContent = label;
      b.onclick = click;
      actions.append(b);
    }
    const run = action => refreshDownloads({action, id:rule.id});
    if (connected && rule.enabled) add('立即检查', () => run('check'));
    if (connected) add('编辑', () => editDownload(rule));
    if (connected || rule.enabled) add(rule.enabled ? '暂停' : '启用', () => run(rule.enabled ? 'pause' : 'resume'));
    add('移除', () => showConfirm('移除对「' + rule.source + '」的监控？已提交的任务和文件不受影响。',
      () => run('remove'), null, '移除监控', '移除'));
    row.append(title, paths, details, actions);
    list.append(row);
  }
}

async function refreshDownloads(request = {action:'list'}) {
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
      const source = grantPath($('download-source').value.trim());
      const output = $('download-dest').value.trim();
      const dest = output ? grantPath(output) : '';
      const recursive = $('download-recursive').checked;
      const provider = $('download-provider').value;
      if (!provider || $('download-provider').selectedOptions[0]?.disabled) throw Error('请先授权或检测所选下载器');
      if (!await ensureAccess({dirs:dest ? [source,dest] : [source]})) return;
      if (source !== grantPath($('download-source').value.trim()) || output !== $('download-dest').value.trim() ||
          recursive !== $('download-recursive').checked || provider !== $('download-provider').value ||
          request.id !== editingDownload || $('download-form').hidden) throw Error('配置已变化，请重新保存');
      Object.assign(request, {source,dest,provider,recursive});
    }
    panel.inert = true;
    if (action !== 'list') notice.textContent = '正在处理…';
    const result = await api('/api/downloads', 'POST', request, 60000);
    notice.textContent = '';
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
    if (action === 'connect' || action === 'disconnect') hideDownloadLogin();
    if (action === 'save' || (action === 'remove' && request.id === editingDownload)) {
      $('download-form').hidden = true;
      editingDownload = '';
    }
    renderDownloads(result);
    if (action === 'probe') notice.textContent = (result.probeSummary ||
      downloadNames[request.provider] + '连接正常，读取到 ' + result.probeCount + ' 条已完成记录') +
      '。检测不会触发解压。';
    if (action === 'check') startMonitor(true);
  } catch (e) {
    notice.textContent = e.message;
    notice.classList.add('download-error');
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
    panel.inert = false;
    panel.removeAttribute('aria-busy');
  }
}

$('download-new').onclick = () => editDownload();
$('download-cancel').onclick = () => { $('download-form').hidden = true; editingDownload = ''; };
$('download-refresh').onclick = () => refreshDownloads();
for (const provider of Object.keys(downloadNames)) {
  $('download-test-' + provider).onclick = () => refreshDownloads({action:'probe',provider});
}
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
  () => refreshDownloads({action:'disconnect'}), null, '断开下载联动', '断开');
