// —— 职责：解压任务选项、目标预览、压缩摘要与常用设置 ——
function updateDestination() {
  const batch = extractSelection().length > 1;
  $('source-toggle').hidden = !listing || batch;
  if (!listing || batch) $('panel-extract').classList.remove('compact-source');
  $('source-toggle').textContent = $('panel-extract').classList.contains('compact-source') ? '更换或添加' : '收起';
  const src = currentExtractPath();
  const home = $('extract-dest').value.trim() || src.slice(0,src.lastIndexOf('/'));
  const root = treeRoot?.children.size === 1 ? treeRoot.children.values().next().value : null;
  const name = root?.folder ? root.name : src.split('/').pop().replace(/(\.tar)?\.[^.]+$/i, '');
  $('target-preview').textContent = batch ? '分别按包名或顶层文件夹输出' :
    '预计输出　' + home.replace(/\/$/, '') + '/' + name;
  $('overwrite-warning').hidden = $('policy').value !== 'overwrite';
  $('delete-warning').hidden = $('once-keep').checked;
  $('once-nested').hidden = !$('once-recursive').checked;
  $('once-nested').querySelector('summary').textContent = '嵌套选项 · ' +
    ($('once-clean').checked ? '清理中间包' : '保留中间包') + ($('once-hidden').checked ? ' · 识别隐写包' : '');
  $('once-carriers').parentElement.hidden = !$('once-hidden').checked;
  $('once-carriers').disabled = !$('once-clean').checked;
}
function resetOnceOptions() {
  const s = currentSettings();
  $('once-recursive').dataset.ready = 'yes';
  $('once-recursive').checked = s.recursiveExtract;
  $('once-clean').checked = s.cleanupNested;
  $('once-hidden').checked = s.detectHiddenArchives;
  $('once-carriers').checked = s.keepHiddenCarriers;
  $('once-keep').checked = !s.deleteOriginal;
  $('once-keep').disabled = !s.deleteOriginal;
  $('once-keep').title = s.deleteOriginal ? '' : '默认保留。只有在设置中开启删除原始压缩包后才可调整。';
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
  const encrypted = archivePwd && archiveCaps().password;
  $('pack-summary').textContent = (sources.length || typed ? (known ? humanSize(size) : '大小未知') +
    ' · ' + dest + (selectedVolumeValue() ? '.001 …' : '') : '请先选择来源') +
    (encrypted ? ($('archive-fmt').value === '7z' ? ' · 加密并隐藏文件名' : ' · 加密内容') : ' · 未加密');
}
$('panel-create').addEventListener('input',packSummary);
$('panel-create').addEventListener('change',packSummary);
function loadDefaults() {
  const s = currentSettings();
  for (const [key, field] of [['defaultFormat','archive-fmt'],['defaultLevel','level'],['defaultPolicy','policy'],['defaultThreads','ex-threads']]) {
    const original = $(field);
    const control = $('pref-' + key);
    control.innerHTML = original.innerHTML;
    original.value = control.value = s[key] || original.value;
    control.onchange = async () => {
      try {
        await settingsSaveChain;
        const r = await api('/api/settings','POST',{[key]:control.value});
        cfg.settings = r.settings;
        toast('已保存，下次启动生效');
      } catch(e) { control.value = currentSettings()[key]; toast('保存失败 ' + e.message); }
    };
  }
  $('ar-threads').value = $('ex-threads').value;
  syncArchiveFormatOptions({quiet:true});
  packSummary();
}
for (const card of document.querySelectorAll('#panel-settings .card')) {
  const head = card.querySelector('.card-head');
  if (!head) continue;
  const toggle = document.createElement('button');
  toggle.type = 'button'; toggle.className = 'ghost fold'; toggle.textContent = '收起';
  toggle.setAttribute('aria-expanded','true');
  toggle.onclick = () => {
    const folded = card.classList.toggle('folded');
    const info = head.querySelector('small');
    if (info) {
      if (folded) {
        info.dataset.previous = info.textContent;
        const s = currentSettings();
        info.textContent = card.querySelector('#vault-list') ? vault.length + ' 条记录' :
          card.querySelector('#set-recursive') ? (s.recursiveExtract ? s.recursiveDepth + ' 层 · ' + s.recursiveLimit + ' 个包' : '递归关闭') +
            (s.deleteOriginal ? ' · 全部成功后删除原包' : ' · 保留原包') :
            (s.autoPassword ? '自动尝试开启' : '自动尝试关闭') + (s.autoStartFromOpen ? ' · 自动解压开启' : '');
      } else info.textContent = info.dataset.previous;
    }
    toggle.textContent = folded ? '展开' : '收起';
    toggle.setAttribute('aria-expanded',String(!folded));
    if (folded) maskVaultPasswords();
  };
  head.append(toggle);
}
