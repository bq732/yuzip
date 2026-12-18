// —— 职责：可选功能设置、自动开始解压提示、后台任务回连 ——
let autoStartPendingPath = null;

function setAutoStartPending(path) {
  autoStartPendingPath = String(path || '').trim() || null;
}
function clearAutoStartPending() {
  autoStartPendingPath = null;
}
function consumeAutoStartAfterList(path, result) {
  const wanted = autoStartPendingPath;
  if (!wanted || wanted !== String(path || '').trim()) return;
  autoStartPendingPath = null;
  // 仅凭扩展名尝试打开时只预览，消费掉标记，避免重新列目录时误启动。
  if (result.fromSuffix || !result.entries.length || !cfg?.settings?.autoStartFromOpen) return;
  if (listing === result && currentExtractPath() === wanted) startExtractNow(true);
}

const SETTING_DEFAULTS = {
  autoPassword: false,
  passwordOrder: 'smart',
  batchPassword: false,
  nestedBudgetMiB: 0,
  protectResources: false,
  pairVolumes: false,
  autoPasswordCache: true,
  autoPasswordCacheTtl: 60,
  autoStartFromOpen: false,
  recursiveExtract: false,
  detectHiddenArchives: false,
  recursiveDepth: 3,
  recursiveLimit: 200,
  cleanupNested: true,
  keepHiddenCarriers: false,
  deleteOriginal: false,
};
function currentSettings() {
  return Object.assign({}, SETTING_DEFAULTS, (cfg && cfg.settings) || {});
}
function syncFeatureOptionState() {
  const autoPwd = $('set-auto-password') && $('set-auto-password').checked;
  const cacheOptions = $('auto-password-cache-options');
  if (cacheOptions) cacheOptions.hidden = !autoPwd;
  const recEl = $('set-recursive');
  const recursive = !!(recEl && recEl.checked);
  const recursiveOptions = $('recursive-options');
  if (recursiveOptions) recursiveOptions.hidden = !recursive;
  for (const id of ['set-hidden-archives', 'set-recursive-depth', 'set-recursive-limit', 'set-nested-budget',
    'set-protect-resources', 'set-pair-volumes', 'set-cleanup-nested']) {
    const el = $(id);
    if (el) setMuted(el, !recursive, recursive ? '' : '开启「自动解压内层压缩包」后可调');
  }
  const archEl = $('set-hidden-archives');
  const showCarriers = recursive && !!(archEl && archEl.checked);
  const carriers = $('hidden-carrier-options');
  if (carriers) carriers.hidden = !showCarriers;
  const cleanEl = $('set-cleanup-nested');
  const cleanup = !!(cleanEl && cleanEl.checked);
  const keepMuted = !showCarriers || !cleanup;
  setMuted($('set-keep-carriers'), keepMuted, keepMuted
    ? (showCarriers ? '开启「解压成功后删除中间压缩包」后可调' : '开启「自动解压内层压缩包」和「识别并解压隐藏压缩包」后可调') : '');
}
function renderSettingsForm() {
  const s = currentSettings();
  const setChecked = (id, value) => { const el = $(id); if (el) el.checked = !!value; };
  setChecked('set-auto-password', s.autoPassword);
  setChecked('set-batch-password', s.batchPassword);
  setChecked('set-protect-resources', s.protectResources);
  setChecked('set-pair-volumes', s.pairVolumes);
  $('set-password-order').value = s.passwordOrder;
  const budget = $('set-nested-budget');
  budget.value = budget.defaultValue = s.nestedBudgetMiB;
  setChecked('set-auto-password-cache', s.autoPasswordCache);
  setChecked('set-auto-start', s.autoStartFromOpen);
  setChecked('set-recursive', s.recursiveExtract);
  setChecked('set-hidden-archives', s.detectHiddenArchives);
  setChecked('set-cleanup-nested', s.cleanupNested);
  setChecked('set-keep-carriers', s.keepHiddenCarriers);
  setChecked('set-delete-original', s.deleteOriginal);
  const cacheTtl = $('set-auto-password-cache-ttl');
  if (cacheTtl) {
    const val = String(Math.max(1, Math.min(1440, Number(s.autoPasswordCacheTtl) || 60)));
    if (![...cacheTtl.options].some(o => o.value === val)) {
      const opt = document.createElement('option');
      opt.value = val; opt.textContent = val + ' 分钟';
      cacheTtl.appendChild(opt);
    }
    cacheTtl.value = val;
  }
  const limit = $('set-recursive-limit');
  if (limit) limit.value = limit.defaultValue = s.recursiveLimit;
  const depth = $('set-recursive-depth');
  if (depth) {
    const val = String(Math.max(1, Math.min(8, Number(s.recursiveDepth) || 3)));
    if ([...depth.options].some(o => o.value === val)) depth.value = val;
  }
  syncFeatureOptionState();
}
function collectSettingsPatch() {
  return {
    batchPassword: $('set-batch-password').checked,
    passwordOrder: $('set-password-order').value,
    nestedBudgetMiB: $('set-nested-budget').valueAsNumber,
    protectResources: $('set-protect-resources').checked,
    pairVolumes: $('set-pair-volumes').checked,
    autoPassword: !!($('set-auto-password') && $('set-auto-password').checked),
    autoPasswordCache: !!($('set-auto-password-cache') && $('set-auto-password-cache').checked),
    autoPasswordCacheTtl: Number($('set-auto-password-cache-ttl') && $('set-auto-password-cache-ttl').value) || 60,
    autoStartFromOpen: !!($('set-auto-start') && $('set-auto-start').checked),
    recursiveExtract: !!($('set-recursive') && $('set-recursive').checked),
    detectHiddenArchives: $('set-hidden-archives').checked,
    recursiveDepth: Number($('set-recursive-depth') && $('set-recursive-depth').value) || 3,
    recursiveLimit: $('set-recursive-limit').valueAsNumber,
    cleanupNested: !!($('set-cleanup-nested') && $('set-cleanup-nested').checked),
    keepHiddenCarriers: $('set-keep-carriers').checked,
    deleteOriginal: !!($('set-delete-original') && $('set-delete-original').checked),
  };
}
// 串行保存，避免连续快速修改时请求乱序覆盖最终状态。
let settingsSaveChain = Promise.resolve();
let latestSettingsPatch;
async function saveFeatureSettings(patch) {
  $('save-state').textContent = '正在保存…';
  try {
    const r = await api('/api/settings', 'POST', patch);
    cfg = cfg || {};
    if (r && r.settings) cfg.settings = r.settings;
    else cfg.settings = patch;
    if (latestSettingsPatch === patch) {
      saveRetry('features');
      $('save-state').textContent = '已保存';
      $('save-state').onclick = null;
      updateFoldSummaries();
      resetOnceOptions(true);
    }
  } catch (e) {
    if (latestSettingsPatch === patch) {
      renderSettingsForm();
      $('save-state').textContent = '未保存，点击重试';
      $('save-state').onclick = () => {
        if (patch !== latestSettingsPatch) return;
        $('save-state').onclick = null;
        settingsSaveChain = settingsSaveChain.then(() => saveFeatureSettings(patch)).then(() => {
          if (patch === latestSettingsPatch) renderSettingsForm();
        });
      };
      saveRetry('features','功能设置',() => $('save-state').click());
      toast('保存设置失败: ' + e.message);
    }
  }
}
function onSettingsChanged() {
  syncFeatureOptionState();
  const limit = $('set-recursive-limit');
  if (!limit.validity.valid) {
    limit.value = limit.defaultValue;
    toast('内层压缩包数量需为 ' + limit.min + ' 到 ' + limit.max + ' 之间的整数，已恢复原值');
    return;
  }
  // 在事件发生时读取表单，避免等待上一次请求时把尚未输完的数字一并提交。
  const budget = $('set-nested-budget');
  if (!budget.validity.valid) {
    budget.value = budget.defaultValue;
    toast('累计展开上限应为 0–1048576 MiB 的整数，已恢复原值');
    return;
  }
  budget.defaultValue = budget.value;
  const patch = collectSettingsPatch();
  latestSettingsPatch = patch;
  limit.defaultValue = limit.value;
  settingsSaveChain = settingsSaveChain.then(() => saveFeatureSettings(patch));
}

async function resumeBackgroundJobs() {
  // 重新打开页面时接回后台仍在运行的任务：显示角标、恢复进度轮询。
  try {
    const jobs = await refreshTasks();
    if (!jobs) return;
    const active = jobs.filter(j => !j.done || j.state === 'settling');
    if (!active.length) return;
    startMonitor(true);
    const openedPath = currentExtractPath();
    if (!startupPath && !openedPath && activeTab === 'extract') showTab('tasks');
    toast('已连接后台任务：' + active.length + ' 个运行中');
  } catch (e) { /* 连接不上时由任务页现有提示处理 */ }
}

// 设置项改动即自动保存，无需手动点保存；新任务提交时固定快照，不影响已提交任务。
for (const el of document.querySelectorAll('#panel-settings .settings-list input, #panel-settings .settings-list select')) {
  el.addEventListener('change', onSettingsChanged);
  if (el.type === 'number') {
    el.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.isComposing) el.blur(); });
  }
}
