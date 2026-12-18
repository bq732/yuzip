// —— 职责：事件绑定与初始化 ——
$('open-path').addEventListener('input', invalidateListing);
$('open-path').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); onExtractPrimary(); }
});

for (const id of ['alert-modal', 'browse-modal', 'vault-edit-modal', 'size-confirm-modal']) {
  $(id).addEventListener('mousedown', (e) => {
    if (e.target !== $(id)) return;
    if (id === 'alert-modal') $('alert-ok').click();
    else if (id === 'vault-edit-modal') closeVaultEdit();
    else if (id === 'size-confirm-modal') $('size-confirm-cancel').click();
    else $('browse-cancel').click();
  });
}


try {
  const lang = (navigator.language || '').toLowerCase();
  if (!lang.startsWith('zh')) document.title = 'YuZip';
} catch (e) {  }

// 初始化须串行：先建下拉，否则 doList 设的代码页被冲掉
async function initializePage() {
  const themeReady = waitForFirstTheme();
  try {
    await loadConfig();
    renderSettingsForm();
    resetOnceOptions();
    loadDefaults();
    restoreFolds();
    await themeReady;
  } finally {
    delete document.documentElement.dataset.starting;
  }
  loadRecoveries(true);
  initFromUrl();
  resumeBackgroundJobs();
}
initializePage();
renderSources();
renderExtractChips();
