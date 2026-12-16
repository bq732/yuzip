// —— 职责：事件绑定与初始化 ——

// 路径变化即换包，清旧密码与旧列表；回车打开。
$('open-path').addEventListener('input', invalidateListing);
$('open-path').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); onExtractPrimary(); }
});
// 点遮罩关闭；密码框不参与。
for (const id of ['alert-modal', 'browse-modal', 'vault-edit-modal', 'size-confirm-modal']) {
  $(id).addEventListener('mousedown', (e) => {
    if (e.target !== $(id)) return;
    if (id === 'alert-modal') $('alert-ok').click();
    else if (id === 'vault-edit-modal') closeVaultEdit();
    else if (id === 'size-confirm-modal') $('size-confirm-cancel').click();
    else $('browse-cancel').click();
  });
}

// 标题跟随系统语言（窗口边框由 fnOS i18n 提供）。
try {
  const lang = (navigator.language || '').toLowerCase();
  if (!lang.startsWith('zh')) document.title = 'YuZip';
} catch (e) { /* 取不到语言时保留默认标题 */ }

// 配置与 URL 初始化串行：先建好下拉，doList 设置的代码页才不会被冲掉。
loadConfig().then(() => {
  renderSettingsForm();
  initFromUrl();
  resumeBackgroundJobs();
});
renderSources();
renderExtractChips();
