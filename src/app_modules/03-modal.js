// —— 职责：toast、弹窗焦点陷阱与文本复制 ——
let toastTimer = null;
function toast(msg) {
  const el = $('toast');
  el.textContent = msg; el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 4200);
}

// 弹窗焦点与滚动管理：记录触发元素、锁背景滚动、关闭后归还焦点。
const MODAL_IDS = ['alert-modal', 'pwd-modal', 'vault-edit-modal', 'browse-modal', 'size-confirm-modal'];
let modalTrigger = null;
function anyModalOpen() {
  return MODAL_IDS.some(id => !$(id).hidden);
}
function openModal(id, focusSelector) {
  if (!anyModalOpen()) modalTrigger = document.activeElement;
  $(id).hidden = false;
  document.body.style.overflow = 'hidden';
  const target = (focusSelector && $(id).querySelector(focusSelector)) ||
    $(id).querySelector('button:not([disabled]), input:not([disabled]), select:not([disabled])');
  if (target) setTimeout(() => target.focus(), 0);
}
function restoreModalFocus() {
  if (anyModalOpen()) return;
  document.body.style.overflow = '';
  if (modalTrigger && typeof modalTrigger.focus === 'function') modalTrigger.focus();
  modalTrigger = null;
}
function closeModal(id) {
  $(id).hidden = true;
  restoreModalFocus();
}
// ESC 关闭当前弹窗；Tab 在弹窗内循环（焦点陷阱）。
document.addEventListener('keydown', (e) => {
  const open = MODAL_IDS.filter(id => !$(id).hidden);
  if (!open.length) return;
  const box = $(open[open.length - 1]).querySelector('.modal-box');
  if (e.key === 'Escape') {
    e.preventDefault();
    if (open[open.length - 1] === 'alert-modal') $('alert-ok').click();
    else if (open[open.length - 1] === 'pwd-modal') closePrompt();
    else if (open[open.length - 1] === 'vault-edit-modal') closeVaultEdit();
    else if (open[open.length - 1] === 'size-confirm-modal') $('size-confirm-cancel').click();
    else closeBrowseModal();
    return;
  }
  if (e.key !== 'Tab' || !box) return;
  const focusable = [...box.querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])')]
    .filter(el => el.offsetParent !== null);
  if (!focusable.length) return;
  const first = focusable[0], last = focusable[focusable.length - 1];
  if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
});

// iframe 里 Clipboard API 常被禁用，回退 textarea。
function copyText(text) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    return navigator.clipboard.writeText(text).catch(() => legacyCopy(text));
  }
  return legacyCopy(text);
}
function legacyCopy(text) {
  return new Promise((resolve, reject) => {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.cssText = 'position:fixed;left:-9999px;top:0';
    document.body.appendChild(ta);
    ta.focus(); ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    document.body.removeChild(ta);
    ok ? resolve() : reject(new Error('copy failed'));
  });
}

// 密码输入框
// needPassword 自动重试不能写死 'extract'，否则压缩任务要密码时弹窗标题/按钮会错。