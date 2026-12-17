// —— 职责：配置加载、URL 初始化、alert/confirm 对话框 ——
function setMuted(control, disabled, title) {
  control.disabled = disabled;
  const wrap = control.parentElement;
  if (wrap) wrap.classList.toggle('is-muted', disabled);
  control.title = title || '';
}


const FALLBACK_CONFIG = {
  codepages: [
    { value: '', label: '自动 / UTF-8（默认）' }, { value: 'gbk', label: 'GBK / CP936（简体中文）' },
    { value: 'gb18030', label: 'GB18030（简体中文扩展）' }, { value: 'big5', label: 'Big5 / CP950（繁体中文）' },
    { value: 'cp932', label: 'Shift-JIS / CP932（日文）' }, { value: 'cp949', label: 'EUC-KR / CP949（韩文）' },
    { value: 'cp437', label: 'CP437（DOS 西欧）' }, { value: 'cp850', label: 'CP850（DOS 拉丁）' }
  ],
  formats: ['7z', 'zip', 'tar', 'tar.gz', 'tar.bz2', 'tar.xz', 'tar.zst', 'gz', 'bz2', 'xz'],
  extractOnly: ['rar', 'rar5', 'arj', 'lzh', 'iso', 'cab', 'wim'],
  home: '', browseRoots: []
};
async function loadConfig() {
  try {
    cfg = await api('/api/config');
    setStatus(true);
  } catch (e) {
    // 拉取失败给降级默认值，避免下拉永久空白
    cfg = Object.assign({}, FALLBACK_CONFIG);
    // 任务页可能未渲染，用 toast 保证提示可见
    setStatus(false, '配置加载失败，已使用默认值: ' + e.message);
    toast('配置加载失败，已使用默认值: ' + e.message);
  }
  // 保留已推断代码页，避免重建下拉时冲掉
  const guessed = $('codepage') ? $('codepage').value : '';
  const buildCodepages = (sel) => {
    if (!sel) return;
    sel.innerHTML = '';
    for (const c of cfg.codepages) {
      const o = document.createElement('option'); o.value = c.value; o.textContent = c.label; sel.appendChild(o);
    }
  };
  buildCodepages($('codepage'));
  buildCodepages($('archive-codepage'));
  buildCodepages($('pwd-encoding'));
  if (guessed && $('codepage')) $('codepage').value = guessed;
  const fmt = $('archive-fmt'); fmt.innerHTML = '';
  for (const f of cfg.formats) {
    const o = document.createElement('option'); o.value = f; o.textContent = f; fmt.appendChild(o);
  }
  $('archive-fmt').title = '仅解压：' + cfg.extractOnly.join(', ');
  
  applyVolumePreset();
  syncArchiveFormatOptions();
}

function initFromUrl() {
  const p = new URLSearchParams(location.search).get('path');
  if (!p) return;
  // 只进 chip，输入框留空，避免把长路径摊在界面上
  addExtractPicked([p]);
  showTab('extract');
  invalidateListing();   // 同步已选文件 chip 与入口按钮
  $('path-hint').dataset.source = 'file-manager';  // 文件管理器来源标记（invalidate 之后）
  syncExtractMode();
  if (cfg && cfg.settings && cfg.settings.autoStartFromOpen) setAutoStartPending(p);
  doList();
}



$('btn-set-password').onclick = () => {
  const currentPath = currentExtractPath();
  askPassword('',
    (pwd, encoding) => {
      if (!pwd) {
        const had = !!sessionPassword;
        clearSessionPassword();
        if (had) toast('已清除密码');
        return;
      }
      setSessionPassword(pwd, encoding, currentPath);
      toast('密码已设置');
    }, 'extract', null, { prefill: sessionPassword, canClear: true });
};
function updatePasswordButton() {
  const btn = $('btn-set-password');
  if (!btn) return;
  btn.textContent = sessionPassword ? '已设置（点此修改）' : '设置密码…';
  btn.classList.toggle('is-set', !!sessionPassword);
}

// 多条提示排队，避免后一条覆盖前一条的回调
let alertOnClose = null;
const alertQueue = [];
function showAlert(title, message, onClose) {
  if (alertOnClose || !$('alert-modal').hidden) {
    alertQueue.push({ title, message, onClose });
    return;
  }
  showAlertNow(title, message, onClose);
}
function showAlertNow(title, message, onClose) {
  $('alert-title').textContent = title || '提示';
  $('alert-message').textContent = message || '';
  alertOnClose = onClose || null;
  openModal('alert-modal', '#alert-ok');
}
$('alert-ok').onclick = () => {
  closeModal('alert-modal');
  const cb = alertOnClose; alertOnClose = null;
  try { if (cb) cb(); } finally {
    const next = alertQueue.shift();
    if (next) showAlertNow(next.title, next.message, next.onClose);
  }
};


// 按到达顺序排队，避免后到者覆盖回调导致串任务

const confirmQueue = [];
let confirmCurrent = null;

function showConfirm(message, onOk, onCancel) {
  confirmQueue.push({ message: message || '', onOk: onOk || null, onCancel: onCancel || null });
  pumpConfirm();
}

function pumpConfirm() {
  if (confirmCurrent) return;          
  const next = confirmQueue.shift();
  if (!next) return;
  confirmCurrent = next;
  $('size-confirm-message').textContent = next.message;
  openModal('size-confirm-modal', '#size-confirm-ok');
}

function settleConfirm(which) {
  const cur = confirmCurrent;
  confirmCurrent = null;
  closeModal('size-confirm-modal');
  // 回调无论是否抛错都要推进队列，否则后续任务永远等不到确认
  try {
    if (cur && cur[which]) cur[which]();
  } finally {
    pumpConfirm();
  }
}

$('size-confirm-ok').onclick = () => settleConfirm('onOk');
$('size-confirm-cancel').onclick = () => settleConfirm('onCancel');
