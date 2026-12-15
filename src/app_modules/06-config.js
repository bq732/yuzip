// —— 职责：配置加载、URL 初始化、alert/confirm 对话框 ——
function setMuted(control, disabled, title) {
  control.disabled = disabled;
  const wrap = control.parentElement;
  if (wrap) wrap.classList.toggle('is-muted', disabled);
  control.title = title || '';
}

// 配置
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
    // 首次拉取失败给降级默认值，下拉不至于永久空白。
    cfg = Object.assign({}, FALLBACK_CONFIG);
    // 此时任务页可能未渲染（conn-status 不存在），用 toast 保证用户一定看得到。
    setStatus(false, '配置加载失败，已使用默认值: ' + e.message);
    toast('配置加载失败，已使用默认值: ' + e.message);
  }
  // 保留已推断出的代码页，避免重建下拉时冲掉。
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
  // 进压缩页按默认格式置灰并同步自定义分卷输入行。
  applyVolumePreset();
  syncArchiveFormatOptions();
}

function initFromUrl() {
  const p = new URLSearchParams(location.search).get('path');
  if (p) {
    $('open-path').value = p;
    $('path-hint').textContent = '已从文件管理器打开';
    showTab('extract');
    doList();
  }
}

// 主动设密码：绑定当前包（未打开则待绑定），
// 密码仅内存，勾选存入才落库。
$('btn-set-password').onclick = () => {
  const currentPath = $('open-path').value.trim();
  askPassword('可输入密码，或选择密码库中的密码；不需要密码的压缩包会忽略。',
    (pwd, encoding) => {
      setSessionPassword(pwd, encoding, currentPath);
      updatePasswordHint();
      toast(currentPath ? '密码已设置，解压「' + currentPath.split('/').pop() + '」时将使用'
                        : '密码已设置，打开压缩包后生效');
    });
};
function updatePasswordHint() {
  const hint = $('password-hint');
  if (!hint) return;
  if (!sessionPassword) { hint.textContent = '未设置：加密包会在需要时提示'; return; }
  hint.textContent = sessionPasswordPath
    ? '已为「' + sessionPasswordPath.split('/').pop() + '」设置解压密码'
    : '已设置解压密码，打开压缩包后绑定';
}

// 通用提示弹窗
let alertOnClose = null;
function showAlert(title, message, onClose) {
  $('alert-title').textContent = title || '提示';
  $('alert-message').textContent = message || '';
  alertOnClose = onClose || null;
  openModal('alert-modal', '#alert-ok');
}
$('alert-ok').onclick = () => {
  closeModal('alert-modal');
  const cb = alertOnClose; alertOnClose = null;
  if (cb) cb();
};

// 体积超限确认弹窗：继续 / 取消两个回调，点遮罩或 ESC 视为取消。
// 多个任务同时超限时按到达顺序排队，避免后到的覆盖前一个的回调、
// 用户点“继续”却把另一个任务确认掉（串任务）。
const confirmQueue = [];
let confirmCurrent = null;

function showConfirm(message, onOk, onCancel) {
  confirmQueue.push({ message: message || '', onOk: onOk || null, onCancel: onCancel || null });
  pumpConfirm();
}

function pumpConfirm() {
  if (confirmCurrent) return;          // 已有一个在显示，等它收尾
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
  if (cur && cur[which]) cur[which]();
  // 无论回调是否抛错都要推进队列，否则后续任务永远等不到确认。
  pumpConfirm();
}

$('size-confirm-ok').onclick = () => settleConfirm('onOk');
$('size-confirm-cancel').onclick = () => settleConfirm('onCancel');

// 改路径即换包，清旧密码与旧列表，避免成员串包。