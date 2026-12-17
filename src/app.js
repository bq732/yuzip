// —— 职责：全局状态、会话密码、BASE 与 api() 请求封装 ——
import { TrimApp } from './vendor/trimjs.js';

const app = new TrimApp();
const $ = (id) => document.getElementById(id);

// —— 通用小工具：路径输入解析/合并、乱序回包守卫 ——
function normalizePathList(value) {
  return String(value || '').split(',').map(s => s.trim()).filter(Boolean);
}
function mergePaths(base, extra) {
  return [...new Set([...base, ...extra])];
}
// 乱序回包守卫：next() 发起一次请求，isCurrent(seq) 判断回包是否仍是最新，invalidate() 作废在途回包
function createStaleGuard() {
  let seq = 0;
  return { next: () => ++seq, isCurrent: s => s === seq, invalidate: () => { seq++; } };
}
let cfg = null;
let listing = null;
const listGuard = createStaleGuard();    // list 乱序回包守卫
const browseGuard = createStaleGuard();  // browse 乱序回包守卫
let sources = [];
let vault = [];
let vaultLoaded = false;  
let vaultPromise = null;  

let sessionPassword = '';
let sessionPasswordEncoding = '';
let sessionPasswordPath = '';
function clearSessionPassword() {
  sessionPassword = '';
  sessionPasswordEncoding = '';
  sessionPasswordPath = '';
  updatePasswordButton();
}
function setSessionPassword(pwd, encoding, path) {
  sessionPassword = pwd || '';
  sessionPasswordEncoding = encoding || '';
  sessionPasswordPath = path || '';
  updatePasswordButton();
}
// 未绑定包的密码也允许试用一次，否则「先设密码再打开」失效

function cachedPasswordFor(path) {
  if (!sessionPassword) return { password: '', passwordEncoding: '' };
  if (sessionPasswordPath === path || !sessionPasswordPath) {
    return { password: sessionPassword, passwordEncoding: sessionPasswordEncoding };
  }
  return { password: '', passwordEncoding: '' };
}
// 当前密码框请求（队列由 04-password.js 管理）
let pending = null;
// 按任务 ID 存参数，避免串台
const jobParams = new Map();

const BASE = (() => {
  const p = location.pathname.replace(/index\.html?$/i, '');
  return p.endsWith('/') ? p : p + '/';
})();

async function api(path, method = 'GET', payload = null, timeoutMs = 30000) {
  const init = { method, headers: {} };
  if (payload) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(payload); }
  // NAS 网络请求可能长时间挂起，故设超时
  const ctrl = new AbortController();
  init.signal = ctrl.signal;
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  let r, data = null;
  // 定时器必须在 finally 清理，否则失败请求泄漏 timeout
  
  try {
    try {
      r = await fetch(BASE + path.replace(/^\//, ''), init);
    } catch (e) {
      if (e.name === 'AbortError') throw new Error('请求超时，请稍后重试');
      throw e;
    }
    // 解析也计入超时，否则服务端不发 body 时请求永久挂起、in-flight 难复位
    
    try {
      data = await r.json();
    } catch (e) {
      if (e.name === 'AbortError') throw new Error('请求超时，请稍后重试');
      data = null;   
    }
  } finally {
    clearTimeout(timer);
  }
  if (!r.ok || (data && data.ok === false)) {
    const err = new Error((data && data.error) || ('HTTP ' + r.status));
    err.needPassword = !!(data && data.needPassword);
    throw err;
  }
  return data || {};
}

// —— 职责：标签页切换与服务状态轮询 ——
let activeTab = 'extract';
const allTabs = () => [...document.querySelectorAll('.tab')];
function showTab(name) {
  const changed = activeTab !== name;
  activeTab = name;
  const tabs = allTabs();
  for (const t of tabs) {
    const on = t.dataset.tab === name;
    t.classList.toggle('active', on);
    t.setAttribute('aria-selected', on ? 'true' : 'false');
    t.tabIndex = on ? 0 : -1;  
  }
  for (const p of document.querySelectorAll('.panel')) {
    const on = p.id === 'panel-' + name;
    p.hidden = !on;
    p.setAttribute('aria-hidden', on ? 'false' : 'true');
  }
  const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (changed) window.scrollTo({ top: 0, behavior: reduce ? 'auto' : 'smooth' });
  if (name === 'settings') loadVault();
  else if (changed) maskVaultPasswords();
  if (name === 'tasks') startMonitor();
  else if (!monitorRunning) stopMonitor();
}
for (const t of document.querySelectorAll('.tab')) {
  t.onclick = () => showTab(t.dataset.tab);
  
  t.addEventListener('keydown', (e) => {
    const tabs = allTabs();
    const i = tabs.indexOf(t);
    let next = null;
    if (e.key === 'ArrowRight') next = tabs[(i + 1) % tabs.length];
    else if (e.key === 'ArrowLeft') next = tabs[(i + tabs.length - 1) % tabs.length];
    else if (e.key === 'Home') next = tabs[0];
    else if (e.key === 'End') next = tabs[tabs.length - 1];
    if (!next) return;
    e.preventDefault();
    showTab(next.dataset.tab);
    next.focus();
  });
}


// 错误按来源分开记，否则 ping 成功会清掉 jobs 的失败提示


const statusMsgs = {};   
function setStatus(ok, text, source) {
  const el = $('conn-status');
  if (!el) return;
  statusMsgs[source || 'ping'] = ok ? '' : (text || '连接失败');
  const failed = Object.values(statusMsgs).find(Boolean);
  el.hidden = !failed;
  el.textContent = failed || '';
}
// 服务状态并入任务轮询（monitorTick）：任务页/监控期间每轮 /api/jobs 的结果已能反映连接状态，
// 不再另跑 3s 一次的 /api/ping 定时器，避免两条轮询并存与慢网堆叠。
window.addEventListener('pagehide', () => {
  if (!document.persisted) stopMonitor();
});
window.addEventListener('pageshow', (e) => {
  if (e.persisted) startMonitor();
});

// —— 职责：toast、弹窗焦点陷阱与文本复制 ——
let toastTimer = null;
function toast(msg) {
  const el = $('toast');
  el.textContent = msg; el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 4200);
}

// 弹窗回调队列：同一时刻只处理一项，结束后再取下一项
function createCallbackQueue(deliver) {
  const items = [];
  let busy = false;
  let finish = null;
  let current = null;
  function pump() {
    if (busy || !items.length) return;
    busy = true;
    const item = items.shift();
    current = item;
    finish = () => {
      if (!busy) return;
      busy = false;
      finish = null;
      current = null;
      pump();
    };
    deliver(item, finish);
  }
  return {
    push(item) { items.push(item); pump(); },
    finish() { if (finish) finish(); },
    get current() { return current; },
  };
}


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

document.addEventListener('keydown', (e) => {
  const open = [...document.querySelectorAll('.modal')].filter(el => !el.hidden).map(el => el.id);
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

// iframe 中 Clipboard API 常被禁用，故回退 textarea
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

// —— 职责：密码输入弹窗与请求排队 ——
function passwordModeForEndpoint(endpoint) {
  return endpoint && String(endpoint).indexOf('archive') >= 0 ? 'archive' : 'extract';
}

// 清除键只在允许清空（设置密码）且输入框有内容时出现
let pwdClearAllowed = false;
function syncPwdClear() {
  const clearBtn = $('pwd-clear'), input = $('pwd-input');
  if (clearBtn && input) clearBtn.hidden = !pwdClearAllowed || !input.value;
}
function withPassword(payload, pwd, encoding) {
  return Object.assign({}, payload, {
    password: pwd, passwordEncoding: encoding || ''
  });
}
// opts.prefill 预填已有密码，opts.canClear 允许清空后确定（回到无密码）
const pwdQueue = createCallbackQueue((item) => {
  const { desc, onOk, mode, onCancel, opts } = item;
  pending = onOk;
  pending._mode = mode || 'extract';
  pending._onCancel = onCancel || null;
  pending._opts = opts || null;
  const archiveMode = pending._mode === 'archive';
  // 「提前设置密码」与「包里要密码」是两件事：前者留空即不带密码，后者必须输入
  const settingPwd = archiveMode || !!(opts && opts.canClear);
  $('pwd-title').textContent = archiveMode ? '设置压缩密码' : (settingPwd ? '设置解压密码' : '输入密码');
  $('pwd-input').placeholder = archiveMode ? '压缩密码' : '解压密码';
  $('pwd-desc').textContent = desc || (archiveMode ? '留空则不加密。'
    : (settingPwd ? '留空则不使用密码。' : '该压缩包已加密，请输入解压密码。'));
  $('pwd-ok').textContent = archiveMode ? '应用' : '确定';
  
  // 复用弹窗时先收起清除键，下面按内容再决定是否显示
  const clearBtn = $('pwd-clear');
  if (clearBtn) clearBtn.hidden = true;
  const prefill = archiveMode ? (archivePwd || '') : ((opts && opts.prefill) || '');
  $('pwd-input').value = prefill;
  pwdClearAllowed = !!(archiveMode || (opts && opts.canClear));
  syncPwdClear();
  const pwdEnc = $('pwd-encoding');
  const caps = archiveMode ? capabilities() : null;
  if (pwdEnc) {
    
    pwdEnc.value = archiveMode ? (archivePwdEnc || '') : '';
    const encDisabled = archiveMode ? !caps.passwordEncoding : false;
    setMuted(pwdEnc, encDisabled,
      encDisabled ? '非 ZIP 格式的密码固定按 UTF-8 处理，无需选择编码' : '');
  }
  const pwdEncHint = $('pwd-encoding-hint');
  if (pwdEncHint) {
    pwdEncHint.textContent = !archiveMode
      ? '按打包时的编码选择，常见 GBK / UTF-8。'
      : caps.passwordEncoding
        ? '自研 AES 写入器，密码必须使用创建压缩包时使用的编码。'
        : '非 ZIP 格式的密码固定按 UTF-8 处理，无需选择编码。';
    
    pwdEncHint.hidden = !!(archiveMode && caps && !caps.passwordEncoding);
  }
  
  const saveWrap = $('pwd-save-wrap');
  if (saveWrap) {
    saveWrap.hidden = false;
    $('pwd-save').checked = false;
  }
  // 先开弹窗再拉库，避免网络延迟卡住弹框
  openModal('pwd-modal', '#pwd-input');
  const wrap = $('pwd-saved-wrap'), sel = $('pwd-saved');
  sel.innerHTML = '';
  wrap.hidden = true;
  loadVault().then(() => {
    // 回调需校验弹框仍属本次请求（可能已关闭/复用）
    if (pending !== onOk || !sel.isConnected) return;
    sel.innerHTML = '';
    if (vault.length) {
      const opt0 = document.createElement('option');
      opt0.value = ''; opt0.textContent = '手动输入';
      sel.appendChild(opt0);
      for (const v of vault) {
        const o = document.createElement('option');
        o.value = v.password;
        o.textContent = v.label || '未命名';
        sel.appendChild(o);
      }
      wrap.hidden = false;
    } else {
      wrap.hidden = true;
    }
  });
});
function askPassword(desc, onOk, mode, onCancel, opts) {
  pwdQueue.push({ desc, onOk, mode, onCancel, opts });
}
function closePrompt() {
  closeModal('pwd-modal');
  const canceled = pending; pending = null;
  try {
    if (canceled && canceled._onCancel) canceled._onCancel();
  } finally {
    pwdQueue.finish();
  }
}
$('pwd-cancel').onclick = closePrompt;
$('pwd-input').onkeydown = (e) => { if (e.key === 'Enter' && !e.isComposing) $('pwd-ok').click(); };
$('pwd-input').addEventListener('input', syncPwdClear);
$('pwd-clear').onclick = () => {
  $('pwd-input').value = '';
  $('pwd-saved').value = '';
  syncPwdClear();
  $('pwd-input').focus();
};
$('pwd-saved').onchange = () => {
  const v = $('pwd-saved').value;
  if (v) { $('pwd-input').value = v; syncPwdClear(); }
};
$('pwd-ok').onclick = () => {
  const pwd = $('pwd-input').value;
  
  const canEmpty = !!pending && (pending._mode === 'archive'
    || !!(pending._opts && pending._opts.canClear));
  if (!pwd && !canEmpty) { toast('请输入密码'); return; }
  const encoding = $('pwd-encoding') ? $('pwd-encoding').value : '';
  const saveToVault = !!($('pwd-save-wrap') && !$('pwd-save-wrap').hidden && $('pwd-save').checked);
  const fn = pending;
  closeModal('pwd-modal'); pending = null;
  try {
    if (fn) fn(pwd, encoding);
    if (saveToVault && pwd) {
      savePassword(pwd, vaultTimeLabel()).then((r) => {
        if (r && r.existed) toast('该密码已在密码库中');
        else if (r && r.ok) toast('已存入密码库');
      });
    }
  } finally {
    pwdQueue.finish();
  }
};

// —— 职责：密码库读取、渲染与增删改 ——
const vaultGuard = createStaleGuard();
function invalidateVault() { vaultGuard.invalidate(); vaultLoaded = false; vaultPromise = null; }

function reloadVault() { invalidateVault(); return loadVault(); }
function loadVault() {
  if (vaultLoaded) return Promise.resolve();
  if (vaultPromise) return vaultPromise;
  const seq = vaultGuard.next();
  vaultPromise = api('/api/vault', 'POST', { action: 'list' }).then((r) => {
    if (!vaultGuard.isCurrent(seq)) return;
    vault = r.items || [];
    renderVault();
    vaultLoaded = true;
  }).catch((e) => {
    if (!vaultGuard.isCurrent(seq)) return;
    vaultLoaded = false;
    toast('密码库读取失败: ' + e.message);
  }).finally(() => {
    if (vaultGuard.isCurrent(seq)) vaultPromise = null;
  });
  return vaultPromise;
}
function maskVaultPasswords() {
  for (const pw of document.querySelectorAll('#vault-list .vault-pw')) pw.textContent = '••••••';
}
function renderVault() {
  const box = $('vault-list');
  box.innerHTML = '';
  if (!vault.length) {
    box.innerHTML = '<p class="muted empty">还没有保存的密码。保存后可在密码弹窗中选用。</p>';
    return;
  }
  for (const v of vault) {
    const row = document.createElement('div');
    row.className = 'vault-row';
    const name = document.createElement('span');
    name.className = 'vault-name';
    name.textContent = v.label || '未命名';
    const pw = document.createElement('span');
    pw.className = 'vault-pw muted';
    pw.textContent = '••••••';
    const eye = document.createElement('button');
    eye.className = 'ghost icon'; eye.textContent = '👁'; eye.title = '显示/隐藏';
    eye.onclick = () => { pw.textContent = pw.textContent === '••••••' ? v.password : '••••••'; };
    const edit = document.createElement('button');
    edit.className = 'ghost icon'; edit.textContent = '✎'; edit.title = '修改';
    edit.onclick = () => openVaultEdit(v);
    const del = document.createElement('button');
    del.className = 'ghost icon'; del.textContent = '✕'; del.title = '删除';
    del.onclick = async () => {
      try { await api('/api/vault', 'POST', { action: 'delete', id: v.id }); await reloadVault(); toast('已删除'); }
      catch (e) { toast('删除失败: ' + e.message); }
    };
    const main = document.createElement('div');
    main.className = 'vault-main';
    main.append(name, pw);
    const actions = document.createElement('div');
    actions.className = 'vault-actions';
    actions.append(eye, edit, del);
    row.append(main, actions);
    box.appendChild(row);
  }
}

function vaultTimeLabel() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) +
    ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
}
async function savePassword(password, label) {
  try {
    const r = await api('/api/vault', 'POST', { action: 'save', password, label });
    await reloadVault();
    return r;
  } catch (e) {
    toast('保存密码失败: ' + e.message);   
    return null;
  }
}
let editingVaultId = null;
function openVaultEdit(v) {
  editingVaultId = v.id;
  $('vault-edit-pass').value = v.password || '';
  $('vault-edit-label').value = v.label || '';
  openModal('vault-edit-modal', '#vault-edit-pass');
}
function closeVaultEdit() {
  closeModal('vault-edit-modal');
  editingVaultId = null;
  $('vault-edit-pass').value = '';
  $('vault-edit-label').value = '';
}
$('vault-edit-cancel').onclick = closeVaultEdit;
$('vault-edit-save').onclick = async () => {
  const password = $('vault-edit-pass').value;
  if (!password) { toast('请输入密码'); return; }
  try {
    await api('/api/vault', 'POST', { action: 'update', id: editingVaultId,
      password, label: $('vault-edit-label').value.trim() });
    closeVaultEdit();
    await reloadVault();
    toast('已修改');
  } catch (e) { toast('修改失败: ' + e.message); }
};
$('vault-edit-pass').onkeydown = (e) => { if (e.key === 'Enter' && !e.isComposing) $('vault-edit-save').click(); };

$('btn-vault-add').onclick = async () => {
  const pw = $('vault-pass').value;
  if (!pw) { toast('请输入密码'); return; }
  if (await savePassword(pw, $('vault-label').value.trim())) {
    toast('已保存到密码库');
    
    $('vault-pass').value = ''; $('vault-label').value = '';
  }
};

// —— 职责：配置加载、URL 初始化、alert/confirm 对话框 ——
function setMuted(control, disabled, title) {
  control.disabled = disabled;
  const wrap = control.parentElement;
  if (wrap) wrap.classList.toggle('is-muted', disabled);
  control.title = title || '';
}


// 兜底能力表只在 /api/config 拉取失败时使用，字段与后端 archive_format_capabilities 同构；
// 正常路径由后端单点下发 archiveCapabilities（与 do_archive 实际分支保持一致）。
const FALLBACK_FORMATS = ['7z', 'zip', 'tar', 'tar.gz', 'tar.bz2', 'tar.xz', 'tar.zst', 'gz', 'bz2', 'xz'];
const FALLBACK_ZIP_LIKE = ['zip', 'jar', 'whl', 'apk', 'epub', 'docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp'];
function fallbackArchiveCapabilities() {
  const volumeOk = ['7z', ...FALLBACK_ZIP_LIKE,
    'tar.gz', 'tgz', 'tar.bz2', 'tbz2', 'tar.xz', 'txz'];
  const caps = {};
  for (const f of FALLBACK_FORMATS) {
    caps[f] = {
      volume: volumeOk.includes(f),
      archiveCodepage: FALLBACK_ZIP_LIKE.includes(f),
      password: f === '7z' || f === 'zip',
      passwordEncoding: f === 'zip',
    };
  }
  return caps;
}
const FALLBACK_CONFIG = {
  codepages: [
    { value: '', label: '自动 / UTF-8（默认）' }, { value: 'gbk', label: 'GBK / CP936（简体中文）' },
    { value: 'gb18030', label: 'GB18030（简体中文扩展）' }, { value: 'big5', label: 'Big5 / CP950（繁体中文）' },
    { value: 'cp932', label: 'Shift-JIS / CP932（日文）' }, { value: 'cp949', label: 'EUC-KR / CP949（韩文）' },
    { value: 'cp437', label: 'CP437（DOS 西欧）' }, { value: 'cp850', label: 'CP850（DOS 拉丁）' }
  ],
  formats: FALLBACK_FORMATS,
  archiveCapabilities: fallbackArchiveCapabilities(),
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
const alertQueue = createCallbackQueue((item) => {
  $('alert-title').textContent = item.title || '提示';
  $('alert-message').textContent = item.message || '';
  alertOnClose = item.onClose || null;
  openModal('alert-modal', '#alert-ok');
});
function showAlert(title, message, onClose) {
  alertQueue.push({ title, message, onClose });
}
$('alert-ok').onclick = () => {
  closeModal('alert-modal');
  const cb = alertOnClose; alertOnClose = null;
  try { if (cb) cb(); } finally { alertQueue.finish(); }
};

// 按到达顺序排队，避免后到者覆盖回调导致串任务
const confirmQueue = createCallbackQueue((item) => {
  $('size-confirm-message').textContent = item.message;
  openModal('size-confirm-modal', '#size-confirm-ok');
});
function showConfirm(message, onOk, onCancel) {
  confirmQueue.push({ message: message || '', onOk: onOk || null, onCancel: onCancel || null });
}

function settleConfirm(which) {
  const cur = confirmQueue.current;
  closeModal('size-confirm-modal');
  // 回调无论是否抛错都要推进队列，否则后续任务永远等不到确认
  try {
    if (cur && cur[which]) cur[which]();
  } finally {
    confirmQueue.finish();
  }
}

$('size-confirm-ok').onclick = () => settleConfirm('onOk');
$('size-confirm-cancel').onclick = () => settleConfirm('onCancel');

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
  autoStartFromOpen: false,
  recursiveExtract: false,
  detectHiddenArchives: false,
  recursiveDepth: 3,
  recursiveLimit: 200,
  cleanupNested: false,
  keepHiddenCarriers: false,
  deleteOriginal: false,
};
function currentSettings() {
  return Object.assign({}, SETTING_DEFAULTS, (cfg && cfg.settings) || {});
}
function syncFeatureOptionState() {
  const recEl = $('set-recursive');
  const recursive = !!(recEl && recEl.checked);
  for (const id of ['set-hidden-archives', 'set-recursive-depth', 'set-recursive-limit', 'set-cleanup-nested']) {
    const el = $(id);
    if (el) setMuted(el, !recursive, recursive ? '' : '开启「自动递归解压内层压缩包」后可调');
  }
  const archEl = $('set-hidden-archives');
  const showCarriers = recursive && !!(archEl && archEl.checked);
  const carriers = $('hidden-carrier-options');
  if (carriers) carriers.hidden = !showCarriers;
  const cleanEl = $('set-cleanup-nested');
  const cleanup = !!(cleanEl && cleanEl.checked);
  const keepMuted = !showCarriers || !cleanup;
  setMuted($('set-keep-carriers'), keepMuted, keepMuted
    ? (showCarriers ? '开启「成功后清理中间压缩包」后可调' : '开启递归解压并识别隐写包后可调') : '');
}
function renderSettingsForm() {
  const s = currentSettings();
  const setChecked = (id, value) => { const el = $(id); if (el) el.checked = !!value; };
  setChecked('set-auto-password', s.autoPassword);
  setChecked('set-auto-start', s.autoStartFromOpen);
  setChecked('set-recursive', s.recursiveExtract);
  setChecked('set-hidden-archives', s.detectHiddenArchives);
  setChecked('set-cleanup-nested', s.cleanupNested);
  setChecked('set-keep-carriers', s.keepHiddenCarriers);
  setChecked('set-delete-original', s.deleteOriginal);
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
    autoPassword: !!($('set-auto-password') && $('set-auto-password').checked),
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
  try {
    const r = await api('/api/settings', 'POST', patch);
    cfg = cfg || {};
    if (r && r.settings) cfg.settings = r.settings;
    else cfg.settings = patch;
  } catch (e) {
    if (latestSettingsPatch === patch) {
      renderSettingsForm();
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
    const active = jobs.filter(j => !j.done);
    if (!active.length) return;
    startMonitor(true);
    const openedPath = currentExtractPath();
    if (!openedPath) showTab('tasks');
    toast('已连接后台任务：' + active.length + ' 个运行中');
  } catch (e) { /* 连接不上时由任务页现有提示处理 */ }
}

// 设置项改动即自动保存，无需手动点保存；新任务开始时读取最新设置。
for (const el of document.querySelectorAll('#panel-settings .settings-list input, #panel-settings .settings-list select')) {
  el.addEventListener('change', onSettingsChanged);
  if (el.type === 'number') {
    el.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.isComposing) el.blur(); });
  }
}

// —— 职责：列目录与日志/大小格式化 ——
function invalidateListing() {
  // 手动改路径视为脱离文件管理器来源，清掉来源标记让提示回到通用文案
  clearAutoStartPending();
  const hint = $('path-hint');
  if (hint && hint.dataset.source) delete hint.dataset.source;
  
  if (sessionPassword && sessionPasswordPath
      && !extractSelection().includes(sessionPasswordPath)) {
    clearSessionPassword();
  }
  if (listing) { listing = null; renderListing(); }
  
  renderExtractChips();
}


async function doList(password, passwordEncoding) {
  const path = currentExtractPath();
  if (!path) { toast('请先填写压缩包路径'); return; }
  // 换包只清已绑定其它包的密码；未绑定的保留试用（先设密码后开包）
  if (sessionPassword && sessionPasswordPath && sessionPasswordPath !== path) clearSessionPassword();
  const cached = cachedPasswordFor(path);
  const usePwd = password || cached.password;
  const useEnc = password !== undefined
    ? (passwordEncoding || '')
    : cached.passwordEncoding;
  const seq = listGuard.next();
  try {
    const result = await api('/api/list', 'POST', {
      path, codepage: $('codepage').value,
      password: usePwd, passwordEncoding: useEnc
    }, 60000);
    // 丢弃迟到请求，避免覆盖新包列表
    if (!listGuard.isCurrent(seq) || currentExtractPath() !== path) return;
    // 用输入框原值绑定（后端返回的是规范化路径）
    result.path = path;
    listing = result;
    renderListing();
    // 后缀兜底需告知用户，避免误认为已确认
    if (listing.notice) toast(listing.notice);
    // 自动匹配成功则以它为准；否则绑定本次输入的密码
    if (listing.autoPassword && listing.autoPassword.used) {
      clearSessionPassword();
      toast('已自动匹配密码（来源：' + listing.autoPassword.source + '）');
    } else if (usePwd) {
      setSessionPassword(usePwd, useEnc, path);
    }
    // 从文件管理器打开且开启自动开始解压：列出内容后直接开始
    consumeAutoStartAfterList(path, result);
  } catch (e) {
    if (!listGuard.isCurrent(seq) || currentExtractPath() !== path) return;
    if (e.needPassword) {
      // 先清失效缓存再弹框，避免输错后无法重输
      clearSessionPassword();
      askPassword(e.message, (pwd, encoding) => {
        if (listGuard.isCurrent(seq) && currentExtractPath() === path) doList(pwd, encoding);
        else clearAutoStartPending();
      }, 'extract', clearAutoStartPending);
      return;
    }
    // 密码错误则清掉本包缓存
    clearAutoStartPending();
    if (e.message && (e.message.indexOf('密码错误') >= 0 || e.message.indexOf('wrong password') >= 0)) {
      clearSessionPassword();
    }
    
    if (e.message && e.message.indexOf('无法识别该文件为压缩包') >= 0) {
      showAlert('无法打开', e.message + '。请选择压缩包文件。');
      listing = null;
      renderListing();
      return;
    }
    toast('打开失败: ' + e.message);
  }
}

// 仅用于界面显示：按 1024 进位、四舍五入到 1 位小数（大数进位后可能升一级），
// 与后端 _human_bytes / 7z 日志口径不同，复制与日志原文不经过这里，不要跨语言统一。
function humanSize(n) {
  const v = Number(n);
  if (!v) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0, x = v;
  while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
  let s = i === 0 ? String(x) : x.toFixed(x >= 10 ? 0 : 1);
  // 四舍五入可能进位到 1024（如 1048575B），需再升一级
  if (Number(s) >= 1024 && i < u.length - 1) {
    i++; s = (Number(s) / 1024).toFixed(1);
  }
  return s + ' ' + u[i];
}

// 只改显示单位，复制输出仍用接口原始日志

function formatLogSizes(text) {
  return text.replace(/^(\s*(?:Physical Size|Packed Size|Size|Compressed)\s*[:=]\s*)(\d+)\s*$/gm,
    (m, prefix, n) => prefix + humanSize(Number(n)));
}

function jobLogText(j) {
  const raw = (j.log && j.log.length) ? j.log.join('\n') : (j.error || '暂无输出');
  return formatLogSizes(raw);
}

// —— 职责：成员树构建、勾选态与渲染 ——
let treeRoot = null;
let treeNodes = new Map();
let treeCountsStale = false;
// 大目录窗口化渲染：超过阈值时只挂载视口附近的行，固定行高 + 上下占位撑起滚动高度。
const TREE_VIRTUAL_THRESHOLD = 600;
const TREE_WINDOW_BUFFER = 12;
let treeFlat = [];
let treeVirtual = false;
let treeWinStart = -1;
let treeWinEnd = -1;
let treeScrollRaf = 0;
// 复用 Collator，万级成员每次新建太贵
const NAME_COLLATOR = new Intl.Collator('zh-Hans-CN', { numeric: true, sensitivity: 'base' });


// 深层默认折叠：全展开会造全量DOM且勾选遍历整树，界面卡住

// 按 FixedPath 建树，中间目录才显示正确名字
function entryShownPath(e) {
  const raw = (e && e.FixedPath && $('codepage').value) ? e.FixedPath : ((e && e.Path) || '');
  return raw.replace(/\\/g, '/');
}
function buildEntryTree(entries) {
  treeNodes = new Map();
  const root = { name: '', path: '', folder: true, entry: null, children: new Map(), _expanded: true, _parent: null };
  const expandTop = entries.length <= 200;
  for (const e of entries) {
    const full = entryShownPath(e);
    const parts = full.split('/').filter(Boolean);
    let node = root, acc = '';
    parts.forEach((part, i) => {
      acc = acc ? acc + '/' + part : part;
      const isLast = i === parts.length - 1;
      let child = node.children.get(part);
      if (!child) {
        child = { name: part, path: acc, folder: isLast ? !!e.Folder : true,
                  entry: isLast ? e : null, children: new Map(), _expanded: expandTop && i === 0, _parent: node };
        node.children.set(part, child);
        treeNodes.set(acc, child);
      } else if (isLast && e.Folder) {
        child.folder = true; child.entry = e;
      }
      node = child;
    });
  }
  computeNodeSizes(root);
  initTreeSelection(root);
  return root;
}

// 显式栈后序（非递归）算大小并缓存，承受上千层畸形路径

function computeNodeSizes(root) {
  if (!root) return 0;
  const stack = [[root, false]];
  while (stack.length) {
    const top = stack[stack.length - 1];
    const node = top[0];
    if (!top[1]) {
      top[1] = true;                      
      for (const c of node.children.values()) stack.push([c, false]);
      continue;
    }
    stack.pop();
    let childSum = 0;
    for (const c of node.children.values()) childSum += c._size || 0;
    const own = node.entry ? (Number(node.entry.Size) || 0) : 0;
    node._size = (node.children.size ? 0 : own) + childSum;
  }
  return root._size || 0;
}
// 只收集叶子（文件名），目录自身不进入 selected/提交成员；迭代防深目录爆栈。
function treePaths(node, out) {
  const stack = [node];
  while (stack.length) {
    const n = stack.pop();
    if (n.children.size) for (const c of n.children.values()) stack.push(c);
    else if (!n.folder) out.push(n.path);
  }
  return out;
}
function allTreePaths() {
  const out = [];
  if (treeRoot) for (const c of treeRoot.children.values()) treePaths(c, out);
  return out;
}
// 建树/全选切换后一次性初始化每个节点的可选叶子数与已选数，之后勾选只做局部增量更新
function initTreeSelection(root) {
  if (listing && !(listing.selected instanceof Set)) listing.selected = new Set(listing.selected || []);
  const set = (listing && listing.selected) || new Set();
  const all = !!(listing && listing.selectAll);
  const stack = [];
  if (root) stack.push([root, false]);
  while (stack.length) {
    const top = stack[stack.length - 1];
    const node = top[0];
    if (!top[1]) {
      top[1] = true;
      for (const c of node.children.values()) stack.push([c, false]);
      continue;
    }
    stack.pop();
    if (node.children.size) {
      let total = 0, hits = 0;
      for (const c of node.children.values()) { total += c._leafTotal || 0; hits += c._checkedCount || 0; }
      node._leafTotal = total; node._checkedCount = hits;
    } else {
      const total = node.folder ? 0 : 1;
      node._leafTotal = total;
      node._checkedCount = total && (all || set.has(node.path)) ? 1 : 0;
    }
  }
  treeCountsStale = false;
}
function nodeState(node) {
  if (!node || !node._leafTotal) return 'unchecked';
  if (listing && listing.selectAll) return 'checked';
  if (treeCountsStale || !listing || !listing.selected || !listing.selected.size) return 'unchecked';
  return node._checkedCount === 0 ? 'unchecked' : (node._checkedCount === node._leafTotal ? 'checked' : 'partial');
}

function totalExtractSize() {
  if (!treeRoot) return 0;
  let total = 0;
  for (const c of treeRoot.children.values()) total += c._size || 0;
  return total;
}
function setNodeChecked(node, checked) {
  if (!listing || !node) return;
  if (!(listing.selected instanceof Set)) listing.selected = new Set(listing.selected || []);
  if (listing.selectAll) {
    listing.selected = new Set(allTreePaths());
    listing.selectAll = false;
    initTreeSelection(treeRoot);
  } else if (treeCountsStale) {
    initTreeSelection(treeRoot);
  }
  const set = listing.selected;
  const touched = [];
  const stack = [node];
  while (stack.length) {
    const n = stack.pop();
    touched.push(n);
    for (const c of n.children.values()) stack.push(c);
  }
  const old = node._checkedCount;
  for (const n of touched) {
    if (!n.children.size && !n.folder) checked ? set.add(n.path) : set.delete(n.path);
    n._checkedCount = checked ? n._leafTotal : 0;
  }
  const delta = node._checkedCount - old;
  if (delta) for (let p = node._parent; p; p = p._parent) p._checkedCount += delta;
  for (const n of touched) updateRowState(n);
  for (let p = node._parent; p; p = p._parent) updateRowState(p);
  syncTreeHeader();
}

function applyRowState(row, node) {
  const sel = row && row._sel;
  if (!sel || !node) return;
  const st = nodeState(node);
  const next = st === 'checked', ind = st === 'partial';
  if (sel.checked !== next) sel.checked = next;
  if (sel.indeterminate !== ind) sel.indeterminate = ind;
}
function updateRowState(node) {
  if (node && node._row) applyRowState(node._row, node);
}
// 只同步当前可见行，不重算全树状态。
function refreshTreeChecks() {
  for (const row of $('filelist').querySelectorAll('.tree-row')) {
    applyRowState(row, treeNodes.get(row.dataset.path));
  }
  syncTreeHeader();
}

function syncTreeHeader() {
  const total = (treeRoot && treeRoot._leafTotal) || 0;
  const all = !!(listing && total && (listing.selectAll ||
    (!treeCountsStale && treeRoot._checkedCount === total)));
  const any = !!(listing && total && (listing.selectAll ||
    (!treeCountsStale && treeRoot._checkedCount > 0)));
  const selAll = $('sel-all');
  if (selAll) {
    selAll.checked = all;
    selAll.indeterminate = any && !all;
  }
  syncExtractMode();
  updateSelCount();
}
function makeTreeRow(node, depth) {
  const row = document.createElement('div');
  row.className = 'file-row tree-row';
  row.dataset.path = node.path;
  row.dataset.depth = depth;
  row.style.paddingLeft = (6 + depth * 16) + 'px';
  // 缓存行内引用，避免勾选/展开时再 querySelector 整树
  const sel = document.createElement('input'); sel.type = 'checkbox';
  const emptyDir = node.folder && !node._leafTotal;
  sel.disabled = !!emptyDir;
  sel.setAttribute('aria-label', '选择 ' + node.name);
  const st = nodeState(node);
  sel.checked = st === 'checked'; sel.indeterminate = st === 'partial';
  sel.onchange = () => setNodeChecked(node, sel.checked);
  row.appendChild(sel);
  const tog = document.createElement('span'); tog.className = 'tree-toggle';
  if (node.children.size) {
    tog.textContent = node._expanded ? '▾' : '▸';
    tog.setAttribute('role', 'button');
    tog.setAttribute('tabindex', '0');
    tog.setAttribute('aria-label', (node._expanded ? '折叠 ' : '展开 ') + node.name);
    tog.onclick = () => toggleTreeNode(node);
    tog.onkeydown = (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleTreeNode(node); }
    };
  }
  row.appendChild(tog);
  const name = document.createElement('span');
  name.className = 'file-name' + (node.folder ? ' folder' : '') + (node.entry && node.entry.Garbled ? ' bad' : '');
  name.textContent = node.name;
  
  name.title = node.path || node.name;
  name.onclick = () => { if (sel.disabled) return; sel.checked = !sel.checked; sel.onchange(); };
  row.appendChild(name);
  const sz = document.createElement('span'); sz.className = 'file-size muted';
  sz.textContent = humanSize(node._size || 0);
  row.appendChild(sz);
  row._sel = sel;
  node._row = row;
  return row;
}

function sortKids(node) {
  const kids = [...node.children.values()];
  kids.sort((a, b) => (b.folder - a.folder) || NAME_COLLATOR.compare(a.name, b.name));
  return kids;
}

// 只重画该子树、复用勾选缓存，避免几万条时整树重建/O(全树)重算

function toggleTreeNode(node) {
  node._expanded = !node._expanded;
  if (treeVirtual) { renderTree(); return; }
  const fl = $('filelist');
  const row = node._row;
  if (!row || !fl.contains(row)) { renderTree(); return; }
  // 普通渲染下展开后若可见行数跨过阈值，切到窗口化，别一次性挂满整棵树
  if (node._expanded && treeNodes.size > TREE_VIRTUAL_THRESHOLD &&
      flattenVisibleTree().length > TREE_VIRTUAL_THRESHOLD) {
    renderTree();
    return;
  }
  const depth = Number(row.dataset.depth || 0);
  
  let next = row.nextElementSibling;
  while (next && next.classList.contains('tree-row') && Number(next.dataset.depth) > depth) {
    const victim = next; next = next.nextElementSibling; victim.remove();
  }
  const tog = row.querySelector('.tree-toggle');
  if (tog) {
    tog.textContent = node._expanded ? '▾' : '▸';
    tog.setAttribute('aria-label', (node._expanded ? '折叠 ' : '展开 ') + node.name);
  }
  if (!node._expanded || !node.children.size) return;
  const frag = document.createDocumentFragment();
  const stack = [];
  for (const c of sortKids(node).reverse()) stack.push([c, depth + 1]);
  while (stack.length) {
    const [n, d] = stack.pop();
    frag.appendChild(makeTreeRow(n, d));
    if (n.children.size && n._expanded) {
      for (const c of sortKids(n).reverse()) stack.push([c, d + 1]);
    }
  }
  if (next) fl.insertBefore(frag, next); else fl.appendChild(frag);
}

// 显式栈代替递归防深目录爆栈；先攒 DocumentFragment 再入 DOM 减少重排

function flattenVisibleTree() {
  const out = [];
  if (!treeRoot) return out;
  const stack = [];
  for (const c of sortKids(treeRoot).reverse()) stack.push([c, 0]);
  while (stack.length) {
    const [node, depth] = stack.pop();
    out.push([node, depth]);
    if (node.children.size && node._expanded) {
      for (const c of sortKids(node).reverse()) stack.push([c, depth + 1]);
    }
  }
  return out;
}

function treeRowHeight(fl) {
  const css = getComputedStyle(fl).getPropertyValue('--tree-row-h');
  const n = parseFloat(css);
  return n > 0 ? n : 36;
}

// 按滚动位置只渲染窗口内可见行；上下占位块保持总滚动高度与行号对齐。
function renderTreeWindow(force) {
  const fl = $('filelist');
  const len = treeFlat.length;
  if (!treeVirtual) return;
  const rowH = treeRowHeight(fl);
  const viewH = fl.clientHeight || 320;
  const totalH = len * rowH;
  const maxTop = Math.max(0, totalH - viewH);
  const top = Math.min(Math.max(0, fl.scrollTop), maxTop);
  let start = Math.max(0, Math.floor(top / rowH) - TREE_WINDOW_BUFFER);
  let end = Math.min(len, Math.ceil((top + viewH) / rowH) + TREE_WINDOW_BUFFER);
  if (start > len) start = len;
  if (end < start) end = start;
  if (!force && start === treeWinStart && end === treeWinEnd) return;
  treeWinStart = start; treeWinEnd = end;
  const frag = document.createDocumentFragment();
  if (start > 0) {
    const pad = document.createElement('div');
    pad.className = 'tree-pad';
    pad.style.height = (start * rowH) + 'px';
    frag.appendChild(pad);
  }
  for (let i = start; i < end; i++) {
    const [node, depth] = treeFlat[i];
    frag.appendChild(makeTreeRow(node, depth));
  }
  if (end < len) {
    const pad = document.createElement('div');
    pad.className = 'tree-pad';
    pad.style.height = ((len - end) * rowH) + 'px';
    frag.appendChild(pad);
  }
  fl.replaceChildren(frag);
  if (fl.scrollTop !== top) fl.scrollTop = top;
}

function onTreeScroll() {
  if (!treeVirtual || treeScrollRaf) return;
  treeScrollRaf = requestAnimationFrame(() => {
    treeScrollRaf = 0;
    if (treeVirtual) renderTreeWindow(false);
  });
}

function renderTree() {
  const fl = $('filelist'); const top = fl.scrollTop;
  treeFlat = flattenVisibleTree();
  treeVirtual = treeFlat.length > TREE_VIRTUAL_THRESHOLD;
  fl.classList.toggle('tree-virtual', treeVirtual);
  if (!treeVirtual) {
    fl.innerHTML = '';
    const frag = document.createDocumentFragment();
    for (const [node, depth] of treeFlat) frag.appendChild(makeTreeRow(node, depth));
    fl.appendChild(frag);
    fl.scrollTop = top;
  } else {
    treeWinStart = -1; treeWinEnd = -1;
    renderTreeWindow(true);
  }
  syncTreeHeader();
}

function renderListing() {
  if (!listing) {
    syncListCardMode();
    treeRoot = null;
    treeNodes = new Map();
    treeCountsStale = false;
    treeFlat = []; treeVirtual = false;
    $('filelist').classList.remove('tree-virtual');
    $('filelist').innerHTML = '';
    $('list-summary').textContent = '';
    syncExtractMode();
    $('sel-count').textContent = '未选择时解压全部内容';
    return;
  }
  if (!(listing.selected instanceof Set)) listing.selected = new Set(listing.selected || []);
  // 仅列表原隐藏时滚动，避免打断当前位置
  const justOpened = $('list-card').hidden;
  syncListCardMode();
  if (justOpened) {
    requestAnimationFrame(() => {
      const card = $('list-card');
      if (card && card.scrollIntoView) card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
  }
  const fmt = listing.format ? (' · ' + listing.format.toUpperCase()) : (listing.zip ? ' · ZIP' : '');
  // 先定编码再建树，否则会按乱码路径建树
  if (listing.guessedCodepage && !$('codepage').value) {
    $('codepage').value = listing.guessedCodepage;
    toast(`检测到非 UTF-8 文件名，已按 ${listing.guessedCodepage.toUpperCase()} 还原`);
  } else if (listing.suggestCodepage && !$('codepage').value) {
    toast('检测到乱码文件名，可在「文件名编码」里选择 GBK 后重新打开');
  }
  treeRoot = buildEntryTree(listing.entries);
  const total = totalExtractSize();
  const sizeText = total ? ' · 解压后共 ' + humanSize(total) : '';
  $('list-summary').textContent = `${listing.count} 项${fmt}${sizeText}`;
  renderTree();
}

function updateSelCount() {
  let n = 0;
  if (listing) {
    if (listing.selectAll) n = (treeRoot && treeRoot._leafTotal) || 0;
    else if (listing.selected) n = listing.selected instanceof Set ? listing.selected.size : listing.selected.length;
  }
  $('sel-count').textContent = n ? `已选 ${n} 项` : '未选择时解压全部内容';
}
$('sel-all').onchange = () => {
  if (!listing || !treeRoot) return;
  const checked = $('sel-all').checked;
  listing.selected = new Set();
  listing.selectAll = checked;
  treeCountsStale = !checked;
  refreshTreeChecks();
};

// 虚拟列表滚动/尺寸变化时重算窗口；无虚拟列表时零开销。
{
  const fl = $('filelist');
  if (fl) fl.addEventListener('scroll', onTreeScroll, { passive: true });
  if (typeof window !== 'undefined' && window.addEventListener) {
    window.addEventListener('resize', () => {
      if (treeVirtual) { treeWinStart = -1; treeWinEnd = -1; renderTreeWindow(true); }
    });
  }
}

// —— 职责：来源列表与统计 ——
const sourceStats = {};   
// /api/stat 单次≤200路径（core.py:67），超量400
// 分批请求，避免超200时整批400、所有chip无大小
const STAT_BATCH = 200;
async function statPaths(paths) {
  const items = [];
  for (let i = 0; i < paths.length; i += STAT_BATCH) {
    const r = await api('/api/stat', 'POST', { paths: paths.slice(i, i + STAT_BATCH) });
    items.push(...(r.items || []));
  }
  return items;
}
const srcStatGuard = createStaleGuard();
// 多选写回也走此函数，否则 chip 显示不出大小
function refreshSources() { renderSources(); loadSourceStats(); }
async function loadSourceStats() {
  if (!sources.length) return;
  const seq = srcStatGuard.next();
  try {
    const list = sources.slice();
    const items = await statPaths(list);
    if (!srcStatGuard.isCurrent(seq)) return;
    items.forEach((it, i) => {
      if (list[i] != null) sourceStats[list[i]] = it;
      if (it.path) sourceStats[it.path] = it;
    });
    renderSources();
  } catch (e) {  }
}


function renderChips(containerId, list, withStats, onRemove) {
  const c = $(containerId);
  if (!c) return;
  c.innerHTML = '';
  list.forEach((s, i) => {
    const chip = document.createElement('span'); chip.className = 'chip';
    chip.dataset.path = s;   
    const name = document.createElement('span'); name.className = 'chip-name';
    name.textContent = s.split('/').pop() || s;
    chip.appendChild(name);
    if (withStats) {
      const st = sourceStats[s];
      const meta = document.createElement('span'); meta.className = 'chip-meta muted';
      if (st && !st.error) {
        meta.textContent = humanSize(st.size) + (st.dir ? ' · ' + st.files + ' 个文件' : '');
      } else if (st && st.error) {
        meta.textContent = '不可读';
      }
      chip.appendChild(meta);
    }
    const x = document.createElement('button');
    x.className = 'chip-x'; x.type = 'button'; x.textContent = '×';
    x.setAttribute('aria-label', '移除 ' + s);
    x.onclick = () => onRemove(i, s);
    chip.appendChild(x); c.appendChild(chip);
  });
}


// 以原始路径为 key 回填，chip 用 extractSelection 路径才能命中；stat 保序


let extractStatKey = '';
let extractStatTimer = null;
function loadExtractStats() {
  clearTimeout(extractStatTimer);
  extractStatTimer = setTimeout(loadExtractStatsNow, 250);
}
const extractStatGuard = createStaleGuard();
async function loadExtractStatsNow() {
  const list = extractSelection();
  const key = list.join(', ');
  if (!key || key === extractStatKey) return;
  extractStatKey = key;
  const seq = extractStatGuard.next();
  try {
    const items = await statPaths(list);   // 分批拉，避免超200整批400
    if (!extractStatGuard.isCurrent(seq) || extractSelection().join(', ') !== key) return;
    items.forEach((it, i) => {
      if (i < list.length) sourceStats[list[i]] = it;
      if (it.path) sourceStats[it.path] = it;
    });
    // 不调用 renderExtractChips，避免递归触发本函数
    renderChips('extract-chips', extractSelection(), true, removeExtractAt);
  } catch (e) {
    if (extractStatGuard.isCurrent(seq)) extractStatKey = '';   // 统计仅装饰，失败允许下次重试
  }
}
function renderSources() {
  renderChips('src-chips', sources, true, (i, s) => {
    sources.splice(i, 1); delete sourceStats[s]; renderSources();
  });
  syncArchiveButton();
  syncArchiveFormatOptions({ quiet: true });   
}


function syncArchiveButton() {
  const typed = !!($('src-path').value || '').trim();
  $('btn-archive').disabled = !(sources.length > 0 || typed);
  
  $('btn-add-src').disabled = !typed;
}

function currentDir() {
  
  const first = sources[0] || '';
  if (first && first.includes('/')) {
    const dir = first.substring(0, first.lastIndexOf('/'));
    if (dir) return dir;   // 卷根无上级，回退主目录
  }
  return (cfg && cfg.home) || '/vol1/1000';
}

function defaultOut() {
  const typed = normalizePathList($('src-path').value);
  const first = sources[0] || typed[0] || '';
  const base = first.split('/').pop().replace(/\.[^.]+$/, '') || 'archive';
  return currentDir() + '/' + base + '.' + $('archive-fmt').value;
}


// Set 只增会无限累积任务id，按插入序淘汰最旧的（已不在列表，安全）

const SEEN_JOBS_MAX = 500;

// —— 职责：任务轮询、任务行渲染、启动任务 ——
function rememberJob(id) {
  seenJobs.add(id);
  if (seenJobs.size > SEEN_JOBS_MAX) seenJobs.delete(seenJobs.values().next().value);
}
const seenJobs = new Set();
// 任务行长期复用：只增删变化项，避免每次轮询重建 Map。
const taskRows = new Map();
// 内层包密码提示去重：同一 promptId 只弹一次；用户取消=跳过该内层包
const promptedJobPrompts = new Set();
function handleActiveJobPrompt(j) {
  const prompt = j.passwordPrompt;
  if (!prompt || !prompt.id || promptedJobPrompts.has(prompt.id)) return;
  promptedJobPrompts.add(prompt.id);
  if (promptedJobPrompts.size > 200) promptedJobPrompts.delete(promptedJobPrompts.values().next().value);
  askPassword(prompt.message || ('内层压缩包「' + (prompt.name || '') + '」需要密码'), (pwd, encoding) => {
    api('/api/job-password', 'POST', {
      id: j.id, promptId: prompt.id, password: pwd, passwordEncoding: encoding || ''
    }).catch(e => {
      promptedJobPrompts.delete(prompt.id);
      toast('提交内层包密码失败: ' + e.message);
    });
  }, 'extract', () => {
    api('/api/job-password', 'POST', { id: j.id, promptId: prompt.id, action: 'skip' })
      .catch(e => {
        promptedJobPrompts.delete(prompt.id);
        toast('跳过内层包失败: ' + e.message);
      });
  });
}
let jobsInFlight = false;     // 上一个任务请求未回来时跳过本次轮询
let jobsRequestFailed = false; // 上一次任务列表请求失败
let monitorTimer = null;      // 面板打开时轮询任务列表（setTimeout 链，空闲退避）
let monitorRunning = false;
let monitorKick = false;

const POLL_ACTIVE_MS = 600;
let monitorDelay = POLL_ACTIVE_MS;

let firstTaskSync = true;

function describe(j) {
  // 进行中任务无 result，不能落到“完成”兜底，否则被误读为已结束
  
  if (!j.done) return j.stage || '';
  const r = j.summary || j.result || {};
  if (j.cancelled) return '已停止';
  if (j.confirmResolved === 'continued') return '已确认继续解压，任务已重新提交';
  if (j.confirmResolved === 'cancelled') return '已取消解压';
  if (j.needConfirm && !j.ok) return j.error || '体积超限，等待确认';
  if (j.done && !j.ok) return '失败: ' + (j.error || '未知错误');
  if (r.dest) {
    const enc = r.filenameEncoding ? `，文件名按 ${r.filenameEncoding.toUpperCase()} 还原` : '';
    const main = `已解压 ${r.files != null ? r.files + ' 个文件' : '内容'}到 ${r.dest}${enc}`;
    
    return r.note ? `${main}；${r.note}` : main;
  }
  if (r.output) {
    const parts = [`已生成 ${r.output}`];
    if (r.volumes) parts.push(`共 ${r.volumes} 个分卷`);
    
    const main = parts.join('，');
    return r.note ? `${main}；${r.note}` : main;
  }
  return '完成';
}

function jobStatus(j) {
  if (j.queued && !j.done) return { text: '排队中', cls: 'queued' };
  if (!j.done) return { text: '进行中', cls: 'running' };
  if (j.confirmResolved === 'continued') return { text: '已继续', cls: 'done' };
  if (j.confirmResolved === 'cancelled' || j.cancelled || (j.error && j.error.indexOf('已取消') >= 0)) return { text: '已停止', cls: 'cancelled' };
  if (j.ok) return { text: '完成', cls: 'done' };
  if (j.needConfirm) return { text: '待确认', cls: 'queued' };
  if (j.needPassword) return { text: '需要密码', cls: 'failed' };
  return { text: '失败', cls: 'failed' };
}

function fmtElapsed(sec) {
  if (!sec && sec !== 0) return '';
  const m = Math.floor(sec / 60), s = Math.floor(sec % 60);
  if (!m) return s + ' 秒';
  return m + ' 分 ' + s + ' 秒';
}

function taskMetaText(j) {
  const pct = Math.round(j.progress || 0);
  let s = '';
  if (!j.done && j.stage) s += j.stage + ' · ';
  s += pct + '%';
  if (j.started) s += ' · 用时 ' + fmtElapsed(j.elapsed);
  if (!j.done && !j.queued) s += ' · 正在处理，可随时停止';
  return s;
}

// 任务行操作按钮（重新输入密码 / 查看并确认 / 停止任务）：全量创建与增量更新共用同一份定义。
const TASK_ACTIONS = {
  retry: {
    cls: 'ghost task-retry', text: '重新输入密码',
    onclick: j => () => retryPasswordJob(j.id, j.kind),
  },
  confirm: {
    cls: 'ghost task-confirm', text: '查看并确认',
    onclick: j => () => retrySizeConfirm(j.id, j.error),
  },
  stop: {
    cls: 'ghost danger task-stop', text: '停止任务',
    onclick: j => async () => {
      try {
        const r = await api('/api/cancel', 'POST', { id: j.id });
        toast(r && r.cancelled ? '已请求停止' : '任务不存在或已结束');
        refreshTasks();
      } catch (e) { toast('停止失败: ' + e.message); }
    },
  },
};
function makeTaskAction(kind, j) {
  const def = TASK_ACTIONS[kind];
  const btn = document.createElement('button');
  btn.className = def.cls; btn.type = 'button'; btn.textContent = def.text;
  btn.onclick = def.onclick(j);
  return btn;
}

function taskRow(j, expanded) {
  const st = jobStatus(j);
  const row = document.createElement('div');
  row.className = 'task-row ' + st.cls + (expanded ? ' expanded' : '');
  row.dataset.id = j.id;

  const head = document.createElement('div');
  head.className = 'task-row-head';
  const title = document.createElement('span');
  title.className = 'task-name';
  title.textContent = j.title || j.kind;
  const status = document.createElement('span');
  status.className = 'task-status ' + st.cls;
  status.textContent = st.text;
  head.append(title, status);

  const bar = document.createElement('div');
  bar.className = 'progress task-bar';
  const fill = document.createElement('div');
  fill.className = 'task-fill' + (j.cancelled ? ' cancelled' : '');
  fill.style.width = (j.progress || 0) + '%';
  bar.appendChild(fill);

  const meta = document.createElement('div');
  meta.className = 'task-meta muted';
  meta.textContent = taskMetaText(j);

  const detail = document.createElement('div');
  detail.className = 'task-detail';
  detail.textContent = describe(j);

  const actions = document.createElement('div');
  actions.className = 'task-actions';
  const logToggle = document.createElement('button');
  logToggle.className = 'ghost'; logToggle.type = 'button';
  logToggle.textContent = row.classList.contains('expanded') ? '收起输出' : '查看输出';
  logToggle.onclick = () => {
    const expanded = row.classList.toggle('expanded');
    logToggle.textContent = expanded ? '收起输出' : '查看输出';
    if (expanded) {
      const pre = row.querySelector('.task-console');
      if (pre) pre.scrollTop = pre.scrollHeight;
      loadTaskLog(row, j);
    }
  };
  actions.appendChild(logToggle);
  // 轮询只回末尾日志，复制时才取完整
  const copy = document.createElement('button');
  copy.className = 'ghost'; copy.type = 'button';
  copy.textContent = '复制输出';
  copy.onclick = async () => {
    let text = '';
    try {
      const r = await api('/api/job/log?id=' + encodeURIComponent(j.id));
      if (r && Array.isArray(r.log) && r.log.length) {
        text = formatLogSizes(r.log.join('\n'));
        row._logText = text;
      }
    } catch (e) {  }
    if (!text) {
      const pre = row.querySelector('.task-console');
      text = (pre ? pre.textContent : '') || j.error || '';
    }
    if (text === '暂无输出') text = '';
    if (!text) { toast('暂无可复制的输出'); return; }
    copyText(text).then(() => toast('输出已复制')).catch(() => toast('复制失败，请长按输出内容手动复制'));
  };
  actions.appendChild(copy);
  if (j.done && j.needPassword && !j.ok) actions.appendChild(makeTaskAction('retry', j));
  if (j.done && j.needConfirm && !j.ok) actions.appendChild(makeTaskAction('confirm', j));
  if (!j.done) actions.appendChild(makeTaskAction('stop', j));

  const console_ = document.createElement('pre');
  console_.className = 'task-console';
  console_.textContent = jobLogText(j);

  row.append(head, bar, meta, detail, actions, console_);
  return row;
}

// 列表接口不再携带日志；展开时按需取全文，并限制轮询频率。
async function loadTaskLog(row, j) {
  if (!j || !j.id || j.id === '-') return;
  row._logAt = Date.now();
  try {
    const r = await api('/api/job/log?id=' + encodeURIComponent(j.id));
    if (!row.isConnected) return;
    const text = (r && Array.isArray(r.log) && r.log.length)
      ? formatLogSizes(r.log.join('\n'))
      : (j.error || '暂无输出');
    row._logText = text;
    const pre = row.querySelector('.task-console');
    if (pre && row.classList.contains('expanded')) {
      const follow = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 24;
      if (pre.textContent !== text) {
        pre.textContent = text;
        if (follow) pre.scrollTop = pre.scrollHeight;
      }
    }
  } catch (e) {}
}

// 只更新变化部分，保留展开态/滚动位/焦点
function rowEls(row) {
  // 行内结构静态，缓存查询结果，避免每轮每行 6 次 querySelector。
  if (!row._els) {
    row._els = {
      status: row.querySelector('.task-status'), fill: row.querySelector('.task-fill'),
      meta: row.querySelector('.task-meta'), detail: row.querySelector('.task-detail'),
      actions: row.querySelector('.task-actions'), pre: row.querySelector('.task-console'),
    };
  }
  return row._els;
}

function cachedJobLogText(row, j) {
  const log = j.log || [];
  const sig = log.length + '|' + (log.length ? log[log.length - 1] : '') + '|' + (j.error || '');
  if (row._rawLogSig !== sig) {
    row._rawLogSig = sig;
    row._rawLogText = jobLogText(j);
  }
  return row._rawLogText;
}

function updateTaskRow(row, j) {
  const st = jobStatus(j);
  const nextCls = 'task-row ' + st.cls + (row.classList.contains('expanded') ? ' expanded' : '');
  if (row.className !== nextCls) row.className = nextCls;
  const els = rowEls(row);
  const status = els.status;
  if (status && (status.className !== 'task-status ' + st.cls || status.textContent !== st.text)) {
    status.className = 'task-status ' + st.cls; status.textContent = st.text;
  }
  const fill = els.fill;
  if (fill) {
    fill.className = 'task-fill' + (j.cancelled ? ' cancelled' : '');
    fill.style.width = (j.progress || 0) + '%';
  }
  const meta = els.meta;
  if (meta) {
    const t = taskMetaText(j);
    if (meta.textContent !== t) meta.textContent = t;
  }
  const detail = els.detail;
  if (detail) { const t = describe(j); if (detail.textContent !== t) detail.textContent = t; }
  const actions = els.actions;
  if (actions) {
    // 增量同步：按需增删按钮，插在「停止任务」之前
    for (const [kind, want] of [
      ['retry', !!(j.done && j.needPassword && !j.ok)],
      ['confirm', !!(j.done && j.needConfirm && !j.ok)],
      ['stop', !j.done],
    ]) {
      const sel = '.' + TASK_ACTIONS[kind].cls.split(' ').pop();
      const existing = actions.querySelector(sel);
      if (want && !existing) {
        const btn = makeTaskAction(kind, j);
        const stop = actions.querySelector('.task-stop');
        if (stop && stop !== btn) actions.insertBefore(btn, stop); else actions.appendChild(btn);
      } else if (!want && existing) {
        existing.remove();
      }
    }
  }
  const pre = els.pre;
  if (pre) {
    const expanded = row.classList.contains('expanded');
    const text = (expanded && row._logText != null) ? row._logText : cachedJobLogText(row, j);
    if (pre.textContent !== text) {
      const follow = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 24;
      pre.textContent = text;
      if (follow) pre.scrollTop = pre.scrollHeight;
    }
    if (expanded && (!row._logAt || Date.now() - row._logAt > 1500)) loadTaskLog(row, j);
  }
}

// 并发调用时返回 null（上一请求未回则跳过，避免乱序与重复处理），调用方需处理 null。
async function refreshTasks() {
  if (jobsInFlight) return null;
  jobsInFlight = true;
  try {
    // 请求发出后才提交的新任务可能不在本次响应中，必须保留其密码重试参数。
    const tracked = [...jobParams.keys()];
    const r = await api('/api/jobs', 'GET', null, 20000);
    setStatus(true, '', 'jobs');
    const jobs = r.jobs || [];
    jobsRequestFailed = false;
    const active = jobs.filter(j => !j.done).length;
    const badge = $('task-badge');
    badge.hidden = active === 0;
    badge.textContent = active;
    $('tasks-empty').hidden = jobs.length > 0;
    const qi = $('queue-info');
    if (qi) {
      
      const parts = [];
      if (r.max) parts.push('任务 ' + r.max);
      if (r.lightMax) parts.push('单任务线程 ' + r.lightMax);
      qi.textContent = parts.length
        ? `· ${parts.join('/')}${r.queued ? ' · 排队 ' + r.queued : ''}`
        : '';
    }
    
    const ph = $('parallel-hint');
    if (ph) {
      const activeCount = (r.running || 0) + (r.lightRunning || 0);
      ph.textContent = '超限排队，自动并行' + (activeCount ? ' · 当前运行 ' + activeCount : '');
    }
    const pl = $('parallel-limit');
    if (pl && r.max && Number(pl.value) !== r.max) {
      // 仅下拉存在该选项时赋值，否则空串被后端当成 0
      if ([...pl.options].some(o => Number(o.value) === r.max)) pl.value = String(r.max);
    }
    const list = $('task-list');
    // 后端只留 JOB_MAX 个任务，同步清理参数
    const liveIds = new Set(jobs.map(j => j.id));
    for (const key of tracked) if (!liveIds.has(key)) jobParams.delete(key);

    // 按 id 复用行，避免每秒重建导致点击落空/掉帧
    const keep = new Set();
    for (const j of jobs) {
      keep.add(j.id);
      const row = taskRows.get(j.id);
      if (row) updateTaskRow(row, j);
      else {
        const created = taskRow(j, false);
        taskRows.set(j.id, created);
        list.appendChild(created);
      }
    }
    for (const [id, row] of taskRows) {
      if (!keep.has(id)) { row.remove(); taskRows.delete(id); }
    }

    for (const j of jobs) {
      if (!j.done) handleActiveJobPrompt(j);
      if (j.done && !seenJobs.has(j.id)) {
        // jobParams 仅内存，本会话其中的任务非历史，避免首刷前完成被误吞提示
        
        if (firstTaskSync && !jobParams.has(j.id)) { rememberJob(j.id); continue; }
        if (j.needPassword && !j.ok && jobParams.has(j.id)) {
          const params = jobParams.get(j.id);
          const payload = params.payload;
          // 进入即登记，避免弹框打开时每秒轮询重复排队
          rememberJob(j.id);
          // 仅当缓存密码属于本任务包才清，否则会清空用户另一个包的密码
          
          const bindTarget = retryTarget(params);
          const bindPath = (bindTarget.payload && bindTarget.payload.path) || '';
          if (!sessionPasswordPath || sessionPasswordPath === bindPath) clearSessionPassword();
          askPassword(j.error, (pwd, encoding) => {
            // 重试只重提失败的那一个包，不重提整批 paths
            const { endpoint, payload: retryPayload, title } = bindTarget;
            const taskPath = (retryPayload && retryPayload.path) || currentExtractPath();
            
            if (!sessionPasswordPath || sessionPasswordPath === taskPath) setSessionPassword(pwd, encoding, taskPath);
            if (endpoint && retryPayload) {
              startJob(endpoint, withPassword(retryPayload, pwd, encoding), title);
            }
          }, passwordModeForEndpoint(params.endpoint));
        } else if (j.needConfirm && !j.ok) {
          rememberJob(j.id);
          showConfirm(j.error,
            () => resolveSizeConfirm(j.id, 'continued'),
            () => resolveSizeConfirm(j.id, 'cancelled'));
        } else if (j.needPassword && !j.ok) {
          rememberJob(j.id);
        } else {
          rememberJob(j.id);
          toast(j.ok ? '任务完成: ' + (j.title || j.kind) : (j.cancelled ? '任务已停止' : '任务失败: ' + (j.error || '')));
        }
      }
    }
    firstTaskSync = false;   
    return jobs;
  } catch (e) {
    jobsRequestFailed = true;
    setStatus(false, '任务监测连接失败: ' + e.message, 'jobs');
    return null;   
  } finally {
    jobsInFlight = false;
  }
}

// 重试须拆成单包，否则一次密码错误会重提整批（未出错包也重跑）

function retryTarget(params) {
  const payload = params.payload || {};
  if (params.endpoint === '/api/batch-extract' && Array.isArray(payload.paths)) {
    // 优先用 retryPath：同名文件(不同目录)按 basename 反查会选错包
    
    let path = params.retryPath;
    if (!path) {
      const wanted = String(params.title || '').replace(/^解压\s*/, '').trim();
      path = payload.paths.find(p => String(p).split('/').pop() === wanted);
    }
    if (!path) path = payload.paths[0];
    const single = Object.assign({}, payload, { path, paths: undefined, autoRename: payload.autoRename });
    delete single.paths;
    return { endpoint: '/api/extract', payload: single, title: '解压 ' + String(path).split('/').pop() };
  }
  return { endpoint: params.endpoint, payload, title: params.title };
}

function retryPasswordJob(id, kind) {
  const params = jobParams.get(id);
  const target = params ? retryTarget(params) : null;
  const mode = passwordModeForEndpoint(target ? target.endpoint : kind);
  askPassword('重新输入该任务的密码', async (pwd, encoding) => {
    try {
      const r = await api('/api/job-retry', 'POST', { id, password: pwd, passwordEncoding: encoding || '' });
      if (!r || !r.id) return;
      const taskPath = (target && target.payload && target.payload.path) || '';
      // 不覆盖用户为另一个包设置的会话密码；刷新后无参数则作为通用密码
      if (!sessionPasswordPath || !taskPath || sessionPasswordPath === taskPath) {
        setSessionPassword(pwd, encoding, taskPath);
      }
      rememberJob(r.id);
      startMonitor();
    } catch (e) { toast('重试失败: ' + e.message); }
  }, mode, null);
}

// 服务端按 id 存参数，前端重开后仍可处理，不依赖 jobParams

async function resolveSizeConfirm(id, action) {
  rememberJob(id);   // 立即登记，避免请求返回前轮询重复弹窗
  try {
    const r = await api('/api/resolve-confirm', 'POST', { id, action });
    if (action === 'continued' && r.id) { rememberJob(r.id); startMonitor(); }
    refreshTasks();
    if (action === 'cancelled') toast('已取消解压');
  } catch (e) {
    toast('处理失败: ' + e.message);
  }
}
function retrySizeConfirm(id, message) {
  
  showConfirm(message || '该任务解压体积超过上限，是否继续解压？',
    () => resolveSizeConfirm(id, 'continued'),
    () => resolveSizeConfirm(id, 'cancelled'));
}

function anyActiveJobs(jobs) {
  if (!jobs) return true;   
  return jobs.some(j => !j.done);
}
function stopMonitor() {
  monitorRunning = false;
  monitorKick = false;
  clearTimeout(monitorTimer); monitorTimer = null;
}
function scheduleMonitor(delay) {
  clearTimeout(monitorTimer);
  monitorTimer = setTimeout(monitorTick, delay);
}
// 空闲/后台逐级退避到5s，别一直空转
async function monitorTick() {
  monitorTimer = null;
  if (!monitorRunning) return;
  if (document.hidden) { scheduleMonitor(Math.max(monitorDelay, 3000)); return; }
  let idle = false;
  try {
    const jobs = await refreshTasks();
    idle = jobs === null ? jobsRequestFailed : !anyActiveJobs(jobs);
    // 请求在飞期间启动过新任务：即使旧响应显示空闲，也不能停轮询。
    if (idle && activeTab !== 'tasks' && !monitorKick) { stopMonitor(); return; }
    monitorKick = false;
  } catch (e) {
    idle = true;
    setStatus(false, '任务监测连接失败: ' + e.message, 'jobs');
  }
  monitorDelay = idle ? Math.min(monitorDelay * 2, 5000) : POLL_ACTIVE_MS;
  scheduleMonitor(monitorDelay);
}
function startMonitor(skipRefresh) {
  if (monitorRunning) {
    // 新任务要尽快反映，把退避定时器拨回活跃间隔
    monitorDelay = POLL_ACTIVE_MS;
    monitorKick = true;
    if (monitorTimer != null) scheduleMonitor(POLL_ACTIVE_MS);
    return;
  }
  monitorRunning = true;
  monitorDelay = POLL_ACTIVE_MS;
  if (!skipRefresh) refreshTasks();
  scheduleMonitor(monitorDelay);
}
document.addEventListener('visibilitychange', () => {
  if (document.hidden || !monitorRunning) return;
  monitorDelay = POLL_ACTIVE_MS;
  refreshTasks();
  scheduleMonitor(POLL_ACTIVE_MS);
});

async function startJob(endpoint, payload, title) {
  try {
    const r = await api(endpoint, 'POST', Object.assign({}, payload, { title }));
    if (r.id) jobParams.set(r.id, { endpoint, payload, title });
    startMonitor();  // 内部会首次 refreshTasks，勿再重复轮询
    return r.id || null;
  } catch (e) {
    if (e.needPassword) {
      const bindPath = (payload && (payload.path || (payload.paths && payload.paths[0]))) || '';
      if (!sessionPasswordPath || sessionPasswordPath === bindPath) clearSessionPassword();
      askPassword(e.message, (pwd, encoding) => {
        
        setSessionPassword(pwd, encoding, bindPath);
        startJob(endpoint, withPassword(payload, pwd, encoding), title);
      }, passwordModeForEndpoint(endpoint));
      return null;
    }
    toast('启动失败: ' + e.message);
    return null;
  }
}


// webview 恢复勾选不触发 change，故主动复位：覆盖默认关，自动重命名默认开。
// 两组（解压/压缩）覆盖与自动重命名互斥，同一套逻辑。
for (const [overwriteId, renameId] of [
  ['overwrite', 'auto-rename'], ['ar-overwrite', 'ar-auto-rename']
]) {
  $(overwriteId).checked = false;
  $(renameId).checked = true;
  $(overwriteId).addEventListener('change', (e) => {
    if (e.target.checked) $(renameId).checked = false;
  });
  $(renameId).addEventListener('change', (e) => {
    if (e.target.checked) $(overwriteId).checked = false;
  });
}

$('btn-list').onclick = () => onExtractPrimary();
$('codepage').onchange = () => {
  const paths = extractSelection();
  // 批量改编码不能走单路径 /api/list，清空列表让用户重新批量解压
  if (paths.length >= 2) { invalidateListing(); return; }
  if (paths.length === 1) doList();
};

// —— 职责：解压/压缩表单、格式选项与卷预设 ——
let extracting = false;
let archiving = false;
async function startExtractNow(automatic = false) {
  if (extracting || batchExtracting) {
    if (automatic) { setAutoStartPending(currentExtractPath()); toast('当前有任务进行中，请稍后手动开始'); }
    return;
  }
  if (!automatic && extractSelection().length >= 2) return onBatchExtract();
  const path = currentExtractPath();
  if (!path) { toast('请先打开一个压缩包'); return; }
  const originalListing = listing;
  extracting = true;
  syncExtractMode();
  try {
    
    try {
      const probe = await api('/api/probe', 'POST', { path });
      // 后缀兜底仅表尝试，读不出会明确失败
      if (probe && probe.notice) toast(probe.notice);
      // 探测期间换包或改为多选，不能再按原路径提交全量解压。
      if (extractSelection().length !== 1 || path !== currentExtractPath() || listing !== originalListing) return;
      if (automatic && (probe.fromSuffix || listing?.path !== path
          || listing.fromSuffix || !cfg?.settings?.autoStartFromOpen)) return;
    } catch (e) {
      showAlert('无法解压', e.message + '。已中止操作。');
      return;
    }
    // 成员必须属当前路径，否则会全量解压
    const cached = cachedPasswordFor(path);
    const sel = (listing && listing.path === path && !listing.selectAll) ? listing.selected : null;
    const members = sel
      ? (sel instanceof Set ? (sel.size ? [...sel] : null) : (sel.length ? sel : null))
      : null;
    const payload = {
      path, dest: $('extract-dest').value.trim() || null,
      codepage: $('codepage').value, overwrite: $('overwrite').checked,
      autoRename: $('auto-rename').checked,
      threads: Number($('ex-threads').value), members,
      password: cached.password,
      passwordEncoding: cached.passwordEncoding
    };
    // 等任务启动再复位，避免探测间隙重复点击起第二个任务
    await startJob('/api/extract', payload, '解压 ' + path.split('/').pop());
  } finally {
    extracting = false;
    syncExtractMode();
  }
}
$('btn-extract').onclick = () => startExtractNow();

// 浏览选入的包只留在 chip 里（显示文件名），输入框只放手输的路径
let extractPicked = [];
function extractTyped() {
  return normalizePathList($('open-path').value);
}
function extractSelection() {
  // 手输路径优先，刚输入的那个包才排在第一位（打开/解压按它走）
  return mergePaths(extractTyped(), extractPicked);
}
// 单包操作（打开/解压/探测）都取第一个，与 chips 顺序一致
function currentExtractPath() {
  return extractSelection()[0] || '';
}
function addExtractPicked(paths) {
  extractPicked = mergePaths(extractPicked, paths);
}
function removeExtractAt(i) {
  const list = extractSelection();
  const removed = list[i];
  list.splice(i, 1);
  const typed = extractTyped();
  extractPicked = list.filter(p => !typed.includes(p));
  $('open-path').value = typed.filter(p => list.includes(p)).join(', ');
  if (removed) {
    delete sourceStats[removed];
    extractStatKey = '';
  }
  invalidateListing();
}

function renderExtractChips() {
  renderChips('extract-chips', extractSelection(), true, removeExtractAt);
  loadExtractStats();   
  syncExtractMode();
}


function syncListCardMode() {
  const card = $('list-card');
  if (!card) return;
  const batch = extractSelection().length >= 2;
  card.classList.toggle('batch-mode', batch);
  card.hidden = batch ? false : !listing;
}
function syncExtractMode() {
  const n = extractSelection().length;
  const typedN = extractTyped().length;
  const pickedN = extractPicked.length;
  const btn = $('btn-list');
  const exBtn = $('btn-extract');
  syncListCardMode();
  // 「打开」只服务单个包：手输路径有内容，或已选列表恰好一个包；多选时走下方「批量解压」
  const canOpen = typedN > 0 || pickedN === 1;
  if (btn) {
    btn.textContent = '打开';
    btn.disabled = !canOpen || extracting || batchExtracting;
    btn.title = !canOpen && pickedN >= 2 ? '已选多个包，请在下方点「批量解压」' : '';
  }
  if (exBtn) {
    exBtn.textContent = n >= 2 ? '批量解压' : '开始解压';
    const ready = n === 1 && listing?.path === currentExtractPath() && listing.entries?.length;
    exBtn.disabled = extracting || batchExtracting || (n < 2 && !ready);
  }
  if ($('path-hint')) {
    $('path-hint').textContent = $('path-hint').dataset.source === 'file-manager'
      ? '已从文件管理器打开'
      : '文件路径';
  }
}
function onExtractPrimary() {
  const paths = extractSelection();
  if (!paths.length) { toast('请先选择要解压的压缩包'); return; }
  if (paths.length >= 2 && !extractTyped().length) {
    toast('已在批量模式，请在下方点击「批量解压」开始');
    return;
  }
  doList();
}



function looksLikeSplitVolume(path) {
  const name = String(path || '').split('/').pop() || '';
  return /\.(\d{3})$/.test(name) || /\.part\d+\.rar$/i.test(name);
}
function splitNameHint(paths) {
  return paths.filter(looksLikeSplitVolume).map(p => String(p).split('/').pop()).join('、');
}
let batchExtracting = false;
async function onBatchExtract() {
  if (batchExtracting) return;
  const paths = extractSelection();
  if (!paths.length) { toast('请先选择要批量解压的压缩包'); return; }
  
  const splits = paths.filter(looksLikeSplitVolume);
  if (splits.length) {
    showAlert('无法批量解压', '检测到分卷包（' + splitNameHint(paths) + '）。分卷包不支持多选，请只选择单个 .001 头文件单独解压。');
    return;
  }
  // 缓存密码只对含该绑定的包有效，否则会串到无关包
  const cachedPwd = sessionPassword && (!sessionPasswordPath || paths.includes(sessionPasswordPath)) ? sessionPassword : '';
  const cachedEnc = cachedPwd ? sessionPasswordEncoding : '';
  batchExtracting = true; syncExtractMode();
  try {
    const prePayload = {
      paths,
      dest: $('extract-dest').value.trim() || null,
      codepage: $('codepage').value,
      password: cachedPwd || '',
      passwordEncoding: cachedEnc || ''
    };
    let pre = null;
    try {
      pre = await api('/api/batch-precheck', 'POST', prePayload);
    } catch (e) {
      // 兼容后端把 needPassword 放 ok:false 响应的写法
      if (e.needPassword) pre = { needPassword: true, wrongPassword: [] };
      else { showAlert('批量解压预检失败', e.message); return; }
    }
    
    const backendSplits = (pre && pre.splitVolumes) || [];
    if (backendSplits.length) {
      showAlert('无法批量解压', '预检发现分卷包（' + backendSplits.length + ' 个）。分卷包不支持多选，请只选择单个 .001 头文件单独解压。');
      return;
    }
    const wrongList = (pre && pre.wrongPassword) || [];
    const needPwd = !!(pre && pre.needPassword) || wrongList.length > 0;
    let password = cachedPwd || '';
    let encoding = cachedEnc || '';
    if (needPwd) {
      const wrongNames = wrongList.map(x => String((x && x.path) || x).split('/').pop()).filter(Boolean).slice(0, 5).join('、');
      const desc = wrongList.length
        ? '有 ' + wrongList.length + ' 个压缩包密码错误' + (wrongNames ? '（' + wrongNames + '）' : '') + '，请重新输入解压密码；将用于本批次全部压缩包。'
        : '有压缩包需要解压密码，请输入一次；将用于本批次全部压缩包。';
      
      const ok = await new Promise(resolve => {
        askPassword(desc, (pwd, enc) => { password = pwd || ''; encoding = enc || ''; resolve(true); },
          'extract', () => resolve(false));
      });
      if (!ok) { toast('已取消批量解压'); return; }
      // 密码绑首个包、其余由 batchPayload 显式携带，避免空路径串包
      
      setSessionPassword(password, encoding, paths[0]);
    }
    // 与单包共用同一组勾选框：覆盖/自动重命名按用户选择提交
    const batchPayload = {
      paths,
      dest: $('extract-dest').value.trim() || null,
      codepage: $('codepage').value,
      password, passwordEncoding: encoding,
      overwrite: $('overwrite').checked, autoRename: $('auto-rename').checked,
      threads: Number($('ex-threads').value)
    };
    let res;
    try {
      res = await api('/api/batch-extract', 'POST', batchPayload);
    } catch (e) {
      showAlert('批量解压提交失败', e.message);
      return;
    }
    // ids 按提交顺序对应 paths，逐个写入标题以显示对应文件名
    
    const ids = (res && res.ids) || [];
    ids.forEach((id, i) => {
      const name = (paths[i] || '').split('/').pop() || '';
      jobParams.set(id, {
        endpoint: '/api/batch-extract', payload: batchPayload,
        title: '解压 ' + name,
        // 记录确切路径，重试精确取回：同名文件(不同目录)按 basename 会选错包
        
        retryPath: paths[i]
      });
    });
    startMonitor(); // 内部会首次 refreshTasks，勿重复轮询
    const count = (res && res.count) || ids.length;
    toast('任务已提交 ' + count + ' 个' + (batchPayload.autoRename ? '；同名文件将自动重命名' : ''));
  } finally {
    batchExtracting = false;
    syncExtractMode();
  }
}
function addSourcesFromInput() {
  const vals = normalizePathList($('src-path').value);
  if (!vals.length) return;
  sources = mergePaths(sources, vals);
  $('src-path').value = ''; refreshSources();
}
$('btn-add-src').onclick = addSourcesFromInput;
$('src-path').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.isComposing) { e.preventDefault(); addSourcesFromInput(); }
});
$('src-path').addEventListener('input', syncArchiveButton);
$('archive-fmt').onchange = () => { syncArchiveFormatOptions(); syncArchiveButton(); };
$('archive-codepage').onchange = () => syncArchiveFormatOptions();
$('volume').onchange = () => {
  applyVolumePreset();
  // 加密 ZIP 不落分卷，直接拒绝以免静默丢弃密码/分卷
  const zip = formatCapabilities($('archive-fmt').value).passwordEncoding;
  if (zip && archivePwd && volumeSelected()) {
    $('volume').value = '0';
    $('volume-size').value = '';
    applyVolumePreset();
    toast('加密 ZIP 不支持分卷；如需分卷请先清除密码或改用 7z');
    return;
  }
  syncArchiveFormatOptions();
};

$('volume-size').addEventListener('input', syncArchiveButton);
$('volume-unit').onchange = syncArchiveButton;
let archivePwd = '';
let archivePwdEnc = '';
// 未就绪时同规则兜底：仅7z/zip可加密、仅zip可自定义编码

// 单流单文件格式只能压一个文件，前后端均提前拦截
const SINGLE_STREAM_FORMATS = ['xz', 'bz2', 'gz'];
// 格式基础能力：优先取后端 /api/config 下发的 archiveCapabilities（唯一口径），
// 仅在配置未加载/缺项时回退到 06a-config.js 的同构兜底表。
function formatCapabilities(fmt) {
  const table = (cfg && cfg.archiveCapabilities) || FALLBACK_CONFIG.archiveCapabilities;
  return table[fmt] || { volume: false, archiveCodepage: false, password: false, passwordEncoding: false };
}

function selectedVolumeValue() {
  const v = $('volume').value;
  if (v === 'custom') {
    const n = ($('volume-size').value || '').trim();
    if (!/^[1-9]\d*$/.test(n)) return '';
    return n + $('volume-unit').value;
  }
  return v === '0' ? '' : v;
}
function volumeSelected() { return !!selectedVolumeValue(); }

function applyVolumePreset() {
  const custom = $('volume').value === 'custom';
  $('volume-custom').hidden = !custom;
  if (custom) $('volume-size').focus();
}
// 结合当前表单状态（文件名编码 / 已设密码）后的实际可用能力，约束与 do_archive 分支对应：
// 传统编码ZIP不支持加密/分卷，加密ZIP不支持分卷。
function capabilities() {
  const fmt = $('archive-fmt') ? $('archive-fmt').value : '7z';
  const base = formatCapabilities(fmt);
  const legacyCp = !!base.archiveCodepage && !!$('archive-codepage').value;
  const zip = base.passwordEncoding;
  return {
    volume: base.volume && !legacyCp && !(zip && !!archivePwd),
    archiveCodepage: base.archiveCodepage,
    password: base.password && !legacyCp,
    passwordEncoding: base.passwordEncoding && !legacyCp
  };
}
// 按格式能力清理表单里不再成立的取值（否则置灰控件仍按旧值提交），返回需要提示的说明与判定依据。
function resetInvalidArchiveOptions(fmtCaps) {
  const notes = [];
  const volume = $('volume'), cp = $('archive-codepage');
  // 不支持分卷时清空输入，避免旧值留到下次切换
  const clearVolume = () => { volume.value = '0'; $('volume-size').value = ''; applyVolumePreset(); };
  if (!fmtCaps.archiveCodepage && cp.value) { cp.value = ''; notes.push('文件名编码已重置为自动'); }
  const legacyCp = !!fmtCaps.archiveCodepage && !!cp.value;
  const zip = fmtCaps.passwordEncoding;
  if (!fmtCaps.volume && volumeSelected()) {
    clearVolume(); notes.push('该格式不支持分卷，已改为不分卷');
  }
  if (legacyCp) {
    if (archivePwd) {
      archivePwd = ''; archivePwdEnc = ''; syncArchivePwdButton();
      notes.push('非 UTF-8 文件名的 ZIP 不支持加密，已清除密码');
    }
    if (volumeSelected()) { clearVolume(); notes.push('非 UTF-8 文件名的 ZIP 不支持分卷，已改为不分卷'); }
  } else if (zip && archivePwd && volumeSelected()) {
    clearVolume(); notes.push('加密 ZIP 不支持分卷，已改为不分卷');
  }
  if (!fmtCaps.password && archivePwd) {
    archivePwd = ''; archivePwdEnc = ''; syncArchivePwdButton();
    notes.push('当前格式不支持加密，已清除密码');
  }
  if (!fmtCaps.passwordEncoding) archivePwdEnc = '';
  return { notes, legacyCp, zip };
}

// 分卷/密码按钮的置灰原因文案：按「格式本身不支持 → 传统编码 → 加密 ZIP」的优先序给出。
function archiveOptionTitles(fmt, fmtCaps, legacyCp, zip) {
  const volTitle = !fmtCaps.volume
    ? (fmt === 'tar' ? 'tar 格式本身无法分卷' : '该格式不支持分卷，请改用 7z 或 zip')
    : legacyCp ? '非 UTF-8 文件名的 ZIP 不支持分卷'
    : (zip && archivePwd) ? '加密 ZIP 不支持分卷，如需分卷请先清除密码或改用 7z' : '';
  const pwdTitle = !fmtCaps.password
    ? '当前格式不支持加密，请改用 7z 或 zip'
    : legacyCp ? '非 UTF-8 文件名的 ZIP 由内置写入器生成，不支持加密'
    : '设置压缩密码或选择密码库中的密码';
  return { volTitle, pwdTitle };
}

// 把 caps 与置灰文案落到各控件上。
function applyArchiveOptionWidgets(caps, titles) {
  const volume = $('volume'), cp = $('archive-codepage'), pwdBtn = $('btn-archive-pwd');
  const { volTitle, pwdTitle } = titles;
  setMuted(volume, !caps.volume, volTitle);
  $('volume-size').disabled = !caps.volume;
  $('volume-unit').disabled = !caps.volume;
  setMuted(cp, !caps.archiveCodepage, caps.archiveCodepage ? '' : '非 UTF-8 文件名编码仅支持 ZIP');
  // 按钮自置灰；其余在父级，语义不同不套 setMuted
  pwdBtn.disabled = !caps.password;
  pwdBtn.classList.toggle('is-muted', !caps.password);
  pwdBtn.title = pwdTitle;
  // 密码编码控件由 askPassword 初始化，这里不改写以免压缩/解压页共用串状态

  const tip = $('file-fmt-tip');
  if (tip) { tip.textContent = volTitle; tip.hidden = caps.volume; }
  const wrap = $('src-chips');
  if (wrap) for (const chip of wrap.querySelectorAll('.chip')) {
    chip.classList.toggle('cant-volume', !caps.volume);
    chip.title = caps.volume ? (chip.dataset.path || '') : volTitle;
  }
}

function syncArchiveFormatOptions(opts) {
  // 自动重置已由置灰表达，不再重复弹 toast
  const quiet = !!(opts && opts.quiet);
  const fmt = $('archive-fmt') ? $('archive-fmt').value : '7z';
  const fmtCaps = formatCapabilities(fmt);
  const { notes, legacyCp, zip } = resetInvalidArchiveOptions(fmtCaps);
  const caps = capabilities();
  applyArchiveOptionWidgets(caps, archiveOptionTitles(fmt, fmtCaps, legacyCp, zip));
  if (notes.length && !quiet) toast(notes.join('；'));
  return caps;
}
function syncArchivePwdButton() {
  const btn = $('btn-archive-pwd');
  btn.textContent = archivePwd ? '已设置（点此修改）' : '设置密码…';
  btn.classList.toggle('is-set', !!archivePwd);
}
$('btn-archive-pwd').onclick = () => {
  
  askPassword('设置压缩密码；留空则不加密。', (pwd, encoding) => {
    const had = !!archivePwd;
    archivePwd = pwd || '';
    // 空密码即不加密，编码一并清掉；非 zip 固定 UTF-8，避免保留误选
    archivePwdEnc = (archivePwd && capabilities().passwordEncoding) ? (encoding || '') : '';
    syncArchivePwdButton();
    // 先给本次操作的反馈；随后回算分卷若另有提示，会覆盖成更紧急的那条
    if (archivePwd) toast('压缩密码已设置');
    else if (had) toast('已清除压缩密码');
    // 设密码可能使分卷失效，立刻回算
    syncArchiveFormatOptions();
  }, 'archive');
};
$('btn-archive').onclick = async () => {
  // 慢网双击会起两个任务写同一输出文件，故防重
  if (archiving) return;
  const out = $('archive-out').value.trim();
  const typed = normalizePathList($('src-path').value);
  const allSources = mergePaths(sources, typed);
  if (!allSources.length) { toast('请先添加要压缩的文件或文件夹'); return; }
  // xz/bz2/gz 遇目录/多源会报退出码2，提前拦截并给建议
  
  const curFmt = $('archive-fmt').value;
  if (SINGLE_STREAM_FORMATS.includes(curFmt)) {
    // 手输路径可能还没统计过：先补齐大小/类型，再判断目录与多源
    const unknown = allSources.filter(s => !sourceStats[s]);
    if (unknown.length) {
      try {
        const items = await statPaths(unknown);
        items.forEach((it, i) => {
          sourceStats[unknown[i]] = it;
          if (it.path) sourceStats[it.path] = it;
        });
      } catch (e) {  }
    }
    const anyDir = allSources.some(s => sourceStats[s] && sourceStats[s].dir);
    if (allSources.length > 1 || anyDir) {
      toast(curFmt + ' 只能压缩单个文件，目录或多个文件请改用 tar.' + curFmt);
      return;
    }
  }
  // 置灰项不再提交，避免后端按无效组合报错
  const caps = capabilities();
  const volume = caps.volume ? selectedVolumeValue() : '';
  
  const volRaw = ($('volume').value === 'custom') ? ($('volume-size').value || '').trim() : '';
  if (caps.volume && $('volume').value === 'custom' && !/^[1-9]\d*$/.test(volRaw)) {
    toast('请填写有效的分卷大小（正整数，单位 KB/MB/GB）'); return;
  }
  // 校验通过才清空并入来源，失败保留输入避免重填
  sources = allSources; $('src-path').value = ''; refreshSources();
  archiving = true; $('btn-archive').disabled = true;
  try {
    await startJob('/api/archive', {
      sources: allSources, output: out || defaultOut(), fmt: $('archive-fmt').value,
      level: Number($('level').value), threads: Number($('ar-threads').value),
      volume: volume,
      password: caps.password ? (archivePwd || null) : null,
      passwordEncoding: caps.passwordEncoding ? (archivePwdEnc || '') : '',
      archiveCodepage: caps.archiveCodepage ? $('archive-codepage').value : '',
      overwrite: $('ar-overwrite').checked,
      autoRename: $('ar-auto-rename').checked
    }, '压缩 ' + allSources.length + ' 项');
  } finally {
    archiving = false;
    syncArchiveButton();   // 期间来源可能被删光，按当前状态重算启用
  }
};
$('btn-clear-tasks').onclick = async () => {
  try { await api('/api/jobs/clear', 'POST', {}); refreshTasks(); toast('已清除'); }
  catch (e) { toast('清除失败: ' + e.message); }
};
$('parallel-limit').onchange = async () => {
  try {
    const n = Number($('parallel-limit').value);
    await api('/api/parallel', 'POST', { action: 'set', max: n });
    toast('并行任务数已设为 ' + n);
    refreshTasks();
  } catch (e) { toast('设置失败: ' + e.message); }
};

// —— 职责：fnOS 文件选择器与内置浏览器 ——
const PICK_FAILED = 'failed';
// 统一写回选择器/浏览器选中的路径
function applyPicked(target, picked, append) {
  if (!target || !picked.length) return;
  if (target === $('open-path')) {
    // 选中的包进 chip（显示文件名），输入框不堆路径；已选的继续保留
    addExtractPicked(picked);
    target.value = '';
    invalidateListing();
  } else if (target.id === 'src-path') {
    sources = mergePaths(sources, picked);
    target.value = '';
    refreshSources();
  } else {
    const base = append ? normalizePathList(target.value) : [];
    target.value = mergePaths(base, picked).join(', ');
  }
}
async function pickInto(target, directory, multiple) {
  // 独立 Web 无宿主选择器：交给内置浏览器，别再调用会空返的 pickFile
  if (app.isStandaloneWeb) return PICK_FAILED;
  let picked;
  try {
    
    picked = await app.pickFile({ multiple: !!multiple, directory: !!directory });
  } catch (e) {
    
    if (e && e.message === 'cancel') return;
    
    toast('打开选择器失败，请手动输入路径');
    return PICK_FAILED;
  }
  if (picked && picked.length) applyPicked(target, picked, false);
  // 手动关闭返回 undefined，不再补弹
  return picked && picked[0];
}

let browseTarget = null;
let browsePath = '';
let browseMulti = false;
let browseDirOnly = false;
let browseSelection = new Set();
function refreshBrowseRows() {
  // 只更新勾选态，避免丢滚动位
  for (const b of document.querySelectorAll('#browse-list .browse-item')) {
    const path = b.dataset.browsePath;
    if (!path) continue;
    const on = browseSelection.has(path);
    if (on === b.classList.contains('selected')) continue;
    b.classList.toggle('selected', on);
    const mark = b.querySelector('.browse-check');
    if (mark) {
      mark.textContent = on ? '☑' : '☐';
      mark.setAttribute('aria-checked', on ? 'true' : 'false');
    }
    else if (b.classList.contains('browse-file')) {
      b.textContent = (on ? '☑ ' : '☐ ') + b.dataset.browseName;
    }
  }
}
function renderBrowseRoots() {
  const box = $('browse-quick');
  const list = $('browse-quick-list');
  if (!box || !list) return;
  const roots = (cfg && cfg.browseRoots) || [];
  list.innerHTML = '';
  if (!roots.length) { box.hidden = true; return; }
  box.hidden = false;
  for (const root of roots) {
    const b = document.createElement('button');
    b.className = 'browse-root'; b.type = 'button';
    b.textContent = root.label || root.path;
    b.title = root.path;
    
    b.onclick = () => renderBrowser(root.path);
    list.appendChild(b);
  }
}
async function openBrowser(target, startPath, multi, isDir) {
  browseTarget = target;
  browseMulti = !!multi;
  browseDirOnly = !!isDir;
  browseSelection = new Set(
    browseMulti ? normalizePathList(target.value) : []
  );
  $('browse-hint').hidden = !browseMulti;
  $('browse-current-folder').hidden = !browseMulti;
  $('browse-ok').textContent = browseMulti ? '确定' : '选择此路径';
  // 起点取首段路径的父目录，别整串按 / 切
  const first = target.value.split(',')[0].trim();
  browsePath = (startPath || (first ? first.split('/').slice(0, -1).join('/') : '') || (cfg && cfg.home) || '');
  renderBrowseRoots();
  openModal('browse-modal', '#browse-path');
  await renderBrowser(browsePath);
}
async function renderBrowser(path) {
  const seq = browseGuard.next();
  $('browse-list').textContent = '加载中…';
  try {
    const r = await api('/api/browse', 'POST', { path: path || '' });
    if (!browseGuard.isCurrent(seq)) return;  // 丢弃乱序回包，只渲染最后一次点击的目录
    browsePath = r.path;
    $('browse-path').value = r.path;
    $('btn-browse-current-folder').textContent =
      '选择当前文件夹：' + (r.path.split('/').pop() || r.path);
    $('browse-crumb').textContent = r.path;
    const list = $('browse-list'); list.innerHTML = '';
    // 卷根之上不可浏览，省略「上级目录」以免请求越界
    const parent = r.path.lastIndexOf('/') > 0 ? r.path.slice(0, r.path.lastIndexOf('/')) : '';
    if (parent) {
      const up = document.createElement('button');
      up.className = 'browse-item browse-up'; up.type = 'button';
      up.textContent = '↑ 上级目录';
      up.onclick = () => renderBrowser(parent);
      list.appendChild(up);
    }
    if (!r.entries.length) {
      const empty = document.createElement('p'); empty.className = 'muted empty';
      empty.textContent = '此目录下没有可访问的文件或文件夹'; list.appendChild(empty);
    }
    for (const e of r.entries) {
      const b = document.createElement('button');
      b.className = 'browse-item'; b.type = 'button';
      if (!e.dir && browseDirOnly) continue;
      b.dataset.browsePath = e.path;
      b.dataset.browseName = e.name;
      if (e.dir) {
        
        const chosen = browseMulti && browseSelection.has(e.path);
        b.classList.add('browse-folder');
        if (chosen) b.classList.add('selected');
        b.innerHTML = '';
        if (browseMulti) {
          
          const mark = document.createElement('span');
          mark.className = 'browse-check';
          mark.textContent = chosen ? '☑' : '☐';
          mark.setAttribute('role', 'checkbox');
          mark.setAttribute('tabindex', '0');
          mark.setAttribute('aria-checked', chosen ? 'true' : 'false');
          mark.setAttribute('aria-label', '选择 ' + e.name);
          const toggle = () => {
            if (browseSelection.has(e.path)) browseSelection.delete(e.path);
            else browseSelection.add(e.path);
            
            refreshBrowseRows();
          };
          mark.onkeydown = (ev) => {
            if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); toggle(); }
          };
          mark.onclick = (ev) => {
            ev.stopPropagation();
            toggle();
          };
          b.appendChild(mark);
          b.appendChild(document.createTextNode(' 📁 ' + e.name));
        } else {
          b.textContent = '📁 ' + e.name;
        }
        // 单选进目录时清此前文件选择，避免确定时取到旧文件
        b.onclick = () => { if (!browseMulti) browseSelection.clear(); renderBrowser(e.path); };
      } else {
        const chosen = browseSelection.has(e.path);
        b.classList.add('browse-file');
        if (chosen) b.classList.add('selected');
        b.textContent = (chosen ? '☑ ' : '☐ ') + e.name;
        b.onclick = () => {
          if (browseMulti) {
            if (browseSelection.has(e.path)) browseSelection.delete(e.path);
            else browseSelection.add(e.path);
            refreshBrowseRows();
          } else {
            
            browseSelection.clear(); browseSelection.add(e.path);
            $('browse-path').value = e.path;
            refreshBrowseRows();
          }
        };
      }
      list.appendChild(b);
    }
  } catch (err) {
    if (!browseGuard.isCurrent(seq)) return;
    $('browse-list').innerHTML = '';
    const p = document.createElement('p'); p.className = 'empty'; p.textContent = err.message;
    $('browse-list').appendChild(p);
  }
}
$('btn-browse-current-folder').onclick = () => {
  
  if (!browseTarget || !browseMulti || !browsePath) return;
  if (browseSelection.has(browsePath)) browseSelection.delete(browsePath);
  else browseSelection.add(browsePath);
  refreshBrowseRows();
};
function closeBrowseModal() {
  closeModal('browse-modal'); browseTarget = null; browseDirOnly = false; browseSelection.clear();
}
$('browse-cancel').onclick = closeBrowseModal;
$('browse-ok').onclick = () => {
  const typed = $('browse-path').value.trim();
  if (browseMulti) {
    
    if (typed && typed !== browsePath) {
      for (const p of normalizePathList(typed)) {
        browseSelection.add(p);
      }
    }
    const picked = [...browseSelection];
    if (picked.length) applyPicked(browseTarget, picked, true);
  } else if (browseTarget) {
    // 选中项优先于路径栏（路径栏仅手输兜底）
    const chosen = !browseDirOnly && browseSelection.size === 1 ? [...browseSelection][0] : null;
    browseTarget.value = chosen || typed || browsePath;
  }
  // 单选/多选写回后都刷新展示，勿只对单选生效
  if (browseTarget === $('open-path') && !browseMulti) invalidateListing();
  closeBrowseModal();
};

for (const [btnId, target, isDir, multi] of [
  ['btn-pick', $('open-path'), false, true],
  ['btn-pick-src', $('src-path'), false, true],
  ['btn-pick-dest', $('extract-dest'), true, false],
  ['btn-pick-out', $('archive-out'), true, false],
]) {
  const btn = $(btnId);
  if (!btn) continue;
  if (typeof app.pickFile === 'function' && !app.isStandaloneWeb) {
    btn.onclick = () => pickInto(target, isDir, multi).then(p => {
      
      if (p === PICK_FAILED) openBrowser(target, '', multi, isDir);
    });
  } else {
    btn.onclick = () => openBrowser(target, '', multi, isDir);
  }
}

// —— 职责：事件绑定与初始化 ——
$('open-path').addEventListener('input', invalidateListing);
$('open-path').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.isComposing) { e.preventDefault(); onExtractPrimary(); }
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
loadConfig().then(() => {
  renderSettingsForm();
  initFromUrl();
  resumeBackgroundJobs();
});
renderSources();
renderExtractChips();
