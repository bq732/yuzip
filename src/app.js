// —— 职责：全局状态、会话密码、BASE 与 api() 请求封装 ——
import { TrimApp } from './vendor/trimjs.js';

const app = new TrimApp();
const $ = (id) => document.getElementById(id);
let cfg = null;
let listing = null;
let listSeq = 0;          // /api/list 请求序号，丢弃乱序回包。
let browseSeq = 0;        // /api/browse 请求序号，丢弃乱序回包。
let sources = [];
let vault = [];
let vaultLoaded = false;  // 密码库只在首次需要时拉取，变更后失效重拉。
let vaultPromise = null;  // 并发调用共用同一个 in-flight 请求。
// 当前包密码，仅内存；绑定路径，换包即失效。
let sessionPassword = '';
let sessionPasswordEncoding = '';
let sessionPasswordPath = '';
function clearSessionPassword() {
  sessionPassword = '';
  sessionPasswordEncoding = '';
  sessionPasswordPath = '';
  updatePasswordHint();
}
function setSessionPassword(pwd, encoding, path) {
  sessionPassword = pwd || '';
  sessionPasswordEncoding = encoding || '';
  sessionPasswordPath = path || '';
  updatePasswordHint();
}
// 只复用当前包的缓存密码；未绑定包（用户先设密码、后开包）的密码也允许
// 试用一次，成功后由调用方补绑到该路径，否则「先设密码再打开」永远不生效。
function cachedPasswordFor(path) {
  if (!sessionPassword) return { password: '', passwordEncoding: '' };
  if (sessionPasswordPath === path || !sessionPasswordPath) {
    return { password: sessionPassword, passwordEncoding: sessionPasswordEncoding };
  }
  return { password: '', passwordEncoding: '' };
}
// 密码框排队，避免回调串台。
let pendingQueue = [];
let pending = null;
// 按任务 ID 存参数，避免串台。
const jobParams = new Map();

const BASE = (() => {
  const p = location.pathname.replace(/index\.html?$/i, '');
  return p.endsWith('/') ? p : p + '/';
})();

async function api(path, method = 'GET', payload = null, timeoutMs = 30000) {
  const init = { method, headers: {} };
  if (payload) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(payload); }
  // 超时兜底：NAS 上走网络，请求可能长时间挂起。
  const ctrl = new AbortController();
  init.signal = ctrl.signal;
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  let r, data = null;
  // fetch 与响应体解析都放在同一个 finally 里：任何路径（含 fetch 抛错/超时）
  // 都必须清掉定时器，否则每次失败请求都会泄漏一个 timeout。
  try {
    try {
      r = await fetch(BASE + path.replace(/^\//, ''), init);
    } catch (e) {
      if (e.name === 'AbortError') throw new Error('请求超时，请稍后重试');
      throw e;
    }
    // 响应体解析也算在超时窗口内：服务端迟迟不发 body 时同样要中止，
    // 否则请求会永久挂起（任务轮询的 in-flight 标志也就再难复位）。
    try {
      data = await r.json();
    } catch (e) {
      if (e.name === 'AbortError') throw new Error('请求超时，请稍后重试');
      data = null;   // 空响应体或非 JSON 由下方按状态码处理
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
// 标签页
let activeTab = '';
const allTabs = () => [...document.querySelectorAll('.tab')];
function showTab(name) {
  const changed = activeTab !== name;
  activeTab = name;
  const tabs = allTabs();
  for (const t of tabs) {
    const on = t.dataset.tab === name;
    t.classList.toggle('active', on);
    t.setAttribute('aria-selected', on ? 'true' : 'false');
    t.tabIndex = on ? 0 : -1;  // 只有当前标签进入 Tab 序列，方向键在组内切换。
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
  else if (!monitorRunning) stopStatus();   // 离开任务页且无监测时停掉 3 秒探活
}
for (const t of document.querySelectorAll('.tab')) {
  t.onclick = () => showTab(t.dataset.tab);
  // 左右键在标签间循环。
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

// 状态 / 提示：连接状态只在任务监测页显示。
// ping（3s 探活）与 jobs（1s 任务刷新）两条轮询都会写这里：按来源分开记，
// 各来源只覆盖自己写的消息——否则 ping 成功会瞬间清掉 jobs 写入的失败提示，
// 用户看到错误一闪而过或永远不出现。
const statusMsgs = {};   // source -> 最后一条错误消息（'' 表示该来源正常）
function setStatus(ok, text, source) {
  const el = $('conn-status');
  if (!el) return;
  statusMsgs[source || 'ping'] = ok ? '' : (text || '连接失败');
  const failed = Object.values(statusMsgs).find(Boolean);
  el.hidden = !failed;
  el.textContent = failed || '';
}
// 每 3 秒探活，异常时写入任务页。只在任务页或监测运行时探活，
// 否则空闲时约 1200 次/小时的无用请求；单飞避免慢网下请求堆叠。
let statusInFlight = false;
async function checkStatus() {
  if (document.hidden || statusInFlight) return;
  if (activeTab !== 'tasks' && !monitorRunning) return;
  statusInFlight = true;
  try {
    await api('/api/ping');
    setStatus(true, '', 'ping');
  } catch (e) {
    setStatus(false, '连接失败: ' + e.message, 'ping');
  } finally {
    statusInFlight = false;
  }
}
let checkStatusTimer = null;
function startStatus() {
  if (checkStatusTimer == null) checkStatusTimer = setInterval(checkStatus, 3000);
}
function stopStatus() {
  clearInterval(checkStatusTimer); checkStatusTimer = null;
}
window.addEventListener('pagehide', () => {
  if (!document.persisted) { stopStatus(); stopMonitor(); }
});
window.addEventListener('pageshow', (e) => {
  if (e.persisted) { refreshTasks(); if (activeTab === 'tasks') startMonitor(); }
});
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

// —— 职责：密码输入弹窗与请求排队 ——
function passwordModeForEndpoint(endpoint) {
  return endpoint && String(endpoint).indexOf('archive') >= 0 ? 'archive' : 'extract';
}
// 用新密码覆盖 payload，保留其余字段。
function withPassword(payload, pwd, encoding) {
  return Object.assign({}, payload, {
    password: pwd, passwordEncoding: encoding || ''
  });
}
async function askPassword(desc, onOk, mode, onCancel) {
  // 已有输入框时排队等待。
  if (pending) { pendingQueue.push({ desc, onOk, mode, onCancel }); return; }
  pending = onOk;
  pending._mode = mode || 'extract';
  pending._onCancel = onCancel || null;
  const archiveMode = pending._mode === 'archive';
  $('pwd-title').textContent = archiveMode ? '设置压缩密码' : '密码设置';
  $('pwd-input').placeholder = archiveMode ? '压缩密码' : '解压密码';
  $('pwd-desc').textContent = desc || (archiveMode ? '设置压缩密码；留空则不加密。' : '该压缩包已加密，请输入解压密码。');
  $('pwd-ok').textContent = archiveMode ? '应用' : '确定';
  // 压缩回填已配置的密码与编码，解压每次留空。
  $('pwd-input').value = archiveMode ? (archivePwd || '') : '';
  const pwdEnc = $('pwd-encoding');
  const caps = archiveMode ? archiveCaps() : null;
  if (pwdEnc) {
    // 解压重置为自动；压缩按格式决定能否自定义编码。
    pwdEnc.value = archiveMode ? (archivePwdEnc || '') : '';
    const encDisabled = archiveMode ? !caps.passwordEncoding : false;
    setMuted(pwdEnc, encDisabled,
      encDisabled ? '非 ZIP 格式的密码固定按 UTF-8 处理，无需选择编码' : '');
  }
  const pwdEncHint = $('pwd-encoding-hint');
  if (pwdEncHint) {
    pwdEncHint.textContent = archiveMode && !caps.passwordEncoding
      ? '非 ZIP 格式的密码固定按 UTF-8 处理，无需选择编码。'
      : '自研 AES 写入器，密码必须使用创建压缩包时使用的编码。';
    // 与设置页 syncArchiveFormatOptions 同语义：编码可选时无需提示。
    pwdEncHint.hidden = !!(archiveMode && caps && caps.passwordEncoding);
  }
  // 两种弹窗都显示「存入密码库」，勾选即按当前时间存。
  const saveWrap = $('pwd-save-wrap');
  if (saveWrap) {
    saveWrap.hidden = false;
    $('pwd-save').checked = false;
  }
  // 先开弹窗再异步拉密码库：右键直进解压页时库未加载，避免网络延迟卡住弹框。
  openModal('pwd-modal', '#pwd-input');
  const wrap = $('pwd-saved-wrap'), sel = $('pwd-saved');
  sel.innerHTML = '';
  wrap.hidden = true;
  loadVault().then(() => {
    // 弹框可能已被关闭/复用，回调里校验是否仍属于本次请求。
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
}
function closePrompt() {
  closeModal('pwd-modal');
  const canceled = pending; pending = null;
  if (canceled && canceled._onCancel) canceled._onCancel();
  drainPasswordQueue();
}
// 仅在当前没有弹框占用时取下一项，避免回调同步新开弹框时丢队。
function drainPasswordQueue() {
  if (pending) return;
  const next = pendingQueue.shift();
  if (next) askPassword(next.desc, next.onOk, next.mode, next.onCancel);
}
$('pwd-cancel').onclick = closePrompt;
$('pwd-input').onkeydown = (e) => { if (e.key === 'Enter') $('pwd-ok').click(); };
$('pwd-saved').onchange = () => {
  const v = $('pwd-saved').value;
  if (v) $('pwd-input').value = v;
};
$('pwd-ok').onclick = () => {
  const pwd = $('pwd-input').value;
  // 压缩可留空，解压必填。
  if (!pwd && !(pending && pending._mode === 'archive')) { toast('请输入密码'); return; }
  const encoding = $('pwd-encoding') ? $('pwd-encoding').value : '';
  const saveToVault = $('pwd-save-wrap') && !$('pwd-save-wrap').hidden && $('pwd-save').checked;
  const fn = pending;
  closeModal('pwd-modal'); pending = null;
  if (fn) fn(pwd, encoding, saveToVault);
  // 落库：备注为时间戳，后端按密码去重。
  if (saveToVault && pwd) {
    // 提示不回显密码明文。
    savePassword(pwd, vaultTimeLabel()).then((r) => {
      if (r && r.existed) toast('该密码已在密码库中');
      else if (r && r.ok) toast('已存入密码库');
    });
  }
  if (saveToVault && pwd) invalidateVault();
  // fn 可能已同步开了新输入框，drain 内部会检查 pending，不会抢占。
  drainPasswordQueue();
};

// 密码库
// 失效后下次按需重拉；并发中的旧请求仍会在完成后重置 promise。
// —— 职责：密码库读取、渲染与增删改 ——
function invalidateVault() { vaultLoaded = false; vaultPromise = null; }
// 改动密码库后统一失效并重拉。
function reloadVault() { invalidateVault(); return loadVault(); }
function loadVault() {
  if (vaultLoaded) return Promise.resolve();
  if (vaultPromise) return vaultPromise;   // 已在拉取：并发调用等同一个请求。
  vaultPromise = api('/api/vault', 'POST', { action: 'list' }).then((r) => {
    vault = r.items || [];
    renderVault();
    vaultLoaded = true;
  }).catch((e) => {
    vaultLoaded = false;   // 失败重置以便重试。
    toast('密码库读取失败: ' + e.message);
  }).finally(() => {
    vaultPromise = null;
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
// 当前时间作备注，便于按保存时间分辨。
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
    toast('保存密码失败: ' + e.message);   // 失败要提示，不清空用户输入。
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
$('vault-edit-pass').onkeydown = (e) => { if (e.key === 'Enter') $('vault-edit-save').click(); };

$('btn-vault-add').onclick = async () => {
  const pw = $('vault-pass').value;
  if (!pw) { toast('请输入密码'); return; }
  if (await savePassword(pw, $('vault-label').value.trim())) {
    toast('已保存到密码库');
    // 仅成功时清空，失败保留用户输入便于重试。
    $('vault-pass').value = ''; $('vault-label').value = '';
  }
};

// 控件置灰时同步样式与提示。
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
  if (!p) return;
  $('open-path').value = p;
  showTab('extract');
  invalidateListing();   // 同步已选文件 chip 与入口按钮。
  $('path-hint').dataset.source = 'file-manager';  // 文件管理器来源标记（invalidate 之后）。
  syncExtractMode();
  if (cfg && cfg.settings && cfg.settings.autoStartFromOpen) setAutoStartPending(p);
  doList();
}

// 主动设密码：绑定当前包（未打开则待绑定），
// 密码仅内存，勾选存入才落库。
$('btn-set-password').onclick = () => {
  const currentPath = $('open-path').value.trim();
  askPassword('可输入密码，或选择密码库中的密码；不需要密码的压缩包会忽略。',
    (pwd, encoding) => {
      setSessionPassword(pwd, encoding, currentPath);
      toast('密码已设置');
    });
};
function updatePasswordHint() {
  const hint = $('password-hint');
  if (!hint) return;
  if (!sessionPassword) { hint.textContent = '未设置：加密包会在需要时提示'; return; }
  hint.textContent = '密码已设置';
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
  if (listing === result && $('open-path').value.trim() === wanted) startExtractNow(true);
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
  const recursive = $('set-recursive') && $('set-recursive').checked;
  for (const id of ['set-hidden-archives', 'set-recursive-depth', 'set-recursive-limit', 'set-cleanup-nested']) {
    const el = $(id);
    if (el) setMuted(el, !recursive, recursive ? '' : '开启「自动递归解压内层压缩包」后可调');
  }
  const showCarriers = recursive && $('set-hidden-archives').checked;
  $('hidden-carrier-options').hidden = !showCarriers;
  const cleanup = $('set-cleanup-nested').checked;
  setMuted($('set-keep-carriers'), !showCarriers || !cleanup, cleanup ? '' : '开启「成功后清理中间压缩包」后可调');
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
    const active = (jobs || []).filter(j => !j.done);
    if (!active.length) return;
    startMonitor();
    const openedPath = $('open-path') ? $('open-path').value.trim() : '';
    if (!openedPath) showTab('tasks');
    toast('已连接后台任务：' + active.length + ' 个运行中');
  } catch (e) { /* 连接不上时由任务页现有提示处理 */ }
}

// 设置项改动即自动保存，无需手动点保存；新任务开始时读取最新设置。
for (const el of document.querySelectorAll('#panel-settings .settings-list input, #panel-settings .settings-list select')) {
  el.addEventListener('change', onSettingsChanged);
  if (el.type === 'number') {
    el.addEventListener('keydown', e => { if (e.key === 'Enter') el.blur(); });
  }
}

// —— 职责：列目录与日志/大小格式化 ——
function invalidateListing() {
  // 手动改路径视为脱离文件管理器来源，清掉来源标记让提示回到通用文案。
  if (typeof clearAutoStartPending === 'function') clearAutoStartPending();
  const hint = $('path-hint');
  if (hint && hint.dataset.source) delete hint.dataset.source;
  // open-path 可能是逗号分隔的多个包；旧包仍在列表里就保留密码供批量复用。
  if (sessionPassword && sessionPasswordPath
      && !$('open-path').value.split(',').map(s => s.trim()).includes(sessionPasswordPath)) {
    clearSessionPassword();
  }
  if (listing) { listing = null; renderListing(); }
  // 路径变化（输入/选择/移除 chip）都要同步已选文件展示与入口按钮。
  if (typeof renderExtractChips === 'function') renderExtractChips();
}

// 文件列表
async function doList(password, passwordEncoding) {
  const path = $('open-path').value.trim();
  if (!path) { toast('请先填写压缩包路径'); return; }
  // 换包即丢弃旧包密码；已绑定到其它包的才清，未绑定的（先设密码后开包）保留试用。
  if (sessionPassword && sessionPasswordPath && sessionPasswordPath !== path) clearSessionPassword();
  const cached = cachedPasswordFor(path);
  const usePwd = password || cached.password;
  const useEnc = password !== undefined
    ? (passwordEncoding || '')
    : cached.passwordEncoding;
  const seq = ++listSeq;
  try {
    const result = await api('/api/list', 'POST', {
      path, codepage: $('codepage').value,
      password: usePwd, passwordEncoding: useEnc
    }, 60000);
    // 旧请求迟到：直接丢弃，别覆盖新包列表。
    if (seq !== listSeq || $('open-path').value.trim() !== path) return;
    // 用输入框原值绑定，后端返回的是规范化路径。
    result.path = path;
    listing = result;
    renderListing();
    // 后缀兜底时告知用户，避免误认为已确认。
    if (listing.notice) toast(listing.notice);
    // 密码验证成功则绑定当前包。
    if (listing.autoPassword && listing.autoPassword.used) {
      clearSessionPassword();
      toast('已自动匹配密码（来源：' + listing.autoPassword.source + '）');
    } else if (usePwd) {
      setSessionPassword(usePwd, useEnc, path);
    }
    // 从文件管理器打开且开启自动开始解压：列出内容后直接开始。
    consumeAutoStartAfterList(path, result);
  } catch (e) {
    if (seq !== listSeq || $('open-path').value.trim() !== path) return;
    if (e.needPassword) {
      // 缓存密码已失效，先清掉再弹框，避免输错后无法重输。
      clearSessionPassword();
      askPassword(e.message, (pwd, encoding) => {
        if (seq === listSeq && $('open-path').value.trim() === path) doList(pwd, encoding);
      }, 'extract', clearAutoStartPending);
      return;
    }
    clearAutoStartPending();
    // 密码错误则清掉本包缓存。
    if (e.message && (e.message.indexOf('密码错误') >= 0 || e.message.indexOf('wrong password') >= 0)) {
      clearSessionPassword();
    }
    // 非压缩包等非法文件：弹窗提示并中止。
    if (e.message && e.message.indexOf('无法识别该文件为压缩包') >= 0) {
      showAlert('无法打开', e.message + '。请选择压缩包文件。');
      listing = null;
      renderListing();
      return;
    }
    toast('打开失败: ' + e.message);
  }
}

function humanSize(n) {
  const v = Number(n);
  if (!v) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0, x = v;
  while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
  let s = i === 0 ? String(x) : x.toFixed(x >= 10 ? 0 : 1);
  // 四舍五入后可能正好进位到 1024（如 1048575 B 会显示成 1024 KB），再升一级。
  if (Number(s) >= 1024 && i < u.length - 1) {
    i++; s = (Number(s) / 1024).toFixed(1);
  }
  return s + ' ' + u[i];
}

// 任务控制台里 7-Zip 的 Size/Compressed 等字段是裸字节数，显示时换成自适应单位；
// 只改显示，复制输出仍拿接口返回的原始日志。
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
let treeNodeCount = 0;      // 全树节点数（不含虚拟根），建树时一次算好
let treeStates = new Map(); // 最近一次渲染的勾选态缓存，展开/折叠时直接复用
// 名称排序的 collator 复用：万级成员每次渲染都新建 Collator 太贵。
const NAME_COLLATOR = new Intl.Collator('zh-Hans-CN', { numeric: true, sensitivity: 'base' });

// 由扁平成员建树，中间目录按路径推断。
// _expanded 只给顶层目录，深层默认折叠：几万条成员的包若全展开，一次就造出
// 全量 DOM 且每次勾选都要遍历整棵树，界面会直接卡住。
function buildEntryTree(entries) {
  const root = { name: '', path: '', folder: true, entry: null, children: new Map(), _expanded: true };
  for (const e of entries) {
    const full = (e.Path || '').replace(/\\/g, '/');
    const parts = full.split('/').filter(Boolean);
    let node = root, acc = '';
    parts.forEach((part, i) => {
      acc = acc ? acc + '/' + part : part;
      const isLast = i === parts.length - 1;
      let child = node.children.get(part);
      if (!child) {
        child = { name: part, path: acc, folder: isLast ? !!e.Folder : true,
                  entry: isLast ? e : null, children: new Map(), _expanded: i === 0 };
        node.children.set(part, child);
      } else if (isLast && e.Folder) {
        child.folder = true; child.entry = e;
      }
      node = child;
    });
  }
  computeNodeSizes(root);
  return root;
}

// 自底向上算每个节点的解压后大小并缓存，避免逐行重复递归。条目自带非零 Size 就用它，
// 否则累加子目录。用显式栈后序遍历（非递归），以承受上千层畸形路径。
function computeNodeSizes(root) {
  if (!root) return 0;
  let nodes = 0;
  const stack = [[root, false]];
  while (stack.length) {
    const top = stack[stack.length - 1];
    const node = top[0];
    if (!top[1]) {
      top[1] = true;                      // 标记为已展开子节点
      for (const c of node.children.values()) stack.push([c, false]);
      continue;
    }
    stack.pop();
    nodes++;
    let childSum = 0;
    for (const c of node.children.values()) childSum += c._size || 0;
    const own = node.entry ? (Number(node.entry.Size) || 0) : 0;
    node._size = own || childSum;
  }
  treeNodeCount = Math.max(0, nodes - 1);
  return root._size || 0;
}
// 收集节点及其全部子孙路径。迭代版本：递归在深目录上会爆栈。
function treePaths(node, out) {
  const stack = [node];
  while (stack.length) {
    const n = stack.pop();
    out.push(n.path);
    for (const c of n.children.values()) stack.push(c);
  }
  return out;
}
function allTreePaths() {
  const out = [];
  if (treeRoot) for (const c of treeRoot.children.values()) treePaths(c, out);
  return out;
}
// 后序遍历一次算出全树勾选态（路径→状态），避免每行重复走子树；
// 用显式栈而非递归，深目录也不会打爆调用栈。目录直接勾选即视为整支选中。
function allTreeStates(selectedSet) {
  const set = selectedSet || new Set(listing.selected);
  const states = new Map();
  if (!treeRoot) return states;
  // 栈元素：[节点, 已展开子节点?, 累计总数, 命中数]
  const stack = [];
  for (const c of treeRoot.children.values()) stack.push([c, false, 1, set.has(c.path) ? 1 : 0]);
  while (stack.length) {
    const top = stack[stack.length - 1];
    const node = top[0];
    if (!top[1]) {
      top[1] = true;
      for (const c of node.children.values()) {
        stack.push([c, false, 1, set.has(c.path) ? 1 : 0]);
      }
      continue;
    }
    stack.pop();
    let total = top[2], hits = top[3];
    for (const c of node.children.values()) {
      // 子节点已在弹出时把结果写到 map 里，这里按累计值取回。
      total += c._treeTotal || 0;
      hits += c._treeHits || 0;
    }
    node._treeTotal = total; node._treeHits = hits;
    states.set(node.path, hits === 0 ? 'unchecked' : (hits === total ? 'checked' : 'partial'));
  }
  return states;
}
function treeCheckedState(node, states) {
  return states.get(node.path) || 'unchecked';
}
function displayName(node) {
  const e = node.entry;
  if (e && e.FixedPath && $('codepage').value) {
    const parts = e.FixedPath.split('/').filter(Boolean);
    return parts[parts.length - 1] || node.name;
  }
  return node.name;
}
function nodeSize(node) {
  // 建树时已自底向上算好并缓存，这里直接读取，避免逐行重复递归子树。
  return node._size || 0;
}
// 包内所有条目的解压后总大小，与每行显示口径一致。
function totalExtractSize() {
  if (!treeRoot) return 0;
  let total = 0;
  for (const c of treeRoot.children.values()) total += nodeSize(c);
  return total;
}
function setNodeChecked(node, checked) {
  const paths = treePaths(node, []);
  const set = new Set(listing.selected);
  for (const p of paths) checked ? set.add(p) : set.delete(p);
  // 7-Zip 收到目录名会展开整棵子树。只有所有子项都选中时才提交目录名。
  const parents = [];
  let current = treeRoot;
  for (const part of node.path.split('/')) {
    if (current !== treeRoot) parents.push(current);
    current = current.children.get(part);
  }
  for (const parent of parents.reverse()) {
    if (checked && [...parent.children.values()].every(c => set.has(c.path))) set.add(parent.path);
    else set.delete(parent.path);
  }
  listing.selected = [...set];
  // 只改受影响节点的勾选态，避免大包里每次点击都全树重建。
  refreshTreeChecks();
}
// 把 DOM 中每行的勾选态同步到 listing.selected（全选/半选、解压按钮、计数也一并刷新）。
// states/total 可由调用方传入，避免重复做全树遍历与 allTreePaths 的数组分配。
function refreshTreeChecks(states, total) {
  states = states || allTreeStates();
  treeStates = states;
  for (const row of $('filelist').querySelectorAll('.tree-row')) {
    const st = states.get(row.dataset.path);
    if (!st) continue;
    const sel = row._sel;
    if (!sel) continue;
    sel.checked = st === 'checked'; sel.indeterminate = st === 'partial';
  }
  syncTreeHeader(total);
}
// 全选框、解压按钮与计数：与行勾选分离，建树后只调一次。
function syncTreeHeader(total) {
  const n = total == null ? treeNodeCount : total;
  const selCount = (listing && listing.selected || []).length;
  const selAll = $('sel-all');
  if (selAll) {
    selAll.checked = n > 0 && selCount >= n;
    selAll.indeterminate = selCount > 0 && selCount < n;
  }
  $('btn-extract').disabled = !listing || !listing.entries || !listing.entries.length;
  updateSelCount();
}
function makeTreeRow(node, depth, states, sel) {
  const row = document.createElement('div');
  row.className = 'file-row tree-row';
  row.dataset.path = node.path;
  row.dataset.depth = depth;
  row.style.paddingLeft = (6 + depth * 16) + 'px';
  // 缓存行内引用：勾选与展开时不必再 querySelector 整棵树。
  if (!sel) { sel = document.createElement('input'); sel.type = 'checkbox'; }
  const st = treeCheckedState(node, states);
  sel.checked = st === 'checked'; sel.indeterminate = st === 'partial';
  sel.onchange = () => setNodeChecked(node, sel.checked);
  row.appendChild(sel);
  const tog = document.createElement('span'); tog.className = 'tree-toggle';
  if (node.children.size) {
    tog.textContent = node._expanded ? '▾' : '▸';
    tog.setAttribute('role', 'button');
    tog.setAttribute('tabindex', '0');
    tog.setAttribute('aria-label', (node._expanded ? '折叠 ' : '展开 ') + displayName(node));
    tog.onclick = () => toggleTreeNode(node);
    tog.onkeydown = (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleTreeNode(node); }
    };
  }
  row.appendChild(tog);
  const name = document.createElement('span');
  name.className = 'file-name' + (node.folder ? ' folder' : '') + (node.entry && node.entry.Garbled ? ' bad' : '');
  name.textContent = displayName(node);
  // 超长名字折行，悬停显示全路径。
  name.title = node.path || displayName(node);
  name.onclick = () => { sel.checked = !sel.checked; sel.onchange(); };
  row.appendChild(name);
  const sz = document.createElement('span'); sz.className = 'file-size muted';
  sz.textContent = humanSize(nodeSize(node));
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

// 展开/折叠单个目录只重画它的子树，几万条成员时不必整棵树重建。
// 勾选态不受展开影响，直接复用最近一次缓存，不再 O(全树) 重算。
function toggleTreeNode(node) {
  node._expanded = !node._expanded;
  const fl = $('filelist');
  const row = node._row;
  if (!row || !fl.contains(row)) { renderTree(); return; }
  const depth = Number(row.dataset.depth || 0);
  // 移除紧随其后、深度更大的行，即该节点的原子树。
  let next = row.nextElementSibling;
  while (next && next.classList.contains('tree-row') && Number(next.dataset.depth) > depth) {
    const victim = next; next = next.nextElementSibling; victim.remove();
  }
  const tog = row.querySelector('.tree-toggle');
  if (tog) {
    tog.textContent = node._expanded ? '▾' : '▸';
    tog.setAttribute('aria-label', (node._expanded ? '折叠 ' : '展开 ') + displayName(node));
  }
  if (!node._expanded || !node.children.size) return;
  const frag = document.createDocumentFragment();
  const stack = [];
  for (const c of sortKids(node).reverse()) stack.push([c, depth + 1]);
  while (stack.length) {
    const [n, d] = stack.pop();
    frag.appendChild(makeTreeRow(n, d, treeStates));
    if (n.children.size && n._expanded) {
      for (const c of sortKids(n).reverse()) stack.push([c, d + 1]);
    }
  }
  if (next) fl.insertBefore(frag, next); else fl.appendChild(frag);
}

// 迭代渲染：显式栈代替递归，深度不再受调用栈限制；
// 先攒进 DocumentFragment 再一次性入 DOM，减少重排次数。
function renderTree() {
  const fl = $('filelist'); const top = fl.scrollTop;
  fl.innerHTML = '';
  const states = allTreeStates();
  treeStates = states;
  const frag = document.createDocumentFragment();
  // 栈元素：[节点, 深度]；push 顺序反转后即为显示顺序。
  const stack = [];
  for (const c of sortKids(treeRoot).reverse()) stack.push([c, 0]);
  while (stack.length) {
    const [node, depth] = stack.pop();
    frag.appendChild(makeTreeRow(node, depth, states));
    if (node.children.size && node._expanded) {
      for (const c of sortKids(node).reverse()) stack.push([c, depth + 1]);
    }
  }
  fl.appendChild(frag);
  fl.scrollTop = top;
  // 全选框跟随实际勾选，部分选中时半选。
  syncTreeHeader();
}

function renderListing() {
  if (!listing) {
    $('list-card').hidden = true;
    treeRoot = null;
    $('filelist').innerHTML = '';
    $('list-summary').textContent = '';
    $('btn-extract').disabled = true;
    $('sel-count').textContent = '未选择时解压全部内容';
    return;
  }
  listing.selected = listing.selected || [];
  // 仅在列表原隐藏时滚动，不打断当前位置。
  const justOpened = $('list-card').hidden;
  $('list-card').hidden = false;
  if (justOpened) {
    requestAnimationFrame(() => {
      const card = $('list-card');
      if (card && card.scrollIntoView) card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
  }
  const fmt = listing.format ? (' · ' + listing.format.toUpperCase()) : (listing.zip ? ' · ZIP' : '');
  treeRoot = buildEntryTree(listing.entries);
  const total = totalExtractSize();
  const sizeText = total ? ' · 解压后共 ' + humanSize(total) : '';
  $('list-summary').textContent = `${listing.count} 项${fmt}${sizeText}`;
  renderTree();
  if (listing.guessedCodepage && !$('codepage').value) {
    $('codepage').value = listing.guessedCodepage;
    toast(`检测到非 UTF-8 文件名，已按 ${listing.guessedCodepage.toUpperCase()} 还原`);
  } else if (listing.suggestCodepage && !$('codepage').value) {
    toast('检测到乱码文件名，可在「文件名编码」里选择 GBK 后重新打开');
  }
}

function updateSelCount() {
  const n = (listing && listing.selected) ? listing.selected.length : 0;
  $('sel-count').textContent = n ? `已选 ${n} 项` : '未选择时解压全部内容';
}
$('sel-all').onchange = () => {
  if (!listing || !treeRoot) return;
  listing.selected = $('sel-all').checked ? allTreePaths() : [];
  refreshTreeChecks();
};

// —— 职责：来源列表与统计 ——
const sourceStats = {};   // 路径 -> {size, files, dir, error}
// /api/stat 后端单次最多 STAT_MAX_PATHS(200) 个路径（见 core.py:67），超量会 400。
// 批量选包很容易超过 200，这里分批请求再合并，避免整批失败导致所有 chip 都不显示大小。
const STAT_BATCH = 200;
async function statPaths(paths) {
  const items = [];
  for (let i = 0; i < paths.length; i += STAT_BATCH) {
    const r = await api('/api/stat', 'POST', { paths: paths.slice(i, i + STAT_BATCH) });
    items.push(...(r.items || []));
  }
  return items;
}
// 来源变化后统一重绘并补拉统计；多选写回也走这里，否则 chip 显示不出大小。
function refreshSources() { renderSources(); loadSourceStats(); }
async function loadSourceStats() {
  if (!sources.length) return;
  try {
    const items = await statPaths(sources);
    for (const it of items) {
      sourceStats[it.path] = it;
    }
    renderSources();
  } catch (e) { /* 统计信息只是装饰；没有它们列表依然可用 */ }
}
// 通用 chip 渲染：压缩来源与解压文件共用同一套「已选文件」展示。
// withStats=true 时按路径查 sourceStats 显示体积；调用方需先拉好统计。
function renderChips(containerId, list, withStats, onRemove) {
  const c = $(containerId);
  if (!c) return;
  c.innerHTML = '';
  list.forEach((s, i) => {
    const chip = document.createElement('span'); chip.className = 'chip';
    chip.dataset.path = s;   // 供分卷置灰时按路径匹配。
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
// 解压 chip 的移除回调：从 open-path 逗号串里删掉对应项再重绘。
function removeExtractAt(i) {
  const list = extractSelection();
  const removed = list[i];
  list.splice(i, 1);
  $('open-path').value = list.join(', ');
  if (removed) delete sourceStats[removed];
  invalidateListing();   // 连带重绘 chip 并复位入口按钮。
}
// 解压选中的压缩包也要显示大小：拉 /api/stat 并以「原始路径」为 key 回填，
// 这样 chip 用 extractSelection() 的路径就能直接命中。stat_sources 保序，
// items[i] 对应 list[i]；同时按后端返回的 realpath 也存一份，便于与压缩侧共用。
let extractStatKey = '';
async function loadExtractStats() {
  const list = extractSelection();
  const key = list.join(', ');
  if (!key || key === extractStatKey) return;
  extractStatKey = key;
  try {
    const items = await statPaths(list);   // 分批拉，避免批量选包超 200 个时整批 400。
    items.forEach((it, i) => {
      if (i < list.length) sourceStats[list[i]] = it;
      if (it.path) sourceStats[it.path] = it;
    });
    // 只重绘 chip，不调用 renderExtractChips，避免再触发本函数造成递归。
    renderChips('extract-chips', extractSelection(), true, removeExtractAt);
  } catch (e) {
    extractStatKey = '';   // 失败则允许下次重试；统计信息只是装饰。
  }
}
function renderSources() {
  renderChips('src-chips', sources, true, (i, s) => {
    sources.splice(i, 1); delete sourceStats[s]; renderSources();
  });
  syncArchiveButton();
  syncArchiveFormatOptions({ quiet: true });   // 来源变化只重算置灰，不重复弹自动重置提示。
}

// 有来源或已键入路径时可压缩。
function syncArchiveButton() {
  const typed = !!($('src-path').value || '').trim();
  $('btn-archive').disabled = !(sources.length > 0 || typed);
  // 「添加」按钮与解压侧「打开」一致：没有可添加的内容时置灰。
  $('btn-add-src').disabled = !typed;
}

function currentDir() {
  // 默认位置：首个来源目录 → 主目录 → 首个卷。
  const first = sources[0] || '';
  if (first && first.includes('/')) return first.substring(0, first.lastIndexOf('/'));
  return (cfg && cfg.home) || '/vol1/1000';
}

function defaultOut() {
  const first = sources[0] || '';
  const base = first.split('/').pop().replace(/\.[^.]+$/, '') || 'archive';
  return currentDir() + '/' + base + '.' + $('archive-fmt').value;
}

// 任务
// 已报告为完成的任务（用于提示/角标）。容量封顶：Set 只增不删会在长会话里
// 无限累积任务 id；超出后按插入序淘汰最旧的——最旧的早就不在列表里，安全。
const SEEN_JOBS_MAX = 500;

// —— 职责：任务轮询、任务行渲染、启动任务 ——
function rememberJob(id) {
  seenJobs.add(id);
  if (seenJobs.size > SEEN_JOBS_MAX) seenJobs.delete(seenJobs.values().next().value);
}
const seenJobs = new Set();
// 内层包密码提示去重：同一 promptId 只弹一次；用户取消=跳过该内层包。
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
let jobsInFlight = false;     // 上一个任务请求未回来时跳过本次轮询。
let monitorTimer = null;      // 面板打开时轮询任务列表（setTimeout 链，空闲退避）
let monitorRunning = false;
// 活跃任务轮询间隔（ms）：调小到 600ms 让进度条更跟手；空闲仍退避到 5s，后台页钳到 3s。
const POLL_ACTIVE_MS = 600;
let monitorDelay = POLL_ACTIVE_MS;
// 首次同步只对齐状态，不重放历史提示。
let firstTaskSync = true;

function describe(j) {
  // 进行中的任务还没有 result，不能落到末尾的“完成”兜底，
  // 否则状态明明是“进行中”，详情却显示“完成”，容易被误读为已结束。
  if (!j.done) return j.stage || '';
  const r = j.result || {};
  if (j.cancelled) return '已停止';
  if (j.confirmResolved === 'continued') return '已确认继续解压，任务已重新提交';
  if (j.confirmResolved === 'cancelled') return '已取消解压';
  if (j.needConfirm && !j.ok) return j.error || '体积超限，等待确认';
  if (j.done && !j.ok) return '失败: ' + (j.error || '未知错误');
  if (r.dest) {
    const enc = r.filenameEncoding ? `，文件名按 ${r.filenameEncoding.toUpperCase()} 还原` : '';
    const main = `已解压 ${r.files != null ? r.files + ' 个文件' : '内容'}到 ${r.dest}${enc}`;
    // note 为补充说明，跟在主句后。
    return r.note ? `${main}；${r.note}` : main;
  }
  if (r.output) {
    const parts = [`已生成 ${r.output}`];
    if (r.volumes) parts.push(`共 ${r.volumes} 个分卷`);
    // 同名被改名时带此说明。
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
  if (!j.done) s += ' · 正在处理，可随时停止';
  return s;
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
    if (expanded) { const pre = row.querySelector('.task-console'); if (pre) pre.scrollTop = pre.scrollHeight; }
  };
  actions.appendChild(logToggle);
  // 复制时才取完整日志（轮询只回末尾）。
  const copy = document.createElement('button');
  copy.className = 'ghost'; copy.type = 'button';
  copy.textContent = '复制输出';
  copy.onclick = async () => {
    let text = '';
    try {
      const r = await api('/api/job/log?id=' + encodeURIComponent(j.id));
      if (r && Array.isArray(r.log) && r.log.length) text = r.log.join('\n');
    } catch (e) { /* 取不到完整日志时退回当前行已渲染的内容 */ }
    if (!text) {
      const pre = row.querySelector('.task-console');
      text = (pre ? pre.textContent : '') || j.error || '';
    }
    if (text === '暂无输出') text = '';
    if (!text) { toast('暂无可复制的输出'); return; }
    copyText(text).then(() => toast('输出已复制')).catch(() => toast('复制失败，请长按输出内容手动复制'));
  };
  actions.appendChild(copy);
  if (j.done && j.needPassword && !j.ok && jobParams.has(j.id)) {
    const retry = document.createElement('button');
    retry.className = 'ghost task-retry'; retry.type = 'button';
    retry.textContent = '重新输入密码';
    retry.onclick = () => retryPasswordJob(j.id);
    actions.appendChild(retry);
  }
  if (j.done && j.needConfirm && !j.ok) {
    const confirm = document.createElement('button');
    confirm.className = 'ghost task-confirm'; confirm.type = 'button';
    confirm.textContent = '查看并确认';
    confirm.onclick = () => retrySizeConfirm(j.id, j.error);
    actions.appendChild(confirm);
  }
  if (!j.done) {
    const stop = document.createElement('button');
    stop.className = 'ghost danger task-stop'; stop.type = 'button';
    stop.textContent = '停止任务';
    stop.onclick = async () => {
      try { await api('/api/cancel', 'POST', { id: j.id }); toast('已请求停止'); refreshTasks(); }
      catch (e) { toast('停止失败: ' + e.message); }
    };
    actions.appendChild(stop);
  }

  const console_ = document.createElement('pre');
  console_.className = 'task-console';
  console_.textContent = jobLogText(j);

  row.append(head, bar, meta, detail, actions, console_);
  return row;
}

// 复用行时只更新会变化的部分，保留展开态、滚动位与按钮焦点。
function updateTaskRow(row, j) {
  const st = jobStatus(j);
  row.className = 'task-row ' + st.cls + (row.classList.contains('expanded') ? ' expanded' : '');
  const status = row.querySelector('.task-status');
  if (status && (status.className !== 'task-status ' + st.cls || status.textContent !== st.text)) {
    status.className = 'task-status ' + st.cls; status.textContent = st.text;
  }
  const fill = row.querySelector('.task-fill');
  if (fill) {
    fill.className = 'task-fill' + (j.cancelled ? ' cancelled' : '');
    fill.style.width = (j.progress || 0) + '%';
  }
  const meta = row.querySelector('.task-meta');
  if (meta) {
    const t = taskMetaText(j);
    if (meta.textContent !== t) meta.textContent = t;
  }
  const detail = row.querySelector('.task-detail');
  if (detail) { const t = describe(j); if (detail.textContent !== t) detail.textContent = t; }
  const actions = row.querySelector('.task-actions');
  if (actions) {
    const wantRetry = !!(j.done && j.needPassword && !j.ok && jobParams.has(j.id));
    const hasRetry = !!actions.querySelector('.task-retry');
    const wantConfirm = !!(j.done && j.needConfirm && !j.ok);
    const hasConfirm = !!actions.querySelector('.task-confirm');
    if (wantRetry !== hasRetry || wantConfirm !== hasConfirm) {
      const fresh = taskRow(j, row.classList.contains('expanded')).querySelector('.task-actions');
      actions.replaceChildren(...fresh.children);
    }
    const stop = actions.querySelector('.task-stop');
    if (stop && j.done) stop.remove();
    if (!stop && !j.done) {
      const fresh = taskRow(j, false).querySelector('.task-stop');
      if (fresh) actions.appendChild(fresh);
    }
  }
  const pre = row.querySelector('.task-console');
  if (pre) {
    const text = jobLogText(j);
    if (pre.textContent !== text) {
      const follow = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 24;
      pre.textContent = text;
      if (follow) pre.scrollTop = pre.scrollHeight;
    }
  }
}

async function refreshTasks() {
  if (jobsInFlight) return null;   // 上一请求未回，跳过本次避免乱序与重复处理。
  jobsInFlight = true;
  try {
    // 请求发出后才提交的新任务可能不在本次响应中，必须保留其密码重试参数。
    const tracked = [...jobParams.keys()];
    const r = await api('/api/jobs', 'GET', null, 20000);
    const jobs = r.jobs || [];
    const running = jobs.filter(j => !j.done && !j.queued).length;
    const badge = $('task-badge');
    badge.hidden = running === 0;
    badge.textContent = running;
    $('tasks-empty').hidden = jobs.length > 0;
    const qi = $('queue-info');
    if (qi) {
      // heavy 上限用户设，light 由后端按核数定。
      const parts = [];
      if (r.max) parts.push('任务 ' + r.max);
      if (r.lightMax) parts.push('单任务线程 ' + r.lightMax);
      qi.textContent = parts.length
        ? `· ${parts.join('/')}${r.queued ? ' · 排队 ' + r.queued : ''}`
        : '';
    }
    // 「运行 x」并入并行任务数那一行的提示，标题旁只留上限与排队数。
    const ph = $('parallel-hint');
    if (ph) {
      const activeCount = (r.running || 0) + (r.lightRunning || 0);
      ph.textContent = '超限排队，自动并行' + (activeCount ? ' · 当前运行 ' + activeCount : '');
    }
    const pl = $('parallel-limit');
    if (pl && r.max && Number(pl.value) !== r.max) {
      // 只在下拉存在该选项时赋值，否则会变成空串并被后端当成 0。
      if ([...pl.options].some(o => Number(o.value) === r.max)) pl.value = String(r.max);
    }
    const list = $('task-list');
    // 后端只留 JOB_MAX 个任务，同步清理参数。
    const liveIds = new Set(jobs.map(j => j.id));
    for (const key of tracked) if (!liveIds.has(key)) jobParams.delete(key);

    // 按 id 复用任务行，避免每秒重建导致点击落空与掉帧。
    const existing = new Map([...list.children].map(r => [r.dataset.id, r]));
    const keep = new Set();
    for (const j of jobs) {
      keep.add(j.id);
      const row = existing.get(j.id);
      if (row) updateTaskRow(row, j);
      else list.appendChild(taskRow(j, false));
    }
    for (const [id, row] of existing) if (!keep.has(id)) row.remove();

    for (const j of jobs) {
      if (!j.done) handleActiveJobPrompt(j);
      if (j.done && !seenJobs.has(j.id)) {
        // 首次同步只登记不提示：jobParams 仅在内存，重开后为空；本会话仍在
        // jobParams 里的任务不可能是历史，避免秒级任务首刷前完成被误吞提示。
        if (firstTaskSync && !jobParams.has(j.id)) { rememberJob(j.id); continue; }
        if (j.needPassword && !j.ok && jobParams.has(j.id)) {
          const params = jobParams.get(j.id);
          const payload = params.payload;
          // 进入分支即登记，避免弹框打开时每秒轮询重复排队。
          rememberJob(j.id);
          // 缓存密码已失效，先清掉再弹框。
          clearSessionPassword();
          askPassword(j.error, (pwd, encoding) => {
            // 批量任务的重试只重提失败的那一个包，不能把整批 paths 再提交一次。
            const { endpoint, payload: retryPayload, title } = retryTarget(params);
            const taskPath = (retryPayload && retryPayload.path) || $('open-path').value.trim();
            setSessionPassword(pwd, encoding, taskPath);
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
    firstTaskSync = false;   // 之后完成的任务才需要提示
    return jobs;
  } catch (e) {
    setStatus(false, '任务监测连接失败: ' + e.message, 'jobs');
    return null;   // 未知状态，调用方据此不要停表。
  } finally {
    jobsInFlight = false;
  }
}

// 批量解压的每个子任务都带完整 paths，重试时必须拆成单包任务，
// 否则一次密码错误会重新提交整批（未出错的包也被迫重跑）。
function retryTarget(params) {
  const payload = params.payload || {};
  if (params.endpoint === '/api/batch-extract' && Array.isArray(payload.paths)) {
    // 优先用提交时记录的确切路径（retryPath）：同批次里可能有同名文件（不同目录），
    // 按 basename 反查会选错包。老任务没有 retryPath 时才退回标题反查 / 首个包。
    let path = params.retryPath;
    if (!path) {
      const wanted = String(params.title || '').replace(/^解压\s*/, '').trim();
      path = payload.paths.find(p => String(p).split('/').pop() === wanted);
    }
    if (!path) path = payload.paths[0];
    const single = Object.assign({}, payload, { path, paths: undefined, autoRename: true });
    delete single.paths;
    return { endpoint: '/api/extract', payload: single, title: '解压 ' + String(path).split('/').pop() };
  }
  return { endpoint: params.endpoint, payload, title: params.title };
}

function retryPasswordJob(id) {
  const params = jobParams.get(id);
  if (!params) { toast('无法重试：该任务的参数已不在当前会话中'); return; }
  askPassword('重新输入该任务的密码', (pwd, encoding) => {
    const { endpoint, payload: retryPayload, title } = retryTarget(params);
    const taskPath = (retryPayload && retryPayload.path) || $('open-path').value.trim();
    setSessionPassword(pwd, encoding, taskPath);
    startJob(endpoint, withPassword(retryPayload, pwd, encoding), title);
  }, passwordModeForEndpoint(params.endpoint), null);
}

// 体积超限任务的处置：服务端按任务 id 保存参数并重新提交，前端重开后仍可处理，不依赖 jobParams。
// mode: 'ask'=弹确认框（按钮触发）、'continue'=直接继续（自动弹框的确认回调）、'cancel'=直接取消。
async function resolveSizeConfirm(id, action) {
  rememberJob(id);   // 立即登记，避免轮询在请求返回前重复弹窗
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
  // "查看并确认"按钮：再次弹框，用户选择继续或取消。
  showConfirm(message || '该任务解压体积超过上限，是否继续解压？',
    () => resolveSizeConfirm(id, 'continued'),
    () => resolveSizeConfirm(id, 'cancelled'));
}

function anyActiveJobs(jobs) {
  if (!jobs) return true;   // 状态未知（请求失败/被跳过）时不要停表。
  return jobs.some(j => !j.done);
}
function stopMonitor() {
  monitorRunning = false;
  clearTimeout(monitorTimer); monitorTimer = null;
}
function scheduleMonitor(delay) {
  clearTimeout(monitorTimer);
  monitorTimer = setTimeout(monitorTick, delay);
}
// 有任务时 1 秒一刷；全空闲或后台时逐级退避到 5 秒，别一直空转。
async function monitorTick() {
  monitorTimer = null;
  if (!monitorRunning) return;
  if (document.hidden) { scheduleMonitor(Math.max(monitorDelay, 3000)); return; }
  let idle = false;
  try {
    const jobs = await refreshTasks();
    idle = !anyActiveJobs(jobs);
    if (idle && activeTab !== 'tasks') { stopMonitor(); return; }
  } catch (e) {
    idle = true;
    setStatus(false, '任务监测连接失败: ' + e.message, 'jobs');
  }
  monitorDelay = idle ? Math.min(monitorDelay * 2, 5000) : POLL_ACTIVE_MS;
  scheduleMonitor(monitorDelay);
}
function startMonitor() {
  if (monitorRunning) {
    // 已有表在跑：新任务要尽快反映，把退避中的定时器拨回活跃间隔。
    monitorDelay = POLL_ACTIVE_MS;
    if (monitorTimer != null) scheduleMonitor(POLL_ACTIVE_MS);
    return;
  }
  monitorRunning = true;
  monitorDelay = POLL_ACTIVE_MS;
  startStatus();
  refreshTasks();
  scheduleMonitor(monitorDelay);
}

async function startJob(endpoint, payload, title) {
  try {
    const r = await api(endpoint, 'POST', Object.assign({}, payload, { title }));
    if (r.id) jobParams.set(r.id, { endpoint, payload, title });
    // 批量提交返回 ids[]：逐个登记，失败重试时才能按 id 找回参数。
    if (Array.isArray(r.ids)) for (const id of r.ids) jobParams.set(id, { endpoint, payload, title });
    startMonitor();  // 内部首次 refreshTasks，勿再重复轮询。
    return r.id || (Array.isArray(r.ids) && r.ids[0]) || null;
  } catch (e) {
    if (e.needPassword) {
      clearSessionPassword();   // 缓存密码已失效，先清掉再弹框。
      askPassword(e.message, (pwd, encoding) => {
        // 启动失败要密码的任务绑定其包路径。
        setSessionPassword(pwd, encoding, (payload && payload.path) || '');
        startJob(endpoint, withPassword(payload, pwd, encoding), title);
      }, passwordModeForEndpoint(endpoint));
      return null;
    }
    toast('启动失败: ' + e.message);
    return null;
  }
}

// 事件绑定
// webview 可能恢复上次勾选状态，而恢复不触发 change。
// 启动时四个冲突选项统一复位为未勾选，让用户明确选择覆盖或改名。
for (const id of ['overwrite', 'auto-rename', 'ar-overwrite', 'ar-auto-rename']) $(id).checked = false;
// 覆盖与自动重命名互斥。
$('overwrite').addEventListener('change', (e) => {
  if (e.target.checked) $('auto-rename').checked = false;
});
$('auto-rename').addEventListener('change', (e) => {
  if (e.target.checked) $('overwrite').checked = false;
});
// 压缩页同理：覆盖或改名二选一。
$('ar-overwrite').addEventListener('change', (e) => {
  if (e.target.checked) $('ar-auto-rename').checked = false;
});
$('ar-auto-rename').addEventListener('change', (e) => {
  if (e.target.checked) $('ar-overwrite').checked = false;
});

$('btn-list').onclick = () => onExtractPrimary();
$('codepage').onchange = () => {
  const paths = extractSelection();
  // 批量多选时改编码不能走单路径 /api/list；清空列表让用户重新批量解压即可。
  if (paths.length >= 2) {
    if (listing) { listing = null; renderListing(); }
    if ($('list-card')) $('list-card').hidden = true;
    return;
  }
  if ($('open-path').value.trim()) doList();
};

// —— 职责：解压/压缩表单、格式选项与卷预设 ——
let extracting = false;
let archiving = false;
async function startExtractNow(automatic = false) {
  if (extracting) return;
  const path = $('open-path').value.trim();
  if (!path) { toast('请先打开一个压缩包'); return; }
  extracting = true; $('btn-extract').disabled = true;
  try {
    // 解压前探测格式，非压缩包即中止。
    try {
      const probe = await api('/api/probe', 'POST', { path });
      // 后缀兜底仅表示尝试；读不出时解压会明确失败。
      if (probe && probe.notice) toast(probe.notice);
      if (automatic && (probe.fromSuffix || path !== $('open-path').value.trim()
          || listing?.path !== path || listing.fromSuffix || !cfg?.settings?.autoStartFromOpen)) return;
    } catch (e) {
      showAlert('无法解压', e.message + '。已中止操作。');
      return;
    }
    // 只复用当前包的密码；成员必须属于当前路径，否则全量解压。
    const cached = cachedPasswordFor(path);
    const members = (listing && listing.path === path && listing.selected && listing.selected.length)
      ? listing.selected : null;
    const payload = {
      path, dest: $('extract-dest').value.trim() || null,
      codepage: $('codepage').value, overwrite: $('overwrite').checked,
      autoRename: $('auto-rename').checked,
      threads: Number($('ex-threads').value), members,
      password: cached.password,
      passwordEncoding: cached.passwordEncoding
    };
    // 等任务真正启动再复位，避免探测间隙重复点击发起第二个任务。
    await startJob('/api/extract', payload, '解压 ' + path.split('/').pop());
  } finally {
    extracting = false;
    $('btn-extract').disabled = !listing || !listing.entries || !listing.entries.length;
    syncExtractMode();
  }
}
$('btn-extract').onclick = () => startExtractNow();

// —— 解压选择区：单选走原「打开-列包-解压」流程，多选走批量解压 ——
// open-path 输入框是唯一数据源，多个路径用逗号分隔；入口按钮按数量分流。
function extractSelection() {
  return [...new Set($('open-path').value.split(',').map(s => s.trim()).filter(Boolean))];
}
// 已选文件以 chip 展示，与压缩来源一致；点 × 移除并回填输入框。
function renderExtractChips() {
  renderChips('extract-chips', extractSelection(), true, removeExtractAt);
  loadExtractStats();   // 异步补拉大小，回来只重绘 chip（见 09-sources.js）。
  syncExtractMode();
}
// 单选/多选决定入口按钮语义：单选=打开列包，多选=批量解压。
function syncExtractMode() {
  const n = extractSelection().length;
  const btn = $('btn-list');
  if (!btn) return;
  if (n >= 2) {
    btn.textContent = '批量解压';
    btn.disabled = extracting || batchExtracting;
    if ($('list-card')) $('list-card').hidden = true;
    if ($('path-hint')) $('path-hint').textContent = '已选 ' + n + ' 个压缩包，一次批量解压';
  } else {
    btn.textContent = '打开';
    btn.disabled = n === 0 || extracting || batchExtracting;
    if ($('path-hint')) {
      $('path-hint').textContent = $('path-hint').dataset.source === 'file-manager'
        ? '已从文件管理器打开'
        : '从文件管理器打开会自动填入；可多选一次批量解压';
    }
  }
}
function onExtractPrimary() {
  const paths = extractSelection();
  if (!paths.length) { toast('请先选择要解压的压缩包'); return; }
  if (paths.length >= 2) return onBatchExtract();
  doList();
}

// —— 批量解压：复用解压页的密码机制，不新增页面 ——
// 分卷包（name.001 / name.part1.rar 等）只允许单选头文件，多选一律拦截。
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
  // 分卷包拦截：批量里只要出现分卷一律拒绝；单选头文件走普通解压流程。
  const splits = paths.filter(looksLikeSplitVolume);
  if (splits.length) {
    showAlert('无法批量解压', '检测到分卷包（' + splitNameHint(paths) + '）。分卷包不支持多选，请只选择单个 .001 头文件单独解压。');
    return;
  }
  batchExtracting = true; syncExtractMode();
  try {
    const prePayload = {
      paths,
      dest: $('extract-dest').value.trim() || null,
      codepage: $('codepage').value,
      password: sessionPassword || '',
      passwordEncoding: sessionPasswordEncoding || ''
    };
    let pre = null;
    try {
      pre = await api('/api/batch-precheck', 'POST', prePayload);
    } catch (e) {
      // 兼容后端把 needPassword 放在 ok:false 响应里的写法。
      if (e.needPassword) pre = { needPassword: true, wrongPassword: [] };
      else { showAlert('批量解压预检失败', e.message); return; }
    }
    // 后端识别出的分卷同样按「只允单个头文件」处理。
    const backendSplits = (pre && pre.splitVolumes) || [];
    if (paths.length > 1 && backendSplits.length) {
      showAlert('无法批量解压', '预检发现分卷包（' + backendSplits.length + ' 个）。分卷包不支持多选，请只选择单个 .001 头文件单独解压。');
      return;
    }
    const wrongList = (pre && pre.wrongPassword) || [];
    const needPwd = !!(pre && pre.needPassword) || wrongList.length > 0;
    let password = sessionPassword || '';
    let encoding = sessionPasswordEncoding || '';
    if (needPwd) {
      const wrongNames = wrongList.map(x => String((x && x.path) || x).split('/').pop()).filter(Boolean).slice(0, 5).join('、');
      const desc = wrongList.length
        ? '有 ' + wrongList.length + ' 个压缩包密码错误' + (wrongNames ? '（' + wrongNames + '）' : '') + '，请重新输入解压密码；将用于本批次全部压缩包。'
        : '有压缩包需要解压密码，请输入一次；将用于本批次全部压缩包。';
      // 只弹一次 askPassword，输一次带全部。
      const ok = await new Promise(resolve => {
        askPassword(desc, (pwd, enc) => { password = pwd || ''; encoding = enc || ''; resolve(true); },
          'extract', () => resolve(false));
      });
      if (!ok) { toast('已取消批量解压'); return; }
      // 密码绑定到本批首个包，避免空路径让缓存密码串到无关的其它包。
      // 批次内其余包由 batchPayload 显式携带密码，不依赖会话缓存。
      setSessionPassword(password, encoding, paths[0]);
    }
    // 批量固定 autoRename:true（同批次同名自动改名），覆盖关闭以免与改名冲突。
    const batchPayload = {
      paths,
      dest: $('extract-dest').value.trim() || null,
      codepage: $('codepage').value,
      password, passwordEncoding: encoding,
      overwrite: false, autoRename: true,
      threads: Number($('ex-threads').value)
    };
    let res;
    try {
      res = await api('/api/batch-extract', 'POST', batchPayload);
    } catch (e) {
      showAlert('批量解压提交失败', e.message);
      return;
    }
    // 返回 ids 数组：按提交顺序与 paths 一一对应，逐个写入各自的标题，
    // 队列里每个 extract 任务就显示对应压缩包文件名（与单个解压一致）。
    const ids = (res && res.ids) || [];
    ids.forEach((id, i) => {
      const name = (paths[i] || '').split('/').pop() || '';
      jobParams.set(id, {
        endpoint: '/api/batch-extract', payload: batchPayload,
        title: '解压 ' + name,
        // 记录本子任务对应的确切路径：同批次里可能有同名文件（不同目录），
        // 重试时按此精确取回，避免用 basename 反查选错包（见 retryTarget）。
        retryPath: paths[i]
      });
    });
    startMonitor(); // 内部首次 refreshTasks，勿再重复轮询。
    const count = (res && res.count) || ids.length;
    toast('任务已提交 ' + count + ' 个；同批次同名文件将自动重命名');
  } finally {
    batchExtracting = false;
    syncExtractMode();
  }
}
function addSourcesFromInput() {
  const vals = $('src-path').value.split(',').map(s => s.trim()).filter(Boolean);
  if (!vals.length) return;
  sources = [...new Set([...sources, ...vals])];
  $('src-path').value = ''; refreshSources();
}
$('btn-add-src').onclick = addSourcesFromInput;
$('src-path').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); addSourcesFromInput(); }
});
$('src-path').addEventListener('input', syncArchiveButton);
$('archive-fmt').onchange = () => { syncArchiveFormatOptions(); syncArchiveButton(); };
$('archive-codepage').onchange = () => syncArchiveFormatOptions();
$('volume').onchange = () => {
  applyVolumePreset();
  // 加密 ZIP 不落分卷：直接拒绝这次选择，避免静默丢弃密码或分卷。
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
// 自定义数值/单位变化时只需刷新按钮状态，下拉仍是唯一入口。
$('volume-size').addEventListener('input', syncArchiveButton);
$('volume-unit').onchange = syncArchiveButton;
let archivePwd = '';
let archivePwdEnc = '';
// 以 /api/config 的 archiveCapabilities 为准，未就绪时同规则兜底：
// 仅 7z/zip 可加密，仅 zip 可自定义编码。
const ZIP_LIKE = ['zip','jar','whl','apk','epub','docx','xlsx','pptx','odt','ods','odp'];
// 单流单文件格式：只能压一个文件，界面与后端都按此提前拦截。
const SINGLE_STREAM_FORMATS = ['xz', 'bz2', 'gz'];
const VOLUME_OK_FORMATS = ['7z','zip','tar.gz','tgz','tar.bz2','tbz2','tar.xz','txz','jar','whl','apk','epub','docx','xlsx','pptx','odt','ods','odp'];
function formatCapabilities(fmt) {
  if (cfg && cfg.archiveCapabilities && cfg.archiveCapabilities[fmt]) return cfg.archiveCapabilities[fmt];
  return {
    volume: VOLUME_OK_FORMATS.includes(fmt),
    archiveCodepage: ZIP_LIKE.includes(fmt),
    // 7-Zip 对 tar/gz/xz 的 -p 静默忽略，仅 7z/zip 真加密。
    password: fmt === '7z' || fmt === 'zip',
    passwordEncoding: fmt === 'zip'
  };
}
// 分卷大小以下拉为准：预设值即 7-Zip 的 -v 参数（如 10m/1g）；"自定义…"时才用数值+单位。
function selectedVolumeValue() {
  const v = $('volume').value;
  if (v === 'custom') {
    const n = ($('volume-size').value || '').trim();
    if (!n || !(Number(n) > 0)) return '';
    return n + $('volume-unit').value;
  }
  return v === '0' ? '' : v;
}
function volumeSelected() { return !!selectedVolumeValue(); }
// 自定义输入行只在选择“自定义…”时显示；其余情况隐藏并保留上次填的数值。
function applyVolumePreset() {
  const custom = $('volume').value === 'custom';
  $('volume-custom').hidden = !custom;
  if (custom) $('volume-size').focus();
}
// 组合约束与 do_archive 的分支一一对应：传统编码 ZIP 不支持加密与分卷，加密 ZIP 不支持分卷。
function archiveCaps() {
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
function syncArchiveFormatOptions(opts) {
  // renderSources 每次点选来源都会调用；自动重置已通过控件置灰表达，不再重复弹 toast。
  const quiet = !!(opts && opts.quiet);
  const fmt = $('archive-fmt') ? $('archive-fmt').value : '7z';
  const fmtCaps = formatCapabilities(fmt);
  const volume = $('volume'), cp = $('archive-codepage'), pwdBtn = $('btn-archive-pwd');
  const pwdHint = $('archive-pwd-hint');
  const notes = [];
  // 先清掉新状态下不成立的取值，否则置灰的控件仍会按旧值提交。
  if (!fmtCaps.archiveCodepage && cp.value) { cp.value = ''; notes.push('文件名编码已重置为自动'); }
  const legacyCp = !!fmtCaps.archiveCodepage && !!cp.value;
  const zip = fmtCaps.passwordEncoding;
  // 格式本身不支持分卷时清空输入，别把旧值留给下次切换。
  const clearVolume = () => { volume.value = '0'; $('volume-size').value = ''; applyVolumePreset(); };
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
  const caps = archiveCaps();
  const volTitle = !fmtCaps.volume
    ? (fmt === 'tar' ? 'tar 格式本身无法分卷' : '该格式不支持分卷，请改用 7z 或 zip')
    : legacyCp ? '非 UTF-8 文件名的 ZIP 不支持分卷'
    : (zip && archivePwd) ? '加密 ZIP 不支持分卷，如需分卷请先清除密码或改用 7z' : '';
  setMuted(volume, !caps.volume, volTitle);
  // 分卷数值/单位输入跟随分卷控件的可用状态。
  $('volume-size').disabled = !caps.volume;
  $('volume-unit').disabled = !caps.volume;
  setMuted(cp, !caps.archiveCodepage, caps.archiveCodepage ? '' : '非 UTF-8 文件名编码仅支持 ZIP');
  const pwdTitle = !fmtCaps.password
    ? '当前格式不支持加密，请改用 7z 或 zip'
    : legacyCp ? '非 UTF-8 文件名的 ZIP 由内置写入器生成，不支持加密'
    : '设置压缩密码或选择密码库中的密码';
  // 按钮自身置灰（其余控件置灰在父级，语义不同，不套 setMuted）。
  pwdBtn.disabled = !caps.password;
  pwdBtn.classList.toggle('is-muted', !caps.password);
  pwdBtn.title = pwdTitle;
  // 密码编码仅 zip 有效，其余锁为自动。
  const pwdEnc = $('pwd-encoding');
  if (pwdEnc) {
    if (!caps.passwordEncoding) pwdEnc.value = '';
    setMuted(pwdEnc, !caps.passwordEncoding,
      caps.passwordEncoding ? '' : '非 ZIP 格式的密码固定按 UTF-8 处理，无需选择编码');
  }
  const pwdEncHint = $('pwd-encoding-hint');
  if (pwdEncHint) {
    pwdEncHint.textContent = caps.passwordEncoding
      ? '自研 AES 写入器，密码必须使用创建压缩包时使用的编码。'
      : (caps.password ? '非 ZIP 格式的密码固定按 UTF-8 处理，无需选择编码。'
                       : '当前格式不支持加密，请改用 7z 或 zip。');
    pwdEncHint.hidden = caps.passwordEncoding;
  }
  if (pwdHint) pwdHint.classList.toggle('is-muted', !caps.password);
  const tip = $('file-fmt-tip');
  if (tip) { tip.textContent = volTitle; tip.hidden = caps.volume; }
  const wrap = $('src-chips');
  if (wrap) for (const chip of wrap.querySelectorAll('.chip')) {
    chip.classList.toggle('cant-volume', !caps.volume);
    chip.title = caps.volume ? (chip.dataset.path || '') : volTitle;
  }
  if (notes.length && !quiet) toast(notes.join('；'));
  return caps;
}
function syncArchivePwdButton() {
  const btn = $('btn-archive-pwd');
  btn.textContent = archivePwd ? '已设置（点此修改）' : '设置密码…';
  btn.classList.toggle('is-set', !!archivePwd);
}
$('btn-archive-pwd').onclick = () => {
  // 压缩密码复用同一密码弹窗。
  askPassword('设置压缩密码；留空则不加密。', (pwd, encoding) => {
    archivePwd = pwd || '';
    // 非 zip 固定按 UTF-8，不保留误选编码。
    archivePwdEnc = archiveCaps().passwordEncoding ? (encoding || '') : '';
    syncArchivePwdButton();
    // 设了密码可能让分卷失效，立刻回算一次。
    syncArchiveFormatOptions();
  }, 'archive');
};
$('btn-archive').onclick = async () => {
  // 与解压按钮同理：慢网下双击会起两个任务写同一输出文件。
  if (archiving) return;
  const out = $('archive-out').value.trim();
  const typed = $('src-path').value.split(',').map(s => s.trim()).filter(Boolean);
  const allSources = [...new Set([...sources, ...typed])];
  if (!allSources.length) { toast('请先添加要压缩的文件或文件夹'); return; }
  // xz/bz2/gz 是单流单文件格式：7-Zip 遇到目录或多个源会直接报退出码 2，
  // 提前拦住并给出可操作的建议，别让用户对着看不懂的输出猜原因。
  const curFmt = $('archive-fmt').value;
  if (SINGLE_STREAM_FORMATS.includes(curFmt)) {
    const anyDir = allSources.some(s => sourceStats[s] && sourceStats[s].dir);
    if (allSources.length > 1 || anyDir) {
      toast(curFmt + ' 只能压缩单个文件，目录或多个文件请改用 tar.' + curFmt);
      return;
    }
  }
  sources = allSources; $('src-path').value = ''; refreshSources();
  // 置灰的项不再提交，避免后端按无效组合报错。
  const caps = archiveCaps();
  const volume = caps.volume ? selectedVolumeValue() : '';
  // 仅“自定义…”需要校验数值；预设值来自下拉，无需校验。
  const volRaw = ($('volume').value === 'custom') ? ($('volume-size').value || '').trim() : '';
  if (caps.volume && $('volume').value === 'custom' && !(Number(volRaw) > 0)) {
    toast('请填写有效的分卷大小（正整数，单位 KB/MB/GB）'); return;
  }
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
    archiving = false; $('btn-archive').disabled = false;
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
// fnOS 文件选择器

// —— 职责：fnOS 文件选择器与内置浏览器 ——
async function pickInto(target, directory, multiple) {
  let picked;
  try {
    // 压缩源可多选，其余场景单选。
    picked = await app.pickFile({ multiple: !!multiple, directory: !!directory });
  } catch (e) {
    // 选择器没打开（非取消）：退回内置浏览器。
    toast('打开选择器失败，请手动输入路径');
    return null;
  }
  if (picked && picked.length) {
    if (target === $('open-path')) {
      // 重新选择不清除已选压缩包：在原有基础上追加去重。
      const existing = target.value.split(',').map(s => s.trim()).filter(Boolean);
      target.value = [...new Set([...existing, ...picked])].join(', ');
      // 换包则清掉旧密码；旧包仍在列表里则保留密码供复用。
      if (sessionPassword && sessionPasswordPath
          && !target.value.split(',').map(s => s.trim()).includes(sessionPasswordPath)) {
        clearSessionPassword();
      }
      invalidateListing();
    } else {
      target.value = [...new Set(picked)].join(', ');
    }
    // 选源后同样刷新来源与大小统计。
    if (target.id === 'src-path') {
      sources = [...new Set([...sources, ...picked])];
      target.value = '';
      refreshSources();
    }
  }
  // 用户手动关闭：返回 undefined，不再补弹。
  return picked && picked[0];
}
// 应用内路径浏览器：内置后备方案，支持文件和目录；原生选择器优先
let browseTarget = null;
let browsePath = '';
let browseMulti = false;
let browseSelection = new Set();
function refreshBrowseRows() {
  // 只更新勾选态，避免丢滚动位。
  for (const b of document.querySelectorAll('#browse-list .browse-item')) {
    const path = b.dataset.browsePath;
    if (!path) continue;
    const on = browseSelection.has(path);
    if (on === b.classList.contains('selected')) continue;
    b.classList.toggle('selected', on);
    const mark = b.querySelector('.browse-check');
    if (mark) mark.textContent = on ? '☑' : '☐';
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
    // 快捷位置只切目录，不清勾选。
    b.onclick = () => renderBrowser(root.path);
    list.appendChild(b);
  }
}
async function openBrowser(target, startPath, multi) {
  browseTarget = target;
  browseMulti = !!multi;
  browseSelection = new Set(
    browseMulti ? target.value.split(',').map(s => s.trim()).filter(Boolean) : []
  );
  $('browse-hint').hidden = !browseMulti;
  $('browse-current-folder').hidden = !browseMulti;
  $('browse-ok').textContent = browseMulti ? '确定' : '选择此路径';
  // 起点取首段路径的父目录，别整串按 / 切。
  const first = target.value.split(',')[0].trim();
  browsePath = (startPath || first.split('/').slice(0, -1).join('/') || (cfg && cfg.home) || '');
  renderBrowseRoots();
  openModal('browse-modal', '#browse-path');
  await renderBrowser(browsePath);
}
async function renderBrowser(path) {
  const seq = ++browseSeq;
  $('browse-list').textContent = '加载中…';
  try {
    const r = await api('/api/browse', 'POST', { path: path || '' });
    if (seq !== browseSeq) return;  // 丢弃乱序回包，只渲染最后一次点击的目录。
    browsePath = r.path;
    $('browse-path').value = r.path;
    $('btn-browse-current-folder').textContent =
      '选择当前文件夹：' + (r.path.split('/').pop() || r.path);
    $('browse-crumb').textContent = r.path;
    const list = $('browse-list'); list.innerHTML = '';
    if (r.path !== '/') {
      const up = document.createElement('button');
      up.className = 'browse-item browse-up'; up.type = 'button';
      up.textContent = '↑ 上级目录';
      up.onclick = () => renderBrowser(r.path.split('/').slice(0, -1).join('/') || '/');
      list.appendChild(up);
    }
    if (!r.entries.length) {
      const empty = document.createElement('p'); empty.className = 'muted empty';
      empty.textContent = '此目录下没有可访问的文件或文件夹'; list.appendChild(empty);
    }
    for (const e of r.entries) {
      const b = document.createElement('button');
      b.className = 'browse-item'; b.type = 'button';
      b.dataset.browsePath = e.path;
      b.dataset.browseName = e.name;
      if (e.dir) {
        // 多选时文件夹可进入也可整体勾选。
        const chosen = browseMulti && browseSelection.has(e.path);
        b.classList.add('browse-folder');
        if (chosen) b.classList.add('selected');
        b.innerHTML = '';
        if (browseMulti) {
          // 方框负责勾选，点名称才进入。
          const mark = document.createElement('span');
          mark.className = 'browse-check';
          mark.textContent = chosen ? '☑' : '☐';
          mark.onclick = (ev) => {
            ev.stopPropagation();
            if (browseSelection.has(e.path)) browseSelection.delete(e.path);
            else browseSelection.add(e.path);
            // 勾选不即时写回，确定时统一提交。
            refreshBrowseRows();
          };
          b.appendChild(mark);
          b.appendChild(document.createTextNode(' 📁 ' + e.name));
        } else {
          b.textContent = '📁 ' + e.name;
        }
        b.onclick = () => renderBrowser(e.path);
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
            // 单选点文件：写回目标输入框并同步路径栏，避免确定时被路径栏里的当前目录覆盖。
            browseSelection.clear(); browseSelection.add(e.path);
            if (browseTarget) browseTarget.value = e.path;
            $('browse-path').value = e.path;
            refreshBrowseRows();
          }
        };
      }
      list.appendChild(b);
    }
  } catch (err) {
    if (seq !== browseSeq) return;
    $('browse-list').innerHTML = '';
    const p = document.createElement('p'); p.className = 'empty'; p.textContent = err.message;
    $('browse-list').appendChild(p);
  }
}
$('btn-browse-current-folder').onclick = () => {
  // 一键把当前目录加入/移出选择。
  if (!browseTarget || !browseMulti || !browsePath) return;
  if (browseSelection.has(browsePath)) browseSelection.delete(browsePath);
  else browseSelection.add(browsePath);
  refreshBrowseRows();
};
function closeBrowseModal() {
  closeModal('browse-modal'); browseTarget = null; browseSelection.clear();
}
$('browse-cancel').onclick = closeBrowseModal;
$('browse-ok').onclick = () => {
  const typed = $('browse-path').value.trim();
  if (browseMulti) {
    // 默认显示当前目录，改动过才带手输路径。
    if (typed && typed !== browsePath) {
      for (const p of typed.split(',').map(s => s.trim()).filter(Boolean)) {
        browseSelection.add(p);
      }
    }
    if (browseTarget) browseTarget.value = [...browseSelection].join(', ');
  } else if (browseTarget) {
    // 单选：选中项优先于路径栏（点文件/目录后确定应取所选项），路径栏仅作手输兜底。
    const chosen = browseSelection.size === 1 ? [...browseSelection][0] : null;
    browseTarget.value = chosen || typed || browsePath;
  }
  // 单选/多选写回后都要刷新已选文件展示；不要只对单选生效。
  if (browseTarget === $('open-path')) invalidateListing();
  if (browseTarget === $('src-path')) refreshSources();
  closeBrowseModal();
};
// 优先原生选择器，打不开才回退内置浏览器。
for (const [btnId, target, isDir, multi] of [
  ['btn-pick', $('open-path'), false, true],
  ['btn-pick-src', $('src-path'), false, true],
  ['btn-pick-dest', $('extract-dest'), true, false],
  ['btn-pick-out', $('archive-out'), true, false],
]) {
  const btn = $(btnId);
  if (!btn) continue;
  if (typeof app.pickFile === 'function') {
    btn.onclick = () => pickInto(target, isDir, multi).then(p => {
      // 仅选择器没打开时退回内置浏览器。
      if (p === null) openBrowser(target, target.value, multi);
    });
  } else {
    btn.onclick = () => openBrowser(target, target.value, multi);
  }
}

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
