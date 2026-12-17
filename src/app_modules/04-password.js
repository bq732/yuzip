// —— 职责：密码输入弹窗与请求排队 ——
function passwordModeForEndpoint(endpoint) {
  return endpoint && String(endpoint).indexOf('archive') >= 0 ? 'archive' : 'extract';
}

// 手输和密码库引用都可以清空。
let pwdClearAllowed = false;
function syncPwdClear() {
  const clearBtn = $('pwd-clear'), input = $('pwd-input');
  const chosen = $('pwd-saved').value;
  if (clearBtn && input) clearBtn.hidden = !pwdClearAllowed || (!input.value && !chosen);
  $('pwd-save-wrap').hidden = !!chosen;
}
function withPassword(payload, pwd, encoding) {
  return Object.assign({}, payload, {
    password: pwd, passwordEncoding: encoding || ''
  });
}
// opts.prefill 预填已有密码，opts.canClear 允许清空后确定（回到无密码）
async function askPassword(desc, onOk, mode, onCancel, opts) {
  
  if (pending) { pendingQueue.push({ desc, onOk, mode, onCancel, opts }); return; }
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
  $('pwd-input').value = typeof prefill === 'string' ? prefill : '';
  $('pwd-saved').value = '';
  pwdClearAllowed = !!(archiveMode || (opts && opts.canClear));
  syncPwdClear();
  const pwdEnc = $('pwd-encoding');
  const caps = archiveMode ? archiveCaps() : null;
  if (pwdEnc) {
    
    pwdEnc.value = archiveMode ? (archivePwdEnc || '') : (prefill ? sessionPasswordEncoding : '');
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
  // 慢响应期间也保留引用，手输或清空后不能重新选中旧密码。
  if (prefill?.vaultId) {
    sel.append(new Option('已选择密码库条目', prefill.vaultId, true, true));
    wrap.hidden = false;
    syncPwdClear();
  }
  loadVault().then(() => {
    // 回调需校验弹框仍属本次请求（可能已关闭/复用）
    if (pending !== onOk || !sel.isConnected) return;
    const retain = sel.value;
    sel.innerHTML = '';
    if (vault.length || retain) {
      const opt0 = document.createElement('option');
      opt0.value = ''; opt0.textContent = '手动输入';
      sel.appendChild(opt0);
      for (const v of vault) {
        const o = document.createElement('option');
        o.value = v.id;
        o.selected = retain === v.id;
        o.textContent = v.label || '未命名';
        sel.appendChild(o);
      }
      if (retain && !sel.value) sel.append(new Option('条目不可用，请重新选择',retain,true,true));
      wrap.hidden = false;
      syncPwdClear();
    } else {
      wrap.hidden = true;
    }
  });
}
function closePrompt() {
  $('pwd-input').value = '';
  $('pwd-saved').value = '';
  closeModal('pwd-modal');
  const canceled = pending; pending = null;
  if (canceled && canceled._onCancel) canceled._onCancel();
  drainPasswordQueue();
}
// 无弹框占用时才取下一项，避免同步新开弹框时丢队
function drainPasswordQueue() {
  if (pending) return;
  const next = pendingQueue.shift();
  if (next) askPassword(next.desc, next.onOk, next.mode, next.onCancel, next.opts);
}
$('pwd-cancel').onclick = closePrompt;
$('pwd-input').onkeydown = (e) => { if (e.key === 'Enter' && !e.isComposing) $('pwd-ok').click(); };
$('pwd-clear').onclick = () => {
  $('pwd-input').value = '';
  $('pwd-saved').value = '';
  syncPwdClear();
  $('pwd-input').focus();
};
$('pwd-input').addEventListener('input', () => { $('pwd-saved').value = ''; syncPwdClear(); });
$('pwd-saved').onchange = () => {
  $('pwd-input').value = '';
  syncPwdClear();
};
$('pwd-ok').onclick = () => {
  const ref = $('pwd-saved').value;
  const pwd = ref ? { vaultId: ref } : $('pwd-input').value;
  const canEmpty = !!pending && (pending._mode === 'archive'
    || !!(pending._opts && pending._opts.canClear));
  if (!pwd && !canEmpty) { toast('请输入密码'); return; }
  const encoding = $('pwd-encoding') ? $('pwd-encoding').value : '';
  const saveToVault = !!($('pwd-save-wrap') && !$('pwd-save-wrap').hidden && $('pwd-save').checked);
  const fn = pending;
  $('pwd-input').value = '';
  $('pwd-saved').value = '';
  closeModal('pwd-modal'); pending = null;
  if (fn) fn(pwd, encoding);
  
  if (saveToVault && pwd && !ref) {
    
    savePassword(pwd, vaultTimeLabel()).then((r) => {
      if (r && r.existed) toast('该密码已在密码库中');
      else if (r && r.ok) toast('已存入密码库');
    });
  }
  // drain 内会查 pending，避免抢占同步新开的输入框
  drainPasswordQueue();
};
