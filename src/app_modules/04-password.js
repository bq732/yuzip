// —— 职责：密码输入弹窗、显示密码与请求排队 ——
function passwordModeForEndpoint(endpoint) {
  return endpoint && String(endpoint).indexOf('archive') >= 0 ? 'archive' : 'extract';
}
function passwordEncodingValue(encoding) {
  const enc = String(encoding || '').trim().toLowerCase();
  return (!enc || enc === 'auto' || enc === 'utf8' || enc === 'utf-8') ? '' : enc;
}
function passwordEncodingLabel(encoding) {
  const enc = passwordEncodingValue(encoding);
  return enc ? enc.toUpperCase() : 'UTF-8';
}

// 密码框显示/隐藏：切到 text 后浏览器才允许输入法组词（中文密码在 password 类型下常被键盘禁用）。
const passwordImeActive = new WeakSet();
function trackPasswordIme(input) {
  if (!input) return;
  input.addEventListener('compositionstart', () => passwordImeActive.add(input));
  input.addEventListener('compositionend', () => passwordImeActive.delete(input));
}
function passwordImeBlocking(event, input) {
  return !!(event && (event.isComposing || event.keyCode === 229)) || passwordImeActive.has(input);
}
function syncPasswordVisibility(input, button, visible) {
  if (!input || !button) return;
  input.type = visible ? 'text' : 'password';
  button.classList.toggle('active', visible);
  button.setAttribute('aria-pressed', String(visible));
  const label = visible ? '隐藏密码' : '显示密码';
  button.textContent = visible ? '隐藏' : '显示';
  button.title = label;
  button.setAttribute('aria-label', label);
}
function bindPasswordVisibility(input, button) {
  if (!input || !button) return;
  button.onclick = () => {
    const show = input.type === 'password';
    syncPasswordVisibility(input, button, show);
    try {
      input.focus({ preventScroll: true });
      const end = input.value.length;
      input.setSelectionRange(end, end);
    } catch { /* 某些 WebView 不支持 selection */ }
  };
}
trackPasswordIme($('pwd-input'));
trackPasswordIme($('vault-pass'));
trackPasswordIme($('vault-edit-pass'));
trackPasswordIme($('backup-pass'));
bindPasswordVisibility($('pwd-input'), $('pwd-show'));
bindPasswordVisibility($('vault-pass'), $('vault-pass-show'));
bindPasswordVisibility($('vault-edit-pass'), $('vault-edit-pass-show'));
bindPasswordVisibility($('backup-pass'), $('backup-pass-show'));

// 设置页密码框的清除按钮：有内容时显示，点击清空并回到输入框。
function syncPasswordClear(input, button) {
  if (!input || !button) return;
  button.hidden = !input.value;
}
function bindPasswordClear(input, button) {
  if (!input || !button) return;
  input.addEventListener('input', () => syncPasswordClear(input, button));
  button.onclick = () => {
    input.value = '';
    syncPasswordClear(input, button);
    try { input.focus({ preventScroll: true }); } catch { /* ignore */ }
  };
  syncPasswordClear(input, button);
}
bindPasswordClear($('vault-pass'), $('vault-pass-clear'));
bindPasswordClear($('vault-edit-pass'), $('vault-edit-pass-clear'));

// 手输和密码库引用都可以清空。
let pwdClearAllowed = false;
function syncPwdSaveLabel() {
  const wrap = $('pwd-save-label-wrap'), check = $('pwd-save');
  if (!wrap) return;
  const show = !!(check && check.checked && $('pwd-save-wrap') && !$('pwd-save-wrap').hidden);
  wrap.hidden = !show;
}
function syncPwdClear() {
  const clearBtn = $('pwd-clear'), input = $('pwd-input');
  const chosen = $('pwd-saved').value;
  if (clearBtn && input) clearBtn.hidden = !pwdClearAllowed || (!input.value && !chosen);
  $('pwd-save-wrap').hidden = !!chosen;
  syncPwdSaveLabel();
}
function withPassword(payload, pwd, encoding) {
  return Object.assign({}, payload, {
    password: pwd, passwordEncoding: encoding || ''
  });
}

// 密码库选择状态：选定条目后读取密码用于改编码时的组合核对；按序守卫丢弃过期回包。
let pwdSelected = null;
let pwdSelectionSeq = 0;
let pwdEncodingResolve = null;
let pwdOkBusy = false;
function resetPwdSelection() {
  pwdSelectionSeq++;
  pwdSelected = null;
  pwdEncodingResolve = null;
}
function setPwdEncodingValue(encoding) {
  const sel = $('pwd-encoding');
  if (!sel) return;
  const value = passwordEncodingValue(encoding);
  sel.value = [...sel.options].some(o => o.value === value) ? value : '';
}
function ensurePwdSavedOption(item) {
  const sel = $('pwd-saved');
  if (!item || !item.id) return;
  if ([...sel.options].some(o => o.value === item.id)) return;
  const enc = passwordEncodingValue(item.encoding);
  const opt = document.createElement('option');
  opt.value = item.id;
  opt.textContent = (item.label || '未命名') + (enc ? ' · ' + enc.toUpperCase() : '');
  sel.appendChild(opt);
}
function moveSelectedToManual(password) {
  pwdSelectionSeq++;
  pwdSelected = null;
  pwdEncodingResolve = null;
  $('pwd-saved').value = '';
  $('pwd-input').value = password || '';
  syncPwdClear();
}
function selectVaultPassword(id) {
  pwdSelectionSeq++;
  pwdEncodingResolve = null;
  const entry = vault.find(v => v.id === id);
  if (!entry) {
    pwdSelected = null;
    syncPwdClear();
    return;
  }
  setPwdEncodingValue(entry.encoding);
  const selected = { id, encoding: passwordEncodingValue(entry.encoding), password: null };
  selected.ready = api('/api/vault', 'POST', { action: 'reveal', id }).then(r => {
    const pwd = typeof r.password === 'string' ? r.password : '';
    selected.password = pwd;
    if (pwdSelected === selected) {
      $('pwd-input').value = pwd;
      syncPwdClear();
    }
    return pwd;
  });
  selected.ready.catch(() => { /* 改编码需要密码时再提示 */ });
  pwdSelected = selected;
  syncPwdClear();
}

// 手动修改编码：组合仍在库中则切换库条目；不在库中则改为手动输入并把密码移入输入框。
function onPwdEncodingChange() {
  const id = $('pwd-saved').value;
  const selected = pwdSelected && pwdSelected.id === id ? pwdSelected : null;
  if (!selected) return;
  const chosen = $('pwd-encoding').value;
  const seq = ++pwdSelectionSeq;
  const task = (async () => {
    let pwd = selected.password;
    if (!pwd) {
      try { pwd = await selected.ready; }
      catch (e) {
        if (seq === pwdSelectionSeq && pwdSelected === selected) {
          setPwdEncodingValue(selected.encoding);
          toast('读取密码库条目失败: ' + e.message);
        }
        return;
      }
    }
    if (seq !== pwdSelectionSeq || pwdSelected !== selected) return;
    if (!pwd) {
      setPwdEncodingValue(selected.encoding);
      toast('读取密码库条目失败，请重新选择');
      return;
    }
    selected.password = pwd;
    if (chosen === selected.encoding) return; // 改回原编码，原条目即对应组合
    let item = null;
    try {
      const r = await api('/api/vault', 'POST', { action: 'match', password: pwd, encoding: chosen });
      item = r.item || null;
    } catch (e) {
      if (seq !== pwdSelectionSeq || pwdSelected !== selected) return;
      moveSelectedToManual(pwd);
      toast('核对密码库失败，已改为手动输入: ' + e.message);
      return;
    }
    if (seq !== pwdSelectionSeq || pwdSelected !== selected) return;
    if (item && item.id) {
      ensurePwdSavedOption(item);
      pwdSelected = { id: item.id, encoding: passwordEncodingValue(item.encoding || chosen),
        password: pwd, ready: Promise.resolve(pwd) };
      $('pwd-saved').value = item.id;
      $('pwd-input').value = '';
      setPwdEncodingValue(item.encoding || chosen);
      syncPwdClear();
    } else {
      moveSelectedToManual(pwd);
    }
  })().catch(e => {
    if (seq === pwdSelectionSeq && pwdSelected === selected) {
      setPwdEncodingValue(selected.encoding);
      toast('切换密码编码失败: ' + e.message);
    }
  });
  pwdEncodingResolve = task;
  task.finally(() => { if (pwdEncodingResolve === task) pwdEncodingResolve = null; });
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
  resetPwdSelection();
  syncPasswordVisibility($('pwd-input'), $('pwd-show'), false);
  $('pwd-title').textContent = archiveMode ? '设置压缩密码' : (settingPwd ? '设置解压密码' : '输入密码');
  $('pwd-input').placeholder = archiveMode ? '压缩密码' : '解压密码';
  $('pwd-desc').textContent = desc || (archiveMode ? '留空则不加密。'
    : (settingPwd ? '留空则不使用密码。' : '该压缩包已加密，请输入解压密码。'));
  $('pwd-ok').textContent = archiveMode ? '应用密码' : '使用密码';

  // 复用弹窗时先收起清除键，下面按内容再决定是否显示
  const clearBtn = $('pwd-clear');
  if (clearBtn) clearBtn.hidden = true;
  const prefill = archiveMode ? (archivePwd || '') : ((opts && opts.prefill) || '');
  $('pwd-input').value = typeof prefill === 'string' ? prefill : '';
  $('pwd-saved').value = '';
  pwdClearAllowed = !!(archiveMode || (opts && opts.canClear));
  syncPwdClear();
  const pwdEnc = $('pwd-encoding');
  const caps = archiveMode ? capabilities() : null;
  if (pwdEnc) {
    pwdEnc.value = archiveMode ? passwordEncodingValue(archivePwdEnc || '')
      : (prefill ? passwordEncodingValue(sessionPasswordEncoding) : '');
    const encDisabled = archiveMode ? !caps.passwordEncoding : false;
    setMuted(pwdEnc, encDisabled,
      encDisabled ? '非 ZIP 固定使用 UTF-8' : '');
  }
  const pwdEncHint = $('pwd-encoding-hint');
  if (pwdEncHint) {
    pwdEncHint.textContent = !archiveMode
      ? '按打包时的编码选择，常见 GBK / UTF-8。'
      : caps.passwordEncoding
        ? '密码须与创建压缩包时的编码一致。'
        : '非 ZIP 格式固定使用 UTF-8。';
    pwdEncHint.hidden = !!(archiveMode && caps && !caps.passwordEncoding);
  }

  const saveWrap = $('pwd-save-wrap');
  if (saveWrap) {
    saveWrap.hidden = false;
    $('pwd-save').checked = false;
  }
  if ($('pwd-save-label')) $('pwd-save-label').value = '';
  syncPwdSaveLabel();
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
        const enc = passwordEncodingValue(v.encoding);
        o.textContent = (v.label || '未命名') + (enc ? ' · ' + enc.toUpperCase() : '');
        sel.appendChild(o);
      }
      if (retain && !sel.value) sel.append(new Option('条目不可用，请重新选择',retain,true,true));
      wrap.hidden = false;
      syncPwdClear();
      if (prefill?.vaultId) selectVaultPassword(prefill.vaultId);
    } else {
      wrap.hidden = true;
    }
  });
});
function askPassword(desc, onOk, mode, onCancel, opts) {
  pwdQueue.push({ desc, onOk, mode, onCancel, opts });
}
function closePrompt() {
  resetPwdSelection();
  syncPasswordVisibility($('pwd-input'), $('pwd-show'), false);
  $('pwd-input').value = '';
  $('pwd-saved').value = '';
  $('pwd-save').checked = false;
  if ($('pwd-save-label')) $('pwd-save-label').value = '';
  syncPwdSaveLabel();
  closeModal('pwd-modal');
  const canceled = pending; pending = null;
  try {
    if (canceled && canceled._onCancel) canceled._onCancel();
  } finally {
    pwdQueue.finish();
  }
}
$('pwd-cancel').onclick = closePrompt;
$('pwd-input').onkeydown = (e) => {
  if (e.key === 'Enter' && !passwordImeBlocking(e, $('pwd-input'))) {
    e.preventDefault();
    $('pwd-ok').click();
  }
};
$('pwd-clear').onclick = () => {
  resetPwdSelection();
  $('pwd-input').value = '';
  $('pwd-saved').value = '';
  syncPwdClear();
  $('pwd-input').focus();
};
$('pwd-input').addEventListener('input', () => {
  pwdSelectionSeq++;
  pwdSelected = null;
  pwdEncodingResolve = null;
  $('pwd-saved').value = '';
  syncPwdClear();
});
$('pwd-input').addEventListener('input', () => {
  if ($('pwd-saved').value && $('pwd-input').value !== (pwdSelected && pwdSelected.password)) moveSelectedToManual($('pwd-input').value);
});
$('pwd-saved').onchange = () => {
  $('pwd-input').value = '';
  const id = $('pwd-saved').value;
  if (!id) {
    resetPwdSelection();
    syncPwdClear();
    return;
  }
  selectVaultPassword(id);
};
$('pwd-encoding').onchange = onPwdEncodingChange;
$('pwd-save').onchange = syncPwdSaveLabel;
$('backup-pass').onkeydown = (e) => {
  if (e.key === 'Enter' && !passwordImeBlocking(e, $('backup-pass'))) {
    e.preventDefault();
    $('backup-ok').click();
  }
};
$('pwd-ok').onclick = async () => {
  if (pwdOkBusy) return;
  const current = pending;
  if (!current) return;
  pwdOkBusy = true;
  try {
    if (pwdEncodingResolve) { try { await pwdEncodingResolve; } catch { /* 已在任务内提示 */ } }
    if (pending !== current) return;
    const ref = $('pwd-saved').value;
    const pwd = ref ? { vaultId: ref } : $('pwd-input').value;
    const canEmpty = current._mode === 'archive'
      || !!(current._opts && current._opts.canClear);
    if (!pwd && !canEmpty) { toast('请输入密码'); return; }
    const encoding = $('pwd-encoding') ? $('pwd-encoding').value : '';
    const saveToVault = !!($('pwd-save-wrap') && !$('pwd-save-wrap').hidden && $('pwd-save').checked);
    const vaultLabel = saveToVault
      ? (($('pwd-save-label') ? $('pwd-save-label').value : '').trim() || vaultTimeLabel())
      : '';
    const fn = current;
    resetPwdSelection();
    syncPasswordVisibility($('pwd-input'), $('pwd-show'), false);
    $('pwd-input').value = '';
    $('pwd-saved').value = '';
    $('pwd-save').checked = false;
    if ($('pwd-save-label')) $('pwd-save-label').value = '';
    syncPwdSaveLabel();
    closeModal('pwd-modal'); pending = null;
    try {
      if (fn) fn(pwd, encoding);
      if (saveToVault && pwd && !ref) {
        // 密码库只存文本（UTF-8），弹窗里的压缩包编码不随条目保存。
        savePassword(pwd, vaultLabel).then((r) => {
          if (r && r.existed) toast('该密码已在密码库中');
          else if (r && r.ok) toast('已存入密码库');
        });
      }
    } finally {
      pwdQueue.finish();
    }
  } finally {
    pwdOkBusy = false;
  }
};
