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