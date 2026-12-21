// —— 职责：密码库读取、渲染与增删改 ——
const vaultGuard = createStaleGuard();
function invalidateVault() { vaultGuard.invalidate(); vaultLoaded = false; vaultPromise = null; }

function reloadVault() { invalidateVault(); return loadVault(); }
function loadVault(quiet = false) {
  if (vaultLoaded) return Promise.resolve();
  if (vaultPromise) {
    if (!quiet) vaultPromise.reportError = true;
    return vaultPromise;
  }
  const seq = vaultGuard.next();
  const promise = api('/api/vault', 'POST', { action: 'list' }).then((r) => {
    if (!vaultGuard.isCurrent(seq)) return;
    vault = r.items || [];
    $('vault-count').textContent = vault.length + " / " + (r.capacity || 200);
    renderVault();
    vaultLoaded = true;
    updateFoldSummaries();
  }).catch((e) => {
    if (!vaultGuard.isCurrent(seq)) return;
    vaultLoaded = false;
    if (promise.reportError || !quiet) toast('密码库读取失败: ' + e.message);
  }).finally(() => {
    if (vaultGuard.isCurrent(seq)) vaultPromise = null;
  });
  promise.reportError = !quiet;
  vaultPromise = promise;
  return promise;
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
  const query = $('vault-search').value.trim().toLowerCase();
  for (const v of vault) {
    if (!(v.label || '未命名').toLowerCase().includes(query)) continue;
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
    eye.onclick = async () => {
      if (pw.textContent !== '••••••') { pw.textContent = '••••••'; return; }
      try {
        const r = await api('/api/vault', 'POST', {action:'reveal', id:v.id});
        if (activeTab !== 'settings' || document.hidden) return;
        pw.textContent = r.password;
        setTimeout(() => { pw.textContent = '••••••'; }, 15000);
      } catch (e) { toast(e.message); }
    };
    const edit = document.createElement('button');
    edit.className = 'ghost icon'; edit.textContent = '✎'; edit.title = '修改';
    edit.onclick = () => openVaultEdit(v);
    const del = document.createElement('button');
    del.className = 'ghost icon'; del.textContent = '✕'; del.title = '删除';
    del.onclick = () => showConfirm('删除「' + name.textContent + '」？删除后不可恢复。', async () => {
      try { await api('/api/vault', 'POST', { action: 'delete', id: v.id }); await reloadVault(); toast('已删除'); }
      catch (e) { toast('删除失败: ' + e.message); }
    }, { title: '删除密码', action: '删除' });
    const main = document.createElement('div');
    main.className = 'vault-main';
    const enc = passwordEncodingValue(v.encoding);
    if (enc) {
      const badge = document.createElement('span');
      badge.className = 'vault-enc';
      badge.textContent = passwordEncodingLabel(v.encoding);
      badge.title = '密码编码 ' + passwordEncodingLabel(v.encoding);
      main.append(name, badge, pw);
    } else {
      main.append(name, pw);
    }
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
async function savePassword(password, label, encoding = '') {
  try {
    const r = await api('/api/vault', 'POST', { action: 'save', password, label,
      encoding: encoding || '' });
    await reloadVault();
    return r;
  } catch (e) {
    toast('保存密码失败: ' + e.message);
    return null;
  }
}
let editingVaultId = null;
async function openVaultEdit(v) {
  editingVaultId = v.id;
  let r;
  try {
    r = await api('/api/vault', 'POST', {action:'reveal', id:v.id});
    if (editingVaultId !== v.id || activeTab !== 'settings' || document.hidden) return;
    $('vault-edit-pass').value = r.password;
    syncPasswordClear($('vault-edit-pass'), $('vault-edit-pass-clear'));
  } catch (e) { toast(e.message); return; }
  $('vault-edit-encoding').value = passwordEncodingValue(r.encoding ?? v.encoding);
  $('vault-edit-label').value = v.label || '';
  syncPasswordVisibility($('vault-edit-pass'), $('vault-edit-pass-show'), false);
  openModal('vault-edit-modal', '#vault-edit-pass');
}
function closeVaultEdit() {
  closeModal('vault-edit-modal');
  editingVaultId = null;
  $('vault-edit-pass').value = '';
  syncPasswordClear($('vault-edit-pass'), $('vault-edit-pass-clear'));
  $('vault-edit-encoding').value = '';
  $('vault-edit-label').value = '';
  syncPasswordVisibility($('vault-edit-pass'), $('vault-edit-pass-show'), false);
}
$('vault-edit-cancel').onclick = closeVaultEdit;
$('vault-edit-save').onclick = async () => {
  const password = $('vault-edit-pass').value;
  if (!password) { toast('请输入密码'); return; }
  try {
    await api('/api/vault', 'POST', { action: 'update', id: editingVaultId,
      password, label: $('vault-edit-label').value.trim(),
      encoding: $('vault-edit-encoding').value });
    closeVaultEdit();
    await reloadVault();
    toast('已修改');
  } catch (e) { toast('修改失败: ' + e.message); }
};
$('vault-edit-pass').onkeydown = (e) => {
  if (e.key === 'Enter' && !passwordImeBlocking(e, $('vault-edit-pass'))) {
    e.preventDefault();
    $('vault-edit-save').click();
  }
};

$('btn-vault-add').onclick = async () => {
  const pw = $('vault-pass').value;
  if (!pw) { toast('请输入密码'); return; }
  if (await savePassword(pw, $('vault-label').value.trim() || vaultTimeLabel(),
      $('vault-encoding') ? $('vault-encoding').value : '')) {
    toast('已保存到密码库');
    $('vault-pass').value = '';
    syncPasswordClear($('vault-pass'), $('vault-pass-clear'));
    $('vault-label').value = '';
    $('vault-encoding').value = '';
    syncPasswordVisibility($('vault-pass'), $('vault-pass-show'), false);
  }
};

$('vault-search').oninput = (() => {
  let t = null;
  return () => { clearTimeout(t); t = setTimeout(renderVault, 150); };
})();
document.addEventListener('visibilitychange', () => { if (document.hidden) maskVaultPasswords(); });

// 备份只在浏览器中加解密。文件中保留格式版本、盐及随机 IV。
async function vaultBackup(file) {
  if (!window.crypto?.subtle) return toast('请通过 HTTPS 使用加密备份');
  if (!file && !vault.length) return toast('密码库为空');
  if (file && file.size > 4 * 1024 * 1024) return toast('备份文件过大');
  const password = await backupPassphrase(!file);
  if (!password) return;
  const utf = new TextEncoder();
  const encode = bytes => {
    let s = '';
    for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
    return btoa(s);
  };
  const decode = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));
  try {
    const backup = file ? JSON.parse(await file.text()) : null;
    if (file && backup?.format !== 'YuZip-1') throw Error('备份格式不匹配');
    const salt = file ? decode(backup.salt) : crypto.getRandomValues(new Uint8Array(16));
    const iv = file ? decode(backup.iv) : crypto.getRandomValues(new Uint8Array(12));
    const base = await crypto.subtle.importKey('raw', utf.encode(password), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({name:'PBKDF2', salt, iterations:600000, hash:'SHA-256'},
      base, {name:'AES-GCM', length:256}, false, ['encrypt','decrypt']);
    const params = {name:'AES-GCM', iv};
    if (file) {
      const data = await crypto.subtle.decrypt(params, key, decode(backup.data));
      const items = JSON.parse(new TextDecoder().decode(data));
      if (!(await confirmDialog('合并导入 ' + items.length + ' 条记录？相同密码与编码保留当前备注。',
        { title: '导入密码库', action: '导入' }))) return;
      await api('/api/vault','POST',{action:'import',items});
      await reloadVault();
      toast('导入完成');
    } else {
      const items = [];
      for (const v of vault) {
        const r = await api('/api/vault','POST',{action:'reveal',id:v.id});
        items.push({label:v.label,password:r.password,encoding:v.encoding});
      }
      const data = await crypto.subtle.encrypt(params,key,utf.encode(JSON.stringify(items)));
      const blob = new Blob([JSON.stringify({format:'YuZip-1',salt:encode(salt),iv:encode(iv),data:encode(data)})]);
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob); a.download = 'YuZip-vault.json'; a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 30000);
    }
  } catch(e) { toast('备份操作失败，请核对密码和文件。' + e.message); }
}
let backupResolve = null;
function settleBackup(ok) {
  if (!backupResolve) return;
  const input = $('backup-pass');
  const value = ok ? input.value : '';
  if (ok && value.length < 10) {
    toast('备份密码至少 10 个字符');
    input.focus();
    return;
  }
  closeModal('backup-modal');
  input.value = '';
  syncPasswordVisibility(input, $('backup-pass-show'), false);
  const resolve = backupResolve;
  backupResolve = null;
  resolve(value);
}
$('backup-ok').onclick = () => settleBackup(true);
$('backup-cancel').onclick = () => settleBackup(false);
function backupPassphrase(saving) {
  return new Promise(resolve => {
    if (backupResolve) { const prev = backupResolve; backupResolve = null; prev(''); }
    backupResolve = resolve;
    $('backup-title').textContent = saving ? '设置备份密码' : '输入备份密码';
    $('backup-hint').textContent = saving ? '至少 10 个字符，请妥善保存。' : '请输入导出密码库时设置的备份密码。';
    const input = $('backup-pass');
    input.value = '';
    input.placeholder = saving ? '至少 10 个字符' : '备份密码';
    syncPasswordVisibility(input, $('backup-pass-show'), false);
    openModal('backup-modal', '#backup-pass');
  });
}
$('vault-export').onclick = () => vaultBackup();
$('vault-import').onclick = () => $('vault-file').click();
$('vault-file').onchange = e => {
  const file = e.target.files[0];
  if (file) vaultBackup(file);
  e.target.value = '';
};
