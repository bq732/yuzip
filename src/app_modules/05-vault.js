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
