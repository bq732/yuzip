// —— 职责：飞牛当前账号的目录授权、撤销与选择器联动 ——
let grantRoots = [];
let grantAvailable = false;
let grantBusy = false;
let grantRefresh = null;
let sharedAvailable = false;
const coversDirectory = (root, path) => path === root || path.startsWith(root + '/');
const grantHelp = '请在飞牛中打开雨压缩，或在应用中心管理目录权限。';

function updateGrantControls() {
  $('grant-add').disabled = grantBusy || !grantAvailable;
  $('grant-shared').disabled = grantBusy || !sharedAvailable;
  $('grant-path').disabled = grantBusy || !(grantAvailable || sharedAvailable);
  $('grant-refresh').disabled = grantBusy;
  for (const b of $('grant-list').querySelectorAll('button')) b.disabled = grantBusy;
}

function renderAuthorizations(result) {
  const items = result.items || [];
  grantRoots = [...new Set(items.map(item => item.path))];
  grantAvailable = !!result.available && !app.isStandaloneWeb;
  sharedAvailable = result.admin && result.sharedAvailable && !app.isStandaloneWeb;
  $('grant-shared').hidden = !sharedAvailable;
  const list = $('grant-list');
  list.replaceChildren();
  $('grant-count').textContent = result.available ? grantRoots.length + ' 个已授权目录' :
    (items.length ? items.length + ' 个应用授权目录' : '个人授权不可用');
  const status = $('grant-status');
  status.textContent = grantAvailable ? (items.length ? '' : '暂无已授权目录') :
    [result.message, grantHelp].filter(Boolean).join('。');
  for (const {path, personal} of items) {
    const row = document.createElement('li');
    const text = document.createElement('div');
    const note = document.createElement('small');
    note.textContent = personal ? '个人授权' : result.sharedAvailable ? '共享授权' : '应用授权 · 在飞牛应用中心管理';
    text.append(path, note);
    row.append(text);
    if (personal || sharedAvailable) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'ghost danger';
      button.textContent = '撤销';
      button.setAttribute('aria-label', (personal ? '撤销授权 ' : '撤销共享授权 ') + path);
      button.onclick = () => showConfirm(
        (personal ? '撤销这项个人授权？若上级目录或应用仍有授权，此目录仍可访问。' :
          '撤销这项共享授权将影响所有使用雨压缩的账号。') + '不会删除文件。\n' + path,
        () => withGrantControls(() => readAuthorizations(path, !personal)),
        { title: personal ? '撤销个人授权' : '撤销共享授权', action: '撤销授权' });
      row.append(button);
    }
    list.append(row);
  }
  updateGrantControls();
  updateFoldSummaries();
}

function fetchAuthorizations(revoke, shared = false) {
  const body = revoke ? {action:shared ? 'revoke-shared' : 'revoke', path:revoke} : {action:'list'};
  return api('/api/authorizations', 'POST', body);
}

// 切页、刷新和内置浏览器可以共用一次只读查询。等待时保留本页已确认的权限和输入焦点。
function loadAuthorizations(quiet = false) {
  if (grantBusy) return grantRefresh;
  if (grantRefresh) {
    if (!quiet) grantRefresh.reportError = true;
    return grantRefresh;
  }
  const refresh = fetchAuthorizations().then(result => {
    if (grantRefresh === refresh) renderAuthorizations(result);
  }).catch(e => {
    if (grantRefresh === refresh && (refresh.reportError || !quiet)) showGrantError(e);
  }).finally(() => {
    if (grantRefresh === refresh) grantRefresh = null;
  });
  refresh.reportError = !quiet;
  grantRefresh = refresh;
  return refresh;
}

// 实际授权、撤销和文件操作必须重新向网关核实，不能复用切页时的快照。
async function readAuthorizations(revoke, shared) {
  const result = await fetchAuthorizations(revoke, shared);
  renderAuthorizations(result);
  if (revoke) {
    for (let i = browseRecent.length - 1; i >= 0; i--) {
      if (coversDirectory(revoke, browseRecent[i])) browseRecent.splice(i, 1);
    }
    cfg.browseRoots = (cfg.browseRoots || []).filter(r => !coversDirectory(revoke, r.path));
    toast(shared ? '已撤销共享授权' : '已撤销个人授权');
  }
  return result;
}

function showGrantError(e) {
  if (!authorizationCancelled(e) && pickerCancelled(e)) return;
  const message = grantUnavailable(e) ? grantHelp :
    authorizationCancelled(e) ? authorizationFailure(e).message :
      e.msg || e.message || '未能完成授权，请刷新列表后重试';
  $('grant-status').textContent = message;
  if (/本次保留原包/.test(message)) showAlert('无法删除原始压缩包', message);
  else toast(message);
}

async function withGrantControls(work) {
  if (grantBusy) { toast('正在处理目录授权，请稍后重试'); return false; }
  grantRefresh = null; // 作废在途的只读查询，迟到的结果或错误不能覆盖本次操作。
  grantBusy = true;
  updateGrantControls();
  try {
    return await work();
  } catch (e) {
    showGrantError(e);
    return false;
  } finally {
    grantBusy = false;
    updateGrantControls();
  }
}

function grantPath(path) {
  if (typeof path !== 'string' || !/^\/vol\d+\/.+/.test(path) ||
      /\/\.{1,2}(\/|$)|\/\/|[\r\n\0]/.test(path)) {
    throw Error('请选择有效的飞牛路径，不能直接申请整个存储卷');
  }
  return path.replace(/\/+$/, '');
}
const parentPath = path => path.slice(0, path.lastIndexOf('/'));
const covered = path => grantRoots.some(root => coversDirectory(root, path));
const grantUnavailable = e => /not supported|unsupported|is not a function|requires appApi|未实现|不支持此接口|方法不存在/i.test(e?.message || e?.msg || '');

function grantResult(res) {
  if (res?.code != null && res.code !== 0) throw res;
  const data = res?.data;
  if (Array.isArray(data)) return data.map(grantPath);
  return []; // 关闭和取消都不应触发旧选择器
}

// 授权被拒绝/取消是操作失败而非普通选择器取消，不能静默吞掉提示。
function authorizationFailure(res, fallback = '未获得授权，已取消授权') {
  const raw = res && (res.msg || res.message);
  const text = typeof raw === 'string' ? raw.trim() : '';
  const generic = !text || /^(cancel+ed?|abort(ed)?|deny|denied|拒绝|取消|用户取消|用户取消授权)$/i.test(text);
  const err = new Error(generic ? fallback : text);
  err.authDenied = true;
  if (res && res.code != null) err.code = res.code;
  return err;
}
async function requestPath(path, shared = false) {
  const method = shared ? 'authorizeSharedFile' : 'authorizeUserFile';
  if (typeof app[method] !== 'function') throw Error(grantHelp);
  const target = grantPath(path);
  let res;
  try {
    res = await app[method](target);
  } catch (e) {
    if (e?.code === 1000701) throw e;  // 新目录不存在，留给调用方回退父目录
    throw authorizationFailure(e);
  }
  if (res?.code != null && res.code !== 0) throw authorizationFailure(res);
  // 兼容返回布尔值的旧桥及返回路径数组的新宿主，最终以服务端复核为准。
  const paths = grantResult(res);
  if (res?.data !== true && !paths.includes(target)) throw authorizationFailure(res);
}

async function addGrant(shared) {
  const field = $('grant-path');
  const input = field.value.trim();
  let paths;
  if (input) {
    const path = grantPath(input);
    await requestPath(path, shared);
    paths = [path];
  } else {
    const opts = {title:shared ? '选择共享授权目录' : '选择个人授权目录', okText:'选择并授权'};
    if (shared) paths = grantResult(await app.pickSharedFile(opts));
    else {
      try { paths = grantResult(await app.pickUserFile({...opts, directory:true, multiple:false})); }
      catch (e) {
        if (pickerCancelled(e) || !grantUnavailable(e) || typeof app.pickFile !== 'function') throw e;
        paths = (await app.pickFile({directory:true, multiple:false}) || []).map(grantPath);
        if (paths.length) await requestPath(paths[0]);
      }
    }
  }
  if (!paths.length) return;
  const result = await readAuthorizations();
  if (!paths.every(p => result.items.some(i => i.personal === !shared && coversDirectory(i.path, p)))) {
    throw Error('未确认目录授权。请确认输入的是文件夹，或刷新列表核对');
  }
  field.value = '';
  toast('已更新目录授权');
}
$('grant-refresh').onclick = () => loadAuthorizations();
$('grant-add').onclick = () => withGrantControls(() => addGrant(false));
$('grant-shared').onclick = () => withGrantControls(() => addGrant(true));

async function verifyPaths(paths, action = 'verify') {
  const files = new Set();
  for (let i = 0; i < paths.length; i += 200) {
    const r = await api('/api/authorizations','POST',{action, paths:paths.slice(i,i+200)});
    for (const path of r.files || []) files.add(path);
  }
  return files;
}

// files 是确定的归档文件，sources 可以混合文件与文件夹。先处理必要目录，避免多次询问。
async function ensureAccess({files = [], sources = [], dirs = [], picked = false, legacy = false,
                             remove = false, output = '', exactDirs = false}) {
  if (!cfg?.canRequestAccess || app.isStandaloneWeb) return true;
  return withGrantControls(async () => {
    const result = await readAuthorizations();
    const roots = new Set(dirs.map(grantPath));
    const inputs = [...new Set([...files, ...sources].map(grantPath))];
    const fileInputs = new Set(files.map(grantPath));
    const sourceInputs = new Set(sources.map(grantPath));
    if (output) {
      const path = grantPath(output);
      if (!covered(path)) roots.add(output.endsWith('/') ? path : parentPath(path));
    }
    for (const p of fileInputs) {
      const parent = parentPath(p);
      if (legacy || remove || looksLikeSplitVolume(p) || /\.(r|z)\d{2,}$/i.test(p)) roots.add(parent);
    }
    // 手输压缩来源可能是文件，也可能是带点的目录。默认输出位于首个来源的父目录，
    // 先把来源与输出的授权合并，避免先申请单文件又补申请其父目录。
    const inputTarget = p => {
      const parent = parentPath(p);
      if (sourceInputs.has(p) && !fileInputs.has(p)) {
        const stat = sourceStats[p];
        if (/^\/vol\d+$/.test(parent) || (stat?.dir && !stat.error)) return p;
      }
      if (!parent || /^\/vol\d+$/.test(parent))
        throw Error('不能自动申请整个存储卷，请先在设置中管理目录授权');
      return parent;
    };
    let changed = false;
    const obtain = async (path, newDirectory = false) => {
      if (!result.available) throw Error(grantHelp);
      try { await requestPath(path); }
      catch (e) {
        // 新目录不存在时仅尝试其直接父目录，不能扩大到整个卷。
        if (!newDirectory || e?.code !== 1000701) throw e;
        await requestPath(parentPath(path));
      }
      changed = true;
    };
    const sync = async () => {
      if (changed) { changed = false; await readAuthorizations(); }
    };
    try {
      const missing = inputs.filter(p => !covered(p) && ![...roots].some(r => coversDirectory(r,p)));
      const verified = await verifyPaths(missing, picked ? 'verify' : 'check-files');
      const pending = missing.filter(p => !verified.has(p));
      const targets = [...new Set([...roots, ...pending.map(inputTarget)])].sort((a,b)=>a.length-b.length);
      const requested = [];
      for (const path of targets) {
        if (covered(path) || requested.some(root => coversDirectory(root,path))) continue;
        if (picked && dirs.includes(path) && !exactDirs) throw Error('飞牛未确认目录授权，请刷新列表核对');
        await obtain(path, !exactDirs && roots.has(path) && (dirs.includes(path) || !!output));
        requested.push(path);
      }
      await sync();
      if (![...roots].every(covered)) throw Error('未确认目标目录授权，请在设置中核对');
      const exact = pending.filter(p => !covered(p) && sourceInputs.has(p) && inputTarget(p) === p);
      const confirmed = await verifyPaths(exact);
      if (!pending.every(p => covered(p) || confirmed.has(p)))
        throw Error('未确认文件或所在目录授权，请在设置中核对');
      if (remove) await verifyPaths(files, 'check-delete');
      return true;
    } finally { await sync(); }
  });
}

async function ensureExtractAccess(paths, dest, remove) {
  return ensureAccess({files:paths, dirs:dest ? [dest] : paths.map(parentPath), remove});
}
