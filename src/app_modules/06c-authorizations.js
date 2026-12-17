// —— 职责：飞牛当前账号的目录授权、撤销与选择器联动 ——
let grantRoots = [];
let grantAvailable = false;
let grantBusy = false;
let sharedAvailable = false;
const coversDirectory = (root, path) => path === root || path.startsWith(root + '/');
const grantHelp = '请在飞牛中打开雨压缩，或在应用中心管理目录权限。';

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
        () => loadAuthorizations(path, !personal), null, personal ? '撤销个人授权' : '撤销共享授权', '撤销授权');
      row.append(button);
    }
    list.append(row);
  }
  updateFoldSummaries();
}

async function readAuthorizations(revoke, shared = false) {
  const body = revoke ? {action:shared ? 'revoke-shared' : 'revoke', path:revoke} : {action:'list'};
  const result = await api('/api/authorizations', 'POST', body);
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

// 避免刷新回包盖掉撤销结果，或同时打开多个飞牛授权框。
async function withGrantControls(work) {
  if (grantBusy) { toast('正在处理目录授权，请稍后重试'); return false; }
  grantBusy = true;
  const controls = busy => {
    $('grant-add').disabled = busy || !grantAvailable;
    $('grant-shared').disabled = busy || !sharedAvailable;
    $('grant-path').disabled = busy || !(grantAvailable || sharedAvailable);
    $('grant-refresh').disabled = busy;
    for (const b of $('grant-list').querySelectorAll('button')) b.disabled = busy;
  };
  controls(true);
  try {
    return await work();
  } catch (e) {
    if (!pickerCancelled(e)) {
      const message = grantUnavailable(e) ? grantHelp : e.msg || e.message || '未能完成授权，请刷新列表后重试';
      $('grant-status').textContent = message;
      if (/本次保留原包/.test(message)) showAlert('无法删除原始压缩包', message);
      else toast(message);
    }
    return false;
  } finally {
    grantBusy = false;
    controls(false);
  }
}

function loadAuthorizations(revoke, shared) {
  if (grantBusy && !revoke) return;
  return withGrantControls(() => readAuthorizations(revoke, shared));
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

async function requestPath(path, shared = false) {
  const method = shared ? 'authorizeSharedFile' : 'authorizeUserFile';
  if (typeof app[method] !== 'function') throw Error(grantHelp);
  const res = await app[method](grantPath(path));
  // 兼容返回布尔值的旧桥及返回路径数组的新宿主，最终以服务端复核为准。
  const paths = grantResult(res);
  if (res?.data !== true && !paths.includes(path)) throw Error('未获得授权，本次操作已停止');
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
                             remove = false, output = ''}) {
  if (!cfg?.canRequestAccess || app.isStandaloneWeb) return true;
  return withGrantControls(async () => {
    const result = await readAuthorizations();
    const roots = new Set(dirs.map(grantPath));
    const inputs = [...new Set([...files, ...sources].map(grantPath))];
    if (output) {
      const path = grantPath(output);
      if (!covered(path)) roots.add(output.endsWith('/') ? path : parentPath(path));
    }
    for (const p of files) {
      const parent = parentPath(p);
      if (legacy || remove || looksLikeSplitVolume(p) || /\.(r|z)\d{2,}$/i.test(p)) roots.add(parent);
    }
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
      const requested = [];
      for (const path of [...roots].sort((a,b)=>a.length-b.length)) {
        if (covered(path) || requested.some(root => coversDirectory(root,path))) continue;
        if (picked && dirs.includes(path)) throw Error('飞牛未确认目录授权，请刷新列表核对');
        await obtain(path, dirs.includes(path) || !!output);
        requested.push(path);
      }
      await sync();
      if (![...roots].every(covered)) throw Error('未确认目标目录授权，请在设置中核对');
      const missing = inputs.filter(p => !covered(p));
      let verified = await verifyPaths(missing, picked ? 'verify' : 'check-files');
      const pending = missing.filter(p => !verified.has(p));
      if (!picked && !legacy) {
        // 批量粘贴同目录下的多个压缩包时只申请一次，已通过单文件检查的除外。
        const counts = new Map();
        for (const p of pending) {
          if (files.includes(p)) counts.set(parentPath(p), (counts.get(parentPath(p)) || 0) + 1);
        }
        const requestedInputs = new Set();
        for (const p of pending) {
          const parent = parentPath(p);
          requestedInputs.add(counts.get(parent) > 1 && !/^\/vol\d+$/.test(parent) ? parent : p);
        }
        for (const p of requestedInputs) await obtain(p);
        await sync();
        verified = await verifyPaths(pending.filter(p => !covered(p)));
      }
      // 仅当系统无法验证单文件 ACL 或实际为分卷时才补申请所在目录。
      const remaining = pending.filter(p => !covered(p) && !verified.has(p));
      const parents = new Set(remaining.map(parentPath));
      for (const path of parents) await obtain(path);
      await sync();
      if (![...parents].every(covered)) throw Error('未确认所在目录授权，请在设置中核对');
      if (remove) await verifyPaths(files, 'check-delete');
      return true;
    } finally { await sync(); }
  });
}

async function ensureExtractAccess(paths, dest, remove) {
  return ensureAccess({files:paths, dirs:dest ? [dest] : paths.map(parentPath), remove});
}
