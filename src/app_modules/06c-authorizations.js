// —— 职责：飞牛当前账号的目录授权、撤销与选择器联动 ——
let grantRoots = [];
let grantAvailable = false;
let grantBusy = false;
const coversDirectory = (root, path) => path === root || path.startsWith(root + '/');
const grantHelp = '请在飞牛中打开雨压缩，或在应用中心管理目录权限。';

function renderAuthorizations(result) {
  const items = result.items || [];
  grantRoots = [...new Set(items.map(item => item.path))];
  grantAvailable = !!result.available && !app.isStandaloneWeb;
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
    note.textContent = personal ? '个人授权' : '应用授权 · 在飞牛应用中心管理';
    text.append(path, note);
    row.append(text);
    if (personal) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'ghost danger';
      button.textContent = '撤销';
      button.setAttribute('aria-label', '撤销授权 ' + path);
      button.onclick = () => showConfirm(
        '撤销对以下目录的个人授权？不会删除文件。若上级目录或应用仍有授权，此目录仍可访问。\n' + path,
        () => loadAuthorizations(path), null, '撤销目录授权', '撤销授权');
      row.append(button);
    }
    list.append(row);
  }
  updateFoldSummaries();
}

async function readAuthorizations(revoke) {
  const body = revoke ? {action:'revoke', path:revoke} : {action:'list'};
  const result = await api('/api/authorizations', 'POST', body);
  renderAuthorizations(result);
  if (revoke) {
    for (let i = browseRecent.length - 1; i >= 0; i--) {
      if (coversDirectory(revoke, browseRecent[i])) browseRecent.splice(i, 1);
    }
    cfg.browseRoots = (cfg.browseRoots || []).filter(r => !coversDirectory(revoke, r.path));
    toast('已撤销个人授权');
  }
  return result;
}

// 避免刷新回包盖掉撤销结果，或同时打开多个飞牛授权框。
async function withGrantControls(work) {
  if (grantBusy) { toast('正在处理目录授权，请稍后重试'); return false; }
  grantBusy = true;
  const controls = busy => {
    $('grant-add').disabled = busy || !grantAvailable || typeof app.pickUserFile !== 'function';
    $('grant-refresh').disabled = busy;
    for (const b of $('grant-list').querySelectorAll('button')) b.disabled = busy;
  };
  controls(true);
  try {
    return await work();
  } catch (e) {
    if (!pickerCancelled(e)) {
      const message = e.message || '未能完成授权，请刷新列表后重试';
      $('grant-status').textContent = message;
      toast(message);
    }
    return false;
  } finally {
    grantBusy = false;
    controls(false);
  }
}

function loadAuthorizations(revoke) {
  if (grantBusy && !revoke) return;
  return withGrantControls(() => readAuthorizations(revoke));
}

$('grant-refresh').onclick = () => loadAuthorizations();
$('grant-add').onclick = () => withGrantControls(async () => {
  const result = await app.pickUserFile({directory:true, multiple:true, title:'选择要授权的目录'});
  const paths = result?.data;
  if (!Array.isArray(paths) || !paths.length) {
    if (result?.msg && !pickerCancelled(result)) throw Error(result.msg);
    return;
  }
  await readAuthorizations();
  if (!paths.every(p => grantRoots.some(root => coversDirectory(root, p.replace(/\/+$/, ''))))) {
    throw Error('飞牛尚未确认全部目录授权，请刷新列表核对');
  }
  toast('已更新目录授权');
});

async function authorizeSelection(paths, directory) {
  if (!cfg?.canRequestAccess || app.isStandaloneWeb) return true;
  return withGrantControls(async () => {
    const folders = new Set();
    for (const path of paths) {
      if (typeof path !== 'string' || !/^\/vol\d+\//.test(path) || /\/\.{1,2}(\/|$)|\/\/|[\r\n\0]/.test(path)) {
        throw Error('请选择有效的飞牛存储路径');
      }
      folders.add(directory ? path.replace(/\/+$/, '') : path.slice(0, path.lastIndexOf('/')));
    }
    const result = await readAuthorizations();
    const pending = [];
    for (const folder of [...folders].sort((a,b) => a.length - b.length)) {
      if (grantRoots.some(root => coversDirectory(root, folder)) ||
          pending.some(root => coversDirectory(root, folder))) continue;
      if (/^\/vol\d+$/.test(folder)) throw Error('不能自动申请整个存储卷，请先在设置中管理目录授权');
      pending.push(folder);
    }
    if (!pending.length) return true;
    if (!result.available || typeof app.authorizeUserFile !== 'function') throw Error(grantHelp);
    let changed = false;
    try {
      for (const path of pending) {
        const response = await app.authorizeUserFile(path);
        if (response?.data !== true) {
          toast(response?.msg || '未获得目录授权，已取消本次选择');
          return false;
        }
        changed = true;
      }
    } finally {
      // 即使后续目录被拒绝，也要同步此前已确认的授权。
      if (changed) await readAuthorizations();
    }
    if (!pending.every(p => grantRoots.some(root => coversDirectory(root, p)))) {
      throw Error('飞牛尚未确认目录授权，请在设置中刷新后重试');
    }
    return true;
  });
}
