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
