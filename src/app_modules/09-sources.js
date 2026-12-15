// —— 职责：来源列表与统计 ——
const sourceStats = {};   // 路径 -> {size, files, dir, error}
// 来源变化后统一重绘并补拉统计；多选写回也走这里，否则 chip 显示不出大小。
function refreshSources() { renderSources(); loadSourceStats(); }
async function loadSourceStats() {
  if (!sources.length) return;
  try {
    const r = await api('/api/stat', 'POST', { paths: sources });
    for (const it of (r.items || [])) {
      // 后端回包路径已是 realpath，统一写回 sources 作唯一键。
      const idx = sources.indexOf(it.path);
      if (idx >= 0) sources[idx] = it.path;
      sourceStats[it.path] = it;
    }
    renderSources();
  } catch (e) { /* 统计信息只是装饰；没有它们列表依然可用 */ }
}
function renderSources() {
  const c = $('src-chips'); c.innerHTML = '';
  sources.forEach((s, i) => {
    const chip = document.createElement('span'); chip.className = 'chip';
    chip.dataset.path = s;   // 供分卷置灰时按路径匹配。
    const name = document.createElement('span'); name.className = 'chip-name';
    name.textContent = s.split('/').pop() || s;
    chip.appendChild(name);
    const st = sourceStats[s];
    const meta = document.createElement('span'); meta.className = 'chip-meta muted';
    if (st && !st.error) {
      meta.textContent = humanSize(st.size) + (st.dir ? ' · ' + st.files + ' 个文件' : '');
    } else if (st && st.error) {
      meta.textContent = '不可读';
    }
    chip.appendChild(meta);
    const x = document.createElement('button');
    x.className = 'chip-x'; x.type = 'button'; x.textContent = '×';
    x.setAttribute('aria-label', '移除 ' + s);
    x.onclick = () => { sources.splice(i, 1); delete sourceStats[s]; renderSources(); };
    chip.appendChild(x); c.appendChild(chip);
  });
  syncArchiveButton();
  syncArchiveFormatOptions({ quiet: true });   // 来源变化只重算置灰，不重复弹自动重置提示。
}

// 有来源或已键入路径时可压缩。
function syncArchiveButton() {
  const ready = sources.length > 0 || !!($('src-path').value || '').trim();
  $('btn-archive').disabled = !ready;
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