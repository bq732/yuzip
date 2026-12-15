// —— 职责：来源列表与统计 ——
const sourceStats = {};   // 路径 -> {size, files, dir, error}
// /api/stat 后端单次最多 STAT_MAX_PATHS(200) 个路径（见 core.py:67），超量会 400。
// 批量选包很容易超过 200，这里分批请求再合并，避免整批失败导致所有 chip 都不显示大小。
const STAT_BATCH = 200;
async function statPaths(paths) {
  const items = [];
  for (let i = 0; i < paths.length; i += STAT_BATCH) {
    const r = await api('/api/stat', 'POST', { paths: paths.slice(i, i + STAT_BATCH) });
    items.push(...(r.items || []));
  }
  return items;
}
// 来源变化后统一重绘并补拉统计；多选写回也走这里，否则 chip 显示不出大小。
function refreshSources() { renderSources(); loadSourceStats(); }
async function loadSourceStats() {
  if (!sources.length) return;
  try {
    const items = await statPaths(sources);
    for (const it of items) {
      // 后端回包路径已是 realpath，统一写回 sources 作唯一键。
      const idx = sources.indexOf(it.path);
      if (idx >= 0) sources[idx] = it.path;
      sourceStats[it.path] = it;
    }
    renderSources();
  } catch (e) { /* 统计信息只是装饰；没有它们列表依然可用 */ }
}
// 通用 chip 渲染：压缩来源与解压文件共用同一套「已选文件」展示。
// withStats=true 时按路径查 sourceStats 显示体积；调用方需先拉好统计。
function renderChips(containerId, list, withStats, onRemove) {
  const c = $(containerId);
  if (!c) return;
  c.innerHTML = '';
  list.forEach((s, i) => {
    const chip = document.createElement('span'); chip.className = 'chip';
    chip.dataset.path = s;   // 供分卷置灰时按路径匹配。
    const name = document.createElement('span'); name.className = 'chip-name';
    name.textContent = s.split('/').pop() || s;
    chip.appendChild(name);
    if (withStats) {
      const st = sourceStats[s];
      const meta = document.createElement('span'); meta.className = 'chip-meta muted';
      if (st && !st.error) {
        meta.textContent = humanSize(st.size) + (st.dir ? ' · ' + st.files + ' 个文件' : '');
      } else if (st && st.error) {
        meta.textContent = '不可读';
      }
      chip.appendChild(meta);
    }
    const x = document.createElement('button');
    x.className = 'chip-x'; x.type = 'button'; x.textContent = '×';
    x.setAttribute('aria-label', '移除 ' + s);
    x.onclick = () => onRemove(i, s);
    chip.appendChild(x); c.appendChild(chip);
  });
}
// 解压 chip 的移除回调：从 open-path 逗号串里删掉对应项再重绘。
function removeExtractAt(i) {
  const list = extractSelection();
  const removed = list[i];
  list.splice(i, 1);
  $('open-path').value = list.join(', ');
  if (removed) delete sourceStats[removed];
  invalidateListing();   // 连带重绘 chip 并复位入口按钮。
}
// 解压选中的压缩包也要显示大小：拉 /api/stat 并以「原始路径」为 key 回填，
// 这样 chip 用 extractSelection() 的路径就能直接命中。stat_sources 保序，
// items[i] 对应 list[i]；同时按后端返回的 realpath 也存一份，便于与压缩侧共用。
let extractStatKey = '';
async function loadExtractStats() {
  const list = extractSelection();
  const key = list.join(', ');
  if (!key || key === extractStatKey) return;
  extractStatKey = key;
  try {
    const items = await statPaths(list);   // 分批拉，避免批量选包超 200 个时整批 400。
    items.forEach((it, i) => {
      if (i < list.length) sourceStats[list[i]] = it;
      if (it.path) sourceStats[it.path] = it;
    });
    // 只重绘 chip，不调用 renderExtractChips，避免再触发本函数造成递归。
    renderChips('extract-chips', extractSelection(), true, removeExtractAt);
  } catch (e) {
    extractStatKey = '';   // 失败则允许下次重试；统计信息只是装饰。
  }
}
function renderSources() {
  renderChips('src-chips', sources, true, (i, s) => {
    sources.splice(i, 1); delete sourceStats[s]; renderSources();
  });
  syncArchiveButton();
  syncArchiveFormatOptions({ quiet: true });   // 来源变化只重算置灰，不重复弹自动重置提示。
}

// 有来源或已键入路径时可压缩。
function syncArchiveButton() {
  const typed = !!($('src-path').value || '').trim();
  $('btn-archive').disabled = !(sources.length > 0 || typed);
  // 「添加」按钮与解压侧「打开」一致：没有可添加的内容时置灰。
  $('btn-add-src').disabled = !typed;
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
