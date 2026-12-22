// —— 职责：来源列表与统计 ——
const sourceStats = {};   
// /api/stat 单次≤200路径（core.py:67），超量400
// 分批请求，避免超200时整批400、所有chip无大小
const STAT_BATCH = 200;
const STAT_CONCURRENCY = 4;
async function statPaths(paths) {
  const batches = [];
  for (let i = 0; i < paths.length; i += STAT_BATCH) batches.push(paths.slice(i, i + STAT_BATCH));
  const results = new Array(batches.length);
  let next = 0;
  // 分批并发但保留顺序；服务端线程池有限，固定上限避免海量路径打满
  async function worker() {
    while (next < batches.length) {
      const idx = next++;
      const r = await api('/api/stat', 'POST', { paths: batches[idx] });
      results[idx] = r.items || [];
    }
  }
  const workers = Math.min(STAT_CONCURRENCY, batches.length);
  await Promise.all(Array.from({ length: workers }, worker));
  return results.flat();
}
const srcStatGuard = createStaleGuard();
// 多选写回也走此函数，否则 chip 显示不出大小
function refreshSources() { renderSources(); loadSourceStats(); }
async function loadSourceStats() {
  if (!sources.length) return;
  const seq = srcStatGuard.next();
  try {
    const list = sources.slice();
    const items = await statPaths(list);
    if (!srcStatGuard.isCurrent(seq)) return;
    items.forEach((it, i) => {
      if (list[i] != null) sourceStats[list[i]] = it;
      if (it.path) sourceStats[it.path] = it;
    });
    renderSources();
  } catch (e) {
    if (srcStatGuard.isCurrent(seq)) toast('无法读取文件大小：' + e.message);
  }
}


function renderChips(containerId, list, withStats, onRemove) {
  const c = $(containerId);
  if (!c) return;
  c.innerHTML = '';
  const short = list.map(p => p.split('/').pop());
  const duplicate = new Set(), seen = new Set();
  for (const name of short) {
    if (seen.has(name)) duplicate.add(name);
    seen.add(name);
  }
  // 按 basename 分组：只有同 basename 的路径才可能共享后缀，消歧时避免每次全表扫描
  const byBase = new Map();
  for (const p of list) {
    const base = p.split('/').pop();
    if (!byBase.has(base)) byBase.set(base, []);
    byBase.get(base).push(p);
  }
  // 预先把每个组内所有后缀的出现次数算好，消歧时按层数查表而非对每个 chip 线性扫描 rivals
  const suffixCounts = new Map();
  for (const [base, group] of byBase) {
    if (group.length < 2) continue;
    const uniq = new Set(group);
    if (uniq.size < 2) continue;
    const counts = new Map();
    for (const p of uniq) {
      const parts = p.split('/');
      let suffix = parts[parts.length - 1];
      // 只统计「有前缀」的后缀：旧逻辑用 p.endsWith('/'+suffix)，等长的整条路径不算对手
      for (let count = 2; count < parts.length; count++) {
        suffix = parts[parts.length - count] + '/' + suffix;
        counts.set(suffix, (counts.get(suffix) || 0) + 1);
      }
    }
    suffixCounts.set(base, counts);
  }
  list.forEach((s, i) => {
    const chip = document.createElement('span'); chip.className = 'chip';
    chip.dataset.path = s;   
    const name = document.createElement('span'); name.className = 'chip-name';
    name.title = s;
    name.tabIndex = 0;
    name.setAttribute('role','button');
    name.onclick = () => showAlert('完整路径',s);
    name.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); name.click(); } };
    name.textContent = short[i] || s;
    if (duplicate.has(short[i])) {
      const parts = s.split('/');
      const counts = suffixCounts.get(short[i]);
      if (counts) {
        let suffix = short[i];
        for (let count = 2; count <= parts.length; count++) {
          suffix = parts[parts.length - count] + '/' + suffix;
          name.textContent = suffix;
          if (counts.get(suffix) === 1) break;
        }
      } else {
        // 列表里只有完全相同的重复路径时，旧逻辑在 count=2 即判定无对手
        const rivals = byBase.get(short[i]) || [];
        for (let count = 2; count <= parts.length; count++) {
          const suffix = parts.slice(-count).join('/');
          name.textContent = suffix;
          if (!rivals.some(p => p !== s && p.endsWith('/' + suffix))) break;
        }
      }
    }
    chip.appendChild(name);
    if (withStats) {
      const st = sourceStats[s];
      const meta = document.createElement('span'); meta.className = 'chip-meta muted';
      if (!st) meta.textContent = '大小未知';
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


// 以原始路径为 key 回填，chip 用 extractSelection 路径才能命中；stat 保序


let extractStatKey = '';
let extractStatTimer = null;
function loadExtractStats() {
  clearTimeout(extractStatTimer);
  extractStatTimer = setTimeout(loadExtractStatsNow, 250);
}
const extractStatGuard = createStaleGuard();
async function loadExtractStatsNow() {
  const list = extractSelection();
  const key = list.join(', ');
  if (!key || key === extractStatKey) return;
  extractStatKey = key;
  const seq = extractStatGuard.next();
  try {
    const items = await statPaths(list);   // 分批拉，避免超200整批400
    if (!extractStatGuard.isCurrent(seq) || extractSelection().join(', ') !== key) return;
    items.forEach((it, i) => {
      if (i < list.length) sourceStats[list[i]] = it;
      if (it.path) sourceStats[it.path] = it;
    });
    // 不调用 renderExtractChips，避免递归触发本函数
    renderChips('extract-chips', extractSelection(), true, removeExtractAt);
    syncExtractMode();
  } catch (e) {
    if (extractStatGuard.isCurrent(seq)) extractStatKey = '';   // 统计仅装饰，失败允许下次重试
  }
}
function renderSources() {
  renderChips('src-chips', sources, true, (i, s) => {
    sources.splice(i, 1); delete sourceStats[s]; renderSources();
  });
  syncArchiveButton();
  packSummary();
  syncArchiveFormatOptions({ quiet: true });   
}


function syncArchiveButton() {
  const typed = !!($('src-path').value || '').trim();
  const btn = $('btn-archive');
  btn.disabled = !(sources.length > 0 || typed);
  if (sources.length) {
    const stats = sources.map(p => sourceStats[p]);
    const known = stats.every(st => st && !st.error);
    const files = known ? stats.reduce((a, st) => a + (st.dir ? (st.files || 0) : 1), 0) : null;
    const size = known ? stats.reduce((a, st) => a + (st.size || 0), 0) : 0;
    btn.textContent = '开始压缩(' + (files != null ? files + ' 个文件' + ' · ' + humanSize(size) : sources.length + ' 项') + ')';
  } else {
    btn.textContent = '开始压缩';
  }
  $('btn-add-src').disabled = !typed;
}

function currentDir() {
  
  const first = sources[0] || '';
  if (first && first.includes('/')) {
    const dir = parentPath(first);
    if (dir) return dir;   // 卷根无上级，回退主目录
  }
  return (cfg && cfg.home) || '/vol1/1000';
}

function defaultOut() {
  const typed = normalizePathList($('src-path').value);
  const first = sources[0] || typed[0] || '';
  const base = first.split('/').pop().replace(/\.[^.]+$/, '') || 'archive';
  return currentDir() + '/' + base + '.' + $('archive-fmt').value;
}


// Set 只增会无限累积任务id，按插入序淘汰最旧的（已不在列表，安全）

const SEEN_JOBS_MAX = 500;
