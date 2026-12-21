// —— 职责：成员树构建、勾选态与渲染 ——
let treeRoot = null;
let treeNodes = new Map();
let treeCountsStale = false;
// 复用 Collator，万级成员每次新建太贵
const NAME_COLLATOR = new Intl.Collator('zh-Hans-CN', { numeric: true, sensitivity: 'base' });


// 深层默认折叠：全展开会造全量DOM且勾选遍历整树，界面卡住

// 按 FixedPath 建树，中间目录才显示正确名字
function entryShownPath(e) {
  const raw = (e && e.FixedPath && $('codepage').value) ? e.FixedPath : ((e && e.Path) || '');
  return raw.replace(/\\/g, '/');
}
function buildEntryTree(entries) {
  treeNodes = new Map();
  const root = { name: '', path: '', folder: true, entry: null, children: new Map(), _expanded: true, _parent: null };
  const expandTop = entries.length <= 200;
  for (const e of entries) {
    const full = entryShownPath(e);
    const parts = full.split('/').filter(part => part && part !== '.');
    let node = root, acc = '';
    parts.forEach((part, i) => {
      acc = acc ? acc + '/' + part : part;
      const isLast = i === parts.length - 1;
      let child = node.children.get(part);
      if (!child) {
        child = { name: part, path: acc, folder: isLast ? !!e.Folder : true,
                  entry: isLast ? e : null, children: new Map(), _expanded: expandTop && i === 0, _parent: node };
        node.children.set(part, child);
        treeNodes.set(acc, child);
      } else if (isLast && e.Folder) {
        child.folder = true; child.entry = e;
      }
      node = child;
    });
  }
  computeNodeSizes(root);
  initTreeSelection(root);
  return root;
}

// 显式栈后序（非递归）算大小并缓存，承受上千层畸形路径

function computeNodeSizes(root) {
  if (!root) return 0;
  const stack = [[root, false]];
  while (stack.length) {
    const top = stack[stack.length - 1];
    const node = top[0];
    if (!top[1]) {
      top[1] = true;                      
      for (const c of node.children.values()) stack.push([c, false]);
      continue;
    }
    stack.pop();
    let childSum = 0;
    for (const c of node.children.values()) childSum += c._size || 0;
    const own = node.entry ? (Number(node.entry.Size) || 0) : 0;
    node._size = (node.children.size ? 0 : own) + childSum;
  }
  return root._size || 0;
}
// 只收集叶子（文件名），目录自身不进入 selected/提交成员；迭代防深目录爆栈。
function treePaths(node, out) {
  const stack = [node];
  while (stack.length) {
    const n = stack.pop();
    if (n.children.size) for (const c of n.children.values()) stack.push(c);
    else if (!n.folder) out.push(n.path);
  }
  return out;
}
function allTreePaths() {
  const out = [];
  if (treeRoot) for (const c of treeRoot.children.values()) treePaths(c, out);
  return out;
}
// 建树/全选切换后一次性初始化每个节点的可选叶子数与已选数，之后勾选只做局部增量更新
function initTreeSelection(root) {
  if (listing && !(listing.selected instanceof Set)) listing.selected = new Set(listing.selected || []);
  const set = (listing && listing.selected) || new Set();
  const all = !!(listing && listing.selectAll);
  const stack = [];
  if (root) stack.push([root, false]);
  while (stack.length) {
    const top = stack[stack.length - 1];
    const node = top[0];
    if (!top[1]) {
      top[1] = true;
      for (const c of node.children.values()) stack.push([c, false]);
      continue;
    }
    stack.pop();
    if (node.children.size) {
      let total = 0, hits = 0;
      for (const c of node.children.values()) { total += c._leafTotal || 0; hits += c._checkedCount || 0; }
      node._leafTotal = total; node._checkedCount = hits;
    } else {
      const total = node.folder ? 0 : 1;
      node._leafTotal = total;
      node._checkedCount = total && (all || set.has(node.path)) ? 1 : 0;
    }
  }
  treeCountsStale = false;
}
function nodeState(node) {
  if (!node || !node._leafTotal) return 'unchecked';
  if (listing && listing.selectAll) return 'checked';
  if (treeCountsStale || !listing || !listing.selected || !listing.selected.size) return 'unchecked';
  return node._checkedCount === 0 ? 'unchecked' : (node._checkedCount === node._leafTotal ? 'checked' : 'partial');
}

function totalExtractSize() {
  if (!treeRoot) return 0;
  let total = 0;
  for (const c of treeRoot.children.values()) total += c._size || 0;
  return total;
}
function setNodeChecked(node, checked) {
  if (!listing || !node) return;
  if (!(listing.selected instanceof Set)) listing.selected = new Set(listing.selected || []);
  if (listing.selectAll) {
    listing.selected = new Set(allTreePaths());
    listing.selectAll = false;
    initTreeSelection(treeRoot);
  } else if (treeCountsStale) {
    initTreeSelection(treeRoot);
  }
  const set = listing.selected;
  const touched = [];
  const stack = [node];
  while (stack.length) {
    const n = stack.pop();
    touched.push(n);
    for (const c of n.children.values()) stack.push(c);
  }
  const old = node._checkedCount;
  for (const n of touched) {
    if (!n.children.size && !n.folder) checked ? set.add(n.path) : set.delete(n.path);
    n._checkedCount = checked ? n._leafTotal : 0;
  }
  const delta = node._checkedCount - old;
  if (delta) for (let p = node._parent; p; p = p._parent) p._checkedCount += delta;
  for (const n of touched) updateRowState(n);
  for (let p = node._parent; p; p = p._parent) updateRowState(p);
  if (filteredTree) renderTree(); else syncTreeHeader();
}

function applyRowState(row, node) {
  const sel = row && row._sel;
  if (!sel || !node) return;
  const st = nodeState(node);
  const next = st === 'checked', ind = st === 'partial';
  if (sel.checked !== next) sel.checked = next;
  if (sel.indeterminate !== ind) sel.indeterminate = ind;
}
function updateRowState(node) {
  if (node && node._row) applyRowState(node._row, node);
}
// 只同步当前可见行，不重算全树状态。
function refreshTreeChecks() {
  for (const row of $('filelist').querySelectorAll('.tree-row')) {
    applyRowState(row, treeNodes.get(row.dataset.path));
  }
  syncTreeHeader();
}

function syncTreeHeader() {
  const total = (treeRoot && treeRoot._leafTotal) || 0;
  const all = !!(listing && total && (listing.selectAll ||
    (!treeCountsStale && treeRoot._checkedCount === total)));
  const any = !!(listing && total && (listing.selectAll ||
    (!treeCountsStale && treeRoot._checkedCount > 0)));
  const selAll = $('sel-all');
  if (selAll) {
    selAll.checked = all;
    selAll.indeterminate = any && !all;
  }
  if (filteredTree) {
    const hits = flatRows.filter(([n]) => nodeState(n) === 'checked').length;
    selAll.checked = hits > 0 && hits === flatRows.length;
    selAll.indeterminate = hits > 0 && hits < flatRows.length;
  }
  syncExtractMode();
  updateSelCount();
}
function makeTreeRow(node, depth, sel) {
  const row = document.createElement('div');
  row.className = 'file-row tree-row';
  row.dataset.path = node.path;
  row.dataset.depth = depth;
  row.style.paddingLeft = (6 + Math.min(7, depth) * 16) + 'px';
  // 缓存行内引用，避免勾选/展开时再 querySelector 整树
  if (!sel) { sel = document.createElement('input'); sel.type = 'checkbox'; }
  const emptyDir = node.folder && !node._leafTotal;
  sel.disabled = !!emptyDir;
  sel.setAttribute('aria-label', '选择 ' + node.name);
  const st = nodeState(node);
  sel.checked = st === 'checked'; sel.indeterminate = st === 'partial';
  sel.onchange = () => setNodeChecked(node, sel.checked);
  row.appendChild(sel);
  const tog = document.createElement('span'); tog.className = 'tree-toggle';
  if (node.children.size) {
    tog.textContent = node._expanded ? '▾' : '▸';
    tog.setAttribute('role', 'button');
    tog.setAttribute('tabindex', '0');
    tog.setAttribute('aria-label', (node._expanded ? '折叠 ' : '展开 ') + node.name);
    tog.onclick = () => toggleTreeNode(node);
    tog.onkeydown = (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleTreeNode(node); }
    };
  }
  row.appendChild(tog);
  const name = document.createElement('span');
  name.className = 'file-name' + (node.folder ? ' folder' : '') + (node.entry && node.entry.Garbled ? ' bad' : '');
  name.textContent = filteredTree ? node.path : node.name;
  
  name.title = node.path || node.name;
  name.onclick = () => { if (node.children.size) return toggleTreeNode(node); if (sel.disabled) return; sel.checked = !sel.checked; sel.onchange(); };
  row.appendChild(name);
  row.appendChild(pathDetails(name.title));
  const sz = document.createElement('span'); sz.className = 'file-size muted';
  sz.textContent = humanSize(node._size || 0);
  row.appendChild(sz);
  row._sel = sel;
  node._row = row;
  return row;
}

let flatRows = [], filteredTree = false, firstRow = -1;
const ROW_HEIGHT = 46;
function sortKids(node) {
  const order = $('tree-sort').value;
  // 子节点集合与 _size 在构建后不变：同一排序方式的子列表缓存复用，避免每次展开/勾选全量重排
  if (node._sorted && node._sorted.order === order && node._sorted.size === node.children.size) {
    return node._sorted.list;
  }
  const ext = n => n.name.split('.').pop();
  const list = [...node.children.values()].sort((a,b) =>
    Number(!!b.folder) - Number(!!a.folder) ||
    (order === 'size' ? b._size - a._size : order === 'type' ? NAME_COLLATOR.compare(ext(a), ext(b)) : 0) ||
    NAME_COLLATOR.compare(a.name,b.name));
  node._sorted = { order, size: node.children.size, list };
  return list;
}
function toggleTreeNode(node) {
  node._expanded = !node._expanded;
  renderTree();
}
function paintTree() {
  const fl = $('filelist');
  const start = Math.max(0, Math.min(flatRows.length - 48, Math.floor(fl.scrollTop / ROW_HEIGHT) - 12));
  if (firstRow === start) return;
  firstRow = start;
  const stop = Math.min(flatRows.length, start + Math.max(48, Math.ceil(fl.clientHeight / ROW_HEIGHT) + 24));
  const spacer = n => {
    const el = document.createElement('div');
    el.className = 'tree-pad';
    el.style.height = n * ROW_HEIGHT + 'px';
    return el;
  };
  for (const row of fl.querySelectorAll('.tree-row')) {
    const node = treeNodes.get(row.dataset.path);
    if (node) node._row = null;
  }
  const fragment = document.createDocumentFragment();
  if (start) fragment.append(spacer(start));
  for (let i = start; i < stop; i++) fragment.append(makeTreeRow(...flatRows[i]));
  if (stop < flatRows.length) fragment.append(spacer(flatRows.length - stop));
  if (!flatRows.length) fragment.append('没有匹配的文件');
  fl.replaceChildren(fragment);
}
function renderTree(reset = false) {
  if (!treeRoot) return;
  const fl = $('filelist');
  const term = $('tree-search').value.trim().toLowerCase();
  const only = $('tree-only').checked;
  filteredTree = !!(term || only);
  flatRows = []; firstRow = -1;
  const stack = [...sortKids(treeRoot)].reverse().map(n => [n,0]);
  while (stack.length) {
    const [node, depth] = stack.pop();
    if (!filteredTree) flatRows.push([node,depth]);
    else if (!node.folder && node.path.toLowerCase().includes(term) && (!only || nodeState(node) === 'checked')) {
      flatRows.push([node,0]);
    }
    if (node.children.size && (filteredTree || node._expanded)) {
      for (const c of [...sortKids(node)].reverse()) stack.push([c,depth+1]);
    }
  }
  $('select-label').textContent = filteredTree ? '全选结果' : '全选';
  if (reset) fl.scrollTop = 0;
  paintTree();
  syncTreeHeader();
}
$('filelist').onscroll = () => { if (treeRoot) paintTree(); };
$('tree-search').oninput = $('tree-sort').onchange = $('tree-only').onchange = () => {
  clearTimeout(searchDelay);
  const current = listing;
  if (!listing?.paged) {
    // 本地过滤同样短防抖，避免每个字符都全树遍历重建；排序/勾选单次事件几乎无感
    searchDelay = setTimeout(() => { if (current === listing) renderTree(true); }, 120);
    return;
  }
  searchDelay = setTimeout(() => { if (current === listing) loadPage(0); }, 200);
};
for (const id of ['tree-expand','tree-collapse']) $(id).onclick = () => {
  for (const node of treeNodes.values()) node._expanded = id === 'tree-expand';
  $('tree-search').value = '';
  $('tree-only').checked = false;
  renderTree(true);
};

function renderListing() {
  clearTimeout(searchDelay);
  $('pages').hidden = !listing?.paged;
  $('tree-expand').hidden = $('tree-collapse').hidden = !!listing?.paged;
  if (!listing) {
    syncListCardMode();
    flatRows = []; filteredTree = false;
    treeRoot = null;
    treeNodes = new Map();
    treeCountsStale = false;
    $('panel-extract').classList.remove('compact-source');
    $('filelist').innerHTML = '';
    $('list-summary').textContent = '';
    syncExtractMode();
    $('sel-count').textContent = '';
    return;
  }
  if (!(listing.selected instanceof Set)) listing.selected = new Set(listing.selected || []);
  // 仅列表原隐藏时滚动，避免打断当前位置
  const justOpened = $('list-card').hidden;
  syncListCardMode();
  if (justOpened) {
    requestAnimationFrame(() => {
      const card = $('list-card');
      if (card && card.scrollIntoView) card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
  }
  const fmt = listing.format ? (' · ' + listing.format.toUpperCase()) : (listing.zip ? ' · ZIP' : '');
  // 先定编码再建树，否则会按乱码路径建树
  if (listing.guessedCodepage && !$('codepage').value) {
    $('codepage').value = listing.guessedCodepage;
    toast(`检测到非 UTF-8 文件名，已按 ${listing.guessedCodepage.toUpperCase()} 还原`);
  } else if (listing.suggestCodepage && !$('codepage').value) {
    toast('检测到乱码文件名，可在「文件名编码」里选择 GBK 后重新打开');
  }
  $('tree-search').value = '';
  $('tree-only').checked = false;
  $('fallback-note').hidden = !listing.fromSuffix;
  if (listing.paged) {
    treeRoot = null;
    treeNodes.clear();
    flatRows = [];
    $('tree-sort').value = 'name';
    $('panel-extract').classList.add('compact-source');
    $('list-summary').textContent = listing.count + ' 项' + fmt + ' · 分页浏览文件';
    listing.exclude = true;
    listing.selectedBytes = listing.totalBytes;
    drawPage();
    updateDestination();
    return;
  }
  treeRoot = buildEntryTree(listing.entries);
  $('panel-extract').classList.add('compact-source');
  updateDestination();
  const total = totalExtractSize();
  const sizeText = total ? ' · 解压后共 ' + humanSize(total) : '';
  $('list-summary').textContent = `${listing.count} 项${fmt}${sizeText}`;
  renderTree(true);
}

function updateSelCount() {
  let n = 0;
  if (listing) {
    if (listing.selectAll) n = (treeRoot && treeRoot._leafTotal) || 0;
    else if (listing.selected) n = listing.selected instanceof Set ? listing.selected.size : listing.selected.length;
  }
  let size = 0;
  if (listing?.selectAll) size = totalExtractSize();
  else if (listing) for (const p of listing.selected || []) size += treeNodes.get(p)?._size || 0;
  $('sel-count').textContent = '已选 ' + n + ' / ' + (treeRoot?._leafTotal || 0) + ' 项 · ' + humanSize(size);
}
$('sel-all').onchange = () => {
  if (listing?.paged) {
    listing.selected.clear();
    listing.exclude = $('sel-all').checked;
    listing.selectedBytes = listing.exclude ? listing.totalBytes : 0;
    drawPage();
    if ($('tree-only').checked) loadPage(0);
    return;
  }
  if (!listing || !treeRoot) return;
  const checked = $('sel-all').checked;
  if (filteredTree) {
    if (listing.selectAll) listing.selected = new Set(allTreePaths());
    listing.selectAll = false;
    for (const [n] of flatRows) checked ? listing.selected.add(n.path) : listing.selected.delete(n.path);
    initTreeSelection(treeRoot);
    renderTree();
    return;
  }
  listing.selected = new Set();
  listing.selectAll = checked;
  treeCountsStale = !checked;
  refreshTreeChecks();
};


function pathDetails(path) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'ghost path-details';
  btn.textContent = '…';
  btn.title = '查看完整路径';
  btn.onclick = () => showAlert(btn.title, path);
  return btn;
}

let searchDelay;
async function loadPage(offset) {
  const current = listing;
  const request = current.pageRequest = {};
  const only = $('tree-only').checked;
  try {
    const page = await api('/api/list-page','POST',{
      path: current.path, listingId: current.listingId, offset,
      query: $('tree-search').value, sort: $('tree-sort').value, only,
      exclude: current.exclude, ids: only ? [...current.selected] : []
    });
    if (current !== listing || request !== current.pageRequest) return;
    Object.assign(current, {entries:page.entries, offset:page.offset, matched:page.matched});
    drawPage();
    $('filelist').scrollTop = 0;
  } catch (err) {
    if (listing === current && request === current.pageRequest) showAlert('分页加载失败',err.message);
  }
}
function drawPage() {
  const {offset, entries, matched, fileCount, selected, exclude} = listing;
  const chosen = e => selected.has(e.memberId) !== exclude;
  const fl = $('filelist');
  const frag = document.createDocumentFragment();
  const toggle = $('page-toggle');
  const update = () => {
    const n = exclude ? fileCount - selected.size : selected.size;
    listing.selectAll = n === fileCount;
    listing.empty = !n;
    $('select-label').textContent = '全选整个包';
    $('sel-all').checked = listing.selectAll;
    $('sel-all').indeterminate = n > 0 && !listing.selectAll;
    $('sel-count').textContent = '已选 ' + n + ' / ' + fileCount + ' 项 · ' + humanSize(listing.selectedBytes);
    toggle.textContent = entries.length && entries.every(chosen) ? '取消本页' : '选择本页';
    syncExtractMode();
  };
  function change(e, checked) {
    if (chosen(e) === checked) return;
    if (checked !== exclude) selected.add(e.memberId);
    else selected.delete(e.memberId);
    listing.selectedBytes += checked ? e.Size : -e.Size;
  }
  for (const e of entries) {
    const row = document.createElement('div');
    row.className = 'tree-row file-row';
    const box = document.createElement('input');
    box.type = 'checkbox';
    box.checked = chosen(e);
    box.setAttribute('aria-label',e.Path);
    box.onchange = () => {
      change(e, box.checked);
      update();
      if ($('tree-only').checked) loadPage(offset);
    };
    const name = document.createElement('span');
    name.className = 'file-name';
    name.textContent = name.title = e.Path;
    name.onclick = () => box.click();
    const size = document.createElement('span');
    size.className = 'file-size muted';
    size.textContent = humanSize(e.Size);
    row.append(box,name,pathDetails(e.Path),size);
    frag.appendChild(row);
  }
  fl.replaceChildren(frag);
  toggle.disabled = !entries.length;
  toggle.onclick = () => {
    const check = !entries.every(chosen);
    for (const e of entries) change(e, check);
    drawPage();
    if ($('tree-only').checked) loadPage(offset);
  };
  $('page-prev').disabled = !offset;
  $('page-next').disabled = offset + entries.length >= matched;
  $('page-prev').onclick = () => loadPage(offset - 200);
  $('page-next').onclick = () => loadPage(offset + 200);
  $('page-range').textContent = matched ? (offset + 1) + '–' + (offset + entries.length) + ' / ' + matched : '无匹配文件';
  update();
}
