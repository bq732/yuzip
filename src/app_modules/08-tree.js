// —— 职责：成员树构建、勾选态与渲染 ——
let treeRoot = null;
let treeNodes = new Map();
let treeCountsStale = false;
// 大目录窗口化渲染：超过阈值时只挂载视口附近的行，固定行高 + 上下占位撑起滚动高度。
const TREE_VIRTUAL_THRESHOLD = 600;
const TREE_WINDOW_BUFFER = 12;
let treeFlat = [];
let treeVirtual = false;
let treeWinStart = -1;
let treeWinEnd = -1;
let treeScrollRaf = 0;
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
    const parts = full.split('/').filter(Boolean);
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
  syncTreeHeader();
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
  syncExtractMode();
  updateSelCount();
}
function makeTreeRow(node, depth) {
  const row = document.createElement('div');
  row.className = 'file-row tree-row';
  row.dataset.path = node.path;
  row.dataset.depth = depth;
  row.style.paddingLeft = (6 + depth * 16) + 'px';
  // 缓存行内引用，避免勾选/展开时再 querySelector 整树
  const sel = document.createElement('input'); sel.type = 'checkbox';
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
  name.textContent = node.name;
  
  name.title = node.path || node.name;
  name.onclick = () => { if (sel.disabled) return; sel.checked = !sel.checked; sel.onchange(); };
  row.appendChild(name);
  const sz = document.createElement('span'); sz.className = 'file-size muted';
  sz.textContent = humanSize(node._size || 0);
  row.appendChild(sz);
  row._sel = sel;
  node._row = row;
  return row;
}

function sortKids(node) {
  const kids = [...node.children.values()];
  kids.sort((a, b) => (b.folder - a.folder) || NAME_COLLATOR.compare(a.name, b.name));
  return kids;
}

// 只重画该子树、复用勾选缓存，避免几万条时整树重建/O(全树)重算

function toggleTreeNode(node) {
  node._expanded = !node._expanded;
  if (treeVirtual) { renderTree(); return; }
  const fl = $('filelist');
  const row = node._row;
  if (!row || !fl.contains(row)) { renderTree(); return; }
  // 普通渲染下展开后若可见行数跨过阈值，切到窗口化，别一次性挂满整棵树
  if (node._expanded && treeNodes.size > TREE_VIRTUAL_THRESHOLD &&
      flattenVisibleTree().length > TREE_VIRTUAL_THRESHOLD) {
    renderTree();
    return;
  }
  const depth = Number(row.dataset.depth || 0);
  
  let next = row.nextElementSibling;
  while (next && next.classList.contains('tree-row') && Number(next.dataset.depth) > depth) {
    const victim = next; next = next.nextElementSibling; victim.remove();
  }
  const tog = row.querySelector('.tree-toggle');
  if (tog) {
    tog.textContent = node._expanded ? '▾' : '▸';
    tog.setAttribute('aria-label', (node._expanded ? '折叠 ' : '展开 ') + node.name);
  }
  if (!node._expanded || !node.children.size) return;
  const frag = document.createDocumentFragment();
  const stack = [];
  for (const c of sortKids(node).reverse()) stack.push([c, depth + 1]);
  while (stack.length) {
    const [n, d] = stack.pop();
    frag.appendChild(makeTreeRow(n, d));
    if (n.children.size && n._expanded) {
      for (const c of sortKids(n).reverse()) stack.push([c, d + 1]);
    }
  }
  if (next) fl.insertBefore(frag, next); else fl.appendChild(frag);
}

// 显式栈代替递归防深目录爆栈；先攒 DocumentFragment 再入 DOM 减少重排

function flattenVisibleTree() {
  const out = [];
  if (!treeRoot) return out;
  const stack = [];
  for (const c of sortKids(treeRoot).reverse()) stack.push([c, 0]);
  while (stack.length) {
    const [node, depth] = stack.pop();
    out.push([node, depth]);
    if (node.children.size && node._expanded) {
      for (const c of sortKids(node).reverse()) stack.push([c, depth + 1]);
    }
  }
  return out;
}

function treeRowHeight(fl) {
  const css = getComputedStyle(fl).getPropertyValue('--tree-row-h');
  const n = parseFloat(css);
  return n > 0 ? n : 36;
}

// 按滚动位置只渲染窗口内可见行；上下占位块保持总滚动高度与行号对齐。
function renderTreeWindow(force) {
  const fl = $('filelist');
  const len = treeFlat.length;
  if (!treeVirtual) return;
  const rowH = treeRowHeight(fl);
  const viewH = fl.clientHeight || 320;
  const totalH = len * rowH;
  const maxTop = Math.max(0, totalH - viewH);
  const top = Math.min(Math.max(0, fl.scrollTop), maxTop);
  let start = Math.max(0, Math.floor(top / rowH) - TREE_WINDOW_BUFFER);
  let end = Math.min(len, Math.ceil((top + viewH) / rowH) + TREE_WINDOW_BUFFER);
  if (start > len) start = len;
  if (end < start) end = start;
  if (!force && start === treeWinStart && end === treeWinEnd) return;
  treeWinStart = start; treeWinEnd = end;
  const frag = document.createDocumentFragment();
  if (start > 0) {
    const pad = document.createElement('div');
    pad.className = 'tree-pad';
    pad.style.height = (start * rowH) + 'px';
    frag.appendChild(pad);
  }
  for (let i = start; i < end; i++) {
    const [node, depth] = treeFlat[i];
    frag.appendChild(makeTreeRow(node, depth));
  }
  if (end < len) {
    const pad = document.createElement('div');
    pad.className = 'tree-pad';
    pad.style.height = ((len - end) * rowH) + 'px';
    frag.appendChild(pad);
  }
  fl.replaceChildren(frag);
  if (fl.scrollTop !== top) fl.scrollTop = top;
}

function onTreeScroll() {
  if (!treeVirtual || treeScrollRaf) return;
  treeScrollRaf = requestAnimationFrame(() => {
    treeScrollRaf = 0;
    if (treeVirtual) renderTreeWindow(false);
  });
}

function renderTree() {
  const fl = $('filelist'); const top = fl.scrollTop;
  treeFlat = flattenVisibleTree();
  treeVirtual = treeFlat.length > TREE_VIRTUAL_THRESHOLD;
  fl.classList.toggle('tree-virtual', treeVirtual);
  if (!treeVirtual) {
    fl.innerHTML = '';
    const frag = document.createDocumentFragment();
    for (const [node, depth] of treeFlat) frag.appendChild(makeTreeRow(node, depth));
    fl.appendChild(frag);
    fl.scrollTop = top;
  } else {
    treeWinStart = -1; treeWinEnd = -1;
    renderTreeWindow(true);
  }
  syncTreeHeader();
}

function renderListing() {
  if (!listing) {
    syncListCardMode();
    treeRoot = null;
    treeNodes = new Map();
    treeCountsStale = false;
    treeFlat = []; treeVirtual = false;
    $('filelist').classList.remove('tree-virtual');
    $('filelist').innerHTML = '';
    $('list-summary').textContent = '';
    syncExtractMode();
    $('sel-count').textContent = '未选择时解压全部内容';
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
  treeRoot = buildEntryTree(listing.entries);
  const total = totalExtractSize();
  const sizeText = total ? ' · 解压后共 ' + humanSize(total) : '';
  $('list-summary').textContent = `${listing.count} 项${fmt}${sizeText}`;
  renderTree();
}

function updateSelCount() {
  let n = 0;
  if (listing) {
    if (listing.selectAll) n = (treeRoot && treeRoot._leafTotal) || 0;
    else if (listing.selected) n = listing.selected instanceof Set ? listing.selected.size : listing.selected.length;
  }
  $('sel-count').textContent = n ? `已选 ${n} 项` : '未选择时解压全部内容';
}
$('sel-all').onchange = () => {
  if (!listing || !treeRoot) return;
  const checked = $('sel-all').checked;
  listing.selected = new Set();
  listing.selectAll = checked;
  treeCountsStale = !checked;
  refreshTreeChecks();
};

// 虚拟列表滚动/尺寸变化时重算窗口；无虚拟列表时零开销。
{
  const fl = $('filelist');
  if (fl) fl.addEventListener('scroll', onTreeScroll, { passive: true });
  if (typeof window !== 'undefined' && window.addEventListener) {
    window.addEventListener('resize', () => {
      if (treeVirtual) { treeWinStart = -1; treeWinEnd = -1; renderTreeWindow(true); }
    });
  }
}
