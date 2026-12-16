// —— 职责：成员树构建、勾选态与渲染 ——
let treeRoot = null;
let treeStates = new Map(); 
// 复用 Collator，万级成员每次新建太贵
const NAME_COLLATOR = new Intl.Collator('zh-Hans-CN', { numeric: true, sensitivity: 'base' });


// 深层默认折叠：全展开会造全量DOM且勾选遍历整树，界面卡住

// 按 FixedPath 建树，中间目录才显示正确名字
function entryShownPath(e) {
  const raw = (e && e.FixedPath && $('codepage').value) ? e.FixedPath : ((e && e.Path) || '');
  return raw.replace(/\\/g, '/');
}
function buildEntryTree(entries) {
  const root = { name: '', path: '', folder: true, entry: null, children: new Map(), _expanded: true };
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
                  entry: isLast ? e : null, children: new Map(), _expanded: i === 0 };
        node.children.set(part, child);
      } else if (isLast && e.Folder) {
        child.folder = true; child.entry = e;
      }
      node = child;
    });
  }
  computeNodeSizes(root);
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
    node._size = own || childSum;
  }
  return root._size || 0;
}
// 用迭代版，递归在深目录会爆栈
function treePaths(node, out) {
  const stack = [node];
  while (stack.length) {
    const n = stack.pop();
    out.push(n.path);
    for (const c of n.children.values()) stack.push(c);
  }
  return out;
}
function allTreePaths() {
  const out = [];
  if (treeRoot) for (const c of treeRoot.children.values()) treePaths(c, out);
  return out;
}
// 显式栈后序遍历算全树勾选态：避免重复走子树、深目录爆栈

function allTreeStates(selectedSet) {
  const set = selectedSet || new Set(listing.selected);
  const states = new Map();
  if (!treeRoot) return states;
  
  const stack = [];
  
  const base = (n) => (n.children.size ? 0 : 1);
  for (const c of treeRoot.children.values()) {
    const u = base(c);
    stack.push([c, false, u, (u && set.has(c.path)) ? 1 : 0]);
  }
  while (stack.length) {
    const top = stack[stack.length - 1];
    const node = top[0];
    if (!top[1]) {
      top[1] = true;
      for (const c of node.children.values()) {
        const u = base(c);
        stack.push([c, false, u, (u && set.has(c.path)) ? 1 : 0]);
      }
      continue;
    }
    stack.pop();
    let total = top[2], hits = top[3];
    for (const c of node.children.values()) {
      
      total += c._treeTotal || 0;
      hits += c._treeHits || 0;
    }
    node._treeTotal = total; node._treeHits = hits;
    states.set(node.path, hits === 0 ? 'unchecked' : (hits === total ? 'checked' : 'partial'));
  }
  return states;
}
function treeCheckedState(node, states) {
  return states.get(node.path) || 'unchecked';
}
function displayName(node) {
  return node.name;
}
function displayPath(node) {
  return node.path || displayName(node);
}
function nodeSize(node) {
  // 读建树时缓存的大小，避免逐行重复递归
  return node._size || 0;
}

function totalExtractSize() {
  if (!treeRoot) return 0;
  let total = 0;
  for (const c of treeRoot.children.values()) total += nodeSize(c);
  return total;
}
function setNodeChecked(node, checked) {
  const paths = treePaths(node, []);
  const set = new Set(listing.selected);
  for (const p of paths) checked ? set.add(p) : set.delete(p);
  // 7-Zip 收到目录名会展开整棵子树。只有所有子项都选中时才提交目录名。
  const parents = [];
  let current = treeRoot;
  for (const part of node.path.split('/')) {
    if (current !== treeRoot) parents.push(current);
    current = current.children.get(part);
  }
  for (const parent of parents.reverse()) {
    if (checked && [...parent.children.values()].every(c => set.has(c.path))) set.add(parent.path);
    else set.delete(parent.path);
  }
  listing.selected = [...set];
  // 只更新受影响节点，避免大包每次点击全树重建
  refreshTreeChecks();
}

// states 可由调用方传入，避免重复全树遍历与分配
function refreshTreeChecks(states) {
  states = states || allTreeStates();
  treeStates = states;
  for (const row of $('filelist').querySelectorAll('.tree-row')) {
    const st = states.get(row.dataset.path);
    if (!st) continue;
    const sel = row._sel;
    if (!sel) continue;
    sel.checked = st === 'checked'; sel.indeterminate = st === 'partial';
  }
  syncTreeHeader();
}

function syncTreeHeader() {
  const states = treeStates;
  let all = states.size > 0, any = false;
  for (const st of states.values()) {
    if (st !== 'checked') all = false;
    if (st !== 'unchecked') any = true;
  }
  const selAll = $('sel-all');
  if (selAll) {
    selAll.checked = all;
    selAll.indeterminate = any && !all;
  }
  syncExtractMode();
  updateSelCount();
}
function makeTreeRow(node, depth, states, sel) {
  const row = document.createElement('div');
  row.className = 'file-row tree-row';
  row.dataset.path = node.path;
  row.dataset.depth = depth;
  row.style.paddingLeft = (6 + depth * 16) + 'px';
  // 缓存行内引用，避免勾选/展开时再 querySelector 整树
  if (!sel) { sel = document.createElement('input'); sel.type = 'checkbox'; }
  sel.setAttribute('aria-label', '选择 ' + displayName(node));
  const st = treeCheckedState(node, states);
  sel.checked = st === 'checked'; sel.indeterminate = st === 'partial';
  sel.onchange = () => setNodeChecked(node, sel.checked);
  row.appendChild(sel);
  const tog = document.createElement('span'); tog.className = 'tree-toggle';
  if (node.children.size) {
    tog.textContent = node._expanded ? '▾' : '▸';
    tog.setAttribute('role', 'button');
    tog.setAttribute('tabindex', '0');
    tog.setAttribute('aria-label', (node._expanded ? '折叠 ' : '展开 ') + displayName(node));
    tog.onclick = () => toggleTreeNode(node);
    tog.onkeydown = (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleTreeNode(node); }
    };
  }
  row.appendChild(tog);
  const name = document.createElement('span');
  name.className = 'file-name' + (node.folder ? ' folder' : '') + (node.entry && node.entry.Garbled ? ' bad' : '');
  name.textContent = displayName(node);
  
  name.title = displayPath(node);
  name.onclick = () => { sel.checked = !sel.checked; sel.onchange(); };
  row.appendChild(name);
  const sz = document.createElement('span'); sz.className = 'file-size muted';
  sz.textContent = humanSize(nodeSize(node));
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
  const fl = $('filelist');
  const row = node._row;
  if (!row || !fl.contains(row)) { renderTree(); return; }
  const depth = Number(row.dataset.depth || 0);
  
  let next = row.nextElementSibling;
  while (next && next.classList.contains('tree-row') && Number(next.dataset.depth) > depth) {
    const victim = next; next = next.nextElementSibling; victim.remove();
  }
  const tog = row.querySelector('.tree-toggle');
  if (tog) {
    tog.textContent = node._expanded ? '▾' : '▸';
    tog.setAttribute('aria-label', (node._expanded ? '折叠 ' : '展开 ') + displayName(node));
  }
  if (!node._expanded || !node.children.size) return;
  const frag = document.createDocumentFragment();
  const stack = [];
  for (const c of sortKids(node).reverse()) stack.push([c, depth + 1]);
  while (stack.length) {
    const [n, d] = stack.pop();
    frag.appendChild(makeTreeRow(n, d, treeStates));
    if (n.children.size && n._expanded) {
      for (const c of sortKids(n).reverse()) stack.push([c, d + 1]);
    }
  }
  if (next) fl.insertBefore(frag, next); else fl.appendChild(frag);
}

// 显式栈代替递归防深目录爆栈；先攒 DocumentFragment 再入 DOM 减少重排

function renderTree() {
  const fl = $('filelist'); const top = fl.scrollTop;
  fl.innerHTML = '';
  const states = allTreeStates();
  treeStates = states;
  const frag = document.createDocumentFragment();
  
  const stack = [];
  for (const c of sortKids(treeRoot).reverse()) stack.push([c, 0]);
  while (stack.length) {
    const [node, depth] = stack.pop();
    frag.appendChild(makeTreeRow(node, depth, states));
    if (node.children.size && node._expanded) {
      for (const c of sortKids(node).reverse()) stack.push([c, depth + 1]);
    }
  }
  fl.appendChild(frag);
  fl.scrollTop = top;
  
  syncTreeHeader();
}

function renderListing() {
  if (!listing) {
    syncListCardMode();
    treeRoot = null;
    $('filelist').innerHTML = '';
    $('list-summary').textContent = '';
    syncExtractMode();
    $('sel-count').textContent = '未选择时解压全部内容';
    return;
  }
  listing.selected = listing.selected || [];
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
  const n = (listing && listing.selected) ? listing.selected.length : 0;
  $('sel-count').textContent = n ? `已选 ${n} 项` : '未选择时解压全部内容';
}
$('sel-all').onchange = () => {
  if (!listing || !treeRoot) return;
  listing.selected = $('sel-all').checked ? allTreePaths() : [];
  refreshTreeChecks();
};
