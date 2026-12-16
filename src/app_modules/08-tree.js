// —— 职责：成员树构建、勾选态与渲染 ——
let treeRoot = null;
let treeNodeCount = 0;      // 全树节点数（不含虚拟根），建树时一次算好
let treeStates = new Map(); // 最近一次渲染的勾选态缓存，展开/折叠时直接复用
// 名称排序的 collator 复用：万级成员每次渲染都新建 Collator 太贵。
const NAME_COLLATOR = new Intl.Collator('zh-Hans-CN', { numeric: true, sensitivity: 'base' });

// 由扁平成员建树，中间目录按路径推断。
// _expanded 只给顶层目录，深层默认折叠：几万条成员的包若全展开，一次就造出
// 全量 DOM 且每次勾选都要遍历整棵树，界面会直接卡住。
function buildEntryTree(entries) {
  const root = { name: '', path: '', folder: true, entry: null, children: new Map(), _expanded: true };
  for (const e of entries) {
    const full = (e.Path || '').replace(/\\/g, '/');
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

// 自底向上算每个节点的解压后大小并缓存，避免逐行重复递归。条目自带非零 Size 就用它，
// 否则累加子目录。用显式栈后序遍历（非递归），以承受上千层畸形路径。
function computeNodeSizes(root) {
  if (!root) return 0;
  let nodes = 0;
  const stack = [[root, false]];
  while (stack.length) {
    const top = stack[stack.length - 1];
    const node = top[0];
    if (!top[1]) {
      top[1] = true;                      // 标记为已展开子节点
      for (const c of node.children.values()) stack.push([c, false]);
      continue;
    }
    stack.pop();
    nodes++;
    let childSum = 0;
    for (const c of node.children.values()) childSum += c._size || 0;
    const own = node.entry ? (Number(node.entry.Size) || 0) : 0;
    node._size = own || childSum;
  }
  treeNodeCount = Math.max(0, nodes - 1);
  return root._size || 0;
}
// 收集节点及其全部子孙路径。迭代版本：递归在深目录上会爆栈。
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
// 后序遍历一次算出全树勾选态（路径→状态），避免每行重复走子树；
// 用显式栈而非递归，深目录也不会打爆调用栈。目录直接勾选即视为整支选中。
function allTreeStates(selectedSet) {
  const set = selectedSet || new Set(listing.selected);
  const states = new Map();
  if (!treeRoot) return states;
  // 栈元素：[节点, 已展开子节点?, 累计总数, 命中数]
  const stack = [];
  for (const c of treeRoot.children.values()) stack.push([c, false, 1, set.has(c.path) ? 1 : 0]);
  while (stack.length) {
    const top = stack[stack.length - 1];
    const node = top[0];
    if (!top[1]) {
      top[1] = true;
      for (const c of node.children.values()) {
        stack.push([c, false, 1, set.has(c.path) ? 1 : 0]);
      }
      continue;
    }
    stack.pop();
    let total = top[2], hits = top[3];
    for (const c of node.children.values()) {
      // 子节点已在弹出时把结果写到 map 里，这里按累计值取回。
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
  const e = node.entry;
  if (e && e.FixedPath && $('codepage').value) {
    const parts = e.FixedPath.split('/').filter(Boolean);
    return parts[parts.length - 1] || node.name;
  }
  return node.name;
}
function nodeSize(node) {
  // 建树时已自底向上算好并缓存，这里直接读取，避免逐行重复递归子树。
  return node._size || 0;
}
// 包内所有条目的解压后总大小，与每行显示口径一致。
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
  // 只改受影响节点的勾选态，避免大包里每次点击都全树重建。
  refreshTreeChecks();
}
// 把 DOM 中每行的勾选态同步到 listing.selected（全选/半选、解压按钮、计数也一并刷新）。
// states/total 可由调用方传入，避免重复做全树遍历与 allTreePaths 的数组分配。
function refreshTreeChecks(states, total) {
  states = states || allTreeStates();
  treeStates = states;
  for (const row of $('filelist').querySelectorAll('.tree-row')) {
    const st = states.get(row.dataset.path);
    if (!st) continue;
    const sel = row._sel;
    if (!sel) continue;
    sel.checked = st === 'checked'; sel.indeterminate = st === 'partial';
  }
  syncTreeHeader(total);
}
// 全选框、解压按钮与计数：与行勾选分离，建树后只调一次。
function syncTreeHeader(total) {
  const n = total == null ? treeNodeCount : total;
  const selCount = (listing && listing.selected || []).length;
  const selAll = $('sel-all');
  if (selAll) {
    selAll.checked = n > 0 && selCount >= n;
    selAll.indeterminate = selCount > 0 && selCount < n;
  }
  $('btn-extract').disabled = !listing || !listing.entries || !listing.entries.length;
  updateSelCount();
}
function makeTreeRow(node, depth, states, sel) {
  const row = document.createElement('div');
  row.className = 'file-row tree-row';
  row.dataset.path = node.path;
  row.dataset.depth = depth;
  row.style.paddingLeft = (6 + depth * 16) + 'px';
  // 缓存行内引用：勾选与展开时不必再 querySelector 整棵树。
  if (!sel) { sel = document.createElement('input'); sel.type = 'checkbox'; }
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
  // 超长名字折行，悬停显示全路径。
  name.title = node.path || displayName(node);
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

// 展开/折叠单个目录只重画它的子树，几万条成员时不必整棵树重建。
// 勾选态不受展开影响，直接复用最近一次缓存，不再 O(全树) 重算。
function toggleTreeNode(node) {
  node._expanded = !node._expanded;
  const fl = $('filelist');
  const row = node._row;
  if (!row || !fl.contains(row)) { renderTree(); return; }
  const depth = Number(row.dataset.depth || 0);
  // 移除紧随其后、深度更大的行，即该节点的原子树。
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

// 迭代渲染：显式栈代替递归，深度不再受调用栈限制；
// 先攒进 DocumentFragment 再一次性入 DOM，减少重排次数。
function renderTree() {
  const fl = $('filelist'); const top = fl.scrollTop;
  fl.innerHTML = '';
  const states = allTreeStates();
  treeStates = states;
  const frag = document.createDocumentFragment();
  // 栈元素：[节点, 深度]；push 顺序反转后即为显示顺序。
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
  // 全选框跟随实际勾选，部分选中时半选。
  syncTreeHeader();
}

function renderListing() {
  if (!listing) {
    $('list-card').hidden = true;
    treeRoot = null;
    $('filelist').innerHTML = '';
    $('list-summary').textContent = '';
    $('btn-extract').disabled = true;
    $('sel-count').textContent = '未选择时解压全部内容';
    return;
  }
  listing.selected = listing.selected || [];
  // 仅在列表原隐藏时滚动，不打断当前位置。
  const justOpened = $('list-card').hidden;
  $('list-card').hidden = false;
  if (justOpened) {
    requestAnimationFrame(() => {
      const card = $('list-card');
      if (card && card.scrollIntoView) card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    });
  }
  const fmt = listing.format ? (' · ' + listing.format.toUpperCase()) : (listing.zip ? ' · ZIP' : '');
  treeRoot = buildEntryTree(listing.entries);
  const total = totalExtractSize();
  const sizeText = total ? ' · 解压后共 ' + humanSize(total) : '';
  $('list-summary').textContent = `${listing.count} 项${fmt}${sizeText}`;
  renderTree();
  if (listing.guessedCodepage && !$('codepage').value) {
    $('codepage').value = listing.guessedCodepage;
    toast(`检测到非 UTF-8 文件名，已按 ${listing.guessedCodepage.toUpperCase()} 还原`);
  } else if (listing.suggestCodepage && !$('codepage').value) {
    toast('检测到乱码文件名，可在「文件名编码」里选择 GBK 后重新打开');
  }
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
