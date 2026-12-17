// 大目录树窗口化渲染：验证只挂载视口附近的行、占位高度和勾选态随滚动同步。
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

class El {
  constructor(tag, doc) {
    this.tagName = tag; this.doc = doc; this.children = []; this.parentEl = null;
    this._className = ''; this.dataset = {}; this.style = {}; this.attrs = {};
    this.scrollTop = 0; this.clientHeight = 300; this.checked = false; this.indeterminate = false;
    this.disabled = false; this.textContent = ''; this._listeners = {};
    const self = this;
    this.classList = {
      add(c) { const s = self._classes(); s.add(c); self._setClasses(s); },
      remove(c) { const s = self._classes(); s.delete(c); self._setClasses(s); },
      contains(c) { return self._classes().has(c); },
      toggle(c, force) { const s = self._classes(); const on = force === undefined ? !s.has(c) : !!force; if (on) s.add(c); else s.delete(c); self._setClasses(s); return on; },
    };
  }
  _classes() { return new Set(this._className.split(/\s+/).filter(Boolean)); }
  _setClasses(s) { this._className = [...s].join(' '); }
  get className() { return this._className; }
  set className(v) { this._setClasses(new Set(String(v).split(/\s+/).filter(Boolean))); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  addEventListener() {}
  appendChild(node) {
    if (node && node.isFragment) { for (const c of [...node.children]) this.appendChild(c); return node; }
    if (node) { node.parentEl = this; this.children.push(node); }
    return node;
  }
  insertBefore(node, next) {
    const nodes = node && node.isFragment ? [...node.children] : [node];
    let idx = this.children.indexOf(next); if (idx < 0) idx = this.children.length;
    for (const n of nodes) { if (n.parentEl) n.parentEl._remove(n); n.parentEl = this; this.children.splice(idx++, 0, n); }
    return node;
  }
  _remove(n) { const i = this.children.indexOf(n); if (i >= 0) this.children.splice(i, 1); n.parentEl = null; }
  remove() { if (this.parentEl) this.parentEl._remove(this); }
  contains(n) { for (let p = n; p; p = p.parentEl) if (p === this) return true; return false; }
  replaceChildren(...nodes) { for (const c of this.children) c.parentEl = null; this.children = []; for (const n of nodes) this.appendChild(n); }
  set innerHTML(v) { if (!v) { for (const c of this.children) c.parentEl = null; this.children = []; } }
  get innerHTML() { return ''; }
  get nextElementSibling() { if (!this.parentEl) return null; const i = this.parentEl.children.indexOf(this); return i >= 0 ? this.parentEl.children[i + 1] || null : null; }
  querySelectorAll(sel) {
    const out = []; const cls = sel.replace(/^\./, '');
    const walk = el => { for (const c of el.children) { if (c._classes().has(cls)) out.push(c); walk(c); } };
    walk(this); return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  scrollIntoView() {}
}

function setup() {
  const els = {};
  const doc = {
    createElement: tag => new El(tag, doc),
    createDocumentFragment: () => { const f = new El('#fragment', doc); f.isFragment = true; return f; },
    querySelectorAll: () => [], addEventListener() {},
  };
  const filelist = new El('div', doc); filelist.id = 'filelist'; els.filelist = filelist;
  const mk = (id, extra = {}) => { const e = new El('div', doc); e.id = id; Object.assign(e, extra); els[id] = e; return e; };
  mk('codepage'); mk('sel-all'); mk('sel-count'); mk('list-card', { hidden: false }); mk('list-summary');
  const ctx = vm.createContext({
    document: doc, window: { addEventListener() {} }, Intl, console, setTimeout, clearTimeout,
    getComputedStyle: () => ({ getPropertyValue: () => '36px' }),
    requestAnimationFrame: cb => setTimeout(cb, 0),
    $: id => els[id] || mk(id),
    listing: null, treeRoot: null, treeNodes: new Map(), treeFlat: [], treeVirtual: false,
    treeWinStart: -1, treeWinEnd: -1, treeScrollRaf: 0,
    toast() {}, syncExtractMode() {}, syncListCardMode() {}, humanSize: n => String(n),
    refreshTreeChecks() {}, syncTreeHeader() {}, updateSelCount() {},
  });
  // 真实分片自己会覆盖上面的占位函数；只需提供环境桩。
  delete ctx.refreshTreeChecks; delete ctx.syncTreeHeader; delete ctx.updateSelCount;
  const file = path.join(__dirname, '../src/app_modules/08-tree.js');
  vm.runInContext(fs.readFileSync(file, 'utf8'), ctx, { filename: file });
  for (const k of ['refreshTreeChecks', 'syncTreeHeader', 'updateSelCount']) ctx[k] = vm.runInContext(k, ctx);
  return { ctx, els, filelist };
}

test('大目录只渲染视口窗口，上下占位块高度正确且滚动后窗口更新', () => {
  const { ctx, filelist } = setup();
  ctx.listing = { path: '/v/a.zip', selected: [], entries: [] };
  for (let i = 0; i < 1000; i++) ctx.listing.entries.push({ Path: 'dir/f' + String(i).padStart(4, '0') + '.txt', Size: 1 });
  vm.runInContext('renderListing()', ctx);
  // >200 项时顶层目录默认折叠；展开后才进入虚拟列表。
  vm.runInContext('toggleTreeNode(treeRoot.children.get("dir"))', ctx);
  assert.equal(vm.runInContext('treeVirtual', ctx), true);
  const rows = filelist.children.filter(c => c._classes().has('tree-row'));
  assert.ok(rows.length < 80, '只应挂载窗口附近的行，实际 ' + rows.length);
  assert.equal(filelist._classes().has('tree-virtual'), true);
  const pads = filelist.children.filter(c => c._classes().has('tree-pad'));
  assert.ok(pads.length >= 1);
  assert.equal(rows.length + pads.reduce((s, p) => s + parseInt(p.style.height, 10) / 36, 0), 1001);
  // 滚到底部
  filelist.scrollTop = 100000;
  vm.runInContext('renderTreeWindow(true)', ctx);
  const rowsBottom = filelist.children.filter(c => c._classes().has('tree-row'));
  const last = rowsBottom[rowsBottom.length - 1];
  const padsBottom = filelist.children.filter(c => c._classes().has('tree-pad'));
  assert.equal(padsBottom.length, 1);
  assert.ok(parseInt(padsBottom[0].style.height, 10) > 0);
  assert.equal(last.dataset.path, 'dir/f0999.txt');
  assert.equal(last._sel.checked, false);
  // 全选后滚到底，新窗口的行也应显示已勾选
  ctx.listing.selectAll = true;
  vm.runInContext('refreshTreeChecks()', ctx);
  assert.equal(last._sel.checked, true);
  const firstVisible = rowsBottom[0];
  assert.equal(firstVisible._sel.checked, true);
});

test('折叠后回到普通渲染，展开后再进入虚拟列表', () => {
  const { ctx, filelist } = setup();
  ctx.listing = { path: '/v/a.zip', selected: [], entries: [] };
  for (let i = 0; i < 700; i++) ctx.listing.entries.push({ Path: 'dir/f' + i + '.txt', Size: 1 });
  vm.runInContext('renderListing()', ctx);
  const dir = vm.runInContext('treeRoot.children.get("dir")', ctx);
  vm.runInContext('toggleTreeNode(treeRoot.children.get("dir"))', ctx);
  assert.equal(dir._expanded, true);
  assert.equal(vm.runInContext('treeVirtual', ctx), true);
  vm.runInContext('toggleTreeNode(treeRoot.children.get("dir"))', ctx);
  assert.equal(dir._expanded, false);
  assert.equal(vm.runInContext('treeVirtual', ctx), false);
  assert.equal(filelist._classes().has('tree-virtual'), false);
  assert.equal(filelist.children.length, 1);
  vm.runInContext('toggleTreeNode(treeRoot.children.get("dir"))', ctx);
  assert.equal(vm.runInContext('treeVirtual', ctx), true);
  assert.ok(filelist.children.filter(c => c._classes().has('tree-row')).length < 80);
});
