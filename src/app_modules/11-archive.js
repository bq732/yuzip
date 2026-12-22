// —— 职责：解压/压缩表单、格式选项与卷预设 ——
function onceOptions() {
  if (!$('once-recursive').dataset.ready) return {};
  return {recursiveExtract: $('once-recursive').checked, cleanupNested: $('once-clean').checked,
    detectHiddenArchives: $('once-hidden').checked, keepHiddenCarriers: $('once-carriers').checked,
    protectResources: $('once-protect-resources').checked, pairVolumes: $('once-pair-volumes').checked,
    keepOriginal: $('once-keep').checked};
}
let extracting = false;
let archiving = false;
async function startExtractNow(automatic = false) {
  if (extracting || batchExtracting) {
    if (automatic) { setAutoStartPending(currentExtractPath()); toast('当前有任务进行中，请稍后手动开始'); }
    return;
  }
  if ((listing?.paged ? listing.empty : listing?.selectAll === false && !listing.selected?.size) && extractSelection().length === 1) return;
  if (!automatic && extractSelection().length >= 2) return onBatchExtract();
  const path = currentExtractPath();
  if (!path) { toast('请先打开一个压缩包'); return; }
  const originalListing = listing;
  extracting = true;
  syncExtractMode();
  const dest = $('extract-dest').value.trim();
  const options = onceOptions();
  try {
    if (cfg?.canRequestAccess) {
      const remove = !options.keepOriginal && listing?.selectAll;
      if (!await ensureExtractAccess([path], dest, remove)) return;
      if (extractSelection().length !== 1 || currentExtractPath() !== path || listing !== originalListing ||
          dest !== $('extract-dest').value.trim() || options.keepOriginal !== onceOptions().keepOriginal) {
        toast('来源或选项已变化，请重新提交'); return;
      }
    }
    try {
      const probe = await api('/api/probe', 'POST', { path });
      // 后缀兜底仅表尝试，读不出会明确失败
      if (probe && probe.notice) toast(probe.notice);
      // 探测期间换包或改为多选，不能再按原路径提交全量解压。
      if (extractSelection().length !== 1 || path !== currentExtractPath() || listing !== originalListing) return;
      if (automatic && (probe.fromSuffix || listing?.path !== path || $('panel-extract').hidden
          || listing.fromSuffix || cfg?.settings?.autoStartFromOpen !== true)) return;
    } catch (e) {
      showAlert('无法解压', e.message + '。已中止操作。');
      return;
    }
    // 成员必须属当前路径，否则会全量解压
    const cached = cachedPasswordFor(path);
    if (listing?.paged && listing.empty) return;
    const sel = (listing && !listing.paged && listing.path === path && !listing.selectAll) ? listing.selected : null;
    const members = sel
      ? (sel instanceof Set ? (sel.size ? [...sel] : null) : (sel.length ? sel : null))
      : null;
    if (sel && !members) { toast('请选择要解压的文件'); return; }
    const payload = {
      path, dest: dest || null,
      codepage: $('codepage').value, overwrite: $('policy').value === 'overwrite',
      autoRename: $('policy').value !== 'skip' && $('policy').value !== 'overwrite', options,
      threads: Number($('ex-threads').value), members,
      password: cached.password,
      passwordEncoding: cached.passwordEncoding
    };
    if (listing?.paged && listing.path === path) {
      delete payload.members;
      Object.assign(payload, pageSelection());
    }
    if (members && listing.listingId) {
      const included = [], excluded = [];
      listing.entries.forEach((e, i) => {
        if (e.Folder) return;
        const name = entryShownPath(e).split('/').filter(p => p && p !== '.').join('/');
        (sel.has(name) ? included : excluded).push(i);
      });
      if (!included.length) { toast('选择已过期，请重新打开'); return; }
      const exclude = excluded.length < included.length;
      payload.selection = { id: listing.listingId, ids: exclude ? excluded : included, exclude };
      delete payload.members;
    }
    // 等任务启动再复位，避免探测间隙重复点击起第二个任务；提交成功后切到任务页查看进度。
    await startJob('/api/extract', payload, '解压 ' + path.split('/').pop(), () => showTab('tasks'));
  } finally {
    extracting = false;
    syncExtractMode();
  }
}
$('btn-extract').onclick = () => startExtractNow();

// 浏览选入的包只留在 chip 里（显示文件名），输入框只放手输的路径
let extractPicked = [];
function extractTyped() {
  return normalizePathList($('open-path').value);
}
function extractSelection() {
  // 手输路径优先，刚输入的那个包才排在第一位（打开/解压按它走）
  return mergePaths(extractTyped(), extractPicked);
}
// 单包操作（打开/解压/探测）都取第一个，与 chips 顺序一致
function currentExtractPath() {
  return extractSelection()[0] || '';
}
function addExtractPicked(paths) {
  extractPicked = mergePaths(extractPicked, paths);
}
function removeExtractAt(i) {
  const list = extractSelection();
  const removed = list[i];
  list.splice(i, 1);
  const typed = extractTyped();
  extractPicked = list.filter(p => !typed.includes(p));
  $('open-path').value = typed.filter(p => list.includes(p)).join('\n');
  if (removed) {
    delete sourceStats[removed];
    extractStatKey = '';
  }
  invalidateListing();
}

function renderExtractChips() {
  renderChips('extract-chips', extractSelection(), true, removeExtractAt);
  loadExtractStats();   
  syncExtractMode();
}


function syncListCardMode() {
  const card = $('list-card');
  if (!card) return;
  const batch = extractSelection().length >= 2;
  card.classList.toggle('batch-mode', batch);
  card.hidden = batch ? false : !listing;
  if (batch) $('sel-count').textContent = extractSelection().length + ' 个压缩包';
  if (typeof updateDestination === 'function') updateDestination();
}
function selectedExtractBytes() {
  if (!listing) return 0;
  if (listing.selectAll) return totalExtractSize();
  let size = 0;
  for (const p of listing.selected || []) size += treeNodes.get(p)?._size || 0;
  return size;
}
function syncExtractMode() {
  const n = extractSelection().length;
  const typedN = extractTyped().length;
  const pickedN = extractPicked.length;
  const btn = $('btn-list');
  const exBtn = $('btn-extract');
  syncListCardMode();
  // 「打开」只服务单个包：手输路径有内容，或已选列表恰好一个包；多选时走下方「批量解压」
  const canOpen = typedN > 0 || pickedN === 1;
  if (btn) {
    btn.textContent = '打开';
    btn.disabled = !canOpen || extracting || batchExtracting;
    btn.title = !canOpen && pickedN >= 2 ? '已选多个包，请在下方点「批量解压」' : '';
  }
  if (exBtn) {
    const empty = listing?.paged ? listing.empty : listing && !listing.selectAll && listing.selected && !listing.selected.size && !listing.selected.length;
    let label = n >= 2 ? '批量解压' : empty ? '请选择文件' : listing?.selectAll ? '解压全部' : '解压所选';
    if (n >= 2) {
      const sizes = extractSelection().map(p => sourceStats[p]);
      const known = sizes.every(st => st && !st.error);
      label += '(' + n + ' 个包' + (known ? ' · ' + humanSize(sizes.reduce((a, st) => a + (st.size || 0), 0)) : '') + ')';
    } else if (n === 1 && !empty && listing) {
      const size = selectedExtractBytes();
      const count = listing.selectAll ? ((treeRoot && treeRoot._leafTotal) || listing.count) : 1;
      label += '(' + count + ' 项' + (size ? ' · ' + humanSize(size) : '') + ')';
    }
    exBtn.textContent = label;
    const ready = n === 1 && listing?.path === currentExtractPath() && (listing.paged || listing.entries?.length);
    exBtn.disabled = extracting || batchExtracting || (n < 2 && (!ready || !!empty));
  }
  if ($('path-hint')) {
    $('path-hint').textContent = $('path-hint').dataset.source === 'file-manager'
      ? '已从文件管理器打开'
      : '文件路径';
  }
}
function onExtractPrimary() {
  const paths = extractSelection();
  if (!paths.length) { toast('请先选择要解压的压缩包'); return; }
  if (paths.length >= 2 && !extractTyped().length) {
    toast('已在批量模式，请在下方点击「批量解压」开始');
    return;
  }
  if (cfg?.canRequestAccess) {
    const seq = listGuard.next();
    return ensureAccess({files:[paths[0]]}).then(ok => {
      if (!ok || !listGuard.isCurrent(seq) || currentExtractPath() !== paths[0]) return;
      extractStatKey = '';
      loadExtractStats();
      return doList();
    });
  }
  doList();
}



function looksLikeSplitVolume(path) {
  const name = String(path || '').split('/').pop() || '';
  return /\.(\d{3})$/.test(name) || /\.part\d+\.rar$/i.test(name);
}
function splitNameHint(paths) {
  return paths.filter(looksLikeSplitVolume).map(p => String(p).split('/').pop()).join('、');
}
let batchExtracting = false;
async function onBatchExtract() {
  if (batchExtracting) return;
  const paths = extractSelection();
  if (!paths.length) { toast('请先选择要批量解压的压缩包'); return; }
  
  const splits = paths.filter(looksLikeSplitVolume);
  if (splits.length) {
    showAlert('无法批量解压', '检测到分卷包（' + splitNameHint(paths) + '）。分卷包不支持多选，请单独选择 .001 头文件。');
    return;
  }
  // 缓存密码只对含该绑定的包有效，否则会串到无关包
  const cachedPwd = sessionPassword && (!sessionPasswordPath || paths.includes(sessionPasswordPath)) ? sessionPassword : '';
  const cachedEnc = cachedPwd ? sessionPasswordEncoding : '';
  batchExtracting = true; syncExtractMode();
  try {
    if (paths.length > 200) { toast('单批最多 200 个压缩包'); return; }
    const options = onceOptions();
    const dest = $('extract-dest').value.trim();
    if (cfg?.canRequestAccess && !await ensureExtractAccess(paths, dest,
        !options.keepOriginal)) return;
    const prePayload = {
      paths,
      dest: dest || null,
      codepage: $('codepage').value,
      password: cachedPwd || '',
      passwordEncoding: cachedEnc || ''
    };
    let pre = null;
    try {
      pre = {needPassword:false,wrongPassword:[],splitVolumes:[]};
      const cancel = $('precheck-cancel');
      let cancelled = false;
      cancel.hidden = false;
      const id = Date.now() + '-' + Math.random();
      cancel.onclick = () => {
        cancelled = true;
        cancel.textContent = '正在取消…';
        api('/api/cancel-precheck','POST',{id}).catch(() => toast('当前预检结束后停止'));
      };
      try {
        for (let i = 0; i < paths.length; i += 4) {
          const part = paths.slice(i,i+4);
          cancel.textContent = '取消预检 · ' + (i+1) + '–' + (i+part.length) + ' / ' + paths.length;
          cancel.title = part.join('\n');
          const r = await api('/api/batch-precheck','POST',{...prePayload,paths:part,id});
          if (cancelled) { toast('已取消预检'); return; }
          pre.needPassword ||= !!r.needPassword;
          pre.wrongPassword.push(...(r.wrongPassword || []));
          pre.splitVolumes.push(...(r.splitVolumes || []));
        }
      } finally { cancel.hidden = true; cancel.onclick = null; }
    } catch (e) {
      // 兼容后端把 needPassword 放 ok:false 响应的写法
      if (e.needPassword) { pre = pre || { needPassword:false, wrongPassword:[], splitVolumes:[] }; pre.needPassword = true; }
      else { showAlert('批量解压预检失败', e.message); return; }
    }
    
    const backendSplits = (pre && pre.splitVolumes) || [];
    if (backendSplits.length) {
      showAlert('无法批量解压', '预检发现分卷包（' + backendSplits.length + ' 个）。分卷包不支持多选，请单独选择 .001 头文件。');
      return;
    }
    const wrongList = (pre && pre.wrongPassword) || [];
    const needPwd = !!(pre && pre.needPassword) || wrongList.length > 0;
    let password = cachedPwd || '';
    let encoding = cachedEnc || '';
    // 选择批次复用时先逐包自动尝试，让后台在候选耗尽后统一询问。
    const settings = currentSettings();
    if (needPwd && !(settings.autoPassword && settings.batchPassword)) {
      const wrongNames = wrongList.map(x => String((x && x.path) || x).split('/').pop()).filter(Boolean).slice(0, 5).join('、');
      const desc = wrongList.length
        ? '有 ' + wrongList.length + ' 个压缩包密码错误' + (wrongNames ? '（' + wrongNames + '）' : '') + '，请重新输入解压密码；将用于本批次全部压缩包。'
        : '有压缩包需要解压密码，请输入一次；将用于本批次全部压缩包。';
      
      const ok = await new Promise(resolve => {
        askPassword(desc, (pwd, enc) => { password = pwd || ''; encoding = enc || ''; resolve(true); },
          'extract', () => resolve(false));
      });
      if (!ok) { toast('已取消批量解压'); return; }
      // 密码绑首个包、其余由 batchPayload 显式携带，避免空路径串包
      
      setSessionPassword(password, encoding, paths[0]);
    }
    if (JSON.stringify(paths) !== JSON.stringify(extractSelection()) ||
        dest !== $('extract-dest').value.trim() || options.keepOriginal !== onceOptions().keepOriginal) {
      toast('来源已变化，请重新提交'); return;
    }
    const batchPayload = {
      paths,
      dest: dest || null,
      codepage: $('codepage').value,
      password, passwordEncoding: encoding,
      overwrite: $('policy').value === 'overwrite', autoRename: $('policy').value !== 'skip' && $('policy').value !== 'overwrite', options,
      threads: Number($('ex-threads').value)
    };
    let res;
    try {
      res = await api('/api/batch-extract', 'POST', batchPayload);
    } catch (e) {
      showAlert('批量解压提交失败', e.message);
      return;
    }
    // ids 按提交顺序对应 paths，逐个写入标题以显示对应文件名
    
    const ids = (res && res.ids) || [];
    ids.forEach((id, i) => {
      const name = (paths[i] || '').split('/').pop() || '';
      jobParams.set(id, {
        endpoint: '/api/batch-extract', payload: {path:paths[i]},
        title: '解压 ' + name,
        // 记录确切路径，重试精确取回：同名文件(不同目录)按 basename 会选错包
        
        retryPath: paths[i]
      });
    });
    startMonitor(); // 内部会首次 refreshTasks，勿重复轮询
    const count = (res && res.count) || ids.length;
    toast('任务已提交 ' + count + ' 个' + (batchPayload.autoRename ? '；同名文件将自动重命名' : ''));
    if (count > 0) showTab('tasks');
  } finally {
    batchExtracting = false;
    syncExtractMode();
  }
}
async function addSourcesFromInput() {
  const input = $('src-path').value;
  const vals = normalizePathList(input);
  if (!vals.length) return;
  if (cfg?.canRequestAccess && (!await ensureAccess({sources:vals}) || input !== $('src-path').value)) return;
  sources = mergePaths(sources, vals);
  $('src-path').value = ''; refreshSources();
}
$('btn-add-src').onclick = addSourcesFromInput;
$('src-path').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); addSourcesFromInput(); }
});
$('src-path').addEventListener('input', syncArchiveButton);
$('archive-fmt').onchange = () => { syncArchiveFormatOptions(); syncArchiveButton(); };
$('archive-codepage').onchange = () => syncArchiveFormatOptions();
$('volume').onchange = () => {
  applyVolumePreset();
  // 加密 ZIP 不落分卷，直接拒绝以免静默丢弃密码/分卷
  const zip = formatCapabilities($('archive-fmt').value).passwordEncoding;
  if (zip && archivePwd && volumeSelected()) {
    $('volume').value = '0';
    $('volume-size').value = '';
    applyVolumePreset();
    toast('加密 ZIP 不支持分卷；如需分卷请先清除密码或改用 7z');
    return;
  }
  syncArchiveFormatOptions();
};

$('volume-size').addEventListener('input', syncArchiveButton);
$('volume-unit').onchange = syncArchiveButton;
let archivePwd = '';
let archivePwdEnc = '';
// 未就绪时同规则兜底：仅7z/zip可加密、仅zip可自定义编码

// 单流单文件格式只能压一个文件，前后端均提前拦截
const SINGLE_STREAM_FORMATS = ['xz', 'bz2', 'gz'];
// 格式基础能力：优先取后端 /api/config 下发的 archiveCapabilities（唯一口径），
// 仅在配置未加载/缺项时回退到 06a-config.js 的同构兜底表。
function formatCapabilities(fmt) {
  const table = (cfg && cfg.archiveCapabilities) || fallbackCapabilities;
  return table[fmt] || { volume: false, archiveCodepage: false, password: false, passwordEncoding: false };
}

function selectedVolumeValue() {
  const v = $('volume').value;
  if (v === 'custom') {
    const n = ($('volume-size').value || '').trim();
    if (!/^[1-9]\d*$/.test(n)) return '';
    return n + $('volume-unit').value;
  }
  return v === '0' ? '' : v;
}
function volumeSelected() { return !!selectedVolumeValue(); }

function applyVolumePreset() {
  const custom = $('volume').value === 'custom';
  $('volume-custom').hidden = !custom;
  if (custom) $('volume-size').focus();
}
// 结合当前表单状态（文件名编码 / 已设密码）后的实际可用能力，约束与 do_archive 分支对应：
// 传统编码ZIP不支持加密/分卷，加密ZIP不支持分卷。
function capabilities() {
  const fmt = $('archive-fmt') ? $('archive-fmt').value : '7z';
  const base = formatCapabilities(fmt);
  const legacyCp = !!base.archiveCodepage && !!$('archive-codepage').value;
  const zip = base.passwordEncoding;
  return {
    volume: base.volume && !legacyCp && !(zip && !!archivePwd),
    archiveCodepage: base.archiveCodepage,
    password: base.password && !legacyCp,
    passwordEncoding: base.passwordEncoding && !legacyCp
  };
}
// 按格式能力清理表单里不再成立的取值（否则置灰控件仍按旧值提交），返回需要提示的说明与判定依据。
function resetInvalidArchiveOptions(fmtCaps) {
  const notes = [];
  const volume = $('volume'), cp = $('archive-codepage');
  // 不支持分卷时清空输入，避免旧值留到下次切换
  const clearVolume = () => { volume.value = '0'; $('volume-size').value = ''; applyVolumePreset(); };
  if (!fmtCaps.archiveCodepage && cp.value) { cp.value = ''; notes.push('文件名编码已重置为自动'); }
  const legacyCp = !!fmtCaps.archiveCodepage && !!cp.value;
  const zip = fmtCaps.passwordEncoding;
  if (!fmtCaps.volume && volumeSelected()) {
    clearVolume(); notes.push('该格式不支持分卷，已改为不分卷');
  }
  if (legacyCp) {
    if (archivePwd) {
      archivePwd = ''; archivePwdEnc = ''; syncArchivePwdButton();
      notes.push('非 UTF-8 文件名的 ZIP 不支持加密，已清除密码');
    }
    if (volumeSelected()) { clearVolume(); notes.push('非 UTF-8 文件名的 ZIP 不支持分卷，已改为不分卷'); }
  } else if (zip && archivePwd && volumeSelected()) {
    clearVolume(); notes.push('加密 ZIP 不支持分卷，已改为不分卷');
  }
  if (!fmtCaps.password && archivePwd) {
    archivePwd = ''; archivePwdEnc = ''; syncArchivePwdButton();
    notes.push('当前格式不支持加密，已清除密码');
  }
  if (!fmtCaps.passwordEncoding) archivePwdEnc = '';
  return { notes, legacyCp, zip };
}

// 分卷/密码按钮的置灰原因文案：按「格式本身不支持 → 传统编码 → 加密 ZIP」的优先序给出。
function archiveOptionTitles(fmt, fmtCaps, legacyCp, zip) {
  const volTitle = !fmtCaps.volume
    ? (fmt === 'tar' ? 'tar 格式本身无法分卷' : '该格式不支持分卷，请改用 7z 或 zip')
    : legacyCp ? '非 UTF-8 文件名的 ZIP 不支持分卷'
    : (zip && archivePwd) ? '加密 ZIP 不支持分卷，如需分卷请先清除密码或改用 7z' : '';
  const pwdTitle = !fmtCaps.password
    ? '当前格式不支持加密，请改用 7z 或 zip'
    : legacyCp ? '非 UTF-8 文件名的 ZIP 由内置写入器生成，不支持加密'
    : '设置压缩密码或选择密码库中的密码';
  return { volTitle, pwdTitle };
}

// 把 caps 与置灰文案落到各控件上。
function applyArchiveOptionWidgets(caps, titles) {
  const volume = $('volume'), cp = $('archive-codepage'), pwdBtn = $('btn-archive-pwd');
  const { volTitle, pwdTitle } = titles;
  setMuted(volume, !caps.volume, volTitle);
  $('volume-size').disabled = !caps.volume;
  $('volume-unit').disabled = !caps.volume;
  setMuted(cp, !caps.archiveCodepage, caps.archiveCodepage ? '' : '非 UTF-8 文件名编码仅支持 ZIP');
  // 按钮自置灰；其余在父级，语义不同不套 setMuted
  pwdBtn.disabled = !caps.password;
  pwdBtn.classList.toggle('is-muted', !caps.password);
  pwdBtn.title = pwdTitle;
  // 密码编码控件由 askPassword 初始化，这里不改写以免压缩/解压页共用串状态

  const tip = $('file-fmt-tip');
  if (tip) { tip.textContent = volTitle; tip.hidden = caps.volume; }
  const wrap = $('src-chips');
  if (wrap) for (const chip of wrap.querySelectorAll('.chip')) {
    chip.classList.toggle('cant-volume', !caps.volume);
    chip.title = caps.volume ? (chip.dataset.path || '') : volTitle;
  }
}

function syncArchiveFormatOptions(opts) {
  // 自动重置已由置灰表达，不再重复弹 toast
  const quiet = !!(opts && opts.quiet);
  const fmt = $('archive-fmt') ? $('archive-fmt').value : '7z';
  const fmtCaps = formatCapabilities(fmt);
  const { notes, legacyCp, zip } = resetInvalidArchiveOptions(fmtCaps);
  const caps = capabilities();
  applyArchiveOptionWidgets(caps, archiveOptionTitles(fmt, fmtCaps, legacyCp, zip));
  if (notes.length && !quiet) toast(notes.join('；'));
  return caps;
}
function syncArchivePwdButton() {
  const btn = $('btn-archive-pwd');
  btn.textContent = archivePwd ? '已设置（点此修改）' : '设置密码…';
  btn.classList.toggle('is-set', !!archivePwd);
}
$('btn-archive-pwd').onclick = () => {
  
  askPassword('设置压缩密码；留空则不加密。', (pwd, encoding) => {
    const had = !!archivePwd;
    archivePwd = pwd || '';
    // 空密码即不加密，编码一并清掉；非 zip 固定 UTF-8，避免保留误选
    archivePwdEnc = (archivePwd && capabilities().passwordEncoding) ? (encoding || '') : '';
    syncArchivePwdButton();
    // 先给本次操作的反馈；随后回算分卷若另有提示，会覆盖成更紧急的那条
    if (archivePwd) toast('压缩密码已设置');
    else if (had) toast('已清除压缩密码');
    // 设密码可能使分卷失效，立刻回算
    syncArchiveFormatOptions();
    packSummary();
  }, 'archive');
};
$('btn-archive').onclick = async () => {
  // 慢网双击会起两个任务写同一输出文件，故防重。
  // 必须同步置位：校验阶段有多个 await，晚置位会让这些窗口内可并发进入。
  if (archiving) return;
  archiving = true;
  $('btn-archive').disabled = true;
  try {
    const out = $('archive-out').value.trim();
    const typed = normalizePathList($('src-path').value);
    const allSources = mergePaths(sources, typed);
    if (!allSources.length) { toast('请先添加要压缩的文件或文件夹'); return; }
    if (cfg?.canRequestAccess) {
      const first = allSources[0];
      const destination = out || parentPath(first) + '/';
      const ok = await ensureAccess({sources:allSources, output:destination});
      if (!ok) return;
      if (out !== $('archive-out').value.trim() ||
          JSON.stringify(allSources) !== JSON.stringify(mergePaths(sources,normalizePathList($('src-path').value)))) {
        toast('压缩路径已变化，请重新提交'); return;
      }
    }
    // xz/bz2/gz 遇目录/多源会报退出码2，提前拦截并给建议
  
    const curFmt = $('archive-fmt').value;
    if (SINGLE_STREAM_FORMATS.includes(curFmt)) {
      // 手输路径可能还没统计过：先补齐大小/类型，再判断目录与多源
      const unknown = allSources.filter(s => !sourceStats[s]);
      if (unknown.length) {
        try {
          const items = await statPaths(unknown);
          items.forEach((it, i) => {
            sourceStats[unknown[i]] = it;
            if (it.path) sourceStats[it.path] = it;
          });
        } catch (e) {  }
      }
      const anyDir = allSources.some(s => sourceStats[s] && sourceStats[s].dir);
      if (allSources.length > 1 || anyDir) {
        toast(curFmt + ' 只能压缩单个文件，目录或多个文件请改用 tar.' + curFmt);
        return;
      }
    }
    // 置灰项不再提交，避免后端按无效组合报错
    const caps = capabilities();
    const volume = caps.volume ? selectedVolumeValue() : '';
  
    const volRaw = ($('volume').value === 'custom') ? ($('volume-size').value || '').trim() : '';
    if (caps.volume && $('volume').value === 'custom' && !/^[1-9]\d*$/.test(volRaw)) {
      toast('请填写有效的分卷大小（正整数，单位 KB/MB/GB）'); return;
    }
    // 校验通过才清空并入来源，失败保留输入避免重填
    sources = allSources; $('src-path').value = ''; refreshSources();
    const output = out || defaultOut();
    await startJob('/api/archive', {
      sources: allSources, output, fmt: $('archive-fmt').value,
      level: Number($('level').value), threads: Number($('ar-threads').value),
      volume: volume,
      password: caps.password ? (archivePwd || null) : null,
      passwordEncoding: caps.passwordEncoding ? (archivePwdEnc || '') : '',
      archiveCodepage: caps.archiveCodepage ? $('archive-codepage').value : '',
      overwrite: $('ar-policy').value === 'overwrite',
      autoRename: $('ar-policy').value === 'rename'
    }, '压缩 ' + allSources.length + ' 项');
  } finally {
    archiving = false;
    syncArchiveButton();   // 期间来源可能被删光，按当前状态重算启用
  }
};
$('btn-clear-tasks').onclick = async () => {
  try {
    const {ids} = await api('/api/jobs/clear', 'POST', {preview:true});
    if (!ids?.length) { toast('没有可清除的已结束任务'); return; }
    if (!(await confirmDialog('清除 ' + ids.length + ' 条已结束任务记录？待处理任务和磁盘文件将保留。',
      { title: '清除已结束任务', action: '清除' }))) return;
    const r = await api('/api/jobs/clear','POST',{ids});
    refreshTasks(); toast('已清除 ' + r.ids.length + ' 条记录');
  }
  catch (e) { toast('清除失败: ' + e.message); }
};
$('parallel-limit').onchange = async () => {
  try {
    const n = Number($('parallel-limit').value);
    await api('/api/parallel', 'POST', { action: 'set', max: n });
    toast('并行任务数已设为 ' + n);
    refreshTasks();
  } catch (e) { toast('设置失败: ' + e.message); }
};


function pageSelection() {
  if (listing.selectAll) return {listingId:listing.listingId};
  return {selection:{id:listing.listingId,ids:[...listing.selected],exclude:listing.exclude}};
}
