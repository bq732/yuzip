// —— 职责：解压/压缩表单、格式选项与卷预设 ——
let extracting = false;
let archiving = false;
async function startExtractNow(automatic = false) {
  if (extracting) return;
  const path = $('open-path').value.trim();
  if (!path) { toast('请先打开一个压缩包'); return; }
  extracting = true; $('btn-extract').disabled = true;
  try {
    // 解压前探测格式，非压缩包即中止。
    try {
      const probe = await api('/api/probe', 'POST', { path });
      // 后缀兜底仅表示尝试；读不出时解压会明确失败。
      if (probe && probe.notice) toast(probe.notice);
      if (automatic && (probe.fromSuffix || path !== $('open-path').value.trim()
          || listing?.path !== path || listing.fromSuffix || !cfg?.settings?.autoStartFromOpen)) return;
    } catch (e) {
      showAlert('无法解压', e.message + '。已中止操作。');
      return;
    }
    // 只复用当前包的密码；成员必须属于当前路径，否则全量解压。
    const cached = cachedPasswordFor(path);
    const members = (listing && listing.path === path && listing.selected && listing.selected.length)
      ? listing.selected : null;
    const payload = {
      path, dest: $('extract-dest').value.trim() || null,
      codepage: $('codepage').value, overwrite: $('overwrite').checked,
      autoRename: $('auto-rename').checked,
      threads: Number($('ex-threads').value), members,
      password: cached.password,
      passwordEncoding: cached.passwordEncoding
    };
    // 等任务真正启动再复位，避免探测间隙重复点击发起第二个任务。
    await startJob('/api/extract', payload, '解压 ' + path.split('/').pop());
  } finally {
    extracting = false;
    $('btn-extract').disabled = !listing || !listing.entries || !listing.entries.length;
    syncExtractMode();
  }
}
$('btn-extract').onclick = () => startExtractNow();

// —— 解压选择区：单选走原「打开-列包-解压」流程，多选走批量解压 ——
// open-path 输入框是唯一数据源，多个路径用逗号分隔；入口按钮按数量分流。
function extractSelection() {
  return [...new Set($('open-path').value.split(',').map(s => s.trim()).filter(Boolean))];
}
// 已选文件以 chip 展示，与压缩来源一致；点 × 移除并回填输入框。
function renderExtractChips() {
  renderChips('extract-chips', extractSelection(), true, removeExtractAt);
  loadExtractStats();   // 异步补拉大小，回来只重绘 chip（见 09-sources.js）。
  syncExtractMode();
}
// 单选/多选决定入口按钮语义：单选=打开列包，多选=批量解压。
function syncExtractMode() {
  const n = extractSelection().length;
  const btn = $('btn-list');
  if (!btn) return;
  if (n >= 2) {
    btn.textContent = '批量解压';
    btn.disabled = extracting || batchExtracting;
    if ($('list-card')) $('list-card').hidden = true;
    if ($('path-hint')) $('path-hint').textContent = '已选 ' + n + ' 个压缩包，一次批量解压';
  } else {
    btn.textContent = '打开';
    btn.disabled = n === 0 || extracting || batchExtracting;
    if ($('path-hint')) {
      $('path-hint').textContent = $('path-hint').dataset.source === 'file-manager'
        ? '已从文件管理器打开'
        : '从文件管理器打开会自动填入；可多选一次批量解压';
    }
  }
}
function onExtractPrimary() {
  const paths = extractSelection();
  if (!paths.length) { toast('请先选择要解压的压缩包'); return; }
  if (paths.length >= 2) return onBatchExtract();
  doList();
}

// —— 批量解压：复用解压页的密码机制，不新增页面 ——
// 分卷包（name.001 / name.part1.rar 等）只允许单选头文件，多选一律拦截。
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
  // 分卷包拦截：批量里只要出现分卷一律拒绝；单选头文件走普通解压流程。
  const splits = paths.filter(looksLikeSplitVolume);
  if (splits.length) {
    showAlert('无法批量解压', '检测到分卷包（' + splitNameHint(paths) + '）。分卷包不支持多选，请只选择单个 .001 头文件单独解压。');
    return;
  }
  batchExtracting = true; syncExtractMode();
  try {
    const prePayload = {
      paths,
      dest: $('extract-dest').value.trim() || null,
      codepage: $('codepage').value,
      password: sessionPassword || '',
      passwordEncoding: sessionPasswordEncoding || ''
    };
    let pre = null;
    try {
      pre = await api('/api/batch-precheck', 'POST', prePayload);
    } catch (e) {
      // 兼容后端把 needPassword 放在 ok:false 响应里的写法。
      if (e.needPassword) pre = { needPassword: true, wrongPassword: [] };
      else { showAlert('批量解压预检失败', e.message); return; }
    }
    // 后端识别出的分卷同样按「只允单个头文件」处理。
    const backendSplits = (pre && pre.splitVolumes) || [];
    if (paths.length > 1 && backendSplits.length) {
      showAlert('无法批量解压', '预检发现分卷包（' + backendSplits.length + ' 个）。分卷包不支持多选，请只选择单个 .001 头文件单独解压。');
      return;
    }
    const wrongList = (pre && pre.wrongPassword) || [];
    const needPwd = !!(pre && pre.needPassword) || wrongList.length > 0;
    let password = sessionPassword || '';
    let encoding = sessionPasswordEncoding || '';
    if (needPwd) {
      const wrongNames = wrongList.map(x => String((x && x.path) || x).split('/').pop()).filter(Boolean).slice(0, 5).join('、');
      const desc = wrongList.length
        ? '有 ' + wrongList.length + ' 个压缩包密码错误' + (wrongNames ? '（' + wrongNames + '）' : '') + '，请重新输入解压密码；将用于本批次全部压缩包。'
        : '有压缩包需要解压密码，请输入一次；将用于本批次全部压缩包。';
      // 只弹一次 askPassword，输一次带全部。
      const ok = await new Promise(resolve => {
        askPassword(desc, (pwd, enc) => { password = pwd || ''; encoding = enc || ''; resolve(true); },
          'extract', () => resolve(false));
      });
      if (!ok) { toast('已取消批量解压'); return; }
      // 密码绑定到本批首个包，避免空路径让缓存密码串到无关的其它包。
      // 批次内其余包由 batchPayload 显式携带密码，不依赖会话缓存。
      setSessionPassword(password, encoding, paths[0]);
    }
    // 批量固定 autoRename:true（同批次同名自动改名），覆盖关闭以免与改名冲突。
    const batchPayload = {
      paths,
      dest: $('extract-dest').value.trim() || null,
      codepage: $('codepage').value,
      password, passwordEncoding: encoding,
      overwrite: false, autoRename: true,
      threads: Number($('ex-threads').value)
    };
    let res;
    try {
      res = await api('/api/batch-extract', 'POST', batchPayload);
    } catch (e) {
      showAlert('批量解压提交失败', e.message);
      return;
    }
    // 返回 ids 数组：按提交顺序与 paths 一一对应，逐个写入各自的标题，
    // 队列里每个 extract 任务就显示对应压缩包文件名（与单个解压一致）。
    const ids = (res && res.ids) || [];
    ids.forEach((id, i) => {
      const name = (paths[i] || '').split('/').pop() || '';
      jobParams.set(id, {
        endpoint: '/api/batch-extract', payload: batchPayload,
        title: '解压 ' + name,
        // 记录本子任务对应的确切路径：同批次里可能有同名文件（不同目录），
        // 重试时按此精确取回，避免用 basename 反查选错包（见 retryTarget）。
        retryPath: paths[i]
      });
    });
    startMonitor(); // 内部首次 refreshTasks，勿再重复轮询。
    const count = (res && res.count) || ids.length;
    toast('任务已提交 ' + count + ' 个；同批次同名文件将自动重命名');
  } finally {
    batchExtracting = false;
    syncExtractMode();
  }
}
function addSourcesFromInput() {
  const vals = $('src-path').value.split(',').map(s => s.trim()).filter(Boolean);
  if (!vals.length) return;
  sources = [...new Set([...sources, ...vals])];
  $('src-path').value = ''; refreshSources();
}
$('btn-add-src').onclick = addSourcesFromInput;
$('src-path').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); addSourcesFromInput(); }
});
$('src-path').addEventListener('input', syncArchiveButton);
$('archive-fmt').onchange = () => { syncArchiveFormatOptions(); syncArchiveButton(); };
$('archive-codepage').onchange = () => syncArchiveFormatOptions();
$('volume').onchange = () => {
  applyVolumePreset();
  // 加密 ZIP 不落分卷：直接拒绝这次选择，避免静默丢弃密码或分卷。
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
// 自定义数值/单位变化时只需刷新按钮状态，下拉仍是唯一入口。
$('volume-size').addEventListener('input', syncArchiveButton);
$('volume-unit').onchange = syncArchiveButton;
let archivePwd = '';
let archivePwdEnc = '';
// 以 /api/config 的 archiveCapabilities 为准，未就绪时同规则兜底：
// 仅 7z/zip 可加密，仅 zip 可自定义编码。
const ZIP_LIKE = ['zip','jar','whl','apk','epub','docx','xlsx','pptx','odt','ods','odp'];
// 单流单文件格式：只能压一个文件，界面与后端都按此提前拦截。
const SINGLE_STREAM_FORMATS = ['xz', 'bz2', 'gz'];
const VOLUME_OK_FORMATS = ['7z','zip','tar.gz','tgz','tar.bz2','tbz2','tar.xz','txz','jar','whl','apk','epub','docx','xlsx','pptx','odt','ods','odp'];
function formatCapabilities(fmt) {
  if (cfg && cfg.archiveCapabilities && cfg.archiveCapabilities[fmt]) return cfg.archiveCapabilities[fmt];
  return {
    volume: VOLUME_OK_FORMATS.includes(fmt),
    archiveCodepage: ZIP_LIKE.includes(fmt),
    // 7-Zip 对 tar/gz/xz 的 -p 静默忽略，仅 7z/zip 真加密。
    password: fmt === '7z' || fmt === 'zip',
    passwordEncoding: fmt === 'zip'
  };
}
// 分卷大小以下拉为准：预设值即 7-Zip 的 -v 参数（如 10m/1g）；"自定义…"时才用数值+单位。
function selectedVolumeValue() {
  const v = $('volume').value;
  if (v === 'custom') {
    const n = ($('volume-size').value || '').trim();
    if (!n || !(Number(n) > 0)) return '';
    return n + $('volume-unit').value;
  }
  return v === '0' ? '' : v;
}
function volumeSelected() { return !!selectedVolumeValue(); }
// 自定义输入行只在选择“自定义…”时显示；其余情况隐藏并保留上次填的数值。
function applyVolumePreset() {
  const custom = $('volume').value === 'custom';
  $('volume-custom').hidden = !custom;
  if (custom) $('volume-size').focus();
}
// 组合约束与 do_archive 的分支一一对应：传统编码 ZIP 不支持加密与分卷，加密 ZIP 不支持分卷。
function archiveCaps() {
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
function syncArchiveFormatOptions(opts) {
  // renderSources 每次点选来源都会调用；自动重置已通过控件置灰表达，不再重复弹 toast。
  const quiet = !!(opts && opts.quiet);
  const fmt = $('archive-fmt') ? $('archive-fmt').value : '7z';
  const fmtCaps = formatCapabilities(fmt);
  const volume = $('volume'), cp = $('archive-codepage'), pwdBtn = $('btn-archive-pwd');
  const pwdHint = $('archive-pwd-hint');
  const notes = [];
  // 先清掉新状态下不成立的取值，否则置灰的控件仍会按旧值提交。
  if (!fmtCaps.archiveCodepage && cp.value) { cp.value = ''; notes.push('文件名编码已重置为自动'); }
  const legacyCp = !!fmtCaps.archiveCodepage && !!cp.value;
  const zip = fmtCaps.passwordEncoding;
  // 格式本身不支持分卷时清空输入，别把旧值留给下次切换。
  const clearVolume = () => { volume.value = '0'; $('volume-size').value = ''; applyVolumePreset(); };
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
  const caps = archiveCaps();
  const volTitle = !fmtCaps.volume
    ? (fmt === 'tar' ? 'tar 格式本身无法分卷' : '该格式不支持分卷，请改用 7z 或 zip')
    : legacyCp ? '非 UTF-8 文件名的 ZIP 不支持分卷'
    : (zip && archivePwd) ? '加密 ZIP 不支持分卷，如需分卷请先清除密码或改用 7z' : '';
  setMuted(volume, !caps.volume, volTitle);
  // 分卷数值/单位输入跟随分卷控件的可用状态。
  $('volume-size').disabled = !caps.volume;
  $('volume-unit').disabled = !caps.volume;
  setMuted(cp, !caps.archiveCodepage, caps.archiveCodepage ? '' : '非 UTF-8 文件名编码仅支持 ZIP');
  const pwdTitle = !fmtCaps.password
    ? '当前格式不支持加密，请改用 7z 或 zip'
    : legacyCp ? '非 UTF-8 文件名的 ZIP 由内置写入器生成，不支持加密'
    : '设置压缩密码或选择密码库中的密码';
  // 按钮自身置灰（其余控件置灰在父级，语义不同，不套 setMuted）。
  pwdBtn.disabled = !caps.password;
  pwdBtn.classList.toggle('is-muted', !caps.password);
  pwdBtn.title = pwdTitle;
  // 密码编码仅 zip 有效，其余锁为自动。
  const pwdEnc = $('pwd-encoding');
  if (pwdEnc) {
    if (!caps.passwordEncoding) pwdEnc.value = '';
    setMuted(pwdEnc, !caps.passwordEncoding,
      caps.passwordEncoding ? '' : '非 ZIP 格式的密码固定按 UTF-8 处理，无需选择编码');
  }
  const pwdEncHint = $('pwd-encoding-hint');
  if (pwdEncHint) {
    pwdEncHint.textContent = caps.passwordEncoding
      ? '自研 AES 写入器，密码必须使用创建压缩包时使用的编码。'
      : (caps.password ? '非 ZIP 格式的密码固定按 UTF-8 处理，无需选择编码。'
                       : '当前格式不支持加密，请改用 7z 或 zip。');
    pwdEncHint.hidden = caps.passwordEncoding;
  }
  if (pwdHint) pwdHint.classList.toggle('is-muted', !caps.password);
  const tip = $('file-fmt-tip');
  if (tip) { tip.textContent = volTitle; tip.hidden = caps.volume; }
  const wrap = $('src-chips');
  if (wrap) for (const chip of wrap.querySelectorAll('.chip')) {
    chip.classList.toggle('cant-volume', !caps.volume);
    chip.title = caps.volume ? (chip.dataset.path || '') : volTitle;
  }
  if (notes.length && !quiet) toast(notes.join('；'));
  return caps;
}
function syncArchivePwdButton() {
  const btn = $('btn-archive-pwd');
  btn.textContent = archivePwd ? '已设置（点此修改）' : '设置密码…';
  btn.classList.toggle('is-set', !!archivePwd);
}
$('btn-archive-pwd').onclick = () => {
  // 压缩密码复用同一密码弹窗。
  askPassword('设置压缩密码；留空则不加密。', (pwd, encoding) => {
    archivePwd = pwd || '';
    // 非 zip 固定按 UTF-8，不保留误选编码。
    archivePwdEnc = archiveCaps().passwordEncoding ? (encoding || '') : '';
    syncArchivePwdButton();
    // 设了密码可能让分卷失效，立刻回算一次。
    syncArchiveFormatOptions();
  }, 'archive');
};
$('btn-archive').onclick = async () => {
  // 与解压按钮同理：慢网下双击会起两个任务写同一输出文件。
  if (archiving) return;
  const out = $('archive-out').value.trim();
  const typed = $('src-path').value.split(',').map(s => s.trim()).filter(Boolean);
  const allSources = [...new Set([...sources, ...typed])];
  if (!allSources.length) { toast('请先添加要压缩的文件或文件夹'); return; }
  // xz/bz2/gz 是单流单文件格式：7-Zip 遇到目录或多个源会直接报退出码 2，
  // 提前拦住并给出可操作的建议，别让用户对着看不懂的输出猜原因。
  const curFmt = $('archive-fmt').value;
  if (SINGLE_STREAM_FORMATS.includes(curFmt)) {
    const anyDir = allSources.some(s => sourceStats[s] && sourceStats[s].dir);
    if (allSources.length > 1 || anyDir) {
      toast(curFmt + ' 只能压缩单个文件，目录或多个文件请改用 tar.' + curFmt);
      return;
    }
  }
  sources = allSources; $('src-path').value = ''; refreshSources();
  // 置灰的项不再提交，避免后端按无效组合报错。
  const caps = archiveCaps();
  const volume = caps.volume ? selectedVolumeValue() : '';
  // 仅“自定义…”需要校验数值；预设值来自下拉，无需校验。
  const volRaw = ($('volume').value === 'custom') ? ($('volume-size').value || '').trim() : '';
  if (caps.volume && $('volume').value === 'custom' && !(Number(volRaw) > 0)) {
    toast('请填写有效的分卷大小（正整数，单位 KB/MB/GB）'); return;
  }
  archiving = true; $('btn-archive').disabled = true;
  try {
    await startJob('/api/archive', {
      sources: allSources, output: out || defaultOut(), fmt: $('archive-fmt').value,
      level: Number($('level').value), threads: Number($('ar-threads').value),
      volume: volume,
      password: caps.password ? (archivePwd || null) : null,
      passwordEncoding: caps.passwordEncoding ? (archivePwdEnc || '') : '',
      archiveCodepage: caps.archiveCodepage ? $('archive-codepage').value : '',
      overwrite: $('ar-overwrite').checked,
      autoRename: $('ar-auto-rename').checked
    }, '压缩 ' + allSources.length + ' 项');
  } finally {
    archiving = false; $('btn-archive').disabled = false;
  }
};
$('btn-clear-tasks').onclick = async () => {
  try { await api('/api/jobs/clear', 'POST', {}); refreshTasks(); toast('已清除'); }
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
// fnOS 文件选择器
