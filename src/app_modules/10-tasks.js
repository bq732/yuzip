// —— 职责：任务轮询、任务行渲染、启动任务 ——
function rememberJob(id) {
  seenJobs.add(id);
  if (seenJobs.size > SEEN_JOBS_MAX) seenJobs.delete(seenJobs.values().next().value);
}
const seenJobs = new Set();
// 内层包密码提示去重：同一 promptId 只弹一次；用户取消=跳过该内层包。
const promptedJobPrompts = new Set();
function handleActiveJobPrompt(j) {
  const prompt = j.passwordPrompt;
  if (!prompt || !prompt.id || promptedJobPrompts.has(prompt.id)) return;
  promptedJobPrompts.add(prompt.id);
  if (promptedJobPrompts.size > 200) promptedJobPrompts.delete(promptedJobPrompts.values().next().value);
  askPassword(prompt.message || ('内层压缩包「' + (prompt.name || '') + '」需要密码'), (pwd, encoding) => {
    api('/api/job-password', 'POST', {
      id: j.id, promptId: prompt.id, password: pwd, passwordEncoding: encoding || ''
    }).catch(e => {
      promptedJobPrompts.delete(prompt.id);
      toast('提交内层包密码失败: ' + e.message);
    });
  }, 'extract', () => {
    api('/api/job-password', 'POST', { id: j.id, promptId: prompt.id, action: 'skip' })
      .catch(e => {
        promptedJobPrompts.delete(prompt.id);
        toast('跳过内层包失败: ' + e.message);
      });
  });
}
let jobsInFlight = false;     // 上一个任务请求未回来时跳过本次轮询。
let monitorTimer = null;      // 面板打开时轮询任务列表（setTimeout 链，空闲退避）
let monitorRunning = false;
// 活跃任务轮询间隔（ms）：调小到 600ms 让进度条更跟手；空闲仍退避到 5s，后台页钳到 3s。
const POLL_ACTIVE_MS = 600;
let monitorDelay = POLL_ACTIVE_MS;
// 首次同步只对齐状态，不重放历史提示。
let firstTaskSync = true;

function describe(j) {
  // 进行中的任务还没有 result，不能落到末尾的“完成”兜底，
  // 否则状态明明是“进行中”，详情却显示“完成”，容易被误读为已结束。
  if (!j.done) return j.stage || '';
  const r = j.result || {};
  if (j.cancelled) return '已停止';
  if (j.confirmResolved === 'continued') return '已确认继续解压，任务已重新提交';
  if (j.confirmResolved === 'cancelled') return '已取消解压';
  if (j.needConfirm && !j.ok) return j.error || '体积超限，等待确认';
  if (j.done && !j.ok) return '失败: ' + (j.error || '未知错误');
  if (r.dest) {
    const enc = r.filenameEncoding ? `，文件名按 ${r.filenameEncoding.toUpperCase()} 还原` : '';
    const main = `已解压 ${r.files != null ? r.files + ' 个文件' : '内容'}到 ${r.dest}${enc}`;
    // note 为补充说明，跟在主句后。
    return r.note ? `${main}；${r.note}` : main;
  }
  if (r.output) {
    const parts = [`已生成 ${r.output}`];
    if (r.volumes) parts.push(`共 ${r.volumes} 个分卷`);
    // 同名被改名时带此说明。
    const main = parts.join('，');
    return r.note ? `${main}；${r.note}` : main;
  }
  return '完成';
}

function jobStatus(j) {
  if (j.queued && !j.done) return { text: '排队中', cls: 'queued' };
  if (!j.done) return { text: '进行中', cls: 'running' };
  if (j.confirmResolved === 'continued') return { text: '已继续', cls: 'done' };
  if (j.confirmResolved === 'cancelled' || j.cancelled || (j.error && j.error.indexOf('已取消') >= 0)) return { text: '已停止', cls: 'cancelled' };
  if (j.ok) return { text: '完成', cls: 'done' };
  if (j.needConfirm) return { text: '待确认', cls: 'queued' };
  if (j.needPassword) return { text: '需要密码', cls: 'failed' };
  return { text: '失败', cls: 'failed' };
}

function fmtElapsed(sec) {
  if (!sec && sec !== 0) return '';
  const m = Math.floor(sec / 60), s = Math.floor(sec % 60);
  if (!m) return s + ' 秒';
  return m + ' 分 ' + s + ' 秒';
}

function taskMetaText(j) {
  const pct = Math.round(j.progress || 0);
  let s = '';
  if (!j.done && j.stage) s += j.stage + ' · ';
  s += pct + '%';
  if (j.started) s += ' · 用时 ' + fmtElapsed(j.elapsed);
  if (!j.done) s += ' · 正在处理，可随时停止';
  return s;
}

function taskRow(j, expanded) {
  const st = jobStatus(j);
  const row = document.createElement('div');
  row.className = 'task-row ' + st.cls + (expanded ? ' expanded' : '');
  row.dataset.id = j.id;

  const head = document.createElement('div');
  head.className = 'task-row-head';
  const title = document.createElement('span');
  title.className = 'task-name';
  title.textContent = j.title || j.kind;
  const status = document.createElement('span');
  status.className = 'task-status ' + st.cls;
  status.textContent = st.text;
  head.append(title, status);

  const bar = document.createElement('div');
  bar.className = 'progress task-bar';
  const fill = document.createElement('div');
  fill.className = 'task-fill' + (j.cancelled ? ' cancelled' : '');
  fill.style.width = (j.progress || 0) + '%';
  bar.appendChild(fill);

  const meta = document.createElement('div');
  meta.className = 'task-meta muted';
  meta.textContent = taskMetaText(j);

  const detail = document.createElement('div');
  detail.className = 'task-detail';
  detail.textContent = describe(j);

  const actions = document.createElement('div');
  actions.className = 'task-actions';
  const logToggle = document.createElement('button');
  logToggle.className = 'ghost'; logToggle.type = 'button';
  logToggle.textContent = row.classList.contains('expanded') ? '收起输出' : '查看输出';
  logToggle.onclick = () => {
    const expanded = row.classList.toggle('expanded');
    logToggle.textContent = expanded ? '收起输出' : '查看输出';
    if (expanded) { const pre = row.querySelector('.task-console'); if (pre) pre.scrollTop = pre.scrollHeight; }
  };
  actions.appendChild(logToggle);
  // 复制时才取完整日志（轮询只回末尾）。
  const copy = document.createElement('button');
  copy.className = 'ghost'; copy.type = 'button';
  copy.textContent = '复制输出';
  copy.onclick = async () => {
    let text = '';
    try {
      const r = await api('/api/job/log?id=' + encodeURIComponent(j.id));
      if (r && Array.isArray(r.log) && r.log.length) text = r.log.join('\n');
    } catch (e) { /* 取不到完整日志时退回当前行已渲染的内容 */ }
    if (!text) {
      const pre = row.querySelector('.task-console');
      text = (pre ? pre.textContent : '') || j.error || '';
    }
    if (text === '暂无输出') text = '';
    if (!text) { toast('暂无可复制的输出'); return; }
    copyText(text).then(() => toast('输出已复制')).catch(() => toast('复制失败，请长按输出内容手动复制'));
  };
  actions.appendChild(copy);
  if (j.done && j.needPassword && !j.ok && jobParams.has(j.id)) {
    const retry = document.createElement('button');
    retry.className = 'ghost task-retry'; retry.type = 'button';
    retry.textContent = '重新输入密码';
    retry.onclick = () => retryPasswordJob(j.id);
    actions.appendChild(retry);
  }
  if (j.done && j.needConfirm && !j.ok) {
    const confirm = document.createElement('button');
    confirm.className = 'ghost task-confirm'; confirm.type = 'button';
    confirm.textContent = '查看并确认';
    confirm.onclick = () => retrySizeConfirm(j.id, j.error);
    actions.appendChild(confirm);
  }
  if (!j.done) {
    const stop = document.createElement('button');
    stop.className = 'ghost danger task-stop'; stop.type = 'button';
    stop.textContent = '停止任务';
    stop.onclick = async () => {
      try { await api('/api/cancel', 'POST', { id: j.id }); toast('已请求停止'); refreshTasks(); }
      catch (e) { toast('停止失败: ' + e.message); }
    };
    actions.appendChild(stop);
  }

  const console_ = document.createElement('pre');
  console_.className = 'task-console';
  console_.textContent = jobLogText(j);

  row.append(head, bar, meta, detail, actions, console_);
  return row;
}

// 复用行时只更新会变化的部分，保留展开态、滚动位与按钮焦点。
function updateTaskRow(row, j) {
  const st = jobStatus(j);
  row.className = 'task-row ' + st.cls + (row.classList.contains('expanded') ? ' expanded' : '');
  const status = row.querySelector('.task-status');
  if (status && (status.className !== 'task-status ' + st.cls || status.textContent !== st.text)) {
    status.className = 'task-status ' + st.cls; status.textContent = st.text;
  }
  const fill = row.querySelector('.task-fill');
  if (fill) {
    fill.className = 'task-fill' + (j.cancelled ? ' cancelled' : '');
    fill.style.width = (j.progress || 0) + '%';
  }
  const meta = row.querySelector('.task-meta');
  if (meta) {
    const t = taskMetaText(j);
    if (meta.textContent !== t) meta.textContent = t;
  }
  const detail = row.querySelector('.task-detail');
  if (detail) { const t = describe(j); if (detail.textContent !== t) detail.textContent = t; }
  const actions = row.querySelector('.task-actions');
  if (actions) {
    const wantRetry = !!(j.done && j.needPassword && !j.ok && jobParams.has(j.id));
    const hasRetry = !!actions.querySelector('.task-retry');
    const wantConfirm = !!(j.done && j.needConfirm && !j.ok);
    const hasConfirm = !!actions.querySelector('.task-confirm');
    if (wantRetry !== hasRetry || wantConfirm !== hasConfirm) {
      const fresh = taskRow(j, row.classList.contains('expanded')).querySelector('.task-actions');
      actions.replaceChildren(...fresh.children);
    }
    const stop = actions.querySelector('.task-stop');
    if (stop && j.done) stop.remove();
    if (!stop && !j.done) {
      const fresh = taskRow(j, false).querySelector('.task-stop');
      if (fresh) actions.appendChild(fresh);
    }
  }
  const pre = row.querySelector('.task-console');
  if (pre) {
    const text = jobLogText(j);
    if (pre.textContent !== text) {
      const follow = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 24;
      pre.textContent = text;
      if (follow) pre.scrollTop = pre.scrollHeight;
    }
  }
}

async function refreshTasks() {
  if (jobsInFlight) return null;   // 上一请求未回，跳过本次避免乱序与重复处理。
  jobsInFlight = true;
  try {
    // 请求发出后才提交的新任务可能不在本次响应中，必须保留其密码重试参数。
    const tracked = [...jobParams.keys()];
    const r = await api('/api/jobs', 'GET', null, 20000);
    const jobs = r.jobs || [];
    const running = jobs.filter(j => !j.done && !j.queued).length;
    const badge = $('task-badge');
    badge.hidden = running === 0;
    badge.textContent = running;
    $('tasks-empty').hidden = jobs.length > 0;
    const qi = $('queue-info');
    if (qi) {
      // heavy 上限用户设，light 由后端按核数定。
      const parts = [];
      if (r.max) parts.push('任务 ' + r.max);
      if (r.lightMax) parts.push('单任务线程 ' + r.lightMax);
      qi.textContent = parts.length
        ? `· ${parts.join('/')}${r.queued ? ' · 排队 ' + r.queued : ''}`
        : '';
    }
    // 「运行 x」并入并行任务数那一行的提示，标题旁只留上限与排队数。
    const ph = $('parallel-hint');
    if (ph) {
      const activeCount = (r.running || 0) + (r.lightRunning || 0);
      ph.textContent = '超限排队，自动并行' + (activeCount ? ' · 当前运行 ' + activeCount : '');
    }
    const pl = $('parallel-limit');
    if (pl && r.max && Number(pl.value) !== r.max) {
      // 只在下拉存在该选项时赋值，否则会变成空串并被后端当成 0。
      if ([...pl.options].some(o => Number(o.value) === r.max)) pl.value = String(r.max);
    }
    const list = $('task-list');
    // 后端只留 JOB_MAX 个任务，同步清理参数。
    const liveIds = new Set(jobs.map(j => j.id));
    for (const key of tracked) if (!liveIds.has(key)) jobParams.delete(key);

    // 按 id 复用任务行，避免每秒重建导致点击落空与掉帧。
    const existing = new Map([...list.children].map(r => [r.dataset.id, r]));
    const keep = new Set();
    for (const j of jobs) {
      keep.add(j.id);
      const row = existing.get(j.id);
      if (row) updateTaskRow(row, j);
      else list.appendChild(taskRow(j, false));
    }
    for (const [id, row] of existing) if (!keep.has(id)) row.remove();

    for (const j of jobs) {
      if (!j.done) handleActiveJobPrompt(j);
      if (j.done && !seenJobs.has(j.id)) {
        // 首次同步只登记不提示：jobParams 仅在内存，重开后为空；本会话仍在
        // jobParams 里的任务不可能是历史，避免秒级任务首刷前完成被误吞提示。
        if (firstTaskSync && !jobParams.has(j.id)) { rememberJob(j.id); continue; }
        if (j.needPassword && !j.ok && jobParams.has(j.id)) {
          const params = jobParams.get(j.id);
          const payload = params.payload;
          // 进入分支即登记，避免弹框打开时每秒轮询重复排队。
          rememberJob(j.id);
          // 缓存密码已失效，先清掉再弹框。
          clearSessionPassword();
          askPassword(j.error, (pwd, encoding) => {
            // 批量任务的重试只重提失败的那一个包，不能把整批 paths 再提交一次。
            const { endpoint, payload: retryPayload, title } = retryTarget(params);
            const taskPath = (retryPayload && retryPayload.path) || $('open-path').value.trim();
            setSessionPassword(pwd, encoding, taskPath);
            if (endpoint && retryPayload) {
              startJob(endpoint, withPassword(retryPayload, pwd, encoding), title);
            }
          }, passwordModeForEndpoint(params.endpoint));
        } else if (j.needConfirm && !j.ok) {
          rememberJob(j.id);
          showConfirm(j.error,
            () => resolveSizeConfirm(j.id, 'continued'),
            () => resolveSizeConfirm(j.id, 'cancelled'));
        } else if (j.needPassword && !j.ok) {
          rememberJob(j.id);
        } else {
          rememberJob(j.id);
          toast(j.ok ? '任务完成: ' + (j.title || j.kind) : (j.cancelled ? '任务已停止' : '任务失败: ' + (j.error || '')));
        }
      }
    }
    firstTaskSync = false;   // 之后完成的任务才需要提示
    return jobs;
  } catch (e) {
    setStatus(false, '任务监测连接失败: ' + e.message, 'jobs');
    return null;   // 未知状态，调用方据此不要停表。
  } finally {
    jobsInFlight = false;
  }
}

// 批量解压的每个子任务都带完整 paths，重试时必须拆成单包任务，
// 否则一次密码错误会重新提交整批（未出错的包也被迫重跑）。
function retryTarget(params) {
  const payload = params.payload || {};
  if (params.endpoint === '/api/batch-extract' && Array.isArray(payload.paths)) {
    // 优先用提交时记录的确切路径（retryPath）：同批次里可能有同名文件（不同目录），
    // 按 basename 反查会选错包。老任务没有 retryPath 时才退回标题反查 / 首个包。
    let path = params.retryPath;
    if (!path) {
      const wanted = String(params.title || '').replace(/^解压\s*/, '').trim();
      path = payload.paths.find(p => String(p).split('/').pop() === wanted);
    }
    if (!path) path = payload.paths[0];
    const single = Object.assign({}, payload, { path, paths: undefined, autoRename: true });
    delete single.paths;
    return { endpoint: '/api/extract', payload: single, title: '解压 ' + String(path).split('/').pop() };
  }
  return { endpoint: params.endpoint, payload, title: params.title };
}

function retryPasswordJob(id) {
  const params = jobParams.get(id);
  if (!params) { toast('无法重试：该任务的参数已不在当前会话中'); return; }
  askPassword('重新输入该任务的密码', (pwd, encoding) => {
    const { endpoint, payload: retryPayload, title } = retryTarget(params);
    const taskPath = (retryPayload && retryPayload.path) || $('open-path').value.trim();
    setSessionPassword(pwd, encoding, taskPath);
    startJob(endpoint, withPassword(retryPayload, pwd, encoding), title);
  }, passwordModeForEndpoint(params.endpoint), null);
}

// 体积超限任务的处置：服务端按任务 id 保存参数并重新提交，前端重开后仍可处理，不依赖 jobParams。
// mode: 'ask'=弹确认框（按钮触发）、'continue'=直接继续（自动弹框的确认回调）、'cancel'=直接取消。
async function resolveSizeConfirm(id, action) {
  rememberJob(id);   // 立即登记，避免轮询在请求返回前重复弹窗
  try {
    const r = await api('/api/resolve-confirm', 'POST', { id, action });
    if (action === 'continued' && r.id) { rememberJob(r.id); startMonitor(); }
    refreshTasks();
    if (action === 'cancelled') toast('已取消解压');
  } catch (e) {
    toast('处理失败: ' + e.message);
  }
}
function retrySizeConfirm(id, message) {
  // "查看并确认"按钮：再次弹框，用户选择继续或取消。
  showConfirm(message || '该任务解压体积超过上限，是否继续解压？',
    () => resolveSizeConfirm(id, 'continued'),
    () => resolveSizeConfirm(id, 'cancelled'));
}

function anyActiveJobs(jobs) {
  if (!jobs) return true;   // 状态未知（请求失败/被跳过）时不要停表。
  return jobs.some(j => !j.done);
}
function stopMonitor() {
  monitorRunning = false;
  clearTimeout(monitorTimer); monitorTimer = null;
}
function scheduleMonitor(delay) {
  clearTimeout(monitorTimer);
  monitorTimer = setTimeout(monitorTick, delay);
}
// 有任务时 1 秒一刷；全空闲或后台时逐级退避到 5 秒，别一直空转。
async function monitorTick() {
  monitorTimer = null;
  if (!monitorRunning) return;
  if (document.hidden) { scheduleMonitor(Math.max(monitorDelay, 3000)); return; }
  let idle = false;
  try {
    const jobs = await refreshTasks();
    idle = !anyActiveJobs(jobs);
    if (idle && activeTab !== 'tasks') { stopMonitor(); return; }
  } catch (e) {
    idle = true;
    setStatus(false, '任务监测连接失败: ' + e.message, 'jobs');
  }
  monitorDelay = idle ? Math.min(monitorDelay * 2, 5000) : POLL_ACTIVE_MS;
  scheduleMonitor(monitorDelay);
}
function startMonitor() {
  if (monitorRunning) {
    // 已有表在跑：新任务要尽快反映，把退避中的定时器拨回活跃间隔。
    monitorDelay = POLL_ACTIVE_MS;
    if (monitorTimer != null) scheduleMonitor(POLL_ACTIVE_MS);
    return;
  }
  monitorRunning = true;
  monitorDelay = POLL_ACTIVE_MS;
  startStatus();
  refreshTasks();
  scheduleMonitor(monitorDelay);
}

async function startJob(endpoint, payload, title) {
  try {
    const r = await api(endpoint, 'POST', Object.assign({}, payload, { title }));
    if (r.id) jobParams.set(r.id, { endpoint, payload, title });
    // 批量提交返回 ids[]：逐个登记，失败重试时才能按 id 找回参数。
    if (Array.isArray(r.ids)) for (const id of r.ids) jobParams.set(id, { endpoint, payload, title });
    startMonitor();  // 内部首次 refreshTasks，勿再重复轮询。
    return r.id || (Array.isArray(r.ids) && r.ids[0]) || null;
  } catch (e) {
    if (e.needPassword) {
      clearSessionPassword();   // 缓存密码已失效，先清掉再弹框。
      askPassword(e.message, (pwd, encoding) => {
        // 启动失败要密码的任务绑定其包路径。
        setSessionPassword(pwd, encoding, (payload && payload.path) || '');
        startJob(endpoint, withPassword(payload, pwd, encoding), title);
      }, passwordModeForEndpoint(endpoint));
      return null;
    }
    toast('启动失败: ' + e.message);
    return null;
  }
}

// 事件绑定
// webview 可能恢复上次勾选状态，而恢复不触发 change。
// 启动时四个冲突选项统一复位为未勾选，让用户明确选择覆盖或改名。
for (const id of ['overwrite', 'auto-rename', 'ar-overwrite', 'ar-auto-rename']) $(id).checked = false;
// 覆盖与自动重命名互斥。
$('overwrite').addEventListener('change', (e) => {
  if (e.target.checked) $('auto-rename').checked = false;
});
$('auto-rename').addEventListener('change', (e) => {
  if (e.target.checked) $('overwrite').checked = false;
});
// 压缩页同理：覆盖或改名二选一。
$('ar-overwrite').addEventListener('change', (e) => {
  if (e.target.checked) $('ar-auto-rename').checked = false;
});
$('ar-auto-rename').addEventListener('change', (e) => {
  if (e.target.checked) $('ar-overwrite').checked = false;
});

$('btn-list').onclick = () => onExtractPrimary();
$('codepage').onchange = () => {
  const paths = extractSelection();
  // 批量多选时改编码不能走单路径 /api/list；清空列表让用户重新批量解压即可。
  if (paths.length >= 2) {
    if (listing) { listing = null; renderListing(); }
    if ($('list-card')) $('list-card').hidden = true;
    return;
  }
  if ($('open-path').value.trim()) doList();
};
