// —— 职责：任务轮询、任务行渲染、启动任务 ——
function rememberJob(id) {
  seenJobs.add(id);
  if (seenJobs.size > SEEN_JOBS_MAX) seenJobs.delete(seenJobs.values().next().value);
}
const seenJobs = new Set();
// 任务行长期复用：只增删变化项，避免每次轮询重建 Map。
const taskRows = new Map();
// 内层包密码提示去重：同一 promptId 只弹一次；用户取消=跳过该内层包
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
let jobsInFlight = false;     // 上一个任务请求未回来时跳过本次轮询
let jobsRequestFailed = false; // 上一次任务列表请求失败
let monitorTimer = null;      // 面板打开时轮询任务列表（setTimeout 链，空闲退避）
let monitorRunning = false;
let monitorKick = false;

const POLL_ACTIVE_MS = 600;
let monitorDelay = POLL_ACTIVE_MS;

let firstTaskSync = true;

function describe(j) {
  // 进行中任务无 result，不能落到“完成”兜底，否则被误读为已结束
  
  if (!j.done) return j.stage || '';
  const r = j.summary || j.result || {};
  if (j.cancelled) return '已停止';
  if (j.confirmResolved === 'continued') return '已确认继续解压，任务已重新提交';
  if (j.confirmResolved === 'cancelled') return '已取消解压';
  if (j.needConfirm && !j.ok) return j.error || '体积超限，等待确认';
  if (j.done && !j.ok) return '失败: ' + (j.error || '未知错误');
  if (r.dest) {
    const enc = r.filenameEncoding ? `，文件名按 ${r.filenameEncoding.toUpperCase()} 还原` : '';
    const main = `已解压 ${r.files != null ? r.files + ' 个文件' : '内容'}到 ${r.dest}${enc}`;
    
    return r.note ? `${main}；${r.note}` : main;
  }
  if (r.output) {
    const parts = [`已生成 ${r.output}`];
    if (r.volumes) parts.push(`共 ${r.volumes} 个分卷`);
    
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
  if (!j.done && !j.queued) s += ' · 正在处理，可随时停止';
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
    if (expanded) {
      const pre = row.querySelector('.task-console');
      if (pre) pre.scrollTop = pre.scrollHeight;
      loadTaskLog(row, j);
    }
  };
  actions.appendChild(logToggle);
  // 轮询只回末尾日志，复制时才取完整
  const copy = document.createElement('button');
  copy.className = 'ghost'; copy.type = 'button';
  copy.textContent = '复制输出';
  copy.onclick = async () => {
    let text = '';
    try {
      const r = await api('/api/job/log?id=' + encodeURIComponent(j.id));
      if (r && Array.isArray(r.log) && r.log.length) {
        text = formatLogSizes(r.log.join('\n'));
        row._logText = text;
      }
    } catch (e) {  }
    if (!text) {
      const pre = row.querySelector('.task-console');
      text = (pre ? pre.textContent : '') || j.error || '';
    }
    if (text === '暂无输出') text = '';
    if (!text) { toast('暂无可复制的输出'); return; }
    copyText(text).then(() => toast('输出已复制')).catch(() => toast('复制失败，请长按输出内容手动复制'));
  };
  actions.appendChild(copy);
  if (j.done && j.needPassword && !j.ok) {
    const retry = document.createElement('button');
    retry.className = 'ghost task-retry'; retry.type = 'button';
    retry.textContent = '重新输入密码';
    retry.onclick = () => retryPasswordJob(j.id, j.kind);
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
      try {
        const r = await api('/api/cancel', 'POST', { id: j.id });
        toast(r && r.cancelled ? '已请求停止' : '任务不存在或已结束');
        refreshTasks();
      } catch (e) { toast('停止失败: ' + e.message); }
    };
    actions.appendChild(stop);
  }

  const console_ = document.createElement('pre');
  console_.className = 'task-console';
  console_.textContent = jobLogText(j);

  row.append(head, bar, meta, detail, actions, console_);
  return row;
}

// 列表接口不再携带日志；展开时按需取全文，并限制轮询频率。
async function loadTaskLog(row, j) {
  if (!j || !j.id || j.id === '-') return;
  row._logAt = Date.now();
  try {
    const r = await api('/api/job/log?id=' + encodeURIComponent(j.id));
    if (!row.isConnected) return;
    const text = (r && Array.isArray(r.log) && r.log.length)
      ? formatLogSizes(r.log.join('\n'))
      : (j.error || '暂无输出');
    row._logText = text;
    const pre = row.querySelector('.task-console');
    if (pre && row.classList.contains('expanded')) {
      const follow = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 24;
      if (pre.textContent !== text) {
        pre.textContent = text;
        if (follow) pre.scrollTop = pre.scrollHeight;
      }
    }
  } catch (e) {}
}

// 只更新变化部分，保留展开态/滚动位/焦点
function rowEls(row) {
  // 行内结构静态，缓存查询结果，避免每轮每行 6 次 querySelector。
  if (!row._els) {
    row._els = {
      status: row.querySelector('.task-status'), fill: row.querySelector('.task-fill'),
      meta: row.querySelector('.task-meta'), detail: row.querySelector('.task-detail'),
      actions: row.querySelector('.task-actions'), pre: row.querySelector('.task-console'),
    };
  }
  return row._els;
}

function cachedJobLogText(row, j) {
  const log = j.log || [];
  const sig = log.length + '|' + (log.length ? log[log.length - 1] : '') + '|' + (j.error || '');
  if (row._rawLogSig !== sig) {
    row._rawLogSig = sig;
    row._rawLogText = jobLogText(j);
  }
  return row._rawLogText;
}

function updateTaskRow(row, j) {
  const st = jobStatus(j);
  const nextCls = 'task-row ' + st.cls + (row.classList.contains('expanded') ? ' expanded' : '');
  if (row.className !== nextCls) row.className = nextCls;
  const els = rowEls(row);
  const status = els.status;
  if (status && (status.className !== 'task-status ' + st.cls || status.textContent !== st.text)) {
    status.className = 'task-status ' + st.cls; status.textContent = st.text;
  }
  const fill = els.fill;
  if (fill) {
    fill.className = 'task-fill' + (j.cancelled ? ' cancelled' : '');
    fill.style.width = (j.progress || 0) + '%';
  }
  const meta = els.meta;
  if (meta) {
    const t = taskMetaText(j);
    if (meta.textContent !== t) meta.textContent = t;
  }
  const detail = els.detail;
  if (detail) { const t = describe(j); if (detail.textContent !== t) detail.textContent = t; }
  const actions = els.actions;
  if (actions) {
    const wantRetry = !!(j.done && j.needPassword && !j.ok);
    let retryBtn = actions.querySelector('.task-retry');
    if (wantRetry && !retryBtn) {
      retryBtn = document.createElement('button');
      retryBtn.className = 'ghost task-retry'; retryBtn.type = 'button';
      retryBtn.textContent = '重新输入密码';
      retryBtn.onclick = () => retryPasswordJob(j.id, j.kind);
      const stop = actions.querySelector('.task-stop');
      if (stop) actions.insertBefore(retryBtn, stop); else actions.appendChild(retryBtn);
    } else if (!wantRetry && retryBtn) {
      retryBtn.remove();
    }
    const wantConfirm = !!(j.done && j.needConfirm && !j.ok);
    let confirmBtn = actions.querySelector('.task-confirm');
    if (wantConfirm && !confirmBtn) {
      confirmBtn = document.createElement('button');
      confirmBtn.className = 'ghost task-confirm'; confirmBtn.type = 'button';
      confirmBtn.textContent = '查看并确认';
      confirmBtn.onclick = () => retrySizeConfirm(j.id, j.error);
      const stop = actions.querySelector('.task-stop');
      if (stop) actions.insertBefore(confirmBtn, stop); else actions.appendChild(confirmBtn);
    } else if (!wantConfirm && confirmBtn) {
      confirmBtn.remove();
    }
    const stop = actions.querySelector('.task-stop');
    if (stop && j.done) stop.remove();
    if (!stop && !j.done) {
      const btn = document.createElement('button');
      btn.className = 'ghost danger task-stop'; btn.type = 'button';
      btn.textContent = '停止任务';
      btn.onclick = async () => {
        try {
          const r = await api('/api/cancel', 'POST', { id: j.id });
          toast(r && r.cancelled ? '已请求停止' : '任务不存在或已结束');
          refreshTasks();
        } catch (e) { toast('停止失败: ' + e.message); }
      };
      actions.appendChild(btn);
    }
  }
  const pre = els.pre;
  if (pre) {
    const expanded = row.classList.contains('expanded');
    const text = (expanded && row._logText != null) ? row._logText : cachedJobLogText(row, j);
    if (pre.textContent !== text) {
      const follow = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 24;
      pre.textContent = text;
      if (follow) pre.scrollTop = pre.scrollHeight;
    }
    if (expanded && (!row._logAt || Date.now() - row._logAt > 1500)) loadTaskLog(row, j);
  }
}

// 并发调用时返回 null（上一请求未回则跳过，避免乱序与重复处理），调用方需处理 null。
async function refreshTasks() {
  if (jobsInFlight) return null;
  jobsInFlight = true;
  try {
    // 请求发出后才提交的新任务可能不在本次响应中，必须保留其密码重试参数。
    const tracked = [...jobParams.keys()];
    const r = await api('/api/jobs', 'GET', null, 20000);
    setStatus(true, '', 'jobs');
    const jobs = r.jobs || [];
    jobsRequestFailed = false;
    const active = jobs.filter(j => !j.done).length;
    const badge = $('task-badge');
    badge.hidden = active === 0;
    badge.textContent = active;
    $('tasks-empty').hidden = jobs.length > 0;
    const qi = $('queue-info');
    if (qi) {
      
      const parts = [];
      if (r.max) parts.push('任务 ' + r.max);
      if (r.lightMax) parts.push('单任务线程 ' + r.lightMax);
      qi.textContent = parts.length
        ? `· ${parts.join('/')}${r.queued ? ' · 排队 ' + r.queued : ''}`
        : '';
    }
    
    const ph = $('parallel-hint');
    if (ph) {
      const activeCount = (r.running || 0) + (r.lightRunning || 0);
      ph.textContent = '超限排队，自动并行' + (activeCount ? ' · 当前运行 ' + activeCount : '');
    }
    const pl = $('parallel-limit');
    if (pl && r.max && Number(pl.value) !== r.max) {
      // 仅下拉存在该选项时赋值，否则空串被后端当成 0
      if ([...pl.options].some(o => Number(o.value) === r.max)) pl.value = String(r.max);
    }
    const list = $('task-list');
    // 后端只留 JOB_MAX 个任务，同步清理参数
    const liveIds = new Set(jobs.map(j => j.id));
    for (const key of tracked) if (!liveIds.has(key)) jobParams.delete(key);

    // 按 id 复用行，避免每秒重建导致点击落空/掉帧
    const keep = new Set();
    for (const j of jobs) {
      keep.add(j.id);
      const row = taskRows.get(j.id);
      if (row) updateTaskRow(row, j);
      else {
        const created = taskRow(j, false);
        taskRows.set(j.id, created);
        list.appendChild(created);
      }
    }
    for (const [id, row] of taskRows) {
      if (!keep.has(id)) { row.remove(); taskRows.delete(id); }
    }

    for (const j of jobs) {
      if (!j.done) handleActiveJobPrompt(j);
      if (j.done && !seenJobs.has(j.id)) {
        // jobParams 仅内存，本会话其中的任务非历史，避免首刷前完成被误吞提示
        
        if (firstTaskSync && !jobParams.has(j.id)) { rememberJob(j.id); continue; }
        if (j.needPassword && !j.ok && jobParams.has(j.id)) {
          const params = jobParams.get(j.id);
          const payload = params.payload;
          // 进入即登记，避免弹框打开时每秒轮询重复排队
          rememberJob(j.id);
          // 仅当缓存密码属于本任务包才清，否则会清空用户另一个包的密码
          
          const bindTarget = retryTarget(params);
          const bindPath = (bindTarget.payload && bindTarget.payload.path) || '';
          if (!sessionPasswordPath || sessionPasswordPath === bindPath) clearSessionPassword();
          askPassword(j.error, (pwd, encoding) => {
            // 重试只重提失败的那一个包，不重提整批 paths
            const { endpoint, payload: retryPayload, title } = bindTarget;
            const taskPath = (retryPayload && retryPayload.path) || currentExtractPath();
            
            if (!sessionPasswordPath || sessionPasswordPath === taskPath) setSessionPassword(pwd, encoding, taskPath);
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
    firstTaskSync = false;   
    return jobs;
  } catch (e) {
    jobsRequestFailed = true;
    setStatus(false, '任务监测连接失败: ' + e.message, 'jobs');
    return null;   
  } finally {
    jobsInFlight = false;
  }
}

// 重试须拆成单包，否则一次密码错误会重提整批（未出错包也重跑）

function retryTarget(params) {
  const payload = params.payload || {};
  if (params.endpoint === '/api/batch-extract' && Array.isArray(payload.paths)) {
    // 优先用 retryPath：同名文件(不同目录)按 basename 反查会选错包
    
    let path = params.retryPath;
    if (!path) {
      const wanted = String(params.title || '').replace(/^解压\s*/, '').trim();
      path = payload.paths.find(p => String(p).split('/').pop() === wanted);
    }
    if (!path) path = payload.paths[0];
    const single = Object.assign({}, payload, { path, paths: undefined, autoRename: payload.autoRename });
    delete single.paths;
    return { endpoint: '/api/extract', payload: single, title: '解压 ' + String(path).split('/').pop() };
  }
  return { endpoint: params.endpoint, payload, title: params.title };
}

function retryPasswordJob(id, kind) {
  const params = jobParams.get(id);
  const target = params ? retryTarget(params) : null;
  const mode = passwordModeForEndpoint(target ? target.endpoint : kind);
  askPassword('重新输入该任务的密码', async (pwd, encoding) => {
    try {
      const r = await api('/api/job-retry', 'POST', { id, password: pwd, passwordEncoding: encoding || '' });
      if (!r || !r.id) return;
      const taskPath = (target && target.payload && target.payload.path) || '';
      // 不覆盖用户为另一个包设置的会话密码；刷新后无参数则作为通用密码
      if (!sessionPasswordPath || !taskPath || sessionPasswordPath === taskPath) {
        setSessionPassword(pwd, encoding, taskPath);
      }
      rememberJob(r.id);
      startMonitor();
    } catch (e) { toast('重试失败: ' + e.message); }
  }, mode, null);
}

// 服务端按 id 存参数，前端重开后仍可处理，不依赖 jobParams

async function resolveSizeConfirm(id, action) {
  rememberJob(id);   // 立即登记，避免请求返回前轮询重复弹窗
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
  
  showConfirm(message || '该任务解压体积超过上限，是否继续解压？',
    () => resolveSizeConfirm(id, 'continued'),
    () => resolveSizeConfirm(id, 'cancelled'));
}

function anyActiveJobs(jobs) {
  if (!jobs) return true;   
  return jobs.some(j => !j.done);
}
function stopMonitor() {
  monitorRunning = false;
  monitorKick = false;
  clearTimeout(monitorTimer); monitorTimer = null;
}
function scheduleMonitor(delay) {
  clearTimeout(monitorTimer);
  monitorTimer = setTimeout(monitorTick, delay);
}
// 空闲/后台逐级退避到5s，别一直空转
async function monitorTick() {
  monitorTimer = null;
  if (!monitorRunning) return;
  if (document.hidden) { scheduleMonitor(Math.max(monitorDelay, 3000)); return; }
  let idle = false;
  try {
    const jobs = await refreshTasks();
    idle = jobs === null ? jobsRequestFailed : !anyActiveJobs(jobs);
    // 请求在飞期间启动过新任务：即使旧响应显示空闲，也不能停轮询。
    if (idle && activeTab !== 'tasks' && !monitorKick) { stopMonitor(); return; }
    monitorKick = false;
  } catch (e) {
    idle = true;
    setStatus(false, '任务监测连接失败: ' + e.message, 'jobs');
  }
  monitorDelay = idle ? Math.min(monitorDelay * 2, 5000) : POLL_ACTIVE_MS;
  scheduleMonitor(monitorDelay);
}
function startMonitor(skipRefresh) {
  if (monitorRunning) {
    // 新任务要尽快反映，把退避定时器拨回活跃间隔
    monitorDelay = POLL_ACTIVE_MS;
    monitorKick = true;
    if (monitorTimer != null) scheduleMonitor(POLL_ACTIVE_MS);
    return;
  }
  monitorRunning = true;
  monitorDelay = POLL_ACTIVE_MS;
  if (!skipRefresh) refreshTasks();
  scheduleMonitor(monitorDelay);
}
document.addEventListener('visibilitychange', () => {
  if (document.hidden || !monitorRunning) return;
  monitorDelay = POLL_ACTIVE_MS;
  refreshTasks();
  scheduleMonitor(POLL_ACTIVE_MS);
});

async function startJob(endpoint, payload, title) {
  try {
    const r = await api(endpoint, 'POST', Object.assign({}, payload, { title }));
    if (r.id) jobParams.set(r.id, { endpoint, payload, title });
    startMonitor();  // 内部会首次 refreshTasks，勿再重复轮询
    return r.id || null;
  } catch (e) {
    if (e.needPassword) {
      const bindPath = (payload && (payload.path || (payload.paths && payload.paths[0]))) || '';
      if (!sessionPasswordPath || sessionPasswordPath === bindPath) clearSessionPassword();
      askPassword(e.message, (pwd, encoding) => {
        
        setSessionPassword(pwd, encoding, bindPath);
        startJob(endpoint, withPassword(payload, pwd, encoding), title);
      }, passwordModeForEndpoint(endpoint));
      return null;
    }
    toast('启动失败: ' + e.message);
    return null;
  }
}


// webview 恢复勾选不触发 change，故主动复位：覆盖默认关，自动重命名默认开。
// 两组（解压/压缩）覆盖与自动重命名互斥，同一套逻辑。
for (const [overwriteId, renameId] of [
  ['overwrite', 'auto-rename'], ['ar-overwrite', 'ar-auto-rename']
]) {
  $(overwriteId).checked = false;
  $(renameId).checked = true;
  $(overwriteId).addEventListener('change', (e) => {
    if (e.target.checked) $(renameId).checked = false;
  });
  $(renameId).addEventListener('change', (e) => {
    if (e.target.checked) $(overwriteId).checked = false;
  });
}

$('btn-list').onclick = () => onExtractPrimary();
$('codepage').onchange = () => {
  const paths = extractSelection();
  // 批量改编码不能走单路径 /api/list，清空列表让用户重新批量解压
  if (paths.length >= 2) { invalidateListing(); return; }
  if (paths.length === 1) doList();
};
