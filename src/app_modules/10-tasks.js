// —— 职责：任务轮询、任务行渲染、启动任务 ——
function rememberJob(id) {
  seenJobs.add(id);
  if (seenJobs.size > SEEN_JOBS_MAX) seenJobs.delete(seenJobs.values().next().value);
}
const seenJobs = new Set();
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
      toast('提交压缩包密码失败: ' + e.message);
    });
  }, 'extract', () => {
    api('/api/job-password', 'POST', { id: j.id, promptId: prompt.id, action: 'skip' })
      .catch(e => {
        promptedJobPrompts.delete(prompt.id);
        toast('跳过压缩包失败: ' + e.message);
      });
  });
}
let jobsInFlight = false;     // 上一个任务请求未回来时跳过本次轮询
let monitorTimer = null;      // 面板打开时轮询任务列表（setTimeout 链，空闲退避）
let monitorRunning = false;
let monitorKick = false;

const POLL_ACTIVE_MS = 600;
let monitorDelay = POLL_ACTIVE_MS;

let firstTaskSync = true;

function describe(j) {
  // 进行中任务无 result，不能落到“完成”兜底，否则被误读为已结束
  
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
    
    return r.note ? `${main}；${r.note}` : main;
  }
  if (r.output) {
    const parts = [`已生成 ${r.output}`];
    if (r.volumes) parts.push(`共 ${r.volumes} 个分卷`);
    
    const main = parts.join('，');
    return r.note ? `${main}；${r.note}` : main;
  }
  return r.note || '完成';
}

function jobStatus(j) {
  if (j.state === 'settling') return { text: '等待批次收尾', cls: 'queued' };
  if (j.state === 'interrupted') return { text: '已中断', cls: 'failed' };
  if (j.state === 'committing') return { text: '提交中', cls: 'running' };
  if (j.queued && !j.done) return { text: '排队中', cls: 'queued' };
  if (!j.done && j.passwordPrompt) return { text: '等待密码', cls: 'queued' };
  if (!j.done) return { text: '进行中', cls: 'running' };
  if (j.confirmResolved === 'continued') return { text: '已继续', cls: 'done' };
  if (j.confirmResolved === 'cancelled' || j.cancelled || (j.error && j.error.indexOf('已取消') >= 0)) return { text: '已停止', cls: 'cancelled' };
  if (j.ok && (j.state === 'partial' || j.result?.originalDeleteError || j.result?.nestedPartial || j.result?.partial || j.result?.skipped)) return { text: '部分完成', cls: 'partial' };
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
  if (j.state === 'waiting' && j.expiresAt) {
    return '请在 ' + new Date(j.expiresAt * 1000).toLocaleTimeString() + ' 前处理';
  }
  const pct = Math.round(j.progress || 0);
  let s = '';
  if (j.result?.nestedPartial) return '已解开 ' + (j.result.nestedCount || 0) + ' / ' + (j.result.nestedTotal || '—') + ' 个内层包';
  if (j.queued) return '等待执行名额';
  s += pct + '%';
  if (j.started) s += ' · 用时 ' + fmtElapsed(j.elapsed);
  if (j.batchId) s += ' · 批次 ' + j.batchId.slice(-5);
  return s;
}

function renderNestedDetails(row, j) {
  const result = j.result;
  if (!result?.nestedTotal || row.querySelector('.nested-details')) return;
  if (!result.nestedDetails) {
    if (row.querySelector('.load-details')) return;
    const btn = document.createElement('button');
    btn.className = 'ghost load-details';
    btn.textContent = '内层明细 · 解开 ' + (result.nestedCount || 0) + ' / ' + result.nestedTotal + ' · 保留 ' + result.nestedKept;
    btn.onclick = async () => {
      try {
        const r = await api('/api/job?id=' + encodeURIComponent(j.id));
        btn.remove();
        renderNestedDetails(row, r.job);
        const details = row.querySelector('.nested-details');
        if (details) details.open = true;
      } catch (e) { toast(e.message); }
    };
    row.querySelector('.task-detail').after(btn);
    return;
  }
  const details = document.createElement('details');
  details.className = 'nested-details';
  const summary = document.createElement('summary');
  const total = result.nestedTotal;
  const shown = result.nestedDetails.length;
  const counts = '解开 ' + (result.nestedCount || 0) + '，保留 ' + (result.nestedKept || 0);
  summary.textContent = '内层解压明细（' + counts + (shown < total ? '，显示 ' + shown + ' / ' + total : '') + '）';
  details.appendChild(summary);
  for (const item of result.nestedDetails) {
    const line = document.createElement('div');
    line.className = 'nested-row';
    const text = document.createElement('span');
    text.textContent = '第 ' + item.depth + ' 层 · ' + item.path + ' · ' + item.reason;
    if (item.state !== 'done') text.className = 'nested-warning';
    line.appendChild(text);
    if (item.token) {
      const retry = document.createElement('button');
      retry.type = 'button';
      retry.className = 'ghost';
      retry.textContent = '单独重试';
      retry.title = '新建任务，自动重命名并保留此压缩包';
      retry.onclick = async () => {
        retry.disabled = true;
        try {
          await api('/api/retry-nested', 'POST', { id: j.id, token: item.token });
          retry.textContent = '已提交';
          startMonitor();
        } catch (e) {
          retry.disabled = false;
          toast('无法重试 ' + e.message);
        }
      };
      line.appendChild(retry);
    }
    details.appendChild(line);
  }
  row.querySelector('.task-detail').after(details);
}

// 任务行操作按钮（重新输入密码 / 查看并确认 / 重试 / 停止任务 / 删除记录）：全量创建与增量更新共用同一份定义。
const TASK_ACTIONS = {
  retry: {
    cls: 'ghost task-retry', text: '重新输入密码',
    onclick: j => () => retryPasswordJob(j.id, j.kind),
  },
  confirm: {
    cls: 'ghost task-confirm', text: '查看并确认',
    onclick: j => () => showSizeConfirm(j.id, j.error),
  },
  retryFailed: {
    cls: 'ghost task-retry-failed', text: '重试',
    onclick: j => async (ev) => {
      const btn = ev && ev.currentTarget;
      if (btn) btn.disabled = true;
      try {
        const r = await api('/api/job-retry', 'POST', { id: j.id });
        toast(r && r.id ? '任务已重新提交' : '无法重试该任务');
        startMonitor();
        refreshTasks();
      } catch (e) {
        if (btn) btn.disabled = false;
        toast('重试失败: ' + e.message);
      }
    },
  },
  stop: {
    cls: 'ghost danger task-stop', text: '停止任务',
    onclick: j => async () => {
      try {
        const r = await api('/api/cancel', 'POST', { id: j.id });
        toast(r && r.cancelled ? '已请求停止' : '任务不存在或已结束');
        refreshTasks();
      } catch (e) { toast('停止失败: ' + e.message); }
    },
  },
  remove: {
    cls: 'ghost danger task-remove', text: '删除记录',
    onclick: j => async (ev) => {
      const btn = ev && ev.currentTarget;
      if (btn) btn.disabled = true;
      if (!j.done) {
        // 进行中的任务：先确认，删除记录会同时停止任务。
        const ok = await confirmDialog('任务尚未结束，删除记录将停止该任务，是否继续？',
          { title: '删除任务记录', action: '停止并删除' });
        if (!ok) { if (btn) btn.disabled = false; return; }
      }
      try {
        const r = await api('/api/job-delete', 'POST', { id: j.id });
        toast(r && r.removed ? '记录已删除' : '已请求停止，任务结束后自动移除记录');
        refreshTasks();
      } catch (e) {
        if (btn) btn.disabled = false;
        toast('删除失败: ' + e.message);
      }
    },
  },
};
function canRetryFailed(j) {
  return !!(j.done && !j.ok && j.retryable && !j.needPassword && !j.needConfirm && !j.cancelled);
}
function makeTaskAction(kind, j) {
  const def = TASK_ACTIONS[kind];
  const btn = document.createElement('button');
  btn.className = def.cls; btn.type = 'button'; btn.textContent = def.text;
  btn.onclick = def.onclick(j);
  return btn;
}

function taskFolder(j) {
  // 解压返回实际落盘目录，压缩返回成品文件名。其他任务的 output 可能是命令日志。
  const {dest, output} = j.result || {};
  if (j.kind === 'extract' && dest?.startsWith('/')) return dest;
  if (j.kind === 'archive' && output?.startsWith('/')) return parentPath(output) || '/';
  return '';
}

async function openTaskFolder(button, folder) {
  if (button.disabled) return;
  if (app.isStandaloneWeb || typeof app.openFileManager !== 'function') {
    toast('请在飞牛中打开文件管理器，目录为 ' + folder);
    return;
  }
  button.disabled = true;
  try {
    const res = await app.openFileManager(folder);
    if (res === false || res?.code != null && res.code !== 0 || res?.success === false)
      throw Error(res?.msg || res?.message || '飞牛未能打开该目录');
  } catch (e) {
    toast(grantUnavailable(e) ? '当前飞牛版本不支持打开文件管理器' :
      '无法打开文件夹，' + (e?.msg || e?.message || '请检查目录和访问权限'));
  } finally {
    button.disabled = false;
  }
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
  logToggle.onclick = async () => {
    const expanded = row.classList.toggle('expanded');
    logToggle.textContent = expanded ? '收起输出' : '查看输出';
    if (expanded) await loadTaskLog(row, j.id);
    if (expanded) { const pre = row.querySelector('.task-console'); if (pre) pre.scrollTop = pre.scrollHeight; }
  };
  actions.appendChild(logToggle);
  const folder = taskFolder(j);
  if (folder) {
    const open = document.createElement('button');
    open.type = 'button'; open.className = 'ghost open-folder';
    open.textContent = '打开文件夹'; open.title = folder;
    open.onclick = () => openTaskFolder(open, folder);
    actions.appendChild(open);
  }
  // 轮询只回末尾日志，复制时才取完整
  const copy = document.createElement('button');
  copy.className = 'ghost copy-output'; copy.type = 'button';
  copy.textContent = '复制输出';
  copy.onclick = async () => {
    let text = '';
    try {
      const r = await api('/api/job/log?id=' + encodeURIComponent(j.id));
      if (r && Array.isArray(r.log) && r.log.length) text = formatLogSizes(r.log.join('\n'));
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
  if (j.done && j.needPassword && !j.ok) actions.appendChild(makeTaskAction('retry', j));
  if (j.done && j.needConfirm && !j.ok) actions.appendChild(makeTaskAction('confirm', j));
  if (canRetryFailed(j)) actions.appendChild(makeTaskAction('retryFailed', j));
  if (j.queued && !j.done) {
    const first = document.createElement('button');
    first.className = 'ghost task-first'; first.textContent = '优先执行';
    first.onclick = async () => {
      try { const r = await api('/api/prioritize','POST',{id:j.id}); toast(r.moved ? '已移至队首' : '任务已启动'); }
      catch(e) { toast(e.message); }
    };
    actions.appendChild(first);
  }
  if (!j.done) actions.appendChild(makeTaskAction('stop', j));
  actions.appendChild(makeTaskAction('remove', j));

  const console_ = document.createElement('pre');
  console_.className = 'task-console';
  console_.textContent = jobLogText(j);

  row.append(head, bar, meta, detail, actions, console_);
  renderNestedDetails(row, j);
  return row;
}

// 只更新变化部分，保留展开态/滚动位/焦点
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
  renderNestedDetails(row, j);
  const actions = row.querySelector('.task-actions');
  if (actions) {
    if (!j.queued) actions.querySelector('.task-first')?.remove();
    // 增量同步：按需增删按钮；重试/确认/停止插在删除记录之前，删除记录始终保留。
    for (const [kind, want] of [
      ['retry', !!(j.done && j.needPassword && !j.ok)],
      ['confirm', !!(j.done && j.needConfirm && !j.ok)],
      ['retryFailed', canRetryFailed(j)],
      ['stop', !j.done],
    ]) {
      const sel = '.' + TASK_ACTIONS[kind].cls.split(' ').pop();
      const existing = actions.querySelector(sel);
      if (want && !existing) {
        const btn = makeTaskAction(kind, j);
        const later = actions.querySelector(kind === 'stop' ? '.task-remove' : '.task-stop, .task-remove');
        if (later && later !== btn) actions.insertBefore(btn, later); else actions.appendChild(btn);
      } else if (!want && existing) {
        existing.remove();
      }
    }
    if (!actions.querySelector('.task-remove')) actions.appendChild(makeTaskAction('remove', j));
  }
  if (!j.done && row.classList.contains('expanded')) loadTaskLog(row, j.id);
}

async function loadTaskLog(row, id) {
  if (row.dataset.loading) return;
  row.dataset.loading = '1';
  try {
    const r = await api('/api/job/log?id=' + encodeURIComponent(id));
    const pre = row.querySelector('.task-console');
    const follow = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 24;
    pre.textContent = jobLogText(r);
    if (follow) pre.scrollTop = pre.scrollHeight;
  } catch (e) { toast(e.message); }
  finally { delete row.dataset.loading; }
}

const historyRows = new Map();
let historyLimit = 40;
let batchTotals = {};
const collapsedBatches = new Set();
function category(j) {
  if (j.state === 'settling') return 'running';
  if (j.passwordPrompt || j.needPassword || j.needConfirm || j.state === 'partial' || j.result?.originalDeleteError || j.result?.nestedPartial ||
      j.result?.partial || j.result?.skipped || (j.done && !j.ok && !j.cancelled && !j.confirmResolved)) return 'attention';
  return j.done ? 'ended' : 'running';
}
function drawTaskList(list, jobs) {
  const filter = $('task-filter').value;
  const order = ['attention','running','ended'];
  const totals = order.map(k => jobs.filter(j => category(j) === k).length);
  $('task-totals').textContent = '待处理 ' + totals[0] + ' · 执行中与排队 ' + totals[1] + ' · 已结束 ' + totals[2];
  const sorted = [...jobs].sort((a,b) => order.indexOf(category(a)) - order.indexOf(category(b)) || b.started - a.started);
  const elements = new Map([...list.children].map(r => [r.dataset.id,r]));
  const groups = new Map();
  for (const j of sorted) {
    if (filter === 'retryable' ? !j.retryable : filter && category(j) !== filter) continue;
    const id = j.batchId || j.id;
    if (!groups.has(id)) groups.set(id, []);
    groups.get(id).push(j);
  }
  let anchor = list.firstChild;
  function place(row,id) {
    elements.delete(id);
    row.dataset.id = id;
    if (anchor !== row) list.insertBefore(row,anchor);
    anchor = row.nextSibling;
  }
  for (const [id, rows] of groups) {
    const total = batchTotals[id];
    if (rows.length > 1 || total?.total > 1) {
      const key = 'batch-' + id;
      const btn = elements.get(key) || document.createElement('button');
      btn.className = 'ghost batch-group';
      btn.textContent = (collapsedBatches.has(id) ? '▸ ' : '▾ ') + '批次 ' + id.slice(-5) +
        ' · 已结束 ' + (total?.done ?? rows.filter(j => j.done).length) + ' / ' + (total?.total ?? rows.length) + ' · 待处理 ' + rows.filter(j => category(j) === 'attention').length;
      btn.onclick = () => {
        if (collapsedBatches.has(id)) collapsedBatches.delete(id); else collapsedBatches.add(id);
        drawTaskList(list,jobs);
      };
      place(btn,key);
      const pending = rows.filter(j => !j.done);
      if (pending.length) {
        const stopKey = 'stop-' + id;
        const stop = elements.get(stopKey) || document.createElement('button');
        stop.className = 'ghost danger batch-stop';
        stop.textContent = '停止本组 ' + pending.length + ' 项';
        stop.onclick = async () => {
          if (!(await confirmDialog('停止当前组的 ' + pending.length + ' 个未结束任务？',
            { title: '停止任务', action: '停止' }))) return;
          stop.disabled = true;
          let failed = 0;
          for (const j of pending) {
            try { await api('/api/cancel','POST',{id:j.id}); }
            catch { failed++; }
          }
          stop.disabled = false;
          if (failed) toast(failed + ' 个任务停止失败，请检查任务状态');
          refreshTasks();
        };
        place(stop,stopKey);
      }
      if (collapsedBatches.has(id)) continue;
    }
    for (const j of rows) {
      let row = elements.get(j.id);
      if (!row) row = taskRow(j,false);
      else if (row.dataset.done !== String(j.done) || (row.dataset.state === 'settling' && j.state !== 'settling')) {
        const fresh = taskRow(j,row.classList.contains('expanded'));
        row.replaceWith(fresh);
        if (anchor === row) anchor = fresh;
        row = fresh;
        if (row.classList.contains('expanded')) loadTaskLog(row,j.id);
      } else if (!j.clearable) updateTaskRow(row,j);
      row.dataset.done = String(j.done);
      row.dataset.state = j.state || '';
      place(row,j.id);
    }
  }
  for (const row of elements.values()) row.remove();
}
$('task-filter').onchange = () => refreshTasks();
$('task-more').onclick = () => { historyLimit += 40; refreshTasks(); };

// 并发调用时返回 null（上一请求未回则跳过，避免乱序与重复处理），调用方需处理 null。
async function refreshTasks() {
  if (jobsInFlight) return null;
  jobsInFlight = true;
  try {
    // 请求发出后才提交的新任务可能不在本次响应中，必须保留其密码重试参数。
    const tracked = [...jobParams.keys()];
    const since = [...historyRows.keys()].join(',');
    const revision = downloadRevision;
    const snapshot = activeTab === 'tasks' ? '&downloads=' + encodeURIComponent(revision) : '';
    const r = await api('/api/jobs?compact=1&limit=' + historyLimit + '&since=' + since + snapshot, 'GET', null, 20000);
    if (r.downloads && !downloadBusy && revision === downloadRevision) renderDownloads(r.downloads);
    batchTotals = r.batches || {};
    setStatus(true, '', 'jobs');
    const changed = new Map((r.jobs || []).map(j => [j.id,j]));
    const jobs = r.ids ? r.ids.map(id => changed.get(id) || historyRows.get(id)).filter(Boolean) : [...changed.values()];
    historyRows.clear();
    for (const j of jobs) if (j.clearable) historyRows.set(j.id,j);
    $('task-more').hidden = !r.more;
    const active = jobs.filter(j => !j.done || j.state === 'settling').length;
    const badge = $('task-badge');
    badge.hidden = active === 0;
    badge.textContent = active;
    $('tasks-empty').hidden = jobs.length > 0;
    const qi = $('queue-info');
    if (qi) {
      
      const parts = [];
      if (r.max) parts.push('重任务上限 ' + r.max + ' · 当前生效 ' + (r.effectiveMax ?? r.max));
      if (r.lightMax) parts.push('轻任务并发 ' + r.lightMax);
      qi.textContent = parts.length
        ? `· ${parts.join('/')}${r.queued ? ' · 排队 ' + r.queued : ''}`
        : '';
    }
    
    const ph = $('parallel-hint');
    if (ph) {
      const activeCount = (r.running || 0) + (r.lightRunning || 0);
      const waiting = jobs.filter(j => j.passwordPrompt || j.needPassword || j.needConfirm).length;
      ph.textContent = '全局运行 ' + activeCount + ' · 列表与预检 ' + (r.syncRunning || 0) + ' · 本账号等待输入 ' + waiting;
    }
    const pl = $('parallel-limit');
    if (pl) {
      pl.disabled = cfg?.canSetParallel === false;
      pl.title = pl.disabled ? '只有获授权的管理员可以修改全局并发' : '';
    }
    if (pl && r.max && Number(pl.value) !== r.max) {
      // 仅下拉存在该选项时赋值，否则空串被后端当成 0
      if ([...pl.options].some(o => Number(o.value) === r.max)) pl.value = String(r.max);
    }
    const list = $('task-list');
    // 后端只留 JOB_MAX 个任务，同步清理参数
    const liveIds = new Set(jobs.map(j => j.id));
    for (const key of tracked) if (!liveIds.has(key)) jobParams.delete(key);

    drawTaskList(list, jobs);

    for (const j of jobs) {
      if (!j.done) handleActiveJobPrompt(j);
      if (j.done && j.state !== 'settling' && !seenJobs.has(j.id)) {
        // 服务端按任务 id 封存参数，待密码/待确认任务即使首刷也要弹框，不依赖本会话 jobParams
        if (j.needPassword && !j.ok) {
          rememberJob(j.id);
          retryPasswordJob(j.id, j.kind);
        } else if (j.needConfirm && !j.ok) {
          rememberJob(j.id);
          showSizeConfirm(j.id, j.error);
        } else if (firstTaskSync && !jobParams.has(j.id)) {
          // 仅跳过首刷时的普通历史任务提示
          rememberJob(j.id);
        } else {
          rememberJob(j.id);
          toast(j.ok ? '任务' + jobStatus(j).text + ' · ' + (j.title || j.kind) : (j.cancelled ? '任务已停止' : '任务失败: ' + (j.error || '')));
        }
      }
    }
    firstTaskSync = false;   
    return jobs;
  } catch (e) {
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
      jobParams.set(r.id, {endpoint: '/api/' + kind, payload: {path: taskPath}});
      startMonitor();
    } catch (e) { toast('重试失败: ' + e.message); }
  }, mode, null);
}

// 服务端按 id 存参数，前端重开后仍可处理，不依赖 jobParams

async function resolveSizeConfirm(id, action) {
  rememberJob(id);   // 立即登记，避免请求返回前轮询重复弹窗
  try {
    const r = await api('/api/resolve-confirm', 'POST', { id, action });
    // 继续后的新任务不登记 seenJobs，否则它首次需要密码时不会弹框
    if (action === 'continued' && r.id) { startMonitor(); }
    refreshTasks();
    if (action === 'cancelled') toast('已取消解压');
  } catch (e) {
    toast('处理失败: ' + e.message);
  }
}
function showSizeConfirm(id, message) {
  showConfirm(message || '该任务解压体积超过上限，是否继续解压？',
    () => resolveSizeConfirm(id, 'continued'), {
      title: '体积超限提醒', action: '继续解压', cancel: '取消解压',
      hint: '继续解压将绕过体积上限，但压缩比异常与不安全路径仍会被拦截。超大文件可能占满磁盘，请确认空间充足。',
      onCancel: () => resolveSizeConfirm(id, 'cancelled')
    });
}

function anyActiveJobs(jobs) {
  if (!jobs) return true;   
  return jobs.some(j => !j.done || j.state === 'settling');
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
    idle = !anyActiveJobs(jobs);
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

async function startJob(endpoint, payload, title, onSubmitted) {
  try {
    const r = await api(endpoint, 'POST', Object.assign({}, payload, { title }));
    if (r.id) {
      jobParams.set(r.id, { endpoint, payload: {path: payload.path}, title });
      startMonitor();  // 内部会首次 refreshTasks，勿再重复轮询
      if (typeof onSubmitted === 'function') onSubmitted();
    }
    return r.id || null;
  } catch (e) {
    if (e.needPassword) {
      const bindPath = (payload && (payload.path || (payload.paths && payload.paths[0]))) || '';
      if (!sessionPasswordPath || sessionPasswordPath === bindPath) clearSessionPassword();
      askPassword(e.message, (pwd, encoding) => {
        
        setSessionPassword(pwd, encoding, bindPath);
        startJob(endpoint, withPassword(payload, pwd, encoding), title, onSubmitted);
      }, passwordModeForEndpoint(endpoint));
      return null;
    }
    toast('启动失败: ' + e.message);
    return null;
  }
}


// webview 恢复勾选不触发 change，故主动复位：覆盖默认关，自动重命名默认开。
$('btn-list').onclick = () => onExtractPrimary();
$('codepage').onchange = () => {
  const paths = extractSelection();
  // 批量改编码不能走单路径 /api/list，清空列表让用户重新批量解压
  if (paths.length >= 2) { invalidateListing(); return; }
  if (paths.length === 1) doList();
};


let recoveryRequest;
async function loadRecoveries(notify = false) {
  const request = recoveryRequest = {};
  try {
    const {items = []} = await api('/api/recoveries');
    if (request !== recoveryRequest) return;
    $('recoveries').hidden = !items.length;
    const list = $('restore-list');
    list.replaceChildren();
    for (const item of items) {
      const btn = document.createElement('button');
      btn.className = 'ghost';
      btn.textContent = '核对 ' + item.count + ' 个旧文件 · ' + item.folder;
      btn.onclick = () => showConfirm('原位置已有文件时将另存为“.恢复”副本。\n' +
        (item.count > item.paths.length ? '仅列前 20 项，将恢复全部 ' + item.count + ' 项。\n' : '') +
        item.paths.join('\n'), async () => {
          btn.disabled = true;
          try {
            const r = await api('/api/recover','POST',{id:item.id},120000);
            showAlert('已恢复 ' + r.paths.length + ' 个旧文件',r.paths.slice(0,100).join('\n'));
          } catch (e) { showAlert('恢复未完成', e.message); }
          finally { loadRecoveries(); }
        }, { title: '核对恢复清单', action: '恢复旧文件' });
      list.appendChild(btn);
    }
    if (items.length && notify) toast('发现待恢复的旧文件，请在任务页核对');
  } catch (e) { if (!notify) toast('无法检查待恢复文件 ' + e.message); }
}
