// —— 职责：标签页切换与服务状态轮询 ——
let activeTab = '';
const allTabs = () => [...document.querySelectorAll('.tab')];
function showTab(name) {
  const changed = activeTab !== name;
  activeTab = name;
  const tabs = allTabs();
  for (const t of tabs) {
    const on = t.dataset.tab === name;
    t.classList.toggle('active', on);
    t.setAttribute('aria-selected', on ? 'true' : 'false');
    t.tabIndex = on ? 0 : -1;  
  }
  for (const p of document.querySelectorAll('.panel')) {
    const on = p.id === 'panel-' + name;
    p.hidden = !on;
    p.setAttribute('aria-hidden', on ? 'false' : 'true');
  }
  const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (changed) window.scrollTo({ top: 0, behavior: reduce ? 'auto' : 'smooth' });
  if (name === 'settings') loadVault();
  else if (changed) maskVaultPasswords();
  if (name === 'tasks') startMonitor();
  else if (!monitorRunning) stopStatus();   
}
for (const t of document.querySelectorAll('.tab')) {
  t.onclick = () => showTab(t.dataset.tab);
  
  t.addEventListener('keydown', (e) => {
    const tabs = allTabs();
    const i = tabs.indexOf(t);
    let next = null;
    if (e.key === 'ArrowRight') next = tabs[(i + 1) % tabs.length];
    else if (e.key === 'ArrowLeft') next = tabs[(i + tabs.length - 1) % tabs.length];
    else if (e.key === 'Home') next = tabs[0];
    else if (e.key === 'End') next = tabs[tabs.length - 1];
    if (!next) return;
    e.preventDefault();
    showTab(next.dataset.tab);
    next.focus();
  });
}


// 错误按来源分开记，否则 ping 成功会清掉 jobs 的失败提示


const statusMsgs = {};   
function setStatus(ok, text, source) {
  const el = $('conn-status');
  if (!el) return;
  statusMsgs[source || 'ping'] = ok ? '' : (text || '连接失败');
  const failed = Object.values(statusMsgs).find(Boolean);
  el.hidden = !failed;
  el.textContent = failed || '';
}
// 仅在任务页/监测时探活，否则空闲约1200次/小时无用请求；单飞防慢网堆叠

let statusInFlight = false;
async function checkStatus() {
  if (document.hidden || statusInFlight) return;
  if (activeTab !== 'tasks' && !monitorRunning) return;
  statusInFlight = true;
  try {
    await api('/api/ping');
    setStatus(true, '', 'ping');
  } catch (e) {
    setStatus(false, '连接失败: ' + e.message, 'ping');
  } finally {
    statusInFlight = false;
  }
}
let checkStatusTimer = null;
function startStatus() {
  if (checkStatusTimer == null) checkStatusTimer = setInterval(checkStatus, 3000);
}
function stopStatus() {
  clearInterval(checkStatusTimer); checkStatusTimer = null;
}
window.addEventListener('pagehide', () => {
  if (!document.persisted) { stopStatus(); stopMonitor(); }
});
window.addEventListener('pageshow', (e) => {
  if (e.persisted) { refreshTasks(); if (activeTab === 'tasks') startMonitor(); }
});