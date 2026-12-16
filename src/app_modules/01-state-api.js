// —— 职责：全局状态、会话密码、BASE 与 api() 请求封装 ——
import { TrimApp } from './vendor/trimjs.js';

const app = new TrimApp();
const $ = (id) => document.getElementById(id);
let cfg = null;
let listing = null;
let listSeq = 0;          // list 序号丢弃乱序回包
let browseSeq = 0;        // browse 序号丢弃乱序回包
let sources = [];
let vault = [];
let vaultLoaded = false;  
let vaultPromise = null;  

let sessionPassword = '';
let sessionPasswordEncoding = '';
let sessionPasswordPath = '';
function clearSessionPassword() {
  sessionPassword = '';
  sessionPasswordEncoding = '';
  sessionPasswordPath = '';
  updatePasswordButton();
}
function setSessionPassword(pwd, encoding, path) {
  sessionPassword = pwd || '';
  sessionPasswordEncoding = encoding || '';
  sessionPasswordPath = path || '';
  updatePasswordButton();
}
// 未绑定包的密码也允许试用一次，否则「先设密码再打开」失效

function cachedPasswordFor(path) {
  if (!sessionPassword) return { password: '', passwordEncoding: '' };
  if (sessionPasswordPath === path || !sessionPasswordPath) {
    return { password: sessionPassword, passwordEncoding: sessionPasswordEncoding };
  }
  return { password: '', passwordEncoding: '' };
}
// 密码框排队，避免回调串台
let pendingQueue = [];
let pending = null;
// 按任务 ID 存参数，避免串台
const jobParams = new Map();

const BASE = (() => {
  const p = location.pathname.replace(/index\.html?$/i, '');
  return p.endsWith('/') ? p : p + '/';
})();

async function api(path, method = 'GET', payload = null, timeoutMs = 30000) {
  const init = { method, headers: {} };
  if (payload) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(payload); }
  // NAS 网络请求可能长时间挂起，故设超时
  const ctrl = new AbortController();
  init.signal = ctrl.signal;
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  let r, data = null;
  // 定时器必须在 finally 清理，否则失败请求泄漏 timeout
  
  try {
    try {
      r = await fetch(BASE + path.replace(/^\//, ''), init);
    } catch (e) {
      if (e.name === 'AbortError') throw new Error('请求超时，请稍后重试');
      throw e;
    }
    // 解析也计入超时，否则服务端不发 body 时请求永久挂起、in-flight 难复位
    
    try {
      data = await r.json();
    } catch (e) {
      if (e.name === 'AbortError') throw new Error('请求超时，请稍后重试');
      data = null;   
    }
  } finally {
    clearTimeout(timer);
  }
  if (!r.ok || (data && data.ok === false)) {
    const err = new Error((data && data.error) || ('HTTP ' + r.status));
    err.needPassword = !!(data && data.needPassword);
    throw err;
  }
  return data || {};
}
