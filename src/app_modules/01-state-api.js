// —— 职责：全局状态、会话密码、BASE 与 api() 请求封装 ——
import { TrimApp } from './vendor/trimjs.js';

const app = new TrimApp();
const $ = (id) => document.getElementById(id);
let cfg = null;
let listing = null;
let listSeq = 0;          // /api/list 请求序号，丢弃乱序回包。
let browseSeq = 0;        // /api/browse 请求序号，丢弃乱序回包。
let sources = [];
let vault = [];
let vaultLoaded = false;  // 密码库只在首次需要时拉取，变更后失效重拉。
let vaultPromise = null;  // 并发调用共用同一个 in-flight 请求。
// 当前包密码，仅内存；绑定路径，换包即失效。
let sessionPassword = '';
let sessionPasswordEncoding = '';
let sessionPasswordPath = '';
function clearSessionPassword() {
  sessionPassword = '';
  sessionPasswordEncoding = '';
  sessionPasswordPath = '';
  updatePasswordHint();
}
function setSessionPassword(pwd, encoding, path) {
  sessionPassword = pwd || '';
  sessionPasswordEncoding = encoding || '';
  sessionPasswordPath = path || '';
  updatePasswordHint();
}
// 只复用当前包的缓存密码；未绑定包（用户先设密码、后开包）的密码也允许
// 试用一次，成功后由调用方补绑到该路径，否则「先设密码再打开」永远不生效。
function cachedPasswordFor(path) {
  if (!sessionPassword) return { password: '', passwordEncoding: '' };
  if (sessionPasswordPath === path || !sessionPasswordPath) {
    return { password: sessionPassword, passwordEncoding: sessionPasswordEncoding };
  }
  return { password: '', passwordEncoding: '' };
}
// 密码框排队，避免回调串台。
let pendingQueue = [];
let pending = null;
// 按任务 ID 存参数，避免串台。
const jobParams = new Map();

const BASE = (() => {
  const p = location.pathname.replace(/index\.html?$/i, '');
  return p.endsWith('/') ? p : p + '/';
})();

async function api(path, method = 'GET', payload = null, timeoutMs = 30000) {
  const init = { method, headers: {} };
  if (payload) { init.headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(payload); }
  // 超时兜底：NAS 上走网络，请求可能长时间挂起。
  const ctrl = new AbortController();
  init.signal = ctrl.signal;
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  let r, data = null;
  // fetch 与响应体解析都放在同一个 finally 里：任何路径（含 fetch 抛错/超时）
  // 都必须清掉定时器，否则每次失败请求都会泄漏一个 timeout。
  try {
    try {
      r = await fetch(BASE + path.replace(/^\//, ''), init);
    } catch (e) {
      if (e.name === 'AbortError') throw new Error('请求超时，请稍后重试');
      throw e;
    }
    // 响应体解析也算在超时窗口内：服务端迟迟不发 body 时同样要中止，
    // 否则请求会永久挂起（任务轮询的 in-flight 标志也就再难复位）。
    try {
      data = await r.json();
    } catch (e) {
      if (e.name === 'AbortError') throw new Error('请求超时，请稍后重试');
      data = null;   // 空响应体或非 JSON 由下方按状态码处理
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
