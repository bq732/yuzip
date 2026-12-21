// —— 职责：列目录与日志/大小格式化 ——
function invalidateListing() {
  // 手动改路径视为脱离文件管理器来源，清掉来源标记让提示回到通用文案
  listGuard.invalidate();
  clearAutoStartPending();
  const hint = $('path-hint');
  if (hint && hint.dataset.source) delete hint.dataset.source;
  
  if (sessionPassword && sessionPasswordPath
      && !extractSelection().includes(sessionPasswordPath)) {
    clearSessionPassword();
  }
  if (listing) { listing = null; renderListing(); }
  
  renderExtractChips();
  if (typeof resetOnceOptions === 'function') resetOnceOptions();
}


async function doList(password, passwordEncoding) {
  const path = currentExtractPath();
  if (!path) { toast('请先填写压缩包路径'); return; }
  // 换包只清已绑定其它包的密码；未绑定的保留试用（先设密码后开包）
  if (sessionPassword && sessionPasswordPath && sessionPasswordPath !== path) clearSessionPassword();
  const cached = cachedPasswordFor(path);
  const usePwd = password !== undefined ? password : cached.password;
  const useEnc = password !== undefined
    ? (passwordEncoding || '')
    : cached.passwordEncoding;
  const seq = listGuard.next();
  try {
    const result = await api('/api/list', 'POST', {
      path, paged: true, codepage: $('codepage').value,
      password: usePwd, passwordEncoding: useEnc
    }, 60000);
    // 丢弃迟到请求，避免覆盖新包列表
    if (!listGuard.isCurrent(seq) || currentExtractPath() !== path) return;
    // 用输入框原值绑定（后端返回的是规范化路径）
    result.path = path;
    listing = result;
    listing.selectAll = true;
    renderListing();
    // 后缀兜底需告知用户，避免误认为已确认
    if (listing.notice) toast(listing.notice);
    // 自动匹配成功则以它为准；否则绑定本次输入的密码
    if (listing.autoPassword && listing.autoPassword.used) {
      clearSessionPassword();
      toast('已自动匹配密码（来源：' + listing.autoPassword.source + '）');
    } else if (usePwd) {
      setSessionPassword(usePwd, useEnc, path);
    } else if (password !== undefined) {
      // 显式传入空密码也要清掉旧绑定，否则同名包下次会沿用旧缓存密码
      clearSessionPassword();
    }
    // 从文件管理器打开且开启自动开始解压：列出内容后直接开始
    consumeAutoStartAfterList(path, result);
  } catch (e) {
    if (!listGuard.isCurrent(seq) || currentExtractPath() !== path) return;
    if (e.needPassword) {
      // 先清失效缓存再弹框，避免输错后无法重输
      clearSessionPassword();
      askPassword(e.message, (pwd, encoding) => {
        if (listGuard.isCurrent(seq) && currentExtractPath() === path) doList(pwd, encoding);
        else clearAutoStartPending();
      }, 'extract', clearAutoStartPending);
      return;
    }
    // 密码错误则清掉本包缓存
    clearAutoStartPending();
    if (e.message && (e.message.indexOf('密码错误') >= 0 || e.message.indexOf('wrong password') >= 0)) {
      clearSessionPassword();
    }
    
    if (e.message && e.message.indexOf('无法识别该文件为压缩包') >= 0) {
      showAlert('无法打开', e.message + '。请选择压缩包文件。');
      listing = null;
      renderListing();
      return;
    }
    toast('打开失败: ' + e.message);
  }
}

// 仅用于界面显示：按 1024 进位、四舍五入到 1 位小数（大数进位后可能升一级），
// 与后端 _human_bytes / 7z 日志口径不同，复制与日志原文不经过这里，不要跨语言统一。
function humanSize(n) {
  const v = Number(n);
  if (!v) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0, x = v;
  while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
  let s = i === 0 ? String(x) : x.toFixed(x >= 10 ? 0 : 1);
  // 四舍五入可能进位到 1024（如 1048575B），需再升一级
  if (Number(s) >= 1024 && i < u.length - 1) {
    i++; s = (Number(s) / 1024).toFixed(1);
  }
  return s + ' ' + u[i];
}

// 只改显示单位，复制输出仍用接口原始日志

function formatLogSizes(text) {
  return text.replace(/^(\s*(?:Physical Size|Packed Size|Size|Compressed)\s*[:=]\s*)(\d+)\s*$/gm,
    (m, prefix, n) => prefix + humanSize(Number(n)));
}

function jobLogText(j) {
  const raw = (j.log && j.log.length) ? j.log.join('\n') : (j.error || '暂无输出');
  return formatLogSizes(raw);
}
