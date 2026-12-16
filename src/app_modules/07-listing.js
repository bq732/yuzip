// —— 职责：列目录与日志/大小格式化 ——
function invalidateListing() {
  // 手动改路径视为脱离文件管理器来源，清掉来源标记让提示回到通用文案。
  if (typeof clearAutoStartPending === 'function') clearAutoStartPending();
  const hint = $('path-hint');
  if (hint && hint.dataset.source) delete hint.dataset.source;
  // open-path 可能是逗号分隔的多个包；旧包仍在列表里就保留密码供批量复用。
  if (sessionPassword && sessionPasswordPath
      && !$('open-path').value.split(',').map(s => s.trim()).includes(sessionPasswordPath)) {
    clearSessionPassword();
  }
  if (listing) { listing = null; renderListing(); }
  // 路径变化（输入/选择/移除 chip）都要同步已选文件展示与入口按钮。
  if (typeof renderExtractChips === 'function') renderExtractChips();
}

// 文件列表
async function doList(password, passwordEncoding) {
  const path = $('open-path').value.trim();
  if (!path) { toast('请先填写压缩包路径'); return; }
  // 换包即丢弃旧包密码；已绑定到其它包的才清，未绑定的（先设密码后开包）保留试用。
  if (sessionPassword && sessionPasswordPath && sessionPasswordPath !== path) clearSessionPassword();
  const cached = cachedPasswordFor(path);
  const usePwd = password || cached.password;
  const useEnc = password !== undefined
    ? (passwordEncoding || '')
    : cached.passwordEncoding;
  const seq = ++listSeq;
  try {
    const result = await api('/api/list', 'POST', {
      path, codepage: $('codepage').value,
      password: usePwd, passwordEncoding: useEnc
    }, 60000);
    // 旧请求迟到：直接丢弃，别覆盖新包列表。
    if (seq !== listSeq || $('open-path').value.trim() !== path) return;
    // 用输入框原值绑定，后端返回的是规范化路径。
    result.path = path;
    listing = result;
    renderListing();
    // 后缀兜底时告知用户，避免误认为已确认。
    if (listing.notice) toast(listing.notice);
    // 密码验证成功则绑定当前包。
    if (listing.autoPassword && listing.autoPassword.used) {
      clearSessionPassword();
      toast('已自动匹配密码（来源：' + listing.autoPassword.source + '）');
    } else if (usePwd) {
      setSessionPassword(usePwd, useEnc, path);
    }
    // 从文件管理器打开且开启自动开始解压：列出内容后直接开始。
    consumeAutoStartAfterList(path, result);
  } catch (e) {
    if (seq !== listSeq || $('open-path').value.trim() !== path) return;
    if (e.needPassword) {
      // 缓存密码已失效，先清掉再弹框，避免输错后无法重输。
      clearSessionPassword();
      askPassword(e.message, (pwd, encoding) => {
        if (seq === listSeq && $('open-path').value.trim() === path) doList(pwd, encoding);
      }, 'extract', clearAutoStartPending);
      return;
    }
    clearAutoStartPending();
    // 密码错误则清掉本包缓存。
    if (e.message && (e.message.indexOf('密码错误') >= 0 || e.message.indexOf('wrong password') >= 0)) {
      clearSessionPassword();
    }
    // 非压缩包等非法文件：弹窗提示并中止。
    if (e.message && e.message.indexOf('无法识别该文件为压缩包') >= 0) {
      showAlert('无法打开', e.message + '。请选择压缩包文件。');
      listing = null;
      renderListing();
      return;
    }
    toast('打开失败: ' + e.message);
  }
}

function humanSize(n) {
  const v = Number(n);
  if (!v) return '0 B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0, x = v;
  while (x >= 1024 && i < u.length - 1) { x /= 1024; i++; }
  let s = i === 0 ? String(x) : x.toFixed(x >= 10 ? 0 : 1);
  // 四舍五入后可能正好进位到 1024（如 1048575 B 会显示成 1024 KB），再升一级。
  if (Number(s) >= 1024 && i < u.length - 1) {
    i++; s = (Number(s) / 1024).toFixed(1);
  }
  return s + ' ' + u[i];
}

// 任务控制台里 7-Zip 的 Size/Compressed 等字段是裸字节数，显示时换成自适应单位；
// 只改显示，复制输出仍拿接口返回的原始日志。
function formatLogSizes(text) {
  return text.replace(/^(\s*(?:Physical Size|Packed Size|Size|Compressed)\s*[:=]\s*)(\d+)\s*$/gm,
    (m, prefix, n) => prefix + humanSize(Number(n)));
}

function jobLogText(j) {
  const raw = (j.log && j.log.length) ? j.log.join('\n') : (j.error || '暂无输出');
  return formatLogSizes(raw);
}
