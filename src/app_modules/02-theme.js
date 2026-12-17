// —— 职责：飞牛主题同步与固定偏好 ——
// 初始值与事件均来自飞牛。独立打开或桥接不可用时使用浅色。
const themeChoices = {
  auto: ['跟随系统', 'M17.45 12a5.45 5.45 0 1 1-10.9 0 5.45 5.45 0 1 1 10.9 0ZM3 9A9.5 9.5 0 0 1 19 5.6M19 2.3v3.6h-3.6M21 15a9.5 9.5 0 0 1-16 3.4M5 21.7v-3.6h3.6'],
  dark: ['固定深色', 'M20 15A9 9 0 0 1 9 3a9 9 0 1 0 11 12Z'],
  light: ['固定浅色', 'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1'],
};
const themeKey = 'com.yu.yuzip.theme';
let themeMode = 'auto', hostTheme = 'light', themeSeq = 0;
try {
  const saved = localStorage.getItem(themeKey);
  if (Object.hasOwn(themeChoices, saved)) themeMode = saved;
} catch {}
function drawTheme() {
  const [label, icon] = themeChoices[themeMode];
  const effective = themeMode === 'auto' ? hostTheme : themeMode;
  document.documentElement.dataset.theme = effective;
  document.documentElement.dataset.themeMode = themeMode;
  $('theme-icon').setAttribute('d', icon);
  $('theme-label').textContent = label;
  const btn = $('theme-toggle');
  btn.title = label + (themeMode === 'auto' ? '（飞牛' + (effective === 'dark' ? '深色' : '浅色') + '）' : '') + '，点击切换到' + themeChoices[nextTheme()][0];
  btn.setAttribute('aria-label', btn.title);
}
function nextTheme() {
  return { auto: 'dark', dark: 'light', light: 'auto' }[themeMode];
}
// TrimJS 0.7 的移动端没有 $on。设备外观变化仅触发重读，飞牛固定主题始终优先。
const deviceScheme = window.matchMedia?.('(prefers-color-scheme: dark)');
let themeTimer, mobileWatch = false;
function acceptHostTheme(value) {
  const setting = value?.theme ?? value?.nightMode ?? value;
  const mode = (setting === 'auto' || setting === 'system') && deviceScheme
    ? (deviceScheme.matches ? 'dark' : 'light') : setting;
  if (mode !== 'dark' && mode !== 'light') return;
  ++themeSeq;
  if (hostTheme !== mode) {
    hostTheme = mode;
    drawTheme();
  }
}
function stopThemeCheck() {
  ++themeSeq;
  clearTimeout(themeTimer);
}
function refreshHostTheme() {
  stopThemeCheck();
  if (themeMode !== 'auto' || document.hidden) return;
  // 返回 App 时原生配置可能晚于 WebView 更新。先即时读取，再短暂复查。
  const read = async (attempt = 0) => {
    if (themeMode !== 'auto' || document.hidden) return;
    const seq = ++themeSeq;
    try {
      const config = await app.getPlatformConfig();
      if (seq !== themeSeq) return;
      acceptHostTheme(config);
    } catch {
      if (seq !== themeSeq) return;
    }
    if (!mobileWatch && app.isWeb !== false) return;
    const delay = [300,1200][attempt] ?? 5000;
    themeTimer = setTimeout(() => read(attempt + 1),delay);
  };
  read();
}
$('theme-toggle').onclick = () => {
  themeMode = nextTheme();
  try { localStorage.setItem(themeKey, themeMode); } catch {}
  drawTheme();
  refreshHostTheme();
};
drawTheme();
refreshHostTheme();
(async () => {
  try {
    await app.$on('os/theme', acceptHostTheme);
  } catch {
    // 仅在原生桥接或 iOS 内嵌页面启用兜底。桌面仍走飞牛事件。
    mobileWatch = app.isWeb === false || /iP(ad|hone|od)/.test(navigator.userAgent) ||
      (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
    if (mobileWatch) refreshHostTheme();
  }
})();
if (deviceScheme?.addEventListener) deviceScheme.addEventListener('change', refreshHostTheme);
else deviceScheme?.addListener?.(refreshHostTheme);
window.addEventListener('focus', refreshHostTheme);
window.addEventListener('pageshow', refreshHostTheme);
window.addEventListener('pagehide', stopThemeCheck);
document.addEventListener('resume', refreshHostTheme);
document.addEventListener('visibilitychange', refreshHostTheme);
