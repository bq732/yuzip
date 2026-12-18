// —— 职责：飞牛主题同步与固定偏好 ——
// 初始值与事件均来自飞牛。独立打开或桥接不可用时使用浅色。
const themeChoices = {
  auto: ['跟随系统', 'M17.45 12a5.45 5.45 0 1 1-10.9 0 5.45 5.45 0 1 1 10.9 0ZM3 9A9.5 9.5 0 0 1 19 5.6M19 2.3v3.6h-3.6M21 15a9.5 9.5 0 0 1-16 3.4M5 21.7v-3.6h3.6'],
  dark: ['固定深色', 'M20 15A9 9 0 0 1 9 3a9 9 0 1 0 11 12Z'],
  light: ['固定浅色', 'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1'],
};
const themeKey = 'com.yu.yuzip.theme';
let themeMode = 'auto', hostTheme = null, themeSeq = 0;
try {
  const saved = localStorage.getItem(themeKey);
  if (Object.hasOwn(themeChoices, saved)) themeMode = saved;
} catch {}
// 首次读取可能被 pageshow、前后台切换或主题事件替代，只接受最新结果。
let finishFirstTheme;
const firstTheme = new Promise(resolve => { finishFirstTheme = resolve; });
if (themeMode !== 'auto') finishFirstTheme();
async function waitForFirstTheme() {
  // 桥接无响应时沿用本次窗口上一次有效底色，保留对晚到结果的监听。
  const {themeScope, theme} = document.documentElement.dataset;
  const warm = themeScope && (theme === 'dark' || theme === 'light');
  const timer = setTimeout(() => finishFirstTheme('timeout'), warm ? 150 : 2000);
  const result = await firstTheme;
  clearTimeout(timer);
  if ((result === 'timeout' || warm) && !hostTheme && document.documentElement.dataset.theme === 'dark') {
    hostTheme = 'dark';
  }
  drawTheme();
}
function drawTheme() {
  const [label, icon] = themeChoices[themeMode];
  const effective = themeMode === 'auto' ? (hostTheme || 'light') : themeMode;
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
function acceptHostTheme(value) {
  const setting = value?.theme ?? value?.nightMode ?? value;
  const mode = (setting === 'auto' || setting === 'system') && deviceScheme
    ? (deviceScheme.matches ? 'dark' : 'light') : setting;
  if (mode !== 'dark' && mode !== 'light') return;
  ++themeSeq;
  finishFirstTheme();
  if (hostTheme !== mode) {
    try {
      const scope = document.documentElement.dataset.themeScope;
      sessionStorage.setItem('com.yu.yuzip.hostTheme' + (scope ? '.' + scope : ''), mode);
    } catch {}
    hostTheme = mode;
    drawTheme();
  }
}
async function refreshHostTheme() {
  const seq = ++themeSeq;
  if (themeMode !== 'auto' || document.hidden) return;
  try {
    const config = await app.getPlatformConfig();
    if (seq === themeSeq && !document.hidden) acceptHostTheme(config);
  } catch { /* 旧版宿主没有配置接口，保留最近一次有效主题。 */ }
  finally {
    if (seq === themeSeq && !document.hidden) finishFirstTheme();
  }
}
$('theme-toggle').onclick = () => {
  themeMode = nextTheme();
  try { localStorage.setItem(themeKey, themeMode); } catch {}
  drawTheme();
  refreshHostTheme();
};
if (themeMode !== 'auto') drawTheme();
refreshHostTheme();
(async () => {
  try {
    await app.$on('os/theme', acceptHostTheme);
  } catch { /* 移动端没有事件总线，通过外观变化与页面生命周期事件同步。 */ }
})();
if (deviceScheme?.addEventListener) deviceScheme.addEventListener('change', refreshHostTheme);
else deviceScheme?.addListener?.(refreshHostTheme);
window.addEventListener('focus', refreshHostTheme);
window.addEventListener('pageshow', refreshHostTheme);
window.addEventListener('pagehide', () => { ++themeSeq; });
document.addEventListener('resume', refreshHostTheme);
document.addEventListener('visibilitychange', refreshHostTheme);
