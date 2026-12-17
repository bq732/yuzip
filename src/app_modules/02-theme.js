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
function acceptHostTheme(value) {
  const mode = value?.theme ?? value;
  if (mode !== 'dark' && mode !== 'light') return;
  ++themeSeq;
  hostTheme = mode;
  drawTheme();
}
async function refreshHostTheme() {
  if (themeMode !== 'auto' || document.hidden) return;
  const seq = ++themeSeq;
  try {
    const config = await app.getPlatformConfig();
    if (seq === themeSeq) acceptHostTheme(config?.theme);
  } catch {} // 无宿主时不依赖浏览器的 prefers-color-scheme
}
$('theme-toggle').onclick = () => {
  themeMode = nextTheme();
  try { localStorage.setItem(themeKey, themeMode); } catch {}
  drawTheme();
  refreshHostTheme();
};
drawTheme();
refreshHostTheme();
try { Promise.resolve(app.$on('os/theme', acceptHostTheme)).catch(() => {}); } catch {}
window.addEventListener('focus', refreshHostTheme);
document.addEventListener('visibilitychange', refreshHostTheme);
