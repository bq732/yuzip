// —— 职责：飞牛主题同步与固定偏好 ——
// 跟随模式先读取当前飞牛窗口，SDK 返回的主题始终优先。
const themeChoices = {
  auto: ['跟随系统', 'M17.45 12a5.45 5.45 0 1 1-10.9 0 5.45 5.45 0 1 1 10.9 0ZM3 9A9.5 9.5 0 0 1 19 5.6M19 2.3v3.6h-3.6M21 15a9.5 9.5 0 0 1-16 3.4M5 21.7v-3.6h3.6'],
  dark: ['固定深色', 'M20 15A9 9 0 0 1 9 3a9 9 0 1 0 11 12Z'],
  light: ['固定浅色', 'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1'],
};
const themeKey = 'com.yu.yuzip.theme';
const hostThemeKey = 'com.yu.yuzip.hostTheme';
const hostFrame = window.startupFrame;
delete window.startupFrame;
let startupTheme = window.mobileStartup?.theme;
delete window.mobileStartup;
let themeMode = 'auto', hostTheme = null, themeSeq = 0;
try {
  const saved = localStorage.getItem(themeKey);
  if (Object.hasOwn(themeChoices, saved)) themeMode = saved;
} catch {}
function backgroundRGBA(color) {
  if (/^rgba?\(/.test(color)) return color.match(/[\d.]+/g).map(Number);
  // 浏览器可能保留 color(srgb …)、oklch(…) 等写法。只转换 CSS 色值，不读取页面像素。
  if (!color || !CSS.supports('color', color)) return null;
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = 1;
  const ctx = canvas.getContext('2d');
  if (!ctx) return null;
  ctx.fillStyle = color;
  ctx.fillRect(0, 0, 1, 1);
  const [r,g,b,a] = ctx.getImageData(0, 0, 1, 1).data;
  return [r,g,b,a / 255];
}
function frameTheme(frame) {
  // 飞牛桌面的 html.class 与当前主题可能不同。以下 DOM 仅用于首屏，移动端可能没有这些节点。
  const mode = frame.ownerDocument.body?.getAttribute('theme-mode');
  if (mode === 'dark' || mode === 'light') return mode;

  // 底板和内容区是兄弟节点。限定到当前窗口，避免读到其他应用或桌面背景。
  const shell = frame.closest('.trim-ui__app-layout--window');
  const backdrop = shell?.querySelector(':scope > .trim-ui__app-layout--background');
  let remaining = 1, brightness = 0, scheme;
  for (let el = backdrop || frame; el; el = el.parentElement || el.getRootNode().host) {
    const style = getComputedStyle(el);
    const declared = style.colorScheme?.replace(/\bonly\b/g, '').trim();
    if (!scheme && (declared === 'dark' || declared === 'light')) scheme = declared;
    const rgba = backgroundRGBA(style.backgroundColor);
    if (!rgba) break;
    const [r,g,b,a = 1] = rgba;
    brightness += remaining * a * (0.299*r + 0.587*g + 0.114*b);
    remaining *= 1 - a;
    // 即使后面一层全黑或全白也不改变判断时，不必继续查找。
    if (brightness >= 128) return 'light';
    if (brightness + 255 * remaining < 128) return 'dark';
    if (el === shell || style.backgroundImage !== 'none') break;
  }
  // 飞牛浅色桌面会移除 theme-mode。只有当前桌面窗口的底色无法判定时才用这个信号。
  if (shell && mode === null) return 'light';
  return scheme;
}
function initialTheme() {
  try {
    const mode = hostFrame && frameTheme(hostFrame);
    if (mode) return mode;
  } catch { /* 宿主不可访问时仍可直接启动。 */ }
  try { if (localStorage.getItem(hostThemeKey) === 'dark') return 'dark'; } catch {}
  return 'light';
}
function drawTheme() {
  const [label, icon] = themeChoices[themeMode];
  const effective = themeMode === 'auto' ? (hostTheme || initialTheme()) : themeMode;
  document.documentElement.dataset.theme = effective;
  document.documentElement.dataset.themeMode = themeMode;
  $('theme-icon').setAttribute('d', icon);
  $('theme-label').textContent = label;
  const btn = $('theme-toggle');
  btn.title = label + (themeMode === 'auto' && hostTheme ? '（飞牛' + (effective === 'dark' ? '深色' : '浅色') + '）' : '') + '，点击切换到' + themeChoices[nextTheme()][0];
  btn.setAttribute('aria-label', btn.title);
  btn.title += '。仅保存在当前浏览器，不跨设备同步';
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
  if (hostTheme !== mode) {
    // 外层底色只决定本次首帧，缓存只记飞牛实际确认的值。
    try { localStorage.setItem(hostThemeKey, mode); } catch {}
    hostTheme = mode;
    drawTheme();
  }
}
async function refreshHostTheme() {
  const seq = ++themeSeq;
  const pending = startupTheme;
  startupTheme = null;
  if (themeMode !== 'auto' || document.hidden) return;
  try {
    const config = await (pending || app.getPlatformConfig());
    if (seq === themeSeq && !document.hidden) acceptHostTheme(config);
  } catch { /* 桥接不可用时保留当前显示的主题。 */ }
}
$('theme-toggle').onclick = () => {
  themeMode = nextTheme();
  try { localStorage.setItem(themeKey, themeMode); }
  catch { toast('浏览器无法保存主题，本次窗口仍生效'); }
  drawTheme();
  refreshHostTheme();
};
window.addEventListener('storage', event => {
  if (event.key !== themeKey && event.key !== null) return;
  themeMode = Object.hasOwn(themeChoices, event.newValue) ? event.newValue : 'auto';
  drawTheme();
  refreshHostTheme();
});
drawTheme();
refreshHostTheme();
(async () => {
  try {
    await app.ready();
    if (app.isWeb !== true || app.isStandaloneWeb !== false) return;
    await app.$on('os/theme', acceptHostTheme);
  } catch { /* 宿主初始化失败时仍可通过页面生命周期事件重试读取。 */ }
})();
if (deviceScheme?.addEventListener) deviceScheme.addEventListener('change', refreshHostTheme);
else deviceScheme?.addListener?.(refreshHostTheme);
window.addEventListener('focus', refreshHostTheme);
// 仅跳过首次加载自带的 pageshow，避免作废首个回复。移动端恢复时未必带 persisted 标志。
let firstPageShow = true;
window.addEventListener('pageshow', event => {
  if (!firstPageShow || event.persisted) refreshHostTheme();
  firstPageShow = false;
});
window.addEventListener('pagehide', () => { ++themeSeq; });
document.addEventListener('resume', refreshHostTheme);
document.addEventListener('visibilitychange', refreshHostTheme);
