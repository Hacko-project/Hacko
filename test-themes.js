'use strict';
const fs = require('fs');
const path = require('path');
let pass = 0, fail = 0;
function ok(cond, name) {
  if (cond) { pass++; console.log('ok - ' + name); }
  else { fail++; console.log('FAIL - ' + name); }
}
const root = __dirname;
const css = fs.readFileSync(path.join(root, 'public/css/themes.css'), 'utf8');
const app = fs.readFileSync(path.join(root, 'public/js/app.js'), 'utf8');
const settings = fs.readFileSync(path.join(root, 'public/js/settings.js'), 'utf8');

const themes = {};
for (const m of css.matchAll(/(?::root|\[data-theme="([a-z]+)"\])\s*\{([^}]+)\}/g)) {
  const name = m[1] || 'light';
  const vars = {};
  for (const v of m[2].matchAll(/--([a-z-]+):\s*(#[0-9a-f]{6})/g)) vars[v[1]] = v[2];
  themes[name] = vars;
}
const names = Object.keys(themes);
ok(names.length >= 12, 'at least 12 themes, got ' + names.length);
for (const n of ['light', 'dark', 'contrast', 'black', 'midnight', 'ocean',
  'forest', 'sand', 'rose', 'plum', 'slate', 'paper', 'sunset', 'mint']) {
  ok(!!themes[n], 'theme exists: ' + n);
  ok(app.includes("['" + n + "',"), 'theme in picker list: ' + n);
}
function lum(hex) {
  const c = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map(v => v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}
function ratio(a, b) {
  const x = Math.max(lum(a), lum(b)), y = Math.min(lum(a), lum(b));
  return (x + 0.05) / (y + 0.05);
}
const pairs = [['text', 'bg'], ['muted', 'bg'], ['panel-text', 'panel'],
  ['panel-muted', 'panel'], ['on-accent', 'accent'], ['accent-text', 'bg'],
  ['rail-text', 'rail'], ['text', 'bg-soft'],
  // Side area pairings: rail buttons sit on the rail, sidebar rows and
  // buttons sit on the panel, hover rows on bg-hover, active room on bg.
  ['panel-text', 'bg-hover'], ['panel-text', 'bg'], ['text', 'bg-hover'],
  ['panel-muted', 'bg-hover'], ['muted', 'panel'], ['muted', 'bg-hover']];
for (const n of names) {
  for (const [fg, bg] of pairs) {
    ok(themes[n][fg] && themes[n][bg] && ratio(themes[n][fg], themes[n][bg]) >= 4.5,
      n + ' contrast ' + fg + ' on ' + bg + ' >= 4.5');
  }
}
ok(!/linear-gradient|radial-gradient/i.test(css), 'no gradients in themes');
ok(themes.light.bg === '#ffffff' && themes.light.text === '#18181b',
  'default light stays black white grey');
ok(app.includes("localStorage.setItem(themeKey(), theme)"), 'theme saved per account');
ok(app.includes('H.initAccountTheme'), 'account theme restored on login');
ok(app.includes('if (!H.themeValid(theme)) theme = \'light\';'), 'bad theme falls back to light');
ok(settings.includes('theme-choice') && settings.includes('theme-swatch'),
  'settings preview picker present');
for (const page of ['index.html', 'sql.html', 'reset.html']) {
  const html = fs.readFileSync(path.join(root, 'public', page), 'utf8');
  ok(html.includes('/css/themes.css'), page + ' loads themes');
}
for (const f of ['sql.css', 'reset.css']) {
  const s = fs.readFileSync(path.join(root, 'public/css', f), 'utf8');
  ok(s.includes('var(--bg)') && s.includes('var(--text)'), f + ' uses theme vars');
  ok(!/#ffffff|#111111/.test(s), f + ' no hardcoded black white');
}
const modals = fs.readFileSync(path.join(root, 'public/css/modals.css'), 'utf8');
ok(modals.includes('.toast') && !modals.includes('[data-theme="dark"] .toast'),
  'toast follows theme vars, no dark-only override');

// Regression: side buttons went completely white in light themes because
// .rail-btn used a near-white bg-soft background with white rail-text icons.
const layout = fs.readFileSync(path.join(root, 'public/css/layout.css'), 'utf8');
const base = fs.readFileSync(path.join(root, 'public/css/base.css'), 'utf8');
const railBtn = (layout.match(/\.rail-btn \{([^}]+)\}/) || [])[1] || '';
ok(/background:\s*var\(--rail\)/.test(railBtn),
  'rail button background is the rail colour');
ok(/color:\s*var\(--rail-text\)/.test(railBtn),
  'rail button icon is rail-text');
ok(!/background:\s*var\(--(bg|bg-soft|bg-hover|accent-soft|panel)\)/.test(railBtn),
  'rail button never uses a light background');
const railHover = (layout.match(/\.rail-btn:hover[^{]*\{([^}]+)\}/) || [])[1] || '';
ok(/background:\s*var\(--rail-text\)/.test(railHover) &&
   /color:\s*var\(--rail\)/.test(railHover),
  'rail button hover inverts rail colours');
ok(!/\.auth-brand p \{[^}]*color:\s*var\(--panel-muted\)/.test(base),
  'auth brand text is not panel-muted on the rail');
ok(/\.auth-brand p \{[^}]*color:\s*var\(--rail-text\)/.test(base),
  'auth brand text is rail-text on the rail');
ok(!/\.room-item \.room-hash \{[^}]*color:\s*var\(--faint\)/.test(layout),
  'room hash is not faint on the panel');
for (const m of base.matchAll(/\.av(\d), \.avc\d \{ background: (#[0-9a-f]{6}); \}/g)) {
  ok(ratio('#ffffff', m[2]) >= 4.5, 'avatar av' + m[1] + ' white initial contrast >= 4.5');
}
console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
