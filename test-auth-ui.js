'use strict';
/* Static checks for the simple login screen and light first load.
   Run: node test-auth-ui.js */
const fs = require('fs');
const path = require('path');

const root = __dirname;
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');
const html = read('public/index.html');
const appJs = read('public/js/app.js');
const authJs = read('public/js/auth.js');
const swJs = read('public/sw.js');

let passed = 0;
let failed = 0;
function check(name, ok) {
  if (ok) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}

// The auth card only.
const cardStart = html.indexOf('<form id="auth-form"');
const cardEnd = html.indexOf('</form>', cardStart);
const card = html.slice(cardStart, cardEnd);
check('auth card found', cardStart >= 0 && cardEnd > cardStart);

// More ways section exists and is collapsed by default.
const moreBtn = card.match(/<button[^>]*id="auth-more-btn"[^>]*>/);
check('More ways to log in toggle exists',
  !!moreBtn && card.includes('>More ways to log in</button>'));
check('More ways toggle starts collapsed',
  !!moreBtn && moreBtn[0].includes('aria-expanded="false"'));
const alt = card.match(/<div[^>]*id="auth-alt"[^>]*>/);
check('More ways section hidden by default',
  !!alt && alt[0].includes('hidden'));

// Everything extra lives inside the collapsed section.
const altStart = card.indexOf('id="auth-alt"');
for (const id of ['recent-accounts-wrap', 'passkey-login-btn', 'magic-identity',
                  'magic-btn', 'qr-login-btn', 'qr-login-area',
                  'auth-device-name']) {
  check(id + ' is inside More ways', card.indexOf('id="' + id + '"') > altStart);
}
check('recent accounts hidden until they exist',
  /<div class="mem-recent hidden" id="recent-accounts-wrap">/.test(card));

// Visible login controls, in order: username, password, remember,
// Log in, Sign up link, one SSO button, More ways toggle.
const order = ['id="auth-username"', 'id="auth-password"', 'id="auth-remember"',
  'id="auth-submit"', 'id="auth-switch-link"', 'id="oidc-btn"',
  'id="auth-more-btn"', 'id="auth-alt"'];
let last = -1;
let ordered = true;
for (const marker of order) {
  const at = card.indexOf(marker);
  if (at <= last) ordered = false;
  last = at;
}
check('login controls in clean order', ordered);
check('remember me is a plain checkbox row',
  card.includes('id="remember-row"') && card.includes('> Remember me</label>'));
check('one SSO button with plain text',
  (card.match(/id="oidc-btn"/g) || []).length === 1 &&
  card.includes('>Sign in with Hacko SSO</button>'));
check('no tip text on the login screen', !/tip:/i.test(card));
check('no tip text in auth or memory code',
  !/tip:/i.test(authJs) && !/tip:/i.test(read('public/js/memory.js')));
check('no brand point list clutter', !html.includes('brand-points'));

// Signup: display name row exists but hidden, and app.js hides the
// login extras in signup mode.
check('display name row hidden by default',
  /<label id="display-name-row" class="hidden">/.test(card));
check('signup hides remember, SSO and More ways',
  appJs.includes("$('remember-row').classList.toggle('hidden', signup)") &&
  appJs.includes("$('auth-more-btn').classList.toggle('hidden', signup)") &&
  appJs.includes("$('oidc-btn').classList.add('hidden')"));
check('signup button text is Create account',
  appJs.includes("signup ? 'Create account' : 'Log in'"));

// Heavy scripts are not in the initial HTML.
const scriptTags = [...html.matchAll(/<script[^>]*src="([^"]+)"[^>]*>/g)]
  .map((m) => m[0]);
const scriptSrcs = [...html.matchAll(/<script[^>]*src="([^"]+)"[^>]*>/g)]
  .map((m) => m[1]);
check('only login scripts load up front',
  JSON.stringify(scriptSrcs) === JSON.stringify([
    '/js/api.js?v=15', '/js/state.js?v=15', '/js/auth.js?v=15', '/js/app.js?v=15']));
for (const heavy of ['render', 'messages', 'composer', 'modals', 'search',
                     'panels', 'settings', 'call', 'slack', 'memory']) {
  check(heavy + '.js not in initial HTML',
    !scriptSrcs.some((s) => s.includes('/' + heavy + '.js')));
  check(heavy + '.js loads after login', appJs.includes("'" + heavy + "'"));
}
check('initial scripts are deferred',
  scriptTags.every((t) => t.includes('defer')));
check('heavy load happens in showApp',
  appJs.includes('await loadHeavy()'));

// Auth extras still wired in the small login file.
for (const marker of ['passkey-login-btn', 'magic-btn', 'qr-login-btn',
                      'auth-more-btn', 'drawRecentAccounts',
                      '/api/auth/passkeys/login/options',
                      '/api/auth/magic/request', '/api/auth/qr/start',
                      'auth-remember', 'auth-device-name']) {
  check('auth.js wires ' + marker, authJs.includes(marker));
}

// Service worker precaches only the login shell, versioned.
check('sw cache version bumped', swJs.includes("hacko-shell-v16"));
check('sw precaches auth.js', swJs.includes('/js/auth.js?v=15'));
for (const heavy of ['slack', 'memory', 'call', 'panels', 'settings']) {
  check('sw does not precache ' + heavy + '.js',
    !swJs.slice(swJs.indexOf('var SHELL'), swJs.indexOf('];'))
      .includes('/js/' + heavy + '.js'));
}
check('sw cache-first for versioned files', swJs.includes('isVersioned'));

// Both servers serve auth.js, gzip and cache headers, and keep
// camera and microphone allowed for calls.
for (const file of ['server.js', 'hacko-server.cpp']) {
  const src = read(file);
  check(file + ' serves auth.js', src.includes('/js/auth.js'));
  check(file + ' sends immutable cache for versioned files',
    src.includes('max-age=31536000, immutable'));
  check(file + ' gzips static files',
    /gzip/i.test(src) && src.includes('Content-Encoding'));
  check(file + ' keeps camera and mic for self',
    src.includes('camera=(self), microphone=(self)'));
}

// SSE reconnect uses backoff, not the browser retry loop.
const messagesJs = read('public/js/messages.js');
check('SSE reconnect backs off',
  messagesJs.includes('eventsRetryMs') &&
  messagesJs.includes('Math.min(eventsRetryMs * 2, 30000)'));

console.log('\n' + passed + ' passed, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
