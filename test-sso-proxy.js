// Built-in SSO behind a proxy or tunnel.
// Simulates forwarded headers (Cloudflare quick tunnel style) and
// runs the full sign up, sign in and token round trip on both
// backends. Run: node test-sso-proxy.js
const { spawn } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

let passed = 0;
let failed = 0;
function check(name, condition) {
  if (condition) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
const TUNNEL = 'something.trycloudflare.com';
const TUNNEL_ORIGIN = 'https://' + TUNNEL;

function makeClient(port, baseHeaders) {
  const jar = {};
  function call(method, route, body, options) {
    const opts = options || {};
    return new Promise((resolve, reject) => {
      const headers = Object.assign(
        { Host: '127.0.0.1:' + port }, baseHeaders, opts.headers || {});
      const cookie = Object.entries(jar)
        .map(([k, v]) => k + '=' + v).join('; ');
      if (cookie && !opts.noCookies) headers.Cookie = cookie;
      if (body !== undefined && !headers['Content-Type'])
        headers['Content-Type'] = 'application/json';
      if (method !== 'GET' && jar.hacko_csrf && !opts.noCsrfHeader)
        headers['X-CSRF-Token'] = jar.hacko_csrf;
      if (body !== undefined)
        headers['Content-Length'] = Buffer.byteLength(
          typeof body === 'string' ? body : JSON.stringify(body));
      const target = route.startsWith('http')
        ? new URL(route).pathname + new URL(route).search : route;
      const req = http.request({
        host: '127.0.0.1', port, method, path: target, headers
      }, res => {
        const chunks = [];
        res.on('data', d => chunks.push(d));
        res.on('end', () => {
          const setCookies = res.headers['set-cookie'] || [];
          for (const sc of setCookies) {
            const pair = sc.split(';')[0];
            const eq = pair.indexOf('=');
            if (eq > 0) {
              const name = pair.slice(0, eq).trim();
              const value = pair.slice(eq + 1).trim();
              if (value) jar[name] = value; else delete jar[name];
            }
          }
          const text = Buffer.concat(chunks).toString('utf8');
          let data = {};
          try { data = JSON.parse(text); } catch (e) {}
          resolve({
            status: res.statusCode, headers: res.headers, setCookies,
            location: res.headers.location || '', text, data
          });
        });
      });
      req.on('error', reject);
      if (body !== undefined)
        req.write(typeof body === 'string' ? body : JSON.stringify(body));
      req.end();
    });
  }
  function form(route, fields, headers) {
    return call('POST', route, new URLSearchParams(fields).toString(), {
      headers: Object.assign(
        { 'Content-Type': 'application/x-www-form-urlencoded' },
        headers || {})
    });
  }
  return { jar, call, form };
}

function cookiesSecure(res, names) {
  return names.every(name => {
    const found = res.setCookies.find(c => c.startsWith(name + '='));
    return found && /;\s*Secure(;|$)/.test(found) &&
      found.includes('SameSite=Lax');
  });
}
function cookiesNotSecure(res, names) {
  return names.every(name => {
    const found = res.setCookies.find(c => c.startsWith(name + '='));
    return found && !/;\s*Secure(;|$)/.test(found);
  });
}

async function startServer(useNode, port, extraEnv) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-sso-proxy-'));
  const env = Object.assign({}, process.env, {
    PORT: String(port),
    DATA_FILE: path.join(dir, 'hacko.db'),
    UPLOAD_DIR: path.join(dir, 'uploads'),
    HOST: '127.0.0.1'
  });
  delete env.HACKO_PUBLIC_URL;
  delete env.HACKO_ISSUER_URL;
  delete env.HACKO_TRUST_PROXY;
  delete env.COOKIE_SECURE;
  Object.assign(env, extraEnv || {});
  const server = useNode
    ? spawn('node', ['server.js'],
        { cwd: __dirname, env, stdio: ['ignore', 'pipe', 'pipe'] })
    : spawn('./hacko-server', [],
        { cwd: __dirname, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  server.stdout.on('data', d => { log += d; });
  server.stderr.on('data', d => { log += d; });
  let up = false;
  for (let i = 0; i < 100; i++) {
    try {
      await new Promise((resolve, reject) => {
        const req = http.get(
          { host: '127.0.0.1', port, path: '/' },
          res => { res.resume(); res.on('end', resolve); });
        req.on('error', reject);
      });
      up = true;
      break;
    } catch (e) { await sleep(100); }
  }
  if (!up) throw new Error('server did not start: ' + log.slice(-500));
  return { server, dir };
}
async function stopServer(handle) {
  handle.server.kill('SIGTERM');
  await sleep(200);
  if (handle.server.exitCode === null) handle.server.kill('SIGKILL');
  fs.rmSync(handle.dir, { recursive: true, force: true });
}

// Full sign up through built-in SSO on the expected browser origin.
async function signupFlow(label, client, origin, secure, username) {
  const home = await client.call('GET', '/');
  check(label + ': index csrf cookie secure flag',
    secure ? cookiesSecure(home, ['hacko_csrf'])
           : cookiesNotSecure(home, ['hacko_csrf']));
  const start = await client.call('GET', '/api/auth/oidc/start');
  const startUrl = new URL(start.location, origin);
  check(label + ': start stays on browser origin',
    start.status === 302 && startUrl.origin === origin &&
    startUrl.pathname === '/oauth/authorize' &&
    startUrl.searchParams.get('redirect_uri') ===
      origin + '/api/auth/oidc/callback' &&
    !!startUrl.searchParams.get('state') &&
    !!startUrl.searchParams.get('nonce'));
  const oidcCookies = ['hacko_oidc_state', 'hacko_oidc_nonce',
    'hacko_oidc_verifier', 'hacko_oidc_redirect'];
  check(label + ': oidc cookies secure flag and path',
    (secure ? cookiesSecure(start, oidcCookies)
            : cookiesNotSecure(start, oidcCookies)) &&
    start.setCookies.every(c =>
      !c.startsWith('hacko_oidc_') ||
      c.includes('Path=/api/auth/oidc')));
  const page = await client.call(
    'GET', startUrl.pathname + startUrl.search);
  check(label + ': provider page with back to log in link',
    page.status === 200 && page.text.includes('Create account') &&
    page.text.includes('Back to log in'));
  const csrf = (page.text.match(/name="csrf" value="([^"]+)"/) || [])[1];
  const fields = Object.fromEntries(startUrl.searchParams.entries());
  Object.assign(fields, {
    csrf: csrf || '', action: 'signup', username,
    displayName: 'Proxy User', email: username + '@example.com',
    password: 'proxy-password-1'
  });
  const post = await client.form('/oauth/authorize', fields,
    { Origin: origin });
  const callbackUrl = new URL(post.location, origin);
  check(label + ': signup redirects to callback on same origin',
    post.status === 302 && callbackUrl.origin === origin &&
    callbackUrl.pathname === '/api/auth/oidc/callback' &&
    !!callbackUrl.searchParams.get('code') &&
    callbackUrl.searchParams.get('state') ===
      startUrl.searchParams.get('state'));
  check(label + ': provider session cookies secure flag',
    secure ? cookiesSecure(post, ['hacko_session', 'hacko_csrf'])
           : cookiesNotSecure(post, ['hacko_session', 'hacko_csrf']));
  const callback = await client.call(
    'GET', callbackUrl.pathname + callbackUrl.search, undefined,
    { headers: { Accept: 'text/html' } });
  check(label + ': callback signs in',
    callback.status === 302 && callback.location === '/' &&
    (secure ? cookiesSecure(callback, ['hacko_session', 'hacko_csrf'])
            : cookiesNotSecure(callback,
                ['hacko_session', 'hacko_csrf'])));
  const me = await client.call('GET', '/api/me');
  check(label + ': session works after callback',
    me.status === 200 && me.data.me &&
    me.data.me.username === username);
  return me.data.me && me.data.me.id;
}

// Signed in already: built-in client auto approves, no consent loop.
async function autoApproveFlow(label, client, origin, userId) {
  const start = await client.call('GET', '/api/auth/oidc/start');
  const startUrl = new URL(start.location, origin);
  const authorize = await client.call(
    'GET', startUrl.pathname + startUrl.search);
  const callbackUrl = new URL(authorize.location, origin);
  check(label + ': signed in auto approve, no consent screen',
    authorize.status === 302 &&
    callbackUrl.pathname === '/api/auth/oidc/callback' &&
    !!callbackUrl.searchParams.get('code'));
  const callback = await client.call(
    'GET', callbackUrl.pathname + callbackUrl.search, undefined,
    { headers: { Accept: 'text/html' } });
  const me = await client.call('GET', '/api/me');
  check(label + ': auto approve round trip same user',
    callback.status === 302 && me.status === 200 &&
    me.data.me && me.data.me.id === userId);
}

async function scenario(useNode, port, label, extraEnv, headers,
                        origin, issuer, secure, username) {
  const handle = await startServer(useNode, port, extraEnv);
  try {
    const client = makeClient(port, headers);
    const discovery = await client.call(
      'GET', '/.well-known/openid-configuration');
    check(label + ': discovery issuer',
      discovery.status === 200 && discovery.data.issuer === issuer &&
      discovery.data.authorization_endpoint ===
        issuer + '/oauth/authorize' &&
      discovery.data.token_endpoint === issuer + '/oauth/token');
    check(label + ': discovery not shared cached',
      String(discovery.headers['cache-control'] || '')
        .includes('no-store'));
    const userId = await signupFlow(
      label, client, origin, secure, username);
    await autoApproveFlow(label, client, origin, userId);
    return { handle, client, userId };
  } catch (e) {
    await stopServer(handle);
    throw e;
  }
}

async function runBackend(useNode, portBase) {
  const name = useNode ? 'node' : 'cpp';
  const fwd = {
    'X-Forwarded-Proto': 'https',
    'X-Forwarded-Host': TUNNEL,
    'X-Forwarded-For': '203.0.113.9'
  };

  // 1. Tunnel with forwarded host, no public URL set.
  {
    const label = name + ' tunnel forwarded host';
    const { handle, client } = await scenario(
      useNode, portBase, label, {}, fwd,
      TUNNEL_ORIGIN, TUNNEL_ORIGIN, true, 'tunneluser');
    try {
      // Plain browser error, shown on the login page.
      const bad = await client.call(
        'GET', '/api/auth/oidc/callback?code=x&state=y', undefined,
        { headers: { Accept: 'text/html' } });
      check(label + ': bad callback plain message',
        bad.status === 302 &&
        bad.location.startsWith('/?oidc_error=Sign%20in%20failed'));
      // Bad redirect URI: plain page with a way back, no JSON dump,
      // no redirect to the bad URI.
      const badRedirect = await client.call('GET',
        '/oauth/authorize?response_type=code&client_id=hacko-web' +
        '&redirect_uri=' + encodeURIComponent('https://evil.example/cb') +
        '&scope=openid&state=s&nonce=n' +
        '&code_challenge=' + 'a'.repeat(43) +
        '&code_challenge_method=S256');
      check(label + ': bad redirect plain error page',
        badRedirect.status === 400 && !badRedirect.location &&
        badRedirect.text.includes('Back to log in') &&
        !badRedirect.text.trim().startsWith('{'));

      // External app: authorize via tunnel, token call arrives on
      // localhost. The iss must stay the tunnel issuer from
      // discovery, for the code exchange and the refresh.
      const created = await client.call(
        'POST', '/api/admin/oauth/clients', {
          name: 'Proxy App',
          redirectUris: ['https://app.example.com/callback'],
          scopes: ['openid', 'profile', 'email', 'offline_access']
        }, { headers: { Origin: TUNNEL_ORIGIN } });
      check(label + ': external client created',
        created.status === 201 && !!created.data.clientId);
      const verifier = crypto.randomBytes(32).toString('base64url');
      const challenge = crypto.createHash('sha256').update(verifier)
        .digest('base64url');
      const params = new URLSearchParams({
        response_type: 'code', client_id: created.data.clientId,
        redirect_uri: 'https://app.example.com/callback',
        scope: 'openid profile email offline_access',
        state: 'state-1', nonce: 'nonce-1',
        code_challenge: challenge, code_challenge_method: 'S256'
      });
      const consent = await client.call(
        'GET', '/oauth/authorize?' + params.toString());
      const csrf =
        (consent.text.match(/name="csrf" value="([^"]+)"/) || [])[1];
      const fields = Object.fromEntries(params.entries());
      Object.assign(fields, { csrf: csrf || '', action: 'consent' });
      const granted = await client.form('/oauth/authorize', fields,
        { Origin: TUNNEL_ORIGIN });
      const code = new URL(granted.location).searchParams.get('code');
      check(label + ': external consent code',
        granted.status === 302 && !!code);
      const local = makeClient(portBase, {});
      const basic = { Authorization: 'Basic ' + Buffer.from(
        encodeURIComponent(created.data.clientId) + ':' +
        encodeURIComponent(created.data.clientSecret)).toString('base64') };
      const tokens = await local.form('/oauth/token', {
        grant_type: 'authorization_code', code,
        redirect_uri: 'https://app.example.com/callback',
        code_verifier: verifier
      }, basic);
      const claims = JSON.parse(Buffer.from(
        (tokens.data.id_token || '').split('.')[1] || '',
        'base64url').toString() || '{}');
      check(label + ': token iss stays tunnel issuer',
        tokens.status === 200 && claims.iss === TUNNEL_ORIGIN &&
        claims.nonce === 'nonce-1');
      const refreshed = await local.form('/oauth/token', {
        grant_type: 'refresh_token',
        refresh_token: tokens.data.refresh_token
      }, basic);
      const claims2 = JSON.parse(Buffer.from(
        (refreshed.data.id_token || '').split('.')[1] || '',
        'base64url').toString() || '{}');
      check(label + ': refresh iss stays tunnel issuer',
        refreshed.status === 200 && claims2.iss === TUNNEL_ORIGIN);

      // Everyone behind the tunnel shares one socket address. Rate
      // limits must use the forwarded client address, or one user
      // locks out the rest.
      let limited = false;
      for (let i = 0; i < 65; i++) {
        const res = await client.call('GET', '/api/auth/oidc/start',
          undefined, {
            headers: { 'X-Forwarded-For': '198.51.100.' + (i + 1) }
          });
        if (res.status === 429) limited = true;
      }
      check(label + ': start rate limit is per forwarded client',
        !limited);
    } finally { await stopServer(handle); }
  }

  // 2. Public URL set to the tunnel address.
  {
    const { handle } = await scenario(
      useNode, portBase + 1, name + ' public url is tunnel',
      { HACKO_PUBLIC_URL: TUNNEL_ORIGIN }, fwd,
      TUNNEL_ORIGIN, TUNNEL_ORIGIN, true, 'publicuser');
    await stopServer(handle);
  }

  // 3. Public URL left over from an older tunnel run. Discovery
  // keeps the canonical issuer, login still works on this tunnel.
  {
    const { handle } = await scenario(
      useNode, portBase + 2, name + ' public url stale',
      { HACKO_PUBLIC_URL: 'https://old-name.trycloudflare.com' }, fwd,
      TUNNEL_ORIGIN, 'https://old-name.trycloudflare.com', true,
      'staleuser');
    await stopServer(handle);
  }

  // 4. Host header is the tunnel host, only proto is forwarded.
  {
    const { handle } = await scenario(
      useNode, portBase + 3, name + ' tunnel host header', {},
      { Host: TUNNEL, 'X-Forwarded-Proto': 'https' },
      TUNNEL_ORIGIN, TUNNEL_ORIGIN, true, 'hostuser');
    await stopServer(handle);
  }

  // 5. Trust proxy off: forwarded headers are ignored.
  {
    const localOrigin = 'http://127.0.0.1:' + (portBase + 4);
    const { handle } = await scenario(
      useNode, portBase + 4, name + ' trust proxy off',
      { HACKO_TRUST_PROXY: '0' }, fwd,
      localOrigin, localOrigin, false, 'directuser');
    await stopServer(handle);
  }

  // 6. Bad public URL (path in it) falls back to the real origin.
  {
    const { handle } = await scenario(
      useNode, portBase + 5, name + ' bad public url',
      { HACKO_PUBLIC_URL: TUNNEL_ORIGIN + '/hacko' }, fwd,
      TUNNEL_ORIGIN, TUNNEL_ORIGIN, true, 'fallbackuser');
    await stopServer(handle);
  }

  // 7. Plain localhost, no forwarded headers, no Secure cookies.
  {
    const localOrigin = 'http://127.0.0.1:' + (portBase + 6);
    const { handle } = await scenario(
      useNode, portBase + 6, name + ' localhost', {}, {},
      localOrigin, localOrigin, false, 'localuser');
    await stopServer(handle);
  }
}

async function main() {
  try {
    await runBackend(false, 3510);
    await runBackend(true, 3610);
  } catch (e) {
    failed++;
    console.log('FAIL - exception: ' + e.message);
  }
  console.log('\n' + passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}
main();
