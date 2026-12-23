// Built-in SSO tests: Hacko as its own OIDC provider.
// Runs the C++ server by default. Set HACKO_NODE=1 for server.js.
const { spawn } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

let passed = 0;
let failed = 0;
function check(name, condition) {
  if (condition) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

function makeClient(base) {
  const jar = {};
  async function call(method, route, body, options) {
    const opts = options || {};
    const headers = Object.assign({}, opts.headers || {});
    if (body !== undefined && !headers['Content-Type'])
      headers['Content-Type'] = 'application/json';
    const cookie = Object.entries(jar).map(([k, v]) => k + '=' + v).join('; ');
    if (cookie && !opts.noCookies) headers.Cookie = cookie;
    if (method !== 'GET' && !opts.noCsrf && jar.hacko_csrf)
      headers['X-CSRF-Token'] = jar.hacko_csrf;
    const url = route.startsWith('http') ? route : base + route;
    const res = await fetch(url, {
      method,
      headers,
      redirect: opts.redirect || 'manual',
      body: body === undefined ? undefined
        : (typeof body === 'string' ? body : JSON.stringify(body))
    });
    const setCookies = typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : [res.headers.get('set-cookie')].filter(Boolean);
    for (const sc of setCookies) {
      const pair = sc.split(';')[0];
      const eq = pair.indexOf('=');
      if (eq > 0) {
        const name = pair.slice(0, eq).trim();
        const value = pair.slice(eq + 1).trim();
        if (value) jar[name] = value; else delete jar[name];
      }
    }
    const text = await res.text();
    let data = {};
    try { data = JSON.parse(text); } catch (e) {}
    return { status: res.status, data, text, headers: res.headers };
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

async function main() {
  const useNode = process.env.HACKO_NODE === '1';
  const port = useNode ? 3482 : 3481;
  const base = 'http://127.0.0.1:' + port;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-sso-'));
  const dataFile = path.join(dir, 'hacko.db');
  const uploadDir = path.join(dir, 'uploads');
  const server = useNode
    ? spawn('node', ['server.js'], {
        cwd: __dirname,
        env: Object.assign({}, process.env, {
          PORT: String(port), DATA_FILE: dataFile, UPLOAD_DIR: uploadDir
        }),
        stdio: ['ignore', 'pipe', 'pipe']
      })
    : spawn('./hacko-server', [], {
        cwd: __dirname,
        env: Object.assign({}, process.env, {
          PORT: String(port), DATA_FILE: dataFile, HOST: '127.0.0.1',
          UPLOAD_DIR: uploadDir
        }),
        stdio: ['ignore', 'pipe', 'pipe']
      });
  let log = '';
  server.stdout.on('data', d => { log += d; });
  server.stderr.on('data', d => { log += d; });

  try {
    let up = false;
    for (let i = 0; i < 100; i++) {
      try { await fetch(base + '/'); up = true; break; }
      catch (e) { await sleep(100); }
    }
    check('server starts', up);
    if (!up) throw new Error(log);

    // Discovery, JWKS and default-on config on a fresh install.
    const anon = makeClient(base);
    const discovery = await anon.call(
      'GET', '/.well-known/openid-configuration');
    check('discovery doc', discovery.status === 200 &&
      discovery.data.issuer === base &&
      discovery.data.authorization_endpoint === base + '/oauth/authorize' &&
      discovery.data.token_endpoint === base + '/oauth/token' &&
      discovery.data.jwks_uri === base + '/oauth/jwks' &&
      discovery.data.userinfo_endpoint === base + '/oauth/userinfo' &&
      discovery.data.revocation_endpoint === base + '/oauth/revoke' &&
      discovery.data.end_session_endpoint === base + '/oauth/end-session' &&
      discovery.data.code_challenge_methods_supported.includes('S256') &&
      discovery.data.id_token_signing_alg_values_supported.includes('RS256') &&
      (discovery.data.scopes_supported || []).includes('groups') &&
      (discovery.data.claims_supported || []).includes('role') &&
      (discovery.data.claims_supported || []).includes('groups'));
    const jwks = await anon.call('GET', '/oauth/jwks');
    check('jwks publishes RSA key', jwks.status === 200 &&
      jwks.data.keys.length === 1 &&
      jwks.data.keys[0].kty === 'RSA' &&
      jwks.data.keys[0].alg === 'RS256' &&
      !!jwks.data.keys[0].kid && !!jwks.data.keys[0].n);
    const config = await anon.call('GET', '/api/auth/oidc/config');
    check('built-in SSO on by default', config.status === 200 &&
      config.data.enabled === true && config.data.mode === 'builtin' &&
      config.data.providerName === 'Hacko SSO' &&
      config.data.startUrl === '/api/auth/oidc/start');

    // Owner account.
    const owner = makeClient(base);
    await owner.call('GET', '/');
    const signup = await owner.call('POST', '/api/signup', {
      username: 'owner1', password: 'owner-password-1',
      displayName: 'Owner One', email: 'owner@example.com'
    });
    check('owner signup', signup.status === 201);
    const ownerId = signup.data.me && signup.data.me.id;
    check('first user is owner', signup.data.me &&
      signup.data.me.owner === true && signup.data.me.role === 'owner');
    const group = await owner.call('POST', '/api/extras', {
      kind: 'user_group',
      data: { handle: 'eng', name: 'Engineering', members: [ownerId] }
    });
    check('owner creates user group', group.status === 201);

    // Built-in client is auto created. External client secret shown once.
    const clients = await owner.call('GET', '/api/admin/oauth/clients');
    const builtin = (clients.data.clients || [])
      .find(c => c.clientId === 'hacko-web');
    check('built-in client auto created', clients.status === 200 &&
      !!builtin && builtin.builtin === true && !builtin.clientSecret);
    const redirectUri = 'http://127.0.0.1:9999/callback';
    const created = await owner.call('POST', '/api/admin/oauth/clients', {
      name: 'Test App', redirectUris: [redirectUri],
      scopes: ['openid', 'profile', 'email', 'offline_access', 'groups']
    });
    check('external client created with secret once',
      created.status === 201 && !!created.data.clientSecret &&
      !!created.data.clientId);
    const clientId = created.data.clientId;
    const clientSecret = created.data.clientSecret;
    const clients2 = await owner.call('GET', '/api/admin/oauth/clients');
    check('client secret not returned again',
      !clients2.text.includes(clientSecret));

    function pkce() {
      const verifier = crypto.randomBytes(32).toString('base64url');
      const challenge = crypto.createHash('sha256').update(verifier)
        .digest('base64url');
      return { verifier, challenge };
    }
    function authorizeParams(challenge, extra) {
      return Object.assign({
        response_type: 'code', client_id: clientId,
        redirect_uri: redirectUri,
        scope: 'openid profile email offline_access groups',
        state: 'state-123', nonce: 'nonce-456',
        code_challenge: challenge, code_challenge_method: 'S256'
      }, extra || {});
    }
    async function getCode(action) {
      const { verifier, challenge } = pkce();
      const params = authorizeParams(challenge);
      const page = await owner.call('GET',
        '/oauth/authorize?' + new URLSearchParams(params).toString());
      const csrf = (page.text.match(
        /name="csrf" value="([^"]+)"/) || [])[1];
      const fields = Object.assign({}, params, {
        csrf: csrf || '', action: action === 'deny' ? 'deny' : 'consent'
      });
      const res = await owner.form('/oauth/authorize', fields);
      return { verifier, challenge, params, page, res };
    }
    function basicAuth() {
      return { Authorization: 'Basic ' + Buffer.from(
        encodeURIComponent(clientId) + ':' +
        encodeURIComponent(clientSecret)).toString('base64') };
    }
    async function exchange(code, verifier) {
      const anonClient = makeClient(base);
      return anonClient.form('/oauth/token', {
        grant_type: 'authorization_code', code,
        redirect_uri: redirectUri, code_verifier: verifier
      }, basicAuth());
    }
    function codeFrom(res) {
      const location = res.headers.get('location') || '';
      return new URL(location).searchParams.get('code');
    }

    // Consent screen, then full code flow.
    const first = await getCode('allow');
    check('consent screen shown for external client',
      first.page.status === 200 && first.page.text.includes('Test App') &&
      first.page.text.includes('Allow'));
    check('consent allow redirects with code and state',
      first.res.status === 302 &&
      (first.res.headers.get('location') || '')
        .startsWith(redirectUri + '?') &&
      (first.res.headers.get('location') || '').includes('state=state-123') &&
      !!codeFrom(first.res));
    const tokens = await exchange(codeFrom(first.res), first.verifier);
    check('token exchange', tokens.status === 200 &&
      !!tokens.data.access_token && !!tokens.data.id_token &&
      !!tokens.data.refresh_token && tokens.data.token_type === 'Bearer');
    const [idHead, idPayload, idSig] =
      (tokens.data.id_token || '').split('.');
    const header = JSON.parse(Buffer.from(idHead, 'base64url').toString());
    const claims = JSON.parse(Buffer.from(idPayload, 'base64url').toString());
    const key = crypto.createPublicKey(
      { key: jwks.data.keys[0], format: 'jwk' });
    const signatureOk = crypto.verify('sha256',
      Buffer.from(idHead + '.' + idPayload),
      { key, padding: crypto.constants.RSA_PKCS1_PADDING },
      Buffer.from(idSig, 'base64url'));
    check('id token RS256 signature and claims', signatureOk &&
      header.kid === jwks.data.keys[0].kid &&
      claims.iss === base && claims.aud === clientId &&
      claims.sub === ownerId && claims.nonce === 'nonce-456' &&
      claims.preferred_username === 'owner1' &&
      claims.email === 'owner@example.com' &&
      claims.email_verified === false &&
      claims.role === 'owner' && claims.admin === true &&
      claims.owner === true &&
      Array.isArray(claims.groups) && claims.groups.includes('eng'));

    const infoClient = makeClient(base);
    const info = await infoClient.call('GET', '/oauth/userinfo', undefined, {
      headers: { Authorization: 'Bearer ' + tokens.data.access_token }
    });
    check('userinfo', info.status === 200 && info.data.sub === ownerId &&
      info.data.preferred_username === 'owner1' &&
      info.data.name === 'Owner One' &&
      info.data.email === 'owner@example.com' &&
      info.data.email_verified === false &&
      info.data.role === 'owner' && info.data.admin === true &&
      info.data.owner === true &&
      Array.isArray(info.data.groups) &&
      info.data.groups.includes('eng') &&
      info.data.picture === null);
    const noToken = await infoClient.call('GET', '/oauth/userinfo');
    check('userinfo needs token', noToken.status === 401);

    // Deny.
    const denied = await getCode('deny');
    check('consent deny', denied.res.status === 302 &&
      (denied.res.headers.get('location') || '')
        .includes('error=access_denied'));

    // Wrong verifier rejected, and the code is burned.
    const wrong = await getCode('allow');
    const wrongRes = await exchange(codeFrom(wrong.res),
      crypto.randomBytes(32).toString('base64url'));
    check('wrong verifier rejected', wrongRes.status === 400 &&
      wrongRes.data.error === 'invalid_grant');
    const burned = await exchange(codeFrom(wrong.res), wrong.verifier);
    check('code burned after wrong verifier', burned.status === 400);

    // Code reuse rejected.
    const reuse = await getCode('allow');
    const reuseFirst = await exchange(codeFrom(reuse.res), reuse.verifier);
    const reuseSecond = await exchange(codeFrom(reuse.res), reuse.verifier);
    check('code reuse rejected', reuseFirst.status === 200 &&
      reuseSecond.status === 400);

    // Redirect mismatch rejected without redirecting there.
    const { challenge } = pkce();
    const badRedirect = await owner.call('GET', '/oauth/authorize?' +
      new URLSearchParams(authorizeParams(challenge, {
        redirect_uri: 'http://127.0.0.1:9999/evil'
      })).toString());
    check('redirect mismatch rejected', badRedirect.status === 400 &&
      !(badRedirect.headers.get('location') || '').includes('/evil'));

    // Missing PKCE rejected.
    const noPkceParams = authorizeParams('');
    delete noPkceParams.code_challenge;
    delete noPkceParams.code_challenge_method;
    const noPkce = await owner.call('GET', '/oauth/authorize?' +
      new URLSearchParams(noPkceParams).toString());
    check('PKCE required', noPkce.status === 302 &&
      (noPkce.headers.get('location') || '')
        .includes('error=invalid_request'));

    // Refresh rotation and reuse detection.
    const refreshClient = makeClient(base);
    const refreshed = await refreshClient.form('/oauth/token', {
      grant_type: 'refresh_token',
      refresh_token: tokens.data.refresh_token
    }, basicAuth());
    check('refresh rotation', refreshed.status === 200 &&
      !!refreshed.data.refresh_token &&
      refreshed.data.refresh_token !== tokens.data.refresh_token);
    const refreshReuse = await refreshClient.form('/oauth/token', {
      grant_type: 'refresh_token',
      refresh_token: tokens.data.refresh_token
    }, basicAuth());
    check('refresh reuse rejected', refreshReuse.status === 400);
    const familyDead = await refreshClient.form('/oauth/token', {
      grant_type: 'refresh_token',
      refresh_token: refreshed.data.refresh_token
    }, basicAuth());
    check('refresh reuse kills family', familyDead.status === 400);
    const deadInfo = await infoClient.call('GET', '/oauth/userinfo',
      undefined, {
        headers: { Authorization: 'Bearer ' + refreshed.data.access_token }
      });
    check('refresh reuse kills access token', deadInfo.status === 401);

    // Introspect and revoke.
    const revokeFlow = await getCode('allow');
    const revokeTokens = await exchange(
      codeFrom(revokeFlow.res), revokeFlow.verifier);
    const introspect = await refreshClient.form('/oauth/introspect', {
      token: revokeTokens.data.access_token
    }, basicAuth());
    check('introspect active', introspect.status === 200 &&
      introspect.data.active === true &&
      introspect.data.username === 'owner1');
    const revoked = await refreshClient.form('/oauth/revoke', {
      token: revokeTokens.data.access_token
    }, basicAuth());
    const afterRevoke = await infoClient.call('GET', '/oauth/userinfo',
      undefined, {
        headers: { Authorization: 'Bearer ' + revokeTokens.data.access_token }
      });
    check('revoke access token', revoked.status === 200 &&
      afterRevoke.status === 401);
    await refreshClient.form('/oauth/revoke', {
      token: revokeTokens.data.refresh_token
    }, basicAuth());
    const afterRefreshRevoke = await refreshClient.form('/oauth/token', {
      grant_type: 'refresh_token',
      refresh_token: revokeTokens.data.refresh_token
    }, basicAuth());
    check('revoke refresh token', afterRefreshRevoke.status === 400);

    // Wrong client secret rejected.
    const secretFlow = await getCode('allow');
    const badSecret = await makeClient(base).form('/oauth/token', {
      grant_type: 'authorization_code', code: codeFrom(secretFlow.res),
      redirect_uri: redirectUri, code_verifier: secretFlow.verifier
    }, { Authorization: 'Basic ' + Buffer.from(
      clientId + ':wrong-secret').toString('base64') });
    check('wrong client secret rejected', badSecret.status === 401);

    // Built-in round trip with zero config: start, provider login, callback.
    const ssoClient = makeClient(base);
    await ssoClient.call('GET', '/');
    const start = await ssoClient.call('GET', '/api/auth/oidc/start');
    const startLocation = start.headers.get('location') || '';
    check('SSO start goes to built-in provider', start.status === 302 &&
      startLocation.startsWith(base + '/oauth/authorize?') &&
      startLocation.includes('client_id=hacko-web'));
    const loginPage = await ssoClient.call('GET', startLocation);
    check('provider login page', loginPage.status === 200 &&
      loginPage.text.includes('Sign in') &&
      loginPage.text.includes('Create account'));
    const loginCsrf = (loginPage.text.match(
      /name="csrf" value="([^"]+)"/) || [])[1];
    const authorizeQuery = Object.fromEntries(
      new URL(startLocation).searchParams.entries());
    const loginPost = await ssoClient.form('/oauth/authorize',
      Object.assign({}, authorizeQuery, {
        csrf: loginCsrf || '', action: 'login',
        username: 'owner1', password: 'owner-password-1'
      }));
    check('provider login redirects to callback', loginPost.status === 302 &&
      (loginPost.headers.get('location') || '')
        .startsWith(base + '/api/auth/oidc/callback?'));
    const callback = await ssoClient.call(
      'GET', loginPost.headers.get('location'));
    const me = await ssoClient.call('GET', '/api/me');
    check('built-in SSO round trip signs in same user',
      callback.status === 302 && me.status === 200 &&
      me.data.me && me.data.me.id === ownerId);

    // Sign up through the built-in provider.
    const newClient = makeClient(base);
    await newClient.call('GET', '/');
    const start2 = await newClient.call('GET', '/api/auth/oidc/start');
    const loginPage2 = await newClient.call(
      'GET', start2.headers.get('location'));
    const csrf2 = (loginPage2.text.match(
      /name="csrf" value="([^"]+)"/) || [])[1];
    const query2 = Object.fromEntries(
      new URL(start2.headers.get('location')).searchParams.entries());
    const signupPost = await newClient.form('/oauth/authorize',
      Object.assign({}, query2, {
        csrf: csrf2 || '', action: 'signup', username: 'newperson',
        displayName: 'New Person', email: 'new@example.com',
        password: 'new-password-1'
      }));
    const callback2 = await newClient.call(
      'GET', signupPost.headers.get('location'));
    const me2 = await newClient.call('GET', '/api/me');
    check('sign up through built-in SSO', signupPost.status === 302 &&
      callback2.status === 302 && me2.status === 200 &&
      me2.data.me && me2.data.me.username === 'newperson');

    // Key rotation keeps old keys in JWKS.
    const rotated = await owner.call('POST', '/api/admin/oauth/keys/rotate',
      {});
    const jwks2 = await anon.call('GET', '/oauth/jwks');
    check('signing key rotation', rotated.status === 200 &&
      jwks2.data.keys.length === 2 &&
      jwks2.data.keys.some(k => k.kid === rotated.data.activeKid));

    // End session clears the Hacko session.
    const endPage = await ssoClient.call('GET', '/oauth/end-session');
    const endCsrf = (endPage.text.match(
      /name="csrf" value="([^"]+)"/) || [])[1];
    const ended = await ssoClient.form('/oauth/end-session',
      { csrf: endCsrf || '' });
    const meAfterEnd = await ssoClient.call('GET', '/api/me');
    check('end session signs out', endPage.status === 200 &&
      ended.status === 302 && meAfterEnd.status === 401);

    // Admin can turn login SSO off, then back to built-in.
    const off = await owner.call('PUT', '/api/admin/oidc', { mode: 'off' });
    const offConfig = await anon.call('GET', '/api/auth/oidc/config');
    const offStart = await anon.call('GET', '/api/auth/oidc/start');
    check('admin can turn SSO off', off.status === 200 &&
      offConfig.data.enabled === false && offStart.status === 404);
    const back = await owner.call('PUT', '/api/admin/oidc',
      { mode: 'builtin' });
    const backConfig = await anon.call('GET', '/api/auth/oidc/config');
    check('admin can switch back to built-in', back.status === 200 &&
      backConfig.data.enabled === true &&
      backConfig.data.mode === 'builtin');

    // Non-owner admin views SSO read-only, cannot edit or manage
    // OAuth clients/keys. Owner can edit.
    const admin2 = makeClient(base);
    await admin2.call('GET', '/');
    const admin2Signup = await admin2.call('POST', '/api/signup', {
      username: 'admin2', password: 'admin2-password-1',
      displayName: 'Admin Two', email: 'admin2@example.com'
    });
    const admin2Id = admin2Signup.data.me && admin2Signup.data.me.id;
    await owner.call('POST', '/api/admin/role',
      { userId: admin2Id, role: 'admin' });
    const adminView = await admin2.call('GET', '/api/admin/oidc');
    check('non-owner admin views SSO status read-only',
      adminView.status === 200 &&
      (adminView.data.readOnly === true ||
       (adminView.data.config &&
        adminView.data.config.readOnly === true)) &&
      !adminView.text.includes('clientSecret') &&
      !/"clientId"\s*:\s*"[^"]+"/.test(adminView.text));
    const adminPut = await admin2.call('PUT', '/api/admin/oidc',
      { mode: 'off' });
    check('non-owner admin cannot edit SSO', adminPut.status === 403);
    const adminClients = await admin2.call('GET',
      '/api/admin/oauth/clients');
    check('non-owner admin cannot list OAuth clients',
      adminClients.status === 403);
    const adminKeys = await admin2.call('POST',
      '/api/admin/oauth/keys/rotate', {});
    check('non-owner admin cannot rotate signing keys',
      adminKeys.status === 403);
    const ownerPut = await owner.call('PUT', '/api/admin/oidc',
      { mode: 'builtin' });
    check('owner can edit SSO', ownerPut.status === 200);

    // Delete client.
    const deleted = await owner.call('DELETE',
      '/api/admin/oauth/clients/' + clientId);
    const clients3 = await owner.call('GET', '/api/admin/oauth/clients');
    check('delete external client', deleted.status === 200 &&
      !(clients3.data.clients || []).some(c => c.clientId === clientId));
  } catch (e) {
    failed++;
    console.log('FAIL - exception: ' + e.message);
    console.log(log.slice(-2000));
  } finally {
    server.kill('SIGTERM');
    await sleep(300);
    if (server.exitCode === null) server.kill('SIGKILL');
    fs.rmSync(dir, { recursive: true, force: true });
  }
  // Owner promotion: a DB whose first user is only admin (the
  // Node-created shape: admin plus owner_id) gets an owner on
  // C++ SQL load. Simulated by demoting the owner in SQL, since
  // Node and C++ SQLite schemas differ in column names.
  if (fs.existsSync(path.join(__dirname, 'hacko-server'))) {
    const { execFileSync } = require('child_process');
    const dir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-promo-'));
    const db2 = path.join(dir2, 'hacko.db');
    const up2 = path.join(dir2, 'uploads');
    async function boot(port) {
      const proc = spawn('./hacko-server', [], {
        cwd: __dirname,
        env: Object.assign({}, process.env, {
          PORT: String(port), DATA_FILE: db2, HOST: '127.0.0.1',
          UPLOAD_DIR: up2
        }),
        stdio: ['ignore', 'pipe', 'pipe']
      });
      let up = false;
      for (let i = 0; i < 100; i++) {
        try { await fetch('http://127.0.0.1:' + port + '/'); up = true; break; }
        catch (e) { await sleep(100); }
      }
      if (!up) throw new Error('promotion server did not start');
      return proc;
    }
    let proc = await boot(3484);
    const first = makeClient('http://127.0.0.1:3484');
    await first.call('GET', '/');
    const firstSignup = await first.call('POST', '/api/signup', {
      username: 'promofirst', password: 'promo-password-1',
      displayName: 'Promo First'
    });
    check('promotion setup first user owner',
      firstSignup.status === 201 && firstSignup.data.me &&
      firstSignup.data.me.owner === true &&
      firstSignup.data.me.role === 'owner');
    proc.kill('SIGTERM');
    await sleep(500);
    if (proc.exitCode === null) proc.kill('SIGKILL');
    await sleep(300);
    execFileSync('sqlite3', [db2,
      "UPDATE users SET role='admin', admin=1 WHERE bot=0;"]);
    proc = await boot(3484);
    const second = makeClient('http://127.0.0.1:3484');
    await second.call('GET', '/');
    const login = await second.call('POST', '/api/login', {
      username: 'promofirst', password: 'promo-password-1'
    });
    const mePromo = await second.call('GET', '/api/me');
    check('C++ promotes first admin to owner on SQL load',
      login.status === 200 && mePromo.data.me &&
      mePromo.data.me.owner === true &&
      mePromo.data.me.role === 'owner');
    proc.kill('SIGTERM');
    await sleep(300);
    if (proc.exitCode === null) proc.kill('SIGKILL');
    fs.rmSync(dir2, { recursive: true, force: true });
  }

  console.log('\n' + passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}
main();
