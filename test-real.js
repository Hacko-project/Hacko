// Real feature tests: SCIM, OIDC, key rotation, activity, checklist,
// collapsed, sidebar, summary, digest, https unfurl, recurring items.
// Runs the C++ server plus a local mock OIDC provider.
const { spawn, execFileSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const os = require('os');
const path = require('path');

let passed = 0;
let failed = 0;
function check(name, condition) {
  if (condition) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
const b64url = buf => Buffer.from(buf).toString('base64url');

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
    const res = await fetch(base + route, {
      method,
      headers,
      redirect: opts.redirect || 'follow',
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
    return { status: res.status, data, text, headers: res.headers, setCookies };
  }
  return { jar, call };
}

function startServer(port, dataFile, extraEnv) {
  const uploadDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-real-up-'));
  const server = spawn('./hacko-server', [], {
    cwd: __dirname,
    env: Object.assign({}, process.env, {
      PORT: String(port), DATA_FILE: dataFile, HOST: '127.0.0.1',
      UPLOAD_DIR: uploadDir
    }, extraEnv || {}),
    stdio: ['ignore', 'pipe', 'pipe']
  });
  server.log = '';
  server.stderr.on('data', d => { server.log += d; });
  server.stdout.on('data', d => { server.log += d; });
  return server;
}
async function waitForServer(base, server) {
  for (let i = 0; i < 100; i++) {
    if (server && server.exitCode !== null) return false;
    try { await fetch(base + '/'); return true; }
    catch (e) { await sleep(100); }
  }
  return false;
}
async function stopServer(server) {
  if (!server || server.exitCode !== null) return;
  server.kill('SIGTERM');
  for (let i = 0; i < 50 && server.exitCode === null; i++) await sleep(100);
  if (server.exitCode === null) server.kill('SIGKILL');
}
async function signup(base, username, password, extra) {
  const client = makeClient(base);
  await client.call('GET', '/');
  const res = await client.call('POST', '/api/signup',
    Object.assign({ username, password, displayName: username }, extra || {}));
  return { client, res };
}
function sseCount(base, client, needle, want, timeoutMs) {
  return new Promise(async resolve => {
    let count = 0;
    try {
      const res = await fetch(base + '/api/events', {
        headers: { Cookie: 'hacko_session=' + client.jar.hacko_session }
      });
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      const timeout = setTimeout(() => {
        reader.cancel().catch(() => {});
        resolve(count);
      }, timeoutMs);
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        count = buffer.split(needle).length - 1;
        if (count >= want) {
          clearTimeout(timeout);
          reader.cancel().catch(() => {});
          resolve(count);
          break;
        }
      }
    } catch (e) { resolve(count); }
  });
}

// Mock OIDC provider.
function startMockOidc() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048
  });
  const jwk = publicKey.export({ format: 'jwk' });
  jwk.kid = 'test-key-1';
  jwk.use = 'sig';
  jwk.alg = 'RS256';
  const state = {
    issuer: '', codes: new Map(), pkceOk: false, clientAuthOk: false,
    claimsOverride: null, user: null
  };
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, state.issuer || 'http://127.0.0.1');
    const json = (status, obj) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(obj));
    };
    if (url.pathname === '/.well-known/openid-configuration') {
      return json(200, {
        issuer: state.issuer,
        authorization_endpoint: state.issuer + '/authorize',
        token_endpoint: state.issuer + '/token',
        jwks_uri: state.issuer + '/jwks',
        id_token_signing_alg_values_supported: ['RS256']
      });
    }
    if (url.pathname === '/jwks') return json(200, { keys: [jwk] });
    if (url.pathname === '/authorize') {
      const code = crypto.randomBytes(12).toString('hex');
      state.codes.set(code, {
        nonce: url.searchParams.get('nonce'),
        challenge: url.searchParams.get('code_challenge'),
        method: url.searchParams.get('code_challenge_method'),
        clientId: url.searchParams.get('client_id'),
        redirectUri: url.searchParams.get('redirect_uri')
      });
      const back = new URL(url.searchParams.get('redirect_uri'));
      back.searchParams.set('code', code);
      back.searchParams.set('state', url.searchParams.get('state'));
      res.writeHead(302, { Location: back.toString() });
      return res.end();
    }
    if (url.pathname === '/token') {
      let body = '';
      req.on('data', d => { body += d; });
      req.on('end', () => {
        const form = new URLSearchParams(body);
        const record = state.codes.get(form.get('code'));
        if (!record) return json(400, { error: 'invalid_grant' });
        state.codes.delete(form.get('code'));
        const verifier = form.get('code_verifier') || '';
        const challenge = b64url(
          crypto.createHash('sha256').update(verifier).digest());
        state.pkceOk = record.method === 'S256' &&
          challenge === record.challenge;
        const auth = req.headers.authorization || '';
        state.clientAuthOk = auth === 'Basic ' +
          Buffer.from('hacko-test-client:test-secret-123').toString('base64');
        if (!state.pkceOk) return json(400, { error: 'invalid_grant' });
        const now = Math.floor(Date.now() / 1000);
        const claims = Object.assign({
          iss: state.issuer,
          aud: record.clientId,
          sub: state.user.sub,
          email: state.user.email,
          email_verified: true,
          name: state.user.name,
          preferred_username: state.user.preferred,
          nonce: record.nonce,
          iat: now,
          exp: now + 600
        }, state.claimsOverride || {});
        state.claimsOverride = null;
        const header = b64url(JSON.stringify(
          { alg: 'RS256', typ: 'JWT', kid: 'test-key-1' }));
        const payload = b64url(JSON.stringify(claims));
        const signature = crypto.sign('sha256',
          Buffer.from(header + '.' + payload), privateKey);
        return json(200, {
          access_token: 'mock-access',
          token_type: 'Bearer',
          expires_in: 600,
          id_token: header + '.' + payload + '.' + b64url(signature)
        });
      });
      return;
    }
    json(404, { error: 'not found' });
  });
  return new Promise(resolve => {
    server.listen(0, '127.0.0.1', () => {
      state.issuer = 'http://127.0.0.1:' + server.address().port;
      resolve({ server, state });
    });
  });
}

async function main() {
  const KEY1 = crypto.randomBytes(32).toString('hex');
  const KEY2 = crypto.randomBytes(32).toString('hex');
  const base = 'http://127.0.0.1:3461';
  const base2 = 'http://127.0.0.1:3462';
  const dataFile = path.join(os.tmpdir(),
    'hacko-real-' + Date.now() + '.db');
  const dataFile2 = path.join(os.tmpdir(),
    'hacko-real2-' + Date.now() + '.db');
  const mock = await startMockOidc();
  let server = startServer(3461, dataFile, {
    HACKO_ENCRYPTION_KEY: KEY1, HACKO_OIDC_ALLOW_HTTP: '1'
  });
  let server2 = startServer(3462, dataFile2, {
    HACKO_ENCRYPTION_KEY: KEY1,
    HACKO_UNFURL_ALLOW_PRIVATE: '1',
    HACKO_UNFURL_ALLOW_INSECURE_TLS: '1'
  });
  // Local unfurl targets.
  const certDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-cert-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', path.join(certDir, 'key.pem'),
    '-out', path.join(certDir, 'cert.pem'),
    '-days', '1', '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost'],
    { stdio: 'ignore' });
  const page = '<html><head><title>Real Title</title>' +
    '<meta name="description" content="Real description here">' +
    '</head><body>hi</body></html>';
  const httpsTarget = https.createServer({
    key: fs.readFileSync(path.join(certDir, 'key.pem')),
    cert: fs.readFileSync(path.join(certDir, 'cert.pem'))
  }, (req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(page.replace('Real Title', 'Secure Title'));
  });
  await new Promise(r => httpsTarget.listen(0, '127.0.0.1', r));
  const httpsPort = httpsTarget.address().port;
  const httpTarget = http.createServer((req, res) => {
    if (req.url === '/redirect-secure') {
      res.writeHead(302,
        { Location: 'https://127.0.0.1:' + httpsPort + '/' });
      return res.end();
    }
    if (req.url === '/loop') {
      res.writeHead(302, { Location: '/loop' });
      return res.end();
    }
    if (req.url === '/chunked') {
      res.writeHead(200, { 'Content-Type': 'text/html',
        'Transfer-Encoding': 'chunked' });
      res.write(page.slice(0, 40));
      return res.end(page.slice(40));
    }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(page);
  });
  await new Promise(r => httpTarget.listen(0, '127.0.0.1', r));
  const httpPort = httpTarget.address().port;

  try {
    check('main server starts', await waitForServer(base, server));
    check('second server starts', await waitForServer(base2, server2));
    const alice = await signup(base, 'alice', 'alice-password-1',
      { email: 'alice@example.com' });
    const bob = await signup(base, 'bob', 'bob-password-1');
    const carol = await signup(base, 'carol', 'carol-password-1');
    check('signups work', alice.res.status === 201 &&
      bob.res.status === 201 && carol.res.status === 201);
    const aliceId = alice.res.data.me.id;
    const bobId = bob.res.data.me.id;

    // ---- OIDC config validation and public config ----
    const anon = makeClient(base);
    const publicConfig0 = await anon.call('GET', '/api/auth/oidc/config');
    check('oidc public config built-in SSO on at first',
      publicConfig0.status === 200 && publicConfig0.data.enabled === true &&
      publicConfig0.data.mode === 'builtin' &&
      publicConfig0.data.providerName === 'Hacko SSO' &&
      publicConfig0.data.startUrl === '/api/auth/oidc/start');
    const badIssuer = await alice.client.call('PUT', '/api/admin/oidc',
      { enabled: true, issuer: 'not a url', clientId: 'x' });
    check('oidc bad issuer rejected', badIssuer.status === 400);
    const noClient = await alice.client.call('PUT', '/api/admin/oidc',
      { enabled: true, issuer: mock.state.issuer, clientId: '' });
    check('oidc enabled without client id rejected', noClient.status === 400);
    const memberConfig = await bob.client.call('PUT', '/api/admin/oidc',
      { enabled: false, issuer: mock.state.issuer, clientId: 'x' });
    check('oidc config is admin only', memberConfig.status === 403);
    // Second server has no http allowance: non-loopback http issuer
    // is refused, loopback http issuer is allowed like Node.
    const owner2 = await signup(base2, 'owner2', 'owner2-password-1');
    const httpIssuer = await owner2.client.call('PUT', '/api/admin/oidc', {
      enabled: true, issuer: 'http://example.com', clientId: 'x'
    });
    check('oidc non-loopback http issuer refused without test flag',
      httpIssuer.status === 400);
    const loopbackIssuer = await owner2.client.call('PUT',
      '/api/admin/oidc', {
        enabled: true, issuer: mock.state.issuer, clientId: 'x',
        clientSecret: 'y'
      });
    check('oidc loopback http issuer allowed',
      loopbackIssuer.status === 200);

    const savedConfig = await alice.client.call('PUT', '/api/admin/oidc', {
      enabled: true, issuer: mock.state.issuer,
      clientId: 'hacko-test-client', clientSecret: 'test-secret-123',
      providerName: 'Test IdP'
    });
    check('oidc config saved', savedConfig.status === 200 &&
      savedConfig.data.config.hasClientSecret === true &&
      savedConfig.data.config.callbackPath === '/api/auth/oidc/callback');
    const readConfig = await alice.client.call('GET', '/api/admin/oidc');
    check('oidc secret never returned',
      readConfig.status === 200 &&
      !readConfig.text.includes('test-secret-123'));
    const publicConfig = await anon.call('GET', '/api/auth/oidc/config');
    check('oidc public config enabled with start url',
      publicConfig.data.enabled === true &&
      publicConfig.data.startUrl === '/api/auth/oidc/start' &&
      publicConfig.data.providerName === 'Test IdP');

    // Full OIDC flow, new user.
    mock.state.user = { sub: 'sub-erin', email: 'erin@example.com',
      name: 'Erin Example', preferred: 'erin' };
    async function oidcLogin(client) {
      const start = await client.call('GET', '/api/auth/oidc/start',
        undefined, { redirect: 'manual' });
      const authorizeUrl = start.headers.get('location');
      const authorize = await fetch(authorizeUrl, { redirect: 'manual' });
      const callbackUrl = authorize.headers.get('location');
      const callbackPath = new URL(callbackUrl).pathname +
        new URL(callbackUrl).search;
      const callback = await client.call('GET', callbackPath, undefined,
        { redirect: 'manual' });
      return { start, authorizeUrl, callback };
    }
    const erinClient = makeClient(base);
    await erinClient.call('GET', '/');
    const flow = await oidcLogin(erinClient);
    check('oidc start redirects to provider with pkce',
      flow.start.status === 302 &&
      flow.authorizeUrl.includes('code_challenge_method=S256') &&
      flow.authorizeUrl.includes('code_challenge=') &&
      flow.authorizeUrl.includes('nonce=') &&
      flow.authorizeUrl.includes('state='));
    check('oidc callback creates session', flow.callback.status === 302 &&
      !!erinClient.jar.hacko_session);
    check('oidc pkce verifier checked by provider', mock.state.pkceOk);
    check('oidc client secret sent to token endpoint',
      mock.state.clientAuthOk);
    const erinMe = await erinClient.call('GET', '/api/me');
    check('oidc user created from claims', erinMe.status === 200 &&
      erinMe.data.me.username === 'erin' &&
      erinMe.data.me.email === 'erin@example.com' &&
      erinMe.data.me.displayName === 'Erin Example');
    const erinId = erinMe.data.me.id;
    const erinClient2 = makeClient(base);
    await erinClient2.call('GET', '/');
    await oidcLogin(erinClient2);
    const erinMe2 = await erinClient2.call('GET', '/api/me');
    check('oidc second login maps to same user',
      erinMe2.data.me.id === erinId);
    // Email linking to an existing account.
    mock.state.user = { sub: 'sub-alice-other', email: 'alice@example.com',
      name: 'Alice', preferred: 'alice2' };
    const aliceSso = makeClient(base);
    await aliceSso.call('GET', '/');
    const aliceFlow = await oidcLogin(aliceSso);
    const aliceSsoMe = await aliceSso.call('GET', '/api/me');
    check('oidc admin email match refused, no duplicate member',
      aliceFlow.callback.status === 403 &&
      aliceSsoMe.status >= 400);
    // Signed-in owner links the same identity, then SSO signs in.
    async function oidcLoginPath(client, startPath) {
      const start = await client.call('GET', startPath, undefined,
        { redirect: 'manual' });
      const authorize = await fetch(start.headers.get('location'),
        { redirect: 'manual' });
      const callbackUrl = new URL(authorize.headers.get('location'));
      return client.call('GET',
        callbackUrl.pathname + callbackUrl.search, undefined,
        { redirect: 'manual' });
    }
    const linkCallback = await oidcLoginPath(alice.client,
      '/api/auth/oidc/start?link=1');
    check('signed-in owner links external identity',
      linkCallback.status === 302);
    const aliceLinked = makeClient(base);
    await aliceLinked.call('GET', '/');
    await oidcLogin(aliceLinked);
    const aliceLinkedMe = await aliceLinked.call('GET', '/api/me');
    check('linked external identity signs in as owner',
      aliceLinkedMe.status === 200 && aliceLinkedMe.data.me &&
      aliceLinkedMe.data.me.id === aliceId);
    // State mismatch.
    mock.state.user = { sub: 'sub-erin', email: 'erin@example.com',
      name: 'Erin Example', preferred: 'erin' };
    const badStateClient = makeClient(base);
    await badStateClient.call('GET', '/');
    const badStart = await badStateClient.call('GET', '/api/auth/oidc/start',
      undefined, { redirect: 'manual' });
    const badAuthorize = await fetch(badStart.headers.get('location'),
      { redirect: 'manual' });
    const badCallbackUrl = new URL(badAuthorize.headers.get('location'));
    badCallbackUrl.searchParams.set('state', 'wrong-state');
    const badCallback = await badStateClient.call('GET',
      badCallbackUrl.pathname + badCallbackUrl.search, undefined,
      { redirect: 'manual' });
    check('oidc state mismatch rejected', badCallback.status === 400 &&
      !badStateClient.jar.hacko_session);
    // Bad nonce in the id token.
    mock.state.claimsOverride = { nonce: 'not-the-nonce' };
    const badNonceClient = makeClient(base);
    await badNonceClient.call('GET', '/');
    const badNonceFlow = await oidcLogin(badNonceClient);
    check('oidc nonce mismatch rejected',
      badNonceFlow.callback.status === 401 &&
      !badNonceClient.jar.hacko_session);
    // Expired token.
    mock.state.claimsOverride =
      { exp: Math.floor(Date.now() / 1000) - 3600 };
    const expiredClient = makeClient(base);
    await expiredClient.call('GET', '/');
    const expiredFlow = await oidcLogin(expiredClient);
    check('oidc expired token rejected', expiredFlow.callback.status === 401);

    // ---- SCIM ----
    const scimAnon = await anon.call('GET', '/scim/v2/Users', undefined,
      { noCookies: true });
    check('scim needs a token', scimAnon.status === 401 &&
      scimAnon.data.schemas[0].includes('Error'));
    const memberToken = await bob.client.call('POST',
      '/api/admin/scim/tokens', { label: 'nope' });
    check('scim token creation is admin only', memberToken.status === 403);
    const tokenRes = await alice.client.call('POST',
      '/api/admin/scim/tokens', { label: 'Test IdP' });
    check('scim token created and shown once', tokenRes.status === 201 &&
      typeof tokenRes.data.token === 'string' &&
      tokenRes.data.token.startsWith('hacko_scim_'));
    const scimToken = tokenRes.data.token;
    const tokenList = await alice.client.call('GET', '/api/admin/scim/tokens');
    check('scim token list hides the token', tokenList.status === 200 &&
      tokenList.data.tokens.length === 1 &&
      !tokenList.text.includes(scimToken) &&
      !tokenList.text.includes('tokenHash'));
    const scimInfo = await alice.client.call('GET', '/api/admin/scim');
    check('scim admin info', scimInfo.data.enabled === true &&
      scimInfo.data.baseUrl === '/scim/v2');
    const scim = makeClient(base);
    const scimHeaders = {
      Authorization: 'Bearer ' + scimToken,
      'Content-Type': 'application/scim+json'
    };
    const scimCall = (method, route, body) => scim.call(method, route, body,
      { headers: scimHeaders, noCookies: true, noCsrf: true });
    const spc = await scimCall('GET', '/scim/v2/ServiceProviderConfig');
    check('scim service provider config', spc.status === 200 &&
      spc.data.patch.supported === true &&
      spc.data.filter.supported === true);
    const schemas = await scimCall('GET', '/scim/v2/Schemas');
    check('scim schemas', schemas.status === 200 &&
      schemas.data.totalResults === 2);
    const resourceTypes = await scimCall('GET', '/scim/v2/ResourceTypes');
    check('scim resource types', resourceTypes.status === 200 &&
      resourceTypes.data.totalResults === 2);
    const created = await scimCall('POST', '/scim/v2/Users', {
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'],
      userName: 'frank@example.com', externalId: 'ext-frank',
      displayName: 'Frank Example',
      emails: [{ value: 'frank@example.com', type: 'work', primary: true }],
      active: true, password: 'frank-password-1'
    });
    check('scim user created', created.status === 201 &&
      created.data.userName === 'frank@example.com' &&
      created.data.externalId === 'ext-frank' &&
      created.data.active === true &&
      created.headers.get('content-type').includes('application/scim+json'));
    const frankId = created.data.id;
    const duplicate = await scimCall('POST', '/scim/v2/Users',
      { userName: 'frank@example.com' });
    check('scim duplicate userName is 409', duplicate.status === 409 &&
      duplicate.data.scimType === 'uniqueness');
    const frankLogin = makeClient(base);
    await frankLogin.call('GET', '/');
    const frankLoginRes = await frankLogin.call('POST', '/api/login',
      { username: 'frank', password: 'frank-password-1' });
    check('scim user can sign in with set password',
      frankLoginRes.status === 200);
    const filtered = await scimCall('GET',
      '/scim/v2/Users?filter=' +
      encodeURIComponent('userName eq "frank@example.com"'));
    check('scim userName filter', filtered.status === 200 &&
      filtered.data.totalResults === 1 &&
      filtered.data.Resources[0].id === frankId);
    const badFilter = await scimCall('GET',
      '/scim/v2/Users?filter=' + encodeURIComponent('shoeSize gt 3'));
    check('scim bad filter is invalidFilter', badFilter.status === 400 &&
      badFilter.data.scimType === 'invalidFilter');
    const page = await scimCall('GET', '/scim/v2/Users?startIndex=2&count=2');
    check('scim pagination', page.status === 200 &&
      page.data.startIndex === 2 && page.data.itemsPerPage === 2 &&
      page.data.totalResults >= 5);
    const deactivate = await scimCall('PATCH', '/scim/v2/Users/' + frankId, {
      schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
      Operations: [{ op: 'replace', path: 'active', value: false }]
    });
    check('scim patch active false', deactivate.status === 200 &&
      deactivate.data.active === false);
    const frankLogin2 = makeClient(base);
    await frankLogin2.call('GET', '/');
    const frankLoginRes2 = await frankLogin2.call('POST', '/api/login',
      { username: 'frank', password: 'frank-password-1' });
    check('deactivated user cannot sign in', frankLoginRes2.status === 403);
    const frankMeAfter = await frankLogin.call('GET', '/api/me');
    check('deactivation drops sessions', frankMeAfter.status === 401);
    const reactivate = await scimCall('PATCH', '/scim/v2/Users/' + frankId, {
      Operations: [{ op: 'replace', value: { active: true } }]
    });
    check('scim patch pathless value reactivates',
      reactivate.status === 200 && reactivate.data.active === true);
    const replaced = await scimCall('PUT', '/scim/v2/Users/' + frankId, {
      userName: 'frank@example.com', displayName: 'Frank New Name',
      externalId: 'ext-frank', active: true,
      emails: [{ value: 'frank@example.com', primary: true }]
    });
    check('scim put replaces user', replaced.status === 200 &&
      replaced.data.displayName === 'Frank New Name');
    const group = await scimCall('POST', '/scim/v2/Groups', {
      displayName: 'Engineering', externalId: 'ext-eng',
      members: [{ value: frankId }, { value: bobId }]
    });
    check('scim group created with members', group.status === 201 &&
      group.data.members.length === 2);
    const groupId = group.data.id;
    const groupFilter = await scimCall('GET', '/scim/v2/Groups?filter=' +
      encodeURIComponent('displayName eq "Engineering"'));
    check('scim group filter', groupFilter.data.totalResults === 1);
    const frankWithGroup = await scimCall('GET', '/scim/v2/Users/' + frankId);
    check('scim user lists groups',
      frankWithGroup.data.groups.some(g => g.value === groupId));
    const groupRemove = await scimCall('PATCH',
      '/scim/v2/Groups/' + groupId, {
        Operations: [{ op: 'remove',
          path: 'members[value eq "' + bobId + '"]' }]
      });
    check('scim group member remove', groupRemove.status === 200 &&
      groupRemove.data.members.length === 1);
    const groupAdd = await scimCall('PATCH', '/scim/v2/Groups/' + groupId, {
      Operations: [{ op: 'add', path: 'members',
        value: [{ value: bobId }] }]
    });
    check('scim group member add', groupAdd.status === 200 &&
      groupAdd.data.members.length === 2);
    const badMember = await scimCall('POST', '/scim/v2/Groups',
      { displayName: 'Ghosts', members: [{ value: 'u_nope' }] });
    check('scim group bad member rejected', badMember.status === 400);
    const deleteGroup = await scimCall('DELETE',
      '/scim/v2/Groups/' + groupId);
    check('scim group delete', deleteGroup.status === 204);
    const deleteUser = await scimCall('DELETE', '/scim/v2/Users/' + frankId);
    check('scim user delete', deleteUser.status === 204);
    const goneUser = await scimCall('GET', '/scim/v2/Users/' + frankId);
    check('scim deleted user is gone', goneUser.status === 404);

    // ---- Messages, activity, checklist, collapsed ----
    const room = 'c_general';
    const aliceMsg = await alice.client.call('POST', '/api/messages',
      { room, text: 'activity target message' });
    const aliceMsgId = aliceMsg.data.message.id;
    await bob.client.call('POST',
      '/api/messages/' + aliceMsgId + '/react', { emoji: '🔥' });
    await carol.client.call('POST',
      '/api/messages/' + aliceMsgId + '/react', { emoji: '👍' });
    const mention = await bob.client.call('POST', '/api/messages',
      { room, text: 'hey @alice look at this' });
    const threadReply = await bob.client.call('POST', '/api/messages',
      { room, text: 'thread reply here', parentId: aliceMsgId });
    check('thread reply posted', threadReply.status === 201);
    const priv = await alice.client.call('POST', '/api/channels',
      { name: 'activity-private', private: true });
    const privRoom = priv.data.channel.id;
    await alice.client.call('POST', '/api/channels/' + privRoom + '/invite',
      { userId: bobId });
    const privMsg = await alice.client.call('POST', '/api/messages',
      { room: privRoom, text: 'private activity target' });
    await bob.client.call('POST',
      '/api/messages/' + privMsg.data.message.id + '/react',
      { emoji: '⭐' });
    const activity = await alice.client.call('GET',
      '/api/activity?type=reactions');
    check('activity reactions across rooms', activity.status === 200 &&
      activity.data.items.some(i => i.messageId === aliceMsgId &&
        i.emoji === '🔥' && i.userIds.includes(bobId)) &&
      activity.data.items.some(i =>
        i.messageId === privMsg.data.message.id && i.room === privRoom));
    const carolActivity = await carol.client.call('GET',
      '/api/activity?type=reactions');
    check('activity hides private rooms from outsiders',
      !carolActivity.data.items.some(i =>
        i.messageId === privMsg.data.message.id));
    const mentions = await alice.client.call('GET',
      '/api/activity?type=mentions');
    check('activity mentions', mentions.data.items.some(i =>
      i.messageId === mention.data.message.id));
    const threads = await alice.client.call('GET',
      '/api/activity?type=threads');
    check('activity threads', threads.data.items.some(i =>
      i.messageId === aliceMsgId && i.replyCount >= 1));

    const checklistMsg = await alice.client.call('POST', '/api/messages',
      { room, text: 'Jobs:\n- [ ] first job\n- [ ] second job' });
    const checklistId = checklistMsg.data.message.id;
    const bobCheck = await bob.client.call('PUT',
      '/api/messages/' + checklistId + '/checklist',
      { items: { '0': true, '1': false } });
    check('checklist state saved per user', bobCheck.status === 200 &&
      bobCheck.data.checkedIndexes.includes(0));
    const aliceCheck = await alice.client.call('GET',
      '/api/messages/' + checklistId + '/checklist');
    check('checklist state is per user',
      aliceCheck.data.checkedIndexes.length === 0);
    const bobCheck2 = await bob.client.call('POST',
      '/api/messages/' + checklistId + '/checklist',
      { index: 1, checked: true });
    check('checklist single item update merges',
      bobCheck2.data.checkedIndexes.includes(0) &&
      bobCheck2.data.checkedIndexes.includes(1));
    const bobChecklists = await bob.client.call('GET', '/api/checklists');
    check('checklist list', bobChecklists.data.items.some(i =>
      i.messageId === checklistId));
    const collapse = await bob.client.call('PUT',
      '/api/messages/' + checklistId + '/collapsed', { collapsed: true });
    check('collapsed state saved', collapse.status === 200 &&
      collapse.data.collapsed === true);
    const collapsedList = await bob.client.call('GET', '/api/collapsed');
    check('collapsed list', collapsedList.data.collapsed.includes(checklistId));
    const aliceCollapsed = await alice.client.call('GET', '/api/collapsed');
    check('collapsed state is per user',
      !aliceCollapsed.data.collapsed.includes(checklistId));

    // ---- Sidebar sections ----
    const sec1 = await alice.client.call('POST', '/api/sidebar/sections',
      { name: 'Work' });
    const sec2 = await alice.client.call('POST', '/api/sidebar/sections',
      { name: 'Fun' });
    check('sidebar sections created', sec1.status === 201 &&
      sec2.status === 201);
    const sec1Id = sec1.data.section.id;
    const sec2Id = sec2.data.section.id;
    const assign = await alice.client.call('PUT', '/api/sidebar/assign',
      { channelId: room, sectionId: sec2Id });
    check('sidebar assign', assign.status === 200 &&
      assign.data.assignments[room] === sec2Id);
    const reassign = await alice.client.call('PUT', '/api/sidebar/assign',
      { channelId: room, sectionId: sec1Id });
    check('sidebar channel in one section only',
      reassign.data.assignments[room] === sec1Id &&
      reassign.data.sections.find(s => s.id === sec2Id)
        .channelIds.length === 0);
    const reorder = await alice.client.call('POST', '/api/sidebar/reorder',
      { sectionIds: [sec2Id, sec1Id] });
    check('sidebar reorder persisted',
      reorder.data.sections[0].id === sec2Id &&
      reorder.data.sections[1].id === sec1Id);
    const renamed = await alice.client.call('PATCH',
      '/api/sidebar/sections/' + sec1Id, { name: 'Work stuff' });
    check('sidebar rename', renamed.data.sections
      .find(s => s.id === sec1Id).name === 'Work stuff');
    const bobSidebar = await bob.client.call('GET', '/api/sidebar');
    check('sidebar sections are per user',
      bobSidebar.data.sections.length === 0);
    const unassign = await alice.client.call('PUT', '/api/sidebar/assign',
      { channelId: room, sectionId: null });
    check('sidebar unassign', !unassign.data.assignments[room]);
    await alice.client.call('PUT', '/api/sidebar/assign',
      { channelId: room, sectionId: sec1Id });
    const deleteSection = await alice.client.call('DELETE',
      '/api/sidebar/sections/' + sec1Id);
    check('sidebar delete section clears assignment',
      deleteSection.status === 200 &&
      !deleteSection.data.assignments[room] &&
      deleteSection.data.sections.length === 1);

    // ---- Summary and digest ----
    const sumRoomRes = await alice.client.call('POST', '/api/channels',
      { name: 'summary-room' });
    const sumRoom = sumRoomRes.data.channel.id;
    await bob.client.call('POST', '/api/channels/' + sumRoom + '/join', {});
    await alice.client.call('POST', '/api/messages', { room: sumRoom,
      text: 'We decided to go with the blue design for the launch.' });
    await bob.client.call('POST', '/api/messages', { room: sumRoom,
      text: 'I will write the launch notes by Friday.' });
    await alice.client.call('POST', '/api/messages', { room: sumRoom,
      text: '@bob please check the pricing page today.' });
    await bob.client.call('POST', '/api/messages', { room: sumRoom,
      text: 'What time does the launch start?' });
    await alice.client.call('POST', '/api/messages', { room: sumRoom,
      text: 'The launch design and pricing notes are in the shared doc.' });
    const summary = await alice.client.call('GET',
      '/api/summary?room=' + encodeURIComponent(sumRoom));
    check('summary has lines', summary.status === 200 &&
      summary.data.summary.length > 0);
    check('summary decisions', summary.data.decisions
      .some(d => d.includes('decided')));
    check('summary questions', summary.data.questions
      .some(q => q.includes('What time')));
    check('summary action items with assignee and due',
      summary.data.actionItems.some(a =>
        a.text.includes('launch notes') && a.assignee === 'bob' &&
        a.due === 'Friday') &&
      summary.data.actionItems.some(a => a.assignee === 'bob' &&
        a.text.includes('pricing')));
    const digest = await bob.client.call('GET', '/api/digest?hours=24');
    check('digest totals and rooms', digest.status === 200 &&
      digest.data.totals.messages >= 5 &&
      digest.data.rooms.some(r => r.room === sumRoom));
    check('digest action items flag mine',
      digest.data.actionItems.some(a => a.mine === true));

    // ---- Unfurl ----
    const httpsPrivate = await alice.client.call('POST', '/api/unfurl',
      { url: 'https://127.0.0.1:' + httpsPort + '/' });
    check('unfurl https private blocked by default',
      httpsPrivate.status === 400);
    const httpPrivate = await alice.client.call('POST', '/api/unfurl',
      { url: 'http://127.0.0.1:' + httpPort + '/' });
    check('unfurl http private blocked by default',
      httpPrivate.status === 400);
    const badScheme = await alice.client.call('POST', '/api/unfurl',
      { url: 'file:///etc/passwd' });
    check('unfurl bad scheme rejected', badScheme.status === 400);
    const httpUnfurl = await owner2.client.call('POST', '/api/unfurl',
      { url: 'http://127.0.0.1:' + httpPort + '/' });
    check('unfurl http title and description', httpUnfurl.status === 200 &&
      httpUnfurl.data.title === 'Real Title' &&
      httpUnfurl.data.description === 'Real description here');
    const chunkedUnfurl = await owner2.client.call('POST', '/api/unfurl',
      { url: 'http://127.0.0.1:' + httpPort + '/chunked' });
    check('unfurl chunked body', chunkedUnfurl.status === 200 &&
      chunkedUnfurl.data.title === 'Real Title');
    const httpsUnfurl = await owner2.client.call('POST', '/api/unfurl',
      { url: 'https://127.0.0.1:' + httpsPort + '/' });
    check('unfurl https with test flags', httpsUnfurl.status === 200 &&
      httpsUnfurl.data.title === 'Secure Title');
    const redirectUnfurl = await owner2.client.call('POST', '/api/unfurl',
      { url: 'http://127.0.0.1:' + httpPort + '/redirect-secure' });
    check('unfurl follows redirect to https',
      redirectUnfurl.status === 200 &&
      redirectUnfurl.data.title === 'Secure Title' &&
      redirectUnfurl.data.url.startsWith('https://'));
    const loopUnfurl = await owner2.client.call('POST', '/api/unfurl',
      { url: 'http://127.0.0.1:' + httpPort + '/loop' });
    check('unfurl redirect loop stopped', loopUnfurl.status === 400);

    // ---- Recurring reminder and scheduled message, second firing ----
    const reminderEvents = sseCount(base, bob.client, 'recurring ping', 2, 14000);
    await sleep(800);
    const recurringReminder = await bob.client.call('POST', '/api/reminders',
      { text: 'recurring ping', seconds: 2, repeatSec: 2, room });
    check('recurring reminder created', recurringReminder.status === 201 &&
      recurringReminder.data.reminder.repeatSec === 2);
    const reminderCount = await reminderEvents;
    check('recurring reminder fires twice', reminderCount >= 2);
    const recurringScheduled = await alice.client.call('POST',
      '/api/messages', { room, text: 'recurring scheduled ping',
        sendAt: Date.now() + 1000, repeatSec: 2 });
    check('recurring scheduled created',
      recurringScheduled.status === 201);
    let scheduledSeen = 0;
    for (let i = 0; i < 40 && scheduledSeen < 2; i++) {
      await sleep(400);
      const history = await alice.client.call('GET',
        '/api/messages?room=' + encodeURIComponent(room) + '&limit=100');
      scheduledSeen = history.data.messages
        .filter(m => m.text === 'recurring scheduled ping').length;
    }
    check('recurring scheduled fires twice', scheduledSeen >= 2);
    const scheduledList = await alice.client.call('GET', '/api/scheduled');
    for (const item of scheduledList.data.scheduled)
      if (item.text === 'recurring scheduled ping')
        await alice.client.call('DELETE', '/api/scheduled/' + item.id);

    // ---- Key rotation ----
    const ekm = await alice.client.call('GET', '/api/admin/ekm');
    check('ekm info', ekm.status === 200 && ekm.data.envelope === true &&
      ekm.data.keyVersion === 1 && ekm.data.keySource === 'env');
    const badRotate = await alice.client.call('POST',
      '/api/admin/ekm/rotate', { newMasterKey: 'short' });
    check('ekm rotate bad key rejected', badRotate.status === 400);
    const sameRotate = await alice.client.call('POST',
      '/api/admin/ekm/rotate', { newMasterKey: KEY1 });
    check('ekm rotate same key rejected', sameRotate.status === 400);
    const memberRotate = await bob.client.call('POST',
      '/api/admin/ekm/rotate', { newMasterKey: KEY2 });
    check('ekm rotate is admin only', memberRotate.status === 403);
    const secretMsg = await alice.client.call('POST', '/api/messages',
      { room, text: 'rotation secret message xyzzy' });
    check('message before rotation posted', secretMsg.status === 201);
    const rotate = await alice.client.call('POST', '/api/admin/ekm/rotate',
      { newMasterKey: KEY2 });
    check('ekm rotate works and bumps version', rotate.status === 200 &&
      rotate.data.keyVersion === 2);
    const dbBytes = fs.readFileSync(dataFile);
    check('database holds no plain message, token or oidc secret',
      !dbBytes.includes('rotation secret message xyzzy') &&
      !dbBytes.includes(scimToken) &&
      !dbBytes.includes('test-secret-123'));
    await stopServer(server);
    server = startServer(3461, dataFile, {
      HACKO_ENCRYPTION_KEY: KEY2, HACKO_OIDC_ALLOW_HTTP: '1'
    });
    check('restart with new key works', await waitForServer(base, server));
    const aliceAgain = makeClient(base);
    await aliceAgain.call('GET', '/');
    const aliceLogin = await aliceAgain.call('POST', '/api/login',
      { username: 'alice', password: 'alice-password-1' });
    check('login after rotation', aliceLogin.status === 200);
    const historyAfter = await aliceAgain.call('GET',
      '/api/messages?room=' + encodeURIComponent(room) + '&limit=100');
    check('data decrypts after rotation', historyAfter.data.messages
      .some(m => m.text === 'rotation secret message xyzzy'));
    const bobAgain = makeClient(base);
    await bobAgain.call('GET', '/');
    await bobAgain.call('POST', '/api/login',
      { username: 'bob', password: 'bob-password-1' });
    const checklistAfter = await bobAgain.call('GET',
      '/api/messages/' + checklistId + '/checklist');
    check('checklist persists across restart',
      checklistAfter.data.checkedIndexes.includes(0) &&
      checklistAfter.data.checkedIndexes.includes(1));
    const sidebarAfter = await aliceAgain.call('GET', '/api/sidebar');
    check('sidebar persists across restart',
      sidebarAfter.data.sections.length === 1 &&
      sidebarAfter.data.sections[0].id === sec2Id);
    await stopServer(server);
    server = startServer(3461, dataFile, {
      HACKO_ENCRYPTION_KEY: KEY1, HACKO_OIDC_ALLOW_HTTP: '1'
    });
    const oldKeyStarted = await waitForServer(base, server);
    check('old key no longer opens database',
      !oldKeyStarted && server.exitCode !== null);
    await stopServer(server);
    server = startServer(3461, dataFile, {
      HACKO_ENCRYPTION_KEY: KEY2, HACKO_OIDC_ALLOW_HTTP: '1'
    });
    check('new key still works after old key attempt',
      await waitForServer(base, server));
    // Revoke the SCIM token last, on the restarted server.
    const aliceFinal = makeClient(base);
    await aliceFinal.call('GET', '/');
    await aliceFinal.call('POST', '/api/login',
      { username: 'alice', password: 'alice-password-1' });
    const revoke = await aliceFinal.call('DELETE',
      '/api/admin/scim/tokens/' + tokenRes.data.id);
    check('scim token revoke', revoke.status === 200);
    const afterRevoke = await scimCall('GET', '/scim/v2/Users');
    check('revoked scim token refused', afterRevoke.status === 401);
  } finally {
    await stopServer(server);
    await stopServer(server2);
    mock.server.close();
    httpTarget.close();
    httpsTarget.close();
    for (const f of [dataFile, dataFile2])
      for (const suffix of ['', '-wal', '-shm', '.key'])
        try { fs.unlinkSync(f + suffix); } catch (e) {}
  }
  console.log(passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}
main().catch(err => {
  console.error(err);
  process.exit(1);
});
