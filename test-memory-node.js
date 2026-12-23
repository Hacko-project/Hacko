const { spawn } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const PORT = 3469;
const BASE = 'http://localhost:' + PORT;
const dataFile = path.join(os.tmpdir(),
  'hacko-memory-test-' + Date.now() + '.db');
const uploadDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-mem-up-'));

let passed = 0;
let failed = 0;
function check(name, condition) {
  if (condition) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}
function b64url(buf) {
  return Buffer.from(buf).toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(text) {
  return Buffer.from(String(text).replace(/-/g, '+').replace(/_/g, '/'),
    'base64');
}

class Jar {
  constructor() { this.cookies = new Map(); }
  header() {
    return [...this.cookies.entries()]
      .map(([k, v]) => k + '=' + v).join('; ');
  }
  apply(setCookies) {
    for (const raw of setCookies || []) {
      const pair = raw.split(';')[0];
      const idx = pair.indexOf('=');
      if (idx < 0) continue;
      const name = pair.slice(0, idx).trim();
      const value = pair.slice(idx + 1).trim();
      if (/Max-Age=0/i.test(raw) || !value) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }
  csrf() { return this.cookies.get('hacko_csrf') || ''; }
  csrfFor(userId) { return this.cookies.get('hacko_csrf_' + userId) || ''; }
}

async function call(jar, method, route, body, opts) {
  const options = opts || {};
  if (jar && method !== 'GET' && !jar.csrf() && !options.csrf) {
    const home = await fetch(BASE + '/');
    await home.text();
    jar.apply(home.headers.getSetCookie());
  }
  const headers = { 'Content-Type': 'application/json' };
  if (jar && jar.header()) headers.Cookie = jar.header();
  const csrf = options.csrf !== undefined ? options.csrf
    : (jar ? jar.csrf() : '');
  if (csrf && method !== 'GET') headers['X-CSRF-Token'] = csrf;
  if (options.headers) Object.assign(headers, options.headers);
  const res = await fetch(BASE + route, {
    method, headers,
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  if (jar) jar.apply(res.headers.getSetCookie());
  const buffer = Buffer.from(await res.arrayBuffer());
  let data = {};
  try { data = JSON.parse(buffer.toString('utf8')); } catch (e) {}
  return { status: res.status, data, buffer,
    text: buffer.toString('utf8'), headers: res.headers,
    setCookies: res.headers.getSetCookie() };
}

function waitForServer() {
  return new Promise((resolve, reject) => {
    let tries = 0;
    const attempt = async () => {
      try { await fetch(BASE + '/'); resolve(); } catch (e) {
        if (++tries > 60) reject(new Error('server did not start'));
        else setTimeout(attempt, 100);
      }
    };
    attempt();
  });
}

// Minimal CBOR encoder for the simulated authenticator.
function cborHead(major, value) {
  if (value < 24) return Buffer.from([(major << 5) | value]);
  if (value < 256) return Buffer.from([(major << 5) | 24, value]);
  const buf = Buffer.alloc(3);
  buf[0] = (major << 5) | 25;
  buf.writeUInt16BE(value, 1);
  return buf;
}
function cborEncode(value) {
  if (typeof value === 'number') {
    return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value);
  }
  if (typeof value === 'string') {
    const body = Buffer.from(value, 'utf8');
    return Buffer.concat([cborHead(3, body.length), body]);
  }
  if (Buffer.isBuffer(value))
    return Buffer.concat([cborHead(2, value.length), value]);
  if (Array.isArray(value)) {
    return Buffer.concat([cborHead(4, value.length),
      ...value.map(cborEncode)]);
  }
  if (value instanceof Map) {
    const parts = [cborHead(5, value.size)];
    for (const [k, v] of value) parts.push(cborEncode(k), cborEncode(v));
    return Buffer.concat(parts);
  }
  const entries = Object.entries(value);
  const parts = [cborHead(5, entries.length)];
  for (const [k, v] of entries) parts.push(cborEncode(k), cborEncode(v));
  return Buffer.concat(parts);
}
function hkdfExpand(prk, info, length) {
  const out = [];
  let previous = Buffer.alloc(0);
  let counter = 1;
  while (Buffer.concat(out).length < length) {
    previous = crypto.createHmac('sha256', prk)
      .update(Buffer.concat([previous, info, Buffer.from([counter])]))
      .digest();
    out.push(previous);
    counter++;
  }
  return Buffer.concat(out).subarray(0, length);
}

async function main() {
  const server = spawn('node', ['server.js'], {
    cwd: __dirname,
    env: Object.assign({}, process.env, { HACKO_ALLOW_PRIVATE_PUSH: '1' },
      { PORT: String(PORT), DATA_FILE: dataFile, UPLOAD_DIR: uploadDir }),
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let pushReceiver = null;
  try {
    await waitForServer();

    for (const route of ['/manifest.webmanifest', '/sw.js', '/icon.svg',
        '/js/memory.js', '/css/memory.css']) {
      const res = await call(null, 'GET', route);
      check('static ' + route, res.status === 200 && res.text.length > 0);
    }
    const manifest = await call(null, 'GET', '/manifest.webmanifest');
    check('manifest has name and icons',
      !!manifest.data.name && manifest.data.icons.length > 0);

    const jar = new Jar();
    const alice = await call(jar, 'POST', '/api/signup', {
      username: 'alice', password: 'alicepass', displayName: 'Alice',
      email: 'alice@example.org', remember: true,
      deviceId: 'alice-laptop', deviceName: 'Alice laptop'
    });
    check('alice signs up remembered', alice.status === 201 &&
      alice.data.remember === true && alice.data.trustedDevice === true);
    check('remember session is about 90 days',
      alice.data.sessionExpires > Date.now() + 89 * 86400000);
    const aliceId = alice.data.me.id;
    check('per account cookies set',
      jar.cookies.has('hacko_acct_' + aliceId) &&
      jar.cookies.has('hacko_csrf_' + aliceId));
    check('session cookie max age 90 days',
      alice.setCookies.some(c => c.startsWith('hacko_session=') &&
        c.includes('Max-Age=7776000')));

    const bob = await call(jar, 'POST', '/api/signup', {
      username: 'bob', password: 'bobpass123', displayName: 'Bob',
      email: 'bob@example.org'
    });
    check('bob signs up 7 day session', bob.status === 201 &&
      bob.data.remember === false &&
      bob.data.sessionExpires < Date.now() + 8 * 86400000);
    const bobId = bob.data.me.id;

    const accounts = await call(jar, 'GET', '/api/auth/accounts');
    check('accounts lists both remembered accounts',
      accounts.status === 200 && accounts.data.accounts.length === 2 &&
      accounts.data.currentId === bobId);

    const switched = await call(jar, 'POST', '/api/auth/accounts/switch',
      { userId: aliceId }, { csrf: jar.csrfFor(aliceId) });
    check('switch to alice with per account csrf',
      switched.status === 200 && switched.data.me.id === aliceId);
    const badSwitch = await call(jar, 'POST', '/api/auth/accounts/switch',
      { userId: bobId }, { csrf: jar.csrfFor(aliceId) });
    check('switch with wrong csrf rejected', badSwitch.status === 403);
    const removed = await call(jar, 'POST', '/api/auth/accounts/remove',
      { userId: bobId }, { csrf: jar.csrfFor(bobId) });
    check('remove bob account', removed.status === 200 &&
      !jar.cookies.has('hacko_acct_' + bobId));
    const accountsAfter = await call(jar, 'GET', '/api/auth/accounts');
    check('accounts after remove', accountsAfter.data.accounts.length === 1);

    const device = await call(jar, 'POST', '/api/auth/devices',
      { deviceId: 'alice-phone', deviceName: 'Alice phone' });
    check('trust a device', device.status === 201);
    const devices = await call(jar, 'GET', '/api/auth/devices');
    check('devices listed', devices.data.devices.length >= 2);
    const deviceGone = await call(jar, 'DELETE', '/api/auth/devices',
      { deviceId: 'alice-phone' });
    check('revoke a device', deviceGone.status === 200 &&
      deviceGone.data.removed === 1);

    // Messages for search, recap and workflows.
    const msg1 = await call(jar, 'POST', '/api/messages', {
      room: 'c_general',
      text: 'We decided to ship the banana release tomorrow @bob'
    });
    check('post message', msg1.status === 201);
    await call(jar, 'POST', '/api/messages',
      { room: 'c_general', text: 'TODO please check the banana checklist?' });
    const search = await call(jar, 'GET',
      '/api/v2/search?q=' + encodeURIComponent('banana from:alice in:general'));
    check('v2 search operators and citations', search.status === 200 &&
      search.data.results.length >= 2 &&
      search.data.citations.length >= 2 && search.data.tabs.length >= 5);
    const searchSort = await call(jar, 'GET',
      '/api/v2/search?q=banana&tab=messages&sort=oldest');
    check('v2 search tab and sort', searchSort.data.results.length >= 2 &&
      searchSort.data.results[0].ts <= searchSort.data.results[1].ts);
    const typo = await call(jar, 'GET', '/api/v2/search?q=bananna');
    check('v2 search suggestion', typo.data.suggestion === 'banana');
    const recap = await call(jar, 'GET', '/api/v2/recap?hours=24');
    check('v2 recap', recap.status === 200 &&
      recap.data.totals.messages >= 2 &&
      recap.data.decisions.length >= 1 &&
      recap.data.actionItems.length >= 1);

    const translated = await call(jar, 'POST', '/api/v2/translate',
      { text: 'hello friend thank you', target: 'es' });
    check('translate local dictionary', translated.status === 200 &&
      translated.data.translatedText.toLowerCase().includes('hola') &&
      translated.data.coverage > 0);
    const writeHelp = await call(jar, 'POST', '/api/v2/write-help',
      { text: "hey i can't come tomorrow thanks", tone: 'formal' });
    check('write help formal', writeHelp.status === 200 &&
      writeHelp.data.text.includes('cannot'));

    // New extras kinds across all scopes.
    const privateKinds = ['notification_inbox', 'focus_block',
      'profile_photo', 'profile_cover', 'working_hours', 'calendar_busy',
      'pronunciation', 'app_install', 'app_shortcut', 'push_subscription',
      'daily_recap_pref', 'clip_playlist', 'huddle_pref',
      'account_memory_pref', 'remembered_server', 'search_answer'];
    for (const kind of privateKinds) {
      const made = await call(jar, 'POST', '/api/extras',
        { kind, data: { name: kind, value: 1 } });
      check('extra private ' + kind, made.status === 201 &&
        made.data.item.scope === 'private');
    }
    const channelKinds = ['connect_dm', 'shared_invite', 'canvas_comment',
      'canvas_version', 'canvas_share', 'canvas_embed', 'list_field',
      'list_view', 'list_automation', 'clip_comment', 'clip_transcript',
      'clip_caption', 'huddle_thread', 'huddle_recording', 'workflow_run',
      'workflow_permission', 'app_home', 'bot_button', 'bot_modal'];
    for (const kind of channelKinds) {
      const made = await call(jar, 'POST', '/api/extras',
        { kind, room: 'c_general', data: { name: kind } });
      check('extra channel ' + kind, made.status === 201 &&
        made.data.item.scope === 'channel');
    }
    for (const kind of ['external_directory', 'slash_directory',
        'import_record']) {
      const made = await call(jar, 'POST', '/api/extras',
        { kind, data: { name: kind } });
      check('extra workspace ' + kind, made.status === 201 &&
        made.data.item.scope === 'workspace');
    }
    for (const kind of ['analytics_export', 'bulk_action',
        'channel_retention', 'file_restriction', 'approved_domain',
        'auth_policy', 'audit_stream']) {
      const made = await call(jar, 'POST', '/api/extras',
        { kind, room: kind === 'channel_retention' ? 'c_general' : '',
          data: { name: kind } });
      check('extra admin ' + kind, made.status === 201 &&
        made.data.item.scope === 'admin');
    }

    // Workflow v2 with form variables, conditions and every step type.
    const workflow = await call(jar, 'POST', '/api/extras', {
      kind: 'workflow', room: 'c_general',
      data: {
        name: 'Release flow', triggerType: 'form',
        variables: { env: 'staging' },
        conditions: [{ field: 'form.approved', operator: 'equals',
          value: 'yes' }],
        steps: [
          { type: 'post', text: 'Deploy {{form.version}} to {{env}}' },
          { type: 'dm', username: 'bob', text: 'Deploy {{form.version}}' },
          { type: 'task', title: 'Check {{form.version}}' },
          { type: 'list', title: 'Verify {{form.version}}' },
          { type: 'status', status: 'Deploying {{form.version}}' }
        ]
      }
    });
    check('create workflow', workflow.status === 201);
    const run = await call(jar, 'POST', '/api/workflows/v2/run', {
      workflowId: workflow.data.item.id, triggerType: 'form',
      formData: { approved: 'yes', version: 'v9' }
    });
    check('workflow v2 form run', run.status === 200 && run.data.ok &&
      run.data.results.length === 5 &&
      run.data.results.every(r => r.ok));
    const skipped = await call(jar, 'POST', '/api/workflows/v2/run', {
      workflowId: workflow.data.item.id, triggerType: 'manual',
      formData: { approved: 'no', version: 'v10' }
    });
    check('workflow v2 condition skips', skipped.data.status === 'skipped' &&
      skipped.data.conditionMet === false);
    const history = await call(jar, 'GET',
      '/api/extras?kind=workflow_run&room=c_general');
    check('workflow run history stored', history.data.items.length >= 2);

    const reactionWorkflow = await call(jar, 'POST', '/api/extras', {
      kind: 'workflow', room: 'c_general',
      data: { name: 'Rocket flow', triggerType: 'reaction', emoji: '🚀',
        steps: [{ type: 'post', text: 'Rocket reaction seen' }] }
    });
    await call(jar, 'POST',
      '/api/messages/' + msg1.data.message.id + '/react',
      { emoji: '🚀' });
    const reactionRun = await call(jar, 'POST',
      '/api/workflows/v2/trigger',
      { type: 'reaction', emoji: '🚀', room: 'c_general',
        messageId: msg1.data.message.id });
    check('workflow reaction trigger', reactionRun.status === 200 &&
      reactionRun.data.triggered === 1);

    const app = await call(jar, 'POST', '/api/extras', {
      kind: 'bot_app',
      data: { name: 'Deploy app', actions: [
        { id: 'deploy', type: 'button',
          response: 'Deploy started by {{username}}' },
        { id: 'settings', type: 'modal', modal: { title: 'Settings' } }
      ] }
    });
    const appAction = await call(jar, 'POST', '/api/apps/action', {
      appId: app.data.item.id, actionId: 'deploy', room: 'c_general',
      messageId: msg1.data.message.id, values: {}
    });
    check('app button action', appAction.status === 200 &&
      appAction.data.ok && !!appAction.data.message);
    const appModal = await call(jar, 'POST', '/api/apps/action', {
      appId: app.data.item.id, actionId: 'settings', type: 'modal',
      room: 'c_general', values: { env: 'prod' }
    });
    check('app modal action', appModal.status === 200 &&
      appModal.data.modal.title === 'Settings');

    // Magic links.
    const magicJar = new Jar();
    const magicUnknown = await call(magicJar, 'POST',
      '/api/auth/magic/request', { email: 'nobody@example.org' });
    const magicKnown = await call(magicJar, 'POST',
      '/api/auth/magic/request', { email: 'bob@example.org' });
    check('magic request is generic', magicUnknown.status === 200 &&
      magicKnown.status === 200 &&
      magicUnknown.data.message === magicKnown.data.message &&
      !magicKnown.data.token);
    const magicList = await call(jar, 'GET', '/api/admin/magic-links');
    const bobLink = (magicList.data.links || []).find(l =>
      l.username === 'bob');
    check('admin magic list is metadata only, no token',
      magicList.status === 200 && !!bobLink && !bobLink.token &&
      !bobLink.url && !JSON.stringify(magicList.data).includes('tokenPlain'));
    const magicConsume = await call(magicJar, 'POST',
      '/api/auth/magic/consume', { token: 'not-a-real-token-123456' });
    check('magic consume rejects unknown token',
      magicConsume.status === 401);

    // QR login.
    const qrJar = new Jar();
    const qrStart = await call(qrJar, 'POST', '/api/auth/qr/start',
      { remember: true, deviceId: 'qr-device' });
    check('qr start', qrStart.status === 201 && !!qrStart.data.secret &&
      /^\d{6}$/.test(qrStart.data.code));
    const qrStatus1 = await call(qrJar, 'GET',
      '/api/auth/qr/status?id=' + qrStart.data.id +
      '&secret=' + encodeURIComponent(qrStart.data.secret));
    check('qr status pending', qrStatus1.data.status === 'pending');
    const qrApprove = await call(jar, 'POST', '/api/auth/qr/approve',
      { id: qrStart.data.id, code: qrStart.data.code });
    check('qr approve', qrApprove.status === 200);
    const qrClaim = await call(qrJar, 'POST', '/api/auth/qr/claim',
      { id: qrStart.data.id, secret: qrStart.data.secret,
        code: qrStart.data.code });
    check('qr claim logs alice in', qrClaim.status === 200 &&
      qrClaim.data.me.username === 'alice');
    const qrClaimAgain = await call(qrJar, 'POST', '/api/auth/qr/claim',
      { id: qrStart.data.id, secret: qrStart.data.secret });
    check('qr claim is single use', qrClaimAgain.status === 409);
    const qrDenyStart = await call(new Jar(), 'POST', '/api/auth/qr/start',
      {});
    await call(jar, 'POST', '/api/auth/qr/deny',
      { id: qrDenyStart.data.id, code: qrDenyStart.data.code });
    const qrDenied = await call(new Jar(), 'POST', '/api/auth/qr/claim',
      { id: qrDenyStart.data.id, secret: qrDenyStart.data.secret });
    check('qr deny blocks claim', qrDenied.status === 409);

    // Passkey with a simulated authenticator.
    const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = pair.publicKey.export({ format: 'jwk' });
    const credId = crypto.randomBytes(16);
    const regOptionsNoPw = await call(jar, 'POST',
      '/api/auth/passkey/register/options', {});
    check('passkey register needs password reauth',
      regOptionsNoPw.status === 401);
    const regOptions = await call(jar, 'POST',
      '/api/auth/passkey/register/options', { password: 'alicepass' });
    check('passkey register options', regOptions.status === 200 &&
      regOptions.data.rp.id === 'localhost' &&
      regOptions.data.pubKeyCredParams[0].alg === -7);
    const rpHash = crypto.createHash('sha256').update('localhost').digest();
    const cose = new Map([[1, 2], [3, -7], [-1, 1],
      [-2, b64urlDecode(jwk.x)], [-3, b64urlDecode(jwk.y)]]);
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(1);
    const credLen = Buffer.alloc(2);
    credLen.writeUInt16BE(credId.length);
    const attestedAuthData = Buffer.concat([rpHash, Buffer.from([0x45]),
      counter, Buffer.alloc(16), credLen, credId, cborEncode(cose)]);
    const regClientData = Buffer.from(JSON.stringify({
      type: 'webauthn.create', challenge: regOptions.data.challenge,
      origin: BASE, crossOrigin: false
    }));
    const attestation = cborEncode({
      fmt: 'none', attStmt: {}, authData: attestedAuthData
    });
    const regVerify = await call(jar, 'POST',
      '/api/auth/passkey/register/verify', {
        id: b64url(credId), rawId: b64url(credId), type: 'public-key',
        name: 'Test key',
        response: {
          clientDataJSON: b64url(regClientData),
          attestationObject: b64url(attestation),
          transports: ['internal']
        }
      });
    check('passkey register verify', regVerify.status === 201);
    const passkeyList = await call(jar, 'GET', '/api/auth/passkeys');
    check('passkey list', passkeyList.data.passkeys.length === 1);

    const passkeyJar = new Jar();
    const loginOptions = await call(passkeyJar, 'POST',
      '/api/auth/passkey/login/options', { username: 'alice' });
    check('passkey login options', loginOptions.status === 200 &&
      loginOptions.data.allowCredentials.length === 1);
    const loginClientData = Buffer.from(JSON.stringify({
      type: 'webauthn.get', challenge: loginOptions.data.challenge,
      origin: BASE, crossOrigin: false
    }));
    const loginCounter = Buffer.alloc(4);
    loginCounter.writeUInt32BE(2);
    const loginAuthData = Buffer.concat([rpHash, Buffer.from([0x05]),
      loginCounter]);
    const signed = Buffer.concat([loginAuthData,
      crypto.createHash('sha256').update(loginClientData).digest()]);
    const signature = crypto.sign('sha256', signed,
      { key: pair.privateKey, dsaEncoding: 'der' });
    const passkeyLogin = await call(passkeyJar, 'POST',
      '/api/auth/passkey/login/verify', {
        id: b64url(credId), rawId: b64url(credId), type: 'public-key',
        remember: true,
        response: {
          clientDataJSON: b64url(loginClientData),
          authenticatorData: b64url(loginAuthData),
          signature: b64url(signature),
          userHandle: b64url(Buffer.from(aliceId))
        }
      });
    check('passkey login verify', passkeyLogin.status === 200 &&
      passkeyLogin.data.me.username === 'alice');
    const passkeyDeleteNoPw = await call(jar, 'DELETE',
      '/api/auth/passkeys/' + encodeURIComponent(b64url(credId)));
    check('passkey delete needs password reauth',
      passkeyDeleteNoPw.status === 401);
    const passkeyDelete = await call(jar, 'DELETE',
      '/api/auth/passkeys/' + encodeURIComponent(b64url(credId)),
      { password: 'alicepass' });
    check('passkey delete', passkeyDelete.status === 200);

    // Push: VAPID, subscribe, real delivery to a local receiver.
    const vapid = await call(jar, 'GET', '/api/push/vapid');
    check('push vapid key', vapid.status === 200 &&
      b64urlDecode(vapid.data.publicKey).length === 65);
    let pushCapture = null;
    pushReceiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', c => chunks.push(c));
      req.on('end', () => {
        pushCapture = { headers: req.headers, body: Buffer.concat(chunks) };
        res.writeHead(201);
        res.end();
      });
    });
    await new Promise(resolve => pushReceiver.listen(0, '127.0.0.1', resolve));
    const pushPort = pushReceiver.address().port;
    const uaEcdh = crypto.createECDH('prime256v1');
    const uaPublic = uaEcdh.generateKeys();
    const authSecret = crypto.randomBytes(16);
    const subscribe = await call(jar, 'POST', '/api/push/subscribe', {
      endpoint: 'http://127.0.0.1:' + pushPort + '/push',
      keys: { p256dh: b64url(uaPublic), auth: b64url(authSecret) }
    });
    check('push subscribe', subscribe.status === 201);
    const pushTest = await call(jar, 'POST', '/api/push/test',
      { title: 'Hello', body: 'Push body' });
    check('push test delivered', pushTest.status === 200 &&
      pushTest.data.sent === 1 && !!pushCapture);
    if (pushCapture) {
      check('push aes128gcm headers',
        pushCapture.headers['content-encoding'] === 'aes128gcm' &&
        String(pushCapture.headers.authorization).startsWith('vapid t='));
      const body = pushCapture.body;
      const salt = body.subarray(0, 16);
      const idLen = body[20];
      const asPublic = body.subarray(21, 21 + idLen);
      const ciphertext = body.subarray(21 + idLen);
      const shared = uaEcdh.computeSecret(asPublic);
      const prkKey = crypto.createHmac('sha256', authSecret)
        .update(shared).digest();
      const keyInfo = Buffer.concat([
        Buffer.from('WebPush: info\0'), uaPublic, asPublic]);
      const ikm = hkdfExpand(prkKey, keyInfo, 32);
      const prk = crypto.createHmac('sha256', salt).update(ikm).digest();
      const cek = hkdfExpand(prk,
        Buffer.from('Content-Encoding: aes128gcm\0'), 16);
      const nonce = hkdfExpand(prk,
        Buffer.from('Content-Encoding: nonce\0'), 12);
      const decipher = crypto.createDecipheriv('aes-128-gcm', cek, nonce);
      decipher.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
      const plain = Buffer.concat([
        decipher.update(ciphertext.subarray(0, ciphertext.length - 16)),
        decipher.final()]);
      const payload = JSON.parse(
        plain.subarray(0, plain.length - 1).toString('utf8'));
      check('push payload decrypts', payload.title === 'Hello' &&
        payload.body === 'Push body');
    }
    const unsubscribe = await call(jar, 'DELETE', '/api/push/subscribe',
      { endpoint: 'http://127.0.0.1:' + pushPort + '/push' });
    check('push unsubscribe', unsubscribe.data.removed === 1);
    const pushNone = await call(jar, 'POST', '/api/push/test', {});
    check('push test honest with no subscription',
      pushNone.status === 404 && pushNone.data.ok === false);

    // Admin analytics, bulk, audit stream.
    const csv = await call(jar, 'GET', '/api/admin/analytics.csv');
    check('analytics csv', csv.status === 200 &&
      csv.text.startsWith('section,key,value') &&
      csv.text.includes('total,messages'));
    const tempChannel = await call(jar, 'POST', '/api/channels',
      { name: 'bulk-temp' });
    const bulk = await call(jar, 'POST', '/api/admin/bulk', {
      action: 'archive_channel', ids: [tempChannel.data.channel.id]
    });
    check('admin bulk archive', bulk.status === 200 &&
      bulk.data.succeeded === 1);
    const auditStream = await call(jar, 'GET',
      '/api/admin/audit-stream?limit=20');
    check('audit stream json', auditStream.status === 200 &&
      auditStream.data.events.length > 0);

    // Import and export.
    const imported = await call(jar, 'POST', '/api/import/slack', {
      users: [{ id: 'U1', name: 'carol',
        profile: { display_name: 'Carol', email: 'carol@example.org' } }],
      channels: [{ id: 'C1', name: 'imported-room',
        topic: { value: 'Imported' }, members: ['U1'] }],
      channelMessages: {
        'imported-room': [
          { user: 'U1', text: 'hello <@U1> from slack', ts: '1700000000.1' },
          { user: 'U1', text: 'second imported', ts: '1700000001.1',
            thread_ts: '1700000000.1' }
        ]
      }
    });
    check('slack import', imported.status === 201 &&
      imported.data.usersCreated === 1 &&
      imported.data.channelsCreated === 1 &&
      imported.data.messagesCreated === 2);
    const exported = await call(jar, 'GET', '/api/export/workspace');
    check('workspace export json', exported.status === 200 &&
      exported.data.messages.length >= 4 && exported.data.users.length >= 3);
    const zip = await call(jar, 'GET', '/api/export/workspace.zip');
    check('workspace export zip', zip.status === 200 &&
      zip.buffer[0] === 0x50 && zip.buffer[1] === 0x4b &&
      zip.buffer.includes(Buffer.from('workspace.json')) &&
      zip.buffer.readUInt32LE(zip.buffer.length - 22) === 0x06054b50);

    // Login failure lands in the notification inbox.
    const bobJar = new Jar();
    const bobBad = await call(bobJar, 'POST', '/api/login',
      { username: 'bob', password: 'wrongpass' });
    check('bob wrong password', bobBad.status === 401);
    const bobLogin = await call(bobJar, 'POST', '/api/login',
      { username: 'bob', password: 'bobpass123' });
    check('bob logs in', bobLogin.status === 200);
    const inbox = await call(bobJar, 'GET',
      '/api/extras?kind=notification_inbox');
    check('login failure in notification inbox',
      inbox.data.items.some(i => i.data.type === 'login_failure'));

    // Auth policy enforcement, owner exempt.
    const policySet = await call(jar, 'PATCH', '/api/admin/auth-policy',
      { require2fa: true, approvedDomains: ['example.org'],
        allowedFileTypes: ['txt'], sessionCap: 5,
        passwordExpiryDays: 0 });
    check('auth policy set', policySet.status === 200 &&
      policySet.data.policy.require2fa === true);
    const bobBlocked = await call(new Jar(), 'POST', '/api/login',
      { username: 'bob', password: 'bobpass123' });
    check('require2fa blocks bob', bobBlocked.status === 403 &&
      bobBlocked.data.require2fa === true);
    const aliceOwner = await call(new Jar(), 'POST', '/api/login',
      { username: 'alice', password: 'alicepass' });
    check('owner exempt from require2fa', aliceOwner.status === 200);
    const daveBlocked = await call(new Jar(), 'POST', '/api/signup', {
      username: 'dave', password: 'davepass', email: 'dave@example.com'
    });
    check('approved domains block signup', daveBlocked.status === 403);
    const png = Buffer.from(
      '89504e470d0a1a0a0000000d4948445200000001000000010806000000' +
      '1f15c4890000000a49444154789c6360000000020001e221bc3300000000' +
      '49454e44ae426082', 'hex').toString('base64');
    const bobUpload = await call(bobJar, 'POST', '/api/upload',
      { name: 'pic.png', dataBase64: png });
    check('file types block bob png', bobUpload.status === 400);
    const aliceUpload = await call(jar, 'POST', '/api/upload',
      { name: 'pic.png', dataBase64: png });
    check('owner exempt from file types', aliceUpload.status === 201);
    const policyReset = await call(jar, 'PATCH', '/api/admin/auth-policy',
      { require2fa: false, approvedDomains: [], allowedFileTypes: [],
        sessionCap: 0 });
    check('auth policy reset', policyReset.status === 200 &&
      policyReset.data.policy.require2fa === false);
    const bobAgain = await call(new Jar(), 'POST', '/api/login',
      { username: 'bob', password: 'bobpass123' });
    check('bob can log in after policy reset', bobAgain.status === 200);

    // Password expiry blocks bob, owner exempt, admin reset unblocks.
    await call(jar, 'PATCH', '/api/admin/auth-policy',
      { passwordExpiryDays: 0.000001 });
    const bobExpired = await call(new Jar(), 'POST', '/api/login',
      { username: 'bob', password: 'bobpass123' });
    check('password expiry blocks bob', bobExpired.status === 403 &&
      bobExpired.data.passwordExpired === true);
    const bulkReset = await call(jar, 'POST', '/api/admin/bulk',
      { action: 'reset_password', ids: [bobId] });
    check('bulk reset gives one time code, no temporary password',
      bulkReset.status === 200 &&
      !!bulkReset.data.results[0].code &&
      !bulkReset.data.results[0].temporaryPassword);
    await call(jar, 'PATCH', '/api/admin/auth-policy',
      { passwordExpiryDays: 0 });
    const bobResetJar = new Jar();
    await call(bobResetJar, 'GET', '/');
    const bobReset = await call(bobResetJar, 'POST',
      '/api/auth/password-reset', {
        code: bulkReset.data.results[0].code,
        password: 'bobnewpass'
      });
    check('bob sets own password with reset code',
      bobReset.status === 200);
    const bobResetLogin = await call(new Jar(), 'POST', '/api/login', {
      username: 'bob', password: 'bobnewpass'
    });
    check('bob logs in with new password', bobResetLogin.status === 200);
    // Restore bob password for the checks below.
    const bobRestoreJar = new Jar();
    await call(bobRestoreJar, 'POST', '/api/login', {
      username: 'bob', password: 'bobnewpass'
    });
    await call(bobRestoreJar, 'POST', '/api/password', {
      currentPassword: 'bobnewpass', newPassword: 'bobpass123'
    });

    // Audit stream over SSE and a schedule workflow run.
    const sseController = new AbortController();
    const sseRes = await fetch(BASE + '/api/admin/audit-stream?stream=1', {
      headers: { Cookie: jar.header(), Accept: 'text/event-stream' },
      signal: sseController.signal
    });
    const sseReader = sseRes.body.getReader();
    const sseChunk = await sseReader.read();
    sseController.abort();
    check('audit stream sse', sseRes.status === 200 &&
      Buffer.from(sseChunk.value).toString('utf8').includes('event: audit'));
    const scheduleRun = await call(jar, 'POST', '/api/workflows/v2/run', {
      triggerType: 'schedule', room: 'c_general',
      steps: [{ type: 'post', text: 'Scheduled hello' }],
      variables: {}
    });
    check('workflow v2 schedule run', scheduleRun.status === 200 &&
      scheduleRun.data.ok);

    // Session cap: cap of 1 keeps only the newest session for bob.
    await call(bobJar, 'POST', '/api/login',
      { username: 'bob', password: 'bobpass123' });
    await call(jar, 'PATCH', '/api/admin/auth-policy', { sessionCap: 1 });
    const bobJar2 = new Jar();
    await call(bobJar2, 'POST', '/api/login',
      { username: 'bob', password: 'bobpass123' });
    const bobOldSession = await call(bobJar, 'GET', '/api/me');
    check('session cap revokes older sessions',
      bobOldSession.status === 401);
    await call(jar, 'PATCH', '/api/admin/auth-policy', { sessionCap: 0 });

    // Sign out all remembered accounts on the device.
    const signoutJar = new Jar();
    await call(signoutJar, 'POST', '/api/login',
      { username: 'alice', password: 'alicepass', remember: true });
    await call(signoutJar, 'POST', '/api/login',
      { username: 'bob', password: 'bobpass123', remember: true });
    const beforeSignout = await call(signoutJar, 'GET',
      '/api/auth/accounts');
    check('two accounts before signout all',
      beforeSignout.data.accounts.length === 2);
    const signoutAll = await call(signoutJar, 'POST',
      '/api/auth/signout-all', {});
    check('signout all', signoutAll.status === 200 &&
      signoutAll.data.revoked >= 2);
    const afterSignout = await call(signoutJar, 'GET',
      '/api/auth/accounts');
    check('no accounts after signout all',
      afterSignout.data.accounts.length === 0);
  } finally {
    if (pushReceiver) pushReceiver.close();
    server.kill('SIGTERM');
    await new Promise(resolve => server.on('exit', resolve));
    for (const suffix of ['', '-wal', '-shm', '.key']) {
      try { fs.unlinkSync(dataFile + suffix); } catch (e) {}
    }
    try { fs.rmSync(uploadDir, { recursive: true, force: true }); }
    catch (e) {}
  }
  console.log(passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
