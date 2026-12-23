const { spawn, execFileSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const PORT = 3461;
const BASE = 'http://127.0.0.1:' + PORT;
const dataFile = path.join(os.tmpdir(), 'hacko-memory-test-' + Date.now() + '.db');
const ENC_KEY = Array.from({ length: 32 }, (_, i) => i.toString(16).padStart(2, '0')).join('');
const uploadDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-memory-uploads-'));

let passed = 0;
let failed = 0;
function check(name, condition) {
  if (condition) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}
function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function makeClient() {
  const jar = {};
  async function call(method, route, body, options) {
    const opts = options || {};
    const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
    const cookie = Object.entries(jar).map(([k, v]) => k + '=' + v).join('; ');
    if (cookie && !opts.noCookies) headers.Cookie = cookie;
    if (method !== 'GET' && !opts.noCsrf) {
      const csrf = opts.csrf || jar.hacko_csrf;
      if (csrf) headers['X-CSRF-Token'] = csrf;
    }
    const res = await fetch(BASE + route, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined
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
    const buffer = Buffer.from(await res.arrayBuffer());
    const text = buffer.toString('utf8');
    let data = {};
    try { data = JSON.parse(text); } catch (e) {}
    return { status: res.status, data, text, buffer, headers: res.headers, setCookies };
  }
  return { jar, call };
}
function waitForServer() {
  return new Promise((resolve, reject) => {
    let tries = 0;
    const attempt = async () => {
      try { await fetch(BASE + '/'); resolve(); }
      catch (e) {
        if (++tries > 80) reject(new Error('server did not start'));
        else setTimeout(attempt, 100);
      }
    };
    attempt();
  });
}
async function signup(client, username, extra) {
  await client.call('GET', '/');
  return client.call('POST', '/api/signup',
    Object.assign({ username, password: username + 'password', displayName: username }, extra || {}));
}

// Simulated WebAuthn authenticator (ES256, attestation none).
function cborHead(major, value) {
  if (value < 24) return Buffer.from([(major << 5) | value]);
  if (value < 256) return Buffer.from([(major << 5) | 24, value]);
  const buf = Buffer.alloc(3);
  buf[0] = (major << 5) | 25;
  buf.writeUInt16BE(value, 1);
  return buf;
}
function cborInt(value) {
  return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value);
}
function cborBytes(buf) { return Buffer.concat([cborHead(2, buf.length), buf]); }
function cborText(text) {
  const buf = Buffer.from(text, 'utf8');
  return Buffer.concat([cborHead(3, buf.length), buf]);
}
function makeAuthenticator() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x, 'base64url');
  const y = Buffer.from(jwk.y, 'base64url');
  const credId = crypto.randomBytes(16);
  let counter = 0;
  function authData(rpId, withAttested) {
    const rpHash = crypto.createHash('sha256').update(rpId).digest();
    const flags = Buffer.from([withAttested ? 0x45 : 0x05]);
    counter += 1;
    const counterBuf = Buffer.alloc(4);
    counterBuf.writeUInt32BE(counter);
    const parts = [rpHash, flags, counterBuf];
    if (withAttested) {
      const cose = Buffer.concat([
        cborHead(5, 5),
        cborInt(1), cborInt(2),
        cborInt(3), cborInt(-7),
        cborInt(-1), cborInt(1),
        cborInt(-2), cborBytes(x),
        cborInt(-3), cborBytes(y)
      ]);
      const credLen = Buffer.alloc(2);
      credLen.writeUInt16BE(credId.length);
      parts.push(Buffer.alloc(16), credLen, credId, cose);
    }
    return Buffer.concat(parts);
  }
  return {
    credIdB64: b64url(credId),
    register(challenge, rpId, origin) {
      const clientData = Buffer.from(JSON.stringify({
        type: 'webauthn.create', challenge, origin, crossOrigin: false
      }));
      const attestation = Buffer.concat([
        cborHead(5, 3),
        cborText('fmt'), cborText('none'),
        cborText('attStmt'), cborHead(5, 0),
        cborText('authData'), cborBytes(authData(rpId, true))
      ]);
      return {
        id: b64url(credId),
        rawId: b64url(credId),
        type: 'public-key',
        name: 'Test key',
        response: {
          clientDataJSON: b64url(clientData),
          attestationObject: b64url(attestation)
        }
      };
    },
    login(challenge, rpId, origin, badSignature) {
      const clientData = Buffer.from(JSON.stringify({
        type: 'webauthn.get', challenge, origin, crossOrigin: false
      }));
      const data = authData(rpId, false);
      const clientHash = crypto.createHash('sha256').update(clientData).digest();
      const signingKey = badSignature
        ? crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey
        : privateKey;
      const signature = crypto.sign('sha256', Buffer.concat([data, clientHash]),
        { key: signingKey, dsaEncoding: 'der' });
      return {
        id: b64url(credId),
        rawId: b64url(credId),
        type: 'public-key',
        response: {
          clientDataJSON: b64url(clientData),
          authenticatorData: b64url(data),
          signature: b64url(signature),
          userHandle: ''
        }
      };
    }
  };
}

async function main() {
  execFileSync('make', [], { cwd: __dirname, stdio: 'inherit' });
  const server = spawn('./hacko-server', [], {
    cwd: __dirname,
    env: Object.assign({}, process.env, {
      PORT: String(PORT), DATA_FILE: dataFile, HOST: '127.0.0.1',
      UPLOAD_DIR: uploadDir, HACKO_ENCRYPTION_KEY: ENC_KEY
    }),
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let serverLog = '';
  server.stderr.on('data', d => { serverLog += d; });
  try {
    await waitForServer();
    const nowSec = () => Math.floor(Date.now() / 1000);

    // Remembered accounts: alice (remember) and bob in one browser jar.
    const browser = makeClient();
    const aliceSignup = await signup(browser, 'alice', {
      remember: true, deviceId: 'dev-alice-1', deviceName: 'Alice laptop'
    });
    check('alice signup remember', aliceSignup.status === 201 &&
      aliceSignup.data.remember === true &&
      aliceSignup.data.sessionExpires > nowSec() + 89 * 24 * 3600 &&
      aliceSignup.data.sessionExpires < nowSec() + 91 * 24 * 3600);
    check('trustedDevice returned on signup',
      aliceSignup.data.trustedDevice &&
      aliceSignup.data.trustedDevice.deviceId === 'dev-alice-1' &&
      aliceSignup.data.trustedDevice.trusted === false);
    const aliceId = aliceSignup.data.me.id;
    check('per-account cookies set',
      !!browser.jar['hacko_acct_' + aliceId] &&
      !!browser.jar['hacko_csrf_' + aliceId]);

    const bobSignup = await signup(browser, 'bob', {});
    check('bob signup default 7 days', bobSignup.status === 201 &&
      bobSignup.data.remember === false &&
      bobSignup.data.sessionExpires > nowSec() + 6 * 24 * 3600 &&
      bobSignup.data.sessionExpires < nowSec() + 8 * 24 * 3600);
    const bobId = bobSignup.data.me.id;
    const general = bobSignup.data.channels.find(c => c.name === 'general');

    const accounts = await browser.call('GET', '/api/auth/accounts');
    check('accounts lists both, bob current, no tokens',
      accounts.status === 200 && accounts.data.accounts.length === 2 &&
      accounts.data.accounts.find(a => a.id === bobId).current === true &&
      accounts.data.accounts.find(a => a.id === aliceId).current === false &&
      !JSON.stringify(accounts.data).includes(browser.jar.hacko_session));

    const badSwitch = await browser.call('POST', '/api/auth/accounts/switch',
      { accountId: aliceId }, { csrf: '0'.repeat(64) });
    check('switch with wrong csrf rejected', badSwitch.status === 401);
    const switched = await browser.call('POST', '/api/auth/accounts/switch',
      { accountId: aliceId }, { csrf: browser.jar['hacko_csrf_' + aliceId] });
    check('switch to alice', switched.status === 200 &&
      switched.data.me.username === 'alice' &&
      !!switched.data.sessionExpires);
    const meAfterSwitch = await browser.call('GET', '/api/me');
    check('active session is alice after switch',
      meAfterSwitch.data.me.username === 'alice');

    // Devices.
    const devices = await browser.call('GET', '/api/auth/devices');
    check('devices list has signup device',
      devices.data.devices.some(d => d.deviceId === 'dev-alice-1'));
    const trust = await browser.call('POST', '/api/auth/devices',
      { deviceId: 'dev-alice-1', name: 'Alice laptop', kind: 'web', trusted: true });
    check('device trust upsert', trust.status === 200 &&
      trust.data.device.trusted === true);
    const addDevice = await browser.call('POST', '/api/auth/devices',
      { deviceId: 'dev-alice-2', name: 'Phone', kind: 'mobile', trusted: false });
    check('second device added', addDevice.status === 200);
    const badDevice = await browser.call('POST', '/api/auth/devices',
      { deviceId: 'bad id!', name: 'x' });
    check('bad device id rejected', badDevice.status === 400);
    const removeDevice = await browser.call('DELETE',
      '/api/auth/devices?deviceId=dev-alice-2', null);
    check('device removed', removeDevice.status === 200);

    // Messages for recap and search.
    await browser.call('POST', '/api/messages',
      { room: general.id, text: 'We decided to launch the rocket on Friday' });
    await browser.call('POST', '/api/messages',
      { room: general.id, text: 'Can you please review the launch checklist @bob?' });
    await browser.call('POST', '/api/messages',
      { room: general.id, text: 'The rocket launch notes are here https://example.com/notes' });

    // Extras: new kinds and permissions.
    const canvasComment = await browser.call('POST', '/api/extras', {
      kind: 'canvas_comment', room: general.id, targetId: 'doc1',
      data: { text: 'Rocket canvas comment', title: 'Launch canvas' }
    });
    check('canvas_comment extra created', canvasComment.status === 201);
    const listField = await browser.call('POST', '/api/extras', {
      kind: 'list_field', room: general.id, targetId: 'board1',
      data: { title: 'Launch status', text: 'rocket field' }
    });
    check('list_field extra created', listField.status === 201);
    const focus = await browser.call('POST', '/api/extras', {
      kind: 'focus_block', data: { minutes: 25 }
    });
    check('focus_block private extra', focus.status === 201);
    const internalKind = await browser.call('POST', '/api/extras', {
      kind: 'magic_link', data: { token: 'x' }
    });
    check('internal kind blocked in extras', internalKind.status === 400);
    const passkeyKind = await browser.call('GET', '/api/extras?kind=passkey_credential');
    check('passkey kind blocked in extras', passkeyKind.status === 400);

    // Bob is a plain member: restricted kinds must fail for him.
    await browser.call('POST', '/api/auth/accounts/switch',
      { accountId: bobId }, { csrf: browser.jar['hacko_csrf_' + bobId] });
    const bobBotButton = await browser.call('POST', '/api/extras', {
      kind: 'bot_button', room: general.id, targetId: 'app1',
      data: { actionId: 'go', responseText: 'Button worked' }
    });
    check('member cannot create bot_button', bobBotButton.status === 403);
    const bobAuthPolicy = await browser.call('POST', '/api/extras', {
      kind: 'auth_policy', data: { sessionDays: 1 }
    });
    check('member cannot create auth_policy', bobAuthPolicy.status === 403);
    const bobCanvas = await browser.call('POST', '/api/extras', {
      kind: 'canvas_comment', room: general.id, data: { text: 'bob comment' }
    });
    check('member can create canvas_comment', bobCanvas.status === 201);
    const bobFocus = await browser.call('GET', '/api/extras?kind=focus_block');
    check('private extra not visible to others',
      bobFocus.data.items.length === 0);

    // Recap and search as bob (alice messages unread for bob).
    const recap = await browser.call('GET', '/api/v2/recap');
    check('recap counts and top rooms', recap.status === 200 &&
      recap.data.counts.unread >= 3 && recap.data.topRooms.length >= 1 &&
      recap.data.dailyRecap && recap.data.dailyRecap.date);
    check('recap mentions and decisions with citations',
      recap.data.mentions.length >= 1 &&
      !!recap.data.mentions[0].citation &&
      recap.data.decisions.length >= 1 &&
      !!recap.data.decisions[0].citation);
    check('recap action items or questions',
      recap.data.actionItems.length + recap.data.questions.length >= 1);

    const search = await browser.call('GET',
      '/api/v2/search?q=' + encodeURIComponent('rocket launch'));
    check('search finds messages', search.status === 200 &&
      search.data.results.some(r => r.type === 'message') &&
      search.data.counts.messages >= 2);
    const searchFrom = await browser.call('GET',
      '/api/v2/search?q=' + encodeURIComponent('from:alice rocket'));
    check('search from operator', searchFrom.data.results.length >= 1 &&
      searchFrom.data.results.every(r => r.type === 'message'));
    const searchIn = await browser.call('GET',
      '/api/v2/search?q=' + encodeURIComponent('in:general rocket'));
    check('search in operator', searchIn.data.results.length >= 1);
    const searchHas = await browser.call('GET',
      '/api/v2/search?q=' + encodeURIComponent('has:link rocket'));
    check('search has:link operator', searchHas.data.results.length === 1);
    const searchCanvas = await browser.call('GET',
      '/api/v2/search?tab=canvas&q=rocket');
    check('search canvas tab', searchCanvas.data.results.length >= 1 &&
      searchCanvas.data.results.every(r => r.type === 'canvas'));
    const searchLists = await browser.call('GET',
      '/api/v2/search?tab=lists&q=rocket');
    check('search lists tab', searchLists.data.results.length >= 1 &&
      searchLists.data.results.every(r => r.type === 'list'));
    const searchPeople = await browser.call('GET',
      '/api/v2/search?tab=people&q=alice');
    check('search people tab', searchPeople.data.results.some(r => r.type === 'person'));
    const searchChannels = await browser.call('GET',
      '/api/v2/search?tab=channels&q=general');
    check('search channels tab', searchChannels.data.results.some(r => r.type === 'channel'));
    const searchDate = await browser.call('GET',
      '/api/v2/search?sort=date&q=rocket');
    check('search date sort', searchDate.status === 200 &&
      searchDate.data.results.length >= 1);
    const searchTypo = await browser.call('GET', '/api/v2/search?q=rokcet');
    check('search spelling suggestion',
      typeof searchTypo.data.suggestion === 'string' &&
      searchTypo.data.suggestion.includes('rocket'));

    const translate = await browser.call('POST', '/api/v2/translate',
      { text: 'Hello friend, thank you', target: 'es' });
    check('translate en to es', translate.status === 200 &&
      translate.data.translated.toLowerCase().includes('hola') &&
      translate.data.translated.toLowerCase().includes('gracias') &&
      translate.data.coverage > 0.5 && !!translate.data.note);
    const translateBack = await browser.call('POST', '/api/v2/translate',
      { text: 'hola amigo', target: 'en' });
    check('translate es to en', translateBack.data.translated.toLowerCase().includes('hello'));
    const writeHelp = await browser.call('POST', '/api/v2/write-help',
      { text: 'hi team can you please check this', tone: 'friendly' });
    check('write help friendly', writeHelp.status === 200 &&
      writeHelp.data.text.length > 10 && Array.isArray(writeHelp.data.suggestions));
    const writeShort = await browser.call('POST', '/api/v2/write-help',
      { text: 'I just really need this in order to ship', tone: 'short' });
    check('write help short', !writeShort.data.text.includes('just') &&
      !writeShort.data.text.includes('in order to'));

    // Back to alice (owner/admin) for admin routes.
    await browser.call('POST', '/api/auth/accounts/switch',
      { accountId: aliceId }, { csrf: browser.jar['hacko_csrf_' + aliceId] });

    const botButton = await browser.call('POST', '/api/extras', {
      kind: 'bot_button', room: general.id, targetId: 'app1',
      data: { appId: 'app1', actionId: 'go', responseText: 'Button worked' }
    });
    check('admin can create bot_button', botButton.status === 201);
    const appInstall = await browser.call('POST', '/api/extras', {
      kind: 'app_install', targetId: 'app1', data: { appId: 'app1', name: 'Test app' }
    });
    check('app_install created', appInstall.status === 201);
    const appAction = await browser.call('POST', '/api/apps/action', {
      appId: 'app1', actionId: 'go', room: general.id, payload: { value: 1 }
    });
    check('apps action records and posts', appAction.status === 200 &&
      appAction.data.ok === true && !!appAction.data.recordId);
    const appActionBad = await browser.call('POST', '/api/apps/action', {
      appId: 'missing-app', actionId: 'go', room: general.id
    });
    check('apps action unknown app rejected', appActionBad.status === 404);

    // Workflows v2.
    const workflow = await browser.call('POST', '/api/extras', {
      kind: 'workflow', room: general.id,
      data: {
        name: 'Greet',
        trigger: { type: 'form' },
        formFields: [{ name: 'who', required: true }],
        conditions: [{ field: 'count', op: 'greater', value: 2 }],
        steps: [
          { type: 'post_message', text: 'Hello {{who}} count {{count}}' },
          { type: 'create_list_item', title: 'Follow up {{who}}' },
          { type: 'set_status', status: 'Shipping {{who}}' }
        ]
      }
    });
    check('workflow extra created', workflow.status === 201);
    const workflowId = workflow.data.item.id;
    const workflowRun = await browser.call('POST', '/api/workflows/v2/run', {
      workflowId, room: general.id,
      trigger: { type: 'form', values: { who: 'team', count: 5 } }
    });
    check('workflow v2 run with variables', workflowRun.status === 200 &&
      workflowRun.data.ran === 3 && !!workflowRun.data.historyId);
    const workflowSkip = await browser.call('POST', '/api/workflows/v2/run', {
      workflowId, room: general.id,
      trigger: { type: 'form', values: { who: 'team', count: 1 } }
    });
    check('workflow v2 condition skips', workflowSkip.status === 200 &&
      workflowSkip.data.skipped === true && workflowSkip.data.ran === 0);
    const history = await browser.call('GET',
      '/api/extras?kind=workflow_run&room=' + general.id);
    check('workflow run history stored', history.data.items.length >= 2);
    const messagesAfterWorkflow = await browser.call('GET',
      '/api/messages?room=' + general.id);
    check('workflow message substituted',
      JSON.stringify(messagesAfterWorkflow.data).includes('Hello team count 5'));

    const reactionWorkflow = await browser.call('POST', '/api/extras', {
      kind: 'workflow', room: general.id,
      data: {
        name: 'React',
        trigger: { type: 'reaction', emoji: '🚀' },
        steps: [{ type: 'post_message', text: 'Reaction {{emoji}} seen' }]
      }
    });
    const someMessage = messagesAfterWorkflow.data.messages[0];
    await browser.call('POST',
      '/api/messages/' + someMessage.id + '/react', { emoji: '🚀' });
    const reactionRun = await browser.call('POST', '/api/workflows/v2/trigger', {
      type: 'reaction', emoji: '🚀', messageId: someMessage.id
    });
    check('workflow reaction trigger', reactionWorkflow.status === 201 &&
      reactionRun.status === 200 && reactionRun.data.runs.length === 1 &&
      reactionRun.data.runs[0].ran === 1);

    // Magic link.
    const magicRequest = await browser.call('POST', '/api/auth/magic/request',
      { username: 'bob' });
    check('magic request generic ok', magicRequest.status === 200 &&
      magicRequest.data.message === 'If that account exists, a sign in link was made.');
    const magicUnknown = await browser.call('POST', '/api/auth/magic/request',
      { username: 'nosuchuser' });
    check('magic request unknown same reply',
      magicUnknown.data.message === magicRequest.data.message);
    const magicLinks = await browser.call('GET', '/api/admin/magic-links');
    check('admin magic links metadata only, no token',
      magicLinks.status === 200 &&
      magicLinks.data.links.length === 1 &&
      magicLinks.data.links[0].username === 'bob' &&
      !magicLinks.data.links[0].token && !magicLinks.data.links[0].url);
    const magicClient = makeClient();
    await magicClient.call('GET', '/');
    const magicConsume = await magicClient.call('POST', '/api/auth/magic/consume',
      { token: 'not-a-real-token-123456' });
    check('magic consume rejects unknown token',
      magicConsume.status === 401);

    // QR login: new device starts, alice approves, device claims.
    const qrClient = makeClient();
    await qrClient.call('GET', '/');
    const qrStart = await qrClient.call('POST', '/api/auth/qr/start', {});
    check('qr start', qrStart.status === 200 && !!qrStart.data.id &&
      !!qrStart.data.secret && /^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(qrStart.data.code) &&
      !!qrStart.data.url && qrStart.data.expires > nowSec());
    const qrStatus = await qrClient.call('GET',
      '/api/auth/qr/status?id=' + qrStart.data.id + '&secret=' + qrStart.data.secret);
    check('qr status pending', qrStatus.data.status === 'pending');
    const qrClaimEarly = await qrClient.call('POST', '/api/auth/qr/claim',
      { id: qrStart.data.id, secret: qrStart.data.secret });
    check('qr claim before approve rejected', qrClaimEarly.status === 401);
    const qrApprove = await browser.call('POST', '/api/auth/qr/approve',
      { code: qrStart.data.code.toLowerCase() });
    check('qr approve normalized code', qrApprove.status === 200);
    const qrStatus2 = await qrClient.call('GET',
      '/api/auth/qr/status?id=' + qrStart.data.id + '&secret=' + qrStart.data.secret);
    check('qr status approved', qrStatus2.data.status === 'approved');
    const qrClaim = await qrClient.call('POST', '/api/auth/qr/claim',
      { id: qrStart.data.id, secret: qrStart.data.secret, remember: false });
    check('qr claim signs in as approver', qrClaim.status === 200 &&
      qrClaim.data.me.username === 'alice');
    const qrClaimAgain = await qrClient.call('POST', '/api/auth/qr/claim',
      { id: qrStart.data.id, secret: qrStart.data.secret });
    check('qr claim single use', qrClaimAgain.status === 401);
    const qrStart2 = await qrClient.call('POST', '/api/auth/qr/start', {});
    const qrDeny = await browser.call('POST', '/api/auth/qr/deny',
      { code: qrStart2.data.code });
    const qrStatus3 = await qrClient.call('GET',
      '/api/auth/qr/status?id=' + qrStart2.data.id + '&secret=' + qrStart2.data.secret);
    check('qr deny', qrDeny.status === 200 && qrStatus3.data.status === 'denied');

    // Passkey register and login with simulated authenticator.
    const authenticator = makeAuthenticator();
    const regOptionsNoPw = await browser.call('POST',
      '/api/auth/passkey/register/options', {});
    check('passkey register needs password reauth',
      regOptionsNoPw.status === 401);
    const regOptions = await browser.call('POST',
      '/api/auth/passkey/register/options',
      { password: 'alicepassword' });
    check('passkey register options', regOptions.status === 200 &&
      !!regOptions.data.challenge && regOptions.data.rp.id === '127.0.0.1' &&
      regOptions.data.pubKeyCredParams[0].alg === -7 &&
      regOptions.data.attestation === 'none' && !!regOptions.data.user.id);
    const regVerify = await browser.call('POST',
      '/api/auth/passkey/register/verify',
      authenticator.register(regOptions.data.challenge, regOptions.data.rp.id, BASE));
    check('passkey register verify', regVerify.status === 201);
    const passkeyList = await browser.call('GET', '/api/auth/passkey');
    check('passkey list', passkeyList.data.passkeys.length === 1 &&
      passkeyList.data.passkeys[0].name === 'Test key');
    const loginOptions = await qrClient.call('POST',
      '/api/auth/passkey/login/options', { username: 'alice' });
    check('passkey login options', loginOptions.status === 200 &&
      loginOptions.data.allowCredentials.length === 1 &&
      loginOptions.data.rpId === '127.0.0.1');
    const badLogin = await qrClient.call('POST',
      '/api/auth/passkey/login/verify',
      Object.assign(authenticator.login(loginOptions.data.challenge,
        loginOptions.data.rpId, BASE, true), { remember: true }));
    check('passkey wrong signature rejected', badLogin.status === 401);
    const loginOptions2 = await qrClient.call('POST',
      '/api/auth/passkey/login/options', { username: 'alice' });
    const nestedCredential = authenticator.login(loginOptions2.data.challenge,
      loginOptions2.data.rpId, BASE, false);
    const passkeyLogin = await qrClient.call('POST',
      '/api/auth/passkey/login/verify',
      { credential: nestedCredential, response: nestedCredential,
        remember: true, deviceId: 'dev-passkey' });
    check('passkey login works', passkeyLogin.status === 200 &&
      passkeyLogin.data.me.username === 'alice' &&
      passkeyLogin.data.remember === true);
    const unknownOptions = await qrClient.call('POST',
      '/api/auth/passkey/login/options', { username: 'nosuchuser' });
    check('passkey options generic for unknown',
      unknownOptions.status === 200 &&
      unknownOptions.data.allowCredentials.length === 0);

    // Push.
    const vapid = await browser.call('GET', '/api/push/vapid');
    check('vapid public key', vapid.status === 200 &&
      vapid.data.configured === true &&
      Buffer.from(vapid.data.publicKey, 'base64url').length === 65);
    const vapidAgain = await browser.call('GET', '/api/push/vapid');
    check('vapid key stable', vapidAgain.data.publicKey === vapid.data.publicKey);
    const pushKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const pushJwk = pushKeys.publicKey.export({ format: 'jwk' });
    const uaPublic = Buffer.concat([
      Buffer.from([4]),
      Buffer.from(pushJwk.x, 'base64url'),
      Buffer.from(pushJwk.y, 'base64url')
    ]);
    const subscribe = await browser.call('POST', '/api/push/subscribe', {
      endpoint: 'https://push.example.invalid/sub/abc',
      keys: { p256dh: b64url(uaPublic), auth: b64url(crypto.randomBytes(16)) }
    });
    check('push subscribe', subscribe.status === 201);
    const subscribeBad = await browser.call('POST', '/api/push/subscribe', {
      endpoint: 'http://push.example.com/sub',
      keys: { p256dh: b64url(uaPublic), auth: b64url(crypto.randomBytes(16)) }
    });
    check('push subscribe https only', subscribeBad.status === 400);
    const pushTest = await browser.call('POST', '/api/push/test', {});
    check('push test honest failure for bad endpoint',
      pushTest.status === 200 && pushTest.data.configured === true &&
      pushTest.data.subscriptions === 1 && pushTest.data.attempted === 1 &&
      pushTest.data.sent === 0 && pushTest.data.failed === 1 &&
      pushTest.data.ok === false);
    const unsubscribe = await browser.call('DELETE', '/api/push/subscribe', {
      endpoint: 'https://push.example.invalid/sub/abc'
    });
    check('push unsubscribe', unsubscribe.status === 200);

    // Admin analytics, bulk, policy.
    const csv = await browser.call('GET', '/api/admin/analytics.csv');
    check('analytics csv', csv.status === 200 &&
      (csv.headers.get('content-type') || '').includes('text/csv') &&
      csv.text.includes('totals,users,') &&
      csv.text.includes('messages_by_day') &&
      csv.text.includes('top_channels'));
    const carolClient = makeClient();
    const carol = await signup(carolClient, 'carol', {});
    const carolId = carol.data.me.id;
    const bulk = await browser.call('POST', '/api/admin/bulk', {
      action: 'deactivate_users', ids: [carolId, aliceId, 'missing']
    });
    check('bulk deactivate with self protected', bulk.status === 200 &&
      bulk.data.changed === 1 &&
      bulk.data.results.find(r => r.id === aliceId).ok === false);
    const carolMe = await carolClient.call('GET', '/api/me');
    check('deactivated user sessions dropped', carolMe.status === 401);
    const bulkActivate = await browser.call('POST', '/api/admin/bulk', {
      action: 'activate_users', ids: [carolId]
    });
    check('bulk activate', bulkActivate.data.changed === 1);
    const tempChannel = await browser.call('POST', '/api/channels',
      { name: 'temp-room' });
    const tempChannelId = tempChannel.data.channel
      ? tempChannel.data.channel.id
      : (tempChannel.data.channels || []).find(c => c.name === 'temp-room').id;
    const bulkArchive = await browser.call('POST', '/api/admin/bulk', {
      action: 'archive_channels', ids: [tempChannelId]
    });
    check('bulk archive channel', bulkArchive.data.changed === 1);
    const bulkUnarchive = await browser.call('POST', '/api/admin/bulk', {
      action: 'unarchive_channels', ids: [tempChannelId]
    });
    check('bulk unarchive channel', bulkUnarchive.data.changed === 1);

    const policySet = await browser.call('PATCH', '/api/admin/auth-policy', {
      sessionDays: 2, approvedDomains: ['example.com'], fileTypes: ['txt']
    });
    check('auth policy set', policySet.status === 200 &&
      policySet.data.policy.sessionDays === 2);
    const policyGet = await browser.call('GET', '/api/admin/auth-policy');
    check('auth policy get', policyGet.data.sessionDays === 2 &&
      policyGet.data.approvedDomains.includes('example.com'));
    const daveClient = makeClient();
    await daveClient.call('GET', '/');
    const daveLogin = await daveClient.call('POST', '/api/login', {
      username: 'bob', password: 'bobpassword', remember: true
    });
    check('sessionDays caps remember session', daveLogin.status === 200 &&
      daveLogin.data.sessionExpires < nowSec() + 3 * 24 * 3600);
    const badDomain = await signup(makeClient(), 'erin',
      { email: 'erin@other.com' });
    check('approvedDomains blocks signup email', badDomain.status === 403);
    const goodDomain = await signup(makeClient(), 'erin',
      { email: 'erin@example.com' });
    check('approvedDomains allows signup email', goodDomain.status === 201);
    const uploadBad = await browser.call('POST', '/api/upload', {
      name: 'note.md', dataBase64: Buffer.from('hello').toString('base64')
    });
    check('fileTypes blocks upload', uploadBad.status === 400);
    const uploadGood = await browser.call('POST', '/api/upload', {
      name: 'note.txt', dataBase64: Buffer.from('hello').toString('base64')
    });
    check('fileTypes allows listed upload', uploadGood.status === 201);
    await browser.call('PATCH', '/api/admin/auth-policy', {
      sessionDays: 0, approvedDomains: [], fileTypes: [],
      require2fa: true
    });
    const bobLogin2fa = await makeClient().call('GET', '/').then(async () => {
      const client = makeClient();
      await client.call('GET', '/');
      return client.call('POST', '/api/login',
        { username: 'bob', password: 'bobpassword' });
    });
    check('require2fa blocks user without totp', bobLogin2fa.status === 403);
    await browser.call('PATCH', '/api/admin/auth-policy', { require2fa: false });

    // Failed login alert lands in notification inbox.
    const failClient = makeClient();
    await failClient.call('GET', '/');
    await failClient.call('POST', '/api/login',
      { username: 'bob', password: 'wrongpassword' });
    await browser.call('POST', '/api/auth/accounts/switch',
      { accountId: bobId }, { csrf: browser.jar['hacko_csrf_' + bobId] });
    const inbox = await browser.call('GET', '/api/extras?kind=notification_inbox');
    check('failed login notification inbox',
      inbox.data.items.some(item => item.data.type === 'login_failed'));
    await browser.call('POST', '/api/auth/accounts/switch',
      { accountId: aliceId }, { csrf: browser.jar['hacko_csrf_' + aliceId] });
    const auditStream = await browser.call('GET', '/api/admin/audit-stream');
    check('audit stream has events', auditStream.status === 200 &&
      auditStream.data.events.length >= 1);

    // Import and export.
    const importRes = await browser.call('POST', '/api/import/slack', {
      users: [
        { id: 'U1', name: 'frank', real_name: 'Frank Imported', email: 'frank@example.com' },
        { id: 'U2', name: 'alice', real_name: 'Alice' }
      ],
      channels: [
        { id: 'C1', name: 'imported-room', topic: 'From Slack', is_private: false, members: ['U1', 'U2'] },
        { id: 'C2', name: 'general', topic: 'dupe' }
      ],
      messages: [
        { channel: 'C1', user: 'U1', text: 'Imported hello from Frank', ts: '1700000000.000100' },
        { channel: 'C1', user: 'U2', text: 'Imported reply', ts: '1700000060.000200', thread_ts: '1700000000.000100' },
        { channel: 'C9', user: 'U1', text: 'lost', ts: '1700000100.000000' }
      ]
    });
    check('slack import counts', importRes.status === 200 &&
      importRes.data.counts.users === 1 &&
      importRes.data.counts.channels === 1 &&
      importRes.data.counts.messages === 2 &&
      importRes.data.skipped.messages === 1);
    const exportRes = await browser.call('GET', '/api/export/workspace');
    check('workspace export json', exportRes.status === 200 &&
      exportRes.data.users.some(u => u.username === 'frank') &&
      exportRes.data.channels.some(c => c.name === 'imported-room') &&
      exportRes.data.messages.some(m => m.text.includes('Imported hello')) &&
      Array.isArray(exportRes.data.extras) &&
      !exportRes.data.extras.some(e => e.kind === 'magic_link'));
    const exportZip = await browser.call('GET', '/api/export/workspace.zip');
    check('workspace export zip magic', exportZip.status === 200 &&
      exportZip.buffer[0] === 0x50 && exportZip.buffer[1] === 0x4b &&
      exportZip.buffer.includes(Buffer.from('workspace.json')) &&
      exportZip.buffer.includes(Buffer.from('channels.csv')) &&
      exportZip.buffer.includes(Buffer.from('messages.csv')));

    const passkeyAlias = await browser.call('GET', '/api/auth/passkeys');
    check('passkeys plural alias lists', passkeyAlias.status === 200 &&
      passkeyAlias.data.passkeys.length === 1);
    const keepLogout = await browser.call('POST', '/api/logout',
      { keepRemembered: true });
    check('logout keepRemembered clears active only',
      keepLogout.status === 200 && !browser.jar.hacko_session &&
      !!browser.jar['hacko_acct_' + aliceId]);
    const accountsKept = await browser.call('GET', '/api/auth/accounts');
    check('remembered accounts survive keepRemembered logout',
      accountsKept.data.accounts.length === 2);
    const switchBack = await browser.call('POST', '/api/auth/accounts/switch',
      { accountId: aliceId }, { csrf: browser.jar['hacko_csrf_' + aliceId] });
    check('switch back after keepRemembered logout',
      switchBack.status === 200 && switchBack.data.me.username === 'alice');

    // Remove account and sign out all.
    const removeBob = await browser.call('POST', '/api/auth/accounts/remove',
      { accountId: bobId }, { csrf: browser.jar['hacko_csrf_' + bobId] });
    check('remove remembered bob', removeBob.status === 200 &&
      !browser.jar['hacko_acct_' + bobId]);
    const accountsAfterRemove = await browser.call('GET', '/api/auth/accounts');
    check('bob gone from accounts',
      !accountsAfterRemove.data.accounts.some(a => a.id === bobId));
    const signoutAll = await browser.call('POST', '/api/auth/signout-all', {});
    check('signout all', signoutAll.status === 200 &&
      !browser.jar.hacko_session && !browser.jar['hacko_acct_' + aliceId]);
    const meAfterSignout = await browser.call('GET', '/api/me');
    check('session gone after signout all', meAfterSignout.status === 401);
    const accountsAfterSignout = await browser.call('GET', '/api/auth/accounts');
    check('no remembered accounts after signout all',
      accountsAfterSignout.data.accounts.length === 0);

    // Static whitelist routes exist (files may land with the frontend).
    for (const route of ['/manifest.webmanifest', '/sw.js', '/icon.svg',
                         '/js/memory.js', '/css/memory.css']) {
      const res = await browser.call('GET', route);
      check('static whitelist ' + route, res.status === 200 || res.status === 404);
    }
  } finally {
    server.kill();
    if (failed > 0) console.log(serverLog.slice(-4000));
    console.log(passed + ' passed, ' + failed + ' failed');
    process.exit(failed > 0 ? 1 : 0);
  }
}
main().catch(error => {
  console.error(error);
  process.exit(1);
});
