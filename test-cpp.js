const { spawn, execFileSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const PORT = 3458;
const BASE = 'http://127.0.0.1:' + PORT;
const dataFile = path.join(os.tmpdir(), 'hacko-cpp-test-' + Date.now() + '.db');
const ENC_KEY = Array.from({length: 32}, (_, i) => i.toString(16).padStart(2, '0')).join('');
const uploadDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-cpp-uploads-'));

let passed = 0;
let failed = 0;
function check(name, condition) {
  if (condition) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}

// Tiny cookie jar client, like the browser.
function makeClient(base) {
  const clientBase = base || BASE;
  const jar = {};
  async function call(method, route, body, options) {
    const opts = options || {};
    const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
    const cookie = Object.entries(jar).map(([k, v]) => k + '=' + v).join('; ');
    if (cookie) headers.Cookie = cookie;
    if (method !== 'GET' && !opts.noCsrf && jar.hacko_csrf) {
      headers['X-CSRF-Token'] = opts.badCsrf ? '0'.repeat(64) : jar.hacko_csrf;
    }
    const res = await fetch(clientBase + route, {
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
    let data = {};
    const text = await res.text();
    try { data = JSON.parse(text); } catch (e) {}
    return { status: res.status, data, text, headers: res.headers, setCookies };
  }
  return { jar, call };
}

function rawRequest(method, rawPath, headers, body) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port: PORT, method, path: rawPath, headers: headers || {} },
      res => {
        let data = '';
        res.on('data', chunk => { data += chunk; });
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: data }));
      });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function waitForServer(base) {
  return new Promise((resolve, reject) => {
    let tries = 0;
    const attempt = async () => {
      try {
        await fetch((base || BASE) + '/');
        resolve();
      } catch (e) {
        if (++tries > 80) reject(new Error('server did not start'));
        else setTimeout(attempt, 100);
      }
    };
    attempt();
  });
}

// Opens an SSE stream and resolves with the buffer once needle appears.
function sseWait(client, needle, timeoutMs) {
  let cancel = null;
  const promise = new Promise(async (resolve) => {
    try {
      const res = await fetch(BASE + '/api/events', {
        headers: { Cookie: 'hacko_session=' + client.jar.hacko_session }
      });
      const reader = res.body.getReader();
      cancel = () => reader.cancel().catch(() => {});
      const decoder = new TextDecoder();
      let buffer = '';
      const timeout = setTimeout(() => { cancel(); resolve(null); }, timeoutMs || 6000);
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        if (buffer.includes(needle)) {
          clearTimeout(timeout);
          resolve(buffer);
          break;
        }
      }
    } catch (e) { resolve(null); }
  });
  return { promise, cancel: () => { if (cancel) cancel(); } };
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
function totpCode(secret) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0;
  const bytes = [];
  for (const c of secret.replace(/=+$/, '')) {
    value = (value << 5) | alphabet.indexOf(c);
    bits += 5;
    if (bits >= 8) { bits -= 8; bytes.push((value >> bits) & 0xff); }
  }
  const counter = Math.floor(Date.now() / 30000);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const hash = crypto.createHmac('sha1', Buffer.from(bytes)).update(msg).digest();
  const offset = hash[19] & 0x0f;
  const binary = ((hash[offset] & 0x7f) << 24) | (hash[offset + 1] << 16) |
    (hash[offset + 2] << 8) | hash[offset + 3];
  return String(binary % 1000000).padStart(6, '0');
}
async function signupUser(username, password, extra) {
  const client = makeClient();
  await client.call('GET', '/');
  const res = await client.call('POST', '/api/signup',
    Object.assign({ username, password, displayName: username }, extra || {}));
  return { client, res };
}

async function main() {
  try {
    execFileSync('make', [], { cwd: __dirname, stdio: 'inherit' });
  } catch (e) {
    execFileSync('g++', ['-O2', '-std=c++17', '-pthread', '-Wall', '-Wextra',
      '-o', 'hacko-server', 'hacko-server.cpp', '-l:libsqlite3.so.0', '-lcrypto'],
      { cwd: __dirname, stdio: 'inherit' });
  }
  const server = spawn('./hacko-server', [], {
    cwd: __dirname,
    env: Object.assign({}, process.env, { PORT: String(PORT), DATA_FILE: dataFile, HOST: '127.0.0.1', UPLOAD_DIR: uploadDir, HACKO_ENCRYPTION_KEY: ENC_KEY }),
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let serverLog = '';
  server.stderr.on('data', d => { serverLog += d; });
  try {
    await waitForServer();

    const alice = makeClient();
    const home = await alice.call('GET', '/');
    check('serves Hacko index', home.status === 200 && home.text.includes('Hacko'));
    check('Hacko branding and search shortcut in index',
      home.text.includes('Ctrl K') &&
      home.text.includes('logo-mark') && home.text.includes('Channels, DMs and threads'));
    let allJs = '';
    for (const name of ['api', 'state', 'render', 'messages', 'composer', 'modals', 'search', 'app', 'panels', 'settings', 'call']) {
      const js = await alice.call('GET', '/js/' + name + '.js');
      check('static /js/' + name + '.js served as javascript',
        js.status === 200 && (js.headers.get('content-type') || '').includes('javascript'));
      allJs += js.text;
    }
    check('frontend has search overlay and theme toggle',
      allJs.includes('openSearch') &&
      allJs.includes('hacko-theme') && allJs.includes('renderText'));
    let allCss = '';
    for (const name of ['base', 'layout', 'messages', 'modals', 'panels']) {
      const css = await alice.call('GET', '/css/' + name + '.css');
      check('static /css/' + name + '.css served as css',
        css.status === 200 && (css.headers.get('content-type') || '').includes('text/css'));
      allCss += css.text;
    }
    check('frontend has dark theme styles', allCss.includes('[data-theme="dark"]'));
    const oldJs = await alice.call('GET', '/app.js');
    const oldCss = await alice.call('GET', '/style.css');
    check('old /app.js and /style.css not served', oldJs.status === 404 && oldCss.status === 404);
    const srcPeek = await alice.call('GET', '/src/store.hpp');
    check('src headers not served', srcPeek.status === 404);
    check('csrf cookie set on page load', /^[a-f0-9]{64}$/.test(alice.jar.hacko_csrf || ''));
    const csp = home.headers.get('content-security-policy') || '';
    check('strict CSP header', csp.includes("default-src 'self'") && csp.includes("frame-ancestors 'none'"));
    check('nosniff header', home.headers.get('x-content-type-options') === 'nosniff');
    check('frame deny header', home.headers.get('x-frame-options') === 'DENY');
    check('referrer policy header', home.headers.get('referrer-policy') === 'no-referrer');
    check('permissions policy header', (home.headers.get('permissions-policy') || '').includes('camera=(self)') && (home.headers.get('permissions-policy') || '').includes('microphone=(self)'));

    const noCsrf = makeClient();
    await noCsrf.call('GET', '/');
    const csrfBlocked = await noCsrf.call('POST', '/api/signup',
      { username: 'mallory', password: 'mallorypass' }, { noCsrf: true });
    check('signup without CSRF token rejected', csrfBlocked.status === 403);

    const shortPw = await alice.call('POST', '/api/signup',
      { username: 'alice', password: 'short', displayName: 'Alice' });
    check('short password rejected', shortPw.status === 400);

    const signup = await alice.call('POST', '/api/signup',
      { username: 'alice', password: 'alicepassword', displayName: 'Alice' });
    check('alice signs up', signup.status === 201);
    check('seed channels exist', signup.data.channels.some(c => c.name === 'general'));
    const sessionCookie = signup.setCookies.find(c => c.startsWith('hacko_session='));
    check('session cookie HttpOnly SameSite', !!sessionCookie &&
      sessionCookie.includes('HttpOnly') && sessionCookie.includes('SameSite=Lax'));
    check('api cache no-store', (signup.headers.get('cache-control') || '').includes('no-store'));
    const aliceToken = alice.jar.hacko_session;

    const bob = makeClient();
    await bob.call('GET', '/');
    const bobSignup = await bob.call('POST', '/api/signup',
      { username: 'bob', password: 'bobpassword', displayName: 'Bob' });
    check('bob signs up', bobSignup.status === 201);

    const anon = makeClient();
    await anon.call('GET', '/');
    const wrong = await anon.call('POST', '/api/login',
      { username: 'alice', password: 'wrongpassword' });
    check('wrong password rejected generic', wrong.status === 401 &&
      wrong.data.error === 'Wrong username or password.');
    const unknown = await anon.call('POST', '/api/login',
      { username: 'nosuchuser', password: 'wrongpassword' });
    check('unknown user same generic error', unknown.status === 401 &&
      unknown.data.error === wrong.data.error);

    const relogin = makeClient();
    await relogin.call('GET', '/');
    const login = await relogin.call('POST', '/api/login',
      { username: 'alice', password: 'alicepassword' });
    check('alice logs in', login.status === 200 && login.data.me.username === 'alice');

    const csrfPost = await alice.call('POST', '/api/channels',
      { name: 'blocked-room' }, { noCsrf: true });
    check('authenticated POST without CSRF rejected', csrfPost.status === 403);
    const badCsrfPost = await alice.call('POST', '/api/channels',
      { name: 'blocked-room' }, { badCsrf: true });
    check('authenticated POST with wrong CSRF rejected', badCsrfPost.status === 403);

    let cancelSse = null;
    const ssePromise = new Promise(async (resolve) => {
      const res = await fetch(BASE + '/api/events', {
        headers: { Cookie: 'hacko_session=' + bob.jar.hacko_session }
      });
      check('SSE security headers', (res.headers.get('x-content-type-options') || '') === 'nosniff');
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      const timeout = setTimeout(() => resolve(null), 5000);
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        if (buffer.includes('event: message') && buffer.includes('hello from alice')) {
          clearTimeout(timeout);
          cancelSse = () => reader.cancel();
          resolve(buffer);
          break;
        }
      }
    });
    await new Promise(r => setTimeout(r, 300));

    const created = await alice.call('POST', '/api/channels',
      { name: 'test-channel', topic: 'testing' });
    check('alice creates channel', created.status === 201);
    const room = created.data.channel.id;

    const posted = await alice.call('POST', '/api/messages',
      { room, text: 'hello from alice <script>alert(1)</script>' });
    check('alice posts message', posted.status === 201);
    const msgId = posted.data.message.id;
    check('message text round trips as data',
      posted.data.message.text.includes('<script>'));

    const sseData = await ssePromise;
    check('bob receives message over SSE', !!sseData);

    const history = await bob.call('GET', '/api/messages?room=' + encodeURIComponent(room));
    check('bob reads history', history.data.messages.some(m => m.id === msgId));
    const bobJoin = await bob.call('POST', '/api/channels/' + room + '/join', {});
    check('bob joins public channel', bobJoin.status === 200 && bobJoin.data.channel.joined === true);

    const bobState = await bob.call('GET', '/api/me');
    const chanState = bobState.data.channels.find(c => c.id === room);
    check('unread badge counts for bob', chanState && chanState.unread >= 1);
    check('presence shows bob online',
      bobState.data.users.find(u => u.username === 'bob').online === true);
    if (cancelSse) cancelSse();

    const reacted = await bob.call('POST', '/api/messages/' + msgId + '/react', { emoji: '👍' });
    check('bob reacts', reacted.status === 200 &&
      (reacted.data.message.reactions['👍'] || []).length === 1);
    const badReact = await bob.call('POST', '/api/messages/' + msgId + '/react',
      { emoji: '<b>x</b>' });
    check('non emoji reaction rejected', badReact.status === 400);

    const reply = await bob.call('POST', '/api/messages',
      { room, text: 'thread reply here', parentId: msgId });
    check('bob replies in thread', reply.status === 201 && reply.data.message.parentId === msgId);
    const thread = await alice.call('GET',
      '/api/messages?room=' + encodeURIComponent(room) + '&parentId=' + msgId);
    check('thread loads parent and reply', thread.data.messages.length === 2);

    const edited = await alice.call('PATCH', '/api/messages/' + msgId,
      { text: 'hello from alice, edited' });
    check('alice edits own message', edited.status === 200 && edited.data.message.edited);
    const editOthers = await bob.call('PATCH', '/api/messages/' + msgId, { text: 'hijack' });
    check('bob cannot edit alice message', editOthers.status === 403);
    const deleteOthers = await bob.call('DELETE', '/api/messages/' + msgId);
    check('bob cannot delete alice message', deleteOthers.status === 403);

    const search = await alice.call('GET', '/api/search?q=' + encodeURIComponent('thread reply'));
    check('search finds message', search.data.results.some(r => r.text === 'thread reply here'));

    const aliceId = signup.data.me.id;
    const bobId = bobSignup.data.me.id;
    const petField = await alice.call('POST', '/api/extras', {
      kind: 'custom_profile_field',
      data: { label: 'Cat or dog', hint: 'Your favorite pet' }
    });
    const bobProfileFields = await bob.call('POST', '/api/extras', {
      kind: 'profile_public', targetId: bobId,
      data: { title: 'Engineer', ['field_' + petField.data.item.id]: 'Cat' }
    });
    const visibleBobFields = await alice.call('GET',
      '/api/extras?kind=profile_public&targetId=' + encodeURIComponent(bobId));
    const unauthorizedProfileEdit = await alice.call('PATCH',
      '/api/extras/' + bobProfileFields.data.item.id,
      { data: { title: 'Changed by admin' } });
    const profileTransfer = await bob.call('PATCH',
      '/api/extras/' + bobProfileFields.data.item.id, { targetId: aliceId });
    const profileSpoof = await bob.call('POST', '/api/extras', {
      kind: 'profile_public', targetId: aliceId, data: { title: 'Nope' }
    });
    const privateProfile = await bob.call('POST', '/api/extras', {
      kind: 'profile_extra', data: { title: 'Private legacy title' }
    });
    const alicePrivateFields = await alice.call('GET',
      '/api/extras?kind=profile_extra');
    check('public profile fields are readable and owner-scoped',
      petField.status === 201 && bobProfileFields.status === 201 &&
      visibleBobFields.data.items.some(item =>
        item.data.title === 'Engineer' &&
        item.data['field_' + petField.data.item.id] === 'Cat'));
    check('only profile owners can change their public fields',
      unauthorizedProfileEdit.status === 403 && profileTransfer.status === 403 &&
      profileSpoof.status === 403);
    check('legacy profile extras remain private',
      privateProfile.status === 201 &&
      !alicePrivateFields.data.items.some(item => item.ownerId === bobId));
    const dmRoom = 'dm.' + [aliceId, bobId].sort().join('.');
    const dm = await alice.call('POST', '/api/messages',
      { room: dmRoom, text: 'private dm secret' });
    check('alice DMs bob', dm.status === 201);
    const dmHistory = await bob.call('GET', '/api/messages?room=' + encodeURIComponent(dmRoom));
    check('bob reads DM', dmHistory.data.messages.some(m => m.text === 'private dm secret'));

    const profile = await alice.call('PATCH', '/api/profile',
      { displayName: 'Alice A', status: 'Building Hacko' });
    check('profile update works', profile.status === 200 &&
      profile.data.me.displayName === 'Alice A' && profile.data.me.status === 'Building Hacko');
    const bobSeesProfile = await bob.call('GET', '/api/me');
    check('other users see profile status',
      bobSeesProfile.data.users.find(u => u.username === 'alice').status === 'Building Hacko');
    const mentionPost = await bob.call('POST', '/api/messages',
      { room, text: 'hey @alice look at this' });
    check('mention message posts', mentionPost.status === 201);
    const aliceState = await alice.call('GET', '/api/me');
    const mentionChan = aliceState.data.channels.find(c => c.id === room);
    check('mention badge counts for alice', mentionChan && mentionChan.mentions >= 1);

    const carol = makeClient();
    await carol.call('GET', '/');
    await carol.call('POST', '/api/signup',
      { username: 'carol', password: 'carolpassword', displayName: 'Carol' });
    const dmPeek = await carol.call('GET', '/api/messages?room=' + encodeURIComponent(dmRoom));
    check('third user cannot read DM', dmPeek.status === 403);
    const dmSearch = await carol.call('GET', '/api/search?q=' + encodeURIComponent('private dm'));
    check('third user search hides DM', dmSearch.data.results.length === 0);

    const typing = await alice.call('POST', '/api/typing', { room });
    check('typing endpoint works', typing.status === 200);
    const read = await bob.call('POST', '/api/read', { room });
    check('mark read works', read.status === 200);
    const deleted = await alice.call('DELETE', '/api/messages/' + msgId);
    check('alice deletes own message', deleted.status === 200 && deleted.data.message.deleted);

    // --- New backend features ---
    const aliceMe = await alice.call('GET', '/api/me');
    check('first user is admin', aliceMe.data.me.admin === true);
    const bobMe0 = await bob.call('GET', '/api/me');
    check('second user is not admin', bobMe0.data.me.admin === false);
    check('me has saved, reminders, scheduled lists',
      Array.isArray(aliceMe.data.saved) && Array.isArray(aliceMe.data.reminders) &&
      Array.isArray(aliceMe.data.scheduled));
    const generalState = aliceMe.data.channels.find(c => c.name === 'general');
    check('seeded channel joined with member count',
      generalState.joined === true && generalState.private === false &&
      generalState.memberCount >= 3 && generalState.pinnedCount === 0);

    // Public channel: preview before joining, must join to post.
    const openCreated = await alice.call('POST', '/api/channels',
      { name: 'open-room', topic: 'open' });
    const openRoom = openCreated.data.channel.id;
    check('new public channel creator joined, others not',
      openCreated.data.channel.joined === true);
    const carolMe = await carol.call('GET', '/api/me');
    const openForCarol = carolMe.data.channels.find(c => c.id === openRoom);
    check('public channel visible to non-member as not joined',
      !!openForCarol && openForCarol.joined === false);
    const carolPreview = await carol.call('GET',
      '/api/messages?room=' + encodeURIComponent(openRoom));
    check('non-member can preview public channel', carolPreview.status === 200);
    const carolPostBlocked = await carol.call('POST', '/api/messages',
      { room: openRoom, text: 'should not post' });
    check('non-member cannot post to public channel', carolPostBlocked.status === 403);
    await carol.call('POST', '/api/channels/' + openRoom + '/join', {});
    const carolPost = await carol.call('POST', '/api/messages',
      { room: openRoom, text: 'carol joined and posted' });
    check('joined member can post', carolPost.status === 201);
    await carol.call('POST', '/api/channels/' + openRoom + '/leave', {});
    const carolPostAfterLeave = await carol.call('POST', '/api/messages',
      { room: openRoom, text: 'after leave' });
    check('leaving blocks posting again', carolPostAfterLeave.status === 403);
    const openMembers = await alice.call('GET', '/api/channels/' + openRoom + '/members');
    check('members list works', openMembers.status === 200 &&
      openMembers.data.members.some(m => m.username === 'alice') &&
      !openMembers.data.members.some(m => m.username === 'carol'));

    // Private channel privacy.
    const privCreated = await alice.call('POST', '/api/channels',
      { name: 'secret-room', topic: 'quiet', private: true, memberIds: [bobId] });
    check('private channel created', privCreated.status === 201 &&
      privCreated.data.channel.private === true &&
      privCreated.data.channel.memberCount === 2);
    const privRoom = privCreated.data.channel.id;
    const privMsg = await alice.call('POST', '/api/messages',
      { room: privRoom, text: 'top secret plans' });
    check('member posts in private channel', privMsg.status === 201);
    const carolMe2 = await carol.call('GET', '/api/me');
    check('private channel hidden from non-member list',
      !carolMe2.data.channels.some(c => c.id === privRoom));
    const carolPrivRead = await carol.call('GET',
      '/api/messages?room=' + encodeURIComponent(privRoom));
    check('non-member cannot read private channel', carolPrivRead.status === 403);
    const carolPrivPost = await carol.call('POST', '/api/messages',
      { room: privRoom, text: 'sneak' });
    check('non-member cannot post to private channel', carolPrivPost.status === 403);
    const carolPrivSearch = await carol.call('GET',
      '/api/search?q=' + encodeURIComponent('top secret'));
    check('search hides private channel', carolPrivSearch.data.results.length === 0);
    const carolPrivMembers = await carol.call('GET',
      '/api/channels/' + privRoom + '/members');
    check('non-member cannot list private members', carolPrivMembers.status === 403);
    const carolPrivJoin = await carol.call('POST',
      '/api/channels/' + privRoom + '/join', {});
    check('non-member cannot join private channel', carolPrivJoin.status === 403);
    const bobPrivRead = await bob.call('GET',
      '/api/messages?room=' + encodeURIComponent(privRoom));
    check('invited member reads private channel',
      bobPrivRead.data.messages.some(m => m.text === 'top secret plans'));
    const badInvite = await alice.call('POST', '/api/channels/' + privRoom + '/invite',
      { userId: 'u_nope' });
    check('invite of unknown user rejected', badInvite.status === 400);
    const invited = await bob.call('POST', '/api/channels/' + privRoom + '/invite',
      { userId: (await carol.call('GET', '/api/me')).data.me.id });
    check('member can invite to private channel', invited.status === 200);
    const carolPrivRead2 = await carol.call('GET',
      '/api/messages?room=' + encodeURIComponent(privRoom));
    check('invited user can now read private channel', carolPrivRead2.status === 200);
    await carol.call('POST', '/api/channels/' + privRoom + '/leave', {});
    const carolPrivRead3 = await carol.call('GET',
      '/api/messages?room=' + encodeURIComponent(privRoom));
    check('leaving private channel removes access', carolPrivRead3.status === 403);

    // Archive blocks posting.
    const archCreated = await alice.call('POST', '/api/channels', { name: 'old-room' });
    const archRoom = archCreated.data.channel.id;
    await bob.call('POST', '/api/channels/' + archRoom + '/join', {});
    const bobPatch = await bob.call('PATCH', '/api/channels/' + archRoom,
      { topic: 'hijack' });
    check('non-creator cannot edit channel', bobPatch.status === 403);
    const archived = await alice.call('PATCH', '/api/channels/' + archRoom,
      { archived: true });
    check('creator archives channel', archived.status === 200 &&
      archived.data.channel.archived === true);
    const archPost = await bob.call('POST', '/api/messages',
      { room: archRoom, text: 'anyone there' });
    check('archived channel blocks posting', archPost.status === 403);
    await alice.call('PATCH', '/api/channels/' + archRoom, { archived: false });
    const unarchPost = await bob.call('POST', '/api/messages',
      { room: archRoom, text: 'back again' });
    check('unarchived channel accepts posts', unarchPost.status === 201);

    // Uploads and files.
    const pngB64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=';
    const upload = await alice.call('POST', '/api/upload',
      { name: 'pic.png', type: 'image/png', dataBase64: pngB64 });
    check('image upload works', upload.status === 201 &&
      upload.data.file.image === true && upload.data.file.url.startsWith('/api/files/'));
    const fileId = upload.data.file.id;
    const attachMsg = await alice.call('POST', '/api/messages',
      { room: privRoom, text: 'see pic', attachments: [fileId] });
    check('message with attachment posts', attachMsg.status === 201 &&
      attachMsg.data.message.attachments.length === 1 &&
      attachMsg.data.message.attachments[0].name === 'pic.png');
    const bobFile = await fetch(BASE + '/api/files/' + fileId, {
      headers: { Cookie: 'hacko_session=' + bob.jar.hacko_session }
    });
    const bobFileBytes = Buffer.from(await bobFile.arrayBuffer());
    check('member downloads private file', bobFile.status === 200 &&
      bobFileBytes.length > 10 && bobFileBytes[0] === 0x89);
    check('file response headers safe',
      (bobFile.headers.get('content-security-policy') || '').includes("default-src 'none'") &&
      bobFile.headers.get('x-content-type-options') === 'nosniff' &&
      (bobFile.headers.get('content-disposition') || '').startsWith('inline') &&
      (bobFile.headers.get('cache-control') || '').includes('private'));
    const carolFile = await carol.call('GET', '/api/files/' + fileId);
    check('non-member cannot download private file', carolFile.status === 404);
    const anonFile = await fetch(BASE + '/api/files/' + fileId);
    check('anonymous cannot download file', anonFile.status === 401);
    const exeUpload = await alice.call('POST', '/api/upload',
      { name: 'evil.exe', type: 'application/octet-stream', dataBase64: pngB64 });
    check('executable upload rejected', exeUpload.status === 400);
    const doubleUpload = await alice.call('POST', '/api/upload',
      { name: 'evil.exe.png', type: 'image/png', dataBase64: pngB64 });
    check('double extension rejected', doubleUpload.status === 400);
    const fakePng = await alice.call('POST', '/api/upload', {
      name: 'fake.png', type: 'image/png',
      dataBase64: Buffer.from('not a png at all').toString('base64')
    });
    check('fake image contents rejected', fakePng.status === 400);
    const bigUpload = await alice.call('POST', '/api/upload', {
      name: 'big.txt', type: 'text/plain',
      dataBase64: Buffer.alloc(5 * 1024 * 1024 + 100, 97).toString('base64')
    });
    check('oversize upload rejected', bigUpload.status === 413);
    const storedUploads = fs.readdirSync(uploadDir);
    check('upload stored with random name 0600', storedUploads.length === 1 &&
      !storedUploads[0].includes('pic') &&
      (fs.statSync(path.join(uploadDir, storedUploads[0])).mode & 0o777) === 0o600);
    const badAttach = await bob.call('POST', '/api/messages',
      { room, text: 'steal file', attachments: ['f_nope'] });
    check('unknown attachment rejected', badAttach.status === 400);

    // Pins and saved.
    const pinMsg = await alice.call('POST', '/api/messages',
      { room, text: 'pin this please' });
    const pinId = pinMsg.data.message.id;
    const pinned = await bob.call('POST', '/api/messages/' + pinId + '/pin',
      { pinned: true });
    check('member pins message', pinned.status === 200 &&
      pinned.data.message.pinned === true);
    const pins = await alice.call('GET', '/api/pins?room=' + encodeURIComponent(room));
    check('pins list shows pinned message',
      pins.data.messages.some(m => m.id === pinId));
    const carolPins = await carol.call('GET',
      '/api/pins?room=' + encodeURIComponent(privRoom));
    check('pins list respects private access', carolPins.status === 403);
    await bob.call('POST', '/api/messages/' + pinId + '/pin', { pinned: false });
    const pinsAfter = await alice.call('GET', '/api/pins?room=' + encodeURIComponent(room));
    check('unpin removes from pins list',
      !pinsAfter.data.messages.some(m => m.id === pinId));
    const savedRes = await bob.call('POST', '/api/messages/' + pinId + '/save',
      { saved: true });
    check('save message works', savedRes.status === 200 &&
      savedRes.data.saved.includes(pinId));
    const savedList = await bob.call('GET', '/api/saved');
    check('saved list shows message',
      savedList.data.messages.some(m => m.id === pinId));
    const bobMeSaved = await bob.call('GET', '/api/me');
    check('me saved ids include message', bobMeSaved.data.saved.includes(pinId));
    await bob.call('POST', '/api/messages/' + pinId + '/save', { saved: false });
    const savedAfter = await bob.call('GET', '/api/saved');
    check('unsave removes message',
      !savedAfter.data.messages.some(m => m.id === pinId));

    // Polls.
    const poll = await alice.call('POST', '/api/polls',
      { room, question: 'Best colour?', options: ['Black', 'White', 'Grey'] });
    check('poll created', poll.status === 201 && poll.data.message.type === 'poll' &&
      poll.data.message.poll.options.length === 3);
    const pollId = poll.data.message.id;
    const vote1 = await bob.call('POST', '/api/polls/' + pollId + '/vote', { option: 0 });
    check('vote counted', vote1.status === 200 &&
      vote1.data.message.poll.options[0].count === 1);
    const vote2 = await bob.call('POST', '/api/polls/' + pollId + '/vote', { option: 2 });
    check('changing vote moves it', vote2.data.message.poll.options[0].count === 0 &&
      vote2.data.message.poll.options[2].count === 1);
    const badVote = await bob.call('POST', '/api/polls/' + pollId + '/vote', { option: 9 });
    check('bad vote option rejected', badVote.status === 400);
    const carolVote = await carol.call('POST', '/api/polls/' + pollId + '/vote',
      { option: 1 });
    check('non-member cannot vote', carolVote.status === 403);
    const badPoll = await alice.call('POST', '/api/polls',
      { room, question: 'One?', options: ['Only'] });
    check('poll needs at least two options', badPoll.status === 400);

    // Forward.
    const forwarded = await bob.call('POST', '/api/messages/' + pinId + '/forward',
      { room: 'c_general' });
    check('forward works with source info', forwarded.status === 201 &&
      forwarded.data.message.text === 'pin this please' &&
      forwarded.data.message.forwardedFrom &&
      forwarded.data.message.forwardedFrom.authorName === 'Alice A');
    const carolForward = await carol.call('POST',
      '/api/messages/' + privMsg.data.message.id + '/forward', { room: 'c_general' });
    check('cannot forward from private channel', carolForward.status === 404);

    // Profile fields and DND.
    const profile2 = await bob.call('PATCH', '/api/profile', {
      bio: 'Builds things', timezone: 'Australia/Melbourne', dnd: true,
      statusEmoji: '🔥', avatarColor: '#222222'
    });
    check('profile fields update', profile2.status === 200 &&
      profile2.data.me.bio === 'Builds things' &&
      profile2.data.me.timezone === 'Australia/Melbourne' &&
      profile2.data.me.dnd === true && profile2.data.me.statusEmoji === '🔥' &&
      profile2.data.me.avatarColor === '#222222');
    const bobMeDnd = await bob.call('GET', '/api/me');
    check('me shows DND flag', bobMeDnd.data.me.dnd === true);
    const aliceSeesBob = (await alice.call('GET', '/api/me')).data.users
      .find(u => u.username === 'bob');
    check('other users see profile fields and lastSeen',
      aliceSeesBob.bio === 'Builds things' && aliceSeesBob.dnd === true &&
      aliceSeesBob.lastSeen > 0);
    const badColor = await bob.call('PATCH', '/api/profile', { avatarColor: 'red' });
    check('bad avatar colour rejected', badColor.status === 400);
    const badTz = await bob.call('PATCH', '/api/profile', { timezone: 'bad zone!' });
    check('bad timezone rejected', badTz.status === 400);
    const longBio = await bob.call('PATCH', '/api/profile', { bio: 'x'.repeat(161) });
    check('long bio rejected', longBio.status === 400);
    await bob.call('PATCH', '/api/profile', { dnd: false });

    // Webhooks.
    const hookCreated = await alice.call('POST',
      '/api/channels/' + room + '/webhooks', { name: 'Deploy bot' });
    check('webhook created with token shown once', hookCreated.status === 201 &&
      typeof hookCreated.data.webhook.token === 'string' &&
      hookCreated.data.webhook.token.length >= 32);
    const webhookId = hookCreated.data.webhook.id;
    const webhookToken = hookCreated.data.webhook.token;
    const hookList = await bob.call('GET', '/api/channels/' + room + '/webhooks');
    check('webhook list hides token and hash', hookList.status === 200 &&
      hookList.data.webhooks.length === 1 &&
      !('token' in hookList.data.webhooks[0]) &&
      !('tokenHash' in hookList.data.webhooks[0]));
    const carolHook = await carol.call('POST',
      '/api/channels/' + room + '/webhooks', { name: 'Nope' });
    check('non-member cannot create webhook', carolHook.status === 403);
    const hookPost = await fetch(BASE + '/api/webhooks/' + webhookId, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Hacko-Token': webhookToken },
      body: JSON.stringify({ text: 'deploy finished', username: 'CI' })
    });
    const hookPostData = await hookPost.json();
    check('webhook posts message', hookPost.status === 201 &&
      hookPostData.message.text === 'deploy finished' &&
      hookPostData.message.webhookName === 'CI');
    const hookBad = await fetch(BASE + '/api/webhooks/' + webhookId, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Hacko-Token': 'wrong' },
      body: JSON.stringify({ text: 'bad token post' })
    });
    check('webhook bad token rejected', hookBad.status === 401);
    const hookBearer = await fetch(BASE + '/api/webhooks/' + webhookId, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer ' + webhookToken
      },
      body: JSON.stringify({ text: 'bearer post' })
    });
    check('webhook bearer token works', hookBearer.status === 201);
    const bobDeleteHook = await bob.call('DELETE', '/api/webhooks/' + webhookId);
    check('non-creator cannot delete webhook', bobDeleteHook.status === 403);

    // Scheduled message and reminder.
    const pastSchedule = await alice.call('POST', '/api/messages',
      { room, text: 'too late', sendAt: Date.now() - 1000 });
    check('past sendAt rejected', pastSchedule.status === 400);
    const scheduled = await alice.call('POST', '/api/messages',
      { room, text: 'scheduled hello', sendAt: Date.now() + 1200 });
    check('scheduled message accepted', scheduled.status === 201 &&
      !!scheduled.data.scheduled && !scheduled.data.message);
    const historyBefore = await alice.call('GET',
      '/api/messages?room=' + encodeURIComponent(room));
    check('scheduled message not posted yet',
      !historyBefore.data.messages.some(m => m.text === 'scheduled hello'));
    const aliceMeSched = await alice.call('GET', '/api/me');
    check('me lists pending scheduled',
      aliceMeSched.data.scheduled.some(s => s.text === 'scheduled hello'));
    const reminderSse = sseWait(bob, 'event: reminder');
    await sleep(300);
    const reminder = await bob.call('POST', '/api/reminders',
      { messageId: pinId, seconds: 1 });
    check('reminder created', reminder.status === 201 &&
      reminder.data.reminder.messageId === pinId);
    const reminderList = await bob.call('GET', '/api/reminders');
    check('reminder listed as pending', reminderList.data.reminders.length >= 1);
    const badReminder = await bob.call('POST', '/api/reminders',
      { messageId: pinId, seconds: 0 });
    check('bad reminder time rejected', badReminder.status === 400);
    const reminderEvent = await reminderSse.promise;
    reminderSse.cancel();
    check('reminder fires over SSE', !!reminderEvent &&
      reminderEvent.includes('pin this please'));
    await sleep(1600);
    const historyAfter = await alice.call('GET',
      '/api/messages?room=' + encodeURIComponent(room));
    check('scheduled message delivered',
      historyAfter.data.messages.some(m => m.text === 'scheduled hello'));
    const farScheduled = await alice.call('POST', '/api/messages',
      { room, text: 'cancel me', sendAt: Date.now() + 3600000 });
    const scheduledList = await alice.call('GET', '/api/scheduled');
    check('scheduled list works', scheduledList.status === 200 &&
      scheduledList.data.scheduled.some(
        item => item.id === farScheduled.data.scheduled.id));
    const bobCancel = await bob.call('DELETE',
      '/api/scheduled/' + farScheduled.data.scheduled.id);
    check('cannot cancel other user scheduled message', bobCancel.status === 404);
    const cancelled = await alice.call('DELETE',
      '/api/scheduled/' + farScheduled.data.scheduled.id);
    check('scheduled cancel works', cancelled.status === 200);
    const reminderAfter = await bob.call('GET', '/api/reminders');
    check('fired reminder no longer pending',
      !reminderAfter.data.reminders.some(r => r.id === reminder.data.reminder.id));

    // Admin delete and audit.
    const bobMsg = await bob.call('POST', '/api/messages',
      { room, text: 'bob message for admin' });
    const adminDelete = await alice.call('DELETE',
      '/api/messages/' + bobMsg.data.message.id);
    check('admin can delete other user message', adminDelete.status === 200 &&
      adminDelete.data.message.deleted === true);
    const auditRes = await alice.call('GET', '/api/admin/audit');
    check('admin audit log works', auditRes.status === 200 &&
      auditRes.data.events.some(e => e.event === 'channel_created') &&
      auditRes.data.events.some(e => e.event === 'admin_delete_message'));
    const bobAudit = await bob.call('GET', '/api/admin/audit');
    check('non-admin cannot read audit log', bobAudit.status === 403);
    const aliceDeleteHook = await alice.call('DELETE', '/api/webhooks/' + webhookId);
    check('creator deletes webhook', aliceDeleteHook.status === 200);
    const hookGone = await fetch(BASE + '/api/webhooks/' + webhookId, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Hacko-Token': webhookToken },
      body: JSON.stringify({ text: 'gone' })
    });
    check('deleted webhook no longer posts', hookGone.status === 404);

    // Read receipts.
    const dm2 = await alice.call('POST', '/api/messages',
      { room: dmRoom, text: 'seen check' });
    await bob.call('POST', '/api/read', { room: dmRoom });
    const dmAfterRead = await alice.call('GET',
      '/api/messages?room=' + encodeURIComponent(dmRoom));
    const seenMsg = dmAfterRead.data.messages.find(m => m.id === dm2.data.message.id);
    check('DM read receipt seenBy', !!seenMsg && seenMsg.seenBy.includes(bobId));

    const traversal = await rawRequest('GET', '/../server.js');
    check('path traversal blocked', traversal.status === 403 || traversal.status === 404);
    check('traversal does not leak source', !traversal.text.includes('createServer'));
    const encoded = await rawRequest('GET', '/%2e%2e%2fserver.js');
    check('encoded traversal blocked', encoded.status === 403 || encoded.status === 404);
    const cppSource = await rawRequest('GET', '/hacko-server.cpp');
    check('server source not served', cppSource.status === 404);

    const put = await rawRequest('OPTIONS', '/api/messages', { 'Content-Length': '2' }, '{}');
    check('method whitelist rejects OPTIONS', put.status === 405);
    const bigBody = JSON.stringify({ room, text: 'x'.repeat(70000) });
    const oversized = await rawRequest('POST', '/api/messages', {
      'Content-Type': 'application/json',
      'Content-Length': String(Buffer.byteLength(bigBody)),
      Cookie: 'hacko_session=' + alice.jar.hacko_session +
        '; hacko_csrf=' + alice.jar.hacko_csrf,
      'X-CSRF-Token': alice.jar.hacko_csrf
    }, bigBody);
    check('oversized body rejected', oversized.status === 413);
    const longMsg = await alice.call('POST', '/api/messages',
      { room, text: 'x'.repeat(4001) });
    check('message length cap enforced', longMsg.status === 400);
    const controlMsg = await alice.call('POST', '/api/messages',
      { room, text: 'bad\u0007bell' });
    check('control characters rejected', controlMsg.status === 400);

    // --- SQLite, encryption and newer features ---
    const health = await alice.call('GET', '/api/health');
    check('health endpoint', health.status === 200 && health.data.ok === true &&
      health.data.users >= 3 && health.data.channels >= 3 &&
      health.data.messages > 0 && health.data.uptimeSec >= 0);
    check('rate limit headers present',
      health.headers.get('x-ratelimit-limit') === '900' &&
      health.headers.get('x-ratelimit-remaining') !== null);
    const metrics = await alice.call('GET', '/api/metrics');
    check('admin metrics with db bytes', metrics.status === 200 &&
      metrics.data.dbBytes > 0 && metrics.data.messages > 0);
    const bobMetrics = await bob.call('GET', '/api/metrics');
    check('metrics admin only', bobMetrics.status === 403);
    check('first user is owner', (await alice.call('GET', '/api/me')).data.me.role === 'owner');
    const dupe = makeClient();
    await dupe.call('GET', '/');
    const dupeSignup = await dupe.call('POST', '/api/signup',
      { username: 'alice', password: 'alicepassword2' });
    check('duplicate username rejected via index', dupeSignup.status === 409);

    const profile3 = await alice.call('PATCH', '/api/profile', {
      email: 'alice@example.com', pronouns: 'she/her',
      links: ['https://example.com/alice'], presence: 'away'
    });
    check('profile email pronouns links presence', profile3.status === 200 &&
      profile3.data.me.email === 'alice@example.com' &&
      profile3.data.me.pronouns === 'she/her' &&
      profile3.data.me.links[0] === 'https://example.com/alice' &&
      profile3.data.me.presence === 'away');
    const bobSeesAlice = (await bob.call('GET', '/api/me')).data.users
      .find(u => u.username === 'alice');
    check('email hidden from other users', bobSeesAlice.email === undefined &&
      bobSeesAlice.pronouns === 'she/her' && bobSeesAlice.role === 'owner');
    const badEmail = await alice.call('PATCH', '/api/profile', { email: 'nope' });
    check('bad email rejected', badEmail.status === 400);
    const presence = await bob.call('POST', '/api/presence', { presence: 'busy' });
    check('presence endpoint', presence.status === 200 &&
      (await bob.call('GET', '/api/me')).data.me.presence === 'busy');
    await bob.call('POST', '/api/presence', { presence: 'online' });
    await alice.call('PATCH', '/api/profile', { presence: 'online' });

    // Sessions, login history, password, export.
    const alice2 = makeClient();
    await alice2.call('GET', '/');
    await alice2.call('POST', '/api/login',
      { username: 'alice', password: 'alicepassword' });
    const sessionList = await alice.call('GET', '/api/sessions');
    check('sessions list with current flag', sessionList.status === 200 &&
      sessionList.data.sessions.length >= 2 &&
      sessionList.data.sessions.some(s => s.current) &&
      sessionList.data.sessions.every(s => s.id.length === 12));
    let revoked = null;
    for (const otherSession of sessionList.data.sessions.filter(s => !s.current)) {
      revoked = await alice.call('POST', '/api/sessions/revoke',
        { id: otherSession.id });
    }
    check('revoke one session', revoked.status === 200);
    const alice2Me = await alice2.call('GET', '/api/me');
    check('revoked session no longer works', alice2Me.status === 401);
    const alice3 = makeClient();
    await alice3.call('GET', '/');
    await alice3.call('POST', '/api/login',
      { username: 'alice', password: 'alicepassword' });
    const revokeOthers = await alice.call('POST', '/api/sessions/revoke-others', {});
    check('revoke other sessions', revokeOthers.status === 200 &&
      (await alice3.call('GET', '/api/me')).status === 401 &&
      (await alice.call('GET', '/api/me')).status === 200);
    const loginHistory = await alice.call('GET', '/api/login-history');
    check('login history records success and failure',
      loginHistory.status === 200 &&
      loginHistory.data.history.some(h => h.ok === true) &&
      loginHistory.data.history.some(h => h.ok === false));
    const exportMe = await alice.call('GET', '/api/export/me');
    check('export own data', exportMe.status === 200 &&
      exportMe.data.me.username === 'alice' &&
      Array.isArray(exportMe.data.messages) &&
      exportMe.data.messages.length > 0 &&
      !JSON.stringify(exportMe.data).includes('passHash'));
    const wrongCurrent = await carol.call('POST', '/api/password',
      { current: 'wrongpassword', password: 'carolnewpassword' });
    check('password change needs current password', wrongCurrent.status === 401);
    const changedPw = await carol.call('POST', '/api/password',
      { current: 'carolpassword', password: 'carolnewpassword' });
    check('password change works', changedPw.status === 200);
    const carolRelogin = makeClient();
    await carolRelogin.call('GET', '/');
    const carolNewLogin = await carolRelogin.call('POST', '/api/login',
      { username: 'carol', password: 'carolnewpassword' });
    check('login with new password', carolNewLogin.status === 200);

    // TOTP.
    const totpSetup = await bob.call('POST', '/api/totp/setup', {});
    check('totp setup returns secret and otpauth', totpSetup.status === 200 &&
      totpSetup.data.secret.length >= 16 &&
      totpSetup.data.otpauth.startsWith('otpauth://totp/'));
    const totpBad = await bob.call('POST', '/api/totp/verify', { code: '000000' });
    check('totp bad code rejected', totpBad.status === 400 ||
      totpCode(totpSetup.data.secret) === '000000');
    const totpVerify = await bob.call('POST', '/api/totp/verify',
      { code: totpCode(totpSetup.data.secret) });
    check('totp verify enables', totpVerify.status === 200 &&
      (await bob.call('GET', '/api/me')).data.me.totpEnabled === true);
    const bobNoTotp = makeClient();
    await bobNoTotp.call('GET', '/');
    const bobLoginNoCode = await bobNoTotp.call('POST', '/api/login',
      { username: 'bob', password: 'bobpassword' });
    check('login without 2FA code asks for it', bobLoginNoCode.status === 401 &&
      bobLoginNoCode.data.error === 'Enter your 2FA code.');
    const bobWithTotp = makeClient();
    await bobWithTotp.call('GET', '/');
    const bobLoginCode = await bobWithTotp.call('POST', '/api/login', {
      username: 'bob', password: 'bobpassword',
      totp: totpCode(totpSetup.data.secret)
    });
    check('login with 2FA code works', bobLoginCode.status === 200);
    const totpDisable = await bob.call('POST', '/api/totp/disable',
      { password: 'bobpassword' });
    check('totp disable works', totpDisable.status === 200 &&
      (await bob.call('GET', '/api/me')).data.me.totpEnabled === false);

    // Block and mute filtering.
    await bob.call('POST', '/api/block', { userId: aliceId, blocked: true });
    const blockList = await bob.call('GET', '/api/blocks');
    check('blocks list', blockList.data.blocks.includes(aliceId));
    await alice.call('POST', '/api/messages',
      { room: dmRoom, text: 'blocked dm xyz' });
    const bobDmAfterBlock = await bob.call('GET',
      '/api/messages?room=' + encodeURIComponent(dmRoom));
    check('DM from blocked user hidden',
      !bobDmAfterBlock.data.messages.some(m => m.text === 'blocked dm xyz'));
    const bobSearchBlocked = await bob.call('GET',
      '/api/search?q=' + encodeURIComponent('blocked dm xyz'));
    check('search hides blocked author', bobSearchBlocked.data.results.length === 0);
    await bob.call('POST', '/api/block', { userId: aliceId, blocked: false });
    const carolId = (await carol.call('GET', '/api/me')).data.me.id;
    await bob.call('POST', '/api/mute-user', { userId: carolId, muted: true });
    await carol.call('POST', '/api/messages',
      { room: 'c_general', text: 'muted author xyz' });
    const bobGeneral = await bob.call('GET', '/api/messages?room=c_general');
    check('muted author filtered from messages',
      !bobGeneral.data.messages.some(m => m.text === 'muted author xyz'));
    const aliceGeneral = await alice.call('GET', '/api/messages?room=c_general');
    check('muted author still visible to others',
      aliceGeneral.data.messages.some(m => m.text === 'muted author xyz'));
    await bob.call('POST', '/api/mute-user', { userId: carolId, muted: false });

    // Drafts, mark unread, room mute, star, browse, stats.
    await alice.call('POST', '/api/drafts', { room, text: 'draft text xyz' });
    const drafts = await alice.call('GET', '/api/drafts');
    check('drafts save and list', drafts.data.drafts.some(
      d => d.room === room && d.text === 'draft text xyz'));
    await alice.call('DELETE', '/api/drafts?room=' + encodeURIComponent(room));
    const draftsAfter = await alice.call('GET', '/api/drafts');
    check('draft delete works',
      !draftsAfter.data.drafts.some(d => d.room === room));
    const markUnread = await bob.call('POST',
      '/api/messages/' + pinId + '/mark-unread', {});
    check('mark unread works', markUnread.status === 200);
    const bobChanUnread = (await bob.call('GET', '/api/me')).data.channels
      .find(c => c.id === room);
    check('mark unread shows unread', bobChanUnread.unread >= 1);
    const roomMute = await bob.call('POST', '/api/rooms/mute',
      { room, muted: true, notifyLevel: 'mentions' });
    check('room mute works', roomMute.status === 200 && roomMute.data.muted === true);
    const bobChanMuted = (await bob.call('GET', '/api/me')).data.channels
      .find(c => c.id === room);
    check('channel list shows muted and notify level',
      bobChanMuted.muted === true && bobChanMuted.notifyLevel === 'mentions');
    await bob.call('POST', '/api/rooms/mute',
      { room, muted: false, notifyLevel: 'all' });
    const starred = await alice.call('POST', '/api/channels/' + room + '/star',
      { starred: true });
    check('channel star works', starred.status === 200 &&
      starred.data.channel.starred === true);
    const browse = await carol.call('GET', '/api/channels/browse');
    check('browse public channels', browse.status === 200 &&
      browse.data.channels.some(c => c.name === 'general' && c.joined === true) &&
      browse.data.channels.every(c => c.private === false) &&
      browse.data.channels.every(c => typeof c.memberCount === 'number'));
    const stats = await alice.call('GET', '/api/channels/' + room + '/stats');
    check('channel stats', stats.status === 200 && stats.data.messages > 0 &&
      stats.data.members >= 2 && Array.isArray(stats.data.topPosters) &&
      stats.data.topPosters.length > 0);
    const chanPatch = await alice.call('PATCH', '/api/channels/' + room,
      { description: 'A test channel', category: 'Testing' });
    check('channel description and category patch', chanPatch.status === 200 &&
      chanPatch.data.channel.description === 'A test channel' &&
      chanPatch.data.channel.category === 'Testing');

    // Slow mode, read only, word filter.
    const slowCreated = await alice.call('POST', '/api/channels',
      { name: 'slow-room' });
    const slowRoom = slowCreated.data.channel.id;
    await bob.call('POST', '/api/channels/' + slowRoom + '/join', {});
    await alice.call('PATCH', '/api/channels/' + slowRoom, { slowModeSec: 60 });
    const slowFirst = await bob.call('POST', '/api/messages',
      { room: slowRoom, text: 'first slow post' });
    check('slow mode first post ok', slowFirst.status === 201);
    const slowSecond = await bob.call('POST', '/api/messages',
      { room: slowRoom, text: 'second slow post' });
    check('slow mode blocks fast second post', slowSecond.status === 429);
    await alice.call('PATCH', '/api/channels/' + slowRoom,
      { slowModeSec: 0, readOnly: true });
    const readOnlyPost = await bob.call('POST', '/api/messages',
      { room: slowRoom, text: 'read only post' });
    check('read only blocks member post', readOnlyPost.status === 403);
    const readOnlyAdmin = await alice.call('POST', '/api/messages',
      { room: slowRoom, text: 'admin read only post' });
    check('read only allows admin post', readOnlyAdmin.status === 201);
    await alice.call('PATCH', '/api/channels/' + slowRoom, { readOnly: false });
    const bobWordfilter = await bob.call('POST', '/api/admin/wordfilter',
      { word: 'blockedwordxyz' });
    check('word filter mod only', bobWordfilter.status === 403);
    await alice.call('POST', '/api/admin/wordfilter', { word: 'blockedwordxyz' });
    const wordList = await alice.call('GET', '/api/admin/wordfilter');
    check('word filter list', wordList.data.words.includes('blockedwordxyz'));
    const filteredPost = await bob.call('POST', '/api/messages',
      { room, text: 'this has blockedwordxyz in it' });
    check('word filter blocks post', filteredPost.status === 400);
    await alice.call('DELETE', '/api/admin/wordfilter', { word: 'blockedwordxyz' });
    const unfilteredPost = await bob.call('POST', '/api/messages',
      { room, text: 'blockedwordxyz is fine now' });
    check('word filter removal allows post', unfilteredPost.status === 201);

    // Roles, timeout, ban.
    const erin = await signupUser('erin', 'erinpassword');
    const erinId = erin.res.data.me.id;
    const bobRole = await bob.call('POST', '/api/admin/role',
      { userId: erinId, role: 'mod' });
    check('role change admin only', bobRole.status === 403);
    const timeout = await alice.call('POST', '/api/admin/timeout',
      { userId: erinId, minutes: 5 });
    check('timeout set', timeout.status === 200 && timeout.data.timeoutUntil > Date.now());
    const timeoutPost = await erin.client.call('POST', '/api/messages',
      { room: 'c_general', text: 'timed out post' });
    check('timeout blocks posting', timeoutPost.status === 403);
    await alice.call('POST', '/api/admin/timeout', { userId: erinId, minutes: 0 });
    const afterTimeout = await erin.client.call('POST', '/api/messages',
      { room: 'c_general', text: 'timeout over post' });
    check('timeout clear allows posting', afterTimeout.status === 201);
    await alice.call('POST', '/api/admin/ban', { userId: erinId, banned: true });
    const bannedPost = await erin.client.call('POST', '/api/messages',
      { room: 'c_general', text: 'banned post' });
    check('ban blocks posting', bannedPost.status === 403);
    await alice.call('POST', '/api/admin/ban', { userId: erinId, banned: false });
    const roleSet = await alice.call('POST', '/api/admin/role',
      { userId: erinId, role: 'mod' });
    check('role set to mod', roleSet.status === 200 &&
      roleSet.data.user.role === 'mod' && roleSet.data.user.admin === false);
    check('mod sees own role',
      (await erin.client.call('GET', '/api/me')).data.me.role === 'mod');
    await alice.call('POST', '/api/admin/role', { userId: erinId, role: 'member' });

    // Threads, quote, edit history, search filters, around.
    const rootPost = await alice.call('POST', '/api/messages',
      { room, text: 'thread root xyz' });
    const rootId = rootPost.data.message.id;
    await bob.call('POST', '/api/messages',
      { room, text: 'thread reply xyz', parentId: rootId });
    const bobThreads = await bob.call('GET', '/api/threads');
    check('threads list participated', bobThreads.data.threads.some(
      t => t.id === rootId));
    const follow = await carol.call('POST',
      '/api/threads/' + rootId + '/follow', { following: true });
    check('thread follow works', follow.status === 200);
    const carolThreads = await carol.call('GET', '/api/threads');
    check('threads list followed', carolThreads.data.threads.some(
      t => t.id === rootId && t.following === true));
    await carol.call('POST', '/api/threads/' + rootId + '/follow',
      { following: false });
    const quoted = await bob.call('POST', '/api/messages',
      { room, text: 'quoting that', quoteId: rootId });
    check('quote post includes quoted snippet', quoted.status === 201 &&
      quoted.data.message.quoteId === rootId &&
      quoted.data.message.quote.text.includes('thread root xyz'));
    await alice.call('PATCH', '/api/messages/' + rootId,
      { text: 'thread root edited xyz' });
    const historyRes = await alice.call('GET',
      '/api/messages/' + rootId + '/history');
    check('edit history for author', historyRes.status === 200 &&
      historyRes.data.history.some(h => h.text === 'thread root xyz'));
    const bobHistory = await bob.call('GET',
      '/api/messages/' + rootId + '/history');
    check('edit history hidden from member', bobHistory.status === 403);
    await alice.call('POST', '/api/messages',
      { room, text: 'filtertarget http://example.com/page' });
    const searchFrom = await alice.call('GET',
      '/api/search?q=filtertarget&from=alice&in=test-channel&has=link');
    check('search filters from in has link', searchFrom.data.results.length >= 1);
    const searchWrongFrom = await alice.call('GET',
      '/api/search?q=filtertarget&from=bob');
    check('search from filter excludes', searchWrongFrom.data.results.length === 0);
    const searchAfter = await alice.call('GET',
      '/api/search?q=filtertarget&after=1');
    check('search after filter', searchAfter.data.results.length >= 1);
    const searchBefore = await alice.call('GET',
      '/api/search?q=filtertarget&before=1');
    check('search before filter excludes', searchBefore.data.results.length === 0);
    const searchImage = await alice.call('GET',
      '/api/search?q=pic&in=secret-room&has=image');
    check('search has image filter', searchImage.data.results.length >= 1);
    await alice.call('POST', '/api/messages/' + rootId + '/pin', { pinned: true });
    const searchPin = await alice.call('GET', '/api/search?q=thread&has=pin');
    check('search has pin filter', searchPin.data.results.some(
      r => r.id === rootId));
    const around = await alice.call('GET', '/api/messages?room=' +
      encodeURIComponent(room) + '&around=' + rootPost.data.message.ts);
    check('messages around timestamp', around.data.messages.some(
      m => m.id === rootId));

    // Files list, gallery, storage, audio uploads.
    const filesList = await alice.call('GET',
      '/api/files?room=' + encodeURIComponent(privRoom));
    check('files list by room', filesList.data.files.some(f => f.id === fileId));
    const gallery = await alice.call('GET', '/api/files/gallery');
    check('files gallery images only', gallery.data.files.length >= 1 &&
      gallery.data.files.every(f => f.image === true));
    const filesSearch = await alice.call('GET', '/api/files?q=pic');
    check('files search', filesSearch.data.files.some(f => f.id === fileId));
    const storage = await alice.call('GET', '/api/storage');
    check('storage quota fields', storage.data.usedBytes > 0 &&
      storage.data.quotaBytes === 100 * 1024 * 1024 && storage.data.files >= 1);
    const wavBytes = Buffer.concat([
      Buffer.from('RIFF'), Buffer.alloc(4), Buffer.from('WAVEfmt '),
      Buffer.alloc(32)]);
    const wavUpload = await alice.call('POST', '/api/upload', {
      name: 'voice.wav', dataBase64: wavBytes.toString('base64') });
    check('wav voice upload', wavUpload.status === 201 &&
      wavUpload.data.file.type === 'audio/wav');
    const webmUpload = await alice.call('POST', '/api/upload', {
      name: 'voice.webm',
      dataBase64: Buffer.from([0x1a, 0x45, 0xdf, 0xa3, 1, 2, 3, 4]).toString('base64') });
    check('webm voice upload', webmUpload.status === 201 &&
      webmUpload.data.file.type === 'audio/webm');
    const oggUpload = await alice.call('POST', '/api/upload', {
      name: 'voice.ogg',
      dataBase64: Buffer.from('OggS12345678').toString('base64') });
    check('ogg voice upload', oggUpload.status === 201 &&
      oggUpload.data.file.type === 'audio/ogg');
    const m4aUpload = await alice.call('POST', '/api/upload', {
      name: 'voice.m4a',
      dataBase64: Buffer.concat([Buffer.alloc(4), Buffer.from('ftypM4A '),
        Buffer.alloc(16)]).toString('base64') });
    check('m4a voice upload', m4aUpload.status === 201 &&
      m4aUpload.data.file.type === 'audio/mp4');
    const fakeWav = await alice.call('POST', '/api/upload', {
      name: 'fake.wav',
      dataBase64: Buffer.from('not a wav file').toString('base64') });
    check('fake wav rejected', fakeWav.status === 400);

    // Poll anonymous, multiple, close.
    const anonPoll = await alice.call('POST', '/api/polls', {
      room, question: 'Anonymous pick?', options: ['One', 'Two'],
      anonymous: true, multiple: true });
    check('anonymous multiple poll created', anonPoll.status === 201 &&
      anonPoll.data.message.poll.anonymous === true &&
      anonPoll.data.message.poll.multiple === true);
    const anonPollId = anonPoll.data.message.id;
    const multiVote = await bob.call('POST',
      '/api/polls/' + anonPollId + '/vote', { options: [0, 1] });
    check('multiple vote counted, voters hidden', multiVote.status === 200 &&
      multiVote.data.message.poll.options[0].count === 1 &&
      multiVote.data.message.poll.options[1].count === 1 &&
      multiVote.data.message.poll.options[0].votes.length === 0);
    const bobClose = await bob.call('POST',
      '/api/messages/' + anonPollId + '/poll/close', {});
    check('poll close creator only', bobClose.status === 403);
    const closedPoll = await alice.call('POST',
      '/api/messages/' + anonPollId + '/poll/close', {});
    check('poll close works', closedPoll.status === 200 &&
      closedPoll.data.message.poll.closed === true);
    const voteClosed = await bob.call('POST',
      '/api/polls/' + anonPollId + '/vote', { option: 0 });
    check('vote on closed poll blocked', voteClosed.status === 403);

    // Reminder snooze and recurring, scheduled recurring.
    const recurringReminder = await bob.call('POST', '/api/reminders', {
      messageId: pinId, seconds: 3600, repeatSec: 3600 });
    check('recurring reminder field', recurringReminder.status === 201 &&
      recurringReminder.data.reminder.repeatSec === 3600);
    const snoozed = await bob.call('POST',
      '/api/reminders/' + recurringReminder.data.reminder.id + '/snooze',
      { minutes: 30 });
    check('reminder snooze works', snoozed.status === 200 &&
      snoozed.data.reminder.fireAt > Date.now() + 25 * 60000 &&
      snoozed.data.reminder.fireAt < Date.now() + 35 * 60000);
    const recurringScheduled = await alice.call('POST', '/api/messages', {
      room, text: 'recurring scheduled xyz',
      sendAt: Date.now() + 3600000, repeatSec: 86400 });
    check('recurring scheduled field', recurringScheduled.status === 201 &&
      recurringScheduled.data.scheduled.repeatSec === 86400);
    await alice.call('DELETE',
      '/api/scheduled/' + recurringScheduled.data.scheduled.id);

    // Invites.
    const invite = await alice.call('POST', '/api/invites',
      { channelId: privRoom, maxUses: 1, expiresHours: 1 });
    check('invite created with code and url', invite.status === 201 &&
      !!invite.data.code && invite.data.url.includes(invite.data.code));
    const inviteList = await alice.call('GET', '/api/invites');
    check('invite list mine', inviteList.data.invites.some(
      i => i.code === invite.data.code));
    const bobInviteList = await bob.call('GET', '/api/invites');
    check('invite list hides others from member',
      !bobInviteList.data.invites.some(i => i.code === invite.data.code));
    const carolJoinInvite = await carol.call('POST',
      '/api/invites/' + invite.data.code + '/join', {});
    check('invite join works', carolJoinInvite.status === 200 &&
      carolJoinInvite.data.channel.joined === true);
    const frank = await signupUser('frank', 'frankpassword');
    const frankJoin = await frank.client.call('POST',
      '/api/invites/' + invite.data.code + '/join', {});
    check('invite max uses enforced', frankJoin.status === 403);
    const expiring = await alice.call('POST', '/api/invites',
      { channelId: privRoom, maxUses: 0, expiresHours: 0.000001 });
    await sleep(30);
    const expiredJoin = await frank.client.call('POST',
      '/api/invites/' + expiring.data.code + '/join', {});
    check('invite expiry enforced', expiredJoin.status === 403);
    const bobDeleteInvite = await bob.call('DELETE',
      '/api/invites/' + invite.data.code);
    check('invite delete creator only', bobDeleteInvite.status === 403);
    const deleteInvite = await alice.call('DELETE',
      '/api/invites/' + invite.data.code);
    check('invite delete works', deleteInvite.status === 200);
    await carol.call('POST', '/api/channels/' + privRoom + '/leave', {});

    // Workspace and welcome message.
    const bobWorkspace = await bob.call('PATCH', '/api/workspace',
      { name: 'Nope' });
    check('workspace patch admin only', bobWorkspace.status === 403);
    const workspacePatch = await alice.call('PATCH', '/api/workspace', {
      name: 'Hacko HQ', icon: 'star', welcomeMessage: 'Welcome aboard xyz' });
    check('workspace patch works', workspacePatch.status === 200 &&
      workspacePatch.data.workspace.name === 'Hacko HQ');
    const workspaceGet = await bob.call('GET', '/api/workspace');
    check('workspace get works', workspaceGet.data.name === 'Hacko HQ' &&
      workspaceGet.data.welcomeMessage === 'Welcome aboard xyz');
    const welcomeCreated = await alice.call('POST', '/api/channels',
      { name: 'welcome-room' });
    const welcomeRoom = welcomeCreated.data.channel.id;
    await bob.call('POST', '/api/channels/' + welcomeRoom + '/join', {});
    const welcomeHistory = await bob.call('GET',
      '/api/messages?room=' + encodeURIComponent(welcomeRoom));
    check('welcome bot message on join', welcomeHistory.data.messages.some(
      m => m.text === 'Welcome aboard xyz' && m.authorId === 'u_hacko'));
    const grace = await signupUser('grace', 'gracepassword');
    const graceId = grace.res.data.me.id;
    const graceDmRoom = 'dm.' + ['u_hacko', graceId].sort().join('.');
    const graceDm = await grace.client.call('GET',
      '/api/messages?room=' + encodeURIComponent(graceDmRoom));
    check('welcome bot message on signup', graceDm.data.messages.some(
      m => m.text === 'Welcome aboard xyz'));
    await alice.call('PATCH', '/api/workspace',
      { name: 'Hacko', icon: '', welcomeMessage: '' });

    // Commands, autoreplies, keyword alerts.
    const bobCommand = await bob.call('POST', '/api/commands',
      { name: 'hello', response: 'Hello from the bot xyz' });
    check('command create mod only', bobCommand.status === 403);
    const command = await alice.call('POST', '/api/commands',
      { name: 'hello', response: 'Hello from the bot xyz' });
    check('command created', command.status === 201);
    const commandList = await bob.call('GET', '/api/commands');
    check('command list', commandList.data.commands.some(c => c.name === 'hello'));
    await bob.call('POST', '/api/messages', { room, text: '/hello' });
    const afterCommand = await alice.call('GET',
      '/api/messages?room=' + encodeURIComponent(room));
    check('slash command bot reply', afterCommand.data.messages.some(
      m => m.text === 'Hello from the bot xyz' && m.authorId === 'u_hacko'));
    await alice.call('DELETE', '/api/commands', { id: command.data.command.id });
    const commandAfterDelete = await alice.call('GET', '/api/commands');
    check('command delete works',
      !commandAfterDelete.data.commands.some(c => c.name === 'hello'));
    const autoreply = await alice.call('POST', '/api/autoreplies',
      { keyword: 'autoreplytrigger', response: 'Autoreply fired xyz' });
    check('autoreply created', autoreply.status === 201);
    await bob.call('POST', '/api/messages',
      { room, text: 'please autoreplytrigger now' });
    const afterAutoreply = await alice.call('GET',
      '/api/messages?room=' + encodeURIComponent(room));
    check('autoreply bot reply', afterAutoreply.data.messages.some(
      m => m.text === 'Autoreply fired xyz' && m.authorId === 'u_hacko'));
    await alice.call('DELETE', '/api/autoreplies',
      { id: autoreply.data.autoreply.id });
    const keywordAlert = await bob.call('POST', '/api/keyword-alerts',
      { keyword: 'keywordpingxyz' });
    check('keyword alert created', keywordAlert.status === 201);
    const keywordSse = sseWait(bob, 'event: keyword_alert');
    await sleep(300);
    await alice.call('POST', '/api/messages',
      { room, text: 'say keywordpingxyz please' });
    const keywordEvent = await keywordSse.promise;
    keywordSse.cancel();
    check('keyword alert SSE fires', !!keywordEvent &&
      keywordEvent.includes('keywordpingxyz'));
    await bob.call('DELETE', '/api/keyword-alerts',
      { id: keywordAlert.data.alert.id });

    // Canvas, tasks, events, bookmarks.
    const canvasPut = await bob.call('PUT', '/api/channels/' + room + '/canvas',
      { text: 'canvas notes xyz' });
    check('canvas write works', canvasPut.status === 200 &&
      canvasPut.data.editorId === bobId);
    const canvasGet = await alice.call('GET', '/api/channels/' + room + '/canvas');
    check('canvas read works', canvasGet.data.text === 'canvas notes xyz' &&
      canvasGet.data.updated > 0);
    const carolCanvas = await carol.call('GET',
      '/api/channels/' + privRoom + '/canvas');
    check('canvas member only', carolCanvas.status === 403);
    const task = await alice.call('POST', '/api/channels/' + room + '/tasks',
      { title: 'Ship it xyz', assigneeId: bobId, dueAt: Date.now() + 86400000 });
    check('task created', task.status === 201);
    const taskPatch = await bob.call('PATCH', '/api/tasks/' + task.data.task.id,
      { done: true });
    check('task patch done', taskPatch.status === 200 &&
      taskPatch.data.task.done === true);
    const taskList = await alice.call('GET', '/api/channels/' + room + '/tasks');
    check('task list', taskList.data.tasks.some(t => t.id === task.data.task.id));
    const taskDelete = await alice.call('DELETE', '/api/tasks/' + task.data.task.id);
    check('task delete works', taskDelete.status === 200);
    const event = await alice.call('POST', '/api/channels/' + room + '/events', {
      title: 'Launch xyz', startsAt: Date.now() + 86400000,
      description: 'Big day' });
    check('event created', event.status === 201);
    const rsvp = await bob.call('POST',
      '/api/events/' + event.data.event.id + '/rsvp', { going: 'yes' });
    check('event rsvp works', rsvp.status === 200 &&
      rsvp.data.event.rsvps[bobId] === 'yes');
    const eventList = await alice.call('GET',
      '/api/channels/' + room + '/events');
    check('event list', eventList.data.events.some(
      e => e.id === event.data.event.id));
    const eventDelete = await alice.call('DELETE',
      '/api/events/' + event.data.event.id);
    check('event delete works', eventDelete.status === 200);
    const bookmark = await alice.call('POST',
      '/api/channels/' + room + '/bookmarks',
      { label: 'Docs xyz', url: 'https://example.com/docs' });
    check('bookmark created', bookmark.status === 201);
    const bookmarkList = await bob.call('GET',
      '/api/channels/' + room + '/bookmarks');
    check('bookmark list', bookmarkList.data.bookmarks.some(
      b => b.id === bookmark.data.bookmark.id));
    const bookmarkDelete = await alice.call('DELETE',
      '/api/channels/' + room + '/bookmarks',
      { id: bookmark.data.bookmark.id });
    check('bookmark delete works', bookmarkDelete.status === 200);

    // Custom emoji, saved searches, unfurl, call signal, backup, export.
    const emoji = await alice.call('POST', '/api/emoji',
      { name: 'hackoheart', fileId });
    check('custom emoji created', emoji.status === 201);
    const emojiList = await bob.call('GET', '/api/emoji');
    check('custom emoji list', emojiList.data.emoji.some(
      e => e.name === 'hackoheart'));
    const emojiReact = await bob.call('POST',
      '/api/messages/' + pinId + '/react', { emoji: ':hackoheart:' });
    check('custom emoji reaction works', emojiReact.status === 200 &&
      (emojiReact.data.message.reactions[':hackoheart:'] || []).includes(bobId));
    const unknownEmoji = await bob.call('POST',
      '/api/messages/' + pinId + '/react', { emoji: ':nope:' });
    check('unknown custom emoji rejected', unknownEmoji.status === 400);
    const bobEmojiDelete = await bob.call('DELETE', '/api/emoji/hackoheart');
    check('emoji delete creator or admin only', bobEmojiDelete.status === 403);
    const emojiDelete = await alice.call('DELETE', '/api/emoji/hackoheart');
    check('emoji delete works', emojiDelete.status === 200);
    const savedSearch = await alice.call('POST', '/api/saved-searches',
      { q: 'filtertarget' });
    check('saved search created', savedSearch.status === 201);
    const savedSearchList = await alice.call('GET', '/api/saved-searches');
    check('saved search list', savedSearchList.data.searches.some(
      s => s.q === 'filtertarget'));
    const savedSearchDelete = await alice.call('DELETE', '/api/saved-searches',
      { id: savedSearch.data.search.id });
    check('saved search delete works', savedSearchDelete.status === 200);
    const unfurlHttps = await alice.call('POST', '/api/unfurl',
      { url: 'https://example.com/' });
    check('unfurl https handled plain', [200,400,502].includes(unfurlHttps.status));
    const unfurlPrivate = await alice.call('POST', '/api/unfurl',
      { url: 'http://127.0.0.1/' });
    check('unfurl loopback blocked', unfurlPrivate.status === 400);
    const unfurlPrivate2 = await alice.call('POST', '/api/unfurl',
      { url: 'http://10.0.0.1/admin' });
    check('unfurl private IP blocked', unfurlPrivate2.status === 400);
    const callSse = sseWait(bob, 'event: call_signal');
    await sleep(300);
    const callSignal = await alice.call('POST', '/api/call/signal', {
      toUserId: bobId, kind: 'ring', data: { note: 'hi' } });
    check('call signal accepted', callSignal.status === 200);
    const callEvent = await callSse.promise;
    callSse.cancel();
    check('call signal relayed over SSE', !!callEvent &&
      callEvent.includes('ring') && callEvent.includes(aliceId));
    const badCall = await alice.call('POST', '/api/call/signal', {
      toUserId: bobId, kind: 'explode', data: {} });
    check('bad call kind rejected', badCall.status === 400);
    const callConfig = await alice.call('GET', '/api/call/config');
    check('call config has STUN', callConfig.status === 200 &&
      JSON.stringify(callConfig.data.iceServers).includes('stun:'));
    for (const kind of ['accept', 'decline', 'join', 'leave', 'end',
                        'screen-start', 'screen-stop', 'offer', 'answer',
                        'ice', 'hangup']) {
      const sig = await alice.call('POST', '/api/call/signal',
        { toUserId: bobId, kind, room: 'c_general', data: {} });
      check('call kind ' + kind + ' relayed for member', sig.status === 200);
    }
    const carolCall = await carol.call('POST', '/api/call/signal',
      { toUserId: aliceId, kind: 'ring', room: privRoom, data: {} });
    check('group call signal blocked for non member',
      carolCall.status === 403);
    const wrongDm = await alice.call('POST', '/api/call/signal',
      { toUserId: bobId, kind: 'ring', room: 'dm.' + aliceId + '.' + carolId,
        data: {} });
    check('dm call signal blocked for wrong room', wrongDm.status === 403);
    const anonCall = await anon.call('POST', '/api/call/signal',
      { toUserId: bobId, kind: 'ring', data: {} });
    check('call signal needs login', anonCall.status === 401);
    const bobBackup = await bob.call('GET', '/api/admin/backup');
    check('backup admin only', bobBackup.status === 403);
    const backup = await alice.call('GET', '/api/admin/backup');
    check('backup downloads sqlite file', backup.status === 200 &&
      backup.text.startsWith('SQLite format 3'));
    const channelExport = await alice.call('GET',
      '/api/channels/' + room + '/export');
    check('channel export works', channelExport.status === 200 &&
      channelExport.data.messages.length > 0);
    const carolExport = await carol.call('GET',
      '/api/channels/' + privRoom + '/export');
    check('channel export member only', carolExport.status === 403);

    // Account delete anonymises messages.
    const temp = await signupUser('tempuser', 'temppassword');
    await temp.client.call('POST', '/api/messages',
      { room: 'c_general', text: 'temp user message xyz' });
    const deleteWrong = await temp.client.call('POST', '/api/account/delete',
      { password: 'wrongpassword' });
    check('account delete needs password', deleteWrong.status === 401);
    const deleteAccount = await temp.client.call('POST', '/api/account/delete',
      { password: 'temppassword' });
    check('account delete works', deleteAccount.status === 200);
    check('deleted account session gone',
      (await temp.client.call('GET', '/api/me')).status === 401);
    const generalAfterDelete = await alice.call('GET',
      '/api/messages?room=c_general');
    const anonMsg = generalAfterDelete.data.messages.find(
      m => m.text === 'temp user message xyz');
    check('deleted user messages anonymised', !!anonMsg &&
      anonMsg.authorId === 'u_deleted');

    // Plaintext must not appear in the raw database or WAL.
    const unique = await signupUser('uniqueplainuser', 'uniqueplainpassword', {
      displayName: 'Unique Plain Name', email: 'uniqueplain@example.com' });
    await unique.client.call('PATCH', '/api/profile',
      { bio: 'uniqueplainbio123', status: 'uniqueplainstatus123' });
    await unique.client.call('POST', '/api/messages',
      { room: 'c_general', text: 'uniqueplainmessage123' });
    const rawDb = Buffer.concat([
      fs.readFileSync(dataFile),
      fs.existsSync(dataFile + '-wal') ? fs.readFileSync(dataFile + '-wal')
                                        : Buffer.alloc(0)]);
    check('username not plaintext in db', !rawDb.includes('uniqueplainuser'));
    check('email not plaintext in db', !rawDb.includes('uniqueplain@example.com'));
    check('message text not plaintext in db',
      !rawDb.includes('uniqueplainmessage123'));
    check('bio and status not plaintext in db',
      !rawDb.includes('uniqueplainbio123') &&
      !rawDb.includes('uniqueplainstatus123'));
    check('display name not plaintext in db',
      !rawDb.includes('Unique Plain Name'));

    // Lockout: five failures locks the account even for the right password.
    const dave = makeClient();
    await dave.call('GET', '/');
    await dave.call('POST', '/api/signup',
      { username: 'dave', password: 'davepassword', displayName: 'Dave' });
    const attacker = makeClient();
    await attacker.call('GET', '/');
    let lastStatus = 0;
    for (let i = 0; i < 5; i++) {
      const attempt = await attacker.call('POST', '/api/login',
        { username: 'dave', password: 'guesspassword' + i });
      lastStatus = attempt.status;
    }
    check('repeated failures rejected', lastStatus === 401);
    const locked = await attacker.call('POST', '/api/login',
      { username: 'dave', password: 'davepassword' });
    check('account locked after failures', locked.status === 429);

    // Stored data checks: real SQLite file, encrypted fields, PBKDF2.
    const rawBytes = fs.readFileSync(dataFile);
    check('data file is sqlite', rawBytes.subarray(0, 15).toString() ===
      'SQLite format 3');
    const rawAll = Buffer.concat([rawBytes,
      fs.existsSync(dataFile + '-wal') ? fs.readFileSync(dataFile + '-wal')
                                        : Buffer.alloc(0)]);
    check('password not stored in plaintext', !rawAll.includes('alicepassword'));
    check('raw session token not stored', !rawAll.includes(aliceToken));
    check('webhook token not stored in plaintext', !rawAll.includes(webhookToken));
    const { DatabaseSync } = require('node:sqlite');
    const sqlDb = new DatabaseSync(dataFile, { readOnly: true });
    const tableNames = sqlDb.prepare(
      "SELECT name FROM sqlite_master WHERE type='table'").all()
      .map(r => r.name);
    check('sql tables exist', ['users', 'sessions', 'channels',
      'channel_members', 'messages', 'reactions', 'message_attachments',
      'pins', 'saved_messages', 'polls', 'poll_options', 'poll_votes',
      'reminders', 'scheduled', 'webhooks', 'files', 'reads', 'audit',
      'invites', 'tasks', 'events', 'canvas', 'custom_emoji']
      .every(t => tableNames.includes(t)));
    const journalMode = sqlDb.prepare('PRAGMA journal_mode').get();
    check('wal mode on', Object.values(journalMode)[0] === 'wal');
    const aliceRow = sqlDb.prepare(
      'SELECT * FROM users WHERE username_index IS NOT NULL').all()
      .find(r => {
        const expected = crypto.pbkdf2Sync('alicepassword',
          Buffer.from(r.salt || '', 'hex'), r.iterations || 1, 32, 'sha256')
          .toString('hex');
        return expected === r.pass_hash;
      });
    check('PBKDF2-HMAC-SHA256 hash verifies in sql', !!aliceRow);
    check('high PBKDF2 iteration count', aliceRow.iterations >= 600000);
    check('username stored encrypted', !!aliceRow &&
      !String(aliceRow.username_enc).includes('alice') &&
      String(aliceRow.username_index).length === 64);
    const messageRows = sqlDb.prepare('SELECT text_enc FROM messages').all();
    check('message text stored encrypted',
      messageRows.every(r => !String(r.text_enc).includes('hello from alice')));
    sqlDb.close();
    const mode = fs.statSync(dataFile).mode & 0o777;
    check('data file permissions 0600', mode === 0o600);
    check('audit log has no passwords', !serverLog.includes('alicepassword') &&
      !serverLog.includes(aliceToken));

    const logout = await alice.call('POST', '/api/logout', {});
    check('logout works', logout.status === 200);
    const afterLogout = await fetch(BASE + '/api/me', {
      headers: { Cookie: 'hacko_session=' + aliceToken }
    });
    check('session invalid after logout', afterLogout.status === 401);

    // Old data file (no new fields) still loads.
    const legacyFile = path.join(os.tmpdir(), 'hacko-cpp-legacy-' + Date.now() + '.json');
    const legacySalt = crypto.randomBytes(16);
    const legacyHash = crypto.pbkdf2Sync('legacypassword', legacySalt, 600000, 32, 'sha256');
    fs.writeFileSync(legacyFile, JSON.stringify({
      users: [
        { id: 'u_hacko', username: 'hacko', displayName: 'Hacko', status: '',
          salt: '', passHash: '', iterations: 600000, bot: true, created: 1 },
        { id: 'u_legacy', username: 'legacy', displayName: 'Legacy', status: '',
          salt: legacySalt.toString('hex'), passHash: legacyHash.toString('hex'),
          iterations: 600000, bot: false, created: 2 }
      ],
      channels: [
        { id: 'c_general', name: 'general', topic: 'General', createdBy: 'u_hacko', created: 1 }
      ],
      messages: [
        { id: 'm_old', room: 'c_general', authorId: 'u_hacko', text: 'old hello',
          ts: 3, parentId: null, edited: false, deleted: false, reactions: {} }
      ],
      sessions: [],
      reads: {}
    }));
    const legacyBase = 'http://127.0.0.1:3459';
    const legacyServer = spawn('./hacko-server', [], {
      cwd: __dirname,
      env: Object.assign({}, process.env, {
        PORT: '3459', DATA_FILE: legacyFile, HOST: '127.0.0.1',
        UPLOAD_DIR: uploadDir
      }),
      stdio: ['ignore', 'pipe', 'pipe']
    });
    try {
      await waitForServer(legacyBase);
      const legacy = makeClient(legacyBase);
      await legacy.call('GET', '/');
      const legacyLogin = await legacy.call('POST', '/api/login',
        { username: 'legacy', password: 'legacypassword' });
      check('old data file user can log in', legacyLogin.status === 200);
      check('old data first user becomes admin', legacyLogin.data.me.admin === true);
      const legacyChan = legacyLogin.data.channels.find(c => c.id === 'c_general');
      check('old channel counts as joined', !!legacyChan && legacyChan.joined === true &&
        legacyChan.private === false);
      check('old data defaults for saved and profile',
        Array.isArray(legacyLogin.data.saved) && legacyLogin.data.me.bio === '' &&
        legacyLogin.data.me.dnd === false);
      const legacyPost = await legacy.call('POST', '/api/messages',
        { room: 'c_general', text: 'posting after upgrade' });
      check('old data user can post', legacyPost.status === 201);
      const legacyHistory = await legacy.call('GET', '/api/messages?room=c_general');
      check('old messages keep defaults',
        legacyHistory.data.messages.some(m => m.text === 'old hello' &&
          m.type === 'text' && m.pinned === false && Array.isArray(m.seenBy)));
    } finally {
      legacyServer.kill();
      const legacyDb = legacyFile.replace(/\.json$/, '.db');
      check('legacy json imported into sqlite db',
        fs.existsSync(legacyDb) &&
        fs.readFileSync(legacyDb).subarray(0, 15).toString() ===
          'SQLite format 3');
      for (const suffix of ['', '-wal', '-shm', '.key']) {
        try { fs.unlinkSync(legacyDb + suffix); } catch (e) {}
      }
      try { fs.unlinkSync(legacyFile); } catch (e) {}
    }
    // Restart with the same key: data and login survive.
    server.kill();
    await sleep(400);
    const restarted = spawn('./hacko-server', [], {
      cwd: __dirname,
      env: Object.assign({}, process.env, {
        PORT: String(PORT), DATA_FILE: dataFile, HOST: '127.0.0.1',
        UPLOAD_DIR: uploadDir, HACKO_ENCRYPTION_KEY: ENC_KEY }),
      stdio: ['ignore', 'pipe', 'pipe']
    });
    try {
      await waitForServer();
      const afterRestart = makeClient();
      await afterRestart.call('GET', '/');
      const restartLogin = await afterRestart.call('POST', '/api/login',
        { username: 'alice', password: 'alicepassword' });
      check('login works after restart', restartLogin.status === 200 &&
        restartLogin.data.me.username === 'alice' &&
        restartLogin.data.me.email === 'alice@example.com');
      const restartHistory = await afterRestart.call('GET',
        '/api/messages?room=' + encodeURIComponent(room));
      check('messages survive restart', restartHistory.data.messages.some(
        m => m.text === 'thread root edited xyz'));
    } finally {
      restarted.kill();
      await sleep(300);
    }
    // Wrong key refuses to start and leaves the database alone.
    const sizeBeforeWrongKey = fs.statSync(dataFile).size;
    const wrongKey = spawn('./hacko-server', [], {
      cwd: __dirname,
      env: Object.assign({}, process.env, {
        PORT: String(PORT), DATA_FILE: dataFile, HOST: '127.0.0.1',
        UPLOAD_DIR: uploadDir,
        HACKO_ENCRYPTION_KEY: Array.from({ length: 32 },
          (_, i) => (255 - i).toString(16).padStart(2, '0')).join('') }),
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let wrongKeyLog = '';
    wrongKey.stderr.on('data', d => { wrongKeyLog += d; });
    const wrongKeyExit = await new Promise(resolve => {
      const timer = setTimeout(() => { wrongKey.kill(); resolve(null); }, 8000);
      wrongKey.on('exit', code => { clearTimeout(timer); resolve(code); });
    });
    check('wrong key server refuses to start', wrongKeyExit !== 0 &&
      wrongKeyExit !== null && wrongKeyLog.includes('wrong encryption key'));
    check('wrong key leaves database in place',
      fs.existsSync(dataFile) && fs.statSync(dataFile).size >= sizeBeforeWrongKey - 4096);
    // Invalid key refuses too.
    const badKey = spawn('./hacko-server', [], {
      cwd: __dirname,
      env: Object.assign({}, process.env, {
        PORT: String(PORT), DATA_FILE: dataFile, HOST: '127.0.0.1',
        UPLOAD_DIR: uploadDir, HACKO_ENCRYPTION_KEY: 'short' }),
      stdio: ['ignore', 'pipe', 'pipe']
    });
    const badKeyExit = await new Promise(resolve => {
      const timer = setTimeout(() => { badKey.kill(); resolve(null); }, 8000);
      badKey.on('exit', code => { clearTimeout(timer); resolve(code); });
    });
    check('invalid key server refuses to start',
      badKeyExit !== 0 && badKeyExit !== null);

    // Base64 form of the same key also opens the database.
    const b64KeyServer = spawn('./hacko-server', [], {
      cwd: __dirname,
      env: Object.assign({}, process.env, {
        PORT: String(PORT), DATA_FILE: dataFile, HOST: '127.0.0.1',
        UPLOAD_DIR: uploadDir,
        HACKO_ENCRYPTION_KEY: Buffer.from(ENC_KEY, 'hex').toString('base64') }),
      stdio: ['ignore', 'pipe', 'pipe']
    });
    try {
      await waitForServer();
      const b64Client = makeClient();
      await b64Client.call('GET', '/');
      const b64Login = await b64Client.call('POST', '/api/login',
        { username: 'alice', password: 'alicepassword' });
      check('base64 encryption key works', b64Login.status === 200);
    } finally {
      b64KeyServer.kill();
      await sleep(300);
    }

    // Migration: legacy data-cpp.json next to a fresh .db, generated key file.
    const migrateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-migrate-'));
    const migrateSalt = crypto.randomBytes(16);
    const migrateHash = crypto.pbkdf2Sync('migratepassword', migrateSalt,
      600000, 32, 'sha256');
    fs.writeFileSync(path.join(migrateDir, 'data-cpp.json'), JSON.stringify({
      users: [
        { id: 'u_hacko', username: 'hacko', displayName: 'Hacko', status: '',
          salt: '', passHash: '', iterations: 600000, bot: true, created: 1 },
        { id: 'u_migrate', username: 'migrateuser', displayName: 'Migrate',
          status: '', salt: migrateSalt.toString('hex'),
          passHash: migrateHash.toString('hex'), iterations: 600000,
          bot: false, created: 2 }
      ],
      channels: [
        { id: 'c_general', name: 'general', topic: 'General',
          createdBy: 'u_hacko', created: 1 }
      ],
      messages: [
        { id: 'm_mig', room: 'c_general', authorId: 'u_hacko',
          text: 'migrated hello xyz', ts: 3, parentId: null, edited: false,
          deleted: false, reactions: {} }
      ],
      sessions: [], reads: {}
    }));
    const migrateDb = path.join(migrateDir, 'hacko.db');
    const migrateEnv = Object.assign({}, process.env, {
      PORT: '3460', DATA_FILE: migrateDb, HOST: '127.0.0.1',
      UPLOAD_DIR: uploadDir });
    delete migrateEnv.HACKO_ENCRYPTION_KEY;
    const migrateBase = 'http://127.0.0.1:3460';
    let migrateServer = spawn('./hacko-server', [],
      { cwd: __dirname, env: migrateEnv, stdio: ['ignore', 'pipe', 'pipe'] });
    try {
      await waitForServer(migrateBase);
      const migrateClient = makeClient(migrateBase);
      await migrateClient.call('GET', '/');
      const migrateLogin = await migrateClient.call('POST', '/api/login',
        { username: 'migrateuser', password: 'migratepassword' });
      check('migration from data-cpp.json login works',
        migrateLogin.status === 200);
      const migrateHistory = await migrateClient.call('GET',
        '/api/messages?room=c_general');
      check('migration keeps old messages', migrateHistory.data.messages.some(
        m => m.text === 'migrated hello xyz'));
      check('migration creates sqlite db',
        fs.readFileSync(migrateDb).subarray(0, 15).toString() ===
          'SQLite format 3');
      check('generated key file is 0600',
        fs.existsSync(migrateDb + '.key') &&
        (fs.statSync(migrateDb + '.key').mode & 0o777) === 0o600);
      migrateServer.kill();
      await sleep(300);
      migrateServer = spawn('./hacko-server', [],
        { cwd: __dirname, env: migrateEnv, stdio: ['ignore', 'pipe', 'pipe'] });
      await waitForServer(migrateBase);
      const migrateClient2 = makeClient(migrateBase);
      await migrateClient2.call('GET', '/');
      const migrateLogin2 = await migrateClient2.call('POST', '/api/login',
        { username: 'migrateuser', password: 'migratepassword' });
      check('generated key file reused after restart',
        migrateLogin2.status === 200);
    } finally {
      migrateServer.kill();
      try { fs.rmSync(migrateDir, { recursive: true, force: true }); } catch (e) {}
    }
  } finally {
    server.kill();
    for (const suffix of ['', '-wal', '-shm', '.key']) {
      try { fs.unlinkSync(dataFile + suffix); } catch (e) {}
    }
    try { fs.rmSync(uploadDir, { recursive: true, force: true }); } catch (e) {}
  }

  console.log('\n' + passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
