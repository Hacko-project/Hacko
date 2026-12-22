const { spawn, execFileSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const PORT = 3458;
const BASE = 'http://127.0.0.1:' + PORT;
const dataFile = path.join(os.tmpdir(), 'hacko-cpp-test-' + Date.now() + '.json');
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

async function main() {
  try {
    execFileSync('make', [], { cwd: __dirname, stdio: 'inherit' });
  } catch (e) {
    execFileSync('g++', ['-O2', '-std=c++17', '-pthread', '-Wall', '-Wextra',
      '-o', 'hacko-server', 'hacko-server.cpp'], { cwd: __dirname, stdio: 'inherit' });
  }
  const server = spawn('./hacko-server', [], {
    cwd: __dirname,
    env: Object.assign({}, process.env, { PORT: String(PORT), DATA_FILE: dataFile, HOST: '127.0.0.1', UPLOAD_DIR: uploadDir }),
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
    for (const name of ['api', 'state', 'render', 'messages', 'composer', 'modals', 'search', 'app']) {
      const js = await alice.call('GET', '/js/' + name + '.js');
      check('static /js/' + name + '.js served as javascript',
        js.status === 200 && (js.headers.get('content-type') || '').includes('javascript'));
      allJs += js.text;
    }
    check('frontend has search overlay and theme toggle',
      allJs.includes('openSearch') &&
      allJs.includes('hacko-theme') && allJs.includes('renderText'));
    let allCss = '';
    for (const name of ['base', 'layout', 'messages', 'modals']) {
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
    check('permissions policy header', (home.headers.get('permissions-policy') || '').includes('camera=()'));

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

    const put = await rawRequest('PUT', '/api/messages', { 'Content-Length': '2' }, '{}');
    check('method whitelist rejects PUT', put.status === 405);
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

    // Stored data checks.
    const raw = fs.readFileSync(dataFile, 'utf8');
    check('password not stored in plaintext', !raw.includes('alicepassword'));
    check('raw session token not stored', !raw.includes(aliceToken));
    const stored = JSON.parse(raw);
    const storedAlice = stored.users.find(u => u.username === 'alice');
    const expected = crypto.pbkdf2Sync('alicepassword',
      Buffer.from(storedAlice.salt, 'hex'), storedAlice.iterations, 32, 'sha256')
      .toString('hex');
    check('PBKDF2-HMAC-SHA256 hash verifies', expected === storedAlice.passHash);
    check('high PBKDF2 iteration count', storedAlice.iterations >= 600000);
    const mode = fs.statSync(dataFile).mode & 0o777;
    check('data file permissions 0600', mode === 0o600);
    check('webhook token not stored in plaintext', !raw.includes(webhookToken));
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
      try { fs.unlinkSync(legacyFile); } catch (e) {}
    }
  } finally {
    server.kill();
    try { fs.unlinkSync(dataFile); } catch (e) {}
    try { fs.rmSync(uploadDir, { recursive: true, force: true }); } catch (e) {}
  }

  console.log('\n' + passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
