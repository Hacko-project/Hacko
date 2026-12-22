const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const PORT = 3457;
const BASE = 'http://localhost:' + PORT;
const dataFile = path.join(os.tmpdir(), 'hacko-test-' + Date.now() + '.db');
const uploadDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-node-uploads-'));

let passed = 0;
let failed = 0;
function check(name, condition) {
  if (condition) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}

let anonCookie = '';
async function getAnonCookie() {
  if (anonCookie) return anonCookie;
  const res = await fetch(BASE + '/');
  await res.text();
  anonCookie = (res.headers.getSetCookie() || [])
    .map(c => c.split(';')[0]).join('; ');
  return anonCookie;
}
async function call(method, route, cookie, body) {
  if (!cookie && method !== 'GET') cookie = await getAnonCookie();
  const csrf = cookie &&
    (cookie.match(/hacko_csrf=([a-f0-9]{64})/) || [])[1];
  const res = await fetch(BASE + route, {
    method,
    headers: Object.assign({ 'Content-Type': 'application/json' },
      cookie ? { Cookie: cookie } : {},
      csrf && method !== 'GET' ? { 'X-CSRF-Token': csrf } : {}),
    body: body ? JSON.stringify(body) : undefined
  });
  let data = {};
  try { data = await res.json(); } catch (e) {}
  return {
    status: res.status, data,
    setCookie: res.headers.get('set-cookie') || '',
    setCookies: res.headers.getSetCookie ? res.headers.getSetCookie() : []
  };
}

function cookieFrom(result) {
  if (result.setCookies && result.setCookies.length)
    return result.setCookies.map(c => c.split(';')[0]).join('; ');
  return result.setCookie.split(';')[0];
}
function startServer(port, env) {
  return spawn('node', ['server.js'], {
    cwd: __dirname,
    env: Object.assign({}, process.env, { PORT: String(port) }, env),
    stdio: ['ignore', 'pipe', 'pipe']
  });
}
function waitExit(proc, timeoutMs) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(null), timeoutMs || 5000);
    proc.on('exit', (code) => { clearTimeout(timer); resolve(code); });
  });
}
function totpNow(secret) {
  const crypto = require('crypto');
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0; let value = 0; const bytes = [];
  for (const ch of secret) {
    value = (value << 5) | alphabet.indexOf(ch); bits += 5;
    if (bits >= 8) { bytes.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const hash = crypto.createHmac('sha1', Buffer.from(bytes))
    .update(buf).digest();
  const offset = hash[hash.length - 1] & 15;
  const code = ((hash[offset] & 127) << 24) | (hash[offset + 1] << 16) |
    (hash[offset + 2] << 8) | hash[offset + 3];
  return String(code % 1000000).padStart(6, '0');
}

function waitForServer(port) {
  const base = 'http://localhost:' + (port || PORT);
  return new Promise((resolve, reject) => {
    let tries = 0;
    const attempt = async () => {
      try {
        await fetch(base + '/');
        resolve();
      } catch (e) {
        if (++tries > 50) reject(new Error('server did not start'));
        else setTimeout(attempt, 100);
      }
    };
    attempt();
  });
}

async function main() {
  let server = startServer(PORT,
    { DATA_FILE: dataFile, UPLOAD_DIR: uploadDir });
  try {
    await waitForServer();

    const home = await fetch(BASE + '/');
    const homeText = await home.text();
    check('serves index page', home.status === 200 && homeText.includes('Hacko'));

    const alice = await call('POST', '/api/signup', null, { username: 'alice', password: 'alicepass', displayName: 'Alice' });
    check('alice signs up', alice.status === 201);
    check('seed channels exist', alice.data.channels.some(c => c.name === 'general'));
    const aliceCookie = cookieFrom(alice);

    const bob = await call('POST', '/api/signup', null, { username: 'bob', password: 'bobpass', displayName: 'Bob' });
    check('bob signs up', bob.status === 201);
    const bobCookie = cookieFrom(bob);

    const badLogin = await call('POST', '/api/login', null, { username: 'alice', password: 'wrong' });
    check('wrong password rejected', badLogin.status === 401);

    const login = await call('POST', '/api/login', null, { username: 'alice', password: 'alicepass' });
    check('alice logs in', login.status === 200);

    const ssePromise = new Promise(async (resolve) => {
      const res = await fetch(BASE + '/api/events', { headers: { Cookie: bobCookie } });
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      const timeout = setTimeout(() => resolve(null), 4000);
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        if (buffer.includes('event: message') && buffer.includes('hello from alice')) {
          clearTimeout(timeout);
          reader.cancel();
          resolve(buffer);
          break;
        }
      }
    });
    await new Promise(r => setTimeout(r, 300));

    const created = await call('POST', '/api/channels', aliceCookie, { name: 'test-channel', topic: 'testing' });
    check('alice creates channel', created.status === 201);
    const room = created.data.channel.id;

    const posted = await call('POST', '/api/messages', aliceCookie, { room, text: 'hello from alice' });
    check('alice posts message', posted.status === 201);
    const msgId = posted.data.message.id;

    const sseData = await ssePromise;
    check('bob receives message over SSE', !!sseData);

    const history = await call('GET', '/api/messages?room=' + encodeURIComponent(room), bobCookie);
    check('bob reads history', history.data.messages.some(m => m.text === 'hello from alice'));
    const bobJoin = await call('POST', '/api/channels/' + room + '/join', bobCookie, {});
    check('bob joins channel', bobJoin.status === 200 && bobJoin.data.channel.joined === true);

    const bobState = await call('GET', '/api/me', bobCookie);
    const chanState = bobState.data.channels.find(c => c.id === room);
    check('unread badge counts for bob', chanState && chanState.unread >= 1);

    const reacted = await call('POST', '/api/messages/' + msgId + '/react', bobCookie, { emoji: '👍' });
    check('bob reacts', reacted.status === 200 && (reacted.data.message.reactions['👍'] || []).length === 1);
    const unreacted = await call('POST', '/api/messages/' + msgId + '/react', bobCookie, { emoji: '👍' });
    check('reaction toggles off', !(unreacted.data.message.reactions['👍'] || []).length);

    const reply = await call('POST', '/api/messages', bobCookie, { room, text: 'thread reply here', parentId: msgId });
    check('bob replies in thread', reply.status === 201 && reply.data.message.parentId === msgId);
    const thread = await call('GET', '/api/messages?room=' + encodeURIComponent(room) + '&parentId=' + msgId, aliceCookie);
    check('thread loads parent and reply', thread.data.messages.length === 2);

    const edited = await call('PATCH', '/api/messages/' + msgId, aliceCookie, { text: 'hello from alice, edited' });
    check('alice edits own message', edited.status === 200 && edited.data.message.edited);
    const editOthers = await call('PATCH', '/api/messages/' + msgId, bobCookie, { text: 'hijack' });
    check('bob cannot edit alice message', editOthers.status === 403);

    const search = await call('GET', '/api/search?q=' + encodeURIComponent('thread reply'), aliceCookie);
    check('search finds message', search.data.results.some(r => r.text === 'thread reply here'));

    const aliceId = alice.data.me.id;
    const bobId = bob.data.me.id;
    const dmRoom = 'dm.' + [aliceId, bobId].sort().join('.');
    const dm = await call('POST', '/api/messages', aliceCookie, { room: dmRoom, text: 'private hello' });
    check('alice DMs bob', dm.status === 201);
    const dmHistory = await call('GET', '/api/messages?room=' + encodeURIComponent(dmRoom), bobCookie);
    check('bob reads DM', dmHistory.data.messages.some(m => m.text === 'private hello'));

    const typing = await call('POST', '/api/typing', aliceCookie, { room });
    check('typing endpoint works', typing.status === 200);

    const deleted = await call('DELETE', '/api/messages/' + msgId, aliceCookie);
    check('alice deletes own message', deleted.status === 200 && deleted.data.message.deleted);

    const read = await call('POST', '/api/read', bobCookie, { room });
    check('mark read works', read.status === 200);

    // New features (Node parity).
    const aliceMe = await call('GET', '/api/me', aliceCookie);
    check('first user is admin', aliceMe.data.me.admin === true);
    check('me has saved, reminders, scheduled',
      Array.isArray(aliceMe.data.saved) &&
      Array.isArray(aliceMe.data.reminders) &&
      Array.isArray(aliceMe.data.scheduled));
    const jsRes = await fetch(BASE + '/js/app.js');
    check('static js served', jsRes.status === 200 &&
      (jsRes.headers.get('content-type') || '').includes('javascript'));
    const cssRes = await fetch(BASE + '/css/base.css');
    check('static css served', cssRes.status === 200 &&
      (cssRes.headers.get('content-type') || '').includes('text/css'));
    const oldJs = await fetch(BASE + '/app.js');
    const oldCss = await fetch(BASE + '/style.css');
    check('old static paths not served', oldJs.status === 404 && oldCss.status === 404);
    const traversal = await fetch(BASE + '/../server.js');
    check('traversal does not leak source',
      !(await traversal.text()).includes('createServer'));

    const priv = await call('POST', '/api/channels', aliceCookie,
      { name: 'secret-room', private: true, memberIds: [bobId] });
    check('private channel created', priv.status === 201 &&
      priv.data.channel.private === true && priv.data.channel.memberCount === 2);
    const privRoom = priv.data.channel.id;
    const privMsg = await call('POST', '/api/messages', aliceCookie,
      { room: privRoom, text: 'node secret' });
    check('member posts in private channel', privMsg.status === 201);
    const carol = await call('POST', '/api/signup', null,
      { username: 'carol', password: 'carolpass', displayName: 'Carol' });
    const carolCookie = cookieFrom(carol);
    const carolMe = await call('GET', '/api/me', carolCookie);
    check('private channel hidden from non-member',
      !carolMe.data.channels.some(c => c.id === privRoom));
    const carolRead = await call('GET',
      '/api/messages?room=' + encodeURIComponent(privRoom), carolCookie);
    check('non-member cannot read private channel', carolRead.status === 403);
    const carolSearch = await call('GET',
      '/api/search?q=' + encodeURIComponent('node secret'), carolCookie);
    check('search hides private channel', carolSearch.data.results.length === 0);
    const openChan = await call('POST', '/api/channels', aliceCookie,
      { name: 'open-room' });
    const openRoom = openChan.data.channel.id;
    const carolPost = await call('POST', '/api/messages', carolCookie,
      { room: openRoom, text: 'not joined' });
    check('non-member cannot post to public channel', carolPost.status === 403);
    await call('POST', '/api/channels/' + openRoom + '/join', carolCookie, {});
    const carolPost2 = await call('POST', '/api/messages', carolCookie,
      { room: openRoom, text: 'joined now' });
    check('joined member can post', carolPost2.status === 201);
    await call('PATCH', '/api/channels/' + openRoom, aliceCookie, { archived: true });
    const archPost = await call('POST', '/api/messages', carolCookie,
      { room: openRoom, text: 'archived' });
    check('archived channel blocks posting', archPost.status === 403);
    await call('PATCH', '/api/channels/' + openRoom, aliceCookie, { archived: false });

    const pinMsg = await call('POST', '/api/messages', aliceCookie,
      { room, text: 'pin me node' });
    const pinId = pinMsg.data.message.id;
    await call('POST', '/api/messages/' + pinId + '/pin', bobCookie, { pinned: true });
    const pins = await call('GET', '/api/pins?room=' + encodeURIComponent(room),
      aliceCookie);
    check('pin and pins list', pins.data.messages.some(m => m.id === pinId));
    await call('POST', '/api/messages/' + pinId + '/save', bobCookie, { saved: true });
    const saved = await call('GET', '/api/saved', bobCookie);
    check('save and saved list', saved.data.messages.some(m => m.id === pinId));

    const poll = await call('POST', '/api/polls', aliceCookie,
      { room, question: 'Tea or coffee?', options: ['Tea', 'Coffee'] });
    check('poll created', poll.status === 201 && poll.data.message.type === 'poll');
    const vote = await call('POST',
      '/api/polls/' + poll.data.message.id + '/vote', bobCookie, { option: 1 });
    check('poll vote counted',
      vote.data.message.poll.options[1].count === 1);
    const forwarded = await call('POST',
      '/api/messages/' + pinId + '/forward', bobCookie, { room: 'c_general' });
    check('forward works', forwarded.status === 201 &&
      forwarded.data.message.forwardedFrom.authorName === 'Alice');

    const profile = await call('PATCH', '/api/profile', bobCookie, {
      bio: 'Node bio', timezone: 'Australia/Melbourne', dnd: true,
      statusEmoji: '🔥', avatarColor: '#111111'
    });
    check('profile fields and DND', profile.status === 200 &&
      profile.data.me.bio === 'Node bio' && profile.data.me.dnd === true);
    const badColor = await call('PATCH', '/api/profile', bobCookie,
      { avatarColor: 'red' });
    check('bad avatar colour rejected', badColor.status === 400);

    const pngB64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=';
    const upload = await call('POST', '/api/upload', aliceCookie,
      { name: 'pic.png', type: 'image/png', dataBase64: pngB64 });
    check('upload works', upload.status === 201 && upload.data.file.image === true);
    const attach = await call('POST', '/api/messages', aliceCookie,
      { room: privRoom, text: 'pic', attachments: [upload.data.file.id] });
    check('attachment posts', attach.status === 201 &&
      attach.data.message.attachments.length === 1);
    const fileRes = await fetch(BASE + upload.data.file.url,
      { headers: { Cookie: bobCookie } });
    check('member downloads file', fileRes.status === 200 &&
      (fileRes.headers.get('content-security-policy') || '')
        .includes("default-src 'none'"));
    const carolFile = await call('GET', upload.data.file.url, carolCookie);
    check('non-member cannot download private file', carolFile.status === 404);
    const exe = await call('POST', '/api/upload', aliceCookie,
      { name: 'evil.exe', dataBase64: pngB64 });
    check('bad upload type rejected', exe.status === 400);

    const hook = await call('POST', '/api/channels/' + room + '/webhooks',
      aliceCookie, { name: 'CI' });
    check('webhook created', hook.status === 201 && !!hook.data.webhook.token);
    const hookPost = await fetch(BASE + hook.data.webhook.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Hacko-Token': hook.data.webhook.token
      },
      body: JSON.stringify({ text: 'webhook hello' })
    });
    check('webhook posts', hookPost.status === 201);
    const hookBad = await fetch(BASE + hook.data.webhook.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Hacko-Token': 'wrong' },
      body: JSON.stringify({ text: 'nope' })
    });
    check('webhook bad token rejected', hookBad.status === 401);

    const scheduled = await call('POST', '/api/messages', aliceCookie,
      { room, text: 'node scheduled', sendAt: Date.now() + 1100 });
    check('scheduled accepted', scheduled.status === 201 &&
      !!scheduled.data.scheduled);
    const reminder = await call('POST', '/api/reminders', bobCookie,
      { messageId: pinId, seconds: 1 });
    check('reminder created', reminder.status === 201);
    await new Promise(r => setTimeout(r, 1700));
    const history2 = await call('GET',
      '/api/messages?room=' + encodeURIComponent(room), aliceCookie);
    check('scheduled delivered',
      history2.data.messages.some(m => m.text === 'node scheduled'));
    const remindersAfter = await call('GET', '/api/reminders', bobCookie);
    check('reminder fired and cleared', remindersAfter.data.reminders.length === 0);

    const bobMsg = await call('POST', '/api/messages', bobCookie,
      { room, text: 'delete me admin' });
    const adminDelete = await call('DELETE',
      '/api/messages/' + bobMsg.data.message.id, aliceCookie);
    check('admin deletes other message', adminDelete.status === 200 &&
      adminDelete.data.message.deleted === true);
    const auditRes = await call('GET', '/api/admin/audit', aliceCookie);
    check('admin audit works', auditRes.status === 200 &&
      auditRes.data.events.length > 0);
    const bobAudit = await call('GET', '/api/admin/audit', bobCookie);
    check('non-admin audit blocked', bobAudit.status === 403);

    const dmSeen = await call('POST', '/api/messages', aliceCookie,
      { room: dmRoom, text: 'seen node' });
    await call('POST', '/api/read', bobCookie, { room: dmRoom });
    const dmHist = await call('GET',
      '/api/messages?room=' + encodeURIComponent(dmRoom), aliceCookie);
    const seenMsg = dmHist.data.messages.find(m => m.id === dmSeen.data.message.id);
    check('DM read receipt', !!seenMsg && seenMsg.seenBy.includes(bobId));

    // CSRF and Origin enforcement.
    const noCsrf = await fetch(BASE + '/api/messages', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: aliceCookie },
      body: JSON.stringify({ room, text: 'no csrf' })
    });
    check('missing CSRF header rejected', noCsrf.status === 403);
    const aliceCsrf = (aliceCookie.match(/hacko_csrf=([a-f0-9]{64})/) || [])[1];
    const badOrigin = await fetch(BASE + '/api/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json', Cookie: aliceCookie,
        'X-CSRF-Token': aliceCsrf, Origin: 'https://evil.example'
      },
      body: JSON.stringify({ room, text: 'bad origin' })
    });
    check('bad Origin rejected', badOrigin.status === 403);

    const health = await fetch(BASE + '/api/health');
    const healthData = await health.json();
    check('health endpoint', health.status === 200 && healthData.ok === true);
    const metrics = await call('GET', '/api/metrics', aliceCookie);
    check('admin metrics', metrics.status === 200 && metrics.data.users >= 3);
    const bobMetrics = await call('GET', '/api/metrics', bobCookie);
    check('non-admin metrics blocked', bobMetrics.status === 403);

    const secretMsg = await call('POST', '/api/messages', aliceCookie,
      { room, text: 'zxqsecretmessagewobble' });
    check('secret message posted', secretMsg.status === 201);
    const quoted = await call('POST', '/api/messages', bobCookie,
      { room, text: 'quoting that', quoteId: secretMsg.data.message.id });
    check('quote works', quoted.status === 201 &&
      quoted.data.message.quoteId === secretMsg.data.message.id &&
      quoted.data.message.quote.text === 'zxqsecretmessagewobble');

    const profile2 = await call('PATCH', '/api/profile', bobCookie, {
      email: 'bob@example.com', pronouns: 'he/him',
      links: ['https://example.com/bob'], presence: 'away'
    });
    check('profile email pronouns links presence', profile2.status === 200 &&
      profile2.data.me.email === 'bob@example.com' &&
      profile2.data.me.pronouns === 'he/him' &&
      profile2.data.me.links.length === 1 &&
      profile2.data.me.presence === 'away' &&
      profile2.data.me.role === 'member' &&
      profile2.data.me.banned === false);
    const presence = await call('POST', '/api/presence', bobCookie,
      { presence: 'busy' });
    check('presence endpoint', presence.status === 200 &&
      presence.data.me.presence === 'busy');
    await call('POST', '/api/presence', bobCookie, { presence: 'online' });

    const chanPatch = await call('PATCH', '/api/channels/' + room, aliceCookie, {
      description: 'A test place', category: 'Testing',
      slowModeSec: 0, readOnly: false
    });
    check('channel new fields', chanPatch.status === 200 &&
      chanPatch.data.channel.description === 'A test place' &&
      chanPatch.data.channel.category === 'Testing');
    const browse = await call('GET', '/api/channels/browse', carolCookie);
    check('channel browse hides private', browse.status === 200 &&
      browse.data.channels.some(c => c.name === 'general') &&
      !browse.data.channels.some(c => c.id === privRoom));
    const stats = await call('GET', '/api/channels/' + room + '/stats',
      aliceCookie);
    check('channel stats', stats.status === 200 &&
      stats.data.messageCount > 0 && stats.data.memberCount >= 2);
    await call('POST', '/api/channels/' + room + '/star', bobCookie,
      { starred: true });
    await call('POST', '/api/channels/' + room + '/mute', bobCookie,
      { muted: true, notifyLevel: 'mentions' });
    const bobMe2 = await call('GET', '/api/me', bobCookie);
    const bobChan = bobMe2.data.channels.find(c => c.id === room);
    check('channel star mute notify', bobChan.starred === true &&
      bobChan.muted === true && bobChan.notifyLevel === 'mentions');
    const roomMute = await call('POST', '/api/rooms/mute', bobCookie,
      { room: dmRoom, muted: true, notifyLevel: 'none' });
    check('rooms mute', roomMute.status === 200 &&
      roomMute.data.pref.muted === true);

    // Slow mode and read only enforcement.
    await call('PATCH', '/api/channels/' + room, aliceCookie,
      { slowModeSec: 60 });
    const slowFirst = await call('POST', '/api/messages', bobCookie,
      { room, text: 'slow first' });
    const slowSecond = await call('POST', '/api/messages', bobCookie,
      { room, text: 'slow second' });
    check('slow mode enforced', slowFirst.status === 201 &&
      slowSecond.status === 429);
    await call('PATCH', '/api/channels/' + room, aliceCookie,
      { slowModeSec: 0, readOnly: true });
    const roBob = await call('POST', '/api/messages', bobCookie,
      { room, text: 'read only bob' });
    const roAlice = await call('POST', '/api/messages', aliceCookie,
      { room, text: 'read only alice' });
    check('read only enforced', roBob.status === 403 &&
      roAlice.status === 201);
    await call('PATCH', '/api/channels/' + room, aliceCookie,
      { readOnly: false });

    // Drafts, mark unread, threads.
    const draft = await call('POST', '/api/drafts', aliceCookie,
      { room, text: 'draft text zxq' });
    check('draft saved', draft.status === 200 && !!draft.data.draft.id);
    const drafts = await call('GET', '/api/drafts', aliceCookie);
    check('drafts listed', drafts.data.drafts.some(
      d => d.text === 'draft text zxq'));
    const markUnread = await call('POST', '/api/mark-unread', bobCookie,
      { room });
    check('mark unread', markUnread.status === 200 &&
      markUnread.data.unread >= 1);
    await call('POST', '/api/read', bobCookie, { room });
    const parent2 = await call('POST', '/api/messages', aliceCookie,
      { room, text: 'thread parent two' });
    await call('POST', '/api/messages', bobCookie,
      { room, text: 'thread child two', parentId: parent2.data.message.id });
    const threads = await call('GET', '/api/threads', aliceCookie);
    check('threads listed', threads.data.threads.some(
      t => t.message.id === parent2.data.message.id && t.replyCount === 1));
    const follow = await call('POST',
      '/api/threads/' + parent2.data.message.id + '/follow', aliceCookie,
      { followed: true });
    check('thread follow', follow.status === 200 &&
      follow.data.followed === true);

    // Search filters, around, history.
    await call('POST', '/api/messages', aliceCookie,
      { room, text: 'filtertarget https://example.com/page' });
    const searchFrom = await call('GET',
      '/api/search?q=' + encodeURIComponent('filtertarget from:alice'),
      aliceCookie);
    const searchWrongFrom = await call('GET',
      '/api/search?q=' + encodeURIComponent('filtertarget from:bob'),
      aliceCookie);
    const searchIn = await call('GET',
      '/api/search?q=filtertarget&in=test-channel&has=link', aliceCookie);
    const searchAfter = await call('GET',
      '/api/search?q=filtertarget&after=2000-01-01&before=2100-01-01',
      aliceCookie);
    check('search filters', searchFrom.data.results.length === 1 &&
      searchWrongFrom.data.results.length === 0 &&
      searchIn.data.results.length === 1 &&
      searchAfter.data.results.length === 1);
    await call('PATCH', '/api/messages/' + pinId, aliceCookie,
      { text: 'pin me node edited' });
    const msgHistory = await call('GET',
      '/api/messages/' + pinId + '/history', aliceCookie);
    check('message history', msgHistory.data.history.some(
      h => h.text === 'pin me node'));
    const around = await call('GET',
      '/api/messages/around?messageId=' + pinId, aliceCookie);
    check('messages around', around.data.messages.some(m => m.id === pinId));

    // Files list, gallery, quota.
    const fileList = await call('GET', '/api/files', aliceCookie);
    check('files list and quota', fileList.status === 200 &&
      fileList.data.files.length >= 1 &&
      fileList.data.storage.quotaBytes > 0 &&
      fileList.data.storage.usedBytes > 0);
    const gallery = await call('GET', '/api/files/gallery', aliceCookie);
    check('files gallery', gallery.data.files.every(f => f.image));

    // Poll multiple, anonymous, close.
    const poll2 = await call('POST', '/api/polls', aliceCookie, {
      room, question: 'Pick some', options: ['One', 'Two', 'Three'],
      multiple: true, anonymous: true
    });
    const vote2 = await call('POST',
      '/api/polls/' + poll2.data.message.id + '/vote', bobCookie,
      { options: [0, 2] });
    check('poll multiple anonymous', vote2.status === 200 &&
      vote2.data.message.poll.options[0].count === 1 &&
      vote2.data.message.poll.options[2].count === 1 &&
      vote2.data.message.poll.options[0].votes.length === 0 &&
      vote2.data.message.poll.anonymous === true);
    await call('POST', '/api/polls/' + poll2.data.message.id + '/close',
      aliceCookie, {});
    const voteClosed = await call('POST',
      '/api/polls/' + poll2.data.message.id + '/vote', bobCookie,
      { option: 1 });
    check('poll close blocks votes', voteClosed.status === 403);

    // Reminders repeat/snooze, scheduled repeat.
    const reminder2 = await call('POST', '/api/reminders', aliceCookie,
      { text: 'water plants', seconds: 3600, repeat: 'daily' });
    check('reminder repeat', reminder2.status === 201 &&
      reminder2.data.reminder.repeat === 'daily');
    const snoozed = await call('POST',
      '/api/reminders/' + reminder2.data.reminder.id + '/snooze',
      aliceCookie, { minutes: 30 });
    check('reminder snooze', snoozed.status === 200 &&
      snoozed.data.reminder.fireAt > Date.now());
    await call('DELETE',
      '/api/reminders/' + reminder2.data.reminder.id, aliceCookie);
    const scheduled2 = await call('POST', '/api/scheduled', aliceCookie, {
      room, text: 'weekly hello', sendAt: Date.now() + 3600000,
      repeat: 'weekly'
    });
    check('scheduled repeat', scheduled2.status === 201 &&
      scheduled2.data.scheduled.repeat === 'weekly');
    await call('DELETE',
      '/api/scheduled/' + scheduled2.data.scheduled.id, aliceCookie);

    // Blocks and mute user.
    await call('POST', '/api/block', aliceCookie,
      { userId: carol.data.me.id, blocked: true });
    const blocks = await call('GET', '/api/blocks', aliceCookie);
    check('blocks listed', blocks.data.blocks.includes(carol.data.me.id));
    const carolDmRoom = 'dm.' + [aliceId, carol.data.me.id].sort().join('.');
    const blockedDm = await call('POST', '/api/messages', carolCookie,
      { room: carolDmRoom, text: 'hello?' });
    check('block stops DM', blockedDm.status === 403);
    await call('POST', '/api/block', aliceCookie,
      { userId: carol.data.me.id, blocked: false });
    const muteUser = await call('POST', '/api/mute-user', aliceCookie,
      { userId: carol.data.me.id, muted: true });
    check('mute user', muteUser.status === 200 &&
      muteUser.data.mutedUsers.includes(carol.data.me.id));

    // Sessions, login history, export.
    const aliceSecond = await call('POST', '/api/login', null,
      { username: 'alice', password: 'alicepass' });
    const aliceSecondCookie = cookieFrom(aliceSecond);
    const sessionList = await call('GET', '/api/sessions', aliceCookie);
    check('sessions listed', sessionList.data.sessions.length >= 2 &&
      sessionList.data.sessions.some(s => s.current));
    await call('POST', '/api/sessions/revoke-others', aliceCookie, {});
    const revokedMe = await call('GET', '/api/me', aliceSecondCookie);
    check('revoke other sessions', revokedMe.status === 401);
    const aliceThird = await call('POST', '/api/login', null,
      { username: 'alice', password: 'alicepass' });
    const aliceThirdCookie = cookieFrom(aliceThird);
    const thirdSessions = await call('GET', '/api/sessions',
      aliceThirdCookie);
    const thirdId = thirdSessions.data.sessions.find(s => s.current).id;
    await call('POST', '/api/sessions/revoke', aliceCookie, { id: thirdId });
    const thirdMe = await call('GET', '/api/me', aliceThirdCookie);
    check('revoke one session', thirdMe.status === 401);
    const loginHistory = await call('GET', '/api/login-history', aliceCookie);
    check('login history', loginHistory.data.history.length >= 1 &&
      loginHistory.data.history.some(h => h.ok));
    const exported = await call('GET', '/api/export/me', aliceCookie);
    check('export me', exported.status === 200 &&
      exported.data.me.username === 'alice' &&
      exported.data.messages.length > 0);

    // TOTP for bob.
    const totpSetup = await call('POST', '/api/totp/setup', bobCookie, {});
    check('totp setup', totpSetup.status === 200 &&
      !!totpSetup.data.secret && !!totpSetup.data.otpauthUrl);
    const totpVerify = await call('POST', '/api/totp/verify', bobCookie,
      { code: totpNow(totpSetup.data.secret) });
    check('totp verify', totpVerify.status === 200);
    const loginNoTotp = await call('POST', '/api/login', null,
      { username: 'bob', password: 'bobpass' });
    check('login needs totp', loginNoTotp.status === 401 &&
      loginNoTotp.data.totpRequired === true);
    const loginTotp = await call('POST', '/api/login', null, {
      username: 'bob', password: 'bobpass',
      totp: totpNow(totpSetup.data.secret)
    });
    check('login with totp', loginTotp.status === 200);
    const totpDisable = await call('POST', '/api/totp/disable', bobCookie,
      { code: totpNow(totpSetup.data.secret) });
    check('totp disable', totpDisable.status === 200);

    // Dave: invite join, role, timeout, ban, word filter.
    const dave = await call('POST', '/api/signup', null,
      { username: 'dave', password: 'davepass', displayName: 'Dave' });
    const daveId = dave.data.me.id;
    let daveCookie = cookieFrom(dave);
    const invite = await call('POST', '/api/invites', aliceCookie,
      { channelId: privRoom, maxUses: 2 });
    check('invite created', invite.status === 201 &&
      !!invite.data.invite.code);
    const inviteJoin = await call('POST',
      '/api/invites/' + invite.data.invite.code + '/join', daveCookie, {});
    check('invite join', inviteJoin.status === 200 &&
      inviteJoin.data.channel.id === privRoom);
    const davePriv = await call('GET',
      '/api/messages?room=' + encodeURIComponent(privRoom), daveCookie);
    check('invited user reads channel',
      davePriv.data.messages.some(m => m.text === 'node secret'));
    const inviteList = await call('GET', '/api/invites', aliceCookie);
    check('invites listed', inviteList.data.invites.length >= 1);
    await call('DELETE', '/api/invites/' + invite.data.invite.code,
      aliceCookie);
    await call('POST', '/api/channels/' + room + '/join', daveCookie, {});
    const roleSet = await call('POST', '/api/admin/role', aliceCookie,
      { userId: daveId, role: 'mod' });
    check('admin role', roleSet.data.user.role === 'mod');
    await call('POST', '/api/admin/role', aliceCookie,
      { userId: daveId, role: 'member' });
    await call('POST', '/api/admin/timeout', aliceCookie,
      { userId: daveId, minutes: 5 });
    const timedOut = await call('POST', '/api/messages', daveCookie,
      { room, text: 'timed out post' });
    check('timeout blocks posting', timedOut.status === 403);
    await call('POST', '/api/admin/timeout', aliceCookie,
      { userId: daveId, minutes: 0 });
    await call('POST', '/api/admin/wordfilter', aliceCookie,
      { word: 'badwordx' });
    const filtered = await call('POST', '/api/messages', daveCookie,
      { room, text: 'this has badwordx in it' });
    check('word filter blocks', filtered.status === 400);
    await call('DELETE', '/api/admin/wordfilter', aliceCookie,
      { word: 'badwordx' });
    const unfiltered = await call('POST', '/api/messages', daveCookie,
      { room, text: 'clean post now' });
    check('word filter removed', unfiltered.status === 201);
    await call('POST', '/api/admin/ban', aliceCookie,
      { userId: daveId, banned: true });
    const bannedLogin = await call('POST', '/api/login', null,
      { username: 'dave', password: 'davepass' });
    check('banned login blocked', bannedLogin.status === 403);
    await call('POST', '/api/admin/ban', aliceCookie,
      { userId: daveId, banned: false });
    const daveBack = await call('POST', '/api/login', null,
      { username: 'dave', password: 'davepass' });
    check('unbanned login works', daveBack.status === 200);
    daveCookie = cookieFrom(daveBack);

    // Workspace, backup, channel export.
    const workspacePatch = await call('PATCH', '/api/workspace', aliceCookie,
      { name: 'Hacko Test', welcome: 'Welcome in.' });
    check('workspace patch', workspacePatch.data.workspace.name ===
      'Hacko Test');
    const workspaceGet = await call('GET', '/api/workspace', bobCookie);
    check('workspace get', workspaceGet.data.workspace.welcome ===
      'Welcome in.');
    await call('PATCH', '/api/workspace', aliceCookie, { name: 'Hacko' });
    const backup = await fetch(BASE + '/api/admin/backup',
      { headers: { Cookie: aliceCookie } });
    const backupBytes = Buffer.from(await backup.arrayBuffer());
    check('admin backup is sqlite', backup.status === 200 &&
      backupBytes.toString('ascii', 0, 15) === 'SQLite format 3' &&
      !backupBytes.includes('zxqsecretmessagewobble'));
    const chanExport = await call('GET',
      '/api/admin/channels/' + room + '/export', aliceCookie);
    check('admin channel export', chanExport.status === 200 &&
      chanExport.data.messages.length > 0);

    // Commands, autoreplies, keyword alerts.
    const command = await call('POST', '/api/commands', aliceCookie,
      { name: 'greet', response: 'hello from the bot' });
    check('command created', command.status === 201);
    await call('POST', '/api/messages', bobCookie,
      { room, text: '/greet everyone' });
    const autoreply = await call('POST', '/api/autoreplies', aliceCookie,
      { trigger: 'pingme', response: 'pong auto' });
    check('autoreply created', autoreply.status === 201);
    await call('POST', '/api/keyword-alerts', aliceCookie,
      { keyword: 'alertwordx' });
    await call('POST', '/api/messages', bobCookie,
      { room, text: 'pingme alertwordx' });
    const botHistory = await call('GET',
      '/api/messages?room=' + encodeURIComponent(room), aliceCookie);
    check('command and autoreply bot replies',
      botHistory.data.messages.some(m => m.text === 'hello from the bot') &&
      botHistory.data.messages.some(m => m.text === 'pong auto'));
    const kwAlerts = await call('GET', '/api/keyword-alerts/alerts',
      aliceCookie);
    check('keyword alert stored', kwAlerts.data.alerts.some(
      a => a.keyword === 'alertwordx'));

    // Canvas, tasks, events, emoji, saved searches, bookmarks.
    const canvasPut = await call('PUT', '/api/canvas', aliceCookie,
      { room, data: { strokes: [[1, 2], [3, 4]] } });
    const canvasGet = await call('GET',
      '/api/canvas?room=' + encodeURIComponent(room), bobCookie);
    check('canvas put and get', canvasPut.status === 200 &&
      canvasGet.data.canvas.data.strokes.length === 2);
    const task = await call('POST', '/api/tasks', aliceCookie,
      { title: 'Ship it', room, assigneeId: bobId });
    const taskPatch = await call('PATCH',
      '/api/tasks/' + task.data.item.id, bobCookie, { done: true });
    const taskList = await call('GET', '/api/tasks', bobCookie);
    check('tasks crud', task.status === 201 &&
      taskPatch.data.item.done === true &&
      taskList.data.items.some(t => t.id === task.data.item.id));
    await call('DELETE', '/api/tasks/' + task.data.item.id, aliceCookie);
    const event = await call('POST', '/api/calendar-events', aliceCookie, {
      title: 'Launch day', startsAt: Date.now() + 86400000, room
    });
    const rsvp = await call('POST',
      '/api/calendar-events/' + event.data.item.id + '/rsvp', bobCookie,
      { status: 'going' });
    check('event and rsvp', event.status === 201 &&
      rsvp.data.event.rsvps[bobId] === 'going');
    const emoji = await call('POST', '/api/custom-emoji', aliceCookie,
      { name: 'hacko_wave', emoji: '👋' });
    const emojiList = await call('GET', '/api/custom-emoji', bobCookie);
    check('custom emoji', emoji.status === 201 &&
      emojiList.data.items.some(e => e.name === 'hacko_wave'));
    const savedSearch = await call('POST', '/api/saved-searches', aliceCookie,
      { name: 'secrets', q: 'zxqsecret' });
    const savedSearchList = await call('GET', '/api/saved-searches',
      aliceCookie);
    check('saved searches', savedSearch.status === 201 &&
      savedSearchList.data.items.length >= 1);
    await call('DELETE',
      '/api/saved-searches/' + savedSearch.data.item.id, aliceCookie);
    await call('POST', '/api/bookmarks', bobCookie, { messageId: pinId });
    const bookmarks = await call('GET', '/api/bookmarks', bobCookie);
    check('bookmarks', bookmarks.data.messages.some(m => m.id === pinId));
    await call('DELETE', '/api/bookmarks/' + pinId, bobCookie);

    // Parity routes: channel canvas, tasks, events, bookmarks.
    const chanCanvasPut = await call('PUT',
      '/api/channels/' + room + '/canvas', aliceCookie,
      { text: 'shared note zxq' });
    const chanCanvasGet = await call('GET',
      '/api/channels/' + room + '/canvas', bobCookie);
    check('channel canvas put and get', chanCanvasPut.status === 200 &&
      chanCanvasGet.data.text === 'shared note zxq' &&
      chanCanvasGet.data.channelId === room);
    const chanTask = await call('POST',
      '/api/channels/' + room + '/tasks', aliceCookie,
      { title: 'Channel task', assigneeId: bobId });
    const chanTasks = await call('GET',
      '/api/channels/' + room + '/tasks', bobCookie);
    const chanTaskDone = await call('PATCH',
      '/api/tasks/' + chanTask.data.task.id, bobCookie, { done: true });
    check('channel tasks list and done', chanTask.status === 201 &&
      chanTasks.data.tasks.some(t => t.id === chanTask.data.task.id &&
        t.channelId === room) &&
      chanTaskDone.data.item.done === true);
    const chanEvent = await call('POST',
      '/api/channels/' + room + '/events', aliceCookie,
      { title: 'Demo day', startsAt: Date.now() + 86400000 });
    const chanEvents = await call('GET',
      '/api/channels/' + room + '/events', bobCookie);
    const chanRsvp = await call('POST',
      '/api/events/' + chanEvent.data.event.id + '/rsvp', bobCookie,
      { going: true });
    const chanEventsAfter = await call('GET',
      '/api/channels/' + room + '/events', aliceCookie);
    const listedEvent = chanEventsAfter.data.events
      .find(e => e.id === chanEvent.data.event.id);
    check('channel events and rsvp', chanEvent.status === 201 &&
      chanEvents.data.events.some(e => e.id === chanEvent.data.event.id) &&
      chanRsvp.data.event.going.includes(bobId) &&
      listedEvent && listedEvent.going.includes(bobId) &&
      listedEvent.channelId === room);
    const carolEvents = await call('GET',
      '/api/channels/' + room + '/events', carolCookie);
    check('non-member cannot see channel events', carolEvents.status === 403);
    const chanEventDelete = await call('DELETE',
      '/api/events/' + chanEvent.data.event.id, aliceCookie);
    const chanEventsGone = await call('GET',
      '/api/channels/' + room + '/events', aliceCookie);
    check('event delete', chanEventDelete.status === 200 &&
      !chanEventsGone.data.events.some(
        e => e.id === chanEvent.data.event.id));
    const chanBookmark = await call('POST',
      '/api/channels/' + room + '/bookmarks', aliceCookie,
      { label: 'Docs', url: 'https://example.com/docs' });
    const chanBookmarks = await call('GET',
      '/api/channels/' + room + '/bookmarks', bobCookie);
    const chanBookmarkDelete = await call('DELETE',
      '/api/channels/' + room + '/bookmarks', aliceCookie,
      { id: chanBookmark.data.bookmark.id });
    check('channel bookmarks', chanBookmark.status === 201 &&
      chanBookmarks.data.bookmarks.some(
        b => b.id === chanBookmark.data.bookmark.id) &&
      chanBookmarkDelete.status === 200);

    // Emoji and storage routes the panels call.
    const panelEmoji = await call('POST', '/api/emoji', aliceCookie,
      { name: 'party_wave', emoji: '👋' });
    const panelEmojiList = await call('GET', '/api/emoji', bobCookie);
    const panelEmojiDelete = await call('DELETE',
      '/api/emoji/party_wave', aliceCookie);
    check('emoji routes', panelEmoji.status === 201 &&
      panelEmojiList.data.emoji.some(e => e.name === 'party_wave') &&
      panelEmojiDelete.status === 200);
    const storage = await call('GET', '/api/storage', aliceCookie);
    check('storage route', storage.status === 200 &&
      typeof storage.data.usedBytes === 'number' &&
      storage.data.quotaBytes > 0);

    // Extras PATCH replaces data, it does not merge (C++ parity).
    const tpl = await call('POST', '/api/extras', aliceCookie, {
      kind: 'message_template',
      data: { name: 'Greeting', text: 'hello there', extra: 'drop me' }
    });
    const tplReplaced = await call('PATCH',
      '/api/extras/' + tpl.data.item.id, aliceCookie,
      { data: { name: 'Greeting v2' } });
    check('extras patch replaces data', tpl.status === 201 &&
      tplReplaced.data.item.data.name === 'Greeting v2' &&
      tplReplaced.data.item.data.text === undefined &&
      tplReplaced.data.item.data.extra === undefined);
    const tplNoData = await call('PATCH',
      '/api/extras/' + tpl.data.item.id, aliceCookie, { room: '' });
    const tplTopLevel = await call('PATCH',
      '/api/extras/' + tpl.data.item.id, aliceCookie, { name: 'Nope' });
    check('extras patch without data keeps data',
      tplNoData.data.item.data.name === 'Greeting v2' &&
      tplTopLevel.data.item.data.name === 'Greeting v2');

    const catField = await call('POST', '/api/extras', aliceCookie, {
      kind: 'custom_profile_field',
      data: { label: 'Cat or dog', hint: 'Your favorite pet' }
    });
    const bobProfileFields = await call('POST', '/api/extras', bobCookie, {
      kind: 'profile_public', targetId: bobId,
      data: { title: 'Engineer', ['field_' + catField.data.item.id]: 'Cat' }
    });
    const visibleBobFields = await call('GET',
      '/api/extras?kind=profile_public&targetId=' + encodeURIComponent(bobId),
      aliceCookie);
    const editOtherProfileFields = await call('PATCH',
      '/api/extras/' + bobProfileFields.data.item.id, aliceCookie,
      { data: { title: 'Changed by admin' } });
    const transferProfileFields = await call('PATCH',
      '/api/extras/' + bobProfileFields.data.item.id, bobCookie,
      { targetId: aliceId });
    const createForOther = await call('POST', '/api/extras', bobCookie, {
      kind: 'profile_public', targetId: aliceId, data: { title: 'Nope' }
    });
    const privateProfileExtra = await call('POST', '/api/extras', bobCookie, {
      kind: 'profile_extra', data: { title: 'Private legacy title' }
    });
    const alicePrivateFields = await call('GET', '/api/extras?kind=profile_extra',
      aliceCookie);
    check('public profile fields use admin definitions and self-owned values',
      catField.status === 201 && bobProfileFields.status === 201 &&
      visibleBobFields.data.items.some(item =>
        item.data.title === 'Engineer' &&
        item.data['field_' + catField.data.item.id] === 'Cat'));
    check('public profile fields cannot be edited or assigned by others',
      editOtherProfileFields.status === 403 &&
      transferProfileFields.status === 403 && createForOther.status === 403);
    check('legacy private profile extras remain private',
      privateProfileExtra.status === 201 &&
      !alicePrivateFields.data.items.some(item => item.ownerId === bobId));

    // Activity reactions, checklist ticking, collapsed sections.
    const actMsg = await call('POST', '/api/messages', aliceCookie,
      { room, text: 'react to this zxq' });
    await call('POST', '/api/messages/' + actMsg.data.message.id + '/react',
      bobCookie, { emoji: '🎉' });
    const activity = await call('GET', '/api/activity/reactions',
      aliceCookie);
    check('activity reactions', activity.status === 200 &&
      activity.data.reactions.some(r =>
        r.messageId === actMsg.data.message.id && r.userId === bobId));
    const checkMsg = await call('POST', '/api/messages', aliceCookie,
      { room, text: '- [ ] first step\n- [x] second step' });
    const ticked = await call('POST',
      '/api/messages/' + checkMsg.data.message.id + '/checklist',
      bobCookie, { index: 0, checked: true });
    const checklist = await call('GET',
      '/api/messages/' + checkMsg.data.message.id + '/checklist',
      bobCookie);
    const checklistAlice = await call('GET',
      '/api/messages/' + checkMsg.data.message.id + '/checklist',
      aliceCookie);
    check('checklist tick is per user', ticked.status === 200 &&
      ticked.data.checkedIndexes.includes(0) &&
      checklist.data.checklist[0].checked === true &&
      checklistAlice.data.checklist[0].checked === false &&
      checklistAlice.data.checklist[1].checked === true);
    const sidebarSection = await call('POST', '/api/sidebar/sections',
      aliceCookie, { name: 'Favourites' });
    const sidebarAssign = await call('POST', '/api/sidebar/assign',
      aliceCookie, {
        channelId: room, sectionId: sidebarSection.data.section.id
      });
    const sidebar = await call('GET', '/api/sidebar', aliceCookie);
    check('sidebar sections and assign', sidebarSection.status === 201 &&
      sidebarAssign.status === 200 &&
      sidebar.data.sections.some(x =>
        x.id === sidebarSection.data.section.id &&
        x.channelIds.includes(room)) &&
      sidebar.data.assignments[room] === sidebarSection.data.section.id);
    const digest = await call('GET', '/api/digest?hours=24', aliceCookie);
    check('digest route', digest.status === 200 &&
      digest.data.totals.messages > 0 &&
      digest.data.rooms.some(r => r.room === room));
    const activityAll = await call('GET', '/api/activity?type=all',
      aliceCookie);
    check('activity all shape', activityAll.status === 200 &&
      Array.isArray(activityAll.data.reactions) &&
      Array.isArray(activityAll.data.mentions) &&
      Array.isArray(activityAll.data.threads) &&
      activityAll.data.reactions.some(r =>
        r.messageId === actMsg.data.message.id &&
        r.userIds.includes(bobId)));
    const collapsedSet = await call('POST', '/api/me/collapsed',
      aliceCookie, { section: 'channels', collapsed: true });
    const collapsedGet = await call('GET', '/api/me/collapsed', aliceCookie);
    const collapsedMe = await call('GET', '/api/me', aliceCookie);
    const collapsedMsg = await call('POST', '/api/me/collapsed',
      aliceCookie,
      { messageId: actMsg.data.message.id, collapsed: true });
    const collapsedHistory = await call('GET',
      '/api/messages?room=' + encodeURIComponent(room), aliceCookie);
    const collapsedListed = collapsedHistory.data.messages
      .find(m => m.id === actMsg.data.message.id);
    check('collapsed sections saved', collapsedSet.status === 200 &&
      collapsedGet.data.collapsed.channels === true &&
      collapsedMe.data.collapsed.channels === true &&
      collapsedMsg.status === 200 &&
      collapsedListed && collapsedListed.collapsed === true);
    const poll3 = await call('POST', '/api/polls', aliceCookie,
      { room, question: 'Close me?', options: ['Yes', 'No'] });
    const pollClosed = await call('POST',
      '/api/messages/' + poll3.data.message.id + '/poll/close',
      aliceCookie, {});
    check('message poll close route', pollClosed.status === 200 &&
      pollClosed.data.message.poll.closed === true);

    // List-route deletes and saved searches with only a query.
    const kwDelete = await call('DELETE', '/api/keyword-alerts',
      aliceCookie, { keyword: 'alertwordx' });
    const kwAfter = await call('GET', '/api/keyword-alerts', aliceCookie);
    check('keyword alert list delete', kwDelete.status === 200 &&
      !kwAfter.data.items.some(k => k.keyword === 'alertwordx'));
    const qOnlySearch = await call('POST', '/api/saved-searches',
      aliceCookie, { q: 'onlyqueryzxq' });
    const qOnlyDelete = await call('DELETE', '/api/saved-searches',
      aliceCookie, { q: 'onlyqueryzxq' });
    check('saved search q only', qOnlySearch.status === 201 &&
      qOnlyDelete.status === 200);
    await call('POST', '/api/drafts', aliceCookie,
      { room: 'c_general', text: 'draft to clear' });
    const draftClear = await call('DELETE', '/api/drafts', aliceCookie,
      { room: 'c_general' });
    const draftsCleared = await call('GET', '/api/drafts', aliceCookie);
    check('draft delete by room', draftClear.status === 200 &&
      !draftsCleared.data.drafts.some(d => d.room === 'c_general'));

    // SCIM provisioning with an admin-set token.
    const scimNoToken = await fetch(BASE + '/scim/v2/Users');
    check('scim needs a token', scimNoToken.status === 401);
    const scimToken = await call('POST', '/api/admin/scim/token',
      aliceCookie, {});
    const scimHeaders = {
      'Content-Type': 'application/scim+json',
      Authorization: 'Bearer ' + scimToken.data.token
    };
    const scimCreate = await fetch(BASE + '/scim/v2/Users', {
      method: 'POST', headers: scimHeaders,
      body: JSON.stringify({
        userName: 'scimuser', displayName: 'Scim User',
        emails: [{ value: 'scim@example.com', primary: true }],
        password: 'scimpass', active: true
      })
    });
    const scimCreated = await scimCreate.json();
    const scimList = await fetch(BASE + '/scim/v2/Users?filter=' +
      encodeURIComponent('userName eq "scimuser"'),
      { headers: scimHeaders });
    const scimListed = await scimList.json();
    const scimLogin = await call('POST', '/api/login', null,
      { username: 'scimuser', password: 'scimpass' });
    check('scim create, filter and login', scimToken.status === 201 &&
      scimCreate.status === 201 && scimCreated.userName === 'scimuser' &&
      scimListed.totalResults === 1 && scimLogin.status === 200);
    const scimPatch = await fetch(
      BASE + '/scim/v2/Users/' + scimCreated.id, {
        method: 'PATCH', headers: scimHeaders,
        body: JSON.stringify({ Operations: [
          { op: 'replace', path: 'active', value: false }] })
      });
    const scimPatched = await scimPatch.json();
    const scimLoginOff = await call('POST', '/api/login', null,
      { username: 'scimuser', password: 'scimpass' });
    check('scim deactivate blocks login', scimPatch.status === 200 &&
      scimPatched.active === false && scimLoginOff.status === 403);
    const scimGroup = await fetch(BASE + '/scim/v2/Groups', {
      method: 'POST', headers: scimHeaders,
      body: JSON.stringify({
        displayName: 'Engineering',
        members: [{ value: scimCreated.id }]
      })
    });
    const scimGroupData = await scimGroup.json();
    const scimUserAfter = await fetch(
      BASE + '/scim/v2/Users/' + scimCreated.id, { headers: scimHeaders });
    const scimUserAfterData = await scimUserAfter.json();
    check('scim group with member', scimGroup.status === 201 &&
      scimGroupData.members.length === 1 &&
      scimUserAfterData.groups.some(g => g.value === scimGroupData.id));
    const scimGroupDelete = await fetch(
      BASE + '/scim/v2/Groups/' + scimGroupData.id,
      { method: 'DELETE', headers: scimHeaders });
    check('scim group delete', scimGroupDelete.status === 204);
    const scimDelete = await fetch(
      BASE + '/scim/v2/Users/' + scimCreated.id,
      { method: 'DELETE', headers: scimHeaders });
    const scimRevoke = await call('DELETE', '/api/admin/scim/token',
      aliceCookie);
    const scimAfterRevoke = await fetch(BASE + '/scim/v2/Users',
      { headers: scimHeaders });
    check('scim delete and token revoke', scimDelete.status === 204 &&
      scimRevoke.status === 200 && scimAfterRevoke.status === 401);

    // OIDC config storage. The secret is never sent back.
    const oidcSet = await call('PUT', '/api/admin/oidc/config',
      aliceCookie, {
        issuer: 'https://id.example.com', clientId: 'hacko-client',
        clientSecret: 'oidc-secret-zxq', enabled: true
      });
    const oidcGet = await call('GET', '/api/admin/oidc/config', aliceCookie);
    const oidcPublic = await call('GET', '/api/auth/oidc/config', null);
    check('oidc config stored without secret leak',
      oidcSet.status === 200 &&
      oidcGet.data.config.clientId === 'hacko-client' &&
      oidcGet.data.config.clientSecretSet === true &&
      !JSON.stringify(oidcGet.data).includes('oidc-secret-zxq') &&
      oidcPublic.data.enabled === true &&
      oidcPublic.data.loginSupported === true &&
      oidcPublic.data.startUrl === '/api/auth/oidc/start');
    const oidcBob = await call('GET', '/api/admin/oidc/config', bobCookie);
    check('oidc config is admin only', oidcBob.status === 403);

    // Full OIDC flow against a local mock provider.
    const oidcCrypto = require('crypto');
    const oidcKeys = oidcCrypto.generateKeyPairSync('rsa',
      { modulusLength: 2048 });
    const oidcJwk = oidcKeys.publicKey.export({ format: 'jwk' });
    oidcJwk.kid = 'test-key';
    oidcJwk.alg = 'RS256';
    oidcJwk.use = 'sig';
    let oidcNonce = '';
    const idp = require('http').createServer((req, res) => {
      const issuer = 'http://127.0.0.1:3471';
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/.well-known/openid-configuration') {
        res.end(JSON.stringify({
          issuer,
          authorization_endpoint: issuer + '/authorize',
          token_endpoint: issuer + '/token',
          jwks_uri: issuer + '/jwks'
        }));
      } else if (req.url === '/jwks') {
        res.end(JSON.stringify({ keys: [oidcJwk] }));
      } else if (req.url === '/token' && req.method === 'POST') {
        req.resume();
        req.on('end', () => {
          const b64 = (obj) => Buffer.from(JSON.stringify(obj))
            .toString('base64url');
          const head = b64({ alg: 'RS256', kid: 'test-key', typ: 'JWT' });
          const body = b64({
            iss: issuer, sub: 'subject-1', aud: 'hacko-client',
            exp: Math.floor(Date.now() / 1000) + 600,
            nonce: oidcNonce, email: 'oidcuser@example.com',
            email_verified: true, name: 'Oidc User',
            preferred_username: 'oidcuser'
          });
          const sig = oidcCrypto.sign('RSA-SHA256',
            Buffer.from(head + '.' + body), oidcKeys.privateKey)
            .toString('base64url');
          res.end(JSON.stringify({ id_token: head + '.' + body + '.' + sig }));
        });
      } else {
        res.statusCode = 404;
        res.end('{}');
      }
    });
    await new Promise(resolve => idp.listen(3471, '127.0.0.1', resolve));
    try {
      await call('PUT', '/api/admin/oidc/config', aliceCookie, {
        issuer: 'http://127.0.0.1:3471', clientId: 'hacko-client',
        clientSecret: 'oidc-secret-zxq', enabled: true,
        label: 'Test SSO'
      });
      const oidcStart = await fetch(BASE + '/api/auth/oidc/start',
        { redirect: 'manual' });
      const oidcCookies = (oidcStart.headers.getSetCookie() || [])
        .map(c => c.split(';')[0]).join('; ');
      oidcNonce = (oidcCookies.match(/hacko_oidc_nonce=([a-f0-9]+)/) || [])[1];
      const oidcState = (oidcCookies.match(
        /hacko_oidc_state=([a-f0-9]+)/) || [])[1];
      const oidcCallback = await fetch(BASE +
        '/api/auth/oidc/callback?code=test-code&state=' + oidcState,
        { redirect: 'manual', headers: { Cookie: oidcCookies } });
      const oidcSession = (oidcCallback.headers.getSetCookie() || [])
        .map(c => c.split(';')[0]).join('; ');
      const oidcMe = await call('GET', '/api/me', oidcSession);
      check('oidc sign in creates session', oidcStart.status === 302 &&
        (oidcStart.headers.get('location') || '')
          .startsWith('http://127.0.0.1:3471/authorize') &&
        oidcCallback.status === 302 &&
        oidcMe.data.me && oidcMe.data.me.username === 'oidcuser');
    } finally {
      idp.close();
    }
    await call('DELETE', '/api/admin/oidc/config', aliceCookie);



    // Unfurl SSRF blocks.
    const unfurlLocal = await call('POST', '/api/unfurl', aliceCookie,
      { url: 'http://127.0.0.1/admin' });
    const unfurlFile = await call('POST', '/api/unfurl', aliceCookie,
      { url: 'file:///etc/passwd' });
    const unfurlLocalhost = await call('POST', '/api/unfurl', aliceCookie,
      { url: 'http://localhost:3000/' });
    check('unfurl blocks private targets', unfurlLocal.status === 400 &&
      unfurlFile.status === 400 && unfurlLocalhost.status === 400);

    // Call signal relay over SSE.
    const signalPromise = new Promise(async (resolve) => {
      const res = await fetch(BASE + '/api/events',
        { headers: { Cookie: bobCookie } });
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      const timeout = setTimeout(() => resolve(null), 4000);
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        if (buffer.includes('call_signal') && buffer.includes('offer-sdp')) {
          clearTimeout(timeout);
          reader.cancel();
          resolve(buffer);
          break;
        }
      }
    });
    await new Promise(r => setTimeout(r, 300));
    const signal = await call('POST', '/api/call/signal', aliceCookie, {
      userId: bobId, type: 'offer', signal: 'offer-sdp'
    });
    check('call signal accepted', signal.status === 200);
    check('call signal relayed over SSE', !!(await signalPromise));

    // Password change and account delete with a throwaway user.
    const erin = await call('POST', '/api/signup', null,
      { username: 'erin', password: 'erinpass', displayName: 'Erin' });
    const erinCookie = cookieFrom(erin);
    const passChange = await call('POST', '/api/password', erinCookie, {
      currentPassword: 'erinpass', newPassword: 'erinpass2'
    });
    check('password change', passChange.status === 200);
    const erinLogin = await call('POST', '/api/login', null,
      { username: 'erin', password: 'erinpass2' });
    check('login with new password', erinLogin.status === 200);
    const erinDelete = await call('POST', '/api/account/delete',
      cookieFrom(erinLogin), { password: 'erinpass2' });
    check('account delete', erinDelete.status === 200);
    const erinGone = await call('POST', '/api/login', null,
      { username: 'erin', password: 'erinpass2' });
    check('deleted account cannot log in', erinGone.status === 401);

    // Key rotation re-encrypts under a fresh key file.
    const keyBefore = fs.readFileSync(dataFile + '.key', 'utf8');
    const suppliedKey = require('crypto').randomBytes(32).toString('hex');
    const rotated = await call('POST', '/api/admin/key-rotation',
      aliceCookie, { newKey: suppliedKey });
    const keyAfter = fs.readFileSync(dataFile + '.key', 'utf8');
    check('encryption key rotates', rotated.status === 200 &&
      rotated.data.rotated === true && keyAfter !== keyBefore &&
      keyAfter.trim() === suppliedKey &&
      !fs.existsSync(dataFile + '.key.next'));

    // Restart: SQLite file, encryption at rest, data survives.
    server.kill();
    await waitExit(server);
    const dbBytes = fs.readFileSync(dataFile);
    let walBytes = Buffer.alloc(0);
    try { walBytes = fs.readFileSync(dataFile + '-wal'); } catch (e) {}
    const allBytes = Buffer.concat([dbBytes, walBytes]);
    check('database is sqlite', dbBytes.toString('ascii', 0, 15) ===
      'SQLite format 3');
    check('plaintext username not in database', !allBytes.includes('alice'));
    check('plaintext message not in database',
      !allBytes.includes('zxqsecretmessagewobble'));
    const keyMode = fs.statSync(dataFile + '.key').mode & 0o777;
    check('generated key file is 0600', keyMode === 0o600);
    server = startServer(PORT, { DATA_FILE: dataFile, UPLOAD_DIR: uploadDir });
    await waitForServer(PORT);
    const relogin = await call('POST', '/api/login', null,
      { username: 'alice', password: 'alicepass' });
    check('login after restart', relogin.status === 200);
    const afterRestart = await call('GET',
      '/api/messages?room=' + encodeURIComponent(room),
      cookieFrom(relogin));
    check('messages survive restart', afterRestart.data.messages.some(
      m => m.text === 'zxqsecretmessagewobble'));
    const draftsAfter = await call('GET', '/api/drafts',
      cookieFrom(relogin));
    check('drafts survive restart', draftsAfter.data.drafts.some(
      d => d.text === 'draft text zxq'));

    // Wrong and invalid keys refuse to start.
    const wrongKey = spawn('node', ['server.js'], {
      cwd: __dirname,
      env: Object.assign({}, process.env, {
        PORT: '3463', DATA_FILE: dataFile, UPLOAD_DIR: uploadDir,
        HACKO_ENCRYPTION_KEY: '00'.repeat(32)
      }),
      stdio: ['ignore', 'pipe', 'pipe']
    });
    const wrongExit = await waitExit(wrongKey, 5000);
    check('wrong key refuses to start', wrongExit !== 0 && wrongExit !== null);
    const badKey = spawn('node', ['server.js'], {
      cwd: __dirname,
      env: Object.assign({}, process.env, {
        PORT: '3464', DATA_FILE: dataFile, UPLOAD_DIR: uploadDir,
        HACKO_ENCRYPTION_KEY: 'not-a-key'
      }),
      stdio: ['ignore', 'pipe', 'pipe']
    });
    const badExit = await waitExit(badKey, 5000);
    check('invalid key refuses to start', badExit !== 0 && badExit !== null);
    const envKeyDb = path.join(os.tmpdir(),
      'hacko-envkey-' + Date.now() + '.db');
    const envKeyServer = startServer(3465, {
      DATA_FILE: envKeyDb, UPLOAD_DIR: uploadDir,
      HACKO_ENCRYPTION_KEY: Buffer.alloc(32, 7).toString('base64')
    });
    await waitForServer(3465);
    const envHealth = await fetch('http://localhost:3465/api/health');
    check('base64 env key works and no key file made',
      envHealth.status === 200 && !fs.existsSync(envKeyDb + '.key'));
    envKeyServer.kill();
    await waitExit(envKeyServer);
    for (const suffix of ['', '-wal', '-shm', '.key']) {
      try { fs.unlinkSync(envKeyDb + suffix); } catch (e) {}
    }


    // Extras list cap: 2005 seeded rows list as 2000 (C++ parity).
    const capDb = path.join(os.tmpdir(),
      'hacko-cap-' + Date.now() + '.db');
    let capServer = startServer(3466,
      { DATA_FILE: capDb, UPLOAD_DIR: uploadDir });
    try {
      await waitForServer(3466);
      const capBase = 'http://localhost:3466';
      const capHome = await fetch(capBase + '/');
      const capCsrfCookie = (capHome.headers.getSetCookie() || [])
        .map(c => c.split(';')[0]).join('; ');
      const capCsrf = (capCsrfCookie.match(
        /hacko_csrf=([a-f0-9]{64})/) || [])[1];
      const capSignup = await fetch(capBase + '/api/signup', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json', Cookie: capCsrfCookie,
          'X-CSRF-Token': capCsrf
        },
        body: JSON.stringify(
          { username: 'capuser', password: 'cappass' })
      });
      const capData = await capSignup.json();
      const capCookie = (capSignup.headers.getSetCookie() || [])
        .map(c => c.split(';')[0]).join('; ');
      capServer.kill();
      await waitExit(capServer);
      const capCrypto = require('crypto');
      const capKey = Buffer.from(
        fs.readFileSync(capDb + '.key', 'utf8').trim(), 'hex');
      const { DatabaseSync } = require('node:sqlite');
      const capSql = new DatabaseSync(capDb);
      const insCap = capSql.prepare(
        'INSERT INTO extras VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
      capSql.exec('BEGIN');
      for (let i = 0; i < 2005; i++) {
        const iv = capCrypto.randomBytes(12);
        const cipher = capCrypto.createCipheriv('aes-256-gcm', capKey, iv);
        cipher.setAAD(Buffer.from('extras.data'));
        const body = Buffer.concat([
          cipher.update(JSON.stringify({ name: 'cap' + i }), 'utf8'),
          cipher.final()]);
        const enc = 'v1:' + iv.toString('hex') + ':' +
          cipher.getAuthTag().toString('hex') + ':' + body.toString('hex');
        insCap.run('x_cap_' + i, 'canvas_template', capData.me.id, '',
          null, enc, 1700000000000 + i, 1700000000000 + i);
      }
      capSql.exec('COMMIT');
      capSql.close();
      capServer = startServer(3466,
        { DATA_FILE: capDb, UPLOAD_DIR: uploadDir });
      await waitForServer(3466);
      const capList = await fetch(
        capBase + '/api/extras?kind=canvas_template',
        { headers: { Cookie: capCookie } });
      const capListed = await capList.json();
      check('extras list caps at 2000', capList.status === 200 &&
        capListed.items.length === 2000);
      capServer.kill();
      await waitExit(capServer);
    } finally {
      capServer.kill();
      for (const suffix of ['', '-wal', '-shm', '.key', '.key.next']) {
        try { fs.unlinkSync(capDb + suffix); } catch (e) {}
      }
    }

    // Legacy JSON import.
    const crypto = require('crypto');
    const legacySalt = 'aabbccddeeff00112233445566778899';
    const legacyFile = path.join(os.tmpdir(),
      'hacko-legacy-' + Date.now() + '.json');
    fs.writeFileSync(legacyFile, JSON.stringify({
      users: [{
        id: 'u_legacy', username: 'legacyuser', displayName: 'Legacy',
        status: '', salt: legacySalt,
        passHash: crypto.scryptSync('legacypass', legacySalt, 64)
          .toString('hex'),
        bot: false, admin: true, savedMessageIds: [], created: Date.now()
      }],
      sessions: {},
      channels: [{
        id: 'c_general', name: 'general', topic: 'General',
        createdBy: 'u_legacy', created: Date.now(), private: false,
        archived: false, membersSet: false, members: []
      }],
      messages: [{
        id: 'm_legacy', room: 'c_general', authorId: 'u_legacy',
        text: 'legacy hello zxq', ts: Date.now(), parentId: null,
        reactions: {}, type: 'text', attachments: [], pinned: false,
        seenBy: [], webhookName: '', forwardedFrom: null, poll: null,
        edited: false, deleted: false
      }],
      reads: {}
    }));
    const legacyServer = startServer(3458,
      { DATA_FILE: legacyFile, UPLOAD_DIR: uploadDir });
    try {
      await waitForServer(3458);
      const legacyBase = 'http://localhost:3458';
      const legacyHome = await fetch(legacyBase + '/');
      const legacyCsrfCookie = (legacyHome.headers.getSetCookie() || [])
        .map(c => c.split(';')[0]).join('; ');
      const legacyCsrf = (legacyCsrfCookie.match(
        /hacko_csrf=([a-f0-9]{64})/) || [])[1];
      const legacyLogin = await fetch(legacyBase + '/api/login', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json', Cookie: legacyCsrfCookie,
          'X-CSRF-Token': legacyCsrf
        },
        body: JSON.stringify(
          { username: 'legacyuser', password: 'legacypass' })
      });
      check('legacy JSON user can log in', legacyLogin.status === 200);
      const legacyDb = legacyFile.slice(0, -5) + '.db';
      const legacyBytes = fs.readFileSync(legacyDb);
      check('legacy JSON migrated to sqlite',
        legacyBytes.toString('ascii', 0, 15) === 'SQLite format 3' &&
        !legacyBytes.includes('legacyuser'));
      legacyServer.kill();
      await waitExit(legacyServer);
      for (const suffix of ['', '-wal', '-shm', '.key']) {
        try { fs.unlinkSync(legacyDb + suffix); } catch (e) {}
      }
      try { fs.unlinkSync(legacyFile); } catch (e) {}
    } catch (e) {
      legacyServer.kill();
      throw e;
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
