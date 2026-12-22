const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const PORT = 3457;
const BASE = 'http://localhost:' + PORT;
const dataFile = path.join(os.tmpdir(), 'hacko-test-' + Date.now() + '.json');
const uploadDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-node-uploads-'));

let passed = 0;
let failed = 0;
function check(name, condition) {
  if (condition) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}

async function call(method, route, cookie, body) {
  const res = await fetch(BASE + route, {
    method,
    headers: Object.assign({ 'Content-Type': 'application/json' }, cookie ? { Cookie: cookie } : {}),
    body: body ? JSON.stringify(body) : undefined
  });
  let data = {};
  try { data = await res.json(); } catch (e) {}
  return { status: res.status, data, setCookie: res.headers.get('set-cookie') || '' };
}

function cookieFrom(result) {
  return result.setCookie.split(';')[0];
}

function waitForServer() {
  return new Promise((resolve, reject) => {
    let tries = 0;
    const attempt = async () => {
      try {
        await fetch(BASE + '/');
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
  const server = spawn('node', ['server.js'], {
    cwd: __dirname,
    env: Object.assign({}, process.env, { PORT: String(PORT), DATA_FILE: dataFile, UPLOAD_DIR: uploadDir }),
    stdio: ['ignore', 'pipe', 'pipe']
  });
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
