// Call signal inbox tests. A tunnel can buffer SSE so a ring never
// pops up; the inbox poll is the guarantee. Covers ring, ack,
// accept, offer, answer and ice through the inbox with no SSE at
// all, through a buffering proxy, room-scoped group ring, dedupe
// ids, and privacy. C++ by default, HACKO_NODE=1 for Node.
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');

let passed = 0, failed = 0;
function check(name, cond) {
  if (cond) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

function makeClient(base) {
  const jar = {};
  async function call(method, route, body) {
    const headers = { 'Content-Type': 'application/json' };
    const cookie = Object.entries(jar)
      .map(([k, v]) => k + '=' + v).join('; ');
    if (cookie) headers.Cookie = cookie;
    if (method !== 'GET' && jar.hacko_csrf)
      headers['X-CSRF-Token'] = jar.hacko_csrf;
    const res = await fetch(base + route, {
      method, headers,
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    for (const sc of (res.headers.getSetCookie
        ? res.headers.getSetCookie() : [])) {
      const pair = sc.split(';')[0];
      const eq = pair.indexOf('=');
      if (eq > 0) jar[pair.slice(0, eq).trim()] = pair.slice(eq + 1).trim();
    }
    const text = await res.text();
    let data = {};
    try { data = JSON.parse(text); } catch (e) {}
    return { status: res.status, data };
  }
  return { jar, call };
}

async function main() {
  const useNode = process.env.HACKO_NODE === '1';
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-inbox-'));
  const port = 16400 + Math.floor(Math.random() * 300);
  const env = Object.assign({}, process.env, {
    PORT: String(port), HOST: '127.0.0.1',
    DATA_FILE: path.join(dir, 'data.db'), HACKO_DATA_DIR: dir,
    PUBLIC_DIR: path.join(__dirname, 'public'),
    HACKO_SWARM_SHIELD: '0'
  });
  const server = spawn(useNode ? 'node' : './hacko-server',
    useNode ? ['server.js'] : [],
    { env, stdio: ['ignore', 'pipe', 'pipe'] });
  const direct = 'http://127.0.0.1:' + port;
  // Buffering proxy: SSE bytes held until 8KB or 3s idle, like a
  // tunnel that does not flush small frames. Normal requests pass.
  const pport = port + 1000;
  const proxy = http.createServer((req, res) => {
    const up = http.request({ host: '127.0.0.1', port, path: req.url,
      method: req.method, headers: req.headers }, upRes => {
      const headers = Object.assign({}, upRes.headers);
      delete headers['content-length'];
      const isEvents = (req.url || '').startsWith('/api/events');
      if (isEvents) delete headers['transfer-encoding'];
      res.writeHead(upRes.statusCode, headers);
      if (isEvents) {
        let buf = Buffer.alloc(0), timer = null;
        const flush = () => {
          if (buf.length) { res.write(buf); buf = Buffer.alloc(0); }
        };
        upRes.on('data', chunk => {
          buf = Buffer.concat([buf, chunk]);
          if (buf.length >= 8192) flush();
          else { clearTimeout(timer); timer = setTimeout(flush, 3000); }
        });
        upRes.on('end', () => { flush(); res.end(); });
      } else upRes.pipe(res);
    });
    up.on('error', () => {
      try { res.writeHead(502); res.end(); } catch (e) {}
    });
    req.pipe(up);
  });
  await new Promise(r => proxy.listen(pport, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + pport;
  try {
    for (let i = 0; i < 80; i++) {
      try { const r = await fetch(direct + '/'); if (r.ok) break; }
      catch (e) {}
      await sleep(150);
    }
    const A = makeClient(base), B = makeClient(base), C = makeClient(base);
    await A.call('GET', '/'); await B.call('GET', '/');
    await C.call('GET', '/');
    const suA = await A.call('POST', '/api/signup',
      { username: 'alice1', displayName: 'Alice', password: 'password123' });
    const suB = await B.call('POST', '/api/signup',
      { username: 'bob1', displayName: 'Bob', password: 'password123' });
    const suC = await C.call('POST', '/api/signup',
      { username: 'carol1', displayName: 'Carol', password: 'password123' });
    const idA = (suA.data.me || suA.data.user).id;
    const idB = (suB.data.me || suB.data.user).id;
    check('three accounts signed up through proxy',
      !!(idA && idB && (suC.data.me || suC.data.user).id));

    // B's SSE goes through the buffering proxy and is held back.
    const sseRes = await fetch(base + '/api/events',
      { headers: { Cookie: 'hacko_session=' + B.jar.hacko_session } });
    check('B event stream open through proxy', sseRes.status === 200);
    const reader = sseRes.body.getReader();
    let sseText = '';
    (async () => {
      const dec = new TextDecoder();
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          sseText += dec.decode(value, { stream: true });
        }
      } catch (e) {}
    })();
    await sleep(400);

    const room = 'dm.' + [idA, idB].sort().join('.');
    const t0 = Date.now();
    const ring = await A.call('POST', '/api/call/signal', {
      toUserId: idB, kind: 'ring', room,
      data: { room, callId: 'inboxcall1', video: false,
        participants: [idA, idB], fromName: 'Alice' } });
    check('ring accepted', ring.status === 200 && ring.data.ok === true);
    // Inbox poll, like the page does once a second.
    let inbox = null, ringHit = null;
    for (let i = 0; i < 20 && !ringHit; i++) {
      inbox = await B.call('GET', '/api/call/inbox?after=0');
      ringHit = (inbox.data.signals || [])
        .find(s => s.kind === 'ring' && s.data.callId === 'inboxcall1');
      if (!ringHit) await sleep(100);
    }
    check('ring in B inbox under 1s despite buffered SSE',
      !!ringHit && Date.now() - t0 < 1000);
    check('ring payload has from, room, signalId, ts',
      !!ringHit && ringHit.fromUserId === idA &&
      ringHit.room === room && ringHit.signalId > 0 && ringHit.ts > 0);
    check('SSE ring still buffered at that point',
      !sseText.includes('inboxcall1'));

    // Join path: ack, accept, offer, answer, ice all via inbox.
    await B.call('POST', '/api/call/signal', {
      toUserId: idA, kind: 'ring-ack', room,
      data: { room, callId: 'inboxcall1' } });
    await B.call('POST', '/api/call/signal', {
      toUserId: idA, kind: 'accept', room,
      data: { room, callId: 'inboxcall1' } });
    const aInbox = await A.call('GET', '/api/call/inbox?after=0');
    const aKinds = (aInbox.data.signals || []).map(s => s.kind);
    check('ack and accept in A inbox',
      aKinds.includes('ring-ack') && aKinds.includes('accept'));
    await A.call('POST', '/api/call/signal', {
      toUserId: idB, kind: 'offer', room,
      data: { room, callId: 'inboxcall1', type: 'offer', sdp: 'v=0 fake' } });
    await B.call('POST', '/api/call/signal', {
      toUserId: idA, kind: 'answer', room,
      data: { room, callId: 'inboxcall1', type: 'answer', sdp: 'v=0 fake' } });
    await A.call('POST', '/api/call/signal', {
      toUserId: idB, kind: 'ice', room,
      data: { room, callId: 'inboxcall1', candidate: 'candidate:1' } });
    const bInbox2 = await B.call('GET',
      '/api/call/inbox?after=' + ringHit.signalId);
    const bKinds = (bInbox2.data.signals || []).map(s => s.kind);
    check('offer and ice in B inbox after ring id',
      bKinds.includes('offer') && bKinds.includes('ice') &&
      !bKinds.includes('ring'));
    check('latest id moves forward',
      bInbox2.data.latest > ringHit.signalId);
    const ids = (bInbox2.data.signals || []).map(s => s.signalId);
    check('signal ids unique for dedupe',
      new Set(ids).size === ids.length);

    // Privacy: Carol sees none of it, logged out gets refused.
    const cInbox = await C.call('GET', '/api/call/inbox?after=0');
    check('other user inbox has no call signals',
      (cInbox.data.signals || []).length === 0);
    const anon = makeClient(base);
    const anonInbox = await anon.call('GET', '/api/call/inbox?after=0');
    check('logged out inbox refused', anonInbox.status === 401);

    // Room-scoped group ring (channel fallback) reaches members.
    const state = await A.call('GET', '/api/me');
    const channels = state.data.channels || [];
    const general = channels.find(c => c.name === 'general') || channels[0];
    check('general channel exists', !!general);
    if (general) {
      // Make sure B is a member.
      await B.call('POST', '/api/channels/' + general.id + '/join', {});
      const groupRing = await A.call('POST', '/api/call/signal', {
        kind: 'ring', room: general.id,
        data: { room: general.id, callId: 'groupcall1',
          channelName: general.name, participants: [idA] } });
      check('room group ring accepted',
        groupRing.status === 200 && groupRing.data.ok === true);
      const bInbox3 = await B.call('GET', '/api/call/inbox?after=0');
      check('group ring in B inbox',
        (bInbox3.data.signals || []).some(s =>
          s.kind === 'ring' && s.data.callId === 'groupcall1'));
    }
    reader.cancel().catch(() => {});
  } finally {
    server.kill('SIGKILL');
    proxy.close();
  }
  console.log('\n' + passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}
main().catch(e => { console.error(e); process.exit(1); });
