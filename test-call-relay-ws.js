// Tunnel media relay tests. Two signed-in clients on a DM call
// exchange audio and video frames through Hacko over WebSocket,
// through a proxy like the Cloudflare tunnel. Wrong room, wrong
// call and logged out are refused. C++ by default, HACKO_NODE=1 Node.
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const net = require('net');
const crypto = require('crypto');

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

function wsConnect(port, route, cookie) {
  return new Promise(resolve => {
    const key = crypto.randomBytes(16).toString('base64');
    const sock = net.connect(port, '127.0.0.1');
    const client = { sock, frames: [], texts: [], status: 0,
      closed: false, buf: Buffer.alloc(0), headDone: false };
    sock.on('connect', () => {
      sock.write('GET ' + route + ' HTTP/1.1\r\nHost: 127.0.0.1:' + port +
        '\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        'Sec-WebSocket-Key: ' + key + '\r\nSec-WebSocket-Version: 13\r\n' +
        (cookie ? 'Cookie: ' + cookie + '\r\n' : '') + '\r\n');
    });
    sock.on('data', chunk => {
      client.buf = Buffer.concat([client.buf, chunk]);
      if (!client.headDone) {
        const idx = client.buf.indexOf('\r\n\r\n');
        if (idx < 0) return;
        const head = client.buf.slice(0, idx).toString();
        client.status = Number((head.match(/HTTP\/1.1 (\d+)/) || [])[1] || 0);
        client.buf = client.buf.slice(idx + 4);
        client.headDone = true;
        resolve(client);
        if (client.status !== 101) { sock.destroy(); return; }
      }
      while (client.buf.length >= 2) {
        const opcode = client.buf[0] & 0x0f;
        let len = client.buf[1] & 0x7f, off = 2;
        if (len === 126) {
          if (client.buf.length < off + 2) return;
          len = client.buf.readUInt16BE(off); off += 2;
        } else if (len === 127) {
          if (client.buf.length < off + 8) return;
          len = Number(client.buf.readBigUInt64BE(off)); off += 8;
        }
        if (client.buf.length < off + len) return;
        const payload = client.buf.slice(off, off + len);
        client.buf = client.buf.slice(off + len);
        if (opcode === 2) client.frames.push(Buffer.from(payload));
        else if (opcode === 1) client.texts.push(payload.toString());
        else if (opcode === 8) client.closed = true;
      }
    });
    sock.on('close', () => { client.closed = true; resolve(client); });
    sock.on('error', () => { client.closed = true; resolve(client); });
    setTimeout(() => resolve(client), 3000);
  });
}
function wsSend(client, payload) {
  const mask = crypto.randomBytes(4);
  const len = payload.length;
  let head;
  if (len < 126) { head = Buffer.alloc(2); head[1] = 0x80 | len; }
  else if (len < 65536) {
    head = Buffer.alloc(4); head[1] = 0x80 | 126;
    head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10); head[1] = 0x80 | 127;
    head.writeBigUInt64BE(BigInt(len), 2);
  }
  head[0] = 0x82;
  const masked = Buffer.from(payload);
  for (let i = 0; i < masked.length; i++) masked[i] ^= mask[i & 3];
  client.sock.write(Buffer.concat([head, mask, masked]));
}
async function waitFor(fn, ms) {
  const t0 = Date.now();
  while (Date.now() - t0 < (ms || 3000)) {
    if (fn()) return true;
    await sleep(25);
  }
  return fn();
}

async function main() {
  const useNode = process.env.HACKO_NODE === '1';
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-relay-'));
  const port = 17400 + Math.floor(Math.random() * 300);
  const env = Object.assign({}, process.env, {
    PORT: String(port), HOST: '127.0.0.1',
    DATA_FILE: path.join(dir, 'data.db'), HACKO_DATA_DIR: dir,
    PUBLIC_DIR: path.join(__dirname, 'public'),
    HACKO_SWARM_SHIELD: '0'
  });
  const server = spawn(useNode ? 'node' : './hacko-server',
    useNode ? ['server.js'] : [],
    { env, stdio: ['ignore', 'pipe', 'pipe'] });
  // Tunnel-like proxy: normal HTTP plus WebSocket upgrade piping.
  const pport = port + 1000;
  const proxy = http.createServer((req, res) => {
    const up = http.request({ host: '127.0.0.1', port, path: req.url,
      method: req.method, headers: req.headers }, upRes => {
      res.writeHead(upRes.statusCode, upRes.headers);
      upRes.pipe(res);
    });
    up.on('error', () => { try { res.writeHead(502); res.end(); } catch (e) {} });
    req.pipe(up);
  });
  proxy.on('upgrade', (req, sock, head) => {
    const up = net.connect(port, '127.0.0.1', () => {
      let raw = req.method + ' ' + req.url + ' HTTP/1.1\r\n';
      for (let i = 0; i < req.rawHeaders.length; i += 2)
        raw += req.rawHeaders[i] + ': ' + req.rawHeaders[i + 1] + '\r\n';
      raw += '\r\n';
      up.write(raw);
      if (head && head.length) up.write(head);
      sock.pipe(up); up.pipe(sock);
    });
    up.on('error', () => sock.destroy());
    sock.on('error', () => up.destroy());
  });
  await new Promise(r => proxy.listen(pport, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + pport;
  const clients = [];
  try {
    for (let i = 0; i < 80; i++) {
      try { const r = await fetch(base + '/'); if (r.ok) break; }
      catch (e) {}
      await sleep(150);
    }
    const A = makeClient(base), B = makeClient(base), C = makeClient(base);
    await A.call('GET', '/'); await B.call('GET', '/'); await C.call('GET', '/');
    const suA = await A.call('POST', '/api/signup',
      { username: 'alice2', displayName: 'Alice', password: 'password123' });
    const suB = await B.call('POST', '/api/signup',
      { username: 'bob2', displayName: 'Bob', password: 'password123' });
    await C.call('POST', '/api/signup',
      { username: 'carol2', displayName: 'Carol', password: 'password123' });
    const idA = (suA.data.me || suA.data.user).id;
    const idB = (suB.data.me || suB.data.user).id;
    check('accounts signed up', !!(idA && idB));

    const config = await A.call('GET', '/api/call/config');
    check('call config says relay on',
      config.status === 200 && config.data.relay &&
      config.data.relay.on === true &&
      config.data.relay.path === '/api/call/relay');

    const room = 'dm.' + [idA, idB].sort().join('.');
    const route = '/api/call/relay?room=' + encodeURIComponent(room) +
      '&callId=relaycall1';
    const cookieA = 'hacko_session=' + A.jar.hacko_session;
    const cookieB = 'hacko_session=' + B.jar.hacko_session;
    const cookieC = 'hacko_session=' + C.jar.hacko_session;
    const wsA = await wsConnect(pport, route, cookieA); clients.push(wsA);
    const wsB = await wsConnect(pport, route, cookieB); clients.push(wsB);
    check('both relay sockets open through proxy',
      wsA.status === 101 && wsB.status === 101);
    check('hello and peer join seen',
      await waitFor(() => wsB.texts.some(t => t.includes('"hello"')) &&
        wsA.texts.some(t => t.includes('peer-join'))));

    // Audio frame A -> B: kind 1, PCM bytes, sender id stamped.
    const pcm = Buffer.alloc(3200);
    for (let i = 0; i < 1600; i++) pcm.writeInt16LE(i % 2000 - 1000, i * 2);
    const t0 = Date.now();
    wsSend(wsA, Buffer.concat([Buffer.from([1]), pcm]));
    check('audio frame relayed A to B fast', await waitFor(() =>
      wsB.frames.some(f => f[0] === 1), 2000) && Date.now() - t0 < 1000);
    const gotAudio = wsB.frames.find(f => f[0] === 1);
    check('audio sender stamped and bytes intact', !!gotAudio &&
      gotAudio.slice(2, 2 + gotAudio[1]).toString() === idA &&
      gotAudio.slice(2 + gotAudio[1]).equals(pcm));

    // Presence frame kind 0 relayed (connected without mic frames).
    wsSend(wsA, Buffer.from([0]));
    check('presence frame relayed A to B', await waitFor(() =>
      wsB.frames.some(f => f[0] === 0), 2000));

    // Screen frame kind 3, bigger than old 128KB cap, relayed intact.
    const screen = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff]),
      Buffer.alloc(180000, 250), Buffer.from([0xff, 0xd9])]);
    wsSend(wsA, Buffer.concat([Buffer.from([3]), screen]));
    check('screen frame relayed A to B intact', await waitFor(() =>
      wsB.frames.some(f => f[0] === 3 &&
        f.slice(2 + f[1]).equals(screen)), 3000));

    // Video frame B -> A.
    const jpeg = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff]),
      crypto.randomBytes(20000), Buffer.from([0xff, 0xd9])]);
    wsSend(wsB, Buffer.concat([Buffer.from([2]), jpeg]));
    check('video frame relayed B to A', await waitFor(() =>
      wsA.frames.some(f => f[0] === 2 &&
        f.slice(2 + f[1]).equals(jpeg)), 2000));

    // Many audio chunks in a row, like a real call second.
    const before = wsB.frames.filter(f => f[0] === 1).length;
    for (let i = 0; i < 10; i++)
      wsSend(wsA, Buffer.concat([Buffer.from([1]), pcm]));
    check('ten audio chunks all relayed', await waitFor(() =>
      wsB.frames.filter(f => f[0] === 1).length >= before + 10, 3000));

    // Carol in a different call gets nothing and cannot join the DM.
    const wsC = await wsConnect(pport,
      '/api/call/relay?room=' + encodeURIComponent(room) +
      '&callId=othercall', cookieC);
    clients.push(wsC);
    check('outsider cannot join DM relay room', wsC.status === 403);
    const anon = await wsConnect(pport, route, '');
    clients.push(anon);
    check('logged out relay refused', anon.status === 401);
    const badRoom = await wsConnect(pport,
      '/api/call/relay?room=nosuchroom&callId=x1', cookieA);
    clients.push(badRoom);
    check('unknown room relay refused', badRoom.status === 403);


    // Group call: channel room relay fans out to every member.
    const state = await A.call('GET', '/api/me');
    const general = (state.data.channels || [])
      .find(c => c.name === 'general') || (state.data.channels || [])[0];
    if (general) {
      await B.call('POST', '/api/channels/' + general.id + '/join', {});
      await C.call('POST', '/api/channels/' + general.id + '/join', {});
      const gRoute = '/api/call/relay?room=' +
        encodeURIComponent(general.id) + '&callId=grouprelay1';
      const gA = await wsConnect(pport, gRoute, cookieA); clients.push(gA);
      const gB = await wsConnect(pport, gRoute, cookieB); clients.push(gB);
      const gC = await wsConnect(pport, gRoute, cookieC); clients.push(gC);
      check('group relay sockets open',
        gA.status === 101 && gB.status === 101 && gC.status === 101);
      wsSend(gA, Buffer.concat([Buffer.from([1]), pcm]));
      check('group audio fans out to both members', await waitFor(() =>
        gB.frames.some(f => f[0] === 1) &&
        gC.frames.some(f => f[0] === 1), 2000));
    } else check('general channel exists for group relay', false);

    // Oversized screen frame drops that frame only. It used to
    // close the socket, which killed screen share and audio.
    const wsBig = await wsConnect(pport, route, cookieA);
    clients.push(wsBig);
    const screenBefore = wsB.frames.filter(f => f[0] === 3).length;
    wsSend(wsBig, Buffer.concat([Buffer.from([3]),
      Buffer.alloc(280000, 7)]));
    await sleep(300);
    check('oversized screen frame dropped, socket stays open',
      !wsBig.closed &&
      wsB.frames.filter(f => f[0] === 3).length === screenBefore);
    // Control frame kind 4 (screen stopped) relays.
    wsSend(wsA, Buffer.from([4, 1]));
    check('screen-stop control frame relayed', await waitFor(() =>
      wsB.frames.some(f => f[0] === 4 && f[2 + f[1]] === 1), 2000));
    // Sustained screen plus audio, like a real share: 20 screen
    // frames of 100KB with audio between, no disconnect, audio
    // keeps landing.
    const audioBefore2 = wsB.frames.filter(f => f[0] === 1).length;
    const screen100k = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff]),
      Buffer.alloc(100000, 240), Buffer.from([0xff, 0xd9])]);
    for (let i = 0; i < 20; i++) {
      wsSend(wsA, Buffer.concat([Buffer.from([3]), screen100k]));
      wsSend(wsA, Buffer.concat([Buffer.from([1]), pcm]));
      await sleep(100);
    }
    check('sustained screen and audio: socket open, audio lands',
      !wsA.closed && await waitFor(() =>
        wsB.frames.filter(f => f[0] === 1).length >= audioBefore2 + 15,
        3000));
    check('sustained screen frames land',
      wsB.frames.filter(f => f[0] === 3).length >= screenBefore + 10);
    wsSend(wsA, Buffer.concat([Buffer.from([1]), pcm]));
    check('relay still works after oversize frame',
      await waitFor(() =>
        wsB.frames.filter(f => f[0] === 1).length >= before + 11, 2000));

    // Frontend fallback wiring is in the shipped page code.
    const callJs = fs.readFileSync(
      path.join(__dirname, 'public/js/call.js'), 'utf8');
    check('page falls back after ICE timeout',
      callJs.includes('scheduleRelayFallback') &&
      callJs.includes('scheduleRelayFallback') &&
      callJs.includes('Connecting through Hacko'));
    check('page sends PCM audio and JPEG video',
      callJs.includes('16000') && callJs.includes('image/jpeg') &&
      callJs.includes('/api/call/relay'));
  } finally {
    for (const c of clients) { try { c.sock.destroy(); } catch (e) {} }
    server.kill('SIGKILL');
    proxy.close();
  }
  console.log('\n' + passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}
main().catch(e => { console.error(e); process.exit(1); });
