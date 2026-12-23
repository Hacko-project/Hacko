// Node TURN tests: the exact default start path Sami runs on Windows.
// node server.js with NO TURN_PUBLIC_IP and NO hacko-turn binary must
// still have a working TURN server: call config includes own STUN and
// TURN, two clients allocate and relay both ways (send/data and
// channel data), bad credentials are refused, guests get no TURN.
// Also: public setup denies private peers and enforces quota, and
// HACKO_TURN_AUTOSTART=0 with nothing else set turns TURN off.
const { spawn } = require('child_process');
const crypto = require('crypto');
const dgram = require('dgram');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');

let passed = 0, failed = 0;
function check(name, cond) {
  if (cond) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

const MAGIC = 0x2112a442;
const M = { BINDING: 1, ALLOCATE: 3, REFRESH: 4, SEND: 6, DATA: 7,
  CREATE_PERMISSION: 8, CHANNEL_BIND: 9 };
const A = { USERNAME: 0x0006, INTEGRITY: 0x0008, ERROR: 0x0009,
  CHANNEL: 0x000c, LIFETIME: 0x000d, XOR_PEER: 0x0012, DATA: 0x0013,
  REALM: 0x0014, NONCE: 0x0015, XOR_RELAYED: 0x0016,
  REQ_TRANSPORT: 0x0019, XOR_MAPPED: 0x0020, FINGERPRINT: 0x8028 };

function msgType(method, cls) {
  let t = (method & 0x000f) | ((method & 0x0070) << 1) |
    ((method & 0x0f80) << 2);
  if (cls === 1) t |= 0x0010;
  if (cls === 2) t |= 0x0100;
  if (cls === 3) t |= 0x0110;
  return t;
}
function attr(type, value) {
  const head = Buffer.alloc(4);
  head.writeUInt16BE(type, 0);
  head.writeUInt16BE(value.length, 2);
  const pad = Buffer.alloc((4 - (value.length % 4)) % 4);
  return Buffer.concat([head, value, pad]);
}
function xorAddrAttr(type, ip, port) {
  const b = Buffer.alloc(8);
  b[1] = 1;
  b.writeUInt16BE(port ^ (MAGIC >>> 16), 2);
  const parts = ip.split('.').map(Number);
  const ipNum = ((parts[0] << 24) | (parts[1] << 16) |
    (parts[2] << 8) | parts[3]) >>> 0;
  b.writeUInt32BE((ipNum ^ MAGIC) >>> 0, 4);
  return attr(type, b);
}
const crcTable = [];
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let j = 0; j < 8; j++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  crcTable[i] = c >>> 0;
}
function crc32(buf) {
  let c = 0xffffffff;
  for (const byte of buf) c = crcTable[(c ^ byte) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function build(method, cls, attrs, key) {
  const txn = crypto.randomBytes(12);
  let body = Buffer.concat(attrs);
  const head = Buffer.alloc(20);
  head.writeUInt16BE(msgType(method, cls), 0);
  head.writeUInt16BE(body.length + (key ? 24 : 0) + 8, 2);
  head.writeUInt32BE(MAGIC, 4);
  txn.copy(head, 8);
  if (key) {
    const h = Buffer.from(head);
    h.writeUInt16BE(body.length + 24, 2);
    const mac = crypto.createHmac('sha1', key)
      .update(Buffer.concat([h, body])).digest();
    body = Buffer.concat([body, attr(A.INTEGRITY, mac)]);
  }
  const msg = Buffer.concat([head, body]);
  const fp = Buffer.alloc(4);
  fp.writeUInt32BE((crc32(msg) ^ 0x5354554e) >>> 0, 0);
  return { buf: Buffer.concat([msg, attr(A.FINGERPRINT, fp)]), txn };
}
function parse(buf) {
  if (buf.length >= 4 && (buf[0] & 0xc0) === 0x40) {
    const len = buf.readUInt16BE(2);
    return { channel: buf.readUInt16BE(0),
      data: buf.subarray(4, 4 + len) };
  }
  if (buf.length < 20) return null;
  const type = buf.readUInt16BE(0);
  const len = buf.readUInt16BE(2);
  const out = { txn: buf.subarray(8, 20), attrs: {} };
  out.method = (type & 0x000f) | ((type >> 1) & 0x0070) |
    ((type >> 2) & 0x0f80);
  out.cls = (type & 0x0100) && (type & 0x0010) ? 3
    : (type & 0x0100) ? 2 : (type & 0x0010) ? 1 : 0;
  let off = 20;
  while (off + 4 <= 20 + len) {
    const t = buf.readUInt16BE(off);
    const alen = buf.readUInt16BE(off + 2);
    (out.attrs[t] = out.attrs[t] || [])
      .push(buf.subarray(off + 4, off + 4 + alen));
    off += 4 + ((alen + 3) & ~3);
  }
  return out;
}
const first = (msg, type) =>
  msg && msg.attrs[type] ? msg.attrs[type][0] : null;
function errorCode(msg) {
  const v = first(msg, A.ERROR);
  return v && v.length >= 4 ? ((v[2] & 0x07) * 100) + v[3] : 0;
}
function readXorAddr(v) {
  if (!v || v.length !== 8) return null;
  const ipNum = (v.readUInt32BE(4) ^ MAGIC) >>> 0;
  return {
    ip: [ipNum >>> 24, (ipNum >> 16) & 255, (ipNum >> 8) & 255,
      ipNum & 255].join('.'),
    port: v.readUInt16BE(2) ^ (MAGIC >>> 16)
  };
}
const longTermKey = (username, realm, password) =>
  crypto.createHash('md5')
    .update(username + ':' + realm + ':' + password).digest();
const authAttrs = (username, realm, nonce) => [
  attr(A.USERNAME, Buffer.from(username)),
  attr(A.REALM, Buffer.from(realm)),
  attr(A.NONCE, Buffer.from(nonce))];
const transportAttr = () =>
  attr(A.REQ_TRANSPORT, Buffer.from([17, 0, 0, 0]));

function udpClient(turnPort) {
  const sock = dgram.createSocket('udp4');
  sock.on('error', () => {});
  const inbox = [];
  const waiters = [];
  sock.on('message', buf => {
    const msg = parse(buf);
    const i = waiters.findIndex(w => w.pred(msg));
    if (i >= 0) {
      const w = waiters.splice(i, 1)[0];
      clearTimeout(w.timer);
      w.resolve(msg);
    } else inbox.push(msg);
  });
  return {
    bind: () => new Promise(r => sock.bind(0, '127.0.0.1', () =>
      sock.connect(turnPort, '127.0.0.1', r))),
    send: buf => sock.send(buf),
    waitFor(pred, timeoutMs) {
      const i = inbox.findIndex(pred);
      if (i >= 0) return Promise.resolve(inbox.splice(i, 1)[0]);
      return new Promise(resolve => {
        const w = { pred, resolve, timer: null };
        w.timer = setTimeout(() => {
          const j = waiters.indexOf(w);
          if (j >= 0) waiters.splice(j, 1);
          resolve(null);
        }, timeoutMs || 3000);
        waiters.push(w);
      });
    },
    async request(built) {
      const reply = this.waitFor(m => m && m.txn && m.txn.equals(built.txn));
      this.send(built.buf);
      return reply;
    },
    close: () => { try { sock.close(); } catch (e) {} }
  };
}

async function allocate(turnPort, username, password) {
  const client = udpClient(turnPort);
  await client.bind();
  let res = await client.request(build(M.ALLOCATE, 0, [transportAttr()]));
  const realm = res && first(res, A.REALM) &&
    first(res, A.REALM).toString();
  const nonce = res && first(res, A.NONCE) &&
    first(res, A.NONCE).toString();
  const key = longTermKey(username, realm, password);
  res = await client.request(build(M.ALLOCATE, 0,
    [transportAttr()].concat(authAttrs(username, realm, nonce)), key));
  return { client, res, realm, nonce, key, username,
    relayed: res && readXorAddr(first(res, A.XOR_RELAYED)) };
}
const permission = (alloc, peer) => alloc.client.request(
  build(M.CREATE_PERMISSION, 0,
    [xorAddrAttr(A.XOR_PEER, peer.ip, peer.port)]
      .concat(authAttrs(alloc.username, alloc.realm, alloc.nonce)),
    alloc.key));
const sendIndication = (peer, payload) => build(M.SEND, 1,
  [xorAddrAttr(A.XOR_PEER, peer.ip, peer.port),
   attr(A.DATA, Buffer.from(payload))]);

// Start node server.js the way Sami does, with TURN env scrubbed
// unless the caller sets it. HACKO_TURN_BIN points at nothing, so
// there is provably no C++ binary in this path.
async function startHacko(port, turnPort, extraEnv) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-turn-node-'));
  const env = Object.assign({}, process.env, {
    PORT: String(port), HOST: '127.0.0.1',
    DATA_FILE: path.join(dir, 'hacko.db'),
    UPLOAD_DIR: path.join(dir, 'uploads'),
    HACKO_TURN_BIN: path.join(dir, 'no-such-hacko-turn')
  });
  for (const k of ['TURN_PUBLIC_IP', 'HACKO_TURN_EXTERNAL_IP',
      'HACKO_TURN_URL', 'HACKO_TURN_SECRET', 'HACKO_TURN_AUTOSTART',
      'HACKO_TURN_PORT', 'HACKO_DB']) delete env[k];
  if (turnPort) env.HACKO_TURN_PORT = String(turnPort);
  Object.assign(env, extraEnv || {});
  const server = spawn('node', ['server.js'],
    { cwd: __dirname, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  server.stdout.on('data', d => { log += d; });
  server.stderr.on('data', d => { log += d; });
  const base = 'http://127.0.0.1:' + port;
  let up = false;
  for (let i = 0; i < 100; i++) {
    try { await fetch(base + '/'); up = true; break; }
    catch (e) { await sleep(100); }
  }
  return { server, dir, base, up, log: () => log };
}
function makeClient(base) {
  const jar = {};
  return {
    async call(method, route, body) {
      const headers = {};
      if (body !== undefined) headers['Content-Type'] = 'application/json';
      const cookie = Object.entries(jar)
        .map(([k, v]) => k + '=' + v).join('; ');
      if (cookie) headers.Cookie = cookie;
      if (method !== 'GET' && jar.hacko_csrf)
        headers['X-CSRF-Token'] = jar.hacko_csrf;
      const res = await fetch(base + route, { method, headers,
        body: body === undefined ? undefined : JSON.stringify(body) });
      const setCookies = typeof res.headers.getSetCookie === 'function'
        ? res.headers.getSetCookie()
        : [res.headers.get('set-cookie')].filter(Boolean);
      for (const sc of setCookies) {
        const pair = sc.split(';')[0];
        const eq = pair.indexOf('=');
        if (eq > 0) jar[pair.slice(0, eq).trim()] = pair.slice(eq + 1).trim();
      }
      const text = await res.text();
      let data = {};
      try { data = JSON.parse(text); } catch (e) {}
      return { status: res.status, data, text };
    }
  };
}
async function signup(base, name) {
  const client = makeClient(base);
  await client.call('GET', '/');
  const res = await client.call('POST', '/api/signup', {
    username: name, password: name + '-password-1',
    displayName: name, email: name + '@example.com'
  });
  return { client, id: res.data.me && res.data.me.id };
}
async function stopHacko(h) {
  h.server.kill();
  await sleep(200);
  fs.rmSync(h.dir, { recursive: true, force: true });
}

async function defaultPath() {
  // Spare TURN port so the test never fights a real Hacko, but no
  // TURN_PUBLIC_IP, no secret, no binary: the Windows default path.
  const turnPort = 14478;
  const h = await startHacko(14491, turnPort, {
    HACKO_TURN_RELAY_MIN: '51200', HACKO_TURN_RELAY_MAX: '51300'
  });
  try {
    check('default: server starts with no TURN setup', h.up);
    if (!h.up) { console.log(h.log().slice(-800)); return; }
    check('default: log says TURN on, built in Node, this network only',
      h.log().includes('Hacko TURN: on at ') &&
      h.log().includes('built in Node TURN') &&
      h.log().includes('this network only'));
    const owner = await signup(h.base, 'turnowner');
    const config = await owner.client.call('GET', '/api/call/config');
    const ice = config.data.iceServers || [];
    const turn = ice.find(e => JSON.stringify(e.urls).includes('turn:'));
    check('default: call config has own stun and turn udp and tcp',
      config.status === 200 && ice.length === 2 && !!turn &&
      ice[0].urls[0].startsWith('stun:') &&
      ice[0].urls[0].endsWith(':' + turnPort) &&
      turn.urls.some(u => u.endsWith('?transport=udp')) &&
      turn.urls.some(u => u.endsWith('?transport=tcp')) &&
      !config.text.includes('google'));
    check('default: turn info says on, host, port, lan scope',
      !!config.data.turn && config.data.turn.on === true &&
      !!config.data.turn.host && config.data.turn.port === turnPort &&
      config.data.turn.scope === 'lan');
    check('default: credential is expiry:userid, secret not leaked',
      !!turn && /^\d+:.+/.test(turn.username) &&
      !!turn.credential && turn.credential.length >= 20);

    // Guests and logged out users get no relay credential.
    const guest = await signup(h.base, 'turnguest');
    await owner.client.call('POST', '/api/admin/role',
      { userId: guest.id, role: 'guest' });
    const guestConfig = await guest.client.call('GET', '/api/call/config');
    check('default: guest gets no TURN config',
      guestConfig.status >= 400 &&
      !guestConfig.text.includes('turn:'));
    const anon = makeClient(h.base);
    const anonConfig = await anon.call('GET', '/api/call/config');
    check('default: logged out gets no TURN config',
      anonConfig.status >= 400 && !anonConfig.text.includes('turn:'));

    // STUN binding on the Node TURN.
    const probe = udpClient(turnPort);
    await probe.bind();
    let res = await probe.request(build(M.BINDING, 0, []));
    check('default: STUN binding answers with mapped address',
      !!res && res.cls === 2 && !!readXorAddr(first(res, A.XOR_MAPPED)));
    probe.close();

    // Bad credentials refused, good ones allocate.
    const bad = await allocate(turnPort, turn.username, 'wrong-password');
    check('default: bad credential refused with 401',
      !!bad.res && errorCode(bad.res) === 401 && !bad.relayed);
    bad.client.close();
    const noAuth = udpClient(turnPort);
    await noAuth.bind();
    res = await noAuth.request(build(M.ALLOCATE, 0, [transportAttr()]));
    check('default: allocate without auth is 401 with realm and nonce',
      !!res && errorCode(res) === 401 && !!first(res, A.REALM) &&
      !!first(res, A.NONCE));
    noAuth.close();

    const a = await allocate(turnPort, turn.username, turn.credential);
    const b = await allocate(turnPort, turn.username, turn.credential);
    check('default: two clients allocate relay addresses',
      !!a.relayed && !!b.relayed &&
      a.relayed.port >= 51200 && a.relayed.port <= 51300 &&
      b.relayed.port >= 51200 && b.relayed.port <= 51300 &&
      a.relayed.port !== b.relayed.port);
    // Relay peer addresses in loopback form: this sandbox drops UDP
    // to the machine LAN address, a real network does not. The relay
    // sockets listen on all addresses, so this is the same relay path.
    const peerA = { ip: '127.0.0.1', port: a.relayed.port };
    const peerB = { ip: '127.0.0.1', port: b.relayed.port };
    res = await permission(a, peerB);
    check('default: create permission a to b', !!res && res.cls === 2);
    res = await permission(b, peerA);
    check('default: create permission b to a', !!res && res.cls === 2);
    const waitB = b.client.waitFor(m => m && m.method === M.DATA);
    a.client.send(sendIndication(peerB, 'hello-from-a').buf);
    res = await waitB;
    check('default: send indication relays a to b',
      !!res && first(res, A.DATA).toString() === 'hello-from-a');
    const waitA = a.client.waitFor(m => m && m.method === M.DATA);
    b.client.send(sendIndication(peerA, 'hello-from-b').buf);
    res = await waitA;
    check('default: send indication relays b to a',
      !!res && first(res, A.DATA).toString() === 'hello-from-b');

    // Channel bind and channel data.
    const chanAttr = Buffer.alloc(4);
    chanAttr.writeUInt16BE(0x4001, 0);
    res = await a.client.request(build(M.CHANNEL_BIND, 0,
      [attr(A.CHANNEL, chanAttr),
       xorAddrAttr(A.XOR_PEER, peerB.ip, peerB.port)]
        .concat(authAttrs(a.username, a.realm, a.nonce)), a.key));
    check('default: channel bind success', !!res && res.cls === 2);
    const payload = Buffer.from('via-channel');
    const frame = Buffer.alloc(4 + payload.length);
    frame.writeUInt16BE(0x4001, 0);
    frame.writeUInt16BE(payload.length, 2);
    payload.copy(frame, 4);
    const waitChanB = b.client.waitFor(m => m && m.method === M.DATA);
    a.client.send(frame);
    res = await waitChanB;
    check('default: channel data relays a to b',
      !!res && first(res, A.DATA).toString() === 'via-channel');
    // And back: b sends indication, a gets channel frame.
    const waitChanA = a.client.waitFor(m => m && m.channel === 0x4001);
    b.client.send(sendIndication(peerA, 'back-via-channel').buf);
    res = await waitChanA;
    check('default: relay back arrives as channel data',
      !!res && res.data.toString() === 'back-via-channel');

    // Refresh, then delete with lifetime 0.
    const life = Buffer.alloc(4);
    life.writeUInt32BE(600, 0);
    res = await a.client.request(build(M.REFRESH, 0,
      [attr(A.LIFETIME, life)]
        .concat(authAttrs(a.username, a.realm, a.nonce)), a.key));
    check('default: refresh success', !!res && res.cls === 2 &&
      first(res, A.LIFETIME).readUInt32BE(0) === 600);
    a.client.close();
    b.client.close();

    // TURN over TCP: binding, 401, allocate with config credential.
    const tcpOk = await new Promise(resolve => {
      const sock = net.connect(turnPort, '127.0.0.1');
      let buf = Buffer.alloc(0);
      const waiters = [];
      sock.on('data', chunk => {
        buf = Buffer.concat([buf, chunk]);
        while (buf.length >= 20) {
          const frameLen = 20 + buf.readUInt16BE(2);
          if (buf.length < frameLen) break;
          const msg = parse(buf.subarray(0, frameLen));
          buf = buf.subarray(frameLen);
          const i = waiters.findIndex(w => w.txn.equals(msg.txn));
          if (i >= 0) waiters.splice(i, 1)[0].resolve(msg);
        }
      });
      sock.on('error', () => resolve(false));
      const request = built => new Promise(res2 => {
        const timer = setTimeout(() => res2(null), 3000);
        waiters.push({ txn: built.txn, resolve: m => {
          clearTimeout(timer); res2(m);
        } });
        sock.write(built.buf);
      });
      sock.on('connect', async () => {
        try {
          let r = await request(build(M.BINDING, 0, []));
          if (!r || r.cls !== 2) return resolve(false);
          r = await request(build(M.ALLOCATE, 0, [transportAttr()]));
          if (!r || errorCode(r) !== 401) return resolve(false);
          const realm = first(r, A.REALM).toString();
          const nonce = first(r, A.NONCE).toString();
          r = await request(build(M.ALLOCATE, 0,
            [transportAttr()]
              .concat(authAttrs(turn.username, realm, nonce)),
            longTermKey(turn.username, realm, turn.credential)));
          const relayed = r && readXorAddr(first(r, A.XOR_RELAYED));
          sock.end();
          resolve(!!r && r.cls === 2 && !!relayed);
        } catch (e) { resolve(false); }
      });
    });
    check('default: TURN over TCP binding and allocate', tcpOk);
  } finally {
    await stopHacko(h);
  }
}

async function publicPath() {
  // Public address set, still no binary: Node TURN runs, advertises
  // the public address, denies private peers, enforces quota.
  const turnPort = 14479;
  const h = await startHacko(14492, turnPort, {
    TURN_PUBLIC_IP: '1.2.3.4',
    HACKO_TURN_RELAY_MIN: '51400', HACKO_TURN_RELAY_MAX: '51500',
    HACKO_TURN_MAX_PER_USER: '1',
    HACKO_TURN_REQUESTS_PER_MINUTE: '20'
  });
  try {
    check('public: server starts', h.up);
    if (!h.up) { console.log(h.log().slice(-800)); return; }
    const owner = await signup(h.base, 'pubowner');
    const config = await owner.client.call('GET', '/api/call/config');
    const ice = config.data.iceServers || [];
    const turn = ice.find(e => JSON.stringify(e.urls).includes('turn:'));
    check('public: call config turn at public address, scope public',
      !!turn && turn.urls.includes(
        'turn:1.2.3.4:' + turnPort + '?transport=udp') &&
      config.data.turn.on === true &&
      config.data.turn.scope === 'public');
    const a = await allocate(turnPort, turn.username, turn.credential);
    check('public: allocate relayed address is the public address',
      !!a.relayed && a.relayed.ip === '1.2.3.4');
    let res = await permission(a, { ip: '127.0.0.1', port: 9999 });
    check('public: private peer denied with 403',
      !!res && errorCode(res) === 403);
    res = await permission(a, { ip: '5.6.7.8', port: 9999 });
    check('public: public peer permission ok', !!res && res.cls === 2);
    const b = await allocate(turnPort, turn.username, turn.credential);
    check('public: per user quota enforced with 486',
      !!b.res && errorCode(b.res) === 486);
    b.client.close();
    // Flood binding requests past the per IP rate limit.
    let last = null;
    for (let i = 0; i < 30; i++) {
      last = await a.client.request(build(M.BINDING, 0, []));
      if (!last) break;
    }
    check('public: request rate limit kicks in', last === null);
    a.client.close();
  } finally {
    await stopHacko(h);
  }
}

async function autostartOff() {
  const h = await startHacko(14493, 14480,
    { HACKO_TURN_AUTOSTART: '0' });
  try {
    check('autostart off: server starts', h.up);
    if (!h.up) { console.log(h.log().slice(-800)); return; }
    const owner = await signup(h.base, 'offowner');
    const config = await owner.client.call('GET', '/api/call/config');
    check('autostart off: call config empty, turn off, no outside STUN',
      config.status === 200 &&
      Array.isArray(config.data.iceServers) &&
      config.data.iceServers.length === 0 &&
      config.data.turn.on === false &&
      !config.text.includes('google'));
  } finally {
    await stopHacko(h);
  }
}

async function main() {
  await defaultPath();
  await publicPath();
  await autostartOff();
  console.log(passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}
main().catch(e => {
  console.error(e);
  process.exit(1);
});
