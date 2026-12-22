// TURN tests: raw STUN and TURN packets against hacko-turn, plus the
// call config credential shape on the C++ and Node servers.
// Build first with make, or make test-turn.
const { spawn, spawnSync } = require('child_process');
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
const A = { MAPPED: 0x0001, USERNAME: 0x0006, INTEGRITY: 0x0008,
  ERROR: 0x0009, CHANNEL: 0x000c, LIFETIME: 0x000d, XOR_PEER: 0x0012,
  DATA: 0x0013, REALM: 0x0014, NONCE: 0x0015, XOR_RELAYED: 0x0016,
  XOR_MAPPED: 0x0020, REQ_TRANSPORT: 0x0019, FINGERPRINT: 0x8028 };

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
function u32Attr(type, v) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(v >>> 0, 0);
  return attr(type, b);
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
// attrs: array of Buffers. key: long term key Buffer or null.
function build(method, cls, attrs, key) {
  const txn = crypto.randomBytes(12);
  let body = Buffer.concat(attrs);
  const totalLen = body.length + (key ? 24 : 0) + 8;
  const head = Buffer.alloc(20);
  head.writeUInt16BE(msgType(method, cls), 0);
  head.writeUInt16BE(totalLen, 2);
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
  const fp = (crc32(msg) ^ 0x5354554e) >>> 0;
  return { buf: Buffer.concat([msg, u32Attr(A.FINGERPRINT, fp)]), txn };
}
function parse(buf) {
  if (buf.length >= 4 && (buf[0] & 0xc0) === 0x40) {
    const len = buf.readUInt16BE(2);
    return { channel: buf.readUInt16BE(0), data: buf.subarray(4, 4 + len),
      raw: buf };
  }
  if (buf.length < 20) return null;
  const type = buf.readUInt16BE(0);
  const len = buf.readUInt16BE(2);
  const out = { type, raw: buf.subarray(0, 20 + len),
    txn: buf.subarray(8, 20), attrs: {} };
  out.method = (type & 0x000f) | ((type >> 1) & 0x0070) |
    ((type >> 2) & 0x0f80);
  out.cls = (type & 0x0100) && (type & 0x0010) ? 3
    : (type & 0x0100) ? 2 : (type & 0x0010) ? 1 : 0;
  let off = 20;
  const end = 20 + len;
  while (off + 4 <= end) {
    const t = buf.readUInt16BE(off);
    const alen = buf.readUInt16BE(off + 2);
    const value = buf.subarray(off + 4, off + 4 + alen);
    (out.attrs[t] = out.attrs[t] || []).push({ value, offset: off });
    off += 4 + ((alen + 3) & ~3);
  }
  return out;
}
function first(msg, type) {
  return msg && msg.attrs[type] ? msg.attrs[type][0].value : null;
}
function errorCode(msg) {
  const v = first(msg, A.ERROR);
  if (!v || v.length < 4) return 0;
  return ((v[2] & 0x07) * 100) + v[3];
}
function readXorAddr(v) {
  if (!v || v.length !== 8) return null;
  const port = v.readUInt16BE(2) ^ (MAGIC >>> 16);
  const ipNum = (v.readUInt32BE(4) ^ MAGIC) >>> 0;
  const ip = [ipNum >>> 24, (ipNum >> 16) & 255, (ipNum >> 8) & 255,
    ipNum & 255].join('.');
  return { ip, port };
}
function verifyIntegrity(msg, key) {
  const entry = msg && msg.attrs[A.INTEGRITY] &&
    msg.attrs[A.INTEGRITY][0];
  if (!entry) return false;
  const head = Buffer.from(msg.raw.subarray(0, entry.offset));
  head.writeUInt16BE((entry.offset - 20) + 24, 2);
  const mac = crypto.createHmac('sha1', key).update(head).digest();
  return mac.equals(entry.value);
}
function verifyFingerprint(msg) {
  const entry = msg && msg.attrs[A.FINGERPRINT] &&
    msg.attrs[A.FINGERPRINT][0];
  if (!entry) return false;
  const crc = (crc32(msg.raw.subarray(0, entry.offset)) ^ 0x5354554e) >>> 0;
  return crc === entry.value.readUInt32BE(0);
}
function longTermKey(username, realm, password) {
  return crypto.createHash('md5')
    .update(username + ':' + realm + ':' + password).digest();
}
function authAttrs(username, realm, nonce) {
  return [attr(A.USERNAME, Buffer.from(username)),
    attr(A.REALM, Buffer.from(realm)),
    attr(A.NONCE, Buffer.from(nonce))];
}

// UDP client with a small inbox.
function udpClient() {
  const sock = dgram.createSocket('udp4');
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
    sock,
    // Connected UDP. Some sandboxes block sendto to a new address but
    // allow a connected socket, and connected is fine everywhere.
    bind: () => new Promise(r => sock.bind(0, '127.0.0.1', () =>
      sock.connect(TURN_PORT, '127.0.0.1', r))),
    port: () => sock.address().port,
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
    async request(built, port) {
      const reply = this.waitFor(m => m && m.txn && m.txn.equals(built.txn));
      this.send(built.buf, port);
      return reply;
    },
    close: () => { try { sock.close(); } catch (e) {} }
  };
}

const SECRET = 'test-turn-secret-do-not-use';
const REALM = 'hacko-test';
const TURN_PORT = 13478;
const RELAY_MIN = 51000, RELAY_MAX = 51100;

async function turnTests() {
  if (!fs.existsSync(path.join(__dirname, 'hacko-turn'))) {
    const r = spawnSync('make', ['hacko-turn'], { cwd: __dirname,
      stdio: 'inherit' });
    if (r.status !== 0) throw new Error('make hacko-turn failed');
  }
  const server = spawn('./hacko-turn', [], {
    cwd: __dirname,
    env: Object.assign({}, process.env, {
      HACKO_TURN_SECRET: SECRET,
      HACKO_TURN_REALM: REALM,
      HACKO_TURN_PORT: String(TURN_PORT),
      HACKO_TURN_LISTEN: '127.0.0.1',
      HACKO_TURN_EXTERNAL_IP: '127.0.0.1',
      HACKO_TURN_RELAY_MIN: String(RELAY_MIN),
      HACKO_TURN_RELAY_MAX: String(RELAY_MAX),
      TURN_USERNAME: 'alice',
      TURN_CREDENTIAL: 'alice-password'
    }),
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let log = '';
  server.stdout.on('data', d => { log += d; });
  server.stderr.on('data', d => { log += d; });

  // UDP echo peer. Replies go through a connected socket for the
  // sandbox reason above, from the same port each time.
  const echo = dgram.createSocket('udp4');
  const echoGot = [];
  let echoBusy = Promise.resolve();
  echo.on('message', (buf, rinfo) => {
    echoGot.push(buf.toString());
    echoBusy = echoBusy.then(() => new Promise(resolve => {
      echo.connect(rinfo.port, rinfo.address, () => {
        echo.send(Buffer.from('echo:' + buf.toString()), () => {
          try { echo.disconnect(); } catch (e) {}
          resolve();
        });
      });
    }));
  });
  // Bind an explicit port so disconnect keeps the same port.
  const probe = dgram.createSocket('udp4');
  await new Promise(r => probe.bind(0, '127.0.0.1', r));
  const echoPort = probe.address().port;
  await new Promise(r => probe.close(r));
  await new Promise(r => echo.bind(echoPort, '127.0.0.1', r));

  const client = udpClient();
  await client.bind();
  try {
    await sleep(300);
    check('hacko-turn starts', log.includes('listening'));

    // Binding.
    let res = await client.request(build(M.BINDING, 0, []), TURN_PORT);
    const mapped = res && readXorAddr(first(res, A.XOR_MAPPED));
    check('binding success with xor-mapped address',
      !!res && res.cls === 2 && !!mapped &&
      mapped.ip === '127.0.0.1' && mapped.port === client.port());
    check('binding fingerprint valid', !!res && verifyFingerprint(res));

    // Allocate without auth: 401 with realm and nonce.
    const transport = attr(A.REQ_TRANSPORT,
      Buffer.from([17, 0, 0, 0]));
    res = await client.request(build(M.ALLOCATE, 0, [transport]), TURN_PORT);
    const realm = res && first(res, A.REALM) &&
      first(res, A.REALM).toString();
    const nonce = res && first(res, A.NONCE) &&
      first(res, A.NONCE).toString();
    check('allocate without auth is 401 with realm and nonce',
      !!res && res.cls === 3 && errorCode(res) === 401 &&
      realm === REALM && !!nonce);

    // Wrong password: still 401.
    let key = longTermKey('alice', REALM, 'wrong-password');
    res = await client.request(build(M.ALLOCATE, 0,
      [transport].concat(authAttrs('alice', REALM, nonce)), key), TURN_PORT);
    check('allocate with wrong password is 401',
      !!res && res.cls === 3 && errorCode(res) === 401);

    // Unknown nonce: 438 stale nonce.
    key = longTermKey('alice', REALM, 'alice-password');
    res = await client.request(build(M.ALLOCATE, 0,
      [transport].concat(authAttrs('alice', REALM, 'no-such-nonce')), key),
      TURN_PORT);
    check('allocate with unknown nonce is 438',
      !!res && res.cls === 3 && errorCode(res) === 438);
    const nonce2 = res && first(res, A.NONCE) &&
      first(res, A.NONCE).toString();

    // Allocate with static long term credentials.
    res = await client.request(build(M.ALLOCATE, 0,
      [transport].concat(authAttrs('alice', REALM, nonce2)), key), TURN_PORT);
    const relayed = res && readXorAddr(first(res, A.XOR_RELAYED));
    const lifetime = res && first(res, A.LIFETIME) &&
      first(res, A.LIFETIME).readUInt32BE(0);
    check('allocate success with relayed address in range',
      !!res && res.cls === 2 && !!relayed && relayed.ip === '127.0.0.1' &&
      relayed.port >= RELAY_MIN && relayed.port <= RELAY_MAX &&
      lifetime > 0);
    check('allocate response integrity valid',
      !!res && verifyIntegrity(res, key) && verifyFingerprint(res));

    // Send before permission: dropped.
    const sendInd = payload => build(M.SEND, 1,
      [xorAddrAttr(A.XOR_PEER, '127.0.0.1', echoPort),
       attr(A.DATA, Buffer.from(payload))]);
    client.send(sendInd('too-early').buf, TURN_PORT);
    res = await client.waitFor(m => m && m.method === M.DATA, 400);
    check('send indication without permission is dropped',
      res === null && !echoGot.includes('too-early'));

    // Create permission, then send indication relays both ways.
    res = await client.request(build(M.CREATE_PERMISSION, 0,
      [xorAddrAttr(A.XOR_PEER, '127.0.0.1', echoPort)]
        .concat(authAttrs('alice', REALM, nonce2)), key), TURN_PORT);
    check('create permission success', !!res && res.cls === 2);

    const dataWait = client.waitFor(m => m && m.method === M.DATA);
    client.send(sendInd('hello-turn').buf, TURN_PORT);
    res = await dataWait;
    const peer = res && readXorAddr(first(res, A.XOR_PEER));
    check('send indication relays to peer and data indication back',
      !!res && first(res, A.DATA).toString() === 'echo:hello-turn' &&
      !!peer && peer.port === echoPort && echoGot.includes('hello-turn'));

    // Refresh.
    res = await client.request(build(M.REFRESH, 0,
      [u32Attr(A.LIFETIME, 600)]
        .concat(authAttrs('alice', REALM, nonce2)), key), TURN_PORT);
    check('refresh success with lifetime',
      !!res && res.cls === 2 &&
      first(res, A.LIFETIME).readUInt32BE(0) === 600);

    // Channel bind, then channel data both ways.
    const chanAttr = Buffer.alloc(4);
    chanAttr.writeUInt16BE(0x4001, 0);
    res = await client.request(build(M.CHANNEL_BIND, 0,
      [attr(A.CHANNEL, chanAttr),
       xorAddrAttr(A.XOR_PEER, '127.0.0.1', echoPort)]
        .concat(authAttrs('alice', REALM, nonce2)), key), TURN_PORT);
    check('channel bind success', !!res && res.cls === 2);

    const chanWait = client.waitFor(m => m && m.channel === 0x4001);
    const payload = Buffer.from('via-channel');
    const frame = Buffer.alloc(4 + payload.length);
    frame.writeUInt16BE(0x4001, 0);
    frame.writeUInt16BE(payload.length, 2);
    payload.copy(frame, 4);
    client.send(frame, TURN_PORT);
    res = await chanWait;
    check('channel data relays both ways',
      !!res && res.data.toString() === 'echo:via-channel' &&
      echoGot.includes('via-channel'));

    // Refresh with lifetime 0 deletes the allocation.
    res = await client.request(build(M.REFRESH, 0,
      [u32Attr(A.LIFETIME, 0)]
        .concat(authAttrs('alice', REALM, nonce2)), key), TURN_PORT);
    check('refresh lifetime 0 success', !!res && res.cls === 2);
    res = await client.request(build(M.CREATE_PERMISSION, 0,
      [xorAddrAttr(A.XOR_PEER, '127.0.0.1', echoPort)]
        .concat(authAttrs('alice', REALM, nonce2)), key), TURN_PORT);
    check('permission after delete is 437 allocation mismatch',
      !!res && res.cls === 3 && errorCode(res) === 437);

    // TCP relay to peers is not supported: 442.
    res = await client.request(build(M.ALLOCATE, 0,
      [attr(A.REQ_TRANSPORT, Buffer.from([6, 0, 0, 0]))]
        .concat(authAttrs('alice', REALM, nonce2)), key), TURN_PORT);
    check('allocate tcp transport is 442',
      !!res && res.cls === 3 && errorCode(res) === 442);

    // Expired REST credential rejected.
    const now = Math.floor(Date.now() / 1000);
    const expiredUser = (now - 60) + ':user1';
    const expiredPass = crypto.createHmac('sha1', SECRET)
      .update(expiredUser).digest('base64');
    res = await client.request(build(M.ALLOCATE, 0,
      [transport].concat(authAttrs(expiredUser, REALM, nonce2)),
      longTermKey(expiredUser, REALM, expiredPass)), TURN_PORT);
    check('expired REST credential rejected with 401',
      !!res && res.cls === 3 && errorCode(res) === 401);

    // Valid REST credential accepted, and works for later requests.
    const restUser = (now + 3600) + ':user1';
    const restPass = crypto.createHmac('sha1', SECRET)
      .update(restUser).digest('base64');
    const restKey = longTermKey(restUser, REALM, restPass);
    res = await client.request(build(M.ALLOCATE, 0,
      [transport].concat(authAttrs(restUser, REALM, nonce2)), restKey),
      TURN_PORT);
    const restRelayed = res && readXorAddr(first(res, A.XOR_RELAYED));
    check('valid REST credential allocate success',
      !!res && res.cls === 2 && !!restRelayed &&
      restRelayed.port >= RELAY_MIN && restRelayed.port <= RELAY_MAX);
    res = await client.request(build(M.CREATE_PERMISSION, 0,
      [xorAddrAttr(A.XOR_PEER, '127.0.0.1', echoPort)]
        .concat(authAttrs(restUser, REALM, nonce2)), restKey), TURN_PORT);
    check('REST credential create permission success',
      !!res && res.cls === 2);
    const restDataWait = client.waitFor(m => m && m.method === M.DATA);
    client.send(sendInd('rest-relay').buf, TURN_PORT);
    res = await restDataWait;
    check('REST allocation relays data',
      !!res && first(res, A.DATA).toString() === 'echo:rest-relay');

    // Allocation expiry: short lifetime, then it is gone.
    const client2 = udpClient();
    await client2.bind();
    res = await client2.request(build(M.ALLOCATE, 0,
      [transport, u32Attr(A.LIFETIME, 2)]
        .concat(authAttrs(restUser, REALM, nonce2)), restKey), TURN_PORT);
    check('short lifetime allocate success', !!res && res.cls === 2);
    await sleep(3200);
    res = await client2.request(build(M.CREATE_PERMISSION, 0,
      [xorAddrAttr(A.XOR_PEER, '127.0.0.1', echoPort)]
        .concat(authAttrs(restUser, REALM, nonce2)), restKey), TURN_PORT);
    check('allocation expires on its own',
      !!res && res.cls === 3 && errorCode(res) === 437);
    client2.close();

    // TURN over TCP: binding, 401, then allocate with REST credentials.
    const tcpRes = await tcpTurn(now);
    check('tcp binding and allocate with REST credential', tcpRes);
  } finally {
    client.close();
    echo.close();
    server.kill();
  }
}

function tcpTurn(now) {
  return new Promise(resolve => {
    const sock = net.connect(TURN_PORT, '127.0.0.1');
    let buf = Buffer.alloc(0);
    const inbox = [];
    const waiters = [];
    function deliver(msg) {
      const i = waiters.findIndex(w => w.txn.equals(msg.txn));
      if (i >= 0) waiters.splice(i, 1)[0].resolve(msg);
      else inbox.push(msg);
    }
    sock.on('data', chunk => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 20) {
        const frameLen = 20 + buf.readUInt16BE(2);
        if (buf.length < frameLen) break;
        deliver(parse(buf.subarray(0, frameLen)));
        buf = buf.subarray(frameLen);
      }
    });
    sock.on('error', () => resolve(false));
    function request(built) {
      return new Promise(res => {
        const timer = setTimeout(() => res(null), 3000);
        waiters.push({ txn: built.txn, resolve: m => {
          clearTimeout(timer);
          res(m);
        } });
        sock.write(built.buf);
      });
    }
    sock.on('connect', async () => {
      try {
        let res = await request(build(M.BINDING, 0, []));
        if (!res || res.cls !== 2) return resolve(false);
        const transport = attr(A.REQ_TRANSPORT, Buffer.from([17, 0, 0, 0]));
        res = await request(build(M.ALLOCATE, 0, [transport]));
        if (!res || errorCode(res) !== 401) return resolve(false);
        const nonce = first(res, A.NONCE).toString();
        const user = (now + 3600) + ':tcpuser';
        const pass = crypto.createHmac('sha1', SECRET)
          .update(user).digest('base64');
        res = await request(build(M.ALLOCATE, 0,
          [transport].concat(authAttrs(user, REALM, nonce)),
          longTermKey(user, REALM, pass)));
        const relayed = res && readXorAddr(first(res, A.XOR_RELAYED));
        sock.end();
        resolve(!!res && res.cls === 2 && !!relayed);
      } catch (e) {
        resolve(false);
      }
    });
  });
}

// Call config shape on one backend.
async function callConfig(label, cmd, args, port, env, expect) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-turn-test-'));
  const baseEnv = Object.assign({}, process.env, {
    PORT: String(port), HOST: '127.0.0.1',
    DATA_FILE: path.join(dir, 'hacko.db'),
    UPLOAD_DIR: path.join(dir, 'uploads')
  }, env);
  for (const k of ['HACKO_TURN_SECRET', 'TURN_SECRET', 'HACKO_TURN_URL',
      'TURN_URL', 'TURN_USERNAME', 'TURN_CREDENTIAL']) {
    if (!(k in env)) delete baseEnv[k];
  }
  const server = spawn(cmd, args, { cwd: __dirname, env: baseEnv,
    stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  server.stdout.on('data', d => { log += d; });
  server.stderr.on('data', d => { log += d; });
  const base = 'http://127.0.0.1:' + port;
  try {
    let up = false;
    for (let i = 0; i < 100; i++) {
      try { await fetch(base + '/'); up = true; break; }
      catch (e) { await sleep(100); }
    }
    if (!up) {
      check(label + ' server starts', false);
      console.log(log.slice(-500));
      return;
    }
    const jar = {};
    async function call(method, route, body) {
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
    await call('GET', '/');
    const signup = await call('POST', '/api/signup', {
      username: 'turnuser', password: 'turnuser-password-1',
      displayName: 'turnuser', email: 'turnuser@example.com'
    });
    const userId = signup.data.me && signup.data.me.id;
    const config = await call('GET', '/api/call/config');
    const ice = config.data.iceServers || [];
    const turn = ice.find(e => JSON.stringify(e.urls).includes('turn:'));
    check(label + ' call config has stun and turn',
      config.status === 200 && ice.length === 2 && !!turn &&
      String(ice[0].urls[0]).startsWith('stun:'));
    if (expect === 'rest') {
      const now = Math.floor(Date.now() / 1000);
      const match = turn && /^(\d+):(.+)$/.exec(turn.username || '');
      const expiry = match ? Number(match[1]) : 0;
      check(label + ' turn urls are udp and tcp',
        !!turn && turn.urls.includes(
          'turn:turn.example.com:3478?transport=udp') &&
        turn.urls.includes('turn:turn.example.com:3478?transport=tcp'));
      check(label + ' username is expiry:userid about 1h out',
        !!match && match[2] === String(userId).replace(/[: ]/g, '-') &&
        expiry > now + 3500 && expiry < now + 3700);
      const want = crypto.createHmac('sha1', SECRET)
        .update(turn ? turn.username : '').digest('base64');
      check(label + ' credential is base64 HMAC of username',
        !!turn && turn.credential === want);
      check(label + ' secret not in call config reply',
        !config.text.includes(SECRET));
    } else {
      check(label + ' static turn credentials unchanged',
        !!turn && turn.urls.length === 1 &&
        turn.urls[0] === 'turn:turn.example.com:3478' &&
        turn.username === 'static-name' &&
        turn.credential === 'static-credential');
    }
  } finally {
    server.kill();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function main() {
  await turnTests();
  const restEnv = { HACKO_TURN_SECRET: SECRET,
    HACKO_TURN_URL: 'turn:turn.example.com:3478' };
  const staticEnv = { TURN_URL: 'turn:turn.example.com:3478',
    TURN_USERNAME: 'static-name', TURN_CREDENTIAL: 'static-credential' };
  if (fs.existsSync(path.join(__dirname, 'hacko-server'))) {
    await callConfig('cpp rest', './hacko-server', [], 13491, restEnv, 'rest');
    await callConfig('cpp static', './hacko-server', [], 13492, staticEnv,
      'static');
  } else {
    console.log('skip cpp call config, hacko-server not built');
  }
  await callConfig('node rest', 'node', ['server.js'], 13493, restEnv, 'rest');
  await callConfig('node static', 'node', ['server.js'], 13494, staticEnv,
    'static');
  console.log(passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}

main().catch(e => {
  console.error(e);
  process.exit(1);
});
