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
function udpClient(turnPort) {
  turnPort = turnPort || TURN_PORT;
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
      sock.connect(turnPort, '127.0.0.1', r))),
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


const transportAttr = () => attr(A.REQ_TRANSPORT, Buffer.from([17, 0, 0, 0]));
async function allocateClient(turnPort, realm, username, password) {
  const client = udpClient(turnPort);
  await client.bind();
  let res = await client.request(
    build(M.ALLOCATE, 0, [transportAttr()]), turnPort);
  const nonce = res && first(res, A.NONCE) &&
    first(res, A.NONCE).toString();
  const key = longTermKey(username, realm, password);
  res = await client.request(build(M.ALLOCATE, 0,
    [transportAttr()].concat(authAttrs(username, realm, nonce)), key),
    turnPort);
  const relayed = res && readXorAddr(first(res, A.XOR_RELAYED));
  return { client, res, nonce, key, username, realm, relayed };
}
async function permission(alloc, peer) {
  return alloc.client.request(build(M.CREATE_PERMISSION, 0,
    [xorAddrAttr(A.XOR_PEER, peer.ip, peer.port)]
      .concat(authAttrs(alloc.username, alloc.realm, alloc.nonce)),
    alloc.key));
}
function sendIndication(peer, payload) {
  return build(M.SEND, 1,
    [xorAddrAttr(A.XOR_PEER, peer.ip, peer.port),
     attr(A.DATA, Buffer.from(payload))]);
}
// Two allocated clients relay to each other, both ways, through
// permissions and send/data indications. This is the call media path.
async function relayBetween(a, b) {
  if (!a.relayed || !b.relayed) return false;
  let res = await permission(a, b.relayed);
  if (!res || res.cls !== 2) return false;
  res = await permission(b, a.relayed);
  if (!res || res.cls !== 2) return false;
  const waitB = b.client.waitFor(m => m && m.method === M.DATA);
  a.client.send(sendIndication(b.relayed, 'hello-from-a').buf);
  res = await waitB;
  if (!res || first(res, A.DATA).toString() !== 'hello-from-a')
    return false;
  const peer = readXorAddr(first(res, A.XOR_PEER));
  if (!peer || peer.port !== a.relayed.port) return false;
  const waitA = a.client.waitFor(m => m && m.method === M.DATA);
  b.client.send(sendIndication(a.relayed, 'hello-from-b').buf);
  res = await waitA;
  return !!res && first(res, A.DATA).toString() === 'hello-from-b';
}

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
      HACKO_TURN_USERNAME: 'alice',
      HACKO_TURN_PASSWORD: 'alice-password'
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

    // Two clients relay to each other through their allocations.
    const peerB = await allocateClient(TURN_PORT, REALM,
      (now + 3600) + ':user2',
      crypto.createHmac('sha1', SECRET)
        .update((now + 3600) + ':user2').digest('base64'));
    check('second client allocate success',
      !!peerB.res && peerB.res.cls === 2 && !!peerB.relayed);
    const restAlloc = { client, nonce: nonce2, key: restKey,
      username: restUser, realm: REALM, relayed: restRelayed };
    check('two clients relay data both ways',
      await relayBetween(restAlloc, peerB));
    // Channel data from B to A, data indication back from A to B.
    const chanB = Buffer.alloc(4);
    chanB.writeUInt16BE(0x4002, 0);
    res = await peerB.client.request(build(M.CHANNEL_BIND, 0,
      [attr(A.CHANNEL, chanB),
       xorAddrAttr(A.XOR_PEER, restRelayed.ip, restRelayed.port)]
        .concat(authAttrs(peerB.username, REALM, peerB.nonce)),
      peerB.key), TURN_PORT);
    check('second client channel bind to first relay', !!res && res.cls === 2);
    const chanPayload = Buffer.from('channel-from-b');
    const chanFrame = Buffer.alloc(4 + chanPayload.length);
    chanFrame.writeUInt16BE(0x4002, 0);
    chanFrame.writeUInt16BE(chanPayload.length, 2);
    chanPayload.copy(chanFrame, 4);
    const waitAChan = client.waitFor(m => m && m.method === M.DATA);
    peerB.client.send(chanFrame);
    res = await waitAChan;
    check('channel data relays between clients',
      !!res && first(res, A.DATA).toString() === 'channel-from-b');
    peerB.client.close();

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
    // Public TURN: private peers denied, per user quota, rate limit.
    const pub = await publicTurnTests(now);
    check('public TURN denies private peer, quota and rate limit', pub);
  } finally {
    client.close();
    echo.close();
    server.kill();
  }
}


async function publicTurnTests(now) {
  const port = TURN_PORT + 1;
  const server = spawn('./hacko-turn', [], {
    cwd: __dirname,
    env: Object.assign({}, process.env, {
      HACKO_TURN_SECRET: SECRET,
      HACKO_TURN_REALM: REALM,
      HACKO_TURN_PORT: String(port),
      HACKO_TURN_LISTEN: '127.0.0.1',
      TURN_PUBLIC_IP: '1.2.3.4',
      HACKO_TURN_RELAY_MIN: String(RELAY_MIN + 200),
      HACKO_TURN_RELAY_MAX: String(RELAY_MAX + 200),
      HACKO_TURN_MAX_PER_USER: '1',
      HACKO_TURN_REQUESTS_PER_MINUTE: '20'
    }),
    stdio: ['ignore', 'pipe', 'pipe']
  });
  try {
    await sleep(300);
    const user = (now + 3600) + ':pubuser';
    const pass = crypto.createHmac('sha1', SECRET).update(user)
      .digest('base64');
    const a = await allocateClient(port, REALM, user, pass);
    if (!a.relayed || a.relayed.ip !== '1.2.3.4') return false;
    let res = await permission(a, { ip: '127.0.0.1', port: 9999 });
    if (!res || errorCode(res) !== 403) return false;
    res = await permission(a, { ip: '5.6.7.8', port: 9999 });
    if (!res || res.cls !== 2) return false;
    const b = await allocateClient(port, REALM, user, pass);
    const quotaOk = !!b.res && errorCode(b.res) === 486;
    b.client.close();
    // Flood binding requests past the per IP rate limit.
    let last = null;
    for (let i = 0; i < 30; i++) {
      last = await a.client.request(build(M.BINDING, 0, []), port);
      if (!last) break;
    }
    a.client.close();
    return quotaOk && last === null;
  } finally {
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
  for (const k of ['HACKO_TURN_SECRET', 'HACKO_TURN_URL',
      'TURN_PUBLIC_IP', 'HACKO_TURN_EXTERNAL_IP', 'HACKO_TURN_PORT',
      'HACKO_TURN_AUTOSTART', 'HACKO_TURN_BIN', 'HACKO_TURN_TTL']) {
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
    if (expect === 'off') {
      // Nothing set: TURN is on by default on this machine LAN
      // address. No outside STUN or TURN service.
      check(label + ' call config has own TURN on by default',
        config.status === 200 && Array.isArray(ice) && ice.length === 2 &&
        !!turn && config.data.turn && config.data.turn.on === true &&
        config.data.turn.scope === 'lan' &&
        !config.text.includes('google'));
      return;
    }
    const wantHost = expect === 'auto' ? '127.0.0.1' : '1.2.3.4';
    const wantPort = env.HACKO_TURN_PORT || '3478';
    check(label + ' call config has own stun and turn',
      config.status === 200 && ice.length === 2 && !!turn &&
      ice[0].urls[0] === 'stun:' + wantHost + ':' + wantPort);
    check(label + ' turn urls are udp and tcp',
      !!turn &&
      turn.urls.includes('turn:' + wantHost + ':' + wantPort +
        '?transport=udp') &&
      turn.urls.includes('turn:' + wantHost + ':' + wantPort +
        '?transport=tcp'));
    const now = Math.floor(Date.now() / 1000);
    const match = turn && /^(\d+):(.+)$/.exec(turn.username || '');
    const expiry = match ? Number(match[1]) : 0;
    check(label + ' username is expiry:userid about 1h out',
      !!match && match[2] === String(userId).replace(/[: ]/g, '-') &&
      expiry > now + 3500 && expiry < now + 3700);
    if (expect === 'separate') {
      const want = crypto.createHmac('sha1', SECRET)
        .update(turn ? turn.username : '').digest('base64');
      check(label + ' credential is base64 HMAC of username',
        !!turn && turn.credential === want);
      check(label + ' secret not in call config reply',
        !config.text.includes(SECRET));
    }
    if (expect === 'auto') {
      check(label + ' generated secret not in call config reply',
        !!turn && !!turn.credential && turn.credential.length >= 20);
      // End to end: the credential Hacko handed out allocates on the
      // TURN Hacko auto started, and two clients relay both ways.
      const a = await allocateClient(Number(wantPort), 'hacko',
        turn.username, turn.credential);
      const b = await allocateClient(Number(wantPort), 'hacko',
        turn.username, turn.credential);
      check(label + ' auto started TURN allocates with config credential',
        !!a.relayed && !!b.relayed &&
        a.relayed.ip === '127.0.0.1' && b.relayed.ip === '127.0.0.1');
      check(label + ' auto started TURN relays between two clients',
        await relayBetween(a, b));
      a.client.close();
      b.client.close();
    }
  } finally {
    server.kill();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function main() {
  await turnTests();
  const separateEnv = { HACKO_TURN_SECRET: SECRET,
    TURN_PUBLIC_IP: '1.2.3.4', HACKO_TURN_AUTOSTART: '0' };
  if (fs.existsSync(path.join(__dirname, 'hacko-server'))) {
    await callConfig('cpp auto', './hacko-server', [], 13491,
      { TURN_PUBLIC_IP: '127.0.0.1', HACKO_TURN_PORT: '13481' }, 'auto');
    await callConfig('cpp separate', './hacko-server', [], 13492,
      separateEnv, 'separate');
    await callConfig('cpp default', './hacko-server', [], 13495, {}, 'off');
  } else {
    console.log('skip cpp call config, hacko-server not built');
  }
  await callConfig('node auto', 'node', ['server.js'], 13493,
    { TURN_PUBLIC_IP: '127.0.0.1', HACKO_TURN_PORT: '13483' }, 'auto');
  await callConfig('node separate', 'node', ['server.js'], 13494,
    separateEnv, 'separate');
  await callConfig('node default', 'node', ['server.js'], 13496, {}, 'off');
  console.log(passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}

main().catch(e => {
  console.error(e);
  process.exit(1);
});
