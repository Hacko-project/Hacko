// TURN routed through Swarm Shield, end to end with real clients.
// Real Go Swarm Shield, Node Hacko with built in TURN, and the
// C++ hacko-turn standalone. Proves: call config shows TURN and
// shield state, guest gets no credential, bad TURN credentials
// are refused and reported until the address is blocked, blocked
// allocate and refresh get TURN 403 with no relay, another
// address still allocates and relays both ways, and C++ TURN
// denies a shield blocked address while another address works.
// Secrets are made per run. Needs Go and g++ here, skips plainly
// without them. Run: npm run test:turn-shield
const { spawn, execFileSync } = require('child_process');
const crypto = require('crypto');
const dgram = require('dgram');
const fs = require('fs');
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
  CREATE_PERMISSION: 8 };
const A = { USERNAME: 0x0006, INTEGRITY: 0x0008, ERROR: 0x0009,
  LIFETIME: 0x000d, XOR_PEER: 0x0012, DATA: 0x0013, REALM: 0x0014,
  NONCE: 0x0015, XOR_RELAYED: 0x0016, REQ_TRANSPORT: 0x0019,
  XOR_MAPPED: 0x0020, FINGERPRINT: 0x8028 };
const crcTable = [];
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let j = 0; j < 8; j++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  crcTable[i] = c >>> 0;
}
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function attr(type, value) {
  const head = Buffer.alloc(4);
  head.writeUInt16BE(type, 0);
  head.writeUInt16BE(value.length, 2);
  return Buffer.concat([head, value,
    Buffer.alloc((4 - (value.length % 4)) % 4)]);
}
function xorAddrAttr(type, ip, port) {
  const b = Buffer.alloc(8);
  b[1] = 1;
  b.writeUInt16BE(port ^ (MAGIC >>> 16), 2);
  const p = ip.split('.').map(Number);
  const n = ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
  b.writeUInt32BE((n ^ MAGIC) >>> 0, 4);
  return attr(type, b);
}
function build(method, cls, attrs, key) {
  let t = (method & 0x000f) | ((method & 0x0070) << 1) |
    ((method & 0x0f80) << 2);
  if (cls === 1) t |= 0x0010;
  if (cls === 2) t |= 0x0100;
  if (cls === 3) t |= 0x0110;
  const txn = crypto.randomBytes(12);
  let body = Buffer.concat(attrs);
  const head = Buffer.alloc(20);
  head.writeUInt16BE(t, 0);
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
    const ty = buf.readUInt16BE(off);
    const alen = buf.readUInt16BE(off + 2);
    (out.attrs[ty] = out.attrs[ty] || [])
      .push(buf.subarray(off + 4, off + 4 + alen));
    off += 4 + ((alen + 3) & ~3);
  }
  return out;
}
const first = (m, t) => m && m.attrs[t] ? m.attrs[t][0] : null;
const errorCode = m => {
  const v = first(m, A.ERROR);
  return v && v.length >= 4 ? ((v[2] & 0x07) * 100) + v[3] : 0;
};
function readXorAddr(v) {
  if (!v || v.length !== 8) return null;
  const n = (v.readUInt32BE(4) ^ MAGIC) >>> 0;
  return { ip: [n >>> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255]
    .join('.'), port: v.readUInt16BE(2) ^ (MAGIC >>> 16) };
}
const longTermKey = (u, r, p) =>
  crypto.createHash('md5').update(u + ':' + r + ':' + p).digest();
const authAttrs = (u, r, n) => [attr(A.USERNAME, Buffer.from(u)),
  attr(A.REALM, Buffer.from(r)), attr(A.NONCE, Buffer.from(n))];
const transportAttr = () =>
  attr(A.REQ_TRANSPORT, Buffer.from([17, 0, 0, 0]));

function udpClient(turnPort, sourceIp) {
  const sock = dgram.createSocket('udp4');
  sock.on('error', () => {});
  const inbox = [], waiters = [];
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
    bind: () => new Promise(r => sock.bind(0, sourceIp, () =>
      sock.connect(turnPort, '127.0.0.1', r))),
    send: buf => sock.send(buf),
    waitFor(pred, ms) {
      const i = inbox.findIndex(pred);
      if (i >= 0) return Promise.resolve(inbox.splice(i, 1)[0]);
      return new Promise(resolve => {
        const w = { pred, resolve, timer: null };
        w.timer = setTimeout(() => {
          const j = waiters.indexOf(w);
          if (j >= 0) waiters.splice(j, 1);
          resolve(null);
        }, ms || 3000);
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
async function allocate(turnPort, sourceIp, username, password) {
  const client = udpClient(turnPort, sourceIp);
  await client.bind();
  let res = await client.request(build(M.ALLOCATE, 0, [transportAttr()]));
  const realm = res && first(res, A.REALM) && first(res, A.REALM).toString();
  const nonce = res && first(res, A.NONCE) && first(res, A.NONCE).toString();
  if (!realm || !nonce) return { client, res, challenge: res };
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
const sendInd = (peer, payload) => build(M.SEND, 1,
  [xorAddrAttr(A.XOR_PEER, peer.ip, peer.port),
   attr(A.DATA, Buffer.from(payload))]);

const SHIELD = 18191, HACKO = 18756, TURN = 15478, CPP_TURN = 15479;
const shieldSecret = crypto.randomBytes(32).toString('hex');
const children = [];
function track(child) {
  let log = '';
  child.stdout.on('data', d => { log += d; });
  child.stderr.on('data', d => { log += d; });
  child.log = () => log;
  children.push(child);
  return child;
}
async function waitHttp(url, ms) {
  const start = Date.now();
  while (Date.now() - start < (ms || 15000)) {
    try { const r = await fetch(url); await r.text(); return true; }
    catch (e) { await sleep(200); }
  }
  return false;
}
async function shieldBlocked(ip) {
  const r = await fetch('http://127.0.0.1:' + SHIELD +
    '/api/hacko/check?ip=' + ip,
    { headers: { 'X-Hacko-Shield-Secret': shieldSecret } });
  const j = await r.json().catch(() => ({}));
  return !!j.blocked;
}
function makeClient(base) {
  const jar = {};
  return { async call(method, route, body) {
    const headers = {};
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const cookie = Object.entries(jar).map(([k, v]) => k + '=' + v)
      .join('; ');
    if (cookie) headers.Cookie = cookie;
    if (method !== 'GET' && jar.hacko_csrf)
      headers['X-CSRF-Token'] = jar.hacko_csrf;
    const res = await fetch(base + route, { method, headers,
      body: body === undefined ? undefined : JSON.stringify(body) });
    for (const sc of res.headers.getSetCookie()) {
      const pair = sc.split(';')[0];
      const eq = pair.indexOf('=');
      if (eq > 0) jar[pair.slice(0, eq).trim()] = pair.slice(eq + 1).trim();
    }
    const text = await res.text();
    let data = {};
    try { data = JSON.parse(text); } catch (e) {}
    return { status: res.status, data, text };
  } };
}

(async () => {
  const goBin = ['/tmp/go/bin/go', 'go'].find(g => {
    try { execFileSync(g, ['version'], { stdio: 'ignore' }); return true; }
    catch (e) { return false; }
  });
  let gpp = true;
  try { execFileSync('g++', ['--version'], { stdio: 'ignore' }); }
  catch (e) { gpp = false; }
  if (!goBin || !gpp) {
    console.log('skip - need Go and g++ here, turn shield test not run');
    console.log('0 passed, 0 failed');
    return;
  }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'turn-shield-'));
  try {
    const shieldBin = path.join(tmp, 'swarm-shield-bin');
    execFileSync(goBin, ['build', '-o', shieldBin, '.'], {
      cwd: path.join(__dirname, 'swarm-shield', 'swarm-shield'),
      env: Object.assign({}, process.env, {
        GOCACHE: path.join(os.homedir(), '.cache', 'go-build'),
        GOPATH: path.join(os.homedir(), '.cache', 'gopath') }),
      stdio: 'pipe' });
    const cppTurnBin = path.join(tmp, 'hacko-turn');
    execFileSync('g++', ['-O2', '-std=c++17', '-pthread', '-o',
      cppTurnBin, 'hacko-turn.cpp', '-lcrypto'],
      { cwd: __dirname, stdio: 'pipe' });
    check('go shield and cpp turn build', true);

    track(spawn(shieldBin, [], {
      cwd: path.join(__dirname, 'swarm-shield', 'swarm-shield'),
      env: Object.assign({}, process.env, {
        HOST: '127.0.0.1', PORT: String(SHIELD),
        CONSENSUS_ENABLED: 'true',
        CONSENSUS_SECRET: crypto.randomBytes(32).toString('hex'),
        HACKO_SHIELD_SECRET: shieldSecret,
        JWT_SECRET: crypto.randomBytes(32).toString('hex') }),
      stdio: ['ignore', 'pipe', 'pipe'] }));
    check('swarm shield starts',
      await waitHttp('http://127.0.0.1:' + SHIELD + '/healthz'));

    const hacko = track(spawn('node', ['server.js'], {
      cwd: __dirname,
      env: Object.assign({}, process.env, {
        PORT: String(HACKO), HOST: '127.0.0.1',
        DATA_FILE: path.join(tmp, 'hacko.db'),
        UPLOAD_DIR: path.join(tmp, 'uploads'),
        HACKO_TURN_PORT: String(TURN),
        TURN_PUBLIC_IP: '127.0.0.1',
        HACKO_TURN_RELAY_MIN: '51400', HACKO_TURN_RELAY_MAX: '51500',
        HACKO_TURN_BIN: path.join(tmp, 'no-such-hacko-turn'),
        HACKO_SWARM_SHIELD: '1',
        HACKO_SWARM_SHIELD_PORT: String(SHIELD),
        HACKO_SHIELD_SECRET: shieldSecret }),
      stdio: ['ignore', 'pipe', 'pipe'] }));
    const base = 'http://127.0.0.1:' + HACKO;
    check('hacko starts with turn and shield',
      await waitHttp(base + '/api/health'));
    await sleep(500);
    check('log says shield protection on',
      /Swarm Shield/.test(hacko.log()));

    const owner = makeClient(base);
    await owner.call('GET', '/');
    const su = await owner.call('POST', '/api/signup', {
      username: 'turnshield', password: 'turnshield-password-1',
      displayName: 'turnshield', email: 'turnshield@example.com' });
    check('signup works', su.status === 200 || su.status === 201);
    const config = await owner.call('GET', '/api/call/config');
    const ice = config.data.iceServers || [];
    const turn = ice.find(e => JSON.stringify(e.urls).includes('turn:'));
    check('call config has own turn udp and tcp',
      config.status === 200 && !!turn &&
      turn.urls.some(u => u.endsWith('?transport=udp')) &&
      turn.urls.some(u => u.endsWith('?transport=tcp')));
    check('call config shows turn on host port shield on',
      !!config.data.turn && config.data.turn.on === true &&
      !!config.data.turn.host && config.data.turn.port === TURN &&
      !!config.data.turn.shield && config.data.turn.shield.on === true &&
      config.data.turn.shield.goService === SHIELD &&
      !!config.data.swarmShield && config.data.swarmShield.on === true);
    const anon = makeClient(base);
    const anonConfig = await anon.call('GET', '/api/call/config');
    check('logged out gets no turn credential',
      anonConfig.status >= 400 && !anonConfig.text.includes('turn:'));

    // Two good allocations from another address relay both ways.
    const a = await allocate(TURN, '127.0.0.2', turn.username,
      turn.credential);
    const b = await allocate(TURN, '127.0.0.2', turn.username,
      turn.credential);
    check('two clients allocate through shield',
      !!a.relayed && !!b.relayed);
    await permission(a, b.relayed);
    await permission(b, a.relayed);
    const gotB = b.client.waitFor(m => m && m.method === M.DATA);
    a.client.send(sendInd(b.relayed, 'hello-b').buf);
    const dataB = await gotB;
    check('relay a to b', !!dataB &&
      first(dataB, A.DATA).toString() === 'hello-b');
    const gotA = a.client.waitFor(m => m && m.method === M.DATA);
    b.client.send(sendInd(a.relayed, 'hello-a').buf);
    const dataA = await gotA;
    check('relay b to a', !!dataA &&
      first(dataA, A.DATA).toString() === 'hello-a');

    // Bad credentials from 127.0.0.1: refused, reported, blocked.
    let badRefused = 0;
    for (let i = 0; i < 8 && !(await shieldBlocked('127.0.0.1')); i++) {
      const bad = await allocate(TURN, '127.0.0.1', turn.username,
        'wrong-password');
      if (errorCode(bad.res) === 401) badRefused++;
      bad.client.close();
      await sleep(300);
    }
    check('bad turn credential refused 401', badRefused > 0);
    check('bad credentials reported, address blocked in shield',
      await shieldBlocked('127.0.0.1'));
    await sleep(2500);  // Hacko polls blocked list every 2s
    const blockedAlloc = await allocate(TURN, '127.0.0.1',
      turn.username, turn.credential);
    check('blocked address allocate gets turn 403 no relay',
      errorCode(blockedAlloc.res) === 403 ||
      errorCode(blockedAlloc.challenge) === 403);
    blockedAlloc.client.close();
    // Refresh from a blocked address is refused too. Use the good
    // allocation shape but from the blocked source: fresh client,
    // authed refresh with no allocation must hit shield first.
    const probe = udpClient(TURN, '127.0.0.1');
    await probe.bind();
    const refreshRes = await probe.request(
      build(M.REFRESH, 0, [attr(A.LIFETIME,
        Buffer.from([0, 0, 2, 88]))]));
    check('blocked address refresh gets turn 403',
      errorCode(refreshRes) === 403);
    probe.close();
    const stillGood = await allocate(TURN, '127.0.0.2', turn.username,
      turn.credential);
    check('other address still allocates', !!stillGood.relayed);
    stillGood.client.close();
    a.client.close(); b.client.close();

    // C++ hacko-turn standalone, shield env set, same block list.
    const cppSecret = crypto.randomBytes(32).toString('hex');
    const cppTurn = track(spawn(cppTurnBin, [], {
      cwd: __dirname,
      env: Object.assign({}, process.env, {
        HACKO_TURN_SECRET: cppSecret,
        HACKO_TURN_PORT: String(CPP_TURN),
        HACKO_TURN_EXTERNAL_IP: '127.0.0.1',
        HACKO_TURN_RELAY_MIN: '51600', HACKO_TURN_RELAY_MAX: '51700',
        HACKO_SWARM_SHIELD: '1',
        HACKO_SWARM_SHIELD_PORT: String(SHIELD),
        HACKO_SHIELD_SECRET: shieldSecret }),
      stdio: ['ignore', 'pipe', 'pipe'] }));
    await sleep(1500);
    check('cpp turn log says shield protection on',
      cppTurn.log().includes('Swarm Shield protection on'));
    const cppUser = (Math.floor(Date.now() / 1000) + 3600) + ':cppuser';
    const cppCred = crypto.createHmac('sha1', cppSecret)
      .update(cppUser).digest('base64');
    const cppBlocked = await allocate(CPP_TURN, '127.0.0.1',
      cppUser, cppCred);
    check('cpp turn blocked address gets 403',
      errorCode(cppBlocked.res) === 403 ||
      errorCode(cppBlocked.challenge) === 403);
    cppBlocked.client.close();
    const cppGood = await allocate(CPP_TURN, '127.0.0.2',
      cppUser, cppCred);
    check('cpp turn other address allocates', !!cppGood.relayed);
    cppGood.client.close();
  } finally {
    for (const c of children) { try { c.kill('SIGTERM'); } catch (e) {} }
    await sleep(300);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  console.log(passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
})().catch(err => {
  console.error(err);
  for (const c of children) { try { c.kill('SIGTERM'); } catch (e) {} }
  process.exit(1);
});
