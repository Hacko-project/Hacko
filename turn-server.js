// Hacko TURN server, pure Node, no npm dependencies. This is the same
// STUN and TURN relay as hacko-turn.cpp, so Hacko has a working TURN
// server on Windows and anywhere else the C++ binary is not built.
// server.js starts it by itself. It can also run on its own:
//   TURN_PUBLIC_IP=YOUR_PUBLIC_IP HACKO_TURN_SECRET=... node turn-server.js
//
// Supports binding, allocate, refresh, create permission, channel bind,
// send and data indications, channel data, long term credentials and
// time limited credentials tied to a signed in Hacko user:
//   username = expiryUnix:userid
//   password = base64(HMAC-SHA1(secret, username))
// No outside STUN or TURN service is used. No TLS, no IPv6 relay, and
// no TCP relay to peers. TURN over TCP still relays UDP to the peer.
// Allocation control routes through Swarm Shield: blocked addresses
// get no relay, TURN abuse is reported to it, and reputation blocks
// gossip across servers. Media relay stays here for speed, it does
// not go through the Go service. If Swarm Shield is down, TURN fails
// open on its own auth and quotas, never as an open relay.
const crypto = require('crypto');
const dgram = require('dgram');
const net = require('net');
const http = require('http');
const https = require('https');

const MAGIC = 0x2112a442;
const DEFAULT_LIFETIME = 600;
const MAX_LIFETIME = 3600;
const PERMISSION_LIFETIME = 300;
const CHANNEL_LIFETIME = 600;
const NONCE_LIFETIME = 600;

const M = { BINDING: 0x001, ALLOCATE: 0x003, REFRESH: 0x004,
  SEND: 0x006, DATA: 0x007, CREATE_PERMISSION: 0x008,
  CHANNEL_BIND: 0x009 };
const C = { REQUEST: 0, INDICATION: 1, SUCCESS: 2, ERROR: 3 };
const A = { MAPPED: 0x0001, USERNAME: 0x0006, INTEGRITY: 0x0008,
  ERROR: 0x0009, UNKNOWN_ATTRS: 0x000a, CHANNEL: 0x000c,
  LIFETIME: 0x000d, XOR_PEER: 0x0012, DATA: 0x0013, REALM: 0x0014,
  NONCE: 0x0015, XOR_RELAYED: 0x0016, REQ_FAMILY: 0x0017,
  REQ_TRANSPORT: 0x0019, XOR_MAPPED: 0x0020, FINGERPRINT: 0x8028 };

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
function ipToNum(ip) {
  const p = String(ip).split('.').map(Number);
  if (p.length !== 4 || p.some(n => !(n >= 0 && n <= 255))) return 0;
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}
function numToIp(n) {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]
    .join('.');
}
function isPrivateOrReserved(ip) {
  const n = typeof ip === 'number' ? ip : ipToNum(ip);
  const a = n >>> 24, b = (n >>> 16) & 255;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;      // CGNAT
  if (a === 169 && b === 254) return true;                 // link local
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && (b === 0 || b === 168)) return true;
  if (a === 198 && (b === 18 || b === 19 || b === 51)) return true;
  if (a === 203 && b === 0) return true;
  return false;
}
function msgType(method, cls) {
  let t = (method & 0x000f) | ((method & 0x0070) << 1) |
    ((method & 0x0f80) << 2);
  if (cls === C.INDICATION) t |= 0x0010;
  if (cls === C.SUCCESS) t |= 0x0100;
  if (cls === C.ERROR) t |= 0x0110;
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
function addrAttr(type, ip, port) {
  const b = Buffer.alloc(8);
  b[1] = 1;  // IPv4
  b.writeUInt16BE((port ^ (MAGIC >>> 16)) & 0xffff, 2);
  b.writeUInt32BE((ipToNum(ip) ^ MAGIC) >>> 0, 4);
  return attr(type, b);
}
function readXorAddr(v) {
  if (!v || v.length !== 8 || v[1] !== 0x01) return null;
  return {
    ip: numToIp((v.readUInt32BE(4) ^ MAGIC) >>> 0),
    port: v.readUInt16BE(2) ^ (MAGIC >>> 16)
  };
}
function parseMessage(raw) {
  if (raw.length < 20 || (raw[0] & 0xc0) !== 0) return null;
  const len = raw.readUInt16BE(2);
  if (len % 4 !== 0 || len > 8192 || raw.length < 20 + len) return null;
  if (raw.readUInt32BE(4) !== MAGIC) return null;
  const type = raw.readUInt16BE(0);
  const msg = {
    type,
    method: (type & 0x000f) | ((type >> 1) & 0x0070) |
      ((type >> 2) & 0x0f80),
    cls: (type & 0x0100) && (type & 0x0010) ? C.ERROR
      : (type & 0x0100) ? C.SUCCESS
      : (type & 0x0010) ? C.INDICATION : C.REQUEST,
    txn: raw.subarray(8, 20),
    raw: raw.subarray(0, 20 + len),
    attrs: []
  };
  let off = 20;
  const end = 20 + len;
  while (off + 4 <= end) {
    const t = raw.readUInt16BE(off);
    const alen = raw.readUInt16BE(off + 2);
    if (off + 4 + alen > end) return null;
    msg.attrs.push({ type: t, value: raw.subarray(off + 4, off + 4 + alen),
      offset: off });
    if (msg.attrs.length > 64) return null;
    off += 4 + ((alen + 3) & ~3);
  }
  return off === end ? msg : null;
}
function findAttr(msg, type) {
  return msg.attrs.find(a => a.type === type) || null;
}
// Builds a message. If key is set, adds MESSAGE-INTEGRITY.
// Always adds FINGERPRINT last.
function buildMessage(method, cls, txn, attrs, key) {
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
  const fp = (crc32(msg) ^ 0x5354554e) >>> 0;
  return Buffer.concat([msg, u32Attr(A.FINGERPRINT, fp)]);
}
function verifyIntegrity(msg, key) {
  const mi = findAttr(msg, A.INTEGRITY);
  if (!mi || mi.value.length !== 20) return false;
  const head = Buffer.from(msg.raw.subarray(0, mi.offset));
  head.writeUInt16BE((mi.offset - 20) + 24, 2);
  const mac = crypto.createHmac('sha1', key).update(head).digest();
  return crypto.timingSafeEqual(mac, mi.value);
}

function intOr(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && value !== '' && value != null
    ? Math.floor(n) : fallback;
}

// opts: secret, realm, port, listenIp, externalIp, relayMin, relayMax,
// maxAllocations, maxPerUser, maxPerIp, maxTcpClients, maxTcpPerIp,
// requestsPerMinute, relayBytesPerSec, relayPacketsPerSec,
// allowPrivatePeers (true/false, default: only when externalIp is
// private or loopback), users ({name: password} static long term),
// isBlocked (function ip -> bool, Swarm Shield block list),
// onAbuse (function ip, kind), log (function, default console.error).
function createTurnServer(opts) {
  opts = opts || {};
  const cfg = {
    listenIp: opts.listenIp || '0.0.0.0',
    port: intOr(opts.port, 3478),
    realm: opts.realm || 'hacko',
    secret: opts.secret || '',
    externalIp: opts.externalIp || '',
    relayMin: intOr(opts.relayMin, 49152),
    relayMax: intOr(opts.relayMax, 49451),
    maxAllocations: intOr(opts.maxAllocations, 300),
    maxPerUser: intOr(opts.maxPerUser, 12),
    maxPerIp: intOr(opts.maxPerIp, 24),
    maxTcpClients: intOr(opts.maxTcpClients, 128),
    maxTcpPerIp: intOr(opts.maxTcpPerIp, 16),
    requestsPerMinute: intOr(opts.requestsPerMinute, 600),
    relayBytesPerSec: intOr(opts.relayBytesPerSec, 3000000),
    relayPacketsPerSec: intOr(opts.relayPacketsPerSec, 2000),
    users: opts.users || {},
    isBlocked: typeof opts.isBlocked === 'function' ? opts.isBlocked : null,
    onAbuse: typeof opts.onAbuse === 'function' ? opts.onAbuse : null
  };
  // A public TURN must not relay into private networks. A local or LAN
  // TURN (advertised address is private or loopback) may, or calls
  // there break.
  cfg.allowPrivatePeers = opts.allowPrivatePeers === true ||
    (opts.allowPrivatePeers !== false &&
     (!cfg.externalIp || isPrivateOrReserved(cfg.externalIp)));
  const log = opts.log || (line => console.error(line));
  function shieldBlocked(ip) {
    try { return !!(cfg.isBlocked && cfg.isBlocked(ip)); }
    catch (e) { return false; }
  }
  function shieldAbuse(ip, kind) {
    try { if (cfg.onAbuse) cfg.onAbuse(ip, kind); } catch (e) {}
  }
  const nonceKey = crypto.randomBytes(32).toString('hex');
  const allocs = new Map();       // client key -> allocation
  const tcpClients = new Set();
  const requestRates = new Map(); // ip -> {start, count}
  let udp = null;
  let tcp = null;
  let sweepTimer = null;
  let closed = false;

  function nonceMac(body) {
    return crypto.createHmac('sha1', nonceKey).update(body)
      .digest('hex').slice(0, 32);
  }
  // Stateless nonce: expiry.random.mac. No nonce table to fill up.
  function newNonce() {
    const body = (Math.floor(Date.now() / 1000) + NONCE_LIFETIME) + '.' +
      crypto.randomBytes(8).toString('hex');
    return body + '.' + nonceMac(body);
  }
  function validNonce(nonce) {
    const first = nonce.indexOf('.');
    const last = nonce.lastIndexOf('.');
    if (first < 0 || last === first) return false;
    const expiryText = nonce.slice(0, first);
    if (!/^\d{1,12}$/.test(expiryText)) return false;
    const expiry = Number(expiryText);
    const now = Math.floor(Date.now() / 1000);
    if (expiry <= now || expiry > now + NONCE_LIFETIME + 60) return false;
    const want = Buffer.from(nonceMac(nonce.slice(0, last)));
    const got = Buffer.from(nonce.slice(last + 1));
    return want.length === got.length && crypto.timingSafeEqual(want, got);
  }
  function allowRequest(ip) {
    if (cfg.requestsPerMinute <= 0) return true;
    const now = Math.floor(Date.now() / 1000);
    const win = requestRates.get(ip);
    if (!win) {
      if (requestRates.size >= 10000) return false;
      requestRates.set(ip, { start: now, count: 1 });
      return true;
    }
    if (now - win.start >= 60) {
      win.start = now;
      win.count = 1;
      return true;
    }
    return ++win.count <= cfg.requestsPerMinute;
  }
  function peerAllowed(peer) {
    if (!peer || peer.port === 0) return false;
    const n = ipToNum(peer.ip);
    if (n === 0 || n === 0xffffffff) return false;
    if (!cfg.allowPrivatePeers && isPrivateOrReserved(n)) return false;
    if (!cfg.allowPrivatePeers && cfg.externalIp &&
        peer.ip === cfg.externalIp &&
        (peer.port === cfg.port ||
         (peer.port >= cfg.relayMin && peer.port <= cfg.relayMax)))
      return false;
    return true;
  }
  function consumeRelay(a, bytes) {
    const now = Date.now();
    const elapsed = (now - a.lastRefill) / 1000;
    if (elapsed > 0) {
      a.byteTokens = Math.min(cfg.relayBytesPerSec,
        a.byteTokens + elapsed * cfg.relayBytesPerSec);
      a.packetTokens = Math.min(cfg.relayPacketsPerSec,
        a.packetTokens + elapsed * cfg.relayPacketsPerSec);
      a.lastRefill = now;
    }
    if (cfg.relayBytesPerSec > 0 && a.byteTokens < bytes) return false;
    if (cfg.relayPacketsPerSec > 0 && a.packetTokens < 1) return false;
    a.byteTokens -= bytes;
    a.packetTokens -= 1;
    return true;
  }
  // UDP send. Some sandboxes block sendto to a new address but allow
  // a connected socket, so fall back to connect, send, disconnect,
  // one send at a time per socket. On a normal server the first
  // sendto works and this never runs. Same as hacko-turn.cpp.
  function sendUdp(sock, data, port, ip) {
    const run = () => new Promise(resolve => {
      try {
        sock.send(data, port, ip, err => {
          if (!err || err.code !== 'EPERM') return resolve();
          try {
            sock.connect(port, ip, connectErr => {
              if (connectErr) return resolve();
              sock.send(data, () => {
                try { sock.disconnect(); } catch (e) {}
                resolve();
              });
            });
          } catch (e) { resolve(); }
        });
      } catch (e) { resolve(); }
    });
    sock._hackoSendChain = (sock._hackoSendChain || Promise.resolve())
      .then(run, run);
  }
  function sendToClient(client, data) {
    if (client.tcp) {
      if (client.sock.destroyed) return;
      if (client.sock.writableLength + data.length > 1024 * 1024) {
        client.sock.destroy();  // slow reader, drop it
        return;
      }
      client.sock.write(data);
    } else if (udp) {
      sendUdp(udp, data, client.port, client.ip);
    }
  }
  function sendError(client, req, code, reason, challenge, key) {
    const val = Buffer.alloc(4 + reason.length);
    val.writeUInt32BE(((code / 100 | 0) << 8) | (code % 100), 0);
    val.write(reason, 4);
    const attrs = [attr(A.ERROR, val)];
    if (challenge) {
      attrs.push(attr(A.REALM, Buffer.from(cfg.realm)));
      attrs.push(attr(A.NONCE, Buffer.from(newNonce())));
    }
    sendToClient(client,
      buildMessage(req.method, C.ERROR, req.txn, attrs, key || null));
  }
  // Returns {auth} or {error: code}.
  function checkAuth(msg) {
    const user = findAttr(msg, A.USERNAME);
    const realm = findAttr(msg, A.REALM);
    const nonce = findAttr(msg, A.NONCE);
    const mi = findAttr(msg, A.INTEGRITY);
    if (!user || !mi) return { error: 401, missing: true };
    const username = user.value.toString();
    if (!username || username.length > 512) return { error: 401 };
    if (!realm || realm.value.toString() !== cfg.realm)
      return { error: 401 };
    if (!nonce || !validNonce(nonce.value.toString()))
      return { error: 438 };
    const auth = { username, quotaUser: username, credentialExpiry: 0 };
    let password;
    if (Object.prototype.hasOwnProperty.call(cfg.users, username)) {
      password = cfg.users[username];
    } else if (cfg.secret) {
      // Time limited credential for one signed in Hacko user:
      // expiryUnix:userid, password is base64 HMAC of the username.
      const colon = username.indexOf(':');
      const head = colon < 0 ? '' : username.slice(0, colon);
      if (!/^\d{1,12}$/.test(head) || colon + 1 >= username.length)
        return { error: 401 };
      auth.credentialExpiry = Number(head);
      if (auth.credentialExpiry <= Math.floor(Date.now() / 1000))
        return { error: 401 };
      auth.quotaUser = username.slice(colon + 1);
      password = crypto.createHmac('sha1', cfg.secret)
        .update(username).digest('base64');
    } else {
      return { error: 401 };
    }
    auth.key = crypto.createHash('md5')
      .update(username + ':' + cfg.realm + ':' + password).digest();
    if (!verifyIntegrity(msg, auth.key)) return { error: 401 };
    return { auth };
  }
  function cappedLifetime(want, auth) {
    let lifetime = Math.min(want, MAX_LIFETIME);
    if (auth.credentialExpiry > 0) {
      const left = auth.credentialExpiry -
        Math.floor(Date.now() / 1000);
      if (left < lifetime) lifetime = Math.max(left, 0);
    }
    return lifetime;
  }
  function rejectUnknownAttrs(client, msg, key) {
    const known = new Set([A.USERNAME, A.INTEGRITY, A.CHANNEL,
      A.LIFETIME, A.XOR_PEER, A.DATA, A.REALM, A.NONCE, A.REQ_FAMILY,
      A.REQ_TRANSPORT, 0x001a, 0x0024, 0x0025, 0x8022, 0x8028]);
    const unknown = [];
    for (const a of msg.attrs) {
      if (a.type < 0x8000 && !known.has(a.type)) unknown.push(a.type);
    }
    if (!unknown.length) return false;
    const list = Buffer.alloc(Math.ceil(unknown.length / 2) * 4);
    unknown.forEach((t, i) => list.writeUInt16BE(t, i * 2));
    const val = Buffer.alloc(4 + 'Unknown Attribute'.length);
    val.writeUInt32BE((4 << 8) | 20, 0);
    val.write('Unknown Attribute', 4);
    sendToClient(client, buildMessage(msg.method, C.ERROR, msg.txn,
      [attr(A.ERROR, val), attr(A.UNKNOWN_ATTRS, list)], key));
    return true;
  }
  function advertisedIpFor(client) {
    if (cfg.externalIp && net.isIPv4(cfg.externalIp)) return cfg.externalIp;
    if (cfg.listenIp !== '0.0.0.0' && net.isIPv4(cfg.listenIp))
      return cfg.listenIp;
    return client.ip === '127.0.0.1' ? '127.0.0.1' : client.ip;
  }
  function dropAllocation(key) {
    const a = allocs.get(key);
    if (!a) return;
    allocs.delete(key);
    try { a.relay.close(); } catch (e) {}
  }
  function clientKey(client) {
    return client.tcp ? 'tcp:' + client.id
      : 'udp:' + client.ip + ':' + client.port;
  }
  function allocateReply(client, msg, a, lifetime, key) {
    sendToClient(client, buildMessage(msg.method, C.SUCCESS, msg.txn, [
      addrAttr(A.XOR_RELAYED, a.advertisedIp, a.relayPort),
      addrAttr(A.XOR_MAPPED, client.ip, client.port),
      u32Attr(A.LIFETIME, lifetime)
    ], key));
  }
  function handleAllocate(client, msg) {
    if (shieldBlocked(client.ip)) {
      sendError(client, msg, 403, 'Forbidden', false);
      return;
    }
    const checked = checkAuth(msg);
    if (checked.error) {
      if (!checked.missing && checked.error === 401)
        shieldAbuse(client.ip, 'turn-bad-credential');
      sendError(client, msg, checked.error,
        checked.error === 438 ? 'Stale Nonce' : 'Unauthorized', true);
      return;
    }
    const auth = checked.auth;
    if (rejectUnknownAttrs(client, msg, auth.key)) return;
    const transport = findAttr(msg, A.REQ_TRANSPORT);
    if (!transport || transport.value.length !== 4) {
      sendError(client, msg, 400, 'Bad Request', false, auth.key);
      return;
    }
    if (transport.value[0] !== 17) {
      sendError(client, msg, 442, 'Unsupported Transport Protocol',
        false, auth.key);
      return;
    }
    const family = findAttr(msg, A.REQ_FAMILY);
    if (family && family.value.length && family.value[0] !== 0x01) {
      sendError(client, msg, 440, 'Address Family not Supported',
        false, auth.key);
      return;
    }
    let lifetime = DEFAULT_LIFETIME;
    const life = findAttr(msg, A.LIFETIME);
    if (life && life.value.length === 4) {
      const want = life.value.readUInt32BE(0);
      if (want > 0) lifetime = Math.min(want, MAX_LIFETIME);
    }
    lifetime = cappedLifetime(lifetime, auth);
    if (lifetime <= 0) {
      sendError(client, msg, 401, 'Unauthorized', true);
      return;
    }
    const key = clientKey(client);
    const existing = allocs.get(key);
    if (existing) {
      if (existing.username !== auth.username) {
        sendError(client, msg, 437, 'Allocation Mismatch', false, auth.key);
        return;
      }
      // Retransmit or repeat allocate: same relay address back.
      const left = Math.max(0,
        existing.expires - Math.floor(Date.now() / 1000));
      allocateReply(client, msg, existing, left, auth.key);
      return;
    }
    let userCount = 0, ipCount = 0;
    for (const a of allocs.values()) {
      if (a.quotaUser === auth.quotaUser) userCount++;
      if (a.client.ip === client.ip) ipCount++;
    }
    if (allocs.size >= cfg.maxAllocations ||
        (cfg.maxPerUser > 0 && userCount >= cfg.maxPerUser) ||
        (cfg.maxPerIp > 0 && ipCount >= cfg.maxPerIp)) {
      shieldAbuse(client.ip, 'turn-quota');
      sendError(client, msg, 486, 'Allocation Quota Reached',
        false, auth.key);
      return;
    }
    // Pick a free relay port in range. Binding is async in Node, so
    // try ports one at a time until one sticks.
    const range = cfg.relayMax - cfg.relayMin + 1;
    const start = crypto.randomInt(range);
    let tries = 0;
    const tryBind = () => {
      if (closed) return;
      if (tries >= range) {
        sendError(client, msg, 508, 'Insufficient Capacity',
          false, auth.key);
        return;
      }
      const port = cfg.relayMin + ((start + tries++) % range);
      const relay = dgram.createSocket('udp4');
      relay.once('error', () => {
        try { relay.close(); } catch (e) {}
        tryBind();
      });
      relay.bind(port, cfg.listenIp, () => {
        relay.removeAllListeners('error');
        relay.on('error', () => {});
        if (closed || allocs.has(key)) {
          try { relay.close(); } catch (e) {}
          const again = allocs.get(key);
          if (again && again.username === auth.username) {
            const left = Math.max(0,
              again.expires - Math.floor(Date.now() / 1000));
            allocateReply(client, msg, again, left, auth.key);
          }
          return;
        }
        const a = {
          client, username: auth.username, quotaUser: auth.quotaUser,
          key: auth.key, relay, relayPort: port,
          advertisedIp: advertisedIpFor(client),
          expires: Math.floor(Date.now() / 1000) + lifetime,
          permissions: new Map(),  // peer ip -> expiry
          channels: new Map(),     // number -> {peer, expires}
          byteTokens: cfg.relayBytesPerSec,
          packetTokens: cfg.relayPacketsPerSec,
          lastRefill: Date.now()
        };
        allocs.set(key, a);
        relay.on('message', (buf, rinfo) =>
          handleRelayData(a, buf, { ip: rinfo.address, port: rinfo.port }));
        allocateReply(client, msg, a, lifetime, auth.key);
        log('hacko-turn allocation relay port ' + port +
          ' lifetime ' + lifetime);
      });
    };
    tryBind();
  }
  // Shared auth plus allocation lookup for refresh, permission, bind.
  function authedAllocation(client, msg) {
    if (shieldBlocked(client.ip)) {
      sendError(client, msg, 403, 'Forbidden', false);
      return null;
    }
    const checked = checkAuth(msg);
    if (checked.error) {
      if (!checked.missing && checked.error === 401)
        shieldAbuse(client.ip, 'turn-bad-credential');
      sendError(client, msg, checked.error,
        checked.error === 438 ? 'Stale Nonce' : 'Unauthorized', true);
      return null;
    }
    const auth = checked.auth;
    if (rejectUnknownAttrs(client, msg, auth.key)) return null;
    const key = clientKey(client);
    const a = allocs.get(key);
    const now = Math.floor(Date.now() / 1000);
    if (!a || a.username !== auth.username || a.expires <= now) {
      if (a && a.expires <= now) dropAllocation(key);
      sendError(client, msg, 437, 'Allocation Mismatch', false, auth.key);
      return null;
    }
    return { a, auth };
  }
  function handleRefresh(client, msg) {
    const found = authedAllocation(client, msg);
    if (!found) return;
    let lifetime = DEFAULT_LIFETIME;
    const life = findAttr(msg, A.LIFETIME);
    if (life && life.value.length === 4)
      lifetime = Math.min(life.value.readUInt32BE(0), MAX_LIFETIME);
    if (lifetime > 0) lifetime = cappedLifetime(lifetime, found.auth);
    sendToClient(client, buildMessage(msg.method, C.SUCCESS, msg.txn,
      [u32Attr(A.LIFETIME, lifetime)], found.auth.key));
    if (lifetime === 0) dropAllocation(clientKey(client));
    else found.a.expires = Math.floor(Date.now() / 1000) + lifetime;
  }
  function handleCreatePermission(client, msg) {
    const found = authedAllocation(client, msg);
    if (!found) return;
    const peers = msg.attrs.filter(a => a.type === A.XOR_PEER);
    if (!peers.length || peers.length > 16) {
      sendError(client, msg, 400, 'Bad Request', false, found.auth.key);
      return;
    }
    const checked = [];
    for (const p of peers) {
      const peer = readXorAddr(p.value);
      if (!peer) {
        sendError(client, msg, 400, 'Bad Request', false, found.auth.key);
        return;
      }
      if (!peerAllowed(peer)) {
        sendError(client, msg, 403, 'Forbidden', false, found.auth.key);
        return;
      }
      checked.push(peer);
    }
    const until = Math.floor(Date.now() / 1000) + PERMISSION_LIFETIME;
    for (const peer of checked) found.a.permissions.set(peer.ip, until);
    sendToClient(client, buildMessage(msg.method, C.SUCCESS, msg.txn,
      [], found.auth.key));
  }
  function handleChannelBind(client, msg) {
    const found = authedAllocation(client, msg);
    if (!found) return;
    const chan = findAttr(msg, A.CHANNEL);
    const peerAttr = findAttr(msg, A.XOR_PEER);
    if (!chan || chan.value.length !== 4 || !peerAttr) {
      sendError(client, msg, 400, 'Bad Request', false, found.auth.key);
      return;
    }
    const number = chan.value.readUInt16BE(0);
    const peer = readXorAddr(peerAttr.value);
    if (number < 0x4000 || number > 0x7fff || !peer) {
      sendError(client, msg, 400, 'Bad Request', false, found.auth.key);
      return;
    }
    if (!peerAllowed(peer)) {
      sendError(client, msg, 403, 'Forbidden', false, found.auth.key);
      return;
    }
    const a = found.a;
    if (a.channels.size >= 64 && !a.channels.has(number)) {
      shieldAbuse(client.ip, 'turn-quota');
      sendError(client, msg, 486, 'Allocation Quota Reached',
        false, found.auth.key);
      return;
    }
    const existing = a.channels.get(number);
    if (existing && (existing.peer.ip !== peer.ip ||
        existing.peer.port !== peer.port)) {
      sendError(client, msg, 400, 'Bad Request', false, found.auth.key);
      return;
    }
    for (const [num, ch] of a.channels) {
      if (num !== number && ch.peer.ip === peer.ip &&
          ch.peer.port === peer.port) {
        sendError(client, msg, 400, 'Bad Request', false, found.auth.key);
        return;
      }
    }
    a.channels.set(number, { peer,
      expires: Math.floor(Date.now() / 1000) + CHANNEL_LIFETIME });
    const until = Math.floor(Date.now() / 1000) + PERMISSION_LIFETIME;
    a.permissions.set(peer.ip,
      Math.max(a.permissions.get(peer.ip) || 0, until));
    sendToClient(client, buildMessage(msg.method, C.SUCCESS, msg.txn,
      [], found.auth.key));
  }
  function hasPermission(a, peer) {
    const now = Math.floor(Date.now() / 1000);
    if ((a.permissions.get(peer.ip) || 0) > now) return true;
    for (const ch of a.channels.values()) {
      if (ch.expires > now && ch.peer.ip === peer.ip &&
          ch.peer.port === peer.port) return true;
    }
    return false;
  }
  function handleSendIndication(client, msg) {
    const a = allocs.get(clientKey(client));
    if (!a) return;
    const peerAttr = findAttr(msg, A.XOR_PEER);
    const data = findAttr(msg, A.DATA);
    if (!peerAttr || !data) return;
    const peer = readXorAddr(peerAttr.value);
    if (!peer || a.expires <= Math.floor(Date.now() / 1000) ||
        shieldBlocked(client.ip) ||
        !peerAllowed(peer) || !hasPermission(a, peer)) return;
    if (!consumeRelay(a, data.value.length)) {
      shieldAbuse(client.ip, 'turn-relay-flood'); return;
    }
    sendUdp(a.relay, data.value, peer.port, peer.ip);
  }
  function handleChannelData(client, number, data) {
    const a = allocs.get(clientKey(client));
    if (!a) return;
    const ch = a.channels.get(number);
    const now = Math.floor(Date.now() / 1000);
    if (!ch || a.expires <= now || ch.expires <= now ||
        shieldBlocked(client.ip) || !peerAllowed(ch.peer)) return;
    if (!consumeRelay(a, data.length)) {
      shieldAbuse(client.ip, 'turn-relay-flood'); return;
    }
    sendUdp(a.relay, data, ch.peer.port, ch.peer.ip);
  }
  function handleRelayData(a, buf, peer) {
    const now = Math.floor(Date.now() / 1000);
    if (a.expires <= now || shieldBlocked(a.client.ip) ||
        !peerAllowed(peer) || !hasPermission(a, peer)) return;
    if (!consumeRelay(a, buf.length)) {
      shieldAbuse(a.client.ip, 'turn-relay-flood'); return;
    }
    for (const [number, ch] of a.channels) {
      if (ch.expires > now && ch.peer.ip === peer.ip &&
          ch.peer.port === peer.port) {
        let frame = Buffer.alloc(4 + buf.length);
        frame.writeUInt16BE(number, 0);
        frame.writeUInt16BE(buf.length, 2);
        buf.copy(frame, 4);
        if (a.client.tcp) {
          const pad = (4 - (frame.length % 4)) % 4;
          if (pad) frame = Buffer.concat([frame, Buffer.alloc(pad)]);
        }
        sendToClient(a.client, frame);
        return;
      }
    }
    sendToClient(a.client, buildMessage(M.DATA, C.INDICATION,
      crypto.randomBytes(12),
      [addrAttr(A.XOR_PEER, peer.ip, peer.port), attr(A.DATA, buf)],
      null));
  }
  function handleMessage(client, raw) {
    if (raw.length >= 4 && (raw[0] & 0xc0) === 0x40) {
      const number = raw.readUInt16BE(0);
      const len = raw.readUInt16BE(2);
      if (raw.length >= 4 + len)
        handleChannelData(client, number, raw.subarray(4, 4 + len));
      return;
    }
    const msg = parseMessage(raw);
    if (!msg) return;
    if (msg.cls === C.INDICATION) {
      if (msg.method === M.SEND) handleSendIndication(client, msg);
      return;
    }
    if (msg.cls !== C.REQUEST) return;
    if (!allowRequest(client.ip)) {
      shieldAbuse(client.ip, 'turn-request-flood'); return;
    }
    switch (msg.method) {
      case M.BINDING:
        if (shieldBlocked(client.ip)) break;
        sendToClient(client, buildMessage(msg.method, C.SUCCESS, msg.txn,
          [addrAttr(A.XOR_MAPPED, client.ip, client.port)], null));
        break;
      case M.ALLOCATE: handleAllocate(client, msg); break;
      case M.REFRESH: handleRefresh(client, msg); break;
      case M.CREATE_PERMISSION: handleCreatePermission(client, msg); break;
      case M.CHANNEL_BIND: handleChannelBind(client, msg); break;
      default:
        sendError(client, msg, 400, 'Bad Request', false);
    }
  }
  function sweep() {
    const now = Math.floor(Date.now() / 1000);
    for (const [key, a] of allocs) {
      if (a.expires <= now) { dropAllocation(key); continue; }
      for (const [ip, until] of a.permissions)
        if (until <= now) a.permissions.delete(ip);
      for (const [num, ch] of a.channels)
        if (ch.expires <= now) a.channels.delete(num);
    }
    for (const [ip, win] of requestRates)
      if (now - win.start >= 120) requestRates.delete(ip);
  }

  let nextTcpId = 1;
  function start() {
    return new Promise((resolve, reject) => {
      udp = dgram.createSocket('udp4');
      tcp = net.createServer(sock => {
        const ip = sock.remoteAddress || '';
        let sameIp = 0;
        for (const other of tcpClients)
          if (other.ip === ip) sameIp++;
        if (tcpClients.size >= cfg.maxTcpClients ||
            sameIp >= cfg.maxTcpPerIp) {
          sock.destroy();
          return;
        }
        const client = { tcp: true, id: nextTcpId++, sock,
          ip, port: sock.remotePort || 0, lastSeen: Date.now() };
        tcpClients.add(client);
        sock.setTimeout(120000, () => sock.destroy());
        let buf = Buffer.alloc(0);
        sock.on('data', chunk => {
          client.lastSeen = Date.now();
          buf = Buffer.concat([buf, chunk]);
          while (buf.length >= 4) {
            const first = buf[0];
            let frameLen;
            if ((first & 0xc0) === 0x40) {
              frameLen = 4 + ((buf.readUInt16BE(2) + 3) & ~3);
            } else if ((first & 0xc0) === 0) {
              if (buf.length < 20) return;
              frameLen = 20 + buf.readUInt16BE(2);
            } else {
              sock.destroy();
              return;
            }
            if (frameLen > 128 * 1024) { sock.destroy(); return; }
            if (buf.length < frameLen) return;
            const frame = buf.subarray(0, frameLen);
            buf = buf.subarray(frameLen);
            handleMessage(client, frame);
            if (sock.destroyed) return;
          }
        });
        const done = () => {
          tcpClients.delete(client);
          dropAllocation(clientKey(client));
        };
        sock.on('close', done);
        sock.on('error', done);
      });
      let settled = false;
      const fail = err => {
        if (settled) return;
        settled = true;
        try { udp.close(); } catch (e) {}
        try { tcp.close(); } catch (e) {}
        reject(err);
      };
      udp.once('error', fail);
      tcp.once('error', fail);
      // UDP and TCP must share one port: call config advertises a
      // single port for both transports. With port 0 (free port
      // fallback) bind UDP first, then TCP on the same number, and
      // retry with a new UDP port if that TCP port is taken.
      let attempts = 0;
      const bindUdp = () => {
        udp.bind(cfg.port, cfg.listenIp, () => {
          const port = udp.address().port;
          const onTcpError = err => {
            if (cfg.port === 0 && err && err.code === 'EADDRINUSE' &&
                ++attempts < 20 && !settled) {
              tcp.removeListener('error', onTcpError);
              tcp.once('error', fail);
              try { udp.close(); } catch (e) {}
              udp = dgram.createSocket('udp4');
              udp.once('error', fail);
              bindUdp();
              return;
            }
            fail(err);
          };
          tcp.removeListener('error', fail);
          tcp.once('error', onTcpError);
          tcp.listen(port, cfg.listenIp, () => {
            if (settled) return;
            settled = true;
            udp.removeListener('error', fail);
            tcp.removeListener('error', onTcpError);
            udp.on('error', () => {});
            tcp.on('error', () => {});
            udp.on('message', (buf, rinfo) => handleMessage(
              { tcp: false, ip: rinfo.address, port: rinfo.port }, buf));
            sweepTimer = setInterval(sweep, 10000);
            sweepTimer.unref();
            log('hacko-turn listening on ' + cfg.listenIp + ':' + port +
              ' udp/tcp realm ' + cfg.realm + ' relay ' + cfg.relayMin +
              '-' + cfg.relayMax + ' udp (Node)');
            resolve(api);
          });
        });
      };
      bindUdp();
    });
  }
  function stop() {
    closed = true;
    if (sweepTimer) clearInterval(sweepTimer);
    for (const key of Array.from(allocs.keys())) dropAllocation(key);
    for (const client of tcpClients) {
      try { client.sock.destroy(); } catch (e) {}
    }
    tcpClients.clear();
    if (udp) { try { udp.close(); } catch (e) {} udp = null; }
    if (tcp) { try { tcp.close(); } catch (e) {} tcp = null; }
  }
  const api = { start, stop, config: cfg,
    allocationCount: () => allocs.size,
    boundPort: () => udp ? udp.address().port : cfg.port };
  return api;
}


// Swarm Shield client for standalone TURN. Hacko passes its own hooks
// when it starts TURN in process; a separate turn-server.js reads the
// same env as Hacko and polls the blocked list itself. Down service
// means empty block list and built in quotas only, never open relay.
function shieldHooksFromEnv(env) {
  env = env || process.env;
  if (env.HACKO_SWARM_SHIELD !== '1' && !env.HACKO_SWARM_SHIELD_URL)
    return {};
  const base = String(env.HACKO_SWARM_SHIELD_URL ||
    'http://' + (env.HACKO_SWARM_SHIELD_HOST || '127.0.0.1') + ':' +
    (env.HACKO_SWARM_SHIELD_PORT || 8080)).replace(/\/$/, '');
  const secret = env.HACKO_SHIELD_SECRET ||
    env.HACKO_SWARM_SHIELD_SECRET || '';
  const blocked = new Set();
  const reportAt = new Map();
  function request(method, pathName, body, done) {
    let target;
    try { target = new URL(base + pathName); }
    catch (e) { if (done) done(null); return; }
    const data = body ? JSON.stringify(body) : '';
    const lib = target.protocol === 'https:' ? https : http;
    const req = lib.request({
      hostname: target.hostname, port: target.port,
      path: target.pathname, method, timeout: 1500,
      headers: Object.assign({ 'Content-Type': 'application/json' },
        secret ? { 'X-Hacko-Shield-Secret': secret } : {},
        data ? { 'Content-Length': Buffer.byteLength(data) } : {})
    }, res => {
      let text = '';
      res.on('data', d => { text += d; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(text); } catch (e) {}
        if (done) done(res.statusCode === 200 ? json : null);
      });
    });
    req.on('error', () => { if (done) done(null); });
    req.on('timeout', () => req.destroy());
    if (data) req.write(data);
    req.end();
  }
  function poll() {
    request('GET', '/api/hacko/blocked', null, json => {
      if (json && Array.isArray(json.blocked)) {
        blocked.clear();
        for (const ip of json.blocked.slice(0, 100000))
          blocked.add(String(ip));
      } else blocked.clear();
    });
  }
  poll();
  const timer = setInterval(poll, 2000);
  timer.unref();
  return {
    isBlocked: ip => blocked.has(String(ip).replace(/^::ffff:/, '')),
    onAbuse: (ip, kind) => {
      const clean = String(ip).replace(/^::ffff:/, '');
      const key = clean + '|' + kind;
      const now = Date.now();
      if (now - (reportAt.get(key) || 0) < 200) return;
      reportAt.set(key, now);
      if (reportAt.size > 10000) reportAt.clear();
      request('POST', '/api/hacko/abuse',
        { ip: clean, kind, weight: 1 }, () => poll());
    }
  };
}

function envTurnOptions(env) {
  env = env || process.env;
  const users = {};
  if (env.HACKO_TURN_USERNAME && env.HACKO_TURN_PASSWORD)
    users[env.HACKO_TURN_USERNAME] = env.HACKO_TURN_PASSWORD;
  return {
    secret: env.HACKO_TURN_SECRET || '',
    realm: env.HACKO_TURN_REALM || 'hacko',
    port: intOr(env.HACKO_TURN_PORT, 3478),
    listenIp: env.HACKO_TURN_LISTEN || '0.0.0.0',
    externalIp: env.TURN_PUBLIC_IP || env.HACKO_TURN_EXTERNAL_IP || '',
    relayMin: intOr(env.HACKO_TURN_RELAY_MIN, 49152),
    relayMax: intOr(env.HACKO_TURN_RELAY_MAX, 49451),
    maxAllocations: intOr(env.HACKO_TURN_MAX_ALLOCATIONS, 300),
    maxPerUser: intOr(env.HACKO_TURN_MAX_PER_USER, 12),
    maxPerIp: intOr(env.HACKO_TURN_MAX_PER_IP, 24),
    requestsPerMinute: intOr(env.HACKO_TURN_REQUESTS_PER_MINUTE, 600),
    relayBytesPerSec: intOr(env.HACKO_TURN_RELAY_BYTES_PER_SEC, 3000000),
    relayPacketsPerSec: intOr(env.HACKO_TURN_RELAY_PACKETS_PER_SEC, 2000),
    allowPrivatePeers: env.HACKO_TURN_ALLOW_PRIVATE_PEERS === '1' ? true
      : env.HACKO_TURN_ALLOW_PRIVATE_PEERS === '0' ? false : undefined,
    users,
    ...shieldHooksFromEnv(env)
  };
}

if (require.main === module) {
  const opts = envTurnOptions();
  if (!opts.secret && !Object.keys(opts.users).length) {
    console.error('hacko-turn set HACKO_TURN_SECRET first. ' +
      'Hacko makes one itself when it starts TURN for you.');
    process.exit(1);
  }
  if (opts.secret && opts.secret.length < 16) {
    console.error('hacko-turn HACKO_TURN_SECRET is too short, ' +
      'use at least 16 characters.');
    process.exit(1);
  }
  if (opts.externalIp && !net.isIPv4(opts.externalIp)) {
    console.error('hacko-turn TURN_PUBLIC_IP must be an IPv4 address, ' +
      'not a domain name.');
    process.exit(1);
  }
  const server = createTurnServer(opts);
  server.start().catch(err => {
    console.error('hacko-turn could not start: ' +
      (err && err.message ? err.message : err));
    process.exit(1);
  });
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.on(signal, () => { server.stop(); process.exit(0); });
  }
}

module.exports = { createTurnServer, envTurnOptions,
  isPrivateOrReserved, shieldHooksFromEnv };
