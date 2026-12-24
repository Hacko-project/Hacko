// Hacko Node server. The C++ server is the main one; this mirrors its
// API and can run the same storage: SQLite (node:sqlite) by default,
// or MySQL/MariaDB with HACKO_DB=mysql using the wire-protocol client
// in mysql-client.js (no npm dependencies). MySQL mode uses the same
// 42-table schema, envelope encryption and username blind index as
// the C++ server, so both servers can open the same database.
// Passwords use scrypt on SQLite and PBKDF2-HMAC-SHA256 (the C++
// format) on MySQL. Session and CSRF tokens are stored hashed, CSRF
// and Origin are checked.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const dns = require('dns').promises;
const net = require('net');
const zlib = require('zlib');
const { spawn } = require('child_process');
const { AsyncLocalStorage } = require('async_hooks');
const requestContext = new AsyncLocalStorage();
let DatabaseSync = null;
try { DatabaseSync = require('node:sqlite').DatabaseSync; } catch (e) {}
// Load a .env file next to server.js when present, so double-clicking
// a starter on Windows works without setting variables by hand.
// Real environment variables always win.
try {
  const envText = fs.readFileSync(path.join(__dirname, '.env'), 'utf8');
  for (const line of envText.split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (m && process.env[m[1]] === undefined)
      process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
  }
} catch (e) {}
const USE_MYSQL = ['mysql', 'mariadb'].includes(
  String(process.env.HACKO_DB || '').toLowerCase());
const MYSQL_CONFIG = {
  host: process.env.HACKO_MYSQL_HOST || '127.0.0.1',
  port: Number(process.env.HACKO_MYSQL_PORT || 3306),
  user: process.env.HACKO_MYSQL_USER || 'hacko',
  password: process.env.HACKO_MYSQL_PASSWORD || '',
  database: process.env.HACKO_MYSQL_DATABASE || 'hacko'
};

const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || '0.0.0.0';

// Our own TURN for calls. It is on by default, no setup needed:
// Hacko starts its own TURN server (turn-server.js, pure Node, so
// Windows works with no C++ binary) and makes a shared secret for
// this run when HACKO_TURN_SECRET is not set. With no TURN_PUBLIC_IP
// it advertises this machine LAN address, so calls on this computer
// and this network get a real relay. For people outside this network
// set TURN_PUBLIC_IP=YOUR_PUBLIC_IP and open 3478 udp/tcp plus
// 49152-49451 udp. No outside STUN or TURN service is used.
// TURN on another server: set TURN_PUBLIC_IP, the same
// HACKO_TURN_SECRET there and here, and HACKO_TURN_AUTOSTART=0 here.
// HACKO_TURN_URL=turn:your-domain:3478 is optional, for a domain name.
// HACKO_TURN_AUTOSTART=0 with no outside TURN turns TURN off.
const os = require('os');
const { createTurnServer, envTurnOptions,
  isPrivateOrReserved } = require('./turn-server');
const turnPublicIp = process.env.TURN_PUBLIC_IP ||
  process.env.HACKO_TURN_EXTERNAL_IP || '';
const turnUrlRaw = process.env.HACKO_TURN_URL || '';
let turnHost = '';
let turnPort = Number(process.env.HACKO_TURN_PORT || 3478);
let turnScope = 'lan';  // 'lan' this network only, 'public' outside too
let turnConfigBad = false;
if (turnUrlRaw) {
  const m = /^turn:(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::(\d+))?$/
    .exec(turnUrlRaw.trim());
  if (m) {
    turnHost = m[1];
    if (m[2]) turnPort = Number(m[2]);
    turnScope = (net.isIPv4(turnHost) && isPrivateOrReserved(turnHost)) ||
      turnHost === 'localhost' ? 'lan' : 'public';
  } else {
    turnConfigBad = true;
    console.error('Hacko TURN: HACKO_TURN_URL must look like ' +
      'turn:your-domain:3478. TURN is off.');
  }
}
if (!turnHost && turnPublicIp) {
  if (net.isIPv4(turnPublicIp)) {
    turnHost = turnPublicIp;
    turnScope = isPrivateOrReserved(turnPublicIp) ? 'lan' : 'public';
  } else {
    turnConfigBad = true;
    console.error('Hacko TURN: TURN_PUBLIC_IP must be an IPv4 ' +
      'address, not a domain name. TURN is off.');
  }
}
function detectLanIp() {
  const found = [];
  const ifaces = os.networkInterfaces();
  for (const name of Object.keys(ifaces)) {
    for (const addr of ifaces[name] || []) {
      if (addr.family !== 'IPv4' || addr.internal) continue;
      if (addr.address.startsWith('169.254.')) continue;
      found.push(addr.address);
    }
  }
  // Real home and office networks first, then anything else.
  const rank = ip => ip.startsWith('192.168.') ? 0
    : ip.startsWith('10.') ? 1
    : /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ? 2 : 3;
  found.sort((a, b) => rank(a) - rank(b));
  return found[0] || '127.0.0.1';
}
const turnExplicitHost = !!turnHost;
if (!turnHost && !turnConfigBad) {
  turnHost = detectLanIp();
  turnScope = isPrivateOrReserved(turnHost) ? 'lan' : 'public';
}
if (!(turnPort >= 1 && turnPort <= 65535)) turnPort = 3478;
let turnSecret = process.env.HACKO_TURN_SECRET || '';
if (turnSecret && turnSecret.length < 16) {
  console.error('Hacko TURN: HACKO_TURN_SECRET is too short, ' +
    'use at least 16 characters. TURN is off.');
  turnSecret = '';
  turnConfigBad = true;
}
let turnSecretGenerated = false;
let turnChild = null;
let turnNodeServer = null;
let turnReady = false;
let turnStopping = false;
let turnRestarts = 0;
function turnBinPath() {
  if (process.env.HACKO_TURN_BIN) return process.env.HACKO_TURN_BIN;
  const plain = path.join(__dirname, 'hacko-turn');
  if (fs.existsSync(plain)) return plain;
  const exe = plain + '.exe';
  return fs.existsSync(exe) ? exe : plain;
}
function turnOnLog(how) {
  console.error('Hacko TURN: on at ' + turnHost + ':' + turnPort +
    ' (' + how + ', ' +
    (turnScope === 'public' ? 'public' : 'this network only') + ').' +
    (turnScope === 'public'
      ? ' Open ' + turnPort + ' udp/tcp and 49152-49451 udp.'
      : ' For people outside this network set TURN_PUBLIC_IP and ' +
        'open ' + turnPort + ' udp/tcp and 49152-49451 udp.'));
}
function startNodeTurn(done) {
  if (!turnSecret) {
    turnSecret = crypto.randomBytes(32).toString('hex');
    turnSecretGenerated = true;
  }
  const opts = envTurnOptions(Object.assign({}, process.env,
    { HACKO_SWARM_SHIELD: '0', HACKO_SWARM_SHIELD_URL: '' }));
  // Allocation control through Swarm Shield, same blocked list and
  // abuse reporting as Hacko routes. Media relay stays in TURN.
  opts.isBlocked = ip => shieldBlockedIp(ip);
  opts.onAbuse = (ip, kind) => shieldReportIp(ip, kind);
  opts.secret = turnSecret;
  opts.port = turnPort;
  // Advertise the address callers were told to use. When TURN_PUBLIC_IP
  // is a public address behind NAT, relayed addresses must carry it,
  // not the LAN address the sockets bind to.
  opts.externalIp = net.isIPv4(turnHost) ? turnHost : turnPublicIp;
  turnNodeServer = createTurnServer(opts);
  turnNodeServer.start().then(() => {
    turnPort = turnNodeServer.boundPort();
    turnReady = true;
    turnOnLog('built in Node TURN');
    done();
  }).catch(err => {
    // Port taken on this machine and nobody picked that port by
    // hand: take a free one so there is still a TURN server. Call
    // config and Call check show the real port.
    if (err && err.code === 'EADDRINUSE' &&
        !process.env.HACKO_TURN_PORT && turnScope === 'lan') {
      console.error('Hacko TURN: port ' + turnPort + ' is in use, ' +
        'taking a free port instead.');
      opts.port = 0;
      turnNodeServer = createTurnServer(opts);
      turnNodeServer.start().then(() => {
        turnPort = turnNodeServer.boundPort();
        turnReady = true;
        turnOnLog('built in Node TURN');
        done();
      }).catch(() => {
        turnNodeServer = null;
        turnReady = false;
        console.error('Hacko TURN: could not start, so call config ' +
          'will not include TURN.');
        done();
      });
      return;
    }
    turnNodeServer = null;
    turnReady = false;
    if (err && err.code === 'EADDRINUSE' && !turnSecretGenerated) {
      // A separate hacko-turn with the same secret may already run.
      turnReady = true;
      console.error('Hacko TURN: port ' + turnPort + ' is in use, ' +
        'using the hacko-turn already at ' + turnHost + ':' +
        turnPort + '.');
    } else {
      console.error('Hacko TURN: could not start on port ' + turnPort +
        ' (' + (err && err.message ? err.message : err) + '), so ' +
        'call config will not include TURN. Check the port is free.');
    }
    done();
  });
}
function startHackoTurn(done) {
  const finish = () => { if (done) done(); };
  if (turnConfigBad || !turnHost) return finish();
  const autostart = process.env.HACKO_TURN_AUTOSTART !== '0';
  if (!autostart) {
    if (turnExplicitHost && turnSecret) {
      turnReady = true;
      console.error('Hacko TURN: using hacko-turn at ' + turnHost +
        ':' + turnPort + ' (not auto started here).');
    } else {
      console.error('Hacko TURN: off ' +
        '(HACKO_TURN_AUTOSTART=0 and no outside TURN set).');
    }
    return finish();
  }
  // The C++ hacko-turn binary, when it exists and a public address is
  // set, keeps working exactly as before. Everywhere else (Windows,
  // no TURN_PUBLIC_IP, no binary) the built in Node TURN runs, so
  // there is always a TURN server.
  const bin = turnBinPath();
  if (!net.isIPv4(turnPublicIp) || !fs.existsSync(bin)) {
    return startNodeTurn(finish);
  }
  if (!turnSecret) {
    turnSecret = crypto.randomBytes(32).toString('hex');
    turnSecretGenerated = true;
  }
  let settled = false;
  const settle = () => {
    if (!settled) { settled = true; finish(); }
  };
  const launch = () => {
    if (turnStopping) return;
    try {
      turnChild = spawn(bin, [], {
        cwd: __dirname,
        env: Object.assign({}, process.env, {
          HACKO_SWARM_SHIELD: swarmClientOn() ? '1' : '0',
          HACKO_SHIELD_SECRET: swarmSecret,
          HACKO_TURN_SECRET: turnSecret,
          TURN_PUBLIC_IP: turnPublicIp,
          HACKO_TURN_EXTERNAL_IP: turnPublicIp,
          HACKO_TURN_PORT: String(turnPort)
        }),
        stdio: ['ignore', 'inherit', 'inherit']
      });
    } catch (e) {
      turnChild = null;
      return startNodeTurn(settle);
    }
    turnChild.on('error', () => {
      turnChild = null;
      if (!turnReady) startNodeTurn(settle);
    });
    turnChild.on('exit', (code) => {
      const wasReady = turnReady;
      turnChild = null;
      turnReady = false;
      if (turnStopping) return;
      if (!wasReady) {
        // Binary would not run here. Fall back to Node TURN so calls
        // still get a relay instead of no TURN server at all.
        console.error('Hacko TURN: hacko-turn did not start, ' +
          'using the built in Node TURN instead.');
        startNodeTurn(settle);
        return;
      }
      if (turnRestarts < 10) {
        turnRestarts++;
        console.error('Hacko TURN: hacko-turn stopped, restarting it.');
        setTimeout(launch, 2000).unref();
      } else {
        console.error('Hacko TURN: hacko-turn keeps stopping, ' +
          'using the built in Node TURN instead.');
        startNodeTurn(() => {});
      }
      settle();
    });
    setTimeout(() => {
      if (turnChild && !turnChild.killed) {
        turnReady = true;
        turnOnLog('hacko-turn');
      }
      settle();
    }, 250);
  };
  launch();
}
function stopHackoTurn() {
  turnStopping = true;
  if (turnChild) {
    try { turnChild.kill('SIGTERM'); } catch (e) {}
    turnChild = null;
  }
  if (turnNodeServer) {
    try { turnNodeServer.stop(); } catch (e) {}
    turnNodeServer = null;
  }
  turnReady = false;
}
function turnInfo() {
  const on = !!(turnHost && turnSecret && turnReady);
  return { on, host: on ? turnHost : '', port: turnPort,
    scope: on ? turnScope : '',
    shield: { on: true, goService: swarmReady ? swarmPort : 0 } };
}
// The Swarm Shield Go service, vendored in swarm-shield, is
// optional and runs beside Hacko. The protection itself is
// built into Hacko above and always on, no setup, so Windows
// needs no Go. The Go service only starts with
// HACKO_SWARM_SHIELD=1 and a prebuilt binary, see
// swarm-shield/HACKO.md.
let swarmChild = null;
let swarmReady = false;
let swarmStopping = false;
// Hacko talks to the Go service: rate limit hits are reported
// to it, its reputation score drops, repeat abuse blocks the
// address, and Hacko reads the blocked list back and refuses
// those addresses. If the Go service is down Hacko fails open
// on its own built in limits, never the other way round.
let swarmSecret = process.env.HACKO_SHIELD_SECRET ||
  process.env.HACKO_SWARM_SHIELD_SECRET || '';
const swarmBlocked = new Set();
let swarmReports = 0;
let swarmPollAt = 0;
let swarmBlockedHits = 0;
let swarmPollTimer = null;
let swarmPollOk = false;
const swarmReportAt = new Map();
function swarmClientOn() {
  return process.env.HACKO_SWARM_SHIELD === '1' ||
    !!process.env.HACKO_SWARM_SHIELD_URL;
}
function swarmBase() {
  const url = String(process.env.HACKO_SWARM_SHIELD_URL || '')
    .replace(/\/$/, '');
  if (url) return url;
  return 'http://' + swarmHost + ':' + swarmPort;
}
function swarmRequest(method, pathName, body, done) {
  let target;
  try { target = new URL(swarmBase() + pathName); }
  catch (e) { if (done) done(null); return; }
  const data = body ? JSON.stringify(body) : '';
  const lib = target.protocol === 'https:' ? require('https') : http;
  const req = lib.request({
    hostname: target.hostname, port: target.port,
    path: target.pathname + target.search, method, timeout: 1500,
    headers: Object.assign({ 'Content-Type': 'application/json' },
      swarmSecret ? { 'X-Hacko-Shield-Secret': swarmSecret } : {},
      data ? { 'Content-Length': Buffer.byteLength(data) } : {})
  }, (res) => {
    let text = '';
    res.on('data', d => { text += d; if (text.length > 131072) req.destroy(); });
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
function swarmPollBlocked() {
  if (!swarmClientOn() || swarmStopping) return;
  swarmRequest('GET', '/api/hacko/blocked', null, (json) => {
    if (json && Array.isArray(json.blocked)) {
      swarmBlocked.clear();
      for (const ip of json.blocked.slice(0, 100000))
        swarmBlocked.add(String(ip));
      swarmPollOk = true;
      swarmPollAt = Date.now();
      if (!swarmReady) {
        swarmReady = true;
        console.log('Swarm Shield running at ' + swarmBase() +
          ' (Hacko reports abuse to it).');
      }
    } else if (swarmPollOk) {
      swarmPollOk = false;
      swarmReady = false;
      swarmBlocked.clear();
      console.error('Swarm Shield stopped answering. ' +
        'Hacko keeps running on its built in protection.');
    }
  });
}
function startSwarmClient() {
  if (!swarmClientOn() || swarmPollTimer) return;
  swarmPollBlocked();
  swarmPollTimer = setInterval(swarmPollBlocked, 1000);
  swarmPollTimer.unref();
}
// Called when a rate limit refuses a request. Only keys that
// end in an address are reported, throttled per address, so a
// flood cannot turn into a flood of reports.
function isPrivateIp(ip) {
  const clean = String(ip || '').replace(/^::ffff:/, '');
  return clean === '::1' || clean.startsWith('127.') ||
    clean.startsWith('10.') || clean.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(clean) ||
    clean.startsWith('169.254.') || clean.startsWith('fe80:') ||
    clean.startsWith('fc') || clean.startsWith('fd');
}
function shieldReportIp(ip, kind) {
  if (!swarmClientOn() || !ip) return;
  const clean = String(ip).replace(/^::ffff:/, '');
  // Never report loopback or private addresses: load test and
  // LAN traffic must not get the server itself blocked.
  if (isPrivateIp(clean)) return;
  const throttleKey = clean + '|' + kind;
  const now = Date.now();
  if (now - (swarmReportAt.get(throttleKey) || 0) < 200) return;
  swarmReportAt.set(throttleKey, now);
  if (swarmReportAt.size > 10000) swarmReportAt.clear();
  swarmReports++;
  swarmRequest('POST', '/api/hacko/abuse',
    { ip: clean, kind: String(kind || 'rate-limit'), weight: 1 },
    () => swarmPollBlocked());
}
function shieldReportFromKey(key) {
  const m = String(key).match(
    /(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:]+)$/);
  if (!m) return;
  shieldReportIp(m[1], String(key).split(':')[0]);
}
function shieldBlockedIp(ip) {
  return !!ip && swarmBlocked.has(String(ip).replace(/^::ffff:/, ''));
}
const swarmPort = Number(process.env.HACKO_SWARM_SHIELD_PORT || 8080);
const swarmHost = process.env.HACKO_SWARM_SHIELD_HOST || '127.0.0.1';
function swarmBinPath() {
  if (process.env.HACKO_SWARM_SHIELD_BIN)
    return process.env.HACKO_SWARM_SHIELD_BIN;
  const name = process.platform === 'win32'
    ? 'swarm-shield-bin.exe' : 'swarm-shield-bin';
  return path.join(__dirname, 'swarm-shield', 'swarm-shield', name);
}
function startSwarmShield() {
  startSwarmClient();
  if (process.env.HACKO_SWARM_SHIELD !== '1') return;
  if (!swarmSecret)
    swarmSecret = crypto.randomBytes(32).toString('hex');
  if (swarmPort === Number(PORT) || swarmPort === turnPort) {
    console.error('Swarm Shield: port ' + swarmPort +
      ' is Hacko or TURN. Pick another HACKO_SWARM_SHIELD_PORT.');
    return;
  }
  const bin = swarmBinPath();
  if (!fs.existsSync(bin)) {
    console.error('Swarm Shield: on, but no binary at ' + bin + '.');
    console.error('Build it once with Go: cd swarm-shield/swarm-shield ' +
      'then go build -o swarm-shield-bin . Hacko runs without it.');
    return;
  }
  const env = Object.assign({}, process.env, {
    HOST: swarmHost,
    PORT: String(swarmPort),
    CONSENSUS_ENABLED: process.env.CONSENSUS_ENABLED || 'true',
    HACKO_SHIELD_SECRET: swarmSecret
  });
  if (process.env.HACKO_SWARM_SHIELD_JWT_SECRET && !env.JWT_SECRET)
    env.JWT_SECRET = process.env.HACKO_SWARM_SHIELD_JWT_SECRET;
  try {
    swarmChild = spawn(bin, [], {
      cwd: path.join(__dirname, 'swarm-shield', 'swarm-shield'),
      env,
      stdio: ['ignore', 'inherit', 'inherit']
    });
  } catch (e) {
    swarmChild = null;
    console.error('Swarm Shield: could not start (' +
      (e && e.message ? e.message : e) + '). Hacko runs without it.');
    return;
  }
  swarmChild.on('error', (e) => {
    swarmChild = null;
    swarmReady = false;
    console.error('Swarm Shield: could not start (' +
      (e && e.message ? e.message : e) + '). Hacko runs without it.');
  });
  swarmChild.on('exit', (code) => {
    swarmChild = null;
    swarmReady = false;
    if (!swarmStopping)
      console.error('Swarm Shield stopped (exit ' + code +
        '). Hacko keeps running without it.');
  });
  // Health check: poll /healthz for a few seconds, log the result.
  let tries = 0;
  const check = () => {
    if (swarmStopping || !swarmChild) return;
    const req = http.get({
      host: swarmHost, port: swarmPort, path: '/healthz', timeout: 1000
    }, (res) => {
      res.resume();
      if (res.statusCode === 200) {
        swarmReady = true;
        swarmPollBlocked();
        console.log('Swarm Shield running at http://' + swarmHost +
          ':' + swarmPort);
      } else if (++tries < 10) setTimeout(check, 500).unref();
      else console.error('Swarm Shield: started but /healthz ' +
        'did not answer ok. Hacko keeps running.');
    });
    req.on('error', () => {
      if (++tries < 10) setTimeout(check, 500).unref();
      else if (swarmChild) console.error('Swarm Shield: started ' +
        'but /healthz did not answer. Hacko keeps running.');
    });
    req.on('timeout', () => req.destroy());
  };
  setTimeout(check, 300).unref();
}
function stopSwarmShield() {
  swarmStopping = true;
  if (swarmPollTimer) clearInterval(swarmPollTimer);
  swarmPollTimer = null;
  if (swarmChild) {
    try { swarmChild.kill('SIGTERM'); } catch (e) {}
    swarmChild = null;
  }
  swarmReady = false;
}
function swarmInfo() {
  // Protection is built in and always on. goService is the
  // optional Go service beside Hacko, 0 when it is not running.
  return { on: true, level: shieldLevelRefresh(),
    goService: swarmReady ? swarmPort : 0,
    goReady: swarmReady,
    pollAgeMs: swarmPollAt ? Date.now() - swarmPollAt : -1,
    blocked: swarmBlocked.size, reports: swarmReports,
    blockedHits: swarmBlockedHits,
    allowed: shieldMetrics.allowed, refused: shieldMetrics.refused,
    refusedByKind: Object.assign({}, shieldMetrics.refusedByKind),
    rateBuckets: rateMap.size, online: sseClients.size,
    failMode: 'open on built in limits if Go service is down' };
}
function turnIceServers(user) {
  if (!turnHost || !turnSecret || !turnReady) return [];
  let ttl = 3600;
  const want = Number(process.env.HACKO_TURN_TTL);
  if (want >= 60 && want <= 86400) ttl = Math.floor(want);
  const username = Math.floor(Date.now() / 1000) + ttl + ':' +
    String(user.id).replace(/[: ]/g, '-');
  const credential = crypto.createHmac('sha1', turnSecret)
    .update(username).digest('base64');
  const base = turnHost + ':' + turnPort;
  return [
    { urls: ['stun:' + base] },
    { urls: ['turn:' + base + '?transport=udp',
             'turn:' + base + '?transport=tcp'],
      username, credential }
  ];
}
const RAW_DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.db');
// DATA_FILE points at the .db file. A .json path is the old format: its
// contents are imported once into the sibling .db file.
const DB_FILE = RAW_DATA_FILE.endsWith('.json')
  ? RAW_DATA_FILE.slice(0, -5) + '.db' : RAW_DATA_FILE;
const LEGACY_FILES = RAW_DATA_FILE.endsWith('.json')
  ? [RAW_DATA_FILE]
  : [DB_FILE.replace(/\.(db|sqlite|sqlite3)$/, '.json'),
     path.join(path.dirname(DB_FILE), 'data.json')];
const PUBLIC_DIR = process.env.PUBLIC_DIR || path.join(__dirname, 'public');
const UPLOAD_DIR = process.env.UPLOAD_DIR ||
  path.join(path.dirname(RAW_DATA_FILE), 'uploads');
const MAX_BODY = 65536;
const MAX_UPLOAD_BODY = 8 * 1024 * 1024;
const MAX_UPLOAD = 5 * 1024 * 1024;
const STORAGE_QUOTA = Math.max(1,
  Number(process.env.HACKO_STORAGE_QUOTA_MB || 100)) * 1024 * 1024;
const SESSION_SECONDS = 60 * 60 * 24 * 7;
const STARTED_AT = Date.now();
let requestCount = 0;

function fatal(message) {
  console.error('Hacko: ' + message);
  process.exit(1);
}
// Encryption key: HACKO_ENCRYPTION_KEY (hex or base64, 32 bytes), else a
// generated key file next to the database with 0600 permissions.
function parseKey(raw) {
  const value = String(raw || '').trim();
  if (/^[a-fA-F0-9]{64}$/.test(value)) return Buffer.from(value, 'hex');
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    const buf = Buffer.from(value, 'base64');
    if (buf.length === 32) return buf;
  }
  return null;
}
function loadKey() {
  if (process.env.HACKO_ENCRYPTION_KEY) {
    const key = parseKey(process.env.HACKO_ENCRYPTION_KEY);
    if (!key) fatal('HACKO_ENCRYPTION_KEY is not a 32 byte hex or base64 key.');
    return key;
  }
  const keyFile = DB_FILE + '.key';
  try {
    const existing = fs.readFileSync(keyFile, 'utf8');
    const key = parseKey(existing);
    if (!key) fatal('key file ' + keyFile + ' is not a valid key.');
    return key;
  } catch (e) {
    if (e && e.code !== 'ENOENT') fatal('could not read key file ' + keyFile + '.');
  }
  const key = crypto.randomBytes(32);
  try {
    fs.mkdirSync(path.dirname(DB_FILE), { recursive: true, mode: 0o700 });
    fs.writeFileSync(keyFile, key.toString('hex') + '\n',
      { mode: 0o600, flag: 'wx' });
    fs.chmodSync(keyFile, 0o600);
  } catch (e) {
    // Another process may have created it first; read that one.
    try {
      const raced = parseKey(fs.readFileSync(keyFile, 'utf8'));
      if (raced) return raced;
    } catch (err) {}
    fatal('could not create key file ' + keyFile + '.');
  }
  console.error('Hacko: no HACKO_ENCRYPTION_KEY set, generated ' + keyFile +
    '. Back it up, without it the database cannot be read.');
  return key;
}
let ENC_KEY = loadKey();
// In MySQL mode ENC_KEY becomes the data key once meta is read; the
// master key from env/file only wraps it, exactly like the C++ server.
let MASTER_KEY = ENC_KEY;
let WRAPPED_DATA_KEY = '';
let KEY_VERSION = 1;
const KEY_FROM_ENV = !!process.env.HACKO_ENCRYPTION_KEY;
function encRaw(key, value) {
  // C++ stored form: base64(nonce(12) || tag(16) || ciphertext).
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plain = Buffer.isBuffer(value)
    ? value : Buffer.from(String(value == null ? '' : value), 'utf8');
  const body = Buffer.concat([cipher.update(plain), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64');
}
function decRawBytes(key, value) {
  const packed = Buffer.from(String(value || ''), 'base64');
  if (packed.length < 28) throw new Error('bad value');
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm', key, packed.subarray(0, 12));
  decipher.setAuthTag(packed.subarray(12, 28));
  return Buffer.concat([
    decipher.update(packed.subarray(28)), decipher.final()]);
}
function decRaw(key, value) {
  return decRawBytes(key, value).toString('utf8');
}
function enc(ctx, value) {
  if (USE_MYSQL) return encRaw(ENC_KEY, value);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv);
  cipher.setAAD(Buffer.from(ctx));
  const body = Buffer.concat([
    cipher.update(String(value == null ? '' : value), 'utf8'), cipher.final()]);
  return 'v1:' + iv.toString('hex') + ':' + cipher.getAuthTag().toString('hex') +
    ':' + body.toString('hex');
}
function dec(ctx, value, key) {
  const text = String(value || '');
  if (!text) return '';
  if (!text.startsWith('v1:')) return decRaw(key || ENC_KEY, text);
  const parts = text.split(':');
  if (parts.length !== 4) throw new Error('bad value');
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm', key || ENC_KEY, Buffer.from(parts[1], 'hex'));
  decipher.setAAD(Buffer.from(ctx));
  decipher.setAuthTag(Buffer.from(parts[2], 'hex'));
  return Buffer.concat([
    decipher.update(Buffer.from(parts[3], 'hex')), decipher.final()]
  ).toString('utf8');
}
function encJson(ctx, value) { return enc(ctx, JSON.stringify(value == null ? null : value)); }
function decJson(ctx, value, fallback) {
  try {
    const parsed = JSON.parse(dec(ctx, value));
    return parsed == null ? fallback : parsed;
  } catch (e) { return fallback; }
}
function blindIndex(username) {
  return crypto.createHmac('sha256', ENC_KEY)
    .update('username:' + String(username).toLowerCase()).digest('hex');
}
function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

// Same 42 tables the C++ server creates in MySQL (scripts/mysql-schema.sql).
const MYSQL_SCHEMA_SQL = `CREATE TABLE IF NOT EXISTS meta(\`key\` VARCHAR(191) PRIMARY KEY, value LONGTEXT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS users(
  id VARCHAR(191) PRIMARY KEY, username_index VARCHAR(191) NOT NULL,
  username_enc LONGTEXT NOT NULL, display_name_enc LONGTEXT NOT NULL,
  email_enc LONGTEXT NOT NULL, bio_enc LONGTEXT NOT NULL, status_enc LONGTEXT NOT NULL,
  pronouns_enc LONGTEXT NOT NULL, links_enc LONGTEXT NOT NULL,
  salt VARCHAR(191) NOT NULL, pass_hash VARCHAR(191) NOT NULL, iterations BIGINT NOT NULL,
  bot BIGINT NOT NULL, admin BIGINT NOT NULL, role VARCHAR(512) NOT NULL,
  presence VARCHAR(512) NOT NULL, banned BIGINT NOT NULL, timeout_until BIGINT NOT NULL,
  totp_secret_enc LONGTEXT NOT NULL, totp_enabled BIGINT NOT NULL,
  timezone VARCHAR(512) NOT NULL, dnd BIGINT NOT NULL, status_emoji VARCHAR(512) NOT NULL,
  avatar_color VARCHAR(512) NOT NULL, created BIGINT NOT NULL, last_seen BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_index ON users(username_index);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash VARCHAR(191) PRIMARY KEY, user_id VARCHAR(191) NOT NULL REFERENCES users(id),
  csrf_hash VARCHAR(191) NOT NULL, expires BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS channels(
  id VARCHAR(191) PRIMARY KEY, name VARCHAR(191) NOT NULL, topic LONGTEXT NOT NULL,
  description LONGTEXT NOT NULL, category VARCHAR(512) NOT NULL,
  slow_mode_sec BIGINT NOT NULL, read_only BIGINT NOT NULL,
  created_by VARCHAR(191) NOT NULL, created BIGINT NOT NULL,
  is_private BIGINT NOT NULL, archived BIGINT NOT NULL,
  members_set BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE UNIQUE INDEX IF NOT EXISTS idx_channels_name ON channels(name);
CREATE TABLE IF NOT EXISTS channel_members(
  channel_id VARCHAR(191) NOT NULL REFERENCES channels(id),
  user_id VARCHAR(191) NOT NULL REFERENCES users(id),
  PRIMARY KEY(channel_id, user_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_channel_members_user ON channel_members(user_id);
CREATE TABLE IF NOT EXISTS files(
  id VARCHAR(191) PRIMARY KEY, name VARCHAR(512) NOT NULL, size BIGINT NOT NULL,
  type VARCHAR(512) NOT NULL, stored_name VARCHAR(512) NOT NULL,
  uploader_id VARCHAR(191) NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_files_uploader ON files(uploader_id);
CREATE TABLE IF NOT EXISTS messages(
  id VARCHAR(191) PRIMARY KEY, room VARCHAR(191) NOT NULL, author_id VARCHAR(191) NOT NULL,
  text_enc LONGTEXT NOT NULL, ts BIGINT NOT NULL, parent_id VARCHAR(191) NOT NULL,
  quote_id VARCHAR(191) NOT NULL, edited BIGINT NOT NULL, deleted BIGINT NOT NULL,
  type VARCHAR(512) NOT NULL, pinned BIGINT NOT NULL,
  forwarded_room VARCHAR(191) NOT NULL, forwarded_author_enc LONGTEXT NOT NULL,
  webhook_name_enc LONGTEXT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_messages_room_ts ON messages(room, ts);
CREATE INDEX IF NOT EXISTS idx_messages_author ON messages(author_id);
CREATE INDEX IF NOT EXISTS idx_messages_parent ON messages(parent_id);
CREATE TABLE IF NOT EXISTS reactions(
  message_id VARCHAR(191) NOT NULL REFERENCES messages(id), emoji VARCHAR(191) NOT NULL,
  user_id VARCHAR(191) NOT NULL, PRIMARY KEY(message_id, emoji, user_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS message_attachments(
  message_id VARCHAR(191) NOT NULL REFERENCES messages(id), idx BIGINT NOT NULL,
  file_id VARCHAR(191) NOT NULL, name VARCHAR(512) NOT NULL, type VARCHAR(512) NOT NULL,
  url LONGTEXT NOT NULL, size BIGINT NOT NULL, image BIGINT NOT NULL,
  PRIMARY KEY(message_id, idx)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS pins(
  message_id VARCHAR(191) PRIMARY KEY REFERENCES messages(id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS message_seen(
  message_id VARCHAR(191) NOT NULL REFERENCES messages(id), user_id VARCHAR(191) NOT NULL,
  PRIMARY KEY(message_id, user_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS message_history(
  message_id VARCHAR(191) NOT NULL REFERENCES messages(id), idx BIGINT NOT NULL,
  ts BIGINT NOT NULL, text_enc LONGTEXT NOT NULL,
  PRIMARY KEY(message_id, idx)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS polls(
  message_id VARCHAR(191) PRIMARY KEY REFERENCES messages(id),
  question_enc LONGTEXT NOT NULL, anonymous BIGINT NOT NULL,
  multiple BIGINT NOT NULL, closed BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS poll_options(
  message_id VARCHAR(191) NOT NULL REFERENCES messages(id), idx BIGINT NOT NULL,
  text LONGTEXT NOT NULL, PRIMARY KEY(message_id, idx)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS poll_votes(
  message_id VARCHAR(191) NOT NULL REFERENCES messages(id),
  option_idx BIGINT NOT NULL, user_id VARCHAR(191) NOT NULL,
  PRIMARY KEY(message_id, option_idx, user_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS saved_messages(
  user_id VARCHAR(191) NOT NULL, message_id VARCHAR(191) NOT NULL, idx BIGINT NOT NULL,
  PRIMARY KEY(user_id, message_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS \`reads\`(
  user_id VARCHAR(191) NOT NULL, room VARCHAR(191) NOT NULL, ts BIGINT NOT NULL,
  PRIMARY KEY(user_id, room)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS reminders(
  id VARCHAR(191) PRIMARY KEY, user_id VARCHAR(191) NOT NULL, message_id VARCHAR(191) NOT NULL,
  room VARCHAR(191) NOT NULL, text_enc LONGTEXT NOT NULL, fire_at BIGINT NOT NULL,
  repeat_sec BIGINT NOT NULL, done BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_reminders_user ON reminders(user_id, fire_at);
CREATE TABLE IF NOT EXISTS scheduled(
  id VARCHAR(191) PRIMARY KEY, user_id VARCHAR(191) NOT NULL, room VARCHAR(191) NOT NULL,
  text_enc LONGTEXT NOT NULL, parent_id VARCHAR(191) NOT NULL, quote_id VARCHAR(191) NOT NULL,
  send_at BIGINT NOT NULL, repeat_sec BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_scheduled_send ON scheduled(send_at);
CREATE TABLE IF NOT EXISTS scheduled_attachments(
  scheduled_id VARCHAR(191) NOT NULL REFERENCES scheduled(id), idx BIGINT NOT NULL,
  file_id VARCHAR(191) NOT NULL, name VARCHAR(512) NOT NULL, type VARCHAR(512) NOT NULL,
  url LONGTEXT NOT NULL, size BIGINT NOT NULL, image BIGINT NOT NULL,
  PRIMARY KEY(scheduled_id, idx)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS webhooks(
  id VARCHAR(191) PRIMARY KEY, channel_id VARCHAR(191) NOT NULL REFERENCES channels(id),
  name VARCHAR(191) NOT NULL, token_hash VARCHAR(191) NOT NULL,
  created_by VARCHAR(191) NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS audit(
  idx BIGINT PRIMARY KEY, ts BIGINT NOT NULL, event VARCHAR(512) NOT NULL,
  detail_enc LONGTEXT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS login_history(
  id VARCHAR(191) PRIMARY KEY, user_id VARCHAR(191) NOT NULL, username_index VARCHAR(191) NOT NULL,
  ip VARCHAR(512) NOT NULL, ts BIGINT NOT NULL, ok BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_login_history_user ON login_history(user_id, ts);
CREATE TABLE IF NOT EXISTS blocks(
  user_id VARCHAR(191) NOT NULL, target_id VARCHAR(191) NOT NULL,
  PRIMARY KEY(user_id, target_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS user_mutes(
  user_id VARCHAR(191) NOT NULL, target_id VARCHAR(191) NOT NULL,
  PRIMARY KEY(user_id, target_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS drafts(
  user_id VARCHAR(191) NOT NULL, room VARCHAR(191) NOT NULL, text_enc LONGTEXT NOT NULL,
  updated BIGINT NOT NULL, PRIMARY KEY(user_id, room)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS room_prefs(
  user_id VARCHAR(191) NOT NULL, room VARCHAR(191) NOT NULL, muted BIGINT NOT NULL,
  notify_level VARCHAR(512) NOT NULL, starred BIGINT NOT NULL,
  PRIMARY KEY(user_id, room)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS thread_follows(
  user_id VARCHAR(191) NOT NULL, message_id VARCHAR(191) NOT NULL,
  PRIMARY KEY(user_id, message_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS invites(
  code VARCHAR(191) PRIMARY KEY, channel_id VARCHAR(191) NOT NULL REFERENCES channels(id),
  created_by VARCHAR(191) NOT NULL, max_uses BIGINT NOT NULL, uses BIGINT NOT NULL,
  expires_at BIGINT NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS workspace(
  id BIGINT PRIMARY KEY CHECK(id = 1), name VARCHAR(191) NOT NULL,
  icon LONGTEXT NOT NULL, welcome_message LONGTEXT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS commands(
  id VARCHAR(191) PRIMARY KEY, name VARCHAR(191) NOT NULL, response LONGTEXT NOT NULL,
  created_by VARCHAR(191) NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE UNIQUE INDEX IF NOT EXISTS idx_commands_name ON commands(name);
CREATE TABLE IF NOT EXISTS autoreplies(
  id VARCHAR(191) PRIMARY KEY, keyword VARCHAR(512) NOT NULL, response LONGTEXT NOT NULL,
  created_by VARCHAR(191) NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS keyword_alerts(
  id VARCHAR(191) PRIMARY KEY, user_id VARCHAR(191) NOT NULL, keyword VARCHAR(512) NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_keyword_alerts_user ON keyword_alerts(user_id);
CREATE TABLE IF NOT EXISTS canvas(
  channel_id VARCHAR(191) PRIMARY KEY REFERENCES channels(id), text_enc LONGTEXT NOT NULL,
  editor_id VARCHAR(191) NOT NULL, updated BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS tasks(
  id VARCHAR(191) PRIMARY KEY, channel_id VARCHAR(191) NOT NULL REFERENCES channels(id),
  title VARCHAR(512) NOT NULL, assignee_id VARCHAR(191) NOT NULL, due_at BIGINT NOT NULL,
  done BIGINT NOT NULL, created_by VARCHAR(191) NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_tasks_channel ON tasks(channel_id);
CREATE TABLE IF NOT EXISTS events(
  id VARCHAR(191) PRIMARY KEY, channel_id VARCHAR(191) NOT NULL REFERENCES channels(id),
  title VARCHAR(512) NOT NULL, starts_at BIGINT NOT NULL, description LONGTEXT NOT NULL,
  created_by VARCHAR(191) NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_events_channel ON events(channel_id);
CREATE TABLE IF NOT EXISTS event_rsvps(
  event_id VARCHAR(191) NOT NULL REFERENCES events(id), user_id VARCHAR(191) NOT NULL,
  going VARCHAR(512) NOT NULL, PRIMARY KEY(event_id, user_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS bookmarks(
  id VARCHAR(191) PRIMARY KEY, channel_id VARCHAR(191) NOT NULL REFERENCES channels(id),
  label VARCHAR(512) NOT NULL, url LONGTEXT NOT NULL,
  created_by VARCHAR(191) NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS custom_emoji(
  name VARCHAR(191) PRIMARY KEY, file_id VARCHAR(191) NOT NULL,
  created_by VARCHAR(191) NOT NULL, created BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS saved_searches(
  id VARCHAR(191) PRIMARY KEY, user_id VARCHAR(191) NOT NULL, q LONGTEXT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS word_filter(word VARCHAR(191) PRIMARY KEY) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE IF NOT EXISTS extras(
  id VARCHAR(191) PRIMARY KEY, kind VARCHAR(512) NOT NULL, owner_id VARCHAR(191) NOT NULL,
  room VARCHAR(191) NOT NULL, target_id VARCHAR(191) NOT NULL, data_enc LONGTEXT NOT NULL,
  created BIGINT NOT NULL, updated BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE INDEX IF NOT EXISTS idx_extras_kind_owner ON extras(kind, owner_id);
CREATE INDEX IF NOT EXISTS idx_extras_kind_room ON extras(kind, room);
CREATE INDEX IF NOT EXISTS idx_extras_owner ON extras(owner_id);`;
let sql = null;
let mysql = null;
if (USE_MYSQL) {
  initMysql();
} else {
if (!DatabaseSync) {
  fatal('SQLite mode needs Node 22.5 or newer for node:sqlite. ' +
    'Update Node, or set HACKO_DB=mysql to use MySQL instead.');
}
fs.mkdirSync(path.dirname(DB_FILE), { recursive: true, mode: 0o700 });
try {
  sql = new DatabaseSync(DB_FILE);
} catch (e) {
  fatal('could not open database ' + DB_FILE + '.');
}
sql.exec('PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; ' +
  'PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;');
sql.exec(`
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY, username_enc TEXT NOT NULL,
  username_idx TEXT NOT NULL UNIQUE, display_name_enc TEXT NOT NULL,
  email_enc TEXT NOT NULL, bio_enc TEXT NOT NULL, status_enc TEXT NOT NULL,
  pronouns_enc TEXT NOT NULL, links_enc TEXT NOT NULL,
  salt TEXT NOT NULL, pass_hash TEXT NOT NULL, bot INTEGER NOT NULL,
  admin INTEGER NOT NULL, role TEXT NOT NULL, banned INTEGER NOT NULL,
  timeout_until INTEGER NOT NULL, presence TEXT NOT NULL,
  timezone TEXT NOT NULL, dnd INTEGER NOT NULL, status_emoji TEXT NOT NULL,
  avatar_color TEXT NOT NULL, last_seen INTEGER NOT NULL,
  created INTEGER NOT NULL, totp_secret_enc TEXT NOT NULL,
  totp_enabled INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_hash TEXT NOT NULL, created INTEGER NOT NULL,
  expires INTEGER NOT NULL, ip TEXT NOT NULL, user_agent TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS channels (
  id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, topic_enc TEXT NOT NULL,
  description_enc TEXT NOT NULL, created_by TEXT NOT NULL,
  created INTEGER NOT NULL, private INTEGER NOT NULL,
  archived INTEGER NOT NULL, members_set INTEGER NOT NULL,
  slow_mode_sec INTEGER NOT NULL, read_only INTEGER NOT NULL,
  category TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS channel_members (
  channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (channel_id, user_id));
CREATE TABLE IF NOT EXISTS files (
  id TEXT PRIMARY KEY, name_enc TEXT NOT NULL, size INTEGER NOT NULL,
  type TEXT NOT NULL, stored_name TEXT NOT NULL,
  uploader_id TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY, room TEXT NOT NULL, author_id TEXT NOT NULL,
  text_enc TEXT NOT NULL, ts INTEGER NOT NULL, parent_id TEXT,
  type TEXT NOT NULL, pinned INTEGER NOT NULL, edited INTEGER NOT NULL,
  deleted INTEGER NOT NULL, webhook_name_enc TEXT NOT NULL,
  forwarded_enc TEXT NOT NULL, quote_id TEXT, history_enc TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS messages_room_ts ON messages(room, ts);
CREATE TABLE IF NOT EXISTS reactions (
  message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
  emoji TEXT NOT NULL, user_id TEXT NOT NULL,
  PRIMARY KEY (message_id, emoji, user_id));
CREATE TABLE IF NOT EXISTS attachments (
  message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
  file_id TEXT NOT NULL REFERENCES files(id),
  idx INTEGER NOT NULL, PRIMARY KEY (message_id, idx));
CREATE TABLE IF NOT EXISTS saved (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, message_id));
CREATE TABLE IF NOT EXISTS polls (
  message_id TEXT PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
  question_enc TEXT NOT NULL, options_enc TEXT NOT NULL,
  anonymous INTEGER NOT NULL, multiple INTEGER NOT NULL,
  closed INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS poll_votes (
  message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
  option_idx INTEGER NOT NULL, user_id TEXT NOT NULL,
  PRIMARY KEY (message_id, option_idx, user_id));
CREATE TABLE IF NOT EXISTS reminders (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, message_id TEXT,
  room TEXT NOT NULL, text_enc TEXT NOT NULL, fire_at INTEGER NOT NULL,
  done INTEGER NOT NULL, repeat_sec INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS scheduled (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, room TEXT NOT NULL,
  text_enc TEXT NOT NULL, parent_id TEXT, send_at INTEGER NOT NULL,
  attachments_enc TEXT NOT NULL, repeat_sec INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS webhooks (
  id TEXT PRIMARY KEY,
  channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
  name TEXT NOT NULL, token_hash TEXT NOT NULL,
  created_by TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS reads (
  user_id TEXT NOT NULL, room TEXT NOT NULL, ts INTEGER NOT NULL,
  PRIMARY KEY (user_id, room));
`);
// Feature key/value rows live in extras_kv. The extras table holds the
// typed Slack-style extras (canvas docs, lists, workflows and so on).
// Older databases named the kv table extras; move its rows across.
sql.exec('CREATE TABLE IF NOT EXISTS extras_kv ' +
  '(k TEXT PRIMARY KEY, v_enc TEXT NOT NULL)');
{
  const cols = sql.prepare('PRAGMA table_info(extras)').all()
    .map(r => r.name);
  if (cols.includes('k')) {
    sql.exec('INSERT OR IGNORE INTO extras_kv (k, v_enc) ' +
      'SELECT k, v_enc FROM extras; DROP TABLE extras;');
  }
}
sql.exec(`
CREATE TABLE IF NOT EXISTS extras (
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, owner_id TEXT NOT NULL,
  room TEXT NOT NULL, target_id TEXT, data_enc TEXT NOT NULL,
  created INTEGER NOT NULL, updated INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS extras_kind_room ON extras(kind, room);
CREATE INDEX IF NOT EXISTS extras_owner ON extras(owner_id);
`);
try { fs.chmodSync(DB_FILE, 0o600); } catch (e) {}
// Refuse to start with the wrong key instead of serving garbage.
{
  const row = sql.prepare('SELECT v FROM kv WHERE k = ?').get('key_check');
  if (row) {
    let ok = false;
    try { ok = dec('kv.key_check', row.v) === 'hacko-key-check'; } catch (e) {}
    if (!ok && !KEY_FROM_ENV) {
      // A key rotation writes DB_FILE.key.next before re-encrypting, so a
      // crash mid-rotation can be recovered by adopting that key here.
      try {
        const next = parseKey(fs.readFileSync(DB_FILE + '.key.next', 'utf8'));
        if (next && dec('kv.key_check', row.v, next) === 'hacko-key-check') {
          ENC_KEY = next;
          fs.renameSync(DB_FILE + '.key.next', DB_FILE + '.key');
          fs.chmodSync(DB_FILE + '.key', 0o600);
          ok = true;
          console.error('Hacko: adopted rotated key from ' +
            DB_FILE + '.key.next.');
        }
      } catch (e) {}
    }
    if (!ok) fatal('wrong encryption key for this database.');
  } else {
    sql.prepare('INSERT INTO kv (k, v) VALUES (?, ?)')
      .run('key_check', enc('kv.key_check', 'hacko-key-check'));
    sql.prepare('INSERT OR IGNORE INTO kv (k, v) VALUES (?, ?)')
      .run('schema_version', '1');
  }
}

}

const sseClients = new Map();
const auditRing = [];
const auditListeners = new Set();
const rateMap = new Map();

// The 14 picker themes. The account copy lives in extras under
// theme:<userId>, same key and value shape the C++ server uses, so a
// theme picked on one device or backend follows the account.
const THEME_NAMES = ['light', 'dark', 'black', 'contrast', 'paper',
  'sand', 'ocean', 'mint', 'rose', 'midnight', 'forest', 'plum',
  'slate', 'sunset'];
// Page colours per theme for the server-rendered SSO page, matching
// public/css/themes.css: bg, bg-soft, text, muted, border-strong,
// accent, on-accent.
const THEME_PAGE_COLORS = {
  light: ['#ffffff', '#f4f4f5', '#18181b', '#5f5f66', '#b9b9c0',
    '#111111', '#ffffff'],
  dark: ['#161618', '#1f1f22', '#f4f4f5', '#b0b0b8', '#55555e',
    '#ffffff', '#111111'],
  black: ['#000000', '#0d0d0d', '#ffffff', '#c9c9c9', '#4d4d4d',
    '#ffffff', '#000000'],
  contrast: ['#ffffff', '#eeeeee', '#000000', '#222222', '#000000',
    '#000000', '#ffffff'],
  paper: ['#fcfcfa', '#f2f2ee', '#1e1e1c', '#595954', '#b5b5ac',
    '#2b2b28', '#ffffff'],
  sand: ['#faf6ee', '#f1e9d8', '#2e281a', '#655a41', '#bfae87',
    '#7a5a14', '#ffffff'],
  ocean: ['#f2f8fb', '#e2eff6', '#122e3d', '#3f6174', '#93b8cb',
    '#0b5e84', '#ffffff'],
  mint: ['#f2faf5', '#e0f2e6', '#122e1f', '#3f6450', '#8fbfa4',
    '#0b6e3c', '#ffffff'],
  rose: ['#fdf4f5', '#f9e3e7', '#3d1c26', '#74434f', '#cf9aa7',
    '#a4133c', '#ffffff'],
  midnight: ['#0f1626', '#16203a', '#eef3ff', '#b3c2e2', '#43598a',
    '#7aa5ff', '#0a1224'],
  forest: ['#101a13', '#18261c', '#edf7ee', '#b2ccb6', '#476b50',
    '#7fc98a', '#0c1a0f'],
  plum: ['#1b1224', '#261a36', '#f4ecfd', '#c9b3e3', '#5b4484',
    '#c39bff', '#1b0f2e'],
  slate: ['#1e242b', '#28303a', '#eef3f8', '#b6c3d1', '#5a6b7a',
    '#d7e3ee', '#141a20'],
  sunset: ['#221411', '#301d18', '#fdf0e8', '#e3bda6', '#75503f',
    '#ffb37a', '#2a1408']
};
function validTheme(theme) { return THEME_NAMES.includes(theme); }
function themeFor(userId) {
  const theme = getExtra('theme:' + userId, '');
  return validTheme(theme) ? theme : '';
}

// Audit details must never carry a usable secret. Same redaction the
// C++ server applies, before stderr, the ring and the saved copy.
function redactAuditDetail(detail) {
  let out = String(detail || '');
  const keys = ['magic=', 'token=', 'code=', 'secret=', 'password=',
    'reset=', 'api_token=', 'refresh_token=', 'access_token='];
  for (const key of keys) {
    let lower = out.toLowerCase();
    let pos = 0;
    while (true) {
      const at = lower.indexOf(key, pos);
      if (at < 0) break;
      const start = at + key.length;
      let end = start;
      while (end < out.length && !' &"\'\n'.includes(out[end])) end++;
      if (end > start) {
        out = out.slice(0, start) + '[redacted]' + out.slice(end);
        lower = out.toLowerCase();
      }
      pos = start + 10;
    }
  }
  return out;
}
// The ring is saved in extras under audit_log, an array of
// {ts, event, detail} capped at 200, same shape the C++ server
// writes, so it survives a restart and a backend switch. Each entry
// writes just that one row, so an audited action that already saved
// (or never saves) still keeps its entry.
let auditReady = false;
function persistAuditLog() {
  if (!auditReady) return;
  try {
    const saved = auditRing.map(e =>
      ({ ts: e.ts, event: e.event, detail: e.detail }));
    setExtra('audit_log', saved);
    if (USE_MYSQL) {
      mysql.query('INSERT INTO extras (id, kind, owner_id, room, ' +
        'target_id, data_enc, created, updated) VALUES (?, ?, ?, ?, ' +
        '?, ?, ?, ?) ON DUPLICATE KEY UPDATE ' +
        'data_enc = VALUES(data_enc), updated = VALUES(updated)',
        ['audit_log', '__kv', '', '', '',
          encJson('extras.value', saved), 0, Date.now()]);
    } else if (sql) {
      sql.prepare('INSERT INTO extras_kv (k, v_enc) VALUES (?, ?) ' +
        'ON CONFLICT(k) DO UPDATE SET v_enc = excluded.v_enc')
        .run('audit_log', encJson('extras.value', saved));
    }
  } catch (e) {}
}
function loadAuditLog() {
  const saved = getExtra('audit_log', []);
  if (Array.isArray(saved)) {
    for (const e of saved) {
      if (!e || typeof e !== 'object') continue;
      const ts = Number(e.ts || 0);
      const event = String(e.event || '');
      if (!ts || !event) continue;
      auditRing.push({ ts, event,
        detail: redactAuditDetail(e.detail || '') });
    }
    while (auditRing.length > 200) auditRing.shift();
  }
  auditReady = true;
}
function audit(event, detail) {
  const clean = redactAuditDetail(detail || '');
  const entry = { ts: Date.now(), event, detail: clean };
  auditRing.push(entry);
  while (auditRing.length > 200) auditRing.shift();
  console.error('[hacko] ' + Math.floor(entry.ts / 1000) + ' ' + event +
    (clean ? ' ' + clean : ''));
  persistAuditLog();
  for (const fn of auditListeners) { try { fn(entry); } catch (e) {} }
}
function rateExceeded(key, limit, windowSec) {
  const bucket = rateMap.get(key);
  if (!bucket || typeof bucket.tokens !== 'number') return false;
  const refill = (Date.now() - bucket.last) / 1000 *
    (limit / windowSec);
  return Math.min(limit, bucket.tokens + refill) < 1;
}
// Recent call rings, keyed by sorted user pair. Roomless targeted
// signals other than ring need a recent ring (or a shared room), so a
// stranger cannot spray offer/ice/hangup signals at any user.
const recentCallRings = new Map();
// Swarm Shield protection, built into Hacko, always on, no
// setup: per user, per IP and per route token buckets, plus
// adaptive tightening driven by refusals, not by legit
// traffic. A busy Hack Club scale day with 30000 real people
// must not tighten limits just for being busy. Tightening
// starts only when many requests are already being refused,
// which is the shape of a flood. Busy halves limits,
// overload quarters them. Override refusal thresholds with
// HACKO_SHIELD_BUSY and HACKO_SHIELD_OVERLOAD (refusals per
// 10 seconds).
const shieldSecs = new Map();
let shieldLevelNow = 'normal';
const shieldMetrics = { allowed: 0, refused: 0, refusedByKind: {} };
function shieldWindow() {
  const sec = Math.floor(Date.now() / 1000);
  let allowed = 0, refused = 0;
  for (const [s, c] of shieldSecs) {
    if (sec - s >= 10) shieldSecs.delete(s);
    else { allowed += c.allowed; refused += c.refused; }
  }
  return { allowed, refused };
}
function shieldRecord(ok) {
  const sec = Math.floor(Date.now() / 1000);
  let slot = shieldSecs.get(sec);
  if (!slot) { slot = { allowed: 0, refused: 0 }; shieldSecs.set(sec, slot); }
  if (ok) { slot.allowed++; shieldMetrics.allowed++; }
  else { slot.refused++; shieldMetrics.refused++; }
  return shieldLevelRefresh();
}
function shieldLevelRefresh() {
  const w = shieldWindow();
  let busy = Number(process.env.HACKO_SHIELD_BUSY || 200);
  let overload = Number(process.env.HACKO_SHIELD_OVERLOAD || 1000);
  if (!Number.isFinite(busy) || busy <= 0) busy = 200;
  if (!Number.isFinite(overload) || overload <= busy)
    overload = Math.max(1000, busy + 1);
  const ratio = w.refused / Math.max(1, w.allowed + w.refused);
  const level = (w.refused >= overload && ratio >= 0.25) ? 'overload'
    : (w.refused >= busy && ratio >= 0.1) ? 'busy' : 'normal';
  if (level !== shieldLevelNow) {
    shieldLevelNow = level;
    console.error('Swarm Shield: load ' + level + ' (' + w.refused +
      ' refused, ' + w.allowed + ' allowed in 10s), rate limits ' +
      (level === 'overload' ? 'quartered'
        : level === 'busy' ? 'halved' : 'back to normal') + '.');
  }
  return level;
}
function shieldLimit(limit) {
  if (shieldLevelNow === 'overload')
    return Math.max(2, Math.ceil(limit / 4));
  if (shieldLevelNow === 'busy')
    return Math.max(2, Math.ceil(limit / 2));
  return limit;
}
// Token bucket: burst up to the limit, refill steady over the
// window, idle buckets expire so the map cannot grow forever.
function rateAllow(key, limit, windowSec, ip) {
  // Load test run started by an admin: requests from this machine
  // with the per run token skip rate limits, so Swarm Shield does
  // not block our own test. Everyone else is limited as normal.
  if (ip && typeof ip === 'object') {
    if (loadtestOk(ip)) return true;
    ip = clientIp(ip);
  }
  const ctx = requestContext.getStore();
  if (!ip && ctx && ctx.ip) ip = ctx.ip;
  if (ctx && ctx.loadtest) return true;
  const now = Date.now();
  const effective = shieldLimit(limit);
  let bucket = rateMap.get(key);
  if (!bucket || bucket.limit !== limit) {
    bucket = { tokens: effective, limit, last: now };
    rateMap.set(key, bucket);
  }
  const refill = (now - bucket.last) / 1000 *
    (effective / windowSec);
  bucket.tokens = Math.min(effective, bucket.tokens + refill);
  bucket.last = now;
  if (rateMap.size > 200000) {
    for (const [k, b] of rateMap)
      if (now - b.last > 600000) rateMap.delete(k);
    if (rateMap.size > 200000) {
      const idle = [...rateMap.entries()]
        .sort((a, b) => a[1].last - b[1].last).slice(0, 20000);
      for (const [k] of idle) rateMap.delete(k);
    }
  }
  if (bucket.tokens < 1) {
    const kind = String(key).split(':')[0];
    shieldMetrics.refusedByKind[kind] =
      (shieldMetrics.refusedByKind[kind] || 0) + 1;
    shieldRecord(false);
    if (ip) shieldReportIp(ip, kind);
    else shieldReportFromKey(key);
    return false;
  }
  bucket.tokens -= 1;
  shieldRecord(true);
  return true;
}

// Load test runs. An admin starts one from Settings, Admin, Load
// test. The server makes a random token for that run only, hands
// it to the tester program through its environment, and forgets
// it when the run ends. Requests count as load test only when
// they come from this machine itself (socket address, never a
// forwarded header) and carry the token. The token is stored
// hashed, never logged, never sent to the page.
const loadtestRun = {
  child: null, tokenHash: '', expires: 0, runId: '',
  startedBy: '', startedAt: 0, params: null, lastStatus: null,
  statusFile: '', stopFile: '', building: false, buildChild: null,
  buildError: '', buildCancelled: false, stopping: false,
  lastExit: null
};
function loadtestOk(req) {
  if (!loadtestRun.tokenHash || Date.now() > loadtestRun.expires)
    return false;
  const remote = String(
    (req.socket && req.socket.remoteAddress) || '');
  if (!['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(remote))
    return false;
  const given = String(req.headers['x-hacko-loadtest'] || '');
  if (!/^[a-f0-9]{64}$/.test(given)) return false;
  const hash = sha256Hex(given);
  return hash.length === loadtestRun.tokenHash.length &&
    crypto.timingSafeEqual(Buffer.from(hash),
      Buffer.from(loadtestRun.tokenHash));
}
function loadtestBin() {
  const candidates = [
    process.env.HACKO_LOADTEST_BIN,
    path.join(__dirname, 'tools', 'hacko-loadtest'),
    path.join(__dirname, 'hacko-loadtest')
  ].filter(Boolean);
  for (const bin of candidates) {
    try { fs.accessSync(bin, fs.constants.X_OK); return bin; }
    catch (e) {}
  }
  return '';
}
// Fixed compiler list, fixed arguments, no user input in the
// build command. Used only when an admin presses Start and the
// binary is missing, so a fresh server needs no manual build.
function loadtestCompiler() {
  const names = process.platform === 'win32'
    ? ['g++.exe', 'c++.exe', 'clang++.exe']
    : ['g++', 'c++', 'clang++'];
  const dirs = String(process.env.PATH || '')
    .split(path.delimiter).filter(Boolean);
  for (const name of names)
    for (const dir of dirs) {
      const full = path.join(dir, name);
      try { fs.accessSync(full, fs.constants.X_OK); return full; }
      catch (e) {}
    }
  return '';
}
function loadtestBinaryState() {
  if (loadtestRun.building) return 'building';
  if (loadtestBin()) return 'ready';
  return loadtestCompiler() ? 'will-build' : 'no-compiler';
}
function loadtestLaunch(bin, user, params) {
  const { users, duration, voice, ramp, msgRate } = params;
  const runId = crypto.randomBytes(3).toString('hex');
  const token = crypto.randomBytes(32).toString('hex');
  const statusFile = path.join(__dirname, '.loadtest-status.json');
  const stopFile = path.join(__dirname, '.loadtest-stop');
  try { fs.unlinkSync(stopFile); } catch (e) {}
  try { fs.unlinkSync(statusFile); } catch (e) {}
  const child = spawn(bin, [
    '--url', 'http://127.0.0.1:' + PORT,
    '--users', String(users),
    '--duration', String(duration),
    '--ramp', String(ramp),
    '--msg-rate', String(msgRate),
    '--voice', String(voice),
    '--run-id', runId,
    '--status-file', statusFile,
    '--stop-file', stopFile
  ], {
    cwd: __dirname,
    env: Object.assign({}, process.env,
      { HACKO_LOADTEST_TOKEN: token }),
    stdio: ['ignore', 'pipe', 'pipe']
  });
  loadtestRun.child = child;
  loadtestRun.tokenHash = sha256Hex(token);
  loadtestRun.expires = Date.now() +
    (duration + Math.ceil(users / ramp) + 300) * 1000;
  loadtestRun.runId = runId;
  loadtestRun.startedBy = user.username;
  loadtestRun.startedAt = Date.now();
  loadtestRun.params = params;
  loadtestRun.lastStatus = null;
  loadtestRun.stopping = false;
  loadtestRun.lastExit = null;
  loadtestRun.statusFile = statusFile;
  loadtestRun.stopFile = stopFile;
  child.stdout.on('data', d =>
    process.stdout.write('[loadtest] ' + d));
  child.stderr.on('data', d =>
    process.stderr.write('[loadtest] ' + d));
  child.on('error', err => {
    console.error('Load test could not start: ' + err.message);
    if (loadtestRun.child === child) {
      loadtestRun.child = null;
      loadtestRun.tokenHash = '';
      loadtestRun.expires = 0;
      loadtestRun.lastExit = { code: -1, error: err.message };
    }
  });
  child.on('exit', code => {
    audit('loadtest_finished', 'user=' + user.username +
      ' run=' + runId + ' code=' + code);
    if (loadtestRun.child === child) {
      loadtestRun.child = null;
      loadtestRun.tokenHash = '';
      loadtestRun.expires = 0;
      loadtestRun.stopping = false;
      loadtestRun.lastExit = { code, at: Date.now() };
    }
  });
  audit('loadtest_started', 'user=' + user.username +
    ' run=' + runId + ' users=' + users +
    ' duration=' + duration + ' voice=' + voice);
}
// Returns an error string, or '' when building or running.
function loadtestStart(user, params) {
  if (loadtestRun.child) return 'A load test is already running.';
  if (loadtestRun.building)
    return 'Load tester is already building.';
  const bin = loadtestBin();
  if (bin) { loadtestLaunch(bin, user, params); return ''; }
  const src = path.join(__dirname, 'tools', 'hacko-loadtest.cpp');
  if (!fs.existsSync(src))
    return 'Load tester source is missing: tools/hacko-loadtest.cpp';
  const compiler = loadtestCompiler();
  if (!compiler)
    return 'No C++ compiler on this server, so the load tester ' +
      'cannot build. Install g++ (on Windows, install MSYS2 g++ ' +
      'or build tools/hacko-loadtest.cpp on a Linux server), ' +
      'then press Start again.';
  const out = path.join(__dirname, 'tools', 'hacko-loadtest');
  const tmpOut = out + '.building-' + process.pid;
  loadtestRun.building = true;
  loadtestRun.buildCancelled = false;
  loadtestRun.buildError = '';
  loadtestRun.startedBy = user.username;
  loadtestRun.startedAt = Date.now();
  loadtestRun.params = params;
  audit('loadtest_build_started', 'user=' + user.username);
  const build = spawn(compiler,
    ['-O2', '-std=c++17', '-pthread', '-o', tmpOut, src],
    { cwd: __dirname, stdio: ['ignore', 'pipe', 'pipe'] });
  loadtestRun.buildChild = build;
  let log = '';
  const keep = d => { log = (log + d).slice(-4000); };
  build.stdout.on('data', keep);
  build.stderr.on('data', keep);
  const timer = setTimeout(() => {
    keep('\nBuild timed out after 120 seconds.');
    try { build.kill('SIGKILL'); } catch (e) {}
  }, 120000);
  build.on('error', err => keep('\n' + err.message));
  build.on('exit', code => {
    clearTimeout(timer);
    loadtestRun.building = false;
    loadtestRun.buildChild = null;
    if (loadtestRun.buildCancelled) {
      try { fs.unlinkSync(tmpOut); } catch (e) {}
      audit('loadtest_build_stopped', 'user=' + user.username);
      return;
    }
    if (code !== 0) {
      try { fs.unlinkSync(tmpOut); } catch (e) {}
      loadtestRun.buildError = log.trim() ||
        'Build failed with code ' + code + '.';
      audit('loadtest_build_failed', 'user=' + user.username);
      return;
    }
    try {
      fs.renameSync(tmpOut, out);
      fs.chmodSync(out, 0o755);
    } catch (e) {
      loadtestRun.buildError = 'Built, but could not save ' +
        'tools/hacko-loadtest: ' + e.message;
      audit('loadtest_build_failed', 'user=' + user.username);
      return;
    }
    audit('loadtest_built', 'user=' + user.username);
    if (!loadtestRun.child) loadtestLaunch(out, user, params);
  });
  return '';
}
function loadtestStatus() {
  let status = loadtestRun.lastStatus;
  if (loadtestRun.statusFile) {
    try {
      status = JSON.parse(
        fs.readFileSync(loadtestRun.statusFile, 'utf8'));
      loadtestRun.lastStatus = status;
    } catch (e) {}
  }
  const state = loadtestBinaryState();
  return {
    running: !!loadtestRun.child,
    building: loadtestRun.building,
    phase: loadtestRun.building ? 'building'
      : loadtestRun.child
        ? (loadtestRun.stopping ? 'stopping' : 'running') : 'idle',
    stopping: loadtestRun.stopping,
    lastExit: loadtestRun.lastExit,
    shield: swarmInfo(),
    runId: loadtestRun.runId,
    startedBy: loadtestRun.startedBy,
    startedAt: loadtestRun.startedAt,
    params: loadtestRun.params,
    status,
    binaryReady: !!loadtestBin(),
    binaryState: state,
    compiler: state === 'no-compiler' ? ''
      : path.basename(loadtestCompiler() || ''),
    buildError: loadtestRun.buildError,
    buildCommand:
      'g++ -O2 -std=c++17 -pthread -o tools/hacko-loadtest ' +
      'tools/hacko-loadtest.cpp'
  };
}
function loadtestCleanup(runId) {
  const prefix = runId ? 'loadtest_' + runId + '_' : 'loadtest_';
  const gone = db.users.filter(u =>
    u.username && u.username.startsWith(prefix) && !u.bot);
  const ids = new Set(gone.map(u => u.id));
  if (!ids.size) return { users: 0, messages: 0 };
  const beforeMsgs = db.messages.length;
  db.messages = db.messages.filter(m => !ids.has(m.authorId));
  db.users = db.users.filter(u => !ids.has(u.id));
  for (const hash of Object.keys(db.sessions))
    if (ids.has(db.sessions[hash].userId)) delete db.sessions[hash];
  for (const id of ids) delete db.reads[id];
  for (const channel of db.channels)
    channel.members = (channel.members || []).filter(id => !ids.has(id));
  if (Array.isArray(db.slackExtras))
    db.slackExtras = db.slackExtras.filter(e => !ids.has(e.ownerId));
  saveDb();
  return { users: gone.length, messages: beforeMsgs - db.messages.length };
}

function normalizeDb(store) {
  store.users = store.users || [];
  store.sessions = store.sessions || {};
  store.channels = store.channels || [];
  store.messages = store.messages || [];
  store.reads = store.reads || {};
  store.files = store.files || [];
  store.reminders = store.reminders || [];
  store.scheduled = store.scheduled || [];
  store.webhooks = store.webhooks || [];
  store.extras = store.extras || {};
  store.slackExtras = Array.isArray(store.slackExtras)
    ? store.slackExtras.filter(e => e && e.id && e.kind) : [];
  for (const e of store.slackExtras) {
    e.room = e.room || ''; e.targetId = e.targetId || null;
    if (!e.data || typeof e.data !== 'object' || Array.isArray(e.data))
      e.data = {};
    e.created = e.created || Date.now();
    e.updated = e.updated || e.created;
  }
  for (const u of store.users) {
    u.bio = u.bio || ''; u.timezone = u.timezone || '';
    u.dnd = !!u.dnd; u.statusEmoji = u.statusEmoji || '';
    u.avatarColor = u.avatarColor || ''; u.lastSeen = u.lastSeen || 0;
    u.admin = !!u.admin; u.savedMessageIds = u.savedMessageIds || [];
    u.email = u.email || ''; u.pronouns = u.pronouns || '';
    u.links = u.links == null ? [] : u.links;
    u.presence = u.presence || 'online';
    u.role = u.role || (u.admin ? 'admin' : 'member');
    if (u.role === 'admin') u.admin = true;
    u.banned = !!u.banned; u.timeoutUntil = u.timeoutUntil || 0;
    u.totpSecret = u.totpSecret || ''; u.totpEnabled = !!u.totpEnabled;
    u.created = u.created || Date.now();
  }
  if (!store.users.some(u => u.admin && !u.bot)) {
    const first = store.users.find(u => !u.bot);
    if (first) { first.admin = true; first.role = 'admin'; }
  }
  for (const c of store.channels) {
    c.private = !!c.private; c.archived = !!c.archived;
    c.membersSet = !!c.membersSet; c.members = c.members || [];
    c.description = c.description || '';
    c.slowModeSec = Number(c.slowModeSec || 0);
    c.readOnly = !!c.readOnly; c.category = c.category || '';
    c.topic = c.topic || '';
  }
  for (const m of store.messages) {
    m.type = m.type || 'text';
    m.attachments = m.attachments || [];
    m.pinned = !!m.pinned; m.seenBy = m.seenBy || [];
    m.reactions = m.reactions || {};
    m.webhookName = m.webhookName || '';
    m.forwardedFrom = m.forwardedFrom || null;
    m.poll = m.poll || null;
    if (m.poll) {
      m.poll.anonymous = !!m.poll.anonymous;
      m.poll.multiple = !!m.poll.multiple;
      m.poll.closed = !!m.poll.closed;
      for (const o of m.poll.options || []) o.votes = o.votes || [];
    }
    m.quoteId = m.quoteId || null;
    m.history = m.history || [];
  }
  for (const r of store.reminders) r.repeatSec = Number(r.repeatSec || 0);
  for (const s of store.scheduled) {
    s.repeatSec = Number(s.repeatSec || 0);
    s.attachments = s.attachments || [];
  }
  // Old JSON sessions were {token: userId}; store only token hashes now.
  const sessions = {};
  for (const [token, value] of Object.entries(store.sessions)) {
    if (typeof value === 'string') {
      sessions[sha256Hex(token)] = {
        userId: value, csrfHash: '', created: Date.now(),
        expires: Date.now() + SESSION_SECONDS * 1000, ip: '', userAgent: ''
      };
    } else if (value && value.userId) {
      sessions[token] = value;
    }
  }
  store.sessions = sessions;
  return store;
}
function seed(store) {
  const bot = {
    id: 'u_hacko', username: 'hacko', displayName: 'Hacko', status: '',
    salt: '', passHash: '', bot: true, admin: false, bio: '', timezone: '',
    dnd: false, statusEmoji: '', avatarColor: '', lastSeen: 0,
    savedMessageIds: [], created: Date.now(), email: '', pronouns: '',
    links: [], presence: 'online', role: 'member', banned: false,
    timeoutUntil: 0, totpSecret: '', totpEnabled: false
  };
  store.users.push(bot);
  const names = [
    ['general', 'General chat for everyone'],
    ['random', 'Anything goes'],
    ['announcements', 'News and updates']
  ];
  for (const [name, topic] of names) {
    store.channels.push({
      id: 'c_' + name, name, topic, createdBy: bot.id, created: Date.now(),
      private: false, archived: false, membersSet: false, members: [],
      description: '', slowModeSec: 0, readOnly: false, category: ''
    });
  }
  const welcomes = [
    ['c_general', 'Welcome to Hacko. This is the general channel, say hi.'],
    ['c_announcements', 'Welcome to the workspace. Updates will land here.'],
    ['c_random', 'Random stuff goes here.']
  ];
  for (const [room, text] of welcomes) {
    store.messages.push({
      id: makeId('m'), room, authorId: bot.id, text, ts: Date.now(),
      parentId: null, reactions: {}, type: 'text', attachments: [],
      pinned: false, seenBy: [], webhookName: '', forwardedFrom: null,
      poll: null, edited: false, deleted: false, quoteId: null, history: []
    });
  }
}
// ---- MySQL storage (HACKO_DB=mysql) ----
// Same 42 tables, envelope encryption and blind index as the C++
// server. Core tables map onto the in-memory model; the dedicated
// feature tables the Node model keeps in extras (blocks, drafts,
// canvas, tasks and friends) are created and preserved untouched, so
// opening the same database with the C++ server does not lose them.
function initMysql() {
  const { SyncMysql } = require('./mysql-client');
  mysql = new SyncMysql(MYSQL_CONFIG);
  try {
    mysql.ping();
  } catch (e) {
    fatal('could not connect to MySQL at ' + MYSQL_CONFIG.host + ':' +
      MYSQL_CONFIG.port + '/' + MYSQL_CONFIG.database + ' as ' +
      MYSQL_CONFIG.user + ': ' + e.message);
  }
  for (const raw of MYSQL_SCHEMA_SQL.split(';')) {
    const stmt = raw.trim();
    if (!stmt) continue;
    // MySQL 8 has no CREATE INDEX IF NOT EXISTS; strip it and ignore
    // the duplicate-index error on restart, like the C++ server.
    const ddl = stmt
      .replace('CREATE UNIQUE INDEX IF NOT EXISTS', 'CREATE UNIQUE INDEX')
      .replace('CREATE INDEX IF NOT EXISTS', 'CREATE INDEX');
    try {
      mysql.exec(ddl);
    } catch (e) {
      const duplicateIndex = /CREATE (UNIQUE )?INDEX/.test(ddl) &&
        (e.code === 1061 || e.code === 1060 ||
         /duplicate/i.test(e.message));
      if (!duplicateIndex) fatal('MySQL schema failed: ' + e.message);
    }
  }
  const meta = {};
  for (const row of mysql.query('SELECT `key`, value FROM meta'))
    meta[row[0]] = row[1];
  KEY_VERSION = Number(meta.key_version || 1) || 1;
  if (meta.wrapped_data_key) {
    WRAPPED_DATA_KEY = meta.wrapped_data_key;
    let dataKey;
    try {
      dataKey = decRawBytes(MASTER_KEY, WRAPPED_DATA_KEY);
    } catch (e) {
      fatal('wrong encryption key for this database.');
    }
    if (dataKey.length !== 32)
      fatal('wrong encryption key for this database.');
    ENC_KEY = dataKey;
  } else if (meta.verifier) {
    // Old database encrypted straight with the master key. Adopt the
    // master as the data key and wrap it, so rotation works from here.
    ENC_KEY = MASTER_KEY;
    WRAPPED_DATA_KEY = encRaw(MASTER_KEY, MASTER_KEY);
  } else {
    ENC_KEY = crypto.randomBytes(32);
    WRAPPED_DATA_KEY = encRaw(MASTER_KEY, ENC_KEY);
  }
  if (meta.verifier) {
    let ok = false;
    try { ok = decRaw(ENC_KEY, meta.verifier) === 'hacko-ok'; } catch (e) {}
    if (!ok) fatal('wrong encryption key for this database.');
  }
  console.error('[hacko] storage: MySQL ' + MYSQL_CONFIG.host + ':' +
    MYSQL_CONFIG.port + '/' + MYSQL_CONFIG.database);
}
function loadFromMysql() {
  const q = text => mysql.query(text);
  const users = q('SELECT id, username_enc, display_name_enc, email_enc, ' +
    'bio_enc, status_enc, pronouns_enc, links_enc, salt, pass_hash, ' +
    'iterations, bot, admin, role, presence, banned, timeout_until, ' +
    'totp_secret_enc, totp_enabled, timezone, dnd, status_emoji, ' +
    'avatar_color, created, last_seen FROM users ORDER BY created, id')
    .map(r => ({
      id: r[0], username: dec('user.username', r[1]),
      displayName: dec('user.displayName', r[2]),
      email: dec('user.email', r[3]), bio: dec('user.bio', r[4]),
      status: dec('user.status', r[5]), pronouns: dec('user.pronouns', r[6]),
      links: decJson('user.links', r[7], []),
      salt: r[8], passHash: r[9], iterations: Number(r[10] || 0),
      bot: (r[11] === 1 || r[11] === '1' || r[11] === true), admin: (r[12] === 1 || r[12] === '1' || r[12] === true), role: r[13], presence: r[14],
      banned: (r[15] === 1 || r[15] === '1' || r[15] === true), timeoutUntil: Number(r[16] || 0),
      totpSecret: dec('user.totp', r[17]), totpEnabled: (r[18] === 1 || r[18] === '1' || r[18] === true),
      timezone: r[19], dnd: (r[20] === 1 || r[20] === '1' || r[20] === true), statusEmoji: r[21],
      avatarColor: r[22], created: Number(r[23] || 0),
      lastSeen: Number(r[24] || 0), savedMessageIds: []
    }));
  const byId = new Map(users.map(u => [u.id, u]));
  for (const r of q('SELECT user_id, message_id FROM saved_messages ' +
      'ORDER BY user_id, idx')) {
    const u = byId.get(r[0]);
    if (u) u.savedMessageIds.push(r[1]);
  }
  const sessions = {};
  for (const r of q('SELECT token_hash, user_id, csrf_hash, expires ' +
      'FROM sessions')) {
    let expires = Number(r[3] || 0);
    if (expires && expires < 1e12) expires *= 1000; // C++ stores seconds
    sessions[r[0]] = {
      userId: r[1], csrfHash: r[2], created: 0, expires,
      ip: '', userAgent: ''
    };
  }
  const channels = q('SELECT id, name, topic, description, category, ' +
    'slow_mode_sec, read_only, created_by, created, is_private, ' +
    'archived, members_set FROM channels ORDER BY created, id')
    .map(r => ({
      id: r[0], name: r[1], topic: r[2] || '', description: r[3] || '',
      category: r[4] || '', slowModeSec: Number(r[5] || 0),
      readOnly: (r[6] === 1 || r[6] === '1' || r[6] === true), createdBy: r[7], created: Number(r[8] || 0),
      private: (r[9] === 1 || r[9] === '1' || r[9] === true), archived: (r[10] === 1 || r[10] === '1' || r[10] === true), membersSet: (r[11] === 1 || r[11] === '1' || r[11] === true), members: []
    }));
  const chanById = new Map(channels.map(c => [c.id, c]));
  for (const r of q('SELECT channel_id, user_id FROM channel_members')) {
    const c = chanById.get(r[0]);
    if (c) c.members.push(r[1]);
  }
  const files = q('SELECT id, name, size, type, stored_name, ' +
    'uploader_id, created FROM files').map(r => ({
      id: r[0], name: r[1] || '', size: Number(r[2] || 0), type: r[3],
      storedName: r[4], uploaderId: r[5], created: Number(r[6] || 0)
    }));
  const fileById = new Map(files.map(f => [f.id, f]));
  const messages = q('SELECT id, room, author_id, text_enc, ts, ' +
    'parent_id, quote_id, edited, deleted, type, pinned, ' +
    'forwarded_room, forwarded_author_enc, webhook_name_enc ' +
    'FROM messages ORDER BY ts').map(r => ({
      id: r[0], room: r[1], authorId: r[2],
      text: dec('message.text', r[3]), ts: Number(r[4] || 0),
      parentId: r[5] || null, quoteId: r[6] || null,
      edited: (r[7] === 1 || r[7] === '1' || r[7] === true), deleted: (r[8] === 1 || r[8] === '1' || r[8] === true), type: r[9] || 'text',
      pinned: (r[10] === 1 || r[10] === '1' || r[10] === true),
      forwardedFrom: r[11] ? {
        room: r[11],
        authorName: dec('message.forwardedAuthor', r[12]) || 'unknown'
      } : null,
      webhookName: dec('message.webhookName', r[13]),
      reactions: {}, attachments: [], seenBy: [], poll: null, history: []
    }));
  const msgById = new Map(messages.map(m => [m.id, m]));
  for (const r of q('SELECT message_id, emoji, user_id FROM reactions')) {
    const m = msgById.get(r[0]);
    if (!m) continue;
    if (!m.reactions[r[1]]) m.reactions[r[1]] = [];
    m.reactions[r[1]].push(r[2]);
  }
  for (const r of q('SELECT message_id, file_id FROM ' +
      'message_attachments ORDER BY message_id, idx')) {
    const m = msgById.get(r[0]);
    const f = fileById.get(r[1]);
    if (m && f) m.attachments.push(fileJson(f));
  }
  for (const r of q('SELECT message_id FROM pins')) {
    const m = msgById.get(r[0]);
    if (m) m.pinned = true;
  }
  for (const r of q('SELECT message_id, user_id FROM message_seen')) {
    const m = msgById.get(r[0]);
    if (m) m.seenBy.push(r[1]);
  }
  for (const r of q('SELECT message_id, ts, text_enc FROM ' +
      'message_history ORDER BY message_id, idx')) {
    const m = msgById.get(r[0]);
    if (m) m.history.push({
      ts: Number(r[1] || 0), text: dec('message.history', r[2])
    });
  }
  for (const r of q('SELECT message_id, question_enc, anonymous, ' +
      'multiple, closed FROM polls')) {
    const m = msgById.get(r[0]);
    if (m) m.poll = {
      question: dec('poll.question', r[1]), options: [],
      anonymous: (r[2] === 1 || r[2] === '1' || r[2] === true), multiple: (r[3] === 1 || r[3] === '1' || r[3] === true), closed: (r[4] === 1 || r[4] === '1' || r[4] === true)
    };
  }
  for (const r of q('SELECT message_id, text FROM poll_options ' +
      'ORDER BY message_id, idx')) {
    const m = msgById.get(r[0]);
    if (m && m.poll) m.poll.options.push({ text: r[1] || '', votes: [] });
  }
  for (const r of q('SELECT message_id, option_idx, user_id ' +
      'FROM poll_votes')) {
    const m = msgById.get(r[0]);
    if (m && m.poll && m.poll.options[Number(r[1])])
      m.poll.options[Number(r[1])].votes.push(r[2]);
  }
  const reads = {};
  for (const r of q('SELECT user_id, room, ts FROM `reads`')) {
    if (!reads[r[0]]) reads[r[0]] = {};
    reads[r[0]][r[1]] = Number(r[2] || 0);
  }
  const extras = {};
  const slackExtras = [];
  for (const r of q('SELECT id, kind, owner_id, room, target_id, ' +
      'data_enc, created, updated FROM extras ORDER BY created')) {
    if (r[1] === '__kv') {
      extras[r[0]] = decJson('extras.value', r[5], null);
      continue;
    }
    slackExtras.push({
      id: r[0], kind: r[1], ownerId: r[2], room: r[3] || '',
      targetId: r[4] || null, data: decJson('extras.data', r[5], {}),
      created: Number(r[6] || 0), updated: Number(r[7] || 0)
    });
  }
  const scheduled = q('SELECT id, user_id, room, text_enc, parent_id, ' +
    'send_at, repeat_sec FROM scheduled').map(r => ({
      id: r[0], userId: r[1], room: r[2],
      text: dec('scheduled.text', r[3]), parentId: r[4] || null,
      sendAt: Number(r[5] || 0), repeatSec: Number(r[6] || 0),
      attachments: []
    }));
  const schedById = new Map(scheduled.map(s => [s.id, s]));
  for (const r of q('SELECT scheduled_id, file_id FROM ' +
      'scheduled_attachments ORDER BY scheduled_id, idx')) {
    const s = schedById.get(r[0]);
    const f = fileById.get(r[1]);
    if (s && f) s.attachments.push(fileJson(f));
  }
  return normalizeDb({
    users, sessions, channels, messages, reads, files, extras,
    slackExtras, scheduled,
    reminders: q('SELECT id, user_id, message_id, room, text_enc, ' +
      'fire_at, repeat_sec, done FROM reminders').map(r => ({
        id: r[0], userId: r[1], messageId: r[2] || null, room: r[3],
        text: dec('reminder.text', r[4]), fireAt: Number(r[5] || 0),
        repeatSec: Number(r[6] || 0), done: (r[7] === 1 || r[7] === '1' || r[7] === true)
      })),
    webhooks: q('SELECT id, channel_id, name, token_hash, created_by, ' +
      'created FROM webhooks').map(r => ({
        id: r[0], channelId: r[1], name: r[2], tokenHash: r[3],
        createdBy: r[4], created: Number(r[5] || 0)
      }))
  });
}
function saveMysql() {
  const statements = [];
  const add = (sql, params) => statements.push([sql, params || []]);
  for (const table of ['poll_votes', 'poll_options', 'polls', 'reactions',
    'message_attachments', 'message_seen', 'message_history', 'pins',
    'saved_messages', 'scheduled_attachments', 'channel_members',
    'sessions', '`reads`', 'reminders', 'scheduled', 'webhooks',
    'extras', 'messages', 'files', 'channels', 'users', 'meta']) {
    add('DELETE FROM ' + table);
  }
  add('INSERT INTO meta(`key`, value) VALUES (?, ?)',
    ['verifier', encRaw(ENC_KEY, 'hacko-ok')]);
  add('INSERT INTO meta(`key`, value) VALUES (?, ?)', ['schema', '1']);
  add('INSERT INTO meta(`key`, value) VALUES (?, ?)',
    ['wrapped_data_key', WRAPPED_DATA_KEY]);
  add('INSERT INTO meta(`key`, value) VALUES (?, ?)',
    ['key_version', String(KEY_VERSION)]);
  const userIds = new Set(db.users.map(u => u.id));
  const msgIds = new Set(db.messages.map(m => m.id));
  const chanIds = new Set(db.channels.map(c => c.id));
  const fileIds = new Set(db.files.map(f => f.id));
  const seenUserIds = new Set();
  const seenUserIndex = new Set();
  for (const u of db.users) {
    if (!u || !u.id || seenUserIds.has(u.id) ||
        seenUserIndex.has(blindIndex(u.username))) continue;
    seenUserIds.add(u.id);
    seenUserIndex.add(blindIndex(u.username));
    add('INSERT INTO users VALUES (' +
      Array(26).fill('?').join(', ') + ')', [
      u.id, blindIndex(u.username), enc('user.username', u.username),
      enc('user.displayName', u.displayName), enc('user.email', u.email),
      enc('user.bio', u.bio), enc('user.status', u.status),
      enc('user.pronouns', u.pronouns), encJson('user.links', u.links),
      u.salt || '', u.passHash || '',
      USE_MYSQL ? 600000 : Number(u.iterations || 0),
      u.bot ? 1 : 0, u.admin ? 1 : 0, u.role || 'member',
      u.presence || 'online', u.banned ? 1 : 0, u.timeoutUntil || 0,
      enc('user.totp', u.totpSecret || ''), u.totpEnabled ? 1 : 0,
      u.timezone || '', u.dnd ? 1 : 0, u.statusEmoji || '',
      u.avatarColor || '', u.created || Date.now(), u.lastSeen || 0]);
    (u.savedMessageIds || []).forEach((id, i) => {
      if (msgIds.has(id))
        add('INSERT IGNORE INTO saved_messages VALUES (?, ?, ?)',
          [u.id, id, i]);
    });
  }
  for (const [hash, s] of Object.entries(db.sessions)) {
    if (!userIds.has(s.userId)) continue;
    add('INSERT INTO sessions VALUES (?, ?, ?, ?)',
      [hash, s.userId, s.csrfHash || '',
       Math.floor((s.expires || 0) / 1000)]);
  }
  const seenChanIds = new Set();
  const seenChanNames = new Set();
  for (const c of db.channels) {
    if (!c || !c.id || seenChanIds.has(c.id) ||
        seenChanNames.has(c.name)) continue;
    seenChanIds.add(c.id);
    seenChanNames.add(c.name);
    add('INSERT INTO channels VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', [
      c.id, c.name, c.topic || '', c.description || '', c.category || '',
      c.slowModeSec || 0, c.readOnly ? 1 : 0, c.createdBy, c.created,
      c.private ? 1 : 0, c.archived ? 1 : 0, c.membersSet ? 1 : 0]);
    for (const id of c.members || []) {
      if (userIds.has(id))
        add('INSERT IGNORE INTO channel_members VALUES (?, ?)', [c.id, id]);
    }
  }
  const seenFileIds = new Set();
  for (const f of db.files) {
    if (!f || !f.id || seenFileIds.has(f.id)) continue;
    seenFileIds.add(f.id);
    add('INSERT INTO files VALUES (?, ?, ?, ?, ?, ?, ?)',
      [f.id, f.name, f.size, f.type, f.storedName, f.uploaderId,
       f.created || 0]);
  }
  const seenMsgIds = new Set();
  for (const m of db.messages) {
    if (!m || !m.id || seenMsgIds.has(m.id)) continue;
    seenMsgIds.add(m.id);
    add('INSERT INTO messages VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ' +
      '?, ?, ?)', [
      m.id, m.room, m.authorId, enc('message.text', m.deleted ? '' : m.text),
      m.ts, m.parentId || '', m.quoteId || '', m.edited ? 1 : 0,
      m.deleted ? 1 : 0, m.type || 'text', m.pinned ? 1 : 0,
      m.forwardedFrom ? (m.forwardedFrom.room || '') : '',
      enc('message.forwardedAuthor',
        m.forwardedFrom ? (m.forwardedFrom.authorName || '') : ''),
      enc('message.webhookName', m.webhookName || '')]);
    for (const [emoji, voters] of Object.entries(m.reactions || {})) {
      for (const id of voters)
        add('INSERT IGNORE INTO reactions VALUES (?, ?, ?)',
          [m.id, emoji, id]);
    }
    (m.attachments || []).forEach((a, i) => {
      if (!fileIds.has(a.id)) return;
      add('INSERT INTO message_attachments VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        [m.id, i, a.id, a.name || '', a.type || '',
         a.url || ('/api/files/' + a.id), a.size || 0, a.image ? 1 : 0]);
    });
    if (m.pinned)
      add('INSERT IGNORE INTO pins VALUES (?)', [m.id]);
    for (const id of m.seenBy || [])
      add('INSERT IGNORE INTO message_seen VALUES (?, ?)', [m.id, id]);
    (m.history || []).forEach((h, i) => {
      add('INSERT INTO message_history VALUES (?, ?, ?, ?)',
        [m.id, i, h.ts || 0, enc('message.history', h.text || '')]);
    });
    if (m.poll) {
      add('INSERT INTO polls VALUES (?, ?, ?, ?, ?)',
        [m.id, enc('poll.question', m.poll.question),
         m.poll.anonymous ? 1 : 0, m.poll.multiple ? 1 : 0,
         m.poll.closed ? 1 : 0]);
      m.poll.options.forEach((o, i) => {
        add('INSERT INTO poll_options VALUES (?, ?, ?)', [m.id, i, o.text]);
        for (const id of o.votes)
          add('INSERT IGNORE INTO poll_votes VALUES (?, ?, ?)',
            [m.id, i, id]);
      });
    }
  }
  for (const [userId, rooms] of Object.entries(db.reads)) {
    for (const [room, ts] of Object.entries(rooms || {}))
      add('INSERT INTO `reads` VALUES (?, ?, ?)', [userId, room, ts]);
  }
  for (const r of db.reminders) {
    add('INSERT INTO reminders VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      [r.id, r.userId, r.messageId || '', r.room || '',
       enc('reminder.text', r.text), r.fireAt, r.repeatSec || 0,
       r.done ? 1 : 0]);
  }
  for (const s of db.scheduled) {
    add('INSERT INTO scheduled VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      [s.id, s.userId, s.room, enc('scheduled.text', s.text),
       s.parentId || '', '', s.sendAt, s.repeatSec || 0]);
    (s.attachments || []).forEach((a, i) => {
      if (!fileIds.has(a.id)) return;
      add('INSERT INTO scheduled_attachments VALUES ' +
        '(?, ?, ?, ?, ?, ?, ?, ?)',
        [s.id, i, a.id, a.name || '', a.type || '',
         a.url || ('/api/files/' + a.id), a.size || 0, a.image ? 1 : 0]);
    });
  }
  for (const w of db.webhooks) {
    if (!chanIds.has(w.channelId)) continue;
    add('INSERT INTO webhooks VALUES (?, ?, ?, ?, ?, ?)',
      [w.id, w.channelId, w.name, w.tokenHash, w.createdBy, w.created || 0]);
  }
  // Dedupe by id, last wins. One duplicate extras id used to fail
  // the whole batch, roll back every save, and leave SQL stale
  // while signups looked fine in memory.
  const extraRows = new Map();
  for (const e of db.slackExtras || []) {
    if (!e || !e.id) continue;
    extraRows.set(String(e.id), [e.id, e.kind, e.ownerId || '',
      e.room || '', e.targetId || '',
      encJson('extras.data', e.data || {}), e.created || Date.now(),
      e.updated || e.created || Date.now()]);
  }
  for (const [k, v] of Object.entries(db.extras || {})) {
    if (v === undefined || k.startsWith('seen:')) continue;
    extraRows.set(String(k),
      [k, '__kv', '', '', '', encJson('extras.value', v), 0, 0]);
  }
  for (const row of extraRows.values())
    add('INSERT INTO extras VALUES (?, ?, ?, ?, ?, ?, ?, ?)', row);
  mysql.batch(statements, true);
  return true;
}

function loadFromSql() {
  const q = (text) => sql.prepare(text).all();
  const users = q('SELECT * FROM users').map(r => ({
    id: r.id, username: dec('user.username', r.username_enc),
    displayName: dec('user.displayName', r.display_name_enc),
    email: dec('user.email', r.email_enc),
    bio: dec('user.bio', r.bio_enc), status: dec('user.status', r.status_enc),
    pronouns: dec('user.pronouns', r.pronouns_enc),
    links: decJson('user.links', r.links_enc, []),
    salt: r.salt, passHash: r.pass_hash, bot: !!r.bot, admin: !!r.admin,
    role: r.role, banned: !!r.banned, timeoutUntil: r.timeout_until,
    presence: r.presence, timezone: r.timezone, dnd: !!r.dnd,
    statusEmoji: r.status_emoji, avatarColor: r.avatar_color,
    lastSeen: r.last_seen, created: r.created,
    totpSecret: dec('user.totp', r.totp_secret_enc),
    totpEnabled: !!r.totp_enabled, savedMessageIds: []
  }));
  const byId = new Map(users.map(u => [u.id, u]));
  for (const r of q('SELECT * FROM saved')) {
    const u = byId.get(r.user_id);
    if (u) u.savedMessageIds.push(r.message_id);
  }
  const sessions = {};
  for (const r of q('SELECT * FROM sessions')) {
    sessions[r.token_hash] = {
      userId: r.user_id, csrfHash: r.csrf_hash, created: r.created,
      expires: r.expires, ip: r.ip, userAgent: r.user_agent
    };
  }
  const channels = q('SELECT * FROM channels').map(r => ({
    id: r.id, name: r.name, topic: dec('channel.topic', r.topic_enc),
    description: dec('channel.description', r.description_enc),
    createdBy: r.created_by, created: r.created, private: !!r.private,
    archived: !!r.archived, membersSet: !!r.members_set, members: [],
    slowModeSec: r.slow_mode_sec, readOnly: !!r.read_only,
    category: r.category
  }));
  const chanById = new Map(channels.map(c => [c.id, c]));
  for (const r of q('SELECT * FROM channel_members')) {
    const c = chanById.get(r.channel_id);
    if (c) c.members.push(r.user_id);
  }
  const files = q('SELECT * FROM files').map(r => ({
    id: r.id, name: dec('file.name', r.name_enc), size: r.size,
    type: r.type, storedName: r.stored_name, uploaderId: r.uploader_id,
    created: r.created
  }));
  const fileById = new Map(files.map(f => [f.id, f]));
  const messages = q('SELECT * FROM messages ORDER BY ts').map(r => ({
    id: r.id, room: r.room, authorId: r.author_id,
    text: dec('message.text', r.text_enc), ts: r.ts,
    parentId: r.parent_id, type: r.type, pinned: !!r.pinned,
    edited: !!r.edited, deleted: !!r.deleted,
    webhookName: dec('message.webhookName', r.webhook_name_enc),
    forwardedFrom: decJson('message.forwarded', r.forwarded_enc, null),
    quoteId: r.quote_id, history: decJson('message.history', r.history_enc, []),
    reactions: {}, attachments: [], seenBy: [], poll: null
  }));
  const msgById = new Map(messages.map(m => [m.id, m]));
  for (const r of q('SELECT * FROM reactions')) {
    const m = msgById.get(r.message_id);
    if (!m) continue;
    if (!m.reactions[r.emoji]) m.reactions[r.emoji] = [];
    m.reactions[r.emoji].push(r.user_id);
  }
  for (const r of q('SELECT * FROM attachments ORDER BY idx')) {
    const m = msgById.get(r.message_id);
    const f = fileById.get(r.file_id);
    if (m && f) m.attachments.push(fileJson(f));
  }
  for (const r of q('SELECT * FROM polls')) {
    const m = msgById.get(r.message_id);
    if (!m) continue;
    const options = decJson('poll.options', r.options_enc, [])
      .map(text => ({ text, votes: [] }));
    m.poll = {
      question: dec('poll.question', r.question_enc), options,
      anonymous: !!r.anonymous, multiple: !!r.multiple, closed: !!r.closed
    };
  }
  for (const r of q('SELECT * FROM poll_votes')) {
    const m = msgById.get(r.message_id);
    if (m && m.poll && m.poll.options[r.option_idx])
      m.poll.options[r.option_idx].votes.push(r.user_id);
  }
  const reads = {};
  for (const r of q('SELECT * FROM reads')) {
    if (!reads[r.user_id]) reads[r.user_id] = {};
    reads[r.user_id][r.room] = r.ts;
  }
  // Read receipts live in extras so they survive restarts too.
  const extras = {};
  for (const r of q('SELECT * FROM extras_kv'))
    extras[r.k] = decJson('extras.value', r.v_enc, null);
  const slackExtras = q('SELECT * FROM extras ORDER BY created').map(r => ({
    id: r.id, kind: r.kind, ownerId: r.owner_id, room: r.room || '',
    targetId: r.target_id || null,
    data: decJson('extras.data', r.data_enc, {}),
    created: r.created, updated: r.updated
  }));
  for (const [k, v] of Object.entries(extras)) {
    if (k.startsWith('seen:') && Array.isArray(v)) {
      const m = msgById.get(k.slice(5));
      if (m) m.seenBy = v.slice();
    }
  }
  return normalizeDb({
    users, sessions, channels, messages, reads, files, extras, slackExtras,
    reminders: q('SELECT * FROM reminders').map(r => ({
      id: r.id, userId: r.user_id, messageId: r.message_id, room: r.room,
      text: dec('reminder.text', r.text_enc), fireAt: r.fire_at,
      done: !!r.done, repeatSec: r.repeat_sec
    })),
    scheduled: q('SELECT * FROM scheduled').map(r => ({
      id: r.id, userId: r.user_id, room: r.room,
      text: dec('scheduled.text', r.text_enc), parentId: r.parent_id,
      sendAt: r.send_at,
      attachments: decJson('scheduled.attachments', r.attachments_enc, []),
      repeatSec: r.repeat_sec
    })),
    webhooks: q('SELECT * FROM webhooks').map(r => ({
      id: r.id, channelId: r.channel_id, name: r.name,
      tokenHash: r.token_hash, createdBy: r.created_by, created: r.created
    }))
  });
}
function loadDb() {
  if (USE_MYSQL) {
    const rows = mysql.query('SELECT COUNT(*) FROM users');
    if (Number(rows[0][0]) > 0) {
      try {
        return loadFromMysql();
      } catch (e) {
        fatal('could not read the MySQL database: ' + e.message);
      }
    }
  } else {
  const count = sql.prepare('SELECT COUNT(*) AS n FROM users').get().n;
  if (count > 0) {
    try {
      return loadFromSql();
    } catch (e) {
      fatal('could not read the database. The encryption key may be wrong.');
    }
  }
  }
  for (const legacy of [...new Set(LEGACY_FILES)]) {
    try {
      if (!fs.existsSync(legacy)) continue;
      const parsed = JSON.parse(fs.readFileSync(legacy, 'utf8'));
      if (parsed && parsed.users && parsed.channels) {
        console.error('Hacko: imported old data file ' + legacy +
          ' into ' + DB_FILE + '.');
        return normalizeDb(parsed);
      }
    } catch (e) {}
  }
  const fresh = normalizeDb({
    users: [], sessions: {}, channels: [], messages: [], reads: {}
  });
  seed(fresh);
  return fresh;
}
let db = loadDb();
loadAuditLog();
// Persist by rewriting the tables in one transaction with prepared
// statements. Simple and correct for a fallback server; the C++ server
// is the one built for scale.
function saveDb() {
  if (USE_MYSQL) {
    try {
      return saveMysql();
    } catch (e) {
      console.error('Hacko: could not save to MySQL: ' + e.message);
      return false;
    }
  }
  try {
    sql.exec('BEGIN IMMEDIATE');
    try {
      for (const table of ['poll_votes', 'polls', 'saved', 'attachments',
        'reactions', 'channel_members', 'sessions', 'webhooks', 'reads',
        'reminders', 'scheduled', 'messages', 'files', 'channels',
        'users', 'extras_kv', 'extras']) {
        sql.prepare('DELETE FROM ' + table).run();
      }
      const insExtra = sql.prepare(
        'INSERT INTO extras_kv (k, v_enc) VALUES (?, ?)');
      const insSlack = sql.prepare(
        'INSERT INTO extras VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
      for (const e of db.slackExtras || []) {
        insSlack.run(e.id, e.kind, e.ownerId, e.room || '',
          e.targetId || null, encJson('extras.data', e.data || {}),
          e.created || Date.now(), e.updated || e.created || Date.now());
      }
      for (const [k, v] of Object.entries(db.extras || {})) {
        if (v !== undefined && !k.startsWith('seen:'))
          insExtra.run(k, encJson('extras.value', v));
      }
      for (const m of db.messages) {
        if (m.seenBy && m.seenBy.length)
          insExtra.run('seen:' + m.id, encJson('extras.value', m.seenBy));
      }
      const insUser = sql.prepare(`INSERT INTO users VALUES
        (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
      for (const u of db.users) {
        insUser.run(u.id, enc('user.username', u.username),
          blindIndex(u.username), enc('user.displayName', u.displayName),
          enc('user.email', u.email), enc('user.bio', u.bio),
          enc('user.status', u.status), enc('user.pronouns', u.pronouns),
          encJson('user.links', u.links), u.salt || '', u.passHash || '',
          u.bot ? 1 : 0, u.admin ? 1 : 0, u.role || 'member',
          u.banned ? 1 : 0, u.timeoutUntil || 0, u.presence || 'online',
          u.timezone || '', u.dnd ? 1 : 0, u.statusEmoji || '',
          u.avatarColor || '', u.lastSeen || 0, u.created || Date.now(),
          enc('user.totp', u.totpSecret || ''), u.totpEnabled ? 1 : 0);
      }
      const insSession = sql.prepare(
        'INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?)');
      const userIds = new Set(db.users.map(u => u.id));
      for (const [hash, s] of Object.entries(db.sessions)) {
        if (!userIds.has(s.userId)) continue;
        insSession.run(hash, s.userId, s.csrfHash || '', s.created || 0,
          s.expires || 0, s.ip || '', s.userAgent || '');
      }
      const insChannel = sql.prepare(
        'INSERT INTO channels VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
      for (const c of db.channels) {
        insChannel.run(c.id, c.name, enc('channel.topic', c.topic),
          enc('channel.description', c.description), c.createdBy, c.created,
          c.private ? 1 : 0, c.archived ? 1 : 0, c.membersSet ? 1 : 0,
          c.slowModeSec || 0, c.readOnly ? 1 : 0, c.category || '');
      }
      const insMember = sql.prepare(
        'INSERT OR IGNORE INTO channel_members VALUES (?, ?)');
      for (const c of db.channels) {
        for (const id of c.members || []) {
          if (userIds.has(id)) insMember.run(c.id, id);
        }
      }
      const insFile = sql.prepare('INSERT INTO files VALUES (?, ?, ?, ?, ?, ?, ?)');
      const fileIds = new Set();
      for (const f of db.files) {
        fileIds.add(f.id);
        insFile.run(f.id, enc('file.name', f.name), f.size, f.type,
          f.storedName, f.uploaderId, f.created || 0);
      }
      const insMsg = sql.prepare(
        'INSERT INTO messages VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
      for (const m of db.messages) {
        insMsg.run(m.id, m.room, m.authorId, enc('message.text', m.text),
          m.ts, m.parentId || null, m.type || 'text', m.pinned ? 1 : 0,
          m.edited ? 1 : 0, m.deleted ? 1 : 0,
          enc('message.webhookName', m.webhookName || ''),
          encJson('message.forwarded', m.forwardedFrom || null),
          m.quoteId || null, encJson('message.history', m.history || []));
      }
      const insReaction = sql.prepare(
        'INSERT OR IGNORE INTO reactions VALUES (?, ?, ?)');
      const insAttach = sql.prepare(
        'INSERT OR IGNORE INTO attachments VALUES (?, ?, ?)');
      const insPoll = sql.prepare('INSERT INTO polls VALUES (?, ?, ?, ?, ?, ?)');
      const insVote = sql.prepare(
        'INSERT OR IGNORE INTO poll_votes VALUES (?, ?, ?)');
      for (const m of db.messages) {
        for (const [emoji, voters] of Object.entries(m.reactions || {})) {
          for (const id of voters) insReaction.run(m.id, emoji, id);
        }
        (m.attachments || []).forEach((a, i) => {
          if (fileIds.has(a.id)) insAttach.run(m.id, a.id, i);
        });
        if (m.poll) {
          insPoll.run(m.id, enc('poll.question', m.poll.question),
            encJson('poll.options', m.poll.options.map(o => o.text)),
            m.poll.anonymous ? 1 : 0, m.poll.multiple ? 1 : 0,
            m.poll.closed ? 1 : 0);
          m.poll.options.forEach((o, i) => {
            for (const id of o.votes) insVote.run(m.id, i, id);
          });
        }
      }
      const insSaved = sql.prepare('INSERT OR IGNORE INTO saved VALUES (?, ?)');
      const msgIds = new Set(db.messages.map(m => m.id));
      for (const u of db.users) {
        for (const id of u.savedMessageIds || []) {
          if (msgIds.has(id)) insSaved.run(u.id, id);
        }
      }
      const insReminder = sql.prepare(
        'INSERT INTO reminders VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
      for (const r of db.reminders) {
        insReminder.run(r.id, r.userId, r.messageId || null, r.room || '',
          enc('reminder.text', r.text), r.fireAt, r.done ? 1 : 0,
          r.repeatSec || 0);
      }
      const insScheduled = sql.prepare(
        'INSERT INTO scheduled VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
      for (const s of db.scheduled) {
        insScheduled.run(s.id, s.userId, s.room, enc('scheduled.text', s.text),
          s.parentId || null, s.sendAt,
          encJson('scheduled.attachments', s.attachments || []),
          s.repeatSec || 0);
      }
      const insHook = sql.prepare('INSERT INTO webhooks VALUES (?, ?, ?, ?, ?, ?)');
      const chanIds = new Set(db.channels.map(c => c.id));
      for (const w of db.webhooks) {
        if (!chanIds.has(w.channelId)) continue;
        insHook.run(w.id, w.channelId, w.name, w.tokenHash, w.createdBy,
          w.created || 0);
      }
      const insRead = sql.prepare('INSERT INTO reads VALUES (?, ?, ?)');
      for (const [userId, rooms] of Object.entries(db.reads)) {
        for (const [room, ts] of Object.entries(rooms || {}))
          insRead.run(userId, room, ts);
      }
      sql.exec('COMMIT');
    } catch (e) {
      try { sql.exec('ROLLBACK'); } catch (err) {}
      throw e;
    }
    return true;
  } catch (e) {
    console.error('Hacko: could not save the database.');
    return false;
  }
}
saveDb();
try { if (migrateMagicLinks()) saveDb(); } catch (e) {}
// Coalesced save for volatile changes (presence, last seen).
// Whole database rewrites on every disconnect do not scale.
let saveSoonTimer = null;
function saveDbSoon() {
  if (saveSoonTimer) return;
  saveSoonTimer = setTimeout(() => {
    saveSoonTimer = null;
    saveDb();
  }, 2000);
  if (saveSoonTimer.unref) saveSoonTimer.unref();
}
// Incremental message save for SQLite: insert just the new
// message rows in one transaction instead of rewriting every
// table. Falls back to a full save on any doubt. A coalesced
// full save follows so other in memory changes still land.
function saveMessagesFast(msgs, readerId, room, readTs) {
  if (USE_MYSQL || !sql) return false;
  try {
    sql.exec('BEGIN IMMEDIATE');
    try {
      const insMsg = sql.prepare(
        'INSERT INTO messages VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
      const insAttach = sql.prepare(
        'INSERT OR IGNORE INTO attachments VALUES (?, ?, ?)');
      const fileIds = new Set(db.files.map(f => f.id));
      for (const m of msgs) {
        if (!m) continue;
        insMsg.run(m.id, m.room, m.authorId, enc('message.text', m.text),
          m.ts, m.parentId || null, m.type || 'text', m.pinned ? 1 : 0,
          m.edited ? 1 : 0, m.deleted ? 1 : 0,
          enc('message.webhookName', m.webhookName || ''),
          encJson('message.forwarded', m.forwardedFrom || null),
          m.quoteId || null, encJson('message.history', m.history || []));
        (m.attachments || []).forEach((a, i) => {
          if (fileIds.has(a.id)) insAttach.run(m.id, a.id, i);
        });
      }
      if (readerId && room) {
        sql.prepare('INSERT INTO reads VALUES (?, ?, ?) ' +
          'ON CONFLICT(user_id, room) DO UPDATE SET ts = excluded.ts')
          .run(readerId, room, readTs || Date.now());
      }
      sql.exec('COMMIT');
    } catch (e) {
      try { sql.exec('ROLLBACK'); } catch (err) {}
      throw e;
    }
    saveDbSoon();
    return true;
  } catch (e) {
    return false;
  }
}
// Incremental user/session save for SQLite: upsert one user,
// their sessions, their channel memberships and the extras a
// signup or login touches. Whole DB rewrites on every signup
// capped Node at a few hundred joins. Fallback full save.
function saveUserFast(user) {
  if (USE_MYSQL || !sql || !user) return false;
  try {
    sql.exec('BEGIN IMMEDIATE');
    try {
      const u = user;
      sql.prepare('DELETE FROM sessions WHERE user_id = ?').run(u.id);
      sql.prepare('DELETE FROM channel_members WHERE user_id = ?')
        .run(u.id);
      sql.prepare('DELETE FROM users WHERE id = ?').run(u.id);
      sql.prepare(`INSERT INTO users VALUES
        (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(u.id, enc('user.username', u.username),
          blindIndex(u.username), enc('user.displayName', u.displayName),
          enc('user.email', u.email), enc('user.bio', u.bio),
          enc('user.status', u.status), enc('user.pronouns', u.pronouns),
          encJson('user.links', u.links), u.salt || '', u.passHash || '',
          u.bot ? 1 : 0, u.admin ? 1 : 0, u.role || 'member',
          u.banned ? 1 : 0, u.timeoutUntil || 0, u.presence || 'online',
          u.timezone || '', u.dnd ? 1 : 0, u.statusEmoji || '',
          u.avatarColor || '', u.lastSeen || 0, u.created || Date.now(),
          enc('user.totp', u.totpSecret || ''), u.totpEnabled ? 1 : 0);
      const insSession = sql.prepare(
        'INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?)');
      for (const [hash, s] of Object.entries(db.sessions)) {
        if (s.userId !== u.id) continue;
        insSession.run(hash, s.userId, s.csrfHash || '', s.created || 0,
          s.expires || 0, s.ip || '', s.userAgent || '');
      }
      const insMember = sql.prepare(
        'INSERT OR IGNORE INTO channel_members VALUES (?, ?)');
      for (const c of db.channels) {
        if ((c.members || []).includes(u.id)) insMember.run(c.id, u.id);
      }
      const insExtra = sql.prepare(
        'INSERT INTO extras_kv (k, v_enc) VALUES (?, ?)');
      const delExtra = sql.prepare('DELETE FROM extras_kv WHERE k = ?');
      const keys = ['orgs', 'owner_id', 'session_meta',
        'user_meta:' + u.id, 'loginhist:' + u.id];
      for (const k of Object.keys(db.extras || {})) {
        if (k.startsWith('invite:')) keys.push(k);
      }
      for (const k of keys) {
        delExtra.run(k);
        const v = (db.extras || {})[k];
        if (v !== undefined) insExtra.run(k, encJson('extras.value', v));
      }
      sql.prepare('DELETE FROM extras WHERE owner_id = ?').run(u.id);
      const insSlack = sql.prepare(
        'INSERT INTO extras VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
      for (const e of db.slackExtras || []) {
        if (e.ownerId !== u.id) continue;
        insSlack.run(e.id, e.kind, e.ownerId, e.room || '',
          e.targetId || null, encJson('extras.data', e.data || {}),
          e.created || Date.now(), e.updated || e.created || Date.now());
      }
      sql.exec('COMMIT');
    } catch (e) {
      try { sql.exec('ROLLBACK'); } catch (err) {}
      throw e;
    }
    saveDbSoon();
    return true;
  } catch (e) {
    return false;
  }
}
// Incremental channel save: one channel row, its members and
// the removed list. Join and leave used to rewrite everything.
function saveChannelFast(channel) {
  if (USE_MYSQL || !sql || !channel) return false;
  try {
    sql.exec('BEGIN IMMEDIATE');
    try {
      const c = channel;
      const userIds = new Set(db.users.map(u => u.id));
      sql.prepare('DELETE FROM channel_members WHERE channel_id = ?')
        .run(c.id);
      sql.prepare('DELETE FROM channels WHERE id = ?').run(c.id);
      sql.prepare(
        'INSERT INTO channels VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
        .run(c.id, c.name, enc('channel.topic', c.topic),
          enc('channel.description', c.description), c.createdBy,
          c.created, c.private ? 1 : 0, c.archived ? 1 : 0,
          c.membersSet ? 1 : 0, c.slowModeSec || 0,
          c.readOnly ? 1 : 0, c.category || '');
      const insMember = sql.prepare(
        'INSERT OR IGNORE INTO channel_members VALUES (?, ?)');
      for (const id of c.members || []) {
        if (userIds.has(id)) insMember.run(c.id, id);
      }
      const key = 'channel_removed:' + c.id;
      sql.prepare('DELETE FROM extras_kv WHERE k = ?').run(key);
      const v = (db.extras || {})[key];
      if (v !== undefined) {
        sql.prepare('INSERT INTO extras_kv (k, v_enc) VALUES (?, ?)')
          .run(key, encJson('extras.value', v));
      }
      sql.exec('COMMIT');
    } catch (e) {
      try { sql.exec('ROLLBACK'); } catch (err) {}
      throw e;
    }
    saveDbSoon();
    return true;
  } catch (e) {
    return false;
  }
}
function makeId(prefix) {
  return prefix + '_' + crypto.randomBytes(8).toString('hex');
}
function hashPassword(password, salt) {
  if (USE_MYSQL) {
    // Same PBKDF2-HMAC-SHA256 the C++ server uses, salt is hex bytes.
    const saltBytes = /^[0-9a-fA-F]+$/.test(salt) && salt.length % 2 === 0
      ? Buffer.from(salt, 'hex') : Buffer.from(String(salt), 'utf8');
    return crypto.pbkdf2Sync(password, saltBytes, 600000, 32, 'sha256')
      .toString('hex');
  }
  return crypto.scryptSync(password, salt, 64).toString('hex');
}
// Async hash for signup and login: the sync version blocks
// the whole event loop for every person signing in, which
// caps Node joins at a few per second under a flood of
// legit signups. Same output, thread pool does the work.
function hashPasswordAsync(password, salt) {
  return new Promise((resolve, reject) => {
    if (USE_MYSQL) {
      const saltBytes = /^[0-9a-fA-F]+$/.test(salt) &&
          salt.length % 2 === 0
        ? Buffer.from(salt, 'hex') : Buffer.from(String(salt), 'utf8');
      crypto.pbkdf2(password, saltBytes, 600000, 32, 'sha256',
        (err, key) => err ? reject(err) : resolve(key.toString('hex')));
    } else {
      crypto.scrypt(password, salt, 64,
        (err, key) => err ? reject(err) : resolve(key.toString('hex')));
    }
  });
}
function publicUser(user, viewer) {
  const self = viewer && (viewer.id === user.id || viewer.admin ||
    viewer.role === 'admin' || viewer.role === 'owner');
  const owner = !user.bot && isOwnerUser(user);
  return {
    id: user.id, username: user.username,
    displayName: user.displayName || user.username,
    status: user.status || '', bot: !!user.bot,
    online: user.bot ? true
      : (sseClients.has(user.id) && user.presence !== 'offline'),
    admin: owner || !!user.admin || user.role === 'admin',
    owner: !!owner, bio: user.bio || '', timezone: user.timezone || '',
    dnd: !!user.dnd, statusEmoji: user.statusEmoji || '',
    avatarColor: user.avatarColor || '', lastSeen: user.lastSeen || 0,
    email: self ? (user.email || '') : '',
    pronouns: user.pronouns || '', links: user.links || [],
    presence: user.presence || 'online',
    role: owner ? 'owner' : (user.role || (user.admin ? 'admin' : 'member')),
    banned: !!user.banned, timeoutUntil: user.timeoutUntil || 0,
    totpEnabled: self ? !!user.totpEnabled : false,
    // Only the account itself gets its saved theme.
    theme: viewer && viewer.id === user.id ? themeFor(user.id) : ''
  };
}
let userIndex = null, userIndexSize = -1;
function findUser(id) {
  if (!userIndex || userIndexSize !== db.users.length) {
    userIndex = new Map(db.users.map(u => [u.id, u]));
    userIndexSize = db.users.length;
  }
  return userIndex.get(id);
}
let channelIndex = null, channelIndexSize = -1;
function findChannel(id) {
  if (!channelIndex || channelIndexSize !== db.channels.length) {
    channelIndex = new Map(db.channels.map(c => [c.id, c]));
    channelIndexSize = db.channels.length;
  }
  return channelIndex.get(id);
}
let replyIndex = null, replyIndexSize = -1;
function replyCount(id) {
  if (!replyIndex || replyIndexSize !== db.messages.length) {
    replyIndex = new Map();
    for (const m of db.messages)
      if (m.parentId && !m.deleted)
        replyIndex.set(m.parentId, (replyIndex.get(m.parentId) || 0) + 1);
    replyIndexSize = db.messages.length;
  }
  return replyIndex.get(id) || 0;
}
// Orgs. Stored in the encrypted extras kv store, same shape the C++
// server reads: key `orgs` is an array of {id, name, code, ownerId,
// inviteOnly, members, created} and key `channel_orgs` maps a channel
// id to its org id. A channel with no mapping is in the default org.
// The default org is the workspace itself: open, and every non-bot
// user is a member.
const DEFAULT_ORG_ID = 'org_default';
function orgCode() { return crypto.randomBytes(8).toString('hex'); }
function ensureOrgs() {
  if (!db.extras) db.extras = {};
  let orgs = Array.isArray(db.extras.orgs) ? db.extras.orgs : [];
  orgs = orgs.filter(o => o && typeof o === 'object' && o.id);
  db.extras.orgs = orgs;
  const ws = getExtra('workspace', {}) || {};
  const wsName = String(ws.name || '').trim().slice(0, 60) || 'Hacko';
  let def = orgs.find(o => o.id === DEFAULT_ORG_ID);
  if (!def) {
    def = {
      id: DEFAULT_ORG_ID, name: wsName, code: orgCode(),
      ownerId: ownerId() || '', inviteOnly: false, members: [],
      created: Date.now()
    };
    orgs.unshift(def);
  }
  const humans = db.users.filter(u => !u.bot).map(u => u.id);
  for (const org of orgs) {
    org.name = String(org.name || '').trim().slice(0, 60) || 'Org';
    if (!/^[0-9a-f]{16}$/.test(String(org.code || '')))
      org.code = orgCode();
    org.ownerId = String(org.ownerId || '');
    org.inviteOnly = !!org.inviteOnly;
    org.created = Number(org.created) || Date.now();
    const seen = new Set();
    org.members = (Array.isArray(org.members) ? org.members : [])
      .filter(id => humans.includes(id) && !seen.has(id) && seen.add(id));
  }
  // Default org always matches the workspace name, stays open, and
  // holds every non-bot user.
  def.name = wsName;
  def.inviteOnly = false;
  def.ownerId = ownerId() || def.ownerId || '';
  def.members = humans.slice();
  if (!db.extras.channel_orgs ||
      typeof db.extras.channel_orgs !== 'object' ||
      Array.isArray(db.extras.channel_orgs))
    db.extras.channel_orgs = {};
  const map = db.extras.channel_orgs;
  for (const channelId of Object.keys(map)) {
    if (!findChannel(channelId) ||
        !orgs.some(o => o.id === map[channelId]))
      delete map[channelId];
  }
  return orgs;
}
function findOrg(id) {
  if (!id) return null;
  return ensureOrgs().find(o => o.id === id) || null;
}
function orgByCode(code) {
  const clean = String(code || '').trim().toLowerCase();
  if (!clean) return null;
  return ensureOrgs().find(o => o.code === clean) || null;
}
function channelOrgId(channel) {
  if (!channel) return DEFAULT_ORG_ID;
  ensureOrgs();
  const orgId = (db.extras.channel_orgs || {})[channel.id];
  if (orgId && orgId !== DEFAULT_ORG_ID &&
      db.extras.orgs.some(o => o.id === orgId))
    return orgId;
  return DEFAULT_ORG_ID;
}
function isOrgMember(org, userId) {
  return !!org && (org.members || []).includes(userId);
}
function orgMemberIds(org) {
  if (!org) return [];
  if (org.id === DEFAULT_ORG_ID)
    return db.users.filter(u => !u.bot).map(u => u.id);
  return (org.members || []).filter(id => {
    const member = findUser(id);
    return member && !member.bot;
  });
}
function cleanOrgName(raw) {
  const name = String(raw || '').trim().replace(/\s+/g, ' ');
  if (!name || name.length > 60 || !validText(name, 60)) return '';
  return name;
}
function orgJson(org, user) {
  const members = orgMemberIds(org);
  return {
    id: org.id, name: org.name, code: org.code, ownerId: org.ownerId,
    inviteOnly: !!org.inviteOnly, members, memberCount: members.length,
    joined: true, isOwner: !!user && org.ownerId === user.id,
    default: org.id === DEFAULT_ORG_ID, created: org.created
  };
}
function openOrgJson(org) {
  // Open orgs a person has not joined: no code, no member list.
  return {
    id: org.id, name: org.name, memberCount: orgMemberIds(org).length,
    inviteOnly: false, joined: false, default: false,
    created: org.created
  };
}
function myOrgs(user) {
  return ensureOrgs()
    .filter(org => orgMemberIds(org).includes(user.id))
    .map(org => orgJson(org, user));
}
function addToOrg(org, userId) {
  if (!org || org.id === DEFAULT_ORG_ID || !userId) return false;
  if (!Array.isArray(org.members)) org.members = [];
  if (org.members.includes(userId)) return false;
  org.members.push(userId);
  return true;
}
function removeFromOrgChannels(orgId, userId) {
  for (const channel of db.channels) {
    if (channelOrgId(channel) !== orgId) continue;
    if ((channel.members || []).includes(userId)) {
      materialize(channel);
      channel.members = channel.members.filter(id => id !== userId);
    }
    markChannelRemoved(channel.id, userId, true);
  }
}
function broadcastOrg(org, extraIds) {
  if (!org) return;
  const ids = [...new Set(orgMemberIds(org).concat(extraIds || []))];
  for (const id of ids) {
    const member = findUser(id);
    const payload = isOrgMember(org, id) || org.id === DEFAULT_ORG_ID
      ? { orgId: org.id, org: orgJson(org, member) }
      : { orgId: org.id, org: null };
    broadcast('org_updated', payload, [id]);
  }
}
function shareOrg(aId, bId) {
  const a = findUser(aId);
  const b = findUser(bId);
  if (!a || !b) return false;
  if (a.bot || b.bot) return true;
  return ensureOrgs().some(org => {
    const members = orgMemberIds(org);
    return members.includes(aId) && members.includes(bId);
  });
}
function isMember(channel, userId) {
  const orgId = channelOrgId(channel);
  if (orgId !== DEFAULT_ORG_ID) {
    const org = findOrg(orgId);
    if (!org || !org.members.includes(userId)) return false;
  }
  if (!channel.membersSet && !channel.private) return true;
  return (channel.members || []).includes(userId);
}
function effectiveMembers(channel) {
  const orgId = channelOrgId(channel);
  if (orgId !== DEFAULT_ORG_ID) {
    const org = findOrg(orgId);
    const orgMembers = orgMemberIds(org);
    // A public channel in an org belongs to the whole org. A private
    // one is its explicit list, cut down to org members.
    if (!channel.private) return orgMembers;
    return (channel.members || []).filter(id => orgMembers.includes(id));
  }
  if (!channel.membersSet && !channel.private)
    return db.users.filter(u => !u.bot).map(u => u.id);
  return channel.members.slice();
}
function materialize(channel) {
  if (channel.membersSet) return;
  channel.members = effectiveMembers(channel);
  channel.membersSet = true;
}
function explicitMember(channel, userId) {
  return (channel.members || []).includes(userId);
}
function isGuest(user) { return !!user && user.role === 'guest'; }
function canSeeChannel(user, channel) {
  if (!user || !channel) return false;
  const orgId = channelOrgId(channel);
  if (orgId !== DEFAULT_ORG_ID) {
    // Org channels need org membership first, public or not, and
    // even for a global admin who is not in the org.
    const org = findOrg(orgId);
    if (!org || !org.members.includes(user.id)) return false;
  }
  // Guests only see channels they were explicitly added to.
  if (isGuest(user)) return explicitMember(channel, user.id);
  return !channel.private || isMember(channel, user.id);
}
ensureOrgs();
saveDb();
function dmParts(room) {
  if (!room || !room.startsWith('dm.')) return null;
  const parts = room.slice(3).split('.');
  return parts.length === 2 ? parts : null;
}
function canAccessRoom(user, room) {
  if (!room || room.length > 80 || /[^a-zA-Z0-9_.-]/.test(room)) return false;
  const parts = dmParts(room);
  if (parts) {
    if (!parts.includes(user.id)) return false;
    const other = parts[0] === user.id ? parts[1] : parts[0];
    if (!findUser(other)) return false;
    return shareOrg(user.id, other);
  }
  const channel = findChannel(room);
  return !!channel && canSeeChannel(user, channel);
}
function isJoined(user, room) {
  if (dmParts(room)) return canAccessRoom(user, room);
  const channel = findChannel(room);
  if (!channel) return false;
  if (isGuest(user))
    return canSeeChannel(user, channel) && explicitMember(channel, user.id);
  return isMember(channel, user.id);
}
function canPost(user, room) {
  if (!isJoined(user, room)) return false;
  if (dmParts(room)) return true;
  const channel = findChannel(room);
  return !!channel && !channel.archived;
}
function decorateMessage(msg, viewer) {
  const author = findUser(msg.authorId);
  const replies = { length: replyCount(msg.id) };
  let poll = null;
  if (msg.type === 'poll' && msg.poll && !msg.deleted) {
    poll = {
      question: msg.poll.question,
      anonymous: !!msg.poll.anonymous, multiple: !!msg.poll.multiple,
      closed: !!msg.poll.closed,
      options: msg.poll.options.map(o => ({
        text: o.text,
        votes: msg.poll.anonymous ? [] : o.votes.slice(),
        count: o.votes.length,
        voted: viewer ? o.votes.includes(viewer.id) : false
      }))
    };
  }
  let quote = null;
  if (msg.quoteId && !msg.deleted) {
    const quoted = db.messages.find(m => m.id === msg.quoteId);
    if (quoted && !quoted.deleted) {
      const qa = findUser(quoted.authorId);
      quote = {
        id: quoted.id, room: quoted.room, authorId: quoted.authorId,
        author: quoted.webhookName ||
          (qa ? (qa.displayName || qa.username) : 'unknown'),
        text: quoted.text, ts: quoted.ts
      };
    }
  }
  const out = {
    id: msg.id, room: msg.room, authorId: msg.authorId,
    author: msg.webhookName || (author ? (author.displayName || author.username) : 'unknown'),
    text: msg.deleted ? '' : msg.text, ts: msg.ts,
    edited: !!msg.edited, deleted: !!msg.deleted,
    parentId: msg.parentId || null, reactions: msg.reactions || {},
    replyCount: replies.length, type: msg.type || 'text',
    attachments: msg.deleted ? [] : (msg.attachments || []),
    poll, pinned: !!msg.pinned,
    forwardedFrom: msg.deleted ? null : (msg.forwardedFrom || null),
    seenBy: msg.seenBy || [], webhookName: msg.webhookName || '',
    quoteId: msg.quoteId || null, quote,
    saved: viewer ? (viewer.savedMessageIds || []).includes(msg.id) : false
  };
  if (!msg.deleted) {
    const items = checklistItems(msg.text);
    if (items.length) {
      if (viewer) {
        const overrides = checklistStateFor(viewer.id, msg.id).items || {};
        for (const item of items) {
          if (String(item.index) in overrides) {
            item.checked = !!overrides[String(item.index)];
            item.done = item.checked;
          }
        }
      }
      out.checklist = items;
    }
  }
  if (viewer) {
    const collapsed = collapsedFor(viewer.id);
    if (msg.id in collapsed) out.collapsed = !!collapsed[msg.id];
  }
  return out;
}
let sseSeq = 0;
const sseRing = [];
function broadcast(event, data, onlyUsers) {
  const id = ++sseSeq;
  const payload = 'id: ' + id + '\nevent: ' + event +
    '\ndata: ' + JSON.stringify(data) + '\n\n';
  if (Array.isArray(onlyUsers)) {
    sseRing.push({ id, payload, onlyUsers: new Set(onlyUsers) });
    while (sseRing.length > 500) sseRing.shift();
  }
  let delivered = 0;
  // Targeted events go straight to those users' streams. Scanning
  // every connected client per message does not scale.
  const targets = onlyUsers
    ? onlyUsers.map(id => sseClients.get(id)).filter(Boolean)
    : [...sseClients.values()];
  for (const clients of targets) {
    for (const res of clients) {
      // Backpressure: a slow client queues up to a cap, then gets
      // dropped to reconnect and catch up, instead of holding
      // memory for everyone else.
      if (res.writableLength > 131072) {
        try { res.destroy(); } catch (e) {}
        continue;
      }
      try { res.write(payload); delivered++; } catch (e) {}
    }
  }
  return delivered;
}
// Rings waiting for the other person's screen to confirm the popup.
// Held briefly and redelivered when their event stream reconnects,
// so a tunnel hiccup or a just-opened tab cannot swallow a call.
const pendingRings = [];
function pendingRingStore(fromId, toId, callId, payload) {
  const now = Date.now();
  for (let i = pendingRings.length - 1; i >= 0; i--) {
    const r = pendingRings[i];
    if (r.expires < now ||
        (r.fromId === fromId && r.toId === toId && r.callId === callId))
      pendingRings.splice(i, 1);
  }
  pendingRings.push({ fromId, toId, callId, payload,
    expires: now + 60000, acked: false });
}
function pendingRingAck(fromId, toId, callId) {
  for (const r of pendingRings)
    if (r.toId === fromId && r.fromId === toId &&
        (!callId || r.callId === callId)) r.acked = true;
}
// Call signal inbox. SSE is the fast path, but a tunnel or proxy can
// buffer the stream and a ring then never pops up. Every call signal
// is also kept here briefly per recipient; the page polls it once a
// second and dedupes by signalId, so ring and join land either way.
let signalSeq = 0;
const signalInbox = new Map();
function signalInboxStore(payload, recipients) {
  payload.signalId = ++signalSeq;
  payload.ts = Date.now();
  for (const id of recipients) {
    let list = signalInbox.get(id);
    if (!list) { list = []; signalInbox.set(id, list); }
    list.push(payload);
    const cutoff = Date.now() - 90000;
    while (list.length && (list[0].ts < cutoff || list.length > 300))
      list.shift();
  }
  return payload;
}

// Call media relay through Hacko itself. Direct WebRTC and TURN are
// tried first. When ICE cannot connect across networks (GitHub
// Actions plus a Cloudflare quick tunnel has no inbound UDP and the
// TURN address is local to the runner), the page falls back to this
// WebSocket on the same HTTPS origin, so audio and video travel
// browser -> tunnel -> Hacko -> tunnel -> browser. Authenticated,
// room checked, Swarm Shield blocked addresses refused, guests
// denied, per call and per user caps, byte rate cap. No open relay.
const relayClients = new Set();
function relayFrame(opcode, payload) {
  const len = payload.length;
  let head;
  if (len < 126) { head = Buffer.alloc(2); head[1] = len; }
  else if (len < 65536) {
    head = Buffer.alloc(4); head[1] = 126; head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10); head[1] = 127;
    head.writeBigUInt64BE(BigInt(len), 2);
  }
  head[0] = 0x80 | opcode;
  return Buffer.concat([head, payload]);
}
function relaySend(client, opcode, payload) {
  if (client.dead) return false;
  if (client.socket.writableLength > 4194304) {
    relayClose(client); return false;
  }
  // Slow receiver: drop media, newest first wins. Queueing old
  // screen frames in front of audio is what made calls burst and
  // gap. Presence/control text is tiny and always goes.
  if (opcode === 2 && payload[0] === 1 &&
      client.socket.writableLength > 524288) { client.dropped++; return false; }
  if (opcode === 2 && (payload[0] === 2 || payload[0] === 3) &&
      client.socket.writableLength > 262144) { client.dropped++; return false; }
  try { client.socket.write(relayFrame(opcode, payload)); return true; }
  catch (e) { relayClose(client); return false; }
}
function relayText(client, obj) {
  relaySend(client, 1, Buffer.from(JSON.stringify(obj)));
}
function relayPeers(client) {
  return [...relayClients].filter(c => !c.dead && c !== client &&
    c.room === client.room && c.callId === client.callId);
}
function relayClose(client) {
  if (client.dead) return;
  client.dead = true;
  console.log('Call relay closed: ' + (client.frames || 0) +
    ' frames, ' + (client.dropped || 0) + ' dropped.');
  relayClients.delete(client);
  try { client.socket.destroy(); } catch (e) {}
  for (const peer of relayPeers(client))
    relayText(peer, { type: 'peer-leave', userId: client.userId });
}
function handleCallRelayUpgrade(req, socket, head) {
  const deny = (status, text) => {
    try {
      socket.write('HTTP/1.1 ' + status + ' ' + text +
        '\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
      socket.destroy();
    } catch (e) {}
  };
  let url;
  try { url = new URL(req.url, 'http://localhost'); }
  catch (e) { return deny(400, 'Bad Request'); }
  if (url.pathname !== '/api/call/relay') return deny(404, 'Not Found');
  const ip = clientIp(req);
  if (shieldBlockedIp(ip) && !loadtestOk(req)) {
    swarmBlockedHits++;
    return deny(429, 'Too Many Requests');
  }
  if (!checkOrigin(req)) return deny(403, 'Forbidden');
  const auth = currentSession(req);
  if (!auth) return deny(401, 'Unauthorized');
  const user = auth.user;
  if (isGuest(user) || user.banned) return deny(403, 'Forbidden');
  const room = String(url.searchParams.get('room') || '');
  const callId = String(url.searchParams.get('callId') || '');
  if (!room || room.length > 80 || !callId || callId.length > 80 ||
      /[^a-zA-Z0-9_.-]/.test(room) || /[^a-zA-Z0-9_.-]/.test(callId))
    return deny(400, 'Bad Request');
  if (!isJoined(user, room)) return deny(403, 'Forbidden');
  const parts = dmParts(room);
  if (parts) {
    const other = parts[0] === user.id ? parts[1] : parts[0];
    if (blockedIds(user.id).includes(other) ||
        blockedIds(other).includes(user.id))
      return deny(403, 'Forbidden');
  }
  if (!rateAllow('call-relay:' + user.id, 30, 60, req))
    return deny(429, 'Too Many Requests');
  const key = String(req.headers['sec-websocket-key'] || '');
  if (!key || String(req.headers.upgrade || '').toLowerCase() !== 'websocket')
    return deny(400, 'Bad Request');
  const inCall = [...relayClients].filter(c =>
    c.room === room && c.callId === callId);
  if (relayClients.size >= 2000 || inCall.length >= 12 ||
      [...relayClients].filter(c => c.userId === user.id).length >= 4)
    return deny(429, 'Too Many Requests');
  const accept = crypto.createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + accept + '\r\n\r\n');
  socket.setNoDelay(true);
  const client = { socket, userId: user.id, room, callId, ip,
    dead: false, buf: head && head.length ? Buffer.from(head) : Buffer.alloc(0),
    fragOp: 0, frags: [], fragLen: 0,
    tokens: 1600000, tokenAt: Date.now(), strikes: 0,
    frames: 0, dropped: 0 };
  relayClients.add(client);
  relayText(client, { type: 'hello',
    peers: relayPeers(client).map(c => c.userId) });
  for (const peer of relayPeers(client))
    relayText(peer, { type: 'peer-join', userId: user.id });
  const onData = chunk => {
    client.buf = Buffer.concat([client.buf, chunk]);
    while (true) {
      if (client.buf.length < 2) return;
      const b0 = client.buf[0], b1 = client.buf[1];
      const fin = !!(b0 & 0x80), opcode = b0 & 0x0f;
      const masked = !!(b1 & 0x80);
      let len = b1 & 0x7f, off = 2;
      if (len === 126) {
        if (client.buf.length < off + 2) return;
        len = client.buf.readUInt16BE(off); off += 2;
      } else if (len === 127) {
        if (client.buf.length < off + 8) return;
        const big = client.buf.readBigUInt64BE(off); off += 8;
        if (big > 2097152n) { relayClose(client); return; }
        len = Number(big);
      }
      if (!masked) { relayClose(client); return; }
      if (client.buf.length < off + 4 + len) return;
      const mask = client.buf.slice(off, off + 4); off += 4;
      const payload = Buffer.from(client.buf.slice(off, off + len));
      client.buf = client.buf.slice(off + len);
      for (let i = 0; i < payload.length; i++)
        payload[i] ^= mask[i & 3];
      if (opcode === 8) { relayClose(client); return; }
      if (opcode === 9) { relaySend(client, 10, payload); continue; }
      if (opcode === 10) continue;
      if (opcode !== 0 && opcode !== 1 && opcode !== 2) {
        relayClose(client); return;
      }
      if (opcode !== 0) { client.fragOp = opcode; client.frags = []; client.fragLen = 0; }
      client.frags.push(payload); client.fragLen += payload.length;
      if (client.fragLen > 2097152) { relayClose(client); return; }
      if (!fin) continue;
      const full = Buffer.concat(client.frags);
      const op = client.fragOp;
      client.frags = []; client.fragLen = 0;
      if (op === 1) {
        // Text is control only. Answer ping, ignore the rest.
        try {
          const msg = JSON.parse(full.toString('utf8'));
          if (msg && msg.type === 'ping')
            relayText(client, { type: 'pong' });
        } catch (e) {}
        continue;
      }
      // Binary media: first byte is kind (0 presence, 1 audio,
      // 2 video, 3 screen, 4 control). Presence marks connected
      // even when a peer is muted or has no mic.
      if (!full.length || full[0] > 4) continue;
      if (full[0] === 4 && full.length > 16) continue;
      // One oversize frame drops that frame only. Closing the
      // socket here is what killed screen share outright: a big
      // detailed screen JPEG crossed the limit and the whole
      // relay, audio included, went down with it.
      if (full.length > 262144) { client.dropped++; continue; }
      const now = Date.now();
      client.tokens = Math.min(1600000,
        client.tokens + (now - client.tokenAt) * 1200);
      client.tokenAt = now;
      // Every kind is charged. Audio is about 32 KB/s, far
      // under the 1.2 MB/s refill, so real calls never notice.
      // Charging only video left audio kind frames floodable
      // at line rate. Over budget drops the frame only.
      if (full.length > client.tokens) { client.dropped++; continue; }
      client.tokens -= full.length;
      client.frames++;
      if (shieldBlockedIp(ip) && !loadtestOk(req)) { relayClose(client); return; }
      const idBuf = Buffer.from(user.id);
      const out = Buffer.concat([
        Buffer.from([full[0], idBuf.length]), idBuf, full.slice(1)]);
      for (const peer of relayPeers(client)) {
        if (blockedIds(user.id).includes(peer.userId) ||
            blockedIds(peer.userId).includes(user.id)) continue;
        relaySend(peer, 2, out);
      }
    }
  };
  socket.on('data', onData);
  socket.on('close', () => relayClose(client));
  socket.on('error', () => relayClose(client));
  if (client.buf.length) { const b = client.buf; client.buf = Buffer.alloc(0); onData(b); }
}

function pendingRingClear(a, b, callId) {
  for (let i = pendingRings.length - 1; i >= 0; i--) {
    const r = pendingRings[i];
    const pair = (r.fromId === a && r.toId === b) ||
      (r.fromId === b && r.toId === a);
    if (pair && (!callId || r.callId === callId))
      pendingRings.splice(i, 1);
  }
}
function channelRemovedIds(channelId) {
  const value = getExtra('channel_removed:' + channelId, []);
  return Array.isArray(value) ? value : [];
}
function markChannelRemoved(channelId, userId, removed) {
  let list = channelRemovedIds(channelId).filter(id => id !== userId);
  if (removed) list.push(userId);
  setExtra('channel_removed:' + channelId, list.length ? list : null);
  audienceCache.delete(channelId);
}
// Room audience cache, 1 second. At Hack Club scale computing
// the audience from every user on every message is the fanout
// cost. Membership changes clear the room at once where they
// happen; anything else is at most a second stale.
const audienceCache = new Map();
const typingSentAt = new Map();
function roomAudienceCached(room) {
  const hit = audienceCache.get(room);
  if (hit && Date.now() - hit.at < 1000 &&
      hit.users === db.users.length) return hit.ids;
  const ids = roomAudience(room);
  if (audienceCache.size > 5000) audienceCache.clear();
  audienceCache.set(room,
    { at: Date.now(), users: db.users.length, ids });
  return ids;
}
function roomAudience(room) {
  const parts = dmParts(room);
  if (parts)
    return parts.filter(id => {
      const member = findUser(id);
      return member && !member.bot && !member.banned;
    });
  const channel = findChannel(room);
  if (!channel) return [];
  if (channel.private) {
    return effectiveMembers(channel).filter(id => {
      const member = findUser(id);
      return member && !member.bot && !member.banned;
    });
  }
  // Public channel: explicit effective audience. Regular members who
  // can see the channel get live messages (unread badges), but guests
  // who were not added, members who left/were removed, and banned
  // users do not.
  const removed = new Set(channelRemovedIds(channel.id));
  const out = [];
  for (const member of db.users) {
    if (member.bot || member.banned || removed.has(member.id)) continue;
    if (canSeeChannel(member, channel)) out.push(member.id);
  }
  return out;
}
function broadcastToRoom(event, data, room) {
  broadcast(event, data, roomAudienceCached(room));
}
function broadcastChannel(channel, viewer) {
  broadcastToRoom('channel_updated',
    { channel: channelJson(channel, viewer) }, channel.id);
}
let presenceTimer = null;
function broadcastPresence() {
  // Coalesce join/leave storms: one presence update a second at
  // most, not one full fan-out per connection change.
  if (presenceTimer) return;
  presenceTimer = setTimeout(() => {
    presenceTimer = null;
    broadcast('presence', { online: [...sseClients.keys()].slice(0, 1000),
      onlineCount: sseClients.size });
  }, 1000);
  if (presenceTimer.unref) presenceTimer.unref();
}
function parseCookies(req) {
  const out = {};
  const header = req.headers.cookie || '';
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      try {
        out[part.slice(0, idx).trim()] =
          decodeURIComponent(part.slice(idx + 1).trim());
      } catch (e) {}
    }
  }
  return out;
}
function currentSession(req) {
  const token = parseCookies(req).hacko_session;
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;
  const hash = sha256Hex(token);
  const session = db.sessions[hash];
  if (!session) return null;
  if (session.expires && session.expires <= Date.now()) {
    delete db.sessions[hash];
    saveDb();
    return null;
  }
  const user = findUser(session.userId);
  if (!user || user.bot) return null;
  if (user.banned) {
    delete db.sessions[hash];
    pruneSessionMeta();
    saveDb();
    return null;
  }
  const meta = sessionMetaMap()[hash];
  if (meta && session.remember === undefined) Object.assign(session, meta);
  return { user, hash, session };
}
function currentUser(req) {
  const auth = currentSession(req);
  return auth ? auth.user : null;
}
// Public origin behind a proxy or tunnel (Cloudflare quick tunnel,
// Caddy). HACKO_PUBLIC_URL is the canonical issuer when set.
// Otherwise the origin the browser actually used is worked out from
// X-Forwarded-Proto and X-Forwarded-Host, falling back to Host.
// Forwarded headers are trusted by default so a tunnel works with no
// setup. Set HACKO_TRUST_PROXY=0 when Hacko is reached directly, so
// clients cannot spoof them.
function trustProxy(req) {
  const value = String(process.env.HACKO_TRUST_PROXY || '')
    .trim().toLowerCase();
  if (['0', 'false', 'no', 'off'].includes(value)) return false;
  if (['1', 'true', 'yes', 'on'].includes(value)) return true;
  // Default: trust forwarded headers only from a loopback or
  // private socket peer, which is the tunnel and local proxy
  // shape. A public client reaching Hacko directly cannot
  // spoof its address to evade limits or frame someone else.
  const peer = req && req.socket && req.socket.remoteAddress;
  return !!peer && isPrivateIp(peer);
}
function firstHeader(req, name) {
  return String(req.headers[name] || '').split(',')[0].trim();
}
function validHostHeader(host, proto) {
  if (!host || host.length > 255) return '';
  const plain = /^[A-Za-z0-9._-]+(:[0-9]{1,5})?$/.test(host);
  const ipv6 = /^\[[0-9A-Fa-f:]+\](:[0-9]{1,5})?$/.test(host);
  if (!plain && !ipv6) return '';
  try { return new URL(proto + '://' + host).host; }
  catch (e) { return ''; }
}
function publicOrigin() {
  const raw = String(process.env.HACKO_PUBLIC_URL ||
    process.env.HACKO_ISSUER_URL || '').trim();
  if (!raw) return '';
  try {
    const url = new URL(raw);
    if ((url.protocol !== 'http:' && url.protocol !== 'https:') ||
        url.username || url.password || url.search || url.hash ||
        (url.pathname !== '/' && url.pathname !== '')) return '';
    return url.origin;
  } catch (e) { return ''; }
}
function requestOrigin(req) {
  if (!req || !req.headers) return 'http://localhost:3000';
  let proto = 'http';
  const forwarded = trustProxy(req)
    ? firstHeader(req, 'x-forwarded-proto').toLowerCase() : '';
  if (forwarded === 'https' || forwarded === 'http') proto = forwarded;
  else if (process.env.COOKIE_SECURE === '1') proto = 'https';
  let host = trustProxy(req)
    ? validHostHeader(firstHeader(req, 'x-forwarded-host'), proto) : '';
  if (!host)
    host = validHostHeader(String(req.headers.host || '').trim(), proto);
  return proto + '://' + (host || 'localhost:3000');
}
function secureCookieSuffix(req) {
  return process.env.COOKIE_SECURE === '1' ||
    requestOrigin(req).startsWith('https://') ? '; Secure' : '';
}
function clientIp(req) {
  const fallback = String(
    (req && req.socket && req.socket.remoteAddress) || '')
    .replace(/^::ffff:/, '');
  if (!trustProxy(req)) return fallback;
  for (const name of ['cf-connecting-ip', 'x-forwarded-for']) {
    const value = firstHeader(req, name).replace(/^::ffff:/, '');
    if (require('net').isIP(value)) return value.toLowerCase();
  }
  return fallback;
}
function checkOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  const host = req.headers.host || '';
  return origin === requestOrigin(req) || origin === publicOrigin() ||
    origin === 'http://' + host || origin === 'https://' + host;
}
function checkCsrf(req, auth) {
  const cookie = parseCookies(req).hacko_csrf || '';
  const header = req.headers['x-csrf-token'] || '';
  if (!/^[a-f0-9]{64}$/.test(cookie) || !/^[a-f0-9]{64}$/.test(header))
    return false;
  if (!crypto.timingSafeEqual(Buffer.from(cookie), Buffer.from(header)))
    return false;
  if (auth && auth.session.csrfHash) {
    const hash = sha256Hex(header);
    if (hash.length !== auth.session.csrfHash.length ||
        !crypto.timingSafeEqual(
          Buffer.from(hash), Buffer.from(auth.session.csrfHash)))
      return false;
  }
  return true;
}
const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
    "connect-src 'self'; media-src 'self' blob:; font-src 'self'; object-src 'none'; base-uri 'none'; " +
    "form-action 'self'; frame-ancestors 'none'; worker-src 'self'; " +
    "manifest-src 'self'" ,
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'X-Permitted-Cross-Domain-Policies': 'none',
  'Permissions-Policy': 'camera=(self), microphone=(self), display-capture=(self), autoplay=(self), geolocation=(), payment=()'
};
function sendJson(res, status, obj, extraHeaders) {
  res.writeHead(status, Object.assign(
    { 'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      Pragma: 'no-cache', Expires: '0' },
    SECURITY_HEADERS, extraHeaders || {}));
  res.end(JSON.stringify(obj));
}
function sendError(res, status, message) {
  return sendJson(res, status, { error: message });
}
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > (limit || MAX_BODY)) {
        const err = new Error('too large');
        err.status = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const data = Buffer.concat(chunks).toString('utf8');
      if (!data) return resolve({});
      try { resolve(JSON.parse(data)); } catch (e) { reject(e); }
    });
    req.on('error', reject);
  });
}
function startSession(req, user, opts) {
  const options = opts || {};
  const remember = !!(options.remember !== undefined ? options.remember
    : options.rememberMe);
  const policy = authPolicy();
  let seconds = remember ? 60 * 60 * 24 * 90 : SESSION_SECONDS;
  const capDays = Number(policy.maxSessionDays || policy.sessionMaxDays || 0);
  if (capDays > 0 && !isOwnerUser(user))
    seconds = Math.min(seconds, Math.floor(capDays * 86400));
  seconds = Math.max(3600, seconds);
  const deviceId = cleanDeviceId(options.deviceId || options.device_id);
  const deviceName = String(options.deviceName || options.device_name ||
    options.device || '').trim().slice(0, 80);
  let trustedDevice = false;
  if (deviceId) {
    trustedDevice = trustedDevicesFor(user.id)
      .some(d => d.deviceId === deviceId && d.trusted !== false);
    if (remember || options.trustDevice || options.trustedDevice) {
      upsertTrustedDevice(user, deviceId, deviceName, req);
      trustedDevice = true;
    } else if (trustedDevice) {
      upsertTrustedDevice(user, deviceId, deviceName, req);
    }
  }
  const token = crypto.randomBytes(32).toString('hex');
  const csrf = crypto.randomBytes(32).toString('hex');
  const hash = sha256Hex(token);
  const expires = Date.now() + seconds * 1000;
  db.sessions[hash] = {
    userId: user.id, csrfHash: sha256Hex(csrf), created: Date.now(),
    expires,
    ip: clientIp(req),
    userAgent: String((req && req.headers['user-agent']) || '').slice(0, 200),
    remember, deviceId, deviceName, trustedDevice
  };
  const meta = sessionMetaMap();
  meta[hash] = { remember, deviceId, deviceName, trustedDevice,
    expires, created: db.sessions[hash].created };
  pruneSessionMeta();
  const cap = Number(policy.sessionCap || policy.maxSessionsPerUser ||
    policy.maxSessions || 0);
  if (cap > 0 && !isOwnerUser(user)) {
    const mine = Object.entries(db.sessions)
      .filter(([, v]) => v.userId === user.id)
      .sort((a, b) => (b[1].created || 0) - (a[1].created || 0));
    for (const [oldHash] of mine.slice(Math.floor(cap)))
      delete db.sessions[oldHash];
    pruneSessionMeta();
  }
  user.lastSeen = Date.now();
  const saved = saveUserFast(user) || saveDb();
  const secure = secureCookieSuffix(req);
  const cookies = [
    'hacko_session=' + token + '; HttpOnly; Path=/; SameSite=Lax; Max-Age=' +
      seconds + secure,
    'hacko_csrf=' + csrf + '; Path=/; SameSite=Lax; Max-Age=' + seconds +
      secure,
    'hacko_acct_' + user.id + '=' + token +
      '; HttpOnly; Path=/; SameSite=Lax; Max-Age=' + seconds + secure,
    'hacko_csrf_' + user.id + '=' + csrf +
      '; Path=/; SameSite=Lax; Max-Age=' + seconds + secure
  ];
  cookies.sessionExpires = expires;
  cookies.expires = expires;
  cookies.remember = remember;
  cookies.trustedDevice = trustedDevice;
  cookies.deviceId = deviceId;
  cookies.deviceName = deviceName;
  cookies.userId = user.id;
  cookies.saved = saved !== false;
  return cookies;
}
function rollbackSignup(user) {
  db.users = db.users.filter(u => u.id !== user.id);
  for (const [hash, sess] of Object.entries(db.sessions || {}))
    if (sess && sess.userId === user.id) delete db.sessions[hash];
  if (db.extras && db.extras.owner_id === user.id)
    delete db.extras.owner_id;
  if (db.extras) delete db.extras['user_meta:' + user.id];
  db.slackExtras = (db.slackExtras || []).filter(e =>
    !(e && e.ownerId === user.id && e.kind === 'password_state'));
  saveDb();
}
function authState(user, cookies) {
  const out = stateFor(user);
  if (cookies) {
    out.sessionExpires = cookies.sessionExpires || cookies.expires || 0;
    out.session = { expires: out.sessionExpires,
      remember: !!cookies.remember, trustedDevice: !!cookies.trustedDevice,
      deviceId: cookies.deviceId || '', deviceName: cookies.deviceName || '' };
    out.remember = !!cookies.remember;
    out.trustedDevice = !!cookies.trustedDevice;
    out.deviceId = cookies.deviceId || '';
    out.deviceName = cookies.deviceName || '';
  }
  return out;
}
function unreadCount(user, room) {
  const lastRead = (db.reads[user.id] || {})[room] || 0;
  return db.messages.filter(m =>
    m.room === room && !m.parentId && !m.deleted &&
    m.authorId !== user.id && m.ts > lastRead).length;
}
function unreadMentions(user, room) {
  const lastRead = (db.reads[user.id] || {})[room] || 0;
  const needle = '@' + user.username;
  return db.messages.filter(m =>
    m.room === room && !m.parentId && !m.deleted &&
    m.authorId !== user.id && m.ts > lastRead &&
    m.text.toLowerCase().includes(needle)).length;
}
function dmRoomId(a, b) { return 'dm.' + [a, b].sort().join('.'); }
function channelJson(channel, user) {
  const members = effectiveMembers(channel);
  const pref = channelPref(user.id, channel.id);
  return {
    id: channel.id, name: channel.name, topic: channel.topic,
    orgId: channelOrgId(channel),
    description: channel.description || '',
    slowModeSec: channel.slowModeSec || 0,
    readOnly: !!channel.readOnly, category: channel.category || '',
    starred: !!pref.starred, muted: !!pref.muted,
    notifyLevel: pref.notifyLevel || 'all',
    createdBy: channel.createdBy, created: channel.created,
    private: !!channel.private, archived: !!channel.archived,
    members, memberCount: members.length,
    joined: isJoined(user, channel.id),
    unread: unreadCount(user, channel.id),
    mentions: unreadMentions(user, channel.id),
    pinnedCount: db.messages.filter(
      m => m.room === channel.id && m.pinned && !m.deleted).length
  };
}
function reminderJson(r) {
  return {
    id: r.id, messageId: r.messageId, room: r.room, text: r.text,
    fireAt: r.fireAt, done: !!r.done,
    repeatSec: r.repeatSec || 0, repeat: repeatName(r.repeatSec || 0)
  };
}
function scheduledJson(s) {
  return {
    id: s.id, room: s.room, text: s.text, parentId: s.parentId || null,
    sendAt: s.sendAt, attachments: s.attachments || [],
    repeatSec: s.repeatSec || 0, repeat: repeatName(s.repeatSec || 0)
  };
}
function dmUnreadCounts(user) {
  const counts = {};
  const reads = db.reads[user.id] || {};
  for (const m of db.messages) {
    if (m.parentId || m.deleted || m.authorId === user.id) continue;
    const parts = dmParts(m.room);
    if (!parts || !parts.includes(user.id)) continue;
    if (m.ts > (reads[m.room] || 0))
      counts[m.authorId] = (counts[m.authorId] || 0) + 1;
  }
  return counts;
}
function stateFor(user) {
  ensureOrgs();
  return {
    me: publicUser(user, user),
    orgs: myOrgs(user),
    workspace: workspaceSettings(),
    blocks: blockedIds(user.id),
    mutedUsers: mutedUserIds(user.id),
    drafts: listExtras('draft:').map(e => e.value)
      .filter(d => d && d.ownerId === user.id),
    users: db.users.map(u => publicUser(u, user)),
    channels: db.channels.filter(c => canSeeChannel(user, c))
      .map(c => channelJson(c, user)),
    dmUnread: dmUnreadCounts(user),
    saved: (user.savedMessageIds || []).slice(),
    collapsed: collapsedFor(user.id),
    reminders: db.reminders.filter(r => r.userId === user.id && !r.done)
      .map(reminderJson),
    scheduled: db.scheduled.filter(s => s.userId === user.id).map(scheduledJson)
  };
}
const STATIC_FILES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/js/api.js': ['js/api.js', 'text/javascript; charset=utf-8'],
  '/js/state.js': ['js/state.js', 'text/javascript; charset=utf-8'],
  '/js/render.js': ['js/render.js', 'text/javascript; charset=utf-8'],
  '/js/messages.js': ['js/messages.js', 'text/javascript; charset=utf-8'],
  '/js/composer.js': ['js/composer.js', 'text/javascript; charset=utf-8'],
  '/js/modals.js': ['js/modals.js', 'text/javascript; charset=utf-8'],
  '/js/search.js': ['js/search.js', 'text/javascript; charset=utf-8'],
  '/js/app.js': ['js/app.js', 'text/javascript; charset=utf-8'],
  '/js/auth.js': ['js/auth.js', 'text/javascript; charset=utf-8'],
  '/js/panels.js': ['js/panels.js', 'text/javascript; charset=utf-8'],
  '/js/settings.js': ['js/settings.js', 'text/javascript; charset=utf-8'],
  '/js/call.js': ['js/call.js', 'text/javascript; charset=utf-8'],
  '/js/slack.js': ['js/slack.js', 'text/javascript; charset=utf-8'],
  '/css/base.css': ['css/base.css', 'text/css; charset=utf-8'],
  '/css/layout.css': ['css/layout.css', 'text/css; charset=utf-8'],
  '/css/messages.css': ['css/messages.css', 'text/css; charset=utf-8'],
  '/css/modals.css': ['css/modals.css', 'text/css; charset=utf-8'],
  '/css/panels.css': ['css/panels.css', 'text/css; charset=utf-8'],
  '/css/slack.css': ['css/slack.css', 'text/css; charset=utf-8'],
  '/css/themes.css': ['css/themes.css', 'text/css; charset=utf-8'],
  '/manifest.webmanifest': ['manifest.webmanifest',
    'application/manifest+json; charset=utf-8'],
  '/manifest.json': ['manifest.json',
    'application/manifest+json; charset=utf-8'],
  '/sw.js': ['sw.js', 'text/javascript; charset=utf-8'],
  '/service-worker.js': ['service-worker.js',
    'text/javascript; charset=utf-8'],
  '/icon.svg': ['icon.svg', 'image/svg+xml'],
  '/icons/icon.svg': ['icons/icon.svg', 'image/svg+xml'],
  '/favicon.svg': ['favicon.svg', 'image/svg+xml'],
  '/js/memory.js': ['js/memory.js', 'text/javascript; charset=utf-8'],
  '/css/memory.css': ['css/memory.css', 'text/css; charset=utf-8'],
  '/reset-password': ['reset.html', 'text/html; charset=utf-8'],
  '/reset-password.html': ['reset.html', 'text/html; charset=utf-8'],
  '/js/reset.js': ['js/reset.js', 'text/javascript; charset=utf-8'],
  '/css/reset.css': ['css/reset.css', 'text/css; charset=utf-8'],
  '/sql': ['sql.html', 'text/html; charset=utf-8'],
  '/sql.html': ['sql.html', 'text/html; charset=utf-8'],
  '/js/sql.js': ['js/sql.js', 'text/javascript; charset=utf-8'],
  '/css/sql.css': ['css/sql.css', 'text/css; charset=utf-8']
};
// Static files: gzip text, cache versioned js/css for a year,
// never cache the page or the service worker. File bytes and their
// gzip form are kept in memory until the file changes on disk.
const staticCache = new Map();
function serveStatic(req, res, urlPath, urlSearch) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    return sendError(res, 405, 'Method not allowed.');
  }
  let entry = STATIC_FILES[urlPath];
  // Invite links are /invite/<code> and org join links are
  // /join/<code>: serve the app so it can read the code from the URL.
  if (!entry && /^\/(invite|join)\/[A-Za-z0-9_-]{8,200}\/?$/.test(urlPath))
    entry = STATIC_FILES['/'];
  if (!entry) {
    if (urlPath.includes('..') || urlPath.includes('\\')) {
      audit('traversal_blocked', 'ip=' + req.socket.remoteAddress);
      return sendError(res, 403, 'Forbidden.');
    }
    return sendError(res, 404, 'Not found.');
  }
  const filePath = path.join(PUBLIC_DIR, entry[0]);
  fs.stat(filePath, (statErr, stat) => {
    const cached = staticCache.get(urlPath);
    if (!statErr && cached && cached.mtimeMs === stat.mtimeMs &&
        cached.size === stat.size) {
      return sendStatic(req, res, entry, urlSearch, cached.data, cached.gz);
    }
    fs.readFile(filePath, (err, data) => {
      if (err) {
        const fallback = staticFallback(urlPath);
        if (!fallback) return sendError(res, 404, 'Not found.');
        data = Buffer.from(fallback.body, 'utf8');
        entry = [entry[0], fallback.type];
        return sendStatic(req, res, entry, urlSearch, data, null);
      }
      let gz = null;
      if (data.length > 512 && /^(text\/|application\/(manifest\+)?json|image\/svg)/.test(entry[1])) {
        try { gz = zlib.gzipSync(data, { level: 6 }); } catch (e) { gz = null; }
      }
      if (!statErr) {
        staticCache.set(urlPath,
          { mtimeMs: stat.mtimeMs, size: stat.size, data, gz });
      }
      sendStatic(req, res, entry, urlSearch, data, gz);
    });
  });
}
function sendStatic(req, res, entry, urlSearch, data, gz) {
  const versioned = /[?&]v=/.test(urlSearch || '') &&
    /\.(js|css)$/.test(entry[0]);
  const headers = Object.assign({
    'Content-Type': entry[1],
    'Cache-Control': versioned
      ? 'public, max-age=31536000, immutable' : 'no-cache',
    Vary: 'Accept-Encoding'
  }, SECURITY_HEADERS);
  if (entry[0] === 'index.html' &&
      !/^[a-f0-9]{64}$/.test(parseCookies(req).hacko_csrf || '')) {
    headers['Set-Cookie'] = 'hacko_csrf=' +
      crypto.randomBytes(32).toString('hex') +
      '; Path=/; SameSite=Lax; Max-Age=' + (60 * 60 * 24 * 7) +
      secureCookieSuffix(req);
  }
  const accept = String(req.headers['accept-encoding'] || '');
  if (gz && /(^|[,\s])gzip([,\s;]|$)/.test(accept)) {
    headers['Content-Encoding'] = 'gzip';
    headers['Content-Length'] = gz.length;
    res.writeHead(200, headers);
    return res.end(req.method === 'HEAD' ? undefined : gz);
  }
  headers['Content-Length'] = data.length;
  res.writeHead(200, headers);
  res.end(req.method === 'HEAD' ? undefined : data);
}
// Uploads.
const UPLOAD_EXTS = ['png', 'jpg', 'jpeg', 'gif', 'webp', 'pdf', 'txt', 'md',
  'zip', 'mp3', 'mp4', 'csv', 'json', 'log'];
const MIME = {
  png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif',
  webp: 'image/webp', pdf: 'application/pdf', txt: 'text/plain; charset=utf-8',
  log: 'text/plain; charset=utf-8', md: 'text/markdown; charset=utf-8',
  csv: 'text/csv; charset=utf-8', json: 'application/json',
  zip: 'application/zip', mp3: 'audio/mpeg', mp4: 'video/mp4'
};
function isImageExt(ext) {
  return ['png', 'jpg', 'jpeg', 'gif', 'webp'].includes(ext);
}
function sanitizeUploadName(raw) {
  let name = String(raw || '').split(/[\\/]/).pop().trim();
  if (!name || name.length > 120 || /[\x00-\x1f\x7f]/.test(name)) return null;
  const dot = name.lastIndexOf('.');
  if (dot <= 0 || dot + 1 >= name.length) return null;
  const base = name.slice(0, dot);
  if (base.includes('.')) return null;
  const ext = name.slice(dot + 1).toLowerCase();
  if (!UPLOAD_EXTS.includes(ext)) return null;
  const cleanBase = base.replace(/[^a-zA-Z0-9\-_ ()]/g, '_').trim() || 'file';
  return { clean: cleanBase + '.' + ext, ext };
}
function magicOk(ext, data) {
  const starts = (bytes) => data.length >= bytes.length &&
    bytes.every((b, i) => data[i] === b);
  if (ext === 'png') return starts([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  if (ext === 'jpg' || ext === 'jpeg') return starts([0xff, 0xd8, 0xff]);
  if (ext === 'gif') return data.toString('ascii', 0, 6) === 'GIF87a' ||
    data.toString('ascii', 0, 6) === 'GIF89a';
  if (ext === 'webp') return data.length >= 12 &&
    data.toString('ascii', 0, 4) === 'RIFF' &&
    data.toString('ascii', 8, 12) === 'WEBP';
  if (ext === 'pdf') return data.toString('ascii', 0, 5) === '%PDF-';
  if (ext === 'zip') return starts([0x50, 0x4b, 0x03, 0x04]) ||
    starts([0x50, 0x4b, 0x05, 0x06]) || starts([0x50, 0x4b, 0x07, 0x08]);
  if (ext === 'mp3') return data.toString('ascii', 0, 3) === 'ID3' ||
    (data.length >= 2 && data[0] === 0xff && (data[1] & 0xe0) === 0xe0);
  if (ext === 'mp4') return data.length >= 8 &&
    data.toString('ascii', 4, 8) === 'ftyp';
  if (data.includes(0)) return false;
  if (ext === 'json') {
    try { JSON.parse(data.toString('utf8')); } catch (e) { return false; }
  }
  return true;
}
function fileJson(file) {
  const ext = file.name.split('.').pop().toLowerCase();
  return {
    id: file.id, name: file.name, size: file.size, type: file.type,
    url: '/api/files/' + file.id, image: isImageExt(ext)
  };
}
function fileAccess(user, file) {
  if (file.uploaderId === user.id) return true;
  return db.messages.some(m => !m.deleted &&
    (m.attachments || []).some(a => a.id === file.id) &&
    canAccessRoom(user, m.room));
}
function resolveAttachments(user, body) {
  if (!body.attachments) return [];
  if (!Array.isArray(body.attachments) || body.attachments.length > 10)
    return null;
  const out = [];
  for (const item of body.attachments) {
    const id = typeof item === 'string' ? item : (item && item.id);
    const file = db.files.find(f => f.id === id);
    if (!file || !fileAccess(user, file)) return null;
    out.push(fileJson(file));
  }
  return out;
}
function validText(text, max) {
  return typeof text === 'string' && text.length <= max &&
    !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(text);
}
function newMessage(fields) {
  return Object.assign({
    id: makeId('m'), ts: Date.now(), parentId: null, reactions: {},
    type: 'text', attachments: [], pinned: false, seenBy: [],
    webhookName: '', forwardedFrom: null, poll: null,
    edited: false, deleted: false
  }, fields);
}

// Generic extras store: feature data kept as encrypted JSON rows in the
// extras table, keyed by a namespaced string.
function getExtra(key, fallback) {
  const value = (db.extras || {})[key];
  return value === undefined ? fallback : value;
}
function setExtra(key, value) {
  if (!db.extras) db.extras = {};
  if (value === undefined || value === null) delete db.extras[key];
  else db.extras[key] = value;
}
function listExtras(prefix) {
  return Object.entries(db.extras || {})
    .filter(([k]) => k.startsWith(prefix))
    .map(([k, v]) => ({ key: k, value: v }));
}
function inviteOnlyEnv() {
  return ['1', 'true', 'yes', 'on'].includes(
    String(process.env.HACKO_INVITE_ONLY || '').trim().toLowerCase());
}
// Admin toggle in Settings wins over the env default and is saved in
// SQL (workspace_invite_only kv row, same shape the C++ server reads),
// so turning it off on an Actions run stays off after a restart.
function inviteOnlyEnabled() {
  const saved = getExtra('workspace_invite_only', null);
  if (saved && typeof saved.inviteOnly === 'boolean')
    return saved.inviteOnly;
  const ws = getExtra('workspace', {});
  if (ws && typeof ws.inviteOnly === 'boolean') return ws.inviteOnly;
  return inviteOnlyEnv();
}
function workspaceSettings() {
  const settings = Object.assign(
    { name: 'Hacko', welcome: 'Welcome to the workspace.',
      description: '', icon: '' },
    getExtra('workspace', {}));
  settings.inviteOnly = inviteOnlyEnabled();
  settings.welcomeMessage = settings.welcome;
  return settings;
}
function wordFilter() {
  const words = getExtra('wordfilter', []);
  return Array.isArray(words) ? words : [];
}
function isAdmin(user) {
  return !!user && (!!user.admin || user.role === 'admin' ||
    user.role === 'owner');
}
function isMod(user) { return isAdmin(user) || user.role === 'mod'; }
function isGuestUser(user) { return !!user && user.role === 'guest'; }
// Revoke every credential that can sign in or act as the user, except an
// optionally kept current session. Passkeys stay: they are a separate
// factor the user manages, not a copy of the password.
function revokeUserCredentials(userId, opts) {
  const keep = (opts && opts.keepSessionHash) || '';
  let removed = 0;
  for (const hash of Object.keys(db.sessions)) {
    if (db.sessions[hash].userId === userId && hash !== keep) {
      delete db.sessions[hash]; removed++;
    }
  }
  if (removed) pruneSessionMeta();
  if (Array.isArray(db.slackExtras))
    db.slackExtras = db.slackExtras.filter(e =>
      !(e.kind === 'api_token' && e.ownerId === userId));
  for (const { key, value } of listExtras('oauth')) {
    if (/^oauth(code|access|refresh):/.test(key) && value &&
        value.userId === userId) setExtra(key, null);
  }
  const magic = getExtra('magic_links', []);
  if (Array.isArray(magic))
    setExtra('magic_links', magic.filter(m => m && m.userId !== userId));
  setExtra('totppending:' + userId, null);
  if (opts && opts.clearTotp) {
    const target = findUser(userId);
    if (target) { target.totpEnabled = false; target.totpSecret = ''; }
    setExtra('totpstate:' + userId, null);
  }
}
function sanitizeApiTokenScopes(raw) {
  const list = Array.isArray(raw) ? raw
    : String(raw || '').split(/[\s,]+/);
  const out = [];
  for (const item of list) {
    const scope = String(item || '').trim().toLowerCase();
    if (['read', 'write'].includes(scope) && !out.includes(scope))
      out.push(scope);
  }
  return out.length ? out : ['read'];
}
function capFutureTime(value, fallbackMs, maxMs) {
  const now = Date.now();
  let when = Number(value || 0);
  if (!Number.isFinite(when) || when <= 0) when = now + fallbackMs;
  if (when > now + maxMs) when = now + maxMs;
  return Math.floor(when);
}
function revokeUserSessions(userId) {
  let removed = 0;
  for (const hash of Object.keys(db.sessions)) {
    if (db.sessions[hash].userId === userId) {
      delete db.sessions[hash];
      removed++;
    }
  }
  if (removed) pruneSessionMeta();
  return removed;
}
function passwordOk(user, password) {
  if (!user || !password) return false;
  const attempt = Buffer.from(hashPassword(String(password), user.salt), 'hex');
  const expected = Buffer.from(user.passHash || '', 'hex');
  return attempt.length === expected.length && expected.length > 0 &&
    crypto.timingSafeEqual(attempt, expected);
}
const INVITE_ONLY_ERROR =
  'Sign up is invite only. Open your invite link, or paste the invite code.';
const INVITE_BAD_ERROR =
  'That invite code is not valid, has expired, or has been used up. ' +
  'Ask for a new invite link.';
function inviteSignupError(code) {
  return String(code || '').trim() ? INVITE_BAD_ERROR : INVITE_ONLY_ERROR;
}
// Workspace/channel invite codes and external invite tokens both work
// at signup, same as the C++ server.
function findUsableInvite(code) {
  const clean = String(code || '').trim();
  if (!clean || clean.length > 200) return null;
  const invite = getExtra('invite:' + clean, null);
  if (invite) {
    if (invite.expiresAt && invite.expiresAt < Date.now()) return null;
    if (invite.maxUses && (invite.uses || 0) >= invite.maxUses) return null;
    return { invite };
  }
  const hash = sha256Hex(clean);
  const item = (db.slackExtras || []).find(e =>
    e.kind === 'external_invite' && e.data && e.data.tokenHash === hash);
  if (!item) return null;
  const data = item.data;
  const maxUses = Math.min(Math.max(
    Math.floor(Number(data.maxUses || 1)) || 1, 1), 25);
  const uses = Number(data.uses ||
    (data.usedAt || data.usedBy ? 1 : 0));
  if (data.status === 'revoked' || uses >= maxUses) return null;
  if (data.expiresAt && data.expiresAt < Date.now()) return null;
  return { external: item };
}
function consumeInvite(found, userId) {
  if (!found) return;
  let channelId = null;
  let orgId = null;
  if (found.invite) {
    const invite = found.invite;
    invite.uses = (invite.uses || 0) + 1;
    invite.usedBy = Array.isArray(invite.usedBy) ? invite.usedBy : [];
    if (userId && !invite.usedBy.includes(userId))
      invite.usedBy.push(userId);
    setExtra('invite:' + invite.code, invite);
    channelId = invite.channelId;
    orgId = invite.orgId || null;
  } else if (found.external) {
    const item = found.external;
    const data = item.data;
    const maxUses = Math.min(Math.max(
      Math.floor(Number(data.maxUses || 1)) || 1, 1), 25);
    data.uses = Number(data.uses ||
      (data.usedAt || data.usedBy ? 1 : 0)) + 1;
    data.usedByIds = Array.isArray(data.usedByIds) ? data.usedByIds : [];
    if (userId && !data.usedByIds.includes(userId))
      data.usedByIds.push(userId);
    data.usedAt = Date.now();
    data.usedBy = userId;
    data.acceptedBy = userId;
    data.status = data.uses >= maxUses ? 'accepted' : 'pending';
    item.updated = Date.now();
    channelId = item.room;
    orgId = data.orgId || null;
  }
  // An invite for an org, or for a channel in an org, joins that org.
  if (!orgId && channelId) {
    const invited = findChannel(channelId);
    if (invited) orgId = channelOrgId(invited);
  }
  if (orgId && userId) addToOrg(findOrg(orgId), userId);
  // A channel invite joins its channel at signup, not just the workspace.
  if (channelId && userId) {
    const channel = findChannel(channelId);
    if (channel) {
      materialize(channel);
      if (!channel.members.includes(userId))
        channel.members.push(userId);
    }
  }
}
// Owner is untouchable; a non-owner admin or mod cannot act on another
// admin (or the owner). Unban / clear timeout stay allowed so a mistake
// can be undone.
function moderateBlock(actor, target, action) {
  if (isOwnerUser(target) &&
      !['unban', 'clear_timeout'].includes(action))
    return 'The workspace owner cannot be changed that way.';
  if (!isOwnerUser(actor) && isAdmin(target) && actor.id !== target.id)
    return 'Only the owner can do that to an admin.';
  return null;
}
function channelPref(userId, channelId) {
  return Object.assign({ starred: false, muted: false, notifyLevel: 'all' },
    getExtra('chanpref:' + userId + ':' + channelId, {}),
    getExtra('roompref:' + userId + ':' + channelId, {}));
}
function blockedIds(userId) {
  const list = getExtra('blocks:' + userId, []);
  return Array.isArray(list) ? list : [];
}
function mutedUserIds(userId) {
  const list = getExtra('mutedusers:' + userId, []);
  return Array.isArray(list) ? list : [];
}
function repeatSeconds(body) {
  if (body.repeatSec) return Math.max(0, Math.min(366 * 24 * 3600,
    Math.floor(Number(body.repeatSec) || 0)));
  const named = { hourly: 3600, daily: 86400, weekly: 604800 };
  return named[String(body.repeat || '').toLowerCase()] || 0;
}
function repeatName(sec) {
  if (!sec) return '';
  if (sec === 3600) return 'hourly';
  if (sec === 86400) return 'daily';
  if (sec === 604800) return 'weekly';
  return '';
}
function validEmail(email) {
  return !email || (email.length <= 120 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email));
}
function normalizeLinks(value) {
  if (value == null) return [];
  const list = Array.isArray(value) ? value : String(value).split(/[\s,]+/);
  const out = [];
  for (const item of list) {
    const link = String(item || '').trim();
    if (!link) continue;
    if (link.length > 200 || !/^https?:\/\/[^\s]+$/.test(link)) return null;
    out.push(link);
    if (out.length > 5) return null;
  }
  return out;
}
// Returns [status, message] when posting is blocked, else null.
function postBlock(user, room, text) {
  if (user.banned) return [403, 'Your account is banned.'];
  if (user.timeoutUntil && user.timeoutUntil > Date.now())
    return [403, 'You are timed out for a bit.'];
  const parts = dmParts(room);
  if (parts) {
    const other = parts[0] === user.id ? parts[1] : parts[0];
    if (blockedIds(user.id).includes(other) ||
        blockedIds(other).includes(user.id))
      return [403, 'You cannot message that user.'];
  } else {
    const channel = findChannel(room);
    if (channel && channel.readOnly && !isMod(user) &&
        channel.createdBy !== user.id)
      return [403, 'That channel is read only.'];
    if (channel && channel.slowModeSec > 0 && !isMod(user)) {
      const last = Number(getExtra(
        'slow:' + channel.id + ':' + user.id, 0)) || 0;
      if (Date.now() - last < channel.slowModeSec * 1000)
        return [429, 'Slow mode is on. Wait a bit.'];
    }
  }
  if (text && !dmParts(room)) {
    const posting = postingBlock(user, room, text);
    if (posting) return posting;
    const moderated = moderationBlock(user, room, text);
    if (moderated) return moderated;
  }
  if (text) {
    const lower = text.toLowerCase();
    for (const word of wordFilter()) {
      if (word && lower.includes(String(word).toLowerCase()))
        return [400, 'That message was blocked by the word filter.'];
    }
  }
  return null;
}
function markSlow(user, room) {
  const channel = findChannel(room);
  if (channel && channel.slowModeSec > 0)
    setExtra('slow:' + channel.id + ':' + user.id, Date.now());
}
function recordLogin(user, ip, ok, userAgent) {
  const key = 'loginhist:' + user.id;
  const list = getExtra(key, []);
  list.unshift({ ts: Date.now(), ip: ip || '', ok: !!ok,
    userAgent: String(userAgent || '').slice(0, 200) });
  setExtra(key, list.slice(0, 50));
}
// TOTP (RFC 6238, SHA-1, 30 second step, 6 digits).
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(buf) {
  let bits = 0; let value = 0; let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(text) {
  let bits = 0; let value = 0; const out = [];
  for (const ch of String(text).toUpperCase().replace(/=+$/, '')) {
    const idx = B32.indexOf(ch);
    if (idx < 0) return null;
    value = (value << 5) | idx; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
function totpCode(secret, counter) {
  const key = base32Decode(secret);
  if (!key) return '';
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const hash = crypto.createHmac('sha1', key).update(buf).digest();
  const offset = hash[hash.length - 1] & 15;
  const code = ((hash[offset] & 127) << 24) | (hash[offset + 1] << 16) |
    (hash[offset + 2] << 8) | hash[offset + 3];
  return String(code % 1000000).padStart(6, '0');
}
function totpMatchCounter(secret, code) {
  const given = String(code || '').trim();
  if (!/^\d{6}$/.test(given) || !secret) return -1;
  const counter = Math.floor(Date.now() / 30000);
  for (const step of [-1, 0, 1]) {
    const expected = totpCode(secret, counter + step);
    if (expected.length === given.length &&
        crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(given)))
      return counter + step;
  }
  return -1;
}
function totpOk(secret, code) { return totpMatchCounter(secret, code) >= 0; }
// Replay and lockout aware check. A code at or before the last accepted
// counter never works again; five wrong codes lock TOTP for five
// minutes. Setup verify and disable pass record=false: setup resets
// state itself, and disable runs in a signed-in session that may
// have just used the same code to log in.
function verifyTotp(user, code, opts) {
  const options = opts || {};
  const secret = options.secret || user.totpSecret;
  const key = 'totpstate:' + user.id;
  const state = getExtra(key, {}) || {};
  const now = Date.now();
  if (state.lockUntil && state.lockUntil > now) return false;
  const matched = totpMatchCounter(secret, code);
  const record = options.record !== false;
  if (matched < 0 || (record && state.lastCounter !== undefined &&
      matched <= state.lastCounter)) {
    if (String(code || '').trim()) {
      state.fails = (state.fails || 0) + 1;
      if (state.fails >= 5) {
        state.lockUntil = now + 5 * 60 * 1000;
        state.fails = 0;
      }
      setExtra(key, state);
    }
    return false;
  }
  if (record) {
    state.lastCounter = matched;
    state.fails = 0;
    state.lockUntil = 0;
    setExtra(key, state);
  }
  return true;
}
// Bot behaviour for commands, autoreplies and keyword alerts. Returns a
// bot message to save and broadcast, or null.
function botOnMessage(msg) {
  const author = findUser(msg.authorId);
  if (!author || author.bot || author.banned || msg.deleted) return null;
  const lower = msg.text.toLowerCase();
  for (const { value } of listExtras('kwalert:')) {
    if (!value || value.userId === msg.authorId || !value.keyword) continue;
    const alertOwner = findUser(value.userId);
    if (!alertOwner || alertOwner.bot || alertOwner.banned ||
        !canAccessRoom(alertOwner, msg.room)) continue;
    if (!lower.includes(String(value.keyword).toLowerCase())) continue;
    const key = 'kwalerts:' + value.userId;
    const alerts = getExtra(key, []);
    alerts.unshift({ id: makeId('ka'), keyword: value.keyword,
      messageId: msg.id, room: msg.room, ts: Date.now() });
    setExtra(key, alerts.slice(0, 50));
    broadcast('keyword_alert',
      { keyword: value.keyword, messageId: msg.id, room: msg.room },
      [value.userId]);
  }
  // Commands and autoreplies never fire in DMs.
  if (dmParts(msg.room)) return null;
  let reply = '';
  const commandMatch = msg.text.match(/^\/([a-z0-9_-]{1,32})\b/i);
  if (commandMatch) {
    const found = listExtras('command:').map(e => e.value)
      .find(c => c && c.name === commandMatch[1].toLowerCase());
    if (found) reply = found.response;
  }
  if (!reply) {
    const found = listExtras('autoreply:').map(e => e.value)
      .find(a => a && a.trigger &&
        lower.includes(String(a.trigger).toLowerCase()));
    if (found) reply = found.response;
  }
  if (!reply) return null;
  const botMsg = newMessage({
    room: msg.room, authorId: 'u_hacko', text: String(reply).slice(0, 4000),
    parentId: msg.parentId || null
  });
  db.messages.push(botMsg);
  return botMsg;
}
// Slack-style extras: one typed store for canvas docs, lists, workflows,
// templates, policies, tokens and the rest. Rows live in the extras table
// with the data JSON encrypted; db.slackExtras is the in-memory model and
// saveDb rewrites the table with prepared statements like everything else.
const EXTRA_PRIVATE_KINDS = [
  'message_template', 'quick_reply', 'saved_section', 'later_item',
  'search_history', 'status_preset', 'sidebar_section', 'section_channel',
  'notification_schedule', 'email_digest', 'mobile_push',
  'desktop_notification', 'device', 'onboarding', 'emoji_alias',
  'profile_extra', 'call_history', 'missed_call', 'focus_setting',
  'accessibility_setting', 'api_token', 'personal_note', 'search_preset',
  'notification_inbox', 'focus_block', 'profile_photo', 'profile_cover',
  'working_hours', 'calendar_busy', 'pronunciation', 'app_install',
  'app_shortcut', 'push_subscription', 'daily_recap_pref', 'clip_playlist',
  'huddle_pref', 'account_memory_pref', 'remembered_server', 'search_answer',
  'call_device', 'sidebar_pref'
];
const EXTRA_CHANNEL_KINDS = [
  'canvas_doc', 'list_board', 'list_item', 'huddle_note', 'workflow',
  'clip', 'file_comment', 'file_version', 'file_share', 'message_report',
  'join_request', 'external_invite', 'channel_manager', 'shared_channel',
  'channel_permission', 'posting_permission', 'retention_policy',
  'moderation_rule', 'dlp_rule',
  'connect_dm', 'shared_invite', 'canvas_comment', 'canvas_version',
  'canvas_share', 'canvas_embed', 'list_field', 'list_view',
  'list_automation', 'clip_comment', 'clip_transcript', 'clip_caption',
  'huddle_thread', 'huddle_recording', 'workflow_run', 'huddle_chat',
  'workflow_permission', 'app_home', 'bot_button', 'bot_modal'
];
const EXTRA_WORKSPACE_KINDS = [
  'user_group', 'bot_app', 'outgoing_webhook', 'canvas_template',
  'list_template', 'workflow_template', 'channel_template',
  'custom_profile_field', 'org_chart', 'guest_access',
  'external_directory', 'slash_directory', 'import_record'
];
const EXTRA_ADMIN_KINDS = [
  'role_permission', 'sso_config', 'scim_config', 'ekm_config',
  'compliance_export', 'domain_setting', 'session_policy',
  'password_policy', 'ip_allowlist', 'audit_saved_filter',
  'data_retention', 'invite_approval',
  'analytics_export', 'bulk_action', 'channel_retention',
  'file_restriction', 'approved_domain', 'auth_policy', 'audit_stream',
  'file_retention'
];
const EXTRA_SCOPE = {};
for (const kind of EXTRA_PRIVATE_KINDS) EXTRA_SCOPE[kind] = 'private';
for (const kind of EXTRA_CHANNEL_KINDS) EXTRA_SCOPE[kind] = 'channel';
for (const kind of EXTRA_WORKSPACE_KINDS) EXTRA_SCOPE[kind] = 'workspace';
for (const kind of EXTRA_ADMIN_KINDS) EXTRA_SCOPE[kind] = 'admin';
// Channel kinds only a mod, admin or the channel creator may write.
const EXTRA_CHANNEL_RESTRICTED = new Set([
  'workflow', 'file_retention',
  'external_invite', 'channel_manager', 'shared_channel',
  'channel_permission', 'posting_permission', 'retention_policy',
  'file_retention', 'moderation_rule', 'dlp_rule',
  'connect_dm', 'shared_invite', 'canvas_share', 'list_automation',
  'workflow_permission', 'channel_retention'
]);
// Workspace kinds only an admin may write.
const EXTRA_WORKSPACE_ADMIN = new Set([
  'bot_app', 'outgoing_webhook', 'custom_profile_field', 'org_chart',
  'guest_access', 'external_directory', 'slash_directory', 'import_record'
]);
// Workspace kinds whose data may hold secrets, so reads stay with admins.
const EXTRA_WORKSPACE_SECRET = new Set([
  'external_directory', 'guest_access', 'org_chart',
  'custom_profile_field', 'import_record', 'bot_app', 'outgoing_webhook'
]);
// Kinds only the server (internal inserts) or a mod/admin may create or
// change through the generic extras API. Members forging these could
// fake file shares, workflow runs, recordings or bot interactions.
const EXTRA_FORGED_KINDS = new Set([
  'file_share', 'file_version', 'workflow_run', 'huddle_recording',
  'app_home', 'bot_button', 'bot_modal'
]);
// Admin-scope kinds only the workspace owner may write or delete.
const EXTRA_OWNER_ONLY_KINDS = new Set([
  'sso_config', 'scim_config', 'ekm_config', 'compliance_export',
  'auth_policy', 'audit_stream', 'file_retention'
]);
const EXTRA_TOKEN_KINDS = new Set(['api_token', 'external_invite']);
const EXTRA_MAX_DATA = 20000;

function extraItems(kind, room) {
  return (db.slackExtras || []).filter(e =>
    (!kind || e.kind === kind) && (room === undefined || e.room === room));
}
function channelCreator(user, room) {
  const channel = findChannel(room);
  return !!channel && channel.createdBy === user.id;
}
function channelPrivileged(user, room) {
  const channel = findChannel(room);
  if (channel) {
    const orgId = channelOrgId(channel);
    if (orgId !== DEFAULT_ORG_ID) {
      const org = findOrg(orgId);
      if (!org || !user || !org.members.includes(user.id)) return false;
    }
  }
  return isMod(user) || channelCreator(user, room);
}
// Who may approve a join request into a room: the owner or an admin, or
// a mod / the channel creator who is actually joined to that room. A
// mod of some other room cannot approve people into a private room
// they cannot see.
function joinApprover(user, room) {
  if (!user || user.banned || isGuestUser(user)) return false;
  const channel = findChannel(room);
  if (channel) {
    const orgId = channelOrgId(channel);
    if (orgId !== DEFAULT_ORG_ID) {
      const org = findOrg(orgId);
      if (!org || !org.members.includes(user.id)) return false;
    }
  }
  if (isAdmin(user)) return true;
  return (user.role === 'mod' || channelCreator(user, room)) &&
    isJoined(user, room);
}
function secretExtraKey(key) {
  const norm = String(key || '').toLowerCase().replace(/[^a-z0-9]/g, '');
  if (['__proto__', 'constructor', 'prototype'].includes(key)) return true;
  const exact = ['token', 'tokenhash', 'tokenplain', 'plaintexttoken',
    'secret', 'secrethash', 'codehash', 'password', 'passwd', 'passhash',
    'salt', 'apikey', 'privatekey', 'privatejwk', 'vapidprivatekey',
    'clientsecret', 'signingkey', 'credential', 'credentials',
    'authorization', 'cookie', 'sessiontoken', 'accesstoken',
    'refreshtoken', 'idtoken', 'totpsecret', 'otpsecret', 'auth',
    'p256dh', 'webhooktoken', 'scimtoken', 'invitecode', 'resetcode',
    'magiclink', 'passkey', 'publickeycredential'];
  if (exact.includes(norm)) return true;
  return /(token|secret|password|passwd|apikey|privatekey|credential)$/
    .test(norm) ||
    /(tokenhash|secrethash|codehash|passhash|clientsecret)/.test(norm);
}
function cleanExtraData(value, depth) {
  if (depth > 8) return null;
  if (Array.isArray(value))
    return value.slice(0, 500).map(v => cleanExtraData(v, depth + 1));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (secretExtraKey(k)) continue;
      out[k] = cleanExtraData(v, depth + 1);
    }
    return out;
  }
  if (typeof value === 'number' && !Number.isFinite(value)) return null;
  return value;
}
function validExtraData(value, depth) {
  if (depth > 6) return false;
  if (typeof value === 'string')
    return value.length <= 8000 &&
      !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(value);
  if (Array.isArray(value))
    return value.length <= 500 &&
      value.every(v => validExtraData(v, depth + 1));
  if (value && typeof value === 'object')
    return Object.entries(value).every(([k, v]) =>
      k.length <= 200 && validExtraData(v, depth + 1));
  return true;
}
function extraJson(item) {
  // Recursive: nested secret-bearing keys are stripped too, not just
  // the top level.
  const data = cleanExtraData(item.data || {}, 0) || {};
  return {
    id: item.id, kind: item.kind, scope: EXTRA_SCOPE[item.kind] || '',
    ownerId: item.ownerId, room: item.room || '',
    targetId: item.targetId || null, data,
    created: item.created, updated: item.updated
  };
}
function extraVisible(user, item) {
  const scope = EXTRA_SCOPE[item.kind];
  if (scope === 'private') return item.ownerId === user.id;
  if (scope === 'admin') return isAdmin(user);
  if (scope === 'workspace')
    return EXTRA_WORKSPACE_SECRET.has(item.kind) ? isAdmin(user) : true;
  if (scope === 'channel') {
    if (item.kind === 'join_request')
      return item.ownerId === user.id || joinApprover(user, item.room);
    if (item.kind === 'message_report')
      return item.ownerId === user.id || isMod(user);
    return canAccessRoom(user, item.room);
  }
  return false;
}
// Returns [status, message] when creating this extra is blocked.
function extraCreateBlock(user, kind, room) {
  const scope = EXTRA_SCOPE[kind];
  if (user.banned) return [403, 'Your account is banned.'];
  if (scope === 'private') {
    if (kind === 'api_token' && isGuestUser(user))
      return [403, 'Guests cannot create API tokens.'];
    return null;
  }
  if (scope === 'admin') {
    if (EXTRA_OWNER_ONLY_KINDS.has(kind) && !isOwnerUser(user))
      return [403, 'Workspace owner only.'];
    return isAdmin(user) ? null : [403, 'Admins only.'];
  }
  if (scope === 'workspace') {
    if (isGuest(user)) return [403, 'Guests cannot do that.'];
    if (kind === 'user_group')
      return isMod(user) ? null : [403, 'Mods and admins only.'];
    if (EXTRA_WORKSPACE_ADMIN.has(kind))
      return isAdmin(user) ? null : [403, 'Admins only.'];
    if (kind === 'workflow_template' || kind === 'channel_template')
      return isMod(user) ? null : [403, 'Mods and admins only.'];
    return null;
  }
  // Channel scope.
  const channel = findChannel(room);
  if (kind === 'join_request') {
    if (!channel) return [400, 'Channel not found.'];
    return null;
  }
  if (dmParts(room)) {
    const dmKinds = ['canvas_doc', 'list_board', 'list_item',
      'huddle_note', 'clip', 'workflow', 'file_comment',
      'canvas_comment', 'canvas_version', 'canvas_embed', 'list_field',
      'list_view', 'clip_comment', 'clip_transcript', 'clip_caption',
      'huddle_thread', 'huddle_recording', 'workflow_run', 'huddle_chat',
      'app_home',
      'bot_button', 'bot_modal'];
    if (!dmKinds.includes(kind))
      return [400, 'That kind needs a channel.'];
    if (!canAccessRoom(user, room))
      return [403, 'No access to that channel.'];
    if (EXTRA_FORGED_KINDS.has(kind) && !isMod(user))
      return [403, 'Only a mod or admin can do that.'];
    return null;
  }
  if (!channel) return [404, 'Channel not found.'];
  if (EXTRA_FORGED_KINDS.has(kind)) {
    return (isMod(user) || channelCreator(user, room)) &&
      !isGuestUser(user) ? null
      : [403, 'Only a mod, admin or the channel creator can do that.'];
  }
  if (EXTRA_CHANNEL_RESTRICTED.has(kind)) {
    return channelPrivileged(user, room) && !isGuestUser(user) ? null
      : [403, 'Only a mod, admin or the channel creator can do that.'];
  }
  if (!canAccessRoom(user, room) || !isJoined(user, room))
    return [403, 'No access to that channel.'];
  return null;
}
// Returns [status, message] when patching or deleting is blocked.
function extraWriteBlock(user, item, isDelete, patchData) {
  const scope = EXTRA_SCOPE[item.kind];
  if (user.banned) return [403, 'Your account is banned.'];
  if (scope === 'private')
    return item.ownerId === user.id ? null
      : [403, 'Only the owner can do that.'];
  if (scope === 'admin') {
    if (EXTRA_OWNER_ONLY_KINDS.has(item.kind) && !isOwnerUser(user))
      return [403, 'Workspace owner only.'];
    return isAdmin(user) ? null : [403, 'Admins only.'];
  }
  if (scope === 'workspace') {
    if (item.kind === 'user_group')
      return isMod(user) ? null : [403, 'Mods and admins only.'];
    if (EXTRA_WORKSPACE_ADMIN.has(item.kind))
      return isAdmin(user) ? null : [403, 'Admins only.'];
    if (item.kind === 'workflow_template' ||
        item.kind === 'channel_template')
      return isMod(user) ? null : [403, 'Mods and admins only.'];
    return (item.ownerId === user.id || isMod(user)) ? null
      : [403, 'Only the owner or a mod can do that.'];
  }
  // Channel scope.
  if (item.kind === 'join_request') {
    const nextStatus = patchData && patchData.status;
    if (item.ownerId === user.id) {
      if (isDelete) return null;
      // The requester may edit the note or withdraw, never decide.
      // Status is immutable for them: pending stays pending, and a
      // decided request cannot be flipped back or approved by them.
      const current = (item.data && item.data.status) || 'pending';
      if (nextStatus && nextStatus !== current &&
          !(current === 'pending' &&
            ['cancelled', 'withdrawn'].includes(nextStatus)))
        return [403, 'Only a mod, admin or the channel creator ' +
          'of that channel can decide join requests.'];
      return null;
    }
    if (joinApprover(user, item.room)) {
      if (!isDelete && nextStatus &&
          !['pending', 'approved', 'rejected', 'cancelled',
            'withdrawn'].includes(nextStatus))
        return [400, 'That status is not valid.'];
      return null;
    }
    return [403, 'No access to that request.'];
  }
  if (EXTRA_FORGED_KINDS.has(item.kind))
    return (isMod(user) || channelCreator(user, item.room)) &&
      !isGuestUser(user) ? null
      : [403, 'Only a mod, admin or the channel creator can do that.'];
  if (item.kind === 'message_report')
    return (item.ownerId === user.id || isMod(user)) ? null
      : [403, 'Only the reporter or a mod can do that.'];
  if (item.kind === 'workflow')
    return (item.ownerId === user.id || isMod(user)) ? null
      : [403, 'Only the workflow owner or a mod can do that.'];
  if (EXTRA_CHANNEL_RESTRICTED.has(item.kind))
    return channelPrivileged(user, item.room) ? null
      : [403, 'Only a mod, admin or the channel creator can do that.'];
  if (isDelete)
    return (item.ownerId === user.id ||
      channelPrivileged(user, item.room)) ? null
      : [403, 'Only the owner or a mod can do that.'];
  // Collaborative channel docs: any joined member may edit.
  return isJoined(user, item.room) ? null
    : [403, 'No access to that channel.'];
}
function broadcastExtra(event, item) {
  const payload = { item: extraJson(item) };
  const scope = EXTRA_SCOPE[item.kind];
  if (scope === 'private') return broadcast(event, payload, [item.ownerId]);
  if (scope === 'admin' || EXTRA_WORKSPACE_SECRET.has(item.kind)) {
    const admins = db.users.filter(u => !u.bot && isAdmin(u)).map(u => u.id);
    if (!admins.includes(item.ownerId)) admins.push(item.ownerId);
    return broadcast(event, payload, admins);
  }
  if (item.kind === 'join_request' || item.kind === 'message_report') {
    const mods = db.users.filter(u => !u.bot && isMod(u) &&
      (item.kind !== 'join_request' || joinApprover(u, item.room)))
      .map(u => u.id);
    const channel = findChannel(item.room);
    if (channel && !mods.includes(channel.createdBy))
      mods.push(channel.createdBy);
    if (!mods.includes(item.ownerId)) mods.push(item.ownerId);
    return broadcast(event, payload, mods);
  }
  if (scope === 'channel') return broadcastToRoom(event, payload, item.room);
  return broadcast(event, payload);
}
function visibleExtras(user, kind, room, targetId) {
  return extraItems(kind, room)
    .filter(e => extraVisible(user, e) &&
      (targetId === undefined || e.targetId === targetId))
    .sort((a, b) => a.created - b.created)
    .slice(0, 2000)
    .map(extraJson);
}
function bearerAuth(req) {
  const authz = req.headers.authorization || '';
  const match = authz.match(/^Bearer\s+(.+)$/i);
  if (!match) return null;
  const hash = sha256Hex(match[1].trim());
  const item = extraItems('api_token')
    .find(e => e.data && e.data.tokenHash === hash);
  if (!item) return null;
  const user = findUser(item.ownerId);
  if (!user || user.bot || user.banned || isGuestUser(user)) return null;
  if (item.data.expiresAt && item.data.expiresAt < Date.now()) return null;
  return { user, item,
    scopes: sanitizeApiTokenScopes(item.data.scopes || item.data.scope) };
}

// Channel tasks, events and bookmarks live in the extras_kv store under
// task:, event: and chanbookmark: keys, the same rows the /api/tasks and
// /api/calendar-events lists read.
function extraKvList(prefix) {
  return listExtras(prefix).map(e => e.value)
    .filter(v => v && typeof v === 'object');
}
function taskJson(t) {
  return Object.assign({}, t, {
    channelId: t.channelId || t.room || '',
    room: t.room || t.channelId || '',
    assigneeId: t.assigneeId || '',
    done: !!t.done, completed: !!t.done,
    createdBy: t.createdBy || t.ownerId || ''
  });
}
function eventJson(e) {
  const rsvps = e.rsvps || {};
  const going = Object.keys(rsvps)
    .filter(id => rsvps[id] === 'yes' || rsvps[id] === 'going');
  return Object.assign({}, e, {
    channelId: e.channelId || e.room || '',
    room: e.room || e.channelId || '',
    createdBy: e.createdBy || e.ownerId || '',
    rsvps, going, attendees: going.slice()
  });
}
function channelBookmarkJson(b) {
  return Object.assign({}, b, {
    channelId: b.channelId || b.room || '',
    room: b.room || b.channelId || '',
    createdBy: b.createdBy || b.ownerId || ''
  });
}
// Checklist lines in a message: "- [ ] step" and "- [x] step".
function checklistItems(text) {
  const items = [];
  String(text || '').split('\n').forEach((line, lineIndex) => {
    const match = line.match(/^(\s*[-*]\s*)\[( |x|X)\]\s?(.*)$/);
    if (!match) return;
    const checked = match[2].toLowerCase() === 'x';
    items.push({
      index: items.length, line: lineIndex,
      text: match[3], checked, done: checked
    });
  });
  return items;
}
function checklistStateFor(userId, messageId) {
  const value = getExtra('checkliststate:' + userId + ':' + messageId, null);
  return value && typeof value === 'object' ? value : { items: {} };
}
function collapsedFor(userId) {
  const value = getExtra('collapsed:' + userId, {});
  return value && typeof value === 'object' && !Array.isArray(value)
    ? value : {};
}
// SCIM provisioning and OIDC config. The SCIM token hash and the OIDC
// client secret live in extras_kv, so both are encrypted at rest and
// neither is ever sent back out.
function scimUserData(userId) {
  const value = getExtra('scimuser:' + userId, null);
  if (typeof value === 'string') return { externalId: value };
  return value && typeof value === 'object' ? value : {};
}
function scimGroups() {
  return extraKvList('scimgroup:');
}
function scimGroupJson(group) {
  const out = {
    schemas: ['urn:ietf:params:scim:schemas:core:2.0:Group'],
    id: group.id, displayName: group.displayName || '',
    members: (group.members || [])
      .map(id => findUser(id)).filter(Boolean)
      .map(u => ({
        value: u.id, display: u.username,
        $ref: '/scim/v2/Users/' + u.id
      })),
    meta: {
      resourceType: 'Group',
      created: new Date(group.created || Date.now()).toISOString(),
      lastModified: new Date(group.updated || group.created ||
        Date.now()).toISOString(),
      location: '/scim/v2/Groups/' + group.id
    }
  };
  if (group.externalId) out.externalId = group.externalId;
  return out;
}
// Mirror a SCIM group into a user_group extra for group mentions.
function syncScimUserGroup(group) {
  if (!Array.isArray(db.slackExtras)) db.slackExtras = [];
  const handle = String(group.displayName || '').trim().toLowerCase()
    .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60);
  const existing = db.slackExtras.find(e =>
    e.kind === 'user_group' && e.data && e.data.scimGroupId === group.id);
  const data = {
    name: group.displayName || '', handle,
    memberIds: (group.members || []).slice(),
    members: (group.members || []).slice(),
    scimGroupId: group.id
  };
  if (existing) {
    existing.data = data;
    existing.updated = Date.now();
  } else {
    const admin = db.users.find(u => !u.bot && isAdmin(u));
    db.slackExtras.push({
      id: makeId('x'), kind: 'user_group',
      ownerId: admin ? admin.id : 'u_hacko', room: '',
      targetId: null, data, created: Date.now(), updated: Date.now()
    });
  }
}
function scimUserJson(u) {
  const data = scimUserData(u.id);
  const out = {
    schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'],
    id: u.id, userName: data.userName || u.username,
    displayName: u.displayName || u.username,
    name: { formatted: u.displayName || u.username },
    active: !u.banned,
    emails: u.email
      ? [{ value: u.email, type: 'work', primary: true }] : [],
    groups: scimGroups()
      .filter(g => (g.members || []).includes(u.id))
      .map(g => ({
        value: g.id, display: g.displayName || '',
        $ref: '/scim/v2/Groups/' + g.id
      })),
    meta: {
      resourceType: 'User',
      created: new Date(u.created || Date.now()).toISOString(),
      lastModified: new Date(Math.max(u.created || 0, u.lastSeen || 0) ||
        Date.now()).toISOString(),
      location: '/scim/v2/Users/' + u.id
    }
  };
  if (data.externalId) out.externalId = data.externalId;
  return out;
}
function sanitizeSsoUsername(raw) {
  let out = String(raw || '').trim().toLowerCase()
    .replace(/[^a-z0-9_.-]+/g, '-')
    .replace(/^[-.]+|[-.]+$/g, '');
  if (out.length > 24) out = out.slice(0, 24).replace(/[-.]+$/, '');
  return out;
}
function validUsernameValue(username) {
  return /^[a-z0-9_.-]{2,24}$/.test(username) &&
    !['hacko', 'admin', 'system', 'root', 'support'].includes(username);
}
function oidcConfig() {
  const cfg = getExtra('oidc:config', null);
  return cfg && typeof cfg === 'object' ? cfg : null;
}
function oidcConfigJson(cfg, req) {
  const mode = oidcMode(cfg);
  const base = cfg || {};
  const label = base.label || base.providerName ||
    (mode === 'builtin' ? 'Hacko SSO' : '');
  return {
    mode, builtin: mode === 'builtin', configured: !!cfg,
    label, providerName: label,
    issuer: base.issuer || '',
    builtinIssuer: req ? oauthIssuer(req) : '',
    discoveryUrl: req
      ? oauthIssuer(req) + '/.well-known/openid-configuration' : '',
    clientId: base.clientId || '',
    clientSecretSet: !!base.clientSecret,
    hasClientSecret: !!base.clientSecret,
    startUrl: '/api/auth/oidc/start',
    callbackPath: '/api/auth/oidc/callback',
    secretSet: !!base.clientSecret, hasSecret: !!base.clientSecret,
    scopes: base.scopes || 'openid profile email',
    redirectUri: base.redirectUri || '',
    enabled: mode !== 'off' && (mode === 'builtin' || !!base.enabled),
    updatedAt: base.updatedAt || 0, updatedBy: base.updatedBy || ''
  };
}
// Re-encrypt the whole database under a fresh key. The new key is written
// to DB_FILE.key.next first; startup adopts it if a crash lands between
// the re-encrypt and the rename over DB_FILE.key.
function rotateEncryptionKey(suppliedKey) {
  if (USE_MYSQL) {
    if (!suppliedKey)
      return [400, 'Supply the new master key, then update ' +
        'HACKO_ENCRYPTION_KEY before restarting.'];
    const oldMaster = MASTER_KEY;
    const oldWrapped = WRAPPED_DATA_KEY;
    MASTER_KEY = suppliedKey;
    WRAPPED_DATA_KEY = encRaw(MASTER_KEY, ENC_KEY);
    KEY_VERSION += 1;
    if (!saveDb()) {
      MASTER_KEY = oldMaster;
      WRAPPED_DATA_KEY = oldWrapped;
      KEY_VERSION -= 1;
      saveDb();
      return [500, 'Key rotation failed. The old key is still in use.'];
    }
    if (!KEY_FROM_ENV) {
      try {
        fs.writeFileSync(DB_FILE + '.key',
          suppliedKey.toString('hex') + '\n', { mode: 0o600 });
        fs.chmodSync(DB_FILE + '.key', 0o600);
      } catch (e) {
        console.error('Hacko: key rotated, key file update failed.');
      }
    }
    return null;
  }
  if (KEY_FROM_ENV && !suppliedKey)
    return [400, 'The key comes from HACKO_ENCRYPTION_KEY. Supply the ' +
      'new key, then update that variable before restarting.'];
  const nextFile = DB_FILE + '.key.next';
  const newKey = suppliedKey || crypto.randomBytes(32);
  if (!KEY_FROM_ENV) {
    try {
      fs.writeFileSync(nextFile, newKey.toString('hex') + '\n',
        { mode: 0o600 });
      fs.chmodSync(nextFile, 0o600);
    } catch (e) {
      return [500, 'Could not write the new key file.'];
    }
  }
  const oldKey = ENC_KEY;
  ENC_KEY = newKey;
  if (!saveDb()) {
    ENC_KEY = oldKey;
    try { fs.unlinkSync(nextFile); } catch (e) {}
    saveDb();
    return [500, 'Re-encrypting failed. The old key is still in use.'];
  }
  try {
    sql.prepare('INSERT INTO kv (k, v) VALUES (?, ?) ' +
      'ON CONFLICT(k) DO UPDATE SET v = excluded.v')
      .run('key_check', enc('kv.key_check', 'hacko-key-check'));
    if (!KEY_FROM_ENV) {
      fs.renameSync(nextFile, DB_FILE + '.key');
      fs.chmodSync(DB_FILE + '.key', 0o600);
    }
  } catch (e) {
    // Database is on the new key and key.next holds it; startup recovery
    // adopts it, so this is still a successful rotation.
    console.error('Hacko: key rotated, key file rename pending recovery.');
  }
  return null;
}

// Posting permission and broadcast mention rules from channel extras.
function roleAllowed(user, channel, rule) {
  const value = String(rule || '').toLowerCase();
  if (['everyone', 'members', 'member', 'all', 'anyone'].includes(value))
    return true;
  if (['none', 'nobody', 'no-one', 'no_one'].includes(value)) return false;
  if (['creator', 'owner', 'channel_creator'].includes(value))
    return isAdmin(user) || channel.createdBy === user.id;
  if (value.includes('admin'))
    return isAdmin(user) || channel.createdBy === user.id;
  if (value.includes('manager'))
    return isMod(user) || channel.createdBy === user.id ||
      extraItems('channel_manager', channel.id)
        .some(e => e.targetId === user.id ||
          (e.data && e.data.userId === user.id));
  if (value.includes('mod'))
    return isMod(user) || channel.createdBy === user.id;
  return true;
}
function postingBlock(user, room, text) {
  const channel = findChannel(room);
  if (!channel) return null;
  const rules = extraItems('posting_permission', room)
    .concat(extraItems('channel_permission', room));
  const broadcastMention = /(^|\s)@(channel|everyone|here)\b/i.test(text);
  for (const item of rules) {
    const d = item.data || {};
    if (d.userId === user.id && (d.canPost === false || d.post === false))
      return [403, 'You cannot post in that channel.'];
    if (item.kind === 'channel_permission' && d.group &&
        d.canPost === false) {
      const group = String(d.group).toLowerCase();
      const mine = isAdmin(user) ? 'admins'
        : isMod(user) ? 'mods' : isGuest(user) ? 'guests' : 'members';
      if (group === mine || (group === 'members' && mine !== 'guests'))
        return [403, 'You cannot post in that channel.'];
    }
    const who = typeof d.whoCanPost === 'string' ? d.whoCanPost
      : typeof d.post === 'string' ? d.post
      : typeof d.posting === 'string' ? d.posting
      : typeof d.canPost === 'string' ? d.canPost
      : typeof d.mode === 'string' ? d.mode : null;
    if (who && !roleAllowed(user, channel, who))
      return [403, 'Posting is restricted in that channel.'];
    if (broadcastMention) {
      const rule = d.whoCanBroadcast !== undefined ? d.whoCanBroadcast
        : d.broadcast !== undefined ? d.broadcast
        : d.broadcastMentions !== undefined ? d.broadcastMentions
        : d.mentions !== undefined ? d.mentions
        : d.allowBroadcast === false ? 'none' : undefined;
      if (rule !== undefined && !roleAllowed(user, channel, rule))
        return [403, 'Broadcast mentions are restricted in that channel.'];
    }
  }
  return null;
}
// DLP and moderation rules from channel extras.
function ruleAction(item) {
  const raw = String((item.data || {}).action || 'block').toLowerCase();
  if (raw.includes('block') || raw.includes('delete') ||
      raw.includes('deny') || raw.includes('reject') ||
      raw.includes('timeout') || raw.includes('ban')) return 'block';
  if (raw.includes('redact')) return 'redact';
  if (raw.includes('flag') || raw.includes('warn') ||
      raw.includes('report')) return 'flag';
  return raw;
}
function rulePattern(item) {
  const d = item.data || {};
  const pattern = d.pattern || d.keyword || d.term || d.match ||
    d.rule || '';
  return typeof pattern === 'string' && pattern.length <= 200
    ? pattern : '';
}
function ruleMatches(item, text) {
  const pattern = rulePattern(item);
  if (!pattern) return false;
  if (item.data && item.data.regex) {
    try { return new RegExp(pattern, 'i').test(text); }
    catch (e) { return false; }
  }
  return text.toLowerCase().includes(pattern.toLowerCase());
}
function moderationBlock(user, room, text) {
  for (const item of extraItems('moderation_rule', room)) {
    const d = item.data || {};
    if (Number(d.maxCapsPercent) > 0) {
      const letters = text.replace(/[^a-zA-Z]/g, '');
      const upper = text.replace(/[^A-Z]/g, '');
      if (letters.length >= 5 &&
          upper.length * 100 > Number(d.maxCapsPercent) * letters.length)
        return [400, 'That message has too many capital letters.'];
    }
    if (d.blockLinks && /https?:\/\/|www\./i.test(text))
      return [400, 'Links are not allowed in that channel.'];
  }
  for (const kind of ['dlp_rule', 'moderation_rule']) {
    for (const item of extraItems(kind, room)) {
      if (ruleAction(item) !== 'block') continue;
      if (ruleMatches(item, text)) {
        return [400, kind === 'dlp_rule'
          ? 'That message was blocked by a data loss prevention rule.'
          : 'That message was blocked by a moderation rule.'];
      }
    }
  }
  return null;
}
function moderationRedact(room, text) {
  let out = text;
  for (const kind of ['dlp_rule', 'moderation_rule']) {
    for (const item of extraItems(kind, room)) {
      if (ruleAction(item) !== 'redact') continue;
      const pattern = rulePattern(item);
      if (!pattern) continue;
      try {
        const re = item.data.regex
          ? new RegExp(pattern, 'gi')
          : new RegExp(pattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi');
        out = out.replace(re, '[redacted]');
      } catch (e) {}
    }
  }
  return out;
}
function moderationFlag(user, room, msg) {
  for (const kind of ['dlp_rule', 'moderation_rule']) {
    for (const item of extraItems(kind, room)) {
      if (ruleAction(item) !== 'flag') continue;
      if (!ruleMatches(item, msg.text)) continue;
      const mods = db.users.filter(u => !u.bot && isMod(u)).map(u => u.id);
      broadcast('moderation_flag', {
        room, messageId: msg.id, fromUserId: user.id, ruleId: item.id, kind
      }, mods);
    }
  }
}
function groupMentionEvents(user, room, text, msg) {
  for (const item of extraItems('user_group')) {
    const d = item.data || {};
    const handle = String(d.handle || d.name || '').trim().toLowerCase()
      .replace(/^@/, '').replace(/\s+/g, '-');
    if (!handle || handle.length > 60) continue;
    const re = new RegExp('(^|\\s)@' +
      handle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\b', 'i');
    if (!re.test(text)) continue;
    const members = (d.memberIds || d.members || d.userIds || [])
      .filter(id => typeof id === 'string' && id !== user.id &&
        findUser(id) && canAccessRoom(findUser(id), room));
    if (!members.length) continue;
    const payload = {
      groupId: item.id, group: handle, handle, room,
      messageId: msg.id, authorId: user.id, fromUserId: user.id,
      memberIds: members
    };
    broadcast('mention', payload, members);
    broadcast('user_group_mention', payload, members);
  }
}

// Workflows: steps stored on a workflow extra, run by hand, by keyword
// trigger on message post, or on a simple interval from the background loop.
function fillTemplate(text, ctx) {
  return String(text || '')
    .replace(/\{\{\s*user\s*\}\}/g, ctx.username || '')
    .replace(/\{\{\s*username\s*\}\}/g, ctx.username || '')
    .replace(/\{\{\s*channel\s*\}\}/g, ctx.channelName || '')
    .replace(/\{\{\s*room\s*\}\}/g, ctx.room || '')
    .replace(/\{\{\s*text\s*\}\}/g, ctx.text || '')
    .replace(/\{\{\s*keyword\s*\}\}/g, ctx.keyword || '');
}
function runWorkflow(item, actor, ctx) {
  const context = Object.assign({
    username: actor.username, room: item.room,
    channelName: (findChannel(item.room) || {}).name || '',
    text: '', keyword: ''
  }, ctx || {});
  let steps = Array.isArray(item.data.steps) ? item.data.steps : [];
  if (!steps.length) {
    steps = [
      item.data.stepMessage
        ? { type: 'post_message', text: item.data.stepMessage } : null,
      item.data.stepDmUser
        ? { type: 'send_dm', userId: item.data.stepDmUser,
            text: item.data.stepDmText || '' } : null,
      item.data.stepTask
        ? { type: 'create_task', title: item.data.stepTask } : null
    ].filter(Boolean);
  }
  const results = [];
  for (const step of steps.slice(0, 20)) {
    const rawType = step && String(step.type || '');
    const type = { message: 'post_message', dm: 'send_dm',
      task: 'create_task' }[rawType] || rawType;
    try {
      if (type === 'post_message') {
        const room = String(step.room || item.room || '');
        const text = fillTemplate(step.text, context).trim();
        if (!text || !validText(text, 4000))
          throw new Error('Message text is not valid.');
        if (!canPost(actor, room))
          throw new Error('No access to that channel.');
        const blocked = moderationBlock(actor, room, text);
        if (blocked) throw new Error(blocked[1]);
        const msg = newMessage({
          room, authorId: actor.id, text: '[workflow] ' + text
        });
        db.messages.push(msg);
        broadcastToRoom('message',
          { message: decorateMessage(msg) }, room);
        results.push({ type, ok: true, messageId: msg.id, room });
      } else if (type === 'send_dm') {
        const target = findUser(step.userId || step.to || step.user) ||
          db.users.find(u => u.username ===
            String(step.username || '').trim().toLowerCase() && !u.bot);
        if (!target || target.bot) throw new Error('User not found.');
        const text = fillTemplate(step.text, context).trim();
        if (!text || !validText(text, 4000))
          throw new Error('Message text is not valid.');
        const room = dmRoomId(actor.id, target.id);
        const msg = newMessage({
          room, authorId: actor.id, text: '[workflow] ' + text
        });
        db.messages.push(msg);
        broadcastToRoom('message',
          { message: decorateMessage(msg) }, room);
        results.push({ type, ok: true, messageId: msg.id, room });
      } else if (type === 'create_task') {
        const title = fillTemplate(step.title, context).trim();
        if (!title || title.length > 200)
          throw new Error('Task title is not valid.');
        const taskRoom = String(step.room || item.room || '');
        if (taskRoom && !canPost(actor, taskRoom))
          throw new Error('No access to that channel.');
        const task = {
          id: makeId('x'), ownerId: actor.id,
          created: Date.now(), updated: Date.now(), title,
          room: String(step.room || item.room || ''),
          assigneeId: step.assigneeId || null, done: false,
          dueAt: Number(step.dueAt || 0),
          notes: String(step.notes || '').slice(0, 1000)
        };
        setExtra('task:' + task.id, task);
        if (!Array.isArray(db.slackExtras)) db.slackExtras = [];
        db.slackExtras.push({
          id: makeId('x'), kind: 'list_item', ownerId: actor.id,
          room: task.room, targetId: null,
          data: { title, done: false, status: 'todo',
            workflowId: item.id },
          created: Date.now(), updated: Date.now()
        });
        results.push({ type, ok: true, taskId: task.id });
      } else {
        results.push({ type, ok: false, error: 'Unknown step type.' });
      }
    } catch (e) {
      results.push({ type, ok: false, error: e.message });
    }
  }
  item.data.lastRunAt = Date.now();
  item.updated = Date.now();
  saveDb();
  return results;
}
function workflowKeywordTrigger(msg) {
  const author = findUser(msg.authorId);
  if (!author || author.bot || msg.deleted) return;
  for (const item of extraItems('workflow', msg.room)) {
    const d = item.data || {};
    const trigger = (d.trigger && typeof d.trigger === 'object')
      ? d.trigger : {};
    if (typeof d.trigger === 'string' &&
        ['manual', 'schedule'].includes(d.trigger) &&
        d.triggerType !== 'keyword')
      continue;
    const keyword = d.keyword || trigger.keyword || d.triggerKeyword ||
      (d.triggerType === 'keyword' && typeof d.trigger === 'string'
        ? d.trigger : '');
    if (!keyword || typeof keyword !== 'string') continue;
    if (!msg.text.toLowerCase().includes(keyword.toLowerCase())) continue;
    const owner = findUser(item.ownerId);
    if (!owner || owner.bot || owner.banned ||
        !canAccessRoom(owner, msg.room)) continue;
    const actor = owner;
    runWorkflow(item, actor, {
      username: author.username, text: msg.text, keyword
    });
  }
}

// Huddles: in-memory presence per room, broadcast over SSE.
const huddles = new Map();
function huddleParticipants(room) {
  const members = huddles.get(room);
  if (!members) return [];
  return [...members.values()].map(p => {
    const u = findUser(p.userId);
    return {
      userId: p.userId,
      username: u ? u.username : '',
      displayName: u ? (u.displayName || u.username) : '',
      joinedAt: p.joinedAt, muted: !!p.muted,
      sharing: !!p.sharing, handRaised: !!p.handRaised
    };
  });
}
function broadcastHuddle(room) {
  const payload = { room, participants: huddleParticipants(room) };
  broadcastToRoom('huddle_state', payload, room);
  broadcastToRoom('huddle_update', payload, room);
}

// Background slack work: scheduled workflows and retention soft-deletes.
const workflowScheduleSeen = new Map();
let lastRetentionRun = 0;
function retentionSeconds(data) {
  const d = data || {};
  const direct = Number(d.maxAgeSec || d.seconds || 0);
  if (direct > 0) return direct;
  const minutes = Number(d.minutes || d.maxAgeMinutes || 0);
  if (minutes > 0) return minutes * 60;
  const hours = Number(d.hours || d.maxAgeHours || 0);
  if (hours > 0) return hours * 3600;
  const days = Number(d.days || d.retentionDays || d.maxAgeDays || 0);
  if (days > 0) return days * 86400;
  return 0;
}
function slackBackground(now) {
  for (const item of extraItems('workflow')) {
    const d = item.data || {};
    const every = Number(d.scheduleEverySec || d.everySec ||
      d.intervalSec ||
      (d.schedule && typeof d.schedule === 'object'
        ? d.schedule.everySec : 0) || 0);
    if ((!every || every < 1) && typeof d.schedule === 'string' &&
        /^\d{1,2}:\d{2}$/.test(d.schedule)) {
      const parts = d.schedule.split(':').map(Number);
      const when = new Date(now);
      const stamp = when.getFullYear() + '-' + when.getMonth() + '-' +
        when.getDate() + ' ' + d.schedule;
      if (when.getHours() === parts[0] && when.getMinutes() === parts[1] &&
          workflowScheduleSeen.get(item.id) !== stamp) {
        workflowScheduleSeen.set(item.id, stamp);
        const owner = findUser(item.ownerId);
        if (owner && !owner.bot && !owner.banned)
          runWorkflow(item, owner, {});
      }
      continue;
    }
    if (!every || every < 1) continue;
    const last = workflowScheduleSeen.get(item.id);
    if (last === undefined) {
      workflowScheduleSeen.set(item.id, now);
      continue;
    }
    if (now - last < every * 1000) continue;
    workflowScheduleSeen.set(item.id, now);
    const owner = findUser(item.ownerId);
    if (owner && !owner.bot && !owner.banned) runWorkflow(item, owner, {});
  }
  if (now - lastRetentionRun < 1000) return;
  lastRetentionRun = now;
  const roomPolicy = new Map();
  for (const item of extraItems('retention_policy')) {
    const sec = retentionSeconds(item.data);
    if (!sec) continue;
    if (!roomPolicy.has(item.room) || sec < roomPolicy.get(item.room))
      roomPolicy.set(item.room, sec);
  }
  let globalSec = 0;
  for (const item of extraItems('data_retention')) {
    const sec = retentionSeconds(item.data);
    if (sec && (!globalSec || sec < globalSec)) globalSec = sec;
  }
  const filePolicy = new Map();
  for (const item of extraItems('file_retention')) {
    const sec = retentionSeconds(item.data);
    if (!sec) continue;
    if (!filePolicy.has(item.room) || sec < filePolicy.get(item.room))
      filePolicy.set(item.room, sec);
  }
  if (!roomPolicy.size && !globalSec && !filePolicy.size) return;
  let changed = false;
  for (const msg of db.messages) {
    if (msg.deleted) continue;
    const sec = roomPolicy.get(msg.room) || globalSec;
    const fileSec = filePolicy.get(msg.room);
    const due = (sec && msg.ts < now - sec * 1000) ||
      (fileSec && (msg.attachments || []).length &&
        msg.ts < now - fileSec * 1000);
    if (!due) continue;
    msg.deleted = true;
    msg.text = '';
    msg.history = [];
    msg.attachments = [];
    msg.pinned = false;
    changed = true;
    broadcastToRoom('message_update',
      { message: decorateMessage(msg) }, msg.room);
  }
  if (changed) saveDb();
}

// Routes for extras and the features built on them. Returns true when the
// route was handled.
async function handleSlackRoutes(req, res, url, user, method, route, parts) {
  if (route === '/api/extras' && method === 'GET') {
    const kind = url.searchParams.get('kind') || '';
    if (kind && !EXTRA_SCOPE[kind])
      return sendError(res, 400, 'Kind is not valid.'), true;
    const room = url.searchParams.has('room')
      ? url.searchParams.get('room') : undefined;
    const targetId = url.searchParams.has('targetId')
      ? url.searchParams.get('targetId') : undefined;
    const items = visibleExtras(user, kind || null, room, targetId);
    sendJson(res, 200, { items, extras: items });
    return true;
  }
  if (route === '/api/extras' && method === 'POST') {
    const body = await readBody(req);
    const kind = String(body.kind || '');
    if (!EXTRA_SCOPE[kind]) {
      sendError(res, 400, 'Kind is not valid.');
      return true;
    }
    const room = String(body.room || body.channelId || '');
    if (room.length > 80 || /[^a-zA-Z0-9_.-]/.test(room)) {
      sendError(res, 400, 'Room is not valid.');
      return true;
    }
    const targetId = body.targetId || body.target || null;
    if (targetId !== null &&
        (typeof targetId !== 'string' || targetId.length > 80)) {
      sendError(res, 400, 'Target is not valid.');
      return true;
    }
    let data;
    if (body.data && typeof body.data === 'object' &&
        !Array.isArray(body.data)) {
      data = body.data;
    } else if (body.data !== undefined) {
      sendError(res, 400, 'Data must be an object.');
      return true;
    } else {
      data = Object.assign({}, body);
      delete data.kind; delete data.room;
      delete data.channelId; delete data.targetId; delete data.target;
    }
    data = cleanExtraData(data, 0);
    delete data.token;
    if (!validExtraData(data, 1) ||
        JSON.stringify(data).length > EXTRA_MAX_DATA) {
      sendError(res, 400, 'Data is not valid or is too large.');
      return true;
    }
    if ((data.name !== undefined &&
          (typeof data.name !== 'string' || data.name.length > 200)) ||
        (data.title !== undefined &&
          (typeof data.title !== 'string' || data.title.length > 200))) {
      sendError(res, 400, 'Name is not valid.');
      return true;
    }
    if (kind === 'workflow' && data.steps !== undefined &&
        (!Array.isArray(data.steps) || data.steps.length > 20 ||
         data.steps.some(st => !st || typeof st !== 'object' ||
           !['post_message', 'send_dm', 'create_task', 'message', 'dm',
              'task', 'post', 'list', 'list_item', 'add_list_item',
              'create_list_item', 'status', 'set_status', 'condition',
              'noop'].includes(String(st.type || ''))))) {
      sendError(res, 400, 'Workflow steps are not valid.');
      return true;
    }
    if (kind === 'user_group') {
      const members = data.memberIds || data.members || data.userIds;
      if (members !== undefined &&
          (!Array.isArray(members) || members.length > 200 ||
           members.some(id => typeof id !== 'string'))) {
        sendError(res, 400, 'Members are not valid.');
        return true;
      }
    }
    const blocked = extraCreateBlock(user, kind, room);
    if (blocked) {
      sendError(res, blocked[0], blocked[1]);
      return true;
    }
    const owned = (db.slackExtras || [])
      .filter(e => e.ownerId === user.id);
    if (owned.length >= 2000) {
      sendError(res, 400, 'Too many items.');
      return true;
    }
    if (EXTRA_SCOPE[kind] === 'private' &&
        owned.filter(e => e.kind === kind).length >= 200) {
      sendError(res, 400, 'Too many items of that kind.');
      return true;
    }
    if (kind === 'join_request') {
      const dupe = extraItems('join_request', room).some(e =>
        e.ownerId === user.id &&
        (!e.data.status || e.data.status === 'pending'));
      if (dupe) {
        sendError(res, 409, 'You already asked to join that channel.');
        return true;
      }
      // Status is decided by an approver, never by the requester.
      data.status = 'pending';
      delete data.approvedBy; delete data.decidedBy;
    }
    let token = null;
    if (EXTRA_TOKEN_KINDS.has(kind)) {
      token = (kind === 'api_token' ? 'hacko_' : 'ext_') +
        crypto.randomBytes(24).toString('hex');
      data.tokenHash = sha256Hex(token);
      if (kind === 'api_token') {
        data.scopes = sanitizeApiTokenScopes(data.scopes || data.scope);
        delete data.scope;
        data.expiresAt = capFutureTime(data.expiresAt,
          90 * 24 * 3600 * 1000, 365 * 24 * 3600 * 1000);
      } else {
        data.status = 'pending';
        if (!data.expiresAt && data.expires) {
          const parsed = Date.parse(String(data.expires));
          if (Number.isFinite(parsed)) data.expiresAt = parsed;
        }
        if (!data.expiresAt && Number(data.expiresHours) > 0)
          data.expiresAt = Date.now() +
            Number(data.expiresHours) * 3600 * 1000;
        data.expiresAt = capFutureTime(data.expiresAt,
          7 * 24 * 3600 * 1000, 30 * 24 * 3600 * 1000);
        let maxUses = Math.floor(Number(data.maxUses || 0));
        if (!Number.isFinite(maxUses) || maxUses <= 0) maxUses = 1;
        data.maxUses = Math.min(maxUses, 25);
        data.uses = 0;
        data.usedByIds = [];
        delete data.usedAt; delete data.usedBy; delete data.acceptedBy;
      }
    }
    const item = {
      id: makeId('x'), kind, ownerId: user.id, room,
      targetId: targetId || null, data,
      created: Date.now(), updated: Date.now()
    };
    if (!Array.isArray(db.slackExtras)) db.slackExtras = [];
    db.slackExtras.push(item);
    saveDb();
    audit('extra_created', 'user=' + user.username + ' kind=' + kind +
      (room ? ' room=' + room : ''));
    broadcastExtra('extra_created', item);
    const out = { item: extraJson(item) };
    if (token) {
      out.token = token;
      if (kind === 'api_token') out.apiToken = token;
      if (kind === 'external_invite') out.inviteToken = token;
      out.item = Object.assign({}, out.item, { token });
    }
    sendJson(res, 201, out);
    return true;
  }
  if (parts.length === 3 && parts[1] === 'extras' &&
      ['GET', 'PATCH', 'DELETE'].includes(method)) {
    const item = (db.slackExtras || []).find(e => e.id === parts[2]);
    if (!item) {
      sendError(res, 404, 'Not found.');
      return true;
    }
    if (!extraVisible(user, item)) {
      const scope = EXTRA_SCOPE[item.kind];
      sendError(res, scope === 'workspace' || scope === 'admin' ? 403 : 404,
        scope === 'workspace' || scope === 'admin'
          ? 'No access to that.' : 'Not found.');
      return true;
    }
    if (method === 'GET') {
      sendJson(res, 200, { item: extraJson(item) });
      return true;
    }
    if (method === 'DELETE') {
      const blocked = extraWriteBlock(user, item, true, null);
      if (blocked) {
        sendError(res, blocked[0], blocked[1]);
        return true;
      }
      db.slackExtras = db.slackExtras.filter(e => e.id !== item.id);
      saveDb();
      broadcastExtra('extra_deleted', item);
      sendJson(res, 200, { ok: true });
      return true;
    }
    const body = await readBody(req);
    if ((body.room !== undefined && typeof body.room !== 'string') ||
        (body.targetId !== undefined &&
         typeof body.targetId !== 'string')) {
      sendError(res, 400, 'Item is not valid.');
      return true;
    }
    let patch = null;
    if (body.data !== undefined) {
      if (!body.data || typeof body.data !== 'object' ||
          Array.isArray(body.data)) {
        sendError(res, 400, 'Data must be an object.');
        return true;
      }
      patch = cleanExtraData(body.data, 0);
      delete patch.token;
    }
    if (item.kind === 'join_request' &&
        typeof body.room === 'string' && body.room !== item.room) {
      sendError(res, 403, 'A join request cannot be moved to ' +
        'another channel.');
      return true;
    }
    // Join requests merge so a note edit cannot erase the decision,
    // and token records keep their server-side fields.
    const nextData = patch === null ? item.data
      : (item.kind === 'join_request' || EXTRA_TOKEN_KINDS.has(item.kind)
        ? Object.assign({}, item.data, patch) : patch);
    const blocked = extraWriteBlock(user, item, false, nextData);
    if (blocked) {
      sendError(res, blocked[0], blocked[1]);
      return true;
    }
    const merged = Object.assign({}, nextData);
    if (item.data.tokenHash) merged.tokenHash = item.data.tokenHash;
    if (item.kind === 'api_token') {
      if (isGuestUser(user)) {
        sendError(res, 403, 'Guests cannot create API tokens.');
        return true;
      }
      merged.scopes = sanitizeApiTokenScopes(merged.scopes);
      merged.expiresAt = capFutureTime(merged.expiresAt,
        90 * 24 * 3600 * 1000, 365 * 24 * 3600 * 1000);
    }
    if (item.kind === 'external_invite') {
      // Use state is server-owned; a creator may only revoke.
      merged.uses = item.data.uses || 0;
      merged.usedByIds = item.data.usedByIds || [];
      if (item.data.usedAt) merged.usedAt = item.data.usedAt;
      if (item.data.usedBy) merged.usedBy = item.data.usedBy;
      if (merged.status !== item.data.status &&
          merged.status !== 'revoked')
        merged.status = item.data.status || 'pending';
      let maxUses = Math.floor(Number(merged.maxUses || 0));
      if (!Number.isFinite(maxUses) || maxUses <= 0) maxUses = 1;
      merged.maxUses = Math.min(maxUses, 25);
      merged.expiresAt = capFutureTime(merged.expiresAt,
        7 * 24 * 3600 * 1000, 30 * 24 * 3600 * 1000);
    }
    if (!validExtraData(merged, 1) ||
        JSON.stringify(merged).length > EXTRA_MAX_DATA) {
      sendError(res, 400, 'Data is not valid or is too large.');
      return true;
    }
    if (typeof body.room === 'string' && body.room !== item.room) {
      if (body.room.length > 80 || /[^a-zA-Z0-9_.-]/.test(body.room)) {
        sendError(res, 400, 'Room is not valid.');
        return true;
      }
      if (EXTRA_SCOPE[item.kind] === 'channel') {
        const moveBlock = extraCreateBlock(user, item.kind, body.room);
        if (moveBlock) {
          sendError(res, moveBlock[0], moveBlock[1]);
          return true;
        }
      }
      item.room = body.room;
    }
    if (typeof body.targetId === 'string') {
      if (body.targetId.length > 80 ||
          /[^a-zA-Z0-9_.:-]/.test(body.targetId)) {
        sendError(res, 400, 'Target is not valid.');
        return true;
      }
      item.targetId = body.targetId || null;
    }
    item.data = merged;
    item.updated = Date.now();
    let joinedChannel = null;
    if (item.kind === 'join_request' && merged.status === 'approved') {
      const channel = findChannel(item.room);
      const requester = findUser(item.ownerId);
      if (channel && requester && !requester.banned) {
        materialize(channel);
        if (!channel.members.includes(requester.id))
          channel.members.push(requester.id);
        joinedChannel = channel;
      }
    }
    saveDb();
    broadcastExtra('extra_updated', item);
    if (joinedChannel) {
      broadcastChannel(joinedChannel, user);
      broadcast('join_request_approved', {
        item: extraJson(item),
        channel: channelJson(joinedChannel, findUser(item.ownerId) || user)
      }, [item.ownerId]);
    }
    sendJson(res, 200, { item: extraJson(item) });
    return true;
  }
  if (route === '/api/external/accept' && method === 'POST') {
    if (!rateAllow('external-accept:' + user.id, 20, 600) ||
        !rateAllow('external-accept-ip:' + clientIp(req), 40, 600)) {
      sendError(res, 429, 'Slow down a bit.');
      return true;
    }
    const body = await readBody(req);
    const token = String(body.token || '');
    if (!token) {
      sendError(res, 400, 'Token is not valid.');
      return true;
    }
    const hash = sha256Hex(token);
    const item = extraItems('external_invite')
      .find(e => e.data && e.data.tokenHash === hash);
    if (!item) {
      sendError(res, 404, 'Invite not found.');
      return true;
    }
    const channel = findChannel(item.room);
    if (!channel) {
      sendError(res, 404, 'Channel not found.');
      return true;
    }
    const usedByIds = Array.isArray(item.data.usedByIds)
      ? item.data.usedByIds : [];
    const alreadyUsed = usedByIds.includes(user.id) ||
      item.data.usedBy === user.id;
    const maxUses = Math.min(Math.max(
      Math.floor(Number(item.data.maxUses || 1)) || 1, 1), 25);
    const uses = Number(item.data.uses ||
      (item.data.usedAt || item.data.usedBy ? 1 : 0));
    if (item.data.status === 'revoked' ||
        (!alreadyUsed && uses >= maxUses)) {
      sendError(res, 404, 'Invite not found.');
      return true;
    }
    if (!alreadyUsed && item.data.expiresAt &&
        item.data.expiresAt < Date.now()) {
      sendError(res, 404, 'Invite not found.');
      return true;
    }
    addToOrg(findOrg(channelOrgId(channel)), user.id);
    materialize(channel);
    if (!channel.members.includes(user.id)) channel.members.push(user.id);
    // Accepting an invite never downgrades an existing account to
    // guest. Guest access is set by an admin, not by an invite link.
    if (!alreadyUsed) {
      item.data.uses = uses + 1;
      item.data.usedByIds = usedByIds.concat([user.id]);
      item.data.usedAt = Date.now();
      item.data.usedBy = user.id;
      item.data.acceptedBy = user.id;
      item.data.status = item.data.uses >= maxUses
        ? 'accepted' : 'pending';
    }
    item.updated = Date.now();
    saveDb();
    audit('external_invite_accepted', 'user=' + user.username +
      ' room=' + item.room);
    broadcastExtra('extra_updated', item);
    broadcastChannel(channel, user);
    sendJson(res, 200, {
      ok: true, room: item.room, item: extraJson(item),
      channel: channelJson(channel, user)
    });
    return true;
  }
  if (route === '/api/workflows/run' && method === 'POST') {
    const body = await readBody(req);
    const id = String(body.workflowId || body.id || '');
    const item = extraItems('workflow').find(e => e.id === id);
    if (!item || !extraVisible(user, item)) {
      sendError(res, 404, 'Workflow not found.');
      return true;
    }
    if (item.ownerId !== user.id && !isMod(user)) {
      sendError(res, 403,
        'Only the workflow creator or a mod can run it.');
      return true;
    }
    const results = runWorkflow(item, user, {
      text: String(body.text || '').slice(0, 1000)
    });
    sendJson(res, 200, {
      ok: true, workflowId: item.id,
      ran: results.filter(r => r.ok).length, results
    });
    return true;
  }
  if (route === '/api/summary' && method === 'GET') {
    const room = url.searchParams.get('room') ||
      url.searchParams.get('channel') || '';
    if (!canAccessRoom(user, room)) {
      sendError(res, 403, 'No access to that room.');
      return true;
    }
    const limit = Math.max(1, Math.min(200,
      Number(url.searchParams.get('limit') || 50)));
    const parentId = url.searchParams.get('parentId') || '';
    const msgs = db.messages
      .filter(m => m.room === room && !m.deleted && m.text &&
        (!parentId || m.id === parentId || m.parentId === parentId))
      .sort((a, b) => a.ts - b.ts)
      .slice(-limit);
    const stop = new Set(('the a an and or but if then else for to of in ' +
      'on at by with is are was were be been it its this that these those ' +
      'i you he she we they me him her us them my your his our their ' +
      'do does did have has had will would can could should not no yes ' +
      'so as from just').split(' '));
    const freq = {};
    for (const m of msgs) {
      for (const word of m.text.toLowerCase().match(/[a-z0-9']+/g) || []) {
        if (word.length > 2 && !stop.has(word))
          freq[word] = (freq[word] || 0) + 1;
      }
    }
    const scored = msgs.map((m, idx) => {
      const words = (m.text.toLowerCase().match(/[a-z0-9']+/g) || [])
        .filter(w => w.length > 2 && !stop.has(w));
      const score = words.length
        ? words.reduce((sum, w) => sum + (freq[w] || 0), 0) /
          Math.sqrt(words.length)
        : 0;
      return { m, idx, score };
    });
    const picked = scored.slice()
      .sort((a, b) => b.score - a.score)
      .slice(0, Math.min(5, msgs.length))
      .sort((a, b) => a.idx - b.idx);
    const bullets = picked.map(({ m }) => {
      const author = findUser(m.authorId);
      return {
        messageId: m.id, authorId: m.authorId,
        author: m.webhookName ||
          (author ? (author.displayName || author.username) : 'unknown'),
        text: m.text, ts: m.ts
      };
    });
    const decisions = msgs
      .filter(m => /\b(decided|decision|agreed|going with|we will)\b/i
        .test(m.text))
      .slice(-5)
      .map(m => ({ messageId: m.id, authorId: m.authorId,
        text: m.text, ts: m.ts }));
    const questions = msgs
      .filter(m => m.text.trim().endsWith('?'))
      .slice(-5)
      .map(m => ({ messageId: m.id, authorId: m.authorId,
        text: m.text, ts: m.ts }));
    sendJson(res, 200, {
      room,
      summary: bullets.map(b => b.text),
      summaryText: bullets.map(b => b.text).join(' '),
      bullets,
      decisions: decisions.map(d => d.text),
      questions: questions.map(q => q.text),
      messageCount: msgs.length,
      participants: [...new Set(msgs.map(m => {
        const author = findUser(m.authorId);
        return m.webhookName ||
          (author ? (author.displayName || author.username) : 'unknown');
      }))],
      participantIds: [...new Set(msgs.map(m => m.authorId))],
      generatedAt: Date.now()
    });
    return true;
  }
  if (route === '/api/analytics' && method === 'GET') {
    if (!isAdmin(user)) {
      sendError(res, 403, 'Admins only.');
      return true;
    }
    // Analytics never count DM rooms.
    const live = db.messages.filter(m => !m.deleted && !dmParts(m.room));
    const byDay = {};
    for (const m of live) {
      const day = new Date(m.ts).toISOString().slice(0, 10);
      byDay[day] = (byDay[day] || 0) + 1;
    }
    const messagesByDay = [];
    for (let i = 13; i >= 0; i--) {
      const day = new Date(Date.now() - i * 86400000)
        .toISOString().slice(0, 10);
      messagesByDay.push({ day, count: byDay[day] || 0 });
    }
    const byRoom = {};
    const byAuthor = {};
    let reactions = 0;
    for (const m of live) {
      byRoom[m.room] = (byRoom[m.room] || 0) + 1;
      byAuthor[m.authorId] = (byAuthor[m.authorId] || 0) + 1;
      for (const voters of Object.values(m.reactions || {}))
        reactions += voters.length;
    }
    const extrasByKind = {};
    for (const e of db.slackExtras || [])
      extrasByKind[e.kind] = (extrasByKind[e.kind] || 0) + 1;
    const searchCounts = {};
    // Only the requesting admin's own search terms, never other users'.
    for (const e of extraItems('search_history')
      .filter(item => item.ownerId === user.id)) {
      const q = String((e.data || {}).q || (e.data || {}).query || '');
      if (q) searchCounts[q] = (searchCounts[q] || 0) + 1;
    }
    sendJson(res, 200, {
      totals: {
        users: db.users.filter(u => !u.bot).length,
        channels: db.channels.length,
        messages: live.length,
        files: db.files.length,
        reactions,
        pins: live.filter(m => m.pinned).length,
        extras: (db.slackExtras || []).length
      },
      byDay: messagesByDay,
      activeUsers7d: new Set(live
        .filter(m => m.ts > Date.now() - 7 * 86400000)
        .map(m => m.authorId)).size,
      topUsers: Object.entries(byAuthor)
        .sort((a, b) => b[1] - a[1]).slice(0, 10)
        .map(([userId, count]) => ({
          userId,
          username: (findUser(userId) || {}).username || userId,
          displayName: (findUser(userId) || {}).displayName || userId,
          count
        })),
      searches: Object.entries(searchCounts)
        .sort((a, b) => b[1] - a[1]).slice(0, 10)
        .map(([q, count]) => ({ q, count })),
      users: db.users.filter(u => !u.bot).length,
      channels: db.channels.length,
      messages: live.length,
      files: db.files.length,
      reactions,
      threads: live.filter(m => m.parentId).length,
      activeUsers: new Set(live
        .filter(m => m.ts > Date.now() - 7 * 86400000)
        .map(m => m.authorId)).size,
      extras: (db.slackExtras || []).length,
      extrasByKind,
      messagesByDay,
      topChannels: Object.entries(byRoom)
        .sort((a, b) => b[1] - a[1]).slice(0, 10)
        .map(([room, count]) => ({
          room,
          name: (findChannel(room) || {}).name || room,
          count
        })),
      topPosters: Object.entries(byAuthor)
        .sort((a, b) => b[1] - a[1]).slice(0, 10)
        .map(([userId, count]) => ({
          userId,
          username: (findUser(userId) || {}).username || userId,
          count
        }))
    });
    return true;
  }
  if (route === '/api/huddles' && method === 'GET') {
    const roomParam = url.searchParams.get('room');
    if (roomParam) {
      if (!canAccessRoom(user, roomParam)) {
        sendError(res, 403, 'No access to that room.');
        return true;
      }
      const participants = huddleParticipants(roomParam);
      sendJson(res, 200, {
        room: roomParam, participants,
        huddle: { room: roomParam, participants }
      });
      return true;
    }
    const list = [];
    for (const room of huddles.keys()) {
      if (!canAccessRoom(user, room)) continue;
      const participants = huddleParticipants(room);
      if (participants.length) list.push({ room, participants });
    }
    sendJson(res, 200, { huddles: list });
    return true;
  }
  if (route === '/api/huddles/state' && method === 'GET') {
    const room = url.searchParams.get('room') || '';
    if (!canAccessRoom(user, room)) {
      sendError(res, 403, 'No access to that room.');
      return true;
    }
    const participants = huddleParticipants(room);
    sendJson(res, 200, {
      room, participants, huddle: { room, participants }
    });
    return true;
  }
  if ((route === '/api/huddles/join' || route === '/api/huddles/leave' ||
       route === '/api/huddles/state') && method === 'POST') {
    const body = await readBody(req);
    const room = String(body.room || body.channelId || '');
    if (!canAccessRoom(user, room) || !isJoined(user, room)) {
      sendError(res, 403, 'No access to that channel.');
      return true;
    }
    if (!huddles.has(room)) huddles.set(room, new Map());
    const members = huddles.get(room);
    if (route === '/api/huddles/join' ||
        route === '/api/huddles/state') {
      const existing = members.get(user.id);
      if (route === '/api/huddles/state' && !existing) {
        sendError(res, 404, 'You are not in that huddle.');
        return true;
      }
      members.set(user.id, {
        userId: user.id,
        joinedAt: existing ? existing.joinedAt : Date.now(),
        muted: body.muted !== undefined ? !!body.muted
          : !!(existing && existing.muted),
        sharing: body.sharing !== undefined ? !!body.sharing
          : !!(existing && existing.sharing),
        handRaised: body.handRaised !== undefined ? !!body.handRaised
          : !!(existing && existing.handRaised)
      });
      if (route === '/api/huddles/join')
        broadcastToRoom('huddle_join', { room, userId: user.id }, room);
    } else {
      members.delete(user.id);
      broadcastToRoom('huddle_leave',
        { room, userId: user.id }, room);
    }
    broadcastHuddle(room);
    const participants = huddleParticipants(room);
    sendJson(res, 200, {
      ok: true, room, participants, huddle: { room, participants }
    });
    return true;
  }
  return false;
}

function isPrivateIp(ip) {
  let host = String(ip || '').trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  const v4Private = (p) =>
    p[0] === 0 || p[0] === 10 || p[0] === 127 ||
    (p[0] === 100 && p[1] >= 64 && p[1] <= 127) ||
    (p[0] === 169 && p[1] === 254) ||
    (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 192 && p[1] === 168) ||
    (p[0] === 192 && p[1] === 0) ||
    (p[0] === 198 && (p[1] === 18 || p[1] === 19)) ||
    (p[0] === 198 && p[1] === 51 && p[2] === 100) ||
    (p[0] === 203 && p[1] === 0 && p[2] === 113) ||
    p[0] >= 224;
  if (net.isIPv4(host)) return v4Private(host.split('.').map(Number));
  if (!net.isIPv6(host)) return true;
  // Expand to 8 groups, handling an embedded IPv4 tail (mapped forms
  // like ::ffff:127.0.0.1) as well as hex mapped forms (::ffff:7f00:1).
  let text = host.split('%')[0];
  const v4Tail = text.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4Tail) {
    const p = v4Tail[1].split('.').map(Number);
    const hi = ((p[0] << 8) | p[1]).toString(16);
    const lo = ((p[2] << 8) | p[3]).toString(16);
    text = text.slice(0, text.length - v4Tail[1].length) + hi + ':' + lo;
  }
  const halves = text.split('::');
  let groups;
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const missing = 8 - left.length - right.length;
    if (missing < 0) return true;
    groups = left.concat(Array(missing).fill('0'), right);
  } else {
    groups = text.split(':');
  }
  if (groups.length !== 8) return true;
  const g = groups.map(x => parseInt(x || '0', 16));
  if (g.some(n => !Number.isFinite(n) || n < 0 || n > 0xffff)) return true;
  if (g.every(n => n === 0)) return true; // ::
  if (g.slice(0, 7).every(n => n === 0) && g[7] === 1) return true; // ::1
  // IPv4-mapped ::ffff:a.b.c.d and IPv4-compatible ::a.b.c.d
  if (g.slice(0, 5).every(n => n === 0) && (g[5] === 0xffff || g[5] === 0)) {
    return v4Private([g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255]);
  }
  if ((g[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link local
  if ((g[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
  if ((g[0] & 0xff00) === 0xff00) return true; // multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // documentation
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0)
    return true; // 100::/64 discard
  return false;
}
async function checkPublicHost(hostname) {
  let host = String(hostname || '').toLowerCase().replace(/\.$/, '');
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (!host || host === 'localhost' || host.endsWith('.local') ||
      host.endsWith('.internal') || host.endsWith('.home.arpa'))
    return false;
  if (net.isIP(host)) return !isPrivateIp(host);
  let records;
  try { records = await dns.lookup(host, { all: true }); }
  catch (e) { return false; }
  return records.length > 0 && records.every(r => !isPrivateIp(r.address));
}
async function unfurlUrl(raw) {
  let url;
  try { url = new URL(String(raw || '')); } catch (e) { return null; }
  for (let hop = 0; hop <= 3; hop++) {
    // Revalidate every hop, redirects included: scheme, credentials
    // and port are checked again on the redirect target.
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    if (url.username || url.password) return null;
    if (url.port && url.port !== '80' && url.port !== '443') return null;
    if (!(await checkPublicHost(url.hostname))) return null;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    let res;
    try {
      res = await fetch(url, {
        redirect: 'manual', signal: controller.signal,
        headers: { 'User-Agent': 'Hacko unfurl', Accept: 'text/html' }
      });
    } catch (e) { clearTimeout(timer); return null; }
    clearTimeout(timer);
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const next = res.headers.get('location');
      if (!next || hop === 3) return null;
      try { url = new URL(next, url); } catch (e) { return null; }
      if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
      continue;
    }
    if (!res.ok) return null;
    const type = res.headers.get('content-type') || '';
    if (!type.includes('text/html')) {
      return { url: url.toString(), title: '', description: '', image: '' };
    }
    let html = '';
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    while (html.length < 131072) {
      const { value, done } = await reader.read();
      if (done) break;
      html += decoder.decode(value, { stream: true });
    }
    try { reader.cancel(); } catch (e) {}
    const pick = (pattern) => {
      const match = html.match(pattern);
      return match ? match[1].replace(/&amp;/g, '&').replace(/&quot;/g, '"')
        .replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>')
        .trim().slice(0, 300) : '';
    };
    const meta = (name) => pick(new RegExp(
      '<meta[^>]+(?:property|name)=["\']' + name +
      '["\'][^>]+content=["\']([^"\']*)', 'i')) || pick(new RegExp(
      '<meta[^>]+content=["\']([^"\']*)["\'][^>]+(?:property|name)=["\']' +
      name + '["\']', 'i'));
    return {
      url: url.toString(),
      title: meta('og:title') || pick(/<title[^>]*>([^<]*)<\/title>/i),
      description: meta('og:description') || meta('description'),
      image: meta('og:image')
    };
  }
  return null;
}

async function handleWebhookPost(req, res, webhookId) {
  if (!rateAllow('webhook:' + webhookId, 60, 60, clientIp(req)))
    return sendError(res, 429, 'Slow down a bit.');
  const body = await readBody(req);
  const text = String(body.text || '').trim();
  const username = String(body.username || '').trim();
  if (!text) return sendError(res, 400, 'Message is empty.');
  if (!validText(text, 4000))
    return sendError(res, 400, 'Message contains invalid characters.');
  if (username.length > 40) return sendError(res, 400, 'Username is not valid.');
  const hook = db.webhooks.find(w => w.id === webhookId);
  if (!hook) return sendError(res, 404, 'Webhook not found.');
  let token = req.headers['x-hacko-token'] || '';
  const authz = req.headers.authorization || '';
  if (!token && authz.startsWith('Bearer ')) token = authz.slice(7).trim();
  const given = crypto.createHash('sha256').update(String(token)).digest();
  const expected = Buffer.from(hook.tokenHash, 'hex');
  if (!token || given.length !== expected.length ||
      !crypto.timingSafeEqual(given, expected)) {
    audit('webhook_bad_token', 'webhook=' + webhookId);
    return sendError(res, 401, 'Bad webhook token.');
  }
  const channel = findChannel(hook.channelId);
  if (!channel) return sendError(res, 404, 'Channel not found.');
  if (channel.archived) return sendError(res, 403, 'Channel is archived.');
  const creator = findUser(hook.createdBy);
  if (!creator || creator.bot || creator.banned || isGuest(creator) ||
      !isJoined(creator, hook.channelId))
    return sendError(res, 403, 'This webhook is disabled.');
  const lowerText = text.toLowerCase();
  if (wordFilter().some(w => w && lowerText.includes(String(w).toLowerCase())))
    return sendError(res, 400, 'That message was blocked by the word filter.');
  let webhookName = username || hook.name || 'Webhook';
  const impersonates = db.users.some(u =>
    webhookName.toLowerCase() === u.username.toLowerCase() ||
    webhookName.toLowerCase() ===
      String(u.displayName || '').trim().toLowerCase());
  if (impersonates && !/\(bot\)$/i.test(webhookName))
    webhookName = (webhookName + ' (bot)').slice(0, 48);
  const msg = newMessage({
    room: hook.channelId, authorId: 'u_hacko', text,
    webhookName
  });
  db.messages.push(msg);
  saveDb();
  audit('webhook_post', 'webhook=' + webhookId + ' room=' + msg.room);
  const decorated = decorateMessage(msg);
  broadcastToRoom('message', { message: decorated }, msg.room);
  return sendJson(res, 201, { message: decorated });
}

// SCIM 2.0 Users provisioning. Bearer token set by an admin through
// /api/admin/scim/token; only its hash is stored.
function scimError(res, status, detail, scimType) {
  const body = {
    schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'],
    status: String(status), detail
  };
  if (scimType) body.scimType = scimType;
  return sendJson(res, status, body,
    { 'Content-Type': 'application/scim+json; charset=utf-8' });
}
function scimSend(res, status, body) {
  return sendJson(res, status, body,
    { 'Content-Type': 'application/scim+json; charset=utf-8' });
}
// OIDC sign in: discovery, authorization code flow with PKCE, RS256 id
// token verification against the provider JWKS. Config is set by an
// admin; the client secret stays encrypted at rest in extras_kv.
function oidcRedirectUri(req, cfg) {
  if (cfg.redirectUri) return cfg.redirectUri;
  // The callback must be on the origin the browser actually used, so
  // the state cookie set at start is sent back. That origin is not
  // always HACKO_PUBLIC_URL: a tunnel URL changes between runs.
  return requestOrigin(req) + '/api/auth/oidc/callback';
}
function oidcFail(res, message) {
  res.writeHead(302, Object.assign({
    Location: '/?oidc_error=' + encodeURIComponent(message),
    'Cache-Control': 'no-store'
  }, SECURITY_HEADERS));
  return res.end();
}
// Browser navigations get the plain message on the login page.
// API callers keep the status code and JSON.
function oidcFailStatus(req, res, status, message) {
  if (String(req.headers.accept || '').includes('text/html'))
    return oidcFail(res, message);
  return sendError(res, status, message);
}
function oidcEndpointOk(value, issuer) {
  try {
    const url = new URL(value);
    if (url.protocol === 'https:') return true;
    const issuerUrl = new URL(issuer);
    return url.protocol === 'http:' &&
      ['localhost', '127.0.0.1', '[::1]'].includes(issuerUrl.hostname) &&
      ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  } catch (e) { return false; }
}
async function oidcDiscover(cfg) {
  const issuer = String(cfg.issuer || '').replace(/\/+$/, '');
  const res = await fetch(issuer + '/.well-known/openid-configuration', {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(10000)
  });
  if (!res.ok) throw new Error('discovery failed');
  const doc = await res.json();
  if (String(doc.issuer || '').replace(/\/+$/, '') !== issuer)
    throw new Error('issuer mismatch');
  for (const key of ['authorization_endpoint', 'token_endpoint',
    'jwks_uri']) {
    if (!doc[key] || !oidcEndpointOk(doc[key], issuer))
      throw new Error('bad endpoint');
  }
  return doc;
}
function b64UrlJson(part) {
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
}
// ---- Built-in OIDC provider (Hacko SSO) ----
// Hacko is its own identity provider. The signing key, clients, codes
// and tokens live in the encrypted extras store. Codes and tokens are
// stored only as SHA-256 hashes. PKCE S256 is required for every client.
const OAUTH_BUILTIN_CLIENT = 'hacko-web';
const OAUTH_SCOPES = ['openid', 'profile', 'email', 'offline_access',
  'groups'];

function oidcMode(cfg) {
  if (!cfg) return 'builtin';
  const mode = String(cfg.mode || '').toLowerCase();
  if (['builtin', 'external', 'off'].includes(mode)) return mode;
  if (cfg.enabled && cfg.issuer && cfg.clientId) return 'external';
  return 'off';
}
function oauthIssuer(req) {
  return publicOrigin() || requestOrigin(req);
}
function oauthEscape(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function oauthError(res, status, error, description) {
  const headers = {
    'Cache-Control': 'no-store', Pragma: 'no-cache'
  };
  if (status === 401)
    headers['WWW-Authenticate'] = 'Bearer error="' + error + '"';
  return sendJson(res, status,
    { error, error_description: description }, headers);
}
function oauthKeys() {
  const stored = getExtra('oauthsigningkey:main', null);
  if (!stored || !Array.isArray(stored.keys)) return { keys: [], activeKid: '' };
  return stored;
}
function oauthMakeKey() {
  const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const privateKey = pair.privateKey.export(
    { type: 'pkcs8', format: 'pem' });
  const jwk = pair.publicKey.export({ format: 'jwk' });
  const kid = sha256Hex('hacko-rsa:' + jwk.n + ':' + jwk.e).slice(0, 32);
  return {
    kid,
    privateKeyEnc: enc('oauth.signingkey', privateKey),
    jwk: { kty: 'RSA', use: 'sig', alg: 'RS256', kid, n: jwk.n, e: jwk.e },
    created: Date.now()
  };
}
function oauthBuiltinClient() {
  return {
    clientId: OAUTH_BUILTIN_CLIENT, name: 'Hacko', builtin: true,
    public: true, secretHash: '', redirectUris: [],
    scopes: OAUTH_SCOPES.slice(), disabled: false,
    created: 0, updated: 0
  };
}
function oauthEnsureProvider() {
  let changed = false;
  const stored = oauthKeys();
  if (!stored.keys.length) {
    const key = oauthMakeKey();
    setExtra('oauthsigningkey:main',
      { activeKid: key.kid, keys: [key] });
    changed = true;
  }
  if (!getExtra('oauthclient:' + OAUTH_BUILTIN_CLIENT, null)) {
    const client = oauthBuiltinClient();
    client.created = client.updated = Date.now();
    setExtra('oauthclient:' + OAUTH_BUILTIN_CLIENT, client);
    changed = true;
  }
  if (changed) saveDb();
  return true;
}
function oauthJwks() {
  oauthEnsureProvider();
  return { keys: oauthKeys().keys.map(k => k.jwk) };
}
function oauthSignJwt(claims) {
  oauthEnsureProvider();
  const stored = oauthKeys();
  const key = stored.keys.find(k => k.kid === stored.activeKid) ||
    stored.keys[stored.keys.length - 1];
  const header = { alg: 'RS256', typ: 'JWT', kid: key.kid };
  const input = Buffer.from(JSON.stringify(header)).toString('base64url') +
    '.' + Buffer.from(JSON.stringify(claims)).toString('base64url');
  const privateKey = dec('oauth.signingkey', key.privateKeyEnc);
  const signature = crypto.sign('RSA-SHA256', Buffer.from(input),
    { key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING });
  return input + '.' + signature.toString('base64url');
}
function oauthLoadClient(clientId) {
  if (clientId === OAUTH_BUILTIN_CLIENT) {
    oauthEnsureProvider();
    return getExtra('oauthclient:' + clientId, null) ||
      oauthBuiltinClient();
  }
  const client = getExtra('oauthclient:' + clientId, null);
  return client && typeof client === 'object' ? client : null;
}
function oauthClientJson(client, issuer) {
  const redirectUris = client.builtin
    ? [issuer + '/api/auth/oidc/callback']
    : (client.redirectUris || []);
  return {
    id: client.clientId, clientId: client.clientId,
    name: client.name || '', builtin: !!client.builtin,
    public: !!client.public, confidential: !client.public,
    hasSecret: !!client.secretHash, disabled: !!client.disabled,
    redirectUris, redirect_uris: redirectUris,
    scopes: client.scopes || [], scope: (client.scopes || []).join(' '),
    created: client.created || 0, updated: client.updated || 0
  };
}
function userGroupNames(userId) {
  const out = [];
  for (const item of extraItems('user_group')) {
    const data = item.data || {};
    const members = data.members || data.memberIds || data.userIds || [];
    if (Array.isArray(members) && members.includes(userId)) {
      const name = String(data.handle || data.name || item.id);
      if (name && !out.includes(name)) out.push(name);
    }
  }
  return out;
}
function oauthClaims(user, scopes) {
  const claims = { sub: user.id };
  if (scopes.includes('profile')) {
    claims.preferred_username = user.username;
    claims.name = user.displayName || user.username;
    claims.picture = null;
    claims.role = isOwnerUser(user) ? 'owner'
      : (user.role || (isAdmin(user) ? 'admin' : 'member'));
    claims.admin = isAdmin(user);
    claims.owner = isOwnerUser(user);
    claims.groups = userGroupNames(user.id);
  } else if (scopes.includes('groups')) {
    claims.groups = userGroupNames(user.id);
  }
  if (scopes.includes('email')) {
    claims.email = user.email || '';
    // Hacko has no email verification flow, so this is honestly false
    // in both backends until one exists.
    claims.email_verified = false;
  }
  return claims;
}
// Validate an id_token_hint we issued: signature, issuer, audience,
// expiry. Returns claims or null. An invalid hint must never skip the
// end-session confirmation or CSRF check.
function verifyOwnIdTokenHint(hint, issuer, clientId) {
  const parts = String(hint || '').split('.');
  if (parts.length !== 3) return null;
  let header, payload;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
    payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
  } catch (e) { return null; }
  if (header.alg !== 'RS256' || !header.kid) return null;
  const key = (oauthKeys().keys || []).find(k => k.kid === header.kid);
  if (!key || !key.publicJwk) return null;
  let verified = false;
  try {
    const publicKey = crypto.createPublicKey(
      { key: key.publicJwk, format: 'jwk' });
    verified = crypto.verify('sha256',
      Buffer.from(parts[0] + '.' + parts[1]),
      { key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING },
      Buffer.from(parts[2], 'base64url'));
  } catch (e) { return null; }
  if (!verified) return null;
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  const expectedAud = clientId || aud[0];
  if (payload.iss !== issuer || !expectedAud ||
      !aud.includes(expectedAud)) return null;
  if (!payload.sub || !payload.exp ||
      payload.exp < Math.floor(Date.now() / 1000)) return null;
  return payload;
}
function oauthCleanup() {
  const now = Date.now();
  let changed = false;
  for (const prefix of ['oauthcode:', 'oauthaccess:', 'oauthrefresh:']) {
    for (const entry of listExtras(prefix)) {
      if (entry.value && entry.value.expires &&
          entry.value.expires <= now) {
        setExtra(entry.key, null);
        changed = true;
      }
    }
  }
  if (changed) saveDb();
}
function oauthIssueTokens(issuer, client, user, scopes, nonce, authTime,
  family) {
  const nowSec = Math.floor(Date.now() / 1000);
  const accessClaims = Object.assign(oauthClaims(user, scopes), {
    iss: issuer, aud: issuer + '/oauth/userinfo',
    client_id: client.clientId, scope: scopes.join(' '),
    iat: nowSec, exp: nowSec + 3600,
    jti: crypto.randomBytes(16).toString('hex'), token_use: 'access'
  });
  const accessToken = oauthSignJwt(accessClaims);
  const idClaims = Object.assign(oauthClaims(user, scopes), {
    iss: issuer, aud: client.clientId, iat: nowSec,
    exp: nowSec + 600, auth_time: authTime || nowSec,
    at_hash: crypto.createHash('sha256').update(accessToken)
      .digest().subarray(0, 16).toString('base64url')
  });
  if (nonce) idClaims.nonce = nonce;
  const idToken = oauthSignJwt(idClaims);
  const wantRefresh = scopes.includes('offline_access');
  const refreshToken = wantRefresh ? 'hacko_rt_' +
    crypto.randomBytes(32).toString('base64url') : '';
  const familyId = family || crypto.randomBytes(16).toString('hex');
  setExtra('oauthaccess:' + sha256Hex(accessToken), {
    clientId: client.clientId, userId: user.id, scopes, issuer,
    expires: Date.now() + 3600 * 1000, family: familyId,
    revoked: false, created: Date.now()
  });
  if (wantRefresh) {
    setExtra('oauthrefresh:' + sha256Hex(refreshToken), {
      clientId: client.clientId, userId: user.id, scopes, issuer,
      nonce: nonce || '',
      authTime: authTime || nowSec, family: familyId,
      expires: Date.now() + 30 * 24 * 3600 * 1000,
      used: false, revoked: false, created: Date.now()
    });
  }
  saveDb();
  const tokens = {
    access_token: accessToken, token_type: 'Bearer', expires_in: 3600,
    id_token: idToken,
    scope: scopes.join(' ')
  };
  if (wantRefresh) tokens.refresh_token = refreshToken;
  return tokens;
}
function oauthRevokeFamily(family) {
  if (!family) return;
  for (const prefix of ['oauthaccess:', 'oauthrefresh:']) {
    for (const entry of listExtras(prefix)) {
      if (entry.value && entry.value.family === family) {
        entry.value.revoked = true;
        setExtra(entry.key, entry.value);
      }
    }
  }
  saveDb();
}
function oauthExchangeCode(issuer, client, code, verifier, redirectUri) {
  const key = 'oauthcode:' + sha256Hex(code || '');
  const record = getExtra(key, null);
  if (!record) return { ok: false };
  const wasUsed = !!record.used;
  record.used = true;
  setExtra(key, record);
  saveDb();
  if (wasUsed || record.expires <= Date.now() ||
      record.clientId !== client.clientId ||
      record.redirectUri !== redirectUri) return { ok: false };
  const challenge = crypto.createHash('sha256')
    .update(String(verifier || '')).digest('base64url');
  if (!verifier || verifier.length < 43 || verifier.length > 128 ||
      challenge.length !== String(record.challenge || '').length ||
      !crypto.timingSafeEqual(Buffer.from(challenge),
        Buffer.from(String(record.challenge || ''))))
    return { ok: false };
  const user = findUser(record.userId);
  if (!user || user.bot || user.banned) return { ok: false };
  return {
    ok: true,
    // Issuer from authorize time, so a token call that arrives on a
    // different host still gets the iss discovery promised.
    tokens: oauthIssueTokens(record.issuer || issuer, client, user,
      record.scopes, record.nonce, record.authTime, '')
  };
}
function oauthClientAuth(req, form) {
  let clientId = String(form.client_id || '');
  let secret = String(form.client_secret || '');
  const auth = req.headers.authorization || '';
  const basic = auth.match(/^Basic\s+(.+)$/i);
  if (basic) {
    try {
      const decoded = Buffer.from(basic[1], 'base64').toString('utf8');
      const at = decoded.indexOf(':');
      if (at >= 0) {
        clientId = decodeURIComponent(decoded.slice(0, at));
        secret = decodeURIComponent(decoded.slice(at + 1));
      }
    } catch (e) { return null; }
  }
  if (!clientId) return null;
  const client = oauthLoadClient(clientId);
  if (!client || client.disabled) return null;
  if (!client.public) {
    if (!secret) return null;
    const given = Buffer.from(sha256Hex(secret));
    const expected = Buffer.from(String(client.secretHash || ''));
    if (given.length !== expected.length ||
        !crypto.timingSafeEqual(given, expected)) return null;
  }
  return client;
}
function readForm(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > 65536) {
        const err = new Error('too large');
        err.status = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const params = new URLSearchParams(
        Buffer.concat(chunks).toString('utf8'));
      const out = {};
      for (const [k, v] of params.entries()) out[k] = v;
      resolve(out);
    });
    req.on('error', reject);
  });
}
// Saved account theme wins on the consent page; the login page has
// no account yet, so it uses the hacko_theme cookie the app sets
// when a theme is picked. With neither, the page keeps the OS
// light/dark choice below.
function oauthPageTheme(req, user) {
  const saved = user ? themeFor(user.id) : '';
  if (saved) return saved;
  const cookie = req ? parseCookies(req).hacko_theme || '' : '';
  return validTheme(cookie) ? cookie : '';
}
function oauthHtml(res, status, title, body, extraHeaders, theme) {
  const colors = validTheme(theme) ? THEME_PAGE_COLORS[theme] : null;
  const themeCss = colors
    ? 'body{background:' + colors[1] + ';color:' + colors[2] + '}' +
      'main{background:' + colors[0] + ';border-color:' + colors[4] +
      '}p{color:' + colors[3] + '}input{background:' + colors[0] +
      ';color:' + colors[2] + ';border-color:' + colors[4] +
      '}.primary{background:' + colors[5] + ';color:' + colors[6] +
      ';border-color:' + colors[5] + '}.secondary{background:' +
      colors[0] + ';color:' + colors[2] + ';border-color:' +
      colors[4] + '}.scopes{background:' + colors[1] +
      ';border-color:' + colors[4] + '}'
    : '';
  const html = '<!DOCTYPE html><html lang="en"' +
    (colors ? ' data-theme="' + theme + '"' : '') +
    '><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>' + oauthEscape(title) + ' - Hacko SSO</title><style>' +
    '*{box-sizing:border-box}body{margin:0;font-family:Arial,Helvetica,' +
    'sans-serif;background:#f4f4f5;color:#18181b;display:flex;' +
    'min-height:100vh;align-items:center;justify-content:center;' +
    'padding:20px}main{background:#fff;border:1px solid #d4d4d8;' +
    'border-radius:8px;max-width:420px;width:100%;padding:28px}' +
    'h1{font-size:24px;margin:0 0 8px}p{color:#52525b;line-height:1.45}' +
    'a{color:inherit}' +
    'label{display:block;font-weight:bold;margin:14px 0 6px}' +
    'input{width:100%;padding:10px;border:1px solid #a1a1aa;' +
    'border-radius:6px;font-size:16px}.row{display:flex;gap:10px;' +
    'margin-top:20px}button{flex:1;padding:11px;border-radius:6px;' +
    'font-size:15px;font-weight:bold;cursor:pointer}' +
    '.primary{background:#111;color:#fff;border:1px solid #111}' +
    '.secondary{background:#fff;color:#111;border:1px solid #a1a1aa}' +
    '.error{color:#b91c1c}.scopes{background:#f4f4f5;' +
    'border:1px solid #e4e4e7;border-radius:6px;padding:10px 14px}' +
    '@media(prefers-color-scheme:dark){body{background:#161618;' +
    'color:#f4f4f5}main{background:#1f1f22;border-color:#3f3f46}' +
    'p{color:#d4d4d8}input{background:#161618;color:#f4f4f5;' +
    'border-color:#52525b}.primary{background:#fff;color:#111;' +
    'border-color:#fff}.secondary{background:#1f1f22;color:#f4f4f5;' +
    'border-color:#52525b}.scopes{background:#161618;' +
    'border-color:#3f3f46}}' + themeCss +
    '</style></head><body><main>' + body +
    '</main></body></html>';
  res.writeHead(status, Object.assign({
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'; " +
      "style-src 'unsafe-inline'; form-action 'self' http: https:; " +
      "base-uri 'none'; frame-ancestors 'none'",
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer'
  }, extraHeaders || {}));
  return res.end(html);
}
function oauthErrorPage(res, status, title, message) {
  return oauthHtml(res, status, title,
    '<h1>' + oauthEscape(title) + '</h1><p class="error">' +
    oauthEscape(message) + '</p><p><a href="/">Back to log in</a></p>');
}
function oauthCsrfCookie(req, headers) {
  let csrf = parseCookies(req).hacko_csrf || '';
  if (!/^[a-f0-9]{64}$/.test(csrf)) {
    csrf = crypto.randomBytes(32).toString('hex');
    headers['Set-Cookie'] = 'hacko_csrf=' + csrf +
      '; Path=/; SameSite=Lax; Max-Age=600' + secureCookieSuffix(req);
  }
  return csrf;
}
function oauthCheckFormCsrf(req, form) {
  if (!checkOrigin(req)) return false;
  const cookie = parseCookies(req).hacko_csrf || '';
  const given = String(form.csrf || '');
  if (!/^[a-f0-9]{64}$/.test(cookie) ||
      !/^[a-f0-9]{64}$/.test(given)) return false;
  if (!crypto.timingSafeEqual(Buffer.from(cookie), Buffer.from(given)))
    return false;
  const auth = currentSession(req);
  if (auth && auth.session.csrfHash) {
    const hash = sha256Hex(given);
    if (hash.length !== auth.session.csrfHash.length ||
        !crypto.timingSafeEqual(Buffer.from(hash),
          Buffer.from(auth.session.csrfHash))) return false;
  }
  return true;
}
function oauthHidden(params) {
  return Object.entries(params).map(([name, value]) =>
    '<input type="hidden" name="' + oauthEscape(name) + '" value="' +
    oauthEscape(value || '') + '">').join('');
}
function oauthLoginPage(req, res, params, client, error, status) {
  const headers = {};
  const csrf = oauthCsrfCookie(req, headers);
  const hidden = oauthHidden(params) +
    '<input type="hidden" name="csrf" value="' + csrf + '">';
  const errorHtml = error
    ? '<p class="error">' + oauthEscape(error) + '</p>' : '';
  return oauthHtml(res, status || 200, 'Sign in',
    '<h1>Sign in</h1><p>' + oauthEscape(client.name) +
    ' wants to sign you in with Hacko.</p>' + errorHtml +
    '<form method="post" action="/oauth/authorize">' + hidden +
    '<input type="hidden" name="action" value="login">' +
    '<label>Username<input name="username" autocomplete="username" ' +
    'autocapitalize="none" required value="' +
    oauthEscape(params.login_hint || '') + '"></label>' +
    '<label>Password<input name="password" type="password" ' +
    'autocomplete="current-password" required></label>' +
    '<label>Authenticator code, if set<input name="totp" ' +
    'inputmode="numeric" autocomplete="one-time-code"></label>' +
    '<div class="row"><button class="primary" type="submit">' +
    'Sign in</button></div></form>' +
    '<h1 style="margin-top:28px">Create account</h1>' +
    '<form method="post" action="/oauth/authorize">' + hidden +
    '<input type="hidden" name="action" value="signup">' +
    '<label>Username<input name="username" autocomplete="username" ' +
    'autocapitalize="none" required></label>' +
    '<label>Display name<input name="displayName" ' +
    'autocomplete="name"></label>' +
    '<label>Email<input name="email" type="email" ' +
    'autocomplete="email"></label>' +
    '<label>Password<input name="password" type="password" ' +
    'autocomplete="new-password" required></label>' +
    '<div class="row"><button class="secondary" type="submit">' +
    'Create account</button></div></form>' +
    '<p><a href="/">Back to log in</a></p>', headers,
    oauthPageTheme(req, null));
}
function oauthConsentPage(req, res, params, client, user) {
  const headers = {};
  const csrf = oauthCsrfCookie(req, headers);
  const labels = {
    openid: 'Sign you in',
    profile: 'See your username and display name',
    email: 'See your email address',
    offline_access: 'Stay signed in'
  };
  const scopes = params.scope.split(/\s+/).filter(Boolean);
  return oauthHtml(res, 200, 'Allow access',
    '<h1>Allow ' + oauthEscape(client.name) + '?</h1><p>Sign in as ' +
    oauthEscape(user.username) + '. This app can:</p><div class="scopes">' +
    scopes.map(s => '<p>' + oauthEscape(labels[s] || s) + '</p>').join('') +
    '</div><form method="post" action="/oauth/authorize">' +
    oauthHidden(params) +
    '<input type="hidden" name="csrf" value="' + csrf + '">' +
    '<div class="row"><button class="secondary" type="submit" ' +
    'name="action" value="deny">Deny</button>' +
    '<button class="primary" type="submit" name="action" ' +
    'value="consent">Allow</button></div></form>', headers,
    oauthPageTheme(req, user));
}
function oauthRedirect(res, location, cookies) {
  const headers = { Location: location, 'Cache-Control': 'no-store' };
  if (cookies && cookies.length) headers['Set-Cookie'] = cookies;
  res.writeHead(302, Object.assign(headers, SECURITY_HEADERS));
  return res.end();
}
function oauthRedirectWith(uri, fields) {
  const url = new URL(uri);
  for (const [k, v] of Object.entries(fields)) url.searchParams.set(k, v);
  return url.toString();
}
function oauthIssueCode(req, res, params, client, user, cookies) {
  const code = 'hacko_code_' + crypto.randomBytes(32).toString('base64url');
  setExtra('oauthcode:' + sha256Hex(code), {
    clientId: client.clientId, userId: user.id, issuer: oauthIssuer(req),
    redirectUri: params.redirect_uri,
    scopes: params.scope.split(/\s+/).filter(Boolean),
    nonce: params.nonce || '', challenge: params.code_challenge,
    authTime: Math.floor(Date.now() / 1000),
    expires: Date.now() + 300 * 1000, used: false,
    created: Date.now()
  });
  saveDb();
  audit('oauth_code_issued', 'ip=' + clientIp(req) +
    ' user=' + user.username + ' client=' + client.clientId);
  const fields = { code };
  if (params.state) fields.state = params.state;
  return oauthRedirect(res, oauthRedirectWith(params.redirect_uri, fields),
    cookies);
}
function oauthValidateAuthorize(req, params) {
  const issuer = oauthIssuer(req);
  const client = oauthLoadClient(params.client_id || '');
  if (!client || client.disabled)
    return { error: 'Client is not valid.', status: 400 };
  const allowed = client.builtin
    ? [issuer + '/api/auth/oidc/callback',
       requestOrigin(req) + '/api/auth/oidc/callback']
    : (client.redirectUris || []);
  if (!params.redirect_uri || !allowed.includes(params.redirect_uri))
    return { error: 'Redirect URI is not valid.', status: 400 };
  const fail = (error, description) => ({ client, oauthError: error, description });
  if (params.response_type !== 'code')
    return fail('unsupported_response_type', 'Only code is supported.');
  const scopes = String(params.scope || '').split(/\s+/).filter(Boolean);
  if (!scopes.includes('openid'))
    return fail('invalid_scope', 'The openid scope is required.');
  for (const scope of scopes) {
    if (!OAUTH_SCOPES.includes(scope) ||
        !(client.scopes || []).includes(scope))
      return fail('invalid_scope', 'Scope is not allowed.');
  }
  if (params.code_challenge_method !== 'S256' ||
      !/^[A-Za-z0-9_-]{43,128}$/.test(params.code_challenge || ''))
    return fail('invalid_request', 'PKCE S256 is required.');
  if ((params.state || '').length > 512 ||
      (params.nonce || '').length > 512)
    return fail('invalid_request', 'State or nonce is too long.');
  if (params.prompt &&
      !['login', 'consent', 'none', 'select_account']
        .includes(params.prompt))
    return fail('invalid_request', 'Prompt is not valid.');
  return { client, scopes };
}
function oauthAuthorizeError(res, params, check) {
  if (!check.client)
    return oauthErrorPage(res, check.status || 400, 'Sign in failed',
      check.error);
  const fields = {
    error: check.oauthError, error_description: check.description
  };
  if (params.state) fields.state = params.state;
  return oauthRedirect(res, oauthRedirectWith(params.redirect_uri, fields));
}
function oauthFormAuthenticate(req, form) {
  const ip = clientIp(req);
  const username = String(form.username || '').trim().toLowerCase();
  const password = String(form.password || '');
  if (form.action === 'signup') {
    if (!rateAllow('signup-ip:' + ip, 10, 3600, req))
      return { error: 'Too many attempts. Try again later.', status: 429 };
    if (!validUsernameValue(username))
      return { error: 'Username is not valid.', status: 400 };
    if (password.length < 8)
      return { error: 'Password must be at least 8 characters.', status: 400 };
    const email = String(form.email || '').trim();
    if (!validEmail(email))
      return { error: 'Email is not valid.', status: 400 };
    if (db.users.some(u => u.username === username))
      return { error: 'That username is taken.', status: 409 };
    const isFirst = !db.users.some(u => !u.bot);
    const inviteCode = form.inviteCode || form.invite || form.code;
    let invite = inviteCode ? findUsableInvite(inviteCode) : null;
    if (inviteOnlyEnabled() && !isFirst && !invite)
      return { error: inviteSignupError(inviteCode), status: 403 };
    const salt = crypto.randomBytes(16).toString('hex');
    const user = {
      id: makeId('u'), username,
      displayName: String(form.displayName || '').trim().slice(0, 40) ||
        username,
      status: '', salt, passHash: hashPassword(password, salt),
      bot: false, admin: isFirst, role: isFirst ? 'owner' : 'member',
      bio: '', timezone: '', dnd: false, statusEmoji: '', avatarColor: '',
      lastSeen: Date.now(), savedMessageIds: [], created: Date.now(),
      email, pronouns: '', links: [], presence: 'online',
      banned: false, timeoutUntil: 0, totpSecret: '', totpEnabled: false
    };
    db.users.push(user);
    if (invite) consumeInvite(invite, user.id);
    const cookies = startSession(req, user);
    if (!cookies.saved && !saveDb()) {
      rollbackSignup(user);
      return { error: 'Could not save your account. Try again.',
        status: 500 };
    }
    audit('signup', 'ip=' + ip + ' user=' + username + ' via=oauth');
    broadcast('user_joined', { user: publicUser(user) });
    return { user, cookies };
  }
  if (!rateAllow('auth-ip:' + ip, 30, 600, req))
    return { error: 'Too many attempts. Try again later.', status: 429 };
  const user = db.users.find(u => u.username === username && !u.bot);
  if (!user) {
    hashPassword(password, crypto.randomBytes(16).toString('hex'));
    return { error: 'Wrong username or password.', status: 401 };
  }
  const attempt = Buffer.from(hashPassword(password, user.salt), 'hex');
  const expected = Buffer.from(user.passHash, 'hex');
  if (attempt.length !== expected.length ||
      !crypto.timingSafeEqual(attempt, expected)) {
    recordLogin(user, ip, false, req.headers['user-agent']);
    saveDb();
    audit('login_failed', 'ip=' + ip + ' user=' + username + ' via=oauth');
    return { error: 'Wrong username or password.', status: 401 };
  }
  if (user.banned)
    return { error: 'This account is deactivated.', status: 403 };
  if (user.totpEnabled && !verifyTotp(user, form.totp || ''))
    return { error: 'Enter your authenticator code.', status: 401 };
  recordLogin(user, ip, true, req.headers['user-agent']);
  const cookies = startSession(req, user);
  audit('login', 'ip=' + ip + ' user=' + username + ' via=oauth');
  return { user, cookies };
}
async function handleOAuthProvider(req, res, url) {
  const route = url.pathname;
  const ip = clientIp(req);
  const issuer = oauthIssuer(req);
  oauthEnsureProvider();
  oauthCleanup();
  if (route === '/.well-known/openid-configuration') {
    if (req.method !== 'GET')
      return oauthError(res, 405, 'invalid_request', 'Method not allowed.');
    return sendJson(res, 200, {
      issuer,
      authorization_endpoint: issuer + '/oauth/authorize',
      token_endpoint: issuer + '/oauth/token',
      userinfo_endpoint: issuer + '/oauth/userinfo',
      jwks_uri: issuer + '/oauth/jwks',
      revocation_endpoint: issuer + '/oauth/revoke',
      introspection_endpoint: issuer + '/oauth/introspect',
      end_session_endpoint: issuer + '/oauth/end-session',
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      scopes_supported: OAUTH_SCOPES,
      claims_supported: ['sub', 'preferred_username', 'name', 'email',
        'email_verified', 'picture', 'role', 'admin', 'owner', 'groups',
        'auth_time', 'nonce', 'at_hash'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported:
        ['client_secret_basic', 'client_secret_post', 'none'],
      revocation_endpoint_auth_methods_supported:
        ['client_secret_basic', 'client_secret_post', 'none'],
      introspection_endpoint_auth_methods_supported:
        ['client_secret_basic', 'client_secret_post', 'none']
    });
  }
  if (route === '/oauth/jwks') {
    if (req.method !== 'GET')
      return oauthError(res, 405, 'invalid_request', 'Method not allowed.');
    return sendJson(res, 200, oauthJwks(),
      { 'Cache-Control': 'public, max-age=300' });
  }
  if (!rateAllow('oauth-ip:' + ip, 300, 600))
    return oauthError(res, 429, 'invalid_request',
      'Too many attempts. Try again later.');

  if (route === '/oauth/authorize') {
    if (req.method === 'GET') {
      const params = Object.fromEntries(url.searchParams.entries());
      const check = oauthValidateAuthorize(req, params);
      if (!check.client || check.oauthError)
        return oauthAuthorizeError(res, params, check);
      const auth = currentSession(req);
      const user = auth && !auth.user.banned ? auth.user : null;
      if (!user || params.prompt === 'login' ||
          params.prompt === 'select_account') {
        if (params.prompt === 'none' && !user) {
          const fields = { error: 'login_required',
            error_description: 'Sign in first.' };
          if (params.state) fields.state = params.state;
          return oauthRedirect(res,
            oauthRedirectWith(params.redirect_uri, fields));
        }
        return oauthLoginPage(req, res, params, check.client,
          auth && auth.user.banned
            ? 'This account is deactivated.' : '', 200);
      }
      if (check.client.builtin && params.prompt !== 'consent')
        return oauthIssueCode(req, res, params, check.client, user);
      if (params.prompt === 'none') {
        const fields = { error: 'consent_required',
          error_description: 'Consent is required.' };
        if (params.state) fields.state = params.state;
        return oauthRedirect(res,
          oauthRedirectWith(params.redirect_uri, fields));
      }
      return oauthConsentPage(req, res, params, check.client, user);
    }
    if (req.method === 'POST') {
      const form = await readForm(req);
      const params = {
        client_id: form.client_id || '',
        redirect_uri: form.redirect_uri || '',
        response_type: form.response_type || '',
        scope: form.scope || '', state: form.state || '',
        nonce: form.nonce || '',
        code_challenge: form.code_challenge || '',
        code_challenge_method: form.code_challenge_method || '',
        prompt: form.prompt || '', login_hint: form.login_hint || ''
      };
      const check = oauthValidateAuthorize(req, params);
      if (!check.client || check.oauthError)
        return oauthAuthorizeError(res, params, check);
      if (!oauthCheckFormCsrf(req, form)) {
        audit('oauth_csrf_rejected', 'ip=' + ip);
        return oauthErrorPage(res, 403, 'Sign in failed',
          'Invalid security token. Reload and try again.');
      }
      if (form.action === 'login' || form.action === 'signup') {
        const result = oauthFormAuthenticate(req, form);
        if (!result.user)
          return oauthLoginPage(req, res, params, check.client,
            result.error, result.status || 401);
        if (check.client.builtin)
          return oauthIssueCode(req, res, params, check.client,
            result.user, result.cookies);
        // Fresh session means a fresh CSRF token for the consent form.
        const csrfCookie = (result.cookies || [])
          .find(c => c.startsWith('hacko_csrf='));
        const csrf = csrfCookie
          ? csrfCookie.split(';')[0].split('=')[1] : '';
        const headers = {};
        const labels = {
          openid: 'Sign you in',
          profile: 'See your username and display name',
          email: 'See your email address',
          offline_access: 'Stay signed in'
        };
        const scopes = params.scope.split(/\s+/).filter(Boolean);
        headers['Set-Cookie'] = result.cookies;
        return oauthHtml(res, 200, 'Allow access',
          '<h1>Allow ' + oauthEscape(check.client.name) +
          '?</h1><p>Sign in as ' + oauthEscape(result.user.username) +
          '. This app can:</p><div class="scopes">' +
          scopes.map(s => '<p>' + oauthEscape(labels[s] || s) + '</p>')
            .join('') +
          '</div><form method="post" action="/oauth/authorize">' +
          oauthHidden(params) +
          '<input type="hidden" name="csrf" value="' + csrf + '">' +
          '<div class="row"><button class="secondary" type="submit" ' +
          'name="action" value="deny">Deny</button>' +
          '<button class="primary" type="submit" name="action" ' +
          'value="consent">Allow</button></div></form>', headers);
      }
      if (form.action === 'consent' || form.action === 'deny') {
        const auth = currentSession(req);
        if (!auth || auth.user.banned)
          return oauthLoginPage(req, res, params, check.client,
            'Sign in first.', 401);
        if (form.action === 'deny') {
          audit('oauth_consent_denied',
            'ip=' + ip + ' user=' + auth.user.username +
            ' client=' + check.client.clientId);
          const fields = { error: 'access_denied',
            error_description: 'The user denied access.' };
          if (params.state) fields.state = params.state;
          return oauthRedirect(res,
            oauthRedirectWith(params.redirect_uri, fields));
        }
        audit('oauth_consent_granted',
          'ip=' + ip + ' user=' + auth.user.username +
          ' client=' + check.client.clientId);
        return oauthIssueCode(req, res, params, check.client, auth.user);
      }
      return oauthErrorPage(res, 400, 'Sign in failed',
        'That sign in step is not valid. Try again.');
    }
    return oauthError(res, 405, 'invalid_request', 'Method not allowed.');
  }

  if (route === '/oauth/token') {
    if (req.method !== 'POST')
      return oauthError(res, 405, 'invalid_request', 'Method not allowed.');
    if (!rateAllow('oauth-token-ip:' + ip, 120, 600))
      return oauthError(res, 429, 'invalid_request',
        'Too many attempts. Try again later.');
    const form = await readForm(req);
    const client = oauthClientAuth(req, form);
    if (!client) {
      audit('oauth_client_auth_failed', 'ip=' + ip);
      return oauthError(res, 401, 'invalid_client',
        'Client authentication failed.');
    }
    if (form.grant_type === 'authorization_code') {
      const result = oauthExchangeCode(issuer, client, form.code || '',
        form.code_verifier || '', form.redirect_uri || '');
      if (!result.ok) {
        audit('oauth_token_rejected',
          'ip=' + ip + ' client=' + client.clientId);
        return oauthError(res, 400, 'invalid_grant',
          'Code is not valid.');
      }
      audit('oauth_token_issued',
        'ip=' + ip + ' client=' + client.clientId);
      return sendJson(res, 200, result.tokens,
        { 'Cache-Control': 'no-store', Pragma: 'no-cache' });
    }
    if (form.grant_type === 'refresh_token') {
      const key = 'oauthrefresh:' + sha256Hex(form.refresh_token || '');
      const record = getExtra(key, null);
      if (!record)
        return oauthError(res, 400, 'invalid_grant',
          'Refresh token is not valid.');
      if (record.used || record.revoked) {
        oauthRevokeFamily(record.family);
        audit('oauth_refresh_reuse',
          'ip=' + ip + ' client=' + client.clientId);
        return oauthError(res, 400, 'invalid_grant',
          'Refresh token was already used.');
      }
      if (record.clientId !== client.clientId ||
          record.expires <= Date.now() ||
          !(record.scopes || []).includes('offline_access')) {
        record.revoked = true;
        setExtra(key, record);
        saveDb();
        return oauthError(res, 400, 'invalid_grant',
          'Refresh token is not valid.');
      }
      let scopes = record.scopes;
      if (form.scope) {
        const wanted = String(form.scope).split(/\s+/).filter(Boolean);
        if (wanted.some(s => !record.scopes.includes(s)))
          return oauthError(res, 400, 'invalid_scope',
            'Scope is wider than the first grant.');
        scopes = wanted.includes('openid') ? wanted : ['openid', ...wanted];
      }
      const user = findUser(record.userId);
      if (!user || user.bot || user.banned)
        return oauthError(res, 400, 'invalid_grant',
          'Refresh token is not valid.');
      record.used = true;
      setExtra(key, record);
      const tokens = oauthIssueTokens(record.issuer || issuer, client,
        user, scopes, record.nonce, record.authTime, record.family);
      audit('oauth_refresh_issued',
        'ip=' + ip + ' user=' + user.username +
        ' client=' + client.clientId);
      return sendJson(res, 200, tokens,
        { 'Cache-Control': 'no-store', Pragma: 'no-cache' });
    }
    return oauthError(res, 400, 'unsupported_grant_type',
      'Grant type is not supported.');
  }

  if (route === '/oauth/userinfo') {
    let token = '';
    const auth = req.headers.authorization || '';
    const bearer = auth.match(/^Bearer\s+(.+)$/i);
    if (bearer) token = bearer[1].trim();
    if (!token && req.method === 'POST') {
      const form = await readForm(req);
      token = String(form.access_token || '');
    }
    if (!token)
      return oauthError(res, 401, 'invalid_token', 'Token is missing.');
    const record = getExtra('oauthaccess:' + sha256Hex(token), null);
    if (!record || record.revoked || record.expires <= Date.now())
      return oauthError(res, 401, 'invalid_token', 'Token is not valid.');
    const user = findUser(record.userId);
    if (!user || user.bot || user.banned)
      return oauthError(res, 401, 'invalid_token', 'Token is not valid.');
    return sendJson(res, 200, oauthClaims(user, record.scopes),
      { 'Cache-Control': 'no-store' });
  }

  if (route === '/oauth/introspect' || route === '/oauth/revoke') {
    if (req.method !== 'POST')
      return oauthError(res, 405, 'invalid_request', 'Method not allowed.');
    const form = await readForm(req);
    const client = oauthClientAuth(req, form);
    if (!client)
      return oauthError(res, 401, 'invalid_client',
        'Client authentication failed.');
    const token = String(form.token || '');
    const accessKey = 'oauthaccess:' + sha256Hex(token);
    const refreshKey = 'oauthrefresh:' + sha256Hex(token);
    const access = getExtra(accessKey, null);
    const refresh = getExtra(refreshKey, null);
    if (route === '/oauth/introspect') {
      const record = access || refresh;
      const active = !!record && !record.revoked && !record.used &&
        record.expires > Date.now() &&
        record.clientId === client.clientId;
      if (!active) return sendJson(res, 200, { active: false });
      const user = findUser(record.userId);
      return sendJson(res, 200, {
        active: true, client_id: record.clientId, sub: record.userId,
        username: user ? user.username : '',
        scope: (record.scopes || []).join(' '),
        iss: record.issuer || issuer,
        exp: Math.floor(record.expires / 1000),
        token_type: access ? 'Bearer' : 'refresh_token'
      });
    }
    if (access && access.clientId === client.clientId) {
      access.revoked = true;
      setExtra(accessKey, access);
      saveDb();
    }
    if (refresh && refresh.clientId === client.clientId)
      oauthRevokeFamily(refresh.family);
    audit('oauth_token_revoked',
      'ip=' + ip + ' client=' + client.clientId);
    return sendJson(res, 200, {},
      { 'Cache-Control': 'no-store', Pragma: 'no-cache' });
  }

  if (route === '/oauth/end-session' || route === '/oauth/logout') {
    const params = req.method === 'POST'
      ? await readForm(req)
      : Object.fromEntries(url.searchParams.entries());
    const auth = currentSession(req);
    let hintClaims = null;
    if (params.id_token_hint) {
      hintClaims = verifyOwnIdTokenHint(params.id_token_hint, issuer,
        params.client_id || '');
      if (!hintClaims || (auth && hintClaims.sub !== auth.user.id))
        return oauthErrorPage(res, 400, 'Sign out failed',
          'The id_token_hint is not valid.');
    }
    let redirect = String(params.post_logout_redirect_uri || '');
    if (redirect) {
      const origin = requestOrigin(req);
      let ok = [issuer, issuer + '/', origin, origin + '/']
        .includes(redirect);
      if (!ok) {
        for (const entry of listExtras('oauthclient:')) {
          const client = entry.value;
          const uris = client.builtin
            ? [issuer + '/api/auth/oidc/callback',
               origin + '/api/auth/oidc/callback']
            : (client.redirectUris || []);
          if (uris.includes(redirect)) { ok = true; break; }
        }
      }
      if (!ok)
        return oauthErrorPage(res, 400, 'Sign out failed',
          'Redirect URI is not valid.');
      if (params.state) {
        const target = new URL(redirect);
        target.searchParams.set('state', params.state);
        redirect = target.toString();
      }
    }
    if (req.method === 'GET' && auth && !hintClaims) {
      const headers = {};
      const csrf = oauthCsrfCookie(req, headers);
      return oauthHtml(res, 200, 'Sign out',
        '<h1>Sign out?</h1><p>Sign out of Hacko as ' +
        oauthEscape(auth.user.username) + '.</p>' +
        '<form method="post" action="/oauth/end-session">' +
        oauthHidden({
          post_logout_redirect_uri: params.post_logout_redirect_uri || '',
          state: params.state || ''
        }) +
        '<input type="hidden" name="csrf" value="' + csrf + '">' +
        '<div class="row"><button class="primary" type="submit">' +
        'Sign out</button></div></form>', headers);
    }
    if (req.method === 'POST' && !hintClaims &&
        !oauthCheckFormCsrf(req, params)) {
      audit('oauth_csrf_rejected', 'ip=' + ip);
      return oauthErrorPage(res, 403, 'Sign out failed',
        'Invalid security token. Reload and try again.');
    }
    if (params.refresh_token) {
      const record = getExtra(
        'oauthrefresh:' + sha256Hex(params.refresh_token), null);
      if (record && ((auth && record.userId === auth.user.id) ||
          (hintClaims && record.userId === hintClaims.sub)))
        oauthRevokeFamily(record.family);
    }
    if (auth) {
      delete db.sessions[auth.hash];
      saveDb();
      audit('oauth_end_session',
        'ip=' + ip + ' user=' + auth.user.username);
    }
    const secure = secureCookieSuffix(req);
    return oauthRedirect(res, redirect || '/', [
      'hacko_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0' + secure,
      'hacko_csrf=; Path=/; SameSite=Lax; Max-Age=0' + secure
    ]);
  }
  return oauthError(res, 404, 'invalid_request', 'Not found.');
}

function oauthValidRedirectUri(uri) {
  if (!uri || uri.length > 2048 || uri.includes('#') || uri.includes('*'))
    return false;
  try {
    const url = new URL(uri);
    if (url.protocol === 'https:') return true;
    return url.protocol === 'http:' &&
      ['localhost', '127.0.0.1', '::1'].includes(url.hostname);
  } catch (e) { return false; }
}
async function handleOAuthAdmin(req, res, url, user, method, route, parts) {
  const clientsRoute = route === '/api/admin/oauth/clients' ||
    route === '/api/admin/sso/clients';
  const clientRoute = parts.length === 5 && parts[1] === 'admin' &&
    parts[2] === 'oauth' && parts[3] === 'clients';
  const rotateRoute = parts.length === 6 && parts[1] === 'admin' &&
    parts[2] === 'oauth' && parts[3] === 'clients' &&
    parts[5] === 'rotate-secret';
  const keysRoute = route === '/api/admin/oauth/keys' ||
    route === '/api/admin/oauth/keys/rotate';
  if (!clientsRoute && !clientRoute && !rotateRoute && !keysRoute)
    return false;
  if (!isOwnerUser(user)) {
    sendError(res, 403, 'Workspace owner only.');
    return true;
  }
  oauthEnsureProvider();
  const issuer = oauthIssuer(req);
  if (keysRoute && method === 'GET') {
    const stored = oauthKeys();
    sendJson(res, 200, {
      issuer, activeKid: stored.activeKid,
      keys: stored.keys.map(k => ({
        kid: k.kid, alg: 'RS256', active: k.kid === stored.activeKid
      })),
      jwksUri: issuer + '/oauth/jwks'
    });
    return true;
  }
  if (route === '/api/admin/oauth/keys/rotate' && method === 'POST') {
    await readBody(req).catch(() => ({}));
    const stored = oauthKeys();
    const key = oauthMakeKey();
    stored.keys.push(key);
    if (stored.keys.length > 5) stored.keys = stored.keys.slice(-5);
    stored.activeKid = key.kid;
    setExtra('oauthsigningkey:main', stored);
    saveDb();
    audit('oauth_signing_key_rotated', 'user=' + user.username);
    sendJson(res, 200, { ok: true, activeKid: key.kid, kid: key.kid });
    return true;
  }
  if (clientsRoute && method === 'GET') {
    const clients = listExtras('oauthclient:')
      .map(e => oauthClientJson(e.value, issuer));
    sendJson(res, 200, {
      clients, issuer,
      discoveryUrl: issuer + '/.well-known/openid-configuration'
    });
    return true;
  }
  function readFields(client, body, creating) {
    if (body.name !== undefined) client.name = String(body.name).trim();
    if (!client.name || client.name.length > 80 ||
        !validText(client.name, 80)) return 'Client name is not valid.';
    const redirects = body.redirectUris !== undefined
      ? body.redirectUris : body.redirect_uris;
    if (redirects !== undefined || creating) {
      const list = Array.isArray(redirects)
        ? redirects : [redirects].filter(Boolean);
      client.redirectUris = [];
      for (const item of list) {
        const uri = String(item || '').trim();
        if (!oauthValidRedirectUri(uri))
          return 'Redirect URIs must be https, or http on localhost, ' +
            'with no fragment or wildcard.';
        if (!client.redirectUris.includes(uri))
          client.redirectUris.push(uri);
      }
      if (!client.redirectUris.length)
        return 'At least one redirect URI is required.';
    }
    const scopes = body.scopes !== undefined ? body.scopes : body.scope;
    if (scopes !== undefined || creating) {
      client.scopes = Array.isArray(scopes)
        ? scopes.map(String)
        : String(scopes || '').split(/\s+/).filter(Boolean);
      if (!client.scopes.length)
        client.scopes = ['openid', 'profile', 'email'];
      if (!client.scopes.includes('openid'))
        client.scopes.unshift('openid');
      if (client.scopes.some(s => !OAUTH_SCOPES.includes(s)))
        return 'Scope is not supported.';
    }
    if (body.public !== undefined) client.public = !!body.public;
    if (body.confidential !== undefined)
      client.public = !body.confidential;
    if (body.disabled !== undefined) client.disabled = !!body.disabled;
    return '';
  }
  if (clientsRoute && method === 'POST') {
    const body = await readBody(req);
    let clientId = String(body.clientId || body.client_id || '').trim();
    if (!clientId)
      clientId = 'hacko_' + crypto.randomBytes(8).toString('hex');
    if (!/^[A-Za-z0-9_.-]{3,80}$/.test(clientId) ||
        clientId === OAUTH_BUILTIN_CLIENT) {
      sendError(res, 400, 'Client ID is not valid.');
      return true;
    }
    if (oauthLoadClient(clientId)) {
      sendError(res, 409, 'That client ID is taken.');
      return true;
    }
    const client = {
      clientId, name: '', builtin: false, public: !!body.public,
      secretHash: '', redirectUris: [], scopes: [], disabled: false,
      created: Date.now(), updated: Date.now()
    };
    const error = readFields(client, body, true);
    if (error) { sendError(res, 400, error); return true; }
    let secret = '';
    if (!client.public) {
      secret = 'hacko_secret_' + crypto.randomBytes(32).toString('base64url');
      client.secretHash = sha256Hex(secret);
    }
    setExtra('oauthclient:' + clientId, client);
    saveDb();
    audit('oauth_client_created',
      'user=' + user.username + ' client=' + clientId);
    const out = {
      ok: true, client: oauthClientJson(client, issuer), clientId
    };
    if (secret) out.clientSecret = secret;
    sendJson(res, 201, out);
    return true;
  }
  const clientId = parts[4] || '';
  if (clientRoute && method === 'GET') {
    const client = oauthLoadClient(clientId);
    if (!client) { sendError(res, 404, 'Client not found.'); return true; }
    sendJson(res, 200, { client: oauthClientJson(client, issuer) });
    return true;
  }
  if (rotateRoute && method === 'POST') {
    await readBody(req).catch(() => ({}));
    if (clientId === OAUTH_BUILTIN_CLIENT) {
      sendError(res, 400, 'The built-in client has no secret.');
      return true;
    }
    const client = oauthLoadClient(clientId);
    if (!client) { sendError(res, 404, 'Client not found.'); return true; }
    const secret = 'hacko_secret_' +
      crypto.randomBytes(32).toString('base64url');
    client.public = false;
    client.secretHash = sha256Hex(secret);
    client.updated = Date.now();
    setExtra('oauthclient:' + clientId, client);
    saveDb();
    audit('oauth_client_secret_rotated',
      'user=' + user.username + ' client=' + clientId);
    sendJson(res, 200, {
      ok: true, client: oauthClientJson(client, issuer),
      clientId, clientSecret: secret
    });
    return true;
  }
  if (clientRoute && ['PATCH', 'PUT', 'POST'].includes(method)) {
    if (clientId === OAUTH_BUILTIN_CLIENT) {
      sendError(res, 400, 'The built-in client cannot be edited.');
      return true;
    }
    const client = oauthLoadClient(clientId);
    if (!client) { sendError(res, 404, 'Client not found.'); return true; }
    const body = await readBody(req);
    const wasPublic = !!client.public;
    const error = readFields(client, body, false);
    if (error) { sendError(res, 400, error); return true; }
    let secret = '';
    if (wasPublic && !client.public) {
      secret = 'hacko_secret_' + crypto.randomBytes(32).toString('base64url');
      client.secretHash = sha256Hex(secret);
    }
    if (client.public) client.secretHash = '';
    client.updated = Date.now();
    setExtra('oauthclient:' + clientId, client);
    saveDb();
    audit('oauth_client_updated',
      'user=' + user.username + ' client=' + clientId);
    const out = { ok: true, client: oauthClientJson(client, issuer) };
    if (secret) out.clientSecret = secret;
    sendJson(res, 200, out);
    return true;
  }
  if (clientRoute && method === 'DELETE') {
    if (clientId === OAUTH_BUILTIN_CLIENT) {
      sendError(res, 400, 'The built-in client cannot be deleted.');
      return true;
    }
    if (!oauthLoadClient(clientId)) {
      sendError(res, 404, 'Client not found.');
      return true;
    }
    setExtra('oauthclient:' + clientId, null);
    for (const prefix of ['oauthcode:', 'oauthaccess:', 'oauthrefresh:']) {
      for (const entry of listExtras(prefix)) {
        if (entry.value && entry.value.clientId === clientId)
          setExtra(entry.key, null);
      }
    }
    saveDb();
    audit('oauth_client_deleted',
      'user=' + user.username + ' client=' + clientId);
    sendJson(res, 200, { ok: true });
    return true;
  }
  sendError(res, 405, 'Method not allowed.');
  return true;
}

async function handleOidcPublic(req, res, url) {
  const route = url.pathname;
  const cfg = oidcConfig() || {};
  const mode = oidcMode(oidcConfig());
  const builtin = mode === 'builtin';
  const enabled = builtin ||
    (mode === 'external' && !!(cfg.enabled && cfg.issuer && cfg.clientId));
  if (route === '/api/auth/oidc/config' ||
      route === '/api/auth/sso/config' || route === '/api/oidc/config') {
    const label = cfg.label || cfg.providerName ||
      (builtin ? 'Hacko SSO' : 'SSO');
    return sendJson(res, 200, {
      enabled, mode, builtin, configured: !!oidcConfig(),
      providerName: label, label,
      issuer: builtin ? oauthIssuer(req) : (cfg.issuer || ''),
      startUrl: enabled ? '/api/auth/oidc/start' : '',
      loginSupported: true
    });
  }
  if (req.method !== 'GET')
    return oidcFailStatus(req, res, 405, 'Method not allowed.');
  const ip = clientIp(req);
  if (!rateAllow('oidc-ip:' + ip, 60, 600))
    return oidcFailStatus(req, res, 429,
      'Too many attempts. Try again later.');
  if (!enabled)
    return oidcFailStatus(req, res, 404, 'SSO is not enabled.');
  let discovery;
  try {
    if (builtin) {
      oauthEnsureProvider();
      const issuer = oauthIssuer(req);
      discovery = {
        issuer,
        authorization_endpoint: issuer + '/oauth/authorize',
        token_endpoint: issuer + '/oauth/token',
        jwks_uri: issuer + '/oauth/jwks'
      };
    } else {
      discovery = await oidcDiscover(cfg);
    }
  } catch (e) {
    audit('oidc_discovery_failed', 'ip=' + ip);
    return oidcFail(res, 'Sign in failed at the provider.');
  }
  if (route === '/api/auth/oidc/start') {
    const linkIntent = ['1', 'true', 'yes'].includes(String(
      url.searchParams.get('link') || url.searchParams.get('intent') || '')
      .toLowerCase()) ||
      url.searchParams.get('intent') === 'link';
    const authForLink = linkIntent ? currentSession(req) : null;
    if (linkIntent && (!authForLink || authForLink.user.banned ||
        authForLink.user.bot))
      return sendError(res, 401,
        'Sign in with your password first, then link SSO.');
    const state = crypto.randomBytes(24).toString('hex');
    if (linkIntent) {
      // Link intent lives server-side, bound to this session and to
      // the one state value. A forged link cookie cannot create it.
      setExtra('oidclink:' + sha256Hex(state), {
        userId: authForLink.user.id, sessionHash: authForLink.hash,
        expires: Date.now() + 10 * 60 * 1000
      });
      authForLink.session.oidcLink = {
        stateHash: sha256Hex(state), userId: authForLink.user.id
      };
      saveDb();
    }
    const nonce = crypto.randomBytes(24).toString('hex');
    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256')
      .update(verifier).digest('base64url');
    const redirectUri = oidcRedirectUri(req, cfg);
    const scope = builtin
      ? 'openid email profile offline_access'
      : (Array.isArray(cfg.scopes) ? cfg.scopes.join(' ')
        : String(cfg.scopes || 'openid email profile'));
    const params = new URLSearchParams({
      response_type: 'code',
      client_id: builtin ? OAUTH_BUILTIN_CLIENT : cfg.clientId,
      redirect_uri: redirectUri,
      scope: scope.includes('openid') ? scope : 'openid ' + scope,
      state, nonce, code_challenge: challenge,
      code_challenge_method: 'S256'
    });
    const cookie = (name, value) => name + '=' + value +
      '; Path=/api/auth/oidc; SameSite=Lax; HttpOnly; Max-Age=600' +
      secureCookieSuffix(req);
    audit('oidc_start', 'ip=' + ip);
    // Built-in provider is this same server. Stay on the origin the
    // browser used so session and state cookies are sent, even when
    // HACKO_PUBLIC_URL names a different (older tunnel) host.
    const authorizeUrl = builtin
      ? requestOrigin(req) + '/oauth/authorize'
      : discovery.authorization_endpoint;
    res.writeHead(302, Object.assign({
      Location: authorizeUrl +
        (authorizeUrl.includes('?') ? '&' : '?') +
        params.toString(),
      'Cache-Control': 'no-store',
      'Set-Cookie': [
        cookie('hacko_oidc_state', state),
        cookie('hacko_oidc_nonce', nonce),
        cookie('hacko_oidc_verifier', verifier),
        cookie('hacko_oidc_redirect',
          Buffer.from(redirectUri).toString('base64url'))
      ]
    }, SECURITY_HEADERS));
    return res.end();
  }
  if (route !== '/api/auth/oidc/callback')
    return oidcFailStatus(req, res, 404, 'Not found.');
  const cookies = parseCookies(req);
  const code = url.searchParams.get('code') || '';
  const state = url.searchParams.get('state') || '';
  if (url.searchParams.get('error'))
    return oidcFail(res, 'Sign in was cancelled or refused.');
  const stateOk = state && cookies.hacko_oidc_state &&
    state.length === cookies.hacko_oidc_state.length &&
    crypto.timingSafeEqual(Buffer.from(state),
      Buffer.from(cookies.hacko_oidc_state));
  if (!code || code.length > 2048 || !stateOk ||
      !cookies.hacko_oidc_nonce || !cookies.hacko_oidc_verifier) {
    audit('oidc_state_mismatch', 'ip=' + ip);
    return oidcFail(res, 'Sign in failed. Try again.');
  }
  let redirectUri = oidcRedirectUri(req, cfg);
  try {
    const saved = Buffer.from(cookies.hacko_oidc_redirect || '',
      'base64url').toString('utf8');
    if (saved) redirectUri = saved;
  } catch (e) {}
  const form = new URLSearchParams({
    grant_type: 'authorization_code', code,
    redirect_uri: redirectUri,
    code_verifier: cookies.hacko_oidc_verifier
  });
  const headers = {
    Accept: 'application/json',
    'Content-Type': 'application/x-www-form-urlencoded'
  };
  if (cfg.clientSecret) {
    headers.Authorization = 'Basic ' + Buffer.from(
      encodeURIComponent(cfg.clientId) + ':' +
      encodeURIComponent(cfg.clientSecret)).toString('base64');
  } else {
    form.set('client_id', cfg.clientId);
  }
  let claims;
  try {
    if (builtin) {
      const client = oauthLoadClient(OAUTH_BUILTIN_CLIENT);
      const result = oauthExchangeCode(discovery.issuer, client, code,
        cookies.hacko_oidc_verifier, redirectUri);
      if (!result.ok) throw new Error('token failed');
      const parts = result.tokens.id_token.split('.');
      const header = b64UrlJson(parts[0]);
      const jwk = oauthJwks().keys.find(k => k.kid === header.kid);
      if (!jwk || header.alg !== 'RS256') throw new Error('bad key');
      const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
      const verified = crypto.verify('RSA-SHA256',
        Buffer.from(parts[0] + '.' + parts[1]), key,
        Buffer.from(parts[2], 'base64url'));
      if (!verified) throw new Error('bad signature');
      claims = b64UrlJson(parts[1]);
    } else {
    const tokenRes = await fetch(discovery.token_endpoint, {
      method: 'POST', headers, body: form.toString(),
      redirect: 'manual', signal: AbortSignal.timeout(10000)
    });
    if (!tokenRes.ok) throw new Error('token failed');
    const tokenDoc = await tokenRes.json();
    const idToken = String(tokenDoc.id_token || '');
    const parts = idToken.split('.');
    if (parts.length !== 3 || idToken.length > 16384)
      throw new Error('bad id token');
    const header = b64UrlJson(parts[0]);
    if (header.alg !== 'RS256') throw new Error('bad alg');
    const jwksRes = await fetch(discovery.jwks_uri, {
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(10000)
    });
    if (!jwksRes.ok) throw new Error('jwks failed');
    const jwks = await jwksRes.json();
    const jwk = (jwks.keys || []).find(k =>
      k.kty === 'RSA' && (!header.kid || k.kid === header.kid));
    if (!jwk) throw new Error('provider key was not found');
    const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    const verified = crypto.verify('RSA-SHA256',
      Buffer.from(parts[0] + '.' + parts[1]),
      key, Buffer.from(parts[2], 'base64url'));
    if (!verified) throw new Error('bad signature');
    claims = b64UrlJson(parts[1]);
    }
  } catch (e) {
    audit('oidc_verify_failed', 'ip=' + ip);
    return oidcFail(res, 'Sign in failed at the provider.');
  }
  const issuer = builtin ? discovery.issuer
    : String(cfg.issuer || '').replace(/\/+$/, '');
  const expectedAud = builtin ? OAUTH_BUILTIN_CLIENT : cfg.clientId;
  const nowSec = Math.floor(Date.now() / 1000);
  const audOk = claims.aud === expectedAud ||
    (Array.isArray(claims.aud) && claims.aud.includes(expectedAud));
  if (String(claims.iss || '').replace(/\/+$/, '') !== issuer || !audOk ||
      !claims.sub || !claims.exp || claims.exp <= nowSec ||
      claims.nonce !== cookies.hacko_oidc_nonce) {
    audit('oidc_verify_failed', 'ip=' + ip);
    return oidcFail(res, 'Sign in failed. Try again.');
  }
  const email = validEmail(String(claims.email || '').trim())
    ? String(claims.email || '').trim() : '';
  const emailVerified = claims.email_verified === true;
  let displayName = String(claims.name || '').trim();
  if (displayName.length > 40 || !validText(displayName, 40))
    displayName = '';
  const identityKey = 'oidcidentity:' +
    sha256Hex(issuer + '|' + claims.sub);
  let user = null;
  const identity = getExtra(identityKey, null);
  if (identity && identity.userId) user = findUser(identity.userId);
  // Signed-in link flow: intent was stored server-side at start and is
  // bound to that session. It links this identity to that account and
  // to no other.
  const linkRecord = getExtra('oidclink:' + sha256Hex(state), null);
  if (linkRecord) {
    setExtra('oidclink:' + sha256Hex(state), null);
    const auth = currentSession(req);
    if (!auth || auth.hash !== linkRecord.sessionHash ||
        auth.user.id !== linkRecord.userId ||
        !linkRecord.expires || linkRecord.expires < Date.now())
      return sendError(res, 403,
        'Sign in with your password first, then link SSO.');
    if (user && user.id !== auth.user.id)
      return oidcFailStatus(req, res, 403,
        'That SSO account is already linked to another user.');
    if (email && emailVerified) {
      const match = db.users.find(u => !u.bot && u.email &&
        u.email.toLowerCase() === email.toLowerCase());
      if (match && match.id !== auth.user.id &&
          (isAdmin(match) || isOwnerUser(match)))
        return oidcFailStatus(req, res, 403,
          'Sign in with your password first, then link SSO.');
    }
    user = auth.user;
  }
  // Built-in provider: sub is the Hacko user id itself, already
  // authenticated by password in the authorize step.
  if (!user && builtin) user = findUser(String(claims.sub));
  if (!user && email && emailVerified) {
    const match = db.users.find(u => !u.bot && u.email &&
      u.email.toLowerCase() === email.toLowerCase());
    // Never auto-link an admin or the owner by email claim alone, and
    // never create a duplicate member for their email either.
    if (match && (isAdmin(match) || isOwnerUser(match)))
      return sendError(res, 403,
        'Sign in with your password first, then link SSO.');
    if (match) user = match;
  }
  if (user && user.bot) user = null;
  if (user && user.banned)
    return oidcFail(res, 'This account is deactivated.');
  let createdUser = false;
  if (!user) {
    if (inviteOnlyEnabled() && db.users.some(u => !u.bot))
      return oidcFail(res, INVITE_ONLY_ERROR);
    let base = sanitizeSsoUsername(claims.preferred_username);
    if (!validUsernameValue(base) && email && emailVerified)
      base = sanitizeSsoUsername(email.slice(0, email.indexOf('@')));
    if (!validUsernameValue(base)) base = sanitizeSsoUsername(displayName);
    if (!validUsernameValue(base)) base = 'user';
    let username = base;
    for (let attempt = 0; attempt < 100; attempt++) {
      if (!db.users.some(u => u.username === username)) break;
      const suffix = attempt === 0
        ? String(2 + (Date.now() % 97))
        : crypto.randomBytes(2).toString('hex');
      username = base.slice(0, 24 - suffix.length) + suffix;
    }
    const salt = crypto.randomBytes(16).toString('hex');
    const isFirst = !db.users.some(u => !u.bot);
    user = {
      id: makeId('u'), username,
      displayName: displayName || username,
      status: '', salt,
      passHash: hashPassword(
        crypto.randomBytes(32).toString('hex'), salt),
      bot: false, admin: isFirst, role: isFirst ? 'owner' : 'member',
      bio: '', timezone: '', dnd: false, statusEmoji: '', avatarColor: '',
      lastSeen: Date.now(), savedMessageIds: [], created: Date.now(),
      email: emailVerified ? email : '', pronouns: '', links: [],
      presence: 'online',
      banned: false, timeoutUntil: 0, totpSecret: '', totpEnabled: false
    };
    db.users.push(user);
    createdUser = true;
  }
  if (!user.email && email && emailVerified) user.email = email;
  if (displayName && user.displayName === user.username)
    user.displayName = displayName;
  user.lastSeen = Date.now();
  setExtra(identityKey, {
    userId: user.id, iss: issuer, sub: String(claims.sub), email
  });
  recordLogin(user, ip, true, req.headers['user-agent']);
  const sessionCookies = startSession(req, user);
  audit(createdUser ? 'oidc_signup' : 'oidc_login',
    'ip=' + ip + ' user=' + user.username);
  if (createdUser) broadcast('user_joined', { user: publicUser(user) });
  const clear = (name) => name +
    '=; Path=/api/auth/oidc; SameSite=Lax; HttpOnly; Max-Age=0' +
    secureCookieSuffix(req);
  res.writeHead(302, Object.assign({
    Location: '/', 'Cache-Control': 'no-store',
    'Set-Cookie': sessionCookies.concat([
      clear('hacko_oidc_state'), clear('hacko_oidc_nonce'),
      clear('hacko_oidc_verifier'), clear('hacko_oidc_redirect')
    ])
  }, SECURITY_HEADERS));
  return res.end();
}

async function handleScim(req, res, url, scimPath) {
  const method = req.method;
  const parts = scimPath.split('/').filter(Boolean);
  const ip = clientIp(req);
  if (!rateAllow('scim-ip:' + ip, 300, 60))
    return scimError(res, 429, 'Slow down a bit.');
  const stored = getExtra('scim:token', null);
  const authz = req.headers.authorization || '';
  const given = authz.match(/^Bearer\s+(.+)$/i);
  let tokenOk = false;
  if (stored && stored.tokenHash && given) {
    const hash = Buffer.from(sha256Hex(given[1].trim()), 'hex');
    const expected = Buffer.from(stored.tokenHash, 'hex');
    tokenOk = hash.length === expected.length &&
      crypto.timingSafeEqual(hash, expected);
  }
  if (!tokenOk) {
    audit('scim_bad_token', 'ip=' + ip);
    return scimError(res, 401, 'A valid SCIM bearer token is required.');
  }
  const userSchema = 'urn:ietf:params:scim:schemas:core:2.0:User';
  if (parts.length === 1 && parts[0] === 'ServiceProviderConfig' &&
      method === 'GET') {
    return scimSend(res, 200, {
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig'],
      patch: { supported: true },
      bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
      filter: { supported: true, maxResults: 200 },
      changePassword: { supported: true },
      sort: { supported: false },
      etag: { supported: false },
      authenticationSchemes: [{
        type: 'oauthbearertoken', name: 'OAuth Bearer Token',
        description: 'Bearer token set by a Hacko admin'
      }]
    });
  }
  if (parts.length === 1 &&
      (parts[0] === 'ResourceTypes' || parts[0] === 'Schemas') &&
      method === 'GET') {
    const resources = parts[0] === 'ResourceTypes' ? [{
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'],
      id: 'User', name: 'User', endpoint: '/Users', schema: userSchema,
      meta: { resourceType: 'ResourceType', location: '/scim/v2/ResourceTypes/User' }
    }] : [{
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:Schema'],
      id: userSchema, name: 'User',
      description: 'Hacko user',
      attributes: [
        { name: 'userName', type: 'string', required: true },
        { name: 'displayName', type: 'string', required: false },
        { name: 'emails', type: 'complex', multiValued: true, required: false },
        { name: 'active', type: 'boolean', required: false },
        { name: 'password', type: 'string', required: false,
          mutability: 'writeOnly', returned: 'never' }
      ],
      meta: { resourceType: 'Schema', location: '/scim/v2/Schemas/' + userSchema }
    }];
    return scimSend(res, 200, {
      schemas: ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
      totalResults: resources.length, startIndex: 1,
      itemsPerPage: resources.length, Resources: resources
    });
  }
  if (parts[0] === 'Groups') {
    const memberIdsFrom = (value) => {
      if (!Array.isArray(value)) return null;
      const ids = [];
      for (const entry of value) {
        const id = typeof entry === 'string' ? entry
          : (entry && entry.value);
        if (!id || typeof id !== 'string') return null;
        const member = db.users.find(u => u.id === id && !u.bot);
        if (!member) return null;
        if (!ids.includes(id)) ids.push(id);
      }
      return ids;
    };
    if (parts.length === 1 && method === 'GET') {
      let groups = scimGroups();
      const filter = url.searchParams.get('filter') || '';
      const match = filter.match(/displayName\s+eq\s+"([^"]*)"/i);
      if (match)
        groups = groups.filter(g =>
          (g.displayName || '').toLowerCase() ===
            match[1].trim().toLowerCase());
      else if (filter)
        return scimError(res, 400,
          'Only a displayName eq filter is supported.', 'invalidFilter');
      const total = groups.length;
      const startIndex = Math.max(1,
        Math.floor(Number(url.searchParams.get('startIndex') || 1)) || 1);
      const count = Math.max(0, Math.min(200,
        Math.floor(Number(url.searchParams.get('count') || 100)) || 100));
      const page = groups.slice(startIndex - 1, startIndex - 1 + count);
      return scimSend(res, 200, {
        schemas: ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
        totalResults: total, startIndex, itemsPerPage: page.length,
        Resources: page.map(scimGroupJson)
      });
    }
    if (parts.length === 1 && method === 'POST') {
      const body = await readBody(req);
      const displayName = String(body.displayName || '').trim();
      if (!displayName || displayName.length > 120 ||
          !validText(displayName, 120))
        return scimError(res, 400, 'displayName is not valid.',
          'invalidValue');
      const members = body.members === undefined ? []
        : memberIdsFrom(body.members);
      if (!members)
        return scimError(res, 400, 'members are not valid.', 'invalidValue');
      const group = {
        id: makeId('g'), displayName,
        externalId: String(body.externalId || '').slice(0, 200),
        members, created: Date.now(), updated: Date.now()
      };
      setExtra('scimgroup:' + group.id, group);
      syncScimUserGroup(group);
      saveDb();
      audit('scim_group_created', 'group=' + displayName);
      return scimSend(res, 201, scimGroupJson(group));
    }
    const group = scimGroups().find(g => g.id === parts[1]);
    if (parts.length !== 2 || !group)
      return scimError(res, 404, 'Group not found.');
    if (method === 'GET') return scimSend(res, 200, scimGroupJson(group));
    if (method === 'DELETE') {
      setExtra('scimgroup:' + group.id, null);
      db.slackExtras = (db.slackExtras || []).filter(e =>
        !(e.kind === 'user_group' && e.data &&
          e.data.scimGroupId === group.id));
      saveDb();
      audit('scim_group_deleted', 'group=' + (group.displayName || ''));
      res.writeHead(204, SECURITY_HEADERS);
      return res.end();
    }
    if (method === 'PUT' || method === 'PATCH') {
      const body = await readBody(req);
      const applyGroup = (fields) => {
        if (fields.displayName !== undefined) {
          const displayName = String(fields.displayName || '').trim();
          if (!displayName || displayName.length > 120) return false;
          group.displayName = displayName;
        }
        if (fields.externalId !== undefined)
          group.externalId = String(fields.externalId).slice(0, 200);
        if (fields.members !== undefined) {
          const members = memberIdsFrom(fields.members);
          if (!members) return false;
          group.members = members;
        }
        return true;
      };
      let ok = true;
      if (Array.isArray(body.Operations)) {
        for (const op of body.Operations) {
          if (!op) continue;
          const kind = String(op.op || '').toLowerCase();
          if (kind === 'remove' && op.path &&
              String(op.path).startsWith('members')) {
            const ids = memberIdsFrom(Array.isArray(op.value)
              ? op.value : [op.value]) || [];
            group.members = (group.members || [])
              .filter(id => !ids.includes(id));
          } else if (kind === 'add' && op.path === 'members') {
            const ids = memberIdsFrom(op.value);
            if (!ids) ok = false;
            else group.members = [...new Set(
              (group.members || []).concat(ids))];
          } else if (['replace', 'add'].includes(kind)) {
            if (!op.path && op.value && typeof op.value === 'object') {
              if (!applyGroup(op.value)) ok = false;
            } else if (op.path) {
              const fields = {};
              fields[String(op.path).split('.').pop()] = op.value;
              if (!applyGroup(fields)) ok = false;
            }
          }
        }
      } else if (!applyGroup(body)) {
        ok = false;
      }
      if (!ok)
        return scimError(res, 400, 'Group fields are not valid.',
          'invalidValue');
      group.updated = Date.now();
      setExtra('scimgroup:' + group.id, group);
      syncScimUserGroup(group);
      saveDb();
      audit('scim_group_updated', 'group=' + (group.displayName || ''));
      return scimSend(res, 200, scimGroupJson(group));
    }
    return scimError(res, 405, 'Method not allowed.');
  }
  if (parts[0] !== 'Users' || parts.length > 2)
    return scimError(res, 404, 'Not found.');
  const setActive = (target, active) => {
    target.banned = !active;
    if (!active) revokeUserCredentials(target.id);
  };
  // SCIM must never take over an admin or the owner: no password,
  // email or userName change, and no deactivation. Same-value fields
  // in a replace are fine.
  const scimProtectedBlock = (target, fields) => {
    if (!isAdmin(target) && !isOwnerUser(target)) return false;
    if (fields.password !== undefined &&
        String(fields.password || '')) return true;
    const email = fields.email !== undefined ? fields.email
      : (Array.isArray(fields.emails) && fields.emails[0]
        ? fields.emails[0].value : undefined);
    if (email !== undefined &&
        String(email || '').trim().toLowerCase() !==
          String(target.email || '').toLowerCase()) return true;
    if (fields.userName !== undefined) {
      const raw = String(fields.userName || '').trim();
      const candidate = sanitizeSsoUsername(raw.includes('@')
        ? raw.slice(0, raw.indexOf('@')) : raw);
      const stored = scimUserData(target.id).userName || '';
      if (candidate !== target.username && raw !== stored) return true;
    }
    if (fields.active !== undefined && !fields.active) return true;
    return false;
  };
  const applyFields = (target, fields) => {
    const nameField = fields.name && typeof fields.name === 'object'
      ? (fields.name.formatted ||
         [fields.name.givenName, fields.name.familyName]
           .filter(Boolean).join(' '))
      : undefined;
    if (fields.displayName !== undefined || nameField !== undefined) {
      const displayName = String(
        fields.displayName !== undefined ? fields.displayName
          : nameField || '').trim();
      if (!displayName || displayName.length > 40) return false;
      target.displayName = displayName;
    }
    const email = fields.email !== undefined ? fields.email
      : (Array.isArray(fields.emails) && fields.emails[0]
        ? fields.emails[0].value : undefined);
    if (email !== undefined) {
      const clean = String(email || '').trim();
      if (!validEmail(clean)) return false;
      if (db.users.some(u => u.id !== target.id && u.email &&
          u.email.toLowerCase() === clean.toLowerCase())) return false;
      target.email = clean;
    }
    if (fields.active !== undefined) {
      if (!fields.active && (isOwnerUser(target) || isAdmin(target)))
        return false;
      setActive(target, !!fields.active);
    }
    if (fields.password !== undefined) {
      const password = String(fields.password || '');
      if (password.length < 8) return false;
      target.salt = crypto.randomBytes(16).toString('hex');
      target.passHash = hashPassword(password, target.salt);
      // A provisioned password reset kills every existing credential
      // and the old authenticator, so neither can be used after it.
      revokeUserCredentials(target.id, { clearTotp: true });
    }
    if (fields.externalId !== undefined) {
      const data = scimUserData(target.id);
      data.externalId = String(fields.externalId).slice(0, 200);
      setExtra('scimuser:' + target.id, data);
    }
    return true;
  };
  if (parts.length === 1 && method === 'GET') {
    let users = db.users.filter(u => !u.bot);
    const filter = url.searchParams.get('filter') || '';
    const match = filter.match(/userName\s+eq\s+"([^"]*)"/i) ||
      filter.match(/userName\s+eq\s+(\S+)/i);
    if (match) {
      const wanted = match[1].trim().toLowerCase();
      users = users.filter(u => u.username === wanted ||
        (scimUserData(u.id).userName || '').toLowerCase() === wanted);
    } else if (filter) {
      return scimError(res, 400, 'Only a userName eq filter is supported.',
        'invalidFilter');
    }
    const total = users.length;
    const startIndex = Math.max(1,
      Math.floor(Number(url.searchParams.get('startIndex') || 1)) || 1);
    const count = Math.max(0, Math.min(200,
      Math.floor(Number(url.searchParams.get('count') || 100)) || 100));
    const page = users.slice(startIndex - 1, startIndex - 1 + count);
    return scimSend(res, 200, {
      schemas: ['urn:ietf:params:scim:api:messages:2.0:ListResponse'],
      totalResults: total, startIndex,
      itemsPerPage: page.length,
      Resources: page.map(scimUserJson)
    });
  }
  if (parts.length === 1 && method === 'POST') {
    const body = await readBody(req);
    const rawUserName = String(body.userName || '').trim();
    if (!rawUserName || rawUserName.length > 120 ||
        !validText(rawUserName, 120))
      return scimError(res, 400, 'userName is not valid.', 'invalidValue');
    let candidate = sanitizeSsoUsername(rawUserName.includes('@')
      ? rawUserName.slice(0, rawUserName.indexOf('@')) : rawUserName);
    if (!validUsernameValue(candidate)) candidate = 'user';
    let username = candidate;
    for (let attempt = 0; attempt < 100; attempt++) {
      if (!db.users.some(u => u.username === username)) break;
      const suffix = String(attempt + 2);
      const stem = candidate.slice(0, 24 - suffix.length);
      username = stem + suffix;
    }
    const password = body.password !== undefined
      ? String(body.password || '')
      : crypto.randomBytes(32).toString('hex');
    if (password.length < 8)
      return scimError(res, 400, 'password is too short.', 'invalidValue');
    const salt = crypto.randomBytes(16).toString('hex');
    const passHash = await hashPasswordAsync(password, salt);
    if (db.users.some(u => u.username === username))
      return sendError(res, 409, 'That username is taken.');
    const user = {
      id: makeId('u'), username,
      displayName: String(body.displayName || '').trim() || username,
      status: '', salt, passHash,
      bot: false, admin: false, role: 'member',
      bio: '', timezone: '', dnd: false, statusEmoji: '', avatarColor: '',
      lastSeen: 0, savedMessageIds: [], created: Date.now(),
      email: '', pronouns: '', links: [], presence: 'offline',
      banned: false, timeoutUntil: 0, totpSecret: '', totpEnabled: false
    };
    if (user.displayName.length > 40)
      return scimError(res, 400, 'displayName is not valid.', 'invalidValue');
    if (!user.email && rawUserName.includes('@') &&
        validEmail(rawUserName))
      user.email = rawUserName;
    db.users.push(user);
    setExtra('scimuser:' + user.id, { userName: rawUserName });
    if (!applyFields(user, body)) {
      db.users = db.users.filter(u => u.id !== user.id);
      return scimError(res, 400, 'User fields are not valid.', 'invalidValue');
    }
    if (!saveDb()) {
      rollbackSignup(user);
      return scimError(res, 500, 'Could not save the user.');
    }
    audit('scim_user_created', 'user=' + username);
    broadcast('user_joined', { user: publicUser(user) });
    return scimSend(res, 201, scimUserJson(user));
  }
  const target = db.users.find(u => u.id === parts[1] && !u.bot);
  if (!target) return scimError(res, 404, 'User not found.');
  if (method === 'GET') return scimSend(res, 200, scimUserJson(target));
  if (method === 'DELETE') {
    if (isOwnerUser(target) || isAdmin(target))
      return scimError(res, 403,
        'Admins and the workspace owner cannot be deactivated by SCIM.');
    setActive(target, false);
    saveDb();
    audit('scim_user_deactivated', 'user=' + target.username);
    broadcast('user_updated', { user: publicUser(target) });
    res.writeHead(204, SECURITY_HEADERS);
    return res.end();
  }
  if (method === 'PUT' || method === 'PATCH') {
    const body = await readBody(req);
    const fields = {};
    if (Array.isArray(body.Operations)) {
      for (const op of body.Operations) {
        if (!op || !['replace', 'add'].includes(
          String(op.op || '').toLowerCase())) continue;
        if (!op.path && op.value && typeof op.value === 'object')
          Object.assign(fields, op.value);
        else if (op.path)
          fields[String(op.path).split('.').pop()] = op.value;
      }
    } else {
      Object.assign(fields, body);
    }
    if (scimProtectedBlock(target, fields))
      return scimError(res, 403,
        'SCIM cannot change an admin or owner password, email, ' +
        'userName or active state.');
    if (fields.userName !== undefined) {
      const rawUserName = String(fields.userName || '').trim();
      if (!rawUserName || rawUserName.length > 120 ||
          !validText(rawUserName, 120))
        return scimError(res, 400, 'userName is not valid.', 'invalidValue');
      const username = sanitizeSsoUsername(rawUserName.includes('@')
        ? rawUserName.slice(0, rawUserName.indexOf('@')) : rawUserName);
      if (!validUsernameValue(username))
        return scimError(res, 400, 'userName is not valid.', 'invalidValue');
      if (username !== target.username &&
          db.users.some(u => u.username === username))
        return scimError(res, 409, 'That userName is taken.', 'uniqueness');
      target.username = username;
      const data = scimUserData(target.id);
      data.userName = rawUserName;
      setExtra('scimuser:' + target.id, data);
    }
    if (!applyFields(target, fields))
      return scimError(res, 400, 'User fields are not valid.', 'invalidValue');
    saveDb();
    audit('scim_user_updated', 'user=' + target.username);
    broadcast('user_updated', { user: publicUser(target) });
    return scimSend(res, 200, scimUserJson(target));
  }
  return scimError(res, 405, 'Method not allowed.');
}


// Account memory, magic links, QR login, passkeys and the v2 routes.
// Secrets for these features live only in the encrypted extras store, and
// tokens, codes and challenges are stored hashed.
function b64url(buf) {
  return Buffer.from(buf).toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(value) {
  if (Buffer.isBuffer(value)) return value;
  if (Array.isArray(value)) return Buffer.from(value);
  if (value && typeof value === 'object' && Array.isArray(value.data))
    return Buffer.from(value.data);
  const text = String(value || '').trim();
  if (!text || text.length > 20000 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(text))
    return null;
  try {
    return Buffer.from(text.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  } catch (e) { return null; }
}
function cleanDeviceId(value) {
  const id = String(value || '').trim();
  return /^[A-Za-z0-9_.-]{1,80}$/.test(id) ? id : '';
}
function ownerId() {
  const stored = getExtra('owner_id', '');
  if (stored && findUser(stored)) return stored;
  const humans = db.users.filter(u => !u.bot)
    .sort((a, b) => (a.created || 0) - (b.created || 0));
  const owner = humans.find(u => isAdmin(u)) || humans[0];
  if (owner) setExtra('owner_id', owner.id);
  return owner ? owner.id : '';
}
function isOwnerUser(user) {
  return !!user && user.id === ownerId();
}
function normalizeAuthPolicy(input, existing) {
  const groups = [
    ['approvedDomains', 'allowedEmailDomains', 'approvedEmailDomains',
      'domains'],
    ['allowedFileTypes', 'fileTypes', 'approvedFileTypes',
      'allowedExtensions'],
    ['sessionCap', 'maxSessionsPerUser', 'maxSessions'],
    ['maxSessionDays', 'sessionMaxDays', 'sessionCapDays'],
    ['passwordExpiryDays', 'passwordMaxAgeDays', 'passwordExpiresDays'],
    ['require2fa', 'requireTwoFactor', 'requireTotp']
  ];
  const src = Object.assign({}, existing || {});
  for (const [key, value] of Object.entries(input || {})) src[key] = value;
  // An explicit value in the input wins over every stored alias, so a
  // policy can be turned back off again.
  for (const group of groups) {
    if (group.some(key => input && key in input)) {
      for (const key of group) {
        if (!(input && key in input)) delete src[key];
      }
    }
  }
  const list = (value) => {
    const raw = Array.isArray(value) ? value
      : String(value || '').split(/[\s,;]+/);
    return [...new Set(raw.map(v => String(v).trim().toLowerCase()
      .replace(/^@/, '').replace(/^\./, '')).filter(Boolean))].slice(0, 100);
  };
  const num = (...values) => {
    for (const value of values) {
      if (value !== undefined && value !== null && value !== '')
        return Math.max(0, Math.min(36500, Number(value) || 0));
    }
    return 0;
  };
  const approvedDomains = list(src.approvedDomains || src.allowedEmailDomains ||
    src.approvedEmailDomains || src.domains);
  const allowedFileTypes = list(src.allowedFileTypes || src.fileTypes ||
    src.approvedFileTypes || src.allowedExtensions)
    .map(v => v.replace(/^\./, ''));
  const sessionCap = Math.floor(num(src.sessionCap,
    src.maxSessionsPerUser, src.maxSessions));
  const maxSessionDays = num(src.maxSessionDays, src.sessionMaxDays,
    src.sessionCapDays);
  const passwordExpiryDays = num(src.passwordExpiryDays,
    src.passwordMaxAgeDays, src.passwordExpiresDays);
  const require2fa = !!(src.require2fa || src.requireTwoFactor ||
    src.requireTotp);
  return {
    sessionCap, maxSessionsPerUser: sessionCap, maxSessions: sessionCap,
    maxSessionDays, sessionMaxDays: maxSessionDays,
    require2fa, requireTwoFactor: require2fa,
    approvedDomains, allowedEmailDomains: approvedDomains,
    allowedFileTypes, fileTypes: allowedFileTypes,
    passwordExpiryDays, passwordMaxAgeDays: passwordExpiryDays,
    ownerExempt: true
  };
}
function authPolicy() {
  return normalizeAuthPolicy(getExtra('auth_policy', {}), null);
}
function userMeta(userId) {
  const meta = getExtra('user_meta:' + userId, {});
  return meta && typeof meta === 'object' ? meta : {};
}
function setPasswordChanged(user) {
  const now = Date.now();
  const meta = userMeta(user.id);
  meta.passwordChangedAt = now;
  setExtra('user_meta:' + user.id, meta);
  if (!Array.isArray(db.slackExtras)) db.slackExtras = [];
  const existing = db.slackExtras.find(e =>
    e.kind === 'password_state' && e.ownerId === user.id);
  if (existing) {
    existing.data = { changedAt: now };
    existing.updated = now;
  } else {
    db.slackExtras.push({
      id: makeId('x'), kind: 'password_state', ownerId: user.id,
      room: '', targetId: null, data: { changedAt: now },
      created: now, updated: now
    });
  }
}
function passwordChangedAt(user) {
  let changed = Number(userMeta(user.id).passwordChangedAt || 0);
  for (const e of db.slackExtras || []) {
    if (e.kind === 'password_state' && e.ownerId === user.id)
      changed = Math.max(changed, Number((e.data || {}).changedAt || 0));
  }
  return changed || user.created || 0;
}
function emailDomain(email) {
  const parts = String(email || '').trim().toLowerCase().split('@');
  return parts.length === 2 ? parts[1] : '';
}
function approvedDomainBlock(user, email) {
  const policy = authPolicy();
  if (!policy.approvedDomains.length || isOwnerUser(user)) return null;
  const domain = emailDomain(email !== undefined ? email : user.email);
  if (!domain || !policy.approvedDomains.includes(domain))
    return [403, 'That email domain is not approved.'];
  return null;
}
// Returns [status, message, extraFields] or null. The owner is exempt.
function authPolicyBlock(user, opts) {
  const options = opts || {};
  if (!user || isOwnerUser(user)) return null;
  const policy = authPolicy();
  const domain = approvedDomainBlock(user);
  if (domain) return [domain[0], domain[1], { approvedDomain: true }];
  if (policy.passwordExpiryDays > 0 && options.passwordLogin) {
    const age = Date.now() - passwordChangedAt(user);
    if (age > policy.passwordExpiryDays * 86400000)
      return [403, 'Your password has expired. Ask an admin to reset it.',
        { passwordExpired: true }];
  }
  if (policy.require2fa && !user.totpEnabled && !options.passkey)
    return [403, 'Two factor authentication is required for this workspace.',
      { totpRequired: true, totpSetupRequired: true, require2fa: true }];
  return null;
}
function sessionMetaMap() {
  if (!db.extras) db.extras = {};
  if (!db.extras.session_meta || typeof db.extras.session_meta !== 'object' ||
      Array.isArray(db.extras.session_meta))
    db.extras.session_meta = {};
  return db.extras.session_meta;
}
function pruneSessionMeta() {
  const meta = sessionMetaMap();
  for (const hash of Object.keys(meta)) {
    if (!db.sessions[hash]) delete meta[hash];
  }
}
function trustedDevicesFor(userId) {
  const list = getExtra('trusted_devices:' + userId, []);
  return Array.isArray(list) ? list.filter(d => d && d.deviceId) : [];
}
function deviceJson(device) {
  return {
    deviceId: device.deviceId, id: device.deviceId,
    deviceName: device.deviceName || '', name: device.deviceName || '',
    trusted: device.trusted !== false, trustedDevice: device.trusted !== false,
    created: device.created || 0, lastSeen: device.lastSeen || 0,
    userAgent: device.userAgent || ''
  };
}
function upsertTrustedDevice(user, deviceId, deviceName, req) {
  const list = trustedDevicesFor(user.id);
  const now = Date.now();
  const existing = list.find(d => d.deviceId === deviceId);
  if (existing) {
    existing.deviceName = deviceName || existing.deviceName || '';
    existing.lastSeen = now;
    existing.trusted = true;
    if (req) existing.userAgent =
      String(req.headers['user-agent'] || '').slice(0, 200);
  } else {
    list.push({
      deviceId, deviceName: deviceName || '', trusted: true,
      created: now, lastSeen: now,
      userAgent: req ? String(req.headers['user-agent'] || '').slice(0, 200) : ''
    });
  }
  setExtra('trusted_devices:' + user.id, list.slice(-50));
  return list.find(d => d.deviceId === deviceId);
}
function notifyInbox(userId, data) {
  if (!Array.isArray(db.slackExtras)) db.slackExtras = [];
  const item = {
    id: makeId('x'), kind: 'notification_inbox', ownerId: userId, room: '',
    targetId: data.messageId || null,
    data: Object.assign({ read: false, ts: Date.now() }, data),
    created: Date.now(), updated: Date.now()
  };
  db.slackExtras.push(item);
  const mine = db.slackExtras.filter(e =>
    e.kind === 'notification_inbox' && e.ownerId === userId);
  if (mine.length > 200) {
    const drop = new Set(mine.slice(0, mine.length - 200).map(e => e.id));
    db.slackExtras = db.slackExtras.filter(e => !drop.has(e.id));
  }
  broadcastExtra('extra_created', item);
  return item;
}
function recordLoginFailure(user, req, reason) {
  const ip = clientIp(req);
  recordLogin(user, ip, false, req && req.headers['user-agent']);
  notifyInbox(user.id, {
    type: 'login_failure', title: 'Failed login attempt',
    body: 'A login attempt for your account failed' +
      (reason ? ' (' + reason + ')' : '') + '.',
    reason: reason || '', ip,
    userAgent: String((req && req.headers['user-agent']) || '').slice(0, 200)
  });
}
function staticFallback(urlPath) {
  const name = workspaceSettings().name || 'Hacko';
  if (urlPath === '/manifest.webmanifest' || urlPath === '/manifest.json') {
    return {
      type: 'application/manifest+json; charset=utf-8',
      body: JSON.stringify({
        name, short_name: name, start_url: '/', scope: '/',
        display: 'standalone', background_color: '#ffffff',
        theme_color: '#111111',
        icons: [{ src: '/icon.svg', sizes: 'any', type: 'image/svg+xml',
          purpose: 'any' }]
      })
    };
  }
  if (urlPath === '/sw.js' || urlPath === '/service-worker.js') {
    return {
      type: 'text/javascript; charset=utf-8',
      body: "const CACHE='hacko-v1';\n" +
        "self.addEventListener('install',e=>{self.skipWaiting();});\n" +
        "self.addEventListener('activate',e=>{" +
        "e.waitUntil(clients.claim());});\n" +
        "self.addEventListener('fetch',e=>{" +
        "if(e.request.method!=='GET')return;" +
        "e.respondWith(fetch(e.request).catch(()=>caches.match(e.request)));});\n" +
        "self.addEventListener('push',e=>{let d={};try{d=e.data.json();}" +
        "catch(err){d={body:e.data?e.data.text():''};}" +
        "e.waitUntil(self.registration.showNotification(d.title||'Hacko'," +
        "{body:d.body||'',data:{url:d.url||'/'}}));});\n" +
        "self.addEventListener('notificationclick',e=>{e.notification.close();" +
        "e.waitUntil(clients.openWindow((e.notification.data||{}).url||'/'));});\n"
    };
  }
  if (urlPath.endsWith('/icon.svg') || urlPath === '/favicon.svg') {
    const letter = String(name).trim().charAt(0).toUpperCase() || 'H';
    return {
      type: 'image/svg+xml',
      body: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">' +
        '<rect width="100" height="100" rx="20" fill="#111111"/>' +
        '<text x="50" y="68" font-family="Arial,sans-serif" font-size="56" ' +
        'fill="#ffffff" text-anchor="middle">' +
        letter.replace(/[<>&"]/g, '') + '</text></svg>'
    };
  }
  if (urlPath === '/js/memory.js')
    return { type: 'text/javascript; charset=utf-8',
      body: '/* Account memory helpers are loaded by the main app. */\n' };
  if (urlPath === '/css/memory.css')
    return { type: 'text/css; charset=utf-8',
      body: '/* Account memory styles are loaded by the main app. */\n' };
  return null;
}
// Minimal CBOR decoder for WebAuthn attestation objects and COSE keys.
function cborDecode(buf, offset) {
  let pos = offset || 0;
  function readArg(info) {
    if (info < 24) return info;
    if (info === 24) return buf[pos++];
    if (info === 25) { const v = buf.readUInt16BE(pos); pos += 2; return v; }
    if (info === 26) { const v = buf.readUInt32BE(pos); pos += 4; return v; }
    if (info === 27) {
      const v = buf.readBigUInt64BE(pos); pos += 8;
      return v > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER
        : Number(v);
    }
    throw new Error('bad cbor');
  }
  function decode() {
    if (pos >= buf.length) throw new Error('bad cbor');
    const first = buf[pos++];
    const major = first >> 5;
    const info = first & 31;
    if (major === 0) return readArg(info);
    if (major === 1) return -1 - readArg(info);
    if (major === 2 || major === 3) {
      if (info === 31) {
        const chunks = [];
        while (buf[pos] !== 0xff) chunks.push(decode());
        pos++;
        return major === 2 ? Buffer.concat(chunks) : chunks.join('');
      }
      const len = readArg(info);
      if (pos + len > buf.length) throw new Error('bad cbor');
      const slice = buf.subarray(pos, pos + len);
      pos += len;
      return major === 2 ? Buffer.from(slice) : slice.toString('utf8');
    }
    if (major === 4) {
      const out = [];
      if (info === 31) {
        while (buf[pos] !== 0xff) out.push(decode());
        pos++;
        return out;
      }
      const len = readArg(info);
      for (let i = 0; i < len; i++) out.push(decode());
      return out;
    }
    if (major === 5) {
      const out = new Map();
      if (info === 31) {
        while (buf[pos] !== 0xff) { const k = decode(); out.set(k, decode()); }
        pos++;
        return out;
      }
      const len = readArg(info);
      for (let i = 0; i < len; i++) { const k = decode(); out.set(k, decode()); }
      return out;
    }
    if (major === 6) { readArg(info); return decode(); }
    if (info === 20) return false;
    if (info === 21) return true;
    if (info === 22 || info === 23) return null;
    if (info === 25) { pos += 2; return null; }
    if (info === 26) { pos += 4; return null; }
    if (info === 27) { pos += 8; return null; }
    if (info === 24) { pos += 1; return null; }
    throw new Error('bad cbor');
  }
  const value = decode();
  return [value, pos];
}
function passkeysFor(userId) {
  const list = getExtra('passkeys:' + userId, []);
  return Array.isArray(list) ? list.filter(k => k && k.id) : [];
}
function savePasskeys(userId, list) {
  setExtra('passkeys:' + userId, list.slice(-20));
}
function passkeyJson(key) {
  return {
    id: key.id, credentialId: key.id, name: key.name || 'Passkey',
    created: key.created || 0, lastUsed: key.lastUsed || 0,
    counter: key.counter || 0, transports: key.transports || [],
    deviceType: key.deviceType || '', backedUp: !!key.backedUp
  };
}
function rpIdFor(req) {
  return String(req.headers.host || 'localhost').split(':')[0].toLowerCase();
}
function createPasskeyChallenge(userId, purpose, username, reauthAt) {
  const challenge = b64url(crypto.randomBytes(32));
  const store = getExtra('passkey_challenges', {});
  const now = Date.now();
  for (const [hash, entry] of Object.entries(store)) {
    if (!entry || entry.expires <= now) delete store[hash];
  }
  store[sha256Hex(challenge)] = {
    userId: userId || '', purpose, username: username || '',
    reauthAt: reauthAt || 0,
    expires: now + 5 * 60 * 1000
  };
  setExtra('passkey_challenges', store);
  saveDb();
  return challenge;
}
function consumePasskeyChallenge(challenge, purpose, userId) {
  const store = getExtra('passkey_challenges', {});
  const hash = sha256Hex(String(challenge || ''));
  const entry = store[hash];
  if (!entry) return null;
  delete store[hash];
  setExtra('passkey_challenges', store);
  if (entry.expires <= Date.now() || entry.purpose !== purpose) return null;
  if (entry.userId && userId && entry.userId !== userId) return null;
  return entry;
}
function verifyClientData(req, raw, expectedType, purpose, userId) {
  let data;
  try { data = JSON.parse(raw.toString('utf8')); } catch (e) { return null; }
  if (!data || data.type !== expectedType) return null;
  if (data.crossOrigin) return null;
  const host = req.headers.host || '';
  const allowed = ['http://' + host, 'https://' + host];
  if (req.headers.origin) allowed.push(req.headers.origin);
  if (!allowed.includes(data.origin)) return null;
  const entry = consumePasskeyChallenge(data.challenge, purpose, userId);
  if (!entry) return null;
  return { data, entry };
}
function parseAuthData(req, buf, expectAttested) {
  if (!buf || buf.length < 37) return null;
  const rpIdHash = buf.subarray(0, 32);
  const expected = crypto.createHash('sha256').update(rpIdFor(req)).digest();
  if (!crypto.timingSafeEqual(rpIdHash, expected)) return null;
  const flags = buf[32];
  if (!(flags & 0x01)) return null;
  const counter = buf.readUInt32BE(33);
  const out = { flags, counter, userPresent: true,
    userVerified: !!(flags & 0x04), credentialId: null, publicKey: null };
  if (expectAttested) {
    if (!(flags & 0x40) || buf.length < 55) return null;
    const credLen = buf.readUInt16BE(53);
    const credStart = 55;
    if (credStart + credLen > buf.length) return null;
    out.credentialId = b64url(buf.subarray(credStart, credStart + credLen));
    let cose;
    try {
      cose = cborDecode(buf, credStart + credLen)[0];
    } catch (e) { return null; }
    if (!(cose instanceof Map)) return null;
    if (cose.get(1) !== 2 || cose.get(3) !== -7 || cose.get(-1) !== 1)
      return null;
    const x = cose.get(-2);
    const y = cose.get(-3);
    if (!Buffer.isBuffer(x) || !Buffer.isBuffer(y) ||
        x.length !== 32 || y.length !== 32) return null;
    out.publicKey = { kty: 'EC', crv: 'P-256', x: b64url(x), y: b64url(y) };
  }
  return out;
}
function magicLinks() {
  const list = getExtra('magic_links', []);
  return Array.isArray(list) ? list : [];
}
function saveMagicLinks(list) {
  const now = Date.now();
  setExtra('magic_links', list
    .filter(l => l && l.expires > now - 86400000).slice(-200)
    .map(l => {
      const clean = Object.assign({}, l);
      delete clean.tokenPlain;
      delete clean.token;
      delete clean.url;
      return clean;
    }));
}
// Old rows stored the plain token. Strip it everywhere; consume only
// ever needed the hash, so live links keep working for whoever was
// already given the token, but it can no longer be read back out.
function migrateMagicLinks() {
  const list = magicLinks();
  if (!list.some(l => l && ('tokenPlain' in l || 'token' in l || 'url' in l)))
    return false;
  saveMagicLinks(list);
  return true;
}
// Admin password reset for support. The code is shown to the admin
// once, to pass to the person. Only its SHA-256 hash is stored, in
// an encrypted extras row in SQL, so curl or the SQL viewer cannot
// read a usable code, the old password, or its hash. Codes last
// one hour, work once, and a new code kills the old ones.
const PASSWORD_RESET_TTL_MS = 60 * 60 * 1000;
function normalizeResetCode(value) {
  return String(value || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}
function queueAuditEvent(event, actorId, detail) {
  if (!Array.isArray(db.slackExtras)) db.slackExtras = [];
  const now = Date.now();
  db.slackExtras.push({
    id: makeId('x'), kind: 'audit_event', ownerId: actorId || '',
    room: '', targetId: String(event).slice(0, 80),
    data: { event, actorId: actorId || '',
      detail: String(detail || '').slice(0, 500), ts: now },
    created: now, updated: now
  });
  const events = db.slackExtras.filter(e => e.kind === 'audit_event');
  if (events.length > 500) {
    const drop = new Set(events.slice(0, events.length - 500)
      .map(e => e.id));
    db.slackExtras = db.slackExtras.filter(e => !drop.has(e.id));
  }
}
function prunePasswordResets() {
  if (!Array.isArray(db.slackExtras)) db.slackExtras = [];
  const cutoff = Date.now() - 7 * 86400000;
  db.slackExtras = db.slackExtras.filter(e => {
    if (e.kind !== 'password_reset') return true;
    const data = e.data || {};
    return (Number(data.expiresAt || 0) > cutoff &&
      Number(data.usedAt || 0) > cutoff) ||
      Number(data.expiresAt || 0) > Date.now();
  });
}
// Caller saves. Returns the plain code once; only its hash is kept.
function createPasswordReset(admin, target) {
  prunePasswordResets();
  // A fresh code kills any older unused code for this person.
  db.slackExtras = db.slackExtras.filter(e =>
    !(e.kind === 'password_reset' && e.ownerId === target.id &&
      !(e.data || {}).usedAt));
  const alphabet = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
  let raw = '';
  const bytes = crypto.randomBytes(16);
  for (const byte of bytes) raw += alphabet[byte % alphabet.length];
  const code = raw.match(/.{4}/g).join('-');
  const now = Date.now();
  const expiresAt = now + PASSWORD_RESET_TTL_MS;
  db.slackExtras.push({
    id: makeId('x'), kind: 'password_reset', ownerId: target.id,
    room: '', targetId: null,
    data: {
      codeHash: sha256Hex(raw), userId: target.id,
      createdBy: admin.id, createdAt: now, expiresAt, usedAt: 0
    },
    created: now, updated: now
  });
  queueAuditEvent('password_reset_created', admin.id,
    'admin=' + admin.username + ' user=' + target.username);
  return { code, expiresAt,
    url: '/reset-password?code=' + encodeURIComponent(code) };
}
function qrLogins() {
  const store = getExtra('qr_logins', {});
  return store && typeof store === 'object' && !Array.isArray(store)
    ? store : {};
}
function saveQrLogins(store) {
  const now = Date.now();
  for (const [id, entry] of Object.entries(store)) {
    if (!entry || entry.expires <= now - 3600000) delete store[id];
  }
  setExtra('qr_logins', store);
}
function accountCookies(req) {
  const cookies = parseCookies(req);
  const accounts = [];
  for (const [name, token] of Object.entries(cookies)) {
    if (!name.startsWith('hacko_acct_')) continue;
    const userId = name.slice('hacko_acct_'.length);
    if (!/^[a-f0-9]{64}$/.test(token || '')) continue;
    const hash = sha256Hex(token);
    const session = db.sessions[hash];
    if (!session || session.userId !== userId) continue;
    if (session.expires && session.expires <= Date.now()) continue;
    const user = findUser(userId);
    if (!user || user.bot || user.banned) continue;
    const meta = sessionMetaMap()[hash] || {};
    accounts.push({
      user, userId, token, hash, session,
      csrf: cookies['hacko_csrf_' + userId] || '',
      remember: !!(session.remember || meta.remember),
      trustedDevice: !!(session.trustedDevice || meta.trustedDevice),
      deviceId: session.deviceId || meta.deviceId || '',
      deviceName: session.deviceName || meta.deviceName || ''
    });
  }
  return accounts;
}
function accountJson(account, currentId) {
  return {
    id: account.userId, userId: account.userId,
    username: account.user.username,
    displayName: account.user.displayName || account.user.username,
    user: publicUser(account.user, account.user),
    current: account.userId === currentId,
    active: account.userId === currentId,
    sessionExpires: account.session.expires || 0,
    remember: account.remember, trustedDevice: account.trustedDevice,
    deviceId: account.deviceId, deviceName: account.deviceName
  };
}
function perAccountCsrfOk(req, account) {
  const header = String(req.headers['x-csrf-token'] || '');
  if (!/^[a-f0-9]{64}$/.test(header)) return false;
  if (!account.csrf || account.csrf.length !== header.length) return false;
  if (!crypto.timingSafeEqual(Buffer.from(account.csrf), Buffer.from(header)))
    return false;
  const hash = sha256Hex(header);
  const expected = account.session.csrfHash || '';
  return hash.length === expected.length &&
    crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(expected));
}
function clearAccountCookies(userId) {
  return [
    'hacko_acct_' + userId + '=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0',
    'hacko_csrf_' + userId + '=; Path=/; SameSite=Lax; Max-Age=0'
  ];
}
const CRC_TABLE = (() => {
  const table = [];
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table.push(c >>> 0);
  }
  return table;
})();
function crc32(buf) {
  let crc = 0xffffffff;
  for (const byte of buf)
    crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}
function makeZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  const now = new Date();
  const dosTime = ((now.getHours() & 31) << 11) |
    ((now.getMinutes() & 63) << 5) | ((now.getSeconds() >> 1) & 31);
  const dosDate = (((Math.max(1980, now.getFullYear()) - 1980) & 127) << 9) |
    (((now.getMonth() + 1) & 15) << 5) | (now.getDate() & 31);
  for (const entry of entries) {
    const name = Buffer.from(entry.name, 'utf8');
    const data = Buffer.isBuffer(entry.data) ? entry.data
      : Buffer.from(String(entry.data), 'utf8');
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(0, 8);
    local.writeUInt16LE(dosTime, 10);
    local.writeUInt16LE(dosDate, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    locals.push(local, name, data);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(dosTime, 12);
    central.writeUInt16LE(dosDate, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, name);
    offset += local.length + name.length + data.length;
  }
  const centralSize = centrals.reduce((sum, b) => sum + b.length, 0);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, ...centrals, end]);
}
function analyticsData() {
  const live = db.messages.filter(m => !m.deleted && !dmParts(m.room));
  const byDay = {};
  const byRoom = {};
  const byAuthor = {};
  let reactions = 0;
  for (const m of live) {
    const day = new Date(m.ts).toISOString().slice(0, 10);
    byDay[day] = (byDay[day] || 0) + 1;
    byRoom[m.room] = (byRoom[m.room] || 0) + 1;
    byAuthor[m.authorId] = (byAuthor[m.authorId] || 0) + 1;
    for (const voters of Object.values(m.reactions || {}))
      reactions += voters.length;
  }
  return {
    totals: {
      users: db.users.filter(u => !u.bot).length,
      channels: db.channels.length, messages: live.length,
      files: db.files.length, reactions,
      pins: live.filter(m => m.pinned).length,
      extras: (db.slackExtras || []).length,
      sessions: Object.keys(db.sessions).length
    },
    byDay: Object.entries(byDay).sort().map(([day, count]) => ({ day, count })),
    byRoom: Object.entries(byRoom).sort((a, b) => b[1] - a[1])
      .map(([room, count]) => ({ room,
        name: (findChannel(room) || {}).name || room, count })),
    byAuthor: Object.entries(byAuthor).sort((a, b) => b[1] - a[1])
      .map(([userId, count]) => ({ userId,
        username: (findUser(userId) || {}).username || userId, count })),
    activeUsers7d: new Set(live
      .filter(m => m.ts > Date.now() - 7 * 86400000)
      .map(m => m.authorId)).size
  };
}
function exportWorkspaceData(user) {
  const orgOk = (channel) => {
    if (!channel) return true;
    const orgId = channelOrgId(channel);
    if (orgId === DEFAULT_ORG_ID) return true;
    const org = findOrg(orgId);
    return !!org && org.members.includes(user.id);
  };
  return {
    exportedAt: Date.now(), workspace: workspaceSettings(),
    users: db.users.map(u => publicUser(u, user)),
    channels: db.channels.filter(orgOk).map(c => channelJson(c, user)),
    messages: db.messages.filter(m => !m.deleted &&
      orgOk(findChannel(m.room)))
      .map(m => decorateMessage(m, user)),
    files: db.files.map(f => Object.assign(fileJson(f),
      { uploaderId: f.uploaderId, created: f.created })),
    extras: (db.slackExtras || [])
      .filter(e => extraVisible(user, e)).map(extraJson)
  };
}

// Local dictionary translation. Coverage is reported honestly: words the
// dictionary does not know are left as they are and listed.
const TRANSLATE_LANGS = ['en', 'es', 'fr', 'de', 'pt', 'it'];
const TRANSLATE_ROWS = [
  'hello|hola|bonjour|hallo|ola|ciao',
  'hi|hola|salut|hallo|oi|ciao',
  'goodbye|adios|au revoir|auf wiedersehen|adeus|arrivederci',
  'thanks|gracias|merci|danke|obrigado|grazie',
  'thank|gracias|merci|danke|obrigado|grazie',
  'please|por favor|s il vous plait|bitte|por favor|per favore',
  'yes|si|oui|ja|sim|si',
  'no|no|non|nein|nao|no',
  'good|bueno|bon|gut|bom|buono',
  'bad|malo|mauvais|schlecht|mau|cattivo',
  'morning|manana|matin|morgen|manha|mattina',
  'night|noche|nuit|nacht|noite|notte',
  'today|hoy|aujourd hui|heute|hoje|oggi',
  'tomorrow|manana|demain|morgen|amanha|domani',
  'yesterday|ayer|hier|gestern|ontem|ieri',
  'friend|amigo|ami|freund|amigo|amico',
  'friends|amigos|amis|freunde|amigos|amici',
  'team|equipo|equipe|team|equipe|squadra',
  'work|trabajo|travail|arbeit|trabalho|lavoro',
  'meeting|reunion|reunion|besprechung|reuniao|riunione',
  'message|mensaje|message|nachricht|mensagem|messaggio',
  'channel|canal|canal|kanal|canal|canale',
  'file|archivo|fichier|datei|arquivo|file',
  'time|tiempo|temps|zeit|tempo|tempo',
  'day|dia|jour|tag|dia|giorno',
  'week|semana|semaine|woche|semana|settimana',
  'love|amor|amour|liebe|amor|amore',
  'happy|feliz|heureux|glucklich|feliz|felice',
  'welcome|bienvenido|bienvenue|willkommen|bem vindo|benvenuto',
  'help|ayuda|aide|hilfe|ajuda|aiuto',
  'question|pregunta|question|frage|pergunta|domanda',
  'answer|respuesta|reponse|antwort|resposta|risposta',
  'new|nuevo|nouveau|neu|novo|nuovo',
  'great|genial|super|grossartig|otimo|ottimo',
  'see|ver|voir|sehen|ver|vedere',
  'later|luego|plus tard|spater|depois|dopo',
  'now|ahora|maintenant|jetzt|agora|ora',
  'here|aqui|ici|hier|aqui|qui',
  'there|alli|la|dort|ali|li',
  'what|que|quoi|was|o que|che cosa',
  'when|cuando|quand|wann|quando|quando',
  'where|donde|ou|wo|onde|dove',
  'why|por que|pourquoi|warum|por que|perche',
  'how|como|comment|wie|como|come',
  'who|quien|qui|wer|quem|chi',
  'i|yo|je|ich|eu|io',
  'you|tu|tu|du|voce|tu',
  'we|nosotros|nous|wir|nos|noi',
  'they|ellos|ils|sie|eles|loro',
  'the|el|le|der|o|il',
  'a|un|un|ein|um|un',
  'and|y|et|und|e|e',
  'or|o|ou|oder|ou|o',
  'is|es|est|ist|e|e',
  'are|son|sont|sind|sao|sono',
  'can|puede|peut|kann|pode|puo',
  'will|va|va|wird|vai|andra',
  'need|necesito|besoin|brauche|preciso|bisogno',
  'want|quiero|veux|will|quero|voglio',
  'go|ir|aller|gehen|ir|andare',
  'come|venir|venir|kommen|vir|venire',
  'send|enviar|envoyer|senden|enviar|inviare',
  'check|revisar|verifier|prufen|verificar|controllare',
  'done|hecho|fait|fertig|feito|fatto',
  'ready|listo|pret|bereit|pronto|pronto',
  'sorry|perdon|desole|entschuldigung|desculpe|scusa',
  'congratulations|felicidades|felicitations|gluckwunsch|parabens|congratulazioni',
  'birthday|cumpleanos|anniversaire|geburtstag|aniversario|compleanno',
  'lunch|almuerzo|dejeuner|mittagessen|almoco|pranzo',
  'coffee|cafe|cafe|kaffee|cafe|caffe',
  'water|agua|eau|wasser|agua|acqua',
  'home|casa|maison|zuhause|casa|casa',
  'school|escuela|ecole|schule|escola|scuola',
  'computer|computadora|ordinateur|computer|computador|computer',
  'phone|telefono|telephone|telefon|telefone|telefono',
  'cat|gato|chat|katze|gato|gatto',
  'dog|perro|chien|hund|cao|cane',
  'one|uno|un|eins|um|uno',
  'two|dos|deux|zwei|dois|due',
  'three|tres|trois|drei|tres|tre',
  'very|muy|tres|sehr|muito|molto',
  'much|mucho|beaucoup|viel|muito|molto',
  'all|todo|tout|alle|tudo|tutto',
  'this|esto|ceci|dies|isto|questo',
  'that|eso|cela|das|isso|quello',
  'with|con|avec|mit|com|con',
  'without|sin|sans|ohne|sem|senza',
  'for|para|pour|fur|para|per',
  'from|de|de|von|de|da',
  'in|en|dans|in|em|in',
  'on|en|sur|auf|em|su',
  'of|de|de|von|de|di',
  'to|a|a|zu|para|a',
  'my|mi|mon|mein|meu|mio',
  'your|tu|ton|dein|seu|tuo',
  'our|nuestro|notre|unser|nosso|nostro',
  'project|proyecto|projet|projekt|projeto|progetto',
  'update|actualizacion|mise a jour|aktualisierung|atualizacao|aggiornamento',
  'problem|problema|probleme|problem|problema|problema',
  'fix|arreglar|corriger|reparieren|corrigir|sistemare',
  'test|prueba|test|test|teste|test',
  'server|servidor|serveur|server|servidor|server',
  'user|usuario|utilisateur|benutzer|usuario|utente',
  'password|contrasena|mot de passe|passwort|senha|password',
  'login|iniciar sesion|connexion|anmeldung|entrar|accesso',
  'channel|canal|canal|kanal|canal|canale',
  'music|musica|musique|musik|musica|musica',
  'game|juego|jeu|spiel|jogo|gioco',
  'food|comida|nourriture|essen|comida|cibo'
];
function translateText(text, source, target) {
  const from = TRANSLATE_LANGS.includes(source) ? source : 'en';
  const to = TRANSLATE_LANGS.includes(target) ? target : 'es';
  const fromIdx = TRANSLATE_LANGS.indexOf(from);
  const toIdx = TRANSLATE_LANGS.indexOf(to);
  const dict = {};
  for (const row of TRANSLATE_ROWS) {
    const cells = row.split('|');
    if (cells[fromIdx] && cells[toIdx] && !dict[cells[fromIdx]])
      dict[cells[fromIdx]] = cells[toIdx];
  }
  const phrases = Object.keys(dict).filter(k => k.includes(' '))
    .sort((a, b) => b.length - a.length);
  let working = String(text || '');
  const held = [];
  for (const phrase of phrases) {
    const re = new RegExp('\\b' +
      phrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\b', 'gi');
    working = working.replace(re, (match) => {
      held.push({ value: dict[phrase], capital: /^[A-Z]/.test(match) });
      return '\u0001' + (held.length - 1) + '\u0002';
    });
  }
  let total = 0;
  let covered = held.length;
  total += held.length;
  const unknown = [];
  let out = working.replace(/[A-Za-zÀ-ÿ']+/g, (word) => {
    total++;
    const lower = word.toLowerCase();
    const hit = dict[lower];
    if (!hit) {
      if (!unknown.includes(lower)) unknown.push(lower);
      return word;
    }
    covered++;
    if (word === word.toUpperCase() && word.length > 1)
      return hit.toUpperCase();
    if (/^[A-Z]/.test(word))
      return hit.charAt(0).toUpperCase() + hit.slice(1);
    return hit;
  });
  out = out.replace(/\u0001(\d+)\u0002/g, (match, idx) => {
    const item = held[Number(idx)];
    if (!item) return match;
    return item.capital
      ? item.value.charAt(0).toUpperCase() + item.value.slice(1)
      : item.value;
  });
  return {
    text: out, translatedText: out, source: from, target: to,
    from, to, coverage: total ? Math.round(covered / total * 100) : 100,
    coveredWords: covered, totalWords: total,
    unknownWords: unknown.slice(0, 50), dictionary: true,
    note: 'Local dictionary translation. Unknown words are left unchanged.'
  };
}
function writeHelp(text, tone) {
  const mode = String(tone || 'fix').toLowerCase();
  let out = String(text || '').trim().replace(/\s+/g, ' ');
  const suggestions = [];
  const contractions = {
    "don't": 'do not', "can't": 'cannot', "won't": 'will not',
    "i'm": 'I am', "we're": 'we are', "it's": 'it is',
    "that's": 'that is', "i've": 'I have', "we've": 'we have',
    "didn't": 'did not', "isn't": 'is not', "aren't": 'are not',
    "let's": 'let us', "i'll": 'I will', "we'll": 'we will'
  };
  const casual = {
    'do not': "don't", 'cannot': "can't", 'will not': "won't",
    'I am': "I'm", 'we are': "we're", 'it is': "it's",
    'that is': "that's", 'thank you': 'thanks'
  };
  if (['formal', 'professional', 'polite'].includes(mode)) {
    for (const [from, to] of Object.entries(contractions))
      out = out.replace(new RegExp('\\b' +
        from.replace(/'/g, "\'") + '\\b', 'gi'), to);
    out = out.replace(/\bhey\b/gi, 'Hello').replace(/\bhi\b/gi, 'Hello')
      .replace(/\bthanks\b/gi, 'thank you')
      .replace(/\bplease\b/gi, 'please');
    if (!/^(hello|hi|dear)\b/i.test(out)) out = 'Hello, ' + out;
    suggestions.push('Expanded contractions and used a formal greeting.');
  } else if (['friendly', 'casual', 'warm'].includes(mode)) {
    for (const [from, to] of Object.entries(casual))
      out = out.replace(new RegExp('\\b' + from + '\\b', 'gi'), to);
    if (!/[.!?]$/.test(out)) out += '!';
    if (!/\b(thanks|thank you)\b/i.test(out)) out += ' Thanks!';
    suggestions.push('Made it warmer and added thanks.');
  } else if (['concise', 'shorten', 'short', 'brief'].includes(mode)) {
    out = out.replace(/\b(just|really|very|actually|basically|literally|please note that|in order to|due to the fact that)\b/gi,
      (match) => match.toLowerCase() === 'in order to' ? 'to' : '')
      .replace(/\s+/g, ' ').replace(/\s+([,.!?])/g, '$1').trim();
    suggestions.push('Removed filler words.');
  } else if (['expand', 'detailed', 'longer'].includes(mode)) {
    out = out.replace(/\bthanks\b/gi, 'thank you very much')
      .replace(/\bok\b/gi, 'that sounds good');
    if (!/[.!?]$/.test(out)) out += '.';
    out += ' Let me know if you need anything else.';
    suggestions.push('Added detail and a closing line.');
  } else {
    suggestions.push('Fixed spacing, capitalisation and punctuation.');
  }
  out = out.replace(/\bi\b/g, 'I').replace(/\s+([,.!?])/g, '$1')
    .replace(/([.!?])\s*([a-z])/g,
      (m, p, c) => p + ' ' + c.toUpperCase());
  if (out) out = out.charAt(0).toUpperCase() + out.slice(1);
  if (out && !/[.!?]$/.test(out)) out += '.';
  if (out.length > 4000) out = out.slice(0, 4000);
  return { text: out, result: out, tone: mode, suggestions, local: true };
}
// Web Push with VAPID and aes128gcm payload encryption, Node crypto only.
function vapidKeys() {
  let stored = getExtra('vapid_keys', null);
  if (stored && stored.publicKey && stored.privateJwk) return stored;
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = pair.publicKey.export({ format: 'jwk' });
  const raw = Buffer.concat([Buffer.from([4]),
    b64urlDecode(jwk.x), b64urlDecode(jwk.y)]);
  stored = {
    publicKey: b64url(raw),
    privateJwk: pair.privateKey.export({ format: 'jwk' }),
    subject: 'mailto:admin@localhost', created: Date.now()
  };
  setExtra('vapid_keys', stored);
  saveDb();
  return stored;
}
function hkdfExpand(prk, info, length) {
  const out = [];
  let previous = Buffer.alloc(0);
  let counter = 1;
  while (Buffer.concat(out).length < length) {
    previous = crypto.createHmac('sha256', prk)
      .update(Buffer.concat([previous, info, Buffer.from([counter])]))
      .digest();
    out.push(previous);
    counter++;
  }
  return Buffer.concat(out).subarray(0, length);
}
function hkdfExtract(salt, ikm) {
  return crypto.createHmac('sha256', salt).update(ikm).digest();
}
function vapidJwt(audience) {
  const keys = vapidKeys();
  const header = b64url(JSON.stringify({ typ: 'JWT', alg: 'ES256' }));
  const claims = b64url(JSON.stringify({
    aud: audience, exp: Math.floor(Date.now() / 1000) + 12 * 3600,
    sub: keys.subject || 'mailto:admin@localhost'
  }));
  const signingInput = header + '.' + claims;
  const key = crypto.createPrivateKey({ key: keys.privateJwk, format: 'jwk' });
  const signature = crypto.sign('sha256', Buffer.from(signingInput),
    { key, dsaEncoding: 'ieee-p1363' });
  return signingInput + '.' + b64url(signature);
}
async function webPushSend(subscription, payload) {
  const endpoint = String((subscription && subscription.endpoint) || '');
  let url;
  try { url = new URL(endpoint); } catch (e) {
    return { endpoint, ok: false, status: 0, error: 'Endpoint is not valid.' };
  }
  const devPush = process.env.HACKO_ALLOW_PRIVATE_PUSH === '1';
  const local = ['localhost', '127.0.0.1', '::1', '[::1]']
    .includes(url.hostname);
  if (url.username || url.password)
    return { endpoint, ok: false, status: 0,
      error: 'Push endpoint is not valid.' };
  if (url.protocol !== 'https:' &&
      !(devPush && local && url.protocol === 'http:'))
    return { endpoint, ok: false, status: 0,
      error: 'Push endpoint must use https.' };
  if (!(devPush && local) && !(await checkPublicHost(url.hostname)))
    return { endpoint, ok: false, status: 0,
      error: 'Push endpoint host is not public.' };
  const keys = (subscription && subscription.keys) || {};
  const uaPublic = b64urlDecode(keys.p256dh || '');
  const authSecret = b64urlDecode(keys.auth || '');
  if (!uaPublic || uaPublic.length !== 65 || !authSecret ||
      authSecret.length < 16)
    return { endpoint, ok: false, status: 0,
      error: 'Subscription keys are not valid.' };
  try {
    const ecdh = crypto.createECDH('prime256v1');
    const asPublic = ecdh.generateKeys();
    const shared = ecdh.computeSecret(uaPublic);
    const salt = crypto.randomBytes(16);
    const prkKey = hkdfExtract(authSecret, shared);
    const keyInfo = Buffer.concat([
      Buffer.from('WebPush: info\0', 'utf8'), uaPublic, asPublic]);
    const ikm = hkdfExpand(prkKey, keyInfo, 32);
    const prk = hkdfExtract(salt, ikm);
    const cek = hkdfExpand(prk,
      Buffer.from('Content-Encoding: aes128gcm\0', 'utf8'), 16);
    const nonce = hkdfExpand(prk,
      Buffer.from('Content-Encoding: nonce\0', 'utf8'), 12);
    const plain = Buffer.concat([
      Buffer.from(JSON.stringify(payload), 'utf8'), Buffer.from([2])]);
    const cipher = crypto.createCipheriv('aes-128-gcm', cek, nonce);
    const encrypted = Buffer.concat([cipher.update(plain), cipher.final(),
      cipher.getAuthTag()]);
    const header = Buffer.alloc(21);
    salt.copy(header, 0);
    header.writeUInt32BE(4096, 16);
    header[20] = asPublic.length;
    const body = Buffer.concat([header, asPublic, encrypted]);
    const audience = url.protocol + '//' + url.host;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    let response;
    try {
      response = await fetch(url, {
        method: 'POST', signal: controller.signal, body,
        headers: {
          'Content-Type': 'application/octet-stream',
          'Content-Encoding': 'aes128gcm',
          'Content-Length': String(body.length),
          TTL: '86400', Urgency: 'normal',
          Authorization: 'vapid t=' + vapidJwt(audience) +
            ', k=' + vapidKeys().publicKey
        }
      });
    } finally { clearTimeout(timer); }
    const ok = response.status >= 200 && response.status < 300;
    return { endpoint, host: url.host, ok, status: response.status,
      error: ok ? '' : 'Push service returned ' + response.status + '.' };
  } catch (e) {
    return { endpoint, host: url.host, ok: false, status: 0,
      error: 'Push delivery failed.' };
  }
}
// Workflow v2: conditions, variables, form inputs and more step types.
function workflowLookup(ctx, field) {
  const parts = String(field || '').split('.');
  let value = ctx;
  for (const part of parts) {
    if (!value || typeof value !== 'object') return undefined;
    value = value[part];
  }
  return value;
}
function workflowConditionMet(condition, ctx) {
  if (!condition || typeof condition !== 'object') return true;
  const field = condition.field || condition.name || condition.key || '';
  const actual = workflowLookup(ctx, field);
  const expected = condition.value !== undefined ? condition.value
    : condition.equals;
  const op = String(condition.operator || condition.op || 'equals')
    .toLowerCase();
  if (op === 'exists') return actual !== undefined && actual !== '';
  if (op === 'empty') return actual === undefined || actual === '';
  if (op === 'not_equals' || op === 'ne' || op === '!=')
    return String(actual) !== String(expected);
  if (op === 'contains')
    return String(actual || '').toLowerCase()
      .includes(String(expected || '').toLowerCase());
  if (op === 'not_contains')
    return !String(actual || '').toLowerCase()
      .includes(String(expected || '').toLowerCase());
  if (op === 'gt' || op === '>') return Number(actual) > Number(expected);
  if (op === 'gte' || op === '>=') return Number(actual) >= Number(expected);
  if (op === 'lt' || op === '<') return Number(actual) < Number(expected);
  if (op === 'lte' || op === '<=') return Number(actual) <= Number(expected);
  if (op === 'in')
    return Array.isArray(expected) &&
      expected.map(String).includes(String(actual));
  return String(actual) === String(expected);
}
function fillWorkflowVars(text, ctx) {
  let out = fillTemplate(text, ctx);
  out = out.replace(/\{\{\s*([a-zA-Z0-9_.]+)\s*\}\}/g, (match, field) => {
    const value = workflowLookup(ctx, field);
    if (value === undefined || value === null) return '';
    if (typeof value === 'object') return JSON.stringify(value);
    return String(value);
  });
  return out;
}
function runWorkflowV2(item, actor, opts) {
  const options = opts || {};
  const data = item ? (item.data || {}) : (options.workflow || {});
  const room = String(options.room || (item && item.room) ||
    data.room || '');
  const variables = Object.assign({}, data.variables || {},
    options.variables || {});
  const form = Object.assign({}, options.formData || options.form || {},
    options.inputs || {});
  const ctx = Object.assign({
    username: actor.username, user: actor.username, userId: actor.id,
    room, channelName: (findChannel(room) || {}).name || '',
    channel: (findChannel(room) || {}).name || '',
    text: String(options.text || ''), keyword: options.keyword || '',
    emoji: options.emoji || '', messageId: options.messageId || '',
    triggerType: options.triggerType || 'manual',
    form, inputs: form, variables
  }, variables, form);
  ctx.form = form;
  ctx.inputs = form;
  ctx.variables = variables;
  const conditions = options.conditions || data.conditions ||
    (data.condition ? [data.condition] : []);
  const started = Date.now();
  const run = {
    id: makeId('run'), workflowId: item ? item.id : (options.workflowId || ''),
    triggerType: ctx.triggerType, actorId: actor.id, room,
    status: 'completed', conditionMet: true, results: [],
    startedAt: started, finishedAt: started
  };
  if (Array.isArray(conditions) &&
      !conditions.every(c => workflowConditionMet(c, ctx))) {
    run.status = 'skipped';
    run.conditionMet = false;
    run.finishedAt = Date.now();
    recordWorkflowRun(item, actor, run);
    return run;
  }
  let steps = Array.isArray(options.steps) ? options.steps
    : (Array.isArray(data.steps) ? data.steps : []);
  if (!steps.length && item) {
    const legacy = runWorkflow(item, actor, {
      text: ctx.text, keyword: ctx.keyword
    });
    run.results = legacy;
    run.finishedAt = Date.now();
    if (legacy.some(r => !r.ok)) run.status = 'failed';
    recordWorkflowRun(item, actor, run);
    return run;
  }
  for (const step of steps.slice(0, 20)) {
    if (!step || typeof step !== 'object') continue;
    const rawType = String(step.type || '');
    const type = {
      message: 'post', post_message: 'post', dm: 'dm', send_dm: 'dm',
      task: 'task', create_task: 'task', list: 'list',
      list_item: 'list', add_list_item: 'list',
      create_list_item: 'list', status: 'status', set_status: 'status'
    }[rawType] || rawType;
    try {
      if (step.condition && !workflowConditionMet(step.condition, ctx)) {
        run.results.push({ type, ok: true, skipped: true });
        continue;
      }
      if (type === 'condition') {
        const met = workflowConditionMet(step, ctx);
        run.results.push({ type, ok: met, conditionMet: met });
        if (!met) break;
      } else if (type === 'noop') {
        run.results.push({ type, ok: true });
      } else if (type === 'post') {
        const targetRoom = String(step.room || room || '');
        const text = fillWorkflowVars(step.text || step.message, ctx).trim();
        if (!text || !validText(text, 4000))
          throw new Error('Message text is not valid.');
        if (!canPost(actor, targetRoom))
          throw new Error('No access to that channel.');
        const blocked = postBlock(actor, targetRoom, text);
        if (blocked && blocked[0] !== 429) throw new Error(blocked[1]);
        const msg = newMessage({ room: targetRoom, authorId: actor.id,
          text: '[workflow] ' + text });
        db.messages.push(msg);
        broadcastToRoom('message', { message: decorateMessage(msg) },
          targetRoom);
        run.results.push({ type, ok: true, messageId: msg.id,
          room: targetRoom });
      } else if (type === 'dm') {
        const target = findUser(step.userId || step.to || step.user) ||
          db.users.find(u => u.username ===
            String(step.username || '').trim().toLowerCase() && !u.bot);
        if (!target || target.bot) throw new Error('User not found.');
        const text = fillWorkflowVars(step.text || step.message, ctx).trim();
        if (!text || !validText(text, 4000))
          throw new Error('Message text is not valid.');
        const dmRoom = dmRoomId(actor.id, target.id);
        const msg = newMessage({ room: dmRoom, authorId: actor.id,
          text: '[workflow] ' + text });
        db.messages.push(msg);
        broadcastToRoom('message', { message: decorateMessage(msg) }, dmRoom);
        run.results.push({ type, ok: true, messageId: msg.id, room: dmRoom });
      } else if (type === 'task') {
        const title = fillWorkflowVars(step.title || step.text, ctx).trim();
        if (!title || title.length > 200)
          throw new Error('Task title is not valid.');
        const task = {
          id: makeId('x'), ownerId: actor.id, created: Date.now(),
          updated: Date.now(), title, room: String(step.room || room || ''),
          assigneeId: step.assigneeId || null, done: false,
          dueAt: Number(step.dueAt || 0),
          notes: String(step.notes || '').slice(0, 1000)
        };
        setExtra('task:' + task.id, task);
        run.results.push({ type, ok: true, taskId: task.id });
      } else if (type === 'list') {
        const title = fillWorkflowVars(step.title || step.text, ctx).trim();
        if (!title || title.length > 200)
          throw new Error('List item title is not valid.');
        const targetRoom = String(step.room || room || '');
        if (!canAccessRoom(actor, targetRoom))
          throw new Error('No access to that channel.');
        const listItem = {
          id: makeId('x'), kind: 'list_item', ownerId: actor.id,
          room: targetRoom, targetId: step.listId || step.targetId || null,
          data: { title, done: false, status: step.status || 'todo',
            workflowId: item ? item.id : '' },
          created: Date.now(), updated: Date.now()
        };
        if (!Array.isArray(db.slackExtras)) db.slackExtras = [];
        db.slackExtras.push(listItem);
        broadcastExtra('extra_created', listItem);
        run.results.push({ type, ok: true, itemId: listItem.id,
          listItemId: listItem.id, room: targetRoom });
      } else if (type === 'status') {
        const status = fillWorkflowVars(step.status || step.text, ctx)
          .trim().slice(0, 60);
        actor.status = status;
        if (step.presence &&
            ['online', 'away', 'busy', 'offline'].includes(step.presence))
          actor.presence = step.presence;
        if (step.statusEmoji !== undefined)
          actor.statusEmoji = String(step.statusEmoji || '').slice(0, 16);
        broadcast('user_updated', { user: publicUser(actor) });
        run.results.push({ type, ok: true, status });
      } else {
        run.results.push({ type, ok: false, error: 'Unknown step type.' });
      }
    } catch (e) {
      run.results.push({ type, ok: false, error: e.message });
    }
  }
  run.finishedAt = Date.now();
  if (run.results.some(r => !r.ok)) run.status = 'failed';
  if (item) {
    item.data.lastRunAt = Date.now();
    item.updated = Date.now();
  }
  recordWorkflowRun(item, actor, run);
  saveDb();
  return run;
}
function recordWorkflowRun(item, actor, run) {
  const room = run.room || (item && item.room) || '';
  if (room && canAccessRoom(actor, room)) {
    if (!Array.isArray(db.slackExtras)) db.slackExtras = [];
    const record = {
      id: makeId('x'), kind: 'workflow_run', ownerId: actor.id, room,
      targetId: item ? item.id : null,
      data: {
        runId: run.id, workflowId: run.workflowId,
        triggerType: run.triggerType, status: run.status,
        conditionMet: run.conditionMet, results: run.results,
        startedAt: run.startedAt, finishedAt: run.finishedAt
      },
      created: Date.now(), updated: Date.now()
    };
    db.slackExtras.push(record);
    broadcastExtra('extra_created', record);
  }
  const history = getExtra('workflow_runs', []);
  history.unshift(run);
  setExtra('workflow_runs', history.slice(0, 200));
  if (item) {
    item.data.history = Array.isArray(item.data.history)
      ? item.data.history : [];
    item.data.history.unshift({
      runId: run.id, status: run.status, triggerType: run.triggerType,
      startedAt: run.startedAt, finishedAt: run.finishedAt,
      results: run.results
    });
    item.data.history = item.data.history.slice(0, 50);
  }
}
function workflowReactionTrigger(user, msg, emoji) {
  const runs = [];
  for (const item of extraItems('workflow', msg.room)) {
    const data = item.data || {};
    const trigger = data.trigger && typeof data.trigger === 'object'
      ? data.trigger : {};
    const type = String(data.triggerType || trigger.type ||
      (typeof data.trigger === 'string' ? data.trigger : '')).toLowerCase();
    if (type !== 'reaction') continue;
    const wanted = data.emoji || trigger.emoji || data.reactionEmoji || '';
    if (wanted && wanted !== emoji) continue;
    const owner = findUser(item.ownerId);
    if (!owner || owner.bot || owner.banned ||
        !canAccessRoom(owner, msg.room)) continue;
    runs.push(runWorkflowV2(item, owner, {
      triggerType: 'reaction', emoji, messageId: msg.id,
      room: msg.room, text: msg.text
    }));
  }
  return runs;
}

// Public auth routes: remembered accounts, magic links, QR login and
// passkey login. Returns true when handled.
async function handlePublicAuth(req, res, url, method, route, parts) {
  const ip = clientIp(req);
  const csrfGuard = () => {
    if (!checkOrigin(req) || !checkCsrf(req, null)) {
      audit('csrf_rejected', 'ip=' + ip);
      sendError(res, 403, 'Bad request. Reload the page and try again.');
      return false;
    }
    return true;
  };
  if (route === '/api/auth/accounts' && method === 'GET') {
    const current = currentSession(req);
    const currentId = current ? current.user.id : '';
    const accounts = accountCookies(req)
      .map(account => accountJson(account, currentId));
    sendJson(res, 200, { accounts, currentId, activeId: currentId });
    return true;
  }
  const switchRoute = route === '/api/auth/accounts/switch' ||
    route === '/api/auth/switch';
  const removeRoute = route === '/api/auth/accounts/remove' ||
    route === '/api/auth/accounts/forget' ||
    (parts.length === 5 && parts[1] === 'auth' && parts[2] === 'accounts' &&
      parts[4] === 'remove') ||
    (parts.length === 4 && parts[1] === 'auth' && parts[2] === 'accounts' &&
      method === 'DELETE');
  if ((switchRoute || removeRoute) && (method === 'POST' ||
      method === 'DELETE')) {
    if (!checkOrigin(req)) {
      sendError(res, 403, 'Bad request. Reload the page and try again.');
      return true;
    }
    const body = method === 'DELETE' && !req.headers['content-length']
      ? {} : await readBody(req).catch(() => ({}));
    const wanted = String(body.userId || body.id || body.accountId ||
      (parts.length >= 4 && parts[2] === 'accounts' ? parts[3] : '') || '');
    const account = accountCookies(req).find(a => a.userId === wanted);
    if (!account) {
      sendError(res, 404, 'That account is not remembered on this device.');
      return true;
    }
    const current = currentSession(req);
    const currentCsrfOk = current && checkCsrf(req, current);
    if (!perAccountCsrfOk(req, account) && !(removeRoute && currentCsrfOk)) {
      audit('csrf_rejected', 'ip=' + ip);
      sendError(res, 403, 'Bad request. Reload the page and try again.');
      return true;
    }
    if (switchRoute) {
      if (account.user.banned) {
        sendError(res, 403, 'Your account is banned.');
        return true;
      }
      const seconds = Math.max(1, Math.floor(
        ((account.session.expires || Date.now() + SESSION_SECONDS * 1000) -
          Date.now()) / 1000));
      account.user.lastSeen = Date.now();
      saveDb();
      audit('account_switch', 'ip=' + ip + ' user=' + account.user.username);
      const secure = secureCookieSuffix(req);
      const cookies = [
        'hacko_session=' + account.token +
          '; HttpOnly; Path=/; SameSite=Lax; Max-Age=' + seconds + secure,
        'hacko_csrf=' + account.csrf +
          '; Path=/; SameSite=Lax; Max-Age=' + seconds + secure
      ];
      const out = stateFor(account.user);
      out.sessionExpires = account.session.expires || 0;
      out.remember = account.remember;
      out.trustedDevice = account.trustedDevice;
      out.deviceId = account.deviceId;
      out.deviceName = account.deviceName;
      out.session = { expires: out.sessionExpires,
        remember: account.remember, trustedDevice: account.trustedDevice,
        deviceId: account.deviceId, deviceName: account.deviceName };
      sendJson(res, 200, out, { 'Set-Cookie': cookies });
      return true;
    }
    delete db.sessions[account.hash];
    pruneSessionMeta();
    saveDb();
    audit('account_removed', 'ip=' + ip + ' user=' + account.user.username);
    const cookies = clearAccountCookies(account.userId);
    if (current && current.user.id === account.userId) {
      cookies.push('hacko_session=; HttpOnly; Path=/; Max-Age=0');
      cookies.push('hacko_csrf=; Path=/; Max-Age=0');
    }
    sendJson(res, 200, { ok: true, removed: account.userId },
      { 'Set-Cookie': cookies });
    return true;
  }
  if (['/api/auth/signout-all', '/api/auth/sign-out-all',
      '/api/auth/logout-all'].includes(route) && method === 'POST') {
    if (!checkOrigin(req)) {
      sendError(res, 403, 'Bad request. Reload the page and try again.');
      return true;
    }
    const body = await readBody(req).catch(() => ({}));
    const accounts = accountCookies(req);
    const current = currentSession(req);
    const csrfOk = (current && checkCsrf(req, current)) ||
      accounts.some(account => perAccountCsrfOk(req, account));
    if (!csrfOk) {
      audit('csrf_rejected', 'ip=' + ip);
      sendError(res, 403, 'Bad request. Reload the page and try again.');
      return true;
    }
    const everywhere = body.scope === 'everywhere' ||
      body.scope === 'all-sessions' || body.everywhere === true;
    const userIds = new Set(accounts.map(a => a.userId));
    if (current) userIds.add(current.user.id);
    let revoked = 0;
    for (const [hash, session] of Object.entries(db.sessions)) {
      const deviceAccount = accounts.some(a => a.hash === hash);
      if (deviceAccount || (everywhere && userIds.has(session.userId)) ||
          (current && hash === current.hash)) {
        delete db.sessions[hash];
        revoked++;
      }
    }
    pruneSessionMeta();
    saveDb();
    audit('signout_all', 'ip=' + ip + ' revoked=' + revoked);
    const cookies = [
      'hacko_session=; HttpOnly; Path=/; Max-Age=0',
      'hacko_csrf=; Path=/; Max-Age=0'
    ];
    for (const account of accounts)
      cookies.push(...clearAccountCookies(account.userId));
    sendJson(res, 200, { ok: true, revoked }, { 'Set-Cookie': cookies });
    return true;
  }
  if ((route === '/api/auth/password-reset' ||
      route === '/api/auth/reset-password') && method === 'POST') {
    if (!csrfGuard()) return true;
    if (!rateAllow('password-reset-ip:' + ip, 20, 600)) {
      sendError(res, 429, 'Too many attempts. Try again later.');
      return true;
    }
    const body = await readBody(req);
    const code = normalizeResetCode(body.code || body.token || '');
    const password = String(body.password || body.newPassword || '');
    if (password.length < 8 || password.length > 128 ||
        /[\x00-\x1f\x7f]/.test(password)) {
      sendError(res, 400, 'Password must be at least 8 characters.');
      return true;
    }
    if (!rateAllow('password-reset-code:' +
        sha256Hex(code).slice(0, 16), 10, 600)) {
      sendError(res, 429, 'Too many attempts. Try again later.');
      return true;
    }
    prunePasswordResets();
    const codeHash = sha256Hex(code);
    const item = code.length === 16 ? (db.slackExtras || []).find(e =>
      e.kind === 'password_reset' && e.data &&
      typeof e.data.codeHash === 'string' &&
      e.data.codeHash.length === codeHash.length &&
      crypto.timingSafeEqual(Buffer.from(e.data.codeHash),
        Buffer.from(codeHash))) : null;
    const data = item ? item.data : null;
    const target = item ? findUser(item.ownerId) : null;
    if (!item || !data || data.usedAt ||
        Number(data.expiresAt || 0) <= Date.now() ||
        !target || target.bot || target.banned) {
      audit('password_reset_failed', 'ip=' + ip);
      sendError(res, 401, 'That reset code is not valid any more.');
      return true;
    }
    target.salt = crypto.randomBytes(16).toString('hex');
    target.passHash = hashPassword(password, target.salt);
    setPasswordChanged(target);
    data.usedAt = Date.now();
    item.updated = data.usedAt;
    // Kill any other unused codes and every old session.
    db.slackExtras = db.slackExtras.filter(e =>
      e === item || !(e.kind === 'password_reset' &&
        e.ownerId === target.id && !(e.data || {}).usedAt));
    revokeUserCredentials(target.id);
    queueAuditEvent('password_reset_used', target.id,
      'user=' + target.username);
    saveDb();
    audit('password_reset_used', 'ip=' + ip + ' user=' + target.username);
    sendJson(res, 200, { ok: true,
      message: 'Password changed. Log in with your new password.' }, {
      'Set-Cookie': [
        'hacko_session=; HttpOnly; Path=/; Max-Age=0',
        'hacko_csrf=; Path=/; Max-Age=0'
      ]
    });
    return true;
  }
  if ((route === '/api/auth/magic/request' ||
      route === '/api/auth/magic-link/request' ||
      route === '/api/auth/magic') && method === 'POST') {
    if (!csrfGuard()) return true;
    if (!rateAllow('magic-ip:' + ip, 10, 3600)) {
      sendError(res, 429, 'Too many attempts. Try again later.');
      return true;
    }
    const body = await readBody(req);
    const identifier = String(body.email || body.username ||
      body.identifier || '').trim().toLowerCase();
    const user = identifier ? db.users.find(u => !u.bot &&
      (u.username === identifier ||
        (u.email && u.email.toLowerCase() === identifier))) : null;
    if (user && !user.banned) {
      const token = b64url(crypto.randomBytes(32));
      const links = magicLinks();
      links.push({
        id: makeId('magic'), userId: user.id,
        tokenHash: sha256Hex(token),
        created: Date.now(), expires: Date.now() + 15 * 60 * 1000,
        usedAt: 0, remember: !!body.remember,
        deviceId: cleanDeviceId(body.deviceId),
        deviceName: String(body.deviceName || '').slice(0, 80)
      });
      saveMagicLinks(links);
      saveDb();
      audit('magic_link_requested', 'ip=' + ip + ' user=' + user.username);
    }
    sendJson(res, 200, {
      ok: true,
      message: 'If that account exists, a sign in link is on its way. ' +
        'Ask an admin if you do not get it.'
    });
    return true;
  }
  if ((route === '/api/auth/magic/consume' ||
      route === '/api/auth/magic-link/consume') && method === 'POST') {
    if (!csrfGuard()) return true;
    if (!rateAllow('magic-consume-ip:' + ip, 20, 600)) {
      sendError(res, 429, 'Too many attempts. Try again later.');
      return true;
    }
    const body = await readBody(req);
    const token = String(body.token || '').trim();
    const links = magicLinks();
    const link = token ? links.find(l => l.tokenHash === sha256Hex(token))
      : null;
    if (!link || link.usedAt || link.expires <= Date.now()) {
      sendError(res, 401, 'That sign in link is not valid any more.');
      return true;
    }
    const user = findUser(link.userId);
    if (!user || user.bot || user.banned) {
      sendError(res, 403, 'Your account is banned.');
      return true;
    }
    if (user.totpEnabled &&
        !verifyTotp(user, body.totp || body.code || body.totpCode)) {
      saveDb();
      sendJson(res, 401, {
        error: 'Enter your authenticator code.', totpRequired: true
      });
      return true;
    }
    const blocked = authPolicyBlock(user, {});
    if (blocked) {
      sendJson(res, blocked[0],
        Object.assign({ error: blocked[1] }, blocked[2] || {}));
      return true;
    }
    link.usedAt = Date.now();
    delete link.tokenPlain;
    saveMagicLinks(links);
    recordLogin(user, ip, true, req.headers['user-agent']);
    const cookies = startSession(req, user, {
      remember: body.remember !== undefined ? body.remember : link.remember,
      deviceId: body.deviceId || link.deviceId,
      deviceName: body.deviceName || link.deviceName
    });
    audit('magic_link_used', 'ip=' + ip + ' user=' + user.username);
    sendJson(res, 200, authState(user, cookies), { 'Set-Cookie': cookies });
    return true;
  }
  const qrPrefix = route.startsWith('/api/auth/qr/') ||
    route.startsWith('/api/auth/qr-login/');
  if (qrPrefix && (method === 'POST' || method === 'GET')) {
    const action = parts[parts.length - 1];
    if (action === 'start' && method === 'POST') {
      if (!csrfGuard()) return true;
      if (!rateAllow('qr-ip:' + ip, 20, 600)) {
        sendError(res, 429, 'Too many attempts. Try again later.');
        return true;
      }
      const body = await readBody(req);
      const id = makeId('qr');
      const secret = b64url(crypto.randomBytes(32));
      const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
      const store = qrLogins();
      store[id] = {
        id, secretHash: sha256Hex(secret), codeHash: sha256Hex(code),
        status: 'pending', userId: '', created: Date.now(),
        expires: Date.now() + 5 * 60 * 1000,
        remember: !!body.remember,
        deviceId: cleanDeviceId(body.deviceId),
        deviceName: String(body.deviceName || '').slice(0, 80)
      };
      saveQrLogins(store);
      saveDb();
      sendJson(res, 201, {
        ok: true, id, qrId: id, secret, code,
        status: 'pending', expiresAt: store[id].expires,
        expires: store[id].expires,
        url: '/login?qr=' + encodeURIComponent(id) +
          '&code=' + encodeURIComponent(code),
        deepLink: 'hacko://qr-login?id=' + encodeURIComponent(id) +
          '&code=' + encodeURIComponent(code)
      });
      return true;
    }
    if (action === 'status' && (method === 'GET' || method === 'POST')) {
      const body = method === 'POST' ? await readBody(req).catch(() => ({}))
        : {};
      const id = String(body.id || body.qrId ||
        url.searchParams.get('id') || url.searchParams.get('qrId') || '');
      const secret = String(body.secret ||
        url.searchParams.get('secret') || '');
      const entry = qrLogins()[id];
      if (!entry || !secret || sha256Hex(secret) !== entry.secretHash) {
        sendError(res, 404, 'That QR login was not found.');
        return true;
      }
      const status = entry.expires <= Date.now() &&
        entry.status === 'pending' ? 'expired' : entry.status;
      const approver = entry.userId ? findUser(entry.userId) : null;
      sendJson(res, 200, {
        ok: true, id, qrId: id, status, expiresAt: entry.expires,
        username: status === 'approved' && approver
          ? approver.username : '',
        displayName: status === 'approved' && approver
          ? (approver.displayName || approver.username) : ''
      });
      return true;
    }
    if ((action === 'approve' || action === 'deny') && method === 'POST') {
      const current = currentSession(req);
      if (!current) {
        sendError(res, 401, 'Not logged in.');
        return true;
      }
      if (!checkOrigin(req) || !checkCsrf(req, current)) {
        sendError(res, 403,
          'Bad request. Reload the page and try again.');
        return true;
      }
      const body = await readBody(req);
      const store = qrLogins();
      let entry = store[String(body.id || body.qrId || '')];
      if (!entry && body.code) {
        entry = Object.values(store).find(e =>
          e.codeHash === sha256Hex(String(body.code).trim()) &&
          e.status === 'pending' && e.expires > Date.now());
      }
      if (!entry || entry.status !== 'pending' ||
          entry.expires <= Date.now()) {
        sendError(res, 404, 'That QR login was not found.');
        return true;
      }
      if (body.code && sha256Hex(String(body.code).trim()) !== entry.codeHash) {
        sendError(res, 400, 'That code is not right.');
        return true;
      }
      entry.status = action === 'approve' ? 'approved' : 'denied';
      entry.userId = current.user.id;
      entry.decidedAt = Date.now();
      saveQrLogins(store);
      saveDb();
      audit('qr_login_' + entry.status,
        'ip=' + ip + ' user=' + current.user.username);
      sendJson(res, 200, { ok: true, id: entry.id, status: entry.status });
      return true;
    }
    if (action === 'claim' && method === 'POST') {
      if (!csrfGuard()) return true;
      if (!rateAllow('qr-claim-ip:' + ip, 30, 600)) {
        sendError(res, 429, 'Too many attempts. Try again later.');
        return true;
      }
      const body = await readBody(req);
      const id = String(body.id || body.qrId || '');
      const store = qrLogins();
      const entry = store[id];
      if (!entry || !body.secret ||
          sha256Hex(String(body.secret)) !== entry.secretHash) {
        sendError(res, 404, 'That QR login was not found.');
        return true;
      }
      if (body.code &&
          sha256Hex(String(body.code).trim()) !== entry.codeHash) {
        sendError(res, 400, 'That code is not right.');
        return true;
      }
      if (entry.expires <= Date.now()) {
        sendError(res, 401, 'That QR login has expired.');
        return true;
      }
      if (entry.status !== 'approved') {
        sendJson(res, 409, {
          error: entry.status === 'denied'
            ? 'That QR login was denied.' : 'That QR login is not approved yet.',
          status: entry.status
        });
        return true;
      }
      const user = findUser(entry.userId);
      if (!user || user.bot || user.banned) {
        sendError(res, 403, 'Your account is banned.');
        return true;
      }
      entry.status = 'claimed';
      entry.claimedAt = Date.now();
      saveQrLogins(store);
      recordLogin(user, ip, true, req.headers['user-agent']);
      const cookies = startSession(req, user, {
        remember: body.remember !== undefined ? body.remember
          : entry.remember,
        deviceId: body.deviceId || entry.deviceId,
        deviceName: body.deviceName || entry.deviceName
      });
      audit('qr_login_claimed', 'ip=' + ip + ' user=' + user.username);
      sendJson(res, 200, authState(user, cookies),
        { 'Set-Cookie': cookies });
      return true;
    }
    sendError(res, 404, 'Not found.');
    return true;
  }
  const passkeyLoginOptions =
    route === '/api/auth/passkey/login/options' ||
    route === '/api/auth/passkeys/login/options';
  const passkeyLoginVerify =
    route === '/api/auth/passkey/login/verify' ||
    route === '/api/auth/passkeys/login/verify';
  if (passkeyLoginOptions && method === 'POST') {
    if (!csrfGuard()) return true;
    if (!rateAllow('passkey-ip:' + ip, 30, 600)) {
      sendError(res, 429, 'Too many attempts. Try again later.');
      return true;
    }
    const body = await readBody(req);
    const username = String(body.username || '').trim().toLowerCase();
    const user = username ? db.users.find(u =>
      u.username === username && !u.bot) : null;
    const challenge = createPasskeyChallenge(
      user ? user.id : '', 'login', username);
    sendJson(res, 200, {
      challenge, rpId: rpIdFor(req), timeout: 300000,
      userVerification: 'preferred',
      allowCredentials: user ? passkeysFor(user.id).map(k => ({
        type: 'public-key', id: k.id, transports: k.transports || []
      })) : []
    });
    return true;
  }
  if (passkeyLoginVerify && method === 'POST') {
    if (!csrfGuard()) return true;
    if (!rateAllow('passkey-ip:' + ip, 30, 600)) {
      sendError(res, 429, 'Too many attempts. Try again later.');
      return true;
    }
    const body = await readBody(req);
    const credential = body.credential && typeof body.credential === 'object'
      ? body.credential : body;
    const response = credential.response || {};
    const credId = String(credential.id || credential.rawId || '');
    let owner = null;
    let storedKey = null;
    for (const candidate of db.users) {
      if (candidate.bot) continue;
      const found = passkeysFor(candidate.id).find(k => k.id === credId);
      if (found) { owner = candidate; storedKey = found; break; }
    }
    const clientData = b64urlDecode(response.clientDataJSON || '');
    const authData = b64urlDecode(response.authenticatorData || '');
    const signature = b64urlDecode(response.signature || '');
    if (!owner || !storedKey || !clientData || !authData || !signature) {
      sendError(res, 401, 'That passkey was not recognised.');
      return true;
    }
    if (!verifyClientData(req, clientData, 'webauthn.get', 'login',
        owner.id)) {
      sendError(res, 401, 'That passkey response was not valid.');
      return true;
    }
    const parsed = parseAuthData(req, authData, false);
    if (!parsed) {
      sendError(res, 401, 'That passkey response was not valid.');
      return true;
    }
    if (parsed.counter !== 0 && storedKey.counter &&
        parsed.counter <= storedKey.counter) {
      sendError(res, 401, 'That passkey response was not valid.');
      return true;
    }
    const signed = Buffer.concat([authData,
      crypto.createHash('sha256').update(clientData).digest()]);
    let signatureOk = false;
    try {
      const key = crypto.createPublicKey(
        { key: storedKey.publicKey, format: 'jwk' });
      signatureOk = crypto.verify('sha256', signed,
        { key, dsaEncoding: 'der' }, signature);
    } catch (e) { signatureOk = false; }
    if (!signatureOk) {
      recordLoginFailure(owner, req, 'passkey');
      saveDb();
      sendError(res, 401, 'That passkey response was not valid.');
      return true;
    }
    if (owner.banned) {
      sendError(res, 403, 'Your account is banned.');
      return true;
    }
    const blocked = authPolicyBlock(owner, { passkey: true });
    if (blocked) {
      sendJson(res, blocked[0],
        Object.assign({ error: blocked[1] }, blocked[2] || {}));
      return true;
    }
    storedKey.counter = parsed.counter;
    storedKey.lastUsed = Date.now();
    const keys = passkeysFor(owner.id)
      .map(k => k.id === storedKey.id ? storedKey : k);
    savePasskeys(owner.id, keys);
    recordLogin(owner, ip, true, req.headers['user-agent']);
    const cookies = startSession(req, owner, {
      remember: body.remember, deviceId: body.deviceId,
      deviceName: body.deviceName
    });
    audit('passkey_login', 'ip=' + ip + ' user=' + owner.username);
    sendJson(res, 200, authState(owner, cookies),
      { 'Set-Cookie': cookies });
    return true;
  }
  return false;
}

// Authenticated v2 and account memory routes. Returns true when handled.
async function handleMemoryRoutes(req, res, url, user, method, route, parts) {
  const ip = clientIp(req);
  if (route === '/api/auth/devices' && method === 'GET') {
    const devices = trustedDevicesFor(user.id).map(deviceJson);
    sendJson(res, 200, { devices, trustedDevices: devices });
    return true;
  }
  if ((route === '/api/auth/devices' ||
      route === '/api/auth/devices/trust') && method === 'POST') {
    const body = await readBody(req);
    const deviceId = cleanDeviceId(body.deviceId || body.id);
    if (!deviceId) {
      sendError(res, 400, 'Device id is not valid.');
      return true;
    }
    const device = upsertTrustedDevice(user, deviceId,
      String(body.deviceName || body.name || '').slice(0, 80), req);
    saveDb();
    const devices = trustedDevicesFor(user.id).map(deviceJson);
    sendJson(res, 201, { ok: true, device: deviceJson(device),
      devices, trustedDevices: devices });
    return true;
  }
  if ((route === '/api/auth/devices' ||
      route === '/api/auth/devices/revoke' ||
      (parts.length === 4 && parts[1] === 'auth' &&
        parts[2] === 'devices')) &&
      (method === 'DELETE' || method === 'POST')) {
    const body = req.headers['content-length']
      ? await readBody(req).catch(() => ({})) : {};
    const deviceId = cleanDeviceId(body.deviceId || body.id ||
      url.searchParams.get('deviceId') ||
      (parts.length === 4 ? decodeURIComponent(parts[3]) : ''));
    if (!deviceId) {
      sendError(res, 400, 'Device id is not valid.');
      return true;
    }
    const before = trustedDevicesFor(user.id);
    const after = before.filter(d => d.deviceId !== deviceId);
    setExtra('trusted_devices:' + user.id, after);
    saveDb();
    const devices = after.map(deviceJson);
    sendJson(res, 200, { ok: true, removed: before.length - after.length,
      devices, trustedDevices: devices });
    return true;
  }
  const passkeyRegisterOptions =
    route === '/api/auth/passkey/register/options' ||
    route === '/api/auth/passkeys/register/options';
  const passkeyRegisterVerify =
    route === '/api/auth/passkey/register/verify' ||
    route === '/api/auth/passkeys/register/verify';
  if (passkeyRegisterOptions && method === 'POST') {
    if (!rateAllow('passkey-reauth:' + user.id, 10, 600))
      return sendError(res, 429, 'Slow down a bit.'), true;
    const body = await readBody(req).catch(() => ({}));
    if (!passwordOk(user,
        body.password || body.currentPassword || ''))
      return sendError(res, 401,
        'Enter your password to add a passkey.'), true;
    const challenge = createPasskeyChallenge(user.id, 'register',
      user.username, Date.now());
    sendJson(res, 200, {
      challenge,
      rp: { id: rpIdFor(req), name: workspaceSettings().name || 'Hacko' },
      user: {
        id: b64url(Buffer.from(user.id, 'utf8')),
        name: user.username,
        displayName: user.displayName || user.username
      },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      timeout: 300000, attestation: 'none',
      authenticatorSelection: {
        residentKey: 'preferred', userVerification: 'preferred'
      },
      excludeCredentials: passkeysFor(user.id).map(k => ({
        type: 'public-key', id: k.id, transports: k.transports || []
      })),
      name: String(body.name || '').slice(0, 80)
    });
    return true;
  }
  if (passkeyRegisterVerify && method === 'POST') {
    const body = await readBody(req, 131072);
    const credential = body.credential && typeof body.credential === 'object'
      ? body.credential : body;
    const response = credential.response || {};
    const clientData = b64urlDecode(response.clientDataJSON || '');
    const attestation = b64urlDecode(response.attestationObject || '');
    if (!clientData || !attestation) {
      sendError(res, 400, 'That passkey response was not valid.');
      return true;
    }
    const verifiedData = verifyClientData(req, clientData,
      'webauthn.create', 'register', user.id);
    if (!verifiedData ||
        !(verifiedData.entry.reauthAt &&
          verifiedData.entry.reauthAt > Date.now() - 5 * 60 * 1000) &&
        !passwordOk(user, body.password || body.currentPassword || '')) {
      sendError(res, 401,
        'Enter your password to add a passkey.');
      return true;
    }
    let attested;
    try { attested = cborDecode(attestation, 0)[0]; } catch (e) {
      sendError(res, 400, 'That passkey response was not valid.');
      return true;
    }
    if (!(attested instanceof Map) ||
        !Buffer.isBuffer(attested.get('authData'))) {
      sendError(res, 400, 'That passkey response was not valid.');
      return true;
    }
    const parsed = parseAuthData(req, attested.get('authData'), true);
    if (!parsed || !parsed.credentialId || !parsed.publicKey) {
      sendError(res, 400, 'That passkey response was not valid.');
      return true;
    }
    const givenId = String(credential.id || credential.rawId || '');
    if (givenId && givenId !== parsed.credentialId) {
      sendError(res, 400, 'That passkey response was not valid.');
      return true;
    }
    const existing = passkeysFor(user.id);
    if (existing.some(k => k.id === parsed.credentialId)) {
      sendError(res, 409, 'That passkey is already registered.');
      return true;
    }
    const transports = Array.isArray(response.transports)
      ? response.transports.map(String).slice(0, 10)
      : (Array.isArray(credential.transports)
        ? credential.transports.map(String).slice(0, 10) : []);
    const stored = {
      id: parsed.credentialId, publicKey: parsed.publicKey,
      counter: parsed.counter,
      name: String(body.name || credential.name || 'Passkey').slice(0, 80),
      transports, created: Date.now(), lastUsed: 0,
      deviceType: String(credential.authenticatorAttachment || ''),
      backedUp: !!(parsed.flags & 0x10)
    };
    existing.push(stored);
    savePasskeys(user.id, existing);
    saveDb();
    audit('passkey_registered', 'ip=' + ip + ' user=' + user.username);
    sendJson(res, 201, { ok: true, passkey: passkeyJson(stored),
      passkeys: existing.map(passkeyJson) });
    return true;
  }
  if ((route === '/api/auth/passkeys' ||
      route === '/api/auth/passkey') && method === 'GET') {
    const passkeys = passkeysFor(user.id).map(passkeyJson);
    sendJson(res, 200, { passkeys, items: passkeys });
    return true;
  }
  if (((route === '/api/auth/passkeys' || route === '/api/auth/passkey') &&
      method === 'DELETE') ||
      (parts.length === 4 && parts[1] === 'auth' &&
        (parts[2] === 'passkeys' || parts[2] === 'passkey') &&
        (method === 'DELETE' || method === 'POST'))) {
    if (!rateAllow('passkey-reauth:' + user.id, 10, 600))
      return sendError(res, 429, 'Slow down a bit.'), true;
    const body = req.headers['content-length']
      ? await readBody(req).catch(() => ({})) : {};
    if (!passwordOk(user,
        body.password || body.currentPassword || ''))
      return sendError(res, 401,
        'Enter your password to remove a passkey.'), true;
    const id = String(body.id || body.credentialId ||
      url.searchParams.get('id') ||
      (parts.length === 4 ? decodeURIComponent(parts[3]) : ''));
    const before = passkeysFor(user.id);
    const after = before.filter(k => k.id !== id);
    if (after.length === before.length) {
      sendError(res, 404, 'Passkey not found.');
      return true;
    }
    savePasskeys(user.id, after);
    saveDb();
    sendJson(res, 200, { ok: true, passkeys: after.map(passkeyJson) });
    return true;
  }
  if (route === '/api/admin/password-reset' && method === 'POST') {
    if (!isAdmin(user)) {
      sendError(res, 403, 'Admins only.');
      return true;
    }
    if (!rateAllow('password-reset-admin:' + user.id, 20, 3600)) {
      sendError(res, 429, 'Too many reset codes. Try again later.');
      return true;
    }
    const body = await readBody(req);
    const wantedId = String(body.userId || body.id || '');
    const wantedName = String(body.username || '').trim().toLowerCase();
    const target = wantedId ? findUser(wantedId)
      : db.users.find(u => u.username === wantedName);
    if (!target || target.bot) {
      sendError(res, 404, 'User not found.');
      return true;
    }
    // A non-owner admin must not reset another admin or the owner
    // and take that account over.
    if (isAdmin(target) && target.id !== user.id && !isOwnerUser(user)) {
      sendError(res, 403, 'Only the owner can reset an admin password.');
      return true;
    }
    if (!rateAllow('password-reset-target:' + target.id, 10, 3600)) {
      sendError(res, 429, 'Too many reset codes for that user.');
      return true;
    }
    const made = createPasswordReset(user, target);
    saveDb();
    audit('password_reset_created',
      'ip=' + ip + ' admin=' + user.username +
      ' user=' + target.username);
    sendJson(res, 201, {
      ok: true, code: made.code, url: made.url,
      expiresAt: made.expiresAt, expires: made.expiresAt,
      user: { id: target.id, username: target.username }
    });
    return true;
  }
  if (route === '/api/admin/magic-links' && method === 'GET') {
    if (!isOwnerUser(user)) {
      sendError(res, 403, 'Workspace owner only.');
      return true;
    }
    const links = magicLinks()
      .sort((a, b) => b.created - a.created)
      .map(link => {
        const owner = findUser(link.userId);
        // Metadata only. The live token is never returned or stored.
        return {
          id: link.id, userId: link.userId,
          username: owner ? owner.username : '',
          email: owner ? (owner.email || '') : '',
          created: link.created, expires: link.expires,
          expiresAt: link.expires, used: !!link.usedAt,
          usedAt: link.usedAt || 0
        };
      });
    sendJson(res, 200, { links, magicLinks: links });
    return true;
  }
  if (route === '/api/v2/recap' && method === 'GET') {
    const hours = Math.max(1, Math.min(24 * 30,
      Math.floor(Number(url.searchParams.get('hours') ||
        (Number(url.searchParams.get('days') || 1) * 24))) || 24));
    const since = Number(url.searchParams.get('since')) ||
      Date.now() - hours * 3600000;
    const roomParam = url.searchParams.get('room') ||
      url.searchParams.get('channel') || '';
    if (roomParam && !canAccessRoom(user, roomParam)) {
      sendError(res, 403, 'No access to that room.');
      return true;
    }
    const rooms = roomParam ? [roomParam]
      : db.channels.filter(c => isJoined(user, c.id)).map(c => c.id);
    if (!roomParam) {
      for (const other of db.users) {
        if (other.id === user.id || other.bot) continue;
        const dm = dmRoomId(user.id, other.id);
        if (db.messages.some(m => m.room === dm && m.ts >= since &&
            !m.deleted)) rooms.push(dm);
      }
    }
    const needle = '@' + user.username;
    const roomList = [];
    const mentions = [];
    const decisions = [];
    const questions = [];
    const actionItems = [];
    const highlights = [];
    let totalMessages = 0;
    let totalUnread = 0;
    for (const room of rooms) {
      const msgs = db.messages.filter(m => m.room === room && !m.deleted &&
        m.text && m.ts >= since).sort((a, b) => a.ts - b.ts);
      const unread = unreadCount(user, room);
      totalMessages += msgs.length;
      totalUnread += unread;
      const channel = findChannel(room);
      let roomName = channel ? '#' + channel.name : room;
      const dm = dmParts(room);
      if (!channel && dm) {
        const other = findUser(dm[0] === user.id ? dm[1] : dm[0]);
        if (other) roomName = other.displayName || other.username;
      }
      const cite = (m) => ({
        messageId: m.id, room, roomName, authorId: m.authorId,
        author: (findUser(m.authorId) || {}).username || m.webhookName || '',
        text: m.text.slice(0, 300), ts: m.ts,
        url: '/?room=' + encodeURIComponent(room) + '&message=' + m.id
      });
      for (const m of msgs) {
        if (m.authorId !== user.id &&
            m.text.toLowerCase().includes(needle) && mentions.length < 50)
          mentions.push(cite(m));
        if (/\b(decided|decision|agreed|going with|we will)\b/i
            .test(m.text) && decisions.length < 50)
          decisions.push(cite(m));
        if (m.text.trim().endsWith('?') && questions.length < 50)
          questions.push(cite(m));
        if (/\b(todo|action|please|need to|will do|follow up)\b/i
            .test(m.text) && actionItems.length < 50)
          actionItems.push(cite(m));
      }
      const scored = msgs.map(m => ({
        m, score: (m.text.toLowerCase().includes(needle) ? 5 : 0) +
          Object.values(m.reactions || {})
            .reduce((sum, voters) => sum + voters.length, 0) +
          (m.pinned ? 3 : 0) + Math.min(2, m.text.length / 200)
      })).sort((a, b) => b.score - a.score).slice(0, 3);
      for (const entry of scored) {
        if (highlights.length < 20) highlights.push(cite(entry.m));
      }
      if (msgs.length || unread) {
        roomList.push({
          room, roomName, unread, messageCount: msgs.length,
          mentions: msgs.filter(m => m.authorId !== user.id &&
            m.text.toLowerCase().includes(needle)).length,
          summary: msgs.slice(-5).map(m => m.text.slice(0, 300)),
          highlights: scored.map(entry => cite(entry.m))
        });
      }
    }
    roomList.sort((a, b) => b.messageCount - a.messageCount);
    highlights.sort((a, b) => b.ts - a.ts);
    const summaryText = totalMessages
      ? totalMessages + ' messages across ' + roomList.length +
        ' rooms, ' + mentions.length + ' mentions, ' + totalUnread +
        ' unread.'
      : 'Nothing new in that period.';
    sendJson(res, 200, {
      since, hours, generatedAt: Date.now(), summary: summaryText,
      summaryText, totals: {
        messages: totalMessages, unread: totalUnread,
        mentions: mentions.length, rooms: roomList.length,
        decisions: decisions.length, questions: questions.length,
        actionItems: actionItems.length
      },
      rooms: roomList, mentions, decisions, questions, actionItems,
      highlights, citations: highlights
    });
    return true;
  }
  if (route === '/api/v2/search' && method === 'GET') {
    const rawQ = String(url.searchParams.get('q') ||
      url.searchParams.get('query') || '').slice(0, 300);
    const tab = String(url.searchParams.get('tab') ||
      url.searchParams.get('type') || 'all').toLowerCase();
    const sort = String(url.searchParams.get('sort') || 'relevance')
      .toLowerCase();
    const limit = Math.max(1, Math.min(100,
      Math.floor(Number(url.searchParams.get('limit') || 50)) || 50));
    const offset = Math.max(0,
      Math.floor(Number(url.searchParams.get('offset') || 0)) || 0);
    const filters = {
      from: url.searchParams.get('from') || '',
      in: url.searchParams.get('in') || '',
      before: url.searchParams.get('before') || '',
      after: url.searchParams.get('after') || '',
      has: url.searchParams.get('has') || '',
      is: url.searchParams.get('is') || ''
    };
    let q = rawQ;
    q = q.replace(/\b(from|in|before|after|has|is):(\S+)/gi,
      (match, key, value) => {
        filters[key.toLowerCase()] = value;
        return '';
      }).trim();
    const phrases = [];
    q = q.replace(/"([^"]+)"/g, (match, phrase) => {
      phrases.push(phrase.toLowerCase());
      return '';
    }).trim();
    const excludes = [];
    const terms = [];
    for (const word of q.split(/\s+/).filter(Boolean)) {
      if (word.startsWith('-') && word.length > 1)
        excludes.push(word.slice(1).toLowerCase());
      else terms.push(word.toLowerCase());
    }
    const parseWhen = (value) => {
      if (!value) return 0;
      const num = Number(value);
      if (Number.isFinite(num) && num > 0)
        return num < 100000000000 ? num * 1000 : num;
      const parsed = Date.parse(value);
      return Number.isFinite(parsed) ? parsed : 0;
    };
    const beforeTs = parseWhen(filters.before);
    const afterTs = parseWhen(filters.after);
    const fromUser = filters.from ? db.users.find(u =>
      u.username === filters.from.replace(/^@/, '').toLowerCase()) : null;
    const inChannel = filters.in ? db.channels.find(c =>
      c.name === filters.in.replace(/^#/, '').toLowerCase() ||
      c.id === filters.in) : null;
    const scoreText = (text) => {
      const lower = String(text || '').toLowerCase();
      let score = 0;
      for (const phrase of phrases) {
        if (!lower.includes(phrase)) return -1;
        score += 10;
      }
      for (const term of terms) {
        if (!lower.includes(term)) return -1;
        score += lower.startsWith(term) ? 3 : 1;
        score += Math.min(3, lower.split(term).length - 1);
      }
      for (const exclude of excludes) {
        if (lower.includes(exclude)) return -1;
      }
      return score;
    };
    const results = [];
    const wantMessages = ['all', 'messages', 'message'].includes(tab);
    const wantFiles = ['all', 'files', 'file'].includes(tab);
    const wantChannels = ['all', 'channels', 'channel'].includes(tab);
    const wantUsers = ['all', 'users', 'user', 'people'].includes(tab);
    const wantExtras = ['all', 'canvases', 'canvas', 'lists', 'list',
      'extras', 'docs'].includes(tab);
    if (wantMessages) {
      for (const m of db.messages) {
        if (m.deleted || !canAccessRoom(user, m.room)) continue;
        if (filters.from && (!fromUser || m.authorId !== fromUser.id))
          continue;
        if (filters.in && m.room !== filters.in &&
            !(inChannel && m.room === inChannel.id)) continue;
        if (beforeTs && m.ts >= beforeTs) continue;
        if (afterTs && m.ts <= afterTs) continue;
        if (filters.has === 'link' && !/https?:\/\//i.test(m.text)) continue;
        if (filters.has === 'file' && !(m.attachments || []).length) continue;
        if (filters.has === 'image' &&
            !(m.attachments || []).some(a => a.image)) continue;
        if ((filters.has === 'pin' || filters.is === 'pinned') && !m.pinned)
          continue;
        if (filters.has === 'thread' && !m.parentId &&
            !db.messages.some(r => r.parentId === m.id)) continue;
        const attachmentText = (m.attachments || [])
          .map(a => a.name).join(' ');
        const score = scoreText(m.text + ' ' + attachmentText);
        if (score < 0) continue;
        if (!terms.length && !phrases.length &&
            !Object.values(filters).some(Boolean)) continue;
        const channel = findChannel(m.room);
        const roomName = channel ? '#' + channel.name : 'Direct message';
        const decorated = decorateMessage(m, user);
        decorated.roomName = roomName;
        const citation = {
          messageId: m.id, room: m.room, roomName, authorId: m.authorId,
          author: decorated.author, ts: m.ts,
          url: '/?room=' + encodeURIComponent(m.room) + '&message=' + m.id
        };
        results.push({
          type: 'message', id: m.id, score, ts: m.ts,
          message: decorated, citation, citations: [citation]
        });
      }
    }
    if (wantFiles) {
      for (const file of db.files) {
        if (!fileAccess(user, file)) continue;
        const score = scoreText(file.name);
        if (score < 0 || (!terms.length && !phrases.length)) continue;
        results.push({
          type: 'file', id: file.id, score, ts: file.created || 0,
          file: Object.assign(fileJson(file),
            { uploaderId: file.uploaderId, created: file.created }),
          citation: { fileId: file.id, name: file.name,
            url: '/api/files/' + file.id }
        });
      }
    }
    if (wantChannels) {
      for (const channel of db.channels) {
        if (!canSeeChannel(user, channel)) continue;
        const score = scoreText(channel.name + ' ' + channel.topic + ' ' +
          (channel.description || ''));
        if (score < 0 || (!terms.length && !phrases.length)) continue;
        results.push({
          type: 'channel', id: channel.id, score,
          ts: channel.created || 0, channel: channelJson(channel, user),
          citation: { channelId: channel.id, name: channel.name,
            url: '/?room=' + encodeURIComponent(channel.id) }
        });
      }
    }
    if (wantUsers) {
      for (const candidate of db.users) {
        if (candidate.bot) continue;
        const score = scoreText(candidate.username + ' ' +
          (candidate.displayName || ''));
        if (score < 0 || (!terms.length && !phrases.length)) continue;
        results.push({
          type: 'user', id: candidate.id, score,
          ts: candidate.created || 0, user: publicUser(candidate, user),
          citation: { userId: candidate.id, username: candidate.username,
            url: '/?user=' + encodeURIComponent(candidate.id) }
        });
      }
    }
    if (wantExtras) {
      for (const item of db.slackExtras || []) {
        if (!extraVisible(user, item)) continue;
        if (tab === 'canvases' || tab === 'canvas') {
          if (!item.kind.startsWith('canvas')) continue;
        }
        if (tab === 'lists' || tab === 'list') {
          if (!item.kind.startsWith('list')) continue;
        }
        const text = JSON.stringify(item.data || {});
        const score = scoreText(text);
        if (score < 0 || (!terms.length && !phrases.length)) continue;
        results.push({
          type: 'extra', id: item.id, kind: item.kind, score,
          ts: item.updated || item.created || 0, item: extraJson(item),
          citation: { extraId: item.id, kind: item.kind, room: item.room,
            url: '/?room=' + encodeURIComponent(item.room || '') }
        });
      }
    }
    if (sort === 'newest' || sort === 'recent')
      results.sort((a, b) => b.ts - a.ts);
    else if (sort === 'oldest')
      results.sort((a, b) => a.ts - b.ts);
    else results.sort((a, b) => b.score - a.score || b.ts - a.ts);
    const total = results.length;
    const page = results.slice(offset, offset + limit);
    const suggestions = [];
    if (total < 3 && terms.length) {
      const vocab = new Set();
      for (const m of db.messages) {
        if (m.deleted || !canAccessRoom(user, m.room)) continue;
        for (const word of m.text.toLowerCase().match(/[a-z0-9']+/g) || [])
          if (word.length > 2) vocab.add(word);
      }
      for (const candidate of db.users) vocab.add(candidate.username);
      for (const channel of db.channels) vocab.add(channel.name);
      const distance = (a, b) => {
        const rows = Array.from({ length: a.length + 1 },
          (_, i) => [i]);
        for (let j = 1; j <= b.length; j++) rows[0][j] = j;
        for (let i = 1; i <= a.length; i++) {
          for (let j = 1; j <= b.length; j++) {
            rows[i][j] = Math.min(rows[i - 1][j] + 1, rows[i][j - 1] + 1,
              rows[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
          }
        }
        return rows[a.length][b.length];
      };
      for (const term of terms) {
        const close = [...vocab]
          .map(word => ({ word, d: distance(term, word) }))
          .filter(entry => entry.word !== term &&
            (entry.d <= 2 || entry.word.startsWith(term) ||
              term.startsWith(entry.word)))
          .sort((a, b) => a.d - b.d).slice(0, 3);
        for (const entry of close) {
          if (!suggestions.includes(entry.word))
            suggestions.push(entry.word);
        }
      }
    }
    const counts = {};
    for (const result of results)
      counts[result.type] = (counts[result.type] || 0) + 1;
    sendJson(res, 200, {
      q: rawQ, tab, sort, filters, total, count: page.length,
      results: page,
      messages: page.filter(r => r.type === 'message').map(r => r.message),
      citations: page.map(r => r.citation).filter(Boolean),
      suggestion: suggestions[0] || '', didYouMean: suggestions[0] || '',
      suggestions: suggestions.slice(0, 10), counts,
      tabs: [
        { id: 'all', label: 'All', count: total },
        { id: 'messages', label: 'Messages', count: counts.message || 0 },
        { id: 'files', label: 'Files', count: counts.file || 0 },
        { id: 'channels', label: 'Channels', count: counts.channel || 0 },
        { id: 'users', label: 'People', count: counts.user || 0 },
        { id: 'extras', label: 'Docs and lists', count: counts.extra || 0 }
      ]
    });
    return true;
  }
  if (route === '/api/v2/translate' && method === 'POST') {
    const body = await readBody(req);
    const text = String(body.text || '').slice(0, 4000);
    if (!text.trim()) {
      sendError(res, 400, 'Text is required.');
      return true;
    }
    const target = String(body.target || body.to || body.targetLang || 'es')
      .toLowerCase().slice(0, 2);
    const source = String(body.source || body.from || body.sourceLang || 'en')
      .toLowerCase().slice(0, 2);
    if (!TRANSLATE_LANGS.includes(target) ||
        !TRANSLATE_LANGS.includes(source)) {
      sendError(res, 400,
        'That language is not in the local dictionary. Supported: ' +
        TRANSLATE_LANGS.join(', ') + '.');
      return true;
    }
    sendJson(res, 200, Object.assign({ ok: true },
      translateText(text, source, target)));
    return true;
  }
  if ((route === '/api/v2/write-help' ||
      route === '/api/v2/write') && method === 'POST') {
    const body = await readBody(req);
    const text = String(body.text || '').slice(0, 4000);
    if (!text.trim()) {
      sendError(res, 400, 'Text is required.');
      return true;
    }
    sendJson(res, 200, Object.assign({ ok: true },
      writeHelp(text, body.tone || body.action || body.mode)));
    return true;
  }
  if (route === '/api/admin/analytics.csv' && method === 'GET') {
    if (!isAdmin(user)) {
      sendError(res, 403, 'Admins only.');
      return true;
    }
    const data = analyticsData();
    const csvCell = (value) => {
      const text = String(value === undefined ? '' : value);
      return /[",\n]/.test(text)
        ? '"' + text.replace(/"/g, '""') + '"' : text;
    };
    const lines = ['section,key,value'];
    for (const [key, value] of Object.entries(data.totals))
      lines.push(['total', key, value].map(csvCell).join(','));
    lines.push(['total', 'activeUsers7d', data.activeUsers7d]
      .map(csvCell).join(','));
    for (const row of data.byDay)
      lines.push(['messages_by_day', row.day, row.count].map(csvCell).join(','));
    for (const row of data.byRoom)
      lines.push(['messages_by_channel', row.name, row.count]
        .map(csvCell).join(','));
    for (const row of data.byAuthor)
      lines.push(['messages_by_user', row.username, row.count]
        .map(csvCell).join(','));
    if (!Array.isArray(db.slackExtras)) db.slackExtras = [];
    db.slackExtras.push({
      id: makeId('x'), kind: 'analytics_export', ownerId: user.id, room: '',
      targetId: null, data: { format: 'csv', rows: lines.length },
      created: Date.now(), updated: Date.now()
    });
    saveDb();
    audit('analytics_export', 'user=' + user.username + ' format=csv');
    res.writeHead(200, Object.assign({
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': 'attachment; filename="hacko-analytics.csv"',
      'Cache-Control': 'no-store'
    }, SECURITY_HEADERS));
    res.end(lines.join('\n') + '\n');
    return true;
  }
  if (route === '/api/admin/bulk' && method === 'POST') {
    if (!isAdmin(user)) {
      sendError(res, 403, 'Admins only.');
      return true;
    }
    const body = await readBody(req, 131072);
    const action = String(body.action || '').toLowerCase();
    const ids = (body.userIds || body.ids || body.targetIds ||
      body.channelIds || body.messageIds || []);
    if (!action || !Array.isArray(ids) || !ids.length || ids.length > 100) {
      sendError(res, 400, 'Action and up to 100 ids are required.');
      return true;
    }
    const results = [];
    for (const rawId of ids) {
      const id = String(rawId);
      try {
        if (['ban', 'unban', 'timeout', 'clear_timeout', 'role',
            'delete_user'].includes(action)) {
          const target = findUser(id);
          if (!target || target.bot) throw new Error('User not found.');
          const block = moderateBlock(user, target,
            action === 'ban' ? 'ban' : action);
          if (block) throw new Error(block);
          if (action === 'ban') {
            target.banned = true;
            revokeUserSessions(target.id);
          }
          if (action === 'unban') target.banned = false;
          if (action === 'timeout')
            target.timeoutUntil = Date.now() +
              Math.max(1, Number(body.minutes || 60)) * 60000;
          if (action === 'clear_timeout') target.timeoutUntil = 0;
          if (action === 'role') {
            let role = String(body.role || 'member');
            if (role === 'moderator') role = 'mod';
            if (!['admin', 'mod', 'member', 'guest'].includes(role))
              throw new Error('Role is not valid.');
            if (role === 'admin' && !isOwnerUser(user))
              throw new Error('Only the owner can make an admin.');
            target.role = role;
            target.admin = role === 'admin';
          }
          if (action === 'delete_user') {
            if (target.id === user.id)
              throw new Error('You cannot delete yourself that way.');
            for (const [hash, session] of Object.entries(db.sessions)) {
              if (session.userId === target.id) delete db.sessions[hash];
            }
            db.users = db.users.filter(u => u.id !== target.id);
          }
          results.push({ id, ok: true });
        } else if (['archive_channel', 'unarchive_channel',
            'archive_channels', 'unarchive_channels',
            'archive', 'unarchive'].includes(action)) {
          const channel = findChannel(id);
          if (!channel) throw new Error('Channel not found.');
          if (channel.private && !isOwnerUser(user) &&
              !channel.members.includes(user.id))
            throw new Error('Only channel members or the owner ' +
              'can do that to a private channel.');
          channel.archived = action.startsWith('archive');
          results.push({ id, ok: true });
        } else if (['delete_message', 'pin_message',
            'unpin_message'].includes(action)) {
          const msg = db.messages.find(m => m.id === id);
          if (!msg) throw new Error('Message not found.');
          const msgChannel = findChannel(msg.room);
          const privateRoom = !!dmParts(msg.room) ||
            !!(msgChannel && msgChannel.private);
          if (privateRoom && !isOwnerUser(user) &&
              !isJoined(user, msg.room))
            throw new Error('Only room members or the owner ' +
              'can do that to a private room message.');
          if (action === 'delete_message') {
            msg.deleted = true;
            msg.text = '';
            msg.history = [];
            msg.attachments = [];
            msg.pinned = false;
          } else {
            msg.pinned = action === 'pin_message';
          }
          results.push({ id, ok: true });
        } else if (action === 'delete_extra') {
          const item = (db.slackExtras || []).find(e => e.id === id);
          if (!item) throw new Error('Item not found.');
          if (!isOwnerUser(user)) {
            const protectedKind = EXTRA_OWNER_ONLY_KINDS.has(item.kind) ||
              EXTRA_SCOPE[item.kind] === 'admin' ||
              EXTRA_SCOPE[item.kind] === 'private' ||
              ['api_token', 'password_reset', 'audit_stream',
               'audit_saved_filter', 'bulk_action'].includes(item.kind) ||
              item.kind.startsWith('audit');
            if (protectedKind || item.ownerId === ownerId())
              throw new Error('Only the owner can delete that item.');
            const writeBlock = extraWriteBlock(user, item, true, null);
            if (writeBlock) throw new Error(writeBlock[1]);
          }
          db.slackExtras = (db.slackExtras || [])
            .filter(e => e.id !== id);
          results.push({ id, ok: true });
        } else if (action === 'reset_password') {
          const target = findUser(id);
          if (!target || target.bot) throw new Error('User not found.');
          if (isAdmin(target) && target.id !== user.id &&
              !isOwnerUser(user))
            throw new Error('Only the owner can reset an admin password.');
          const made = createPasswordReset(user, target);
          results.push({ id, ok: true, code: made.code, url: made.url,
            expiresAt: made.expiresAt });
        } else {
          throw new Error('Unknown bulk action.');
        }
      } catch (e) {
        results.push({ id, ok: false, error: e.message });
      }
    }
    pruneSessionMeta();
    if (!Array.isArray(db.slackExtras)) db.slackExtras = [];
    db.slackExtras.push({
      id: makeId('x'), kind: 'bulk_action', ownerId: user.id, room: '',
      targetId: null,
      data: { action, count: ids.length,
        succeeded: results.filter(r => r.ok).length },
      created: Date.now(), updated: Date.now()
    });
    saveDb();
    audit('bulk_action', 'user=' + user.username + ' action=' + action +
      ' count=' + ids.length);
    broadcast('users_updated', {});
    sendJson(res, 200, {
      ok: results.every(r => r.ok), action, results,
      succeeded: results.filter(r => r.ok).length,
      failed: results.filter(r => !r.ok).length
    });
    return true;
  }
  if (route === '/api/admin/auth-policy' && method === 'GET') {
    if (!isOwnerUser(user)) {
      sendError(res, 403, 'Workspace owner only.');
      return true;
    }
    const policy = authPolicy();
    sendJson(res, 200, { policy, authPolicy: policy });
    return true;
  }
  if (route === '/api/admin/auth-policy' &&
      (method === 'PATCH' || method === 'POST' || method === 'PUT')) {
    if (!isOwnerUser(user)) {
      sendError(res, 403, 'Workspace owner only.');
      return true;
    }
    const body = await readBody(req);
    const input = body.policy && typeof body.policy === 'object'
      ? body.policy : body;
    const policy = normalizeAuthPolicy(input, authPolicy());
    setExtra('auth_policy', policy);
    if (!Array.isArray(db.slackExtras)) db.slackExtras = [];
    const existing = db.slackExtras.find(e => e.kind === 'auth_policy');
    if (existing) {
      existing.data = policy;
      existing.updated = Date.now();
    } else {
      db.slackExtras.push({
        id: makeId('x'), kind: 'auth_policy', ownerId: user.id, room: '',
        targetId: null, data: policy, created: Date.now(),
        updated: Date.now()
      });
    }
    saveDb();
    audit('auth_policy_updated', 'user=' + user.username);
    sendJson(res, 200, { ok: true, policy, authPolicy: policy });
    return true;
  }
  if ((route === '/api/admin/audit-stream' ||
      route === '/api/admin/audit/stream') && method === 'GET') {
    if (!isAdmin(user)) {
      sendError(res, 403, 'Admins only.');
      return true;
    }
    const limit = Math.max(1, Math.min(200,
      Math.floor(Number(url.searchParams.get('limit') || 100)) || 100));
    const wantsStream = url.searchParams.get('stream') === '1' ||
      String(req.headers.accept || '').includes('text/event-stream');
    if (!wantsStream) {
      const events = auditRing.slice(-limit);
      sendJson(res, 200, { events, audit: events });
      return true;
    }
    res.writeHead(200, Object.assign({
      'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store',
      Connection: 'keep-alive', 'X-Accel-Buffering': 'no'
    }, SECURITY_HEADERS));
    for (const entry of auditRing.slice(-limit))
      res.write('event: audit\ndata: ' + JSON.stringify(entry) + '\n\n');
    const listener = (entry) => {
      try {
        res.write('event: audit\ndata: ' + JSON.stringify(entry) + '\n\n');
      } catch (e) {}
    };
    auditListeners.add(listener);
    const ping = setInterval(() => {
      try { res.write(': ping\n\n'); } catch (e) {}
    }, 25000);
    req.on('close', () => {
      clearInterval(ping);
      auditListeners.delete(listener);
    });
    return true;
  }
  if (route === '/api/workflows/v2/run' && method === 'POST') {
    const body = await readBody(req, 131072);
    const id = String(body.workflowId || body.id || '');
    let item = null;
    if (id) {
      item = extraItems('workflow').find(e => e.id === id);
      if (!item || !extraVisible(user, item)) {
        sendError(res, 404, 'Workflow not found.');
        return true;
      }
      if (item.ownerId !== user.id && !isMod(user)) {
        sendError(res, 403,
          'Only the workflow creator or a mod can run it.');
        return true;
      }
    }
    const inline = body.workflow && typeof body.workflow === 'object'
      ? body.workflow : null;
    if (!item && !inline && !Array.isArray(body.steps)) {
      sendError(res, 400, 'Workflow id or steps are required.');
      return true;
    }
    const triggerType = String(body.triggerType || body.trigger ||
      (inline && inline.triggerType) || 'manual').toLowerCase();
    if (!['manual', 'form', 'schedule', 'reaction', 'keyword']
        .includes(triggerType)) {
      sendError(res, 400, 'Trigger type is not valid.');
      return true;
    }
    const run = runWorkflowV2(item, user, {
      workflow: inline || {}, steps: body.steps,
      room: body.room || body.channelId,
      triggerType, text: String(body.text || '').slice(0, 1000),
      variables: body.variables, formData: body.formData,
      form: body.form, inputs: body.inputs,
      conditions: body.conditions, workflowId: id
    });
    sendJson(res, 200, {
      ok: run.status !== 'failed', run, runId: run.id,
      workflowId: run.workflowId, status: run.status,
      conditionMet: run.conditionMet,
      ran: run.results.filter(r => r.ok && !r.skipped).length,
      results: run.results,
      history: item ? (item.data.history || []) : [run]
    });
    return true;
  }
  if (route === '/api/workflows/v2/trigger' && method === 'POST') {
    if (!rateAllow('workflow-trigger:' + user.id, 30, 60) ||
        !rateAllow('workflow-trigger-ip:' + clientIp(req), 60, 60)) {
      sendError(res, 429, 'Slow down a bit.');
      return true;
    }
    const body = await readBody(req);
    const type = String(body.type || body.triggerType || 'reaction')
      .toLowerCase();
    if (!['reaction', 'keyword'].includes(type)) {
      sendError(res, 400, 'Trigger type is not valid.');
      return true;
    }
    // The trigger always loads the real message. Fabricated ids, text
    // or a room the message does not belong to never run a workflow.
    const msg = db.messages.find(m => m.id === body.messageId);
    if (!msg || msg.deleted) {
      sendError(res, 404, 'Message not found.');
      return true;
    }
    if (body.room && String(body.room) !== msg.room) {
      sendError(res, 403, 'That message is not in that channel.');
      return true;
    }
    if (!canAccessRoom(user, msg.room) || !isJoined(user, msg.room)) {
      sendError(res, 403, 'No access to that channel.');
      return true;
    }
    if (type === 'reaction') {
      const emoji = String(body.emoji || body.reaction || '').slice(0, 16);
      const reactors = msg.reactions && Array.isArray(msg.reactions[emoji])
        ? msg.reactions[emoji] : [];
      if (!emoji || !reactors.includes(user.id)) {
        sendError(res, 403, 'React to the message first.');
        return true;
      }
      const runs = workflowReactionTrigger(user, msg, emoji);
      sendJson(res, 200, { ok: true, type, runs, triggered: runs.length,
        results: runs.flatMap(run => run.results) });
      return true;
    }
    const runs = [];
    for (const item of extraItems('workflow', msg.room)) {
      const data = item.data || {};
      const keyword = data.keyword ||
        (data.trigger && data.trigger.keyword) || '';
      if (!keyword ||
          !msg.text.toLowerCase().includes(String(keyword).toLowerCase()))
        continue;
      const owner = findUser(item.ownerId);
      if (!owner || owner.bot || owner.banned ||
          !canAccessRoom(owner, msg.room)) continue;
      runs.push(runWorkflowV2(item, owner,
        { triggerType: 'keyword', keyword, text: msg.text,
          room: msg.room, messageId: msg.id }));
    }
    sendJson(res, 200, { ok: true, type, runs, triggered: runs.length });
    return true;
  }
  if (route === '/api/apps/action' && method === 'POST') {
    const body = await readBody(req, 131072);
    const appId = String(body.appId || body.botId || body.app || '');
    const actionId = String(body.actionId || body.action || body.id || '');
    const room = String(body.room || body.channelId || '');
    if (room && (!canAccessRoom(user, room) || !isJoined(user, room))) {
      sendError(res, 403, 'No access to that channel.');
      return true;
    }
    let app = null;
    if (appId) {
      app = extraItems('bot_app').find(e => e.id === appId ||
        (e.data && (e.data.appId === appId || e.data.name === appId)));
      // bot_app records are admin-read in the extras API, but members
      // still invoke app actions here by id.
      if (!app) {
        sendError(res, 404, 'App not found.');
        return true;
      }
    }
    const appData = app ? (app.data || {}) : {};
    const definitions = []
      .concat(Array.isArray(appData.actions) ? appData.actions : [])
      .concat(Array.isArray(appData.buttons) ? appData.buttons : [])
      .concat(Array.isArray(appData.modals) ? appData.modals : []);
    const definition = actionId ? definitions.find(d => d &&
      (d.id === actionId || d.actionId === actionId ||
        d.name === actionId)) : null;
    if (app && definitions.length && actionId && !definition) {
      sendError(res, 404, 'That app action was not found.');
      return true;
    }
    const kind = String(body.type || body.kind ||
      (definition && definition.type) || 'button').toLowerCase()
      .includes('modal') ? 'bot_modal' : 'bot_button';
    const values = body.values && typeof body.values === 'object'
      ? cleanExtraData(body.values, 0) : {};
    let record = null;
    if (room) {
      record = {
        id: makeId('x'), kind, ownerId: user.id, room,
        targetId: body.messageId || appId || null,
        data: {
          appId: app ? app.id : appId, actionId,
          values, status: body.submit || body.values ? 'submitted' : 'clicked',
          messageId: body.messageId || ''
        },
        created: Date.now(), updated: Date.now()
      };
      if (!Array.isArray(db.slackExtras)) db.slackExtras = [];
      db.slackExtras.push(record);
      broadcastExtra('extra_created', record);
    }
    let message = null;
    const responseText = definition &&
      (definition.response || definition.text || definition.message);
    if (responseText && room && canPost(user, room)) {
      const text = fillWorkflowVars(responseText, {
        username: user.username, user: user.username, room,
        channelName: (findChannel(room) || {}).name || '',
        form: values, inputs: values, variables: values,
        ...values
      }).trim().slice(0, 4000);
      if (text && validText(text, 4000)) {
        const botUser = db.users.find(u => u.bot);
        message = newMessage({ room,
          authorId: botUser ? botUser.id : user.id, text });
        db.messages.push(message);
        broadcastToRoom('message',
          { message: decorateMessage(message) }, room);
      }
    }
    saveDb();
    sendJson(res, 200, {
      ok: true, appId: app ? app.id : appId, actionId,
      item: record ? extraJson(record) : null,
      modal: kind === 'bot_modal' && definition
        ? (definition.modal || definition) : null,
      message: message ? decorateMessage(message, user) : null,
      result: { status: record ? record.data.status : 'ok', values }
    });
    return true;
  }
  if (route === '/api/push/vapid' && method === 'GET') {
    const keys = vapidKeys();
    sendJson(res, 200, {
      publicKey: keys.publicKey, vapidPublicKey: keys.publicKey,
      subject: keys.subject
    });
    return true;
  }
  if (route === '/api/push/subscribe' && method === 'POST') {
    if (!rateAllow('push-subscribe:' + user.id, 20, 3600) ||
        !rateAllow('push-subscribe-ip:' + clientIp(req), 40, 3600)) {
      sendError(res, 429, 'Slow down a bit.');
      return true;
    }
    const body = await readBody(req);
    const subscription = body.subscription && typeof body.subscription === 'object'
      ? body.subscription : body;
    const endpoint = String(subscription.endpoint || '');
    let parsed;
    try { parsed = new URL(endpoint); } catch (e) {
      sendError(res, 400, 'Push endpoint is not valid.');
      return true;
    }
    const devPush = process.env.HACKO_ALLOW_PRIVATE_PUSH === '1';
    const local = ['localhost', '127.0.0.1', '::1', '[::1]']
      .includes(parsed.hostname);
    if (endpoint.length > 2048 || parsed.username || parsed.password ||
        (parsed.port && parsed.port !== '443' &&
         !(devPush && local))) {
      sendError(res, 400, 'Push endpoint is not valid.');
      return true;
    }
    if (parsed.protocol !== 'https:' &&
        !(devPush && local && parsed.protocol === 'http:')) {
      sendError(res, 400, 'Push endpoint must use https.');
      return true;
    }
    if (!(devPush && local) &&
        !(await checkPublicHost(parsed.hostname))) {
      sendError(res, 400, 'Push endpoint host is not public.');
      return true;
    }
    const keys = subscription.keys || {};
    const p256dh = b64urlDecode(keys.p256dh || '');
    const authKey = b64urlDecode(keys.auth || '');
    if (!p256dh || p256dh.length !== 65 || p256dh[0] !== 4 ||
        !authKey || authKey.length < 16 || authKey.length > 64) {
      sendError(res, 400, 'Push subscription keys are not valid.');
      return true;
    }
    if (!Array.isArray(db.slackExtras)) db.slackExtras = [];
    const existing = db.slackExtras.find(e =>
      e.kind === 'push_subscription' && e.ownerId === user.id &&
      e.data && e.data.endpoint === endpoint);
    const data = {
      endpoint, keys: { p256dh: String(keys.p256dh), auth: String(keys.auth) },
      expirationTime: subscription.expirationTime || null,
      deviceId: cleanDeviceId(body.deviceId),
      userAgent: String(req.headers['user-agent'] || '').slice(0, 200)
    };
    if (!existing && extraItems('push_subscription')
        .filter(e => e.ownerId === user.id).length >= 20) {
      sendError(res, 400, 'Too many push subscriptions.');
      return true;
    }
    let item;
    if (existing) {
      existing.data = data;
      existing.updated = Date.now();
      item = existing;
    } else {
      item = {
        id: makeId('x'), kind: 'push_subscription', ownerId: user.id,
        room: '', targetId: null, data,
        created: Date.now(), updated: Date.now()
      };
      db.slackExtras.push(item);
    }
    saveDb();
    sendJson(res, existing ? 200 : 201,
      { ok: true, subscription: extraJson(item), item: extraJson(item) });
    return true;
  }
  if (route === '/api/push/subscribe' && method === 'DELETE') {
    const body = req.headers['content-length']
      ? await readBody(req).catch(() => ({})) : {};
    const endpoint = String(body.endpoint ||
      url.searchParams.get('endpoint') || '');
    const id = String(body.id || url.searchParams.get('id') || '');
    const before = (db.slackExtras || []).length;
    db.slackExtras = (db.slackExtras || []).filter(e =>
      !(e.kind === 'push_subscription' && e.ownerId === user.id &&
        ((endpoint && e.data && e.data.endpoint === endpoint) ||
          (id && e.id === id))));
    saveDb();
    sendJson(res, 200, { ok: true,
      removed: before - db.slackExtras.length });
    return true;
  }
  if (route === '/api/push/test' && method === 'POST') {
    if (!rateAllow('push-test:' + user.id, 10, 3600)) {
      sendError(res, 429, 'Slow down a bit.');
      return true;
    }
    const body = await readBody(req);
    const subscriptions = extraItems('push_subscription')
      .filter(e => e.ownerId === user.id && e.data && e.data.endpoint &&
        e.data.keys)
      .filter(e => !body.endpoint ||
        (e.data && e.data.endpoint === body.endpoint));
    if (!subscriptions.length) {
      sendJson(res, 404, {
        ok: false, sent: 0, results: [],
        error: 'No push subscription on this account.'
      });
      return true;
    }
    const payload = {
      title: String(body.title || workspaceSettings().name || 'Hacko')
        .slice(0, 100),
      body: String(body.body || body.text || 'Test notification.')
        .slice(0, 500),
      url: String(body.url || '/').slice(0, 300)
    };
    const results = [];
    for (const item of subscriptions.slice(0, 20))
      results.push(await webPushSend(item.data, payload));
    const sent = results.filter(r => r.ok).length;
    audit('push_test', 'user=' + user.username + ' sent=' + sent +
      ' attempted=' + results.length);
    sendJson(res, sent ? 200 : 502, {
      ok: sent > 0, sent, attempted: results.length, results,
      error: sent ? '' : 'Push delivery failed for every subscription.'
    });
    return true;
  }
  if (route === '/api/import/slack' && method === 'POST') {
    if (!isOwnerUser(user)) {
      sendError(res, 403, 'Workspace owner only.');
      return true;
    }
    const body = await readBody(req, 8 * 1024 * 1024);
    const source = body.export && typeof body.export === 'object'
      ? body.export : body;
    const rawUsers = Array.isArray(source.users) ? source.users.slice(0, 500)
      : [];
    const rawChannels = Array.isArray(source.channels)
      ? source.channels.slice(0, 200) : [];
    const userMap = {};
    let usersCreated = 0;
    let usersSkipped = 0;
    for (const raw of rawUsers) {
      if (!raw || typeof raw !== 'object') { usersSkipped++; continue; }
      const slackId = String(raw.id || raw.user_id || '');
      const profile = raw.profile && typeof raw.profile === 'object'
        ? raw.profile : {};
      let username = String(raw.name || profile.display_name ||
        raw.username || '').trim().toLowerCase()
        .replace(/[^a-z0-9_.-]/g, '-').replace(/^-+|-+$/g, '')
        .slice(0, 24);
      if (username.length < 2) username = 'imported-' + (usersCreated + 1);
      const email = String(profile.email || raw.email || '').trim();
      let existing = db.users.find(u => u.username === username) ||
        (email && db.users.find(u =>
          u.email && u.email.toLowerCase() === email.toLowerCase()));
      if (!existing) {
        let candidate = username;
        let suffix = 2;
        while (db.users.some(u => u.username === candidate)) {
          candidate = (username.slice(0, 20) + '-' + suffix).slice(0, 24);
          suffix++;
        }
        const salt = crypto.randomBytes(16).toString('hex');
        existing = {
          id: makeId('u'), username: candidate,
          displayName: String(profile.display_name || raw.real_name ||
            candidate).slice(0, 40),
          status: '', salt,
          passHash: hashPassword(b64url(crypto.randomBytes(24)), salt),
          bot: false, admin: false, role: 'member', bio: '', timezone: '',
          dnd: false, statusEmoji: '', avatarColor: '', lastSeen: 0,
          savedMessageIds: [], created: Date.now(),
          email: validEmail(email) ? email : '', pronouns: '', links: [],
          presence: 'offline', banned: false, timeoutUntil: 0,
          totpSecret: '', totpEnabled: false
        };
        db.users.push(existing);
        usersCreated++;
      } else {
        usersSkipped++;
      }
      if (slackId) userMap[slackId] = existing.id;
      userMap[existing.username] = existing.id;
    }
    const channelMap = {};
    let channelsCreated = 0;
    for (const raw of rawChannels) {
      if (!raw || typeof raw !== 'object') continue;
      const slackId = String(raw.id || raw.channel_id || '');
      let name = String(raw.name || '').trim().toLowerCase()
        .replace(/\s+/g, '-').replace(/[^a-z0-9-_]/g, '').slice(0, 40);
      if (!name) continue;
      let channel = db.channels.find(c => c.name === name);
      if (!channel) {
        const topic = typeof raw.topic === 'object' && raw.topic
          ? String(raw.topic.value || '') : String(raw.topic || '');
        const purpose = typeof raw.purpose === 'object' && raw.purpose
          ? String(raw.purpose.value || '') : String(raw.purpose || '');
        channel = {
          id: makeId('c'), name, topic: topic.slice(0, 120),
          description: purpose.slice(0, 500), createdBy: user.id,
          created: Date.now(), private: !!(raw.is_private || raw.private),
          archived: !!raw.is_archived, membersSet: true,
          members: [user.id], slowModeSec: 0, readOnly: false, category: ''
        };
        db.channels.push(channel);
        channelsCreated++;
      }
      if (slackId) channelMap[slackId] = channel.id;
      channelMap[name] = channel.id;
      const members = Array.isArray(raw.members) ? raw.members : [];
      for (const member of members.slice(0, 500)) {
        const mapped = userMap[String(member)];
        if (mapped && !channel.members.includes(mapped))
          channel.members.push(mapped);
      }
    }
    const rawMessages = [];
    if (Array.isArray(source.messages)) {
      for (const msg of source.messages) rawMessages.push(msg);
    }
    const byChannel = source.channelMessages || source.messagesByChannel ||
      source.channel_messages;
    if (byChannel && typeof byChannel === 'object') {
      for (const [channelKey, list] of Object.entries(byChannel)) {
        if (!Array.isArray(list)) continue;
        for (const msg of list)
          rawMessages.push(Object.assign({ channel: channelKey }, msg));
      }
    }
    for (const raw of rawChannels) {
      if (raw && Array.isArray(raw.messages)) {
        for (const msg of raw.messages)
          rawMessages.push(Object.assign(
            { channel: raw.id || raw.name }, msg));
      }
    }
    let messagesCreated = 0;
    let messagesSkipped = 0;
    const threadMap = {};
    const capped = rawMessages.slice(0, 5000);
    const convertText = (text) => String(text || '')
      .replace(/<@([A-Za-z0-9]+)>/g, (match, id) => {
        const mapped = findUser(userMap[id]);
        return mapped ? '@' + mapped.username : '@' + id;
      })
      .replace(/<#([A-Za-z0-9]+)(?:\|([^>]+))?>/g,
        (match, id, label) => '#' + (label || id))
      .replace(/<!(channel|everyone|here)>/g, '@$1')
      .replace(/<(https?:[^|>]+)(?:\|([^>]+))?>/g,
        (match, link, label) => label ? label + ' (' + link + ')' : link)
      .slice(0, 4000);
    for (const raw of capped) {
      if (!raw || typeof raw !== 'object') { messagesSkipped++; continue; }
      const channelKey = String(raw.channel || raw.channel_id ||
        raw.channelId || '');
      const room = channelMap[channelKey] ||
        (findChannel(channelKey) ? channelKey : '');
      const authorId = userMap[String(raw.user || raw.user_id ||
        raw.authorId || '')] || user.id;
      const text = convertText(raw.text);
      if (!room || !text.trim()) { messagesSkipped++; continue; }
      const tsRaw = Number(raw.ts || raw.timestamp || 0);
      const ts = tsRaw > 0
        ? Math.floor(tsRaw < 100000000000 ? tsRaw * 1000 : tsRaw)
        : Date.now();
      const msg = newMessage({ room, authorId, text });
      msg.ts = ts;
      const threadTs = raw.thread_ts || raw.threadTs;
      if (threadTs && String(threadTs) !== String(raw.ts) &&
          threadMap[String(threadTs)])
        msg.parentId = threadMap[String(threadTs)];
      db.messages.push(msg);
      if (raw.ts) threadMap[String(raw.ts)] = msg.id;
      if (raw.client_msg_id) threadMap[String(raw.client_msg_id)] = msg.id;
      messagesCreated++;
    }
    if (!Array.isArray(db.slackExtras)) db.slackExtras = [];
    const record = {
      id: makeId('x'), kind: 'import_record', ownerId: user.id, room: '',
      targetId: null,
      data: {
        source: 'slack', usersCreated, usersSkipped, channelsCreated,
        messagesCreated, messagesSkipped,
        capped: rawMessages.length > capped.length
      },
      created: Date.now(), updated: Date.now()
    };
    db.slackExtras.push(record);
    saveDb();
    audit('slack_import', 'user=' + user.username + ' users=' +
      usersCreated + ' channels=' + channelsCreated + ' messages=' +
      messagesCreated);
    sendJson(res, 201, {
      ok: true, usersCreated, usersSkipped, channelsCreated,
      messagesCreated, messagesSkipped,
      capped: rawMessages.length > capped.length,
      mapping: { users: userMap, channels: channelMap },
      userMap, channelMap, item: extraJson(record)
    });
    return true;
  }
  if (route === '/api/export/workspace' && method === 'GET') {
    if (!isOwnerUser(user)) {
      sendError(res, 403, 'Workspace owner only.');
      return true;
    }
    audit('workspace_export', 'user=' + user.username + ' format=json');
    sendJson(res, 200, exportWorkspaceData(user));
    return true;
  }
  if (route === '/api/export/workspace.zip' && method === 'GET') {
    if (!isOwnerUser(user)) {
      sendError(res, 403, 'Workspace owner only.');
      return true;
    }
    const data = exportWorkspaceData(user);
    const zip = makeZip([
      { name: 'workspace.json', data: JSON.stringify(data, null, 2) },
      { name: 'users.json', data: JSON.stringify(data.users, null, 2) },
      { name: 'channels.json',
        data: JSON.stringify(data.channels, null, 2) },
      { name: 'messages.json',
        data: JSON.stringify(data.messages, null, 2) },
      { name: 'README.txt',
        data: 'Hacko workspace export\nExported ' +
          new Date(data.exportedAt).toISOString() + '\n' }
    ]);
    audit('workspace_export', 'user=' + user.username + ' format=zip');
    res.writeHead(200, Object.assign({
      'Content-Type': 'application/zip',
      'Content-Length': zip.length,
      'Content-Disposition': 'attachment; filename="hacko-workspace.zip"',
      'Cache-Control': 'no-store'
    }, SECURITY_HEADERS));
    res.end(zip);
    return true;
  }
  return false;
}


// ---- SQL viewer (admin only, read only) ----
// Lists databases and tables and shows the first 50 rows of a table
// as stored, so encrypted fields stay encrypted on screen, except
// credential columns (password hashes, salts, session/API/webhook
// token hashes, TOTP and SSO secrets, keys and the like), whose
// values are replaced server-side with [hidden] so an admin session
// or a curl with an admin cookie cannot read them out. Column names,
// types and row counts stay visible. There is no SQL input: database
// and table names must match the live list before they are quoted
// into a fixed SELECT, and every other value is bound. Works on
// MySQL and SQLite. Keep this rule in step with hacko-server.cpp.
const SQL_VIEW_ROWS = 50;
const SQL_VIEW_CELL = 300;
const SQL_VIEW_HIDDEN = '[hidden]';
// Token-based so harmless columns stay visible: keyword, keyboard,
// iterations, username_enc, text_enc, totp_enabled and the channel
// is_private/private flag are not credentials. A bare key/k column is
// the name column of a key/value table, not a key itself; api_key,
// private_key, key_hash and friends are hidden.
function sqlViewSensitiveColumn(name) {
  const raw = String(name || '');
  const tokens = raw.replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  const joined = tokens.join('');
  if (joined === 'usernameindex' || joined === 'usernameidx')
    return true; // HMAC blind index of the username
  const compounds = ['password', 'passwd', 'passhash', 'apikey',
    'privatekey', 'signingkey', 'secretkey', 'clientsecret',
    'tokenhash', 'secrethash'];
  if (compounds.some(c => joined.includes(c))) return true;
  const bad = ['pass', 'pwd', 'salt', 'hash', 'secret', 'secrets',
    'token', 'tokens', 'csrf', 'credential', 'credentials',
    'authentication'];
  if (tokens.some(t => bad.includes(t))) return true;
  if (tokens.includes('key') && joined !== 'key') return true;
  if (tokens.includes('private') &&
      !(tokens.length === 1 ||
        (tokens.length === 2 && tokens[0] === 'is'))) return true;
  if (tokens.includes('totp') &&
      !tokens.every(t => ['totp', 'enabled', 'required',
        'verified'].includes(t))) return true;
  return false;
}
// Generic key/value rows (meta, kv, extras_kv): the value column has
// a harmless name, so decide from the key in the same row. This
// covers meta wrapped_data_key/verifier and secret-bearing extras
// keys (SSO config, OAuth clients/codes, SCIM token, signing key,
// passkeys) whose values are encrypted JSON but still not shown.
function sqlViewSensitiveKey(keyText) {
  const key = String(keyText || '').toLowerCase();
  if (['schema', 'schema_version', 'key_version'].includes(key))
    return false;
  const prefixes = ['wrapped_data_key', 'verifier', 'key_check',
    'oauthsigningkey', 'oauthclient', 'oauthaccess', 'oauthrefresh',
    'oauthcode', 'oidc:config', 'scim:token', 'passkeys',
    'passkey_challenges', 'invite', 'magic_links', 'qr_logins',
    'totppending'];
  return prefixes.some(p => key === p || key.startsWith(p + ':') ||
    key.startsWith(p + '_')) || sqlViewSensitiveColumn(key);
}
function sqlViewRow(columns, values, table) {
  const names = columns.map(c => String(c.name).toLowerCase());
  const keyIdx = names.findIndex(n => n === 'key' || n === 'k');
  const valIdx = names.findIndex(n =>
    n === 'value' || n === 'v' || n === 'v_enc');
  const hideValue = keyIdx >= 0 && valIdx >= 0 &&
    values[keyIdx] !== null && values[keyIdx] !== undefined &&
    sqlViewSensitiveKey(Buffer.isBuffer(values[keyIdx])
      ? values[keyIdx].toString('utf8') : values[keyIdx]);
  return values.map((value, i) => {
    if (value === null || value === undefined) return null;
    if (sqlViewSensitiveColumn(columns[i].name) ||
        (hideValue && i === valIdx) ||
        // An invite code is a bearer credential; other code
        // columns (status codes and the like) stay visible.
        (String(table).toLowerCase() === 'invites' &&
         names[i] === 'code')) return SQL_VIEW_HIDDEN;
    return sqlViewCell(value);
  });
}
function sqlViewCell(value) {
  if (value === null || value === undefined) return null;
  if (Buffer.isBuffer(value)) value = value.toString('utf8');
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'number' || typeof value === 'boolean')
    return value;
  const text = String(value);
  return text.length > SQL_VIEW_CELL
    ? text.slice(0, SQL_VIEW_CELL) + '... (' + text.length + ' chars)'
    : text;
}
function sqlQuoteMysql(name) {
  return '`' + String(name).replace(/`/g, '``') + '`';
}
function sqlQuoteSqlite(name) {
  return '"' + String(name).replace(/"/g, '""') + '"';
}
function sqlViewDatabases() {
  if (USE_MYSQL) {
    return mysql.query(
      'SELECT SCHEMA_NAME FROM information_schema.SCHEMATA ' +
      'ORDER BY SCHEMA_NAME').map(r => String(r[0]));
  }
  return [path.basename(DB_FILE)];
}
function sqlViewTableNames(dbName) {
  if (USE_MYSQL) {
    return mysql.query(
      'SELECT TABLE_NAME FROM information_schema.TABLES ' +
      'WHERE TABLE_SCHEMA = ? AND TABLE_TYPE = ? ORDER BY TABLE_NAME',
      [dbName, 'BASE TABLE']).map(r => String(r[0]));
  }
  return sql.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' " +
    "AND name NOT LIKE 'sqlite_%' ORDER BY name").all()
    .map(r => String(r.name));
}
function sqlViewTables(dbName) {
  const names = sqlViewTableNames(dbName);
  if (USE_MYSQL) {
    return names.map(name => {
      let rows = null;
      try {
        const counted = mysql.query('SELECT COUNT(*) FROM ' +
          sqlQuoteMysql(dbName) + '.' + sqlQuoteMysql(name));
        rows = Number(counted[0][0]);
      } catch (e) {}
      return { name, rows };
    });
  }
  return names.map(name => {
    let rows = null;
    try {
      rows = Number(sql.prepare('SELECT COUNT(*) AS n FROM ' +
        sqlQuoteSqlite(name)).get().n);
    } catch (e) {}
    return { name, rows };
  });
}
function sqlViewOrderBy(columns) {
  // Newest first so a fresh signup is on the first page, not
  // hidden past the row limit in insertion order.
  for (const wanted of ['ts', 'created', 'updated', 'id'])
    if (columns.some(c => c.name === wanted)) return wanted;
  return '';
}
function sqlViewTable(dbName, table) {
  if (USE_MYSQL) {
    const columns = mysql.query(
      'SELECT COLUMN_NAME, COLUMN_TYPE FROM ' +
      'information_schema.COLUMNS WHERE TABLE_SCHEMA = ? ' +
      'AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION',
      [dbName, table]).map(r => ({ name: String(r[0]), type: String(r[1]) }));
    const from = sqlQuoteMysql(dbName) + '.' + sqlQuoteMysql(table);
    const total = Number(mysql.query(
      'SELECT COUNT(*) FROM ' + from)[0][0]);
    const orderBy = sqlViewOrderBy(columns);
    const rows = mysql.query(
      'SELECT * FROM ' + from +
      (orderBy ? ' ORDER BY ' + sqlQuoteMysql(orderBy) + ' DESC' : '') +
      ' LIMIT ' + SQL_VIEW_ROWS)
      .map(row => sqlViewRow(columns, row, table));
    return { columns, rows, total };
  }
  const columns = sql.prepare(
    'PRAGMA table_info(' + sqlQuoteSqlite(table) + ')').all()
    .map(r => ({ name: String(r.name), type: String(r.type || '') }));
  const total = Number(sql.prepare('SELECT COUNT(*) AS n FROM ' +
    sqlQuoteSqlite(table)).get().n);
  const orderBy = sqlViewOrderBy(columns);
  const rows = sql.prepare('SELECT * FROM ' + sqlQuoteSqlite(table) +
    (orderBy ? ' ORDER BY ' + sqlQuoteSqlite(orderBy) + ' DESC' : '') +
    ' LIMIT ' + SQL_VIEW_ROWS).all()
    .map(row => sqlViewRow(columns,
      columns.map(c => row[c.name]), table));
  return { columns, rows, total };
}
function handleSqlViewer(req, res, url, user, method, route) {
  if (route !== '/api/admin/sql' && route !== '/api/admin/sql/table')
    return false;
  if (method !== 'GET') {
    sendError(res, 405, 'Read only.');
    return true;
  }
  if (!isOwnerUser(user)) {
    sendError(res, 403, 'Workspace owner only.');
    return true;
  }
  try {
    // Only the configured Hacko database, read live on every request
    // (mysql.query / sqlite prepare, no cached snapshot or counts).
    const current = USE_MYSQL ? MYSQL_CONFIG.database
      : path.basename(DB_FILE);
    const databases = [current];
    const wanted = url.searchParams.get('db') || '';
    const dbName = wanted || current;
    if (dbName !== current) {
      sendError(res, 404, 'No such database.');
      return true;
    }
    if (route === '/api/admin/sql') {
      audit('sql_view', 'user=' + user.username + ' db=' + dbName);
      sendJson(res, 200, {
        engine: USE_MYSQL ? 'MySQL' : 'SQLite',
        database: dbName, databases,
        tables: sqlViewTables(dbName)
      }, { 'Cache-Control': 'no-store, no-cache, must-revalidate',
        Pragma: 'no-cache', Expires: '0' });
      return true;
    }
    const table = url.searchParams.get('name') || '';
    const known = sqlViewTableNames(dbName);
    if (!known.includes(table)) {
      sendError(res, 404, 'No such table.');
      return true;
    }
    audit('sql_view_table',
      'user=' + user.username + ' db=' + dbName + ' table=' + table);
    const view = sqlViewTable(dbName, table);
    sendJson(res, 200, {
      database: dbName, table,
      columns: view.columns, rows: view.rows, total: view.total
    }, { 'Cache-Control': 'no-store, no-cache, must-revalidate',
      Pragma: 'no-cache', Expires: '0' });
    return true;
  } catch (e) {
    sendError(res, 500, 'Could not read the database.');
    return true;
  }
}

async function handleApi(req, res, url) {
  const method = req.method;
  const route = url.pathname;
  const parts = route.split('/').filter(Boolean);
  const ip = clientIp(req);

  if (route.startsWith('/api/scim/v2/') || route === '/api/scim/v2')
    return handleScim(req, res, url,
      route.slice('/api/scim/v2'.length) || '/');
  if (route.startsWith('/api/auth/oidc/') ||
      route === '/api/auth/sso/config' || route === '/api/oidc/config')
    return handleOidcPublic(req, res, url);
  if (route === '/api/health' && method === 'GET') {
    return sendJson(res, 200, {
      ok: true, name: workspaceSettings().name,
      uptimeSec: Math.floor((Date.now() - STARTED_AT) / 1000),
      swarmShield: swarmInfo()
    });
  }
  if (await handlePublicAuth(req, res, url, method, route, parts))
    return;
  if ((route === '/api/signup' || route === '/api/login') &&
      method === 'POST') {
    if (!checkOrigin(req) || !checkCsrf(req, null)) {
      audit('csrf_rejected', 'ip=' + ip);
      return sendError(res, 403, 'Bad request. Reload the page and try again.');
    }
  }
  if (route === '/api/signup' && method === 'POST') {
    if (!rateAllow('signup-ip:' + ip, 10, 3600, req))
      return sendError(res, 429, 'Too many attempts. Try again later.');
    const body = await readBody(req);
    const username = String(body.username || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (!/^[a-z0-9_.-]{2,24}$/.test(username) ||
        ['hacko', 'admin', 'system', 'root', 'support'].includes(username)) {
      return sendError(res, 400,
        'Username must be 2 to 24 characters: letters, numbers, dots, dashes or underscores.');
    }
    if (password.length < 8)
      return sendError(res, 400, 'Password must be at least 8 characters.');
    if (db.users.some(u => u.username === username))
      return sendError(res, 409, 'That username is taken.');
    const email = String(body.email || '').trim();
    if (!validEmail(email))
      return sendError(res, 400, 'Email is not valid.');
    const policy = authPolicy();
    const isFirstUser = !db.users.some(u => !u.bot);
    const isLoadtestUser = loadtestOk(req) &&
      username.startsWith('loadtest_');
    if (policy.approvedDomains.length && !isFirstUser &&
        !isLoadtestUser &&
        !policy.approvedDomains.includes(emailDomain(email)))
      return sendError(res, 403, 'That email domain is not approved.');
    const links = normalizeLinks(body.links);
    if (!links) return sendError(res, 400, 'Links are not valid.');
    const isFirst = !db.users.some(u => !u.bot);
    const inviteCode = body.inviteCode || body.invite || body.code;
    let invite = inviteCode ? findUsableInvite(inviteCode) : null;
    if (inviteOnlyEnabled() && !isFirst && !invite && !isLoadtestUser)
      return sendError(res, 403, inviteSignupError(inviteCode));
    const salt = crypto.randomBytes(16).toString('hex');
    const user = {
      id: makeId('u'), username,
      displayName: String(body.displayName || '').trim() || username,
      status: '', salt, passHash: hashPassword(password, salt),
      bot: false, admin: isFirst, role: isFirst ? 'owner' : 'member',
      bio: '', timezone: '', dnd: false, statusEmoji: '', avatarColor: '',
      lastSeen: Date.now(), savedMessageIds: [], created: Date.now(),
      email, pronouns: String(body.pronouns || '').trim().slice(0, 40),
      links, presence: 'online', banned: false, timeoutUntil: 0,
      totpSecret: '', totpEnabled: false
    };
    db.users.push(user);
    if (invite) consumeInvite(invite, user.id);
    if (isFirst) setExtra('owner_id', user.id);
    setPasswordChanged(user);
    const cookies = startSession(req, user, {
      remember: body.remember, deviceId: body.deviceId,
      deviceName: body.deviceName
    });
    if (!cookies.saved && !saveDb()) {
      rollbackSignup(user);
      return sendError(res, 500,
        'Could not save your account to the database. Try again.');
    }
    audit('signup', 'ip=' + ip + ' user=' + username);
    broadcast('user_joined', { user: publicUser(user) });
    return sendJson(res, 201, authState(user, cookies),
      { 'Set-Cookie': cookies });
  }
  if (route === '/api/login' && method === 'POST') {
    if (!rateAllow('auth-ip:' + ip, 30, 600, req))
      return sendError(res, 429, 'Too many attempts. Try again later.');
    const body = await readBody(req);
    const username = String(body.username || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (rateExceeded('login-fail:' + username + ':' + ip, 10, 600))
      return sendError(res, 429, 'Too many attempts. Try again later.');
    const user = db.users.find(u => u.username === username && !u.bot);
    if (!user) {
      // Same work as a real check so timing does not reveal the account.
      await hashPasswordAsync(password,
        '00000000000000000000000000000000');
      rateAllow('login-fail:' + username + ':' + ip, 10, 600);
      return sendError(res, 401, 'Wrong username or password.');
    }
    const attempt = Buffer.from(
      await hashPasswordAsync(password, user.salt), 'hex');
    const expected = Buffer.from(user.passHash, 'hex');
    if (attempt.length !== expected.length ||
        !crypto.timingSafeEqual(attempt, expected)) {
      rateAllow('login-fail:' + username + ':' + ip, 10, 600);
      recordLoginFailure(user, req, 'wrong password');
      saveDb();
      audit('login_failed', 'ip=' + ip + ' user=' + username);
      return sendError(res, 401, 'Wrong username or password.');
    }
    if (user.banned) {
      recordLoginFailure(user, req, 'banned account');
      saveDb();
      return sendError(res, 403, 'Your account is banned.');
    }
    if (user.totpEnabled &&
        !verifyTotp(user, body.totp || body.code || body.totpCode)) {
      if (body.totp || body.code || body.totpCode) {
        recordLoginFailure(user, req, 'wrong authenticator code');
        saveDb();
      }
      return sendJson(res, 401, {
        error: 'Enter your authenticator code.', totpRequired: true
      });
    }
    const policyBlock = authPolicyBlock(user, { passwordLogin: true });
    if (policyBlock) {
      recordLoginFailure(user, req, 'auth policy');
      saveDb();
      return sendJson(res, policyBlock[0],
        Object.assign({ error: policyBlock[1] }, policyBlock[2] || {}));
    }
    recordLogin(user, ip, true, req.headers['user-agent']);
    const cookies = startSession(req, user, {
      remember: body.remember, deviceId: body.deviceId,
      deviceName: body.deviceName
    });
    audit('login', 'ip=' + ip + ' user=' + username);
    return sendJson(res, 200, authState(user, cookies),
      { 'Set-Cookie': cookies });
  }
  if (parts.length === 3 && parts[1] === 'webhooks' && method === 'POST') {
    return handleWebhookPost(req, res, parts[2]);
  }

  if (method === 'GET' && (route === '/api/me' || route === '/api/extras') &&
      /^Bearer\s+/i.test(req.headers.authorization || '')) {
    const bearer = bearerAuth(req);
    if (!bearer) return sendError(res, 401, 'Bad token.');
    if (!bearer.scopes.includes('read'))
      return sendError(res, 403, 'That token cannot read.');
    bearer.item.data.lastUsedAt = Date.now();
    saveDb();
    if (route === '/api/me') return sendJson(res, 200, stateFor(bearer.user));
    const kind = url.searchParams.get('kind') || '';
    if (kind && !EXTRA_SCOPE[kind])
      return sendError(res, 400, 'Kind is not valid.');
    const room = url.searchParams.has('room')
      ? url.searchParams.get('room') : undefined;
    const items = visibleExtras(bearer.user, kind || null, room, undefined);
    return sendJson(res, 200, { items, extras: items });
  }

  const auth = currentSession(req);
  if (!auth) return sendError(res, 401, 'Not logged in.');
  const user = auth.user;
  if (method !== 'GET' && method !== 'HEAD') {
    if (!checkOrigin(req) || !checkCsrf(req, auth)) {
      audit('csrf_rejected', 'ip=' + ip + ' user=' + user.username);
      return sendError(res, 403, 'Bad request. Reload the page and try again.');
    }
  }

  if (handleSqlViewer(req, res, url, user, method, route))
    return;
  if (await handleMemoryRoutes(req, res, url, user, method, route, parts))
    return;
  if (await handleOAuthAdmin(req, res, url, user, method, route, parts))
    return;
  if (await handleSlackRoutes(req, res, url, user, method, route, parts))
    return;

  if ((route === '/api/activity' || route === '/api/activity/reactions' ||
       route === '/api/activity/mentions' ||
       route === '/api/activity/threads') && method === 'GET') {
    let type = String(url.searchParams.get('type') || 'all').toLowerCase();
    if (route === '/api/activity/reactions') type = 'reactions';
    if (route === '/api/activity/mentions') type = 'mentions';
    if (route === '/api/activity/threads') type = 'threads';
    if (!['all', 'reactions', 'mentions', 'threads'].includes(type))
      return sendError(res, 400, 'Activity type is not valid.');
    const limit = Math.max(1, Math.min(200,
      Math.floor(Number(url.searchParams.get('limit') || 50)) || 50));
    const roomName = (room) => {
      const channel = findChannel(room);
      if (channel) return '#' + channel.name;
      const parts = dmParts(room);
      if (parts) {
        const other = findUser(parts[0] === user.id ? parts[1] : parts[0]);
        if (other) return other.displayName || other.username;
      }
      return room;
    };
    const reactionItems = [];
    const mentionItems = [];
    const threadItems = [];
    const needle = '@' + user.username;
    for (const m of db.messages) {
      if (m.deleted || !canAccessRoom(user, m.room)) continue;
      if ((type === 'all' || type === 'reactions') &&
          m.authorId === user.id &&
          Object.keys(m.reactions || {}).length) {
        for (const [emoji, voters] of Object.entries(m.reactions || {})) {
          const reactors = voters.filter(id => id !== user.id)
            .map(id => findUser(id)).filter(Boolean);
          if (!reactors.length) continue;
          reactionItems.push({
            type: 'reaction', emoji,
            userId: reactors[0].id,
            username: reactors[0].username,
            displayName: reactors[0].displayName || reactors[0].username,
            userIds: reactors.map(u => u.id),
            users: reactors.map(u => ({
              id: u.id, username: u.username,
              displayName: u.displayName || u.username
            })),
            message: decorateMessage(m, user), messageId: m.id,
            room: m.room, roomName: roomName(m.room), ts: m.ts
          });
        }
      }
      if ((type === 'all' || type === 'mentions') &&
          m.authorId !== user.id &&
          m.text.toLowerCase().includes(needle)) {
        mentionItems.push({
          type: 'mention', message: decorateMessage(m, user),
          messageId: m.id, room: m.room,
          roomName: roomName(m.room), ts: m.ts
        });
      }
    }
    if (type === 'all' || type === 'threads') {
      const followed = getExtra('threadfollow:' + user.id, []);
      for (const m of db.messages) {
        if (m.deleted || m.parentId || !canAccessRoom(user, m.room))
          continue;
        const replies = db.messages
          .filter(r => r.parentId === m.id && !r.deleted);
        if (!replies.length) continue;
        if (m.authorId !== user.id &&
            !replies.some(r => r.authorId === user.id) &&
            !followed.includes(m.id)) continue;
        const lastReplyAt = Math.max(...replies.map(r => r.ts));
        threadItems.push({
          type: 'thread', message: decorateMessage(m, user),
          messageId: m.id, room: m.room, roomName: roomName(m.room),
          replyCount: replies.length, lastReplyAt, ts: lastReplyAt
        });
      }
    }
    const finish = (items) => items
      .sort((a, b) => b.ts - a.ts).slice(0, limit);
    const reactions = finish(reactionItems);
    const mentions = finish(mentionItems);
    const threads = finish(threadItems);
    const items = type === 'reactions' ? reactions
      : type === 'mentions' ? mentions
      : type === 'threads' ? threads
      : finish(reactionItems.concat(mentionItems, threadItems));
    return sendJson(res, 200, {
      type, reactions, mentions, threads, items,
      messages: items.map(item => item.message)
    });
  }
  if (route === '/api/checklists' && method === 'GET') {
    const items = listExtras('checkliststate:' + user.id + ':')
      .map(({ key, value }) => {
        const stored = (value && value.items) || {};
        const checkedIndexes = Object.keys(stored)
          .filter(k => stored[k]).map(Number).sort((a, b) => a - b);
        return {
          messageId: key.slice(('checkliststate:' + user.id + ':').length),
          room: (value && value.room) || '',
          items: stored, checkedIndexes,
          updated: (value && value.updated) || 0
        };
      });
    return sendJson(res, 200, { items, checklists: items });
  }
  if (route === '/api/collapsed' && method === 'GET') {
    const map = collapsedFor(user.id);
    const items = Object.entries(map)
      .filter(([key]) => key.startsWith('m_'))
      .map(([messageId, collapsed]) => {
        const msg = db.messages.find(m => m.id === messageId);
        return {
          messageId, room: msg ? msg.room : '',
          collapsed: !!collapsed, updated: 0
        };
      });
    return sendJson(res, 200, {
      items,
      collapsed: items.filter(i => i.collapsed).map(i => i.messageId)
    });
  }
  if (route.startsWith('/api/sidebar')) {
    const sectionsOut = () => {
      const sections = (db.slackExtras || [])
        .filter(e => e.kind === 'sidebar_section' && e.ownerId === user.id)
        .map(e => ({
          id: e.id, name: (e.data && e.data.name) || '',
          order: Number(e.data && e.data.order) || 0,
          collapsed: !!(e.data && e.data.collapsed),
          channelIds: [], channels: []
        }));
      const assignments = {};
      for (const e of db.slackExtras || []) {
        if (e.kind !== 'section_channel' || e.ownerId !== user.id)
          continue;
        const sectionId = e.data && e.data.sectionId;
        const channelId = (e.data && e.data.channelId) || e.targetId;
        const section = sections.find(x => x.id === sectionId);
        if (!section || !channelId) continue;
        if (!section.channelIds.includes(channelId)) {
          section.channelIds.push(channelId);
          section.channels.push(channelId);
        }
        assignments[channelId] = sectionId;
      }
      sections.sort((a, b) => a.order - b.order ||
        (a.id < b.id ? -1 : 1));
      return { ok: true, sections, assignments };
    };
    if (route === '/api/sidebar' && method === 'GET')
      return sendJson(res, 200, sectionsOut());
    if (route === '/api/sidebar/sections' && method === 'POST') {
      const body = await readBody(req);
      const name = String(body.name || '').trim();
      if (!name || name.length > 60 || !validText(name, 60))
        return sendError(res, 400, 'Section name is not valid.');
      const count = (db.slackExtras || []).filter(e =>
        e.kind === 'sidebar_section' && e.ownerId === user.id).length;
      if (count >= 50) return sendError(res, 400, 'Too many sections.');
      const item = {
        id: makeId('x'), kind: 'sidebar_section', ownerId: user.id,
        room: '', targetId: null,
        data: {
          name,
          order: body.order !== undefined ? Number(body.order) || 0 : count,
          collapsed: !!body.collapsed
        },
        created: Date.now(), updated: Date.now()
      };
      if (!Array.isArray(db.slackExtras)) db.slackExtras = [];
      db.slackExtras.push(item);
      saveDb();
      const out = sectionsOut();
      out.section = out.sections.find(x => x.id === item.id);
      return sendJson(res, 201, out);
    }
    if (parts.length === 4 && parts[1] === 'sidebar' &&
        parts[2] === 'sections' &&
        ['PATCH', 'PUT', 'DELETE'].includes(method)) {
      const section = (db.slackExtras || []).find(e =>
        e.kind === 'sidebar_section' && e.ownerId === user.id &&
        e.id === parts[3]);
      if (!section) return sendError(res, 404, 'Section not found.');
      if (method === 'DELETE') {
        db.slackExtras = db.slackExtras.filter(e =>
          !(e.ownerId === user.id &&
            ((e.kind === 'sidebar_section' && e.id === section.id) ||
             (e.kind === 'section_channel' && e.data &&
              e.data.sectionId === section.id))));
        saveDb();
        return sendJson(res, 200, sectionsOut());
      }
      const body = await readBody(req);
      if (body.name !== undefined) {
        const name = String(body.name || '').trim();
        if (!name || name.length > 60 || !validText(name, 60))
          return sendError(res, 400, 'Section name is not valid.');
        section.data.name = name;
      }
      if (body.order !== undefined)
        section.data.order = Number(body.order) || 0;
      if (body.collapsed !== undefined)
        section.data.collapsed = !!body.collapsed;
      section.updated = Date.now();
      saveDb();
      return sendJson(res, 200, sectionsOut());
    }
    if (route === '/api/sidebar/reorder' && method === 'POST') {
      const body = await readBody(req);
      const ids = body.sectionIds || body.order;
      if (!Array.isArray(ids))
        return sendError(res, 400, 'sectionIds is required.');
      ids.forEach((id, order) => {
        const section = (db.slackExtras || []).find(e =>
          e.kind === 'sidebar_section' && e.ownerId === user.id &&
          e.id === id);
        if (section) {
          section.data.order = order;
          section.updated = Date.now();
        }
      });
      saveDb();
      return sendJson(res, 200, sectionsOut());
    }
    if (route === '/api/sidebar/assign' &&
        ['POST', 'PUT', 'DELETE'].includes(method)) {
      const body = await readBody(req);
      const channelId = String(body.channelId || body.room || '');
      const sectionId = typeof body.sectionId === 'string'
        ? body.sectionId : '';
      if (!channelId || channelId.length > 80)
        return sendError(res, 400, 'Channel is not valid.');
      if (!canAccessRoom(user, channelId))
        return sendError(res, 403, 'No access to that room.');
      db.slackExtras = (db.slackExtras || []).filter(e =>
        !(e.kind === 'section_channel' && e.ownerId === user.id &&
          ((e.data && e.data.channelId) || e.targetId) === channelId));
      if (method !== 'DELETE' && sectionId) {
        const exists = db.slackExtras.some(e =>
          e.kind === 'sidebar_section' && e.ownerId === user.id &&
          e.id === sectionId);
        if (!exists) return sendError(res, 404, 'Section not found.');
        db.slackExtras.push({
          id: makeId('x'), kind: 'section_channel', ownerId: user.id,
          room: '', targetId: channelId,
          data: { sectionId, channelId },
          created: Date.now(), updated: Date.now()
        });
      }
      saveDb();
      return sendJson(res, 200, sectionsOut());
    }
    return sendError(res, 404, 'Not found.');
  }
  if ((route === '/api/digest' || route === '/api/summary/digest') &&
      method === 'GET') {
    const hours = Math.max(1, Math.min(24 * 30,
      Math.floor(Number(url.searchParams.get('hours') || 24)) || 24));
    const since = Number(url.searchParams.get('since')) ||
      Date.now() - hours * 3600 * 1000;
    const rooms = db.channels.filter(c => isJoined(user, c.id))
      .map(c => c.id);
    for (const other of db.users) {
      if (other.id === user.id || other.bot) continue;
      const dm = dmRoomId(user.id, other.id);
      if (db.messages.some(m => m.room === dm && m.ts >= since &&
          !m.deleted)) rooms.push(dm);
    }
    const needle = '@' + user.username;
    const roomList = [];
    const allActions = [];
    const mentionList = [];
    let totalUnread = 0;
    let totalMentions = 0;
    let totalMessages = 0;
    for (const room of rooms) {
      const msgs = db.messages.filter(m => m.room === room &&
        !m.deleted && m.text && m.ts >= since)
        .sort((a, b) => a.ts - b.ts);
      const mentions = msgs.filter(m => m.authorId !== user.id &&
        m.text.toLowerCase().includes(needle));
      for (const m of mentions) {
        if (mentionList.length < 50)
          mentionList.push(decorateMessage(m, user));
      }
      const unread = unreadCount(user, room);
      totalUnread += unread;
      totalMentions += mentions.length;
      totalMessages += msgs.length;
      if (!msgs.length && !unread) continue;
      const channel = findChannel(room);
      let roomName = channel ? '#' + channel.name : room;
      const parts = dmParts(room);
      if (!channel && parts) {
        const other = findUser(parts[0] === user.id ? parts[1] : parts[0]);
        if (other) roomName = other.displayName || other.username;
      }
      const pick = (pattern) => msgs
        .filter(m => pattern.test(m.text)).slice(-5)
        .map(m => ({
          text: m.text.slice(0, 300), messageId: m.id,
          authorId: m.authorId, ts: m.ts
        }));
      const decisions = pick(/\b(decided|decision|agreed|going with)\b/i);
      const questions = msgs.filter(m => m.text.includes('?'))
        .slice(-5).map(m => ({
          text: m.text.slice(0, 300), messageId: m.id,
          authorId: m.authorId, ts: m.ts
        }));
      const actionItems = pick(
        /\b(todo|action|please|need to|will do|follow up)\b/i);
      for (const action of actionItems) {
        if (allActions.length < 50) {
          allActions.push(Object.assign({}, action, {
            room, roomName,
            mine: action.authorId === user.id ||
              action.text.toLowerCase().includes(needle)
          }));
        }
      }
      roomList.push({
        room, roomName, unread, mentions: mentions.length,
        messageCount: msgs.length,
        summary: msgs.slice(-5).map(m => m.text.slice(0, 300)),
        decisions, questions, actionItems
      });
    }
    allActions.sort((a, b) => (b.mine - a.mine) || (b.ts - a.ts));
    return sendJson(res, 200, {
      since, hours,
      totals: {
        unread: totalUnread, mentions: totalMentions,
        messages: totalMessages, actionItems: allActions.length
      },
      rooms: roomList, actionItems: allActions, mentions: mentionList
    });
  }
  if (route === '/api/me/collapsed' && method === 'GET') {
    return sendJson(res, 200, { collapsed: collapsedFor(user.id) });
  }
  if (route === '/api/me/collapsed' &&
      (method === 'POST' || method === 'PUT' || method === 'PATCH')) {
    const body = await readBody(req);
    const collapsed = collapsedFor(user.id);
    const setOne = (section, value) => {
      const name = String(section || '').trim();
      if (!name || name.length > 80 || /[^\w .-]/.test(name)) return false;
      collapsed[name] = !!value;
      return true;
    };
    let ok = true;
    if (body.messageId !== undefined) {
      if (!setOne(body.messageId,
        body.collapsed !== undefined ? body.collapsed : true)) ok = false;
    } else if (body.collapsed && typeof body.collapsed === 'object' &&
        !Array.isArray(body.collapsed)) {
      for (const [section, value] of Object.entries(body.collapsed))
        if (!setOne(section, value)) ok = false;
    } else if (Array.isArray(body.sections)) {
      for (const section of body.sections)
        if (!setOne(section, body.value !== undefined
          ? body.value : true)) ok = false;
    } else if (body.section !== undefined) {
      const value = body.collapsed !== undefined ? body.collapsed
        : (body.value !== undefined ? body.value : true);
      if (!setOne(body.section, value)) ok = false;
    } else {
      ok = false;
    }
    if (!ok || Object.keys(collapsed).length > 2000)
      return sendError(res, 400, 'Collapsed sections are not valid.');
    setExtra('collapsed:' + user.id, collapsed);
    saveDb();
    return sendJson(res, 200, { ok: true, collapsed });
  }
  if (route === '/api/storage' && method === 'GET') {
    const mine = db.files.filter(f => f.uploaderId === user.id);
    const usedBytes = mine.reduce((sum, f) => sum + (f.size || 0), 0);
    const storage = {
      usedBytes, used: usedBytes,
      quotaBytes: STORAGE_QUOTA, limitBytes: STORAGE_QUOTA,
      files: mine.length
    };
    return sendJson(res, 200, Object.assign({}, storage, { storage }));
  }
  if (route === '/api/emoji' && method === 'GET') {
    const emoji = extraKvList('emoji:')
      .sort((a, b) => (a.created || 0) - (b.created || 0))
      .map(e => ({
        id: e.id, name: e.name, emoji: e.emoji || '',
        fileId: e.fileId || null,
        url: e.url || (e.fileId ? '/api/files/' + e.fileId : ''),
        createdBy: e.createdBy || e.ownerId || ''
      }));
    return sendJson(res, 200, { emoji, emojis: emoji, items: emoji });
  }
  if (route === '/api/emoji' && method === 'POST') {
    const body = await readBody(req);
    let name = String(body.name || '').trim().toLowerCase();
    if (name.length >= 2 && name.startsWith(':') && name.endsWith(':'))
      name = name.slice(1, -1);
    if (!/^[a-z0-9_-]{1,32}$/.test(name))
      return sendError(res, 400, 'Emoji name is not valid.');
    if (extraKvList('emoji:').some(e => e.name === name))
      return sendError(res, 409, 'That emoji already exists.');
    const fileId = body.fileId || null;
    let url = String(body.url || '').slice(0, 300);
    if (fileId) {
      const file = db.files.find(f => f.id === fileId);
      if (!file || !fileAccess(user, file))
        return sendError(res, 400, 'Emoji image not found.');
      const ext = file.name.split('.').pop().toLowerCase();
      if (!isImageExt(ext))
        return sendError(res, 400, 'Emoji must be an image.');
      url = '/api/files/' + file.id;
    }
    if (url && !fileId) {
      let parsed = null;
      try { parsed = new URL(url); } catch (e) {}
      const host = parsed ? parsed.hostname.toLowerCase() : '';
      if (!parsed || parsed.protocol !== 'https:' || parsed.username ||
          parsed.password || (parsed.port && parsed.port !== '443') ||
          host === 'localhost' || host.endsWith('.local') ||
          host.endsWith('.internal') ||
          (net.isIP(host.replace(/^\[|\]$/g, '')) &&
            isPrivateIp(host)))
        return sendError(res, 400, 'Emoji image URL is not valid.');
    }
    const emojiChar = String(body.emoji || '').slice(0, 16);
    if (!fileId && !emojiChar && !url)
      return sendError(res, 400, 'Emoji image not found.');
    const item = {
      id: makeId('x'), ownerId: user.id, createdBy: user.id,
      name, emoji: emojiChar, url, fileId,
      created: Date.now(), updated: Date.now()
    };
    setExtra('emoji:' + item.id, item);
    saveDb();
    return sendJson(res, 201, { emoji: item, item });
  }
  if (parts.length === 3 && parts[1] === 'emoji' && method === 'DELETE') {
    const wanted = decodeURIComponent(parts[2]).toLowerCase()
      .replace(/^:|:$/g, '');
    const item = extraKvList('emoji:')
      .find(e => e.name === wanted || e.id === parts[2]);
    if (!item) return sendError(res, 404, 'Emoji not found.');
    if (item.createdBy !== user.id && item.ownerId !== user.id &&
        !isAdmin(user))
      return sendError(res, 403, 'Only the creator or an admin can do that.');
    setExtra('emoji:' + item.id, null);
    saveDb();
    return sendJson(res, 200, { ok: true });
  }
  if (parts.length >= 3 && parts[1] === 'events' && parts[2] &&
      ((parts.length === 4 && parts[3] === 'rsvp' && method === 'POST') ||
       (parts.length === 3 && method === 'DELETE') ||
       (parts.length === 3 && method === 'GET'))) {
    const event = getExtra('event:' + parts[2], null);
    if (!event) return sendError(res, 404, 'Event not found.');
    const room = event.room || event.channelId || '';
    const channel = room ? findChannel(room) : null;
    if (method === 'GET') {
      if (channel && !isJoined(user, room))
        return sendError(res, 403, 'Only members can see that event.');
      const out = eventJson(event);
      return sendJson(res, 200, { event: out, item: out });
    }
    if (method === 'DELETE') {
      if (event.createdBy !== user.id && event.ownerId !== user.id &&
          !isMod(user))
        return sendError(res, 403, 'Only the creator or a mod can do that.');
      setExtra('event:' + event.id, null);
      saveDb();
      return sendJson(res, 200, { ok: true });
    }
    const body = await readBody(req);
    let status = '';
    if (['going', 'maybe', 'no'].includes(String(body.status || '')))
      status = String(body.status);
    else if (typeof body.going === 'boolean')
      status = body.going ? 'yes' : 'no';
    else if (['yes', 'no', 'maybe'].includes(String(body.going || '')))
      status = String(body.going);
    if (!status) return sendError(res, 400, 'RSVP is not valid.');
    if (channel && !isJoined(user, room))
      return sendError(res, 403, 'Only members can RSVP.');
    event.rsvps = event.rsvps || {};
    event.rsvps[user.id] = status;
    event.updated = Date.now();
    setExtra('event:' + event.id, event);
    saveDb();
    const out = eventJson(event);
    return sendJson(res, 200, { event: out, item: out });
  }


  if (route === '/api/logout' && method === 'POST') {
    const logoutBody = await readBody(req).catch(() => ({}));
    const keepRemembered = !!(logoutBody && logoutBody.keepRemembered);
    if (!keepRemembered) {
      delete db.sessions[auth.hash];
      pruneSessionMeta();
    }
    user.lastSeen = Date.now();
    saveDb();
    return sendJson(res, 200, { ok: true }, {
      'Set-Cookie': [
        'hacko_session=; HttpOnly; Path=/; Max-Age=0',
        'hacko_csrf=; Path=/; Max-Age=0',
        ...(keepRemembered ? [] : clearAccountCookies(user.id))
      ]
    });
  }
  if (route === '/api/me' && method === 'GET') {
    user.lastSeen = Date.now();
    const cookie = parseCookies(req).hacko_csrf || '';
    const csrfOk = /^[a-f0-9]{64}$/.test(cookie) &&
      auth.session.csrfHash === sha256Hex(cookie);
    if (!csrfOk) {
      const csrf = crypto.randomBytes(32).toString('hex');
      auth.session.csrfHash = sha256Hex(csrf);
      saveDb();
      return sendJson(res, 200, stateFor(user), {
        'Set-Cookie': [
          'hacko_csrf=' + csrf + '; Path=/; SameSite=Lax; Max-Age=' +
            SESSION_SECONDS + secureCookieSuffix(req),
          'hacko_csrf_' + user.id + '=' + csrf +
            '; Path=/; SameSite=Lax; Max-Age=' + SESSION_SECONDS +
            secureCookieSuffix(req)
        ]
      });
    }
    return sendJson(res, 200, stateFor(user));
  }
  if (route === '/api/events' && method === 'GET') {
    const existing = sseClients.get(user.id);
    if (existing && existing.size >=
        Math.max(1, Number(process.env.HACKO_SSE_PER_USER || 8)) &&
        !loadtestOk(req))
      return sendError(res, 429, 'Too many live streams.');
    res.writeHead(200, Object.assign({
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      Pragma: 'no-cache', Expires: '0',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    }, SECURITY_HEADERS));
    if (res.flushHeaders) res.flushHeaders();
    res.write('retry: 3000\n\n');
    // Padding comment so proxy buffers flush straight away.
    res.write('event: hello\ndata: {}\n\n:' + ' '.repeat(2048) + '\n\n');
    // Replay missed room events on reconnect (Last-Event-ID), only
    // ones whose audience included this user.
    const lastId = Number(req.headers['last-event-id'] ||
      url.searchParams.get('lastEventId') || 0);
    if (lastId > 0) {
      for (const entry of sseRing) {
        if (entry.id > lastId && entry.onlyUsers.has(user.id)) {
          try { res.write(entry.payload); } catch (e) {}
        }
      }
    }
    if (!sseClients.has(user.id)) sseClients.set(user.id, new Set());
    sseClients.get(user.id).add(res);
    // A ring that arrived while this stream was down pops up now.
    for (const r of pendingRings) {
      if (r.toId === user.id && !r.acked && r.expires >= Date.now()) {
        try { res.write(r.payload); } catch (e) {}
      }
    }
    user.lastSeen = Date.now();
    broadcastPresence();
    const ping = setInterval(() => {
      if (shieldBlockedIp(clientIp(req)) && !loadtestOk(req)) {
        clearInterval(ping);
        try { res.destroy(); } catch (e) {}
        return;
      }
      try {
        res.write('event: ping\ndata: ' +
          JSON.stringify({ ts: Date.now() }) + '\n\n');
      } catch (e) {}
    }, 25000);
    req.on('close', () => {
      clearInterval(ping);
      const set = sseClients.get(user.id);
      if (set) {
        set.delete(res);
        if (set.size === 0) sseClients.delete(user.id);
      }
      user.lastSeen = Date.now();
      saveDbSoon();
      broadcastPresence();
    });
    return;
  }
  if (route === '/api/profile' && method === 'PATCH') {
    const body = await readBody(req);
    const next = Object.assign({}, user);
    if ('displayName' in body) next.displayName = String(body.displayName || '').trim();
    if ('status' in body) next.status = String(body.status || '').trim();
    if ('bio' in body) next.bio = String(body.bio || '').trim();
    if ('timezone' in body) next.timezone = String(body.timezone || '').trim();
    if ('dnd' in body) {
      if (typeof body.dnd !== 'boolean')
        return sendError(res, 400, 'Profile is not valid.');
      next.dnd = body.dnd;
    }
    if ('statusEmoji' in body) next.statusEmoji = String(body.statusEmoji || '').trim();
    if ('avatarColor' in body)
      next.avatarColor = String(body.avatarColor || '').trim().toLowerCase();
    if ('email' in body) next.email = String(body.email || '').trim();
    if ('pronouns' in body) next.pronouns = String(body.pronouns || '').trim();
    if ('links' in body) {
      const links = normalizeLinks(body.links);
      if (!links) return sendError(res, 400, 'Links are not valid.');
      next.links = links;
    }
    if ('presence' in body) {
      if (!['online', 'away', 'busy', 'offline'].includes(body.presence))
        return sendError(res, 400, 'Presence is not valid.');
      next.presence = body.presence;
    }
    if (!next.displayName || next.displayName.length > 40)
      return sendError(res, 400, 'Display name is not valid.');
    if ((next.status || '').length > 60)
      return sendError(res, 400, 'Status is not valid.');
    if ((next.bio || '').length > 160)
      return sendError(res, 400, 'Bio is not valid.');
    if (next.timezone && !/^[A-Za-z0-9/_+\-.]{1,64}$/.test(next.timezone))
      return sendError(res, 400, 'Timezone is not valid.');
    if (next.statusEmoji && (next.statusEmoji.length > 16 ||
        /[A-Za-z0-9<>]/.test(next.statusEmoji)))
      return sendError(res, 400, 'Status emoji is not valid.');
    if (next.avatarColor && !/^#[0-9a-f]{6}$/.test(next.avatarColor))
      return sendError(res, 400, 'Avatar colour is not valid.');
    if (!validEmail(next.email || ''))
      return sendError(res, 400, 'Email is not valid.');
    if ('email' in body) {
      const domainBlock = approvedDomainBlock(user, next.email);
      if (domainBlock) return sendError(res, domainBlock[0], domainBlock[1]);
      if (next.email.toLowerCase() !== String(user.email || '').toLowerCase() &&
          !passwordOk(user, body.currentPassword || body.password))
        return sendError(res, 401,
          'Enter your current password to change your email.');
    }
    if ((next.pronouns || '').length > 40)
      return sendError(res, 400, 'Pronouns are not valid.');
    if ('theme' in body && !validTheme(body.theme))
      return sendError(res, 400, 'Theme is not valid.');
    Object.assign(user, next);
    if ('theme' in body) setExtra('theme:' + user.id, body.theme);
    saveDb();
    broadcast('user_updated', { user: publicUser(user) });
    if ('theme' in body)
      broadcast('user_updated', { user: publicUser(user, user) },
        [user.id]);
    const headers = 'theme' in body ? {
      'Set-Cookie': 'hacko_theme=' + body.theme +
        '; Path=/; SameSite=Lax; Max-Age=31536000' +
        secureCookieSuffix(req)
    } : undefined;
    return sendJson(res, 200, { me: publicUser(user, user) }, headers);
  }
  if (route === '/api/orgs' && method === 'GET') {
    ensureOrgs();
    const mine = myOrgs(user);
    const mineIds = new Set(mine.map(o => o.id));
    const open = ensureOrgs()
      .filter(org => !org.inviteOnly && !mineIds.has(org.id))
      .map(openOrgJson);
    return sendJson(res, 200, { orgs: mine, open });
  }
  if (route === '/api/orgs' && method === 'POST') {
    if (isGuest(user) || user.banned)
      return sendError(res, 403, 'Guests cannot create orgs.');
    const body = await readBody(req);
    const name = cleanOrgName(body.name);
    if (!name) return sendError(res, 400, 'Org name is not valid.');
    if ('inviteOnly' in body && typeof body.inviteOnly !== 'boolean')
      return sendError(res, 400, 'Invite only must be on or off.');
    const org = {
      id: makeId('org'), name, code: orgCode(), ownerId: user.id,
      inviteOnly: !!body.inviteOnly, members: [user.id],
      created: Date.now()
    };
    ensureOrgs().push(org);
    saveDb();
    audit('org_created', 'user=' + user.username + ' org=' + org.id);
    broadcastOrg(org);
    return sendJson(res, 201, { org: orgJson(org, user) });
  }
  if (route === '/api/orgs/join' && method === 'POST') {
    if (isGuest(user) || user.banned)
      return sendError(res, 403, 'Guests cannot join orgs.');
    if (!rateAllow('org-join-user:' + user.id, 30, 600, req))
      return sendError(res, 429, 'Too many attempts. Try again later.');
    const body = await readBody(req);
    const code = String(body.code || '').trim();
    let org = null;
    if (code) {
      org = orgByCode(code);
      if (!org) return sendError(res, 404, 'Org not found.');
    } else if (body.orgId || body.id) {
      org = findOrg(String(body.orgId || body.id));
      if (!org) return sendError(res, 404, 'Org not found.');
      if (org.inviteOnly && !isOrgMember(org, user.id))
        return sendError(res, 403,
          'That org is invite only. Use its join code or link.');
    } else {
      return sendError(res, 400, 'Org is not valid.');
    }
    const added = addToOrg(org, user.id);
    ensureOrgs();
    saveDb();
    if (added) {
      audit('org_joined', 'user=' + user.username + ' org=' + org.id);
      broadcastOrg(org);
    }
    return sendJson(res, 200, { ok: true, org: orgJson(org, user) });
  }
  if (parts.length >= 3 && parts[1] === 'orgs') {
    const org = findOrg(parts[2]);
    const sub = parts[3] || '';
    if (!org || parts.length > 4)
      return sendError(res, 404, 'Org not found.');
    const isDefault = org.id === DEFAULT_ORG_ID;
    const orgOwner = isDefault
      ? (isAdmin(user) || isOwnerUser(user))
      : org.ownerId === user.id;
    if (!sub && method === 'PATCH') {
      const body = await readBody(req);
      if (!orgOwner)
        return sendError(res, 403, 'Only the org owner can do that.');
      if ('name' in body) {
        const name = cleanOrgName(body.name);
        if (!name) return sendError(res, 400, 'Org name is not valid.');
        org.name = name;
        if (isDefault) {
          const settings = workspaceSettings();
          settings.name = name;
          settings.welcomeMessage = settings.welcome;
          setExtra('workspace', settings);
          broadcast('workspace_updated', { workspace: settings });
        }
      }
      if ('inviteOnly' in body) {
        if (typeof body.inviteOnly !== 'boolean')
          return sendError(res, 400, 'Invite only must be on or off.');
        // The default org is the workspace and stays open. Workspace
        // invite only signup is the admin toggle in Settings.
        if (!isDefault) org.inviteOnly = body.inviteOnly;
      }
      ensureOrgs();
      saveDb();
      audit('org_updated', 'user=' + user.username + ' org=' + org.id);
      broadcastOrg(org);
      return sendJson(res, 200, { org: orgJson(org, user) });
    }
    if (sub === 'remove' && method === 'POST') {
      const body = await readBody(req);
      if (isDefault)
        return sendError(res, 403,
          'People cannot be removed from the default org.');
      if (!orgOwner)
        return sendError(res, 403, 'Only the org owner can do that.');
      const targetId = String(body.userId || body.id || '');
      if (targetId === org.ownerId)
        return sendError(res, 403, 'The org owner cannot be removed.');
      if (!org.members.includes(targetId))
        return sendError(res, 404, 'That person is not in this org.');
      org.members = org.members.filter(id => id !== targetId);
      removeFromOrgChannels(org.id, targetId);
      saveDb();
      audit('org_member_removed', 'user=' + user.username +
        ' org=' + org.id + ' target=' + targetId);
      broadcastOrg(org, [targetId]);
      return sendJson(res, 200, { ok: true, org: orgJson(org, user) });
    }
    if (sub === 'leave' && method === 'POST') {
      await readBody(req);
      if (isDefault)
        return sendError(res, 403, 'You cannot leave the default org.');
      if (org.ownerId === user.id)
        return sendError(res, 403, 'The org owner cannot leave.');
      if (!org.members.includes(user.id))
        return sendError(res, 400, 'You are not in that org.');
      org.members = org.members.filter(id => id !== user.id);
      removeFromOrgChannels(org.id, user.id);
      saveDb();
      audit('org_left', 'user=' + user.username + ' org=' + org.id);
      broadcastOrg(org, [user.id]);
      return sendJson(res, 200, { ok: true });
    }
    if (sub === 'members' && method === 'GET') {
      if (!orgMemberIds(org).includes(user.id))
        return sendError(res, 403, 'Only org members can see that.');
      const members = orgMemberIds(org).map(id => findUser(id))
        .filter(Boolean)
        .map(member => Object.assign(publicUser(member, user), {
          isOwner: member.id === org.ownerId
        }));
      return sendJson(res, 200, { members });
    }
    return sendError(res, 404, 'Org not found.');
  }
  if (route === '/api/channels' && method === 'GET') {
    return sendJson(res, 200, {
      channels: db.channels.filter(c => canSeeChannel(user, c))
        .map(c => channelJson(c, user))
    });
  }
  if (route === '/api/channels/browse' && method === 'GET') {
    return sendJson(res, 200, {
      channels: db.channels.filter(c => !c.private && !c.archived &&
        canSeeChannel(user, c))
        .map(c => channelJson(c, user))
    });
  }
  if (route === '/api/channels' && method === 'POST') {
    if (isGuest(user))
      return sendError(res, 403, 'Guests cannot create channels.');
    const body = await readBody(req);
    const name = String(body.name || '').trim().toLowerCase()
      .replace(/\s+/g, '-').replace(/[^a-z0-9-_]/g, '')
      .replace(/^-+|-+$/g, '').replace(/--+/g, '-');
    const topic = String(body.topic || '').trim();
    if (!name || name.length > 40)
      return sendError(res, 400, 'Channel name is not valid.');
    if (topic.length > 120)
      return sendError(res, 400, 'Channel topic is not valid.');
    const orgId = String(body.orgId || DEFAULT_ORG_ID);
    const org = findOrg(orgId);
    if (!org) return sendError(res, 404, 'Org not found.');
    if (!orgMemberIds(org).includes(user.id))
      return sendError(res, 403, 'Join that org first.');
    if (db.channels.some(c => c.name === name))
      return sendError(res, 409, 'That channel already exists.');
    const memberIds = body.memberIds || body.members || [];
    if (!Array.isArray(memberIds) || memberIds.length > 100)
      return sendError(res, 400, 'Members are not valid.');
    const members = [user.id];
    for (const id of memberIds) {
      const member = findUser(id);
      if (!member || member.bot)
        return sendError(res, 400, 'Members are not valid.');
      if (org.id !== DEFAULT_ORG_ID && !org.members.includes(id))
        return sendError(res, 403, 'Members must be in that org.');
      if (!members.includes(id)) members.push(id);
    }
    const description = String(body.description || '').trim();
    const category = String(body.category || '').trim();
    const slowModeSec = Math.max(0, Math.min(3600,
      Math.floor(Number(body.slowModeSec || 0))));
    if (description.length > 500 || category.length > 60)
      return sendError(res, 400, 'Channel details are not valid.');
    const channel = {
      id: makeId('c'), name, topic, createdBy: user.id, created: Date.now(),
      private: !!body.private, archived: false, membersSet: true, members,
      description, slowModeSec, readOnly: !!body.readOnly, category
    };
    db.channels.push(channel);
    if (org.id !== DEFAULT_ORG_ID)
      db.extras.channel_orgs[channel.id] = org.id;
    saveDb();
    audit('channel_created', 'user=' + user.username + ' channel=' + channel.id +
      (channel.private ? ' private=1' : ' private=0'));
    const cj = channelJson(channel, user);
    broadcastToRoom('channel_created', { channel: cj }, channel.id);
    return sendJson(res, 201, { channel: cj });
  }
  if (parts.length >= 3 && parts[1] === 'channels') {
    const channel = findChannel(parts[2]);
    const sub = parts[3] || '';
    if (!channel || parts.length > 4)
      return sendError(res, 404, 'Channel not found.');
    if (!sub && method === 'PATCH') {
      const body = await readBody(req);
      const patchOrgId = channelOrgId(channel);
      if (patchOrgId !== DEFAULT_ORG_ID &&
          !findOrg(patchOrgId).members.includes(user.id))
        return sendError(res, 403, 'Join that org first.');
      if (channel.createdBy !== user.id && !isAdmin(user))
        return sendError(res, 403, 'Only the channel creator or an admin can do that.');
      if ('name' in body) {
        const name = String(body.name || '').trim().toLowerCase()
          .replace(/\s+/g, '-').replace(/[^a-z0-9-_]/g, '');
        if (!name || name.length > 40)
          return sendError(res, 400, 'Channel name is not valid.');
        if (db.channels.some(c => c.id !== channel.id && c.name === name))
          return sendError(res, 409, 'That channel already exists.');
        channel.name = name;
      }
      if ('topic' in body) {
        const topic = String(body.topic || '').trim();
        if (topic.length > 120)
          return sendError(res, 400, 'Channel topic is not valid.');
        channel.topic = topic;
      }
      if ('archived' in body) channel.archived = !!body.archived;
      if ('description' in body) {
        const description = String(body.description || '').trim();
        if (description.length > 500)
          return sendError(res, 400, 'Channel description is not valid.');
        channel.description = description;
      }
      if ('category' in body) {
        const category = String(body.category || '').trim();
        if (category.length > 60)
          return sendError(res, 400, 'Category is not valid.');
        channel.category = category;
      }
      if ('slowModeSec' in body) {
        const slow = Math.floor(Number(body.slowModeSec));
        if (!Number.isFinite(slow) || slow < 0 || slow > 3600)
          return sendError(res, 400, 'Slow mode is not valid.');
        channel.slowModeSec = slow;
      }
      if ('readOnly' in body) channel.readOnly = !!body.readOnly;
      if ('private' in body) channel.private = !!body.private;
      saveDb();
      audit('channel_updated', 'user=' + user.username + ' channel=' + channel.id);
      broadcastChannel(channel, user);
      return sendJson(res, 200, { channel: channelJson(channel, user) });
    }
    if (sub === 'join' && method === 'POST') {
      const joinOrgId = channelOrgId(channel);
      if (joinOrgId !== DEFAULT_ORG_ID &&
          !findOrg(joinOrgId).members.includes(user.id))
        return sendError(res, 403, 'Join that org first.');
      if (isGuest(user) && !explicitMember(channel, user.id))
        return sendError(res, 403, 'Guests can only join channels they are invited to.');
      if (channel.private && !isMember(channel, user.id))
        return sendError(res, 403, 'That channel is private.');
      if (channel.archived && !isMember(channel, user.id))
        return sendError(res, 403, 'Channel is archived.');
      materialize(channel);
      if (!channel.members.includes(user.id)) channel.members.push(user.id);
      markChannelRemoved(channel.id, user.id, false);
      if (!saveChannelFast(channel)) saveDb();
      broadcastChannel(channel, user);
      return sendJson(res, 200, { channel: channelJson(channel, user) });
    }
    if (sub === 'leave' && method === 'POST') {
      if (!isMember(channel, user.id))
        return sendError(res, 400, 'You are not in that channel.');
      materialize(channel);
      channel.members = channel.members.filter(id => id !== user.id);
      markChannelRemoved(channel.id, user.id, true);
      if (!saveChannelFast(channel)) saveDb();
      broadcastChannel(channel, user);
      broadcast('channel_updated',
        { channel: channelJson(channel, user) }, [user.id]);
      return sendJson(res, 200, { channel: channelJson(channel, user), ok: true });
    }
    if (sub === 'invite' && method === 'POST') {
      const body = await readBody(req);
      if (isGuest(user))
        return sendError(res, 403, 'Guests cannot invite people.');
      if (channel.private && !channelPrivileged(user, channel.id))
        return sendError(res, 403, 'Only a mod, admin or the ' +
          'channel creator can invite people to a private channel.');
      if (!channel.private &&
          !isMember(channel, user.id) && !isAdmin(user))
        return sendError(res, 403, 'Only members can invite people.');
      const target = findUser(body.userId) ||
        db.users.find(u => u.username ===
          String(body.username || '').trim().toLowerCase() && !u.bot);
      if (!target || target.bot) return sendError(res, 400, 'User not found.');
      if (target.banned)
        return sendError(res, 403, 'That user is banned.');
      const inviteOrgId = channelOrgId(channel);
      if (inviteOrgId !== DEFAULT_ORG_ID) {
        const inviteOrg = findOrg(inviteOrgId);
        if (!inviteOrg.members.includes(user.id))
          return sendError(res, 403, 'Join that org first.');
        if (!inviteOrg.members.includes(target.id))
          return sendError(res, 403, 'That user is not in this org.');
      }
      materialize(channel);
      if (!channel.members.includes(target.id)) channel.members.push(target.id);
      markChannelRemoved(channel.id, target.id, false);
      if (!saveChannelFast(channel)) saveDb();
      audit('channel_invite', 'user=' + user.username + ' channel=' + channel.id +
        ' target=' + target.username);
      broadcastChannel(channel, user);
      broadcast('channel_invite',
        { channel: channelJson(channel, target) }, [target.id]);
      return sendJson(res, 200, { channel: channelJson(channel, user), ok: true });
    }
    if (sub === 'members' && method === 'GET') {
      if (!canSeeChannel(user, channel))
        return sendError(res, 403, 'No access to that channel.');
      const members = effectiveMembers(channel)
        .map(id => findUser(id)).filter(Boolean).map(publicUser);
      return sendJson(res, 200, { members });
    }
    if (sub === 'webhooks' && method === 'GET') {
      if (!channelPrivileged(user, channel.id) || isGuest(user))
        return sendError(res, 403, 'Only a mod, admin or the ' +
          'channel creator can see webhooks.');
      const webhooks = db.webhooks.filter(w => w.channelId === channel.id)
        .map(w => ({
          id: w.id, name: w.name, channelId: w.channelId,
          url: '/api/webhooks/' + w.id, createdBy: w.createdBy,
          created: w.created
        }));
      return sendJson(res, 200, { webhooks });
    }
    if (sub === 'webhooks' && method === 'POST') {
      const body = await readBody(req);
      if (isGuest(user))
        return sendError(res, 403, 'Guests cannot add webhooks.');
      if (!channelPrivileged(user, channel.id))
        return sendError(res, 403, 'Only a mod, admin or the ' +
          'channel creator can add webhooks.');
      const name = String(body.name || '').trim() || 'Webhook';
      if (name.length > 40) return sendError(res, 400, 'Webhook name is not valid.');
      const token = crypto.randomBytes(32).toString('hex');
      const hook = {
        id: makeId('wh'), channelId: channel.id, name,
        tokenHash: crypto.createHash('sha256').update(token).digest('hex'),
        createdBy: user.id, created: Date.now()
      };
      db.webhooks.push(hook);
      saveDb();
      audit('webhook_created', 'user=' + user.username + ' webhook=' + hook.id);
      return sendJson(res, 201, {
        webhook: {
          id: hook.id, name: hook.name, channelId: hook.channelId,
          url: '/api/webhooks/' + hook.id, token,
          createdBy: hook.createdBy, created: hook.created
        }
      });
    }
    if ((sub === 'star' || sub === 'mute') && method === 'POST') {
      const body = await readBody(req);
      if (!canSeeChannel(user, channel))
        return sendError(res, 403, 'No access to that channel.');
      const pref = channelPref(user.id, channel.id);
      if (sub === 'star')
        pref.starred = 'starred' in body ? !!body.starred : !pref.starred;
      else pref.muted = 'muted' in body ? !!body.muted : !pref.muted;
      if ('notifyLevel' in body) {
        if (!['all', 'mentions', 'none'].includes(body.notifyLevel))
          return sendError(res, 400, 'Notify level is not valid.');
        pref.notifyLevel = body.notifyLevel;
      }
      setExtra('chanpref:' + user.id + ':' + channel.id, pref);
      saveDb();
      return sendJson(res, 200, { channel: channelJson(channel, user), pref });
    }
    if (sub === 'stats' && method === 'GET') {
      if (!canSeeChannel(user, channel))
        return sendError(res, 403, 'No access to that channel.');
      const msgs = db.messages.filter(
        m => m.room === channel.id && !m.deleted);
      const byAuthor = {};
      for (const m of msgs) byAuthor[m.authorId] = (byAuthor[m.authorId] || 0) + 1;
      return sendJson(res, 200, {
        channel: channelJson(channel, user),
        messageCount: msgs.length,
        memberCount: effectiveMembers(channel).length,
        pinnedCount: msgs.filter(m => m.pinned).length,
        lastMessageAt: msgs.length
          ? Math.max(...msgs.map(m => m.ts)) : 0,
        topPosters: Object.entries(byAuthor)
          .sort((a, b) => b[1] - a[1]).slice(0, 5)
          .map(([userId, count]) => ({ userId, count }))
      });
    }
    if (sub === 'export' && method === 'GET') {
      const exportOrgId = channelOrgId(channel);
      if (exportOrgId !== DEFAULT_ORG_ID &&
          !findOrg(exportOrgId).members.includes(user.id))
        return sendError(res, 403, 'Join that org first.');
      if (!isOwnerUser(user) &&
          !(isAdmin(user) && isJoined(user, channel.id)))
        return sendError(res, 403, 'Admins only.');
      return sendJson(res, 200, {
        channel: channelJson(channel, user),
        messages: db.messages.filter(m => m.room === channel.id)
          .sort((a, b) => a.ts - b.ts)
          .map(m => decorateMessage(m, user))
      });
    }
    if (sub === 'canvas' && method === 'GET') {
      if (!isJoined(user, channel.id))
        return sendError(res, 403, 'Only members can see that canvas.');
      const stored = getExtra('canvas:' + channel.id, null) || {};
      const text = typeof stored.text === 'string' ? stored.text
        : (typeof stored.data === 'string' ? stored.data : '');
      const canvas = {
        channelId: channel.id, room: channel.id, text,
        data: stored.data !== undefined ? stored.data : text,
        editorId: stored.editorId || stored.updatedBy || '',
        updatedBy: stored.updatedBy || stored.editorId || null,
        updated: stored.updated || stored.updatedAt || 0,
        updatedAt: stored.updatedAt || stored.updated || 0
      };
      return sendJson(res, 200, Object.assign({}, canvas, { canvas }));
    }
    if (sub === 'canvas' && (method === 'PUT' || method === 'POST')) {
      const body = await readBody(req);
      if (!isJoined(user, channel.id))
        return sendError(res, 403, 'Only members can edit that canvas.');
      const text = body.text !== undefined ? String(body.text || '')
        : (typeof body.data === 'string' ? body.data : '');
      if (text.length > 20000 || !validText(text, 20000))
        return sendError(res, 400, 'Canvas text is not valid.');
      const data = body.data !== undefined ? body.data : text;
      if (JSON.stringify(data || null).length > 60000)
        return sendError(res, 413, 'Canvas is too large.');
      const canvas = {
        channelId: channel.id, room: channel.id, text, data,
        editorId: user.id, updatedBy: user.id,
        updated: Date.now(), updatedAt: Date.now()
      };
      setExtra('canvas:' + channel.id, canvas);
      saveDb();
      broadcastToRoom('canvas_updated', { canvas }, channel.id);
      return sendJson(res, 200, Object.assign({}, canvas, { canvas }));
    }
    if (sub === 'tasks' && method === 'GET') {
      if (!isJoined(user, channel.id))
        return sendError(res, 403, 'Only members can see those tasks.');
      const tasks = extraKvList('task:')
        .filter(t => (t.room || t.channelId) === channel.id)
        .sort((a, b) => (a.created || 0) - (b.created || 0))
        .map(taskJson);
      return sendJson(res, 200, { tasks, items: tasks });
    }
    if (sub === 'tasks' && method === 'POST') {
      const body = await readBody(req);
      const title = String(body.title || '').trim();
      if (!title || title.length > 200 || !validText(title, 200))
        return sendError(res, 400, 'Task title is not valid.');
      if (!isJoined(user, channel.id))
        return sendError(res, 403, 'Only members can add tasks.');
      const assigneeId = String(body.assigneeId || '');
      if (assigneeId && !findUser(assigneeId))
        return sendError(res, 400, 'Assignee not found.');
      const task = {
        id: makeId('t'), ownerId: user.id, createdBy: user.id,
        room: channel.id, channelId: channel.id, title,
        assigneeId, done: false,
        dueAt: Number(body.dueAt || 0),
        notes: String(body.notes || '').slice(0, 1000),
        created: Date.now(), updated: Date.now()
      };
      setExtra('task:' + task.id, task);
      saveDb();
      const out = taskJson(task);
      return sendJson(res, 201, { task: out, item: out });
    }
    if (sub === 'events' && method === 'GET') {
      if (!isJoined(user, channel.id))
        return sendError(res, 403, 'Only members can see those events.');
      const events = extraKvList('event:')
        .filter(e => (e.room || e.channelId) === channel.id)
        .sort((a, b) => (a.startsAt || 0) - (b.startsAt || 0))
        .map(eventJson);
      return sendJson(res, 200, { events, items: events });
    }
    if (sub === 'events' && method === 'POST') {
      const body = await readBody(req);
      const title = String(body.title || '').trim();
      const description = String(body.description || '').trim();
      const startsAt = Number(body.startsAt || body.at || body.when || 0);
      if (!title || title.length > 200 || !validText(title, 200) ||
          description.length > 500 || !validText(description, 500) ||
          !Number.isFinite(startsAt) || startsAt <= 0)
        return sendError(res, 400, 'Event is not valid.');
      if (!isJoined(user, channel.id))
        return sendError(res, 403, 'Only members can add events.');
      const event = {
        id: makeId('ev'), ownerId: user.id, createdBy: user.id,
        room: channel.id, channelId: channel.id, title, description,
        startsAt, endsAt: Number(body.endsAt || 0), rsvps: {},
        created: Date.now(), updated: Date.now()
      };
      setExtra('event:' + event.id, event);
      saveDb();
      const out = eventJson(event);
      return sendJson(res, 201, { event: out, item: out });
    }
    if (sub === 'bookmarks' && method === 'GET') {
      if (!isJoined(user, channel.id))
        return sendError(res, 403, 'Only members can see those bookmarks.');
      const bookmarks = extraKvList('chanbookmark:')
        .filter(b => (b.room || b.channelId) === channel.id)
        .sort((a, b) => (a.created || 0) - (b.created || 0))
        .map(channelBookmarkJson);
      return sendJson(res, 200, { bookmarks, items: bookmarks });
    }
    if (sub === 'bookmarks' && method === 'POST') {
      const body = await readBody(req);
      const label = String(body.label || '').trim();
      const url = String(body.url || '').trim();
      if (!label || label.length > 120 || !validText(label, 120) ||
          url.length > 500 || !validText(url, 500) ||
          !/^https?:\/\//.test(url))
        return sendError(res, 400, 'Bookmark is not valid.');
      if (!isJoined(user, channel.id))
        return sendError(res, 403, 'Only members can add bookmarks.');
      const bookmark = {
        id: makeId('bm'), ownerId: user.id, createdBy: user.id,
        room: channel.id, channelId: channel.id, label, url,
        created: Date.now(), updated: Date.now()
      };
      setExtra('chanbookmark:' + bookmark.id, bookmark);
      saveDb();
      const out = channelBookmarkJson(bookmark);
      return sendJson(res, 201, { bookmark: out, item: out });
    }
    if (sub === 'bookmarks' && method === 'DELETE') {
      const body = await readBody(req);
      if (!isJoined(user, channel.id))
        return sendError(res, 403, 'Only members can do that.');
      const wanted = String(body.id || url.searchParams.get('id') || '');
      const wantedUrl = String(body.url || '');
      const bookmark = extraKvList('chanbookmark:').find(b =>
        (b.room || b.channelId) === channel.id &&
        (b.id === wanted || (wantedUrl && b.url === wantedUrl) ||
         b.url === wanted));
      if (!bookmark)
        return sendError(res, 404, 'Bookmark not found.');
      if (bookmark.createdBy !== user.id &&
          bookmark.ownerId !== user.id && !isMod(user))
        return sendError(res, 403, 'Only the creator or a mod can do that.');
      setExtra('chanbookmark:' + bookmark.id, null);
      saveDb();
      return sendJson(res, 200, { ok: true });
    }
    return sendError(res, 404, 'Channel not found.');
  }
  if (parts.length === 3 && parts[1] === 'webhooks' && method === 'DELETE') {
    const idx = db.webhooks.findIndex(w => w.id === parts[2]);
    if (idx < 0) return sendError(res, 404, 'Webhook not found.');
    if (!channelPrivileged(user, db.webhooks[idx].channelId) ||
        isGuest(user))
      return sendError(res, 403, 'Only a mod, admin or the channel ' +
        'creator can do that.');
    db.webhooks.splice(idx, 1);
    saveDb();
    audit('webhook_deleted', 'user=' + user.username + ' webhook=' + parts[2]);
    return sendJson(res, 200, { ok: true });
  }
  if (route === '/api/upload' && method === 'POST') {
    if (!rateAllow('upload:' + user.id, 60, 3600, clientIp(req)))
      return sendError(res, 429, 'Slow down a bit.');
    const body = await readBody(req, MAX_UPLOAD_BODY);
    const named = sanitizeUploadName(body.name);
    if (!named) return sendError(res, 400, 'That file type is not allowed.');
    const filePolicy = authPolicy();
    const fileRestriction = extraItems('file_restriction')
      .map(e => e.data || {});
    const restrictedTypes = fileRestriction.flatMap(d =>
      Array.isArray(d.allowedFileTypes) ? d.allowedFileTypes
        : (Array.isArray(d.fileTypes) ? d.fileTypes : []))
      .map(v => String(v).toLowerCase().replace(/^\./, ''));
    const allowedTypes = filePolicy.allowedFileTypes.length
      ? filePolicy.allowedFileTypes : restrictedTypes;
    if (allowedTypes.length && !allowedTypes.includes(named.ext) &&
        !isOwnerUser(user))
      return sendError(res, 400, 'That file type is not allowed.');
    const encoded = String(body.dataBase64 || '');
    if (encoded.length > (MAX_UPLOAD / 3 + 1) * 4 + 4)
      return sendError(res, 413, 'File is too large. Max 5 MB.');
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded) || encoded.length % 4 !== 0)
      return sendError(res, 400, 'File data is not valid or the file is too large.');
    const data = Buffer.from(encoded, 'base64');
    if (!data.length) return sendError(res, 400, 'File data is not valid.');
    if (data.length > MAX_UPLOAD)
      return sendError(res, 413, 'File is too large. Max 5 MB.');
    if (!magicOk(named.ext, data))
      return sendError(res, 400, 'File contents do not match the file type.');
    const used = db.files.filter(f => f.uploaderId === user.id)
      .reduce((sum, f) => sum + f.size, 0);
    if (used + data.length > STORAGE_QUOTA)
      return sendError(res, 413, 'Storage is full.');
    fs.mkdirSync(UPLOAD_DIR, { recursive: true, mode: 0o700 });
    const file = {
      id: makeId('f'), name: named.clean, size: data.length,
      type: MIME[named.ext],
      storedName: crypto.randomBytes(16).toString('hex') + '.' + named.ext,
      uploaderId: user.id, created: Date.now()
    };
    fs.writeFileSync(path.join(UPLOAD_DIR, file.storedName), data,
      { mode: 0o600, flag: 'wx' });
    db.files.push(file);
    saveDb();
    audit('upload', 'user=' + user.username + ' file=' + file.id +
      ' size=' + file.size);
    return sendJson(res, 201, { file: fileJson(file) });
  }
  if ((route === '/api/files' || route === '/api/files/gallery') &&
      method === 'GET') {
    const gallery = route.endsWith('/gallery');
    const files = db.files.filter(f => fileAccess(user, f))
      .filter(f => !gallery ||
        isImageExt(f.name.split('.').pop().toLowerCase()))
      .sort((a, b) => b.created - a.created)
      .map(f => Object.assign(fileJson(f),
        { uploaderId: f.uploaderId, created: f.created }));
    const usedBytes = db.files.filter(f => f.uploaderId === user.id)
      .reduce((sum, f) => sum + f.size, 0);
    return sendJson(res, 200, {
      files,
      storage: {
        usedBytes, quotaBytes: STORAGE_QUOTA,
        remainingBytes: Math.max(0, STORAGE_QUOTA - usedBytes)
      }
    });
  }
  if (parts.length === 3 && parts[1] === 'files' &&
      (method === 'GET' || method === 'HEAD')) {
    const file = db.files.find(f => f.id === parts[2]);
    if (!file || !fileAccess(user, file))
      return sendError(res, 404, 'File not found.');
    if (/[/\\]/.test(file.storedName) || file.storedName.includes('..'))
      return sendError(res, 404, 'File not found.');
    let data;
    try {
      data = fs.readFileSync(path.join(UPLOAD_DIR, file.storedName));
    } catch (e) {
      return sendError(res, 404, 'File not found.');
    }
    const ext = file.name.split('.').pop().toLowerCase();
    res.writeHead(200, {
      'Content-Type': file.type,
      'Content-Length': data.length,
      'Content-Security-Policy': "sandbox; default-src 'none'",
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'Content-Disposition': (isImageExt(ext) ? 'inline' : 'attachment') +
        '; filename="' + file.name + '"'
    });
    return res.end(method === 'HEAD' ? undefined : data);
  }
  if (route === '/api/messages/around' && method === 'GET') {
    const target = db.messages.find(
      m => m.id === url.searchParams.get('messageId'));
    if (!target || !canAccessRoom(user, target.room))
      return sendError(res, 404, 'Message not found.');
    const limit = Math.max(1, Math.min(100,
      Number(url.searchParams.get('limit') || 25)));
    const roomMsgs = db.messages
      .filter(m => m.room === target.room && !m.parentId)
      .sort((a, b) => a.ts - b.ts);
    const at = roomMsgs.findIndex(m => m.id === target.id);
    const start = Math.max(0, (at < 0 ? roomMsgs.length : at) - limit);
    return sendJson(res, 200, {
      messages: roomMsgs.slice(start, start + limit * 2 + 1)
        .map(m => decorateMessage(m, user))
    });
  }
  if (route === '/api/messages' && method === 'GET') {
    const room = url.searchParams.get('room') || '';
    if (!canAccessRoom(user, room))
      return sendError(res, 403, 'No access to that room.');
    const parentId = url.searchParams.get('parentId');
    let msgs;
    if (parentId) {
      msgs = db.messages.filter(m =>
        m.room === room && (m.id === parentId || m.parentId === parentId));
    } else {
      msgs = db.messages.filter(m => m.room === room && !m.parentId);
    }
    msgs.sort((a, b) => a.ts - b.ts);
    return sendJson(res, 200, {
      messages: msgs.slice(-300).map(m => decorateMessage(m, user))
    });
  }
  if (route === '/api/messages' && method === 'POST') {
    if (!rateAllow('msg:' + user.id, 120, 60, req))
      return sendError(res, 429, 'Slow down a bit.');
    const body = await readBody(req);
    const room = String(body.room || '');
    let text = String(body.text || '').trim();
    const sendAt = Number(body.sendAt || 0);
    const hasAttachments = Array.isArray(body.attachments) &&
      body.attachments.length > 0;
    if (!canAccessRoom(user, room))
      return sendError(res, 403, 'No access to that room.');
    if (!canPost(user, room)) {
      const channel = findChannel(room);
      if (channel && channel.archived)
        return sendError(res, 403, 'Channel is archived.');
      return sendError(res, 403, 'Join the channel to post.');
    }
    const block = postBlock(user, room, text);
    if (block) return sendError(res, block[0], block[1]);
    if (!text && !hasAttachments)
      return sendError(res, 400, 'Message is empty.');
    if (!validText(text, 4000))
      return sendError(res, 400, text.length > 4000
        ? 'Message is too long.' : 'Message contains invalid characters.');
    if (sendAt > 0 && sendAt <= Date.now())
      return sendError(res, 400, 'Send time is in the past.');
    if (sendAt > Date.now() + 30 * 24 * 3600 * 1000)
      return sendError(res, 400, 'Send time is too far ahead.');
    const attachments = resolveAttachments(user, body);
    if (!attachments) return sendError(res, 400, 'Attachment not found.');
    let parentId = body.parentId || null;
    if (parentId) {
      const parent = db.messages.find(m => m.id === parentId);
      if (!parent || parent.room !== room)
        return sendError(res, 400, 'Thread not found.');
      parentId = parent.parentId || parent.id;
    }
    let quoteId = body.quoteId || null;
    if (quoteId) {
      const quoted = db.messages.find(m => m.id === quoteId);
      if (!quoted || quoted.deleted || !canAccessRoom(user, quoted.room))
        return sendError(res, 400, 'Quoted message not found.');
    }
    if (sendAt > 0) {
      const scheduled = {
        id: makeId('s'), userId: user.id, room, text, parentId,
        sendAt, attachments, repeatSec: repeatSeconds(body)
      };
      db.scheduled.push(scheduled);
      saveDb();
      return sendJson(res, 201, { scheduled: scheduledJson(scheduled) });
    }
    text = moderationRedact(room, text);
    const msg = newMessage({
      room, authorId: user.id, text, parentId, attachments, quoteId
    });
    db.messages.push(msg);
    markSlow(user, room);
    if (!db.reads[user.id]) db.reads[user.id] = {};
    db.reads[user.id][room] = msg.ts;
    const botMsg = botOnMessage(msg);
    // Synchronous write before the response and before
    // broadcasting, so a sent message is in SQL. SQLite takes
    // the incremental path, everything else a full save.
    if (!saveMessagesFast([msg, botMsg], user.id, room, msg.ts) &&
        !saveDb())
      return sendError(res, 500, 'Message could not be saved.');
    const decorated = decorateMessage(msg, user);
    broadcastToRoom('message', { message: decorated }, room);
    if (botMsg) {
      broadcastToRoom('message',
        { message: decorateMessage(botMsg) }, room);
    }
    if (parentId) {
      const parent = db.messages.find(m => m.id === parentId);
      if (parent) {
        broadcastToRoom('message_update',
          { message: decorateMessage(parent) }, room);
      }
    }
    groupMentionEvents(user, room, text, msg);
    moderationFlag(user, room, msg);
    workflowKeywordTrigger(msg);
    return sendJson(res, 201, { message: decorated });
  }
  if (route === '/api/polls' && method === 'POST') {
    const body = await readBody(req);
    const room = String(body.room || '');
    const question = String(body.question || '').trim();
    if (!canAccessRoom(user, room))
      return sendError(res, 403, 'No access to that room.');
    if (!canPost(user, room))
      return sendError(res, 403, 'Join the channel to post.');
    const pollBlock = postBlock(user, room, question);
    if (pollBlock) return sendError(res, pollBlock[0], pollBlock[1]);
    if (!question || !validText(question, 300))
      return sendError(res, 400, 'Question is not valid.');
    if (!Array.isArray(body.options) || body.options.length < 2 ||
        body.options.length > 10)
      return sendError(res, 400, 'A poll needs 2 to 10 options.');
    const options = [];
    for (const item of body.options) {
      const text = String(item || '').trim();
      if (!text || text.length > 120)
        return sendError(res, 400, 'Options are not valid.');
      options.push({ text, votes: [] });
    }
    const msg = newMessage({
      room, authorId: user.id, text: question, type: 'poll',
      poll: {
        question, options, anonymous: !!body.anonymous,
        multiple: !!body.multiple, closed: false
      }
    });
    db.messages.push(msg);
    saveDb();
    const decorated = decorateMessage(msg, user);
    broadcastToRoom('message', { message: decorated }, room);
    return sendJson(res, 201, { message: decorated });
  }
  if (parts.length === 4 && parts[1] === 'polls' && parts[3] === 'vote' &&
      method === 'POST') {
    const body = await readBody(req);
    const msg = db.messages.find(m => m.id === parts[2]);
    if (!msg || msg.deleted || msg.type !== 'poll' || !msg.poll ||
        !canAccessRoom(user, msg.room))
      return sendError(res, 404, 'Poll not found.');
    if (!canPost(user, msg.room))
      return sendError(res, 403, 'Join the channel to vote.');
    if (msg.poll.closed) return sendError(res, 403, 'That poll is closed.');
    if (user.banned || (user.timeoutUntil && user.timeoutUntil > Date.now()))
      return sendError(res, 403, 'You cannot vote right now.');
    const wanted = Array.isArray(body.options) ? body.options
      : [body.option];
    const picks = [...new Set(wanted.map(Number))];
    if (!picks.length || picks.some(option =>
        !Number.isInteger(option) || option < 0 ||
        option >= msg.poll.options.length))
      return sendError(res, 400, 'Option is not valid.');
    if (!msg.poll.multiple && picks.length > 1)
      return sendError(res, 400, 'Pick one option.');
    for (const o of msg.poll.options)
      o.votes = o.votes.filter(id => id !== user.id);
    for (const option of picks) msg.poll.options[option].votes.push(user.id);
    saveDb();
    const decorated = decorateMessage(msg, user);
    broadcastToRoom('message_update', { message: decorated }, msg.room);
    return sendJson(res, 200, { message: decorated });
  }
  if (parts.length >= 3 && parts[1] === 'messages') {
    const msg = db.messages.find(m => m.id === parts[2]);
    const sub = parts[3] || '';
    if (!msg || parts.length > 5 || !canAccessRoom(user, msg.room))
      return sendError(res, 404, 'Message not found.');
    if (sub === 'around' && method === 'GET') {
      const limit = Math.max(1, Math.min(100,
        Number(url.searchParams.get('limit') || 25)));
      const roomMsgs = db.messages
        .filter(m => m.room === msg.room && !m.parentId)
        .sort((a, b) => a.ts - b.ts);
      const at = roomMsgs.findIndex(m => m.id === msg.id);
      const start = Math.max(0, (at < 0 ? roomMsgs.length : at) - limit);
      return sendJson(res, 200, {
        messages: roomMsgs.slice(start, start + limit * 2 + 1)
          .map(m => decorateMessage(m, user))
      });
    }
    if (sub === 'history' && method === 'GET') {
      if (msg.deleted)
        return sendError(res, 404, 'Message not found.');
      if (msg.authorId !== user.id && !isMod(user))
        return sendError(res, 403,
          'Only the author or a mod can see edit history.');
      return sendJson(res, 200, {
        history: (msg.history || []).map(h => ({
          text: h.text, ts: h.ts
        }))
      });
    }
    if (sub === 'mark-unread' && method === 'POST') {
      if (!db.reads[user.id]) db.reads[user.id] = {};
      db.reads[user.id][msg.room] = Math.max(0, msg.ts - 1);
      saveDb();
      return sendJson(res, 200, {
        ok: true, room: msg.room, unread: unreadCount(user, msg.room)
      });
    }
    if (sub === 'poll' && parts[4] === 'close' && method === 'POST') {
      if (msg.deleted || msg.type !== 'poll' || !msg.poll)
        return sendError(res, 404, 'Poll not found.');
      if (msg.authorId !== user.id && !isMod(user))
        return sendError(res, 403,
          'Only the poll creator or a mod can close it.');
      msg.poll.closed = true;
      saveDb();
      const decorated = decorateMessage(msg, user);
      broadcastToRoom('message_update', { message: decorated }, msg.room);
      return sendJson(res, 200, { message: decorated });
    }
    if ((sub === 'checklist' || sub === 'collapsed') &&
        parts.length === 4 &&
        ['GET', 'POST', 'PUT', 'PATCH'].includes(method)) {
      if (msg.deleted) return sendError(res, 404, 'Message not found.');
      const stateOut = () => {
        if (sub === 'collapsed') {
          const collapsed = collapsedFor(user.id);
          return {
            ok: true, messageId: msg.id, room: msg.room,
            collapsed: !!collapsed[msg.id]
          };
        }
        const state = checklistStateFor(user.id, msg.id);
        const items = state.items || {};
        const checkedIndexes = Object.keys(items)
          .filter(k => items[k]).map(Number).sort((a, b) => a - b);
        const decorated = decorateMessage(msg, user);
        return {
          ok: true, messageId: msg.id, room: msg.room,
          items, checkedIndexes, checked: checkedIndexes,
          checklist: decorated.checklist || [],
          message: decorated, updated: state.updated || 0
        };
      };
      if (method === 'GET') return sendJson(res, 200, stateOut());
      const body = await readBody(req);
      if (sub === 'collapsed') {
        if (typeof body.collapsed !== 'boolean')
          return sendError(res, 400, 'collapsed is required.');
        const collapsed = collapsedFor(user.id);
        collapsed[msg.id] = body.collapsed;
        setExtra('collapsed:' + user.id, collapsed);
        saveDb();
        return sendJson(res, 200, stateOut());
      }
      const state = checklistStateFor(user.id, msg.id);
      const items = Object.assign({}, state.items || {});
      const validIndex = (index) =>
        Number.isInteger(index) && index >= 0 && index <= 500;
      if (body.items && typeof body.items === 'object' &&
          !Array.isArray(body.items)) {
        for (const [key, value] of Object.entries(body.items)) {
          const index = Number(key);
          if (!validIndex(index) || String(index) !== key ||
              typeof value !== 'boolean')
            return sendError(res, 400, 'Checklist items are not valid.');
          items[key] = value;
        }
      } else if (Array.isArray(body.checked) ||
          Array.isArray(body.checkedIndexes)) {
        const list = Array.isArray(body.checked)
          ? body.checked : body.checkedIndexes;
        for (const key of Object.keys(items)) items[key] = false;
        for (const entry of list) {
          const index = Number(entry);
          if (!validIndex(index))
            return sendError(res, 400, 'Checklist items are not valid.');
          items[String(index)] = true;
        }
      } else if (body.index !== undefined ||
          body.itemIndex !== undefined) {
        const index = Number(body.index !== undefined
          ? body.index : body.itemIndex);
        const checked = body.checked !== undefined ? body.checked
          : body.done;
        if (!validIndex(index) || typeof checked !== 'boolean')
          return sendError(res, 400, 'Checklist item is not valid.');
        items[String(index)] = checked;
      } else {
        return sendError(res, 400, 'Checklist item is not valid.');
      }
      setExtra('checkliststate:' + user.id + ':' + msg.id,
        { items, room: msg.room, updated: Date.now() });
      saveDb();
      return sendJson(res, 200, stateOut());
    }
    if (sub === 'forward' && method === 'POST') {
      const body = await readBody(req);
      const destRoom = String(body.room || '');
      if (msg.deleted) return sendError(res, 404, 'Message not found.');
      if (!canAccessRoom(user, destRoom))
        return sendError(res, 403, 'No access to that room.');
      if (!canPost(user, destRoom))
        return sendError(res, 403, 'Join the channel to post.');
      const fwdBlock = postBlock(user, destRoom, msg.text);
      if (fwdBlock) return sendError(res, fwdBlock[0], fwdBlock[1]);
      const author = findUser(msg.authorId);
      const forwarded = newMessage({
        room: destRoom, authorId: user.id, text: msg.text,
        attachments: (msg.attachments || []).slice(),
        forwardedFrom: {
          room: msg.room,
          authorName: msg.webhookName ||
            (author ? (author.displayName || author.username) : 'unknown')
        }
      });
      db.messages.push(forwarded);
      saveDb();
      const decorated = decorateMessage(forwarded, user);
      broadcastToRoom('message', { message: decorated }, destRoom);
      return sendJson(res, 201, { message: decorated });
    }
    if (sub === 'pin' && method === 'POST') {
      const body = await readBody(req);
      if (msg.deleted) return sendError(res, 404, 'Message not found.');
      if (user.banned ||
          (user.timeoutUntil && user.timeoutUntil > Date.now()))
        return sendError(res, 403, 'You cannot pin right now.');
      if (!isJoined(user, msg.room))
        return sendError(res, 403, 'Join the channel to pin messages.');
      msg.pinned = 'pinned' in body ? !!body.pinned : !msg.pinned;
      saveDb();
      const decorated = decorateMessage(msg, user);
      broadcastToRoom('message_update', { message: decorated }, msg.room);
      return sendJson(res, 200, { message: decorated });
    }
    if (sub === 'save' && method === 'POST') {
      const body = await readBody(req);
      if (msg.deleted) return sendError(res, 404, 'Message not found.');
      const want = 'saved' in body ? !!body.saved
        : !user.savedMessageIds.includes(msg.id);
      user.savedMessageIds = user.savedMessageIds.filter(id => id !== msg.id);
      if (want) user.savedMessageIds.push(msg.id);
      saveDb();
      return sendJson(res, 200, {
        message: decorateMessage(msg, user),
        saved: user.savedMessageIds.slice(), ok: true
      });
    }
    if (sub === 'react' && method === 'POST') {
      const body = await readBody(req);
      if (msg.deleted) return sendError(res, 400, 'Message is deleted.');
      if (!canPost(user, msg.room))
        return sendError(res, 403, 'Join the channel to react.');
      if (user.banned ||
          (user.timeoutUntil && user.timeoutUntil > Date.now()))
        return sendError(res, 403, 'You cannot react right now.');
      const emoji = String(body.emoji || '').slice(0, 8);
      if (!emoji) return sendError(res, 400, 'No emoji given.');
      if (!msg.reactions) msg.reactions = {};
      const list = msg.reactions[emoji] || [];
      const idx = list.indexOf(user.id);
      const addedReaction = idx < 0;
      if (idx >= 0) list.splice(idx, 1); else list.push(user.id);
      if (list.length) msg.reactions[emoji] = list;
      else delete msg.reactions[emoji];
      saveDb();
      const decorated = decorateMessage(msg, user);
      broadcastToRoom('message_update', { message: decorated }, msg.room);
      if (addedReaction) {
        try { workflowReactionTrigger(user, msg, emoji); } catch (e) {}
      }
      return sendJson(res, 200, { message: decorated });
    }
    if (!sub && method === 'PATCH') {
      if (msg.deleted)
        return sendError(res, 400, 'That message was deleted.');
      if (msg.authorId !== user.id)
        return sendError(res, 403, 'You can only edit your own messages.');
      if (msg.type !== 'text')
        return sendError(res, 400, 'That message cannot be edited.');
      const body = await readBody(req);
      const text = String(body.text || '').trim();
      if (!text && !(msg.attachments || []).length)
        return sendError(res, 400, 'Message is empty.');
      if (!validText(text, 4000))
        return sendError(res, 400, 'Message is too long.');
      const editBlock = postBlock(user, msg.room, text);
      if (editBlock && editBlock[0] !== 429)
        return sendError(res, editBlock[0], editBlock[1]);
      if (msg.text !== text) {
        msg.history = msg.history || [];
        msg.history.push({ text: msg.text, ts: Date.now() });
      }
      msg.text = text;
      msg.edited = true;
      saveDb();
      const decorated = decorateMessage(msg, user);
      broadcastToRoom('message_update', { message: decorated }, msg.room);
      return sendJson(res, 200, { message: decorated });
    }
    if (!sub && method === 'DELETE') {
      if (msg.authorId !== user.id && !isAdmin(user))
        return sendError(res, 403, 'You can only delete your own messages.');
      const adminDelete = msg.authorId !== user.id;
      msg.deleted = true;
      msg.text = '';
      msg.history = [];
      msg.pinned = false;
      saveDb();
      if (adminDelete) {
        audit('admin_delete_message',
          'user=' + user.username + ' room=' + msg.room + ' message=' + msg.id);
      }
      const decorated = decorateMessage(msg, user);
      broadcastToRoom('message_update', { message: decorated }, msg.room);
      return sendJson(res, 200, { message: decorated });
    }
    return sendError(res, 404, 'Message not found.');
  }
  if (route === '/api/pins' && method === 'GET') {
    const room = url.searchParams.get('room') || '';
    if (!canAccessRoom(user, room))
      return sendError(res, 403, 'No access to that room.');
    const messages = db.messages
      .filter(m => m.room === room && m.pinned && !m.deleted)
      .sort((a, b) => a.ts - b.ts)
      .map(m => decorateMessage(m, user));
    return sendJson(res, 200, { messages });
  }
  if (route === '/api/saved' && method === 'GET') {
    const messages = [];
    for (const id of (user.savedMessageIds || []).slice().reverse()) {
      const msg = db.messages.find(m => m.id === id);
      if (msg && !msg.deleted && canAccessRoom(user, msg.room)) {
        const decorated = decorateMessage(msg, user);
        const channel = findChannel(msg.room);
        decorated.roomName = channel ? '#' + channel.name : 'Direct message';
        messages.push(decorated);
      }
    }
    return sendJson(res, 200, { messages });
  }
  if (route === '/api/reminders' && method === 'GET') {
    return sendJson(res, 200, {
      reminders: db.reminders.filter(r => r.userId === user.id && !r.done)
        .map(reminderJson)
    });
  }
  if (route === '/api/reminders' && method === 'POST') {
    const body = await readBody(req);
    const msg = body.messageId
      ? db.messages.find(m => m.id === body.messageId) : null;
    if (body.messageId &&
        (!msg || msg.deleted || !canAccessRoom(user, msg.room)))
      return sendError(res, 404, 'Message not found.');
    let seconds = Number(body.seconds || 0);
    if (!seconds && body.minutes) seconds = Number(body.minutes) * 60;
    if (!seconds && body.fireAt)
      seconds = (Number(body.fireAt) - Date.now()) / 1000;
    if (!seconds || seconds < 1 || seconds > 366 * 24 * 3600)
      return sendError(res, 400, 'Reminder time is not valid.');
    const text = String(body.text || (msg && msg.text) || '').slice(0, 200);
    if (!text) return sendError(res, 400, 'Reminder text is empty.');
    const reminder = {
      id: makeId('r'), userId: user.id,
      messageId: msg ? msg.id : null,
      room: msg ? msg.room : String(body.room || ''),
      text, fireAt: Date.now() + seconds * 1000,
      done: false, repeatSec: repeatSeconds(body)
    };
    db.reminders.push(reminder);
    saveDb();
    return sendJson(res, 201, { reminder: reminderJson(reminder) });
  }
  if (route === '/api/scheduled' && method === 'GET') {
    return sendJson(res, 200, {
      scheduled: db.scheduled.filter(s => s.userId === user.id)
        .map(scheduledJson)
    });
  }
  if (parts.length === 3 && parts[1] === 'scheduled' && method === 'DELETE') {
    const idx = db.scheduled.findIndex(
      s => s.id === parts[2] && s.userId === user.id);
    if (idx < 0) return sendError(res, 404, 'Scheduled message not found.');
    db.scheduled.splice(idx, 1);
    saveDb();
    return sendJson(res, 200, { ok: true });
  }
  if (route === '/api/admin/audit' && method === 'GET') {
    if (!isAdmin(user)) return sendError(res, 403, 'Admins only.');
    return sendJson(res, 200, { events: auditRing.slice() });
  }
  if (route === '/api/search' && method === 'GET') {
    let q = (url.searchParams.get('q') || '').trim();
    if (q.length > 200) return sendError(res, 400, 'Search is too long.');
    const filters = {
      from: url.searchParams.get('from') || '',
      in: url.searchParams.get('in') || '',
      before: url.searchParams.get('before') || '',
      after: url.searchParams.get('after') || '',
      has: url.searchParams.get('has') || ''
    };
    q = q.replace(/\b(from|in|before|after|has):(\S+)/gi,
      (match, key, value) => {
        filters[key.toLowerCase()] = value;
        return '';
      }).trim().toLowerCase();
    if (!q && !Object.values(filters).some(Boolean))
      return sendJson(res, 200, { results: [] });
    const parseWhen = (value) => {
      if (!value) return 0;
      const num = Number(value);
      if (Number.isFinite(num) && num > 0)
        return num < 100000000000 ? num * 1000 : num;
      const parsed = Date.parse(value);
      return Number.isFinite(parsed) ? parsed : 0;
    };
    const beforeTs = parseWhen(filters.before);
    const afterTs = parseWhen(filters.after);
    const fromUser = filters.from
      ? db.users.find(u => u.username ===
          filters.from.replace(/^@/, '').toLowerCase()) : null;
    const inChannel = filters.in
      ? db.channels.find(c => c.name ===
          filters.in.replace(/^#/, '').toLowerCase() ||
          c.id === filters.in) : null;
    const results = db.messages
      .filter(m => !m.deleted && canAccessRoom(user, m.room) &&
        (!q || m.text.toLowerCase().includes(q) ||
          (m.attachments || []).some(
            a => a.name.toLowerCase().includes(q))) &&
        (!filters.from || (fromUser && m.authorId === fromUser.id)) &&
        (!filters.in || (inChannel && m.room === inChannel.id) ||
          m.room === filters.in) &&
        (!beforeTs || m.ts < beforeTs) &&
        (!afterTs || m.ts > afterTs) &&
        (!filters.has ||
          (filters.has === 'link' && /https?:\/\//i.test(m.text)) ||
          (filters.has === 'image' && (m.attachments || [])
            .some(a => a.image)) ||
          (filters.has === 'file' && (m.attachments || []).length > 0) ||
          (filters.has === 'pin' && m.pinned)))
      .sort((a, b) => b.ts - a.ts)
      .slice(0, 50)
      .map(m => {
        const decorated = decorateMessage(m, user);
        const channel = findChannel(m.room);
        decorated.roomName = channel ? '#' + channel.name : 'Direct message';
        return decorated;
      });
    return sendJson(res, 200, { results });
  }
  // Newer API surface, kept in the extras store where a table of its own
  // would add nothing. Everything here persists in SQLite.
  const itemList = (prefix) => listExtras(prefix).map(e => e.value)
    .filter(v => v && typeof v === 'object');
  async function crud(name, prefix, ownOnly, build, listFilter, shape, opts) {
    const options = opts || {};
    const shaped = (item) => shape ? shape(item) : item;
    const isList = route === '/api/' + name;
    const isItem = parts.length === 3 && parts[1] === name;
    if (!isList && !isItem) return false;
    const visible = (item) => (!ownOnly || item.ownerId === user.id ||
      isAdmin(user)) && (!listFilter || listFilter(item));
    if (isList && method === 'GET') {
      const items = itemList(prefix).filter(visible)
        .sort((a, b) => (a.created || 0) - (b.created || 0)).map(shaped);
      sendJson(res, 200, { items, [name.replace(/-([a-z])/g,
        (m, c) => c.toUpperCase())]: items });
      return true;
    }
    if (options.modOnlyWrite && method !== 'GET' && !isMod(user)) {
      sendError(res, 403, 'Mods and admins only.'); return true;
    }
    if (isList && method === 'DELETE') {
      // The panels delete from the list route with an id, or with the
      // fields they rendered (keyword, q, name and response).
      const body = await readBody(req);
      const fields = Object.entries(body || {})
        .filter(([k, v]) => k !== 'id' &&
          ['string', 'number', 'boolean'].includes(typeof v));
      const item = itemList(prefix).filter(visible).find(candidate =>
        (body.id && candidate.id === body.id) ||
        (!body.id && fields.length &&
         fields.every(([k, v]) => String(candidate[k]) === String(v))));
      if (!item) { sendError(res, 404, 'Not found.'); return true; }
      if (item.ownerId !== user.id && item.assigneeId !== user.id &&
          !isAdmin(user)) {
        sendError(res, 403, 'Only the owner or an admin can do that.');
        return true;
      }
      setExtra(prefix + item.id, null);
      saveDb();
      sendJson(res, 200, { ok: true });
      return true;
    }
    if (isList && method === 'POST') {
      const body = await readBody(req);
      if (options.writeGuard) {
        const guardError = options.writeGuard(body, null);
        if (guardError) { sendError(res, 403, guardError); return true; }
      }
      let fields;
      try { fields = build(body, null); }
      catch (e) { sendError(res, e.status || 400, e.message); return true; }
      const item = Object.assign({ id: makeId('x'), ownerId: user.id,
        created: Date.now(), updated: Date.now() }, fields);
      setExtra(prefix + item.id, item);
      saveDb();
      sendJson(res, 201, { item: shaped(item) });
      return true;
    }
    if (isItem) {
      const item = getExtra(prefix + parts[2], null);
      if (!item || !visible(item)) {
        sendError(res, 404, 'Not found.'); return true;
      }
      if (method === 'GET') {
        sendJson(res, 200, { item: shaped(item) }); return true;
      }
      if (item.ownerId !== user.id && item.assigneeId !== user.id &&
          !isAdmin(user) && !(options.modOnlyWrite && isMod(user))) {
        sendError(res, 403, 'Only the owner or an admin can do that.');
        return true;
      }
      if (method === 'DELETE') {
        setExtra(prefix + parts[2], null);
        saveDb();
        sendJson(res, 200, { ok: true });
        return true;
      }
      if (method === 'PATCH' || method === 'PUT') {
        const body = await readBody(req);
        if (options.writeGuard) {
          const guardError = options.writeGuard(body, item);
          if (guardError) { sendError(res, 403, guardError); return true; }
        }
        let fields;
        try { fields = build(body, item); }
        catch (e) { sendError(res, e.status || 400, e.message); return true; }
        Object.assign(item, fields, { updated: Date.now() });
        setExtra(prefix + item.id, item);
        saveDb();
        sendJson(res, 200, { item: shaped(item) });
        return true;
      }
    }
    return false;
  }
  const needText = (value, max, label) => {
    const text = String(value || '').trim();
    if (!text || text.length > max || !validText(text, max)) {
      const err = new Error(label + ' is not valid.');
      err.status = 400;
      throw err;
    }
    return text;
  };

  if (route === '/api/metrics' && method === 'GET') {
    if (!isAdmin(user)) return sendError(res, 403, 'Admins only.');
    return sendJson(res, 200, {
      users: db.users.filter(u => !u.bot).length,
      channels: db.channels.length,
      messages: db.messages.filter(m => !m.deleted).length,
      files: db.files.length,
      storageBytes: db.files.reduce((sum, f) => sum + f.size, 0),
      sessions: Object.keys(db.sessions).length,
      online: sseClients.size, requests: requestCount,
      uptimeSec: Math.floor((Date.now() - STARTED_AT) / 1000)
    });
  }
  if (route === '/api/password' && method === 'POST') {
    const body = await readBody(req);
    const current = String(body.currentPassword || body.current || '');
    const next = String(body.newPassword || body.nextPassword ||
      (current ? body.password || '' : ''));
    const attempt = Buffer.from(hashPassword(current, user.salt), 'hex');
    const expected = Buffer.from(user.passHash, 'hex');
    if (attempt.length !== expected.length ||
        !crypto.timingSafeEqual(attempt, expected))
      return sendError(res, 401, 'Current password is wrong.');
    if (next.length < 8)
      return sendError(res, 400, 'Password must be at least 8 characters.');
    user.salt = crypto.randomBytes(16).toString('hex');
    user.passHash = hashPassword(next, user.salt);
    setPasswordChanged(user);
    const mine = sha256Hex(parseCookies(req).hacko_session || '');
    revokeUserCredentials(user.id, { keepSessionHash: mine });
    saveDb();
    audit('password_changed', 'user=' + user.username);
    return sendJson(res, 200, { ok: true });
  }
  if (route === '/api/account/delete' && method === 'POST') {
    const body = await readBody(req);
    const attempt = Buffer.from(
      hashPassword(String(body.password || ''), user.salt), 'hex');
    const expected = Buffer.from(user.passHash, 'hex');
    if (attempt.length !== expected.length ||
        !crypto.timingSafeEqual(attempt, expected))
      return sendError(res, 401, 'Password is wrong.');
    for (const m of db.messages) {
      if (m.authorId === user.id) {
        m.deleted = true; m.text = ''; m.history = []; m.pinned = false;
      }
      for (const emoji of Object.keys(m.reactions || {})) {
        m.reactions[emoji] = m.reactions[emoji].filter(id => id !== user.id);
        if (!m.reactions[emoji].length) delete m.reactions[emoji];
      }
    }
    for (const c of db.channels)
      c.members = (c.members || []).filter(id => id !== user.id);
    db.reminders = db.reminders.filter(r => r.userId !== user.id);
    db.scheduled = db.scheduled.filter(s => s.userId !== user.id);
    for (const hash of Object.keys(db.sessions)) {
      if (db.sessions[hash].userId === user.id) delete db.sessions[hash];
    }
    for (const key of Object.keys(db.extras || {})) {
      if (key.includes(':' + user.id) || key.endsWith(':' + user.id))
        delete db.extras[key];
    }
    delete db.reads[user.id];
    db.users = db.users.filter(u => u.id !== user.id);
    saveDb();
    audit('account_deleted', 'user=' + user.username);
    return sendJson(res, 200, { ok: true }, {
      'Set-Cookie': [
        'hacko_session=; HttpOnly; Path=/; Max-Age=0',
        'hacko_csrf=; Path=/; Max-Age=0'
      ]
    });
  }
  if (route === '/api/export/me' && method === 'GET') {
    return sendJson(res, 200, {
      me: publicUser(user, user),
      messages: db.messages.filter(m => m.authorId === user.id && !m.deleted)
        .map(m => decorateMessage(m, user)),
      saved: (user.savedMessageIds || []).slice(),
      reminders: db.reminders.filter(r => r.userId === user.id)
        .map(reminderJson),
      scheduled: db.scheduled.filter(s => s.userId === user.id)
        .map(scheduledJson),
      drafts: itemList('draft:').filter(d => d.ownerId === user.id),
      blocks: blockedIds(user.id),
      mutedUsers: mutedUserIds(user.id),
      loginHistory: getExtra('loginhist:' + user.id, [])
    });
  }
  if (route === '/api/sessions' && method === 'GET') {
    const mine = sha256Hex(parseCookies(req).hacko_session || '');
    const sessions = Object.entries(db.sessions)
      .filter(([, s]) => s.userId === user.id)
      .map(([hash, s]) => {
        const meta = sessionMetaMap()[hash] || {};
        return {
          id: hash, created: s.created, expires: s.expires, ip: s.ip,
          userAgent: s.userAgent, current: hash === mine,
          remember: !!(s.remember || meta.remember),
          trustedDevice: !!(s.trustedDevice || meta.trustedDevice),
          deviceId: s.deviceId || meta.deviceId || '',
          deviceName: s.deviceName || meta.deviceName || ''
        };
      });
    return sendJson(res, 200, { sessions });
  }
  if (route === '/api/sessions/revoke' && method === 'POST') {
    const body = await readBody(req);
    const id = String(body.id || body.sessionId || '');
    const session = db.sessions[id];
    if (!session || session.userId !== user.id)
      return sendError(res, 404, 'Session not found.');
    delete db.sessions[id];
    saveDb();
    return sendJson(res, 200, { ok: true });
  }
  if (route === '/api/sessions/revoke-others' && method === 'POST') {
    const mine = sha256Hex(parseCookies(req).hacko_session || '');
    for (const hash of Object.keys(db.sessions)) {
      if (db.sessions[hash].userId === user.id && hash !== mine)
        delete db.sessions[hash];
    }
    saveDb();
    return sendJson(res, 200, { ok: true });
  }
  if (route === '/api/login-history' && method === 'GET') {
    return sendJson(res, 200,
      { history: getExtra('loginhist:' + user.id, []) });
  }
  if ((route === '/api/totp/setup' || route === '/api/auth/totp/setup') &&
      method === 'POST') {
    if (!rateAllow('totp-setup:' + user.id, 10, 600))
      return sendError(res, 429, 'Slow down a bit.');
    const body = await readBody(req).catch(() => ({}));
    if (!passwordOk(user, body.currentPassword || body.password))
      return sendError(res, 401, 'Enter your current password.');
    if (user.totpEnabled &&
        !verifyTotp(user,
          body.currentTotp || body.totp || body.code))
      return sendJson(res, 401, {
        error: 'Enter your current authenticator code.',
        totpRequired: true
      });
    // Old secret stays live until the new one is verified.
    const secret = base32Encode(crypto.randomBytes(20));
    setExtra('totppending:' + user.id, secret);
    saveDb();
    const otpauth = 'otpauth://totp/Hacko:' +
      encodeURIComponent(user.username) +
      '?secret=' + secret + '&issuer=Hacko';
    // Both keys: the UI reads otpauth, older callers read otpauthUrl.
    return sendJson(res, 200, { secret, otpauth, otpauthUrl: otpauth });
  }
  if ((route === '/api/totp/verify' || route === '/api/auth/totp/verify') &&
      method === 'POST') {
    if (!rateAllow('totp-verify:' + user.id, 10, 600, clientIp(req)))
      return sendError(res, 429, 'Slow down a bit.');
    const body = await readBody(req);
    const secret = getExtra('totppending:' + user.id, '');
    if (!secret || !verifyTotp(user, body.code || body.totp,
        { secret, record: false }))
      return sendError(res, 400, 'That code is not right.');
    user.totpSecret = secret;
    user.totpEnabled = true;
    setExtra('totppending:' + user.id, null);
    setExtra('totpstate:' + user.id, null);
    saveDb();
    return sendJson(res, 200, { ok: true, totpEnabled: true });
  }
  if ((route === '/api/totp/disable' || route === '/api/auth/totp/disable') &&
      method === 'POST') {
    if (!rateAllow('totp-disable:' + user.id, 10, 600))
      return sendError(res, 429, 'Slow down a bit.');
    const body = await readBody(req);
    // Already signed in, so the code that just logged this session in
    // may be reused here: verify it without recording the counter.
    // Login still records and rejects replays, and a wrong code here
    // still counts toward the lockout.
    const byCode = user.totpEnabled &&
      verifyTotp(user, body.code || body.totp, { record: false });
    const attempt = Buffer.from(
      hashPassword(String(body.password || ''), user.salt), 'hex');
    const expected = Buffer.from(user.passHash, 'hex');
    const byPassword = !!body.password &&
      attempt.length === expected.length &&
      crypto.timingSafeEqual(attempt, expected);
    if (!byCode && !byPassword)
      return sendError(res, 401, 'Enter a valid code or your password.');
    user.totpEnabled = false;
    user.totpSecret = '';
    setExtra('totpstate:' + user.id, null);
    saveDb();
    return sendJson(res, 200, { ok: true, totpEnabled: false });
  }
  if (route === '/api/presence' && method === 'POST') {
    const body = await readBody(req);
    const presence = String(body.presence || body.status || '');
    if (!['online', 'away', 'busy', 'offline'].includes(presence))
      return sendError(res, 400, 'Presence is not valid.');
    user.presence = presence;
    user.lastSeen = Date.now();
    saveDb();
    broadcast('user_updated', { user: publicUser(user) });
    return sendJson(res, 200, { me: publicUser(user, user) });
  }
  const targetUser = (body) => findUser(body.userId) ||
    db.users.find(u => u.username ===
      String(body.username || '').trim().toLowerCase() && !u.bot);
  if (route === '/api/block' && method === 'POST') {
    const body = await readBody(req);
    const target = targetUser(body);
    if (!target || target.bot || target.id === user.id)
      return sendError(res, 400, 'User not found.');
    let list = blockedIds(user.id).filter(id => id !== target.id);
    const want = 'blocked' in body ? !!body.blocked
      : !blockedIds(user.id).includes(target.id);
    if (want) list.push(target.id);
    setExtra('blocks:' + user.id, list);
    saveDb();
    return sendJson(res, 200, { ok: true, blocked: want, blocks: list });
  }
  if (route === '/api/blocks' && method === 'GET') {
    const blocks = blockedIds(user.id);
    return sendJson(res, 200, {
      blocks,
      users: blocks.map(id => findUser(id)).filter(Boolean).map(u => publicUser(u))
    });
  }
  if (route === '/api/mute-user' && method === 'POST') {
    const body = await readBody(req);
    const target = targetUser(body);
    if (!target || target.bot || target.id === user.id)
      return sendError(res, 400, 'User not found.');
    let list = mutedUserIds(user.id).filter(id => id !== target.id);
    const want = 'muted' in body ? !!body.muted
      : !mutedUserIds(user.id).includes(target.id);
    if (want) list.push(target.id);
    setExtra('mutedusers:' + user.id, list);
    saveDb();
    return sendJson(res, 200, { ok: true, muted: want, mutedUsers: list });
  }
  if (route === '/api/muted-users' && method === 'GET') {
    return sendJson(res, 200, { mutedUsers: mutedUserIds(user.id) });
  }
  if (route === '/api/drafts' && method === 'GET') {
    return sendJson(res, 200, {
      drafts: itemList('draft:').filter(d => d.ownerId === user.id)
    });
  }
  if (route === '/api/drafts' && (method === 'POST' || method === 'PUT')) {
    const body = await readBody(req);
    const room = String(body.room || '');
    const text = String(body.text || '');
    if (!room || room.length > 80 || !validText(text, 4000))
      return sendError(res, 400, 'Draft is not valid.');
    let draft = itemList('draft:')
      .find(d => d.ownerId === user.id && d.room === room);
    if (!draft) {
      draft = { id: makeId('d'), ownerId: user.id, room,
        created: Date.now() };
    }
    draft.text = text;
    draft.updated = Date.now();
    setExtra('draft:' + draft.id, draft);
    saveDb();
    return sendJson(res, 200, { draft });
  }
  if (route === '/api/drafts' && method === 'DELETE') {
    const body = await readBody(req);
    const room = String(body.room || url.searchParams.get('room') || '');
    for (const draft of extraKvList('draft:')) {
      if (draft.ownerId === user.id && draft.room === room)
        setExtra('draft:' + draft.id, null);
    }
    saveDb();
    return sendJson(res, 200, { ok: true });
  }
  if (parts.length === 3 && parts[1] === 'drafts' &&
      (method === 'PATCH' || method === 'DELETE')) {
    const draft = getExtra('draft:' + parts[2], null);
    if (!draft || draft.ownerId !== user.id)
      return sendError(res, 404, 'Draft not found.');
    if (method === 'DELETE') {
      setExtra('draft:' + parts[2], null);
      saveDb();
      return sendJson(res, 200, { ok: true });
    }
    const body = await readBody(req);
    if ('text' in body) {
      if (!validText(String(body.text || ''), 4000))
        return sendError(res, 400, 'Draft is not valid.');
      draft.text = String(body.text || '');
    }
    draft.updated = Date.now();
    setExtra('draft:' + draft.id, draft);
    saveDb();
    return sendJson(res, 200, { draft });
  }
  if ((route === '/api/mark-unread' || route === '/api/read/unread') &&
      method === 'POST') {
    const body = await readBody(req);
    const msg = body.messageId
      ? db.messages.find(m => m.id === body.messageId) : null;
    const room = String(body.room || (msg && msg.room) || '');
    if (!canAccessRoom(user, room))
      return sendError(res, 403, 'No access to that room.');
    let ts = Number(body.ts || (msg && msg.ts) || 0);
    if (!ts) {
      const others = db.messages.filter(m => m.room === room &&
        !m.parentId && !m.deleted && m.authorId !== user.id);
      ts = others.length ? Math.max(...others.map(m => m.ts)) : Date.now();
    }
    if (!db.reads[user.id]) db.reads[user.id] = {};
    db.reads[user.id][room] = Math.max(0, ts - 1);
    saveDb();
    return sendJson(res, 200,
      { ok: true, room, unread: unreadCount(user, room) });
  }
  if (route === '/api/rooms/mute' && method === 'POST') {
    const body = await readBody(req);
    const room = String(body.room || '');
    if (!canAccessRoom(user, room))
      return sendError(res, 403, 'No access to that room.');
    const pref = channelPref(user.id, room);
    if ('muted' in body) pref.muted = !!body.muted;
    if ('starred' in body) pref.starred = !!body.starred;
    if ('notifyLevel' in body) {
      if (!['all', 'mentions', 'none'].includes(body.notifyLevel))
        return sendError(res, 400, 'Notify level is not valid.');
      pref.notifyLevel = body.notifyLevel;
    }
    setExtra('roompref:' + user.id + ':' + room, pref);
    saveDb();
    return sendJson(res, 200, { ok: true, room, pref });
  }
  if (route === '/api/threads' && method === 'GET') {
    const followed = getExtra('threadfollow:' + user.id, []);
    const onlyFollowed = url.searchParams.get('followed') === '1';
    const threads = db.messages
      .filter(m => !m.parentId && !m.deleted && canAccessRoom(user, m.room))
      .map(m => {
        const replies = db.messages
          .filter(r => r.parentId === m.id && !r.deleted);
        return { parent: m, replies };
      })
      .filter(t => t.replies.length > 0 &&
        (!onlyFollowed || followed.includes(t.parent.id)))
      .sort((a, b) => Math.max(...b.replies.map(r => r.ts)) -
        Math.max(...a.replies.map(r => r.ts)))
      .slice(0, 100)
      .map(t => ({
        message: decorateMessage(t.parent, user),
        room: t.parent.room, replyCount: t.replies.length,
        lastReplyAt: Math.max(...t.replies.map(r => r.ts)),
        followed: followed.includes(t.parent.id)
      }));
    return sendJson(res, 200, { threads });
  }
  if (parts.length === 4 && parts[1] === 'threads' && parts[3] === 'follow' &&
      method === 'POST') {
    const body = await readBody(req);
    const msg = db.messages.find(m => m.id === parts[2]);
    if (!msg || !canAccessRoom(user, msg.room))
      return sendError(res, 404, 'Thread not found.');
    const rootId = msg.parentId || msg.id;
    let list = getExtra('threadfollow:' + user.id, [])
      .filter(id => id !== rootId);
    const want = 'followed' in body ? !!body.followed
      : !getExtra('threadfollow:' + user.id, []).includes(rootId);
    if (want) list.push(rootId);
    setExtra('threadfollow:' + user.id, list);
    saveDb();
    return sendJson(res, 200, { ok: true, followed: want });
  }
  if (parts.length === 4 && parts[1] === 'polls' && parts[3] === 'close' &&
      method === 'POST') {
    const msg = db.messages.find(m => m.id === parts[2]);
    if (!msg || msg.type !== 'poll' || !msg.poll ||
        !canAccessRoom(user, msg.room))
      return sendError(res, 404, 'Poll not found.');
    if (msg.authorId !== user.id && !isMod(user))
      return sendError(res, 403, 'Only the poll creator or a mod can do that.');
    msg.poll.closed = true;
    saveDb();
    const decorated = decorateMessage(msg, user);
    broadcastToRoom('message_update', { message: decorated }, msg.room);
    return sendJson(res, 200, { message: decorated });
  }
  if (parts.length === 4 && parts[1] === 'reminders' &&
      parts[3] === 'snooze' && method === 'POST') {
    const body = await readBody(req);
    const reminder = db.reminders.find(
      r => r.id === parts[2] && r.userId === user.id);
    if (!reminder) return sendError(res, 404, 'Reminder not found.');
    let seconds = Number(body.seconds || 0);
    if (!seconds && body.minutes) seconds = Number(body.minutes) * 60;
    if (!seconds || seconds < 1 || seconds > 30 * 24 * 3600)
      return sendError(res, 400, 'Reminder time is not valid.');
    reminder.fireAt = Date.now() + seconds * 1000;
    reminder.done = false;
    saveDb();
    return sendJson(res, 200, { reminder: reminderJson(reminder) });
  }
  if (parts.length === 3 && parts[1] === 'reminders' &&
      (method === 'PATCH' || method === 'DELETE')) {
    const idx = db.reminders.findIndex(
      r => r.id === parts[2] && r.userId === user.id);
    if (idx < 0) return sendError(res, 404, 'Reminder not found.');
    if (method === 'DELETE') {
      db.reminders.splice(idx, 1);
      saveDb();
      return sendJson(res, 200, { ok: true });
    }
    const body = await readBody(req);
    const reminder = db.reminders[idx];
    if ('repeat' in body || 'repeatSec' in body)
      reminder.repeatSec = repeatSeconds(body);
    if (body.seconds) reminder.fireAt = Date.now() + Number(body.seconds) * 1000;
    if (body.fireAt) reminder.fireAt = Number(body.fireAt);
    if ('done' in body) reminder.done = !!body.done;
    saveDb();
    return sendJson(res, 200, { reminder: reminderJson(reminder) });
  }
  if (route === '/api/scheduled' && method === 'POST') {
    const body = await readBody(req);
    const room = String(body.room || '');
    const text = String(body.text || '').trim();
    const sendAt = Number(body.sendAt || 0);
    if (!canAccessRoom(user, room) || !canPost(user, room))
      return sendError(res, 403, 'No access to that room.');
    if (!text || !validText(text, 4000))
      return sendError(res, 400, 'Message is not valid.');
    if (!sendAt || sendAt <= Date.now() ||
        sendAt > Date.now() + 30 * 24 * 3600 * 1000)
      return sendError(res, 400, 'Send time is not valid.');
    const scheduled = { id: makeId('s'), userId: user.id, room, text,
      parentId: body.parentId || null, sendAt, attachments: [],
      repeatSec: repeatSeconds(body) };
    db.scheduled.push(scheduled);
    saveDb();
    return sendJson(res, 201, { scheduled: scheduledJson(scheduled) });
  }
  if (parts.length === 3 && parts[1] === 'scheduled' && method === 'PATCH') {
    const scheduled = db.scheduled.find(
      s => s.id === parts[2] && s.userId === user.id);
    if (!scheduled) return sendError(res, 404, 'Scheduled message not found.');
    const body = await readBody(req);
    if ('text' in body) {
      const text = String(body.text || '').trim();
      if (!text || !validText(text, 4000))
        return sendError(res, 400, 'Message is not valid.');
      scheduled.text = text;
    }
    if (body.sendAt) scheduled.sendAt = Number(body.sendAt);
    if ('repeat' in body || 'repeatSec' in body)
      scheduled.repeatSec = repeatSeconds(body);
    saveDb();
    return sendJson(res, 200, { scheduled: scheduledJson(scheduled) });
  }
  if (route.startsWith('/api/admin/') &&
      route !== '/api/admin/audit') {
    if (!isAdmin(user)) return sendError(res, 403, 'Admins only.');

    if (route === '/api/admin/shield' && method === 'GET') {
      return sendJson(res, 200, { shield: swarmInfo(),
        window10s: shieldWindow() });
    }
    if (route === '/api/admin/loadtest' && method === 'GET') {
      return sendJson(res, 200, loadtestStatus());
    }
    if (route === '/api/admin/loadtest/start' && method === 'POST') {
      const body = await readBody(req);
      const users = Math.floor(Number(body.users || 100));
      const duration = Math.floor(Number(body.duration || 60));
      const voice = Math.floor(Number(
        body.voice === undefined ? 24 : body.voice));
      const ramp = Math.floor(Number(body.ramp || 50));
      const msgRate = Number(body.msgRate || 2);
      if (!(users >= 1 && users <= 30000))
        return sendError(res, 400, 'Users must be 1 to 30000.');
      if (!(duration >= 5 && duration <= 3600))
        return sendError(res, 400, 'Duration must be 5 to 3600 seconds.');
      if (!(voice >= 0 && voice <= 2000))
        return sendError(res, 400, 'Voice users must be 0 to 2000.');
      if (!(ramp >= 1 && ramp <= 5000))
        return sendError(res, 400, 'Ramp must be 1 to 5000 per second.');
      if (!(msgRate > 0 && msgRate <= 60))
        return sendError(res, 400, 'Message rate must be up to 60.');
      if (users > 1000 && body.confirm !== true)
        return sendError(res, 400,
          'Confirm the big run first: ' + users + ' users.');
      const startError = loadtestStart(user,
        { users, duration, voice, ramp, msgRate });
      if (startError)
        return sendError(res,
          startError.includes('already') ? 409 : 400, startError);
      return sendJson(res, 200, loadtestStatus());
    }
    if (route === '/api/admin/loadtest/stop' && method === 'POST') {
      await readBody(req);
      if (loadtestRun.building && loadtestRun.buildChild) {
        loadtestRun.buildCancelled = true;
        try { loadtestRun.buildChild.kill('SIGTERM'); } catch (e) {}
        audit('loadtest_build_stop', 'user=' + user.username);
        return sendJson(res, 200, { ok: true });
      }
      if (!loadtestRun.child)
        return sendError(res, 409, 'No load test is running.');
      try { fs.writeFileSync(loadtestRun.stopFile, 'stop\n'); }
      catch (e) {}
      loadtestRun.stopping = true;
      const child = loadtestRun.child;
      try { child.kill('SIGTERM'); } catch (e) {}
      const killTimer = setTimeout(() => {
        if (loadtestRun.child === child) {
          try { child.kill('SIGKILL'); } catch (e) {}
        }
      }, 5000);
      if (killTimer.unref) killTimer.unref();
      audit('loadtest_stopped', 'user=' + user.username +
        ' run=' + loadtestRun.runId);
      return sendJson(res, 200, { ok: true });
    }
    if (route === '/api/admin/loadtest/cleanup' && method === 'POST') {
      const body = await readBody(req);
      const runId = String(body.runId || '').trim();
      if (runId && !/^[a-f0-9]{1,16}$/.test(runId))
        return sendError(res, 400, 'Run id is not valid.');
      if ((loadtestRun.child || loadtestRun.building) &&
          (!runId || runId === loadtestRun.runId))
        return sendError(res, 409,
          'Stop the load test before cleaning up.');
      const result = loadtestCleanup(runId);
      audit('loadtest_cleanup', 'user=' + user.username +
        ' run=' + (runId || 'all') + ' users=' + result.users +
        ' messages=' + result.messages);
      return sendJson(res, 200, Object.assign({ ok: true }, result));
    }
    if (route === '/api/admin/users' && method === 'GET') {
      return sendJson(res, 200,
        { users: db.users.map(u => publicUser(u, user)) });
    }
    if (route === '/api/admin/backup' && method === 'GET') {
      if (!isOwnerUser(user))
        return sendError(res, 403, 'Workspace owner only.');
      if (USE_MYSQL) {
        return sendError(res, 501, 'Backup download is for SQLite. ' +
          'Use mysqldump for the MySQL database, and back up the ' +
          'encryption key with it.');
      }
      saveDb();
      try { sql.exec('PRAGMA wal_checkpoint(TRUNCATE)'); } catch (e) {}
      let data;
      try { data = fs.readFileSync(DB_FILE); }
      catch (e) { return sendError(res, 500, 'Backup failed.'); }
      res.writeHead(200, Object.assign({
        'Content-Type': 'application/octet-stream',
        'Content-Length': data.length,
        'Content-Disposition': 'attachment; filename="hacko-backup.db"',
        'Cache-Control': 'no-store'
      }, SECURITY_HEADERS));
      return res.end(data);
    }
    if (parts.length === 5 && parts[2] === 'channels' &&
        parts[4] === 'export' && method === 'GET') {
      const channel = findChannel(parts[3]);
      if (!channel) return sendError(res, 404, 'Channel not found.');
      if (!isOwnerUser(user) && !isJoined(user, channel.id))
        return sendError(res, 403, 'Workspace owner only.');
      return sendJson(res, 200, {
        channel: channelJson(channel, user),
        messages: db.messages.filter(m => m.room === channel.id)
          .sort((a, b) => a.ts - b.ts)
          .map(m => decorateMessage(m, user))
      });
    }
    if (route === '/api/admin/wordfilter' && method === 'GET') {
      return sendJson(res, 200, { words: wordFilter() });
    }
    if (route === '/api/admin/wordfilter' &&
        (method === 'POST' || method === 'PUT' || method === 'DELETE')) {
      const body = await readBody(req);
      let words = wordFilter();
      if (Array.isArray(body.words)) {
        words = body.words.map(w => String(w).trim().toLowerCase())
          .filter(w => w && w.length <= 40).slice(0, 200);
      } else if (body.word) {
        const word = String(body.word).trim().toLowerCase();
        if (!word || word.length > 40)
          return sendError(res, 400, 'Word is not valid.');
        words = words.filter(w => w !== word);
        if (method !== 'DELETE' && body.remove !== true) words.push(word);
      }
      setExtra('wordfilter', words);
      saveDb();
      return sendJson(res, 200, { words });
    }
    if ((route === '/api/admin/ban' || route === '/api/admin/timeout' ||
         route === '/api/admin/role') && method === 'POST') {
      const body = await readBody(req);
      const target = targetUser(body);
      if (!target || target.bot)
        return sendError(res, 400, 'User not found.');
      const action = route === '/api/admin/ban'
        ? (('banned' in body && !body.banned) ? 'unban' : 'ban')
        : route === '/api/admin/timeout'
          ? ((body.until || Number(body.minutes || 0) > 0)
            ? 'timeout' : 'clear_timeout')
          : 'role';
      const block = moderateBlock(user, target, action);
      if (block) return sendError(res, 403, block);
      if (route === '/api/admin/ban') {
        target.banned = 'banned' in body ? !!body.banned : true;
        if (target.banned) revokeUserSessions(target.id);
        audit('admin_ban', 'user=' + user.username +
          ' target=' + target.username + ' banned=' + target.banned);
      } else if (route === '/api/admin/timeout') {
        const minutes = Number(body.minutes || 0);
        target.timeoutUntil = body.until ? Number(body.until)
          : (minutes > 0 ? Date.now() + minutes * 60000 : 0);
        audit('admin_timeout', 'user=' + user.username +
          ' target=' + target.username);
      } else {
        let role = String(body.role || '');
        if (role === 'moderator') role = 'mod';
        if (!['admin', 'mod', 'member', 'guest'].includes(role))
          return sendError(res, 400, 'Role is not valid.');
        if (role === 'admin' && !isOwnerUser(user))
          return sendError(res, 403, 'Only the owner can make an admin.');
        target.role = role;
        target.admin = role === 'admin';
        audit('admin_role', 'user=' + user.username +
          ' target=' + target.username + ' role=' + role);
      }
      saveDb();
      broadcast('user_updated', { user: publicUser(target) });
      return sendJson(res, 200, { user: publicUser(target, user) });
    }
    if ((route === '/api/admin/scim/token' ||
         route === '/api/admin/scim-token') && method === 'GET') {
      const stored = getExtra('scim:token', null);
      const hasToken = !!(stored && stored.tokenHash);
      const status = {
        configured: hasToken, hasToken, tokenSet: hasToken,
        active: hasToken, enabled: hasToken,
        createdAt: stored ? stored.createdAt || 0 : 0,
        createdBy: stored ? stored.createdBy || '' : '',
        basePath: '/scim/v2'
      };
      return sendJson(res, 200, Object.assign({}, status, { scim: status }));
    }
    if ((route === '/api/admin/scim/token' || route === '/api/admin/scim-token' ||
       route === '/api/admin/scim/tokens') && method === 'POST') {
      if (!isOwnerUser(user))
        return sendError(res, 403, 'Workspace owner only.');
      const body = await readBody(req);
      const label = String(body.label || '').trim().slice(0, 80);
      const token = 'hacko_scim_' +
        crypto.randomBytes(24).toString('hex');
      const record = {
        id: makeId('x'), label,
        tokenHash: sha256Hex(token),
        createdAt: Date.now(), createdBy: user.id
      };
      setExtra('scim:token', record);
      saveDb();
      audit('scim_token_set', 'user=' + user.username);
      return sendJson(res, 201, {
        ok: true, configured: true, token, basePath: '/scim/v2',
        baseUrl: '/scim/v2', id: record.id, label,
        created: record.createdAt
      });
    }
    if ((route === '/api/admin/scim/token' || route === '/api/admin/scim-token' ||
       route === '/api/admin/scim/tokens') && method === 'DELETE') {
      if (!isOwnerUser(user))
        return sendError(res, 403, 'Workspace owner only.');
      setExtra('scim:token', null);
      saveDb();
      audit('scim_token_revoked', 'user=' + user.username);
      return sendJson(res, 200, { ok: true, configured: false });
    }
    if ((route === '/api/admin/oidc/config' || route === '/api/admin/oidc') && method === 'GET') {
      if (!isAdmin(user))
        return sendError(res, 403, 'Admins only.');
      const cfg = oidcConfig();
      const full = oidcConfigJson(cfg, req);
      if (isOwnerUser(user))
        return sendJson(res, 200, {
          configured: !!cfg, mode: full.mode, enabled: full.enabled,
          readOnly: false, canEdit: true,
          config: Object.assign({}, full,
            { readOnly: false, canEdit: true }),
          oidc: Object.assign({}, full,
            { readOnly: false, canEdit: true }),
          loginSupported: true
        });
      // Non-owner admins can see SSO status, never the client setup.
      const status = {
        mode: full.mode, builtin: full.builtin,
        configured: full.configured, enabled: full.enabled,
        label: full.label, providerName: full.providerName,
        issuer: full.issuer, readOnly: true, canEdit: false
      };
      return sendJson(res, 200, {
        configured: !!cfg, mode: full.mode, enabled: full.enabled,
        readOnly: true, canEdit: false,
        config: status, oidc: status, loginSupported: true
      });
    }
    if ((route === '/api/admin/oidc/config' || route === '/api/admin/oidc') &&
        (method === 'PUT' || method === 'POST' || method === 'PATCH')) {
      if (!isOwnerUser(user))
        return sendError(res, 403, 'Workspace owner only.');
      const body = await readBody(req);
      const existing = oidcConfig() || {};
      const issuer = String(body.issuer !== undefined
        ? body.issuer : existing.issuer || '').trim();
      const clientId = String(body.clientId !== undefined
        ? body.clientId : existing.clientId || '').trim();
      const redirectUri = String(body.redirectUri !== undefined
        ? body.redirectUri : existing.redirectUri || '').trim();
      const scopes = (Array.isArray(body.scopes)
        ? body.scopes.join(' ')
        : String(body.scopes !== undefined
          ? body.scopes : existing.scopes || 'openid profile email'))
        .trim();
      let issuerOk = false;
      try {
        const parsed = new URL(issuer);
        issuerOk = parsed.protocol === 'https:' ||
          (parsed.protocol === 'http:' &&
           ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname));
      } catch (e) {}
      let mode = String(body.mode || '').trim().toLowerCase();
      if (['built-in', 'built_in', 'internal', 'hacko'].includes(mode))
        mode = 'builtin';
      if (mode && !['builtin', 'external', 'off'].includes(mode))
        return sendError(res, 400, 'SSO mode is not valid.');
      if (!mode && body.issuer !== undefined && issuer) mode = 'external';
      if (!mode) mode = oidcMode(oidcConfig());
      const wantEnabled = mode === 'builtin' ? true
        : mode === 'off' ? false
        : body.enabled !== undefined ? !!body.enabled
        : !!existing.enabled;
      if (mode === 'external' && (wantEnabled || issuer) &&
          (!issuerOk || issuer.length > 300))
        return sendError(res, 400, 'Issuer must be an https URL.');
      if (mode === 'external' && (wantEnabled || clientId) &&
          (!clientId || clientId.length > 200 ||
           !validText(clientId, 200)))
        return sendError(res, 400, 'Client ID is not valid.');
      if (redirectUri) {
        let redirectOk = false;
        try {
          const parsed = new URL(redirectUri);
          redirectOk = parsed.protocol === 'https:' ||
            (parsed.protocol === 'http:' &&
             ['localhost', '127.0.0.1', '::1'].includes(parsed.hostname));
        } catch (e) {}
        if (!redirectOk || redirectUri.length > 300)
          return sendError(res, 400, 'Redirect URI is not valid.');
      }
      if (!scopes || scopes.length > 200 || !validText(scopes, 200))
        return sendError(res, 400, 'Scopes are not valid.');
      const clientSecret = body.clientSecret !== undefined &&
          String(body.clientSecret || '')
        ? String(body.clientSecret).slice(0, 500)
        : (existing.clientSecret || '');
      const label = String(body.label !== undefined ? body.label
        : (body.providerName !== undefined ? body.providerName
          : existing.label || existing.providerName || ''))
        .trim().slice(0, 60);
      const cfg = {
        mode, label, providerName: label,
        issuer, clientId, clientSecret, redirectUri, scopes,
        enabled: wantEnabled,
        updatedAt: Date.now(), updatedBy: user.id
      };
      setExtra('oidc:config', cfg);
      if (mode === 'builtin') oauthEnsureProvider();
      saveDb();
      audit('oidc_config_set', 'user=' + user.username +
        ' mode=' + mode + ' issuer=' + issuer);
      return sendJson(res, 200, {
        ok: true, configured: true, config: oidcConfigJson(cfg, req),
        oidc: oidcConfigJson(cfg, req), loginSupported: true
      });
    }
    if ((route === '/api/admin/oidc/config' || route === '/api/admin/oidc') && method === 'DELETE') {
      if (!isOwnerUser(user))
        return sendError(res, 403, 'Workspace owner only.');
      setExtra('oidc:config', null);
      oauthEnsureProvider();
      saveDb();
      audit('oidc_config_cleared', 'user=' + user.username);
      return sendJson(res, 200, {
        ok: true, configured: false, mode: 'builtin', enabled: true
      });
    }
    if ((route === '/api/admin/keys' || route === '/api/admin/ekm') &&
        method === 'GET') {
      if (!isOwnerUser(user))
        return sendError(res, 403, 'Workspace owner only.');
      return sendJson(res, 200, {
        envelope: USE_MYSQL, algorithm: 'AES-256-GCM',
        keyVersion: Number(getExtra('keyversion', 1)) || 1,
        version: Number(getExtra('keyversion', 1)) || 1,
        keySource: KEY_FROM_ENV ? 'env' : 'file',
        rotationSupported: true
      });
    }
    if (route === '/api/admin/scim' && method === 'GET') {
      const stored = getExtra('scim:token', null);
      return sendJson(res, 200, {
        enabled: !!(stored && stored.tokenHash),
        baseUrl: '/scim/v2', usersUrl: '/scim/v2/Users',
        groupsUrl: '/scim/v2/Groups',
        tokenCount: stored && stored.tokenHash ? 1 : 0
      });
    }
    if (route === '/api/admin/scim/tokens' && method === 'GET') {
      const stored = getExtra('scim:token', null);
      return sendJson(res, 200, {
        tokens: stored && stored.tokenHash ? [{
          id: stored.id || 'scim-token', label: stored.label || '',
          created: stored.createdAt || 0, lastUsedAt: 0
        }] : []
      });
    }
    if (parts.length === 5 && parts[1] === 'admin' &&
        parts[2] === 'scim' && parts[3] === 'tokens' &&
        method === 'DELETE') {
      if (!isOwnerUser(user))
        return sendError(res, 403, 'Workspace owner only.');
      const stored = getExtra('scim:token', null);
      if (!stored || (stored.id || 'scim-token') !== parts[4])
        return sendError(res, 404, 'Token not found.');
      setExtra('scim:token', null);
      saveDb();
      audit('scim_token_revoked', 'user=' + user.username);
      return sendJson(res, 200, { ok: true });
    }
    if ((route === '/api/admin/keys/rotate' ||
         route === '/api/admin/key-rotation' ||
         route === '/api/admin/ekm/rotate') && method === 'POST') {
      if (!isOwnerUser(user))
        return sendError(res, 403, 'Workspace owner only.');
      const body = await readBody(req);
      let suppliedKey = null;
      const rawKey = body.newMasterKey || body.newKey || body.key || '';
      if (route === '/api/admin/ekm/rotate' && !rawKey)
        return sendError(res, 400,
          'New key is not valid. Use 64 hex characters or base64 for ' +
          '32 random bytes.');
      if (rawKey) {
        suppliedKey = parseKey(String(rawKey));
        if (!suppliedKey)
          return sendError(res, 400,
            'New key must be 32 bytes as 64 hex characters or base64.');
      }
      const failure = rotateEncryptionKey(suppliedKey);
      if (failure) return sendError(res, failure[0], failure[1]);
      setExtra('keyversion',
        (Number(getExtra('keyversion', 1)) || 1) + 1);
      saveDb();
      audit('encryption_key_rotated', 'user=' + user.username);
      return sendJson(res, 200, {
        ok: true, rotated: true,
        keyVersion: Number(getExtra('keyversion', 1)) || 1,
        version: Number(getExtra('keyversion', 1)) || 1,
        keySource: KEY_FROM_ENV ? 'env' : 'file',
        keyFileUpdated: !KEY_FROM_ENV,
        note: KEY_FROM_ENV
          ? 'Set HACKO_ENCRYPTION_KEY to the new key before restart. ' +
            'The old key no longer opens this database.'
          : 'Key file updated. The old key no longer opens this database.',
        warning: KEY_FROM_ENV
          ? 'Update HACKO_ENCRYPTION_KEY to the new key before restarting.'
          : ''
      });
    }
    return sendError(res, 404, 'Not found.');
  }
  if (route === '/api/invites' && method === 'GET') {
    const invites = itemList('invite:')
      .filter(i => i.createdBy === user.id || isAdmin(user));
    return sendJson(res, 200, { invites });
  }
  if (route === '/api/invites' && method === 'POST') {
    if (isGuest(user))
      return sendError(res, 403, 'Guests cannot create invites.');
    const body = await readBody(req);
    const channelId = body.channelId || null;
    let orgId = body.orgId ? String(body.orgId) : null;
    if (orgId) {
      const org = findOrg(orgId);
      if (!org) return sendError(res, 404, 'Org not found.');
      if (org.id !== DEFAULT_ORG_ID && !org.members.includes(user.id))
        return sendError(res, 403, 'Join that org first.');
      if (org.id === DEFAULT_ORG_ID) orgId = null;
    }
    if (channelId) {
      const channel = findChannel(channelId);
      if (!channel)
        return sendError(res, 404, 'Channel not found.');
      if (!channelPrivileged(user, channelId))
        return sendError(res, 403, 'Only a mod, admin or the ' +
          'channel creator can create invite links.');
      const channelOrg = channelOrgId(channel);
      if (channelOrg !== DEFAULT_ORG_ID) {
        if (orgId && orgId !== channelOrg)
          return sendError(res, 400,
            'That channel is in a different org.');
        orgId = channelOrg;
      }
    } else if (!orgId && !isMod(user)) {
      return sendError(res, 403,
        'Only a mod or admin can create workspace invites.');
    }
    let expiresAt = body.expiresAt ? Number(body.expiresAt) : 0;
    if (!expiresAt && Number(body.expiresInSec) > 0)
      expiresAt = Date.now() + Number(body.expiresInSec) * 1000;
    if (!expiresAt && Number(body.expiresHours) > 0)
      expiresAt = Date.now() + Number(body.expiresHours) * 3600 * 1000;
    let maxUses = Math.floor(Number(body.maxUses || 0));
    if (!Number.isFinite(maxUses) || maxUses <= 0) maxUses = 25;
    const invite = {
      id: crypto.randomBytes(16).toString('hex'),
      code: '', channelId, orgId, createdBy: user.id, created: Date.now(),
      expiresAt: capFutureTime(expiresAt, 7 * 24 * 3600 * 1000,
        30 * 24 * 3600 * 1000),
      maxUses: Math.min(maxUses, 100),
      uses: 0, usedBy: []
    };
    invite.code = invite.id;
    invite.url = '/invite/' + invite.code;
    setExtra('invite:' + invite.code, invite);
    saveDb();
    return sendJson(res, 201, {
      invite, code: invite.code, url: invite.url,
      maxUses: invite.maxUses, expiresAt: invite.expiresAt
    });
  }
  if ((route === '/api/invites/join' ||
       (parts.length === 4 && parts[1] === 'invites' && parts[3] === 'join')) &&
      method === 'POST') {
    if (!rateAllow('invite-join-ip:' + ip, 30, 600) ||
        !rateAllow('invite-join-user:' + user.id, 20, 600, clientIp(req)))
      return sendError(res, 429, 'Too many attempts. Try again later.');
    const body = route === '/api/invites/join' ? await readBody(req) : {};
    const code = String(body.code || parts[2] || '');
    const invite = getExtra('invite:' + code, null);
    if (!invite) return sendError(res, 404, 'Invite not found.');
    let channel = null;
    if (invite.channelId) {
      channel = findChannel(invite.channelId);
      if (!channel) return sendError(res, 404, 'Channel not found.');
    }
    invite.usedBy = Array.isArray(invite.usedBy) ? invite.usedBy : [];
    const inviteOrgId = invite.orgId ||
      (channel ? channelOrgId(channel) : null);
    const inviteOrg = inviteOrgId ? findOrg(inviteOrgId) : null;
    const alreadyMember = (channel
      ? channel.members.includes(user.id)
      : invite.usedBy.includes(user.id)) &&
      (!inviteOrg || inviteOrg.id === DEFAULT_ORG_ID ||
        inviteOrg.members.includes(user.id));
    if (!alreadyMember) {
      if (invite.expiresAt && invite.expiresAt < Date.now())
        return sendError(res, 410, 'That invite has expired.');
      if (invite.maxUses && invite.uses >= invite.maxUses)
        return sendError(res, 410, 'That invite has been used up.');
      if (inviteOrg) addToOrg(inviteOrg, user.id);
      if (channel) {
        materialize(channel);
        if (!channel.members.includes(user.id))
          channel.members.push(user.id);
      }
      invite.uses = (invite.uses || 0) + 1;
      if (!invite.usedBy.includes(user.id)) invite.usedBy.push(user.id);
    }
    setExtra('invite:' + code, invite);
    saveDb();
    if (channel) broadcastChannel(channel, user);
    if (inviteOrg && inviteOrg.id !== DEFAULT_ORG_ID)
      broadcastOrg(inviteOrg);
    return sendJson(res, 200, {
      ok: true, invite,
      org: inviteOrg ? orgJson(inviteOrg, user) : null,
      channel: channel ? channelJson(channel, user) : null
    });
  }
  if (parts.length === 3 && parts[1] === 'invites' && method === 'DELETE') {
    const invite = getExtra('invite:' + parts[2], null);
    if (!invite) return sendError(res, 404, 'Invite not found.');
    if (invite.createdBy !== user.id && !isAdmin(user))
      return sendError(res, 403, 'Only the invite creator or an admin can do that.');
    setExtra('invite:' + parts[2], null);
    saveDb();
    return sendJson(res, 200, { ok: true });
  }
  if (route === '/api/workspace' && method === 'GET') {
    return sendJson(res, 200, { workspace: workspaceSettings() });
  }
  if (route === '/api/workspace' && method === 'PATCH') {
    if (!isAdmin(user)) return sendError(res, 403, 'Admins only.');
    const body = await readBody(req);
    const settings = workspaceSettings();
    if ('name' in body) settings.name = String(body.name || '').trim();
    if ('welcome' in body) settings.welcome = String(body.welcome || '').trim();
    if ('welcomeMessage' in body)
      settings.welcome = String(body.welcomeMessage || '').trim();
    if ('description' in body)
      settings.description = String(body.description || '').trim();
    if ('icon' in body) settings.icon = String(body.icon || '').trim();
    if ('inviteOnly' in body &&
        typeof body.inviteOnly !== 'boolean')
      return sendError(res, 400, 'Invite only must be on or off.');
    if (!settings.name || settings.name.length > 60 ||
        settings.welcome.length > 500 || settings.description.length > 500 ||
        settings.icon.length > 200)
      return sendError(res, 400, 'Workspace settings are not valid.');
    if ('inviteOnly' in body) {
      settings.inviteOnly = body.inviteOnly;
      setExtra('workspace_invite_only', { inviteOnly: body.inviteOnly });
      audit('invite_only_' + (body.inviteOnly ? 'on' : 'off'),
        'user=' + user.username);
    }
    settings.welcomeMessage = settings.welcome;
    setExtra('workspace', settings);
    ensureOrgs();
    saveDb();
    broadcast('workspace_updated', { workspace: settings });
    broadcastOrg(findOrg(DEFAULT_ORG_ID));
    return sendJson(res, 200, { workspace: settings });
  }
  if (parts.length === 4 && parts[1] === 'calendar-events' &&
      parts[3] === 'rsvp' && method === 'POST') {
    const body = await readBody(req);
    const event = getExtra('event:' + parts[2], null);
    if (!event) return sendError(res, 404, 'Event not found.');
    let status = '';
    if (['going', 'maybe', 'no'].includes(String(body.status || '')))
      status = String(body.status);
    else if (typeof body.going === 'boolean')
      status = body.going ? 'yes' : 'no';
    else if (['yes', 'no', 'maybe'].includes(String(body.going || '')))
      status = String(body.going);
    else if (body.status === undefined && body.going === undefined)
      status = 'going';
    if (!status) return sendError(res, 400, 'RSVP is not valid.');
    const room = event.room || event.channelId || '';
    if (room && findChannel(room) && !isJoined(user, room))
      return sendError(res, 403, 'Only members can RSVP.');
    event.rsvps = event.rsvps || {};
    event.rsvps[user.id] = status;
    event.updated = Date.now();
    setExtra('event:' + event.id, event);
    saveDb();
    const out = eventJson(event);
    return sendJson(res, 200, { item: out, event: out });
  }
  if (route === '/api/canvas' && method === 'GET') {
    const room = url.searchParams.get('room') || '';
    if (!canAccessRoom(user, room))
      return sendError(res, 403, 'No access to that room.');
    return sendJson(res, 200, {
      canvas: getExtra('canvas:' + room,
        { room, data: null, updatedBy: null, updatedAt: 0 })
    });
  }
  if (route === '/api/canvas' && (method === 'POST' || method === 'PUT')) {
    const body = await readBody(req);
    const room = String(body.room || '');
    if (!canAccessRoom(user, room) || !isJoined(user, room))
      return sendError(res, 403, 'Only joined members can edit ' +
        'the canvas.');
    const data = body.data !== undefined ? body.data
      : (body.strokes !== undefined ? body.strokes : body.content);
    if (JSON.stringify(data || null).length > 60000)
      return sendError(res, 413, 'Canvas is too large.');
    const canvas = { room, data: data === undefined ? null : data,
      updatedBy: user.id, updatedAt: Date.now() };
    setExtra('canvas:' + room, canvas);
    saveDb();
    broadcastToRoom('canvas_updated', { canvas }, room);
    return sendJson(res, 200, { canvas });
  }
  if (route === '/api/bookmarks' && method === 'GET') {
    const messages = [];
    for (const id of (user.savedMessageIds || []).slice().reverse()) {
      const msg = db.messages.find(m => m.id === id);
      if (msg && !msg.deleted && canAccessRoom(user, msg.room))
        messages.push(decorateMessage(msg, user));
    }
    return sendJson(res, 200, { messages, bookmarks: messages });
  }
  if (route === '/api/bookmarks' && method === 'POST') {
    const body = await readBody(req);
    const msg = db.messages.find(m => m.id === body.messageId);
    if (!msg || msg.deleted || !canAccessRoom(user, msg.room))
      return sendError(res, 404, 'Message not found.');
    if (!user.savedMessageIds.includes(msg.id))
      user.savedMessageIds.push(msg.id);
    saveDb();
    return sendJson(res, 200,
      { ok: true, saved: user.savedMessageIds.slice() });
  }
  if (parts.length === 3 && parts[1] === 'bookmarks' && method === 'DELETE') {
    user.savedMessageIds = user.savedMessageIds.filter(id => id !== parts[2]);
    saveDb();
    return sendJson(res, 200,
      { ok: true, saved: user.savedMessageIds.slice() });
  }
  if (route === '/api/keyword-alerts/alerts' && method === 'GET') {
    const alerts = (getExtra('kwalerts:' + user.id, []) || [])
      .filter(a => a && a.room && canAccessRoom(user, a.room));
    return sendJson(res, 200, { alerts });
  }
  if (await crud('commands', 'command:', false, (body, old) => ({
    name: needText(body.name || (old && old.name), 32, 'Command name')
      .toLowerCase().replace(/^\//, ''),
    response: needText(body.response || (old && old.response), 1000, 'Response')
  }), null, null, { modOnlyWrite: true })) return;
  if (await crud('autoreplies', 'autoreply:', false, (body, old) => ({
    trigger: needText(body.trigger || (old && old.trigger), 100, 'Trigger'),
    response: needText(body.response || (old && old.response), 1000, 'Response')
  }), null, null, { modOnlyWrite: true })) return;
  if (await crud('keyword-alerts', 'kwalert:', true, (body, old) => ({
    userId: user.id,
    keyword: needText(body.keyword || (old && old.keyword), 100, 'Keyword')
  }))) return;
  const taskBuild = (body, old) => ({
    title: needText(body.title || (old && old.title), 200, 'Title'),
    room: body.room !== undefined ? String(body.room || '')
      : (body.channelId !== undefined ? String(body.channelId || '')
        : (old ? (old.room || old.channelId || '') : '')),
    channelId: body.channelId !== undefined
      ? String(body.channelId || '')
      : (body.room !== undefined ? String(body.room || '')
        : (old ? (old.channelId || old.room || '') : '')),
    createdBy: old ? (old.createdBy || old.ownerId) : user.id,
    assigneeId: body.assigneeId !== undefined
      ? (body.assigneeId || null) : (old ? old.assigneeId : null),
    done: body.done !== undefined ? !!body.done : !!(old && old.done),
    dueAt: body.dueAt !== undefined ? Number(body.dueAt || 0)
      : (old ? old.dueAt : 0),
    notes: body.notes !== undefined ? String(body.notes || '').slice(0, 1000)
      : (old ? old.notes : '')
  });
  const roomWriteGuard = (body, old) => {
    const room = body.room !== undefined ? String(body.room || '')
      : (body.channelId !== undefined ? String(body.channelId || '')
        : (old ? String(old.room || old.channelId || '') : ''));
    if (!room) return null;
    if (!canAccessRoom(user, room) || !isJoined(user, room))
      return 'No access to that room.';
    return null;
  };
  if (await crud('tasks', 'task:', false, taskBuild, (item) =>
    item.ownerId === user.id || item.assigneeId === user.id ||
    ((item.room || item.channelId) &&
     canAccessRoom(user, item.room || item.channelId)) ||
    isAdmin(user), taskJson, { writeGuard: roomWriteGuard })) return;
  const eventBuild = (body, old) => ({
    title: needText(body.title || (old && old.title), 200, 'Title'),
    description: body.description !== undefined
      ? String(body.description || '').slice(0, 1000)
      : (old ? old.description : ''),
    room: body.room !== undefined ? String(body.room || '')
      : (body.channelId !== undefined ? String(body.channelId || '')
        : (old ? (old.room || old.channelId || '') : '')),
    channelId: body.channelId !== undefined
      ? String(body.channelId || '')
      : (body.room !== undefined ? String(body.room || '')
        : (old ? (old.channelId || old.room || '') : '')),
    createdBy: old ? (old.createdBy || old.ownerId) : user.id,
    startsAt: body.startsAt !== undefined ? Number(body.startsAt || 0)
      : (old ? old.startsAt : 0),
    endsAt: body.endsAt !== undefined ? Number(body.endsAt || 0)
      : (old ? old.endsAt : 0),
    rsvps: old ? (old.rsvps || {}) : {}
  });
  const eventVisible = (item) => {
    const room = item.room || item.channelId || '';
    if (!room)
      return item.ownerId === user.id || item.createdBy === user.id ||
        isAdmin(user);
    return canAccessRoom(user, room);
  };
  if (await crud('calendar-events', 'event:', false, eventBuild,
    eventVisible, eventJson, { writeGuard: roomWriteGuard })) return;
  if (await crud('events-list', 'event:', false, eventBuild,
    eventVisible, eventJson, { writeGuard: roomWriteGuard })) return;
  if (await crud('custom-emoji', 'emoji:', false, (body, old) => {
    const name = needText(body.name || (old && old.name), 32, 'Name')
      .toLowerCase().replace(/[^a-z0-9_-]/g, '');
    if (!name) throw Object.assign(new Error('Name is not valid.'),
      { status: 400 });
    const url = String(body.url !== undefined ? body.url
      : (old && old.url) || '').slice(0, 300);
    const fileId = body.fileId !== undefined ? (body.fileId || null)
      : ((old && old.fileId) || null);
    const urlChanged = url !== String((old && old.url) || '');
    const fileChanged = fileId !== ((old && old.fileId) || null);
    if ((urlChanged || fileChanged) && (url || fileId)) {
      // No arbitrary URL/fileId bypass: same checks as POST /api/emoji,
      // and only mods/admins may attach an image at all.
      if (!isMod(user))
        throw Object.assign(new Error(
          'Only mods and admins can set an emoji image.'),
          { status: 403 });
      if (fileId) {
        const file = db.files.find(f => f.id === fileId);
        if (!file || !fileAccess(user, file) ||
            !isImageExt(file.name.split('.').pop().toLowerCase()))
          throw Object.assign(new Error('Emoji image not found.'),
            { status: 400 });
      } else if (url) {
        let parsed = null;
        try { parsed = new URL(url); } catch (e) {}
        const host = parsed ? parsed.hostname.toLowerCase() : '';
        if (!parsed || parsed.protocol !== 'https:' || parsed.username ||
            parsed.password || (parsed.port && parsed.port !== '443') ||
            host === 'localhost' || host.endsWith('.local') ||
            host.endsWith('.internal') ||
            (net.isIP(host.replace(/^\[|\]$/g, '')) && isPrivateIp(host)))
          throw Object.assign(new Error('Emoji image URL is not valid.'),
            { status: 400 });
      }
    }
    return {
      name,
      emoji: String(body.emoji || (old && old.emoji) || '').slice(0, 16),
      url: fileId ? '/api/files/' + fileId : url,
      fileId
    };
  })) return;
  if (await crud('saved-searches', 'savedsearch:', true, (body, old) => {
    const q = needText(body.q || body.query || (old && old.q), 200, 'Search');
    return {
      name: String(body.name || (old && old.name) || q).slice(0, 80), q
    };
  })) return;
  if (route === '/api/unfurl' && method === 'POST') {
    if (!rateAllow('unfurl:' + user.id, 30, 60, clientIp(req)))
      return sendError(res, 429, 'Slow down a bit.');
    const body = await readBody(req);
    const result = await unfurlUrl(body.url);
    if (!result)
      return sendError(res, 400, 'That link cannot be previewed.');
    return sendJson(res, 200, { unfurl: result });
  }
  if (route === '/api/call/config' && method === 'GET') {
    if (isGuest(user))
      return sendError(res, 403, 'Guests cannot use call relay.');
    if (!rateAllow('call-config:' + user.id, 60, 60, clientIp(req)))
      return sendError(res, 429, 'Slow down a bit.');
    // Own STUN and TURN only, on by default. turn says plainly where
    // it runs and whether people outside this network can reach it.
    return sendJson(res, 200, { iceServers: turnIceServers(user),
      turn: turnInfo(), swarmShield: swarmInfo(),
      relay: { on: true, path: '/api/call/relay' } });
  }
  if (route === '/api/call/inbox' && method === 'GET') {
    if (!rateAllow('call-inbox:' + user.id, 600, 60, clientIp(req)))
      return sendError(res, 429, 'Slow down a bit.');
    const after = Number(url.searchParams.get('after') || 0) || 0;
    const cutoff = Date.now() - 90000;
    const list = (signalInbox.get(user.id) || [])
      .filter(s => s.ts >= cutoff);
    signalInbox.set(user.id, list);
    const fresh = list.filter(s => s.signalId > after);
    return sendJson(res, 200, { signals: fresh,
      latest: list.length ? list[list.length - 1].signalId : after });
  }
  if ((route === '/api/call/signal' || route === '/api/calls/signal' ||
       route === '/api/call-signal') && method === 'POST') {
    const body = await readBody(req);
    const kinds = ['offer','answer','ice','hangup','ring','ring-ack','accept',
      'decline','join','leave','end','screen-start','screen-stop',
      'huddle-join','huddle-leave','raise-hand','call-reaction',
      'call-chat'];
    const kind = String(body.kind || body.type || '');
    if (!kinds.includes(kind))
      return sendError(res, 400, 'Call signal is not valid.');
    if (!rateAllow('call-signal:' + user.id, 300, 60, clientIp(req)) ||
        (kind === 'ring' && !rateAllow('call-ring:' + user.id, 30, 60, clientIp(req))))
      return sendError(res, 429, 'Slow down a bit.');
    const room = String(body.room || '');
    const target = findUser(body.toUserId) || targetUser(body);
    if (!target || target.bot || target.id === user.id) {
      // Room-scoped signals (raise hand, reaction, call chat) have no
      // single target. Relay to the other room members only.
      const roomKinds = ['raise-hand', 'call-reaction', 'call-chat',
        'huddle-join', 'huddle-leave', 'ring', 'end'];
      if (!body.toUserId && room && roomKinds.includes(kind) &&
          isJoined(user, room)) {
        if (JSON.stringify(body.data || null).length > 64000)
          return sendError(res, 400, 'Call signal is too large.');
        if (!dmParts(room) && !findChannel(room))
          return sendError(res, 400, 'Channel not found.');
        const audience = roomAudience(room)
          .filter(id => id !== user.id)
          .filter(id => !blockedIds(id).includes(user.id) &&
            !blockedIds(user.id).includes(id));
        const roomPayload = signalInboxStore({
          fromUserId: user.id, toUserId: null, room, kind, type: kind,
          signal: body.signal !== undefined ? body.signal : null,
          data: body.data !== undefined ? body.data : null
        }, audience);
        const deliveredRoom = broadcast('call_signal', roomPayload,
          audience);
        return sendJson(res, 200, { ok: true, delivered: deliveredRoom });
      }
      return sendError(res, 400, 'User not found.');
    }
    if (blockedIds(user.id).includes(target.id) ||
        blockedIds(target.id).includes(user.id))
      return sendError(res, 403, 'You cannot call that user.');
    if (target.banned)
      return sendError(res, 403, 'That user is not available.');
    // Ring/offer need a room or a DM pair: the frontend always sends
    // a room (DM room for 1:1, channel room for group/huddle). A
    // roomless ring/offer to one named user is that DM pair, never a
    // broadcast.
    let callRoom = room;
    if ((kind === 'ring' || kind === 'offer') && !callRoom)
      callRoom = dmRoomId(user.id, target.id);
    if (callRoom && callRoom.startsWith('dm.') &&
        callRoom !== dmRoomId(user.id, target.id))
      return sendError(res, 403, 'Not your call.');
    if (callRoom && !callRoom.startsWith('dm.') &&
        (!isJoined(user, callRoom) || !isJoined(target, callRoom)))
      return sendError(res, 403, 'Not a member of that channel.');
    const pairKey = [user.id, target.id].sort().join('|');
    const now = Date.now();
    for (const [key, expires] of recentCallRings)
      if (expires < now) recentCallRings.delete(key);
    if (!callRoom) {
      if (isGuest(user) || isGuest(target))
        return sendError(res, 403, 'Guests need a shared channel call.');
      if (kind !== 'ring' && !recentCallRings.has(pairKey))
        return sendError(res, 403, 'No recent call with that user.');
    }
    if (['ring', 'accept', 'join', 'offer'].includes(kind))
      recentCallRings.set(pairKey, now + 10 * 60 * 1000);
    if (JSON.stringify(body.data || null).length > 64000)
      return sendError(res, 400, 'Call signal is too large.');
    const signalPayload = {
      fromUserId: user.id, toUserId: target.id, room: callRoom, kind,
      type: kind,
      signal: body.signal !== undefined ? body.signal : null,
      data: body.data !== undefined ? body.data : null
    };
    const callId = body.data && body.data.callId
      ? String(body.data.callId) : '';
    signalInboxStore(signalPayload, [target.id]);
    if (kind === 'ring') {
      pendingRingStore(user.id, target.id, callId,
        'event: call_signal\ndata: ' +
        JSON.stringify(signalPayload) + '\n\n');
    } else if (kind === 'ring-ack') {
      pendingRingAck(user.id, target.id, callId);
    } else if (['accept', 'decline', 'hangup', 'end', 'leave']
        .includes(kind)) {
      pendingRingClear(user.id, target.id, callId);
    }
    const delivered = broadcast('call_signal', signalPayload,
      [target.id]);
    return sendJson(res, 200, { ok: true, delivered });
  }
  if (parts.length === 3 && parts[1] === 'users' && method === 'GET') {
    const target = findUser(parts[2]);
    if (!target) return sendError(res, 404, 'User not found.');
    return sendJson(res, 200, { user: publicUser(target, user) });
  }

  if (route === '/api/typing' && method === 'POST') {
    const body = await readBody(req);
    const room = String(body.room || '');
    const typingKey = user.id + ':' + room;
    const typingFresh = Date.now() -
      (typingSentAt.get(typingKey) || 0) >= 2000;
    if (typingFresh && canPost(user, room) &&
        rateAllow('typing:' + user.id, 60, 60, req)) {
      if (typingSentAt.size > 50000) typingSentAt.clear();
      typingSentAt.set(typingKey, Date.now());
      broadcastToRoom('typing', {
        room, userId: user.id, name: user.displayName || user.username
      }, room);
    }
    return sendJson(res, 200, { ok: true });
  }
  if (route === '/api/read' && method === 'POST') {
    const body = await readBody(req);
    const room = String(body.room || '');
    if (canAccessRoom(user, room)) {
      if (!db.reads[user.id]) db.reads[user.id] = {};
      const now = Date.now();
      db.reads[user.id][room] = now;
      const messageIds = [];
      if (dmParts(room)) {
        for (const m of db.messages) {
          if (m.room === room && m.authorId !== user.id && !m.deleted &&
              !m.seenBy.includes(user.id)) {
            m.seenBy.push(user.id);
            messageIds.push(m.id);
          }
        }
      }
      saveDb();
      broadcastToRoom('read',
        { room, userId: user.id, ts: now, messageIds }, room);
    }
    return sendJson(res, 200, { ok: true });
  }
  return sendError(res, 404, 'Not found.');
}

// Reminders and scheduled messages.
const backgroundTimer = setInterval(() => {
  const now = Date.now();
  try { slackBackground(now); } catch (e) {}
  let changed = false;
  for (const r of db.reminders) {
    if (!r.done && r.fireAt <= now) {
      changed = true;
      broadcast('reminder', { reminder: reminderJson(r) }, [r.userId]);
      if (r.repeatSec) {
        do { r.fireAt += r.repeatSec * 1000; } while (r.fireAt <= now);
      } else {
        r.done = true;
      }
    }
  }
  const pending = [];
  for (const s of db.scheduled) {
    if (s.sendAt > now) { pending.push(s); continue; }
    changed = true;
    if (s.repeatSec) {
      const next = Object.assign({}, s, { id: makeId('s') });
      do { next.sendAt += s.repeatSec * 1000; } while (next.sendAt <= now);
      pending.push(next);
    }
    const author = findUser(s.userId);
    if (!author || author.bot || !canPost(author, s.room) ||
        postBlock(author, s.room, s.text)) continue;
    const msg = newMessage({
      room: s.room, authorId: s.userId, text: s.text,
      parentId: s.parentId || null, attachments: s.attachments || []
    });
    db.messages.push(msg);
    const botMsg = botOnMessage(msg);
    broadcastToRoom('message', { message: decorateMessage(msg) }, s.room);
    if (botMsg) {
      broadcastToRoom('message',
        { message: decorateMessage(botMsg) }, s.room);
    }
    if (msg.parentId) {
      const parent = db.messages.find(m => m.id === msg.parentId);
      if (parent) {
        broadcastToRoom('message_update',
          { message: decorateMessage(parent) }, s.room);
      }
    }
  }
  if (changed) {
    db.scheduled = pending;
    db.reminders = db.reminders.filter(
      r => !r.done || r.fireAt >= now - 7 * 24 * 3600 * 1000);
    saveDb();
  }
}, 250);
if (backgroundTimer.unref) backgroundTimer.unref();

async function handleRequest(req, res) {
  requestCount++;
  let url;
  try {
    url = new URL(req.url, 'http://localhost');
  } catch (e) {
    return sendError(res, 400, 'Bad request.');
  }
  try {
    if (requestOrigin(req).startsWith('https://'))
      res.setHeader('Strict-Transport-Security',
        'max-age=31536000; includeSubDomains');
    if (url.pathname.startsWith('/api/') ||
        url.pathname.startsWith('/oauth/') ||
        url.pathname.startsWith('/scim/')) {
      res.setHeader('Cache-Control',
        'no-store, no-cache, must-revalidate');
      res.setHeader('Pragma', 'no-cache');
      res.setHeader('Expires', '0');
    }
  } catch (e) {}
  // Swarm Shield gate on every path except health: blocked
  // addresses get nothing, per IP and per route buckets stop
  // floods before routing, uploads, webhooks, SSE, OAuth and
  // SCIM included. Load test token from this machine skips.
  if (url.pathname !== '/api/health' &&
      shieldBlockedIp(clientIp(req)) && !loadtestOk(req)) {
    swarmBlockedHits++;
    res.setHeader('Retry-After', '60');
    return sendError(res, 429,
      'Too many attempts. Try again later.');
  }
  if (!loadtestOk(req)) {
    const ip = clientIp(req);
    const routeKey = url.pathname.split('/').slice(0, 3).join('/');
    if (!rateAllow('ip:' + ip, 6000, 60, req) ||
        !rateAllow('route:' + req.method + ':' + routeKey,
          120000, 60, req)) {
      res.setHeader('Retry-After', '60');
      return sendError(res, 429,
        'Too many attempts. Try again later.');
    }
  }
  try {
    if (url.pathname === '/.well-known/openid-configuration' ||
        url.pathname.startsWith('/oauth/')) {
      await handleOAuthProvider(req, res, url);
    } else if (url.pathname.startsWith('/api/')) {
      await handleApi(req, res, url);
    } else if (url.pathname === '/scim/v2' ||
        url.pathname.startsWith('/scim/v2/')) {
      await handleScim(req, res, url,
        url.pathname.slice('/scim/v2'.length) || '/');
    } else {
      serveStatic(req, res, url.pathname, url.search);
    }
  } catch (err) {
    if (!res.headersSent) {
      sendError(res, err.status || 500,
        err.status === 413 ? 'Payload too large.' : 'Server error.');
    } else {
      try { res.end(); } catch (e) {}
    }
  }
}
const server = http.createServer((req, res) => {
  requestContext.run(
    { ip: clientIp(req), loadtest: loadtestOk(req) },
    () => { handleRequest(req, res); });
});
server.on('upgrade', handleCallRelayUpgrade);

if (require.main === module) {
  oauthEnsureProvider();
  saveDb();
  startSwarmShield();
  startHackoTurn(() => {
    server.listen(PORT, HOST, () => {
      console.log('Hacko running at http://localhost:' + PORT);
      console.log('Swarm Shield protection on.');
    });
  });
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.on(signal, () => {
      stopSwarmShield();
      stopHackoTurn();
      try {
        saveDb();
        if (sql) {
          sql.exec('PRAGMA wal_checkpoint(TRUNCATE)');
          sql.close();
        }
        if (mysql) mysql.close();
      } catch (e) {}
      process.exit(0);
    });
  }
}

module.exports = { server };
