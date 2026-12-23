// Swarm Shield gossip between two real servers, end to end.
// Builds the real Go binary, starts A and B peered with each
// other on one shared secret, a third server C on a wrong
// secret, and Hacko wired to B. Proves: abuse on A blocks on
// A, gossip blocks the same address on B with no local abuse,
// Hacko on B refuses it while another address signs up, bad
// signature and wrong secret gossip are refused, decay on A
// unblocks both through gossip (B's own decay is set to an
// hour, so only gossip can lift its block), B down then back
// resyncs a block it missed and later the unblock, and normal
// traffic is never scored. Secrets are made per run.
// Needs Go: uses /tmp/go/bin/go or go on PATH, skips plainly
// without it. Run: npm run test:gossip
const { spawn, execFileSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

let passed = 0, failed = 0;
function check(name, cond) {
  if (cond) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
const root = __dirname;
const app = path.join(root, 'swarm-shield', 'swarm-shield');
const A = 18091, B = 18092, C = 18093, HACKO = 18746;
const secret = crypto.randomBytes(32).toString('hex');
const hackoSecret = crypto.randomBytes(32).toString('hex');
const children = [];

function startShield(port, peerId, peerPort, opts) {
  const env = Object.assign({}, process.env, {
    HOST: '127.0.0.1', PORT: String(port),
    CONSENSUS_ENABLED: 'true',
    CONSENSUS_SECRET: secret,
    CONSENSUS_PEER_ID: peerId,
    CONSENSUS_PEERS: peerPort ?
      peerId === 'a' ? 'b@http://127.0.0.1:' + peerPort :
        'a@http://127.0.0.1:' + peerPort : '',
    CONSENSUS_GOSSIP_INTERVAL: '300ms',
    CONSENSUS_ANTI_ENTROPY_INTERVAL: '700ms',
    CONSENSUS_DECAY_INTERVAL: '2s',
    CONSENSUS_DECAY_RATE: '0.5',
    HACKO_SHIELD_SECRET: hackoSecret,
    JWT_SECRET: crypto.randomBytes(32).toString('hex')
  }, opts || {});
  const child = spawn(binPath, [], { cwd: app, env,
    stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  child.stdout.on('data', d => { log += d; });
  child.stderr.on('data', d => { log += d; });
  child.log = () => log;
  children.push(child);
  return child;
}
let binPath = '';
async function waitHealth(port, label) {
  for (let i = 0; i < 75; i++) {
    try {
      const r = await fetch('http://127.0.0.1:' + port + '/healthz');
      if (r.ok) { await r.text(); return true; }
    } catch (e) {}
    await sleep(200);
  }
  console.log('no health from ' + label + ' on ' + port);
  return false;
}
async function abuse(port, ip, weight) {
  const r = await fetch('http://127.0.0.1:' + port +
    '/api/hacko/abuse', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json',
        'X-Hacko-Shield-Secret': hackoSecret },
      body: JSON.stringify({ ip, kind: 'gossip-test',
        weight: weight || 1 })
    });
  const j = await r.json().catch(() => ({}));
  return { status: r.status, blocked: !!j.blocked, score: j.score };
}
async function shieldCheck(port, ip) {
  const r = await fetch('http://127.0.0.1:' + port +
    '/api/hacko/check?ip=' + ip,
    { headers: { 'X-Hacko-Shield-Secret': hackoSecret } });
  return r.json().catch(() => ({}));
}
async function waitBlocked(port, ip, want, timeoutMs, label) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const j = await shieldCheck(port, ip);
    if (!!j.blocked === want) return Date.now() - start;
    await sleep(200);
  }
  console.log('timeout waiting ' + label + ' blocked=' + want +
    ' on ' + port + ' for ' + ip);
  return -1;
}
async function csrfFor(ip) {
  const home = await fetch('http://127.0.0.1:' + HACKO + '/',
    { headers: { 'X-Forwarded-For': ip } });
  await home.text();
  return (home.headers.getSetCookie() || [])
    .map(c => c.split(';')[0])
    .find(c => c.startsWith('hacko_csrf='));
}
async function signup(ip, name) {
  const csrf = await csrfFor(ip);
  const r = await fetch('http://127.0.0.1:' + HACKO +
    '/api/signup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json',
        Origin: 'http://127.0.0.1:' + HACKO,
        'X-Forwarded-For': ip, Cookie: csrf,
        'X-CSRF-Token': csrf.split('=')[1] },
      body: JSON.stringify({ username: name,
        displayName: name, password: 'password123' })
    });
  await r.text();
  return r.status;
}

(async () => {
  const goBin = ['/tmp/go/bin/go', 'go'].find(g => {
    try { execFileSync(g, ['version'], { stdio: 'ignore' });
      return true; } catch (e) { return false; }
  });
  if (!goBin) {
    console.log('skip - no Go here, gossip test not run');
    console.log('0 passed, 0 failed');
    return;
  }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gossip-'));
  binPath = path.join(tmp, 'swarm-shield-bin');
  const buildStart = Date.now();
  execFileSync(goBin, ['build', '-o', binPath, '.'], {
    cwd: app,
    env: Object.assign({}, process.env, {
      GOCACHE: path.join(os.homedir(), '.cache', 'go-build'),
      GOPATH: path.join(os.homedir(), '.cache', 'gopath'),
      TMPDIR: tmp
    })
  });
  console.log('built real Go binary in ' +
    (Date.now() - buildStart) + 'ms');

  // A decays in 2s steps. B decay is an hour, so a block
  // lifting on B can only have come through gossip.
  let a = startShield(A, 'a', B);
  let b = startShield(B, 'b', A,
    { CONSENSUS_DECAY_INTERVAL: '1h' });
  check('shield A up', await waitHealth(A, 'A'));
  check('shield B up', await waitHealth(B, 'B'));

  // Hacko wired to B only.
  const hackoTmp = fs.mkdtempSync(
    path.join(os.tmpdir(), 'hacko-gossip-'));
  const hacko = spawn(process.execPath, ['server.js'], {
    cwd: root,
    env: Object.assign({}, process.env, {
      PORT: String(HACKO), HOST: '127.0.0.1',
      DATA_FILE: path.join(hackoTmp, 'data.db'),
      UPLOAD_DIR: path.join(hackoTmp, 'uploads'),
      HACKO_TURN_AUTOSTART: '0',
      HACKO_SWARM_SHIELD_URL: 'http://127.0.0.1:' + B,
      HACKO_SHIELD_SECRET: hackoSecret
    }),
    stdio: ['ignore', 'pipe', 'pipe']
  });
  children.push(hacko);
  let hackoUp = false;
  for (let i = 0; i < 75 && !hackoUp; i++) {
    try {
      const r = await fetch(
        'http://127.0.0.1:' + HACKO + '/api/health');
      hackoUp = r.ok; await r.text();
    } catch (e) {}
    if (!hackoUp) await sleep(200);
  }
  check('hacko up wired to B', hackoUp);

  // Normal traffic first: good address signs up, never scored.
  const goodIp = '198.51.100.60';
  const goodStatus = await signup(goodIp, 'gossipgood');
  check('normal signup works', goodStatus === 200 ||
    goodStatus === 201);
  const goodCheck = await shieldCheck(B, goodIp);
  check('normal traffic never scored or blocked',
    goodCheck.blocked === false && goodCheck.score === 1);

  // 1 and 2: abuse on A blocks on A, gossip blocks on B.
  const badIp = '198.51.100.61';
  let last = {};
  for (let i = 0; i < 4; i++) last = await abuse(A, badIp);
  check('abuse on A blocks on A', last.blocked === true);
  const gossipMs = await waitBlocked(B, badIp, true, 10000,
    'gossip block');
  check('gossip blocks same address on B, no local abuse (' +
    gossipMs + 'ms)', gossipMs >= 0);
  const bStats = await (await fetch(
    'http://127.0.0.1:' + B + '/api/stats')).json();
  check('B took no local abuse reports',
    bStats.hackoReports === 0);

  // 3: Hacko on B refuses it, other address fine.
  let hackoBlocked = false;
  for (let i = 0; i < 25 && !hackoBlocked; i++) {
    const h = await (await fetch(
      'http://127.0.0.1:' + HACKO + '/api/health')).json();
    hackoBlocked = h.swarmShield && h.swarmShield.blocked >= 1;
    if (!hackoBlocked) await sleep(300);
  }
  check('hacko read gossip block from B', hackoBlocked);
  const meBad = await fetch('http://127.0.0.1:' + HACKO +
    '/api/me', { headers: { 'X-Forwarded-For': badIp } });
  await meBad.text();
  check('hacko refuses gossip-blocked address',
    meBad.status === 429);
  const otherStatus = await signup('198.51.100.62', 'gossipother');
  check('other address still signs up on hacko',
    otherStatus === 200 || otherStatus === 201);

  // 4: bad signature refused, wrong secret server refused.
  const forged = await fetch('http://127.0.0.1:' + B +
    '/api/consensus/gossip', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ip: '198.51.100.63', score: 0.1, blocked: true,
        timestamp: new Date().toISOString(), peerId: 'a',
        origin: 'a', originTs: new Date().toISOString(),
        signature: Buffer.from('not-a-signature').toString('base64')
      })
    });
  await forged.text();
  check('bad signature gossip refused', forged.status === 403);
  check('bad signature blocked nobody',
    (await shieldCheck(B, '198.51.100.63')).blocked === false);

  const c = startShield(C, 'c', B, {
    CONSENSUS_SECRET: crypto.randomBytes(32).toString('hex'),
    CONSENSUS_PEERS: 'b@http://127.0.0.1:' + B
  });
  check('wrong-secret shield C up', await waitHealth(C, 'C'));
  const cIp = '198.51.100.64';
  for (let i = 0; i < 4; i++) await abuse(C, cIp);
  check('abuse blocks on wrong-secret C itself',
    (await shieldCheck(C, cIp)).blocked === true);
  await sleep(2500);
  check('wrong secret gossip does not block on B',
    (await shieldCheck(B, cIp)).blocked === false);
  c.kill('SIGTERM');

  // 5: decay on A unblocks A, gossip unblocks B.
  const decayAMs = await waitBlocked(A, badIp, false, 20000,
    'decay unblock A');
  check('decay unblocks on A (' + decayAMs + 'ms)',
    decayAMs >= 0);
  const decayBMs = await waitBlocked(B, badIp, false, 20000,
    'gossip unblock B');
  check('gossip carries unblock to B (' + decayBMs + 'ms)',
    decayBMs >= 0);

  // 6: B down, block happens on A, B back resyncs it, then
  // decay on A lifts it on both. Weight 5 gives A a deeper
  // block so decay does not lift it before B is back.
  b.kill('SIGTERM');
  await sleep(800);
  const downIp = '198.51.100.65';
  await abuse(A, downIp, 5);
  last = await abuse(A, downIp, 5);
  check('block on A while B down', last.blocked === true);
  await sleep(1500);
  b = startShield(B, 'b', A, { CONSENSUS_DECAY_INTERVAL: '1h' });
  check('shield B back up', await waitHealth(B, 'B again'));
  const resyncMs = await waitBlocked(B, downIp, true, 25000,
    'resync block');
  check('peer back resyncs missed block (' + resyncMs + 'ms)',
    resyncMs >= 0);
  const liftAMs = await waitBlocked(A, downIp, false, 30000,
    'decay unblock A after resync');
  check('no stale permanent block on A (' + liftAMs + 'ms)',
    liftAMs >= 0);
  const liftBMs = await waitBlocked(B, downIp, false, 30000,
    'gossip unblock B after resync');
  check('no stale permanent block on B (' + liftBMs + 'ms)',
    liftBMs >= 0);

  // Normal traffic still fine at the end.
  const endGood = await shieldCheck(B, goodIp);
  check('normal address still clean at end',
    endGood.blocked === false && endGood.score === 1);

  for (const child of children) {
    try { child.kill('SIGTERM'); } catch (e) {}
  }
  await sleep(600);
  console.log(passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
})().catch(async e => {
  console.error(e);
  for (const child of children) {
    try { child.kill('SIGKILL'); } catch (err) {}
  }
  process.exit(1);
});
