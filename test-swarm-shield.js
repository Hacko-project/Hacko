// Swarm Shield vendoring and wiring tests. Checks the whole repo
// is in swarm-shield with its licence, no secrets or binaries
// shipped, and the Node server autostart path: on with no binary
// still serves Hacko, on with a binary health checks it and
// reports it in /api/health. The binary here is a small stand in
// that answers /healthz, because this machine may have no Go.
// The real Go build and go test run where Go is installed:
// npm run build:swarm and npm run test:swarm-go.
const { spawn, execFileSync } = require('child_process');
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

function walk(dir, out) {
  for (const name of fs.readdirSync(dir)) {
    const p = path.join(dir, name);
    if (fs.statSync(p).isDirectory()) walk(p, out);
    else out.push(p);
  }
  return out;
}

async function startHacko(port, extraEnv) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-swarm-'));
  const env = Object.assign({}, process.env, {
    PORT: String(port),
    HOST: '127.0.0.1',
    DATA_FILE: path.join(tmp, 'data.db'),
    UPLOAD_DIR: path.join(tmp, 'uploads'),
    HACKO_TURN_AUTOSTART: '0'
  }, extraEnv);
  const child = spawn(process.execPath, ['server.js'],
    { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  child.stdout.on('data', d => { log += d; });
  child.stderr.on('data', d => { log += d; });
  for (let i = 0; i < 50; i++) {
    try {
      const res = await fetch('http://127.0.0.1:' + port + '/api/health');
      if (res.ok) return { child, log: () => log, health: await res.json() };
    } catch (e) {}
    await sleep(200);
  }
  child.kill('SIGKILL');
  throw new Error('Hacko did not start. Log: ' + log);
}

(async () => {
  const files = walk(path.join(root, 'swarm-shield'), []);
  check('core vendored', files.length >= 43);
  check('licence kept',
    fs.existsSync(path.join(root, 'swarm-shield', 'LICENSE')));
  check('go app present', fs.existsSync(path.join(app, 'main.go')) &&
    fs.existsSync(path.join(app, 'go.mod')));
  check('no deploy, docker or dashboard stuff',
    !fs.existsSync(path.join(app, 'deploy')) &&
    !fs.existsSync(path.join(app, 'Dockerfile')) &&
    !fs.existsSync(path.join(app, 'scripts')));
  check('consensus, metrics and storage restored',
    fs.existsSync(path.join(app, 'internal', 'swarm', 'engine.go')) &&
    fs.existsSync(path.join(app, 'internal', 'swarm', 'gossip.go')) &&
    fs.existsSync(path.join(app, 'internal', 'swarm', 'reputation.go')) &&
    fs.existsSync(path.join(app, 'internal', 'metrics', 'metrics.go')) &&
    fs.existsSync(path.join(app, 'internal', 'storage', 'storage.go')));
  check('policies present',
    fs.existsSync(path.join(app, 'policies', 'ratelimits.swarm')));
  const bad = files.filter(f => {
    const base = path.basename(f);
    return base === '.env' || base.endsWith('.key') ||
      base.endsWith('.pem') || base === 'swarm-shield-bin' ||
      f.includes(path.sep + 'secrets' + path.sep) ||
      f.includes('node_modules');
  });
  check('no .env, secrets, keys or binaries shipped', bad.length === 0);
  const goMod = fs.readFileSync(path.join(app, 'go.mod'), 'utf8');
  check('no prometheus or postgres deps',
    !/prometheus|pgx/.test(goMod));
  execFileSync('bash', ['-n', path.join(root, 'scripts',
    'start-swarm-shield.sh')]);
  execFileSync('bash', ['-n', path.join(root, 'scripts',
    'boot-actions.sh')]);
  check('start and boot scripts parse', true);

  // On, but no binary: Hacko still serves, health says off.
  let run = await startHacko(18741, {
    HACKO_SWARM_SHIELD: '1',
    HACKO_SWARM_SHIELD_BIN: path.join(os.tmpdir(), 'no-such-bin'),
    HACKO_SWARM_SHIELD_PORT: '18081'
  });
  check('hacko serves with swarm on and no binary',
    run.health.ok === true);
  check('protection on by default, go service off',
    run.health.swarmShield && run.health.swarmShield.on === true &&
    run.health.swarmShield.goService === 0);
  check('plain log about missing binary',
    run.log().includes('Swarm Shield: on, but no binary'));
  run.child.kill('SIGTERM');
  await sleep(300);

  // On with a stand in binary: autostart, health check, report.
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'swarm-bin-'));
  const fake = path.join(tmp, 'swarm-shield-bin');
  fs.writeFileSync(fake, '#!' + process.execPath + '\n' +
    "require('http').createServer((req,res)=>{res.end('ok')})" +
    ".listen(process.env.PORT, process.env.HOST);\n");
  fs.chmodSync(fake, 0o755);
  run = await startHacko(18742, {
    HACKO_SWARM_SHIELD: '1',
    HACKO_SWARM_SHIELD_BIN: fake,
    HACKO_SWARM_SHIELD_PORT: '18082'
  });
  let health = run.health;
  for (let i = 0; i < 25 && !(health.swarmShield &&
      health.swarmShield.goService); i++) {
    await sleep(200);
    health = await (await fetch(
      'http://127.0.0.1:18742/api/health')).json();
  }
  check('go service autostart health checked and reported',
    health.swarmShield && health.swarmShield.on === true &&
    health.swarmShield.goService === 18082);
  run.child.kill('SIGTERM');
  await sleep(500);
  let swarmGone = false;
  try { await fetch('http://127.0.0.1:18082/healthz'); }
  catch (e) { swarmGone = true; }
  check('swarm stops with hacko', swarmGone);

  // Adaptive tightening is refusal based: legit signups alone
  // never tighten, even with the busy threshold at 1. Only a
  // flood of refused requests moves the level to busy.
  run = await startHacko(18743, {
    HACKO_SHIELD_BUSY: '1', HACKO_SHIELD_OVERLOAD: '100000'
  });
  const home = await fetch('http://127.0.0.1:18743/');
  await home.text();
  const csrf = (home.headers.getSetCookie() || [])
    .map(c => c.split(';')[0])
    .find(c => c.startsWith('hacko_csrf='));
  let lastStatus = 0;
  for (let i = 0; i < 6; i++) {
    const res = await fetch('http://127.0.0.1:18743/api/signup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json',
        Origin: 'http://127.0.0.1:18743',
        Cookie: csrf, 'X-CSRF-Token': csrf.split('=')[1] },
      body: JSON.stringify({ username: 'shield' + i,
        displayName: 'Shield ' + i, password: 'password123' })
    });
    lastStatus = res.status;
    await res.text();
  }
  check('legit signups do not tighten limits',
    lastStatus === 200 || lastStatus === 201);
  let healthNow = await (await fetch(
    'http://127.0.0.1:18743/api/health')).json();
  check('health stays normal on legit traffic',
    healthNow.swarmShield.level === 'normal');
  // Flood past the signup bucket: refusals pile up and the
  // level moves to busy.
  for (let i = 6; i < 30; i++) {
    const res = await fetch('http://127.0.0.1:18743/api/signup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json',
        Origin: 'http://127.0.0.1:18743',
        Cookie: csrf, 'X-CSRF-Token': csrf.split('=')[1] },
      body: JSON.stringify({ username: 'shield' + i,
        displayName: 'Shield ' + i, password: 'password123' })
    });
    lastStatus = res.status;
    await res.text();
  }
  check('signup flood refused', lastStatus === 429);
  healthNow = await (await fetch(
    'http://127.0.0.1:18743/api/health')).json();
  check('health reports busy level under flood',
    healthNow.swarmShield.level === 'busy' ||
    healthNow.swarmShield.level === 'overload');
  check('health counts refused requests',
    healthNow.swarmShield.refused > 0);
  run.child.kill('SIGTERM');
  await sleep(300);


  // Real Go service, when Go is here: Hacko reports signup
  // abuse, reputation drops, the address gets blocked in
  // Hacko, and a different address still signs up. Node and
  // C++ both, same path Actions uses.
  const goBin = ['/tmp/go/bin/go', 'go'].find(g => {
    try { execFileSync(g, ['version'], { stdio: 'ignore' });
      return true; } catch (e) { return false; }
  });
  async function csrfFor(port, ip) {
    const home = await fetch('http://127.0.0.1:' + port + '/',
      { headers: { 'X-Forwarded-For': ip } });
    await home.text();
    return (home.headers.getSetCookie() || [])
      .map(c => c.split(';')[0])
      .find(c => c.startsWith('hacko_csrf='));
  }
  async function signup(port, ip, name, csrf) {
    const res = await fetch('http://127.0.0.1:' + port +
      '/api/signup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json',
          Origin: 'http://127.0.0.1:' + port,
          'X-Forwarded-For': ip, Cookie: csrf,
          'X-CSRF-Token': csrf.split('=')[1] },
        body: JSON.stringify({ username: name,
          displayName: name, password: 'password123' })
      });
    await res.text();
    return res.status;
  }
  async function abuseBlocks(port, label) {
    const badIp = '198.51.100.30';
    const csrf = await csrfFor(port, badIp);
    let status = 0;
    // 10 signups pass the bucket, then refusals report abuse.
    for (let i = 0; i < 16; i++) {
      status = await signup(port, badIp, label + i, csrf);
      await sleep(260);
    }
    check(label + ': signup flood refused', status === 429);
    let blocked = 0;
    for (let i = 0; i < 25 && !blocked; i++) {
      const h = await (await fetch(
        'http://127.0.0.1:' + port + '/api/health')).json();
      blocked = h.swarmShield && h.swarmShield.blocked;
      if (!blocked) await sleep(300);
    }
    check(label + ': go reputation block read back by hacko',
      blocked >= 1);
    const meBad = await fetch('http://127.0.0.1:' + port +
      '/api/me', { headers: { 'X-Forwarded-For': badIp } });
    await meBad.text();
    check(label + ': blocked address refused', meBad.status === 429);
    const goodIp = '198.51.100.31';
    const goodCsrf = await csrfFor(port, goodIp);
    const good = await signup(port, goodIp, label + 'good', goodCsrf);
    check(label + ': other address still signs up',
      good === 200 || good === 201);
  }
  if (goBin) {
    const goTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'swarm-go-'));
    const realBin = path.join(goTmp, 'swarm-shield-bin');
    execFileSync(goBin, ['build', '-o', realBin, '.'], {
      cwd: app,
      env: Object.assign({}, process.env, {
        GOCACHE: path.join(os.homedir(), '.cache', 'go-build'),
        GOPATH: path.join(os.homedir(), '.cache', 'gopath'),
        TMPDIR: goTmp
      })
    });
    run = await startHacko(18744, {
      HACKO_SWARM_SHIELD: '1',
      HACKO_SWARM_SHIELD_BIN: realBin,
      HACKO_SWARM_SHIELD_PORT: '18084'
    });
    await abuseBlocks(18744, 'node');
    run.child.kill('SIGTERM');
    await sleep(500);

    // C++ with the Go service already running beside it, the
    // Actions shape: secret shared, Hacko polls and reports.
    const swarmChild = spawn(realBin, [], {
      cwd: app,
      env: Object.assign({}, process.env, {
        HOST: '127.0.0.1', PORT: '18085',
        HACKO_SHIELD_SECRET: 'test-shared-secret',
        CONSENSUS_ENABLED: 'true'
      }),
      stdio: ['ignore', 'pipe', 'pipe']
    });
    const cppTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-cpp-'));
    fs.mkdirSync(path.join(cppTmp, 'uploads'));
    const cpp = spawn(path.join(root, 'hacko-server'), [], {
      cwd: root,
      env: Object.assign({}, process.env, {
        PORT: '18745', HOST: '127.0.0.1',
        DATA_FILE: path.join(cppTmp, 'data.db'),
        UPLOAD_DIR: path.join(cppTmp, 'uploads'),
        HACKO_TURN_AUTOSTART: '0',
        HACKO_SWARM_SHIELD: '1',
        HACKO_SWARM_SHIELD_PORT: '18085',
        HACKO_SHIELD_SECRET: 'test-shared-secret'
      }),
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let cppLog = '';
    cpp.stdout.on('data', d => { cppLog += d; });
    cpp.stderr.on('data', d => { cppLog += d; });
    let cppHealth = null;
    for (let i = 0; i < 50 && !cppHealth; i++) {
      try {
        const res = await fetch('http://127.0.0.1:18745/api/health');
        if (res.ok) cppHealth = await res.json();
      } catch (e) {}
      if (!cppHealth) await sleep(200);
    }
    check('cpp serves with swarm beside it', !!cppHealth);
    if (cppHealth) await abuseBlocks(18745, 'cpp');
    cpp.kill('SIGTERM');
    swarmChild.kill('SIGTERM');
    await sleep(500);
  } else {
    console.log('skip - no Go here, real go path not run');
  }

  console.log(passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
