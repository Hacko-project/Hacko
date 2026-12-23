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

  // Adaptive tightening: busy threshold at 1 hit halves the
  // signup limit from 10 to 5, so the 6th signup is refused.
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
  check('busy load halves signup limit, 6th refused',
    lastStatus === 429);
  const busyHealth = await (await fetch(
    'http://127.0.0.1:18743/api/health')).json();
  check('health reports busy level',
    busyHealth.swarmShield.level === 'busy');
  run.child.kill('SIGTERM');
  await sleep(300);

  console.log(passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
