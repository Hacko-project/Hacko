// Admin password reset tests: one time code, hash only in SQL,
// user sets own password, old sessions revoked.
// Runs Node and C++ on SQLite, including a restart with a live
// code. Set HACKO_TEST_MYSQL_HOST (plus PORT/USER/PASSWORD/
// DATABASE, empty database) to also run both on MySQL and cross
// backends on the same database: code made by one, used on other.
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

let passed = 0;
let failed = 0;
function check(name, condition) {
  if (condition) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}

function makeClient(base) {
  const jar = {};
  async function call(method, route, body) {
    const headers = { 'Content-Type': 'application/json' };
    const cookie = Object.entries(jar).map(([k, v]) => k + '=' + v).join('; ');
    if (cookie) headers.Cookie = cookie;
    if (method !== 'GET' && jar.hacko_csrf)
      headers['X-CSRF-Token'] = jar.hacko_csrf;
    const res = await fetch(base + route, {
      method, headers,
      body: body ? JSON.stringify(body) : undefined
    });
    const setCookies = typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : [res.headers.get('set-cookie')].filter(Boolean);
    for (const sc of setCookies) {
      const pair = sc.split(';')[0];
      const eq = pair.indexOf('=');
      if (eq > 0) {
        const name = pair.slice(0, eq).trim();
        const value = pair.slice(eq + 1).trim();
        if (value) jar[name] = value; else delete jar[name];
      }
    }
    const text = await res.text();
    let data = {};
    try { data = JSON.parse(text); } catch (e) {}
    return { status: res.status, data, text };
  }
  return { jar, call };
}

function waitForServer(base, proc) {
  return new Promise((resolve, reject) => {
    let tries = 0;
    const attempt = async () => {
      if (proc.exitCode !== null)
        return reject(new Error('server exited ' + proc.exitCode));
      try {
        await fetch(base + '/');
        resolve();
      } catch (e) {
        if (++tries > 300) reject(new Error('server did not start'));
        else setTimeout(attempt, 150);
      }
    };
    attempt();
  });
}

async function startServer(command, args, port, env) {
  const base = 'http://127.0.0.1:' + port;
  const proc = spawn(command, args, {
    cwd: __dirname,
    env: Object.assign({}, process.env, { PORT: String(port) }, env),
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let log = '';
  proc.stdout.on('data', d => { log += d; });
  proc.stderr.on('data', d => { log += d; });
  await waitForServer(base, proc);
  return { base, proc, log: () => log };
}
async function stopServer(server) {
  server.proc.kill('SIGTERM');
  await new Promise(r => setTimeout(r, 300));
  try { server.proc.kill('SIGKILL'); } catch (e) {}
}

async function signup(base, username, password) {
  const client = makeClient(base);
  await client.call('GET', '/');
  const res = await client.call('POST', '/api/signup', {
    username, password, displayName: username
  });
  return { client, res };
}
async function login(base, username, password) {
  const client = makeClient(base);
  await client.call('GET', '/');
  const res = await client.call('POST', '/api/login',
    { username, password });
  return { client, res };
}
async function consume(base, code, password) {
  const client = makeClient(base);
  await client.call('GET', '/');
  return client.call('POST', '/api/auth/password-reset',
    { code, password });
}

async function exercise(label, base) {
  const anon = makeClient(base);
  const page = await anon.call('GET', '/reset-password');
  check(label + ': reset page loads', page.status === 200 &&
    page.text.includes('Reset password') &&
    page.text.includes('/js/reset.js'));
  const js = await anon.call('GET', '/js/reset.js');
  check(label + ': reset.js loads', js.status === 200 &&
    js.text.includes('/api/auth/password-reset'));
  const css = await anon.call('GET', '/css/reset.css');
  check(label + ': reset.css loads', css.status === 200);
  const anonCreate = await anon.call('POST',
    '/api/admin/password-reset', { username: 'resetmember' });
  check(label + ': anon cannot create code', anonCreate.status === 401);

  const admin = await signup(base, 'resetadmin', 'resetadminpass');
  check(label + ': admin signs up', admin.res.status === 201);
  const member = await signup(base, 'resetmember', 'oldmemberpass');
  check(label + ': member signs up', member.res.status === 201);
  const memberId = member.res.data.me.id;

  const memberCreate = await member.client.call('POST',
    '/api/admin/password-reset', { userId: memberId });
  check(label + ': member cannot create code',
    memberCreate.status === 403);

  const missing = await admin.client.call('POST',
    '/api/admin/password-reset', { username: 'nosuchuser' });
  check(label + ': unknown user is 404', missing.status === 404);

  const before = Date.now();
  const first = await admin.client.call('POST',
    '/api/admin/password-reset', { username: 'resetmember' });
  check(label + ': admin creates code by username',
    first.status === 201 &&
    /^[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/
      .test(first.data.code || ''));
  check(label + ': link points at reset page',
    first.data.url === '/reset-password?code=' + first.data.code);
  check(label + ': code lasts about one hour',
    first.data.expiresAt > before + 55 * 60000 &&
    first.data.expiresAt < before + 65 * 60000);
  check(label + ': response has no password or hash',
    !/passHash|pass_hash|temporaryPassword|salt|codeHash/
      .test(first.text));

  const second = await admin.client.call('POST',
    '/api/admin/password-reset', { userId: memberId });
  check(label + ': admin creates code by user id',
    second.status === 201 && second.data.code !== first.data.code);

  const stale = await consume(base, first.data.code, 'newmemberpass');
  check(label + ': older code killed by newer code',
    stale.status === 401);
  const wrong = await consume(base, 'AAAA-AAAA-AAAA-AAAA',
    'newmemberpass');
  check(label + ': wrong code is 401', wrong.status === 401);
  const short = await consume(base, second.data.code, 'short');
  check(label + ': short password is 400', short.status === 400);

  const meBefore = await member.client.call('GET', '/api/me');
  check(label + ': member session works before reset',
    meBefore.status === 200);
  const used = await consume(base, second.data.code.toLowerCase(),
    'newmemberpass');
  check(label + ': code works once, case and dashes flexible',
    used.status === 200 && used.data.ok === true);
  const reuse = await consume(base, second.data.code, 'anothermemberpass');
  check(label + ': code cannot be reused', reuse.status === 401);

  const meAfter = await member.client.call('GET', '/api/me');
  check(label + ': old sessions revoked', meAfter.status === 401);
  const oldLogin = await login(base, 'resetmember', 'oldmemberpass');
  check(label + ': old password no longer works',
    oldLogin.res.status === 401);
  const newLogin = await login(base, 'resetmember', 'newmemberpass');
  check(label + ': new password works', newLogin.res.status === 200);

  const extras = await admin.client.call('GET',
    '/api/extras?kind=password_reset');
  check(label + ': generic extras cannot read reset rows',
    extras.status === 400);

  const audit = await admin.client.call('GET',
    '/api/admin/audit-stream');
  check(label + ': audit has create and use, without the code',
    audit.status === 200 &&
    audit.text.includes('password_reset_created') &&
    audit.text.includes('password_reset_used') &&
    !audit.text.includes(second.data.code) &&
    !audit.text.includes(second.data.code.replace(/-/g, '')));

  // Rate limit: 10 codes per target per hour. Two already made.
  let limited = false;
  for (let i = 0; i < 12 && !limited; i++) {
    const res = await admin.client.call('POST',
      '/api/admin/password-reset', { userId: memberId });
    if (res.status === 429) limited = true;
  }
  check(label + ': creating codes is rate limited', limited);
}

async function runExercise(label, command, args, port, env) {
  let server;
  try {
    server = await startServer(command, args, port, env);
    await exercise(label, server.base);
  } catch (e) {
    check(label + ': ran (' + e.message + ')', false);
    if (server) console.log(server.log().slice(-2000));
  } finally {
    if (server) await stopServer(server);
  }
}

// Code made before a restart still works after it: it is in SQL,
// not just in memory.
async function runRestart(label, command, args, port, env) {
  let server;
  try {
    server = await startServer(command, args, port, env);
    const admin = await signup(server.base, 'restartadmin',
      'restartadminpass');
    const member = await signup(server.base, 'restartmember',
      'restartoldpass');
    const made = await admin.client.call('POST',
      '/api/admin/password-reset',
      { userId: member.res.data.me.id });
    check(label + ': code created before restart',
      made.status === 201);
    await stopServer(server);
    server = await startServer(command, args, port, env);
    const used = await consume(server.base, made.data.code,
      'restartnewpass');
    check(label + ': code survives restart in SQL',
      used.status === 200);
    const relogin = await login(server.base, 'restartmember',
      'restartnewpass');
    check(label + ': login after restart reset',
      relogin.res.status === 200);
  } catch (e) {
    check(label + ': ran (' + e.message + ')', false);
    if (server) console.log(server.log().slice(-2000));
  } finally {
    if (server) await stopServer(server);
  }
}

// Same MySQL database, code made by one backend, used on the other.
async function runCross(env, port) {
  let server;
  try {
    server = await startServer('node', ['server.js'], port, env);
    const admin = await signup(server.base, 'crossadmin',
      'crossadminpass');
    const member = await signup(server.base, 'crossmember',
      'crossoldpass');
    const madeNode = await admin.client.call('POST',
      '/api/admin/password-reset',
      { userId: member.res.data.me.id });
    check('cross: node creates code on mysql', madeNode.status === 201);
    await stopServer(server);

    server = await startServer('./hacko-server', [], port, env);
    const usedCpp = await consume(server.base, madeNode.data.code,
      'crossnewpass');
    check('cross: cpp consumes node code', usedCpp.status === 200);
    const loginCpp = await login(server.base, 'crossmember',
      'crossnewpass');
    check('cross: cpp login with node reset password',
      loginCpp.res.status === 200);
    const adminCpp = await login(server.base, 'crossadmin',
      'crossadminpass');
    const madeCpp = await adminCpp.client.call('POST',
      '/api/admin/password-reset',
      { userId: member.res.data.me.id });
    check('cross: cpp creates code on mysql', madeCpp.status === 201);
    await stopServer(server);

    server = await startServer('node', ['server.js'], port, env);
    const usedNode = await consume(server.base, madeCpp.data.code,
      'crossfinalpass');
    check('cross: node consumes cpp code', usedNode.status === 200);
    const loginNode = await login(server.base, 'crossmember',
      'crossfinalpass');
    check('cross: node login with cpp reset password',
      loginNode.res.status === 200);
  } catch (e) {
    check('cross: ran (' + e.message + ')', false);
    if (server) console.log(server.log().slice(-2000));
  } finally {
    if (server) await stopServer(server);
  }
}

async function main() {
  const stamp = Date.now();
  const uploadDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-reset-up-'));
  const key = '0123456789abcdef'.repeat(4);
  await runExercise('node sqlite', 'node', ['server.js'], 3471, {
    DATA_FILE: path.join(os.tmpdir(), 'hacko-reset-node-' + stamp + '.db'),
    UPLOAD_DIR: uploadDir, HACKO_ENCRYPTION_KEY: key
  });
  await runRestart('node sqlite restart', 'node', ['server.js'], 3472, {
    DATA_FILE: path.join(os.tmpdir(),
      'hacko-reset-node-restart-' + stamp + '.db'),
    UPLOAD_DIR: uploadDir, HACKO_ENCRYPTION_KEY: key
  });

  if (fs.existsSync(path.join(__dirname, 'hacko-server'))) {
    await runExercise('cpp sqlite', './hacko-server', [], 3473, {
      DATA_FILE: path.join(os.tmpdir(), 'hacko-reset-cpp-' + stamp + '.db'),
      UPLOAD_DIR: uploadDir, HACKO_ENCRYPTION_KEY: key
    });
    await runRestart('cpp sqlite restart', './hacko-server', [], 3474, {
      DATA_FILE: path.join(os.tmpdir(),
        'hacko-reset-cpp-restart-' + stamp + '.db'),
      UPLOAD_DIR: uploadDir, HACKO_ENCRYPTION_KEY: key
    });
  } else {
    console.log('skip - cpp (no hacko-server binary, run make)');
  }

  if (process.env.HACKO_TEST_MYSQL_HOST) {
    const mysqlEnv = {
      HACKO_DB: 'mysql',
      HACKO_MYSQL_HOST: process.env.HACKO_TEST_MYSQL_HOST,
      HACKO_MYSQL_PORT: process.env.HACKO_TEST_MYSQL_PORT || '3306',
      HACKO_MYSQL_USER: process.env.HACKO_TEST_MYSQL_USER || 'hacko',
      HACKO_MYSQL_PASSWORD: process.env.HACKO_TEST_MYSQL_PASSWORD || '',
      HACKO_MYSQL_DATABASE:
        process.env.HACKO_TEST_MYSQL_DATABASE || 'hacko',
      UPLOAD_DIR: uploadDir, HACKO_ENCRYPTION_KEY: key
    };
    await runExercise('node mysql', 'node', ['server.js'], 3475,
      mysqlEnv);
    if (fs.existsSync(path.join(__dirname, 'hacko-server'))) {
      await runExercise('cpp mysql', './hacko-server', [], 3476,
        Object.assign({}, mysqlEnv, {
          HACKO_MYSQL_DATABASE: mysqlEnv.HACKO_MYSQL_DATABASE + '_cpp'
        }));
      await runCross(Object.assign({}, mysqlEnv, {
        HACKO_MYSQL_DATABASE: mysqlEnv.HACKO_MYSQL_DATABASE + '_cross'
      }), 3477);
    }
  } else {
    console.log('skip - mysql (set HACKO_TEST_MYSQL_HOST for live MySQL)');
  }

  console.log(passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}

main();
