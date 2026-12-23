// SQL viewer tests: admin-only read-only database browser at /sql.
// Runs the Node server and the C++ server on SQLite. Set
// HACKO_TEST_MYSQL_HOST (plus PORT/USER/PASSWORD/DATABASE) to also
// run both on live MySQL/MariaDB. Node uses DATABASE, C++ uses
// DATABASE_cpp; both must exist and be empty.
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
        if (++tries > 100) reject(new Error('server did not start'));
        else setTimeout(attempt, 150);
      }
    };
    attempt();
  });
}

async function exercise(label, base, engine) {
  const anon = makeClient(base);
  const page = await anon.call('GET', '/sql');
  check(label + ': /sql page loads',
    page.status === 200 && page.text.includes('SQL') &&
    page.text.includes('/js/sql.js'));
  const js = await anon.call('GET', '/js/sql.js');
  check(label + ': sql.js loads', js.status === 200 &&
    js.text.includes('/api/admin/sql'));
  const css = await anon.call('GET', '/css/sql.css');
  check(label + ': sql.css loads', css.status === 200);
  const anonApi = await anon.call('GET', '/api/admin/sql');
  check(label + ': anon API is 401', anonApi.status === 401);

  const admin = makeClient(base);
  await admin.call('GET', '/');
  const signup = await admin.call('POST', '/api/signup', {
    username: 'sqladmin', password: 'sqladminpass',
    displayName: 'SQL Admin'
  });
  check(label + ': admin signs up', signup.status === 201);

  const member = makeClient(base);
  await member.call('GET', '/');
  const memberSignup = await member.call('POST', '/api/signup', {
    username: 'sqlmember', password: 'sqlmemberpass',
    displayName: 'SQL Member'
  });
  check(label + ': member signs up', memberSignup.status === 201);
  const memberApi = await member.call('GET', '/api/admin/sql');
  check(label + ': member API is 403', memberApi.status === 403);
  const memberTable = await member.call(
    'GET', '/api/admin/sql/table?name=users');
  check(label + ': member table is 403', memberTable.status === 403);

  const list = await admin.call('GET', '/api/admin/sql');
  check(label + ': admin lists databases', list.status === 200 &&
    list.data.engine === engine &&
    Array.isArray(list.data.databases) &&
    list.data.databases.includes(list.data.database));
  const tables = (list.data.tables || []).map(t => t.name);
  check(label + ': tables include users and messages',
    tables.includes('users') && tables.includes('messages'));
  const usersEntry = (list.data.tables || [])
    .find(t => t.name === 'users');
  // Admin, member and the seeded bot account.
  check(label + ': users row count covers signups',
    !!usersEntry && usersEntry.rows >= 2);

  // Regression: a new person signing up must show in SQL straight
  // away, count and row, with no restart and no manual refresh.
  const countBefore = usersEntry ? usersEntry.rows : 0;
  const newPerson = makeClient(base);
  await newPerson.call('GET', '/');
  const newSignup = await newPerson.call('POST', '/api/signup', {
    username: 'sqlnewperson', password: 'sqlnewpersonpass',
    displayName: 'SQL New Person'
  });
  check(label + ': new person signs up', newSignup.status === 201);
  const listAfter = await admin.call('GET', '/api/admin/sql');
  const usersAfter = (listAfter.data.tables || [])
    .find(t => t.name === 'users');
  check(label + ': users count increments immediately after signup',
    !!usersAfter && usersAfter.rows === countBefore + 1);
  const usersTableAfter = await admin.call(
    'GET', '/api/admin/sql/table?name=users');
  check(label + ': users total increments immediately after signup',
    usersTableAfter.status === 200 &&
    usersTableAfter.data.total === countBefore + 1 &&
    usersTableAfter.data.rows.length ===
      Math.min(50, countBefore + 1));
  const afterCols = (usersTableAfter.data.columns || [])
    .map(c => c.name);
  const createdIdx = afterCols.indexOf('created');
  const encIdx = afterCols.indexOf('username_enc');
  const createdVals = (usersTableAfter.data.rows || [])
    .map(row => Number(row[createdIdx] || 0));
  check(label + ': newest user row is first in viewer',
    createdVals.length > 0 &&
    createdVals[0] === Math.max(...createdVals));
  check(label + ': new user row present with encrypted username',
    encIdx >= 0 && usersTableAfter.data.rows.length > 0 &&
    typeof usersTableAfter.data.rows[0][encIdx] === 'string' &&
    usersTableAfter.data.rows[0][encIdx] !== '[hidden]' &&
    !JSON.stringify(usersTableAfter.data.rows)
      .includes('sqlnewperson'));

  const users = await admin.call('GET', '/api/admin/sql/table?name=users');
  const colNames = (users.data.columns || []).map(c => c.name);
  check(label + ': users columns shown', users.status === 200 &&
    colNames.includes('username_enc') && colNames.includes('pass_hash'));
  check(label + ': users total matches rows', users.data.total >= 2 &&
    users.data.rows.length === Math.min(50, users.data.total));
  const flat = JSON.stringify(users.data.rows);
  check(label + ': username stored encrypted, not plaintext',
    !flat.includes('sqladmin') && !flat.includes('SQL Admin'));

  // Credential columns are redacted server-side: an admin session (or
  // a curl with an admin cookie) must not read password hashes or
  // salts out of the viewer. Column names stay, values do not.
  const cell = (view, colName, row) => {
    const idx = (view.data.columns || [])
      .findIndex(c => c.name === colName);
    return idx < 0 ? undefined : row[idx];
  };
  const allHidden = (view, colName) =>
    (view.data.columns || []).some(c => c.name === colName) &&
    view.data.rows.length > 0 &&
    view.data.rows.every(row => {
      const v = cell(view, colName, row);
      return v === null || v === '[hidden]';
    }) &&
    view.data.rows.some(row => cell(view, colName, row) === '[hidden]');
  check(label + ': pass_hash values redacted, not real hashes',
    allHidden(users, 'pass_hash'));
  check(label + ': salt values redacted, not real salts',
    allHidden(users, 'salt'));
  check(label + ': totp_secret_enc values redacted',
    allHidden(users, 'totp_secret_enc'));
  const blindIdx = colNames.includes('username_index')
    ? 'username_index' : 'username_idx';
  check(label + ': username blind index redacted',
    allHidden(users, blindIdx));
  // Harmless columns stay visible: the encrypted username is shown
  // as ciphertext (not plaintext, not hidden) and flags/counts show.
  check(label + ': username_enc shown encrypted, not hidden',
    users.data.rows.every(row => {
      const v = cell(users, 'username_enc', row);
      return typeof v === 'string' && v !== '[hidden]' &&
        !v.includes('sqladmin');
    }));
  check(label + ': totp_enabled flag still visible',
    users.data.rows.every(row =>
      cell(users, 'totp_enabled', row) !== '[hidden]'));
  if (colNames.includes('iterations')) {
    check(label + ': iterations still visible',
      users.data.rows.every(row =>
        cell(users, 'iterations', row) !== '[hidden]'));
  }

  const sessions = await admin.call(
    'GET', '/api/admin/sql/table?name=sessions');
  check(label + ': session token_hash values redacted',
    sessions.status === 200 && allHidden(sessions, 'token_hash'));
  check(label + ': session csrf_hash values redacted',
    sessions.status === 200 && allHidden(sessions, 'csrf_hash'));

  const channels = await admin.call(
    'GET', '/api/admin/sql/table?name=channels');
  const privateCol = (channels.data.columns || [])
    .some(c => c.name === 'is_private') ? 'is_private' : 'private';
  check(label + ': channel private flag still visible',
    channels.status === 200 &&
    channels.data.rows.every(row =>
      cell(channels, privateCol, row) !== '[hidden]'));

  // Generic key/value tables: secret-bearing keys hide their value
  // (meta wrapped_data_key/verifier, kv key_check), plain ones show.
  for (const kvTable of ['meta', 'kv']) {
    if (!tables.includes(kvTable)) continue;
    const kv = await admin.call(
      'GET', '/api/admin/sql/table?name=' + kvTable);
    const keyCol = (kv.data.columns || []).some(c => c.name === 'key')
      ? 'key' : 'k';
    const valCol = (kv.data.columns || []).some(c => c.name === 'value')
      ? 'value' : 'v';
    const secretKeys = ['wrapped_data_key', 'verifier', 'key_check'];
    const secretRows = (kv.data.rows || []).filter(row =>
      secretKeys.includes(cell(kv, keyCol, row)));
    check(label + ': ' + kvTable +
      ' secret key values redacted',
      kv.status === 200 && secretRows.length > 0 &&
      secretRows.every(row =>
        cell(kv, valCol, row) === '[hidden]'));
    const plainRows = (kv.data.rows || []).filter(row =>
      ['schema', 'schema_version', 'key_version']
        .includes(cell(kv, keyCol, row)));
    check(label + ': ' + kvTable + ' plain values still visible',
      plainRows.length > 0 &&
      plainRows.every(row => cell(kv, valCol, row) !== '[hidden]'));
  }

  const byDb = await admin.call('GET', '/api/admin/sql?db=' +
    encodeURIComponent(list.data.database));
  check(label + ': explicit db works', byDb.status === 200);
  const badDb = await admin.call('GET',
    '/api/admin/sql?db=' + encodeURIComponent('nope; DROP TABLE users'));
  check(label + ': bad db is 404', badDb.status === 404);
  const badTable = await admin.call('GET',
    '/api/admin/sql/table?name=' +
    encodeURIComponent('users; DROP TABLE users'));
  check(label + ': injection table name is 404', badTable.status === 404);
  const missing = await admin.call('GET',
    '/api/admin/sql/table?name=not_a_table');
  check(label + ': unknown table is 404', missing.status === 404);
  const post = await admin.call('POST', '/api/admin/sql', {});
  check(label + ': POST is read only 405', post.status === 405);

  // The table survived the injection attempts.
  const after = await admin.call('GET', '/api/admin/sql/table?name=users');
  check(label + ': users still there after injection attempts',
    after.status === 200 && after.data.total === users.data.total);
}

async function runServer(label, command, args, port, env, engine) {
  const base = 'http://127.0.0.1:' + port;
  const proc = spawn(command, args, {
    cwd: __dirname,
    env: Object.assign({}, process.env, { PORT: String(port) }, env),
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let log = '';
  proc.stdout.on('data', d => { log += d; });
  proc.stderr.on('data', d => { log += d; });
  try {
    await waitForServer(base, proc);
    await exercise(label, base, engine);
  } catch (e) {
    check(label + ': ran (' + e.message + ')', false);
    console.log(log.slice(-2000));
  } finally {
    proc.kill('SIGTERM');
    await new Promise(r => setTimeout(r, 300));
    try { proc.kill('SIGKILL'); } catch (e) {}
  }
}

async function main() {
  const stamp = Date.now();
  const uploadDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-sql-up-'));
  await runServer('node sqlite', 'node', ['server.js'], 3461, {
    DATA_FILE: path.join(os.tmpdir(), 'hacko-sql-node-' + stamp + '.db'),
    UPLOAD_DIR: uploadDir
  }, 'SQLite');

  if (fs.existsSync(path.join(__dirname, 'hacko-server'))) {
    await runServer('cpp sqlite', './hacko-server', [], 3462, {
      DATA_FILE: path.join(os.tmpdir(), 'hacko-sql-cpp-' + stamp + '.db'),
      UPLOAD_DIR: uploadDir
    }, 'SQLite');
  } else {
    console.log('skip - cpp sqlite (no hacko-server binary, run make)');
  }

  if (process.env.HACKO_TEST_MYSQL_HOST) {
    const mysqlEnv = {
      HACKO_DB: 'mysql',
      HACKO_MYSQL_HOST: process.env.HACKO_TEST_MYSQL_HOST,
      HACKO_MYSQL_PORT: process.env.HACKO_TEST_MYSQL_PORT || '3306',
      HACKO_MYSQL_USER: process.env.HACKO_TEST_MYSQL_USER || 'hacko',
      HACKO_MYSQL_PASSWORD: process.env.HACKO_TEST_MYSQL_PASSWORD || '',
      HACKO_MYSQL_DATABASE: process.env.HACKO_TEST_MYSQL_DATABASE || 'hacko',
      UPLOAD_DIR: uploadDir
    };
    await runServer('node mysql', 'node', ['server.js'], 3463,
      mysqlEnv, 'MySQL');
    if (fs.existsSync(path.join(__dirname, 'hacko-server'))) {
      await runServer('cpp mysql', './hacko-server', [], 3464,
        Object.assign({}, mysqlEnv, {
          HACKO_MYSQL_DATABASE: mysqlEnv.HACKO_MYSQL_DATABASE + '_cpp'
        }), 'MySQL');
    }
  } else {
    console.log('skip - mysql (set HACKO_TEST_MYSQL_HOST for live MySQL)');
  }

  console.log(passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}

main();
