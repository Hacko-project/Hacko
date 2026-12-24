// Load test checks. Builds the C++ tester, starts a server
// (C++ by default, HACKO_NODE=1 for Node), makes an admin, runs
// a real 25 user load test through the admin endpoint, checks
// signup, login, messages, voice frames and cleanup, and checks
// non admins and bad tokens get nothing.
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

function makeClient(base) {
  const jar = {};
  async function call(method, route, body, extraHeaders) {
    const headers = Object.assign(
      { 'Content-Type': 'application/json' }, extraHeaders || {});
    const cookie = Object.entries(jar)
      .map(([k, v]) => k + '=' + v).join('; ');
    if (cookie) headers.Cookie = cookie;
    if (method !== 'GET' && jar.hacko_csrf)
      headers['X-CSRF-Token'] = jar.hacko_csrf;
    const res = await fetch(base + route, {
      method, headers,
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    for (const sc of (res.headers.getSetCookie
        ? res.headers.getSetCookie() : [])) {
      const pair = sc.split(';')[0];
      const eq = pair.indexOf('=');
      if (eq > 0) jar[pair.slice(0, eq).trim()] = pair.slice(eq + 1).trim();
    }
    const text = await res.text();
    let data = {};
    try { data = JSON.parse(text); } catch (e) {}
    return { status: res.status, data };
  }
  return { jar, call };
}

async function main() {
  const useNode = process.env.HACKO_NODE === '1';
  execFileSync('g++', ['-O2', '-std=c++17', '-pthread', '-o',
    'tools/hacko-loadtest', 'tools/hacko-loadtest.cpp'],
    { stdio: 'inherit' });
  check('load tester builds', fs.existsSync('tools/hacko-loadtest'));

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-loadtest-'));
  const port = 17600 + Math.floor(Math.random() * 300);
  const env = Object.assign({}, process.env, {
    PORT: String(port), HOST: '127.0.0.1',
    DATA_FILE: path.join(dir, 'data.db'), HACKO_DATA_DIR: dir,
    PUBLIC_DIR: path.join(__dirname, 'public'),
    HACKO_SWARM_SHIELD: '0'
  });
  const server = spawn(useNode ? 'node' : './hacko-server',
    useNode ? ['server.js'] : [],
    { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let serverLog = '';
  server.stdout.on('data', d => { serverLog += d; });
  server.stderr.on('data', d => { serverLog += d; });
  const base = 'http://127.0.0.1:' + port;
  try {
    for (let i = 0; i < 80; i++) {
      try { const r = await fetch(base + '/api/health'); if (r.ok) break; }
      catch (e) {}
      await sleep(150);
    }
    const admin = makeClient(base);
    await admin.call('GET', '/');
    const su = await admin.call('POST', '/api/signup', {
      username: 'loadadmin', displayName: 'Load Admin',
      email: 'loadadmin@example.com', password: 'password123'
    });
    check('admin signed up first', su.status === 201 || su.status === 200);

    const member = makeClient(base);
    await member.call('GET', '/');
    await member.call('POST', '/api/signup', {
      username: 'plainmember', displayName: 'Plain',
      email: 'plain@example.com', password: 'password123'
    });
    const memberStatus = await member.call('GET', '/api/admin/loadtest');
    check('non admin cannot see load test', memberStatus.status === 403);
    const memberStart = await member.call('POST',
      '/api/admin/loadtest/start', { users: 5, duration: 5 });
    check('non admin cannot start load test', memberStart.status === 403);
    const anon = makeClient(base);
    const anonStart = await anon.call('POST',
      '/api/admin/loadtest/start', { users: 5, duration: 5 });
    check('logged out cannot start load test', anonStart.status === 401);

    const bigNoConfirm = await admin.call('POST',
      '/api/admin/loadtest/start', { users: 30000, duration: 5 });
    check('30000 needs confirm first', bigNoConfirm.status === 400);

    const start = await admin.call('POST', '/api/admin/loadtest/start', {
      users: 25, duration: 8, voice: 8, ramp: 50, msgRate: 12
    });
    check('admin starts load test', start.status === 200 &&
      start.data.running === true && !!start.data.runId);
    check('token never sent to page',
      !JSON.stringify(start.data).match(/[a-f0-9]{64}/));
    const runId = start.data.runId;

    // Bad token gets normal rate limits, not the exemption: a
    // signup flood with a fake token hits the signup limit.
    let limited = false;
    for (let i = 0; i < 14 && !limited; i++) {
      const c = makeClient(base);
      await c.call('GET', '/');
      const r = await c.call('POST', '/api/signup', {
        username: 'flood_' + i, displayName: 'Flood',
        email: 'flood' + i + '@example.com', password: 'password123'
      }, { 'X-Hacko-Loadtest': 'a'.repeat(64) });
      if (r.status === 429) limited = true;
    }
    check('fake token does not skip rate limits', limited);

    let status = null;
    for (let i = 0; i < 90; i++) {
      const r = await admin.call('GET', '/api/admin/loadtest');
      status = r.data;
      if (status && !status.running &&
          status.status && status.status.phase === 'done') break;
      await sleep(1000);
    }
    const st = (status && status.status) || {};
    console.log('load test status:', JSON.stringify(st));
    check('run finished', !!status && !status.running &&
      st.phase === 'done');
    check('25 signed up for real', st.signedUp === 25);
    check('25 logged in for real', st.loggedIn === 25);
    check('25 joined general', st.joined === 25);
    check('messages sent', st.messages > 0 && st.messageFail === 0);
    check('typing sent', st.typing > 0);
    check('reactions sent', st.reactions > 0);
    check('DMs sent', st.dms > 0);
    check('live streams held', st.sseOpen > 0);
    check('voice joined relay', st.voiceJoins > 0);
    check('voice frames sent', st.voiceFrames > 0);
    check('voice frames heard by others', st.voiceReceived > 0);
    check('voice kind labelled', !!st.voiceKind);

    const me = await admin.call('GET', '/api/me');
    const loadUsers = (me.data.users || []).filter(u =>
      u.username && u.username.startsWith('loadtest_' + runId + '_'));
    check('test users are real accounts', loadUsers.length === 25);

    const shieldMember = await member.call('GET', '/api/admin/shield');
    check('non admin cannot see shield counts',
      shieldMember.status === 403);
    const shieldAdmin = await admin.call('GET', '/api/admin/shield');
    check('admin shield counts live', shieldAdmin.status === 200 &&
      shieldAdmin.data.shield &&
      typeof shieldAdmin.data.shield.allowed === 'number' &&
      typeof shieldAdmin.data.shield.refused === 'number' &&
      !!shieldAdmin.data.shield.level);
    check('status carries shield counts',
      !!(status && status.shield &&
        typeof status.shield.blocked === 'number'));

    const clean = await admin.call('POST',
      '/api/admin/loadtest/cleanup', { runId });
    check('cleanup removes run users', clean.status === 200 &&
      clean.data.users === 25 && clean.data.messages > 0);
    const me2 = await admin.call('GET', '/api/me');
    const left = (me2.data.users || []).filter(u =>
      u.username && u.username.startsWith('loadtest_'));
    check('no test users left', left.length === 0);

    // Stop mid run, then restart: token and status must follow
    // the new run, not the stopped one.
    const longStart = await admin.call('POST',
      '/api/admin/loadtest/start',
      { users: 10, duration: 120, voice: 0, ramp: 50 });
    check('long run starts', longStart.status === 200 &&
      longStart.data.running === true);
    await sleep(3000);
    const stop = await admin.call('POST',
      '/api/admin/loadtest/stop', {});
    check('stop accepted', stop.status === 200);
    let stopped = null;
    for (let i = 0; i < 30; i++) {
      const r = await admin.call('GET', '/api/admin/loadtest');
      stopped = r.data;
      if (stopped && !stopped.running) break;
      await sleep(500);
    }
    check('run stops and status says so', !!stopped &&
      !stopped.running &&
      (stopped.phase === 'stopped' || stopped.phase === 'done' ||
       (stopped.status &&
        (stopped.status.phase === 'stopped' ||
         stopped.status.phase === 'done'))));
    const cleanLong = await admin.call('POST',
      '/api/admin/loadtest/cleanup',
      { runId: longStart.data.runId });
    check('cleanup after stop works', cleanLong.status === 200);
    const again = await admin.call('POST',
      '/api/admin/loadtest/start',
      { users: 5, duration: 5, voice: 0, ramp: 50 });
    check('restart after stop starts', again.status === 200 &&
      again.data.running === true &&
      again.data.runId !== longStart.data.runId);
    let againStatus = null;
    for (let i = 0; i < 60; i++) {
      const r = await admin.call('GET', '/api/admin/loadtest');
      againStatus = r.data;
      if (againStatus && !againStatus.running &&
          againStatus.status &&
          againStatus.status.phase === 'done') break;
      await sleep(1000);
    }
    check('restart run finishes with its own counts',
      !!againStatus && againStatus.status &&
      againStatus.status.signedUp === 5 &&
      againStatus.status.loggedIn === 5);
    const cleanAgain = await admin.call('POST',
      '/api/admin/loadtest/cleanup', { runId: again.data.runId });
    check('restart cleanup removes users',
      cleanAgain.status === 200 && cleanAgain.data.users === 5);
  } finally {
    server.kill('SIGTERM');
    await sleep(300);
    try { server.kill('SIGKILL'); } catch (e) {}
    if (failed) console.log(serverLog.slice(-3000));
  }
  console.log(passed + ' passed, ' + failed + ' failed (' +
    (useNode ? 'Node' : 'C++') + ' server)');
  process.exit(failed ? 1 : 0);
}
main().catch(err => { console.error(err); process.exit(1); });
