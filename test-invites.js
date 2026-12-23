// Invite-only signup and /invite/<code> links, Node + C++.
// Actions runs with HACKO_INVITE_ONLY=1: owner signs up first, makes an
// invite link, other people open /invite/<32 hex> logged out and sign
// up with the code from the URL. Admin toggle persists across restart.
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
      body: body ? JSON.stringify(body) : undefined,
      redirect: 'manual'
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
    return { status: res.status, data, text, headers: res.headers };
  }
  return { jar, call };
}

function waitForServer(base, proc) {
  return new Promise((resolve, reject) => {
    let tries = 0;
    const attempt = async () => {
      if (proc.exitCode !== null)
        return reject(new Error('server exited ' + proc.exitCode));
      try { await fetch(base + '/'); resolve(); }
      catch (e) {
        if (++tries > 120) reject(new Error('server did not start'));
        else setTimeout(attempt, 150);
      }
    };
    attempt();
  });
}

async function signup(base, username, inviteCode) {
  const c = makeClient(base);
  await c.call('GET', '/');
  const body = {
    username, password: username + '-pass-123', displayName: username
  };
  if (inviteCode !== undefined) body.inviteCode = inviteCode;
  const r = await c.call('POST', '/api/signup', body);
  return {
    client: c, res: r,
    id: r.data && ((r.data.me && r.data.me.id) ||
      (r.data.user && r.data.user.id))
  };
}

const EXAMPLE = '/invite/69cb5ba2ff7fb4ba5306ef33eff1a8a2';

async function exercise(label, base, restart) {
  // Exact Sami URL shape, logged out, before anyone exists.
  const anon = makeClient(base);
  const page = await anon.call('GET', EXAMPLE);
  check(label + ': /invite/<32hex> logged out serves app',
    page.status === 200 && page.text.includes('id="auth-invite"'));
  check(label + ': invite page sets csrf cookie', !!anon.jar.hacko_csrf);

  const owner = await signup(base, 'invowner');
  check(label + ': first owner signup allowed invite-only',
    owner.res.status === 201);

  // Workspace invite from owner.
  const inv = await owner.client.call('POST', '/api/invites', {});
  check(label + ': owner creates workspace invite',
    inv.status === 201 && /^[a-f0-9]{32}$/.test(inv.data.code || ''));
  check(label + ': invite url is /invite/<code>',
    inv.data.url === '/invite/' + inv.data.code);

  const anon2 = makeClient(base);
  const page2 = await anon2.call('GET', inv.data.url);
  check(label + ': real invite link logged out serves app',
    page2.status === 200 && page2.text.includes('id="auth-invite"'));

  const noCode = await signup(base, 'invnocode');
  check(label + ': signup without invite plain blocked',
    noCode.res.status === 403 &&
    /invite only/i.test(noCode.res.data.error || ''));
  const badCode = await signup(base, 'invbadcode', 'f'.repeat(32));
  check(label + ': signup with bad invite plain blocked',
    badCode.res.status === 403 &&
    /invite/i.test(badCode.res.data.error || ''));

  // Code taken from the URL path, as the signup form sends it.
  const codeFromUrl = inv.data.url.split('/invite/')[1];
  const second = await signup(base, 'invsecond', codeFromUrl);
  check(label + ': second user signup with invite from URL works',
    second.res.status === 201);

  // Logged in, opening the link serves the app too (join handled in UI).
  const page3 = await second.client.call('GET', inv.data.url);
  check(label + ': invite link logged in serves app', page3.status === 200);

  // Max uses: one use only.
  const oneUse = await owner.client.call('POST', '/api/invites',
    { maxUses: 1, expiresHours: 1 });
  const third = await signup(base, 'invthird', oneUse.data.code);
  check(label + ': one-use invite signup works', third.res.status === 201);
  const fourth = await signup(base, 'invfourth', oneUse.data.code);
  check(label + ': used-up invite signup blocked',
    fourth.res.status === 403 &&
    /invite/i.test(fourth.res.data.error || ''));

  // Expiry.
  const expiring = await owner.client.call('POST', '/api/invites',
    { maxUses: 5, expiresHours: 0.000001 });
  await new Promise(r => setTimeout(r, 30));
  const expired = await signup(base, 'invexpired', expiring.data.code);
  check(label + ': expired invite signup blocked',
    expired.res.status === 403 &&
    /invite/i.test(expired.res.data.error || ''));

  // Channel invite: signup joins that private channel.
  const priv = await owner.client.call('POST', '/api/channels',
    { name: 'inv-private', private: true });
  const privRoom = priv.data.channel && priv.data.channel.id;
  await owner.client.call('POST', '/api/messages',
    { room: privRoom, text: 'invite channel secret' });
  const chanInv = await owner.client.call('POST', '/api/invites',
    { channelId: privRoom, maxUses: 5, expiresHours: 1 });
  check(label + ': owner creates channel invite', chanInv.status === 201);
  const fifth = await signup(base, 'invfifth', chanInv.data.code);
  check(label + ': channel invite signup works', fifth.res.status === 201);
  const read = await fifth.client.call('GET',
    '/api/messages?room=' + encodeURIComponent(privRoom));
  check(label + ': channel invite signup joins channel',
    read.status === 200 && read.text.includes('invite channel secret'));

  // Invite list shows link for copy.
  const list = await owner.client.call('GET', '/api/invites');
  check(label + ': invite list has copyable url',
    (list.data.invites || []).some(i =>
      i.code === inv.data.code && i.url === '/invite/' + i.code));

  // Member cannot toggle invite-only; admin can, and it persists.
  const memberToggle = await second.client.call('PATCH', '/api/workspace',
    { inviteOnly: false });
  check(label + ': member cannot toggle invite-only',
    memberToggle.status === 403);
  const ws = await owner.client.call('GET', '/api/workspace');
  const wsData = ws.data.workspace || ws.data;
  check(label + ': workspace shows inviteOnly on from env',
    wsData.inviteOnly === true);
  const off = await owner.client.call('PATCH', '/api/workspace',
    { inviteOnly: false });
  check(label + ': admin turns invite-only off',
    off.status === 200 &&
    (off.data.workspace || off.data).inviteOnly === false);
  const open = await signup(base, 'invopen');
  check(label + ': toggle off allows signup without invite',
    open.res.status === 201);

  await restart();
  const owner2 = makeClient(base);
  await owner2.call('GET', '/');
  const login = await owner2.call('POST', '/api/login',
    { username: 'invowner', password: 'invowner-pass-123' });
  check(label + ': owner login after restart', login.status === 200);
  const ws2 = await owner2.call('GET', '/api/workspace');
  check(label + ': invite-only off persisted across restart',
    (ws2.data.workspace || ws2.data).inviteOnly === false);
  const open2 = await signup(base, 'invopen2');
  check(label + ': signup still open after restart (env still 1)',
    open2.res.status === 201);
  const on = await owner2.call('PATCH', '/api/workspace',
    { inviteOnly: true });
  check(label + ': admin turns invite-only back on', on.status === 200);
  const blocked = await signup(base, 'invblocked');
  check(label + ': toggle on blocks signup without invite again',
    blocked.res.status === 403);
}

async function runServer(label, command, args, port, env) {
  const base = 'http://127.0.0.1:' + port;
  let proc = null;
  let log = '';
  const start = async () => {
    proc = spawn(command, args, {
      cwd: __dirname,
      env: Object.assign({}, process.env, { PORT: String(port) }, env),
      stdio: ['ignore', 'pipe', 'pipe']
    });
    proc.stdout.on('data', d => { log += d; });
    proc.stderr.on('data', d => { log += d; });
    await waitForServer(base, proc);
  };
  const stop = async () => {
    if (!proc) return;
    proc.kill('SIGTERM');
    await new Promise(r => setTimeout(r, 300));
    try { proc.kill('SIGKILL'); } catch (e) {}
    proc = null;
  };
  try {
    await start();
    await exercise(label, base, async () => { await stop(); await start(); });
  } catch (e) {
    check(label + ': ran (' + e.message + ')', false);
    console.log(log.slice(-3000));
  } finally {
    await stop();
  }
}

async function main() {
  const stamp = Date.now();
  const uploadDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-inv-up-'));
  const env = {
    HACKO_INVITE_ONLY: '1',
    UPLOAD_DIR: uploadDir
  };
  await runServer('node', 'node', ['server.js'], 3473, Object.assign({}, env, {
    DATA_FILE: path.join(os.tmpdir(), 'hacko-inv-node-' + stamp + '.db')
  }));
  if (fs.existsSync(path.join(__dirname, 'hacko-server'))) {
    await runServer('cpp', './hacko-server', [], 3474,
      Object.assign({}, env, {
        DATA_FILE: path.join(os.tmpdir(), 'hacko-inv-cpp-' + stamp + '.db')
      }));
  } else {
    console.log('skip - cpp (no hacko-server binary, run make)');
  }
  console.log(passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}

main();
