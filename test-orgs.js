// Orgs and open signup, Node + C++. Signup needs no invite by default.
// Anyone signed in can make an org; open orgs join with no invite,
// invite-only orgs need the code. Channels stay inside their org.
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
      try { await fetch(base + '/'); resolve(); }
      catch (e) {
        if (++tries > 120) reject(new Error('server did not start'));
        else setTimeout(attempt, 150);
      }
    };
    attempt();
  });
}

async function signup(base, username, extra) {
  const c = makeClient(base);
  await c.call('GET', '/');
  const body = Object.assign({
    username, password: username + '-pass-123', displayName: username
  }, extra || {});
  const r = await c.call('POST', '/api/signup', body);
  return {
    client: c, res: r,
    id: r.data && ((r.data.me && r.data.me.id) ||
      (r.data.user && r.data.user.id))
  };
}

async function state(client) {
  const r = await client.call('GET', '/api/me');
  return r.data || {};
}

async function exercise(label, base, restart) {
  // Open signup: nobody needs an invite.
  const owner = await signup(base, 'orgowner');
  check(label + ': first signup no invite', owner.res.status === 201);
  const alice = await signup(base, 'orgalice');
  check(label + ': second signup no invite (open by default)',
    alice.res.status === 201);
  const bob = await signup(base, 'orgbob');
  check(label + ': third signup no invite', bob.res.status === 201);

  // Existing seeded channels live in the default org, everyone in it.
  const st0 = await state(alice.client);
  const def = (st0.orgs || []).find(o => o.id === 'org_default');
  check(label + ': default org exists, alice in it',
    !!def && def.members.includes(alice.id));
  check(label + ': seeded channels in default org',
    (st0.channels || []).length > 0 &&
    st0.channels.every(c => (c.orgId || 'org_default') === 'org_default'));

  // Create an open org, join it with no invite at all.
  const made = await alice.client.call('POST', '/api/orgs',
    { name: 'Cool Org' });
  const org = made.data.org || {};
  check(label + ': create org', made.status === 201 && !!org.id);
  check(label + ': creator is owner and member',
    org.ownerId === alice.id && org.members.includes(alice.id) &&
    /^[a-f0-9]{16}$/.test(org.code || ''));
  const bobOrgs = await bob.client.call('GET', '/api/orgs');
  const openSeen = (bobOrgs.data.open || []).find(o => o.id === org.id);
  check(label + ': open org listed for joining, no code leaked',
    !!openSeen && !openSeen.code && !openSeen.members);
  const joined = await bob.client.call('POST', '/api/orgs/join',
    { orgId: org.id });
  check(label + ': join open org no invite', joined.status === 200);
  const rejoined = await bob.client.call('POST', '/api/orgs/join',
    { orgId: org.id });
  check(label + ': rejoin open org ok', rejoined.status === 200);

  // Channel inside the org: members see it, outsiders cannot guess in.
  const chan = await alice.client.call('POST', '/api/channels',
    { name: 'org-room-' + label, orgId: org.id });
  const room = chan.data.channel && chan.data.channel.id;
  check(label + ': channel created in org',
    chan.status === 201 && chan.data.channel.orgId === org.id);
  await alice.client.call('POST', '/api/messages',
    { room, text: 'org secret ' + label });
  const carol = await signup(base, 'orgcarol');
  const stCarol = await state(carol.client);
  check(label + ': org channel invisible to non-member',
    !(stCarol.channels || []).some(c => c.id === room));
  const guess = await carol.client.call('GET',
    '/api/messages?room=' + encodeURIComponent(room));
  check(label + ': guessed org room blocked',
    guess.status === 403 || guess.status === 404);
  check(label + ': guessed org room leaks no text',
    !guess.text.includes('org secret'));
  const browse = await carol.client.call('GET', '/api/channels/browse');
  check(label + ': browse does not leak org channel',
    !(browse.data.channels || []).some(c => c.id === room));
  const stBob = await state(bob.client);
  check(label + ': org member sees org channel',
    (stBob.channels || []).some(c => c.id === room));
  const bobRead = await bob.client.call('GET',
    '/api/messages?room=' + encodeURIComponent(room));
  check(label + ': org member reads org channel',
    bobRead.status === 200 && bobRead.text.includes('org secret'));
  // Global admin who is not in the org still cannot read it.
  const stOwner = await state(owner.client);
  check(label + ': global admin non-member cannot see org channel',
    !(stOwner.channels || []).some(c => c.id === room));

  // Invite-only org: join by id blocked, code works.
  const made2 = await alice.client.call('POST', '/api/orgs',
    { name: 'Locked Org', inviteOnly: true });
  const locked = made2.data.org || {};
  check(label + ': create invite-only org',
    made2.status === 201 && locked.inviteOnly === true);
  const carolOrgs = await carol.client.call('GET', '/api/orgs');
  check(label + ': invite-only org not in open list',
    !(carolOrgs.data.open || []).some(o => o.id === locked.id));
  const blockedJoin = await carol.client.call('POST', '/api/orgs/join',
    { orgId: locked.id });
  check(label + ': invite-only org join by id blocked',
    blockedJoin.status === 403);
  const codeJoin = await carol.client.call('POST', '/api/orgs/join',
    { code: locked.code });
  check(label + ': invite-only org join by code works',
    codeJoin.status === 200);
  const joinPage = await carol.client.call('GET', '/join/' + locked.code);
  check(label + ': /join/<code> serves app', joinPage.status === 200);

  // Members list and owner-only actions.
  const members = await alice.client.call('GET',
    '/api/orgs/' + org.id + '/members');
  check(label + ': members list for member',
    members.status === 200 &&
    (members.data.members || []).some(m => m.id === bob.id));
  const membersOut = await carol.client.call('GET',
    '/api/orgs/' + org.id + '/members');
  check(label + ': members list blocked for non-member',
    membersOut.status === 403);
  const bobPatch = await bob.client.call('PATCH', '/api/orgs/' + org.id,
    { name: 'Bob Org' });
  check(label + ': non-owner cannot rename org', bobPatch.status === 403);
  const alicePatch = await alice.client.call('PATCH',
    '/api/orgs/' + org.id, { name: 'Cool Org 2' });
  check(label + ': owner renames org', alicePatch.status === 200 &&
    (alicePatch.data.org || {}).name === 'Cool Org 2');
  const bobRemove = await bob.client.call('POST',
    '/api/orgs/' + org.id + '/remove', { userId: alice.id });
  check(label + ': non-owner cannot remove members',
    bobRemove.status === 403);
  const removeBob = await alice.client.call('POST',
    '/api/orgs/' + org.id + '/remove', { userId: bob.id });
  check(label + ': owner removes member', removeBob.status === 200);
  const bobAfter = await bob.client.call('GET',
    '/api/messages?room=' + encodeURIComponent(room));
  check(label + ': removed member loses org channel',
    bobAfter.status === 403 || bobAfter.status === 404);
  const leaveDefault = await bob.client.call('POST',
    '/api/orgs/org_default/leave', {});
  check(label + ': cannot leave default org',
    leaveDefault.status === 400 || leaveDefault.status === 403);

  // Org invite link: signup with it lands in the org, signup still open.
  const orgInv = await alice.client.call('POST', '/api/invites',
    { orgId: locked.id, maxUses: 5, expiresHours: 1 });
  check(label + ': org invite created', orgInv.status === 201 &&
    !!orgInv.data.code);
  const dave = await signup(base, 'orgdave',
    { inviteCode: orgInv.data.code });
  check(label + ': org invite signup works', dave.res.status === 201);
  const stDave = await state(dave.client);
  check(label + ': org invite signup joins org',
    (stDave.orgs || []).some(o => o.id === locked.id));

  // Admin invite-only toggle still works on top of open default.
  const on = await owner.client.call('PATCH', '/api/workspace',
    { inviteOnly: true });
  check(label + ': admin turns invite-only on', on.status === 200);
  const blocked = await signup(base, 'orgblocked');
  check(label + ': invite-only on blocks signup no invite',
    blocked.res.status === 403);
  const off = await owner.client.call('PATCH', '/api/workspace',
    { inviteOnly: false });
  check(label + ': admin turns invite-only off', off.status === 200);
  const erin = await signup(base, 'orgerin');
  check(label + ': invite-only off signup open again',
    erin.res.status === 201);

  // Persistence across restart: orgs, mapping, membership.
  await restart();
  const alice2 = makeClient(base);
  await alice2.call('GET', '/');
  const login = await alice2.call('POST', '/api/login',
    { username: 'orgalice', password: 'orgalice-pass-123' });
  check(label + ': login after restart', login.status === 200);
  const stAfter = await state(alice2);
  check(label + ': orgs persist across restart',
    (stAfter.orgs || []).some(o => o.id === org.id &&
      o.name === 'Cool Org 2'));
  check(label + ': org channel mapping persists',
    (stAfter.channels || []).some(c => c.id === room &&
      c.orgId === org.id));
  const frank = await signup(base, 'orgfrank');
  check(label + ': signup still open after restart',
    frank.res.status === 201);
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
  const uploadDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-org-up-'));
  const env = { UPLOAD_DIR: uploadDir, HACKO_TURN_AUTOSTART: '0' };
  delete env.HACKO_INVITE_ONLY;
  await runServer('node', 'node', ['server.js'], 3483, Object.assign({}, env, {
    DATA_FILE: path.join(os.tmpdir(), 'hacko-org-node-' + stamp + '.db')
  }));
  if (fs.existsSync(path.join(__dirname, 'hacko-server'))) {
    await runServer('cpp', './hacko-server', [], 3484,
      Object.assign({}, env, {
        DATA_FILE: path.join(os.tmpdir(), 'hacko-org-cpp-' + stamp + '.db')
      }));
  } else {
    console.log('skip - cpp (no hacko-server binary, run make)');
  }
  console.log(passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}

main();
