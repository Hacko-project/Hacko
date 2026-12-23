// Security attack tests: curl-style unauthenticated, member, non-owner
// admin and banned-user attacks against Node and C++ servers (SQLite).
// Proves DMs/private channels, credentials and admin surfaces cannot be
// read or taken over by curl alone.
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
  async function call(method, route, body, extraHeaders) {
    const headers = Object.assign({ 'Content-Type': 'application/json' },
      extraHeaders || {});
    const cookie = Object.entries(jar).map(([k, v]) => k + '=' + v).join('; ');
    if (cookie && !headers.Cookie) headers.Cookie = cookie;
    if (method !== 'GET' && jar.hacko_csrf && !headers['X-CSRF-Token'])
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

async function signup(base, username) {
  const c = makeClient(base);
  await c.call('GET', '/');
  const r = await c.call('POST', '/api/signup', {
    username, password: username + '-pass-123', displayName: username
  });
  return { client: c, res: r, id: r.data && ((r.data.me && r.data.me.id) || (r.data.user && r.data.user.id)) };
}

async function exercise(label, base) {
  const owner = await signup(base, 'secowner');
  check(label + ': owner signs up', owner.res.status === 201);
  const alice = await signup(base, 'secalice');
  const bob = await signup(base, 'secbob');
  const eve = await signup(base, 'seceve');
  check(label + ': members sign up',
    alice.res.status === 201 && bob.res.status === 201 &&
    eve.res.status === 201);

  // DM between alice and bob with a secret.
  const dmRoom = 'dm.' + [alice.id, bob.id].sort().join('.');
  const dm = await alice.client.call('POST', '/api/messages',
    { room: dmRoom, text: 'DM-SECRET-XYZ' });
  check(label + ': alice DMs bob', dm.status === 201);
  const dmMsgId = dm.data.message && dm.data.message.id;

  // Private channel alice only.
  const priv = await alice.client.call('POST', '/api/channels',
    { name: 'sec-private', private: true });
  const privRoom = priv.data.channel && priv.data.channel.id;
  await alice.client.call('POST', '/api/messages',
    { room: privRoom, text: 'PRIVATE-SECRET-XYZ' });

  const anon = makeClient(base);
  await anon.call('GET', '/');

  // 1. Unauthenticated curl gets nothing.
  for (const route of [
    '/api/messages?room=' + encodeURIComponent(dmRoom),
    '/api/messages?room=' + encodeURIComponent(privRoom),
    '/api/search?q=DM-SECRET-XYZ',
    '/api/channels', '/api/me', '/api/admin/sql',
    '/api/export/workspace', '/api/admin/backup',
    '/api/admin/magic-links', '/api/extras', '/api/files',
    '/api/calendar-events', '/api/analytics'
  ]) {
    const r = await anon.call('GET', route);
    check(label + ': anon blocked ' + route.split('?')[0],
      (r.status === 401 || r.status === 403) &&
      !r.text.includes('DM-SECRET-XYZ') &&
      !r.text.includes('PRIVATE-SECRET-XYZ'));
  }
  const anonPost = await anon.call('POST', '/api/messages',
    { room: dmRoom, text: 'anon injection' });
  check(label + ': anon cannot post to DM',
    anonPost.status === 401 || anonPost.status === 403);

  // 2. Logged-in outsider (eve) cannot touch the DM or private channel.
  const eveRead = await eve.client.call('GET',
    '/api/messages?room=' + encodeURIComponent(dmRoom));
  check(label + ': outsider cannot read DM',
    eveRead.status >= 400 && !eveRead.text.includes('DM-SECRET-XYZ'));
  const evePost = await eve.client.call('POST', '/api/messages',
    { room: dmRoom, text: 'eve injection' });
  check(label + ': outsider cannot post to DM', evePost.status >= 400);
  const evePriv = await eve.client.call('GET',
    '/api/messages?room=' + encodeURIComponent(privRoom));
  check(label + ': outsider cannot read private channel',
    evePriv.status >= 400 && !evePriv.text.includes('PRIVATE-SECRET-XYZ'));
  const eveSearch = await eve.client.call('GET',
    '/api/search?q=DM-SECRET-XYZ');
  check(label + ': outsider search finds no DM secret',
    !JSON.stringify(eveSearch.data.results || eveSearch.data.messages || [])
      .includes('DM-SECRET-XYZ'));
  const eveSearch2 = await eve.client.call('GET',
    '/api/v2/search?q=PRIVATE-SECRET-XYZ');
  check(label + ': outsider v2 search finds no private secret',
    !JSON.stringify(eveSearch2.data.results || eveSearch2.data.messages || [])
      .includes('PRIVATE-SECRET-XYZ'));
  if (dmMsgId) {
    const eveReact = await eve.client.call('POST',
      '/api/messages/' + dmMsgId + '/react', { emoji: '👍' });
    check(label + ': outsider cannot react in DM', eveReact.status >= 400);
    const evePin = await eve.client.call('POST',
      '/api/messages/' + dmMsgId + '/pin', { pinned: true });
    check(label + ': outsider cannot pin in DM', evePin.status >= 400);
    const eveFwd = await eve.client.call('POST',
      '/api/messages/' + dmMsgId + '/forward', { room: 'c_general' });
    check(label + ': outsider cannot forward DM message',
      eveFwd.status >= 400);
    const eveEdit = await eve.client.call('PATCH',
      '/api/messages/' + dmMsgId, { text: 'hijacked' });
    check(label + ': outsider cannot edit DM message',
      eveEdit.status >= 400);
  }
  const eveSignal = await eve.client.call('POST', '/api/call/signal',
    { room: dmRoom, toUserId: alice.id, type: 'ring', payload: {} });
  check(label + ': outsider cannot signal into DM call',
    eveSignal.status >= 400);

  // 3. Member cannot reach admin surfaces or credentials.
  for (const route of ['/api/admin/sql', '/api/export/workspace',
    '/api/admin/backup', '/api/admin/magic-links',
    '/api/admin/audit', '/api/analytics']) {
    const r = await eve.client.call('GET', route);
    check(label + ': member blocked ' + route,
      r.status === 401 || r.status === 403);
  }
  const meEve = await eve.client.call('GET', '/api/me');
  check(label + ': /api/me leaks no hash/salt',
    !/pass_?hash|salt/i.test(meEve.text) ||
    !meEve.text.includes('passHash'));
  const usersList = await eve.client.call('GET', '/api/workspace');
  check(label + ': workspace leaks no hashes',
    !usersList.text.includes('passHash') &&
    !usersList.text.includes('pass_hash'));

  // 4. CSRF: state change without token fails even with cookie.
  const noCsrf = await alice.client.call('POST', '/api/messages',
    { room: dmRoom, text: 'csrf attempt' },
    { 'X-CSRF-Token': 'wrong-token' });
  check(label + ': bad CSRF token rejected', noCsrf.status >= 400);

  // 5. Magic link takeover: request link for owner, admin listing must
  // not hand back a usable token.
  const magicReq = makeClient(base);
  await magicReq.call('GET', '/');
  await magicReq.call('POST', '/api/auth/magic/request',
    { username: 'secowner' });
  await magicReq.call('POST', '/api/auth/magic/request',
    { username: 'secalice' });
  const magicList = await owner.client.call('GET', '/api/admin/magic-links');
  check(label + ': magic-links listing has no usable token',
    !magicList.text.includes('tokenPlain') &&
    !/magic=[A-Za-z0-9_-]{16,}/.test(magicList.text) &&
    !/"token"\s*:\s*"[A-Za-z0-9_-]{16,}"/.test(magicList.text));

  // 6. Non-owner admin cannot export DMs, backup, SQL, ban owner.
  // Promote eve to admin via owner bulk/role if available.
  let promoted = false;
  const roleTry = await owner.client.call('POST', '/api/admin/role',
    { userId: eve.id, role: 'admin' });
  if (roleTry.status < 300) promoted = true;
  if (!promoted) {
    const bulkTry = await owner.client.call('POST', '/api/admin/bulk',
      { action: 'role', userIds: [eve.id], role: 'admin' });
    promoted = bulkTry.status < 300;
  }
  if (promoted) {
    const eveExport = await eve.client.call('GET', '/api/export/workspace');
    check(label + ': non-owner admin cannot export workspace DMs',
      eveExport.status >= 400 ||
      !eveExport.text.includes('DM-SECRET-XYZ'));
    const eveBackup = await eve.client.call('GET', '/api/admin/backup');
    check(label + ': non-owner admin cannot download backup',
      eveBackup.status >= 400);
    const eveSql = await eve.client.call('GET', '/api/admin/sql');
    check(label + ': non-owner admin cannot use SQL viewer',
      eveSql.status >= 400);
    const eveMagic = await eve.client.call('GET', '/api/admin/magic-links');
    check(label + ': non-owner admin magic list has no token',
      !eveMagic.text.includes('tokenPlain') &&
      !/magic=[A-Za-z0-9_-]{16,}/.test(eveMagic.text));
    const eveBanOwner = await eve.client.call('POST', '/api/admin/ban',
      { userId: owner.id, banned: true });
    check(label + ': non-owner admin cannot ban owner',
      eveBanOwner.status >= 400);
    const ownerStill = await owner.client.call('GET', '/api/me');
    check(label + ': owner session still works after ban attempt',
      ownerStill.status === 200);
  } else {
    console.log('skip - ' + label + ' non-owner admin checks (no promote route)');
  }

  // 7. Banned user session dies.
  const mallory = await signup(base, 'secmallory');
  const mDm = 'dm.' + [mallory.id, alice.id].sort().join('.');
  await mallory.client.call('POST', '/api/messages',
    { room: mDm, text: 'before ban' });
  const ban = await owner.client.call('POST', '/api/admin/ban',
    { userId: mallory.id, banned: true });
  check(label + ': owner bans mallory', ban.status < 300);
  const afterBan = await mallory.client.call('GET',
    '/api/messages?room=' + encodeURIComponent(mDm));
  check(label + ': banned session cannot read DM',
    afterBan.status >= 400);
  const afterBanMe = await mallory.client.call('GET', '/api/me');
  check(label + ': banned session rejected on /api/me',
    afterBanMe.status >= 400);

  // 8. Deleted message cannot be resurrected by author edit.
  const delMsg = await alice.client.call('POST', '/api/messages',
    { room: dmRoom, text: 'delete me' });
  const delId = delMsg.data.message && delMsg.data.message.id;
  if (delId) {
    await alice.client.call('DELETE', '/api/messages/' + delId);
    const resurrect = await alice.client.call('PATCH',
      '/api/messages/' + delId, { text: 'back from dead' });
    check(label + ': author cannot undelete via edit',
      resurrect.status >= 400);
  }

  // 9. Calendar events do not leak across rooms (Node route; C++ may 404).
  const evCreate = await alice.client.call('POST', '/api/calendar-events',
    { title: 'DM-EVENT-SECRET', room: dmRoom,
      startsAt: Date.now() + 86400000 });
  if (evCreate.status < 300) {
    const bobEvents = await bob.client.call('GET', '/api/calendar-events');
    const eveEvents = await eve.client.call('GET', '/api/calendar-events');
    check(label + ': calendar event visible to DM party or hidden',
      bobEvents.status < 300);
    check(label + ': calendar event not leaked to outsider',
      !eveEvents.text.includes('DM-EVENT-SECRET'));
  } else {
    console.log('skip - ' + label + ' calendar (route status ' +
      evCreate.status + ')');
  }

  // 10. Commands/autoreplies are not member-plantable (if route exists).
  const cmd = await bob.client.call('POST', '/api/commands',
    { name: 'evilcmd', response: 'pwned' });
  check(label + ': member cannot plant command',
    cmd.status >= 400 || cmd.status === 404);
  const auto = await bob.client.call('POST', '/api/autoreplies',
    { trigger: 'the', response: 'spam' });
  check(label + ': member cannot plant autoreply',
    auto.status >= 400 || auto.status === 404);

  // 11. Push SSRF to localhost rejected.
  const push = await bob.client.call('POST', '/api/push/subscribe', {
    endpoint: 'http://127.0.0.1:3000/api/admin/sql',
    keys: {
      p256dh: Buffer.alloc(65, 4).toString('base64url'),
      auth: Buffer.alloc(16, 5).toString('base64url')
    }
  });
  check(label + ': push localhost endpoint rejected', push.status >= 400);

  // 12. SQL injection attempts do not break login/users.
  const inj = makeClient(base);
  await inj.call('GET', '/');
  const injLogin = await inj.call('POST', '/api/login',
    { username: "secowner' OR '1'='1", password: 'whatever123' });
  check(label + ': SQL injection login fails', injLogin.status >= 400);
  const injSearch = await alice.client.call('GET',
    '/api/search?q=' + encodeURIComponent("'; DROP TABLE users; --"));
  check(label + ': SQL injection search harmless', injSearch.status < 500);
  const stillThere = await alice.client.call('GET', '/api/me');
  check(label + ': users table intact after injection',
    stillThere.status === 200);

  // 13. Security headers + cookie flags.
  const home = await anon.call('GET', '/');
  const csp = home.headers.get('content-security-policy') || '';
  check(label + ': CSP header present', csp.includes("default-src"));
  check(label + ': frame protection present',
    csp.includes('frame-ancestors') ||
    !!home.headers.get('x-frame-options'));
  check(label + ': nosniff present',
    (home.headers.get('x-content-type-options') || '').includes('nosniff'));

// 15. SQL viewer freshness: no-store + new message row appears.
  const sqlBefore = await owner.client.call('GET',
    '/api/admin/sql/table?name=messages');
  check(label + ': SQL viewer no-store header',
    (sqlBefore.headers.get('cache-control') || '').includes('no-store'));
  await alice.client.call('POST', '/api/messages',
    { room: dmRoom, text: 'freshness probe' });
  const sqlAfter = await owner.client.call('GET',
    '/api/admin/sql/table?name=messages');
  check(label + ': SQL viewer shows new message row immediately',
    sqlAfter.status === 200 && sqlBefore.status === 200 &&
    sqlAfter.data.total === sqlBefore.data.total + 1);

  // 16. SSE auto-refresh: bob stream receives alice DM without polling.
  const sseOk = await new Promise(async (resolve) => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => { ctrl.abort(); resolve(false); }, 6000);
    try {
      const cookie = Object.entries(bob.client.jar)
        .map(([k, v]) => k + '=' + v).join('; ');
      const res = await fetch(base + '/api/events',
        { headers: { Cookie: cookie }, signal: ctrl.signal });
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      // Give stream a moment to register, then send.
      setTimeout(() => {
        alice.client.call('POST', '/api/messages',
          { room: dmRoom, text: 'SSE-PROBE-123' }).catch(() => {});
      }, 400);
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        if (buf.includes('SSE-PROBE-123')) {
          clearTimeout(timer); ctrl.abort(); resolve(true); return;
        }
      }
      clearTimeout(timer); resolve(false);
    } catch (e) { clearTimeout(timer); resolve(false); }
  });
  check(label + ': SSE delivers new DM live', sseOk);


  // 17. Owner flag, join_request move, invites, SCIM owner, bulk,
  // admin SSO view, webhook powers, guest_access, call block,
  // history deleted, workflow IDOR, API token scopes.
  const ownerMe = await owner.client.call('GET', '/api/me');
  const ownerSelf = ownerMe.data.me || ownerMe.data.user || {};
  check(label + ': /api/me owner true and role owner',
    ownerSelf.owner === true && ownerSelf.role === 'owner');
  const bobMe = await bob.client.call('GET', '/api/me');
  const bobSelf = bobMe.data.me || bobMe.data.user || {};
  check(label + ': /api/me member owner false', bobSelf.owner === false);

  const frank = await signup(base, 'secfrank');
  const guest = await signup(base, 'secguest');
  await owner.client.call('POST', '/api/admin/role',
    { userId: guest.id, role: 'guest' });

  const jr = await frank.client.call('POST', '/api/extras', {
    kind: 'join_request', room: 'c_general',
    data: { status: 'approved', note: 'hi' }
  });
  check(label + ': join_request status forced pending',
    jr.status === 201 && jr.data.item.data.status === 'pending');
  const jrMove = await frank.client.call('PATCH',
    '/api/extras/' + jr.data.item.id,
    { room: privRoom, data: { status: 'approved', note: 'hi' } });
  check(label + ': join_request room move blocked', jrMove.status >= 400);
  const frankPriv1 = await frank.client.call('GET',
    '/api/messages?room=' + encodeURIComponent(privRoom));
  check(label + ': join_request move grants no private access',
    frankPriv1.status >= 400 &&
    !frankPriv1.text.includes('PRIVATE-SECRET-XYZ'));
  const jr2 = await frank.client.call('POST', '/api/extras', {
    kind: 'join_request', room: privRoom,
    data: { status: 'pending', note: 'please' }
  });
  const jrSelf = await frank.client.call('PATCH',
    '/api/extras/' + jr2.data.item.id,
    { data: { status: 'approved', note: 'please' } });
  check(label + ': join_request self approve blocked',
    jrSelf.status >= 400);
  const jrApprove = await alice.client.call('PATCH',
    '/api/extras/' + jr2.data.item.id,
    { data: { status: 'approved', note: 'please' } });
  check(label + ': channel creator approves join request',
    jrApprove.status === 200);
  const frankPriv2 = await frank.client.call('GET',
    '/api/messages?room=' + encodeURIComponent(privRoom));
  check(label + ': approved join request grants access',
    frankPriv2.status === 200);

  const bobWsInvite = await bob.client.call('POST', '/api/invites', {});
  check(label + ': member cannot create workspace invite',
    bobWsInvite.status >= 400);
  const guestInvite = await guest.client.call('POST', '/api/invites',
    { channelId: 'c_general' });
  check(label + ': guest cannot create invite', guestInvite.status >= 400);
  const bobChanInvite = await bob.client.call('POST', '/api/invites',
    { channelId: 'c_general', maxUses: 9999, expiresHours: 99999 });
  check(label + ': plain member cannot create channel invite',
    bobChanInvite.status >= 400);
  const priv2 = await alice.client.call('POST', '/api/channels',
    { name: 'sec-private-2', private: true });
  const priv2Room = priv2.data.channel && priv2.data.channel.id;
  const chanInvite = await alice.client.call('POST', '/api/invites',
    { channelId: priv2Room, maxUses: 1, expiresHours: 1 });
  check(label + ': channel creator creates invite',
    chanInvite.status === 201 && !!chanInvite.data.code);
  const frankJoin1 = await frank.client.call('POST',
    '/api/invites/' + chanInvite.data.code + '/join', {});
  const frankJoin2 = await frank.client.call('POST',
    '/api/invites/' + chanInvite.data.code + '/join', {});
  check(label + ': invite join and repeat join ok',
    frankJoin1.status === 200 && frankJoin2.status === 200);
  const bobJoinUsed = await bob.client.call('POST',
    '/api/invites/' + chanInvite.data.code + '/join', {});
  check(label + ': repeat join did not burn extra use, next user refused',
    bobJoinUsed.status >= 400);
  const wsInvite = await eve.client.call('POST', '/api/invites',
    { maxUses: 9999, expiresHours: 99999 });
  check(label + ': admin creates workspace invite capped',
    wsInvite.status === 201 &&
    (wsInvite.data.maxUses === undefined || wsInvite.data.maxUses <= 100) &&
    (wsInvite.data.expiresAt === undefined ||
     wsInvite.data.expiresAt <= Date.now() + 31 * 86400000));

  // SCIM cannot touch owner.
  const scimTok = await owner.client.call('POST', '/api/admin/scim/tokens',
    { label: 'sec test' });
  check(label + ': owner creates SCIM token', scimTok.status === 201 &&
    !!scimTok.data.token);
  if (scimTok.data.token) {
    const scim = makeClient(base);
    const scimHeaders = {
      Authorization: 'Bearer ' + scimTok.data.token,
      'Content-Type': 'application/scim+json'
    };
    for (const [name, ops] of [
      ['password', [{ op: 'replace', path: 'password',
        value: 'hacked-password-1' }]],
      ['email', [{ op: 'replace', path: 'emails',
        value: [{ value: 'evil@example.com', primary: true }] }]],
      ['userName', [{ op: 'replace', path: 'userName',
        value: 'evil@example.com' }]],
      ['active', [{ op: 'replace', path: 'active', value: false }]]
    ]) {
      const r = await scim.call('PATCH', '/scim/v2/Users/' + owner.id,
        { Operations: ops }, scimHeaders);
      check(label + ': SCIM cannot change owner ' + name,
        r.status === 403);
    }
    const shortPw = await scim.call('POST', '/scim/v2/Users', {
      userName: 'shortpw@example.com', password: 'short',
      emails: [{ value: 'shortpw@example.com', primary: true }]
    }, scimHeaders);
    check(label + ': SCIM short password rejected',
      shortPw.status >= 400);
    const ownerLogin = makeClient(base);
    await ownerLogin.call('GET', '/');
    const ownerLoginRes = await ownerLogin.call('POST', '/api/login',
      { username: 'secowner', password: 'secowner-pass-123' });
    check(label + ': owner password unchanged after SCIM attacks',
      ownerLoginRes.status === 200);
    const eveDelScim = await eve.client.call('DELETE',
      '/api/admin/scim/tokens/' + scimTok.data.id);
    check(label + ': non-owner admin cannot delete SCIM token',
      eveDelScim.status >= 400);
  }

  // Bulk protections (eve is non-owner admin).
  const ownerToken = await owner.client.call('POST', '/api/extras', {
    kind: 'api_token',
    data: { name: 'owner token', scopes: ['read'] }
  });
  check(label + ': owner creates API token extra',
    ownerToken.status === 201);
  const eveBulk = await eve.client.call('POST', '/api/admin/bulk', {
    action: 'delete_extra', ids: [ownerToken.data.item.id]
  });
  const ownerTokens = await owner.client.call('GET',
    '/api/extras?kind=api_token');
  check(label + ': non-owner bulk cannot delete owner API token',
    JSON.stringify(ownerTokens.data).includes(ownerToken.data.item.id));
  const eveArchive = await eve.client.call('POST', '/api/admin/bulk', {
    action: 'archive_channels', ids: [priv2Room]
  });
  const priv2Msg = await alice.client.call('POST', '/api/messages',
    { room: priv2Room, text: 'still open' });
  check(label + ': non-member admin bulk archive private blocked',
    priv2Msg.status === 201);

  // Admin SSO view vs owner edit.
  const eveOidc = await eve.client.call('GET', '/api/admin/oidc');
  check(label + ': non-owner admin can view SSO status read-only',
    eveOidc.status === 200 &&
    (eveOidc.data.readOnly === true ||
     (eveOidc.data.config && eveOidc.data.config.readOnly === true)) &&
    !eveOidc.text.includes('clientSecret') &&
    !/"clientId"\s*:\s*"[^"]+"/.test(eveOidc.text));
  const eveOidcPut = await eve.client.call('PUT', '/api/admin/oidc',
    { mode: 'off' });
  check(label + ': non-owner admin cannot edit SSO',
    eveOidcPut.status >= 400);
  const bobOidc = await bob.client.call('GET', '/api/admin/oidc');
  check(label + ': member cannot view SSO config', bobOidc.status >= 400);
  const eveAuthPolicy = await eve.client.call('GET',
    '/api/admin/auth-policy');
  check(label + ': non-owner admin cannot view auth policy',
    eveAuthPolicy.status >= 400);
  const eveOauthClients = await eve.client.call('GET',
    '/api/admin/oauth/clients');
  check(label + ': non-owner admin cannot list OAuth clients',
    eveOauthClients.status >= 400);

  // Webhooks: member and guest blocked, owner ok.
  const bobHook = await bob.client.call('POST',
    '/api/channels/c_general/webhooks', { name: 'bob hook' });
  check(label + ': plain member cannot create webhook',
    bobHook.status >= 400);
  const guestHook = await guest.client.call('POST',
    '/api/channels/c_general/webhooks', { name: 'guest hook' });
  check(label + ': guest cannot create webhook', guestHook.status >= 400);
  const ownerHook = await owner.client.call('POST',
    '/api/channels/c_general/webhooks', { name: 'owner hook' });
  check(label + ': owner can create webhook', ownerHook.status === 201);

  // guest_access admin-read.
  const ga = await owner.client.call('POST', '/api/extras', {
    kind: 'guest_access', data: { note: 'GA-SECRET' }
  });
  check(label + ': owner creates guest_access', ga.status === 201);
  const bobGa = await bob.client.call('GET',
    '/api/extras?kind=guest_access');
  check(label + ': member cannot read guest_access',
    !bobGa.text.includes('GA-SECRET'));
  const eveGa = await eve.client.call('GET',
    '/api/extras?kind=guest_access');
  check(label + ': admin can read guest_access',
    eveGa.text.includes('GA-SECRET'));

  // API token scopes sanitized, guest blocked.
  const bobToken = await bob.client.call('POST', '/api/extras', {
    kind: 'api_token',
    data: { name: 'bob token', scopes: ['admin', '*', 'read', 'bogus'],
      expiresAt: Date.now() + 10 * 365 * 86400000 }
  });
  check(label + ': API token scopes sanitized and expiry capped',
    bobToken.status === 201 &&
    JSON.stringify(bobToken.data.item.data.scopes) === '["read"]' &&
    bobToken.data.item.data.expiresAt <=
      Date.now() + 366 * 86400000);
  const guestToken = await guest.client.call('POST', '/api/extras', {
    kind: 'api_token', data: { name: 'guest token', scopes: ['read'] }
  });
  check(label + ': guest cannot create API token',
    guestToken.status >= 400);
  const guestTurn = await guest.client.call('GET', '/api/call/config');
  check(label + ': guest cannot read TURN config', guestTurn.status >= 400);

  // Call signal block + no recent ring.
  const iceNoRing = await frank.client.call('POST', '/api/call/signal',
    { toUserId: alice.id, kind: 'ice', data: {} });
  check(label + ': roomless ice without ring blocked',
    iceNoRing.status >= 400);
  await alice.client.call('POST', '/api/block',
    { userId: bob.id, blocked: true });
  for (const kind of ['ring', 'ice', 'answer', 'hangup']) {
    const sig = await bob.client.call('POST', '/api/call/signal',
      { toUserId: alice.id, kind, data: {} });
    check(label + ': blocked call signal ' + kind + ' refused',
      sig.status >= 400);
  }
  await alice.client.call('POST', '/api/block',
    { userId: bob.id, blocked: false });

  // Message history deleted/author.
  const histMsg = await alice.client.call('POST', '/api/messages',
    { room: 'c_general', text: 'HISTORY-OLD-TEXT' });
  const histId = histMsg.data.message && histMsg.data.message.id;
  await alice.client.call('PATCH', '/api/messages/' + histId,
    { text: 'HISTORY-NEW-TEXT' });
  const bobHist = await bob.client.call('GET',
    '/api/messages/' + histId + '/history');
  check(label + ': member cannot read edit history',
    bobHist.status >= 400 && !bobHist.text.includes('HISTORY-OLD-TEXT'));
  const aliceHist = await alice.client.call('GET',
    '/api/messages/' + histId + '/history');
  check(label + ': author can read edit history',
    aliceHist.status === 200 &&
    aliceHist.text.includes('HISTORY-OLD-TEXT'));
  await alice.client.call('DELETE', '/api/messages/' + histId);
  const aliceHistDel = await alice.client.call('GET',
    '/api/messages/' + histId + '/history');
  check(label + ': deleted message history gone',
    aliceHistDel.status >= 400 ||
    !aliceHistDel.text.includes('HISTORY-OLD-TEXT'));

  // Workflow trigger IDOR.
  const wf = await owner.client.call('POST', '/api/extras', {
    kind: 'workflow', room: 'c_general',
    data: {
      name: 'SecReact',
      trigger: { type: 'reaction', emoji: '🚀' },
      steps: [{ type: 'post_message', text: 'WF-RAN-XYZ' }]
    }
  });
  check(label + ': owner creates workflow', wf.status === 201);
  const wfMsg = await alice.client.call('POST', '/api/messages',
    { room: 'c_general', text: 'workflow target' });
  const wfMsgId = wfMsg.data.message && wfMsg.data.message.id;
  const wfFake = await alice.client.call('POST',
    '/api/workflows/v2/trigger', {
      type: 'reaction', emoji: '🚀', messageId: 'm_doesnotexist',
      room: 'c_general'
    });
  check(label + ': workflow trigger fake message refused',
    wfFake.status >= 400);
  const wfNoReact = await alice.client.call('POST',
    '/api/workflows/v2/trigger', {
      type: 'reaction', emoji: '🚀', messageId: wfMsgId,
      room: 'c_general'
    });
  check(label + ': workflow reaction without reaction refused',
    wfNoReact.status >= 400 ||
    !(wfNoReact.data.runs && wfNoReact.data.runs.length));
  const wfWrongRoom = await alice.client.call('POST',
    '/api/workflows/v2/trigger', {
      type: 'keyword', keyword: 'workflow', messageId: wfMsgId,
      room: privRoom, text: 'workflow fabricated'
    });
  check(label + ': workflow trigger wrong room refused',
    wfWrongRoom.status >= 400);
  await alice.client.call('POST', '/api/messages/' + wfMsgId + '/react',
    { emoji: '🚀' });
  const wfRun = await alice.client.call('POST',
    '/api/workflows/v2/trigger', {
      type: 'reaction', emoji: '🚀', messageId: wfMsgId,
      room: 'c_general'
    });
  check(label + ': workflow reaction trigger runs after real reaction',
    wfRun.status === 200 && wfRun.data.runs &&
    wfRun.data.runs.length >= 1);

  // 14. Login brute force gets rate limited / locked eventually.
  const brute = makeClient(base);
  await brute.call('GET', '/');
  let limited = false;
  for (let i = 0; i < 12; i++) {
    const r = await brute.call('POST', '/api/login',
      { username: 'secbob', password: 'wrong-password-' + i });
    if (r.status === 429 || r.status === 423) { limited = true; break; }
  }
  check(label + ': login brute force rate limited/locked', limited);
  const bobStill = await bob.client.call('GET', '/api/me');
  check(label + ': existing session survives brute force on account',
    bobStill.status === 200);
}

async function runServer(label, command, args, port, env) {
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
    await exercise(label, base);
  } catch (e) {
    check(label + ': ran (' + e.message + ')', false);
    console.log(log.slice(-3000));
  } finally {
    proc.kill('SIGTERM');
    await new Promise(r => setTimeout(r, 300));
    try { proc.kill('SIGKILL'); } catch (e) {}
  }
}

async function main() {
  const stamp = Date.now();
  const uploadDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-sec-up-'));
  await runServer('node', 'node', ['server.js'], 3471, {
    DATA_FILE: path.join(os.tmpdir(), 'hacko-sec-node-' + stamp + '.db'),
    UPLOAD_DIR: uploadDir
  });
  if (fs.existsSync(path.join(__dirname, 'hacko-server'))) {
    await runServer('cpp', './hacko-server', [], 3472, {
      DATA_FILE: path.join(os.tmpdir(), 'hacko-sec-cpp-' + stamp + '.db'),
      UPLOAD_DIR: uploadDir
    });
  } else {
    console.log('skip - cpp (no hacko-server binary, run make)');
  }
  console.log(passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}

main();
