// Slack parity extras tests. Runs against the C++ server when ./hacko-server
// is built, otherwise the Node fallback. Force Node with HACKO_TEST_NODE=1.
// A few checks only run on Node (fast workflow schedule and retention),
// because the C++ server paces those in minutes and tens of seconds.
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const PORT = 3463;
const BASE = 'http://127.0.0.1:' + PORT;
const dataFile = path.join(os.tmpdir(), 'hacko-slack-test-' + Date.now() + '.db');
const uploadDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-slack-uploads-'));
const ENC_KEY = Array.from({ length: 32 },
  (_, i) => i.toString(16).padStart(2, '0')).join('');
const useNode = process.env.HACKO_TEST_NODE === '1' ||
  !fs.existsSync(path.join(__dirname, 'hacko-server'));

let passed = 0;
let failed = 0;
function check(name, condition) {
  if (condition) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

// Tiny cookie jar client, like the browser (modelled on test-cpp.js).
function makeClient() {
  const jar = {};
  async function call(method, route, body, options) {
    const opts = options || {};
    const headers = Object.assign(
      { 'Content-Type': 'application/json' }, opts.headers || {});
    const cookie = Object.entries(jar)
      .map(([k, v]) => k + '=' + v).join('; ');
    if (cookie && !opts.noCookie) headers.Cookie = cookie;
    if (method !== 'GET' && !opts.noCsrf && jar.hacko_csrf) {
      headers['X-CSRF-Token'] = opts.badCsrf ? '0'.repeat(64) : jar.hacko_csrf;
    }
    const res = await fetch(BASE + route, {
      method,
      headers,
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
    let data = {};
    const text = await res.text();
    try { data = JSON.parse(text); } catch (e) {}
    return { status: res.status, data, text, headers: res.headers };
  }
  return { jar, call };
}

function startServer() {
  const env = Object.assign({}, process.env, {
    PORT: String(PORT), DATA_FILE: dataFile, HOST: '127.0.0.1',
    UPLOAD_DIR: uploadDir, HACKO_ENCRYPTION_KEY: ENC_KEY
  });
  const proc = useNode
    ? spawn('node', ['server.js'], { cwd: __dirname, env, stdio: ['ignore', 'pipe', 'pipe'] })
    : spawn('./hacko-server', [], { cwd: __dirname, env, stdio: ['ignore', 'pipe', 'pipe'] });
  proc.stderr.on('data', d => { process.stderr.write('[server] ' + d); });
  return proc;
}
async function waitForServer() {
  for (let tries = 0; tries < 80; tries++) {
    try {
      await fetch(BASE + '/');
      return;
    } catch (e) {
      await sleep(100);
    }
  }
  throw new Error('server did not start');
}
async function signup(username) {
  const client = makeClient();
  await client.call('GET', '/');
  const res = await client.call('POST', '/api/signup', {
    username, password: username + 'password123', displayName: username
  });
  return { client, res, id: res.data.me && res.data.me.id };
}
function itemsOf(res) {
  return (res.data && (res.data.items || res.data.extras)) || [];
}
function hasItem(res, id) {
  return itemsOf(res).some(i => i.id === id);
}
async function extras(client, kind, room) {
  let route = '/api/extras?kind=' + encodeURIComponent(kind);
  if (room) route += '&room=' + encodeURIComponent(room);
  return client.call('GET', route);
}
async function createExtra(client, kind, room, data, targetId) {
  const body = { kind, data: data || {} };
  if (room) body.room = room;
  if (targetId) body.targetId = targetId;
  return client.call('POST', '/api/extras', body);
}
async function messages(client, room) {
  const res = await client.call('GET',
    '/api/messages?room=' + encodeURIComponent(room));
  return (res.data && res.data.messages) || [];
}
function sseWait(client, needle, timeoutMs) {
  let cancel = null;
  const promise = new Promise(async (resolve) => {
    try {
      const res = await fetch(BASE + '/api/events', {
        headers: { Cookie: 'hacko_session=' + client.jar.hacko_session }
      });
      const reader = res.body.getReader();
      cancel = () => reader.cancel().catch(() => {});
      const decoder = new TextDecoder();
      let buffer = '';
      const timeout = setTimeout(() => { cancel(); resolve(null); },
        timeoutMs || 6000);
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        if (buffer.includes(needle)) {
          clearTimeout(timeout);
          cancel();
          resolve(buffer);
          break;
        }
      }
    } catch (e) { resolve(null); }
  });
  return { promise, cancel: () => { if (cancel) cancel(); } };
}

async function main() {
  console.log('testing ' + (useNode ? 'node server.js' : './hacko-server'));
  let server = startServer();
  try {
    await waitForServer();

    const slackJs = await fetch(BASE + '/js/slack.js');
    check('static /js/slack.js served', slackJs.status === 200);
    await slackJs.text();
    const slackCss = await fetch(BASE + '/css/slack.css');
    check('static /css/slack.css served', slackCss.status === 200);
    await slackCss.text();

    const alice = await signup('alice');
    const bob = await signup('bob');
    const carol = await signup('carol');
    check('alice signs up as first user', alice.res.status === 201 && !!alice.id);
    check('bob and carol sign up',
      bob.res.status === 201 && carol.res.status === 201);

    const chan = await alice.client.call('POST', '/api/channels',
      { name: 'slack-test', topic: 'extras' });
    check('alice creates channel', chan.status === 201);
    const room = chan.data.channel.id;
    await bob.client.call('POST', '/api/channels/' + room + '/join', {});
    await carol.client.call('POST', '/api/channels/' + room + '/join', {});
    const priv = await alice.client.call('POST', '/api/channels', {
      name: 'slack-private', topic: 'private', private: true,
      memberIds: [bob.id]
    });
    check('alice creates private channel', priv.status === 201);
    const privRoom = priv.data.channel.id;

    // Private extras isolation.
    const secretText = 'PLAINTEXT-SECRET-XYZ template body';
    const tpl = await createExtra(alice.client, 'message_template', null,
      { name: 'Greeting', text: secretText });
    check('alice creates private template',
      tpl.status === 201 && tpl.data.item && tpl.data.item.kind === 'message_template');
    const tplId = tpl.data.item.id;
    check('alice lists own template',
      hasItem(await extras(alice.client, 'message_template'), tplId));
    check('bob cannot list alice template',
      !hasItem(await extras(bob.client, 'message_template'), tplId));
    const bobPatch = await bob.client.call('PATCH', '/api/extras/' + tplId,
      { data: { name: 'Hijack', text: 'hijack' } });
    check('bob cannot patch alice template',
      bobPatch.status === 403 || bobPatch.status === 404);
    const bobDelete = await bob.client.call('DELETE', '/api/extras/' + tplId);
    check('bob cannot delete alice template',
      bobDelete.status === 403 || bobDelete.status === 404);
    const tplPatch = await alice.client.call('PATCH', '/api/extras/' + tplId,
      { data: { name: 'Greeting', text: secretText + ' v2' } });
    check('alice patches own template',
      tplPatch.status === 200 &&
      tplPatch.data.item.data.text === secretText + ' v2');
    const carolTpl = await createExtra(carol.client, 'message_template', null,
      { name: 'Carol', text: 'carol template' });
    check('carol creates own template', carolTpl.status === 201);
    check('alice cannot list carol template',
      !hasItem(await extras(alice.client, 'message_template'),
        carolTpl.data.item.id));
    const later = await createExtra(alice.client, 'later_item', null,
      { text: 'read this later' });
    check('alice creates later item', later.status === 201);
    check('later item is private to alice',
      !hasItem(await extras(bob.client, 'later_item'), later.data.item.id));

    // Validation.
    const badKind = await createExtra(alice.client, 'not_a_kind', null, {});
    check('bad kind rejected', badKind.status === 400);
    const badListKind = await alice.client.call('GET',
      '/api/extras?kind=not_a_kind');
    check('bad list kind rejected', badListKind.status === 400);
    const oversize = await createExtra(alice.client, 'personal_note', null,
      { text: 'x'.repeat(25000) });
    check('oversize data rejected',
      oversize.status === 400 || oversize.status === 413);
    const badData = await alice.client.call('POST', '/api/extras',
      { kind: 'personal_note', data: 'not an object' });
    check('non-object data rejected', badData.status === 400);
    const anon = makeClient();
    const anonExtras = await anon.call('GET', '/api/extras?kind=message_template');
    check('extras need login', anonExtras.status === 401);

    // CSRF.
    const noCsrf = await alice.client.call('POST', '/api/extras',
      { kind: 'personal_note', data: { text: 'no csrf' } }, { noCsrf: true });
    check('missing CSRF blocked', noCsrf.status === 403);
    const badCsrf = await alice.client.call('POST', '/api/extras',
      { kind: 'personal_note', data: { text: 'bad csrf' } }, { badCsrf: true });
    check('bad CSRF blocked', badCsrf.status === 403);

    // Channel extras and private channel scope.
    const canvas = await createExtra(alice.client, 'canvas_doc', room,
      { title: 'Plan', content: 'canvas body one' });
    check('alice creates canvas doc', canvas.status === 201);
    const canvasId = canvas.data.item.id;
    check('bob lists canvas doc in channel',
      hasItem(await extras(bob.client, 'canvas_doc', room), canvasId));
    const canvasPatch = await alice.client.call('PATCH',
      '/api/extras/' + canvasId,
      { data: { title: 'Plan', content: 'canvas body two' } });
    check('alice patches canvas doc',
      canvasPatch.status === 200 &&
      canvasPatch.data.item.data.content === 'canvas body two');
    const carolPrivCanvas = await createExtra(carol.client, 'canvas_doc',
      privRoom, { title: 'Nope', content: 'nope' });
    check('nonmember cannot create in private channel',
      carolPrivCanvas.status === 403 || carolPrivCanvas.status === 404);
    const privCanvas = await createExtra(bob.client, 'canvas_doc', privRoom,
      { title: 'Secret plan', content: 'private canvas' });
    check('member creates canvas in private channel',
      privCanvas.status === 201);
    check('nonmember cannot list private channel canvas',
      !hasItem(await extras(carol.client, 'canvas_doc', privRoom),
        privCanvas.data.item.id));

    const board = await createExtra(alice.client, 'list_board', room,
      { title: 'Tasks board' });
    check('alice creates list board', board.status === 201);
    const listItem = await createExtra(bob.client, 'list_item', room,
      { title: 'First task', status: 'todo' }, board.data.item.id);
    check('bob creates list item', listItem.status === 201);
    const itemPatch = await bob.client.call('PATCH',
      '/api/extras/' + listItem.data.item.id,
      { data: { title: 'First task', status: 'done' } });
    check('bob patches own list item',
      itemPatch.status === 200 && itemPatch.data.item.data.status === 'done');
    const itemDelete = await bob.client.call('DELETE',
      '/api/extras/' + listItem.data.item.id);
    check('bob deletes own list item', itemDelete.status === 200);
    check('deleted list item is gone',
      !hasItem(await extras(alice.client, 'list_item', room),
        listItem.data.item.id));

    // Workspace and admin permission blocks.
    const carolGroup = await createExtra(carol.client, 'user_group', null,
      { handle: 'nope', name: 'Nope', members: [bob.id] });
    check('plain member cannot create user group', carolGroup.status === 403);
    const group = await createExtra(alice.client, 'user_group', null,
      { handle: 'team', name: 'The team', members: [bob.id, carol.id] });
    check('admin creates user group', group.status === 201);
    check('bob lists user group',
      hasItem(await extras(bob.client, 'user_group'), group.data.item.id));
    const carolTemplate = await createExtra(carol.client, 'canvas_template',
      null, { name: 'Carol template', content: 'body' });
    check('member creates canvas template', carolTemplate.status === 201);
    const carolBot = await createExtra(carol.client, 'bot_app', null,
      { name: 'Carol bot' });
    check('member cannot create bot app', carolBot.status === 403);
    const botApp = await createExtra(alice.client, 'bot_app', null,
      { name: 'Helper bot' });
    check('admin creates bot app', botApp.status === 201);
    const carolSso = await createExtra(carol.client, 'sso_config', null,
      { provider: 'Example' });
    check('member cannot create sso config', carolSso.status === 403);
    const sso = await createExtra(alice.client, 'sso_config', null,
      { provider: 'Example', enabled: true });
    check('admin creates sso config', sso.status === 201);
    check('member cannot list sso config',
      !hasItem(await extras(carol.client, 'sso_config'), sso.data.item.id));
    check('admin lists sso config',
      hasItem(await extras(alice.client, 'sso_config'), sso.data.item.id));
    const carolDlp = await createExtra(carol.client, 'dlp_rule', room,
      { keyword: 'carolword', pattern: 'carolword' });
    check('member cannot create dlp rule', carolDlp.status === 403);

    // Workflow keyword trigger (separate workflow, runs first).
    const kwFlow = await createExtra(alice.client, 'workflow', room, {
      name: 'Banana flow', triggerType: 'keyword', trigger: 'banana',
      keyword: 'banana',
      steps: [{ type: 'post_message', text: 'keyword workflow fired' }]
    });
    check('alice creates keyword workflow', kwFlow.status === 201);
    const bananaPost = await bob.client.call('POST', '/api/messages',
      { room, text: 'banana time everyone' });
    check('bob posts keyword message', bananaPost.status === 201);
    await sleep(400);
    let roomMsgs = await messages(alice.client, room);
    check('keyword workflow posts message',
      roomMsgs.some(m => m.text.includes('keyword workflow fired')));

    // Workflow manual run: post, DM and task steps.
    const flow = await createExtra(alice.client, 'workflow', room, {
      name: 'Manual flow',
      steps: [
        { type: 'post_message', text: 'workflow hello' },
        { type: 'send_dm', userId: bob.id, text: 'workflow dm xyz' },
        { type: 'create_task', title: 'workflow task xyz' }
      ]
    });
    check('alice creates workflow', flow.status === 201);
    const bobRun = await bob.client.call('POST', '/api/workflows/run',
      { id: flow.data.item.id });
    check('non-owner member cannot run workflow', bobRun.status === 403);
    const run = await alice.client.call('POST', '/api/workflows/run',
      { id: flow.data.item.id });
    check('owner runs workflow', run.status === 200 && run.data.ok === true);
    roomMsgs = await messages(alice.client, room);
    check('workflow run posts message',
      roomMsgs.some(m => m.text.includes('workflow hello')));
    const taskItems = await extras(alice.client, 'list_item', room);
    check('workflow run creates task item',
      itemsOf(taskItems).some(i => i.data && i.data.title === 'workflow task xyz'));
    const dmRoom = 'dm.' + [alice.id, bob.id].sort().join('.');
    const dmMsgs = await messages(bob.client, dmRoom);
    check('workflow run sends DM',
      dmMsgs.some(m => m.text.includes('workflow dm xyz')));

    // Summary and analytics.
    await alice.client.call('POST', '/api/messages',
      { room, text: 'The orchard apples are ready and the orchard team will pick apples.' });
    await bob.client.call('POST', '/api/messages',
      { room, text: 'Apples from the orchard taste great this year.' });
    await carol.client.call('POST', '/api/messages',
      { room, text: 'We decided to sell the orchard apples on Saturday.' });
    await bob.client.call('POST', '/api/messages',
      { room, text: 'Who is bringing crates for the apples?' });
    const summary = await alice.client.call('GET',
      '/api/summary?room=' + encodeURIComponent(room));
    check('summary works', summary.status === 200);
    check('summary has extractive lines',
      Array.isArray(summary.data.summary) && summary.data.summary.length > 0);
    check('summary counts messages', summary.data.messageCount >= 5);
    check('summary has decisions and questions arrays',
      Array.isArray(summary.data.decisions) &&
      Array.isArray(summary.data.questions));
    const privSummary = await carol.client.call('GET',
      '/api/summary?room=' + encodeURIComponent(privRoom));
    check('summary blocked for private channel nonmember',
      privSummary.status === 403);
    const analytics = await alice.client.call('GET', '/api/analytics');
    check('admin analytics works', analytics.status === 200);
    check('analytics has totals',
      analytics.data.totals && analytics.data.totals.users >= 3 &&
      analytics.data.totals.messages >= 5);
    check('analytics has byDay and topChannels',
      Array.isArray(analytics.data.byDay) &&
      Array.isArray(analytics.data.topChannels));
    const carolAnalytics = await carol.client.call('GET', '/api/analytics');
    check('member analytics blocked', carolAnalytics.status === 403);

    // Huddles.
    const huddleJoin = await alice.client.call('POST', '/api/huddles/join',
      { room });
    check('alice joins huddle',
      huddleJoin.status === 200 &&
      (huddleJoin.data.participants || []).some(p => p.userId === alice.id));
    const huddleState = await bob.client.call('GET',
      '/api/huddles?room=' + encodeURIComponent(room));
    check('bob sees huddle participants',
      huddleState.status === 200 &&
      (huddleState.data.participants || []).some(p => p.userId === alice.id));
    const bobJoin = await bob.client.call('POST', '/api/huddles/join', { room });
    check('bob joins huddle',
      bobJoin.status === 200 &&
      (bobJoin.data.participants || []).length >= 2);
    const muteState = await bob.client.call('POST', '/api/huddles/state',
      { room, muted: true, sharing: false });
    check('bob updates huddle state',
      muteState.status === 200 &&
      (muteState.data.participants || [])
        .some(p => p.userId === bob.id && p.muted));
    if (useNode) {
      const huddleList = await alice.client.call('GET', '/api/huddles');
      check('huddle list works',
        huddleList.status === 200 &&
        (huddleList.data.huddles || []).some(h => h.room === room));
    } else {
      console.log('skip - huddle list without room (C++ needs a room)');
    }
    const carolHuddle = await carol.client.call('POST', '/api/huddles/join',
      { room: privRoom });
    check('nonmember cannot join private huddle', carolHuddle.status === 403);
    const aliceLeave = await alice.client.call('POST', '/api/huddles/leave',
      { room });
    check('alice leaves huddle',
      aliceLeave.status === 200 &&
      !(aliceLeave.data.participants || []).some(p => p.userId === alice.id));
    await bob.client.call('POST', '/api/huddles/leave', { room });

    // Call signal kinds.
    const signal = await alice.client.call('POST', '/api/call/signal',
      { kind: 'raise-hand', room, toUserId: bob.id, userId: bob.id, data: {} });
    check('raise-hand call signal works', signal.status === 200);
    const chatSignal = await alice.client.call('POST', '/api/call/signal',
      { kind: 'call-chat', room, toUserId: bob.id, userId: bob.id, data: { text: 'hi' } });
    check('call-chat signal works', chatSignal.status === 200);
    const badSignal = await alice.client.call('POST', '/api/call/signal',
      { kind: 'not-a-kind', room, toUserId: bob.id, userId: bob.id, data: {} });
    check('bad call signal kind rejected', badSignal.status === 400);

    // External invite accept and reuse block.
    const erin = await signup('erin');
    check('erin signs up', erin.res.status === 201);
    const invite = await createExtra(alice.client, 'external_invite', privRoom,
      { email: 'erin@example.com', note: 'come in' });
    check('admin creates external invite', invite.status === 201);
    const inviteToken = invite.data.inviteToken || invite.data.token;
    check('external invite token shown once',
      typeof inviteToken === 'string' && inviteToken.length >= 16);
    const inviteList = await extras(alice.client, 'external_invite', privRoom);
    check('invite list does not leak token',
      !JSON.stringify(inviteList.data).includes(inviteToken));
    const erinBefore = await erin.client.call('GET',
      '/api/messages?room=' + encodeURIComponent(privRoom));
    check('erin cannot read private channel before invite',
      erinBefore.status === 403);
    const accept = await erin.client.call('POST', '/api/external/accept',
      { token: inviteToken });
    check('erin accepts external invite', accept.status === 200);
    const erinAfter = await erin.client.call('GET',
      '/api/messages?room=' + encodeURIComponent(privRoom));
    check('erin can read private channel after invite',
      erinAfter.status === 200);
    const reuse = await bob.client.call('POST', '/api/external/accept',
      { token: inviteToken });
    check('external invite reuse blocked',
      reuse.status === 404 || reuse.status === 410);
    const badAccept = await bob.client.call('POST', '/api/external/accept',
      { token: 'not-a-real-token' });
    check('bad external token rejected',
      badAccept.status === 404 || badAccept.status === 410);

    // API token bearer read.
    const apiTokenRes = await createExtra(alice.client, 'api_token', null,
      { name: 'Script token', scopes: ['read'] });
    check('alice creates api token', apiTokenRes.status === 201);
    const apiToken = apiTokenRes.data.apiToken || apiTokenRes.data.token;
    check('api token shown once',
      typeof apiToken === 'string' && apiToken.length >= 16);
    const tokenList = await extras(alice.client, 'api_token');
    check('api token list does not leak token',
      !JSON.stringify(tokenList.data).includes(apiToken));
    const bearerClient = makeClient();
    const bearerMe = await bearerClient.call('GET', '/api/me', null, {
      noCookie: true, headers: { Authorization: 'Bearer ' + apiToken }
    });
    check('bearer token reads /api/me',
      bearerMe.status === 200 && bearerMe.data.me &&
      bearerMe.data.me.username === 'alice');
    const bearerExtras = await bearerClient.call('GET',
      '/api/extras?kind=message_template', null, {
        noCookie: true, headers: { Authorization: 'Bearer ' + apiToken }
      });
    check('bearer token reads extras',
      bearerExtras.status === 200 && hasItem(bearerExtras, tplId));
    const badBearer = await bearerClient.call('GET', '/api/me', null, {
      noCookie: true, headers: { Authorization: 'Bearer wrong-token' }
    });
    check('bad bearer token rejected', badBearer.status === 401);
    const writeTokenRes = await createExtra(alice.client, 'api_token', null,
      { name: 'Write only', scopes: ['write'] });
    const writeToken = writeTokenRes.data.apiToken || writeTokenRes.data.token;
    const writeBearer = await bearerClient.call('GET', '/api/me', null, {
      noCookie: true, headers: { Authorization: 'Bearer ' + writeToken }
    });
    check('write-only token cannot read',
      writeBearer.status === 401 || writeBearer.status === 403);

    // Join request approve.
    const frank = await signup('frank');
    check('frank signs up', frank.res.status === 201);
    const joinReq = await createExtra(frank.client, 'join_request', privRoom,
      { status: 'pending', note: 'Please let me join.' });
    check('frank requests to join private channel', joinReq.status === 201);
    check('frank lists own join request',
      hasItem(await extras(frank.client, 'join_request'),
        joinReq.data.item.id));
    check('plain member cannot list join requests',
      !hasItem(await extras(carol.client, 'join_request'),
        joinReq.data.item.id));
    check('admin lists join request',
      hasItem(await extras(alice.client, 'join_request'),
        joinReq.data.item.id));
    const frankBefore = await frank.client.call('GET',
      '/api/messages?room=' + encodeURIComponent(privRoom));
    check('frank cannot read private channel before approval',
      frankBefore.status === 403);
    const approve = await alice.client.call('PATCH',
      '/api/extras/' + joinReq.data.item.id,
      { data: { status: 'approved', note: 'Please let me join.' } });
    check('admin approves join request', approve.status === 200);
    const frankAfter = await frank.client.call('GET',
      '/api/messages?room=' + encodeURIComponent(privRoom));
    check('frank can read private channel after approval',
      frankAfter.status === 200);

    // Message report visibility.
    const report = await createExtra(carol.client, 'message_report', room,
      { messageId: bananaPost.data.message.id, reason: 'spam' });
    check('carol reports a message', report.status === 201);
    check('plain member cannot list reports',
      !hasItem(await extras(bob.client, 'message_report', room),
        report.data.item.id));
    check('admin lists reports',
      hasItem(await extras(alice.client, 'message_report', room),
        report.data.item.id));

    // Broadcast mention posting permission.
    const posting = await createExtra(alice.client, 'posting_permission', room,
      { broadcast: 'mods', whoCanBroadcast: 'mods', whoCanPost: 'everyone' });
    check('admin creates posting permission', posting.status === 201);
    const carolBroadcast = await carol.client.call('POST', '/api/messages',
      { room, text: '@channel hello all' });
    check('member broadcast mention blocked', carolBroadcast.status === 403);
    const aliceBroadcast = await alice.client.call('POST', '/api/messages',
      { room, text: '@channel hello from admin' });
    check('admin broadcast mention allowed', aliceBroadcast.status === 201);
    const carolNormal = await carol.client.call('POST', '/api/messages',
      { room, text: 'normal message from carol' });
    check('member normal message still allowed', carolNormal.status === 201);
    await alice.client.call('DELETE', '/api/extras/' + posting.data.item.id);

    // User group mention event over SSE.
    const mentionWait = sseWait(bob.client, 'groupId', 6000);
    await sleep(300);
    await alice.client.call('POST', '/api/messages',
      { room, text: '@team standup time' });
    const mentionData = await mentionWait.promise;
    check('user group mention event reaches member', !!mentionData);

    // DLP rule enforcement.
    const dlp = await createExtra(alice.client, 'dlp_rule', room,
      { keyword: 'secretword', pattern: 'secretword', action: 'Block message' });
    check('admin creates dlp rule', dlp.status === 201);
    const dlpPost = await carol.client.call('POST', '/api/messages',
      { room, text: 'the secretword is out' });
    check('dlp rule blocks message', dlpPost.status === 400);
    const cleanPost = await carol.client.call('POST', '/api/messages',
      { room, text: 'a clean message' });
    check('clean message passes dlp', cleanPost.status === 201);
    await alice.client.call('DELETE', '/api/extras/' + dlp.data.item.id);
    const afterDlp = await carol.client.call('POST', '/api/messages',
      { room, text: 'secretword again now the rule is gone' });
    check('message passes after dlp rule deleted', afterDlp.status === 201);

    // Guest restrictions.
    const dave = await signup('dave');
    check('dave signs up', dave.res.status === 201);
    const makeGuest = await alice.client.call('POST', '/api/admin/role',
      { userId: dave.id, role: 'guest' });
    check('admin makes dave a guest', makeGuest.status === 200);
    const daveMe = await dave.client.call('GET', '/api/me');
    check('guest does not see unjoined channel',
      !(daveMe.data.channels || []).some(c => c.id === room));
    const daveRead = await dave.client.call('GET',
      '/api/messages?room=' + encodeURIComponent(room));
    check('guest cannot read unjoined channel', daveRead.status === 403);
    const daveJoin = await dave.client.call('POST',
      '/api/channels/' + room + '/join', {});
    check('guest cannot join channel alone', daveJoin.status === 403);
    const daveChannel = await dave.client.call('POST', '/api/channels',
      { name: 'dave-channel' });
    check('guest cannot create channel', daveChannel.status === 403);
    const daveTemplate = await createExtra(dave.client, 'canvas_template',
      null, { name: 'Guest template' });
    check('guest cannot create workspace template',
      daveTemplate.status === 403);
    const inviteDave = await alice.client.call('POST',
      '/api/channels/' + room + '/invite', { userId: dave.id });
    check('admin invites guest into channel', inviteDave.status === 200);
    const daveMe2 = await dave.client.call('GET', '/api/me');
    check('guest sees invited channel',
      (daveMe2.data.channels || []).some(c => c.id === room));
    const davePost = await dave.client.call('POST', '/api/messages',
      { room, text: 'hello from the guest' });
    check('guest can post in invited channel', davePost.status === 201);
    const davePriv = await dave.client.call('GET',
      '/api/messages?room=' + encodeURIComponent(privRoom));
    check('guest still cannot see private channel', davePriv.status === 403);

    // Node-only fast schedule and retention checks.
    if (useNode) {
      const schedFlow = await createExtra(alice.client, 'workflow', room, {
        name: 'Scheduled flow', triggerType: 'schedule',
        scheduleEverySec: 2, everySec: 2,
        steps: [{ type: 'post_message', text: 'scheduled workflow fired' }]
      });
      check('alice creates scheduled workflow', schedFlow.status === 201);
      await sleep(3600);
      roomMsgs = await messages(alice.client, room);
      check('scheduled workflow fires',
        roomMsgs.some(m => m.text.includes('scheduled workflow fired')));
      await alice.client.call('DELETE',
        '/api/extras/' + schedFlow.data.item.id);

      const retChan = await alice.client.call('POST', '/api/channels',
        { name: 'retention-test' });
      const retRoom = retChan.data.channel.id;
      await alice.client.call('POST', '/api/messages',
        { room: retRoom, text: 'old retention message' });
      const retention = await createExtra(alice.client, 'retention_policy',
        retRoom, { maxAgeSec: 1 });
      check('admin creates retention policy', retention.status === 201);
      await sleep(2600);
      const retMsgs = await messages(alice.client, retRoom);
      check('retention soft-deletes old message',
        !retMsgs.some(m => !m.deleted &&
          m.text.includes('old retention message')));
    } else {
      console.log('skip - scheduled workflow and retention timing on C++');
    }

    // Persistence and encryption at rest.
    server.kill('SIGTERM');
    await sleep(600);
    let dbBytes = Buffer.alloc(0);
    for (const suffix of ['', '-wal']) {
      try {
        dbBytes = Buffer.concat([dbBytes, fs.readFileSync(dataFile + suffix)]);
      } catch (e) {}
    }
    check('database file exists', dbBytes.length > 0);
    check('extras plaintext not in database file',
      !dbBytes.includes(Buffer.from('PLAINTEXT-SECRET-XYZ')));
    check('api token plaintext not in database file',
      !dbBytes.includes(Buffer.from(apiToken)));
    check('invite token plaintext not in database file',
      !dbBytes.includes(Buffer.from(inviteToken)));

    server = startServer();
    await waitForServer();
    const aliceAgain = makeClient();
    await aliceAgain.call('GET', '/');
    const relogin = await aliceAgain.call('POST', '/api/login',
      { username: 'alice', password: 'alicepassword123' });
    check('alice logs in after restart', relogin.status === 200);
    check('extras survive restart',
      hasItem(await extras(aliceAgain, 'message_template'), tplId));
    check('canvas survives restart',
      hasItem(await extras(aliceAgain, 'canvas_doc', room), canvasId));
    const bearerAfter = await makeClient().call('GET', '/api/me', null, {
      noCookie: true, headers: { Authorization: 'Bearer ' + apiToken }
    });
    check('api token survives restart',
      bearerAfter.status === 200 && bearerAfter.data.me &&
      bearerAfter.data.me.username === 'alice');
  } finally {
    try { server.kill('SIGTERM'); } catch (e) {}
    await sleep(300);
    for (const suffix of ['', '-wal', '-shm', '.key']) {
      try { fs.unlinkSync(dataFile + suffix); } catch (e) {}
    }
    try { fs.rmSync(uploadDir, { recursive: true, force: true }); } catch (e) {}
  }

  console.log('\n' + passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
