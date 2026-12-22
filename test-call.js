// Call tests: signaling contract exactly as public/js/call.js sends it,
// plus a DOM/RTC stub harness running two real call.js clients against
// each other. Runs C++ server by default, HACKO_NODE=1 for server.js.
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');

let passed = 0, failed = 0;
function check(name, cond) {
  if (cond) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

function makeClient(base) {
  const jar = {};
  async function call(method, route, body, options) {
    const opts = options || {};
    const headers = Object.assign({}, opts.headers || {});
    if (body !== undefined && !headers['Content-Type'])
      headers['Content-Type'] = 'application/json';
    const cookie = Object.entries(jar).map(([k, v]) => k + '=' + v).join('; ');
    if (cookie) headers.Cookie = cookie;
    if (method !== 'GET' && jar.hacko_csrf)
      headers['X-CSRF-Token'] = jar.hacko_csrf;
    const res = await fetch(base + route, {
      method, headers,
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    const setCookies = typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : [res.headers.get('set-cookie')].filter(Boolean);
    for (const sc of setCookies) {
      const pair = sc.split(';')[0];
      const eq = pair.indexOf('=');
      if (eq > 0) jar[pair.slice(0, eq).trim()] = pair.slice(eq + 1).trim();
    }
    const text = await res.text();
    let data = {};
    try { data = JSON.parse(text); } catch (e) {}
    return { status: res.status, data, text, headers: res.headers };
  }
  return { jar, call };
}

// SSE collector: parses event/data frames like EventSource does.
function sseCollect(base, client) {
  const events = [];
  let reader = null;
  const ready = (async () => {
    const res = await fetch(base + '/api/events', {
      headers: { Cookie: 'hacko_session=' + client.jar.hacko_session }
    });
    reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    (async () => {
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          let idx;
          while ((idx = buffer.indexOf('\n\n')) >= 0) {
            const frame = buffer.slice(0, idx);
            buffer = buffer.slice(idx + 2);
            let event = 'message', data = '';
            for (const line of frame.split('\n')) {
              if (line.startsWith('event:')) event = line.slice(6).trim();
              if (line.startsWith('data:')) data += line.slice(5).trim();
            }
            let parsed = null;
            try { parsed = JSON.parse(data); } catch (e) {}
            events.push({ event, data: parsed, raw: data });
          }
        }
      } catch (e) {}
    })();
    return res;
  })();
  async function waitFor(pred, timeoutMs) {
    const end = Date.now() + (timeoutMs || 4000);
    while (Date.now() < end) {
      const hit = events.find(pred);
      if (hit) return hit;
      await sleep(25);
    }
    return null;
  }
  return { events, ready, waitFor,
    close: () => { if (reader) reader.cancel().catch(() => {}); } };
}
const callSignal = kind => e =>
  e.event === 'call_signal' && e.data && e.data.kind === kind;

// ---- DOM / RTC stub harness -------------------------------------------
class El {
  constructor(tag, registry) {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.registry = registry;
    this._classes = new Set();
    this.dataset = {};
    this.style = {};
    this._text = '';
    this.parent = null;
    const self = this;
    this.classList = {
      add: (...c) => c.forEach(x => self._classes.add(x)),
      remove: (...c) => c.forEach(x => self._classes.delete(x)),
      toggle: (c, force) => {
        if (force === undefined) force = !self._classes.has(c);
        if (force) self._classes.add(c); else self._classes.delete(c);
        return force;
      },
      contains: c => self._classes.has(c)
    };
  }
  set className(v) { this._classes = new Set(String(v).split(/\s+/).filter(Boolean)); }
  get className() { return [...this._classes].join(' '); }
  set id(v) { this._id = v; if (this.registry) this.registry[v] = this; }
  get id() { return this._id; }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() {
    return this._text + this.children.map(c => c.textContent).join('');
  }
  set innerHTML(v) {
    this.children = [];
    this._text = '';
    if (!v) return;
    // Register any ids in the markup so $(id) finds them, like a browser.
    for (const m of String(v).matchAll(/id="([^"]+)"/g)) {
      const el = new El('div', this.registry);
      el.id = m[1];
      this.appendChild(el);
    }
    this._html = String(v);
  }
  get innerHTML() { return this._html || ''; }
  appendChild(child) {
    child.parent = this;
    this.children.push(child);
    return child;
  }
  remove() {
    if (this.parent)
      this.parent.children = this.parent.children.filter(c => c !== this);
  }
  setAttribute(k, v) { this[k] = v; }
  addEventListener() {}
  querySelector() { return null; }
  querySelectorAll() { return []; }
  play() { return Promise.resolve(); }
}
class FakeTrack {
  constructor(kind, label) {
    this.kind = kind; this.label = label || kind;
    this.enabled = true; this.muted = false; this.readyState = 'live';
  }
  stop() { this.readyState = 'ended'; if (this.onended) this.onended(); }
}
class FakeStream {
  constructor(tracks) { this.tracks = tracks || []; }
  getTracks() { return this.tracks.slice(); }
  getAudioTracks() { return this.tracks.filter(t => t.kind === 'audio'); }
  getVideoTracks() { return this.tracks.filter(t => t.kind === 'video'); }
  addTrack(t) { if (!this.tracks.includes(t)) this.tracks.push(t); }
}
class FakePC {
  constructor(config, owner) {
    this.config = config; this.owner = owner;
    this.signalingState = 'stable';
    this.connectionState = 'new';
    this.localDescription = null; this.remoteDescription = null;
    this.senders = []; this.iceAdded = []; this.restartCount = 0;
    owner.pcs.push(this);
  }
  addTrack(track, stream) {
    const sender = { track, stream,
      replaceTrack: async t => { sender.track = t; } };
    this.senders.push(sender);
    if (this.onnegotiationneeded)
      queueMicrotask(() => this.onnegotiationneeded && this.onnegotiationneeded());
    return sender;
  }
  getSenders() { return this.senders; }
  async createOffer() {
    return { type: 'offer', sdp: 'v=0 offer-from-' + this.owner.me.id };
  }
  async createAnswer() {
    return { type: 'answer', sdp: 'v=0 answer-from-' + this.owner.me.id };
  }
  async setLocalDescription(desc) {
    this.localDescription = desc;
    this.signalingState = desc.type === 'offer' ? 'have-local-offer' : 'stable';
  }
  async setRemoteDescription(desc) {
    if (desc.type === 'rollback') { this.signalingState = 'stable'; return; }
    this.remoteDescription = desc;
    this.signalingState = desc.type === 'offer' ? 'have-remote-offer' : 'stable';
  }
  async addIceCandidate(c) { this.iceAdded.push(c); }
  restartIce() {
    this.restartCount++;
    if (this.onnegotiationneeded)
      queueMicrotask(() => this.onnegotiationneeded && this.onnegotiationneeded());
  }
  close() { this.connectionState = 'closed'; this.signalingState = 'closed'; }
  fireIce(candidate) {
    if (this.onicecandidate) this.onicecandidate({ candidate });
  }
  setState(s) {
    this.connectionState = s;
    if (this.onconnectionstatechange) this.onconnectionstatechange();
  }
}

// One simulated browser tab running the real call.js.
function makeTab(me, users, routeSignal) {
  const registry = {};
  const tab = { me, pcs: [], toasts: [], signalsSent: [] };
  const document = {
    body: new El('body', registry),
    createElement: tag => new El(tag, registry)
  };
  const H = {
    state: { me, room: null, roomKind: null, dmUser: null },
    $: id => registry[id] || null,
    toast: msg => tab.toasts.push(msg),
    userById: id => users.find(u => u.id === id) || null,
    channelById: id => tab.channels.find(c => c.id === id) || null,
    dmRoomId: other => 'dm.' + [me.id, other].sort().join('.'),
    isOnline: () => true,
    csrfToken: () => 'x'.repeat(64),
    api: async (route, opts) => {
      opts = opts || {};
      if (route === '/api/call/config')
        return { iceServers: [{ urls: ['stun:stun.l.google.com:19302'] }] };
      if (route === '/api/call/signal') {
        tab.signalsSent.push(opts.body);
        // Deliver to the other tab like the server SSE relay does.
        await routeSignal(me.id, opts.body);
        return { ok: true };
      }
      const m = route.match(/^\/api\/channels\/([^/]+)\/members$/);
      if (m) {
        const ch = tab.channels.find(c => c.id === m[1]);
        return { members: (ch ? ch.members : []).map(id => ({ id })) };
      }
      throw new Error('unexpected api ' + route);
    }
  };
  tab.H = H;
  tab.channels = [];
  tab.registry = registry;
  const window = {
    Hacko: H,
    RTCPeerConnection: class extends FakePC {
      constructor(config) { super(config, tab); }
    },
    MediaStream: FakeStream,
    addEventListener: () => {},
    setTimeout, clearTimeout, setInterval, clearInterval
  };
  const navigator = {
    mediaDevices: {
      getUserMedia: async constraints => {
        const tracks = [];
        if (constraints.audio) tracks.push(new FakeTrack('audio', 'mic'));
        if (constraints.video) tracks.push(new FakeTrack('video', 'cam'));
        return new FakeStream(tracks);
      },
      getDisplayMedia: async () =>
        new FakeStream([new FakeTrack('video', 'screen')])
    }
  };
  const sandbox = {
    window, document, navigator, console,
    MediaStream: FakeStream,
    RTCPeerConnection: window.RTCPeerConnection,
    setTimeout, clearTimeout, setInterval, clearInterval, queueMicrotask
  };
  window.window = window;
  vm.createContext(sandbox);
  const code = fs.readFileSync(path.join(__dirname, 'public/js/call.js'), 'utf8');
  vm.runInContext(code, sandbox);
  tab.clickButton = label => {
    const box = registry['call-actions'];
    const btn = box && box.children.find(b => b.textContent === label);
    if (!btn) return false;
    btn.onclick();
    return true;
  };
  tab.buttonLabels = () =>
    (registry['call-actions'] ? registry['call-actions'].children : [])
      .map(b => b.textContent);
  tab.status = () =>
    registry['call-status'] ? registry['call-status'].textContent : '';
  return tab;
}

async function domHarness() {
  const alice = { id: 'u_alice', displayName: 'Alice', username: 'alice' };
  const bob = { id: 'u_bob', displayName: 'Bob', username: 'bob' };
  const users = [alice, bob];
  const tabs = {};
  async function route(fromId, body) {
    const target = tabs[body.toUserId];
    if (!target) return;
    // Exact server SSE payload shape.
    await target.H.onCallSignal({
      fromUserId: fromId, toUserId: body.toUserId,
      kind: body.kind, room: body.room || '', data: body.data || null
    });
  }
  tabs[alice.id] = makeTab(alice, users, route);
  tabs[bob.id] = makeTab(bob, users, route);
  const A = tabs[alice.id], B = tabs[bob.id];

  // Ring -> incoming -> accept -> offer -> answer.
  await A.H.startCall(bob, { video: true });
  check('harness: caller ringing', A.H.inCall() &&
    A.signalsSent.some(s => s.kind === 'ring' && s.toUserId === bob.id &&
      s.room === 'dm.u_alice.u_bob' && s.data.callId));
  check('harness: callee sees incoming', B.H.inCall() &&
    B.buttonLabels().includes('Accept'));
  check('harness: accept button wired', B.clickButton('Accept'));
  await sleep(50);
  check('harness: offer reached callee pc',
    B.pcs.length === 1 && !!B.pcs[0].remoteDescription &&
    B.pcs[0].remoteDescription.type === 'offer');
  check('harness: answer reached caller pc',
    A.pcs.length === 1 && !!A.pcs[0].remoteDescription &&
    A.pcs[0].remoteDescription.type === 'answer');
  check('harness: pc built with server iceServers',
    A.pcs[0].config.iceServers[0].urls[0].startsWith('stun:'));

  // Trickle ICE both ways, exact candidate payload call.js sends.
  A.pcs[0].fireIce({ candidate: 'candidate:1 1 udp 1 1.2.3.4 5000 typ host',
    sdpMid: '0', sdpMLineIndex: 0, usernameFragment: 'abcd',
    toJSON() { return { candidate: this.candidate, sdpMid: this.sdpMid,
      sdpMLineIndex: this.sdpMLineIndex,
      usernameFragment: this.usernameFragment }; } });
  B.pcs[0].fireIce({ candidate: 'candidate:2 1 udp 1 5.6.7.8 5001 typ srflx',
    sdpMid: '0', sdpMLineIndex: 0, usernameFragment: 'efgh',
    toJSON() { return { candidate: this.candidate, sdpMid: this.sdpMid,
      sdpMLineIndex: this.sdpMLineIndex,
      usernameFragment: this.usernameFragment }; } });
  await sleep(50);
  check('harness: ice candidate applied at callee',
    B.pcs[0].iceAdded.length === 1 &&
    B.pcs[0].iceAdded[0].candidate.includes('candidate:1'));
  check('harness: ice candidate applied at caller',
    A.pcs[0].iceAdded.length === 1 &&
    A.pcs[0].iceAdded[0].candidate.includes('candidate:2'));

  // Connected state shows plain text.
  A.pcs[0].setState('connected');
  B.pcs[0].setState('connected');
  await sleep(20);
  check('harness: connected status text', /On call|Connected/.test(A.status()));

  // Screen share replaces the video sender track and notifies peer.
  const before = A.pcs[0].senders.find(s => s.track && s.track.kind === 'video');
  await A.H.toggleCallScreenShare();
  await sleep(20);
  check('harness: screen share replaces video track',
    A.H.callSharing() && before.track.label === 'screen');
  check('harness: screen-start signal sent',
    A.signalsSent.some(s => s.kind === 'screen-start'));
  await A.H.toggleCallScreenShare();
  await sleep(20);
  check('harness: stop sharing restores camera track',
    !A.H.callSharing() && before.track.label === 'cam');

  // Failed ICE: clear Failed state, Retry button, restart + new offer.
  const offersBefore = A.signalsSent.filter(s => s.kind === 'offer').length;
  A.pcs[0].setState('failed');
  await sleep(20);
  check('harness: failed state is shown, call kept for retry',
    A.H.inCall() && /Failed/.test(A.status()));
  check('harness: retry button offered', A.buttonLabels().includes('Retry'));
  check('harness: retry button wired', A.clickButton('Retry'));
  await sleep(50);
  check('harness: retry restarts ICE and re-offers',
    A.pcs[0].restartCount >= 1 &&
    A.signalsSent.filter(s => s.kind === 'offer').length > offersBefore);

  // Hangup ends both sides.
  A.H.leaveCall();
  await sleep(50);
  check('harness: hangup ends caller', !A.H.inCall());
  check('harness: hangup ends callee', !B.H.inCall());

  // Huddle join: join signal + offer to existing participant.
  const chan = { id: 'c1', name: 'general', members: [alice.id, bob.id] };
  A.channels = [chan]; B.channels = [chan];
  await B.H.joinHuddleCall('c1', 'Huddle - #general', { participants: [] });
  await A.H.joinHuddleCall('c1', 'Huddle - #general',
    { participants: [bob.id] });
  await sleep(200);
  check('harness: huddle join signal sent',
    A.signalsSent.some(s => s.kind === 'join' && s.data.huddle === true));
  check('harness: huddle peers connected by offer/answer',
    A.pcs.length >= 2 && B.pcs.length >= 2 &&
    !!B.pcs[B.pcs.length - 1].remoteDescription);
  A.H.leaveCall(); B.H.leaveCall();
  await sleep(20);
  check('harness: huddle leave cleans up', !A.H.inCall() && !B.H.inCall());
}

async function main() {
  const useNode = process.env.HACKO_NODE === '1';
  const port = useNode ? 3492 : 3491;
  const base = 'http://127.0.0.1:' + port;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-call-'));
  const server = spawn(useNode ? 'node' : './hacko-server',
    useNode ? ['server.js'] : [], {
      cwd: __dirname,
      env: Object.assign({}, process.env, {
        PORT: String(port), HOST: '127.0.0.1',
        DATA_FILE: path.join(dir, 'hacko.db'),
        UPLOAD_DIR: path.join(dir, 'uploads')
      }),
      stdio: ['ignore', 'pipe', 'pipe']
    });
  let log = '';
  server.stdout.on('data', d => { log += d; });
  server.stderr.on('data', d => { log += d; });
  const collectors = [];
  try {
    let up = false;
    for (let i = 0; i < 100; i++) {
      try { await fetch(base + '/'); up = true; break; }
      catch (e) { await sleep(100); }
    }
    check('server starts', up);
    if (!up) throw new Error(log);

    async function signup(name) {
      const c = makeClient(base);
      const home = await c.call('GET', '/');
      const res = await c.call('POST', '/api/signup', {
        username: name, password: name + '-password-1',
        displayName: name, email: name + '@example.com'
      });
      return { client: c, home, id: res.data.me && res.data.me.id, res };
    }
    const alice = await signup('alice');
    const bob = await signup('bob');
    const carol = await signup('carol');
    check('signups', !!(alice.id && bob.id && carol.id));

    // Headers must not block the call hardware on our own page.
    const pp = alice.home.headers.get('permissions-policy') || '';
    check('permissions policy allows camera for self',
      pp.includes('camera=(self)'));
    check('permissions policy allows microphone for self',
      pp.includes('microphone=(self)'));
    check('permissions policy allows screen share for self',
      pp.includes('display-capture=(self)'));
    const csp = alice.home.headers.get('content-security-policy') || '';
    check('csp allows blob media for voice notes and clips',
      csp.includes('media-src') && csp.includes('blob:'));

    // ICE config shape RTCPeerConnection expects.
    const config = await alice.client.call('GET', '/api/call/config');
    const ice = config.data.iceServers;
    check('call config iceServers shape', config.status === 200 &&
      Array.isArray(ice) && ice.length >= 1 &&
      (typeof ice[0].urls === 'string' || Array.isArray(ice[0].urls)) &&
      String(Array.isArray(ice[0].urls) ? ice[0].urls[0] : ice[0].urls)
        .startsWith('stun:'));

    const sseA = sseCollect(base, alice.client);
    const sseB = sseCollect(base, bob.client);
    const sseC = sseCollect(base, carol.client);
    collectors.push(sseA, sseB, sseC);
    await Promise.all([sseA.ready, sseB.ready, sseC.ready]);
    await sleep(200);

    // DM call, payloads copied from call.js signal().
    const dmRoom = 'dm.' + [alice.id, bob.id].sort().join('.');
    const callId = 'testcall1';
    const sig = (from, to, kind, room, data) =>
      from.client.call('POST', '/api/call/signal', {
        toUserId: to.id, kind, room,
        data: Object.assign({}, data, { room, callId })
      });
    let r = await sig(alice, bob, 'ring', dmRoom,
      { video: true, participants: [alice.id, bob.id], fromName: 'alice' });
    check('ring accepted', r.status === 200);
    let ev = await sseB.waitFor(callSignal('ring'));
    check('ring reaches callee over SSE', !!ev &&
      ev.data.fromUserId === alice.id && ev.data.data.video === true &&
      ev.data.data.callId === callId);
    await sleep(150);
    check('ring does not leak to third user',
      !sseC.events.some(callSignal('ring')));

    r = await sig(bob, alice, 'accept', dmRoom, { video: true });
    check('accept accepted', r.status === 200);
    ev = await sseA.waitFor(callSignal('accept'));
    check('accept reaches caller', !!ev && ev.data.fromUserId === bob.id);

    const offerSdp = 'v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\n' +
      'a=ice-ufrag:abcd\r\na=ice-pwd:secretpassword123456\r\n' +
      'a=fingerprint:sha-256 AA:BB\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n';
    r = await sig(alice, bob, 'offer', dmRoom,
      { type: 'offer', sdp: offerSdp, video: true, huddle: false });
    check('offer accepted', r.status === 200);
    ev = await sseB.waitFor(callSignal('offer'));
    check('offer SDP intact at callee', !!ev &&
      ev.data.data.sdp === offerSdp && ev.data.data.type === 'offer');

    r = await sig(bob, alice, 'answer', dmRoom,
      { type: 'answer', sdp: offerSdp.replace('offer', 'answer') });
    check('answer accepted', r.status === 200);
    ev = await sseA.waitFor(callSignal('answer'));
    check('answer reaches caller', !!ev && ev.data.data.type === 'answer');

    // ICE candidates exactly as onicecandidate + signal() sends them:
    // data is the candidate JSON plus room/callId merged in.
    const candA = { candidate: 'candidate:1 1 udp 2122260223 192.168.1.5 54321 typ host',
      sdpMid: '0', sdpMLineIndex: 0, usernameFragment: 'abcd' };
    r = await sig(alice, bob, 'ice', dmRoom, candA);
    check('ice candidate accepted', r.status === 200);
    ev = await sseB.waitFor(callSignal('ice'));
    check('ice candidate fields intact at callee', !!ev &&
      ev.data.data.candidate === candA.candidate &&
      ev.data.data.sdpMid === '0' && ev.data.data.sdpMLineIndex === 0 &&
      ev.data.data.usernameFragment === 'abcd');
    const candB = { candidate: 'candidate:2 1 udp 1686052607 203.0.113.9 61000 typ srflx raddr 192.168.1.5 rport 54321',
      sdpMid: '0', sdpMLineIndex: 0, usernameFragment: 'efgh' };
    r = await sig(bob, alice, 'ice', dmRoom, candB);
    ev = await sseA.waitFor(callSignal('ice'));
    check('srflx candidate reaches caller', r.status === 200 && !!ev &&
      ev.data.data.candidate === candB.candidate);

    r = await sig(alice, bob, 'screen-start', dmRoom, {});
    ev = await sseB.waitFor(callSignal('screen-start'));
    check('screen-start relayed', r.status === 200 && !!ev);
    r = await sig(alice, bob, 'screen-stop', dmRoom, {});
    ev = await sseB.waitFor(callSignal('screen-stop'));
    check('screen-stop relayed', r.status === 200 && !!ev);

    r = await sig(alice, bob, 'hangup', dmRoom, {});
    ev = await sseB.waitFor(callSignal('hangup'));
    check('hangup relayed', r.status === 200 && !!ev);

    // Wrong DM room and unknown user are refused.
    r = await alice.client.call('POST', '/api/call/signal', {
      toUserId: bob.id, kind: 'ring',
      room: 'dm.' + [alice.id, carol.id].sort().join('.'),
      data: { room: 'x', callId: 'bad1' }
    });
    check('wrong DM room refused', r.status === 403);
    r = await alice.client.call('POST', '/api/call/signal', {
      toUserId: 'u_nope', kind: 'ring', room: dmRoom,
      data: { room: dmRoom, callId: 'bad2' }
    });
    check('unknown callee refused', r.status === 400);

    // Group call in a private channel: ring, join, offer, ice, leave.
    const created = await alice.client.call('POST', '/api/channels',
      { name: 'call-room', private: true });
    const room = created.data.channel && created.data.channel.id;
    check('private channel created', created.status === 201 && !!room);
    await alice.client.call('POST', '/api/channels/' + room + '/invite',
      { userId: bob.id });
    const gCall = 'groupcall1';
    const gsig = (from, to, kind, data) =>
      from.client.call('POST', '/api/call/signal', {
        toUserId: to.id, kind, room,
        data: Object.assign({}, data, { room, callId: gCall })
      });
    r = await gsig(alice, bob, 'ring',
      { video: false, channelName: 'call-room',
        participants: [alice.id, bob.id], fromName: 'alice' });
    ev = await sseB.waitFor(e => callSignal('ring')(e) &&
      e.data.data.callId === gCall);
    check('group ring reaches member', r.status === 200 && !!ev);
    r = await gsig(bob, alice, 'join', {});
    ev = await sseA.waitFor(callSignal('join'));
    check('group join reaches caller', r.status === 200 && !!ev);
    r = await gsig(alice, bob, 'offer',
      { type: 'offer', sdp: offerSdp, video: false, huddle: false });
    ev = await sseB.waitFor(e => callSignal('offer')(e) &&
      e.data.data.callId === gCall);
    check('group offer relayed', r.status === 200 && !!ev);
    r = await gsig(bob, alice, 'leave', {});
    ev = await sseA.waitFor(callSignal('leave'));
    check('group leave relayed', r.status === 200 && !!ev);

    // Non-member cannot signal into the private channel.
    r = await carol.client.call('POST', '/api/call/signal', {
      toUserId: alice.id, kind: 'ring', room,
      data: { room, callId: 'bad3' }
    });
    check('non-member group signal refused', r.status === 403);

    // Raise hand / reaction: room-scoped, no toUserId (slack.js shape).
    r = await alice.client.call('POST', '/api/call/signal', {
      kind: 'raise-hand', room, data: { raised: true }
    });
    check('raise-hand room signal accepted', r.status === 200);
    ev = await sseB.waitFor(callSignal('raise-hand'));
    check('raise-hand reaches other member', !!ev &&
      ev.data.fromUserId === alice.id);
    await sleep(150);
    check('raise-hand does not leak outside private channel',
      !sseC.events.some(callSignal('raise-hand')));
    r = await alice.client.call('POST', '/api/call/signal', {
      kind: 'call-reaction', room, data: { emoji: '👍' }
    });
    ev = await sseB.waitFor(callSignal('call-reaction'));
    check('call reaction reaches other member', r.status === 200 && !!ev);

    // Huddle presence + join signal with huddle call id.
    r = await bob.client.call('POST', '/api/huddles/join',
      { room, muted: false, sharing: false });
    check('huddle join presence', r.status === 200);
    r = await alice.client.call('POST', '/api/huddles/join',
      { room, muted: false, sharing: false });
    const participants = (r.data.participants || [])
      .map(p => typeof p === 'string' ? p : (p.userId || p.id));
    check('huddle join lists existing participant',
      r.status === 200 && participants.includes(bob.id));
    r = await alice.client.call('POST', '/api/call/signal', {
      toUserId: bob.id, kind: 'join', room,
      data: { huddle: true, room, callId: 'huddle-' + room }
    });
    ev = await sseB.waitFor(e => callSignal('join')(e) &&
      e.data.data.callId === 'huddle-' + room);
    check('huddle join signal relayed', r.status === 200 && !!ev);

    await domHarness();
  } finally {
    collectors.forEach(c => c.close());
    server.kill();
  }
  console.log('\n' + passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}
main().catch(err => { console.error(err); process.exit(1); });
