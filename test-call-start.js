// Call-start tests: DOM/RTC stub harness loading the real
// public/js/call.js. No server needed. Covers the failure modes that
// stopped calls starting: insecure context (plain HTTP LAN address,
// getUserMedia undefined), mic denied/missing, camera failure,
// missing state.dmUser, profile/huddle buttons, signaling failure,
// and the Call check diagnostics panel.
const fs = require('fs');
const path = require('path');
const vm = require('vm');

let passed = 0, failed = 0;
function check(name, cond) {
  if (cond) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function waitFor(pred, timeoutMs) {
  const end = Date.now() + (timeoutMs || 2000);
  while (Date.now() < end) {
    if (pred()) return true;
    await sleep(10);
  }
  return pred();
}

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
    this.parentNode = null;
    this.listeners = {};
    this.disabled = false;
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
  set className(v) {
    this._classes = new Set(String(v).split(/\s+/).filter(Boolean));
  }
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
    this._html = String(v || '');
    if (!v) return;
    for (const m of String(v).matchAll(/<(\w+)[^>]*\bid="([^"]+)"[^>]*>/g)) {
      const el = new El(m[1], this.registry);
      el.id = m[2];
      const cls = m[0].match(/\bclass="([^"]*)"/);
      if (cls) el.className = cls[1];
      this.appendChild(el);
    }
  }
  get innerHTML() { return this._html || ''; }
  get nextSibling() {
    if (!this.parent) return null;
    const i = this.parent.children.indexOf(this);
    return this.parent.children[i + 1] || null;
  }
  appendChild(child) {
    child.parent = this;
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  insertBefore(child, ref) {
    child.parent = this;
    child.parentNode = this;
    const i = ref ? this.children.indexOf(ref) : -1;
    if (i < 0) this.children.push(child);
    else this.children.splice(i, 0, child);
    return child;
  }
  remove() {
    if (this.parent)
      this.parent.children = this.parent.children.filter(c => c !== this);
    this.parent = null;
    this.parentNode = null;
  }
  setAttribute(k, v) { this[k] = v; }
  addEventListener(type, fn) {
    (this.listeners[type] = this.listeners[type] || []).push(fn);
  }
  querySelector(sel) {
    if (sel && sel[0] === '#') return this.registry[sel.slice(1)] || null;
    return null;
  }
  querySelectorAll() { return []; }
  contains(el) {
    if (el === this) return true;
    return this.children.some(c => c.contains && c.contains(el));
  }
  play() { return Promise.resolve(); }
  select() { this.selected = true; }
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
class FakeDataChannel {
  constructor(label) {
    this.label = label; this.readyState = 'connecting'; this.sent = [];
  }
  send(data) { this.sent.push(data); }
  close() { this.readyState = 'closed'; if (this.onclose) this.onclose(); }
}
class FakePC {
  constructor(config, owner) {
    this.config = config; this.owner = owner;
    this.signalingState = 'stable';
    this.connectionState = 'new';
    this.iceConnectionState = 'new';
    this.localDescription = null; this.remoteDescription = null;
    this.senders = []; this.iceAdded = []; this.restartCount = 0;
    this.dataChannels = [];
    owner.pcs.push(this);
  }
  addTrack(track, stream) {
    const sender = { track, stream,
      replaceTrack: async t => { sender.track = t; } };
    this.senders.push(sender);
    if (this.onnegotiationneeded)
      queueMicrotask(() => this.onnegotiationneeded &&
        this.onnegotiationneeded());
    return sender;
  }
  createDataChannel(label) {
    const channel = new FakeDataChannel(label);
    this.dataChannels.push(channel);
    if (this.onnegotiationneeded)
      queueMicrotask(() => this.onnegotiationneeded &&
        this.onnegotiationneeded());
    return channel;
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
  restartIce() { this.restartCount++; }
  close() { this.connectionState = 'closed'; this.signalingState = 'closed'; }
  setState(s) {
    this.connectionState = s;
    this.iceConnectionState = s;
    if (this.onconnectionstatechange) this.onconnectionstatechange();
  }
}
function mediaError(name, message) {
  const err = new Error(message || name);
  err.name = name;
  return err;
}

const TURN_SECRET = 'turn-password-do-not-show';
function makeTab(me, users, routeSignal, opts) {
  opts = opts || {};
  const registry = {};
  const tab = { me, pcs: [], toasts: [], signalsSent: [], apiCalls: [],
    channels: opts.channels || [], copied: null, closedOverlays: 0 };
  const documentListeners = {};
  const document = {
    body: new El('body', registry),
    createElement: tag => new El(tag, registry),
    getElementById: id => registry[id] || null,
    addEventListener: (type, fn, capture) => {
      (documentListeners[type] = documentListeners[type] || [])
        .push({ fn, capture: !!capture });
    },
    execCommand: cmd => cmd === 'copy' && opts.execCopy !== false
  };
  tab.document = document;
  tab.registry = registry;
  // Header + profile fixtures like index.html / modals.js.
  const head = new El('header', registry);
  document.body.appendChild(head);
  for (const [id, label] of [['call-btn', 'Call'],
      ['video-call-btn', 'Video'], ['room-menu-btn', 'More']]) {
    const btn = new El('button', registry);
    btn.id = id;
    btn.className = 'head-btn hidden';
    btn.textContent = label;
    head.appendChild(btn);
  }
  const profileBody = new El('div', registry);
  profileBody.id = 'user-profile-body';
  document.body.appendChild(profileBody);

  const state = {
    me, users, channels: tab.channels,
    room: opts.room || null,
    roomKind: opts.roomKind === undefined ? null : opts.roomKind,
    dmUser: opts.dmUser || null,
    profileUserId: opts.profileUserId || null,
    events: opts.events === undefined ? { readyState: 1 } : opts.events,
    online: new Set(users.filter(u => u.online).map(u => u.id))
  };
  tab.state = state;
  const H = {
    state,
    $: id => registry[id] || null,
    toast: msg => tab.toasts.push(msg),
    api: async (route, apiOpts) => {
      apiOpts = apiOpts || {};
      tab.apiCalls.push({ route, body: apiOpts.body });
      if (route === '/api/call/config') {
        if (opts.configFails) throw new Error('config unavailable');
        return { iceServers: [
          { urls: 'stun:turn.example.com:3478' },
          { urls: 'turn:turn.example.com:3478',
            username: 'turn-user-do-not-show', credential: TURN_SECRET }
        ] };
      }
      if (route === '/api/call/signal') {
        tab.signalsSent.push(apiOpts.body);
        if (opts.signalFails) throw new Error('signaling down');
        await routeSignal(me.id, apiOpts.body);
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
  if (!opts.minimalH) {
    H.userById = id => users.find(u => u.id === id) || null;
    H.channelById = id => tab.channels.find(c => c.id === id) || null;
    H.dmRoomId = other => 'dm.' + [me.id, other].sort().join('.');
    H.isOnline = user => !!(user && user.online);
    H.csrfToken = () => 'x'.repeat(64);
    H.closeOverlays = () => { tab.closedOverlays++; };
  }
  tab.H = H;

  const secure = opts.secure !== false;
  const gum = opts.getUserMedia || (async constraints => {
    const tracks = [];
    if (constraints.audio) tracks.push(new FakeTrack('audio', 'mic'));
    if (constraints.video) tracks.push(new FakeTrack('video', 'cam'));
    return new FakeStream(tracks);
  });
  const navigator = { userAgent: 'TestBrowser/1.0' };
  if (opts.mediaDevices !== null) {
    navigator.mediaDevices = {};
    if (opts.getUserMedia !== null) navigator.mediaDevices.getUserMedia = gum;
    navigator.mediaDevices.enumerateDevices = opts.enumerateDevices ||
      (async () => [
        { kind: 'audioinput', label: 'Test Mic' },
        { kind: 'videoinput', label: 'Test Cam' },
        { kind: 'audiooutput', label: 'Test Speaker' }
      ]);
    navigator.mediaDevices.getDisplayMedia = async () =>
      new FakeStream([new FakeTrack('video', 'screen')]);
  }
  if (opts.permissions !== null) {
    navigator.permissions = {
      query: async ({ name }) => {
        if (opts.permissionStates && opts.permissionStates[name])
          return { state: opts.permissionStates[name] };
        return { state: 'granted' };
      }
    };
  }
  if (opts.clipboard !== null) {
    navigator.clipboard = {
      writeText: async text => { tab.copied = text; }
    };
  }
  tab.navigator = navigator;
  const RTC = opts.noRtc ? undefined : class extends FakePC {
    constructor(config) { super(config, tab); }
  };
  const window = {
    Hacko: H,
    RTCPeerConnection: RTC,
    MediaStream: FakeStream,
    isSecureContext: secure,
    location: opts.location || (secure
      ? { protocol: 'https:', host: 'abc.trycloudflare.com',
          hostname: 'abc.trycloudflare.com',
          origin: 'https://abc.trycloudflare.com' }
      : { protocol: 'http:', host: '192.168.1.20:3000',
          hostname: '192.168.1.20', origin: 'http://192.168.1.20:3000' }),
    navigator,
    addEventListener: () => {},
    AbortController,
    setTimeout, clearTimeout, setInterval, clearInterval
  };
  window.window = window;
  tab.window = window;
  const sandbox = {
    window, document, navigator, console,
    MediaStream: FakeStream,
    RTCPeerConnection: RTC,
    AbortController,
    setTimeout, clearTimeout, setInterval, clearInterval, queueMicrotask
  };
  vm.createContext(sandbox);
  const code = fs.readFileSync(
    path.join(__dirname, 'public/js/call.js'), 'utf8');
  vm.runInContext(code, sandbox);

  tab.click = el => {
    if (!el) return false;
    let stopped = false;
    const event = {
      target: el,
      preventDefault() {},
      stopPropagation() { stopped = true; },
      stopImmediatePropagation() { stopped = true; }
    };
    for (const entry of (documentListeners.click || [])) {
      if (entry.capture) entry.fn(event);
      if (stopped) return true;
    }
    for (const fn of (el.listeners.click || [])) fn(event);
    if (el.onclick) el.onclick(event);
    return true;
  };
  tab.clickId = id => tab.click(registry[id]);
  tab.clickAction = label => {
    const box = registry['call-actions'];
    const btn = box && box.children.find(b => b.textContent === label);
    return btn ? tab.click(btn) : false;
  };
  tab.actionLabels = () =>
    (registry['call-actions'] ? registry['call-actions'].children : [])
      .map(b => b.textContent);
  tab.status = () =>
    registry['call-status'] ? registry['call-status'].textContent : '';
  tab.banner = () =>
    registry['call-banner'] ? registry['call-banner'].textContent : '';
  tab.signals = kind => tab.signalsSent.filter(s => s.kind === kind);
  return tab;
}
function makePair(optsA, optsB, usersExtra) {
  const alice = { id: 'u_alice', displayName: 'Alice', username: 'alice',
    online: true };
  const bob = { id: 'u_bob', displayName: 'Bob', username: 'bob',
    online: true };
  const users = [alice, bob].concat(usersExtra || []);
  const tabs = {};
  async function route(fromId, body) {
    const target = tabs[body.toUserId];
    if (!target) return;
    await target.H.onCallSignal({
      fromUserId: fromId, toUserId: body.toUserId,
      kind: body.kind, room: body.room || '', data: body.data || null
    });
  }
  tabs[alice.id] = makeTab(alice, users, route, optsA);
  tabs[bob.id] = makeTab(bob, users, route, optsB);
  return { alice, bob, users, tabs,
    A: tabs[alice.id], B: tabs[bob.id], route };
}
const NO_MIC = 'No mic. You can join and use call chat/raise hand, ' +
  'others cannot hear you.';

async function main() {
  // 1. DM header click with state.dmUser missing: derive from room,
  // wire once, ring, accept, offer/answer, local tracks attached.
  {
    const { A, B, bob } = makePair(
      { room: 'dm.u_alice.u_bob', roomKind: 'dm', dmUser: null }, {});
    A.H.wireCall(); A.H.wireCall(); A.H.wireCall();
    check('dm: call button shown from derived target',
      !A.registry['call-btn'].classList.contains('hidden') &&
      !A.registry['call-btn'].disabled);
    check('dm: video button shown',
      !A.registry['video-call-btn'].classList.contains('hidden'));
    check('dm: Call check button injected in header',
      !!A.registry['call-check-btn'] &&
      !A.registry['call-check-btn'].classList.contains('hidden'));
    A.clickId('call-btn');
    await waitFor(() => A.signals('ring').length === 1);
    check('dm: exactly one ring after repeated wireCall',
      A.signals('ring').length === 1);
    const ring = A.signals('ring')[0];
    check('dm: ring payload target/room/callId/participants',
      ring.toUserId === bob.id && ring.room === 'dm.u_alice.u_bob' &&
      !!ring.data.callId &&
      ring.data.participants.join(',') === 'u_alice,u_bob' &&
      ring.data.noMedia === false && ring.data.audio === true);
    check('dm: callee sees incoming with Accept + Call check',
      B.H.inCall() && B.actionLabels().includes('Accept') &&
      B.actionLabels().includes('Call check'));
    B.clickAction('Accept');
    await waitFor(() => A.pcs.length === 1 && B.pcs.length === 1 &&
      A.pcs[0].remoteDescription && B.pcs[0].remoteDescription);
    check('dm: offer reached callee, answer reached caller',
      B.pcs[0].remoteDescription.type === 'offer' &&
      A.pcs[0].remoteDescription.type === 'answer');
    check('dm: local audio track attached to peer',
      A.pcs[0].senders.some(s => s.track.kind === 'audio') &&
      B.pcs[0].senders.some(s => s.track.kind === 'audio'));
    const diag = await A.H.callDiagnostics();
    check('dm: diagnostics peer + local tracks + signaling',
      diag.call.active && diag.call.peers.length === 1 &&
      diag.call.localTracks.some(t => t.kind === 'audio') &&
      diag.signaling.eventsState === 'open' &&
      diag.signaling.configTest === 'ok' &&
      diag.iceServers.types.join(',') === 'stun,turn');
    A.clickId('call-btn');
    await sleep(30);
    check('dm: second header click while in call does not re-ring',
      A.signals('ring').length === 1 &&
      A.toasts.some(t => /already on a call/.test(t)));
    A.H.leaveCall();
    await waitFor(() => !A.H.inCall() && !B.H.inCall());
    check('dm: hangup cleans up both sides', !A.H.inCall() && !B.H.inCall());
  }

  // 2. Channel header click starts a group call ringing all members.
  {
    const carol = { id: 'u_carol', displayName: 'Carol',
      username: 'carol', online: false };
    const chan = { id: 'c1', name: 'general',
      members: ['u_alice', 'u_bob', 'u_carol'] };
    const { A, B, tabs, route, users } = makePair(
      { room: 'c1', roomKind: 'channel', channels: [chan] },
      { channels: [chan] }, [carol]);
    tabs[carol.id] = makeTab(carol, users, route, { channels: [chan] });
    A.clickId('call-btn');
    await waitFor(() => A.signals('ring').length === 2);
    check('group: channel Call rings bob and offline carol',
      A.signals('ring').map(s => s.toUserId).sort().join(',') ===
        'u_bob,u_carol' &&
      A.signals('ring').every(s => s.room === 'c1' &&
        s.data.channelName === 'general'));
    check('group: member sees incoming group call',
      B.H.inCall() && /group call/.test(B.status()));
    A.H.leaveCall(); B.H.leaveCall(); tabs[carol.id].H.leaveCall();
    await sleep(30);
  }

  // 3. Profile modal: buttons injected, capture delegation fires once.
  {
    const { A, B, bob } = makePair({ profileUserId: 'u_bob' }, {});
    A.H.syncCallButtons();
    check('profile: call/video/check buttons injected',
      !!A.registry['user-call-btn'] && !!A.registry['user-video-btn'] &&
      !!A.registry['user-call-check-btn']);
    let modalClicks = 0;
    A.registry['user-call-btn'].onclick = () => { modalClicks++; };
    A.clickId('user-call-btn');
    await waitFor(() => A.signals('ring').length >= 1);
    await sleep(30);
    check('profile: click starts call exactly once, modal handler skipped',
      A.signals('ring').length === 1 &&
      A.signals('ring')[0].toUserId === bob.id && modalClicks === 0 &&
      A.closedOverlays === 1);
    A.H.leaveCall(); B.H.leaveCall();
    await sleep(30);
  }

  // 4. Insecure LAN HTTP: getUserMedia undefined, still rings/joins
  // with no media + data channel, plain secure-context banner.
  {
    const { A, B } = makePair(
      { room: 'dm.u_alice.u_bob', roomKind: 'dm', secure: false,
        mediaDevices: null, clipboard: null },
      {});
    A.clickId('call-btn');
    await waitFor(() => A.signals('ring').length === 1);
    check('insecure: ring still sent with noMedia flag',
      A.H.inCall() && A.signals('ring')[0].data.noMedia === true &&
      A.signals('ring')[0].data.audio === false);
    check('insecure: banner explains secure context + no mic',
      /not a secure context/.test(A.banner()) &&
      A.banner().includes(NO_MIC) && A.toasts.includes(NO_MIC));
    check('insecure: Call check action present in call',
      A.actionLabels().includes('Call check'));
    const diag = await A.H.callDiagnostics();
    check('insecure: diagnostics secure/getUserMedia/hints',
      diag.secureContext === false &&
      diag.support.getUserMedia === false &&
      diag.protocol === 'http:' &&
      diag.hints.some(h => /HTTPS/.test(h)) &&
      /Secure context: no/.test(diag.text));
    check('insecure: diagnostics hide TURN credentials',
      !diag.text.includes(TURN_SECRET) &&
      !diag.text.includes('turn-user-do-not-show') &&
      diag.iceServers.count === 2);
    B.clickAction('Accept');
    await waitFor(() => A.pcs.length === 1 && A.pcs[0].dataChannels.length === 1);
    check('insecure: no-media peer adds a data channel',
      A.pcs[0].dataChannels.length === 1 &&
      A.pcs[0].senders.length === 0);
    await waitFor(() => A.signals('offer').length >= 1 &&
      B.pcs.length === 1 && B.pcs[0].remoteDescription);
    check('insecure: offer sent and answered despite no mic',
      A.signals('offer')[0].data.noMedia === true &&
      !!B.pcs[0].remoteDescription);
    // ondatachannel handling on the receiving side.
    const incomingChannel = new FakeDataChannel('hacko-call');
    B.pcs[0].ondatachannel({ channel: incomingChannel });
    incomingChannel.onmessage({ data: JSON.stringify(
      { kind: 'call-chat', text: 'hello from no mic' }) });
    check('insecure: ondatachannel call chat is shown',
      B.toasts.some(t => /hello from no mic/.test(t)));
    const copied = await A.H.copyCallDiagnostics();
    check('insecure: copy falls back to execCommand',
      copied === true &&
      !A.registry['call-diagnostics'].classList.contains('hidden'));
    A.H.leaveCall(); B.H.leaveCall();
    await sleep(30);
  }

  // 5. Mic denied on caller and on accept: never abort/decline.
  {
    const denied = async () => {
      throw mediaError('NotAllowedError', 'Permission denied');
    };
    const { A, B } = makePair({ getUserMedia: denied }, {});
    await A.H.startCall({ id: 'u_bob', displayName: 'Bob' }, {});
    check('mic denied caller: ring sent, banner + last error plain',
      A.signals('ring').length === 1 && A.banner().includes(NO_MIC) &&
      /permission denied/i.test(A.banner()) &&
      A.H.lastCallError.name === 'NotAllowedError');
    A.H.leaveCall(); B.H.leaveCall();
    await sleep(30);

    const pair2 = makePair({}, { getUserMedia: denied });
    await pair2.A.H.startCall(
      { id: 'u_bob', displayName: 'Bob' }, { video: true });
    await waitFor(() => pair2.B.H.inCall());
    pair2.B.clickAction('Accept');
    await waitFor(() => pair2.B.signals('accept').length === 1);
    await sleep(50);
    check('mic denied accept: accept+join sent, no decline, banner shown',
      pair2.B.signals('accept').length === 1 &&
      pair2.B.signals('accept')[0].data.noMedia === true &&
      pair2.B.signals('join').length >= 1 &&
      pair2.B.signals('decline').length === 0 &&
      pair2.B.banner().includes(NO_MIC) && pair2.B.H.inCall());
    pair2.A.H.leaveCall(); pair2.B.H.leaveCall();
    await sleep(30);
  }

  // 6. Camera failure falls back to audio; no mic device joins no-media.
  {
    const gum = async constraints => {
      if (constraints.video)
        throw mediaError('NotFoundError', 'No camera');
      return new FakeStream([new FakeTrack('audio', 'mic')]);
    };
    const { A, B } = makePair({ getUserMedia: gum }, {});
    await A.H.startCall({ id: 'u_bob', displayName: 'Bob' },
      { video: true });
    check('video fail: audio-only fallback rings with audio',
      A.signals('ring').length === 1 &&
      A.signals('ring')[0].data.audio === true &&
      A.signals('ring')[0].data.video === false &&
      A.toasts.some(t => /Voice only/.test(t)) && !A.banner());
    A.H.leaveCall(); B.H.leaveCall();
    await sleep(30);

    const noDevice = async () => {
      throw mediaError('NotFoundError', 'No microphone');
    };
    const pair2 = makePair({ getUserMedia: noDevice }, {});
    await pair2.A.H.startCall({ id: 'u_bob', displayName: 'Bob' }, {});
    check('no mic device: joins no-media instead of aborting',
      pair2.A.signals('ring').length === 1 &&
      /No microphone was found/.test(pair2.A.banner()));
    pair2.A.H.leaveCall(); pair2.B.H.leaveCall();
    await sleep(30);
  }

  // 7. Huddle join with no mic (insecure) still joins + offers.
  {
    const { A, B } = makePair(
      { secure: false, mediaDevices: null }, {});
    await B.H.joinHuddleCall('c1', 'Huddle - #general',
      { participants: [] });
    const joined = await A.H.joinHuddleCall('c1', 'Huddle - #general',
      { participants: ['u_bob'] });
    await waitFor(() => A.signals('offer').length >= 1);
    check('huddle: insecure join succeeds with join signal + offer',
      joined === true && A.H.inHuddleCall('c1') &&
      A.signals('join').some(s => s.data.huddle === true &&
        s.data.noMedia === true) &&
      A.pcs.length === 1 && A.pcs[0].dataChannels.length === 1);
    A.H.leaveCall(); B.H.leaveCall();
    await sleep(30);
  }

  // 8. Diagnostics detail + clipboard copy on a secure page.
  {
    const { A } = makePair({
      room: 'dm.u_alice.u_bob', roomKind: 'dm',
      permissionStates: { microphone: 'denied', camera: 'prompt' }
    }, {});
    const diag = await A.H.showCallDiagnostics();
    check('diagnostics: panel opens before a call',
      !A.registry['call-modal'].classList.contains('hidden') &&
      !A.registry['call-diagnostics'].classList.contains('hidden') &&
      /call check/i.test(A.registry['call-diagnostics-text'].textContent));
    check('diagnostics: permissions/devices/signaling/buttons',
      diag.permissions.microphone === 'denied' &&
      diag.permissions.camera === 'prompt' &&
      diag.devices.audioInput === 1 && diag.devices.videoInput === 1 &&
      diag.devices.labelsAvailable === true &&
      diag.signaling.eventsState === 'open' &&
      diag.buttons['call-btn'].visible === true &&
      diag.buttons['call-check-btn'].present === true);
    const copied = await A.H.copyCallDiagnostics();
    check('diagnostics: clipboard copy has text, no TURN secret',
      copied === true && /Secure context: yes/.test(A.copied) &&
      /Mic permission: denied/.test(A.copied) &&
      !A.copied.includes(TURN_SECRET));
    A.H.hideCallDiagnostics();
    check('diagnostics: closing pre-call panel hides overlay',
      A.registry['call-modal'].classList.contains('hidden'));
  }

  // 9. Signaling failure keeps the call UI open for Call check.
  {
    const { A } = makePair({ signalFails: true }, {});
    await A.H.startCall({ id: 'u_bob', displayName: 'Bob' }, {});
    // Ring and offer are retried before giving up, so wait for the
    // retries to finish, then check the plain failure state.
    await sleep(3000);
    check('signaling down: ring+offer attempted, UI kept, error stored',
      A.H.inCall() && A.signals('ring').length >= 1 &&
      /Could not start/.test(A.status()) &&
      A.H.lastCallError.message === 'signaling down' &&
      A.actionLabels().includes('Call check') &&
      A.actionLabels().includes('Cancel'));
    A.clickAction('Cancel');
    await sleep(20);
    check('signaling down: Cancel still leaves', !A.H.inCall());
  }

  // 10. Secure page but getUserMedia missing; RTC missing; no target.
  {
    const { A, B } = makePair({ getUserMedia: null }, {});
    await A.H.startCall({ id: 'u_bob', displayName: 'Bob' }, {});
    check('secure no getUserMedia: plain message + no-media ring',
      A.signals('ring').length === 1 &&
      /getUserMedia is missing/.test(A.banner()));
    A.H.leaveCall(); B.H.leaveCall();
    await sleep(30);

    const pair2 = makePair({ noRtc: true }, {});
    await pair2.A.H.startCall({ id: 'u_bob', displayName: 'Bob' }, {});
    pair2.B.clickAction('Accept');
    await sleep(80);
    const diag = await pair2.A.H.callDiagnostics();
    check('no RTCPeerConnection: call stays joined, peer failed plainly',
      pair2.A.H.inCall() && diag.support.rtcPeerConnection === false &&
      diag.call.peers.length === 1 &&
      diag.call.peers[0].connectionState === 'no peer');
    pair2.A.H.leaveCall(); pair2.B.H.leaveCall();
    await sleep(30);

    const pair3 = makePair({ roomKind: 'view', room: null }, {});
    pair3.A.H.syncCallButtons();
    check('no target: header call buttons hidden in a view',
      pair3.A.registry['call-btn'].classList.contains('hidden'));
    await pair3.A.H.startCallFromHeader(false);
    check('no target: click path explains + opens Call check',
      pair3.A.toasts.some(t => /Open a DM or channel/.test(t)) &&
      !pair3.A.registry['call-diagnostics'].classList.contains('hidden'));
  }

  // 11. Minimal H (preview mock): no userById/channelById/dmRoomId.
  {
    const { A, B } = makePair(
      { room: 'dm.u_alice.u_bob', roomKind: 'dm', minimalH: true },
      { minimalH: true });
    A.clickId('call-btn');
    await waitFor(() => A.signals('ring').length === 1);
    check('minimal H: derived DM call still rings',
      A.signals('ring')[0].toUserId === 'u_bob' &&
      A.signals('ring')[0].room === 'dm.u_alice.u_bob');
    B.clickAction('Accept');
    await waitFor(() => A.pcs.length === 1 && B.pcs.length === 1);
    check('minimal H: accept/offer/answer still work',
      A.pcs.length === 1 && B.pcs.length === 1);
    A.H.leaveCall(); B.H.leaveCall();
    await sleep(30);
  }

  // 12. Offer-first incoming (ring missed) accept flow.
  {
    const { A, B } = makePair({}, {});
    await B.H.onCallSignal({
      fromUserId: 'u_alice', kind: 'offer', room: 'dm.u_alice.u_bob',
      data: { type: 'offer', sdp: 'v=0 direct', room: 'dm.u_alice.u_bob',
        callId: 'direct1', video: false, participants: ['u_alice', 'u_bob'] }
    });
    check('offer-first: incoming shown', B.H.inCall() &&
      B.actionLabels().includes('Accept'));
    B.clickAction('Accept');
    await waitFor(() => B.signals('answer').length === 1);
    check('offer-first: accept answers the offer',
      B.signals('answer').length === 1 &&
      B.pcs[0].remoteDescription.sdp === 'v=0 direct');
    B.H.leaveCall();
    await sleep(20);
    void A;
  }

  // 13. Inbox poll dedupe: same signal via SSE and poll handled once,
  // stale ring from the inbox never pops up.
  {
    const { A, B } = makePair({}, {});
    const ring = {
      fromUserId: 'u_alice', kind: 'ring', room: 'dm.u_alice.u_bob',
      signalId: 4242, ts: Date.now(),
      data: { room: 'dm.u_alice.u_bob', callId: 'dedupe1', video: false,
        participants: ['u_alice', 'u_bob'], fromName: 'Alice' }
    };
    await B.H.onCallSignal(ring);
    await B.H.onCallSignal(ring);
    check('dedupe: ring popup once, one ring-ack',
      B.H.inCall() && B.signals('ring-ack').length === 1);
    B.H.leaveCall();
    await sleep(20);
    await B.H.onCallSignal({
      fromUserId: 'u_alice', kind: 'ring', room: 'dm.u_alice.u_bob',
      signalId: 4243, ts: Date.now() - 120000,
      data: { room: 'dm.u_alice.u_bob', callId: 'stale1', video: false,
        participants: ['u_alice', 'u_bob'], fromName: 'Alice' }
    });
    check('stale ring does not pop up', !B.H.inCall());
    check('inbox poll wired', typeof B.H.pollSignalInbox === 'function');
    void A;
  }

  console.log('\n' + passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}
main().catch(err => { console.error(err); process.exit(1); });
