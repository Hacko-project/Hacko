// Frontend relay tests: two vm tabs running the real
// public/js/call.js, ICE never connects (different networks), media
// must connect through the Hacko relay. AudioContext follows the
// browser autoplay rule that broke Sami's run: a context created or
// resumed outside a user gesture stays suspended and its
// onaudioprocess never fires, so no PCM ever leaves the tab.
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
  const end = Date.now() + (timeoutMs || 3000);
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
    this.readyState = 4;
    this.videoWidth = 1280;
    this.videoHeight = 720;
    this.paused = false;
    this.width = 0;
    this.height = 0;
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
  getContext() {
    return { fillStyle: '', fillRect() {}, drawImage() {} };
  }
  captureStream() { return new FakeStream([new FakeTrack('video')]); }
  toBlob(cb) {
    // Synthetic screen pattern: bright non-black JPEG-ish bytes.
    const bytes = new Uint8Array([0xff, 0xd8, 0xff, 250, 251, 252, 253]);
    cb(new Blob([bytes], { type: 'image/jpeg' }));
  }
}
class FakeTrack {
  constructor(kind) {
    this.kind = kind; this.label = kind;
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
    this.iceConnectionState = 'new';
    this.localDescription = null; this.remoteDescription = null;
    this.senders = [];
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
    const channel = { label, readyState: 'connecting', sent: [],
      send(d) { this.sent.push(d); },
      close() { this.readyState = 'closed'; } };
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
  async addIceCandidate() {}
  restartIce() {}
  close() { this.connectionState = 'closed'; this.signalingState = 'closed'; }
}

// Relay hub with the server wire shape: room + callId grouping,
// sender id stamped on binary frames, hello / peer-join text.
const hub = { clients: new Set() };
function hubPeers(client) {
  return [...hub.clients].filter(c => c !== client &&
    c.room === client.room && c.callId === client.callId);
}
function makeWebSocketClass(tab) {
  return class FakeWebSocket {
    constructor(url) {
      this.url = url;
      this.readyState = 0;
      this.bufferedAmount = 0;
      this.binaryType = 'blob';
      const u = new URL(url);
      this.room = u.searchParams.get('room');
      this.callId = u.searchParams.get('callId');
      this.userId = tab.me.id;
      this.tab = tab;
      tab.sockets.push(this);
      setTimeout(() => {
        if (this.readyState !== 0) return;
        this.readyState = 1;
        hub.clients.add(this);
        if (this.onopen) this.onopen();
        this.deliverText({ type: 'hello',
          peers: hubPeers(this).map(c => c.userId) });
        for (const peer of hubPeers(this))
          peer.deliverText({ type: 'peer-join', userId: this.userId });
      }, 5);
    }
    deliverText(obj) {
      if (this.onmessage) this.onmessage({ data: JSON.stringify(obj) });
    }
    send(data) {
      if (this.readyState !== 1) throw new Error('not open');
      const bytes = new Uint8Array(data);
      tab.relaySent.push(bytes[0]);
      const idBuf = Buffer.from(this.userId);
      const out = Buffer.concat([
        Buffer.from([bytes[0], idBuf.length]), idBuf,
        Buffer.from(bytes.slice(1))]);
      for (const peer of hubPeers(this)) {
        peer.tab.relayReceived.push(bytes[0]);
        peer.tab.relayFrames.push({ kind: bytes[0],
          payload: Array.from(bytes.slice(1)) });
        const copy = out.buffer.slice(out.byteOffset,
          out.byteOffset + out.byteLength);
        setTimeout(() => {
          if (peer.onmessage) peer.onmessage({ data: copy });
        }, 1);
      }
    }
    close() {
      if (this.readyState === 3) return;
      this.readyState = 3;
      hub.clients.delete(this);
      for (const peer of hubPeers(this))
        peer.deliverText({ type: 'peer-leave', userId: this.userId });
      if (this.onclose) this.onclose();
    }
  };
}

function makeAudioContextClass(tab) {
  return class FakeAudioContext {
    constructor() {
      // Autoplay rule: no gesture, no running context.
      this.state = tab.gesture ? 'running' : 'suspended';
      this.sampleRate = 48000;
      this.destination = { connect() {}, disconnect() {} };
      this._startedAt = Date.now();
      tab.audioContexts.push(this);
    }
    get currentTime() {
      return this.state === 'running'
        ? (Date.now() - this._startedAt) / 1000 : 0;
    }
    resume() {
      if (tab.gesture) this.state = 'running';
      return Promise.resolve();
    }
    close() { this.state = 'closed'; return Promise.resolve(); }
    createMediaStreamSource(stream) {
      return { stream, connect() {}, disconnect() {} };
    }
    createAnalyser() {
      return { fftSize: 512, connect() {}, disconnect() {},
        getByteTimeDomainData(d) { d.fill(128); } };
    }
    createGain() {
      return { gain: { value: 1, setValueAtTime() {},
        exponentialRampToValueAtTime() {} },
        connect() {}, disconnect() {} };
    }
    createOscillator() {
      tab.oscillators = (tab.oscillators || 0) + 1;
      return { type: '', frequency: { value: 0 }, connect() {},
        start() {}, stop() {} };
    }
    createScriptProcessor(size) {
      const node = { onaudioprocess: null, connect() {}, disconnect() {} };
      const timer = setInterval(() => {
        if (this.state !== 'running' || !node.onaudioprocess) return;
        const input = new Float32Array(size);
        for (let i = 0; i < size; i++)
          input[i] = Math.sin(i / 10) * 0.5;
        node.onaudioprocess({
          inputBuffer: { getChannelData: () => input },
          outputBuffer: { getChannelData: () => new Float32Array(size) }
        });
      }, 40);
      if (timer.unref) timer.unref();
      return node;
    }
    createBuffer(channels, length, rate) {
      const data = new Float32Array(length);
      return { getChannelData: () => data, length, sampleRate: rate };
    }
    createBufferSource() {
      const src = { buffer: null, connect() {},
        start: () => { tab.played++; } };
      return src;
    }
    createMediaStreamDestination() {
      return { stream: new FakeStream([new FakeTrack('audio')]) };
    }
  };
}

function makeTab(me, users, routeSignal, opts) {
  opts = opts || {};
  const registry = {};
  const tab = { me, pcs: [], toasts: [], signalsSent: [],
    gesture: false, audioContexts: [], sockets: [],
    relaySent: [], relayReceived: [], relayFrames: [], played: 0 };
  const documentListeners = {};
  const document = {
    body: new El('body', registry),
    createElement: tag => new El(tag, registry),
    getElementById: id => registry[id] || null,
    addEventListener: (type, fn, capture) => {
      (documentListeners[type] = documentListeners[type] || [])
        .push({ fn, capture: !!capture });
    },
    execCommand: () => true
  };
  tab.document = document;
  tab.registry = registry;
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
    me, users, channels: [],
    room: opts.room || null,
    roomKind: opts.roomKind || null,
    dmUser: opts.dmUser || null,
    events: { readyState: 1 },
    online: new Set(users.filter(u => u.online).map(u => u.id))
  };
  tab.state = state;
  const H = {
    state,
    $: id => registry[id] || null,
    toast: msg => tab.toasts.push(msg),
    api: async (route, apiOpts) => {
      apiOpts = apiOpts || {};
      if (route === '/api/me') return { me };
      if (route === '/api/call/config')
        return { iceServers: [], relay: { on: true, path: '/api/call/relay' } };
      if (route.startsWith('/api/call/inbox'))
        return { signals: [], latest: 0 };
      if (route === '/api/call/signal') {
        tab.signalsSent.push(apiOpts.body);
        await routeSignal(me.id, apiOpts.body);
        return { ok: true, delivered: 1 };
      }
      throw new Error('unexpected api ' + route);
    },
    userById: id => users.find(u => u.id === id) || null,
    channelById: () => null,
    dmRoomId: other => 'dm.' + [me.id, other].sort().join('.'),
    isOnline: user => !!(user && user.online),
    csrfToken: () => 'x'.repeat(64),
    closeOverlays: () => {}
  };
  tab.H = H;
  const navigator = {
    userAgent: 'TestBrowser/1.0',
    mediaDevices: {
      getUserMedia: async constraints => {
        const tracks = [];
        if (constraints.audio && !opts.noMic)
          tracks.push(new FakeTrack('audio'));
        if (constraints.video) tracks.push(new FakeTrack('video'));
        if (!tracks.length) {
          const err = new Error('denied');
          err.name = 'NotAllowedError';
          throw err;
        }
        return new FakeStream(tracks);
      },
      enumerateDevices: async () => [],
      getDisplayMedia: async () =>
        new FakeStream([new FakeTrack('video')])
    },
    permissions: { query: async () => ({ state: 'granted' }) }
  };
  tab.navigator = navigator;
  const RTC = class extends FakePC {
    constructor(config) { super(config, tab); }
  };
  const AC = makeAudioContextClass(tab);
  const WS = makeWebSocketClass(tab);
  const window = {
    Hacko: H,
    RTCPeerConnection: RTC,
    MediaStream: FakeStream,
    AudioContext: AC,
    WebSocket: WS,
    isSecureContext: true,
    location: { protocol: 'https:', host: 'abc.trycloudflare.com',
      hostname: 'abc.trycloudflare.com',
      origin: 'https://abc.trycloudflare.com' },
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
    AudioContext: AC,
    WebSocket: WS,
    Blob,
    URL: { createObjectURL: () => 'blob:fake-' + Math.random(),
      revokeObjectURL: () => {} },
    Image: class {},
    AbortController,
    localStorage: { _v: {}, getItem(k) { return this._v[k] || null; },
      setItem(k, v) { this._v[k] = v; } },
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
    tab.gesture = true;
    try {
      for (const entry of (documentListeners.click || [])) {
        if (entry.capture) entry.fn(event);
        if (stopped) return true;
      }
      for (const fn of (el.listeners.click || [])) fn(event);
      if (el.onclick) el.onclick(event);
    } finally {
      tab.gesture = false;
    }
    return true;
  };
  tab.clickId = id => tab.click(registry[id]);
  tab.clickAction = label => {
    const box = registry['call-actions'];
    const btn = box && box.children.find(b => b.textContent === label);
    return btn ? tab.click(btn) : false;
  };
  tab.status = () =>
    registry['call-status'] ? registry['call-status'].textContent : '';
  tab.signals = kind => tab.signalsSent.filter(s => s.kind === kind);
  return tab;
}

function makePair(optsA, optsB) {
  const alice = { id: 'u_alice', displayName: 'Alice', username: 'alice',
    online: true };
  const bob = { id: 'u_bob', displayName: 'Bob', username: 'bob',
    online: true };
  const users = [alice, bob];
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
  return { alice, bob, A: tabs[alice.id], B: tabs[bob.id] };
}

async function main() {
  // 1. Cross-network DM call: ICE never connects. Relay must start
  // straight away on accept, audio contexts must be unlocked by the
  // Call and Accept clicks, both sides Connected with audio played.
  {
    hub.clients.clear();
    const { A, B } = makePair(
      { room: 'dm.u_alice.u_bob', roomKind: 'dm' }, {});
    A.H.wireCall();
    const t0 = Date.now();
    A.clickId('call-btn');
    check('relay: ring sent', await waitFor(() => A.signals('ring').length === 1));
    check('relay: popup on other screen',
      await waitFor(() => B.clickAction && B.registry['call-actions'] &&
        B.registry['call-actions'].children
          .some(b => b.textContent === 'Accept')));
    B.clickAction('Accept');
    const connected = await waitFor(() =>
      /Connected/.test(A.status()) && /Connected/.test(B.status()), 3000);
    check('relay: both Connected without waiting for ICE timeout (' +
      (Date.now() - t0) + 'ms, A="' + A.status() + '" B="' +
      B.status() + '")', connected);
    check('relay: audio frames sent by caller',
      await waitFor(() => A.relaySent.includes(1), 2000));
    check('relay: audio frames sent by callee',
      await waitFor(() => B.relaySent.includes(1), 2000));
    check('relay: caller played callee audio',
      await waitFor(() => A.played > 0, 2000));
    check('relay: callee played caller audio',
      await waitFor(() => B.played > 0, 2000));
    check('relay: same room and call id on both sockets',
      A.sockets.length > 0 && B.sockets.length > 0 &&
      A.sockets[0].room === B.sockets[0].room &&
      A.sockets[0].callId === B.sockets[0].callId);
    check('relay: audio contexts running',
      A.audioContexts.some(c => c.state === 'running') &&
      B.audioContexts.some(c => c.state === 'running'));

    // Screen share: synthetic pattern frames reach B, not black,
    // shown in B tile img.
    A.clickAction('Share screen');
    check('screen: kind 3 frames reach other side',
      await waitFor(() =>
        B.relayFrames.some(f => f.kind === 3), 3000));
    const frame = B.relayFrames.find(f => f.kind === 3);
    check('screen: frame bytes non-black pattern',
      !!frame && frame.payload.includes(250) &&
      frame.payload.some(b => b > 200));
    check('screen: tile img shown on other side',
      await waitFor(() => {
        const grid = B.registry['call-grid'];
        return grid && grid.children.some(tile =>
          tile.children.some(el =>
            el.className && el.className.includes('call-relay-frame') &&
            !el.classList.contains('hidden')));
      }, 2000));
    check('sounds: share-start on sharer and receiver',
      A.H.callSoundLog().includes('share-start') &&
      B.H.callSoundLog().includes('share-start'));
    check('sounds: join heard', A.H.callSoundLog().includes('join') ||
      B.H.callSoundLog().includes('join'));
    check('sounds: oscillators actually made',
      (A.oscillators || 0) > 0 && (B.oscillators || 0) > 0);
    // Mute and unmute sounds, audio stops and restarts.
    A.clickAction('Mute');
    check('sounds: mute', A.H.callSoundLog().includes('mute'));
    await sleep(400);
    A.clickAction('Unmute');
    check('sounds: unmute', A.H.callSoundLog().includes('unmute'));
    // Audio continuity: played count keeps rising, no stall.
    const playedBefore = B.played;
    await sleep(600);
    check('audio: playback keeps going (' + playedBefore + ' -> ' +
      B.played + ')', B.played > playedBefore + 3);
    A.clickAction('Stop sharing');
    check('screen: stop clears receiver tile', await waitFor(() => {
      const grid = B.registry['call-grid'];
      return grid && grid.children.every(tile =>
        tile.children.every(el =>
          !(el.className && el.className.includes('call-relay-frame')) ||
          el.classList.contains('hidden')));
    }, 2000));
    check('sounds: share-stop', A.H.callSoundLog().includes('share-stop'));
    // Sounds toggle exists and persists.
    check('sounds: toggle button present', A.clickAction('Sounds on'));
    check('sounds: toggle off works', A.H.callSoundsOn() === false);
    A.clickAction('Sounds off');
    check('sounds: toggle back on', A.H.callSoundsOn() === true);
    await sleep(100);

    // Minimise: call keeps running, overlay becomes mini bar,
    // Open restores, hang up works from mini bar.
    check('mini: Minimise button present', B.clickAction('Minimise'));
    check('mini: call minimized state', B.H.callMinimized() === true);
    check('mini: overlay has call-mini class',
      B.registry['call-modal'].classList.contains('call-mini'));
    check('mini: still in call while minimized', B.H.inCall() === true);
    check('mini: Open call button present', B.clickAction('Open call'));
    check('mini: restored full call', B.H.callMinimized() === false &&
      !B.registry['call-modal'].classList.contains('call-mini'));
    A.clickAction('Minimise');
    check('mini: caller minimized', A.H.callMinimized() === true);
    check('mini: hang up from mini bar', A.clickAction('Hang up'));
    check('mini: call ended after mini hang up',
      await waitFor(() => A.H.inCall() === false, 2000));
    A.H.leaveCall();
    await sleep(50);
  }

  // 2. No mic on one side: presence frames still mark Connected,
  // the side with a mic is heard.
  {
    hub.clients.clear();
    const { A, B } = makePair(
      { room: 'dm.u_alice.u_bob', roomKind: 'dm' }, { noMic: true });
    A.H.wireCall();
    A.clickId('call-btn');
    await waitFor(() => B.registry['call-actions'] &&
      B.registry['call-actions'].children
        .some(b => b.textContent === 'Accept'));
    B.clickAction('Accept');
    check('relay no-mic: both Connected',
      await waitFor(() =>
        /Connected/.test(A.status()) && /Connected/.test(B.status()), 3000));
    check('relay no-mic: callee hears caller',
      await waitFor(() => B.played > 0, 2000));
    A.H.leaveCall();
    await sleep(50);
  }

  console.log('\n' + passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}
main().catch(err => {
  console.error(err);
  process.exit(1);
});
