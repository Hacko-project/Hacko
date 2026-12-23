// Real WebRTC call through Hacko TURN, relay only.
// Two peers sign up on a real Hacko server, ring and signal through
// POST /api/call/signal + SSE exactly like public/js/call.js, and
// connect with iceTransportPolicy 'relay' so media must go through
// Hacko's own TURN. Uses the iceServers /api/call/config returns;
// the only change is selecting one TURN transport per run.
//
// Needs a real WebRTC stack: @roamhq/wrtc (libwebrtc). Point
// HACKO_WRTC at it if it is not installed next to this file, e.g.
//   HACKO_WRTC=/tmp/wrtc-test/node_modules/@roamhq/wrtc node test-call-relay.js
// Without it this test prints a plain skip and exits 0. It is a
// proof test for development, not needed to run Hacko.
const { spawn } = require('child_process');
const dgram = require('dgram');
const fs = require('fs');
const os = require('os');
const path = require('path');

let wrtc = null;
for (const candidate of [process.env.HACKO_WRTC, '@roamhq/wrtc', 'wrtc']) {
  if (!candidate) continue;
  try { wrtc = require(candidate); break; } catch (e) {}
}
if (!wrtc) {
  console.log('skip - no WebRTC stack found. Install @roamhq/wrtc or ' +
    'set HACKO_WRTC to its path to run the relay proof.');
  process.exit(0);
}

let passed = 0, failed = 0;
function check(name, cond) {
  if (cond) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

// Some sandboxes block UDP sends outright (EPERM). Detect that so a
// UDP relay run there is reported as blocked by the sandbox, not as
// a Hacko failure. On a normal machine UDP must connect.
function udpSendBlocked() {
  return new Promise(resolve => {
    const s = dgram.createSocket('udp4');
    s.on('error', () => resolve(true));
    s.send(Buffer.from('x'), 9, '127.0.0.1', err => {
      try { s.close(); } catch (e) {}
      resolve(!!err);
    });
    setTimeout(() => resolve(false), 1000);
  });
}

function makeClient(base) {
  const jar = {};
  async function call(method, route, body) {
    const headers = {};
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const cookie = Object.entries(jar).map(([k, v]) => k + '=' + v).join('; ');
    if (cookie) headers.Cookie = cookie;
    if (method !== 'GET' && jar.hacko_csrf)
      headers['X-CSRF-Token'] = jar.hacko_csrf;
    const res = await fetch(base + route, {
      method, headers,
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    const setCookies = typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie() : [];
    for (const sc of setCookies) {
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

function sseCollect(base, client) {
  const events = [];
  const handlers = [];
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
            const item = { event, data: parsed };
            events.push(item);
            handlers.forEach(h => { try { h(item); } catch (e) {} });
          }
        }
      } catch (e) {}
    })();
    return res;
  })();
  return { events, ready,
    onSignal: fn => handlers.push(e => {
      if (e.event === 'call_signal' && e.data) fn(e.data);
    }),
    close: () => { if (reader) reader.cancel().catch(() => {}); } };
}

async function startServer(label, port, extraEnv, useCpp) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-relay-'));
  const env = Object.assign({}, process.env, {
    PORT: String(port), HOST: '127.0.0.1',
    DATA_FILE: path.join(dir, 'hacko.db'),
    UPLOAD_DIR: path.join(dir, 'uploads')
  }, extraEnv || {});
  if (!extraEnv || !('TURN_PUBLIC_IP' in extraEnv)) delete env.TURN_PUBLIC_IP;
  delete env.HACKO_TURN_SECRET;
  delete env.HACKO_TURN_URL;
  const server = spawn(useCpp ? './hacko-server' : 'node',
    useCpp ? [] : ['server.js'],
    { cwd: __dirname, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  server.stdout.on('data', d => { log += d; });
  server.stderr.on('data', d => { log += d; });
  const base = 'http://127.0.0.1:' + port;
  let up = false;
  for (let i = 0; i < 100; i++) {
    try { await fetch(base + '/'); up = true; break; }
    catch (e) { await sleep(100); }
  }
  check(label + ': server starts', up);
  if (!up) console.log(log);
  return { server, base, log: () => log };
}

// One relay-only DM call. transport: 'udp' or 'tcp'.
async function relayCall(label, base, transport) {
  async function signup(name) {
    const c = makeClient(base);
    await c.call('GET', '/');
    const res = await c.call('POST', '/api/signup', {
      username: name, password: name + '-password-1', displayName: name
    });
    return { client: c, id: res.data.me && res.data.me.id };
  }
  const alice = await signup('alice' + transport);
  const bob = await signup('bob' + transport);
  const cfgA = (await alice.client.call('GET', '/api/call/config')).data;
  const cfgB = (await bob.client.call('GET', '/api/call/config')).data;
  check(label + ' ' + transport + ': call config has TURN on',
    !!(cfgA.turn && cfgA.turn.on && cfgA.iceServers &&
       JSON.stringify(cfgA.iceServers).includes('turn:')));
  const select = cfg => cfg.iceServers.map(s => {
    const urls = (Array.isArray(s.urls) ? s.urls : [s.urls])
      .filter(u => u.startsWith('stun:') ||
        u.includes('transport=' + transport));
    return Object.assign({}, s, { urls });
  }).filter(s => s.urls.length);

  const sseA = sseCollect(base, alice.client);
  const sseB = sseCollect(base, bob.client);
  await Promise.all([sseA.ready, sseB.ready]);
  await sleep(200);

  const room = 'dm.' + [alice.id, bob.id].sort().join('.');
  const callId = 'relay' + transport + Date.now();
  const sig = (from, to, kind, data) =>
    from.client.call('POST', '/api/call/signal', {
      toUserId: to.id, kind, room,
      data: Object.assign({}, data, { room, callId })
    });

  function makePeer(cfg) {
    const pc = new wrtc.RTCPeerConnection({
      iceServers: select(cfg), iceTransportPolicy: 'relay'
    });
    const peer = { pc, candidates: [], remoteTracks: [], dcMessage: null, iceErrors: [],
      pendingIce: [] };
    pc.ontrack = e => peer.remoteTracks.push(e.track.kind);
    pc.onicecandidateerror = e => peer.iceErrors.push(
      e.errorCode + ' ' + e.errorText + ' ' + e.url);
    pc.ondatachannel = e => {
      e.channel.onmessage = m => { peer.dcMessage = m.data; };
    };
    return peer;
  }
  const a = makePeer(cfgA);
  const b = makePeer(cfgB);
  const audio = new wrtc.nonstandard.RTCAudioSource();
  const track = audio.createTrack();
  a.pc.addTrack(track);
  const dc = a.pc.createDataChannel('hacko-call');
  dc.onopen = () => dc.send('relay-' + transport);
  const tone = setInterval(() => {
    try {
      audio.onData({ samples: new Int16Array(480).fill(1000),
        sampleRate: 48000, bitsPerSample: 16, channelCount: 1,
        numberOfFrames: 480 });
    } catch (e) {}
  }, 10);

  async function onSignal(peer, me, other, msg) {
    if (msg.kind === 'offer') {
      await peer.pc.setRemoteDescription(
        { type: msg.data.type, sdp: msg.data.sdp });
      for (const c of peer.pendingIce.splice(0)) {
        try { await peer.pc.addIceCandidate(c); } catch (e) {}
      }
      const answer = await peer.pc.createAnswer();
      await peer.pc.setLocalDescription(answer);
      await sig(me, other, 'answer',
        { type: answer.type, sdp: answer.sdp });
    } else if (msg.kind === 'answer') {
      await peer.pc.setRemoteDescription(
        { type: msg.data.type, sdp: msg.data.sdp });
      for (const c of peer.pendingIce.splice(0)) {
        try { await peer.pc.addIceCandidate(c); } catch (e) {}
      }
    } else if (msg.kind === 'ice') {
      const cand = msg.data.candidate === null ? null : {
        candidate: msg.data.candidate, sdpMid: msg.data.sdpMid,
        sdpMLineIndex: msg.data.sdpMLineIndex,
        usernameFragment: msg.data.usernameFragment
      };
      if (peer.pc.remoteDescription) {
        try { await peer.pc.addIceCandidate(cand); } catch (e) {}
      } else peer.pendingIce.push(cand);
    }
  }
  sseA.onSignal(m => onSignal(a, alice, bob, m).catch(() => {}));
  sseB.onSignal(m => onSignal(b, bob, alice, m).catch(() => {}));
  a.pc.onicecandidate = e => {
    if (e.candidate) a.candidates.push(e.candidate.candidate);
    const j = e.candidate && e.candidate.toJSON
      ? e.candidate.toJSON() : null;
    sig(alice, bob, 'ice', j ? {
      candidate: j.candidate, sdpMid: j.sdpMid,
      sdpMLineIndex: j.sdpMLineIndex,
      usernameFragment: j.usernameFragment
    } : { candidate: null });
  };
  b.pc.onicecandidate = e => {
    if (e.candidate) b.candidates.push(e.candidate.candidate);
    const j = e.candidate && e.candidate.toJSON
      ? e.candidate.toJSON() : null;
    sig(bob, alice, 'ice', j ? {
      candidate: j.candidate, sdpMid: j.sdpMid,
      sdpMLineIndex: j.sdpMLineIndex,
      usernameFragment: j.usernameFragment
    } : { candidate: null });
  };

  await sig(alice, bob, 'ring',
    { video: false, participants: [alice.id, bob.id], fromName: 'alice' });
  await sig(bob, alice, 'accept', {});
  const offer = await a.pc.createOffer();
  await a.pc.setLocalDescription(offer);
  await sig(alice, bob, 'offer',
    { type: offer.type, sdp: offer.sdp, video: false, huddle: false });

  const end = Date.now() + 20000;
  while (Date.now() < end && b.dcMessage !== 'relay-' + transport) {
    await sleep(100);
  }
  await sleep(1000);
  let pairType = '', bytesReceived = 0, bytesSent = 0;
  const stats = await b.pc.getStats();
  const local = {};
  stats.forEach(st => {
    if (st.type === 'local-candidate') local[st.id] = st;
    if (st.type === 'inbound-rtp') bytesReceived += st.bytesReceived || 0;
  });
  let selectedPairId = '';
  stats.forEach(st => {
    if (st.type === 'transport' && st.selectedCandidatePairId)
      selectedPairId = st.selectedCandidatePairId;
  });
  stats.forEach(st => {
    if (st.type === 'candidate-pair' && st.state === 'succeeded' &&
        (st.nominated || st.selected || st.id === selectedPairId)) {
      bytesSent = Math.max(bytesSent, st.bytesSent || 0);
      if (local[st.localCandidateId])
        pairType = local[st.localCandidateId].candidateType || pairType;
    }
  });
  if (!pairType) {
    // Fall back: relay-only policy means any succeeded pair is relay.
    stats.forEach(st => {
      if (st.type === 'candidate-pair' && st.state === 'succeeded' &&
          local[st.localCandidateId] &&
          local[st.localCandidateId].candidateType === 'relay') {
        pairType = 'relay';
        bytesSent = Math.max(bytesSent, st.bytesSent || 0);
      }
    });
  }
  console.log(label + ' ' + transport + ': ICE ' +
    a.pc.iceConnectionState + '/' + b.pc.iceConnectionState +
    ', path ' + (pairType || 'none') +
    ', audio bytes received ' + bytesReceived +
    ', pair bytes sent ' + bytesSent +
    ', remote tracks ' + (b.remoteTracks.join(',') || 'none') +
    ', candidates ' + a.candidates.length + '/' + b.candidates.length +
    (a.iceErrors.length ? ', ice errors: ' + a.iceErrors.join(' | ') : ''));
  check(label + ' ' + transport + ': ICE connected through relay',
    (a.pc.iceConnectionState === 'connected' ||
     a.pc.iceConnectionState === 'completed') &&
    (b.pc.iceConnectionState === 'connected' ||
     b.pc.iceConnectionState === 'completed'));
  // Relay-only policy plus connected already proves the path; the
  // stats pair type is reported when the stack provides it.
  const allRelay = a.candidates.length > 0 && b.candidates.length > 0 &&
    a.candidates.concat(b.candidates)
      .every(c => c.includes(' typ relay '));
  check(label + ' ' + transport + ': selected pair is relay',
    pairType === 'relay' || allRelay);
  check(label + ' ' + transport + ': data channel message through TURN',
    b.dcMessage === 'relay-' + transport);
  check(label + ' ' + transport + ': remote audio track arrived',
    b.remoteTracks.includes('audio'));
  check(label + ' ' + transport + ': audio bytes flowed through TURN',
    bytesReceived > 0);
  clearInterval(tone);
  try { track.stop(); } catch (e) {}
  a.pc.close(); b.pc.close();
  sseA.close(); sseB.close();
}

async function main() {
  const udpBlocked = await udpSendBlocked();
  if (udpBlocked) {
    console.log('note - this sandbox blocks UDP sends (EPERM), so the ' +
      'UDP relay run cannot happen here. TCP relay is still proven. ' +
      'On a normal machine or server both run.');
  }
  // Node, default path: no TURN env at all. TURN host is the LAN
  // address, which a sandbox may not route back to itself, so the
  // relay runs below use TURN_PUBLIC_IP=127.0.0.1 (a supported
  // config) and this run checks the default config is present.
  const def = await startServer('node default', 14521,
    { HACKO_TURN_BIN: '/nonexistent/hacko-turn' }, false);
  try {
    const c = makeClient(def.base);
    await c.call('GET', '/');
    const res = await c.call('POST', '/api/signup', {
      username: 'owner', password: 'owner-password-1', displayName: 'owner'
    });
    const cfg = (await c.call('GET', '/api/call/config')).data;
    check('node default: TURN on with no config',
      !!(res.data.me && cfg.turn && cfg.turn.on &&
         JSON.stringify(cfg.iceServers).includes('transport=udp') &&
         JSON.stringify(cfg.iceServers).includes('transport=tcp')));
    check('node default: boot log says TURN on',
      /Hacko TURN: on at/.test(def.log()));
  } finally { def.server.kill(); }

  const node = await startServer('node turn', 14522, {
    TURN_PUBLIC_IP: '127.0.0.1',
    HACKO_TURN_BIN: '/nonexistent/hacko-turn'
  }, false);
  try {
    await relayCall('node', node.base, 'tcp');
    if (!udpBlocked) await relayCall('node', node.base, 'udp');
  } finally { node.server.kill(); }

  if (fs.existsSync(path.join(__dirname, 'hacko-server'))) {
    const cpp = await startServer('cpp turn', 14523, {
      TURN_PUBLIC_IP: '127.0.0.1'
    }, true);
    try {
      await relayCall('cpp', cpp.base, 'tcp');
      if (!udpBlocked) await relayCall('cpp', cpp.base, 'udp');
    } finally { cpp.server.kill(); }
  } else {
    console.log('skip - hacko-server binary not built, C++ relay not run');
  }

  console.log(passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}
main().catch(e => { console.error(e); process.exit(1); });
