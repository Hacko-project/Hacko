// Live event tests: ring popup delivery, pending ring after a
// reconnect gap, ring ack, offline recipient, message fan-out, and
// a many-client load check. C++ by default, HACKO_NODE=1 for Node.
const { spawn } = require('child_process');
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
  async function call(method, route, body) {
    const headers = { 'Content-Type': 'application/json' };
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
    return { status: res.status, data, text, headers: res.headers };
  }
  return { jar, call };
}

function sse(base, client) {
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
            events.push({ event, data: parsed, at: Date.now() });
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
      await sleep(20);
    }
    return null;
  }
  return { events, ready, waitFor,
    close: () => { if (reader) reader.cancel().catch(() => {}); } };
}
const isRing = id => e => e.event === 'call_signal' &&
  e.data && e.data.kind === 'ring' &&
  (!id || (e.data.data && e.data.data.callId === id));

async function main() {
  const useNode = process.env.HACKO_NODE === '1';
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-live-'));
  const port = 14700 + Math.floor(Math.random() * 200);
  const env = Object.assign({}, process.env, {
    PORT: String(port), HOST: '127.0.0.1',
    DATA_FILE: path.join(dir, 'data.db'), HACKO_DATA_DIR: dir,
    PUBLIC_DIR: path.join(__dirname, 'public'),
    HACKO_SSE_PER_USER: '250'
  });
  const server = spawn(useNode ? 'node' : './hacko-server',
    useNode ? ['server.js'] : [], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  const base = 'http://127.0.0.1:' + port;
  try {
    for (let i = 0; i < 60; i++) {
      try { const r = await fetch(base + '/'); if (r.ok) break; }
      catch (e) {}
      await sleep(200);
    }
    const A = makeClient(base), B = makeClient(base), C = makeClient(base);
    await A.call('GET', '/'); await B.call('GET', '/');
    await C.call('GET', '/');
    const suA = await A.call('POST', '/api/signup',
      { username: 'alice1', displayName: 'Alice', password: 'password123' });
    const suB = await B.call('POST', '/api/signup',
      { username: 'bob1', displayName: 'Bob', password: 'password123' });
    const suC = await C.call('POST', '/api/signup',
      { username: 'carol1', displayName: 'Carol', password: 'password123' });
    check('open signup three accounts',
      suA.status === 201 && suB.status === 201 && suC.status === 201);
    const aId = suA.data.me.id, bId = suB.data.me.id, cId = suC.data.me.id;
    const dmRoom = 'dm.' + [aId, bId].sort().join('.');

    // SSE headers must stream through proxies.
    const sseB = sse(base, B);
    const sseRes = await sseB.ready;
    check('sse is text/event-stream',
      (sseRes.headers.get('content-type') || '')
        .includes('text/event-stream'));
    check('sse chunked or node streaming',
      useNode
        ? sseRes.headers.get('transfer-encoding') === 'chunked'
        : sseRes.headers.get('transfer-encoding') === 'chunked');
    check('sse no-buffer header',
      sseRes.headers.get('x-accel-buffering') === 'no');
    const sseA = sse(base, A);
    await sseA.ready;
    await sleep(300);

    // Ring reaches B stream, delivered count says so.
    const ring = await A.call('POST', '/api/call/signal', {
      kind: 'ring', toUserId: bId, room: dmRoom,
      data: { room: dmRoom, callId: 'live1',
        participants: [aId, bId], fromName: 'Alice' }
    });
    check('ring accepted', ring.status === 200);
    check('ring delivered count 1', ring.data.delivered === 1);
    check('ring event reached B stream',
      !!(await sseB.waitFor(isRing('live1'))));
    check('ring not sent to A stream',
      !sseA.events.some(isRing('live1')));

    // B acks popup, A receives ack. B declines, A receives decline.
    await B.call('POST', '/api/call/signal', {
      kind: 'ring-ack', toUserId: aId, room: dmRoom,
      data: { room: dmRoom, callId: 'live1' }
    });
    check('ring-ack reached A', !!(await sseA.waitFor(e =>
      e.event === 'call_signal' && e.data.kind === 'ring-ack')));
    await B.call('POST', '/api/call/signal', {
      kind: 'decline', toUserId: aId, room: dmRoom,
      data: { room: dmRoom, callId: 'live1' }
    });
    check('decline reached A', !!(await sseA.waitFor(e =>
      e.event === 'call_signal' && e.data.kind === 'decline')));

    // Offline recipient: delivered 0, plain signal to caller UI.
    const ringOff = await A.call('POST', '/api/call/signal', {
      kind: 'ring', toUserId: cId,
      room: 'dm.' + [aId, cId].sort().join('.'),
      data: { callId: 'live2', participants: [aId, cId] }
    });
    check('offline ring delivered 0', ringOff.data.delivered === 0);

    // Pending ring: C connects after the ring, popup still arrives.
    const sseC = sse(base, C);
    await sseC.ready;
    check('pending ring redelivered on connect',
      !!(await sseC.waitFor(isRing('live2'))));
    sseC.close();
    await sleep(300);

    // Acked ring is not redelivered on reconnect.
    const sseB2 = sse(base, B);
    await sseB2.ready;
    await sleep(600);
    check('acked ring not redelivered',
      !sseB2.events.some(isRing('live1')));
    sseB2.close();

    // Message fan-out: DM and channel reach B stream straight away.
    const t0 = Date.now();
    await A.call('POST', '/api/messages',
      { room: dmRoom, text: 'live dm hello' });
    const dmHit = await sseB.waitFor(e => e.event === 'message' &&
      e.data && e.data.message &&
      e.data.message.text === 'live dm hello');
    check('dm message reached B stream', !!dmHit);
    if (dmHit) console.log('dm fan-out ms: ' + (dmHit.at - t0));

    const me = await A.call('GET', '/api/me');
    const general = (me.data.channels || [])
      .find(c => c.name === 'general');
    check('general channel exists', !!general);
    if (general) {
      const t1 = Date.now();
      await A.call('POST', '/api/messages',
        { room: general.id, text: 'live channel hello' });
      const chHit = await sseB.waitFor(e => e.event === 'message' &&
        e.data && e.data.message &&
        e.data.message.text === 'live channel hello');
      check('channel message reached B stream', !!chHit);
      if (chHit) console.log('channel fan-out ms: ' + (chHit.at - t1));
    }

    // Load check: many live streams, one message, measure spread.
    const N = Number(process.env.HACKO_LOAD_CLIENTS || 200);
    const streams = [];
    for (let i = 0; i < N; i++) {
      const st = sse(base, B);
      streams.push(st);
    }
    await Promise.all(streams.map(s => s.ready));
    await sleep(500);
    const t2 = Date.now();
    await A.call('POST', '/api/messages',
      { room: dmRoom, text: 'load fanout probe' });
    let got = 0, lastAt = 0;
    const deadline = Date.now() + 10000;
    while (Date.now() < deadline) {
      got = 0; lastAt = 0;
      for (const st of streams) {
        const hit = st.events.find(e => e.event === 'message' &&
          e.data && e.data.message &&
          e.data.message.text === 'load fanout probe');
        if (hit) { got++; lastAt = Math.max(lastAt, hit.at); }
      }
      if (got >= N) break;
      await sleep(50);
    }
    console.log('load: ' + got + '/' + N + ' streams got the message, ' +
      'last at ' + (lastAt - t2) + 'ms');
    check('load fan-out reached all streams', got >= N);
    check('load fan-out under 5s', lastAt - t2 < 5000);
    streams.forEach(s => s.close());
    sseA.close(); sseB.close();
  } finally {
    server.kill();
  }
  console.log('\n' + passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}
main().catch(e => { console.error(e); process.exit(1); });
