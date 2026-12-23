// Node fallback MySQL test. Stands up a mock server speaking the real
// MySQL wire protocol and runs the real Node server.js against it with
// HACKO_DB=mysql, once per auth plugin: mysql_native_password,
// caching_sha2_password fast path, caching_sha2_password full auth
// (RSA), and an auth switch into caching_sha2_password. It proves the
// wire client, the 42-table schema, prepared binds (no values in SQL
// text), encryption at rest, blind index, restart persistence, key
// rotation by re-wrapping, and wrong-key refusal.
//
// For a live server instead of the mock, set HACKO_TEST_MYSQL_HOST,
// HACKO_TEST_MYSQL_PORT, HACKO_TEST_MYSQL_USER,
// HACKO_TEST_MYSQL_PASSWORD and HACKO_TEST_MYSQL_DATABASE to an empty
// database the test may fill. The mock checks are skipped then and
// the same signup/message/restart flow runs against the real server.
const { spawn } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');

const PORT = 3464;
const BASE = 'http://127.0.0.1:' + PORT;
const MYSQL_PASSWORD = 'mockpassword';
const ENC_KEY = Array.from({ length: 32 },
  (_, i) => i.toString(16).padStart(2, '0')).join('');
const NEW_KEY = Array.from({ length: 32 },
  (_, i) => (255 - i).toString(16).padStart(2, '0')).join('');

let passed = 0, failed = 0;
function check(name, condition) {
  if (condition) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}

// ---- mock MySQL server ----
const SALT = Buffer.from('12345678abcdefgh1234'); // 20 bytes
const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const rsaPublicPem = rsa.publicKey.export(
  { type: 'spki', format: 'pem' }).toString();

function packet(payload, seq) {
  const head = Buffer.alloc(4);
  head.writeUIntLE(payload.length, 0, 3);
  head[3] = seq;
  return Buffer.concat([head, payload]);
}
function lenenc(n) {
  if (n < 251) return Buffer.from([n]);
  if (n < 65536) {
    const b = Buffer.alloc(3); b[0] = 0xfc; b.writeUInt16LE(n, 1); return b;
  }
  const b = Buffer.alloc(9); b[0] = 0xfe; b.writeBigUInt64LE(BigInt(n), 1);
  return b;
}
function lenencStr(s) {
  const b = Buffer.from(String(s), 'utf8');
  return Buffer.concat([lenenc(b.length), b]);
}
function okPacket() {
  return Buffer.from([0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]);
}
function errPacket(code, message) {
  const head = Buffer.alloc(3);
  head[0] = 0xff; head.writeUInt16LE(code, 1);
  return Buffer.concat([head, Buffer.from('#42000' + message)]);
}
function eofPacket() { return Buffer.from([0xfe, 0x00, 0x00, 0x02, 0x00]); }
const INT_COLS = /(^|_)(idx|ts|size|created|updated|expires|iterations|bot|admin|banned|dnd|done|edited|deleted|pinned|image|anonymous|multiple|closed|ok|muted|starred|going_int)$|timeout_until|totp_enabled|last_seen|slow_mode_sec|read_only|is_private|archived|members_set|fire_at|repeat_sec|send_at|max_uses|uses|expires_at|due_at|starts_at|option_idx/;
function colType(name) {
  if (name === 'COUNT(*)') return 8;
  return INT_COLS.test(name) ? 8 : 253;
}
function columnDef(name) {
  const fixed = Buffer.alloc(13);
  fixed[0] = 0x0c;
  fixed.writeUInt16LE(45, 1);
  fixed.writeUInt32LE(1024, 3);
  fixed[7] = colType(name);
  return Buffer.concat([
    lenencStr('def'), lenencStr('hacko'), lenencStr(''), lenencStr(''),
    lenencStr(name), lenencStr(name), fixed]);
}
function binaryRow(values, cols) {
  const bitmap = Buffer.alloc(Math.floor((cols.length + 7 + 2) / 8));
  const parts = [Buffer.from([0x00]), bitmap];
  values.forEach((v, i) => {
    if (v === null || v === undefined) {
      const bit = i + 2;
      bitmap[Math.floor(bit / 8)] |= (1 << (bit % 8));
      return;
    }
    if (colType(cols[i]) === 8) {
      const b = Buffer.alloc(8);
      b.writeBigInt64LE(BigInt(Math.trunc(Number(v) || 0)));
      parts.push(b);
    } else {
      parts.push(lenencStr(v));
    }
  });
  return Buffer.concat(parts);
}
function textRow(values) {
  return Buffer.concat(values.map(v =>
    v === null || v === undefined ? Buffer.from([0xfb]) : lenencStr(v)));
}

function makeMock(mode) {
  const state = {
    tables: new Map(), tableCols: new Map(), seenIndexes: new Set(),
    queries: [], authOk: false, authUser: '', authDb: '',
    schemaTables: 0, snapshot: null, fullAuthUsed: false
  };
  function parseCreateTable(sql) {
    const m = sql.match(/CREATE TABLE IF NOT EXISTS `?(\w+)`?\((.*)\) ENGINE=/s);
    if (!m) return;
    state.schemaTables++;
    const cols = [];
    let depth = 0, cur = '';
    const parts = [];
    for (const ch of m[2]) {
      if (ch === '(') depth++;
      if (ch === ')') depth--;
      if (ch === ',' && depth === 0) { parts.push(cur); cur = ''; }
      else cur += ch;
    }
    if (cur.trim()) parts.push(cur);
    for (const part of parts) {
      const first = part.trim().split(/\s+/)[0];
      if (/^(PRIMARY|UNIQUE|CHECK|FOREIGN|CONSTRAINT)$/i.test(first)) continue;
      if (/^KEY$/i.test(first) && !/VARCHAR|TEXT|BIGINT/i.test(part)) continue;
      cols.push(first.replace(/`/g, ''));
    }
    state.tableCols.set(m[1], cols);
    if (!state.tables.has(m[1])) state.tables.set(m[1], []);
  }
  function selectCols(sql) {
    const m = sql.match(/^SELECT (.+?) FROM `?(\w+)`?(.*)$/s);
    if (!m) return null;
    const cols = m[1].split(',').map(c => c.trim().replace(/`/g, ''));
    return { cols, table: m[2], rest: m[3] || '' };
  }
  function selectRows(sel, binds) {
    if (sel.cols[0] === 'COUNT(*)') {
      return [[(state.tables.get(sel.table) || []).length]];
    }
    const cols = state.tableCols.get(sel.table) || [];
    let stored = state.tables.get(sel.table) || [];
    const where = sel.rest.match(/WHERE `?(\w+)`?\s*=\s*\?/);
    if (where) {
      const idx = cols.indexOf(where[1]);
      stored = stored.filter(r => String(r[idx]) === String(binds[0]));
    }
    return stored.map(r => sel.cols.map(c => r[cols.indexOf(c)]));
  }
  function nativeExpected() {
    const stage1 = crypto.createHash('sha1').update(MYSQL_PASSWORD).digest();
    const stage2 = crypto.createHash('sha1').update(stage1).digest();
    const scramble = crypto.createHash('sha1')
      .update(Buffer.concat([SALT, stage2])).digest();
    return Buffer.from(stage1.map((b, i) => b ^ scramble[i]));
  }
  function cachingExpected() {
    const stage1 = crypto.createHash('sha256').update(MYSQL_PASSWORD).digest();
    const stage2 = crypto.createHash('sha256').update(stage1).digest();
    const scramble = crypto.createHash('sha256')
      .update(Buffer.concat([stage2, SALT])).digest();
    return Buffer.from(stage1.map((b, i) => b ^ scramble[i]));
  }

  function handleConnection(socket) {
    let buffer = Buffer.alloc(0);
    let stage = 'handshake';
    const stmts = new Map();
    let nextStmt = 1;
    const caps = 0x00000001 | 0x00000004 | 0x00000008 | 0x00000200 |
      0x00002000 | 0x00008000 | 0x00020000 | 0x00080000 | 0x00200000;
    const plugin = mode === 'native' || mode === 'switch'
      ? 'mysql_native_password' : 'caching_sha2_password';
    const hs = Buffer.concat([
      Buffer.from([10]), Buffer.from('8.0.0-mock\0'),
      Buffer.from([1, 0, 0, 0]), SALT.subarray(0, 8), Buffer.from([0]),
      Buffer.from([caps & 0xff, (caps >> 8) & 0xff]),
      Buffer.from([45, 0x02, 0x00]),
      Buffer.from([(caps >> 16) & 0xff, (caps >> 24) & 0xff]),
      Buffer.from([21]), Buffer.alloc(10),
      SALT.subarray(8, 20), Buffer.from([0]),
      Buffer.from(plugin + '\0')]);
    socket.write(packet(hs, 0));

    function readLenenc(buf, pos) {
      const b = buf[pos];
      if (b < 0xfb) return [b, pos + 1];
      if (b === 0xfc) return [buf.readUInt16LE(pos + 1), pos + 3];
      if (b === 0xfd) return [buf.readUIntLE(pos + 1, 3), pos + 4];
      return [Number(buf.readBigUInt64LE(pos + 1)), pos + 9];
    }
    function cachingReply(auth, seq) {
      state.authOk = auth.equals(cachingExpected());
      if (!state.authOk) {
        socket.write(packet(errPacket(1045, 'Access denied'), seq + 1));
        stage = 'commands';
        return;
      }
      if (mode === 'caching-full') {
        stage = 'caching-full-wait';
        socket.write(packet(Buffer.from([0x01, 0x04]), seq + 1));
      } else {
        stage = 'commands';
        socket.write(packet(Buffer.from([0x01, 0x03]), seq + 1));
        socket.write(packet(okPacket(), seq + 2));
      }
    }

    function onPacket(payload, seq) {
      if (stage === 'handshake') {
        let pos = 4 + 4 + 1 + 23;
        const userEnd = payload.indexOf(0, pos);
        state.authUser = payload.toString('utf8', pos, userEnd);
        pos = userEnd + 1;
        const [authLen, afterLen] = readLenenc(payload, pos);
        const auth = payload.subarray(afterLen, afterLen + authLen);
        pos = afterLen + authLen;
        const dbEnd = payload.indexOf(0, pos);
        state.authDb = payload.toString('utf8', pos, dbEnd);
        if (mode === 'switch') {
          stage = 'switch-wait';
          socket.write(packet(Buffer.concat([
            Buffer.from([0xfe]),
            Buffer.from('caching_sha2_password\0'), SALT,
            Buffer.from([0])]), seq + 1));
          return;
        }
        if (plugin === 'caching_sha2_password') {
          cachingReply(Buffer.from(auth), seq);
          return;
        }
        state.authOk = auth.equals(nativeExpected());
        stage = 'commands';
        socket.write(packet(state.authOk ? okPacket()
          : errPacket(1045, 'Access denied'), seq + 1));
        return;
      }
      if (stage === 'switch-wait') {
        cachingReply(Buffer.from(payload), seq);
        return;
      }
      if (stage === 'caching-full-wait') {
        if (payload.length === 1 && payload[0] === 2) {
          stage = 'caching-rsa-wait';
          // Real MySQL (seen on Windows MySQL Server 26.10) does not
          // send bare PEM: the key packet starts with a 0x01
          // AuthMoreData byte and the PEM may use CRLF and end in a
          // NUL. Sending bare PEM here hid a client bug where the
          // whole packet was fed to Node as a key and PEM parsing
          // failed with "could not encrypt the MySQL password".
          socket.write(packet(Buffer.concat([
            Buffer.from([0x01]),
            Buffer.from(rsaPublicPem.replace(/\n/g, '\r\n')),
            Buffer.from([0])]), seq + 1));
        } else {
          socket.write(packet(errPacket(1045, 'Access denied'), seq + 1));
          stage = 'commands';
        }
        return;
      }
      if (stage === 'caching-rsa-wait') {
        try {
          const plain = crypto.privateDecrypt({
            key: rsa.privateKey,
            padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: 'sha1'
          }, payload);
          const unxored = Buffer.from(plain.map(
            (b, i) => b ^ SALT[i % SALT.length]));
          state.fullAuthUsed =
            unxored.toString('utf8') === MYSQL_PASSWORD + '\0';
          state.authOk = state.fullAuthUsed;
        } catch (e) {
          state.authOk = false;
        }
        stage = 'commands';
        socket.write(packet(state.authOk ? okPacket()
          : errPacket(1045, 'Access denied'), seq + 1));
        return;
      }
      const cmd = payload[0];
      if (cmd === 0x0e) { socket.write(packet(okPacket(), 1)); return; }
      if (cmd === 0x03) { // COM_QUERY
        const sql = payload.toString('utf8', 1);
        state.queries.push(sql);
        if (/^START TRANSACTION/i.test(sql)) {
          state.snapshot = new Map([...state.tables].map(
            ([k, v]) => [k, v.map(r => r.slice())]));
          socket.write(packet(okPacket(), 1));
          return;
        }
        if (/^COMMIT/i.test(sql)) {
          state.snapshot = null;
          socket.write(packet(okPacket(), 1));
          return;
        }
        if (/^ROLLBACK/i.test(sql)) {
          if (state.snapshot) state.tables = state.snapshot;
          state.snapshot = null;
          socket.write(packet(okPacket(), 1));
          return;
        }
        const index = sql.match(/CREATE (?:UNIQUE )?INDEX (?:IF NOT EXISTS )?(\w+)/);
        if (index && state.seenIndexes.has(index[1])) {
          socket.write(packet(errPacket(1061, 'Duplicate key name'), 1));
          return;
        }
        if (index) state.seenIndexes.add(index[1]);
        if (sql.startsWith('CREATE TABLE')) parseCreateTable(sql);
        const sel = selectCols(sql);
        if (sel) {
          const rows = selectRows(sel, []);
          let s = 1;
          socket.write(packet(lenenc(sel.cols.length), s++));
          for (const c of sel.cols) socket.write(packet(columnDef(c), s++));
          socket.write(packet(eofPacket(), s++));
          for (const row of rows) socket.write(packet(textRow(row), s++));
          socket.write(packet(eofPacket(), s++));
          return;
        }
        socket.write(packet(okPacket(), 1));
        return;
      }
      if (cmd === 0x16) { // COM_STMT_PREPARE
        const sql = payload.toString('utf8', 1);
        state.queries.push(sql);
        const params = (sql.match(/\?/g) || []).length;
        const sel = selectCols(sql);
        const cols = sel ? sel.cols : [];
        const id = nextStmt++;
        stmts.set(id, { sql, params, cols });
        const head = Buffer.alloc(12);
        head[0] = 0x00;
        head.writeUInt32LE(id, 1);
        head.writeUInt16LE(cols.length, 5);
        head.writeUInt16LE(params, 7);
        let s = 1;
        socket.write(packet(head, s++));
        if (params > 0) {
          for (let i = 0; i < params; i++) {
            socket.write(packet(columnDef('?'), s++));
          }
          socket.write(packet(eofPacket(), s++));
        }
        if (cols.length > 0) {
          for (const c of cols) socket.write(packet(columnDef(c), s++));
          socket.write(packet(eofPacket(), s++));
        }
        return;
      }
      if (cmd === 0x17) { // COM_STMT_EXECUTE
        const id = payload.readUInt32LE(1);
        const stmt = stmts.get(id);
        let pos = 1 + 4 + 1 + 4;
        const binds = [];
        if (stmt.params > 0) {
          const bitmapBytes = Math.floor((stmt.params + 7) / 8);
          const bitmap = payload.subarray(pos, pos + bitmapBytes);
          pos += bitmapBytes;
          pos += 1; // new params bound
          const types = [];
          for (let i = 0; i < stmt.params; i++) {
            types.push(payload[pos]);
            pos += 2;
          }
          for (let i = 0; i < stmt.params; i++) {
            if (bitmap[Math.floor(i / 8)] & (1 << (i % 8))) {
              binds.push(null);
            } else if (types[i] === 8) {
              binds.push(Number(payload.readBigInt64LE(pos)));
              pos += 8;
            } else {
              const [len, after] = readLenenc(payload, pos);
              binds.push(payload.toString('utf8', after, after + len));
              pos = after + len;
            }
          }
        }
        const sql = stmt.sql;
        let m;
        if ((m = sql.match(/^DELETE FROM `?(\w+)`?$/))) {
          state.tables.set(m[1], []);
          socket.write(packet(okPacket(), 1));
          return;
        }
        if ((m = sql.match(/^INSERT (?:IGNORE )?INTO `?(\w+)`?(?:\(([^)]+)\))? VALUES\s*\(([^)]*)\)/))) {
          const table = m[1];
          const cols = state.tableCols.get(table) || [];
          const row = new Array(cols.length).fill('');
          const tokens = m[3].split(',').map(t => t.trim());
          let bindAt = 0;
          const targetCols = m[2]
            ? m[2].split(',').map(c => c.trim().replace(/`/g, '')) : cols;
          tokens.forEach((token, i) => {
            const value = token === '?' ? binds[bindAt++] : Number(token);
            const colIdx = cols.indexOf(targetCols[i]);
            if (colIdx >= 0) row[colIdx] = value;
          });
          if (!state.tables.has(table)) state.tables.set(table, []);
          const ignore = sql.startsWith('INSERT IGNORE');
          const dupeAt = state.tables.get(table).findIndex(r =>
            cols.length && r[0] === row[0] && row[0] !== '');
          if (/ON DUPLICATE KEY UPDATE/i.test(sql) && dupeAt >= 0) {
            // Upsert: replace the row with the same primary key.
            state.tables.get(table)[dupeAt] = row;
          } else if (!(ignore && dupeAt >= 0)) {
            state.tables.get(table).push(row);
          }
          socket.write(packet(okPacket(), 1));
          return;
        }
        const sel = selectCols(sql);
        if (sel) {
          const rows = selectRows(sel, binds);
          let s = 1;
          socket.write(packet(lenenc(sel.cols.length), s++));
          for (const c of sel.cols) socket.write(packet(columnDef(c), s++));
          socket.write(packet(eofPacket(), s++));
          for (const row of rows) {
            socket.write(packet(binaryRow(row, sel.cols), s++));
          }
          socket.write(packet(eofPacket(), s++));
          return;
        }
        socket.write(packet(okPacket(), 1));
        return;
      }
      socket.write(packet(okPacket(), 1));
    }

    socket.on('data', chunk => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= 4) {
        const len = buffer.readUIntLE(0, 3);
        if (buffer.length < 4 + len) break;
        const seq = buffer[3];
        const payload = buffer.subarray(4, 4 + len);
        buffer = buffer.subarray(4 + len);
        onPacket(Buffer.from(payload), seq);
      }
    });
    socket.on('error', () => {});
  }

  const sockets = new Set();
  const server = net.createServer(socket => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    handleConnection(socket);
  });
  // Close must not wait on a half-open client socket: destroy any
  // leftovers, then wait for the listener with a cap.
  async function close() {
    for (const socket of sockets) socket.destroy();
    await Promise.race([
      new Promise(r => server.close(r)),
      new Promise(r => setTimeout(r, 5000))
    ]);
  }
  return { server, state, close };
}

// ---- tiny browser-like client ----
function makeClient() {
  const jar = {};
  async function call(method, route, body) {
    const headers = { 'Content-Type': 'application/json' };
    const cookie = Object.entries(jar).map(([k, v]) => k + '=' + v).join('; ');
    if (cookie) headers.Cookie = cookie;
    if (method !== 'GET' && jar.hacko_csrf) {
      headers['X-CSRF-Token'] = jar.hacko_csrf;
    }
    const res = await fetch(BASE + route, {
      method, headers, body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(60000) });
    for (const sc of res.headers.getSetCookie()) {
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
async function waitForServer(child) {
  // 30s: schema creation is dozens of round trips and CI boxes can
  // be slow; a server that exits still returns false at once. A
  // signal-killed child has exitCode null and signalCode set, so
  // check both or this polls a dead server for the full wait.
  for (let i = 0; i < 300; i++) {
    if (child.exitCode !== null || child.signalCode !== null)
      return false;
    try {
      await fetch(BASE + '/', { signal: AbortSignal.timeout(2000) });
      return true;
    } catch (e) { await new Promise(r => setTimeout(r, 100)); }
  }
  return false;
}
function startServer(env) {
  const child = spawn('node', ['server.js'], { cwd: __dirname, env });
  child.log = '';
  child.stdout.on('data', d => { child.log += d; });
  child.stderr.on('data', d => { child.log += d; });
  // Record exit from the start. Registering once('exit') later
  // hangs forever if the child already died by signal, because
  // exitCode stays null and the event has already fired. That was
  // the cleanup hang: a second stopServer, or a server killed
  // under load, waited on an exit that already happened.
  child.exited = new Promise(r => child.once('exit', r));
  return child;
}
async function stopServer(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null)
    return;
  child.kill('SIGKILL');
  await Promise.race([
    child.exited,
    new Promise(r => setTimeout(r, 10000))
  ]);
}

async function runFlow(label, mysqlEnv, mockState) {
  const dataFile = path.join(os.tmpdir(),
    'hacko-mysql-node-' + Date.now() + '-' + label + '.db');
  const uploadDir = fs.mkdtempSync(
    path.join(os.tmpdir(), 'hacko-mysql-node-uploads-'));
  const env = Object.assign({}, process.env, {
    PORT: String(PORT), HOST: '127.0.0.1', DATA_FILE: dataFile,
    UPLOAD_DIR: uploadDir, HACKO_ENCRYPTION_KEY: ENC_KEY,
    HACKO_DB: 'mysql'
  }, mysqlEnv);
  let server = startServer(env);
  try {
    const started = await waitForServer(server);
    if (!started) console.log(server.log);
    check(label + ': node server starts on mysql', started);
    check(label + ': log names mysql storage',
      server.log.includes('storage: MySQL'));
    if (mockState) {
      check(label + ': auth accepted', mockState.authOk);
      check(label + ': user and database sent',
        mockState.authUser === 'hacko' && mockState.authDb === 'hacko');
      check(label + ': 42 table schema created',
        mockState.schemaTables >= 42);
      check(label + ': schema uses InnoDB utf8mb4_bin',
        mockState.queries.some(q =>
          q.includes('ENGINE=InnoDB') && q.includes('utf8mb4_bin')));
      check(label + ': index syntax works on MySQL 8',
        !mockState.queries.some(q =>
          /CREATE (UNIQUE )?INDEX IF NOT EXISTS/.test(q)));
    }
    // A failed start is already recorded above. Bail out of this
    // flow instead of throwing on the first client call, so the
    // other modes still run and the suite prints its summary.
    if (!started) return;
    const alice = makeClient();
    await alice.call('GET', '/');
    const signup = await alice.call('POST', '/api/signup', {
      username: 'mysqlalice', password: 'alicepassword',
      displayName: 'Mysql Alice' });
    check(label + ': signup works', signup.status === 201);
    const created = await alice.call('POST', '/api/channels',
      { name: 'mysql-room', topic: 'mysql' });
    check(label + ': channel create works', created.status === 201);
    if (!created.data.channel) return;
    const room = created.data.channel.id;
    const posted = await alice.call('POST', '/api/messages',
      { room, text: 'secret mysql message body' });
    check(label + ': message post works', posted.status === 201);
    if (mockState) {
      const storedText = JSON.stringify([...mockState.tables.values()]);
      check(label + ': username not plaintext in rows',
        !storedText.includes('mysqlalice'));
      check(label + ': display name not plaintext in rows',
        !storedText.includes('Mysql Alice'));
      check(label + ': message not plaintext in rows',
        !storedText.includes('secret mysql message body'));
      check(label + ': prepared binds, no values in SQL text',
        !mockState.queries.some(q => q.includes('mysqlalice') ||
          q.includes('secret mysql message')));
      check(label + ': blind index populated',
        (mockState.tables.get('users') || []).some(r =>
          /^[0-9a-f]{64}$/.test(String(r[1]))));
      check(label + ': pbkdf2 iterations stored for C++ compat',
        (mockState.tables.get('users') || []).some(r =>
          Number(r[11]) === 600000));
    }
    const backup = await alice.call('GET', '/api/admin/backup');
    check(label + ': backup endpoint points at mysqldump',
      backup.status === 501 &&
      String(backup.data.error || '').includes('mysqldump'));

    // Restart: duplicate index errors tolerated, data loads back.
    await stopServer(server);
    server = startServer(env);
    const restarted = await waitForServer(server);
    if (!restarted) console.log(server.log);
    check(label + ': restart starts', restarted);
    if (!restarted) return;
    const relogin = makeClient();
    await relogin.call('GET', '/');
    const login = await relogin.call('POST', '/api/login',
      { username: 'mysqlalice', password: 'alicepassword' });
    check(label + ': login after restart',
      login.status === 200 && !!login.data.me &&
      login.data.me.username === 'mysqlalice');
    const history = await relogin.call('GET',
      '/api/messages?room=' + encodeURIComponent(room));
    check(label + ': history survives restart',
      (history.data.messages || []).some(
        m => m.text === 'secret mysql message body'));

    // Rotate the master key: data key is re-wrapped, login still works
    // after restart with the new key, and the old key is refused.
    const rotate = await relogin.call('POST', '/api/admin/ekm/rotate',
      { newKey: NEW_KEY });
    check(label + ': key rotation works', rotate.status === 200);
    await stopServer(server);
    server = startServer(Object.assign({}, env,
      { HACKO_ENCRYPTION_KEY: NEW_KEY }));
    const rotatedStarted = await waitForServer(server);
    if (!rotatedStarted) console.log(server.log);
    check(label + ': restart with rotated key', rotatedStarted);
    if (!rotatedStarted) return;
    const relogin2 = makeClient();
    await relogin2.call('GET', '/');
    const login2 = await relogin2.call('POST', '/api/login',
      { username: 'mysqlalice', password: 'alicepassword' });
    check(label + ': login after key rotation', login2.status === 200);
    await stopServer(server);
    server = startServer(env);
    const startedWithOldKey = await waitForServer(server);
    check(label + ': old key refused after rotation', !startedWithOldKey);
    await stopServer(server);
  } finally {
    await stopServer(server);
    try { fs.unlinkSync(dataFile); } catch (e) {}
    try { fs.unlinkSync(dataFile + '.key'); } catch (e) {}
  }
}

async function main() {
  if (process.env.HACKO_TEST_MYSQL_HOST) {
    await runFlow('live', {
      HACKO_MYSQL_HOST: process.env.HACKO_TEST_MYSQL_HOST,
      HACKO_MYSQL_PORT: process.env.HACKO_TEST_MYSQL_PORT || '3306',
      HACKO_MYSQL_USER: process.env.HACKO_TEST_MYSQL_USER || 'hacko',
      HACKO_MYSQL_PASSWORD: process.env.HACKO_TEST_MYSQL_PASSWORD || '',
      HACKO_MYSQL_DATABASE: process.env.HACKO_TEST_MYSQL_DATABASE || 'hacko'
    }, null);
  } else {
    for (const mode of ['native', 'caching-fast', 'caching-full', 'switch']) {
      const mock = makeMock(mode);
      await new Promise(r => mock.server.listen(0, '127.0.0.1', r));
      try {
        await runFlow(mode, {
          HACKO_MYSQL_HOST: '127.0.0.1',
          HACKO_MYSQL_PORT: String(mock.server.address().port),
          HACKO_MYSQL_USER: 'hacko',
          HACKO_MYSQL_PASSWORD: MYSQL_PASSWORD,
          HACKO_MYSQL_DATABASE: 'hacko'
        }, mock.state);
        if (mode === 'caching-full') {
          check('caching-full: RSA full auth used (0x01-prefixed key packet)',
            mock.state.fullAuthUsed);
        }
      } finally {
        await mock.close();
      }
    }
  }
}
main()
  .catch(e => { failed++; console.error(e); })
  .then(() => {
    console.log(passed + ' passed, ' + failed + ' failed');
    process.exit(failed ? 1 : 0);
  });
