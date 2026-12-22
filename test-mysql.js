// MySQL backend test. No MySQL server exists in this environment, so
// this stands up a mock server speaking the real MySQL wire protocol
// (handshake, mysql_native_password auth, COM_QUERY, prepared
// statements with binary rows) and runs the real hacko-server against
// it with HACKO_DB=mysql. It proves the client protocol, schema and
// prepared binds, encryption at rest in the rows the server receives,
// and persistence across a restart. It does not prove a real MySQL or
// MariaDB accepts every DDL statement; that needs a live server, see
// SERVER.md for the docker compose setup that provides one.
const { spawn, execFileSync } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');

const PORT = 3463;
const BASE = 'http://127.0.0.1:' + PORT;
const MYSQL_PASSWORD = 'hacko-test-password';
const ENC_KEY = Array.from({ length: 32 },
  (_, i) => i.toString(16).padStart(2, '0')).join('');
const dataFile = path.join(os.tmpdir(), 'hacko-mysql-test-' + Date.now() + '.db');
const uploadDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hacko-mysql-uploads-'));

let passed = 0, failed = 0;
function check(name, condition) {
  if (condition) { passed++; console.log('ok - ' + name); }
  else { failed++; console.log('FAIL - ' + name); }
}

// ---- mock MySQL server ----
const SALT = Buffer.from('12345678abcdefgh1234'); // 20 bytes
const tables = new Map();      // name -> array of rows (arrays of values)
const tableCols = new Map();   // name -> column names in insert order
const seenIndexes = new Set();
const queries = [];
let authOk = false, authUser = '', authDb = '';
let schemaTables = 0;

function packet(payload, seq) {
  const head = Buffer.alloc(4);
  head.writeUIntLE(payload.length, 0, 3);
  head[3] = seq;
  return Buffer.concat([head, payload]);
}
function lenenc(n) {
  if (n < 251) return Buffer.from([n]);
  if (n < 65536) { const b = Buffer.alloc(3); b[0] = 0xfc; b.writeUInt16LE(n, 1); return b; }
  const b = Buffer.alloc(9); b[0] = 0xfe; b.writeBigUInt64LE(BigInt(n), 1); return b;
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
function parseCreateTable(sql) {
  const m = sql.match(/CREATE TABLE IF NOT EXISTS `?(\w+)`?\((.*)\) ENGINE=/s);
  if (!m) return;
  schemaTables++;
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
  tableCols.set(m[1], cols);
  if (!tables.has(m[1])) tables.set(m[1], []);
}
function selectCols(sql) {
  const m = sql.match(/^SELECT (.+?) FROM `?(\w+)`?(.*)$/s);
  if (!m) return null;
  const cols = m[1].split(',').map(c => c.trim().replace(/`/g, ''));
  return { cols, table: m[2], rest: m[3] || '' };
}

function handleConnection(socket) {
  let buffer = Buffer.alloc(0);
  let stage = 'handshake';
  const stmts = new Map();
  let nextStmt = 1;
  const caps = 0x00000001 | 0x00000004 | 0x00000008 | 0x00000200 |
    0x00002000 | 0x00008000 | 0x00020000 | 0x00080000 | 0x00200000;
  const hs = Buffer.concat([
    Buffer.from([10]), Buffer.from('8.0.0-mock\0'),
    Buffer.from([1, 0, 0, 0]), SALT.subarray(0, 8), Buffer.from([0]),
    Buffer.from([caps & 0xff, (caps >> 8) & 0xff]),
    Buffer.from([45, 0x02, 0x00]),
    Buffer.from([(caps >> 16) & 0xff, (caps >> 24) & 0xff]),
    Buffer.from([21]), Buffer.alloc(10),
    SALT.subarray(8, 20), Buffer.from([0]),
    Buffer.from('mysql_native_password\0')]);
  socket.write(packet(hs, 0));

  function readLenenc(buf, pos) {
    const b = buf[pos];
    if (b < 0xfb) return [b, pos + 1];
    if (b === 0xfc) return [buf.readUInt16LE(pos + 1), pos + 3];
    if (b === 0xfd) return [buf.readUIntLE(pos + 1, 3), pos + 4];
    return [Number(buf.readBigUInt64LE(pos + 1)), pos + 9];
  }

  function onPacket(payload, seq) {
    if (stage === 'handshake') {
      let pos = 4 + 4 + 1 + 23;
      const userEnd = payload.indexOf(0, pos);
      authUser = payload.toString('utf8', pos, userEnd);
      pos = userEnd + 1;
      const [authLen, afterLen] = readLenenc(payload, pos);
      const auth = payload.subarray(afterLen, afterLen + authLen);
      pos = afterLen + authLen;
      const dbEnd = payload.indexOf(0, pos);
      authDb = payload.toString('utf8', pos, dbEnd);
      const stage1 = crypto.createHash('sha1').update(MYSQL_PASSWORD).digest();
      const stage2 = crypto.createHash('sha1').update(stage1).digest();
      const scramble = crypto.createHash('sha1')
        .update(Buffer.concat([SALT, stage2])).digest();
      const expected = Buffer.from(stage1.map((b, i) => b ^ scramble[i]));
      authOk = auth.equals(expected);
      stage = 'commands';
      socket.write(packet(authOk ? okPacket()
        : errPacket(1045, 'Access denied'), seq + 1));
      return;
    }
    const cmd = payload[0];
    if (cmd === 0x0e) { socket.write(packet(okPacket(), 1)); return; } // ping
    if (cmd === 0x03) { // COM_QUERY
      const sql = payload.toString('utf8', 1);
      queries.push(sql);
      const index = sql.match(/CREATE (?:UNIQUE )?INDEX (?:IF NOT EXISTS )?(\w+)/);
      if (index && seenIndexes.has(index[1])) {
        socket.write(packet(errPacket(1061, 'Duplicate key name'), 1));
        return;
      }
      if (index) seenIndexes.add(index[1]);
      if (sql.startsWith('CREATE TABLE')) parseCreateTable(sql);
      socket.write(packet(okPacket(), 1));
      return;
    }
    if (cmd === 0x16) { // COM_STMT_PREPARE
      const sql = payload.toString('utf8', 1);
      queries.push(sql);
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
        for (let i = 0; i < params; i++) socket.write(packet(columnDef('?'), s++));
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
        pos += bitmapBytes;
        pos += 1; // new params bound
        const types = [];
        for (let i = 0; i < stmt.params; i++) {
          types.push(payload[pos]);
          pos += 2;
        }
        for (let i = 0; i < stmt.params; i++) {
          if (types[i] === 8) {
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
        tables.set(m[1], []);
        socket.write(packet(okPacket(), 1));
        return;
      }
      if ((m = sql.match(/^INSERT (?:IGNORE )?INTO `?(\w+)`?(?:\(([^)]+)\))? VALUES\(([^)]*)\)/))) {
        const table = m[1];
        const cols = tableCols.get(table) || [];
        const row = new Array(cols.length).fill('');
        const tokens = m[3].split(',').map(t => t.trim());
        let bindAt = 0;
        const targetCols = m[2] ? m[2].split(',').map(c => c.trim().replace(/`/g, '')) : cols;
        tokens.forEach((token, i) => {
          const value = token === '?' ? binds[bindAt++] : Number(token);
          const colIdx = cols.indexOf(targetCols[i]);
          if (colIdx >= 0) row[colIdx] = value;
        });
        if (!tables.has(table)) tables.set(table, []);
        const ignore = sql.startsWith('INSERT IGNORE');
        const dupe = tables.get(table).some(r =>
          cols.length && r[0] === row[0] && row[0] !== '');
        if (!(ignore && dupe)) tables.get(table).push(row);
        socket.write(packet(okPacket(), 1));
        return;
      }
      const sel = selectCols(sql);
      if (sel) {
        let rows;
        if (sel.cols[0] === 'COUNT(*)') {
          rows = [[(tables.get(sel.table) || []).length]];
        } else {
          const cols = tableCols.get(sel.table) || [];
          let stored = tables.get(sel.table) || [];
          const where = sel.rest.match(/WHERE (\w+)=\?/);
          if (where) {
            const idx = cols.indexOf(where[1]);
            stored = stored.filter(r => String(r[idx]) === String(binds[0]));
          }
          const whereOne = sel.rest.match(/WHERE id=1/);
          if (whereOne) stored = stored.filter(r => Number(r[0]) === 1);
          rows = stored.map(r => sel.cols.map(c => r[cols.indexOf(c)]));
        }
        let s = 1;
        socket.write(packet(lenenc(sel.cols.length), s++));
        for (const c of sel.cols) socket.write(packet(columnDef(c), s++));
        socket.write(packet(eofPacket(), s++));
        for (const row of rows) socket.write(packet(binaryRow(row, sel.cols), s++));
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

// ---- tiny browser-like client ----
function makeClient() {
  const jar = {};
  async function call(method, route, body) {
    const headers = { 'Content-Type': 'application/json' };
    const cookie = Object.entries(jar).map(([k, v]) => k + '=' + v).join('; ');
    if (cookie) headers.Cookie = cookie;
    if (method !== 'GET' && jar.hacko_csrf) headers['X-CSRF-Token'] = jar.hacko_csrf;
    const res = await fetch(BASE + route, {
      method, headers, body: body ? JSON.stringify(body) : undefined });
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
async function waitForServer() {
  for (let i = 0; i < 100; i++) {
    try { await fetch(BASE + '/'); return; }
    catch (e) { await new Promise(r => setTimeout(r, 100)); }
  }
  throw new Error('server did not start');
}

async function main() {
  const mock = net.createServer(handleConnection);
  await new Promise(r => mock.listen(0, '127.0.0.1', r));
  const mysqlPort = mock.address().port;
  const env = Object.assign({}, process.env, {
    PORT: String(PORT), HOST: '127.0.0.1', DATA_FILE: dataFile,
    UPLOAD_DIR: uploadDir, HACKO_ENCRYPTION_KEY: ENC_KEY,
    HACKO_DB: 'mysql', HACKO_MYSQL_HOST: '127.0.0.1',
    HACKO_MYSQL_PORT: String(mysqlPort), HACKO_MYSQL_USER: 'hacko',
    HACKO_MYSQL_PASSWORD: MYSQL_PASSWORD, HACKO_MYSQL_DATABASE: 'hacko' });
  let server = spawn('./hacko-server', [], { cwd: __dirname, env });
  let log = '';
  server.stderr.on('data', d => { log += d; });
  try {
    await waitForServer();
    check('mysql native password auth accepted', authOk);
    check('mysql user and database sent', authUser === 'hacko' && authDb === 'hacko');
    check('schema created over COM_QUERY', schemaTables >= 40);
    check('schema uses InnoDB utf8mb4_bin',
      queries.some(q => q.includes('ENGINE=InnoDB') && q.includes('utf8mb4_bin')));
    check('index syntax works on MySQL 8',
      !queries.some(q => /CREATE (UNIQUE )?INDEX IF NOT EXISTS/.test(q)));
    check('no TEXT primary keys in mysql schema',
      !queries.some(q => /TEXT PRIMARY KEY/.test(q)));
    check('server log names mysql storage', log.includes('storage: MySQL'));

    const alice = makeClient();
    await alice.call('GET', '/');
    const signup = await alice.call('POST', '/api/signup',
      { username: 'mysqlalice', password: 'alicepassword', displayName: 'Mysql Alice' });
    check('signup works on mysql storage', signup.status === 201);
    const created = await alice.call('POST', '/api/channels',
      { name: 'mysql-room', topic: 'mysql' });
    check('channel create works', created.status === 201);
    const room = created.data.channel.id;
    const posted = await alice.call('POST', '/api/messages',
      { room, text: 'secret mysql message body' });
    check('message post works', posted.status === 201);

    const storedText = JSON.stringify([...tables.values()]);
    check('username not plaintext in mysql rows', !storedText.includes('mysqlalice'));
    check('display name not plaintext in mysql rows', !storedText.includes('Mysql Alice'));
    check('message not plaintext in mysql rows',
      !storedText.includes('secret mysql message body'));
    check('prepared inserts used, no values in SQL text',
      !queries.some(q => q.includes('mysqlalice') ||
        q.includes('secret mysql message')));
    check('blind index column populated',
      (tables.get('users') || []).some(r => /^[0-9a-f]{64}$/.test(String(r[1]))));

    const backup = await alice.call('GET', '/api/admin/backup');
    check('backup endpoint points at mysqldump',
      backup.status === 501 && backup.data.error.includes('mysqldump'));

    // Restart against the same mock database: data must load back,
    // duplicate index errors on schema rerun must be tolerated.
    server.kill();
    await new Promise(r => setTimeout(r, 400));
    server = spawn('./hacko-server', [], { cwd: __dirname, env });
    log = '';
    server.stderr.on('data', d => { log += d; });
    await waitForServer();
    const relogin = makeClient();
    await relogin.call('GET', '/');
    const login = await relogin.call('POST', '/api/login',
      { username: 'mysqlalice', password: 'alicepassword' });
    check('login after restart loads from mysql',
      login.status === 200 && login.data.me.username === 'mysqlalice');
    const history = await relogin.call('GET',
      '/api/messages?room=' + encodeURIComponent(room));
    check('message history survives restart',
      history.data.messages.some(m => m.text === 'secret mysql message body'));
  } finally {
    server.kill();
    mock.close();
    try { fs.unlinkSync(dataFile); } catch (e) {}
    try { fs.unlinkSync(dataFile + '.key'); } catch (e) {}
  }
  // Migration script: SQLite file in, MySQL import file out.
  const migDb = path.join(os.tmpdir(), 'hacko-mig-' + Date.now() + '.db');
  const { DatabaseSync } = require('node:sqlite');
  const sqlite = new DatabaseSync(migDb);
  sqlite.exec("CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);" +
    "CREATE TABLE users(id TEXT PRIMARY KEY, username_enc TEXT NOT NULL);" +
    "INSERT INTO meta VALUES('verifier','abc');" +
    "INSERT INTO users VALUES('u1','enc''quoted\\value');");
  sqlite.close();
  const dump = execFileSync('node',
    ['scripts/migrate-sqlite-to-mysql.js', migDb],
    { cwd: __dirname, encoding: 'utf8' });
  check('migration dump creates tables', dump.includes('CREATE TABLE IF NOT EXISTS users'));
  check('migration dump inserts rows', dump.includes('INSERT INTO `users`'));
  check('migration dump escapes quotes and backslashes',
    dump.includes("enc\\'quoted\\\\value"));
  check('migration dump has no sqlite index syntax',
    !/CREATE (UNIQUE )?INDEX/.test(dump));
  fs.unlinkSync(migDb);

  console.log(passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}
main().catch(e => { console.error(e); process.exit(1); });
