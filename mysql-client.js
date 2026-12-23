// Minimal MySQL/MariaDB client for the Hacko Node server, no npm
// dependencies. Speaks the wire protocol directly, like the C++
// server (src/mysql.hpp): mysql_native_password,
// caching_sha2_password (fast path and RSA full auth) and
// sha256_password, COM_QUERY for DDL/transactions and real prepared
// statements (COM_STMT_PREPARE/EXECUTE) for every stored value.
//
// server.js is synchronous around its in-memory model, so the public
// API here is synchronous too. The socket work runs in a worker
// thread and the main thread blocks on a SharedArrayBuffer while a
// request is in flight. That keeps every saveDb() call site unchanged
// and works the same on Windows and Linux.
//
// No TLS to the database yet: run MySQL on localhost or a private
// network, see SERVER.md.
'use strict';
const crypto = require('crypto');
const net = require('net');
const { Worker, isMainThread, workerData } = require('worker_threads');

const CHUNK = 256 * 1024;
const HEADER_BYTES = 16;

// ------------------------------------------------------------------
// Worker side: the actual wire protocol.
// ------------------------------------------------------------------
function lenenc(n) {
  n = Number(n);
  if (n < 251) return Buffer.from([n]);
  if (n < 65536) {
    const b = Buffer.alloc(3);
    b[0] = 0xfc; b.writeUInt16LE(n, 1);
    return b;
  }
  if (n < 16777216) {
    const b = Buffer.alloc(4);
    b[0] = 0xfd; b.writeUIntLE(n, 1, 3);
    return b;
  }
  const b = Buffer.alloc(9);
  b[0] = 0xfe; b.writeBigUInt64LE(BigInt(n), 1);
  return b;
}
function readLenenc(buf, pos) {
  if (pos >= buf.length) throw new Error('bad MySQL packet');
  const b = buf[pos];
  if (b < 0xfb) return [b, pos + 1];
  if (b === 0xfb) return [null, pos + 1];
  if (b === 0xfc) return [buf.readUInt16LE(pos + 1), pos + 3];
  if (b === 0xfd) return [buf.readUIntLE(pos + 1, 3), pos + 4];
  return [Number(buf.readBigUInt64LE(pos + 1)), pos + 9];
}
function readLenencStr(buf, pos) {
  const [len, after] = readLenenc(buf, pos);
  if (len === null) return [null, after];
  if (after + len > buf.length) throw new Error('bad MySQL packet');
  return [buf.toString('utf8', after, after + len), after + len];
}
function packet(payload, seq) {
  const parts = [];
  let off = 0;
  let s = seq;
  while (true) {
    const chunk = Math.min(payload.length - off, 0xffffff);
    const head = Buffer.alloc(4);
    head.writeUIntLE(chunk, 0, 3);
    head[3] = s++ & 0xff;
    parts.push(head, payload.subarray(off, off + chunk));
    off += chunk;
    if (chunk < 0xffffff) break;
  }
  return Buffer.concat(parts);
}

class WireClient {
  constructor(opts) {
    this.opts = opts;
    this.socket = null;
    this.buffer = Buffer.alloc(0);
    this.waiters = [];
    this.stmtCache = new Map();
    this.connecting = null;
  }
  close() {
    if (this.socket) this.socket.destroy();
    this.socket = null;
    this.stmtCache.clear();
    const waiters = this.waiters.splice(0);
    for (const w of waiters) w.reject(new Error('MySQL connection closed'));
  }
  onData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    this.pump();
  }
  pump() {
    while (this.waiters.length && this.buffer.length >= 4) {
      const len = this.buffer.readUIntLE(0, 3);
      if (this.buffer.length < 4 + len) return;
      const payload = Buffer.from(this.buffer.subarray(4, 4 + len));
      this.buffer = this.buffer.subarray(4 + len);
      // A logical packet can span several physical packets.
      const waiter = this.waiters[0];
      waiter.parts.push(payload);
      if (len === 0xffffff) continue;
      this.waiters.shift();
      waiter.resolve(Buffer.concat(waiter.parts));
    }
  }
  readPacket() {
    return new Promise((resolve, reject) => {
      this.waiters.push({ parts: [], resolve, reject });
      this.pump();
    });
  }
  send(payload, seq) {
    if (!this.socket || this.socket.destroyed)
      throw new Error('MySQL connection lost');
    this.socket.write(packet(payload, seq));
  }
  parseError(p) {
    if (!p.length || p[0] !== 0xff) return null;
    const code = p.length >= 3 ? p.readUInt16LE(1) : 0;
    let pos = 3;
    if (p.length > 9 && p[3] === 0x23) pos = 9; // '#'
    const err = new Error('MySQL error ' + code + ': ' +
      p.toString('utf8', pos));
    err.code = code;
    return err;
  }
  authResponse(plugin, salt) {
    const password = this.opts.password || '';
    if (!password) return Buffer.alloc(0);
    if (plugin === 'mysql_native_password') {
      const stage1 = crypto.createHash('sha1').update(password).digest();
      const stage2 = crypto.createHash('sha1').update(stage1).digest();
      const scramble = crypto.createHash('sha1')
        .update(Buffer.concat([salt, stage2])).digest();
      return Buffer.from(stage1.map((b, i) => b ^ scramble[i]));
    }
    // caching_sha2_password / sha256_password scramble.
    const stage1 = crypto.createHash('sha256').update(password).digest();
    const stage2 = crypto.createHash('sha256').update(stage1).digest();
    const scramble = crypto.createHash('sha256')
      .update(Buffer.concat([stage2, salt])).digest();
    return Buffer.from(stage1.map((b, i) => b ^ scramble[i]));
  }
  rsaEncryptPassword(packet, salt) {
    // The public-key packet is not bare PEM: MySQL prefixes it with a
    // 0x01 AuthMoreData byte (and may NUL-terminate the key). Feeding
    // that whole packet to Node as a key fails PEM parsing on a real
    // server, so pull the PEM block out of whatever arrived.
    const text = Buffer.isBuffer(packet)
      ? packet.toString('utf8') : String(packet || '');
    const match = text.match(
      /-----BEGIN (?:RSA )?PUBLIC KEY-----[\s\S]*?-----END (?:RSA )?PUBLIC KEY-----/);
    if (!match)
      throw new Error('MySQL sent an unreadable RSA public key');
    const plain = Buffer.concat([
      Buffer.from(this.opts.password || '', 'utf8'), Buffer.from([0])]);
    for (let i = 0; i < plain.length; i++) plain[i] ^= salt[i % salt.length];
    // MySQL expects RSA OAEP with SHA-1 (OpenSSL's
    // RSA_PKCS1_OAEP_PADDING default), not PKCS#1 v1.5.
    return crypto.publicEncrypt({
      key: match[0],
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha1'
    }, plain);
  }
  async connect() {
    if (this.socket && !this.socket.destroyed) return;
    if (this.connecting) return this.connecting;
    this.connecting = this.doConnect().finally(() => {
      this.connecting = null;
    });
    return this.connecting;
  }
  async doConnect() {
    const { host, port } = this.opts;
    const socket = net.connect({ host, port });
    socket.setNoDelay(true);
    socket.setTimeout(30000);
    this.socket = socket;
    this.buffer = Buffer.alloc(0);
    this.stmtCache.clear();
    socket.on('data', chunk => this.onData(chunk));
    socket.on('error', () => {});
    socket.on('close', () => {
      if (this.socket === socket) this.socket = null;
      const waiters = this.waiters.splice(0);
      for (const w of waiters)
        w.reject(new Error('MySQL connection lost'));
    });
    socket.on('timeout', () => socket.destroy());
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        socket.destroy();
        reject(new Error('could not connect to MySQL at ' + host + ':' +
          port + ' (timed out)'));
      }, 10000);
      socket.once('connect', () => { clearTimeout(timer); resolve(); });
      socket.once('error', e => {
        clearTimeout(timer);
        reject(new Error('could not connect to MySQL at ' + host + ':' +
          port + ' (' + (e.code || e.message) + ')'));
      });
    });
    try {
      await this.handshake();
    } catch (e) {
      this.close();
      throw e;
    }
  }
  async handshake() {
    const p = await this.readPacket();
    const err = this.parseError(p);
    if (err) throw err;
    let pos = 0;
    if (p[pos++] !== 10) throw new Error('unsupported MySQL protocol version');
    const nul = p.indexOf(0, pos);
    if (nul < 0) throw new Error('bad MySQL handshake');
    pos = nul + 1 + 4; // server version, connection id
    if (pos + 8 + 1 + 2 > p.length) throw new Error('bad MySQL handshake');
    let salt = Buffer.from(p.subarray(pos, pos + 8));
    pos += 8 + 1;
    let caps = p.readUInt16LE(pos);
    pos += 2;
    let plugin = 'mysql_native_password';
    if (pos < p.length) {
      pos += 1 + 2; // charset, status
      if (pos + 2 <= p.length) {
        caps |= p.readUInt16LE(pos) << 16;
        pos += 2;
      }
      const authLen = pos < p.length ? p[pos] : 0;
      pos += 1 + 10;
      const part2 = authLen > 21 ? authLen - 8 : 13;
      if (pos + part2 <= p.length) {
        let rest = p.subarray(pos, pos + part2);
        const end = rest.indexOf(0);
        if (end >= 0) rest = rest.subarray(0, end);
        salt = Buffer.concat([salt, rest]);
        pos += part2;
      }
      if (pos < p.length) {
        let name = p.toString('utf8', pos);
        const end = name.indexOf('\0');
        if (end >= 0) name = name.slice(0, end);
        if (name) plugin = name;
      }
    }
    if (salt.length > 20) salt = salt.subarray(0, 20);
    const want = 0x00000001 | 0x00000004 | 0x00000008 | 0x00000200 |
      0x00002000 | 0x00008000 | 0x00020000 | 0x00080000 | 0x00200000;
    let useCaps = caps & want;
    useCaps |= 0x00000200 | 0x00008000; // protocol 41, secure connection
    if (!this.opts.database) useCaps &= ~0x00000008;
    const auth = this.authResponse(plugin, salt);
    const head = Buffer.alloc(4 + 4 + 1 + 23);
    head.writeUInt32LE(useCaps >>> 0, 0);
    head.writeUInt32LE(64 * 1024 * 1024, 4); // max packet
    head[8] = 45; // utf8mb4_general_ci
    const parts = [head,
      Buffer.from(this.opts.user || '', 'utf8'), Buffer.from([0]),
      lenenc(auth.length), auth];
    if (this.opts.database)
      parts.push(Buffer.from(this.opts.database, 'utf8'), Buffer.from([0]));
    parts.push(Buffer.from(plugin, 'utf8'), Buffer.from([0]));
    this.send(Buffer.concat(parts), 1);
    await this.finishAuth(plugin, salt, 2);
  }
  async finishAuth(plugin, salt, seq) {
    while (true) {
      const p = await this.readPacket();
      if (!p.length) throw new Error('MySQL closed the connection during login');
      const head = p[0];
      if (head === 0x00) return; // OK
      const err = this.parseError(p);
      if (err) throw err;
      if (head === 0xfe && p.length > 1) { // auth switch
        const nul = p.indexOf(0, 1);
        if (nul < 0) throw new Error('bad MySQL auth switch');
        plugin = p.toString('utf8', 1, nul);
        salt = p.subarray(nul + 1);
        const end = salt.indexOf(0);
        if (end >= 0) salt = salt.subarray(0, end);
        salt = Buffer.from(salt);
        if (!['mysql_native_password', 'caching_sha2_password',
          'sha256_password'].includes(plugin)) {
          throw new Error('unsupported MySQL auth plugin ' + plugin +
            '. Create the Hacko user with mysql_native_password or ' +
            'caching_sha2_password.');
        }
        this.send(this.authResponse(plugin, salt), seq + 1);
        seq += 2;
        continue;
      }
      if (head === 0x01 && p.length >= 2) { // AuthMoreData
        const more = p[1];
        if (more === 3) continue; // fast auth ok, OK packet follows
        if (more === 4) { // full auth: RSA public key, or clear password
          if (process.env.HACKO_MYSQL_ALLOW_CLEAR_PASSWORD === '1') {
            this.send(Buffer.concat([
              Buffer.from(this.opts.password || '', 'utf8'),
              Buffer.from([0])]), seq + 1);
            seq += 2;
            continue;
          }
          this.send(Buffer.from([2]), seq + 1); // request public key
          const pem = await this.readPacket();
          const pemErr = this.parseError(pem);
          if (pemErr) throw pemErr;
          let encrypted;
          try {
            encrypted = this.rsaEncryptPassword(pem, salt);
          } catch (e) {
            throw new Error('could not encrypt the MySQL password for ' +
              'full auth (' + ((e && e.message) || e) + ')');
          }
          this.send(encrypted, seq + 3);
          seq += 4;
          continue;
        }
      }
      // sha256_password can send the public key directly.
      if (plugin === 'sha256_password' &&
          p.toString('utf8').includes('BEGIN PUBLIC KEY')) {
        this.send(this.rsaEncryptPassword(p, salt), seq + 1);
        seq += 2;
        continue;
      }
      throw new Error('unexpected MySQL login reply');
    }
  }
  async prepare(sql) {
    const cached = this.stmtCache.get(sql);
    if (cached) return cached;
    this.send(Buffer.concat([Buffer.from([0x16]),
      Buffer.from(sql, 'utf8')]), 0); // COM_STMT_PREPARE
    const p = await this.readPacket();
    const err = this.parseError(p);
    if (err) throw err;
    if (p[0] !== 0x00 || p.length < 12)
      throw new Error('bad MySQL prepare reply');
    const stmt = {
      id: p.readUInt32LE(1),
      columns: p.readUInt16LE(5),
      params: p.readUInt16LE(7)
    };
    if (stmt.params > 0) {
      for (let i = 0; i < stmt.params; i++) await this.readPacket();
      await this.readPacket(); // EOF
    }
    if (stmt.columns > 0) {
      for (let i = 0; i < stmt.columns; i++) await this.readPacket();
      await this.readPacket(); // EOF
    }
    this.stmtCache.set(sql, stmt);
    return stmt;
  }
  readColumns(count) {
    return (async () => {
      const cols = [];
      for (let i = 0; i < count; i++) {
        const p = await this.readPacket();
        let pos = 0;
        for (let f = 0; f < 6; f++) {
          const [, after] = readLenencStr(p, pos);
          pos = after;
        }
        const [, afterFixed] = readLenenc(p, pos);
        pos = afterFixed;
        if (pos + 12 > p.length) throw new Error('bad MySQL column packet');
        cols.push({
          type: p[pos + 6],
          unsigned: (p.readUInt16LE(pos + 7) & 32) !== 0
        });
      }
      await this.readPacket(); // EOF after column definitions
      return cols;
    })();
  }
  binaryValue(p, pos, col) {
    const need = n => {
      if (pos + n > p.length) throw new Error('bad MySQL row value');
    };
    switch (col.type) {
      case 1: need(1); return [p.readInt8(pos), pos + 1]; // TINY
      case 2: case 13: need(2); return [p.readInt16LE(pos), pos + 2];
      case 3: case 9: need(4); return [p.readInt32LE(pos), pos + 4];
      case 8: // LONGLONG
        need(8);
        return [Number(p.readBigInt64LE(pos)), pos + 8];
      case 4: need(4); return [p.readFloatLE(pos), pos + 4];
      case 5: need(8); return [p.readDoubleLE(pos), pos + 8];
      case 7: case 10: case 11: case 12: case 14: { // date/time family
        need(1);
        const n = p[pos];
        need(1 + n);
        return ['', pos + 1 + n];
      }
      default: return readLenencStr(p, pos);
    }
  }
  async readResult() {
    const p = await this.readPacket();
    if (!p.length) throw new Error('MySQL connection lost reading result');
    if (p[0] === 0x00) return []; // OK, no result set
    const err = this.parseError(p);
    if (err) throw err;
    const [colCount] = readLenenc(p, 0);
    if (!colCount || colCount > 1000)
      throw new Error('bad MySQL result packet');
    const cols = await this.readColumns(colCount);
    const rows = [];
    while (true) {
      const rowPacket = await this.readPacket();
      if (!rowPacket.length) throw new Error('bad MySQL row packet');
      const head = rowPacket[0];
      if (head === 0xfe && rowPacket.length < 9) return rows; // EOF
      const rowErr = this.parseError(rowPacket);
      if (rowErr) throw rowErr;
      const row = [];
      if (head === 0x00) { // binary row from a prepared statement
        const bitmapBytes = Math.floor((cols.length + 7 + 2) / 8);
        let pos = 1 + bitmapBytes;
        for (let c = 0; c < cols.length; c++) {
          const bit = c + 2;
          const isNull = ((rowPacket[1 + Math.floor(bit / 8)] >>
            (bit % 8)) & 1) !== 0;
          if (isNull) { row.push(null); continue; }
          const [value, after] = this.binaryValue(rowPacket, pos, cols[c]);
          row.push(value);
          pos = after;
        }
      } else { // text row from COM_QUERY
        let pos = 0;
        for (let c = 0; c < cols.length; c++) {
          const [value, after] = readLenencStr(rowPacket, pos);
          row.push(value);
          pos = after;
        }
      }
      rows.push(row);
    }
  }
  async query(sql, params) {
    await this.connect();
    if (!params || !params.length) {
      this.send(Buffer.concat([Buffer.from([0x03]),
        Buffer.from(sql, 'utf8')]), 0); // COM_QUERY
      return this.readResult();
    }
    const stmt = await this.prepare(sql);
    const head = Buffer.alloc(1 + 4 + 1 + 4);
    head[0] = 0x17; // COM_STMT_EXECUTE
    head.writeUInt32LE(stmt.id, 1);
    head[5] = 0; // no cursor
    head.writeUInt32LE(1, 6); // iteration count
    const bitmap = Buffer.alloc(Math.floor((params.length + 7) / 8));
    params.forEach((v, i) => {
      if (v === null || v === undefined)
        bitmap[Math.floor(i / 8)] |= (1 << (i % 8));
    });
    const parts = [head, bitmap, Buffer.from([1])]; // new params bound
    for (const v of params) {
      const type = typeof v === 'number'
        ? (Number.isInteger(v) ? 8 : 5) : 253; // LONGLONG/DOUBLE/VAR_STRING
      parts.push(Buffer.from([type, 0]));
    }
    for (const v of params) {
      if (v === null || v === undefined) continue;
      if (typeof v === 'number' && Number.isInteger(v)) {
        const b = Buffer.alloc(8);
        b.writeBigInt64LE(BigInt(v));
        parts.push(b);
      } else if (typeof v === 'number') {
        const b = Buffer.alloc(8);
        b.writeDoubleLE(v);
        parts.push(b);
      } else {
        const text = Buffer.from(String(v), 'utf8');
        parts.push(lenenc(text.length), text);
      }
    }
    this.send(Buffer.concat(parts), 0);
    return this.readResult();
  }
  async handle(request) {
    if (request.op === 'ping') {
      await this.connect();
      this.send(Buffer.from([0x0e]), 0); // COM_PING
      const p = await this.readPacket();
      const err = this.parseError(p);
      if (err) throw err;
      return { ok: true };
    }
    if (request.op === 'query') {
      return { rows: await this.query(request.sql, request.params || []) };
    }
    if (request.op === 'batch') {
      const statements = request.statements || [];
      if (request.transaction) await this.query('START TRANSACTION');
      try {
        for (const [sql, params] of statements)
          await this.query(sql, params || []);
        if (request.transaction) await this.query('COMMIT');
      } catch (e) {
        if (request.transaction) {
          try { await this.query('ROLLBACK'); } catch (err) {}
        }
        throw e;
      }
      return { ok: true, count: statements.length };
    }
    throw new Error('unknown MySQL request ' + request.op);
  }
}

function runWorker() {
  const { sab, opts } = workerData;
  const header = new Int32Array(sab, 0, 4);
  const data = new Uint8Array(sab, HEADER_BYTES, CHUNK);
  const client = new WireClient(opts);
  // header: [reqState, reqLen, reqLast, respState] plus respLen/respLast
  // packed into a second header view at the end of the buffer.
  const respHeader = new Int32Array(sab, HEADER_BYTES + CHUNK, 4);
  const respData = new Uint8Array(sab, HEADER_BYTES + CHUNK + HEADER_BYTES,
    CHUNK);
  async function waitFor(view, index, value) {
    let current = Atomics.load(view, index);
    while (current !== value) {
      // Wait on the value just read. Loading again here races the
      // other thread: if it stores and notifies in between, this
      // waits on the new value forever and the server hangs.
      const result = Atomics.waitAsync(view, index, current);
      if (result.async) await result.value;
      current = Atomics.load(view, index);
    }
  }
  (async () => {
    while (true) {
      const chunks = [];
      while (true) {
        await waitFor(header, 0, 1);
        const len = Atomics.load(header, 1);
        const last = Atomics.load(header, 2);
        chunks.push(Buffer.from(data.subarray(0, len)));
        Atomics.store(header, 0, 0);
        Atomics.notify(header, 0);
        if (last) break;
      }
      let response;
      try {
        const request = JSON.parse(
          Buffer.concat(chunks).toString('utf8'));
        response = { ok: true, result: await client.handle(request) };
      } catch (e) {
        response = {
          ok: false,
          error: String((e && e.message) || e),
          code: e && e.code ? e.code : 0
        };
        if (/connection lost|connection closed/i.test(response.error))
          client.close();
      }
      const bytes = Buffer.from(JSON.stringify(response), 'utf8');
      let off = 0;
      while (true) {
        const slice = bytes.subarray(off, off + CHUNK);
        respData.set(slice);
        Atomics.store(respHeader, 1, slice.length);
        Atomics.store(respHeader, 2, off + slice.length >= bytes.length
          ? 1 : 0);
        Atomics.store(respHeader, 0, 1);
        Atomics.notify(respHeader, 0);
        await waitFor(respHeader, 0, 0);
        off += slice.length;
        if (off >= bytes.length) break;
      }
    }
  })().catch(e => {
    // Last resort: surface the failure on the next request by dying.
    console.error('Hacko MySQL worker failed: ' + e.message);
    process.exit(1);
  });
}

// ------------------------------------------------------------------
// Main thread: synchronous facade over the worker.
// ------------------------------------------------------------------
class SyncMysql {
  constructor(opts) {
    this.opts = opts;
    const sab = new SharedArrayBuffer(
      HEADER_BYTES + CHUNK + HEADER_BYTES + CHUNK);
    this.header = new Int32Array(sab, 0, 4);
    this.data = new Uint8Array(sab, HEADER_BYTES, CHUNK);
    this.respHeader = new Int32Array(sab, HEADER_BYTES + CHUNK, 4);
    this.respData = new Uint8Array(sab,
      HEADER_BYTES + CHUNK + HEADER_BYTES, CHUNK);
    this.worker = new Worker(__filename, {
      workerData: { sab, opts }
    });
    this.worker.unref();
    this.dead = null;
    this.worker.on('error', e => { this.dead = e; });
    this.worker.on('exit', code => {
      if (code !== 0 && !this.dead)
        this.dead = new Error('MySQL worker exited (' + code + ')');
    });
  }
  waitState(view, index, value, what) {
    const deadline = Date.now() + 180000;
    let current = Atomics.load(view, index);
    while (current !== value) {
      if (this.dead) throw this.dead;
      const left = deadline - Date.now();
      if (left <= 0) throw new Error('MySQL timed out ' + what);
      Atomics.wait(view, index, current, Math.min(left, 1000));
      current = Atomics.load(view, index);
    }
  }
  request(payload) {
    if (this.dead) throw this.dead;
    const bytes = Buffer.from(JSON.stringify(payload), 'utf8');
    let off = 0;
    while (true) {
      const slice = bytes.subarray(off, off + CHUNK);
      this.data.set(slice);
      Atomics.store(this.header, 1, slice.length);
      Atomics.store(this.header, 2,
        off + slice.length >= bytes.length ? 1 : 0);
      Atomics.store(this.header, 0, 1);
      Atomics.notify(this.header, 0);
      this.waitState(this.header, 0, 0, 'sending a request');
      off += slice.length;
      if (off >= bytes.length) break;
    }
    const chunks = [];
    while (true) {
      this.waitState(this.respHeader, 0, 1, 'waiting for MySQL');
      const len = Atomics.load(this.respHeader, 1);
      const last = Atomics.load(this.respHeader, 2);
      chunks.push(Buffer.from(this.respData.subarray(0, len)));
      Atomics.store(this.respHeader, 0, 0);
      Atomics.notify(this.respHeader, 0);
      if (last) break;
    }
    const response = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (!response.ok) {
      const err = new Error(response.error || 'MySQL request failed');
      err.code = response.code || 0;
      throw err;
    }
    return response.result;
  }
  // Rows come back as arrays of values in column order.
  query(sql, params) {
    return this.request({ op: 'query', sql, params: params || [] }).rows;
  }
  exec(sql) { return this.query(sql, []); }
  batch(statements, transaction) {
    return this.request({
      op: 'batch', statements, transaction: transaction !== false
    });
  }
  ping() { return this.request({ op: 'ping' }); }
  close() {
    if (this.worker) this.worker.terminate();
    this.worker = null;
  }
}

if (!isMainThread) {
  runWorker();
} else {
  module.exports = { SyncMysql };
}
