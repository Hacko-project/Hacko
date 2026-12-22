// Hacko Node fallback server. The C++ server is the main one; this mirrors
// its API. Known limits vs C++: no CSRF enforcement, no account lockout,
// session tokens are stored as-is in the data file, passwords use scrypt.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const PUBLIC_DIR = process.env.PUBLIC_DIR || path.join(__dirname, 'public');
const UPLOAD_DIR = process.env.UPLOAD_DIR ||
  path.join(path.dirname(DATA_FILE), 'uploads');
const MAX_BODY = 65536;
const MAX_UPLOAD_BODY = 8 * 1024 * 1024;
const MAX_UPLOAD = 5 * 1024 * 1024;

let db = loadDb();
const sseClients = new Map();
const auditRing = [];
const rateMap = new Map();

function audit(event, detail) {
  const entry = { ts: Date.now(), event, detail: detail || '' };
  auditRing.push(entry);
  while (auditRing.length > 200) auditRing.shift();
  console.error('[hacko] ' + Math.floor(entry.ts / 1000) + ' ' + event +
    (detail ? ' ' + detail : ''));
}
function rateAllow(key, limit, windowSec) {
  const now = Date.now();
  const hits = (rateMap.get(key) || []).filter(t => t > now - windowSec * 1000);
  if (hits.length >= limit) { rateMap.set(key, hits); return false; }
  hits.push(now);
  rateMap.set(key, hits);
  return true;
}

function normalizeDb(store) {
  store.users = store.users || [];
  store.sessions = store.sessions || {};
  store.channels = store.channels || [];
  store.messages = store.messages || [];
  store.reads = store.reads || {};
  store.files = store.files || [];
  store.reminders = store.reminders || [];
  store.scheduled = store.scheduled || [];
  store.webhooks = store.webhooks || [];
  for (const u of store.users) {
    u.bio = u.bio || ''; u.timezone = u.timezone || '';
    u.dnd = !!u.dnd; u.statusEmoji = u.statusEmoji || '';
    u.avatarColor = u.avatarColor || ''; u.lastSeen = u.lastSeen || 0;
    u.admin = !!u.admin; u.savedMessageIds = u.savedMessageIds || [];
  }
  if (!store.users.some(u => u.admin && !u.bot)) {
    const first = store.users.find(u => !u.bot);
    if (first) first.admin = true;
  }
  for (const c of store.channels) {
    c.private = !!c.private; c.archived = !!c.archived;
    c.membersSet = !!c.membersSet; c.members = c.members || [];
  }
  for (const m of store.messages) {
    m.type = m.type || 'text';
    m.attachments = m.attachments || [];
    m.pinned = !!m.pinned; m.seenBy = m.seenBy || [];
    m.reactions = m.reactions || {};
    m.webhookName = m.webhookName || '';
    m.forwardedFrom = m.forwardedFrom || null;
    m.poll = m.poll || null;
  }
  return store;
}
function loadDb() {
  try {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && parsed.users && parsed.channels) return normalizeDb(parsed);
  } catch (e) {}
  const fresh = normalizeDb({
    users: [], sessions: {}, channels: [], messages: [], reads: {}
  });
  seed(fresh);
  return fresh;
}
function seed(store) {
  const bot = {
    id: 'u_hacko', username: 'hacko', displayName: 'Hacko', status: '',
    salt: '', passHash: '', bot: true, admin: false, bio: '', timezone: '',
    dnd: false, statusEmoji: '', avatarColor: '', lastSeen: 0,
    savedMessageIds: [], created: Date.now()
  };
  store.users.push(bot);
  const names = [
    ['general', 'General chat for everyone'],
    ['random', 'Anything goes'],
    ['announcements', 'News and updates']
  ];
  for (const [name, topic] of names) {
    store.channels.push({
      id: 'c_' + name, name, topic, createdBy: bot.id, created: Date.now(),
      private: false, archived: false, membersSet: false, members: []
    });
  }
  const welcomes = [
    ['c_general', 'Welcome to Hacko. This is the general channel, say hi.'],
    ['c_announcements', 'Welcome to the workspace. Updates will land here.'],
    ['c_random', 'Random stuff goes here.']
  ];
  for (const [room, text] of welcomes) {
    store.messages.push({
      id: makeId('m'), room, authorId: bot.id, text, ts: Date.now(),
      parentId: null, reactions: {}, type: 'text', attachments: [],
      pinned: false, seenBy: [], webhookName: '', forwardedFrom: null,
      poll: null, edited: false, deleted: false
    });
  }
}
let saveTimer = null;
function saveDb() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    const tmp = DATA_FILE + '.tmp.' + crypto.randomBytes(6).toString('hex');
    try {
      fs.writeFileSync(tmp, JSON.stringify(db, null, 2), { mode: 0o600 });
      fs.renameSync(tmp, DATA_FILE);
      fs.chmodSync(DATA_FILE, 0o600);
    } catch (e) {
      try { fs.unlinkSync(tmp); } catch (err) {}
    }
  }, 50);
}
function makeId(prefix) {
  return prefix + '_' + crypto.randomBytes(8).toString('hex');
}
function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}
function publicUser(user) {
  return {
    id: user.id, username: user.username,
    displayName: user.displayName || user.username,
    status: user.status || '', bot: !!user.bot,
    online: user.bot ? true : sseClients.has(user.id),
    admin: !!user.admin, bio: user.bio || '', timezone: user.timezone || '',
    dnd: !!user.dnd, statusEmoji: user.statusEmoji || '',
    avatarColor: user.avatarColor || '', lastSeen: user.lastSeen || 0
  };
}
function findUser(id) { return db.users.find(u => u.id === id); }
function findChannel(id) { return db.channels.find(c => c.id === id); }
function isMember(channel, userId) {
  if (!channel.membersSet && !channel.private) return true;
  return channel.members.includes(userId);
}
function effectiveMembers(channel) {
  if (!channel.membersSet && !channel.private)
    return db.users.filter(u => !u.bot).map(u => u.id);
  return channel.members.slice();
}
function materialize(channel) {
  if (channel.membersSet) return;
  channel.members = effectiveMembers(channel);
  channel.membersSet = true;
}
function canSeeChannel(user, channel) {
  return !channel.private || isMember(channel, user.id);
}
function dmParts(room) {
  if (!room || !room.startsWith('dm.')) return null;
  const parts = room.slice(3).split('.');
  return parts.length === 2 ? parts : null;
}
function canAccessRoom(user, room) {
  if (!room || room.length > 80 || /[^a-zA-Z0-9_.-]/.test(room)) return false;
  const parts = dmParts(room);
  if (parts) {
    if (!parts.includes(user.id)) return false;
    const other = parts[0] === user.id ? parts[1] : parts[0];
    return !!findUser(other);
  }
  const channel = findChannel(room);
  return !!channel && canSeeChannel(user, channel);
}
function isJoined(user, room) {
  if (dmParts(room)) return canAccessRoom(user, room);
  const channel = findChannel(room);
  return !!channel && isMember(channel, user.id);
}
function canPost(user, room) {
  if (!isJoined(user, room)) return false;
  if (dmParts(room)) return true;
  const channel = findChannel(room);
  return !!channel && !channel.archived;
}
function decorateMessage(msg, viewer) {
  const author = findUser(msg.authorId);
  const replies = db.messages.filter(m => m.parentId === msg.id && !m.deleted);
  let poll = null;
  if (msg.type === 'poll' && msg.poll && !msg.deleted) {
    poll = {
      question: msg.poll.question,
      options: msg.poll.options.map(o => ({
        text: o.text, votes: o.votes.slice(), count: o.votes.length
      }))
    };
  }
  return {
    id: msg.id, room: msg.room, authorId: msg.authorId,
    author: msg.webhookName || (author ? (author.displayName || author.username) : 'unknown'),
    text: msg.deleted ? '' : msg.text, ts: msg.ts,
    edited: !!msg.edited, deleted: !!msg.deleted,
    parentId: msg.parentId || null, reactions: msg.reactions || {},
    replyCount: replies.length, type: msg.type || 'text',
    attachments: msg.deleted ? [] : (msg.attachments || []),
    poll, pinned: !!msg.pinned,
    forwardedFrom: msg.deleted ? null : (msg.forwardedFrom || null),
    seenBy: msg.seenBy || [], webhookName: msg.webhookName || '',
    saved: viewer ? (viewer.savedMessageIds || []).includes(msg.id) : false
  };
}
function broadcast(event, data, onlyUsers) {
  const payload = 'event: ' + event + '\ndata: ' + JSON.stringify(data) + '\n\n';
  for (const [userId, clients] of sseClients) {
    if (onlyUsers && !onlyUsers.includes(userId)) continue;
    for (const res of clients) {
      try { res.write(payload); } catch (e) {}
    }
  }
}
function roomAudience(room) {
  const parts = dmParts(room);
  if (parts) return parts;
  const channel = findChannel(room);
  if (channel && channel.private) return effectiveMembers(channel);
  return null;
}
function broadcastToRoom(event, data, room) {
  broadcast(event, data, roomAudience(room));
}
function broadcastChannel(channel, viewer) {
  broadcastToRoom('channel_updated',
    { channel: channelJson(channel, viewer) }, channel.id);
}
function broadcastPresence() {
  broadcast('presence', { online: [...sseClients.keys()] });
}
function parseCookies(req) {
  const out = {};
  const header = req.headers.cookie || '';
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      try {
        out[part.slice(0, idx).trim()] =
          decodeURIComponent(part.slice(idx + 1).trim());
      } catch (e) {}
    }
  }
  return out;
}
function currentUser(req) {
  const token = parseCookies(req).hacko_session;
  if (!token) return null;
  const userId = db.sessions[token];
  if (!userId) return null;
  const user = findUser(userId);
  return user && !user.bot ? user : null;
}
const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
    "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; " +
    "form-action 'self'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()'
};
function sendJson(res, status, obj, extraHeaders) {
  res.writeHead(status, Object.assign(
    { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
    SECURITY_HEADERS, extraHeaders || {}));
  res.end(JSON.stringify(obj));
}
function sendError(res, status, message) {
  return sendJson(res, status, { error: message });
}
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > (limit || MAX_BODY)) {
        const err = new Error('too large');
        err.status = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const data = Buffer.concat(chunks).toString('utf8');
      if (!data) return resolve({});
      try { resolve(JSON.parse(data)); } catch (e) { reject(e); }
    });
    req.on('error', reject);
  });
}
function sessionCookies(token) {
  return [
    'hacko_session=' + token + '; HttpOnly; Path=/; SameSite=Lax; Max-Age=' +
      (60 * 60 * 24 * 7),
    'hacko_csrf=' + crypto.randomBytes(32).toString('hex') +
      '; Path=/; SameSite=Lax; Max-Age=' + (60 * 60 * 24 * 7)
  ];
}
function startSession(user) {
  const token = crypto.randomBytes(32).toString('hex');
  db.sessions[token] = user.id;
  user.lastSeen = Date.now();
  saveDb();
  return sessionCookies(token);
}
function unreadCount(user, room) {
  const lastRead = (db.reads[user.id] || {})[room] || 0;
  return db.messages.filter(m =>
    m.room === room && !m.parentId && !m.deleted &&
    m.authorId !== user.id && m.ts > lastRead).length;
}
function unreadMentions(user, room) {
  const lastRead = (db.reads[user.id] || {})[room] || 0;
  const needle = '@' + user.username;
  return db.messages.filter(m =>
    m.room === room && !m.parentId && !m.deleted &&
    m.authorId !== user.id && m.ts > lastRead &&
    m.text.toLowerCase().includes(needle)).length;
}
function dmRoomId(a, b) { return 'dm.' + [a, b].sort().join('.'); }
function channelJson(channel, user) {
  const members = effectiveMembers(channel);
  return {
    id: channel.id, name: channel.name, topic: channel.topic,
    createdBy: channel.createdBy, created: channel.created,
    private: !!channel.private, archived: !!channel.archived,
    members, memberCount: members.length,
    joined: isMember(channel, user.id),
    unread: unreadCount(user, channel.id),
    mentions: unreadMentions(user, channel.id),
    pinnedCount: db.messages.filter(
      m => m.room === channel.id && m.pinned && !m.deleted).length
  };
}
function reminderJson(r) {
  return {
    id: r.id, messageId: r.messageId, room: r.room, text: r.text,
    fireAt: r.fireAt, done: !!r.done
  };
}
function scheduledJson(s) {
  return {
    id: s.id, room: s.room, text: s.text, parentId: s.parentId || null,
    sendAt: s.sendAt, attachments: s.attachments || []
  };
}
function stateFor(user) {
  return {
    me: publicUser(user),
    users: db.users.map(publicUser),
    channels: db.channels.filter(c => canSeeChannel(user, c))
      .map(c => channelJson(c, user)),
    dmUnread: Object.fromEntries(
      db.users.filter(u => u.id !== user.id)
        .map(u => [u.id, unreadCount(user, dmRoomId(user.id, u.id))])),
    saved: (user.savedMessageIds || []).slice(),
    reminders: db.reminders.filter(r => r.userId === user.id && !r.done)
      .map(reminderJson),
    scheduled: db.scheduled.filter(s => s.userId === user.id).map(scheduledJson)
  };
}
const STATIC_FILES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/js/api.js': ['js/api.js', 'text/javascript; charset=utf-8'],
  '/js/state.js': ['js/state.js', 'text/javascript; charset=utf-8'],
  '/js/render.js': ['js/render.js', 'text/javascript; charset=utf-8'],
  '/js/messages.js': ['js/messages.js', 'text/javascript; charset=utf-8'],
  '/js/composer.js': ['js/composer.js', 'text/javascript; charset=utf-8'],
  '/js/modals.js': ['js/modals.js', 'text/javascript; charset=utf-8'],
  '/js/search.js': ['js/search.js', 'text/javascript; charset=utf-8'],
  '/js/app.js': ['js/app.js', 'text/javascript; charset=utf-8'],
  '/css/base.css': ['css/base.css', 'text/css; charset=utf-8'],
  '/css/layout.css': ['css/layout.css', 'text/css; charset=utf-8'],
  '/css/messages.css': ['css/messages.css', 'text/css; charset=utf-8'],
  '/css/modals.css': ['css/modals.css', 'text/css; charset=utf-8']
};
function serveStatic(req, res, urlPath) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    return sendError(res, 405, 'Method not allowed.');
  }
  const entry = STATIC_FILES[urlPath];
  if (!entry) {
    if (urlPath.includes('..') || urlPath.includes('\\')) {
      audit('traversal_blocked', 'ip=' + req.socket.remoteAddress);
      return sendError(res, 403, 'Forbidden.');
    }
    return sendError(res, 404, 'Not found.');
  }
  fs.readFile(path.join(PUBLIC_DIR, entry[0]), (err, data) => {
    if (err) return sendError(res, 404, 'Not found.');
    const headers = Object.assign(
      { 'Content-Type': entry[1], 'Cache-Control': 'no-cache' },
      SECURITY_HEADERS);
    if (entry[0] === 'index.html' &&
        !/^[a-f0-9]{64}$/.test(parseCookies(req).hacko_csrf || '')) {
      headers['Set-Cookie'] = 'hacko_csrf=' +
        crypto.randomBytes(32).toString('hex') +
        '; Path=/; SameSite=Lax; Max-Age=' + (60 * 60 * 24 * 7);
    }
    res.writeHead(200, headers);
    res.end(req.method === 'HEAD' ? undefined : data);
  });
}
// Uploads.
const UPLOAD_EXTS = ['png', 'jpg', 'jpeg', 'gif', 'webp', 'pdf', 'txt', 'md',
  'zip', 'mp3', 'mp4', 'csv', 'json', 'log'];
const MIME = {
  png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif',
  webp: 'image/webp', pdf: 'application/pdf', txt: 'text/plain; charset=utf-8',
  log: 'text/plain; charset=utf-8', md: 'text/markdown; charset=utf-8',
  csv: 'text/csv; charset=utf-8', json: 'application/json',
  zip: 'application/zip', mp3: 'audio/mpeg', mp4: 'video/mp4'
};
function isImageExt(ext) {
  return ['png', 'jpg', 'jpeg', 'gif', 'webp'].includes(ext);
}
function sanitizeUploadName(raw) {
  let name = String(raw || '').split(/[\\/]/).pop().trim();
  if (!name || name.length > 120 || /[\x00-\x1f\x7f]/.test(name)) return null;
  const dot = name.lastIndexOf('.');
  if (dot <= 0 || dot + 1 >= name.length) return null;
  const base = name.slice(0, dot);
  if (base.includes('.')) return null;
  const ext = name.slice(dot + 1).toLowerCase();
  if (!UPLOAD_EXTS.includes(ext)) return null;
  const cleanBase = base.replace(/[^a-zA-Z0-9\-_ ()]/g, '_').trim() || 'file';
  return { clean: cleanBase + '.' + ext, ext };
}
function magicOk(ext, data) {
  const starts = (bytes) => data.length >= bytes.length &&
    bytes.every((b, i) => data[i] === b);
  if (ext === 'png') return starts([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  if (ext === 'jpg' || ext === 'jpeg') return starts([0xff, 0xd8, 0xff]);
  if (ext === 'gif') return data.toString('ascii', 0, 6) === 'GIF87a' ||
    data.toString('ascii', 0, 6) === 'GIF89a';
  if (ext === 'webp') return data.length >= 12 &&
    data.toString('ascii', 0, 4) === 'RIFF' &&
    data.toString('ascii', 8, 12) === 'WEBP';
  if (ext === 'pdf') return data.toString('ascii', 0, 5) === '%PDF-';
  if (ext === 'zip') return starts([0x50, 0x4b, 0x03, 0x04]) ||
    starts([0x50, 0x4b, 0x05, 0x06]) || starts([0x50, 0x4b, 0x07, 0x08]);
  if (ext === 'mp3') return data.toString('ascii', 0, 3) === 'ID3' ||
    (data.length >= 2 && data[0] === 0xff && (data[1] & 0xe0) === 0xe0);
  if (ext === 'mp4') return data.length >= 8 &&
    data.toString('ascii', 4, 8) === 'ftyp';
  if (data.includes(0)) return false;
  if (ext === 'json') {
    try { JSON.parse(data.toString('utf8')); } catch (e) { return false; }
  }
  return true;
}
function fileJson(file) {
  const ext = file.name.split('.').pop().toLowerCase();
  return {
    id: file.id, name: file.name, size: file.size, type: file.type,
    url: '/api/files/' + file.id, image: isImageExt(ext)
  };
}
function fileAccess(user, file) {
  if (file.uploaderId === user.id) return true;
  return db.messages.some(m => !m.deleted &&
    (m.attachments || []).some(a => a.id === file.id) &&
    canAccessRoom(user, m.room));
}
function resolveAttachments(user, body) {
  if (!body.attachments) return [];
  if (!Array.isArray(body.attachments) || body.attachments.length > 10)
    return null;
  const out = [];
  for (const item of body.attachments) {
    const id = typeof item === 'string' ? item : (item && item.id);
    const file = db.files.find(f => f.id === id);
    if (!file || !fileAccess(user, file)) return null;
    out.push(fileJson(file));
  }
  return out;
}
function validText(text, max) {
  return typeof text === 'string' && text.length <= max &&
    !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(text);
}
function newMessage(fields) {
  return Object.assign({
    id: makeId('m'), ts: Date.now(), parentId: null, reactions: {},
    type: 'text', attachments: [], pinned: false, seenBy: [],
    webhookName: '', forwardedFrom: null, poll: null,
    edited: false, deleted: false
  }, fields);
}
async function handleWebhookPost(req, res, webhookId) {
  if (!rateAllow('webhook:' + webhookId, 60, 60))
    return sendError(res, 429, 'Slow down a bit.');
  const body = await readBody(req);
  const text = String(body.text || '').trim();
  const username = String(body.username || '').trim();
  if (!text) return sendError(res, 400, 'Message is empty.');
  if (!validText(text, 4000))
    return sendError(res, 400, 'Message contains invalid characters.');
  if (username.length > 40) return sendError(res, 400, 'Username is not valid.');
  const hook = db.webhooks.find(w => w.id === webhookId);
  if (!hook) return sendError(res, 404, 'Webhook not found.');
  let token = req.headers['x-hacko-token'] || '';
  const authz = req.headers.authorization || '';
  if (!token && authz.startsWith('Bearer ')) token = authz.slice(7).trim();
  const given = crypto.createHash('sha256').update(String(token)).digest();
  const expected = Buffer.from(hook.tokenHash, 'hex');
  if (!token || given.length !== expected.length ||
      !crypto.timingSafeEqual(given, expected)) {
    audit('webhook_bad_token', 'webhook=' + webhookId);
    return sendError(res, 401, 'Bad webhook token.');
  }
  const channel = findChannel(hook.channelId);
  if (!channel) return sendError(res, 404, 'Channel not found.');
  if (channel.archived) return sendError(res, 403, 'Channel is archived.');
  const msg = newMessage({
    room: hook.channelId, authorId: 'u_hacko', text,
    webhookName: username || hook.name
  });
  db.messages.push(msg);
  saveDb();
  audit('webhook_post', 'webhook=' + webhookId + ' room=' + msg.room);
  const decorated = decorateMessage(msg);
  broadcastToRoom('message', { message: decorated }, msg.room);
  return sendJson(res, 201, { message: decorated });
}

async function handleApi(req, res, url) {
  const method = req.method;
  const route = url.pathname;
  const parts = route.split('/').filter(Boolean);
  const ip = req.socket.remoteAddress || '';

  if (route === '/api/signup' && method === 'POST') {
    if (!rateAllow('signup-ip:' + ip, 10, 3600))
      return sendError(res, 429, 'Too many attempts. Try again later.');
    const body = await readBody(req);
    const username = String(body.username || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (!/^[a-z0-9_.-]{2,24}$/.test(username) ||
        ['hacko', 'admin', 'system', 'root', 'support'].includes(username)) {
      return sendError(res, 400,
        'Username must be 2 to 24 characters: letters, numbers, dots, dashes or underscores.');
    }
    if (password.length < 4)
      return sendError(res, 400, 'Password must be at least 4 characters.');
    if (db.users.some(u => u.username === username))
      return sendError(res, 409, 'That username is taken.');
    const salt = crypto.randomBytes(16).toString('hex');
    const user = {
      id: makeId('u'), username,
      displayName: String(body.displayName || '').trim() || username,
      status: '', salt, passHash: hashPassword(password, salt),
      bot: false, admin: !db.users.some(u => !u.bot),
      bio: '', timezone: '', dnd: false, statusEmoji: '', avatarColor: '',
      lastSeen: Date.now(), savedMessageIds: [], created: Date.now()
    };
    db.users.push(user);
    const cookies = startSession(user);
    audit('signup', 'ip=' + ip + ' user=' + username);
    broadcast('user_joined', { user: publicUser(user) });
    return sendJson(res, 201, stateFor(user), { 'Set-Cookie': cookies });
  }
  if (route === '/api/login' && method === 'POST') {
    if (!rateAllow('auth-ip:' + ip, 30, 600))
      return sendError(res, 429, 'Too many attempts. Try again later.');
    const body = await readBody(req);
    const username = String(body.username || '').trim().toLowerCase();
    const password = String(body.password || '');
    const user = db.users.find(u => u.username === username && !u.bot);
    if (!user) return sendError(res, 401, 'Wrong username or password.');
    const attempt = Buffer.from(hashPassword(password, user.salt), 'hex');
    const expected = Buffer.from(user.passHash, 'hex');
    if (attempt.length !== expected.length ||
        !crypto.timingSafeEqual(attempt, expected)) {
      audit('login_failed', 'ip=' + ip + ' user=' + username);
      return sendError(res, 401, 'Wrong username or password.');
    }
    const cookies = startSession(user);
    audit('login', 'ip=' + ip + ' user=' + username);
    return sendJson(res, 200, stateFor(user), { 'Set-Cookie': cookies });
  }
  if (parts.length === 3 && parts[1] === 'webhooks' && method === 'POST') {
    return handleWebhookPost(req, res, parts[2]);
  }

  const user = currentUser(req);
  if (!user) return sendError(res, 401, 'Not logged in.');

  if (route === '/api/logout' && method === 'POST') {
    const token = parseCookies(req).hacko_session;
    delete db.sessions[token];
    user.lastSeen = Date.now();
    saveDb();
    return sendJson(res, 200, { ok: true }, {
      'Set-Cookie': [
        'hacko_session=; HttpOnly; Path=/; Max-Age=0',
        'hacko_csrf=; Path=/; Max-Age=0'
      ]
    });
  }
  if (route === '/api/me' && method === 'GET') {
    user.lastSeen = Date.now();
    return sendJson(res, 200, stateFor(user));
  }
  if (route === '/api/events' && method === 'GET') {
    res.writeHead(200, Object.assign({
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-store',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    }, SECURITY_HEADERS));
    res.write('event: hello\ndata: {}\n\n');
    if (!sseClients.has(user.id)) sseClients.set(user.id, new Set());
    sseClients.get(user.id).add(res);
    user.lastSeen = Date.now();
    broadcastPresence();
    const ping = setInterval(() => {
      try { res.write(': ping\n\n'); } catch (e) {}
    }, 25000);
    req.on('close', () => {
      clearInterval(ping);
      const set = sseClients.get(user.id);
      if (set) {
        set.delete(res);
        if (set.size === 0) sseClients.delete(user.id);
      }
      user.lastSeen = Date.now();
      saveDb();
      broadcastPresence();
    });
    return;
  }
  if (route === '/api/profile' && method === 'PATCH') {
    const body = await readBody(req);
    const next = Object.assign({}, user);
    if ('displayName' in body) next.displayName = String(body.displayName || '').trim();
    if ('status' in body) next.status = String(body.status || '').trim();
    if ('bio' in body) next.bio = String(body.bio || '').trim();
    if ('timezone' in body) next.timezone = String(body.timezone || '').trim();
    if ('dnd' in body) {
      if (typeof body.dnd !== 'boolean')
        return sendError(res, 400, 'Profile is not valid.');
      next.dnd = body.dnd;
    }
    if ('statusEmoji' in body) next.statusEmoji = String(body.statusEmoji || '').trim();
    if ('avatarColor' in body)
      next.avatarColor = String(body.avatarColor || '').trim().toLowerCase();
    if (!next.displayName || next.displayName.length > 40)
      return sendError(res, 400, 'Display name is not valid.');
    if ((next.status || '').length > 60)
      return sendError(res, 400, 'Status is not valid.');
    if ((next.bio || '').length > 160)
      return sendError(res, 400, 'Bio is not valid.');
    if (next.timezone && !/^[A-Za-z0-9/_+\-.]{1,64}$/.test(next.timezone))
      return sendError(res, 400, 'Timezone is not valid.');
    if (next.statusEmoji && (next.statusEmoji.length > 16 ||
        /[A-Za-z0-9<>]/.test(next.statusEmoji)))
      return sendError(res, 400, 'Status emoji is not valid.');
    if (next.avatarColor && !/^#[0-9a-f]{6}$/.test(next.avatarColor))
      return sendError(res, 400, 'Avatar colour is not valid.');
    Object.assign(user, next);
    saveDb();
    broadcast('user_updated', { user: publicUser(user) });
    return sendJson(res, 200, { me: publicUser(user) });
  }
  if (route === '/api/channels' && method === 'POST') {
    const body = await readBody(req);
    const name = String(body.name || '').trim().toLowerCase()
      .replace(/\s+/g, '-').replace(/[^a-z0-9-_]/g, '')
      .replace(/^-+|-+$/g, '').replace(/--+/g, '-');
    const topic = String(body.topic || '').trim();
    if (!name || name.length > 40)
      return sendError(res, 400, 'Channel name is not valid.');
    if (topic.length > 120)
      return sendError(res, 400, 'Channel topic is not valid.');
    if (db.channels.some(c => c.name === name))
      return sendError(res, 409, 'That channel already exists.');
    const memberIds = body.memberIds || body.members || [];
    if (!Array.isArray(memberIds) || memberIds.length > 100)
      return sendError(res, 400, 'Members are not valid.');
    const members = [user.id];
    for (const id of memberIds) {
      const member = findUser(id);
      if (!member || member.bot)
        return sendError(res, 400, 'Members are not valid.');
      if (!members.includes(id)) members.push(id);
    }
    const channel = {
      id: makeId('c'), name, topic, createdBy: user.id, created: Date.now(),
      private: !!body.private, archived: false, membersSet: true, members
    };
    db.channels.push(channel);
    saveDb();
    audit('channel_created', 'user=' + user.username + ' channel=' + channel.id +
      (channel.private ? ' private=1' : ' private=0'));
    const cj = channelJson(channel, user);
    broadcastToRoom('channel_created', { channel: cj }, channel.id);
    return sendJson(res, 201, { channel: cj });
  }
  if (parts.length >= 3 && parts[1] === 'channels') {
    const channel = findChannel(parts[2]);
    const sub = parts[3] || '';
    if (!channel || parts.length > 4)
      return sendError(res, 404, 'Channel not found.');
    if (!sub && method === 'PATCH') {
      const body = await readBody(req);
      if (channel.createdBy !== user.id && !user.admin)
        return sendError(res, 403, 'Only the channel creator or an admin can do that.');
      if ('name' in body) {
        const name = String(body.name || '').trim().toLowerCase()
          .replace(/\s+/g, '-').replace(/[^a-z0-9-_]/g, '');
        if (!name || name.length > 40)
          return sendError(res, 400, 'Channel name is not valid.');
        if (db.channels.some(c => c.id !== channel.id && c.name === name))
          return sendError(res, 409, 'That channel already exists.');
        channel.name = name;
      }
      if ('topic' in body) {
        const topic = String(body.topic || '').trim();
        if (topic.length > 120)
          return sendError(res, 400, 'Channel topic is not valid.');
        channel.topic = topic;
      }
      if ('archived' in body) channel.archived = !!body.archived;
      saveDb();
      audit('channel_updated', 'user=' + user.username + ' channel=' + channel.id);
      broadcastChannel(channel, user);
      return sendJson(res, 200, { channel: channelJson(channel, user) });
    }
    if (sub === 'join' && method === 'POST') {
      if (channel.private && !isMember(channel, user.id))
        return sendError(res, 403, 'That channel is private.');
      if (channel.archived && !isMember(channel, user.id))
        return sendError(res, 403, 'Channel is archived.');
      materialize(channel);
      if (!channel.members.includes(user.id)) channel.members.push(user.id);
      saveDb();
      broadcastChannel(channel, user);
      return sendJson(res, 200, { channel: channelJson(channel, user) });
    }
    if (sub === 'leave' && method === 'POST') {
      if (!isMember(channel, user.id))
        return sendError(res, 400, 'You are not in that channel.');
      materialize(channel);
      channel.members = channel.members.filter(id => id !== user.id);
      saveDb();
      broadcastChannel(channel, user);
      broadcast('channel_updated',
        { channel: channelJson(channel, user) }, [user.id]);
      return sendJson(res, 200, { channel: channelJson(channel, user), ok: true });
    }
    if (sub === 'invite' && method === 'POST') {
      const body = await readBody(req);
      if (!isMember(channel, user.id) && !user.admin)
        return sendError(res, 403, 'Only members can invite people.');
      const target = findUser(body.userId) ||
        db.users.find(u => u.username ===
          String(body.username || '').trim().toLowerCase() && !u.bot);
      if (!target || target.bot) return sendError(res, 400, 'User not found.');
      materialize(channel);
      if (!channel.members.includes(target.id)) channel.members.push(target.id);
      saveDb();
      audit('channel_invite', 'user=' + user.username + ' channel=' + channel.id +
        ' target=' + target.username);
      broadcastChannel(channel, user);
      broadcast('channel_invite',
        { channel: channelJson(channel, target) }, [target.id]);
      return sendJson(res, 200, { channel: channelJson(channel, user), ok: true });
    }
    if (sub === 'members' && method === 'GET') {
      if (!canSeeChannel(user, channel))
        return sendError(res, 403, 'No access to that channel.');
      const members = effectiveMembers(channel)
        .map(id => findUser(id)).filter(Boolean).map(publicUser);
      return sendJson(res, 200, { members });
    }
    if (sub === 'webhooks' && method === 'GET') {
      if (!isMember(channel, user.id) && !user.admin)
        return sendError(res, 403, 'Only members can see webhooks.');
      const webhooks = db.webhooks.filter(w => w.channelId === channel.id)
        .map(w => ({
          id: w.id, name: w.name, channelId: w.channelId,
          url: '/api/webhooks/' + w.id, createdBy: w.createdBy,
          created: w.created
        }));
      return sendJson(res, 200, { webhooks });
    }
    if (sub === 'webhooks' && method === 'POST') {
      const body = await readBody(req);
      if (!isMember(channel, user.id) && !user.admin)
        return sendError(res, 403, 'Only members can add webhooks.');
      const name = String(body.name || '').trim() || 'Webhook';
      if (name.length > 40) return sendError(res, 400, 'Webhook name is not valid.');
      const token = crypto.randomBytes(32).toString('hex');
      const hook = {
        id: makeId('wh'), channelId: channel.id, name,
        tokenHash: crypto.createHash('sha256').update(token).digest('hex'),
        createdBy: user.id, created: Date.now()
      };
      db.webhooks.push(hook);
      saveDb();
      audit('webhook_created', 'user=' + user.username + ' webhook=' + hook.id);
      return sendJson(res, 201, {
        webhook: {
          id: hook.id, name: hook.name, channelId: hook.channelId,
          url: '/api/webhooks/' + hook.id, token,
          createdBy: hook.createdBy, created: hook.created
        }
      });
    }
    return sendError(res, 404, 'Channel not found.');
  }
  if (parts.length === 3 && parts[1] === 'webhooks' && method === 'DELETE') {
    const idx = db.webhooks.findIndex(w => w.id === parts[2]);
    if (idx < 0) return sendError(res, 404, 'Webhook not found.');
    if (db.webhooks[idx].createdBy !== user.id && !user.admin)
      return sendError(res, 403, 'Only the webhook creator or an admin can do that.');
    db.webhooks.splice(idx, 1);
    saveDb();
    audit('webhook_deleted', 'user=' + user.username + ' webhook=' + parts[2]);
    return sendJson(res, 200, { ok: true });
  }
  if (route === '/api/upload' && method === 'POST') {
    if (!rateAllow('upload:' + user.id, 60, 3600))
      return sendError(res, 429, 'Slow down a bit.');
    const body = await readBody(req, MAX_UPLOAD_BODY);
    const named = sanitizeUploadName(body.name);
    if (!named) return sendError(res, 400, 'That file type is not allowed.');
    const encoded = String(body.dataBase64 || '');
    if (encoded.length > (MAX_UPLOAD / 3 + 1) * 4 + 4)
      return sendError(res, 413, 'File is too large. Max 5 MB.');
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded) || encoded.length % 4 !== 0)
      return sendError(res, 400, 'File data is not valid or the file is too large.');
    const data = Buffer.from(encoded, 'base64');
    if (!data.length) return sendError(res, 400, 'File data is not valid.');
    if (data.length > MAX_UPLOAD)
      return sendError(res, 413, 'File is too large. Max 5 MB.');
    if (!magicOk(named.ext, data))
      return sendError(res, 400, 'File contents do not match the file type.');
    fs.mkdirSync(UPLOAD_DIR, { recursive: true, mode: 0o700 });
    const file = {
      id: makeId('f'), name: named.clean, size: data.length,
      type: MIME[named.ext],
      storedName: crypto.randomBytes(16).toString('hex') + '.' + named.ext,
      uploaderId: user.id, created: Date.now()
    };
    fs.writeFileSync(path.join(UPLOAD_DIR, file.storedName), data,
      { mode: 0o600, flag: 'wx' });
    db.files.push(file);
    saveDb();
    audit('upload', 'user=' + user.username + ' file=' + file.id +
      ' size=' + file.size);
    return sendJson(res, 201, { file: fileJson(file) });
  }
  if (parts.length === 3 && parts[1] === 'files' &&
      (method === 'GET' || method === 'HEAD')) {
    const file = db.files.find(f => f.id === parts[2]);
    if (!file || !fileAccess(user, file))
      return sendError(res, 404, 'File not found.');
    if (/[/\\]/.test(file.storedName) || file.storedName.includes('..'))
      return sendError(res, 404, 'File not found.');
    let data;
    try {
      data = fs.readFileSync(path.join(UPLOAD_DIR, file.storedName));
    } catch (e) {
      return sendError(res, 404, 'File not found.');
    }
    const ext = file.name.split('.').pop().toLowerCase();
    res.writeHead(200, {
      'Content-Type': file.type,
      'Content-Length': data.length,
      'Content-Security-Policy': "sandbox; default-src 'none'",
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'private, max-age=3600',
      'Content-Disposition': (isImageExt(ext) ? 'inline' : 'attachment') +
        '; filename="' + file.name + '"'
    });
    return res.end(method === 'HEAD' ? undefined : data);
  }
  if (route === '/api/messages' && method === 'GET') {
    const room = url.searchParams.get('room') || '';
    if (!canAccessRoom(user, room))
      return sendError(res, 403, 'No access to that room.');
    const parentId = url.searchParams.get('parentId');
    let msgs;
    if (parentId) {
      msgs = db.messages.filter(m =>
        m.room === room && (m.id === parentId || m.parentId === parentId));
    } else {
      msgs = db.messages.filter(m => m.room === room && !m.parentId);
    }
    msgs.sort((a, b) => a.ts - b.ts);
    return sendJson(res, 200, {
      messages: msgs.slice(-300).map(m => decorateMessage(m, user))
    });
  }
  if (route === '/api/messages' && method === 'POST') {
    if (!rateAllow('msg:' + user.id, 120, 60))
      return sendError(res, 429, 'Slow down a bit.');
    const body = await readBody(req);
    const room = String(body.room || '');
    const text = String(body.text || '').trim();
    const sendAt = Number(body.sendAt || 0);
    const hasAttachments = Array.isArray(body.attachments) &&
      body.attachments.length > 0;
    if (!canAccessRoom(user, room))
      return sendError(res, 403, 'No access to that room.');
    if (!canPost(user, room)) {
      const channel = findChannel(room);
      if (channel && channel.archived)
        return sendError(res, 403, 'Channel is archived.');
      return sendError(res, 403, 'Join the channel to post.');
    }
    if (!text && !hasAttachments)
      return sendError(res, 400, 'Message is empty.');
    if (!validText(text, 4000))
      return sendError(res, 400, text.length > 4000
        ? 'Message is too long.' : 'Message contains invalid characters.');
    if (sendAt > 0 && sendAt <= Date.now())
      return sendError(res, 400, 'Send time is in the past.');
    if (sendAt > Date.now() + 30 * 24 * 3600 * 1000)
      return sendError(res, 400, 'Send time is too far ahead.');
    const attachments = resolveAttachments(user, body);
    if (!attachments) return sendError(res, 400, 'Attachment not found.');
    let parentId = body.parentId || null;
    if (parentId) {
      const parent = db.messages.find(m => m.id === parentId);
      if (!parent || parent.room !== room)
        return sendError(res, 400, 'Thread not found.');
      parentId = parent.parentId || parent.id;
    }
    if (sendAt > 0) {
      const scheduled = {
        id: makeId('s'), userId: user.id, room, text, parentId,
        sendAt, attachments
      };
      db.scheduled.push(scheduled);
      saveDb();
      return sendJson(res, 201, { scheduled: scheduledJson(scheduled) });
    }
    const msg = newMessage({
      room, authorId: user.id, text, parentId, attachments
    });
    db.messages.push(msg);
    if (!db.reads[user.id]) db.reads[user.id] = {};
    db.reads[user.id][room] = msg.ts;
    saveDb();
    const decorated = decorateMessage(msg, user);
    broadcastToRoom('message', { message: decorated }, room);
    if (parentId) {
      const parent = db.messages.find(m => m.id === parentId);
      if (parent) {
        broadcastToRoom('message_update',
          { message: decorateMessage(parent) }, room);
      }
    }
    return sendJson(res, 201, { message: decorated });
  }
  if (route === '/api/polls' && method === 'POST') {
    const body = await readBody(req);
    const room = String(body.room || '');
    const question = String(body.question || '').trim();
    if (!canAccessRoom(user, room))
      return sendError(res, 403, 'No access to that room.');
    if (!canPost(user, room))
      return sendError(res, 403, 'Join the channel to post.');
    if (!question || !validText(question, 300))
      return sendError(res, 400, 'Question is not valid.');
    if (!Array.isArray(body.options) || body.options.length < 2 ||
        body.options.length > 10)
      return sendError(res, 400, 'A poll needs 2 to 10 options.');
    const options = [];
    for (const item of body.options) {
      const text = String(item || '').trim();
      if (!text || text.length > 120)
        return sendError(res, 400, 'Options are not valid.');
      options.push({ text, votes: [] });
    }
    const msg = newMessage({
      room, authorId: user.id, text: question, type: 'poll',
      poll: { question, options }
    });
    db.messages.push(msg);
    saveDb();
    const decorated = decorateMessage(msg, user);
    broadcastToRoom('message', { message: decorated }, room);
    return sendJson(res, 201, { message: decorated });
  }
  if (parts.length === 4 && parts[1] === 'polls' && parts[3] === 'vote' &&
      method === 'POST') {
    const body = await readBody(req);
    const msg = db.messages.find(m => m.id === parts[2]);
    if (!msg || msg.deleted || msg.type !== 'poll' || !msg.poll ||
        !canAccessRoom(user, msg.room))
      return sendError(res, 404, 'Poll not found.');
    if (!canPost(user, msg.room))
      return sendError(res, 403, 'Join the channel to vote.');
    const option = Number(body.option);
    if (!Number.isInteger(option) || option < 0 ||
        option >= msg.poll.options.length)
      return sendError(res, 400, 'Option is not valid.');
    for (const o of msg.poll.options)
      o.votes = o.votes.filter(id => id !== user.id);
    msg.poll.options[option].votes.push(user.id);
    saveDb();
    const decorated = decorateMessage(msg, user);
    broadcastToRoom('message_update', { message: decorated }, msg.room);
    return sendJson(res, 200, { message: decorated });
  }
  if (parts.length >= 3 && parts[1] === 'messages') {
    const msg = db.messages.find(m => m.id === parts[2]);
    const sub = parts[3] || '';
    if (!msg || parts.length > 4 || !canAccessRoom(user, msg.room))
      return sendError(res, 404, 'Message not found.');
    if (sub === 'forward' && method === 'POST') {
      const body = await readBody(req);
      const destRoom = String(body.room || '');
      if (msg.deleted) return sendError(res, 404, 'Message not found.');
      if (!canAccessRoom(user, destRoom))
        return sendError(res, 403, 'No access to that room.');
      if (!canPost(user, destRoom))
        return sendError(res, 403, 'Join the channel to post.');
      const author = findUser(msg.authorId);
      const forwarded = newMessage({
        room: destRoom, authorId: user.id, text: msg.text,
        attachments: (msg.attachments || []).slice(),
        forwardedFrom: {
          room: msg.room,
          authorName: msg.webhookName ||
            (author ? (author.displayName || author.username) : 'unknown')
        }
      });
      db.messages.push(forwarded);
      saveDb();
      const decorated = decorateMessage(forwarded, user);
      broadcastToRoom('message', { message: decorated }, destRoom);
      return sendJson(res, 201, { message: decorated });
    }
    if (sub === 'pin' && method === 'POST') {
      const body = await readBody(req);
      if (msg.deleted) return sendError(res, 404, 'Message not found.');
      if (!isJoined(user, msg.room))
        return sendError(res, 403, 'Join the channel to pin messages.');
      msg.pinned = 'pinned' in body ? !!body.pinned : !msg.pinned;
      saveDb();
      const decorated = decorateMessage(msg, user);
      broadcastToRoom('message_update', { message: decorated }, msg.room);
      return sendJson(res, 200, { message: decorated });
    }
    if (sub === 'save' && method === 'POST') {
      const body = await readBody(req);
      if (msg.deleted) return sendError(res, 404, 'Message not found.');
      const want = 'saved' in body ? !!body.saved
        : !user.savedMessageIds.includes(msg.id);
      user.savedMessageIds = user.savedMessageIds.filter(id => id !== msg.id);
      if (want) user.savedMessageIds.push(msg.id);
      saveDb();
      return sendJson(res, 200, {
        message: decorateMessage(msg, user),
        saved: user.savedMessageIds.slice(), ok: true
      });
    }
    if (sub === 'react' && method === 'POST') {
      const body = await readBody(req);
      if (msg.deleted) return sendError(res, 400, 'Message is deleted.');
      if (!canPost(user, msg.room))
        return sendError(res, 403, 'Join the channel to react.');
      const emoji = String(body.emoji || '').slice(0, 8);
      if (!emoji) return sendError(res, 400, 'No emoji given.');
      if (!msg.reactions) msg.reactions = {};
      const list = msg.reactions[emoji] || [];
      const idx = list.indexOf(user.id);
      if (idx >= 0) list.splice(idx, 1); else list.push(user.id);
      if (list.length) msg.reactions[emoji] = list;
      else delete msg.reactions[emoji];
      saveDb();
      const decorated = decorateMessage(msg, user);
      broadcastToRoom('message_update', { message: decorated }, msg.room);
      return sendJson(res, 200, { message: decorated });
    }
    if (!sub && method === 'PATCH') {
      if (msg.authorId !== user.id)
        return sendError(res, 403, 'You can only edit your own messages.');
      if (msg.type !== 'text')
        return sendError(res, 400, 'That message cannot be edited.');
      const body = await readBody(req);
      const text = String(body.text || '').trim();
      if (!text && !(msg.attachments || []).length)
        return sendError(res, 400, 'Message is empty.');
      if (!validText(text, 4000))
        return sendError(res, 400, 'Message is too long.');
      msg.text = text;
      msg.edited = true;
      msg.deleted = false;
      saveDb();
      const decorated = decorateMessage(msg, user);
      broadcastToRoom('message_update', { message: decorated }, msg.room);
      return sendJson(res, 200, { message: decorated });
    }
    if (!sub && method === 'DELETE') {
      if (msg.authorId !== user.id && !user.admin)
        return sendError(res, 403, 'You can only delete your own messages.');
      const adminDelete = msg.authorId !== user.id;
      msg.deleted = true;
      msg.text = '';
      msg.pinned = false;
      saveDb();
      if (adminDelete) {
        audit('admin_delete_message',
          'user=' + user.username + ' room=' + msg.room + ' message=' + msg.id);
      }
      const decorated = decorateMessage(msg, user);
      broadcastToRoom('message_update', { message: decorated }, msg.room);
      return sendJson(res, 200, { message: decorated });
    }
    return sendError(res, 404, 'Message not found.');
  }
  if (route === '/api/pins' && method === 'GET') {
    const room = url.searchParams.get('room') || '';
    if (!canAccessRoom(user, room))
      return sendError(res, 403, 'No access to that room.');
    const messages = db.messages
      .filter(m => m.room === room && m.pinned && !m.deleted)
      .sort((a, b) => a.ts - b.ts)
      .map(m => decorateMessage(m, user));
    return sendJson(res, 200, { messages });
  }
  if (route === '/api/saved' && method === 'GET') {
    const messages = [];
    for (const id of (user.savedMessageIds || []).slice().reverse()) {
      const msg = db.messages.find(m => m.id === id);
      if (msg && !msg.deleted && canAccessRoom(user, msg.room)) {
        const decorated = decorateMessage(msg, user);
        const channel = findChannel(msg.room);
        decorated.roomName = channel ? '#' + channel.name : 'Direct message';
        messages.push(decorated);
      }
    }
    return sendJson(res, 200, { messages });
  }
  if (route === '/api/reminders' && method === 'GET') {
    return sendJson(res, 200, {
      reminders: db.reminders.filter(r => r.userId === user.id && !r.done)
        .map(reminderJson)
    });
  }
  if (route === '/api/reminders' && method === 'POST') {
    const body = await readBody(req);
    const msg = db.messages.find(m => m.id === body.messageId);
    if (!msg || msg.deleted || !canAccessRoom(user, msg.room))
      return sendError(res, 404, 'Message not found.');
    let seconds = Number(body.seconds || 0);
    if (!seconds && body.minutes) seconds = Number(body.minutes) * 60;
    if (!seconds || seconds < 1 || seconds > 30 * 24 * 3600)
      return sendError(res, 400, 'Reminder time is not valid.');
    const reminder = {
      id: makeId('r'), userId: user.id, messageId: msg.id, room: msg.room,
      text: msg.text.slice(0, 200), fireAt: Date.now() + seconds * 1000,
      done: false
    };
    db.reminders.push(reminder);
    saveDb();
    return sendJson(res, 201, { reminder: reminderJson(reminder) });
  }
  if (route === '/api/scheduled' && method === 'GET') {
    return sendJson(res, 200, {
      scheduled: db.scheduled.filter(s => s.userId === user.id)
        .map(scheduledJson)
    });
  }
  if (parts.length === 3 && parts[1] === 'scheduled' && method === 'DELETE') {
    const idx = db.scheduled.findIndex(
      s => s.id === parts[2] && s.userId === user.id);
    if (idx < 0) return sendError(res, 404, 'Scheduled message not found.');
    db.scheduled.splice(idx, 1);
    saveDb();
    return sendJson(res, 200, { ok: true });
  }
  if (route === '/api/admin/audit' && method === 'GET') {
    if (!user.admin) return sendError(res, 403, 'Admins only.');
    return sendJson(res, 200, { events: auditRing.slice() });
  }
  if (route === '/api/search' && method === 'GET') {
    const q = (url.searchParams.get('q') || '').trim().toLowerCase();
    if (!q) return sendJson(res, 200, { results: [] });
    if (q.length > 100) return sendError(res, 400, 'Search is too long.');
    const results = db.messages
      .filter(m => !m.deleted && canAccessRoom(user, m.room) &&
        (m.text.toLowerCase().includes(q) ||
          (m.attachments || []).some(
            a => a.name.toLowerCase().includes(q))))
      .sort((a, b) => b.ts - a.ts)
      .slice(0, 50)
      .map(m => {
        const decorated = decorateMessage(m, user);
        const channel = findChannel(m.room);
        decorated.roomName = channel ? '#' + channel.name : 'Direct message';
        return decorated;
      });
    return sendJson(res, 200, { results });
  }
  if (route === '/api/typing' && method === 'POST') {
    const body = await readBody(req);
    const room = String(body.room || '');
    if (canPost(user, room) && rateAllow('typing:' + user.id, 60, 60)) {
      broadcastToRoom('typing', {
        room, userId: user.id, name: user.displayName || user.username
      }, room);
    }
    return sendJson(res, 200, { ok: true });
  }
  if (route === '/api/read' && method === 'POST') {
    const body = await readBody(req);
    const room = String(body.room || '');
    if (canAccessRoom(user, room)) {
      if (!db.reads[user.id]) db.reads[user.id] = {};
      const now = Date.now();
      db.reads[user.id][room] = now;
      const messageIds = [];
      if (dmParts(room)) {
        for (const m of db.messages) {
          if (m.room === room && m.authorId !== user.id && !m.deleted &&
              !m.seenBy.includes(user.id)) {
            m.seenBy.push(user.id);
            messageIds.push(m.id);
          }
        }
      }
      saveDb();
      broadcastToRoom('read',
        { room, userId: user.id, ts: now, messageIds }, room);
    }
    return sendJson(res, 200, { ok: true });
  }
  return sendError(res, 404, 'Not found.');
}

// Reminders and scheduled messages.
const backgroundTimer = setInterval(() => {
  const now = Date.now();
  let changed = false;
  for (const r of db.reminders) {
    if (!r.done && r.fireAt <= now) {
      r.done = true;
      changed = true;
      broadcast('reminder', { reminder: reminderJson(r) }, [r.userId]);
    }
  }
  const pending = [];
  for (const s of db.scheduled) {
    if (s.sendAt > now) { pending.push(s); continue; }
    changed = true;
    const author = findUser(s.userId);
    if (!author || author.bot || !canPost(author, s.room)) continue;
    const msg = newMessage({
      room: s.room, authorId: s.userId, text: s.text,
      parentId: s.parentId || null, attachments: s.attachments || []
    });
    db.messages.push(msg);
    broadcastToRoom('message', { message: decorateMessage(msg) }, s.room);
    if (msg.parentId) {
      const parent = db.messages.find(m => m.id === msg.parentId);
      if (parent) {
        broadcastToRoom('message_update',
          { message: decorateMessage(parent) }, s.room);
      }
    }
  }
  if (changed) {
    db.scheduled = pending;
    db.reminders = db.reminders.filter(
      r => !r.done || r.fireAt >= now - 7 * 24 * 3600 * 1000);
    saveDb();
  }
}, 250);
if (backgroundTimer.unref) backgroundTimer.unref();

const server = http.createServer(async (req, res) => {
  let url;
  try {
    url = new URL(req.url, 'http://localhost');
  } catch (e) {
    return sendError(res, 400, 'Bad request.');
  }
  try {
    if (url.pathname.startsWith('/api/')) {
      await handleApi(req, res, url);
    } else {
      serveStatic(req, res, url.pathname);
    }
  } catch (err) {
    if (!res.headersSent) {
      sendError(res, err.status || 500,
        err.status === 413 ? 'Payload too large.' : 'Server error.');
    } else {
      try { res.end(); } catch (e) {}
    }
  }
});

if (require.main === module) {
  saveDb();
  server.listen(PORT, HOST, () => {
    console.log('Hacko running at http://localhost:' + PORT);
  });
}

module.exports = { server };
