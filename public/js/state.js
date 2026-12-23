'use strict';
(function (H) {
  H.state = {
    me: null, users: [], channels: [], dmUnread: {},
    saved: [], reminders: [], scheduled: [],
    room: null, roomKind: 'channel', view: null, dmUser: null,
    messages: [], viewMessages: [], pins: [], pinsOpen: false,
    threadParent: null, threadMessages: [],
    online: new Set(), typing: {}, authMode: 'login',
    searchResults: [], searchIndex: 0,
    pendingDeleteId: null, emojiTarget: null, reactTargetId: null,
    actionMessageId: null, profileUserId: null,
    attachments: [], members: [], webhooks: [],
    statusEmoji: '', avatarColor: '', events: null, refreshTimer: null,
    workspace: null, orgs: [], currentOrg: 'org_default',
    quote: null, drafts: {}, blockedIds: new Set(),
    mutedUserIds: new Set(), customEmoji: [], threads: [],
    unreadDividerId: null, remindRepeatSec: 0, threadFollowing: {}
  };
  var state = H.state;
  H.$ = function (id) { return document.getElementById(id); };
  H.QUICK_REACTIONS = ['👍', '❤️', '😂', '🎉', '👀'];
  H.EMOJIS = ['😀','😂','🤣','😊','😍','🤔','😎','🥳','😴','🤯','😢','😡','👍','👎','👏','🙏','💪','👀','🔥','🎉','❤️','💯','✅','❌','⭐','🚀','💡','📌','📎','🗓️','☕','🍕','🎮','💻','🐛','🛠️','📈','🤝','👋','🙌','😅','🫡','🤖','👾','🏆','🎯','🧠','⚡'];
  H.STATUS_EMOJIS = ['', '😀', '💻', '☕', '🎮', '😴', '📌', '✅'];
  H.AVATAR_COLORS = ['#111111', '#222222', '#333333', '#444444', '#555555', '#666666', '#777777', '#888888'];
  H.TIMEZONES = ['', 'Australia/Melbourne', 'Australia/Sydney', 'Australia/Brisbane',
    'Australia/Perth', 'Australia/Adelaide', 'Pacific/Auckland', 'Asia/Singapore',
    'Asia/Tokyo', 'Asia/Kolkata', 'Europe/London', 'Europe/Berlin',
    'America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles', 'UTC'];
  H.LOGO_SVG = '<svg class="logo-mark empty-logo" viewBox="0 0 48 48" aria-hidden="true"><rect x="2" y="2" width="44" height="44" rx="9" fill="#111111"/><path d="M16 13v22M32 13v22" stroke="#ffffff" stroke-width="5.5" stroke-linecap="square"/><path d="M16 24h16" stroke="#555555" stroke-width="5.5" stroke-linecap="square"/></svg>';

  // Escape for HTML text and for double or single quoted attributes.
  H.esc = function (text) {
    return String(text == null ? '' : text)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  };
  // Allowlist for user supplied URLs used in href/src. Only http/https
  // (absolute) or same-origin relative paths (for example /api/files/...)
  // pass. javascript:, data:, protocol-relative and credential URLs do not.
  // Returns '' (or fallback) when the URL is not allowed.
  H.safeUrl = function (value, fallback) {
    var raw = String(value == null ? '' : value).trim();
    if (!raw || /[\u0000-\u0020\u007f\\]/.test(raw) || raw.indexOf('//') === 0) {
      return fallback || '';
    }
    var url;
    try { url = new URL(raw, location.origin); } catch (e) { return fallback || ''; }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return fallback || '';
    if (url.username || url.password) return fallback || '';
    if (/^[a-z][a-z0-9+.-]*:/i.test(raw)) return url.href;
    if (url.origin !== location.origin) return fallback || '';
    return url.pathname + url.search + url.hash;
  };
  // Tell the service worker which account queued offline messages belong
  // to, so they are never replayed under a different login. The id is not
  // a secret; no headers or tokens are sent with it.
  H.bindQueueAccount = function (id) {
    try {
      if (!('serviceWorker' in navigator) || !id) return;
      var msg = { type: 'hacko-queue-account', accountId: String(id) };
      if (navigator.serviceWorker.controller) {
        navigator.serviceWorker.controller.postMessage(msg);
      } else if (navigator.serviceWorker.ready) {
        navigator.serviceWorker.ready.then(function (reg) {
          var worker = reg.active || reg.waiting || reg.installing;
          if (worker) worker.postMessage(msg);
        }).catch(function () {});
      }
    } catch (e) {}
  };
  H.toast = function (message) {
    var el = document.createElement('div');
    el.className = 'toast';
    el.textContent = message;
    H.$('toasts').appendChild(el);
    setTimeout(function () { el.remove(); }, 4200);
  };
  H.avatarClass = function (name, color) {
    if (color && H.AVATAR_COLORS.indexOf(String(color).toLowerCase()) >= 0) {
      return 'avc' + H.AVATAR_COLORS.indexOf(String(color).toLowerCase());
    }
    var hash = 0;
    var s = String(name || '?');
    for (var i = 0; i < s.length; i++) hash = (hash * 31 + s.charCodeAt(i)) >>> 0;
    return 'av' + (hash % 8);
  };
  // avatarHtml(name, small, userOrColor, userId)
  H.avatarHtml = function (name, small, user, userId) {
    var color = user && typeof user === 'object' ? user.avatarColor : user;
    var id = userId || (user && typeof user === 'object' ? user.id : '');
    var initial = H.esc(String(name || '?').trim().charAt(0).toUpperCase() || '?');
    var cls = 'avatar' + (small ? ' small' : '') + ' ' + H.avatarClass(name, color);
    if (id) {
      return '<button type="button" class="' + cls + ' avatar-btn" data-user-id="' +
        H.esc(id) + '" title="Profile">' + initial + '</button>';
    }
    return '<div class="' + cls + '">' + initial + '</div>';
  };
  H.dmRoomId = function (otherId) {
    return 'dm.' + [state.me.id, otherId].sort().join('.');
  };
  H.userById = function (id) { return state.users.find(function (u) { return u.id === id; }); };
  H.channelById = function (id) { return state.channels.find(function (c) { return c.id === id; }); };
  H.presenceOf = function (user) {
    if (!user) return 'offline';
    if (user.dnd || user.presence === 'dnd') return 'dnd';
    if (['online', 'away', 'dnd', 'offline', 'invisible']
        .indexOf(user.presence) >= 0) return user.presence;
    return (user.bot || user.online || state.online.has(user.id)) ? 'online' : 'offline';
  };
  H.isOnline = function (user) {
    var p = H.presenceOf(user);
    return p === 'online' || p === 'away' || p === 'dnd';
  };
  H.presenceLabel = function (user) {
    var p = H.presenceOf(user);
    if (p === 'dnd') return 'Do not disturb';
    if (p === 'away') return 'Away';
    if (p === 'online') return 'Active now';
    return H.lastSeenLabel(user) || 'Away';
  };
  H.isOwner = function () {
    return !!(state.me && (state.me.owner || state.me.role === 'owner'));
  };
  H.isAdmin = function () {
    return !!(state.me && (state.me.admin || state.me.role === 'admin' ||
      H.isOwner()));
  };
  H.isMod = function () {
    return !!(H.isAdmin() || (state.me &&
      (state.me.role === 'mod' || state.me.role === 'moderator')));
  };
  // Minimum role needed: member (everyone), mod, admin or owner.
  H.hasRole = function (role) {
    if (!role || role === 'member') return true;
    if (role === 'owner') return H.isOwner();
    if (role === 'admin') return H.isAdmin();
    if (role === 'mod') return H.isMod();
    return true;
  };
  H.linkList = function (links) {
    if (!links) return [];
    var list = Array.isArray(links) ? links : String(links).split(/\n|,/);
    return list.map(function (l) {
      if (l && typeof l === 'object') return { label: l.label || l.url || '', url: l.url || '' };
      var text = String(l || '').trim();
      var m = text.match(/^(.*?)\s+(https?:\/\/\S+)$/);
      return m ? { label: m[1], url: m[2] } : { label: text, url: text };
    }).map(function (l) {
      var safe = H.safeUrl(l.url);
      return { label: l.label === l.url ? safe : l.label, url: safe };
    }).filter(function (l) { return !!l.url; });
  };
  H.mentionsMe = function (text) {
    return !!(state.me && String(text || '').toLowerCase().includes('@' + state.me.username));
  };
  H.isJoined = function (channel) { return !!channel && channel.joined !== false; };
  H.normalizeChannel = function (c) {
    if (!c) return c;
    var out = Object.assign({}, c);
    if (out.joined === undefined) out.joined = true;
    out.private = !!out.private;
    out.archived = !!out.archived;
    out.members = Array.isArray(out.members) ? out.members : [];
    if (out.memberCount === undefined) out.memberCount = out.members.length || state.users.length;
    out.unread = out.unread || 0;
    out.mentions = out.mentions || 0;
    out.pinnedCount = out.pinnedCount || 0;
    out.description = out.description || '';
    out.category = out.category || '';
    out.slowModeSec = Number(out.slowModeSec) || 0;
    out.readOnly = !!out.readOnly;
    out.starred = !!out.starred;
    out.muted = !!out.muted;
    out.notifyLevel = out.notifyLevel || 'all';
    out.orgId = out.orgId || 'org_default';
    return out;
  };
  H.orgById = function (id) {
    return (state.orgs || []).find(function (o) { return o.id === id; });
  };
  H.currentOrgId = function () {
    if (state.currentOrg && H.orgById(state.currentOrg)) {
      return state.currentOrg;
    }
    return 'org_default';
  };
  H.setCurrentOrg = function (id) {
    state.currentOrg = id || 'org_default';
    try {
      if (state.me) {
        localStorage.setItem('hacko-org-' + state.me.id, state.currentOrg);
      }
    } catch (e) {}
  };
  H.applyState = function (data) {
    if (!data) return;
    if (data.me) { state.me = data.me; H.bindQueueAccount(data.me.id); }
    if (data.orgs) state.orgs = data.orgs;
    if (state.me && state.orgs.length) {
      var saved = null;
      try { saved = localStorage.getItem('hacko-org-' + state.me.id); }
      catch (e) {}
      if (saved && H.orgById(saved)) state.currentOrg = saved;
      else if (!H.orgById(state.currentOrg)) state.currentOrg = 'org_default';
    }
    if (data.users) state.users = data.users;
    if (data.channels) state.channels = data.channels.map(H.normalizeChannel);
    if (data.dmUnread) state.dmUnread = data.dmUnread;
    if (data.saved) state.saved = data.saved.slice();
    if (data.reminders) state.reminders = data.reminders.slice();
    if (data.scheduled) state.scheduled = data.scheduled.slice();
    if (data.workspace) state.workspace = data.workspace;
    if (data.emoji) state.customEmoji = data.emoji;
    if (data.customEmoji) state.customEmoji = data.customEmoji;
    state.online = new Set(state.users.filter(function (u) { return u.online; })
      .map(function (u) { return u.id; }));
    if (state.dmUser) state.dmUser = H.userById(state.dmUser.id) || state.dmUser;
  };
  H.refreshState = function () {
    if (!state.me) return Promise.resolve();
    return H.api('/api/me').then(function (data) {
      H.applyState(data);
      if (H.renderOrgs) H.renderOrgs();
      H.renderSidebar();
      H.renderHeader();
    }).catch(function () {});
  };
  H.refreshStateSoon = function () {
    clearTimeout(state.refreshTimer);
    state.refreshTimer = setTimeout(H.refreshState, 250);
  };
  H.dayLabel = function (ts) {
    var date = new Date(ts);
    var today = new Date();
    var yesterday = new Date(Date.now() - 86400000);
    function sameDay(a, b) {
      return a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() &&
        a.getDate() === b.getDate();
    }
    if (sameDay(date, today)) return 'Today';
    if (sameDay(date, yesterday)) return 'Yesterday';
    return date.toLocaleDateString(undefined,
      { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
  };
  H.timeLabel = function (ts) {
    return new Date(ts).toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
  };
  H.dateTimeLabel = function (ts) {
    if (!ts) return '';
    var d = new Date(ts);
    if (isNaN(d.getTime())) return '';
    return H.dayLabel(ts) + ' ' + H.timeLabel(ts);
  };
  H.lastSeenLabel = function (user) {
    if (!user || !user.lastSeen) return '';
    return 'Last seen ' + H.dateTimeLabel(user.lastSeen);
  };
  H.fileSize = function (size) {
    var n = Number(size) || 0;
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return Math.round(n / 1024) + ' KB';
    return (n / (1024 * 1024)).toFixed(1) + ' MB';
  };
  H.roomName = function (room) {
    if (!room) return '';
    if (String(room).startsWith('dm.')) {
      var otherId = String(room).slice(3).split('.')
        .find(function (id) { return !state.me || id !== state.me.id; });
      var user = H.userById(otherId);
      return user ? user.displayName : 'Direct message';
    }
    var channel = H.channelById(room);
    return channel ? '#' + channel.name : 'Channel';
  };
  H.tomorrowSeconds = function () {
    var d = new Date();
    d.setDate(d.getDate() + 1);
    d.setHours(9, 0, 0, 0);
    return Math.max(60, Math.round((d.getTime() - Date.now()) / 1000));
  };
})(window.Hacko);
