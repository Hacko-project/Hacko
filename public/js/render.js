'use strict';
(function (H) {
  var state = H.state;
  var $ = H.$;
  var esc = H.esc;

  function inline(text) {
    var html = esc(text);
    var codeSpans = [];
    html = html.replace(/`([^`\n]+)`/g, function (m, code) {
      codeSpans.push('<code>' + code + '</code>');
      return '\u0001' + (codeSpans.length - 1) + '\u0002';
    });
    html = html.replace(/\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)/g, function (m, label, url) {
      return '<a href="' + url.replace(/"/g, '%22') +
        '" target="_blank" rel="noopener noreferrer">' + label + '</a>';
    });
    html = html.replace(/(^|\s)(https?:\/\/[^\s<]+)/g, function (m, before, url) {
      var clean = url.replace(/[.,!?;:]$/, '');
      var tail = url.slice(clean.length);
      return before + '<a href="' + clean.replace(/"/g, '%22') +
        '" target="_blank" rel="noopener noreferrer">' + clean + '</a>' + tail;
    });
    html = html.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    html = html.replace(/(^|[^*])\*([^*]+)\*/g, '$1<em>$2</em>');
    html = html.replace(/~~([^~]+)~~/g, '<s>$1</s>');
    html = html.replace(/(^|\s)@([a-z0-9_.-]{2,24})/gi, function (m, before, name) {
      var known = state.users.some(function (u) { return u.username === name.toLowerCase(); });
      return known ? before + '<span class="mention">@' + name + '</span>' : m;
    });
    html = html.replace(/\u0001(\d+)\u0002/g, function (m, i) { return codeSpans[Number(i)]; });
    return html;
  }
  H.renderInline = inline;

  function tableCells(line) {
    var s = line.trim();
    if (s.startsWith('|')) s = s.slice(1);
    if (s.endsWith('|')) s = s.slice(0, -1);
    return s.split('|').map(function (c) { return c.trim(); });
  }
  function isTableSep(line) {
    return /^\s*\|?[\s:|-]+\|?\s*$/.test(line) && line.includes('-') && line.includes('|');
  }

  // Safe markdown: escape first in inline(), blocks built only from our tags.
  H.renderText = function (text) {
    var lines = String(text == null ? '' : text).split('\n');
    var out = [];
    var i = 0;
    while (i < lines.length) {
      var line = lines[i];
      if (/^\s*```/.test(line)) {
        var code = [];
        i++;
        while (i < lines.length && !/^\s*```/.test(lines[i])) { code.push(lines[i]); i++; }
        i++; // closing fence, or past end
        out.push('<div class="code-block"><button type="button" class="copy-code" ' +
          'data-copy-code="1">Copy</button><pre><code>' + esc(code.join('\n')) +
          '</code></pre></div>');
        continue;
      }
      if (!line.trim()) { i++; continue; }
      var heading = line.match(/^(#{1,3})\s+(.*)$/);
      if (heading) {
        var level = heading[1].length + 2; // h3 to h5 inside a message
        out.push('<h' + level + ' class="md-heading">' + inline(heading[2]) + '</h' + level + '>');
        i++;
        continue;
      }
      if (line.includes('|') && i + 1 < lines.length && isTableSep(lines[i + 1])) {
        var head = tableCells(line);
        i += 2;
        var rows = [];
        while (i < lines.length && lines[i].includes('|') && lines[i].trim()) {
          rows.push(tableCells(lines[i]));
          i++;
        }
        var table = '<div class="md-table-wrap"><table class="md-table"><thead><tr>' +
          head.map(function (c) { return '<th>' + inline(c) + '</th>'; }).join('') +
          '</tr></thead><tbody>' +
          rows.map(function (row) {
            return '<tr>' + head.map(function (_, idx) {
              return '<td>' + inline(row[idx] || '') + '</td>';
            }).join('') + '</tr>';
          }).join('') + '</tbody></table></div>';
        out.push(table);
        continue;
      }
      if (/^\s*>\s?/.test(line)) {
        var quote = [];
        while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
          quote.push(lines[i].replace(/^\s*>\s?/, ''));
          i++;
        }
        out.push('<blockquote>' + quote.map(inline).join('<br>') + '</blockquote>');
        continue;
      }
      if (/^\s*[-*]\s+/.test(line)) {
        var items = [];
        while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
          items.push(lines[i].replace(/^\s*[-*]\s+/, ''));
          i++;
        }
        out.push('<ul class="md-list">' +
          items.map(function (item) { return '<li>' + inline(item) + '</li>'; }).join('') + '</ul>');
        continue;
      }
      if (/^\s*\d+[.)]\s+/.test(line)) {
        var ordered = [];
        while (i < lines.length && /^\s*\d+[.)]\s+/.test(lines[i])) {
          ordered.push(lines[i].replace(/^\s*\d+[.)]\s+/, ''));
          i++;
        }
        out.push('<ol class="md-list">' +
          ordered.map(function (item) { return '<li>' + inline(item) + '</li>'; }).join('') + '</ol>');
        continue;
      }
      var para = [line];
      i++;
      while (i < lines.length && lines[i].trim() &&
             !/^\s*(```|#{1,3}\s|>\s?|[-*]\s|\d+[.)]\s)/.test(lines[i]) &&
             !(lines[i].includes('|') && i + 1 < lines.length && isTableSep(lines[i + 1]))) {
        para.push(lines[i]);
        i++;
      }
      out.push('<p>' + para.map(inline).join('<br>') + '</p>');
    }
    return out.join('');
  };

  H.renderProfile = function () {
    if (!state.me) return;
    var emoji = state.me.statusEmoji ? state.me.statusEmoji + ' ' : '';
    $('profile-name').textContent = emoji + state.me.displayName +
      (state.me.dnd ? ' (DND)' : '');
    $('profile-status').textContent = state.me.dnd
      ? 'Do not disturb'
      : (state.me.status || 'Active');
    $('profile-avatar').innerHTML = H.avatarHtml(state.me.displayName, true,
      { avatarColor: state.me.avatarColor });
    $('profile-dot').className = 'presence-dot profile-dot' + (state.me.dnd ? ' dnd' : ' online');
    var initial = state.me.displayName.charAt(0).toUpperCase();
    ['rail-me', 'topbar-avatar'].forEach(function (id) {
      var el = $(id);
      el.textContent = initial;
      el.className = (id === 'rail-me' ? 'rail-me ' : 'topbar-avatar ') +
        H.avatarClass(state.me.displayName, state.me.avatarColor);
      el.title = state.me.displayName + ' - profile';
    });
    $('member-count').textContent = state.users.length +
      (state.users.length === 1 ? ' person' : ' people');
  };

  function badgeHtml(count, mention) {
    if (!count || (state.me && state.me.dnd)) return '';
    return '<span class="badge' + (mention ? ' mention' : '') + '">' +
      esc(mention ? '@' + count : count) + '</span>';
  }

  H.renderSidebar = function () {
    if (!state.me) return;
    var filter = $('sidebar-filter').value.trim().toLowerCase();

    var views = [
      { id: 'saved', label: 'Saved', count: state.saved.length },
      { id: 'reminders', label: 'Reminders', count: state.reminders.length },
      { id: 'scheduled', label: 'Scheduled', count: state.scheduled.length }
    ];
    if (state.me.admin) views.push({ id: 'audit', label: 'Audit', count: 0 });
    $('view-list').innerHTML = views.map(function (view) {
      var active = state.roomKind === 'view' && state.view === view.id;
      return '<li class="room-item' + (active ? ' active' : '') + '" data-view="' +
        view.id + '"><span class="room-name">' + esc(view.label) + '</span>' +
        (view.count ? '<span class="badge">' + esc(view.count) + '</span>' : '') + '</li>';
    }).join('');
    $('view-list').querySelectorAll('[data-view]').forEach(function (el) {
      el.onclick = function () { H.openView(el.dataset.view); H.closeSidebarMobile(); };
    });

    var channelList = $('channel-list');
    channelList.innerHTML = '';
    var shownChannels = 0;
    var channels = state.channels.slice().sort(function (a, b) {
      return (a.archived === b.archived ? 0 : a.archived ? 1 : -1) ||
        a.name.localeCompare(b.name);
    });
    channels.forEach(function (channel) {
      if (filter && !channel.name.toLowerCase().includes(filter)) return;
      shownChannels++;
      var joined = H.isJoined(channel);
      var li = document.createElement('li');
      li.className = 'room-item' +
        (state.roomKind === 'channel' && state.room === channel.id ? ' active' : '') +
        (joined && channel.unread && !state.me.dnd ? ' unread' : '') +
        (channel.archived ? ' archived' : '') + (joined ? '' : ' not-joined');
      var badge = '';
      if (joined && channel.mentions) badge = badgeHtml(channel.mentions, true);
      else if (joined && channel.unread) badge = badgeHtml(channel.unread, false);
      li.innerHTML = '<span class="room-hash">' + (channel.private ? '🔒' : '#') + '</span>' +
        '<span class="room-name">' + esc(channel.name) +
        (channel.archived ? ' (archived)' : '') + '</span>' + badge +
        (joined ? '' : '<button type="button" class="join-btn" data-join="' +
          esc(channel.id) + '">Join</button>');
      li.title = channel.topic || '#' + channel.name;
      li.onclick = function (e) {
        if (e.target.closest('[data-join]')) return;
        if (!joined) { H.toast('Join #' + channel.name + ' to open it.'); return; }
        H.openRoom(channel.id, 'channel');
        H.closeSidebarMobile();
      };
      var joinBtn = li.querySelector('[data-join]');
      if (joinBtn) {
        joinBtn.onclick = function (e) {
          e.stopPropagation();
          H.joinChannel(channel.id);
        };
      }
      channelList.appendChild(li);
    });
    $('channel-empty').classList.toggle('hidden', shownChannels > 0);

    var dmList = $('dm-list');
    dmList.innerHTML = '';
    var shownDms = 0;
    var sorted = state.users.slice().sort(function (a, b) {
      return (state.dmUnread[b.id] || 0) - (state.dmUnread[a.id] || 0) ||
        a.displayName.localeCompare(b.displayName);
    });
    sorted.forEach(function (user) {
      if (user.id === state.me.id) return;
      if (filter && !user.displayName.toLowerCase().includes(filter) &&
          !user.username.toLowerCase().includes(filter)) return;
      shownDms++;
      var room = H.dmRoomId(user.id);
      var unread = state.dmUnread[user.id] || 0;
      var li = document.createElement('li');
      li.className = 'room-item' +
        (state.roomKind === 'dm' && state.room === room ? ' active' : '') +
        (unread && !state.me.dnd ? ' unread' : '');
      li.innerHTML = '<span class="presence-dot' + (H.isOnline(user) ? ' online' : '') +
        (user.dnd ? ' dnd' : '') + '"></span>' +
        '<span class="room-name">' +
        esc((user.statusEmoji ? user.statusEmoji + ' ' : '') + user.displayName) +
        (user.bot ? ' (bot)' : '') + (user.dnd ? ' (DND)' : '') + '</span>' +
        badgeHtml(unread, true);
      li.title = user.status || (H.isOnline(user) ? 'Active now' : H.lastSeenLabel(user) || 'Away');
      li.onclick = function () { H.openRoom(room, 'dm', user); H.closeSidebarMobile(); };
      dmList.appendChild(li);
    });
    $('dm-empty').classList.toggle('hidden', shownDms > 0);
    H.renderProfile();
  };

  H.closeSidebarMobile = function () {
    $('sidebar').classList.remove('open');
    $('sidebar-backdrop').classList.add('hidden');
  };

  H.roomTitleText = function () {
    if (state.roomKind === 'view') {
      return { saved: 'Saved', reminders: 'Reminders', scheduled: 'Scheduled', audit: 'Audit' }[state.view] || 'Hacko';
    }
    if (state.roomKind === 'channel') {
      var channel = H.channelById(state.room);
      return channel ? '#' + channel.name : 'Channel';
    }
    return state.dmUser ? state.dmUser.displayName : 'Direct message';
  };

  H.renderHeader = function () {
    if (!state.me) return;
    var isChannel = state.roomKind === 'channel';
    var isDm = state.roomKind === 'dm';
    var channel = isChannel ? H.channelById(state.room) : null;
    $('room-title').textContent = (channel && channel.private ? '🔒 ' : '') + H.roomTitleText();
    if (state.roomKind === 'view') {
      $('room-topic').textContent = '';
    } else if (channel) {
      $('room-topic').textContent = (channel.topic || 'Channel') +
        (channel.archived ? ' (archived)' : '') + (channel.private ? ' (private)' : '');
    } else if (isDm && state.dmUser) {
      var user = H.userById(state.dmUser.id) || state.dmUser;
      var bits = [];
      if (user.statusEmoji || user.status) bits.push(((user.statusEmoji || '') + ' ' + (user.status || '')).trim());
      if (user.dnd) bits.push('Do not disturb');
      else if (H.isOnline(user)) bits.push('Active now');
      else if (user.lastSeen) bits.push(H.lastSeenLabel(user));
      else bits.push('Away');
      $('room-topic').textContent = bits.join(' - ');
    }
    $('pins-btn').classList.toggle('hidden', !(isChannel || isDm));
    if (channel) {
      $('pins-btn').textContent = 'Pins' + (channel.pinnedCount ? ' (' + channel.pinnedCount + ')' : '');
      $('members-btn').textContent = 'Members (' + (channel.memberCount || 0) + ')';
    } else {
      $('pins-btn').textContent = 'Pins';
      $('members-btn').textContent = 'Profile';
    }
    $('members-btn').classList.toggle('hidden', !(isChannel || isDm));
    $('channel-settings-btn').classList.toggle('hidden', !isChannel);
    $('composer').classList.toggle('hidden', state.roomKind === 'view');
    var input = $('composer-input');
    if (channel) {
      input.placeholder = channel.archived
        ? 'Archived channel'
        : 'Message #' + channel.name;
      input.disabled = !!channel.archived || !H.isJoined(channel);
    } else if (isDm && state.dmUser) {
      input.placeholder = 'Message ' + state.dmUser.displayName;
      input.disabled = false;
    }
    var composerOff = state.roomKind === 'view' || input.disabled;
    ['attach-btn', 'poll-btn', 'schedule-btn'].forEach(function (id) {
      $(id).disabled = composerOff;
    });
    if (H.refreshComposer) H.refreshComposer();
    H.renderProfile();
  };

  H.skeletonHtml = function () {
    var html = '<div class="skeleton" aria-label="Loading messages">';
    for (var i = 0; i < 5; i++) {
      html += '<div class="skeleton-row"><div class="skeleton-avatar"></div>' +
        '<div class="skeleton-lines"><div class="skeleton-line short"></div>' +
        '<div class="skeleton-line long"></div></div></div>';
    }
    return html + '</div>';
  };
  H.emptyHtml = function (title, text) {
    return '<div class="empty-state">' + H.LOGO_SVG + '<h3>' + esc(title) +
      '</h3><p>' + esc(text) + '</p></div>';
  };
})(window.Hacko);
