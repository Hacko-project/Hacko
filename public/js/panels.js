'use strict';
(function (H) {
  var state = H.state;
  var $ = H.$;
  var esc = H.esc;

  // Shared helpers used by settings.js and call.js too.
  H.listFrom = function (data, keys) {
    if (Array.isArray(data)) return data;
    for (var i = 0; i < keys.length; i++) {
      if (Array.isArray(data && data[keys[i]])) return data[keys[i]];
    }
    return [];
  };
  H.kvHtml = function (obj) {
    if (!obj || typeof obj !== 'object') return '<p class="panel-note">Nothing here.</p>';
    var rows = Object.keys(obj).filter(function (k) {
      return obj[k] === null || ['string', 'number', 'boolean'].indexOf(typeof obj[k]) >= 0;
    }).map(function (k) {
      var v = obj[k];
      if (/bytes|size|storage/i.test(k) && typeof v === 'number') v = H.fileSize(v);
      else if (/At$|time|date/i.test(k) && typeof v === 'number' && v > 1000000000) {
        v = H.dateTimeLabel(v);
      }
      return '<div class="kv-row"><span>' + esc(k) + '</span><span>' +
        esc(v === null ? '' : v) + '</span></div>';
    }).join('');
    return rows || '<p class="panel-note">Nothing here.</p>';
  };
  H.downloadFrom = async function (path, filename) {
    var res = await fetch(path, { credentials: 'same-origin' });
    if (!res.ok) {
      var msg = 'Download failed.';
      try { msg = (await res.clone().json()).error || msg; } catch (e) {}
      throw new Error(msg);
    }
    var blob = await res.blob();
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
  };
  H.copyText = function (text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text)
        .then(function () { H.toast('Copied'); })
        .catch(function () { H.toast('Could not copy'); });
    }
    H.toast('Could not copy');
    return Promise.resolve();
  };

  // Generic panel overlay.
  var panelEl = document.createElement('div');
  panelEl.id = 'panel-modal';
  panelEl.className = 'overlay hidden';
  panelEl.setAttribute('role', 'dialog');
  panelEl.setAttribute('aria-modal', 'true');
  panelEl.innerHTML = '<div class="modal-card panel-card">' +
    '<div class="modal-head"><h2 id="panel-title"></h2>' +
    '<button class="icon-btn modal-close" id="panel-close" title="Close" type="button">&times;</button></div>' +
    '<div id="panel-body"></div></div>';
  document.body.appendChild(panelEl);
  panelEl.addEventListener('click', function (e) {
    if (e.target === panelEl) H.closeOverlays();
  });
  panelEl.querySelector('#panel-close').addEventListener('click', H.closeOverlays);

  H.openPanel = function (title, html) {
    $('panel-title').textContent = title;
    var body = $('panel-body');
    body.innerHTML = html || '<p class="panel-note">Loading...</p>';
    H.openOverlay('panel-modal');
    return body;
  };
  function panelError(body, err) {
    body.innerHTML = '<p class="panel-error">' + esc(err.message || err) + '</p>';
  }

  // Recent rooms, kept on this device.
  H.recentRooms = function () {
    try { return JSON.parse(localStorage.getItem('hacko-recent') || '[]'); }
    catch (e) { return []; }
  };
  H.noteRecentRoom = function (room, kind) {
    if (kind !== 'channel') return;
    var list = H.recentRooms().filter(function (id) { return id !== room; });
    list.unshift(room);
    try { localStorage.setItem('hacko-recent', JSON.stringify(list.slice(0, 8))); }
    catch (e) {}
  };

  // Drafts: server first, local copy as fallback.
  var draftTimer = null;
  function localDrafts() {
    try { return JSON.parse(localStorage.getItem('hacko-drafts') || '{}'); }
    catch (e) { return {}; }
  }
  function saveLocalDraft(room, text) {
    var all = localDrafts();
    if (text) all[room] = text; else delete all[room];
    try { localStorage.setItem('hacko-drafts', JSON.stringify(all)); } catch (e) {}
    state.drafts = all;
  }
  H.hasDraft = function (room) {
    return !!(room && state.drafts && state.drafts[room] &&
      String(state.drafts[room]).trim() && room !== state.room);
  };
  H.draftChanged = function (room, text) {
    if (!room) return;
    saveLocalDraft(room, text);
    clearTimeout(draftTimer);
    draftTimer = setTimeout(function () {
      if (text.trim()) {
        H.api('/api/drafts', { method: 'POST', body: { room: room, text: text } })
          .catch(function () {});
      } else {
        H.api('/api/drafts', { method: 'DELETE', body: { room: room } })
          .catch(function () {});
      }
      H.renderSidebar();
    }, 700);
  };
  H.saveDraftNow = function () {
    var input = $('composer-input');
    if (state.room && input) saveLocalDraft(state.room, input.value);
  };
  H.clearDraft = function (room) {
    if (!room) return;
    saveLocalDraft(room, '');
    H.api('/api/drafts', { method: 'DELETE', body: { room: room } }).catch(function () {});
  };
  H.loadDraftIntoComposer = function (room) {
    var input = $('composer-input');
    if (!input) return;
    var text = (state.drafts && state.drafts[room]) || '';
    input.value = text;
    H.autoGrow(input);
    H.refreshComposer();
    // Server copy wins when it has one.
    H.api('/api/drafts?room=' + encodeURIComponent(room)).then(function (data) {
      if (state.room !== room) return;
      var serverText = data.text || (data.draft && data.draft.text) || '';
      if (serverText && serverText !== input.value && !input.value.trim()) {
        input.value = serverText;
        saveLocalDraft(room, serverText);
        H.autoGrow(input);
        H.refreshComposer();
      }
    }).catch(function () {});
  };
  async function loadAllDrafts() {
    state.drafts = localDrafts();
    try {
      var data = await H.api('/api/drafts');
      var list = H.listFrom(data, ['drafts', 'items']);
      list.forEach(function (d) {
        if (d && d.room) state.drafts[d.room] = d.text || '';
      });
      if (data.drafts && !Array.isArray(data.drafts)) {
        Object.assign(state.drafts, data.drafts);
      }
    } catch (e) {}
    H.renderSidebar();
  }

  // Quote bar.
  H.renderQuoteBar = function () {
    var bar = $('quote-bar');
    if (!bar) return;
    if (state.quote) {
      $('quote-text').textContent = 'Quoting ' + state.quote.authorName +
        ': ' + state.quote.text;
      bar.classList.remove('hidden');
    } else bar.classList.add('hidden');
  };

  // Link previews. Fail silent, cache per url.
  var unfurlCache = {};
  H.enhanceUnfurls = function (container) {
    if (!container) return;
    container.querySelectorAll('.msg').forEach(function (msgEl) {
      if (msgEl.dataset.unfurlDone) return;
      var link = msgEl.querySelector('.msg-text a[href^="http"]');
      if (!link) return;
      msgEl.dataset.unfurlDone = '1';
      var url = link.href;
      function show(data) {
        if (!data || (!data.title && !data.description)) return;
        if (!document.body.contains(msgEl)) return;
        var a = document.createElement('a');
        a.className = 'unfurl';
        a.href = url;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.innerHTML = (data.title ? '<b>' + esc(data.title) + '</b>' : '') +
          (data.description ? '<span>' + esc(data.description) + '</span>' : '');
        var body = msgEl.querySelector('.msg-body');
        if (body) body.appendChild(a);
      }
      if (url in unfurlCache) { show(unfurlCache[url]); return; }
      H.api('/api/unfurl', { method: 'POST', body: { url: url } })
        .then(function (data) {
          unfurlCache[url] = data.unfurl || data;
          show(unfurlCache[url]);
        })
        .catch(function () { unfurlCache[url] = null; });
    });
  };

  // Message edit history.
  H.openMessageHistory = async function (id) {
    var body = H.openPanel('Edit history');
    try {
      var data = await H.api('/api/messages/' + encodeURIComponent(id) + '/history');
      var list = H.listFrom(data, ['history', 'versions', 'edits']);
      if (!list.length) {
        body.innerHTML = '<p class="panel-note">No earlier versions.</p>';
        return;
      }
      body.innerHTML = list.map(function (v) {
        var when = v.editedAt || v.ts || v.at;
        return '<div class="list-row"><div class="list-row-main">' +
          '<div class="list-row-title">' + esc(v.text || '') + '</div>' +
          (when ? '<div class="list-row-sub">' + esc(H.dateTimeLabel(when)) + '</div>' : '') +
          '</div></div>';
      }).join('');
    } catch (err) { panelError(body, err); }
  };

  // Jump to a date in the current room.
  H.openJumpToDate = function () {
    var body = H.openPanel('Jump to date',
      '<label>Date <input type="date" id="jump-date"></label>' +
      '<div class="modal-actions"><button type="button" class="btn-primary" id="jump-go">Go</button></div>');
    body.querySelector('#jump-go').onclick = async function () {
      var value = body.querySelector('#jump-date').value;
      if (!value) { H.toast('Pick a date.'); return; }
      var around = new Date(value + 'T12:00:00').getTime();
      try {
        var data = await H.api('/api/messages?room=' + encodeURIComponent(state.room) +
          '&around=' + around);
        H.closeOverlays();
        if (data.messages && data.messages.length) {
          state.messages = data.messages;
          state.unreadDividerId = null;
          H.renderMessages();
          var first = state.messages.find(function (m) { return m.ts >= around - 43200000; }) ||
            state.messages[0];
          if (first) H.jumpToMessage(first.id);
        } else H.toast('No messages near that date.');
      } catch (err) { H.toast(err.message); }
    };
  };

  // Browse channels, join by invite code.
  H.openBrowseChannels = async function () {
    var body = H.openPanel('Browse channels',
      '<label>Search <input id="browse-filter" type="search" placeholder="Search channels"></label>' +
      '<div id="browse-list"><p class="panel-note">Loading...</p></div>' +
      '<div class="panel-section"><div class="field-label">Join with an invite code</div>' +
      '<div class="inline-row"><input id="invite-code" placeholder="Invite code">' +
      '<button type="button" class="btn-primary small-btn" id="invite-join-btn">Join</button></div></div>');
    body.querySelector('#invite-join-btn').onclick = async function () {
      var code = body.querySelector('#invite-code').value.trim();
      if (!code) return;
      try {
        var data = await H.api('/api/invites/' + encodeURIComponent(code) + '/join',
          { method: 'POST', body: {} });
        H.toast('Joined');
        H.closeOverlays();
        await H.refreshState();
        var channelId = data.channelId || (data.channel && data.channel.id);
        if (channelId) H.openRoom(channelId, 'channel');
      } catch (err) { H.toast(err.message); }
    };
    var channels = state.channels;
    try {
      var data = await H.api('/api/channels/browse');
      var list = H.listFrom(data, ['channels', 'results']);
      if (list.length) channels = list.map(H.normalizeChannel);
    } catch (e) {}
    function draw() {
      var filter = body.querySelector('#browse-filter').value.trim().toLowerCase();
      var shown = channels.filter(function (c) {
        return !filter || c.name.toLowerCase().includes(filter) ||
          String(c.description || '').toLowerCase().includes(filter) ||
          String(c.category || '').toLowerCase().includes(filter);
      });
      var box = body.querySelector('#browse-list');
      if (!shown.length) {
        box.innerHTML = '<p class="panel-note">No channels found.</p>';
        return;
      }
      box.innerHTML = shown.map(function (c) {
        var known = H.channelById(c.id);
        var joined = known ? H.isJoined(known) : H.isJoined(c);
        return '<div class="list-row"><div class="list-row-main">' +
          '<div class="list-row-title">#' + esc(c.name) +
          (c.category ? ' <span class="optional">' + esc(c.category) + '</span>' : '') + '</div>' +
          '<div class="list-row-sub">' + esc(c.description || c.topic || '') +
          (c.memberCount ? ' - ' + esc(c.memberCount) + ' members' : '') + '</div></div>' +
          '<button type="button" class="btn-secondary small-btn" data-browse-open="' +
          esc(c.id) + '">' + (joined ? 'Open' : 'Join') + '</button></div>';
      }).join('');
      box.querySelectorAll('[data-browse-open]').forEach(function (btn) {
        btn.onclick = async function () {
          var id = btn.dataset.browseOpen;
          var known = H.channelById(id);
          if (!known) {
            var found = channels.find(function (c) { return c.id === id; });
            if (found) state.channels.push(found);
          }
          H.closeOverlays();
          if (known && H.isJoined(known)) H.openRoom(id, 'channel');
          else H.joinChannel(id);
        };
      });
    }
    body.querySelector('#browse-filter').addEventListener('input', draw);
    draw();
  };

  // Bookmarks bar plus panel.
  var bookmarkCache = {};
  H.loadBookmarks = async function (room, kind) {
    var bar = $('bookmarks-bar');
    if (!bar) return;
    if (kind !== 'channel') { bar.classList.add('hidden'); return; }
    try {
      var data = await H.api('/api/channels/' + encodeURIComponent(room) + '/bookmarks');
      bookmarkCache[room] = H.listFrom(data, ['bookmarks', 'items']);
    } catch (e) { bookmarkCache[room] = bookmarkCache[room] || []; }
    H.renderBookmarksBar();
  };
  H.renderBookmarksBar = function () {
    var bar = $('bookmarks-bar');
    if (!bar) return;
    var list = state.roomKind === 'channel' ? (bookmarkCache[state.room] || []) : [];
    if (!list.length) { bar.classList.add('hidden'); bar.innerHTML = ''; return; }
    bar.classList.remove('hidden');
    bar.innerHTML = '<span class="bm-label">Bookmarks</span>' + list.map(function (b) {
      var url = H.safeUrl(b.url);
      return url
        ? '<a href="' + esc(url) + '" target="_blank" rel="noopener noreferrer">' +
          esc(b.label || b.url) + '</a>'
        : '<span>' + esc(b.label || b.url) + '</span>';
    }).join('') + '<button type="button" id="bm-edit">Edit</button>';
    bar.querySelector('#bm-edit').onclick = function () { H.openBookmarks(state.room); };
  };
  H.openBookmarks = async function (channelId) {
    var body = H.openPanel('Bookmarks');
    async function draw() {
      try {
        var data = await H.api('/api/channels/' + encodeURIComponent(channelId) + '/bookmarks');
        bookmarkCache[channelId] = H.listFrom(data, ['bookmarks', 'items']);
      } catch (err) { panelError(body, err); return; }
      var list = bookmarkCache[channelId];
      body.innerHTML =
        (list.length ? list.map(function (b) {
          var url = H.safeUrl(b.url);
          return '<div class="list-row"><div class="list-row-main">' +
            '<div class="list-row-title">' + (url
              ? '<a href="' + esc(url) +
                '" target="_blank" rel="noopener noreferrer">' + esc(b.label || b.url) + '</a>'
              : esc(b.label || b.url)) + '</div>' +
            '<div class="list-row-sub">' + esc(b.url) + '</div></div>' +
            '<button type="button" class="btn-secondary small-btn" data-bm-delete="' +
            esc(b.id || b.url) + '">Delete</button></div>';
        }).join('') : '<p class="panel-note">No bookmarks yet.</p>') +
        '<div class="panel-section"><label>Label <input id="bm-label" maxlength="60"></label>' +
        '<label>Link <input id="bm-url" placeholder="https://"></label>' +
        '<button type="button" class="btn-primary" id="bm-add">Add bookmark</button></div>';
      body.querySelector('#bm-add').onclick = async function () {
        var url = body.querySelector('#bm-url').value.trim();
        if (!/^https?:\/\//i.test(url)) { H.toast('Add a full link.'); return; }
        try {
          await H.api('/api/channels/' + encodeURIComponent(channelId) + '/bookmarks', {
            method: 'POST',
            body: { label: body.querySelector('#bm-label').value.trim() || url, url: url }
          });
          draw();
          H.renderBookmarksBar();
        } catch (err) { H.toast(err.message); }
      };
      body.querySelectorAll('[data-bm-delete]').forEach(function (btn) {
        btn.onclick = async function () {
          try {
            await H.api('/api/channels/' + encodeURIComponent(channelId) + '/bookmarks', {
              method: 'DELETE', body: { id: btn.dataset.bmDelete, url: btn.dataset.bmDelete }
            });
            draw();
            H.renderBookmarksBar();
          } catch (err) { H.toast(err.message); }
        };
      });
    }
    draw();
  };

  // Canvas: one shared note per channel.
  H.openCanvas = async function (channelId) {
    var body = H.openPanel('Canvas');
    try {
      var data = await H.api('/api/channels/' + encodeURIComponent(channelId) + '/canvas');
      var text = data.text || (data.canvas && data.canvas.text) || '';
      body.innerHTML = '<label>Shared note<textarea id="canvas-text" rows="12" maxlength="20000">' +
        esc(text) + '</textarea></label>' +
        '<div class="modal-actions"><button type="button" class="btn-primary" id="canvas-save">Save</button></div>';
      body.querySelector('#canvas-save').onclick = async function () {
        try {
          await H.api('/api/channels/' + encodeURIComponent(channelId) + '/canvas', {
            method: 'PUT', body: { text: body.querySelector('#canvas-text').value }
          });
          H.toast('Canvas saved');
          H.closeOverlays();
        } catch (err) { H.toast(err.message); }
      };
    } catch (err) { panelError(body, err); }
  };

  // Tasks.
  H.openTasks = async function (channelId) {
    var body = H.openPanel('Tasks');
    async function draw() {
      var tasks;
      try {
        var data = await H.api('/api/channels/' + encodeURIComponent(channelId) + '/tasks');
        tasks = H.listFrom(data, ['tasks', 'items']);
      } catch (err) { panelError(body, err); return; }
      body.innerHTML =
        (tasks.length ? tasks.map(function (t) {
          var done = !!(t.done || t.completed);
          var assignee = t.assigneeId && H.userById(t.assigneeId);
          return '<div class="list-row' + (done ? ' task-done' : '') + '">' +
            '<input type="checkbox" data-task-done="' + esc(t.id) + '"' +
            (done ? ' checked' : '') + ' aria-label="Done">' +
            '<div class="list-row-main"><div class="list-row-title">' +
            esc(t.title || t.text || 'Task') + '</div>' +
            '<div class="list-row-sub">' +
            esc(assignee ? assignee.displayName : '') +
            (t.dueAt ? ' - due ' + esc(H.dateTimeLabel(t.dueAt)) : '') + '</div></div>' +
            '<button type="button" class="btn-secondary small-btn" data-task-delete="' +
            esc(t.id) + '">Delete</button></div>';
        }).join('') : '<p class="panel-note">No tasks yet.</p>') +
        '<div class="panel-section"><div class="inline-row">' +
        '<input id="task-title" placeholder="New task" maxlength="200">' +
        '<button type="button" class="btn-primary small-btn" id="task-add">Add</button></div></div>';
      body.querySelector('#task-add').onclick = async function () {
        var title = body.querySelector('#task-title').value.trim();
        if (!title) return;
        try {
          await H.api('/api/channels/' + encodeURIComponent(channelId) + '/tasks',
            { method: 'POST', body: { title: title } });
          draw();
        } catch (err) { H.toast(err.message); }
      };
      body.querySelectorAll('[data-task-done]').forEach(function (box) {
        box.onchange = async function () {
          try {
            await H.api('/api/tasks/' + encodeURIComponent(box.dataset.taskDone),
              { method: 'PATCH', body: { done: box.checked } });
            draw();
          } catch (err) { H.toast(err.message); draw(); }
        };
      });
      body.querySelectorAll('[data-task-delete]').forEach(function (btn) {
        btn.onclick = async function () {
          try {
            await H.api('/api/tasks/' + encodeURIComponent(btn.dataset.taskDelete),
              { method: 'DELETE' });
            draw();
          } catch (err) { H.toast(err.message); }
        };
      });
    }
    draw();
  };

  // Events with RSVP.
  H.openEvents = async function (channelId) {
    var body = H.openPanel('Events');
    async function draw() {
      var events;
      try {
        var data = await H.api('/api/channels/' + encodeURIComponent(channelId) + '/events');
        events = H.listFrom(data, ['events', 'items']);
      } catch (err) { panelError(body, err); return; }
      body.innerHTML =
        (events.length ? events.map(function (ev) {
          var going = Array.isArray(ev.going) ? ev.going
            : Array.isArray(ev.attendees) ? ev.attendees : [];
          var mine = state.me && going.indexOf(state.me.id) >= 0;
          var when = ev.startsAt || ev.at || ev.ts || ev.when;
          return '<div class="list-row"><div class="list-row-main">' +
            '<div class="list-row-title">' + esc(ev.title || 'Event') + '</div>' +
            '<div class="list-row-sub">' + esc(when ? H.dateTimeLabel(when) : '') +
            ' - ' + esc(going.length) + ' going</div></div>' +
            '<button type="button" class="btn-secondary small-btn" data-rsvp="' +
            esc(ev.id) + '" data-going="' + (mine ? '0' : '1') + '">' +
            (mine ? 'Not going' : 'Going') + '</button>' +
            '<button type="button" class="btn-secondary small-btn" data-event-delete="' +
            esc(ev.id) + '">Delete</button></div>';
        }).join('') : '<p class="panel-note">No events yet.</p>') +
        '<div class="panel-section"><label>Title <input id="event-title" maxlength="120"></label>' +
        '<label>When <input type="datetime-local" id="event-when"></label>' +
        '<button type="button" class="btn-primary" id="event-add">Add event</button></div>';
      body.querySelector('#event-add').onclick = async function () {
        var title = body.querySelector('#event-title').value.trim();
        var when = body.querySelector('#event-when').value;
        if (!title || !when) { H.toast('Add a title and a time.'); return; }
        try {
          await H.api('/api/channels/' + encodeURIComponent(channelId) + '/events', {
            method: 'POST',
            body: { title: title, startsAt: new Date(when).getTime() }
          });
          draw();
        } catch (err) { H.toast(err.message); }
      };
      body.querySelectorAll('[data-rsvp]').forEach(function (btn) {
        btn.onclick = async function () {
          try {
            await H.api('/api/events/' + encodeURIComponent(btn.dataset.rsvp) + '/rsvp',
              { method: 'POST', body: { going: btn.dataset.going === '1' } });
            draw();
          } catch (err) { H.toast(err.message); }
        };
      });
      body.querySelectorAll('[data-event-delete]').forEach(function (btn) {
        btn.onclick = async function () {
          try {
            await H.api('/api/events/' + encodeURIComponent(btn.dataset.eventDelete),
              { method: 'DELETE' });
            draw();
          } catch (err) { H.toast(err.message); }
        };
      });
    }
    draw();
  };

  // Files and gallery for a room.
  H.openFiles = async function (room, gallery) {
    var body = H.openPanel(gallery ? 'Gallery' : 'Files',
      (gallery ? '' : '<label>Search <input id="files-q" type="search" placeholder="File name"></label>') +
      '<div id="files-list"><p class="panel-note">Loading...</p></div>');
    async function draw() {
      var box = body.querySelector('#files-list');
      try {
        var path = gallery
          ? '/api/files/gallery?room=' + encodeURIComponent(room)
          : '/api/files?room=' + encodeURIComponent(room) +
            '&q=' + encodeURIComponent(body.querySelector('#files-q').value.trim());
        var data = await H.api(path);
        var files = H.listFrom(data, ['files', 'items', 'images']);
        if (!files.length) {
          box.innerHTML = '<p class="panel-note">No files here yet.</p>';
          return;
        }
        if (gallery) {
          box.innerHTML = '<div class="gallery-grid">' + files.map(function (f) {
            var url = H.safeUrl(f.url);
            if (!url) return '<span>' + esc(f.name || '') + '</span>';
            return '<a href="' + esc(url) + '" target="_blank" rel="noopener noreferrer">' +
              '<img src="' + esc(url) + '" alt="' + esc(f.name || '') + '" loading="lazy">' +
              '<span>' + esc(f.name || '') + '</span></a>';
          }).join('') + '</div>';
          return;
        }
        box.innerHTML = files.map(function (f) {
          var uploader = f.uploaderId && H.userById(f.uploaderId);
          var when = f.ts || f.createdAt || f.uploadedAt;
          var fileUrl = H.safeUrl(f.url);
          var name = fileUrl
            ? '<a href="' + esc(fileUrl) + '" target="_blank" rel="noopener noreferrer">' +
              esc(f.name || 'File') + '</a>'
            : esc(f.name || 'File');
          return '<div class="list-row"><div class="list-row-main">' +
            '<div class="list-row-title">' + name + '</div>' +
            '<div class="list-row-sub">' + esc(H.fileSize(f.size)) +
            (uploader ? ' - ' + esc(uploader.displayName) : '') +
            (when ? ' - ' + esc(H.dateTimeLabel(when)) : '') + '</div></div></div>';
        }).join('');
      } catch (err) { panelError(box, err); }
    }
    if (!gallery) {
      var timer = null;
      body.querySelector('#files-q').addEventListener('input', function () {
        clearTimeout(timer);
        timer = setTimeout(draw, 250);
      });
    }
    draw();
  };

  // Channel stats and invite links.
  H.openChannelStats = async function (channelId) {
    var body = H.openPanel('Channel stats');
    try {
      var data = await H.api('/api/channels/' + encodeURIComponent(channelId) + '/stats');
      body.innerHTML = H.kvHtml(data.stats || data);
    } catch (err) { panelError(body, err); }
  };
  H.openInvites = async function (channelId) {
    var body = H.openPanel('Invite links');
    async function draw() {
      var invites = [];
      try {
        var data = await H.api('/api/invites');
        invites = H.listFrom(data, ['invites', 'items']).filter(function (inv) {
          return !channelId || !inv.channelId || inv.channelId === channelId;
        });
      } catch (err) { panelError(body, err); return; }
      body.innerHTML =
        (invites.length ? invites.map(function (inv) {
          var path = inv.url || ('/invite/' + inv.code);
          var link = path.charAt(0) === '/' ? location.origin + path : path;
          return '<div class="list-row"><div class="list-row-main">' +
            '<div class="list-row-title">' + esc(link) + '</div>' +
            '<div class="list-row-sub">' +
            esc(inv.uses !== undefined ? inv.uses + ' used' : '') +
            (inv.maxUses ? ' of ' + esc(inv.maxUses) : '') +
            (inv.expiresAt ? ' - expires ' + esc(H.dateTimeLabel(inv.expiresAt)) : '') +
            '</div></div>' +
            '<button type="button" class="btn-secondary small-btn" data-invite-copy="' +
            esc(link) + '">Copy link</button>' +
            '<button type="button" class="btn-secondary small-btn" data-invite-delete="' +
            esc(inv.code) + '">Delete</button></div>';
        }).join('') : '<p class="panel-note">No invite links yet.</p>') +
        '<div class="panel-section">' +
        '<p class="panel-note">Send the full link. The person opens it, ' +
        'creates an account, and joins. ' +
        (channelId ? 'This link also joins this channel.' :
          'This link joins the workspace.') + '</p>' +
        '<label>Max uses <span class="optional">0 is 25 uses</span>' +
        '<input type="number" id="invite-max" min="0" value="0"></label>' +
        '<label>Expires in hours <span class="optional">0 is 7 days</span>' +
        '<input type="number" id="invite-hours" min="0" value="0"></label>' +
        '<button type="button" class="btn-primary" id="invite-create">Create invite link</button>' +
        (channelId ?
          '<button type="button" class="btn-secondary" id="invite-create-ws">Create workspace invite link</button>' :
          '') +
        '</div>';
      body.querySelector('#invite-create').onclick = async function () {
        try {
          await H.api('/api/invites', { method: 'POST', body: {
            channelId: channelId,
            maxUses: Number(body.querySelector('#invite-max').value) || 0,
            expiresHours: Number(body.querySelector('#invite-hours').value) || 0
          } });
          draw();
        } catch (err) { H.toast(err.message); }
      };
      var wsBtn = body.querySelector('#invite-create-ws');
      if (wsBtn) wsBtn.onclick = async function () {
        try {
          await H.api('/api/invites', { method: 'POST', body: {
            maxUses: Number(body.querySelector('#invite-max').value) || 0,
            expiresHours: Number(body.querySelector('#invite-hours').value) || 0
          } });
          draw();
        } catch (err) { H.toast(err.message); }
      };
      body.querySelectorAll('[data-invite-copy]').forEach(function (btn) {
        btn.onclick = function () { H.copyText(btn.dataset.inviteCopy); };
      });
      body.querySelectorAll('[data-invite-delete]').forEach(function (btn) {
        btn.onclick = async function () {
          try {
            await H.api('/api/invites/' + encodeURIComponent(btn.dataset.inviteDelete),
              { method: 'DELETE' });
            draw();
          } catch (err) { H.toast(err.message); }
        };
      });
    }
    draw();
  };

  // Mute and notify level for the current room.
  H.openRoomNotify = function () {
    var channel = state.roomKind === 'channel' ? H.channelById(state.room) : null;
    var muted = channel ? !!channel.muted : false;
    var level = channel ? (channel.notifyLevel || 'all') : 'all';
    var body = H.openPanel('Notifications',
      '<label class="check-row"><input type="checkbox" id="room-muted"' +
      (muted ? ' checked' : '') + '> Mute this ' +
      (state.roomKind === 'dm' ? 'conversation' : 'channel') + '</label>' +
      '<label>Notify me<select id="room-notify-level">' +
      '<option value="all">For every message</option>' +
      '<option value="mentions">Only for mentions</option>' +
      '<option value="none">Never</option></select></label>' +
      '<div class="modal-actions"><button type="button" class="btn-primary" id="room-notify-save">Save</button></div>');
    body.querySelector('#room-notify-level').value = level;
    body.querySelector('#room-notify-save').onclick = async function () {
      var nextMuted = body.querySelector('#room-muted').checked;
      var nextLevel = body.querySelector('#room-notify-level').value;
      try {
        await H.api('/api/rooms/mute', { method: 'POST', body: {
          room: state.room, muted: nextMuted, notifyLevel: nextLevel
        } });
        if (channel) { channel.muted = nextMuted; channel.notifyLevel = nextLevel; }
        H.renderSidebar();
        H.renderHeader();
        H.closeOverlays();
        H.toast('Saved');
      } catch (err) { H.toast(err.message); }
    };
  };

  async function toggleStar(channel) {
    var next = !channel.starred;
    try {
      await H.api('/api/channels/' + encodeURIComponent(channel.id) + '/star',
        { method: 'POST', body: { starred: next } });
      channel.starred = next;
      H.renderSidebar();
      H.toast(next ? 'Starred' : 'Unstarred');
    } catch (err) { H.toast(err.message); }
  }

  // More menu for the open room.
  H.openRoomMenu = function (anchor) {
    var old = document.getElementById('menu-pop');
    if (old) { old.remove(); return; }
    var menu = document.createElement('div');
    menu.id = 'menu-pop';
    menu.className = 'menu-pop';
    var items = [];
    if (state.roomKind === 'channel') {
      var channel = H.channelById(state.room);
      items = [
        ['Call', function () { if (H.startGroupCall) H.startGroupCall(channel, { video: false }); }],
        ['Video call', function () { if (H.startGroupCall) H.startGroupCall(channel, { video: true }); }],
        [channel && channel.starred ? 'Unstar channel' : 'Star channel',
          function () { if (channel) toggleStar(channel); }],
        ['Mute and notifications', H.openRoomNotify],
        ['Bookmarks', function () { H.openBookmarks(state.room); }],
        ['Canvas', function () { H.openCanvas(state.room); }],
        ['Tasks', function () { H.openTasks(state.room); }],
        ['Events', function () { H.openEvents(state.room); }],
        ['Files', function () { H.openFiles(state.room, false); }],
        ['Gallery', function () { H.openFiles(state.room, true); }],
        ['Channel stats', function () { H.openChannelStats(state.room); }],
        ['Invite links', function () { H.openInvites(state.room); }],
        ['Export channel', function () {
          H.downloadFrom('/api/channels/' + encodeURIComponent(state.room) + '/export',
            (channel ? channel.name : 'channel') + '.json')
            .catch(function (err) { H.toast(err.message); });
        }],
        ['Jump to date', H.openJumpToDate],
        ['Channel settings', H.openChannelSettings]
      ];
    } else if (state.roomKind === 'dm' && state.dmUser) {
      var user = state.dmUser;
      items = [
        ['Call', function () { if (H.startCall) H.startCall(user, { video: false }); }],
        ['Video call', function () { if (H.startCall) H.startCall(user, { video: true }); }],
        ['Profile', function () { H.openUserProfile(user.id); }],
        ['Mute and notifications', H.openRoomNotify],
        ['Files', function () { H.openFiles(state.room, false); }],
        ['Gallery', function () { H.openFiles(state.room, true); }],
        ['Jump to date', H.openJumpToDate]
      ];
    }
    menu.innerHTML = items.map(function (item, i) {
      return '<button type="button" data-menu-item="' + i + '">' + esc(item[0]) + '</button>';
    }).join('');
    document.body.appendChild(menu);
    var rect = anchor.getBoundingClientRect();
    menu.style.top = (rect.bottom + 6) + 'px';
    menu.style.left = Math.max(10, Math.min(rect.left, window.innerWidth - 260)) + 'px';
    menu.querySelectorAll('[data-menu-item]').forEach(function (btn) {
      btn.onclick = function () {
        menu.remove();
        items[Number(btn.dataset.menuItem)][1]();
      };
    });
    setTimeout(function () {
      document.addEventListener('click', function closeMenu(e) {
        if (!menu.contains(e.target)) {
          menu.remove();
          document.removeEventListener('click', closeMenu);
        }
      });
    }, 0);
  };

  // Thread follow button.
  H.syncThreadFollowBtn = function () {
    var btn = $('thread-follow-btn');
    if (!btn) return;
    var following = !!state.threadFollowing[state.threadParent];
    btn.textContent = following ? 'Unfollow' : 'Follow';
  };

  // Voice notes.
  var recorder = null;
  var recordChunks = [];
  var recordStarted = 0;
  async function toggleVoice() {
    var btn = $('voice-btn');
    if (recorder && recorder.state === 'recording') { recorder.stop(); return; }
    if (!navigator.mediaDevices || !window.MediaRecorder) {
      H.toast('Voice notes are not supported in this browser.');
      return;
    }
    try {
      var stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      recordChunks = [];
      recorder = new MediaRecorder(stream);
      recorder.ondataavailable = function (e) {
        if (e.data && e.data.size) recordChunks.push(e.data);
      };
      recorder.onstop = async function () {
        stream.getTracks().forEach(function (t) { t.stop(); });
        btn.textContent = 'Voice';
        btn.classList.remove('recording');
        var blob = new Blob(recordChunks, { type: recorder.mimeType || 'audio/webm' });
        if (!blob.size) return;
        if (Date.now() - recordStarted < 500) { H.toast('Too short.'); return; }
        var ext = (recorder.mimeType || '').includes('mp4') ? 'm4a' : 'webm';
        var file = new File([blob], 'voice-note.' + ext,
          { type: blob.type || 'audio/webm' });
        try {
          var uploaded = await H.uploadOne(file);
          if (uploaded) await H.sendMessage('', null, [uploaded.id]);
        } catch (err) { H.toast(err.message); }
      };
      recordStarted = Date.now();
      recorder.start();
      btn.textContent = 'Stop';
      btn.classList.add('recording');
      H.toast('Recording. Press Stop to send.');
    } catch (err) {
      H.toast('Microphone access was blocked.');
    }
  }

  // Loads that run once logged in. Each fails on its own.
  H.onShowApp = function () {
    loadAllDrafts();
    H.api('/api/blocks').then(function (data) {
      var blocked = H.listFrom(data, ['blocked', 'blocks', 'users']);
      var muted = H.listFrom(data, ['muted', 'mutedUsers']);
      state.blockedIds = new Set(blocked.map(function (u) {
        return typeof u === 'string' ? u : u.id || u.userId;
      }));
      state.mutedUserIds = new Set(muted.map(function (u) {
        return typeof u === 'string' ? u : u.id || u.userId;
      }));
      H.rerenderLists();
    }).catch(function () {});
    H.api('/api/emoji').then(function (data) {
      state.customEmoji = H.listFrom(data, ['emoji', 'emojis', 'items']);
      H.buildEmojiPicker();
      H.rerenderLists();
    }).catch(function () {});
    H.api('/api/workspace').then(function (data) {
      state.workspace = data.workspace || data;
      H.renderSidebar();
    }).catch(function () {});
    H.api('/api/commands').then(function (data) {
      state.customCommands = H.listFrom(data, ['commands', 'items']);
    }).catch(function () { state.customCommands = []; });
    // Join from an invite link like /invite/CODE or /?invite=CODE.
    // Logged out, app.js puts the code in the signup form instead.
    try {
      var invite = H.inviteCodeFromUrl ? H.inviteCodeFromUrl() :
        new URLSearchParams(location.search).get('invite');
      if (invite) {
        history.replaceState(null, '', '/');
        H.api('/api/invites/' + encodeURIComponent(invite) + '/join',
          { method: 'POST', body: {} }).then(function (data) {
          H.toast('Joined');
          return H.refreshState().then(function () {
            var channelId = data.channelId || (data.channel && data.channel.id);
            if (channelId) H.openRoom(channelId, 'channel');
          });
        }).catch(function (err) { H.toast(err.message); });
      }
    } catch (e) {}
  };

  H.wirePanels = function () {
    var browse = $('browse-channels-btn');
    if (browse) browse.addEventListener('click', H.openBrowseChannels);
    var menuBtn = $('room-menu-btn');
    if (menuBtn) {
      menuBtn.addEventListener('click', function (e) {
        e.stopPropagation();
        H.openRoomMenu(menuBtn);
      });
    }
    var voice = $('voice-btn');
    if (voice) voice.addEventListener('click', toggleVoice);
    var quoteCancel = $('quote-cancel');
    if (quoteCancel) {
      quoteCancel.addEventListener('click', function () {
        state.quote = null;
        H.renderQuoteBar();
      });
    }
    var follow = $('thread-follow-btn');
    if (follow) {
      follow.addEventListener('click', async function () {
        if (!state.threadParent) return;
        var next = !state.threadFollowing[state.threadParent];
        try {
          await H.api('/api/threads/' + encodeURIComponent(state.threadParent) + '/follow',
            { method: 'POST', body: { following: next } });
          state.threadFollowing[state.threadParent] = next;
          H.syncThreadFollowBtn();
          H.toast(next ? 'Following thread' : 'Unfollowed thread');
        } catch (err) { H.toast(err.message); }
      });
    }
  };
})(window.Hacko);
