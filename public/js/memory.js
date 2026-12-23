'use strict';
/* Account memory, more tools and PWA. Plain black, white and grey.
   All user text is escaped before it goes into HTML. */
(function (H) {
  var state = H.state;
  var $ = H.$;
  var esc = H.esc;

  function arr(v) { return Array.isArray(v) ? v : []; }
  function dataOf(item) {
    return (item && item.data && typeof item.data === 'object') ? item.data : {};
  }
  function fail(err) { H.toast((err && err.message) || String(err)); }
  function note(text) { return '<p class="mem-note">' + esc(text) + '</p>'; }
  function empty(text) { return '<p class="panel-note">' + esc(text) + '</p>'; }
  function when(ts) { return ts ? H.dateTimeLabel(ts) : ''; }
  function lsGet(key, fallback) {
    try {
      var v = localStorage.getItem(key);
      return v == null ? fallback : JSON.parse(v);
    } catch (e) { return fallback; }
  }
  function lsSet(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); } catch (e) {}
  }
  function announce(text) {
    var el = $('mem-live');
    if (el) { el.textContent = ''; setTimeout(function () { el.textContent = text; }, 30); }
  }
  function listFrom(data, keys) {
    if (H.listFrom) return H.listFrom(data, keys);
    if (Array.isArray(data)) return data;
    for (var i = 0; i < keys.length; i++) {
      if (Array.isArray(data && data[keys[i]])) return data[keys[i]];
    }
    return [];
  }
  function userName(id) {
    var u = H.userById(id);
    return u ? u.displayName : String(id || '');
  }
  function channelName(id) {
    var c = H.channelById(id);
    return c ? '#' + c.name : String(id || '');
  }
  function roomLabel() { return H.roomName(state.room) || 'this room'; }
  function btn(label, attrs, primary) {
    return '<button type="button" class="' +
      (primary ? 'btn-primary' : 'btn-secondary') + ' small-btn" ' +
      (attrs || '') + '>' + esc(label) + '</button>';
  }
  function row(title, sub, actions) {
    return '<div class="list-row"><div class="list-row-main">' +
      '<div class="list-row-title">' + esc(title) + '</div>' +
      (sub ? '<div class="list-row-sub">' + esc(sub) + '</div>' : '') +
      '</div><div class="mem-row-actions">' + (actions || '') + '</div></div>';
  }
  function showOnce(box, label, value) {
    var div = document.createElement('div');
    div.className = 'mem-token';
    div.innerHTML = '<b>' + esc(label) + '</b>' +
      '<input readonly value="' + esc(value) + '">' + btn('Copy', 'data-mem-copy="1"');
    div.querySelector('[data-mem-copy]').onclick = function () { H.copyText(value); };
    box.insertBefore(div, box.firstChild);
    return div;
  }
  function insertComposer(text, replaceAll) {
    var input = $('composer-input');
    if (!input) return;
    if (replaceAll || !input.value.trim()) input.value = text;
    else input.value = input.value.replace(/\s*$/, ' ') + text;
    H.closeOverlays();
    input.focus();
    input.dispatchEvent(new Event('input'));
    if (H.autoGrow) H.autoGrow(input);
    if (H.refreshComposer) H.refreshComposer();
  }
  // Try a few route shapes. Only a 404 or 405 moves to the next shape,
  // so a real answer or a real error is never sent twice.
  async function apiTry(calls) {
    var lastErr = null;
    for (var i = 0; i < calls.length; i++) {
      try {
        return await H.api(calls[i][0], calls[i][1] || {});
      } catch (err) {
        lastErr = err;
        if (!err || (err.status !== 404 && err.status !== 405)) throw err;
      }
    }
    throw lastErr || new Error('Not available on this server.');
  }
  function download(path, filename) {
    return fetch(path, { credentials: 'same-origin' }).then(function (res) {
      if (!res.ok) throw new Error('Download failed (' + res.status + ').');
      return res.blob();
    }).then(function (blob) { saveBlob(blob, filename); });
  }
  function saveBlob(blob, filename) {
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
  }
  async function downloadTry(paths, filename) {
    var lastErr = null;
    for (var i = 0; i < paths.length; i++) {
      try { await download(paths[i], filename); return; }
      catch (err) {
        lastErr = err;
        if (!/\(404\)|\(405\)/.test(String(err && err.message))) throw err;
      }
    }
    throw lastErr || new Error('Download failed.');
  }

  // ---- Device identity kept on this device. No secrets here. ----
  function newDeviceId() {
    if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
    var bytes = new Uint8Array(16);
    if (window.crypto && crypto.getRandomValues) crypto.getRandomValues(bytes);
    else for (var i = 0; i < 16; i++) bytes[i] = Math.floor(Math.random() * 256);
    return Array.from(bytes).map(function (b) {
      return ('0' + b.toString(16)).slice(-2);
    }).join('');
  }
  function guessDeviceName() {
    var ua = navigator.userAgent || '';
    var os = /iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) ? 'iPad' :
      /Android/.test(ua) ? 'Android' : /Windows/.test(ua) ? 'Windows' :
      /Macintosh|Mac OS/.test(ua) ? 'Mac' : /Linux/.test(ua) ? 'Linux' : 'This device';
    var browser = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' :
      /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' :
      /Safari\//.test(ua) ? 'Safari' : 'browser';
    return os + ' ' + browser;
  }
  var deviceId = lsGet('hacko-device-id', '');
  if (!deviceId || typeof deviceId !== 'string') {
    deviceId = newDeviceId();
    lsSet('hacko-device-id', deviceId);
  }
  var deviceName = lsGet('hacko-device-name', '') || guessDeviceName();
  var rememberPref = lsGet('hacko-remember', true) !== false;

  // Inject remember and device fields into login and signup bodies.
  var rawApi = H.api;
  H.api = function (path, options) {
    var opts = Object.assign({}, options || {});
    if ((path === '/api/login' || path === '/api/signup') &&
        opts.body && typeof opts.body === 'object') {
      var rememberEl = $('auth-remember');
      var nameEl = $('auth-device-name');
      var name = (nameEl && nameEl.value.trim()) || deviceName;
      deviceName = name;
      lsSet('hacko-device-name', name);
      rememberPref = rememberEl ? !!rememberEl.checked : rememberPref;
      lsSet('hacko-remember', rememberPref);
      opts.body = Object.assign({}, opts.body, {
        remember: rememberPref,
        deviceId: deviceId,
        deviceName: name
      });
    }
    return rawApi(path, opts);
  };

  // ---- extras store ----
  function extras(kind, room) {
    var path = '/api/extras?kind=' + encodeURIComponent(kind);
    if (room) path += '&room=' + encodeURIComponent(room);
    return H.api(path).then(function (d) { return arr(d.items); });
  }
  function createExtra(kind, room, targetId, data) {
    var body = { kind: kind, data: data || {} };
    if (room) body.room = room;
    if (targetId) body.targetId = targetId;
    return H.api('/api/extras', { method: 'POST', body: body });
  }
  function patchExtra(id, data) {
    return H.api('/api/extras/' + encodeURIComponent(id),
      { method: 'PATCH', body: { data: data } });
  }
  function deleteExtra(id) {
    return H.api('/api/extras/' + encodeURIComponent(id), { method: 'DELETE' });
  }

  // ---- Generic form fields ----
  function userOptions(selected) {
    return state.users.map(function (u) {
      return '<option value="' + esc(u.id) + '"' +
        (u.id === selected ? ' selected' : '') + '>' + esc(u.displayName) +
        ' (@' + esc(u.username) + ')</option>';
    }).join('');
  }
  function channelOptions(selected) {
    return state.channels.map(function (c) {
      return '<option value="' + esc(c.id) + '"' +
        (c.id === selected ? ' selected' : '') + '>#' + esc(c.name) + '</option>';
    }).join('');
  }
  var fieldSeq = 0;
  function fieldHtml(prefix, f, value) {
    var id = prefix + f.k;
    var wide = f.wide || f.type === 'area' || f.type === 'users';
    var open = '<label' + (wide ? ' class="mem-wide"' : '') + '>' + esc(f.label) + ' ';
    if (f.type === 'area') {
      return open + '<textarea id="' + esc(id) + '" rows="' + (f.rows || 3) +
        '" placeholder="' + esc(f.ph || '') + '">' + esc(value || '') +
        '</textarea></label>';
    }
    if (f.type === 'select') {
      return open + '<select id="' + esc(id) + '">' + arr(f.options).map(function (o) {
        var v = Array.isArray(o) ? o[0] : o;
        var l = Array.isArray(o) ? o[1] : o;
        return '<option value="' + esc(v) + '"' +
          (String(v) === String(value == null ? '' : value) ? ' selected' : '') +
          '>' + esc(l) + '</option>';
      }).join('') + '</select></label>';
    }
    if (f.type === 'check') {
      return '<label class="check-row"><input type="checkbox" id="' + esc(id) + '"' +
        (value ? ' checked' : '') + '> ' + esc(f.label) + '</label>';
    }
    if (f.type === 'user') {
      return open + '<select id="' + esc(id) + '">' +
        (f.optional ? '<option value="">Nobody</option>' : '') +
        userOptions(value) + '</select></label>';
    }
    if (f.type === 'channel') {
      return open + '<select id="' + esc(id) + '">' +
        (f.optional ? '<option value="">None</option>' : '') +
        channelOptions(value) + '</select></label>';
    }
    if (f.type === 'users') {
      var picked = arr(value);
      return '<div class="mem-wide"><div class="field-label">' + esc(f.label) +
        '</div><div class="mem-checks" id="' + esc(id) + '">' +
        state.users.map(function (u) {
          return '<label class="check-row"><input type="checkbox" value="' +
            esc(u.id) + '" id="' + esc(id + '-' + u.id) + '"' +
            (picked.indexOf(u.id) >= 0 ? ' checked' : '') +
            '> ' + esc(u.displayName) + ' (@' + esc(u.username) + ')</label>';
        }).join('') + '</div></div>';
    }
    var type = f.type || 'text';
    var extra = '';
    if (f.min != null) extra += ' min="' + esc(f.min) + '"';
    if (f.max != null) extra += ' max="' + esc(f.max) + '"';
    if (f.step != null) extra += ' step="' + esc(f.step) + '"';
    if (f.list) extra += ' list="' + esc(prefix + f.k + '-list') + '"';
    var list = f.list ? '<datalist id="' + esc(prefix + f.k + '-list') + '">' +
      arr(f.list).map(function (o) {
        return '<option value="' + esc(o) + '"></option>';
      }).join('') + '</datalist>' : '';
    return open + '<input id="' + esc(id) + '" type="' + esc(type) + '"' + extra +
      ' placeholder="' + esc(f.ph || '') + '" value="' +
      esc(value == null ? '' : value) + '">' + list + '</label>';
  }
  function readField(box, prefix, f) {
    var el = box.querySelector('#' + CSS.escape(prefix + f.k));
    if (!el) return '';
    if (f.type === 'check') return !!el.checked;
    if (f.type === 'users') {
      return Array.from(el.querySelectorAll('input:checked')).map(function (i) {
        return i.value;
      });
    }
    var v = el.value && el.value.trim ? el.value.trim() : el.value;
    if (f.type === 'number') return v === '' ? '' : Number(v);
    return v;
  }
  function setField(box, prefix, f, value) {
    var el = box.querySelector('#' + CSS.escape(prefix + f.k));
    if (!el) return;
    if (f.type === 'check') el.checked = !!value;
    else if (f.type === 'users') {
      el.querySelectorAll('input').forEach(function (i) {
        i.checked = arr(value).indexOf(i.value) >= 0;
      });
    } else el.value = value == null ? '' : value;
  }

  // Generic list and form block backed by one extras kind.
  // cfg: kind, note, fields, roomMode none|current|pick, listRoom,
  // titleKeys, sub(item,data), actions [{label,fn(item,draw,box)}],
  // defaults, prepare(data,box), afterDraw(box,items,draw), createLabel,
  // deleteLabel, emptyText, filter(item), onCreated(resp,box,draw)
  function extrasBlock(box, cfg) {
    var prefix = 'mem-f' + (++fieldSeq) + '-';
    var editing = null;
    var roomMode = cfg.roomMode || 'none';
    function roomValue() {
      if (cfg.roomValue) return cfg.roomValue;
      if (roomMode === 'current') return state.room || null;
      if (roomMode === 'pick') {
        var sel = box.querySelector('#' + prefix + 'room');
        return sel ? sel.value : null;
      }
      return null;
    }
    function listRoom() {
      if (cfg.listRoom !== undefined) return cfg.listRoom;
      if (roomMode === 'current') return state.room || null;
      return null;
    }
    function titleFor(item) {
      var d = dataOf(item);
      var keys = cfg.titleKeys ||
        ['name', 'title', 'label', 'text', 'handle', 'q', 'question', 'url'];
      for (var i = 0; i < keys.length; i++) {
        if (d[keys[i]]) return String(d[keys[i]]);
      }
      return cfg.itemLabel || cfg.kind;
    }
    function subFor(item) {
      var d = dataOf(item);
      if (cfg.sub) return cfg.sub(item, d);
      var bits = [];
      (cfg.fields || []).forEach(function (f) {
        if (/secret|token|password|dataUrl|audio|image/i.test(f.k)) return;
        var v = d[f.k];
        if (v === '' || v == null || v === false) return;
        if (Array.isArray(v)) {
          if (v.length) bits.push(f.label + ': ' + v.map(userName).join(', '));
        } else if (f.type === 'user') bits.push(f.label + ': ' + userName(v));
        else if (f.type === 'channel') bits.push(f.label + ': ' + channelName(v));
        else if (f.type === 'check') bits.push(f.label);
        else bits.push(f.label + ': ' + String(v).slice(0, 120));
      });
      if (item.room) bits.push(H.roomName(item.room));
      if (item.created) bits.push(when(item.created));
      return bits.join(' - ');
    }
    async function draw() {
      var items = [];
      try { items = await extras(cfg.kind, listRoom()); }
      catch (err) {
        box.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        return;
      }
      if (cfg.filter) items = items.filter(cfg.filter);
      if (cfg.sort) items = items.slice().sort(cfg.sort);
      // cfg.canWrite may be a boolean or a function checked each draw.
      var canWrite = cfg.canWrite === undefined ? true
        : typeof cfg.canWrite === 'function' ? !!cfg.canWrite()
        : !!cfg.canWrite;
      var formFields = (cfg.fields || []).map(function (f) {
        return fieldHtml(prefix, f, (cfg.defaults || {})[f.k]);
      }).join('');
      var formHtml = (cfg.noForm || !canWrite) ? '' :
        '<div class="panel-section"><div class="field-label" id="' + prefix +
        'form-title">' + esc(cfg.createLabel || 'Add') + '</div>' +
        (roomMode === 'pick'
          ? '<label>Channel <select id="' + prefix + 'room">' +
            channelOptions(state.roomKind === 'channel' ? state.room : '') +
            '</select></label>'
          : '') +
        '<div class="mem-form-grid">' + formFields + '</div>' +
        '<div class="mem-actions">' +
        btn(cfg.createLabel || 'Add', 'id="' + prefix + 'save"', true) +
        btn('Clear', 'id="' + prefix + 'clear" style="display:none"') +
        '</div></div>';
      box.innerHTML =
        (cfg.heading ? '<div class="field-label">' + esc(cfg.heading) + '</div>' : '') +
        (cfg.note ? note(cfg.note) : '') +
        (roomMode === 'current' ? note('Room: ' + roomLabel()) : '') +
        formHtml +
        '<div>' + (items.length ? items.map(function (item) {
          var acts = '';
          (cfg.actions || []).forEach(function (a, i) {
            acts += btn(a.label, 'data-mem-act="' + i + '" data-mem-id="' +
              esc(item.id) + '"');
          });
          if (canWrite && !cfg.noEdit) {
            acts += btn('Edit', 'data-mem-edit="' + esc(item.id) + '"');
          }
          if (canWrite && !cfg.noDelete) {
            acts += btn(cfg.deleteLabel || 'Delete',
              'data-mem-del="' + esc(item.id) + '"');
          }
          return row(titleFor(item), subFor(item), acts);
        }).join('') : empty(cfg.emptyText || 'Nothing here yet.')) + '</div>';
      box.querySelectorAll('[data-mem-del]').forEach(function (b) {
        b.onclick = async function () {
          try { await deleteExtra(b.dataset.memDel); H.toast('Deleted'); draw(); }
          catch (err) { fail(err); }
        };
      });
      box.querySelectorAll('[data-mem-edit]').forEach(function (b) {
        b.onclick = function () {
          var item = items.find(function (i) { return i.id === b.dataset.memEdit; });
          if (!item) return;
          editing = item;
          var d = dataOf(item);
          (cfg.fields || []).forEach(function (f) { setField(box, prefix, f, d[f.k]); });
          var t = box.querySelector('#' + prefix + 'form-title');
          var s = box.querySelector('#' + prefix + 'save');
          var c = box.querySelector('#' + prefix + 'clear');
          if (t) t.textContent = 'Edit';
          if (s) { s.textContent = 'Save changes'; s.scrollIntoView({ block: 'nearest' }); }
          if (c) c.style.display = '';
        };
      });
      box.querySelectorAll('[data-mem-act]').forEach(function (b) {
        b.onclick = function () {
          var item = items.find(function (i) { return i.id === b.dataset.memId; });
          var act = (cfg.actions || [])[Number(b.dataset.memAct)];
          if (item && act) act.fn(item, draw, box);
        };
      });
      var clearBtn = box.querySelector('#' + prefix + 'clear');
      if (clearBtn) clearBtn.onclick = function () { editing = null; draw(); };
      var saveBtn = box.querySelector('#' + prefix + 'save');
      if (saveBtn) saveBtn.onclick = async function () {
        var data = Object.assign({}, cfg.defaults || {});
        var targetId = null;
        var missing = '';
        (cfg.fields || []).forEach(function (f) {
          var v = readField(box, prefix, f);
          if (f.req && (v === '' || (Array.isArray(v) && !v.length))) missing = f.label;
          if (f.target) targetId = v || null;
          else data[f.k] = v;
        });
        if (missing) { H.toast('Fill in ' + missing + '.'); return; }
        if (cfg.prepare) {
          var prep = cfg.prepare(data, box, prefix);
          if (prep === false) return;
          if (prep) data = prep;
        }
        try {
          if (editing) {
            await patchExtra(editing.id, Object.assign({}, dataOf(editing), data));
            H.toast('Saved');
            editing = null;
            draw();
          } else {
            var resp = await createExtra(cfg.kind, roomValue(), targetId, data);
            H.toast('Saved');
            announce('Saved');
            await draw();
            var token = resp && (resp.inviteToken || resp.apiToken || resp.token);
            if (token && cfg.showToken) {
              showOnce(box, cfg.onceLabel || 'Copy this now. It is shown once.',
                cfg.onceValue ? cfg.onceValue(token, resp) : token);
            }
            if (cfg.onCreated) cfg.onCreated(resp, box, draw);
          }
        } catch (err) { fail(err); }
      };
      if (cfg.afterDraw) cfg.afterDraw(box, items, draw, prefix);
    }
    box.innerHTML = '<p class="panel-note">Loading...</p>';
    draw();
    return draw;
  }
  function section(box, id) {
    var div = document.createElement('div');
    div.className = 'panel-section';
    if (id) div.id = id;
    box.appendChild(div);
    return div;
  }
  function openMem(title, render) {
    var body = H.openPanel(title,
      '<button type="button" class="mem-back" id="mem-back">Back to tools</button>' +
      '<div id="mem-content"><p class="panel-note">Loading...</p></div>');
    body.querySelector('#mem-back').onclick = function () { openHub(); };
    var box = body.querySelector('#mem-content');
    try {
      var out = render(box, body);
      if (out && out.catch) {
        out.catch(function (err) {
          box.innerHTML = '<p class="panel-error">' +
            esc((err && err.message) || err) + '</p>';
        });
      }
    } catch (err) {
      box.innerHTML = '<p class="panel-error">' +
        esc((err && err.message) || err) + '</p>';
    }
    return body;
  }
  function tabsHtml(tabs, active) {
    return '<div class="mem-tabs">' + tabs.map(function (t) {
      return '<button type="button" class="mem-tab' +
        (t[0] === active ? ' active' : '') + '" data-mem-tab="' + esc(t[0]) +
        '">' + esc(t[1]) + '</button>';
    }).join('') + '</div>';
  }
  function wireTabs(box, fn) {
    box.querySelectorAll('[data-mem-tab]').forEach(function (b) {
      b.onclick = function () { fn(b.dataset.memTab); };
    });
  }

  // ---- Accounts ----
  function csrfForAccount(id) {
    var name = 'hacko_csrf_' + id;
    var parts = document.cookie.split(';');
    for (var i = 0; i < parts.length; i++) {
      var p = parts[i].trim();
      if (p.indexOf(name + '=') === 0) return decodeURIComponent(p.slice(name.length + 1));
    }
    return '';
  }
  function accountId(a) { return a && (a.id || a.userId || a.accountId || ''); }
  function accountLabel(a) {
    return (a && (a.displayName || a.name || a.username)) || 'Account';
  }
  async function fetchAccounts() {
    var data = await apiTry([
      ['/api/auth/accounts'],
      ['/api/accounts'],
      ['/api/auth/recent-accounts']
    ]);
    return listFrom(data, ['accounts', 'items', 'recent', 'users']);
  }
  async function switchAccount(id) {
    var headers = {};
    var token = csrfForAccount(id);
    if (token) headers['X-CSRF-Token'] = token;
    var body = { id: id, userId: id, accountId: id, remember: true,
      deviceId: deviceId, deviceName: deviceName };
    var data = await apiTry([
      ['/api/auth/accounts/switch', { method: 'POST', body: body, headers: headers }],
      ['/api/auth/switch', { method: 'POST', body: body, headers: headers }],
      ['/api/accounts/switch', { method: 'POST', body: body, headers: headers }]
    ]);
    if (data && (data.me || data.users)) {
      H.applyState(data);
      if (H.showApp) H.showApp();
      H.closeOverlays();
      H.toast('Switched to ' + accountLabel(data.me || {}));
    } else {
      location.reload();
    }
    return data;
  }
  async function removeAccount(id) {
    var headers = {};
    var token = csrfForAccount(id);
    if (token) headers['X-CSRF-Token'] = token;
    var body = { id: id, userId: id, accountId: id };
    await apiTry([
      ['/api/auth/accounts/remove', { method: 'POST', body: body, headers: headers }],
      ['/api/auth/accounts/' + encodeURIComponent(id), { method: 'DELETE', headers: headers }],
      ['/api/accounts/remove', { method: 'POST', body: body, headers: headers }]
    ]);
  }
  async function signOutAll() {
    if (H.clearLocalAccountData) H.clearLocalAccountData();
    await apiTry([
      ['/api/auth/signout-all', { method: 'POST', body: {} }],
      ['/api/auth/accounts/signout-all', { method: 'POST', body: {} }],
      ['/api/auth/logout-all', { method: 'POST', body: {} }]
    ]);
    location.reload();
  }
  async function addAnotherAccount() {
    // Log out of the current session only. Remembered cookies stay.
    if (H.clearLocalAccountData) H.clearLocalAccountData();
    try { await H.api('/api/logout', { method: 'POST', body: { keepRemembered: true } }); }
    catch (e) {}
    location.reload();
  }
  function accountRowHtml(a, currentId) {
    var id = accountId(a);
    var isCurrent = currentId && id === currentId;
    var sub = '@' + (a.username || '') +
      (a.email ? ' - ' + a.email : '') +
      (a.lastUsedAt || a.lastSeen ? ' - ' + when(a.lastUsedAt || a.lastSeen) : '') +
      (isCurrent ? ' - current' : '');
    return '<div class="mem-account" data-mem-account="' + esc(id) + '">' +
      H.avatarHtml(accountLabel(a), true, a, '') +
      '<span class="mem-account-main"><b>' + esc(accountLabel(a)) + '</b>' +
      '<span>' + esc(sub) + '</span></span>' +
      (isCurrent ? '' : btn('Switch', 'data-mem-switch="' + esc(id) + '"', true)) +
      '<button type="button" class="mem-remove" data-mem-remove="' + esc(id) +
      '" title="Forget this account on this device">Forget</button></div>';
  }
  function wireAccountRows(box, redraw) {
    box.querySelectorAll('[data-mem-switch]').forEach(function (b) {
      b.onclick = async function () {
        b.disabled = true;
        try { await switchAccount(b.dataset.memSwitch); }
        catch (err) { fail(err); b.disabled = false; }
      };
    });
    box.querySelectorAll('[data-mem-remove]').forEach(function (b) {
      b.onclick = async function () {
        if (!window.confirm('Forget this account on this device?')) return;
        try {
          await removeAccount(b.dataset.memRemove);
          H.toast('Forgotten on this device');
          if (redraw) redraw();
        } catch (err) { fail(err); }
      };
    });
  }
  async function drawRecentAccounts() {
    var wrap = $('recent-accounts-wrap');
    var box = $('recent-accounts');
    if (!wrap || !box) return;
    try {
      var accounts = await fetchAccounts();
      if (!accounts.length) { wrap.classList.add('hidden'); return; }
      wrap.classList.remove('hidden');
      box.innerHTML = accounts.map(function (a) {
        return accountRowHtml(a, state.me && state.me.id);
      }).join('');
      wireAccountRows(box, drawRecentAccounts);
    } catch (e) {
      wrap.classList.add('hidden');
    }
  }
  function openAccounts() {
    openMem('Accounts', async function (box) {
      box.innerHTML = note('Accounts remembered on this device. ' +
        'Switching does not need a password.') +
        '<div id="mem-accounts"><p class="panel-note">Loading...</p></div>' +
        '<div class="mem-actions">' +
        btn('Add another account', 'id="mem-add-account"', true) +
        btn('Sign out everywhere', 'id="mem-signout-all"') +
        btn('Trusted devices', 'id="mem-open-devices"') +
        btn('Passkeys', 'id="mem-open-passkeys"') +
        '</div>' +
        '<div class="panel-section"><div class="field-label">This device</div>' +
        '<label>Device name <input id="mem-device-name" maxlength="60" value="' +
        esc(deviceName) + '"></label>' +
        '<label class="check-row"><input type="checkbox" id="mem-remember-pref"' +
        (rememberPref ? ' checked' : '') + '> Remember me by default</label>' +
        '<div class="mem-actions">' +
        btn('Save device settings', 'id="mem-save-device"', true) + '</div>' +
        note('Device id on this browser: ' + deviceId) + '</div>' +
        '<div id="mem-account-pref"></div>';
      box.querySelector('#mem-add-account').onclick = addAnotherAccount;
      box.querySelector('#mem-signout-all').onclick = async function () {
        if (!window.confirm('Sign out on every device?')) return;
        try { await signOutAll(); } catch (err) { fail(err); }
      };
      box.querySelector('#mem-open-devices').onclick = openDevices;
      box.querySelector('#mem-open-passkeys').onclick = openPasskeys;
      box.querySelector('#mem-save-device').onclick = function () {
        deviceName = box.querySelector('#mem-device-name').value.trim() || deviceName;
        rememberPref = box.querySelector('#mem-remember-pref').checked;
        lsSet('hacko-device-name', deviceName);
        lsSet('hacko-remember', rememberPref);
        var authName = $('auth-device-name');
        if (authName) authName.value = deviceName;
        var authRemember = $('auth-remember');
        if (authRemember) authRemember.checked = rememberPref;
        H.toast('Saved');
      };
      extrasBlock(box.querySelector('#mem-account-pref'), {
        kind: 'account_memory_pref', heading: 'Account memory',
        note: 'How long this device remembers accounts.',
        fields: [
          { k: 'name', label: 'Name', req: true, ph: 'Default' },
          { k: 'rememberDays', label: 'Remember for days', type: 'number', min: 1, max: 365 },
          { k: 'askBeforeSwitch', label: 'Ask before switching', type: 'check' },
          { k: 'showRecentOnLogin', label: 'Show recent accounts on login', type: 'check' }
        ],
        defaults: { name: 'Default', rememberDays: 30, showRecentOnLogin: true }
      });
      var list = box.querySelector('#mem-accounts');
      try {
        var accounts = await fetchAccounts();
        list.innerHTML = accounts.length
          ? accounts.map(function (a) {
              return accountRowHtml(a, state.me && state.me.id);
            }).join('')
          : empty('No remembered accounts yet. Tick remember me when you log in.');
        wireAccountRows(list, openAccounts);
      } catch (err) {
        list.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
      }
    });
  }

  // ---- Trusted devices ----
  function openDevices() {
    openMem('Trusted devices', async function (box) {
      box.innerHTML = note('Devices signed in to your account. ' +
        'Remove any you do not know.') +
        '<div id="mem-devices"><p class="panel-note">Loading...</p></div>' +
        '<div class="panel-section"><div class="field-label">This device</div>' +
        '<label>Name <input id="mem-dev-name" maxlength="60" value="' +
        esc(deviceName) + '"></label>' +
        '<div class="mem-actions">' +
        btn('Register this device', 'id="mem-dev-register"', true) +
        btn('Sign out everywhere', 'id="mem-dev-signout-all"') + '</div></div>';
      async function draw() {
        var list = box.querySelector('#mem-devices');
        try {
          var data = await apiTry([
            ['/api/auth/devices'], ['/api/devices'], ['/api/me/devices']
          ]);
          var devices = listFrom(data, ['devices', 'items', 'sessions']);
          list.innerHTML = devices.length ? devices.map(function (d) {
            var id = d.id || d.deviceId || '';
            var mine = id === deviceId || d.current;
            var sub = [d.platform || d.os || '', d.ip || '',
              d.lastSeenAt || d.lastSeen ? 'last seen ' + when(d.lastSeenAt || d.lastSeen) : '',
              d.remember ? 'remembered' : '', mine ? 'this device' : '']
              .filter(Boolean).join(' - ');
            return row(d.name || d.deviceName || 'Device', sub,
              btn('Rename', 'data-mem-dev-rename="' + esc(id) + '"') +
              btn('Remove', 'data-mem-dev-del="' + esc(id) + '"'));
          }).join('') : empty('No devices listed yet.');
          list.querySelectorAll('[data-mem-dev-del]').forEach(function (b) {
            b.onclick = async function () {
              if (!window.confirm('Remove this device? It will need to log in again.')) return;
              try {
                await apiTry([
                  ['/api/auth/devices/' + encodeURIComponent(b.dataset.memDevDel),
                    { method: 'DELETE' }],
                  ['/api/auth/devices/remove', { method: 'POST',
                    body: { id: b.dataset.memDevDel, deviceId: b.dataset.memDevDel } }],
                  ['/api/devices/' + encodeURIComponent(b.dataset.memDevDel),
                    { method: 'DELETE' }]
                ]);
                H.toast('Device removed');
                draw();
              } catch (err) { fail(err); }
            };
          });
          list.querySelectorAll('[data-mem-dev-rename]').forEach(function (b) {
            b.onclick = async function () {
              var name = window.prompt('Device name', '');
              if (!name) return;
              try {
                await apiTry([
                  ['/api/auth/devices/' + encodeURIComponent(b.dataset.memDevRename),
                    { method: 'PATCH', body: { name: name, deviceName: name } }],
                  ['/api/auth/devices/' + encodeURIComponent(b.dataset.memDevRename),
                    { method: 'PUT', body: { name: name, deviceName: name } }],
                  ['/api/devices/' + encodeURIComponent(b.dataset.memDevRename),
                    { method: 'PATCH', body: { name: name } }]
                ]);
                H.toast('Renamed');
                draw();
              } catch (err) { fail(err); }
            };
          });
        } catch (err) {
          list.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        }
      }
      box.querySelector('#mem-dev-register').onclick = async function () {
        var name = box.querySelector('#mem-dev-name').value.trim() || deviceName;
        deviceName = name;
        lsSet('hacko-device-name', name);
        try {
          await apiTry([
            ['/api/auth/devices', { method: 'POST',
              body: { deviceId: deviceId, deviceName: name, name: name } }],
            ['/api/devices', { method: 'POST',
              body: { deviceId: deviceId, deviceName: name, name: name } }]
          ]);
          H.toast('Device registered');
          draw();
        } catch (err) { fail(err); }
      };
      box.querySelector('#mem-dev-signout-all').onclick = async function () {
        if (!window.confirm('Sign out on every device?')) return;
        try { await signOutAll(); } catch (err) { fail(err); }
      };
      draw();
    });
  }

  // ---- Passkeys ----
  function b64urlToBuffer(value) {
    var s = String(value || '').replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }
  function bufferToB64url(buffer) {
    var bytes = new Uint8Array(buffer || new ArrayBuffer(0));
    var bin = '';
    bytes.forEach(function (b) { bin += String.fromCharCode(b); });
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function prepCreateOptions(raw) {
    var opts = Object.assign({}, (raw && (raw.publicKey || raw.options)) || raw || {});
    if (typeof opts.challenge === 'string') opts.challenge = b64urlToBuffer(opts.challenge);
    if (opts.user && typeof opts.user.id === 'string') {
      opts.user = Object.assign({}, opts.user, { id: b64urlToBuffer(opts.user.id) });
    }
    if (Array.isArray(opts.excludeCredentials)) {
      opts.excludeCredentials = opts.excludeCredentials.map(function (c) {
        return Object.assign({}, c, {
          id: typeof c.id === 'string' ? b64urlToBuffer(c.id) : c.id
        });
      });
    }
    return opts;
  }
  function prepGetOptions(raw) {
    var opts = Object.assign({}, (raw && (raw.publicKey || raw.options)) || raw || {});
    if (typeof opts.challenge === 'string') opts.challenge = b64urlToBuffer(opts.challenge);
    if (Array.isArray(opts.allowCredentials)) {
      opts.allowCredentials = opts.allowCredentials.map(function (c) {
        return Object.assign({}, c, {
          id: typeof c.id === 'string' ? b64urlToBuffer(c.id) : c.id
        });
      });
    }
    return opts;
  }
  function credentialJson(cred) {
    var r = cred.response || {};
    var out = {
      id: cred.id,
      rawId: bufferToB64url(cred.rawId),
      type: cred.type,
      response: {}
    };
    if (r.clientDataJSON) out.response.clientDataJSON = bufferToB64url(r.clientDataJSON);
    if (r.attestationObject) {
      out.response.attestationObject = bufferToB64url(r.attestationObject);
    }
    if (r.authenticatorData) {
      out.response.authenticatorData = bufferToB64url(r.authenticatorData);
    }
    if (r.signature) out.response.signature = bufferToB64url(r.signature);
    if (r.userHandle) out.response.userHandle = bufferToB64url(r.userHandle);
    if (cred.getClientExtensionResults) {
      out.clientExtensionResults = cred.getClientExtensionResults();
    }
    return out;
  }
  async function passkeyLogin(username) {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      throw new Error('Passkeys are not available in this browser.');
    }
    var body = { username: username || '', remember: rememberPref,
      deviceId: deviceId, deviceName: deviceName };
    var options = await apiTry([
      ['/api/auth/passkeys/login/options', { method: 'POST', body: body }],
      ['/api/auth/passkey/login/options', { method: 'POST', body: body }],
      ['/api/passkeys/login/options', { method: 'POST', body: body }]
    ]);
    var cred = await navigator.credentials.get({ publicKey: prepGetOptions(options) });
    if (!cred) throw new Error('No passkey was used.');
    var verifyBody = Object.assign({}, body, {
      credential: credentialJson(cred),
      response: credentialJson(cred)
    });
    if (options && (options.challengeId || options.id)) {
      verifyBody.challengeId = options.challengeId || options.id;
    }
    var data = await apiTry([
      ['/api/auth/passkeys/login/verify', { method: 'POST', body: verifyBody }],
      ['/api/auth/passkey/login/verify', { method: 'POST', body: verifyBody }],
      ['/api/passkeys/login/verify', { method: 'POST', body: verifyBody }]
    ]);
    if (data && (data.me || data.users)) {
      H.applyState(data);
      if (H.showApp) H.showApp();
      H.closeOverlays();
    } else location.reload();
  }
  function openPasskeys() {
    openMem('Passkeys', async function (box) {
      box.innerHTML = note('Passkeys let you log in with your face, ' +
        'fingerprint or device PIN.') +
        '<div id="mem-passkeys"><p class="panel-note">Loading...</p></div>' +
        '<label>Name for a new passkey <input id="mem-passkey-name" ' +
        'maxlength="60" value="' + esc(deviceName) + '"></label>' +
        '<label>Your password <input id="mem-passkey-password" ' +
        'type="password" autocomplete="current-password"></label>' +
        note('Password is needed to add or delete a passkey.') +
        '<div class="mem-actions">' +
        btn('Add a passkey', 'id="mem-passkey-add"', true) + '</div>';
      async function draw() {
        var list = box.querySelector('#mem-passkeys');
        try {
          var data = await apiTry([
            ['/api/auth/passkeys'], ['/api/auth/passkey/list'],
            ['/api/passkeys'], ['/api/me/passkeys']
          ]);
          var keys = listFrom(data, ['passkeys', 'items', 'credentials']);
          list.innerHTML = keys.length ? keys.map(function (k) {
            var id = k.id || k.credentialId || '';
            var sub = [k.createdAt || k.created ? 'added ' + when(k.createdAt || k.created) : '',
              k.lastUsedAt ? 'last used ' + when(k.lastUsedAt) : '',
              k.deviceType || ''].filter(Boolean).join(' - ');
            return row(k.name || k.label || 'Passkey', sub,
              btn('Delete', 'data-mem-passkey-del="' + esc(id) + '"'));
          }).join('') : empty('No passkeys yet.');
          list.querySelectorAll('[data-mem-passkey-del]').forEach(function (b) {
            b.onclick = async function () {
              if (!window.confirm('Delete this passkey?')) return;
              var pw = box.querySelector('#mem-passkey-password').value;
              if (!pw) { H.toast('Enter your password first.'); return; }
              try {
                await apiTry([
                  ['/api/auth/passkeys/' + encodeURIComponent(b.dataset.memPasskeyDel),
                    { method: 'DELETE', body: { password: pw } }],
                  ['/api/auth/passkeys/delete', { method: 'POST',
                    body: { id: b.dataset.memPasskeyDel, password: pw } }],
                  ['/api/passkeys/' + encodeURIComponent(b.dataset.memPasskeyDel),
                    { method: 'DELETE', body: { password: pw } }]
                ]);
                H.toast('Passkey deleted');
                draw();
              } catch (err) { fail(err); }
            };
          });
        } catch (err) {
          list.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        }
      }
      box.querySelector('#mem-passkey-add').onclick = async function () {
        if (!window.PublicKeyCredential || !navigator.credentials) {
          H.toast('Passkeys are not available in this browser.');
          return;
        }
        var name = box.querySelector('#mem-passkey-name').value.trim() || deviceName;
        var pw = box.querySelector('#mem-passkey-password').value;
        if (!pw) { H.toast('Enter your password first.'); return; }
        try {
          var options = await apiTry([
            ['/api/auth/passkeys/register/options', { method: 'POST', body: { name: name, password: pw } }],
            ['/api/auth/passkey/register/options', { method: 'POST', body: { name: name, password: pw } }],
            ['/api/passkeys/register/options', { method: 'POST', body: { name: name, password: pw } }]
          ]);
          var cred = await navigator.credentials.create({
            publicKey: prepCreateOptions(options)
          });
          if (!cred) throw new Error('No passkey was created.');
          var body = { name: name, credential: credentialJson(cred),
            response: credentialJson(cred) };
          if (options && (options.challengeId || options.id)) {
            body.challengeId = options.challengeId || options.id;
          }
          await apiTry([
            ['/api/auth/passkeys/register/verify', { method: 'POST', body: body }],
            ['/api/auth/passkey/register/verify', { method: 'POST', body: body }],
            ['/api/passkeys/register/verify', { method: 'POST', body: body }]
          ]);
          H.toast('Passkey added');
          draw();
        } catch (err) { fail(err); }
      };
      draw();
    });
  }

  // ---- Magic links ----
  async function requestMagic(identity) {
    var body = { username: identity, email: identity, identity: identity,
      remember: rememberPref, deviceId: deviceId, deviceName: deviceName };
    return apiTry([
      ['/api/auth/magic/request', { method: 'POST', body: body }],
      ['/api/auth/magic-link/request', { method: 'POST', body: body }],
      ['/api/auth/magic', { method: 'POST', body: body }]
    ]);
  }
  async function consumeMagic(token) {
    delete H.pendingMagic;
    var body = { token: token, magic: token, remember: rememberPref,
      deviceId: deviceId, deviceName: deviceName };
    var data = await apiTry([
      ['/api/auth/magic/consume', { method: 'POST', body: body }],
      ['/api/auth/magic-link/consume', { method: 'POST', body: body }],
      ['/api/auth/magic/verify', { method: 'POST', body: body }]
    ]);
    try {
      var params = new URLSearchParams(location.search);
      params.delete('magic');
      params.delete('magic_token');
      history.replaceState(null, '', location.pathname +
        (params.toString() ? '?' + params.toString() : ''));
    } catch (e) {}
    if (data && (data.me || data.users)) {
      H.applyState(data);
      if (H.showApp) H.showApp();
    } else location.reload();
  }
  function openMagic() {
    openMem('Magic links', async function (box) {
      box.innerHTML = note('Get a one time login link by email.') +
        '<label>Username or email <input id="mem-magic-id" autocomplete="username" ' +
        'value="' + esc(state.me ? (state.me.email || state.me.username) : '') +
        '"></label><div class="mem-actions">' +
        btn('Send magic link', 'id="mem-magic-send"', true) + '</div>' +
        '<div id="mem-magic-admin"></div>';
      box.querySelector('#mem-magic-send').onclick = async function () {
        var identity = box.querySelector('#mem-magic-id').value.trim();
        if (!identity) { H.toast('Add a username or email.'); return; }
        try {
          await requestMagic(identity);
          H.toast('If that account exists, a link is on its way.');
        } catch (err) { fail(err); }
      };
      if (!H.isAdmin()) return;
      var admin = box.querySelector('#mem-magic-admin');
      admin.innerHTML = '<div class="panel-section">' +
        '<div class="field-label">Admin magic links</div>' +
        '<label>Person <select id="mem-magic-user">' + userOptions('') +
        '</select></label><label>Note <input id="mem-magic-note" maxlength="120"></label>' +
        '<div class="mem-actions">' +
        btn('Create link', 'id="mem-magic-create"', true) +
        btn('Refresh list', 'id="mem-magic-refresh"') + '</div>' +
        '<div id="mem-magic-list"><p class="panel-note">Loading...</p></div></div>';
      async function drawAdmin() {
        var list = admin.querySelector('#mem-magic-list');
        try {
          var data = await apiTry([
            ['/api/admin/magic-links'], ['/api/admin/magic/links'],
            ['/api/auth/magic/admin']
          ]);
          var links = listFrom(data, ['links', 'items', 'magicLinks']);
          list.innerHTML = links.length ? links.map(function (l) {
            var id = l.id || '';
            var sub = [userName(l.userId || l.username || ''),
              l.expiresAt ? 'expires ' + when(l.expiresAt) : '',
              l.usedAt ? 'used ' + when(l.usedAt) : 'not used',
              l.note || ''].filter(Boolean).join(' - ');
            var url = l.url || (l.token ? location.origin + '/?magic=' + l.token : '');
            return row('Magic link', sub,
              (url ? btn('Copy', 'data-mem-magic-copy="' + esc(url) + '"') : '') +
              btn('Revoke', 'data-mem-magic-del="' + esc(id) + '"'));
          }).join('') : empty('No admin magic links.');
          list.querySelectorAll('[data-mem-magic-copy]').forEach(function (b) {
            b.onclick = function () { H.copyText(b.dataset.memMagicCopy); };
          });
          list.querySelectorAll('[data-mem-magic-del]').forEach(function (b) {
            b.onclick = async function () {
              try {
                await apiTry([
                  ['/api/admin/magic-links/' + encodeURIComponent(b.dataset.memMagicDel),
                    { method: 'DELETE' }],
                  ['/api/admin/magic-links/revoke', { method: 'POST',
                    body: { id: b.dataset.memMagicDel } }]
                ]);
                H.toast('Revoked');
                drawAdmin();
              } catch (err) { fail(err); }
            };
          });
        } catch (err) {
          list.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        }
      }
      admin.querySelector('#mem-magic-refresh').onclick = drawAdmin;
      admin.querySelector('#mem-magic-create').onclick = async function () {
        var userId = admin.querySelector('#mem-magic-user').value;
        var noteText = admin.querySelector('#mem-magic-note').value.trim();
        try {
          var data = await apiTry([
            ['/api/admin/magic-links', { method: 'POST',
              body: { userId: userId, note: noteText } }],
            ['/api/admin/magic/links', { method: 'POST',
              body: { userId: userId, note: noteText } }]
          ]);
          var link = (data && (data.link || data.magicLink)) || data || {};
          var url = link.url || data.url ||
            ((link.token || data.token)
              ? location.origin + '/?magic=' + (link.token || data.token) : '');
          if (url) showOnce(box, 'Copy this link now.', url);
          H.toast('Magic link created');
          drawAdmin();
        } catch (err) { fail(err); }
      };
      drawAdmin();
    });
  }

  // ---- QR or code login ----
  var qrTimer = null;
  function stopQrPoll() {
    if (qrTimer) { clearInterval(qrTimer); qrTimer = null; }
  }
  async function startQrLogin(area) {
    stopQrPoll();
    area.innerHTML = '<div class="mem-qr"><p class="mem-note">Starting...</p></div>';
    try {
      var body = { remember: rememberPref, deviceId: deviceId,
        deviceName: deviceName };
      var data = await apiTry([
        ['/api/auth/qr/start', { method: 'POST', body: body }],
        ['/api/auth/qr', { method: 'POST', body: body }],
        ['/api/qr/start', { method: 'POST', body: body }]
      ]);
      var session = (data && (data.qr || data.session)) || data || {};
      var id = session.id || session.qrId || session.sessionId || '';
      var code = session.code || session.userCode || id;
      var claimToken = session.claimToken || session.token || '';
      var approveUrl = session.approveUrl || session.url ||
        (location.origin + '/?qr=' + encodeURIComponent(code));
      area.innerHTML = '<div class="mem-qr">' +
        '<p class="mem-note">On a device where you are logged in, open ' +
        'Memory and more, then Approve a login, and enter this code. ' +
        'Or open the link below there.</p>' +
        '<div class="mem-qr-code">' + esc(code) + '</div>' +
        '<p class="mem-note">' + esc(approveUrl) + '</p>' +
        '<div class="mem-actions" style="justify-content:center">' +
        btn('Copy link', 'id="mem-qr-copy"') +
        btn('Cancel', 'id="mem-qr-cancel"') + '</div>' +
        '<p class="mem-note" id="mem-qr-status">Waiting for approval...</p></div>';
      area.querySelector('#mem-qr-copy').onclick = function () {
        H.copyText(approveUrl);
      };
      area.querySelector('#mem-qr-cancel').onclick = function () {
        stopQrPoll();
        area.innerHTML = '';
      };
      var tries = 0;
      qrTimer = setInterval(async function () {
        tries++;
        if (tries > 120) {
          stopQrPoll();
          var st = area.querySelector('#mem-qr-status');
          if (st) st.textContent = 'This code expired. Start again.';
          return;
        }
        try {
          var statusData = await apiTry([
            ['/api/auth/qr/status?id=' + encodeURIComponent(id) +
              '&code=' + encodeURIComponent(code)],
            ['/api/auth/qr/' + encodeURIComponent(id) + '/status'],
            ['/api/auth/qr/status', { method: 'POST',
              body: { id: id, code: code } }]
          ]);
          var status = String((statusData && (statusData.status ||
            (statusData.qr && statusData.qr.status))) || '').toLowerCase();
          var statusEl = area.querySelector('#mem-qr-status');
          if (status === 'approved' || status === 'ready' ||
              (statusData && statusData.approved)) {
            stopQrPoll();
            if (statusEl) statusEl.textContent = 'Approved. Logging in...';
            var claimBody = { id: id, code: code, claimToken: claimToken,
              token: claimToken, remember: rememberPref,
              deviceId: deviceId, deviceName: deviceName };
            var claimed = await apiTry([
              ['/api/auth/qr/claim', { method: 'POST', body: claimBody }],
              ['/api/qr/claim', { method: 'POST', body: claimBody }]
            ]);
            if (claimed && (claimed.me || claimed.users)) {
              H.applyState(claimed);
              if (H.showApp) H.showApp();
            } else location.reload();
          } else if (status === 'denied' || status === 'rejected' ||
                     status === 'expired') {
            stopQrPoll();
            if (statusEl) {
              statusEl.textContent = status === 'expired'
                ? 'This code expired. Start again.'
                : 'That login was denied.';
            }
          }
        } catch (err) {
          // Keep waiting on a blip. A hard error shows after a few tries.
          if (tries > 5 && err && err.status && err.status !== 404) {
            stopQrPoll();
            var el = area.querySelector('#mem-qr-status');
            if (el) el.textContent = err.message;
          }
        }
      }, 2500);
    } catch (err) {
      area.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
    }
  }
  function openQrApprove(prefill) {
    openMem('Approve a login', function (box) {
      box.innerHTML = note('Enter the code shown on the other device. ' +
        'Only approve logins you started.') +
        '<label>Code <input id="mem-qr-code" autocomplete="one-time-code" ' +
        'autocapitalize="characters" spellcheck="false" value="' +
        esc(prefill || '') + '"></label>' +
        '<div class="mem-actions">' +
        btn('Approve', 'id="mem-qr-approve"', true) +
        btn('Deny', 'id="mem-qr-deny"') + '</div>' +
        '<p class="mem-note" id="mem-qr-approve-note"></p>';
      async function act(kind) {
        var code = box.querySelector('#mem-qr-code').value.trim();
        if (!code) { H.toast('Enter the code.'); return; }
        var body = { code: code, id: code };
        try {
          await apiTry([
            ['/api/auth/qr/' + kind, { method: 'POST', body: body }],
            ['/api/qr/' + kind, { method: 'POST', body: body }]
          ]);
          box.querySelector('#mem-qr-approve-note').textContent =
            kind === 'approve' ? 'Approved. The other device will log in.'
              : 'Denied.';
          H.toast(kind === 'approve' ? 'Login approved' : 'Login denied');
        } catch (err) { fail(err); }
      }
      box.querySelector('#mem-qr-approve').onclick = function () { act('approve'); };
      box.querySelector('#mem-qr-deny').onclick = function () { act('deny'); };
    });
  }

  // ---- Remembered servers ----
  function rememberedServers() {
    var list = lsGet('hacko-servers', []);
    return Array.isArray(list) ? list : [];
  }
  function saveServers(list) { lsSet('hacko-servers', list); }
  function openServers() {
    openMem('Servers', function (box) {
      function draw() {
        var list = rememberedServers();
        box.innerHTML = note('Other Hacko servers you use. ' +
          'Switching opens that server in this tab.') +
          row('This server', location.origin,
            btn('Copy link', 'data-mem-server-copy="' + esc(location.origin) + '"')) +
          (list.length ? list.map(function (s, i) {
            var current = s.url === location.origin;
            return row(s.name || s.url, s.url + (current ? ' - current' : ''),
              (current ? '' : btn('Open', 'data-mem-server-open="' + i + '"', true)) +
              btn('Remove', 'data-mem-server-del="' + i + '"'));
          }).join('') : empty('No other servers saved yet.')) +
          '<div class="panel-section"><div class="field-label">Add a server</div>' +
          '<label>Name <input id="mem-server-name" maxlength="60" placeholder="Work"></label>' +
          '<label>Address <input id="mem-server-url" inputmode="url" ' +
          'placeholder="https://hacko.example.com"></label>' +
          '<div class="mem-actions">' +
          btn('Add server', 'id="mem-server-add"', true) +
          btn('Save this server', 'id="mem-server-save-current"') +
          '</div></div><div id="mem-server-sync"></div>';
        box.querySelectorAll('[data-mem-server-copy]').forEach(function (b) {
          b.onclick = function () { H.copyText(b.dataset.memServerCopy); };
        });
        box.querySelectorAll('[data-mem-server-open]').forEach(function (b) {
          b.onclick = function () {
            var s = rememberedServers()[Number(b.dataset.memServerOpen)];
            if (s) location.href = s.url;
          };
        });
        box.querySelectorAll('[data-mem-server-del]').forEach(function (b) {
          b.onclick = function () {
            var next = rememberedServers();
            next.splice(Number(b.dataset.memServerDel), 1);
            saveServers(next);
            draw();
          };
        });
        box.querySelector('#mem-server-add').onclick = function () {
          var name = box.querySelector('#mem-server-name').value.trim();
          var raw = box.querySelector('#mem-server-url').value.trim();
          if (!raw) { H.toast('Add the server address.'); return; }
          if (!/^https?:\/\//i.test(raw)) raw = 'https://' + raw;
          var url;
          try { url = new URL(raw); } catch (e) {
            H.toast('That address does not look right.');
            return;
          }
          var list2 = rememberedServers().filter(function (s) {
            return s.url !== url.origin;
          });
          list2.push({ name: name || url.host, url: url.origin });
          saveServers(list2);
          createExtra('remembered_server', null, null,
            { name: name || url.host, url: url.origin }).catch(function () {});
          H.toast('Server saved');
          draw();
        };
        box.querySelector('#mem-server-save-current').onclick = function () {
          var list2 = rememberedServers().filter(function (s) {
            return s.url !== location.origin;
          });
          list2.push({ name: (state.workspace && state.workspace.name) || 'Hacko',
            url: location.origin });
          saveServers(list2);
          H.toast('Saved');
          draw();
        };
        extrasBlock(box.querySelector('#mem-server-sync'), {
          kind: 'remembered_server', heading: 'Synced servers',
          note: 'Servers saved to your account. Open one to switch.',
          fields: [
            { k: 'name', label: 'Name', req: true },
            { k: 'url', label: 'Address', req: true, ph: 'https://hacko.example.com' }
          ],
          actions: [{ label: 'Open', fn: function (item) {
            var url = dataOf(item).url || '';
            if (/^https?:\/\//i.test(url)) location.href = url;
            else H.toast('That address does not look right.');
          } }]
        });
      }
      draw();
    });
  }

  // ---- Recap, answers, writing help, translate ----
  function resultText(data) {
    if (!data) return '';
    if (typeof data === 'string') return data;
    var inner = data.result || data.recap || data.answer || data.output || data;
    if (typeof inner === 'string') return inner;
    var text = inner.text || inner.summary || inner.answer || inner.translation ||
      inner.rewrite || inner.content || '';
    var lines = arr(inner.highlights || inner.points || inner.bullets).map(function (p) {
      return '- ' + (typeof p === 'string' ? p : (p.text || p.title || ''));
    }).filter(function (p) { return p.length > 2; });
    if (lines.length) text += (text ? '\n' : '') + lines.join('\n');
    var cites = arr(inner.citations || inner.sources || data.citations);
    if (cites.length) {
      text += '\n\nSources:\n' + cites.map(function (c, i) {
        if (typeof c === 'string') return (i + 1) + '. ' + c;
        var who = c.author || userName(c.authorId) || '';
        var where = c.room ? H.roomName(c.room) : '';
        return (i + 1) + '. ' + [who, where, c.text || c.snippet || '']
          .filter(Boolean).join(' - ');
      }).join('\n');
    }
    return text || JSON.stringify(inner, null, 2);
  }
  function openRecap() {
    openMem('Recap', function (box) {
      box.innerHTML = note('A short recap of what you missed.') +
        '<div class="mem-form-grid">' +
        '<label>Scope <select id="mem-recap-scope">' +
        '<option value="unread">Unread</option>' +
        '<option value="room">This room</option>' +
        '<option value="workspace">Whole workspace</option>' +
        '<option value="mentions">Mentions of me</option></select></label>' +
        '<label>Since <select id="mem-recap-since">' +
        '<option value="last">Last visit</option>' +
        '<option value="today">Today</option>' +
        '<option value="week">This week</option></select></label></div>' +
        '<div class="mem-actions">' +
        btn('Make recap', 'id="mem-recap-run"', true) +
        btn('Copy recap', 'id="mem-recap-copy"') + '</div>' +
        '<div class="mem-result" id="mem-recap-out"></div>' +
        '<div id="mem-recap-pref"></div>';
      var lastText = '';
      box.querySelector('#mem-recap-run').onclick = async function () {
        var out = box.querySelector('#mem-recap-out');
        out.textContent = 'Working...';
        var body = {
          scope: box.querySelector('#mem-recap-scope').value,
          since: box.querySelector('#mem-recap-since').value,
          room: state.room
        };
        try {
          var data = await apiTry([
            ['/api/v2/recap', { method: 'POST', body: body }],
            ['/api/recap', { method: 'POST', body: body }],
            ['/api/ai/recap', { method: 'POST', body: body }]
          ]);
          lastText = resultText(data);
          out.textContent = lastText || 'Nothing to recap.';
          announce('Recap ready');
        } catch (err) { out.textContent = err.message; }
      };
      box.querySelector('#mem-recap-copy').onclick = function () {
        if (lastText) H.copyText(lastText);
        else H.toast('Make a recap first.');
      };
      extrasBlock(box.querySelector('#mem-recap-pref'), {
        kind: 'daily_recap_pref', heading: 'Daily recap',
        note: 'When you want a recap each day.',
        fields: [
          { k: 'name', label: 'Name', req: true, ph: 'Morning recap' },
          { k: 'time', label: 'Time', type: 'time' },
          { k: 'scope', label: 'Scope', type: 'select',
            options: [['unread', 'Unread'], ['mentions', 'Mentions'],
              ['workspace', 'Workspace']] },
          { k: 'enabled', label: 'On', type: 'check' }
        ],
        defaults: { enabled: true, time: '09:00' }
      });
    });
  }
  function openAnswer() {
    openMem('Search answers', function (box) {
      box.innerHTML = note('Ask a question. Answers cite the messages they use.') +
        '<label>Question <textarea id="mem-answer-q" rows="3" ' +
        'placeholder="What did we decide about launch?"></textarea></label>' +
        '<div class="mem-actions">' +
        btn('Ask', 'id="mem-answer-run"', true) +
        btn('Save answer', 'id="mem-answer-save"') + '</div>' +
        '<div class="mem-result" id="mem-answer-out"></div>' +
        '<div id="mem-answer-list"></div>';
      var last = { q: '', text: '' };
      box.querySelector('#mem-answer-run').onclick = async function () {
        var q = box.querySelector('#mem-answer-q').value.trim();
        if (!q) { H.toast('Ask a question first.'); return; }
        var out = box.querySelector('#mem-answer-out');
        out.textContent = 'Working...';
        try {
          var data = await apiTry([
            ['/api/v2/search/answer', { method: 'POST', body: { q: q, room: state.room } }],
            ['/api/v2/answer', { method: 'POST', body: { q: q, room: state.room } }],
            ['/api/search/answer', { method: 'POST', body: { q: q } }],
            ['/api/ai/answer', { method: 'POST', body: { q: q } }]
          ]);
          last = { q: q, text: resultText(data) };
          out.textContent = last.text || 'No answer found.';
        } catch (err) { out.textContent = err.message; }
      };
      box.querySelector('#mem-answer-save').onclick = async function () {
        if (!last.text) { H.toast('Ask a question first.'); return; }
        try {
          await createExtra('search_answer', state.room, null,
            { q: last.q, text: last.text, name: last.q });
          H.toast('Saved');
          drawSaved();
        } catch (err) { fail(err); }
      };
      function drawSaved() {
        extrasBlock(box.querySelector('#mem-answer-list'), {
          kind: 'search_answer', heading: 'Saved answers',
          fields: [
            { k: 'q', label: 'Question', req: true, wide: true },
            { k: 'text', label: 'Answer', type: 'area', rows: 4 }
          ],
          titleKeys: ['q', 'name'],
          actions: [{ label: 'Show', fn: function (item) {
            box.querySelector('#mem-answer-out').textContent = dataOf(item).text || '';
          } }]
        });
      }
      drawSaved();
    });
  }
  function openWriteHelp() {
    openMem('Writing help', function (box) {
      var draft = ($('composer-input') && $('composer-input').value) || '';
      box.innerHTML = note('Tidy up a draft before you send it.') +
        '<label>Draft <textarea id="mem-write-text" rows="5">' + esc(draft) +
        '</textarea></label>' +
        '<div class="mem-form-grid">' +
        '<label>Style <select id="mem-write-style">' +
        '<option value="clear">Clear</option><option value="short">Shorter</option>' +
        '<option value="friendly">Friendly</option><option value="formal">Formal</option>' +
        '<option value="fix">Fix spelling and grammar</option></select></label>' +
        '<label>Note <input id="mem-write-note" placeholder="Keep it casual"></label></div>' +
        '<div class="mem-actions">' +
        btn('Rewrite', 'id="mem-write-run"', true) +
        btn('Use in composer', 'id="mem-write-use"') +
        btn('Copy', 'id="mem-write-copy"') + '</div>' +
        '<div class="mem-result" id="mem-write-out"></div>';
      var lastText = '';
      box.querySelector('#mem-write-run').onclick = async function () {
        var text = box.querySelector('#mem-write-text').value.trim();
        if (!text) { H.toast('Write a draft first.'); return; }
        var out = box.querySelector('#mem-write-out');
        out.textContent = 'Working...';
        var body = { text: text,
          style: box.querySelector('#mem-write-style').value,
          note: box.querySelector('#mem-write-note').value.trim() };
        try {
          var data = await apiTry([
            ['/api/v2/write-help', { method: 'POST', body: body }],
            ['/api/v2/write', { method: 'POST', body: body }],
            ['/api/ai/write-help', { method: 'POST', body: body }],
            ['/api/write-help', { method: 'POST', body: body }]
          ]);
          lastText = resultText(data);
          out.textContent = lastText;
        } catch (err) { out.textContent = err.message; }
      };
      box.querySelector('#mem-write-use').onclick = function () {
        if (lastText) insertComposer(lastText, true);
        else H.toast('Rewrite first.');
      };
      box.querySelector('#mem-write-copy').onclick = function () {
        if (lastText) H.copyText(lastText);
        else H.toast('Rewrite first.');
      };
    });
  }
  function openTranslate() {
    openMem('Translate', function (box) {
      var draft = ($('composer-input') && $('composer-input').value) || '';
      var langs = ['English', 'Spanish', 'French', 'German', 'Italian',
        'Portuguese', 'Dutch', 'Japanese', 'Korean', 'Chinese', 'Hindi',
        'Arabic', 'Russian', 'Polish', 'Turkish', 'Vietnamese', 'Indonesian'];
      box.innerHTML = '<label>Text <textarea id="mem-tr-text" rows="4">' +
        esc(draft) + '</textarea></label>' +
        '<div class="mem-form-grid">' +
        '<label>From <select id="mem-tr-from"><option value="auto">Auto</option>' +
        langs.map(function (l) { return '<option>' + esc(l) + '</option>'; }).join('') +
        '</select></label>' +
        '<label>To <select id="mem-tr-to">' +
        langs.map(function (l) { return '<option>' + esc(l) + '</option>'; }).join('') +
        '</select></label></div>' +
        '<div class="mem-actions">' +
        btn('Translate', 'id="mem-tr-run"', true) +
        btn('Use in composer', 'id="mem-tr-use"') +
        btn('Copy', 'id="mem-tr-copy"') + '</div>' +
        '<div class="mem-result" id="mem-tr-out"></div>';
      var lastText = '';
      box.querySelector('#mem-tr-run').onclick = async function () {
        var text = box.querySelector('#mem-tr-text').value.trim();
        if (!text) { H.toast('Add some text first.'); return; }
        var out = box.querySelector('#mem-tr-out');
        out.textContent = 'Working...';
        var body = { text: text,
          from: box.querySelector('#mem-tr-from').value,
          to: box.querySelector('#mem-tr-to').value,
          target: box.querySelector('#mem-tr-to').value };
        try {
          var data = await apiTry([
            ['/api/v2/translate', { method: 'POST', body: body }],
            ['/api/translate', { method: 'POST', body: body }],
            ['/api/ai/translate', { method: 'POST', body: body }]
          ]);
          lastText = resultText(data);
          out.textContent = lastText;
        } catch (err) { out.textContent = err.message; }
      };
      box.querySelector('#mem-tr-use').onclick = function () {
        if (lastText) insertComposer(lastText, true);
        else H.toast('Translate first.');
      };
      box.querySelector('#mem-tr-copy').onclick = function () {
        if (lastText) H.copyText(lastText);
        else H.toast('Translate first.');
      };
    });
  }

  // ---- Search v2 ----
  function parseSearchOps(q) {
    var out = { q: q, from: '', inRoom: '', has: '', before: '', after: '' };
    var rest = [];
    String(q || '').split(/\s+/).forEach(function (word) {
      var m = word.match(/^(from|in|has|before|after):(.+)$/i);
      if (!m) { rest.push(word); return; }
      var key = m[1].toLowerCase();
      var value = m[2].replace(/^[@#]/, '');
      if (key === 'from') out.from = value;
      else if (key === 'in') out.inRoom = value;
      else if (key === 'has') out.has = value;
      else if (key === 'before') out.before = value;
      else if (key === 'after') out.after = value;
    });
    out.q = rest.join(' ');
    return out;
  }
  function openSearchV2() {
    openMem('Search', function (box) {
      var tab = 'messages';
      function draw() {
        box.innerHTML = tabsHtml(
          [['messages', 'Messages'], ['files', 'Files'],
           ['people', 'People'], ['channels', 'Channels']], tab) +
          '<label>Search <input id="mem-search-q" type="search" ' +
          'placeholder="words from:ana in:general has:link after:2026-01-01" ' +
          'list="mem-search-suggest"></label>' +
          '<datalist id="mem-search-suggest">' +
          state.users.map(function (u) {
            return '<option value="from:' + esc(u.username) + '"></option>';
          }).join('') +
          state.channels.map(function (c) {
            return '<option value="in:' + esc(c.name) + '"></option>';
          }).join('') +
          ['has:link', 'has:file', 'has:image', 'has:pin'].map(function (o) {
            return '<option value="' + esc(o) + '"></option>';
          }).join('') + '</datalist>' +
          '<div class="mem-form-grid">' +
          '<label>Sort <select id="mem-search-sort">' +
          '<option value="new">Newest first</option>' +
          '<option value="old">Oldest first</option>' +
          '<option value="relevant">Most relevant</option></select></label>' +
          '<label>Has <select id="mem-search-has">' +
          '<option value="">Anything</option><option value="link">Link</option>' +
          '<option value="file">File</option><option value="image">Image</option>' +
          '<option value="pin">Pinned</option></select></label></div>' +
          note('Tips: from:name, in:channel, has:link, before:2026-01-01, ' +
            'after:2026-01-01.') +
          '<div class="mem-actions">' +
          btn('Search', 'id="mem-search-run"', true) +
          btn('Ask for an answer', 'id="mem-search-answer"') + '</div>' +
          '<div id="mem-search-out"></div>';
        wireTabs(box, function (next) { tab = next; draw(); });
        box.querySelector('#mem-search-answer').onclick = openAnswer;
        var input = box.querySelector('#mem-search-q');
        input.focus();
        async function run() {
          var out = box.querySelector('#mem-search-out');
          var parsed = parseSearchOps(input.value.trim());
          var has = box.querySelector('#mem-search-has').value || parsed.has;
          var sort = box.querySelector('#mem-search-sort').value;
          if (tab === 'people') {
            var q = (parsed.q || input.value).toLowerCase();
            var people = state.users.filter(function (u) {
              return !q || u.username.toLowerCase().indexOf(q) >= 0 ||
                u.displayName.toLowerCase().indexOf(q) >= 0;
            });
            out.innerHTML = people.length ? people.map(function (u) {
              return row(u.displayName, '@' + u.username,
                btn('Message', 'data-mem-search-dm="' + esc(u.id) + '"'));
            }).join('') : empty('No people match.');
            out.querySelectorAll('[data-mem-search-dm]').forEach(function (b) {
              b.onclick = function () {
                H.closeOverlays();
                if (H.openRoom) {
                  H.openRoom(H.dmRoomId(b.dataset.memSearchDm), 'dm',
                    H.userById(b.dataset.memSearchDm));
                }
              };
            });
            return;
          }
          if (tab === 'channels') {
            var cq = (parsed.q || input.value).toLowerCase();
            var chans = state.channels.filter(function (c) {
              return !cq || c.name.toLowerCase().indexOf(cq) >= 0 ||
                String(c.topic || '').toLowerCase().indexOf(cq) >= 0;
            });
            out.innerHTML = chans.length ? chans.map(function (c) {
              return row('#' + c.name, c.topic || '',
                btn('Open', 'data-mem-search-room="' + esc(c.id) + '"'));
            }).join('') : empty('No channels match.');
            out.querySelectorAll('[data-mem-search-room]').forEach(function (b) {
              b.onclick = function () {
                H.closeOverlays();
                H.openRoom(b.dataset.memSearchRoom, 'channel');
              };
            });
            return;
          }
          out.innerHTML = '<p class="panel-note">Searching...</p>';
          var params = new URLSearchParams();
          params.set('q', parsed.q || input.value.trim());
          if (parsed.from) params.set('from', parsed.from);
          if (parsed.inRoom) params.set('in', parsed.inRoom);
          if (has) params.set('has', has);
          if (parsed.before) params.set('before', parsed.before);
          if (parsed.after) params.set('after', parsed.after);
          params.set('sort', sort);
          params.set('type', tab);
          try {
            var data = await apiTry([
              ['/api/v2/search?' + params.toString()],
              ['/api/search?' + params.toString()]
            ]);
            var results = listFrom(data,
              ['results', 'messages', 'files', 'items']);
            if (sort === 'new') {
              results = results.slice().sort(function (a, b) {
                return (b.ts || b.created || 0) - (a.ts || a.created || 0);
              });
            } else if (sort === 'old') {
              results = results.slice().sort(function (a, b) {
                return (a.ts || a.created || 0) - (b.ts || b.created || 0);
              });
            }
            out.innerHTML = results.length ? results.map(function (m) {
              var title = m.text || m.name || m.fileName || 'Result';
              var sub = [m.author || userName(m.authorId),
                m.room ? H.roomName(m.room) : '',
                m.ts || m.created ? when(m.ts || m.created) : '']
                .filter(Boolean).join(' - ');
              var acts = '';
              if (m.room) {
                acts += btn('Open', 'data-mem-search-open="' + esc(m.id || '') +
                  '" data-mem-search-room2="' + esc(m.room) +
                  '" data-mem-search-ts="' + esc(m.ts || '') + '"');
              }
              if (m.url && /^https?:\/\//i.test(m.url)) {
                acts += btn('Copy link', 'data-mem-search-copy="' + esc(m.url) + '"');
              }
              return row(title, sub, acts);
            }).join('') : empty('Nothing found.');
            out.querySelectorAll('[data-mem-search-open]').forEach(function (b) {
              b.onclick = function () {
                H.closeOverlays();
                if (H.gotoMessage) {
                  H.gotoMessage({ id: b.dataset.memSearchOpen,
                    room: b.dataset.memSearchRoom2,
                    ts: Number(b.dataset.memSearchTs) || 0 });
                } else H.openRoom(b.dataset.memSearchRoom2, 'channel');
              };
            });
            out.querySelectorAll('[data-mem-search-copy]').forEach(function (b) {
              b.onclick = function () { H.copyText(b.dataset.memSearchCopy); };
            });
          } catch (err) {
            out.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
          }
        }
        box.querySelector('#mem-search-run').onclick = run;
        input.addEventListener('keydown', function (e) {
          if (e.key === 'Enter') run();
        });
      }
      draw();
    });
  }

  // ---- Workflows v2 ----
  function openWorkflowsV2() {
    openMem('Workflows', function (box) {
      box.innerHTML = note('Build a small workflow, run it, and check past runs.') +
        '<div id="mem-wf-build"></div><div id="mem-wf-run"></div>' +
        '<div id="mem-wf-perm"></div>';
      extrasBlock(box.querySelector('#mem-wf-build'), {
        kind: 'workflow', heading: 'Workflows in ' + roomLabel(),
        roomMode: 'current',
        fields: [
          { k: 'name', label: 'Name', req: true, ph: 'Daily standup' },
          { k: 'trigger', label: 'Trigger', type: 'select',
            options: [['manual', 'Manual'], ['form', 'Form'],
              ['reaction', 'Reaction'], ['schedule', 'Schedule'],
              ['keyword', 'Keyword']] },
          { k: 'triggerValue', label: 'Trigger value',
            ph: 'Emoji, keyword or time' },
          { k: 'steps', label: 'Steps, one per line', type: 'area', rows: 4,
            ph: 'Post a message\nCreate a task' },
          { k: 'postText', label: 'Message to post', type: 'area', rows: 2 },
          { k: 'enabled', label: 'On', type: 'check' }
        ],
        defaults: { enabled: true },
        actions: [
          { label: 'Run', fn: async function (item, draw2) {
            try {
              var data = await apiTry([
                ['/api/v2/workflows/' + encodeURIComponent(item.id) + '/run',
                  { method: 'POST', body: { room: state.room } }],
                ['/api/workflows/' + encodeURIComponent(item.id) + '/run',
                  { method: 'POST', body: { room: state.room } }],
                ['/api/v2/workflows/run', { method: 'POST',
                  body: { id: item.id, workflowId: item.id, room: state.room } }]
              ]);
              H.toast(resultText(data) || 'Workflow ran');
              drawRuns();
            } catch (err) { fail(err); }
          } },
          { label: 'Trigger', fn: async function (item) {
            var value = window.prompt('Trigger value, like an emoji or keyword', '');
            if (value == null) return;
            try {
              await apiTry([
                ['/api/v2/workflows/' + encodeURIComponent(item.id) + '/trigger',
                  { method: 'POST', body: { value: value, room: state.room } }],
                ['/api/workflows/' + encodeURIComponent(item.id) + '/trigger',
                  { method: 'POST', body: { value: value, room: state.room } }],
                ['/api/v2/workflows/trigger', { method: 'POST',
                  body: { id: item.id, value: value, room: state.room } }]
              ]);
              H.toast('Triggered');
              drawRuns();
            } catch (err) { fail(err); }
          } }
        ]
      });
      function drawRuns() {
        extrasBlock(box.querySelector('#mem-wf-run'), {
          kind: 'workflow_run', heading: 'Run history', roomMode: 'current',
          fields: [
            { k: 'name', label: 'Workflow name', req: true },
            { k: 'status', label: 'Status', type: 'select',
              options: ['done', 'running', 'failed', 'queued'] },
            { k: 'detail', label: 'Detail', type: 'area', rows: 2 }
          ],
          actions: [{ label: 'Retry', fn: async function (item) {
            var d = dataOf(item);
            try {
              await apiTry([
                ['/api/v2/workflows/run', { method: 'POST',
                  body: { name: d.name, room: state.room, retryOf: item.id } }],
                ['/api/workflows/run', { method: 'POST',
                  body: { name: d.name, room: state.room } }]
              ]);
              H.toast('Run started');
            } catch (err) { fail(err); }
          } }]
        });
      }
      drawRuns();
      extrasBlock(box.querySelector('#mem-wf-perm'), {
        kind: 'workflow_permission', heading: 'Who can run workflows',
        roomMode: 'current',
        fields: [
          { k: 'name', label: 'Name', req: true, ph: 'Standup runners' },
          { k: 'people', label: 'People', type: 'users' },
          { k: 'canEdit', label: 'Can edit', type: 'check' },
          { k: 'canRun', label: 'Can run', type: 'check' }
        ],
        defaults: { canRun: true }
      });
    });
  }

  // ---- Canvas v2 ----
  function openCanvasV2() {
    openMem('Canvas', function (box) {
      box.innerHTML = note('Comments, versions, sharing and embeds for canvas docs.') +
        '<label>Canvas doc id <input id="mem-canvas-doc" ' +
        'placeholder="Doc id from the Canvas tool"></label>' +
        '<div id="mem-canvas-comments"></div><div id="mem-canvas-versions"></div>' +
        '<div id="mem-canvas-share"></div><div id="mem-canvas-embed"></div>';
      function docId() {
        return box.querySelector('#mem-canvas-doc').value.trim();
      }
      extrasBlock(box.querySelector('#mem-canvas-comments'), {
        kind: 'canvas_comment', heading: 'Comments', roomMode: 'current',
        fields: [
          { k: 'docId', label: 'Doc id', req: true },
          { k: 'text', label: 'Comment', type: 'area', rows: 2, req: true },
          { k: 'resolved', label: 'Resolved', type: 'check' }
        ],
        prepare: function (data) { if (!data.docId) data.docId = docId(); return data; },
        actions: [{ label: 'Resolve', fn: async function (item, draw2) {
          try {
            await patchExtra(item.id,
              Object.assign({}, dataOf(item), { resolved: true }));
            draw2();
          } catch (err) { fail(err); }
        } }]
      });
      extrasBlock(box.querySelector('#mem-canvas-versions'), {
        kind: 'canvas_version', heading: 'Versions', roomMode: 'current',
        fields: [
          { k: 'docId', label: 'Doc id', req: true },
          { k: 'name', label: 'Version name', req: true, ph: 'Before launch' },
          { k: 'text', label: 'Snapshot text', type: 'area', rows: 4 }
        ],
        prepare: function (data) { if (!data.docId) data.docId = docId(); return data; },
        actions: [{ label: 'Copy text', fn: function (item) {
          H.copyText(dataOf(item).text || '');
        } }]
      });
      extrasBlock(box.querySelector('#mem-canvas-share'), {
        kind: 'canvas_share', heading: 'Sharing', roomMode: 'current',
        fields: [
          { k: 'docId', label: 'Doc id', req: true },
          { k: 'people', label: 'People', type: 'users' },
          { k: 'access', label: 'Access', type: 'select',
            options: [['view', 'Can view'], ['comment', 'Can comment'],
              ['edit', 'Can edit']] },
          { k: 'anyoneWithLink', label: 'Anyone with the link', type: 'check' }
        ],
        prepare: function (data) { if (!data.docId) data.docId = docId(); return data; },
        actions: [{ label: 'Copy link', fn: function (item) {
          var d = dataOf(item);
          H.copyText(location.origin + '/?canvas=' +
            encodeURIComponent(d.docId || item.id));
        } }]
      });
      extrasBlock(box.querySelector('#mem-canvas-embed'), {
        kind: 'canvas_embed', heading: 'Embeds', roomMode: 'current',
        fields: [
          { k: 'docId', label: 'Doc id' },
          { k: 'name', label: 'Name', req: true },
          { k: 'url', label: 'Link', req: true, ph: 'https://example.com' },
          { k: 'kind2', label: 'Kind', type: 'select',
            options: ['link', 'video', 'sheet', 'doc', 'map'] }
        ],
        actions: [{ label: 'Open', fn: function (item) {
          var url = dataOf(item).url || '';
          if (/^https?:\/\//i.test(url)) window.open(url, '_blank', 'noopener');
          else H.toast('That link does not look right.');
        } }]
      });
    });
  }

  // ---- Lists v2 ----
  function openListsV2() {
    openMem('Lists', function (box) {
      box.innerHTML = note('Fields, views and automations for lists in ' +
        roomLabel() + '.') +
        '<div id="mem-list-items"></div><div id="mem-list-fields"></div>' +
        '<div id="mem-list-views"></div><div id="mem-list-auto"></div>';
      var itemsBox = box.querySelector('#mem-list-items');
      var viewState = { mode: 'table', filter: '', sort: 'title', group: 'status' };
      async function drawItems() {
        var items = [];
        try { items = await extras('list_item', state.room); }
        catch (err) {
          itemsBox.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
          return;
        }
        var rowsData = items.map(function (item) {
          var d = dataOf(item);
          return { id: item.id, title: d.title || d.name || 'Item',
            status: d.status || 'Open', owner: d.owner || d.assignee || '',
            due: d.due || '', priority: d.priority || '' };
        });
        var shown = rowsData.filter(function (r) {
          var q = viewState.filter.toLowerCase();
          return !q || (r.title + ' ' + r.status + ' ' + userName(r.owner))
            .toLowerCase().indexOf(q) >= 0;
        }).sort(function (a, b) {
          return String(a[viewState.sort] || '').localeCompare(
            String(b[viewState.sort] || ''));
        });
        var bodyHtml = '';
        if (viewState.mode === 'board') {
          var groups = {};
          shown.forEach(function (r) {
            var key = r[viewState.group] || 'None';
            if (viewState.group === 'owner') key = userName(key) || 'Nobody';
            (groups[key] = groups[key] || []).push(r);
          });
          bodyHtml = '<div class="mem-board">' + Object.keys(groups).map(function (g) {
            return '<div class="mem-col"><h4>' + esc(g) + '</h4>' +
              groups[g].map(function (r) {
                return '<div class="mem-card">' + esc(r.title) +
                  '<div class="mem-card-sub">' +
                  esc([userName(r.owner), r.due].filter(Boolean).join(' - ')) +
                  '</div></div>';
              }).join('') + '</div>';
          }).join('') + '</div>';
          if (!shown.length) bodyHtml = empty('No items match.');
        } else if (viewState.mode === 'calendar') {
          var byDue = shown.slice().sort(function (a, b) {
            return String(a.due || '9999').localeCompare(String(b.due || '9999'));
          });
          bodyHtml = byDue.length ? byDue.map(function (r) {
            return row(r.title, [r.due || 'No date', r.status,
              userName(r.owner)].filter(Boolean).join(' - '), '');
          }).join('') : empty('No items match.');
        } else {
          bodyHtml = '<div class="mem-table-wrap"><table class="mem-table">' +
            '<tr><th>Title</th><th>Status</th><th>Owner</th><th>Due</th>' +
            '<th>Priority</th></tr>' +
            shown.map(function (r) {
              return '<tr><td>' + esc(r.title) + '</td><td>' + esc(r.status) +
                '</td><td>' + esc(userName(r.owner)) + '</td><td>' + esc(r.due) +
                '</td><td>' + esc(r.priority) + '</td></tr>';
            }).join('') + '</table></div>';
          if (!shown.length) bodyHtml = empty('No items match.');
        }
        itemsBox.innerHTML = '<div class="field-label">Items</div>' +
          '<div class="mem-form-grid">' +
          '<label>View <select id="mem-list-mode">' +
          ['table', 'board', 'calendar'].map(function (m) {
            return '<option value="' + m + '"' +
              (viewState.mode === m ? ' selected' : '') + '>' + m + '</option>';
          }).join('') + '</select></label>' +
          '<label>Filter <input id="mem-list-filter" value="' +
          esc(viewState.filter) + '" placeholder="Filter items"></label>' +
          '<label>Sort by <select id="mem-list-sort">' +
          ['title', 'status', 'due', 'priority'].map(function (m) {
            return '<option value="' + m + '"' +
              (viewState.sort === m ? ' selected' : '') + '>' + m + '</option>';
          }).join('') + '</select></label>' +
          '<label>Group by <select id="mem-list-group">' +
          ['status', 'owner', 'priority'].map(function (m) {
            return '<option value="' + m + '"' +
              (viewState.group === m ? ' selected' : '') + '>' + m + '</option>';
          }).join('') + '</select></label></div>' + bodyHtml +
          '<div class="panel-section"><div class="field-label">Add item</div>' +
          '<div class="mem-form-grid">' +
          '<label>Title <input id="mem-list-title"></label>' +
          '<label>Status <select id="mem-list-status">' +
          '<option>Open</option><option>Doing</option><option>Done</option>' +
          '</select></label>' +
          '<label>Owner <select id="mem-list-owner"><option value="">Nobody</option>' +
          userOptions('') + '</select></label>' +
          '<label>Due <input id="mem-list-due" type="date"></label></div>' +
          '<div class="mem-actions">' +
          btn('Add item', 'id="mem-list-add"', true) + '</div></div>';
        itemsBox.querySelector('#mem-list-mode').onchange = function (e) {
          viewState.mode = e.target.value; drawItems();
        };
        itemsBox.querySelector('#mem-list-sort').onchange = function (e) {
          viewState.sort = e.target.value; drawItems();
        };
        itemsBox.querySelector('#mem-list-group').onchange = function (e) {
          viewState.group = e.target.value; drawItems();
        };
        var filterInput = itemsBox.querySelector('#mem-list-filter');
        filterInput.addEventListener('input', function () {
          viewState.filter = filterInput.value;
          clearTimeout(filterInput._t);
          filterInput._t = setTimeout(function () {
            drawItems().then(function () {
              var next = itemsBox.querySelector('#mem-list-filter');
              if (next) { next.focus(); next.setSelectionRange(next.value.length, next.value.length); }
            });
          }, 350);
        });
        itemsBox.querySelector('#mem-list-add').onclick = async function () {
          var title = itemsBox.querySelector('#mem-list-title').value.trim();
          if (!title) { H.toast('Add a title.'); return; }
          try {
            await createExtra('list_item', state.room, null, {
              title: title, name: title,
              status: itemsBox.querySelector('#mem-list-status').value,
              owner: itemsBox.querySelector('#mem-list-owner').value,
              due: itemsBox.querySelector('#mem-list-due').value
            });
            H.toast('Item added');
            drawItems();
          } catch (err) { fail(err); }
        };
      }
      drawItems();
      extrasBlock(box.querySelector('#mem-list-fields'), {
        kind: 'list_field', heading: 'Fields', roomMode: 'current',
        fields: [
          { k: 'name', label: 'Field name', req: true },
          { k: 'type', label: 'Type', type: 'select',
            options: ['text', 'number', 'date', 'person', 'select', 'check', 'link'] },
          { k: 'options', label: 'Options, comma separated' },
          { k: 'required', label: 'Required', type: 'check' }
        ]
      });
      extrasBlock(box.querySelector('#mem-list-views'), {
        kind: 'list_view', heading: 'Saved views', roomMode: 'current',
        fields: [
          { k: 'name', label: 'View name', req: true },
          { k: 'mode', label: 'Mode', type: 'select',
            options: ['table', 'board', 'calendar'] },
          { k: 'filter', label: 'Filter' },
          { k: 'sort', label: 'Sort by' },
          { k: 'group', label: 'Group by' }
        ],
        actions: [{ label: 'Use view', fn: function (item) {
          var d = dataOf(item);
          viewState.mode = d.mode || 'table';
          viewState.filter = d.filter || '';
          viewState.sort = d.sort || 'title';
          viewState.group = d.group || 'status';
          drawItems();
          box.scrollIntoView({ block: 'start' });
        } }]
      });
      extrasBlock(box.querySelector('#mem-list-auto'), {
        kind: 'list_automation', heading: 'Automations', roomMode: 'current',
        fields: [
          { k: 'name', label: 'Name', req: true },
          { k: 'when', label: 'When', type: 'select',
            options: [['created', 'Item added'], ['done', 'Item done'],
              ['due', 'Due date near'], ['assigned', 'Assigned']] },
          { k: 'then', label: 'Then', type: 'select',
            options: [['post', 'Post a message'], ['assign', 'Assign a person'],
              ['status', 'Set status'], ['remind', 'Send a reminder']] },
          { k: 'detail', label: 'Detail', ph: 'Message or value' },
          { k: 'enabled', label: 'On', type: 'check' }
        ],
        defaults: { enabled: true },
        actions: [{ label: 'Run now', fn: async function (item) {
          var d = dataOf(item);
          try {
            await H.api('/api/messages', { method: 'POST', body: {
              room: state.room,
              text: 'List automation ' + (d.name || '') + ': ' +
                (d.detail || d.then || 'ran')
            } });
            H.toast('Automation ran');
          } catch (err) { fail(err); }
        } }]
      });
    });
  }

  // ---- Clips v2 ----
  function openClipsV2() {
    openMem('Clips', function (box) {
      box.innerHTML = note('Transcripts, captions, comments and playlists for clips.') +
        '<div class="panel-section"><div class="field-label">Transcript</div>' +
        '<label>Clip id or name <input id="mem-clip-id" placeholder="Clip"></label>' +
        '<label>Transcript <textarea id="mem-clip-text" rows="4" ' +
        'placeholder="Words from the clip"></textarea></label>' +
        '<div class="mem-actions">' +
        btn('Dictate', 'id="mem-clip-dictate"', true) +
        btn('Save transcript', 'id="mem-clip-save"') +
        btn('Post transcript', 'id="mem-clip-post"') + '</div>' +
        '<p class="mem-note" id="mem-clip-note"></p></div>' +
        '<div id="mem-clip-transcripts"></div><div id="mem-clip-captions"></div>' +
        '<div id="mem-clip-comments"></div><div id="mem-clip-playlists"></div>';
      var recognition = null;
      box.querySelector('#mem-clip-dictate').onclick = function () {
        var SR = window.SpeechRecognition || window.webkitSpeechRecognition;
        var noteEl = box.querySelector('#mem-clip-note');
        if (!SR) {
          noteEl.textContent = 'Speech recognition is not available in this browser. Type the transcript instead.';
          return;
        }
        if (recognition) { recognition.stop(); recognition = null; return; }
        recognition = new SR();
        recognition.lang = navigator.language || 'en-US';
        recognition.interimResults = true;
        recognition.continuous = true;
        var area = box.querySelector('#mem-clip-text');
        var base = area.value;
        recognition.onresult = function (event) {
          var text = '';
          for (var i = 0; i < event.results.length; i++) {
            text += event.results[i][0].transcript;
          }
          area.value = (base ? base + ' ' : '') + text;
        };
        recognition.onend = function () {
          recognition = null;
          noteEl.textContent = 'Dictation stopped.';
        };
        recognition.onerror = function (event) {
          noteEl.textContent = 'Dictation error: ' + event.error;
        };
        recognition.start();
        noteEl.textContent = 'Listening. Tap Dictate again to stop.';
      };
      box.querySelector('#mem-clip-save').onclick = async function () {
        var text = box.querySelector('#mem-clip-text').value.trim();
        if (!text) { H.toast('Add a transcript first.'); return; }
        try {
          await createExtra('clip_transcript', state.room,
            box.querySelector('#mem-clip-id').value.trim() || null,
            { name: box.querySelector('#mem-clip-id').value.trim() || 'Clip',
              text: text });
          H.toast('Transcript saved');
          drawTranscripts();
        } catch (err) { fail(err); }
      };
      box.querySelector('#mem-clip-post').onclick = async function () {
        var text = box.querySelector('#mem-clip-text').value.trim();
        if (!text) { H.toast('Add a transcript first.'); return; }
        try {
          await H.api('/api/messages', { method: 'POST',
            body: { room: state.room, text: 'Clip transcript: ' + text } });
          H.toast('Posted');
        } catch (err) { fail(err); }
      };
      function drawTranscripts() {
        extrasBlock(box.querySelector('#mem-clip-transcripts'), {
          kind: 'clip_transcript', heading: 'Saved transcripts',
          roomMode: 'current',
          fields: [
            { k: 'name', label: 'Clip', req: true },
            { k: 'text', label: 'Transcript', type: 'area', rows: 3 }
          ],
          actions: [{ label: 'Copy', fn: function (item) {
            H.copyText(dataOf(item).text || '');
          } }]
        });
      }
      drawTranscripts();
      extrasBlock(box.querySelector('#mem-clip-captions'), {
        kind: 'clip_caption', heading: 'Captions', roomMode: 'current',
        fields: [
          { k: 'name', label: 'Clip', req: true },
          { k: 'language', label: 'Language', ph: 'English' },
          { k: 'text', label: 'Captions', type: 'area', rows: 3 },
          { k: 'auto', label: 'Made automatically', type: 'check' }
        ],
        actions: [{ label: 'Show captions', fn: function (item) {
          document.body.classList.add('mem-captions-on');
          lsSet('hacko-captions', true);
          H.toast(dataOf(item).text || 'Captions on');
        } }]
      });
      extrasBlock(box.querySelector('#mem-clip-comments'), {
        kind: 'clip_comment', heading: 'Clip comments', roomMode: 'current',
        fields: [
          { k: 'name', label: 'Clip', req: true },
          { k: 'text', label: 'Comment', type: 'area', rows: 2, req: true },
          { k: 'at', label: 'At time', ph: '0:12' }
        ]
      });
      extrasBlock(box.querySelector('#mem-clip-playlists'), {
        kind: 'clip_playlist', heading: 'Playlists', roomMode: 'current',
        fields: [
          { k: 'name', label: 'Playlist name', req: true },
          { k: 'clips', label: 'Clip ids or names, one per line', type: 'area', rows: 3 },
          { k: 'shared', label: 'Shared with the room', type: 'check' }
        ],
        actions: [{ label: 'Post playlist', fn: async function (item) {
          var d = dataOf(item);
          try {
            await H.api('/api/messages', { method: 'POST', body: {
              room: state.room,
              text: 'Clip playlist ' + (d.name || '') + ':\n' + (d.clips || '')
            } });
            H.toast('Posted');
          } catch (err) { fail(err); }
        } }]
      });
    });
  }

  // ---- Huddles v2 ----
  function openHuddlesV2() {
    openMem('Huddles', function (box) {
      var prefs = lsGet('hacko-huddle-prefs', {});
      box.innerHTML = note('Huddle thread, recording, background and sound settings.') +
        '<div class="panel-section"><div class="field-label">This huddle</div>' +
        '<label class="check-row"><input type="checkbox" id="mem-huddle-blur"' +
        (prefs.blur ? ' checked' : '') + '> Blur my background</label>' +
        '<label class="check-row"><input type="checkbox" id="mem-huddle-noise"' +
        (prefs.noise === false ? '' : ' checked') + '> Noise suppression</label>' +
        '<label class="check-row"><input type="checkbox" id="mem-huddle-captions"' +
        (prefs.captions ? ' checked' : '') + '> Live captions</label>' +
        '<div class="mem-actions">' +
        btn('Save settings', 'id="mem-huddle-save"', true) +
        btn('Copy invite link', 'id="mem-huddle-invite"') +
        btn('Send a reaction', 'id="mem-huddle-react"') + '</div></div>' +
        '<div id="mem-huddle-thread"></div><div id="mem-huddle-rec"></div>' +
        '<div id="mem-huddle-prefs"></div>';
      box.querySelector('#mem-huddle-save').onclick = async function () {
        var next = {
          blur: box.querySelector('#mem-huddle-blur').checked,
          noise: box.querySelector('#mem-huddle-noise').checked,
          captions: box.querySelector('#mem-huddle-captions').checked
        };
        lsSet('hacko-huddle-prefs', next);
        document.body.classList.toggle('mem-blur-video', next.blur);
        document.body.classList.toggle('mem-captions-on', next.captions);
        try {
          await createExtra('huddle_pref', state.room, null,
            Object.assign({ name: 'Huddle settings' }, next));
          H.toast('Huddle settings saved');
        } catch (err) { fail(err); }
      };
      box.querySelector('#mem-huddle-invite').onclick = function () {
        H.copyText(location.origin + '/?huddle=' +
          encodeURIComponent(state.room || ''));
      };
      box.querySelector('#mem-huddle-react').onclick = async function () {
        var emoji = window.prompt('Reaction', '👍');
        if (!emoji) return;
        try {
          await H.api('/api/messages', { method: 'POST',
            body: { room: state.room, text: emoji } });
          H.toast('Reaction sent');
        } catch (err) { fail(err); }
      };
      extrasBlock(box.querySelector('#mem-huddle-thread'), {
        kind: 'huddle_thread', heading: 'Huddle thread', roomMode: 'current',
        fields: [
          { k: 'name', label: 'Topic', req: true },
          { k: 'text', label: 'Notes', type: 'area', rows: 3 }
        ],
        actions: [{ label: 'Post notes', fn: async function (item) {
          var d = dataOf(item);
          try {
            await H.api('/api/messages', { method: 'POST', body: {
              room: state.room,
              text: 'Huddle notes: ' + (d.name || '') + '\n' + (d.text || '')
            } });
            H.toast('Posted');
          } catch (err) { fail(err); }
        } }]
      });
      extrasBlock(box.querySelector('#mem-huddle-rec'), {
        kind: 'huddle_recording', heading: 'Recordings', roomMode: 'current',
        note: 'Only record when everyone in the huddle agrees.',
        fields: [
          { k: 'name', label: 'Recording name', req: true },
          { k: 'consent', label: 'Everyone agreed to record', type: 'check' },
          { k: 'url', label: 'Recording link', ph: 'https://' },
          { k: 'notes', label: 'Notes', type: 'area', rows: 2 }
        ],
        prepare: function (data) {
          if (!data.consent) {
            H.toast('Tick the consent box first. Everyone must agree.');
            return false;
          }
          return data;
        },
        actions: [{ label: 'Open', fn: function (item) {
          var url = dataOf(item).url || '';
          if (/^https?:\/\//i.test(url)) window.open(url, '_blank', 'noopener');
          else H.toast('No recording link saved.');
        } }]
      });
      extrasBlock(box.querySelector('#mem-huddle-prefs'), {
        kind: 'huddle_pref', heading: 'Saved huddle settings',
        fields: [
          { k: 'name', label: 'Name', req: true, ph: 'My settings' },
          { k: 'blur', label: 'Blur background', type: 'check' },
          { k: 'noise', label: 'Noise suppression', type: 'check' },
          { k: 'captions', label: 'Live captions', type: 'check' },
          { k: 'autoJoin', label: 'Join with mic off', type: 'check' }
        ],
        actions: [{ label: 'Use these', fn: function (item) {
          var d = dataOf(item);
          lsSet('hacko-huddle-prefs', d);
          document.body.classList.toggle('mem-blur-video', !!d.blur);
          document.body.classList.toggle('mem-captions-on', !!d.captions);
          H.toast('Settings applied');
        } }]
      });
    });
  }

  // ---- Connect ----
  function openConnect() {
    openMem('Connect', function (box) {
      box.innerHTML = note('People and channels shared with other workspaces.') +
        '<div id="mem-connect-dir"></div><div id="mem-connect-dm"></div>' +
        '<div id="mem-connect-invites"></div>';
      extrasBlock(box.querySelector('#mem-connect-dir'), {
        kind: 'external_directory', heading: 'External directory',
        fields: [
          { k: 'name', label: 'Name', req: true },
          { k: 'workspace', label: 'Workspace or company' },
          { k: 'email', label: 'Email', type: 'email' },
          { k: 'handle', label: 'Handle', ph: '@name' }
        ],
        actions: [{ label: 'Start a DM', fn: async function (item, draw2) {
          var d = dataOf(item);
          try {
            await createExtra('connect_dm', null, null, {
              name: d.name, workspace: d.workspace || '',
              email: d.email || '', status: 'open'
            });
            H.toast('Connect DM started');
          } catch (err) { fail(err); }
        } }]
      });
      extrasBlock(box.querySelector('#mem-connect-dm'), {
        kind: 'connect_dm', heading: 'Connect DMs',
        fields: [
          { k: 'name', label: 'Person', req: true },
          { k: 'workspace', label: 'Workspace' },
          { k: 'email', label: 'Email', type: 'email' },
          { k: 'status', label: 'Status', type: 'select',
            options: ['open', 'invited', 'accepted', 'closed'] }
        ],
        actions: [{ label: 'Send hello', fn: async function (item) {
          var d = dataOf(item);
          insertComposer('Hi ' + (d.name || 'there') + ', ', false);
        } }]
      });
      extrasBlock(box.querySelector('#mem-connect-invites'), {
        kind: 'shared_invite', heading: 'Shared channel invites',
        roomMode: 'current',
        fields: [
          { k: 'name', label: 'Invite name', req: true },
          { k: 'email', label: 'Email', type: 'email' },
          { k: 'workspace', label: 'Their workspace' },
          { k: 'access', label: 'Access', type: 'select',
            options: [['post', 'Can post'], ['view', 'Can view']] }
        ],
        showToken: true,
        onceLabel: 'Copy this invite link now.',
        onceValue: function (token) {
          return location.origin + '/?shared_invite=' + encodeURIComponent(token);
        },
        actions: [{ label: 'Copy invite link', fn: function (item) {
          H.copyText(location.origin + '/?shared_invite=' +
            encodeURIComponent(item.id));
        } }]
      });
    });
  }

  // ---- Notifications ----
  function beep() {
    try {
      var Ctx = window.AudioContext || window.webkitAudioContext;
      if (!Ctx) return;
      var ctx = new Ctx();
      var osc = ctx.createOscillator();
      var gain = ctx.createGain();
      osc.frequency.value = 880;
      gain.gain.value = 0.08;
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.18);
    } catch (e) {}
  }
  async function syncBadge(count) {
    try {
      if (navigator.setAppBadge) {
        if (count > 0) await navigator.setAppBadge(count);
        else if (navigator.clearAppBadge) await navigator.clearAppBadge();
      }
    } catch (e) {}
  }
  function openNotifications() {
    openMem('Notifications', function (box) {
      var prefs = lsGet('hacko-notify-prefs', {});
      box.innerHTML = note('Your inbox, keywords, quiet hours and focus time.') +
        '<div id="mem-notify-inbox"></div>' +
        '<div class="panel-section"><div class="field-label">Sound and badge</div>' +
        '<label>Keyword alerts, comma separated <input id="mem-notify-keywords" ' +
        'value="' + esc(prefs.keywords || '') + '"></label>' +
        '<label class="check-row"><input type="checkbox" id="mem-notify-sound"' +
        (prefs.sound === false ? '' : ' checked') + '> Play a sound</label>' +
        '<label class="check-row"><input type="checkbox" id="mem-notify-badge"' +
        (prefs.badge === false ? '' : ' checked') + '> Show a badge count</label>' +
        '<div class="mem-actions">' +
        btn('Save', 'id="mem-notify-save"', true) +
        btn('Test sound', 'id="mem-notify-test"') +
        btn('Clear badge', 'id="mem-notify-clear-badge"') + '</div></div>' +
        '<div id="mem-notify-focus"></div><div id="mem-notify-push"></div>';
      function drawInbox() {
        extrasBlock(box.querySelector('#mem-notify-inbox'), {
          kind: 'notification_inbox', heading: 'Inbox',
          fields: [
            { k: 'name', label: 'Title', req: true },
            { k: 'text', label: 'Detail', type: 'area', rows: 2 },
            { k: 'read', label: 'Read', type: 'check' }
          ],
          sub: function (item, d) {
            return [d.read ? 'read' : 'unread', d.text || '',
              item.created ? when(item.created) : ''].filter(Boolean).join(' - ');
          },
          actions: [
            { label: 'Mark read', fn: async function (item, draw2) {
              try {
                await patchExtra(item.id,
                  Object.assign({}, dataOf(item), { read: true }));
                draw2();
                refreshBadge();
              } catch (err) { fail(err); }
            } },
            { label: 'Mark all read', fn: async function (item, draw2, box2) {
              try {
                var items = await extras('notification_inbox');
                for (var i = 0; i < items.length; i++) {
                  if (!dataOf(items[i]).read) {
                    await patchExtra(items[i].id,
                      Object.assign({}, dataOf(items[i]), { read: true }));
                  }
                }
                H.toast('All marked read');
                draw2();
                refreshBadge();
              } catch (err) { fail(err); }
            } }
          ],
          afterDraw: function (box2, items) { refreshBadge(items); }
        });
      }
      async function refreshBadge(items) {
        var list = items;
        if (!list) {
          try { list = await extras('notification_inbox'); } catch (e) { return; }
        }
        var unread = list.filter(function (i) { return !dataOf(i).read; }).length;
        var p = lsGet('hacko-notify-prefs', {});
        if (p.badge !== false) syncBadge(unread);
      }
      drawInbox();
      box.querySelector('#mem-notify-save').onclick = function () {
        lsSet('hacko-notify-prefs', {
          keywords: box.querySelector('#mem-notify-keywords').value.trim(),
          sound: box.querySelector('#mem-notify-sound').checked,
          badge: box.querySelector('#mem-notify-badge').checked
        });
        H.toast('Saved');
        refreshBadge();
      };
      box.querySelector('#mem-notify-test').onclick = function () {
        beep();
        H.toast('That is the alert sound.');
      };
      box.querySelector('#mem-notify-clear-badge').onclick = function () {
        syncBadge(0);
        H.toast('Badge cleared');
      };
      extrasBlock(box.querySelector('#mem-notify-focus'), {
        kind: 'focus_block', heading: 'Focus and quiet hours',
        fields: [
          { k: 'name', label: 'Name', req: true, ph: 'Focus time' },
          { k: 'start', label: 'Starts', type: 'time' },
          { k: 'end', label: 'Ends', type: 'time' },
          { k: 'days', label: 'Days', ph: 'Mon to Fri' },
          { k: 'dnd', label: 'Do not disturb', type: 'check' },
          { k: 'status', label: 'Status while on', ph: 'Focusing' }
        ],
        defaults: { dnd: true },
        actions: [{ label: 'Start now', fn: async function (item) {
          var d = dataOf(item);
          try {
            await H.api('/api/presence', { method: 'POST',
              body: { presence: 'dnd', dnd: true, status: d.status || 'Focusing' } });
            H.toast('Focus on. Do not disturb is set.');
          } catch (err) { fail(err); }
        } }, { label: 'Stop', fn: async function () {
          try {
            await H.api('/api/presence', { method: 'POST',
              body: { presence: 'online', dnd: false } });
            H.toast('Focus off');
          } catch (err) { fail(err); }
        } }]
      });
      extrasBlock(box.querySelector('#mem-notify-push'), {
        kind: 'push_subscription', heading: 'Push on this device',
        note: 'Use the Install and push tool to turn push on. ' +
          'Subscriptions saved here can be removed.',
        fields: [
          { k: 'name', label: 'Device', req: true, ph: 'This device' },
          { k: 'endpoint', label: 'Endpoint', wide: true }
        ]
      });
    });
  }

  // ---- Profile media and hours ----
  function cropToDataUrl(file, width, height) {
    return new Promise(function (resolve, reject) {
      var url = URL.createObjectURL(file);
      var img = new Image();
      img.onload = function () {
        try {
          var canvas = document.createElement('canvas');
          canvas.width = width;
          canvas.height = height;
          var ctx = canvas.getContext('2d');
          var scale = Math.max(width / img.width, height / img.height);
          var w = img.width * scale;
          var h = img.height * scale;
          ctx.fillStyle = '#ffffff';
          ctx.fillRect(0, 0, width, height);
          ctx.drawImage(img, (width - w) / 2, (height - h) / 2, w, h);
          URL.revokeObjectURL(url);
          resolve(canvas.toDataURL('image/jpeg', 0.85));
        } catch (err) { reject(err); }
      };
      img.onerror = function () {
        URL.revokeObjectURL(url);
        reject(new Error('Could not read that image.'));
      };
      img.src = url;
    });
  }
  function openProfileMedia() {
    openMem('Profile photo and cover', function (box) {
      box.innerHTML = note('Photos are cropped on this device, then saved to your account.') +
        '<div class="panel-section"><div class="field-label">Profile photo</div>' +
        '<div id="mem-photo-preview"></div>' +
        '<label>Choose a photo <input type="file" id="mem-photo-file" accept="image/*"></label>' +
        '<div class="mem-actions">' +
        btn('Crop and save photo', 'id="mem-photo-save"', true) + '</div></div>' +
        '<div class="panel-section"><div class="field-label">Cover photo</div>' +
        '<div id="mem-cover-preview"></div>' +
        '<label>Choose a cover <input type="file" id="mem-cover-file" accept="image/*"></label>' +
        '<div class="mem-actions">' +
        btn('Crop and save cover', 'id="mem-cover-save"', true) + '</div></div>' +
        '<div id="mem-photo-list"></div><div id="mem-cover-list"></div>' +
        '<div id="mem-hours"></div><div id="mem-busy"></div>' +
        '<div id="mem-pronounce"></div>';
      async function saveImage(kind, inputId, width, height, previewId) {
        var input = box.querySelector('#' + inputId);
        var file = input.files && input.files[0];
        if (!file) { H.toast('Choose an image first.'); return; }
        try {
          var dataUrl = await cropToDataUrl(file, width, height);
          var preview = box.querySelector('#' + previewId);
          var img = document.createElement('img');
          img.className = 'mem-preview-img ' + (kind === 'profile_photo' ? 'photo' : 'cover');
          img.alt = kind === 'profile_photo' ? 'Profile photo' : 'Cover photo';
          img.src = dataUrl;
          preview.innerHTML = '';
          preview.appendChild(img);
          await createExtra(kind, null, null,
            { name: file.name, dataUrl: dataUrl, width: width, height: height });
          H.toast('Saved');
          drawLists();
        } catch (err) { fail(err); }
      }
      box.querySelector('#mem-photo-save').onclick = function () {
        saveImage('profile_photo', 'mem-photo-file', 256, 256, 'mem-photo-preview');
      };
      box.querySelector('#mem-cover-save').onclick = function () {
        saveImage('profile_cover', 'mem-cover-file', 1200, 400, 'mem-cover-preview');
      };
      function drawLists() {
        extrasBlock(box.querySelector('#mem-photo-list'), {
          kind: 'profile_photo', heading: 'Saved profile photos',
          fields: [{ k: 'name', label: 'Name', req: true }],
          sub: function (item, d) {
            return (d.width || '') + ' x ' + (d.height || '') +
              (item.created ? ' - ' + when(item.created) : '');
          },
          actions: [{ label: 'Show', fn: function (item) {
            var d = dataOf(item);
            if (!/^data:image\//.test(d.dataUrl || '')) {
              H.toast('No image saved on that item.');
              return;
            }
            var preview = box.querySelector('#mem-photo-preview');
            var img = document.createElement('img');
            img.className = 'mem-preview-img photo';
            img.alt = 'Profile photo';
            img.src = d.dataUrl;
            preview.innerHTML = '';
            preview.appendChild(img);
          } }]
        });
        extrasBlock(box.querySelector('#mem-cover-list'), {
          kind: 'profile_cover', heading: 'Saved covers',
          fields: [{ k: 'name', label: 'Name', req: true }],
          actions: [{ label: 'Show', fn: function (item) {
            var d = dataOf(item);
            if (!/^data:image\//.test(d.dataUrl || '')) {
              H.toast('No image saved on that item.');
              return;
            }
            var preview = box.querySelector('#mem-cover-preview');
            var img = document.createElement('img');
            img.className = 'mem-preview-img cover';
            img.alt = 'Cover photo';
            img.src = d.dataUrl;
            preview.innerHTML = '';
            preview.appendChild(img);
          } }]
        });
      }
      drawLists();
      extrasBlock(box.querySelector('#mem-hours'), {
        kind: 'working_hours', heading: 'Working hours',
        fields: [
          { k: 'name', label: 'Name', req: true, ph: 'Weekdays' },
          { k: 'days', label: 'Days', ph: 'Mon to Fri' },
          { k: 'start', label: 'Starts', type: 'time' },
          { k: 'end', label: 'Ends', type: 'time' },
          { k: 'timezone', label: 'Timezone', list: H.TIMEZONES }
        ],
        defaults: { start: '09:00', end: '17:00' }
      });
      extrasBlock(box.querySelector('#mem-busy'), {
        kind: 'calendar_busy', heading: 'Calendar busy times',
        fields: [
          { k: 'name', label: 'Title', req: true, ph: 'In a meeting' },
          { k: 'start', label: 'Starts', type: 'datetime-local' },
          { k: 'end', label: 'Ends', type: 'datetime-local' },
          { k: 'showAs', label: 'Show as', type: 'select',
            options: ['busy', 'away', 'dnd'] }
        ],
        actions: [{ label: 'Set status', fn: async function (item) {
          var d = dataOf(item);
          try {
            await H.api('/api/presence', { method: 'POST', body: {
              presence: d.showAs === 'busy' ? 'away' : (d.showAs || 'away'),
              dnd: d.showAs === 'dnd', status: d.name || 'Busy'
            } });
            H.toast('Status set');
          } catch (err) { fail(err); }
        } }]
      });
      drawPronunciation(box.querySelector('#mem-pronounce'));
    });
  }
  function drawPronunciation(box) {
    var recorder = null;
    var chunks = [];
    var audioDataUrl = '';
    box.innerHTML = '<div class="panel-section">' +
      '<div class="field-label">Name pronunciation</div>' +
      '<label>How to say it <input id="mem-pron-text" placeholder="sah-mee"></label>' +
      '<div class="mem-actions">' +
      btn('Record', 'id="mem-pron-record"', true) +
      btn('Play recording', 'id="mem-pron-play"') +
      btn('Save', 'id="mem-pron-save"') + '</div>' +
      '<p class="mem-note" id="mem-pron-note"></p>' +
      '<div id="mem-pron-list"></div></div>';
    var noteEl = box.querySelector('#mem-pron-note');
    box.querySelector('#mem-pron-record').onclick = async function () {
      if (recorder && recorder.state === 'recording') {
        recorder.stop();
        return;
      }
      if (!navigator.mediaDevices || !window.MediaRecorder) {
        noteEl.textContent = 'Recording is not available in this browser. Type how to say it instead.';
        return;
      }
      try {
        var stream = await navigator.mediaDevices.getUserMedia({ audio: true });
        chunks = [];
        recorder = new MediaRecorder(stream);
        recorder.ondataavailable = function (e) {
          if (e.data && e.data.size) chunks.push(e.data);
        };
        recorder.onstop = function () {
          stream.getTracks().forEach(function (t) { t.stop(); });
          var blob = new Blob(chunks, { type: recorder.mimeType || 'audio/webm' });
          if (blob.size > 400000) {
            noteEl.textContent = 'That recording is too long to save. Keep it under a few seconds.';
            audioDataUrl = '';
            return;
          }
          var reader = new FileReader();
          reader.onload = function () {
            audioDataUrl = String(reader.result || '');
            noteEl.textContent = 'Recorded. Play it back, then save.';
          };
          reader.readAsDataURL(blob);
        };
        recorder.start();
        noteEl.textContent = 'Recording. Tap Record again to stop.';
        setTimeout(function () {
          if (recorder && recorder.state === 'recording') recorder.stop();
        }, 10000);
      } catch (err) {
        noteEl.textContent = 'Microphone not available: ' + err.message;
      }
    };
    box.querySelector('#mem-pron-play').onclick = function () {
      if (!audioDataUrl) { H.toast('Record first.'); return; }
      new Audio(audioDataUrl).play().catch(fail);
    };
    box.querySelector('#mem-pron-save').onclick = async function () {
      var text = box.querySelector('#mem-pron-text').value.trim();
      if (!text && !audioDataUrl) { H.toast('Add text or a recording.'); return; }
      try {
        await createExtra('pronunciation', null, null,
          { name: text || 'My name', text: text, audio: audioDataUrl });
        H.toast('Saved');
        drawList();
      } catch (err) { fail(err); }
    };
    function drawList() {
      extrasBlock(box.querySelector('#mem-pron-list'), {
        kind: 'pronunciation', heading: 'Saved pronunciations',
        fields: [
          { k: 'name', label: 'Name', req: true },
          { k: 'text', label: 'How to say it' }
        ],
        actions: [{ label: 'Play', fn: function (item) {
          var d = dataOf(item);
          if (d.audio && /^data:audio\//.test(d.audio)) {
            new Audio(d.audio).play().catch(fail);
          } else H.toast(d.text || 'No recording saved.');
        } }]
      });
    }
    drawList();
  }

  // ---- Admin ----
  function openAdminV2() {
    openMem('Admin', function (box) {
      if (!H.isAdmin()) {
        box.innerHTML = note('Admin tools need an admin account.') +
          '<div id="mem-admin-policy-view"></div>';
        extrasBlock(box.querySelector('#mem-admin-policy-view'), {
          kind: 'auth_policy', heading: 'Sign in policy', noForm: true,
          canWrite: false
        });
        return;
      }
      box.innerHTML = note('Exports, bulk actions, retention and sign in policy.') +
        '<div class="panel-section"><div class="field-label">Analytics</div>' +
        '<div class="mem-actions">' +
        btn('Download analytics CSV', 'id="mem-admin-csv"', true) +
        btn('Load analytics', 'id="mem-admin-load"') + '</div>' +
        '<div class="mem-result" id="mem-admin-out"></div></div>' +
        '<div id="mem-admin-bulk"></div><div id="mem-admin-retention"></div>' +
        '<div id="mem-admin-files"></div><div id="mem-admin-domains"></div>' +
        '<div id="mem-admin-policy"></div><div id="mem-admin-audit"></div>' +
        '<div class="mem-actions">' +
        btn('Magic links', 'id="mem-admin-magic"') + '</div>';
      box.querySelector('#mem-admin-magic').onclick = openMagic;
      box.querySelector('#mem-admin-csv').onclick = async function () {
        try {
          await downloadTry([
            '/api/admin/analytics.csv', '/api/v2/admin/analytics.csv',
            '/api/admin/analytics?format=csv'
          ], 'hacko-analytics.csv');
          H.toast('Download started');
          createExtra('analytics_export', null, null,
            { name: 'Analytics CSV', format: 'csv' }).catch(function () {});
        } catch (err) { fail(err); }
      };
      box.querySelector('#mem-admin-load').onclick = async function () {
        var out = box.querySelector('#mem-admin-out');
        out.textContent = 'Loading...';
        try {
          var data = await apiTry([
            ['/api/admin/analytics'], ['/api/v2/admin/analytics']
          ]);
          out.textContent = resultText(data);
        } catch (err) { out.textContent = err.message; }
      };
      var bulk = box.querySelector('#mem-admin-bulk');
      bulk.innerHTML = '<div class="panel-section">' +
        '<div class="field-label">Bulk actions</div>' +
        '<div class="mem-form-grid">' +
        '<label>Action <select id="mem-bulk-action">' +
        '<option value="deactivate">Deactivate people</option>' +
        '<option value="activate">Activate people</option>' +
        '<option value="archive">Archive channels</option>' +
        '<option value="export">Export selection</option></select></label>' +
        '<label>Reason <input id="mem-bulk-reason"></label></div>' +
        '<div class="field-label">People</div><div class="mem-checks" id="mem-bulk-users">' +
        state.users.map(function (u) {
          return '<label class="check-row"><input type="checkbox" value="' +
            esc(u.id) + '"> ' + esc(u.displayName) + ' (@' + esc(u.username) +
            ')</label>';
        }).join('') + '</div>' +
        '<div class="field-label">Channels</div><div class="mem-checks" id="mem-bulk-channels">' +
        state.channels.map(function (c) {
          return '<label class="check-row"><input type="checkbox" value="' +
            esc(c.id) + '"> #' + esc(c.name) + '</label>';
        }).join('') + '</div>' +
        '<div class="mem-actions">' +
        btn('Run bulk action', 'id="mem-bulk-run"', true) + '</div>' +
        '<div id="mem-bulk-history"></div></div>';
      bulk.querySelector('#mem-bulk-run').onclick = async function () {
        var userIds = Array.from(
          bulk.querySelectorAll('#mem-bulk-users input:checked'))
          .map(function (i) { return i.value; });
        var channelIds = Array.from(
          bulk.querySelectorAll('#mem-bulk-channels input:checked'))
          .map(function (i) { return i.value; });
        var action = bulk.querySelector('#mem-bulk-action').value;
        if (!userIds.length && !channelIds.length) {
          H.toast('Pick at least one person or channel.');
          return;
        }
        if (!window.confirm('Run ' + action + ' on ' +
            (userIds.length + channelIds.length) + ' items?')) return;
        var body = { action: action, userIds: userIds, channelIds: channelIds,
          ids: userIds.concat(channelIds),
          reason: bulk.querySelector('#mem-bulk-reason').value.trim() };
        try {
          var data = await apiTry([
            ['/api/admin/bulk', { method: 'POST', body: body }],
            ['/api/v2/admin/bulk', { method: 'POST', body: body }],
            ['/api/admin/bulk-actions', { method: 'POST', body: body }]
          ]);
          H.toast(resultText(data) || 'Bulk action done');
          await createExtra('bulk_action', null, null,
            { name: action, userIds: userIds, channelIds: channelIds,
              reason: body.reason }).catch(function () {});
          drawBulkHistory();
          if (H.refreshState) H.refreshState();
        } catch (err) { fail(err); }
      };
      function drawBulkHistory() {
        extrasBlock(bulk.querySelector('#mem-bulk-history'), {
          kind: 'bulk_action', heading: 'Past bulk actions',
          fields: [
            { k: 'name', label: 'Action', req: true },
            { k: 'reason', label: 'Reason' }
          ]
        });
      }
      drawBulkHistory();
      extrasBlock(box.querySelector('#mem-admin-retention'), {
        kind: 'channel_retention', heading: 'Channel retention',
        roomMode: 'pick',
        fields: [
          { k: 'name', label: 'Name', req: true, ph: 'Keep 90 days' },
          { k: 'days', label: 'Keep messages for days', type: 'number', min: 1 },
          { k: 'deleteFiles', label: 'Also delete old files', type: 'check' },
          { k: 'enabled', label: 'On', type: 'check' }
        ],
        defaults: { enabled: true, days: 90 }
      });
      extrasBlock(box.querySelector('#mem-admin-files'), {
        kind: 'file_restriction', heading: 'File restrictions',
        fields: [
          { k: 'name', label: 'Name', req: true, ph: 'No executables' },
          { k: 'blockedTypes', label: 'Blocked types', ph: 'exe, bat, sh' },
          { k: 'maxMb', label: 'Max size MB', type: 'number', min: 1 },
          { k: 'scanUploads', label: 'Scan uploads', type: 'check' }
        ]
      });
      extrasBlock(box.querySelector('#mem-admin-domains'), {
        kind: 'approved_domain', heading: 'Approved email domains',
        fields: [
          { k: 'name', label: 'Domain', req: true, ph: 'example.com' },
          { k: 'allowSignup', label: 'Allow sign up', type: 'check' },
          { k: 'requireInvite', label: 'Still needs an invite', type: 'check' }
        ],
        defaults: { allowSignup: true }
      });
      drawAuthPolicy(box.querySelector('#mem-admin-policy'));
      drawAuditStream(box.querySelector('#mem-admin-audit'));
    });
  }
  function drawAuthPolicy(box) {
    box.innerHTML = '<div class="panel-section">' +
      '<div class="field-label">Sign in policy</div>' +
      '<label class="check-row"><input type="checkbox" id="mem-policy-2fa"> Require 2FA for everyone</label>' +
      '<label class="check-row"><input type="checkbox" id="mem-policy-passkey"> Allow passkeys</label>' +
      '<label class="check-row"><input type="checkbox" id="mem-policy-magic"> Allow magic links</label>' +
      '<label class="check-row"><input type="checkbox" id="mem-policy-alerts"> Email login alerts</label>' +
      '<div class="mem-form-grid">' +
      '<label>Session length days <input id="mem-policy-session" type="number" min="1" max="365" value="30"></label>' +
      '<label>Password expiry days, 0 is never <input id="mem-policy-expiry" type="number" min="0" max="730" value="0"></label>' +
      '<label>Min password length <input id="mem-policy-minlen" type="number" min="8" max="64" value="8"></label>' +
      '<label>Max remembered accounts <input id="mem-policy-maxacct" type="number" min="1" max="20" value="5"></label></div>' +
      '<div class="mem-actions">' +
      btn('Load policy', 'id="mem-policy-load"') +
      btn('Save policy', 'id="mem-policy-save"', true) + '</div>' +
      '<div id="mem-policy-list"></div></div>';
    function readPolicy() {
      return {
        require2fa: box.querySelector('#mem-policy-2fa').checked,
        enforce2fa: box.querySelector('#mem-policy-2fa').checked,
        allowPasskeys: box.querySelector('#mem-policy-passkey').checked,
        allowMagicLinks: box.querySelector('#mem-policy-magic').checked,
        loginAlerts: box.querySelector('#mem-policy-alerts').checked,
        sessionDays: Number(box.querySelector('#mem-policy-session').value) || 30,
        passwordExpiryDays: Number(box.querySelector('#mem-policy-expiry').value) || 0,
        minPasswordLength: Number(box.querySelector('#mem-policy-minlen').value) || 8,
        maxRememberedAccounts: Number(box.querySelector('#mem-policy-maxacct').value) || 5
      };
    }
    function showPolicy(p) {
      if (!p) return;
      box.querySelector('#mem-policy-2fa').checked =
        !!(p.require2fa || p.enforce2fa || p.twoFactorRequired);
      box.querySelector('#mem-policy-passkey').checked = p.allowPasskeys !== false;
      box.querySelector('#mem-policy-magic').checked = p.allowMagicLinks !== false;
      box.querySelector('#mem-policy-alerts').checked = !!p.loginAlerts;
      if (p.sessionDays) box.querySelector('#mem-policy-session').value = p.sessionDays;
      if (p.passwordExpiryDays != null) {
        box.querySelector('#mem-policy-expiry').value = p.passwordExpiryDays;
      }
      if (p.minPasswordLength) {
        box.querySelector('#mem-policy-minlen').value = p.minPasswordLength;
      }
      if (p.maxRememberedAccounts) {
        box.querySelector('#mem-policy-maxacct').value = p.maxRememberedAccounts;
      }
    }
    box.querySelector('#mem-policy-load').onclick = async function () {
      try {
        var data = await apiTry([
          ['/api/admin/auth-policy'], ['/api/v2/admin/auth-policy'],
          ['/api/admin/policy/auth']
        ]);
        showPolicy((data && (data.policy || data.authPolicy)) || data);
        H.toast('Policy loaded');
      } catch (err) { fail(err); }
    };
    box.querySelector('#mem-policy-save').onclick = async function () {
      var policy = readPolicy();
      try {
        await apiTry([
          ['/api/admin/auth-policy', { method: 'PUT', body: policy }],
          ['/api/admin/auth-policy', { method: 'POST', body: policy }],
          ['/api/v2/admin/auth-policy', { method: 'PUT', body: policy }]
        ]);
        await createExtra('auth_policy', null, null,
          Object.assign({ name: 'Sign in policy' }, policy)).catch(function () {});
        H.toast('Policy saved');
        drawList();
      } catch (err) { fail(err); }
    };
    function drawList() {
      extrasBlock(box.querySelector('#mem-policy-list'), {
        kind: 'auth_policy', heading: 'Saved policy copies',
        fields: [
          { k: 'name', label: 'Name', req: true },
          { k: 'require2fa', label: 'Require 2FA', type: 'check' },
          { k: 'sessionDays', label: 'Session days', type: 'number' },
          { k: 'passwordExpiryDays', label: 'Password expiry days', type: 'number' },
          { k: 'loginAlerts', label: 'Login alerts', type: 'check' }
        ],
        actions: [{ label: 'Load into form', fn: function (item) {
          showPolicy(dataOf(item));
        } }]
      });
    }
    drawList();
    box.querySelector('#mem-policy-load').click();
  }
  function drawAuditStream(box) {
    box.innerHTML = '<div class="panel-section">' +
      '<div class="field-label">Audit stream</div>' +
      '<div class="mem-actions">' +
      btn('Load recent events', 'id="mem-audit-load"', true) +
      btn('Download audit CSV', 'id="mem-audit-csv"') + '</div>' +
      '<div id="mem-audit-out"></div><div id="mem-audit-list"></div></div>';
    box.querySelector('#mem-audit-load').onclick = async function () {
      var out = box.querySelector('#mem-audit-out');
      out.innerHTML = '<p class="panel-note">Loading...</p>';
      try {
        var data = await apiTry([
          ['/api/admin/audit-stream'], ['/api/v2/admin/audit-stream'],
          ['/api/admin/audit']
        ]);
        var events = listFrom(data, ['events', 'items', 'audit', 'entries']);
        out.innerHTML = events.length ? events.slice(0, 100).map(function (e) {
          var title = e.action || e.event || e.type || e.name || 'Event';
          var sub = [userName(e.actorId || e.userId || e.actor || ''),
            e.detail || e.target || '',
            e.ts || e.created ? when(e.ts || e.created) : '']
            .filter(Boolean).join(' - ');
          return row(title, sub, '');
        }).join('') : empty('No audit events yet.');
      } catch (err) {
        out.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
      }
    };
    box.querySelector('#mem-audit-csv').onclick = async function () {
      try {
        await downloadTry([
          '/api/admin/audit-stream?format=csv', '/api/admin/audit.csv',
          '/api/admin/audit?format=csv'
        ], 'hacko-audit.csv');
        H.toast('Download started');
      } catch (err) { fail(err); }
    };
    extrasBlock(box.querySelector('#mem-audit-list'), {
      kind: 'audit_stream', heading: 'Audit destinations',
      fields: [
        { k: 'name', label: 'Name', req: true, ph: 'Security log' },
        { k: 'url', label: 'Webhook link', ph: 'https://' },
        { k: 'format', label: 'Format', type: 'select',
          options: ['json', 'csv', 'syslog'] },
        { k: 'enabled', label: 'On', type: 'check' }
      ],
      defaults: { enabled: true },
      actions: [{ label: 'Send a test event', fn: async function (item) {
        try {
          await apiTry([
            ['/api/admin/audit-stream/test', { method: 'POST',
              body: { id: item.id, name: dataOf(item).name } }],
            ['/api/admin/audit/test', { method: 'POST', body: { id: item.id } }]
          ]);
          H.toast('Test event sent');
        } catch (err) { fail(err); }
      } }]
    });
  }

  // ---- Apps ----
  function openAppsV2() {
    openMem('Apps', function (box) {
      box.innerHTML = note('Install apps, slash commands, buttons, modals and shortcuts.') +
        '<div id="mem-app-install"></div><div id="mem-app-slash"></div>' +
        '<div id="mem-app-buttons"></div><div id="mem-app-modals"></div>' +
        '<div id="mem-app-home"></div><div id="mem-app-shortcuts"></div>';
      extrasBlock(box.querySelector('#mem-app-install'), {
        kind: 'app_install', heading: 'Installed apps',
        fields: [
          { k: 'name', label: 'App name', req: true },
          { k: 'scopes', label: 'What it can do', ph: 'Read channels, post messages' },
          { k: 'consent', label: 'I agree to install this app', type: 'check' }
        ],
        prepare: function (data) {
          if (!data.consent) {
            H.toast('Tick the consent box to install.');
            return false;
          }
          return data;
        },
        actions: [{ label: 'Open app home', fn: function (item) {
          var d = dataOf(item);
          insertComposer('/' + String(d.name || 'app').toLowerCase()
            .replace(/[^a-z0-9]+/g, '-') + ' home', false);
        } }]
      });
      extrasBlock(box.querySelector('#mem-app-slash'), {
        kind: 'slash_directory', heading: 'Slash commands',
        fields: [
          { k: 'name', label: 'Command', req: true, ph: '/standup' },
          { k: 'description', label: 'What it does' },
          { k: 'app', label: 'App' }
        ],
        actions: [{ label: 'Try it', fn: function (item) {
          var name = dataOf(item).name || '';
          insertComposer(name.charAt(0) === '/' ? name + ' ' : '/' + name + ' ', false);
        } }]
      });
      function appAction(item, kindLabel) {
        var d = dataOf(item);
        return apiTry([
          ['/api/v2/apps/action', { method: 'POST', body: {
            id: item.id, kind: kindLabel, name: d.name,
            action: d.action || d.name, room: state.room,
            value: d.value || ''
          } }],
          ['/api/apps/action', { method: 'POST', body: {
            id: item.id, kind: kindLabel, name: d.name, room: state.room
          } }]
        ]);
      }
      extrasBlock(box.querySelector('#mem-app-buttons'), {
        kind: 'bot_button', heading: 'App buttons', roomMode: 'current',
        fields: [
          { k: 'name', label: 'Button label', req: true },
          { k: 'app', label: 'App' },
          { k: 'action', label: 'Action id' },
          { k: 'value', label: 'Value' }
        ],
        actions: [{ label: 'Click', fn: async function (item) {
          try {
            var data = await appAction(item, 'button');
            H.toast(resultText(data) || 'Button clicked');
          } catch (err) { fail(err); }
        } }, { label: 'Post button', fn: async function (item) {
          var d = dataOf(item);
          try {
            await H.api('/api/messages', { method: 'POST', body: {
              room: state.room,
              text: '[' + (d.name || 'Button') + '] ' + (d.action || '')
            } });
            H.toast('Posted');
          } catch (err) { fail(err); }
        } }]
      });
      extrasBlock(box.querySelector('#mem-app-modals'), {
        kind: 'bot_modal', heading: 'App modals', roomMode: 'current',
        fields: [
          { k: 'name', label: 'Title', req: true },
          { k: 'app', label: 'App' },
          { k: 'fields', label: 'Fields, one per line', type: 'area', rows: 3 },
          { k: 'submitLabel', label: 'Submit label', ph: 'Send' }
        ],
        actions: [{ label: 'Open modal', fn: async function (item) {
          var d = dataOf(item);
          var fields = String(d.fields || '').split('\n').filter(Boolean);
          var values = {};
          for (var i = 0; i < fields.length; i++) {
            var value = window.prompt(fields[i], '');
            if (value == null) return;
            values[fields[i]] = value;
          }
          try {
            var data = await apiTry([
              ['/api/v2/apps/action', { method: 'POST', body: {
                id: item.id, kind: 'modal', name: d.name,
                values: values, room: state.room
              } }],
              ['/api/apps/action', { method: 'POST', body: {
                id: item.id, kind: 'modal', values: values, room: state.room
              } }]
            ]);
            H.toast(resultText(data) || 'Sent');
          } catch (err) { fail(err); }
        } }]
      });
      extrasBlock(box.querySelector('#mem-app-home'), {
        kind: 'app_home', heading: 'App home tabs',
        fields: [
          { k: 'name', label: 'App', req: true },
          { k: 'title', label: 'Home title' },
          { k: 'text', label: 'Home text', type: 'area', rows: 3 },
          { k: 'url', label: 'Link', ph: 'https://' }
        ],
        actions: [{ label: 'Open', fn: function (item) {
          var d = dataOf(item);
          if (d.url && /^https?:\/\//i.test(d.url)) {
            window.open(d.url, '_blank', 'noopener');
          } else {
            window.alert((d.title || d.name || 'App home') + '\n\n' + (d.text || ''));
          }
        } }]
      });
      extrasBlock(box.querySelector('#mem-app-shortcuts'), {
        kind: 'app_shortcut', heading: 'Shortcuts',
        fields: [
          { k: 'name', label: 'Shortcut name', req: true },
          { k: 'app', label: 'App' },
          { k: 'command', label: 'Command to run', ph: '/standup' },
          { k: 'where', label: 'Where', type: 'select',
            options: ['composer', 'message', 'global'] }
        ],
        actions: [{ label: 'Run', fn: function (item) {
          var command = dataOf(item).command || '';
          if (command) insertComposer(command + ' ', false);
          else H.toast('No command saved.');
        } }]
      });
    });
  }

  // ---- Accessibility ----
  function openAccessibility() {
    openMem('Accessibility', function (box) {
      var captions = lsGet('hacko-captions', false) === true;
      var arrows = lsGet('hacko-channel-arrows', true) !== false;
      box.innerHTML = note('Keyboard, captions and image descriptions.') +
        '<label class="check-row"><input type="checkbox" id="mem-a11y-arrows"' +
        (arrows ? ' checked' : '') +
        '> Arrow keys move between channels in the sidebar</label>' +
        '<label class="check-row"><input type="checkbox" id="mem-a11y-captions"' +
        (captions ? ' checked' : '') + '> Show captions</label>' +
        '<label class="check-row"><input type="checkbox" id="mem-a11y-announce" checked> ' +
        'Announce new messages to screen readers</label>' +
        '<div class="mem-actions">' +
        btn('Save', 'id="mem-a11y-save"', true) +
        btn('Go to messages', 'id="mem-a11y-skip"') +
        btn('Add alt text to images here', 'id="mem-a11y-alt"') +
        btn('Test announcement', 'id="mem-a11y-test"') + '</div>' +
        note('Press Tab first to reach the skip link. ' +
          'Use up and down arrows on a channel name to move.') +
        '<div id="mem-a11y-prefs"></div>';
      box.querySelector('#mem-a11y-save').onclick = function () {
        lsSet('hacko-channel-arrows',
          box.querySelector('#mem-a11y-arrows').checked);
        var cap = box.querySelector('#mem-a11y-captions').checked;
        lsSet('hacko-captions', cap);
        document.body.classList.toggle('mem-captions-on', cap);
        lsSet('hacko-announce',
          box.querySelector('#mem-a11y-announce').checked);
        H.toast('Saved');
      };
      box.querySelector('#mem-a11y-skip').onclick = function () {
        H.closeOverlays();
        var input = $('composer-input');
        if (input) input.focus();
      };
      box.querySelector('#mem-a11y-test').onclick = function () {
        announce('This is a test announcement.');
        H.toast('Announced');
      };
      box.querySelector('#mem-a11y-alt').onclick = function () {
        var images = Array.from(document.querySelectorAll(
          '#messages img, #thread-messages img')).filter(function (img) {
          return !img.alt;
        });
        if (!images.length) {
          H.toast('Every image here already has alt text.');
          return;
        }
        var done = 0;
        images.slice(0, 10).forEach(function (img) {
          var alt = window.prompt('Describe this image for screen readers', '');
          if (alt) { img.alt = alt; done++; }
        });
        H.toast(done ? 'Alt text added to ' + done + ' images.'
          : 'No alt text added.');
        announce(done + ' images described.');
      };
      extrasBlock(box.querySelector('#mem-a11y-prefs'), {
        kind: 'accessibility_setting', heading: 'Saved accessibility settings',
        fields: [
          { k: 'name', label: 'Name', req: true, ph: 'My settings' },
          { k: 'captions', label: 'Captions', type: 'check' },
          { k: 'channelArrows', label: 'Channel arrow keys', type: 'check' },
          { k: 'announce', label: 'Announce messages', type: 'check' },
          { k: 'reduceMotion', label: 'Reduce motion', type: 'check' },
          { k: 'largeText', label: 'Large text', type: 'check' }
        ],
        actions: [{ label: 'Use these', fn: function (item) {
          var d = dataOf(item);
          lsSet('hacko-captions', !!d.captions);
          lsSet('hacko-channel-arrows', d.channelArrows !== false);
          lsSet('hacko-announce', d.announce !== false);
          document.body.classList.toggle('mem-captions-on', !!d.captions);
          document.body.classList.toggle('reduce-motion', !!d.reduceMotion);
          document.documentElement.style.setProperty('--msg-size',
            d.largeText ? '17px' : '15px');
          H.toast('Settings applied');
        } }]
      });
    });
  }

  // ---- PWA install and push ----
  var installPrompt = null;
  window.addEventListener('beforeinstallprompt', function (event) {
    event.preventDefault();
    installPrompt = event;
  });
  function urlBase64ToUint8(value) {
    var padding = '='.repeat((4 - value.length % 4) % 4);
    var base64 = (value + padding).replace(/-/g, '+').replace(/_/g, '/');
    var raw = atob(base64);
    var out = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
  }
  async function queueCount() {
    if (!navigator.serviceWorker || !navigator.serviceWorker.controller) return 0;
    return new Promise(function (resolve) {
      var channel = new MessageChannel();
      var done = false;
      channel.port1.onmessage = function (event) {
        if (!done) { done = true; resolve((event.data && event.data.count) || 0); }
      };
      navigator.serviceWorker.controller.postMessage(
        { type: 'hacko-queue-count' }, [channel.port2]);
      setTimeout(function () { if (!done) resolve(0); }, 1500);
    });
  }
  function openPwa() {
    openMem('Install and push', async function (box) {
      var standalone = window.matchMedia('(display-mode: standalone)').matches ||
        window.navigator.standalone === true;
      box.innerHTML = note(standalone
          ? 'Hacko is running as an installed app.'
          : 'Install Hacko for a home screen icon, offline shell and push.') +
        '<div class="mem-actions">' +
        btn('Install Hacko', 'id="mem-pwa-install"', true) +
        btn('Turn on push', 'id="mem-pwa-push"') +
        btn('Send a test push', 'id="mem-pwa-test"') +
        btn('Turn off push', 'id="mem-pwa-unpush"') + '</div>' +
        '<p class="mem-note" id="mem-pwa-note"></p>' +
        '<div class="panel-section"><div class="field-label">Offline queue</div>' +
        '<p class="mem-note" id="mem-pwa-queue">Checking...</p>' +
        '<div class="mem-actions">' +
        btn('Send queued messages now', 'id="mem-pwa-replay"') +
        btn('Check for updates', 'id="mem-pwa-update"') + '</div></div>' +
        '<div id="mem-pwa-subs"></div>';
      var noteEl = box.querySelector('#mem-pwa-note');
      async function showQueue() {
        var count = await queueCount();
        var el = box.querySelector('#mem-pwa-queue');
        if (el) {
          el.textContent = count
            ? count + ' message(s) waiting to send.'
            : 'No messages waiting. Messages sent offline queue here.';
        }
      }
      showQueue();
      box.querySelector('#mem-pwa-install').onclick = async function () {
        if (standalone) { H.toast('Already installed.'); return; }
        if (!installPrompt) {
          noteEl.textContent = 'Use your browser menu and choose Install app ' +
            'or Add to Home Screen.';
          return;
        }
        installPrompt.prompt();
        var choice = await installPrompt.userChoice.catch(function () { return null; });
        noteEl.textContent = choice && choice.outcome === 'accepted'
          ? 'Installing Hacko.'
          : 'Install cancelled.';
        installPrompt = null;
      };
      box.querySelector('#mem-pwa-push').onclick = async function () {
        try {
          if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
            throw new Error('Push is not available in this browser.');
          }
          var permission = await Notification.requestPermission();
          if (permission !== 'granted') {
            throw new Error('Notifications are blocked. Allow them in browser settings.');
          }
          var reg = await navigator.serviceWorker.ready;
          var keyData = await apiTry([
            ['/api/push/vapid'], ['/api/v2/push/vapid'],
            ['/api/push/vapid-public-key']
          ]);
          var key = keyData.publicKey || keyData.key ||
            (keyData.vapid && keyData.vapid.publicKey) || '';
          if (!key) throw new Error('This server has no push key set up.');
          var sub = await reg.pushManager.getSubscription();
          if (!sub) {
            sub = await reg.pushManager.subscribe({
              userVisibleOnly: true,
              applicationServerKey: urlBase64ToUint8(key)
            });
          }
          var json = sub.toJSON();
          await apiTry([
            ['/api/push/subscribe', { method: 'POST',
              body: { subscription: json, endpoint: json.endpoint,
                keys: json.keys, deviceId: deviceId, deviceName: deviceName } }],
            ['/api/v2/push/subscribe', { method: 'POST',
              body: { subscription: json } }]
          ]);
          await createExtra('push_subscription', null, null,
            { name: deviceName, endpoint: json.endpoint }).catch(function () {});
          noteEl.textContent = 'Push is on for this device.';
          H.toast('Push is on');
          drawSubs();
        } catch (err) { fail(err); }
      };
      box.querySelector('#mem-pwa-test').onclick = async function () {
        try {
          await apiTry([
            ['/api/push/test', { method: 'POST', body: { deviceId: deviceId } }],
            ['/api/v2/push/test', { method: 'POST', body: {} }]
          ]);
          H.toast('Test push sent');
        } catch (err) { fail(err); }
      };
      box.querySelector('#mem-pwa-unpush').onclick = async function () {
        try {
          var reg = await navigator.serviceWorker.ready;
          var sub = await reg.pushManager.getSubscription();
          var endpoint = sub ? sub.endpoint : '';
          if (sub) await sub.unsubscribe();
          await apiTry([
            ['/api/push/unsubscribe', { method: 'POST',
              body: { endpoint: endpoint, deviceId: deviceId } }],
            ['/api/push/subscribe', { method: 'DELETE',
              body: { endpoint: endpoint } }]
          ]).catch(function () {});
          noteEl.textContent = 'Push is off for this device.';
          drawSubs();
        } catch (err) { fail(err); }
      };
      box.querySelector('#mem-pwa-replay').onclick = function () {
        if (navigator.serviceWorker && navigator.serviceWorker.controller) {
          navigator.serviceWorker.controller.postMessage(
            { type: 'hacko-replay-queue',
              csrfToken: H.csrfToken ? H.csrfToken() : '' });
          H.toast('Sending queued messages');
          setTimeout(showQueue, 1500);
        } else H.toast('Offline queue is not ready yet.');
      };
      box.querySelector('#mem-pwa-update').onclick = async function () {
        try {
          var reg = await navigator.serviceWorker.getRegistration();
          if (!reg) { H.toast('No service worker yet. Reload the page.'); return; }
          await reg.update();
          H.toast(reg.waiting ? 'Update ready. Reload to use it.' : 'Up to date');
        } catch (err) { fail(err); }
      };
      function drawSubs() {
        extrasBlock(box.querySelector('#mem-pwa-subs'), {
          kind: 'push_subscription', heading: 'Push devices',
          fields: [
            { k: 'name', label: 'Device', req: true },
            { k: 'endpoint', label: 'Endpoint', wide: true }
          ]
        });
      }
      drawSubs();
    });
  }

  // ---- Import Slack export zip, export workspace ----
  function readZipEntries(buffer) {
    var view = new DataView(buffer);
    var bytes = new Uint8Array(buffer);
    var eocd = -1;
    for (var i = bytes.length - 22; i >= 0 && i > bytes.length - 70000; i--) {
      if (view.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) throw new Error('That file is not a zip.');
    var count = view.getUint16(eocd + 10, true);
    var offset = view.getUint32(eocd + 16, true);
    var entries = [];
    var decoder = new TextDecoder();
    for (var n = 0; n < count; n++) {
      if (view.getUint32(offset, true) !== 0x02014b50) break;
      var method = view.getUint16(offset + 10, true);
      var compressedSize = view.getUint32(offset + 20, true);
      var nameLen = view.getUint16(offset + 28, true);
      var extraLen = view.getUint16(offset + 30, true);
      var commentLen = view.getUint16(offset + 32, true);
      var localOffset = view.getUint32(offset + 42, true);
      var name = decoder.decode(bytes.slice(offset + 46, offset + 46 + nameLen));
      entries.push({ name: name, method: method,
        compressedSize: compressedSize, localOffset: localOffset });
      offset += 46 + nameLen + extraLen + commentLen;
    }
    return entries;
  }
  async function zipEntryText(buffer, entry) {
    var view = new DataView(buffer);
    var bytes = new Uint8Array(buffer);
    var local = entry.localOffset;
    if (view.getUint32(local, true) !== 0x04034b50) {
      throw new Error('Bad zip entry ' + entry.name);
    }
    var nameLen = view.getUint16(local + 26, true);
    var extraLen = view.getUint16(local + 28, true);
    var start = local + 30 + nameLen + extraLen;
    var data = bytes.slice(start, start + entry.compressedSize);
    if (entry.method === 0) return new TextDecoder().decode(data);
    if (entry.method === 8) {
      if (!window.DecompressionStream) {
        throw new Error('This browser cannot unzip. Try a newer browser.');
      }
      var stream = new Blob([data]).stream()
        .pipeThrough(new DecompressionStream('deflate-raw'));
      return await new Response(stream).text();
    }
    throw new Error('Unsupported zip compression in ' + entry.name);
  }
  async function parseSlackZip(file) {
    var buffer = await file.arrayBuffer();
    var entries = readZipEntries(buffer).filter(function (e) {
      return /\.json$/i.test(e.name) && !e.name.endsWith('/');
    });
    var users = [];
    var channels = [];
    var messages = [];
    var skipped = 0;
    for (var i = 0; i < entries.length; i++) {
      var entry = entries[i];
      var base = entry.name.split('/').pop().toLowerCase();
      var folder = entry.name.split('/').slice(0, -1).pop() || '';
      var isChannelFile = entry.name.indexOf('/') > 0 &&
        /^\d{4}-\d{2}-\d{2}\.json$/i.test(base);
      if (base !== 'users.json' && base !== 'channels.json' &&
          base !== 'groups.json' && base !== 'dms.json' && !isChannelFile) {
        skipped++;
        continue;
      }
      if (messages.length > 20000) { skipped++; continue; }
      var text = await zipEntryText(buffer, entry);
      var parsed;
      try { parsed = JSON.parse(text); } catch (e) { skipped++; continue; }
      if (!Array.isArray(parsed)) continue;
      if (base === 'users.json') {
        users = parsed.map(function (u) {
          var profile = u.profile || {};
          return { id: u.id, name: u.name,
            displayName: profile.display_name || profile.real_name ||
              u.real_name || u.name, email: profile.email || '' };
        });
      } else if (base === 'channels.json' || base === 'groups.json' ||
                 base === 'dms.json') {
        channels = channels.concat(parsed.map(function (c) {
          return { id: c.id, name: c.name || c.id,
            topic: (c.topic && c.topic.value) || '',
            purpose: (c.purpose && c.purpose.value) || '',
            members: c.members || [] };
        }));
      } else if (isChannelFile) {
        parsed.forEach(function (m) {
          if (messages.length >= 20000) return;
          if (!m || (!m.text && !m.files)) return;
          messages.push({
            channel: folder,
            user: m.user || m.bot_id || '',
            text: m.text || '',
            ts: m.ts || '',
            threadTs: m.thread_ts || ''
          });
        });
      }
    }
    return { users: users, channels: channels, messages: messages,
      skippedFiles: skipped };
  }
  function openImportExport() {
    openMem('Import and export', function (box) {
      if (!H.isAdmin()) {
        box.innerHTML = note('Import and export needs an admin account.');
        return;
      }
      box.innerHTML = note('Bring a Slack export in, or take this workspace out.') +
        '<div class="panel-section"><div class="field-label">Import from Slack</div>' +
        '<label>Slack export zip <input type="file" id="mem-import-file" accept=".zip"></label>' +
        '<label class="check-row"><input type="checkbox" id="mem-import-users" checked> Import people</label>' +
        '<label class="check-row"><input type="checkbox" id="mem-import-channels" checked> Import channels</label>' +
        '<label class="check-row"><input type="checkbox" id="mem-import-messages" checked> Import messages</label>' +
        '<div class="mem-actions">' +
        btn('Read zip', 'id="mem-import-read"', true) +
        btn('Import now', 'id="mem-import-run"') + '</div>' +
        '<div class="mem-result" id="mem-import-out"></div></div>' +
        '<div class="panel-section"><div class="field-label">Export this workspace</div>' +
        '<div class="mem-actions">' +
        btn('Download JSON', 'id="mem-export-json"', true) +
        btn('Download zip', 'id="mem-export-zip"') +
        btn('Analytics CSV', 'id="mem-export-csv"') + '</div></div>' +
        '<div id="mem-import-history"></div>';
      var parsed = null;
      box.querySelector('#mem-import-read').onclick = async function () {
        var input = box.querySelector('#mem-import-file');
        var file = input.files && input.files[0];
        var out = box.querySelector('#mem-import-out');
        if (!file) { H.toast('Choose a zip first.'); return; }
        out.textContent = 'Reading zip...';
        try {
          parsed = await parseSlackZip(file);
          out.textContent = 'Found ' + parsed.users.length + ' people, ' +
            parsed.channels.length + ' channels and ' +
            parsed.messages.length + ' messages.' +
            (parsed.skippedFiles
              ? ' Skipped ' + parsed.skippedFiles + ' other files.' : '') +
            '\nCheck the boxes, then tap Import now.';
        } catch (err) { out.textContent = err.message; }
      };
      box.querySelector('#mem-import-run').onclick = async function () {
        var out = box.querySelector('#mem-import-out');
        if (!parsed) { H.toast('Read a zip first.'); return; }
        var payload = {
          source: 'slack',
          users: box.querySelector('#mem-import-users').checked ? parsed.users : [],
          channels: box.querySelector('#mem-import-channels').checked
            ? parsed.channels : [],
          messages: box.querySelector('#mem-import-messages').checked
            ? parsed.messages : []
        };
        out.textContent = 'Importing...';
        try {
          var data = await apiTry([
            ['/api/import/slack', { method: 'POST', body: payload }],
            ['/api/v2/import/slack', { method: 'POST', body: payload }],
            ['/api/import', { method: 'POST', body: payload }]
          ]);
          out.textContent = resultText(data) || 'Import done.';
          await createExtra('import_record', null, null, {
            name: 'Slack import',
            users: payload.users.length,
            channels: payload.channels.length,
            messages: payload.messages.length
          }).catch(function () {});
          drawHistory();
          if (H.refreshState) H.refreshState();
        } catch (err) { out.textContent = err.message; }
      };
      box.querySelector('#mem-export-json').onclick = async function () {
        try {
          await downloadTry([
            '/api/export/workspace.json', '/api/export/workspace?format=json',
            '/api/v2/export/workspace.json', '/api/export.json'
          ], 'hacko-workspace.json');
          H.toast('Download started');
        } catch (err) { fail(err); }
      };
      box.querySelector('#mem-export-zip').onclick = async function () {
        try {
          await downloadTry([
            '/api/export/workspace.zip', '/api/export/workspace?format=zip',
            '/api/v2/export/workspace.zip', '/api/export.zip'
          ], 'hacko-workspace.zip');
          H.toast('Download started');
        } catch (err) { fail(err); }
      };
      box.querySelector('#mem-export-csv').onclick = async function () {
        try {
          await downloadTry([
            '/api/admin/analytics.csv', '/api/v2/admin/analytics.csv'
          ], 'hacko-analytics.csv');
          H.toast('Download started');
        } catch (err) { fail(err); }
      };
      function drawHistory() {
        extrasBlock(box.querySelector('#mem-import-history'), {
          kind: 'import_record', heading: 'Past imports',
          canWrite: function () { return H.isAdmin(); },
          fields: [
            { k: 'name', label: 'Name', req: true },
            { k: 'users', label: 'People', type: 'number' },
            { k: 'channels', label: 'Channels', type: 'number' },
            { k: 'messages', label: 'Messages', type: 'number' }
          ]
        });
      }
      drawHistory();
    });
  }

  // ---- Hub ----
  // role is the minimum role that sees the card: member, mod, admin, owner.
  function tool(group, label, desc, fn, role) {
    return { group: group, label: label, desc: desc, fn: fn,
      role: role || 'member' };
  }
  function genericTool(title, cfg) {
    return function () {
      openMem(title, function (box) { extrasBlock(box, cfg); });
    };
  }
  var TOOLS = [
    tool('Accounts', 'Accounts', 'Switch accounts, remember me settings', openAccounts),
    tool('Accounts', 'Trusted devices', 'Devices signed in to you', openDevices),
    tool('Accounts', 'Passkeys', 'Face, fingerprint or PIN login', openPasskeys),
    tool('Accounts', 'Magic links', 'Email login links', openMagic),
    tool('Accounts', 'Approve a login', 'Approve a code from another device',
      function () { openQrApprove(''); }),
    tool('Accounts', 'Servers', 'Other Hacko servers you use', openServers),

    tool('Connect', 'Connect directory', 'External people and shared invites',
      openConnect),

    tool('Recap and search', 'Recap', 'What you missed, daily recap settings', openRecap),
    tool('Recap and search', 'Search answers', 'Ask, with citations', openAnswer),
    tool('Recap and search', 'Writing help', 'Tidy a draft', openWriteHelp),
    tool('Recap and search', 'Translate', 'Translate a draft', openTranslate),
    tool('Recap and search', 'Search', 'Tabs, operators and sort', openSearchV2),

    tool('Work', 'Workflows', 'Build, run, trigger and past runs', openWorkflowsV2),
    tool('Work', 'Canvas', 'Comments, versions, share, embeds', openCanvasV2),
    tool('Work', 'Lists', 'Fields, views and automations', openListsV2),
    tool('Work', 'Clips', 'Transcripts, captions, playlists', openClipsV2),
    tool('Work', 'Huddles', 'Thread, recording and settings', openHuddlesV2),

    tool('You', 'Notifications', 'Inbox, keywords, focus time, badge',
      openNotifications),
    tool('You', 'Profile photo and cover',
      'Photos, working hours, busy times, pronunciation', openProfileMedia),
    tool('You', 'Accessibility', 'Keyboard, captions, alt text',
      openAccessibility),
    tool('You', 'Install and push', 'App install, push, offline queue', openPwa),

    tool('Apps', 'Apps', 'Install, shortcuts, home tabs, buttons', openAppsV2),

    tool('Admin', 'Admin', 'Analytics, bulk, retention, policy, audit', openAdminV2, 'admin'),
    tool('Admin', 'Import and export', 'Slack zip in, workspace out',
      openImportExport, 'admin')
  ];
  // One entry per remaining extras kind, so every kind is reachable and
  // does a real save and load.
  var KIND_TOOLS = [
    ['notification_inbox', 'Notification inbox', 'You'],
    ['focus_block', 'Focus blocks', 'You'],
    ['profile_photo', 'Profile photos', 'You'],
    ['profile_cover', 'Profile covers', 'You'],
    ['working_hours', 'Working hours list', 'You'],
    ['calendar_busy', 'Busy times list', 'You'],
    ['pronunciation', 'Pronunciations', 'You'],
    ['app_install', 'App installs', 'Apps'],
    ['app_shortcut', 'Shortcuts list', 'Apps'],
    ['push_subscription', 'Push subscriptions', 'You'],
    ['daily_recap_pref', 'Recap settings', 'Recap and search'],
    ['clip_playlist', 'Clip playlists', 'Work'],
    ['huddle_pref', 'Huddle settings', 'Work'],
    ['account_memory_pref', 'Account memory settings', 'Accounts'],
    ['remembered_server', 'Synced servers', 'Accounts'],
    ['search_answer', 'Saved answers', 'Recap and search'],
    ['connect_dm', 'Connect DMs list', 'Connect'],
    ['shared_invite', 'Shared invites list', 'Connect'],
    ['canvas_comment', 'Canvas comments', 'Work'],
    ['canvas_version', 'Canvas versions', 'Work'],
    ['canvas_share', 'Canvas sharing', 'Work'],
    ['canvas_embed', 'Canvas embeds', 'Work'],
    ['list_field', 'List fields', 'Work'],
    ['list_view', 'List views', 'Work'],
    ['list_automation', 'List automations', 'Work'],
    ['clip_comment', 'Clip comments', 'Work'],
    ['clip_transcript', 'Clip transcripts', 'Work'],
    ['clip_caption', 'Clip captions', 'Work'],
    ['huddle_thread', 'Huddle threads', 'Work'],
    ['huddle_recording', 'Huddle recordings', 'Work'],
    ['workflow_run', 'Workflow runs', 'Work'],
    ['workflow_permission', 'Workflow permissions', 'Work'],
    ['app_home', 'App home list', 'Apps'],
    ['bot_button', 'App buttons list', 'Apps'],
    ['bot_modal', 'App modals list', 'Apps'],
    ['external_directory', 'External directory list', 'Connect'],
    ['slash_directory', 'Slash command list', 'Apps'],
    ['import_record', 'Import records', 'Admin'],
    ['analytics_export', 'Analytics exports', 'Admin'],
    ['bulk_action', 'Bulk action history', 'Admin'],
    ['channel_retention', 'Channel retention list', 'Admin'],
    ['file_restriction', 'File restrictions list', 'Admin'],
    ['approved_domain', 'Approved domains', 'Admin'],
    ['auth_policy', 'Auth policy copies', 'Admin'],
    ['audit_stream', 'Audit destinations list', 'Admin']
  ];
  var CHANNEL_KINDS = {
    canvas_comment: 1, canvas_version: 1, canvas_share: 1, canvas_embed: 1,
    list_field: 1, list_view: 1, list_automation: 1, clip_comment: 1,
    clip_transcript: 1, clip_caption: 1, clip_playlist: 1,
    huddle_thread: 1, huddle_recording: 1, workflow_run: 1,
    workflow_permission: 1, bot_button: 1, bot_modal: 1,
    shared_invite: 1, channel_retention: 1
  };
  KIND_TOOLS.forEach(function (entry) {
    var kind = entry[0];
    var role = entry[2] === 'Admin' ? 'admin' : 'member';
    TOOLS.push(tool(entry[2], entry[1], 'Saved ' + entry[1].toLowerCase(),
      genericTool(entry[1], {
        kind: kind,
        canWrite: function () { return H.hasRole(role); },
        roomMode: CHANNEL_KINDS[kind] ? 'current' : 'none',
        note: CHANNEL_KINDS[kind] ? 'For ' + 'the current room.' : '',
        fields: [
          { k: 'name', label: 'Name', req: true },
          { k: 'text', label: 'Detail', type: 'area', rows: 3 },
          { k: 'url', label: 'Link', ph: 'https://' },
          { k: 'enabled', label: 'On', type: 'check' }
        ],
        defaults: { enabled: true }
      }), role));
  });

  function openHub() {
    var visible = TOOLS.filter(function (t) { return H.hasRole(t.role); });
    var groups = [];
    visible.forEach(function (t) {
      if (groups.indexOf(t.group) < 0) groups.push(t.group);
    });
    var activeGroup = '';
    var body = H.openPanel('Memory and more',
      note('Search or pick a group.') +
      '<input class="mem-hub-search" id="mem-hub-q" type="search" ' +
      'placeholder="Search tools" aria-label="Search tools">' +
      '<div class="mem-chips"><button type="button" class="mem-chip active" ' +
      'data-mem-group="">All</button>' +
      groups.map(function (g) {
        return '<button type="button" class="mem-chip" data-mem-group="' +
          esc(g) + '">' + esc(g) + '</button>';
      }).join('') + '</div><div id="mem-hub-list"></div>');
    function draw() {
      var q = body.querySelector('#mem-hub-q').value.trim().toLowerCase();
      var shown = visible.filter(function (t) {
        return (!activeGroup || t.group === activeGroup) &&
          (!q || (t.label + ' ' + t.desc + ' ' + t.group).toLowerCase()
            .indexOf(q) >= 0);
      });
      var html = '';
      groups.forEach(function (g) {
        var inGroup = shown.filter(function (t) { return t.group === g; });
        if (!inGroup.length) return;
        html += '<div class="mem-group">' + esc(g) + '</div><div class="mem-grid">' +
          inGroup.map(function (t) {
            return '<button type="button" class="mem-tool" data-mem-tool="' +
              esc(t.label) + '"><b>' + esc(t.label) + '</b><span>' +
              esc(t.desc) + '</span></button>';
          }).join('') + '</div>';
      });
      body.querySelector('#mem-hub-list').innerHTML =
        html || empty('No tools match.');
      body.querySelectorAll('[data-mem-tool]').forEach(function (b) {
        b.onclick = function () {
          var t = visible.find(function (x) { return x.label === b.dataset.memTool; });
          if (t) t.fn();
        };
      });
      body.querySelectorAll('[data-mem-group]').forEach(function (b) {
        b.classList.toggle('active', b.dataset.memGroup === activeGroup);
      });
    }
    body.querySelector('#mem-hub-q').addEventListener('input', draw);
    body.querySelectorAll('[data-mem-group]').forEach(function (b) {
      b.onclick = function () { activeGroup = b.dataset.memGroup; draw(); };
    });
    draw();
    setTimeout(function () {
      var input = body.querySelector('#mem-hub-q');
      if (input) input.focus();
    }, 40);
  }

  // ---- Wiring ----
  function wireAuth() {
    var rememberEl = $('auth-remember');
    if (rememberEl) {
      rememberEl.checked = rememberPref;
      rememberEl.addEventListener('change', function () {
        rememberPref = rememberEl.checked;
        lsSet('hacko-remember', rememberPref);
      });
    }
    var nameEl = $('auth-device-name');
    if (nameEl) {
      nameEl.value = deviceName;
      nameEl.addEventListener('change', function () {
        deviceName = nameEl.value.trim() || deviceName;
        lsSet('hacko-device-name', deviceName);
      });
    }
    var usernameEl = $('auth-username');
    var magicIdentity = $('magic-identity');
    if (usernameEl && magicIdentity) {
      usernameEl.addEventListener('input', function () {
        if (!magicIdentity.dataset.touched) magicIdentity.value = usernameEl.value;
      });
      magicIdentity.addEventListener('input', function () {
        magicIdentity.dataset.touched = '1';
      });
    }
    var magicBtn = $('magic-btn');
    if (magicBtn) {
      magicBtn.onclick = async function () {
        var identity = (magicIdentity && magicIdentity.value.trim()) ||
          (usernameEl && usernameEl.value.trim()) || '';
        if (!identity) {
          H.toast('Add your username or email first.');
          if (magicIdentity) magicIdentity.focus();
          return;
        }
        magicBtn.disabled = true;
        try {
          await requestMagic(identity);
          var noteEl = $('auth-alt-note');
          if (noteEl) {
            noteEl.textContent = 'If that account exists, a magic link ' +
              'is on its way. Check your email.';
          }
          announce('Magic link requested');
        } catch (err) { fail(err); }
        magicBtn.disabled = false;
      };
    }
    var passkeyBtn = $('passkey-login-btn');
    if (passkeyBtn) {
      passkeyBtn.onclick = async function () {
        passkeyBtn.disabled = true;
        try {
          await passkeyLogin(usernameEl ? usernameEl.value.trim() : '');
        } catch (err) { fail(err); }
        passkeyBtn.disabled = false;
      };
    }
    var qrBtn = $('qr-login-btn');
    if (qrBtn) {
      qrBtn.onclick = function () { startQrLogin($('qr-login-area')); };
    }
    drawRecentAccounts();
  }
  function wireAppButtons() {
    var map = [
      ['mem-rail-btn', openHub],
      ['mem-more-btn', openHub],
      ['account-switch-btn', openAccounts],
      ['workspace-switch-btn', openServers]
    ];
    map.forEach(function (entry) {
      var el = $(entry[0]);
      if (el && !el.dataset.memWired) {
        el.dataset.memWired = '1';
        el.addEventListener('click', entry[1]);
      }
    });
  }
  function handleShareTarget(params) {
    var title = params.get('share_title') || '';
    var text = params.get('share_text') || '';
    var url = params.get('share_url') || '';
    if (!title && !text && !url) return;
    var combined = [title, text, url].filter(Boolean).join('\n');
    var tries = 0;
    var timer = setInterval(function () {
      tries++;
      var input = $('composer-input');
      if (state.me && input && !$('app').classList.contains('hidden')) {
        clearInterval(timer);
        input.value = combined;
        input.focus();
        input.dispatchEvent(new Event('input'));
        if (H.autoGrow) H.autoGrow(input);
        if (H.refreshComposer) H.refreshComposer();
        H.toast('Shared text added to the composer');
      } else if (tries > 30) {
        clearInterval(timer);
        lsSet('hacko-shared-text', combined);
      }
    }, 500);
  }
  function handleShortcut(params) {
    var shortcut = params.get('shortcut');
    var qr = params.get('qr');
    if (!shortcut && !qr) return;
    var tries = 0;
    var timer = setInterval(function () {
      tries++;
      if (state.me && !$('app').classList.contains('hidden')) {
        clearInterval(timer);
        if (qr) openQrApprove(qr);
        else if (shortcut === 'search') openSearchV2();
        else if (shortcut === 'accounts') openAccounts();
        else if (shortcut === 'tools') openHub();
      } else if (tries > 30) clearInterval(timer);
    }, 500);
  }
  function wireKeyboard() {
    document.addEventListener('keydown', function (e) {
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
      if (lsGet('hacko-channel-arrows', true) === false) return;
      var target = e.target;
      var item = target && target.closest
        ? target.closest('#channel-list .room-item, #dm-list .room-item, ' +
            '#view-list .room-item')
        : null;
      if (!item) return;
      var list = item.parentNode;
      var items = Array.from(list.querySelectorAll('.room-item'));
      var index = items.indexOf(item);
      var next = items[index + (e.key === 'ArrowDown' ? 1 : -1)];
      if (!next) return;
      e.preventDefault();
      items.forEach(function (i) { i.tabIndex = -1; });
      next.tabIndex = 0;
      next.focus();
    });
    // Make sidebar rooms reachable by keyboard.
    var observer = new MutationObserver(function () {
      document.querySelectorAll(
        '#channel-list .room-item, #dm-list .room-item, #view-list .room-item')
        .forEach(function (item) {
          if (!item.dataset.memKeys) {
            item.dataset.memKeys = '1';
            item.tabIndex = -1;
            item.setAttribute('role', 'button');
            item.addEventListener('keydown', function (e) {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                item.click();
              }
            });
          }
        });
    });
    var sidebar = $('sidebar');
    if (sidebar) observer.observe(sidebar, { childList: true, subtree: true });
  }
  function registerServiceWorker() {
    if (!('serviceWorker' in navigator)) return;
    if (location.protocol !== 'https:' && location.hostname !== 'localhost' &&
        location.hostname !== '127.0.0.1') return;
    navigator.serviceWorker.register('/sw.js',
      { updateViaCache: 'none' }).then(function (reg) {
      if (reg.update) reg.update().catch(function () {});
      reg.addEventListener('updatefound', function () {
        var worker = reg.installing;
        if (!worker) return;
        worker.addEventListener('statechange', function () {
          if (worker.state === 'installed' && navigator.serviceWorker.controller) {
            H.toast('Hacko update ready. Reload to use it.');
          }
        });
      });
    }).catch(function () {});
    navigator.serviceWorker.addEventListener('message', function (event) {
      var data = event.data || {};
      if (data.type === 'hacko-queue-sent') {
        H.toast(data.count + ' queued message(s) sent');
        announce('Queued messages sent');
        if (H.refreshState) H.refreshState();
      }
      if (data.type === 'hacko-open' && data.url) {
        try {
          var url = new URL(data.url, location.origin);
          var room = url.searchParams.get('room');
          if (room && H.openRoom) H.openRoom(room, 'channel');
        } catch (e) {}
      }
    });
    window.addEventListener('online', function () {
      H.toast('Back online');
      announce('Back online');
      if (navigator.serviceWorker.controller) {
        navigator.serviceWorker.controller.postMessage(
          { type: 'hacko-replay-queue',
            csrfToken: H.csrfToken ? H.csrfToken() : '' });
      }
    });
    window.addEventListener('offline', function () {
      H.toast('Offline. Messages will queue.');
      announce('Offline. Messages will queue.');
    });
  }
  function onShowApp() {
    wireAppButtons();
    var shared = lsGet('hacko-shared-text', '');
    if (shared) {
      lsSet('hacko-shared-text', '');
      var input = $('composer-input');
      if (input && !input.value) {
        input.value = shared;
        input.dispatchEvent(new Event('input'));
        if (H.refreshComposer) H.refreshComposer();
      }
    }
    if (lsGet('hacko-captions', false) === true) {
      document.body.classList.add('mem-captions-on');
    }
    var huddlePrefs = lsGet('hacko-huddle-prefs', {});
    if (huddlePrefs && huddlePrefs.blur) {
      document.body.classList.add('mem-blur-video');
    }
    // Badge from unread inbox, best effort.
    extras('notification_inbox').then(function (items) {
      var unread = items.filter(function (i) { return !dataOf(i).read; }).length;
      var prefs = lsGet('hacko-notify-prefs', {});
      if (prefs.badge !== false) syncBadge(unread);
      if (unread > 0) announce(unread + ' unread notifications');
    }).catch(function () {});
  }
  var prevOnShowApp = H.onShowApp;
  H.onShowApp = function () {
    if (prevOnShowApp) prevOnShowApp();
    onShowApp();
  };

  window.HackoMemory = {
    deviceId: deviceId,
    get deviceName() { return deviceName; },
    get remember() { return rememberPref; },
    openHub: openHub,
    openAccounts: openAccounts,
    openServers: openServers,
    openDevices: openDevices,
    openPasskeys: openPasskeys,
    tools: TOOLS.map(function (t) { return t.label; }),
    announce: announce
  };
  H.openMemoryHub = openHub;
  H.MEMORY_FEATURES = TOOLS.map(function (t) { return t.label; });

  function init() {
    wireAuth();
    wireAppButtons();
    wireKeyboard();
    registerServiceWorker();
    var params = new URLSearchParams(location.search);
    // api.js already stripped ?magic= from the URL; read it from memory.
    var magic = H.pendingMagic || params.get('magic') || params.get('magic_token');
    delete H.pendingMagic;
    if (magic) {
      var noteEl = $('auth-alt-note');
      if (noteEl) noteEl.textContent = 'Logging in with your magic link...';
      consumeMagic(magic).then(function () {
        params.delete('magic');
        params.delete('magic_token');
        var clean = location.pathname +
          (params.toString() ? '?' + params.toString() : '');
        history.replaceState(null, '', clean);
      }).catch(function (err) {
        if (noteEl) noteEl.textContent = err.message;
        fail(err);
      });
    }
    handleShareTarget(params);
    handleShortcut(params);
    // Recent accounts can appear after logout returns to the login screen.
    var auth = $('auth');
    if (auth && window.MutationObserver) {
      var wasHidden = auth.classList.contains('hidden');
      new MutationObserver(function () {
        var hidden = auth.classList.contains('hidden');
        if (wasHidden && !hidden) drawRecentAccounts();
        wasHidden = hidden;
      }).observe(auth, { attributes: true, attributeFilter: ['class'] });
    }
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})(window.Hacko);
