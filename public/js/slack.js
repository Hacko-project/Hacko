'use strict';
/* Extra tools for Hacko. Original plain UI. All user text is escaped. */
(function (H) {
  var state = H.state;
  var $ = H.$;
  var esc = H.esc;

  function arr(v) { return Array.isArray(v) ? v : []; }
  function dataOf(item) { return (item && item.data && typeof item.data === 'object') ? item.data : {}; }
  function userName(id) {
    var u = H.userById(id);
    return u ? u.displayName : String(id || '');
  }
  function channelName(id) {
    var c = H.channelById(id);
    return c ? '#' + c.name : String(id || '');
  }
  function currentChannel() {
    return state.roomKind === 'channel' ? H.channelById(state.room) : null;
  }
  function roomLabel() { return H.roomName(state.room) || 'this room'; }
  function fail(err) { H.toast((err && err.message) || String(err)); }
  function lsGet(key, fallback) {
    try {
      var v = localStorage.getItem(key);
      return v == null ? fallback : JSON.parse(v);
    } catch (e) { return fallback; }
  }
  function lsSet(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); } catch (e) {}
  }
  function when(ts) { return ts ? H.dateTimeLabel(ts) : ''; }

  // ---- extras API ----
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

  // ---- small html builders (values always escaped) ----
  function btn(label, attrs, primary) {
    return '<button type="button" class="' +
      (primary ? 'btn-primary' : 'btn-secondary') + ' small-btn" ' +
      (attrs || '') + '>' + esc(label) + '</button>';
  }
  function row(title, sub, actions) {
    return '<div class="list-row"><div class="list-row-main">' +
      '<div class="list-row-title">' + esc(title) + '</div>' +
      (sub ? '<div class="list-row-sub">' + esc(sub) + '</div>' : '') +
      '</div><div class="sx-row-actions">' + (actions || '') + '</div></div>';
  }
  function note(text) { return '<p class="sx-note">' + esc(text) + '</p>'; }
  function empty(text) { return '<p class="panel-note">' + esc(text) + '</p>'; }
  function tabsHtml(tabs, active) {
    return '<div class="sx-tabs">' + tabs.map(function (t) {
      return '<button type="button" class="sx-tab' + (t[0] === active ? ' active' : '') +
        '" data-sx-tab="' + esc(t[0]) + '">' + esc(t[1]) + '</button>';
    }).join('') + '</div>';
  }
  function wireTabs(box, fn) {
    box.querySelectorAll('[data-sx-tab]').forEach(function (b) {
      b.onclick = function () { fn(b.dataset.sxTab); };
    });
  }
  function userOptions(selected, includeMe) {
    return state.users.filter(function (u) {
      return includeMe || !state.me || u.id !== state.me.id;
    }).map(function (u) {
      return '<option value="' + esc(u.id) + '"' +
        (u.id === selected ? ' selected' : '') + '>' + esc(u.displayName) +
        ' (@' + esc(u.username) + ')</option>';
    }).join('');
  }
  function channelOptions(selected, joinedOnly) {
    return state.channels.filter(function (c) {
      return !joinedOnly || H.isJoined(c);
    }).map(function (c) {
      return '<option value="' + esc(c.id) + '"' +
        (c.id === selected ? ' selected' : '') + '>#' + esc(c.name) + '</option>';
    }).join('');
  }
  function fieldHtml(f, value) {
    var id = 'sx-f-' + f.k;
    var wide = f.wide || f.type === 'area' || f.type === 'users';
    var open = '<label' + (wide ? ' class="sx-wide"' : '') + '>' + esc(f.label) + ' ';
    if (f.type === 'area') {
      return open + '<textarea id="' + id + '" rows="' + (f.rows || 3) +
        '" placeholder="' + esc(f.ph || '') + '">' + esc(value || '') +
        '</textarea></label>';
    }
    if (f.type === 'select') {
      return open + '<select id="' + id + '">' + arr(f.options).map(function (o) {
        var v = Array.isArray(o) ? o[0] : o;
        var l = Array.isArray(o) ? o[1] : o;
        return '<option value="' + esc(v) + '"' +
          (String(v) === String(value == null ? '' : value) ? ' selected' : '') +
          '>' + esc(l) + '</option>';
      }).join('') + '</select></label>';
    }
    if (f.type === 'check') {
      return '<label class="check-row"><input type="checkbox" id="' + id + '"' +
        (value ? ' checked' : '') + '> ' + esc(f.label) + '</label>';
    }
    if (f.type === 'user') {
      return open + '<select id="' + id + '">' +
        (f.optional ? '<option value="">Nobody</option>' : '') +
        userOptions(value, true) + '</select></label>';
    }
    if (f.type === 'channel') {
      return open + '<select id="' + id + '">' +
        (f.optional ? '<option value="">None</option>' : '') +
        channelOptions(value, false) + '</select></label>';
    }
    if (f.type === 'users') {
      var picked = arr(value);
      return '<div class="sx-wide"><div class="field-label">' + esc(f.label) +
        '</div><div class="sx-checks" id="' + id + '">' +
        state.users.map(function (u) {
          return '<label class="check-row"><input type="checkbox" value="' +
            esc(u.id) + '"' + (picked.indexOf(u.id) >= 0 ? ' checked' : '') +
            '> ' + esc(u.displayName) + ' (@' + esc(u.username) + ')</label>';
        }).join('') + '</div></div>';
    }
    var type = f.type || 'text';
    return open + '<input id="' + id + '" type="' + esc(type) +
      '" placeholder="' + esc(f.ph || '') + '" value="' + esc(value == null ? '' : value) +
      '"></label>';
  }
  function readField(box, f) {
    var el = box.querySelector('#sx-f-' + f.k);
    if (!el) return '';
    if (f.type === 'check') return !!el.checked;
    if (f.type === 'users') {
      return Array.from(el.querySelectorAll('input:checked')).map(function (i) {
        return i.value;
      });
    }
    var v = el.value.trim ? el.value.trim() : el.value;
    if (f.type === 'number') return v === '' ? '' : Number(v);
    return v;
  }
  function setField(box, f, value) {
    var el = box.querySelector('#sx-f-' + f.k);
    if (!el) return;
    if (f.type === 'check') el.checked = !!value;
    else if (f.type === 'users') {
      el.querySelectorAll('input').forEach(function (i) {
        i.checked = arr(value).indexOf(i.value) >= 0;
      });
    } else el.value = value == null ? '' : value;
  }

  function openTool(title, render) {
    var body = H.openPanel(title,
      '<button type="button" class="sx-back" id="sx-back">Back to tools</button>' +
      '<div id="sx-content"><p class="panel-note">Loading...</p></div>');
    body.querySelector('#sx-back').onclick = function () { H.openToolsHub(); };
    var box = body.querySelector('#sx-content');
    try {
      var out = render(box, body);
      if (out && out.catch) {
        out.catch(function (err) {
          box.innerHTML = '<p class="panel-error">' + esc(err.message || err) + '</p>';
        });
      }
    } catch (err) {
      box.innerHTML = '<p class="panel-error">' + esc(err.message || err) + '</p>';
    }
    return body;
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
  function messageRow(m, extra) {
    var author = m.author || userName(m.authorId) || 'Someone';
    var sub = author + ' in ' + H.roomName(m.room) +
      (m.ts ? ' - ' + when(m.ts) : '');
    return row(m.text || (m.poll && m.poll.question) || 'Attachment', sub,
      (extra || '') + btn('Open', 'data-sx-open-msg="' + esc(m.id) +
        '" data-sx-open-room="' + esc(m.room || '') + '" data-sx-open-ts="' +
        esc(m.ts || '') + '"'));
  }
  function wireOpenMsg(box) {
    box.querySelectorAll('[data-sx-open-msg]').forEach(function (b) {
      b.onclick = function () {
        H.closeOverlays();
        H.gotoMessage({ id: b.dataset.sxOpenMsg, room: b.dataset.sxOpenRoom,
          ts: Number(b.dataset.sxOpenTs) || 0 });
      };
    });
  }
  function showOnce(box, label, value) {
    var div = document.createElement('div');
    div.className = 'sx-token';
    div.innerHTML = '<b>' + esc(label) + '</b>' +
      '<input readonly value="' + esc(value) + '">' +
      btn('Copy', 'data-sx-copy-once="1"');
    div.querySelector('[data-sx-copy-once]').onclick = function () {
      H.copyText(value);
    };
    box.insertBefore(div, box.firstChild);
  }

  // Generic list + form panel backed by one extras kind.
  function extrasPanel(title, cfg) {
    return openTool(title, async function (box) {
      var editing = null;
      var roomMode = cfg.roomMode || 'none';
      function roomValue() {
        if (cfg.roomValue) return cfg.roomValue;
        if (roomMode === 'current') return state.room || null;
        if (roomMode === 'pick') {
          var sel = box.querySelector('#sx-room-pick');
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
        var keys = cfg.titleKeys || ['name', 'title', 'label', 'text', 'handle', 'q'];
        for (var i = 0; i < keys.length; i++) {
          if (d[keys[i]]) return String(d[keys[i]]);
        }
        return cfg.itemLabel || title;
      }
      function subFor(item) {
        var d = dataOf(item);
        if (cfg.sub) return cfg.sub(item, d);
        var bits = [];
        (cfg.fields || []).forEach(function (f) {
          if (/secret|token|password/i.test(f.k)) return;
          var v = d[f.k];
          if (v === '' || v == null || v === false) return;
          if (Array.isArray(v)) {
            if (v.length) bits.push(f.label + ': ' + v.map(userName).join(', '));
          } else if (f.type === 'user') bits.push(f.label + ': ' + userName(v));
          else if (f.type === 'channel') bits.push(f.label + ': ' + channelName(v));
          else if (f.type === 'check') bits.push(f.label);
          else bits.push(f.label + ': ' + v);
        });
        if (item.room) bits.push(H.roomName(item.room));
        if (item.created) bits.push(when(item.created));
        return bits.join(' - ');
      }
      async function draw() {
        var items = [];
        try { items = await extras(cfg.kind, listRoom()); }
        catch (err) { box.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>'; return; }
        if (cfg.filter) items = items.filter(cfg.filter);
        // cfg.canWrite may be a boolean or a function checked each draw.
        var canWrite = cfg.canWrite === undefined ? true
          : typeof cfg.canWrite === 'function' ? !!cfg.canWrite()
          : !!cfg.canWrite;
        var formFields = (cfg.fields || []).map(function (f) {
          return fieldHtml(f, (cfg.defaults || {})[f.k]);
        }).join('');
        var formHtml = canWrite
          ? '<div class="panel-section"><div class="field-label" id="sx-form-title">' +
            esc(cfg.createLabel || 'Add') + '</div>' +
            (roomMode === 'pick'
              ? '<label>Channel <select id="sx-room-pick">' +
                channelOptions(state.roomKind === 'channel' ? state.room : '', false) +
                '</select></label>'
              : '') +
            '<div class="sx-form-grid">' + formFields + '</div>' +
            '<div class="modal-actions" style="justify-content:flex-start">' +
            btn(cfg.createLabel || 'Add', 'id="sx-save"', true) +
            btn('Clear', 'id="sx-clear" style="display:none"') +
            '</div></div>'
          : '';
        box.innerHTML =
          (cfg.note ? note(cfg.note) : '') +
          (roomMode === 'current'
            ? note('Room: ' + roomLabel())
            : '') +
          formHtml +
          '<div id="sx-list">' + (items.length ? items.map(function (item) {
            var acts = '';
            (cfg.actions || []).forEach(function (a, i) {
              acts += btn(a.label, 'data-sx-act="' + i + '" data-sx-id="' + esc(item.id) + '"');
            });
            if (canWrite) {
              acts += btn('Edit', 'data-sx-edit="' + esc(item.id) + '"');
              acts += btn(cfg.deleteLabel || 'Delete', 'data-sx-del="' + esc(item.id) + '"');
            }
            return row(titleFor(item), subFor(item), acts);
          }).join('') : empty(cfg.emptyText || 'Nothing here yet.')) + '</div>';
        box.querySelectorAll('[data-sx-del]').forEach(function (b) {
          b.onclick = async function () {
            try { await deleteExtra(b.dataset.sxDel); H.toast('Deleted'); draw(); }
            catch (err) { fail(err); }
          };
        });
        box.querySelectorAll('[data-sx-edit]').forEach(function (b) {
          b.onclick = function () {
            var item = items.find(function (i) { return i.id === b.dataset.sxEdit; });
            if (!item) return;
            editing = item;
            var d = dataOf(item);
            (cfg.fields || []).forEach(function (f) { setField(box, f, d[f.k]); });
            box.querySelector('#sx-form-title').textContent = 'Edit';
            box.querySelector('#sx-save').textContent = 'Save changes';
            box.querySelector('#sx-clear').style.display = '';
            box.querySelector('#sx-save').scrollIntoView({ block: 'nearest' });
          };
        });
        box.querySelectorAll('[data-sx-act]').forEach(function (b) {
          b.onclick = function () {
            var item = items.find(function (i) { return i.id === b.dataset.sxId; });
            var act = (cfg.actions || [])[Number(b.dataset.sxAct)];
            if (item && act) act.fn(item, draw, box);
          };
        });
        var clearBtn = box.querySelector('#sx-clear');
        if (clearBtn) clearBtn.onclick = function () { editing = null; draw(); };
        var saveBtn = box.querySelector('#sx-save');
        if (saveBtn) saveBtn.onclick = async function () {
          var data = Object.assign({}, cfg.defaults || {});
          var targetId = null;
          var missing = '';
          (cfg.fields || []).forEach(function (f) {
            var v = readField(box, f);
            if (f.req && (v === '' || (Array.isArray(v) && !v.length))) missing = f.label;
            if (f.target) targetId = v || null;
            else data[f.k] = v;
          });
          if (missing) { H.toast('Fill in ' + missing + '.'); return; }
          if (cfg.prepare) {
            var prep = cfg.prepare(data, box);
            if (prep === false) return;
            if (prep) data = prep;
          }
          try {
            if (editing) {
              await patchExtra(editing.id,
                Object.assign({}, dataOf(editing), data));
              H.toast('Saved');
              editing = null;
              draw();
            } else {
              var resp = await createExtra(cfg.kind, roomValue(), targetId, data);
              H.toast('Saved');
              await draw();
              var token = resp && (resp.inviteToken || resp.apiToken);
              if (token) {
                showOnce(box, cfg.onceLabel || 'Copy this now. It is shown once.',
                  cfg.onceValue ? cfg.onceValue(token, resp) : token);
              }
              if (cfg.onCreated) cfg.onCreated(resp, box, draw);
            }
          } catch (err) { fail(err); }
        };
        if (cfg.afterDraw) cfg.afterDraw(box, items, draw);
      }
      await draw();
    });
  }
  function simpleExtras(title, kind, noteText, fields, extra) {
    return function () {
      extrasPanel(title, Object.assign({
        kind: kind, note: noteText, fields: fields
      }, extra || {}));
    };
  }
  // Same, but only people with the role can add, edit or delete.
  function roleExtras(role) {
    return function (title, kind, noteText, fields, extra) {
      return simpleExtras(title, kind, noteText, fields, Object.assign({
        canWrite: function () { return H.hasRole(role); }
      }, extra || {}));
    };
  }
  var adminExtras = roleExtras('admin');
  var modExtras = roleExtras('mod');

  // ---- Views ----
  function openActivity(tab) {
    tab = tab || 'mentions';
    openTool('Activity', async function (box) {
      box.innerHTML = tabsHtml(
        [['mentions', 'Mentions'], ['reactions', 'Reactions'], ['threads', 'Threads']],
        tab) + '<div id="sx-act"><p class="panel-note">Loading...</p></div>';
      wireTabs(box, openActivity);
      var out = box.querySelector('#sx-act');
      if (tab === 'mentions') {
        var local = state.messages.filter(function (m) {
          return H.mentionsMe(m.text) && (!state.me || m.authorId !== state.me.id);
        });
        var found = local.slice();
        if (state.me) {
          try {
            var d = await H.api('/api/search?q=' +
              encodeURIComponent('@' + state.me.username));
            arr(d.results || d.messages).forEach(function (m) {
              if (!found.some(function (x) { return x.id === m.id; })) found.push(m);
            });
          } catch (e) { fail(e); }
        }
        found.sort(function (a, b) { return (b.ts || 0) - (a.ts || 0); });
        out.innerHTML = found.length
          ? found.map(function (m) { return messageRow(m); }).join('')
          : empty('No mentions found.');
        wireOpenMsg(out);
      } else if (tab === 'reactions') {
        try {
          var rd = await H.api('/api/activity/reactions');
          var raw = arr(rd.items || rd.reactions || rd.results || rd.messages);
          var rows = [];
          raw.forEach(function (item) {
            var msg = item.message || item;
            var room = item.room || msg.room || '';
            var ts = item.ts || item.created || msg.ts || 0;
            if (item.emoji || item.reaction) {
              rows.push({
                id: item.messageId || msg.id, room: room, ts: ts,
                text: msg.text || item.text || 'Attachment',
                who: (item.emoji || item.reaction) + ' ' +
                  userName(item.userId || item.by || item.authorId)
              });
            } else if (msg.reactions && Object.keys(msg.reactions).length) {
              rows.push({
                id: msg.id, room: room, ts: ts,
                text: msg.text || 'Attachment',
                who: Object.keys(msg.reactions).map(function (e) {
                  return e + ' ' + arr(msg.reactions[e]).map(userName).join(', ');
                }).join(' - ')
              });
            } else if (msg.id) {
              rows.push({ id: msg.id, room: room, ts: ts,
                text: msg.text || 'Attachment', who: '' });
            }
          });
          rows.sort(function (a, b) { return (b.ts || 0) - (a.ts || 0); });
          out.innerHTML = rows.length ? rows.map(function (r) {
            return row(r.text,
              (r.who ? r.who + ' - ' : '') + H.roomName(r.room) +
              (r.ts ? ' - ' + when(r.ts) : ''),
              btn('Open', 'data-sx-open-msg="' + esc(r.id) +
                '" data-sx-open-room="' + esc(r.room) +
                '" data-sx-open-ts="' + esc(r.ts || '') + '"'));
          }).join('') : empty('No reactions on your messages yet.');
          wireOpenMsg(out);
        } catch (err) {
          out.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        }
      } else {
        try {
          var td = await H.api('/api/threads');
          var threads = arr(td.threads || td.results);
          out.innerHTML = threads.length ? threads.map(function (t) {
            var parent = t.parent || t.message || t;
            return row(parent.text || t.text || 'Thread',
              H.roomName(t.room || parent.room) + ' - ' +
              (t.replyCount || parent.replyCount || 0) + ' replies',
              btn('Open thread', 'data-sx-thread="' +
                esc(t.parentId || t.id || parent.id) + '" data-sx-room="' +
                esc(t.room || parent.room || '') + '"'));
          }).join('') : empty('No threads yet.');
          out.querySelectorAll('[data-sx-thread]').forEach(function (b) {
            b.onclick = async function () {
              H.closeOverlays();
              if (b.dataset.sxRoom && b.dataset.sxRoom !== state.room) {
                await H.openRoom(b.dataset.sxRoom,
                  String(b.dataset.sxRoom).startsWith('dm.') ? 'dm' : 'channel');
              }
              H.openThread(b.dataset.sxThread);
            };
          });
        } catch (err) { out.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>'; }
      }
    });
  }

  function openLater() {
    openTool('Later', async function (box) {
      var sections = [];
      var items = [];
      try {
        sections = await extras('saved_section');
        items = await extras('later_item');
      } catch (err) { box.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>'; return; }
      var savedMsgs = [];
      try {
        var sd = await H.api('/api/saved');
        savedMsgs = arr(sd.messages);
      } catch (e) { fail(e); }
      function sectionName(id) {
        var s = sections.find(function (x) { return x.id === id; });
        return s ? (dataOf(s).name || 'Section') : 'No section';
      }
      box.innerHTML = note('Saved messages and things you put off. Put each one in a section.') +
        '<div class="field-label">Sections</div>' +
        (sections.length ? sections.map(function (s) {
          return row(dataOf(s).name || 'Section', '',
            btn('Delete', 'data-sx-sec-del="' + esc(s.id) + '"'));
        }).join('') : empty('No sections yet.')) +
        '<div class="inline-row"><input id="sx-sec-name" placeholder="New section name">' +
        btn('Add section', 'id="sx-sec-add"', true) + '</div>' +
        '<div class="panel-section"><div class="field-label">Later items</div>' +
        (items.length ? items.map(function (item) {
          var d = dataOf(item);
          return row(d.text || d.title || 'Later item',
            sectionName(d.sectionId) + (d.due ? ' - due ' + d.due : '') +
            (item.room ? ' - ' + H.roomName(item.room) : ''),
            btn('Done', 'data-sx-later-del="' + esc(item.id) + '"') +
            (item.targetId && item.room
              ? btn('Open', 'data-sx-open-msg="' + esc(item.targetId) +
                '" data-sx-open-room="' + esc(item.room) + '" data-sx-open-ts=""')
              : ''));
        }).join('') : empty('Nothing saved for later.')) +
        '<label>New later item <input id="sx-later-text" placeholder="What to come back to"></label>' +
        '<div class="sx-form-grid">' +
        '<label>Section <select id="sx-later-sec"><option value="">No section</option>' +
        sections.map(function (s) {
          return '<option value="' + esc(s.id) + '">' +
            esc(dataOf(s).name || 'Section') + '</option>';
        }).join('') + '</select></label>' +
        '<label>Due <input id="sx-later-due" type="date"></label></div>' +
        btn('Add for later', 'id="sx-later-add"', true) + '</div>' +
        '<div class="panel-section"><div class="field-label">Saved messages</div>' +
        (savedMsgs.length ? savedMsgs.map(function (m) {
          var assign = items.find(function (i) { return i.targetId === m.id; });
          return messageRow(m,
            '<select data-sx-assign="' + esc(m.id) + '" data-sx-room="' +
            esc(m.room || '') + '" aria-label="Section">' +
            '<option value="">No section</option>' +
            sections.map(function (s) {
              return '<option value="' + esc(s.id) + '"' +
                (assign && dataOf(assign).sectionId === s.id ? ' selected' : '') +
                '>' + esc(dataOf(s).name || 'Section') + '</option>';
            }).join('') + '</select>');
        }).join('') : empty('No saved messages.')) + '</div>';
      wireOpenMsg(box);
      box.querySelector('#sx-sec-add').onclick = async function () {
        var name = box.querySelector('#sx-sec-name').value.trim();
        if (!name) return;
        try { await createExtra('saved_section', null, null, { name: name }); openLater(); }
        catch (err) { fail(err); }
      };
      box.querySelectorAll('[data-sx-sec-del]').forEach(function (b) {
        b.onclick = async function () {
          try { await deleteExtra(b.dataset.sxSecDel); openLater(); } catch (err) { fail(err); }
        };
      });
      box.querySelector('#sx-later-add').onclick = async function () {
        var text = box.querySelector('#sx-later-text').value.trim();
        if (!text) { H.toast('Write the item first.'); return; }
        try {
          await createExtra('later_item', state.room || null, null, {
            text: text,
            sectionId: box.querySelector('#sx-later-sec').value,
            due: box.querySelector('#sx-later-due').value
          });
          openLater();
        } catch (err) { fail(err); }
      };
      box.querySelectorAll('[data-sx-later-del]').forEach(function (b) {
        b.onclick = async function () {
          try { await deleteExtra(b.dataset.sxLaterDel); openLater(); } catch (err) { fail(err); }
        };
      });
      box.querySelectorAll('[data-sx-assign]').forEach(function (sel) {
        sel.onchange = async function () {
          try {
            var existing = items.find(function (i) {
              return i.targetId === sel.dataset.sxAssign;
            });
            if (existing) {
              await patchExtra(existing.id, Object.assign({}, dataOf(existing),
                { sectionId: sel.value }));
            } else {
              var msg = savedMsgs.find(function (m) { return m.id === sel.dataset.sxAssign; });
              await createExtra('later_item', sel.dataset.sxRoom || null,
                sel.dataset.sxAssign,
                { text: (msg && msg.text) || 'Saved message', sectionId: sel.value });
            }
            H.toast('Section saved');
            openLater();
          } catch (err) { fail(err); }
        };
      });
    });
  }

  function openDmsView() {
    openTool('Direct messages', function (box) {
      var users = state.users.filter(function (u) {
        return !state.me || u.id !== state.me.id;
      }).slice().sort(function (a, b) {
        return (state.dmUnread[b.id] || 0) - (state.dmUnread[a.id] || 0) ||
          a.displayName.localeCompare(b.displayName);
      });
      box.innerHTML = note('Everyone you can message. Unread first.') +
        (users.length ? users.map(function (u) {
          var unread = state.dmUnread[u.id] || 0;
          return row(u.displayName + (unread ? ' (' + unread + ' unread)' : ''),
            '@' + u.username + ' - ' + H.presenceLabel(u) +
            (u.status ? ' - ' + u.status : ''),
            btn('Message', 'data-sx-dm="' + esc(u.id) + '"') +
            btn('Profile', 'data-sx-profile="' + esc(u.id) + '"'));
        }).join('') : empty('No people yet.'));
      box.querySelectorAll('[data-sx-dm]').forEach(function (b) {
        b.onclick = function () {
          var u = H.userById(b.dataset.sxDm);
          H.closeOverlays();
          if (u) H.openRoom(H.dmRoomId(u.id), 'dm', u);
        };
      });
      box.querySelectorAll('[data-sx-profile]').forEach(function (b) {
        b.onclick = function () { H.openUserProfile(b.dataset.sxProfile); };
      });
    });
  }

  function openUnreads() {
    openTool('Unreads', function (box) {
      var chans = state.channels.filter(function (c) {
        return H.isJoined(c) && (c.unread || c.mentions);
      });
      var dms = state.users.filter(function (u) { return state.dmUnread[u.id]; });
      box.innerHTML = note('Channels and DMs with unread messages.') +
        '<div class="field-label">Channels</div>' +
        (chans.length ? chans.map(function (c) {
          return row('#' + c.name,
            (c.unread || 0) + ' unread' +
            (c.mentions ? ' - ' + c.mentions + ' mentions' : '') +
            (c.muted ? ' - muted' : ''),
            btn('Open', 'data-sx-chan="' + esc(c.id) + '"') +
            btn('Mark read', 'data-sx-read="' + esc(c.id) + '"'));
        }).join('') : empty('No unread channels.')) +
        '<div class="panel-section"><div class="field-label">Direct messages</div>' +
        (dms.length ? dms.map(function (u) {
          return row(u.displayName, state.dmUnread[u.id] + ' unread',
            btn('Open', 'data-sx-dm="' + esc(u.id) + '"'));
        }).join('') : empty('No unread DMs.')) + '</div>' +
        '<div class="panel-section">' +
        btn('Mark all channels read', 'id="sx-read-all"', true) + '</div>';
      box.querySelectorAll('[data-sx-chan]').forEach(function (b) {
        b.onclick = function () {
          H.closeOverlays();
          H.openRoom(b.dataset.sxChan, 'channel');
        };
      });
      box.querySelectorAll('[data-sx-dm]').forEach(function (b) {
        b.onclick = function () {
          var u = H.userById(b.dataset.sxDm);
          H.closeOverlays();
          if (u) H.openRoom(H.dmRoomId(u.id), 'dm', u);
        };
      });
      function markRead(id) {
        return H.api('/api/read', { method: 'POST', body: { room: id } })
          .then(function () {
            var c = H.channelById(id);
            if (c) { c.unread = 0; c.mentions = 0; }
          });
      }
      box.querySelectorAll('[data-sx-read]').forEach(function (b) {
        b.onclick = function () {
          markRead(b.dataset.sxRead).then(function () {
            H.renderSidebar(); openUnreads();
          }).catch(fail);
        };
      });
      box.querySelector('#sx-read-all').onclick = function () {
        Promise.all(chans.map(function (c) { return markRead(c.id); }))
          .then(function () {
            H.renderSidebar(); H.toast('All marked read'); openUnreads();
          }).catch(fail);
      };
    });
  }

  function openExplore() {
    openTool('Explore channels', async function (box) {
      var channels = state.channels;
      try {
        var d = await H.api('/api/channels/browse');
        var list = H.listFrom(d, ['channels', 'results']);
        if (list.length) channels = list.map(H.normalizeChannel);
      } catch (e) { fail(e); }
      var templates = [];
      try { templates = await extras('channel_template'); } catch (e) { fail(e); }
      var tags = [];
      channels.forEach(function (c) {
        String(c.category || '').split(',').forEach(function (t) {
          t = t.trim();
          if (t && tags.indexOf(t) < 0) tags.push(t);
        });
      });
      templates.forEach(function (t) {
        String(dataOf(t).tags || '').split(',').forEach(function (tag) {
          tag = tag.trim();
          if (tag && tags.indexOf(tag) < 0) tags.push(tag);
        });
      });
      var activeTag = '';
      function draw() {
        var q = (box.querySelector('#sx-explore-q') || {}).value || '';
        q = q.trim().toLowerCase();
        var shown = channels.filter(function (c) {
          var hay = (c.name + ' ' + (c.description || '') + ' ' +
            (c.topic || '') + ' ' + (c.category || '')).toLowerCase();
          return (!q || hay.indexOf(q) >= 0) &&
            (!activeTag || hay.indexOf(activeTag.toLowerCase()) >= 0);
        });
        box.querySelector('#sx-explore-list').innerHTML = shown.length
          ? shown.map(function (c) {
            var known = H.channelById(c.id);
            var joined = known ? H.isJoined(known) : H.isJoined(c);
            return row((c.private ? 'Private ' : '') + '#' + c.name,
              (c.description || c.topic || 'No description') +
              (c.category ? ' - ' + c.category : '') +
              (c.memberCount ? ' - ' + c.memberCount + ' members' : ''),
              joined
                ? btn('Open', 'data-sx-chan="' + esc(c.id) + '"')
                : btn('Join', 'data-sx-join="' + esc(c.id) + '"') +
                  btn('Request to join', 'data-sx-req="' + esc(c.id) + '"'));
          }).join('')
          : empty('No channels match.');
        box.querySelectorAll('[data-sx-chan]').forEach(function (b) {
          b.onclick = function () {
            H.closeOverlays();
            H.openRoom(b.dataset.sxChan, 'channel');
          };
        });
        box.querySelectorAll('[data-sx-join]').forEach(function (b) {
          b.onclick = function () {
            var found = channels.find(function (c) { return c.id === b.dataset.sxJoin; });
            if (found && !H.channelById(found.id)) state.channels.push(found);
            H.closeOverlays();
            H.joinChannel(b.dataset.sxJoin);
          };
        });
        box.querySelectorAll('[data-sx-req]').forEach(function (b) {
          b.onclick = async function () {
            try {
              await createExtra('join_request', b.dataset.sxReq, null,
                { status: 'pending', note: 'Please let me join.' });
              H.toast('Request sent');
            } catch (err) { fail(err); }
          };
        });
        box.querySelectorAll('[data-sx-tag]').forEach(function (b) {
          b.classList.toggle('active', b.dataset.sxTag === activeTag);
        });
      }
      box.innerHTML = note('Public channels in this workspace. Pick a tag or search.') +
        '<input class="sx-hub-search" id="sx-explore-q" type="search" placeholder="Search channels">' +
        '<div class="sx-chips"><button type="button" class="sx-chip active" data-sx-tag="">All</button>' +
        tags.map(function (t) {
          return '<button type="button" class="sx-chip" data-sx-tag="' + esc(t) +
            '">' + esc(t) + '</button>';
        }).join('') + '</div><div id="sx-explore-list"></div>';
      box.querySelector('#sx-explore-q').addEventListener('input', draw);
      box.querySelectorAll('[data-sx-tag]').forEach(function (b) {
        b.onclick = function () { activeTag = b.dataset.sxTag; draw(); };
      });
      draw();
    });
  }

  function openSearchHistory() {
    openTool('Search history', async function (box) {
      var items = [];
      var presets = [];
      try { items = await extras('search_history'); } catch (e) { fail(e); }
      try { presets = await extras('search_preset'); } catch (e) { fail(e); }
      var saved = [];
      try {
        var d = await H.api('/api/saved-searches');
        saved = arr(d.savedSearches || d.searches || d.items);
      } catch (e) { fail(e); }
      function runQ(q) {
        H.closeOverlays();
        H.openSearch();
        setTimeout(function () {
          var input = $('search-input');
          if (input) { input.value = q; H.runSearch(); }
        }, 60);
      }
      box.innerHTML = note('Recent searches are saved when you search. Run one again or clear it.') +
        '<div class="field-label">Recent</div>' +
        (items.length ? items.slice().reverse().map(function (item) {
          var q = dataOf(item).q || '';
          return row(q, when(item.created),
            btn('Search', 'data-sx-runq="' + esc(q) + '"') +
            btn('Delete', 'data-sx-delq="' + esc(item.id) + '"'));
        }).join('') : empty('No recent searches yet.')) +
        '<div class="panel-section"><div class="field-label">Saved searches</div>' +
        (saved.length ? saved.map(function (s) {
          var q = typeof s === 'string' ? s : (s.q || s.query || '');
          return row(q, '', btn('Search', 'data-sx-runq="' + esc(q) + '"'));
        }).join('') : empty('No saved searches. Save one from Search.')) +
        '<div class="inline-row"><input id="sx-save-q" placeholder="Search to save">' +
        btn('Save search', 'id="sx-save-q-btn"', true) + '</div></div>' +
        '<div class="panel-section"><div class="field-label">Search presets</div>' +
        (presets.length ? presets.map(function (p) {
          var d = dataOf(p);
          return row(d.name || d.q || 'Preset', d.q || '',
            btn('Search', 'data-sx-runq="' + esc(d.q || '') + '"') +
            btn('Delete', 'data-sx-delpreset="' + esc(p.id) + '"'));
        }).join('') : empty('No presets yet.')) +
        '<div class="sx-form-grid">' +
        '<label>Preset name <input id="sx-preset-name" placeholder="Bugs this week"></label>' +
        '<label>Search <input id="sx-preset-q" placeholder="bug has:file"></label></div>' +
        btn('Add preset', 'id="sx-preset-add"', true) + '</div>';
      box.querySelectorAll('[data-sx-runq]').forEach(function (b) {
        b.onclick = function () { runQ(b.dataset.sxRunq); };
      });
      box.querySelectorAll('[data-sx-delq]').forEach(function (b) {
        b.onclick = async function () {
          try { await deleteExtra(b.dataset.sxDelq); openSearchHistory(); }
          catch (err) { fail(err); }
        };
      });
      box.querySelectorAll('[data-sx-delpreset]').forEach(function (b) {
        b.onclick = async function () {
          try { await deleteExtra(b.dataset.sxDelpreset); openSearchHistory(); }
          catch (err) { fail(err); }
        };
      });
      box.querySelector('#sx-save-q-btn').onclick = async function () {
        var q = box.querySelector('#sx-save-q').value.trim();
        if (!q) return;
        try {
          await H.api('/api/saved-searches', { method: 'POST', body: { q: q } });
          H.toast('Search saved');
          openSearchHistory();
        } catch (err) { fail(err); }
      };
      box.querySelector('#sx-preset-add').onclick = async function () {
        var q = box.querySelector('#sx-preset-q').value.trim();
        if (!q) { H.toast('Write the search first.'); return; }
        try {
          await createExtra('search_preset', null, null, {
            name: box.querySelector('#sx-preset-name').value.trim() || q, q: q
          });
          openSearchHistory();
        } catch (err) { fail(err); }
      };
    });
  }

  // ---- Local summary ----
  function summaryHtml(d) {
    function list(title, items) {
      items = arr(items);
      return '<div class="field-label">' + esc(title) + '</div>' +
        (items.length ? '<ul class="plain-list">' + items.map(function (i) {
          var text = typeof i === 'string' ? i : (i.text || i.name || '');
          return '<li class="list-row"><div class="list-row-main">' +
            '<div class="list-row-title">' + esc(text) + '</div></div></li>';
        }).join('') + '</ul>' : empty('None found.'));
    }
    var people = arr(d.participants).map(function (p) {
      return typeof p === 'string' ? userName(p) : (p.displayName || p.name || userName(p.id));
    });
    return note('Local summary. Made on this server from the messages, not sent anywhere.') +
      '<p class="panel-note">' + esc(d.messageCount || 0) + ' messages' +
      (people.length ? ' - ' + esc(people.join(', ')) : '') + '</p>' +
      list('Summary', d.summary) + list('Decisions', d.decisions) +
      list('Open questions', d.questions);
  }
  function openSummary(parentId) {
    openTool('Local summary', async function (box) {
      var room = state.room;
      box.innerHTML = note('Summarise ' + roomLabel() +
        (parentId ? ' thread' : '') + ' or pick another channel.') +
        '<label>Channel <select id="sx-sum-room">' +
        channelOptions(state.roomKind === 'channel' ? state.room : '', false) +
        '</select></label>' +
        '<label class="check-row"><input type="checkbox" id="sx-sum-thread"' +
        (parentId ? ' checked' : '') + (state.threadParent || parentId ? '' : ' disabled') +
        '> This thread only</label>' +
        btn('Summarise', 'id="sx-sum-go"', true) +
        '<div id="sx-sum-out"></div>';
      async function go() {
        var out = box.querySelector('#sx-sum-out');
        out.innerHTML = '<p class="panel-note">Working...</p>';
        var pick = box.querySelector('#sx-sum-room').value;
        var useRoom = box.querySelector('#sx-sum-thread').checked ? room : (pick || room);
        var path = '/api/summary?room=' + encodeURIComponent(useRoom || '');
        if (box.querySelector('#sx-sum-thread').checked) {
          path += '&parentId=' + encodeURIComponent(parentId || state.threadParent || '');
        }
        try {
          var d = await H.api(path);
          out.innerHTML = summaryHtml(d) +
            '<div class="modal-actions" style="justify-content:flex-start">' +
            btn('Copy summary', 'id="sx-sum-copy"') + '</div>';
          out.querySelector('#sx-sum-copy').onclick = function () {
            var lines = ['Local summary of ' + H.roomName(useRoom)];
            arr(d.summary).forEach(function (s) {
              lines.push('- ' + (typeof s === 'string' ? s : s.text || ''));
            });
            H.copyText(lines.join('\n'));
          };
        } catch (err) {
          out.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        }
      }
      box.querySelector('#sx-sum-go').onclick = go;
      go();
    });
  }

  // ---- Huddle ----
  var huddle = { joined: false, muted: false, sharing: false, timer: null,
    room: null, sync: null, leaving: false };
  function openHuddle() {
    openTool('Huddle', function (box) {
      var room = state.room;
      if (!room) {
        box.innerHTML = '<p class="panel-error">Open a channel or DM first.</p>';
        return;
      }
      if (huddle.room && huddle.room !== room && huddle.joined) {
        box.innerHTML = note('You are in a huddle in ' +
          H.roomName(huddle.room) + '. Leave it before joining this one.') +
          btn('Leave that huddle', 'id="sx-huddle-leave-other"', true);
        box.querySelector('#sx-huddle-leave-other').onclick = async function () {
          if (H.inHuddleCall && H.inHuddleCall(huddle.room)) H.leaveCall();
          else await leaveHuddlePresence();
          openHuddle();
        };
        return;
      }
      box.innerHTML = note('A quick voice room for ' + roomLabel() +
        '. Join to talk. Notes and chat are saved for this room.') +
        '<div id="sx-huddle-people"><p class="panel-note">Loading...</p></div>' +
        '<div class="modal-actions" style="justify-content:flex-start;flex-wrap:wrap">' +
        btn(huddle.joined ? 'Leave huddle' : 'Join huddle', 'id="sx-huddle-join"', true) +
        btn(huddle.muted ? 'Unmute' : 'Mute', 'id="sx-huddle-mute"') +
        btn('Share screen', 'id="sx-huddle-share"') +
        btn('Start call instead', 'id="sx-huddle-call"') +
        '</div><div id="sx-huddle-media"></div>' +
        '<div class="panel-section"><div class="field-label">Huddle chat</div>' +
        '<div id="sx-huddle-chat" class="sx-huddle-chat">' +
        '<p class="panel-note">Loading...</p></div>' +
        '<div class="inline-row"><input id="sx-huddle-chat-text" ' +
        'placeholder="Message the huddle">' +
        btn('Send', 'id="sx-huddle-chat-send"', true) + '</div></div>' +
        '<div class="panel-section"><div class="field-label">Huddle notes</div>' +
        '<div id="sx-huddle-notes"><p class="panel-note">Loading...</p></div>' +
        '<label>Note <textarea id="sx-huddle-note" rows="2" placeholder="What was agreed"></textarea></label>' +
        btn('Add note', 'id="sx-huddle-note-add"', true) + '</div>';
      async function participants() {
        var d = await H.api('/api/huddles?room=' + encodeURIComponent(room));
        return arr(d.participants).map(function (p) {
          return typeof p === 'string'
            ? { userId: p } : { userId: p.userId || p.id, muted: p.muted,
                sharing: p.sharing };
        }).filter(function (p) { return p.userId; });
      }
      async function drawPeople() {
        var out = box.querySelector('#sx-huddle-people');
        if (!out || !document.body.contains(out)) {
          clearInterval(huddle.timer);
          return;
        }
        try {
          var people = await participants();
          var speaking = H.callSpeakingIds ? H.callSpeakingIds() : [];
          out.innerHTML = people.length ? people.map(function (p) {
            var bits = [];
            var isSpeaking = speaking.indexOf(p.userId) >= 0;
            if (isSpeaking) bits.push('speaking');
            if (p.muted || (state.me && p.userId === state.me.id && huddle.muted)) {
              bits.push('muted');
            }
            if (p.sharing || (state.me && p.userId === state.me.id &&
                huddle.sharing)) bits.push('sharing screen');
            return '<div class="list-row' + (isSpeaking ? ' sx-speaking' : '') +
              '"><span class="sx-speaking-dot"></span>' +
              '<div class="list-row-main"><div class="list-row-title">' +
              esc(userName(p.userId) +
                (state.me && p.userId === state.me.id ? ' (you)' : '')) +
              '</div><div class="list-row-sub">' +
              esc(bits.join(' - ') || 'in the huddle') +
              '</div></div></div>';
          }).join('') : empty('Nobody in the huddle yet.');
        } catch (err) {
          out.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        }
      }
      async function drawNotes() {
        var out = box.querySelector('#sx-huddle-notes');
        if (!out || !document.body.contains(out)) return;
        try {
          var items = await extras('huddle_note', room);
          out.innerHTML = items.length ? items.map(function (item) {
            return row(dataOf(item).text || 'Note',
              userName(item.ownerId) + ' - ' + when(item.created),
              btn('Delete', 'data-sx-note-del="' + esc(item.id) + '"'));
          }).join('') : empty('No notes yet.');
          out.querySelectorAll('[data-sx-note-del]').forEach(function (b) {
            b.onclick = async function () {
              try { await deleteExtra(b.dataset.sxNoteDel); drawNotes(); }
              catch (err) { fail(err); }
            };
          });
        } catch (err) {
          out.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        }
      }
      async function drawChat() {
        var out = box.querySelector('#sx-huddle-chat');
        if (!out || !document.body.contains(out)) return;
        try {
          var items = await extras('huddle_chat', room);
          items.sort(function (a, b) {
            return (a.created || 0) - (b.created || 0);
          });
          out.innerHTML = items.length ? items.map(function (item) {
            return row(dataOf(item).text || '',
              userName(item.ownerId) + ' - ' + when(item.created),
              btn('Delete', 'data-sx-chat-del="' + esc(item.id) + '"'));
          }).join('') : empty('No huddle chat yet.');
          out.scrollTop = out.scrollHeight;
          out.querySelectorAll('[data-sx-chat-del]').forEach(function (b) {
            b.onclick = async function () {
              try { await deleteExtra(b.dataset.sxChatDel); drawChat(); }
              catch (err) { fail(err); }
            };
          });
        } catch (err) {
          out.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        }
      }
      function syncButtons() {
        var joinBtn = box.querySelector('#sx-huddle-join');
        if (!joinBtn || !document.body.contains(joinBtn)) return;
        joinBtn.textContent = huddle.joined ? 'Leave huddle' : 'Join huddle';
        box.querySelector('#sx-huddle-mute').textContent =
          huddle.muted ? 'Unmute' : 'Mute';
        box.querySelector('#sx-huddle-share').textContent =
          huddle.sharing ? 'Stop sharing' : 'Share screen';
      }
      huddle.sync = function () { syncButtons(); drawPeople(); };
      box.querySelector('#sx-huddle-join').onclick = async function () {
        var joinBtn = box.querySelector('#sx-huddle-join');
        joinBtn.disabled = true;
        try {
          if (huddle.joined) {
            if (H.inHuddleCall && H.inHuddleCall(room)) {
              H.leaveCall(); // onEnded posts the huddle leave.
            } else {
              await leaveHuddlePresence();
              H.toast('Left huddle');
            }
          } else {
            var joined = await H.api('/api/huddles/join', { method: 'POST',
              body: { room: room, muted: huddle.muted, sharing: false } });
            huddle.joined = true;
            huddle.room = room;
            huddle.sharing = false;
            var people = arr(joined.participants).map(function (p) {
              return typeof p === 'string' ? p : (p.userId || p.id);
            }).filter(Boolean);
            if (!people.length) {
              people = (await participants()).map(function (p) {
                return p.userId;
              });
            }
            try {
              await H.joinHuddleCall(room, 'Huddle - ' + roomLabel(), {
                participants: people,
                muted: huddle.muted,
                onEnded: function () {
                  huddle.sharing = false;
                  leaveHuddlePresence().then(function () {
                    if (huddle.sync) huddle.sync();
                  }).catch(fail);
                }
              });
            } catch (mediaErr) {
              await leaveHuddlePresence().catch(function () {});
              throw mediaErr;
            }
            H.toast('Joined huddle');
          }
          syncButtons();
          drawPeople();
        } catch (err) {
          if (huddle.joined && room === huddle.room &&
              !(H.inHuddleCall && H.inHuddleCall(room))) {
            await leaveHuddlePresence().catch(function () {});
          }
          fail(err);
          syncButtons();
        } finally {
          joinBtn.disabled = false;
        }
      };
      box.querySelector('#sx-huddle-mute').onclick = async function () {
        var next = !huddle.muted;
        if (huddle.joined && H.inHuddleCall && H.inHuddleCall(room)) {
          H.setCallMuted(next);
        }
        huddle.muted = next;
        syncButtons();
        if (huddle.joined) {
          try {
            await H.api('/api/huddles/state', { method: 'POST',
              body: { room: room, muted: huddle.muted,
                sharing: huddle.sharing } });
            drawPeople();
          } catch (err) {
            huddle.muted = !next;
            if (H.inHuddleCall && H.inHuddleCall(room)) {
              H.setCallMuted(huddle.muted);
            }
            syncButtons();
            fail(err);
          }
        }
      };
      box.querySelector('#sx-huddle-share').onclick = async function () {
        if (!huddle.joined || !H.inHuddleCall || !H.inHuddleCall(room)) {
          H.toast('Join the huddle first, then share your screen.');
          return;
        }
        try {
          huddle.sharing = await H.toggleCallScreenShare();
          syncButtons();
          try {
            await H.api('/api/huddles/state', { method: 'POST',
              body: { room: room, muted: huddle.muted,
                sharing: huddle.sharing } });
          } catch (stateErr) {
            huddle.sharing = await H.toggleCallScreenShare()
              .catch(function () { return huddle.sharing; });
            syncButtons();
            throw stateErr;
          }
          drawPeople();
        } catch (err) { fail(err); }
      };
      box.querySelector('#sx-huddle-call').onclick = function () {
        var channel = currentChannel();
        H.closeOverlays();
        if (channel && H.startGroupCall) H.startGroupCall(channel, { video: false });
        else if (state.dmUser && H.startCall) H.startCall(state.dmUser, { video: false });
        else H.toast('Open a channel or DM first.');
      };
      async function sendChat() {
        var input = box.querySelector('#sx-huddle-chat-text');
        var text = input.value.trim();
        if (!text) return;
        try {
          await createExtra('huddle_chat', room, null, { text: text });
          input.value = '';
          drawChat();
        } catch (err) { fail(err); }
      }
      box.querySelector('#sx-huddle-chat-send').onclick = sendChat;
      box.querySelector('#sx-huddle-chat-text').addEventListener('keydown',
        function (e) { if (e.key === 'Enter') sendChat(); });
      box.querySelector('#sx-huddle-note-add').onclick = async function () {
        var text = box.querySelector('#sx-huddle-note').value.trim();
        if (!text) return;
        try {
          await createExtra('huddle_note', room, null, { text: text });
          box.querySelector('#sx-huddle-note').value = '';
          drawNotes();
        } catch (err) { fail(err); }
      };
      drawPeople();
      drawNotes();
      drawChat();
      clearInterval(huddle.timer);
      huddle.timer = setInterval(function () {
        drawPeople();
        drawChat();
      }, 4000);
    });
  }
  async function leaveHuddlePresence() {
    if (!huddle.joined || huddle.leaving) return;
    var room = huddle.room;
    huddle.leaving = true;
    try {
      await H.api('/api/huddles/leave', { method: 'POST', body: { room: room } });
      huddle.joined = false;
      huddle.sharing = false;
      huddle.room = null;
    } finally {
      huddle.leaving = false;
    }
  }

  // ---- Canvas docs ----
  function mdLite(text) {
    // Escape first, then add our own tags only.
    var lines = String(text || '').split('\n');
    var out = [];
    var i = 0;
    function inline(s) {
      var h = esc(s);
      h = h.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
      h = h.replace(/(^|[^*])\*([^*]+)\*/g, '$1<em>$2</em>');
      h = h.replace(/`([^`]+)`/g, '<code>$1</code>');
      return h;
    }
    while (i < lines.length) {
      var line = lines[i];
      if (!line.trim()) { i++; continue; }
      var head = line.match(/^(#{1,3})\s+(.*)$/);
      if (head) {
        var lvl = head[1].length + 2;
        out.push('<h' + lvl + '>' + inline(head[2]) + '</h' + lvl + '>');
        i++;
        continue;
      }
      if (line.indexOf('|') >= 0 && i + 1 < lines.length &&
          /^\s*\|?[\s:|-]+\|?\s*$/.test(lines[i + 1])) {
        var cells = function (l) {
          return l.trim().replace(/^\||\|$/g, '').split('|')
            .map(function (c) { return c.trim(); });
        };
        var headCells = cells(line);
        i += 2;
        var rows = [];
        while (i < lines.length && lines[i].indexOf('|') >= 0 && lines[i].trim()) {
          rows.push(cells(lines[i]));
          i++;
        }
        out.push('<table><thead><tr>' + headCells.map(function (c) {
          return '<th>' + inline(c) + '</th>';
        }).join('') + '</tr></thead><tbody>' + rows.map(function (r) {
          return '<tr>' + headCells.map(function (_, idx) {
            return '<td>' + inline(r[idx] || '') + '</td>';
          }).join('') + '</tr>';
        }).join('') + '</tbody></table>');
        continue;
      }
      if (/^\s*[-*]\s+/.test(line)) {
        var items = [];
        while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
          items.push(lines[i].replace(/^\s*[-*]\s+/, ''));
          i++;
        }
        out.push('<ul>' + items.map(function (item) {
          var check = item.match(/^\[( |x|X)\]\s*(.*)$/);
          if (check) {
            return '<li><label class="sx-check-item' +
              (check[1].toLowerCase() === 'x' ? ' done' : '') +
              '"><input type="checkbox"' +
              (check[1].toLowerCase() === 'x' ? ' checked' : '') +
              ' disabled><span>' + inline(check[2]) + '</span></label></li>';
          }
          return '<li>' + inline(item) + '</li>';
        }).join('') + '</ul>');
        continue;
      }
      out.push('<p>' + inline(line) + '</p>');
      i++;
    }
    return out.join('') || '<p>Nothing yet.</p>';
  }

  var pendingCanvasTemplate = null;
  var pendingWorkflowTemplate = null;
  function openCanvasDocs() {
    openTool('Canvas docs', async function (box) {
      var room = state.room;
      var docs = [];
      var templates = [];
      try { docs = await extras('canvas_doc', room); } catch (e) { fail(e); }
      try { templates = await extras('canvas_template'); } catch (e) { fail(e); }
      var editing = null;
      function draw() {
        box.innerHTML = note('Shared docs for ' + roomLabel() +
          '. Headings with #, checklists with - [ ], tables with |.') +
          '<div class="field-label">Docs</div>' +
          (docs.length ? docs.map(function (d) {
            return row(dataOf(d).title || 'Untitled doc',
              userName(d.ownerId) + ' - ' + when(d.updated || d.created),
              btn('Open', 'data-sx-doc="' + esc(d.id) + '"') +
              btn('Delete', 'data-sx-doc-del="' + esc(d.id) + '"'));
          }).join('') : empty('No docs yet.')) +
          '<div class="panel-section"><label>Title <input id="sx-doc-title" placeholder="Plan"></label>' +
          '<div class="sx-chips">' +
          btn('Heading', 'data-sx-insert="# Heading\n"') +
          btn('Checklist', 'data-sx-insert="- [ ] First step\n- [ ] Next step\n"') +
          btn('Table', 'data-sx-insert="| Name | Status |\n| --- | --- |\n| Item | Open |\n"') +
          btn('Bullet list', 'data-sx-insert="- Point one\n- Point two\n"') +
          '</div>' +
          '<label>Doc <textarea id="sx-doc-text" rows="10" placeholder="# Title"></textarea></label>' +
          '<label>Start from a template <select id="sx-doc-template">' +
          '<option value="">No template</option>' +
          templates.map(function (t) {
            return '<option value="' + esc(t.id) + '">' +
              esc(dataOf(t).name || 'Template') + '</option>';
          }).join('') + '</select></label>' +
          '<div class="modal-actions" style="justify-content:flex-start">' +
          btn('Save doc', 'id="sx-doc-save"', true) +
          btn('Preview', 'id="sx-doc-preview"') +
          btn('Post link in room', 'id="sx-doc-post"') +
          '</div><div id="sx-doc-out"></div></div>';
        box.querySelectorAll('[data-sx-insert]').forEach(function (b) {
          b.onclick = function () {
            var ta = box.querySelector('#sx-doc-text');
            var pos = ta.selectionStart || ta.value.length;
            ta.value = ta.value.slice(0, pos) + b.dataset.sxInsert + ta.value.slice(pos);
            ta.focus();
          };
        });
        box.querySelectorAll('[data-sx-doc]').forEach(function (b) {
          b.onclick = function () {
            var doc = docs.find(function (d) { return d.id === b.dataset.sxDoc; });
            if (!doc) return;
            editing = doc;
            box.querySelector('#sx-doc-title').value = dataOf(doc).title || '';
            box.querySelector('#sx-doc-text').value = dataOf(doc).text || '';
            box.querySelector('#sx-doc-out').innerHTML =
              '<div class="sx-preview">' + mdLite(dataOf(doc).text || '') + '</div>';
          };
        });
        box.querySelectorAll('[data-sx-doc-del]').forEach(function (b) {
          b.onclick = async function () {
            try {
              await deleteExtra(b.dataset.sxDocDel);
              docs = docs.filter(function (d) { return d.id !== b.dataset.sxDocDel; });
              draw();
            } catch (err) { fail(err); }
          };
        });
        box.querySelector('#sx-doc-template').onchange = function (e) {
          var t = templates.find(function (x) { return x.id === e.target.value; });
          if (!t) return;
          box.querySelector('#sx-doc-text').value = dataOf(t).text || '';
          if (!box.querySelector('#sx-doc-title').value) {
            box.querySelector('#sx-doc-title').value = dataOf(t).name || '';
          }
        };
        box.querySelector('#sx-doc-preview').onclick = function () {
          box.querySelector('#sx-doc-out').innerHTML =
            '<div class="sx-preview">' +
            mdLite(box.querySelector('#sx-doc-text').value) + '</div>';
        };
        box.querySelector('#sx-doc-save').onclick = async function () {
          var data = {
            title: box.querySelector('#sx-doc-title').value.trim() || 'Untitled doc',
            text: box.querySelector('#sx-doc-text').value
          };
          try {
            if (editing) {
              await patchExtra(editing.id, Object.assign({}, dataOf(editing), data));
              editing = null;
            } else {
              await createExtra('canvas_doc', room, null, data);
            }
            H.toast('Doc saved');
            docs = await extras('canvas_doc', room);
            draw();
          } catch (err) { fail(err); }
        };
        box.querySelector('#sx-doc-post').onclick = async function () {
          var title = box.querySelector('#sx-doc-title').value.trim() || 'Canvas doc';
          try {
            await H.sendMessage('Canvas doc: ' + title +
              ' (open More tools, then Canvas docs)', null, []);
            H.toast('Posted');
            H.closeOverlays();
          } catch (err) { fail(err); }
        };
        if (pendingCanvasTemplate) {
          box.querySelector('#sx-doc-title').value =
            pendingCanvasTemplate.title || '';
          box.querySelector('#sx-doc-text').value =
            pendingCanvasTemplate.text || '';
          box.querySelector('#sx-doc-out').innerHTML =
            '<div class="sx-preview">' +
            mdLite(pendingCanvasTemplate.text || '') + '</div>';
          pendingCanvasTemplate = null;
          H.toast('Template loaded. Save to keep it as a doc.');
        }
      }
      draw();
    });
  }

  // ---- Lists ----
  var LIST_STATUSES = ['To do', 'Doing', 'Done'];
  function openLists() {
    openTool('Lists', async function (box) {
      var room = state.room;
      var boards = [];
      var items = [];
      var templates = [];
      try { boards = await extras('list_board', room); } catch (e) { fail(e); }
      try { items = await extras('list_item', room); } catch (e) { fail(e); }
      try { templates = await extras('list_template'); } catch (e) { fail(e); }
      var boardId = boards.length ? boards[0].id : '';
      function boardItems() {
        return items.filter(function (i) {
          return !boardId || dataOf(i).boardId === boardId;
        });
      }
      function draw() {
        var shown = boardItems();
        box.innerHTML = note('Boards for ' + roomLabel() +
          '. Move cards between columns.') +
          '<div class="sx-form-grid">' +
          '<label>Board <select id="sx-board-pick">' +
          (boards.length ? boards.map(function (b) {
            return '<option value="' + esc(b.id) + '"' +
              (b.id === boardId ? ' selected' : '') + '>' +
              esc(dataOf(b).name || 'Board') + '</option>';
          }).join('') : '<option value="">No boards yet</option>') +
          '</select></label>' +
          '<label>New board <input id="sx-board-name" placeholder="Launch list"></label>' +
          '</div><div class="modal-actions" style="justify-content:flex-start">' +
          btn('Add board', 'id="sx-board-add"', true) +
          btn('Delete board', 'id="sx-board-del"') + '</div>' +
          '<div class="sx-board">' + LIST_STATUSES.map(function (status) {
            var col = shown.filter(function (i) {
              return (dataOf(i).status || 'To do') === status;
            });
            return '<div class="sx-col"><h4>' + esc(status) + ' (' + col.length +
              ')</h4>' + (col.length ? col.map(function (item) {
              var d = dataOf(item);
              var idx = LIST_STATUSES.indexOf(status);
              return '<div class="sx-card"><b>' + esc(d.title || 'Item') + '</b>' +
                '<div class="sx-card-sub">' +
                esc([d.assigneeId ? userName(d.assigneeId) : '',
                  d.due ? 'due ' + d.due : '', d.field || '']
                  .filter(Boolean).join(' - ')) + '</div>' +
                '<div class="sx-row-actions">' +
                (idx > 0 ? btn('Back', 'data-sx-move="' + esc(item.id) +
                  '" data-sx-to="' + esc(LIST_STATUSES[idx - 1]) + '"') : '') +
                (idx < LIST_STATUSES.length - 1
                  ? btn('Move', 'data-sx-move="' + esc(item.id) +
                    '" data-sx-to="' + esc(LIST_STATUSES[idx + 1]) + '"') : '') +
                btn('Delete', 'data-sx-item-del="' + esc(item.id) + '"') +
                '</div></div>';
            }).join('') : empty('Empty.')) + '</div>';
          }).join('') + '</div>' +
          '<div class="panel-section"><div class="field-label">Add item</div>' +
          '<div class="sx-form-grid">' +
          '<label>Title <input id="sx-item-title" placeholder="Write the post"></label>' +
          '<label>Status <select id="sx-item-status">' +
          LIST_STATUSES.map(function (s) {
            return '<option value="' + esc(s) + '">' + esc(s) + '</option>';
          }).join('') + '</select></label>' +
          '<label>Assignee <select id="sx-item-assignee">' +
          '<option value="">Nobody</option>' + userOptions('', true) + '</select></label>' +
          '<label>Due date <input id="sx-item-due" type="date"></label>' +
          '<label class="sx-wide">Extra field <input id="sx-item-field" placeholder="Priority: high"></label>' +
          '</div>' + btn('Add item', 'id="sx-item-add"', true) + '</div>' +
          '<div class="panel-section"><div class="field-label">List templates</div>' +
          (templates.length ? templates.map(function (t) {
            return row(dataOf(t).name || 'Template', dataOf(t).items || '',
              btn('Use template', 'data-sx-use-template="' + esc(t.id) + '"'));
          }).join('') : empty('No list templates. Make one in Templates.')) + '</div>';
        box.querySelector('#sx-board-pick').onchange = function (e) {
          boardId = e.target.value;
          draw();
        };
        box.querySelector('#sx-board-add').onclick = async function () {
          var name = box.querySelector('#sx-board-name').value.trim();
          if (!name) { H.toast('Name the board first.'); return; }
          try {
            var resp = await createExtra('list_board', room, null, { name: name });
            boards = await extras('list_board', room);
            boardId = (resp.item && resp.item.id) ||
              (boards.length ? boards[boards.length - 1].id : '');
            draw();
          } catch (err) { fail(err); }
        };
        box.querySelector('#sx-board-del').onclick = async function () {
          if (!boardId) return;
          try {
            await deleteExtra(boardId);
            boards = boards.filter(function (b) { return b.id !== boardId; });
            boardId = boards.length ? boards[0].id : '';
            draw();
          } catch (err) { fail(err); }
        };
        box.querySelector('#sx-item-add').onclick = async function () {
          var title = box.querySelector('#sx-item-title').value.trim();
          if (!title) { H.toast('Write the item first.'); return; }
          if (!boardId) { H.toast('Add a board first.'); return; }
          try {
            await createExtra('list_item', room, null, {
              boardId: boardId, title: title,
              status: box.querySelector('#sx-item-status').value,
              assigneeId: box.querySelector('#sx-item-assignee').value,
              due: box.querySelector('#sx-item-due').value,
              field: box.querySelector('#sx-item-field').value.trim()
            });
            items = await extras('list_item', room);
            draw();
          } catch (err) { fail(err); }
        };
        box.querySelectorAll('[data-sx-move]').forEach(function (b) {
          b.onclick = async function () {
            var item = items.find(function (i) { return i.id === b.dataset.sxMove; });
            if (!item) return;
            try {
              await patchExtra(item.id, Object.assign({}, dataOf(item),
                { status: b.dataset.sxTo }));
              items = await extras('list_item', room);
              draw();
            } catch (err) { fail(err); }
          };
        });
        box.querySelectorAll('[data-sx-item-del]').forEach(function (b) {
          b.onclick = async function () {
            try {
              await deleteExtra(b.dataset.sxItemDel);
              items = items.filter(function (i) { return i.id !== b.dataset.sxItemDel; });
              draw();
            } catch (err) { fail(err); }
          };
        });
        box.querySelectorAll('[data-sx-use-template]').forEach(function (b) {
          b.onclick = async function () {
            var t = templates.find(function (x) { return x.id === b.dataset.sxUseTemplate; });
            if (!t) return;
            var d = dataOf(t);
            try {
              var resp = await createExtra('list_board', room, null,
                { name: d.name || 'Board' });
              var newBoard = resp.item && resp.item.id;
              var lines = String(d.items || '').split('\n')
                .map(function (l) { return l.trim(); }).filter(Boolean);
              for (var i = 0; i < lines.length; i++) {
                await createExtra('list_item', room, null, {
                  boardId: newBoard, title: lines[i], status: 'To do',
                  assigneeId: '', due: '', field: ''
                });
              }
              boards = await extras('list_board', room);
              items = await extras('list_item', room);
              boardId = newBoard || boardId;
              H.toast('Board made from template');
              draw();
            } catch (err) { fail(err); }
          };
        });
      }
      draw();
    });
  }

  // ---- Clips ----
  function openClips() {
    openTool('Clips', async function (box) {
      var room = state.room;
      var clips = [];
      try { clips = await extras('clip', room); } catch (e) { fail(e); }
      var recorder = null;
      var chunks = [];
      var stream = null;
      box.innerHTML = note('Short audio or video clips for ' + roomLabel() +
        '. Record here or pick a file. Clips post to the room.') +
        '<label>Clip title <input id="sx-clip-title" placeholder="Quick update"></label>' +
        '<div class="modal-actions" style="justify-content:flex-start;flex-wrap:wrap">' +
        btn('Record audio', 'id="sx-clip-audio"', true) +
        btn('Record video', 'id="sx-clip-video"') +
        btn('Stop and post', 'id="sx-clip-stop"') +
        '</div><label>Or pick a file <input id="sx-clip-file" type="file" accept="audio/*,video/*"></label>' +
        btn('Post picked file', 'id="sx-clip-upload"') +
        '<div id="sx-clip-status"></div>' +
        '<div class="panel-section"><div class="field-label">Clips in this room</div>' +
        '<div id="sx-clip-list"></div></div>';
      function drawList() {
        var out = box.querySelector('#sx-clip-list');
        out.innerHTML = clips.length ? clips.map(function (c) {
          var d = dataOf(c);
          var media = '';
          var clipUrl = H.safeUrl(d.url);
          if (clipUrl) {
            media = String(d.type || '').indexOf('video') === 0
              ? '<video class="sx-clip-media" controls preload="metadata" src="' +
                esc(clipUrl) + '"></video>'
              : '<audio class="sx-clip-media" controls preload="metadata" src="' +
                esc(clipUrl) + '"></audio>';
          }
          return '<div class="list-row"><div class="list-row-main">' +
            '<div class="list-row-title">' + esc(d.title || 'Clip') + '</div>' +
            '<div class="list-row-sub">' + esc(userName(c.ownerId)) + ' - ' +
            esc(when(c.created)) + '</div>' + media + '</div>' +
            '<div class="sx-row-actions">' +
            btn('Delete', 'data-sx-clip-del="' + esc(c.id) + '"') + '</div></div>';
        }).join('') : empty('No clips yet.');
        out.querySelectorAll('[data-sx-clip-del]').forEach(function (b) {
          b.onclick = async function () {
            try {
              await deleteExtra(b.dataset.sxClipDel);
              clips = clips.filter(function (c) { return c.id !== b.dataset.sxClipDel; });
              drawList();
            } catch (err) { fail(err); }
          };
        });
      }
      async function postClip(file) {
        var title = box.querySelector('#sx-clip-title').value.trim() || 'Clip';
        var status = box.querySelector('#sx-clip-status');
        status.innerHTML = '<p class="panel-note">Uploading...</p>';
        try {
          var uploaded = await H.uploadOne(file);
          if (!uploaded) throw new Error('Upload failed.');
          var msg = await H.sendMessage('Clip: ' + title, null, [uploaded.id]);
          await createExtra('clip', room, msg ? msg.id : null, {
            title: title, url: uploaded.url || '', fileId: uploaded.id,
            type: file.type || uploaded.type || ''
          });
          clips = await extras('clip', room);
          status.innerHTML = '<p class="panel-note">Clip posted.</p>';
          drawList();
        } catch (err) {
          status.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        }
      }
      async function startRecord(video) {
        if (!navigator.mediaDevices || !window.MediaRecorder) {
          H.toast('Recording is not supported in this browser. Pick a file instead.');
          return;
        }
        try {
          stream = await navigator.mediaDevices.getUserMedia(
            video ? { audio: true, video: true } : { audio: true });
          chunks = [];
          recorder = new MediaRecorder(stream);
          recorder.ondataavailable = function (e) {
            if (e.data && e.data.size) chunks.push(e.data);
          };
          recorder.onstop = function () {
            stream.getTracks().forEach(function (t) { t.stop(); });
            var type = recorder.mimeType || (video ? 'video/webm' : 'audio/webm');
            var blob = new Blob(chunks, { type: type });
            if (!blob.size) { H.toast('Nothing recorded.'); return; }
            var ext = type.indexOf('mp4') >= 0 ? 'mp4' : 'webm';
            postClip(new File([blob], 'clip.' + ext, { type: type }));
          };
          recorder.start();
          box.querySelector('#sx-clip-status').innerHTML =
            '<p class="panel-note">Recording. Press Stop and post when done.</p>';
        } catch (err) {
          H.toast('Camera or microphone access was blocked.');
        }
      }
      box.querySelector('#sx-clip-audio').onclick = function () { startRecord(false); };
      box.querySelector('#sx-clip-video').onclick = function () { startRecord(true); };
      box.querySelector('#sx-clip-stop').onclick = function () {
        if (recorder && recorder.state === 'recording') recorder.stop();
        else H.toast('Nothing is recording.');
      };
      box.querySelector('#sx-clip-upload').onclick = function () {
        var input = box.querySelector('#sx-clip-file');
        if (!input.files.length) { H.toast('Pick a file first.'); return; }
        postClip(input.files[0]);
      };
      drawList();
    });
  }

  // ---- Workflows ----
  function openWorkflows() {
    openTool('Workflows', async function (box) {
      var room = state.room;
      var flows = [];
      var templates = [];
      try { flows = await extras('workflow', room); } catch (e) { fail(e); }
      try { templates = await extras('workflow_template'); } catch (e) { fail(e); }
      function stepsText(d) {
        var bits = [];
        if (d.stepMessage) bits.push('Post: ' + d.stepMessage);
        if (d.stepDmUser) bits.push('DM ' + userName(d.stepDmUser) + ': ' + (d.stepDmText || ''));
        if (d.stepTask) bits.push('Task: ' + d.stepTask);
        return bits.join(' - ');
      }
      function draw() {
        box.innerHTML = note('Simple automations for ' + roomLabel() +
          '. Run one now, or set a keyword or schedule trigger.') +
          '<div class="field-label">Workflows</div>' +
          (flows.length ? flows.map(function (f) {
            var d = dataOf(f);
            return row(d.name || 'Workflow',
              (d.trigger || 'manual') +
              (d.keyword ? ' "' + d.keyword + '"' : '') +
              (d.schedule ? ' at ' + d.schedule : '') +
              (stepsText(d) ? ' - ' + stepsText(d) : ''),
              btn('Run now', 'data-sx-run="' + esc(f.id) + '"') +
              btn('Delete', 'data-sx-flow-del="' + esc(f.id) + '"'));
          }).join('') : empty('No workflows yet.')) +
          '<div class="panel-section"><div class="field-label">New workflow</div>' +
          '<div class="sx-form-grid">' +
          '<label>Name <input id="sx-flow-name" placeholder="Daily standup"></label>' +
          '<label>Trigger <select id="sx-flow-trigger">' +
          '<option value="manual">Manual</option>' +
          '<option value="keyword">Keyword in a message</option>' +
          '<option value="schedule">Schedule</option></select></label>' +
          '<label>Keyword <input id="sx-flow-keyword" placeholder="standup"></label>' +
          '<label>Schedule time <input id="sx-flow-schedule" type="time"></label>' +
          '<label class="sx-wide">Step 1, post a message <input id="sx-flow-message" placeholder="Time for standup"></label>' +
          '<label>Step 2, DM this person <select id="sx-flow-dm-user">' +
          '<option value="">Nobody</option>' + userOptions('', true) + '</select></label>' +
          '<label>DM text <input id="sx-flow-dm-text" placeholder="Your turn"></label>' +
          '<label class="sx-wide">Step 3, create a task <input id="sx-flow-task" placeholder="Post your update"></label>' +
          '</div>' + btn('Save workflow', 'id="sx-flow-save"', true) + '</div>' +
          '<div class="panel-section"><div class="field-label">Workflow templates</div>' +
          (templates.length ? templates.map(function (t) {
            var d = dataOf(t);
            return row(d.name || 'Template', stepsText(d),
              btn('Use template', 'data-sx-flow-template="' + esc(t.id) + '"'));
          }).join('') : empty('No workflow templates. Make one in Templates.')) + '</div>';
        box.querySelector('#sx-flow-save').onclick = async function () {
          var name = box.querySelector('#sx-flow-name').value.trim();
          if (!name) { H.toast('Name the workflow first.'); return; }
          var data = {
            name: name,
            trigger: box.querySelector('#sx-flow-trigger').value,
            keyword: box.querySelector('#sx-flow-keyword').value.trim(),
            schedule: box.querySelector('#sx-flow-schedule').value,
            stepMessage: box.querySelector('#sx-flow-message').value.trim(),
            stepDmUser: box.querySelector('#sx-flow-dm-user').value,
            stepDmText: box.querySelector('#sx-flow-dm-text').value.trim(),
            stepTask: box.querySelector('#sx-flow-task').value.trim()
          };
          data.steps = [
            data.stepMessage ? { type: 'message', text: data.stepMessage } : null,
            data.stepDmUser ? { type: 'dm', userId: data.stepDmUser, text: data.stepDmText } : null,
            data.stepTask ? { type: 'task', title: data.stepTask } : null
          ].filter(Boolean);
          try {
            await createExtra('workflow', room, null, data);
            flows = await extras('workflow', room);
            H.toast('Workflow saved');
            draw();
          } catch (err) { fail(err); }
        };
        box.querySelectorAll('[data-sx-run]').forEach(function (b) {
          b.onclick = async function () {
            b.disabled = true;
            try {
              await H.api('/api/workflows/run',
                { method: 'POST', body: { id: b.dataset.sxRun } });
              H.toast('Workflow ran');
            } catch (err) { fail(err); }
            b.disabled = false;
          };
        });
        box.querySelectorAll('[data-sx-flow-del]').forEach(function (b) {
          b.onclick = async function () {
            try {
              await deleteExtra(b.dataset.sxFlowDel);
              flows = flows.filter(function (f) { return f.id !== b.dataset.sxFlowDel; });
              draw();
            } catch (err) { fail(err); }
          };
        });
        box.querySelectorAll('[data-sx-flow-template]').forEach(function (b) {
          b.onclick = function () {
            var t = templates.find(function (x) { return x.id === b.dataset.sxFlowTemplate; });
            if (!t) return;
            var d = dataOf(t);
            box.querySelector('#sx-flow-name').value = d.name || '';
            box.querySelector('#sx-flow-trigger').value = d.trigger || 'manual';
            box.querySelector('#sx-flow-keyword').value = d.keyword || '';
            box.querySelector('#sx-flow-message').value = d.stepMessage || '';
            box.querySelector('#sx-flow-dm-text').value = d.stepDmText || '';
            box.querySelector('#sx-flow-task').value = d.stepTask || '';
            H.toast('Template loaded. Save to keep it.');
          };
        });
        if (pendingWorkflowTemplate) {
          var pd = pendingWorkflowTemplate;
          pendingWorkflowTemplate = null;
          box.querySelector('#sx-flow-name').value = pd.name || '';
          box.querySelector('#sx-flow-trigger').value = pd.trigger || 'manual';
          box.querySelector('#sx-flow-keyword').value = pd.keyword || '';
          box.querySelector('#sx-flow-schedule').value = pd.schedule || '';
          box.querySelector('#sx-flow-message').value = pd.stepMessage || '';
          box.querySelector('#sx-flow-dm-text').value = pd.stepDmText || '';
          box.querySelector('#sx-flow-task').value = pd.stepTask || '';
          H.toast('Template loaded. Save to keep it.');
        }
      }
      draw();
    });
  }

  // ---- Templates gallery ----
  function openTemplates(tab) {
    tab = tab || 'canvas';
    var kinds = {
      canvas: 'canvas_template', list: 'list_template',
      workflow: 'workflow_template', channel: 'channel_template',
      message: 'message_template'
    };
    openTool('Templates', async function (box) {
      box.innerHTML = tabsHtml(
        [['canvas', 'Canvas'], ['list', 'Lists'], ['workflow', 'Workflows'],
         ['channel', 'Channels'], ['message', 'Messages']], tab) +
        '<div id="sx-template-body"><p class="panel-note">Loading...</p></div>';
      wireTabs(box, openTemplates);
      var out = box.querySelector('#sx-template-body');
      var items = [];
      try { items = await extras(kinds[tab]); }
      catch (err) {
        out.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        return;
      }
      var fields = {
        canvas: '<label class="sx-wide">Doc text <textarea id="sx-t-text" rows="6" placeholder="# Title"></textarea></label>',
        list: '<label class="sx-wide">Items, one per line <textarea id="sx-t-items" rows="5"></textarea></label>',
        workflow: '<label>Trigger <select id="sx-t-trigger"><option value="manual">Manual</option><option value="keyword">Keyword</option><option value="schedule">Schedule</option></select></label>' +
          '<label>Keyword <input id="sx-t-keyword"></label>' +
          '<label class="sx-wide">Post message step <input id="sx-t-step"></label>' +
          '<label class="sx-wide">Task step <input id="sx-t-task"></label>',
        channel: '<label>Topic <input id="sx-t-topic"></label>' +
          '<label>Description <input id="sx-t-desc"></label>' +
          '<label>Category <input id="sx-t-category"></label>' +
          '<label>Tags <input id="sx-t-tags" placeholder="team, project"></label>' +
          '<label class="check-row"><input type="checkbox" id="sx-t-private"> Private</label>',
        message: '<label class="sx-wide">Message <textarea id="sx-t-text" rows="4"></textarea></label>'
      };
      function applyLabel() {
        return { canvas: 'Use in canvas', list: 'Use in lists',
          workflow: 'Use in workflows', channel: 'Create channel',
          message: 'Insert in composer' }[tab];
      }
      out.innerHTML = note('Templates anyone here can reuse.') +
        (items.length ? items.map(function (item) {
          var d = dataOf(item);
          return row(d.name || 'Template',
            d.text || d.items || d.description || d.stepMessage || d.topic || '',
            btn(applyLabel(), 'data-sx-apply="' + esc(item.id) + '"') +
            btn('Delete', 'data-sx-t-del="' + esc(item.id) + '"'));
        }).join('') : empty('No templates of this kind yet.')) +
        '<div class="panel-section"><div class="field-label">New template</div>' +
        '<div class="sx-form-grid">' +
        '<label class="sx-wide">Name <input id="sx-t-name" placeholder="Template name"></label>' +
        fields[tab] + '</div>' +
        btn('Save template', 'id="sx-t-save"', true) + '</div>';
      function val(id) {
        var el = out.querySelector(id);
        return el ? el.value.trim() : '';
      }
      out.querySelector('#sx-t-save').onclick = async function () {
        var name = val('#sx-t-name');
        if (!name) { H.toast('Name the template first.'); return; }
        var data = { name: name };
        if (tab === 'canvas' || tab === 'message') data.text = val('#sx-t-text');
        if (tab === 'list') data.items = val('#sx-t-items');
        if (tab === 'workflow') {
          data.trigger = val('#sx-t-trigger');
          data.keyword = val('#sx-t-keyword');
          data.stepMessage = val('#sx-t-step');
          data.stepTask = val('#sx-t-task');
          data.stepDmText = '';
        }
        if (tab === 'channel') {
          data.topic = val('#sx-t-topic');
          data.description = val('#sx-t-desc');
          data.category = val('#sx-t-category');
          data.tags = val('#sx-t-tags');
          data.private = out.querySelector('#sx-t-private').checked;
        }
        try {
          await createExtra(kinds[tab], null, null, data);
          H.toast('Template saved');
          openTemplates(tab);
        } catch (err) { fail(err); }
      };
      out.querySelectorAll('[data-sx-t-del]').forEach(function (b) {
        b.onclick = async function () {
          try { await deleteExtra(b.dataset.sxTDel); openTemplates(tab); }
          catch (err) { fail(err); }
        };
      });
      out.querySelectorAll('[data-sx-apply]').forEach(function (b) {
        b.onclick = async function () {
          var item = items.find(function (i) { return i.id === b.dataset.sxApply; });
          if (!item) return;
          var d = dataOf(item);
          if (tab === 'canvas') {
            pendingCanvasTemplate = { title: d.name || '', text: d.text || '' };
            openCanvasDocs();
          } else if (tab === 'list') {
            if (!state.room) { H.toast('Open a channel first.'); return; }
            try {
              var boardResp = await createExtra('list_board', state.room, null,
                { name: d.name || 'Board' });
              var newBoardId = boardResp.item && boardResp.item.id;
              var lines = String(d.items || '').split('\n')
                .map(function (l) { return l.trim(); }).filter(Boolean);
              for (var li = 0; li < lines.length; li++) {
                await createExtra('list_item', state.room, null, {
                  boardId: newBoardId, title: lines[li], status: 'To do',
                  assigneeId: '', due: '', field: ''
                });
              }
              H.toast('Board made from template');
              openLists();
            } catch (err) { fail(err); }
          } else if (tab === 'workflow') {
            pendingWorkflowTemplate = d;
            openWorkflows();
          }
          else if (tab === 'message') insertComposer(d.text || '', false);
          else if (tab === 'channel') {
            var name = window.prompt('New channel name', d.name || '');
            if (!name) return;
            try {
              var resp = await H.api('/api/channels', { method: 'POST', body: {
                name: name, topic: d.topic || '', description: d.description || '',
                category: d.category || '', private: !!d.private,
                orgId: H.currentOrgId ? H.currentOrgId() : 'org_default'
              } });
              await H.refreshState();
              H.closeOverlays();
              var channel = resp.channel || resp;
              if (channel && channel.id) H.openRoom(channel.id, 'channel');
              H.toast('Channel created');
            } catch (err) { fail(err); }
          }
        };
      });
    });
  }

  // ---- User groups and emoji ----
  function openUserGroups() {
    extrasPanel('User groups', {
      kind: 'user_group',
      canWrite: function () { return H.isMod(); },
      note: 'Mention a whole group with its handle, like @team.',
      fields: [
        { k: 'handle', label: 'Handle', ph: 'team', req: true },
        { k: 'name', label: 'Name', ph: 'The team' },
        { k: 'description', label: 'Description', wide: true },
        { k: 'members', label: 'Members', type: 'users' }
      ],
      titleKeys: ['handle', 'name'],
      sub: function (item, d) {
        return (d.name || '') + ' - ' + arr(d.members).map(userName).join(', ') +
          (d.description ? ' - ' + d.description : '');
      },
      prepare: function (data) {
        data.handle = '@' + String(data.handle || '').replace(/^@/, '')
          .toLowerCase().replace(/[^a-z0-9_-]/g, '');
        return data;
      },
      actions: [{
        label: 'Mention in composer',
        fn: function (item) {
          insertComposer((dataOf(item).handle || '') + ' ', false);
        }
      }]
    });
  }

  var aliasCache = {};
  function loadAliases() {
    return extras('emoji_alias').then(function (items) {
      aliasCache = {};
      items.forEach(function (i) {
        var d = dataOf(i);
        if (d.alias && d.emoji) aliasCache[String(d.alias).toLowerCase()] = d.emoji;
      });
      return aliasCache;
    }).catch(function () { return aliasCache; });
  }
  function openEmojiAliases() {
    extrasPanel('Emoji aliases', {
      kind: 'emoji_alias',
      note: 'Type :alias: in a message and it swaps to the emoji when you send. Custom emoji images live in Settings, Custom emoji.',
      fields: [
        { k: 'alias', label: 'Alias', ph: 'shipit', req: true },
        { k: 'emoji', label: 'Emoji', ph: 'Paste an emoji', req: true }
      ],
      titleKeys: ['alias'],
      sub: function (item, d) { return ':' + (d.alias || '') + ': becomes ' + (d.emoji || ''); },
      prepare: function (data) {
        data.alias = String(data.alias || '').replace(/:/g, '')
          .toLowerCase().replace(/[^a-z0-9_-]/g, '');
        return data;
      },
      actions: [{
        label: 'Insert emoji',
        fn: function (item) { insertComposer(dataOf(item).emoji || '', false); }
      }, {
        label: 'Custom emoji settings',
        fn: function () { H.closeOverlays(); H.openSettings('emoji'); }
      }],
      afterDraw: function () { loadAliases(); }
    });
  }

  var EMOJI_NAMES = [
    ['smile', '😀'], ['laugh', '😂'], ['rofl', '🤣'], ['blush', '😊'],
    ['heart_eyes', '😍'], ['thinking', '🤔'], ['cool', '😎'], ['party', '🥳'],
    ['sleepy', '😴'], ['mind_blown', '🤯'], ['cry', '😢'], ['angry', '😡'],
    ['thumbsup', '👍'], ['thumbsdown', '👎'], ['clap', '👏'], ['pray', '🙏'],
    ['muscle', '💪'], ['eyes', '👀'], ['fire', '🔥'], ['tada', '🎉'],
    ['heart', '❤️'], ['100', '💯'], ['check', '✅'], ['x', '❌'],
    ['star', '⭐'], ['rocket', '🚀'], ['bulb', '💡'], ['pin', '📌'],
    ['clip', '📎'], ['calendar', '🗓️'], ['coffee', '☕'], ['pizza', '🍕'],
    ['game', '🎮'], ['computer', '💻'], ['bug', '🐛'], ['tools', '🛠️'],
    ['chart', '📈'], ['handshake', '🤝'], ['wave', '👋'], ['raised_hands', '🙌'],
    ['sweat_smile', '😅'], ['salute', '🫡'], ['robot', '🤖'], ['alien', '👾'],
    ['trophy', '🏆'], ['target', '🎯'], ['brain', '🧠'], ['zap', '⚡']
  ];
  function recentEmoji() { return lsGet('hacko-sx-recent-emoji', []); }
  function noteRecentEmoji(pair) {
    var list = recentEmoji().filter(function (p) { return p[0] !== pair[0]; });
    list.unshift(pair);
    lsSet('hacko-sx-recent-emoji', list.slice(0, 16));
  }
  function openEmojiSearch() {
    openTool('Emoji', function (box) {
      box.innerHTML = note('Search emoji by name. Recent ones stay on this device.') +
        '<input class="sx-hub-search" id="sx-emoji-q" type="search" placeholder="Search emoji">' +
        '<div id="sx-emoji-out"></div>';
      function draw() {
        var q = box.querySelector('#sx-emoji-q').value.trim().toLowerCase();
        var custom = arr(state.customEmoji).map(function (e) {
          return [e.name, ':' + e.name + ':'];
        });
        var aliasPairs = Object.keys(aliasCache).map(function (a) {
          return [a, aliasCache[a]];
        });
        var all = EMOJI_NAMES.concat(custom, aliasPairs);
        var recent = recentEmoji();
        var shown = q ? all.filter(function (p) {
          return p[0].toLowerCase().indexOf(q) >= 0;
        }) : all;
        box.querySelector('#sx-emoji-out').innerHTML =
          (!q && recent.length
            ? '<div class="field-label">Recent</div><div class="sx-emoji-grid">' +
              recent.map(function (p) {
                return '<button type="button" data-sx-emoji="' + esc(p[1]) +
                  '" data-sx-emoji-name="' + esc(p[0]) + '">' +
                  '<span class="sx-emoji-char">' + esc(p[1]) + '</span>' +
                  esc(p[0]) + '</button>';
              }).join('') + '</div>'
            : '') +
          '<div class="field-label">' + (q ? 'Matches' : 'All emoji') + '</div>' +
          (shown.length
            ? '<div class="sx-emoji-grid">' + shown.map(function (p) {
              return '<button type="button" data-sx-emoji="' + esc(p[1]) +
                '" data-sx-emoji-name="' + esc(p[0]) + '">' +
                '<span class="sx-emoji-char">' + esc(p[1]) + '</span>' +
                esc(p[0]) + '</button>';
            }).join('') + '</div>'
            : empty('No emoji match.'));
        box.querySelectorAll('[data-sx-emoji]').forEach(function (b) {
          b.onclick = function () {
            noteRecentEmoji([b.dataset.sxEmojiName, b.dataset.sxEmoji]);
            insertComposer(b.dataset.sxEmoji + ' ', false);
          };
        });
      }
      box.querySelector('#sx-emoji-q').addEventListener('input', draw);
      loadAliases().then(draw);
      draw();
    });
  }

  // ---- External invites and join requests ----
  function openExternalInvites() {
    extrasPanel('External invites', {
      kind: 'external_invite',
      canWrite: function () { return H.isMod(); },
      roomMode: 'pick',
      note: 'Invite someone outside the workspace to one channel. The token link is shown once.',
      fields: [
        { k: 'email', label: 'Email', type: 'email', req: true },
        { k: 'note', label: 'Note', wide: true },
        { k: 'expires', label: 'Expires', type: 'date' }
      ],
      titleKeys: ['email'],
      onceLabel: 'Copy this invite link now. It is shown once.',
      onceValue: function (token) {
        return location.origin + '/?external=' + token;
      }
    });
  }
  function openAcceptInvite() {
    openTool('Accept external invite', function (box) {
      // api.js already stripped ?external= from the URL; read it from memory.
      var fromUrl = H.pendingExternal || '';
      delete H.pendingExternal;
      if (!fromUrl) {
        try { fromUrl = new URLSearchParams(location.search).get('external') || ''; }
        catch (e) {}
      }
      box.innerHTML = note('Paste an external invite token to join that channel.') +
        '<label>Token <input id="sx-accept-token" value="' + esc(fromUrl) + '"></label>' +
        btn('Accept invite', 'id="sx-accept-go"', true) +
        '<div id="sx-accept-out"></div>';
      box.querySelector('#sx-accept-go').onclick = async function () {
        var token = box.querySelector('#sx-accept-token').value.trim();
        if (token.indexOf('external=') >= 0) {
          token = token.split('external=')[1].split('&')[0];
        }
        if (!token) { H.toast('Paste the token first.'); return; }
        try {
          var d = await H.api('/api/external/accept',
            { method: 'POST', body: { token: token } });
          H.toast('Invite accepted');
          await H.refreshState();
          H.closeOverlays();
          var channelId = d.channelId || d.room ||
            (d.channel && d.channel.id) || (d.item && d.item.room);
          if (channelId) H.openRoom(channelId, 'channel');
        } catch (err) { fail(err); }
      };
    });
  }
  function openJoinRequests() {
    openTool('Join requests', async function (box) {
      var items = [];
      try { items = await extras('join_request'); }
      catch (err) {
        box.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        return;
      }
      var canApprove = H.isMod();
      box.innerHTML = note(canApprove
          ? 'Requests to join private channels. Approving adds the person to the channel.'
          : 'Ask to join a private channel. A mod or admin approves requests.') +
        (items.length ? items.map(function (item) {
          var d = dataOf(item);
          var pending = !d.status || d.status === 'pending';
          return row(userName(item.ownerId) + ' wants ' + H.roomName(item.room),
            (d.status || 'pending') + (d.note ? ' - ' + d.note : '') +
            ' - ' + when(item.created),
            canApprove && pending
              ? btn('Approve', 'data-sx-approve="' + esc(item.id) + '"') +
                btn('Decline', 'data-sx-decline="' + esc(item.id) + '"')
              : '');
        }).join('') : empty('No join requests.')) +
        '<div class="panel-section"><div class="field-label">Ask to join</div>' +
        '<label>Channel <select id="sx-req-channel">' +
        channelOptions('', false) + '</select></label>' +
        '<label>Note <input id="sx-req-note" placeholder="Why you want in"></label>' +
        btn('Send request', 'id="sx-req-send"', true) + '</div>';
      async function setStatus(id, status) {
        var item = items.find(function (i) { return i.id === id; });
        if (!item) return;
        try {
          if (status === 'approved') {
            await H.api('/api/channels/' + encodeURIComponent(item.room) +
              '/invite', { method: 'POST', body: { userId: item.ownerId } });
          }
          await patchExtra(id, Object.assign({}, dataOf(item),
            { status: status }));
          H.toast('Request ' + status);
          openJoinRequests();
        } catch (err) { fail(err); }
      }
      box.querySelectorAll('[data-sx-approve]').forEach(function (b) {
        b.onclick = function () { setStatus(b.dataset.sxApprove, 'approved'); };
      });
      box.querySelectorAll('[data-sx-decline]').forEach(function (b) {
        b.onclick = function () { setStatus(b.dataset.sxDecline, 'declined'); };
      });
      box.querySelector('#sx-req-send').onclick = async function () {
        try {
          await createExtra('join_request',
            box.querySelector('#sx-req-channel').value, null, {
              status: 'pending',
              note: box.querySelector('#sx-req-note').value.trim()
            });
          H.toast('Request sent');
          openJoinRequests();
        } catch (err) { fail(err); }
      };
    });
  }

  // ---- Channel access ----
  function openChannelAccess(tab) {
    tab = tab || 'managers';
    openTool('Channel access', function (box) {
      box.innerHTML = tabsHtml(
        [['managers', 'Managers'], ['posting', 'Posting'],
         ['matrix', 'Permissions'], ['shared', 'Shared channel'],
         ['guests', 'Guests'], ['roles', 'Roles']], tab) +
        '<div id="sx-access-body"></div>';
      wireTabs(box, openChannelAccess);
      var out = box.querySelector('#sx-access-body');
      if (tab === 'managers') {
        extrasInto(out, {
          canWrite: function () { return H.isMod(); },
          kind: 'channel_manager', roomMode: 'pick',
          note: 'People who can manage a channel.',
          fields: [
            { k: 'userId', label: 'Person', type: 'user', target: true },
            { k: 'note', label: 'Note' }
          ],
          titleKeys: ['note'],
          sub: function (item) {
            return userName(item.targetId) + ' manages ' + H.roomName(item.room);
          }
        });
      } else if (tab === 'posting') {
        extrasInto(out, {
          canWrite: function () { return H.isMod(); },
          kind: 'posting_permission', roomMode: 'pick',
          note: 'Who can post, and who can use @channel style broadcasts.',
          fields: [
            { k: 'whoCanPost', label: 'Who can post', type: 'select',
              options: [['everyone', 'Everyone'], ['mods', 'Mods only'],
                ['managers', 'Channel managers only']] },
            { k: 'whoCanBroadcast', label: 'Who can broadcast', type: 'select',
              options: [['everyone', 'Everyone'], ['mods', 'Mods only'],
                ['nobody', 'Nobody']] }
          ],
          titleKeys: ['whoCanPost'],
          sub: function (item, d) {
            return H.roomName(item.room) + ' - post: ' + (d.whoCanPost || '') +
              ', broadcast: ' + (d.whoCanBroadcast || '');
          }
        });
      } else if (tab === 'matrix') {
        extrasInto(out, {
          canWrite: function () { return H.isMod(); },
          kind: 'channel_permission', roomMode: 'pick',
          note: 'Permission matrix for one channel. Tick what each group can do.',
          fields: [
            { k: 'group', label: 'Group', type: 'select',
              options: ['Members', 'Guests', 'Mods', 'Admins'] },
            { k: 'canPost', label: 'Can post', type: 'check' },
            { k: 'canThread', label: 'Can reply in threads', type: 'check' },
            { k: 'canReact', label: 'Can react', type: 'check' },
            { k: 'canUpload', label: 'Can upload files', type: 'check' },
            { k: 'canInvite', label: 'Can invite people', type: 'check' },
            { k: 'canPin', label: 'Can pin messages', type: 'check' }
          ],
          titleKeys: ['group'],
          sub: function (item, d) {
            var yes = ['canPost', 'canThread', 'canReact', 'canUpload',
              'canInvite', 'canPin'].filter(function (k) { return d[k]; });
            return H.roomName(item.room) + ' - ' +
              (yes.length ? yes.join(', ') : 'nothing ticked');
          }
        });
      } else if (tab === 'shared') {
        extrasInto(out, {
          canWrite: function () { return H.isMod(); },
          kind: 'shared_channel', roomMode: 'pick',
          note: 'Mark a channel as shared with another workspace.',
          fields: [
            { k: 'shared', label: 'Shared channel', type: 'check' },
            { k: 'otherWorkspace', label: 'Other workspace', ph: 'Workspace name' },
            { k: 'note', label: 'Note', wide: true }
          ],
          titleKeys: ['otherWorkspace'],
          sub: function (item, d) {
            return H.roomName(item.room) + ' - ' +
              (d.shared ? 'shared' : 'not shared') +
              (d.otherWorkspace ? ' with ' + d.otherWorkspace : '');
          }
        });
      } else if (tab === 'guests') {
        extrasInto(out, {
          canWrite: function () { return H.isMod(); },
          kind: 'guest_access',
          note: 'Guest accounts and which channels they can see.',
          fields: [
            { k: 'email', label: 'Guest email', type: 'email', req: true },
            { k: 'channelId', label: 'Channel', type: 'channel' },
            { k: 'expires', label: 'Access ends', type: 'date' },
            { k: 'canPost', label: 'Can post', type: 'check' }
          ],
          titleKeys: ['email'],
          sub: function (item, d) {
            return channelName(d.channelId) +
              (d.expires ? ' until ' + d.expires : '') +
              (d.canPost ? ' - can post' : ' - read only');
          }
        });
      } else {
        extrasInto(out, {
          canWrite: function () { return H.isMod(); },
          kind: 'role_permission',
          note: 'What each role is allowed to do.',
          fields: [
            { k: 'role', label: 'Role', type: 'select',
              options: [['member', 'Member'], ['mod', 'Mod'],
                ['admin', 'Admin'], ['guest', 'Guest']] },
            { k: 'permission', label: 'Permission', ph: 'manage channels', req: true },
            { k: 'allowed', label: 'Allowed', type: 'check' }
          ],
          titleKeys: ['permission'],
          sub: function (item, d) {
            return (d.role || '') + ' - ' + (d.allowed ? 'allowed' : 'not allowed');
          }
        });
      }
    });
  }
  // Same generic panel, rendered into a box instead of a fresh panel.
  function extrasInto(box, cfg) {
    var holder = document.createElement('div');
    box.appendChild(holder);
    renderExtras(holder, cfg);
  }
  function renderExtras(box, cfg) {
    // Reuse extrasPanel logic by rendering into the given box.
    var editing = null;
    var roomMode = cfg.roomMode || 'none';
    function roomValue() {
      if (roomMode === 'current') return state.room || null;
      if (roomMode === 'pick') {
        var sel = box.querySelector('#sx-room-pick');
        return sel ? sel.value : null;
      }
      return null;
    }
    async function draw() {
      var items = [];
      try {
        items = await extras(cfg.kind,
          roomMode === 'current' ? state.room : null);
      } catch (err) {
        box.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        return;
      }
      var canWrite = cfg.canWrite === undefined ? true
        : typeof cfg.canWrite === 'function' ? !!cfg.canWrite()
        : !!cfg.canWrite;
      var formHtml = canWrite
        ? '<div class="panel-section">' +
          (roomMode === 'pick'
            ? '<label>Channel <select id="sx-room-pick">' +
              channelOptions(state.roomKind === 'channel' ? state.room : '', false) +
              '</select></label>' : '') +
          '<div class="sx-form-grid">' + (cfg.fields || []).map(function (f) {
            return fieldHtml(f, '');
          }).join('') + '</div>' +
          btn(editing ? 'Save changes' : 'Add', 'id="sx-save"', true) + '</div>'
        : '';
      box.innerHTML = (cfg.note ? note(cfg.note) : '') + formHtml +
        (items.length ? items.map(function (item) {
          var d = dataOf(item);
          var title = '';
          (cfg.titleKeys || ['name', 'title']).forEach(function (k) {
            if (!title && d[k]) title = String(d[k]);
          });
          var acts = '';
          (cfg.actions || []).forEach(function (a, i) {
            acts += btn(a.label, 'data-sx-act="' + i + '" data-sx-id="' + esc(item.id) + '"');
          });
          if (canWrite) {
            acts += btn('Edit', 'data-sx-edit="' + esc(item.id) + '"');
            acts += btn('Delete', 'data-sx-del="' + esc(item.id) + '"');
          }
          return row(title || 'Item',
            cfg.sub ? cfg.sub(item, d) : when(item.created), acts);
        }).join('') : empty('Nothing here yet.'));
      box.querySelectorAll('[data-sx-del]').forEach(function (b) {
        b.onclick = async function () {
          try { await deleteExtra(b.dataset.sxDel); draw(); } catch (err) { fail(err); }
        };
      });
      box.querySelectorAll('[data-sx-edit]').forEach(function (b) {
        b.onclick = function () {
          var item = items.find(function (i) { return i.id === b.dataset.sxEdit; });
          if (!item) return;
          editing = item;
          draw().then(function () {
            (cfg.fields || []).forEach(function (f) {
              setField(box, f, f.target ? item.targetId : dataOf(item)[f.k]);
            });
          });
        };
      });
      box.querySelectorAll('[data-sx-act]').forEach(function (b) {
        b.onclick = function () {
          var item = items.find(function (i) { return i.id === b.dataset.sxId; });
          var act = (cfg.actions || [])[Number(b.dataset.sxAct)];
          if (item && act) act.fn(item, draw, box);
        };
      });
      var saveBtn = box.querySelector('#sx-save');
      if (saveBtn) saveBtn.onclick = async function () {
        var data = {};
        var targetId = null;
        (cfg.fields || []).forEach(function (f) {
          var v = readField(box, f);
          if (f.target) targetId = v || null;
          else data[f.k] = v;
        });
        try {
          if (editing) {
            await patchExtra(editing.id, Object.assign({}, dataOf(editing), data));
            editing = null;
          } else {
            await createExtra(cfg.kind, roomValue(), targetId, data);
          }
          H.toast('Saved');
          draw();
        } catch (err) { fail(err); }
      };
      if (cfg.afterDraw) cfg.afterDraw(box, items, draw);
    }
    draw();
  }

  // ---- Analytics ----
  function openAnalytics() {
    openTool('Analytics', async function (box) {
      var d;
      try { d = await H.api('/api/analytics'); }
      catch (err) {
        box.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>' +
          note('Analytics is for admins.');
        return;
      }
      var totals = d.totals || {};
      var byDay = arr(d.byDay);
      var max = byDay.reduce(function (m, x) {
        return Math.max(m, Number(x.count || x.messages || x.value) || 0);
      }, 0) || 1;
      function topList(title, list, nameFn) {
        list = arr(list);
        return '<div class="panel-section"><div class="field-label">' + esc(title) +
          '</div>' + (list.length ? list.map(function (x) {
          return row(nameFn(x), String(x.count || x.messages || x.value || ''), '');
        }).join('') : empty('Nothing yet.')) + '</div>';
      }
      box.innerHTML = note('Workspace numbers. Admins only.') +
        '<div class="sx-stats">' +
        Object.keys(totals).map(function (k) {
          return '<div class="sx-stat"><b>' + esc(totals[k]) + '</b><span>' +
            esc(k) + '</span></div>';
        }).join('') +
        '<div class="sx-stat"><b>' + esc(d.activeUsers7d || 0) +
        '</b><span>active in 7 days</span></div></div>' +
        '<div class="field-label">Messages by day</div>' +
        (byDay.length ? byDay.map(function (x) {
          var count = Number(x.count || x.messages || x.value) || 0;
          var label = x.day || x.date || x.label || '';
          return '<div class="sx-bar-row"><span class="sx-bar-label">' +
            esc(label) + '</span><span class="sx-bar"><div style="width:' +
            Math.round(count * 100 / max) + '%"></div></span><span>' +
            esc(count) + '</span></div>';
        }).join('') : empty('No daily data yet.')) +
        topList('Top channels', d.topChannels, function (x) {
          return x.name ? '#' + x.name : channelName(x.channelId || x.room || x.id);
        }) +
        topList('Top people', d.topUsers, function (x) {
          return x.displayName || x.name || userName(x.userId || x.id);
        }) +
        topList('Top searches', d.searches, function (x) {
          return typeof x === 'string' ? x : (x.q || x.query || '');
        });
    });
  }

  // ---- Admin: OIDC sign in, SCIM token, key rotation ----
  function openSsoAdmin(focus) {
    openTool('SSO and SCIM', function (box) {
      var canEdit = H.isOwner();
      box.innerHTML =
        (canEdit ? ''
          : '<p class="sx-note sx-readonly-note">' +
            'Owner can change SSO settings. You can view them.</p>') +
        '<div class="panel-section" id="sx-oidc-section">' +
        '<h3 class="sx-section-title">SSO sign in</h3>' +
        '<div id="sx-oidc-status"><p class="panel-note">Loading...</p></div>' +
        '<label>Sign in provider <select id="sx-oidc-mode">' +
        '<option value="builtin">Built-in Hacko SSO</option>' +
        '<option value="external">External provider</option>' +
        '<option value="off">Off</option></select></label>' +
        '<div id="sx-oidc-builtin"></div>' +
        '<div class="sx-form-grid" id="sx-oidc-external">' +
        '<label>Provider name <input id="sx-oidc-label" placeholder="Company SSO"></label>' +
        '<label>Issuer URL <input id="sx-oidc-issuer" placeholder="https://login.example.com"></label>' +
        '<label>Client ID <input id="sx-oidc-client"></label>' +
        '<label>Client secret <input id="sx-oidc-secret" type="password" autocomplete="new-password"></label>' +
        '<label>Redirect URI <input id="sx-oidc-redirect" placeholder="' +
        esc(location.origin + '/api/auth/oidc/callback') + '"></label>' +
        '<label>Scopes <input id="sx-oidc-scopes" placeholder="openid profile email"></label>' +
        '</div>' +
        '<label class="check-row"><input type="checkbox" id="sx-oidc-enabled"> ' +
        'OIDC sign in on</label>' +
        btn('Save SSO settings', 'id="sx-oidc-save"', true) + '</div>' +
        '<div class="panel-section" id="sx-oauth-clients-section">' +
        '<h3 class="sx-section-title">Apps that use Hacko SSO</h3>' +
        '<div id="sx-oauth-status"></div>' +
        note('Other apps can sign people in with Hacko. ' +
          'PKCE S256 is required.') +
        '<div id="sx-oauth-clients"><p class="panel-note">Loading...</p></div>' +
        '<div id="sx-oauth-secret-out"></div>' +
        '<div class="sx-form-grid">' +
        '<label>App name <input id="sx-oauth-name"></label>' +
        '<label>Redirect URI <input id="sx-oauth-redirect" ' +
        'placeholder="https://app.example.com/callback"></label>' +
        '<label>Scopes <input id="sx-oauth-scopes" ' +
        'value="openid profile email offline_access"></label>' +
        '</div>' +
        '<label class="check-row"><input type="checkbox" ' +
        'id="sx-oauth-public"> Public app, no secret</label>' +
        btn('Add app', 'id="sx-oauth-create"', true) + '</div>' +
        '<div class="panel-section" id="sx-scim-section">' +
        '<h3 class="sx-section-title">SCIM provisioning</h3>' +
        '<div id="sx-scim-status"><p class="panel-note">Loading...</p></div>' +
        '<div id="sx-scim-token-out"></div>' +
        '<div class="modal-actions" style="justify-content:flex-start;flex-wrap:wrap">' +
        btn('Generate SCIM token', 'id="sx-scim-generate"', true) +
        btn('Revoke SCIM token', 'id="sx-scim-revoke"') + '</div>' +
        note('Give the token to your identity provider as a bearer token. ' +
          'It is shown once when generated.') + '</div>' +
        '<div class="panel-section" id="sx-key-section">' +
        '<h3 class="sx-section-title">Encryption key rotation</h3>' +
        note('Status: the current key stays in use until you rotate it. ' +
          'Set a new server encryption key and keep it somewhere safe. ' +
          'Losing it can lock encrypted data.') +
        '<div class="sx-form-grid">' +
        '<label>New key <input id="sx-key-new" type="password" autocomplete="new-password"></label>' +
        '<label>New key again <input id="sx-key-again" type="password" autocomplete="new-password"></label>' +
        '</div>' +
        btn('Rotate key', 'id="sx-key-rotate"', true) + '</div>';
      function field(id) { return box.querySelector(id); }
      // Non-owner admins can view this screen but not change anything.
      function applyReadOnly() {
        if (canEdit) return;
        box.querySelectorAll('input, select, textarea, button')
          .forEach(function (el) { el.disabled = true; });
      }
      async function loadOidc() {
        var out = field('#sx-oidc-status');
        try {
          var d = await H.api('/api/admin/oidc');
          var cfg = (d && d.oidc) || d || {};
          field('#sx-oidc-label').value =
            cfg.label || cfg.providerName || cfg.provider || cfg.name || '';
          field('#sx-oidc-issuer').value = cfg.issuer || cfg.issuerUrl || '';
          field('#sx-oidc-client').value = cfg.clientId || '';
          field('#sx-oidc-secret').value = '';
          field('#sx-oidc-secret').placeholder = cfg.secretSet || cfg.hasSecret
            ? 'Saved. Leave blank to keep it' : 'Client secret';
          field('#sx-oidc-redirect').value =
            cfg.redirectUri || cfg.redirectUrl || '';
          field('#sx-oidc-scopes').value = Array.isArray(cfg.scopes)
            ? cfg.scopes.join(' ') : (cfg.scopes || cfg.scope || '');
          field('#sx-oidc-enabled').checked = !!cfg.enabled;
          var mode = cfg.mode || (cfg.enabled ? 'external' : 'off');
          field('#sx-oidc-mode').value = mode;
          syncOidcMode();
          var discovery = cfg.discoveryUrl ||
            (location.origin + '/.well-known/openid-configuration');
          field('#sx-oidc-builtin').innerHTML = mode === 'builtin'
            ? note('Hacko is the sign in provider. No outside account ' +
                'is needed. Discovery URL: ' + discovery)
            : '';
          out.innerHTML = note(mode === 'builtin'
            ? 'Built-in Hacko SSO is on. The login screen shows ' +
              'Sign in with Hacko SSO.'
            : mode === 'external' && cfg.enabled
              ? 'External SSO is on. The login screen shows the SSO button.'
              : 'SSO sign in is off.');
        } catch (err) {
          out.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        }
      }
      function syncOidcMode() {
        var mode = field('#sx-oidc-mode').value;
        field('#sx-oidc-external').style.display =
          mode === 'external' ? '' : 'none';
        field('#sx-oidc-enabled').parentNode.style.display =
          mode === 'external' ? '' : 'none';
      }
      field('#sx-oidc-mode').onchange = syncOidcMode;
      async function loadOauthClients() {
        var out = field('#sx-oauth-clients');
        try {
          var d = await H.api('/api/admin/oauth/clients');
          var clients = d.clients || [];
          var status = field('#sx-oauth-status');
          if (status) {
            status.innerHTML = note(clients.length
              ? clients.length + (clients.length === 1 ? ' app can' : ' apps can') +
                ' sign people in with Hacko.'
              : 'No apps use Hacko SSO yet.');
          }
          if (!clients.length) {
            out.innerHTML = note('No apps yet.');
            applyReadOnly();
            return;
          }
          out.innerHTML = clients.map(function (c) {
            var id = c.clientId || c.id || '';
            var redirects = (c.redirectUris || []).join(', ');
            var actions = c.builtin ? ' Built-in.' :
              ' <button type="button" data-oauth-rotate="' + esc(id) +
              '">New secret</button>' +
              ' <button type="button" data-oauth-delete="' + esc(id) +
              '">Delete</button>';
            return '<p class="panel-note"><strong>' + esc(c.name || id) +
              '</strong><br>Client ID: ' + esc(id) +
              '<br>Redirect: ' + esc(redirects) + actions + '</p>';
          }).join('');
          out.querySelectorAll('[data-oauth-delete]').forEach(
            function (button) {
              button.onclick = async function () {
                if (!window.confirm('Delete this app?')) return;
                try {
                  await H.api('/api/admin/oauth/clients/' +
                    encodeURIComponent(button.dataset.oauthDelete),
                    { method: 'DELETE' });
                  H.toast('App deleted');
                  loadOauthClients();
                } catch (err) { fail(err); }
              };
            });
          out.querySelectorAll('[data-oauth-rotate]').forEach(
            function (button) {
              button.onclick = async function () {
                if (!window.confirm('Make a new secret? ' +
                    'The old secret will stop working.')) return;
                try {
                  var d2 = await H.api('/api/admin/oauth/clients/' +
                    encodeURIComponent(button.dataset.oauthRotate) +
                    '/rotate-secret', { method: 'POST', body: {} });
                  showOnce(field('#sx-oauth-secret-out'),
                    'Copy this client secret now. It is shown once.',
                    d2.clientSecret || '');
                  loadOauthClients();
                } catch (err) { fail(err); }
              };
            });
          applyReadOnly();
        } catch (err) {
          out.innerHTML = '<p class="panel-error">' +
            esc(err.message) + '</p>';
        }
      }
      field('#sx-oauth-create').onclick = async function () {
        if (!canEdit) return;
        var name = field('#sx-oauth-name').value.trim();
        var redirect = field('#sx-oauth-redirect').value.trim();
        if (!name || !redirect) {
          H.toast('App name and redirect URI are needed.');
          return;
        }
        try {
          var d = await H.api('/api/admin/oauth/clients', {
            method: 'POST',
            body: {
              name: name,
              redirectUris: [redirect],
              scopes: field('#sx-oauth-scopes').value.trim(),
              public: field('#sx-oauth-public').checked
            }
          });
          field('#sx-oauth-name').value = '';
          field('#sx-oauth-redirect').value = '';
          if (d.clientSecret) {
            showOnce(field('#sx-oauth-secret-out'),
              'Copy this client secret now. It is shown once. ' +
              'Client ID: ' + d.clientId, d.clientSecret);
          } else {
            H.toast('App added. Client ID: ' + d.clientId);
          }
          loadOauthClients();
        } catch (err) { fail(err); }
      };
      async function loadScim() {
        var out = field('#sx-scim-status');
        try {
          var d = await H.api('/api/admin/scim-token');
          var st = (d && d.scim) || d || {};
          var has = !!(st.hasToken || st.tokenSet || st.active || st.enabled);
          out.innerHTML = note(has
            ? 'A SCIM token is active' +
              (st.createdAt ? ' since ' + when(st.createdAt) : '') +
              '. Generating a new one replaces it.'
            : 'No SCIM token yet.');
          field('#sx-scim-revoke').disabled = !has || !canEdit;
        } catch (err) {
          out.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
          field('#sx-scim-revoke').disabled = true;
        }
      }
      field('#sx-oidc-save').onclick = async function () {
        if (!canEdit) return;
        var mode = field('#sx-oidc-mode').value;
        var body = {
          mode: mode,
          enabled: mode === 'builtin' ? true
            : mode === 'off' ? false
            : field('#sx-oidc-enabled').checked,
          label: field('#sx-oidc-label').value.trim(),
          providerName: field('#sx-oidc-label').value.trim(),
          issuer: field('#sx-oidc-issuer').value.trim(),
          clientId: field('#sx-oidc-client').value.trim(),
          redirectUri: field('#sx-oidc-redirect').value.trim(),
          scopes: field('#sx-oidc-scopes').value.trim()
        };
        var secret = field('#sx-oidc-secret').value;
        if (secret) body.clientSecret = secret;
        if (mode === 'external' && body.enabled &&
            (!body.issuer || !body.clientId)) {
          H.toast('Issuer URL and client ID are needed for ' +
            'an external provider.');
          return;
        }
        try {
          await H.api('/api/admin/oidc', { method: 'POST', body: body });
          field('#sx-oidc-secret').value = '';
          H.toast('SSO settings saved');
          loadOidc();
          if (H.loadOidc) H.loadOidc();
        } catch (err) { fail(err); }
      };
      field('#sx-scim-generate').onclick = async function () {
        if (!canEdit) return;
        try {
          var d = await H.api('/api/admin/scim-token',
            { method: 'POST', body: {} });
          var token = d && (d.token || (d.scim && d.scim.token));
          if (!token) {
            H.toast('Server did not return a token.');
            return;
          }
          var out = field('#sx-scim-token-out');
          out.innerHTML = '';
          showOnce(out, 'Copy this SCIM token now. It is shown once.', token);
          H.toast('SCIM token generated');
          loadScim();
        } catch (err) { fail(err); }
      };
      field('#sx-scim-revoke').onclick = async function () {
        if (!canEdit) return;
        if (!window.confirm('Revoke the SCIM token? Provisioning will stop.')) {
          return;
        }
        try {
          await H.api('/api/admin/scim-token', { method: 'DELETE' });
          field('#sx-scim-token-out').innerHTML = '';
          H.toast('SCIM token revoked');
          loadScim();
        } catch (err) { fail(err); }
      };
      field('#sx-key-rotate').onclick = async function () {
        if (!canEdit) return;
        var newKey = field('#sx-key-new').value;
        if (!newKey) { H.toast('Write the new key first.'); return; }
        if (newKey !== field('#sx-key-again').value) {
          H.toast('The two keys do not match.');
          return;
        }
        if (!window.confirm('Rotate the encryption key now?')) return;
        try {
          await H.api('/api/admin/key-rotation',
            { method: 'POST', body: { newKey: newKey } });
          field('#sx-key-new').value = '';
          field('#sx-key-again').value = '';
          H.toast('Key rotated');
        } catch (err) { fail(err); }
      };
      applyReadOnly();
      loadOidc();
      loadOauthClients();
      loadScim();
      if (focus) {
        var target = field('#sx-' + focus + '-section');
        if (target) {
          setTimeout(function () {
            target.scrollIntoView({ block: 'start' });
          }, 60);
        }
      }
    });
  }
  var openDomain = adminExtras('Domain settings', 'domain_setting',
    'Domains allowed to sign up.', [
      { k: 'domain', label: 'Domain', ph: 'example.com', req: true },
      { k: 'allowed', label: 'Allowed', type: 'check' }
    ]);
  var openSessionPolicy = adminExtras('Session policy', 'session_policy',
    'How long logins last.', [
      { k: 'name', label: 'Policy name', req: true },
      { k: 'maxDays', label: 'Max session days', type: 'number' },
      { k: 'idleMinutes', label: 'Idle timeout minutes', type: 'number' }
    ]);
  var openPasswordPolicy = adminExtras('Password policy', 'password_policy',
    'Rules for new passwords.', [
      { k: 'name', label: 'Policy name', req: true },
      { k: 'minLength', label: 'Minimum length', type: 'number' },
      { k: 'requireNumber', label: 'Must have a number', type: 'check' },
      { k: 'requireSymbol', label: 'Must have a symbol', type: 'check' }
    ]);
  var openIpAllowlist = adminExtras('IP allowlist', 'ip_allowlist',
    'IP ranges allowed to log in.', [
      { k: 'range', label: 'IP or range', ph: '203.0.113.0/24', req: true },
      { k: 'note', label: 'Note' }
    ], { titleKeys: ['range'] });
  var openInviteApproval = modExtras('Invite approval', 'invite_approval',
    'Who must approve new invites.', [
      { k: 'name', label: 'Rule name', req: true },
      { k: 'approverId', label: 'Approver', type: 'user' },
      { k: 'required', label: 'Approval required', type: 'check' }
    ]);
  var openAuditFilters = adminExtras('Audit saved filters', 'audit_saved_filter',
    'Saved filters for the audit log. Open the audit log from the sidebar.', [
      { k: 'name', label: 'Filter name', req: true },
      { k: 'event', label: 'Event contains', ph: 'login' },
      { k: 'userId', label: 'Person', type: 'user', optional: true }
    ], {
      actions: [{
        label: 'Open audit log',
        fn: function () { H.closeOverlays(); H.openView('audit'); }
      }]
    });
  var openDataRetention = adminExtras('Workspace data retention', 'data_retention',
    'How long workspace data is kept.', [
      { k: 'name', label: 'Policy name', req: true },
      { k: 'days', label: 'Keep for days', type: 'number' },
      { k: 'note', label: 'Note', wide: true }
    ]);
  var openChannelRetention = adminExtras('Channel retention', 'retention_policy',
    'How long messages are kept in a channel.', [
      { k: 'days', label: 'Keep messages for days', type: 'number', req: true },
      { k: 'note', label: 'Note', wide: true }
    ], { roomMode: 'pick', titleKeys: ['days'] });
  var openFileRetention = adminExtras('File retention', 'file_retention',
    'How long files are kept.', [
      { k: 'days', label: 'Keep files for days', type: 'number', req: true },
      { k: 'maxSizeMb', label: 'Max file size MB', type: 'number' }
    ], { roomMode: 'pick', titleKeys: ['days'] });
  var openModerationRules = adminExtras('Moderation rules', 'moderation_rule',
    'Rules mods follow in this channel.', [
      { k: 'rule', label: 'Rule', req: true, wide: true },
      { k: 'action', label: 'Action', type: 'select',
        options: ['Warn', 'Delete message', 'Timeout', 'Ban'] }
    ], { roomMode: 'pick', titleKeys: ['rule'] });
  var openDlpRules = adminExtras('Data loss rules', 'dlp_rule',
    'Flag messages that match a pattern.', [
      { k: 'name', label: 'Rule name', req: true },
      { k: 'pattern', label: 'Text pattern', ph: 'card number', wide: true },
      { k: 'action', label: 'Action', type: 'select',
        options: ['Flag for mods', 'Block message', 'Warn sender'] }
    ], { roomMode: 'pick' });
  var openOutgoingWebhooks = adminExtras('Outgoing webhooks', 'outgoing_webhook',
    'Send channel events to a URL.', [
      { k: 'name', label: 'Name', req: true },
      { k: 'url', label: 'URL', wide: true },
      { k: 'events', label: 'Events', ph: 'message, join' },
      { k: 'enabled', label: 'Enabled', type: 'check' }
    ]);
  var openBotApps = adminExtras('Bot apps', 'bot_app',
    'Apps and bots in this workspace.', [
      { k: 'name', label: 'App name', req: true },
      { k: 'description', label: 'Description', wide: true },
      { k: 'homepage', label: 'Homepage URL', wide: true },
      { k: 'enabled', label: 'Enabled', type: 'check' }
    ]);
  var openApiTokens = simpleExtras('API tokens', 'api_token',
    'Your tokens for scripts. The token is shown once when you make it. Revoke one to stop it working.', [
      { k: 'name', label: 'Token name', req: true },
      { k: 'scope', label: 'Access', type: 'select',
        options: [['read', 'Read only'], ['read write', 'Read and write']] }
    ], {
      deleteLabel: 'Revoke',
      onceLabel: 'Copy this token now. It is shown once.',
      defaults: { scope: 'read' },
      sub: function (item, d) {
        var scopes = Array.isArray(d.scopes) ? d.scopes
          : String(d.scope || 'read').split(/[\s,]+/);
        return scopes.indexOf('write') >= 0 || scopes.indexOf('admin') >= 0
          ? 'Read and write' : 'Read only';
      }
    });
  function openCompliance() {
    openTool('Compliance export', function (box) {
      box.innerHTML = note('Keep a record of each export, then download it.') +
        '<div id="sx-compliance-list"><p class="panel-note">Loading...</p></div>' +
        '<div class="panel-section"><div class="sx-form-grid">' +
        '<label>Export name <input id="sx-comp-name" placeholder="March export"></label>' +
        '<label>Scope <select id="sx-comp-scope"><option value="workspace">Workspace</option>' +
        '<option value="channel">This channel</option><option value="me">My data</option></select></label>' +
        '</div>' + btn('Record export', 'id="sx-comp-add"', true) + '</div>' +
        '<div class="panel-section"><div class="field-label">Download</div>' +
        '<div class="modal-actions" style="justify-content:flex-start;flex-wrap:wrap">' +
        btn('Workspace backup', 'id="sx-comp-backup"') +
        btn('This channel export', 'id="sx-comp-channel"') +
        btn('My data export', 'id="sx-comp-me"') + '</div></div>';
      async function draw() {
        var out = box.querySelector('#sx-compliance-list');
        try {
          var items = await extras('compliance_export');
          out.innerHTML = items.length ? items.map(function (item) {
            var d = dataOf(item);
            return row(d.name || 'Export',
              (d.scope || '') + ' - ' + when(item.created),
              btn('Delete record', 'data-sx-comp-del="' + esc(item.id) + '"'));
          }).join('') : empty('No exports recorded yet.');
          out.querySelectorAll('[data-sx-comp-del]').forEach(function (b) {
            b.onclick = async function () {
              try { await deleteExtra(b.dataset.sxCompDel); draw(); }
              catch (err) { fail(err); }
            };
          });
        } catch (err) {
          out.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        }
      }
      box.querySelector('#sx-comp-add').onclick = async function () {
        var name = box.querySelector('#sx-comp-name').value.trim();
        if (!name) { H.toast('Name the export first.'); return; }
        try {
          await createExtra('compliance_export', state.room || null, null, {
            name: name, scope: box.querySelector('#sx-comp-scope').value
          });
          draw();
        } catch (err) { fail(err); }
      };
      box.querySelector('#sx-comp-backup').onclick = function () {
        H.downloadFrom('/api/admin/backup', 'hacko-backup.json').catch(fail);
      };
      box.querySelector('#sx-comp-channel').onclick = function () {
        if (!state.room) { H.toast('Open a channel first.'); return; }
        H.downloadFrom('/api/channels/' + encodeURIComponent(state.room) + '/export',
          'channel.json').catch(fail);
      };
      box.querySelector('#sx-comp-me').onclick = function () {
        H.downloadFrom('/api/export/me', 'hacko-my-data.json').catch(fail);
      };
      draw();
    });
  }
  function openAppDirectory() {
    openTool('App directory', async function (box) {
      var apps = [];
      try { apps = await extras('bot_app'); } catch (e) { fail(e); }
      var hooks = [];
      try { hooks = await extras('outgoing_webhook'); } catch (e) {}
      box.innerHTML = note('Apps and webhooks set up in this workspace.') +
        '<div class="field-label">Apps</div>' +
        (apps.length ? apps.map(function (a) {
          var d = dataOf(a);
          return row(d.name || 'App',
            (d.description || '') + (d.enabled ? ' - on' : ' - off'),
            H.safeUrl(d.homepage)
              ? '<a class="btn-secondary small-btn" href="' + esc(H.safeUrl(d.homepage)) +
                '" target="_blank" rel="noopener noreferrer">Open</a>' : '');
        }).join('') : empty('No apps yet.')) +
        '<div class="panel-section"><div class="field-label">Outgoing webhooks</div>' +
        (hooks.length ? hooks.map(function (h) {
          var d = dataOf(h);
          return row(d.name || 'Webhook',
            (d.events || '') + (d.enabled ? ' - on' : ' - off'), '');
        }).join('') : empty('No outgoing webhooks yet.')) + '</div>' +
        '<div class="modal-actions" style="justify-content:flex-start">' +
        btn('Add an app', 'id="sx-dir-app"', true) +
        btn('Add a webhook', 'id="sx-dir-hook"') + '</div>';
      box.querySelector('#sx-dir-app').onclick = openBotApps;
      box.querySelector('#sx-dir-hook').onclick = openOutgoingWebhooks;
    });
  }

  // ---- Profile and settings extras ----
  function openProfileExtras(tab) {
    tab = tab || 'profile';
    openTool('Profile extras', async function (box) {
      box.innerHTML = tabsHtml(
        [['profile', 'Profile fields'], ['org', 'Org chart'],
         ['status', 'Status presets'], ['notify', 'Notifications'],
         ['devices', 'Devices'], ['onboarding', 'Getting started'],
         ['focus', 'Focus and access']], tab) +
        '<div id="sx-profile-body"><p class="panel-note">Loading...</p></div>';
      wireTabs(box, openProfileExtras);
      var out = box.querySelector('#sx-profile-body');
      if (tab === 'profile') {
        var fields = [];
        var mine = [];
        try { fields = await extras('custom_profile_field'); } catch (e) { fail(e); }
        try { mine = await extras('profile_extra'); } catch (e) { fail(e); }
        var myExtra = mine[0] ? dataOf(mine[0]) : {};
        out.innerHTML = note(H.isAdmin()
            ? 'Extra profile details. Admins define fields, everyone fills in their own.'
            : 'Extra profile details. Fill in your own.') +
          '<div class="field-label">Your details</div>' +
          '<div class="sx-form-grid">' +
          '<label>Full name <input id="sx-pe-name" value="' + esc(myExtra.fullName || '') + '"></label>' +
          '<label>Pronunciation <input id="sx-pe-pron" value="' + esc(myExtra.pronunciation || '') + '" placeholder="How to say your name"></label>' +
          '<label>Title <input id="sx-pe-title" value="' + esc(myExtra.title || '') + '"></label>' +
          '<label>Location <input id="sx-pe-loc" value="' + esc(myExtra.location || '') + '"></label>' +
          fields.map(function (f) {
            var key = 'field_' + f.id;
            return '<label>' + esc(dataOf(f).label || 'Field') +
              ' <input data-sx-pe-field="' + esc(key) + '" value="' +
              esc(myExtra[key] || '') + '"></label>';
          }).join('') + '</div>' +
          btn('Save my details', 'id="sx-pe-save"', true) +
          (H.isAdmin()
            ? '<div class="panel-section"><div class="field-label">Custom fields (admin)</div>' +
              (fields.length ? fields.map(function (f) {
                return row(dataOf(f).label || 'Field', dataOf(f).hint || '',
                  btn('Delete', 'data-sx-field-del="' + esc(f.id) + '"'));
              }).join('') : empty('No custom fields yet.')) +
              '<div class="sx-form-grid">' +
              '<label>Field label <input id="sx-field-label" placeholder="Team"></label>' +
              '<label>Hint <input id="sx-field-hint" placeholder="Your team name"></label></div>' +
              btn('Add field', 'id="sx-field-add"') + '</div>'
            : '');
        out.querySelector('#sx-pe-save').onclick = async function () {
          var data = Object.assign({}, myExtra, {
            fullName: out.querySelector('#sx-pe-name').value.trim(),
            pronunciation: out.querySelector('#sx-pe-pron').value.trim(),
            title: out.querySelector('#sx-pe-title').value.trim(),
            location: out.querySelector('#sx-pe-loc').value.trim()
          });
          out.querySelectorAll('[data-sx-pe-field]').forEach(function (input) {
            data[input.dataset.sxPeField] = input.value.trim();
          });
          try {
            if (mine[0]) await patchExtra(mine[0].id, data);
            else await createExtra('profile_extra', null, null, data);
            H.toast('Profile details saved');
          } catch (err) { fail(err); }
        };
        var fieldAdd = out.querySelector('#sx-field-add');
        if (fieldAdd) fieldAdd.onclick = async function () {
          var label = out.querySelector('#sx-field-label').value.trim();
          if (!label) { H.toast('Write the label first.'); return; }
          try {
            await createExtra('custom_profile_field', null, null, {
              label: label, hint: out.querySelector('#sx-field-hint').value.trim()
            });
            openProfileExtras('profile');
          } catch (err) { fail(err); }
        };
        out.querySelectorAll('[data-sx-field-del]').forEach(function (b) {
          b.onclick = async function () {
            try { await deleteExtra(b.dataset.sxFieldDel); openProfileExtras('profile'); }
            catch (err) { fail(err); }
          };
        });
      } else if (tab === 'org') {
        var charts = [];
        try { charts = await extras('org_chart'); } catch (e) { fail(e); }
        out.innerHTML = note('Who reports to who.') +
          (charts.length ? charts.map(function (c) {
            var d = dataOf(c);
            return row(userName(d.userId), 'Manager: ' + userName(d.managerId) +
              (d.title ? ' - ' + d.title : ''),
              btn('Delete', 'data-sx-org-del="' + esc(c.id) + '"'));
          }).join('') : empty('No org chart entries yet.')) +
          '<div class="panel-section"><div class="sx-form-grid">' +
          '<label>Person <select id="sx-org-user">' + userOptions('', true) + '</select></label>' +
          '<label>Manager <select id="sx-org-manager">' + userOptions('', true) + '</select></label>' +
          '<label>Title <input id="sx-org-title"></label></div>' +
          btn('Add to org chart', 'id="sx-org-add"', true) + '</div>';
        out.querySelector('#sx-org-add').onclick = async function () {
          try {
            await createExtra('org_chart', null, null, {
              userId: out.querySelector('#sx-org-user').value,
              managerId: out.querySelector('#sx-org-manager').value,
              title: out.querySelector('#sx-org-title').value.trim()
            });
            openProfileExtras('org');
          } catch (err) { fail(err); }
        };
        out.querySelectorAll('[data-sx-org-del]').forEach(function (b) {
          b.onclick = async function () {
            try { await deleteExtra(b.dataset.sxOrgDel); openProfileExtras('org'); }
            catch (err) { fail(err); }
          };
        });
      } else if (tab === 'status') {
        extrasInto(out, {
          kind: 'status_preset',
          note: 'One tap statuses. Minutes set a timer on this device to clear it.',
          fields: [
            { k: 'emoji', label: 'Emoji', ph: 'Paste an emoji' },
            { k: 'text', label: 'Status text', req: true },
            { k: 'minutes', label: 'Clear after minutes (0 is never)', type: 'number' }
          ],
          titleKeys: ['text'],
          sub: function (item, d) {
            return (d.emoji || '') + ' ' +
              (d.minutes ? 'clears after ' + d.minutes + ' min' : 'stays until changed');
          },
          afterDraw: function () { addStatusApplyButtons(out); }
        });
      } else if (tab === 'notify') {
        out.innerHTML = '<div id="sx-notify-schedule"></div>' +
          '<div id="sx-notify-digest"></div><div id="sx-notify-push"></div>' +
          '<div id="sx-notify-desktop"></div>';
        extrasInto(out.querySelector('#sx-notify-schedule'), {
          kind: 'notification_schedule',
          note: 'Quiet hours. No pings in this window.',
          fields: [
            { k: 'name', label: 'Name', ph: 'Nights', req: true },
            { k: 'from', label: 'From', type: 'time' },
            { k: 'to', label: 'To', type: 'time' },
            { k: 'enabled', label: 'On', type: 'check' }
          ]
        });
        extrasInto(out.querySelector('#sx-notify-digest'), {
          kind: 'email_digest',
          note: 'Email digest of what you missed.',
          fields: [
            { k: 'frequency', label: 'How often', type: 'select',
              options: ['Daily', 'Weekly', 'Never'] },
            { k: 'email', label: 'Email', type: 'email' }
          ],
          titleKeys: ['frequency']
        });
        extrasInto(out.querySelector('#sx-notify-push'), {
          kind: 'mobile_push',
          note: 'Push notifications on your phone.',
          fields: [
            { k: 'enabled', label: 'Push on', type: 'check' },
            { k: 'mentionsOnly', label: 'Mentions only', type: 'check' }
          ],
          titleKeys: ['enabled']
        });
        var desktop = out.querySelector('#sx-notify-desktop');
        var perm = ('Notification' in window) ? Notification.permission : 'unsupported';
        desktop.innerHTML = '<div class="panel-section">' +
          '<div class="field-label">Desktop notifications</div>' +
          note('Browser permission: ' + perm + '.') +
          '<label class="check-row"><input type="checkbox" id="sx-desktop-on"' +
          (lsGet('hacko-sx-desktop-notify', false) ? ' checked' : '') +
          '> Show desktop notifications</label>' +
          btn('Ask browser permission', 'id="sx-desktop-ask"') + ' ' +
          btn('Send a test', 'id="sx-desktop-test"') + '</div>';
        desktop.querySelector('#sx-desktop-on').onchange = function (e) {
          lsSet('hacko-sx-desktop-notify', !!e.target.checked);
          createExtra('desktop_notification', null, null,
            { enabled: !!e.target.checked }).catch(fail);
        };
        desktop.querySelector('#sx-desktop-ask').onclick = function () {
          if (!('Notification' in window)) {
            H.toast('Notifications are not supported in this browser.');
            return;
          }
          Notification.requestPermission().then(function () {
            openProfileExtras('notify');
          });
        };
        desktop.querySelector('#sx-desktop-test').onclick = function () {
          if (!('Notification' in window) || Notification.permission !== 'granted') {
            H.toast('Allow notifications first.');
            return;
          }
          new Notification('Hacko', { body: 'Test notification.' });
        };
      } else if (tab === 'devices') {
        extrasInto(out, {
          kind: 'device',
          note: 'Devices signed in to your account.',
          fields: [
            { k: 'name', label: 'Device name', req: true },
            { k: 'kind', label: 'Kind', type: 'select',
              options: ['Computer', 'Phone', 'Tablet', 'Other'] }
          ],
          afterDraw: function () {
          if (out.querySelector('#sx-device-this')) return;
          var div = document.createElement('div');
          div.className = 'panel-section';
          div.innerHTML = btn('Register this device', 'id="sx-device-this"', true) +
            note(navigator.userAgent);
          out.appendChild(div);
          div.querySelector('#sx-device-this').onclick = async function () {
            try {
              await createExtra('device', null, null, {
                name: 'This device', kind: 'Computer',
                userAgent: navigator.userAgent
              });
              H.toast('Device registered');
              openProfileExtras('devices');
            } catch (err) { fail(err); }
          };
          }
        });
      } else if (tab === 'onboarding') {
        var items = [];
        try { items = await extras('onboarding'); } catch (e) { fail(e); }
        var mine2 = items[0];
        var done = mine2 ? dataOf(mine2) : {};
        var steps = [
          ['profile', 'Set your profile and status'],
          ['channel', 'Join a channel'],
          ['message', 'Send your first message'],
          ['thread', 'Reply in a thread'],
          ['huddle', 'Join a huddle'],
          ['canvas', 'Open a canvas doc'],
          ['workflow', 'Run a workflow']
        ];
        out.innerHTML = note('A short checklist to get going.') +
          steps.map(function (s) {
            return '<label class="check-row"><input type="checkbox" data-sx-step="' +
              esc(s[0]) + '"' + (done[s[0]] ? ' checked' : '') + '> ' +
              esc(s[1]) + '</label>';
          }).join('') + btn('Save checklist', 'id="sx-onboard-save"', true);
        out.querySelector('#sx-onboard-save').onclick = async function () {
          var data = {};
          out.querySelectorAll('[data-sx-step]').forEach(function (c) {
            data[c.dataset.sxStep] = !!c.checked;
          });
          try {
            if (mine2) await patchExtra(mine2.id, data);
            else await createExtra('onboarding', null, null, data);
            H.toast('Checklist saved');
          } catch (err) { fail(err); }
        };
      } else {
        var focusItems = [];
        var accessItems = [];
        try { focusItems = await extras('focus_setting'); } catch (e) { fail(e); }
        try { accessItems = await extras('accessibility_setting'); } catch (e) { fail(e); }
        var f = focusItems[0] ? dataOf(focusItems[0]) : {};
        var a = accessItems[0] ? dataOf(accessItems[0]) : {};
        out.innerHTML = note('Focus and accessibility. Changes apply straight away.') +
          '<div class="field-label">Focus</div>' +
          '<label class="check-row"><input type="checkbox" id="sx-focus-dnd"' +
          (f.dnd ? ' checked' : '') + '> Do not disturb while focusing</label>' +
          '<label>Focus until <input type="time" id="sx-focus-until" value="' +
          esc(f.until || '') + '"></label>' +
          '<div class="field-label">Accessibility</div>' +
          '<label class="check-row"><input type="checkbox" id="sx-acc-motion"' +
          (a.reduceMotion ? ' checked' : '') + '> Reduce motion</label>' +
          '<label class="check-row"><input type="checkbox" id="sx-acc-underline"' +
          (a.underlineLinks ? ' checked' : '') + '> Underline links</label>' +
          '<label class="check-row"><input type="checkbox" id="sx-acc-focus"' +
          (a.strongFocus ? ' checked' : '') + '> Strong focus outline</label>' +
          '<label>Text size <select id="sx-acc-size">' +
          [['', 'Normal'], ['large', 'Large'], ['small', 'Small']].map(function (o) {
            return '<option value="' + esc(o[0]) + '"' +
              (a.textSize === o[0] ? ' selected' : '') + '>' + esc(o[1]) + '</option>';
          }).join('') + '</select></label>' +
          btn('Save and apply', 'id="sx-focus-save"', true);
        out.querySelector('#sx-focus-save').onclick = async function () {
          var focusData = Object.assign({}, f, {
            dnd: out.querySelector('#sx-focus-dnd').checked,
            until: out.querySelector('#sx-focus-until').value
          });
          var accessData = {
            reduceMotion: out.querySelector('#sx-acc-motion').checked,
            underlineLinks: out.querySelector('#sx-acc-underline').checked,
            strongFocus: out.querySelector('#sx-acc-focus').checked,
            textSize: out.querySelector('#sx-acc-size').value
          };
          applyAccessibility(accessData);
          try {
            if (focusItems[0]) await patchExtra(focusItems[0].id, focusData);
            else await createExtra('focus_setting', null, null, focusData);
            if (accessItems[0]) await patchExtra(accessItems[0].id, accessData);
            else await createExtra('accessibility_setting', null, null, accessData);
            if (focusData.dnd) {
              await H.api('/api/presence',
                { method: 'POST', body: { presence: 'dnd' } }).catch(fail);
            }
            H.toast('Saved and applied');
          } catch (err) { fail(err); }
        };
      }
    });
  }
  var statusTimer = null;
  function addStatusApplyButtons(out) {
    extras('status_preset').then(function (items) {
      if (!items.length || !document.body.contains(out)) return;
      if (out.querySelector('[data-sx-status]')) return;
      var div = document.createElement('div');
      div.className = 'panel-section';
      div.innerHTML = '<div class="field-label">Use a preset</div>' +
        items.map(function (item) {
          var d = dataOf(item);
          return row((d.emoji ? d.emoji + ' ' : '') + (d.text || 'Status'),
            d.minutes ? 'clears after ' + d.minutes + ' min' : '',
            btn('Set status', 'data-sx-status="' + esc(item.id) + '"'));
        }).join('');
      out.appendChild(div);
      div.querySelectorAll('[data-sx-status]').forEach(function (b) {
        b.onclick = async function () {
          var item = items.find(function (i) { return i.id === b.dataset.sxStatus; });
          if (!item) return;
          var d = dataOf(item);
          try {
            var resp = await H.api('/api/profile', { method: 'PATCH', body: {
              status: d.text || '', statusEmoji: d.emoji || ''
            } });
            if (resp.me) state.me = Object.assign({}, state.me, resp.me);
            H.renderSidebar();
            H.toast('Status set');
            clearTimeout(statusTimer);
            var mins = Number(d.minutes) || 0;
            if (mins > 0) {
              statusTimer = setTimeout(function () {
                H.api('/api/profile', { method: 'PATCH',
                  body: { status: '', statusEmoji: '' } })
                  .then(function () { H.toast('Status cleared'); H.refreshState(); })
                  .catch(function () {});
              }, mins * 60000);
            }
          } catch (err) { fail(err); }
        };
      });
    }).catch(function () {});
  }
  function applyAccessibility(a) {
    document.body.classList.toggle('sx-reduce-motion', !!a.reduceMotion);
    document.body.classList.toggle('sx-underline-links', !!a.underlineLinks);
    document.body.classList.toggle('sx-strong-focus', !!a.strongFocus);
    document.body.classList.toggle('sx-large-text', a.textSize === 'large');
    document.body.classList.toggle('sx-small-text', a.textSize === 'small');
    lsSet('hacko-sx-accessibility', a);
  }

  // ---- Sidebar sections: regroup the real channel list ----
  var sidebarData = { sections: [], links: [], prefs: [], loaded: false,
    loading: null, forUser: null };
  function sortedSections() {
    return sidebarData.sections.slice().sort(function (a, b) {
      return (Number(dataOf(a).order) || 0) - (Number(dataOf(b).order) || 0) ||
        String(dataOf(a).name || '').localeCompare(String(dataOf(b).name || ''));
    });
  }
  function linksForChannel(channelId) {
    return sidebarData.links.filter(function (l) {
      return dataOf(l).channelId === channelId;
    });
  }
  function linkForChannel(channelId) {
    var links = linksForChannel(channelId);
    if (!links.length) return null;
    return links.slice().sort(function (a, b) {
      return (b.updated || b.created || 0) - (a.updated || a.created || 0);
    })[0];
  }
  function sectionIdForChannel(channelId) {
    var link = linkForChannel(channelId);
    var id = link ? dataOf(link).sectionId : '';
    return sidebarData.sections.some(function (s) { return s.id === id; })
      ? id : '';
  }
  function channelsInSection(sectionId) {
    return state.channels.filter(function (c) {
      return sectionIdForChannel(c.id) === sectionId;
    }).sort(function (a, b) {
      var la = linkForChannel(a.id);
      var lb = linkForChannel(b.id);
      var oa = la ? Number(dataOf(la).order) : 9999;
      var ob = lb ? Number(dataOf(lb).order) : 9999;
      if (isNaN(oa)) oa = 9999;
      if (isNaN(ob)) ob = 9999;
      return oa - ob || a.name.localeCompare(b.name);
    });
  }
  function applyMainCollapse() {
    ['channels', 'dms'].forEach(function (key) {
      var pref = sidebarData.prefs.find(function (p) {
        return dataOf(p).key === key;
      });
      var sectionEl = $(key + '-section');
      var toggle = $(key + '-toggle');
      if (pref && sectionEl) {
        sectionEl.classList.toggle('collapsed', !!dataOf(pref).collapsed);
      }
      if (toggle && !toggle.dataset.sxPersist) {
        toggle.dataset.sxPersist = '1';
        toggle.addEventListener('click', function () {
          // Runs after the app toggle handler, so the class is final.
          var collapsed = sectionEl.classList.contains('collapsed');
          var existing = sidebarData.prefs.find(function (p) {
            return dataOf(p).key === key;
          });
          var save = existing
            ? patchExtra(existing.id,
                Object.assign({}, dataOf(existing), { collapsed: collapsed }))
            : createExtra('sidebar_pref', null, null,
                { key: key, collapsed: collapsed });
          save.then(function (resp) {
            var item = resp && (resp.item || resp);
            if (!existing && item && item.id) {
              sidebarData.prefs.push({ id: item.id,
                data: { key: key, collapsed: collapsed } });
            } else if (existing) {
              existing.data = Object.assign({}, dataOf(existing),
                { collapsed: collapsed });
            }
          }).catch(function (err) {
            sectionEl.classList.toggle('collapsed', !collapsed);
            fail(err);
          });
        });
      }
    });
  }
  function loadSidebarData(force) {
    if (!state.me) return Promise.resolve(sidebarData);
    if (sidebarData.forUser !== state.me.id) {
      sidebarData = { sections: [], links: [], prefs: [], loaded: false,
        loading: null, forUser: state.me.id };
    }
    if (sidebarData.loading && !force) return sidebarData.loading;
    if (sidebarData.loaded && !force) return Promise.resolve(sidebarData);
    sidebarData.loading = Promise.all([
      extras('sidebar_section'),
      extras('section_channel'),
      extras('sidebar_pref')
    ]).then(function (parts) {
      sidebarData.sections = parts[0];
      sidebarData.links = parts[1];
      sidebarData.prefs = parts[2];
      sidebarData.loaded = true;
      sidebarData.loading = null;
      applyMainCollapse();
      return sidebarData;
    }).catch(function (err) {
      sidebarData.loading = null;
      throw err;
    });
    return sidebarData.loading;
  }
  H.reloadSidebarSections = function () {
    return loadSidebarData(true).then(function () { H.renderSidebar(); });
  };
  async function persistChannelMove(channelId, targetSectionId, orderedIds) {
    for (var i = 0; i < orderedIds.length; i++) {
      var id = orderedIds[i];
      var existing = linksForChannel(id).filter(function (l) {
        return String(l.id).indexOf('tmp-') !== 0;
      });
      sidebarData.links = sidebarData.links.filter(function (l) {
        return !(dataOf(l).channelId === id &&
          String(l.id).indexOf('tmp-') === 0);
      });
      if (!targetSectionId) {
        for (var d = 0; d < existing.length; d++) {
          await deleteExtra(existing[d].id);
        }
        sidebarData.links = sidebarData.links.filter(function (l) {
          return dataOf(l).channelId !== id;
        });
        continue;
      }
      var data = { sectionId: targetSectionId, channelId: id, order: i };
      if (existing.length) {
        await patchExtra(existing[0].id,
          Object.assign({}, dataOf(existing[0]), data));
        existing[0].data = Object.assign({}, dataOf(existing[0]), data);
        for (var x = 1; x < existing.length; x++) {
          await deleteExtra(existing[x].id);
          sidebarData.links = sidebarData.links.filter(function (l) {
            return l.id !== existing[x].id;
          });
        }
      } else {
        var resp = await createExtra('section_channel', null, null, data);
        var item = resp && (resp.item || resp);
        sidebarData.links.push({ id: (item && item.id) || ('tmp-' + id),
          data: data });
      }
    }
  }
  async function moveChannel(channelId, targetSectionId, beforeChannelId) {
    var sourceSectionId = sectionIdForChannel(channelId);
    var targetIds = channelsInSection(targetSectionId)
      .map(function (c) { return c.id; })
      .filter(function (id) { return id !== channelId; });
    var at = beforeChannelId ? targetIds.indexOf(beforeChannelId) : -1;
    if (at < 0) targetIds.push(channelId);
    else targetIds.splice(at, 0, channelId);
    // Optimistic local move, rolled back from the server on error.
    var link = linkForChannel(channelId);
    if (link) {
      link.data = Object.assign({}, dataOf(link),
        { sectionId: targetSectionId, order: targetIds.indexOf(channelId) });
    } else if (targetSectionId) {
      sidebarData.links.push({ id: 'tmp-' + channelId, data: {
        sectionId: targetSectionId, channelId: channelId,
        order: targetIds.indexOf(channelId) } });
    }
    targetIds.forEach(function (id, i) {
      var l = linkForChannel(id);
      if (l) l.data = Object.assign({}, dataOf(l), { order: i });
    });
    H.renderSidebar();
    try {
      await persistChannelMove(channelId, targetSectionId, targetIds);
      if (sourceSectionId !== targetSectionId && sourceSectionId) {
        var sourceIds = channelsInSection(sourceSectionId)
          .map(function (c) { return c.id; });
        await persistChannelMove(channelId, sourceSectionId, sourceIds);
      }
      H.toast('Channel moved');
      await loadSidebarData(true);
      H.renderSidebar();
    } catch (err) {
      fail(err);
      try { await loadSidebarData(true); } catch (e) {}
      H.renderSidebar();
    }
  }
  var dragChannelId = null;
  function regroupSidebar() {
    var list = $('channel-list');
    if (!list || !state.me || !sidebarData.sections.length) return;
    var filterEl = $('sidebar-filter');
    var filtering = !!(filterEl && filterEl.value.trim());
    var byId = {};
    Array.from(list.querySelectorAll('li[data-channel-id]')).forEach(function (li) {
      if (!byId[li.dataset.channelId]) byId[li.dataset.channelId] = li;
    });
    var groups = sortedSections().map(function (s) {
      return { id: s.id, name: dataOf(s).name || 'Section',
        collapsed: !!dataOf(s).collapsed, section: s };
    });
    groups.push({ id: '', name: 'Channels', collapsed: false, section: null });
    list.innerHTML = '';
    groups.forEach(function (group) {
      var ordered = channelsInSection(group.id)
        .filter(function (c) { return byId[c.id]; });
      // Channels the main render placed but state order missed (filtering).
      if (!ordered.length && group.id) {
        ordered = Object.keys(byId).filter(function (id) {
          return sectionIdForChannel(id) === group.id;
        }).map(function (id) { return H.channelById(id) || { id: id }; });
      }
      if (filtering && !ordered.length) return;
      if (!group.id && !ordered.length) return;
      var head = document.createElement('li');
      head.className = 'room-group sx-section-head' +
        (group.collapsed && !filtering ? ' collapsed' : '');
      head.dataset.sectionId = group.id;
      var toggle = document.createElement('button');
      toggle.type = 'button';
      toggle.className = 'sx-section-toggle';
      toggle.innerHTML = '<span class="chevron">&#9662;</span> ' +
        esc(group.name) + (ordered.length ? ' (' + ordered.length + ')' : '');
      toggle.onclick = function () {
        if (!group.section) return;
        var next = !dataOf(group.section).collapsed;
        group.section.data = Object.assign({}, dataOf(group.section),
          { collapsed: next });
        H.renderSidebar();
        patchExtra(group.section.id, group.section.data).catch(function (err) {
          group.section.data = Object.assign({}, dataOf(group.section),
            { collapsed: !next });
          H.renderSidebar();
          fail(err);
        });
      };
      head.appendChild(toggle);
      head.addEventListener('dragover', function (e) {
        if (!dragChannelId || filtering) return;
        e.preventDefault();
        head.classList.add('drag-over');
      });
      head.addEventListener('dragleave', function () {
        head.classList.remove('drag-over');
      });
      head.addEventListener('drop', function (e) {
        e.preventDefault();
        head.classList.remove('drag-over');
        if (dragChannelId && !filtering) {
          moveChannel(dragChannelId, group.id, null);
        }
        dragChannelId = null;
      });
      list.appendChild(head);
      ordered.forEach(function (channel) {
        var li = byId[channel.id];
        if (!li) return;
        li.dataset.sectionId = group.id;
        li.draggable = !filtering;
        li.title = (li.title || '') + ' Drag to move section.';
        li.classList.toggle('hidden', group.collapsed && !filtering);
        li.addEventListener('dragstart', function (e) {
          dragChannelId = channel.id;
          li.classList.add('dragging');
          if (e.dataTransfer) {
            e.dataTransfer.effectAllowed = 'move';
            try { e.dataTransfer.setData('text/plain', channel.id); } catch (err) {}
          }
        });
        li.addEventListener('dragend', function () {
          li.classList.remove('dragging');
          dragChannelId = null;
        });
        li.addEventListener('dragover', function (e) {
          if (!dragChannelId || dragChannelId === channel.id || filtering) return;
          e.preventDefault();
          li.classList.add('drag-over');
        });
        li.addEventListener('dragleave', function () {
          li.classList.remove('drag-over');
        });
        li.addEventListener('drop', function (e) {
          e.preventDefault();
          li.classList.remove('drag-over');
          if (!dragChannelId || dragChannelId === channel.id || filtering) return;
          var rect = li.getBoundingClientRect();
          var after = e.clientY > rect.top + rect.height / 2;
          var siblings = channelsInSection(group.id)
            .map(function (c) { return c.id; })
            .filter(function (id) { return id !== dragChannelId; });
          var idx = siblings.indexOf(channel.id);
          var beforeId = after ? (siblings[idx + 1] || null) : channel.id;
          moveChannel(dragChannelId, group.id, beforeId);
          dragChannelId = null;
        });
        list.appendChild(li);
      });
    });
  }
  // ---- Sidebar sections ----
  function openSidebarSections() {
    openTool('Sidebar sections', async function (box) {
      try {
        await loadSidebarData(true);
      } catch (err) {
        box.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        return;
      }
      function draw() {
        var sections = sortedSections();
        box.innerHTML = note('Group channels into your own sections. The sidebar ' +
          'regroups straight away. Drag channels in the sidebar to move or ' +
          'reorder them. Drag a section here to reorder sections.') +
          '<div id="sx-sections">' +
          (sections.length ? sections.map(function (s) {
            var mine = channelsInSection(s.id);
            return '<div class="list-row sx-drag-row" draggable="true" data-sx-section="' +
              esc(s.id) + '"><div class="list-row-main">' +
              '<div class="list-row-title">' + esc(dataOf(s).name || 'Section') +
              (dataOf(s).collapsed ? ' (collapsed)' : '') +
              '</div><div class="list-row-sub">' +
              esc(mine.map(function (c) { return '#' + c.name; }).join(', ') ||
                'No channels yet') + '</div></div>' +
              '<div class="sx-row-actions">' +
              btn(dataOf(s).collapsed ? 'Expand' : 'Collapse',
                'data-sx-sec-collapse="' + esc(s.id) + '"') +
              btn('Rename', 'data-sx-sec-rename="' + esc(s.id) + '"') +
              btn('Delete', 'data-sx-sec-del="' + esc(s.id) + '"') +
              '</div></div>';
          }).join('') : empty('No sections yet.')) + '</div>' +
          '<div class="inline-row"><input id="sx-sec-name" placeholder="Section name">' +
          btn('Add section', 'id="sx-sec-add"', true) + '</div>' +
          '<div class="panel-section"><div class="field-label">Put a channel in a section</div>' +
          '<div class="sx-form-grid">' +
          '<label>Channel <select id="sx-sec-channel">' + channelOptions('', false) +
          '</select></label>' +
          '<label>Section <select id="sx-sec-pick">' +
          '<option value="">Channels (no section)</option>' +
          sections.map(function (s) {
            return '<option value="' + esc(s.id) + '">' +
              esc(dataOf(s).name || 'Section') + '</option>';
          }).join('') + '</select></label></div>' +
          btn('Assign channel', 'id="sx-sec-assign"', true) + '</div>';
        async function refresh() {
          await loadSidebarData(true);
          H.renderSidebar();
          draw();
        }
        box.querySelector('#sx-sec-add').onclick = async function () {
          var name = box.querySelector('#sx-sec-name').value.trim();
          if (!name) { H.toast('Name the section first.'); return; }
          try {
            await createExtra('sidebar_section', null, null,
              { name: name, order: sections.length, collapsed: false });
            await refresh();
          } catch (err) { fail(err); }
        };
        box.querySelectorAll('[data-sx-sec-del]').forEach(function (b) {
          b.onclick = async function () {
            try {
              var links = sidebarData.links.filter(function (l) {
                return dataOf(l).sectionId === b.dataset.sxSecDel;
              });
              for (var i = 0; i < links.length; i++) {
                await deleteExtra(links[i].id);
              }
              await deleteExtra(b.dataset.sxSecDel);
              await refresh();
            } catch (err) { fail(err); }
          };
        });
        box.querySelectorAll('[data-sx-sec-collapse]').forEach(function (b) {
          b.onclick = async function () {
            var sec = sections.find(function (x) {
              return x.id === b.dataset.sxSecCollapse;
            });
            if (!sec) return;
            try {
              await patchExtra(sec.id, Object.assign({}, dataOf(sec),
                { collapsed: !dataOf(sec).collapsed }));
              await refresh();
            } catch (err) { fail(err); }
          };
        });
        box.querySelectorAll('[data-sx-sec-rename]').forEach(function (b) {
          b.onclick = async function () {
            var sec = sections.find(function (x) {
              return x.id === b.dataset.sxSecRename;
            });
            if (!sec) return;
            var name = window.prompt('Section name', dataOf(sec).name || '');
            if (!name || !name.trim()) return;
            try {
              await patchExtra(sec.id, Object.assign({}, dataOf(sec),
                { name: name.trim() }));
              await refresh();
            } catch (err) { fail(err); }
          };
        });
        box.querySelector('#sx-sec-assign').onclick = async function () {
          var sectionId = box.querySelector('#sx-sec-pick').value;
          var channelId = box.querySelector('#sx-sec-channel').value;
          if (!channelId) { H.toast('Pick a channel first.'); return; }
          try {
            await moveChannel(channelId, sectionId, null);
            draw();
          } catch (err) { fail(err); }
        };
        var dragId = null;
        box.querySelectorAll('.sx-drag-row').forEach(function (el) {
          el.addEventListener('dragstart', function () {
            dragId = el.dataset.sxSection;
          });
          el.addEventListener('dragover', function (e) {
            e.preventDefault();
            el.classList.add('drag-over');
          });
          el.addEventListener('dragleave', function () {
            el.classList.remove('drag-over');
          });
          el.addEventListener('drop', async function (e) {
            e.preventDefault();
            el.classList.remove('drag-over');
            var targetId = el.dataset.sxSection;
            if (!dragId || dragId === targetId) return;
            var ids = sections.map(function (s) { return s.id; });
            ids.splice(ids.indexOf(dragId), 1);
            ids.splice(ids.indexOf(targetId), 0, dragId);
            try {
              for (var i = 0; i < ids.length; i++) {
                var sec = sections.find(function (s) { return s.id === ids[i]; });
                await patchExtra(ids[i],
                  Object.assign({}, dataOf(sec), { order: i }));
              }
              H.toast('Sections reordered');
              await refresh();
            } catch (err) { fail(err); }
          });
        });
      }
      draw();
      H.renderSidebar();
    });
  }

  // ---- Message templates and quick replies ----
  function openMessageTemplates() {
    extrasPanel('Message templates', {
      kind: 'message_template',
      note: 'Reusable messages. Insert one into the composer, then edit and send.',
      fields: [
        { k: 'name', label: 'Name', req: true },
        { k: 'text', label: 'Message', type: 'area', rows: 4, req: true }
      ],
      actions: [{
        label: 'Insert',
        fn: function (item) { insertComposer(dataOf(item).text || '', false); }
      }]
    });
  }
  function openQuickReplies() {
    extrasPanel('Quick replies', {
      kind: 'quick_reply',
      note: 'Short replies you send a lot. One tap puts it in the composer.',
      fields: [
        { k: 'label', label: 'Label', req: true },
        { k: 'text', label: 'Reply', type: 'area', rows: 2, req: true }
      ],
      titleKeys: ['label'],
      actions: [{
        label: 'Insert',
        fn: function (item) { insertComposer(dataOf(item).text || '', false); }
      }, {
        label: 'Send now',
        fn: async function (item) {
          try {
            await H.sendMessage(dataOf(item).text || '', null, []);
            H.toast('Sent');
            H.closeOverlays();
          } catch (err) { fail(err); }
        }
      }]
    });
  }
  var openPersonalNotes = simpleExtras('Personal notes', 'personal_note',
    'Notes only you can see.', [
      { k: 'title', label: 'Title', req: true },
      { k: 'text', label: 'Note', type: 'area', rows: 5 }
    ]);

  // ---- Files ----
  function openFileTools(tab) {
    tab = tab || 'comments';
    openTool('File tools', async function (box) {
      box.innerHTML = tabsHtml(
        [['comments', 'Comments'], ['versions', 'Versions'],
         ['share', 'Share links'], ['storage', 'Storage']], tab) +
        '<div id="sx-file-body"><p class="panel-note">Loading...</p></div>';
      wireTabs(box, openFileTools);
      var out = box.querySelector('#sx-file-body');
      var files = [];
      try {
        var fd = await H.api('/api/files?room=' +
          encodeURIComponent(state.room || ''));
        files = H.listFrom(fd, ['files', 'items']);
      } catch (e) { fail(e); }
      var filePick = '<label>File <select id="sx-file-pick">' +
        (files.length ? files.map(function (f) {
          return '<option value="' + esc(f.id) + '">' + esc(f.name || f.id) +
            '</option>';
        }).join('') : '<option value="">No files in this room</option>') +
        '</select></label>' +
        '<label>Or file ID <input id="sx-file-id" placeholder="Paste a file ID"></label>';
      function pickedFile() {
        var manual = out.querySelector('#sx-file-id');
        if (manual && manual.value.trim()) return manual.value.trim();
        var sel = out.querySelector('#sx-file-pick');
        return sel ? sel.value : '';
      }
      if (tab === 'storage') {
        try {
          var sd = await H.api('/api/storage');
          out.innerHTML = note('Storage used by this workspace.') +
            H.kvHtml(sd.storage || sd);
        } catch (err) {
          out.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
        }
        return;
      }
      var kind = { comments: 'file_comment', versions: 'file_version',
        share: 'file_share' }[tab];
      var items = [];
      try { items = await extras(kind, state.room); } catch (e) { fail(e); }
      var extraFields = {
        comments: '<label class="sx-wide">Comment <textarea id="sx-file-text" rows="3"></textarea></label>',
        versions: '<label>Version label <input id="sx-file-text" placeholder="v2"></label>' +
          '<label>Note <input id="sx-file-note" placeholder="What changed"></label>',
        share: '<label>Share with email <input id="sx-file-text" type="email"></label>' +
          '<label>Link expires <input id="sx-file-note" type="date"></label>'
      }[tab];
      out.innerHTML = note('For files in ' + roomLabel() + '.') + filePick +
        '<div class="sx-form-grid">' + extraFields + '</div>' +
        btn('Add', 'id="sx-file-add"', true) +
        '<div class="panel-section">' +
        (items.length ? items.map(function (item) {
          var d = dataOf(item);
          var file = files.find(function (f) { return f.id === item.targetId; });
          return row(d.text || d.label || d.email || 'File item',
            (file ? file.name : item.targetId || '') +
            (d.note ? ' - ' + d.note : '') +
            (d.expires ? ' - expires ' + d.expires : '') +
            ' - ' + userName(item.ownerId),
            btn('Delete', 'data-sx-file-del="' + esc(item.id) + '"'));
        }).join('') : empty('Nothing here yet.')) + '</div>' +
        '<div class="modal-actions" style="justify-content:flex-start">' +
        btn('Open room files', 'id="sx-file-open"') + '</div>';
      out.querySelector('#sx-file-add').onclick = async function () {
        var fileId = pickedFile();
        var text = out.querySelector('#sx-file-text').value.trim();
        if (!fileId) { H.toast('Pick a file first.'); return; }
        if (!text) { H.toast('Fill in the field first.'); return; }
        var data = {};
        if (tab === 'comments') data.text = text;
        if (tab === 'versions') {
          data.label = text;
          data.note = out.querySelector('#sx-file-note').value.trim();
        }
        if (tab === 'share') {
          data.email = text;
          data.expires = out.querySelector('#sx-file-note').value;
        }
        try {
          await createExtra(kind, state.room, fileId, data);
          H.toast('Saved');
          openFileTools(tab);
        } catch (err) { fail(err); }
      };
      out.querySelectorAll('[data-sx-file-del]').forEach(function (b) {
        b.onclick = async function () {
          try { await deleteExtra(b.dataset.sxFileDel); openFileTools(tab); }
          catch (err) { fail(err); }
        };
      });
      out.querySelector('#sx-file-open').onclick = function () {
        H.openFiles(state.room, false);
      };
    });
  }

  // ---- Calls ----
  function openCallTools(tab) {
    tab = tab || 'history';
    openTool('Call tools', async function (box) {
      box.innerHTML = tabsHtml(
        [['history', 'History'], ['missed', 'Missed'], ['devices', 'Devices'],
         ['in-call', 'In call'], ['settings', 'Call settings']], tab) +
        '<div id="sx-call-body"><p class="panel-note">Loading...</p></div>';
      wireTabs(box, openCallTools);
      var out = box.querySelector('#sx-call-body');
      if (tab === 'history' || tab === 'missed') {
        var kind = tab === 'history' ? 'call_history' : 'missed_call';
        var items = [];
        try { items = await extras(kind); } catch (e) { fail(e); }
        out.innerHTML = note(tab === 'history'
          ? 'Calls you have been in.' : 'Calls you missed.') +
          (items.length ? items.map(function (item) {
            var d = dataOf(item);
            return row(d.with || d.title || 'Call',
              (d.kind || '') + (d.minutes ? ' - ' + d.minutes + ' min' : '') +
              ' - ' + when(item.created),
              btn('Delete', 'data-sx-call-del="' + esc(item.id) + '"'));
          }).join('') : empty('Nothing here yet.')) +
          '<div class="panel-section"><div class="sx-form-grid">' +
          '<label>With <input id="sx-call-with" placeholder="Person or channel"></label>' +
          '<label>Kind <select id="sx-call-kind"><option value="voice">Voice</option>' +
          '<option value="video">Video</option></select></label>' +
          '<label>Minutes <input id="sx-call-mins" type="number" min="0"></label></div>' +
          btn('Add record', 'id="sx-call-add"', true) + '</div>';
        out.querySelector('#sx-call-add').onclick = async function () {
          try {
            await createExtra(kind, state.room || null, null, {
              with: out.querySelector('#sx-call-with').value.trim() || roomLabel(),
              kind: out.querySelector('#sx-call-kind').value,
              minutes: Number(out.querySelector('#sx-call-mins').value) || 0
            });
            openCallTools(tab);
          } catch (err) { fail(err); }
        };
        out.querySelectorAll('[data-sx-call-del]').forEach(function (b) {
          b.onclick = async function () {
            try { await deleteExtra(b.dataset.sxCallDel); openCallTools(tab); }
            catch (err) { fail(err); }
          };
        });
      } else if (tab === 'devices') {
        out.innerHTML = note('Cameras, mics and speakers this browser can see.') +
          '<div id="sx-devices"><p class="panel-note">Loading...</p></div>' +
          btn('Refresh devices', 'id="sx-devices-refresh"');
        async function drawDevices() {
          var list = out.querySelector('#sx-devices');
          if (!navigator.mediaDevices || !navigator.mediaDevices.enumerateDevices) {
            list.innerHTML = empty('Device list is not supported in this browser.');
            return;
          }
          try {
            var devices = await navigator.mediaDevices.enumerateDevices();
            list.innerHTML = devices.length ? devices.map(function (d) {
              return row(d.label || d.kind, d.kind,
                btn('Use this', 'data-sx-device="' + esc(d.deviceId) +
                  '" data-sx-device-kind="' + esc(d.kind) + '"'));
            }).join('') : empty('No devices found.');
            list.querySelectorAll('[data-sx-device]').forEach(function (b) {
              b.onclick = async function () {
                var prefs = lsGet('hacko-sx-call-devices', {});
                prefs[b.dataset.sxDeviceKind] = b.dataset.sxDevice;
                lsSet('hacko-sx-call-devices', prefs);
                try {
                  await createExtra('call_device', null, null, {
                    kind: b.dataset.sxDeviceKind,
                    deviceId: b.dataset.sxDevice
                  });
                  H.toast('Device saved for calls');
                } catch (err) { fail(err); }
              };
            });
          } catch (err) {
            list.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
          }
        }
        out.querySelector('#sx-devices-refresh').onclick = drawDevices;
        drawDevices();
      } else if (tab === 'in-call') {
        out.innerHTML = note('While you are on a call, raise your hand or send a reaction. ' +
          (H.inCall && H.inCall() ? 'You are in a call now.' : 'You are not in a call right now.')) +
          '<div class="modal-actions" style="justify-content:flex-start;flex-wrap:wrap">' +
          btn('Raise hand', 'id="sx-raise-hand"', true) +
          ['👍', '👏', '❤️', '😂'].map(function (e) {
            return btn(e, 'data-sx-call-react="' + esc(e) + '"');
          }).join('') +
          btn('Picture in picture', 'id="sx-pip"') + '</div>' +
          '<div id="sx-call-signal-out"></div>';
        function signal(kind, data) {
          if (!H.inCall || !H.inCall()) {
            return Promise.reject(new Error('Join a call or huddle first.'));
          }
          var body = { kind: kind, room: state.room, data: data || {} };
          return H.api('/api/call/signal', { method: 'POST', body: body });
        }
        out.querySelector('#sx-raise-hand').onclick = async function () {
          try {
            await signal('raise-hand', { raised: true });
            H.toast('Hand raised');
          } catch (err) { fail(err); }
        };
        out.querySelectorAll('[data-sx-call-react]').forEach(function (b) {
          b.onclick = async function () {
            try {
              await signal('call-reaction', { emoji: b.dataset.sxCallReact });
              H.toast('Reaction sent ' + b.dataset.sxCallReact);
            } catch (err) { fail(err); }
          };
        });
        out.querySelector('#sx-pip').onclick = async function () {
          var video = document.querySelector('#call-grid video:not(.hidden)') ||
            document.querySelector('video');
          if (!video || !video.requestPictureInPicture) {
            H.toast('No call video to pop out.');
            return;
          }
          try { await video.requestPictureInPicture(); }
          catch (err) { H.toast('Picture in picture was blocked.'); }
        };
      } else {
        var items2 = [];
        try { items2 = await extras('focus_setting'); } catch (e) { fail(e); }
        var cur = items2[0] ? dataOf(items2[0]) : {};
        out.innerHTML = note('Call quality settings, saved with your focus settings.') +
          '<label class="check-row"><input type="checkbox" id="sx-call-noise"' +
          (cur.noiseSuppression ? ' checked' : '') + '> Noise suppression</label>' +
          '<label class="check-row"><input type="checkbox" id="sx-call-echo"' +
          (cur.echoCancellation ? ' checked' : '') + '> Echo cancellation</label>' +
          '<label>Bandwidth <select id="sx-call-bandwidth">' +
          [['auto', 'Auto'], ['low', 'Low, save data'], ['high', 'High quality']]
            .map(function (o) {
              return '<option value="' + esc(o[0]) + '"' +
                (cur.bandwidth === o[0] ? ' selected' : '') + '>' + esc(o[1]) +
                '</option>';
            }).join('') + '</select></label>' +
          btn('Save call settings', 'id="sx-call-settings-save"', true);
        out.querySelector('#sx-call-settings-save').onclick = async function () {
          var data = Object.assign({}, cur, {
            noiseSuppression: out.querySelector('#sx-call-noise').checked,
            echoCancellation: out.querySelector('#sx-call-echo').checked,
            bandwidth: out.querySelector('#sx-call-bandwidth').value
          });
          lsSet('hacko-sx-call-settings', data);
          try {
            if (items2[0]) await patchExtra(items2[0].id, data);
            else await createExtra('focus_setting', null, null, data);
            H.toast('Call settings saved');
          } catch (err) { fail(err); }
        };
      }
    });
  }

  // ---- Messaging extras panel (live demos for composer features) ----
  function lastMessage() {
    var list = state.messages || [];
    for (var i = list.length - 1; i >= 0; i--) {
      if (!list[i].deleted) return list[i];
    }
    return null;
  }
  function messageLink(m) {
    return location.origin + '/?room=' + encodeURIComponent(m.room || state.room || '') +
      '&message=' + encodeURIComponent(m.id);
  }
  function openMessaging(feature) {
    openTool('Messaging extras', function (box) {
      var m = lastMessage();
      box.innerHTML = note('Small extras built into the composer and messages. ' +
        'Right click any message for copy link, save for later, report, follow and quote.') +
        '<div class="sx-grid">' +
        [
          ['Autocomplete people', 'Type @ in the composer', 'ac-user'],
          ['Autocomplete channels', 'Type # in the composer', 'ac-channel'],
          ['Autocomplete emoji', 'Type : in the composer', 'ac-emoji'],
          ['Spoiler text', 'Hide text until clicked', 'spoiler'],
          ['Checklist in a message', 'Tickable list items', 'checklist'],
          ['Broadcast warning', 'Warns before @channel', 'broadcast'],
          ['Copy message link', 'Link to the last message', 'copy-link'],
          ['Save for later', 'Save the last message', 'later'],
          ['Report message', 'Report the last message', 'report'],
          ['Follow thread', 'Follow the last message thread', 'follow'],
          ['Quote message', 'Quote the last message', 'quote'],
          ['Who reacted', 'Names behind reactions', 'reactions'],
          ['Collapse long messages', 'Long messages fold up', 'collapse'],
          ['Thread also send to channel', 'Tick box in the thread box', 'also-send']
        ].map(function (t) {
          return '<button type="button" class="sx-tool" data-sx-msg="' + esc(t[2]) +
            '"><b>' + esc(t[0]) + '</b><span>' + esc(t[1]) + '</span></button>';
        }).join('') + '</div><div id="sx-msg-out"></div>';
      var out = box.querySelector('#sx-msg-out');
      function needMsg() {
        if (m) return true;
        out.innerHTML = empty('Open a room with messages first.');
        return false;
      }
      box.querySelectorAll('[data-sx-msg]').forEach(function (b) {
        b.onclick = async function () {
          var kind = b.dataset.sxMsg;
          if (kind === 'ac-user') insertComposer('@', false);
          else if (kind === 'ac-channel') insertComposer('#', false);
          else if (kind === 'ac-emoji') insertComposer(':', false);
          else if (kind === 'spoiler') insertComposer('||hidden text|| ', false);
          else if (kind === 'checklist') {
            insertComposer('- [ ] First step\n- [ ] Next step', false);
          } else if (kind === 'broadcast') {
            out.innerHTML = note('Typing @channel, @here or @everyone asks you to ' +
              'confirm before it sends, so you do not ping everyone by accident.');
            insertComposer('@channel ', false);
          } else if (kind === 'copy-link') {
            if (needMsg()) H.copyText(messageLink(m));
          } else if (kind === 'later') {
            if (!needMsg()) return;
            try {
              await createExtra('later_item', m.room || state.room, m.id,
                { text: m.text || 'Saved message', sectionId: '' });
              H.toast('Saved for later');
            } catch (err) { fail(err); }
          } else if (kind === 'report') {
            if (!needMsg()) return;
            var reason = window.prompt('Why are you reporting this message?', '');
            if (reason == null) return;
            try {
              await createExtra('message_report', m.room || state.room, m.id,
                { reason: reason, status: 'open' });
              H.toast('Report sent');
            } catch (err) { fail(err); }
          } else if (kind === 'follow') {
            if (!needMsg()) return;
            try {
              await H.api('/api/threads/' + encodeURIComponent(m.id) + '/follow',
                { method: 'POST', body: { following: true } });
              state.threadFollowing[m.id] = true;
              H.toast('Following thread');
            } catch (err) { fail(err); }
          } else if (kind === 'quote') {
            if (!needMsg()) return;
            state.quote = { id: m.id, authorName: m.author || userName(m.authorId),
              text: m.text || '' };
            if (H.renderQuoteBar) H.renderQuoteBar();
            H.closeOverlays();
            $('composer-input').focus();
          } else if (kind === 'reactions') {
            var withReactions = (state.messages || []).filter(function (x) {
              return Object.keys(x.reactions || {}).length;
            });
            out.innerHTML = withReactions.length ? withReactions.map(function (x) {
              return row(x.text || 'Attachment',
                Object.keys(x.reactions).map(function (e) {
                  return e + ' ' + arr(x.reactions[e]).map(userName).join(', ');
                }).join(' - '), '');
            }).join('') : empty('No reactions in this room yet. Hover a reaction to see names.');
          } else if (kind === 'collapse') {
            var longMsg = (state.messages || []).slice().reverse()
              .find(function (x) { return (x.text || '').length > 900; });
            if (!longMsg) {
              out.innerHTML = empty('No long messages in this room yet. ' +
                'Messages over about 900 characters fold up with Show more.');
            } else {
              H.closeOverlays();
              await H.gotoMessage(longMsg);
              H.toast('Long message. Use Show more or Show less on it. ' +
                'Your choice is saved.');
            }
          } else if (kind === 'also-send') {
            var alsoBox = document.getElementById('sx-thread-also');
            if (state.threadParent && alsoBox) {
              alsoBox.checked = true;
              H.closeOverlays();
              $('thread-input').focus();
              H.toast('Also send to channel is on for this thread reply.');
            } else {
              out.innerHTML = note('Open a thread first, then use this. ' +
                'It ticks "Also send to channel" under the reply box.');
            }
          }
        };
      });
      if (feature) {
        var target = box.querySelector('[data-sx-msg="' + feature + '"]');
        if (target) target.click();
      }
    });
  }

  // ---- Tools registry ----
  // role is the minimum role that sees the card: member, mod, admin, owner.
  function tool(group, label, desc, fn, role) {
    return { group: group, label: label, desc: desc, fn: fn,
      role: role || 'member' };
  }
  var TOOLS = [
    tool('Views', 'Activity mentions', 'Messages that mention you', function () { openActivity('mentions'); }),
    tool('Views', 'Activity reactions', 'Reactions on your messages', function () { openActivity('reactions'); }),
    tool('Views', 'Activity threads', 'Threads you are in', function () { openActivity('threads'); }),
    tool('Views', 'Later', 'Saved items and sections', openLater),
    tool('Views', 'DMs view', 'Everyone you can message', openDmsView),
    tool('Views', 'Unreads view', 'Channels and DMs with unreads', openUnreads),
    tool('Views', 'Threads view', 'All threads', function () { H.closeOverlays(); H.openView('threads'); }),
    tool('Views', 'Explore channels', 'Channel directory with tags', openExplore),
    tool('Views', 'Search history', 'Recent, saved and preset searches', openSearchHistory),

    tool('Room', 'Huddle', 'Voice room, chat and notes', openHuddle),
    tool('Room', 'Canvas docs', 'Shared docs with preview', openCanvasDocs),
    tool('Room', 'Canvas templates', 'Doc starting points', function () { openTemplates('canvas'); }),
    tool('Room', 'Lists', 'Boards with assignees and due dates', openLists),
    tool('Room', 'List templates', 'Board starting points', function () { openTemplates('list'); }),
    tool('Room', 'Clips', 'Record and play short clips', openClips),
    tool('Room', 'Workflows', 'Simple automations', openWorkflows),
    tool('Room', 'Workflow templates', 'Automation starting points', function () { openTemplates('workflow'); }),
    tool('Room', 'Channel summary', 'Local summary of this channel', function () { openSummary(null); }),
    tool('Room', 'Thread summary', 'Local summary of a thread', function () { openSummary(state.threadParent); }),
    tool('Room', 'Message templates', 'Reusable messages', openMessageTemplates),
    tool('Room', 'Quick replies', 'Short replies in one tap', openQuickReplies),
    tool('Room', 'Personal notes', 'Notes only you see', openPersonalNotes),

    tool('People', 'Channel templates', 'Create channels from a template', function () { openTemplates('channel'); }),
    tool('People', 'User groups', 'Mention a group with @handle', openUserGroups, 'mod'),
    tool('People', 'Emoji aliases', ':alias: swaps to an emoji', openEmojiAliases),
    tool('People', 'Emoji search', 'Search emoji and recents', openEmojiSearch),
    tool('People', 'Custom emoji', 'Emoji images in settings', function () { H.closeOverlays(); H.openSettings('emoji'); }),
    tool('People', 'External invites', 'Invite outsiders to a channel', openExternalInvites, 'mod'),
    tool('People', 'Accept external invite', 'Join with an invite token', openAcceptInvite),
    tool('People', 'Join requests', 'Ask or approve joining', openJoinRequests),

    tool('Access', 'Channel managers', 'Who manages a channel', function () { openChannelAccess('managers'); }, 'mod'),
    tool('Access', 'Posting permissions', 'Who can post and broadcast', function () { openChannelAccess('posting'); }, 'mod'),
    tool('Access', 'Channel permission matrix', 'Tick what groups can do', function () { openChannelAccess('matrix'); }, 'mod'),
    tool('Access', 'Shared channel', 'Share with another workspace', function () { openChannelAccess('shared'); }, 'mod'),
    tool('Access', 'Guest access', 'Guest accounts and channels', function () { openChannelAccess('guests'); }, 'mod'),
    tool('Access', 'Roles and permissions', 'What each role can do', function () { openChannelAccess('roles'); }, 'mod'),
    tool('Access', 'Invite approval', 'Who approves invites', openInviteApproval, 'mod'),

    tool('Admin', 'Analytics', 'Totals, top channels and people', openAnalytics, 'admin'),
    tool('Admin', 'Audit saved filters', 'Saved audit filters', openAuditFilters, 'admin'),
    tool('Admin', 'Compliance export', 'Export records and downloads', openCompliance, 'owner'),
    tool('Admin', 'Channel retention', 'Keep messages for set days', openChannelRetention, 'admin'),
    tool('Admin', 'File retention', 'Keep files for set days', openFileRetention, 'admin'),
    tool('Admin', 'Workspace data retention', 'Workspace keeping rules', openDataRetention, 'admin'),
    tool('Admin', 'Moderation rules', 'Channel mod rules', openModerationRules, 'admin'),
    tool('Admin', 'Data loss rules', 'Flag matching messages', openDlpRules, 'admin'),
    tool('Admin', 'SSO and SCIM', 'SSO sign in, SCIM token and key rotation', function () { openSsoAdmin(); }, 'owner'),
    tool('Admin', 'Session policy', 'Login session rules', openSessionPolicy, 'admin'),
    tool('Admin', 'Password policy', 'Password rules', openPasswordPolicy, 'admin'),
    tool('Admin', 'IP allowlist', 'Allowed IP ranges', openIpAllowlist, 'admin'),
    tool('Admin', 'Domain settings', 'Allowed signup domains', openDomain, 'admin'),
    tool('Admin', 'Outgoing webhooks', 'Events to a URL', openOutgoingWebhooks, 'admin'),
    tool('Admin', 'Bot apps', 'Apps in this workspace', openBotApps, 'admin'),
    tool('Admin', 'App directory', 'Apps and webhooks list', openAppDirectory, 'admin'),

    tool('Profile', 'Profile fields', 'Your details and custom fields', function () { openProfileExtras('profile'); }),
    tool('Profile', 'Org chart', 'Who reports to who', function () { openProfileExtras('org'); }),
    tool('Profile', 'Status presets', 'One tap status with timer', function () { openProfileExtras('status'); }),
    tool('Profile', 'Notifications', 'Quiet hours, email, push and desktop', function () { openProfileExtras('notify'); }),
    tool('Profile', 'Devices', 'Signed in devices, register this one', function () { openProfileExtras('devices'); }),
    tool('Profile', 'Getting started checklist', 'First steps list', function () { openProfileExtras('onboarding'); }),
    tool('Profile', 'Focus and accessibility', 'Do not disturb, motion, links, text size', function () { openProfileExtras('focus'); }),
    tool('Profile', 'Sidebar sections', 'Group and reorder channels', openSidebarSections),
    tool('Profile', 'API tokens', 'Your tokens for scripts', openApiTokens),

    tool('Messaging', 'Autocomplete people', 'Type @ in the composer', function () { openMessaging('ac-user'); }),
    tool('Messaging', 'Autocomplete channels', 'Type # in the composer', function () { openMessaging('ac-channel'); }),
    tool('Messaging', 'Autocomplete emoji', 'Type : in the composer', function () { openMessaging('ac-emoji'); }),
    tool('Messaging', 'Spoiler text', '||hidden|| until clicked', function () { openMessaging('spoiler'); }),
    tool('Messaging', 'Checklist messages', 'Tickable list items', function () { openMessaging('checklist'); }),
    tool('Messaging', 'Broadcast warning', 'Confirm @channel sends', function () { openMessaging('broadcast'); }),
    tool('Messaging', 'Copy message link', 'Link to a message', function () { openMessaging('copy-link'); }),
    tool('Messaging', 'Right click message menu', 'Copy, save, report, follow, quote', function () { openMessaging(null); }),
    tool('Messaging', 'Report a message', 'Send a report to mods', function () { openMessaging('report'); }),
    tool('Messaging', 'Follow a thread', 'Get thread updates', function () { openMessaging('follow'); }),
    tool('Messaging', 'Who reacted', 'Names behind reactions', function () { openMessaging('reactions'); }),
    tool('Messaging', 'Collapse long messages', 'Long messages fold up', function () { openMessaging('collapse'); }),
    tool('Messaging', 'Thread also send to channel', 'Reply in both places', function () { openMessaging('also-send'); }),

    tool('Files and calls', 'File comments', 'Comment on a file', function () { openFileTools('comments'); }),
    tool('Files and calls', 'File versions', 'Version labels and notes', function () { openFileTools('versions'); }),
    tool('Files and calls', 'File share links', 'Share with expiry', function () { openFileTools('share'); }),
    tool('Files and calls', 'Storage breakdown', 'Space used', function () { openFileTools('storage'); }),
    tool('Files and calls', 'Call history', 'Calls you were in', function () { openCallTools('history'); }),
    tool('Files and calls', 'Missed calls', 'Calls you missed', function () { openCallTools('missed'); }),
    tool('Files and calls', 'Call devices', 'Pick camera and mic', function () { openCallTools('devices'); }),
    tool('Files and calls', 'In call', 'Raise hand, reactions, picture in picture', function () { openCallTools('in-call'); }),
    tool('Files and calls', 'Call settings', 'Noise suppression, quality and data use', function () { openCallTools('settings'); }),

    tool('More', 'Browse channels', 'Existing channel browser', function () { H.openBrowseChannels(); }),
    tool('More', 'Channel bookmarks', 'Links pinned in this channel', function () { if (state.room) H.openBookmarks(state.room); else H.toast('Open a channel first.'); }),
    tool('More', 'Channel stats', 'Numbers for this channel', function () { if (state.room) H.openChannelStats(state.room); else H.toast('Open a channel first.'); }),
    tool('More', 'Invite links', 'Links to join this channel', function () { H.openInvites(state.roomKind === 'channel' ? state.room : null); }),
    tool('More', 'Keyword alerts', 'Ping on a word', function () { H.closeOverlays(); H.openSettings('notifications'); }),
    tool('More', 'Workspace settings', 'Name and admin settings', function () { H.closeOverlays(); H.openSettings(H.isAdmin() ? 'admin' : 'profile'); })
  ];
  H.SLACK_FEATURES = TOOLS.map(function (t) { return t.label; });
  H.openToolsHub = function () {
    var visible = TOOLS.filter(function (t) { return H.hasRole(t.role); });
    var groups = [];
    visible.forEach(function (t) {
      if (groups.indexOf(t.group) < 0) groups.push(t.group);
    });
    var activeGroup = '';
    var body = H.openPanel('More tools',
      note('Search or pick a group.') +
      '<input class="sx-hub-search" id="sx-hub-q" type="search" placeholder="Search tools">' +
      '<div class="sx-chips"><button type="button" class="sx-chip active" data-sx-group="">All</button>' +
      groups.map(function (g) {
        return '<button type="button" class="sx-chip" data-sx-group="' + esc(g) +
          '">' + esc(g) + '</button>';
      }).join('') + '</div><div id="sx-hub-list"></div>');
    function draw() {
      var q = body.querySelector('#sx-hub-q').value.trim().toLowerCase();
      var shown = visible.filter(function (t) {
        return (!activeGroup || t.group === activeGroup) &&
          (!q || (t.label + ' ' + t.desc + ' ' + t.group).toLowerCase().indexOf(q) >= 0);
      });
      var html = '';
      groups.forEach(function (g) {
        var inGroup = shown.filter(function (t) { return t.group === g; });
        if (!inGroup.length) return;
        html += '<div class="sx-group">' + esc(g) + '</div><div class="sx-grid">' +
          inGroup.map(function (t) {
            return '<button type="button" class="sx-tool" data-sx-tool="' +
              esc(t.label) + '"><b>' + esc(t.label) + '</b><span>' +
              esc(t.desc) + '</span></button>';
          }).join('') + '</div>';
      });
      body.querySelector('#sx-hub-list').innerHTML =
        html || empty('No tools match.');
      body.querySelectorAll('[data-sx-tool]').forEach(function (b) {
        b.onclick = function () {
          var t = visible.find(function (x) { return x.label === b.dataset.sxTool; });
          if (t) t.fn();
        };
      });
      body.querySelectorAll('[data-sx-group]').forEach(function (b) {
        b.classList.toggle('active', b.dataset.sxGroup === activeGroup);
      });
    }
    body.querySelector('#sx-hub-q').addEventListener('input', draw);
    body.querySelectorAll('[data-sx-group]').forEach(function (b) {
      b.onclick = function () { activeGroup = b.dataset.sxGroup; draw(); };
    });
    draw();
    setTimeout(function () {
      var input = body.querySelector('#sx-hub-q');
      if (input) input.focus();
    }, 40);
  };

  // ---- Sidebar, menu and composer injection ----
  function injectSidebar() {
    var head = document.querySelector('.sidebar-head');
    if (head && !document.getElementById('sx-tools-btn')) {
      var toolsBtn = document.createElement('button');
      toolsBtn.type = 'button';
      toolsBtn.id = 'sx-tools-btn';
      toolsBtn.className = 'sx-tools-btn';
      toolsBtn.textContent = 'More tools';
      toolsBtn.onclick = function () { H.openToolsHub(); };
      var close = head.querySelector('.sidebar-close');
      if (close) head.insertBefore(toolsBtn, close);
      else head.appendChild(toolsBtn);
    }
    var list = $('view-list');
    if (!list || list.querySelector('[data-sx-view]')) return;
    [
      ['activity', 'Activity', function () { openActivity('mentions'); }],
      ['later', 'Later', openLater],
      ['dms', 'DMs', openDmsView],
      ['unreads', 'Unreads', openUnreads],
      ['explore', 'Explore', openExplore],
      ['tools', 'More tools', function () { H.openToolsHub(); }]
    ].forEach(function (entry) {
      var li = document.createElement('li');
      li.className = 'room-item';
      li.dataset.sxView = entry[0];
      var span = document.createElement('span');
      span.className = 'room-name';
      span.textContent = entry[1];
      li.appendChild(span);
      li.onclick = function () {
        entry[2]();
        if (H.closeSidebarMobile) H.closeSidebarMobile();
      };
      list.appendChild(li);
    });
  }
  if (H.renderSidebar) {
    var origRenderSidebar = H.renderSidebar;
    H.renderSidebar = function () {
      var out = origRenderSidebar.apply(this, arguments);
      injectSidebar();
      regroupSidebar();
      return out;
    };
  }
  if (H.openRoomMenu) {
    var origRoomMenu = H.openRoomMenu;
    H.openRoomMenu = function (anchor) {
      var wasOpen = !!document.getElementById('menu-pop');
      var out = origRoomMenu.apply(this, arguments);
      if (wasOpen) return out;
      var menu = document.getElementById('menu-pop');
      if (!menu) return out;
      var head = document.createElement('div');
      head.className = 'menu-head';
      head.textContent = 'More tools';
      menu.appendChild(head);
      [
        ['Huddle', openHuddle],
        ['Canvas docs', openCanvasDocs],
        ['Lists', openLists],
        ['Clips', openClips],
        ['Workflows', openWorkflows],
        ['Local summary', function () { openSummary(null); }],
        ['All tools', function () { H.openToolsHub(); }]
      ].forEach(function (entry) {
        var b = document.createElement('button');
        b.type = 'button';
        b.textContent = entry[0];
        b.onclick = function () {
          menu.remove();
          entry[1]();
        };
        menu.appendChild(b);
      });
      return out;
    };
  }
  function injectComposerButtons() {
    var toolbar = document.querySelector('#composer .composer-toolbar');
    if (toolbar && !document.getElementById('sx-composer-tools')) {
      var spacer = toolbar.querySelector('.toolbar-spacer');
      [
        ['sx-composer-templates', 'Templates', openMessageTemplates],
        ['sx-composer-quick', 'Quick', openQuickReplies],
        ['sx-composer-tools', 'Tools', function () { H.openToolsHub(); }]
      ].forEach(function (entry) {
        var b = document.createElement('button');
        b.type = 'button';
        b.id = entry[0];
        b.className = 'tool-btn';
        b.textContent = entry[1];
        b.onclick = entry[2];
        if (spacer) toolbar.insertBefore(b, spacer);
        else toolbar.appendChild(b);
      });
    }
    var threadToolbar = document.querySelector('#thread-composer .composer-toolbar');
    if (threadToolbar && !document.getElementById('sx-thread-also')) {
      var label = document.createElement('label');
      label.className = 'sx-thread-also';
      label.innerHTML = '<input type="checkbox" id="sx-thread-also"> Also send to channel';
      threadToolbar.appendChild(label);
    }
  }

  // Record searches into search history.
  if (H.runSearch) {
    var origRunSearch = H.runSearch;
    var lastRecorded = '';
    var recordTimer = null;
    H.runSearch = function () {
      var out = origRunSearch.apply(this, arguments);
      var input = $('search-input');
      var q = input ? input.value.trim() : '';
      if (q.length >= 2 && q !== lastRecorded) {
        clearTimeout(recordTimer);
        recordTimer = setTimeout(function () {
          lastRecorded = q;
          createExtra('search_history', null, null, { q: q }).catch(function () {});
        }, 1200);
      }
      return out;
    };
  }

  // Send hooks: emoji aliases, broadcast warning, thread also send.
  document.addEventListener('submit', function (e) {
    var form = e.target;
    if (!form || (form.id !== 'composer' && form.id !== 'thread-composer')) return;
    var input = form.id === 'composer' ? $('composer-input') : $('thread-input');
    if (!input) return;
    var text = input.value;
    Object.keys(aliasCache).forEach(function (alias) {
      var re = new RegExp(':' + alias.replace(/[-]/g, '\\-') + ':', 'gi');
      text = text.replace(re, aliasCache[alias]);
    });
    if (text !== input.value) {
      input.value = text;
      input.dispatchEvent(new Event('input'));
    }
    if (/@(channel|here|everyone)\b/i.test(text)) {
      var ok = window.confirm(
        'This will notify everyone in ' + roomLabel() + '. Send it?');
      if (!ok) {
        e.preventDefault();
        e.stopPropagation();
        return;
      }
    }
    if (form.id === 'thread-composer') {
      var also = document.getElementById('sx-thread-also');
      if (also && also.checked && text.trim()) {
        var roomText = text.trim();
        setTimeout(function () {
          H.api('/api/messages', { method: 'POST',
            body: { room: state.room, text: roomText, parentId: null } })
            .then(function () { H.toast('Also sent to channel'); })
            .catch(fail);
        }, 400);
      }
    }
  }, true);

  // ---- Autocomplete for @people, #channels and :emoji: ----
  function wireAutocomplete(input) {
    if (!input || input.dataset.sxAc) return;
    input.dataset.sxAc = '1';
    var box = input.closest('.composer-box') || input.parentNode;
    var dropdown = document.createElement('div');
    dropdown.className = 'sx-ac hidden';
    box.appendChild(dropdown);
    var items = [];
    var activeIndex = 0;
    var tokenStart = 0;
    function hide() {
      dropdown.classList.add('hidden');
      items = [];
    }
    function pick(item) {
      var before = input.value.slice(0, tokenStart);
      var after = input.value.slice(input.selectionStart);
      input.value = before + item.insert + ' ' + after;
      var pos = before.length + item.insert.length + 1;
      hide();
      input.focus();
      input.setSelectionRange(pos, pos);
      input.dispatchEvent(new Event('input'));
    }
    function draw() {
      if (!items.length) { hide(); return; }
      dropdown.innerHTML = items.map(function (item, i) {
        return '<button type="button" data-sx-ac="' + i + '"' +
          (i === activeIndex ? ' class="active"' : '') + '>' +
          '<span>' + esc(item.label) + '</span>' +
          (item.sub ? '<span class="sx-ac-sub">' + esc(item.sub) + '</span>' : '') +
          '</button>';
      }).join('');
      dropdown.classList.remove('hidden');
      dropdown.querySelectorAll('[data-sx-ac]').forEach(function (b) {
        b.onmousedown = function (e) {
          e.preventDefault();
          pick(items[Number(b.dataset.sxAc)]);
        };
      });
    }
    input.addEventListener('input', function () {
      var upto = input.value.slice(0, input.selectionStart);
      var match = upto.match(/(^|\s)([@#:][a-z0-9_.-]*)$/i);
      if (!match) { hide(); return; }
      var token = match[2];
      tokenStart = upto.length - token.length;
      var prefix = token.charAt(0);
      var query = token.slice(1).toLowerCase();
      items = [];
      if (prefix === '@') {
        items = state.users.filter(function (u) {
          return u.username.toLowerCase().indexOf(query) >= 0 ||
            u.displayName.toLowerCase().indexOf(query) >= 0;
        }).slice(0, 8).map(function (u) {
          return { label: '@' + u.username, sub: u.displayName,
            insert: '@' + u.username };
        });
        ['channel', 'here', 'everyone'].forEach(function (word) {
          if (word.indexOf(query) === 0) {
            items.push({ label: '@' + word, sub: 'Notify everyone',
              insert: '@' + word });
          }
        });
      } else if (prefix === '#') {
        items = state.channels.filter(function (c) {
          return H.isJoined(c) && c.name.toLowerCase().indexOf(query) >= 0;
        }).slice(0, 8).map(function (c) {
          return { label: '#' + c.name, sub: c.topic || c.description || '',
            insert: '#' + c.name };
        });
      } else {
        var custom = arr(state.customEmoji).map(function (e) {
          return [e.name, ':' + e.name + ':'];
        });
        var aliases = Object.keys(aliasCache).map(function (a) {
          return [a, aliasCache[a]];
        });
        items = EMOJI_NAMES.concat(custom, aliases).filter(function (p) {
          return p[0].toLowerCase().indexOf(query) >= 0;
        }).slice(0, 8).map(function (p) {
          return { label: p[1] + ' :' + p[0] + ':', sub: '', insert: p[1] };
        });
      }
      activeIndex = 0;
      draw();
    });
    input.addEventListener('keydown', function (e) {
      if (dropdown.classList.contains('hidden') || !items.length) return;
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        e.stopImmediatePropagation();
        activeIndex = (activeIndex + (e.key === 'ArrowDown' ? 1 : -1) +
          items.length) % items.length;
        draw();
      } else if (e.key === 'Enter' || e.key === 'Tab') {
        e.preventDefault();
        e.stopImmediatePropagation();
        pick(items[activeIndex]);
      } else if (e.key === 'Escape') {
        hide();
      }
    });
    input.addEventListener('blur', function () {
      setTimeout(hide, 150);
    });
  }

  // ---- Right click message menu ----
  function findStateMessage(id) {
    var lists = [state.messages, state.threadMessages, state.viewMessages, state.pins];
    for (var i = 0; i < lists.length; i++) {
      var found = arr(lists[i]).find(function (m) { return m.id === id; });
      if (found) return found;
    }
    return null;
  }
  function wireContextMenu(container) {
    if (!container || container.dataset.sxCtx) return;
    container.dataset.sxCtx = '1';
    container.addEventListener('contextmenu', function (e) {
      var msgEl = e.target.closest('.msg');
      if (!msgEl) return;
      e.preventDefault();
      var id = msgEl.dataset.id;
      var m = findStateMessage(id) || { id: id, room: state.room, text: '' };
      var old = document.getElementById('sx-ctx-menu');
      if (old) old.remove();
      var menu = document.createElement('div');
      menu.id = 'sx-ctx-menu';
      menu.className = 'menu-pop';
      document.body.appendChild(menu);
      menu.style.top = Math.min(e.clientY, window.innerHeight - 260) + 'px';
      menu.style.left = Math.min(e.clientX, window.innerWidth - 260) + 'px';
      [
        ['Copy message link', function () { H.copyText(messageLink(m)); }],
        ['Copy text', function () { H.copyText(m.text || ''); }],
        ['Save for later', async function () {
          try {
            await createExtra('later_item', m.room || state.room, m.id,
              { text: m.text || 'Saved message', sectionId: '' });
            H.toast('Saved for later');
          } catch (err) { fail(err); }
        }],
        ['Report message', async function () {
          var reason = window.prompt('Why are you reporting this message?', '');
          if (reason == null) return;
          try {
            await createExtra('message_report', m.room || state.room, m.id,
              { reason: reason, status: 'open' });
            H.toast('Report sent');
          } catch (err) { fail(err); }
        }],
        ['Follow thread', async function () {
          try {
            await H.api('/api/threads/' + encodeURIComponent(m.id) + '/follow',
              { method: 'POST', body: { following: true } });
            state.threadFollowing[m.id] = true;
            if (H.syncThreadFollowBtn) H.syncThreadFollowBtn();
            H.toast('Following thread');
          } catch (err) { fail(err); }
        }],
        ['Quote', function () {
          state.quote = { id: m.id, authorName: m.author || userName(m.authorId),
            text: m.text || '' };
          if (H.renderQuoteBar) H.renderQuoteBar();
          $('composer-input').focus();
        }],
        ['Local summary of thread', function () { openSummary(m.id); }]
      ].forEach(function (entry) {
        var b = document.createElement('button');
        b.type = 'button';
        b.textContent = entry[0];
        b.onclick = function () {
          menu.remove();
          entry[1]();
        };
        menu.appendChild(b);
      });
      setTimeout(function () {
        document.addEventListener('click', function closeCtx(ev) {
          if (!menu.contains(ev.target)) {
            menu.remove();
            document.removeEventListener('click', closeCtx);
          }
        });
      }, 0);
    });
  }

  // ---- Message enhancements: spoilers, checklists, long fold, reaction names ----
  var enhancing = false;
  var collapsedCache = {};
  var collapsedCacheOwner = null;
  var checklistFetched = {};
  var checklistEndpointMissing = false;
  function checklistStateMap(source) {
    if (!source || typeof source !== 'object') return null;
    var raw = source.checklist != null ? source.checklist
      : source.checklistState != null ? source.checklistState
      : source.checks != null ? source.checks
      : source.states != null ? source.states : null;
    if (raw == null) return null;
    var map = {};
    if (Array.isArray(raw)) {
      raw.forEach(function (entry, i) {
        if (entry && typeof entry === 'object') {
          var idx = entry.index != null ? entry.index : i;
          map[idx] = !!(entry.checked != null ? entry.checked : entry.done);
        } else {
          map[i] = !!entry;
        }
      });
      return map;
    }
    if (typeof raw === 'object') {
      Object.keys(raw).forEach(function (k) {
        var v = raw[k];
        map[k] = !!(v && typeof v === 'object'
          ? (v.checked != null ? v.checked : v.done) : v);
      });
      return map;
    }
    return null;
  }
  function enhanceMessages(container) {
    if (!container || enhancing) return;
    enhancing = true;
    try {
      container.querySelectorAll('.msg').forEach(function (msgEl) {
        if (msgEl.dataset.sxEnhanced) return;
        msgEl.dataset.sxEnhanced = '1';
        var m = findStateMessage(msgEl.dataset.id) ||
          (msgEl.dataset.id ? { id: msgEl.dataset.id } : null);
        if (state.me && collapsedCacheOwner !== state.me.id) {
          collapsedCacheOwner = state.me.id;
          collapsedCache = {};
          checklistFetched = {};
        }
        // Reaction names on hover.
        if (m && m.reactions) {
          msgEl.querySelectorAll('.reaction').forEach(function (btnEl) {
            var emoji = btnEl.dataset.emoji;
            var names = arr(m.reactions[emoji]).map(userName);
            if (names.length) btnEl.title = emoji + ' by ' + names.join(', ');
          });
        }
        var textEl = msgEl.querySelector('.msg-text');
        if (!textEl) return;
        // Spoilers in plain text nodes.
        var walker = document.createTreeWalker(textEl, NodeFilter.SHOW_TEXT);
        var textNodes = [];
        while (walker.nextNode()) textNodes.push(walker.currentNode);
        textNodes.forEach(function (node) {
          if (!node.nodeValue || node.nodeValue.indexOf('||') < 0) return;
          if (node.parentNode.closest('code, a, .sx-spoiler')) return;
          var parts = node.nodeValue.split(/\|\|(.+?)\|\|/);
          if (parts.length < 3) return;
          var frag = document.createDocumentFragment();
          parts.forEach(function (part, i) {
            if (i % 2 === 1) {
              var span = document.createElement('span');
              span.className = 'sx-spoiler';
              span.title = 'Click to show spoiler';
              span.textContent = part;
              span.onclick = function () { span.classList.add('shown'); };
              frag.appendChild(span);
            } else if (part) {
              frag.appendChild(document.createTextNode(part));
            }
          });
          node.parentNode.replaceChild(frag, node);
        });
        // Checklist items. State loads from the message payload
        // (checklist / checklistState), or GET /api/messages/:id/checklist
        // when the payload has none. Ticks save to the server.
        var checkItems = [];
        textEl.querySelectorAll('li, p').forEach(function (item) {
          var first = item.firstChild;
          if (!first || first.nodeType !== 3) return;
          var match = first.nodeValue.match(/^\s*\[( |x|X)\]\s*/);
          if (!match) return;
          checkItems.push({ item: item, first: first, match: match });
        });
        if (checkItems.length && m && m.id) {
          var stateMap = checklistStateMap(m);
          var boxes = checkItems.map(function (entry, index) {
            entry.first.nodeValue =
              entry.first.nodeValue.slice(entry.match[0].length);
            var label = document.createElement('label');
            label.className = 'sx-check-item';
            var boxEl = document.createElement('input');
            boxEl.type = 'checkbox';
            var initial = stateMap && index in stateMap
              ? !!stateMap[index]
              : entry.match[1].toLowerCase() === 'x';
            boxEl.checked = initial;
            label.classList.toggle('done', initial);
            var span = document.createElement('span');
            while (entry.item.firstChild) {
              span.appendChild(entry.item.firstChild);
            }
            label.appendChild(boxEl);
            label.appendChild(span);
            entry.item.appendChild(label);
            boxEl.onchange = async function () {
              var checked = boxEl.checked;
              boxEl.disabled = true;
              label.classList.toggle('done', checked);
              try {
                var resp = await H.api('/api/messages/' +
                  encodeURIComponent(m.id) + '/checklist',
                  { method: 'POST', body: { index: index, checked: checked } });
                var fresh = checklistStateMap(resp && (resp.message || resp));
                if (fresh) {
                  m.checklist = fresh;
                  boxes.forEach(function (b, i) {
                    if (i in fresh) {
                      b.box.checked = !!fresh[i];
                      b.label.classList.toggle('done', !!fresh[i]);
                    }
                  });
                } else {
                  if (!m.checklist || typeof m.checklist !== 'object') {
                    m.checklist = {};
                  }
                  if (Array.isArray(m.checklist)) m.checklist[index] = checked;
                  else m.checklist[index] = checked;
                }
              } catch (err) {
                boxEl.checked = !checked;
                label.classList.toggle('done', !checked);
                fail(err);
              } finally {
                boxEl.disabled = false;
              }
            };
            return { box: boxEl, label: label };
          });
          if (!stateMap && !checklistEndpointMissing &&
              !checklistFetched[m.id]) {
            checklistFetched[m.id] = true;
            H.api('/api/messages/' + encodeURIComponent(m.id) + '/checklist')
              .then(function (resp) {
                var fresh = checklistStateMap(resp && (resp.message || resp));
                if (!fresh) return;
                m.checklist = fresh;
                boxes.forEach(function (b, i) {
                  if (i in fresh && document.body.contains(b.box)) {
                    b.box.checked = !!fresh[i];
                    b.label.classList.toggle('done', !!fresh[i]);
                  }
                });
              })
              .catch(function (err) {
                // Payload-only servers have no GET here. Ticks still save
                // through POST, and a POST failure is shown plainly.
                if (err && err.status === 404) checklistEndpointMissing = true;
              });
          }
        }
        // Fold long messages. Collapsed state is per user on the server
        // (message.collapsed in the payload, POST /api/me/collapsed).
        if (textEl.textContent.length > 900 && m && m.id) {
          var startCollapsed = m.id in collapsedCache
            ? collapsedCache[m.id]
            : (typeof m.collapsed === 'boolean' ? m.collapsed : true);
          textEl.classList.toggle('sx-collapsed', startCollapsed);
          var more = document.createElement('button');
          more.type = 'button';
          more.className = 'sx-show-more';
          more.textContent = startCollapsed ? 'Show more' : 'Show less';
          more.onclick = async function () {
            var next = !textEl.classList.contains('sx-collapsed');
            textEl.classList.toggle('sx-collapsed', next);
            more.textContent = next ? 'Show more' : 'Show less';
            more.disabled = true;
            try {
              await H.api('/api/me/collapsed', { method: 'POST',
                body: { messageId: m.id, collapsed: next } });
              collapsedCache[m.id] = next;
              m.collapsed = next;
            } catch (err) {
              textEl.classList.toggle('sx-collapsed', !next);
              more.textContent = next ? 'Show less' : 'Show more';
              fail(err);
            } finally {
              more.disabled = false;
            }
          };
          textEl.parentNode.insertBefore(more, textEl.nextSibling);
        }
      });
    } finally {
      enhancing = false;
    }
  }
  function watchMessages() {
    ['messages', 'thread-messages'].forEach(function (id) {
      var container = $(id);
      if (!container || container.dataset.sxWatch) return;
      container.dataset.sxWatch = '1';
      var observer = new MutationObserver(function () {
        enhanceMessages(container);
      });
      observer.observe(container, { childList: true, subtree: true });
      enhanceMessages(container);
      wireContextMenu(container);
    });
  }

  // ---- Start up ----
  function initSlack() {
    injectSidebar();
    injectComposerButtons();
    wireAutocomplete($('composer-input'));
    wireAutocomplete($('thread-input'));
    watchMessages();
    applyAccessibility(lsGet('hacko-sx-accessibility', {}));
    var tries = 0;
    var timer = setInterval(function () {
      tries++;
      injectSidebar();
      injectComposerButtons();
      if (state.me) {
        clearInterval(timer);
        loadAliases();
        loadSidebarData().then(function () { H.renderSidebar(); })
          .catch(fail);
        extras('accessibility_setting').then(function (items) {
          if (items[0]) applyAccessibility(dataOf(items[0]));
        }).catch(function () {});
        try {
          if (H.pendingExternal ||
              new URLSearchParams(location.search).get('external')) {
            openAcceptInvite();
          }
        } catch (e) {}
      } else if (tries > 30) {
        clearInterval(timer);
      }
    }, 1000);
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initSlack);
  } else {
    initSlack();
  }
})(window.Hacko);
