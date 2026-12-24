'use strict';
(function (H) {
  var state = H.state;
  var $ = H.$;
  var esc = H.esc;

  // Appearance and accessibility, saved on this device.
  function pref(key, fallback) {
    try { return localStorage.getItem('hacko-' + key) || fallback; }
    catch (e) { return fallback; }
  }
  function setPref(key, value) {
    try { localStorage.setItem('hacko-' + key, value); } catch (e) {}
  }
  H.applyAppearance = function () {
    var size = pref('font-size', '15');
    document.documentElement.style.setProperty('--msg-size', size + 'px');
    document.body.dataset.density = pref('density', 'comfortable');
    document.body.classList.toggle('reduce-motion', pref('reduce-motion', '') === '1');
    document.body.classList.toggle('underline-links', pref('underline-links', '') === '1');
    document.body.classList.toggle('strong-focus', pref('strong-focus', '') === '1');
  };

  var overlay = document.createElement('div');
  overlay.id = 'settings-modal';
  overlay.className = 'overlay hidden';
  overlay.setAttribute('role', 'dialog');
  overlay.setAttribute('aria-modal', 'true');
  overlay.innerHTML = '<div class="modal-card settings-card"><div class="settings-layout">' +
    '<nav class="settings-nav" id="settings-nav"><h2>Settings</h2></nav>' +
    '<div class="settings-body">' +
    '<div class="settings-close-row"><button class="icon-btn modal-close" id="settings-close" ' +
    'title="Close" type="button">&times;</button></div>' +
    '<div id="settings-content"></div></div></div></div>';
  document.body.appendChild(overlay);
  overlay.addEventListener('click', function (e) {
    if (e.target === overlay) H.closeOverlays();
  });
  overlay.querySelector('#settings-close').addEventListener('click', H.closeOverlays);

  var SECTIONS = [
    ['profile', 'Profile'],
    ['appearance', 'Appearance'],
    ['accessibility', 'Accessibility'],
    ['notifications', 'Notifications'],
    ['blocked', 'Blocked and muted'],
    ['security', 'Security'],
    ['emoji', 'Custom emoji'],
    ['admin', 'Admin']
  ];
  var currentSection = 'profile';

  H.openSettings = function (section) {
    currentSection = section || 'profile';
    if (currentSection === 'admin' && !H.isAdmin()) currentSection = 'profile';
    var nav = $('settings-nav');
    nav.innerHTML = '<h2>Settings</h2>' + SECTIONS.filter(function (s) {
      return s[0] !== 'admin' || H.isAdmin();
    }).map(function (s) {
      return '<button type="button" data-settings-section="' + s[0] + '"' +
        (s[0] === currentSection ? ' class="active"' : '') + '>' + esc(s[1]) + '</button>';
    }).join('');
    nav.querySelectorAll('[data-settings-section]').forEach(function (btn) {
      btn.onclick = function () { H.openSettings(btn.dataset.settingsSection); };
    });
    H.openOverlay('settings-modal');
    RENDER[currentSection]($('settings-content'));
  };

  function head(title, sub) {
    return '<h3>' + esc(title) + '</h3><p class="modal-sub">' + esc(sub) + '</p>';
  }
  function noteError(body, err) {
    var el = body.querySelector('.panel-error');
    if (el) { el.textContent = err.message || err; el.classList.remove('hidden'); }
    else H.toast(err.message || err);
  }

  function renderProfile(body) {
    var me = state.me || {};
    body.innerHTML = head('Profile', 'How you show up to other people.') +
      '<label>Display name <input id="set-display" maxlength="40" value="' +
      esc(me.displayName || '') + '"></label>' +
      '<label>Status <input id="set-status" maxlength="60" value="' +
      esc(me.status || '') + '"></label>' +
      '<label>Bio <textarea id="set-bio" rows="3" maxlength="300">' +
      esc(me.bio || '') + '</textarea></label>' +
      '<label>Email <input id="set-email" type="email" maxlength="120" value="' +
      esc(me.email || '') + '"></label>' +
      '<label>Pronouns <input id="set-pronouns" maxlength="40" value="' +
      esc(me.pronouns || '') + '"></label>' +
      '<label>Links <span class="optional">one per line</span>' +
      '<textarea id="set-links" rows="2">' +
      esc(H.linkList(me.links).map(function (l) {
        return l.label === l.url ? l.url : l.label + ' ' + l.url;
      }).join('\n')) + '</textarea></label>' +
      '<label>Presence <select id="set-presence">' +
      '<option value="online">Online</option><option value="away">Away</option>' +
      '<option value="dnd">Do not disturb</option>' +
      '<option value="invisible">Invisible</option></select></label>' +
      '<label>Timezone <select id="set-timezone">' +
      H.TIMEZONES.map(function (z) {
        return '<option value="' + esc(z) + '">' + esc(z || 'Not set') + '</option>';
      }).join('') + '</select></label>' +
      '<label class="check-row"><input type="checkbox" id="set-dnd"' +
      (me.dnd ? ' checked' : '') + '> Do not disturb</label>' +
      '<p class="panel-error hidden"></p>' +
      '<div class="modal-actions"><button type="button" class="btn-secondary" id="set-open-profile">Avatar and status emoji</button>' +
      '<button type="button" class="btn-primary" id="set-profile-save">Save</button></div>' +
      '<div class="panel-section"><div class="field-label">Storage</div>' +
      '<div id="set-storage"><p class="panel-note">Loading...</p></div></div>';
    var presence = H.presenceOf(me);
    body.querySelector('#set-presence').value = presence === 'offline' ? 'online' : presence;
    body.querySelector('#set-timezone').value = me.timezone || '';
    body.querySelector('#set-open-profile').onclick = H.openProfile;
    body.querySelector('#set-profile-save').onclick = async function () {
      var nextPresence = body.querySelector('#set-presence').value;
      var nextEmail = body.querySelector('#set-email').value.trim();
      var emailPw = '';
      if (nextEmail !== (me.email || '')) {
        emailPw = window.prompt('Enter your password to change your email') || '';
        if (!emailPw) { H.toast('Email change needs your password.'); return; }
      }
      try {
        var data = await H.api('/api/profile', { method: 'PATCH', body: {
          displayName: body.querySelector('#set-display').value,
          status: body.querySelector('#set-status').value,
          bio: body.querySelector('#set-bio').value,
          email: nextEmail, password: emailPw,
          pronouns: body.querySelector('#set-pronouns').value.trim(),
          links: body.querySelector('#set-links').value.split('\n')
            .map(function (l) { return l.trim(); }).filter(Boolean),
          presence: nextPresence,
          timezone: body.querySelector('#set-timezone').value,
          dnd: body.querySelector('#set-dnd').checked || nextPresence === 'dnd'
        } });
        if (data.me) state.me = Object.assign({}, state.me, data.me);
        state.me.presence = nextPresence;
        await H.api('/api/presence', { method: 'POST', body: { presence: nextPresence } })
          .catch(function () {});
        H.renderSidebar();
        H.renderHeader();
        H.toast('Profile saved');
      } catch (err) { noteError(body, err); }
    };
    H.api('/api/storage').then(function (data) {
      var box = body.querySelector('#set-storage');
      if (!box) return;
      var used = data.usedBytes !== undefined ? data.usedBytes
        : data.used !== undefined ? data.used : data.bytes;
      var limit = data.limitBytes !== undefined ? data.limitBytes
        : data.limit !== undefined ? data.limit : data.quotaBytes;
      var pct = used !== undefined && limit
        ? Math.min(100, Math.round(used * 100 / limit)) : null;
      box.innerHTML =
        (used !== undefined
          ? '<p class="panel-note">' + esc(H.fileSize(used)) + ' used' +
            (limit ? ' of ' + esc(H.fileSize(limit)) : '') + '</p>'
          : '') +
        (pct !== null ? '<div class="storage-bar"><div style="width:' + pct + '%"></div></div>' : '') +
        H.kvHtml(data.storage || data);
    }).catch(function (err) {
      var box = body.querySelector('#set-storage');
      if (box) box.innerHTML = '<p class="panel-note">' + esc(err.message) + '</p>';
    });
  }

  function renderAppearance(body) {
    var theme = document.documentElement.dataset.theme || 'light';
    var choices = (H.THEMES || [['light', 'Light'], ['dark', 'Dark']]).map(function (t) {
      return '<button type="button" class="theme-choice" data-theme-choice="' + t[0] +
        '" aria-pressed="false"><span class="theme-swatch" data-theme="' + t[0] +
        '"><i></i><i></i><i></i></span>' + esc(t[1]) + '</button>';
    }).join('');
    body.innerHTML = head('Appearance', 'Saved for your account on this device.') +
      '<div class="field-label">Theme</div><div class="theme-grid">' + choices + '</div>' +
      '<label>Theme <select id="set-theme">' +
      (H.THEMES || []).map(function (t) {
        return '<option value="' + t[0] + '">' + esc(t[1]) + '</option>';
      }).join('') + '</select></label>' +
      '<label>Message text size <select id="set-font-size">' +
      '<option value="14">Small</option><option value="15">Normal</option>' +
      '<option value="16">Large</option><option value="18">Extra large</option>' +
      '</select></label>' +
      '<label>Density <select id="set-density">' +
      '<option value="comfortable">Comfortable</option>' +
      '<option value="compact">Compact</option></select></label>';
    body.querySelector('#set-theme').value = theme;
    body.querySelector('#set-font-size').value = pref('font-size', '15');
    body.querySelector('#set-density').value = pref('density', 'comfortable');
    body.querySelectorAll('.theme-choice').forEach(function (el) {
      el.onclick = function () { H.applyTheme(el.dataset.themeChoice); };
    });
    H.applyTheme(theme, false);
    body.querySelector('#set-theme').onchange = function (e) {
      H.applyTheme(e.target.value);
    };
    body.querySelector('#set-font-size').onchange = function (e) {
      setPref('font-size', e.target.value);
      H.applyAppearance();
    };
    body.querySelector('#set-density').onchange = function (e) {
      setPref('density', e.target.value);
      H.applyAppearance();
    };
  }

  function renderAccessibility(body) {
    body.innerHTML = head('Accessibility', 'Saved on this device.') +
      '<label class="check-row"><input type="checkbox" id="set-reduce-motion"' +
      (pref('reduce-motion', '') === '1' ? ' checked' : '') + '> Reduce motion</label>' +
      '<label class="check-row"><input type="checkbox" id="set-underline"' +
      (pref('underline-links', '') === '1' ? ' checked' : '') + '> Underline links</label>' +
      '<label class="check-row"><input type="checkbox" id="set-focus"' +
      (pref('strong-focus', '') === '1' ? ' checked' : '') + '> Strong focus outline</label>' +
      '<label class="check-row"><input type="checkbox" id="set-contrast"' +
      (document.documentElement.dataset.theme === 'contrast' ? ' checked' : '') +
      '> High contrast theme</label>' +
      '<div class="panel-section"><div class="field-label">Keyboard shortcuts</div>' +
      '<ul class="plain-list help-list">' +
      '<li><code>Ctrl K</code> Search</li><li><code>Enter</code> Send message</li>' +
      '<li><code>Shift Enter</code> New line</li>' +
      '<li><code>Esc</code> Close dialog or thread</li></ul></div>';
    [['set-reduce-motion', 'reduce-motion'], ['set-underline', 'underline-links'],
     ['set-focus', 'strong-focus']].forEach(function (pair) {
      body.querySelector('#' + pair[0]).onchange = function (e) {
        setPref(pair[1], e.target.checked ? '1' : '');
        H.applyAppearance();
      };
    });
    body.querySelector('#set-contrast').onchange = function (e) {
      H.applyTheme(e.target.checked ? 'contrast' : 'light');
    };
  }

  function renderNotifications(body) {
    body.innerHTML = head('Notifications', 'Keyword alerts ping you when a word comes up.') +
      '<div id="keyword-list"><p class="panel-note">Loading...</p></div>' +
      '<div class="panel-section"><div class="inline-row">' +
      '<input id="keyword-input" placeholder="Keyword" maxlength="60">' +
      '<button type="button" class="btn-primary small-btn" id="keyword-add">Add alert</button></div>' +
      '<p class="panel-note">Mute a channel or set its notify level from More in that channel. ' +
      'Do not disturb is in Profile.</p></div>';
    async function draw() {
      var box = body.querySelector('#keyword-list');
      try {
        var data = await H.api('/api/keyword-alerts');
        var list = H.listFrom(data, ['keywordAlerts', 'alerts', 'keywords', 'items']);
        box.innerHTML = list.length ? list.map(function (item) {
          var word = typeof item === 'string' ? item : item.keyword || item.word || '';
          return '<div class="list-row"><div class="list-row-main">' +
            '<div class="list-row-title">' + esc(word) + '</div></div>' +
            '<button type="button" class="btn-secondary small-btn" data-keyword-delete="' +
            esc(word) + '">Delete</button></div>';
        }).join('') : '<p class="panel-note">No keyword alerts yet.</p>';
        box.querySelectorAll('[data-keyword-delete]').forEach(function (btn) {
          btn.onclick = async function () {
            try {
              await H.api('/api/keyword-alerts', { method: 'DELETE',
                body: { keyword: btn.dataset.keywordDelete } });
              draw();
            } catch (err) { H.toast(err.message); }
          };
        });
      } catch (err) {
        box.innerHTML = '<p class="panel-note">' + esc(err.message) + '</p>';
      }
    }
    body.querySelector('#keyword-add').onclick = async function () {
      var word = body.querySelector('#keyword-input').value.trim();
      if (!word) return;
      try {
        await H.api('/api/keyword-alerts', { method: 'POST', body: { keyword: word } });
        body.querySelector('#keyword-input').value = '';
        draw();
      } catch (err) { H.toast(err.message); }
    };
    draw();
  }

  function renderBlocked(body) {
    body.innerHTML = head('Blocked and muted',
      'Blocked and muted people have their messages hidden for you.') +
      '<div id="blocked-list"><p class="panel-note">Loading...</p></div>' +
      '<div class="panel-section"><label>Person <select id="block-user-select">' +
      state.users.filter(function (u) { return u.id !== state.me.id; }).map(function (u) {
        return '<option value="' + esc(u.id) + '">' + esc(u.displayName) +
          ' (@' + esc(u.username) + ')</option>';
      }).join('') + '</select></label>' +
      '<div class="modal-actions">' +
      '<button type="button" class="btn-secondary" id="mute-user-btn">Mute</button>' +
      '<button type="button" class="btn-secondary" id="block-user-btn">Block</button>' +
      '</div></div>';
    async function draw() {
      var box = body.querySelector('#blocked-list');
      try {
        var data = await H.api('/api/blocks');
        var blocked = H.listFrom(data, ['blocked', 'blocks']);
        var muted = H.listFrom(data, ['muted', 'mutedUsers']);
        state.blockedIds = new Set(blocked.map(function (u) {
          return typeof u === 'string' ? u : u.id || u.userId;
        }));
        state.mutedUserIds = new Set(muted.map(function (u) {
          return typeof u === 'string' ? u : u.id || u.userId;
        }));
      } catch (e) {}
      function rows(ids, kind) {
        return Array.from(ids).map(function (id) {
          var user = H.userById(id);
          return '<div class="list-row"><div class="list-row-main">' +
            '<div class="list-row-title">' + esc(user ? user.displayName : id) + '</div>' +
            '<div class="list-row-sub">' + esc(kind) + '</div></div>' +
            '<button type="button" class="btn-secondary small-btn" data-un' + kind +
            '="' + esc(id) + '">Undo</button></div>';
        }).join('');
      }
      var html = rows(state.blockedIds, 'blocked') + rows(state.mutedUserIds, 'muted');
      box.innerHTML = html || '<p class="panel-note">Nobody blocked or muted.</p>';
      box.querySelectorAll('[data-unblocked]').forEach(function (btn) {
        btn.onclick = async function () {
          try {
            await H.api('/api/block', { method: 'POST',
              body: { userId: btn.dataset.unblocked, blocked: false } });
            state.blockedIds.delete(btn.dataset.unblocked);
            H.rerenderLists();
            draw();
          } catch (err) { H.toast(err.message); }
        };
      });
      box.querySelectorAll('[data-unmuted]').forEach(function (btn) {
        btn.onclick = async function () {
          try {
            await H.api('/api/mute-user', { method: 'POST',
              body: { userId: btn.dataset.unmuted, muted: false } });
            state.mutedUserIds.delete(btn.dataset.unmuted);
            H.rerenderLists();
            draw();
          } catch (err) { H.toast(err.message); }
        };
      });
    }
    body.querySelector('#block-user-btn').onclick = async function () {
      var id = body.querySelector('#block-user-select').value;
      if (!id) return;
      try {
        await H.api('/api/block', { method: 'POST', body: { userId: id, blocked: true } });
        state.blockedIds.add(id);
        H.rerenderLists();
        draw();
      } catch (err) { H.toast(err.message); }
    };
    body.querySelector('#mute-user-btn').onclick = async function () {
      var id = body.querySelector('#block-user-select').value;
      if (!id) return;
      try {
        await H.api('/api/mute-user', { method: 'POST', body: { userId: id, muted: true } });
        state.mutedUserIds.add(id);
        H.rerenderLists();
        draw();
      } catch (err) { H.toast(err.message); }
    };
    draw();
  }

  function renderSecurity(body) {
    body.innerHTML = head('Security', 'Password, 2FA, sessions and your data.') +
      '<div class="panel-section"><div class="field-label">Change password</div>' +
      '<label>Current password <input type="password" id="pw-current" autocomplete="current-password"></label>' +
      '<label>New password <input type="password" id="pw-new" autocomplete="new-password"></label>' +
      '<button type="button" class="btn-primary" id="pw-save">Change password</button></div>' +
      '<div class="panel-section"><div class="field-label">Two factor authentication</div>' +
      '<div id="totp-area"><p class="panel-note">Set up 2FA with an authenticator app. Enter your current password above first.</p>' +
      '<button type="button" class="btn-secondary" id="totp-setup">Set up 2FA</button></div>' +
      '<label>Password to turn 2FA off <input type="password" id="totp-disable-pw"></label>' +
      '<button type="button" class="btn-secondary" id="totp-disable">Turn off 2FA</button></div>' +
      '<div class="panel-section"><div class="field-label">Sessions</div>' +
      '<div id="sessions-list"><p class="panel-note">Loading...</p></div>' +
      '<button type="button" class="btn-secondary" id="sessions-revoke-others">Log out other sessions</button></div>' +
      '<div class="panel-section"><div class="field-label">Login history</div>' +
      '<div id="login-history"><p class="panel-note">Loading...</p></div></div>' +
      '<div class="panel-section"><div class="field-label">Your data</div>' +
      '<button type="button" class="btn-secondary" id="export-me">Export my data</button></div>' +
      '<div class="panel-section"><div class="field-label">Delete account</div>' +
      '<p class="panel-note">This deletes your account. It cannot be undone.</p>' +
      '<label>Password <input type="password" id="delete-pw"></label>' +
      '<button type="button" class="btn-danger" id="delete-account">Delete account</button></div>' +
      '<p class="panel-error hidden"></p>';

    body.querySelector('#pw-save').onclick = async function () {
      var next = body.querySelector('#pw-new').value;
      if (next.length < 8) { H.toast('New password must be at least 8 characters.'); return; }
      try {
        await H.api('/api/password', { method: 'POST', body: {
          current: body.querySelector('#pw-current').value, password: next
        } });
        body.querySelector('#pw-current').value = '';
        body.querySelector('#pw-new').value = '';
        H.toast('Password changed');
      } catch (err) { noteError(body, err); }
    };
    body.querySelector('#totp-setup').onclick = async function () {
      var area = body.querySelector('#totp-area');
      try {
        var pw = body.querySelector('#pw-current').value;
        if (!pw) { H.toast('Enter your current password first.'); return; }
        var data = await H.api('/api/totp/setup', { method: 'POST',
          body: { password: pw } });
        area.innerHTML =
          '<p class="panel-note">Add this secret to your authenticator app, then enter a code.</p>' +
          '<label>Secret <input readonly id="totp-secret" value="' + esc(data.secret || '') + '"></label>' +
          (data.otpauth ? '<p class="panel-note"><a href="' + esc(data.otpauth) +
            '">Open in authenticator app</a></p>' : '') +
          '<label>Code <input id="totp-code" inputmode="numeric" autocomplete="one-time-code"></label>' +
          '<button type="button" class="btn-primary" id="totp-verify">Turn on 2FA</button>';
        area.querySelector('#totp-verify').onclick = async function () {
          try {
            await H.api('/api/totp/verify', { method: 'POST',
              body: { code: area.querySelector('#totp-code').value.trim() } });
            area.innerHTML = '<p class="panel-note">2FA is on.</p>';
            H.toast('2FA is on');
          } catch (err) { noteError(body, err); }
        };
      } catch (err) { noteError(body, err); }
    };
    body.querySelector('#totp-disable').onclick = async function () {
      try {
        await H.api('/api/totp/disable', { method: 'POST',
          body: { password: body.querySelector('#totp-disable-pw').value } });
        body.querySelector('#totp-disable-pw').value = '';
        H.toast('2FA is off');
      } catch (err) { noteError(body, err); }
    };

    async function drawSessions() {
      var box = body.querySelector('#sessions-list');
      try {
        var data = await H.api('/api/sessions');
        var list = H.listFrom(data, ['sessions', 'items']);
        box.innerHTML = list.length ? list.map(function (s) {
          var when = s.createdAt || s.lastSeenAt || s.ts;
          return '<div class="list-row"><div class="list-row-main">' +
            '<div class="list-row-title">' + esc(s.device || s.userAgent || 'Session') +
            (s.current ? ' (this one)' : '') + '</div>' +
            '<div class="list-row-sub">' + esc(s.ip || '') +
            (when ? ' - ' + esc(H.dateTimeLabel(when)) : '') + '</div></div>' +
            (s.current ? '' : '<button type="button" class="btn-secondary small-btn" ' +
              'data-session-revoke="' + esc(s.id) + '">Log out</button>') + '</div>';
        }).join('') : '<p class="panel-note">No sessions listed.</p>';
        box.querySelectorAll('[data-session-revoke]').forEach(function (btn) {
          btn.onclick = async function () {
            try {
              await H.api('/api/sessions/revoke', { method: 'POST',
                body: { id: btn.dataset.sessionRevoke } });
              drawSessions();
            } catch (err) { H.toast(err.message); }
          };
        });
      } catch (err) {
        box.innerHTML = '<p class="panel-note">' + esc(err.message) + '</p>';
      }
    }
    drawSessions();
    body.querySelector('#sessions-revoke-others').onclick = async function () {
      try {
        await H.api('/api/sessions/revoke-others', { method: 'POST', body: {} });
        H.toast('Other sessions logged out');
        drawSessions();
      } catch (err) { noteError(body, err); }
    };
    H.api('/api/login-history').then(function (data) {
      var box = body.querySelector('#login-history');
      if (!box) return;
      var list = H.listFrom(data, ['history', 'logins', 'items', 'events']);
      box.innerHTML = list.length ? list.slice(0, 20).map(function (item) {
        var when = item.ts || item.at || item.createdAt;
        return '<div class="list-row"><div class="list-row-main">' +
          '<div class="list-row-title">' +
          esc(item.event || (item.ok === false ? 'Failed login' : 'Login')) + '</div>' +
          '<div class="list-row-sub">' + esc(item.ip || '') +
          (item.userAgent ? ' - ' + esc(item.userAgent) : '') +
          (when ? ' - ' + esc(H.dateTimeLabel(when)) : '') + '</div></div></div>';
      }).join('') : '<p class="panel-note">No login history yet.</p>';
    }).catch(function (err) {
      var box = body.querySelector('#login-history');
      if (box) box.innerHTML = '<p class="panel-note">' + esc(err.message) + '</p>';
    });
    body.querySelector('#export-me').onclick = function () {
      H.downloadFrom('/api/export/me', 'hacko-my-data.json')
        .catch(function (err) { noteError(body, err); });
    };
    var deleteArmed = false;
    body.querySelector('#delete-account').onclick = async function (e) {
      if (!deleteArmed) {
        deleteArmed = true;
        e.currentTarget.textContent = 'Press again to delete for good';
        return;
      }
      try {
        await H.api('/api/account/delete', { method: 'POST',
          body: { password: body.querySelector('#delete-pw').value } });
        H.closeOverlays();
        if (state.events) state.events.close();
        state.me = null;
        H.showAuth();
        H.toast('Account deleted');
      } catch (err) { noteError(body, err); }
    };
  }

  function renderEmoji(body) {
    body.innerHTML = head('Custom emoji', 'Use them as :name: in messages.') +
      '<div id="emoji-list"><p class="panel-note">Loading...</p></div>' +
      '<div class="panel-section"><label>Name <input id="emoji-name" maxlength="32" placeholder="party"></label>' +
      '<label>Image <input type="file" id="emoji-file" accept="image/*"></label>' +
      '<button type="button" class="btn-primary" id="emoji-add">Add emoji</button></div>';
    async function draw() {
      var box = body.querySelector('#emoji-list');
      try {
        var data = await H.api('/api/emoji');
        state.customEmoji = H.listFrom(data, ['emoji', 'emojis', 'items']);
        H.buildEmojiPicker();
      } catch (err) {
        box.innerHTML = '<p class="panel-note">' + esc(err.message) + '</p>';
        return;
      }
      box.innerHTML = state.customEmoji.length ? state.customEmoji.map(function (e) {
        var url = H.safeUrl(e.url || (e.file && e.file.url));
        return '<div class="list-row">' +
          (url ? '<img class="custom-emoji-img" src="' + esc(url) + '" alt="">' : '') +
          '<div class="list-row-main"><div class="list-row-title">:' +
          esc(e.name) + ':</div></div>' +
          '<button type="button" class="btn-secondary small-btn" data-emoji-delete="' +
          esc(e.name) + '">Delete</button></div>';
      }).join('') : '<p class="panel-note">No custom emoji yet.</p>';
      box.querySelectorAll('[data-emoji-delete]').forEach(function (btn) {
        btn.onclick = async function () {
          try {
            await H.api('/api/emoji/' + encodeURIComponent(btn.dataset.emojiDelete),
              { method: 'DELETE' });
            draw();
          } catch (err) { H.toast(err.message); }
        };
      });
    }
    body.querySelector('#emoji-add').onclick = async function () {
      var name = body.querySelector('#emoji-name').value.trim()
        .toLowerCase().replace(/[^a-z0-9_-]/g, '');
      var fileInput = body.querySelector('#emoji-file');
      if (!name || !fileInput.files.length) {
        H.toast('Add a name and an image.');
        return;
      }
      try {
        var uploaded = await H.uploadOne(fileInput.files[0]);
        if (!uploaded) throw new Error('Upload failed.');
        await H.api('/api/emoji', { method: 'POST',
          body: { name: name, fileId: uploaded.id } });
        body.querySelector('#emoji-name').value = '';
        fileInput.value = '';
        H.toast('Emoji added');
        draw();
      } catch (err) { H.toast(err.message); }
    };
    draw();
  }

  // Small CRUD list used for word filter, commands and auto replies.
  function crudSection(body, mountId, title, path, keys, fields, rowText) {
    var mount = body.querySelector('#' + mountId);
    async function draw() {
      var list = [];
      try {
        var data = await H.api(path);
        list = H.listFrom(data, keys);
        if (path === '/api/commands') state.customCommands = list;
      } catch (err) {
        mount.innerHTML = '<p class="panel-note">' + esc(err.message) + '</p>';
        return;
      }
      mount.innerHTML =
        (list.length ? list.map(function (item, i) {
          return '<div class="list-row"><div class="list-row-main">' +
            '<div class="list-row-title">' + esc(rowText(item)) + '</div></div>' +
            '<button type="button" class="btn-secondary small-btn" data-crud-delete="' +
            i + '">Delete</button></div>';
        }).join('') : '<p class="panel-note">Nothing here yet.</p>') +
        fields.map(function (f) {
          return '<label>' + esc(f.label) + ' <input data-crud-field="' + esc(f.name) +
            '" maxlength="300" placeholder="' + esc(f.placeholder || '') + '"></label>';
        }).join('') +
        '<button type="button" class="btn-secondary" data-crud-add>Add</button>';
      mount.querySelector('[data-crud-add]').onclick = async function () {
        var payload = {};
        var ok = true;
        fields.forEach(function (f) {
          payload[f.name] = mount.querySelector('[data-crud-field="' + f.name + '"]')
            .value.trim();
          if (!payload[f.name]) ok = false;
        });
        if (!ok) { H.toast('Fill in every field.'); return; }
        try {
          await H.api(path, { method: 'POST', body: payload });
          draw();
        } catch (err) { H.toast(err.message); }
      };
      mount.querySelectorAll('[data-crud-delete]').forEach(function (btn) {
        btn.onclick = async function () {
          var item = list[Number(btn.dataset.crudDelete)];
          var payload = {};
          fields.forEach(function (f) {
            payload[f.name] = typeof item === 'string' ? item : item[f.name];
          });
          if (item.id) payload.id = item.id;
          try {
            await H.api(path, { method: 'DELETE', body: payload });
            draw();
          } catch (err) { H.toast(err.message); }
        };
      });
    }
    draw();
  }

  function renderAdmin(body) {
    body.innerHTML = head('Admin', 'People, filters, workspace and backups.') +
      '<div class="panel-section"><div class="field-label">Health and metrics</div>' +
      '<div id="admin-metrics"><p class="panel-note">Loading...</p></div></div>' +
      '<div class="panel-section"><div class="field-label">People</div>' +
      '<div id="admin-users"></div>' +
      '<div id="admin-reset-result"></div></div>' +
      '<div class="panel-section"><div class="field-label">Swarm Shield</div>' +
      '<div id="admin-shield"><p class="panel-note">Loading...</p></div></div>' +
      '<div class="panel-section"><div class="field-label">Load test</div>' +
      '<div id="admin-loadtest"><p class="panel-note">Loading...</p></div></div>' +
      '<div class="panel-section"><div class="field-label">Word filter</div>' +
      '<div id="admin-wordfilter"></div></div>' +
      '<div class="panel-section"><div class="field-label">Custom commands</div>' +
      '<div id="admin-commands"></div></div>' +
      '<div class="panel-section"><div class="field-label">Auto replies</div>' +
      '<div id="admin-autoreplies"></div></div>' +
      '<div class="panel-section"><div class="field-label">Workspace</div>' +
      '<label>Name <input id="ws-name" maxlength="60"></label>' +
      '<label>Icon <input id="ws-icon" maxlength="200" placeholder="Image link or letter"></label>' +
      '<label>Welcome message <textarea id="ws-welcome" rows="2" maxlength="300"></textarea></label>' +
      '<label class="check-row"><input type="checkbox" id="ws-invite-only"> Invite only sign up</label>' +
      '<p class="panel-note">On: new people need an invite link from ' +
      'Invite links below. Off: anyone with the address can sign up. ' +
      'Saved in SQL, stays as set after a restart.</p>' +
      '<button type="button" class="btn-primary" id="ws-save">Save workspace</button></div>' +
      '<div class="panel-section"><div class="field-label">' +
      (H.isOwner() ? 'Backup and invites' : 'Invites and audit') + '</div>' +
      '<div class="modal-actions" style="justify-content:flex-start">' +
      (H.isOwner()
        ? '<button type="button" class="btn-secondary" id="admin-backup">Download backup</button>'
        : '') +
      '<button type="button" class="btn-secondary" id="admin-invites">Invite links</button>' +
      '<button type="button" class="btn-secondary" id="admin-audit">Audit log</button>' +
      '</div></div>';

    Promise.all([
      H.api('/api/health').catch(function (e) { return { error: e.message }; }),
      H.api('/api/metrics').catch(function (e) { return { error: e.message }; })
    ]).then(function (results) {
      var box = body.querySelector('#admin-metrics');
      if (!box) return;
      box.innerHTML = '<p class="panel-note">Health</p>' + H.kvHtml(results[0]) +
        '<p class="panel-note">Metrics</p>' + H.kvHtml(results[1].metrics || results[1]);
    });

    var usersBox = body.querySelector('#admin-users');
    usersBox.innerHTML = state.users.map(function (user) {
      var isOwnerUser = !!(user.owner || user.role === 'owner');
      var role = isOwnerUser ? 'owner'
        : user.role === 'moderator' ? 'mod'
        : user.role || (user.admin ? 'admin' : 'member');
      var roleLabel = { owner: 'Owner', admin: 'Admin', mod: 'Mod',
        member: 'Member' }[role] || role;
      // No role, ban, timeout or reset controls on your own row, or on
      // the owner row when you are not the owner.
      var canManage = !(state.me && user.id === state.me.id) &&
        !(isOwnerUser && !H.isOwner());
      var controls = '';
      if (!canManage) {
        controls = '<span class="optional">' + esc(roleLabel) + '</span>';
      } else {
        controls =
          '<select data-admin-role="' + esc(user.id) + '" aria-label="Role">' +
          [['member', 'Member'], ['mod', 'Mod'], ['admin', 'Admin']]
            .map(function (r) {
              return '<option value="' + r[0] + '"' +
                (role === r[0] ? ' selected' : '') + '>' + r[1] + '</option>';
            }).join('') + '</select>' +
          '<button type="button" class="btn-secondary small-btn" data-admin-timeout="' +
          esc(user.id) + '">Timeout 10m</button>' +
          '<button type="button" class="btn-secondary small-btn" data-admin-ban="' +
          esc(user.id) + '" data-banned="' + (user.banned ? '1' : '0') + '">' +
          (user.banned ? 'Unban' : 'Ban') + '</button>' +
          (user.bot ? '' :
            '<button type="button" class="btn-secondary small-btn" ' +
            'data-admin-reset="' + esc(user.id) + '">Reset password</button>');
      }
      return '<div class="list-row"><div class="list-row-main">' +
        '<div class="list-row-title">' + esc(user.displayName) +
        ' <span class="optional">@' + esc(user.username) + '</span>' +
        (user.banned ? ' (banned)' : '') + '</div>' +
        '<div class="list-row-sub">' + esc(H.presenceLabel(user)) +
        ' - ' + esc(roleLabel) + '</div></div>' + controls + '</div>';
    }).join('');
    usersBox.querySelectorAll('[data-admin-role]').forEach(function (select) {
      select.onchange = async function () {
        try {
          await H.api('/api/admin/role', { method: 'POST',
            body: { userId: select.dataset.adminRole, role: select.value } });
          var user = H.userById(select.dataset.adminRole);
          if (user) { user.role = select.value; user.admin = select.value === 'admin'; }
          H.toast('Role saved');
        } catch (err) { H.toast(err.message); }
      };
    });
    usersBox.querySelectorAll('[data-admin-timeout]').forEach(function (btn) {
      btn.onclick = async function () {
        try {
          await H.api('/api/admin/timeout', { method: 'POST',
            body: { userId: btn.dataset.adminTimeout, minutes: 10 } });
          H.toast('Timed out for 10 minutes');
        } catch (err) { H.toast(err.message); }
      };
    });
    usersBox.querySelectorAll('[data-admin-ban]').forEach(function (btn) {
      btn.onclick = async function () {
        var next = btn.dataset.banned !== '1';
        try {
          await H.api('/api/admin/ban', { method: 'POST',
            body: { userId: btn.dataset.adminBan, banned: next } });
          var user = H.userById(btn.dataset.adminBan);
          if (user) user.banned = next;
          H.toast(next ? 'Banned' : 'Unbanned');
          renderAdmin(body);
        } catch (err) { H.toast(err.message); }
      };
    });

    usersBox.querySelectorAll('[data-admin-reset]').forEach(function (btn) {
      btn.onclick = async function () {
        var user = H.userById(btn.dataset.adminReset);
        var name = user ? user.username : 'that user';
        if (!window.confirm('Make a one time password reset code for @' +
            name + '? It lasts one hour.')) return;
        try {
          var data = await H.api('/api/admin/password-reset', {
            method: 'POST', body: { userId: btn.dataset.adminReset } });
          var box = body.querySelector('#admin-reset-result');
          box.innerHTML = '';
          var note = document.createElement('p');
          note.className = 'panel-note';
          note.textContent = 'Reset code for @' + name +
            ' (one hour, one use). Give them this code or link. ' +
            'They pick their own new password.';
          var codeLine = document.createElement('p');
          codeLine.textContent = data.code;
          var linkLine = document.createElement('p');
          var link = document.createElement('a');
          link.href = data.url;
          link.textContent = window.location.origin + data.url;
          linkLine.appendChild(link);
          box.appendChild(note);
          box.appendChild(codeLine);
          box.appendChild(linkLine);
        } catch (err) { H.toast(err.message); }
      };
    });


    // Swarm Shield live counts, admin only endpoint.
    (function shieldSection() {
      var box = body.querySelector('#admin-shield');
      if (!box) return;
      var timer = null;
      function poll() {
        if (!document.body.contains(box)) {
          if (timer) clearInterval(timer);
          return;
        }
        H.api('/api/admin/shield').then(function (data) {
          var s = (data && data.shield) || {};
          var kinds = Object.keys(s.refusedByKind || {})
            .sort(function (a, b) {
              return s.refusedByKind[b] - s.refusedByKind[a];
            }).slice(0, 5).map(function (k) {
              return esc(k) + ' ' + s.refusedByKind[k];
            }).join(', ');
          box.innerHTML =
            '<p class="panel-note">Mode: ' + esc(s.level || 'normal') +
            '. Go service: ' + (s.goReady ? 'running' : 'not running') +
            '. Blocked addresses: ' + (s.blocked || 0) +
            '. Abuse reports: ' + (s.reports || 0) +
            '. Blocked hits: ' + (s.blockedHits || 0) + '.</p>' +
            '<p class="panel-note">Rate limits allowed ' +
            (s.allowed || 0) + ', refused ' + (s.refused || 0) +
            (kinds ? ' (' + kinds + ')' : '') +
            '. Online streams: ' + (s.online || 0) + '.</p>' +
            '<p class="panel-note">Protection is always on. ' +
            'If the Go service stops, built in limits keep ' +
            'working.</p>';
        }).catch(function (err) {
          box.innerHTML = '<p class="panel-note">' +
            esc(err.message) + '</p>';
        });
      }
      poll();
      timer = setInterval(poll, 3000);
    })();

    // Load test: real test users through real endpoints, started
    // by an admin only. Counts update while it runs.
    (function loadtestSection() {
      var box = body.querySelector('#admin-loadtest');
      if (!box) return;
      var timer = null;
      function draw(data) {
        if (!document.body.contains(box)) {
          if (timer) clearInterval(timer);
          return;
        }
        var keep = {};
        ['lt-users', 'lt-duration', 'lt-voice'].forEach(function (id) {
          var el = box.querySelector('#' + id);
          if (el) keep[id] = el.value;
        });
        var focused = document.activeElement &&
          box.contains(document.activeElement)
          ? document.activeElement.id : '';
        var st = (data && data.status) || {};
        var running = !!(data && data.running);
        var building = !!(data && data.building);
        var lines = '';
        if (building) {
          lines += '<p class="panel-note">Building load test. ' +
            'It starts by itself when the build finishes.</p>';
        } else if (data && data.binaryState === 'ready') {
          lines += '<p class="panel-note">Load tester: Ready.</p>';
        } else if (data && data.binaryState === 'will-build') {
          lines += '<p class="panel-note">Load tester: Will build ' +
            'on start.</p>';
        } else if (data && data.binaryState === 'no-compiler') {
          lines += '<p class="panel-note">Load tester: No compiler ' +
            'on this server, so it cannot build. Install g++ ' +
            'first.</p>';
        }
        if (data && data.buildError && !building && !running) {
          lines += '<p class="panel-note">Build failed: ' +
            esc(String(data.buildError).slice(-500)) + '</p>';
        }
        if (running || st.phase) {
          lines += '<p class="panel-note">' +
            (data.phase === 'stopping' ? 'Stopping'
              : running ? 'Running' : 'Last run') + ' ' +
            (st.phase ? '(' + esc(st.phase) + ') ' : '') +
            esc(data.runId || st.runId || '') + ': signed up ' +
            (st.signedUp || 0) + ' of ' + (st.users || 0) +
            ', logged in ' + (st.loggedIn || 0) +
            ', messages ' + (st.messages || 0) +
            ' (' + (st.messageFail || 0) + ' failed)' +
            ', DMs ' + (st.dms || 0) +
            ', reactions ' + (st.reactions || 0) +
            ', live streams ' + (st.sseOpen || 0) +
            ', voice joins ' + (st.voiceJoins || 0) +
            ', voice frames ' + (st.voiceFrames || 0) +
            ' sent, ' + (st.voiceReceived || 0) + ' heard' +
            ', errors ' + (st.errors || 0) +
            ', message p95 ' + (st.msgP95Ms || 0) + ' ms.</p>';
          if (st.voiceKind)
            lines += '<p class="panel-note">Voice: ' +
              esc(st.voiceKind) + '.</p>';
        }
        box.innerHTML = lines +
          '<label>Users <input id="lt-users" type="number" min="1" ' +
          'max="30000" value="' + esc(keep['lt-users'] || '100') +
          '"></label>' +
          '<label>Seconds <input id="lt-duration" type="number" ' +
          'min="5" max="3600" value="' +
          esc(keep['lt-duration'] || '60') + '"></label>' +
          '<label>Voice users at once <input id="lt-voice" ' +
          'type="number" min="0" max="2000" value="' +
          esc(keep['lt-voice'] || '24') + '"></label>' +
          '<p class="panel-note">Test users sign up, log in, join ' +
          'general, type, message, react, DM and talk in voice. ' +
          'They stay until you clean up. Ramp 100, then 1000, ' +
          '5000, then 30000.</p>' +
          '<div class="modal-actions" style="justify-content:flex-start">' +
          '<button type="button" class="btn-primary" id="lt-start"' +
          ((running || building) ? ' disabled' : '') +
          '>Start load test</button>' +
          '<button type="button" class="btn-secondary" id="lt-stop"' +
          ((running || building) ? '' : ' disabled') +
          '>Stop</button>' +
          '<button type="button" class="btn-secondary" id="lt-clean">' +
          'Clean up test users</button></div>';
        if (focused) {
          var focusEl = box.querySelector('#' + focused);
          if (focusEl) focusEl.focus();
        }
        box.querySelector('#lt-start').onclick = async function () {
          var users = Number(box.querySelector('#lt-users').value);
          var duration = Number(box.querySelector('#lt-duration').value);
          var voice = Number(box.querySelector('#lt-voice').value);
          var confirmBig = false;
          if (users > 1000) {
            confirmBig = window.confirm('Start a load test with ' +
              users + ' real test users? They will sign up, message ' +
              'and talk on this server.');
            if (!confirmBig) return;
          }
          try {
            var data2 = await H.api('/api/admin/loadtest/start', {
              method: 'POST',
              body: { users: users, duration: duration, voice: voice,
                confirm: confirmBig }
            });
            H.toast(data2.building ? 'Building load test'
              : 'Load test started');
            draw(data2);
            poll();
          } catch (err) { H.toast(err.message); }
        };
        box.querySelector('#lt-stop').onclick = async function () {
          try {
            await H.api('/api/admin/loadtest/stop',
              { method: 'POST', body: {} });
            H.toast('Stopping load test');
            poll();
          } catch (err) { H.toast(err.message); }
        };
        box.querySelector('#lt-clean').onclick = async function () {
          if (!window.confirm('Delete all load test users and ' +
              'their messages?')) return;
          try {
            var data3 = await H.api('/api/admin/loadtest/cleanup',
              { method: 'POST', body: {} });
            H.toast('Cleaned up ' + data3.users + ' test users');
            poll();
          } catch (err) { H.toast(err.message); }
        };
      }
      function poll() {
        H.api('/api/admin/loadtest').then(function (data) {
          draw(data);
          if (timer) clearInterval(timer);
          if (data.running || data.building)
            timer = setInterval(poll, 2000);
        }).catch(function (err) {
          box.innerHTML = '<p class="panel-note">' +
            esc(err.message) + '</p>';
        });
      }
      poll();
    })();

    crudSection(body, 'admin-wordfilter', 'Word filter', '/api/admin/wordfilter',
      ['words', 'wordfilter', 'items'],
      [{ name: 'word', label: 'Word', placeholder: 'Word to block' }],
      function (item) { return typeof item === 'string' ? item : item.word || ''; });
    crudSection(body, 'admin-commands', 'Commands', '/api/commands',
      ['commands', 'items'],
      [{ name: 'name', label: 'Command name', placeholder: 'hello' },
       { name: 'response', label: 'Response', placeholder: 'Hello there' }],
      function (item) { return '/' + item.name + ' - ' + item.response; });
    crudSection(body, 'admin-autoreplies', 'Auto replies', '/api/autoreplies',
      ['autoreplies', 'autoReplies', 'items'],
      [{ name: 'keyword', label: 'Keyword', placeholder: 'Keyword' },
       { name: 'response', label: 'Response', placeholder: 'Reply text' }],
      function (item) { return item.keyword + ' - ' + item.response; });

    H.api('/api/workspace').then(function (data) {
      var ws = data.workspace || data;
      state.workspace = ws;
      body.querySelector('#ws-name').value = ws.name || '';
      body.querySelector('#ws-icon').value = ws.icon || '';
      body.querySelector('#ws-welcome').value =
        ws.welcomeMessage || ws.welcome || '';
      body.querySelector('#ws-invite-only').checked = !!ws.inviteOnly;
    }).catch(function () {});
    body.querySelector('#ws-save').onclick = async function () {
      try {
        var data = await H.api('/api/workspace', { method: 'PATCH', body: {
          name: body.querySelector('#ws-name').value.trim(),
          icon: body.querySelector('#ws-icon').value.trim(),
          welcomeMessage: body.querySelector('#ws-welcome').value.trim(),
          inviteOnly: body.querySelector('#ws-invite-only').checked
        } });
        state.workspace = data.workspace || data;
        H.renderSidebar();
        H.toast('Workspace saved');
      } catch (err) { H.toast(err.message); }
    };
    var backupBtn = body.querySelector('#admin-backup');
    if (backupBtn) backupBtn.onclick = function () {
      H.downloadFrom('/api/admin/backup', 'hacko-backup.json')
        .catch(function (err) { H.toast(err.message); });
    };
    body.querySelector('#admin-invites').onclick = function () {
      H.openInvites(state.roomKind === 'channel' ? state.room : null);
    };
    body.querySelector('#admin-audit').onclick = function () {
      H.closeOverlays();
      H.openView('audit');
    };
  }

  var RENDER = {
    profile: renderProfile,
    appearance: renderAppearance,
    accessibility: renderAccessibility,
    notifications: renderNotifications,
    blocked: renderBlocked,
    security: renderSecurity,
    emoji: renderEmoji,
    admin: renderAdmin
  };
})(window.Hacko);
