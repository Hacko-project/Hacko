'use strict';
(function (H) {
  var state = H.state;
  var $ = H.$;

  H.THEMES = [
    ['light', 'Light'], ['dark', 'Dark'], ['black', 'Black'],
    ['contrast', 'High contrast'], ['paper', 'Paper'], ['sand', 'Sand'],
    ['ocean', 'Ocean'], ['mint', 'Mint'], ['rose', 'Rose'],
    ['midnight', 'Midnight'], ['forest', 'Forest'], ['plum', 'Plum'],
    ['slate', 'Slate'], ['sunset', 'Sunset']
  ];
  H.themeValid = function (theme) {
    return H.THEMES.some(function (t) { return t[0] === theme; });
  };
  function themeKey() {
    var id = state.me && state.me.id;
    return id ? 'hacko-theme-' + id : 'hacko-theme';
  }
  H.applyTheme = function (theme, save, sync) {
    if (!H.themeValid(theme)) theme = 'light';
    document.documentElement.dataset.theme = theme;
    if (save !== false) {
      try {
        localStorage.setItem(themeKey(), theme);
        localStorage.setItem('hacko-theme', theme);
      } catch (e) {}
      // Cookie copy for the server-rendered SSO page, which cannot
      // read localStorage.
      try {
        document.cookie = 'hacko_theme=' + theme +
          '; Path=/; SameSite=Lax; Max-Age=31536000';
      } catch (e) {}
      // Save on the account so the theme follows the user to other
      // devices. localStorage above is just the instant cache.
      if (sync !== false && state.me && H.api) {
        state.me.theme = theme;
        H.api('/api/profile', { method: 'PATCH', body: { theme: theme } })
          .catch(function () {});
      }
    }
    var l = $('theme-light'), d = $('theme-dark'), b = $('theme-btn');
    if (l) l.classList.toggle('active', theme === 'light');
    if (d) d.classList.toggle('active', theme === 'dark');
    if (b) b.innerHTML = theme === 'light' ? '&#9789;' : '&#9728;';
    document.querySelectorAll('.theme-choice').forEach(function (el) {
      el.classList.toggle('active', el.dataset.themeChoice === theme);
      el.setAttribute('aria-pressed', el.dataset.themeChoice === theme ? 'true' : 'false');
    });
    var sel = document.querySelector('#set-theme');
    if (sel) sel.value = theme;
  };
  H.initAccountTheme = function () {
    // The account copy wins, so a theme picked on another device
    // applies here on login. Refresh the local cache from it.
    if (state.me && H.themeValid(state.me.theme)) {
      H.applyTheme(state.me.theme, true, false);
      return;
    }
    try {
      var t = localStorage.getItem(themeKey());
      if (t && H.themeValid(t)) H.applyTheme(t, false);
    } catch (e) {}
  };
  function initTheme() {
    var theme = 'light';
    try {
      theme = localStorage.getItem('hacko-theme') ||
        (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    } catch (e) {}
    H.applyTheme(H.themeValid(theme) ? theme : 'light', false);
    if (H.applyAppearance) H.applyAppearance();
  }
  function toggleTheme() {
    var cur = document.documentElement.dataset.theme;
    H.applyTheme(cur === 'light' || cur === 'paper' || cur === 'sand' ||
      cur === 'ocean' || cur === 'mint' || cur === 'rose' ? 'dark' : 'light');
  }

  // Heavy app files load after login, in the old script order.
  // Bump the version with the links in index.html and sw.js.
  var ASSET_V = '15';
  var HEAVY = ['render', 'messages', 'composer', 'modals', 'search',
    'panels', 'settings', 'call', 'slack', 'memory'];
  var heavyPromise = null;
  var appWired = false;
  function loadHeavy() {
    if (heavyPromise) return heavyPromise;
    heavyPromise = HEAVY.reduce(function (chain, name) {
      return chain.then(function () {
        return new Promise(function (resolve, reject) {
          var el = document.createElement('script');
          el.src = '/js/' + name + '.js?v=' + ASSET_V;
          el.onload = resolve;
          el.onerror = function () { reject(new Error(name)); };
          document.body.appendChild(el);
        });
      });
    }, Promise.resolve()).catch(function (err) {
      heavyPromise = null;
      throw err;
    });
    return heavyPromise;
  }
  H.loadHeavy = loadHeavy;

  H.showApp = async function () {
    try {
      await loadHeavy();
    } catch (e) {
      var errEl = $('auth-error');
      errEl.textContent = 'Could not load Hacko. Check your connection and try again.';
      errEl.classList.remove('hidden');
      $('app').classList.add('hidden');
      $('auth').classList.remove('hidden');
      return;
    }
    if (!appWired) { appWired = true; initApp(); }
    // Every login, not just the first: the saved account theme
    // applies even after an account switch.
    H.initAccountTheme();
    $('auth').classList.add('hidden');
    $('app').classList.remove('hidden');
    H.renderProfile();
    H.renderSidebar();
    var orgId = H.currentOrgId();
    var inOrg = function (c) {
      return (c.orgId || 'org_default') === orgId;
    };
    var general = state.channels.find(function (c) {
      return c.name === 'general' && H.isJoined(c) && inOrg(c);
    }) || state.channels.find(function (c) {
      return H.isJoined(c) && !c.archived && inOrg(c);
    }) || state.channels.find(function (c) {
      return H.isJoined(c) && inOrg(c);
    });
    if (general) H.openRoom(general.id, 'channel');
    else H.renderHeader();
    H.connectEvents();
    if (H.onShowApp) H.onShowApp();
    H.maybeJoinOrgFromUrl();
  };
  H.showAuth = function () {
    $('app').classList.add('hidden');
    $('auth').classList.remove('hidden');
    if (H.setAuthMoreOpen) H.setAuthMoreOpen(false);
    $('auth-username').focus();
    loadOidc();
    try {
      var q = new URLSearchParams(location.search);
      var authErr = q.get('oidc_error') || q.get('auth_error');
      if (authErr) {
        var el = $('auth-error');
        el.textContent = authErr;
        el.classList.remove('hidden');
      }
    } catch (e) {}
  };
  var oidcStartUrl = '/api/auth/oidc/start';
  function loadOidc() {
    var btn = $('oidc-btn');
    if (!btn) return;
    H.api('/api/auth/oidc/config').then(function (data) {
      var cfg = (data && data.oidc) || data || {};
      var enabled = !!(cfg.enabled || cfg.oidcEnabled);
      btn.classList.toggle('hidden', !enabled);
      if (!enabled) return;
      var label = cfg.label || cfg.providerName || cfg.provider || cfg.name ||
        (cfg.mode === 'builtin' ? 'Hacko SSO' : 'SSO');
      btn.textContent = 'Sign in with ' + label;
      oidcStartUrl = cfg.startUrl || cfg.start || '/api/auth/oidc/start';
    }).catch(function () {
      // No OIDC on this server. Password login still works.
      btn.classList.add('hidden');
    });
  }
  H.loadOidc = loadOidc;

  // Invite links are /invite/<code> (or /?invite=<code>). The code is
  // read here so a logged-out person lands on signup with it filled in.
  H.inviteCodeFromUrl = function () {
    try {
      var match = location.pathname.match(
        /^\/invite\/([A-Za-z0-9_-]{8,200})\/?$/);
      if (match) return match[1];
      return new URLSearchParams(location.search).get('invite') || '';
    } catch (e) { return ''; }
  };

  // ---- Orgs ----
  // Org buttons go in the rail, built here so index.html stays as is.
  // Plain black, white and grey through the rail-btn class.
  H.switchOrg = function (id) {
    H.setCurrentOrg(id);
    H.renderOrgs();
    H.renderSidebar();
    var channel = state.channels.find(function (c) {
      return (c.orgId || 'org_default') === id && H.isJoined(c) &&
        !c.archived;
    }) || state.channels.find(function (c) {
      return (c.orgId || 'org_default') === id && H.isJoined(c);
    });
    if (channel) H.openRoom(channel.id, 'channel');
    else {
      state.room = null;
      state.roomKind = 'channel';
      H.renderHeader();
      var box = $('messages');
      if (box) {
        box.innerHTML = H.emptyHtml
          ? H.emptyHtml('No channels yet', 'Create a channel in this org.')
          : '';
      }
    }
    H.closeSidebarMobile();
  };
  H.renderOrgs = function () {
    var rail = document.querySelector('.rail');
    if (!rail || !state.me) return;
    var old = $('org-rail');
    if (old) old.remove();
    var wrap = document.createElement('div');
    wrap.id = 'org-rail';
    wrap.style.display = 'contents';
    (state.orgs || []).forEach(function (org) {
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'rail-btn' +
        (H.currentOrgId() === org.id ? ' active' : '');
      btn.textContent = String(org.name || '?').trim().charAt(0)
        .toUpperCase() || '?';
      btn.title = org.name;
      btn.setAttribute('aria-label', org.name);
      btn.dataset.orgId = org.id;
      btn.onclick = function () { H.switchOrg(org.id); };
      btn.ondblclick = function () { H.openOrgs(org.id); };
      wrap.appendChild(btn);
    });
    var add = document.createElement('button');
    add.type = 'button';
    add.className = 'rail-btn';
    add.id = 'org-add-btn';
    add.textContent = '+';
    add.title = 'Orgs';
    add.setAttribute('aria-label', 'Orgs');
    add.onclick = function () { H.openOrgs(); };
    wrap.appendChild(add);
    var workspace = rail.querySelector('.rail-workspace');
    if (workspace && workspace.nextSibling) {
      rail.insertBefore(wrap, workspace.nextSibling);
    } else {
      rail.insertBefore(wrap, rail.firstChild);
    }
  };

  var orgModalSelected = null;
  function orgError(err) {
    var el = $('org-error');
    if (el) {
      el.textContent = (err && err.message) || String(err);
      el.classList.remove('hidden');
    } else H.toast((err && err.message) || String(err));
  }
  function copyText(text, done) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(function () {
        window.prompt('Copy this link', text);
      });
    } else {
      window.prompt('Copy this link', text);
    }
  }
  async function orgRefresh(selectedId) {
    await H.refreshState();
    if (selectedId !== undefined) orgModalSelected = selectedId;
    if ($('org-modal') && !$('org-modal').classList.contains('hidden')) {
      await drawOrgs();
    }
  }
  H.openOrgs = async function (selectedId) {
    if (selectedId) orgModalSelected = selectedId;
    var modal = $('org-modal');
    if (!modal) {
      modal = document.createElement('div');
      modal.id = 'org-modal';
      modal.className = 'overlay hidden';
      modal.setAttribute('role', 'dialog');
      modal.setAttribute('aria-modal', 'true');
      modal.innerHTML = '<div class="modal-card">' +
        '<div class="modal-head"><h2>Orgs</h2>' +
        '<button class="icon-btn modal-close" id="org-close" ' +
        'title="Close" type="button">&times;</button></div>' +
        '<div id="org-body"><p class="modal-sub">Loading...</p></div>' +
        '<p id="org-error" class="error hidden"></p></div>';
      document.body.appendChild(modal);
      if (H.OVERLAYS && H.OVERLAYS.indexOf('org-modal') < 0) {
        H.OVERLAYS.push('org-modal');
      }
      $('org-close').onclick = function () { H.closeOverlays(); };
      modal.addEventListener('click', function (e) {
        if (e.target === modal) H.closeOverlays();
      });
    }
    if (H.openOverlay) H.openOverlay('org-modal');
    else modal.classList.remove('hidden');
    try { await drawOrgs(); } catch (err) { orgError(err); }
  };
  async function drawOrgs() {
    var data = await H.api('/api/orgs');
    if (data.orgs) state.orgs = data.orgs;
    var open = data.open || [];
    var esc = H.esc;
    var guest = state.me && state.me.role === 'guest';
    var html = '';
    html += '<div class="field-label">Your orgs</div>';
    html += '<ul class="people-list">' + (state.orgs || []).map(
      function (org) {
        var bits = [(org.memberCount || 0) + ' people',
          org.inviteOnly ? 'invite only' : 'open'];
        if (org.default) bits.push('default');
        if (org.isOwner) bits.push('owner');
        return '<li class="people-item"><span class="people-text">' +
          '<span class="people-name">' + esc(org.name) + '</span><br>' +
          '<span class="people-status">' + esc(bits.join(' - ')) +
          '</span></span>' +
          '<button type="button" class="btn-secondary small-btn" ' +
          'data-org-open="' + esc(org.id) + '">Open</button>' +
          '<button type="button" class="btn-secondary small-btn" ' +
          'data-org-members="' + esc(org.id) + '">Members</button>' +
          (org.code
            ? '<button type="button" class="btn-secondary small-btn" ' +
              'data-org-copy="' + esc(org.id) + '">Copy join link</button>'
            : '') +
          (!org.default && !org.isOwner
            ? '<button type="button" class="btn-secondary small-btn" ' +
              'data-org-leave="' + esc(org.id) + '">Leave</button>'
            : '') +
          '</li>';
      }).join('') + '</ul>';
    var selected = H.orgById(orgModalSelected);
    if (selected) {
      var canEdit = selected.isOwner ||
        (selected.default && H.isAdmin());
      html += '<div class="modal-section"><div class="field-label">' +
        esc(selected.name) + ' members</div>' +
        '<ul class="people-list" id="org-members">' +
        '<li class="search-empty">Loading...</li></ul>';
      if (canEdit) {
        html += '<label>Name <input id="org-rename" maxlength="60" ' +
          'value="' + esc(selected.name) + '"></label>';
        if (!selected.default) {
          html += '<label class="check-row">' +
            '<input type="checkbox" id="org-invite-only"' +
            (selected.inviteOnly ? ' checked' : '') +
            '> Invite only</label>';
        }
        html += '<div class="modal-actions">' +
          '<button type="button" class="btn-primary small-btn" ' +
          'id="org-save">Save</button></div>';
      }
      html += '</div>';
    }
    if (!guest) {
      html += '<div class="modal-section">' +
        '<div class="field-label">Create org</div>' +
        '<label>Name <input id="org-new-name" maxlength="60" ' +
        'placeholder="Org name"></label>' +
        '<label class="check-row"><input type="checkbox" ' +
        'id="org-new-invite-only"> Invite only</label>' +
        '<div class="modal-actions">' +
        '<button type="button" class="btn-primary small-btn" ' +
        'id="org-create">Create org</button></div></div>';
      html += '<div class="modal-section">' +
        '<div class="field-label">Join an open org</div>';
      if (open.length) {
        html += '<ul class="people-list">' + open.map(function (org) {
          return '<li class="people-item"><span class="people-text">' +
            '<span class="people-name">' + esc(org.name) + '</span><br>' +
            '<span class="people-status">' + (org.memberCount || 0) +
            ' people - open</span></span>' +
            '<button type="button" class="btn-primary small-btn" ' +
            'data-org-join="' + esc(org.id) + '">Join</button></li>';
        }).join('') + '</ul>';
      } else {
        html += '<p class="modal-sub">No open orgs to join.</p>';
      }
      html += '<label>Join code or link <input id="org-join-code" ' +
        'placeholder="Paste code or link"></label>' +
        '<div class="modal-actions">' +
        '<button type="button" class="btn-primary small-btn" ' +
        'id="org-join-code-btn">Join</button></div></div>';
    }
    $('org-body').innerHTML = html;
    var errEl = $('org-error');
    if (errEl) errEl.classList.add('hidden');
    var body = $('org-body');
    body.querySelectorAll('[data-org-open]').forEach(function (btn) {
      btn.onclick = function () {
        H.closeOverlays();
        H.switchOrg(btn.dataset.orgOpen);
      };
    });
    body.querySelectorAll('[data-org-members]').forEach(function (btn) {
      btn.onclick = function () {
        orgModalSelected = btn.dataset.orgMembers;
        drawOrgs().catch(orgError);
      };
    });
    body.querySelectorAll('[data-org-copy]').forEach(function (btn) {
      btn.onclick = function () {
        var org = H.orgById(btn.dataset.orgCopy);
        if (!org || !org.code) return;
        copyText(location.origin + '/join/' + org.code, function () {
          H.toast('Join link copied');
        });
      };
    });
    body.querySelectorAll('[data-org-leave]').forEach(function (btn) {
      btn.onclick = async function () {
        var org = H.orgById(btn.dataset.orgLeave);
        if (!window.confirm('Leave ' + (org ? org.name : 'this org') +
            '?')) return;
        try {
          await H.api('/api/orgs/' +
            encodeURIComponent(btn.dataset.orgLeave) + '/leave',
            { method: 'POST', body: {} });
          if (H.currentOrgId() === btn.dataset.orgLeave) {
            H.setCurrentOrg('org_default');
          }
          H.toast('Left org');
          await orgRefresh(null);
          H.switchOrg(H.currentOrgId());
        } catch (err) { orgError(err); }
      };
    });
    body.querySelectorAll('[data-org-join]').forEach(function (btn) {
      btn.onclick = async function () {
        try {
          var joined = await H.api('/api/orgs/join', {
            method: 'POST', body: { orgId: btn.dataset.orgJoin }
          });
          H.toast('Joined ' + joined.org.name);
          await orgRefresh(joined.org.id);
          H.setCurrentOrg(joined.org.id);
          H.renderOrgs();
          H.renderSidebar();
        } catch (err) { orgError(err); }
      };
    });
    var createBtn = $('org-create');
    if (createBtn) {
      createBtn.onclick = async function () {
        try {
          var made = await H.api('/api/orgs', {
            method: 'POST',
            body: {
              name: $('org-new-name').value,
              inviteOnly: $('org-new-invite-only').checked
            }
          });
          H.toast('Org created');
          await orgRefresh(made.org.id);
          H.closeOverlays();
          H.switchOrg(made.org.id);
        } catch (err) { orgError(err); }
      };
    }
    var joinCodeBtn = $('org-join-code-btn');
    if (joinCodeBtn) {
      joinCodeBtn.onclick = async function () {
        var raw = $('org-join-code').value.trim();
        var match = raw.match(/\/join\/([A-Za-z0-9_-]{8,200})/);
        var code = match ? match[1] : raw;
        try {
          var joined = await H.api('/api/orgs/join', {
            method: 'POST', body: { code: code }
          });
          H.toast('Joined ' + joined.org.name);
          await orgRefresh(joined.org.id);
          H.closeOverlays();
          H.switchOrg(joined.org.id);
        } catch (err) { orgError(err); }
      };
    }
    var saveBtn = $('org-save');
    if (saveBtn && selected) {
      saveBtn.onclick = async function () {
        try {
          var patch = { name: $('org-rename').value };
          var toggle = $('org-invite-only');
          if (toggle) patch.inviteOnly = toggle.checked;
          await H.api('/api/orgs/' + encodeURIComponent(selected.id), {
            method: 'PATCH', body: patch
          });
          H.toast('Org saved');
          await orgRefresh(selected.id);
        } catch (err) { orgError(err); }
      };
    }
    if (selected) {
      try {
        var memberData = await H.api('/api/orgs/' +
          encodeURIComponent(selected.id) + '/members');
        var list = $('org-members');
        if (!list) return;
        var canRemove = selected.isOwner && !selected.default;
        list.innerHTML = (memberData.members || []).map(function (user) {
          return '<li class="people-item">' +
            H.avatarHtml(user.displayName, true, user, user.id) +
            '<span class="people-text"><span class="people-name">' +
            esc(user.displayName) + (user.isOwner ? ' (owner)' : '') +
            '</span><br><span class="people-status">@' +
            esc(user.username) + '</span></span>' +
            (canRemove && !user.isOwner
              ? '<button type="button" class="btn-secondary small-btn" ' +
                'data-org-remove="' + esc(user.id) + '">Remove</button>'
              : '') + '</li>';
        }).join('') || '<li class="search-empty">No members.</li>';
        list.querySelectorAll('[data-org-remove]').forEach(function (btn) {
          btn.onclick = async function () {
            if (!window.confirm('Remove this person from the org?')) {
              return;
            }
            try {
              await H.api('/api/orgs/' +
                encodeURIComponent(selected.id) + '/remove', {
                method: 'POST', body: { userId: btn.dataset.orgRemove }
              });
              H.toast('Removed from org');
              await orgRefresh(selected.id);
            } catch (err) { orgError(err); }
          };
        });
      } catch (err) {
        var listEl = $('org-members');
        if (listEl) {
          listEl.innerHTML = '<li class="search-empty">' +
            esc(err.message) + '</li>';
        }
      }
    }
  }

  // Org join links are /join/<code>. Signed in, join straight away and
  // clear the code from the URL. Signed out, the code waits in
  // sessionStorage until login or signup finishes.
  H.joinCodeFromUrl = function () {
    try {
      var match = location.pathname.match(
        /^\/join\/([A-Za-z0-9_-]{8,200})\/?$/);
      return match ? match[1] : '';
    } catch (e) { return ''; }
  };
  var joinAttempted = '';
  H.maybeJoinOrgFromUrl = async function () {
    if (!state.me) return;
    var code = H.joinCodeFromUrl();
    if (!code) {
      try { code = sessionStorage.getItem('hacko-join-code') || ''; }
      catch (e) {}
    }
    if (!code) return;
    var key = state.me.id + ':' + code;
    if (joinAttempted === key) return;
    joinAttempted = key;
    try { sessionStorage.removeItem('hacko-join-code'); } catch (e) {}
    try {
      var data = await H.api('/api/orgs/join', {
        method: 'POST', body: { code: code }
      });
      try { history.replaceState(null, '', '/'); } catch (e) {}
      await H.refreshState();
      H.toast('Joined ' + data.org.name);
      H.switchOrg(data.org.id);
    } catch (err) {
      try { history.replaceState(null, '', '/'); } catch (e) {}
      H.toast(err.message);
    }
  };

  function setAuthMode(mode) {
    state.authMode = mode;
    var signup = mode === 'signup';
    $('auth-title').textContent = signup ? 'Create account' : 'Log in to Hacko';
    $('remember-row').classList.toggle('hidden', signup);
    $('auth-more-btn').classList.toggle('hidden', signup);
    if (signup) {
      $('oidc-btn').classList.add('hidden');
      if (H.setAuthMoreOpen) H.setAuthMoreOpen(false);
    } else {
      loadOidc();
    }
    $('auth-submit').textContent = signup ? 'Create account' : 'Log in';
    $('auth-password').autocomplete = signup ? 'new-password' : 'current-password';
    $('display-name-row').classList.toggle('hidden', !signup);
    var inviteRow = $('invite-code-row');
    if (inviteRow) inviteRow.classList.toggle('hidden', !signup);
    $('auth-switch-text').textContent = signup ? 'Already have an account?' : 'No account?';
    $('auth-switch-link').textContent = signup ? 'Log in' : 'Sign up';
    $('auth-error').classList.add('hidden');
    $('username-error').classList.add('hidden');
    $('password-error').classList.add('hidden');
    if (signup) $('totp-row').classList.add('hidden');
  }
  function validateAuth() {
    var username = $('auth-username').value.trim().toLowerCase();
    var password = $('auth-password').value;
    var ok = true;
    var usernameError = $('username-error');
    if (!/^[a-z0-9_.-]{2,24}$/.test(username)) {
      usernameError.textContent = 'Use 2 to 24 letters, numbers, dots, dashes or underscores.';
      usernameError.classList.remove('hidden');
      ok = false;
    } else usernameError.classList.add('hidden');
    var passwordError = $('password-error');
    if (password.length < 8) {
      passwordError.textContent = 'Password must be at least 8 characters.';
      passwordError.classList.remove('hidden');
      ok = false;
    } else passwordError.classList.add('hidden');
    return ok;
  }

  // On logout, drop this account's offline queue and local drafts,
  // shared text and recent rooms so the next login on this device
  // cannot see or send them. Theme and device settings stay.
  H.clearLocalAccountData = function () {
    ['hacko-drafts', 'hacko-shared-text', 'hacko-recent'].forEach(function (key) {
      try { localStorage.removeItem(key); } catch (e) {}
    });
    state.drafts = {};
    try {
      if ('serviceWorker' in navigator) {
        var msg = { type: 'hacko-clear-queue' };
        if (navigator.serviceWorker.controller) {
          navigator.serviceWorker.controller.postMessage(msg);
        }
        if (navigator.serviceWorker.ready) {
          navigator.serviceWorker.ready.then(function (reg) {
            var worker = reg.active || reg.waiting || reg.installing;
            if (worker && worker !== navigator.serviceWorker.controller) {
              worker.postMessage(msg);
            }
          }).catch(function () {});
        }
      }
    } catch (e) {}
    // Also clear IndexedDB directly, in case no worker is controlling.
    try {
      var req = indexedDB.open('hacko-offline');
      req.onsuccess = function () {
        var db = req.result;
        try {
          var stores = [];
          if (db.objectStoreNames.contains('queue')) stores.push('queue');
          if (db.objectStoreNames.contains('meta')) stores.push('meta');
          if (!stores.length) { db.close(); return; }
          var tx = db.transaction(stores, 'readwrite');
          if (stores.indexOf('queue') >= 0) tx.objectStore('queue').clear();
          if (stores.indexOf('meta') >= 0) tx.objectStore('meta').delete('accountId');
          tx.oncomplete = tx.onerror = function () { db.close(); };
        } catch (e) { db.close(); }
      };
    } catch (e) {}
  };

  function initApp() {
    H.initAccountTheme();
    if (H.applyAppearance) H.applyAppearance();
    H.buildEmojiPicker();
    var isMac = /Mac|iPhone|iPad/.test(navigator.platform || '');
    $('search-kbd').textContent = isMac ? 'Cmd K' : 'Ctrl K';
    $('shortcut-search').textContent = isMac ? 'Cmd K' : 'Ctrl K';

    ['channels', 'dms'].forEach(function (section) {
      var collapsed = false;
      try { collapsed = localStorage.getItem('hacko-collapse-' + section) === '1'; } catch (e) {}
      $(section + '-section').classList.toggle('collapsed', collapsed);
      $(section + '-toggle').addEventListener('click', function () {
        var el = $(section + '-section');
        el.classList.toggle('collapsed');
        try {
          localStorage.setItem('hacko-collapse-' + section,
            el.classList.contains('collapsed') ? '1' : '0');
        } catch (e) {}
      });
    });
    var filterTimer = null;
    $('sidebar-filter').addEventListener('input', function () {
      clearTimeout(filterTimer);
      filterTimer = setTimeout(H.renderSidebar, 80);
    });

    $('logout-btn').addEventListener('click', async function () {
      H.clearLocalAccountData();
      try { await H.api('/api/logout', { method: 'POST', body: {} }); } catch (e) {}
      if (H.disconnectEvents) H.disconnectEvents();
      else if (state.events) state.events.close();
      state.me = null;
      state.orgs = [];
      state.currentOrg = 'org_default';
      var orgRail = $('org-rail');
      if (orgRail) orgRail.remove();
      state.room = null;
      H.closeOverlays();
      H.showAuth();
    });

    $('add-channel-btn').addEventListener('click', H.openCreateChannel);
    $('add-dm-btn').addEventListener('click', function () {
      H.openOverlay('dm-modal');
      $('dm-filter').value = '';
      H.renderPeopleList();
      setTimeout(function () { $('dm-filter').focus(); }, 30);
    });
    var dmTimer = null;
    $('dm-filter').addEventListener('input', function () {
      clearTimeout(dmTimer);
      dmTimer = setTimeout(H.renderPeopleList, 80);
    });
    $('profile-btn').addEventListener('click', H.openProfile);
    if ($('settings-btn') && H.openSettings) {
      $('settings-btn').addEventListener('click', function () { H.openSettings(); });
    }
    if ($('profile-open-settings') && H.openSettings) {
      $('profile-open-settings').addEventListener('click', function () { H.openSettings(); });
    }
    if (H.wirePanels) H.wirePanels();
    if (H.wireCall) H.wireCall();
    $('rail-me').addEventListener('click', H.openProfile);
    $('topbar-avatar').addEventListener('click', H.openProfile);
    $('theme-btn').addEventListener('click', toggleTheme);
    $('theme-light').addEventListener('click', function () { H.applyTheme('light'); });
    $('theme-dark').addEventListener('click', function () { H.applyTheme('dark'); });

    $('pins-btn').addEventListener('click', H.togglePins);
    $('pins-close').addEventListener('click', function () {
      state.pinsOpen = false;
      $('pins-panel').classList.add('hidden');
    });
    $('members-btn').addEventListener('click', function () {
      if (state.roomKind === 'channel') H.openMembers();
      else if (state.dmUser) H.openUserProfile(state.dmUser.id);
    });
    $('channel-settings-btn').addEventListener('click', H.openChannelSettings);

    H.wireModals();
    $('open-search').addEventListener('click', H.openSearch);
    $('menu-btn').addEventListener('click', function () {
      $('sidebar').classList.add('open');
      $('sidebar-backdrop').classList.remove('hidden');
    });
    $('sidebar-close').addEventListener('click', H.closeSidebarMobile);
    $('sidebar-backdrop').addEventListener('click', H.closeSidebarMobile);
    $('thread-close').addEventListener('click', H.closeThread);
    $('messages').addEventListener('click', function (e) { H.handleMessageAction(e, false); });
    $('thread-messages').addEventListener('click', function (e) { H.handleMessageAction(e, true); });
    $('messages').addEventListener('scroll', function () {
      if (H.isNearBottom($('messages'))) $('jump-bottom').classList.add('hidden');
    });
    $('jump-bottom').addEventListener('click', function () {
      H.scrollToBottom($('messages'), true);
      $('jump-bottom').classList.add('hidden');
    });

    document.querySelectorAll('[data-format]').forEach(function (button) {
      button.addEventListener('click', function () {
        H.applyFormat($('composer-input'), button.dataset.format);
      });
    });
    document.querySelectorAll('[data-thread-format]').forEach(function (button) {
      button.addEventListener('click', function () {
        H.applyFormat($('thread-input'), button.dataset.threadFormat);
      });
    });
    $('emoji-btn').addEventListener('click', function (e) {
      e.stopPropagation();
      H.showEmojiPicker(e.currentTarget, $('composer-input'), null);
    });
    $('thread-emoji-btn').addEventListener('click', function (e) {
      e.stopPropagation();
      H.showEmojiPicker(e.currentTarget, $('thread-input'), null);
    });
    document.addEventListener('click', function (e) {
      if (!e.target.closest('#emoji-picker')) H.hideEmojiPicker();
    });
    document.addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (state.me) H.openSearch();
      }
      if (e.key === 'Escape') {
        var anyOverlay = H.OVERLAYS.some(function (id) {
          return !$(id).classList.contains('hidden');
        });
        if (anyOverlay) H.closeOverlays();
        else if (state.pinsOpen) {
          state.pinsOpen = false;
          $('pins-panel').classList.add('hidden');
        } else if (state.threadParent) H.closeThread();
        else H.closeSidebarMobile();
      }
    });

    H.wireComposer('composer', 'composer-input', 'send-btn', function () { return null; });
    H.wireComposer('thread-composer', 'thread-input', 'thread-send-btn',
      function () { return state.threadParent; });
    H.wireComposerExtras();
    H.wireSearch();
  }

  function init() {
    initTheme();
    if ($('oidc-btn')) {
      $('oidc-btn').addEventListener('click', function () {
        location.href = oidcStartUrl;
      });
    }
    loadOidc();
    $('auth-switch-link').addEventListener('click', function (e) {
      e.preventDefault();
      setAuthMode(state.authMode === 'login' ? 'signup' : 'login');
    });
    $('show-password').addEventListener('click', function () {
      var input = $('auth-password');
      var showing = input.type === 'text';
      input.type = showing ? 'password' : 'text';
      $('show-password').textContent = showing ? 'Show' : 'Hide';
      input.focus();
    });
    $('auth-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      if (!validateAuth()) return;
      var submit = $('auth-submit');
      submit.disabled = true;
      submit.textContent = state.authMode === 'signup' ? 'Creating account...' : 'Logging in...';
      try {
        var authBody = {
          username: $('auth-username').value,
          password: $('auth-password').value,
          displayName: $('auth-display').value
        };
        if (!$('totp-row').classList.contains('hidden') && $('auth-totp').value.trim()) {
          authBody.totp = $('auth-totp').value.trim();
        }
        if (state.authMode === 'signup' && $('auth-invite') &&
            $('auth-invite').value.trim()) {
          authBody.inviteCode = $('auth-invite').value.trim();
        }
        var data = await H.api(state.authMode === 'signup' ? '/api/signup' : '/api/login', {
          method: 'POST', body: authBody
        });
        H.applyState(data);
        // Signup already used the invite. Clear it from the URL so the
        // app does not try to join with the same code again.
        if (state.authMode === 'signup' && H.inviteCodeFromUrl()) {
          try { history.replaceState(null, '', '/'); } catch (e) {}
        }
        await H.showApp();
        H.toast('Welcome, ' + state.me.displayName);
      } catch (err) {
        var el = $('auth-error');
        el.textContent = err.message;
        el.classList.remove('hidden');
        if (/2fa|totp|two.factor|authenticator|verification code/i.test(err.message)) {
          $('totp-row').classList.remove('hidden');
          $('auth-totp').focus();
        }
        if (/invite/i.test(err.message) && $('auth-invite')) {
          setAuthMode('signup');
          $('auth-error').textContent = err.message;
          $('auth-error').classList.remove('hidden');
          $('auth-invite').focus();
        }
      } finally {
        submit.disabled = false;
        submit.textContent = state.authMode === 'signup' ? 'Create account' : 'Log in';
      }
    });

    var urlJoin = H.joinCodeFromUrl();
    if (urlJoin) {
      try { sessionStorage.setItem('hacko-join-code', urlJoin); }
      catch (e) {}
      var joinNote = $('invite-note');
      if (joinNote) {
        joinNote.textContent = 'Create your account or log in, ' +
          'then you will join the org.';
        joinNote.classList.remove('hidden');
      }
      setAuthMode('signup');
      if (joinNote) joinNote.classList.remove('hidden');
    }
    var urlInvite = H.inviteCodeFromUrl();
    if (urlInvite && $('auth-invite')) {
      $('auth-invite').value = urlInvite;
      var note = $('invite-note');
      if (note) {
        note.textContent = 'Invite code filled in from your link. ' +
          'Create your account to join.';
        note.classList.remove('hidden');
      }
      setAuthMode('signup');
    }
    H.api('/api/me')
      .then(function (data) { H.applyState(data); H.showApp(); })
      .catch(function () { H.showAuth(); });
  }

  init();
})(window.Hacko);
