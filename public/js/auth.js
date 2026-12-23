'use strict';
/* Login screen extras. Small on purpose: the heavy app files load
   after login. memory.js takes over these same controls in the app. */
(function (H) {
  var state = H.state;
  var $ = H.$;
  var esc = H.esc;

  function lsGet(key, fallback) {
    try {
      var v = localStorage.getItem(key);
      return v == null ? fallback : JSON.parse(v);
    } catch (e) { return fallback; }
  }
  function lsSet(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); } catch (e) {}
  }
  function fail(err) { H.toast((err && err.message) || String(err)); }
  function note(text) {
    var el = $('auth-alt-note');
    if (el) el.textContent = text;
  }
  // Only a 404 or 405 moves to the next route shape.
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
  function listFrom(data, keys) {
    if (Array.isArray(data)) return data;
    for (var i = 0; i < keys.length; i++) {
      if (Array.isArray(data && data[keys[i]])) return data[keys[i]];
    }
    return [];
  }

  // Device identity kept on this device. No secrets here.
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
  H.authDevice = function () {
    return { deviceId: deviceId, deviceName: deviceName, remember: rememberPref };
  };

  // Add remember and device fields to login and signup.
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
        remember: rememberPref, deviceId: deviceId, deviceName: name
      });
    }
    return rawApi(path, opts);
  };

  function finishLogin(data) {
    if (data && (data.me || data.users)) {
      H.applyState(data);
      if (H.showApp) H.showApp();
      else location.reload();
      if (H.closeOverlays) H.closeOverlays();
    } else location.reload();
  }

  // Recent accounts, only shown if there are any.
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
    finishLogin(data);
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
  var recentLoaded = false;
  async function drawRecentAccounts() {
    var wrap = $('recent-accounts-wrap');
    var box = $('recent-accounts');
    if (!wrap || !box) return;
    try {
      var data = await apiTry([
        ['/api/auth/accounts'], ['/api/accounts'], ['/api/auth/recent-accounts']
      ]);
      var accounts = listFrom(data, ['accounts', 'items', 'recent', 'users']);
      recentLoaded = true;
      if (!accounts.length) { wrap.classList.add('hidden'); return; }
      wrap.classList.remove('hidden');
      box.innerHTML = accounts.map(function (a) {
        var id = accountId(a);
        var current = state.me && id === state.me.id;
        return '<div class="mem-account">' +
          H.avatarHtml(accountLabel(a), true, a, '') +
          '<span class="mem-account-main"><b>' + esc(accountLabel(a)) + '</b>' +
          '<span>@' + esc(a.username || '') + (current ? ' - current' : '') +
          '</span></span>' +
          (current ? '' : '<button type="button" class="btn-primary small-btn" ' +
            'data-auth-switch="' + esc(id) + '">Switch</button>') +
          '<button type="button" class="mem-remove" data-auth-remove="' + esc(id) +
          '" title="Forget this account on this device">Forget</button></div>';
      }).join('');
      box.querySelectorAll('[data-auth-switch]').forEach(function (b) {
        b.onclick = async function () {
          b.disabled = true;
          try { await switchAccount(b.dataset.authSwitch); }
          catch (err) { fail(err); b.disabled = false; }
        };
      });
      box.querySelectorAll('[data-auth-remove]').forEach(function (b) {
        b.onclick = async function () {
          if (!window.confirm('Forget this account on this device?')) return;
          try {
            await removeAccount(b.dataset.authRemove);
            drawRecentAccounts();
          } catch (err) { fail(err); }
        };
      });
    } catch (e) {
      wrap.classList.add('hidden');
    }
  }
  H.drawRecentAccounts = drawRecentAccounts;

  // Passkey login.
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
    var out = { id: cred.id, rawId: bufferToB64url(cred.rawId),
      type: cred.type, response: {} };
    if (r.clientDataJSON) out.response.clientDataJSON = bufferToB64url(r.clientDataJSON);
    if (r.attestationObject) out.response.attestationObject = bufferToB64url(r.attestationObject);
    if (r.authenticatorData) out.response.authenticatorData = bufferToB64url(r.authenticatorData);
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
      credential: credentialJson(cred), response: credentialJson(cred)
    });
    if (options && (options.challengeId || options.id)) {
      verifyBody.challengeId = options.challengeId || options.id;
    }
    finishLogin(await apiTry([
      ['/api/auth/passkeys/login/verify', { method: 'POST', body: verifyBody }],
      ['/api/auth/passkey/login/verify', { method: 'POST', body: verifyBody }],
      ['/api/passkeys/login/verify', { method: 'POST', body: verifyBody }]
    ]));
  }

  // Magic links.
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
    finishLogin(data);
  }

  // Code login from another device.
  var qrTimer = null;
  function stopQrPoll() {
    if (qrTimer) { clearInterval(qrTimer); qrTimer = null; }
  }
  async function startQrLogin(area) {
    stopQrPoll();
    area.innerHTML = '<div class="mem-qr"><p class="mem-note">Starting...</p></div>';
    try {
      var body = { remember: rememberPref, deviceId: deviceId, deviceName: deviceName };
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
        '<p class="mem-note">On a logged in device, open Memory and more, ' +
        'then Approve a login, and enter this code.</p>' +
        '<div class="mem-qr-code">' + esc(code) + '</div>' +
        '<p class="mem-note">' + esc(approveUrl) + '</p>' +
        '<div class="mem-actions" style="justify-content:center">' +
        '<button type="button" class="btn-secondary small-btn" id="auth-qr-copy">Copy link</button>' +
        '<button type="button" class="btn-secondary small-btn" id="auth-qr-cancel">Cancel</button></div>' +
        '<p class="mem-note" id="auth-qr-status">Waiting for approval...</p></div>';
      area.querySelector('#auth-qr-copy').onclick = function () {
        if (H.copyText) H.copyText(approveUrl);
        else if (navigator.clipboard) navigator.clipboard.writeText(approveUrl);
      };
      area.querySelector('#auth-qr-cancel').onclick = function () {
        stopQrPoll();
        area.innerHTML = '';
      };
      var tries = 0;
      qrTimer = setInterval(async function () {
        tries++;
        var statusEl = area.querySelector('#auth-qr-status');
        if (tries > 120) {
          stopQrPoll();
          if (statusEl) statusEl.textContent = 'This code expired. Start again.';
          return;
        }
        try {
          var statusData = await apiTry([
            ['/api/auth/qr/status?id=' + encodeURIComponent(id) +
              '&code=' + encodeURIComponent(code)],
            ['/api/auth/qr/' + encodeURIComponent(id) + '/status'],
            ['/api/auth/qr/status', { method: 'POST', body: { id: id, code: code } }]
          ]);
          var status = String((statusData && (statusData.status ||
            (statusData.qr && statusData.qr.status))) || '').toLowerCase();
          if (status === 'approved' || status === 'ready' ||
              (statusData && statusData.approved)) {
            stopQrPoll();
            if (statusEl) statusEl.textContent = 'Approved. Logging in...';
            var claimBody = { id: id, code: code, claimToken: claimToken,
              token: claimToken, remember: rememberPref,
              deviceId: deviceId, deviceName: deviceName };
            finishLogin(await apiTry([
              ['/api/auth/qr/claim', { method: 'POST', body: claimBody }],
              ['/api/qr/claim', { method: 'POST', body: claimBody }]
            ]));
          } else if (status === 'denied' || status === 'rejected' ||
                     status === 'expired') {
            stopQrPoll();
            if (statusEl) {
              statusEl.textContent = status === 'expired'
                ? 'This code expired. Start again.' : 'That login was denied.';
            }
          }
        } catch (err) {
          if (tries > 5 && err && err.status && err.status !== 404) {
            stopQrPoll();
            if (statusEl) statusEl.textContent = err.message;
          }
        }
      }, 2500);
    } catch (err) {
      area.innerHTML = '<p class="panel-error">' + esc(err.message) + '</p>';
    }
  }

  function setMoreOpen(open) {
    var alt = $('auth-alt');
    var btn = $('auth-more-btn');
    if (!alt || !btn) return;
    alt.classList.toggle('hidden', !open);
    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
    btn.textContent = open ? 'Fewer ways to log in' : 'More ways to log in';
    if (open && !recentLoaded) drawRecentAccounts();
  }
  H.setAuthMoreOpen = setMoreOpen;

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
          // memory.js adds its own listener once the app loads.
          if (worker.state === 'installed' && navigator.serviceWorker.controller &&
              !H.openMemoryHub) {
            H.toast('Hacko update ready. Reload to use it.');
          }
        });
      });
    }).catch(function () {});
    navigator.serviceWorker.addEventListener('message', function (event) {
      if (H.openMemoryHub) return; // memory.js handles these in the app.
      var data = event.data || {};
      if (data.type === 'hacko-queue-sent') {
        H.toast(data.count + ' queued message(s) sent');
        if (H.refreshState) H.refreshState();
      }
      if (data.type === 'hacko-open' && data.url && H.openRoom) {
        try {
          var room = new URL(data.url, location.origin).searchParams.get('room');
          if (room) H.openRoom(room, 'channel');
        } catch (e) {}
      }
    });
  }

  function init() {
    // Signup is open. An invite code is optional, it only joins the
    // org or channel the invite was made for.
    var inviteInput = $('auth-invite');
    if (inviteInput) {
      inviteInput.required = false;
      inviteInput.placeholder = 'Invite code (optional)';
    }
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
    var moreBtn = $('auth-more-btn');
    if (moreBtn) {
      moreBtn.addEventListener('click', function () {
        setMoreOpen($('auth-alt').classList.contains('hidden'));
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
          note('If that account exists, a magic link is on its way. Check your email.');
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
    if (qrBtn) qrBtn.onclick = function () { startQrLogin($('qr-login-area')); };

    registerServiceWorker();

    var params = new URLSearchParams(location.search);
    // api.js already stripped ?magic= from the URL; read it from memory.
    var magic = H.pendingMagic || params.get('magic') || params.get('magic_token');
    delete H.pendingMagic;
    if (magic) {
      setMoreOpen(true);
      note('Logging in with your magic link...');
      consumeMagic(magic).catch(function (err) {
        note(err.message);
        fail(err);
      });
    }
    // After logout the login screen comes back; refresh recent accounts
    // if the section was already opened once.
    var auth = $('auth');
    if (auth && window.MutationObserver) {
      var wasHidden = auth.classList.contains('hidden');
      new MutationObserver(function () {
        var hidden = auth.classList.contains('hidden');
        if (wasHidden && !hidden && recentLoaded) drawRecentAccounts();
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
