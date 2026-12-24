'use strict';
/*
 * Hacko calls: 1-1 voice/video in DMs and mesh group calls in channels.
 *
 * Signaling is relayed per user: POST /api/call/signal
 *   { toUserId, kind, room, data }
 * and arrives over SSE as a call_signal event. Group calls are a mesh:
 * every participant keeps one RTCPeerConnection per other participant and
 * signals each of them individually with toUserId set. The room (channel
 * id, or the DM room id) and a callId are included in data on every
 * signal so receivers can tell calls apart. Kinds used: ring, accept,
 * decline, join, leave, end, offer, answer, ice, hangup, screen-start,
 * screen-stop. Busy is sent as decline with data.busy set. If a channel
 * member list cannot be loaded, ringing falls back to one room-scoped
 * signal with no toUserId, which only works if the server relays those.
 *
 * ICE / TURN config comes only from GET /api/call/config. Hacko
 * starts its own TURN server by itself and returns its STUN and TURN
 * with a time limited credential for the signed in user, plus a turn
 * field saying where it runs (this network only, or public). Empty
 * means TURN failed to start and host candidates only. No outside
 * STUN or TURN service is used as a fallback.
 * If ICE still cannot connect across networks, media falls back to
 * a WebSocket relay through Hacko on this same origin (PCM audio,
 * JPEG video), so calls connect through a tunnel with no UDP.
 * A mesh also
 * means each person uploads their media once per other participant, so
 * group calls are capped at 8 people and ringing at 12 members.
 *
 * Call start must not abort just because media is unavailable. On a
 * plain HTTP LAN address getUserMedia is undefined (not a secure
 * context), and a denied or missing microphone used to stop the ring
 * from ever being sent. Now those cases join with no media: signaling
 * still runs, a data channel is added when there are no local tracks,
 * and a banner says others cannot hear you. "Call check" (header and
 * in-call) shows diagnostics: secure context, media support,
 * permissions, devices, signaling, ICE types and peer states, plus
 * the last error in plain words. H.callDiagnostics() returns the
 * same information as an object with a copyable .text field.
 */
(function (H) {
  H = H || {};
  if (typeof window !== 'undefined' && !window.Hacko) window.Hacko = H;
  var state = H.state || {};
  if (!H.state) H.state = state;
  function refreshStateRef() {
    if (H.state && H.state !== state) state = H.state;
    return state;
  }
  function $(id) {
    try { if (typeof H.$ === 'function') return H.$(id) || null; } catch (e) {}
    try {
      return document.getElementById ? document.getElementById(id) : null;
    } catch (e) { return null; }
  }
  function toast(message) {
    try {
      if (typeof H.toast === 'function') { H.toast(message); return; }
    } catch (e) {}
    if (typeof console !== 'undefined' && console.log) console.log(message);
  }
  function api(path, opts) {
    if (typeof H.api !== 'function') {
      return Promise.reject(new Error('Signaling is not available in this page.'));
    }
    return H.api(path, opts);
  }
  function nav() {
    if (typeof navigator !== 'undefined') return navigator;
    return (typeof window !== 'undefined' && window.navigator) || {};
  }
  function loc() {
    return (typeof window !== 'undefined' && window.location) || {};
  }
  function rtcCtor() {
    if (typeof window !== 'undefined' && window.RTCPeerConnection) {
      return window.RTCPeerConnection;
    }
    return typeof RTCPeerConnection !== 'undefined' ? RTCPeerConnection : null;
  }
  function mediaStreamCtor() {
    if (typeof window !== 'undefined' && window.MediaStream) {
      return window.MediaStream;
    }
    return typeof MediaStream !== 'undefined' ? MediaStream : null;
  }
  function listFrom(value) {
    if (Array.isArray(value)) return value;
    if (value && typeof value === 'object') {
      return Object.keys(value).map(function (k) { return value[k]; });
    }
    return [];
  }
  function userById(id) {
    refreshStateRef();
    try {
      if (typeof H.userById === 'function') {
        var found = H.userById(id);
        if (found) return found;
      }
    } catch (e) {}
    var users = listFrom(state.users);
    for (var i = 0; i < users.length; i++) {
      if (users[i] && String(users[i].id) === String(id)) return users[i];
    }
    return null;
  }
  function channelById(id) {
    refreshStateRef();
    try {
      if (typeof H.channelById === 'function') {
        var found = H.channelById(id);
        if (found) return found;
      }
    } catch (e) {}
    var channels = listFrom(state.channels);
    for (var i = 0; i < channels.length; i++) {
      if (channels[i] && String(channels[i].id) === String(id)) return channels[i];
    }
    return null;
  }
  function isOnlineUser(user) {
    if (!user) return false;
    try {
      if (typeof H.isOnline === 'function') return !!H.isOnline(user);
    } catch (e) {}
    if (user.online || user.presence === 'online' || user.presence === 'away') {
      return true;
    }
    var online = state.online;
    if (online && typeof online.has === 'function') return online.has(user.id);
    if (Array.isArray(online)) return online.indexOf(user.id) >= 0;
    return false;
  }
  function dmRoomId(otherId) {
    try {
      if (typeof H.dmRoomId === 'function' && state.me) {
        return H.dmRoomId(otherId);
      }
    } catch (e) {}
    var me = state.me && state.me.id;
    return 'dm.' + [me, otherId].filter(Boolean).sort().join('.');
  }

  var MAX_PEOPLE = 8;
  var MAX_RING = 12;
  var RING_TIMEOUT_MS = 45000;
  var NO_MIC_TEXT =
    'No mic. You can join and use call chat/raise hand, others cannot hear you.';

  // The one call this client is in, ringing, or being rung by. Null idle.
  var call = null;
  var iceConfigPromise = null;
  var iceConfigAt = 0;
  var iceConfigExpiry = 0;
  var lastCallError = null;
  var diagOnly = false;
  var signalingInfo = { lastKind: null, lastOk: null, lastAt: null, lastError: null };

  function isSecureContextNow() {
    if (typeof window !== 'undefined' &&
        typeof window.isSecureContext === 'boolean') {
      return window.isSecureContext;
    }
    var l = loc();
    var host = String(l.hostname || '');
    return l.protocol === 'https:' || host === 'localhost' ||
      host === '127.0.0.1' || host === '::1' || host === '[::1]';
  }
  function plainError(err, what) {
    var name = err && err.name ? String(err.name) : '';
    var message = err && err.message ? String(err.message) : String(err || '');
    if (!isSecureContextNow() &&
        (name === 'SecurityError' || /getUserMedia|mediaDevices|secure/i.test(message))) {
      return 'Microphone and camera are blocked because this page is not ' +
        'a secure context. Open Hacko over HTTPS or on localhost, not a ' +
        'plain HTTP LAN address.';
    }
    if (name === 'NotAllowedError' || name === 'SecurityError') {
      return (what || 'Microphone') + ' permission denied. Allow it in ' +
        'the browser site settings, then try again.';
    }
    if (name === 'NotFoundError' || name === 'DevicesNotFoundError') {
      return 'No ' + String(what || 'microphone').toLowerCase() +
        ' was found on this device.';
    }
    if (name === 'NotReadableError' || name === 'TrackStartError') {
      return (what || 'Microphone') + ' is busy or could not be read. ' +
        'Close other apps using it, then try again.';
    }
    if (name === 'OverconstrainedError' || name === 'ConstraintNotSatisfiedError') {
      return 'No ' + String(what || 'device').toLowerCase() +
        ' matches what the call asked for.';
    }
    if (name === 'AbortError') return 'Starting the call was interrupted.';
    if (/getUserMedia|mediaDevices/i.test(message) && !isSecureContextNow()) {
      return 'Microphone and camera are blocked because this page is not ' +
        'a secure context. Open Hacko over HTTPS or on localhost.';
    }
    return message || 'Could not start the call.';
  }
  function recordError(err, context, what) {
    lastCallError = {
      name: err && err.name ? String(err.name) : 'Error',
      message: err && err.message ? String(err.message) : String(err || ''),
      plain: plainError(err, what),
      context: context || '',
      at: new Date().toISOString()
    };
    H.lastCallError = lastCallError;
    return lastCallError;
  }
  function reportStartError(err, context) {
    var info = recordError(err, context);
    toast(info.plain);
    showCallDiagnostics().catch(function () {});
    return info;
  }

  var overlay = document.createElement('div');
  overlay.id = 'call-modal';
  overlay.className = 'overlay hidden';
  if (overlay.setAttribute) {
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');
  }
  overlay.innerHTML = '<div class="modal-card call-card" id="call-card">' +
    '<div class="call-name" id="call-name"></div>' +
    '<div class="call-status" id="call-status"></div>' +
    '<div class="call-grid" id="call-grid"></div>' +
    '<div class="call-actions" id="call-actions"></div></div>';
  function attachOverlay() {
    try {
      if (document.body && overlay.parentNode !== document.body &&
          overlay.parent !== document.body) {
        document.body.appendChild(overlay);
      }
    } catch (e) {}
  }
  attachOverlay();
  if (!document.body && document.addEventListener) {
    document.addEventListener('DOMContentLoaded', attachOverlay);
  }

  // Banner and diagnostics panel live inside the call card so they are
  // reachable before a call (Call check) and during one.
  var els = {};
  function refreshEls() {
    els.card = $('call-card') || els.card || overlay;
    els.name = $('call-name') || els.name || null;
    els.status = $('call-status') || els.status || null;
    els.grid = $('call-grid') || els.grid || null;
    els.actions = $('call-actions') || els.actions || null;
    return els;
  }
  refreshEls();
  var bannerEl = document.createElement('div');
  bannerEl.id = 'call-banner';
  bannerEl.className = 'call-banner hidden';
  if (bannerEl.setAttribute) bannerEl.setAttribute('role', 'alert');
  var diagEl = document.createElement('div');
  diagEl.id = 'call-diagnostics';
  diagEl.className = 'call-diagnostics hidden';
  var diagTitle = document.createElement('div');
  diagTitle.className = 'call-diagnostics-title';
  diagTitle.textContent = 'Call check';
  var diagTextEl = document.createElement('pre');
  diagTextEl.id = 'call-diagnostics-text';
  diagTextEl.className = 'call-diagnostics-text';
  diagTextEl.textContent = 'Checking...';
  var diagActions = document.createElement('div');
  diagActions.className = 'call-diagnostics-actions';
  function diagButton(label, onClick) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn-secondary';
    btn.textContent = label;
    btn.onclick = function () {
      try {
        var p = onClick();
        if (p && p.catch) p.catch(function (err) { reportStartError(err, label); });
      } catch (err) { reportStartError(err, label); }
    };
    diagActions.appendChild(btn);
    return btn;
  }
  diagButton('Refresh check', function () { return showCallDiagnostics(true); });
  diagButton('Copy diagnostics', function () { return copyCallDiagnostics(); });
  diagButton('Close check', function () { hideCallDiagnostics(); });
  diagEl.appendChild(diagTitle);
  diagEl.appendChild(diagTextEl);
  diagEl.appendChild(diagActions);
  (function mountBannerAndDiag() {
    var card = els.card || overlay;
    try {
      if (els.grid && card.insertBefore) card.insertBefore(bannerEl, els.grid);
      else card.appendChild(bannerEl);
    } catch (e) { try { card.appendChild(bannerEl); } catch (e2) {} }
    try { card.appendChild(diagEl); } catch (e) {}
  })();
  function updateBanner() {
    var text = call && call.bannerText ? call.bannerText : '';
    bannerEl.textContent = text;
    bannerEl.classList.toggle('hidden', !text);
  }
  function setNoMedia(reason) {
    if (!call) return;
    call.noMedia = true;
    call.noMediaReason = reason || '';
    call.bannerText = (reason ? reason + ' ' : '') + NO_MIC_TEXT;
    updateBanner();
    refreshLocalTile();
  }

  function myId() { refreshStateRef(); return state.me ? state.me.id : null; }
  function userName(user, fallback) {
    return (user && (user.displayName || user.username)) || fallback || 'Someone';
  }
  function nameOf(id, fallback) { return userName(userById(id), fallback); }
  function newCallId() {
    return Date.now().toString(36) + Math.random().toString(36).slice(2, 10);
  }

  // ---- Diagnostics -----------------------------------------------------
  function iceSummary(servers) {
    var types = [];
    var count = 0;
    listFrom(servers).forEach(function (entry) {
      var urls = entry && entry.urls;
      (Array.isArray(urls) ? urls : [urls]).forEach(function (url) {
        if (!url) return;
        count += 1;
        var scheme = String(url).split(':')[0].toLowerCase();
        if (types.indexOf(scheme) < 0) types.push(scheme);
      });
    });
    return { count: count, types: types };
  }
  function trackSummary(stream) {
    if (!stream || !stream.getTracks) return [];
    try {
      return stream.getTracks().map(function (t) {
        return { kind: t.kind, enabled: !!t.enabled,
          readyState: t.readyState || '' };
      });
    } catch (e) { return []; }
  }
  async function collectDiagnostics(opts) {
    opts = opts || {};
    refreshStateRef();
    var n = nav();
    var l = loc();
    var md = n.mediaDevices || null;
    var secure = isSecureContextNow();
    var diag = {
      at: new Date().toISOString(),
      secureContext: secure,
      origin: l.origin || ((l.protocol || '') + '//' + (l.host || '')),
      protocol: l.protocol || '',
      host: l.host || '',
      userAgent: n.userAgent || '',
      support: {
        mediaDevices: !!md,
        getUserMedia: !!(md && md.getUserMedia),
        enumerateDevices: !!(md && md.enumerateDevices),
        getDisplayMedia: !!(md && md.getDisplayMedia),
        rtcPeerConnection: !!rtcCtor(),
        permissionsApi: !!(n.permissions && n.permissions.query),
        clipboard: !!(n.clipboard && n.clipboard.writeText)
      },
      permissions: { microphone: 'unavailable', camera: 'unavailable' },
      devices: { audioInput: 0, videoInput: 0, audioOutput: 0, other: 0,
        labelsAvailable: false, list: [], error: null },
      signaling: {
        eventsPresent: !!state.events,
        eventsState: state.events && typeof state.events.readyState === 'number'
          ? ['connecting', 'open', 'closed'][state.events.readyState] ||
            String(state.events.readyState)
          : (state.events ? 'present' : 'not connected'),
        configTest: 'not run',
        configError: null,
        lastSignalKind: signalingInfo.lastKind,
        lastSignalOk: signalingInfo.lastOk,
        lastSignalAt: signalingInfo.lastAt,
        lastSignalError: signalingInfo.lastError
      },
      iceServers: { count: 0, types: [], source: 'unknown', turn: null },
      call: null,
      buttons: {},
      lastError: lastCallError,
      hints: []
    };
    if (diag.support.permissionsApi) {
      for (var i = 0; i < 2; i++) {
        var permName = i === 0 ? 'microphone' : 'camera';
        try {
          var perm = await n.permissions.query({ name: permName });
          diag.permissions[permName] = perm && perm.state ? perm.state : 'unknown';
        } catch (e) { diag.permissions[permName] = 'unavailable'; }
      }
    }
    if (diag.support.enumerateDevices) {
      try {
        var devices = await md.enumerateDevices();
        listFrom(devices).forEach(function (d) {
          if (!d) return;
          if (d.kind === 'audioinput') diag.devices.audioInput += 1;
          else if (d.kind === 'videoinput') diag.devices.videoInput += 1;
          else if (d.kind === 'audiooutput') diag.devices.audioOutput += 1;
          else diag.devices.other += 1;
          if (d.label) diag.devices.labelsAvailable = true;
          diag.devices.list.push({ kind: d.kind || 'unknown',
            label: d.label || '(label hidden until permission is granted)' });
        });
      } catch (e) {
        diag.devices.error = plainError(e, 'Device list');
      }
    }
    var servers = null;
    if (opts.testConfig !== false) {
      try {
        var configOpts = {};
        var DiagAC = typeof window !== 'undefined' && window.AbortController;
        if (DiagAC) {
          var diagCtrl = new DiagAC();
          configOpts.signal = diagCtrl.signal;
          setTimeout(function () {
            try { diagCtrl.abort(); } catch (e) {}
          }, 2500);
        }
        var config = await api('/api/call/config', configOpts);
        servers = validIceServers(config && config.iceServers);
        if (config && config.turn && typeof config.turn === 'object')
          diag.iceServers.turn = config.turn;
        if (config && config.swarmShield &&
            typeof config.swarmShield === 'object')
          diag.iceServers.swarmShield = config.swarmShield;
        diag.signaling.configTest = servers ? 'ok' : 'ok, no ICE servers in reply';
        diag.iceServers.source = '/api/call/config';
      } catch (e) {
        diag.signaling.configTest = 'failed';
        diag.signaling.configError = plainError(e, 'Call config');
        diag.iceServers.source = 'none';
      }
    }
    if (!servers) {
      try { servers = await iceServers(); } catch (e) { servers = null; }
      if (diag.iceServers.source === 'unknown') diag.iceServers.source = 'none';
    }
    var summary = iceSummary(servers);
    diag.iceServers.count = summary.count;
    diag.iceServers.types = summary.types;
    if (call) {
      var peers = [];
      for (const rec of call.peers.values()) {
        var pairType = '';
        if (rec.pc && rec.pc.getStats) {
          try {
            var stats = await rec.pc.getStats();
            var local = {};
            stats.forEach(function (st) {
              if (st.type === 'local-candidate') local[st.id] = st;
            });
            stats.forEach(function (st) {
              if (st.type === 'candidate-pair' &&
                  (st.nominated || st.selected) &&
                  st.state === 'succeeded' && local[st.localCandidateId]) {
                pairType = local[st.localCandidateId].candidateType || '';
              }
            });
          } catch (e) {}
        }
        peers.push({
          id: rec.id, name: rec.name, state: rec.state,
          connectionState: rec.pc ? rec.pc.connectionState || '' : 'no peer',
          iceConnectionState: rec.pc ? rec.pc.iceConnectionState || '' : '',
          signalingState: rec.pc ? rec.pc.signalingState || '' : '',
          dataChannelState: rec.dataChannel
            ? rec.dataChannel.readyState || '' : 'none',
          remoteTracks: trackSummary(rec.remoteStream),
          pairType: pairType,
          iceError: rec.iceError || null
        });
      }
      diag.call = {
        active: true, mode: call.mode, phase: call.phase, room: call.room,
        huddle: !!call.huddle, noMedia: !!call.noMedia,
        noMediaReason: call.noMediaReason || '',
        muted: !!call.muted, cameraOn: !!call.cameraOn,
        localTracks: trackSummary(call.localStream),
        peers: peers,
        ringing: Array.from(call.ringing.keys())
      };
    } else {
      diag.call = { active: false };
    }
    ['call-btn', 'video-call-btn', 'call-check-btn',
     'user-call-btn', 'user-video-btn', 'sx-huddle-join'].forEach(function (id) {
      var btn = $(id);
      diag.buttons[id] = btn ? {
        present: true,
        visible: !(btn.classList && btn.classList.contains('hidden')),
        disabled: !!btn.disabled
      } : { present: false, visible: false, disabled: false };
    });
    if (!secure) {
      diag.hints.push('Not a secure context: microphone and camera are ' +
        'blocked. Use the HTTPS address (for example the trycloudflare ' +
        'link) or localhost. A plain HTTP LAN address cannot use the mic, ' +
        'but you can still join with no media.');
    }
    if (secure && !diag.support.getUserMedia) {
      diag.hints.push('This browser does not expose getUserMedia here. ' +
        'Try a current Chrome, Edge, Firefox or Safari over HTTPS.');
    }
    if (diag.permissions.microphone === 'denied') {
      diag.hints.push('Microphone permission is denied in browser site ' +
        'settings. You can still join with no media.');
    }
    if (diag.support.enumerateDevices && diag.devices.audioInput === 0) {
      diag.hints.push('No microphone device was listed. Check the mic is ' +
        'plugged in and allowed, or join with no media.');
    }
    var turnInfo = diag.iceServers.turn;
    if (turnInfo && turnInfo.on) {
      diag.hints.push('TURN is on at ' + turnInfo.host + ':' +
        turnInfo.port + (turnInfo.scope === 'public'
          ? ' (public, outside users can reach it if 3478 udp/tcp ' +
            'and 49152-49451 udp are open).'
          : ' (this network only). Calls here get a relay. For ' +
            'people outside this network, set TURN_PUBLIC_IP on ' +
            'the server and open 3478 udp/tcp plus 49152-49451 udp.'));
    } else if (diag.iceServers.types.indexOf('turn') < 0 &&
        diag.iceServers.types.indexOf('turns') < 0) {
      diag.hints.push('No TURN server is running. Hacko starts one ' +
        'by itself, so check the server log for the Hacko TURN ' +
        'line and restart Hacko. Some networks (strict NAT) will ' +
        'ring but never connect media without TURN.');
    }
    if (diag.signaling.eventsState !== 'open') {
      diag.hints.push('Live events (SSE) are "' + diag.signaling.eventsState +
        '", so incoming rings may not arrive until that reconnects.');
    }
    if (diag.signaling.configTest === 'failed') {
      diag.hints.push('GET /api/call/config failed: ' +
        diag.signaling.configError);
    }
    diag.text = diagnosticsText(diag);
    H.lastCallDiagnostics = diag;
    return diag;
  }
  function yesNo(v) { return v ? 'yes' : 'no'; }
  function diagnosticsText(d) {
    var lines = [];
    lines.push('Hacko call check - ' + d.at);
    lines.push('Secure context: ' + yesNo(d.secureContext));
    lines.push('Origin: ' + (d.origin || '(unknown)'));
    lines.push('Protocol: ' + (d.protocol || '(unknown)') +
      '  Host: ' + (d.host || '(unknown)'));
    lines.push('mediaDevices: ' + yesNo(d.support.mediaDevices) +
      '  getUserMedia: ' + yesNo(d.support.getUserMedia) +
      '  enumerateDevices: ' + yesNo(d.support.enumerateDevices));
    lines.push('RTCPeerConnection: ' + yesNo(d.support.rtcPeerConnection) +
      '  getDisplayMedia: ' + yesNo(d.support.getDisplayMedia) +
      '  permissions API: ' + yesNo(d.support.permissionsApi));
    lines.push('Mic permission: ' + d.permissions.microphone +
      '  Camera permission: ' + d.permissions.camera);
    lines.push('Devices: ' + d.devices.audioInput + ' mic, ' +
      d.devices.videoInput + ' camera, ' + d.devices.audioOutput +
      ' speaker; labels available: ' + yesNo(d.devices.labelsAvailable));
    d.devices.list.forEach(function (dev) {
      lines.push('  - ' + dev.kind + ': ' + dev.label);
    });
    if (d.devices.error) lines.push('Device list error: ' + d.devices.error);
    lines.push('Signaling events (SSE): ' + d.signaling.eventsState +
      '  /api/call/config: ' + d.signaling.configTest +
      (d.signaling.configError ? ' (' + d.signaling.configError + ')' : ''));
    lines.push('Last signal: ' + (d.signaling.lastSignalKind || 'none') +
      (d.signaling.lastSignalOk === null ? ''
        : d.signaling.lastSignalOk ? ' (sent)' : ' (failed)') +
      (d.signaling.lastSignalError ? ' - ' + d.signaling.lastSignalError : ''));
    lines.push('ICE servers: ' + d.iceServers.count + ' (' +
      (d.iceServers.types.join(', ') || 'none') + ') from ' +
      d.iceServers.source + ' (credentials not shown)');
    var turnLine = d.iceServers.turn;
    lines.push('TURN: ' + (turnLine && turnLine.on
      ? 'on at ' + turnLine.host + ':' + turnLine.port + ' (' +
        (turnLine.scope === 'public' ? 'public' : 'this network only') +
        ')'
      : 'off'));
    var shieldLine = (turnLine && turnLine.shield) ||
      d.iceServers.swarmShield;
    lines.push('Swarm Shield: ' + (shieldLine && shieldLine.on
      ? 'on' + (shieldLine.goService
          ? ' (Go service on port ' + shieldLine.goService + ')'
          : ' (built in protection)')
      : 'off'));
    if (d.call && d.call.active) {
      lines.push('Call: ' + d.call.mode + ' ' + d.call.phase +
        ' room ' + d.call.room + (d.call.huddle ? ' (huddle)' : '') +
        ' noMedia: ' + yesNo(d.call.noMedia) +
        ' muted: ' + yesNo(d.call.muted) +
        ' camera: ' + yesNo(d.call.cameraOn));
      lines.push('Local tracks: ' + (d.call.localTracks.length
        ? d.call.localTracks.map(function (t) {
            return t.kind + '/' + t.readyState + (t.enabled ? '' : '/off');
          }).join(', ')
        : 'none'));
      if (!d.call.peers.length) lines.push('Peers: none yet');
      d.call.peers.forEach(function (p) {
        lines.push('Peer ' + p.name + ': state ' + p.state +
          ', connection ' + p.connectionState +
          ', ICE ' + p.iceConnectionState +
          ', signaling ' + p.signalingState +
          ', data channel ' + p.dataChannelState +
          (p.pairType ? ', path ' + p.pairType : '') +
          (p.iceError ? ', ICE error ' + p.iceError.code + ' ' +
            p.iceError.text + ' (' + p.iceError.url + ')' : '') +
          ', remote tracks ' + (p.remoteTracks.length
            ? p.remoteTracks.map(function (t) { return t.kind; }).join(', ')
            : 'none'));
      });
      if (d.call.ringing.length) {
        lines.push('Ringing: ' + d.call.ringing.join(', '));
      }
    } else {
      lines.push('Call: none active');
    }
    Object.keys(d.buttons).forEach(function (id) {
      var b = d.buttons[id];
      lines.push('Button ' + id + ': ' + (b.present
        ? (b.visible ? 'visible' : 'hidden') + (b.disabled ? ', disabled' : ', enabled')
        : 'not on page'));
    });
    if (d.lastError) {
      lines.push('Last error: ' + d.lastError.plain + ' [' +
        d.lastError.name + ': ' + d.lastError.message + ']' +
        (d.lastError.context ? ' during ' + d.lastError.context : '') +
        ' at ' + d.lastError.at);
    } else {
      lines.push('Last error: none');
    }
    d.hints.forEach(function (hint) { lines.push('Hint: ' + hint); });
    if (d.userAgent) lines.push('Browser: ' + d.userAgent);
    return lines.join('\n');
  }
  var diagRefreshPromise = null;
  var lastDiagShownAt = 0;
  async function showCallDiagnostics(force) {
    if (diagRefreshPromise) return diagRefreshPromise;
    if (!force && lastDiagShownAt &&
        Date.now() - lastDiagShownAt < 1200 &&
        !diagEl.classList.contains('hidden') &&
        H.lastCallDiagnostics) {
      return H.lastCallDiagnostics;
    }
    diagRefreshPromise = showCallDiagnosticsNow();
    try { return await diagRefreshPromise; }
    finally {
      diagRefreshPromise = null;
      lastDiagShownAt = Date.now();
    }
  }
  async function showCallDiagnosticsNow() {
    attachOverlay();
    refreshEls();
    diagEl.classList.remove('hidden');
    if (!call) {
      diagOnly = true;
      if (els.name) els.name.textContent = 'Call check';
      if (els.status) {
        els.status.textContent = isSecureContextNow()
          ? 'Checks mic, camera, signaling and connection setup.'
          : 'This page is not a secure context, so mic and camera are blocked.';
      }
      if (els.grid) els.grid.classList.add('hidden');
      if (els.actions) els.actions.innerHTML = '';
      overlay.classList.remove('hidden');
    }
    diagTextEl.textContent = 'Checking...';
    var diag = await collectDiagnostics();
    diagTextEl.textContent = diag.text;
    return diag;
  }
  function hideCallDiagnostics() {
    diagEl.classList.add('hidden');
    if (diagOnly && !call) {
      diagOnly = false;
      overlay.classList.add('hidden');
      refreshEls();
      if (els.grid) els.grid.classList.remove('hidden');
    }
  }
  async function copyCallDiagnostics() {
    var diag = await collectDiagnostics();
    diagTextEl.textContent = diag.text;
    diagEl.classList.remove('hidden');
    var n = nav();
    if (n.clipboard && n.clipboard.writeText && isSecureContextNow()) {
      try {
        await n.clipboard.writeText(diag.text);
        toast('Call diagnostics copied.');
        return true;
      } catch (e) { recordError(e, 'copy diagnostics'); }
    }
    // Fallback for insecure contexts and older browsers.
    try {
      var area = document.createElement('textarea');
      area.value = diag.text;
      if (area.setAttribute) area.setAttribute('readonly', '');
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.appendChild(area);
      if (area.select) area.select();
      var copied = false;
      if (document.execCommand) copied = document.execCommand('copy');
      area.remove();
      if (copied) { toast('Call diagnostics copied.'); return true; }
    } catch (e) { recordError(e, 'copy diagnostics'); }
    toast('Copy was blocked. Select the Call check text and copy it manually.');
    return false;
  }
  H.callDiagnostics = collectDiagnostics;
  H.getCallDiagnostics = collectDiagnostics;
  H.showCallDiagnostics = showCallDiagnostics;
  H.hideCallDiagnostics = hideCallDiagnostics;
  H.copyCallDiagnostics = copyCallDiagnostics;

  // ---- ICE config ------------------------------------------------------
  function validIceServers(list) {
    if (!Array.isArray(list)) return null;
    if (!list.length) return [];
    var ok = list.every(function (entry) {
      return entry && (typeof entry.urls === 'string' || Array.isArray(entry.urls));
    });
    return ok ? list : null;
  }
  // TURN credentials expire (username is "expiry:userid"), so the
  // config is cached only while it is fresh. A tab left open, or a
  // long call, must never keep using dead credentials.
  function iceExpiryOf(servers) {
    var expiry = 0;
    (servers || []).forEach(function (entry) {
      var m = /^(\d+):/.exec(String((entry && entry.username) || ''));
      if (m) expiry = Math.max(expiry, Number(m[1]) * 1000);
    });
    return expiry;
  }
  function iceServers(force) {
    var now = Date.now();
    if (!force && iceConfigPromise &&
        now - iceConfigAt < 10 * 60 * 1000 &&
        (!iceConfigExpiry || iceConfigExpiry - now > 5 * 60 * 1000)) {
      return iceConfigPromise;
    }
    var promise = (async function () {
      try {
        var opts = {};
        var AC = typeof window !== 'undefined' && window.AbortController;
        if (AC) {
          var ctrl = new AC();
          opts.signal = ctrl.signal;
          setTimeout(function () { try { ctrl.abort(); } catch (e) {} }, 5000);
        }
        var data = await api('/api/call/config', opts);
        var fromServer = validIceServers(data && data.iceServers);
        if (fromServer && fromServer.length) {
          iceConfigAt = Date.now();
          iceConfigExpiry = iceExpiryOf(fromServer);
          return fromServer;
        }
      } catch (e) { /* No config endpoint. Host candidates only. */ }
      // Never cache an empty or failed result: the next call retries.
      if (iceConfigPromise === promise) iceConfigPromise = null;
      return [];
    })();
    iceConfigPromise = promise;
    return promise;
  }
  // During a call, refresh TURN credentials before they expire and
  // hand the fresh servers to every live peer. setConfiguration
  // alone does not move an existing allocation, so if the old
  // credentials already expired, restart ICE with the new ones.
  async function refreshIceForCall() {
    if (!call) return;
    var now = Date.now();
    if (iceConfigExpiry && iceConfigExpiry - now > 10 * 60 * 1000) return;
    var expired = !!(iceConfigExpiry && iceConfigExpiry <= now);
    var servers = await iceServers(true);
    if (!call || !servers.length) return;
    call.peers.forEach(function (rec) {
      if (!rec.pc || !rec.pc.setConfiguration) return;
      try { rec.pc.setConfiguration({ iceServers: servers }); } catch (e) {}
      if (expired && (rec.initiator || rec.established)) {
        rec.wantIceRestart = true;
        negotiate(rec);
      }
    });
  }

  // ---- Signaling -------------------------------------------------------
  // ctx overrides room/callId, used to reply about a call we are not in.
  function signal(toId, kind, data, ctx) {
    var body = { kind: kind };
    var room = (ctx && ctx.room) || (call && call.room) || (data && data.room) || null;
    var payload = Object.assign({}, data || {});
    if (room) { body.room = room; payload.room = room; }
    var callId = (ctx && ctx.callId) || (call && call.callId) || payload.callId;
    if (callId) payload.callId = callId;
    if (toId) body.toUserId = toId;
    body.data = payload;
    // Offer, answer, ring and join must land or the call hangs with
    // no error. Retry those a few times. ICE candidates are many
    // and each one is replaceable, so they are sent once.
    var mustLand = kind === 'offer' || kind === 'answer' ||
      kind === 'ring' || kind === 'accept' || kind === 'join';
    var result = (async function () {
      var lastErr = null;
      for (var attempt = 0; attempt < (mustLand ? 4 : 1); attempt++) {
        if (attempt) {
          await new Promise(function (r) {
            setTimeout(r, 400 * attempt);
          });
        }
        try {
          return await api('/api/call/signal',
            { method: 'POST', body: body });
        } catch (err) { lastErr = err; }
      }
      throw lastErr;
    })();
    return Promise.resolve(result)
      .then(function (reply) {
        signalingInfo.lastKind = kind;
        signalingInfo.lastOk = true;
        signalingInfo.lastAt = new Date().toISOString();
        signalingInfo.lastError = null;
        return reply || true;
      })
      .catch(function (err) {
        signalingInfo.lastKind = kind;
        signalingInfo.lastOk = false;
        signalingInfo.lastAt = new Date().toISOString();
        signalingInfo.lastError = plainError(err, 'Call signal');
        recordError(err, 'signal ' + kind);
        if (!ctx || !ctx.quiet) toast(signalingInfo.lastError);
        return false;
      });
  }
  function signalPeers(kind, data) {
    if (!call) return;
    call.peers.forEach(function (rec) { signal(rec.id, kind, data, { quiet: true }); });
  }

  // ---- Speaking level (WebAudio analyser on local and remote audio) ----
  // One shared AudioContext for analyser, relay capture and relay
  // playback. Browsers keep a context created or resumed outside a
  // user gesture suspended: onaudioprocess never fires and scheduled
  // playback never sounds. That is why relay calls sat on Connecting
  // with no audio leaving either tab. unlockCallAudio runs inside
  // the Call / Accept click, while the gesture still counts.
  var audioCtx = null;
  function ensureAudioCtx() {
    if (audioCtx && audioCtx.state !== 'closed') return audioCtx;
    var AC = (typeof window !== 'undefined' &&
      (window.AudioContext || window.webkitAudioContext)) || null;
    if (!AC) return null;
    try { audioCtx = new AC(); } catch (e) { audioCtx = null; }
    return audioCtx;
  }
  function unlockCallAudio() {
    var ctx = ensureAudioCtx();
    if (!ctx) return null;
    try {
      if (ctx.state === 'suspended' && ctx.resume)
        ctx.resume().catch(function () {});
      // Silent blip inside the gesture, for mobile Safari.
      var buffer = ctx.createBuffer(1, 1, 22050);
      var src = ctx.createBufferSource();
      src.buffer = buffer;
      src.connect(ctx.destination);
      src.start(0);
    } catch (e) {}
    return ctx;
  }
  // Call sounds, made with WebAudio, no sound files. Short beeps:
  // up for on/join/share, down for off/leave/stop. Own actions and
  // join/leave only, throttled so a group join is not a siren.
  var callSoundsOn = true;
  try {
    if (typeof localStorage !== 'undefined' &&
        localStorage.getItem('hacko-call-sounds') === 'off')
      callSoundsOn = false;
  } catch (e) {}
  var lastSoundAt = {};
  var soundLog = [];
  function callSound(name) {
    soundLog.push(name);
    if (soundLog.length > 50) soundLog.shift();
    if (!callSoundsOn) return false;
    var nowMs = Date.now();
    if (lastSoundAt[name] && nowMs - lastSoundAt[name] < 350) return false;
    lastSoundAt[name] = nowMs;
    var ctx = ensureAudioCtx();
    if (!ctx || !ctx.createOscillator || !ctx.createGain) return false;
    if (ctx.state === 'suspended' && ctx.resume)
      ctx.resume().catch(function () {});
    var notes = {
      mute: [[660, 0], [440, 0.09]],
      unmute: [[440, 0], [660, 0.09]],
      'share-start': [[523, 0], [784, 0.1]],
      'share-stop': [[784, 0], [523, 0.1]],
      join: [[587, 0], [880, 0.1]],
      leave: [[587, 0], [392, 0.1]],
      ring: [[880, 0], [880, 0.25]],
      camera: [[494, 0], [659, 0.09]]
    }[name];
    if (!notes) return false;
    try {
      var t0 = ctx.currentTime + 0.01;
      notes.forEach(function (note) {
        var osc = ctx.createOscillator();
        var gain = ctx.createGain();
        osc.type = 'sine';
        osc.frequency.value = note[0];
        gain.gain.setValueAtTime(0.0001, t0 + note[1]);
        gain.gain.exponentialRampToValueAtTime(0.12, t0 + note[1] + 0.02);
        gain.gain.exponentialRampToValueAtTime(0.0001, t0 + note[1] + 0.16);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(t0 + note[1]);
        osc.stop(t0 + note[1] + 0.18);
      });
      return true;
    } catch (e) { return false; }
  }
  H.callSound = callSound;
  H.callSoundsOn = function () { return callSoundsOn; };
  H.setCallSounds = function (on) {
    callSoundsOn = !!on;
    try {
      if (typeof localStorage !== 'undefined')
        localStorage.setItem('hacko-call-sounds', on ? 'on' : 'off');
    } catch (e) {}
    if (call) renderActions();
    return callSoundsOn;
  };
  H.callSoundLog = function () { return soundLog.slice(); };
  var ringSoundTimer = null;
  function startRingSound() {
    stopRingSound();
    callSound('ring');
    ringSoundTimer = setInterval(function () {
      if (!call || call.phase !== 'incoming') { stopRingSound(); return; }
      callSound('ring');
    }, 2000);
  }
  function stopRingSound() {
    if (ringSoundTimer) clearInterval(ringSoundTimer);
    ringSoundTimer = null;
  }
  function analyserFor(stream) {
    if (!stream || !stream.getAudioTracks || !stream.getAudioTracks().length) {
      return null;
    }
    try {
      if (!ensureAudioCtx()) return null;
      if (audioCtx.state === 'suspended' && audioCtx.resume) {
        audioCtx.resume().catch(function () {});
      }
      var source = audioCtx.createMediaStreamSource(stream);
      var analyser = audioCtx.createAnalyser();
      analyser.fftSize = 512;
      source.connect(analyser);
      return { source: source, analyser: analyser,
        data: new Uint8Array(analyser.fftSize) };
    } catch (e) { return null; }
  }
  function levelOf(entry) {
    if (!entry) return 0;
    try {
      entry.analyser.getByteTimeDomainData(entry.data);
      var sum = 0;
      for (var i = 0; i < entry.data.length; i++) {
        var v = (entry.data[i] - 128) / 128;
        sum += v * v;
      }
      return Math.sqrt(sum / entry.data.length);
    } catch (e) { return 0; }
  }
  function dropAnalyser(entry) {
    if (entry && entry.source) {
      try { entry.source.disconnect(); } catch (e) {}
    }
  }
  function pollSpeaking() {
    if (!call) return;
    call.localSpeaking = !call.muted && levelOf(call.localAnalyser) > 0.03;
    if (call.localTile) {
      call.localTile.tile.classList.toggle('speaking', !!call.localSpeaking);
    }
    call.peers.forEach(function (rec) {
      rec.speaking = levelOf(rec.analyser) > 0.03;
      if (rec.tile) rec.tile.tile.classList.toggle('speaking', !!rec.speaking);
    });
  }

  // ---- Tiles and chrome ------------------------------------------------
  function makeTile(label) {
    var tile = document.createElement('div');
    tile.className = 'call-tile';
    var initial = document.createElement('div');
    initial.className = 'call-tile-initial';
    initial.textContent = String(label || '?').trim().charAt(0).toUpperCase() || '?';
    var video = document.createElement('video');
    video.autoplay = true;
    video.playsInline = true;
    video.className = 'hidden';
    var relayImg = document.createElement('img');
    relayImg.className = 'call-relay-frame hidden';
    relayImg.alt = '';
    var bar = document.createElement('div');
    bar.className = 'call-tile-label';
    var dot = document.createElement('span');
    dot.className = 'sx-speaking-dot';
    dot.title = 'Speaking';
    var name = document.createElement('span');
    name.textContent = label;
    var note = document.createElement('span');
    note.className = 'call-tile-state';
    bar.appendChild(dot);
    bar.appendChild(name);
    bar.appendChild(note);
    tile.appendChild(initial);
    tile.appendChild(video);
    tile.appendChild(relayImg);
    tile.appendChild(bar);
    return { tile: tile, video: video, relayImg: relayImg,
      initial: initial, name: name, note: note, dot: dot };
  }
  function setTileVideo(parts, stream, show) {
    if (!parts || !parts.video) return;
    try {
      if (stream && parts.video.srcObject !== stream) {
        parts.video.srcObject = stream;
      }
      if (!stream) parts.video.srcObject = null;
    } catch (e) { recordError(e, 'attach video'); show = false; }
    if (parts.video.classList) parts.video.classList.toggle('hidden', !show);
    if (parts.initial && parts.initial.classList) {
      parts.initial.classList.toggle('hidden', !!show);
    }
    if (show && parts.video.play) {
      try {
        var p = parts.video.play();
        if (p && p.catch) p.catch(function () {});
      } catch (e) {}
    }
  }
  function renderChrome() {
    attachOverlay();
    refreshEls();
    if (!call) {
      if (!diagOnly) overlay.classList.add('hidden');
      return;
    }
    if (els.name) els.name.textContent = call.title;
    overlay.classList.remove('hidden');
    overlay.classList.toggle('call-mini', !!call.minimized);
    updateBanner();
    renderStatus();
    renderActions();
  }
  function elapsedLabel() {
    var secs = Math.max(0, Math.floor((Date.now() - call.startedAt) / 1000));
    var mins = Math.floor(secs / 60);
    var label = mins + ':' + String(secs % 60).padStart(2, '0');
    if (mins >= 60) {
      label = Math.floor(mins / 60) + ':' +
        String(mins % 60).padStart(2, '0') + ':' + String(secs % 60).padStart(2, '0');
    }
    return label;
  }
  function renderStatus() {
    if (!call) return;
    var text = call.statusText || '';
    if (call.phase !== 'incoming') text += (text ? ' - ' : '') + elapsedLabel();
    if (call.muted && call.phase !== 'incoming') text += ' - muted';
    if (call.noMedia && call.phase !== 'incoming') text += ' - no mic';
    refreshEls();
    if (els.status) els.status.textContent = text;
  }
  function setStatus(text) {
    if (!call) return;
    call.statusText = text;
    renderStatus();
  }
  function actionButton(label, className, onClick) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = className;
    btn.textContent = label;
    btn.onclick = function (event) {
      unlockCallAudio();
      try {
        var result = onClick(event);
        if (result && result.catch) {
          result.catch(function (err) { reportStartError(err, label); });
        }
      } catch (err) { reportStartError(err, label); }
    };
    return btn;
  }
  function renderActions() {
    refreshEls();
    if (els.grid) {
      els.grid.classList.toggle('hidden',
        !!call && call.phase === 'incoming');
    }
    var box = els.actions;
    if (!box) return;
    box.innerHTML = '';
    if (!call) return;
    if (call.phase === 'incoming') {
      box.appendChild(actionButton('Accept', 'btn-call-accept', acceptIncoming));
      box.appendChild(actionButton('Call check', 'btn-secondary',
        function () { return showCallDiagnostics(); }));
      box.appendChild(actionButton('Decline', 'btn-danger', declineIncoming));
      return;
    }
    var failedPeer = null;
    call.peers.forEach(function (rec) {
      if (rec.state === 'failed' && !failedPeer) failedPeer = rec;
    });
    if (failedPeer) {
      box.appendChild(actionButton('Retry', 'btn-call-accept', function () {
        retryPeer(failedPeer);
      }));
    }
    box.appendChild(actionButton(
      call.minimized ? 'Open call' : 'Minimise',
      'btn-secondary', function () { setCallMinimized(!call.minimized); }));
    box.appendChild(actionButton(
      call.noMedia ? 'No mic' : (call.muted ? 'Unmute' : 'Mute'),
      'btn-secondary', toggleMute));
    box.appendChild(actionButton(call.cameraOn ? 'Camera off' : 'Camera on',
      'btn-secondary', toggleCamera));
    box.appendChild(actionButton('Call check', 'btn-secondary',
      function () { return showCallDiagnostics(); }));
    box.appendChild(actionButton(
      callSoundsOn ? 'Sounds on' : 'Sounds off', 'btn-secondary',
      function () {
        H.setCallSounds(!callSoundsOn);
        if (callSoundsOn) callSound('unmute');
      }));
    var md = nav().mediaDevices;
    if (md && md.getDisplayMedia) {
      box.appendChild(actionButton(call.sharing ? 'Stop sharing' : 'Share screen',
        'btn-secondary', toggleScreenShare));
    }
    var leaveLabel = call.huddle ? 'Leave huddle'
      : call.mode === 'group'
      ? (call.peers.size ? 'Leave' : 'Cancel')
      : (call.phase === 'active' ? 'Hang up' : 'Cancel');
    box.appendChild(actionButton(leaveLabel, 'btn-danger', function () { leaveCall(); }));
  }
  function refreshLocalTile() {
    if (!call || !call.localTile) return;
    var track = call.sharing ? call.screenTrack : call.cameraTrack;
    var parts = call.localTile;
    parts.name.textContent = 'You';
    parts.note.textContent = call.sharing ? 'screen'
      : call.noMedia ? 'no mic'
      : (call.cameraOn ? '' : 'camera off');
    parts.tile.classList.toggle('call-tile-large', !!call.sharing);
    parts.video.classList.toggle('call-mirror', !call.sharing);
    var stream = null;
    if (track) {
      var MS = mediaStreamCtor();
      try { stream = MS ? new MS([track]) : call.localStream; }
      catch (e) { stream = call.localStream; }
    }
    setTileVideo(parts, stream, !!track && !!stream);
  }
  function refreshPeerTile(rec) {
    if (!rec.tile) return;
    var parts = rec.tile;
    parts.name.textContent = rec.name;
    parts.note.textContent = rec.screen ? 'screen'
      : (rec.state === 'failed' ? 'failed to connect'
        : rec.state === 'ringing' ? 'ringing'
        : rec.state === 'declined' ? (rec.busy ? 'busy' : 'declined')
          : rec.state === 'no-answer' ? 'no answer'
            : rec.state === 'connecting' ? 'connecting'
              : rec.relayConnected && !rec.directConnected
                ? 'connected through Hacko'
                : rec.hasVideo ? '' : 'camera off');
    // Relay audio plays through WebAudio; mute the tile so a late
    // WebRTC connection does not double the voice.
    parts.video.muted = !!(rec.relayConnected && !rec.directConnected);
    parts.tile.classList.toggle('call-tile-large', !!rec.screen);
    if (rec.relayFrameShown && parts.relayImg) {
      parts.relayImg.classList.remove('hidden');
      parts.video.classList.add('hidden');
      parts.initial.classList.add('hidden');
    } else {
      if (parts.relayImg) parts.relayImg.classList.add('hidden');
      setTileVideo(parts, rec.remoteStream, !!rec.hasVideo);
    }
  }
  function ensurePeerTile(rec) {
    if (!rec.tile) {
      rec.tile = makeTile(rec.name);
      rec.tile.video.muted = false;
      refreshEls();
      if (els.grid) els.grid.appendChild(rec.tile.tile);
    }
    refreshPeerTile(rec);
    return rec.tile;
  }
  function peopleStatus() {
    if (!call) return;
    if (call.mode === 'dm') {
      var rec = call.peers.values().next().value;
      if (call.phase === 'outgoing') setStatus('Calling...');
      else if (rec && rec.state === 'connected') setStatus('Connected');
      else if (call.relay) setStatus('Connecting through Hacko...');
      else setStatus('Connecting...');
      return;
    }
    if (call.huddle && call.peers.size === 0) {
      setStatus('In huddle. Waiting for people to join');
      return;
    }
    var joined = 1 + call.peers.size;
    var ringing = 0;
    if (call.ringing) call.ringing.forEach(function () { ringing += 1; });
    var anyConnected = false;
    call.peers.forEach(function (rec) {
      if (rec.state === 'connected') anyConnected = true;
    });
    var text = (anyConnected ? 'Connected - '
      : call.relay ? 'Connecting through Hacko... - ' : 'Connecting... - ') +
      joined + (joined === 1 ? ' person' : ' people');
    if (ringing) text += ' - ringing ' + ringing;
    if (call.peers.size === 0 && !ringing) text = 'Waiting for people to join';
    setStatus(text);
  }

  // ---- Local media -----------------------------------------------------
  function mediaError(err, what) { return plainError(err, what); }
  function attachLocalStream(stream) {
    if (!call) {
      if (stream && stream.getTracks) {
        stream.getTracks().forEach(function (t) { try { t.stop(); } catch (e) {} });
      }
      return false;
    }
    call.localStream = stream || null;
    dropAnalyser(call.localAnalyser);
    call.localAnalyser = stream ? analyserFor(stream) : null;
    call.cameraTrack = stream && stream.getVideoTracks
      ? (stream.getVideoTracks()[0] || null) : null;
    call.cameraOn = !!call.cameraTrack;
    var audio = stream && stream.getAudioTracks ? stream.getAudioTracks() : [];
    if (audio.length) {
      call.noMedia = false;
      call.noMediaReason = '';
      call.bannerText = '';
      updateBanner();
    }
    refreshLocalTile();
    renderActions();
    return audio.length > 0;
  }
  // Never throws for media problems. Returns true with a mic, false for a
  // no-media join (insecure context, denied, missing device). Callers
  // still ring / accept / join either way.
  async function acquireMedia(wantVideo) {
    if (!call) return false;
    var owner = call;
    var md = nav().mediaDevices;
    if (!md || !md.getUserMedia) {
      var reason = !isSecureContextNow()
        ? 'Microphone and camera are blocked because this page is not a ' +
          'secure context. Open Hacko over HTTPS or on localhost, not a ' +
          'plain HTTP LAN address.'
        : 'This browser does not give this page microphone access ' +
          '(getUserMedia is missing).';
      recordError(new Error(reason), 'getUserMedia unavailable');
      attachLocalStream(null);
      setNoMedia(reason);
      toast(NO_MIC_TEXT);
      return false;
    }
    if (!rtcCtor()) {
      recordError(new Error('RTCPeerConnection is not supported in this browser.'),
        'peer support');
      // Still try the mic for the local tile, and still signal. Peers
      // become placeholders with a clear failed state.
    }
    var stream = null;
    try {
      stream = await md.getUserMedia({
        audio: true,
        video: wantVideo ? { width: { ideal: 1280 }, height: { ideal: 720 } } : false
      });
    } catch (err) {
      if (wantVideo) {
        // Camera refused or missing: fall back to voice only.
        try {
          stream = await md.getUserMedia({ audio: true, video: false });
          recordError(err, 'camera fallback to audio', 'Camera');
          toast('Camera not available. Voice only.');
        } catch (err2) {
          var info2 = recordError(err2, 'microphone', 'Microphone');
          attachLocalStream(null);
          setNoMedia(info2.plain);
          toast(NO_MIC_TEXT);
          return false;
        }
      } else {
        var info = recordError(err, 'microphone', 'Microphone');
        attachLocalStream(null);
        setNoMedia(info.plain);
        toast(NO_MIC_TEXT);
        return false;
      }
    }
    if (call !== owner) {
      if (stream && stream.getTracks) {
        stream.getTracks().forEach(function (t) { try { t.stop(); } catch (e) {} });
      }
      return false;
    }
    var hasMic = attachLocalStream(stream);
    if (!hasMic) {
      setNoMedia('No microphone track was provided by this device.');
      toast(NO_MIC_TEXT);
      return false;
    }
    return true;
  }
  function hasLocalAudio() {
    return !!(call && call.localStream && call.localStream.getAudioTracks &&
      call.localStream.getAudioTracks().length);
  }
  function mediaPayload() {
    return { noMedia: !!(call && call.noMedia),
      audio: hasLocalAudio(), video: !!(call && call.cameraOn) };
  }
  function outgoingVideoTrack() {
    return call && call.sharing ? call.screenTrack
      : (call ? call.cameraTrack : null);
  }
  function setMuted(muted, silent) {
    if (!call) return false;
    var changed = call.muted !== !!muted;
    call.muted = !!muted;
    if (changed && call.relay) call.relay.pcm = [];
    if (changed && !silent) callSound(call.muted ? 'mute' : 'unmute');
    if (call.localStream && call.localStream.getAudioTracks) {
      call.localStream.getAudioTracks().forEach(function (t) {
        t.enabled = !call.muted;
      });
    }
    renderStatus();
    renderActions();
    pollSpeaking();
    return true;
  }
  function toggleMute() {
    if (!call) return;
    if (!hasLocalAudio()) {
      toast(NO_MIC_TEXT);
      showCallDiagnostics().catch(function () {});
      return;
    }
    setMuted(!call.muted);
  }
  async function toggleCamera() {
    if (!call) return;
    callSound('camera');
    if (call.cameraOn) {
      call.cameraOn = false;
      if (call.cameraTrack) {
        try { call.cameraTrack.stop(); } catch (e) {}
        call.cameraTrack = null;
      }
      if (!call.sharing) replaceVideoTrack(null);
      refreshLocalTile();
      renderActions();
      return;
    }
    var md = nav().mediaDevices;
    if (!md || !md.getUserMedia) {
      var reason = !isSecureContextNow()
        ? 'Camera is blocked because this page is not a secure context. ' +
          'Open Hacko over HTTPS or on localhost.'
        : 'Camera is not available in this browser here.';
      recordError(new Error(reason), 'camera unavailable', 'Camera');
      toast(reason);
      return;
    }
    try {
      var stream = await md.getUserMedia({
        video: { width: { ideal: 1280 }, height: { ideal: 720 } }
      });
      if (!call) {
        stream.getTracks().forEach(function (t) { try { t.stop(); } catch (e) {} });
        return;
      }
      call.cameraTrack = stream.getVideoTracks()[0] || null;
      call.cameraOn = !!call.cameraTrack;
      if (call.cameraTrack) {
        if (!call.localStream) {
          var MS = mediaStreamCtor();
          if (MS) { try { call.localStream = new MS([]); } catch (e) {} }
        }
        if (call.localStream && call.localStream.addTrack) {
          try { call.localStream.addTrack(call.cameraTrack); } catch (e) {}
        }
      }
      if (!call.sharing) replaceVideoTrack(call.cameraTrack);
      refreshLocalTile();
      renderActions();
    } catch (err) {
      recordError(err, 'camera', 'Camera');
      toast(mediaError(err, 'Camera'));
    }
  }
  // Point every peer's video sender at this track (or null). Adds a video
  // sender, which renegotiates, only when a peer has none yet. Peers
  // with no pc (RTC unsupported) are skipped, not crashed on.
  function replaceVideoTrack(track) {
    if (!call) return;
    call.peers.forEach(function (rec) {
      if (!rec.pc) return;
      try {
        if (rec.videoSender && rec.videoSender.replaceTrack) {
          var p = rec.videoSender.replaceTrack(track);
          if (p && p.catch) p.catch(function () {});
        } else if (track && rec.pc.addTrack) {
          rec.videoSender = call.localStream
            ? rec.pc.addTrack(track, call.localStream)
            : rec.pc.addTrack(track);
          if (rec.established) negotiate(rec);
        }
      } catch (e) { recordError(e, 'replace video track'); }
    });
  }
  async function toggleScreenShare() {
    unlockCallAudio();
    if (!call) return;
    if (call.sharing) { stopScreenShare(true); return; }
    var md = nav().mediaDevices;
    if (!md || !md.getDisplayMedia) {
      toast(!isSecureContextNow()
        ? 'Screen share needs a secure context (HTTPS or localhost).'
        : 'Screen share is not available in this browser.');
      return;
    }
    var stream;
    try {
      stream = await md.getDisplayMedia({ video: true, audio: false });
    } catch (err) {
      recordError(err, 'screen share', 'Screen');
      if (err && err.name !== 'NotAllowedError') {
        toast('Could not share your screen.');
      }
      return;
    }
    if (!call) {
      stream.getTracks().forEach(function (t) { try { t.stop(); } catch (e) {} });
      return;
    }
    call.screenStream = stream;
    call.screenTrack = stream.getVideoTracks()[0] || null;
    if (!call.screenTrack) { toast('Could not share your screen.'); return; }
    call.sharing = true;
    call.screenTrack.onended = function () { stopScreenShare(true); };
    callSound('share-start');
    // Relay stays up for the whole call now (see onPeerState), so
    // screen frames always have somewhere to land. Force a frame
    // straight away instead of waiting for the next tick.
    startRelay(true);
    if (call.relay) call.relay.lastFrameAt = 0;
    replaceVideoTrack(call.screenTrack);
    signalPeers('screen-start', {});
    refreshLocalTile();
    renderActions();
  }
  function stopScreenShare(notify) {
    if (!call || !call.sharing) return;
    call.sharing = false;
    callSound('share-stop');
    // Tell receivers over the relay too: the signal can lag behind
    // the frames, and a stale screen tile looks broken.
    relaySend(4, new Uint8Array([1]));
    if (call.screenTrack) {
      call.screenTrack.onended = null;
      try { call.screenTrack.stop(); } catch (e) {}
      call.screenTrack = null;
    }
    call.screenStream = null;
    replaceVideoTrack(call.cameraOn ? call.cameraTrack : null);
    if (notify) signalPeers('screen-stop', {});
    refreshLocalTile();
    renderActions();
  }

  // ---- Peer connections (perfect negotiation) --------------------------
  function setupDataChannel(rec, channel) {
    if (!channel) return null;
    rec.dataChannel = channel;
    channel.onopen = function () {
      rec.dataChannelState = 'open';
      if (!diagEl.classList.contains('hidden')) {
        showCallDiagnostics().catch(function () {});
      }
    };
    channel.onclose = function () { rec.dataChannelState = 'closed'; };
    channel.onerror = function (e) {
      recordError((e && e.error) || new Error('Data channel error.'),
        'data channel');
    };
    channel.onmessage = function (e) {
      try {
        var msg = typeof e.data === 'string' ? JSON.parse(e.data) : e.data;
        if (!msg) return;
        if (msg.kind === 'call-chat' && msg.text) {
          toast(rec.name + ': ' + msg.text);
        } else if (msg.kind === 'raise-hand') {
          toast(rec.name + ' raised their hand');
          if (rec.tile) rec.tile.note.textContent = 'hand raised';
        }
      } catch (err) {}
    };
    return channel;
  }
  function ensureDataChannel(rec) {
    if (!rec.pc || rec.dataChannel || !rec.pc.createDataChannel) return null;
    try {
      return setupDataChannel(rec, rec.pc.createDataChannel('hacko-call'));
    } catch (e) {
      recordError(e, 'create data channel');
      return null;
    }
  }
  function addLocalTracks(rec) {
    var added = 0;
    if (!rec.pc) return 0;
    if (call.localStream && call.localStream.getAudioTracks) {
      call.localStream.getAudioTracks().forEach(function (track) {
        try { rec.pc.addTrack(track, call.localStream); added += 1; }
        catch (e) { recordError(e, 'add audio track'); }
      });
    }
    var video = outgoingVideoTrack();
    if (video) {
      try {
        var stream = call.sharing ? call.screenStream : call.localStream;
        rec.videoSender = stream
          ? rec.pc.addTrack(video, stream) : rec.pc.addTrack(video);
        added += 1;
      } catch (e) { recordError(e, 'add video track'); }
    }
    if (added === 0) {
      // No-media join: a data channel gives the peer something to
      // negotiate and carries call chat / raise hand. The initiator
      // creates it; the other side receives it via ondatachannel, or
      // creates one after answering if none arrived.
      rec.wantDataChannel = true;
      if (rec.initiator) ensureDataChannel(rec);
    }
    return added;
  }
  function negotiate(rec) {
    var pc = rec && rec.pc;
    if (!call || !pc) return Promise.resolve(false);
    if (rec.makingOffer && rec.negotiatePromise) {
      rec.negotiationPending = true;
      return rec.negotiatePromise;
    }
    if (pc.signalingState !== 'stable') {
      // Do not drop the request (camera or screen added before the
      // answer lands). Run it when signaling is stable again.
      rec.negotiationPending = true;
      return Promise.resolve(false);
    }
    rec.negotiationPending = false;
    rec.makingOffer = true;
    rec.negotiatePromise = (async function () {
      try {
        var offer = await pc.createOffer(
          rec.wantIceRestart ? { iceRestart: true } : undefined);
        rec.wantIceRestart = false;
        if (!call || pc.signalingState !== 'stable') return false;
        await pc.setLocalDescription(offer);
        if (!pc.localDescription) {
          throw new Error('No local offer was created.');
        }
        rec.offerSent = await signal(rec.id, 'offer',
          Object.assign({
            type: pc.localDescription.type, sdp: pc.localDescription.sdp,
            video: call.cameraOn, huddle: !!call.huddle
          }, mediaPayload()),
          { quiet: true });
        if (!rec.offerSent && call) {
          setStatus('Could not start the call. Tap Call check, then Cancel.');
          renderActions();
        }
        return rec.offerSent;
      } catch (e) {
        recordError(e, 'create offer');
        if (call) {
          setStatus('Could not start the call. Tap Call check, then Cancel.');
          renderActions();
        }
        return false;
      } finally {
        rec.makingOffer = false;
        rec.negotiatePromise = null;
      }
    })();
    return rec.negotiatePromise;
  }
  async function flushIce(rec) {
    if (!rec.pc || !rec.pc.remoteDescription) return;
    var queued = rec.pendingIce;
    rec.pendingIce = [];
    for (var i = 0; i < queued.length; i++) {
      try { await rec.pc.addIceCandidate(queued[i]); } catch (e) {}
    }
  }

  // ---- Tunnel media relay fallback ------------------------------------
  // Direct WebRTC and TURN first. If ICE is not connected in a few
  // seconds (different networks, Actions plus quick tunnel), media
  // goes through Hacko itself over a WebSocket on this same origin:
  // audio as 16kHz PCM, video and screen as JPEG frames. Lower
  // quality than WebRTC, but it connects through anything HTTPS can.
  function relayWsUrl() {
    var l = loc();
    var proto = l.protocol === 'https:' ? 'wss:' : 'ws:';
    return proto + '//' + l.host + '/api/call/relay?room=' +
      encodeURIComponent(call.room) + '&callId=' +
      encodeURIComponent(call.callId);
  }
  function relaySend(kind, bytes) {
    var relay = call && call.relay;
    if (!relay || !relay.ws || relay.ws.readyState !== 1) return false;
    // Backpressure: a screen frame is big. Queueing audio behind
    // megabytes of old frames is what made audio arrive in bursts
    // and then gap. Drop stale media instead of queueing it:
    // video/screen first, then audio, presence/control always go.
    var buffered = relay.ws.bufferedAmount || 0;
    if ((kind === 2 || kind === 3) && buffered > 262144) return false;
    if (kind === 1 && buffered > 524288) return false;
    if (bytes.length > 200000) return false;
    var out = new Uint8Array(bytes.length + 1);
    out[0] = kind;
    out.set(bytes, 1);
    try { relay.ws.send(out.buffer); return true; } catch (e) { return false; }
  }
  function relayPeerStream(rec) {
    if (rec.relayStream) return rec.relayStream;
    var MS = mediaStreamCtor();
    if (!MS || typeof document === 'undefined') return null;
    try {
      rec.relayCtx = ensureAudioCtx();
      if (!rec.relayCtx) return null;
      if (rec.relayCtx.resume) rec.relayCtx.resume().catch(function () {});
      rec.relayDest = rec.relayCtx.createMediaStreamDestination();
      rec.relayCanvas = document.createElement('canvas');
      rec.relayCanvas.width = 480; rec.relayCanvas.height = 270;
      var tracks = [];
      if (rec.relayCanvas.captureStream) {
        var vs = rec.relayCanvas.captureStream(10);
        if (vs && vs.getVideoTracks) tracks = tracks.concat(vs.getVideoTracks());
      }
      if (rec.relayDest.stream && rec.relayDest.stream.getAudioTracks)
        tracks = tracks.concat(rec.relayDest.stream.getAudioTracks());
      rec.relayStream = new MS(tracks);
      rec.relayNextAt = 0;
      return rec.relayStream;
    } catch (e) { recordError(e, 'relay playback'); return null; }
  }
  function relayPlayAudio(rec, bytes) {
    var stream = relayPeerStream(rec);
    if (!stream || !rec.relayCtx) return;
    var samples = Math.floor(bytes.length / 2);
    if (!samples) return;
    try {
      var buffer = rec.relayCtx.createBuffer(1, samples, 16000);
      var data = buffer.getChannelData(0);
      var view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      for (var i = 0; i < samples; i++)
        data[i] = view.getInt16(i * 2, true) / 32768;
      if (!rec.relayGain && rec.relayCtx.createGain) {
        rec.relayGain = rec.relayCtx.createGain();
        rec.relayGain.gain.value = 0.9;
        rec.relayGain.connect(rec.relayCtx.destination);
        if (rec.relayDest) rec.relayGain.connect(rec.relayDest);
      }
      var src = rec.relayCtx.createBufferSource();
      src.buffer = buffer;
      src.connect(rec.relayGain || rec.relayCtx.destination);
      var now = rec.relayCtx.currentTime;
      // Jitter buffer: keep about 120ms queued so tunnel jitter
      // does not chop words. If we fall behind, restart the queue
      // at 120ms. If we run more than 450ms ahead (a burst after
      // a stall), drop this chunk and pull the queue back instead
      // of leaving nextAt stranded in the future, which muted
      // everything until the clock caught up.
      if (!rec.relayNextAt || rec.relayNextAt < now + 0.02)
        rec.relayNextAt = now + 0.12;
      if (rec.relayNextAt > now + 0.45) {
        rec.relayNextAt = now + 0.12;
        return;
      }
      src.start(rec.relayNextAt);
      rec.relayNextAt += samples / 16000;
      rec.relayPlayed = (rec.relayPlayed || 0) + 1;
    } catch (e) {}
  }
  function relayShowFrame(rec, bytes, isScreen) {
    try {
      if (!bytes || bytes.length < 4 || bytes[0] !== 0xff ||
          bytes[1] !== 0xd8) return; // not a JPEG frame
      ensurePeerTile(rec);
      var blob = new Blob([bytes], { type: 'image/jpeg' });
      var url = URL.createObjectURL(blob);
      rec.hasVideo = true;
      rec.screen = !!isScreen;
      rec.lastFrameAt = Date.now();
      if (rec.tile && rec.tile.relayImg) {
        var img = rec.tile.relayImg;
        var oldUrl = rec.relayFrameUrl;
        var seq = (rec.frameSeq = (rec.frameSeq || 0) + 1);
        rec.relayFrameUrl = url;
        rec.relayFrameShown = true;
        img.onload = function () {
          if (oldUrl && oldUrl !== rec.relayFrameUrl)
            URL.revokeObjectURL(oldUrl);
        };
        img.onerror = function () {
          // A frame that will not decode must not leave a black
          // tile pretending to be a screen. Fall back to the
          // initial until the next good frame lands.
          if (rec.frameSeq === seq) {
            rec.relayFrameShown = false;
            refreshPeerTile(rec);
          }
          URL.revokeObjectURL(url);
        };
        img.src = url;
      } else {
        URL.revokeObjectURL(url);
      }
      refreshPeerTile(rec);
    } catch (e) {}
  }
  function relayClearFrame(rec) {
    rec.relayFrameShown = false;
    rec.frameSeq = (rec.frameSeq || 0) + 1;
    if (rec.relayFrameUrl) {
      try { URL.revokeObjectURL(rec.relayFrameUrl); } catch (e) {}
      rec.relayFrameUrl = null;
    }
    if (rec.tile && rec.tile.relayImg)
      rec.tile.relayImg.classList.add('hidden');
  }
  function relayMarkConnected(rec) {
    if (!call || call.peers.get(rec.id) !== rec) return;
    if (call.relay) call.relay.peerSeen = true;
    if (!rec.joinSoundDone && call.phase !== 'incoming') {
      rec.joinSoundDone = true;
      callSound('join');
    }
    if (rec.directConnected) return;
    rec.relayConnected = true;
    rec.state = 'connected';
    rec.established = true;
    if (call.phase === 'outgoing') call.phase = 'active';
    refreshPeerTile(rec);
    peopleStatus();
    setStatus(call.mode === 'dm' ? 'Connected' : call.statusText);
    renderActions();
  }
  function relayOnFrame(data) {
    if (!call || !data || data.byteLength < 3) return;
    var bytes = new Uint8Array(data);
    var kind = bytes[0];
    var idLen = bytes[1];
    if (bytes.length < 2 + idLen) return;
    var fromId = '';
    for (var i = 0; i < idLen; i++) fromId += String.fromCharCode(bytes[2 + i]);
    if (!fromId || fromId === myId()) return;
    var rec = call.peers.get(fromId);
    if (!rec) rec = createPeer(fromId, false);
    if (!rec) return;
    if (call.relay) call.relay.peerSeen = true;
    if (kind === 0) { relayMarkConnected(rec); return; }
    var payload = bytes.slice(2 + idLen);
    if (kind === 4) {
      // Control: 1 = screen stopped. Clear at once.
      if (payload[0] === 1) {
        rec.screen = false;
        relayClearFrame(rec);
        rec.hasVideo = false;
        refreshPeerTile(rec);
      }
      relayMarkConnected(rec);
      return;
    }
    var stream = relayPeerStream(rec);
    if (stream && !rec.directConnected) rec.remoteStream = stream;
    if (kind === 1) {
      if (!rec.directConnected) relayPlayAudio(rec, payload);
    } else {
      relayShowFrame(rec, payload, kind === 3);
    }
    relayMarkConnected(rec);
  }
  function relayAnyPeerNeedsRelay() {
    // Audio/camera relay frames only when someone cannot hear us
    // direct. Screen frames always go on the relay: the receiver
    // may have no direct video track at all (audio-only call, then
    // share), and that is exactly where screen share showed
    // nothing. Presence keeps the socket warm either way.
    if (!call || call.peers.size === 0) return true;
    var need = false;
    call.peers.forEach(function (rec) {
      if (!rec.directConnected) need = true;
    });
    return need;
  }
  function relayStartCapture(relay) {
    // Audio: mic to 16kHz PCM in 50ms chunks. Resample by averaging
    // the samples in each output step (plain decimation aliased and
    // sounded rough at 44.1kHz). Backlog is capped: stale audio is
    // dropped, never queued behind a stall.
    try {
      if (!relay.audioNode && call.localStream && hasLocalAudio()) {
        relay.audioCtx = ensureAudioCtx();
        if (!relay.audioCtx) throw new Error('No AudioContext');
        if (relay.audioCtx.resume) relay.audioCtx.resume().catch(function () {});
        relay.audioSrc = relay.audioCtx.createMediaStreamSource(call.localStream);
        relay.audioNode = relay.audioCtx.createScriptProcessor(4096, 1, 1);
        relay.pcm = [];
        relay.audioNode.onaudioprocess = function (e) {
          if (!call || call.relay !== relay) return;
          if (call.muted || call.noMedia || !relayAnyPeerNeedsRelay()) {
            relay.pcm = [];
            return;
          }
          if (!relay.peerSeen && call.phase !== 'active') return;
          var input = e.inputBuffer.getChannelData(0);
          var ratio = relay.audioCtx.sampleRate / 16000;
          var outLen = Math.floor(input.length / ratio);
          for (var i = 0; i < outLen; i++) {
            var from = Math.floor(i * ratio);
            var to = Math.min(input.length,
              Math.max(from + 1, Math.floor((i + 1) * ratio)));
            var sum = 0;
            for (var k = from; k < to; k++) sum += input[k];
            var v = Math.max(-1, Math.min(1, sum / (to - from)));
            relay.pcm.push(v < 0 ? v * 32768 : v * 32767);
          }
          if (relay.pcm.length > 4800)
            relay.pcm.splice(0, relay.pcm.length - 4800);
          while (relay.pcm.length >= 800) {
            var chunk = relay.pcm.splice(0, 800);
            var buf = new ArrayBuffer(1600);
            var view = new DataView(buf);
            for (var j = 0; j < 800; j++) view.setInt16(j * 2, chunk[j], true);
            relaySend(1, new Uint8Array(buf));
          }
        };
        relay.audioSrc.connect(relay.audioNode);
        var sink = relay.audioCtx.createGain ?
          relay.audioCtx.createGain() : null;
        if (sink) {
          sink.gain.value = 0;
          relay.audioNode.connect(sink);
          sink.connect(relay.audioCtx.destination);
        } else {
          relay.audioNode.connect(relay.audioCtx.destination);
        }
      }
    } catch (e) { recordError(e, 'relay audio capture'); }
    // Video and screen: JPEG frames. Screen 5 a second, camera 4.
    // One encode at a time, size capped well under the server frame
    // limit, quality and scale step down when frames run big and
    // back up when they run small. Sending 960px quality 0.72 at
    // 8fps produced frames over the server limit, which closed the
    // relay socket: screen share died and audio went with it.
    if (relay.videoTimer) return;
    if (!relay.capCanvas) relay.capCanvas = document.createElement('canvas');
    relay.quality = 0.6;
    relay.scaleStep = 1;
    relay.encoding = false;
    relay.lastFrameAt = 0;
    var sendFrame = function (kind) {
      relay.encoding = true;
      relay.capCanvas.toBlob(function (blob) {
        relay.encoding = false;
        if (!blob || !call || call.relay !== relay) return;
        if (blob.size > 160000) {
          // Too big to send. Step down and let the next tick retry
          // smaller instead of killing the socket.
          relay.quality = Math.max(0.35, relay.quality - 0.12);
          if (relay.quality <= 0.36)
            relay.scaleStep = Math.max(0.5, relay.scaleStep - 0.15);
          return;
        }
        if (blob.size < 60000 && relay.quality < 0.68)
          relay.quality = Math.min(0.68, relay.quality + 0.03);
        relay.lastFrameAt = Date.now();
        blob.arrayBuffer().then(function (buf) {
          if (call && call.relay === relay)
            relaySend(kind, new Uint8Array(buf));
        }).catch(function () {});
      }, 'image/jpeg', relay.quality);
    };
    var drawAndSend = function (source, vw, vh, kind) {
      var maxW = (kind === 3 ? 1280 : 480) * relay.scaleStep;
      var maxH = (kind === 3 ? 720 : 270) * relay.scaleStep;
      var scale = Math.min(1, maxW / vw, maxH / vh);
      relay.capCanvas.width = Math.max(2, Math.round(vw * scale));
      relay.capCanvas.height = Math.max(2, Math.round(vh * scale));
      relay.capCanvas.getContext('2d')
        .drawImage(source, 0, 0, relay.capCanvas.width, relay.capCanvas.height);
      sendFrame(kind);
    };
    relay.videoTimer = setInterval(function () {
      if (!call || call.relay !== relay || relay.encoding) return;
      if (!relay.peerSeen && call.phase !== 'active') return;
      var sharing = !!call.sharing;
      if (!sharing && !relayAnyPeerNeedsRelay()) return;
      var minGap = sharing ? 200 : 250;
      if (Date.now() - relay.lastFrameAt < minGap) return;
      var track = outgoingVideoTrack();
      if (!track || track.readyState !== 'live' || track.enabled === false)
        return;
      var kind = sharing ? 3 : 2;
      try {
        // ImageCapture grabs the track frame directly. Drawing from
        // a tiny hidden video element is the path that can stay
        // black in Chrome, so it is only the fallback now.
        if (typeof ImageCapture !== 'undefined' && track.kind === 'video') {
          if (relay.capTrack !== track) {
            relay.capTrack = track;
            try { relay.imageCapture = new ImageCapture(track); }
            catch (e) { relay.imageCapture = null; }
          }
          if (relay.imageCapture && relay.imageCapture.grabFrame) {
            relay.encoding = true;
            relay.imageCapture.grabFrame().then(function (bitmap) {
              relay.encoding = false;
              if (!call || call.relay !== relay || !bitmap) return;
              drawAndSend(bitmap, bitmap.width, bitmap.height, kind);
              if (bitmap.close) bitmap.close();
            }).catch(function () {
              relay.imageCapture = null;
              relay.encoding = false;
            });
            return;
          }
        }
        if (!relay.capVideo) {
          relay.capVideo = document.createElement('video');
          relay.capVideo.muted = true;
          relay.capVideo.playsInline = true;
          relay.capVideo.autoplay = true;
          relay.capVideo.style.cssText =
            'position:fixed;width:160px;height:90px;opacity:0;' +
            'pointer-events:none;left:0;bottom:0;z-index:-1';
          if (document.body) document.body.appendChild(relay.capVideo);
        }
        var MS = mediaStreamCtor();
        if (relay.capTrack !== track) {
          relay.capTrack = track;
          relay.capVideo.srcObject = MS ? new MS([track]) : null;
          var p = relay.capVideo.play && relay.capVideo.play();
          if (p && p.catch) p.catch(function () {});
        }
        if (relay.capVideo.paused && relay.capVideo.play) {
          var pp = relay.capVideo.play();
          if (pp && pp.catch) pp.catch(function () {});
        }
        if (relay.capVideo.readyState < 2) return;
        var vw = relay.capVideo.videoWidth, vh = relay.capVideo.videoHeight;
        if (!vw || !vh) return;
        drawAndSend(relay.capVideo, vw, vh, kind);
      } catch (e) { relay.encoding = false; }
    }, 100);
  }
  function stopRelay() {
    if (!call || !call.relay) return;
    var relay = call.relay;
    call.relay = null;
    clearInterval(relay.videoTimer);
    clearInterval(relay.keepTimer);
    clearTimeout(relay.failTimer);
    try { if (relay.audioNode) relay.audioNode.disconnect(); } catch (e) {}
    try { if (relay.audioSrc) relay.audioSrc.disconnect(); } catch (e) {}
    // Shared AudioContext stays open for the next call; closing it
    // would need a fresh user gesture to ever run again.
    relay.imageCapture = null;
    relay.encoding = false;
    try {
      if (relay.capVideo) {
        relay.capVideo.srcObject = null;
        if (relay.capVideo.remove) relay.capVideo.remove();
      }
    } catch (e) {}
    if (relay.ws) {
      relay.ws.onopen = relay.ws.onmessage = null;
      relay.ws.onclose = relay.ws.onerror = null;
      try { relay.ws.close(); } catch (e) {}
    }
  }
  function startRelay(force) {
    if (!call || call.relay || call.phase === 'incoming') return false;
    if (typeof WebSocket === 'undefined') return false;
    var anyUnconnected = false;
    call.peers.forEach(function (rec) {
      if (!rec.directConnected) anyUnconnected = true;
    });
    if (!force && !anyUnconnected && call.peers.size) return false;
    if (call.phase !== 'outgoing') setStatus('Connecting through Hacko...');
    var relay = { ws: null, retries: 0, videoTimer: null,
      keepTimer: null, failTimer: null, peerSeen: false };
    call.relay = relay;
    var connect = function () {
      if (!call || call.relay !== relay) return;
      var ws;
      try { ws = new WebSocket(relayWsUrl()); }
      catch (e) { recordError(e, 'relay connect'); return; }
      relay.ws = ws;
      ws.binaryType = 'arraybuffer';
      ws.onopen = function () {
        if (!call || call.relay !== relay) return;
        relay.retries = 0;
        if (call.phase !== 'outgoing')
          setStatus('Connecting through Hacko...');
        relayStartCapture(relay);
        // Presence frame straight away, then every second. Connected
        // must not depend on mic frames: a muted or no-mic peer
        // sends no audio, and a suspended capture sends nothing.
        relaySend(0, new Uint8Array(0));
        clearInterval(relay.keepTimer);
        relay.keepTimer = setInterval(function () {
          if (!call || call.relay !== relay) return;
          relaySend(0, new Uint8Array(0));
          var ctx = ensureAudioCtx();
          if (ctx && ctx.state === 'suspended' && ctx.resume)
            ctx.resume().catch(function () {});
          if (hasLocalAudio() && !relay.audioNode)
            relayStartCapture(relay);
        }, 1000);
        clearTimeout(relay.failTimer);
        relay.failTimer = setTimeout(function () {
          if (!call || call.relay !== relay || relay.peerSeen) return;
          var stuck = null;
          call.peers.forEach(function (rec) {
            if (rec.state !== 'connected' && !stuck) stuck = rec;
          });
          if (stuck) markFailed(stuck);
        }, 20000);
      };
      ws.onmessage = function (e) {
        if (!call || call.relay !== relay) return;
        if (typeof e.data === 'string') {
          try {
            var msg = JSON.parse(e.data);
            var seenIds = [];
            if (msg.type === 'peer-join' && msg.userId) {
              seenIds = [msg.userId];
              // Late joiner while we share: tell them, and push a
              // frame now instead of leaving a blank tile.
              if (call.sharing) {
                signal(msg.userId, 'screen-start', {}, { quiet: true });
                relay.lastFrameAt = 0;
              }
            }
            if (msg.type === 'peer-leave' && msg.userId) {
              var gone = call.peers.get(msg.userId);
              if (gone) {
                // Their relay dropped: clear any screen frame they
                // left behind and reset playback queue. The call
                // itself stays up on signaling/direct.
                gone.relayConnected = false;
                gone.screen = false;
                gone.relayNextAt = 0;
                relayClearFrame(gone);
                refreshPeerTile(gone);
              }
            }
            if (msg.type === 'hello' && msg.peers) seenIds = msg.peers;
            if (seenIds.length) {
              relay.peerSeen = true;
              if (call.phase === 'outgoing') call.phase = 'active';
              seenIds.forEach(function (id) {
                var rec = call.peers.get(id);
                if (rec) relayMarkConnected(rec);
              });
            }
          } catch (err) {}
          return;
        }
        relayOnFrame(e.data);
      };
      ws.onerror = function () {};
      ws.onclose = function () {
        if (!call || call.relay !== relay) return;
        clearInterval(relay.keepTimer);
        relay.peerSeen = false;
        // Tunnel hiccup must not kill the call. Keep reconnecting
        // with backoff while the call is up; presence frames mark
        // connected again when the socket returns.
        relay.retries += 1;
        setTimeout(connect, Math.min(1000 * relay.retries, 5000));
      };
    };
    connect();
    return true;
  }
  function scheduleRelayFallback(rec) {
    // Relay runs in parallel with WebRTC from the start. First path
    // that connects wins; direct stops the relay, relay marks
    // connected if ICE cannot cross networks. Waiting 6s first
    // left Sami staring at Connecting, then failed anyway.
    startRelay();
    clearTimeout(rec.connectTimer);
    rec.connectTimer = setTimeout(function () {
      if (!call || call.peers.get(rec.id) !== rec) return;
      if (!rec.directConnected) startRelay();
    }, 3000);
  }
  function createPeer(id, initiator) {
    if (!call || !id) return null;
    var existing = call.peers.get(id);
    if (existing) return existing;
    var MS = mediaStreamCtor();
    var remoteStream = null;
    try { remoteStream = MS ? new MS([]) : null; } catch (e) {}
    var rec = {
      id: id, name: nameOf(id), pc: null, initiator: !!initiator,
      polite: String(myId()) < String(id),
      makingOffer: false, ignoreOffer: false, established: false,
      pendingIce: ((call.earlyIce && call.earlyIce[id]) || []).slice(),
      remoteStream: remoteStream, videoSender: null,
      dataChannel: null, dataChannelState: 'none', wantDataChannel: false,
      state: 'connecting', screen: false, hasVideo: false, relayConnected: false,
      tile: null, iceRestarts: 0, dropTimer: null, queuedOffer: null
    };
    delete call.earlyIce[id];
    var ringing = call.ringing.get(id);
    if (ringing && ringing.tile) rec.tile = ringing.tile;
    call.ringing.delete(id);
    clearTimeout(call.endTimer);
    call.peers.set(id, rec);
    ensurePeerTile(rec);
    scheduleRelayFallback(rec);
    peopleStatus();
    renderActions();
    // ICE config may need a fetch; the peer is registered first so
    // signals arriving meanwhile queue instead of being dropped.
    rec.ready = (async function () {
      try {
        var servers = await iceServers();
        if (!call || call.peers.get(id) !== rec) return;
        var RTC = rtcCtor();
        if (!RTC) {
          recordError(new Error(
            'RTCPeerConnection is not supported in this browser.'),
            'create peer');
          rec.state = 'failed';
          setStatus('This browser cannot do call media. You are still ' +
            'joined for call chat/raise hand. Tap Call check.');
          refreshPeerTile(rec);
          renderActions();
          return;
        }
        var pc = new RTC({ iceServers: servers });
        rec.pc = pc;
        pc.ontrack = function (e) {
          var track = e && e.track;
          if (!track) return;
          if (!rec.remoteStream) {
            var MS2 = mediaStreamCtor();
            try { rec.remoteStream = MS2 ? new MS2([]) : null; } catch (err) {}
          }
          if (rec.remoteStream && rec.remoteStream.getTracks &&
              rec.remoteStream.getTracks().indexOf(track) < 0) {
            try { rec.remoteStream.addTrack(track); } catch (err) {}
          }
          if (track.kind === 'audio') {
            dropAnalyser(rec.analyser);
            rec.analyser = analyserFor(rec.remoteStream);
          }
          if (track.kind === 'video') {
            rec.hasVideo = track.readyState === 'live' && !track.muted;
            track.onunmute = function () { rec.hasVideo = true; refreshPeerTile(rec); };
            track.onmute = function () { rec.hasVideo = false; refreshPeerTile(rec); };
            track.onended = function () { rec.hasVideo = false; refreshPeerTile(rec); };
          }
          refreshPeerTile(rec);
        };
        pc.ondatachannel = function (e) {
          setupDataChannel(rec, e && e.channel);
        };
        pc.onicecandidate = function (e) {
          if (e && e.candidate) {
            var json = e.candidate.toJSON ? e.candidate.toJSON() : e.candidate;
            signal(id, 'ice', {
              candidate: json.candidate, sdpMid: json.sdpMid,
              sdpMLineIndex: json.sdpMLineIndex,
              usernameFragment: json.usernameFragment
            }, { quiet: true });
          } else {
            signal(id, 'ice', { candidate: null }, { quiet: true });
          }
        };
        pc.onnegotiationneeded = function () {
          if (rec.initiator || rec.established) negotiate(rec);
        };
        pc.onconnectionstatechange = function () { onPeerState(rec); };
        pc.oniceconnectionstatechange = function () {
          if (pc.iceConnectionState === 'failed' ||
              pc.iceConnectionState === 'disconnected' ||
              pc.iceConnectionState === 'connected' ||
              pc.iceConnectionState === 'completed') onPeerState(rec);
        };
        pc.onsignalingstatechange = function () {
          if (pc.signalingState === 'stable') {
            rec.ignoreOffer = false;
            if (rec.negotiationPending) {
              rec.negotiationPending = false;
              negotiate(rec);
            }
          }
          if (!diagEl.classList.contains('hidden')) {
            showCallDiagnostics().catch(function () {});
          }
        };
        pc.onicecandidateerror = function (e) {
          // TURN refused or unreachable shows up here (401, blocked
          // ports). Keep the last one for Call check.
          rec.iceError = {
            url: (e && e.url) || '', code: (e && e.errorCode) || 0,
            text: (e && e.errorText) || ''
          };
        };
        addLocalTracks(rec);
        if (call.sharing) signal(id, 'screen-start', {}, { quiet: true });
        if (rec.queuedOffer) {
          var offer = rec.queuedOffer;
          rec.queuedOffer = null;
          await handleOffer(rec, offer);
        }
        await flushIce(rec);
        if (rec.initiator) rec.offerPromise = negotiate(rec);
      } catch (e) {
        recordError(e, 'create peer');
        rec.state = 'failed';
        if (call && call.peers.get(id) === rec) {
          setStatus('Could not create the call connection. Tap Call check.');
          refreshPeerTile(rec);
          renderActions();
        }
      }
    })();
    return rec;
  }
  function retryPeer(rec, automatic) {
    if (!call || !rec.pc || call.peers.get(rec.id) !== rec) return;
    if (!automatic) rec.iceRestarts = 0;
    rec.state = 'connecting';
    rec.wantIceRestart = true;
    setStatus('Connecting...');
    if (!automatic) { stopRelay(); startRelay(); }
    scheduleRelayFallback(rec);
    refreshPeerTile(rec);
    renderActions();
    try { if (rec.pc.restartIce) rec.pc.restartIce(); } catch (e) {}
    if (rec.initiator || rec.established) {
      negotiate(rec);
    } else {
      // We never got an offer through. Ask them to offer again.
      signal(rec.id, 'join',
        Object.assign({ huddle: !!call.huddle }, mediaPayload()),
        { quiet: true });
    }
  }
  function markFailed(rec) {
    if (rec.relayConnected || rec.directConnected) return;
    rec.state = 'failed';
    setStatus('Failed to connect. Check your connection, then Retry.');
    refreshPeerTile(rec);
    renderActions();
  }
  function onPeerState(rec) {
    if (!call || !rec.pc) return;
    var stateName = rec.pc.connectionState;
    var iceState = rec.pc.iceConnectionState;
    if (stateName === 'connected' || iceState === 'connected' ||
        iceState === 'completed') {
      clearTimeout(rec.dropTimer);
      clearTimeout(rec.connectTimer);
      rec.state = 'connected';
      rec.established = true;
      rec.directConnected = true;
      rec.relayConnected = false;
      // Relay socket stays up for the whole call. Stopping it here
      // left the receiver with no relay when the other side later
      // shared their screen: frames were sent to a room the
      // receiver had left, and screen share showed nothing.
      // Audio/camera frames are gated instead, presence is tiny.
      if (!rec.joinSoundDone) {
        rec.joinSoundDone = true;
        callSound('join');
      }
      startRelay(true);
      rec.iceRestarts = 0;
      if (call.phase === 'outgoing') call.phase = 'active';
      refreshPeerTile(rec);
      peopleStatus();
      renderActions();
    } else if (stateName === 'disconnected' || iceState === 'disconnected') {
      rec.directConnected = false;
      if (rec.relayConnected) {
        rec.state = 'connected';
        peopleStatus();
        return;
      }
      if (rec.state === 'connected' || rec.state === 'connecting') {
        setStatus('Reconnecting...');
      }
      clearTimeout(rec.dropTimer);
      rec.dropTimer = setTimeout(function () {
        if (!call || !rec.pc) return;
        if (rec.pc.connectionState === 'connected') return;
        // Still down after a grace period: restart ICE once, then
        // show Failed with a Retry button instead of dropping silently.
        startRelay();
        if (rec.iceRestarts < 3) {
          rec.iceRestarts += 1;
          retryPeer(rec, true);
          rec.dropTimer = setTimeout(function () {
            if (call && rec.pc && rec.pc.connectionState !== 'connected' &&
                rec.state !== 'connected') markFailed(rec);
          }, 10000);
        } else {
          markFailed(rec);
        }
      }, 5000);
    } else if (stateName === 'failed' || iceState === 'failed') {
      rec.directConnected = false;
      clearTimeout(rec.dropTimer);
      if (rec.relayConnected) {
        rec.state = 'connected';
        startRelay();
        peopleStatus();
        renderActions();
        return;
      }
      if (rec.iceRestarts < 3) {
        // Automatic ICE restarts before asking the user.
        rec.iceRestarts += 1;
        setStatus('Reconnecting...');
        rec.wantIceRestart = true;
        try { if (rec.pc.restartIce) rec.pc.restartIce(); } catch (e) {}
        if (rec.initiator || rec.established) negotiate(rec);
        if (startRelay()) {
          setStatus('Connecting through Hacko...');
          rec.state = 'connecting';
          refreshPeerTile(rec);
          renderActions();
        } else {
          rec.dropTimer = setTimeout(function () {
            if (call && rec.pc && rec.state !== 'connected') markFailed(rec);
          }, 8000);
          markFailed(rec);
        }
      } else {
        markFailed(rec);
      }
    } else if (stateName === 'closed') {
      dropPeer(rec, false);
    }
  }
  function dropPeer(rec, announce) {
    if (!call || call.peers.get(rec.id) !== rec) return;
    callSound('leave');
    relayClearFrame(rec);
    clearTimeout(rec.dropTimer);
    clearTimeout(rec.connectTimer);
    dropAnalyser(rec.analyser);
    rec.analyser = null;
    rec.speaking = false;
    call.peers.delete(rec.id);
    if (rec.pc) { try { rec.pc.close(); } catch (e) {} rec.pc = null; }
    if (rec.dataChannel) { try { rec.dataChannel.close(); } catch (e) {} }
    if (rec.tile) {
      if (rec.tile.tile.remove) rec.tile.tile.remove();
      rec.tile = null;
    }
    if (announce) {
      signal(rec.id, call.mode === 'group' ? 'leave' : 'hangup', {}, { quiet: true });
    }
    if (call.mode === 'dm') {
      if (announce) toast('Call ended.');
      cleanup();
      return;
    }
    toast(rec.name + ' left the call.');
    peopleStatus();
    renderActions();
    maybeEndGroup();
  }
  async function handleOffer(rec, desc) {
    if (!rec) return;
    if (!desc || !desc.type || !desc.sdp) {
      recordError(new Error('Received a call offer with no session description.'),
        'handle offer');
      return;
    }
    if (!rec.pc) { rec.queuedOffer = desc; return; }
    var pc = rec.pc;
    var collision = rec.makingOffer || pc.signalingState !== 'stable';
    rec.ignoreOffer = !rec.polite && collision;
    if (rec.ignoreOffer) return;
    try {
      await pc.setRemoteDescription(desc); // Polite side rolls back here.
      await flushIce(rec);
      var answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      rec.established = true;
      if (!pc.localDescription) throw new Error('No local answer was created.');
      await signal(rec.id, 'answer',
        Object.assign({
          type: pc.localDescription.type, sdp: pc.localDescription.sdp
        }, mediaPayload()),
        { quiet: true });
      // No local tracks and no data channel arrived with the offer:
      // create one now; negotiationneeded renegotiates because we are
      // established.
      if (rec.wantDataChannel && !rec.dataChannel) ensureDataChannel(rec);
    } catch (e) {
      recordError(e, 'handle offer');
      if (call) setStatus('Could not answer the call media. Tap Call check.');
    }
  }

  // ---- Call lifecycle --------------------------------------------------
  // Minimised call is a small bar in the corner. The overlay stops
  // covering the app, so channels, DMs and messaging work while the
  // call or huddle keeps running.
  function setCallMinimized(minimized) {
    if (!call || call.phase === 'incoming') return false;
    call.minimized = !!minimized;
    overlay.classList.toggle('call-mini', call.minimized);
    renderActions();
    return true;
  }
  H.minimizeCall = function () { return setCallMinimized(true); };
  H.openCall = function () { return setCallMinimized(false); };
  H.callMinimized = function () { return !!(call && call.minimized); };
  function beginCall(mode, room, title, phase) {
    diagOnly = false;
    call = {
      mode: mode, room: room, title: title, phase: phase,
      callId: newCallId(), peers: new Map(), ringing: new Map(),
      earlyIce: {}, earlyOffers: {}, localStream: null, cameraTrack: null,
      cameraOn: false, noMedia: false, noMediaReason: '', bannerText: '',
      screenStream: null, screenTrack: null, sharing: false, muted: false,
      startedAt: Date.now(), statusText: '', timer: null, ringTimer: null,
      endTimer: null, broadcastRing: false,
      localTile: null, incoming: null, participants: [], callerId: null,
      wantVideo: false, huddle: false, onEnded: null, minimized: false,
      localAnalyser: null, localSpeaking: false, speakingTimer: null, relay: null
    };
    attachOverlay();
    refreshEls();
    if (els.grid) {
      els.grid.innerHTML = '';
      els.grid.classList.remove('hidden');
    }
    call.localTile = makeTile('You');
    call.localTile.video.muted = true;
    if (els.grid) els.grid.appendChild(call.localTile.tile);
    updateBanner();
    call.timer = setInterval(renderStatus, 1000);
    call.iceTimer = setInterval(function () {
      refreshIceForCall().catch(function () {});
    }, 60000);
    call.speakingTimer = setInterval(pollSpeaking, 150);
    renderChrome();
    refreshLocalTile();
    return call;
  }
  function cleanup() {
    stopRingSound();
    refreshEls();
    if (!call) {
      if (!diagOnly) overlay.classList.add('hidden');
      updateBanner();
      return;
    }
    var old = call;
    call = null;
    clearInterval(old.timer);
    clearInterval(old.iceTimer);
    clearInterval(old.speakingTimer);
    dropAnalyser(old.localAnalyser);
    clearTimeout(old.ringTimer);
    clearTimeout(old.ackTimer);
    clearTimeout(old.endTimer);
    var keepCall = call; call = old; stopRelay(); call = keepCall;
    if (old.peers) old.peers.forEach(function (rec) {
      clearTimeout(rec.dropTimer);
      dropAnalyser(rec.analyser);
      if (rec.dataChannel) { try { rec.dataChannel.close(); } catch (e) {} }
      if (rec.pc) { try { rec.pc.close(); } catch (e) {} }
    });
    [old.localStream, old.screenStream].forEach(function (stream) {
      if (stream && stream.getTracks) {
        stream.getTracks().forEach(function (t) {
          try { t.stop(); } catch (e) {}
        });
      }
    });
    if (old.cameraTrack) { try { old.cameraTrack.stop(); } catch (e) {} }
    if (old.screenTrack) { try { old.screenTrack.stop(); } catch (e) {} }
    if (els.grid) els.grid.innerHTML = '';
    if (els.actions) els.actions.innerHTML = '';
    updateBanner();
    diagEl.classList.add('hidden');
    overlay.classList.add('hidden');
    overlay.classList.remove('call-mini');
    if (old.onEnded) {
      var onEnded = old.onEnded;
      old.onEnded = null;
      try { onEnded(old); } catch (e) { recordError(e, 'call ended callback'); }
    }
    syncCallButtons();
  }
  function maybeEndGroup() {
    if (!call || call.mode !== 'group' || call.huddle) return;
    if (call.peers.size === 0 && call.ringing.size === 0 &&
        call.phase !== 'incoming') {
      // Short grace: another participant's offer may still be in flight.
      setStatus('Waiting for people to join');
      clearTimeout(call.endTimer);
      call.endTimer = setTimeout(function () {
        if (call && call.mode === 'group' && call.peers.size === 0 &&
            call.ringing.size === 0) {
          toast('Call ended. No one else is in it.');
          cleanup();
        }
      }, 5000);
    }
  }
  // Leave, cancel, or hang up, telling the right people the right kind.
  function leaveCall() {
    if (!call) return;
    stopRingSound();
    callSound('leave');
    try {
      if (call.mode === 'dm') {
        var peerId = call.callerId ||
          (call.peers.keys().next().value) ||
          Array.from(call.ringing.keys())[0];
        if (peerId) signal(peerId, 'hangup', {}, { quiet: true });
        cleanup();
        return;
      }
      var ctx = { room: call.room, callId: call.callId, quiet: true };
      if (call.peers.size) {
        call.peers.forEach(function (rec) {
          signal(rec.id, 'leave', {}, ctx).then(function (ok) {
            if (!ok) signal(rec.id, 'hangup', {}, ctx);
          });
        });
        // Still-ringing members may yet join the others, so no end here.
      } else {
        call.ringing.forEach(function (rec, id) {
          signal(id, 'end', {}, ctx).then(function (ok) {
            if (!ok) signal(id, 'hangup', {}, ctx);
          });
        });
        if (call.broadcastRing) signal(null, 'end', {}, ctx);
      }
    } catch (e) { recordError(e, 'leave call'); }
    cleanup();
  }

  // ---- Deriving who to call when state is incomplete -------------------
  // state.dmUser is sometimes missing (room restored, profile opened,
  // preview mock) while state.room still says dm.<me>.<them>. The old
  // header handler silently did nothing in that case.
  function resolveUser(input) {
    if (!input) return null;
    if (typeof input === 'string' || typeof input === 'number') {
      return userById(input) ||
        { id: input, displayName: 'Direct message', username: '' };
    }
    if (input.id) return userById(input.id) || input;
    if (input.userId) return resolveUser(input.userId);
    return null;
  }
  function deriveDmUser() {
    refreshStateRef();
    var user = resolveUser(state.dmUser) || resolveUser(state.dmUserId) ||
      resolveUser(state.selectedUserId) || resolveUser(state.dmId);
    if (user && String(user.id) !== String(myId())) return user;
    var room = state.room ? String(state.room) : '';
    if (room.indexOf('dm.') === 0) {
      var parts = room.slice(3).split('.').filter(Boolean);
      for (var i = 0; i < parts.length; i++) {
        if (String(parts[i]) !== String(myId())) return resolveUser(parts[i]);
      }
    }
    return null;
  }
  function resolveChannel(input) {
    if (!input) return null;
    if (typeof input === 'string' || typeof input === 'number') {
      return channelById(input) ||
        { id: input, name: 'channel', members: [] };
    }
    if (input.id) return channelById(input.id) || input;
    if (input.channelId) return resolveChannel(input.channelId);
    return null;
  }
  function deriveChannel() {
    refreshStateRef();
    var channel = resolveChannel(state.channel) ||
      resolveChannel(state.channelId);
    if (channel) return channel;
    var room = state.room ? String(state.room) : '';
    if (room && room.indexOf('dm.') !== 0) return resolveChannel(room);
    return null;
  }
  function deriveCallTarget() {
    refreshStateRef();
    if (state.roomKind === 'view') return null;
    var room = state.room ? String(state.room) : '';
    if (room.indexOf('dm.') === 0 || state.roomKind === 'dm') {
      var user = deriveDmUser();
      return user ? { kind: 'dm', user: user } : null;
    }
    if (state.roomKind === 'channel' || (room && channelById(room))) {
      var channel = deriveChannel();
      return channel ? { kind: 'channel', channel: channel } : null;
    }
    var dmUser = deriveDmUser();
    if (dmUser && !room) return { kind: 'dm', user: dmUser };
    var anyChannel = deriveChannel();
    return anyChannel ? { kind: 'channel', channel: anyChannel } : null;
  }
  H.deriveCallTarget = deriveCallTarget;

  // Two accounts in one browser share one session cookie, so a tab
  // left open on account A is really signed in as account B after B
  // logs in elsewhere in that browser. Calling then rings yourself
  // and nothing pops up anywhere. Check before ringing.
  async function identityOk() {
    try {
      var data = await api('/api/me');
      var me = data && (data.me || data.user);
      if (me && state.me && String(me.id) !== String(state.me.id)) {
        toast('This tab is signed in as ' +
          (me.displayName || me.username || 'another account') +
          ' now. Reload Hacko, or use a private window for the ' +
          'second account.');
        return false;
      }
    } catch (e) { /* offline check must not block the call */ }
    return true;
  }

  H.startCall = async function (userInput, opts) {
    unlockCallAudio();
    refreshStateRef();
    try {
      if (!(await identityOk())) return false;
      var user = resolveUser(userInput) || deriveDmUser();
      if (!user || String(user.id) === String(myId())) {
        var err = new Error('Open a direct message first, then tap Call.');
        recordError(err, 'start DM call');
        toast(err.message);
        showCallDiagnostics().catch(function () {});
        return false;
      }
      if (call) { toast('You are already on a call.'); return false; }
      var wantVideo = !!(opts && opts.video);
      var room = dmRoomId(user.id);
      beginCall('dm', room, userName(user), 'outgoing');
      call.wantVideo = wantVideo;
      call.callerId = user.id;
      call.participants = [myId(), user.id];
      call.ringing.set(user.id,
        { id: user.id, name: userName(user), state: 'ringing', tile: null });
      ensurePeerTile(call.ringing.get(user.id));
      peopleStatus();
      setStatus('Starting call...');
      await acquireMedia(wantVideo);
      if (!call) return false;
      startRelay();
      peopleStatus();
      var ringPayload = Object.assign({
        video: wantVideo, participants: [myId(), user.id],
        fromName: state.me ? state.me.displayName : ''
      }, mediaPayload());
      var sent = await signal(user.id, 'ring', ringPayload,
        { quiet: true });
      if (!call) return false;
      if (sent && sent.delivered === 0) {
        // Nobody's screen got the ring. Say so plainly instead of
        // ringing forever. The server holds the ring briefly, so
        // give a just-opening tab a few seconds to pop up and ack.
        setStatus('Waiting for ' + userName(user) + ' to open Hacko...');
        call.ackTimer = setTimeout(function () {
          if (call && call.phase === 'outgoing' && !call.ringAcked) {
            toast(userName(user) + ' is not online. ' +
              'They need Hacko open to get the call.');
            leaveCall();
          }
        }, 10000);
      } else if (sent) {
        // Ring reached a live stream. Their screen acks the popup.
        // No ack means the event was swallowed on the way (tunnel
        // buffering, dead tab): ring once more, then fail plainly.
        setStatus('Ringing ' + userName(user) + '...');
        call.ackTimer = setTimeout(function () {
          if (!call || call.phase !== 'outgoing' || call.ringAcked) return;
          signal(user.id, 'ring', ringPayload, { quiet: true });
          call.ackTimer = setTimeout(function () {
            if (call && call.phase === 'outgoing' && !call.ringAcked) {
              toast('Could not reach ' + userName(user) +
                '. Ask them to reload Hacko, then try again.');
              leaveCall();
            }
          }, 8000);
        }, 6000);
      }
      if (!sent) {
        // Ring kind not relayed: offer straight away, like the old flow.
        var rec = createPeer(user.id, true);
        if (rec) {
          await rec.ready;
          if (rec.offerPromise) await rec.offerPromise;
        }
        if (call && (!rec || !rec.offerSent)) {
          setStatus('Could not start the call. Tap Call check, then Cancel.');
          toast('Could not start the call. Tap Call check for details.');
          showCallDiagnostics().catch(function () {});
        }
      }
      if (call) {
        call.ringTimer = setTimeout(function () {
          if (call && call.phase === 'outgoing' && call.peers.size === 0) {
            toast('No answer.');
            leaveCall();
          }
        }, RING_TIMEOUT_MS);
      }
      return true;
    } catch (err) {
      reportStartError(err, 'start DM call');
      return false;
    }
  };

  async function channelMemberIds(channel) {
    try {
      var data = await api('/api/channels/' +
        encodeURIComponent(channel.id) + '/members');
      var members = (data && data.members) || [];
      var ids = listFrom(members).map(function (m) {
        return m && typeof m === 'object' ? (m.id || m.userId) : m;
      }).filter(Boolean);
      if (ids.length) return ids;
    } catch (e) {
      recordError(e, 'load channel members');
    }
    return listFrom(channel.members).map(function (m) {
      return m && typeof m === 'object' ? (m.id || m.userId) : m;
    }).filter(Boolean);
  }

  H.startGroupCall = async function (channelInput, opts) {
    unlockCallAudio();
    refreshStateRef();
    try {
      if (!(await identityOk())) return false;
      var channel = resolveChannel(channelInput) || deriveChannel();
      if (!channel) {
        var err = new Error('Open a channel first, then tap Call.');
        recordError(err, 'start group call');
        toast(err.message);
        showCallDiagnostics().catch(function () {});
        return false;
      }
      if (call) { toast('You are already on a call.'); return false; }
      var wantVideo = !!(opts && opts.video);
      beginCall('group', channel.id,
        '#' + (channel.name || 'channel'), 'outgoing');
      call.wantVideo = wantVideo;
      setStatus('Starting call...');
      await acquireMedia(wantVideo);
      if (!call) return false;
      startRelay();
      var ids = await channelMemberIds(channel);
      if (!call) return false;
      ids = ids.filter(function (id, i) {
        if (!id || String(id) === String(myId()) || ids.indexOf(id) !== i) {
          return false;
        }
        var user = userById(id);
        return !(user && user.bot);
      });
      // Ring everyone we know about, online first. Presence can be
      // stale; ringing only "online" members silently skipped people.
      var online = ids.filter(function (id) {
        return isOnlineUser(userById(id));
      });
      var rest = ids.filter(function (id) { return online.indexOf(id) < 0; });
      var targets = online.concat(rest);
      if (targets.length > MAX_RING) {
        toast('Ringing the first ' + MAX_RING + ' members. ' +
          'Group calls hold ' + MAX_PEOPLE + ' people.');
        targets = targets.slice(0, MAX_RING);
      }
      call.participants = [myId()].concat(targets);
      if (!targets.length) {
        // No member list at all: one room-scoped ring, if relayed.
        call.broadcastRing = true;
        setStatus('Ringing channel...');
        var sent = await signal(null, 'ring', Object.assign({
          video: wantVideo, channelName: channel.name || 'channel',
          participants: [myId()],
          fromName: state.me ? state.me.displayName : ''
        }, mediaPayload()));
        if (call) {
          call.ringTimer = setTimeout(function () {
            if (call && call.peers.size === 0) {
              toast('No answer.'); leaveCall();
            }
          }, RING_TIMEOUT_MS);
        }
        if (call && !sent) {
          setStatus('Could not ring the channel. Tap Call check, then Cancel.');
          showCallDiagnostics().catch(function () {});
        }
        return true;
      }
      targets.forEach(function (id) {
        var rec = { id: id, name: nameOf(id), state: 'ringing', tile: null };
        call.ringing.set(id, rec);
        ensurePeerTile(rec);
      });
      peopleStatus();
      renderActions();
      var results = await Promise.all(targets.map(function (id) {
        return signal(id, 'ring', Object.assign({
          video: wantVideo, channelName: channel.name || 'channel',
          participants: call.participants,
          fromName: state.me ? state.me.displayName : ''
        }, mediaPayload()), { quiet: true });
      }));
      if (!call) return false;
      if (results.every(function (ok) { return !ok; })) {
        setStatus('Could not ring the channel. Tap Call check, then Cancel.');
        toast('Could not ring the channel. Tap Call check for details.');
        showCallDiagnostics().catch(function () {});
      } else if (results.every(function (ok) {
          return ok && ok.delivered === 0;
        })) {
        toast('Nobody in this channel is online right now.');
        setStatus('Nobody online. Waiting for people to join...');
      }
      call.ringTimer = setTimeout(function () {
        if (!call || call.mode !== 'group') return;
        call.ringing.forEach(function (rec) {
          rec.state = 'no-answer';
          refreshPeerTile(rec);
        });
        call.ringing.clear();
        peopleStatus();
        renderActions();
        maybeEndGroup();
      }, RING_TIMEOUT_MS);
      return true;
    } catch (err) {
      reportStartError(err, 'start group call');
      return false;
    }
  };

  // ---- Incoming --------------------------------------------------------
  function showIncoming(fromId, payload, room, offerDesc) {
    var isGroup = !!(payload.channelName || (room && !String(room).startsWith('dm.')));
    var channel = room ? channelById(room) : null;
    var channelName = payload.channelName || (channel && channel.name) || null;
    var title = isGroup
      ? '#' + (channelName || 'channel')
      : nameOf(fromId, payload.fromName);
    beginCall(isGroup ? 'group' : 'dm', room, title, 'incoming');
    call.minimized = false;
    overlay.classList.remove('call-mini');
    call.callId = payload.callId || call.callId;
    call.callerId = fromId;
    call.wantVideo = !!payload.video;
    call.participants = Array.isArray(payload.participants)
      ? payload.participants.map(function (id) {
          return id && typeof id === 'object' ? (id.id || id.userId) : id;
        }).filter(Boolean)
      : [fromId, myId()];
    call.incoming = { fromId: fromId, offer: offerDesc || null, channelName: channelName };
    startRingSound();
    setStatus((isGroup
      ? 'Incoming group call from ' + nameOf(fromId, payload.fromName)
      : 'Incoming ' + (payload.video ? 'video ' : '') + 'call') +
      (payload.noMedia ? ' (they have no mic)' : ''));
    // Tell the caller the popup is really on screen.
    signal(fromId, 'ring-ack', {}, { quiet: true });
    call.ringTimer = setTimeout(function () {
      if (call && call.phase === 'incoming') {
        signal(fromId, 'decline', { timeout: true }, { quiet: true });
        toast('Missed call from ' + nameOf(fromId, payload.fromName));
        cleanup();
      }
    }, RING_TIMEOUT_MS + 15000);
  }
  async function acceptIncoming() {
    unlockCallAudio();
    stopRingSound();
    callSound('join');
    if (!call || call.phase !== 'incoming') return false;
    var owner = call;
    var incoming = call.incoming || {};
    var wantVideo = call.wantVideo;
    call.phase = 'active';
    setStatus('Connecting...');
    renderActions();
    clearTimeout(call.ringTimer);
    try {
      // No-media fallback inside acquireMedia: accepting never declines
      // just because the mic is denied, missing or insecure.
      await acquireMedia(wantVideo);
      if (call !== owner) return false;
      startRelay();
      if (incoming.offer) {
        var rec = createPeer(incoming.fromId, false);
        if (rec) {
          await rec.ready;
          if (call === owner) await handleOffer(rec, incoming.offer);
        }
        peopleStatus();
        return true;
      }
      var accepted = await signal(incoming.fromId, 'accept',
        Object.assign({ video: call.cameraOn }, mediaPayload()),
        { quiet: true });
      if (call !== owner) return false;
      // Join tells everyone already in the call to offer to us.
      var others = (call.participants || []).filter(function (id) {
        return id && String(id) !== String(myId());
      });
      if (others.indexOf(incoming.fromId) < 0 && incoming.fromId) {
        others.push(incoming.fromId);
      }
      others.forEach(function (id) {
        signal(id, 'join', mediaPayload(), { quiet: true });
      });
      var early = call.earlyOffers || {};
      call.earlyOffers = {};
      await Promise.all(Object.keys(early).map(async function (id) {
        var peer = createPeer(id, false);
        if (!peer) return;
        await peer.ready;
        if (call === owner && call.peers.get(id) === peer) {
          await handleOffer(peer, early[id]);
        }
      }));
      if (!accepted && call === owner) {
        // Accept/join kinds not relayed: offer to everyone ourselves.
        others.forEach(function (id) {
          if (!call.peers.has(id)) createPeer(id, true);
        });
        setStatus('Connecting... If this sticks, tap Call check.');
      }
      peopleStatus();
      return true;
    } catch (err) {
      reportStartError(err, 'accept call');
      return false;
    }
  }
  function declineIncoming() {
    if (!call || call.phase !== 'incoming') return;
    stopRingSound();
    callSound('leave');
    var fromId = call.incoming && call.incoming.fromId;
    if (fromId) signal(fromId, 'decline', {}, { quiet: true });
    cleanup();
  }

  // ---- Signal handling -------------------------------------------------
  // Signals arrive twice by design: live over SSE, and from the
  // inbox poll that covers a tunnel buffering the stream. Dedupe
  // by the server signalId so each one is handled once.
  var seenSignalIds = new Set();
  H.onCallSignal = async function (data) {
    try {
      var sid = data && (data.signalId ||
        (data.data && data.data.signalId));
      if (sid) {
        if (seenSignalIds.has(sid)) return;
        seenSignalIds.add(sid);
        if (seenSignalIds.size > 1000) seenSignalIds.clear();
      }
      // A ring found late in the inbox must not pop up after the
      // caller already gave up.
      if (data && data.kind === 'ring' && data.ts &&
          Date.now() - data.ts > 45000) return;
      await handleCallSignal(data);
    } catch (err) {
      recordError(err, 'call signal ' + ((data && data.kind) || ''));
      if (call) setStatus('Call signal problem. Tap Call check.');
    }
  };
  async function handleCallSignal(data) {
    if (!data || !data.kind) return;
    var fromId = data.fromUserId || data.from || data.userId ||
      (data.data && (data.data.fromUserId || data.data.from));
    if (!fromId || String(fromId) === String(myId())) return;
    var kind = data.kind;
    var payload = (data.data && typeof data.data === 'object') ? data.data : {};
    var room = payload.room || data.room || null;
    var callId = payload.callId || data.callId || null;
    var ctx = { room: room, callId: callId, quiet: true };

    if (kind === 'ring') {
      if (call) {
        if (call.callId !== callId) signal(fromId, 'decline', { busy: true }, ctx);
        return;
      }
      showIncoming(fromId, payload, room, null);
      return;
    }
    if (kind === 'offer') {
      var desc = payload.sdp && payload.type
        ? { type: payload.type, sdp: payload.sdp }
        : (payload.description || payload);
      if (!call) {
        if (payload.huddle) {
          // Huddle media only connects people who joined the huddle.
          signal(fromId, 'decline', { huddle: true }, ctx);
          return;
        }
        // No ring first (older client, or the ring was missed).
        showIncoming(fromId, payload, room, desc);
        return;
      }
      if (callId && call.callId !== callId) {
        signal(fromId, 'decline', { busy: true }, ctx);
        return;
      }
      if (call.phase === 'incoming') {
        // Offer beat our accept. Keep it for when we accept.
        if (String(fromId) === String(call.callerId)) call.incoming.offer = desc;
        else call.earlyOffers[fromId] = desc;
        return;
      }
      if (call.peers.size >= MAX_PEOPLE - 1 && !call.peers.has(fromId)) {
        signal(fromId, 'decline', { full: true }, ctx);
        return;
      }
      var rec = createPeer(fromId, false);
      if (!rec) return;
      await rec.ready;
      if (call && call.peers.get(fromId) === rec) await handleOffer(rec, desc);
      return;
    }

    if (kind === 'raise-hand' || kind === 'call-reaction' ||
        kind === 'call-chat') {
      if (!call || (room && call.room !== room)) return;
      var who = nameOf(fromId, payload.fromName);
      if (kind === 'raise-hand') toast(who + ' raised their hand');
      else if (kind === 'call-reaction')
        toast(who + ' ' + (payload.emoji || ''));
      else if (payload.text) toast(who + ': ' + payload.text);
      var handPeer = call.peers.get(fromId);
      if (handPeer && handPeer.tile && kind === 'raise-hand') {
        handPeer.tile.note.textContent = 'hand raised';
      }
      return;
    }
    if (kind === 'ring-ack') {
      if (call && (!callId || call.callId === callId)) {
        call.ringAcked = true;
        startRelay();
        clearTimeout(call.ackTimer);
        if (call.phase === 'outgoing')
          setStatus('Ringing ' + nameOf(fromId) + '...');
      }
      return;
    }
    // Everything below is about a call we are already part of.
    if (!call) return;
    if (callId && call.callId !== callId) return;

    if (kind === 'accept' || kind === 'join') {
      if (call.phase === 'incoming') return;
      var existing = call.peers.get(fromId);
      if (existing) {
        // They joined but may have missed our offer. Send it again.
        if (existing.pc && existing.pc.signalingState === 'have-local-offer' &&
            existing.pc.localDescription) {
          signal(fromId, 'offer', Object.assign({
            type: existing.pc.localDescription.type,
            sdp: existing.pc.localDescription.sdp, video: call.cameraOn,
            huddle: !!call.huddle
          }, mediaPayload()), { quiet: true });
        } else if (existing.pc && existing.state !== 'connected' &&
            (existing.initiator || existing.established)) {
          // Their side is down and asking us to offer again (Retry).
          existing.wantIceRestart = true;
          negotiate(existing);
        } else if (!existing.initiator && !existing.established) {
          // Peer was created by a relay presence frame before the
          // accept landed. Nobody has offered yet, so we do.
          existing.initiator = true;
          if (call.phase === 'outgoing') call.phase = 'active';
          existing.ready.then(function () {
            if (call && call.peers.get(fromId) === existing)
              negotiate(existing);
          });
        }
        return;
      }
      if (call.peers.size >= MAX_PEOPLE - 1) {
        signal(fromId, 'decline', { full: true }, ctx);
        return;
      }
      if (call.phase === 'outgoing') call.phase = 'active';
      // Huddle joiners offer to us themselves. Offering back at the
      // same time causes glare and failed negotiation, so wait.
      createPeer(fromId, !(payload.huddle && call.huddle));
      return;
    }
    if (kind === 'decline') {
      if (call.phase === 'incoming') return;
      var ringing = call.ringing.get(fromId);
      if (call.mode === 'dm') {
        toast(payload.busy ? 'They are on another call.'
          : payload.full ? 'That call is full.' : 'Call declined.');
        cleanup();
        return;
      }
      var declinedPeer = call.peers.get(fromId);
      if (declinedPeer && !ringing) {
        dropPeer(declinedPeer, false);
        return;
      }
      if (ringing) {
        ringing.state = 'declined';
        ringing.busy = !!payload.busy;
        call.ringing.delete(fromId);
        refreshPeerTile(ringing);
        peopleStatus();
        renderActions();
        maybeEndGroup();
      } else if (payload.full && call.peers.size === 0) {
        toast('That call is full.');
      }
      return;
    }
    if (kind === 'answer') {
      var peer = call.peers.get(fromId);
      if (!peer) return;
      await peer.ready;
      if (!call || !peer.pc) return;
      peer.ignoreOffer = false;
      try {
        await peer.pc.setRemoteDescription(
          payload.sdp && payload.type
            ? { type: payload.type, sdp: payload.sdp }
            : (payload.description || payload));
        peer.established = true;
        await flushIce(peer);
        if (peer.negotiationPending) {
          peer.negotiationPending = false;
          negotiate(peer);
        }
        if (peer.wantDataChannel && !peer.dataChannel) {
          ensureDataChannel(peer);
        }
      } catch (e) { recordError(e, 'handle answer'); }
      return;
    }
    if (kind === 'ice') {
      var candidate = payload.candidate === undefined ? null
        : payload.candidate && typeof payload.candidate === 'object'
        ? payload.candidate
        : (payload.candidate === null ? null : {
            candidate: payload.candidate, sdpMid: payload.sdpMid,
            sdpMLineIndex: payload.sdpMLineIndex,
            usernameFragment: payload.usernameFragment
          });
      var icePeer = call.peers.get(fromId);
      if (!icePeer) {
        // Arrived before the peer exists. Queue it for createPeer.
        var list = call.earlyIce[fromId] || (call.earlyIce[fromId] = []);
        if (list.length < 50) list.push(candidate);
        return;
      }
      await icePeer.ready;
      if (!call || !icePeer.pc) return;
      // Candidates for an offer we ignored in glare do not apply.
      if (icePeer.ignoreOffer && candidate) return;
      if (icePeer.pc.remoteDescription) {
        try { await icePeer.pc.addIceCandidate(candidate); } catch (e) {}
      } else if (icePeer.pendingIce.length < 50) {
        icePeer.pendingIce.push(candidate);
      }
      return;
    }
    if (kind === 'screen-start' || kind === 'screen-stop') {
      var screenPeer = call.peers.get(fromId) || createPeer(fromId, false);
      if (screenPeer) {
        screenPeer.screen = kind === 'screen-start';
        if (kind === 'screen-start') {
          // Screen frames travel on the relay. If our relay socket
          // is down (direct WebRTC connected earlier), bring it back
          // or the share has nowhere to land and shows nothing.
          startRelay(true);
          callSound('share-start');
        } else {
          relayClearFrame(screenPeer);
          screenPeer.hasVideo = false;
          callSound('share-stop');
        }
        ensurePeerTile(screenPeer);
        refreshPeerTile(screenPeer);
      }
      return;
    }
    if (kind === 'leave' || kind === 'hangup') {
      if (call.phase === 'incoming') {
        if (String(fromId) === String(call.callerId)) { toast('Call ended.'); cleanup(); }
        return;
      }
      var leaving = call.peers.get(fromId);
      if (leaving) { dropPeer(leaving, true); return; }
      if (call.mode === 'dm') { toast('Call ended.'); cleanup(); }
      return;
    }
    if (kind === 'end') {
      // Caller cancelled before anyone joined, or the call is over.
      if (call.phase === 'incoming' &&
          String(fromId) === String(call.callerId)) {
        toast('Call ended.');
        cleanup();
      } else if (call.mode === 'dm' && call.phase !== 'incoming') {
        toast('Call ended.');
        cleanup();
      }
    }
  }

  // Join huddle media: mesh to the people already in the huddle.
  // No ringing. Later joiners connect to us with the same call id.
  H.joinHuddleCall = async function (room, title, opts) {
    unlockCallAudio();
    opts = opts || {};
    refreshStateRef();
    room = room || state.room || (deriveCallTarget() &&
      (deriveCallTarget().kind === 'dm'
        ? dmRoomId(deriveCallTarget().user.id)
        : deriveCallTarget().channel.id));
    if (!room) throw new Error('Open a channel or DM first.');
    if (call) {
      if (call.huddle && call.room === room) return true;
      var busy = new Error('You are already on a call.');
      recordError(busy, 'join huddle');
      throw busy;
    }
    var owner = beginCall('group', room, title || 'Huddle', 'active');
    call.huddle = true;
    call.callId = 'huddle-' + room;
    call.onEnded = opts.onEnded || null;
    setStatus('Joining huddle...');
    try {
      // No mic / insecure context joins with no media instead of
      // rolling back huddle presence.
      await acquireMedia(false);
    } catch (err) {
      recordError(err, 'join huddle media');
      if (call === owner) setNoMedia(plainError(err, 'Microphone'));
    }
    if (call !== owner) return false;
    startRelay();
    if (opts.muted) setMuted(true, true);
    var others = arr(opts.participants).map(function (id) {
      return id && typeof id === 'object' ? (id.id || id.userId) : id;
    }).filter(function (id, i, list) {
      return id && String(id) !== String(myId()) && list.indexOf(id) === i;
    }).slice(0, MAX_PEOPLE - 1);
    call.participants = [myId()].concat(others);
    others.forEach(function (id) {
      signal(id, 'join',
        Object.assign({ huddle: true }, mediaPayload()), { quiet: true });
      createPeer(id, true);
    });
    peopleStatus();
    renderActions();
    return true;
  };
  function arr(v) { return Array.isArray(v) ? v : []; }
  H.inHuddleCall = function (room) {
    return !!(call && call.huddle && (!room || call.room === room));
  };
  H.setCallMuted = setMuted;
  H.callMuted = function () { return !!(call && call.muted); };
  H.toggleCallScreenShare = async function () {
    if (!call) throw new Error('Join the huddle first.');
    await toggleScreenShare();
    return !!(call && call.sharing);
  };
  H.callSharing = function () { return !!(call && call.sharing); };
  H.callSpeakingIds = function () {
    if (!call) return [];
    pollSpeaking();
    var ids = [];
    if (call.localSpeaking && myId()) ids.push(myId());
    call.peers.forEach(function (rec) { if (rec.speaking) ids.push(rec.id); });
    return ids;
  };
  H.inCall = function () { return !!call; };
  H.leaveCall = leaveCall;

  // Inbox poll: the guarantee behind SSE. A Cloudflare tunnel can
  // buffer the event stream so a ring never pops up and accept or
  // offer never lands. Polling the signal inbox once a second
  // makes ring and join work through any proxy. Dedupe above
  // keeps SSE plus poll from handling anything twice.
  var inboxAfter = 0;
  var inboxInFlight = false;
  function pollSignalInbox() {
    refreshStateRef();
    if (inboxInFlight || !state.me) return;
    inboxInFlight = true;
    api('/api/call/inbox?after=' + inboxAfter)
      .then(function (data) {
        var signals = (data && data.signals) || [];
        signals.forEach(function (sig) { H.onCallSignal(sig); });
        if (data && typeof data.latest === 'number' &&
            data.latest > inboxAfter) inboxAfter = data.latest;
      })
      .catch(function () {})
      .then(function () { inboxInFlight = false; });
  }
  H.pollSignalInbox = pollSignalInbox;
  if (typeof setInterval !== 'undefined') {
    setInterval(pollSignalInbox, 1000);
  }
  if (typeof window !== 'undefined' && window.addEventListener) {
    window.addEventListener('focus', pollSignalInbox);
    window.addEventListener('online', pollSignalInbox);
  }
  if (typeof document !== 'undefined' && document.addEventListener) {
    document.addEventListener('visibilitychange', function () {
      if (document.visibilityState === 'visible') pollSignalInbox();
    });
  }

  if (typeof window !== 'undefined' && window.addEventListener) {
    window.addEventListener('beforeunload', function () {
    if (!call || call.phase === 'incoming') return;
    var kind = call.mode === 'group'
      ? (call.peers.size ? 'leave' : 'end') : 'hangup';
    var targets = Array.from(call.peers.keys());
    if (!targets.length) targets = Array.from(call.ringing.keys());
    targets.forEach(function (id) {
      try {
        if (typeof fetch !== 'function') return;
        fetch('/api/call/signal', {
          method: 'POST', keepalive: true,
          headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': typeof H.csrfToken === 'function' ? H.csrfToken() : ''
          },
          body: JSON.stringify({
            toUserId: id, kind: kind, room: call.room,
            data: { room: call.room, callId: call.callId }
          })
        });
      } catch (e) {}
    });
    });
  }

  // ---- Button wiring ---------------------------------------------------
  // Header buttons are static in index.html, but render.js toggles
  // their visibility from roomKind/dmUser and the profile modal is
  // rebuilt on every open. Wire once per element, re-sync visibility
  // from the derived target, and use capture delegation for profile
  // buttons so a click can never fire twice or silently do nothing.
  function startFromHeader(video) {
    try {
      refreshStateRef();
      var target = deriveCallTarget();
      if (!target) {
        var err = new Error('Open a DM or channel first, then tap Call.');
        recordError(err, 'header call button');
        toast(err.message);
        showCallDiagnostics().catch(function () {});
        return Promise.resolve(false);
      }
      if (target.kind === 'channel') {
        return H.startGroupCall(target.channel, { video: !!video });
      }
      return H.startCall(target.user, { video: !!video });
    } catch (err) {
      reportStartError(err, 'header call button');
      return Promise.resolve(false);
    }
  }
  H.startCallFromHeader = startFromHeader;
  function wireOnce(btn, handler) {
    if (!btn || !btn.addEventListener) return false;
    if (!btn.dataset) btn.dataset = {};
    if (btn.dataset.hackoCallWired) return false;
    btn.dataset.hackoCallWired = '1';
    btn.addEventListener('click', function (event) {
      try {
        var result = handler(event);
        if (result && result.catch) {
          result.catch(function (err) {
            reportStartError(err, 'call button');
          });
        }
      } catch (err) { reportStartError(err, 'call button'); }
    });
    return true;
  }
  function ensureCheckButton() {
    var existing = $('call-check-btn');
    if (existing) return existing;
    var anchor = $('video-call-btn') || $('call-btn') || $('room-menu-btn');
    if (!anchor) return null;
    var parent = anchor.parentNode || anchor.parent;
    if (!parent || !parent.appendChild) return null;
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.id = 'call-check-btn';
    btn.className = 'head-btn hidden';
    btn.textContent = 'Call check';
    btn.title = 'Check mic, camera, signaling and connection setup';
    try {
      var next = anchor.nextSibling || null;
      if (parent.insertBefore && next) parent.insertBefore(btn, next);
      else parent.appendChild(btn);
    } catch (e) {
      try { parent.appendChild(btn); } catch (e2) { return null; }
    }
    return btn;
  }
  function syncProfileCallButtons() {
    refreshStateRef();
    var body = $('user-profile-body');
    if (!body) return;
    var profileId = state.profileUserId;
    var user = profileId ? resolveUser(profileId) : null;
    var callBtn = $('user-call-btn');
    var videoBtn = $('user-video-btn');
    if (user && String(user.id) !== String(myId()) && !callBtn && !videoBtn) {
      // Profile modal without call buttons (older markup / mock):
      // inject them. Delegation below handles the clicks.
      var row = document.createElement('div');
      row.className = 'modal-actions';
      row.id = 'user-call-actions';
      [['user-call-btn', 'Call'], ['user-video-btn', 'Video'],
       ['user-call-check-btn', 'Call check']].forEach(function (spec) {
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.id = spec[0];
        btn.className = 'btn-secondary small-btn';
        btn.textContent = spec[1];
        row.appendChild(btn);
      });
      try { body.appendChild(row); } catch (e) {}
      callBtn = $('user-call-btn');
      videoBtn = $('user-video-btn');
    }
    [callBtn, videoBtn, $('user-call-check-btn')].forEach(function (btn) {
      if (!btn) return;
      btn.disabled = false;
      if (btn.classList) btn.classList.remove('hidden');
      if (!btn.dataset) btn.dataset = {};
      btn.dataset.hackoProfileCall = '1';
    });
  }
  function syncCallButtons() {
    try {
      refreshStateRef();
      var target = deriveCallTarget();
      var show = !!target;
      var callBtn = $('call-btn');
      var videoBtn = $('video-call-btn');
      var checkBtn = ensureCheckButton();
      wireOnce(callBtn, function () { return startFromHeader(false); });
      wireOnce(videoBtn, function () { return startFromHeader(true); });
      wireOnce(checkBtn, function () { return showCallDiagnostics(); });
      [callBtn, videoBtn, checkBtn].forEach(function (btn) {
        if (!btn) return;
        btn.disabled = false;
        if (btn.classList) btn.classList.toggle('hidden', !show);
        if (!btn.title) {
          btn.title = target && target.kind === 'channel'
            ? 'Start a group call in this channel'
            : 'Start a call';
        }
      });
      syncProfileCallButtons();
      return show;
    } catch (e) {
      recordError(e, 'sync call buttons');
      return false;
    }
  }
  H.syncCallButtons = syncCallButtons;
  H.wireCall = function () { return syncCallButtons(); };

  // Capture-phase delegation for profile call buttons. modals.js sets
  // onclick on the same buttons; stopping propagation here means the
  // call starts exactly once, with the profile user derived from
  // state.profileUserId even if the modal markup changed.
  var delegationInstalled = false;
  function installProfileDelegation() {
    if (delegationInstalled || !document.addEventListener) return;
    delegationInstalled = true;
    document.addEventListener('click', function (event) {
      var target = event && event.target;
      var id = target && target.id;
      if (id !== 'user-call-btn' && id !== 'user-video-btn' &&
          id !== 'user-call-check-btn') return;
      if (event.preventDefault) event.preventDefault();
      if (event.stopPropagation) event.stopPropagation();
      if (event.stopImmediatePropagation) event.stopImmediatePropagation();
      try {
        if (id === 'user-call-check-btn') {
          showCallDiagnostics().catch(function (err) {
            reportStartError(err, 'profile call check');
          });
          return;
        }
        refreshStateRef();
        var user = resolveUser(state.profileUserId) || deriveDmUser();
        if (!user || String(user.id) === String(myId())) {
          var err = new Error('Could not tell who to call from this profile.');
          recordError(err, 'profile call button');
          toast(err.message);
          showCallDiagnostics().catch(function () {});
          return;
        }
        if (typeof H.closeOverlays === 'function') {
          try { H.closeOverlays(); } catch (e) {}
        }
        var result = H.startCall(user, { video: id === 'user-video-btn' });
        if (result && result.catch) {
          result.catch(function (err2) {
            reportStartError(err2, 'profile call button');
          });
        }
      } catch (err) { reportStartError(err, 'profile call button'); }
    }, true);
  }
  installProfileDelegation();
  if (typeof document !== 'undefined' && document.addEventListener) {
    document.addEventListener('click', function () {
      if (call) unlockCallAudio();
    }, true);
  }

  // Keep buttons correct when DOM/state change without a re-render:
  // header recreated, profile modal rebuilt, dmUser cleared, and so on.
  var syncTimer = null;
  function scheduleSync() {
    if (syncTimer) return;
    syncTimer = setTimeout(function () {
      syncTimer = null;
      syncCallButtons();
    }, 200);
  }
  try {
    if (typeof MutationObserver !== 'undefined' && document.body) {
      var observer = new MutationObserver(scheduleSync);
      observer.observe(document.body, { childList: true, subtree: true });
    }
  } catch (e) {}
  if (typeof setInterval === 'function') {
    setInterval(syncCallButtons, 1500);
  }
  syncCallButtons();
})(window.Hacko);
