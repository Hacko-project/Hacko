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
 * ICE / TURN config, in order:
 *   1. GET /api/call/config returning { iceServers: [...] } when the
 *      server provides it. This is where TURN belongs, for example
 *      { iceServers: [{ urls: 'stun:stun.l.google.com:19302' },
 *                     { urls: 'turn:turn.example.com:3478',
 *                       username: '...', credential: '...' }] }
 *   2. window.HACKO_ICE_SERVERS, same array shape, if set before load.
 *   3. STUN only: stun:stun.l.google.com:19302.
 * Without TURN, calls between some NATs will not connect. A mesh also
 * means each person uploads their media once per other participant, so
 * group calls are capped at 8 people and ringing at 12 members.
 */
(function (H) {
  var state = H.state;
  var $ = H.$;

  var MAX_PEOPLE = 8;
  var MAX_RING = 12;
  var RING_TIMEOUT_MS = 45000;

  var overlay = document.createElement('div');
  overlay.id = 'call-modal';
  overlay.className = 'overlay hidden';
  overlay.setAttribute('role', 'dialog');
  overlay.setAttribute('aria-modal', 'true');
  overlay.innerHTML = '<div class="modal-card call-card">' +
    '<div class="call-name" id="call-name"></div>' +
    '<div class="call-status" id="call-status"></div>' +
    '<div class="call-grid" id="call-grid"></div>' +
    '<div class="call-actions" id="call-actions"></div></div>';
  document.body.appendChild(overlay);

  // The one call this client is in, ringing, or being rung by. Null idle.
  var call = null;
  var iceConfigPromise = null;

  function myId() { return state.me ? state.me.id : null; }
  function userName(user, fallback) {
    return (user && (user.displayName || user.username)) || fallback || 'Someone';
  }
  function nameOf(id, fallback) { return userName(H.userById(id), fallback); }
  function newCallId() {
    return Date.now().toString(36) + Math.random().toString(36).slice(2, 10);
  }

  // ---- ICE config ------------------------------------------------------
  function validIceServers(list) {
    if (!Array.isArray(list) || !list.length) return null;
    var ok = list.every(function (entry) {
      return entry && (typeof entry.urls === 'string' || Array.isArray(entry.urls));
    });
    return ok ? list : null;
  }
  function iceServers() {
    if (iceConfigPromise) return iceConfigPromise;
    iceConfigPromise = (async function () {
      try {
        var opts = {};
        if (window.AbortController) {
          var ctrl = new AbortController();
          opts.signal = ctrl.signal;
          setTimeout(function () { ctrl.abort(); }, 2500);
        }
        var data = await H.api('/api/call/config', opts);
        var fromServer = validIceServers(data && data.iceServers);
        if (fromServer) return fromServer;
      } catch (e) { /* No config endpoint. Fall through. */ }
      return validIceServers(window.HACKO_ICE_SERVERS) ||
        [{ urls: 'stun:stun.l.google.com:19302' }];
    })();
    return iceConfigPromise;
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
    return H.api('/api/call/signal', { method: 'POST', body: body })
      .then(function () { return true; })
      .catch(function (err) {
        if (!ctx || !ctx.quiet) H.toast(err.message || 'Call signal failed.');
        return false;
      });
  }
  function signalPeers(kind, data) {
    if (!call) return;
    call.peers.forEach(function (rec) { signal(rec.id, kind, data, { quiet: true }); });
  }

  // ---- Speaking level (WebAudio analyser on local and remote audio) ----
  var audioCtx = null;
  function analyserFor(stream) {
    if (!stream || !stream.getAudioTracks || !stream.getAudioTracks().length) {
      return null;
    }
    var AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return null;
    try {
      if (!audioCtx) audioCtx = new AC();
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
    tile.appendChild(bar);
    return { tile: tile, video: video, initial: initial, name: name, note: note, dot: dot };
  }
  function setTileVideo(parts, stream, show) {
    if (stream && parts.video.srcObject !== stream) parts.video.srcObject = stream;
    if (!stream) parts.video.srcObject = null;
    parts.video.classList.toggle('hidden', !show);
    parts.initial.classList.toggle('hidden', !!show);
    if (show && parts.video.play) {
      var p = parts.video.play();
      if (p && p.catch) p.catch(function () {});
    }
  }
  function renderChrome() {
    if (!call) { overlay.classList.add('hidden'); return; }
    $('call-name').textContent = call.title;
    overlay.classList.remove('hidden');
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
    $('call-status').textContent = text;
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
    btn.onclick = onClick;
    return btn;
  }
  function renderActions() {
    $('call-grid').classList.toggle('hidden', !!call && call.phase === 'incoming');
    var box = $('call-actions');
    box.innerHTML = '';
    if (!call) return;
    if (call.phase === 'incoming') {
      box.appendChild(actionButton('Accept', 'btn-call-accept', acceptIncoming));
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
    box.appendChild(actionButton(call.muted ? 'Unmute' : 'Mute', 'btn-secondary',
      toggleMute));
    box.appendChild(actionButton(call.cameraOn ? 'Camera off' : 'Camera on',
      'btn-secondary', toggleCamera));
    if (navigator.mediaDevices && navigator.mediaDevices.getDisplayMedia) {
      box.appendChild(actionButton(call.sharing ? 'Stop sharing' : 'Share screen',
        'btn-secondary', toggleScreenShare));
    }
    var leaveLabel = call.huddle ? 'Leave huddle'
      : call.mode === 'group'
      ? (call.peers.size ? 'Leave' : 'Cancel')
      : (call.peers.size || call.phase === 'active' ? 'Hang up' : 'Cancel');
    box.appendChild(actionButton(leaveLabel, 'btn-danger', function () { leaveCall(); }));
  }
  function refreshLocalTile() {
    if (!call || !call.localTile) return;
    var track = call.sharing ? call.screenTrack : call.cameraTrack;
    var parts = call.localTile;
    parts.name.textContent = 'You';
    parts.note.textContent = call.sharing ? 'screen'
      : (call.cameraOn ? '' : 'camera off');
    parts.tile.classList.toggle('call-tile-large', !!call.sharing);
    parts.video.classList.toggle('call-mirror', !call.sharing);
    setTileVideo(parts,
      track ? new MediaStream([track]) : null, !!track);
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
              : rec.hasVideo ? '' : 'camera off');
    parts.tile.classList.toggle('call-tile-large', !!rec.screen);
    setTileVideo(parts, rec.remoteStream, !!rec.hasVideo);
  }
  function ensurePeerTile(rec) {
    if (!rec.tile) {
      rec.tile = makeTile(rec.name);
      rec.tile.video.muted = false;
      $('call-grid').appendChild(rec.tile.tile);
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
      else setStatus('Connecting...');
      return;
    }
    if (call.huddle && call.peers.size === 0) {
      setStatus('In huddle. Waiting for people to join');
      return;
    }
    var joined = 1 + call.peers.size;
    var ringing = 0;
    call.ringing.forEach(function () { ringing += 1; });
    var anyConnected = false;
    call.peers.forEach(function (rec) {
      if (rec.state === 'connected') anyConnected = true;
    });
    var text = (anyConnected ? 'Connected - ' : 'Connecting... - ') +
      joined + (joined === 1 ? ' person' : ' people');
    if (ringing) text += ' - ringing ' + ringing;
    if (call.peers.size === 0 && !ringing) text = 'Waiting for people to join';
    setStatus(text);
  }

  // ---- Local media -----------------------------------------------------
  function mediaError(err, what) {
    if (err && (err.name === 'NotAllowedError' || err.name === 'SecurityError')) {
      return what + ' permission denied.';
    }
    if (err && err.name === 'NotFoundError') return 'No ' + what.toLowerCase() + ' found.';
    return (err && err.message) || ('Could not start the ' + what.toLowerCase() + '.');
  }
  async function acquireMedia(wantVideo) {
    if (!window.RTCPeerConnection || !navigator.mediaDevices ||
        !navigator.mediaDevices.getUserMedia) {
      throw new Error('Calls are not supported in this browser.');
    }
    var stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        audio: true,
        video: wantVideo ? { width: { ideal: 1280 }, height: { ideal: 720 } } : false
      });
    } catch (err) {
      if (!wantVideo) throw new Error(mediaError(err, 'Microphone'));
      // Camera refused or missing: still try a voice call.
      try {
        stream = await navigator.mediaDevices.getUserMedia({ audio: true });
        H.toast('Camera not available. Voice only.');
      } catch (err2) {
        throw new Error(mediaError(err2, 'Microphone'));
      }
    }
    call.localStream = stream;
    dropAnalyser(call.localAnalyser);
    call.localAnalyser = analyserFor(stream);
    call.cameraTrack = stream.getVideoTracks()[0] || null;
    call.cameraOn = !!call.cameraTrack;
    refreshLocalTile();
    renderActions();
  }
  function outgoingVideoTrack() {
    return call.sharing ? call.screenTrack : call.cameraTrack;
  }
  function setMuted(muted) {
    if (!call) return false;
    call.muted = !!muted;
    if (call.localStream) {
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
    if (!call || !call.localStream) return;
    setMuted(!call.muted);
  }
  async function toggleCamera() {
    if (!call) return;
    if (call.cameraOn) {
      call.cameraOn = false;
      if (call.cameraTrack) { call.cameraTrack.stop(); call.cameraTrack = null; }
      if (!call.sharing) replaceVideoTrack(null);
      refreshLocalTile();
      renderActions();
      return;
    }
    try {
      var stream = await navigator.mediaDevices.getUserMedia({
        video: { width: { ideal: 1280 }, height: { ideal: 720 } }
      });
      if (!call) { stream.getTracks().forEach(function (t) { t.stop(); }); return; }
      call.cameraTrack = stream.getVideoTracks()[0] || null;
      call.cameraOn = !!call.cameraTrack;
      if (call.cameraTrack && call.localStream) call.localStream.addTrack(call.cameraTrack);
      if (!call.sharing) replaceVideoTrack(call.cameraTrack);
      refreshLocalTile();
      renderActions();
    } catch (err) {
      H.toast(mediaError(err, 'Camera'));
    }
  }
  // Point every peer's video sender at this track (or null). Adds a video
  // sender, which renegotiates, only when a peer has none yet.
  function replaceVideoTrack(track) {
    if (!call) return;
    call.peers.forEach(function (rec) {
      if (rec.videoSender) {
        rec.videoSender.replaceTrack(track).catch(function () {});
      } else if (track) {
        rec.videoSender = rec.pc.addTrack(track, call.localStream);
      }
    });
  }
  async function toggleScreenShare() {
    if (!call) return;
    if (call.sharing) { stopScreenShare(true); return; }
    var stream;
    try {
      stream = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false });
    } catch (err) {
      if (err && err.name !== 'NotAllowedError') H.toast('Could not share your screen.');
      return;
    }
    if (!call) { stream.getTracks().forEach(function (t) { t.stop(); }); return; }
    call.screenStream = stream;
    call.screenTrack = stream.getVideoTracks()[0] || null;
    if (!call.screenTrack) { H.toast('Could not share your screen.'); return; }
    call.sharing = true;
    call.screenTrack.onended = function () { stopScreenShare(true); };
    replaceVideoTrack(call.screenTrack);
    signalPeers('screen-start', {});
    refreshLocalTile();
    renderActions();
  }
  function stopScreenShare(notify) {
    if (!call || !call.sharing) return;
    call.sharing = false;
    if (call.screenTrack) {
      call.screenTrack.onended = null;
      call.screenTrack.stop();
      call.screenTrack = null;
    }
    call.screenStream = null;
    replaceVideoTrack(call.cameraOn ? call.cameraTrack : null);
    if (notify) signalPeers('screen-stop', {});
    refreshLocalTile();
    renderActions();
  }

  // ---- Peer connections (perfect negotiation) --------------------------
  function addLocalTracks(rec) {
    if (call.localStream) {
      call.localStream.getAudioTracks().forEach(function (track) {
        rec.pc.addTrack(track, call.localStream);
      });
    }
    var video = outgoingVideoTrack();
    if (video) {
      rec.videoSender = rec.pc.addTrack(video,
        call.sharing ? call.screenStream : call.localStream);
    }
  }
  async function negotiate(rec) {
    var pc = rec.pc;
    if (!call || rec.makingOffer || pc.signalingState !== 'stable') return;
    try {
      rec.makingOffer = true;
      var offer = await pc.createOffer(
        rec.wantIceRestart ? { iceRestart: true } : undefined);
      rec.wantIceRestart = false;
      if (pc.signalingState !== 'stable') return;
      await pc.setLocalDescription(offer);
      rec.offerSent = await signal(rec.id, 'offer',
        { type: pc.localDescription.type, sdp: pc.localDescription.sdp, video: call.cameraOn, huddle: !!call.huddle },
        { quiet: true });
    } catch (e) { /* A later track change renegotiates. */ }
    finally { rec.makingOffer = false; }
  }
  async function flushIce(rec) {
    if (!rec.pc.remoteDescription) return;
    var queued = rec.pendingIce;
    rec.pendingIce = [];
    for (var i = 0; i < queued.length; i++) {
      try { await rec.pc.addIceCandidate(queued[i]); } catch (e) {}
    }
  }
  function createPeer(id, initiator) {
    var existing = call.peers.get(id);
    if (existing) return existing;
    var rec = {
      id: id, name: nameOf(id), pc: null, initiator: !!initiator,
      polite: String(myId()) < String(id),
      makingOffer: false, ignoreOffer: false, established: false,
      pendingIce: (call.earlyIce[id] || []).slice(),
      remoteStream: new MediaStream(), videoSender: null,
      state: 'connecting', screen: false, hasVideo: false,
      tile: null, iceRestarts: 0, dropTimer: null
    };
    delete call.earlyIce[id];
    var ringing = call.ringing.get(id);
    if (ringing && ringing.tile) rec.tile = ringing.tile;
    call.ringing.delete(id);
    clearTimeout(call.endTimer);
    call.peers.set(id, rec);
    ensurePeerTile(rec);
    peopleStatus();
    renderActions();
    // ICE config may need a fetch; the peer is registered first so
    // signals arriving meanwhile queue instead of being dropped.
    rec.ready = (async function () {
      var servers = await iceServers();
      if (!call || call.peers.get(id) !== rec) return;
      var pc = new RTCPeerConnection({ iceServers: servers });
      rec.pc = pc;
      addLocalTracks(rec);
      pc.ontrack = function (e) {
        var track = e.track;
        if (rec.remoteStream.getTracks().indexOf(track) < 0) {
          rec.remoteStream.addTrack(track);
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
      pc.onicecandidate = function (e) {
        if (e.candidate) {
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
            pc.iceConnectionState === 'disconnected') onPeerState(rec);
      };
      if (call.sharing) signal(id, 'screen-start', {}, { quiet: true });
      if (rec.queuedOffer) {
        var offer = rec.queuedOffer;
        rec.queuedOffer = null;
        await handleOffer(rec, offer);
      }
      await flushIce(rec);
      if (rec.initiator) rec.offerPromise = negotiate(rec);
    })();
    return rec;
  }
  function retryPeer(rec) {
    if (!call || !rec.pc || call.peers.get(rec.id) !== rec) return;
    rec.state = 'connecting';
    rec.wantIceRestart = true;
    setStatus('Connecting...');
    refreshPeerTile(rec);
    renderActions();
    try { if (rec.pc.restartIce) rec.pc.restartIce(); } catch (e) {}
    if (rec.initiator || rec.established) {
      negotiate(rec);
    } else {
      // We never got an offer through. Ask them to offer again.
      signal(rec.id, 'join', { huddle: !!call.huddle }, { quiet: true });
    }
  }
  function markFailed(rec) {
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
      rec.state = 'connected';
      rec.established = true;
      rec.iceRestarts = 0;
      if (call.phase === 'outgoing') call.phase = 'active';
      refreshPeerTile(rec);
      peopleStatus();
      renderActions();
    } else if (stateName === 'disconnected' || iceState === 'disconnected') {
      if (rec.state === 'connected' || rec.state === 'connecting') {
        setStatus('Reconnecting...');
      }
      clearTimeout(rec.dropTimer);
      rec.dropTimer = setTimeout(function () {
        if (!call || !rec.pc) return;
        if (rec.pc.connectionState === 'connected') return;
        // Still down after a grace period: restart ICE once, then
        // show Failed with a Retry button instead of dropping silently.
        if (rec.iceRestarts < 1) {
          rec.iceRestarts += 1;
          retryPeer(rec);
          rec.dropTimer = setTimeout(function () {
            if (call && rec.pc && rec.pc.connectionState !== 'connected' &&
                rec.state !== 'connected') markFailed(rec);
          }, 10000);
        } else {
          markFailed(rec);
        }
      }, 5000);
    } else if (stateName === 'failed' || iceState === 'failed') {
      clearTimeout(rec.dropTimer);
      if (rec.iceRestarts < 1) {
        // One automatic ICE restart before asking the user.
        rec.iceRestarts += 1;
        setStatus('Reconnecting...');
        rec.wantIceRestart = true;
        try { if (rec.pc.restartIce) rec.pc.restartIce(); } catch (e) {}
        if (rec.initiator || rec.established) negotiate(rec);
        rec.dropTimer = setTimeout(function () {
          if (call && rec.pc && rec.state !== 'connected') markFailed(rec);
        }, 8000);
        // Show Failed + Retry straight away too, so there is always a
        // clear next step if the automatic restart does not land.
        markFailed(rec);
      } else {
        markFailed(rec);
      }
    } else if (stateName === 'closed') {
      dropPeer(rec, false);
    }
  }
  function dropPeer(rec, announce) {
    if (!call || call.peers.get(rec.id) !== rec) return;
    clearTimeout(rec.dropTimer);
    dropAnalyser(rec.analyser);
    rec.analyser = null;
    rec.speaking = false;
    call.peers.delete(rec.id);
    if (rec.pc) { try { rec.pc.close(); } catch (e) {} rec.pc = null; }
    if (rec.tile) { rec.tile.tile.remove(); rec.tile = null; }
    if (announce) {
      signal(rec.id, call.mode === 'group' ? 'leave' : 'hangup', {}, { quiet: true });
    }
    if (call.mode === 'dm') {
      if (announce) H.toast('Call ended.');
      cleanup();
      return;
    }
    H.toast(rec.name + ' left the call.');
    peopleStatus();
    renderActions();
    maybeEndGroup();
  }
  async function handleOffer(rec, desc) {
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
      signal(rec.id, 'answer',
        { type: pc.localDescription.type, sdp: pc.localDescription.sdp },
        { quiet: true });
    } catch (e) { /* Glare or a stale offer. The other side retries. */ }
  }

  // ---- Call lifecycle --------------------------------------------------
  function beginCall(mode, room, title, phase) {
    call = {
      mode: mode, room: room, title: title, phase: phase,
      callId: newCallId(), peers: new Map(), ringing: new Map(),
      earlyIce: {}, earlyOffers: {}, localStream: null, cameraTrack: null, cameraOn: false,
      screenStream: null, screenTrack: null, sharing: false, muted: false,
      startedAt: Date.now(), statusText: '', timer: null, ringTimer: null,
      localTile: null, incoming: null, participants: [], callerId: null,
      wantVideo: false, huddle: false, onEnded: null,
      localAnalyser: null, localSpeaking: false, speakingTimer: null
    };
    $('call-grid').innerHTML = '';
    call.localTile = makeTile('You');
    call.localTile.video.muted = true;
    $('call-grid').appendChild(call.localTile.tile);
    call.timer = setInterval(renderStatus, 1000);
    call.speakingTimer = setInterval(pollSpeaking, 150);
    renderChrome();
    refreshLocalTile();
    return call;
  }
  function cleanup() {
    if (!call) { overlay.classList.add('hidden'); return; }
    var old = call;
    call = null;
    clearInterval(old.timer);
    clearInterval(old.speakingTimer);
    dropAnalyser(old.localAnalyser);
    clearTimeout(old.ringTimer);
    clearTimeout(old.endTimer);
    old.peers.forEach(function (rec) {
      clearTimeout(rec.dropTimer);
      dropAnalyser(rec.analyser);
      if (rec.pc) { try { rec.pc.close(); } catch (e) {} }
    });
    [old.localStream, old.screenStream].forEach(function (stream) {
      if (stream) stream.getTracks().forEach(function (t) { t.stop(); });
    });
    if (old.cameraTrack) old.cameraTrack.stop();
    if (old.screenTrack) old.screenTrack.stop();
    $('call-grid').innerHTML = '';
    $('call-actions').innerHTML = '';
    overlay.classList.add('hidden');
    if (old.onEnded) {
      var onEnded = old.onEnded;
      old.onEnded = null;
      try { onEnded(old); } catch (e) {}
    }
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
          H.toast('Call ended. No one else is in it.');
          cleanup();
        }
      }, 5000);
    }
  }
  // Leave, cancel, or hang up, telling the right people the right kind.
  function leaveCall() {
    if (!call) return;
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
      if (call.broadcastRing) signal(null, 'end', {}, { quiet: true });
    }
    cleanup();
  }

  H.startCall = async function (user, opts) {
    if (!user || user.id === myId()) return;
    if (call) { H.toast('You are already on a call.'); return; }
    var wantVideo = !!(opts && opts.video);
    var room = state.me ? H.dmRoomId(user.id) : 'dm';
    beginCall('dm', room, userName(user), 'outgoing');
    call.wantVideo = wantVideo;
    call.ringing.set(user.id, { id: user.id, name: userName(user), state: 'ringing' });
    ensurePeerTile(call.ringing.get(user.id));
    peopleStatus();
    try {
      await acquireMedia(wantVideo);
    } catch (err) {
      H.toast(err.message);
      cleanup();
      return;
    }
    if (!call) return;
    var sent = await signal(user.id, 'ring',
      { video: wantVideo, participants: [myId(), user.id],
        fromName: state.me ? state.me.displayName : '' }, { quiet: true });
    if (!call) return;
    if (!sent) {
      // Ring kind not relayed: offer straight away, like the old flow.
      var rec = createPeer(user.id, true);
      await rec.ready;
      if (rec.offerPromise) await rec.offerPromise;
      if (call && !rec.offerSent) {
        H.toast('Could not start the call.');
        cleanup();
        return;
      }
    }
    call.ringTimer = setTimeout(function () {
      if (call && call.phase === 'outgoing' && call.peers.size === 0) {
        H.toast('No answer.');
        leaveCall();
      }
    }, RING_TIMEOUT_MS);
  };

  async function channelMemberIds(channel) {
    try {
      var data = await H.api('/api/channels/' + encodeURIComponent(channel.id) + '/members');
      var members = (data && data.members) || [];
      var ids = members.map(function (m) { return m && typeof m === 'object' ? m.id : m; })
        .filter(Boolean);
      if (ids.length) return ids;
    } catch (e) { /* Fall back to what state already knows. */ }
    return (channel.members || []).slice();
  }

  H.startGroupCall = async function (channel, opts) {
    if (!channel) return;
    if (call) { H.toast('You are already on a call.'); return; }
    var wantVideo = !!(opts && opts.video);
    beginCall('group', channel.id, '#' + channel.name, 'outgoing');
    call.wantVideo = wantVideo;
    setStatus('Starting call...');
    try {
      await acquireMedia(wantVideo);
    } catch (err) {
      H.toast(err.message);
      cleanup();
      return;
    }
    if (!call) return;
    var ids = await channelMemberIds(channel);
    if (!call) return;
    ids = ids.filter(function (id, i) {
      if (!id || id === myId() || ids.indexOf(id) !== i) return false;
      var user = H.userById(id);
      return !(user && user.bot);
    });
    var online = ids.filter(function (id) {
      var user = H.userById(id);
      return user && H.isOnline(user);
    });
    var targets = online.length ? online : ids;
    if (targets.length > MAX_RING) {
      H.toast('Ringing the first ' + MAX_RING + ' online members. ' +
        'Group calls hold ' + MAX_PEOPLE + ' people.');
      targets = targets.slice(0, MAX_RING);
    }
    call.participants = [myId()].concat(targets);
    if (!targets.length) {
      // No member list at all: one room-scoped ring, if the server relays it.
      call.broadcastRing = true;
      setStatus('Ringing channel...');
      var sent = await signal(null, 'ring', {
        video: wantVideo, channelName: channel.name, participants: [myId()],
        fromName: state.me ? state.me.displayName : ''
      });
      if (call) {
        call.ringTimer = setTimeout(function () {
          if (call && call.peers.size === 0) { H.toast('No answer.'); leaveCall(); }
        }, RING_TIMEOUT_MS);
      }
      if (call && !sent) {
        H.toast('Could not ring the channel.');
        cleanup();
      }
      return;
    }
    targets.forEach(function (id) {
      var rec = { id: id, name: nameOf(id), state: 'ringing', tile: null };
      call.ringing.set(id, rec);
      ensurePeerTile(rec);
    });
    peopleStatus();
    renderActions();
    var results = await Promise.all(targets.map(function (id) {
      return signal(id, 'ring', {
        video: wantVideo, channelName: channel.name,
        participants: call.participants,
        fromName: state.me ? state.me.displayName : ''
      }, { quiet: true });
    }));
    if (!call) return;
    if (results.every(function (ok) { return !ok; })) {
      H.toast('Could not ring the channel.');
      cleanup();
      return;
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
  };

  // ---- Incoming --------------------------------------------------------
  function showIncoming(fromId, payload, room, offerDesc) {
    var isGroup = !!(payload.channelName || (room && !String(room).startsWith('dm.')));
    var channel = room ? H.channelById(room) : null;
    var channelName = payload.channelName || (channel && channel.name) || null;
    var title = isGroup
      ? '#' + (channelName || 'channel')
      : nameOf(fromId, payload.fromName);
    beginCall(isGroup ? 'group' : 'dm', room, title, 'incoming');
    call.callId = payload.callId || call.callId;
    call.callerId = fromId;
    call.wantVideo = !!payload.video;
    call.participants = Array.isArray(payload.participants)
      ? payload.participants : [fromId, myId()];
    call.incoming = { fromId: fromId, offer: offerDesc || null, channelName: channelName };
    setStatus((isGroup
      ? 'Incoming group call from ' + nameOf(fromId, payload.fromName)
      : 'Incoming ' + (payload.video ? 'video ' : '') + 'call'));
    call.ringTimer = setTimeout(function () {
      if (call && call.phase === 'incoming') {
        signal(fromId, 'decline', { timeout: true }, { quiet: true });
        cleanup();
      }
    }, RING_TIMEOUT_MS + 15000);
  }
  async function acceptIncoming() {
    if (!call || call.phase !== 'incoming') return;
    var incoming = call.incoming;
    var wantVideo = call.wantVideo;
    call.phase = 'active';
    setStatus('Connecting...');
    renderActions();
    clearTimeout(call.ringTimer);
    try {
      await acquireMedia(wantVideo);
    } catch (err) {
      H.toast(err.message);
      signal(incoming.fromId, 'decline', {}, { quiet: true });
      cleanup();
      return;
    }
    if (!call) return;
    if (incoming.offer) {
      // Caller sent an offer straight away instead of ringing first.
      var rec = createPeer(incoming.fromId, false);
      await rec.ready;
      if (call) await handleOffer(rec, incoming.offer);
      peopleStatus();
      return;
    }
    var accepted = await signal(incoming.fromId, 'accept',
      { video: call.cameraOn }, { quiet: true });
    if (!call) return;
    // Join tells everyone already in the call to offer to us. The caller
    // gets both accept and join; the duplicate is ignored there.
    var others = call.participants.filter(function (id) {
      return id && id !== myId();
    });
    if (others.indexOf(incoming.fromId) < 0) others.push(incoming.fromId);
    others.forEach(function (id) { signal(id, 'join', {}, { quiet: true }); });
    // Offers that arrived while we were still ringing.
    var early = call.earlyOffers;
    call.earlyOffers = {};
    Object.keys(early).forEach(async function (id) {
      var rec = createPeer(id, false);
      await rec.ready;
      if (call && call.peers.get(id) === rec) handleOffer(rec, early[id]);
    });
    if (!accepted) {
      // Accept/join kinds not relayed: offer to everyone ourselves.
      others.forEach(function (id) {
        if (!call.peers.has(id)) createPeer(id, true);
      });
    }
    peopleStatus();
  }
  function declineIncoming() {
    if (!call || call.phase !== 'incoming') return;
    signal(call.incoming.fromId, 'decline', {}, { quiet: true });
    cleanup();
  }

  // ---- Signal handling -------------------------------------------------
  H.onCallSignal = async function (data) {
    if (!data || !data.kind) return;
    var fromId = data.fromUserId || data.from || data.userId;
    if (!fromId || fromId === myId()) return;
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
        if (fromId === call.callerId) call.incoming.offer = desc;
        else call.earlyOffers[fromId] = desc;
        return;
      }
      if (call.peers.size >= MAX_PEOPLE - 1 && !call.peers.has(fromId)) {
        signal(fromId, 'decline', { full: true }, ctx);
        return;
      }
      var rec = createPeer(fromId, false);
      await rec.ready;
      if (call && call.peers.get(fromId) === rec) await handleOffer(rec, desc);
      return;
    }

    if (kind === 'raise-hand' || kind === 'call-reaction' ||
        kind === 'call-chat') {
      if (!call || (room && call.room !== room)) return;
      var who = nameOf(fromId, payload.fromName);
      if (kind === 'raise-hand') H.toast(who + ' raised their hand');
      else if (kind === 'call-reaction')
        H.toast(who + ' ' + (payload.emoji || ''));
      else if (payload.text) H.toast(who + ': ' + payload.text);
      var handPeer = call.peers.get(fromId);
      if (handPeer && handPeer.tile && kind === 'raise-hand') {
        handPeer.tile.note.textContent = 'hand raised';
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
          signal(fromId, 'offer', {
            type: existing.pc.localDescription.type,
            sdp: existing.pc.localDescription.sdp, video: call.cameraOn
          }, { quiet: true });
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
        H.toast(payload.busy ? 'They are on another call.'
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
        H.toast('That call is full.');
      }
      return;
    }
    if (kind === 'answer') {
      var peer = call.peers.get(fromId);
      if (!peer) return;
      await peer.ready;
      if (!call || !peer.pc || peer.ignoreOffer) return;
      try {
        await peer.pc.setRemoteDescription(
          payload.sdp && payload.type
            ? { type: payload.type, sdp: payload.sdp }
            : (payload.description || payload));
        peer.established = true;
        await flushIce(peer);
      } catch (e) { /* Stale answer from a renegotiation race. */ }
      return;
    }
    if (kind === 'ice') {
      var candidate = payload.candidate && typeof payload.candidate === 'object'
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
      if (icePeer.pc.remoteDescription) {
        try { await icePeer.pc.addIceCandidate(candidate); } catch (e) {}
      } else if (icePeer.pendingIce.length < 50) {
        icePeer.pendingIce.push(candidate);
      }
      return;
    }
    if (kind === 'screen-start' || kind === 'screen-stop') {
      var screenPeer = call.peers.get(fromId);
      if (screenPeer) {
        screenPeer.screen = kind === 'screen-start';
        refreshPeerTile(screenPeer);
      }
      return;
    }
    if (kind === 'leave' || kind === 'hangup') {
      if (call.phase === 'incoming') {
        if (fromId === call.callerId) { H.toast('Call ended.'); cleanup(); }
        return;
      }
      var leaving = call.peers.get(fromId);
      if (leaving) { dropPeer(leaving, true); return; }
      if (call.mode === 'dm') { H.toast('Call ended.'); cleanup(); }
      return;
    }
    if (kind === 'end') {
      // Caller cancelled before anyone joined, or the call is over.
      if (call.phase === 'incoming' && fromId === call.callerId) {
        H.toast('Call ended.');
        cleanup();
      } else if (call.mode === 'dm' && call.phase !== 'incoming') {
        H.toast('Call ended.');
        cleanup();
      }
    }
  };

  // Join huddle media: mesh to the people already in the huddle.
  // No ringing. Later joiners connect to us with the same call id.
  H.joinHuddleCall = async function (room, title, opts) {
    opts = opts || {};
    if (!room) throw new Error('Open a channel or DM first.');
    if (call) {
      if (call.huddle && call.room === room) return true;
      throw new Error('You are already on a call.');
    }
    beginCall('group', room, title || 'Huddle', 'active');
    call.huddle = true;
    call.callId = 'huddle-' + room;
    call.onEnded = opts.onEnded || null;
    setStatus('Joining huddle...');
    try {
      await acquireMedia(false);
    } catch (err) {
      var onEnded = call.onEnded;
      call.onEnded = null;
      cleanup();
      if (onEnded) { /* Caller rolls back huddle presence itself. */ }
      throw err;
    }
    if (!call) return false;
    if (opts.muted) setMuted(true);
    var others = arr(opts.participants).filter(function (id, i, list) {
      return id && id !== myId() && list.indexOf(id) === i;
    }).slice(0, MAX_PEOPLE - 1);
    call.participants = [myId()].concat(others);
    others.forEach(function (id) {
      signal(id, 'join', { huddle: true }, { quiet: true });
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

  window.addEventListener('beforeunload', function () {
    if (!call || call.phase === 'incoming') return;
    var kind = call.mode === 'group'
      ? (call.peers.size ? 'leave' : 'end') : 'hangup';
    var targets = Array.from(call.peers.keys());
    if (!targets.length) targets = Array.from(call.ringing.keys());
    targets.forEach(function (id) {
      try {
        fetch('/api/call/signal', {
          method: 'POST', keepalive: true,
          headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': H.csrfToken ? H.csrfToken() : ''
          },
          body: JSON.stringify({
            toUserId: id, kind: kind, room: call.room,
            data: { room: call.room, callId: call.callId }
          })
        });
      } catch (e) {}
    });
  });

  H.wireCall = function () {
    var btn = $('call-btn');
    if (btn) {
      btn.addEventListener('click', function () {
        if (state.roomKind === 'channel') {
          var channel = H.channelById(state.room);
          if (channel) H.startGroupCall(channel, { video: false });
        } else if (state.dmUser) {
          H.startCall(state.dmUser, { video: false });
        }
      });
    }
    var videoBtn = $('video-call-btn');
    if (videoBtn) {
      videoBtn.addEventListener('click', function () {
        if (state.roomKind === 'channel') {
          var channel = H.channelById(state.room);
          if (channel) H.startGroupCall(channel, { video: true });
        } else if (state.dmUser) {
          H.startCall(state.dmUser, { video: true });
        }
      });
    }
  };
})(window.Hacko);
