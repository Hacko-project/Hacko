'use strict';
(function (H) {
  var state = H.state;
  var $ = H.$;
  var esc = H.esc;

  H.isSaved = function (msg) {
    return !!msg && (msg.saved === true || state.saved.indexOf(msg.id) >= 0);
  };

  function attachmentsHtml(msg) {
    if (!msg.attachments || !msg.attachments.length) return '';
    return '<div class="attachments">' + msg.attachments.map(function (file) {
      var url = esc(H.safeUrl(file.url));
      var isAudio = /^audio\//.test(file.type || '') ||
        /\.(webm|mp3|wav|ogg|m4a)$/i.test(file.name || '');
      if (!url) {
        return '<span class="attachment-file">📎 ' + esc(file.name) +
          ' <span>' + esc(H.fileSize(file.size)) + '</span></span>';
      }
      if (isAudio) {
        return '<audio class="voice-audio" controls preload="metadata" src="' + url +
          '"></audio><span class="msg-label">Voice note - ' + esc(file.name) + '</span>';
      }
      if (file.image) {
        return '<a class="attachment-image" href="' + url + '" target="_blank" ' +
          'rel="noopener noreferrer"><img src="' + url + '" alt="' + esc(file.name) +
          '" loading="lazy"></a>';
      }
      return '<a class="attachment-file" href="' + url + '" download="' + esc(file.name) +
        '" target="_blank" rel="noopener noreferrer">📎 ' + esc(file.name) +
        ' <span>' + esc(H.fileSize(file.size)) + '</span></a>';
    }).join('') + '</div>';
  }

  function pollHtml(msg) {
    if (msg.type !== 'poll' || !msg.poll) return '';
    var options = msg.poll.options || [];
    var total = options.reduce(function (sum, o) { return sum + ((o.votes || []).length); }, 0);
    var closed = !!msg.poll.closed;
    var meta = [];
    if (msg.poll.multiple) meta.push('Pick more than one');
    if (msg.poll.anonymous) meta.push('Anonymous');
    if (closed) meta.push('Closed');
    var html = '<div class="poll"><div class="poll-question">' +
      esc(msg.poll.question || msg.text || 'Poll') + '</div>' +
      (meta.length ? '<div class="poll-meta">' + esc(meta.join(' - ')) + '</div>' : '');
    options.forEach(function (option, idx) {
      var votes = (option.votes || []).length;
      var pct = total ? Math.round(votes * 100 / total) : 0;
      var barClass = 'pct-' + Math.round(pct / 5) * 5;
      var mine = state.me && (option.votes || []).indexOf(state.me.id) >= 0;
      html += '<button type="button" class="poll-option' + (mine ? ' mine' : '') +
        '" data-act="poll-vote" data-option="' + idx + '"' + (closed ? ' disabled' : '') + '>' +
        '<span class="poll-bar ' + barClass + '"></span>' +
        '<span class="poll-label">' + esc(option.text) + (mine ? ' (your vote)' : '') + '</span>' +
        '<span class="poll-count">' + votes + ' - ' + pct + '%</span></button>';
      if (!msg.poll.anonymous && votes) {
        var names = (option.votes || []).map(function (id) {
          var u = H.userById(id);
          return u ? u.displayName : 'Someone';
        });
        html += '<div class="poll-voters">' + esc(names.join(', ')) + '</div>';
      }
    });
    html += '<div class="poll-total">' + total + (total === 1 ? ' vote' : ' votes') + '</div>';
    var canClose = !closed && state.me &&
      (msg.authorId === state.me.id || H.isAdmin());
    if (canClose) {
      html += '<button type="button" class="btn-secondary small-btn" data-act="poll-close">Close poll</button>';
    }
    return html + '</div>';
  }

  H.messageHtml = function (msg, inThread, grouped, opts) {
    opts = opts || {};
    var mine = state.me && msg.authorId === state.me.id;
    var authorUser = H.userById(msg.authorId);
    var authorName = msg.webhookName || msg.author ||
      (authorUser ? authorUser.displayName : 'Unknown');
    var actions = '';
    if (!msg.deleted) {
      var canDelete = mine || (state.me && state.me.admin);
      actions = '<div class="msg-actions">' +
        H.QUICK_REACTIONS.map(function (e) {
          return '<button type="button" data-act="react" data-emoji="' + e +
            '" title="React ' + e + '">' + e + '</button>';
        }).join('') +
        '<button type="button" data-act="react-picker" title="More reactions">&#9786;</button>' +
        (inThread ? '' : '<button type="button" data-act="reply" class="action-label">Reply</button>') +
        '<button type="button" data-act="pin" class="action-label">' +
          (msg.pinned ? 'Unpin' : 'Pin') + '</button>' +
        '<button type="button" data-act="save" class="action-label">' +
          (H.isSaved(msg) ? 'Unsave' : 'Save') + '</button>' +
        '<button type="button" data-act="remind" class="action-label">Remind</button>' +
        '<button type="button" data-act="forward" class="action-label">Forward</button>' +
        '<button type="button" data-act="quote" class="action-label">Quote</button>' +
        '<button type="button" data-act="mark-unread" class="action-label">Unread</button>' +
        (msg.edited ? '<button type="button" data-act="history" class="action-label">History</button>' : '') +
        (opts.goTo ? '<button type="button" data-act="goto" class="action-label">Go to</button>' : '') +
        (mine && msg.type !== 'poll'
          ? '<button type="button" data-act="edit" class="action-label">Edit</button>' : '') +
        (canDelete ? '<button type="button" data-act="delete" class="action-label">Delete</button>' : '') +
        '</div>';
    }
    var reactions = '';
    var entries = Object.entries(msg.reactions || {});
    if (entries.length) {
      reactions = '<div class="reactions">' + entries.map(function (pair) {
        var emoji = pair[0];
        var users = pair[1] || [];
        return '<button type="button" class="reaction' +
          (state.me && users.indexOf(state.me.id) >= 0 ? ' mine' : '') +
          '" data-act="react" data-emoji="' + esc(emoji) + '">' +
          esc(emoji) + ' ' + esc(users.length) + '</button>';
      }).join('') + '</div>';
    }
    var threadLink = (!inThread && msg.replyCount > 0)
      ? '<button type="button" class="thread-link" data-act="reply">' + esc(msg.replyCount) +
        (msg.replyCount === 1 ? ' reply' : ' replies') + ' - view thread</button>'
      : '';
    var labels = '';
    if (msg.pinned) labels += '<div class="msg-label">Pinned</div>';
    if (msg.forwardedFrom) {
      labels += '<div class="msg-label">Forwarded from ' +
        esc(msg.forwardedFrom.authorName || 'someone') +
        (msg.forwardedFrom.room ? ' in ' + esc(H.roomName(msg.forwardedFrom.room)) : '') + '</div>';
    }
    if (msg.quoted && (msg.quoted.text || msg.quoted.authorName)) {
      labels += '<div class="msg-quote"><b>' + esc(msg.quoted.authorName || 'Someone') +
        '</b><br>' + esc(msg.quoted.text || '') + '</div>';
    } else if (msg.quoteId) {
      var quotedMsg = findMessage(msg.quoteId, inThread);
      if (quotedMsg) {
        labels += '<div class="msg-quote"><b>' + esc(quotedMsg.author || 'Someone') +
          '</b><br>' + esc(quotedMsg.text || 'Attachment') + '</div>';
      }
    }
    var isBlocked = !mine && state.blockedIds && state.blockedIds.has(msg.authorId);
    var isMutedUser = !mine && state.mutedUserIds && state.mutedUserIds.has(msg.authorId);
    var body;
    if (isBlocked) {
      body = '<div class="msg-text deleted">Message from a blocked user.</div>';
    } else if (isMutedUser) {
      body = '<div class="msg-text deleted">Message from a muted user.</div>';
    } else if (msg.deleted) {
      body = '<div class="msg-text deleted">This message was deleted.</div>';
    } else if (msg.type === 'poll' && msg.poll) {
      body = pollHtml(msg) + attachmentsHtml(msg);
    } else {
      body = (msg.text
        ? '<div class="msg-text">' + H.renderText(msg.text) +
          (msg.edited ? ' <span class="msg-edited">(edited)</span>' : '') + '</div>'
        : '') + attachmentsHtml(msg);
    }
    var gutter = grouped
      ? '<div class="msg-gutter"><span class="msg-hover-time">' + H.timeLabel(msg.ts) + '</span></div>'
      : '<div class="msg-gutter">' +
        H.avatarHtml(authorName, false, authorUser, msg.webhookName ? '' : msg.authorId) + '</div>';
    var tag = '';
    if (msg.webhookName) tag = ' <span class="msg-tag">webhook</span>';
    else if (authorUser && authorUser.bot) tag = ' <span class="msg-tag">bot</span>';
    else if (authorUser && (authorUser.admin || authorUser.role)) {
      tag = ' <span class="msg-tag">' + esc(authorUser.role || 'admin') + '</span>';
    }
    var head = grouped ? ''
      : '<div class="msg-head">' +
        (msg.webhookName
          ? '<span class="msg-author">' + esc(authorName) + '</span>'
          : '<button type="button" class="msg-author author-btn" data-user-id="' +
            esc(msg.authorId) + '">' + esc(authorName) + '</button>') +
        tag +
        (authorUser && authorUser.statusEmoji
          ? '<span class="msg-status-emoji">' + esc(authorUser.statusEmoji) + '</span>' : '') +
        '<span class="msg-time">' + H.timeLabel(msg.ts) + '</span>' +
        (opts.roomLabel ? '<span class="msg-room">' + esc(H.roomName(msg.room)) + '</span>' : '') +
        '</div>';
    return '<div class="msg' + (grouped ? ' grouped' : '') + '" data-id="' + esc(msg.id) + '">' +
      gutter + '<div class="msg-body">' + head + labels + body + reactions + threadLink +
      '</div>' + actions + '</div>';
  };

  H.renderMessageList = function (container, messages, inThread, emptyTitle, emptyText, opts) {
    opts = opts || {};
    if (!messages.length) {
      container.innerHTML = H.emptyHtml(emptyTitle, emptyText);
      return;
    }
    var html = '';
    var lastDay = '';
    var prev = null;
    messages.forEach(function (msg) {
      if (opts.unreadDivider && state.unreadDividerId === msg.id) {
        html += '<div class="unread-divider"><span>New</span></div>';
        prev = null;
      }
      var day = H.dayLabel(msg.ts);
      if (day !== lastDay) {
        html += '<div class="day-divider"><span>' + esc(day) + '</span></div>';
        lastDay = day;
        prev = null;
      }
      var grouped = !opts.noGroup && prev && prev.authorId === msg.authorId &&
        !prev.deleted && !msg.deleted && msg.ts - prev.ts < 5 * 60 * 1000 &&
        !msg.forwardedFrom && !msg.pinned;
      html += H.messageHtml(msg, inThread, grouped, opts);
      prev = msg;
    });
    // DM read receipt under the last own message.
    if (!inThread && state.roomKind === 'dm' && state.dmUser) {
      for (var i = messages.length - 1; i >= 0; i--) {
        var msg = messages[i];
        if (state.me && msg.authorId === state.me.id && !msg.deleted) {
          if ((msg.seenBy || []).indexOf(state.dmUser.id) >= 0) {
            html += '<div class="seen-receipt">Seen</div>';
          }
          break;
        }
      }
    }
    container.innerHTML = html;
  };

  H.isNearBottom = function (container) {
    return container.scrollHeight - container.scrollTop - container.clientHeight < 140;
  };
  H.scrollToBottom = function (container, smooth) {
    container.scrollTo({ top: container.scrollHeight, behavior: smooth ? 'smooth' : 'auto' });
  };
  H.renderMessages = function (forceScroll) {
    var container = $('messages');
    var nearBottom = H.isNearBottom(container);
    H.renderMessageList(container, state.messages, false,
      'This is the start of ' + H.roomTitleText(), 'No messages yet.',
      { unreadDivider: true });
    if (H.enhanceUnfurls) H.enhanceUnfurls(container);
    if (forceScroll || nearBottom) {
      H.scrollToBottom(container, false);
      $('jump-bottom').classList.add('hidden');
    } else {
      $('jump-bottom').classList.remove('hidden');
    }
  };
  H.renderThread = function () {
    var container = $('thread-messages');
    var nearBottom = H.isNearBottom(container);
    H.renderMessageList(container, state.threadMessages, true, 'No replies yet', 'Reply below.');
    if (H.enhanceUnfurls) H.enhanceUnfurls(container);
    if (nearBottom) H.scrollToBottom(container, false);
  };
  // One entry per message id, keeping the last copy seen.
  H.dedupeMessages = function (list) {
    var seen = {};
    var out = [];
    (list || []).forEach(function (msg) {
      if (!msg || !msg.id) { out.push(msg); return; }
      if (seen[msg.id] !== undefined) out[seen[msg.id]] = msg;
      else { seen[msg.id] = out.length; out.push(msg); }
    });
    out.sort(function (a, b) { return (a.ts || 0) - (b.ts || 0); });
    return out;
  };
  H.upsertMessage = function (list, msg) {
    if (!msg || !msg.id) return;
    var seen = {};
    for (var i = list.length - 1; i >= 0; i--) {
      var id = list[i] && list[i].id;
      if (id && seen[id]) list.splice(i, 1);
      else if (id) seen[id] = 1;
    }
    var idx = list.findIndex(function (m) { return m.id === msg.id; });
    if (idx >= 0) list[idx] = msg; else list.push(msg);
    list.sort(function (a, b) { return a.ts - b.ts; });
  };
  function upsertEverywhere(msg) {
    if (state.messages.some(function (m) { return m.id === msg.id; })) {
      H.upsertMessage(state.messages, msg);
    }
    if (state.threadMessages.some(function (m) { return m.id === msg.id; })) {
      H.upsertMessage(state.threadMessages, msg);
    }
    if (state.viewMessages.some(function (m) { return m.id === msg.id; })) {
      H.upsertMessage(state.viewMessages, msg);
    }
    if (state.pins.some(function (m) { return m.id === msg.id; })) {
      if (msg.pinned) H.upsertMessage(state.pins, msg);
      else state.pins = state.pins.filter(function (m) { return m.id !== msg.id; });
      H.renderPins();
    }
  }
  H.upsertEverywhere = upsertEverywhere;
  function rerenderLists() {
    if (state.roomKind === 'view') H.renderViewList();
    else H.renderMessages();
    if (state.threadParent) H.renderThread();
  }
  H.rerenderLists = rerenderLists;

  H.openRoom = async function (room, kind, dmUser) {
    if (H.saveDraftNow && state.room && state.room !== room) H.saveDraftNow();
    var prevUnread = 0;
    if (kind === 'channel') {
      var prevChannel = H.channelById(room);
      if (prevChannel) prevUnread = prevChannel.unread || 0;
    } else if (dmUser) prevUnread = state.dmUnread[dmUser.id] || 0;
    state.unreadDividerId = null;
    state.quote = null;
    if (H.renderQuoteBar) H.renderQuoteBar();
    state.room = room;
    state.roomKind = kind;
    state.view = null;
    state.dmUser = dmUser || null;
    state.pins = [];
    state.pinsOpen = false;
    $('pins-panel').classList.add('hidden');
    H.closeThread();
    if (kind === 'channel') {
      var channel = H.channelById(room);
      if (channel) { channel.unread = 0; channel.mentions = 0; }
    } else if (dmUser) {
      state.dmUnread[dmUser.id] = 0;
    }
    H.renderSidebar();
    H.renderHeader();
    H.renderTyping();
    $('messages').innerHTML = H.skeletonHtml();
    $('jump-bottom').classList.add('hidden');
    if (H.noteRecentRoom) H.noteRecentRoom(room, kind);
    if (H.loadDraftIntoComposer) H.loadDraftIntoComposer(room);
    if (H.loadBookmarks) H.loadBookmarks(room, kind);
    try {
      var data = await H.api('/api/messages?room=' + encodeURIComponent(room));
      if (state.room !== room || state.roomKind === 'view') return;
      state.messages = H.dedupeMessages(data.messages || []);
      var lastRead = data.lastReadAt || data.readAt || data.unreadFrom;
      if (lastRead) {
        var firstNew = state.messages.find(function (m) {
          return m.ts > lastRead && m.authorId !== state.me.id;
        });
        if (firstNew) state.unreadDividerId = firstNew.id;
      } else if (prevUnread > 0 && state.messages.length) {
        var idx = Math.max(0, state.messages.length - prevUnread);
        if (idx > 0) state.unreadDividerId = state.messages[idx].id;
      }
      H.renderMessages(true);
      H.api('/api/read', { method: 'POST', body: { room: room } }).catch(function () {});
    } catch (err) {
      $('messages').innerHTML = H.emptyHtml('Could not load messages', err.message);
    }
    if (window.innerWidth > 760) $('composer-input').focus();
  };

  H.openView = async function (view) {
    state.roomKind = 'view';
    state.view = view;
    state.pinsOpen = false;
    $('pins-panel').classList.add('hidden');
    H.closeThread();
    H.renderSidebar();
    H.renderHeader();
    $('messages').innerHTML = H.skeletonHtml();
    $('jump-bottom').classList.add('hidden');
    try {
      if (view === 'saved') {
        var saved = await H.api('/api/saved');
        state.viewMessages = saved.messages || [];
        state.saved = state.viewMessages.map(function (m) { return m.id; });
      } else if (view === 'reminders') {
        var reminders = await H.api('/api/reminders');
        state.reminders = reminders.reminders || [];
      } else if (view === 'scheduled') {
        var scheduled = await H.api('/api/scheduled');
        state.scheduled = scheduled.scheduled || [];
      } else if (view === 'threads') {
        var threads = await H.api('/api/threads');
        state.threads = threads.threads || threads.results || [];
      } else if (view === 'audit') {
        var audit = await H.api('/api/admin/audit');
        state.audit = audit.events || [];
      }
      if (state.view !== view) return;
      H.renderSidebar();
      H.renderViewList();
    } catch (err) {
      $('messages').innerHTML = H.emptyHtml('Could not load', err.message);
    }
  };

  H.renderViewList = function () {
    var container = $('messages');
    if (state.view === 'saved') {
      H.renderMessageList(container, state.viewMessages, false,
        'No saved messages', 'Use Save on a message to keep it here.',
        { noGroup: true, goTo: true, roomLabel: true });
      return;
    }
    if (state.view === 'threads') {
      var threadRows = state.threads || [];
      if (!threadRows.length) {
        container.innerHTML = H.emptyHtml('No threads', 'Replies to messages show here.');
        return;
      }
      container.innerHTML = '<div class="list-view">' + threadRows.map(function (t) {
        var parent = t.parent || t.message || t;
        var id = t.parentId || t.id || parent.id;
        var following = t.following !== undefined ? !!t.following
          : !!state.threadFollowing[id];
        var count = t.replyCount || parent.replyCount || 0;
        return '<div class="list-row"><div class="list-row-main">' +
          '<div class="list-row-title">' + esc(parent.text || t.text || 'Thread') + '</div>' +
          '<div class="list-row-sub">' + esc(H.roomName(t.room || parent.room)) +
          ' - ' + esc(count) + (count === 1 ? ' reply' : ' replies') +
          (t.lastReplyAt ? ' - ' + esc(H.dateTimeLabel(t.lastReplyAt)) : '') + '</div></div>' +
          '<button type="button" class="btn-secondary small-btn" data-thread-follow="' +
          esc(id) + '" data-following="' + (following ? '1' : '0') + '">' +
          (following ? 'Unfollow' : 'Follow') + '</button>' +
          '<button type="button" class="btn-secondary small-btn" data-thread-open="' +
          esc(id) + '">Open</button></div>';
      }).join('') + '</div>';
      container.querySelectorAll('[data-thread-follow]').forEach(function (btn) {
        btn.onclick = async function () {
          var next = btn.dataset.following !== '1';
          try {
            await H.api('/api/threads/' + encodeURIComponent(btn.dataset.threadFollow) +
              '/follow', { method: 'POST', body: { following: next } });
            state.threadFollowing[btn.dataset.threadFollow] = next;
            (state.threads || []).forEach(function (t) {
              if ((t.parentId || t.id) === btn.dataset.threadFollow) t.following = next;
            });
            H.renderViewList();
          } catch (err) { H.toast(err.message); }
        };
      });
      container.querySelectorAll('[data-thread-open]').forEach(function (btn) {
        btn.onclick = async function () {
          var row = (state.threads || []).find(function (t) {
            return (t.parentId || t.id || (t.parent && t.parent.id)) === btn.dataset.threadOpen;
          });
          var parent = row && (row.parent || row.message || row);
          if (parent && parent.room) await H.gotoMessage(parent);
          H.openThread(btn.dataset.threadOpen);
        };
      });
      return;
    }
    if (state.view === 'reminders') {
      if (!state.reminders.length) {
        container.innerHTML = H.emptyHtml('No reminders', 'Use Remind on a message.');
        return;
      }
      container.innerHTML = '<div class="list-view">' + state.reminders.map(function (r) {
        var when = r.fireAt || r.dueAt || r.at || r.ts || r.remindAt;
        var text = r.text || (r.message && r.message.text) || 'Reminder';
        var author = r.author || (r.message && r.message.author) || '';
        return '<div class="list-row"><div class="list-row-main">' +
          '<div class="list-row-title">' + esc(text) + '</div>' +
          '<div class="list-row-sub">' + esc(author ? author + ' - ' : '') +
          esc(when ? H.dateTimeLabel(when) : '') +
          (r.repeatSec ? ' - repeats every ' + esc(Math.round(r.repeatSec / 3600)) + 'h' : '') +
          '</div></div>' +
          '<button type="button" class="btn-secondary small-btn" data-snooze="' +
          esc(r.id) + '" data-minutes="10">Snooze 10m</button>' +
          '<button type="button" class="btn-secondary small-btn" data-snooze="' +
          esc(r.id) + '" data-minutes="60">Snooze 1h</button></div>';
      }).join('') + '</div>';
      container.querySelectorAll('[data-snooze]').forEach(function (btn) {
        btn.onclick = async function () {
          try {
            await H.api('/api/reminders/' + encodeURIComponent(btn.dataset.snooze) +
              '/snooze', { method: 'POST',
                body: { minutes: Number(btn.dataset.minutes) } });
            H.toast('Snoozed');
            H.openView('reminders');
          } catch (err) { H.toast(err.message); }
        };
      });
      return;
    }
    if (state.view === 'scheduled') {
      if (!state.scheduled.length) {
        container.innerHTML = H.emptyHtml('No scheduled messages', 'Use Schedule in the composer.');
        return;
      }
      container.innerHTML = '<div class="list-view">' + state.scheduled.map(function (s) {
        return '<div class="list-row"><div class="list-row-main">' +
          '<div class="list-row-title">' + esc(s.text || '') + '</div>' +
          '<div class="list-row-sub">' + esc(H.roomName(s.room)) + ' - ' +
          esc(H.dateTimeLabel(s.sendAt || s.ts)) +
          (s.repeatSec ? ' - repeats every ' + esc(Math.round(s.repeatSec / 3600)) + 'h' : '') +
          '</div></div>' +
          '<button type="button" class="btn-secondary small-btn" data-cancel-scheduled="' +
          esc(s.id) + '">Cancel</button></div>';
      }).join('') + '</div>';
      container.querySelectorAll('[data-cancel-scheduled]').forEach(function (btn) {
        btn.onclick = async function () {
          try {
            await H.api('/api/scheduled/' + encodeURIComponent(btn.dataset.cancelScheduled),
              { method: 'DELETE' });
            state.scheduled = state.scheduled.filter(function (s) {
              return s.id !== btn.dataset.cancelScheduled;
            });
            H.renderSidebar();
            H.renderViewList();
            H.toast('Scheduled message cancelled');
          } catch (err) { H.toast(err.message); }
        };
      });
      return;
    }
    if (state.view === 'audit') {
      var events = state.audit || [];
      if (!events.length) {
        container.innerHTML = H.emptyHtml('No audit events', 'Nothing here yet.');
        return;
      }
      container.innerHTML = '<div class="list-view">' + events.map(function (e) {
        return '<div class="list-row"><div class="list-row-main">' +
          '<div class="list-row-title">' + esc(e.event || '') + '</div>' +
          '<div class="list-row-sub">' + esc(H.dateTimeLabel(e.ts)) +
          (e.detail ? ' - ' + esc(typeof e.detail === 'string' ? e.detail : JSON.stringify(e.detail)) : '') +
          '</div></div></div>';
      }).join('') + '</div>';
    }
  };

  H.openThread = async function (parentId) {
    state.threadParent = parentId;
    if (H.syncThreadFollowBtn) H.syncThreadFollowBtn();
    $('thread-room').textContent = H.roomTitleText();
    $('thread').classList.remove('hidden');
    $('thread-messages').innerHTML = H.skeletonHtml();
    try {
      var data = await H.api('/api/messages?room=' + encodeURIComponent(state.room) +
        '&parentId=' + encodeURIComponent(parentId));
      if (state.threadParent !== parentId) return;
      state.threadMessages = H.dedupeMessages(data.messages || []);
      H.renderThread();
      H.scrollToBottom($('thread-messages'), false);
      $('thread-input').focus();
    } catch (err) { H.toast(err.message); }
  };
  H.closeThread = function () {
    state.threadParent = null;
    state.threadMessages = [];
    var el = $('thread');
    if (el) el.classList.add('hidden');
  };

  H.renderTyping = function () {
    function namesFor(parentId) {
      return Object.keys(state.typing).filter(function (key) {
        var info = state.typing[key];
        if (Date.now() - info.at >= 3500) return false;
        if (info.userId === (state.me && state.me.id)) return false;
        if (info.room !== state.room) return false;
        return (info.parentId || null) === (parentId || null);
      }).map(function (key) { return state.typing[key].name; });
    }
    function label(names) {
      return names.length
        ? names.join(', ') + (names.length === 1 ? ' is typing...' : ' are typing...')
        : '';
    }
    $('typing').textContent = label(namesFor(null));
    $('thread-typing').textContent = state.threadParent
      ? label(namesFor(state.threadParent)) : '';
  };
  setInterval(function () { if (state.me) H.renderTyping(); }, 1200);

  H.renderPins = function () {
    var list = $('pins-list');
    if (!state.pins.length) {
      list.innerHTML = '<p class="search-empty">No pinned messages.</p>';
      return;
    }
    list.innerHTML = state.pins.map(function (msg) {
      return '<div class="pin-row" data-pin-id="' + esc(msg.id) + '">' +
        '<div class="pin-main"><b>' + esc(msg.author || msg.webhookName || '') + '</b> ' +
        '<span class="msg-time">' + H.timeLabel(msg.ts) + '</span>' +
        '<div class="pin-text">' + esc(msg.type === 'poll' && msg.poll
          ? msg.poll.question : (msg.text || 'Attachment')) + '</div></div>' +
        '<button type="button" class="btn-secondary small-btn" data-pin-jump="' + esc(msg.id) + '">Jump</button>' +
        '<button type="button" class="btn-secondary small-btn" data-pin-unpin="' + esc(msg.id) + '">Unpin</button>' +
        '</div>';
    }).join('');
    list.querySelectorAll('[data-pin-jump]').forEach(function (btn) {
      btn.onclick = function () { H.jumpToMessage(btn.dataset.pinJump); };
    });
    list.querySelectorAll('[data-pin-unpin]').forEach(function (btn) {
      btn.onclick = function () { H.togglePin(btn.dataset.pinUnpin, false); };
    });
  };
  H.togglePins = async function () {
    state.pinsOpen = !state.pinsOpen;
    $('pins-panel').classList.toggle('hidden', !state.pinsOpen);
    if (!state.pinsOpen) return;
    $('pins-list').innerHTML = '<p class="search-empty">Loading...</p>';
    try {
      var data = await H.api('/api/pins?room=' + encodeURIComponent(state.room));
      state.pins = data.messages || [];
      H.renderPins();
    } catch (err) {
      $('pins-list').innerHTML = '<p class="search-empty">' + esc(err.message) + '</p>';
    }
  };
  H.jumpToMessage = function (id) {
    var el = $('messages').querySelector('.msg[data-id="' + CSS.escape(id) + '"]');
    if (!el) { H.toast('Message is not loaded here.'); return; }
    el.scrollIntoView({ block: 'center', behavior: 'smooth' });
    el.classList.add('highlight');
    setTimeout(function () { el.classList.remove('highlight'); }, 1800);
  };

  H.togglePin = async function (id, pinned) {
    try {
      var data = await H.api('/api/messages/' + encodeURIComponent(id) + '/pin',
        { method: 'POST', body: { pinned: pinned } });
      if (data.message) upsertEverywhere(data.message);
      var channel = H.channelById(state.room);
      if (channel) {
        channel.pinnedCount = Math.max(0, (channel.pinnedCount || 0) + (pinned ? 1 : -1));
      }
      rerenderLists();
      H.renderHeader();
      H.toast(pinned ? 'Pinned' : 'Unpinned');
    } catch (err) { H.toast(err.message); }
  };
  H.toggleSave = async function (id, saved) {
    try {
      var data = await H.api('/api/messages/' + encodeURIComponent(id) + '/save',
        { method: 'POST', body: { saved: saved } });
      if (saved && state.saved.indexOf(id) < 0) state.saved.push(id);
      if (!saved) state.saved = state.saved.filter(function (x) { return x !== id; });
      if (data.message) upsertEverywhere(data.message);
      if (state.view === 'saved' && !saved) {
        state.viewMessages = state.viewMessages.filter(function (m) { return m.id !== id; });
      }
      H.renderSidebar();
      rerenderLists();
      H.toast(saved ? 'Saved' : 'Removed from saved');
    } catch (err) { H.toast(err.message); }
  };
  H.setReminder = async function (messageId, seconds, repeatSec) {
    var body = { messageId: messageId, seconds: seconds };
    if (repeatSec) body.repeatSec = repeatSec;
    var data = await H.api('/api/reminders', { method: 'POST', body: body });
    if (data.reminder) state.reminders.push(data.reminder);
    else if (data.reminders) state.reminders = data.reminders;
    H.renderSidebar();
    H.toast('Reminder set');
  };
  H.reactToMessage = async function (id, emoji) {
    try {
      var data = await H.api('/api/messages/' + encodeURIComponent(id) + '/react',
        { method: 'POST', body: { emoji: emoji } });
      if (data.message) upsertEverywhere(data.message);
      rerenderLists();
    } catch (err) { H.toast(err.message); }
  };

  function findMessage(id, inThread) {
    var lists = inThread
      ? [state.threadMessages, state.messages, state.viewMessages]
      : [state.messages, state.viewMessages, state.threadMessages, state.pins];
    for (var i = 0; i < lists.length; i++) {
      var found = lists[i].find(function (m) { return m.id === id; });
      if (found) return found;
    }
    return null;
  }
  H.findMessage = findMessage;

  H.handleMessageAction = async function (e, inThread) {
    var copyBtn = e.target.closest('[data-copy-code]');
    if (copyBtn) {
      var code = copyBtn.parentElement.querySelector('code');
      var text = code ? code.textContent : '';
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () { H.toast('Copied'); })
          .catch(function () { H.toast('Could not copy'); });
      } else {
        H.toast('Could not copy');
      }
      return;
    }
    var userBtn = e.target.closest('[data-user-id]');
    if (userBtn && !e.target.closest('button[data-act]')) {
      H.openUserProfile(userBtn.dataset.userId);
      return;
    }
    var button = e.target.closest('button[data-act]');
    if (!button) return;
    var msgEl = e.target.closest('.msg');
    if (!msgEl) return;
    var id = msgEl.dataset.id;
    var msg = findMessage(id, inThread);
    var act = button.dataset.act;

    if (act === 'react') await H.reactToMessage(id, button.dataset.emoji);
    else if (act === 'react-picker') H.showEmojiPicker(button, null, id);
    else if (act === 'reply') {
      if (state.roomKind === 'view' && msg) await H.gotoMessage(msg);
      H.openThread(id);
    } else if (act === 'goto' && msg) await H.gotoMessage(msg);
    else if (act === 'pin' && msg) await H.togglePin(id, !msg.pinned);
    else if (act === 'save' && msg) await H.toggleSave(id, !H.isSaved(msg));
    else if (act === 'remind') {
      state.actionMessageId = id;
      H.openOverlay('remind-modal');
    } else if (act === 'forward') {
      state.actionMessageId = id;
      H.openForward();
    } else if (act === 'quote' && msg) {
      state.quote = { id: id, authorName: msg.author || 'Someone',
        text: msg.text || 'Attachment' };
      if (H.renderQuoteBar) H.renderQuoteBar();
      $('composer-input').focus();
    } else if (act === 'mark-unread') {
      try {
        await H.api('/api/messages/' + encodeURIComponent(id) + '/mark-unread',
          { method: 'POST', body: {} });
        state.unreadDividerId = id;
        rerenderLists();
        H.toast('Marked unread');
        H.refreshStateSoon();
      } catch (err) { H.toast(err.message); }
    } else if (act === 'history') {
      if (H.openMessageHistory) H.openMessageHistory(id);
    } else if (act === 'poll-close') {
      try {
        var closed = await H.api('/api/messages/' + encodeURIComponent(id) + '/poll/close',
          { method: 'POST', body: {} });
        if (closed.message) { upsertEverywhere(closed.message); rerenderLists(); }
        else if (msg && msg.poll) { msg.poll.closed = true; rerenderLists(); }
        H.toast('Poll closed');
      } catch (err) { H.toast(err.message); }
    } else if (act === 'poll-vote') {
      try {
        var optionIdx = Number(button.dataset.option);
        var options = [optionIdx];
        if (msg && msg.poll && msg.poll.multiple) {
          var mineNow = [];
          (msg.poll.options || []).forEach(function (o, i) {
            if ((o.votes || []).indexOf(state.me.id) >= 0) mineNow.push(i);
          });
          options = mineNow.indexOf(optionIdx) >= 0
            ? mineNow.filter(function (i) { return i !== optionIdx; })
            : mineNow.concat([optionIdx]);
        }
        var data = await H.api('/api/polls/' + encodeURIComponent(id) + '/vote',
          { method: 'POST', body: { option: optionIdx, options: options } });
        if (data.message) { upsertEverywhere(data.message); rerenderLists(); }
      } catch (err) { H.toast(err.message); }
    } else if (act === 'delete') {
      state.pendingDeleteId = id;
      H.openOverlay('confirm-modal');
    } else if (act === 'edit' && msg) {
      var body = msgEl.querySelector('.msg-body');
      body.innerHTML = '<div class="edit-box"><textarea rows="2" maxlength="4000">' +
        esc(msg.text) + '</textarea>' +
        '<button type="button" class="edit-save btn-primary">Save</button>' +
        '<button type="button" class="edit-cancel btn-secondary">Cancel</button></div>';
      var textarea = body.querySelector('textarea');
      textarea.focus();
      textarea.setSelectionRange(textarea.value.length, textarea.value.length);
      body.querySelector('.edit-cancel').onclick = rerenderLists;
      body.querySelector('.edit-save').onclick = async function () {
        try {
          var edited = await H.api('/api/messages/' + encodeURIComponent(id),
            { method: 'PATCH', body: { text: textarea.value } });
          if (edited.message) upsertEverywhere(edited.message);
          rerenderLists();
        } catch (err) { H.toast(err.message); }
      };
    }
  };

  H.gotoMessage = async function (msg) {
    if (!msg || !msg.room) return;
    if (String(msg.room).startsWith('dm.')) {
      var otherId = String(msg.room).slice(3).split('.')
        .find(function (id) { return id !== state.me.id; });
      await H.openRoom(msg.room, 'dm', H.userById(otherId));
    } else {
      await H.openRoom(msg.room, 'channel');
    }
    if (!$('messages').querySelector('.msg[data-id="' + CSS.escape(msg.id) + '"]') &&
        msg.ts) {
      try {
        var around = await H.api('/api/messages?room=' + encodeURIComponent(msg.room) +
          '&around=' + encodeURIComponent(msg.ts));
        if (around.messages && around.messages.length) {
          state.messages = H.dedupeMessages(around.messages);
          H.renderMessages();
        }
      } catch (e) {}
    }
    H.jumpToMessage(msg.id);
  };

  H.joinChannel = async function (channelId) {
    try {
      var data = await H.api('/api/channels/' + encodeURIComponent(channelId) + '/join',
        { method: 'POST', body: {} });
      var channel = H.channelById(channelId);
      if (data.channel && channel) {
        Object.assign(channel, H.normalizeChannel(data.channel));
      } else if (channel) {
        channel.joined = true;
        channel.memberCount = (channel.memberCount || 0) + 1;
      }
      H.renderSidebar();
      await H.openRoom(channelId, 'channel');
      H.toast('Joined ' + H.roomName(channelId));
    } catch (err) { H.toast(err.message); }
  };
  H.leaveChannel = async function (channelId) {
    await H.api('/api/channels/' + encodeURIComponent(channelId) + '/leave',
      { method: 'POST', body: {} });
    var channel = H.channelById(channelId);
    if (channel) {
      channel.joined = false;
      channel.memberCount = Math.max(0, (channel.memberCount || 1) - 1);
      if (channel.private) {
        state.channels = state.channels.filter(function (c) { return c.id !== channelId; });
      }
    }
    H.toast('Left channel');
    var next = state.channels.find(function (c) { return H.isJoined(c) && !c.archived; }) ||
      state.channels.find(function (c) { return H.isJoined(c); });
    if (next) await H.openRoom(next.id, 'channel');
    else { H.renderSidebar(); H.renderHeader(); }
  };

  var eventsGen = 0;
  var eventsRetryMs = 1000;
  var eventsOpen = false;
  var eventsConnecting = false;
  var eventsOpenedOnce = false;
  var lastEventAt = 0;
  var reconnectTimer = null;
  var pollTimer = null;
  var pollInFlight = false;
  var seenMessageIds = new Set();
  function noteSeen(id) {
    if (!id) return;
    if (seenMessageIds.size > 2000) seenMessageIds.clear();
    seenMessageIds.add(id);
  }
  // Merge a fetched list into a live list by id. Returns true when
  // anything new or changed arrived, so callers re-render once.
  function mergeMessages(list, fetched) {
    var changed = false;
    (fetched || []).forEach(function (msg) {
      if (!msg || !msg.id) return;
      noteSeen(msg.id);
      var existing = list.find(function (m) { return m.id === msg.id; });
      if (!existing || JSON.stringify(existing) !== JSON.stringify(msg)) {
        changed = true;
      }
      H.upsertMessage(list, msg);
    });
    return changed;
  }
  // Fallback catch-up: re-fetch the open room (and thread) and merge.
  // Runs fast while SSE is down, slow as a safety net while it is up,
  // and once after every SSE reconnect so missed messages appear
  // without a manual refresh.
  function pollCurrentRoom() {
    if (pollInFlight || !state.me || !state.room ||
        state.roomKind === 'view') return Promise.resolve();
    pollInFlight = true;
    var room = state.room;
    var parentId = state.threadParent;
    return H.api('/api/messages?room=' + encodeURIComponent(room))
      .then(function (data) {
        if (!state.me || state.room !== room || state.roomKind === 'view') return;
        var main = (data.messages || []).filter(function (m) {
          return m && !m.parentId;
        });
        if (mergeMessages(state.messages, main)) {
          H.renderMessages(false);
          H.api('/api/read', { method: 'POST', body: { room: room } })
            .catch(function () {});
        }
        if (!parentId || state.threadParent !== parentId) return null;
        return H.api('/api/messages?room=' + encodeURIComponent(room) +
          '&parentId=' + encodeURIComponent(parentId)).then(function (tdata) {
          if (state.threadParent !== parentId) return;
          if (mergeMessages(state.threadMessages, tdata.messages || [])) {
            H.renderThread();
          }
        });
      }).catch(function () {})
      .then(function () { pollInFlight = false; });
  }
  function schedulePoll() {
    clearTimeout(pollTimer);
    if (!state.me) return;
    pollTimer = setTimeout(function () {
      if (!state.me) return;
      if (document.visibilityState === 'visible') {
        // Safety net every 5 seconds, not 30: if a tunnel or proxy
        // buffers the event stream, messages still land fast.
        pollCurrentRoom();
        var silent = eventsOpen && lastEventAt &&
          Date.now() - lastEventAt > 40000;
        if (silent) {
          // Stream looks open but nothing arrives, not even the
          // 15 second ping. Reconnect it; replay plus polling
          // catch up anything missed, rings included.
          lastEventAt = Date.now();
          H.connectEvents();
          if (H.refreshState) H.refreshState();
        } else if (!eventsOpen && H.refreshState) H.refreshState();
      }
      schedulePoll();
    }, 5000);
  }
  var eventsListenersWired = false;
  function wireEventsWakeups() {
    if (eventsListenersWired) return;
    eventsListenersWired = true;
    function wake() {
      if (!state.me) return;
      pollCurrentRoom();
      if (!eventsOpen && !eventsConnecting && !reconnectTimer) {
        eventsRetryMs = 1000;
        H.connectEvents();
      }
    }
    window.addEventListener('online', wake);
    window.addEventListener('focus', wake);
    document.addEventListener('visibilitychange', function () {
      if (document.visibilityState === 'visible') wake();
    });
  }
  H.disconnectEvents = function () {
    eventsGen++;
    eventsOpen = false;
    eventsConnecting = false;
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
    clearTimeout(pollTimer);
    pollTimer = null;
    if (state.events) state.events.close();
    state.events = null;
  };
  H.connectEvents = function () {
    wireEventsWakeups();
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
    if (state.events) state.events.close();
    var gen = ++eventsGen;
    eventsOpen = false;
    eventsConnecting = true;
    var events = new EventSource('/api/events');
    state.events = events;
    schedulePoll();
    events.onopen = function () {
      if (gen !== eventsGen) return;
      eventsOpen = true;
      eventsConnecting = false;
      eventsRetryMs = 1000;
      lastEventAt = Date.now();
      schedulePoll();
      pollCurrentRoom();
      eventsOpenedOnce = true;
    };
    ['ping', 'hello', 'presence', 'message', 'call_signal']
      .forEach(function (name) {
        events.addEventListener(name, function () {
          if (gen === eventsGen) lastEventAt = Date.now();
        });
      });

    function onMessage(message) {
      if (!message || !message.id) return;
      // SSE redelivery and the composer echo must not double-count.
      var duplicate = seenMessageIds.has(message.id) ||
        state.messages.some(function (m) { return m.id === message.id; }) ||
        state.threadMessages.some(function (m) { return m.id === message.id; });
      noteSeen(message.id);
      if (message.parentId) {
        if (state.threadParent === message.parentId) {
          H.upsertMessage(state.threadMessages, message);
          H.renderThread();
        }
        return;
      }
      if (state.roomKind !== 'view' && message.room === state.room) {
        H.upsertMessage(state.messages, message);
        H.renderMessages(message.authorId === state.me.id);
        if (!duplicate) {
          H.api('/api/read', { method: 'POST', body: { room: message.room } })
            .catch(function () {});
        }
      } else if (!duplicate && message.authorId !== state.me.id) {
        var channel = H.channelById(message.room);
        if (channel) {
          channel.unread = (channel.unread || 0) + 1;
          if (H.mentionsMe(message.text)) channel.mentions = (channel.mentions || 0) + 1;
        } else if (String(message.room).startsWith('dm.')) {
          state.dmUnread[message.authorId] = (state.dmUnread[message.authorId] || 0) + 1;
        }
        H.renderSidebar();
      }
    }
    function onUpdate(message) {
      if (!message) return;
      var known = state.messages.some(function (m) { return m.id === message.id; }) ||
        state.threadMessages.some(function (m) { return m.id === message.id; }) ||
        state.viewMessages.some(function (m) { return m.id === message.id; }) ||
        state.pins.some(function (m) { return m.id === message.id; });
      if (known) {
        upsertEverywhere(message);
        rerenderLists();
      } else if (state.roomKind !== 'view' && message.room === state.room && !message.parentId) {
        H.upsertMessage(state.messages, message);
        H.renderMessages();
      }
    }
    function parse(e) {
      try { return JSON.parse(e.data); } catch (err) { return {}; }
    }

    events.addEventListener('message', function (e) { onMessage(parse(e).message); });
    events.addEventListener('message_update', function (e) { onUpdate(parse(e).message); });
    events.addEventListener('poll', function (e) {
      var data = parse(e);
      onUpdate(data.message || data.poll);
    });
    events.addEventListener('channel_created', function (e) {
      var channel = parse(e).channel;
      if (!channel) return;
      if (!H.channelById(channel.id)) {
        state.channels.push(H.normalizeChannel(channel));
        H.renderSidebar();
        H.toast('Channel #' + channel.name + ' created');
      }
    });
    ['channel_updated', 'channel_update', 'channel'].forEach(function (name) {
      events.addEventListener(name, function (e) {
        var channel = parse(e).channel;
        if (channel) {
          var existing = H.channelById(channel.id);
          if (existing) Object.assign(existing, H.normalizeChannel(channel));
          else state.channels.push(H.normalizeChannel(channel));
          H.renderSidebar();
          H.renderHeader();
        } else {
          H.refreshStateSoon();
        }
      });
    });
    events.addEventListener('user_joined', function (e) {
      var user = parse(e).user;
      if (user && !H.userById(user.id)) {
        state.users.push(user);
        H.renderSidebar();
      }
    });
    ['user_updated', 'profile_updated', 'profile'].forEach(function (name) {
      events.addEventListener(name, function (e) {
        var user = parse(e).user || parse(e).me;
        if (!user) { H.refreshStateSoon(); return; }
        var idx = state.users.findIndex(function (u) { return u.id === user.id; });
        if (idx >= 0) state.users[idx] = Object.assign({}, state.users[idx], user);
        else state.users.push(user);
        if (state.me && user.id === state.me.id) {
          var myTheme = state.me.theme;
          state.me = Object.assign({}, state.me, user);
          // Broadcasts to everyone carry no theme; keep ours. A
          // theme sent to this account only applies straight away.
          if (!H.themeValid(state.me.theme)) state.me.theme = myTheme;
          else if (state.me.theme !== document.documentElement.dataset.theme)
            H.applyTheme(state.me.theme, true, false);
        }
        if (state.dmUser && state.dmUser.id === user.id) state.dmUser = H.userById(user.id);
        H.renderSidebar();
        H.renderHeader();
      });
    });
    events.addEventListener('presence', function (e) {
      var payload = parse(e);
      if (payload.userId && payload.presence) {
        var pu = H.userById(payload.userId);
        if (pu) pu.presence = payload.presence;
        if (state.me && payload.userId === state.me.id) state.me.presence = payload.presence;
        H.renderSidebar();
        H.renderHeader();
        return;
      }
      var online = payload.online;
      if (Array.isArray(online)) {
        state.online = new Set(online);
        state.users.forEach(function (u) { u.online = state.online.has(u.id); });
        H.renderSidebar();
        H.renderHeader();
      }
    });
    events.addEventListener('typing', function (e) {
      var data = parse(e);
      if (data.room) {
        var parentId = data.parentId || data.threadId || null;
        state.typing[data.room + '|' + (parentId || '') + '|' + data.userId] = {
          room: data.room, parentId: parentId,
          userId: data.userId, name: data.name, at: Date.now()
        };
        H.renderTyping();
      }
    });
    events.addEventListener('keyword_alert', function (e) {
      var data = parse(e);
      var word = data.keyword || data.word || '';
      var text = (data.message && data.message.text) || data.text || '';
      H.toast('Keyword' + (word ? ' "' + word + '"' : '') + (text ? ': ' + text : ' mentioned'));
    });
    events.addEventListener('call_signal', function (e) {
      if (H.onCallSignal) H.onCallSignal(parse(e));
    });
    ['workspace_updated', 'workspace'].forEach(function (name) {
      events.addEventListener(name, function (e) {
        var ws = parse(e).workspace;
        if (ws) { state.workspace = ws; H.renderSidebar(); }
        else H.refreshStateSoon();
      });
    });
    events.addEventListener('reminder', function (e) {
      var data = parse(e);
      var reminder = data.reminder || data;
      var text = reminder.text || (reminder.message && reminder.message.text) || 'Reminder';
      H.toast('Reminder: ' + text);
      H.api('/api/reminders').then(function (fresh) {
        state.reminders = fresh.reminders || [];
        H.renderSidebar();
        if (state.view === 'reminders') H.renderViewList();
      }).catch(function () {});
    });
    events.addEventListener('read', function (e) {
      var data = parse(e);
      var room = data.room;
      var userId = data.userId || data.readerId || data.by;
      if (room && userId && room === state.room) {
        state.messages.forEach(function (m) {
          if (m.authorId === state.me.id) {
            m.seenBy = m.seenBy || [];
            if (m.seenBy.indexOf(userId) < 0) m.seenBy.push(userId);
          }
        });
        H.renderMessages();
      }
    });
    events.addEventListener('scheduled', function () { H.refreshStateSoon(); });
    // Extras (canvas docs, lists, join requests and the rest) change
    // under open panels. Refresh state, and let any open panel that
    // cares re-read its items.
    ['extra_created', 'extra_updated', 'extra_deleted'].forEach(function (name) {
      events.addEventListener(name, function (e) {
        var item = parse(e).item;
        document.dispatchEvent(new CustomEvent('hacko-extra', {
          detail: { event: name, item: item || null }
        }));
        H.refreshStateSoon();
      });
    });
    events.addEventListener('users_updated', function () {
      H.refreshStateSoon();
    });
    events.addEventListener('org_updated', function (e) {
      var data = parse(e);
      if (data.orgId && !data.org && H.currentOrgId &&
          H.currentOrgId() === data.orgId) {
        H.setCurrentOrg('org_default');
      }
      H.refreshStateSoon();
    });
    events.addEventListener('canvas_updated', function (e) {
      var canvas = parse(e).canvas || {};
      var box = document.querySelector('#canvas-text');
      // Update an open canvas that is not being typed in.
      if (box && document.activeElement !== box &&
          typeof canvas.text === 'string')
        box.value = canvas.text;
      document.dispatchEvent(new CustomEvent('hacko-canvas', {
        detail: { canvas: canvas }
      }));
    });
    events.addEventListener('join_request_approved', function (e) {
      var data = parse(e);
      if (data.channel) {
        var existing = H.channelById(data.channel.id);
        if (existing)
          Object.assign(existing, H.normalizeChannel(data.channel));
        else state.channels.push(H.normalizeChannel(data.channel));
        H.toast('You joined #' + data.channel.name);
      }
      H.refreshStateSoon();
    });
    events.onerror = function () {
      // Manual reconnect with backoff, instead of the browser retrying
      // every few seconds forever. Stops after logout. Fallback
      // polling covers the gap so new messages still render.
      events.close();
      if (gen !== eventsGen || !state.me) return;
      eventsOpen = false;
      eventsConnecting = false;
      pollCurrentRoom();
      schedulePoll();
      var wait = eventsRetryMs + Math.random() * 500;
      eventsRetryMs = Math.min(eventsRetryMs * 2, 30000);
      clearTimeout(reconnectTimer);
      reconnectTimer = setTimeout(function () {
        reconnectTimer = null;
        if (gen === eventsGen && state.me) H.connectEvents();
      }, wait);
    };
  };
})(window.Hacko);
