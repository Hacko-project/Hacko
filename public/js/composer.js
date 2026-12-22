'use strict';
(function (H) {
  var state = H.state;
  var $ = H.$;
  var esc = H.esc;
  var MAX_FILE = 5 * 1024 * 1024;

  H.sendMessage = async function (text, parentId, attachments) {
    var body = { room: state.room, text: text, parentId: parentId || null };
    if (attachments && attachments.length) body.attachments = attachments;
    if (state.quote && state.quote.id) body.quoteId = state.quote.id;
    var data = await H.api('/api/messages', { method: 'POST', body: body });
    if (data.message) {
      if (parentId) {
        H.upsertMessage(state.threadMessages, data.message);
        H.renderThread();
        H.scrollToBottom($('thread-messages'), true);
      } else {
        H.upsertMessage(state.messages, data.message);
        H.renderMessages(true);
      }
    }
    if (state.quote) {
      state.quote = null;
      if (H.renderQuoteBar) H.renderQuoteBar();
    }
    return data.message;
  };

  H.autoGrow = function (textarea) {
    textarea.style.height = 'auto';
    textarea.style.height = Math.min(textarea.scrollHeight, 160) + 'px';
  };
  function wrapSelection(textarea, before, after) {
    var start = textarea.selectionStart;
    var end = textarea.selectionEnd;
    var selected = textarea.value.slice(start, end) || 'text';
    textarea.value = textarea.value.slice(0, start) + before + selected + after +
      textarea.value.slice(end);
    textarea.focus();
    textarea.setSelectionRange(start + before.length, start + before.length + selected.length);
    textarea.dispatchEvent(new Event('input'));
  }
  H.applyFormat = function (textarea, format) {
    if (format === 'bold') wrapSelection(textarea, '**', '**');
    else if (format === 'italic') wrapSelection(textarea, '*', '*');
    else if (format === 'code') wrapSelection(textarea, '`', '`');
    else if (format === 'link') wrapSelection(textarea, '[', '](https://)');
  };

  H.renderAttachmentChips = function () {
    var box = $('attachment-chips');
    box.classList.toggle('hidden', !state.attachments.length);
    box.innerHTML = state.attachments.map(function (file, idx) {
      return '<span class="attachment-chip">📎 ' + esc(file.name) +
        ' <span>' + esc(H.fileSize(file.size)) + '</span>' +
        '<button type="button" data-remove-attachment="' + idx + '" title="Remove">&times;</button></span>';
    }).join('');
    box.querySelectorAll('[data-remove-attachment]').forEach(function (btn) {
      btn.onclick = function () {
        state.attachments.splice(Number(btn.dataset.removeAttachment), 1);
        H.renderAttachmentChips();
        H.refreshComposer();
      };
    });
  };
  H.refreshComposer = function () {
    var input = $('composer-input');
    $('send-btn').disabled = input.disabled ||
      (!input.value.trim() && !state.attachments.length);
  };

  function readFileBase64(file) {
    return new Promise(function (resolve, reject) {
      var reader = new FileReader();
      reader.onload = function () {
        var result = String(reader.result || '');
        resolve(result.slice(result.indexOf(',') + 1));
      };
      reader.onerror = function () { reject(new Error('Could not read ' + file.name)); };
      reader.readAsDataURL(file);
    });
  }
  H.uploadOne = async function (file) {
    if (file.size > MAX_FILE) throw new Error(file.name + ' is over 5 MB.');
    var dataBase64 = await readFileBase64(file);
    var data = await H.api('/api/upload', {
      method: 'POST',
      body: { name: file.name, type: file.type || 'application/octet-stream', dataBase64: dataBase64 }
    });
    return data.file || null;
  };
  H.uploadFiles = async function (files) {
    for (var i = 0; i < files.length; i++) {
      try {
        var uploaded = await H.uploadOne(files[i]);
        if (uploaded) state.attachments.push(uploaded);
      } catch (err) {
        H.toast(err.message);
      }
    }
    H.renderAttachmentChips();
    H.refreshComposer();
  };

  function parseDuration(text) {
    var match = String(text || '').trim().match(/^(\d+)\s*(m|min|mins|h|hr|hrs|d|day|days)?\b/i);
    if (!match) return null;
    var n = Number(match[1]);
    var unit = (match[2] || 'm').toLowerCase();
    var mult = unit.startsWith('h') ? 3600 : unit.startsWith('d') ? 86400 : 60;
    return { seconds: n * mult, rest: String(text).trim().slice(match[0].length).trim() };
  }

  // Returns true when the text was a slash command (handled or rejected).
  H.runSlashCommand = async function (text) {
    if (!text.startsWith('/')) return false;
    var match = text.match(/^\/([a-z]+)\s*([\s\S]*)$/i);
    if (!match) return false;
    var command = match[1].toLowerCase();
    var rest = match[2].trim();
    var channel = state.roomKind === 'channel' ? H.channelById(state.room) : null;

    if (command === 'me') {
      if (!rest) { H.toast('Write something after /me.'); return true; }
      await H.sendMessage('*' + state.me.displayName + ' ' + rest + '*', null, []);
      return true;
    }
    if (command === 'shrug') {
      await H.sendMessage((rest ? rest + ' ' : '') + '¯\\_(ツ)_/¯', null, []);
      return true;
    }
    if (command === 'help') {
      H.openOverlay('help-modal');
      return true;
    }
    if (command === 'topic') {
      if (!channel) { H.toast('/topic only works in a channel.'); return true; }
      var topicData = await H.api('/api/channels/' + encodeURIComponent(channel.id), {
        method: 'PATCH', body: { topic: rest }
      });
      if (topicData.channel) Object.assign(channel, H.normalizeChannel(topicData.channel));
      else channel.topic = rest;
      H.renderSidebar();
      H.renderHeader();
      H.toast('Topic set');
      return true;
    }
    if (command === 'invite') {
      if (!channel) { H.toast('/invite only works in a channel.'); return true; }
      var username = rest.replace(/^@/, '').trim().toLowerCase();
      var user = state.users.find(function (u) { return u.username === username; });
      if (!user) { H.toast('No person called @' + username + '.'); return true; }
      await H.api('/api/channels/' + encodeURIComponent(channel.id) + '/invite',
        { method: 'POST', body: { userId: user.id } });
      channel.memberCount = (channel.memberCount || 0) + 1;
      H.renderHeader();
      H.toast('Invited ' + user.displayName);
      return true;
    }
    if (command === 'leave') {
      if (!channel) { H.toast('/leave only works in a channel.'); return true; }
      await H.leaveChannel(channel.id);
      return true;
    }
    if (command === 'poll') {
      var pollMatch = rest.match(/^"([^"]+)"\s+([\s\S]+)$/) ||
        rest.match(/^'([^']+)'\s+([\s\S]+)$/);
      if (!pollMatch) {
        H.openPollModal(rest, '');
        return true;
      }
      var options = pollMatch[2].includes(',')
        ? pollMatch[2].split(',').map(function (s) { return s.trim(); }).filter(Boolean)
        : pollMatch[2].split(/\s+/).filter(Boolean);
      if (options.length < 2) {
        H.openPollModal(pollMatch[1], options.join('\n'));
        return true;
      }
      await H.createPoll(pollMatch[1], options);
      return true;
    }
    if (command === 'remind') {
      var parsed = parseDuration(rest);
      if (!parsed) { H.toast('Use /remind 10m or /remind 1h.'); return true; }
      var target = null;
      if (parsed.rest) {
        target = await H.sendMessage(parsed.rest, null, []);
      } else {
        target = state.messages[state.messages.length - 1];
      }
      if (!target) { H.toast('No message to remind you about.'); return true; }
      await H.setReminder(target.id, parsed.seconds);
      return true;
    }
    var custom = (state.customCommands || []).find(function (c) {
      return String(c.name || '').replace(/^\//, '').toLowerCase() === command;
    });
    if (custom && custom.response) {
      await H.sendMessage(String(custom.response) + (rest ? ' ' + rest : ''), null, []);
      return true;
    }
    H.toast('Unknown command /' + command + '. Try /help.');
    return 'unknown';
  };

  H.createPoll = async function (question, options, opts) {
    opts = opts || {};
    var data = await H.api('/api/polls', {
      method: 'POST',
      body: { room: state.room, question: question, options: options,
        anonymous: !!opts.anonymous, multiple: !!opts.multiple }
    });
    if (data.message) {
      H.upsertMessage(state.messages, data.message);
      H.renderMessages(true);
    }
    return data;
  };

  H.wireComposer = function (formId, inputId, sendBtnId, getParentId) {
    var form = $(formId);
    var input = $(inputId);
    var sendBtn = $(sendBtnId);
    var isMain = inputId === 'composer-input';
    var lastTypingSent = 0;
    function refresh() {
      H.autoGrow(input);
      if (isMain) {
        H.refreshComposer();
        var count = $('char-count');
        var len = input.value.length;
        count.textContent = len > 3200 ? len + ' / 4000' : '';
        count.classList.toggle('hidden', len <= 3200);
        count.classList.toggle('near', len > 3800);
      } else {
        sendBtn.disabled = !input.value.trim();
      }
    }
    input.addEventListener('input', function () {
      refresh();
      if (H.draftChanged) {
        H.draftChanged(isMain ? state.room
          : state.room + ':thread:' + (state.threadParent || ''), input.value);
      }
      var now = Date.now();
      if (now - lastTypingSent > 2000 && state.room && input.value.trim()) {
        lastTypingSent = now;
        var typingBody = { room: state.room };
        if (!isMain && state.threadParent) {
          typingBody.parentId = state.threadParent;
          typingBody.threadId = state.threadParent;
        }
        H.api('/api/typing', { method: 'POST', body: typingBody })
          .catch(function () {});
      }
    });
    input.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        form.requestSubmit();
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'b') {
        e.preventDefault();
        H.applyFormat(input, 'bold');
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'i') {
        e.preventDefault();
        H.applyFormat(input, 'italic');
      }
    });
    if (isMain) {
      input.addEventListener('paste', function (e) {
        var files = [];
        var items = (e.clipboardData && e.clipboardData.items) || [];
        for (var i = 0; i < items.length; i++) {
          if (items[i].kind === 'file') {
            var file = items[i].getAsFile();
            if (file) files.push(file);
          }
        }
        if (files.length) {
          e.preventDefault();
          H.uploadFiles(files);
        }
      });
    }
    form.addEventListener('submit', async function (e) {
      e.preventDefault();
      var text = input.value.trim();
      var attachments = isMain ? state.attachments.slice() : [];
      if (!text && !attachments.length) return;
      if (isMain && text.startsWith('/') && !attachments.length) {
        input.value = '';
        refresh();
        try {
          var handled = await H.runSlashCommand(text);
          if (handled === 'unknown') {
            input.value = text;
            refresh();
          } else if (!handled) {
            await H.sendMessage(text, null, []);
          }
        } catch (err) {
          H.toast(err.message);
          input.value = text;
          refresh();
        }
        input.focus();
        return;
      }
      if (!isMain && /^\/(me|shrug)\b/i.test(text)) {
        var parts = text.match(/^\/(me|shrug)\s*([\s\S]*)$/i);
        text = parts[1].toLowerCase() === 'me'
          ? '*' + state.me.displayName + ' ' + parts[2].trim() + '*'
          : (parts[2].trim() ? parts[2].trim() + ' ' : '') + '¯\\_(ツ)_/¯';
      }
      input.value = '';
      if (isMain) {
        state.attachments = [];
        H.renderAttachmentChips();
      }
      refresh();
      try {
        await H.sendMessage(text, getParentId(), attachments.map(function (f) { return f.id; }));
        if (H.clearDraft) {
          H.clearDraft(isMain ? state.room
            : state.room + ':thread:' + (state.threadParent || ''));
        }
      } catch (err) {
        H.toast(err.message);
        input.value = text;
        if (isMain) {
          state.attachments = attachments;
          H.renderAttachmentChips();
        }
        refresh();
      }
      input.focus();
    });
    refresh();
  };

  H.wireComposerExtras = function () {
    $('attach-btn').addEventListener('click', function () { $('file-input').click(); });
    $('file-input').addEventListener('change', function (e) {
      H.uploadFiles(Array.from(e.target.files || []));
      e.target.value = '';
    });
    var box = $('composer-box');
    ['dragenter', 'dragover'].forEach(function (name) {
      box.addEventListener(name, function (e) {
        e.preventDefault();
        box.classList.add('drag-over');
      });
    });
    ['dragleave', 'drop'].forEach(function (name) {
      box.addEventListener(name, function (e) {
        e.preventDefault();
        box.classList.remove('drag-over');
      });
    });
    box.addEventListener('drop', function (e) {
      var files = Array.from((e.dataTransfer && e.dataTransfer.files) || []);
      if (files.length) H.uploadFiles(files);
    });

    $('poll-btn').addEventListener('click', function () { H.openPollModal('', ''); });

    $('schedule-btn').addEventListener('click', function () {
      var row = $('schedule-row');
      row.classList.toggle('hidden');
      if (!row.classList.contains('hidden') && !$('schedule-at').value) {
        var d = new Date(Date.now() + 3600000);
        d.setMinutes(0, 0, 0);
        var pad = function (n) { return String(n).padStart(2, '0'); };
        $('schedule-at').value = d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' +
          pad(d.getDate()) + 'T' + pad(d.getHours()) + ':' + pad(d.getMinutes());
      }
    });
    $('schedule-cancel-btn').addEventListener('click', function () {
      $('schedule-row').classList.add('hidden');
    });
    $('schedule-send-btn').addEventListener('click', async function () {
      var input = $('composer-input');
      var text = input.value.trim();
      var when = $('schedule-at').value;
      if (!text) { H.toast('Write a message first.'); return; }
      if (!when) { H.toast('Pick a time.'); return; }
      var sendAt = new Date(when).getTime();
      if (!sendAt || sendAt <= Date.now()) { H.toast('Pick a time in the future.'); return; }
      try {
        var repeatSec = Number(($('schedule-repeat') || {}).value) || 0;
        var schedBody = { room: state.room, text: text, sendAt: sendAt };
        if (repeatSec) schedBody.repeatSec = repeatSec;
        var data = await H.api('/api/messages', { method: 'POST', body: schedBody });
        if (data.scheduled) state.scheduled.push(data.scheduled);
        input.value = '';
        if (H.clearDraft) H.clearDraft(state.room);
        $('schedule-row').classList.add('hidden');
        H.renderSidebar();
        H.refreshComposer();
        H.autoGrow(input);
        H.toast('Scheduled for ' + H.dateTimeLabel(sendAt));
      } catch (err) { H.toast(err.message); }
    });
  };
})(window.Hacko);
