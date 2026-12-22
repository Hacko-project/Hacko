'use strict';
(function (H) {
  var state = H.state;
  var $ = H.$;
  var esc = H.esc;
  var profilePublicItem = null;
  var profileFields = [];
  var profileFieldValues = {};
  var profileFieldsLoaded = false;

  function itemData(item) {
    return item && item.data && typeof item.data === 'object' ? item.data : {};
  }
  async function loadProfileFields(userId, includePrivateFallback) {
    var requests = [
      H.api('/api/extras?kind=custom_profile_field'),
      H.api('/api/extras?kind=profile_public&targetId=' + encodeURIComponent(userId))
    ];
    if (includePrivateFallback) requests.push(H.api('/api/extras?kind=profile_extra'));
    var results = await Promise.all(requests);
    var publicItems = Array.isArray(results[1].items) ? results[1].items : [];
    var publicItem = publicItems.find(function (item) {
      return item.ownerId === userId && item.targetId === userId;
    }) || null;
    var legacyItems = includePrivateFallback && Array.isArray(results[2].items)
      ? results[2].items : [];
    var legacyItem = legacyItems.find(function (item) {
      return item.ownerId === userId;
    });
    return {
      fields: Array.isArray(results[0].items) ? results[0].items : [],
      item: publicItem,
      values: Object.assign({}, itemData(legacyItem), itemData(publicItem))
    };
  }
  function customFieldHtml(fields, values) {
    return fields.map(function (field) {
      var definition = itemData(field);
      var key = 'field_' + field.id;
      return '<label>' + esc(definition.label || 'Profile field') +
        ' <input data-profile-field="' + esc(key) + '" maxlength="120" value="' +
        esc(values[key] || '') + '" placeholder="' + esc(definition.hint || '') + '"></label>';
    }).join('');
  }
  async function refreshProfileFieldEditor() {
    var loaded = await loadProfileFields(state.me.id, true);
    profileFields = loaded.fields;
    profilePublicItem = loaded.item;
    profileFieldValues = loaded.values;
    profileFieldsLoaded = true;
    $('profile-title').value = profileFieldValues.title || '';
    $('profile-custom-fields').innerHTML = customFieldHtml(profileFields, profileFieldValues);
    renderCustomFieldAdmin();
  }
  function renderCustomFieldAdmin() {
    var box = $('profile-custom-management');
    if (!H.isAdmin()) { box.innerHTML = ''; return; }
    box.innerHTML = '<section class="profile-field-admin"><h3>Custom profile fields</h3>' +
      '<p class="modal-sub">Add optional fields for everyone, such as “Cat or dog”.</p>' +
      (profileFields.length ? '<ul class="profile-field-admin-list">' +
        profileFields.map(function (field) {
          var definition = itemData(field);
          return '<li><span><strong>' + esc(definition.label || 'Profile field') +
            '</strong>' + (definition.hint ? '<small>' + esc(definition.hint) + '</small>' : '') +
            '</span><button type="button" class="btn-secondary small-btn" data-profile-field-delete="' +
            esc(field.id) + '">Remove</button></li>';
        }).join('') + '</ul>' : '<p class="panel-note">No custom fields yet.</p>') +
      '<div class="profile-field-admin-form"><label>Field name <input id="profile-field-label" maxlength="40" placeholder="Cat or dog"></label>' +
      '<label>Hint (optional) <input id="profile-field-hint" maxlength="100" placeholder="e.g. Cat, dog, both"></label>' +
      '<button type="button" class="btn-secondary" id="profile-field-add">Add field</button></div></section>';
    var add = box.querySelector('#profile-field-add');
    add.onclick = async function () {
      var label = box.querySelector('#profile-field-label').value.trim();
      if (!label) { H.toast('Enter a field name first.'); return; }
      try {
        await H.api('/api/extras', {
          method: 'POST',
          body: { kind: 'custom_profile_field', data: {
            label: label, hint: box.querySelector('#profile-field-hint').value.trim()
          } }
        });
        await refreshProfileFieldEditor();
      } catch (err) { showProfileError(err); }
    };
    box.querySelectorAll('[data-profile-field-delete]').forEach(function (button) {
      button.onclick = async function () {
        try {
          await H.api('/api/extras/' + encodeURIComponent(button.dataset.profileFieldDelete),
            { method: 'DELETE' });
          await refreshProfileFieldEditor();
        } catch (err) { showProfileError(err); }
      };
    });
  }
  function showProfileError(err) {
    var error = $('profile-error');
    error.textContent = err && err.message ? err.message : String(err);
    error.classList.remove('hidden');
  }
  async function saveProfileFields() {
    var values = Object.assign({}, profileFieldValues, {
      title: $('profile-title').value.trim()
    });
    $('profile-custom-fields').querySelectorAll('[data-profile-field]').forEach(function (input) {
      values[input.dataset.profileField] = input.value.trim();
    });
    if (profilePublicItem) {
      await H.api('/api/extras/' + encodeURIComponent(profilePublicItem.id),
        { method: 'PATCH', body: { data: values } });
    } else {
      var result = await H.api('/api/extras', {
        method: 'POST',
        body: { kind: 'profile_public', targetId: state.me.id, data: values }
      });
      profilePublicItem = result.item || null;
    }
    profileFieldValues = values;
  }
  H.OVERLAYS = ['search-overlay', 'modal', 'dm-modal', 'members-modal',
    'channel-settings-modal', 'forward-modal', 'remind-modal', 'poll-modal',
    'help-modal', 'user-modal', 'profile-modal', 'confirm-modal',
    'panel-modal', 'settings-modal'];

  H.openOverlay = function (id) {
    H.closeOverlays();
    if ($(id)) $(id).classList.remove('hidden');
  };
  H.closeOverlays = function () {
    H.OVERLAYS.forEach(function (id) { if ($(id)) $(id).classList.add('hidden'); });
    H.hideEmojiPicker();
    var menu = document.getElementById('menu-pop');
    if (menu) menu.remove();
  };

  // Emoji picker, shared by composers and message reactions.
  H.buildEmojiPicker = function () {
    var picker = $('emoji-picker');
    var custom = (state.customEmoji || []).filter(function (e) {
      return e && e.name && (e.url || (e.file && e.file.url));
    });
    picker.innerHTML = '<div class="emoji-grid">' +
      H.EMOJIS.map(function (e) {
        return '<button type="button" data-emoji="' + e + '" title="' + e + '">' + e + '</button>';
      }).join('') + '</div>' +
      (custom.length
        ? '<div class="emoji-custom-head">Custom</div><div class="emoji-grid">' +
          custom.map(function (e) {
            var url = e.url || e.file.url;
            return '<button type="button" data-emoji=":' + esc(e.name) +
              ':" title=":' + esc(e.name) + ':"><img src="' + esc(url) +
              '" alt=":' + esc(e.name) + ':"></button>';
          }).join('') + '</div>'
        : '');
    if (!picker.dataset.wired) {
      picker.dataset.wired = '1';
      picker.addEventListener('click', async function (e) {
        var button = e.target.closest('button[data-emoji]');
        if (!button) return;
        var emoji = button.dataset.emoji;
        H.hideEmojiPicker();
        if (state.reactTargetId) {
          var id = state.reactTargetId;
          state.reactTargetId = null;
          await H.reactToMessage(id, emoji);
          return;
        }
        var input = state.emojiTarget;
        if (input) {
          var start = input.selectionStart;
          input.value = input.value.slice(0, start) + emoji + input.value.slice(input.selectionEnd);
          input.focus();
          input.setSelectionRange(start + emoji.length, start + emoji.length);
          input.dispatchEvent(new Event('input'));
        }
      });
    }
  };
  H.showEmojiPicker = function (anchor, targetInput, reactId) {
    var picker = $('emoji-picker');
    state.emojiTarget = targetInput || null;
    state.reactTargetId = reactId || null;
    picker.classList.remove('hidden');
    var rect = anchor.getBoundingClientRect();
    var width = 320;
    picker.style.left = Math.max(10, Math.min(rect.left, window.innerWidth - width - 10)) + 'px';
    picker.style.top = Math.max(10, rect.top - picker.offsetHeight - 8) + 'px';
  };
  H.hideEmojiPicker = function () {
    $('emoji-picker').classList.add('hidden');
    state.reactTargetId = null;
  };

  function peopleItemHtml(user, sub) {
    return H.avatarHtml(user.displayName, true, user, user.id) +
      '<span class="presence-dot ' + H.presenceOf(user) + '"></span>' +
      '<span class="people-text"><span class="people-name">' +
      esc((user.statusEmoji ? user.statusEmoji + ' ' : '') + user.displayName) +
      (user.bot ? ' (bot)' : '') +
      (user.role ? ' (' + esc(user.role) + ')' : user.admin ? ' (admin)' : '') +
      (user.banned ? ' (banned)' : '') + '</span><br><span class="people-status">' +
      esc(sub || user.status || H.presenceLabel(user)) +
      '</span></span>';
  }

  H.renderPeopleList = function () {
    var filter = $('dm-filter').value.trim().toLowerCase();
    var list = $('people-list');
    list.innerHTML = '';
    var people = state.users.filter(function (u) {
      return u.id !== state.me.id &&
        (!filter || u.displayName.toLowerCase().includes(filter) ||
         u.username.toLowerCase().includes(filter));
    });
    if (!people.length) {
      list.innerHTML = '<li class="search-empty">No people found.</li>';
      return;
    }
    people.forEach(function (user) {
      var li = document.createElement('li');
      li.className = 'people-item';
      li.innerHTML = peopleItemHtml(user);
      li.onclick = function (e) {
        if (e.target.closest('[data-user-id]')) return;
        H.closeOverlays();
        H.openRoom(H.dmRoomId(user.id), 'dm', user);
        H.closeSidebarMobile();
      };
      list.appendChild(li);
    });
  };

  H.openCreateChannel = function () {
    $('channel-error').classList.add('hidden');
    $('channel-private').checked = false;
    var box = $('channel-members');
    var others = state.users.filter(function (u) { return u.id !== state.me.id; });
    box.innerHTML = others.length
      ? others.map(function (u) {
          return '<label class="check-row"><input type="checkbox" value="' + esc(u.id) +
            '"> ' + esc(u.displayName) + ' <span class="optional">@' + esc(u.username) +
            '</span></label>';
        }).join('')
      : '<p class="modal-sub">No other people yet.</p>';
    H.openOverlay('modal');
    setTimeout(function () { $('channel-name').focus(); }, 30);
  };

  H.openMembers = async function () {
    var channel = H.channelById(state.room);
    if (!channel) return;
    $('members-title').textContent = 'Members of #' + channel.name;
    $('members-error').classList.add('hidden');
    $('members-list').innerHTML = '<li class="search-empty">Loading...</li>';
    H.openOverlay('members-modal');
    try {
      var data = await H.api('/api/channels/' + encodeURIComponent(channel.id) + '/members');
      state.members = data.members || [];
      channel.members = state.members.map(function (u) { return u.id; });
      channel.memberCount = state.members.length;
      H.renderHeader();
      var list = $('members-list');
      list.innerHTML = '';
      state.members.forEach(function (user) {
        var li = document.createElement('li');
        li.className = 'people-item';
        li.innerHTML = peopleItemHtml(user,
          (channel.createdBy === user.id ? 'Creator - ' : '') +
          (user.status || (H.isOnline(user) ? 'Active now' : H.lastSeenLabel(user) || 'Away')));
        list.appendChild(li);
      });
      var memberIds = state.members.map(function (u) { return u.id; });
      var candidates = state.users.filter(function (u) { return memberIds.indexOf(u.id) < 0; });
      $('invite-row').classList.toggle('hidden', !H.isJoined(channel) || !candidates.length);
      $('invite-select').innerHTML = candidates.map(function (u) {
        return '<option value="' + esc(u.id) + '">' + esc(u.displayName) +
          ' (@' + esc(u.username) + ')</option>';
      }).join('');
    } catch (err) {
      $('members-list').innerHTML = '<li class="search-empty">' + esc(err.message) + '</li>';
    }
  };

  function canManageChannel(channel) {
    return !!(state.me && channel &&
      (state.me.admin || channel.createdBy === state.me.id));
  }
  H.canManageChannel = canManageChannel;

  H.openChannelSettings = async function () {
    var channel = H.channelById(state.room);
    if (!channel) return;
    var manage = canManageChannel(channel);
    $('settings-name').value = channel.name;
    $('settings-topic').value = channel.topic || '';
    $('settings-description').value = channel.description || '';
    $('settings-category').value = channel.category || '';
    $('settings-slow').value = channel.slowModeSec || 0;
    $('settings-readonly').checked = !!channel.readOnly;
    ['settings-name', 'settings-topic', 'settings-description',
     'settings-category', 'settings-slow', 'settings-readonly'].forEach(function (id) {
      $(id).disabled = !manage;
    });
    $('settings-save-btn').classList.toggle('hidden', !manage);
    $('settings-archive-btn').classList.toggle('hidden', !manage);
    $('settings-archive-btn').textContent = channel.archived ? 'Unarchive' : 'Archive';
    $('settings-leave-btn').textContent = H.isJoined(channel) ? 'Leave' : 'Join';
    $('settings-meta').textContent =
      (channel.private ? 'Private channel. ' : 'Public channel. ') +
      (channel.memberCount || 0) + ' members.' +
      (manage ? '' : ' Only the creator or an admin can change settings.');
    $('settings-error').classList.add('hidden');
    $('webhook-token-row').classList.add('hidden');
    $('webhook-name').value = '';
    $('webhooks-section').classList.toggle('hidden', !manage);
    H.openOverlay('channel-settings-modal');
    if (manage) H.loadWebhooks(channel.id);
  };

  H.loadWebhooks = async function (channelId) {
    var list = $('webhook-list');
    list.innerHTML = '<li class="search-empty">Loading...</li>';
    try {
      var data = await H.api('/api/channels/' + encodeURIComponent(channelId) + '/webhooks');
      state.webhooks = data.webhooks || [];
      if (!state.webhooks.length) {
        list.innerHTML = '<li class="modal-sub">No webhooks yet.</li>';
        return;
      }
      list.innerHTML = state.webhooks.map(function (hook) {
        return '<li class="list-row"><div class="list-row-main">' +
          '<div class="list-row-title">' + esc(hook.name || 'Webhook') + '</div>' +
          (hook.url ? '<div class="list-row-sub">' + esc(hook.url) + '</div>' : '') +
          '</div><button type="button" class="btn-secondary small-btn" data-delete-webhook="' +
          esc(hook.id) + '">Delete</button></li>';
      }).join('');
      list.querySelectorAll('[data-delete-webhook]').forEach(function (btn) {
        btn.onclick = async function () {
          try {
            await H.api('/api/webhooks/' + encodeURIComponent(btn.dataset.deleteWebhook),
              { method: 'DELETE' });
            H.toast('Webhook deleted');
            H.loadWebhooks(channelId);
          } catch (err) { H.toast(err.message); }
        };
      });
    } catch (err) {
      list.innerHTML = '<li class="search-empty">' + esc(err.message) + '</li>';
    }
  };

  H.openForward = function () {
    var list = $('forward-list');
    var rows = [];
    state.channels.filter(function (c) { return H.isJoined(c) && !c.archived; })
      .forEach(function (c) {
        rows.push({ room: c.id, label: (c.private ? '🔒 ' : '#') + c.name });
      });
    state.users.filter(function (u) { return u.id !== state.me.id; })
      .forEach(function (u) {
        rows.push({ room: H.dmRoomId(u.id), label: u.displayName });
      });
    list.innerHTML = rows.length
      ? rows.map(function (row) {
          return '<li><button type="button" class="forward-row" data-forward-room="' +
            esc(row.room) + '">' + esc(row.label) + '</button></li>';
        }).join('')
      : '<li class="search-empty">Nowhere to forward to.</li>';
    list.querySelectorAll('[data-forward-room]').forEach(function (btn) {
      btn.onclick = async function () {
        try {
          await H.api('/api/messages/' + encodeURIComponent(state.actionMessageId) + '/forward',
            { method: 'POST', body: { room: btn.dataset.forwardRoom } });
          H.closeOverlays();
          H.toast('Forwarded to ' + H.roomName(btn.dataset.forwardRoom));
        } catch (err) { H.toast(err.message); }
      };
    });
    H.openOverlay('forward-modal');
  };

  H.openPollModal = function (question, optionsText) {
    $('poll-question').value = question || '';
    $('poll-options').value = optionsText || '';
    $('poll-error').classList.add('hidden');
    H.openOverlay('poll-modal');
    setTimeout(function () { $('poll-question').focus(); }, 30);
  };

  H.openUserProfile = async function (userId) {
    var user = H.userById(userId);
    if (!user) return;
    state.profileUserId = userId;
    var localTime = '';
    if (user.timezone) {
      try {
        localTime = new Date().toLocaleTimeString(undefined, {
          hour: 'numeric', minute: '2-digit', timeZone: user.timezone
        });
      } catch (e) { localTime = ''; }
    }
    var rows = [];
    if (user.status || user.statusEmoji) {
      rows.push(['Status', ((user.statusEmoji || '') + ' ' + (user.status || '')).trim()]);
    }
    if (user.bio) rows.push(['Bio', user.bio]);
    if (user.pronouns) rows.push(['Pronouns', user.pronouns]);
    if (user.email) rows.push(['Email', user.email]);
    if (user.role) rows.push(['Role', user.role]);
    if (user.banned) rows.push(['Account', 'Banned']);
    if (user.timezone) rows.push(['Timezone', user.timezone + (localTime ? ' - ' + localTime + ' there' : '')]);
    rows.push(['Presence', H.presenceLabel(user)]);
    $('user-profile-body').innerHTML =
    /*avatar*/
      '<div class="user-profile-head"><div class="user-profile-avatar">' +
      H.avatarHtml(user.displayName, false, user) + '</div>' +
      '<div class="user-profile-heading"><div class="user-profile-name">' + esc(user.displayName) + '</div>' +
      '<div class="user-profile-title" id="user-profile-title"></div>' +
      '<div class="people-status">@' + esc(user.username) +
      (user.bot ? ' (bot)' : '') + (user.admin ? ' (admin)' : '') + '</div></div></div>' +
      rows.map(function (row) {
        return '<div class="profile-row"><span>' + esc(row[0]) + '</span><span>' +
          esc(row[1]) + '</span></div>';
      }).join('') +
      /*loadin*/
      '<div id="user-custom-profile-fields"><p class="panel-note">Loading profile fields...</p></div>' +
      H.linkList(user.links).map(function (link) {
        return '<div class="profile-row"><span>Link</span><span><a href="' +
          esc(link.url) + '" target="_blank" rel="noopener noreferrer">' +
          esc(link.label) + '</a></span></div>';
      }).join('') +
      (user.id !== state.me.id
        ? '<div class="modal-actions">' +
          '<button type="button" class="btn-secondary small-btn" id="user-call-btn">Call</button>' +
          '<button type="button" class="btn-secondary small-btn" id="user-video-btn">Video</button>' +
          '<button type="button" class="btn-secondary small-btn" id="user-block-btn">' +
          (state.blockedIds.has(user.id) ? 'Unblock' : 'Block') + '</button>' +
          '<button type="button" class="btn-secondary small-btn" id="user-mute-btn">' +
          (state.mutedUserIds.has(user.id) ? 'Unmute' : 'Mute') + '</button></div>'
        : '');
    $('user-dm-btn').classList.toggle('hidden', user.id === state.me.id);
    H.openOverlay('user-modal');
    var callBtn = $('user-call-btn');
    if (callBtn) callBtn.onclick = function () {
      H.closeOverlays();
      if (H.startCall) H.startCall(user, { video: false });
    };
    var videoBtn = $('user-video-btn');
    if (videoBtn) videoBtn.onclick = function () {
      H.closeOverlays();
      if (H.startCall) H.startCall(user, { video: true });
    };
    var blockBtn = $('user-block-btn');
    if (blockBtn) blockBtn.onclick = async function () {
      var next = !state.blockedIds.has(user.id);
      try {
        await H.api('/api/block', { method: 'POST',
          body: { userId: user.id, blocked: next } });
        if (next) state.blockedIds.add(user.id); else state.blockedIds.delete(user.id);
        H.toast(next ? 'Blocked ' + user.displayName : 'Unblocked ' + user.displayName);
        H.rerenderLists();
        H.openUserProfile(user.id);
      } catch (err) { H.toast(err.message); }
    };
    var muteBtn = $('user-mute-btn');
    if (muteBtn) muteBtn.onclick = async function () {
      var next = !state.mutedUserIds.has(user.id);
      try {
        await H.api('/api/mute-user', { method: 'POST',
          body: { userId: user.id, muted: next } });
        if (next) state.mutedUserIds.add(user.id); else state.mutedUserIds.delete(user.id);
        H.toast(next ? 'Muted ' + user.displayName : 'Unmuted ' + user.displayName);
        H.rerenderLists();
        H.openUserProfile(user.id);
      } catch (err) { H.toast(err.message); }
    };
    /*can't load pfp fields*/
    try {
      var loaded = await loadProfileFields(user.id, user.id === state.me.id);
      if (state.profileUserId !== userId) return;
      var values = loaded.values;
      $('user-profile-title').textContent = values.title || '';
      var detailRows = [];
      if (values.fullName) detailRows.push(['Full name', values.fullName]);
      if (values.location) detailRows.push(['Location', values.location]);
      if (values.pronunciation) detailRows.push(['Pronunciation', values.pronunciation]);
      loaded.fields.forEach(function (field) {
        var key = 'field_' + field.id;
        if (values[key]) detailRows.push([itemData(field).label || 'Profile field', values[key]]);
      });
      $('user-custom-profile-fields').innerHTML = detailRows.map(function (row) {
        return '<div class="profile-row"><span>' + esc(row[0]) + '</span><span>' +
          esc(row[1]) + '</span></div>';
      }).join('');
    } catch (err) {
      if (state.profileUserId === userId) {
        $('user-custom-profile-fields').innerHTML =
          '<p class="panel-error">Could not load profile fields: ' + esc(err.message) + '</p>';
      }
    }
  };

  function renderChoiceRows() {
    $('status-emoji-row').innerHTML = H.STATUS_EMOJIS.map(function (e) {
      return '<button type="button" class="choice-btn' +
        (state.statusEmoji === e ? ' active' : '') + '" data-status-emoji="' + esc(e) +
        '">' + (e || 'None') + '</button>';
    }).join('');
    $('status-emoji-row').querySelectorAll('[data-status-emoji]').forEach(function (btn) {
      btn.onclick = function () {
        state.statusEmoji = btn.dataset.statusEmoji;
        renderChoiceRows();
      };
    });
    $('avatar-colour-row').innerHTML = H.AVATAR_COLORS.map(function (color, idx) {
      return '<button type="button" class="swatch avc' + idx +
        (state.avatarColor === color ? ' active' : '') + '" data-avatar-color="' + color +
        '" title="' + color + '" aria-label="Avatar colour ' + color + '"></button>';
    }).join('');
    $('avatar-colour-row').querySelectorAll('[data-avatar-color]').forEach(function (btn) {
      btn.onclick = function () {
        state.avatarColor = btn.dataset.avatarColor;
        renderChoiceRows();
      };
    });
  }
  H.renderChoiceRows = renderChoiceRows;

  H.openProfile = async function () {
    $('profile-display').value = state.me.displayName;
    $('profile-title').value = '';
    $('profile-status-input').value = state.me.status || '';
    $('profile-bio').value = state.me.bio || '';
    $('profile-email').value = state.me.email || '';
    $('profile-pronouns').value = state.me.pronouns || '';
    $('profile-links').value = H.linkList(state.me.links)
      .map(function (l) { return l.label === l.url ? l.url : l.label + ' ' + l.url; })
      .join('\n');
    $('profile-presence').value = H.presenceOf(state.me) === 'offline'
      ? 'online' : H.presenceOf(state.me);
    state.statusEmoji = state.me.statusEmoji || '';
    state.avatarColor = state.me.avatarColor || '';
    $('profile-dnd').checked = !!state.me.dnd;
    var zones = H.TIMEZONES.slice();
    if (state.me.timezone && zones.indexOf(state.me.timezone) < 0) zones.push(state.me.timezone);
    $('profile-timezone').innerHTML = zones.map(function (zone) {
      return '<option value="' + esc(zone) + '">' + esc(zone || 'Not set') + '</option>';
    }).join('');
    $('profile-timezone').value = state.me.timezone || '';
    renderChoiceRows();
    profilePublicItem = null;
    profileFields = [];
    profileFieldValues = {};
    profileFieldsLoaded = false;
    $('profile-custom-fields').innerHTML = '<p class="panel-note">Loading profile fields...</p>';
    $('profile-custom-management').innerHTML = '';
    $('profile-error').classList.add('hidden');
    H.openOverlay('profile-modal');
    try { await refreshProfileFieldEditor(); }
    catch (err) {
      $('profile-custom-fields').innerHTML =
        '<p class="panel-error">Could not load profile fields: ' + esc(err.message) + '</p>';
      showProfileError(err);
    }
  };

  H.wireModals = function () {
    document.querySelectorAll('[data-close-modal]').forEach(function (el) {
      el.addEventListener('click', H.closeOverlays);
    });
    document.querySelectorAll('.overlay').forEach(function (el) {
      el.addEventListener('click', function (e) {
        if (e.target === el) H.closeOverlays();
      });
    });
    $('members-list').addEventListener('click', function (e) {
      var btn = e.target.closest('[data-user-id]');
      if (btn) H.openUserProfile(btn.dataset.userId);
    });
    $('people-list').addEventListener('click', function (e) {
      var btn = e.target.closest('[data-user-id]');
      if (btn) H.openUserProfile(btn.dataset.userId);
    });
    $('user-dm-btn').addEventListener('click', function () {
      var user = H.userById(state.profileUserId);
      if (!user) return;
      H.closeOverlays();
      H.openRoom(H.dmRoomId(user.id), 'dm', user);
      H.closeSidebarMobile();
    });

    $('channel-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      var memberIds = Array.from(
        $('channel-members').querySelectorAll('input[type="checkbox"]:checked')
      ).map(function (input) { return input.value; });
      try {
        var data = await H.api('/api/channels', {
          method: 'POST',
          body: {
            name: $('channel-name').value,
            topic: $('channel-topic').value,
            category: $('channel-category').value,
            description: $('channel-description').value,
            private: $('channel-private').checked,
            memberIds: memberIds
          }
        });
        var channel = H.normalizeChannel(data.channel);
        channel.joined = true;
        var existing = H.channelById(channel.id);
        if (existing) Object.assign(existing, channel);
        else state.channels.push(channel);
        H.closeOverlays();
        $('channel-name').value = '';
        $('channel-topic').value = '';
        $('channel-category').value = '';
        $('channel-description').value = '';
        await H.openRoom(channel.id, 'channel');
      } catch (err) {
        var el = $('channel-error');
        el.textContent = err.message;
        el.classList.remove('hidden');
      }
    });

    $('invite-btn').addEventListener('click', async function () {
      var userId = $('invite-select').value;
      if (!userId) return;
      try {
        await H.api('/api/channels/' + encodeURIComponent(state.room) + '/invite',
          { method: 'POST', body: { userId: userId } });
        var user = H.userById(userId);
        H.toast('Invited ' + (user ? user.displayName : 'person'));
        H.openMembers();
      } catch (err) {
        var el = $('members-error');
        el.textContent = err.message;
        el.classList.remove('hidden');
      }
    });

    $('channel-settings-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      var channel = H.channelById(state.room);
      if (!channel) return;
      try {
        var patch = {
          name: $('settings-name').value, topic: $('settings-topic').value,
          description: $('settings-description').value,
          category: $('settings-category').value,
          slowModeSec: Math.max(0, Number($('settings-slow').value) || 0),
          readOnly: $('settings-readonly').checked
        };
        var data = await H.api('/api/channels/' + encodeURIComponent(channel.id), {
          method: 'PATCH', body: patch
        });
        if (data.channel) Object.assign(channel, H.normalizeChannel(data.channel));
        else Object.assign(channel, patch, {
          name: patch.name.trim().toLowerCase()
        });
        H.closeOverlays();
        H.renderSidebar();
        H.renderHeader();
        H.toast('Channel saved');
      } catch (err) {
        var el = $('settings-error');
        el.textContent = err.message;
        el.classList.remove('hidden');
      }
    });
    $('settings-archive-btn').addEventListener('click', async function () {
      var channel = H.channelById(state.room);
      if (!channel) return;
      try {
        var data = await H.api('/api/channels/' + encodeURIComponent(channel.id), {
          method: 'PATCH', body: { archived: !channel.archived }
        });
        if (data.channel) Object.assign(channel, H.normalizeChannel(data.channel));
        else channel.archived = !channel.archived;
        H.closeOverlays();
        H.renderSidebar();
        H.renderHeader();
        H.toast(channel.archived ? 'Channel archived' : 'Channel unarchived');
      } catch (err) { H.toast(err.message); }
    });
    $('settings-leave-btn').addEventListener('click', async function () {
      var channel = H.channelById(state.room);
      if (!channel) return;
      H.closeOverlays();
      try {
        if (H.isJoined(channel)) await H.leaveChannel(channel.id);
        else await H.joinChannel(channel.id);
      } catch (err) { H.toast(err.message); }
    });
    $('webhook-create-btn').addEventListener('click', async function () {
      var channel = H.channelById(state.room);
      if (!channel) return;
      var name = $('webhook-name').value.trim() || 'Webhook';
      try {
        var data = await H.api('/api/channels/' + encodeURIComponent(channel.id) + '/webhooks',
          { method: 'POST', body: { name: name } });
        var hook = data.webhook || {};
        var shown = hook.url || hook.token || '';
        if (hook.url && hook.token && !hook.url.includes(hook.token)) {
          shown = hook.url + '  token: ' + hook.token;
        }
        $('webhook-token').value = shown;
        $('webhook-token-row').classList.toggle('hidden', !shown);
        $('webhook-name').value = '';
        H.toast('Webhook created');
        H.loadWebhooks(channel.id);
      } catch (err) { H.toast(err.message); }
    });
    $('webhook-copy-btn').addEventListener('click', function () {
      var input = $('webhook-token');
      input.select();
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(input.value)
          .then(function () { H.toast('Copied'); })
          .catch(function () { H.toast('Select and copy it'); });
      } else {
        H.toast('Select and copy it');
      }
    });

    document.querySelectorAll('[data-remind-seconds], [data-remind-tomorrow]')
      .forEach(function (btn) {
        btn.addEventListener('click', async function () {
          var seconds = btn.dataset.remindTomorrow
            ? H.tomorrowSeconds()
            : Number(btn.dataset.remindSeconds);
          var repeatSec = Number(($('remind-repeat') || {}).value) || 0;
          H.closeOverlays();
          try {
            await H.setReminder(state.actionMessageId, seconds, repeatSec);
          } catch (err) { H.toast(err.message); }
        });
      });

    $('poll-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      var question = $('poll-question').value.trim();
      var options = $('poll-options').value.split('\n')
        .map(function (s) { return s.trim(); }).filter(Boolean);
      if (!question || options.length < 2) {
        var el = $('poll-error');
        el.textContent = 'Add a question and at least two options.';
        el.classList.remove('hidden');
        return;
      }
      try {
        await H.createPoll(question, options, {
          multiple: $('poll-multiple').checked,
          anonymous: $('poll-anonymous').checked
        });
        H.closeOverlays();
      } catch (err) {
        var errorEl = $('poll-error');
        errorEl.textContent = err.message;
        errorEl.classList.remove('hidden');
      }
    });

    $('profile-form').addEventListener('submit', async function (e) {
      e.preventDefault();
      try {
        if (profileFieldsLoaded) await saveProfileFields();
        var data = await H.api('/api/profile', {
          method: 'PATCH',
          body: {
            displayName: $('profile-display').value,
            status: $('profile-status-input').value,
            bio: $('profile-bio').value,
            email: $('profile-email').value.trim(),
            pronouns: $('profile-pronouns').value.trim(),
            links: $('profile-links').value.split('\n')
              .map(function (l) { return l.trim(); }).filter(Boolean),
            presence: $('profile-presence').value,
            timezone: $('profile-timezone').value,
            dnd: $('profile-dnd').checked || $('profile-presence').value === 'dnd',
            statusEmoji: state.statusEmoji,
            avatarColor: state.avatarColor
          }
        });
        if (data.me) {
          state.me = Object.assign({}, state.me, data.me);
          var idx = state.users.findIndex(function (u) { return u.id === state.me.id; });
          if (idx >= 0) state.users[idx] = Object.assign({}, state.users[idx], data.me);
        }
        state.me.presence = $('profile-presence').value;
        H.api('/api/presence', { method: 'POST',
          body: { presence: state.me.presence } }).catch(function () {});
        H.closeOverlays();
        H.renderSidebar();
        H.renderHeader();
        H.toast('Profile saved');
      } catch (err) {
        var el = $('profile-error');
        el.textContent = err.message;
        el.classList.remove('hidden');
      }
    });

    $('confirm-delete').addEventListener('click', async function () {
      var id = state.pendingDeleteId;
      H.closeOverlays();
      if (!id) return;
      try {
        var data = await H.api('/api/messages/' + encodeURIComponent(id), { method: 'DELETE' });
        if (data.message) H.upsertEverywhere(data.message);
        H.rerenderLists();
        H.toast('Message deleted');
      } catch (err) { H.toast(err.message); }
      state.pendingDeleteId = null;
    });
  };
})(window.Hacko);
