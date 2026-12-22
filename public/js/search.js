'use strict';
(function (H) {
  var state = H.state;
  var $ = H.$;
  var esc = H.esc;
  var searchTimer = null;
  var savedSearches = [];

  function filterParams() {
    var params = new URLSearchParams();
    var q = $('search-input').value.trim();
    if (q) params.set('q', q);
    var from = $('search-from').value.trim().replace(/^@/, '');
    if (from) params.set('from', from);
    if ($('search-in').value) params.set('in', $('search-in').value);
    if ($('search-has').value) params.set('has', $('search-has').value);
    if ($('search-after').value) {
      params.set('after', String(new Date($('search-after').value + 'T00:00:00').getTime()));
    }
    if ($('search-before').value) {
      params.set('before', String(new Date($('search-before').value + 'T23:59:59').getTime()));
    }
    return params;
  }
  function hasFilters() {
    return !!($('search-from').value.trim() || $('search-in').value ||
      $('search-has').value || $('search-after').value || $('search-before').value);
  }

  H.runSearch = async function () {
    var q = $('search-input').value.trim();
    if (!q && !hasFilters()) {
      state.searchResults = [];
      $('search-results').innerHTML = '<p class="search-empty">Search messages.</p>';
      return;
    }
    $('search-results').innerHTML = '<p class="search-empty">Searching...</p>';
    try {
      var data = await H.api('/api/search?' + filterParams().toString());
      state.searchResults = data.results || data.messages || [];
      state.searchIndex = 0;
      H.renderSearchResults();
    } catch (err) {
      $('search-results').innerHTML =
        '<p class="search-empty">' + esc(err.message) + '</p>';
    }
  };
  function queueSearch() {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(H.runSearch, 220);
  }

  function renderSaved() {
    var box = $('saved-searches');
    if (!box) return;
    box.innerHTML = savedSearches.map(function (item) {
      var q = typeof item === 'string' ? item : (item.q || item.query || '');
      return '<span class="saved-chip"><button type="button" data-saved-q="' +
        esc(q) + '">' + esc(q) + '</button>' +
        '<button type="button" data-saved-delete="' + esc(q) +
        '" title="Delete saved search">&times;</button></span>';
    }).join('');
    box.querySelectorAll('[data-saved-q]').forEach(function (btn) {
      btn.onclick = function () {
        $('search-input').value = btn.dataset.savedQ;
        H.runSearch();
      };
    });
    box.querySelectorAll('[data-saved-delete]').forEach(function (btn) {
      btn.onclick = async function () {
        try {
          await H.api('/api/saved-searches', { method: 'DELETE',
            body: { q: btn.dataset.savedDelete } });
          savedSearches = savedSearches.filter(function (item) {
            return (typeof item === 'string' ? item : item.q) !== btn.dataset.savedDelete;
          });
          renderSaved();
        } catch (err) { H.toast(err.message); }
      };
    });
  }
  async function loadSaved() {
    try {
      var data = await H.api('/api/saved-searches');
      savedSearches = data.savedSearches || data.searches || data.items || [];
      renderSaved();
    } catch (e) { savedSearches = []; renderSaved(); }
  }

  H.openSearch = function () {
    H.openOverlay('search-overlay');
    $('search-input').value = '';
    ['search-from', 'search-after', 'search-before'].forEach(function (id) {
      $(id).value = '';
    });
    $('search-has').value = '';
    var inSelect = $('search-in');
    inSelect.innerHTML = '<option value="">Anywhere</option>' +
      state.channels.filter(function (c) { return H.isJoined(c); }).map(function (c) {
        return '<option value="' + esc(c.id) + '">#' + esc(c.name) + '</option>';
      }).join('');
    state.searchResults = [];
    $('search-results').innerHTML = '<p class="search-empty">Search messages.</p>';
    loadSaved();
    setTimeout(function () { $('search-input').focus(); }, 30);
  };
  H.renderSearchResults = function () {
    var box = $('search-results');
    if (!state.searchResults.length) {
      box.innerHTML = '<p class="search-empty">No messages found.</p>';
      return;
    }
    box.innerHTML = state.searchResults.map(function (r, i) {
      return '<div class="search-result' + (i === state.searchIndex ? ' selected' : '') +
        '" data-index="' + i + '">' + H.avatarHtml(r.author, true) +
        '<div class="sr-body"><div class="sr-meta"><b>' + esc(r.author) + '</b> in ' +
        esc(r.roomName || H.roomName(r.room)) + ' &middot; ' + H.dayLabel(r.ts) + ' ' +
        H.timeLabel(r.ts) + '</div><div class="sr-text">' +
        esc(r.text || (r.poll && r.poll.question) || 'Attachment') + '</div></div></div>';
    }).join('');
    box.querySelectorAll('.search-result').forEach(function (el) {
      el.onclick = function () {
        H.jumpToSearchResult(state.searchResults[Number(el.dataset.index)]);
      };
    });
  };
  H.jumpToSearchResult = async function (result) {
    if (!result) return;
    H.closeOverlays();
    await H.gotoMessage(result);
  };
  H.wireSearch = function () {
    var input = $('search-input');
    input.addEventListener('input', queueSearch);
    ['search-from', 'search-in', 'search-has', 'search-after', 'search-before']
      .forEach(function (id) {
        $(id).addEventListener('input', queueSearch);
        $(id).addEventListener('change', queueSearch);
      });
    $('search-save-btn').addEventListener('click', async function () {
      var q = input.value.trim();
      if (!q) { H.toast('Write a search first.'); return; }
      try {
        var data = await H.api('/api/saved-searches', { method: 'POST', body: { q: q } });
        if (data.savedSearches || data.searches) {
          savedSearches = data.savedSearches || data.searches;
        } else if (!savedSearches.some(function (i) {
          return (typeof i === 'string' ? i : i.q) === q;
        })) savedSearches.push({ q: q });
        renderSaved();
        H.toast('Search saved');
      } catch (err) { H.toast(err.message); }
    });
    input.addEventListener('keydown', function (e) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        var delta = e.key === 'ArrowDown' ? 1 : -1;
        state.searchIndex = Math.max(0, Math.min(
          state.searchResults.length - 1, state.searchIndex + delta));
        H.renderSearchResults();
      }
      if (e.key === 'Enter') {
        e.preventDefault();
        H.jumpToSearchResult(state.searchResults[state.searchIndex]);
      }
    });
  };
})(window.Hacko);
