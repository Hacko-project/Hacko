'use strict';
(function (H) {
  var state = H.state;
  var $ = H.$;
  var esc = H.esc;
  var searchTimer = null;

  H.openSearch = function () {
    H.openOverlay('search-overlay');
    $('search-input').value = '';
    state.searchResults = [];
    $('search-results').innerHTML = '<p class="search-empty">Search messages.</p>';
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
        H.timeLabel(r.ts) + '</div><div class="sr-text">' + esc(r.text) + '</div></div></div>';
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
    input.addEventListener('input', function () {
      clearTimeout(searchTimer);
      var q = input.value.trim();
      if (!q) {
        state.searchResults = [];
        $('search-results').innerHTML = '<p class="search-empty">Search messages.</p>';
        return;
      }
      $('search-results').innerHTML = '<p class="search-empty">Searching...</p>';
      searchTimer = setTimeout(async function () {
        try {
          var data = await H.api('/api/search?q=' + encodeURIComponent(q));
          state.searchResults = data.results || [];
          state.searchIndex = 0;
          H.renderSearchResults();
        } catch (err) {
          $('search-results').innerHTML =
            '<p class="search-empty">' + esc(err.message) + '</p>';
        }
      }, 220);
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
