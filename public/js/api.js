'use strict';
window.Hacko = window.Hacko || {};
(function (H) {
  // Strip one-time tokens from the address bar as soon as this first
  // script runs, before anything can copy, log or refer the URL. The
  // values are kept in memory only for the login/invite code that uses
  // them, and deleted there once read.
  try {
    var params = new URLSearchParams(location.search);
    var magic = params.get('magic') || params.get('magic_token');
    var external = params.get('external');
    if (magic) H.pendingMagic = magic;
    if (external) H.pendingExternal = external;
    if (params.has('magic') || params.has('magic_token') || params.has('external')) {
      params.delete('magic');
      params.delete('magic_token');
      params.delete('external');
      history.replaceState(null, '', location.pathname +
        (params.toString() ? '?' + params.toString() : '') + location.hash);
    }
  } catch (e) {}
  function csrfToken() {
    var match = document.cookie.match(/(?:^|;\s*)hacko_csrf=([a-f0-9]{64})/);
    return match ? match[1] : '';
  }
  H.csrfToken = csrfToken;
  H.api = async function (path, options) {
    var opts = Object.assign({}, options || {});
    var method = (opts.method || 'GET').toUpperCase();
    opts.headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
    if (method !== 'GET' && method !== 'HEAD') {
      // A caller-set token (for example account switching, which uses the
      // other account's token) must not be overwritten with this one.
      var hasCsrf = Object.keys(opts.headers).some(function (key) {
        return key.toLowerCase() === 'x-csrf-token' && !!opts.headers[key];
      });
      if (!hasCsrf) opts.headers['X-CSRF-Token'] = csrfToken();
    }
    // Never serve API reads (messages, /api/me) from the HTTP cache.
    if (method === 'GET' && opts.cache === undefined) opts.cache = 'no-store';
    if (opts.body && typeof opts.body !== 'string') opts.body = JSON.stringify(opts.body);
    var res = await fetch(path, opts);
    var data = {};
    try { data = await res.json(); } catch (e) { data = {}; }
    if (!res.ok) {
      var err = new Error(data.error ||
        ('Request failed (' + res.status + ').'));
      err.status = res.status;
      throw err;
    }
    return data;
  };
})(window.Hacko);
