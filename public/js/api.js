'use strict';
window.Hacko = window.Hacko || {};
(function (H) {
  function csrfToken() {
    var match = document.cookie.match(/(?:^|;\s*)hacko_csrf=([a-f0-9]{64})/);
    return match ? match[1] : '';
  }
  H.csrfToken = csrfToken;
  H.api = async function (path, options) {
    var opts = Object.assign({}, options || {});
    var method = (opts.method || 'GET').toUpperCase();
    opts.headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
    if (method !== 'GET' && method !== 'HEAD') opts.headers['X-CSRF-Token'] = csrfToken();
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
