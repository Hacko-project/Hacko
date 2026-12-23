'use strict';
// Hacko password reset page. The code comes from an admin, the new
// password is picked here by the account owner and sent once.
(function () {
  var form = document.getElementById('reset-form');
  var codeEl = document.getElementById('reset-code');
  var passwordEl = document.getElementById('reset-password');
  var againEl = document.getElementById('reset-password-again');
  var submitEl = document.getElementById('reset-submit');
  var statusEl = document.getElementById('reset-status');

  var params = new URLSearchParams(window.location.search);
  var fromLink = params.get('code') || params.get('token') || '';
  if (fromLink) {
    codeEl.value = fromLink;
    // Keep the code out of the address bar and history after load.
    window.history.replaceState(null, '', '/reset-password');
  }

  function csrfToken() {
    var match = document.cookie.match(/(?:^|;\s*)hacko_csrf=([a-f0-9]{64})/);
    return match ? match[1] : '';
  }
  function ensureCsrf() {
    if (csrfToken()) return Promise.resolve();
    // The home page sets the CSRF cookie the API checks.
    return fetch('/', { headers: { Accept: 'text/html' } })
      .then(function () {});
  }

  form.addEventListener('submit', function (event) {
    event.preventDefault();
    statusEl.textContent = '';
    if (passwordEl.value.length < 8) {
      statusEl.textContent = 'Password must be at least 8 characters.';
      return;
    }
    if (passwordEl.value !== againEl.value) {
      statusEl.textContent = 'Passwords do not match.';
      return;
    }
    submitEl.disabled = true;
    statusEl.textContent = 'Changing password.';
    ensureCsrf().then(function () {
      return fetch('/api/auth/password-reset', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': csrfToken()
        },
        body: JSON.stringify({
          code: codeEl.value.trim(),
          password: passwordEl.value
        })
      });
    }).then(function (res) {
      return res.json().catch(function () { return {}; })
        .then(function (data) { return { status: res.status, data: data }; });
    }).then(function (result) {
      if (result.status === 200) {
        form.hidden = true;
        statusEl.textContent = 'Password changed. ';
        var a = document.createElement('a');
        a.href = '/';
        a.textContent = 'Log in';
        statusEl.appendChild(a);
        return;
      }
      submitEl.disabled = false;
      statusEl.textContent =
        (result.data && result.data.error) || 'Could not change password.';
    }).catch(function () {
      submitEl.disabled = false;
      statusEl.textContent = 'Could not change password. Try again.';
    });
  });
})();
