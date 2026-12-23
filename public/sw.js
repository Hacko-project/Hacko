'use strict';
var CACHE = 'hacko-shell-v13';
// Only the login shell is precached. Heavy app files are cached when
// they load after login, so the login screen stays light.
// Bump the version with the links in index.html and app.js.
var SHELL = [
  '/', '/index.html', '/manifest.webmanifest', '/icon.svg',
  '/css/base.css?v=4', '/css/themes.css?v=3', '/css/layout.css?v=4', '/css/messages.css?v=3',
  '/css/modals.css?v=3', '/css/panels.css?v=5', '/css/slack.css?v=3',
  '/css/memory.css?v=3',
  '/js/api.js?v=11', '/js/state.js?v=11', '/js/auth.js?v=11', '/js/app.js?v=11'
];

function isStatic(url) {
  return url.origin === self.location.origin &&
    (url.pathname === '/' || url.pathname === '/index.html' ||
     /^\/invite\/[A-Za-z0-9_-]{8,200}\/?$/.test(url.pathname) ||
     url.pathname === '/manifest.webmanifest' || url.pathname === '/icon.svg' ||
     url.pathname.indexOf('/css/') === 0 || url.pathname.indexOf('/js/') === 0);
}
function isVersioned(url) {
  return (url.pathname.indexOf('/css/') === 0 ||
          url.pathname.indexOf('/js/') === 0) &&
    url.search.indexOf('v=') >= 0;
}
// Push/notification targets may only ever be same-origin paths.
function sameOriginPath(value) {
  try {
    var url = new URL(String(value || '/'), self.location.origin);
    return url.origin === self.location.origin
      ? url.pathname + url.search + url.hash : '/';
  } catch (e) { return '/'; }
}

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(CACHE).then(function (cache) {
      return Promise.all(SHELL.map(function (path) {
        return cache.add(path).catch(function () {});
      }));
    }).then(function () { return self.skipWaiting(); })
  );
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(keys.map(function (key) {
        return key === CACHE ? null : caches.delete(key);
      }));
    }).then(function () { return scrubQueue(); })
      .then(function () { return self.clients.claim(); })
  );
});

// Offline message queue in IndexedDB. Items hold only the message body,
// the account id they belong to and when they were queued. Request
// headers and CSRF tokens are never persisted; replay builds fresh
// headers and only sends items bound to the account logged in now.
function openDb() {
  return new Promise(function (resolve, reject) {
    var req = indexedDB.open('hacko-offline', 2);
    req.onupgradeneeded = function () {
      var db = req.result;
      if (!db.objectStoreNames.contains('queue')) {
        db.createObjectStore('queue', { keyPath: 'id', autoIncrement: true });
      }
      if (!db.objectStoreNames.contains('meta')) {
        db.createObjectStore('meta', { keyPath: 'key' });
      }
    };
    req.onsuccess = function () { resolve(req.result); };
    req.onerror = function () { reject(req.error); };
  });
}
function txDone(db, tx, resolve, reject) {
  tx.oncomplete = function () { db.close(); resolve(); };
  tx.onerror = function () { db.close(); reject(tx.error); };
}
function queueAdd(item) {
  return openDb().then(function (db) {
    return new Promise(function (resolve, reject) {
      var tx = db.transaction('queue', 'readwrite');
      tx.objectStore('queue').add(item);
      txDone(db, tx, resolve, reject);
    });
  });
}
function queueAll() {
  return openDb().then(function (db) {
    return new Promise(function (resolve, reject) {
      var req = db.transaction('queue', 'readonly').objectStore('queue').getAll();
      req.onsuccess = function () { db.close(); resolve(req.result || []); };
      req.onerror = function () { db.close(); reject(req.error); };
    });
  });
}
function queueDelete(id) {
  return openDb().then(function (db) {
    return new Promise(function (resolve, reject) {
      var tx = db.transaction('queue', 'readwrite');
      tx.objectStore('queue').delete(id);
      txDone(db, tx, resolve, reject);
    });
  });
}
function metaGet(key) {
  return openDb().then(function (db) {
    return new Promise(function (resolve) {
      var req = db.transaction('meta', 'readonly').objectStore('meta').get(key);
      req.onsuccess = function () {
        db.close();
        resolve(req.result ? req.result.value : '');
      };
      req.onerror = function () { db.close(); resolve(''); };
    });
  }).catch(function () { return ''; });
}
function metaSet(key, value) {
  return openDb().then(function (db) {
    return new Promise(function (resolve, reject) {
      var tx = db.transaction('meta', 'readwrite');
      if (value) tx.objectStore('meta').put({ key: key, value: String(value) });
      else tx.objectStore('meta').delete(key);
      txDone(db, tx, resolve, reject);
    });
  }).catch(function () {});
}
function queueClear() {
  return openDb().then(function (db) {
    return new Promise(function (resolve, reject) {
      var tx = db.transaction(['queue', 'meta'], 'readwrite');
      tx.objectStore('queue').clear();
      tx.objectStore('meta').delete('accountId');
      txDone(db, tx, resolve, reject);
    });
  }).catch(function () {});
}
// Drop legacy items that persisted headers, and items with no account
// binding: neither can be proven to belong to the current login.
function scrubQueue() {
  return queueAll().then(function (items) {
    var chain = Promise.resolve();
    items.forEach(function (item) {
      if (!item.accountId || item.headers) {
        chain = chain.then(function () { return queueDelete(item.id); });
      }
    });
    return chain;
  }).catch(function () {});
}
function currentAccountId() {
  return fetch('/api/me', {
    credentials: 'same-origin', cache: 'no-store',
    headers: { Accept: 'application/json' }
  }).then(function (res) {
    if (!res.ok) return '';
    return res.json().then(function (data) {
      var me = (data && (data.me || data.user)) || data || {};
      return me.id ? String(me.id) : '';
    }).catch(function () { return ''; });
  }).catch(function () { return ''; });
}
function freshCsrf(hint) {
  if (hint && /^[a-f0-9]{64}$/.test(hint)) return Promise.resolve(hint);
  if (self.cookieStore && self.cookieStore.get) {
    return self.cookieStore.get('hacko_csrf').then(function (cookie) {
      var value = cookie && cookie.value;
      return value && /^[a-f0-9]{64}$/.test(value) ? value : '';
    }).catch(function () { return ''; });
  }
  return Promise.resolve('');
}
function replayQueue(csrfHint) {
  return scrubQueue().then(queueAll).then(function (items) {
    if (!items.length) return 0;
    return currentAccountId().then(function (accountId) {
      // Logged out or offline: send nothing. Bound items stay queued
      // for their own account; logout clears them from the page.
      if (!accountId) return 0;
      return freshCsrf(csrfHint).then(function (csrf) {
        var chain = Promise.resolve(0);
        items.forEach(function (item) {
          chain = chain.then(function (sent) {
            if (String(item.accountId) !== accountId) return sent;
            var headers = { 'Content-Type': 'application/json' };
            if (csrf) headers['X-CSRF-Token'] = csrf;
            return fetch('/api/messages', {
              method: 'POST',
              credentials: 'same-origin',
              headers: headers,
              body: item.body
            }).then(function (res) {
              // 401/403 keep the item for a later login or fresh token.
              if (res.ok || res.status === 400 ||
                  res.status === 404 || res.status === 409) {
                return queueDelete(item.id).then(function () {
                  return res.ok ? sent + 1 : sent;
                });
              }
              return sent;
            }).catch(function () { return sent; });
          });
        });
        return chain;
      });
    });
  }).then(function (sent) {
    if (sent > 0) {
      return self.clients.matchAll({ type: 'window' }).then(function (clients) {
        clients.forEach(function (client) {
          client.postMessage({ type: 'hacko-queue-sent', count: sent });
        });
      });
    }
  }).catch(function () {});
}

self.addEventListener('fetch', function (event) {
  var req = event.request;
  var url;
  try { url = new URL(req.url); } catch (e) { return; }

  // Queue message sends while offline. Never cache API or auth traffic.
  if (req.method === 'POST' && url.origin === self.location.origin &&
      url.pathname === '/api/messages') {
    event.respondWith(
      fetch(req.clone()).catch(function () {
        return req.clone().text().then(function (body) {
          return currentAccountId().then(function (accountId) {
            return accountId || metaGet('accountId');
          }).then(function (accountId) {
            return queueAdd({
              url: '/api/messages', body: body,
              accountId: accountId || '', queuedAt: Date.now()
            });
          }).then(function () {
            if (self.registration.sync) {
              self.registration.sync.register('hacko-messages').catch(function () {});
            }
            return new Response(JSON.stringify({ queued: true, offline: true }), {
              status: 202,
              headers: { 'Content-Type': 'application/json' }
            });
          });
        });
      })
    );
    return;
  }

  if (req.method !== 'GET' || !isStatic(url)) return;

  // Versioned js/css: cache first, the version in the URL is the update.
  // Page: network first so a new index is picked up, cache offline.
  event.respondWith(
    caches.open(CACHE).then(function (cache) {
      if (isVersioned(url)) {
        return cache.match(req).then(function (cached) {
          if (cached) return cached;
          return fetch(req).then(function (res) {
            if (res && res.ok) cache.put(req, res.clone()).catch(function () {});
            return res;
          });
        });
      }
      return fetch(req).then(function (res) {
        if (res && res.ok) cache.put(req, res.clone()).catch(function () {});
        return res;
      }).catch(function () {
        return cache.match(req, { ignoreSearch: url.pathname === '/' })
          .then(function (cached) {
            if (cached) return cached;
            if (req.mode === 'navigate') return cache.match('/index.html');
            return new Response('Offline.', { status: 503 });
          });
      });
    })
  );
});

self.addEventListener('sync', function (event) {
  if (event.tag === 'hacko-messages') event.waitUntil(replayQueue());
});

self.addEventListener('message', function (event) {
  var data = event.data || {};
  if (data.type === 'hacko-replay-queue') {
    event.waitUntil(replayQueue(data.csrfToken));
  }
  if (data.type === 'hacko-queue-account' && data.accountId) {
    event.waitUntil(metaSet('accountId', data.accountId));
  }
  if (data.type === 'hacko-clear-queue') event.waitUntil(queueClear());
  if (data.type === 'hacko-skip-waiting') self.skipWaiting();
  if (data.type === 'hacko-queue-count' && event.ports && event.ports[0]) {
    var port = event.ports[0];
    queueAll().then(function (items) {
      port.postMessage({ count: items.length });
    }).catch(function () { port.postMessage({ count: 0 }); });
  }
});

self.addEventListener('push', function (event) {
  var data = {};
  try { data = event.data ? event.data.json() : {}; } catch (e) {
    data = { body: event.data ? event.data.text() : '' };
  }
  var title = String(data.title || 'Hacko');
  var options = {
    body: String(data.body || data.text || 'New message'),
    icon: '/icon.svg',
    badge: '/icon.svg',
    tag: String(data.tag || data.room || 'hacko'),
    data: { url: sameOriginPath(data.url), room: data.room || '' }
  };
  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener('notificationclick', function (event) {
  event.notification.close();
  var target = sameOriginPath(
    event.notification.data && event.notification.data.url);
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true })
      .then(function (clients) {
        for (var i = 0; i < clients.length; i++) {
          var client = clients[i];
          var clientUrl;
          try { clientUrl = new URL(client.url); } catch (e) { continue; }
          if (clientUrl.origin === self.location.origin) {
            client.postMessage({ type: 'hacko-open', url: target });
            return client.focus();
          }
        }
        return self.clients.openWindow(target);
      })
  );
});
