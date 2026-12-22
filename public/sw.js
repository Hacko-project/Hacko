'use strict';
var CACHE = 'hacko-shell-v2';
// Only the login shell is precached. Heavy app files are cached when
// they load after login, so the login screen stays light.
// Bump the version with the links in index.html and app.js.
var SHELL = [
  '/', '/index.html', '/manifest.webmanifest', '/icon.svg',
  '/css/base.css?v=2', '/css/layout.css?v=2', '/css/messages.css?v=2',
  '/css/modals.css?v=2', '/css/panels.css?v=2', '/css/slack.css?v=2',
  '/css/memory.css?v=2',
  '/js/api.js?v=2', '/js/state.js?v=2', '/js/auth.js?v=2', '/js/app.js?v=2'
];

function isStatic(url) {
  return url.origin === self.location.origin &&
    (url.pathname === '/' || url.pathname === '/index.html' ||
     url.pathname === '/manifest.webmanifest' || url.pathname === '/icon.svg' ||
     url.pathname.indexOf('/css/') === 0 || url.pathname.indexOf('/js/') === 0);
}
function isVersioned(url) {
  return (url.pathname.indexOf('/css/') === 0 ||
          url.pathname.indexOf('/js/') === 0) &&
    url.search.indexOf('v=') >= 0;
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
    }).then(function () { return self.clients.claim(); })
  );
});

// Offline message queue in IndexedDB.
function openDb() {
  return new Promise(function (resolve, reject) {
    var req = indexedDB.open('hacko-offline', 1);
    req.onupgradeneeded = function () {
      req.result.createObjectStore('queue', { keyPath: 'id', autoIncrement: true });
    };
    req.onsuccess = function () { resolve(req.result); };
    req.onerror = function () { reject(req.error); };
  });
}
function queueAdd(item) {
  return openDb().then(function (db) {
    return new Promise(function (resolve, reject) {
      var tx = db.transaction('queue', 'readwrite');
      tx.objectStore('queue').add(item);
      tx.oncomplete = function () { db.close(); resolve(); };
      tx.onerror = function () { db.close(); reject(tx.error); };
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
      tx.oncomplete = function () { db.close(); resolve(); };
      tx.onerror = function () { db.close(); reject(tx.error); };
    });
  });
}
function replayQueue() {
  return queueAll().then(function (items) {
    var chain = Promise.resolve(0);
    items.forEach(function (item) {
      chain = chain.then(function (sent) {
        return fetch(item.url, {
          method: 'POST',
          credentials: 'same-origin',
          headers: item.headers || { 'Content-Type': 'application/json' },
          body: item.body
        }).then(function (res) {
          if (res.ok || res.status === 400 || res.status === 403 ||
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
          var headers = {};
          req.headers.forEach(function (value, key) { headers[key] = value; });
          return queueAdd({
            url: req.url, body: body, headers: headers, queuedAt: Date.now()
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
  if (data.type === 'hacko-replay-queue') event.waitUntil(replayQueue());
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
    data: { url: String(data.url || '/'), room: data.room || '' }
  };
  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener('notificationclick', function (event) {
  event.notification.close();
  var target = (event.notification.data && event.notification.data.url) || '/';
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true })
      .then(function (clients) {
        for (var i = 0; i < clients.length; i++) {
          var client = clients[i];
          if (new URL(client.url).origin === self.location.origin) {
            client.postMessage({ type: 'hacko-open', url: target });
            return client.focus();
          }
        }
        return self.clients.openWindow(target);
      })
  );
});
