'use strict';
// Hacko SQL viewer. Read only: lists databases and tables, shows the
// first 50 rows of a table as stored, with credential values
// redacted by the server. Admin session required; the API
// enforces that, this page only renders what it returns.
// Counts and rows re-fetch on their own: every 5 seconds while the
// page is visible, on focus, and from the Refresh button. Fetches
// are no-store so a cached response can never look like stale data.
(function () {
  var statusEl = document.getElementById('sql-status');
  var engineEl = document.getElementById('sql-engine');
  var dbsEl = document.getElementById('sql-databases');
  var tablesEl = document.getElementById('sql-tables');
  var titleEl = document.getElementById('sql-table-title');
  var columnsEl = document.getElementById('sql-columns');
  var gridEl = document.getElementById('sql-grid');
  var currentDb = '';
  var currentTable = '';
  var loadSeq = 0;
  var tableSeq = 0;
  var inFlight = false;
  var refreshQueued = false;
  var stopped = false;

  function setStatus(text, linkHref, linkText) {
    statusEl.textContent = text || '';
    if (linkHref) {
      var a = document.createElement('a');
      a.href = linkHref;
      a.textContent = linkText;
      statusEl.appendChild(document.createTextNode(' '));
      statusEl.appendChild(a);
    }
  }
  function api(route) {
    return fetch(route, {
      cache: 'no-store',
      credentials: 'same-origin',
      headers: { Accept: 'application/json', 'Cache-Control': 'no-cache' }
    }).then(function (res) {
      return res.json().catch(function () { return {}; })
        .then(function (data) { return { status: res.status, data: data }; });
    });
  }
  function fail(result) {
    if (result.status === 401) {
      stopped = true;
      setStatus('Log in first, then come back here.', '/', 'Log in');
    } else if (result.status === 403) {
      stopped = true;
      setStatus('Admins only. Log in with the admin account.', '/', 'Log in');
    } else {
      setStatus((result.data && result.data.error) || 'Could not load.');
    }
  }
  function button(label, count, on, onClick) {
    var b = document.createElement('button');
    b.type = 'button';
    if (on) b.className = 'on';
    var name = document.createElement('span');
    name.textContent = label;
    b.appendChild(name);
    if (count !== null && count !== undefined) {
      var c = document.createElement('span');
      c.className = 'count';
      c.textContent = String(count);
      b.appendChild(c);
    }
    b.addEventListener('click', onClick);
    return b;
  }
  function loadTable(db, table, silent) {
    currentTable = table;
    var seq = ++tableSeq;
    if (!silent) {
      titleEl.textContent = table;
      columnsEl.textContent = 'Loading.';
      gridEl.textContent = '';
    }
    markTables();
    return api('/api/admin/sql/table?db=' + encodeURIComponent(db) +
        '&name=' + encodeURIComponent(table)).then(function (result) {
      // A slower older response must not overwrite a newer table.
      if (seq !== tableSeq || db !== currentDb || table !== currentTable) return;
      if (result.status !== 200) {
        if (!silent) columnsEl.textContent = '';
        fail(result);
        return;
      }
      var data = result.data;
      titleEl.textContent = data.table + ' (' + data.total + ' rows)';
      columnsEl.textContent = data.columns.map(function (c) {
        return c.name + ' ' + c.type;
      }).join(', ');
      var frag = document.createDocumentFragment();
      var head = document.createElement('tr');
      data.columns.forEach(function (c) {
        var th = document.createElement('th');
        th.textContent = c.name;
        head.appendChild(th);
      });
      frag.appendChild(head);
      data.rows.forEach(function (row) {
        var tr = document.createElement('tr');
        row.forEach(function (value) {
          var td = document.createElement('td');
          if (value === null || value === undefined) {
            td.textContent = 'NULL';
            td.className = 'null';
          } else {
            td.textContent = String(value);
          }
          tr.appendChild(td);
        });
        frag.appendChild(tr);
      });
      var wrap = gridEl.parentElement;
      var scrollTop = wrap ? wrap.scrollTop : 0;
      var scrollLeft = wrap ? wrap.scrollLeft : 0;
      gridEl.textContent = '';
      gridEl.appendChild(frag);
      if (wrap && silent) {
        wrap.scrollTop = scrollTop;
        wrap.scrollLeft = scrollLeft;
      }
      if (!data.rows.length) columnsEl.textContent += ' No rows yet.';
    }).catch(function () {
      if (seq === tableSeq && !silent) setStatus('Could not load.');
    });
  }
  function markTables() {
    Array.prototype.forEach.call(tablesEl.children, function (b) {
      b.classList.toggle('on', b.dataset.table === currentTable);
    });
    Array.prototype.forEach.call(dbsEl.children, function (b) {
      b.classList.toggle('on', b.dataset.db === currentDb);
    });
  }
  function load(db, silent) {
    if (inFlight) { refreshQueued = true; return Promise.resolve(); }
    inFlight = true;
    var seq = ++loadSeq;
    if (!silent) setStatus('Loading.');
    return api('/api/admin/sql' + (db ? '?db=' + encodeURIComponent(db) : ''))
      .then(function (result) {
        if (seq !== loadSeq) return null;
        if (result.status !== 200) { fail(result); return null; }
        var data = result.data;
        engineEl.textContent = data.engine + ' - ' + data.database;
        currentDb = data.database;
        dbsEl.textContent = '';
        data.databases.forEach(function (name) {
          var b = button(name, null, name === currentDb, function () {
            currentTable = '';
            load(name);
          });
          b.dataset.db = name;
          dbsEl.appendChild(b);
        });
        tablesEl.textContent = '';
        data.tables.forEach(function (t) {
          var b = button(t.name, t.rows, t.name === currentTable,
            function () { loadTable(currentDb, t.name); });
          b.dataset.table = t.name;
          tablesEl.appendChild(b);
        });
        setStatus('Updated ' + new Date().toLocaleTimeString());
        if (currentTable) return loadTable(currentDb, currentTable, silent);
        return null;
      }).catch(function () {
        if (!silent) setStatus('Could not load.');
      }).then(function () {
        inFlight = false;
        if (refreshQueued && !stopped) {
          refreshQueued = false;
          load(currentDb, true);
        }
      });
  }
  function refresh() {
    if (!stopped && document.visibilityState === 'visible') {
      load(currentDb, true);
    }
  }
  document.getElementById('sql-refresh')
    .addEventListener('click', function () { stopped = false; load(currentDb); });
  setInterval(refresh, 5000);
  document.addEventListener('visibilitychange', refresh);
  window.addEventListener('focus', refresh);
  load('');
})();
