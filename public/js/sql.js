'use strict';
// Hacko SQL viewer. Read only: lists databases and tables, shows the
// first 50 rows of a table as stored, with credential values
// redacted by the server. Admin session required; the API
// enforces that, this page only renders what it returns.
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
    return fetch(route, { headers: { Accept: 'application/json' } })
      .then(function (res) {
        return res.json().catch(function () { return {}; })
          .then(function (data) { return { status: res.status, data: data }; });
      });
  }
  function fail(result) {
    if (result.status === 401) {
      setStatus('Log in first, then come back here.', '/', 'Log in');
    } else if (result.status === 403) {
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
  function loadTable(db, table) {
    currentTable = table;
    titleEl.textContent = table;
    columnsEl.textContent = 'Loading.';
    gridEl.textContent = '';
    markTables();
    api('/api/admin/sql/table?db=' + encodeURIComponent(db) +
        '&name=' + encodeURIComponent(table)).then(function (result) {
      if (result.status !== 200) { columnsEl.textContent = ''; fail(result); return; }
      var data = result.data;
      titleEl.textContent = data.table + ' (' + data.total + ' rows)';
      columnsEl.textContent = data.columns.map(function (c) {
        return c.name + ' ' + c.type;
      }).join(', ');
      var head = document.createElement('tr');
      data.columns.forEach(function (c) {
        var th = document.createElement('th');
        th.textContent = c.name;
        head.appendChild(th);
      });
      gridEl.appendChild(head);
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
        gridEl.appendChild(tr);
      });
      if (!data.rows.length) columnsEl.textContent += ' No rows yet.';
    }).catch(function () { setStatus('Could not load.'); });
  }
  function markTables() {
    Array.prototype.forEach.call(tablesEl.children, function (b) {
      b.classList.toggle('on', b.dataset.table === currentTable);
    });
    Array.prototype.forEach.call(dbsEl.children, function (b) {
      b.classList.toggle('on', b.dataset.db === currentDb);
    });
  }
  function load(db) {
    setStatus('Loading.');
    api('/api/admin/sql' + (db ? '?db=' + encodeURIComponent(db) : ''))
      .then(function (result) {
        if (result.status !== 200) { fail(result); return; }
        var data = result.data;
        setStatus('');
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
        if (currentTable) loadTable(currentDb, currentTable);
      }).catch(function () { setStatus('Could not load.'); });
  }
  document.getElementById('sql-refresh')
    .addEventListener('click', function () { load(currentDb); });
  load('');
})();
