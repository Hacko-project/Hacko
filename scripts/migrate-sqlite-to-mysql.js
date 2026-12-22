#!/usr/bin/env node
// Copy a Hacko SQLite database into MySQL/MariaDB.
//
//   node scripts/migrate-sqlite-to-mysql.js hacko.db > hacko-mysql.sql
//   mysql -h 127.0.0.1 -u hacko -p hacko < hacko-mysql.sql
//
// The output creates the tables if needed and inserts every row.
// Encrypted fields stay encrypted, so keep using the same
// HACKO_ENCRYPTION_KEY (or the same hacko.db.key file) after the move.
// Stop Hacko before copying so the SQLite file is not changing.
// sami9889
const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

const input = process.argv[2];
if (!input) {
  console.error('usage: node scripts/migrate-sqlite-to-mysql.js <hacko.db> > hacko-mysql.sql');
  process.exit(1);
}
if (!fs.existsSync(input)) {
  console.error('no such file: ' + input);
  process.exit(1);
}

const schemaPath = path.join(__dirname, 'mysql-schema.sql');
let schema = fs.readFileSync(schemaPath, 'utf8');
// CREATE INDEX has no IF NOT EXISTS on MySQL. The tables above carry
// the primary keys and unique columns Hacko needs to run, and Hacko
// creates the extra indexes itself on first start, tolerating ones
// that already exist. Drop index statements from the import.
schema = schema.split('\n')
  .filter(line => !/^CREATE (UNIQUE )?INDEX/.test(line)).join('\n');

function escapeValue(value) {
  if (value === null || value === undefined) return 'NULL';
  if (typeof value === 'number' || typeof value === 'bigint') return String(value);
  if (value instanceof Uint8Array) {
    return "X'" + Buffer.from(value).toString('hex') + "'";
  }
  return "'" + String(value)
    .replace(/\\/g, '\\\\')
    .replace(/'/g, "\\'")
    .replace(/\0/g, '\\0')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r')
    .replace(/\x1a/g, '\\Z') + "'";
}

const db = new DatabaseSync(input, { readOnly: true });
const tables = db.prepare(
  "SELECT name FROM sqlite_master WHERE type='table' " +
  "AND name NOT LIKE 'sqlite_%' ORDER BY name").all().map(r => r.name);
if (!tables.includes('users') || !tables.includes('meta')) {
  console.error(input + ' does not look like a Hacko database');
  process.exit(1);
}

const out = [];
out.push('-- Hacko data copied from SQLite by migrate-sqlite-to-mysql.js');
out.push('SET NAMES utf8mb4;');
out.push('SET FOREIGN_KEY_CHECKS=0;');
out.push(schema.trim());
let totalRows = 0;
for (const table of tables) {
  const cols = db.prepare('PRAGMA table_info(' + table + ')').all()
    .map(r => r.name);
  const rows = db.prepare('SELECT * FROM "' + table + '"').all();
  if (!rows.length) continue;
  out.push('DELETE FROM `' + table + '`;');
  const batchSize = 200;
  for (let i = 0; i < rows.length; i += batchSize) {
    const values = rows.slice(i, i + batchSize).map(row =>
      '(' + cols.map(c => escapeValue(row[c])).join(',') + ')');
    out.push('INSERT INTO `' + table + '` (' +
      cols.map(c => '`' + c + '`').join(',') + ') VALUES\n' +
      values.join(',\n') + ';');
  }
  totalRows += rows.length;
}
out.push('SET FOREIGN_KEY_CHECKS=1;');
process.stdout.write(out.join('\n') + '\n');
console.error('copied ' + totalRows + ' rows from ' + tables.length +
  ' tables. Keep the same encryption key, then start Hacko with ' +
  'HACKO_DB=mysql.');
