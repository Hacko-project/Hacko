

## Run it

```
make
./hacko-server
```

Open http://localhost:3000 and make an account. First account is owner.
SSO is on by default: Hacko is its own sign in provider, and the
login page shows Sign in with Hacko SSO. Other apps can sign people
in with Hacko too. See SERVER.md.

Needs a C++ compiler, OpenSSL (`libssl-dev`) and SQLite
(`libsqlite3-0`, or `libsqlite3-dev`).

Settings are env vars: `PORT`, `DATA_FILE` (SQLite file, default
`hacko.db`), `UPLOAD_DIR`, `COOKIE_SECURE=1` behind HTTPS, and
`HACKO_ENCRYPTION_KEY` (see SERVER.md). Old JSON data files are
imported into SQLite once, on first start.

The server speaks plain HTTP. Put it behind a reverse proxy for
HTTPS in public. Calls need HTTPS too, browsers block camera and
microphone on plain HTTP except localhost.

Node version also works: `node server.js`. Same idea, SQLite and
encryption included. C++ is the main one.

## Test

```
node test-cpp.js
node test.js
node test-slack.js
node test-real.js
node test-sso.js
node test-call.js
node test-call-start.js
node test-memory.js
node test-memory-node.js
node test-mysql.js
node test-mysql-node.js
```

sami9889

## Database

SQLite by default, zero setup. Set `HACKO_DB=mysql` plus
`HACKO_MYSQL_HOST`, `HACKO_MYSQL_PORT`, `HACKO_MYSQL_USER`,
`HACKO_MYSQL_PASSWORD` and `HACKO_MYSQL_DATABASE` to use MySQL or
MariaDB instead. Both the C++ server and the Node fallback support
it, same tables and encryption either way, no npm packages needed.
On Windows, `scripts\setup-windows-mysql.bat` does the whole setup
and opens http://localhost:3000 plus the SQL viewer. Docker and
phpMyAdmin setup is in SERVER.md.

To see the databases, log in as admin and open
http://localhost:3000/sql. It lists databases and tables with row
counts and shows the first 50 rows of a table as stored, so
encrypted fields look like random text. Password hashes, salts,
token hashes and other credential values are hidden. Read only,
admins only.

# Cool Pics
![alt text](<Screenshot 2026-12-22 103407.png>)
![alt text](<Screenshot 2026-12-22 105729.png>)
**NOTE: Pictures are beta. All things are subject to change.**

