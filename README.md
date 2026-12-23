# Hacko

Chat app I am building. Channels, DMs, threads, reactions, search,
private channels, uploads, pins, saved, polls, reminders, scheduled
messages, slash commands, webhooks, canvas, tasks, events, bookmarks,
custom emoji, invite links, roles, 2FA, voice notes, and voice/video
calls with screen share.

Account memory round: remember me for 90 days, recent accounts and
account switcher, add another account, sign out everywhere, trusted
devices, passkey login, magic sign in links, code login approved from
a signed in device, remembered servers, installable PWA with offline
message queue and push. More Slack parity: Connect directory and
shared invites, recap and search answers with citations, local writing
help and translate, workflow builder v2 with conditions, variables,
form and reaction triggers and run history, canvas comments, versions,
sharing and embeds, list fields, views and automations, clip
transcripts, captions, comments and playlists, huddle thread,
recording consent and settings, search v2 tabs and operators,
notification inbox and focus time, profile photo and cover, working
hours, calendar busy, pronunciation, admin analytics CSV, bulk
actions, auth policy, audit stream, app installs, slash directory,
interactive buttons and modals, app home, accessibility tools, Slack
export import and workspace export. Open Memory and more in the app.
Call check in the header shows secure context, mic and camera
permission, devices, signaling, ICE state and the last error, with a
copy button. If the mic is denied or the page is not a secure
context, calls still ring and join with no media and a plain banner.

Slack parity round: huddles, canvas docs, lists with board view,
clips, workflow builder (manual, keyword and schedule triggers),
local thread and channel summaries, activity, later with saved
sections, DMs and unreads views, explore, search history, user
groups, broadcast mention controls, external invites, join requests,
guest accounts, channel managers, shared channels, posting
permissions, retention and file retention, DLP and moderation rules,
analytics, compliance export records, audit filters, SSO, SCIM and
key management config pages, session and password policy, IP
allowlist, outgoing webhooks, bot apps, API tokens, custom profile
fields, org chart, status presets, notification schedules, email
digest, push and desktop notification settings, devices, onboarding
checklist, sidebar sections, templates gallery, message templates,
quick replies, autocomplete, emoji aliases, right click message menu,
file comments, versions and share expiry, call history, device
picker, raise hand and call reactions. Open More tools in the app.

Data is in SQLite (`hacko.db`). Usernames, emails, bios, status and
message text are encrypted in the database with AES-256-GCM. Passwords
are hashed with PBKDF2-HMAC-SHA256, never stored plain. Sessions and
CSRF tokens are hashed at rest. Rate limiting, account lockout,
strict headers.

## Run it

```
make
./hacko-server
```

Open http://localhost:3000 and make an account. Signup is open, no
invite needed. First account is owner. An admin can turn invite
only on later in Settings, Admin, Workspace, or set
`HACKO_INVITE_ONLY=1` before starting.

Orgs: anyone signed in can make an org with the + button in the
left rail. Open orgs can be joined from the org list, no code
needed. An org can be set invite only by its owner, then people
join with its join code or join link (`/join/<code>`, copy it from
the org list). Channels made in an org are only visible to that
org. The default org is the workspace itself and everyone is in
it.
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
encryption included. C++ is the main one. Node with SQLite needs
Node 22.5 or newer. The Windows MySQL setup needs Node 18 or
newer. Default database file is `hacko.db` for the C++ server
and `data.db` for Node, set `DATA_FILE` to the same file when
switching between them.

Calls TURN is built in and on by default, no outside STUN or TURN
service and no setup. Hacko starts its own TURN server and uses this
machine LAN address, so calls on this computer and this network get
a relay. The Node server runs the pure Node TURN in `turn-server.js`,
so Windows works with no C++ binary. For people outside this network,
on a VPS set `TURN_PUBLIC_IP=YOUR_PUBLIC_IP` and open 3478 udp/tcp
and 49152-49451 udp. See SERVER.md, Calls and TURN.

Swarm Shield protection is built in and always on, nothing
to set up. The stripped Go service is in the swarm-shield
folder. See swarm-shield/HACKO.md.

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
node test-sql.js
node test-password-reset.js
node test-turn.js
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

To see the databases, log in as the owner and open
http://localhost:3000/sql. It lists databases and tables with row
counts and shows the first 50 rows of a table as stored, so
encrypted fields look like random text. Password hashes, salts,
token hashes and other credential values are hidden. Read only,
owner only. Sign up first, the first account is the owner.
Signup stays open unless an admin turns invite only on in
Settings, Admin, Workspace.

Lost password support: in Settings, Admin, People, Reset password
makes a one time code and link for that person. It lasts one hour,
only its hash is stored in SQL, and they pick their own new
password at /reset-password. Old sessions are revoked. Nobody
sees the old password or its hash.
