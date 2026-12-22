# Hacko

Chat app I am building. Channels, DMs, threads, reactions, search,
private channels, uploads, pins, saved, polls, reminders, scheduled
messages, slash commands, webhooks, canvas, tasks, events, bookmarks,
custom emoji, invite links, roles, 2FA, voice notes, and voice/video
calls with screen share.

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
```

sami9889
