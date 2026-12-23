# Run Hacko by hand

On a Linux server:

```
sudo apt install g++ make libssl-dev libsqlite3-0
sudo useradd -m hacko
sudo mkdir -p /opt/hacko/data/uploads
git clone https://github.com/Hacko-project/Hacko.git /tmp/hacko
cd /tmp/hacko
make
sudo cp hacko-server /opt/hacko/
sudo cp -r public /opt/hacko/
sudo cp hacko.service /etc/systemd/system/
sudo chown -R hacko:hacko /opt/hacko
sudo systemctl daemon-reload
sudo systemctl enable --now hacko
curl http://127.0.0.1:3000
```

Data is a SQLite file at `/opt/hacko/data/hacko.db` by default, or
in MySQL/MariaDB if you turn that on below. Uploads are in
`/opt/hacko/data/uploads` either way.

## Encryption key

Usernames, emails, bios, status and message text are encrypted in
the database. The key comes from `HACKO_ENCRYPTION_KEY`, either 64
hex characters or base64 for 32 bytes. Make one with:

```
openssl rand -hex 32
```

Put it in `/opt/hacko/hacko.env`:

```
HACKO_ENCRYPTION_KEY=paste-the-key-here
```

Then `sudo chmod 600 /opt/hacko/hacko.env` and restart Hacko.

If the env var is missing, Hacko makes a key file next to the
database (`hacko.db.key`, mode 600) and warns in the log. That works,
but keep a copy somewhere safe. No key means no data. If the key is
wrong, Hacko refuses to start and leaves the database alone.

Back up the database and the key together. Admin backup download in
the app gives you the database file only, not the key.

The key you set is a master key. It only wraps a random data key that
encrypts the fields. The wrapped data key and a key version sit in
the database meta table. Old databases that encrypted fields straight
with the master key are migrated on first start: a data key is made
and every field is re-encrypted in one transaction.

To rotate the master key, an admin posts a new key to
`POST /api/admin/ekm/rotate` with `{"newMasterKey": "..."}`. The data
key is re-wrapped, the version goes up by one, and the old key no
longer opens the database. If the key came from the env var, set
`HACKO_ENCRYPTION_KEY` to the new key before restart. If it came from
the key file, Hacko updates the file itself. `GET /api/admin/ekm`
shows the version and where the key came from.

## MySQL storage

SQLite is the default and needs no setup. To store everything in
MySQL or MariaDB instead, set `HACKO_DB=mysql`. Both servers support
it: the C++ server and the Node fallback (`node server.js`), with
the same 42 tables, the same encryption and the same blind index, so
either one can open the same database. The Node fallback needs no
npm packages for this. It speaks the MySQL wire protocol itself,
including mysql_native_password and caching_sha2_password login,
and reads a `.env` file next to `server.js` if there is one.

### Windows with MySQL

Install Node 18 or newer and MySQL Server (or MariaDB), make sure
the MySQL service is running, then run
`scripts\setup-windows-mysql.bat`. It finds `mysql.exe` by its full
path under Program Files, asks for the MySQL root password on that
PC only, creates the `hacko` database and user, writes `.env`,
clones or updates Hacko if needed, starts the Node server and opens
http://localhost:3000 and the SQL viewer at http://localhost:3000/sql.
Log in with the admin account first, then the SQL page shows the
databases and tables. The root password is not saved. Run the same
file again to start Hacko later; it keeps the encryption key and
database password already in `.env`.

Hacko talks to MySQL itself, no client library to install. It uses
prepared statements for every value, and usernames, emails and
message text stay encrypted in the rows exactly like SQLite. The
username lookup uses the same hashed blind index column.

### With Docker

Make a `.env` file next to `docker-compose.yml` once, copying
`.env.example`. Docker Compose reads `.env` by itself, so the
commands below then work in any new terminal:

```
HACKO_MYSQL_PASSWORD=pick-a-password
HACKO_MYSQL_ROOT_PASSWORD=pick-a-different-password
HACKO_ENCRYPTION_KEY=paste-the-key-here
```

Generate the encryption key once with `openssl rand -hex 32` and
paste the result into `.env`. Use the same `.env` on every restart.
Do not generate a fresh key for a restart, and never commit `.env`,
it holds your passwords and key. `.env` is in `.gitignore`.

Then start it:

```
docker compose --profile mysql up -d hacko-mysql mysql
```

Hacko runs on http://localhost:3000, data lives in MariaDB in the
`hacko-mysql-data` volume. Back up `.env` somewhere safe. Losing
the encryption key loses the encrypted data.

Hacko has a built in SQL viewer: log in as the owner and open
http://localhost:3000/sql. It lists databases and tables with row
counts and shows columns plus the first 50 rows of a table, values
as stored, so encrypted columns look like random text. Password
hashes, salts, token hashes and other credential values are
replaced with [hidden], so they cannot be read out through it. It
is read only and admins only, with no SQL input box. It works on
MySQL and SQLite, on both servers.

To look at the database in a browser with phpMyAdmin instead:

```
docker compose --profile phpmyadmin up -d phpmyadmin mysql
```

Open http://127.0.0.1:8081 and log in with the Hacko database user
and password. It only listens on localhost. Do not expose it to the
internet. Encrypted columns look like random text, that is normal.

### By hand

Install MariaDB or MySQL 8, then make the database and user:

```
sudo mariadb
CREATE DATABASE hacko CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
CREATE USER 'hacko'@'127.0.0.1' IDENTIFIED BY 'pick-a-password';
GRANT ALL PRIVILEGES ON hacko.* TO 'hacko'@'127.0.0.1';
FLUSH PRIVILEGES;
```

Add this to `/opt/hacko/hacko.env` (mode 600, it holds passwords):

```
HACKO_DB=mysql
HACKO_MYSQL_HOST=127.0.0.1
HACKO_MYSQL_PORT=3306
HACKO_MYSQL_USER=hacko
HACKO_MYSQL_PASSWORD=pick-a-password
HACKO_MYSQL_DATABASE=hacko
HACKO_ENCRYPTION_KEY=paste-the-key-here
```

Restart Hacko. It creates the tables itself on first start. The
schema is also in `scripts/mysql-schema.sql` if you want to look.

The database connection is not TLS yet. Keep MySQL on localhost or
a private network, do not open port 3306 to the internet.

### Moving from SQLite to MySQL

Stop Hacko first, then:

```
node scripts/migrate-sqlite-to-mysql.js /opt/hacko/data/hacko.db > hacko-mysql.sql
mysql -h 127.0.0.1 -u hacko -p hacko < hacko-mysql.sql
```

Keep the same `HACKO_ENCRYPTION_KEY`, or keep the `hacko.db.key`
file where it is. Then set `HACKO_DB=mysql` and start Hacko.

### MySQL backup

The admin backup download only works for SQLite. For MySQL use
mysqldump, and back up the encryption key with it:

```
mysqldump -h 127.0.0.1 -u hacko -p hacko > hacko-backup.sql
```

## Single sign on (SSO)

SSO is on by default. Hacko is its own identity provider, so no
outside account is needed. The login page shows
**Sign in with Hacko SSO** and the full round trip works on a fresh
install with no setup. People can sign in or make an account on the
Hacko SSO page.

On first start Hacko makes an RSA signing key and a built-in client
(`hacko-web`). The private key is encrypted in the database, the
same as other secrets. ID tokens are signed RS256. Provider URLs:

- Discovery: `/.well-known/openid-configuration`
- Authorize: `/oauth/authorize`
- Token: `/oauth/token`
- Keys: `/oauth/jwks`
- User info: `/oauth/userinfo`
- Revoke: `/oauth/revoke`
- Introspect: `/oauth/introspect`
- Sign out: `/oauth/end-session`

The issuer is your public address, worked out from the request.
Behind a proxy or a tunnel, Hacko reads `X-Forwarded-Proto` and
`X-Forwarded-Host` (falling back to the `Host` header), so a
Cloudflare quick tunnel works with no setup. Sign in stays on the
address the browser used, and cookies get the `Secure` flag when
that address is https.

On a real domain, set the public address yourself so tokens keep
the same issuer. It is the origin only, no path:

```
HACKO_PUBLIC_URL=https://chat.example.com
```

A bad value is ignored and Hacko falls back to the request
address. If the public URL is left over from an older tunnel run,
login on the new tunnel address still works, but other apps
should use the current address for discovery.

Forwarded headers are trusted by default, which a tunnel needs.
If people can reach Hacko directly with no proxy in front, turn
that off so clients cannot spoof them:

```
HACKO_TRUST_PROXY=0
```

With trust off, set `HACKO_PUBLIC_URL` and `COOKIE_SECURE=1` when
a proxy in front serves https. `COOKIE_SECURE=1` forces the
`Secure` cookie flag. Do not set it for plain http on a LAN
address, browsers will drop the cookies and login will loop.

Use HTTPS in public. Plain HTTP is fine on localhost for testing.

### Other apps sign in with Hacko

An admin opens **SSO and SCIM** in the app and adds the app under
**Apps that use Hacko SSO**, or uses the API:

```
POST /api/admin/oauth/clients
{"name": "My app",
 "redirectUris": ["https://app.example.com/callback"],
 "scopes": ["openid", "profile", "email", "offline_access"]}
```

The reply has the client ID and a client secret. The secret is
shown once and stored hashed. Redirect URIs must match exactly.
They must be https, or http on localhost. Public apps can skip the
secret, but every app must use authorization code flow with PKCE
S256, state and nonce. Scopes are `openid`, `profile`, `email` and
`offline_access`. People see a consent screen for outside apps.
Codes are single use and expire in 5 minutes. Refresh tokens rotate
on every use, and using an old one again revokes the whole family.
User info returns `sub`, `preferred_username`, `name`, `email` when
the email scope was given, and `picture: null`.

Admins can list, edit and delete clients at
`/api/admin/oauth/clients`, make a new secret with
`POST /api/admin/oauth/clients/<id>/rotate-secret`, and rotate the
signing key with `POST /api/admin/oauth/keys/rotate`. Old keys stay
in `/oauth/jwks` so tokens already issued still check out.

### Use an external provider instead

An admin can switch the login button to an outside OIDC provider in
**SSO and SCIM**, or with the API:

```
PUT /api/admin/oidc
{"mode": "external", "enabled": true,
 "issuer": "https://id.example.com",
 "clientId": "...", "clientSecret": "...", "providerName": "Example"}
```

Register the redirect URL `https://your-domain/api/auth/oidc/callback`
with that provider, using the address people open in the browser.
If that differs from the registered address, set `redirectUri` in
the config to the registered one. Hacko uses the authorization code flow with
PKCE and checks the id token signature (RS256 against the provider
JWKS), issuer, audience, expiry and nonce. The client secret is
encrypted at rest and never returned. Accounts are matched by
provider subject, then by email, then created. There is no SAML.

Switch back with `{"mode": "builtin"}`, or turn the login button
off with `{"mode": "off"}`. Turning it off only hides Hacko login
SSO. Apps already set up against Hacko as a provider keep working
until their client is deleted. Deleting the SSO config returns to
built-in Hacko SSO.

Plain http external issuers are refused.
`HACKO_OIDC_ALLOW_HTTP=1` allows them for local test providers only.

## SCIM provisioning

An admin makes a token with `POST /api/admin/scim/tokens`. The token
is shown once and stored hashed. Point the identity provider at
`/scim/v2` with that token as a bearer token. Users and Groups work
with create, read, replace, patch and delete, `userName eq` and
`displayName eq` filters, and startIndex/count paging. Setting
`active` to false deactivates the account and drops its sessions.
Revoke a token with `DELETE /api/admin/scim/tokens/<id>`.

## Link unfurl

Http and https links unfurl. Private, loopback and link local
addresses are refused, redirects are rechecked, and certificates are
verified. `HACKO_UNFURL_ALLOW_PRIVATE=1` and
`HACKO_UNFURL_ALLOW_INSECURE_TLS=1` exist for local tests only. Do
not set them on a real server.

## HTTPS

Edit Caddyfile, put your domain in, then:

```
sudo cp Caddyfile /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

Caddy gets the certificate on its own. Point your domain DNS at the
server first. Calls, camera, microphone and screen share need HTTPS.

## Calls and TURN

Calls use WebRTC. Hacko ships its own STUN and TURN server,
`hacko-turn`. No outside STUN or TURN service is used. Without TURN
most calls still work, some strict NAT calls will ring and never
connect media. Group calls are mesh, so they suit small groups, up
to 8 people.

### Easiest setup, TURN on the same server

On a VPS or any server with a public IPv4 address, set one value in
`/opt/hacko/hacko.env`:

```
TURN_PUBLIC_IP=YOUR_PUBLIC_IP
```

Restart Hacko. Hacko starts `hacko-turn` itself and makes a shared
secret for that run. Signed in users get Hacko STUN and TURN in
`/api/call/config`, with a time limited credential tied to their
user id. Guests get no relay credential.

Open these ports in the firewall and in any cloud security group:

- `3478` UDP and TCP, where clients talk to TURN
- `49152-49451` UDP, the relay ports. Each allocation takes one.

That is the whole setup. `make` builds both `hacko-server` and
`hacko-turn`, keep them in the same folder. The Node server does the
same auto start when `hacko-turn` sits next to `server.js`.

If the server sits behind NAT, forward the same ports to it and set
`TURN_PUBLIC_IP` to the outside address. The relay address handed to
clients is built from that value, so a wrong one means calls connect
to TURN and then go nowhere.

Optional domain name instead of the IP in call config:

```
HACKO_TURN_URL=turn:your-domain:3478
```

The domain must point at the TURN server. `TURN_PUBLIC_IP` is still
needed so relay addresses are right.

### TURN on a different server

Run this on the TURN server:

```
TURN_PUBLIC_IP=YOUR_PUBLIC_IP scripts/start-turn.sh
```

It builds `hacko-turn` if needed, makes and saves a secret in
`.hacko-turn-secret`, and prints the ports to open. On the Hacko
server put in `hacko.env`:

```
TURN_PUBLIC_IP=YOUR_PUBLIC_IP
HACKO_TURN_SECRET=the-same-secret-as-the-turn-server
HACKO_TURN_AUTOSTART=0
```

Restart Hacko. The secret itself never goes to browsers. Each user
gets `expiry:userid` plus an HMAC credential that lasts one hour
(`HACKO_TURN_TTL` changes that, in seconds).

With systemd, the easy same server setup needs only `hacko.service`
plus `TURN_PUBLIC_IP` in `hacko.env`. `hacko-turn.service` is only
for the separate server setup. Do not run both on the same machine
unless `HACKO_TURN_AUTOSTART=0` is set, or they fight for port 3478.

Caddy only does HTTPS for the web app. It cannot proxy TURN. TURN
ports go direct to `hacko-turn`, see the firewall list above.

### Limits and safety

`hacko-turn` speaks STUN binding and TURN allocate, refresh, create
permission, channel bind, send and data indications and channel
data, over UDP and TCP. It relays IPv4 UDP only. No TURN over TLS,
no IPv6 relay.

Defaults: 300 allocations total, 12 per user, 24 per IP, 600
requests per minute per IP, about 24 Mbit/s and 2000 packets per
second per allocation. Change with `HACKO_TURN_MAX_ALLOCATIONS`,
`HACKO_TURN_MAX_PER_USER`, `HACKO_TURN_MAX_PER_IP`,
`HACKO_TURN_REQUESTS_PER_MINUTE`,
`HACKO_TURN_RELAY_BYTES_PER_SEC` and
`HACKO_TURN_RELAY_PACKETS_PER_SEC`. Relay range is
`HACKO_TURN_RELAY_MIN` and `HACKO_TURN_RELAY_MAX`, port is
`HACKO_TURN_PORT`, realm is `HACKO_TURN_REALM`.

A public TURN will not relay into private or loopback networks.
For a LAN only setup where `TURN_PUBLIC_IP` is a private address,
that is allowed automatically. Force it with
`HACKO_TURN_ALLOW_PRIVATE_PEERS=1` only on a LAN, never on a public
server, or anyone with a credential could probe your network.

One static long term user is still possible with
`HACKO_TURN_USERNAME` and `HACKO_TURN_PASSWORD` in the TURN server
env. Normal Hacko calls do not need it. There is no anonymous mode.
Secrets come from env only, never the command line.

### GitHub Actions limit

TURN cannot work from a GitHub Actions runner. The runner has no
inbound UDP and the tunnel in `scripts/boot-actions.sh` only carries
HTTP, so a TURN server started there will not relay for outside
users. TURN must run on a real server or VPS with a public IP and
open UDP ports. The boot script only puts TURN in call config when
`TURN_PUBLIC_IP` and `HACKO_TURN_SECRET` point at that outside
server.

## Docker

```
docker compose up -d
```

Set `HACKO_ENCRYPTION_KEY` in the compose file or your shell first,
or the generated key file lands in the data volume.

With TURN, using the `turn` profile. The turn service builds our own
`hacko-turn` from the Dockerfile `turn` stage and uses host
networking, Linux only, so relay UDP ports are real host ports. Open
3478 UDP and TCP plus 49152-49451 UDP.

```
HACKO_TURN_SECRET=your-secret \
TURN_PUBLIC_IP=YOUR_PUBLIC_IP \
HACKO_TURN_URL=turn:your-domain:3478 \
docker compose --profile turn up -d
```

sami9889


## Account memory, passkeys, magic links and push

Remember me keeps a session for 90 days instead of 7. Each remembered
account gets its own cookies on that browser, so the login screen can
show recent accounts and switch without a password while that session
is still valid. Forget removes that session. Sign out everywhere
revokes every session for the account. Trusted devices are listed in
the app and can be removed.

Passkeys use WebAuthn ES256. They need HTTPS in public, or localhost.
Magic sign in links last 15 minutes and work once. There is no email
sender built in: the link is written to the server log and listed for
admins in the app under Memory and more, Admin. Code login shows a
short code on the new device; a signed in device approves it under
Approve a login. It is a code and link, no QR image is drawn.

Web Push keys are made on first use and stored encrypted. Push needs
HTTPS and browser permission. The PWA caches only the app shell,
never API replies, and queues messages sent while offline.

Admin password reset for support: Settings, Admin, People, Reset
password, or POST /api/admin/password-reset with a userId or
username. It returns a one time code and a /reset-password link,
shown once. Only the SHA-256 hash of the code is stored, in an
encrypted extras row in SQL (SQLite or MySQL, Node and C++ read
the same row). Codes last one hour, work once, a new code kills
older unused codes, and creating and using codes is rate limited
and audit logged without the code. The person sets their own new
password; every old session for that account is revoked. A
non-owner admin cannot reset another admin or the owner.

Admin sign in policy can require 2FA, cap session days, set password
expiry, approved signup email domains and allowed upload file types.
The owner is exempt from some lockout rules so the workspace cannot
lock itself out. Slack export import takes the parsed export from the
browser import tool. Workspace export is JSON or a zip.

## Security notes

- DMs and private channels are membership checked on read, send,
  react, pin, forward, search, files and call signaling. Curl without
  a session gets 401, a logged in outsider gets 403.
- Workspace export, database backup, SQL viewer, SCIM tokens, OIDC
  config and Slack import are owner only, not any admin. The SQL
  viewer only shows the configured Hacko database, hides credential
  values, is read only, sends no-store headers and reads live rows.
- Magic sign in links are stored as hashes only and are never listed
  or logged. There is no email sender yet, so a requested link cannot
  be read back from the server. Use password reset codes for support.
- Banning revokes sessions, API tokens and live streams at once.
- Set `HACKO_INVITE_ONLY=1` to require an invite code for new
  signups after the first account. New passwords need 8+ characters.
  The owner signs up first, then Settings, Admin, Invite links makes
  a link like `https://your-address/invite/<code>`. Send the full
  link: the person opens it logged out, the signup form fills the
  code in, and creating the account joins the workspace (and the
  channel, for a channel invite). An admin can turn invite only on
  or off in Settings, Admin, Workspace. That toggle is saved in SQL
  and wins over the env value after a restart.
- Keep MySQL on localhost or a private network. Never open 3306.
