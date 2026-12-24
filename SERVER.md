# Run Hacko by hand

On a Linux server (VPS). This sets up SQLite, which is the default
and needs no database server. MySQL is further down.

Install the packages, build Hacko, and copy both binaries and the
web files into place:

```
sudo apt update && sudo apt install -y git curl g++ make libssl-dev libsqlite3-0 zlib1g-dev caddy
id hacko || sudo useradd -m hacko
sudo mkdir -p /opt/hacko/data/uploads /opt/hacko/public
git clone https://github.com/Hacko-project/Hacko.git /tmp/hacko
cd /tmp/hacko
make
sudo cp hacko-server hacko-turn /opt/hacko/
sudo cp -r public/. /opt/hacko/public/
sudo cp hacko.service /etc/systemd/system/
```

Before the first start, make the env file. Copy the template and
fill in every value:

```
sudo cp hacko.env.example /opt/hacko/hacko.env
openssl rand -hex 32
sudo nano /opt/hacko/hacko.env
sudo chmod 600 /opt/hacko/hacko.env
sudo chown -R hacko:hacko /opt/hacko
```

Set these in `/opt/hacko/hacko.env` before Hacko ever runs:

- `HACKO_ENCRYPTION_KEY` to the `openssl rand -hex 32` output.
- `TURN_PUBLIC_IP` to the server public IPv4 address, for calls.
- `HACKO_PUBLIC_URL` to `https://your-domain`, no path.

Signup is open by default, no invite needed. Only add
`HACKO_INVITE_ONLY=1` if you want new signups to need an invite
after the first account. An admin can also turn invite only on
in Settings, Admin, Workspace, and that toggle wins over the env
value.

If Hacko has already started once on this database, do not make a
new key. Reuse the value in the existing `hacko.db.key` file next
to the database as `HACKO_ENCRYPTION_KEY`, or leave the key file
where it is. A new key makes the existing encrypted data
unreadable.

Now start Hacko and check it answers on localhost only. Caddy is
the public door, Hacko itself listens on 127.0.0.1:

```
sudo systemctl daemon-reload
sudo systemctl enable --now hacko
curl http://127.0.0.1:3000
sudo journalctl -u hacko -n 50 --no-pager
```

Sign up first, right away, before DNS and Caddy make it public.
The first account is the owner. From your own computer, tunnel in
over SSH and open http://localhost:3000 in your browser:

```
ssh -L 3000:127.0.0.1:3000 you@your-server
```

Create your account there. Signup is open, so anyone who can
reach the server can make an account. If you want it closed, turn
invite only on in Settings, Admin, Workspace, or set
`HACKO_INVITE_ONLY=1` in the env file and restart. Invite links
are made in Settings, Admin, Invite links.

Then open the firewall. If the server is on a cloud host, open the
same ports in the cloud security group too, or the rules below do
nothing:

```
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 3478/udp
sudo ufw allow 3478/tcp
sudo ufw allow 49152:49451/udp
sudo ufw deny 3000/tcp
sudo ufw deny 3306/tcp
sudo ufw enable
sudo ufw status
```

Port 3000 stays closed to the internet, Caddy reaches it on
localhost. Port 3306 stays closed too, MySQL is localhost only.

Last, point your domain DNS at the server, put the domain in the
Caddyfile, and start Caddy:

```
cd /tmp/hacko
nano Caddyfile
sudo cp Caddyfile /etc/caddy/Caddyfile
sudo systemctl enable --now caddy
```

Caddy gets the HTTPS certificate on its own once DNS points at
the server. After Caddy is running, later Caddyfile changes only
need `sudo systemctl reload caddy`. Do not reload before the
first start.

Data is a SQLite file at `/opt/hacko/data/hacko.db` by default, or
in MySQL/MariaDB if you turn that on below. Uploads are in
`/opt/hacko/data/uploads` either way.

Note on env vars: `Environment=` lines inside `hacko.service`
override the same name in `/opt/hacko/hacko.env`. The unit sets
`HOST`, `PORT`, `DATA_FILE`, `UPLOAD_DIR` and `COOKIE_SECURE`, so
changing those in `hacko.env` does nothing. Change them in the
unit, then `sudo systemctl daemon-reload` and restart Hacko.
Everything else goes in `hacko.env`.

Default database filename differs by server: the C++ server uses
`hacko.db`, the Node server uses `data.db`. When switching
between them, set `DATA_FILE` to the same file on both, for
example `DATA_FILE=/opt/hacko/data/hacko.db`, or each one opens
its own empty database. The key file follows the database name
(`hacko.db.key` or `data.db.key`), which is another reason to set
`HACKO_ENCRYPTION_KEY` in the env file instead.

Node versions: the Node server with SQLite, and the
SQLite to MySQL migration script, need Node 22.5 or newer. The
Windows MySQL path below only needs Node 18 or newer, because it
does not use the built in SQLite.

## Encryption key

Usernames, emails, bios, status and message text are encrypted in
the database. The key comes from `HACKO_ENCRYPTION_KEY`, either 64
hex characters or base64 for 32 bytes. Make one with:

```
openssl rand -hex 32
```

Put it in `/opt/hacko/hacko.env` before the first start, with
`TURN_PUBLIC_IP` and `HACKO_PUBLIC_URL`
(see `hacko.env.example` in the repo):

```
HACKO_ENCRYPTION_KEY=paste-the-key-here
TURN_PUBLIC_IP=YOUR_PUBLIC_IP
HACKO_PUBLIC_URL=https://your-domain
# Signup is open by default. Uncomment only for invite only signup:
# HACKO_INVITE_ONLY=1
```

Then `sudo chmod 600 /opt/hacko/hacko.env`. If Hacko already
started once, reuse the existing `hacko.db.key` value. Never
generate a new key for a database that already has data.

If the env var is missing, Hacko makes a key file next to the
database (`hacko.db.key`, mode 600) and warns in the log. That works,
but keep a copy somewhere safe. No key means no data. If the key is
wrong, Hacko refuses to start and leaves the database alone.

Back up the database and the key together. The backup download
in the app gives you the database file only, not the key, and
only for SQLite. On MySQL it returns 501, use mysqldump instead
(see Backups below).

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
`scripts\setup-windows-mysql.bat`. It checks the Node version,
refuses to run while Hacko is already on port 3000, finds
`mysql.exe` by its full path under Program Files, asks for the
MySQL root password on that PC only, creates the `hacko` database
and user, writes `.env`, clones or updates Hacko if needed,
starts the Node server, waits until http://localhost:3000 answers,
then opens it and the SQL viewer at http://localhost:3000/sql.
Sign up first, the first account is the owner. Signup is open
unless an admin turns invite only on in Settings, Admin,
Workspace. The SQL viewer is
owner only. The root password is not saved. Run the same file
again to start Hacko later; it keeps the encryption key, the
database password and any other lines already in `.env`, such as
`TURN_PUBLIC_IP`. Back up `.env` somewhere off the PC. If Windows
Firewall asks, allow Node through it or calls will not connect.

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
is read only and owner only, with no SQL input box. It works on
MySQL and SQLite, on both servers.

To look at the database in a browser with phpMyAdmin instead:

```
docker compose --profile phpmyadmin up -d phpmyadmin mysql
```

Open http://127.0.0.1:8081 and log in with the Hacko database user
and password. It only listens on localhost. Do not expose it to the
internet. Encrypted columns look like random text, that is normal.

### By hand

Install MariaDB and make sure it is running, then make the
database and user:

```
sudo apt update && sudo apt install -y mariadb-server
sudo systemctl enable --now mariadb
sudo systemctl status mariadb
```

MySQL 8 works too, the service is called `mysql` there instead of
`mariadb`. Keep it bound to localhost and keep port 3306 closed
in the firewall and any cloud security group.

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

Restart Hacko with `sudo systemctl restart hacko` and check
`sudo journalctl -u hacko -n 50 --no-pager`. It creates the
tables itself on first start. The schema is also in
`scripts/mysql-schema.sql` if you want to look.

The database connection is not TLS yet. Keep MySQL on localhost or
a private network, do not open port 3306 to the internet.

### Moving from SQLite to MySQL

The migration script needs Node 22.5 or newer. Stop Hacko
first, then:

```
node scripts/migrate-sqlite-to-mysql.js /opt/hacko/data/hacko.db > hacko-mysql.sql
mysql -h 127.0.0.1 -u hacko -p hacko < hacko-mysql.sql
```

Keep the same `HACKO_ENCRYPTION_KEY`, or keep the `hacko.db.key`
file where it is. Then set `HACKO_DB=mysql` and start Hacko.

## Backups

A backup is the database, the encryption key (or `hacko.env`),
and the uploads folder. One without the others is not a restore.

SQLite: the backup download in the app gives the database file
only. For a full copy, stop Hacko first so the WAL is folded in,
or copy `hacko.db`, `hacko.db-wal` and `hacko.db-shm` together
if the WAL files exist. Copying only `hacko.db` while Hacko is
running can miss the newest messages sitting in the WAL.

```
sudo systemctl stop hacko
sudo cp -a /opt/hacko/data /opt/hacko/hacko.env /path/to/backup/
sudo systemctl start hacko
```

MySQL: the backup download in the app returns 501 on MySQL. Use
mysqldump, and back up `hacko.env` and the uploads folder with it:

```
mysqldump -h 127.0.0.1 -u hacko -p hacko > hacko-backup.sql
sudo cp -a /opt/hacko/data/uploads /opt/hacko/hacko.env /path/to/backup/
```

Run backups on a schedule, not by hand when you remember. A daily
cron job or systemd timer that copies the backup off the server
is enough. Test a restore before you trust it: restore into a
spare folder or spare database, start Hacko against it on a
different port, and log in. A backup nobody has restored is a
guess.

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

Sign up as the owner first (see the install steps at the top),
then point your domain DNS at the server and open the firewall:

```
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 3478/udp
sudo ufw allow 3478/tcp
sudo ufw allow 49152:49451/udp
sudo ufw deny 3000/tcp
sudo ufw deny 3306/tcp
```

Open the same ports in any cloud security group. Then put your
domain in the Caddyfile and start Caddy:

```
cd /tmp/hacko
nano Caddyfile
sudo cp Caddyfile /etc/caddy/Caddyfile
sudo systemctl enable --now caddy
```

Caddy gets the certificate on its own once DNS points at the
server. Only reload after Caddy is already running:
`sudo systemctl reload caddy`. Calls, camera, microphone and
screen share need HTTPS. The Caddyfile sets `flush_interval -1`
so live updates (SSE) are not buffered.

## Calls and TURN

Calls use WebRTC. Hacko ships its own STUN and TURN server and
starts it by itself. No outside STUN or TURN service is used, and no
setup is needed. With nothing set, Hacko advertises this machine LAN
address, so calls on this computer and this network get a real relay
and Call check says TURN is on, this network only. The C++ server
starts `hacko-turn`. The Node server runs the same relay in pure
Node (`turn-server.js`), so Windows works with no C++ binary and no
compiler. Group calls are mesh, so they suit small groups, up to 8
people.

TURN allocation control routes through Swarm Shield, same as
API, auth, signaling, uploads, webhooks, SCIM and OAuth abuse:
blocked addresses get a plain TURN 403 and no relay, bad
credentials, allocation quota hits, request floods and relay
floods are reported to Swarm Shield, reputation drops, and
blocks gossip to other servers. Call check shows TURN on with
host and port, plus Swarm Shield on or off. Media relay itself
stays in Hacko TURN for speed, packets do not go through the
Go service. If Swarm Shield is down, TURN fails open on its
own signed in credentials and quotas, never as an open relay.
GitHub Actions has no inbound UDP and the tunnel only carries
HTTP, so TURN there is local to the runner and cannot relay
for outside users over WebRTC. Calls still connect there, and
between different networks anywhere, through the tunnel media
relay: the page opens a WebSocket on the same Hacko origin
(`/api/call/relay`) in parallel with WebRTC as soon as the call
rings or is accepted, so there is no waiting for an ICE timeout.
First path that connects wins for audio and camera. The relay
socket stays open for the whole call, because screen share frames
travel on it: stopping the relay when WebRTC connected left the
receiver with nowhere for a later screen share to land. Audio
(16kHz PCM in 50ms chunks, jitter buffered on playback), camera
(JPEG frames, 4 a second, max 480 wide) and screen share (JPEG
frames, 5 a second, max 1280 wide, quality steps down when frames
run big) travel browser to Hacko to browser, with a presence
frame every second so Connected does not depend on mic frames.
Status shows Connecting through Hacko, then Connected. Both
backends drop stale media for slow receivers instead of queueing
it in front of audio, and one oversize frame drops that frame
only, never the socket. Call sounds (mute, unmute, share, join,
leave, ring) are made in the browser with WebAudio, no sound
files, and can be turned off in the call bar. It is authenticated, room checked, Swarm
Shield blocked addresses are refused, guests are denied, and
per call, per user, frame size and byte rate caps apply. Frames
are relayed in memory only, never recorded or stored. Screen
capture only starts from the browser picker after Share screen
is tapped, and stops on Stop sharing or hang up. Calls and
huddles can be minimised to a small bar so messaging keeps
working during the call. No setup and no outside service.
Quality is lower than WebRTC and it uses Hacko bandwidth for
every person in the call.
For best outside call quality, use a real server with
TURN_PUBLIC_IP and the ports below open.

### Outside users, TURN on the same server

For people outside this network, on a VPS or any server with a
public IPv4 address, set one value in `/opt/hacko/hacko.env`:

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
`hacko-turn`, keep them in the same folder. The Node server uses the
C++ `hacko-turn` when it sits next to `server.js` and a public
address is set, and the built in Node TURN everywhere else, so there
is always a TURN server. `HACKO_TURN_AUTOSTART=0` with no outside
TURN set turns TURN off.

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

Separate TURN server install, on the TURN machine:

```
sudo apt update && sudo apt install -y git curl g++ make libssl-dev libsqlite3-0 zlib1g-dev
id hacko || sudo useradd -m hacko
sudo mkdir -p /opt/hacko
git clone https://github.com/Hacko-project/Hacko.git /tmp/hacko
cd /tmp/hacko
make hacko-turn
sudo cp hacko-turn /opt/hacko/
sudo cp hacko-turn.service /etc/systemd/system/
openssl rand -hex 32
sudo nano /opt/hacko/hacko.env
sudo chmod 600 /opt/hacko/hacko.env
sudo chown -R hacko:hacko /opt/hacko
sudo ufw allow 3478/udp
sudo ufw allow 3478/tcp
sudo ufw allow 49152:49451/udp
sudo systemctl daemon-reload
sudo systemctl enable --now hacko-turn
sudo journalctl -u hacko-turn -n 50 --no-pager
```

Put `TURN_PUBLIC_IP=YOUR_PUBLIC_IP` and
`HACKO_TURN_SECRET=` plus the openssl output in that machine
`hacko.env`. Open the same TURN ports in any cloud security
group. On the Hacko server, put the same `TURN_PUBLIC_IP` and
`HACKO_TURN_SECRET` in its `hacko.env`, add
`HACKO_TURN_AUTOSTART=0`, and restart Hacko.

Caddy only does HTTPS for the web app. It cannot proxy TURN. TURN
ports go direct to `hacko-turn`, see the firewall list above.

### Limits and safety

Both TURN servers speak STUN binding and TURN allocate, refresh, create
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

Hacko still starts its own TURN server on a GitHub Actions runner,
and the boot log says so plainly, but it is local to the runner. The
runner has no inbound UDP and the tunnel in
`scripts/boot-actions.sh` only carries HTTP, so that TURN cannot
relay for outside users and strict network calls may ring and never
connect media there. For outside users TURN must run on a real
server or VPS with a public IP and open UDP ports. Set
`TURN_PUBLIC_IP` and `HACKO_TURN_SECRET` to that outside server and
call config will point at it instead.

## Load test

Settings, Admin, Load test. Admins only. It makes real test
users through the real endpoints: each one signs up, logs in,
joins general, types, sends messages, reacts, sends DMs, holds
a live event stream, and a rotating set joins voice through the
call relay talking with text to speech. Nothing is faked server
side. Test users are named loadtest_ plus the run id, and Clean
up test users deletes them and their messages.

The tester builds by itself. `make` builds it next to the
server and TURN, the Actions boot script builds it, and auto
update rebuilds it. If the binary is still missing when an
admin presses Start, the server builds it once with the fixed
command below, shows Building load test, then starts the run.
No compiler on the server means Start says so plainly instead
of pretending.

    g++ -O2 -std=c++17 -pthread -o tools/hacko-loadtest tools/hacko-loadtest.cpp

Set users, seconds and voice users in the admin panel and
press Start load test. Counts update while it runs: signed up,
logged in, messages, failures, voice frames sent and heard,
errors, message p95 latency, plus the Swarm Shield counts
under the run. The phase is shown plainly: ramp, running,
stopping, stopped, done, building. Over 1000 users asks to
confirm first. Stop ends it cleanly, and a stopped run can
be cleaned up and started again straight away.

By hand, same tester:

    tools/hacko-loadtest --url http://127.0.0.1:3000 --users 100 --duration 60

Options: --ramp signups per second, --msg-rate messages per
user per minute, --voice concurrent voice users (rotated, voice
for everyone at once is not how real calls work), --sse live
streams held open, --status-file, --stop-file, --run-file saves
usernames and passwords with mode 600, --cleanup with
--admin-user deletes a run. Ctrl-C stops cleanly.

Voice uses espeak-ng or espeak text to speech when the server
has it. Without it, a synthetic speech-like voice is made from
the text and the report says so plainly.

Safety: only an admin can start, stop or clean up. The server
makes a random token for each run, gives it to the tester
through its environment, and forgets it when the run ends.
Load test requests skip rate limits only when they come from
the server machine itself and carry that token, so Swarm
Shield does not block our own test and nobody else can use the
exemption. The token is never shown in the page or logs. Every
start, stop and cleanup is in the audit log.

Ramp in steps and read the numbers: 100, then 1000, 5000, then
30000. What a run needs grows with the count. Each test user is
a real account, session and message rows in the database, each
live stream is a held connection, and each voice user sends
about 32 KB/s of audio that the relay fans out to their call
group. Watch server CPU, RAM, database size and the p95
latency in the report at each step. The GitHub Actions tunnel
is for trying Hacko, not load testing: runs there are
temporary and the tunnel is the bottleneck. Run big tests on
the real server, against localhost, like the admin button does.

## Docker

Make a `.env` next to `docker-compose.yml` first. Compose reads
it by itself. `HACKO_ENCRYPTION_KEY` is required, make one with
`openssl rand -hex 32` and use the same one every restart:

```
HACKO_ENCRYPTION_KEY=paste-the-key-here
HACKO_PUBLIC_URL=https://your-domain
COOKIE_SECURE=1
TURN_PUBLIC_IP=YOUR_HOST_LAN_OR_PUBLIC_IP
# Signup is open by default. Uncomment only for invite only signup:
# HACKO_INVITE_ONLY=1
```

`TURN_PUBLIC_IP` is required in Docker for calls. It must be the
host LAN or public IP, never the container IP, callers cannot
reach a container address. Leave `COOKIE_SECURE` out for plain
http on localhost, browsers drop secure cookies there and login
loops.

```
docker compose up -d
```

Hacko publishes on 127.0.0.1:3000 only, so put Caddy or another
reverse proxy in front for the public. Sign up first, the first
account is the owner, before the proxy makes it public.

With TURN, using the `turn` profile. The turn service builds our
own `hacko-turn` from the Dockerfile `turn` stage and uses host
networking, Linux only, so relay UDP ports are real host ports.
Open 3478 UDP and TCP plus 49152-49451 UDP in the host firewall
and any cloud security group. Set `HACKO_TURN_AUTOSTART=0` so
the hacko service does not start its own TURN and fight the turn
service for port 3478:

```
HACKO_TURN_AUTOSTART=0 \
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
sender built in, and links are never listed or logged, only their
hashes are stored, so a requested link cannot be read back. Code
login shows a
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

## Updates

### Auto update, no server reset

When main updates, the server updates itself. A timer checks
every 5 minutes. If there is a new commit it pulls fast forward
only, rebuilds the C++ server, TURN and Swarm Shield, restarts
Hacko, and checks it answers on localhost. If the build or the
check fails it goes back to the previous commit and binaries and
restarts again. Data, `hacko.env`, keys and uploads are untracked
files and are never touched. If tracked files on the server have
local changes it stops and logs why instead of overwriting.

This needs `/opt/hacko` to be the git checkout itself, with
`data/` and `hacko.env` inside it. If your install copied
binaries into `/opt/hacko` from a clone elsewhere, move `data/`
and `hacko.env` aside, clone into `/opt/hacko`, then move them
back before installing the timer.

Install in 3 steps:

```
sudo cp /opt/hacko/hacko-auto-update.service /opt/hacko/hacko-auto-update.timer /etc/systemd/system/
echo 'hacko ALL=(root) NOPASSWD: /usr/bin/systemctl restart hacko, /usr/bin/systemctl restart swarm-shield, /usr/bin/systemctl restart hacko-turn' | sudo tee /etc/sudoers.d/hacko-auto-update
sudo systemctl daemon-reload && sudo systemctl enable --now hacko-auto-update.timer
```

That is it. Check it with
`systemctl list-timers hacko-auto-update.timer` and read update
logs with `journalctl -u hacko-auto-update -n 50 --no-pager`.
Run one check by hand any time with
`sudo -u hacko /opt/hacko/scripts/auto-update.sh`.
If Hacko lives in a different folder, edit `WorkingDirectory`
and `ExecStart` in the service file first. The sudoers line only
lets the `hacko` user restart those three units, nothing else.
If Go is not installed, Swarm Shield keeps its old binary and
Hacko carries on, install Go to keep it current too.

Windows PC (Node server): run
`powershell -ExecutionPolicy Bypass -File scripts\auto-update-windows.ps1`
for one check, or add `-Watch` to keep checking every 5 minutes
in that window. It pulls main, restarts only the Node process
running this Hacko, health checks localhost, and rolls back if
the new version does not answer. No admin needed. `.env`,
database and uploads are untouched.

GitHub Actions tunnel runs are temporary. Auto update cannot
keep a tunnel alive or carry a run past its time limit, and the
tunnel address changes every run. On Actions a fresh run is
still needed for a new version. Auto update is for a real
server and the Windows PC, where Hacko stays up between updates.

### By hand

Back up first (see Backups), then rebuild and copy both binaries
and the web files over:

```
cd /tmp/hacko
git pull
make
sudo systemctl stop hacko
sudo cp hacko-server hacko-turn /opt/hacko/
sudo mkdir -p /opt/hacko/public
sudo cp -r public/. /opt/hacko/public/
sudo chown -R hacko:hacko /opt/hacko
sudo systemctl start hacko
curl http://127.0.0.1:3000
sudo journalctl -u hacko -n 50 --no-pager
```

Copying only `hacko-server` leaves an old `hacko-turn` behind,
and copying only the binaries leaves old web files. If the unit
file changed, copy it to `/etc/systemd/system/` and run
`sudo systemctl daemon-reload` before starting.

## Move to a server

Checklist for moving an existing Hacko to a new server:

- [ ] Back up first, and keep the old server running until the
      new one is checked.
- [ ] Database: for MySQL, `mysqldump` on the old server and
      restore it into MariaDB on the new one. For SQLite, stop
      Hacko and copy the `.db` file plus its `.db.key` file, and
      the `-wal` and `-shm` files if they exist.
- [ ] Uploads folder copied to the new server.
- [ ] Same encryption key. Never generate a new one for existing
      data. If the old setup used a key file, that value goes in
      the new `hacko.env` as `HACKO_ENCRYPTION_KEY`.
- [ ] `hacko.env` on the new server, mode 600, with the key,
      `HACKO_PUBLIC_URL` and the MySQL settings if you use MySQL.
      Signup is open by default, add `HACKO_INVITE_ONLY=1` only
      if you want invite only signup. Remember `Environment=`
      lines in `hacko.service` override `hacko.env`.
- [ ] `DATA_FILE` points at the copied database. Node defaults to
      `data.db`, the C++ server to `hacko.db`, set it when
      switching so both open the same file.
- [ ] `TURN_PUBLIC_IP` set to the new server public IP.
- [ ] Firewall and cloud security group: allow 80 and 443 tcp,
      3478 udp and tcp, 49152:49451 udp. Deny 3000 and 3306.
- [ ] DNS pointed at the new server, Caddyfile domain set,
      `sudo systemctl enable --now caddy`.
- [ ] Decide on signup: open by default, or invite only on in
      Settings, Admin, Workspace before it goes public.
- [ ] First login check: log in as the owner, open a channel,
      check old messages and uploads load, run Call check, and
      look at `sudo journalctl -u hacko -n 50 --no-pager`.
- [ ] Only then turn the old server off. Keep its backup.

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
- Signup is open by default, no invite needed. The first account
  is the owner. Set `HACKO_INVITE_ONLY=1`, or turn invite only on
  in Settings, Admin, Workspace, to require an invite code for new
  signups after the first account. That toggle is saved in SQL and
  wins over the env value after a restart. New passwords need 8+
  characters. Settings, Admin, Invite links makes a link like
  `https://your-address/invite/<code>`. Send the full link: the
  person opens it logged out, the signup form fills the code in,
  and creating the account joins the workspace (and the channel
  and org, for a channel or org invite).
- Orgs: anyone signed in can make an org with the + button in the
  left rail. Open orgs can be joined from the org list with no
  code. The org owner can set the org invite only, rename it, and
  remove people. People join an invite only org with its join code
  or join link, `https://your-address/join/<code>`, copied from the
  org list. Channels made in an org are only visible to org
  members, even public ones. The default org is the workspace
  itself, everyone is in it, and it stays open.
- Keep MySQL on localhost or a private network. Never open 3306.

## Live events at scale (Swarm Shield ideas)

Hacko's live event path uses the ideas from Sami's Swarm Shield
project, written into Hacko's own Node and C++ code:

- Event streams are chunked with no-buffer headers and a padding
  flush, so messages and call rings arrive straight away through
  tunnels and proxies instead of being buffered.
- Targeted events go straight to that person's streams. Presence
  updates are coalesced to one a second, so join and leave storms
  do not fan out per connection.
- Every stream has a backpressure queue with a cap. A slow client
  drops and reconnects with replay catch-up instead of holding
  memory for everyone else.
- Rate limits are token buckets with burst and steady refill, and
  idle buckets expire.
- A call ring is held by the server briefly and redelivered when
  the other person's stream reconnects. Their screen acks the
  popup, so the caller gets a plain not-online or could-not-reach
  message instead of ringing forever.
- The browser watches for a silent event stream and reconnects,
  and polls the open room every 5 seconds as a safety net.

Swarm Shield protection is built into Hacko and always on,
nothing to set up: token bucket rate limits per user, per
address and per route, plus adaptive tightening that
halves then quarters every limit only when many requests
are already being refused. Legit busy traffic alone never
tightens limits, so Hack Club scale does not block itself.
/api/health reports the load level, and Settings, Admin,
Swarm Shield shows the live counts.

The Swarm Shield Go service is in the swarm-shield
folder and runs beside Hacko on port 8080 where Go is
available. Actions builds and starts it automatically, local
to the runner, with a shared secret made for the run. Hacko
reports rate limit abuse to it, its reputation score drops a
step per report, repeat abuse blocks the address, and Hacko
reads the blocked list back every second and refuses
those addresses on every path except /api/health. If it
is down Hacko fails open on its built in limits only:
rate limits and auth stay on. On a
server use scripts/start-swarm-shield.sh or
swarm-shield.service, with the same HACKO_SHIELD_SECRET in
hacko.env for both units. No Grafana, Prometheus, Postgres,
Redis or Docker anywhere. Plain detail in swarm-shield/HACKO.md.
