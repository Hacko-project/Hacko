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

Data is a SQLite file at `/opt/hacko/data/hacko.db`. Uploads are in
`/opt/hacko/data/uploads`.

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
Behind a proxy or on a domain, set it yourself so tokens keep the
same issuer:

```
HACKO_PUBLIC_URL=https://chat.example.com
```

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
with that provider. Hacko uses the authorization code flow with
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

Calls use WebRTC. Default STUN is Google's public one. Some networks
block direct connections, those calls need a TURN server. Set:

```
TURN_URL=turn:your-turn-server:3478
TURN_USERNAME=name
TURN_CREDENTIAL=secret
```

in `hacko.env`. `STUN_URL` overrides the STUN server. Without TURN,
most calls still work, some will not connect. Group calls are mesh,
so they suit small groups, up to 8 people.

## Docker

```
docker compose up -d
```

Set `HACKO_ENCRYPTION_KEY` in the compose file or your shell first,
or the generated key file lands in the data volume.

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

Admin sign in policy can require 2FA, cap session days, set password
expiry, approved signup email domains and allowed upload file types.
The owner is exempt from some lockout rules so the workspace cannot
lock itself out. Slack export import takes the parsed export from the
browser import tool. Workspace export is JSON or a zip.
