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

## Single sign on (OIDC)

An admin sets the provider with `PUT /api/admin/oidc`:

```
{"enabled": true, "issuer": "https://id.example.com",
 "clientId": "...", "clientSecret": "...", "providerName": "Example"}
```

Register the redirect URL `https://your-domain/api/auth/oidc/callback`
with the provider. Hacko uses the authorization code flow with PKCE
and checks the id token signature (RS256 against the provider JWKS),
issuer, audience, expiry and nonce. The client secret is encrypted at
rest and never returned. The login page reads
`GET /api/auth/oidc/config` and sends people to
`/api/auth/oidc/start`. Accounts are matched by provider subject,
then by email, then created. There is no SAML.

Plain http issuers are refused. `HACKO_OIDC_ALLOW_HTTP=1` allows them
for local test providers only.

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
