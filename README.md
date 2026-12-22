# Hacko

Chat app I am building. Channels, DMs, threads, reactions, search,
private channels, file uploads, pins, saved messages, polls,
reminders, scheduled messages, slash commands and webhooks.

Main server is C++ with no external libraries. Passwords are hashed
with PBKDF2-HMAC-SHA256. Sessions and CSRF tokens are random and
hashed at rest. Rate limiting, account lockout, strict headers.

## Run it

```
make
./hacko-server
```

Then open http://localhost:3000 and make an account. First account
is admin.

Set `PORT` for a different port, `DATA_FILE` for a different data
file, `UPLOAD_DIR` for uploads, and `COOKIE_SECURE=1` behind HTTPS.
Data is saved to `data-cpp.json`. Uploads go in `uploads/`.
The server speaks plain HTTP, put it behind a reverse proxy for
HTTPS in public.

Node version also works: `node server.js`. It has the same features
but weaker security, use the C++ one.

## Test

```
node test-cpp.js
node test.js
```

sami9889
