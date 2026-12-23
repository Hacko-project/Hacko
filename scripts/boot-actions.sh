#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."

make
mkdir -p data/uploads

# Empty key from a workflow secret that is not set must not kill the server.
if [ -z "${HACKO_ENCRYPTION_KEY:-}" ]; then unset HACKO_ENCRYPTION_KEY; fi

# TURN for calls. Honest limit: a GitHub Actions runner has no inbound
# UDP and the tunnel below only carries HTTP, so a TURN server running
# here cannot relay calls for outside users. TURN must run on a real
# server or VPS with a public IP and open UDP ports. If you have one,
# set TURN_PUBLIC_IP to its address and HACKO_TURN_SECRET to the same
# secret that server uses, and call config will include it.
TURN_PID=""
if [ -z "${HACKO_TURN_SECRET:-}" ]; then
  HACKO_TURN_SECRET="$(openssl rand -hex 32 2> /dev/null || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  export HACKO_TURN_SECRET
  echo "Made a TURN secret for this run. It is not printed."
  echo "An outside TURN server needs this same secret to accept the"
  echo "credentials Hacko hands out, so set HACKO_TURN_SECRET yourself"
  echo "if TURN runs somewhere else."
fi
if [ -x ./hacko-turn ]; then
  HACKO_TURN_EXTERNAL_IP="${TURN_PUBLIC_IP:-}" ./hacko-turn &
  TURN_PID=$!
  echo "hacko-turn started here on port 3478."
  echo "On Actions this will not relay for outside users: no inbound"
  echo "UDP reaches this runner. It only helps local testing."
fi
if [ -n "${TURN_PUBLIC_IP:-}" ]; then
  export HACKO_TURN_EXTERNAL_IP="$TURN_PUBLIC_IP"
  export HACKO_TURN_URL="${HACKO_TURN_URL:-turn:$TURN_PUBLIC_IP:3478}"
  echo "Call config will include TURN at $HACKO_TURN_URL"
  echo "That address must be a real server with 3478 udp/tcp and the"
  echo "relay range open. This runner alone is not enough."
else
  echo "No TURN_PUBLIC_IP set, so call config will not include TURN."
  echo "Calls that need TURN will not connect from strict networks."
fi

PORT=3000 DATA_FILE="$PWD/data/hacko.db" UPLOAD_DIR="$PWD/data/uploads" ./hacko-server &
SERVER_PID=$!
trap "kill $SERVER_PID $TURN_PID 2>/dev/null" EXIT

READY=""
for i in $(seq 1 30); do
  if curl -sf http://127.0.0.1:3000/ > /dev/null; then READY=1; break; fi
  if ! kill -0 "$SERVER_PID" 2> /dev/null; then break; fi
  sleep 1
done
if [ -z "$READY" ]; then
  echo "Hacko did not start. The first error above this line is the reason."
  echo "No tunnel was started, so there is no public URL for this run."
  exit 1
fi
echo "Hacko running on http://127.0.0.1:3000"

if [ "${HACKO_DB:-}" = "mysql" ]; then
  if command -v mysql > /dev/null 2>&1; then
    echo "MySQL tables in ${HACKO_MYSQL_DATABASE:-hacko}:"
    TABLES=""
    for i in 1 2 3 4 5; do
      TABLES=$(MYSQL_PWD="${HACKO_MYSQL_PASSWORD:-}" mysql -N -h "${HACKO_MYSQL_HOST:-127.0.0.1}" -P "${HACKO_MYSQL_PORT:-3306}" -u "${HACKO_MYSQL_USER:-hacko}" "${HACKO_MYSQL_DATABASE:-hacko}" -e "SHOW TABLES;" 2> /dev/null) && [ -n "$TABLES" ] && break
      sleep 1
    done
    if [ -n "$TABLES" ]; then
      echo "$TABLES"
      echo "Table count: $(printf '%s\n' "$TABLES" | wc -l | tr -d ' ')"
    else
      echo "Could not list tables. Hacko is running, so check sql_user and sql_password match the MySQL service."
    fi
  else
    echo "MySQL is on, but this runner has no mysql client, so tables cannot be listed here."
  fi
fi

if [ ! -x ./cloudflared ]; then
  curl -sL -o cloudflared https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64
  chmod +x cloudflared
fi

echo "Starting tunnel. Your public URL prints below."
./cloudflared tunnel --no-autoupdate --url http://127.0.0.1:3000 > tunnel.log 2>&1 &
TUNNEL_PID=$!

# A quick tunnel URL appears in the log seconds before public DNS and
# routing catch up, so an early curl to it often fails (NXDOMAIN or a
# Cloudflare 530) on a tunnel that is actually fine. Never throw the
# URL away for that. Once cloudflared logs a registered connection the
# tunnel is up; only fall back if no URL ever appears, cloudflared
# dies, or there is no registration and no HTTP answer after retries.
URL_WAIT="${HACKO_TUNNEL_URL_WAIT:-60}"
HEALTH_WAIT="${HACKO_TUNNEL_HEALTH_WAIT:-45}"
URL=""
for i in $(seq 1 "$URL_WAIT"); do
  URL=$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' tunnel.log 2>/dev/null | head -1 || true)
  if [ -n "$URL" ]; then break; fi
  if ! kill -0 "$TUNNEL_PID" 2>/dev/null; then break; fi
  sleep 1
done

TUNNEL_OK=""
if [ -n "$URL" ]; then
  echo ""
  echo "Hacko public URL: $URL"
  echo "Waiting for the tunnel to answer. DNS can take a bit."
  echo ""
  for i in $(seq 1 "$HEALTH_WAIT"); do
    if grep -q "Registered tunnel connection" tunnel.log 2>/dev/null; then
      TUNNEL_OK=1
      echo "Tunnel connection registered with Cloudflare."
      break
    fi
    CODE=$(curl -s -o /dev/null -m 5 -w '%{http_code}' "$URL/" 2>/dev/null || echo 000)
    case "$CODE" in
      2*|3*|4*) TUNNEL_OK=1; echo "Tunnel answered HTTP $CODE."; break ;;
    esac
    if ! kill -0 "$TUNNEL_PID" 2>/dev/null; then break; fi
    sleep 2
  done
fi

cat tunnel.log
if [ -n "$URL" ] && [ -n "$TUNNEL_OK" ]; then
  echo ""
  echo "Hacko public URL: $URL"
  echo "Sign up first, the first account is the owner."
  echo ""
  wait "$TUNNEL_PID"
else
  if [ -n "$URL" ]; then
    echo "Cloudflare gave $URL but it never registered or answered."
  else
    echo "Cloudflare tunnel did not start. No URL in its log."
  fi
  echo "Trying backup tunnel."
  kill "$TUNNEL_PID" 2>/dev/null || true
  ssh -o StrictHostKeyChecking=no -o ServerAliveInterval=30 -R 80:127.0.0.1:3000 nokey@localhost.run
fi
