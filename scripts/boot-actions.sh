#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."

make
if [ -x tools/hacko-loadtest ]; then
  echo "Load tester built: tools/hacko-loadtest (Settings, Admin, Load test)."
else
  echo "Load tester did not build. Hacko carries on, admin Start will try building it."
fi
mkdir -p data/uploads

# Empty key from a workflow secret that is not set must not kill the server.
if [ -z "${HACKO_ENCRYPTION_KEY:-}" ]; then unset HACKO_ENCRYPTION_KEY; fi

# Signup is open. The workflow sets HACKO_INVITE_ONLY, so unset it
# here: anyone with the link can make an account, the first account
# is the owner, and an admin can turn invite only on later in
# Settings, Admin, Workspace.
unset HACKO_INVITE_ONLY
echo "Signup is open. The first account is the owner."
echo "An admin can turn invite only on in Settings, Admin, Workspace." 

# TURN for calls. Hacko starts its own TURN server by itself, no
# setup needed. Honest limit: a GitHub Actions runner has no inbound
# UDP and the tunnel below only carries HTTP, so that TURN is local
# to the runner and cannot relay for outside users. Calls from strict
# networks may ring and never connect media here. For outside users
# TURN must run on a real server or VPS with a public IP and open UDP
# ports. If you have one, set TURN_PUBLIC_IP to its address and
# HACKO_TURN_SECRET to the same secret that server uses, and call
# config will point at that outside TURN instead.
if [ -n "${TURN_PUBLIC_IP:-}" ] && [ -n "${HACKO_TURN_SECRET:-}" ]; then
  export HACKO_TURN_AUTOSTART=0
  export HACKO_TURN_EXTERNAL_IP="$TURN_PUBLIC_IP"
  echo "Call config will include Hacko TURN at turn:$TURN_PUBLIC_IP:${HACKO_TURN_PORT:-3478}"
  echo "That must be a real server with 3478 udp/tcp and 49152-49451 udp open."
elif [ -n "${TURN_PUBLIC_IP:-}" ]; then
  echo "TURN_PUBLIC_IP is set but HACKO_TURN_SECRET is not, so the outside TURN cannot be used."
  echo "Hacko will start its own TURN local to this runner instead. It cannot relay for outside users."
  unset TURN_PUBLIC_IP
  unset HACKO_TURN_EXTERNAL_IP
else
  echo "Hacko will start its own TURN server local to this runner."
  echo "Actions has no inbound UDP, so it cannot relay for outside users. Strict network calls may not connect here."
fi

# Swarm Shield Go service beside Hacko. Hacko reports rate
# limit abuse to it and reads its blocked list back, so it
# really protects Hacko traffic. One secret for this run,
# shared by both, never printed. Set HACKO_SWARM_SHIELD=0
# to skip the Go service; built in protection stays on.
if [ "${HACKO_SWARM_SHIELD:-1}" != "0" ]; then
  export HACKO_SWARM_SHIELD=1
  if [ -z "${HACKO_SHIELD_SECRET:-}" ]; then
    HACKO_SHIELD_SECRET=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
    export HACKO_SHIELD_SECRET
  fi
fi

PORT=3000 DATA_FILE="$PWD/data/hacko.db" UPLOAD_DIR="$PWD/data/uploads" ./hacko-server &
SERVER_PID=$!
SWARM_PID=""
trap 'kill $SERVER_PID $SWARM_PID 2>/dev/null' EXIT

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

# Swarm Shield beside Hacko, on 127.0.0.1:8080. Hacko works
# without it, so a build or start failure here never stops the
# run. The tunnel below only carries Hacko on 3000, Swarm
# Shield stays local to this runner and only Hacko talks to
# it. Set HACKO_SWARM_SHIELD=0 to skip.
if [ "${HACKO_SWARM_SHIELD:-1}" = "0" ]; then
  echo "Swarm Shield skipped (HACKO_SWARM_SHIELD=0)."
elif command -v go > /dev/null 2>&1; then
  echo "Building Swarm Shield with Go."
  if (cd swarm-shield/swarm-shield && go build -o swarm-shield-bin .); then
    ./scripts/start-swarm-shield.sh > swarm-shield.log 2>&1 &
    SWARM_PID=$!
    SWARM_OK=""
    for i in $(seq 1 15); do
      if curl -sf http://127.0.0.1:8080/healthz > /dev/null; then SWARM_OK=1; break; fi
      if ! kill -0 "$SWARM_PID" 2> /dev/null; then break; fi
      sleep 1
    done
    if [ -n "$SWARM_OK" ]; then
      echo "Swarm Shield running on http://127.0.0.1:8080 (local to this runner, Hacko reports abuse to it)."
    else
      echo "Swarm Shield did not answer /healthz. Hacko carries on without it."
      cat swarm-shield.log || true
    fi
  else
    echo "Swarm Shield build failed. Hacko carries on without it."
  fi
else
  echo "No Go on this runner, Swarm Shield not started. Hacko carries on without it."
fi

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
  echo "Signup is open. Sign up first, the first account is the owner."
  echo "An admin can turn invite only on in Settings, Admin, Workspace."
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
