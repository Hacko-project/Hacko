#!/usr/bin/env bash
# Start Swarm Shield beside Hacko. Hacko reports rate limit
# abuse to it and reads its blocked list back. Hacko works
# without it, on its built in protection.
# Builds it first if Go is here and the binary is missing.
# Settings come from the Hacko environment, see swarm-shield/HACKO.md.
set -e
cd "$(dirname "$0")/.."

APP_DIR="swarm-shield/swarm-shield"
BIN="${HACKO_SWARM_SHIELD_BIN:-$APP_DIR/swarm-shield-bin}"
PORT="${HACKO_SWARM_SHIELD_PORT:-8080}"
HOST="${HACKO_SWARM_SHIELD_HOST:-127.0.0.1}"

case "$PORT" in
  3000|3478)
    echo "Swarm Shield: port $PORT is Hacko or TURN. Pick another port."
    exit 1
    ;;
esac

if [ ! -x "$BIN" ]; then
  if command -v go > /dev/null 2>&1; then
    echo "Swarm Shield: building with Go."
    (cd "$APP_DIR" && go build -o swarm-shield-bin .)
    BIN="$APP_DIR/swarm-shield-bin"
  else
    echo "Swarm Shield: no binary and no Go here, so it cannot start."
    echo "Hacko itself does not need it. Install Go 1.22 or newer,"
    echo "or set HACKO_SWARM_SHIELD_BIN to a prebuilt binary."
    exit 1
  fi
fi

# Pass Hacko settings through under the names Swarm Shield reads.
# Anything already set in the environment wins.
export HOST="${SWARM_SHIELD_HOST:-$HOST}"
export CONSENSUS_ENABLED="${CONSENSUS_ENABLED:-true}"
# Shared secret for the Hacko endpoints. Hacko must have the
# same HACKO_SHIELD_SECRET. With none set, those endpoints
# only answer on loopback, which is the default bind here.
if [ -n "${HACKO_SHIELD_SECRET:-}" ]; then
  export HACKO_SHIELD_SECRET
fi
export PORT
if [ -n "${HACKO_SWARM_SHIELD_JWT_SECRET:-}" ] && [ -z "${JWT_SECRET:-}" ]; then
  export JWT_SECRET="$HACKO_SWARM_SHIELD_JWT_SECRET"
fi
if [ -z "${JWT_SECRET:-}" ]; then
  echo "Swarm Shield: no JWT secret set, a fresh one is made for this run."
  echo "Old Swarm Shield tokens will stop working. Set"
  echo "HACKO_SWARM_SHIELD_JWT_SECRET to keep them across restarts."
fi

echo "Swarm Shield starting on http://$HOST:$PORT (health: /healthz)"
case "$BIN" in
  /*) ;;
  *) BIN="$PWD/$BIN" ;;
esac
# Run from the app folder so it finds policies and public.
cd "$APP_DIR"
exec "$BIN"
