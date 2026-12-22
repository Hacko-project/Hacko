#!/usr/bin/env bash
# Start a TURN server for Hacko calls.
# Uses ./hacko-turn if built, else coturn if installed.
# Env: HACKO_TURN_SECRET, TURN_PUBLIC_IP or HACKO_TURN_EXTERNAL_IP,
#      HACKO_TURN_PORT, HACKO_TURN_RELAY_MIN, HACKO_TURN_RELAY_MAX,
#      HACKO_TURN_REALM
set -e
cd "$(dirname "$0")/.."

PORT="${HACKO_TURN_PORT:-3478}"
REALM="${HACKO_TURN_REALM:-hacko}"
RELAY_MIN="${HACKO_TURN_RELAY_MIN:-49152}"
RELAY_MAX="${HACKO_TURN_RELAY_MAX:-49451}"

# Secret: env first, then a saved file, then make one and save it.
SECRET_FILE=".hacko-turn-secret"
if [ -z "${HACKO_TURN_SECRET:-}" ] && [ -f "$SECRET_FILE" ]; then
  HACKO_TURN_SECRET="$(cat "$SECRET_FILE")"
fi
if [ -z "${HACKO_TURN_SECRET:-}" ]; then
  if command -v openssl > /dev/null 2>&1; then
    HACKO_TURN_SECRET="$(openssl rand -hex 32)"
  else
    HACKO_TURN_SECRET="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  fi
  umask 077
  printf '%s\n' "$HACKO_TURN_SECRET" > "$SECRET_FILE"
  echo "Made a TURN secret and saved it in $SECRET_FILE (mode 600)."
  echo "Put the same value in hacko.env as HACKO_TURN_SECRET."
fi
export HACKO_TURN_SECRET

# Public IP: env first, then ask the internet, then local address.
PUBLIC_IP="${TURN_PUBLIC_IP:-${HACKO_TURN_EXTERNAL_IP:-}}"
if [ -z "$PUBLIC_IP" ]; then
  PUBLIC_IP="$(curl -fsS -m 5 https://ifconfig.me 2> /dev/null || true)"
  case "$PUBLIC_IP" in
    *[!0-9.]*) PUBLIC_IP="" ;;
  esac
fi
if [ -z "$PUBLIC_IP" ]; then
  PUBLIC_IP="$(hostname -I 2> /dev/null | awk '{print $1}')"
  echo "Could not find a public IP. Using local address $PUBLIC_IP."
  echo "Outside users will not reach TURN until TURN_PUBLIC_IP is set"
  echo "to the real public IP and the ports below are open."
fi
export HACKO_TURN_EXTERNAL_IP="$PUBLIC_IP"
export HACKO_TURN_PORT="$PORT"
export HACKO_TURN_REALM="$REALM"
export HACKO_TURN_RELAY_MIN="$RELAY_MIN"
export HACKO_TURN_RELAY_MAX="$RELAY_MAX"

echo "TURN address: turn:$PUBLIC_IP:$PORT"
echo "Open these ports in the firewall:"
echo "  $PORT udp and tcp"
echo "  $RELAY_MIN-$RELAY_MAX udp (relay ports)"
echo "In hacko.env set:"
echo "  HACKO_TURN_URL=turn:$PUBLIC_IP:$PORT"
echo "  HACKO_TURN_SECRET=same secret as this server"
echo "  HACKO_TURN_EXTERNAL_IP=$PUBLIC_IP"

if [ -x ./hacko-turn ]; then
  echo "Starting hacko-turn."
  exec ./hacko-turn "$@"
fi

if command -v turnserver > /dev/null 2>&1; then
  echo "hacko-turn is not built. Starting coturn instead."
  TMP_CONF="$(mktemp)"
  trap 'rm -f "$TMP_CONF"' EXIT
  sed -e "s|CHANGE_ME_SECRET|$HACKO_TURN_SECRET|" \
      -e "s|CHANGE_ME_REALM|$REALM|" \
      -e "s|CHANGE_ME_EXTERNAL_IP|$PUBLIC_IP|" \
      -e "s|^listening-port=.*|listening-port=$PORT|" \
      -e "s|^min-port=.*|min-port=$RELAY_MIN|" \
      -e "s|^max-port=.*|max-port=$RELAY_MAX|" \
      turn/turnserver.conf > "$TMP_CONF"
  chmod 600 "$TMP_CONF"
  turnserver -c "$TMP_CONF" --log-file=stdout
  exit $?
fi

echo "No TURN server to run."
echo "Build ours with: make hacko-turn"
echo "Or install coturn: sudo apt install coturn"
exit 1
