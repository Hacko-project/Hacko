#!/usr/bin/env bash
# Start Hacko's own TURN server by hand. No outside TURN or STUN.
# Normal setup does not need this: set TURN_PUBLIC_IP and start Hacko,
# Hacko starts hacko-turn itself. Use this only when TURN runs on a
# different server from Hacko.
#
#   TURN_PUBLIC_IP=YOUR_PUBLIC_IP scripts/start-turn.sh
#
# Open 3478 udp/tcp and 49152-49451 udp in the firewall.
# On the Hacko server set the same TURN_PUBLIC_IP, the same
# HACKO_TURN_SECRET, and HACKO_TURN_AUTOSTART=0.
set -e
cd "$(dirname "$0")/.."

PUBLIC_IP="${TURN_PUBLIC_IP:-${HACKO_TURN_EXTERNAL_IP:-${1:-}}}"
PORT="${HACKO_TURN_PORT:-3478}"
RELAY_MIN="${HACKO_TURN_RELAY_MIN:-49152}"
RELAY_MAX="${HACKO_TURN_RELAY_MAX:-49451}"

if [ -z "$PUBLIC_IP" ]; then
  echo "Set TURN_PUBLIC_IP to this server public IPv4 address first."
  echo "Example: TURN_PUBLIC_IP=203.0.113.10 scripts/start-turn.sh"
  exit 1
fi
case "$PUBLIC_IP" in
  *[!0-9.]*)
    echo "TURN_PUBLIC_IP must be an IPv4 address, not a domain name."
    echo "Example: TURN_PUBLIC_IP=203.0.113.10 scripts/start-turn.sh"
    exit 1
    ;;
esac
# Four numbers, each 0 to 255. Catches 999.1.1.1 and 10.0.0.
OLD_IFS="$IFS"
IFS=.
# shellcheck disable=SC2086
set -- $PUBLIC_IP
IFS="$OLD_IFS"
if [ "$#" -ne 4 ]; then
  echo "TURN_PUBLIC_IP must be a full IPv4 address, like 203.0.113.10."
  exit 1
fi
for OCTET in "$@"; do
  case "$OCTET" in
    ''|*[!0-9]*)
      echo "TURN_PUBLIC_IP must be a full IPv4 address, like 203.0.113.10."
      exit 1
      ;;
  esac
  if [ "$OCTET" -gt 255 ]; then
    echo "TURN_PUBLIC_IP is not a real IPv4 address: $PUBLIC_IP"
    echo "Each part must be 0 to 255, like 203.0.113.10."
    exit 1
  fi
done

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
  chmod 600 "$SECRET_FILE"
  echo "Made a TURN secret and saved it in $SECRET_FILE."
  echo "Put that same value in hacko.env as HACKO_TURN_SECRET."
fi
if [ "${#HACKO_TURN_SECRET}" -lt 16 ]; then
  echo "HACKO_TURN_SECRET is too short. Use at least 16 characters."
  echo "Make one with: openssl rand -hex 32"
  echo "Set the same secret on the Hacko server."
  exit 1
fi
export HACKO_TURN_SECRET
export TURN_PUBLIC_IP="$PUBLIC_IP"
export HACKO_TURN_EXTERNAL_IP="$PUBLIC_IP"
export HACKO_TURN_PORT="$PORT"
export HACKO_TURN_RELAY_MIN="$RELAY_MIN"
export HACKO_TURN_RELAY_MAX="$RELAY_MAX"

if [ ! -x ./hacko-turn ] || [ hacko-turn.cpp -nt ./hacko-turn ]; then
  echo "Building hacko-turn."
  make hacko-turn
fi

echo "Hacko TURN: turn:$PUBLIC_IP:$PORT"
echo "Open these ports in the firewall:"
echo "  $PORT udp and tcp"
echo "  $RELAY_MIN-$RELAY_MAX udp"
exec ./hacko-turn
