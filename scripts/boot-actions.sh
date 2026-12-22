#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."

make
mkdir -p data/uploads
PORT=3000 DATA_FILE="$PWD/data/hacko.db" UPLOAD_DIR="$PWD/data/uploads" ./hacko-server &
SERVER_PID=$!
trap "kill $SERVER_PID" EXIT

for i in $(seq 1 30); do
  if curl -sf http://127.0.0.1:3000/ > /dev/null; then break; fi
  sleep 1
done
echo "Hacko running on http://127.0.0.1:3000"

if [ ! -x ./cloudflared ]; then
  curl -sL -o cloudflared https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64
  chmod +x cloudflared
fi

echo "Starting tunnel. Your public URL prints below."
./cloudflared tunnel --no-autoupdate --url http://127.0.0.1:3000 > tunnel.log 2>&1 &
TUNNEL_PID=$!
URL=""
for i in $(seq 1 45); do
  URL=$(grep -E 'Your quick Tunnel has been created|trycloudflare\.com' tunnel.log | grep -vE 'ERR|error|failed|Requesting' | grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' | head -1 || true)
  if [ -n "$URL" ] && ! curl -sf -m 5 "$URL/" > /dev/null 2>&1; then URL=""; fi
  if [ -n "$URL" ]; then break; fi
  if ! kill -0 "$TUNNEL_PID" 2>/dev/null; then break; fi
  sleep 1
done
cat tunnel.log
if [ -n "$URL" ]; then
  echo ""
  echo "Hacko public URL: $URL"
  echo ""
  wait "$TUNNEL_PID"
else
  echo "Cloudflare tunnel did not start. Trying backup tunnel."
  kill "$TUNNEL_PID" 2>/dev/null || true
  ssh -o StrictHostKeyChecking=no -o ServerAliveInterval=30 -R 80:127.0.0.1:3000 nokey@localhost.run
fi
