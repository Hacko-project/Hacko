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
set +e
timeout 45 ./cloudflared tunnel --no-autoupdate --url http://127.0.0.1:3000
CODE=$?
set -e
if [ "$CODE" = "124" ]; then
  echo "Cloudflare tunnel timed out. Trying backup tunnel."
  ssh -o StrictHostKeyChecking=no -o ServerAliveInterval=30 -R 80:127.0.0.1:3000 nokey@localhost.run
fi
