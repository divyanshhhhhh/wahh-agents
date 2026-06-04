#!/usr/bin/env bash
# Start the OWASP Juice Shop container and wait until it is responding.
set -euo pipefail

NAME="${JUICE_SHOP_NAME:-juice-shop}"
PORT="${JUICE_SHOP_PORT:-3000}"

if ! docker ps --format '{{.Names}}' | grep -q "^${NAME}$"; then
  if docker ps -a --format '{{.Names}}' | grep -q "^${NAME}$"; then
    echo "[juice-shop] starting existing container"
    docker start "${NAME}" >/dev/null
  else
    echo "[juice-shop] creating new container"
    docker run -d --name "${NAME}" -p "${PORT}:3000" bkimminich/juice-shop >/dev/null
  fi
else
  echo "[juice-shop] already running"
fi

echo -n "[juice-shop] waiting for http://localhost:${PORT}/ "
for _ in $(seq 1 30); do
  if curl -sf --max-time 2 "http://localhost:${PORT}/" >/dev/null 2>&1; then
    echo "UP"
    exit 0
  fi
  echo -n "."
  sleep 1
done
echo ""
echo "[juice-shop] ERROR: Juice Shop did not respond in 30s"
exit 1
