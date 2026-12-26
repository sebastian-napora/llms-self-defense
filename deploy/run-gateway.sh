#!/bin/bash
# Start the gateway and SOC dashboard as a systemd user service, so it survives logout.
#   deploy/run-gateway.sh [config]    start or restart (default: config/gateway.yaml)
#   deploy/run-gateway.sh --stop | --logs
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."
UNIT=selfdefense-gateway
case "${1:-}" in
  --stop) exec systemctl --user stop "$UNIT" ;;
  --logs) exec journalctl --user -u "$UNIT" -f ;;
esac
[ -f deploy/.env ] || { echo "deploy/.env is missing: copy deploy/.env.example and set the keys"; exit 1; }
uv sync --quiet --extra classifiers
systemctl --user stop "$UNIT" 2>/dev/null || true
systemctl --user reset-failed "$UNIT" 2>/dev/null || true
systemd-run --user --quiet --unit="$UNIT" --collect -p Restart=on-failure -p RestartSec=5 -p WorkingDirectory="$PWD" \
  -p EnvironmentFile="$PWD/deploy/.env" -p UMask=0077 "$PWD/.venv/bin/selfdefense-gateway" -c "${1:-config/gateway.yaml}"
for _ in $(seq 60); do
  curl -sf http://127.0.0.1:8800/healthz >/dev/null && { echo "Dashboard: http://127.0.0.1:8800"; exit 0; }
  sleep 1
done
echo "Gateway did not start:"; journalctl --user -u "$UNIT" -n 20 --no-pager; exit 1
