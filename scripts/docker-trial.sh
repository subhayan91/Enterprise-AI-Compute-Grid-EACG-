#!/bin/sh
# Command Center and two pretend laptops in Docker, on this computer only.
# Stop and delete everything with: sh scripts/docker-trial.sh down
set -eu
cd "$(dirname "$0")/.."
dc() { docker compose -p eacg-trial -f compose.trial.yaml --profile laptops "$@"; }
if [ "${1:-}" = down ]; then dc down -v; exit; fi
dc up -d --build --wait center
center() { dc exec -T center eacg-center "$@"; }
dc exec -T center sh -c 'echo pretend >/tmp/m.gguf && eacg-center model add /tmp/m.gguf --name demo --min-ram-gb 1'
EACG_JOIN_TOKEN=$(center invite --uses 2 | sed -n 's/.*eacg-agent join \(eacg-join[^ ]*\).*/\1/p')
export EACG_JOIN_TOKEN
dc up -d laptop1 laptop2
sleep 5
center devices
echo
echo "Open https://127.0.0.1:8443 (accept the self-signed certificate) and sign in with:"
center admin-key
