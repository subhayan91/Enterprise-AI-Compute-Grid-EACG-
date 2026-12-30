#!/bin/sh
# One server and two pretend laptops on this machine, using a MOCK model.
# Kills one laptop mid-answer and shows the other one finishing the job.
set -eu
cd "$(dirname "$0")/.."
eacg() { "${PYTHON:-python3}" -m eacg "$@"; }
work=$(mktemp -d)
export EACG_SERVER_DIR="$work/server"
pids=""
trap 'kill $pids 2>/dev/null; wait 2>/dev/null; rm -rf "$work"' EXIT

say() { printf '\n== %s\n' "$*"; }
last() { sed -n "s/^ *eacg-agent $1 //p"; }

say "Start the server (first run sets everything up)"
"${PYTHON:-python3}" -m eacg serve --vpn 127.0.0.0/8 --host 127.0.0.1 --port 8765 >"$work/server.log" 2>&1 &
pids="$!"
until grep -q "accepting" "$work/server.log" 2>/dev/null; do sleep 0.2; done
sed -n 1,2p "$work/server.log"

say "Approve a model"
echo "pretend weights" >"$work/m.gguf"
eacg model add "$work/m.gguf" --name demo --min-ram-gb 1

say "Two laptops join with one command each"
invite=$(eacg invite --uses 2 | last join)
for n in 1 2; do
  EACG_HOME="$work/laptop$n" eacg join "$invite" --engine mock | head -1
  # The demo switches off the idle rules so it runs while you type. Never do this on real laptops.
  sed -i.bak 's/"policy": {}/"policy": {"dedicated": true}/' "$work/laptop$n/agent.json"
done
EACG_HOME="$work/laptop1" EACG_MOCK_WORDS=60 EACG_MOCK_DELAY=0.2 "${PYTHON:-python3}" -m eacg run >"$work/l1.log" 2>&1 &
laptop1=$!
pids="$pids $laptop1"
sleep 3
eacg devices

say "A user submits a background job; laptop 1 picks it up"
export EACG_HOME="$work/user"
eacg login "$(eacg key create demo-user | last login)"
job=$(eacg ask "Write a long answer" | cut -d' ' -f2)
sleep 7

say "Laptop 1 loses power (kill -9); laptop 2 comes online"
kill -9 "$laptop1"
EACG_HOME="$work/laptop2" EACG_MOCK_WORDS=60 EACG_MOCK_DELAY=0.02 "${PYTHON:-python3}" -m eacg run >"$work/l2.log" 2>&1 &
pids="$pids $!"
echo "waiting for the 30 s lease to run out..."
eacg fetch "$job" --wait
say "What the audit log recorded"
grep -E '"(assigned|released|completed)"' "$EACG_SERVER_DIR/audit.log" |
  "${PYTHON:-python3}" -c 'import sys,json
for l in sys.stdin:
    r=json.loads(l); print({k:r[k] for k in ("event","reason","attempt","resumed_from_token","tokens") if r.get(k) is not None})'
