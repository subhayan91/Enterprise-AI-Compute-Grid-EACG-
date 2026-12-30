#!/bin/sh
# Build the Endpoint app as one file that needs no Python on the laptop.
# Run it on each OS you support. Sign the result before you hand it out.
set -eu
cd "$(dirname "$0")/.."
py=${PYTHON:-python3}
"$py" -m pip install -q pyinstaller
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
echo 'from eacg.cli import agent_main; agent_main()' >"$work/eacg_agent.py"
"$py" -m PyInstaller --onefile --name eacg-agent --log-level ERROR --paths . \
  --distpath dist --workpath "$work/build" --specpath "$work" "$work/eacg_agent.py"
ls -lh dist/eacg-agent*
