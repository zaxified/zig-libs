#!/bin/bash
# Offline, hash-pinned install of the oracle's Python stack into a droppable venv.
# From the repo root: hw run --slots 1 --name e3-pip -- modules/omemo/tools/twomemo/setup.sh
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
venv="$root/.zig-cache/twomemo-venv"
[ -d "$here/dist" ] || { echo "dist/ missing: pip download --only-binary :all: -d dist -r top.txt (see README)"; exit 1; }
python3 -m venv "$venv"
PIP_CONFIG_FILE=/dev/null "$venv/bin/python" -I -m pip install --no-index --no-input \
    --disable-pip-version-check --find-links "$here/dist" --require-hashes --only-binary :all: \
    -r "$here/requirements.txt"
echo "venv: $venv"
