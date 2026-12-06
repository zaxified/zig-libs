#!/bin/bash
# One harness stage, offline: stage.sh <stage> <scenario> [fixture-root]
# (run from the Zig live test, or by hand through hw run).  No network: unshare -rn.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
venv="$root/.zig-cache/twomemo-venv"
fixtures="${3:-$here/../../src/testdata/twomemo}"
exec unshare -rn "$venv/bin/python" -I "$here/harness.py" "$1" "$fixtures/$2"
