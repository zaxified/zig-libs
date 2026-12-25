#!/usr/bin/env bash
# Re-takes src/go_postcode_vectors.zig: go-playground/validator v10.30.6's verdicts
# on postcodes (see go_postcode/main.go). Needs go with the validator module in its
# cache (GOPROXY=off), like the other Go oracles; frozen with go1.26.0.
#
#     modules/validate/tools/postcode_oracle.sh > modules/validate/src/go_postcode_vectors.zig
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
python3 - "$here/../src/postcode_table.zig" <<'PY' | (cd "$here/go_postcode" && GOTOOLCHAIN=go1.26.0 GOPROXY=off go run .)
import re, sys
src = open(sys.argv[1]).read()
for c, p in re.findall(r'\.country = "([A-Z]+)", \.pattern = "((?:[^"\\]|\\.)*)"', src):
    print(c + "\t" + p.replace("\\\\", "\\"))
PY
