#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Runs icu_names_oracle.py in a throwaway Debian container with python3-icu
# (needs podman and network); the table goes to stdout, progress to stderr.
#   modules/datefmt/tools/icu_names_oracle.sh > modules/datefmt/src/testdata/icu_names_golden.txt
#   modules/datefmt/tools/icu_names_oracle.sh --sets > modules/datefmt/src/testdata/icu_name_sets_golden.txt
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
exec podman run --rm --name "${ORACLE_CONTAINER:-datefmt-icu-oracle}" --label dd-oracle=1 \
    -v "$here/icu_names_oracle.py:/oracle.py:ro" docker.io/library/debian:stable-slim \
    sh -c 'apt-get update -qq >&2 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-icu >&2 && python3 -I /oracle.py "$@"' sh "$@"
