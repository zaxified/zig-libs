#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Runs icu_names_oracle.py in a throwaway Debian container with the ICU 79.1
# release binaries (CLDR 49, the version of the table) and PyICU 2.17 built
# against them; needs podman and network. The table goes to stdout, progress to
# stderr. The ICU archive is kept in tools/data/ (gitignored, re-fetchable).
#   modules/datefmt/tools/icu_names_oracle.sh > modules/datefmt/src/testdata/icu_names_golden.txt
#   modules/datefmt/tools/icu_names_oracle.sh --sets > modules/datefmt/src/testdata/icu_name_sets_golden.txt
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

icu=icu4c-79.1-Ubuntu24.04-x64.tgz
icu_sha256=9ceb5bd2f8f876972ac2a48f6471ab10be45cf98d7d5db6d9fce055f4840e47f
pyicu_sha256=6138b95ac9592fa3983bf489e0c625e8fcfffd0c562a36a08269cecc4ffb48be

mkdir -p "$here/data"
if ! echo "$icu_sha256  $here/data/$icu" | sha256sum --check --status 2>/dev/null; then
    curl -fL --retry 2 -o "$here/data/$icu" \
        "https://github.com/unicode-org/icu/releases/download/release-79.1/$icu" >&2
    echo "$icu_sha256  $here/data/$icu" | sha256sum --check >&2
fi

exec podman run --rm --name "${ORACLE_CONTAINER:-datefmt-icu-oracle}" --label dd-oracle=1 \
    -v "$here/icu_names_oracle.py:/oracle.py:ro" -v "$here/data/$icu:/icu.tgz:ro" \
    -e PYICU_SHA256="$pyicu_sha256" docker.io/library/debian:stable-slim \
    sh -c '
        set -e
        {
            apt-get update -qq
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq g++ pkg-config python3-dev python3-venv
            mkdir /icu && tar -xzf /icu.tgz -C /icu
            prefix=$(dirname "$(dirname "$(find /icu -name libicuuc.so | head -n 1)")")
            export PKG_CONFIG_PATH="$prefix/lib/pkgconfig" LD_LIBRARY_PATH="$prefix/lib"
            export ICU_VERSION=79.1 CPPFLAGS="-I$prefix/include" LDFLAGS="-L$prefix/lib"
            python3 -m venv /venv
            echo "PyICU==2.17 --hash=sha256:$PYICU_SHA256" > /requirements.txt
            /venv/bin/pip install -q --require-hashes -r /requirements.txt
        } >&2
        export LD_LIBRARY_PATH="$prefix/lib"
        exec /venv/bin/python -I /oracle.py "$@"' sh "$@"
