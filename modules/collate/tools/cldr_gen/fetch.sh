#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Fetch the CLDR and UCD files gen.py and tools/interop.zig read:
#   tools/cldr_gen/fetch.sh 46        # CLDR 46 (UCA 16.0.0, the data of ICU 76) and UCD 16.0.0
# into tools/cldr_gen/data/<cldr>/ and tools/cldr_gen/data/ucd16/ (gitignored; re-fetchable).
# The data are Unicode's, under the Unicode License v3 (see the module's NOTICE).
set -euo pipefail
v=${1:?usage: fetch.sh <CLDR release, e.g. 46>}
ucd=16.0.0
here="$(cd "$(dirname "$0")" && pwd)"
dir="$here/data/$v"
mkdir -p "$dir/collation" "$here/data/ucd16"
raw="https://raw.githubusercontent.com/unicode-org/cldr/release-$v"
for f in allkeys_CLDR.txt FractionalUCA.txt CollationTest_CLDR_NON_IGNORABLE_SHORT.txt CollationTest_CLDR_SHIFTED_SHORT.txt; do
    curl -sfL --retry 5 --retry-all-errors --max-time 300 -o "$dir/$f" "$raw/common/uca/$f"
done
curl -sfL --retry 5 --retry-all-errors --max-time 300 -o "$dir/supplementalData.xml" "$raw/common/supplemental/supplementalData.xml"
names=$(curl -sfL --retry 5 --retry-all-errors --max-time 60 "https://api.github.com/repos/unicode-org/cldr/contents/common/collation?ref=release-$v" |
    python3 -I -c 'import json,sys; print(" ".join(e["name"] for e in json.load(sys.stdin) if e["name"].endswith(".xml")))')
for f in $names; do
    curl -sfL --retry 5 --retry-all-errors --max-time 120 -o "$dir/collation/$f" "$raw/common/collation/$f"
done
for f in PropList.txt Blocks.txt; do
    curl -sfL --retry 5 --retry-all-errors --max-time 300 -o "$here/data/ucd16/$f" "https://www.unicode.org/Public/$ucd/ucd/$f"
done
curl -sfL --retry 5 --retry-all-errors --max-time 300 -o "$here/data/ucd16/DerivedGeneralCategory.txt" "https://www.unicode.org/Public/$ucd/ucd/extracted/DerivedGeneralCategory.txt"
echo "fetched CLDR $v and UCD $ucd into $here/data"
