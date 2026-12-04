#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Fetch the Unicode Character Database files gen.py reads:
#   tools/ucd_gen/fetch.sh 18.0.0     # the tables' version
#   tools/ucd_gen/fetch.sh 17.0.0     # Rust 1.93's and ICU 78's version, for restrict_vectors.py / latin_ascii_diff.py
#   tools/ucd_gen/fetch.sh 16.0.0     # CPython 3.14's unicodedata version, for the oracle comparison
# (Scripts.txt and Blocks.txt only for tools/latin_ascii_diff.py; ReadMe.txt .. SentenceBreakProperty.txt for ranges_gen.py, regex's tables)
#   tools/ucd_gen/fetch.sh 16.0.0 is also the version regex-syntax's tables are compared at (ranges_gen.py --compare-with)
# into tools/ucd_gen/data/<version>/ (gitignored; re-fetchable). The data are
# Unicode's, under the Unicode License v3 (see the module's NOTICE).
set -euo pipefail
v=${1:?usage: fetch.sh <unicode version, e.g. 18.0.0>}
dir="$(cd "$(dirname "$0")" && pwd)/data/$v"
tmp="$(mktemp -d)"
trap 'rm -r "$tmp"' EXIT
mkdir -p "$dir/extracted" "$dir/emoji" "$dir/auxiliary"
curl -sfL --max-time 300 -o "$tmp/UCD.zip" "https://www.unicode.org/Public/$v/ucd/UCD.zip"
(cd "$tmp" && unzip -q -o UCD.zip UnicodeData.txt SpecialCasing.txt CaseFolding.txt CompositionExclusions.txt \
    DerivedNormalizationProps.txt DerivedCoreProperties.txt NormalizationTest.txt PropList.txt \
    Scripts.txt Blocks.txt EastAsianWidth.txt \
    extracted/DerivedNumericType.txt extracted/DerivedNumericValues.txt extracted/DerivedGeneralCategory.txt \
    extracted/DerivedJoiningType.txt \
    ReadMe.txt DerivedAge.txt ScriptExtensions.txt PropertyAliases.txt PropertyValueAliases.txt \
    extracted/DerivedBinaryProperties.txt emoji/emoji-data.txt \
    auxiliary/GraphemeBreakProperty.txt auxiliary/WordBreakProperty.txt auxiliary/SentenceBreakProperty.txt)
cp "$tmp"/*.txt "$dir/"
cp "$tmp"/extracted/*.txt "$dir/extracted/"
cp "$tmp"/emoji/*.txt "$dir/emoji/"
cp "$tmp"/auxiliary/*.txt "$dir/auxiliary/"
# UTS #46 (idna_gen.py): the mapping table and Unicode's conformance file.
curl -sfL --max-time 300 -o "$dir/IdnaMappingTable.txt" "https://www.unicode.org/Public/$v/idna/IdnaMappingTable.txt"
curl -sfL --max-time 300 -o "$dir/IdnaTestV2.txt" "https://www.unicode.org/Public/$v/idna/IdnaTestV2.txt"
echo "fetched UCD $v into $dir"
