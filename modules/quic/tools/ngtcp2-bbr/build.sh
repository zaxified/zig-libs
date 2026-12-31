#!/bin/bash
# build.sh <ngtcp2 checkout> <scratch directory>: compiles bbr_curve.c with ngtcp2's own sources
# and prints src/bbr_vectors.zig.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$2/inc/ngtcp2"
sed -e 's/@PACKAGE_VERSION@/0/' -e 's/@PACKAGE_VERSION_NUM@/0/' \
  "$1/lib/includes/ngtcp2/version.h.in" > "$2/inc/ngtcp2/version.h"
cc -std=c11 -O2 -DNDEBUG -D_GNU_SOURCE -DHAVE_ARPA_INET_H -DHAVE_NETINET_IN_H -DHAVE_UNISTD_H -w \
  -I"$1/lib" -I"$1/lib/includes" -I"$2/inc" -o "$2/bbr_curve" "$here/bbr_curve.c" "$1"/lib/*.c -lm
"$2/bbr_curve" "$(git -C "$1" describe --tags --always)"
