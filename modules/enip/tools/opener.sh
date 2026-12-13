#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Fetches, verifies and builds the second live EtherNet/IP peer of
# `tools/interop.zig`: OpENer 2.3, an open-source EtherNet/IP adapter stack
# in C, run by the interop program as a black-box CIP adapter.
#
# OpENer's licence is BSD-style with an additional clause of the ODVA about
# products built on it. It is used ONLY as a black-box peer, driven over its
# TCP/UDP port 44818 inside a private network namespace; beyond its README, its
# CMake files and its EDS data file (the list of assemblies and connection
# paths the sample application exposes) none of its source is read for, copied
# into or linked into this module.
#
# Everything lands in .interop-peers/enip-opener/ at the repository root
# (gitignored, and outside modules/ so the licence and catalogue checks, which
# walk the file system, never see foreign source):
#   opener-v2.3.tar.gz  the GitHub archive of the pinned commit, checked
#                       against the sha256 below
#   src/                the unpacked tree
#   dev/root/           the libcap headers (see below)
#   build/              the CMake build tree (no install step)
#   VERSION             one line read by tools/interop.zig
#
# Run from the repository root. The build is small, but through the machine's
# job budget where one exists:
#     hw run --slots 1 --name opener -- modules/enip/tools/opener.sh
# Then `zig build interop-enip` finds build/src/ports/POSIX/OpENer.
#
# Pinned: release v2.3, commit 150146e3058a493d5accf6d5f76ff450468d7bd7.
#
# Build notes (2026-12-13): the tree is old C and needs a few flags a current
# compiler would otherwise reject (-fcommon, -fpermissive, gnu11, no
# incompatible-pointer-types error); warnings are silenced because they are not
# ours to fix. CMAKE_POLICY_VERSION_MINIMUM lets a current CMake read its
# 2.x-era CMakeLists. The POSIX port includes <sys/capability.h>; libcap's
# headers and libcap.a are taken from the distribution's libcap-dev package by `apt-get
# download` + `dpkg-deb -x` into dev/root/, nothing is installed system-wide
# and no root is needed. The -L flag lets the linker find libcap.a there.
set -euo pipefail

commit=150146e3058a493d5accf6d5f76ff450468d7bd7
sha256=d1af346a5eadfc35dc240f315f757ca48010d53c5f415ed3c4711fa7eea878c9
url="https://github.com/EIPStackGroup/OpENer/archive/${commit}.tar.gz"

top=.interop-peers/enip-opener
[ -d modules/enip/tools ] || { echo "run from the repository root" >&2; exit 2; }
mkdir -p "$top/src" "$top/dev"
top=$(cd "$top" && pwd)
tarball="$top/opener-v2.3.tar.gz"
[ -f "$tarball" ] || curl -sSfL -o "$tarball" "$url"
echo "${sha256}  ${tarball}" | sha256sum -c -
# Unpack without the wrapper directory, so the layout is always src/source/.
if [ ! -f "$top/src/source/CMakeLists.txt" ]; then
    tar -xzf "$tarball" -C "$top/src" --strip-components=1
fi

# libcap headers: only <sys/capability.h> is needed at compile time.
if [ ! -f "$top/dev/root/usr/include/sys/capability.h" ]; then
    if [ -f /usr/include/sys/capability.h ]; then
        mkdir -p "$top/dev/root/usr"
        ln -sfn /usr/include "$top/dev/root/usr/include"
    else
        (cd "$top/dev" && apt-get download libcap-dev && dpkg-deb -x ./libcap-dev_*.deb root)
    fi
fi

cflags="-w -std=gnu11 -fcommon -fpermissive -Wno-incompatible-pointer-types -I$top/dev/root/usr/include"
cmake -S "$top/src/source" -B "$top/build" \
    -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
    -DOpENer_PLATFORM:STRING=POSIX \
    -DBUILD_SHARED_LIBS:BOOL=OFF \
    -DCMAKE_C_FLAGS="$cflags" \
    -DCMAKE_EXE_LINKER_FLAGS="-L$top/dev/root/usr/lib/x86_64-linux-gnu"
cmake --build "$top/build" -j "$(nproc)"
echo "OpENer 2.3 (commit ${commit}, sha256 ${sha256})" > "$top/VERSION"
ls -l "$top/build/src/ports/POSIX/OpENer"
