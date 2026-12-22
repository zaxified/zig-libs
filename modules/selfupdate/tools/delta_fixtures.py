#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Regenerates the delta fixtures of src/tests.zig with the `zstd` command (1.5.7).

    hw run -- python3 -I modules/selfupdate/tools/delta_fixtures.py

Prints `old_sha`, `new_sha` and `cli_patch_hex` (a patch made by
`zstd --patch-from=old new`), and checks that `zstd -d --patch-from=old` gives `new`
back. The two files are made by `files()`, which `fixtureFiles` in tests.zig repeats.
The other direction (a patch made by `publish` applied by the command) is a test that
runs the `zstd` command when it is installed; it is skipped otherwise.
"""
import hashlib, os, subprocess, sys, tempfile


def xorshift(seed, n):
    s = seed & 0xFFFFFFFF
    out = bytearray()
    for _ in range(n):
        s ^= (s << 13) & 0xFFFFFFFF
        s ^= s >> 17
        s ^= (s << 5) & 0xFFFFFFFF
        out.append(s & 0xFF)
    return bytes(out)


def files():
    old = xorshift(1, 6000)
    new = old[:2500] + b"inserted for the new version: 1.1.0" + old[2500:5000] + xorshift(2, 500)
    return old, new


def main():
    old, new = files()
    with tempfile.TemporaryDirectory() as d:
        p = lambda n: os.path.join(d, n)
        open(p("old"), "wb").write(old)
        open(p("new"), "wb").write(new)
        subprocess.run(["zstd", "-q", "--patch-from=" + p("old"), "-19", p("new"), "-o", p("patch")], check=True)
        subprocess.run(["zstd", "-q", "-d", "--patch-from=" + p("old"), p("patch"), "-o", p("back")], check=True)
        assert open(p("back"), "rb").read() == new
        patch = open(p("patch"), "rb").read()
    print("old_sha =", hashlib.sha256(old).hexdigest())
    print("new_sha =", hashlib.sha256(new).hexdigest())
    print("patch_len =", len(patch))
    print("cli_patch_hex =", patch.hex())


if __name__ == "__main__":
    sys.exit(main())
