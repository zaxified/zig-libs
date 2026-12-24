#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Print SipHash-1-3 vectors from CPython, an implementation of its own.

CPython 3.11 and later hash `bytes` with SipHash-1-3 (`sys.hash_info`). The key
is the process's hash secret: all zero with PYTHONHASHSEED=0, and with another
seed the first 16 octets of the linear congruential generator in
`Python/bootstrap_hash.c` (`lcg_urandom`), recomputed here.

Run: python3 gen_kat.py   (writes the `vectors` table of src/root.zig to stdout)
"""
import os
import subprocess
import sys

LENGTHS = [1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64]
SEEDS = [0, 42]


def key_of(seed: int) -> bytes:
    if seed == 0:
        return bytes(16)
    x, out = seed, bytearray()
    for _ in range(16):
        x = (x * 214013 + 2531011) & 0xFFFFFFFF
        out.append((x >> 16) & 0xFF)
    return bytes(out)


def main() -> None:
    if not sys.hash_info.algorithm.startswith("siphash13"):
        sys.exit("needs a CPython whose bytes hash is SipHash-1-3")
    child = "import sys\nfor n in %r: print(hash(bytes(range(n))) & (2**64 - 1))" % (LENGTHS,)
    for seed in SEEDS:
        env = dict(os.environ, PYTHONHASHSEED=str(seed))
        # -R and -I would override PYTHONHASHSEED, so neither is passed.
        out = subprocess.check_output([sys.executable, "-c", child], env=env)
        key = key_of(seed)
        for n, h in zip(LENGTHS, out.split()):
            print('    .{ .key = "%s".*, .len = %d, .hash = 0x%016x },' % (
                "".join("\\x%02x" % b for b in key), n, int(h)))


if __name__ == "__main__":
    main()
