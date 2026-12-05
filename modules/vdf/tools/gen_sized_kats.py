#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Recipe for the per-width `eval` KATs in `src/sized_test.zig`.

Moduli: fresh `openssl genrsa` keys of 1024/3072/4096 bits (any odd N works for a
value KAT; the factorization being known is irrelevant here). Expected values:
`y = canon(5^(2^T) mod N)`, `canon(v) = min(v, N-v)`, computed with Python's
big integers (`pow`), a foreign implementation -- never with this module.

    python3 modules/vdf/tools/gen_sized_kats.py > /tmp/sized_kats.txt
"""
import subprocess

T = 1000
for bits in (1024, 3072, 4096):
    pem = subprocess.run(["openssl", "genrsa", str(bits)], capture_output=True, check=True).stdout
    out = subprocess.run(["openssl", "rsa", "-noout", "-modulus"], input=pem,
                         capture_output=True, check=True).stdout.decode().strip()
    n_hex = out.split("=")[1].lower()
    n = int(n_hex, 16)
    assert n.bit_length() == bits
    y = pow(5, 1 << T, n)
    y = min(y, n - y)
    w = bits // 4
    print(f"// {bits} bits, T = {T}")
    print(f'const n{bits}_hex = "{n_hex}";')
    print(f'const y{bits}_hex = "{y:0{w}x}";')
