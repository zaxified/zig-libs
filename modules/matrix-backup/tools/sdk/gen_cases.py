#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cases for the matrix-sdk-crypto oracle, one JSON object a line."""
import json
import random

rng = random.Random(20261212)
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
ALGORITHM = "m.secret_storage.v1.aes-hmac-sha2"


def emit(**case):
    print(json.dumps(case, ensure_ascii=False))


def base58(data):
    n, out = int.from_bytes(data, "big"), ""
    while n:
        n, d = divmod(n, 58)
        out = BASE58[d] + out
    return out


def recovery(key, prefix=b"\x8b\x01", parity=0):
    raw = prefix + key
    for b in raw:
        parity ^= b
    return base58(raw + bytes([parity]))


def secrets():
    names = ["m.cross_signing.master", "m.cross_signing.self_signing", "m.megolm_backup.v1", "", "é name", "n" * 200]
    return [[rng.choice(names), "".join(rng.choice("abcXYZ019+/é\"\\\n") for _ in range(rng.choice([0, 1, 15, 16, 17, 43, 127, 128, 129, 1000])))]
            for _ in range(3)]


# New keys, drawn by the SDK.
for _ in range(40):
    emit(kind="storage", input=None, description=None, secrets=secrets())

# Passphrases, with every length around HMAC-SHA-512's block.
words = ["", "a", "It's a secret to everybody", "žluťoučký kůň", " spaced ", "x" * 127, "x" * 128, "x" * 129, "x" * 300]
for word in words:
    for salt in ("", "MmMsAlty", "é" * 70):
        for iterations in (1, 2, 60):
            emit(kind="storage", input=word, secrets=secrets()[:1],
                 description={"algorithm": ALGORITHM, "passphrase": {"algorithm": "m.pbkdf2", "salt": salt, "iterations": iterations}})

# Recovery keys: right, spaced, and wrong in every way.
bare = {"algorithm": ALGORITHM}
for n in range(150):
    key = rng.randbytes(32) if n > 3 else [b"\0" * 32, b"\xff" * 32, b"\0" * 31 + b"\1", b"\x80" + b"\0" * 31][n]
    text = recovery(key)
    kind = n % 10 if n > 3 else 0
    if kind == 1:
        text = "".join(c + rng.choice(["", " ", "\t", "\n", "  ", "\r", "\v", "\f"]) for c in text)
    elif kind == 2:
        at = rng.randrange(48)
        text = text[:at] + rng.choice(BASE58) + text[at + 1:]
    elif kind == 3:
        at = rng.randrange(48)
        text = text[:at] + rng.choice("0OIl-é") + text[at + 1:]
    elif kind == 4:
        text = text[:rng.randrange(48)]
    elif kind == 5:
        text = recovery(key, parity=rng.randrange(1, 256))
    elif kind == 6:
        text = recovery(key, prefix=bytes([0x8b ^ (1 << rng.randrange(8)), 1]))
    elif kind == 7:
        text = recovery(key, prefix=bytes([0x8b, 1 ^ (1 << rng.randrange(8))]))
    elif kind == 8:
        text = recovery(key[:rng.randrange(32)]) if n % 20 < 10 else recovery(key + b"\0")
    elif kind == 9:
        at = rng.randrange(47)
        text = text[:at] + text[at + 1] + text[at] + text[at + 2:]
    emit(kind="storage", input=text, description=bare, secrets=secrets()[:1])

for n in range(60):
    plain = "".join(rng.choice("abc{}\":,é\n") for _ in range(n * 3 % 101))
    emit(kind="backup", key=rng.randbytes(32).hex(), plain=plain)

for word in words:
    for rounds in (1, 3, 60):
        emit(kind="export", word=word, rounds=rounds, sessions=rng.randrange(3))
