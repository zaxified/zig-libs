#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cases for the vodozemac / matrix-sdk-qrcode oracle, one JSON object a line."""
import base64
import hashlib
import json
import random

rng = random.Random(20261212)
b64 = lambda b: base64.b64encode(b).decode().rstrip("=")
# An arbitrary fixed key; `src/vodozemac_test.zig` holds the private half.
OUR_PUBLIC = bytes.fromhex("f8a9535a2d2ff605e8e144d54f4ef5c62313a2055dbb21fddd3fd9c299eb015d")


def key(i):
    return hashlib.sha256(b"key%d" % i).digest()


def text(alphabet, low, high):
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(low, high)))


def party():
    return {
        "user": "@" + text("abcXYZ019._=-/+|é", 0, 12) + ":" + text("abc09.-", 1, 12),
        "device": text("ABCDEFGHIJ0123456789|, ", 1, 12),
    }


def emit(**case):
    print(json.dumps(case, ensure_ascii=False))


for n in range(120):
    starter, accepter = party(), party()
    keys = [{"id": "ed25519:" + rng.choice([text("ABCDEFGHIJ", 10, 10), b64(key(n * 8 + i)), text("Aa+/,~|é", 1, 4)]),
             "public": b64(key(n * 8 + i))} for i in range(rng.randint(1, 4))]
    emit(kind="sas", our_public=b64(OUR_PUBLIC), starter=starter, accepter=accepter,
         we_are=rng.choice(["starter", "accepter"]), flow=rng.choice(["$" + text("abcXYZ_-", 43, 43), text("xyz019.", 1, 20)]),
         keys=list({k["id"]: k for k in keys}.values()),
         start={"method": "m.sas.v1", "from_device": starter["device"], "hashes": ["sha256"],
                "key_agreement_protocols": ["curve25519-hkdf-sha256"], "message_authentication_codes": ["hkdf-hmac-sha256.v2"],
                "short_authentication_string": ["decimal", "emoji"], "transaction_id": text("abc\"\\\n\té", 0, 8), "n": n})

# Base points of small scalars would need curve code here; these y coordinates are valid points (checked by the oracle).
GOOD = [key(i) for i in range(16)]


def qr(mode=0, flow="$flow:example.org".encode(), first=None, second=None, secret=b"01234567", version=2, magic=b"MATRIX", length=None):
    length = len(flow) if length is None else length
    return magic + bytes([version, mode]) + length.to_bytes(2, "big") + flow + (first or GOOD[0]) + (second or GOOD[1]) + secret


# The identity, then many hashes: about half are points, so both verdicts occur.
ONE = (1).to_bytes(32, "little")
codes = [qr(mode=m, first=ONE, second=ONE, flow=f, secret=s)
         for m in (0, 1, 2, 3, 255) for f in (b"", b"a", "é".encode(), b"x" * 300, b"\xff") for s in (b"", b"0123456", b"01234567", b"s" * 33)]
codes += [qr(first=a, second=ONE) for a in GOOD] + [qr(first=ONE, second=b) for b in GOOD]
# Coordinates at and above the field prime, the sign bit with x = 0, all ones.
P = 2**255 - 19
for y in (0, 1, 2, P - 1, P, P + 1, P + 18, 2**255 - 1):
    for sign in (0, 1):
        codes.append(qr(first=(y | sign << 255).to_bytes(32, "little"), second=ONE))
codes += [qr(first=ONE, second=ONE, version=v) for v in (0, 1, 3)]
codes += [qr(first=ONE, second=ONE, magic=m) for m in (b"MATRIx", b"matrix", b"XMATRI")]
codes += [qr(first=ONE, second=ONE, length=n) for n in (0, 16, 18, 25, 26, 65535)]
whole = qr(first=ONE, second=ONE)
codes += [whole[:n] for n in range(len(whole))]
for code in codes:
    emit(kind="qr", bytes=code.hex())
