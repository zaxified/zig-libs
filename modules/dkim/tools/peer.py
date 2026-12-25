#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The dkimpy side of `zig build interop-dkim`.

    peer.py verify RECORD < MESSAGE        one line "True"/"False" per DKIM-Signature
    peer.py sign ALG HDR BODY KEY LENGTH < MESSAGE     the message with dkimpy's signature
    peer.py goldens OUTDIR RSAKEY EDSEED   writes the signed messages of src/testdata

ALG is rsa-sha256 or ed25519-sha256, HDR/BODY simple or relaxed, KEY a file holding a PKCS#1
PEM or a base64 Ed25519 seed, LENGTH 1 to write l=.
"""
import sys

import dkim

DOMAIN = b"example.com"
SELECTOR = b"sel"
MESSAGE = (b"Received: by one\r\nReceived: by two\r\n"
           b"From: Joe <joe@example.com>\r\nTo: Suzie <suzie@example.net>\r\n"
           b"Subject:  Is \t dinner\r\n\tready?  \r\n"
           b"Date: Fri, 11 Jul 2003 21:00:37 -0700\r\n\r\n"
           b"Hi.  \r\n\r\nWe lost \t the game.\r\n8bit: \xc4\x8d\r\n\r\n\r\n")


def sign(message, alg, header, body, key, length):
    return dkim.sign(message, SELECTOR, DOMAIN, key, canonicalize=(header.encode(), body.encode()),
                     signature_algorithm=alg.encode(), length=length) + message


def read(path):
    with open(path, "rb") as f:
        return f.read()


def main():
    what = sys.argv[1]
    if what == "verify":
        record = read(sys.argv[2]).strip()
        message = sys.stdin.buffer.read()
        count = sum(1 for line in message.split(b"\r\n\r\n", 1)[0].split(b"\r\n")
                    if line.lower().startswith(b"dkim-signature:"))
        for i in range(count):
            print(dkim.DKIM(message).verify(idx=i, dnsfunc=lambda name, timeout=5: record))
    elif what == "sign":
        alg, header, body, key, length = sys.argv[2:7]
        sys.stdout.buffer.write(sign(sys.stdin.buffer.read(), alg, header, body, read(key).strip(), length == "1"))
    elif what == "goldens":
        out, rsa_key, ed_seed = sys.argv[2], read(sys.argv[3]), read(sys.argv[4]).strip()
        for name, alg, header, body, key, length in (
                ("rsa_relaxed", "rsa-sha256", "relaxed", "relaxed", rsa_key, False),
                ("rsa_simple", "rsa-sha256", "simple", "simple", rsa_key, False),
                ("ed_relaxed_simple", "ed25519-sha256", "relaxed", "simple", ed_seed, False),
                ("ed_length", "ed25519-sha256", "relaxed", "relaxed", ed_seed, True)):
            with open(f"{out}/testdata_dkimpy_{name}.eml", "wb") as f:
                f.write(sign(MESSAGE, alg, header, body, key, length))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
