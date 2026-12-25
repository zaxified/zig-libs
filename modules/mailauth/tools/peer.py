#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The dkimpy side of `zig build interop-mailauth`.

    peer.py verify RECORD < MESSAGE         the status of the ARC chain and dkimpy's reason
    peer.py seal KEY AUTHSERV_ID < MESSAGE  the ARC set dkimpy adds to MESSAGE

KEY is a file with a PKCS#1 PEM. dkimpy takes the results, and the status of the chain, from the
`Authentication-Results` field of AUTHSERV_ID in MESSAGE.
"""
import sys

import dkim


def read(path):
    with open(path, "rb") as f:
        return f.read()


def main():
    message = sys.stdin.buffer.read()
    if sys.argv[1] == "verify":
        record = read(sys.argv[2])
        status, _, reason = dkim.arc_verify(message, dnsfunc=lambda name, timeout=5: record)
        print((status or b"ended").decode(), reason)
    elif sys.argv[1] == "seal":
        fields = dkim.arc_sign(message, b"sel", b"example.com", read(sys.argv[2]), sys.argv[3].encode())
        if len(fields) != 3:
            sys.exit("dkimpy did not seal")
        sys.stdout.buffer.write(b"".join(f.rstrip(b"\r\n") + b"\r\n" for f in fields))
    else:
        sys.exit(__doc__)


main()
