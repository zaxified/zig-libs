#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""NETCONF over TLS and Call Home against OpenSSL's TLS stack.

Starts `openssl s_server` (mutual certificates, the fixtures of src/testdata)
behind a minimal NETCONF responder, and for call home a TCP relay that connects
to the module's listener the way a device would; then runs the module's tests
with the variables that enable the live ones. Run from the repository root:

    python3 -I modules/netconf/tools/openssl_interop.py

Three cases: a direct TLS 1.3 session, a TLS 1.2 call home with a pinned
certificate, and a TLS 1.2 call home from a device the list does not name, where
the relay checks that our client certificate never crossed the wire (in TLS 1.2
it would be in the clear).
"""
import base64
import os
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "..", "src", "testdata")
BASE = "urn:ietf:params:xml:ns:netconf:base:1.0"
results = {}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def s_server(port, version, log):
    return subprocess.Popen(
        ["openssl", "s_server", "-accept", "127.0.0.1:%d" % port, "-naccept", "1", "-quiet", "-" + version,
         "-cert", os.path.join(DATA, "server.crt"), "-key", os.path.join(DATA, "server.key"),
         "-CAfile", os.path.join(DATA, "ca.crt"), "-Verify", "2", "-verify_return_error"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log)


def netconf(proc, name):
    """The NETCONF server on s_server's pipes."""
    buf = bytearray()

    def fill():
        data = os.read(proc.stdout.fileno(), 65536)
        buf.extend(data)
        return bool(data)

    def send(data):
        proc.stdin.write(data)
        proc.stdin.flush()

    hello = ('<hello xmlns="%s"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability>'
             '<capability>urn:ietf:params:netconf:base:1.1</capability></capabilities>'
             '<session-id>7</session-id></hello>]]>]]>' % BASE)
    send(hello.encode())
    while b"]]>]]>" not in buf:
        if not fill():
            return
    del buf[:buf.index(b"]]>]]>") + 6]
    results[name + " hello"] = True
    message = bytearray()
    while True:
        while True:
            head = buf.find(b"\n", 1)
            if len(buf) >= 4 and buf.startswith(b"\n##\n"):
                del buf[:4]
                break
            if len(buf) >= 4 and buf.startswith(b"\n#") and head > 0:
                size = int(buf[2:head])
                if len(buf) >= head + 1 + size:
                    message.extend(buf[head + 1:head + 1 + size])
                    del buf[:head + 1 + size]
                    continue
            if not fill():
                return
        text = message.decode()
        message.clear()
        ident = text.split('message-id="', 1)[1].split('"', 1)[0]
        reply = ('<rpc-reply message-id="%s" xmlns="%s"><ok/></rpc-reply>' % (ident, BASE)).encode()
        send(b"\n#%d\n%s\n##\n" % (len(reply), reply))
        results[name + " rpcs"] = results.get(name + " rpcs", 0) + 1
        if "close-session" in text:
            return


def pump(src, dst, seen):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            if seen is not None:
                seen.extend(data)
            dst.sendall(data)
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def relay(our_port, server_port, name, sent_by_us):
    """Connect to the listener as a device does, then to s_server."""
    deadline = time.time() + 120
    while True:
        try:
            ours = socket.create_connection(("127.0.0.1", our_port))
            break
        except OSError:
            if time.time() > deadline:
                return
            time.sleep(0.05)
    theirs = socket.create_connection(("127.0.0.1", server_port))
    results[name + " relayed"] = True
    up = threading.Thread(target=pump, args=(ours, theirs, sent_by_us), daemon=True)
    up.start()
    pump(theirs, ours, None)
    up.join(10)


def main():
    scratch = os.path.join(os.getcwd(), ".zig-cache", "netconf-interop")
    os.makedirs(scratch, exist_ok=True)
    pem = open(os.path.join(DATA, "client.crt")).read()
    client_der = base64.b64decode("".join(line for line in pem.splitlines() if "-----" not in line))

    env = dict(os.environ)
    procs, threads, sent = [], [], {}
    for name, version, variable in (("direct", "tls1_3", "NETCONF_TLS_SERVER_PORT"),
                                    ("callhome", "tls1_2", "NETCONF_CALLHOME_PORT"),
                                    ("unknown", "tls1_2", "NETCONF_CALLHOME_UNKNOWN_PORT")):
        port = free_port()
        log = open(os.path.join(scratch, name + ".log"), "wb")
        proc = s_server(port, version, log)
        procs.append(proc)
        threads.append(threading.Thread(target=netconf, args=(proc, name), daemon=True))
        if name == "direct":
            env[variable] = str(port)
        else:
            ours = free_port()
            env[variable] = str(ours)
            sent[name] = bytearray()
            threads.append(threading.Thread(target=relay, args=(ours, port, name, sent[name]), daemon=True))
    for t in threads:
        t.start()
    try:
        # Not scripts/modtest: it puts this module's tests in a network namespace of
        # their own, where the peers started here cannot be reached.
        rc = subprocess.run(["zig", "build", "test-netconf", "-Dfresh-run", "--summary", "all"],
                            env=env, timeout=200).returncode
    except subprocess.TimeoutExpired:
        rc = -1
        print("the tests did not end within 200 s")
    finally:
        for proc in procs:
            proc.kill()
            proc.wait()
    print(subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip())
    print(results)
    checks = {
        "tests": rc == 0,
        "direct session": results.get("direct rpcs", 0) == 2,
        "call home session": results.get("callhome rpcs", 0) == 2,
        "our certificate went to the known device": client_der in bytes(sent["callhome"]),
        "unknown device reached": results.get("unknown relayed", False),
        "no certificate of ours to the unknown device": client_der not in bytes(sent["unknown"]),
        "no hello to the unknown device": not results.get("unknown hello", False),
    }
    for what, ok in checks.items():
        print("%-48s %s" % (what, "ok" if ok else "FAIL"))
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
