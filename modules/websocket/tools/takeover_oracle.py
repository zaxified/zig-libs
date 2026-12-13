# SPDX-License-Identifier: MIT
"""permessage-deflate context takeover (RFC 7692), two independent encoders.

Writes the goldens that `src/takeover_replay_test.zig` replays, by running
foreign code only; nothing is transcribed from our own output:

  python3 takeover_oracle.py gen <dir>
      <dir>/ws-server.bin    python-websockets 15.0.1 (BSD-3-Clause), server role, context takeover
                             both ways negotiated through its real handshake classes: the wire
                             stream of the server's frames (unmasked)
      <dir>/ws-client.bin    the same for the client's frames (masked)
      <dir>/zlib-msgs.bin    zlib 1.3.1 raw deflate, one compressobj kept over the whole list,
                             Z_SYNC_FLUSH per message, the trailing 00 00 ff ff stripped
                             (what browsers and `ws` put on the wire): u32le length, bytes
      stdout                 the RFC 7692 7.2.3.4 pair: message 1 closed with a FINAL block
                             (Z_FINISH), message 2 a new zlib stream primed with message 1
                             (zdict), as hex
  python3 takeover_oracle.py verify <ours.bin> client|server
      decodes a wire stream our `Conn` wrote (`WEBSOCKET_DUMP_TAKEOVER`) with
      python-websockets' extension (role = the reader's role) and compares with the list

The message list is `MSGS`; `takeover_replay_test.zig` mirrors it. Plain text is
`text(n, seed)` / `rand(n, seed)` over xorshift32, spelled out in both languages.
"""
import struct, sys, zlib

WORDS = ["alpha", "beta", "gamma", "delta", '{"id":', '"name":', "42,", "true", "null", '"x"',
         "hello", "world", "payload", "stream", "window", "deflate"]

def xs(x):
    x ^= (x << 13) & 0xffffffff
    x ^= x >> 17
    x ^= (x << 5) & 0xffffffff
    return x & 0xffffffff

def text(n, seed):
    x, out = seed, bytearray()
    while len(out) < n:
        x = xs(x)
        out += (WORDS[x % 16] + " ").encode()
    return bytes(out[:n])

def rand(n, seed):
    x, out = seed, bytearray()
    for _ in range(n):
        x = xs(x)
        out.append((x >> 8) & 0xff)
    return bytes(out)

# (is_text, kind, n, seed, fragments); a ping goes between fragments of every
# fragmented message.
MSGS = [
    (True, "text", 0, 1, 1),
    (True, "text", 1, 1, 1),
    (True, "text", 40, 2, 1),
    (False, "rand", 300, 9, 1),
    (True, "text", 600, 3, 1),
    (True, "text", 3000, 4, 3),
    (False, "rand", 33000, 5, 1),
    (True, "text", 600, 3, 1),
    (True, "text", 100, 3, 1),
    (True, "text", 40000, 8, 4),
    (False, "rand", 5000, 6, 1),
    (True, "text", 2, 7, 1),
]

def plain(m):
    return text(m[2], m[3]) if m[1] == "text" else rand(m[2], m[3])

def split(data, k):
    q = len(data) // k
    return [data[i * q:(i + 1) * q if i < k - 1 else len(data)] for i in range(k)]

def handshake():
    from websockets.client import ClientProtocol
    from websockets.server import ServerProtocol
    from websockets.uri import parse_uri
    from websockets.extensions.permessage_deflate import (
        ClientPerMessageDeflateFactory, ServerPerMessageDeflateFactory)
    c = ClientProtocol(parse_uri("ws://localhost/"), extensions=[ClientPerMessageDeflateFactory(
        server_no_context_takeover=False, client_no_context_takeover=False, compress_settings={"level": 6})])
    s = ServerProtocol(extensions=[ServerPerMessageDeflateFactory(
        server_no_context_takeover=False, client_no_context_takeover=False, compress_settings={"level": 6})])
    c.send_request(c.connect())
    s.receive_data(b"".join(c.data_to_send()))
    req = s.events_received()[0]
    resp = s.accept(req)
    s.send_response(resp)
    c.receive_data(b"".join(s.data_to_send()))
    c.events_received()
    assert c.extensions and s.extensions, "permessage-deflate was not negotiated"
    return c, s

def wire(p):
    out = bytearray()
    for m in MSGS:
        data = plain(m)
        send = p.send_text if m[0] else p.send_binary
        parts = split(data, m[4])
        if m[4] == 1:
            send(data)
        else:
            send(parts[0], fin=False)
            out += b"".join(p.data_to_send())
            p.send_ping(b"p")
            for i, part in enumerate(parts[1:], 1):
                p.send_continuation(part, fin=(i == len(parts) - 1))
                out += b"".join(p.data_to_send())
        out += b"".join(p.data_to_send())
    return bytes(out)

def gen(d):
    c, s = handshake()
    open(d + "/ws-server.bin", "wb").write(wire(s))
    open(d + "/ws-client.bin", "wb").write(wire(c))
    z = zlib.compressobj(6, zlib.DEFLATED, -15)
    out = bytearray()
    for m in MSGS:
        b = z.compress(plain(m)) + z.flush(zlib.Z_SYNC_FLUSH)
        assert b.endswith(b"\x00\x00\xff\xff")
        b = b[:-4]
        out += struct.pack("<I", len(b)) + b
    open(d + "/zlib-msgs.bin", "wb").write(out)
    m1 = b"Hello Hello Hello Hello"
    z1 = zlib.compressobj(6, zlib.DEFLATED, -15)
    f1 = z1.compress(m1) + z1.flush(zlib.Z_FINISH)
    z2 = zlib.compressobj(6, zlib.DEFLATED, -15, zdict=m1)
    f2 = z2.compress(m1) + z2.flush(zlib.Z_SYNC_FLUSH)
    print("m1 =", m1)
    print("final_block_msg1 =", f1.hex())
    print("msg2_primed_with_msg1 =", f2[:-4].hex(), "(plain = m1)")

def verify(path, reader_role):
    """Frames our `Conn` wrote, read by python-websockets in `reader_role`."""
    from websockets.frames import Opcode
    c, s = handshake()
    p = s if reader_role == "server" else c
    p.receive_data(open(path, "rb").read())
    msgs, cur = [], b""
    for ev in p.events_received():
        if ev.opcode in (Opcode.TEXT, Opcode.BINARY, Opcode.CONT):
            cur += ev.data
            if ev.fin:
                msgs.append(cur)
                cur = b""
    assert p.parser_exc is None, p.parser_exc
    want = [plain(m) for m in MSGS]
    assert msgs == want, "decoded %d messages, first difference at %d" % (
        len(msgs), next((i for i, (a, b) in enumerate(zip(msgs, want)) if a != b), min(len(msgs), len(want))))
    print("ok:", len(msgs), "messages")

if __name__ == "__main__":
    if sys.argv[1] == "gen":
        gen(sys.argv[2])
    else:
        verify(sys.argv[2], sys.argv[3])
