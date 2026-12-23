# http3

**HTTP/3** (RFC 9114), in development. What exists is the contract between HTTP/3 and the QUIC
connection under it: a set of functions a transport has to have, checked at compile time, so that the
transport can be replaced (our own `quic`, or one in the kernel) without the HTTP part noticing.
There is no HTTP in it yet.

- `transport.assertTransport(T)`: a compile error that names what `T` lacks or has wrong.
  `transport.contractError(T)` gives the same message as a value.
- `transport.Caps`: what a transport can do beyond the least, and what a session does where it cannot.
- `transport.Event`, `Closed`, `Readable`, `Priority`, the error sets; `transport.fitCode` for error
  codes of 32 bits.
- **Platform:** any. **Concurrency:** one owner per connection. Nothing allocates or does I/O.

## Use

```zig
const transport = @import("http3").transport;

fn Session(comptime T: type) type {
    comptime transport.assertTransport(T);
    return struct {
        fn handle(t: *T, e: transport.Event) !void {
            switch (e) {
                .readable => |id| while (true) {
                    const got = try t.peek(id);
                    if (got.bytes.len == 0 and !got.fin) break;
                    // … use got.bytes, then give them back:
                    t.consume(id, got.bytes.len);
                    if (got.fin) break;
                },
                else => {},
            }
        }
    };
}
```

The rules every function follows are at the head of [`src/transport.zig`](src/transport.zig); what a
session must not assume is a list in [`SPEC.md`](SPEC.md). A complete small transport and a function
over it: [`example/main.zig`](example/main.zig) (`zig build run-example-http3`).

## Not provided

Frames, a session, a server, a client, an adapter for a connection of `quic`: see the backlog in
[`SPEC.md`](SPEC.md).

## Verification

`scripts/modtest http3`; `HTTP3_FUZZ=10000 scripts/modtest http3 -Doptimize=ReleaseSafe` for the fuzz
driver.

Provenance: original work, written from RFC 9114 and RFC 9000, and for the kernel's manners from the public
description of its socket interface; no source of it was read.
