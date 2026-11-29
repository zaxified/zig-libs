# pg

A PostgreSQL client in Zig. Its goal is **libpq parity**, with no external dependency.

**Status: in development** (a new module, not an extraction). So far it provides only the
message framing of the frontend/backend protocol (`pg.frame`). The plan and the deliberate
refusals are in [SPEC.md](SPEC.md).

**Model after:** libpq, PostgreSQL 19.0 (`pg.libpq_version`). libpq is the behaviour reference,
and the protocol documentation defines the wire format.

## Use

```zig
const pg = @import("pg");

// Split the next backend message off a receive buffer.
switch (try pg.frame.next(buf, 1 << 20)) {
    .need => |total| {}, // read until `buf` holds `total` bytes
    .message => |m| {
        // m.msg.tag, m.msg.payload; drop m.consumed bytes from `buf`
    },
}
```

Provenance: original work of the zig-libs authors (MIT). The wire format comes from the public
PostgreSQL protocol documentation. libpq (PostgreSQL License) is studied as a design reference
only and nothing is copied; the record is in this module's [`NOTICE`](NOTICE) (a provenance note,
no condition).
