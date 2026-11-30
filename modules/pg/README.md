# pg

A PostgreSQL client in Zig. Its goal is **libpq parity**, with no external dependency.

**Status: in development** (a new module, not an extraction). So far: the protocol codec, the
connection string with its environment and password file, and connecting over TCP or a Unix
socket with TLS and password/MD5/SCRAM authentication, in libpq's order and with libpq's
fallbacks. Queries come next. The plan and the deliberate refusals are in [SPEC.md](SPEC.md).

**Model after:** libpq, PostgreSQL 19.0 (`pg.libpq_version`). libpq is the behaviour reference,
and the protocol documentation defines the wire format.

## Use

```zig
const pg = @import("pg");

// A connection string, completed as libpq completes it (environment,
// service file, password file, defaults), then connected.
var parsed = try pg.conninfo.parse(gpa, "host=db.example.com sslmode=verify-full user=app");
defer parsed.deinit();
var resolved = try pg.config.resolve(gpa, &parsed, env, null); // env: pg.config.Environment
defer resolved.deinit();
var diag: pg.conn.Diagnostic = .{};
const c = try pg.conn.connect(gpa, io, &resolved, .{ .env = env }, &diag);
defer c.close();
// c.parameter("server_version"), c.sslInUse(); c.reader()/c.writer()/c.flush()
// carry the protocol from here (pg.wire encodes and decodes it).
```

Provenance: original work of the zig-libs authors (MIT). The wire format comes from the public
PostgreSQL protocol documentation. libpq (PostgreSQL License) is studied as a design reference
only and nothing is copied; the record is in this module's [`NOTICE`](NOTICE) (a provenance note,
no condition).
