# pg

A PostgreSQL client in Zig. Its goal is **libpq parity**, with no external dependency.

**Status: in development** (a new module, not an extraction). So far: the protocol codec, the
connection string with its environment and password file, and connecting over TCP or a Unix
socket with TLS and password/MD5/SCRAM authentication, in libpq's order and with libpq's
fallbacks, and queries over the simple and extended protocols with libpq's results, synchronous,
asynchronous and in pipeline mode. The plan and the deliberate refusals are in [SPEC.md](SPEC.md).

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
var r = try c.execParams("SELECT name FROM users WHERE id = $1", .{ .values = &.{"42"} });
defer r.deinit();
if (r.status == .fatal_error) {
    // r.errorField('C') is the SQLSTATE, r.errorField('M') the message.
} else if (r.ntuples == 1) {
    const name = r.value(0, 0); // null is SQL NULL; text as the server sent it
    _ = name;
}
```

Provenance: original work of the zig-libs authors (MIT). The wire format comes from the public
PostgreSQL protocol documentation. libpq (PostgreSQL License) is studied as a design reference
only and nothing is copied; the record is in this module's [`NOTICE`](NOTICE) (a provenance note,
no condition).

Third-party notices in a binary: beyond the MIT notice of zig-libs and of Zig's standard library,
a program built with `pg` carries material whose licence asks for a notice with the binary or its
documentation:
- the Unicode Character Database tables of `unitext` (SASLprep's NFKC and stringprep tables),
  Unicode License v3, notice in [`modules/unitext/NOTICE`](../unitext/NOTICE);
- through TLS, on x86-64 ELF with AVX2: `chachapoly`'s ChaCha20-Poly1305 assembly translated from
  `golang.org/x/crypto` (BSD-3-Clause, notice in [`modules/chachapoly/NOTICE`](../chachapoly/NOTICE)).
  `tlsclient`'s Encrypted Client Hello is a runtime path, so its ChaCha20-Poly1305 suite is
  compiled in. `hpke`'s Go-derived code (PQ KEMs, SHAKE KDFs, the one-stage key schedule) is
  not: ECH instantiates only the RFC 9180 X25519/HKDF suites, and `Kdf.one_stage` is decided at
  compile time.
