# `pgtypes` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-02** — New module: PostgreSQL data types for `pg`. The pinned server's type catalog
  (`catalog`, `oid.<name>`), codecs for bool, int2/4/8, the OID family (oid, xid, cid, oid8, xid8,
  the reg* types), float4/8 (the server's shortest round-trip text), the character types, `"char"`,
  bytea (hex and escape text) and uuid, and a dynamic `Value` decoded by type OID. Checked live
  against the PostgreSQL 19.0 server (`tools/interop.zig`: both formats of each value, and random
  bytes against the server's receive functions); the transcripts are replayed in `src/`.
