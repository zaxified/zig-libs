# `pgtypes` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-02** — P3.g (1): deterministic fuzz driver (`src/fuzz_test.zig`, PGTYPES_FUZZ:
  `pgtypes-binary`, `pgtypes-text`, `pgtypes-map`) over the recorded server values. Fixes from
  its findings, each pinned against the server: `bind` sends a value whose type it cannot name (an
  array of a user's type, a user's multirange) or a `Value` `.text` as text with OID 0, never
  binary under OID 0; box text input reorders its corners, line and circle text refuse a zero line
  and a negative radius (as the server's input); numeric binary input is kept as the server stores
  it (digits past dscale cut, zero digits trimmed), so numrange bounds order as the server's;
  daterange refuses a canonical bound past the last date; numeric text takes 131072 integer digits.
  Correction to P3.f: pg_snapshot's binary input is the same as txid_snapshot's (a transaction
  equal to xmax taken, repeats dropped); one codec serves both. New test dependency: `testkit`.

- **2026-12-02** — P3.f: every catalog type is accounted for (SPEC.md coverage ledger). New codecs
  (`system.zig`): int2vector, oidvector, pg_snapshot and txid_snapshot; void, cstring, `_record`,
  and anyarray/anycompatiblearray (binary, the element type from the data). In text, a type without
  a codec now decodes as `.text` (an array of such as an array of `.text`) instead of
  `UnsupportedType`: tsvector, tsquery, aclitem, the planner/statistics types, extension types,
  money and an anonymous record's text. `resultFormats` asks text for anyarray. The element/field
  OID rule is refined to OID < 10000 (pg_class checked, catalog row types such as pg_am not).
  Oracle: 448 values and 2480 receive inputs, 0 differ; it found that the server's receive refuses
  the empty int2vector/oidvector its send writes, and that txid_snapshot's binary input is laxer than
  pg_snapshot's.

- **2026-12-02** — P3.e: the mapping layer (`map.zig`): `scan` a row into a struct by column name,
  `as` one value into a Zig type (integers by range, floats without loss, strings, uuid, Zig enums,
  slices, composites into structs, numeric into `decimal.Decimal`/`BigDecimal`, dates and
  timestamps into `datefmt.DateParts`, the module's own types), `bind`/`bindFor` Zig values into
  `pg.conn.Args` (OIDs from the Zig types, or converted to a prepared statement's parameter types),
  `resultFormats`; `time` gains Unix-microsecond and calendar-part conversions. New dependency:
  `decimal`. Oracle: a mapping step scans a typed row (text and binary results) and binds the same
  values as statement parameters and scans them back, 0 differ.

- **2026-12-02** — P3.d2: `Registry` of user-defined types — enums, composites (records), domains,
  their arrays, ranges (no canonical function) and multiranges — loaded from the server's catalog
  (`load`, with what each type is built from and its array type) or added by hand; anonymous
  `record` and `unknown` decode too. Receive rule found by the live differential and pinned with
  binary COPY: an array's element type and a record field's type are held to the expected OID only
  when that is a built-in type. Oracle (now creates enum, composite, nested composite, domain,
  float8 range and a table with a dropped column): 419 values and 2320 receive inputs, 0 differ;
  the loaded registry is recorded (`testdata/types.tsv`) and replayed.

- **2026-12-02** — P3.d1: arrays of every supported element type (N dimensions, lower bounds,
  NULLs, the delimiter and quoting), the built-in ranges and multiranges (`container.zig`), with the
  server's canonical form on receive (discrete `[a,b)`, empty detection, multirange sort and merge);
  `numeric.compare`, `supports`. Receive rules taken from the live differential: an array's upper
  bound must stay below 2^31-1; a daterange's ±infinity is not stepped and keeps its inclusive flag.
  Oracle: 375 values and 2000 receive inputs (structured array, range and multirange generators),
  0 differ.

- **2026-12-02** — P3.c: date, time, timetz, timestamp, timestamptz, interval (`time.zig`, over
  `datefmt`): integer datetimes, infinity, BC years, 24:00:00, the server's range checks on
  receive; text under DateStyle ISO and IntervalStyle postgres (other styles refused), timestamptz
  read at any offset and written in UTC. Oracle: 274 values and 1640 receive inputs (values near
  the range edges), 0 differ.
- **2026-12-02** — P3.b: numeric (exact `Numeric` wire form, the server's text and normalisation),
  money (binary only), bit/varbit, json/jsonb/jsonpath/xml, pg_lsn, tid, inet/cidr (`netaddr`),
  macaddr/macaddr8, and the geometric types (point, line, lseg, box, path, polygon, circle);
  `textIsServers`. Receive rules taken from the live differential: macaddr8 widens 6 bytes to
  EUI-64, a line with A = B = 0 (within 1e-6) and a negative circle radius are refused, box corners
  are reordered, paths and polygons need a point, an IPv4-compatible IPv6 address is written
  `::a.b.c.d`. Oracle: 209 values and 1400 receive inputs, 0 differ.
- **2026-12-02** — New module: PostgreSQL data types for `pg`. The pinned server's type catalog
  (`catalog`, `oid.<name>`), codecs for bool, int2/4/8, the OID family (oid, xid, cid, oid8, xid8,
  the reg* types), float4/8 (the server's shortest round-trip text), the character types, `"char"`,
  bytea (hex and escape text) and uuid, and a dynamic `Value` decoded by type OID. Checked live
  against the PostgreSQL 19.0 server (`tools/interop.zig`: both formats of each value, and random
  bytes against the server's receive functions); the transcripts are replayed in `src/`.
