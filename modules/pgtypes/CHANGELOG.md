# `pgtypes` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **SECURITY:** `Registry.load` named `pg_type` and the other catalogs, `regtype`, `oid` and its operators without a schema, so a schema ahead of `pg_catalog` in `search_path` could make it fail or answer with its own rows. All are now qualified with `pg_catalog`.
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE:** the container binaries' payload cursor is `pg.wire.Reader` instead of a private copy of it; same results and errors.
- **2026-12-04** — Container binaries read through `pg.wire.Reader`; one `lowerHex` shared by scalar and network; the other hex digit reader is `std.fmt.charToDigit`. Same results.
- **2026-12-04** — **Tests:** a non-zero integer bound to a float4/float8 was not tested at all (the sign and the magnitude of `intToFloatExact`); a test now holds every width, both signs and the exactness limits. Delta audit of the aarch64 i256 fix: no code change.
- **2026-12-04** — **Fix (build, aarch64):** a build that binds an integer wider than 128 bits (an `i256`) to a float parameter aborted LLVM on aarch64 ("unsupported library call operation", full CI arm64 lane): `intToFloatExact` converted from the wide type itself. It now converts the checked `u128` magnitude and applies the sign. Same values and errors; no API change.
- **2026-12-03** — **Performance + Added:** measured against rust-postgres `postgres-types` 0.2.14 (new Rust side `tools/rust_bench`, codec-level `value_*` rows in `bench-pgtypes`) and brought within 1.11× of it: a one-dimensional binary array of int2/4/8, float4/8 or bool decodes straight into a slice (was a `Value` per element: 4.2× rust-postgres, now 0.55×); a parameter of a plain-scalar slice or of a scalar's natural type is written without a `Value`; `bindFor`'s parameters are written into a stack buffer and copied out once (was a growing buffer per value); `container.binaryLen` knows the fixed-length forms (an array's elements were encoded twice). New `map.encodeTo(w, gpa, reg, x, type_oid)`: one value as `bindFor` sends it, appended to the caller's `Writer` (`map.Encoded`: type, format, NULL); binary COPY writes through it. Bind of eight parameters 0.44× → 0.15× pgx. `columnInto`/`plainInto` are `inline` (a second caller had stopped LLVM inlining them: `scan` of four scalar columns went 0.82× → 1.08× pgx). Results and errors unchanged: the direct paths fall back to the general one for anything unusual, and tests hold their bytes and errors to it.
- **2026-12-03** — **Added:** binary COPY (`copy.zig`): `BinaryWriter` writes rows of Zig values
  into a `pg.conn.CopyIn` stream in the binary COPY format, `BinaryReader` reads a `CopyOut` stream
  into structs (`next`) or raw field bytes (`nextRaw`), typed by the caller's column OIDs, as pgx
  `CopyFrom` and rust-postgres `binary_copy`. A string for a non-text column is read by the type's
  text reader and written in binary; a type without a binary codec is `error.NotBinary`. New
  `map.encodeAs(gpa, reg, x, type_oid)` (one value as `bindFor` would send it, as a `map.Param`).
  Checked live: the interop's new step copy writes 300 rows of twelve types, reads them back and
  compares them and the server's text of them (2700 checks, 0 differ).
- **2026-12-03** — **Performance and Behaviour change:** `scan`/`scanValues` against pgx v5.11.0
  `pgtype` (new `tools/bench.zig`, `zig build bench-pgtypes`): 5.03× slower over integer columns
  and 2.09× over timestamps before, 0.87–0.95× after; the card reads ref 0.21–0.95×. `column`
  copies a value's bytes only when the target type can hold a pointer, decodes int2/4/8,
  float4/8 and bool straight into an integer, float or bool field, and fills `DateParts` in place;
  the column search compares the length and the comptime name first and tries column j first
  while the fields so far sat at their own positions (still the first column of a name); the
  scalar conversions branch instead of selecting between error unions. `scan` and `scanValues`
  are now `inline` (the struct is filled where the caller keeps it), so they cannot be taken as
  a runtime function pointer. Results and errors are unchanged: a test over the scalar pairs, a
  registry entry under a built-in OID, and a `pgtypes-map` fuzz oracle (`column` against `as`
  over a decode) hold the direct paths to the general one; delta mutation 21/21.
- **2026-12-03** — P3.h5: delta mutation audit (812 mutants over P3.h's code: 785 killed, 27
  argued) with `src/textsearch_test.zig` and `src/extension_test.zig`. Fixed: a tsvector text
  position number past 2^31 is read as the server reads it (a C int keeping its low 14 bits:
  `a:2147483649` is `'a':1`), it was refused. Documented: binary input's order of a repeated
  word's copies differs from the server's past a dozen lexemes (its sort is not stable). Card:
  Scope parity, no-panic sweep recorded, mutation 2959/3100 (141 eq).

- **2026-12-02** — P3.h4: no-panic sweep, class 2. `encodeBinary`/`formatText` of a hand-built
  value breaking decode's guarantees is a checked panic with a message in every build: an array's
  items not filling its dimensions (was an out-of-bounds read in text, malformed bytes in binary)
  or more than 6 of them, a numeric digit past 9999 (was `unreachable`) or an odd `raw`,
  `Bits.bytes` shorter than its length, a time/timetz outside a day or a zone past ±15:59,
  any wire length or count past 2^31-1 (`scalar.wireLen`). `bind` of an integer wider than 128
  bits as numeric (was a 48-byte buffer, `unreachable`); `time.toUnixMicros` null past i64. The
  map fuzz harness gains a caller codec (bytes handed over and written back unchanged).

- **2026-12-02** — P3.h3: caller codecs. A caller's type declaring `pgDecode` / `pgEncode` (and
  optionally `pg_oid`, `pg_binary`) is decoded and encoded by them in `scan`, `column`, `as`,
  `bind`, `bindFor`, `bindForIn` for any type OID, array items and composite attributes included
  (an item already decoded is re-encoded in the codec's format; inside an array parameter the
  codec writes text). New `map.EncodeError`, `resultFormatsFor(T, …)` (the format each field's
  codec reads). The example no longer calls tsvector a type without a codec (aclitem now).
  Live oracle: mapping 9 (point binary, aclitem text, their arrays), 0 differ.

- **2026-12-02** — P3.h2: contrib extension types (`extension.zig`): hstore and cube (binary and
  text both ways, the server's normalisation), ltree/lquery/ltxtquery (version byte and text),
  citext (`.text`). `Registry.Kind.extension`; `Registry.load` takes such a base type by its name
  and its send function (and its array). New `Value` tags `.hstore`, `.cube`, `.ltree`, `.lquery`,
  `.ltxtquery`; `bindForIn` sends them, and strings into an ltree array, under the registry's OID.
  Live oracle: values 520 / mapping 8 / receive 2680, 0 differ; fuzz 3M per harness clean.

- **2026-12-02** — P3.h1: tsvector and tsquery codecs (`textsearch.zig`; new `Value` tags
  `.tsvector`/`.tsquery`, `supports` true for them and their arrays), binary and text both ways
  with the server's normalisation, observed on the pinned server: text input sorts and joins
  lexemes, clamps positions, keeps the heavier weight and the first 256; binary input sorts lexemes
  stably, keeps a repeated word and position 0. tsquery text is parsed with the server's precedence
  and 32-operator limit and printed with its parenthesisation; `textsearch.link` builds the links a
  hand-made `TsQuery` needs. Live oracle: values 484 / receive 2600, 0 differ; fuzz found a NUL byte
  taken into a word by text input (now refused).

- **2026-12-02** — P3.g2 mutation audit (whole module): 83 new tests through the public API
  (`src/map_test.zig`, `src/codec_test.zig`, `src/container_test.zig`) for the behaviours no test
  pinned. Fix found by them: `bind`/`bindFor` leaked the result's first array when allocating the
  second or third failed (OutOfMemory sweep from the first allocation now).

- **2026-12-02** — P3.g (2): panic sweep and review fixes. Decoding: `decode` follows at most
  `max_depth` (32) nested containers, then `NestingTooDeep` (new error; an anonymous row nested in
  itself recursed without bound). `Registry`: `supports`/`textIsServers`/a range's subtype order are
  flags computed at `add`/`addMany` (new: one recomputation for many types)/`load`
  (`UserType.computed`, least fixpoint: a cycle is unsupported
  instead of endless recursion); `load` caps types per call and their depth (`InvalidCatalog`) and
  maps SQLSTATE 42704 from the query as well as from its row. Arrays: text bounds past i32 refused
  (was an i64 overflow); a user element type's delimiter from the registry (`Array.delim`; `;` for a
  domain over box). Multiranges sort in n log n, their text is checked in one pass. Encoding a
  nested value is linear (`binaryLen`), and the quoting scan stops at the first byte that needs
  quotes. numeric: a value of more than 32767 digit groups (text allows 36864) encodes with its
  count cut to 16 bits, as the server sends it; `numeric.max_ndigits` removed (unused; the server
  has no such receive limit). Mapping (`map.zig`): new `bindForIn` (registry: domain parameters as
  their base type under the domain's OID, user enums and arrays); `bindFor` sends a string for a
  bytea parameter as raw binary, a `Value` `.text` as text of the parameter's type, refuses a
  `Value`/bool/payload of another type (`TypeMismatch`) and lossy floats, sub-microsecond
  `DateParts`, a time of day for a date and an offset for a timestamp; a value goes binary only for a
  type with a codec, else as its text; `[]const [16]u8` binds as uuid[]. `as` adds `"char"`→u8,
  pg_lsn→u64, macaddr/macaddr8 arrays, int2vector/oidvector slices, exact float8→f32/f16, struct
  field defaults for a missing attribute, and refuses a positional row with more fields than the
  struct; numeric→`Decimal` no longer fails on a large display scale.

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
