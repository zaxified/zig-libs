// SPDX-License-Identifier: MIT

//! PostgreSQL data types for `pg`: the binary and text wire forms of the
//! built-in types, decoded into Zig values and encoded from them.
//!
//! Three layers (SPEC.md):
//!
//!   - codecs, one namespace per type (`scalar.int4`, `scalar.float8`, …), each
//!     with `decodeBinary` / `decodeText` / `encodeBinary` / `formatText`: pure
//!     functions over the bytes a column or parameter carries;
//!   - `Value` and `decode(oid, format, bytes)`: the codec chosen by the
//!     column's type OID at run time (arrays, ranges and multiranges
//!     included; user-defined types through a `Registry`);
//!   - mapping a row into a struct and binding Zig values as parameters,
//!     over `pg`'s `Rows`, `Statement` and `Args` (`map`).
//!
//! The behaviour reference is the server of the pinned release
//! (`pg.libpq_version`): every codec reads exactly what the server's binary
//! receive function accepts and writes exactly the server's send and output
//! forms, checked live by `tools/interop.zig`.

const std = @import("std");

pub const meta = .{
    .doc = "PostgreSQL data types for `pg` (in development): binary and text codecs of the built-in types, checked live against the server",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "the PostgreSQL 19.0 server's send/receive and output functions, observed as a black box; API shape after pgx pgtype and rust-postgres postgres-types",
    .deps = .{ "pg", "netaddr", "datefmt", "decimal" }, // pg: the wire Format, Conn for Registry.load, Row/Field/Args for the mapping; netaddr: inet/cidr addresses; datefmt: the civil calendar of dates and timestamps; decimal: numeric as Decimal/BigDecimal
};

pub const scalar = @import("scalar.zig");
pub const numeric = @import("numeric.zig");
pub const network = @import("network.zig");
pub const geometric = @import("geometric.zig");
pub const time = @import("time.zig");
/// Arrays, ranges and multiranges.
pub const container = @import("container.zig");
/// int2vector, oidvector, pg_snapshot.
pub const system = @import("system.zig");
/// tsvector, tsquery.
pub const textsearch = @import("textsearch.zig");
/// hstore, ltree, lquery, ltxtquery, cube, citext (through a `Registry`).
pub const extension = @import("extension.zig");
pub const catalog = @import("gen/types.zig");
/// The OID of each built-in type, by name (`oid.int4`, `oid._text`, …).
pub const oid = catalog.oid;

const value = @import("value.zig");
pub const Value = value.Value;
pub const Format = value.Format;
pub const DecodeError = value.DecodeError;
pub const decode = value.decode;
pub const encodeBinary = value.encodeBinary;
pub const formatText = value.formatText;
pub const lookup = value.lookup;
pub const isReg = value.isReg;
pub const textIsServers = value.textIsServers;
pub const supports = value.supports;
/// The deepest container nesting `decode` follows (`NestingTooDeep` past it).
pub const max_depth = value.max_depth;
/// User-defined types (enums, composites, domains, their arrays and
/// ranges), loaded from the server or added by hand.
pub const Registry = @import("registry.zig").Registry;

/// L2: rows into structs, Zig values into parameters (`map.zig`).
pub const map = @import("map.zig");
/// Binary COPY rows over `pg.conn.CopyIn` / `CopyOut` (`BinaryWriter`, `BinaryReader`).
pub const copy = @import("copy.zig");
pub const scan = map.scan;
pub const as = map.as;
pub const bind = map.bind;
pub const bindFor = map.bindFor;
pub const bindForIn = map.bindForIn;
pub const resultFormats = map.resultFormats;
pub const resultFormatsFor = map.resultFormatsFor;

/// Transcripts recorded from the live server, replayed with no server.
const replay = @import("replay_test.zig");

test {
    _ = scalar;
    _ = numeric;
    _ = network;
    _ = geometric;
    _ = time;
    _ = container;
    _ = system;
    _ = textsearch;
    _ = extension;
    _ = @import("registry.zig");
    _ = map;
    _ = copy;
    _ = value;
    _ = replay;
    _ = @import("fuzz_test.zig");
    _ = @import("map_test.zig");
    _ = @import("codec_test.zig");
    _ = @import("container_test.zig");
    _ = @import("sweep_test.zig");
    _ = @import("textsearch_test.zig");
    _ = @import("extension_test.zig");
}
