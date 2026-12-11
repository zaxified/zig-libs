// SPDX-License-Identifier: MIT

//! The `pgoutput` logical decoding plugin's messages (PostgreSQL
//! documentation, "Logical Replication Message Formats"), protocol versions 1
//! to 4: what `XLogData.data` holds on a slot created with `pgoutput`.
//!
//! `Decoder.decode` reads one message without allocating: names, prefixes,
//! GIDs, column lists and tuple values are slices of the input, valid as long
//! as it is (`pg.conn.CopyBoth.next` lends it until the next read). Inside a
//! streamed transaction (between Stream Start and Stream Stop) the data
//! messages carry the transaction's xid; the decoder keeps that one bit of
//! state. A Relation message describes the columns later rows refer to by
//! relation OID; `RelationCache` keeps owned copies for that.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Lsn = @import("lsn.zig").Lsn;
const pg = @import("pg");

pub const Error = error{
    /// A message cut short, with bytes left over, or with a field outside
    /// what the format allows.
    MalformedMessage,
    /// A first byte the protocol does not define.
    UnknownMessage,
    /// Stream Start inside a stream, Stream Stop outside one.
    StreamOutOfOrder,
};

/// What START_REPLICATION passes to the plugin (`commands.startReplication`'s
/// `plugin_options`, through `Options.list`).
pub const Options = struct {
    /// 1: the base protocol; 2 (PostgreSQL 14): streaming of in-progress
    /// transactions; 3 (15): two-phase commit; 4 (16): parallel streaming.
    /// Null: the lowest version the other options need (1 for none of
    /// them), so a server too old for a feature that was not asked for still
    /// takes the request.
    proto_version: ?u3 = null,
    /// The publications to replicate (at least one).
    publication_names: []const []const u8,
    /// Column values in the types' binary format (`b` in TupleData).
    binary: bool = false,
    /// `pg_logical_emit_message` messages (`M`).
    messages: bool = false,
    streaming: Streaming = .off,
    /// Prepared transactions as such (proto 3+, a slot created with
    /// TWO_PHASE).
    two_phase: bool = false,
    /// `none`: only changes without a replication origin; `any`: all.
    origin: ?enum { none, any } = null,

    pub const Streaming = enum { off, on, parallel };

    /// The longest `publication_names` value `list` builds.
    pub const max_names_len = 4096;

    pub const List = struct {
        items: [7]Option = undefined,
        len: usize = 0,
        names: [max_names_len]u8 = undefined,

        pub fn slice(l: *const List) []const Option {
            return l.items[0..l.len];
        }
    };

    /// The options as START_REPLICATION takes them. Each publication name
    /// is quoted, as the plugin splits the list (a `"` inside doubled). The
    /// result points into `out`: use it before `out` moves.
    pub fn list(o: Options, out: *List) error{InvalidArgument}![]const Option {
        const needed: u3 = switch (o.streaming) {
            .off => if (o.two_phase) 3 else 1,
            .on => if (o.two_phase) 3 else 2,
            .parallel => 4,
        };
        const version = o.proto_version orelse needed;
        if (version == 0 or version > 4) return error.InvalidArgument;
        if (o.publication_names.len == 0) return error.InvalidArgument;
        var w: std.Io.Writer = .fixed(&out.names);
        for (o.publication_names, 0..) |n, i| {
            if (n.len == 0 or std.mem.indexOfScalar(u8, n, 0) != null) return error.InvalidArgument;
            if (i != 0) w.writeByte(',') catch return error.InvalidArgument;
            w.writeByte('"') catch return error.InvalidArgument;
            for (n) |c| {
                if (c == '"') w.writeByte('"') catch return error.InvalidArgument;
                w.writeByte(c) catch return error.InvalidArgument;
            }
            w.writeByte('"') catch return error.InvalidArgument;
        }
        const versions = [_][]const u8{ "0", "1", "2", "3", "4" };
        out.len = 0;
        out.items[out.len] = .{ .name = "proto_version", .value = versions[version] };
        out.len += 1;
        out.items[out.len] = .{ .name = "publication_names", .value = w.buffered() };
        out.len += 1;
        if (o.binary) {
            out.items[out.len] = .{ .name = "binary", .value = "true" };
            out.len += 1;
        }
        if (o.messages) {
            out.items[out.len] = .{ .name = "messages", .value = "true" };
            out.len += 1;
        }
        switch (o.streaming) {
            .off => {},
            .on => {
                if (version < 2) return error.InvalidArgument;
                out.items[out.len] = .{ .name = "streaming", .value = "on" };
                out.len += 1;
            },
            .parallel => {
                if (version < 4) return error.InvalidArgument;
                out.items[out.len] = .{ .name = "streaming", .value = "parallel" };
                out.len += 1;
            },
        }
        if (o.two_phase) {
            if (version < 3) return error.InvalidArgument;
            out.items[out.len] = .{ .name = "two_phase", .value = "true" };
            out.len += 1;
        }
        if (o.origin) |org| {
            out.items[out.len] = .{ .name = "origin", .value = @tagName(org) };
            out.len += 1;
        }
        return out.slice();
    }
};

/// One plugin option: a name and an optional value.
pub const Option = struct { name: []const u8, value: ?[]const u8 = null };

// ── messages ────────────────────────────────────────────────────────────────

pub const Begin = struct { final_lsn: Lsn, commit_time: i64, xid: u32 };

pub const Commit = struct { flags: u8, commit_lsn: Lsn, end_lsn: Lsn, commit_time: i64 };

pub const Origin = struct { commit_lsn: Lsn, name: []const u8 };

pub const ReplicaIdentity = enum(u8) {
    default = 'd',
    nothing = 'n',
    full = 'f',
    index = 'i',
    _,
};

pub const Column = struct {
    /// Part of the replica identity key.
    key: bool,
    name: []const u8,
    type_oid: u32,
    type_modifier: i32,
};

pub const Relation = struct {
    /// Set inside a streamed transaction.
    xid: ?u32,
    oid: u32,
    namespace: []const u8,
    name: []const u8,
    replica_identity: ReplicaIdentity,
    ncolumns: u16,
    /// The column descriptions as sent, checked: read through `columns()`.
    raw_columns: []const u8,

    pub fn columns(r: *const Relation) ColumnIterator {
        return .{ .rest = r.raw_columns, .left = r.ncolumns };
    }
};

pub const ColumnIterator = struct {
    rest: []const u8,
    left: u16,

    pub fn next(it: *ColumnIterator) ?Column {
        if (it.left == 0) return null;
        it.left -= 1;
        var r: Reader = .{ .buf = it.rest };
        const c = readColumn(&r) catch unreachable; // checked by decode
        it.rest = r.remaining();
        return c;
    }
};

pub const Type = struct { xid: ?u32, oid: u32, namespace: []const u8, name: []const u8 };

/// One column's value in a row.
pub const Value = union(enum) {
    null,
    /// A TOASTed value the change did not touch: not sent.
    unchanged_toast,
    /// The type's text output.
    text: []const u8,
    /// The type's binary send format (`Options.binary`).
    binary: []const u8,
};

/// A row as sent, checked: read through `values()`.
pub const Tuple = struct {
    ncolumns: u16,
    raw: []const u8,

    pub fn values(t: Tuple) ValueIterator {
        return .{ .rest = t.raw, .left = t.ncolumns };
    }

    /// The value of column `i`, null past the last one.
    pub fn get(t: Tuple, i: usize) ?Value {
        var it = t.values();
        var k: usize = 0;
        while (it.next()) |v| : (k += 1) if (k == i) return v;
        return null;
    }
};

pub const ValueIterator = struct {
    rest: []const u8,
    left: u16,

    pub fn next(it: *ValueIterator) ?Value {
        if (it.left == 0) return null;
        it.left -= 1;
        var r: Reader = .{ .buf = it.rest };
        const v = readValue(&r) catch unreachable; // checked by decode
        it.rest = r.remaining();
        return v;
    }
};

pub const Insert = struct { xid: ?u32, relation: u32, new: Tuple };

/// `old` is the replica identity's key (`.key`, REPLICA IDENTITY DEFAULT or
/// USING INDEX when the key changed) or the whole old row (`.full`); absent
/// when neither was sent.
pub const Update = struct {
    xid: ?u32,
    relation: u32,
    old: ?Tuple,
    old_kind: ?OldKind,
    new: Tuple,
};

pub const OldKind = enum { key, full };

pub const Delete = struct { xid: ?u32, relation: u32, old: Tuple, old_kind: OldKind };

pub const Truncate = struct {
    xid: ?u32,
    cascade: bool,
    restart_identity: bool,
    nrelations: u32,
    /// The relation OIDs, big-endian, 4 bytes each: read through `relation(i)`.
    raw_relations: []const u8,

    /// The OID of relation `i`; null from `nrelations` on.
    pub fn relation(t: Truncate, i: usize) ?u32 {
        if (i >= t.raw_relations.len / 4) return null;
        return std.mem.readInt(u32, t.raw_relations[i * 4 ..][0..4], .big);
    }
};

/// `pg_logical_emit_message`.
pub const LogicalMessage = struct {
    xid: ?u32,
    transactional: bool,
    lsn: Lsn,
    prefix: []const u8,
    content: []const u8,
};

pub const StreamStart = struct { xid: u32, first_segment: bool };

pub const StreamCommit = struct { xid: u32, flags: u8, commit_lsn: Lsn, end_lsn: Lsn, commit_time: i64 };

/// `abort_lsn` and `abort_time` are sent only with `streaming = parallel`.
pub const StreamAbort = struct { xid: u32, subxid: u32, abort_lsn: ?Lsn, abort_time: ?i64 };

/// Begin Prepare (`b`) and Prepare / Stream Prepare (`P`, `p`) share it.
pub const Prepare = struct { flags: u8, prepare_lsn: Lsn, end_lsn: Lsn, prepare_time: i64, xid: u32, gid: []const u8 };

pub const BeginPrepare = struct { prepare_lsn: Lsn, end_lsn: Lsn, prepare_time: i64, xid: u32, gid: []const u8 };

pub const CommitPrepared = struct { flags: u8, commit_lsn: Lsn, end_lsn: Lsn, commit_time: i64, xid: u32, gid: []const u8 };

pub const RollbackPrepared = struct {
    flags: u8,
    prepare_end_lsn: Lsn,
    rollback_end_lsn: Lsn,
    prepare_time: i64,
    rollback_time: i64,
    xid: u32,
    gid: []const u8,
};

pub const Message = union(enum) {
    begin: Begin,
    commit: Commit,
    origin: Origin,
    relation: Relation,
    type: Type,
    insert: Insert,
    update: Update,
    delete: Delete,
    truncate: Truncate,
    message: LogicalMessage,
    stream_start: StreamStart,
    stream_stop,
    stream_commit: StreamCommit,
    stream_abort: StreamAbort,
    begin_prepare: BeginPrepare,
    prepare: Prepare,
    commit_prepared: CommitPrepared,
    rollback_prepared: RollbackPrepared,
    stream_prepare: Prepare,
};

pub const Decoder = struct {
    /// Between Stream Start and Stream Stop.
    in_stream: bool = false,

    /// For a new stream (a new START_REPLICATION): a stream that ended
    /// between Stream Start and Stream Stop left the decoder inside it.
    pub fn reset(d: *Decoder) void {
        d.* = .{};
    }

    /// One message (`XLogData.data`). On an error the stream state is
    /// unchanged.
    pub fn decode(d: *Decoder, data: []const u8) Error!Message {
        var r: Reader = .{ .buf = data };
        const tag = try r.byte();
        const m: Message = switch (tag) {
            'B' => .{ .begin = .{ .final_lsn = try lsnOf(&r), .commit_time = try r.int(i64), .xid = try r.int(u32) } },
            'C' => .{ .commit = .{ .flags = try r.byte(), .commit_lsn = try lsnOf(&r), .end_lsn = try lsnOf(&r), .commit_time = try r.int(i64) } },
            'O' => .{ .origin = .{ .commit_lsn = try lsnOf(&r), .name = try r.str() } },
            'R' => blk: {
                const xid = try d.streamXid(&r);
                const oid = try r.int(u32);
                const ns = try r.str();
                const name = try r.str();
                const ri: ReplicaIdentity = @fromBackingInt(@intCast(try r.byte()));
                const n = try r.int(i16);
                if (n < 0) return error.MalformedMessage;
                const start = r.remaining();
                for (0..@intCast(n)) |_| _ = try readColumn(&r);
                break :blk .{ .relation = .{
                    .xid = xid,
                    .oid = oid,
                    .namespace = ns,
                    .name = name,
                    .replica_identity = ri,
                    .ncolumns = @intCast(n),
                    .raw_columns = start[0 .. start.len - r.remaining().len],
                } };
            },
            'Y' => .{ .type = .{ .xid = try d.streamXid(&r), .oid = try r.int(u32), .namespace = try r.str(), .name = try r.str() } },
            'I' => blk: {
                const xid = try d.streamXid(&r);
                const rel = try r.int(u32);
                if (try r.byte() != 'N') return error.MalformedMessage;
                break :blk .{ .insert = .{ .xid = xid, .relation = rel, .new = try readTuple(&r) } };
            },
            'U' => blk: {
                const xid = try d.streamXid(&r);
                const rel = try r.int(u32);
                var old: ?Tuple = null;
                var old_kind: ?OldKind = null;
                var k = try r.byte();
                if (k == 'K' or k == 'O') {
                    old_kind = if (k == 'K') .key else .full;
                    old = try readTuple(&r);
                    k = try r.byte();
                }
                if (k != 'N') return error.MalformedMessage;
                break :blk .{ .update = .{ .xid = xid, .relation = rel, .old = old, .old_kind = old_kind, .new = try readTuple(&r) } };
            },
            'D' => blk: {
                const xid = try d.streamXid(&r);
                const rel = try r.int(u32);
                const kind: OldKind = switch (try r.byte()) {
                    'K' => .key,
                    'O' => .full,
                    else => return error.MalformedMessage,
                };
                break :blk .{ .delete = .{ .xid = xid, .relation = rel, .old_kind = kind, .old = try readTuple(&r) } };
            },
            'T' => blk: {
                const xid = try d.streamXid(&r);
                const n = try r.int(u32);
                // Bits 0 and 1; others are not defined, and ignored.
                const flags = try r.byte();
                if (n > r.remaining().len / 4) return error.MalformedMessage;
                const raw = try r.take(@as(usize, n) * 4);
                break :blk .{ .truncate = .{ .xid = xid, .cascade = flags & 1 != 0, .restart_identity = flags & 2 != 0, .nrelations = n, .raw_relations = raw } };
            },
            'M' => blk: {
                const xid = try d.streamXid(&r);
                // Bit 0: transactional; others are not defined, and ignored.
                const flags = try r.byte();
                const at = try lsnOf(&r);
                const prefix = try r.str();
                const len = try r.int(u32);
                break :blk .{ .message = .{ .xid = xid, .transactional = flags & 1 != 0, .lsn = at, .prefix = prefix, .content = try r.take(len) } };
            },
            'S' => blk: {
                if (d.in_stream) return error.StreamOutOfOrder;
                const xid = try r.int(u32);
                // 1 for the first segment (the server's own reader compares
                // with 1).
                const first = try r.byte();
                break :blk .{ .stream_start = .{ .xid = xid, .first_segment = first == 1 } };
            },
            'E' => blk: {
                if (!d.in_stream) return error.StreamOutOfOrder;
                break :blk .stream_stop;
            },
            'c' => .{ .stream_commit = .{ .xid = try r.int(u32), .flags = try r.byte(), .commit_lsn = try lsnOf(&r), .end_lsn = try lsnOf(&r), .commit_time = try r.int(i64) } },
            'A' => blk: {
                const xid = try r.int(u32);
                const sub = try r.int(u32);
                // The parallel form adds the abort's LSN and time.
                if (r.remaining().len == 0) break :blk .{ .stream_abort = .{ .xid = xid, .subxid = sub, .abort_lsn = null, .abort_time = null } };
                break :blk .{ .stream_abort = .{ .xid = xid, .subxid = sub, .abort_lsn = try lsnOf(&r), .abort_time = try r.int(i64) } };
            },
            'b' => .{ .begin_prepare = .{ .prepare_lsn = try lsnOf(&r), .end_lsn = try lsnOf(&r), .prepare_time = try r.int(i64), .xid = try r.int(u32), .gid = try r.str() } },
            'P' => .{ .prepare = try readPrepare(&r) },
            'p' => .{ .stream_prepare = try readPrepare(&r) },
            'K' => .{ .commit_prepared = .{ .flags = try r.byte(), .commit_lsn = try lsnOf(&r), .end_lsn = try lsnOf(&r), .commit_time = try r.int(i64), .xid = try r.int(u32), .gid = try r.str() } },
            'r' => .{ .rollback_prepared = .{
                .flags = try r.byte(),
                .prepare_end_lsn = try lsnOf(&r),
                .rollback_end_lsn = try lsnOf(&r),
                .prepare_time = try r.int(i64),
                .rollback_time = try r.int(i64),
                .xid = try r.int(u32),
                .gid = try r.str(),
            } },
            else => return error.UnknownMessage,
        };
        if (r.remaining().len != 0) return error.MalformedMessage;
        switch (m) {
            .stream_start => d.in_stream = true,
            .stream_stop => d.in_stream = false,
            else => {},
        }
        return m;
    }

    fn streamXid(d: *const Decoder, r: *Reader) Error!?u32 {
        return if (d.in_stream) try r.int(u32) else null;
    }
};

fn readPrepare(r: *Reader) Error!Prepare {
    return .{ .flags = try r.byte(), .prepare_lsn = try lsnOf(r), .end_lsn = try lsnOf(r), .prepare_time = try r.int(i64), .xid = try r.int(u32), .gid = try r.str() };
}

fn readColumn(r: *Reader) Error!Column {
    // Bit 0: part of the key; other bits are not defined, and ignored (as
    // the server's own subscriber does).
    const flags = try r.byte();
    return .{ .key = flags & 1 != 0, .name = try r.str(), .type_oid = try r.int(u32), .type_modifier = try r.int(i32) };
}

fn readTuple(r: *Reader) Error!Tuple {
    const n = try r.int(i16);
    if (n < 0) return error.MalformedMessage;
    const start = r.remaining();
    for (0..@intCast(n)) |_| _ = try readValue(r);
    return .{ .ncolumns = @intCast(n), .raw = start[0 .. start.len - r.remaining().len] };
}

fn readValue(r: *Reader) Error!Value {
    return switch (try r.byte()) {
        'n' => .null,
        'u' => .unchanged_toast,
        't' => .{ .text = try r.take(try r.int(u32)) },
        'b' => .{ .binary = try r.take(try r.int(u32)) },
        else => error.MalformedMessage,
    };
}

const Reader = pg.wire.Reader(Error, error.MalformedMessage);

fn lsnOf(r: anytype) Error!Lsn {
    return .fromInt(try r.int(u64));
}

// ── the relation cache ──────────────────────────────────────────────────────

/// Owned copies of the Relation messages seen, by OID: a row names its
/// relation only by OID, and the server sends a Relation message before the
/// first row of a relation in each session (and again when it changes).
///
/// Unbounded by default, as the protocol requires: the server sends a relation's
/// description once per session ("the protocol assumes that the client is capable
/// of remembering this metadata for as many relations as needed", PostgreSQL docs,
/// Logical Streaming Replication Protocol), so an evicted entry could never be
/// described again and its rows could not be decoded. `max_entries` is therefore a
/// fuse, not a cache policy: past it a NEW relation is refused with
/// `error.TooManyRelations` and the consumer restarts the stream (a new session
/// describes every relation again) or raises the limit. `remove` drops a relation
/// the consumer knows is gone.
pub const RelationCache = struct {
    gpa: Allocator,
    map: std.AutoHashMapUnmanaged(u32, Entry) = .empty,
    /// The most relations kept; `null` (default) = no limit. Set after `init`.
    max_entries: ?u32 = null,

    pub const PutError = Allocator.Error || error{
        /// A new relation OID past `max_entries` (a re-description of a kept OID is always accepted).
        TooManyRelations,
    };

    pub const Entry = struct {
        oid: u32,
        namespace: []const u8,
        name: []const u8,
        replica_identity: ReplicaIdentity,
        columns: []const Column,
        /// One block holding the strings above.
        bytes: []u8,

        fn deinit(e: *Entry, gpa: Allocator) void {
            gpa.free(e.columns);
            gpa.free(e.bytes);
        }

        /// The index of the column named `name`.
        pub fn columnIndex(e: *const Entry, name: []const u8) ?usize {
            for (e.columns, 0..) |c, i| if (std.mem.eql(u8, c.name, name)) return i;
            return null;
        }
    };

    pub fn init(gpa: Allocator) RelationCache {
        return .{ .gpa = gpa };
    }

    pub fn deinit(c: *RelationCache) void {
        var it = c.map.valueIterator();
        while (it.next()) |e| e.deinit(c.gpa);
        c.map.deinit(c.gpa);
        c.* = undefined;
    }

    /// Keeps a copy of `rel`, replacing what was kept for its OID.
    pub fn put(c: *RelationCache, rel: *const Relation) PutError!void {
        if (c.max_entries) |max| {
            if (c.map.count() >= max and !c.map.contains(rel.oid)) return error.TooManyRelations;
        }
        var total: usize = rel.namespace.len + rel.name.len;
        var it = rel.columns();
        while (it.next()) |col| total += col.name.len;
        const bytes = try c.gpa.alloc(u8, total);
        errdefer c.gpa.free(bytes);
        const cols = try c.gpa.alloc(Column, rel.ncolumns);
        errdefer c.gpa.free(cols);
        var at: usize = 0;
        const ns = copyInto(bytes, &at, rel.namespace);
        const name = copyInto(bytes, &at, rel.name);
        it = rel.columns();
        for (cols) |*col| {
            col.* = it.next().?;
            col.name = copyInto(bytes, &at, col.name);
        }
        const gop = try c.map.getOrPut(c.gpa, rel.oid);
        if (gop.found_existing) gop.value_ptr.deinit(c.gpa);
        gop.value_ptr.* = .{ .oid = rel.oid, .namespace = ns, .name = name, .replica_identity = rel.replica_identity, .columns = cols, .bytes = bytes };
    }

    /// Valid until the next `put` or `remove` (which may move or replace every entry).
    pub fn get(c: *const RelationCache, oid: u32) ?*const Entry {
        return c.map.getPtr(oid);
    }

    /// Forgets `oid`; false when it was not kept.
    pub fn remove(c: *RelationCache, oid: u32) bool {
        const kv = c.map.fetchRemove(oid) orelse return false;
        var e = kv.value;
        e.deinit(c.gpa);
        return true;
    }

    /// How many relations are kept.
    pub fn count(c: *const RelationCache) usize {
        return c.map.count();
    }

    fn copyInto(bytes: []u8, at: *usize, s: []const u8) []const u8 {
        const d = bytes[at.*..][0..s.len];
        @memcpy(d, s);
        at.* += s.len;
        return d;
    }
};
