// SPDX-License-Identifier: MIT

//! User-defined types, known at run time: enums, composites, domains, and
//! the arrays, ranges and multiranges of any supported type. A `Registry`
//! is filled from the server's catalog (`load`, as pgx's `LoadType`) or by
//! hand (`add`), then decodes values of those types and of every built-in
//! one (`decode`).
//!
//! Wire forms: an enum is its label in both formats (a label the type does
//! not have is refused); a domain is its base type's form (the domain's
//! constraints are the server's: not checked here); a composite is a record
//! (`container.zig`) whose field count and field types must match the
//! type's live attributes (dropped columns left out).

const std = @import("std");
const Allocator = std.mem.Allocator;
const pg = @import("pg");
const value = @import("value.zig");
const container = @import("container.zig");
const catalog = @import("gen/types.zig");
const oid = catalog.oid;
const Value = value.Value;
const Format = value.Format;
const DecodeError = value.DecodeError;

pub const Registry = struct {
    arena: std.heap.ArenaAllocator,
    types: std.AutoHashMapUnmanaged(u32, UserType) = .empty,

    pub const UserType = struct {
        oid: u32,
        name: []const u8,
        kind: Kind,
        /// The array delimiter (pg_type.typdelim).
        delim: u8 = ',',
    };

    pub const Kind = union(enum) {
        /// The labels, in the type's sort order.
        enumeration: []const []const u8,
        /// The live attributes, in order.
        composite: []const Attribute,
        /// The base type.
        domain: u32,
        /// The element type.
        array: u32,
        range: struct {
            sub: u32,
            /// The type has a canonical function: its values are not
            /// decoded (the function's rule is unknown here).
            canonical: bool,
        },
        /// The range type.
        multirange: u32,
    };

    pub const Attribute = struct { name: []const u8, type: u32 };

    pub fn init(gpa: Allocator) Registry {
        return .{ .arena = .init(gpa) };
    }

    pub fn deinit(r: *Registry) void {
        r.types.deinit(r.arena.child_allocator);
        r.arena.deinit();
    }

    /// Adds (or replaces) a type; its slices are copied.
    pub fn add(r: *Registry, t: UserType) Allocator.Error!void {
        const a = r.arena.allocator();
        var copy = t;
        copy.name = try a.dupe(u8, t.name);
        switch (t.kind) {
            .enumeration => |labels| {
                const out = try a.alloc([]const u8, labels.len);
                for (out, labels) |*o, l| o.* = try a.dupe(u8, l);
                copy.kind = .{ .enumeration = out };
            },
            .composite => |attrs| {
                const out = try a.alloc(Attribute, attrs.len);
                for (out, attrs) |*o, at| o.* = .{ .name = try a.dupe(u8, at.name), .type = at.type };
                copy.kind = .{ .composite = out };
            },
            else => {},
        }
        try r.types.put(r.arena.child_allocator, t.oid, copy);
    }

    pub fn get(r: *const Registry, type_oid: u32) ?*const UserType {
        return r.types.getPtr(type_oid);
    }

    /// Decodes one non-NULL value of a built-in type or of one in `r`.
    pub fn decode(r: *const Registry, gpa: Allocator, type_oid: u32, format: Format, bytes: []const u8) DecodeError!Value {
        return value.decodeIn(gpa, r, type_oid, format, bytes);
    }

    /// `decode` has a codec for this type.
    pub fn supports(r: *const Registry, type_oid: u32) bool {
        return value.supportsIn(r, type_oid);
    }

    /// As `pgtypes.textIsServers`, for the types in `r` too.
    pub fn textIsServers(r: *const Registry, type_oid: u32) bool {
        return value.textIsServersIn(r, type_oid);
    }

    pub const LoadError = pg.conn.CallError || pg.conn.RowsError || error{
        /// A name the server does not resolve to a type.
        UnknownType,
        /// A catalog row this module does not understand.
        InvalidCatalog,
    };

    /// Loads the named types (any form `::regtype` reads: `mood`,
    /// `public.comp`, `comp[]`) from the server, with every user-defined
    /// type they are built from and each one's array type. A type of a kind
    /// with no codec here (a base type of an extension, a pseudo type) is
    /// left out: `supports` says false for it and for what contains it.
    pub fn load(r: *Registry, c: *pg.conn.Conn, names: []const []const u8) LoadError!void {
        for (names) |name| {
            var rows = try c.query("SELECT $1::regtype::oid", .{ .values = &.{name} });
            defer rows.deinit();
            const row = (rows.next() catch |e| return mapUnknown(c, e)) orelse return error.InvalidCatalog;
            const t = parseOid(row.get(0)) orelse return error.InvalidCatalog;
            while (try rows.next()) |_| {}
            try r.loadOid(c, t);
        }
    }

    /// `::regtype` refuses an unknown name with SQLSTATE 42704.
    fn mapUnknown(c: *pg.conn.Conn, e: pg.conn.RowsError) LoadError {
        if (e == error.ServerError) if (c.serverError()) |se| if (se.sqlstate.eql("42704")) return error.UnknownType;
        return e;
    }

    fn loadOid(r: *Registry, c: *pg.conn.Conn, t: u32) LoadError!void {
        if (t == 0 or value.lookup(t) != null or r.types.contains(t)) return;
        const a = r.arena.allocator();
        var buf: [16]u8 = undefined;
        const key = std.fmt.bufPrint(&buf, "{d}", .{t}) catch unreachable;
        var name: []const u8 = undefined;
        var typtype: u8 = undefined;
        var category: u8 = undefined;
        var elem: u32 = undefined;
        var base: u32 = undefined;
        var relid: u32 = undefined;
        var array: u32 = undefined;
        var delim: u8 = undefined;
        {
            var rows = try c.query("SELECT typname, typtype, typcategory, typelem, typbasetype, typrelid, typarray, typdelim FROM pg_type WHERE oid = $1::oid", .{ .values = &.{key} });
            defer rows.deinit();
            const row = (try rows.next()) orelse return error.InvalidCatalog;
            name = try a.dupe(u8, row.get(0) orelse return error.InvalidCatalog);
            typtype = char(row.get(1)) orelse return error.InvalidCatalog;
            category = char(row.get(2)) orelse return error.InvalidCatalog;
            elem = parseOid(row.get(3)) orelse return error.InvalidCatalog;
            base = parseOid(row.get(4)) orelse return error.InvalidCatalog;
            relid = parseOid(row.get(5)) orelse return error.InvalidCatalog;
            array = parseOid(row.get(6)) orelse return error.InvalidCatalog;
            delim = char(row.get(7)) orelse return error.InvalidCatalog;
            while (try rows.next()) |_| {}
        }
        const kind: Kind = switch (typtype) {
            'e' => .{ .enumeration = try r.strings(c, "SELECT enumlabel FROM pg_enum WHERE enumtypid = $1::oid ORDER BY enumsortorder", key) },
            'c' => blk: {
                var rel: [16]u8 = undefined;
                const rel_key = std.fmt.bufPrint(&rel, "{d}", .{relid}) catch unreachable;
                var attrs: std.ArrayList(Attribute) = .empty;
                var rows = try c.query("SELECT attname, atttypid FROM pg_attribute WHERE attrelid = $1::oid AND attnum > 0 AND NOT attisdropped ORDER BY attnum", .{ .values = &.{rel_key} });
                defer rows.deinit();
                while (try rows.next()) |row| try attrs.append(a, .{
                    .name = try a.dupe(u8, row.get(0) orelse return error.InvalidCatalog),
                    .type = parseOid(row.get(1)) orelse return error.InvalidCatalog,
                });
                for (attrs.items) |at| try r.loadOid(c, at.type);
                break :blk .{ .composite = attrs.items };
            },
            'd' => blk: {
                try r.loadOid(c, base);
                break :blk .{ .domain = base };
            },
            'r' => blk: {
                var rows = try c.query("SELECT rngsubtype, rngcanonical <> 0 FROM pg_range WHERE rngtypid = $1::oid", .{ .values = &.{key} });
                defer rows.deinit();
                const row = (try rows.next()) orelse return error.InvalidCatalog;
                const sub = parseOid(row.get(0)) orelse return error.InvalidCatalog;
                const canon = std.mem.eql(u8, row.get(1) orelse "", "t");
                while (try rows.next()) |_| {}
                try r.loadOid(c, sub);
                break :blk .{ .range = .{ .sub = sub, .canonical = canon } };
            },
            'm' => blk: {
                var rows = try c.query("SELECT rngtypid FROM pg_range WHERE rngmultitypid = $1::oid", .{ .values = &.{key} });
                defer rows.deinit();
                const row = (try rows.next()) orelse return error.InvalidCatalog;
                const rng = parseOid(row.get(0)) orelse return error.InvalidCatalog;
                while (try rows.next()) |_| {}
                try r.loadOid(c, rng);
                break :blk .{ .multirange = rng };
            },
            'b' => if (category == 'A' and elem != 0) blk: {
                try r.loadOid(c, elem);
                break :blk .{ .array = elem };
            } else return,
            else => return,
        };
        try r.types.put(r.arena.child_allocator, t, .{ .oid = t, .name = name, .kind = kind, .delim = delim });
        try r.loadOid(c, array);
    }

    fn strings(r: *Registry, c: *pg.conn.Conn, sql: []const u8, key: []const u8) LoadError![]const []const u8 {
        const a = r.arena.allocator();
        var out: std.ArrayList([]const u8) = .empty;
        var rows = try c.query(sql, .{ .values = &.{key} });
        defer rows.deinit();
        while (try rows.next()) |row| try out.append(a, try a.dupe(u8, row.get(0) orelse return error.InvalidCatalog));
        return out.items;
    }

    fn parseOid(s: ?[]const u8) ?u32 {
        return std.fmt.parseInt(u32, s orelse return null, 10) catch null;
    }

    fn char(s: ?[]const u8) ?u8 {
        const x = s orelse return null;
        return if (x.len == 1) x[0] else null;
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// The types `tools/interop.zig` creates, with made-up OIDs.
fn testRegistry() !Registry {
    var r: Registry = .init(testing.allocator);
    errdefer r.deinit();
    try r.add(.{ .oid = 70001, .name = "mood", .kind = .{ .enumeration = &.{ "sad", "ok", "happy" } } });
    try r.add(.{ .oid = 70002, .name = "_mood", .kind = .{ .array = 70001 } });
    try r.add(.{ .oid = 70003, .name = "comp", .kind = .{ .composite = &.{
        .{ .name = "a", .type = oid.int4 },
        .{ .name = "b", .type = oid.text },
        .{ .name = "c", .type = oid.float8 },
        .{ .name = "d", .type = 70001 },
        .{ .name = "e", .type = oid._int4 },
    } } });
    try r.add(.{ .oid = 70004, .name = "posint", .kind = .{ .domain = oid.int4 } });
    try r.add(.{ .oid = 70005, .name = "floatrange", .kind = .{ .range = .{ .sub = oid.float8, .canonical = false } } });
    try r.add(.{ .oid = 70006, .name = "floatmultirange", .kind = .{ .multirange = 70005 } });
    try r.add(.{ .oid = 70007, .name = "discrete", .kind = .{ .range = .{ .sub = oid.int4, .canonical = true } } });
    return r;
}

fn textOf(v: Value) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    errdefer aw.deinit();
    try value.formatText(&aw.writer, v);
    return aw.toOwnedSlice();
}

test "registry: enum, composite, domain, user range (the server's forms, observed)" {
    var r = try testRegistry();
    defer r.deinit();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("ok", (try r.decode(a, 70001, .binary, "ok")).text);
    try testing.expectError(error.InvalidBinary, r.decode(a, 70001, .binary, "bad"));
    try testing.expectError(error.InvalidText, r.decode(a, 70001, .text, "bad"));
    // record_send of ROW(1,'x',NULL,'ok',NULL)::comp (comp's OIDs replaced).
    const bin = "\x00\x00\x00\x05" ++ "\x00\x00\x00\x17\x00\x00\x00\x04\x00\x00\x00\x01" ++ "\x00\x00\x00\x19\x00\x00\x00\x01x" ++
        "\x00\x00\x02\xbd\xff\xff\xff\xff" ++ "\x00\x01\x11\x71\x00\x00\x00\x02ok" ++ "\x00\x00\x03\xef\xff\xff\xff\xff";
    const rec = try r.decode(a, 70003, .binary, bin);
    const t = try textOf(rec);
    defer testing.allocator.free(t);
    try testing.expectEqualStrings("(1,x,,ok,)", t);
    for ([_][]const u8{ "(1,\"x y\",,ok,\"{1,2}\")", "(,\"\",1.5,sad,{})", "(1,\"a\"\"b\\\\c,()[]{} x\",2,happy,)", "(,,,,)" }) |s| {
        const v = try r.decode(a, 70003, .text, s);
        const back = try textOf(v);
        defer testing.allocator.free(back);
        try testing.expectEqualStrings(s, back);
    }
    try testing.expectEqualStrings("a\"b\\c,()[]{} x", (try r.decode(a, 70003, .text, "(1,\"a\"\"b\\\\c,()[]{} x\",2,happy,)")).record.fields[1].value.?.text);
    // Wrong field count, a field of another type.
    try testing.expectError(error.InvalidBinary, r.decode(a, 70003, .binary, "\x00\x00\x00\x00"));
    try testing.expectError(error.InvalidBinary, r.decode(a, 70003, .binary, "\x00\x00\x00\x05" ++ "\x00\x00\x00\x14\xff\xff\xff\xff" ++ bin[16..]));
    try testing.expectError(error.InvalidText, r.decode(a, 70003, .text, "(1,x,,ok)"));
    try testing.expectEqual(@as(i32, 5), (try r.decode(a, 70004, .binary, "\x00\x00\x00\x05")).int4);
    // floatrange has no canonical function: (1.5,2.5] stays.
    const fr = try r.decode(a, 70005, .text, "(1.5,2.5]");
    try testing.expect(!fr.range.lower_inc and fr.range.upper_inc);
    const fm = try r.decode(a, 70006, .text, "{[1,3)}");
    try testing.expectEqual(@as(usize, 1), fm.multirange.ranges.len);
    const ma = try r.decode(a, 70002, .text, "{ok,sad}");
    try testing.expectEqual(@as(usize, 2), ma.array.items.len);
    try testing.expect(!r.supports(70007) and r.supports(70003) and !value.supports(70003));
    try testing.expectError(error.UnsupportedType, value.decode(a, 70001, .binary, "ok"));
}
