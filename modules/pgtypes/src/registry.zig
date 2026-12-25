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
const extension = @import("extension.zig");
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
        /// Set by the registry from the types this one is built from
        /// (`add` ignores what the caller passes).
        computed: Computed = .{},
    };

    /// What `supports`, `textIsServers` and a range's subtype order say of
    /// a type, kept so that none of them walks the type graph per call.
    pub const Computed = struct {
        supported: bool = false,
        text_servers: bool = false,
        /// A range over it is ordered here (a domain over an orderable type).
        orderable: bool = false,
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
        /// A base type of a contrib extension this module has a codec for
        /// (`load` takes it by its name and its send function).
        extension: extension.Extension,
    };

    pub const Attribute = struct { name: []const u8, type: u32 };

    pub fn init(gpa: Allocator) Registry {
        return .{ .arena = .init(gpa) };
    }

    pub fn deinit(r: *Registry) void {
        r.types.deinit(r.arena.child_allocator);
        r.arena.deinit();
    }

    /// Adds (or replaces) a type; its slices are copied. Each call
    /// recomputes every type's `computed` flags: a type may be added before
    /// the ones it is built from.
    pub fn add(r: *Registry, t: UserType) Allocator.Error!void {
        try r.put(t);
        r.refresh();
    }

    /// `add` of each type, with one recomputation at the end (adding n
    /// types one by one recomputes n times).
    pub fn addMany(r: *Registry, ts: []const UserType) Allocator.Error!void {
        // Types put before an error keep flags that hold for what is there.
        defer r.refresh();
        for (ts) |t| try r.put(t);
    }

    fn put(r: *Registry, t: UserType) Allocator.Error!void {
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
        copy.computed = .{};
        try r.types.put(r.arena.child_allocator, t.oid, copy);
    }

    /// The least fixpoint of `value.userFlags` over every type: from
    /// all-false, a pass sets what the types' parts now allow, until a pass
    /// changes nothing. Each pass flips at least one of 3 flags of some type
    /// from false to true, so it ends; a type built from itself stays false.
    fn refresh(r: *Registry) void {
        var it = r.types.valueIterator();
        while (it.next()) |u| u.computed = .{};
        var changed = true;
        while (changed) {
            changed = false;
            it = r.types.valueIterator();
            while (it.next()) |u| {
                const f = value.userFlags(r, u);
                if (!std.meta.eql(f, u.computed)) {
                    u.computed = f;
                    changed = true;
                }
            }
        }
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

    /// The most types one `load` call adds, and the deepest chain of types
    /// built from types it follows; past either the catalog is refused
    /// (InvalidCatalog). Neither is near what a schema has: they bound what a
    /// hostile or broken catalog costs.
    pub const load_max_types = 10_000;
    pub const load_max_depth = 32;

    /// `load`'s catalog queries. Every table, type and operator is qualified: a
    /// schema ahead of `pg_catalog` in `search_path` may define its own.
    const sql = struct {
        pub const type_oid = "SELECT $1::pg_catalog.regtype::pg_catalog.oid";
        pub const type_row = "SELECT typname, typtype, typcategory, typelem, typbasetype, typrelid, typarray, typdelim, (SELECT proname FROM pg_catalog.pg_proc WHERE oid OPERATOR(pg_catalog.=) typsend) FROM pg_catalog.pg_type WHERE oid OPERATOR(pg_catalog.=) $1::pg_catalog.oid";
        pub const enum_labels = "SELECT enumlabel FROM pg_catalog.pg_enum WHERE enumtypid OPERATOR(pg_catalog.=) $1::pg_catalog.oid ORDER BY enumsortorder";
        pub const composite_attrs = "SELECT attname, atttypid FROM pg_catalog.pg_attribute WHERE attrelid OPERATOR(pg_catalog.=) $1::pg_catalog.oid AND attnum OPERATOR(pg_catalog.>) 0 AND NOT attisdropped ORDER BY attnum";
        pub const range_row = "SELECT rngsubtype, rngcanonical::pg_catalog.oid OPERATOR(pg_catalog.<>) 0 FROM pg_catalog.pg_range WHERE rngtypid OPERATOR(pg_catalog.=) $1::pg_catalog.oid";
        pub const multirange_row = "SELECT rngtypid FROM pg_catalog.pg_range WHERE rngmultitypid OPERATOR(pg_catalog.=) $1::pg_catalog.oid";
    };

    /// Loads the named types (any form `::regtype` reads: `mood`,
    /// `public.comp`, `comp[]`) from the server, with every user-defined
    /// type they are built from and each one's array type. A base type of
    /// an extension is taken when it is one of `extension.Extension` (by its
    /// name and its send function: hstore, ltree, lquery, ltxtquery, cube,
    /// citext). A type of a kind with no codec here (another extension's
    /// base type, a pseudo type) is left out: `supports` says false for it
    /// and for what contains it.
    /// A type already in the registry is kept as it is, with what it is
    /// built from: after an `ALTER TYPE`, load into a fresh registry.
    pub fn load(r: *Registry, c: *pg.conn.Conn, names: []const []const u8) LoadError!void {
        // Types put before an error keep flags that hold for what is there.
        defer r.refresh();
        var count: usize = 0;
        for (names) |name| {
            // 42704 comes with the query or with its first row, by exec mode.
            var rows = c.query(sql.type_oid, .{ .values = &.{name} }) catch |e| return mapUnknown(c, e);
            defer rows.deinit();
            const row = (rows.next() catch |e| return mapUnknown(c, e)) orelse return error.InvalidCatalog;
            const t = parseOid(row.get(0)) orelse return error.InvalidCatalog;
            while (try rows.next()) |_| {}
            try r.loadOid(c, t, 0, &count);
        }
    }

    /// `::regtype` refuses an unknown name with SQLSTATE 42704.
    fn mapUnknown(c: *pg.conn.Conn, e: LoadError) LoadError {
        if (e == error.ServerError) if (c.serverError()) |se| if (se.sqlstate.eql("42704")) return error.UnknownType;
        return e;
    }

    fn loadOid(r: *Registry, c: *pg.conn.Conn, t: u32, depth: usize, count: *usize) LoadError!void {
        if (t == 0 or value.lookup(t) != null or r.types.contains(t)) return;
        if (depth >= load_max_depth or count.* >= load_max_types) return error.InvalidCatalog;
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
        var send: []const u8 = undefined;
        {
            var rows = try c.query(sql.type_row, .{ .values = &.{key} });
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
            send = try a.dupe(u8, row.get(8) orelse "");
            while (try rows.next()) |_| {}
        }
        const kind: Kind = switch (typtype) {
            'e' => .{ .enumeration = try r.strings(c, sql.enum_labels, key) },
            'c' => blk: {
                var rel: [16]u8 = undefined;
                const rel_key = std.fmt.bufPrint(&rel, "{d}", .{relid}) catch unreachable;
                var attrs: std.ArrayList(Attribute) = .empty;
                var rows = try c.query(sql.composite_attrs, .{ .values = &.{rel_key} });
                defer rows.deinit();
                while (try rows.next()) |row| try attrs.append(a, .{
                    .name = try a.dupe(u8, row.get(0) orelse return error.InvalidCatalog),
                    .type = parseOid(row.get(1)) orelse return error.InvalidCatalog,
                });
                for (attrs.items) |at| try r.loadOid(c, at.type, depth + 1, count);
                break :blk .{ .composite = attrs.items };
            },
            'd' => blk: {
                try r.loadOid(c, base, depth + 1, count);
                break :blk .{ .domain = base };
            },
            'r' => blk: {
                var rows = try c.query(sql.range_row, .{ .values = &.{key} });
                defer rows.deinit();
                const row = (try rows.next()) orelse return error.InvalidCatalog;
                const sub = parseOid(row.get(0)) orelse return error.InvalidCatalog;
                const canon = std.mem.eql(u8, row.get(1) orelse "", "t");
                while (try rows.next()) |_| {}
                try r.loadOid(c, sub, depth + 1, count);
                break :blk .{ .range = .{ .sub = sub, .canonical = canon } };
            },
            'm' => blk: {
                var rows = try c.query(sql.multirange_row, .{ .values = &.{key} });
                defer rows.deinit();
                const row = (try rows.next()) orelse return error.InvalidCatalog;
                const rng = parseOid(row.get(0)) orelse return error.InvalidCatalog;
                while (try rows.next()) |_| {}
                try r.loadOid(c, rng, depth + 1, count);
                break :blk .{ .multirange = rng };
            },
            'b' => if (category == 'A' and elem != 0) blk: {
                try r.loadOid(c, elem, depth + 1, count);
                break :blk .{ .array = elem };
            } else if (extension.Extension.fromName(name)) |e| blk: {
                if (!std.mem.eql(u8, send, e.sendFunction())) return;
                break :blk .{ .extension = e };
            } else return,
            else => return,
        };
        try r.types.put(r.arena.child_allocator, t, .{ .oid = t, .name = name, .kind = kind, .delim = delim });
        count.* += 1;
        try r.loadOid(c, array, depth + 1, count);
    }

    fn strings(r: *Registry, c: *pg.conn.Conn, query: []const u8, key: []const u8) LoadError![]const []const u8 {
        const a = r.arena.allocator();
        var out: std.ArrayList([]const u8) = .empty;
        var rows = try c.query(query, .{ .values = &.{key} });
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

test "registry: cycles and add order (flags are a least fixpoint, no walk per call)" {
    var r: Registry = .init(testing.allocator);
    defer r.deinit();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // An array added before its element: supported once the element is.
    try r.add(.{ .oid = 71002, .name = "_mood", .kind = .{ .array = 71001 } });
    try testing.expect(!r.supports(71002));
    try r.add(.{ .oid = 71001, .name = "mood", .kind = .{ .enumeration = &.{"ok"} } });
    try testing.expect(r.supports(71002) and r.textIsServers(71002));
    // A composite holding an array of itself, two domains over each other:
    // the server's catalog has neither; here they are unsupported, and
    // decoding them ends.
    try r.add(.{ .oid = 71003, .name = "selfish", .kind = .{ .composite = &.{.{ .name = "x", .type = 71004 }} } });
    try r.add(.{ .oid = 71004, .name = "_selfish", .kind = .{ .array = 71003 } });
    try r.add(.{ .oid = 71005, .name = "d1", .kind = .{ .domain = 71006 } });
    try r.add(.{ .oid = 71006, .name = "d2", .kind = .{ .domain = 71005 } });
    for ([_]u32{ 71003, 71004, 71005, 71006 }) |t| try testing.expect(!r.supports(t) and !r.textIsServers(t));
    try testing.expectError(error.UnsupportedType, r.decode(a, 71005, .binary, "x"));
    try testing.expectError(error.NestingTooDeep, r.decode(a, 71005, .text, "x"));
    // A range over a domain over a domain over int4 orders its bounds.
    try r.add(.{ .oid = 71009, .name = "rng", .kind = .{ .range = .{ .sub = 71008, .canonical = false } } });
    try r.add(.{ .oid = 71008, .name = "dd", .kind = .{ .domain = 71007 } });
    try r.add(.{ .oid = 71007, .name = "d", .kind = .{ .domain = oid.int4 } });
    try testing.expect(r.supports(71009));
    try testing.expectError(error.InvalidText, r.decode(a, 71009, .text, "[3,1)"));
    // addMany: the same flags with one recomputation.
    var m: Registry = .init(testing.allocator);
    defer m.deinit();
    try m.addMany(&.{
        .{ .oid = 71009, .name = "rng", .kind = .{ .range = .{ .sub = 71008, .canonical = false } } },
        .{ .oid = 71008, .name = "dd", .kind = .{ .domain = 71007 } },
        .{ .oid = 71007, .name = "d", .kind = .{ .domain = oid.int4 } },
        .{ .oid = 71005, .name = "d1", .kind = .{ .domain = 71006 } },
        .{ .oid = 71006, .name = "d2", .kind = .{ .domain = 71005 } },
    });
    try testing.expect(m.supports(71009) and !m.supports(71005));
}

test "registry: a user element type's delimiter (a domain over box: `;`, observed)" {
    var r: Registry = .init(testing.allocator);
    defer r.deinit();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try r.add(.{ .oid = 71010, .name = "dbox", .kind = .{ .domain = oid.box }, .delim = ';' });
    try r.add(.{ .oid = 71011, .name = "_dbox", .kind = .{ .array = 71010 } });
    const s = "{(1,1),(0,0);(2,2),(0,0)}";
    const v = try r.decode(a, 71011, .text, s);
    try testing.expectEqual(@as(usize, 2), v.array.items.len);
    const back = try textOf(v);
    defer testing.allocator.free(back);
    try testing.expectEqualStrings(s, back);
    // Binary decoded with the registry formats the same.
    var aw: std.Io.Writer.Allocating = .init(a);
    try value.encodeBinary(&aw.writer, v);
    const back2 = try textOf(try r.decode(a, 71011, .binary, aw.written()));
    defer testing.allocator.free(back2);
    try testing.expectEqualStrings(s, back2);
}

test "registry: the catalog queries resolve nothing through search_path" {
    // A schema listed ahead of pg_catalog may hold its own tables, types and operators.
    const info = @typeInfo(Registry.sql).@"struct";
    inline for (info.decl_names) |name| {
        const q: []const u8 = @field(Registry.sql, name);
        var i: usize = 0;
        while (std.mem.findPos(u8, q, i, "FROM ")) |at| : (i = at + 5)
            try testing.expect(std.mem.startsWith(u8, q[at + 5 ..], "pg_catalog."));
        i = 0;
        while (std.mem.findPos(u8, q, i, "::")) |at| : (i = at + 2)
            try testing.expect(std.mem.startsWith(u8, q[at + 2 ..], "pg_catalog."));
        i = 0;
        while (std.mem.findAnyPos(u8, q, i, "=<>")) |at| {
            // only inside OPERATOR(pg_catalog.…)
            const open = std.mem.findLast(u8, q[0..at], "OPERATOR(pg_catalog.") orelse return error.TestUnexpectedResult;
            const close = std.mem.findScalarPos(u8, q, open, ')') orelse return error.TestUnexpectedResult;
            try testing.expect(at < close);
            i = close;
        }
    }
}
