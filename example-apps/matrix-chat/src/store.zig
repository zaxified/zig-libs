//! What the client keeps between two runs, in one `kv` file: the machine's
//! tables (as a `matrix_crypto.Store`), the session and the rooms.
//!
//! One file, because they belong together: an encryption store with another
//! session's tokens, or a room list that lost "this room is encrypted", is worse
//! than nothing. `kv` writes a batch whole or not at all and syncs it before it
//! returns, which is what `Store.commit` has to promise. It also holds a lock on
//! the file, so a second client on the same directory is turned away.

const std = @import("std");
const kv = @import("kv");
const matrix_crypto = @import("matrix-crypto");

const Allocator = std.mem.Allocator;
const CryptoStore = matrix_crypto.Store;

pub const Session = struct {
    server: []const u8,
    user: []const u8,
    device: []const u8,
    /// Empty after the server asked for a new login on the same device.
    access_token: []const u8,
    refresh_token: ?[]const u8 = null,
    /// Who this program is at the server's OAuth 2.0 login; null after a login
    /// with the password.
    client_id: ?[]const u8 = null,
};

pub const Store = struct {
    gpa: Allocator,
    fs: kv.FsStorage,
    db: kv.Db,

    const file_name = "matrix-chat.kv";
    const session_key = "a/session";
    const rooms_key = "a/rooms";
    /// Old values stay in the log until it is rewritten.
    const max_dead_bytes = 8 << 20;

    /// `s` must stay where it is. The directory is for this user only: the file
    /// holds private keys and the access token as they are.
    pub fn open(s: *Store, gpa: Allocator, io: std.Io, path: []const u8) !void {
        const dir = try std.Io.Dir.cwd().createDirPathOpen(io, path, .{ .permissions = @fromBackingInt(0o700) });
        s.gpa = gpa;
        s.fs = .init(io, dir);
        s.db = try .open(gpa, s.fs.storage(), file_name, .{});
        errdefer s.db.close();
        if (s.db.deadBytes() > max_dead_bytes / 8) try s.db.compact();
    }

    pub fn close(s: *Store) void {
        s.db.close();
    }

    // ── the client's own records ────────────────────────────────────────────

    pub fn saveSession(s: *Store, session: Session) !void {
        const text = try std.json.Stringify.valueAlloc(s.gpa, session, .{});
        defer {
            std.crypto.secureZero(u8, text);
            s.gpa.free(text);
        }
        s.db.put(session_key, text) catch |err| return failed(err);
    }

    pub fn loadSession(s: *Store, arena: Allocator) !?Session {
        const text = try s.db.get(arena, session_key) orelse return null;
        return try std.json.parseFromSliceLeaky(Session, arena, text, .{ .allocate = .alloc_always });
    }

    pub fn saveRooms(s: *Store, bytes: []const u8) !void {
        s.db.put(rooms_key, bytes) catch |err| return failed(err);
        if (s.db.deadBytes() > max_dead_bytes) s.db.compact() catch |err| return failed(err);
    }

    pub fn loadRooms(s: *Store, arena: Allocator) !?[]const u8 {
        return s.db.get(arena, rooms_key);
    }

    /// The device is gone: so is everything that belonged to it.
    pub fn clear(s: *Store) !void {
        s.deleteAll() catch |err| return failed(err);
    }

    fn deleteAll(s: *Store) !void {
        const all = try s.db.keys(s.gpa, "");
        defer all.deinit(s.gpa);
        var batch = s.db.batch();
        defer batch.deinit();
        for (all.keys) |k| try batch.delete(k);
        try batch.commit();
        try s.db.compact(); // a deleted value is in the file until then
    }

    // ── the machine's tables ────────────────────────────────────────────────

    pub fn crypto(s: *Store) CryptoStore {
        return .{ .ctx = s, .vtable = &.{ .get = get, .scan = scan, .commit = commit } };
    }

    /// "c", the table, the machine's key: key order within a table is kept.
    fn name(gpa: Allocator, table: matrix_crypto.store.Table, key: []const u8) Allocator.Error![]u8 {
        return std.mem.concat(gpa, u8, &.{ "c", &.{@backingInt(table)}, key });
    }
    const name_prefix = 2;

    fn failed(err: anytype) error{ StoreFailed, OutOfMemory } {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        std.log.err("the store: {t}", .{err});
        return error.StoreFailed;
    }

    fn get(ctx: *anyopaque, gpa: Allocator, table: matrix_crypto.store.Table, key: []const u8) CryptoStore.GetError!?[]u8 {
        const s: *Store = @ptrCast(@alignCast(ctx));
        const k = try name(s.gpa, table, key);
        defer s.gpa.free(k);
        return s.db.get(gpa, k) catch |err| return failed(err);
    }

    fn scan(ctx: *anyopaque, arena: Allocator, table: matrix_crypto.store.Table, prefix: []const u8, after: ?[]const u8, limit: usize) CryptoStore.GetError![]CryptoStore.Entry {
        const s: *Store = @ptrCast(@alignCast(ctx));
        if (limit == 0) return &.{};
        const from = try name(arena, table, prefix);
        const page = s.db.scanKeys(arena, from, if (after) |a| try name(arena, table, a) else null, limit) catch |err| return failed(err);
        const out = try arena.alloc(CryptoStore.Entry, page.keys.len);
        for (out, page.keys) |*e, k| e.* = .{
            .key = k[name_prefix..],
            // The machine is the only writer, so a listed key is there.
            .value = (s.db.get(arena, k) catch |err| return failed(err)) orelse return error.StoreFailed,
        };
        return out;
    }

    /// Every commit is durable, also a `.relaxed` one: a person does not read
    /// faster than the disk syncs.
    fn commit(ctx: *anyopaque, guard: CryptoStore.Guard, ops: []const CryptoStore.Op, _: matrix_crypto.store.Durability) CryptoStore.CommitError!void {
        const s: *Store = @ptrCast(@alignCast(ctx));
        // Nobody writes between this and the batch: the file is locked, and the
        // machine has one owner.
        {
            const stored = try get(ctx, s.gpa, guard.table, guard.key);
            defer if (stored) |v| s.free(v);
            if ((stored == null) != (guard.value == null)) return error.Conflict;
            if (stored) |v| if (!std.mem.eql(u8, v, guard.value.?)) return error.Conflict;
        }
        var batch = s.db.batch();
        defer batch.deinit();
        for (ops) |op| {
            const k = try name(s.gpa, op.table, op.key);
            defer s.gpa.free(k);
            (if (op.value) |v| batch.put(k, v) else batch.delete(k)) catch |err| return failed(err);
        }
        batch.commit() catch |err| return failed(err);
    }

    fn free(s: *Store, value: []u8) void {
        std.crypto.secureZero(u8, value);
        s.gpa.free(value);
    }
};

const testing = std.testing;

test "the store does what MemoryStore does, also after a restart" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const path = try a.print(".zig-cache/tmp/{s}/data", .{tmp.sub_path});

    var ours: Store = undefined;
    try ours.open(testing.allocator, testing.io, path);
    var memory: matrix_crypto.MemoryStore = .init(testing.allocator);
    defer memory.deinit();

    const ops = [_]CryptoStore.Op{
        .{ .table = .meta, .key = "g", .value = "1" },
        .{ .table = .users, .key = "b2", .value = "x" },
        .{ .table = .users, .key = "a", .value = "" },
        .{ .table = .users, .key = "b1", .value = "first" },
        .{ .table = .users, .key = "b1", .value = "last" },
        .{ .table = .dirty, .key = "b3", .value = "another table" },
        .{ .table = .users, .key = "missing", .value = null },
    };
    const empty: CryptoStore.Guard = .{ .table = .meta, .key = "g", .value = null };
    for ([_]CryptoStore{ ours.crypto(), memory.store() }) |s| {
        try s.commit(empty, &ops, .durable);
        try testing.expectError(error.Conflict, s.commit(empty, &ops, .durable));
        try testing.expectError(error.Conflict, s.commit(.{ .table = .meta, .key = "g", .value = "2" }, &ops, .durable));
        try s.commit(.{ .table = .meta, .key = "g", .value = "1" }, &.{.{ .table = .users, .key = "c", .value = "z" }}, .relaxed);
    }
    for (0..2) |run| {
        if (run == 1) {
            ours.close();
            try ours.open(testing.allocator, testing.io, path);
        }
        const s = ours.crypto();
        const m = memory.store();
        for ([_][]const u8{ "", "b", "zz" }) |prefix| for ([_]?[]const u8{ null, "a", "b1", "b11" }) |after| for (1..4) |limit| {
            const got = try s.scan(a, .users, prefix, after, limit);
            const want = try m.scan(a, .users, prefix, after, limit);
            try testing.expectEqual(want.len, got.len);
            for (want, got) |w, g| {
                try testing.expectEqualStrings(w.key, g.key);
                try testing.expectEqualStrings(w.value, g.value);
            }
        };
        try testing.expectEqualStrings("last", (try s.get(a, .users, "b1")).?);
        try testing.expectEqualStrings("", (try s.get(a, .users, "a")).?);
        try testing.expectEqual(null, try s.get(a, .users, "missing"));
    }

    try ours.saveSession(.{ .server = "https://example.org", .user = "@a:example.org", .device = "D", .access_token = "t" });
    try testing.expectEqualStrings("t", (try ours.loadSession(a)).?.access_token);
    var second: Store = undefined;
    try testing.expectError(error.Locked, second.open(testing.allocator, testing.io, path));
    try ours.clear();
    try testing.expectEqual(null, try ours.loadSession(a));
    try testing.expectEqual(0, ours.db.count());
    ours.close();
}
