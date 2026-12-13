// SPDX-License-Identifier: MIT

//! A `Store` that keeps the values of another one encrypted.

const std = @import("std");
const chachapoly = @import("chachapoly");
const store = @import("store.zig");

const Allocator = std.mem.Allocator;
const Store = store.Store;
const Table = store.Table;
const Durability = store.Durability;
const Aead = chachapoly.XChaCha20Poly1305;

/// Wraps a store whose medium others can read. Each value is sealed with
/// XChaCha20-Poly1305 under the caller's key and a random nonce, and bound to
/// its table and its name there: a value moved to another place does not open.
///
/// It hides and protects the values only. Names (users, devices, rooms, session
/// ids), the number of entries and their sizes stay readable, and someone who
/// can write to the medium can put back an older value of the same name, or the
/// whole store as it was: the device then repeats message keys it has used.
pub const SealedStore = struct {
    inner: Store,
    /// For the memory of one commit.
    gpa: Allocator,
    io: std.Io,
    key: [key_length]u8,

    pub const key_length = Aead.key_length;
    /// What sealing adds to the length of a value.
    pub const overhead = Aead.nonce_length + Aead.tag_length;

    /// `key` is 32 random bytes that live elsewhere, such as in the keyring of
    /// the system; from a passphrase make it with a password hash.
    pub fn init(s: *SealedStore, inner: Store, gpa: Allocator, io: std.Io, key: *const [key_length]u8) void {
        s.* = .{ .inner = inner, .gpa = gpa, .io = io, .key = key.* };
    }

    /// Wipes the key. `inner` is the caller's.
    pub fn deinit(s: *SealedStore) void {
        std.crypto.secureZero(u8, &s.key);
        s.* = undefined;
    }

    /// `s` must stay where it is while the store is used.
    pub fn store(s: *SealedStore) Store {
        return .{ .ctx = s, .vtable = &.{ .get = getFn, .scan = scanFn, .commit = commitFn } };
    }

    /// Whether the key is the one that `inner` was written with; true for a
    /// store with nothing in it. Ask before `Machine.open`, to which a value
    /// that does not open is `error.StoreFailed`.
    pub fn opens(s: *SealedStore) Store.GetError!bool {
        var arena: std.heap.ArenaAllocator = .init(s.gpa);
        defer arena.deinit();
        const first = try s.inner.scan(arena.allocator(), .meta, "", null, 1);
        if (first.len == 0) return true;
        const plain = s.open(s.gpa, .meta, first[0].key, first[0].value) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.StoreFailed => false,
        };
        s.free(plain);
        return true;
    }

    fn free(s: *SealedStore, plain: []u8) void {
        std.crypto.secureZero(u8, plain);
        s.gpa.free(plain);
    }

    /// The table's number and the name. The number has one length, so no other
    /// table and name make the same bytes.
    fn place(a: Allocator, table: Table, name: []const u8) Allocator.Error![]u8 {
        const out = try a.alloc(u8, 1 + name.len);
        out[0] = @backingInt(table);
        @memcpy(out[1..], name);
        return out;
    }

    fn seal(s: *SealedStore, a: Allocator, table: Table, name: []const u8, value: []const u8) Store.GetError![]u8 {
        const ad = try place(s.gpa, table, name);
        defer s.gpa.free(ad);
        const out = try a.alloc(u8, overhead + value.len);
        errdefer a.free(out);
        const nonce = out[0..Aead.nonce_length];
        s.io.randomSecure(nonce) catch return error.StoreFailed;
        const tag = out[Aead.nonce_length + value.len ..][0..Aead.tag_length];
        Aead.encryptInto(out[Aead.nonce_length..][0..value.len], tag, value, ad, nonce.*, &s.key);
        std.valgrind.memcheck.makeMemDefined(out);
        return out;
    }

    /// `error.StoreFailed` for a value that this key did not seal for this place.
    fn open(s: *SealedStore, a: Allocator, table: Table, name: []const u8, sealed: []const u8) Store.GetError![]u8 {
        if (sealed.len < overhead) return error.StoreFailed;
        const ad = try place(s.gpa, table, name);
        defer s.gpa.free(ad);
        const n = sealed.len - overhead;
        const out = try a.alloc(u8, n);
        errdefer a.free(out);
        const body = sealed[Aead.nonce_length..][0..n];
        const tag = sealed[Aead.nonce_length + n ..][0..Aead.tag_length];
        Aead.decryptInto(out, body, tag.*, ad, sealed[0..Aead.nonce_length].*, &s.key) catch return error.StoreFailed;
        return out;
    }

    fn getFn(ctx: *anyopaque, gpa: Allocator, table: Table, name: []const u8) Store.GetError!?[]u8 {
        const s: *SealedStore = @ptrCast(@alignCast(ctx));
        const sealed = try s.inner.get(s.gpa, table, name) orelse return null;
        defer s.gpa.free(sealed);
        return try s.open(gpa, table, name, sealed);
    }

    fn scanFn(ctx: *anyopaque, arena: Allocator, table: Table, prefix: []const u8, after: ?[]const u8, limit: usize) Store.GetError![]Store.Entry {
        const s: *SealedStore = @ptrCast(@alignCast(ctx));
        const entries = try s.inner.scan(arena, table, prefix, after, limit);
        for (entries) |*e| e.value = try s.open(arena, table, e.key, e.value);
        return entries;
    }

    /// A value has another nonce each time it is sealed, so the guard of the
    /// inner store is what it holds now, after that was opened and compared.
    fn commitFn(ctx: *anyopaque, guard: Store.Guard, ops: []const Store.Op, durability: Durability) Store.CommitError!void {
        const s: *SealedStore = @ptrCast(@alignCast(ctx));
        var arena: std.heap.ArenaAllocator = .init(s.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const now = try s.inner.get(a, guard.table, guard.key);
        if ((now != null) != (guard.value != null)) return error.Conflict;
        if (guard.value) |want| {
            const plain = try s.open(s.gpa, guard.table, guard.key, now.?);
            defer s.free(plain);
            if (!std.mem.eql(u8, plain, want)) return error.Conflict;
        }
        const sealed = try a.alloc(Store.Op, ops.len);
        for (sealed, ops) |*out, op| out.* = .{
            .table = op.table,
            .key = op.key,
            .value = if (op.value) |v| try s.seal(a, op.table, op.key, v) else null,
        };
        try s.inner.commit(.{ .table = guard.table, .key = guard.key, .value = now }, sealed, durability);
    }
};
