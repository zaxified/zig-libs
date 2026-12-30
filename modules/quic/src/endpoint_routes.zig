// SPDX-License-Identifier: MIT

//! Which connection a datagram belongs to: one open-addressing table for all kinds of names a
//! connection is found by. A place holds 32 bits of a keyed hash and a reference; the name itself
//! stays with its owner, who compares it. The table is made for a number of rows once and never grows.
//!
//! Peers choose some of the names (the first Destination Connection ID, a reset token, their address),
//! so the hash is SipHash under a key nobody outside knows. A row is taken out by moving those behind
//! it back: a table that marks the places of removed rows gets slower the longer connections come and
//! go, and has to be rebuilt.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const keyedhash = @import("keyedhash");
const types = @import("types.zig");
const Address = types.Address;

/// What a row of a slot is.
pub const Row = enum(u4) {
    /// A connection ID of ours.
    own0,
    own1,
    own2,
    own3,
    /// Server: what the client's first packets are addressed to, with the client's address.
    first,
    /// The stateless reset token of the peer's connection ID in use, with the peer's address.
    reset,
    /// Client without connection IDs: the server's address.
    address,
    /// As `reset`, of the address the peer had before, while the new one is not proved.
    reset_before,
    /// As `first`, of a client nobody has decided about yet. `slot` counts those.
    waiting,
};

pub const Ref = packed struct(u32) {
    row: Row,
    slot: u28,

    fn eql(a: Ref, b: Ref) bool {
        return @as(u32, @bitCast(a)) == @as(u32, @bitCast(b));
    }
};

/// Places looked at on this thread, in test builds: a test bounds them.
pub threadlocal var test_steps: usize = 0;

/// `address` as the hash takes it: IPv4 as IPv6 has it, and the port.
fn addressOctets(out: *[18]u8, a: *const Address) void {
    switch (a.*) {
        .ip4 => |x| {
            out[0..12].* = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff".*;
            out[12..16].* = x.bytes;
        },
        .ip6 => |x| out[0..16].* = x.bytes,
    }
    std.mem.writeInt(u16, out[16..18], a.getPort(), .big);
}

pub const Routes = struct {
    places: []Place,
    len: usize = 0,
    key: keyedhash.Key,

    const Place = struct { hash: u32, ref: Ref };
    const empty: Place = .{ .hash = 0, .ref = .{ .row = .waiting, .slot = std.math.maxInt(u28) } };

    /// Room for `rows`, with a quarter of the places left free at least. In place, so that the key is in no
    /// frame on the way.
    pub fn init(t: *Routes, gpa: Allocator, rows: usize, key: *const keyedhash.Key) error{OutOfMemory}!void {
        const least = std.math.add(usize, rows, rows / 3 + 1) catch return error.OutOfMemory;
        const places = try gpa.alloc(Place, std.math.ceilPowerOfTwo(usize, least) catch return error.OutOfMemory);
        @memset(places, empty);
        t.* = .{ .places = places, .key = undefined };
        @memcpy(&t.key.bytes, &key.bytes);
    }

    pub fn deinit(t: *Routes, gpa: Allocator) void {
        gpa.free(t.places);
        std.crypto.secureZero(u8, &t.key.bytes);
        t.* = undefined;
    }

    // ── names ───────────────────────────────────────────────────────────

    pub fn ofCid(t: *const Routes, cid: []const u8) u32 {
        return t.of(1, cid, null);
    }

    pub fn ofFirst(t: *const Routes, dcid: []const u8, remote: *const Address) u32 {
        return t.of(2, dcid, remote);
    }

    pub fn ofReset(t: *const Routes, token: *const [16]u8, remote: *const Address) u32 {
        return t.of(3, token, remote);
    }

    pub fn ofAddress(t: *const Routes, remote: *const Address) u32 {
        return t.of(4, "", remote);
    }

    /// A host that is answered, for one kind of answer: `host` is what `token.hostOctets` writes, so the port
    /// is not in it. Not a row of the table: the endpoint keeps its own places for these.
    pub fn ofHost(t: *const Routes, answer: u8, host: *const [17]u8) u32 {
        var buf: [19]u8 = undefined;
        buf[0] = 5;
        buf[1] = answer;
        buf[2..19].* = host.*;
        return @truncate(t.key.hash(&buf));
    }

    /// The kind comes first, and says whether there is an address: no two names give the same octets.
    fn of(t: *const Routes, kind: u8, name: []const u8, remote: ?*const Address) u32 {
        var buf: [1 + types.max_cid_len + 18]u8 = undefined;
        buf[0] = kind;
        const n: usize = @min(name.len, types.max_cid_len);
        @memcpy(buf[1..][0..n], name[0..n]);
        var at = 1 + n;
        if (remote) |r| {
            addressOctets(buf[at..][0..18], r);
            at += 18;
        }
        return @truncate(t.key.hash(buf[0..at]));
    }

    // ── rows ────────────────────────────────────────────────────────────

    fn after(t: *const Routes, i: usize) usize {
        return (i + 1) & (t.places.len - 1);
    }

    fn home(t: *const Routes, hash: u32) usize {
        return hash & (t.places.len - 1);
    }

    fn free(t: *const Routes, i: usize) bool {
        return t.places[i].ref.eql(empty.ref);
    }

    /// The caller has made sure that there is room, and that this row is not there.
    pub fn insert(t: *Routes, hash: u32, ref: Ref) void {
        std.debug.assert(t.len + 1 < t.places.len);
        var i = t.home(hash);
        while (!t.free(i)) i = t.after(i);
        t.places[i] = .{ .hash = hash, .ref = ref };
        t.len += 1;
    }

    /// Takes the row out that was put in with these two.
    pub fn remove(t: *Routes, hash: u32, ref: Ref) void {
        var hole = t.home(hash);
        while (!t.places[hole].ref.eql(ref)) : (hole = t.after(hole)) std.debug.assert(!t.free(hole));
        const mask = t.places.len - 1;
        var i = hole;
        while (true) {
            i = t.after(i);
            if (t.free(i)) break;
            // It may move back as far as its home.
            if ((i -% t.home(t.places[i].hash)) & mask < (i -% hole) & mask) continue;
            t.places[hole] = t.places[i];
            hole = i;
        }
        t.places[hole] = empty;
        t.len -= 1;
    }

    /// Every row with this hash; which of them is the one asked for, the caller compares.
    pub fn search(t: *const Routes, hash: u32) Search {
        return .{ .t = t, .hash = hash, .at = t.home(hash) };
    }

    pub const Search = struct {
        t: *const Routes,
        hash: u32,
        at: usize,

        pub fn next(s: *Search) ?Ref {
            while (true) {
                if (builtin.is_test) test_steps += 1;
                const p = s.t.places[s.at];
                if (p.ref.eql(empty.ref)) return null;
                s.at = s.t.after(s.at);
                if (p.hash == s.hash) return p.ref;
            }
        }
    };
};
