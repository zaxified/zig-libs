// SPDX-License-Identifier: MIT

//! The part of D-Bus a client of one service needs: the EXTERNAL handshake
//! on a Unix socket, method calls and their answers, one signal waited for.
//! D-Bus Specification 0.43: § "Type System", § "Marshaling (Wire Format)",
//! § "Message Protocol", § "Authentication Protocol".
//!
//! Generic over `std.Io.Reader`/`Writer`, so the tests need no bus.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

/// What a message may have; the protocol allows 128 MiB, nothing read here
/// comes near.
pub const max_message = 1 << 20;

/// The addresses of `DBUS_SESSION_BUS_ADDRESS`, separated by `;`: the first
/// that is a Unix socket. An abstract name starts with a NUL byte, as the
/// system call wants it.
pub fn socketPath(buf: []u8, addresses: []const u8) ?[]const u8 {
    var list = std.mem.splitScalar(u8, addresses, ';');
    while (list.next()) |address| {
        const params = std.mem.cutPrefix(u8, address, "unix:") orelse continue;
        var it = std.mem.splitScalar(u8, params, ',');
        while (it.next()) |p| {
            if (std.mem.cutPrefix(u8, p, "path=")) |v| if (unescape(buf, v)) |path| return path;
            if (std.mem.cutPrefix(u8, p, "abstract=")) |v| {
                if (buf.len == 0) return null;
                buf[0] = 0;
                const name = unescape(buf[1..], v) orelse continue;
                return buf[0 .. name.len + 1];
            }
        }
    }
    return null;
}

/// `%xx` in an address value.
fn unescape(buf: []u8, v: []const u8) ?[]const u8 {
    var n: usize = 0;
    var i: usize = 0;
    while (i < v.len) : (i += 1) {
        if (n == buf.len) return null;
        buf[n] = v[i];
        if (v[i] == '%') {
            if (i + 2 >= v.len) return null;
            buf[n] = std.fmt.parseInt(u8, v[i + 1 ..][0..2], 16) catch return null;
            i += 2;
        }
        n += 1;
    }
    return if (n == 0) null else buf[0..n];
}

// ---- values written --------------------------------------------------------

/// The body of a message, little-endian. Alignment counts from its start,
/// which is 8-aligned in the message.
pub const Body = struct {
    out: std.ArrayList(u8) = .empty,
    gpa: Allocator,

    pub fn deinit(b: *Body) void {
        std.crypto.secureZero(u8, b.out.items);
        b.out.deinit(b.gpa);
    }

    /// Room in advance: growing would leave a copy of a secret behind.
    pub fn reserve(b: *Body, n: usize) Allocator.Error!void {
        try b.out.ensureTotalCapacityPrecise(b.gpa, n);
    }

    /// `to`: 1, 2, 4 or 8, the protocol's alignments (0 divides by zero).
    /// The writers below take what the wire can carry: a string or `ay` under
    /// 4 GiB, a signature of at most 255 bytes.
    pub fn pad(b: *Body, to: usize) Allocator.Error!void {
        while (b.out.items.len % to != 0) try b.out.append(b.gpa, 0);
    }

    pub fn int(b: *Body, v: u32) Allocator.Error!void {
        try b.pad(4);
        var le: [4]u8 = undefined;
        std.mem.writeInt(u32, &le, v, .little);
        try b.out.appendSlice(b.gpa, &le);
    }

    pub fn boolean(b: *Body, v: bool) Allocator.Error!void {
        try b.int(@intFromBool(v));
    }

    /// `s` and `o`.
    pub fn string(b: *Body, s: []const u8) Allocator.Error!void {
        try b.int(@intCast(s.len));
        try b.out.appendSlice(b.gpa, s);
        try b.out.append(b.gpa, 0);
    }

    /// `g`; a variant starts with one.
    pub fn signature(b: *Body, s: []const u8) Allocator.Error!void {
        try b.out.append(b.gpa, @intCast(s.len));
        try b.out.appendSlice(b.gpa, s);
        try b.out.append(b.gpa, 0);
    }

    /// `ay`.
    pub fn bytes(b: *Body, s: []const u8) Allocator.Error!void {
        try b.int(@intCast(s.len));
        try b.out.appendSlice(b.gpa, s);
    }

    pub const Array = struct { len_at: usize, start: usize };

    /// An array whose elements are aligned to `to`; `end` writes its length.
    pub fn begin(b: *Body, to: usize) Allocator.Error!Array {
        try b.int(0);
        const len_at = b.out.items.len - 4;
        try b.pad(to);
        return .{ .len_at = len_at, .start = b.out.items.len };
    }

    pub fn end(b: *Body, a: Array) void {
        std.mem.writeInt(u32, b.out.items[a.len_at..][0..4], @intCast(b.out.items.len - a.start), .little);
    }
};

// ---- values read -----------------------------------------------------------

/// Reads a body in its sender's byte order. Nothing in it is trusted: every
/// length is checked against what there is.
pub const Cursor = struct {
    data: []const u8,
    at: usize = 0,
    endian: std.lang.Endian = .little,

    pub const Bad = error{BadMessage};

    pub fn pad(c: *Cursor, to: usize) Bad!void {
        const n = std.mem.alignForward(usize, c.at, to);
        if (n > c.data.len) return error.BadMessage;
        c.at = n;
    }

    pub fn take(c: *Cursor, n: usize) Bad![]const u8 {
        // (`at` past the end: a cursor somebody built that way)
        if (c.at > c.data.len or n > c.data.len - c.at) return error.BadMessage;
        defer c.at += n;
        return c.data[c.at..][0..n];
    }

    pub fn int(c: *Cursor) Bad!u32 {
        try c.pad(4);
        return std.mem.readInt(u32, (try c.take(4))[0..4], c.endian);
    }

    pub fn boolean(c: *Cursor) Bad!bool {
        return switch (try c.int()) {
            0 => false,
            1 => true,
            else => error.BadMessage,
        };
    }

    pub fn string(c: *Cursor) Bad![]const u8 {
        const s = try c.take(try c.int());
        if ((try c.take(1))[0] != 0) return error.BadMessage;
        return s;
    }

    pub fn signature(c: *Cursor) Bad![]const u8 {
        const s = try c.take((try c.take(1))[0]);
        if ((try c.take(1))[0] != 0) return error.BadMessage;
        return s;
    }

    pub fn bytes(c: *Cursor) Bad![]const u8 {
        return c.take(try c.int());
    }

    /// The end (in `data`) of an array whose elements are aligned to `to`.
    pub fn array(c: *Cursor, to: usize) Bad!usize {
        const n = try c.int();
        try c.pad(to);
        if (n > c.data.len - c.at) return error.BadMessage;
        return c.at + n;
    }

    pub fn done(c: *const Cursor) bool {
        return c.at >= c.data.len;
    }
};

// ---- messages --------------------------------------------------------------

pub const Call = struct {
    destination: []const u8,
    path: []const u8,
    interface: []const u8,
    member: []const u8,
    /// Of `body`; empty: no body.
    signature: []const u8 = "",
    body: []const u8 = "",
};

const Field = enum(u8) { path = 1, interface, member, error_name, reply_serial, destination, sender, signature, unix_fds, _ };
const Type = enum(u8) { method_call = 1, method_return, err, signal, _ };

pub const Message = struct {
    type: Type,
    reply_serial: ?u32 = null,
    path: []const u8 = "",
    interface: []const u8 = "",
    member: []const u8 = "",
    error_name: []const u8 = "",
    sender: []const u8 = "",
    signature: []const u8 = "",
    body: Cursor,
    /// All of it; the slices above are in it.
    data: []u8,

    /// Wiped: an answer may have had a secret in it.
    pub fn deinit(m: *Message, gpa: Allocator) void {
        std.crypto.secureZero(u8, m.data);
        gpa.free(m.data);
        m.* = undefined;
    }
};

pub const Error = Allocator.Error || Cursor.Bad || error{
    /// The bus went away or does not let this user in.
    BusFailed,
    /// The service refused the call; `Bus.refusal` is its name for why.
    Refused,
    /// Something in a message is longer than `max_message`.
    MessageTooLarge,
};

pub const Bus = struct {
    gpa: Allocator,
    r: *Reader,
    w: *Writer,
    serial: u32 = 0,
    refusal_buf: [255]u8 = undefined,
    refusal_len: usize = 0,

    /// The handshake as user `uid`, then `Hello`.
    pub fn open(gpa: Allocator, r: *Reader, w: *Writer, uid: u32) Error!Bus {
        var b: Bus = .{ .gpa = gpa, .r = r, .w = w };
        b.handshake(uid) catch return error.BusFailed;
        var m = try b.call(.{ .destination = "org.freedesktop.DBus", .path = "/org/freedesktop/DBus", .interface = "org.freedesktop.DBus", .member = "Hello" });
        m.deinit(gpa);
        return b;
    }

    fn handshake(b: *Bus, uid: u32) !void {
        var digits: [10]u8 = undefined;
        const text = std.mem.print(&digits, "{d}", .{uid}) catch unreachable;
        try b.w.print("\x00AUTH EXTERNAL {x}\r\n", .{text});
        try b.w.flush();
        const line = try b.r.takeDelimiterInclusive('\n');
        if (!std.mem.startsWith(u8, line, "OK ")) return error.BusFailed;
        try b.w.writeAll("BEGIN\r\n");
        try b.w.flush();
    }

    /// Why the last call was `Refused`: `org.freedesktop.DBus.Error.…`.
    pub fn refusal(b: *const Bus) []const u8 {
        return b.refusal_buf[0..b.refusal_len];
    }

    /// Sends the call and waits for its answer; signals that come meanwhile
    /// are dropped.
    pub fn call(b: *Bus, c: Call) Error!Message {
        const serial = try b.ask(c);
        while (true) {
            var m = try b.receive();
            if (m.type == .method_return and m.reply_serial == serial) return m;
            defer m.deinit(b.gpa);
            try b.refused(&m, serial);
        }
    }

    /// Sends the call; its number, by which the answer is known.
    pub fn ask(b: *Bus, c: Call) Error!u32 {
        // 0 is not a serial number: after the last comes 1 again.
        b.serial +%= 1;
        if (b.serial == 0) b.serial = 1;
        try b.send(c, b.serial);
        return b.serial;
    }

    /// Waits for a signal of the object at `path` (its match rule is added),
    /// which the call `serial` leads to: that one refused, none will come.
    pub fn signal(b: *Bus, path: []const u8, interface: []const u8, member: []const u8, serial: u32) Error!Message {
        while (true) {
            var m = try b.receive();
            if (m.type == .signal and std.mem.eql(u8, m.path, path) and std.mem.eql(u8, m.interface, interface) and std.mem.eql(u8, m.member, member)) return m;
            defer m.deinit(b.gpa);
            try b.refused(&m, serial);
        }
    }

    fn refused(b: *Bus, m: *const Message, serial: u32) error{Refused}!void {
        if (m.type != .err or m.reply_serial != serial) return;
        b.refusal_len = @min(m.error_name.len, b.refusal_buf.len);
        @memcpy(b.refusal_buf[0..b.refusal_len], m.error_name[0..b.refusal_len]);
        return error.Refused;
    }

    fn send(b: *Bus, c: Call, serial: u32) Error!void {
        var head: Body = .{ .gpa = b.gpa };
        defer head.deinit();
        try head.out.appendSlice(b.gpa, &.{ 'l', @backingInt(Type.method_call), 0, 1 });
        try head.int(@intCast(c.body.len));
        try head.int(serial);
        const fields = try head.begin(8);
        for ([_]struct { Field, []const u8, []const u8 }{
            .{ .path, "o", c.path },
            .{ .interface, "s", c.interface },
            .{ .member, "s", c.member },
            .{ .destination, "s", c.destination },
            .{ .signature, "g", c.signature },
        }) |f| {
            if (f[2].len == 0) continue;
            try head.pad(8);
            try head.out.append(b.gpa, @backingInt(f[0]));
            try head.signature(f[1]);
            if (f[0] == .signature) try head.signature(f[2]) else try head.string(f[2]);
        }
        head.end(fields);
        try head.pad(8);
        b.w.writeAll(head.out.items) catch return error.BusFailed;
        b.w.writeAll(c.body) catch return error.BusFailed;
        b.w.flush() catch return error.BusFailed;
    }

    fn receive(b: *Bus) Error!Message {
        var fixed: [16]u8 = undefined;
        b.r.readSliceAll(&fixed) catch return error.BusFailed;
        const endian: std.lang.Endian = switch (fixed[0]) {
            'l' => .little,
            'B' => .big,
            else => return error.BadMessage,
        };
        if (fixed[3] != 1) return error.BadMessage;
        const body_len = std.mem.readInt(u32, fixed[4..8], endian);
        const fields_len = std.mem.readInt(u32, fixed[12..16], endian);
        if (body_len > max_message or fields_len > max_message) return error.MessageTooLarge;
        const head_len = std.mem.alignForward(usize, fields_len, 8);
        const data = try b.gpa.alloc(u8, head_len + body_len);
        errdefer {
            std.crypto.secureZero(u8, data);
            b.gpa.free(data);
        }
        b.r.readSliceAll(data) catch return error.BusFailed;
        var m: Message = .{ .type = @fromBackingInt(fixed[1]), .data = data, .body = .{ .data = data[head_len..], .endian = endian } };
        // (the fields start 16 bytes into the message, so 8-aligned)
        var c: Cursor = .{ .data = data[0..fields_len], .endian = endian };
        while (!c.done()) {
            try c.pad(8);
            const field: Field = @fromBackingInt((try c.take(1))[0]);
            const sig = try c.signature();
            const value: []const u8 = if (std.mem.eql(u8, sig, "s") or std.mem.eql(u8, sig, "o"))
                try c.string()
            else if (std.mem.eql(u8, sig, "g"))
                try c.signature()
            else if (std.mem.eql(u8, sig, "u")) {
                const v = try c.int();
                if (field == .reply_serial) m.reply_serial = v;
                continue;
            } else return error.BadMessage;
            switch (field) {
                .path => m.path = value,
                .interface => m.interface = value,
                .member => m.member = value,
                .error_name => m.error_name = value,
                .sender => m.sender = value,
                .signature => m.signature = value,
                else => {},
            }
        }
        return m;
    }
};
