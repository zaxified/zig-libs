// SPDX-License-Identifier: MIT

//! A server in memory for the tests and the fuzz harnesses, joined to a client
//! by a Reader and a Writer: what the client flushes is served when it reads.
//! It can be told to answer out of order, in short pieces, or with a no: what
//! `sftp.Server` never does, and a client has to bear.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const wire = @import("wire.zig");

pub const Server = struct {
    gpa: Allocator,
    nodes: std.ArrayList(Node) = .empty,
    handles: std.ArrayList(?Open) = .empty,
    extensions: []const wire.Pairs.Pair = &.{},
    limits: wire.Limits = .{},

    /// What the client has sent and the server has not looked at.
    inbox: Writer.Allocating,
    /// Answers ready to go, each a whole packet.
    outbox: std.ArrayList([]u8) = .empty,
    /// The packet being read by the client, and how far.
    current: []u8 = &.{},
    at: usize = 0,

    reader: Reader,
    choices: Choices = .{},

    /// The most data in one answer to a READ.
    longest_read: u32 = std.math.maxInt(u32),
    /// READs and WRITEs that touch this octet are refused.
    bad_octet: ?u64 = null,
    /// READDIR gives this many names at a time.
    names_at_once: usize = 100,
    /// NAME answers that hold `.` alone, before the listing begins.
    dots_first: usize = 0,
    /// Closes the stream instead of the answer number so and so.
    closes_after: usize = std.math.maxInt(usize),
    answered: usize = 0,
    served: std.EnumArray(wire.Request.Kind, usize) = .initFill(0),
    most_waiting: usize = 0,
    /// WRITEs that came while DATA was still to be sent. A server that is
    /// stuck with its answers does not read, so a client that does this can
    /// end up with both sides waiting.
    writes_behind_data: usize = 0,

    /// Where the server has a choice, somebody else may make it: a number
    /// from 0 to `most`.
    pub const Choices = struct {
        context: *anyopaque = undefined,
        pick: ?*const fn (*anyopaque, most: usize) usize = null,

        fn get(c: Choices, most: usize) ?usize {
            const pick = c.pick orelse return null;
            return pick(c.context, most);
        }
    };

    const Node = struct {
        name: []u8,
        data: std.ArrayList(u8) = .empty,
        mode: u32,
        gone: bool = false,
    };
    const Open = struct { node: usize, listed: usize = 0, dots: usize = 0 };

    pub fn init(gpa: Allocator, read_buffer: []u8) Server {
        return .{
            .gpa = gpa,
            .inbox = .init(gpa),
            .reader = .{ .vtable = &.{ .stream = stream }, .buffer = read_buffer, .seek = 0, .end = 0 },
        };
    }

    pub fn deinit(s: *Server) void {
        for (s.nodes.items) |*n| {
            s.gpa.free(n.name);
            n.data.deinit(s.gpa);
        }
        s.nodes.deinit(s.gpa);
        s.handles.deinit(s.gpa);
        s.inbox.deinit();
        for (s.outbox.items) |p| s.gpa.free(p);
        s.outbox.deinit(s.gpa);
        s.gpa.free(s.current);
    }

    pub fn writer(s: *Server) *Writer {
        return &s.inbox.writer;
    }

    pub fn put(s: *Server, name: []const u8, data: []const u8, mode: u32) !void {
        const i = try s.create(name, mode);
        try s.nodes.items[i].data.appendSlice(s.gpa, data);
    }

    pub fn get(s: *Server, name: []const u8) ?[]const u8 {
        return s.nodes.items[s.lookup(name) orelse return null].data.items;
    }

    pub fn openHandles(s: *const Server) usize {
        var n: usize = 0;
        for (s.handles.items) |h| n += @intFromBool(h != null);
        return n;
    }

    fn create(s: *Server, name: []const u8, mode: u32) !usize {
        const copy = try s.gpa.dupe(u8, name);
        errdefer s.gpa.free(copy);
        try s.nodes.append(s.gpa, .{ .name = copy, .mode = mode });
        return s.nodes.items.len - 1;
    }

    fn lookup(s: *Server, name: []const u8) ?usize {
        for (s.nodes.items, 0..) |n, i| if (!n.gone and std.mem.eql(u8, n.name, name)) return i;
        return null;
    }

    // ── the stream ──────────────────────────────────────────────────────────

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const s: *Server = @alignCast(@fieldParentPtr("reader", r));
        if (s.at == s.current.len) {
            s.serve() catch return error.ReadFailed;
            if (s.outbox.items.len == 0 or s.answered >= s.closes_after) return error.EndOfStream;
            const i = s.choices.get(s.outbox.items.len - 1) orelse 0;
            s.gpa.free(s.current);
            s.current = s.outbox.orderedRemove(i);
            s.at = 0;
            s.answered += 1;
        }
        var part = limit.sliceConst(s.current[s.at..]);
        if (s.choices.get(part.len - 1)) |n| part = part[0 .. n + 1];
        const n = try w.write(part);
        s.at += n;
        return n;
    }

    fn serve(s: *Server) !void {
        var rest: []const u8 = s.inbox.written();
        while (rest.len >= 4) {
            const len = std.mem.readInt(u32, rest[0..4], .big);
            if (rest.len - 4 < len) return error.HalfAPacket;
            try s.take(rest[4..][0..len]);
            rest = rest[4 + len ..];
        }
        if (rest.len != 0) return error.HalfAPacket;
        s.inbox.clearRetainingCapacity();
        s.most_waiting = @max(s.most_waiting, s.outbox.items.len);
    }

    fn take(s: *Server, body: []const u8) !void {
        if (wire.parseInit(body)) |hello| {
            if (hello.version != 3) return error.WrongVersion;
            var buf: [1024]u8 = undefined;
            var w: Writer.Allocating = .init(s.gpa);
            defer w.deinit();
            try wire.writeVersion(&w.writer, 34000, .{ .extensions = try .encode(&buf, s.extensions) });
            try s.outbox.append(s.gpa, try w.toOwnedSlice());
            return;
        } else |_| {}
        const got = try wire.parseRequest(body);
        s.served.getPtr(got.request).* += 1;
        if (got.request == .write) {
            for (s.outbox.items) |packet| {
                if (packet[4] == @backingInt(wire.PacketType.data)) s.writes_behind_data += 1;
            }
        }
        try s.handle(got.id, got.request);
    }

    fn reply(s: *Server, id: u32, response: wire.Response) !void {
        var w: Writer.Allocating = .init(s.gpa);
        defer w.deinit();
        try wire.writeResponse(&w.writer, std.math.maxInt(u32), id, response);
        const packet = try w.toOwnedSlice();
        errdefer s.gpa.free(packet);
        try s.outbox.append(s.gpa, packet);
    }

    fn status(s: *Server, id: u32, code: wire.StatusCode) !void {
        return s.reply(id, .{ .status = .{ .code = code, .message = @tagName(code), .language = "en" } });
    }

    fn opened(s: *Server, octets: []const u8) ?*Open {
        if (octets.len != 4) return null;
        const i = std.mem.readInt(u32, octets[0..4], .big);
        if (i >= s.handles.items.len) return null;
        return if (s.handles.items[i]) |*o| o else null;
    }

    fn newHandle(s: *Server, id: u32, node: usize) !void {
        var octets: [4]u8 = undefined;
        std.mem.writeInt(u32, &octets, @intCast(s.handles.items.len), .big);
        try s.handles.append(s.gpa, .{ .node = node });
        try s.reply(id, .{ .handle = &octets });
    }

    fn attributes(n: *const Node) wire.Attributes {
        return .{ .size = n.data.items.len, .permissions = n.mode, .owner = .{ .uid = 1, .gid = 2 } };
    }

    fn isBad(s: *const Server, offset: u64, len: usize) bool {
        const bad = s.bad_octet orelse return false;
        return bad >= offset and bad - offset < len;
    }

    fn handle(s: *Server, id: u32, request: wire.Request) !void {
        switch (request) {
            .open => |o| {
                const node = s.lookup(o.path) orelse node: {
                    if (!o.flags.create) return s.status(id, .no_such_file);
                    break :node try s.create(o.path, 0o100000 | (o.attributes.permissions orelse 0o644));
                };
                if (o.flags.truncate) s.nodes.items[node].data.clearRetainingCapacity();
                try s.newHandle(id, node);
            },
            .opendir => |path| {
                const node = s.lookup(path) orelse return s.status(id, .no_such_file);
                try s.newHandle(id, node);
            },
            .close => |h| {
                if (s.opened(h) == null) return s.status(id, .failure);
                s.handles.items[std.mem.readInt(u32, h[0..4], .big)] = null;
                try s.status(id, .ok);
            },
            .read => |q| {
                const o = s.opened(q.handle) orelse return s.status(id, .failure);
                const data = s.nodes.items[o.node].data.items;
                if (s.isBad(q.offset, q.len)) return s.status(id, .permission_denied);
                if (q.offset >= data.len) return s.status(id, .eof);
                var part = data[@intCast(q.offset)..];
                part = part[0..@min(part.len, q.len, s.longest_read)];
                if (s.choices.get(7) == 0) part = part[0 .. s.choices.get(part.len - 1).? + 1];
                try s.reply(id, .{ .data = part });
            },
            .write => |q| {
                const o = s.opened(q.handle) orelse return s.status(id, .failure);
                if (s.isBad(q.offset, q.data.len)) return s.status(id, .failure);
                const data = &s.nodes.items[o.node].data;
                const start: usize = @intCast(q.offset);
                if (data.items.len < start + q.data.len)
                    try data.appendNTimes(s.gpa, 0, start + q.data.len - data.items.len);
                @memcpy(data.items[start..][0..q.data.len], q.data);
                try s.status(id, .ok);
            },
            .stat, .lstat => |path| {
                const node = s.lookup(path) orelse return s.status(id, .no_such_file);
                try s.reply(id, .{ .attributes = attributes(&s.nodes.items[node]) });
            },
            .fstat => |h| {
                const o = s.opened(h) orelse return s.status(id, .failure);
                try s.reply(id, .{ .attributes = attributes(&s.nodes.items[o.node]) });
            },
            .readdir => |h| {
                const o = s.opened(h) orelse return s.status(id, .failure);
                var entries: std.ArrayList(wire.Entry) = .empty;
                defer entries.deinit(s.gpa);
                const from = o.listed;
                if (o.dots < s.dots_first) {
                    o.dots += 1;
                    var dot: [64]u8 = undefined;
                    return s.reply(id, .{ .names = try .encode(&dot, &.{.{ .name = "." }}) });
                }
                while (o.listed < s.nodes.items.len and o.listed - from < s.names_at_once) : (o.listed += 1) {
                    const n = &s.nodes.items[o.listed];
                    try entries.append(s.gpa, .{ .name = n.name, .long_name = "?", .attributes = attributes(n) });
                }
                if (from == s.nodes.items.len) return s.status(id, .eof);
                const buf = try s.gpa.alloc(u8, 64 * 1024);
                defer s.gpa.free(buf);
                try s.reply(id, .{ .names = try .encode(buf, entries.items) });
            },
            .mkdir => |q| {
                if (s.lookup(q.path) != null) return s.status(id, .failure);
                _ = try s.create(q.path, 0o040755);
                try s.status(id, .ok);
            },
            .remove, .rmdir => |path| {
                const node = s.lookup(path) orelse return s.status(id, .no_such_file);
                s.nodes.items[node].gone = true;
                try s.status(id, .ok);
            },
            .realpath, .readlink, .expand_path, .home_directory => |path| {
                var buf: [512]u8 = undefined;
                var name_buf: [256]u8 = undefined;
                const name = try std.mem.print(&name_buf, "/home/{s}", .{path});
                try s.reply(id, .{ .names = try .encode(&buf, &.{.{ .name = name }}) });
            },
            .limits => {
                var buf: [32]u8 = undefined;
                var w: Writer = .fixed(&buf);
                try s.limits.write(&w);
                try s.reply(id, .{ .extended = w.buffered() });
            },
            .statvfs, .fstatvfs => {
                var buf: [88]u8 = undefined;
                var w: Writer = .fixed(&buf);
                try (wire.StatVfs{ .fragment_size = 4096, .blocks_available = 10 }).write(&w);
                try s.reply(id, .{ .extended = w.buffered() });
            },
            .extended => |q| {
                if (std.mem.eql(u8, q.name, "echo")) return s.reply(id, .{ .extended = q.payload });
                if (std.mem.eql(u8, q.name, "yes")) return s.status(id, .ok);
                try s.status(id, .op_unsupported);
            },
            else => try s.status(id, .ok),
        }
    }
};
