// SPDX-License-Identifier: MIT

//! A file up, down and half of it again, and a name that must not be believed.
//!
//! To run without a network the client talks to the module's `Server` in the
//! same thread, over a file system in this file that holds one file. A
//! directory on disk is served by `DirectoryFs` instead. Over SSH, reader and
//! writer are those of a `ChannelStream`; see the README.

const std = @import("std");
const sftp = @import("sftp");

fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

pub fn main() !void {
    var da: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    defer if (da.deinit() != 0) @panic("leak");
    const gpa = da.allocator();

    var one: OneFile = .{ .gpa = gpa };
    defer one.data.deinit(gpa);
    var server: sftp.Server = try .init(gpa, .{ .context = &one, .vtable = &OneFile.vtable }, .{});
    defer server.deinit();
    var buffer: [4096]u8 = undefined;
    var link: Link = .init(gpa, &server, &buffer);
    defer link.deinit();

    var client: sftp.Client = try .init(gpa, &link.reader, &link.requests.writer, .{});
    defer client.deinit();

    // Up: from any reader. The requests go out without waiting for each other.
    const text = "The quick brown fox jumps over the lazy dog.";
    var source: std.Io.Reader = .fixed(text);
    must(try client.uploadFile("fox", &source, .{ .permissions = 0o600 }, .{ .chunk = 10 }) == text.len, @src());

    // Down: into any writer.
    var sink: std.Io.Writer.Allocating = .init(gpa);
    defer sink.deinit();
    _ = try client.downloadFile("fox", &sink.writer, .{});
    must(std.mem.eql(u8, sink.written(), text), @src());

    // The rest of a file that is there up to octet 20: that is a resume.
    sink.clearRetainingCapacity();
    _ = try client.downloadFile("fox", &sink.writer, .{ .offset = 20 });
    must(std.mem.eql(u8, sink.written(), text[20..]), @src());

    // As a stream: a `std.Io.Writer` that writes behind, a `std.Io.Reader`
    // that reads ahead, both in buffers of ours.
    const file = try client.open("fox", .{ .read = true, .write = true }, .{});
    {
        var write_buffer: [64]u8 = undefined;
        var writer: sftp.FileWriter = undefined;
        try writer.init(&client, file, &write_buffer, .{ .offset = text.len });
        defer writer.deinit();
        try writer.interface.print(" {d} times.", .{2});
        try writer.interface.flush(); // the server has said yes to all of it

        // Long enough for the longest piece taken at once.
        var read_buffer: [64]u8 = undefined;
        var reader: sftp.FileReader = undefined;
        try reader.init(&client, file, &read_buffer, .{});
        defer reader.deinit();
        must(std.mem.eql(u8, try reader.interface.takeDelimiterExclusive('.'), text[0 .. text.len - 1]), @src());
        try reader.seekTo(text.len);
        must(std.mem.eql(u8, try reader.interface.take(9), " 2 times."), @src());
    }
    try client.close(file);

    // A no of the server is an error with a name, and its words are kept.
    if (client.stat("wolf")) |_| unreachable else |err| switch (err) {
        error.NoSuchFile => std.debug.print("wolf: {f}\n", .{&client.last_refusal}),
        else => return err,
    }

    // The names of a listing are the server's. One that is no plain name must
    // not become part of a path here.
    var dir = try client.openDir(".");
    var refused: usize = 0;
    while (try client.readDir(&dir)) |entry| {
        if (entry.isPlain()) {
            std.debug.print("{s}: {d} octets\n", .{ entry.name, entry.attributes.size orelse 0 });
        } else refused += 1;
    }
    try client.closeDir(&dir);
    must(refused == 1, @src());
}

/// What the client may do here: an operation that is not in `vtable` the
/// server refuses as unsupported.
const OneFile = struct {
    gpa: std.mem.Allocator,
    data: std.ArrayList(u8) = .empty,
    listed: usize = 0,

    const Error = sftp.FileSystem.Error;
    const vtable: sftp.FileSystem.VTable = .{
        .open = open,
        .read = read,
        .write = write,
        .stat = stat,
        .openDir = openDir,
        .nextEntry = nextEntry,
    };

    fn self(context: *anyopaque) *OneFile {
        return @ptrCast(@alignCast(context));
    }

    fn open(_: *anyopaque, path: []const u8, _: sftp.OpenFlags, _: sftp.Attributes) Error!usize {
        return if (std.mem.eql(u8, path, "fox")) 0 else error.NoSuchFile;
    }

    fn read(context: *anyopaque, _: usize, buffer: []u8, offset: u64) Error!usize {
        const data = self(context).data.items;
        const rest = data[@intCast(@min(offset, data.len))..];
        const n = @min(buffer.len, rest.len);
        @memcpy(buffer[0..n], rest[0..n]);
        return n;
    }

    fn write(context: *anyopaque, _: usize, data: []const u8, offset: u64) Error!void {
        const s = self(context);
        if (offset != s.data.items.len) return error.RemoteFailure;
        s.data.appendSlice(s.gpa, data) catch return error.NoSpaceLeft;
    }

    fn stat(context: *anyopaque, path: []const u8) Error!sftp.Attributes {
        _ = try open(context, path, .{}, .{});
        return .{ .size = self(context).data.items.len };
    }

    fn openDir(context: *anyopaque, _: []const u8) Error!usize {
        self(context).listed = 0;
        return 0;
    }

    fn nextEntry(context: *anyopaque, _: usize) Error!?sftp.Entry {
        const s = self(context);
        defer s.listed += 1;
        return switch (s.listed) {
            0 => .{ .name = "fox", .attributes = .{ .size = s.data.items.len } },
            // A server can say anything.
            1 => .{ .name = "../../.profile" },
            else => null,
        };
    }
};

/// Client and server in one thread: what the client has written is served
/// when it reads. Between two processes this is `Server.serve`.
const Link = struct {
    server: *sftp.Server,
    requests: std.Io.Writer.Allocating,
    answers: std.Io.Writer.Allocating,
    sent: usize = 0,
    reader: std.Io.Reader,

    fn init(gpa: std.mem.Allocator, server: *sftp.Server, buffer: []u8) Link {
        return .{
            .server = server,
            .requests = .init(gpa),
            .answers = .init(gpa),
            .reader = .{ .vtable = &.{ .stream = stream }, .buffer = buffer, .seek = 0, .end = 0 },
        };
    }

    fn deinit(l: *Link) void {
        l.requests.deinit();
        l.answers.deinit();
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const l: *Link = @alignCast(@fieldParentPtr("reader", r));
        if (l.sent == l.answers.written().len) {
            l.answers.clearRetainingCapacity();
            l.sent = 0;
            var octets: []const u8 = l.requests.written();
            while (l.server.feed(&octets, &l.answers.writer) catch return error.ReadFailed) {}
            l.requests.clearRetainingCapacity();
        }
        const n = try w.write(limit.sliceConst(l.answers.written()[l.sent..]));
        l.sent += n;
        return n;
    }
};
