// SPDX-License-Identifier: MIT

//! A file up, down and half of it again, and a name that must not be believed.
//!
//! To run without a network the client talks to a server of forty lines in
//! this file, which holds one file and is made of the module's codec. Over
//! SSH, reader and writer are those of a `ChannelStream`; see the README.

const std = @import("std");
const sftp = @import("sftp");

fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

pub fn main() !void {
    var da: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    defer if (da.deinit() != 0) @panic("leak");
    const gpa = da.allocator();

    var buffer: [4096]u8 = undefined;
    var server: OneFile = .init(gpa, &buffer);
    defer server.deinit();

    var client: sftp.Client = try .init(gpa, &server.reader, &server.requests.writer, .{});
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

/// The far side: answers when it is read from.
const OneFile = struct {
    gpa: std.mem.Allocator,
    requests: std.Io.Writer.Allocating,
    answers: std.Io.Writer.Allocating,
    sent: usize = 0,
    listed: bool = false,
    file: std.ArrayList(u8) = .empty,
    reader: std.Io.Reader,

    fn init(gpa: std.mem.Allocator, buffer: []u8) OneFile {
        return .{
            .gpa = gpa,
            .requests = .init(gpa),
            .answers = .init(gpa),
            .reader = .{ .vtable = &.{ .stream = stream }, .buffer = buffer, .seek = 0, .end = 0 },
        };
    }

    fn deinit(s: *OneFile) void {
        s.requests.deinit();
        s.answers.deinit();
        s.file.deinit(s.gpa);
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const s: *OneFile = @alignCast(@fieldParentPtr("reader", r));
        if (s.sent == s.answers.written().len) {
            s.answers.clearRetainingCapacity();
            s.sent = 0;
            var rest: []const u8 = s.requests.written();
            while (rest.len != 0) {
                const len = std.mem.readInt(u32, rest[0..4], .big);
                s.answer(rest[4..][0..len]) catch return error.ReadFailed;
                rest = rest[4 + len ..];
            }
            s.requests.clearRetainingCapacity();
        }
        const n = try w.write(limit.sliceConst(s.answers.written()[s.sent..]));
        s.sent += n;
        return n;
    }

    fn answer(s: *OneFile, body: []const u8) !void {
        const w = &s.answers.writer;
        const max = 34000;
        if (sftp.wire.parseInit(body)) |_| return sftp.wire.writeVersion(w, max, .{}) else |_| {}
        const got = try sftp.wire.parseRequest(body);
        var buf: [256]u8 = undefined;
        const response: sftp.Response = switch (got.request) {
            .open, .opendir => .{ .handle = "1" },
            .write => |q| response: {
                if (q.offset != s.file.items.len) break :response .{ .status = .{ .code = .failure } };
                try s.file.appendSlice(s.gpa, q.data);
                break :response .{ .status = .{ .code = .ok } };
            },
            .read => |q| if (q.offset < s.file.items.len)
                .{ .data = s.file.items[@intCast(q.offset)..][0..@min(q.len, s.file.items.len - q.offset)] }
            else
                .{ .status = .{ .code = .eof } },
            .readdir => if (s.listed) .{ .status = .{ .code = .eof } } else response: {
                s.listed = true;
                break :response .{ .names = try .encode(&buf, &.{
                    .{ .name = "fox", .attributes = .{ .size = s.file.items.len } },
                    .{ .name = "../../.profile" },
                }) };
            },
            .close => .{ .status = .{ .code = .ok } },
            else => .{ .status = .{ .code = .no_such_file, .message = "never heard of it" } },
        };
        try sftp.wire.writeResponse(w, max, got.id, response);
    }
};
