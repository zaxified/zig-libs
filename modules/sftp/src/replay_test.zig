// SPDX-License-Identifier: MIT

//! An exchange with OpenSSH's `sftp-server`, replayed. `testdata/openssh.txt`
//! was written by `zig build interop-sftp -- --capture PATH`: one packet a
//! line, `>` to the server, `<` from it.

const std = @import("std");
const wire = @import("wire.zig");
const Session = @import("session.zig").Session;

const testing = std.testing;
const gpa = testing.allocator;
const transcript = @embedFile("testdata/openssh.txt");

const Lines = struct {
    it: std.mem.SplitIterator(u8, .scalar) = std.mem.splitScalar(u8, transcript, '\n'),
    buf: [4096]u8 = undefined,

    /// The next packet, its length in front; null at the end.
    fn next(l: *Lines, side: u8) !?[]const u8 {
        while (l.it.next()) |line| {
            if (line.len == 0 or line[0] == '#') continue;
            try testing.expectEqual(side, line[0]);
            return try std.fmt.hexToBytes(&l.buf, line[2..]);
        }
        return null;
    }
};

test "OpenSSH's packets and ours to it: read, and written again octet by octet" {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    const w = &out.writer;
    var count: usize = 0;
    // Each request, then its answer.
    var lines: Lines = .{};
    while (try lines.next('>')) |request| : (count += 1) {
        if (count == 0) {
            try wire.writeInit(w, 4096, try wire.parseInit(request[4..]));
        } else {
            const r = try wire.parseRequest(request[4..]);
            try wire.writeRequest(w, 4096, r.id, r.request);
        }
        try testing.expectEqualSlices(u8, request, out.written());
        out.clearRetainingCapacity();
        const answer = (try lines.next('<')).?;
        if (count == 0) {
            try wire.writeVersion(w, 4096, try wire.parseVersion(answer[4..]));
        } else {
            const r = try wire.parseResponse(answer[4..]);
            try wire.writeResponse(w, 4096, r.id, r.response);
        }
        try testing.expectEqualSlices(u8, answer, out.written());
        out.clearRetainingCapacity();
    }
    try testing.expectEqual(@as(usize, 24), count);
}

fn expectName(want: []const u8, r: wire.Response) !void {
    var it = r.names.iterator();
    try testing.expectEqualStrings(want, it.next().?.name);
    try testing.expectEqual(null, it.next());
}

test "a session against OpenSSH's answers, the values in them" {
    var s: Session = try .init(gpa, .{});
    defer s.deinit();
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var lines: Lines = .{};
    var handle: wire.Handle = .{};
    var names: usize = 0;

    try s.start(&out.writer);
    try testing.expectEqualSlices(u8, (try lines.next('>')).?, out.written());
    var bytes = (try lines.next('<')).?;
    try testing.expectEqual(Session.Event.ready, (try s.feed(&bytes)).?);
    for (std.enums.values(wire.Extension)) |e| try testing.expect(s.supports(e));

    var i: usize = 0;
    while (try lines.next('>')) |packet| : (i += 1) {
        out.clearRetainingCapacity();
        // `packet` and what is parsed of it lie in the buffer of `lines`.
        const id = try s.request(&out.writer, (try wire.parseRequest(packet[4..])).request, i);
        try testing.expectEqualSlices(u8, packet, out.written());
        bytes = (try lines.next('<')).?;
        const answer = (try s.feed(&bytes)).?.answer;
        try testing.expectEqual(id, answer.id);
        try testing.expectEqual(@as(u64, i), answer.context);
        const r = answer.response;
        switch (i) {
            0 => {
                const l = try wire.Limits.parse(r.extended);
                try testing.expectEqual(@as(u64, 256 * 1024), l.max_packet);
                try testing.expectEqual(@as(u64, 256 * 1024 - 1024), l.max_read);
                try testing.expectEqual(@as(u64, 256 * 1024 - 1024), l.max_write);
            },
            1, 14 => handle = try .from(r.handle),
            4 => try testing.expectEqualStrings("world", r.data),
            5, 16 => try testing.expectEqual(wire.StatusCode.eof, r.status.code),
            7 => {
                try testing.expectEqual(@as(?u64, 12), r.attributes.size);
                try testing.expectEqual(wire.Attributes.Kind.file, r.attributes.kind());
                try testing.expectEqual(@as(u32, 0o640), r.attributes.permissions.? & 0o777);
                // The READ in between has renewed the time of access.
                try testing.expectEqual(@as(u32, 1_100_000_000), r.attributes.times.?.modify);
            },
            9 => {
                try testing.expectEqual(wire.StatusCode.no_such_file, r.status.code);
                try testing.expectEqualStrings("No such file", r.status.message);
            },
            // The link leads to the file and not the other way round: the
            // order of the two paths is the one OpenSSH reads.
            11 => try expectName("file", r),
            15 => {
                var it = r.names.iterator();
                while (it.next()) |entry| : (names += 1) {
                    if (!entry.isPlain()) {
                        try testing.expectEqual(wire.Attributes.Kind.directory, entry.attributes.kind());
                        continue;
                    }
                    try testing.expectEqualStrings("name", entry.name);
                    try testing.expect(std.mem.startsWith(u8, entry.long_name, "-rw-r-----"));
                    try testing.expect(std.mem.endsWith(u8, entry.long_name, " name"));
                }
                try testing.expectEqual(@as(usize, 3), names);
            },
            18 => try expectName("/usr", r),
            19 => {
                const v = try wire.StatVfs.parse(r.extended);
                try testing.expectEqual(@as(u64, 4096), v.fragment_size);
                try testing.expectEqual(@as(u64, 255), v.name_max);
            },
            22 => try testing.expectEqual(wire.StatusCode.op_unsupported, r.status.code),
            else => try testing.expectEqual(wire.StatusCode.ok, r.status.code),
        }
    }
    try testing.expectEqual(@as(usize, 23), i);
    try testing.expect(handle.slice().len != 0);
}
