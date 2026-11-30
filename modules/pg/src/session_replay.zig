// SPDX-License-Identifier: MIT

//! Replays `testdata/session_trust.bin`: every byte a real PostgreSQL 19.0
//! server (the pinned image) sent during the scripted session of
//! `tools/interop.zig`, recorded by `zig build interop-pg -- --capture`.
//! The session: a 3.2 startup with one unknown `_pq_.` option, a simple query,
//! an error, an extended-protocol round trip in binary, LISTEN + NOTIFY.
//! This is the decoder's external anchor: the server, not our reading of the
//! documentation, produced these bytes.

const std = @import("std");
const frame = @import("frame.zig");
const wire = @import("wire.zig");

const transcript = @embedFile("testdata/session_trust.bin");

const testing = std.testing;

/// Walks the transcript message by message.
const Replay = struct {
    rest: []const u8 = transcript,

    fn next(r: *Replay) !wire.Backend {
        switch (try frame.next(r.rest, frame.max_payload_len)) {
            .need => return error.TranscriptTruncated,
            .message => |m| {
                r.rest = r.rest[m.consumed..];
                return wire.decode(m.msg);
            },
        }
    }

    fn expectTag(r: *Replay, comptime tag: std.meta.Tag(wire.Backend)) !@FieldType(wire.Backend, @tagName(tag)) {
        const m = try r.next();
        if (m != tag) {
            std.debug.print("replay: expected {s}, got {s}\n", .{ @tagName(tag), @tagName(m) });
            return error.UnexpectedMessage;
        }
        return @field(m, @tagName(tag));
    }
};

test "the recorded PostgreSQL 19.0 session decodes message by message, with the values the session asked for" {
    var r: Replay = .{};

    // Startup: the server supports 3.2 and names our unknown option. It sends
    // the full version number (0x00030002), not only the minor the protocol
    // documentation describes: this test is where that was found.
    const npv = try r.expectTag(.negotiate_protocol_version);
    try testing.expectEqual(@backingInt(wire.ProtocolVersion.v3_2), npv.newest_version);
    var opts = npv.unrecognized.iterator();
    try testing.expectEqualStrings("_pq_.zig_libs_unknown", opts.next().?);
    try testing.expectEqual(@as(?[]const u8, null), opts.next());
    try testing.expectEqual(wire.Authentication.ok, try r.expectTag(.authentication));

    var saw_version = false;
    var saw_app = false;
    var m = try r.next();
    while (m == .parameter_status) : (m = try r.next()) {
        const ps = m.parameter_status;
        if (std.mem.eql(u8, ps.name, "server_version")) {
            try testing.expect(std.mem.startsWith(u8, ps.value, "19.0"));
            saw_version = true;
        }
        if (std.mem.eql(u8, ps.name, "application_name")) {
            try testing.expectEqualStrings("pg-interop", ps.value);
            saw_app = true;
        }
    }
    try testing.expect(saw_version and saw_app);
    // Protocol 3.2: the server's cancel key is longer than the old 4 bytes.
    try testing.expect(m == .backend_key_data);
    try testing.expectEqual(@as(usize, 32), m.backend_key_data.key.len);
    try testing.expect(m.backend_key_data.pid > 0);
    try testing.expectEqual(wire.TransactionStatus.idle, try r.expectTag(.ready_for_query));

    // Simple query: n int4 = 1, t text NULL, e text ''.
    const rd = try r.expectTag(.row_description);
    try testing.expectEqual(@as(u16, 3), rd.count);
    var cols = rd.iterator();
    const want = [_]struct { []const u8, u32 }{ .{ "n", 23 }, .{ "t", 25 }, .{ "e", 25 } };
    for (want) |wc| {
        const c = cols.next().?;
        try testing.expectEqualStrings(wc[0], c.name);
        try testing.expectEqual(wc[1], c.type_oid);
        try testing.expectEqual(wire.Format.text, c.format);
        try testing.expectEqual(@as(u32, 0), c.table_oid);
    }
    var vals = (try r.expectTag(.data_row)).iterator();
    try testing.expectEqualStrings("1", vals.next().?.?);
    try testing.expectEqual(@as(?[]const u8, null), vals.next().?);
    try testing.expectEqualStrings("", vals.next().?.?);
    try testing.expectEqualStrings("SELECT 1", try r.expectTag(.command_complete));
    _ = try r.expectTag(.ready_for_query);

    // The error: undefined_table, with the fields a client reports.
    const e = try r.expectTag(.error_response);
    try testing.expectEqualStrings("42P01", e.get('C').?);
    try testing.expectEqualStrings("ERROR", e.get('S').?);
    try testing.expectEqualStrings("ERROR", e.get('V').?); // non-localized severity
    try testing.expect(std.mem.indexOf(u8, e.get('M').?, "no_such_table") != null);
    try testing.expect(e.get('P') != null); // the position in the query
    try testing.expectEqual(wire.TransactionStatus.idle, try r.expectTag(.ready_for_query));

    // Extended protocol, binary both ways: 5::int8 + 1 = 6.
    _ = try r.expectTag(.parse_complete);
    _ = try r.expectTag(.bind_complete);
    const erd = try r.expectTag(.row_description);
    var ecols = erd.iterator();
    const rcol = ecols.next().?;
    try testing.expectEqualStrings("r", rcol.name);
    try testing.expectEqual(@as(u32, 20), rcol.type_oid);
    try testing.expectEqual(@as(i16, 8), rcol.typlen);
    try testing.expectEqual(wire.Format.binary, rcol.format);
    var evals = (try r.expectTag(.data_row)).iterator();
    const six = evals.next().?.?;
    try testing.expectEqual(@as(i64, 6), std.mem.readInt(i64, six[0..8], .big));
    try testing.expectEqualStrings("SELECT 1", try r.expectTag(.command_complete));
    _ = try r.expectTag(.ready_for_query);

    // LISTEN and NOTIFY: two command tags, then our own notification.
    try testing.expectEqualStrings("LISTEN", try r.expectTag(.command_complete));
    try testing.expectEqualStrings("NOTIFY", try r.expectTag(.command_complete));
    const note = try r.expectTag(.notification_response);
    try testing.expectEqualStrings("ch", note.channel);
    try testing.expectEqualStrings("hi", note.payload);
    try testing.expectEqual(wire.TransactionStatus.idle, try r.expectTag(.ready_for_query));

    // Nothing after the last ReadyForQuery.
    try testing.expectEqual(@as(usize, 0), r.rest.len);
}
