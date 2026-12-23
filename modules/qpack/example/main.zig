// SPDX-License-Identifier: MIT

//! One request over QPACK, both ends: the client encodes its header fields,
//! the server decodes them and acknowledges. The three buffers are what an
//! HTTP/3 layer would write to the encoder stream, the request stream (in a
//! HEADERS frame) and the decoder stream.

const std = @import("std");
const qpack = @import("qpack");

fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

pub fn main() !void {
    var da: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    defer if (da.deinit() != 0) @panic("leak");
    const gpa = da.allocator();

    // The server advertises these in its SETTINGS frame.
    var server: qpack.Decoder = .init(gpa, .{ .max_table_capacity = 4096, .max_blocked_streams = 8 });
    defer server.deinit();
    var client: qpack.Encoder = .init(gpa, .{});
    defer client.deinit();

    var encoder_stream: std.ArrayList(u8) = .empty;
    defer encoder_stream.deinit(gpa);
    var headers_frame: std.ArrayList(u8) = .empty;
    defer headers_frame.deinit(gpa);
    var decoder_stream: std.ArrayList(u8) = .empty;
    defer decoder_stream.deinit(gpa);

    // The client has read the server's SETTINGS.
    try client.setPeerSettings(.{ .max_table_capacity = 4096, .max_blocked_streams = 8 }, &encoder_stream);

    const request = [_]qpack.Field{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "www.example.com" },
        .{ .name = ":path", .value = "/" },
        // Never indexed, without being told: credentials stay out of the table.
        .{ .name = "authorization", .value = "Bearer secret" },
    };
    try client.encodeSection(0, &request, &headers_frame, &encoder_stream);

    // The two streams arrive independently; here the HEADERS frame first, so
    // the section waits for the table entries it refers to.
    var result = try server.decodeSection(0, headers_frame.items);
    if (result == .blocked) {
        try server.feedEncoderStream(encoder_stream.items);
        const unblocked = (try server.nextUnblocked()) orelse return error.StillBlocked;
        result = .{ .fields = try unblocked.result };
    }
    var list = result.fields;
    defer list.deinit(gpa);

    must(list.fields.len == request.len, @src());
    for (request, list.fields) |sent, got| {
        must(std.mem.eql(u8, sent.name, got.name), @src());
        must(std.mem.eql(u8, sent.value, got.value), @src());
    }
    must(list.fields[4].sensitive, @src());

    // The acknowledgment lets the client evict, and use without risk, what
    // this section referred to.
    try server.writeDecoderStream(&decoder_stream);
    try client.feedDecoderStream(decoder_stream.items);

    std.debug.print("{d} fields in {d} + {d} octets\n", .{ list.fields.len, headers_frame.items.len, encoder_stream.items.len });
}
