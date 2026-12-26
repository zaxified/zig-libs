// SPDX-License-Identifier: MIT

//! Types both sides share: the field, the decoded list, the error codes.

const std = @import("std");
const wipe = @import("wipe.zig");
const Allocator = std.mem.Allocator;

/// One field line. Decoded fields' slices are owned by their `HeaderList`;
/// fields passed to the encoder are borrowed for the call. Same shape as
/// `http.hpack.Field`.
pub const Field = struct {
    name: []const u8,
    value: []const u8,
    /// Encoder: send as a never-indexed literal ('N' bit, RFC 9204 7.1.3),
    /// keep it out of the dynamic table and send the value as raw octets.
    /// Decoder: set when the peer set the 'N' bit, so that an intermediary
    /// keeps it.
    sensitive: bool = false,
    /// Encoder: never insert this field into the dynamic table, for a value
    /// that will not repeat. It is still sent as a reference where the static
    /// or dynamic table already holds it, or its name, and unlike `sensitive`
    /// it sets no 'N' bit and keeps Huffman coding. The decoder leaves it
    /// false (nothing on the wire says it).
    no_index: bool = false,
};

/// A decoded field section. Owns every name and value.
pub const HeaderList = struct {
    fields: []Field,
    /// Every name and value of `fields`, in one allocation.
    storage: []u8 = &.{},

    pub fn deinit(hl: *HeaderList, gpa: Allocator) void {
        wipe.free(gpa, hl.storage);
        gpa.free(hl.fields);
        hl.* = undefined;
    }
};

/// The two QPACK settings (RFC 9204 5), as a decoder advertises them and an
/// encoder is given them.
pub const Settings = struct {
    /// SETTINGS_QPACK_MAX_TABLE_CAPACITY (0x01).
    max_table_capacity: u64 = 0,
    /// SETTINGS_QPACK_BLOCKED_STREAMS (0x07).
    max_blocked_streams: u64 = 0,
};

/// The connection error codes of RFC 9204 6.
pub const ErrorCode = enum(u16) {
    decompression_failed = 0x200,
    encoder_stream_error = 0x201,
    decoder_stream_error = 0x202,
};

/// The HTTP/3 error code to close the connection with, or null for an error
/// that is not the peer's doing (memory, a local limit, caller misuse).
pub fn errorCode(err: anyerror) ?ErrorCode {
    return switch (err) {
        error.DecompressionFailed, error.TooManyBlockedStreams => .decompression_failed,
        error.EncoderStreamError => .encoder_stream_error,
        error.DecoderStreamError => .decoder_stream_error,
        else => null,
    };
}

/// The credentials an encoder treats as sensitive without being told:
/// `authorization`, `proxy-authorization` and a `cookie` under 20 octets
/// (nghttp2's never-index policy).
pub fn isDefaultSensitive(f: Field) bool {
    if (std.mem.eql(u8, f.name, "authorization")) return true;
    if (std.mem.eql(u8, f.name, "proxy-authorization")) return true;
    return std.mem.eql(u8, f.name, "cookie") and f.value.len < 20;
}

test "error codes of the RFC" {
    try std.testing.expectEqual(@as(?ErrorCode, .decompression_failed), errorCode(error.DecompressionFailed));
    try std.testing.expectEqual(@as(?ErrorCode, .decompression_failed), errorCode(error.TooManyBlockedStreams));
    try std.testing.expectEqual(@as(?ErrorCode, .encoder_stream_error), errorCode(error.EncoderStreamError));
    try std.testing.expectEqual(@as(?ErrorCode, .decoder_stream_error), errorCode(error.DecoderStreamError));
    try std.testing.expectEqual(@as(?ErrorCode, null), errorCode(error.OutOfMemory));
    try std.testing.expectEqual(@as(u16, 0x200), @backingInt(ErrorCode.decompression_failed));
}
