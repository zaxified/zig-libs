// SPDX-License-Identifier: MIT

//! qpack — QPACK field compression for HTTP/3 (RFC 9204), sans-I/O.
//!
//! `Encoder` and `Decoder` each own their dynamic table. The caller moves
//! bytes: encoder stream and decoder stream instructions (in chunks of any
//! size) and encoded field sections, whole or as they arrive.

const std = @import("std");

pub const meta = .{
    .doc = "QPACK field compression for HTTP/3 (RFC 9204): encoder and decoder, dynamic table, blocked streams, sans-I/O",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .codec,
    .concurrency = .single_owner,
    .model_after = "ls-qpack (MIT), with RFC 9204",
    .deps = .{},
};

const common = @import("common.zig");
pub const Field = common.Field;
pub const HeaderList = common.HeaderList;
pub const ErrorCode = common.ErrorCode;
pub const errorCode = common.errorCode;
pub const isDefaultSensitive = common.isDefaultSensitive;

const decoder = @import("decoder.zig");
pub const Decoder = decoder.Decoder;
pub const SectionReader = decoder.Decoder.SectionReader;
pub const max_blocked_streams_limit = decoder.max_blocked_streams_limit;

const encoder = @import("encoder.zig");
pub const Encoder = encoder.Encoder;
pub const max_unacked_sections_limit = encoder.max_unacked_sections_limit;

pub const HuffmanMode = @import("wire.zig").HuffmanMode;
pub const max_table_capacity_limit = @import("table.zig").max_capacity_limit;
pub const static_table = @import("static_table.zig").table;

test {
    _ = common;
    _ = decoder;
    _ = encoder;
    _ = @import("huffman.zig");
    _ = @import("wire.zig");
    _ = @import("table.zig");
    _ = @import("wipe.zig");
    _ = @import("rfc_test.zig");
    _ = @import("limits_test.zig");
    _ = @import("section_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("vectors_test.zig");
}
