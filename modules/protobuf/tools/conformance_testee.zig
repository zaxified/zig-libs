// SPDX-License-Identifier: MIT

//! The program under test of the official conformance suite
//! (`conformance/` of protocolbuffers/protobuf): `interop-protobuf --testee`.
//! The suite's runner starts it and speaks to it over stdin and stdout, each
//! message a little-endian 32-bit length and a `ConformanceRequest` or
//! `ConformanceResponse`. Both are read and written by the codec under test.
//!
//! It answers for `TestAllTypesProto3` in the binary, JSON and text format and
//! says "skipped" to the rest (proto2, editions, JSPB). `--record FILE` writes
//! every exchange to a file, which `freeze_suite.py` turns into
//! `src/testdata/suite_json.zig` and `suite_text.zig`. How to build and
//! run the suite: README.md in this directory.

const std = @import("std");
const pb = @import("protobuf");
const suite = pb.conformance.suite;
const Field = pb.Field;

const Format = enum(i32) { unspecified = 0, protobuf = 1, json = 2, jspb = 3, text = 4, _ };
const Category = enum(i32) { unspecified = 0, binary = 1, json = 2, json_ignore_unknown = 3, jspb = 4, text = 5, _ };

const Request = struct {
    payload: ?Payload = null,
    requested_output_format: Format = .unspecified,
    message_type: []const u8 = "",
    test_category: Category = .unspecified,
    print_unknown_fields: bool = false,
    pub const pb_fields = .{
        .payload = pb.oneof,
        .requested_output_format = Field{ .number = 3, .kind = .@"enum" },
        .message_type = Field{ .number = 4, .kind = .string },
        .test_category = Field{ .number = 5, .kind = .@"enum" },
        .print_unknown_fields = Field{ .number = 9, .kind = .bool },
    };
    const Payload = union(enum) {
        protobuf: []const u8,
        // `string` in the .proto, but some of what the suite sends is not text.
        json: []const u8,
        jspb: []const u8,
        text: []const u8,
        pub const pb_fields = .{
            .protobuf = Field{ .number = 1, .kind = .bytes },
            .json = Field{ .number = 2, .kind = .bytes },
            .jspb = Field{ .number = 7, .kind = .bytes },
            .text = Field{ .number = 8, .kind = .bytes },
        };
    };
};

const Response = struct {
    result: ?Result = null,
    pub const pb_fields = .{ .result = pb.oneof };
    const Result = union(enum) {
        parse_error: []const u8,
        runtime_error: []const u8,
        protobuf: []const u8,
        json: []const u8,
        skipped: []const u8,
        serialize_error: []const u8,
        text: []const u8,
        pub const pb_fields = .{
            .parse_error = Field{ .number = 1, .kind = .string },
            .runtime_error = Field{ .number = 2, .kind = .string },
            .protobuf = Field{ .number = 3, .kind = .bytes },
            .json = Field{ .number = 4, .kind = .string },
            .skipped = Field{ .number = 5, .kind = .string },
            .serialize_error = Field{ .number = 6, .kind = .string },
            .text = Field{ .number = 8, .kind = .string },
        };
    };
};

pub fn run(gpa: std.mem.Allocator, io: std.Io, record: ?[]const u8) !void {
    var in_buf: [1 << 16]u8 = undefined;
    var in = std.Io.File.stdin().reader(io, &in_buf);
    var out_buf: [1 << 16]u8 = undefined;
    var out = std.Io.File.stdout().writer(io, &out_buf);
    var log_buf: [1 << 16]u8 = undefined;
    const log_file = if (record) |path| try std.Io.Dir.cwd().createFile(io, path, .{}) else null;
    defer if (log_file) |f| f.close(io);
    var log = if (log_file) |f| f.writer(io, &log_buf) else null;

    while (true) {
        const len = in.interface.takeInt(u32, .little) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const frame = try a.alloc(u8, len);
        try in.interface.readSliceAll(frame);
        const request = (try pb.decode(Request, a, frame, .{})).value;
        const response: Response = .{ .result = try answer(a, request) };
        const bytes = try pb.encodeAlloc(a, response, .{});
        try out.interface.writeInt(u32, @intCast(bytes.len), .little);
        try out.interface.writeAll(bytes);
        try out.interface.flush();
        if (log) |*l| {
            for ([_][]const u8{ frame, bytes }) |part| {
                try l.interface.writeInt(u32, @intCast(part.len), .little);
                try l.interface.writeAll(part);
            }
        }
    }
    if (log) |*l| try l.interface.flush();
}

fn answer(a: std.mem.Allocator, request: Request) !Response.Result {
    if (!std.mem.eql(u8, request.message_type, suite.full_name)) return .{ .skipped = "message type" };
    const input: suite.Input = switch (request.payload orelse return .{ .runtime_error = "no payload" }) {
        .protobuf => |bytes| .{ .wire = bytes },
        .json => |text| .{ .json = text },
        .text => |doc| .{ .text = doc },
        .jspb => return .{ .skipped = "format" },
    };
    const output: suite.Output = switch (request.requested_output_format) {
        .protobuf => .wire,
        .json => .json,
        .text => if (request.print_unknown_fields) .text_unknown else .text,
        else => return .{ .skipped = "format" },
    };
    return switch (suite.answer(a, input, request.test_category == .json_ignore_unknown, output)) {
        .ok => |bytes| switch (output) {
            .wire => .{ .protobuf = bytes },
            .json => .{ .json = bytes },
            .text, .text_unknown => .{ .text = bytes },
        },
        .parse_error => |err| .{ .parse_error = @errorName(err) },
        .serialize_error => |err| .{ .serialize_error = @errorName(err) },
    };
}
