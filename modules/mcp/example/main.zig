// SPDX-License-Identifier: MIT

//! What a consumer does with `mcp`: register one tool, run the MCP lifecycle
//! (`initialize`, `notifications/initialized`) and one `tools/call` through
//! newline-delimited JSON-RPC exactly as a stdio transport would frame it,
//! and read the tool's textual result back off the wire. Then one event type
//! of the Events extension, polled twice.
//!
//! This is an example in the gate sense — it is built by
//! `zig build check-examples` against the PUBLISHED module (`deps` only, no
//! `test_deps`, no access to anything the module does not export). If a type
//! needed to drive a tool call is not public, or an error cannot be named
//! from outside, this file stops compiling.

const std = @import("std");
const mcp = @import("mcp");

/// A trivial "echo" tool: requires a string `text` argument, writes it back
/// uppercased. Demonstrates the required-argument-missing failure path via
/// `ToolCall.fail`.
fn echoHandler(_: ?*anyopaque, call: *mcp.ToolCall) bool {
    const text = call.strArg("text") orelse return call.fail("missing 'text'");
    for (text) |c| call.write(&.{std.ascii.toUpper(c)});
    return false; // not a tool failure — this is the answer
}

fn noStream(_: ?*anyopaque, _: u64) ?*std.Io.Writer {
    return null;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var da: std.heap.DebugAllocator(.{}) = .init;
    defer if (da.deinit() == .leak) @panic("leak");
    const gpa = da.allocator();

    var server = mcp.Server.init(gpa, .{ .name = "example-srv", .version = "1.0.0" });
    defer server.deinit();

    server.addTool(.{
        .name = "echo",
        .description = "Echo text back, uppercased.",
        .input_schema =
        \\{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}
        ,
        .handler = echoHandler,
    }) catch |err| switch (err) {
        // Named from outside: a second registration under the same name is
        // rejected rather than silently shadowing the first.
        error.DuplicateTool => unreachable, // this is the only registration
        // The schema carries no `x-mcp-header`, so none of its rules can fail
        // here; a schema that has one is checked at this call.
        error.HeaderAnnotationNotReachable,
        error.HeaderAnnotationInvalidName,
        error.HeaderAnnotationDuplicate,
        error.HeaderAnnotationInvalidType,
        => unreachable,
        error.OutOfMemory => return err,
    };

    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();

    // The lifecycle handshake: initialize, then the notification that has no
    // response (handleMessage writes nothing for it).
    try server.handleMessage(
        \\{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"example-client","version":"1"}}}
    , &out.writer);
    try server.handleMessage(
        \\{"jsonrpc":"2.0","method":"notifications/initialized"}
    , &out.writer);

    // A well-formed call.
    try server.handleMessage(
        \\{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}
    , &out.writer);

    // A call missing the required argument — exercises the `call.fail` path
    // and comes back as a JSON-RPC *result* with `isError:true` (MCP tool
    // failures are not JSON-RPC errors; only protocol-level problems are).
    try server.handleMessage(
        \\{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{}}}
    , &out.writer);

    // A request naming a tool that was never registered — this one IS a
    // JSON-RPC error, distinguishing "no such tool" from "tool ran and
    // failed".
    try server.handleMessage(
        \\{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nonexistent"}}
    , &out.writer);

    // The Events extension (Beta): an event type the application feeds, read
    // by a poll. The first poll without a cursor starts at "now"; the second
    // goes on from the cursor the first one gave.
    var ev = try mcp.events.Events.init(gpa, io, .{});
    defer ev.deinit();
    try ev.addType(.{ .name = "ticket.updated", .description = "Fires when a ticket changes" });
    try ev.attach(&server);
    var cursor_buf: [64]u8 = undefined;
    var cursor: []const u8 = "null";
    for (0..2) |_| {
        const poll = try gpa.print(
            \\{{"jsonrpc":"2.0","id":4,"method":"events/poll","params":{{"name":"ticket.updated","cursor":{s},"_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{{"name":"example-client","version":"1"}},"io.modelcontextprotocol/clientCapabilities":{{}}}}}}}}
        , .{cursor});
        defer gpa.free(poll);
        const before = out.writer.end;
        try server.handleMessage(poll, &out.writer);
        const answer = out.writer.buffered()[before..];
        if (cursor[0] == '"') {
            if (std.mem.find(u8, answer, "\"data\":{\"id\":\"T-1\"}") == null) return error.EventMissing;
            break;
        }
        const at = (std.mem.find(u8, answer, "\"cursor\":") orelse return error.CursorMissing) + "\"cursor\":".len;
        const end = std.mem.findScalarPos(u8, answer, at + 1, '"') orelse return error.CursorMissing;
        cursor = try std.mem.print(&cursor_buf, "{s}", .{answer[at .. end + 1]});
        // Nobody holds a stream here, so no sink is needed to reach one.
        _ = try ev.emit(.{ .writerFor = noStream }, "ticket.updated", .{ .data = "{\"id\":\"T-1\"}" });
    }

    const written = out.writer.buffered();
    std.debug.print("wire output ({d} bytes):\n{s}", .{ written.len, written });
}
