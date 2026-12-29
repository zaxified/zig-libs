// SPDX-License-Identifier: MIT

//! Webhook receiver: checks the HMAC signature and appends each event to a file.
//!
//! Shows: `webhooksig` as `router` middleware (GitHub style: header
//! `X-Hub-Signature-256: sha256=<hex>`), reading the verified body with
//! `webhooksig.bodyOf`, shared state behind a mutex, `jsontext.depthWithin`
//! before parsing foreign JSON.
//!
//! Run: `WEBHOOK_SECRET=s3cret ./zig-out/bin/webhook-receiver`, then
//!   body='{"action":"ping"}'
//!   sig=$(printf %s "$body" | openssl dgst -sha256 -hmac s3cret -r | cut -d' ' -f1)
//!   curl -i -H "X-Hub-Signature-256: sha256=$sig" -d "$body" http://127.0.0.1:8082/hook
//! Events go to ./events.jsonl, one JSON value per line, synced before the 200.
//! An unfinished last line, left by a crash, is removed at start.
//! In GitHub set the webhook's content type to application/json: the default,
//! form encoding, is answered 400.
//!
//! Limits:
//! - A body over 1 MiB gets 413 and the event is not stored. To raise it, set
//!   `max_body_bytes` in both `http.Server.Options` and `webhooksig.Verifier`.
//! - This signature scheme carries no timestamp, so a captured request can be
//!   replayed. Senders that need protection send a delivery id to remember, or
//!   use `webhooksig`'s timestamped schemes.
//! - One process per file: two would overwrite each other's lines.
//! - The file grows without bound; no rotation.
//! - Plain HTTP on the loopback; put TLS in front, or see https-static-site.

const std = @import("std");
const http = @import("http");
const router = @import("router");
const webhooksig = @import("webhooksig");
const jsontext = @import("jsontext");

const Log = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    file: std.Io.File,
    mutex: std.Io.Mutex = .init,
    end: u64,

    fn appendLine(log: *Log, line: []const u8) !void {
        try log.mutex.lock(log.io);
        defer log.mutex.unlock(log.io);
        // A failed write leaves no half line for the next event to follow.
        errdefer log.file.setLength(log.io, log.end) catch {};
        try log.file.writePositionalAll(log.io, line, log.end);
        try log.file.sync(log.io);
        log.end += line.len;
    }
};

fn onHook(ctx: *router.Ctx) anyerror!void {
    const log: *Log = @ptrCast(@alignCast(ctx.state.?));
    var arena_state = std.heap.ArenaAllocator.init(log.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // The exact bytes the signature covered. The request body is consumed.
    const body = webhooksig.bodyOf(ctx).?;
    // std.json's writer asserts on very deep nesting, so bound it first.
    if (!jsontext.depthWithin(body, 64)) return reject(ctx);
    // Parse and write again, so that one event is exactly one line. Numbers
    // stay the text the sender wrote.
    const value = std.json.parseFromSliceLeaky(std.json.Value, arena, body, .{
        .parse_numbers = false,
    }) catch |err| switch (err) {
        error.OutOfMemory => return err, // ours, not the sender's: a 500
        else => return reject(ctx),
    };
    const json = try std.json.Stringify.valueAlloc(arena, value, .{});
    try log.appendLine(try arena.print("{s}\n", .{json}));
    try ctx.res.writeAll("ok\n");
}

/// The length of `file` up to and including its last newline.
fn wholeLines(io: std.Io, file: std.Io.File, len: u64) !u64 {
    var buf: [4096]u8 = undefined;
    var end = len;
    while (end > 0) {
        const chunk = buf[0..@intCast(@min(end, buf.len))];
        const start = end - chunk.len;
        if (try file.readPositionalAll(io, chunk, start) != chunk.len) return error.UnexpectedEndOfFile;
        if (std.mem.findScalarLast(u8, chunk, '\n')) |i| return start + i + 1;
        end = start;
    }
    return 0;
}

fn reject(ctx: *router.Ctx) anyerror!void {
    ctx.res.setStatus(400);
    try ctx.res.writeAll("invalid JSON\n");
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    const secret = init.environ_map.get("WEBHOOK_SECRET") orelse "";
    if (secret.len == 0) {
        std.log.err("WEBHOOK_SECRET is not set", .{});
        std.process.exit(1);
    }

    const file = try std.Io.Dir.cwd().createFile(io, "events.jsonl", .{ .read = true, .truncate = false });
    defer file.close(io);
    // A crash can leave a line without its end. Its sender never got the 200,
    // so it is cut off: the file holds whole lines only.
    const found = try file.length(io);
    var log: Log = .{ .gpa = gpa, .io = io, .file = file, .end = try wholeLines(io, file, found) };
    if (log.end < found) {
        try file.setLength(io, log.end);
        try file.sync(io);
    }

    var verifier = try webhooksig.Verifier.init(gpa, .{
        .secret = secret,
        .header = "X-Hub-Signature-256",
    });
    defer verifier.deinit();

    var r = router.Router.init(gpa);
    defer r.deinit();
    r.state = &log;
    // Answers 401 before the handler unless the signature matches.
    try r.use(verifier.middleware());
    try r.post("/hook", onHook);

    var server = http.Server.init(io, gpa, .{
        .handler = r.handler(),
        .context = &r,
        .addr = "127.0.0.1",
        .port = 8082,
    });
    defer server.deinit();
    std.log.info("listening on http://127.0.0.1:8082", .{});
    try server.listen();
}
