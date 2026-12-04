// SPDX-License-Identifier: MIT

//! The module's external anchor, replayed with no container and no waiting.
//! `testdata/libpq_flows.txt` is written by `zig build interop-oauthdevice --
//! --capture` (`tools/interop.zig`): for each case, the inputs, every request
//! libpq 19.0's built-in device flow (`libpq-oauth`) sent to a stand-in
//! provider with the provider's answer (`<- status TAB content-type TAB body`),
//! libpq's prompt and its outcome (the token, or its error message).
//!
//! Each case is replayed here: the provider's answers are served in order by
//! an `http.Client` round tripper, which records this module's requests in
//! the transcript's own line format; the requests, the prompt and the outcome
//! must be libpq's. The one documented difference (SPEC.md § Anchoring) is
//! the text of a JSON syntax error: `the response is not JSON` for libpq's
//! JSON lexer message, after the same context.

const std = @import("std");
const http = @import("http");
const od = @import("root.zig");
const testing = std.testing;

const transcript = @embedFile("testdata/libpq_flows.txt");
const base = "http://provider.test";

const Answer = struct { status: u16, ctype: ?[]const u8, body: []const u8 };

const Replay = struct {
    a: std.mem.Allocator,
    answers: []const Answer,
    at: usize = 0,
    log: std.ArrayList(u8) = .empty,

    fn tripper(r: *Replay) http.Client.RoundTripper {
        return .{ .ctx = r, .round_trip = roundTrip };
    }

    fn roundTrip(ctx: ?*anyopaque, c: *http.Client, req: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
        const r: *Replay = @ptrCast(@alignCast(ctx.?));
        var auth: []const u8 = "-";
        var ctype: []const u8 = "-";
        for (req.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "authorization")) auth = h.value;
            if (std.ascii.eqlIgnoreCase(h.name, "content-type")) ctype = h.value;
        }
        r.log.print(r.a, "{s} {s} auth={s} ctype={s} body={s}\n", .{ if (req.method == .get) "GET" else "POST", req.url.path, auth, ctype, req.body orelse "" }) catch return error.OutOfMemory;
        if (r.at >= r.answers.len) return error.ConnectFailed; // libpq made no such request
        const ans = r.answers[r.at];
        r.at += 1;
        r.log.print(r.a, "<- {d}\t{s}\t{s}\n", .{ ans.status, ans.ctype orelse "-", ans.body }) catch return error.OutOfMemory;
        var hs: [1]http.Header = undefined;
        const headers: []const http.Header = if (ans.ctype) |ct| blk: {
            hs[0] = .{ .name = "Content-Type", .value = ct };
            break :blk &hs;
        } else &.{};
        return c.synthetic(.{ .status = ans.status, .headers = headers, .body = ans.body });
    }
};

/// An `Io` whose sleep returns at once (the waits are the flow tests' to check).
const NoWait = struct {
    fn sleep(_: ?*anyopaque, _: std.Io.Timeout) std.Io.Cancelable!void {}
    fn io() std.Io {
        const vt = comptime blk: {
            var v = std.Io.failing.vtable.*;
            v.sleep = sleep;
            break :blk v;
        };
        return .{ .userdata = null, .vtable = &vt };
    }
};

const Prompt = struct {
    a: std.mem.Allocator,
    line: []const u8 = "-",
    fn show(ctx: ?*anyopaque, p: od.Prompt) error{Declined}!void {
        const self: *Prompt = @ptrCast(@alignCast(ctx.?));
        var w: std.Io.Writer.Allocating = .init(self.a);
        p.write(&w.writer) catch return error.Declined;
        self.line = std.mem.trimEnd(u8, w.written(), "\n");
    }
};

fn jsonSyntaxText(theirs: []const u8, ours: []const u8) bool {
    const tail = ": the response is not JSON";
    if (!std.mem.startsWith(u8, theirs, "error ") or !std.mem.endsWith(u8, ours, tail)) return false;
    return std.mem.startsWith(u8, theirs, ours[0 .. ours.len - tail.len + 2]);
}

test "libpq 19.0 device flows: the same requests, prompt and outcome" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const text = try std.mem.replaceOwned(u8, a, transcript, "{base}", base);

    var n_cases: usize = 0;
    var n_json_text: usize = 0;
    var blocks = std.mem.splitSequence(u8, text, "case ");
    _ = blocks.next(); // before the first case
    while (blocks.next()) |block| {
        var lines = std.mem.splitScalar(u8, block, '\n');
        const name = lines.first();
        const input = lines.next().?;
        try testing.expect(std.mem.startsWith(u8, input, "input secret="));
        const scope_at = std.mem.find(u8, input, " scope=").?;
        const secret_text = input["input secret=".len..scope_at];
        const scope = input[scope_at + " scope=".len ..];

        var want_requests: std.Io.Writer.Allocating = .init(a);
        var answers: std.ArrayList(Answer) = .empty;
        var want_prompt: []const u8 = "";
        var want_result: []const u8 = "";
        while (lines.next()) |l| {
            if (l.len == 0) continue;
            if (std.mem.startsWith(u8, l, "<- ")) {
                var f = std.mem.splitScalar(u8, l["<- ".len..], '\t');
                const status = try std.fmt.parseInt(u16, f.first(), 10);
                const ct = f.next().?;
                try answers.append(a, .{ .status = status, .ctype = if (std.mem.eql(u8, ct, "-")) null else ct, .body = f.rest() });
                try want_requests.writer.print("{s}\n", .{l});
            } else if (std.mem.startsWith(u8, l, "prompt ")) {
                want_prompt = l["prompt ".len..];
            } else if (std.mem.startsWith(u8, l, "result ")) {
                want_result = l["result ".len..];
            } else try want_requests.writer.print("{s}\n", .{l});
        }

        var rp: Replay = .{ .a = a, .answers = answers.items };
        var client = http.Client.init(testing.io, a, .{ .round_tripper = rp.tripper() });
        defer client.deinit();
        var pr: Prompt = .{ .a = a };
        var diag: od.Diagnostic = .{};
        const got: []const u8 = if (od.token(&client, a, .{
            .issuer = base,
            .discovery_uri = base ++ "/.well-known/openid-configuration",
            .client_id = "cid-1",
            .client_secret = if (std.mem.eql(u8, secret_text, "-")) null else secret_text,
            .scope = scope,
            .prompt = .{ .ctx = &pr, .show = Prompt.show },
            .allow_http = true,
            .io = NoWait.io(),
        }, &diag)) |t| try std.fmt.allocPrint(a, "token {s}", .{t}) else |_| try std.fmt.allocPrint(a, "error {f}", .{std.zig.fmtString(diag.message())});

        testing.expectEqualStrings(want_requests.written(), rp.log.items) catch |e| {
            std.debug.print("case {s}: requests differ\n", .{name});
            return e;
        };
        testing.expectEqualStrings(want_prompt, pr.line) catch |e| {
            std.debug.print("case {s}: prompt differs\n", .{name});
            return e;
        };
        if (jsonSyntaxText(want_result, got) and !std.mem.eql(u8, want_result, got)) {
            n_json_text += 1;
        } else testing.expectEqualStrings(want_result, got) catch |e| {
            std.debug.print("case {s}: outcome differs\n", .{name});
            return e;
        };
        n_cases += 1;
    }
    try testing.expectEqual(@as(usize, 39), n_cases);
    try testing.expectEqual(@as(usize, 2), n_json_text);
}
