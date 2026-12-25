// SPDX-License-Identifier: MIT

//! Differential oracle for `mcp-http`: the official MCP Python SDK's
//! Streamable HTTP client (run as a black box, its source not read -- the
//! SDKs are mid-relicensing, see SPEC "Compared with") against this module
//! over a real socket.
//!
//!  - this program serves `tools/sdk_oracle/catalog.zig` through `mcp-http`
//!    (sessions, held listens) on an `http.Server` on 127.0.0.1, records every
//!    exchange the SDK makes (request method, target, MCP headers and body;
//!    response status, content type and body), and runs
//!  - `tools/sdk_oracle/drive.py PORT WORKDIR`, which drives it with the SDK's
//!    `streamable_http_client` + `ClientSession`, once per protocol era
//!    (2026-07-28 stateless with `server/discover`, and the session era with
//!    `initialize`), and checks every typed answer -- including a held
//!    `subscriptions/listen` that receives a pushed notification and ends with
//!    the graceful close, and a cancelled `tools/call`.
//!
//! Only when every check passes are the recorded exchanges written as
//! `src/sdk_oracle_vectors.zig`, which `src/sdk_oracle.zig` replays through
//! `Transport` with no Python at test time.
//!
//! THIS IS A PROGRAM, NOT A TEST (CONVENTIONS §9). Recipe:
//!
//!   V=~/.local/share/zig-libs/oracle-venvs/mcp
//!   python3 -m venv $V && $V/bin/pip install -c modules/mcp-http/tools/sdk_oracle/constraints.txt mcp==2.3.0
//!   (the constraints pin the SDK's own dependencies too: without them a venv built on
//!   another day answers differently and `--check` reads the transcript as stale)
//!   zig build interop-mcp-http              # re-take, rewrite the transcript
//!   zig build interop-mcp-http -- --check   # re-take, compare with the committed one
//!
//! `MCP_ORACLE_VENV` overrides the venv path.
//!
//! `-- --ts` runs the second SDK instead: the official TypeScript SDK's client
//! (@modelcontextprotocol/client 2.4.0 on Node, black box) through
//! `tools/ts_oracle/drive.mjs PORT` against the same catalog, plus a second
//! endpoint `/mcp-auth` behind `Transport.auth` (bearer token `oracle-token`,
//! RFC 9728 document). Its verdict is the exit code; no transcript is written.
//! Node at `MCP_ORACLE_NODE` (default ~/.local/share/zig-libs/oracle-bin/node/bin/node),
//! the SDK as `tools/ts_oracle/drive.mjs` describes.
//!
//! `-- --events` runs the same SDK at 2.6.0 against the Events extension
//! (`mcp.events`): `tools/events_oracle/{app.zig,drive.mjs}`.

const std = @import("std");
const http = @import("http");
const router = @import("router");
const mcp = @import("mcp");
const mcphttp = @import("mcp-http");
const catalog = @import("sdk_oracle/catalog.zig");

const script = "modules/mcp-http/tools/sdk_oracle/drive.py";
const events_app = @import("events_oracle/app.zig");
const events_script = "modules/mcp-http/tools/events_oracle/drive.mjs";
const ts_script = "modules/mcp-http/tools/ts_oracle/drive.mjs";

const oracle_scopes = [_][]const u8{"mcp:tools"};
const oracle_as = [_][]const u8{"https://auth.oracle.example"};

fn oracleVerify(_: ?*anyopaque, _: std.mem.Allocator, token: []const u8) error{ OutOfMemory, VerifierFailed }!mcphttp.auth.Verdict {
    if (std.mem.eql(u8, token, "oracle-token")) return .{ .ok = .{ .client_id = "ts-oracle", .scopes = &oracle_scopes, .expires_at = std.math.maxInt(i64) } };
    return .{ .invalid = "Unknown token" };
}

/// The gate of `--ts`'s `/mcp-auth` endpoint. The metadata URL names port 0:
/// the driver reads it from the challenge only to check its shape and
/// fetches the document from the port it knows.
const oracle_auth: mcphttp.auth.Auth = .{
    .verify = oracleVerify,
    .resource_metadata_url = "http://127.0.0.1/.well-known/oauth-protected-resource/mcp-auth",
    .metadata = .{ .resource = "http://127.0.0.1/mcp-auth", .authorization_servers = &oracle_as, .scopes_supported = &oracle_scopes, .resource_name = "oracle" },
    .required_scopes = &oracle_scopes,
};
const work_dir = ".zig-cache/sdk-oracle-http";
const out_path = "modules/mcp-http/src/sdk_oracle_vectors.zig";

/// The request headers the transport reads; the rest (httpx's own) is not
/// recorded.
const recorded_headers = [_][]const u8{ "accept", "mcp-protocol-version", "mcp-method", "mcp-name", "mcp-session-id", "last-event-id" };

const Exchange = struct {
    method: []const u8,
    target: []const u8,
    headers: []const u8,
    body: []const u8,
    status: u16 = 0,
    content_type: []const u8 = "",
    minted_sid: []const u8 = "",
    response: std.ArrayList(u8) = .empty,
    done: bool = false,
};

const Recorder = struct {
    gpa: std.mem.Allocator,
    mu: std.atomic.Mutex = .unlocked,
    list: std.ArrayList(*Exchange) = .empty,

    fn lock(r: *Recorder) void {
        while (!r.mu.tryLock()) std.atomic.spinLoopHint();
    }

    fn middleware(r: *Recorder) router.Middleware {
        return .{ .state = r, .run = run };
    }

    fn observe(ctx: *anyopaque, bytes: []const u8) void {
        const ex: *Exchange = @ptrCast(@alignCast(ctx));
        ex.response.appendSlice(std.heap.page_allocator, bytes) catch {};
    }

    fn run(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
        const r: *Recorder = @ptrCast(@alignCast(state.?));
        const a = std.heap.page_allocator; // freed with the process
        const ex = try a.create(Exchange);
        var hb: std.Io.Writer.Allocating = .init(a);
        for (recorded_headers) |name| {
            var it = ctx.req.headerAll(name);
            while (it.next()) |v| try hb.writer.print("{s}: {s}\r\n", .{ name, v });
        }
        const body = try ctx.req.reader().allocRemaining(a, .limited(8 << 20));
        ex.* = .{
            .method = try a.dupe(u8, ctx.req.methodName()),
            .target = try a.dupe(u8, ctx.req.target),
            .headers = hb.written(),
            .body = body,
        };
        r.lock();
        try r.list.append(r.gpa, ex);
        r.mu.unlock();
        var fr: std.Io.Reader = .fixed(body);
        ctx.req.decoded = &fr;
        const tap: http.Server.ResponseWriter.BodyTap = .{ .ctx = ex, .observe = observe };
        ctx.res.body_tap = &tap;
        defer ctx.res.body_tap = null;
        try next.run(ctx);
        try ex.response.appendSlice(a, ctx.res.bufferedBody());
        ex.status = ctx.res.status;
        ex.content_type = try a.dupe(u8, ctx.res.getHeader("Content-Type") orelse "");
        ex.minted_sid = try a.dupe(u8, ctx.res.getHeader("Mcp-Session-Id") orelse "");
        ex.done = true;
    }
};

const LiveCtx = struct {
    transport: *mcphttp.Transport,
    listens: *mcphttp.Listens,
    server: *mcp.Server,

    fn touch(ctx: ?*anyopaque) usize {
        const l: *LiveCtx = @ptrCast(@alignCast(ctx.?));
        // Runs inside a tool, so under the transport lock already.
        return l.server.notifyListChanged(l.transport.pushSink(), .tools);
    }

    fn finish(ctx: ?*anyopaque) void {
        const l: *LiveCtx = @ptrCast(@alignCast(ctx.?));
        l.listens.finishAll();
    }
};

const SpinLock = struct {
    m: std.atomic.Mutex = .unlocked,
    fn lock(ctx: ?*anyopaque) void {
        const self: *SpinLock = @ptrCast(@alignCast(ctx.?));
        while (!self.m.tryLock()) std.atomic.spinLoopHint();
    }
    fn unlock(ctx: ?*anyopaque) void {
        const self: *SpinLock = @ptrCast(@alignCast(ctx.?));
        self.m.unlock();
    }
};

fn sessionOf(ex: *const Exchange) ?[]const u8 {
    const key = "mcp-session-id: ";
    const at = std.mem.find(u8, ex.headers, key) orelse return null;
    const rest = ex.headers[at + key.len ..];
    return rest[0 .. std.mem.find(u8, rest, "\r\n") orelse rest.len];
}

/// The transcript in an order that does not depend on the race between the SDK's
/// held `GET` stream and its other requests. After `initialize` the SDK sends
/// `notifications/initialized` and opens the session's held `GET` concurrently, then
/// goes on with its next `POST` without waiting for the `GET`, so the `GET` reaches
/// the recorder before `notifications/initialized` (full lane 46316609612), right
/// after it (the committed transcript), or after one or more of the session's later
/// `POST`s (schedule 46743248082). Each held `GET` (one without `Last-Event-ID`) is
/// written right after its session's `notifications/initialized` (the SDK opens one
/// per session; with more, their order among themselves is not kept). The replay
/// skips the held `GET`
/// (`src/sdk_oracle.zig`), so this changes what `--check` compares, not what is
/// replayed.
fn canonicalOrder(items: []*Exchange) void {
    var i: usize = 0;
    while (i < items.len) {
        const ex = items[i];
        const sid = heldGetSession(ex) orelse {
            i += 1;
            continue;
        };
        const init_at = initializedOf(items, sid) orelse {
            i += 1;
            continue;
        };
        if (init_at < i) {
            // Backward, to the slot after `notifications/initialized`.
            const to = init_at + 1;
            std.mem.copyBackwards(*Exchange, items[to + 1 .. i + 1], items[to..i]);
            items[to] = ex;
            i += 1;
        } else {
            // Forward: slot `i` then holds the next exchange, so `i` stays.
            std.mem.copyForwards(*Exchange, items[i..init_at], items[i + 1 .. init_at + 1]);
            items[init_at] = ex;
        }
    }
}

/// The session of `ex` when it is a held `GET` (no `Last-Event-ID`); null otherwise.
fn heldGetSession(ex: *const Exchange) ?[]const u8 {
    if (!std.mem.eql(u8, ex.method, "GET")) return null;
    if (std.mem.find(u8, ex.headers, "last-event-id: ") != null) return null;
    return sessionOf(ex);
}

/// The index of session `sid`'s `notifications/initialized`; null when the session
/// has none.
fn initializedOf(items: []*Exchange, sid: []const u8) ?usize {
    for (items, 0..) |o, j| {
        if (!std.mem.eql(u8, o.method, "POST")) continue;
        const osid = sessionOf(o) orelse continue;
        if (std.mem.eql(u8, osid, sid) and std.mem.find(u8, o.body, "\"method\":\"notifications/initialized\"") != null) return j;
    }
    return null;
}

fn serveWrap(s: *http.Server) void {
    s.serve() catch {};
}

fn eventsClock(t: *const mcphttp.Transport, io: std.Io) void {
    t.runEvents(io) catch {};
}

pub fn main(init: std.process.Init.Minimal) !u8 {
    var da: std.heap.DebugAllocator(.{}) = .init;
    const gpa = da.allocator();
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var threaded: std.Io.Threaded = .init(gpa, .{ .environ = init.environ });
    defer threaded.deinit();
    const io = threaded.io();

    var args = init.args.iterate();
    _ = args.next();
    var check = false;
    var ts = false;
    var with_events = false;
    if (args.next()) |a| {
        if (std.mem.eql(u8, a, "--check")) {
            check = true;
        } else if (std.mem.eql(u8, a, "--ts")) {
            ts = true;
        } else if (std.mem.eql(u8, a, "--events")) {
            with_events = true;
        } else {
            std.debug.print("usage: interop-mcp-http [--check | --ts | --events]\n", .{});
            return 2;
        }
    }
    const env = try init.environ.createMap(arena);
    const venv = env.get("MCP_ORACLE_VENV") orelse blk: {
        const home = env.get("HOME") orelse {
            std.debug.print("interop-mcp-http: neither MCP_ORACLE_VENV nor HOME is set\n", .{});
            return 1;
        };
        break :blk try std.fmt.allocPrint(arena, "{s}/.local/share/zig-libs/oracle-venvs/mcp", .{home});
    };
    const python = try std.fmt.allocPrint(arena, "{s}/bin/python", .{venv});

    var server = mcp.Server.init(gpa, catalog.info);
    defer server.deinit();
    server.push = true;
    var sessions = mcphttp.Sessions.init(gpa);
    defer sessions.deinit();
    var listens = mcphttp.Listens.init(gpa);
    defer listens.deinit();
    var spin: SpinLock = .{};
    var transport: mcphttp.Transport = .{
        .gpa = gpa,
        .server = &server,
        .sessions = &sessions,
        .listens = &listens,
        .lock = .{ .ctx = &spin, .lockFn = SpinLock.lock, .unlockFn = SpinLock.unlock },
    };
    var live_ctx: LiveCtx = .{ .transport = &transport, .listens = &listens, .server = &server };
    var live: catalog.Live = .{ .touch = LiveCtx.touch, .finish = LiveCtx.finish, .ctx = &live_ctx };
    try catalog.register(&server, &live);
    // `--events` only.
    var ev: mcp.events.Events = try .init(gpa, io, .{ .next_poll_ms = 200, .heartbeat_ms = 5000, .check_interval_ms = 200 });
    defer ev.deinit();
    var app: events_app.App = .{ .server = &server, .events = &ev, .sink = transport.pushSink() };
    if (with_events) {
        try app.register();
        try ev.attach(&server);
    }

    var rec: Recorder = .{ .gpa = gpa };
    defer rec.list.deinit(gpa);
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(rec.middleware());
    try r.use(transport.middleware());
    // `--ts` only: the same server behind the bearer gate, stateless.
    var auth_transport: mcphttp.Transport = .{
        .gpa = gpa,
        .server = &server,
        .path = "/mcp-auth",
        .lock = transport.lock,
        .auth = &oracle_auth,
    };
    if (ts) {
        try r.use(auth_transport.middleware());
        // A queue too small for one event: every push ends the held GET with
        // the graceful close, so the client must reconnect with
        // `Last-Event-ID` and get the rest replayed (checked below).
        transport.listen_queue_bytes = 1;
    }

    var hs = http.Server.init(io, gpa, .{ .handler = r.handler(), .context = &r, .server_name = null, .emit_date = false });
    try hs.bind();
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&hs});
    const port = hs.boundAddress().getPort();

    std.Io.Dir.cwd().createDirPath(io, work_dir) catch {};
    var port_buf: [8]u8 = undefined;
    const port_s = try std.mem.print(&port_buf, "{d}", .{port});
    if (ts) {
        const node = env.get("MCP_ORACLE_NODE") orelse try std.fmt.allocPrint(arena, "{s}/.local/share/zig-libs/oracle-bin/node/bin/node", .{env.get("HOME") orelse ""});
        std.debug.print("interop-mcp-http: MCP TypeScript SDK ({s}) against 127.0.0.1:{d} ...\n", .{ node, port });
        var ts_ok = false;
        if (std.process.spawn(io, .{ .argv = &.{ node, ts_script, port_s }, .stdin = .close })) |child_v| {
            var child = child_v;
            ts_ok = switch (try child.wait(io)) {
                .exited => |code| code == 0,
                else => false,
            };
        } else |e| std.debug.print("interop-mcp-http: could not run {s} ({t})\n", .{ node, e });
        hs.shutdownGraceful(2000) catch {};
        hs.shutdown();
        thread.join();
        hs.deinit();
        // The replay path: at least one GET came back with Last-Event-ID.
        var resumed: usize = 0;
        for (rec.list.items) |ex| {
            if (std.mem.eql(u8, ex.method, "GET") and std.mem.find(u8, ex.headers, "last-event-id: ") != null) resumed += 1;
        }
        if (resumed == 0) {
            std.debug.print("interop-mcp-http: the client never resumed a GET stream with Last-Event-ID\n", .{});
            ts_ok = false;
        } else std.debug.print("interop-mcp-http: {d} GET stream(s) resumed with Last-Event-ID\n", .{resumed});
        std.debug.print("interop-mcp-http: TypeScript SDK oracle {s}\n", .{if (ts_ok) "passed" else "FAILED"});
        return if (ts_ok) 0 else 1;
    }
    if (with_events) {
        const node = env.get("MCP_ORACLE_NODE") orelse try std.fmt.allocPrint(arena, "{s}/.local/share/zig-libs/oracle-bin/node/bin/node", .{env.get("HOME") orelse ""});
        var clock_task = try io.concurrent(eventsClock, .{ &transport, io });
        var events_ok = false;
        if (std.process.spawn(io, .{ .argv = &.{ node, events_script, port_s }, .stdin = .close })) |child_v| {
            var child = child_v;
            events_ok = switch (try child.wait(io)) {
                .exited => |code| code == 0,
                else => false,
            };
        } else |e| std.debug.print("interop-mcp-http: could not run {s} ({t})\n", .{ node, e });
        clock_task.cancel(io);
        hs.shutdownGraceful(2000) catch {};
        hs.shutdown();
        thread.join();
        hs.deinit();
        std.debug.print("interop-mcp-http: Events oracle {s}\n", .{if (events_ok) "passed" else "FAILED"});
        return if (events_ok) 0 else 1;
    }
    std.debug.print("interop-mcp-http: MCP Python SDK ({s}) against 127.0.0.1:{d} ...\n", .{ venv, port });
    var ok = false;
    if (std.process.spawn(io, .{ .argv = &.{ python, script, port_s, work_dir }, .stdin = .close })) |child_v| {
        var child = child_v;
        ok = switch (try child.wait(io)) {
            .exited => |code| code == 0,
            else => false,
        };
    } else |e| std.debug.print("interop-mcp-http: could not run {s} ({t}) -- the oracle needs the venv\n", .{ python, e });

    hs.shutdownGraceful(2000) catch {};
    hs.shutdown();
    thread.join();
    hs.deinit();
    if (!ok) {
        std.debug.print("interop-mcp-http: SDK oracle FAILED\n", .{});
        return 1;
    }

    const version = std.Io.Dir.cwd().readFileAlloc(io, work_dir ++ "/sdk-version", arena, .limited(64)) catch "unknown";
    var aw: std.Io.Writer.Allocating = .init(arena);
    const w = &aw.writer;
    try w.print("// SPDX-License-Identifier: MIT\n// GENERATED by modules/mcp-http/tools/interop.zig (MCP Python SDK {s}) -- do not hand-edit.\n", .{std.mem.trim(u8, version, " \n")});
    try w.writeAll("//! Every HTTP exchange the official MCP Python SDK's Streamable HTTP client made with this\n" ++
        "//! module's `Transport` (both eras), after the SDK's typed client accepted every answer and\n" ++
        "//! `tools/sdk_oracle/drive.py`'s checks passed. Replayed by `sdk_oracle.zig`.\n\n");
    try w.print("pub const sdk_version = \"{s}\";\n\n", .{std.mem.trim(u8, version, " \n")});
    try w.writeAll("pub const Exchange = struct { method: []const u8, target: []const u8, headers: []const u8, body: []const u8, status: u16, content_type: []const u8, minted_sid: []const u8, response: []const u8 };\n\n");
    try w.writeAll("pub const exchanges = [_]Exchange{\n");
    canonicalOrder(rec.list.items);
    for (rec.list.items) |ex| {
        if (!ex.done) continue;
        try w.writeAll("    .{ .method = ");
        try zstr(w, ex.method);
        try w.writeAll(", .target = ");
        try zstr(w, ex.target);
        try w.writeAll(", .headers = ");
        try zstr(w, ex.headers);
        try w.writeAll(", .body = ");
        try zstr(w, ex.body);
        try w.print(", .status = {d}, .content_type = ", .{ex.status});
        try zstr(w, ex.content_type);
        try w.writeAll(", .minted_sid = ");
        try zstr(w, ex.minted_sid);
        try w.writeAll(", .response = ");
        try zstr(w, ex.response.items);
        try w.writeAll(" },\n");
    }
    try w.writeAll("};\n");
    const text = aw.written();
    if (check) {
        const old = std.Io.Dir.cwd().readFileAlloc(io, out_path, arena, .limited(16 << 20)) catch "";
        if (!transcriptEqual(old, text)) {
            std.debug.print("interop-mcp-http: {s} is stale: the SDK or the transport moved -- re-take and read the diff\n", .{out_path});
            // Where, so a CI run that cannot be re-taken by hand still names the change
            // (full lane 46087003094 was stale on CI and fresh locally, with nothing printed).
            const at = firstDifference(old, text);
            const lo = at -| 160;
            std.debug.print("  lengths: committed {d}, taken {d}; first difference at byte {d}\n", .{ old.len, text.len, at });
            std.debug.print("  committed: ...{s}...\n", .{old[@min(lo, old.len)..@min(at + 160, old.len)]});
            std.debug.print("  taken:     ...{s}...\n", .{text[@min(lo, text.len)..@min(at + 160, text.len)]});
            return 1;
        }
        std.debug.print("interop-mcp-http: SDK oracle fresh\n", .{});
        return 0;
    }
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = out_path, .data = text });
    std.debug.print("interop-mcp-http: SDK oracle re-taken ({d} exchanges)\n", .{rec.list.items.len});
    return 0;
}

/// Session ids are random: two takes agree when they agree with every
/// 32-hex-digit run masked.
fn transcriptEqual(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var i: usize = 0;
    while (i < a.len) : (i += 1) {
        if (a[i] == b[i]) continue;
        if (!std.ascii.isHex(a[i]) or !std.ascii.isHex(b[i])) return false;
    }
    return true;
}

/// The first byte `transcriptEqual` would refuse (hex digits on both sides are
/// session ids and match), or the shorter length.
fn firstDifference(a: []const u8, b: []const u8) usize {
    const n = @min(a.len, b.len);
    for (0..n) |i| {
        if (a[i] == b[i]) continue;
        if (std.ascii.isHex(a[i]) and std.ascii.isHex(b[i])) continue;
        return i;
    }
    return n;
}

fn zstr(w: *std.Io.Writer, bytes: []const u8) !void {
    try w.writeByte('"');
    for (bytes) |c| switch (c) {
        '"' => try w.writeAll("\\\""),
        '\\' => try w.writeAll("\\\\"),
        '\n' => try w.writeAll("\\n"),
        '\r' => try w.writeAll("\\r"),
        0x20...0x21, 0x23...0x5b, 0x5d...0x7e => try w.writeByte(c),
        else => try w.print("\\x{x:0>2}", .{c}),
    };
    try w.writeByte('"');
}
