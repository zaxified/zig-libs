// SPDX-License-Identifier: MIT

//! The families of `interop.zig` in which the WebSocket is one stream of an HTTP/2 (RFC 8441) or HTTP/3 (RFC 9220)
//! connection: `websocket.connect` and `websocket.accept` against coder/websocket over golang.org/x/net/http2 and
//! quic-go (`go_oracle/over.go`).
//!
//! `client-*`: `websocket.connect` through `http.Client` at the Go server; the judge is coder's own client at the same
//! server. `server-*`: coder's client at this module's handler; the judge is the same client at the Go server. The
//! lines and records are those of the families over HTTP/1.1.

const std = @import("std");
const http = @import("http");
const http3 = @import("http3");
const tlsserver = @import("tlsserver");
const workerpool = @import("workerpool");
const websocket = @import("websocket");
const interop = @import("interop.zig");
const Env = interop.Env;

const scenarios = [_][]const u8{ "echo", "deflate", "close", "servclose", "subproto" };
const Version = enum { h2, h3 };

fn submit(ctx: ?*anyopaque, task: http.mux.Task) bool {
    const pool: *workerpool.WorkerPool = @ptrCast(@alignCast(ctx.?));
    pool.submit(.{ .func = task.func, .ctx = task.ctx }) catch return false;
    return true;
}

const Go = struct { h2: u16 = 0, h3: u16 = 0, report: u16 = 0 };

pub fn run(env: *Env, o: *interop.Out, gpa: std.mem.Allocator, filters: []const [:0]const u8) !void {
    const io = env.io;
    const arena = env.arena;
    const wanted = for ([_]Version{ .h2, .h3 }) |v| {
        const any = for (scenarios) |sc| {
            if (interop.matches(filters, try arena.print("client-{t}-{s}@coder", .{ v, sc })) or
                interop.matches(filters, try arena.print("server-{t}-{s}@coder", .{ v, sc }))) break true;
        } else false;
        if (any) break true;
    } else false;
    if (!wanted) return;

    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    const cert = interop.work_dir ++ "/over-cert.pem";
    const key = interop.work_dir ++ "/over-key.pem";
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = cert, .data = kv.cert_pem });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = key, .data = kv.key_pem });

    // The Go server.
    try env.env_map.put("GODEBUG", "http2xconnect=1");
    var child = try std.process.spawn(io, .{
        .argv = &.{ env.go_exe, "serve-over", cert, key },
        .environ_map = env.env_map,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .inherit,
    });
    defer child.kill(io);
    var go: Go = .{};
    {
        var buf: [256]u8 = undefined;
        var r = child.stdout.?.reader(io, &buf);
        const line = (try r.interface.takeDelimiter('\n')) orelse return error.OracleNotReady;
        var it = std.mem.tokenizeScalar(u8, line, ' ');
        if (!std.mem.eql(u8, it.next() orelse "", "READY")) return error.BadOracleBanner;
        while (it.next()) |word| {
            const at = std.mem.findScalar(u8, word, '=') orelse continue;
            const port = try std.fmt.parseInt(u16, word[at + 1 ..], 10);
            inline for (.{ "h2", "h3", "report" }) |name| {
                if (std.mem.eql(u8, word[0..at], name)) @field(go, name) = port;
            }
        }
    }

    // This module's handler over both.
    var pair: tlsserver.CertKeyPair = undefined;
    try pair.fromPem(gpa, kv.cert_pem, kv.key_pem);
    defer pair.deinit(gpa);
    const identity = pair.certifiedKey();
    const tls: tlsserver.Config = .{ .certificate = .{ .fixed = &identity }, .alpn_protocols = &.{ "h2", "http/1.1" }, .random = undefined };
    var pool: *workerpool.WorkerPool = try .init(gpa, .{ .io = io, .n_workers = 4 });
    defer pool.deinit();
    var classic = http.Server.init(io, gpa, .{
        .handler = interop.ourHandler,
        .context = env.obs,
        .tls = .{ .config = &tls },
        .h2_websocket = true,
        .h2_dispatcher = .{ .ctx = pool, .spawn = submit },
    });
    defer classic.deinit();
    try classic.bind();
    const thread = try std.Thread.spawn(.{}, interop.serveWrap, .{&classic});
    defer thread.join();
    defer classic.shutdown();
    var quick: http3.Server = undefined;
    try quick.init(gpa, io, .{
        .http = .{ .handler = interop.ourHandler, .context = env.obs, .websocket = true },
        .tls = &tls,
        .address = .{ .ip4 = .loopback(0) },
    });
    defer quick.deinit();
    try quick.start();

    // And its clients.
    var over_h3: http3.Client = undefined;
    try over_h3.init(gpa, io, .{ .mode = .http3_only, .tls = .{ .trust = .insecure } });
    defer over_h3.deinit();
    var clients: [2]http.Client = .{
        .init(io, gpa, .{ .tls = .{ .verify = .insecure_no_verify }, .http2 = .alpn() }),
        .init(io, gpa, .{ .round_tripper = over_h3.roundTripper() }),
    };
    defer for (&clients) |*c| c.deinit();

    for ([_]Version{ .h2, .h3 }) |v| {
        const go_port = if (v == .h2) go.h2 else go.h3;
        const our_port = if (v == .h2) classic.boundAddress().getPort() else quick.address().getPort();
        for (scenarios) |sc| {
            const id = try arena.print("client-{t}-{s}@coder", .{ v, sc });
            if (!interop.matches(filters, id)) continue;
            interop.caseStart(io, id);
            const ref_id = try arena.print("{s}-ref", .{id});
            const go_line = goClient(env, v, go_port, sc, ref_id);
            const go_rep = goReport(env, go.report, ref_id);
            const our_line = ourClient(env, &clients[@backingInt(v)], v, go_port, sc, id) catch |err| try arena.print("err {t}", .{err});
            const our_rep = goReport(env, go.report, id);
            const surprise = try judge(arena, go_line, our_line, go_rep, our_rep);
            try o.row(id, try arena.print("client-{t}", .{v}), .agree, go_line, our_line, surprise, our_rep);
        }
        for (scenarios) |sc| {
            const id = try arena.print("server-{t}-{s}@coder", .{ v, sc });
            if (!interop.matches(filters, id)) continue;
            interop.caseStart(io, id);
            const ref_id = try arena.print("{s}-ref", .{id});
            const go_line = goClient(env, v, go_port, sc, ref_id);
            const go_rep = goReport(env, go.report, ref_id);
            const our_line = goClient(env, v, our_port, sc, id);
            const our_rep = env.obs.take(io, id, arena) catch "none";
            const surprise = try judge(arena, go_line, our_line, go_rep, our_rep);
            try o.row(id, try arena.print("server-{t}", .{v}), .agree, go_line, our_line, surprise, our_rep);
        }
    }
}

fn judge(arena: std.mem.Allocator, go_line: []const u8, our_line: []const u8, go_rep: []const u8, our_rep: []const u8) !?[]const u8 {
    if (!std.mem.startsWith(u8, go_line, "ok")) return try arena.print("the Go pair fails: {s}", .{go_line});
    if (!std.mem.eql(u8, go_line, our_line)) return try arena.print("Go: {s} | ours: {s}", .{ go_line, our_line });
    if (!std.mem.eql(u8, go_rep, our_rep)) return try arena.print("Go recorded: {s} | with ours: {s}", .{ go_rep, our_rep });
    return null;
}

fn goReport(env: *Env, port: u16, id: []const u8) []const u8 {
    return interop.goReport(env, port, id) catch |err| env.arena.print("report: {t}", .{err}) catch "none";
}

fn urlOf(env: *Env, port: u16, scenario: []const u8, id: []const u8) ![]const u8 {
    return env.arena.print("wss://127.0.0.1:{d}{s}?case={s}", .{ port, interop.scenarioPath(scenario), id });
}

fn goClient(env: *Env, v: Version, port: u16, scenario: []const u8, id: []const u8) []const u8 {
    const url = urlOf(env, port, scenario, id) catch return "err OOM";
    const r = std.process.run(env.arena, env.io, .{
        .argv = &.{ env.go_exe, "client-over", @tagName(v), url, scenario },
        .environ_map = env.env_map,
        .timeout = .{ .duration = .{ .raw = .fromSeconds(30), .clock = .awake } },
    }) catch |err| return env.arena.print("err go client: {t}", .{err}) catch "err OOM";
    return std.mem.trim(u8, r.stdout, " \n");
}

fn ourClient(env: *Env, client: *http.Client, v: Version, port: u16, scenario: []const u8, id: []const u8) ![]const u8 {
    var ws = try websocket.connect(client, try urlOf(env, port, scenario, id), .{
        .protocols = if (std.mem.eql(u8, scenario, "subproto")) &.{ "chat", "echo" } else &.{},
        .permessage_deflate = std.mem.eql(u8, scenario, "deflate"),
    });
    defer ws.deinit();
    if (ws.proto() != @as(http.Client.Proto, if (v == .h2) .http2 else .http3)) return env.arena.print("err over {t}", .{ws.proto()});
    const line = try interop.ourScenario(env, scenario, id, ws.reader(), ws.writer(), ws.protocol, ws.deflate);
    if (!ws.finish(5000)) return "err the stream did not end in order";
    return line;
}
