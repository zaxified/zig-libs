// SPDX-License-Identifier: MIT

//! Phase `early` of `interop-http`: OpenSSL's `s_client` sends requests as
//! TLS 1.3 early data (0-RTT) to the real `Server` on `Options.tls`.
//!
//! No client in this collection sends early data over TCP, so the evidence
//! that a request which came before the client's Finished is marked
//! (`Request.early_data`) is a foreign client's. Once over HTTP/1.1 and once
//! over HTTP/2 (ALPN `h2`; s_client knows no HTTP, so the frames are written
//! out here by hand), and over HTTP/2 a second time with every handler on a
//! thread of its own (`Options.h2_dispatcher`), five connections each:
//!
//!   1. a full handshake that saves its ticket: the request is not early;
//!   2. that ticket with a request as early data and a second request after
//!      the handshake, on the same connection: s_client reports the early
//!      data accepted, the first answer says early, the second does not;
//!   3. the same ticket once more: the replay guard has seen it, s_client
//!      reports the early data rejected, and the request it then sends after
//!      the handshake is not early;
//!   4. a full handshake again, to a route behind `requireNoEarlyData`: it
//!      runs;
//!   5. the new ticket with that request as early data: 425, the route does
//!      not run.
//!
//! Needs `openssl` (3.x) on PATH. It does not skip.

const std = @import("std");
const http = @import("http");
const tlsserver = @import("tlsserver");
const tlsresume = @import("tlsresume");

const Server = http.Server;

const scratch = ".zig-cache/interop-http";
const session_file = scratch ++ "/early.sess";
const early_file = scratch ++ "/early.bin";

fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/once")) {
        if (!try req.requireNoEarlyData(rw)) return;
        return rw.writeAll("route-ran\n");
    }
    try rw.writeAll(if (req.early_data) "early=1\n" else "early=0\n");
}

fn serveWrap(s: *Server) void {
    s.serve() catch |err| std.debug.print("serve ended: {t}\n", .{err});
}

fn wallMs(ctx: ?*anyopaque) i64 {
    const io: *const std.Io = @ptrCast(@alignCast(ctx.?));
    return std.Io.Clock.real.now(io.*).toMilliseconds();
}

const Step = struct {
    what: []const u8,
    /// A full handshake that saves the session, or one that offers it.
    session: enum { save, offer },
    /// Sent as early data.
    early: ?[]const u8 = null,
    /// s_client's stdin: sent once its handshake is done.
    after: []const u8,
    /// What s_client says of the connection.
    says: []const u8,
    /// What the answers hold, in this order.
    answers: []const []const u8,
    /// What they do not hold.
    absent: ?[]const u8 = null,
};

const new_session = "New, TLSv1.3";
const accepted = "Early data was accepted";
const rejected = "Early data was rejected";

fn h1(comptime path: []const u8, comptime close: bool) []const u8 {
    return "GET " ++ path ++ " HTTP/1.1\r\nHost: localhost\r\n" ++ (if (close) "Connection: close\r\n" else "") ++ "\r\n";
}

const h1_steps = [_]Step{
    .{ .what = "full handshake", .session = .save, .after = h1("/", true), .says = new_session, .answers = &.{"early=0"}, .absent = "early=1" },
    .{ .what = "early request, then one after the handshake", .session = .offer, .early = h1("/", false), .after = h1("/", true), .says = accepted, .answers = &.{ "early=1", "early=0" } },
    .{ .what = "the same ticket again", .session = .offer, .early = h1("/", false), .after = h1("/", true), .says = rejected, .answers = &.{"early=0"}, .absent = "early=1" },
    .{ .what = "full handshake, guarded route", .session = .save, .after = h1("/once", true), .says = new_session, .answers = &.{"route-ran"} },
    .{ .what = "guarded route as early data", .session = .offer, .early = h1("/once", true), .after = "", .says = accepted, .answers = &.{"425 Too Early"}, .absent = "route-ran" },
};

/// The client's preface and an empty SETTINGS frame.
const h2_open = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++ "\x00\x00\x00\x04\x00\x00\x00\x00\x00";
/// GOAWAY(NO_ERROR): the server answers what is open and closes.
const h2_bye = "\x00\x00\x08\x07\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x00" ++ "\x00\x00\x00\x00";

/// A HEADERS frame (END_STREAM, END_HEADERS): GET https://localhost`path`.
fn h2Get(comptime stream: u8, comptime path: []const u8) []const u8 {
    // HPACK: static-table hits for the method and the scheme, `:path /` too;
    // any other path and the authority as literals, not Huffman-coded.
    const block = "\x82\x87" ++
        (if (std.mem.eql(u8, path, "/")) "\x84" else "\x44" ++ [_]u8{@intCast(path.len)} ++ path) ++
        "\x41\x09localhost";
    return [_]u8{ 0, 0, @intCast(block.len), 0x01, 0x05, 0, 0, 0, stream } ++ block;
}

const h2_steps = [_]Step{
    .{ .what = "full handshake", .session = .save, .after = h2_open ++ h2Get(1, "/") ++ h2_bye, .says = new_session, .answers = &.{"early=0"}, .absent = "early=1" },
    .{ .what = "early request, then one after the handshake", .session = .offer, .early = h2_open ++ h2Get(1, "/"), .after = h2Get(3, "/") ++ h2_bye, .says = accepted, .answers = &.{ "early=1", "early=0" } },
    .{ .what = "the same ticket again", .session = .offer, .early = h2_open ++ h2Get(1, "/"), .after = h2_open ++ h2Get(1, "/") ++ h2_bye, .says = rejected, .answers = &.{"early=0"}, .absent = "early=1" },
    .{ .what = "full handshake, guarded route", .session = .save, .after = h2_open ++ h2Get(1, "/once") ++ h2_bye, .says = new_session, .answers = &.{"route-ran"} },
    .{ .what = "guarded route as early data", .session = .offer, .early = h2_open ++ h2Get(1, "/once"), .after = h2_bye, .says = accepted, .answers = &.{"Too Early"}, .absent = "route-ran" },
};

/// One s_client connection; true when it said and got what `step` names.
fn connect(io: std.Io, arena: std.mem.Allocator, env: *const std.process.Environ.Map, port: u16, h2: bool, proto: []const u8, step: Step) !bool {
    const cwd = std.Io.Dir.cwd();
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(arena, &.{
        "openssl", "s_client", "-connect",    try arena.print("127.0.0.1:{d}", .{port}),
        "-tls1_3", "-ign_eof", "-servername", "localhost",
    });
    if (h2) try argv.appendSlice(arena, &.{ "-alpn", "h2" });
    try argv.appendSlice(arena, &.{ if (step.session == .save) "-sess_out" else "-sess_in", session_file });
    if (step.early) |e| {
        try cwd.writeFile(io, .{ .sub_path = early_file, .data = e });
        try argv.appendSlice(arena, &.{ "-early_data", early_file });
    }
    var child = std.process.spawn(io, .{
        .argv = argv.items,
        .environ_map = env,
        .stdin = .pipe,
        .stdout = .pipe,
        .stderr = .pipe,
    }) catch |e| {
        std.debug.print("could not spawn openssl ({t}) -- the client is required, not optional\n", .{e});
        return error.NoOpenssl;
    };
    var waited = false;
    defer if (!waited) child.kill(io);
    var in_buf: [256]u8 = undefined;
    var in_w = child.stdin.?.writer(io, &in_buf);
    try in_w.interface.writeAll(step.after);
    try in_w.interface.flush();

    // The server closes when it has answered (`Connection: close`, GOAWAY),
    // or at its read timeout: s_client ends with the connection.
    var ob: [4096]u8 = undefined;
    var out_r = child.stdout.?.reader(io, &ob);
    const stdout = try out_r.interface.allocRemaining(arena, .unlimited);
    var eb: [4096]u8 = undefined;
    var err_r = child.stderr.?.reader(io, &eb);
    const stderr = try err_r.interface.allocRemaining(arena, .unlimited);
    _ = try child.wait(io);
    waited = true;

    var good = std.mem.find(u8, stdout, step.says) != null or std.mem.find(u8, stderr, step.says) != null;
    var at: usize = 0;
    for (step.answers) |a| {
        if (std.mem.findPos(u8, stdout, at, a)) |i| {
            at = i + a.len;
        } else good = false;
    }
    if (step.absent) |a| {
        if (std.mem.find(u8, stdout, a) != null) good = false;
    }
    if (!good) {
        std.debug.print("  early FAIL {s}: {s}: wanted s_client to say \"{s}\" and the answers to hold", .{ proto, step.what, step.says });
        for (step.answers) |a| std.debug.print(" \"{s}\"", .{a});
        if (step.absent) |a| std.debug.print(", not \"{s}\"", .{a});
        std.debug.print("\n--- s_client stdout\n{s}\n--- s_client stderr\n{s}\n", .{ stdout, stderr });
    } else std.debug.print("  early {s}: {s}: {s} -- ok\n", .{ proto, step.what, step.says });
    return good;
}

pub fn phase(io: std.Io, gpa: std.mem.Allocator, arena: std.mem.Allocator, env: *const std.process.Environ.Map) !bool {
    if (!Server.tls_enabled) {
        std.debug.print("early: this build has no TLS listener (-Dhttp-tls=false) -- NOT OK\n", .{});
        return false;
    }
    const fx = tlsserver.test_fixtures;
    const key: std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey = try .fromBytes(fx.p256_scalar);
    const chain = [1][]const u8{&fx.p256_cert};
    const ck: tlsserver.server.CertifiedKey = .{ .chain = &chain, .key = .{ .ecdsa_p256 = &key } };

    var io_ctx = io;
    var ticket_key: [tlsresume.stek.key_length]u8 = undefined; // 32
    try io.randomSecure(&ticket_key);
    var ring: tlsresume.stek.DefaultRing = .init();
    ring.rotate(1, &ticket_key, @divFloor(wallMs(&io_ctx), 1000));
    const stek: tlsserver.StekTicketer(tlsresume.stek.DefaultRing) = .{ .ring = &ring };
    const tickets: tlsserver.Tickets = .{ .ticketer = stek.ticketer(), .clock = .{ .ctx = &io_ctx, .now_ms = wallMs } };
    // The server's connections run on tasks of their own: the register sits
    // behind the listener's lock.
    var strikes: tlsresume.replay.StrikeRegister = .init(gpa, 64, 3600 * 1000);
    defer strikes.deinit();
    var lock: Server.tls_listener.ReplayLock = .{ .io = io, .inner = tlsserver.server.strikeRegisterGuard(&strikes) };
    const early: tlsserver.server.EarlyData = .{ .replay = lock.guard() };
    var prng = std.Random.DefaultPrng.init(0); // replaced per connection by the listener
    const cfg: tlsserver.Config = .{
        .certificate = .{ .fixed = &ck },
        .random = prng.random(),
        .alpn_protocols = &.{ "h2", "http/1.1" },
        .tickets = &tickets,
        .early_data = &early,
    };

    // The handlers on the connection's own task, then HTTP/2 once more with
    // each handler on a thread of its own (`Options.h2_dispatcher`): the
    // answers to early requests are then written by other tasks than the one
    // that completes the handshake.
    var ok = try against(io, gpa, arena, env, &cfg, null);
    var threads: Threads = .{};
    ok = try against(io, gpa, arena, env, &cfg, &threads) and ok;
    std.debug.print("early: OpenSSL s_client's 0-RTT requests against Server over TLS, HTTP/1.1 and HTTP/2 -- {s}\n", .{if (ok) "OK" else "NOT OK"});
    return ok;
}

/// A thread per HTTP/2 handler, joined when its server is down.
const Threads = struct {
    all: [32]std.Thread = undefined,
    n: std.atomic.Value(usize) = .init(0),

    fn spawn(ctx: ?*anyopaque, task: Server.H2Task) bool {
        const d: *Threads = @ptrCast(@alignCast(ctx.?));
        const i = d.n.load(.monotonic);
        if (i == d.all.len) return false;
        d.all[i] = std.Thread.spawn(.{}, run, .{task}) catch return false;
        d.n.store(i + 1, .release);
        return true;
    }

    fn run(task: Server.H2Task) void {
        task.func(task.ctx);
    }
};

/// A server on `cfg`, and the steps against it: all of them with the handlers
/// on the connection's task, the HTTP/2 ones alone with `threads`.
fn against(io: std.Io, gpa: std.mem.Allocator, arena: std.mem.Allocator, env: *const std.process.Environ.Map, cfg: *const tlsserver.Config, threads: ?*Threads) !bool {
    var server = Server.init(io, gpa, .{
        .handler = handler,
        .tls = .{ .config = cfg },
        .h2_dispatcher = if (threads) |t| .{ .ctx = t, .spawn = Threads.spawn, .max_concurrent_handlers = 8 } else null,
        // A client that never ends its connection fails its step in seconds.
        .read_timeout_ms = 5000,
    });
    defer server.deinit();
    try server.bind();
    const thread = try std.Thread.spawn(.{}, serveWrap, .{&server});
    defer {
        server.shutdown();
        thread.join();
        if (threads) |t| for (t.all[0..t.n.load(.acquire)]) |h| h.join();
    }
    const port = server.boundAddress().getPort();

    var ok = true;
    if (threads == null) {
        for (h1_steps) |s| ok = try connect(io, arena, env, port, false, "h1", s) and ok;
    }
    for (h2_steps) |s| ok = try connect(io, arena, env, port, true, if (threads == null) "h2" else "h2, handlers on threads", s) and ok;
    return ok;
}
