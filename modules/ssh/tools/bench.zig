// SPDX-License-Identifier: MIT

//! Comparative benchmark: `ssh` against golang.org/x/crypto/ssh (the library
//! yardstick of the card's Scope line; OpenSSH is the wire reference but not a
//! library, and its `ssh`/`sshd` processes would time fork/exec and PAM, not
//! the protocol), the program behind the `**Performance:**` line of the
//! maturity card (CONVENTIONS.md §9, kept instrument kind 3).
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-ssh` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Needs `go` on PATH and
//! golang.org/x/crypto v0.57.0 in the Go module cache (the version
//! `tools/go_kbdint` already pins; nothing is fetched: GOPROXY=off). The Go
//! side, `tools/go_bench/main.go`, is copied into `.zig-cache/bench-ssh/go/`
//! and built there. Run from the repository root.
//!
//! Both sides run client AND server in one process over TCP loopback, the
//! same keys (ed25519 host key and user key from fixed seeds, written into
//! `.zig-cache/bench-ssh/` for Go), the same algorithms pinned by the client:
//!   hs_curve25519   connect, full handshake (curve25519-sha256, ssh-ed25519,
//!                   aes128-gcm@openssh.com), publickey auth (ed25519), close
//!   hs_mlkem        the same over mlkem768x25519-sha256
//!   bulk_aesgcm     on an open connection: one `exec` channel whose server
//!                   handler answers 4 MiB of stdout, collected by the client
//!                   (aes128-gcm@openssh.com)
//!   bulk_chacha     the same under chacha20-poly1305@openssh.com
//! The count is 1 per handshake and the stdout bytes per bulk op. Both
//! servers handle a connection on a thread / goroutine of their own; ours
//! collects a handler's output before sending it (`CommandHandler` is
//! one-shot, see SPEC), Go's handler writes it in 32 KiB pieces.
//!
//! Method (`benchkit`): each side doubles its batch until it takes over
//! 100 ms and keeps the best of five; per workload the sides alternate for
//! `BENCH_ROUNDS` (default 3) rounds, each keeping its best. Ratios are by
//! wall time (two threads each side; Go counts no cycles). Arguments filter
//! workloads by substring (no card line then).

const std = @import("std");
const bench = @import("benchkit");
const ssh = @import("ssh");

const bench_name = "bench-ssh";
const work_dir = ".zig-cache/bench-ssh";
const bulk_len: usize = 4 << 20;
const host_seed: [32]u8 = @splat(0x11);
const user_seed: [32]u8 = @splat(0x22);
const user_name = "bench";

/// TCP_NODELAY, as Go's `net` sets on every TCP connection by default:
/// without it Nagle holds a handshake's small packets for the peer's delayed
/// ACK (40 ms per exchange on Linux). The socket is the caller's, never the
/// module's, so it is set here, on both ends.
fn noDelay(stream: std.Io.net.Stream) void {
    const one: c_int = 1;
    std.posix.setsockopt(stream.socket.handle, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, std.mem.asBytes(&one)) catch {};
}

const Op = enum { hs_curve25519, hs_mlkem, bulk_aesgcm, bulk_chacha };

const accept_any: ssh.transport.HostKeyPolicy = .{ .verifier = .{ .verifyFn = struct {
    fn f(_: *anyopaque, _: ssh.transport.HostKeyInfo) ssh.transport.HostKeyVerdict {
        return .accept;
    }
}.f }, .host = "127.0.0.1" };

const kex_x25519 = [_][]const u8{"curve25519-sha256"};
const kex_mlkem = [_][]const u8{"mlkem768x25519-sha256"};
const hk_ed25519 = [_][]const u8{"ssh-ed25519"};
const c_aesgcm = [_][]const u8{"aes128-gcm@openssh.com"};
const c_chacha = [_][]const u8{"chacha20-poly1305@openssh.com"};

// ── server side ────────────────────────────────────────────────────────────

const Server = struct {
    host_keys: [1]ssh.server.HostKey,
    user_blob: []const u8,

    fn check(ctx: *anyopaque, user: []const u8, _: []const u8, key_blob: []const u8) bool {
        const self: *Server = @ptrCast(@alignCast(ctx));
        return std.mem.eql(u8, user, user_name) and std.mem.eql(u8, key_blob, self.user_blob);
    }

    /// One connection: handshake, publickey auth, then session channels
    /// until the client hangs up.
    fn serve(self: *Server, io: std.Io, stream: std.Io.net.Stream) void {
        defer stream.close(io);
        noDelay(stream);
        const gpa = std.heap.smp_allocator;
        var rbuf: [64 * 1024]u8 = undefined;
        var wbuf: [64 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var t = ssh.server.accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = &self.host_keys }) catch return;
        defer t.deinit();
        const auth = ssh.userauth.serveUserauth(&t, gpa, .{ .authorized_key = .{ .ctx = self, .checkFn = check } }) catch return;
        ssh.connection.serveConnection(&t, gpa, .fromAuth(&auth, .{ .exec = bulk_handler, .stdin_mode = .ignore })) catch {};
    }

    /// Accept forever, a thread per connection (Go: a goroutine each).
    fn loop(self: *Server, io: std.Io, listener: *std.Io.net.Server) void {
        while (true) {
            const stream = listener.accept(io) catch return;
            const th = std.Thread.spawn(.{}, serve, .{ self, io, stream }) catch {
                stream.close(io);
                continue;
            };
            th.detach();
        }
    }
};

var bulk_data: [bulk_len]u8 = undefined;

const bulk_handler: ssh.connection.CommandHandler = .{ .runFn = struct {
    fn f(_: *anyopaque, gpa: std.mem.Allocator, _: []const u8, _: []const u8, _: []const u8, stdout: *std.ArrayList(u8), _: *std.ArrayList(u8)) ssh.connection.CommandError!u32 {
        try stdout.appendSlice(gpa, &bulk_data);
        return 0;
    }
}.f };

// ── client side ────────────────────────────────────────────────────────────

const Conn = struct {
    stream: std.Io.net.Stream,
    rbuf: [64 * 1024]u8 = undefined,
    wbuf: [64 * 1024]u8 = undefined,
    sr: std.Io.net.Stream.Reader = undefined,
    sw: std.Io.net.Stream.Writer = undefined,
    t: ssh.transport.Transport = undefined,

    /// Connect, handshake under `kex`/`ciphers`, authenticate.
    fn open(self: *Conn, io: std.Io, port: u16, user_key: *const ssh.server.HostKey, kex: []const []const u8, ciphers: []const []const u8) !void {
        const gpa = std.heap.smp_allocator;
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
        self.stream = try addr.connect(io, .{ .mode = .stream });
        errdefer self.stream.close(io);
        noDelay(self.stream);
        self.sr = self.stream.reader(io, &self.rbuf);
        self.sw = self.stream.writer(io, &self.wbuf);
        self.t = ssh.transport.Transport.init(&self.sr.interface, &self.sw.interface);
        errdefer self.t.deinit();
        self.t.algorithms.kex = kex;
        self.t.algorithms.host_keys = &hk_ed25519;
        self.t.algorithms.ciphers = ciphers;
        try self.t.clientHandshake(gpa, accept_any);
        try ssh.userauth.authenticate(&self.t, gpa, user_name, user_key);
    }

    fn close(self: *Conn, io: std.Io) void {
        self.t.deinit();
        self.stream.close(io);
    }
};

const Ctx = struct {
    io: std.Io,
    port: u16,
    user_key: ssh.server.HostKey,
    aesgcm: *Conn,
    chacha: *Conn,
    hs: *Conn,
    op: Op = undefined,
};

fn handshakeOnce(x: *Ctx, kex: []const []const u8) usize {
    x.hs.open(x.io, x.port, &x.user_key, kex, &c_aesgcm) catch |e| std.debug.panic("bench-ssh: handshake failed: {t}", .{e});
    x.hs.close(x.io);
    return 1;
}

fn bulkOnce(c: *Conn) usize {
    const gpa = std.heap.smp_allocator;
    var res = ssh.connection.exec(&c.t, gpa, "bulk", .{}) catch |e| std.debug.panic("bench-ssh: exec failed: {t}", .{e});
    defer res.deinit(gpa);
    return res.stdout.len;
}

fn once(x: *Ctx) usize {
    return switch (x.op) {
        .hs_curve25519 => handshakeOnce(x, &kex_x25519),
        .hs_mlkem => handshakeOnce(x, &kex_mlkem),
        .bulk_aesgcm => bulkOnce(x.aesgcm),
        .bulk_chacha => bulkOnce(x.chacha),
    };
}

const Work = bench.Work(Op);

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, work_dir ++ "/go");
    var dir = try cwd.openDir(io, work_dir, .{});
    defer dir.close(io);
    const abs = try cwd.realPathFileAlloc(io, work_dir, arena);
    const args = try init.minimal.args.toSlice(arena);
    const filters = if (args.len > 1) args[1..] else &[_][:0]const u8{};
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 3;

    for (&bulk_data, 0..) |*b, i| b.* = @truncate(i *% 131);
    try dir.writeFile(io, .{ .sub_path = "host.seed", .data = &host_seed });
    try dir.writeFile(io, .{ .sub_path = "user.seed", .data = &user_seed });

    // Our server, on its own listener for the whole run.
    const user_key: ssh.server.HostKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(user_seed) };
    const user_blob = try user_key.publicBlob(arena);
    var srv: Server = .{
        .host_keys = .{.{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(host_seed) }},
        .user_blob = user_blob,
    };
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = try addr.listen(io, .{ .reuse_address = true });
    const port = listener.socket.address.getPort();
    const srv_thread = try std.Thread.spawn(.{}, Server.loop, .{ &srv, io, &listener });
    srv_thread.detach();

    var aesgcm: Conn = undefined;
    try aesgcm.open(io, port, &user_key, &kex_x25519, &c_aesgcm);
    var chacha: Conn = undefined;
    try chacha.open(io, port, &user_key, &kex_x25519, &c_chacha);
    var hs: Conn = undefined;
    var ctx: Ctx = .{ .io = io, .port = port, .user_key = user_key, .aesgcm = &aesgcm, .chacha = &chacha, .hs = &hs };
    // Interop before timing: the bulk payload arrives intact.
    {
        const gpa = std.heap.smp_allocator;
        var res = try ssh.connection.exec(&aesgcm.t, gpa, "bulk", .{});
        defer res.deinit(gpa);
        if (!std.mem.eql(u8, res.stdout, &bulk_data)) {
            std.debug.print("bench-ssh: FAILED -- the bulk payload came back different\n", .{});
            return 1;
        }
    }

    // Build the Go side in a copy of tools/go_bench.
    for ([_][]const u8{ "go.mod", "go.sum", "main.go" }) |f| {
        const src = try cwd.readFileAlloc(io, try arena.print("modules/ssh/tools/go_bench/{s}", .{f}), arena, .limited(1 << 20));
        try dir.writeFile(io, .{ .sub_path = try arena.print("go/{s}", .{f}), .data = src });
    }
    const exe = try arena.print("{s}/foreign_bench", .{abs});
    const go_dir = try arena.print("{s}/go", .{abs});
    std.debug.print("bench-ssh: building the Go side ...\n", .{});
    const gb = try std.process.run(arena, io, .{ .argv = &.{ "env", "GOPROXY=off", "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local", "GOWORK=off", "go", "-C", go_dir, "build", "-o", exe, "." } });
    if (gb.term != .exited or gb.term.exited != 0) {
        std.debug.print("bench-ssh: go build failed (is golang.org/x/crypto v0.57.0 in the module cache?):\n{s}\n", .{gb.stderr});
        return 1;
    }
    // The Go side checks its own payload and that it can log into OUR
    // server with the shared user key (`interop <port>`).
    try bench.foreignOnce(arena, io, bench_name, exe, abs, try arena.print("interop:{d}", .{port}));

    const ws = [_]Work{
        .{ .name = "hs_curve25519", .op = .hs_curve25519, .ref = "go.hs_curve25519", .wall_only = true },
        .{ .name = "hs_mlkem", .op = .hs_mlkem, .ref = "go.hs_mlkem", .wall_only = true },
        .{ .name = "bulk_aesgcm", .op = .bulk_aesgcm, .ref = "go.bulk_aesgcm", .wall_only = true },
        .{ .name = "bulk_chacha", .op = .bulk_chacha, .ref = "go.bulk_chacha", .wall_only = true },
    };
    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    const s = try bench.drive(io, arena, .{ .name = bench_name, .exes = &.{exe}, .abs = abs, .filters = filters, .rounds = rounds }, &ctx, once, &ws, w);
    try w.print("reference: {s}\nworst ours/x-crypto-ssh = {d:.3} (best {d:.3})\n", .{ std.mem.trimEnd(u8, s.banner, "\n"), s.worst_ref, s.best_ref });
    if (filters.len == 0)
        try w.print("card: **Performance:** ref {d:.2}–{d:.2}× golang.org/x/crypto/ssh v0.57.0 (Go <version>; handshake x25519/ML-KEM + ed25519 auth, 4 MiB exec output under AES-GCM and ChaCha20-Poly1305) · fastest ? (measured <today>)\n", .{ s.best_ref, s.worst_ref });
    try w.flush();
    return 0;
}
