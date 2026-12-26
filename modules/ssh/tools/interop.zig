// SPDX-License-Identifier: MIT

//! Our client's RFC 4256 `keyboard-interactive` against **Go
//! `golang.org/x/crypto/ssh`** (BSD-3-Clause, run as a black box through
//! `tools/go_kbdint`): two challenge rounds ("Password: " without echo, then
//! "Token: " with echo, the second round carrying its own instruction), then
//! an `exec` the Go server answers with the user and command it saw. Second
//! case: a wrong second answer must end in `error.AuthenticationFailed`.
//! Third and fourth (2026-11-15, auth orchestration): the same dialogue as
//! the SECOND step of a Go `PartialSuccessError` login — `publickey` first,
//! with an unknown key offered before the right one — driven by our
//! `userauth.authenticateWith` (none probe, key list, partial success, then
//! keyboard-interactive); and that login with the wrong token.
//! The hermetic half (our client against our own server over loopback) is in
//! `src/interop_test.zig`; the OpenSSH live tests there cover the server role.
//!
//!
//! Second lane (2026-12-04): `ssh-mldsa44-ed25519` against **OpenSSH portable
//! built from a pinned commit** (`openssh.Containerfile`, image `ossh_image`,
//! `ssh -V` checked against `ossh_version`), run through `podman`, both
//! directions: our client (host key verified, publickey auth with a key
//! `ssh-keygen` made and our `HostKey.fromOpenSSH` loaded) against its `sshd`
//! restricted to the hybrid, a key it does not know refused; its `ssh`
//! (restricted to the hybrid, `StrictHostKeyChecking=yes`) against our server
//! signing with a hybrid host key and verifying its user key, and the same
//! `ssh` refusing our server when its `known_hosts` pins another key.
//! Same lane, same image (2026-12-04): `hostbased` (RFC 4252 §9) in both
//! roles, which only root inside the container can arrange — our client
//! against `sshd` (root's `.shosts` + `known_hosts`), its `ssh` through
//! `ssh-keysign` against our server, each with a refused twin.
//!
//! Third lane: the RFC 10042 hybrids (`mlkem768nistp256-sha256`,
//! `mlkem1024nistp384-sha384`, and `mlkem768x25519-sha256` beside them)
//! against **russh** 0.67.1 (Apache-2.0, a black box through
//! `tools/russh_kex`), which has them where no packaged OpenSSH does: our
//! client against its server and its client against our server, one method
//! offered by both, strict KEX on, a command run each way. It needs `cargo`
//! and network access the first time.
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build interop-ssh` runs it (from the
//! repository root), `zig build check-interop` compiles it. It needs `go` and
//! the module cache for x/crypto (fetched by `go run` if absent, pinned by
//! `go.sum`), and `podman` with network access the first time (the image is
//! built when missing); a missing one is a failure, not a skip.
//!
//!     zig build interop-ssh                      # every lane
//!     zig build interop-ssh -- --only go         # one lane (go | openssh | russh)
//!     zig build interop-ssh -- --capture         # print the OpenSSH-made
//!         # fixtures `src/hostkey_vectors.zig` holds (mldsa44 key, its
//!         # passphrase-protected twin, an `ssh-keygen -Y sign` signature)

const std = @import("std");
const ssh = @import("ssh");

const tool = "modules/ssh/tools/go_kbdint";

const Answers = struct {
    token: []const u8,
    rounds: u32 = 0,
    saw_instruction: bool = false,

    fn respond(ctx: *anyopaque, ch: *const ssh.userauth.KbdChallenge, answers: [][]const u8) bool {
        const self: *Answers = @ptrCast(@alignCast(ctx));
        self.rounds += 1;
        if (std.mem.eql(u8, ch.instruction, "round two")) self.saw_instruction = true;
        for (ch.prompts, answers) |p, *a| {
            if (std.mem.eql(u8, p.text, "Password: ") and !p.echo) {
                a.* = "correct horse";
            } else if (std.mem.eql(u8, p.text, "Token: ") and p.echo) {
                a.* = self.token;
            } else return false;
        }
        return true;
    }
};

const accept_any: ssh.transport.HostKeyPolicy = .{
    .verifier = .{
        .verifyFn = struct {
            // A throwaway key the Go server generated a moment ago: nothing to pin.
            fn f(_: *anyopaque, _: ssh.transport.HostKeyInfo) ssh.transport.HostKeyVerdict {
                return .accept;
            }
        }.f,
    },
    .host = "127.0.0.1",
};

const Outcome = struct { rounds: u32, saw_instruction: bool, out: ?[]u8, partial: bool = false };

fn testKey(seed_byte: u8) ssh.userauth.AuthKey {
    return .{ .ed25519 = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(seed_byte)) catch unreachable };
}

/// A legacy algorithm triple (kex, cipher, MAC) both peers are told to use,
/// with an `ssh-rsa` (SHA-1) host key.
const Legacy = struct { kex: []const u8, cipher: []const u8, mac: []const u8 };

fn runCase(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, port: u16, token: []const u8, partial: bool) !Outcome {
    return runCaseWith(gpa, io, env, port, token, partial, null);
}

fn runCaseWith(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, port: u16, token: []const u8, partial: bool, legacy: ?Legacy) !Outcome {
    var pbuf: [8]u8 = undefined;
    const port_s = try std.mem.print(&pbuf, "{d}", .{port});
    const stranger = testKey(0x31);
    const key = testKey(0x32);
    var fp_buf: [ssh.keys.fingerprint_sha256_len]u8 = undefined;
    const fp = blk: {
        const blob = try key.publicBlob(gpa);
        defer gpa.free(blob);
        break :blk (try ssh.keys.PublicKey.parse(blob)).fingerprintSha256(&fp_buf);
    };
    var child = std.process.spawn(io, .{
        .argv = if (legacy) |l| &.{ "go", "-C", tool, "run", ".", port_s, "legacy", l.kex, l.cipher, l.mac } else if (partial) &.{ "go", "-C", tool, "run", ".", port_s, "partial", fp } else &.{ "go", "-C", tool, "run", ".", port_s },
        .stdout = .pipe,
        .stderr = .inherit,
        .environ_map = env,
    }) catch |e| {
        std.debug.print("could not spawn go ({t}) -- the oracle is required, not optional\n", .{e});
        return e;
    };
    defer child.kill(io);
    {
        var lbuf: [64]u8 = undefined;
        var r = child.stdout.?.readerStreaming(io, &lbuf);
        const line = try r.interface.takeDelimiterExclusive('\n');
        if (!std.mem.eql(u8, line, "READY")) return error.OracleNotReady;
    }

    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    const stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    var t = ssh.transport.Transport.init(&sr.interface, &sw.interface);
    const lk = if (legacy) |l| [1][]const u8{l.kex} else undefined;
    const lc = if (legacy) |l| [1][]const u8{l.cipher} else undefined;
    const lm = if (legacy) |l| [1][]const u8{l.mac} else undefined;
    if (legacy != null) t.algorithms = .{ .kex = &lk, .ciphers = &lc, .macs = &lm, .host_keys = &.{"ssh-rsa"} };
    try t.clientHandshake(gpa, accept_any);
    defer t.deinit();
    if (legacy) |l| {
        const n = t.negotiated.?;
        if (!std.mem.eql(u8, n.kex, l.kex) or !std.mem.eql(u8, n.cipher_c2s, l.cipher) or
            !std.mem.eql(u8, n.mac_s2c.?, l.mac) or !std.mem.eql(u8, n.host_key, "ssh-rsa")) return error.NegotiatedOtherAlgorithms;
    }
    var answers: Answers = .{ .token = token };
    var progress: ssh.userauth.AuthProgress = .{};
    if (partial) {
        ssh.userauth.authenticateWith(&t, gpa, "alice", &.{
            .{ .publickey = &.{ &stranger, &key } },
            .{ .keyboard_interactive = .{ .ctx = &answers, .respondFn = Answers.respond } },
        }, .{ .progress = &progress }) catch |e| switch (e) {
            error.AuthenticationFailed => return .{ .rounds = answers.rounds, .saw_instruction = answers.saw_instruction, .out = null, .partial = progress.partial.contains(.publickey) },
            else => return e,
        };
    } else {
        var scratch: [4096]u8 = undefined;
        try t.requestService("ssh-userauth", &scratch);
        ssh.userauth.authenticateKeyboardInteractive(&t, gpa, "alice", .{ .ctx = &answers, .respondFn = Answers.respond }, .{}) catch |e| switch (e) {
            error.AuthenticationFailed => return .{ .rounds = answers.rounds, .saw_instruction = answers.saw_instruction, .out = null },
            else => return e,
        };
    }
    const res = try ssh.exec(&t, gpa, "whoami", .{});
    gpa.free(res.stderr);
    return .{ .rounds = answers.rounds, .saw_instruction = answers.saw_instruction, .out = res.stdout, .partial = progress.partial.contains(.publickey) };
}

pub fn main(init: std.process.Init.Minimal) !u8 {
    var da: std.heap.DebugAllocator(.{}) = .init;
    defer if (da.deinit() == .leak) @panic("leak");
    const gpa = da.allocator();
    var threaded: std.Io.Threaded = .init(gpa, .{ .environ = init.environ });
    defer threaded.deinit();
    const io = threaded.io();
    // `spawn` hands the child an empty environment unless given one, and Go
    // needs HOME (module cache, build cache).
    var env = try init.environ.createMap(gpa);
    defer env.deinit();

    var run_go = true;
    var run_openssh = true;
    var run_russh = true;
    var it = init.args.iterate();
    _ = it.next();
    while (it.next()) |arg| {
        if (std.mem.eql(u8, arg, "--capture")) {
            try ensureImage(gpa, io, &env);
            try capture(gpa, io, &env);
            return 0;
        } else if (std.mem.eql(u8, arg, "--only")) {
            const which = it.next() orelse return error.MissingLane;
            run_go = std.mem.eql(u8, which, "go");
            run_openssh = std.mem.eql(u8, which, "openssh");
            run_russh = std.mem.eql(u8, which, "russh");
            if (!run_go and !run_openssh and !run_russh) return error.UnknownLane;
        } else {
            std.debug.print("unknown argument {s}\n", .{arg});
            return 2;
        }
    }
    var failed = false;
    if (run_go) failed = (try goLane(gpa, io, &env)) != 0;
    if (run_openssh) failed = (try opensshLane(gpa, io, &env)) != 0 or failed;
    if (run_russh) failed = (try russhLane(gpa, io, &env)) != 0 or failed;
    return if (failed) 1 else 0;
}

/// The mock GSS mechanism `tools/go_kbdint` speaks (no Kerberos: the RFC
/// 4462 framing is what is under test): client "c1" → server "s1",
/// complete for "alice@EXAMPLE.COM"; MIC = SHA-256("mock-mic" || field).
const MockGss = struct {
    steps: u8 = 0,
    target: [64]u8 = undefined,
    target_len: usize = 0,

    fn mic(out: *[32]u8, field: []const u8) void {
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        h.update("mock-mic");
        h.update(field);
        h.final(out);
    }

    const client_vtable: ssh.gssapi.ClientContext.VTable = .{ .step = cStep, .get_mic = cMic, .deinit = noop };
    fn cStep(p: *anyopaque, gpa: std.mem.Allocator, tok: ?[]const u8) ssh.gssapi.Error!ssh.gssapi.Step {
        const self: *MockGss = @ptrCast(@alignCast(p));
        self.steps += 1;
        if (tok == null) return .{ .token = try gpa.dupe(u8, "c1"), .complete = false };
        if (std.mem.eql(u8, tok.?, "s1")) return .{ .complete = true };
        return error.GssFailed;
    }
    fn cMic(_: *anyopaque, gpa: std.mem.Allocator, field: []const u8) ssh.gssapi.Error![]u8 {
        const out = try gpa.alloc(u8, 32);
        mic(out[0..32], field);
        return out;
    }
    fn noop(_: *anyopaque) void {}
    fn cStart(ctx: ?*anyopaque, _: std.mem.Allocator, service_host: []const u8, _: bool) ssh.gssapi.Error!ssh.gssapi.ClientContext {
        const self: *MockGss = @ptrCast(@alignCast(ctx.?));
        self.target_len = @min(service_host.len, self.target.len);
        @memcpy(self.target[0..self.target_len], service_host[0..self.target_len]);
        return .{ .ptr = self, .vtable = &client_vtable };
    }

    const server_vtable: ssh.gssapi.ServerContext.VTable = .{ .accept = sAccept, .verify_mic = sVerify, .deinit = noop };
    fn sAccept(p: *anyopaque, gpa: std.mem.Allocator, tok: []const u8) ssh.gssapi.Error!ssh.gssapi.Step {
        const self: *MockGss = @ptrCast(@alignCast(p));
        self.steps += 1;
        if (!std.mem.eql(u8, tok, "c1")) return error.GssFailed;
        return .{ .token = try gpa.dupe(u8, "s1"), .complete = true, .src_name = "alice@EXAMPLE.COM" };
    }
    fn sVerify(_: *anyopaque, field: []const u8, m: []const u8) ssh.gssapi.Error!void {
        var want: [32]u8 = undefined;
        mic(&want, field);
        if (!std.mem.eql(u8, &want, m)) return error.GssFailed;
    }
    fn sStart(ctx: ?*anyopaque, _: std.mem.Allocator) ssh.gssapi.Error!ssh.gssapi.ServerContext {
        return .{ .ptr = ctx.?, .vtable = &server_vtable };
    }
    fn allow(_: ?*anyopaque, req: *const ssh.userauth.AuthRequest, src_name: []const u8) ssh.userauth.Decision {
        return if (std.mem.eql(u8, src_name, "alice@EXAMPLE.COM") and std.mem.eql(u8, req.user, "alice")) .accepted else .reject;
    }
};

/// Our client, gssapi-with-mic only, against Go's server with its mock GSSAPIServer.
fn goGssClientCase(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, port: u16) !bool {
    var pbuf: [8]u8 = undefined;
    const port_s = try std.mem.print(&pbuf, "{d}", .{port});
    var child = try std.process.spawn(io, .{ .argv = &.{ "go", "-C", tool, "run", ".", port_s, "gssapi" }, .stdout = .pipe, .stderr = .inherit, .environ_map = env });
    defer child.kill(io);
    {
        var lbuf: [64]u8 = undefined;
        var r = child.stdout.?.readerStreaming(io, &lbuf);
        const line = try r.interface.takeDelimiterExclusive('\n');
        if (!std.mem.eql(u8, line, "READY")) return error.OracleNotReady;
    }
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    const stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    var t = try ssh.transport.connect(&sr.interface, &sw.interface, gpa, accept_any);
    defer t.deinit();
    var mock: MockGss = .{};
    try ssh.userauth.authenticateWith(&t, gpa, "alice", &.{.{ .gssapi_with_mic = .{ .ctx = &mock, .target = "srv.example.com", .start = MockGss.cStart } }}, .{});
    const res = try ssh.exec(&t, gpa, "whoami", .{});
    defer gpa.free(res.stdout);
    defer gpa.free(res.stderr);
    const ok = std.mem.eql(u8, res.stdout, "kbd-ok user=alice cmd=whoami") and mock.steps == 2 and
        std.mem.eql(u8, mock.target[0..mock.target_len], "host@srv.example.com");
    if (!ok) std.debug.print("our gss client vs Go: out={s} steps={d}\n", .{ res.stdout, mock.steps });
    return ok;
}

/// Go's client (`GSSAPIWithMICAuthMethod` with its mock GSSAPIClient) against our server.
fn goGssServerCase(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, port: u16) !bool {
    var host_keys = [1]ssh.server.HostKey{.{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x4b)) }};
    defer std.crypto.secureZero(u8, std.mem.asBytes(&host_keys));
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    var listener = try addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    var pbuf: [8]u8 = undefined;
    const port_s = try std.mem.print(&pbuf, "{d}", .{port});
    var child = try std.process.spawn(io, .{ .argv = &.{ "go", "-C", tool, "run", ".", port_s, "gssclient" }, .stdout = .pipe, .stderr = .inherit, .environ_map = env });
    defer child.kill(io);
    var fds = [_]std.posix.pollfd{.{ .fd = listener.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    if (try std.posix.poll(&fds, 120_000) == 0) return error.PeerNeverConnected;
    const stream = try listener.accept(io);
    var open = true;
    defer if (open) stream.close(io);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    var mock: MockGss = .{};
    var method: ?ssh.userauth.AuthMethod = null;
    if (ssh.server.accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = &host_keys })) |t_val| {
        var t = t_val;
        defer t.deinit();
        if (ssh.userauth.serveUserauth(&t, gpa, .{ .gssapi = .{ .ctx = &mock, .start = MockGss.sStart, .allow_login = MockGss.allow } })) |auth| {
            method = auth.method;
            ssh.connection.serveSession(&t, gpa, .fromAuth(&auth, .{ .exec = echo_handler, .stdin_mode = .ignore })) catch |e|
                std.debug.print("serveSession: {t}\n", .{e});
        } else |e| std.debug.print("serveUserauth (gss): {t}\n", .{e});
    } else |e| std.debug.print("server handshake (gss): {t}\n", .{e});
    stream.close(io);
    open = false;
    var out_buf: [4096]u8 = undefined;
    var out_r = child.stdout.?.readerStreaming(io, &out_buf);
    const out = out_r.interface.allocRemaining(gpa, .limited(64 * 1024)) catch try gpa.dupe(u8, "");
    defer gpa.free(out);
    _ = try child.wait(io);
    const ok = method == .gssapi_with_mic and mock.steps == 1 and
        std.mem.find(u8, out, "served cmd=whoami") != null and std.mem.find(u8, out, "target=host@srv.example.com") != null;
    if (!ok) std.debug.print("Go gss client vs our server: method={?t} steps={d} out={s}\n", .{ method, mock.steps, out });
    return ok;
}

fn goLane(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) !u8 {
    var bad: u32 = 0;
    const good = try runCase(gpa, io, env, 23471, "123456", false);
    defer if (good.out) |o| gpa.free(o);
    if (good.rounds != 2 or !good.saw_instruction or good.out == null or
        !std.mem.eql(u8, good.out.?, "kbd-ok user=alice cmd=whoami"))
    {
        std.debug.print("FAIL good answers: rounds={d} instruction={} out={?s}\n", .{ good.rounds, good.saw_instruction, good.out });
        bad += 1;
    }
    const wrong = try runCase(gpa, io, env, 23472, "000000", false);
    defer if (wrong.out) |o| gpa.free(o);
    if (wrong.rounds != 2 or wrong.out != null) {
        std.debug.print("FAIL wrong token: rounds={d} out={?s} (must be refused after 2 rounds)\n", .{ wrong.rounds, wrong.out });
        bad += 1;
    }
    const two = try runCase(gpa, io, env, 23473, "123456", true);
    defer if (two.out) |o| gpa.free(o);
    if (!two.partial or two.rounds != 2 or two.out == null or
        !std.mem.eql(u8, two.out.?, "kbd-ok user=alice cmd=whoami"))
    {
        std.debug.print("FAIL publickey→partial→kbd: partial={} rounds={d} out={?s}\n", .{ two.partial, two.rounds, two.out });
        bad += 1;
    }
    const two_wrong = try runCase(gpa, io, env, 23474, "000000", true);
    defer if (two_wrong.out) |o| gpa.free(o);
    if (!two_wrong.partial or two_wrong.rounds != 2 or two_wrong.out != null) {
        std.debug.print("FAIL publickey→partial→wrong token: partial={} rounds={d} out={?s} (must be refused after 2 rounds)\n", .{ two_wrong.partial, two_wrong.rounds, two_wrong.out });
        bad += 1;
    }
    const legacy_cases = [_]Legacy{
        .{ .kex = "diffie-hellman-group14-sha1", .cipher = "aes128-cbc", .mac = "hmac-sha1-96" },
        .{ .kex = "diffie-hellman-group1-sha1", .cipher = "3des-cbc", .mac = "hmac-sha1" },
        .{ .kex = "diffie-hellman-group-exchange-sha1", .cipher = "aes128-cbc", .mac = "hmac-sha1" },
    };
    for (legacy_cases, 0..) |l, i| {
        const o = runCaseWith(gpa, io, env, @intCast(23475 + i), "123456", false, l) catch |e| {
            std.debug.print("FAIL legacy {s} {s} {s} + ssh-rsa: {t}\n", .{ l.kex, l.cipher, l.mac, e });
            bad += 1;
            continue;
        };
        defer if (o.out) |x| gpa.free(x);
        if (o.out == null or !std.mem.eql(u8, o.out.?, "kbd-ok user=alice cmd=whoami")) {
            std.debug.print("FAIL legacy {s} {s} {s} + ssh-rsa: out={?s}\n", .{ l.kex, l.cipher, l.mac, o.out });
            bad += 1;
        } else std.debug.print("ok   legacy opt-in vs Go: {s} + {s} + {s} + ssh-rsa host key\n", .{ l.kex, l.cipher, l.mac });
    }
    inline for (.{ .{ "our client -> Go server, gssapi-with-mic (mock mechanism)", goGssClientCase, 23480 }, .{ "Go client -> our server, gssapi-with-mic (mock mechanism)", goGssServerCase, 23481 } }) |g| {
        const ok = g[1](gpa, io, env, g[2]) catch |e| blk: {
            std.debug.print("FAIL {s}: {t}\n", .{ g[0], e });
            break :blk false;
        };
        if (ok) std.debug.print("ok   {s}\n", .{g[0]}) else bad += 1;
    }
    std.debug.print("keyboard-interactive + partial success + legacy opt-ins + gssapi-with-mic vs Go x/crypto/ssh: {d} of {d} cases disagreed\n", .{ bad, 6 + legacy_cases.len });
    return if (bad == 0) 0 else 1;
}

// ── russh lane: the RFC 10042 hybrid key exchanges ──────────────────────────

const russh_target = ".zig-cache/russh_kex";
const russh_bin = russh_target ++ "/release/russh_kex";

fn russhLane(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) !u8 {
    gpa.free(try run(gpa, io, env, &.{ "cargo", "build", "--quiet", "--release", "--locked", "--manifest-path", "modules/ssh/tools/russh_kex/Cargo.toml", "--target-dir", russh_target }));
    var bad: u32 = 0;
    const methods = [_][]const u8{ "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384", "mlkem768x25519-sha256" };
    for (methods) |kex| {
        inline for (.{ .{ "our client -> russh server", russhServerCase }, .{ "russh client -> our server", russhClientCase } }) |c| {
            const ok = c[1](gpa, io, env, kex) catch |e| blk: {
                std.debug.print("FAIL {s}, {s}: {t}\n", .{ kex, c[0], e });
                break :blk false;
            };
            if (ok) std.debug.print("ok   {s}, {s}\n", .{ kex, c[0] }) else bad += 1;
        }
    }
    std.debug.print("RFC 10042 hybrids vs russh: {d} of {d} cases disagreed\n", .{ bad, 2 * methods.len });
    return if (bad == 0) 0 else 1;
}

fn russhServerCase(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, kex: []const u8) !bool {
    var child = try std.process.spawn(io, .{ .argv = &.{ russh_bin, "server", kex }, .stdout = .pipe, .stderr = .inherit, .environ_map = env });
    defer child.kill(io);
    var lbuf: [64]u8 = undefined;
    var lr = child.stdout.?.readerStreaming(io, &lbuf);
    const port = try std.fmt.parseInt(u16, try lr.interface.takeDelimiterExclusive('\n'), 10);

    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    const stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    var t = ssh.transport.Transport.init(&sr.interface, &sw.interface);
    const only = [1][]const u8{kex};
    t.algorithms = .{ .kex = &only };
    try t.clientHandshake(gpa, accept_any);
    defer t.deinit();
    var scratch: [4096]u8 = undefined;
    try t.requestService("ssh-userauth", &scratch);
    const key = testKey(0x33);
    try ssh.userauth.authenticatePublickey(&t, gpa, "alice", &key, .{});
    const res = try ssh.exec(&t, gpa, "hello", .{});
    defer gpa.free(res.stdout);
    defer gpa.free(res.stderr);
    const ok = t.strict_kex and std.mem.eql(u8, t.negotiated.?.kex, kex) and std.mem.eql(u8, res.stdout, "russh:hello");
    if (!ok) std.debug.print("russh server, {s}: strict={} out={s}\n", .{ kex, t.strict_kex, res.stdout });
    return ok;
}

fn russhClientCase(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, kex: []const u8) !bool {
    var host_keys = [1]ssh.server.HostKey{testKey(0x34)};
    defer std.crypto.secureZero(u8, std.mem.asBytes(&host_keys));
    const port = try freePort(io);
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    var listener = try addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    var pbuf: [8]u8 = undefined;
    const port_s = try std.mem.print(&pbuf, "{d}", .{port});
    var child = try std.process.spawn(io, .{ .argv = &.{ russh_bin, "client", kex, port_s }, .stdout = .pipe, .stderr = .inherit, .environ_map = env });
    defer child.kill(io);

    var fds = [_]std.posix.pollfd{.{ .fd = listener.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    if (try std.posix.poll(&fds, 60_000) == 0) return error.PeerNeverConnected;
    const stream = try listener.accept(io);
    var open = true;
    defer if (open) stream.close(io);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    const only = [1][]const u8{kex};
    var served = false;
    var negotiated_ok = false;
    {
        var t = try ssh.server.accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = &host_keys, .algorithms = .{ .kex = &only } });
        defer t.deinit();
        negotiated_ok = t.strict_kex and std.mem.eql(u8, t.negotiated.?.kex, kex);
        const Any = struct {
            fn check(_: *anyopaque, _: []const u8, _: []const u8, _: []const u8) bool {
                return true;
            }
        };
        const auth = try ssh.userauth.serveUserauth(&t, gpa, .{ .authorized_key = .{ .checkFn = Any.check } });
        ssh.connection.serveSession(&t, gpa, .fromAuth(&auth, .{ .exec = echo_handler, .stdin_mode = .ignore })) catch |e|
            std.debug.print("serveSession: {t}\n", .{e});
        served = true;
    }
    stream.close(io);
    open = false;
    var out_buf: [4096]u8 = undefined;
    var out_r = child.stdout.?.readerStreaming(io, &out_buf);
    const out = try out_r.interface.allocRemaining(gpa, .limited(64 * 1024));
    defer gpa.free(out);
    const term = try child.wait(io);
    const ok = served and negotiated_ok and term == .exited and term.exited == 0 and std.mem.eql(u8, out, "served cmd=hello\n\n");
    if (!ok) std.debug.print("russh client, {s}: negotiated={} out={s}\n", .{ kex, negotiated_ok, out });
    return ok;
}

// ── OpenSSH lane: ssh-mldsa44-ed25519 against OpenSSH portable, pinned ──────

const ossh_image = "localhost/zig-libs-openssh:be00e0e67";
const ossh_containerfile = "modules/ssh/tools/openssh.Containerfile";
const ossh_containerdir = "modules/ssh/tools";
/// `ssh -V` of portable be00e0e67 (version.h): an image built from another
/// commit is refused, not silently used.
const ossh_version = "OpenSSH_10.6p2";
const hybrid = ssh.mldsa_ed25519.name;

/// The hybrid key type a case runs with. The larger one is also certified by
/// a CA of its own type: the longest key blob and packets there are.
const Kind = struct {
    alg: []const u8,
    cert: []const u8,
    /// `ssh.server.HostKey`'s field.
    field: []const u8,
    /// The type of `ca.pub`.
    ca: []const u8,

    const mldsa44: Kind = .{ .alg = hybrid, .cert = ssh.certs.mldsa_cert_type, .field = "mldsa44_ed25519", .ca = "ssh-ed25519" };
    const mldsa87: Kind = .{ .alg = ssh.mldsa_p384.name, .cert = ssh.certs.mldsa87_cert_type, .field = "mldsa87_p384", .ca = ssh.mldsa_p384.name };
};

const peer_timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(300), .clock = .awake } };

const RunResult = struct { code: ?u8, stdout: []u8, stderr: []u8 };

fn runAny(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, argv: []const []const u8) !RunResult {
    const r = std.process.run(gpa, io, .{ .argv = argv, .environ_map = env, .timeout = peer_timeout }) catch |e| {
        std.debug.print("`{s} {s}`: {t}\n", .{ argv[0], if (argv.len > 1) argv[1] else "", e });
        return e;
    };
    return .{ .code = switch (r.term) {
        .exited => |c| c,
        else => null,
    }, .stdout = r.stdout, .stderr = r.stderr };
}

/// Run `argv`; its stdout on exit 0 (caller frees), else an error after
/// printing its stderr.
fn run(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, argv: []const []const u8) ![]u8 {
    const r = try runAny(gpa, io, env, argv);
    defer gpa.free(r.stderr);
    if (r.code == 0) return r.stdout;
    std.debug.print("`{s} {s}` failed ({?d}): {s}\n", .{ argv[0], if (argv.len > 1) argv[1] else "", r.code, r.stderr });
    gpa.free(r.stdout);
    return error.PeerCommandFailed;
}

fn ensureImage(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) !void {
    gpa.free(run(gpa, io, env, &.{ "podman", "--version" }) catch {
        std.debug.print("interop-ssh: podman is required for the OpenSSH lane\n", .{});
        return error.NoPodman;
    });
    if (run(gpa, io, env, &.{ "podman", "image", "exists", ossh_image })) |o| gpa.free(o) else |_| {
        std.debug.print("interop-ssh: building {s}\n", .{ossh_image});
        gpa.free(try run(gpa, io, env, &.{ "podman", "build", "-q", "-t", ossh_image, "-f", ossh_containerfile, ossh_containerdir }));
    }
    const r = try runAny(gpa, io, env, &.{ "podman", "run", "--rm", "--network", "none", ossh_image, "ssh", "-V" });
    defer gpa.free(r.stdout);
    defer gpa.free(r.stderr);
    if (std.mem.find(u8, r.stderr, ossh_version) == null) {
        std.debug.print("interop-ssh: the image is not {s}: {s}\n", .{ ossh_version, r.stderr });
        return error.WrongPeerVersion;
    }
}

/// A fresh directory under the repository's `.zig-cache`, shared with the
/// container as `/w`.
fn makeWorkDir(gpa: std.mem.Allocator, io: std.Io) ![]u8 {
    var rnd: [8]u8 = undefined;
    io.random(&rnd);
    const hex = std.fmt.bytesToHex(&rnd, .lower);
    const rel = try gpa.print(".zig-cache/interop-ssh-{s}", .{&hex});
    defer gpa.free(rel);
    try std.Io.Dir.cwd().createDirPath(io, rel);
    // `realPathFileAlloc` returns a sentinel-terminated slice; hand out a
    // plain one, so every caller frees what it was given.
    const abs = try std.Io.Dir.cwd().realPathFileAlloc(io, rel, gpa);
    defer gpa.free(abs);
    return gpa.dupe(u8, abs);
}

fn mountArg(gpa: std.mem.Allocator, dir: []const u8) ![]u8 {
    return gpa.print("{s}:/w", .{dir});
}

/// One `podman run --rm` of `script` with the work directory at `/w` and the
/// host's network (so 127.0.0.1 is shared both ways).
fn inContainer(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, dir: []const u8, script: []const u8) !RunResult {
    const mount = try mountArg(gpa, dir);
    defer gpa.free(mount);
    return runAny(gpa, io, env, &.{ "podman", "run", "--rm", "--network", "host", "--security-opt", "label=disable", "-v", mount, ossh_image, "sh", "-c", script });
}

fn readFile(gpa: std.mem.Allocator, io: std.Io, dir: []const u8, name: []const u8) ![]u8 {
    const path = try gpa.print("{s}/{s}", .{ dir, name });
    defer gpa.free(path);
    return std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(64 * 1024));
}

/// The wire blob of a `.pub` line (`type base64 comment`), into `buf`.
fn pubBlob(text: []const u8, buf: []u8) ![]u8 {
    return pubBlobOf(hybrid, text, buf);
}

/// `pubBlob` for a key of type `want`.
fn pubBlobOf(want: []const u8, text: []const u8, buf: []u8) ![]u8 {
    var it = std.mem.tokenizeAny(u8, text, " \n");
    const kind = it.next() orelse return error.BadPub;
    if (!std.mem.eql(u8, kind, want)) return error.BadPub;
    const b64 = it.next() orelse return error.BadPub;
    const n = try std.base64.standard.Decoder.calcSizeForSlice(b64);
    if (n > buf.len) return error.BadPub;
    try std.base64.standard.Decoder.decode(buf[0..n], b64);
    return buf[0..n];
}

fn freePort(io: std.Io) !u16 {
    var tries: usize = 0;
    while (tries < 32) : (tries += 1) {
        var pb: [2]u8 = undefined;
        io.random(&pb);
        const port: u16 = 30000 + (std.mem.readInt(u16, &pb, .big) % 20000);
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
        var srv = addr.listen(io, .{ .reuse_address = true }) catch continue;
        srv.deinit(io);
        return port;
    }
    return error.NoFreePort;
}

const PinnedHybrid = struct {
    alg: []const u8 = hybrid,
    want: []const u8,
    seen_type: [32]u8 = undefined,
    seen_len: usize = 0,

    fn verify(ctx: *anyopaque, info: ssh.transport.HostKeyInfo) ssh.transport.HostKeyVerdict {
        const self: *PinnedHybrid = @ptrCast(@alignCast(ctx));
        self.seen_len = @min(info.key_type.len, self.seen_type.len);
        @memcpy(self.seen_type[0..self.seen_len], info.key_type[0..self.seen_len]);
        if (!std.mem.eql(u8, info.key_type, self.alg)) return .{ .reject = .other };
        if (!std.mem.eql(u8, info.key_blob, self.want)) return .{ .reject = .key_mismatch };
        return .accept;
    }
};

/// Our client against the container's `sshd`: host key and user key both
/// `ssh-mldsa44-ed25519`, generated by its `ssh-keygen`. `known` = false
/// offers a key the server does not authorize, which must be refused.
fn clientCase(comptime K: Kind, gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, dir: []const u8, known: bool) !bool {
    const port = try freePort(io);
    var pbuf: [8]u8 = undefined;
    const port_s = try std.mem.print(&pbuf, "{d}", .{port});
    const mount = try mountArg(gpa, dir);
    defer gpa.free(mount);
    const id_raw = try run(gpa, io, env, &.{
        "podman",                    "run",                         "-d",                                    "--network",                          "host",
        "--security-opt",            "label=disable",               "-v",                                    mount,                                ossh_image,
        "/opt/openssh/sbin/sshd",    "-D",                          "-e",                                    "-f",                                 "/dev/null",
        "-p",                        port_s,                        "-h",                                    "/w/hk",                              "-o",
        "ListenAddress=127.0.0.1",   "-o",                          "AuthorizedKeysFile=/w/authorized_keys", "-o",                                 "StrictModes=no",
        "-o",                        "HostKeyAlgorithms=" ++ K.alg, "-o",                                    "PubkeyAcceptedAlgorithms=" ++ K.alg, "-o",
        "PasswordAuthentication=no", "-o",                          "KbdInteractiveAuthentication=no",       "-o",                                 "PidFile=none",
    });
    defer gpa.free(id_raw);
    const id = std.mem.trim(u8, id_raw, " \n");
    defer {
        if (run(gpa, io, env, &.{ "podman", "rm", "-f", "-v", "-t", "0", id })) |o| gpa.free(o) else |_| {}
    }

    // Wait for the listener (sshd forks nothing before it binds).
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    const stream = for (0..100) |_| {
        if (addr.connect(io, .{ .mode = .stream })) |st| break st else |_| {}
        try io.sleep(.fromMilliseconds(100), .awake);
    } else {
        const logs = try runAny(gpa, io, env, &.{ "podman", "logs", id });
        defer gpa.free(logs.stdout);
        defer gpa.free(logs.stderr);
        std.debug.print("sshd never listened:\n{s}{s}\n", .{ logs.stdout, logs.stderr });
        return error.PeerNeverListened;
    };
    defer stream.close(io);

    var hk_buf: [4096]u8 = undefined;
    const hk_text = try readFile(gpa, io, dir, "hk.pub");
    defer gpa.free(hk_text);
    var pin: PinnedHybrid = .{ .alg = K.alg, .want = try pubBlobOf(K.alg, hk_text, &hk_buf) };

    var key: ssh.server.HostKey = undefined;
    if (known) {
        const uk_text = try readFile(gpa, io, dir, "uk");
        defer gpa.free(uk_text);
        try key.fromOpenSSH(uk_text, null);
    } else {
        key = @unionInit(ssh.server.HostKey, K.field, try .fromSeed(&@splat(0x5a)));
    }
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
    if (!std.mem.eql(u8, @tagName(key), K.field)) return error.NotAHybridKey;

    const rbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(rbuf);
    const wbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(wbuf);
    var sr = stream.reader(io, rbuf);
    var sw = stream.writer(io, wbuf);
    var t = try ssh.transport.connect(&sr.interface, &sw.interface, gpa, .{
        .verifier = .{ .ctx = &pin, .verifyFn = PinnedHybrid.verify },
        .host = "127.0.0.1",
        .port = port,
    });
    defer t.deinit();
    const neg = t.negotiated orelse return error.NoNegotiation;
    if (!std.mem.eql(u8, neg.host_key, K.alg)) {
        std.debug.print("negotiated host key {s}, want {s}\n", .{ neg.host_key, hybrid });
        return false;
    }
    ssh.authenticate(&t, gpa, "root", &key) catch |e| switch (e) {
        error.AuthenticationFailed => return !known,
        else => return e,
    };
    if (!known) {
        std.debug.print("sshd accepted a key it does not authorize\n", .{});
        return false;
    }
    var res = try ssh.exec(&t, gpa, "echo hybrid-ok", .{});
    defer res.deinit(gpa);
    if (!std.mem.eql(u8, res.stdout, "hybrid-ok\n") or res.exit_status != 0) {
        std.debug.print("exec: stdout={s} stderr={s} status={?d}\n", .{ res.stdout, res.stderr, res.exit_status });
        return false;
    }
    return true;
}

const ServerSide = struct {
    alg: []const u8 = hybrid,
    authorized: []const u8,
    saw_algorithm: [32]u8 = undefined,
    saw_len: usize = 0,

    fn check(ctx: *anyopaque, user: []const u8, algorithm: []const u8, key_blob: []const u8) bool {
        const self: *ServerSide = @ptrCast(@alignCast(ctx));
        _ = user;
        self.saw_len = @min(algorithm.len, self.saw_algorithm.len);
        @memcpy(self.saw_algorithm[0..self.saw_len], algorithm[0..self.saw_len]);
        return std.mem.eql(u8, algorithm, self.alg) and std.mem.eql(u8, key_blob, self.authorized);
    }
};

const echo_handler: ssh.connection.CommandHandler = .{ .runInfoFn = struct {
    fn f(
        _: *anyopaque,
        gpa: std.mem.Allocator,
        info: *const ssh.connection.RequestInfo,
        _: []const u8,
        stdout: *std.ArrayList(u8),
        _: *std.ArrayList(u8),
    ) ssh.connection.CommandError!u32 {
        try stdout.print(gpa, "served cmd={s}\n", .{info.command});
        return 0;
    }
}.f };

/// The container's `ssh` against our server holding a hybrid host key.
/// `pin_ours` = false writes another hybrid key into its `known_hosts`, and
/// `ssh` must refuse to go on.
fn serverCase(comptime K: Kind, gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, dir: []const u8, pin_ours: bool) !bool {
    var host_keys = [1]ssh.server.HostKey{@unionInit(ssh.server.HostKey, K.field, try .fromSeed(&@splat(0x48)))};
    defer std.crypto.secureZero(u8, std.mem.asBytes(&host_keys));
    const port = try freePort(io);
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    var listener = try addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);

    // known_hosts: ours, or a stranger's under our address.
    {
        const other: @FieldType(ssh.server.HostKey, K.field) = try .fromSeed(&@splat(0x49));
        const pk = if (pin_ours) &@field(host_keys[0], K.field).public_key else &other.public_key;
        var blob: [ssh.keys.mldsa87_blob_len]u8 = undefined;
        var bw: std.Io.Writer = .fixed(&blob);
        try ssh.messages.writeString(&bw, K.alg);
        try ssh.messages.writeString(&bw, pk);
        var line: [4096]u8 = undefined;
        var lw: std.Io.Writer = .fixed(&line);
        try lw.print("[127.0.0.1]:{d} ", .{port});
        try ssh.keys.writeAuthorizedKey(&lw, try ssh.keys.PublicKey.parse(bw.buffered()), "");
        const path = try gpa.print("{s}/known_hosts", .{dir});
        defer gpa.free(path);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = lw.buffered() });
    }

    var uk_buf: [4096]u8 = undefined;
    const uk_text = try readFile(gpa, io, dir, "uk.pub");
    defer gpa.free(uk_text);
    var side: ServerSide = .{ .alg = K.alg, .authorized = try pubBlobOf(K.alg, uk_text, &uk_buf) };

    var pbuf: [8]u8 = undefined;
    const port_s = try std.mem.print(&pbuf, "{d}", .{port});
    const mount = try mountArg(gpa, dir);
    defer gpa.free(mount);
    var child = try std.process.spawn(io, .{
        .argv = &.{
            "podman",                            "run",                         "--rm",                           "--network",                          "host",
            "--security-opt",                    "label=disable",               "-v",                             mount,                                ossh_image,
            "ssh",                               "-F",                          "/dev/null",                      "-p",                                 port_s,
            "-i",                                "/w/uk",                       "-o",                             "IdentitiesOnly=yes",                 "-o",
            "UserKnownHostsFile=/w/known_hosts", "-o",                          "GlobalKnownHostsFile=/dev/null", "-o",                                 "StrictHostKeyChecking=yes",
            "-o",                                "HostKeyAlgorithms=" ++ K.alg, "-o",                             "PubkeyAcceptedAlgorithms=" ++ K.alg, "-o",
            "BatchMode=yes",                     "-o",                          "ConnectTimeout=20",              "alice@127.0.0.1",                    "hello-from-openssh",
        },
        .environ_map = env,
        .stdout = .pipe,
        .stderr = .pipe,
    });
    defer child.kill(io);

    var fds = [_]std.posix.pollfd{.{ .fd = listener.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    if (try std.posix.poll(&fds, 60_000) == 0) return error.PeerNeverConnected;
    const stream = try listener.accept(io);
    var stream_open = true;
    defer if (stream_open) stream.close(io);
    const rbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(rbuf);
    const wbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(wbuf);
    var sr = stream.reader(io, rbuf);
    var sw = stream.writer(io, wbuf);

    var served = false;
    if (ssh.server.accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = &host_keys })) |t_val| {
        var t = t_val;
        defer t.deinit();
        if (ssh.userauth.serveUserauth(&t, gpa, .{ .authorized_key = .{ .ctx = &side, .checkFn = ServerSide.check } })) |auth| {
            ssh.connection.serveSession(&t, gpa, .fromAuth(&auth, .{ .exec = echo_handler, .stdin_mode = .ignore })) catch |e|
                std.debug.print("serveSession: {t}\n", .{e});
            served = true;
        } else |e| std.debug.print("serveUserauth: {t}\n", .{e});
    } else |e| {
        // The refusal case ends here: ssh hangs up after the KEX reply.
        if (pin_ours) std.debug.print("server handshake: {t}\n", .{e});
    }
    stream.close(io);
    stream_open = false;

    var out_buf: [4096]u8 = undefined;
    var out_r = child.stdout.?.readerStreaming(io, &out_buf);
    const out = out_r.interface.allocRemaining(gpa, .limited(64 * 1024)) catch try gpa.dupe(u8, "");
    defer gpa.free(out);
    var err_buf: [4096]u8 = undefined;
    var err_r = child.stderr.?.readerStreaming(io, &err_buf);
    const err_text = err_r.interface.allocRemaining(gpa, .limited(64 * 1024)) catch try gpa.dupe(u8, "");
    defer gpa.free(err_text);
    const term = try child.wait(io);
    const code: ?u8 = switch (term) {
        .exited => |c| c,
        else => null,
    };

    if (pin_ours) {
        const ok = served and code == 0 and std.mem.eql(u8, out, "served cmd=hello-from-openssh\n") and
            std.mem.eql(u8, side.saw_algorithm[0..side.saw_len], K.alg);
        if (!ok) std.debug.print("ssh -> our server: exit={?d} out={s} alg={s}\nssh stderr:\n{s}\n", .{ code, out, side.saw_algorithm[0..side.saw_len], err_text });
        return ok;
    }
    const refused = !served and code == 255 and std.mem.find(u8, err_text, "Host key verification failed") != null;
    if (!refused) std.debug.print("ssh with a stranger pinned: exit={?d} served={}\nssh stderr:\n{s}\n", .{ code, served, err_text });
    return refused;
}

// ── OpenSSH certificates with hybrid keys, both roles ──────────────────────
//
// The `ssh-mldsa44-ed25519-cert` type name (no `-v01@openssh.com` suffix) and its blob
// layout are checked here only: no fixture of it exists elsewhere. `sshd`
// refuses to start on an unknown `HostKeyAlgorithms` name, so a wrong name
// fails the case loudly.

/// `ca.pub`'s blob trusted for host 127.0.0.1 and for users.
const CaTrust = struct {
    ca: []const u8,
    fn host(ctx: *anyopaque, ca: ssh.keys.PublicKey, h: []const u8, _: u16) bool {
        const self: *CaTrust = @ptrCast(@alignCast(ctx));
        return std.mem.eql(u8, h, "127.0.0.1") and std.mem.eql(u8, ca.blob, self.ca);
    }
    fn user(ctx: *anyopaque, ca: ssh.keys.PublicKey) bool {
        const self: *CaTrust = @ptrCast(@alignCast(ctx));
        return std.mem.eql(u8, ca.blob, self.ca);
    }
};

const WallClock = struct {
    fn now(_: *anyopaque) i64 {
        var ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.REALTIME, &ts);
        return ts.sec;
    }
};

/// Our client against `sshd` presenting `hk-cert.pub` and trusting `ca.pub`
/// for users; we log in with `uk` and its certificate (no authorized_keys).
/// `trust_ca` = false trusts another CA, and the handshake must fail.
fn certClientCase(comptime K: Kind, gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, dir: []const u8, trust_ca: bool) !bool {
    const port = try freePort(io);
    var pbuf: [8]u8 = undefined;
    const port_s = try std.mem.print(&pbuf, "{d}", .{port});
    const mount = try mountArg(gpa, dir);
    defer gpa.free(mount);
    const id_raw = try run(gpa, io, env, &.{
        "podman",                         "run",                             "-d",                                  "--network",      "host",
        "--security-opt",                 "label=disable",                   "-v",                                  mount,            ossh_image,
        "/opt/openssh/sbin/sshd",         "-D",                              "-e",                                  "-f",             "/dev/null",
        "-p",                             port_s,                            "-h",                                  "/w/hk",          "-o",
        "HostCertificate=/w/hk-cert.pub", "-o",                              "TrustedUserCAKeys=/w/ca.pub",         "-o",             "ListenAddress=127.0.0.1",
        "-o",                             "AuthorizedKeysFile=/dev/null",    "-o",                                  "StrictModes=no", "-o",
        "HostKeyAlgorithms=" ++ K.cert,   "-o",                              "PubkeyAcceptedAlgorithms=" ++ K.cert, "-o",             "PasswordAuthentication=no",
        "-o",                             "KbdInteractiveAuthentication=no", "-o",                                  "PidFile=none",
    });
    defer gpa.free(id_raw);
    const id = std.mem.trim(u8, id_raw, " \n");
    defer {
        if (run(gpa, io, env, &.{ "podman", "rm", "-f", "-v", "-t", "0", id })) |o| gpa.free(o) else |_| {}
    }
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    const stream = for (0..100) |_| {
        if (addr.connect(io, .{ .mode = .stream })) |st| break st else |_| {}
        try io.sleep(.fromMilliseconds(100), .awake);
    } else {
        const logs = try runAny(gpa, io, env, &.{ "podman", "logs", id });
        defer gpa.free(logs.stdout);
        defer gpa.free(logs.stderr);
        std.debug.print("sshd never listened:\n{s}{s}\n", .{ logs.stdout, logs.stderr });
        return error.PeerNeverListened;
    };
    defer stream.close(io);

    var ca_buf: [4096]u8 = undefined;
    var other_buf: [4096]u8 = undefined;
    const ca_text = try readFile(gpa, io, dir, "ca.pub");
    defer gpa.free(ca_text);
    const chk_text = try readFile(gpa, io, dir, "chk.pub");
    defer gpa.free(chk_text);
    var trust: CaTrust = .{ .ca = if (trust_ca) try pubBlobOf(K.ca, ca_text, &ca_buf) else try pubBlobOf("ssh-ed25519", chk_text, &other_buf) };
    var checker: ssh.certs.CertChecker = .{
        .clock = .{ .nowFn = WallClock.now },
        .is_host_authority = .{ .ctx = &trust, .checkFn = CaTrust.host },
    };

    var key: ssh.server.HostKey = undefined;
    {
        const uk_text = try readFile(gpa, io, dir, "uk");
        defer gpa.free(uk_text);
        try key.fromOpenSSH(uk_text, null);
    }
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
    var cert_buf: [16 * 1024]u8 = undefined;
    const uc_text = try readFile(gpa, io, dir, "uk-cert.pub");
    defer gpa.free(uc_text);
    const user_cert = try pubBlobOf(K.cert, uc_text, &cert_buf);

    const rbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(rbuf);
    const wbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(wbuf);
    var sr = stream.reader(io, rbuf);
    var sw = stream.writer(io, wbuf);
    var t = ssh.transport.Transport.init(&sr.interface, &sw.interface);
    defer t.deinit();
    t.algorithms.host_keys = &.{K.cert};
    t.clientHandshake(gpa, .{ .verifier = checker.hostKeyVerifier(), .host = "127.0.0.1", .port = port }) catch |e| {
        const unknown_ca = if (checker.last_error) |ce| ce == error.UnknownAuthority else false;
        if (!trust_ca and e == error.HostKeyVerificationFailed and unknown_ca) return true;
        std.debug.print("cert handshake: {t} (checker {any})\n", .{ e, checker.last_error });
        return false;
    };
    if (!trust_ca) {
        std.debug.print("a host certificate under an untrusted CA was accepted\n", .{});
        return false;
    }
    var ks = try ssh.userauth.KeySigner.init(gpa, &key, user_cert);
    const signers = [_]ssh.userauth.Signer{ks.signer()};
    ssh.userauth.authenticateWith(&t, gpa, "root", &.{.{ .signers = &signers }}, .{}) catch |e| {
        std.debug.print("user certificate refused: {t}\n", .{e});
        return false;
    };
    var res = try ssh.exec(&t, gpa, "echo cert-ok", .{});
    defer res.deinit(gpa);
    // The certificate's force-command replaces ours: sshd runs "cert-forced"
    // (not found: 127), which proves the grant came from the certificate.
    if (res.exit_status != 127 or std.mem.find(u8, res.stderr, "cert-forced") == null) {
        std.debug.print("exec: stdout={s} stderr={s} status={?d}\n", .{ res.stdout, res.stderr, res.exit_status });
        return false;
    }
    return true;
}

/// The container's `ssh` against our server presenting a hybrid host key
/// with a certificate `ssh.certs.sign` made under `ca`; `ssh` trusts it
/// through `@cert-authority` and logs in with `uk` + `uk-cert.pub`, which our
/// `CertChecker` accepts with the force-command grant.
fn certServerCase(comptime K: Kind, gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, dir: []const u8) !bool {
    var host_keys = [1]ssh.server.HostKey{@unionInit(ssh.server.HostKey, K.field, try .fromSeed(&@splat(0x4a)))};
    defer std.crypto.secureZero(u8, std.mem.asBytes(&host_keys));
    var ca_key: ssh.server.HostKey = undefined;
    {
        const ca_priv = try readFile(gpa, io, dir, "ca");
        defer gpa.free(ca_priv);
        try ca_key.fromOpenSSH(ca_priv, null);
    }
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ca_key));
    const hb = try host_keys[0].publicBlob(gpa);
    defer gpa.free(hb);
    const host_cert = try ssh.certs.sign(gpa, try ssh.keys.PublicKey.parse(hb), .{
        .nonce = "interop-K.alg-host-cert",
        .cert_type = .host,
        .key_id = "zig-ssh hybrid host",
        .principals = &.{"127.0.0.1"},
    }, &ca_key, null);
    defer gpa.free(host_cert);
    const hcs = [_]ssh.server.HostCertificate{.{ .key = &host_keys[0], .certificate = host_cert }};

    const port = try freePort(io);
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    var listener = try addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const ca_text = try readFile(gpa, io, dir, "ca.pub");
    defer gpa.free(ca_text);
    {
        const line = try gpa.print("@cert-authority [127.0.0.1]:{d} {s}", .{ port, ca_text });
        defer gpa.free(line);
        const path = try gpa.print("{s}/known_hosts", .{dir});
        defer gpa.free(path);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = line });
    }
    var ca_buf: [4096]u8 = undefined;
    var trust: CaTrust = .{ .ca = try pubBlobOf(K.ca, ca_text, &ca_buf) };
    var checker: ssh.certs.CertChecker = .{
        .clock = .{ .nowFn = WallClock.now },
        .is_user_authority = .{ .ctx = &trust, .checkFn = CaTrust.user },
        .supported_critical_options = &.{"force-command"},
    };

    var pbuf: [8]u8 = undefined;
    const port_s = try std.mem.print(&pbuf, "{d}", .{port});
    const mount = try mountArg(gpa, dir);
    defer gpa.free(mount);
    // `PubkeyAcceptedAlgorithms` must list the plain type too: OpenSSH's
    // client drops `-i` identities whose type it does not accept, and then
    // finds no private key to pair the certificate with (it tries to load
    // `uk-cert.pub` as one). Same for ed25519 certificates.
    var child = try std.process.spawn(io, .{
        .argv = &.{
            "podman",                                              "run",                       "--rm",                              "--network",                      "host",
            "--security-opt",                                      "label=disable",             "-v",                                mount,                            ossh_image,
            "ssh",                                                 "-F",                        "/dev/null",                         "-p",                             port_s,
            "-i",                                                  "/w/uk",                     "-o",                                "CertificateFile=/w/uk-cert.pub", "-o",
            "IdentitiesOnly=yes",                                  "-o",                        "UserKnownHostsFile=/w/known_hosts", "-o",                             "GlobalKnownHostsFile=/dev/null",
            "-o",                                                  "StrictHostKeyChecking=yes", "-o",                                "HostKeyAlgorithms=" ++ K.cert,   "-o",
            "PubkeyAcceptedAlgorithms=" ++ K.cert ++ "," ++ K.alg, "-o",                        "BatchMode=yes",                     "-o",                             "ConnectTimeout=20",
            "alice@127.0.0.1",                                     "hello-cert",
        },
        .environ_map = env,
        .stdout = .pipe,
        .stderr = .pipe,
    });
    defer child.kill(io);

    var fds = [_]std.posix.pollfd{.{ .fd = listener.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    if (try std.posix.poll(&fds, 60_000) == 0) return error.PeerNeverConnected;
    const stream = try listener.accept(io);
    var stream_open = true;
    defer if (stream_open) stream.close(io);
    const rbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(rbuf);
    const wbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(wbuf);
    var sr = stream.reader(io, rbuf);
    var sw = stream.writer(io, wbuf);

    var served = false;
    var forced = false;
    if (ssh.server.accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = &host_keys, .host_certificates = &hcs })) |t_val| {
        var t = t_val;
        defer t.deinit();
        if (ssh.userauth.serveUserauth(&t, gpa, .{ .callbacks = .{ .publickey = checker.publickeyCallback() } })) |auth| {
            if (auth.permissions.criticalOption("force-command")) |v| forced = std.mem.eql(u8, v, "cert-forced");
            ssh.connection.serveSession(&t, gpa, .fromAuth(&auth, .{ .exec = echo_handler, .stdin_mode = .ignore })) catch |e|
                std.debug.print("serveSession: {t}\n", .{e});
            served = true;
        } else |e| std.debug.print("serveUserauth: {t} (checker {any})\n", .{ e, checker.last_error });
    } else |e| std.debug.print("server handshake: {t}\n", .{e});
    stream.close(io);
    stream_open = false;

    var out_buf: [4096]u8 = undefined;
    var out_r = child.stdout.?.readerStreaming(io, &out_buf);
    const out = out_r.interface.allocRemaining(gpa, .limited(64 * 1024)) catch try gpa.dupe(u8, "");
    defer gpa.free(out);
    var err_buf: [4096]u8 = undefined;
    var err_r = child.stderr.?.readerStreaming(io, &err_buf);
    const err_text = err_r.interface.allocRemaining(gpa, .limited(64 * 1024)) catch try gpa.dupe(u8, "");
    defer gpa.free(err_text);
    const term = try child.wait(io);
    const code: ?u8 = switch (term) {
        .exited => |c| c,
        else => null,
    };
    const ok = served and forced and code == 0 and std.mem.eql(u8, out, "served cmd=hello-cert\n");
    if (!ok) std.debug.print("ssh -> our server (certs): exit={?d} forced={} out={s}\nssh stderr:\n{s}\n", .{ code, forced, out, err_text });
    return ok;
}

// ── hostbased (RFC 4252 §9) against OpenSSH, both roles ────────────────────
//
// Root inside the container is what makes this testable at all: `sshd` reads
// `~/.shosts` and the user's `known_hosts` for hostbased, and the client side
// signs through `ssh-keysign`, which reads the host keys under the system
// configuration directory and `EnableSSHKeysign` from the system
// `ssh_config`. Neither is arrangeable on the host without root.

/// The name our client claims as its host (OpenSSH appends the '.').
const hb_client_host = "hbhost.example";

/// Our client signs a `hostbased` request with an Ed25519 HOST key; the
/// container's `sshd` (`HostbasedUsesNameFromPacketOnly`, so no reverse DNS)
/// finds `hbhost.example root` in root's `.shosts` and the key in root's
/// `known_hosts`. `trusted` = false lists another key for that name: refused.
fn hostbasedClientCase(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, dir: []const u8, trusted: bool) !bool {
    const host_key: ssh.userauth.AuthKey = testKey(0x61);
    const listed: ssh.userauth.AuthKey = if (trusted) host_key else testKey(0x62);
    {
        const blob = try listed.publicBlob(gpa);
        defer gpa.free(blob);
        var line: [512]u8 = undefined;
        var lw: std.Io.Writer = .fixed(&line);
        try lw.writeAll(hb_client_host ++ " ");
        try ssh.keys.writeAuthorizedKey(&lw, try ssh.keys.PublicKey.parse(blob), "");
        try lw.writeByte('\n');
        const path = try gpa.print("{s}/hb_known_hosts", .{dir});
        defer gpa.free(path);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = lw.buffered() });
    }
    const port = try freePort(io);
    var sbuf: [1024]u8 = undefined;
    const script = try std.mem.print(&sbuf,
        \\mkdir -p /root/.ssh && cp /w/hb_known_hosts /root/.ssh/known_hosts &&
        \\echo '{s} root' > /root/.shosts &&
        \\exec /opt/openssh/sbin/sshd -D -e -f /dev/null -p {d} -h /w/hk
        \\ -o ListenAddress=127.0.0.1 -o StrictModes=no -o PidFile=none
        \\ -o HostKeyAlgorithms={s}
        \\ -o HostbasedAuthentication=yes -o HostbasedUsesNameFromPacketOnly=yes
        \\ -o HostbasedAcceptedAlgorithms=ssh-ed25519 -o IgnoreRhosts=no
        \\ -o PubkeyAuthentication=no -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no
    , .{ hb_client_host, port, hybrid });
    const flat = try gpa.dupe(u8, script);
    defer gpa.free(flat);
    for (flat) |*c| if (c.* == '\n') {
        c.* = ' ';
    };
    const mount = try mountArg(gpa, dir);
    defer gpa.free(mount);
    const id_raw = try run(gpa, io, env, &.{
        "podman", "run", "-d", "--network", "host", "--security-opt", "label=disable", "-v", mount, ossh_image, "sh", "-c", flat,
    });
    defer gpa.free(id_raw);
    const id = std.mem.trim(u8, id_raw, " \n");
    defer {
        if (run(gpa, io, env, &.{ "podman", "rm", "-f", "-v", "-t", "0", id })) |o| gpa.free(o) else |_| {}
    }
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    const stream = for (0..100) |_| {
        if (addr.connect(io, .{ .mode = .stream })) |st| break st else |_| {}
        try io.sleep(.fromMilliseconds(100), .awake);
    } else {
        const logs = try runAny(gpa, io, env, &.{ "podman", "logs", id });
        defer gpa.free(logs.stdout);
        defer gpa.free(logs.stderr);
        std.debug.print("sshd (hostbased) never listened:\n{s}{s}\n", .{ logs.stdout, logs.stderr });
        return error.PeerNeverListened;
    };
    defer stream.close(io);

    var hk_buf: [2048]u8 = undefined;
    const hk_text = try readFile(gpa, io, dir, "hk.pub");
    defer gpa.free(hk_text);
    var pin: PinnedHybrid = .{ .want = try pubBlob(hk_text, &hk_buf) };
    const rbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(rbuf);
    const wbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(wbuf);
    var sr = stream.reader(io, rbuf);
    var sw = stream.writer(io, wbuf);
    var t = try ssh.transport.connect(&sr.interface, &sw.interface, gpa, .{
        .verifier = .{ .ctx = &pin, .verifyFn = PinnedHybrid.verify },
        .host = "127.0.0.1",
        .port = port,
    });
    defer t.deinit();
    const methods = [_]ssh.userauth.ClientMethod{.{ .hostbased = .{
        .key = &host_key,
        .client_host = hb_client_host ++ ".",
        .client_user = "root",
    } }};
    ssh.userauth.authenticateWith(&t, gpa, "root", &methods, .{}) catch |e| switch (e) {
        error.AuthenticationFailed => {
            if (trusted) {
                const logs = try runAny(gpa, io, env, &.{ "podman", "logs", id });
                defer gpa.free(logs.stdout);
                defer gpa.free(logs.stderr);
                std.debug.print("sshd refused a hostbased login it should take:\n{s}{s}\n", .{ logs.stdout, logs.stderr });
            }
            return !trusted;
        },
        else => return e,
    };
    if (!trusted) {
        std.debug.print("sshd accepted a hostbased key its known_hosts does not list\n", .{});
        return false;
    }
    var res = try ssh.exec(&t, gpa, "echo hostbased-ok", .{});
    defer res.deinit(gpa);
    if (!std.mem.eql(u8, res.stdout, "hostbased-ok\n") or res.exit_status != 0) {
        std.debug.print("exec: stdout={s} stderr={s} status={?d}\n", .{ res.stdout, res.stderr, res.exit_status });
        return false;
    }
    return true;
}

const HbServer = struct {
    /// The container's host key blob (`/w/chk.pub`).
    key: []const u8,
    host: [256]u8 = undefined,
    host_len: usize = 0,
    cuser: [64]u8 = undefined,
    cuser_len: usize = 0,
    asked: bool = false,

    fn check(ctx: *anyopaque, user: []const u8, hb: *const ssh.userauth.HostbasedRequest) bool {
        const self: *HbServer = @ptrCast(@alignCast(ctx));
        self.asked = true;
        self.host_len = @min(hb.client_host.len, self.host.len);
        @memcpy(self.host[0..self.host_len], hb.client_host[0..self.host_len]);
        self.cuser_len = @min(hb.client_user.len, self.cuser.len);
        @memcpy(self.cuser[0..self.cuser_len], hb.client_user[0..self.cuser_len]);
        // The host NAME is whatever `ssh-keysign` resolved the loopback
        // address to (`localhost` in podman's /etc/hosts); it is reported,
        // not pinned. The key and the client user are what is checked.
        return std.mem.eql(u8, user, "alice") and std.mem.eql(u8, hb.client_user, "root") and
            std.mem.eql(u8, hb.algorithm, "ssh-ed25519") and std.mem.eql(u8, hb.key_blob, self.key);
    }
};

/// The container's `ssh` (root; `HostbasedAuthentication`, `EnableSSHKeysign`
/// in the system `ssh_config`, the host key `/w/chk` installed as its
/// `ssh_host_ed25519_key`) logs in to our server by `hostbased` only:
/// `ssh-keysign` signs, our server checks the signature against the key it
/// was told. `known` = false tells our server another key: refused.
fn hostbasedServerCase(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, dir: []const u8, known: bool) !bool {
    var host_keys = [1]ssh.server.HostKey{testKey(0x63)};
    defer std.crypto.secureZero(u8, std.mem.asBytes(&host_keys));
    const port = try freePort(io);
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    var listener = try addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    {
        const blob = try host_keys[0].publicBlob(gpa);
        defer gpa.free(blob);
        var line: [512]u8 = undefined;
        var lw: std.Io.Writer = .fixed(&line);
        try lw.print("[127.0.0.1]:{d} ", .{port});
        try ssh.keys.writeAuthorizedKey(&lw, try ssh.keys.PublicKey.parse(blob), "");
        try lw.writeByte('\n');
        const path = try gpa.print("{s}/hb_server_known_hosts", .{dir});
        defer gpa.free(path);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = lw.buffered() });
    }
    var ck_buf: [512]u8 = undefined;
    const ck_text = try readFile(gpa, io, dir, "chk.pub");
    defer gpa.free(ck_text);
    const real_key = try pubBlobOf("ssh-ed25519", ck_text, &ck_buf);
    const stranger = try testKey(0x64).publicBlob(gpa);
    defer gpa.free(stranger);
    var side: HbServer = .{ .key = if (known) real_key else stranger };

    var sbuf: [1536]u8 = undefined;
    const script = try std.mem.print(&sbuf,
        \\cp /w/chk /opt/openssh/etc/ssh_host_ed25519_key && chmod 600 /opt/openssh/etc/ssh_host_ed25519_key &&
        \\cp /w/chk.pub /opt/openssh/etc/ssh_host_ed25519_key.pub &&
        \\printf 'EnableSSHKeysign yes\nHostbasedAuthentication yes\n' >> /opt/openssh/etc/ssh_config &&
        \\exec ssh -F /dev/null -p {d} -o UserKnownHostsFile=/w/hb_server_known_hosts
        \\ -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o HostKeyAlgorithms=ssh-ed25519
        \\ -o HostbasedAuthentication=yes -o EnableSSHKeysign=yes -o HostbasedAcceptedAlgorithms=ssh-ed25519
        \\ -o PreferredAuthentications=hostbased -o BatchMode=yes -o ConnectTimeout=20
        \\ alice@127.0.0.1 hello-hostbased
    , .{port});
    const flat = try gpa.dupe(u8, script);
    defer gpa.free(flat);
    for (flat) |*c| if (c.* == '\n') {
        c.* = ' ';
    };
    const mount = try mountArg(gpa, dir);
    defer gpa.free(mount);
    var child = try std.process.spawn(io, .{
        .argv = &.{ "podman", "run", "--rm", "--network", "host", "--security-opt", "label=disable", "-v", mount, ossh_image, "sh", "-c", flat },
        .environ_map = env,
        .stdout = .pipe,
        .stderr = .pipe,
    });
    defer child.kill(io);

    var fds = [_]std.posix.pollfd{.{ .fd = listener.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    if (try std.posix.poll(&fds, 60_000) == 0) return error.PeerNeverConnected;
    const stream = try listener.accept(io);
    var stream_open = true;
    defer if (stream_open) stream.close(io);
    const rbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(rbuf);
    const wbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(wbuf);
    var sr = stream.reader(io, rbuf);
    var sw = stream.writer(io, wbuf);
    var served = false;
    if (ssh.server.accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = &host_keys })) |t_val| {
        var t = t_val;
        defer t.deinit();
        if (ssh.userauth.serveUserauth(&t, gpa, .{ .hostbased = .{ .ctx = &side, .checkFn = HbServer.check } })) |auth| {
            ssh.connection.serveSession(&t, gpa, .fromAuth(&auth, .{ .exec = echo_handler, .stdin_mode = .ignore })) catch |e|
                std.debug.print("serveSession: {t}\n", .{e});
            served = auth.method == .hostbased;
        } else |e| if (known) std.debug.print("serveUserauth (hostbased): {t}\n", .{e});
    } else |e| std.debug.print("server handshake (hostbased): {t}\n", .{e});
    stream.close(io);
    stream_open = false;

    var out_buf: [4096]u8 = undefined;
    var out_r = child.stdout.?.readerStreaming(io, &out_buf);
    const out = out_r.interface.allocRemaining(gpa, .limited(64 * 1024)) catch try gpa.dupe(u8, "");
    defer gpa.free(out);
    var err_buf: [4096]u8 = undefined;
    var err_r = child.stderr.?.readerStreaming(io, &err_buf);
    const err_text = err_r.interface.allocRemaining(gpa, .limited(64 * 1024)) catch try gpa.dupe(u8, "");
    defer gpa.free(err_text);
    const term = try child.wait(io);
    const code: ?u8 = switch (term) {
        .exited => |c| c,
        else => null,
    };
    std.debug.print("  hostbased request seen: asked={} client_host={s} client_user={s}\n", .{ side.asked, side.host[0..side.host_len], side.cuser[0..side.cuser_len] });
    if (known) {
        const ok = served and code == 0 and std.mem.eql(u8, out, "served cmd=hello-hostbased\n");
        if (!ok) std.debug.print("ssh (hostbased) -> our server: exit={?d} out={s}\nssh stderr:\n{s}\n", .{ code, out, err_text });
        return ok;
    }
    // The key our server was told is not the one `ssh-keysign` signs with.
    const refused = !served and side.asked and code == 255;
    if (!refused) std.debug.print("ssh (hostbased) with an unknown host key: exit={?d} served={}\nssh stderr:\n{s}\n", .{ code, served, err_text });
    return refused;
}

// ── the Go-shape server API (`ssh.serverconn`) against OpenSSH's `ssh` ─────
//
// The application side of each case is written against `ServerConn.next`:
// channels accepted or refused with a reason, requests answered, data read
// and written as a stream, a channel opened back to the client.

const GoShape = enum {
    /// `SetEnv` + `exec` with stdin streamed in, stdout/stderr and an exit
    /// status out.
    exec_stream,
    /// `ssh -W 127.0.0.1:7` (stdio forwarding, a `direct-tcpip` channel):
    /// the application echoes.
    stdio_forward,
    /// `ssh -W` to a target the application refuses with a reason.
    stdio_refused,
    /// `ssh -R 0:127.0.0.1:<port>`: `tcpip-forward` answered with a port, a
    /// `forwarded-tcpip` channel opened back, `ssh` connecting it to a
    /// listener of ours.
    remote_forward,
    /// `ssh -W /w/echo.sock` (a `direct-streamlocal@openssh.com` channel):
    /// the application echoes.
    stdio_unix,
    /// `ssh -R /w/srv.sock:127.0.0.1:<port>`:
    /// `streamlocal-forward@openssh.com` granted, a
    /// `forwarded-streamlocal@openssh.com` channel opened back.
    remote_unix,
};

const GoShapeOutcome = struct {
    env_seen: bool = false,
    exec_seen: bool = false,
    back: [64]u8 = undefined,
    back_len: usize = 0,
    target_got: [64]u8 = undefined,
    target_len: usize = 0,
    forward_kind: [32]u8 = undefined,
    forward_kind_len: usize = 0,
};

/// One connection served through `ssh.serverconn`.
fn goShapeApp(conn: *ssh.serverconn.ServerConn, case: GoShape, out: *GoShapeOutcome) !void {
    var stdin_buf: [256]u8 = undefined;
    var stdin_len: usize = 0;
    while (true) switch (try conn.next()) {
        .new_channel => |nc| {
            if (std.mem.eql(u8, nc.kind, "session") and case == .exec_stream) {
                _ = try nc.accept();
            } else if (std.mem.eql(u8, nc.kind, "direct-streamlocal@openssh.com")) {
                const d = try ssh.serverconn.DirectStreamlocal.parse(nc.extra);
                if (case == .stdio_unix and std.mem.eql(u8, d.socket_path, "/w/echo.sock")) {
                    _ = try nc.accept();
                } else try nc.reject(.connect_failed, "no such socket");
            } else if (std.mem.eql(u8, nc.kind, "direct-tcpip")) {
                const d = try ssh.serverconn.DirectTcpip.parse(nc.extra);
                if (case == .stdio_forward and std.mem.eql(u8, d.host, "127.0.0.1") and d.port == 7) {
                    _ = try nc.accept();
                } else try nc.reject(.connect_failed, "no route here");
            } else try nc.reject(.unknown_channel_type, "not served");
        },
        .channel_request => |r| {
            if (std.mem.eql(u8, r.kind, "env")) {
                const e = try ssh.serverconn.EnvRequest.parse(r.payload);
                out.env_seen = std.mem.eql(u8, e.name, "ZIGLIBS") and std.mem.eql(u8, e.value, "goshape");
                try r.reply(out.env_seen, "");
            } else if (std.mem.eql(u8, r.kind, "exec")) {
                out.exec_seen = std.mem.eql(u8, try ssh.serverconn.stringPayload(r.payload), "upper");
                try r.reply(out.exec_seen, "");
            } else try r.reply(false, "");
        },
        .global_request => |r| {
            var eb: [300]u8 = undefined;
            const ch = if (case == .remote_forward and std.mem.eql(u8, r.kind, "tcpip-forward")) blk: {
                const f = try ssh.serverconn.TcpipForward.parse(r.payload);
                var pb: [4]u8 = undefined;
                try r.reply(true, if (f.port == 0) ssh.serverconn.tcpipForwardReply(&pb, 4242) else "");
                break :blk try conn.openChannel("forwarded-tcpip", try ssh.serverconn.forwardedTcpipExtra(&eb, f.bind_address, 4242, "203.0.113.5", 40001));
            } else if (case == .remote_unix and std.mem.eql(u8, r.kind, "streamlocal-forward@openssh.com")) blk: {
                const f = try ssh.serverconn.StreamlocalForward.parse(r.payload);
                const ok = std.mem.eql(u8, f.socket_path, "/w/srv.sock");
                try r.reply(ok, "");
                if (!ok) continue;
                break :blk try conn.openChannel("forwarded-streamlocal@openssh.com", try ssh.serverconn.forwardedStreamlocalExtra(&eb, f.socket_path));
            } else {
                try r.reply(false, "");
                continue;
            };
            try ch.write("hello-R");
            try ch.closeWrite();
            while (true) {
                const n = try ch.read(out.back[out.back_len..]);
                if (n == 0) break;
                out.back_len += n;
            }
            try ch.close();
            return; // ssh -N never ends on its own: we hang up
        },
        .data => |ch| {
            var buf: [256]u8 = undefined;
            const n = try ch.read(&buf);
            if (!std.mem.eql(u8, ch.kind(), "session")) {
                if (n > 0) try ch.write(buf[0..n]);
            } else {
                const k = @min(n, stdin_buf.len - stdin_len);
                @memcpy(stdin_buf[stdin_len..][0..k], buf[0..k]);
                stdin_len += k;
            }
        },
        .eof => |ch| {
            if (!std.mem.eql(u8, ch.kind(), "session")) {
                try ch.closeWrite();
                try ch.close();
            } else {
                var buf: [256]u8 = undefined;
                while (true) {
                    const n = try ch.read(&buf);
                    if (n == 0) break;
                    const k = @min(n, stdin_buf.len - stdin_len);
                    @memcpy(stdin_buf[stdin_len..][0..k], buf[0..k]);
                    stdin_len += k;
                }
                var up: [256]u8 = undefined;
                try ch.write(std.ascii.upperString(&up, stdin_buf[0..stdin_len]));
                try ch.writeStderr("note from the application\n");
                try ch.exit(3);
            }
        },
        .closed => {},
        .disconnected => return,
    };
}

/// The `-R` target: one connection, "hello-R" expected, "ok-R" answered.
const Target = struct {
    listener: *std.Io.net.Server,
    io: std.Io,
    got: [64]u8 = undefined,
    got_len: usize = 0,
    err: ?anyerror = null,

    fn run(self: *Target) void {
        self.body() catch |e| {
            self.err = e;
        };
    }

    fn body(self: *Target) !void {
        var fds = [_]std.posix.pollfd{.{ .fd = self.listener.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
        if (try std.posix.poll(&fds, 60_000) == 0) return error.PeerNeverConnected;
        const stream = try self.listener.accept(self.io);
        defer stream.close(self.io);
        var rb: [256]u8 = undefined;
        var wb: [256]u8 = undefined;
        var sr = stream.reader(self.io, &rb);
        var sw = stream.writer(self.io, &wb);
        try sr.interface.readSliceAll(self.got[0..7]);
        self.got_len = 7;
        try sw.interface.writeAll("ok-R");
        try sw.interface.flush();
    }
};

const ChkAuth = struct {
    blob: []const u8,
    fn check(ctx: *anyopaque, _: []const u8, _: []const u8, key_blob: []const u8) bool {
        const self: *ChkAuth = @ptrCast(@alignCast(ctx));
        return std.mem.eql(u8, key_blob, self.blob);
    }
};

/// The container's `ssh` (ed25519 user key `/w/chk`) against our server
/// whose connection protocol is the application in `goShapeApp`.
fn goShapeCase(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, dir: []const u8, case: GoShape) !bool {
    var host_keys = [1]ssh.server.HostKey{testKey(0x70)};
    defer std.crypto.secureZero(u8, std.mem.asBytes(&host_keys));
    const port = try freePort(io);
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    var listener = try addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    var ck_buf: [512]u8 = undefined;
    const ck_text = try readFile(gpa, io, dir, "chk.pub");
    defer gpa.free(ck_text);
    var auth: ChkAuth = .{ .blob = try pubBlobOf("ssh-ed25519", ck_text, &ck_buf) };

    // The -R target, on the host's loopback (the container shares it).
    const tport = try freePort(io);
    const taddr = try std.Io.net.IpAddress.parse("127.0.0.1", tport);
    var tlistener = try taddr.listen(io, .{ .reuse_address = true });
    defer tlistener.deinit(io);
    var target: Target = .{ .listener = &tlistener, .io = io };
    var target_thread: ?std.Thread = if (case == .remote_forward or case == .remote_unix) try std.Thread.spawn(.{}, Target.run, .{&target}) else null;
    defer if (target_thread) |th| th.join();

    var pbuf: [8]u8 = undefined;
    const port_s = try std.mem.print(&pbuf, "{d}", .{port});
    var rbuf_arg: [64]u8 = undefined;
    const tail: []const []const u8 = switch (case) {
        .exec_stream => &.{ "-o", "SetEnv=ZIGLIBS=goshape", "alice@127.0.0.1", "upper" },
        .stdio_forward => &.{ "-W", "127.0.0.1:7", "alice@127.0.0.1" },
        .stdio_refused => &.{ "-o", "LogLevel=VERBOSE", "-W", "10.9.8.7:22", "alice@127.0.0.1" },
        .remote_forward => &.{ "-N", "-o", "ExitOnForwardFailure=yes", "-R", try std.mem.print(&rbuf_arg, "0:127.0.0.1:{d}", .{tport}), "alice@127.0.0.1" },
        .stdio_unix => &.{ "-W", "/w/echo.sock", "alice@127.0.0.1" },
        .remote_unix => &.{ "-N", "-o", "ExitOnForwardFailure=yes", "-R", try std.mem.print(&rbuf_arg, "/w/srv.sock:127.0.0.1:{d}", .{tport}), "alice@127.0.0.1" },
    };
    const mount = try mountArg(gpa, dir);
    defer gpa.free(mount);
    const head = [_][]const u8{
        "podman", "run",                          "--rm",      "-i",            "--network", "host",              "--security-opt", "label=disable", "-v",                 mount, ossh_image,
        "ssh",    "-F",                           "/dev/null", "-p",            port_s,      "-i",                "/w/chk",         "-o",            "IdentitiesOnly=yes", "-o",  "StrictHostKeyChecking=no",
        "-o",     "UserKnownHostsFile=/dev/null", "-o",        "BatchMode=yes", "-o",        "ConnectTimeout=20",
    };
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(gpa);
    try argv.appendSlice(gpa, &head);
    try argv.appendSlice(gpa, tail);
    var child = try std.process.spawn(io, .{
        .argv = argv.items,
        .environ_map = env,
        .stdin = .pipe,
        .stdout = .pipe,
        .stderr = .pipe,
    });
    defer child.kill(io);
    {
        const input: []const u8 = switch (case) {
            .exec_stream => "abc from stdin\n",
            .stdio_forward, .stdio_unix => "ping-W\n",
            else => "",
        };
        var ib: [64]u8 = undefined;
        var iw = child.stdin.?.writerStreaming(io, &ib);
        try iw.interface.writeAll(input);
        try iw.interface.flush();
        child.stdin.?.close(io);
        child.stdin = null;
    }

    var outcome: GoShapeOutcome = .{};
    var served = false;
    var fds = [_]std.posix.pollfd{.{ .fd = listener.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    if (try std.posix.poll(&fds, 60_000) == 0) return error.PeerNeverConnected;
    const stream = try listener.accept(io);
    var stream_open = true;
    defer if (stream_open) stream.close(io);
    const rbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(rbuf);
    const wbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(wbuf);
    var sr = stream.reader(io, rbuf);
    var sw = stream.writer(io, wbuf);
    if (ssh.server.accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = &host_keys })) |t_val| {
        var t = t_val;
        defer t.deinit();
        if (ssh.serverconn.newServerConn(&t, gpa, .{ .authorized_key = .{ .ctx = &auth, .checkFn = ChkAuth.check } }, .{})) |conn_val| {
            var conn = conn_val;
            defer conn.deinit();
            served = true;
            goShapeApp(&conn, case, &outcome) catch |e| {
                std.debug.print("goShapeApp ({t}): {t}\n", .{ case, e });
                served = false;
            };
        } else |e| std.debug.print("newServerConn: {t}\n", .{e});
    } else |e| std.debug.print("server handshake: {t}\n", .{e});
    stream.close(io);
    stream_open = false;
    if (target_thread) |th| {
        th.join();
        target_thread = null;
    }

    var out_buf: [4096]u8 = undefined;
    var out_r = child.stdout.?.readerStreaming(io, &out_buf);
    const out = out_r.interface.allocRemaining(gpa, .limited(64 * 1024)) catch try gpa.dupe(u8, "");
    defer gpa.free(out);
    var err_buf: [4096]u8 = undefined;
    var err_r = child.stderr.?.readerStreaming(io, &err_buf);
    const err_text = err_r.interface.allocRemaining(gpa, .limited(64 * 1024)) catch try gpa.dupe(u8, "");
    defer gpa.free(err_text);
    const term = try child.wait(io);
    const code: ?u8 = switch (term) {
        .exited => |c| c,
        else => null,
    };
    const ok = served and switch (case) {
        .exec_stream => code == 3 and outcome.env_seen and outcome.exec_seen and
            std.mem.eql(u8, out, "ABC FROM STDIN\n") and std.mem.find(u8, err_text, "note from the application") != null,
        .stdio_forward => code == 0 and std.mem.eql(u8, out, "ping-W\n"),
        .stdio_refused => code == 255 and std.mem.find(u8, err_text, "no route here") != null,
        .stdio_unix => code == 0 and std.mem.eql(u8, out, "ping-W\n"),
        .remote_forward, .remote_unix => target.err == null and std.mem.eql(u8, target.got[0..target.got_len], "hello-R") and
            std.mem.eql(u8, outcome.back[0..outcome.back_len], "ok-R"),
    };
    if (!ok) std.debug.print("ssh -> our ServerConn ({t}): exit={?d} served={} out={s} back={s} target={s} ({?t})\nssh stderr:\n{s}\n", .{
        case, code, served, out, outcome.back[0..outcome.back_len], target.got[0..target.got_len], target.err, err_text,
    });
    return ok;
}

// ── streamlocal, client role: our `Connection` against the container's sshd ─

/// The Unix-socket peer on the host side of the shared `/w` directory.
const UnixPeer = struct {
    io: std.Io,
    path: []const u8,
    /// `.echo`: listen at `path`, echo one connection to its EOF.
    /// `.connect`: connect to `path` once sshd made it, send "hi-unix",
    /// expect "ok-unix".
    mode: enum { echo, connect },
    got: [64]u8 = undefined,
    got_len: usize = 0,
    err: ?anyerror = null,
    ready: std.atomic.Value(bool) = .init(false),

    fn run(self: *UnixPeer) void {
        self.body() catch |e| {
            self.err = e;
        };
        self.ready.store(true, .release);
    }

    fn body(self: *UnixPeer) !void {
        const ua = try std.Io.net.UnixAddress.init(self.path);
        switch (self.mode) {
            .echo => {
                var l = try ua.listen(self.io, .{});
                defer l.deinit(self.io);
                self.ready.store(true, .release);
                var fds = [_]std.posix.pollfd{.{ .fd = l.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
                if (try std.posix.poll(&fds, 60_000) == 0) return error.PeerNeverConnected;
                const st = try l.accept(self.io);
                defer st.close(self.io);
                var rb: [256]u8 = undefined;
                var wb: [256]u8 = undefined;
                var sr = st.reader(self.io, &rb);
                var sw = st.writer(self.io, &wb);
                const n = try sr.interface.readSliceShort(&self.got);
                self.got_len = n;
                try sw.interface.writeAll(self.got[0..n]);
                try sw.interface.flush();
            },
            .connect => {
                const st = for (0..100) |_| {
                    if (ua.connect(self.io)) |x| break x else |_| {}
                    try self.io.sleep(.fromMilliseconds(100), .awake);
                } else return error.PeerNeverListened;
                defer st.close(self.io);
                var rb: [256]u8 = undefined;
                var wb: [256]u8 = undefined;
                var sr = st.reader(self.io, &rb);
                var sw = st.writer(self.io, &wb);
                try sw.interface.writeAll("hi-unix");
                try sw.interface.flush();
                try sr.interface.readSliceAll(self.got[0..7]);
                self.got_len = 7;
            },
        }
    }
};

/// Our client against `sshd` (hybrid host and user key as `clientCase`):
/// `direct` opens `direct-streamlocal@openssh.com` to a socket we listen on
/// in `/w`; otherwise `streamlocal-forward@openssh.com` makes sshd listen in
/// `/w` and we accept the `forwarded-streamlocal@openssh.com` channel for a
/// connection we make to it.
fn streamlocalClientCase(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, dir: []const u8, direct: bool) !bool {
    const port = try freePort(io);
    var pbuf: [8]u8 = undefined;
    const port_s = try std.mem.print(&pbuf, "{d}", .{port});
    const mount = try mountArg(gpa, dir);
    defer gpa.free(mount);
    const id_raw = try run(gpa, io, env, &.{
        "podman",                    "run",                            "-d",                                    "--network",                           "host",
        "--security-opt",            "label=disable",                  "-v",                                    mount,                                 ossh_image,
        "/opt/openssh/sbin/sshd",    "-D",                             "-e",                                    "-f",                                  "/dev/null",
        "-p",                        port_s,                           "-h",                                    "/w/hk",                               "-o",
        "ListenAddress=127.0.0.1",   "-o",                             "AuthorizedKeysFile=/w/authorized_keys", "-o",                                  "StrictModes=no",
        "-o",                        "HostKeyAlgorithms=" ++ hybrid,   "-o",                                    "PubkeyAcceptedAlgorithms=" ++ hybrid, "-o",
        "PasswordAuthentication=no", "-o",                             "KbdInteractiveAuthentication=no",       "-o",                                  "PidFile=none",
        "-o",                        "AllowStreamLocalForwarding=yes", "-o",                                    "StreamLocalBindUnlink=yes",
    });
    defer gpa.free(id_raw);
    const id = std.mem.trim(u8, id_raw, " \n");
    defer {
        if (run(gpa, io, env, &.{ "podman", "rm", "-f", "-v", "-t", "0", id })) |o| gpa.free(o) else |_| {}
    }
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    const stream = for (0..100) |_| {
        if (addr.connect(io, .{ .mode = .stream })) |st| break st else |_| {}
        try io.sleep(.fromMilliseconds(100), .awake);
    } else return error.PeerNeverListened;
    defer stream.close(io);

    var hk_buf: [2048]u8 = undefined;
    const hk_text = try readFile(gpa, io, dir, "hk.pub");
    defer gpa.free(hk_text);
    var pin: PinnedHybrid = .{ .want = try pubBlob(hk_text, &hk_buf) };
    var key: ssh.server.HostKey = undefined;
    {
        const uk_text = try readFile(gpa, io, dir, "uk");
        defer gpa.free(uk_text);
        try key.fromOpenSSH(uk_text, null);
    }
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
    const rbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(rbuf);
    const wbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(wbuf);
    var sr = stream.reader(io, rbuf);
    var sw = stream.writer(io, wbuf);
    var t = try ssh.transport.connect(&sr.interface, &sw.interface, gpa, .{
        .verifier = .{ .ctx = &pin, .verifyFn = PinnedHybrid.verify },
        .host = "127.0.0.1",
        .port = port,
    });
    defer t.deinit();
    try ssh.authenticate(&t, gpa, "root", &key);
    var conn = try ssh.connection.Connection.init(&t, gpa);
    defer conn.deinit();

    // Relative to the repository, where the tool runs: the whole path is over
    // the 107 octets of a socket address in a worktree.
    const sock = try gpa.print(".zig-cache/{s}/{s}", .{ std.fs.path.basename(dir), if (direct) "cecho.sock" else "cfwd.sock" });
    defer gpa.free(sock);
    var peer: UnixPeer = .{ .io = io, .path = sock, .mode = if (direct) .echo else .connect };
    if (direct) {
        const th = try std.Thread.spawn(.{}, UnixPeer.run, .{&peer});
        defer th.join();
        while (!peer.ready.load(.acquire)) try io.sleep(.fromMilliseconds(10), .awake);
        if (peer.err) |e| {
            std.debug.print("direct-streamlocal: our own listener at {s}: {t}\n", .{ sock, e });
            return false;
        }
        const ch = try conn.openDirectStreamlocal("/w/cecho.sock", .{});
        defer ch.deinit();
        try ch.writeData("unix-ping");
        try ch.sendEof();
        try ch.drain();
        const ok = std.mem.eql(u8, ch.stdout.items, "unix-ping");
        if (!ok) std.debug.print("direct-streamlocal: got {s} (peer {?t})\n", .{ ch.stdout.items, peer.err });
        return ok;
    }
    try conn.requestStreamlocalForward("/w/cfwd.sock");
    const th = try std.Thread.spawn(.{}, UnixPeer.run, .{&peer});
    defer th.join();
    const f = try conn.acceptForwarded();
    defer f.session.deinit();
    while (f.session.stdout.items.len < 7) _ = try f.session.pumpOnce();
    try f.session.writeData("ok-unix");
    try f.session.sendEof();
    try f.session.drain();
    const ok = std.mem.eql(u8, f.session.stdout.items, "hi-unix") and std.mem.eql(u8, f.origin.socketPath(), "/w/cfwd.sock");
    if (!ok) std.debug.print("forwarded-streamlocal: got {s} path {s} (peer {?t})\n", .{ f.session.stdout.items, f.origin.socketPath(), peer.err });
    return ok;
}

/// A host key pinned by its exact blob, whatever its type.
const PinnedBlob = struct {
    want: []const u8,

    fn verify(ctx: *anyopaque, info: ssh.transport.HostKeyInfo) ssh.transport.HostKeyVerdict {
        const self: *PinnedBlob = @ptrCast(@alignCast(ctx));
        if (!std.mem.eql(u8, info.key_blob, self.want)) return .{ .reject = .key_mismatch };
        return .accept;
    }
};

/// Our client against an `sshd` that allows only the legacy triple `l` and
/// an RSA host key as `ssh-rsa` (SHA-1). `opt_in` = false: our client keeps
/// its defaults and must find nothing in common (the opt-in is explicit).
fn legacyClientCase(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, dir: []const u8, l: Legacy, opt_in: bool) !bool {
    const port = try freePort(io);
    var pbuf: [8]u8 = undefined;
    const port_s = try std.mem.print(&pbuf, "{d}", .{port});
    const mount = try mountArg(gpa, dir);
    defer gpa.free(mount);
    const kex_o = try gpa.print("KexAlgorithms={s}", .{l.kex});
    defer gpa.free(kex_o);
    const c_o = try gpa.print("Ciphers={s}", .{l.cipher});
    defer gpa.free(c_o);
    const m_o = try gpa.print("MACs={s}", .{l.mac});
    defer gpa.free(m_o);
    const id_raw = try run(gpa, io, env, &.{
        "podman",                    "run",                       "-d",                                    "--network",                           "host",
        "--security-opt",            "label=disable",             "-v",                                    mount,                                 ossh_image,
        "/opt/openssh/sbin/sshd",    "-D",                        "-e",                                    "-f",                                  "/dev/null",
        "-p",                        port_s,                      "-h",                                    "/w/rk",                               "-o",
        "ListenAddress=127.0.0.1",   "-o",                        "AuthorizedKeysFile=/w/authorized_keys", "-o",                                  "StrictModes=no",
        "-o",                        "HostKeyAlgorithms=ssh-rsa", "-o",                                    "PubkeyAcceptedAlgorithms=" ++ hybrid, "-o",
        "PasswordAuthentication=no", "-o",                        "KbdInteractiveAuthentication=no",       "-o",                                  "PidFile=none",
        "-o",                        kex_o,                       "-o",                                    c_o,                                   "-o",
        m_o,
    });
    defer gpa.free(id_raw);
    const id = std.mem.trim(u8, id_raw, " \n");
    defer {
        if (run(gpa, io, env, &.{ "podman", "rm", "-f", "-v", "-t", "0", id })) |o| gpa.free(o) else |_| {}
    }
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    const stream = for (0..100) |_| {
        if (addr.connect(io, .{ .mode = .stream })) |st| break st else |_| {}
        try io.sleep(.fromMilliseconds(100), .awake);
    } else return error.PeerNeverListened;
    defer stream.close(io);

    var rk_buf: [2048]u8 = undefined;
    const rk_text = try readFile(gpa, io, dir, "rk.pub");
    defer gpa.free(rk_text);
    var pin: PinnedBlob = .{ .want = try pubBlobOf("ssh-rsa", rk_text, &rk_buf) };
    var key: ssh.server.HostKey = undefined;
    {
        const uk_text = try readFile(gpa, io, dir, "uk");
        defer gpa.free(uk_text);
        try key.fromOpenSSH(uk_text, null);
    }
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
    const rbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(rbuf);
    const wbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(wbuf);
    var sr = stream.reader(io, rbuf);
    var sw = stream.writer(io, wbuf);
    var t = ssh.transport.Transport.init(&sr.interface, &sw.interface);
    const lk = [1][]const u8{l.kex};
    const lc = [1][]const u8{l.cipher};
    const lm = [1][]const u8{l.mac};
    if (opt_in) t.algorithms = .{ .kex = &lk, .ciphers = &lc, .macs = &lm, .host_keys = &.{"ssh-rsa"} };
    const policy: ssh.transport.HostKeyPolicy = .{ .verifier = .{ .ctx = &pin, .verifyFn = PinnedBlob.verify }, .host = "127.0.0.1", .port = port };
    t.clientHandshake(gpa, policy) catch |e| {
        t.deinit();
        if (!opt_in and e == error.UnsupportedAlgorithm) return true;
        std.debug.print("legacy client {s}/{s}/{s} opt_in={}: handshake {t}\n", .{ l.kex, l.cipher, l.mac, opt_in, e });
        return false;
    };
    defer t.deinit();
    if (!opt_in) {
        std.debug.print("legacy client without opt-in: negotiated {s}\n", .{t.negotiated.?.kex});
        return false;
    }
    const n = t.negotiated.?;
    if (!std.mem.eql(u8, n.kex, l.kex) or !std.mem.eql(u8, n.cipher_s2c, l.cipher) or
        !std.mem.eql(u8, n.mac_c2s.?, l.mac) or !std.mem.eql(u8, n.host_key, "ssh-rsa")) return false;
    try ssh.authenticate(&t, gpa, "root", &key);
    const res = try ssh.exec(&t, gpa, "echo legacy-ok", .{});
    defer gpa.free(res.stdout);
    defer gpa.free(res.stderr);
    const ok = std.mem.eql(u8, res.stdout, "legacy-ok\n");
    if (!ok) std.debug.print("legacy client exec: out={s} err={s}\n", .{ res.stdout, res.stderr });
    return ok;
}

/// OpenSSH's `ssh` told to use only the legacy triple `l` against our
/// server, which allows exactly that triple.
fn legacyServerCase(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, dir: []const u8, l: Legacy) !bool {
    var host_keys = [1]ssh.server.HostKey{.{ .mldsa44_ed25519 = try .fromSeed(&@as([64]u8, @splat(0x4a))) }};
    defer std.crypto.secureZero(u8, std.mem.asBytes(&host_keys));
    const port = try freePort(io);
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    var listener = try addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);

    var uk_buf: [2048]u8 = undefined;
    const uk_text = try readFile(gpa, io, dir, "uk.pub");
    defer gpa.free(uk_text);
    var side: ServerSide = .{ .authorized = try pubBlob(uk_text, &uk_buf) };

    var pbuf: [8]u8 = undefined;
    const port_s = try std.mem.print(&pbuf, "{d}", .{port});
    const mount = try mountArg(gpa, dir);
    defer gpa.free(mount);
    const kex_o = try gpa.print("KexAlgorithms={s}", .{l.kex});
    defer gpa.free(kex_o);
    const c_o = try gpa.print("Ciphers={s}", .{l.cipher});
    defer gpa.free(c_o);
    const m_o = try gpa.print("MACs={s}", .{l.mac});
    defer gpa.free(m_o);
    var child = try std.process.spawn(io, .{
        .argv = &.{
            "podman",                       "run",               "--rm",                                "--network",          "host",
            "--security-opt",               "label=disable",     "-v",                                  mount,                ossh_image,
            "ssh",                          "-F",                "/dev/null",                           "-p",                 port_s,
            "-i",                           "/w/uk",             "-o",                                  "IdentitiesOnly=yes", "-o",
            "UserKnownHostsFile=/dev/null", "-o",                "StrictHostKeyChecking=no",            "-o",                 kex_o,
            "-o",                           c_o,                 "-o",                                  m_o,                  "-o",
            "HostKeyAlgorithms=" ++ hybrid, "-o",                "PubkeyAcceptedAlgorithms=" ++ hybrid, "-o",                 "BatchMode=yes",
            "-o",                           "ConnectTimeout=20", "alice@127.0.0.1",                     "hello-from-openssh",
        },
        .environ_map = env,
        .stdout = .pipe,
        .stderr = .pipe,
    });
    defer child.kill(io);

    var fds = [_]std.posix.pollfd{.{ .fd = listener.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    if (try std.posix.poll(&fds, 60_000) == 0) return error.PeerNeverConnected;
    const stream = try listener.accept(io);
    var stream_open = true;
    defer if (stream_open) stream.close(io);
    const rbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(rbuf);
    const wbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(wbuf);
    var sr = stream.reader(io, rbuf);
    var sw = stream.writer(io, wbuf);

    const lk = [1][]const u8{l.kex};
    const lc = [1][]const u8{l.cipher};
    const lm = [1][]const u8{l.mac};
    var served = false;
    var negotiated_ok = false;
    if (ssh.server.accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = &host_keys, .algorithms = .{ .kex = &lk, .ciphers = &lc, .macs = &lm } })) |t_val| {
        var t = t_val;
        defer t.deinit();
        const n = t.negotiated.?;
        negotiated_ok = std.mem.eql(u8, n.kex, l.kex) and std.mem.eql(u8, n.cipher_c2s, l.cipher) and std.mem.eql(u8, n.mac_s2c.?, l.mac);
        if (ssh.userauth.serveUserauth(&t, gpa, .{ .authorized_key = .{ .ctx = &side, .checkFn = ServerSide.check } })) |auth| {
            ssh.connection.serveSession(&t, gpa, .fromAuth(&auth, .{ .exec = echo_handler, .stdin_mode = .ignore })) catch |e|
                std.debug.print("serveSession: {t}\n", .{e});
            served = true;
        } else |e| std.debug.print("serveUserauth: {t}\n", .{e});
    } else |e| std.debug.print("legacy server handshake: {t}\n", .{e});
    stream.close(io);
    stream_open = false;

    var out_buf: [4096]u8 = undefined;
    var out_r = child.stdout.?.readerStreaming(io, &out_buf);
    const out = out_r.interface.allocRemaining(gpa, .limited(64 * 1024)) catch try gpa.dupe(u8, "");
    defer gpa.free(out);
    var err_buf: [4096]u8 = undefined;
    var err_r = child.stderr.?.readerStreaming(io, &err_buf);
    const err_text = err_r.interface.allocRemaining(gpa, .limited(64 * 1024)) catch try gpa.dupe(u8, "");
    defer gpa.free(err_text);
    const term = try child.wait(io);
    const code: ?u8 = switch (term) {
        .exited => |c| c,
        else => null,
    };
    const ok = served and negotiated_ok and code == 0 and std.mem.eql(u8, out, "served cmd=hello-from-openssh\n");
    if (!ok) std.debug.print("ssh legacy {s}/{s}/{s} -> our server: exit={?d} negotiated={} out={s}\nssh stderr:\n{s}\n", .{ l.kex, l.cipher, l.mac, code, negotiated_ok, out, err_text });
    return ok;
}

fn opensshLane(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) !u8 {
    try ensureImage(gpa, io, env);
    const dir = try makeWorkDir(gpa, io);
    defer gpa.free(dir);
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};

    const gen = try inContainer(gpa, io, env, dir,
        \\ssh-keygen -q -t mldsa44-ed25519 -N '' -C interop-hk -f /w/hk &&
        \\ssh-keygen -q -t mldsa44-ed25519 -N '' -C interop-uk -f /w/uk &&
        \\cp /w/uk.pub /w/authorized_keys &&
        \\ssh-keygen -q -t ed25519 -N '' -C interop-chk -f /w/chk &&
        \\ssh-keygen -q -t rsa -b 2048 -N '' -C interop-rk -f /w/rk &&
        \\ssh-keygen -q -t ed25519 -N '' -C interop-ca -f /w/ca &&
        \\ssh-keygen -q -s /w/ca -I interop-hk -h -n 127.0.0.1 /w/hk.pub &&
        \\ssh-keygen -q -s /w/ca -I interop-uk -n root,alice -O force-command=cert-forced /w/uk.pub
    );
    defer gpa.free(gen.stdout);
    defer gpa.free(gen.stderr);
    if (gen.code != 0) {
        std.debug.print("ssh-keygen in the container failed: {s}\n", .{gen.stderr});
        return 1;
    }

    const dir87 = try makeWorkDir(gpa, io);
    defer gpa.free(dir87);
    defer std.Io.Dir.cwd().deleteTree(io, dir87) catch {};
    const gen87 = try inContainer(gpa, io, env, dir87,
        \\ssh-keygen -q -t mldsa87-p384 -N '' -C interop-hk -f /w/hk &&
        \\ssh-keygen -q -t mldsa87-p384 -N '' -C interop-uk -f /w/uk &&
        \\cp /w/uk.pub /w/authorized_keys &&
        \\ssh-keygen -q -t ed25519 -N '' -C interop-chk -f /w/chk &&
        \\ssh-keygen -q -t mldsa87-p384 -N '' -C interop-ca -f /w/ca &&
        \\ssh-keygen -q -s /w/ca -I interop-hk -h -n 127.0.0.1 /w/hk.pub &&
        \\ssh-keygen -q -s /w/ca -I interop-uk -n root,alice -O force-command=cert-forced /w/uk.pub
    );
    defer gpa.free(gen87.stdout);
    defer gpa.free(gen87.stderr);
    if (gen87.code != 0) {
        std.debug.print("ssh-keygen (mldsa87-p384) in the container failed: {s}\n", .{gen87.stderr});
        return 1;
    }

    var bad: u32 = 0;
    const cases = [_]struct { what: []const u8, ok: bool }{
        .{ .what = "mldsa87-p384: our client -> sshd (host key + user key)", .ok = try clientCase(.mldsa87, gpa, io, env, dir87, true) },
        .{ .what = "mldsa87-p384: our client -> sshd with an unauthorized key (refused)", .ok = try clientCase(.mldsa87, gpa, io, env, dir87, false) },
        .{ .what = "mldsa87-p384: ssh -> our server (host key + user key)", .ok = try serverCase(.mldsa87, gpa, io, env, dir87, true) },
        .{ .what = "mldsa87-p384: ssh -> our server, known_hosts pins another key (refused)", .ok = try serverCase(.mldsa87, gpa, io, env, dir87, false) },
        .{ .what = "mldsa87-p384: our client -> sshd, host and user certificate under a mldsa87-p384 CA", .ok = try certClientCase(.mldsa87, gpa, io, env, dir87, true) },
        .{ .what = "mldsa87-p384: our client -> sshd, host certificate under an untrusted CA (refused)", .ok = try certClientCase(.mldsa87, gpa, io, env, dir87, false) },
        .{ .what = "mldsa87-p384: ssh -> our server, host and user certificate under a mldsa87-p384 CA", .ok = try certServerCase(.mldsa87, gpa, io, env, dir87) },
        .{ .what = "our client -> sshd (hybrid host key + hybrid user key)", .ok = try clientCase(.mldsa44, gpa, io, env, dir, true) },
        .{ .what = "our client -> sshd with an unauthorized hybrid key (refused)", .ok = try clientCase(.mldsa44, gpa, io, env, dir, false) },
        .{ .what = "ssh -> our server (hybrid host key + hybrid user key)", .ok = try serverCase(.mldsa44, gpa, io, env, dir, true) },
        .{ .what = "ssh -> our server, known_hosts pins another hybrid key (refused)", .ok = try serverCase(.mldsa44, gpa, io, env, dir, false) },
        .{ .what = "our client -> sshd, hostbased (.shosts + known_hosts)", .ok = try hostbasedClientCase(gpa, io, env, dir, true) },
        .{ .what = "our client -> sshd, hostbased with a host key sshd does not list (refused)", .ok = try hostbasedClientCase(gpa, io, env, dir, false) },
        .{ .what = "ssh (ssh-keysign) -> our server, hostbased", .ok = try hostbasedServerCase(gpa, io, env, dir, true) },
        .{ .what = "ssh (ssh-keysign) -> our server told another host key (refused)", .ok = try hostbasedServerCase(gpa, io, env, dir, false) },
        .{ .what = "our client -> sshd, hybrid host certificate + hybrid user certificate", .ok = try certClientCase(.mldsa44, gpa, io, env, dir, true) },
        .{ .what = "our client -> sshd, host certificate under an untrusted CA (refused)", .ok = try certClientCase(.mldsa44, gpa, io, env, dir, false) },
        .{ .what = "ssh -> our server, hybrid host certificate (@cert-authority) + hybrid user certificate", .ok = try certServerCase(.mldsa44, gpa, io, env, dir) },
        .{ .what = "ssh -> ServerConn: SetEnv + exec, stdin streamed, stdout/stderr, exit status 3", .ok = try goShapeCase(gpa, io, env, dir, .exec_stream) },
        .{ .what = "ssh -W 127.0.0.1:7 -> ServerConn: direct-tcpip accepted, echoed", .ok = try goShapeCase(gpa, io, env, dir, .stdio_forward) },
        .{ .what = "ssh -W -> ServerConn: direct-tcpip rejected with a reason (refused)", .ok = try goShapeCase(gpa, io, env, dir, .stdio_refused) },
        .{ .what = "ssh -R 0:... -> ServerConn: tcpip-forward granted, forwarded-tcpip opened back", .ok = try goShapeCase(gpa, io, env, dir, .remote_forward) },
        .{ .what = "ssh -W /w/echo.sock -> ServerConn: direct-streamlocal accepted, echoed", .ok = try goShapeCase(gpa, io, env, dir, .stdio_unix) },
        .{ .what = "ssh -R /w/srv.sock:... -> ServerConn: streamlocal-forward granted, forwarded-streamlocal opened back", .ok = try goShapeCase(gpa, io, env, dir, .remote_unix) },
        .{ .what = "our client -> sshd: direct-streamlocal to a socket in /w", .ok = try streamlocalClientCase(gpa, io, env, dir, true) },
        .{ .what = "our client -> sshd: streamlocal-forward, forwarded-streamlocal accepted", .ok = try streamlocalClientCase(gpa, io, env, dir, false) },
        .{ .what = "our client -> sshd: group1-sha1 + 3des-cbc + hmac-sha1-96 + ssh-rsa (opt-in)", .ok = try legacyClientCase(gpa, io, env, dir, .{ .kex = "diffie-hellman-group1-sha1", .cipher = "3des-cbc", .mac = "hmac-sha1-96" }, true) },
        .{ .what = "our client -> sshd: group14-sha1 + aes128-cbc + hmac-sha1 + ssh-rsa (opt-in)", .ok = try legacyClientCase(gpa, io, env, dir, .{ .kex = "diffie-hellman-group14-sha1", .cipher = "aes128-cbc", .mac = "hmac-sha1" }, true) },
        .{ .what = "our client -> sshd: gex-sha1 + aes256-cbc + hmac-sha1 + ssh-rsa (opt-in)", .ok = try legacyClientCase(gpa, io, env, dir, .{ .kex = "diffie-hellman-group-exchange-sha1", .cipher = "aes256-cbc", .mac = "hmac-sha1" }, true) },
        .{ .what = "our client (defaults) -> legacy-only sshd: nothing in common (refused)", .ok = try legacyClientCase(gpa, io, env, dir, .{ .kex = "diffie-hellman-group14-sha1", .cipher = "aes192-cbc", .mac = "hmac-sha1" }, false) },
        .{ .what = "ssh group1-sha1 + 3des-cbc + hmac-sha1 -> our server (opt-in)", .ok = try legacyServerCase(gpa, io, env, dir, .{ .kex = "diffie-hellman-group1-sha1", .cipher = "3des-cbc", .mac = "hmac-sha1" }) },
        .{ .what = "ssh gex-sha1 + aes192-cbc + hmac-sha1-96 -> our server (opt-in)", .ok = try legacyServerCase(gpa, io, env, dir, .{ .kex = "diffie-hellman-group-exchange-sha1", .cipher = "aes192-cbc", .mac = "hmac-sha1-96" }) },
        .{ .what = "ssh group14-sha1 + aes256-cbc + hmac-sha1 -> our server (opt-in)", .ok = try legacyServerCase(gpa, io, env, dir, .{ .kex = "diffie-hellman-group14-sha1", .cipher = "aes256-cbc", .mac = "hmac-sha1" }) },
    };
    for (cases) |c| {
        std.debug.print("{s}: {s}\n", .{ if (c.ok) "ok  " else "FAIL", c.what });
        if (!c.ok) bad += 1;
    }
    std.debug.print("the ML-DSA hybrids + hostbased + certificates vs {s} (portable be00e0e67): {d} of {d} cases disagreed\n", .{ ossh_version, bad, cases.len });
    return if (bad == 0) 0 else 1;
}

/// `--capture`: the fixtures in `src/hostkey_vectors.zig`, made by the
/// pinned `ssh-keygen` and printed as Zig source.
fn capture(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) !void {
    const dir = try makeWorkDir(gpa, io);
    defer gpa.free(dir);
    defer std.Io.Dir.cwd().deleteTree(io, dir) catch {};
    const r = try inContainer(gpa, io, env, dir,
        \\set -e
        \\ssh-keygen -q -t mldsa44-ed25519 -N '' -C zig-ssh-kat -f /w/k
        \\cp /w/k /w/ke && ssh-keygen -q -p -N 'correct horse battery staple' -f /w/ke
        \\printf 'zig-libs ssh-mldsa44-ed25519 known-answer message\n' > /w/msg
        \\ssh-keygen -q -Y sign -f /w/k -n zig-ssh-kat /w/msg
        \\ssh-keygen -q -t mldsa87-p384 -N '' -C zig-ssh-kat -f /w/k87
        \\cp /w/k87 /w/ke87 && ssh-keygen -q -p -N 'correct horse battery staple' -f /w/ke87
        \\printf 'zig-libs ssh-mldsa87-p384 known-answer message\n' > /w/msg87
        \\ssh-keygen -q -Y sign -f /w/k87 -n zig-ssh-kat /w/msg87
    );
    defer gpa.free(r.stdout);
    defer gpa.free(r.stderr);
    if (r.code != 0) {
        std.debug.print("capture failed: {s}\n", .{r.stderr});
        return error.CaptureFailed;
    }
    var buf: [16 * 1024]u8 = undefined;
    var stdout_w = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout_w.interface;
    const files = [_]struct { file: []const u8, name: []const u8 }{
        .{ .file = "k", .name = "mldsa44_ed25519_key" },
        .{ .file = "k.pub", .name = "mldsa44_ed25519_pub_line" },
        .{ .file = "ke", .name = "mldsa44_ed25519_enc_key" },
        .{ .file = "msg", .name = "mldsa44_ed25519_sshsig_msg" },
        .{ .file = "msg.sig", .name = "mldsa44_ed25519_sshsig" },
        .{ .file = "k87", .name = "mldsa87_p384_key" },
        .{ .file = "k87.pub", .name = "mldsa87_p384_pub_line" },
        .{ .file = "ke87", .name = "mldsa87_p384_enc_key" },
        .{ .file = "msg87", .name = "mldsa87_p384_sshsig_msg" },
        .{ .file = "msg87.sig", .name = "mldsa87_p384_sshsig" },
    };
    for (files) |f| {
        const text = try readFile(gpa, io, dir, f.file);
        defer gpa.free(text);
        try w.print("pub const {s} =\n", .{f.name});
        var lines = std.mem.splitScalar(u8, std.mem.trimEnd(u8, text, "\n"), '\n');
        while (lines.next()) |line| try w.print("    \\\\{s}\n", .{line});
        try w.writeAll("    ++ \"\\n\";\n");
    }
    try w.flush();
}
