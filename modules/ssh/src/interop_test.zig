// SPDX-License-Identifier: MIT

//! Live interop against real OpenSSH (test-only; `root.zig` pulls it in from
//! its `test` block). Two fixtures:
//!
//!   - `Sshd`: a real `sshd` on a loopback port, our whole client stack
//!     connected and authenticated to it;
//!   - `SshClient`: a real `ssh` client dialling our server, with our server
//!     handshake done and userauth (ours) left to the test.
//!
//! Every test skips (`error.SkipZigTest`) when OpenSSH is not installed or
//! the spawned `sshd` never listens, the same convention as the module's
//! older live tests in `server.zig`/`connection.zig`. A run that reports no
//! skips is the one that proves interop.

const std = @import("std");
const transport = @import("transport.zig");
const messages = @import("messages.zig");
const server = @import("server.zig");
const userauth = @import("userauth.zig");
const connection = @import("connection.zig");

const Ed25519 = std.crypto.sign.Ed25519;

fn fillRandom(buf: []u8) void {
    var off: usize = 0;
    while (off < buf.len) {
        const rc = std.os.linux.getrandom(buf.ptr + off, buf.len - off, 0);
        const signed: isize = @bitCast(rc);
        if (signed < 0) @panic("getrandom failed");
        off += @intCast(signed);
    }
}

/// `sshd` not running as root can only authenticate the user it runs as.
fn currentUser() ?[]const u8 {
    const v = std.process.Environ.getPosix(std.testing.environ, "USER") orelse
        std.process.Environ.getPosix(std.testing.environ, "LOGNAME") orelse return null;
    if (v.len == 0 or v.len > 64) return null;
    return v;
}

fn writeFile(io: std.Io, path: []const u8, contents: []const u8) !void {
    var f = try std.Io.Dir.cwd().createFile(io, path, .{});
    defer f.close(io);
    var buf: [4096]u8 = undefined;
    var fw = f.writer(io, &buf);
    try fw.interface.writeAll(contents);
    try fw.interface.flush();
}

/// `key_type` is an `ssh-keygen -t` name, or `ecdsa384` / `ecdsa521` for
/// `-t ecdsa -b 384` / `-b 521`.
fn keygen(io: std.Io, key_type: []const u8, path: []const u8) !void {
    const p384 = std.mem.eql(u8, key_type, "ecdsa384");
    const p521 = std.mem.eql(u8, key_type, "ecdsa521");
    var child = std.process.spawn(io, .{
        .argv = if (p384)
            &.{ "ssh-keygen", "-q", "-t", "ecdsa", "-b", "384", "-N", "", "-C", "zig-ssh-interop", "-f", path }
        else if (p521)
            &.{ "ssh-keygen", "-q", "-t", "ecdsa", "-b", "521", "-N", "", "-C", "zig-ssh-interop", "-f", path }
        else
            &.{ "ssh-keygen", "-q", "-t", key_type, "-N", "", "-C", "zig-ssh-interop", "-f", path },
        .stdout = .ignore,
        .stderr = .ignore,
    }) catch return error.SkipZigTest;
    switch (child.wait(io) catch return error.SkipZigTest) {
        .exited => |c| if (c != 0) return error.SkipZigTest,
        else => return error.SkipZigTest,
    }
}

fn makeWorkDir(gpa: std.mem.Allocator, io: std.Io, tag: []const u8) ![]u8 {
    var rnd: [8]u8 = undefined;
    fillRandom(&rnd);
    const hex = std.fmt.bytesToHex(&rnd, .lower);
    const dir_path = try gpa.print("/tmp/zig_ssh_{s}_{s}", .{ tag, &hex });
    errdefer gpa.free(dir_path);
    var d = std.Io.Dir.cwd().createDirPathOpen(io, dir_path, .{}) catch return error.SkipZigTest;
    d.close(io);
    return dir_path;
}

const accept_any_host_key: transport.HostKeyPolicy = .{ .verifier = .{ .verifyFn = struct {
    fn f(_: *anyopaque, _: transport.HostKeyInfo) transport.HostKeyVerdict {
        return .accept;
    }
}.f }, .host = "127.0.0.1" };

// ── fixture: our client → a real sshd ──────────────────────────────────────

pub const SshdOptions = struct {
    /// Extra `-o` settings for `sshd`, e.g. `"RekeyLimit=32K"`.
    extra: []const []const u8 = &.{},
    client_key_type: []const u8 = "ed25519",
    /// sshd's host key, in `keygen`'s naming.
    host_key_type: []const u8 = "ed25519",
    /// Authenticate before returning (publickey, the fixture's own key).
    authenticate: bool = true,
    /// `Transport.offer_strict_kex` for our client.
    strict: bool = true,
    /// A second authorized client key (`Sshd.client_key2`), for
    /// `AuthenticationMethods=publickey,publickey`.
    second_key: bool = false,
    /// `PasswordAuthentication=yes` (the base options say no; `sshd` keeps
    /// the first value it reads, so an `extra` entry could not turn it on).
    password_auth: bool = false,
    /// `Transport.keep_session_bind` for our client.
    session_bind: bool = false,
};

/// A real `sshd` on a random loopback port and our client connected to it.
/// Heap-allocated: `t` borrows the stream buffers inside.
pub const Sshd = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    dir_path: []u8,
    child: std.process.Child,
    stream: std.Io.net.Stream,
    rbuf: [64 * 1024]u8 = undefined,
    wbuf: [64 * 1024]u8 = undefined,
    sr: std.Io.net.Stream.Reader = undefined,
    sw: std.Io.net.Stream.Writer = undefined,
    t: transport.Transport = undefined,
    user: []const u8,
    client_key: userauth.AuthKey,
    client_key2: userauth.AuthKey = undefined,

    pub fn start(gpa: std.mem.Allocator, io: std.Io, opts: SshdOptions) !*Sshd {
        const cwd = std.Io.Dir.cwd();
        const sshd_path = "/usr/sbin/sshd";
        cwd.access(io, sshd_path, .{}) catch return error.SkipZigTest;
        const user = currentUser() orelse return error.SkipZigTest;

        const dir_path = try makeWorkDir(gpa, io, "sshd");
        errdefer {
            cwd.deleteTree(io, dir_path) catch {};
            gpa.free(dir_path);
        }
        const hk_path = try gpa.print("{s}/hk", .{dir_path});
        defer gpa.free(hk_path);
        const ck_path = try gpa.print("{s}/ck", .{dir_path});
        defer gpa.free(ck_path);
        try keygen(io, opts.host_key_type, hk_path);
        try keygen(io, opts.client_key_type, ck_path);

        const ck_pub_path = try gpa.print("{s}.pub", .{ck_path});
        defer gpa.free(ck_pub_path);
        const ck_pub = cwd.readFileAlloc(io, ck_pub_path, gpa, .limited(4096)) catch return error.SkipZigTest;
        defer gpa.free(ck_pub);
        const ak_path = try gpa.print("{s}/authorized_keys", .{dir_path});
        defer gpa.free(ak_path);
        var client_key2: userauth.AuthKey = undefined;
        if (opts.second_key) {
            const ck2_path = try gpa.print("{s}/ck2", .{dir_path});
            defer gpa.free(ck2_path);
            try keygen(io, opts.client_key_type, ck2_path);
            const ck2_pub_path = try gpa.print("{s}.pub", .{ck2_path});
            defer gpa.free(ck2_pub_path);
            const ck2_pub = cwd.readFileAlloc(io, ck2_pub_path, gpa, .limited(4096)) catch return error.SkipZigTest;
            defer gpa.free(ck2_pub);
            const both = try gpa.print("{s}{s}", .{ ck_pub, ck2_pub });
            defer gpa.free(both);
            writeFile(io, ak_path, both) catch return error.SkipZigTest;
            const ck2_text = cwd.readFileAlloc(io, ck2_path, gpa, .limited(16384)) catch return error.SkipZigTest;
            defer gpa.free(ck2_text);
            userauth.AuthKey.fromOpenSSH(&client_key2, ck2_text, null) catch return error.SkipZigTest;
        } else {
            writeFile(io, ak_path, ck_pub) catch return error.SkipZigTest;
        }

        const ck_text = cwd.readFileAlloc(io, ck_path, gpa, .limited(16384)) catch return error.SkipZigTest;
        defer gpa.free(ck_text);
        var client_key: userauth.AuthKey = undefined;
        userauth.AuthKey.fromOpenSSH(&client_key, ck_text, null) catch return error.SkipZigTest;

        var portbuf: [2]u8 = undefined;
        fillRandom(&portbuf);
        const port: u16 = 20000 + (std.mem.readInt(u16, &portbuf, .big) % 20000);

        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(gpa);
        var owned: std.ArrayList([]u8) = .empty;
        defer {
            for (owned.items) |o| gpa.free(o);
            owned.deinit(gpa);
        }
        const port_opt = try gpa.print("Port={d}", .{port});
        try owned.append(gpa, port_opt);
        const ak_opt = try gpa.print("AuthorizedKeysFile={s}", .{ak_path});
        try owned.append(gpa, ak_opt);
        const log_path = try gpa.print("{s}/sshd.log", .{dir_path});
        try owned.append(gpa, log_path);
        // setpriv: the test sshd gets SIGKILL when this process dies, even by
        // SIGKILL (a mutation run's timeout), so it is never left orphaned.
        try argv.appendSlice(gpa, &.{ "/usr/bin/setpriv", "--pdeathsig", "KILL", "--", sshd_path, "-D", "-E", log_path, "-f", "/dev/null", "-h", hk_path });
        const base = [_][]const u8{
            port_opt,                          "ListenAddress=127.0.0.1",
            "UsePAM=no",                       "StrictModes=no",
            "PidFile=none",                    "LogLevel=VERBOSE",
            "PubkeyAuthentication=yes",        if (opts.password_auth) "PasswordAuthentication=yes" else "PasswordAuthentication=no",
            "KbdInteractiveAuthentication=no", ak_opt,
        };
        for (base) |o| try argv.appendSlice(gpa, &.{ "-o", o });
        for (opts.extra) |o| try argv.appendSlice(gpa, &.{ "-o", o });

        var child = std.process.spawn(io, .{
            .argv = argv.items,
            .stdout = .ignore,
            .stderr = .ignore,
        }) catch return error.SkipZigTest;
        errdefer child.kill(io);

        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
        const stream: std.Io.net.Stream = blk: {
            var tries: usize = 0;
            while (tries < 60) : (tries += 1) {
                if (addr.connect(io, .{ .mode = .stream })) |s| break :blk s else |_| {}
                var ts = std.os.linux.timespec{ .sec = 0, .nsec = 50 * std.time.ns_per_ms };
                _ = std.os.linux.nanosleep(&ts, null);
            }
            return error.SkipZigTest; // sshd never came up here
        };

        const self = try gpa.create(Sshd);
        self.* = .{
            .gpa = gpa,
            .io = io,
            .dir_path = dir_path,
            .child = child,
            .stream = stream,
            .user = user,
            .client_key = client_key,
            .client_key2 = client_key2,
        };
        errdefer {
            self.stream.close(io);
            gpa.destroy(self);
        }
        self.sr = self.stream.reader(io, &self.rbuf);
        self.sw = self.stream.writer(io, &self.wbuf);
        self.t = transport.Transport.init(&self.sr.interface, &self.sw.interface);
        self.t.offer_strict_kex = opts.strict;
        self.t.keep_session_bind = opts.session_bind;
        errdefer self.t.deinit();
        try self.t.clientHandshake(gpa, accept_any_host_key);
        if (opts.authenticate) try userauth.authenticate(&self.t, gpa, user, &client_key);
        return self;
    }

    /// The tail of `sshd`'s own log — for a failure message only (a passing
    /// test must write nothing to stderr).
    pub fn dumpLog(self: *Sshd) void {
        const p = self.gpa.print("{s}/sshd.log", .{self.dir_path}) catch return;
        defer self.gpa.free(p);
        const text = std.Io.Dir.cwd().readFileAlloc(self.io, p, self.gpa, .limited(1 << 20)) catch return;
        defer self.gpa.free(text);
        const tail = text[text.len -| 4000..];
        std.debug.print("--- sshd log tail ---\n{s}\n---\n", .{tail});
    }

    pub fn deinit(self: *Sshd) void {
        const gpa = self.gpa;
        const io = self.io;
        self.t.deinit();
        self.stream.close(io);
        self.child.kill(io);
        std.Io.Dir.cwd().deleteTree(io, self.dir_path) catch {};
        gpa.free(self.dir_path);
        gpa.destroy(self);
    }
};

// ── fixture: a real ssh client → our server ────────────────────────────────

pub const SshClientOptions = struct {
    user_key_type: []const u8 = "ed25519",
    /// Extra `ssh` arguments, spliced into the command line verbatim.
    ssh_args: []const u8 = "",
    /// What follows `alice@127.0.0.1` (the remote command, if any).
    remote: []const u8 = "'uname -a'",
    /// Shell redirection for the client's stdin (default `/dev/null`).
    stdin_from: []const u8 = "/dev/null",
    /// A whole shell script instead of the single `ssh` call: `$SSH` is the
    /// client with every option above (no host), `$H` the `user@host`
    /// argument, `$OUT` the output file (its last line must be a status).
    script: ?[]const u8 = null,
    /// Authenticate with keyboard-interactive instead of the key: the client
    /// answers each prompt by running this shell script (`$1` = the prompt)
    /// through `SSH_ASKPASS_REQUIRE=force`.
    askpass_script: ?[]const u8 = null,
    /// The client's `-o` authentication options instead of the defaults
    /// (publickey only, or keyboard-interactive only with `askpass_script`).
    auth_options: ?[]const u8 = null,
    /// OpenSSH certificates both ways: `ssh-keygen` makes a CA, certifies the
    /// client key for principal `alice` (with `force-command=cert-forced`),
    /// and our server presents a host certificate `certs.sign` made under the
    /// same CA; `ssh` checks it against a `@cert-authority` known_hosts line
    /// with `StrictHostKeyChecking=yes`. The CA blob is `ca_blob[0..ca_len]`.
    cert: bool = false,
};

/// A real `ssh` dialling our server; `start` returns after OUR server
/// handshake, with userauth and everything after it left to the test.
pub const SshClient = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    dir_path: []u8,
    out_path: []u8,
    child: std.process.Child,
    listener: std.Io.net.Server,
    stream: std.Io.net.Stream,
    stream_open: bool = true,
    rbuf: [64 * 1024]u8 = undefined,
    wbuf: [64 * 1024]u8 = undefined,
    sr: std.Io.net.Stream.Reader = undefined,
    sw: std.Io.net.Stream.Writer = undefined,
    t: transport.Transport = undefined,
    host_keys: [1]server.HostKey,
    authorized_blob: [1024]u8 = undefined,
    authorized_len: usize = 0,
    host_cert: ?[]u8 = null,
    host_certs: [1]server.HostCertificate = undefined,
    ca_blob: [128]u8 = undefined,
    ca_len: usize = 0,

    fn hostCertificates(self: *SshClient) []const server.HostCertificate {
        return if (self.host_cert != null) &self.host_certs else &.{};
    }

    pub fn start(gpa: std.mem.Allocator, io: std.Io, opts: SshClientOptions) !*SshClient {
        const cwd = std.Io.Dir.cwd();
        cwd.access(io, "/usr/bin/ssh", .{}) catch return error.SkipZigTest;
        const dir_path = try makeWorkDir(gpa, io, "client");
        errdefer {
            cwd.deleteTree(io, dir_path) catch {};
            gpa.free(dir_path);
        }
        const ck_path = try gpa.print("{s}/ck", .{dir_path});
        defer gpa.free(ck_path);
        try keygen(io, opts.user_key_type, ck_path);

        var blob: [1024]u8 = undefined;
        var blob_len: usize = 0;
        {
            const pub_path = try gpa.print("{s}.pub", .{ck_path});
            defer gpa.free(pub_path);
            const text = cwd.readFileAlloc(io, pub_path, gpa, .limited(4096)) catch return error.SkipZigTest;
            defer gpa.free(text);
            var it = std.mem.tokenizeScalar(u8, text, ' ');
            _ = it.next() orelse return error.SkipZigTest;
            const b64 = it.next() orelse return error.SkipZigTest;
            const dec = std.base64.standard.Decoder;
            const n = dec.calcSizeForSlice(b64) catch return error.SkipZigTest;
            if (n > blob.len) return error.SkipZigTest;
            dec.decode(blob[0..n], b64) catch return error.SkipZigTest;
            blob_len = n;
        }

        var port: u16 = 0;
        var listener = try listenLoopback(io, &port);
        errdefer listener.deinit(io);

        var host_cert: ?[]u8 = null;
        errdefer if (host_cert) |hc| gpa.free(hc);
        var ca_blob: [128]u8 = undefined;
        var ca_len: usize = 0;
        var cert_opts_buf: [1024]u8 = undefined;
        const known_hosts_opts: []const u8 = if (opts.cert) blk: {
            const ca_path = try gpa.print("{s}/ca", .{dir_path});
            defer gpa.free(ca_path);
            try keygen(io, "ed25519", ca_path);
            const ck_pub = try gpa.print("{s}.pub", .{ck_path});
            defer gpa.free(ck_pub);
            try certSign(io, ca_path, ck_pub, false, "alice", &.{ "-O", "force-command=cert-forced" });
            const ca_pub_path = try gpa.print("{s}.pub", .{ca_path});
            defer gpa.free(ca_pub_path);
            const ca_pub = cwd.readFileAlloc(io, ca_pub_path, gpa, .limited(4096)) catch return error.SkipZigTest;
            defer gpa.free(ca_pub);
            {
                const b = try readPubBlob(gpa, io, ca_pub_path);
                defer gpa.free(b);
                if (b.len > ca_blob.len) return error.SkipZigTest;
                @memcpy(ca_blob[0..b.len], b);
                ca_len = b.len;
            }
            var ca_key: server.HostKey = undefined;
            {
                const text = cwd.readFileAlloc(io, ca_path, gpa, .limited(16384)) catch return error.SkipZigTest;
                defer gpa.free(text);
                try server.HostKey.fromOpenSSH(&ca_key, text, null);
            }
            const our_host = testHostKey(0x44);
            const hb = try our_host.publicBlob(gpa);
            defer gpa.free(hb);
            host_cert = try certs.sign(gpa, try ssh_keys.PublicKey.parse(hb), .{
                .nonce = "interop-host-cert-nonce",
                .serial = 7,
                .cert_type = .host,
                .key_id = "zig-ssh host",
                .principals = &.{"127.0.0.1"},
            }, &ca_key, null);
            const kh_path = try gpa.print("{s}/known_hosts", .{dir_path});
            defer gpa.free(kh_path);
            // A non-default port: ssh looks the CA up under `[host]:port`
            // and checks the certificate's principal against the bare host.
            const line = try gpa.print("@cert-authority [127.0.0.1]:{d} {s}", .{ port, ca_pub });
            defer gpa.free(line);
            writeFile(io, kh_path, line) catch return error.SkipZigTest;
            break :blk try std.mem.print(&cert_opts_buf, " -o StrictHostKeyChecking=yes -o UserKnownHostsFile={s}" ++
                " -o GlobalKnownHostsFile=/dev/null -o CertificateFile={s}-cert.pub", .{ kh_path, ck_path });
        } else " -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null";

        const out_path = try gpa.print("{s}/out", .{dir_path});
        errdefer gpa.free(out_path);
        var auth_buf: [512]u8 = undefined;
        const auth_opts = if (opts.askpass_script) |script| blk: {
            const ap = try gpa.print("{s}/askpass", .{dir_path});
            defer gpa.free(ap);
            var f = try cwd.createFile(io, ap, .{ .permissions = @fromBackingInt(@intCast(0o755)) });
            defer f.close(io);
            var fbuf: [1024]u8 = undefined;
            var fw = f.writer(io, &fbuf);
            try fw.interface.print("#!/bin/sh\n{s}\n", .{script});
            try fw.interface.flush();
            break :blk try std.mem.print(&auth_buf, "env SSH_ASKPASS={s} SSH_ASKPASS_REQUIRE=force", .{ap});
        } else "";
        const methods = if (opts.auth_options) |o| o else if (opts.askpass_script != null)
            "-o PreferredAuthentications=keyboard-interactive -o BatchMode=no -o NumberOfPasswordPrompts=1"
        else
            "-o PreferredAuthentications=publickey -o BatchMode=yes";
        const ssh_cmd = try gpa.print("{s} /usr/bin/ssh -p {d} -F /dev/null -i {s} -o IdentitiesOnly=yes" ++
            "{s} {s} -o ConnectTimeout=10 {s}", .{ auth_opts, port, ck_path, known_hosts_opts, methods, opts.ssh_args });
        defer gpa.free(ssh_cmd);
        const cmdline = if (opts.script) |script|
            try gpa.print("SSH='{s}'; H=alice@127.0.0.1; OUT={s}; exec 2>{s}.err; {s}", .{ ssh_cmd, out_path, out_path, script })
        else
            try gpa.print("{s} alice@127.0.0.1 {s} < {s} > {s} 2>{s}.err; echo $? >> {s}", .{ ssh_cmd, opts.remote, opts.stdin_from, out_path, out_path, out_path });
        defer gpa.free(cmdline);

        var child = std.process.spawn(io, .{
            .argv = &.{ "/bin/sh", "-c", cmdline },
            .stdout = .ignore,
            .stderr = .ignore,
        }) catch return error.SkipZigTest;
        errdefer child.kill(io);

        const stream = try acceptBounded(io, &listener, 30_000);

        const self = try gpa.create(SshClient);
        self.* = .{
            .gpa = gpa,
            .io = io,
            .dir_path = dir_path,
            .out_path = out_path,
            .child = child,
            .listener = listener,
            .stream = stream,
            .host_keys = .{testHostKey(0x44)},
            .authorized_len = blob_len,
            .host_cert = host_cert,
            .ca_blob = ca_blob,
            .ca_len = ca_len,
        };
        @memcpy(self.authorized_blob[0..blob_len], blob[0..blob_len]);
        if (host_cert) |hc| self.host_certs = .{.{ .key = &self.host_keys[0], .certificate = hc }};
        errdefer {
            self.stream.close(io);
            gpa.destroy(self);
        }
        self.sr = self.stream.reader(io, &self.rbuf);
        self.sw = self.stream.writer(io, &self.wbuf);
        self.t = try server.accept(&self.sr.interface, &self.sw.interface, gpa, .{ .host_keys = &self.host_keys, .host_certificates = self.hostCertificates() });
        return self;
    }

    /// Accept the client's next connection (a script that runs `ssh`
    /// twice) and run our server handshake on it, replacing `t`.
    pub fn acceptNext(self: *SshClient) !void {
        self.t.deinit();
        self.stream.close(self.io);
        self.stream_open = false;
        self.stream = try acceptBounded(self.io, &self.listener, 30_000);
        self.stream_open = true;
        self.sr = self.stream.reader(self.io, &self.rbuf);
        self.sw = self.stream.writer(self.io, &self.wbuf);
        self.t = try server.accept(&self.sr.interface, &self.sw.interface, self.gpa, .{ .host_keys = &self.host_keys, .host_certificates = self.hostCertificates() });
    }

    fn checkKey(ctx: *anyopaque, user: []const u8, algorithm: []const u8, key_blob: []const u8) bool {
        const self: *SshClient = @ptrCast(@alignCast(ctx));
        _ = user;
        _ = algorithm;
        return std.mem.eql(u8, key_blob, self.authorized_blob[0..self.authorized_len]);
    }

    /// Our userauth server, accepting exactly the client's key.
    pub fn authenticate(self: *SshClient) !userauth.AuthResult {
        return userauth.serveUserauth(&self.t, self.gpa, .{
            .authorized_key = .{ .ctx = self, .checkFn = checkKey },
        });
    }

    /// Wait for the client to exit; returns its stdout followed by its exit
    /// status on a line of its own (caller frees).
    pub fn finish(self: *SshClient) ![]u8 {
        self.stream.close(self.io);
        self.stream_open = false;
        _ = self.child.wait(self.io) catch {};
        return std.Io.Dir.cwd().readFileAlloc(self.io, self.out_path, self.gpa, .limited(16 << 20));
    }

    /// The client's own stderr — for a failure message only.
    pub fn dumpErr(self: *SshClient) void {
        const p = self.gpa.print("{s}.err", .{self.out_path}) catch return;
        defer self.gpa.free(p);
        const text = std.Io.Dir.cwd().readFileAlloc(self.io, p, self.gpa, .limited(1 << 20)) catch return;
        defer self.gpa.free(text);
        std.debug.print("--- ssh stderr ---\n{s}\n---\n", .{text[text.len -| 4000..]});
    }

    pub fn deinit(self: *SshClient) void {
        const gpa = self.gpa;
        const io = self.io;
        self.t.deinit();
        if (self.stream_open) self.stream.close(io);
        self.child.kill(io);
        self.listener.deinit(io);
        std.Io.Dir.cwd().deleteTree(io, self.dir_path) catch {};
        if (self.host_cert) |hc| gpa.free(hc);
        gpa.free(self.out_path);
        gpa.free(self.dir_path);
        gpa.destroy(self);
    }
};

fn testHostKey(seed_byte: u8) server.HostKey {
    const seed: [32]u8 = @as([32]u8, @splat(seed_byte));
    return .{ .ed25519 = Ed25519.KeyPair.generateDeterministic(seed) catch unreachable };
}

/// On a port the kernel picks (see `server.zig`'s twin for why).
fn listenLoopback(io: std.Io, port_out: *u16) !std.Io.net.Server {
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const listener = addr.listen(io, .{}) catch return error.SkipZigTest;
    port_out.* = listener.socket.address.getPort();
    return listener;
}

/// `accept` with a deadline (see `connection.zig`'s twin for why poll(2)).
fn acceptBounded(io: std.Io, listener: *std.Io.net.Server, timeout_ms: i32) !std.Io.net.Stream {
    var fds = [_]std.posix.pollfd{.{
        .fd = listener.socket.handle,
        .events = std.posix.POLL.IN,
        .revents = 0,
    }};
    const n = std.posix.poll(&fds, timeout_ms) catch return error.AcceptPollFailed;
    if (n == 0) return error.PeerNeverConnected;
    return listener.accept(io);
}

const big_output_len = 3_000_000;

const big_output_handler: connection.CommandHandler = .{
    .runFn = struct {
        fn f(
            _: *anyopaque,
            gpa: std.mem.Allocator,
            _: []const u8,
            _: []const u8,
            _: []const u8,
            stdout: *std.ArrayList(u8),
            _: *std.ArrayList(u8),
        ) connection.CommandError!u32 {
            // 3 MB — past OpenSSH's 2 MiB channel window, so the server has to
            // read (WINDOW_ADJUST) mid-stream and re-exchanges run inside the
            // transfer, not only at its end — of a pattern whose every offset
            // is checkable.
            try stdout.ensureTotalCapacity(gpa, big_output_len);
            var i: usize = 0;
            while (i < big_output_len) : (i += 1) stdout.appendAssumeCapacity(@intCast('a' + i % 26));
            return 0;
        }
    }.f,
};

fn expectPattern(data: []const u8, len: usize) !void {
    try std.testing.expectEqual(len, data.len);
    for (data, 0..) |b, i| if (b != @as(u8, @intCast('a' + i % 26))) return error.TestUnexpectedResult;
}

// ── transport: strict KEX, UNIMPLEMENTED, rekey ────────────────────────────

test "live: our client and sshd agree on strict KEX (sequence numbers restart at 0)" {
    // Both sides advertise `kex-strict-*-v00@openssh.com`; from NEWKEYS on,
    // each side numbers packets from 0. Had our client kept counting from the
    // plaintext phase, the very first encrypted packet would fail sshd's MAC.
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{});
    defer fx.deinit();
    try std.testing.expect(fx.t.strict_kex);
    var res = connection.exec(&fx.t, gpa, "printf ok", .{}) catch |e| {
        fx.dumpLog();
        return e;
    };
    defer res.deinit(gpa);
    try std.testing.expectEqualStrings("ok", res.stdout);
}

test "live: without strict KEX, sequence numbers run on from the plaintext phase and across re-keys" {
    // The pre-strict-KEX path (RFC 4253 §6.4 as written): our client does
    // not offer the indicator, so sshd does not reset either; the first
    // encrypted packet carries 3, and every re-exchange continues the count.
    // sshd's MAC check is the oracle for both.
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{ .strict = false, .extra = &.{"RekeyLimit=32K"} });
    defer fx.deinit();
    try std.testing.expect(!fx.t.strict_kex);
    var res = connection.exec(&fx.t, gpa, "/bin/sh -c 'i=0; while [ $i -lt 1000 ]; do printf %0100d 0; i=$((i+1)); done'", .{}) catch |e| {
        fx.dumpLog();
        return e;
    };
    defer res.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 100_000), res.stdout.len);
    try std.testing.expect(fx.t.kex_count >= 2);
}

test "live: sshd answers an unrecognized message with SSH_MSG_UNIMPLEMENTED naming its sequence number" {
    // RFC 4253 §11.4 from the receiving side: we send message 254 (the
    // "local extensions" range; not 192/193, which OpenSSH uses for its
    // `ping@openssh.com` PING/PONG and parses as such), sshd must answer
    // UNIMPLEMENTED with OUR packet's sequence number, and the connection
    // must carry on. `recvPacket` absorbs the reply and records the number.
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{});
    defer fx.deinit();
    const seq = fx.t.write_cipher.sequenceNumber();
    try fx.t.sendPacket(&[_]u8{ 254, 'x' });
    var res = connection.exec(&fx.t, gpa, "printf still-alive", .{}) catch |e| {
        fx.dumpLog();
        return e;
    };
    defer res.deinit(gpa);
    try std.testing.expectEqualStrings("still-alive", res.stdout);
    try std.testing.expectEqual(@as(?u32, seq), fx.t.peer_unimplemented);
}

test "live: sshd re-keys every 32 KiB (RekeyLimit) while we read 300 KB — our client follows" {
    // sshd STARTS each re-exchange (its KEXINIT arrives in the middle of the
    // channel data); `recvPacket` must run it as the responder and keep the
    // byte stream intact across every key change.
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{ .extra = &.{"RekeyLimit=32K"} });
    defer fx.deinit();
    var res = connection.exec(&fx.t, gpa, "/bin/sh -c 'i=0; while [ $i -lt 3000 ]; do printf %0100d 0; i=$((i+1)); done'", .{}) catch |e| {
        fx.dumpLog();
        return e;
    };
    defer res.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 300_000), res.stdout.len);
    try std.testing.expect(std.mem.allEqual(u8, res.stdout, '0'));
    try std.testing.expect(fx.t.kex_count >= 5);
}

test "live: our client re-keys every 8 KiB while sending 200 KB to sshd — sshd follows" {
    // Now WE start each re-exchange (`rekey_limit_bytes`), from inside
    // `sendPacket`, while sshd may still be sending (window adjusts); those
    // packets must be queued and delivered after the exchange. The data
    // packets carry `max_send_chunk` (about 8 KiB) each, so a limit of 8 KiB
    // re-keys every second packet: a dozen exchanges over the 200 KB, with
    // unflushed data packets ahead of each KEXINIT.
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{});
    defer fx.deinit();
    fx.t.rekey_limit_bytes = 8 * 1024;
    const input = try gpa.alloc(u8, 200_000);
    defer gpa.free(input);
    for (input, 0..) |*b, i| b.* = @intCast('a' + i % 26);
    var res = connection.exec(&fx.t, gpa, "wc -c", .{ .stdin = input }) catch |e| {
        fx.dumpLog();
        return e;
    };
    defer res.deinit(gpa);
    try std.testing.expectEqualStrings("200000", std.mem.trim(u8, res.stdout, " \n"));
    try std.testing.expect(fx.t.kex_count >= 10);
}

test "live: an explicit rekey() mid-connection, then the session carries on" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{});
    defer fx.deinit();
    const sid_before = fx.t.session_id.?;
    try fx.t.rekey();
    try fx.t.rekey();
    try std.testing.expectEqual(@as(u32, 3), fx.t.kex_count);
    // RFC 4253 §7.2: the session id is the FIRST exchange's hash, for good.
    try std.testing.expectEqualSlices(u8, sid_before.slice(), fx.t.session_id.?.slice());
    var res = try connection.exec(&fx.t, gpa, "printf after-rekey", .{});
    defer res.deinit(gpa);
    try std.testing.expectEqualStrings("after-rekey", res.stdout);
}

test "live: a real ssh client re-keys every 32 KiB against our server — we follow" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try SshClient.start(gpa, threaded.io(), .{ .ssh_args = "-o RekeyLimit=32K" });
    defer fx.deinit();
    const auth = try fx.authenticate();
    connection.serveSession(&fx.t, gpa, .{ .user = auth.user(), .exec = big_output_handler, .stdin_mode = .ignore }) catch |e| {
        // The test runner reports only "failed"; name the error for the next one.
        std.debug.print("serveSession: {t} after {d} key exchange(s)\n", .{ e, fx.t.kex_count });
        const out = fx.finish() catch null;
        if (out) |o| gpa.free(o);
        fx.dumpErr();
        return e;
    };
    const kex_count = fx.t.kex_count;
    const out = try fx.finish();
    defer gpa.free(out);
    try expectPattern(out[0..out.len -| 2], big_output_len);
    try std.testing.expectEqualStrings("0\n", out[out.len -| 2..]);
    try std.testing.expect(kex_count >= 2);
}

test "live: our client — sshd with an ecdsa-sha2-nistp384 host key, publickey auth with an nistp384 user key" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{ .host_key_type = "ecdsa384", .client_key_type = "ecdsa384" });
    defer fx.deinit();
    try std.testing.expectEqualStrings("ecdsa-sha2-nistp384", fx.t.negotiated.?.host_key);
    var res = connection.exec(&fx.t, gpa, "printf ok", .{}) catch |e| {
        fx.dumpLog();
        return e;
    };
    defer res.deinit(gpa);
    try std.testing.expectEqualStrings("ok", res.stdout);
}

test "live: our client — sshd with an ecdsa-sha2-nistp521 host key, publickey auth with an nistp521 user key" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{ .host_key_type = "ecdsa521", .client_key_type = "ecdsa521" });
    defer fx.deinit();
    try std.testing.expectEqualStrings("ecdsa-sha2-nistp521", fx.t.negotiated.?.host_key);
    var res = connection.exec(&fx.t, gpa, "printf ok", .{}) catch |e| {
        fx.dumpLog();
        return e;
    };
    defer res.deinit(gpa);
    try std.testing.expectEqualStrings("ok", res.stdout);
}

test "live: a real ssh client authenticates to our server with an ecdsa-sha2-nistp521 user key" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try SshClient.start(gpa, threaded.io(), .{ .user_key_type = "ecdsa521" });
    defer fx.deinit();
    _ = try fx.authenticate();
}

test "live: a real ssh client authenticates to our server with an ecdsa-sha2-nistp384 user key" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try SshClient.start(gpa, threaded.io(), .{ .user_key_type = "ecdsa384" });
    defer fx.deinit();
    _ = try fx.authenticate();
}

test "live: our server re-keys every 16 KiB against a real ssh client — it follows" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try SshClient.start(gpa, threaded.io(), .{});
    defer fx.deinit();
    const auth = try fx.authenticate();
    fx.t.rekey_limit_bytes = 16 * 1024;
    try connection.serveSession(&fx.t, gpa, .{ .user = auth.user(), .exec = big_output_handler, .stdin_mode = .ignore });
    const kex_count = fx.t.kex_count;
    const out = try fx.finish();
    defer gpa.free(out);
    try expectPattern(out[0..out.len -| 2], big_output_len);
    try std.testing.expectEqualStrings("0\n", out[out.len -| 2..]);
    try std.testing.expect(kex_count >= 10);
}

// ── channels: several at once, session requests, TCP/IP forwarding ─────────

test "live: three sessions side by side on one connection to sshd (Connection)" {
    // RFC 4254 §5: channels are independent. The slow one is drained LAST,
    // so its output arrives while the other two are being pumped and must
    // be applied to the right channel.
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{});
    defer fx.deinit();
    var conn = try connection.Connection.init(&fx.t, gpa);
    defer conn.deinit();

    const slow = try conn.openSession(.{});
    defer slow.deinit();
    const a = try conn.openSession(.{});
    defer a.deinit();
    const b = try conn.openSession(.{});
    defer b.deinit();
    try std.testing.expect(slow.ch.local_id != a.ch.local_id and a.ch.local_id != b.ch.local_id);

    try slow.exec("/bin/sh -c 'i=0; while [ $i -lt 200 ]; do printf S; i=$((i+1)); done; exit 4'");
    try a.exec("printf A; printf a >&2; exit 5");
    try b.exec("/bin/sh -c 'cat; exit 6'");
    try b.writeData("from-b");
    try b.sendEof();
    try a.drain();
    try b.drain();
    try slow.drain();
    try std.testing.expectEqualStrings("A", a.stdout.items);
    try std.testing.expectEqualStrings("a", a.stderr.items);
    try std.testing.expectEqualStrings("from-b", b.stdout.items);
    try std.testing.expectEqual(@as(usize, 200), slow.stdout.items.len);
    try std.testing.expectEqual(@as(?u32, 5), a.exitStatus());
    try std.testing.expectEqual(@as(?u32, 6), b.exitStatus());
    try std.testing.expectEqual(@as(?u32, 4), slow.exitStatus());

    // A channel opened after others closed works the same.
    const again = try conn.openSession(.{});
    defer again.deinit();
    try again.exec("printf again");
    try again.drain();
    try std.testing.expectEqualStrings("again", again.stdout.items);
}

test "live: pty-req + window-change against sshd — the command runs on a terminal of that size" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{});
    defer fx.deinit();
    var conn = try connection.Connection.init(&fx.t, gpa);
    defer conn.deinit();
    const s = try conn.openSession(.{});
    defer s.deinit();
    try s.requestPty(.{ .term = "vt100", .cols = 80, .rows = 24 });
    try s.windowChange(132, 43, 0, 0);
    try s.exec("/bin/sh -c 'echo \"T=$TERM\"; stty size; tty; exit 3'");
    try s.drain();
    const out = s.stdout.items;
    try std.testing.expect(std.mem.find(u8, out, "T=vt100") != null);
    try std.testing.expect(std.mem.find(u8, out, "43 132") != null); // rows cols, after the resize
    try std.testing.expect(std.mem.find(u8, out, "/dev/pts/") != null);
    try std.testing.expectEqual(@as(?u32, 3), s.exitStatus());
}

test "live: shell against sshd — the login shell reads its commands from the channel" {
    // No pty: an interactive shell on a terminal may query the terminal and
    // wait for an answer (fish does), which says nothing about SSH. The
    // commands are valid in sh, bash and fish alike.
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{});
    defer fx.deinit();
    var conn = try connection.Connection.init(&fx.t, gpa);
    defer conn.deinit();
    const s = try conn.openSession(.{});
    defer s.deinit();
    try s.shell();
    try s.writeData("echo shell-ok\nexit 3\n");
    try s.sendEof();
    try s.drain();
    try std.testing.expect(std.mem.find(u8, s.stdout.items, "shell-ok") != null);
    try std.testing.expectEqual(@as(?u32, 3), s.exitStatus());
}

test "live: env is delivered only for names sshd accepts (AcceptEnv)" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{ .extra = &.{"AcceptEnv=ZIGTEST_*"} });
    defer fx.deinit();
    var conn = try connection.Connection.init(&fx.t, gpa);
    defer conn.deinit();
    const s = try conn.openSession(.{});
    defer s.deinit();
    try s.setEnv("ZIGTEST_GREETING", "hello env");
    // A name outside AcceptEnv: sshd answers CHANNEL_FAILURE.
    try std.testing.expectError(error.ChannelRequestFailed, s.setEnv("NOT_ACCEPTED", "x"));
    try s.exec("printf '%s|%s' \"$ZIGTEST_GREETING\" \"$NOT_ACCEPTED\"");
    try s.drain();
    try std.testing.expectEqualStrings("hello env|", s.stdout.items);
}

test "live: signal TERM reaches the remote command, which reports exit-signal" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{});
    defer fx.deinit();
    var conn = try connection.Connection.init(&fx.t, gpa);
    defer conn.deinit();
    const s = try conn.openSession(.{});
    defer s.deinit();
    // `exec` so the signal hits sleep itself, not a shell waiting on it.
    // Signal only once the command is running: OpenSSH refuses a `signal`
    // request for a session with no child yet, and under load the request
    // overtook the fork (failed once, sleep then ran its 30 s).
    // Before the `exec`, TERM ends the shell, which reports TERM just the same.
    try s.exec("echo ready; exec sleep 30");
    while (std.mem.find(u8, s.stdout.items, "ready") == null) _ = try s.pumpOnce();
    try s.signal("TERM");
    try s.drain();
    try std.testing.expect(s.exit_signal != null);
    try std.testing.expectEqualStrings("TERM", s.exit_signal.?.name());
    try std.testing.expectEqual(@as(?u32, null), s.exitStatus());
}

/// A one-shot TCP echo peer for the forwarding tests: accepts one
/// connection, reads to EOF, writes back `prefix ++ what it read`, closes.
const EchoPeer = struct {
    listener: std.Io.net.Server,
    port: u16,
    prefix: []const u8 = "echo:",
    err: ?anyerror = null,

    fn run(self: *EchoPeer, io: std.Io) void {
        self.serve(io) catch |e| {
            self.err = e;
        };
    }

    fn serve(self: *EchoPeer, io: std.Io) !void {
        const stream = try acceptBounded(io, &self.listener, 30_000);
        defer stream.close(io);
        var rbuf: [4096]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var r = stream.reader(io, &rbuf);
        var w = stream.writer(io, &wbuf);
        var got: [4096]u8 = undefined;
        var n: usize = 0;
        while (n < got.len) {
            const k = r.interface.readSliceShort(got[n..]) catch break;
            if (k == 0) break;
            n += k;
        }
        try w.interface.writeAll(self.prefix);
        try w.interface.writeAll(got[0..n]);
        try w.interface.flush();
    }
};

test "live: direct-tcpip — sshd connects to a local port for us and relays both ways (ssh -L)" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var fx = try Sshd.start(gpa, io, .{ .extra = &.{"AllowTcpForwarding=yes"} });
    defer fx.deinit();

    var peer: EchoPeer = .{ .listener = undefined, .port = 0 };
    peer.listener = try listenLoopback(io, &peer.port);
    defer peer.listener.deinit(io);
    const th = try std.Thread.spawn(.{}, EchoPeer.run, .{ &peer, io });
    var joined = false;
    defer if (!joined) th.join();

    var conn = try connection.Connection.init(&fx.t, gpa);
    defer conn.deinit();
    const fwd = try conn.openDirectTcpip(.{ .host = "127.0.0.1", .port = peer.port });
    defer fwd.deinit();
    try fwd.writeData("ping over ssh");
    try fwd.sendEof();
    try fwd.drain();
    th.join();
    joined = true;
    if (peer.err) |e| return e;
    try std.testing.expectEqualStrings("echo:ping over ssh", fwd.stdout.items);

    // A port nothing listens on: sshd refuses the channel.
    try std.testing.expectError(error.ChannelOpenFailed, conn.openDirectTcpip(.{ .host = "127.0.0.1", .port = 1 }));
}

const ForwardDialer = struct {
    port: u32,
    reply: [256]u8 = undefined,
    reply_len: usize = 0,
    err: ?anyerror = null,

    fn run(self: *ForwardDialer, io: std.Io) void {
        self.dial(io) catch |e| {
            self.err = e;
        };
    }

    fn dial(self: *ForwardDialer, io: std.Io) !void {
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", @intCast(self.port));
        const stream = try addr.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var rbuf: [1024]u8 = undefined;
        var wbuf: [1024]u8 = undefined;
        var r = stream.reader(io, &rbuf);
        var w = stream.writer(io, &wbuf);
        try w.interface.writeAll("hello from a dialer");
        try w.interface.flush();
        try stream.shutdown(io, .send);
        while (self.reply_len < self.reply.len) {
            const k = r.interface.readSliceShort(self.reply[self.reply_len..]) catch break;
            if (k == 0) break;
            self.reply_len += k;
        }
    }
};

test "live: tcpip-forward — sshd listens for us and opens forwarded-tcpip channels back (ssh -R)" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var fx = try Sshd.start(gpa, io, .{ .extra = &.{"AllowTcpForwarding=yes"} });
    defer fx.deinit();
    var conn = try connection.Connection.init(&fx.t, gpa);
    defer conn.deinit();

    // Port 0: sshd picks one and says which (RFC 4254 §7.1).
    const port = conn.requestRemoteForward("127.0.0.1", 0) catch |e| {
        fx.dumpLog();
        return e;
    };
    try std.testing.expect(port != 0);

    var dialer: ForwardDialer = .{ .port = port };
    const th = try std.Thread.spawn(.{}, ForwardDialer.run, .{ &dialer, io });
    var joined = false;
    defer if (!joined) th.join();

    const got = try conn.acceptForwarded();
    defer got.session.deinit();
    try std.testing.expectEqual(port, got.origin.connected_port);
    // Read the dialer's bytes to its EOF, answer, close.
    while (!got.session.ch.got_eof) _ = try got.session.pumpOnce();
    try std.testing.expectEqualStrings("hello from a dialer", got.session.stdout.items);
    try got.session.writeData("reply from our client");
    try got.session.sendEof();
    try got.session.drain();
    th.join();
    joined = true;
    if (dialer.err) |e| return e;
    try std.testing.expectEqualStrings("reply from our client", dialer.reply[0..dialer.reply_len]);

    try conn.cancelRemoteForward("127.0.0.1", port);
}

// ── our server: several channels, pty, env, shell (real ssh client) ─────────

const info_handler: connection.CommandHandler = .{ .runInfoFn = struct {
    fn f(
        _: *anyopaque,
        gpa: std.mem.Allocator,
        info: *const connection.RequestInfo,
        stdin: []const u8,
        stdout: *std.ArrayList(u8),
        _: *std.ArrayList(u8),
    ) connection.CommandError!u32 {
        try stdout.print(gpa, "kind={t} cmd={s} ch={d}", .{ info.kind, info.command, info.channel });
        if (info.pty) |pty| try stdout.print(gpa, " pty={s}:{d}x{d}", .{ pty.term(), pty.cols, pty.rows });
        for (info.env) |e| try stdout.print(gpa, " env:{s}={s}", .{ e.name, e.value });
        if (stdin.len > 0) try stdout.print(gpa, " stdin={s}", .{stdin});
        if (info.permissions.criticalOption("force-command")) |fc| try stdout.print(gpa, " force={s}", .{fc});
        try stdout.append(gpa, '\n');
        return 0;
    }
}.f };

test "live: our server serves several channels of one ssh connection (ControlMaster multiplexing)" {
    // The master holds the connection (-N: no session of its own); three
    // clients run through its socket, two of them at the same time, each a
    // separate session channel on OUR connection; then the master is told
    // to exit, which disconnects.
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try SshClient.start(gpa, threaded.io(), .{ .script =
        \\S=$OUT.sock; $SSH -o ControlMaster=yes -o ControlPath=$S -N -f $H &&
        \\{ $SSH -o ControlPath=$S $H first > $OUT.1 & $SSH -o ControlPath=$S $H second > $OUT.2 & wait; } &&
        \\$SSH -o ControlPath=$S $H third > $OUT.3; r=$?;
        \\cat $OUT.1 $OUT.2 $OUT.3 > $OUT; echo $r >> $OUT; $SSH -o ControlPath=$S -O exit $H 2>/dev/null
    });
    defer fx.deinit();
    const auth = try fx.authenticate();
    connection.serveConnection(&fx.t, gpa, .{ .user = auth.user(), .exec = info_handler, .stdin_mode = .ignore }) catch |e| {
        fx.dumpErr();
        return e;
    };
    const out = try fx.finish();
    defer gpa.free(out);
    try std.testing.expect(std.mem.find(u8, out, "kind=exec cmd=first") != null);
    try std.testing.expect(std.mem.find(u8, out, "kind=exec cmd=second") != null);
    try std.testing.expect(std.mem.find(u8, out, "kind=exec cmd=third") != null);
    try std.testing.expect(std.mem.endsWith(u8, out, "0\n"));
}

test "live: our server — ssh -tt gets a pty, SetEnv passes AcceptEnv-style names, a shell reads stdin" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try SshClient.start(gpa, threaded.io(), .{ .script =
        \\$SSH -tt -o SetEnv="ZIGTEST_ONE=1 OTHER=2" $H 'echo hi' > $OUT.1 </dev/null;
        \\printf 'typed into the shell' | $SSH -T $H > $OUT.2; r=$?;
        \\cat $OUT.1 $OUT.2 > $OUT; echo $r >> $OUT
    });
    defer fx.deinit();
    // First connection: the -tt exec.
    {
        const auth = try fx.authenticate();
        try connection.serveSession(&fx.t, gpa, .{
            .user = auth.user(),
            .exec = info_handler,
            .accept_env = &.{"ZIGTEST_*"},
            .stdin_mode = .ignore,
        });
    }
    // Second connection: a shell with stdin.
    try fx.acceptNext();
    {
        const auth = try fx.authenticate();
        try connection.serveSession(&fx.t, gpa, .{ .user = auth.user(), .shell = info_handler });
    }
    const out = try fx.finish();
    defer gpa.free(out);
    try std.testing.expect(std.mem.find(u8, out, "kind=exec cmd=echo hi") != null);
    try std.testing.expect(std.mem.find(u8, out, " pty=") != null);
    try std.testing.expect(std.mem.find(u8, out, " env:ZIGTEST_ONE=1") != null);
    try std.testing.expect(std.mem.find(u8, out, "OTHER") == null);
    try std.testing.expect(std.mem.find(u8, out, "kind=shell cmd= ch=0 stdin=typed into the shell") != null);
}

test "envAccepted: exact names and trailing-* prefixes only" {
    const t = std.testing;
    const pats = [_][]const u8{ "LANG", "LC_*", "ZIG" };
    try t.expect(connection.envAcceptedForTest(&pats, "LANG"));
    try t.expect(connection.envAcceptedForTest(&pats, "LC_ALL"));
    try t.expect(connection.envAcceptedForTest(&pats, "LC_"));
    try t.expect(!connection.envAcceptedForTest(&pats, "LANGUAGE"));
    try t.expect(!connection.envAcceptedForTest(&pats, "ZIGGY"));
    try t.expect(!connection.envAcceptedForTest(&.{}, "LANG"));
}

// ── keyboard-interactive (RFC 4256) ────────────────────────────────────────

/// Our client's keyboard-interactive against our own server, over a loopback
/// socket — the hermetic half; Go `x/crypto/ssh` (multi-round) is
/// `tools/interop.zig` (`zig build interop-ssh`), OpenSSH the live tests below.
const LoopbackKbd = struct {
    port: u16,
    answer: []const u8,
    err: ?anyerror = null,
    seen_prompts: u32 = 0,
    saw_instruction: bool = false,

    fn respond(ctx: *anyopaque, ch: *const userauth.KbdChallenge, answers: [][]const u8) bool {
        const self: *LoopbackKbd = @ptrCast(@alignCast(ctx));
        self.saw_instruction = std.mem.eql(u8, ch.instruction, "two factors");
        for (ch.prompts, answers) |p, *a| {
            self.seen_prompts += 1;
            a.* = if (!p.echo) "correct horse" else self.answer;
        }
        return true;
    }

    fn run(self: *LoopbackKbd, io: std.Io) void {
        self.client(io) catch |e| {
            self.err = e;
        };
    }

    fn client(self: *LoopbackKbd, io: std.Io) !void {
        const gpa = std.testing.allocator;
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", self.port);
        const stream = try addr.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [32 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var t = try transport.connect(&sr.interface, &sw.interface, gpa, accept_any_host_key);
        defer t.deinit();
        var scratch: [4096]u8 = undefined;
        try t.requestService("ssh-userauth", &scratch);
        try userauth.authenticateKeyboardInteractive(&t, gpa, "alice", .{ .ctx = self, .respondFn = respond }, .{});
    }
};

fn loopbackKbd(answer: []const u8) !struct { client: LoopbackKbd, server: anyerror!userauth.AuthResult, why: ?userauth.AuthFailure } {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var port: u16 = 0;
    var listener = try listenLoopback(io, &port);
    defer listener.deinit(io);
    var c: LoopbackKbd = .{ .port = port, .answer = answer };
    const th = try std.Thread.spawn(.{}, LoopbackKbd.run, .{ &c, io });
    var joined = false;
    defer if (!joined) th.join();
    const stream = try acceptBounded(io, &listener, 30_000);
    defer stream.close(io);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    const keys = [_]server.HostKey{testHostKey(0x55)};
    var t = try server.accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = &keys });
    defer t.deinit();
    var why: ?userauth.AuthFailure = null;
    const RejectRec = struct {
        fn on(ctx: *anyopaque, _: ?[]const u8, reason: userauth.AuthFailure) void {
            const w: *?userauth.AuthFailure = @ptrCast(@alignCast(ctx));
            w.* = reason;
        }
    };
    const r = userauth.serveUserauth(&t, gpa, .{
        .keyboard_interactive = .{ .instruction = "two factors", .prompts = &kbd_prompts, .checkFn = KbdPolicy.check },
        .max_attempts = 1,
        .on_rejected = .{ .ctx = &why, .onFn = RejectRec.on },
    });
    th.join();
    joined = true;
    return .{ .client = c, .server = r, .why = why };
}

test "loopback: keyboard-interactive, our client against our server — accepted, then a wrong code refused" {
    const ok = try loopbackKbd("424242");
    if (ok.client.err) |e| return e;
    const res = try ok.server;
    try std.testing.expectEqual(userauth.AuthMethod.keyboard_interactive, res.method);
    try std.testing.expectEqualStrings("alice", res.user());
    try std.testing.expectEqual(@as(u32, 2), ok.client.seen_prompts);
    try std.testing.expect(ok.client.saw_instruction);

    const no = try loopbackKbd("000000");
    const client_err = no.client.err orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(error.AuthenticationFailed, client_err);
    try std.testing.expect(std.meta.isError(no.server));
    try std.testing.expectEqual(@as(?userauth.AuthFailure, .wrong_answers), no.why);
}

const KbdPolicy = struct {
    fn check(_: *anyopaque, user: []const u8, answers: []const []const u8) bool {
        return std.mem.eql(u8, user, "alice") and answers.len == 2 and
            std.mem.eql(u8, answers[0], "correct horse") and std.mem.eql(u8, answers[1], "424242");
    }
};

const kbd_prompts = [_]userauth.KbdPrompt{
    .{ .text = "Password: ", .echo = false },
    .{ .text = "One-time code: ", .echo = true },
};

test "live: a real ssh client logs in to our server with keyboard-interactive (askpass answers)" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try SshClient.start(gpa, threaded.io(), .{ .askpass_script =
        \\case "$1" in *Password*) echo 'correct horse';; *code*) echo 424242;; *) exit 1;; esac
    });
    defer fx.deinit();
    const auth = userauth.serveUserauth(&fx.t, gpa, .{ .keyboard_interactive = .{
        .instruction = "two factors",
        .prompts = &kbd_prompts,
        .checkFn = KbdPolicy.check,
    } }) catch |e| {
        _ = fx.finish() catch null;
        fx.dumpErr();
        return e;
    };
    try std.testing.expectEqual(userauth.AuthMethod.keyboard_interactive, auth.method);
    try std.testing.expectEqualStrings("alice", auth.user());
    try connection.serveSession(&fx.t, gpa, .{ .user = auth.user(), .exec = info_handler, .stdin_mode = .ignore });
    const out = try fx.finish();
    defer gpa.free(out);
    try std.testing.expect(std.mem.startsWith(u8, out, "kind=exec cmd=uname -a"));
}

test "live: a real ssh client with the wrong one-time code is refused by our server" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try SshClient.start(gpa, threaded.io(), .{ .askpass_script =
        \\case "$1" in *Password*) echo 'correct horse';; *code*) echo 999999;; *) exit 1;; esac
    });
    defer fx.deinit();
    var why: userauth.AuthFailure = undefined;
    const r = userauth.serveUserauth(&fx.t, gpa, .{
        .keyboard_interactive = .{ .prompts = &kbd_prompts, .checkFn = KbdPolicy.check },
        .failure = &why,
    });
    try std.testing.expect(std.meta.isError(r));
    try std.testing.expectEqual(userauth.AuthFailure.wrong_answers, why);
}

test "live: a Session freed mid-command is closed for us; the next channel on the connection is unaffected" {
    // Review M2: freeing a `Connection` channel used to leave it
    // open at sshd, and its late output then failed whichever channel was
    // pumping (`error.ChannelClosed`).
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{});
    defer fx.deinit();
    var conn = try connection.Connection.init(&fx.t, gpa);
    defer conn.deinit();
    {
        const abandoned = try conn.openSession(.{});
        try abandoned.exec("/bin/sh -c 'sleep 1; printf late-output; exit 9'");
        abandoned.deinit(); // no drain: sends our CLOSE, keeps the id as a zombie
    }
    const next = try conn.openSession(.{});
    defer next.deinit();
    try next.exec("/bin/sh -c 'sleep 2; printf next'");
    try next.drain();
    try std.testing.expectEqualStrings("next", next.stdout.items);
}

test "live: rekey_limit_bytes = 0 re-keys after every packet instead of looping" {
    // Review L6.
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{});
    defer fx.deinit();
    fx.t.rekey_limit_bytes = 0;
    var res = try connection.exec(&fx.t, gpa, "printf zero", .{});
    defer res.deinit(gpa);
    try std.testing.expectEqualStrings("zero", res.stdout);
    try std.testing.expect(fx.t.kex_count > 3);
}

// ── auth orchestration over loopback: our client ↔ our server ──────────────

const LoopbackAuth = struct {
    port: u16,
    methods: []const userauth.ClientMethod,
    progress: userauth.AuthProgress = .{},
    err: ?anyerror = null,

    fn run(self: *LoopbackAuth, io: std.Io) void {
        self.client(io) catch |e| {
            self.err = e;
        };
    }

    fn client(self: *LoopbackAuth, io: std.Io) !void {
        const gpa = std.testing.allocator;
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", self.port);
        const stream = try addr.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [32 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var t = try transport.connect(&sr.interface, &sw.interface, gpa, accept_any_host_key);
        defer t.deinit();
        try userauth.authenticateWith(&t, gpa, "alice", self.methods, .{ .progress = &self.progress });
    }
};

const LoopbackAuthResult = struct {
    progress: userauth.AuthProgress,
    client_err: ?anyerror,
    server: anyerror!userauth.AuthResult,
};

fn loopbackAuth(methods: []const userauth.ClientMethod, config: userauth.AuthConfig) !LoopbackAuthResult {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var port: u16 = 0;
    var listener = try listenLoopback(io, &port);
    defer listener.deinit(io);
    var c: LoopbackAuth = .{ .port = port, .methods = methods };
    const th = try std.Thread.spawn(.{}, LoopbackAuth.run, .{ &c, io });
    var joined = false;
    defer if (!joined) th.join();
    const stream = try acceptBounded(io, &listener, 30_000);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    const keys = [_]server.HostKey{testHostKey(0x56)};
    var t = server.accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = &keys }) catch |e| {
        stream.close(io);
        return e;
    };
    const r = userauth.serveUserauth(&t, gpa, config);
    t.deinit();
    // Close before joining: a client still waiting for a reply after a
    // refusal must see the end of the stream.
    stream.close(io);
    th.join();
    joined = true;
    return .{ .progress = c.progress, .client_err = c.err, .server = r };
}

/// Server policy: publickey with one key is a partial success; then two
/// rounds of keyboard-interactive, granting a `force-command`.
const TwoFactor = struct {
    blob: []const u8,
    kbd_next: userauth.AuthCallbacks = .{},
    perms: [1]userauth.Permissions.Option = .{.{ .name = "force-command", .value = "uptime" }},

    fn pk(ctx: *anyopaque, _: *const userauth.AuthRequest, _: []const u8, key_blob: []const u8) userauth.Decision {
        const self: *TwoFactor = @ptrCast(@alignCast(ctx));
        if (!std.mem.eql(u8, key_blob, self.blob)) return .reject;
        return .{ .partial = &self.kbd_next };
    }

    fn kbd(ctx: *anyopaque, req: *const userauth.AuthRequest, p: *userauth.KbdPrompter) userauth.Decision {
        const self: *TwoFactor = @ptrCast(@alignCast(ctx));
        if (!req.completed.contains(.publickey)) return .reject;
        var a: [1][]const u8 = undefined;
        if (!p.challenge("", "first factor", &.{.{ .text = "Password: ", .echo = false }}, &a)) return .reject;
        if (!std.mem.eql(u8, a[0], "correct horse")) return .reject;
        if (!p.challenge("second factor", "", &.{.{ .text = "One-time code: ", .echo = true }}, &a)) return .reject;
        if (!std.mem.eql(u8, a[0], "424242")) return .reject;
        return .{ .accept = .{ .critical_options = &self.perms } };
    }

    fn config(self: *TwoFactor) userauth.AuthConfig {
        self.kbd_next = .{ .keyboard_interactive = .{ .ctx = self, .decideFn = kbd } };
        return .{ .callbacks = .{ .publickey = .{ .ctx = self, .decideFn = pk } } };
    }
};

const TwoFactorAnswers = struct {
    rounds: u32 = 0,
    fn respond(ctx: *anyopaque, ch: *const userauth.KbdChallenge, answers: [][]const u8) bool {
        const self: *TwoFactorAnswers = @ptrCast(@alignCast(ctx));
        self.rounds += 1;
        for (ch.prompts, answers) |p, *a| a.* = if (p.echo) "424242" else "correct horse";
        return true;
    }
};

test "loopback: partial success — a second key after a refused one, then two keyboard-interactive rounds" {
    const gpa = std.testing.allocator;
    const wrong = testHostKey(0x61);
    const right = testHostKey(0x62);
    const blob = try right.publicBlob(gpa);
    defer gpa.free(blob);
    var policy: TwoFactor = .{ .blob = blob };
    var answers: TwoFactorAnswers = .{};
    const r = try loopbackAuth(&.{
        .{ .publickey = &.{ &wrong, &right } },
        .{ .keyboard_interactive = .{ .ctx = &answers, .respondFn = TwoFactorAnswers.respond } },
    }, policy.config());
    if (r.client_err) |e| return e;
    const res = try r.server;
    try std.testing.expectEqual(userauth.AuthMethod.keyboard_interactive, res.method);
    try std.testing.expect(res.completed.contains(.publickey));
    try std.testing.expectEqualStrings("uptime", res.permissions.criticalOption("force-command").?);
    try std.testing.expectEqual(@as(u32, 2), answers.rounds);
    try std.testing.expect(r.progress.partial.contains(.publickey));
    try std.testing.expectEqual(@as(?userauth.AuthMethod, .keyboard_interactive), r.progress.succeeded);
}

test "loopback: the second factor wrong — refused, and the client stops when nothing is left" {
    const gpa = std.testing.allocator;
    const right = testHostKey(0x62);
    const blob = try right.publicBlob(gpa);
    defer gpa.free(blob);
    var policy: TwoFactor = .{ .blob = blob };
    const Wrong = struct {
        fn respond(_: *anyopaque, _: *const userauth.KbdChallenge, answers: [][]const u8) bool {
            for (answers) |*a| a.* = "nope";
            return true;
        }
    };
    var cfg = policy.config();
    var why: userauth.AuthFailure = .peer_disconnected;
    cfg.failure = &why;
    const r = try loopbackAuth(&.{
        .{ .publickey = &.{&right} },
        .{ .keyboard_interactive = .{ .respondFn = Wrong.respond } },
    }, cfg);
    try std.testing.expectEqual(@as(?anyerror, error.AuthenticationFailed), r.client_err);
    try std.testing.expect(std.meta.isError(r.server));
    try std.testing.expectEqual(userauth.AuthFailure.wrong_answers, why);
    try std.testing.expect(r.progress.partial.contains(.publickey));
    try std.testing.expect(r.progress.tried.contains(.keyboard_interactive));
}

test "loopback: no_client_auth — the none probe alone logs in" {
    const r = try loopbackAuth(&.{}, .{ .no_client_auth = true });
    if (r.client_err) |e| return e;
    const res = try r.server;
    try std.testing.expectEqual(userauth.AuthMethod.none, res.method);
    try std.testing.expectEqual(@as(?userauth.AuthMethod, .none), r.progress.succeeded);
}

test "loopback: max_attempts ends a retrying client — the none probe is free, three wrong passwords are not" {
    const Count = struct {
        prompts: u32 = 0,
        rejected: u32 = 0,
        fn prompt(ctx: *anyopaque, _: []const u8, buf: []u8) ?usize {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.prompts += 1;
            @memcpy(buf[0..5], "wrong");
            return 5;
        }
        fn onRejected(ctx: *anyopaque, _: ?[]const u8, _: userauth.AuthFailure) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.rejected += 1;
        }
        fn check(_: *anyopaque, _: []const u8, _: []const u8) bool {
            return false;
        }
    };
    var count: Count = .{};
    const inner: userauth.ClientMethod = .{ .password_prompt = .{ .ctx = &count, .promptFn = Count.prompt } };
    const r = try loopbackAuth(&.{.{ .retryable = .{ .method = &inner, .max_tries = 0 } }}, .{
        .password = .{ .checkFn = Count.check },
        .max_attempts = 3,
        .on_rejected = .{ .ctx = &count, .onFn = Count.onRejected },
    });
    try std.testing.expectError(error.AuthenticationFailed, r.server);
    try std.testing.expect(r.client_err != null);
    // none (free) + three passwords; the server stops reading after the third.
    try std.testing.expectEqual(@as(u32, 4), count.rejected);
    try std.testing.expect(count.prompts >= 3);
}

// ── auth orchestration against real OpenSSH ────────────────────────────────

test "live: our client tries its keys in order — an unauthorized one first, then sshd's" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{ .authenticate = false });
    defer fx.deinit();
    const stranger = testHostKey(0x71);
    var progress: userauth.AuthProgress = .{};
    userauth.authenticateWith(&fx.t, gpa, fx.user, &.{.{ .publickey = &.{ &stranger, &fx.client_key } }}, .{ .progress = &progress }) catch |e| {
        fx.dumpLog();
        return e;
    };
    try std.testing.expectEqual(@as(?userauth.AuthMethod, .publickey), progress.succeeded);
    // sshd answered the none probe with its list.
    try std.testing.expect(progress.tried.contains(.none));
    try std.testing.expect(progress.allowed.contains(.publickey));
    var res = try connection.exec(&fx.t, gpa, "printf multikey", .{});
    defer res.deinit(gpa);
    try std.testing.expectEqualStrings("multikey", res.stdout);
}

test "live: sshd AuthenticationMethods=publickey,publickey — partial success, then the second key" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{
        .authenticate = false,
        .second_key = true,
        .extra = &.{"AuthenticationMethods=publickey,publickey"},
    });
    defer fx.deinit();
    var progress: userauth.AuthProgress = .{};
    userauth.authenticateWith(&fx.t, gpa, fx.user, &.{.{ .publickey = &.{ &fx.client_key, &fx.client_key2 } }}, .{ .progress = &progress }) catch |e| {
        fx.dumpLog();
        return e;
    };
    try std.testing.expect(progress.partial.contains(.publickey));
    try std.testing.expectEqual(@as(?userauth.AuthMethod, .publickey), progress.succeeded);
    var res = try connection.exec(&fx.t, gpa, "printf twokeys", .{});
    defer res.deinit(gpa);
    try std.testing.expectEqualStrings("twokeys", res.stdout);
}

test "live: sshd AuthenticationMethods=publickey,password — the key is a partial success, the password is next" {
    // A non-root sshd without PAM cannot check a password, so the second
    // step fails here; what this pins is the protocol: sshd's FAILURE with
    // partial success after the key, our client moving on to `password`
    // because sshd now lists it, and a clean AuthenticationFailed at the end.
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{
        .authenticate = false,
        .password_auth = true,
        .extra = &.{"AuthenticationMethods=publickey,password"},
    });
    defer fx.deinit();
    var progress: userauth.AuthProgress = .{};
    const r = userauth.authenticateWith(&fx.t, gpa, fx.user, &.{
        .{ .publickey = &.{&fx.client_key} },
        .{ .password = "not-the-password" },
    }, .{ .progress = &progress });
    std.testing.expectError(error.AuthenticationFailed, r) catch |e| {
        fx.dumpLog();
        return e;
    };
    try std.testing.expect(progress.partial.contains(.publickey));
    try std.testing.expect(progress.tried.contains(.password));
    try std.testing.expect(progress.allowed.contains(.password));
    try std.testing.expect(!progress.allowed.contains(.publickey));
}

test "live: a real ssh client through our two-step server — publickey (partial), then two keyboard-interactive rounds" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try SshClient.start(gpa, threaded.io(), .{
        .askpass_script =
        \\case "$1" in *Password*) echo 'correct horse';; *code*) echo 424242;; *) exit 1;; esac
        ,
        .auth_options = "-o PreferredAuthentications=publickey,keyboard-interactive -o BatchMode=no -o NumberOfPasswordPrompts=1",
    });
    defer fx.deinit();
    var policy: TwoFactor = .{ .blob = fx.authorized_blob[0..fx.authorized_len] };
    const auth = userauth.serveUserauth(&fx.t, gpa, policy.config()) catch |e| {
        _ = fx.finish() catch null;
        fx.dumpErr();
        return e;
    };
    try std.testing.expectEqual(userauth.AuthMethod.keyboard_interactive, auth.method);
    try std.testing.expect(auth.completed.contains(.publickey));
    try connection.serveSession(&fx.t, gpa, .fromAuth(&auth, .{ .exec = info_handler, .stdin_mode = .ignore }));
    const out = try fx.finish();
    defer gpa.free(out);
    try std.testing.expect(std.mem.startsWith(u8, out, "kind=exec cmd=uname -a"));
    try std.testing.expect(std.mem.find(u8, out, " force=uptime") != null);
}

// ── hostbased, and Go's server hooks against a real ssh ────────────────────

test "loopback: hostbased — our client signs with the host key, our server checks host, user and signature" {
    const gpa = std.testing.allocator;
    const host_key = testHostKey(0x81);
    const blob = try host_key.publicBlob(gpa);
    defer gpa.free(blob);
    const Policy = struct {
        blob: []const u8,
        fn check(ctx: *anyopaque, user: []const u8, hb: *const userauth.HostbasedRequest) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return std.mem.eql(u8, user, "alice") and std.mem.eql(u8, hb.client_user, "alice") and
                std.mem.eql(u8, hb.client_host, "client.example") and std.mem.eql(u8, hb.key_blob, self.blob);
        }
    };
    var policy: Policy = .{ .blob = blob };
    const r = try loopbackAuth(&.{.{ .hostbased = .{ .key = &host_key, .client_host = "client.example.", .client_user = "alice" } }}, .{
        .hostbased = .{ .ctx = &policy, .checkFn = Policy.check },
    });
    if (r.client_err) |e| return e;
    const res = try r.server;
    try std.testing.expectEqual(userauth.AuthMethod.hostbased, res.method);
    try std.testing.expectEqual(@as(?userauth.AuthMethod, .hostbased), r.progress.succeeded);

    // Another host's key: refused, and the client has nothing left.
    const other = testHostKey(0x82);
    var why: userauth.AuthFailure = .peer_disconnected;
    const r2 = try loopbackAuth(&.{.{ .hostbased = .{ .key = &other, .client_host = "client.example.", .client_user = "alice" } }}, .{
        .hostbased = .{ .ctx = &policy, .checkFn = Policy.check },
        .failure = &why,
    });
    try std.testing.expectEqual(@as(?anyerror, error.AuthenticationFailed), r2.client_err);
    try std.testing.expect(std.meta.isError(r2.server));
    try std.testing.expectEqual(userauth.AuthFailure.unauthorized_host, why);
}

/// The Go-shaped hooks of `serveUserauth` around a real ssh's publickey
/// login: a pre-auth banner, a per-connection banner, the auth log, and a
/// `source-address` grant checked against the address we hand in.
const GoHooks = struct {
    blob: []const u8,
    perms: [1]userauth.Permissions.Option = undefined,
    logged_accept: usize = 0,
    logged_reject: usize = 0,
    last_reject: ?userauth.AuthFailure = null,

    fn pk(ctx: *anyopaque, _: *const userauth.AuthRequest, _: []const u8, key_blob: []const u8) userauth.Decision {
        const self: *GoHooks = @ptrCast(@alignCast(ctx));
        if (!std.mem.eql(u8, key_blob, self.blob)) return .reject;
        return .{ .accept = .{ .critical_options = &self.perms } };
    }
    fn preAuth(_: *anyopaque, conn: *const userauth.PreAuthConn) void {
        conn.sendBanner("pre-auth banner from the hook\n") catch {};
    }
    fn banner(_: *anyopaque, req: *const userauth.AuthRequest) ?[]const u8 {
        return if (std.mem.eql(u8, req.user, "alice")) "hello alice, per-connection banner\n" else null;
    }
    fn onAuth(ctx: *anyopaque, _: *const userauth.AuthRequest, _: []const u8, outcome: userauth.AuthOutcome) void {
        const self: *GoHooks = @ptrCast(@alignCast(ctx));
        switch (outcome) {
            .accepted => self.logged_accept += 1,
            .partial => {},
            .rejected => |w| {
                self.logged_reject += 1;
                self.last_reject = w;
            },
        }
    }
    fn config(self: *GoHooks, source_address: []const u8) userauth.AuthConfig {
        self.perms = .{.{ .name = "source-address", .value = source_address }};
        return .{
            .callbacks = .{ .publickey = .{ .ctx = self, .decideFn = pk } },
            .pre_auth = .{ .ctx = self, .onFn = preAuth },
            .banner_callback = .{ .ctx = self, .bannerFn = banner },
            .on_auth = .{ .ctx = self, .onFn = onAuth },
            .remote_address = std.Io.net.IpAddress.parse("127.0.0.1", 0) catch unreachable,
        };
    }
};

fn clientStderr(fx: *SshClient) ![]u8 {
    const p = try fx.gpa.print("{s}.err", .{fx.out_path});
    defer fx.gpa.free(p);
    return std.Io.Dir.cwd().readFileAlloc(fx.io, p, fx.gpa, .limited(1 << 20));
}

test "live: a real ssh client sees our pre-auth and per-connection banners and logs in under a source-address it meets" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try SshClient.start(gpa, threaded.io(), .{});
    defer fx.deinit();
    var hooks: GoHooks = .{ .blob = fx.authorized_blob[0..fx.authorized_len] };
    const auth = userauth.serveUserauth(&fx.t, gpa, hooks.config("10.0.0.0/8,127.0.0.0/8")) catch |e| {
        _ = fx.finish() catch null;
        fx.dumpErr();
        return e;
    };
    try std.testing.expectEqual(userauth.AuthMethod.publickey, auth.method);
    try std.testing.expectEqual(@as(usize, 1), hooks.logged_accept);
    try connection.serveSession(&fx.t, gpa, .fromAuth(&auth, .{ .exec = info_handler, .stdin_mode = .ignore }));
    const out = try fx.finish();
    defer gpa.free(out);
    try std.testing.expect(std.mem.startsWith(u8, out, "kind=exec cmd=uname -a"));
    const err_text = try clientStderr(fx);
    defer gpa.free(err_text);
    try std.testing.expect(std.mem.find(u8, err_text, "pre-auth banner from the hook") != null);
    try std.testing.expect(std.mem.find(u8, err_text, "hello alice, per-connection banner") != null);
}

test "live: a real ssh client is refused by a source-address its address does not meet, with the right key" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try SshClient.start(gpa, threaded.io(), .{});
    defer fx.deinit();
    var hooks: GoHooks = .{ .blob = fx.authorized_blob[0..fx.authorized_len] };
    var why: userauth.AuthFailure = .peer_disconnected;
    var cfg = hooks.config("192.0.2.0/24");
    cfg.failure = &why;
    try std.testing.expect(std.meta.isError(userauth.serveUserauth(&fx.t, gpa, cfg)));
    const out = try fx.finish();
    defer gpa.free(out);
    // ssh gave up: no command output, a non-zero status.
    try std.testing.expect(std.mem.startsWith(u8, out, "255"));
    try std.testing.expectEqual(userauth.AuthFailure.source_address_denied, why);
    try std.testing.expectEqual(@as(usize, 0), hooks.logged_accept);
    try std.testing.expectEqual(@as(?userauth.AuthFailure, .source_address_denied), hooks.last_reject);
}

// ── ssh-mldsa44-ed25519: our client <-> our server ─────────────────────────

const mldsa_ed25519 = @import("mldsa_ed25519.zig");

const HybridLoopback = struct {
    want: []const u8,
    port: u16,
    user_key: *const server.HostKey,
    seen_host_key_type: [32]u8 = undefined,
    seen_len: usize = 0,
    negotiated_ok: bool = false,
    err: ?anyerror = null,

    fn verify(ctx: *anyopaque, info: transport.HostKeyInfo) transport.HostKeyVerdict {
        const self: *HybridLoopback = @ptrCast(@alignCast(ctx));
        self.seen_len = @min(info.key_type.len, self.seen_host_key_type.len);
        @memcpy(self.seen_host_key_type[0..self.seen_len], info.key_type[0..self.seen_len]);
        return .accept;
    }

    fn run(self: *HybridLoopback, io: std.Io) void {
        self.client(io) catch |e| {
            self.err = e;
        };
    }

    fn client(self: *HybridLoopback, io: std.Io) !void {
        const gpa = std.testing.allocator;
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", self.port);
        const stream = try addr.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [32 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var t = try transport.connect(&sr.interface, &sw.interface, gpa, .{
            .verifier = .{ .ctx = self, .verifyFn = verify },
            .host = "127.0.0.1",
        });
        defer t.deinit();
        self.negotiated_ok = std.mem.eql(u8, t.negotiated.?.host_key, self.want);
        try userauth.authenticate(&t, gpa, "alice", self.user_key);
    }
};

const HybridGate = struct {
    want: []const u8,
    algorithm: [32]u8 = undefined,
    algorithm_len: usize = 0,

    fn check(ctx: *anyopaque, _: []const u8, algorithm: []const u8, key_blob: []const u8) bool {
        const self: *HybridGate = @ptrCast(@alignCast(ctx));
        self.algorithm_len = @min(algorithm.len, self.algorithm.len);
        @memcpy(self.algorithm[0..self.algorithm_len], algorithm[0..self.algorithm_len]);
        return std.mem.eql(u8, key_blob, self.want);
    }
};

fn hybridLoopback(want: []const u8, host_keys: []const server.HostKey, user_key: *const server.HostKey, authorized: []const u8) !struct {
    client_err: ?anyerror,
    host_key_type_ok: bool,
    negotiated_ok: bool,
    algorithm_ok: bool,
    server: anyerror!userauth.AuthResult,
} {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var port: u16 = 0;
    var listener = try listenLoopback(io, &port);
    defer listener.deinit(io);
    var c: HybridLoopback = .{ .want = want, .port = port, .user_key = user_key };
    const th = try std.Thread.spawn(.{}, HybridLoopback.run, .{ &c, io });
    var joined = false;
    defer if (!joined) th.join();
    const stream = try acceptBounded(io, &listener, 30_000);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    var gate: HybridGate = .{ .want = authorized };
    var t = server.accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = host_keys }) catch |e| {
        stream.close(io);
        return e;
    };
    const r = userauth.serveUserauth(&t, gpa, .{ .authorized_key = .{ .ctx = &gate, .checkFn = HybridGate.check } });
    t.deinit();
    stream.close(io);
    th.join();
    joined = true;
    return .{
        .client_err = c.err,
        .host_key_type_ok = std.mem.eql(u8, c.seen_host_key_type[0..c.seen_len], want),
        .negotiated_ok = c.negotiated_ok,
        .algorithm_ok = std.mem.eql(u8, gate.algorithm[0..gate.algorithm_len], want),
        .server = r,
    };
}

test "loopback: a hybrid host key is negotiated and verified, a hybrid user key authenticates" {
    const t = std.testing;
    const gpa = t.allocator;
    // The server also holds an ecdsa-p384 key: the client's order (hybrid
    // ahead of P-384) decides. The OpenSSH-made user key goes through
    // `fromOpenSSH`.
    const p384 = server.HostKey{ .ecdsa_p384 = try std.crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair.generateDeterministic(@splat(0x38)) };
    const hybrid_host = server.HostKey{ .mldsa44_ed25519 = try .fromSeed(&@as([64]u8, @splat(0x61))) };
    var user: server.HostKey = undefined;
    try user.fromOpenSSH(@import("hostkey_vectors.zig").mldsa44_ed25519_key, null);
    const blob = try user.publicBlob(gpa);
    defer gpa.free(blob);

    const r = try hybridLoopback(mldsa_ed25519.name, &.{ p384, hybrid_host }, &user, blob);
    if (r.client_err) |e| {
        std.debug.print("hybrid loopback: client {t}, server {any}\n", .{ e, r.server });
        return e;
    }
    _ = r.server catch |e| {
        std.debug.print("hybrid loopback: server {t}\n", .{e});
        return e;
    };
    try t.expect(r.host_key_type_ok);
    try t.expect(r.negotiated_ok);
    try t.expect(r.algorithm_ok);

    // Teeth: a hybrid user key the server does not authorize is refused.
    const stranger = server.HostKey{ .mldsa44_ed25519 = try .fromSeed(&@as([64]u8, @splat(0x62))) };
    const refused = try hybridLoopback(mldsa_ed25519.name, &.{hybrid_host}, &stranger, blob);
    try t.expect(refused.client_err != null);
    try t.expect(std.meta.isError(refused.server));
}

test "loopback: a ssh-mldsa87-p384 host key and user key; the exchange and the request are longer than the small packet frame" {
    const t = std.testing;
    const host = server.HostKey{ .mldsa87_p384 = try .fromSeed(&@splat(0x63)) };
    const p384 = server.HostKey{ .ecdsa_p384 = try std.crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair.generateDeterministic(@splat(0x38)) };
    var user: server.HostKey = undefined;
    try user.fromOpenSSH(@import("hostkey_vectors.zig").mldsa87_p384_key, null);
    const blob = try user.publicBlob(t.allocator);
    defer t.allocator.free(blob);
    const r = try hybridLoopback("ssh-mldsa87-p384", &.{ p384, host }, &user, blob);
    if (r.client_err) |e| return e;
    _ = try r.server;
    try t.expect(r.host_key_type_ok and r.negotiated_ok and r.algorithm_ok);
}

// ── which of a server's several host keys a client sees ───────────────────

/// A client with `verifier` against a server that holds `host_keys`, and one
/// re-exchange after it. What was negotiated each time.
const KeyOnFile = struct {
    port: u16,
    verifier: transport.HostKeyVerifier,
    host_key_algorithms: []const []const u8,
    first: []const u8 = "",
    again: []const u8 = "",
    err: ?anyerror = null,

    fn run(self: *KeyOnFile, io: std.Io) void {
        self.client(io) catch |e| {
            self.err = e;
        };
    }

    fn client(self: *KeyOnFile, io: std.Io) !void {
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", self.port);
        const stream = try addr.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [32 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var t = transport.Transport.init(&sr.interface, &sw.interface);
        defer t.deinit();
        t.algorithms.host_keys = self.host_key_algorithms;
        try t.clientHandshake(std.testing.allocator, .{ .verifier = self.verifier, .host = "box.lan" });
        self.first = t.negotiated.?.host_key;
        try t.rekey();
        self.again = t.negotiated.?.host_key;
    }

    fn against(host_keys: []const server.HostKey, verifier: transport.HostKeyVerifier, algorithms: []const []const u8) !KeyOnFile {
        const gpa = std.testing.allocator;
        var threaded = std.Io.Threaded.init(gpa, .{});
        defer threaded.deinit();
        const io = threaded.io();
        var port: u16 = 0;
        var listener = try listenLoopback(io, &port);
        defer listener.deinit(io);
        var c: KeyOnFile = .{ .port = port, .verifier = verifier, .host_key_algorithms = algorithms };
        const th = try std.Thread.spawn(.{}, run, .{ &c, io });
        {
            defer th.join();
            const stream = try acceptBounded(io, &listener, 30_000);
            defer stream.close(io);
            var rbuf: [32 * 1024]u8 = undefined;
            var wbuf: [32 * 1024]u8 = undefined;
            var sr = stream.reader(io, &rbuf);
            var sw = stream.writer(io, &wbuf);
            // A client that refuses the key is what some of the cases are about.
            if (server.accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = host_keys })) |accepted| {
                var t = accepted;
                defer t.deinit();
                var buf: [32 * 1024]u8 = undefined;
                // Answers the re-exchange, and ends with the client.
                if (t.recvPacket(&buf)) |_| {} else |_| {}
            } else |_| {}
        }
        return c;
    }
};

test "loopback: a server with several host keys shows the one on file, in a re-exchange too; to a new client the first of the default order" {
    const t = std.testing;
    const gpa = t.allocator;
    const knownhosts = @import("knownhosts.zig");
    const ed = server.HostKey{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x64)) };
    const p384 = server.HostKey{ .ecdsa_p384 = try std.crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair.generateDeterministic(@splat(0x38)) };
    const both = [_]server.HostKey{ ed, p384 };
    const blob = try ed.publicBlob(gpa);
    defer gpa.free(blob);
    var b64: [128]u8 = undefined;
    const text = try std.mem.concat(gpa, u8, &.{ "box.lan ssh-ed25519 ", std.base64.standard.Encoder.encode(&b64, blob), "\n" });
    defer gpa.free(text);
    const defaults: []const []const u8 = &transport.server_host_key_algorithms;

    // Nothing on file, and no word about it: P-384 goes ahead of Ed25519.
    const new = try KeyOnFile.against(&both, accept_any_host_key.verifier, defaults);
    if (new.err) |e| return e;
    try t.expectEqualStrings("ecdsa-sha2-nistp384", new.first);
    try t.expectEqualStrings("ecdsa-sha2-nistp384", new.again);

    // The file has the Ed25519 key, whoever reads it.
    var kh: knownhosts.KnownHosts = .{ .text = text };
    var fixed: knownhosts.FixedHostKey = .{ .blob = blob };
    var checker: certs.CertChecker = .{ .clock = .{ .nowFn = CertClock.now }, .host_key_fallback = kh.verifier() };
    for ([_]transport.HostKeyVerifier{ kh.verifier(), fixed.verifier(), checker.hostKeyVerifier() }) |v| {
        const got = try KeyOnFile.against(&both, v, if (v.ctx == @as(*anyopaque, &checker)) &(certs.algorithm_names ++ transport.server_host_key_algorithms) else defaults);
        if (got.err) |e| return e;
        try t.expectEqualStrings("ssh-ed25519", got.first);
        try t.expectEqualStrings("ssh-ed25519", got.again);
    }

    // Without the verifier's word the same file refuses the same server.
    var mute = kh.verifier();
    mute.knownFn = null;
    const refused = try KeyOnFile.against(&both, mute, defaults);
    try t.expectEqual(@as(?anyerror, error.HostKeyVerificationFailed), refused.err);

    // What is on file is asked for first and not instead: a name that the
    // caller left out stays out.
    const without = try KeyOnFile.against(&both, kh.verifier(), &.{"ecdsa-sha2-nistp384"});
    try t.expectEqual(@as(?anyerror, error.HostKeyVerificationFailed), without.err);
}

test "CertChecker: certificate algorithms lead where a CA is trusted, with the fallback's keys; one that cannot tell leaves the order alone" {
    const t = std.testing;
    const knownhosts = @import("knownhosts.zig");
    const ed = server.HostKey{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x64)) };
    const blob = try ed.publicBlob(t.allocator);
    defer t.allocator.free(blob);
    var fixed: knownhosts.FixedHostKey = .{ .blob = blob };
    const Ca = struct {
        fn check(_: *anyopaque, _: ssh_keys.PublicKey, _: []const u8, _: u16) bool {
            return true;
        }
        fn has(_: *anyopaque, host: []const u8, port: u16) bool {
            return port == 22 and std.mem.eql(u8, host, "box.lan");
        }
    };
    const names = [_][]const u8{ "ecdsa-sha2-nistp384", "ssh-ed25519", "ecdsa-sha2-nistp384-cert-v01@openssh.com" };
    const Case = struct {
        ca: ?certs.CertChecker.HostAuthorityCheck = .{ .checkFn = Ca.check, .hasFn = Ca.has },
        host: []const u8 = "box.lan",
        fallback: ?transport.HostKeyVerifier,
        want: [names.len]bool,
    };
    for ([_]Case{
        .{ .fallback = null, .want = .{ false, false, true } },
        .{ .fallback = fixed.verifier(), .want = .{ false, true, true } },
        .{ .fallback = accept_any_host_key.verifier, .want = @splat(false) },
        // No CA for the host, or none at all: a certificate would be refused.
        .{ .host = "new.lan", .fallback = fixed.verifier(), .want = .{ false, true, false } },
        .{ .ca = null, .fallback = fixed.verifier(), .want = .{ false, true, false } },
        .{ .ca = .{ .checkFn = Ca.check }, .fallback = fixed.verifier(), .want = @splat(false) },
    }) |c| {
        var checker: certs.CertChecker = .{ .clock = .{ .nowFn = CertClock.now }, .is_host_authority = c.ca, .host_key_fallback = c.fallback };
        const v = checker.hostKeyVerifier();
        var known: [names.len]bool = @splat(false);
        v.knownFn.?(v.ctx, c.host, 22, &names, &known);
        try t.expectEqual(c.want, known);
    }
}

// ── OpenSSH certificates: our client <-> our server ────────────────────────

const certs = @import("certs.zig");
const ssh_keys = @import("keys.zig");

const CertClock = struct {
    fn now(_: *anyopaque) i64 {
        return 1_800_000_000; // 2027-01-15
    }
};

const TrustOne = struct {
    ca: []const u8,
    host_asked: bool = false,

    fn user(ctx: *anyopaque, ca: ssh_keys.PublicKey) bool {
        const self: *TrustOne = @ptrCast(@alignCast(ctx));
        return std.mem.eql(u8, ca.blob, self.ca);
    }
    fn host(ctx: *anyopaque, ca: ssh_keys.PublicKey, h: []const u8, _: u16) bool {
        const self: *TrustOne = @ptrCast(@alignCast(ctx));
        self.host_asked = true;
        return std.mem.eql(u8, h, "127.0.0.1") and std.mem.eql(u8, ca.blob, self.ca);
    }
};

const CertLoopback = struct {
    port: u16,
    ca_blob: []const u8,
    user_key: *const server.HostKey,
    user_cert: []const u8,
    negotiated: [64]u8 = undefined,
    negotiated_len: usize = 0,
    host_check: ?certs.CheckError = null,
    err: ?anyerror = null,

    fn run(self: *CertLoopback, io: std.Io) void {
        self.client(io) catch |e| {
            self.err = e;
        };
    }

    fn client(self: *CertLoopback, io: std.Io) !void {
        const gpa = std.testing.allocator;
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", self.port);
        const stream = try addr.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [32 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var trust: TrustOne = .{ .ca = self.ca_blob };
        var checker: certs.CertChecker = .{
            .clock = .{ .nowFn = CertClock.now },
            .is_host_authority = .{ .ctx = &trust, .checkFn = TrustOne.host },
        };
        var t = transport.Transport.init(&sr.interface, &sw.interface);
        defer t.deinit();
        t.algorithms.host_keys = &(certs.algorithm_names ++ transport.server_host_key_algorithms);
        t.clientHandshake(gpa, .{ .verifier = checker.hostKeyVerifier(), .host = "127.0.0.1" }) catch |e| {
            self.host_check = checker.last_error;
            return e;
        };
        const n = t.negotiated.?.host_key;
        self.negotiated_len = @min(n.len, self.negotiated.len);
        @memcpy(self.negotiated[0..self.negotiated_len], n[0..self.negotiated_len]);
        var ks = try userauth.KeySigner.init(gpa, self.user_key, self.user_cert);
        const signers = [_]userauth.Signer{ks.signer()};
        try userauth.authenticateWith(&t, gpa, "alice", &.{.{ .signers = &signers }}, .{});
    }
};

fn certLoopback(
    host_key: *const server.HostKey,
    host_cert: []const u8,
    ca_blob: []const u8,
    user_key: *const server.HostKey,
    user_cert: []const u8,
) !struct { client: CertLoopback, server: anyerror!userauth.AuthResult, why: ?certs.CheckError, crit: [64]u8, crit_len: usize } {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var port: u16 = 0;
    var listener = try listenLoopback(io, &port);
    defer listener.deinit(io);
    var c: CertLoopback = .{ .port = port, .ca_blob = ca_blob, .user_key = user_key, .user_cert = user_cert };
    const th = try std.Thread.spawn(.{}, CertLoopback.run, .{ &c, io });
    var joined = false;
    defer if (!joined) th.join();
    const stream = try acceptBounded(io, &listener, 30_000);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    const host_keys: []const server.HostKey = host_key[0..1];
    const hcs = [_]server.HostCertificate{.{ .key = &host_keys[0], .certificate = host_cert }};
    var trust: TrustOne = .{ .ca = ca_blob };
    var checker: certs.CertChecker = .{
        .clock = .{ .nowFn = CertClock.now },
        .is_user_authority = .{ .ctx = &trust, .checkFn = TrustOne.user },
        .supported_critical_options = &.{"force-command"},
    };
    var t = server.accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = host_keys, .host_certificates = &hcs }) catch |e| {
        stream.close(io);
        th.join();
        joined = true;
        return .{ .client = c, .server = e, .why = null, .crit = undefined, .crit_len = 0 };
    };
    const r = userauth.serveUserauth(&t, gpa, .{ .callbacks = .{ .publickey = checker.publickeyCallback() } });
    var crit: [64]u8 = undefined;
    var crit_len: usize = 0;
    if (r) |res| {
        if (res.permissions.criticalOption("force-command")) |v| {
            crit_len = @min(v.len, crit.len);
            @memcpy(crit[0..crit_len], v[0..crit_len]);
        }
    } else |_| {}
    t.deinit();
    stream.close(io);
    th.join();
    joined = true;
    return .{ .client = c, .server = r, .why = checker.last_error, .crit = crit, .crit_len = crit_len };
}

test "loopback: a host certificate is negotiated and checked, a user certificate authenticates with its grant" {
    const t = std.testing;
    const gpa = t.allocator;
    const ca = testHostKey(0x70);
    const ca_blob = try ca.publicBlob(gpa);
    defer gpa.free(ca_blob);
    const host = [_]server.HostKey{testHostKey(0x71)};
    const hb = try host[0].publicBlob(gpa);
    defer gpa.free(hb);
    const user = testHostKey(0x72);
    const ub = try user.publicBlob(gpa);
    defer gpa.free(ub);
    const host_cert = try certs.sign(gpa, try ssh_keys.PublicKey.parse(hb), .{ .nonce = "host-nonce", .cert_type = .host, .principals = &.{"127.0.0.1"} }, &ca, null);
    defer gpa.free(host_cert);
    const user_cert = try certs.sign(gpa, try ssh_keys.PublicKey.parse(ub), .{
        .nonce = "user-nonce",
        .cert_type = .user,
        .principals = &.{"alice"},
        .critical_options = &.{.{ .name = "force-command", .value = "uptime" }},
    }, &ca, null);
    defer gpa.free(user_cert);

    const r = try certLoopback(&host[0], host_cert, ca_blob, &user, user_cert);
    if (r.client.err) |e| {
        std.debug.print("cert loopback: client {t} (host check {any}), server {any} ({any})\n", .{ e, r.client.host_check, r.server, r.why });
        return e;
    }
    const res = try r.server;
    try t.expectEqual(userauth.AuthMethod.publickey, res.method);
    try t.expectEqualStrings("ssh-ed25519-cert-v01@openssh.com", r.client.negotiated[0..r.client.negotiated_len]);
    try t.expectEqualStrings("uptime", r.crit[0..r.crit_len]);

    // Teeth 1: a user certificate for another principal is refused.
    const bob_cert = try certs.sign(gpa, try ssh_keys.PublicKey.parse(ub), .{ .nonce = "n", .cert_type = .user, .principals = &.{"bob"} }, &ca, null);
    defer gpa.free(bob_cert);
    const r2 = try certLoopback(&host[0], host_cert, ca_blob, &user, bob_cert);
    try t.expect(r2.client.err != null);
    try t.expect(std.meta.isError(r2.server));
    try t.expectEqual(@as(?certs.CheckError, error.PrincipalNotAllowed), r2.why);

    // Teeth 2: a host certificate by another CA is refused by the client.
    const rogue = testHostKey(0x73);
    const rogue_cert = try certs.sign(gpa, try ssh_keys.PublicKey.parse(hb), .{ .nonce = "n", .cert_type = .host, .principals = &.{"127.0.0.1"} }, &rogue, null);
    defer gpa.free(rogue_cert);
    const r3 = try certLoopback(&host[0], rogue_cert, ca_blob, &user, user_cert);
    try t.expectEqual(@as(?anyerror, error.HostKeyVerificationFailed), r3.client.err);
    try t.expectEqual(@as(?certs.CheckError, error.UnknownAuthority), r3.client.host_check);

    // Teeth 3: a certificate signed for another key cannot be presented by
    // this one (the server checks it at configuration time).
    const other = testHostKey(0x74);
    const ob = try other.publicBlob(gpa);
    defer gpa.free(ob);
    const wrong_cert = try certs.sign(gpa, try ssh_keys.PublicKey.parse(ob), .{ .nonce = "n", .cert_type = .host, .principals = &.{"p"} }, &ca, null);
    defer gpa.free(wrong_cert);
    const r4 = try certLoopback(&host[0], wrong_cert, ca_blob, &user, user_cert);
    try t.expectError(error.UnsupportedAlgorithm, r4.server);
}

// ── OpenSSH certificates against OpenSSH (live) ────────────────────────────

/// `ssh-keygen -s ca -I id [-n principals] [-h] [opts…] key.pub` -> key-cert.pub.
fn certSign(io: std.Io, ca_path: []const u8, pub_path: []const u8, host: bool, principals: []const u8, extra: []const []const u8) !void {
    var argv_buf: [24][]const u8 = undefined;
    var n: usize = 0;
    for ([_][]const u8{ "ssh-keygen", "-q", "-s", ca_path, "-I", "zig-ssh-cert", "-z", "4242" }) |a| {
        argv_buf[n] = a;
        n += 1;
    }
    // No `-n`: a certificate valid for any principal (`-n ""` is refused).
    if (principals.len != 0) {
        argv_buf[n] = "-n";
        argv_buf[n + 1] = principals;
        n += 2;
    }
    if (host) {
        argv_buf[n] = "-h";
        n += 1;
    }
    for (extra) |a| {
        argv_buf[n] = a;
        n += 1;
    }
    argv_buf[n] = pub_path;
    n += 1;
    var child = std.process.spawn(io, .{ .argv = argv_buf[0..n], .stdout = .ignore, .stderr = .ignore }) catch return error.SkipZigTest;
    switch (child.wait(io) catch return error.SkipZigTest) {
        .exited => |c| if (c != 0) return error.SkipZigTest,
        else => return error.SkipZigTest,
    }
}

/// The blob of a `.pub` / `-cert.pub` line (`type base64 comment`), allocated.
fn readPubBlob(gpa: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    const text = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(64 * 1024)) catch return error.SkipZigTest;
    defer gpa.free(text);
    var it = std.mem.tokenizeAny(u8, text, " \n");
    _ = it.next() orelse return error.SkipZigTest;
    const b64 = it.next() orelse return error.SkipZigTest;
    const dec = std.base64.standard.Decoder;
    const out = try gpa.alloc(u8, try dec.calcSizeForSlice(b64));
    errdefer gpa.free(out);
    try dec.decode(out, b64);
    return out;
}

test "live: ssh-keygen certificates parse field by field and verify under the CA ssh-keygen used" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const dir = try makeWorkDir(gpa, io, "certparse");
    defer {
        std.Io.Dir.cwd().deleteTree(io, dir) catch {};
        gpa.free(dir);
    }
    const ca_path = try gpa.print("{s}/ca", .{dir});
    defer gpa.free(ca_path);
    try keygen(io, "ed25519", ca_path);
    const ca_pub = try gpa.print("{s}/ca.pub", .{dir});
    defer gpa.free(ca_pub);
    const ca_blob = try readPubBlob(gpa, io, ca_pub);
    defer gpa.free(ca_blob);
    // Every key type, as a user certificate with options, under an ed25519
    // CA; then an rsa CA (ssh-keygen signs with rsa-sha2-512 by default).
    for ([_][]const u8{ "ed25519", "ecdsa", "ecdsa384", "ecdsa521", "rsa" }) |kt| {
        const k = try gpa.print("{s}/k-{s}", .{ dir, kt });
        defer gpa.free(k);
        try keygen(io, kt, k);
        const kp = try gpa.print("{s}.pub", .{k});
        defer gpa.free(kp);
        try certSign(io, ca_path, kp, false, "alice,bob", &.{ "-V", "20260101000000:20300101000000", "-O", "clear", "-O", "force-command=/bin/date", "-O", "source-address=192.0.2.0/24", "-O", "permit-pty" });
        const cp = try gpa.print("{s}-cert.pub", .{k});
        defer gpa.free(cp);
        const blob = try readPubBlob(gpa, io, cp);
        defer gpa.free(blob);
        const key_blob = try readPubBlob(gpa, io, kp);
        defer gpa.free(key_blob);
        var cert: certs.Certificate = undefined;
        try cert.parse(blob);
        try std.testing.expectEqualSlices(u8, key_blob, cert.key().blob);
        try std.testing.expectEqual(certs.CertType.user, cert.cert_type);
        try std.testing.expectEqual(@as(u64, 4242), cert.serial);
        try std.testing.expectEqualStrings("zig-ssh-cert", cert.key_id);
        try std.testing.expect(cert.allowsPrincipal("bob") and !cert.allowsPrincipal("carol"));
        try std.testing.expectEqualSlices(u8, ca_blob, cert.signature_key.blob);
        var oi = cert.criticalOptions();
        const o1 = oi.next().?;
        try std.testing.expectEqualStrings("force-command", o1.name);
        try std.testing.expectEqualStrings("/bin/date", o1.value);
        const o2 = oi.next().?;
        try std.testing.expectEqualStrings("source-address", o2.name);
        try std.testing.expectEqualStrings("192.0.2.0/24", o2.value);
        try std.testing.expectEqual(@as(?certs.Option, null), oi.next());
        var ei = cert.extensions();
        try std.testing.expectEqualStrings("permit-pty", ei.next().?.name);
        try std.testing.expectEqual(@as(?certs.Option, null), ei.next());
        try cert.verifySignature();
        // The validity window ssh-keygen wrote (local time, so only the
        // order and the year range are pinned).
        try std.testing.expect(cert.valid_after > 1_760_000_000 and cert.valid_after < cert.valid_before and cert.valid_before < 1_900_000_000);
        // A bit flipped in the key id breaks the CA signature.
        const bad = try gpa.dupe(u8, blob);
        defer gpa.free(bad);
        const at = std.mem.find(u8, bad, "zig-ssh-cert").?;
        bad[at] ^= 1;
        var bc: certs.Certificate = undefined;
        try bc.parse(bad);
        try std.testing.expectError(error.BadSignature, bc.verifySignature());
    }
    {
        const rca = try gpa.print("{s}/rca", .{dir});
        defer gpa.free(rca);
        try keygen(io, "rsa", rca);
        const k = try gpa.print("{s}/k-host", .{dir});
        defer gpa.free(k);
        try keygen(io, "ed25519", k);
        const kp = try gpa.print("{s}.pub", .{k});
        defer gpa.free(kp);
        try certSign(io, rca, kp, true, "", &.{}); // no `-n`: ssh-keygen warns, and signs
        const cp = try gpa.print("{s}-cert.pub", .{k});
        defer gpa.free(cp);
        const blob = try readPubBlob(gpa, io, cp);
        defer gpa.free(blob);
        var cert: certs.Certificate = undefined;
        try cert.parse(blob);
        try std.testing.expectEqual(certs.CertType.host, cert.cert_type);
        try std.testing.expectEqual(@as(u64, certs.time_infinity), cert.valid_before);
        try std.testing.expectEqual(@as(usize, 0), cert.principals_raw.len);
        try std.testing.expect(!cert.allowsPrincipal("anything"));
        var sc = messages.Cursor{ .b = cert.signature };
        try std.testing.expectEqualStrings("rsa-sha2-512", try sc.string());
        try cert.verifySignature();
    }
}

test "live: our client — sshd with a host certificate and TrustedUserCAKeys, a user certificate logs in" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const cwd = std.Io.Dir.cwd();
    const sshd_path = "/usr/sbin/sshd";
    cwd.access(io, sshd_path, .{}) catch return error.SkipZigTest;
    const user = currentUser() orelse return error.SkipZigTest;
    const dir = try makeWorkDir(gpa, io, "certsshd");
    defer {
        cwd.deleteTree(io, dir) catch {};
        gpa.free(dir);
    }
    const p = struct {
        fn at(a: std.mem.Allocator, d: []const u8, name: []const u8) ![]u8 {
            return a.print("{s}/{s}", .{ d, name });
        }
    };
    const ca = try p.at(gpa, dir, "ca");
    defer gpa.free(ca);
    const hk = try p.at(gpa, dir, "hk");
    defer gpa.free(hk);
    const ck = try p.at(gpa, dir, "ck");
    defer gpa.free(ck);
    try keygen(io, "ed25519", ca);
    try keygen(io, "ecdsa384", hk);
    try keygen(io, "ed25519", ck);
    const hk_pub = try p.at(gpa, dir, "hk.pub");
    defer gpa.free(hk_pub);
    const ck_pub = try p.at(gpa, dir, "ck.pub");
    defer gpa.free(ck_pub);
    try certSign(io, ca, hk_pub, true, "127.0.0.1", &.{});
    try certSign(io, ca, ck_pub, false, user, &.{});
    const ca_pub = try p.at(gpa, dir, "ca.pub");
    defer gpa.free(ca_pub);
    const ca_blob = try readPubBlob(gpa, io, ca_pub);
    defer gpa.free(ca_blob);
    const ck_cert_path = try p.at(gpa, dir, "ck-cert.pub");
    defer gpa.free(ck_cert_path);
    const ck_cert = try readPubBlob(gpa, io, ck_cert_path);
    defer gpa.free(ck_cert);
    var client_key: userauth.AuthKey = undefined;
    {
        const text = cwd.readFileAlloc(io, ck, gpa, .limited(16384)) catch return error.SkipZigTest;
        defer gpa.free(text);
        try userauth.AuthKey.fromOpenSSH(&client_key, text, null);
    }

    var portbuf: [2]u8 = undefined;
    fillRandom(&portbuf);
    const port: u16 = 20000 + (std.mem.readInt(u16, &portbuf, .big) % 20000);
    const port_opt = try gpa.print("Port={d}", .{port});
    defer gpa.free(port_opt);
    const hc_opt = try gpa.print("HostCertificate={s}/hk-cert.pub", .{dir});
    defer gpa.free(hc_opt);
    const ca_opt = try gpa.print("TrustedUserCAKeys={s}", .{ca_pub});
    defer gpa.free(ca_opt);
    const log_path = try p.at(gpa, dir, "sshd.log");
    defer gpa.free(log_path);
    var child = std.process.spawn(io, .{
        .argv = &.{
            "/usr/bin/setpriv", "--pdeathsig",              "KILL", "--",                        sshd_path, "-D",                              "-E", log_path,                       "-f", "/dev/null",    "-h", hk,
            "-o",               port_opt,                   "-o",   "ListenAddress=127.0.0.1",   "-o",      "UsePAM=no",                       "-o", "StrictModes=no",               "-o", "PidFile=none", "-o", "LogLevel=VERBOSE",
            "-o",               "PubkeyAuthentication=yes", "-o",   "PasswordAuthentication=no", "-o",      "KbdInteractiveAuthentication=no", "-o", "AuthorizedKeysFile=/dev/null", "-o", hc_opt,         "-o", ca_opt,
        },
        .stdout = .ignore,
        .stderr = .ignore,
    }) catch return error.SkipZigTest;
    defer child.kill(io);
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    const stream: std.Io.net.Stream = blk: {
        var tries: usize = 0;
        while (tries < 60) : (tries += 1) {
            if (addr.connect(io, .{ .mode = .stream })) |s| break :blk s else |_| {}
            var ts = std.os.linux.timespec{ .sec = 0, .nsec = 50 * std.time.ns_per_ms };
            _ = std.os.linux.nanosleep(&ts, null);
        }
        return error.SkipZigTest;
    };
    defer stream.close(io);
    const rbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(rbuf);
    const wbuf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(wbuf);
    var sr = stream.reader(io, rbuf);
    var sw = stream.writer(io, wbuf);
    const Now = struct {
        fn now(_: *anyopaque) i64 {
            var ts: std.os.linux.timespec = undefined;
            _ = std.os.linux.clock_gettime(.REALTIME, &ts);
            return ts.sec;
        }
    };
    var trust: TrustOne = .{ .ca = ca_blob };
    var checker: certs.CertChecker = .{ .clock = .{ .nowFn = Now.now }, .is_host_authority = .{ .ctx = &trust, .checkFn = TrustOne.host } };
    var t = transport.Transport.init(&sr.interface, &sw.interface);
    defer t.deinit();
    t.algorithms.host_keys = &(certs.algorithm_names ++ transport.server_host_key_algorithms);
    t.keep_session_bind = true;
    t.clientHandshake(gpa, .{ .verifier = checker.hostKeyVerifier(), .host = "127.0.0.1", .port = port }) catch |e| {
        std.debug.print("host cert: {t} ({any})\n", .{ e, checker.last_error });
        return e;
    };
    try std.testing.expectEqualStrings("ecdsa-sha2-nistp384-cert-v01@openssh.com", t.negotiated.?.host_key);
    // session-bind keeps the certificate as the host key; the signature is
    // the certified key's over the session id.
    {
        const bind = t.sessionBind() orelse return error.TestUnexpectedResult;
        var cert: certs.Certificate = undefined;
        try cert.parse(bind.host_key);
        try std.testing.expectEqualStrings("ecdsa-sha2-nistp384-cert-v01@openssh.com", cert.type_name);
        const certified = cert.key();
        try (try ssh_keys.PublicKey.parse(certified.blob)).verify(bind.signature, bind.session_id);
    }
    try std.testing.expect(trust.host_asked);
    var ks = try userauth.KeySigner.init(gpa, &client_key, ck_cert);
    const signers = [_]userauth.Signer{ks.signer()};
    var progress: userauth.AuthProgress = .{};
    userauth.authenticateWith(&t, gpa, user, &.{.{ .signers = &signers }}, .{ .progress = &progress }) catch |e| {
        std.debug.print("user cert refused by sshd: {t}\n", .{e});
        return e;
    };
    var res = try connection.exec(&t, gpa, "echo cert-ok", .{});
    defer res.deinit(gpa);
    try std.testing.expectEqualStrings("cert-ok\n", res.stdout);

    // Teeth: the plain key without its certificate is refused (no
    // authorized_keys at all).
    const stream2 = try addr.connect(io, .{ .mode = .stream });
    defer stream2.close(io);
    var sr2 = stream2.reader(io, rbuf);
    var sw2 = stream2.writer(io, wbuf);
    var t2 = try transport.connect(&sr2.interface, &sw2.interface, gpa, accept_any_host_key);
    defer t2.deinit();
    var plain = try userauth.KeySigner.init(gpa, &client_key, null);
    const plain_signers = [_]userauth.Signer{plain.signer()};
    try std.testing.expectError(error.AuthenticationFailed, userauth.authenticateWith(&t2, gpa, user, &.{.{ .signers = &plain_signers }}, .{}));
}

const echo_command_handler: connection.CommandHandler = .{ .runFn = struct {
    fn f(_: *anyopaque, gpa: std.mem.Allocator, _: []const u8, command: []const u8, _: []const u8, stdout: *std.ArrayList(u8), _: *std.ArrayList(u8)) connection.CommandError!u32 {
        try stdout.appendSlice(gpa, command);
        try stdout.append(gpa, '\n');
        return 0;
    }
}.f };

test "live: OpenSSH ssh — our host certificate passes @cert-authority, its ssh-keygen user certificate logs in with the grant" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try SshClient.start(gpa, threaded.io(), .{ .cert = true, .remote = "'echo hi'" });
    defer fx.deinit();
    // ssh orders the certificate algorithm first because known_hosts names
    // a CA for this host; StrictHostKeyChecking=yes would have refused a
    // plain key (no known_hosts entry for it).
    try std.testing.expectEqualStrings("ssh-ed25519-cert-v01@openssh.com", fx.t.negotiated.?.host_key);
    var trust: TrustOne = .{ .ca = fx.ca_blob[0..fx.ca_len] };
    var checker: certs.CertChecker = .{
        .clock = .{ .nowFn = CertClock.now },
        .is_user_authority = .{ .ctx = &trust, .checkFn = TrustOne.user },
        .supported_critical_options = &.{"force-command"},
    };
    const auth = userauth.serveUserauth(&fx.t, gpa, .{ .callbacks = .{ .publickey = checker.publickeyCallback() } }) catch |e| {
        fx.dumpErr();
        std.debug.print("checker: {any}\n", .{checker.last_error});
        return e;
    };
    try std.testing.expectEqual(userauth.AuthMethod.publickey, auth.method);
    try std.testing.expectEqualStrings("cert-forced", auth.permissions.criticalOption("force-command").?);
    try connection.serveSession(&fx.t, gpa, .{ .user = auth.user(), .exec = echo_command_handler, .stdin_mode = .ignore });
    const out = try fx.finish();
    defer gpa.free(out);
    try std.testing.expectEqualStrings("echo hi\n0\n", out);
}

// ── ssh-agent client against OpenSSH's ssh-agent (live) ────────────────────

const agent = @import("agent.zig");

/// `ssh-agent -D -a <dir>/agent.sock` under `setpriv --pdeathsig KILL`;
/// returns once the socket accepts.
fn startAgent(gpa: std.mem.Allocator, io: std.Io, dir: []const u8) !struct { child: std.process.Child, sock: []u8 } {
    std.Io.Dir.cwd().access(io, "/usr/bin/ssh-agent", .{}) catch return error.SkipZigTest;
    const sock = try gpa.print("{s}/agent.sock", .{dir});
    errdefer gpa.free(sock);
    var child = std.process.spawn(io, .{
        .argv = &.{ "/usr/bin/setpriv", "--pdeathsig", "KILL", "--", "/usr/bin/ssh-agent", "-D", "-a", sock },
        .stdout = .ignore,
        .stderr = .ignore,
    }) catch return error.SkipZigTest;
    errdefer child.kill(io);
    const ua = try std.Io.net.UnixAddress.init(sock);
    for (0..100) |_| {
        if (ua.connect(io)) |s| {
            s.close(io);
            return .{ .child = child, .sock = sock };
        } else |_| {}
        var ts = std.os.linux.timespec{ .sec = 0, .nsec = 50 * std.time.ns_per_ms };
        _ = std.os.linux.nanosleep(&ts, null);
    }
    return error.SkipZigTest;
}

fn agentAdd(gpa: std.mem.Allocator, io: std.Io, sock: []const u8, key_path: []const u8) !void {
    const cmd = try gpa.print("SSH_AUTH_SOCK='{s}' exec /usr/bin/ssh-add -q '{s}'", .{ sock, key_path });
    defer gpa.free(cmd);
    var child = std.process.spawn(io, .{ .argv = &.{ "/bin/sh", "-c", cmd }, .stdout = .ignore, .stderr = .ignore }) catch return error.SkipZigTest;
    switch (child.wait(io) catch return error.SkipZigTest) {
        .exited => |c| if (c != 0) return error.SkipZigTest,
        else => return error.SkipZigTest,
    }
}

fn agentLogin(key_type: []const u8) !void {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var fx = try Sshd.start(gpa, io, .{ .client_key_type = key_type, .authenticate = false });
    defer fx.deinit();
    var ag = try startAgent(gpa, io, fx.dir_path);
    defer {
        ag.child.kill(io);
        gpa.free(ag.sock);
    }
    const ck = try gpa.print("{s}/ck", .{fx.dir_path});
    defer gpa.free(ck);
    try agentAdd(gpa, io, ag.sock, ck);

    const ua = try std.Io.net.UnixAddress.init(ag.sock);
    const s = try ua.connect(io);
    defer s.close(io);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var sr = s.reader(io, &rbuf);
    var sw = s.writer(io, &wbuf);
    var client = agent.Client.init(&sr.interface, &sw.interface);
    var ids = try client.list(gpa);
    defer ids.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 1), ids.items.len);
    try std.testing.expectEqualStrings("zig-ssh-interop", ids.items[0].comment);
    const own = try fx.client_key.publicBlob(gpa);
    defer gpa.free(own);
    try std.testing.expectEqualSlices(u8, own, ids.items[0].blob);

    // A key the agent does not hold is AgentFailure, and the connection
    // stays usable.
    const other = testHostKey(0x5e);
    const ob = try other.publicBlob(gpa);
    defer gpa.free(ob);
    try std.testing.expectError(error.AgentFailure, client.sign(gpa, ob, "x", 0));

    var as: agent.AgentSigner = .{ .client = &client, .blob = ids.items[0].blob };
    const signers = [_]userauth.Signer{as.signer()};
    var progress: userauth.AuthProgress = .{};
    userauth.authenticateWith(&fx.t, gpa, fx.user, &.{.{ .signers = &signers }}, .{ .progress = &progress }) catch |e| {
        fx.dumpLog();
        return e;
    };
    var res = try connection.exec(&fx.t, gpa, "echo agent-ok", .{});
    defer res.deinit(gpa);
    try std.testing.expectEqualStrings("agent-ok\n", res.stdout);
}

test "live: ssh-agent lists the key ssh-add loaded, signs for publickey auth against sshd (ed25519)" {
    try agentLogin("ed25519");
}

test "live: ssh-agent signs rsa-sha2-512 on the flag (rsa key, sshd with server-sig-algs)" {
    try agentLogin("rsa");
}

/// An agent connection over a fresh socket to `sock` (heap: the client
/// borrows the reader/writer inside).
const AgentConn = struct {
    stream: std.Io.net.Stream,
    rbuf: [4096]u8 = undefined,
    wbuf: [4096]u8 = undefined,
    sr: std.Io.net.Stream.Reader = undefined,
    sw: std.Io.net.Stream.Writer = undefined,
    client: agent.Client = undefined,

    fn open(gpa: std.mem.Allocator, io: std.Io, sock: []const u8) !*AgentConn {
        const ua = try std.Io.net.UnixAddress.init(sock);
        const self = try gpa.create(AgentConn);
        errdefer gpa.destroy(self);
        self.* = .{ .stream = try ua.connect(io) };
        self.sr = self.stream.reader(io, &self.rbuf);
        self.sw = self.stream.writer(io, &self.wbuf);
        self.client = agent.Client.init(&self.sr.interface, &self.sw.interface);
        return self;
    }

    fn close(self: *AgentConn, gpa: std.mem.Allocator, io: std.Io) void {
        self.stream.close(io);
        gpa.destroy(self);
    }
};

/// `ssh-add -L` through `SSH_AUTH_SOCK=sock`: the public keys the agent lists.
fn sshAddList(gpa: std.mem.Allocator, io: std.Io, sock: []const u8) ![]u8 {
    const cmd = try gpa.print("SSH_AUTH_SOCK='{s}' exec /usr/bin/ssh-add -L", .{sock});
    defer gpa.free(cmd);
    const r = std.process.run(gpa, io, .{ .argv = &.{ "/bin/sh", "-c", cmd } }) catch return error.SkipZigTest;
    gpa.free(r.stderr);
    return r.stdout;
}

test "live: agent add (ed25519, ecdsa p256/p384/p521, rsa, ed25519 and rsa certificates) / remove / lock / unlock / removeAll against OpenSSH ssh-agent" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const dir = try makeWorkDir(gpa, io, "agent");
    defer {
        std.Io.Dir.cwd().deleteTree(io, dir) catch {};
        gpa.free(dir);
    }
    var ag = try startAgent(gpa, io, dir);
    defer {
        ag.child.kill(io);
        gpa.free(ag.sock);
    }
    const conn = try AgentConn.open(gpa, io, ag.sock);
    defer conn.close(gpa, io);
    const c = &conn.client;

    var rsa_key: userauth.AuthKey = undefined;
    try userauth.AuthKey.fromOpenSSH(&rsa_key, @import("hostkey_vectors.zig").rsa_key, null);
    const keyset = [_]userauth.AuthKey{
        testHostKey(0x61),
        .{ .ecdsa_p256 = try std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.generateDeterministic(@splat(0x62)) },
        .{ .ecdsa_p384 = try std.crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair.generateDeterministic(@splat(0x63)) },
        .{ .ecdsa_p521 = try @import("p521").EcdsaP521Sha512.KeyPair.generateDeterministic(@splat(0x64)) },
        rsa_key,
    };
    const names = [_][]const u8{ "k-ed25519", "k-p256", "k-p384", "k-p521", "k-rsa" };
    for (&keyset, names) |*k, nm| try c.add(gpa, k, .{ .comment = nm });

    // Certificates of the ed25519 and the rsa key under an ed25519 CA.
    const ca = testHostKey(0x65);
    var cert_blobs: [2][]u8 = undefined;
    for ([_]usize{ 0, 4 }, 0..) |ki, j| {
        const pb = try keyset[ki].publicBlob(gpa);
        defer gpa.free(pb);
        cert_blobs[j] = try certs.sign(gpa, try ssh_keys.PublicKey.parse(pb), .{ .nonce = "n", .cert_type = .user, .principals = &.{"p"}, .key_id = "agent-test" }, &ca, null);
    }
    defer for (cert_blobs) |b| gpa.free(b);
    try c.add(gpa, &keyset[0], .{ .certificate = cert_blobs[0], .comment = "k-ed25519-cert" });
    try c.add(gpa, &keyset[4], .{ .certificate = cert_blobs[1], .comment = "k-rsa-cert" });
    // A key with a lifetime and confirmation: accepted (never used to sign
    // here, confirmation would ask a user).
    const timed = testHostKey(0x66);
    try c.add(gpa, &timed, .{ .comment = "k-timed", .lifetime_secs = 600, .confirm = true });

    {
        var ids = try c.list(gpa);
        defer ids.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 8), ids.items.len);
        // Every plain key is listed under its own blob and comment, and the
        // agent's signature with it verifies under that blob.
        for (&keyset, names) |*k, nm| {
            const pb = try k.publicBlob(gpa);
            defer gpa.free(pb);
            var found = false;
            for (ids.items) |it| if (std.mem.eql(u8, it.blob, pb)) {
                try std.testing.expectEqualStrings(nm, it.comment);
                found = true;
            };
            try std.testing.expect(found);
            const alg: []const u8 = if (k.* == .rsa) "rsa-sha2-512" else k.algorithmName();
            const sig = try c.sign(gpa, pb, "agent data", agent.flagsFor(alg));
            defer gpa.free(sig);
            const pk = try ssh_keys.PublicKey.parse(pb);
            try pk.verify(sig, "agent data");
        }
        for (cert_blobs) |cb| {
            var found = false;
            for (ids.items) |it| found = found or std.mem.eql(u8, it.blob, cb);
            try std.testing.expect(found);
        }
        // ssh-add, OpenSSH's own client, sees them too.
        const listing = try sshAddList(gpa, io, ag.sock);
        defer gpa.free(listing);
        try std.testing.expect(std.mem.indexOf(u8, listing, "k-p521") != null);
        try std.testing.expect(std.mem.indexOf(u8, listing, "ssh-ed25519-cert-v01@openssh.com") != null);
        try std.testing.expect(std.mem.indexOf(u8, listing, "ssh-rsa-cert-v01@openssh.com") != null);
    }

    // Remove one; removing it again fails.
    const p256_blob = try keyset[1].publicBlob(gpa);
    defer gpa.free(p256_blob);
    try c.remove(gpa, p256_blob);
    try std.testing.expectError(error.AgentFailure, c.remove(gpa, p256_blob));
    {
        var ids = try c.list(gpa);
        defer ids.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 7), ids.items.len);
    }

    // Locked: nothing is listed, nothing signs; a wrong passphrase does not unlock.
    try c.lock(gpa, "s3cret");
    {
        var ids = try c.list(gpa);
        defer ids.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 0), ids.items.len);
    }
    const ed_blob = try keyset[0].publicBlob(gpa);
    defer gpa.free(ed_blob);
    try std.testing.expectError(error.AgentFailure, c.sign(gpa, ed_blob, "x", 0));
    try std.testing.expectError(error.AgentFailure, c.unlock(gpa, "wrong"));
    try c.unlock(gpa, "s3cret");
    {
        const sig = try c.sign(gpa, ed_blob, "x", 0);
        gpa.free(sig);
    }

    // An extension the agent does not know is AgentFailure; the connection stays usable.
    try std.testing.expectError(error.AgentFailure, c.extension(gpa, "no-such-extension@zig-libs", ""));
    try c.removeAll(gpa);
    {
        var ids = try c.list(gpa);
        defer ids.deinit(gpa);
        try std.testing.expectEqual(@as(usize, 0), ids.items.len);
    }
}

test "live: session-bind accepted by OpenSSH ssh-agent; agent forwarding through sshd serves the remote ssh-add from our agent" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var fx = try Sshd.start(gpa, io, .{ .session_bind = true });
    defer fx.deinit();
    var ag = try startAgent(gpa, io, fx.dir_path);
    defer {
        ag.child.kill(io);
        gpa.free(ag.sock);
    }
    const bind = fx.t.sessionBind() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, fx.t.session_id.?.slice(), bind.session_id);

    // ssh-agent verifies the host key's signature over the session id: a
    // bind with a damaged signature is refused, the real one accepted.
    {
        const conn = try AgentConn.open(gpa, io, ag.sock);
        defer conn.close(gpa, io);
        const bad = try gpa.dupe(u8, bind.signature);
        defer gpa.free(bad);
        bad[bad.len - 1] ^= 1;
        try std.testing.expectError(error.AgentFailure, conn.client.sessionBind(gpa, .{ .host_key = bind.host_key, .session_id = bind.session_id, .signature = bad }, false));
    }
    const own = try AgentConn.open(gpa, io, ag.sock);
    defer own.close(gpa, io);
    try own.client.sessionBind(gpa, bind, false);
    const marker = testHostKey(0x67);
    try own.client.add(gpa, &marker, .{ .comment = "forwarded-marker" });

    var conn = try connection.Connection.init(&fx.t, gpa);
    defer conn.deinit();
    const s = try conn.openSession(.{});
    defer s.deinit();
    try s.requestAgentForwarding();
    // `sh -c`: the remote user's login shell may not be a POSIX one.
    try s.exec("/bin/sh -c '/usr/bin/ssh-add -L; echo rc=$?'");
    // The remote ssh-add connects to sshd's forwarded socket: one agent
    // channel, served from a fresh connection to our agent bound with
    // is_forwarding = true. Pump the session until it arrives (or the
    // command ends without one, which fails below).
    var served: usize = 0;
    while (!s.ch.got_close) {
        if (conn.takeAgent()) |ch| {
            defer ch.deinit();
            const up = try AgentConn.open(gpa, io, ag.sock);
            defer up.close(gpa, io);
            try up.client.sessionBind(gpa, bind, true);
            agent.relay(gpa, ch, &up.client) catch |e| {
                fx.dumpLog();
                return e;
            };
            served += 1;
            continue;
        }
        _ = try s.pumpOnce();
    }
    try s.drain();
    if (served != 1 or std.mem.indexOf(u8, s.stdout.items, "forwarded-marker") == null) {
        std.debug.print("served={d} stdout={s} stderr={s}\n", .{ served, s.stdout.items, s.stderr.items });
        fx.dumpLog();
    }
    try std.testing.expectEqual(@as(usize, 1), served);
    try std.testing.expect(std.mem.indexOf(u8, s.stdout.items, "forwarded-marker") != null);
    try std.testing.expect(std.mem.indexOf(u8, s.stdout.items, "rc=0") != null);
}

test "live: without requestAgentForwarding an auth-agent channel never reaches us (sshd sets no socket)" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var fx = try Sshd.start(gpa, io, .{});
    defer fx.deinit();
    try std.testing.expect(fx.t.sessionBind() == null); // not kept unless asked
    var res = try connection.exec(&fx.t, gpa, "/bin/sh -c 'test -n \"$SSH_AUTH_SOCK\"; echo rc=$?'", .{});
    defer res.deinit(gpa);
    try std.testing.expectEqualStrings("rc=1\n", res.stdout);
}

// ── buffered channel sends: the flushes that keep a burst moving ───────────

const StdinCount = struct {
    port: u16,
    listener: *std.Io.net.Server,
    err: ?anyerror = null,

    fn run(self: *StdinCount, io: std.Io) void {
        self.serve(io) catch |e| {
            self.err = e;
        };
    }

    fn serve(self: *StdinCount, io: std.Io) !void {
        const gpa = std.testing.allocator;
        const stream = try acceptBounded(io, self.listener, 30_000);
        defer stream.close(io);
        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [32 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        const host_keys = [_]server.HostKey{testHostKey(0x51)};
        var t = try server.accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = &host_keys });
        defer t.deinit();
        const Any = struct {
            fn yes(_: *anyopaque, _: []const u8, _: []const u8, _: []const u8) bool {
                return true;
            }
        };
        const auth = try userauth.serveUserauth(&t, gpa, .{ .authorized_key = .{ .checkFn = Any.yes } });
        // A 4 KiB window: the client must stop, flush what it buffered and
        // wait for WINDOW_ADJUST many times over.
        try connection.serveSession(&t, gpa, .fromAuth(&auth, .{ .exec = count_handler, .window_size = 4096 }));
    }

    const count_handler: connection.CommandHandler = .{ .runFn = struct {
        fn f(_: *anyopaque, gpa: std.mem.Allocator, _: []const u8, _: []const u8, stdin: []const u8, stdout: *std.ArrayList(u8), _: *std.ArrayList(u8)) connection.CommandError!u32 {
            try stdout.print(gpa, "{d}", .{stdin.len});
            return 0;
        }
    }.f };
};

test "loopback over TCP: 64 KiB of stdin into a 4 KiB server window (the client flushes before every window wait)" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var port: u16 = 0;
    var listener = try listenLoopback(io, &port);
    defer listener.deinit(io);
    var sc: StdinCount = .{ .port = port, .listener = &listener };
    const th = try std.Thread.spawn(.{}, StdinCount.run, .{ &sc, io });
    var joined = false;
    defer if (!joined) th.join();
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    const stream = try addr.connect(io, .{ .mode = .stream });
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    var t = try transport.connect(&sr.interface, &sw.interface, gpa, accept_any_host_key);
    const key = testHostKey(0x52);
    try userauth.authenticate(&t, gpa, "alice", &key);
    const input = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(input);
    @memset(input, 'x');
    var res = try connection.exec(&t, gpa, "count", .{ .stdin = input });
    defer res.deinit(gpa);
    try std.testing.expectEqualStrings("65536", res.stdout);
    t.deinit();
    stream.close(io);
    th.join();
    joined = true;
}

test "live: Session.writeData reaches sshd without a following EOF (the burst is flushed)" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    var fx = try Sshd.start(gpa, threaded.io(), .{});
    defer fx.deinit();
    var s = try connection.Session.open(&fx.t, gpa, .{});
    defer s.deinit();
    // `head -c 5` exits after five bytes; no EOF is sent, so only the flush
    // at the end of writeData gets them to sshd.
    try s.exec("head -c 5");
    try s.writeData("hello");
    try s.drain();
    try std.testing.expectEqualStrings("hello", s.stdout.items);
}
