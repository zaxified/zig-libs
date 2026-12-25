// SPDX-License-Identifier: MIT

//! Both directions against dkimpy and go-msgauth (`zig build interop-dkim`): what this module
//! signs, they verify, and the reverse; with `--goldens` it also rewrites the signed messages
//! under `src/` (dkimpy's) that the unit tests verify offline. go-msgauth (`go_peer/`) is
//! built with `go`, or skipped without it.
//!
//! dkimpy comes from a virtual environment, by default `.zig-cache/dkimpy/bin/python`
//! (`DKIM_PYTHON` overrides):
//!
//!     python3 -m venv .zig-cache/dkimpy
//!     .zig-cache/dkimpy/bin/pip install dkimpy==1.1.8 PyNaCl dnspython
//!
//! Without it the program says SKIP and passes.

const std = @import("std");
const Io = std.Io;
const dkim = @import("dkim");
const rsa = @import("rsa");
const Ed25519 = std.crypto.sign.Ed25519;

const script = "modules/dkim/tools/peer.py";
const rsa_pem_path = "modules/dkim/src/testdata_key2048.pem";

// No white space before a colon (RFC 5322 obsolete syntax, which this module reads): dkimpy
// 1.1.8 refuses the whole message.
const messages = [_][]const u8{
    "From: a@example.com\r\n\r\n",
    "From: a@example.com\r\nSubject: x\r\n\r\nno line end",
    "From: a@example.com\r\nTo:  b@example.net , \r\n\tc@example.net\r\nSubject:\r\n\r\n \t\r\n\r\n",
    "Received: one\r\nReceived: two\r\nfrom: a@example.com\r\nSUBJECT: \t Folded\r\n  over lines \r\n\r\n a  b \t \r\n\r\n\r\ntail\r\n",
    "From: a@example.com\r\nSubject: 8 bit\r\n\r\n\xc4\x8d\x00\xff\r\n.\r\n",
};

fn expect(ok: bool, what: []const u8) !void {
    if (!ok) {
        std.debug.print("FAIL: {s}\n", .{what});
        return error.InteropFailed;
    }
}

const Peer = struct {
    gpa: std.mem.Allocator,
    io: Io,
    name: []const u8,
    command: []const []const u8,
    dir: Io.Dir,
    scratch: []const u8,

    fn path(p: Peer, name: []const u8) ![]u8 {
        return p.gpa.print("{s}/{s}", .{ p.scratch, name });
    }

    /// Runs the peer with `args` and `input` on standard input; the caller owns the output.
    fn run(p: Peer, args: []const []const u8, input: []const u8) ![]u8 {
        try p.dir.writeFile(p.io, .{ .sub_path = "in", .data = input });
        const in = try p.dir.openFile(p.io, "in", .{});
        defer in.close(p.io);
        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(p.gpa);
        try argv.appendSlice(p.gpa, p.command);
        try argv.appendSlice(p.gpa, args);
        var child = try std.process.spawn(p.io, .{ .argv = argv.items, .stdin = .{ .file = in }, .stdout = .pipe });
        defer child.kill(p.io);
        var buf: [4096]u8 = undefined;
        var reader = child.stdout.?.reader(p.io, &buf);
        const out = try reader.interface.allocRemaining(p.gpa, .limited(1 << 20));
        errdefer p.gpa.free(out);
        const term = try child.wait(p.io);
        try expect(term == .exited and term.exited == 0, p.name);
        return out;
    }
};

const Zone = struct {
    record: []const u8,

    fn run(context: ?*anyopaque, _: []const u8, _: []u8) dkim.Answer {
        const z: *const Zone = @ptrCast(@alignCast(context.?));
        return .{ .record = z.record };
    }

    fn lookup(z: *const Zone) dkim.Lookup {
        return .{ .context = @constCast(z), .lookupFn = run };
    }
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    var goldens = false;
    var args = try init.minimal.args.iterateAllocator(gpa);
    defer args.deinit();
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--goldens")) goldens = true else return error.Usage;
    }
    const python = init.environ_map.get("DKIM_PYTHON") orelse ".zig-cache/dkimpy/bin/python";
    const cwd = Io.Dir.cwd();
    // the peers refuse a t= in the future
    const now: u64 = @intCast(Io.Clock.real.now(init.io).toSeconds());

    var random: [6]u8 = undefined;
    try io.randomSecure(&random);
    const scratch = try gpa.print(".zig-cache/dkim-interop-{x}", .{&random});
    defer gpa.free(scratch);
    var dir = try cwd.createDirPathOpen(io, scratch, .{});
    defer cwd.deleteTree(io, scratch) catch {};
    defer dir.close(io);

    var sk: rsa.SecretKey = undefined;
    const rsa_pem = try cwd.readFileAlloc(io, rsa_pem_path, gpa, .limited(8192));
    defer gpa.free(rsa_pem);
    try rsa.SecretKey.fromPem(&sk, rsa_pem);
    defer sk.deinit();
    const seed: [32]u8 = @splat(0x42);
    const pair = try Ed25519.KeyPair.generateDeterministic(seed);

    var pem_buf: [rsa.max_private_pem_len]u8 = undefined;
    try dir.writeFile(io, .{ .sub_path = "rsa.pem", .data = try sk.toPem(.pkcs1, &pem_buf) });
    var seed64: [44]u8 = undefined;
    try dir.writeFile(io, .{ .sub_path = "ed.seed", .data = std.base64.standard.Encoder.encode(&seed64, &seed) });

    var der: [rsa.max_spki_der_len]u8 = undefined;
    var der64: [800]u8 = undefined;
    var rsa_record_buf: [900]u8 = undefined;
    const public = sk.publicKey();
    const rsa_record = try std.mem.print(&rsa_record_buf, "v=DKIM1; k=rsa; p={s}", .{
        std.base64.standard.Encoder.encode(&der64, try public.toSpkiDer(&der)),
    });
    var ed_record_buf: [128]u8 = undefined;
    var pk64: [44]u8 = undefined;
    const ed_record = try std.mem.print(&ed_record_buf, "v=DKIM1; k=ed25519; p={s}", .{
        std.base64.standard.Encoder.encode(&pk64, &pair.public_key.toBytes()),
    });
    try dir.writeFile(io, .{ .sub_path = "rsa.record", .data = rsa_record });
    try dir.writeFile(io, .{ .sub_path = "ed.record", .data = ed_record });

    var failures: usize = 0;
    var ran: usize = 0;
    if (cwd.access(io, python, .{})) |_| {
        const peer: Peer = .{ .gpa = gpa, .io = io, .name = "dkimpy", .command = &.{ python, "-B", script }, .dir = dir, .scratch = scratch };
        failures += try exchange(peer, now, &sk, &pair, rsa_record, ed_record);
        ran += 1;
        if (goldens) {
            const key_paths = [_][]u8{ try peer.path("rsa.pem"), try peer.path("ed.seed") };
            defer for (key_paths) |p| gpa.free(p);
            const out = try peer.run(&.{ "goldens", "modules/dkim/src", key_paths[0], key_paths[1] }, "");
            gpa.free(out);
            std.debug.print("goldens rewritten under modules/dkim/src\n", .{});
        }
    } else |_| std.debug.print("SKIP dkimpy: no {s} (see the head of modules/dkim/tools/interop.zig)\n", .{python});

    // `go build` takes its output path from the directory -C names.
    const binary = try gpa.print("../../../../{s}/go_peer", .{scratch});
    defer gpa.free(binary);
    if (buildGoPeer(io, binary)) {
        const command = try gpa.print("{s}/go_peer", .{scratch});
        defer gpa.free(command);
        const peer: Peer = .{ .gpa = gpa, .io = io, .name = "go-msgauth", .command = &.{command}, .dir = dir, .scratch = scratch };
        failures += try exchange(peer, now, &sk, &pair, rsa_record, ed_record);
        ran += 1;
    } else std.debug.print("SKIP go-msgauth: `go build` of go_peer failed\n", .{});

    if (ran == 0) std.debug.print("SKIP: no peer\n", .{});
    try expect(failures == 0, "interop");
}

fn buildGoPeer(io: Io, out: []const u8) bool {
    var child = std.process.spawn(io, .{ .argv = &.{ "go", "build", "-C", "modules/dkim/tools/go_peer", "-o", out, "." } }) catch return false;
    const term = child.wait(io) catch return false;
    return term == .exited and term.exited == 0;
}

/// Every key, canonicalization pair and message in both directions; the number of failures.
fn exchange(peer: Peer, now: u64, sk: *const rsa.SecretKey, pair: *const Ed25519.KeyPair, rsa_record: []const u8, ed_record: []const u8) !usize {
    const gpa = peer.gpa;
    const rsa_key_path = try peer.path("rsa.pem");
    defer gpa.free(rsa_key_path);
    const ed_key_path = try peer.path("ed.seed");
    defer gpa.free(ed_key_path);
    const rsa_record_path = try peer.path("rsa.record");
    defer gpa.free(rsa_record_path);
    const ed_record_path = try peer.path("ed.record");
    defer gpa.free(ed_record_path);

    var ours: usize = 0;
    var theirs: usize = 0;
    var failures: usize = 0;
    var prng = std.Random.DefaultPrng.init(1);
    for ([_]bool{ false, true }) |is_rsa| {
        const key: dkim.Key = if (is_rsa) .{ .rsa = .{ .secret = sk, .blinding = .{ .csprng = prng.random() } } } else .{ .ed25519 = pair };
        const zone: Zone = .{ .record = if (is_rsa) rsa_record else ed_record };
        for ([_]dkim.Canonicalization{ .simple, .relaxed }) |h| {
            for ([_]dkim.Canonicalization{ .simple, .relaxed }) |b| {
                for (messages, 0..) |message, m| {
                    // ours, verified by dkimpy
                    var sig = try dkim.sign(gpa, message, .{
                        .domain = "example.com",
                        .selector = "sel",
                        .key = key,
                        .header_canonicalization = h,
                        .body_canonicalization = b,
                        .copied_headers = &.{ "From", "Subject" },
                    }, now);
                    defer sig.deinit();
                    const signed = try std.mem.concat(gpa, u8, &.{ sig.field, message });
                    defer gpa.free(signed);
                    const verdict = try peer.run(&.{ "verify", if (is_rsa) rsa_record_path else ed_record_path }, signed);
                    defer gpa.free(verdict);
                    if (std.mem.eql(u8, verdict, "True\n")) ours += 1 else {
                        std.debug.print("FAIL: {s} refuses ours: rsa={} {t}/{t} message {d}\n", .{ peer.name, is_rsa, h, b, m });
                        failures += 1;
                    }
                    // dkimpy's, verified by ours
                    const foreign = try peer.run(&.{
                        "sign",                                    if (is_rsa) "rsa-sha256" else "ed25519-sha256",
                        @tagName(h),                               @tagName(b),
                        if (is_rsa) rsa_key_path else ed_key_path, "0",
                    }, message);
                    defer gpa.free(foreign);
                    var v = try dkim.verify(gpa, foreign, zone.lookup(), now, .{});
                    defer v.deinit();
                    if (v.results.len == 1 and v.results[0].status == .pass) theirs += 1 else {
                        std.debug.print("FAIL: we refuse {s}'s: rsa={} {t}/{t} message {d}: {t}\n", .{ peer.name, is_rsa, h, b, m, v.results[0].reason });
                        failures += 1;
                    }
                }
            }
        }
    }
    std.debug.print("{s} verified {d} of ours, we verified {d} of its, {d} failures\n", .{ peer.name, ours, theirs, failures });
    return failures;
}
