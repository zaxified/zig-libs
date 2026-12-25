// SPDX-License-Identifier: MIT

//! ARC against dkimpy (`zig build interop-mailauth`): a message goes over four servers, sealed in
//! turn by this module and by dkimpy, once with each of them first. After every server both
//! validate the chain, and both refuse it with one word changed in the first assessment or in the
//! body. `rsa-sha256` alone: dkimpy's ARC code does not know Ed25519.
//!
//! dkimpy comes from the virtual environment of `modules/dkim/tools/interop.zig` and needs one
//! package more to seal (`.zig-cache/dkimpy/bin/pip install 'dkimpy[ARC]==1.1.8'`). By default it
//! is `.zig-cache/dkimpy/bin/python` (`DKIM_PYTHON` overrides). Without it the program says SKIP
//! and passes.

const std = @import("std");
const Io = std.Io;
const mailauth = @import("mailauth");
const dkim = @import("dkim");
const rsa = @import("rsa");

const script = "modules/mailauth/tools/peer.py";
const key_path = "modules/dkim/src/testdata_key2048.pem";
const servers = 4;

const start =
    "From: Joe <joe@example.com>\r\nTo: list@lists.example.org\r\nSubject:  Is \t dinner\r\n\tready?  \r\n\r\n" ++
    "Hi.  \r\n\r\nWe lost \t the game.\r\n\r\n\r\n";

const Peer = struct {
    gpa: std.mem.Allocator,
    io: Io,
    python: []const u8,
    dir: Io.Dir,

    /// What `peer.py` prints for `args` with `input` on standard input; the caller owns it.
    fn run(p: Peer, args: []const []const u8, input: []const u8) ![]u8 {
        try p.dir.writeFile(p.io, .{ .sub_path = "in", .data = input });
        const in = try p.dir.openFile(p.io, "in", .{});
        defer in.close(p.io);
        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(p.gpa);
        try argv.appendSlice(p.gpa, &.{ p.python, "-B", script });
        try argv.appendSlice(p.gpa, args);
        var child = try std.process.spawn(p.io, .{ .argv = argv.items, .stdin = .{ .file = in }, .stdout = .pipe });
        defer child.kill(p.io);
        var buf: [4096]u8 = undefined;
        var reader = child.stdout.?.reader(p.io, &buf);
        const out = try reader.interface.allocRemaining(p.gpa, .limited(1 << 20));
        errdefer p.gpa.free(out);
        const term = try child.wait(p.io);
        if (term != .exited or term.exited != 0) return error.PeerFailed;
        return out;
    }
};

const Zone = struct {
    record: []const u8,

    fn ask(context: ?*anyopaque, _: []const u8, kind: mailauth.RecordType, out: *mailauth.Records) mailauth.Answer {
        const z: *const Zone = @ptrCast(@alignCast(context.?));
        if (kind != .txt) return .no_data;
        out.txt(&.{z.record});
        return .records;
    }
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const python = init.environ_map.get("DKIM_PYTHON") orelse ".zig-cache/dkimpy/bin/python";
    const cwd = Io.Dir.cwd();
    cwd.access(io, python, .{}) catch {
        std.debug.print("SKIP dkimpy: no {s} (see the head of modules/dkim/tools/interop.zig)\n", .{python});
        return;
    };
    const now: u64 = @intCast(Io.Clock.real.now(io).toSeconds());

    var random: [6]u8 = undefined;
    try io.randomSecure(&random);
    const scratch = try gpa.print(".zig-cache/mailauth-interop-{x}", .{&random});
    defer gpa.free(scratch);
    var dir = try cwd.createDirPathOpen(io, scratch, .{});
    defer cwd.deleteTree(io, scratch) catch {};
    defer dir.close(io);

    var sk: rsa.SecretKey = undefined;
    const pem = try cwd.readFileAlloc(io, key_path, gpa, .limited(8192));
    defer gpa.free(pem);
    try rsa.SecretKey.fromPem(&sk, pem);
    defer sk.deinit();
    var pem_buf: [rsa.max_private_pem_len]u8 = undefined;
    try dir.writeFile(io, .{ .sub_path = "key", .data = try sk.toPem(.pkcs1, &pem_buf) });
    var der: [rsa.max_spki_der_len]u8 = undefined;
    var b64: [800]u8 = undefined;
    var record_buf: [900]u8 = undefined;
    const record = try std.mem.print(&record_buf, "v=DKIM1; k=rsa; p={s}", .{
        std.base64.standard.Encoder.encode(&b64, try sk.publicKey().toSpkiDer(&der)),
    });
    try dir.writeFile(io, .{ .sub_path = "record", .data = record });
    const pem_file = try gpa.print("{s}/key", .{scratch});
    defer gpa.free(pem_file);
    const record_file = try gpa.print("{s}/record", .{scratch});
    defer gpa.free(record_file);

    const peer: Peer = .{ .gpa = gpa, .io = io, .python = python, .dir = dir };
    var zone: Zone = .{ .record = record };
    const lookup: mailauth.Lookup = .{ .context = &zone, .lookupFn = Zone.ask };
    var prng = std.Random.DefaultPrng.init(1);
    const key: dkim.Key = .{ .rsa = .{ .secret = &sk, .blinding = .{ .csprng = prng.random() } } };

    var checks: usize = 0;
    var failures: usize = 0;
    for ([_]bool{ true, false }) |ours_first| {
        var m = try gpa.dupe(u8, start);
        defer gpa.free(m);
        for (0..servers) |i| {
            const ours = (i % 2 == 0) == ours_first;
            var before = try mailauth.arc.verify(gpa, m, lookup, now, .{});
            defer before.deinit();
            var b: mailauth.authres.Builder = try .init(gpa, "mx.example.com");
            defer b.deinit();
            try b.add(.{ .method = "spf", .result = "pass", .properties = &.{.{ .type = "smtp", .name = "mailfrom", .value = "example.com" }} });
            try b.addArc(&before, null);
            var field = try b.finish();
            defer field.deinit();
            const set = if (ours) blk: {
                var sealed = try mailauth.arc.seal(gpa, m, field, .{ .domain = "example.com", .selector = "sel", .key = key, .received = before.status }, now);
                defer sealed.deinit();
                break :blk try gpa.dupe(u8, sealed.fields);
            } else blk: {
                const input = try std.mem.concat(gpa, u8, &.{ field.field, m });
                defer gpa.free(input);
                break :blk try peer.run(&.{ "seal", pem_file, "mx.example.com" }, input);
            };
            defer gpa.free(set);
            const next = try std.mem.concat(gpa, u8, &.{ set, m });
            gpa.free(m);
            m = next;

            const forged = try std.mem.replaceOwned(u8, gpa, m, "spf=pass", "spf=fail");
            defer gpa.free(forged);
            const edited = try std.mem.replaceOwned(u8, gpa, m, "We lost", "We won");
            defer gpa.free(edited);
            for ([_][]const u8{ m, forged, edited }, [_][]const u8{ "as sealed", "assessment changed", "body changed" }, [_][]const u8{ "pass", "fail", "fail" }) |message, what, want| {
                if (message.ptr != m.ptr and std.mem.eql(u8, message, m)) return error.NothingChanged;
                var r = try mailauth.arc.verify(gpa, message, lookup, now, .{});
                defer r.deinit();
                const theirs = try peer.run(&.{ "verify", record_file }, message);
                defer gpa.free(theirs);
                checks += 2;
                if (!std.mem.eql(u8, want, @tagName(r.status)) or (r.status == .pass and r.sets.len != i + 1)) {
                    failures += 1;
                    std.debug.print("FAIL: server {d} (ours: {}), {s}: we say {t} ({t} at {d}, {t})\n", .{ i + 1, ours, what, r.status, r.reason, r.instance, r.key_reason });
                }
                if (!std.mem.startsWith(u8, theirs, want)) {
                    failures += 1;
                    std.debug.print("FAIL: server {d} (ours: {}), {s}: dkimpy says {s}", .{ i + 1, ours, what, theirs });
                }
            }
        }
    }
    std.debug.print("dkimpy: {d} chains, {d} checks, {d} failures\n", .{ 2 * servers, checks, failures });
    if (failures != 0) return error.InteropFailed;
}
