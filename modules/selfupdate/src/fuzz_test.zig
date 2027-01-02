// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness (`SELFUPDATE_FUZZ=<runs>[,<seed>]`, testkit's driver; harness name
//! `selfupdate-verify`).
//!
//! A manifest from drawn parts, signed inside the harness with a fresh key, then handed to
//! `verify` as it is or damaged on one side. Properties:
//!   - an undamaged, signed manifest verifies and says what was written;
//!   - a byte of the text changed, text cut short or extended after signing: `BadSignature`;
//!   - a text of any shape that IS signed (JSON half): a `Manifest` of format 1 or `BadManifest`,
//!     never `BadSignature`, never a panic;
//!   - the signature of another key, or damage to the signature file: refused, or (a changed
//!     untrusted comment) the same manifest as before;
//!   - `verifyBoth` over a manifest signed by minisign 2.0.1 (signing here would take a second per
//!     run), the first signature fresh: accepted as it is; with the second signature damaged, or the
//!     two handed over in any other combination, refused or the same manifest;
//!   - no leak: everything verify allocates comes from the arena over the passed allocator.
//!
//! Harness `selfupdate-download`: a payload (text, random or zeros), stored as it is or as one to three
//! zstd frames, handed to `Updater.download` by an offer written by hand, undamaged or with the stored
//! file cut, one byte changed, extended, or the signed size or hash wrong. Properties: the undamaged
//! file is installed byte for byte; whatever else happens is `BadDownload` and leaves no `.new` or
//! `.new.part`, or (damage that changed nothing) the same bytes; the byte counter never passes the
//! signed size (a bomb stops there); no leak.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const minisign = @import("minisign");
const zstd = @import("zstd");
const selfupdate = @import("root.zig");
const second = @import("second_vectors.zig");
const fuzz_driver = testkit.fuzz.driver;

const Label = enum { accepted, bad_signature, bad_manifest, both_accepted, both_refused };

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const words = [_][]const u8{ "shop", "app-1", "1.4.0", "2.0.0-rc.1", "x86_64-linux", "aarch64-windows", "caf\u{e9}", "a\"b", "back\\slash", "line\nbreak", "", "notes \u{1f600}" };
const hex = "0123456789abcdef";
const canned = [_][]const u8{
    "",
    "{}",
    "[]",
    "null",
    "{\"format\":2,\"app\":\"a\",\"version\":\"1.0.0\",\"files\":[]}",
    "{\"format\":1,\"app\":\"a\",\"version\":\"1.0.0\",\"files\":[]}",
    "{\"format\":1,\"app\":\"a\",\"version\":\"1.0.0\",\"files\":{}}",
    "{\"format\":\"1\",\"app\":\"a\",\"version\":\"1.0.0\",\"files\":[]}",
    "{\"format\":-1,\"app\":\"a\",\"version\":\"1.0.0\",\"files\":[]}",
    "{\"format\":1,\"app\":\"a\",\"version\":\"1.0.0\",\"files\":[{\"target\":\"t\"}]}",
    "{\"format\":1,\"app\":\"a\",\"version\":\"1.0.0\",\"files\":[]} trailing",
    "{\"format\":1,\"app\":\"a\"",
};

fn word(comptime S: type, src: *S) []const u8 {
    return words[src.index(words.len)];
}

fn manifestText(comptime S: type, src: *S, a: std.mem.Allocator, m: *selfupdate.Manifest) ![]u8 {
    const files = try a.alloc(selfupdate.Manifest.File, src.index(3));
    for (files) |*f| {
        const digest = try a.alloc(u8, 64);
        for (digest) |*c| c.* = hex[src.index(hex.len)];
        f.* = .{ .target = word(S, src), .name = word(S, src), .size = src.index(1 << 20), .sha256 = digest };
    }
    m.* = .{
        .format = 1,
        .app = word(S, src),
        .version = word(S, src),
        .min_version = if (src.index(2) == 0) word(S, src) else null,
        .notes = word(S, src),
        .released = @intCast(src.index(2_000_000_000)),
        .expires = if (src.index(2) == 0) @as(i64, @intCast(src.index(2_000_000_000))) else null,
        .files = files,
    };
    return a.print("{f}\n", .{std.json.fmt(m.*, .{ .whitespace = if (src.index(2) == 0) .indent_2 else .minified })});
}

fn damage(comptime S: type, src: *S, a: std.mem.Allocator, from: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, from);
    switch (src.index(3)) {
        0 => out.items[src.index(out.items.len)] ^= @intCast(1 + src.index(255)),
        1 => out.shrinkRetainingCapacity(src.index(out.items.len)),
        else => try out.append(a, @intCast(src.index(256))),
    }
    return out.items;
}

fn same(a: selfupdate.Manifest, b: selfupdate.Manifest) bool {
    return std.mem.eql(u8, a.app, b.app) and std.mem.eql(u8, a.version, b.version) and a.files.len == b.files.len and a.released == b.released;
}

pub fn fuzzVerify(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    var key: minisign.KeyPair = undefined;
    minisign.KeyPair.generate(&key, testing.io);
    const keys = [_]minisign.RawPublicKey{key.publicKey()};
    var m: selfupdate.Manifest = undefined;
    const text = try manifestText(S, src, a, &m);
    const sig = try selfupdate.signManifest(a, &key, text, "shop 1.4.0");

    switch (src.index(7)) {
        0 => {
            const got = try selfupdate.verify(a, &keys, text, sig);
            if (!same(got, m) or !std.mem.eql(u8, got.notes, m.notes)) return error.ManifestChanged;
            mark(.accepted);
        },
        1 => {
            const bad = try damage(S, src, a, text);
            if (std.mem.eql(u8, bad, text)) return;
            if (selfupdate.verify(a, &keys, bad, sig)) |_| return error.DamagedTextAccepted else |err| {
                if (err != error.BadSignature) return err;
            }
            mark(.bad_signature);
        },
        2 => {
            // signed, whatever the text is: only the JSON half decides
            const body = if (src.index(2) == 0) canned[src.index(canned.len)] else try damage(S, src, a, text);
            const own = try selfupdate.signManifest(a, &key, body, "c");
            if (selfupdate.verify(a, &keys, body, own)) |got| {
                if (got.format != 1) return error.WrongFormatAccepted;
                mark(.accepted);
            } else |err| switch (err) {
                error.BadManifest => mark(.bad_manifest),
                else => return err,
            }
        },
        3 => {
            // another key's signature
            var other: minisign.KeyPair = undefined;
            minisign.KeyPair.generate(&other, testing.io);
            const foreign = try selfupdate.signManifest(a, &other, text, "shop 1.4.0");
            if (selfupdate.verify(a, &keys, text, foreign)) |_| return error.ForeignKeyAccepted else |err| {
                if (err != error.BadSignature) return err;
            }
            mark(.bad_signature);
        },
        4 => {
            // the signature file damaged: refused, or still the same manifest
            const bad = try damage(S, src, a, sig);
            if (selfupdate.verify(a, &keys, text, bad)) |got| {
                if (!same(got, m)) return error.ManifestChanged;
                mark(.accepted);
            } else |err| {
                if (err != error.BadSignature) return err;
                mark(.bad_signature);
            }
        },
        5 => {
            const kind = src.index(5);
            const keys_pq = [_]minisign.RawPublicKey{try minisign.slh.parsePublicKeyBase64(if (kind == 4) second.pub_b else second.pub_a)};
            const own = try selfupdate.signManifest(a, &key, second.manifest, "x");
            const first: []const u8 = if (kind == 1) second.signature else own;
            const other: []const u8 = switch (kind) {
                0, 4 => second.signature,
                1 => if (src.index(2) == 0) second.signature else own,
                2 => canned[src.index(canned.len)],
                else => try damage(S, src, a, second.signature),
            };
            if (selfupdate.verifyBoth(a, &keys, &keys_pq, second.manifest, first, other)) |got| {
                if (kind != 0 and kind != 3) return error.UnsignedAccepted;
                // only the untrusted comment may differ
                const was = try minisign.slh.parseSignatureFile(second.signature);
                const is = try minisign.slh.parseSignatureFile(other);
                if (!std.mem.eql(u8, &was.signature.toBytes(), &is.signature.toBytes()) or
                    !std.mem.eql(u8, was.trusted_comment, is.trusted_comment)) return error.DamagedSignatureAccepted;
                if (!std.mem.eql(u8, got.version, "2.0.0")) return error.ManifestChanged;
                mark(.both_accepted);
            } else |err| {
                if (err != error.BadSignature) return err;
                if (kind == 0) return error.GoodSignatureRefused;
                mark(.both_refused);
            }
        },
        else => {
            // no key at all, or a signature that is not one
            const none: []const minisign.RawPublicKey = if (src.index(2) == 0) &.{} else &keys;
            const junk = if (none.len == 0) sig else canned[src.index(canned.len)];
            if (selfupdate.verify(a, none, text, junk)) |_| return error.UnsignedAccepted else |err| {
                if (err != error.BadSignature) return err;
            }
            mark(.bad_signature);
        },
    }
}

fn sha256(data: []const u8) [32]u8 {
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &d, .{});
    return d;
}

const DLabel = enum { installed, refused, bomb_stopped, plain, compressed, delta_used, delta_fell_back, delta_not_matching };

var dcounts: [@typeInfo(DLabel).@"enum".field_names.len]usize = @splat(0);

fn dmark(comptime l: DLabel) void {
    dcounts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const pay_text = "selfupdate fuzz payload: the quick brown fox jumps over the lazy dog; ";

fn dpayload(comptime S: type, src: *S, a: std.mem.Allocator) ![]u8 {
    // Full-range `value(u64)` reduced by hand for the first draw, not a ranged one (check-fuzz-reach R1).
    const shift: u64 = 4 + src.value(u64) % 12;
    const n = 1 + src.index(@as(usize, 1) << @intCast(shift));
    const out = try a.alloc(u8, n);
    switch (src.index(3)) {
        0 => for (out, 0..) |*b, i| {
            b.* = pay_text[i % pay_text.len];
        },
        1 => src.bytes(out),
        else => @memset(out, 0),
    }
    return out;
}

/// The payload as one to three zstd frames written one after the other.
fn frames(comptime S: type, src: *S, a: std.mem.Allocator, data: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    const parts = 1 + src.index(3);
    // level 9 is a strategy the small profile leaves out
    const levels = [_]i32{ -5, 1, 3, if (zstd.all_strategies) 9 else 2 };
    const level = levels[src.index(levels.len)];
    const checksum = src.index(2) == 0;
    var from: usize = 0;
    for (0..parts) |i| {
        const to = if (i + 1 == parts) data.len else from + src.index(data.len - from + 1);
        const piece = data[from..to];
        const buf = try a.alloc(u8, zstd.compressBound(piece.len));
        const n = try zstd.compress(a, buf, piece, .{ .level = level, .checksum = checksum });
        try out.appendSlice(a, buf[0..n]);
        from = to;
    }
    return out.items;
}

pub fn fuzzDownload(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;

    const data = try dpayload(S, src, a);
    const packed_form = src.index(4) != 0;
    const whole = if (packed_form) try frames(S, src, a, data) else data;
    var stored: []u8 = try a.dupe(u8, whole);
    var claim: u64 = stored.len;
    var size: u64 = data.len;
    var sha: []const u8 = try a.print("{x}", .{&sha256(data)});
    const Expect = enum { install, refuse, either };
    var expect: Expect = .install;
    switch (src.index(10)) {
        0, 1 => {},
        2 => { // cut; `stored_size` says what the file was, or what is left of it
            stored = stored[0..src.index(stored.len)];
            if (src.index(2) == 0) claim = stored.len;
            // (a plain file is too short; of several frames the cut may drop only ones that are empty)
            expect = if (packed_form) .either else .refuse;
        },
        3 => {
            stored[src.index(stored.len)] ^= src.valueRangeAtMost(u8, 1, 255);
            expect = .either;
        },
        4 => { // more after what `stored_size` names is never read; a plain file is too long then
            const more = try a.alloc(u8, 1 + src.index(64));
            src.bytes(more);
            stored = try std.mem.concat(a, u8, &.{ stored, more });
            if (!packed_form) expect = .refuse;
        },
        5 => { // a smaller size than the real one
            size = 1 + src.index(data.len);
            if (size != data.len) expect = .refuse;
        },
        6 => {
            size = data.len + 1 + src.index(4096);
            expect = .refuse;
        },
        7 => {
            sha = try a.print("{x}", .{&sha256("other bytes")});
            expect = .refuse;
        },
        8 => if (packed_form) { // `stored_size` names more than the file holds: the frames end early
            claim += 1 + src.index(64);
            expect = .refuse;
        },
        else => if (packed_form) { // names less: the last frame is cut (unless it only held an empty frame)
            claim = src.index(claim);
            expect = .either;
        },
    }

    // a third of the runs also offer a patch from the installed program (`old`) to `data`
    const PatchExpect = enum { none, good, bad, either, not_matching };
    var pe: PatchExpect = .none;
    var old: []const u8 = "old";
    var patch: []u8 = &.{};
    var patch_claim: u64 = 0;
    var from_sha: []const u8 = "";
    if (src.index(3) == 0) {
        old = try dold(S, src, a, data);
        const buf = try a.alloc(u8, zstd.compressBound(data.len));
        const n = try zstd.compress(a, buf, data, .{
            .level = if (src.index(2) == 0) 1 else 3,
            .checksum = src.index(2) == 0,
            .dictionary = .{ .prefix = .{ .bytes = old } },
            .advanced = .{ .window_log = @max(10, std.math.log2_int_ceil(u64, old.len + data.len)) },
        });
        patch = try a.dupe(u8, buf[0..n]);
        patch_claim = patch.len;
        from_sha = try a.print("{x}", .{&sha256(old)});
        pe = .good;
        switch (src.index(9)) {
            0, 1, 2 => {},
            3 => { // cut; `stored_size` says what the file was, or what is left of it
                patch = patch[0..src.index(patch.len)];
                if (src.index(2) == 0) patch_claim = patch.len;
                pe = .either;
            },
            4 => {
                patch[src.index(patch.len)] ^= src.valueRangeAtMost(u8, 1, 255);
                pe = .either;
            },
            5 => { // more than `stored_size` is never read
                patch = try std.mem.concat(a, u8, &.{ patch, "junk after the frame" });
            },
            6 => { // `stored_size` names more than the file holds
                patch_claim += 1 + src.index(64);
                pe = .bad;
            },
            7 => { // a base that is not the installed program
                from_sha = try a.print("{x}", .{&sha256("another program")});
                pe = .not_matching;
            },
            else => { // a bomb: zeros of 1 MiB in a frame of a few bytes
                const zeros = try a.alloc(u8, 1 << 20);
                @memset(zeros, 0);
                const bomb = try a.alloc(u8, zstd.compressBound(zeros.len));
                const m = try zstd.compress(a, bomb, zeros, .{ .level = 1, .checksum = true, .dictionary = .{ .prefix = .{ .bytes = old } }, .advanced = .{ .window_log = 21 } });
                patch = bomb[0..m];
                patch_claim = m;
                pe = .bad;
            },
        }
        // the signed size or hash is another: nothing can decode to it
        if (size != data.len or !std.mem.eql(u8, sha, try a.print("{x}", .{&sha256(data)}))) {
            if (pe != .not_matching) pe = .bad;
        }
    }

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "source");
    try tmp.dir.createDirPath(io, "app");
    try tmp.dir.writeFile(io, .{ .sub_path = "source/f.bin", .data = stored });
    if (pe != .none) try tmp.dir.writeFile(io, .{ .sub_path = "source/p.zstpatch", .data = patch });
    try tmp.dir.writeFile(io, .{ .sub_path = "app/shop", .data = old, .flags = .{ .permissions = .executable_file } });
    var pb: [std.fs.max_path_bytes]u8 = undefined;
    const root = pb[0..try tmp.dir.realPath(io, &pb)];
    const keys = [_][]const u8{"RWQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"};
    var u = try selfupdate.Updater.init(gpa, io, .{
        .app = "shop",
        .version = "1.0.0",
        .source = try a.print("{s}/source", .{root}),
        .public_keys = &keys,
        .program = try a.print("{s}/app/shop", .{root}),
    }, try a.print("{s}/state", .{root}));
    defer u.deinit();
    const offer: selfupdate.Offer = .{ .version = "1.1.0", .notes = "", .released = 0, .required = false, .file = .{
        .target = selfupdate.native_target,
        .name = "f.bin",
        .size = size,
        .sha256 = sha,
        .encoding = if (packed_form) "zstd" else null,
        .stored_size = if (packed_form) claim else null,
        .deltas = if (pe == .none) &.{} else &.{.{ .from_sha256 = from_sha, .name = "p.zstpatch", .stored_size = patch_claim }},
    } };
    var done: std.atomic.Value(u64) = .init(0);
    if (u.downloadVia(&offer, &done)) |via| {
        const got = try tmp.dir.readFileAlloc(io, "app/shop.new", a, .limited(1 << 20));
        if (!std.mem.eql(u8, got, data)) return error.OtherBytesInstalled;
        switch (via) {
            .delta => {
                // only a good patch gives the program, whatever the whole file is
                if (pe == .none or pe == .bad or pe == .not_matching) return error.BadPatchApplied;
                dmark(.delta_used);
            },
            .whole, .whole_after_failed_delta => {
                if (expect == .refuse) return error.BadFileInstalled;
                if (pe == .good) return error.GoodPatchNotUsed;
                if (pe == .not_matching and via != .whole) return error.PatchTriedForAnotherBase;
                if ((pe == .bad or pe == .either) and via != .whole_after_failed_delta) return error.FailedPatchNotCounted;
                if (pe == .none and via != .whole) return error.FallbackWithoutPatch;
                if (pe == .not_matching) dmark(.delta_not_matching);
                if (pe == .bad or pe == .either) dmark(.delta_fell_back);
            },
            .already_downloaded => return error.NothingWasThere,
        }
        dmark(.installed);
    } else |err| {
        if (err != error.BadDownload) return err;
        if (expect == .install) return error.GoodFileRefused;
        if (pe == .good) return error.GoodPatchRefused;
        for ([_][]const u8{ "app/shop.new", "app/shop.new.part" }) |name| {
            tmp.dir.access(io, name, .{}) catch continue;
            return error.LeftoverAfterRefusal;
        }
        if (size < data.len and packed_form) dmark(.bomb_stopped);
        dmark(.refused);
    }
    if (done.load(.monotonic) > size) return error.CounterPassedSignedSize;
    if (packed_form) dmark(.compressed) else dmark(.plain);
}

/// The installed program the patch is made from: `data` with a few bytes changed, with a tail, or another file.
fn dold(comptime S: type, src: *S, a: std.mem.Allocator, data: []const u8) ![]u8 {
    switch (src.index(3)) {
        0 => {
            const out = try a.dupe(u8, data);
            for (0..1 + src.index(4)) |_| out[src.index(out.len)] ^= src.valueRangeAtMost(u8, 1, 255);
            return out;
        },
        1 => {
            const tail = try a.alloc(u8, 1 + src.index(64));
            src.bytes(tail);
            return std.mem.concat(a, u8, &.{ data, tail });
        },
        else => {
            const out = try a.alloc(u8, 1 + src.index(data.len + 64));
            src.bytes(out);
            return out;
        },
    }
}

fn fuzzDownloadSmith(_: void, smith: *testing.Smith) !void {
    try fuzzDownload(testing.Smith, smith, testing.allocator);
}

test "fuzz: download over stored and compressed files, undamaged and damaged" {
    try testing.fuzz({}, fuzzDownloadSmith, .{});
}

fn fuzzVerifySmith(_: void, smith: *testing.Smith) !void {
    try fuzzVerify(testing.Smith, smith, testing.allocator);
}

test "fuzz: verify over signed and damaged manifests" {
    try testing.fuzz({}, fuzzVerifySmith, .{});
}

test "fuzz driver: SELFUPDATE_FUZZ" {
    try fuzz_driver.runAll(.{
        .{ fuzzVerify, .{ .prefix = "SELFUPDATE_FUZZ", .name = "selfupdate-verify" } },
        .{ fuzzDownload, .{ .prefix = "SELFUPDATE_FUZZ", .name = "selfupdate-download" } },
    });
}

test "fuzz harness: 2000 seeds (500 in Debug) reach every label" {
    counts = @splat(0);
    const seeds: usize = if (testkit.longForm("SELFUPDATE_FUZZ")) 2000 else 500;
    for (0..seeds) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzVerify(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("reach: label {t} never hit in {d} seeds\n", .{ @as(Label, @fromBackingInt(@intCast(i))), seeds });
        return error.HarnessDoesNotReach;
    };
}

test "fuzz harness: 600 download seeds reach every label" {
    dcounts = @splat(0);
    for (0..600) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzDownload(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("download seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (dcounts, 0..) |c, i| if (c == 0) {
        std.debug.print("reach: label {t} never hit in 600 seeds\n", .{@as(DLabel, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
