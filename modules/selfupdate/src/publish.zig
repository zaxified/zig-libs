// SPDX-License-Identifier: MIT

//! The other half: puts a release into the directory the programs read.

const std = @import("std");
const minisign = @import("minisign");
const zstd = @import("zstd");
const selfupdate = @import("root.zig");
const swapping = @import("swap.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Manifest = selfupdate.Manifest;

pub const Release = struct {
    app: []const u8,
    version: []const u8,
    min_version: ?[]const u8 = null,
    notes: []const u8 = "",
    released: i64,
    expires: ?i64 = null,
    files: []const Built,
    /// The level of zstd for a file with `zstd` set and for the patches of `from`. A build
    /// without zstd's slower strategies (`-Dprofile=small`, `-Dzstd-all-strategies=false`)
    /// has no level 19: the default is then 3, and a level it lacks is `error.LevelUnsupported`.
    zstd_level: i32 = if (zstd.all_strategies) 19 else 3,

    pub const Built = struct {
        /// As `selfupdate.native_target` of that build: `x86_64-windows`.
        target: []const u8,
        path: []const u8,
        /// Store the file compressed with zstd (`<name>.zst`, `encoding` and `stored_size` in the
        /// manifest). The hash and size in the manifest stay those of the program itself.
        zstd: bool = false,
        /// Earlier builds of the same target (files as they were installed, not compressed;
        /// at most `selfupdate.max_deltas`): a patch from each is published beside this file
        /// when it is smaller than the whole stored file by `min_delta_gain_percent`, and
        /// neither program is above `selfupdate.max_delta_file`. A build that gives no
        /// patch (same file, too big, not smaller) is skipped without an error.
        from: []const []const u8 = &.{},
    };
};

/// A patch is kept only when it is at most this much smaller than the stored whole file.
pub const min_delta_gain_percent = 10;

/// `std.SemanticVersion.parse` without what `std.SemanticVersion.order` cannot
/// compare: it takes a pre-release identifier that begins with more digits than
/// a `usize` holds and goes on with letters, and `order` then runs into
/// `unreachable`. Such a text is no version here.
pub fn parseVersion(text: []const u8) ?std.SemanticVersion {
    const v = std.SemanticVersion.parse(text) catch return null;
    var ids = std.mem.splitScalar(u8, v.pre orelse return v, '.');
    while (ids.next()) |id| _ = std.fmt.parseUnsigned(usize, id, 10) catch |e| switch (e) {
        error.Overflow => return null,
        error.InvalidCharacter => {},
    };
    return v;
}

pub const Error = error{
    /// A name, a version, notes or a target that cannot be, two files for one
    /// target, or none; also a file name (`<app>-<version>-<target>…`, or a
    /// patch's) that is over 200 characters, or notes that make the manifest
    /// `max_manifest` long or longer: no program would take such a release.
    BadRelease,
    /// The directory offers this version or a newer one.
    NotNewer,
    /// What is in the directory is not signed with this key (for `publishBoth`:
    /// with these keys; a directory without a second signature yet is fine).
    ForeignManifest,
    /// The directory has a second signature and `publish` was called, which
    /// makes none: programs that require both would take no update from then on.
    SecondKeyNeeded,
};

/// Copies the files as `<app>-<version>-<target>`, then writes and signs the
/// manifest, last, so that nobody sees a version whose files are not there.
/// Files of older versions stay: somebody may be downloading one.
// secret-api-ok: the keys go by pointer to minisign's signers, which clear their stack; only their public halves are read here
pub fn publish(gpa: Allocator, io: Io, key: *const minisign.KeyPair, release: *const Release, to: Io.Dir) !void {
    return publishWith(gpa, io, key, null, release, to);
}

/// `publish` with a second, post-quantum signature in `manifest.json.minisig2`,
/// for programs with `public_keys_pq`; others do not look at it. Signing takes
/// on the order of a second. Keep the two keys in different places: whoever has
/// one of them alone cannot sign an update for a program that requires both.
// secret-api-ok: the keys go by pointer to minisign's signers, which clear their stack; only their public halves are read here
pub fn publishBoth(gpa: Allocator, io: Io, key: *const minisign.KeyPair, key_pq: *const minisign.slh.KeyPair, release: *const Release, to: Io.Dir) !void {
    return publishWith(gpa, io, key, key_pq, release, to);
}

fn publishWith(gpa: Allocator, io: Io, key: *const minisign.KeyPair, key_pq: ?*const minisign.slh.KeyPair, release: *const Release, to: Io.Dir) !void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const version = parseVersion(release.version) orelse return error.BadRelease;
    if (release.min_version) |v| {
        const least = parseVersion(v) orelse return error.BadRelease;
        if (least.order(version) == .gt) return error.BadRelease;
    }
    if (!selfupdate.goodName(release.app) or release.files.len == 0 or !std.unicode.utf8ValidateSlice(release.notes)) return error.BadRelease;
    for (release.files, 0..) |f, i| {
        if (!selfupdate.goodName(f.target) or f.from.len > selfupdate.max_deltas) return error.BadRelease;
        for (release.files[0..i]) |g| if (std.mem.eql(u8, f.target, g.target)) return error.BadRelease;
        // the names `check` will ask `goodName` about
        const name = try fileName(a, release, f);
        if (!selfupdate.goodName(name)) return error.BadRelease;
        if (f.from.len != 0 and !selfupdate.goodName(try patchName(a, name, @splat('0')))) return error.BadRelease;
    }
    if (try current(a, io, key, key_pq, to)) |m| {
        if (!std.mem.eql(u8, m.app, release.app)) return error.ForeignManifest;
        const there = parseVersion(m.version) orelse return error.ForeignManifest;
        if (version.order(there) != .gt) return error.NotNewer;
    }
    const files = try a.alloc(Manifest.File, release.files.len);
    for (release.files, files) |f, *out| {
        const name = try fileName(a, release, f);
        out.* = try put(a, io, f.path, to, name, if (f.zstd) release.zstd_level else null);
        out.target = f.target;
        out.deltas = try deltas(gpa, a, io, f, out.*, release.zstd_level, to);
    }
    const m: Manifest = .{
        .app = release.app,
        .version = release.version,
        .min_version = release.min_version,
        .notes = release.notes,
        .released = release.released,
        .expires = release.expires,
        .files = files,
    };
    const text = try a.print("{f}\n", .{std.json.fmt(m, .{ .whitespace = .indent_2 })});
    if (text.len >= selfupdate.max_manifest) return error.BadRelease;
    const comment = try a.print("{s} {s}", .{ release.app, release.version });
    const signature = try sign(a, key, text, comment);
    // both made before either is written: a program meets them together
    if (key_pq) |k| try swapping.writeWhole(io, to, selfupdate.signature_pq_name, try signPq(a, io, k, text, comment));
    try swapping.writeWhole(io, to, selfupdate.signature_name, signature);
    try swapping.writeWhole(io, to, selfupdate.manifest_name, text);
}

/// `<app>-<version>-<target>`, `.exe` for Windows, `.zst` when compressed.
fn fileName(a: Allocator, release: *const Release, f: Release.Built) Allocator.Error![]const u8 {
    return a.print("{s}-{s}-{s}{s}{s}", .{ release.app, release.version, f.target, if (std.mem.endsWith(u8, f.target, "-windows")) ".exe" else "", if (f.zstd) ".zst" else "" });
}

/// The patch to the file `whole` from the build whose SHA-256 begins with `from`.
fn patchName(a: Allocator, whole: []const u8, from: [16]u8) Allocator.Error![]const u8 {
    return a.print("{s}-from-{s}.zstpatch", .{ std.mem.cutSuffix(u8, whole, ".zst") orelse whole, &from });
}

/// The text of `manifest.json.minisig`, as the minisign program writes it.
pub fn sign(a: Allocator, key: *const minisign.KeyPair, text: []const u8, comment: []const u8) ![]const u8 {
    const s = try minisign.signFile(a, key, text, .prehashed, comment);
    var out: Io.Writer.Allocating = .init(a);
    try minisign.writeSignatureFile(&out.writer, minisign.default_signature_comment, s.signature, comment, s.global_signature);
    return out.written();
}

/// The text of `manifest.json.minisig2`, as the minisign 2.x program writes it.
pub fn signPq(a: Allocator, io: Io, key: *const minisign.slh.KeyPair, text: []const u8, comment: []const u8) ![]const u8 {
    var s: minisign.slh.RawSignature = undefined;
    try minisign.slh.signFile(a, io, &s, key, text, comment);
    var out: Io.Writer.Allocating = .init(a);
    try minisign.slh.writeSignatureFile(&out.writer, minisign.slh.default_signature_comment, &s, comment);
    return out.written();
}

fn current(a: Allocator, io: Io, key: *const minisign.KeyPair, key_pq: ?*const minisign.slh.KeyPair, to: Io.Dir) !?Manifest {
    const second: ?[]const u8 = to.readFileAlloc(io, selfupdate.signature_pq_name, a, .limited(selfupdate.max_signature_pq)) catch |e| switch (e) {
        error.FileNotFound => null,
        else => return e,
    };
    if (second != null and key_pq == null) return error.SecondKeyNeeded;
    const text = to.readFileAlloc(io, selfupdate.manifest_name, a, .limited(selfupdate.max_manifest)) catch |e| return if (e == error.FileNotFound) null else e;
    const signature = to.readFileAlloc(io, selfupdate.signature_name, a, .limited(selfupdate.max_manifest)) catch |e| return if (e == error.FileNotFound) error.ForeignManifest else e;
    const keys = [_]minisign.RawPublicKey{key.publicKey()};
    const m = if (second) |s|
        selfupdate.verifyBoth(a, &keys, &.{key_pq.?.publicKey()}, text, signature, s)
    else
        selfupdate.verify(a, &keys, text, signature);
    return m catch |e| if (e == error.OutOfMemory) e else error.ForeignManifest;
}

fn put(a: Allocator, io: Io, path: []const u8, to: Io.Dir, name: []const u8, zstd_level: ?i32) !Manifest.File {
    const from = try Io.Dir.cwd().openFile(io, path, .{});
    defer from.close(io);
    var out = try to.createFileAtomic(io, name, .{ .replace = true, .permissions = .executable_file });
    defer out.deinit(io);
    const buf = try a.alloc(u8, 64 * 1024);
    var r = from.reader(io, &.{});
    var hash: std.crypto.hash.sha2.Sha256 = .init(.{});
    var size: u64 = 0;
    var stored: ?u64 = null;
    if (zstd_level) |level| {
        // the hash and size are those of the program; the file gets the frame, with its own checksum
        var fbuf: [64 * 1024]u8 = undefined;
        var fw = out.file.writerStreaming(io, &fbuf);
        var z = try zstd.StreamWriter.init(a, &fw.interface, &.{}, .{ .level = level, .checksum = true });
        defer z.deinit();
        while (true) {
            const n = try r.interface.readSliceShort(buf);
            hash.update(buf[0..n]);
            size += n;
            z.writer.writeAll(buf[0..n]) catch |e| return z.err orelse e;
            if (n < buf.len) break;
        }
        z.finish() catch |e| return z.err orelse e; // (an empty file is refused below, and its temporary file is not kept)
        try fw.interface.flush();
        stored = fw.logicalPos();
    } else while (true) {
        const n = try r.interface.readSliceShort(buf);
        hash.update(buf[0..n]);
        size += n;
        try out.file.writeStreamingAll(io, buf[0..n]);
        if (n < buf.len) break;
    }
    if (size == 0) return error.BadRelease;
    try out.file.sync(io);
    try out.replace(io);
    const digest = hash.finalResult();
    return .{ .target = "", .name = name, .size = size, .sha256 = try a.print("{x}", .{&digest}), .encoding = if (stored != null) "zstd" else null, .stored_size = stored };
}

/// A patch from each earlier build, as `zstd --patch-from=<old> <new>` makes it: the new program
/// compressed with the old one as a raw-content prefix, a window that covers both, and
/// long-distance matching. Written beside the files; a patch that does not pay is not.
fn deltas(gpa: Allocator, a: Allocator, io: Io, built: Release.Built, whole: Manifest.File, level: i32, to: Io.Dir) ![]const Manifest.Delta {
    if (built.from.len == 0) return &.{};
    const new = try readProgram(gpa, io, built.path, selfupdate.max_delta_file) orelse return &.{};
    defer gpa.free(new);
    var list: std.ArrayList(Manifest.Delta) = .empty;
    const whole_stored = whole.stored_size orelse whole.size;
    for (built.from) |path| {
        const old = try readProgram(gpa, io, path, selfupdate.max_delta_file) orelse continue;
        defer gpa.free(old);
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(old, &digest, .{});
        const from_hex = try a.print("{x}", .{&digest});
        if (std.mem.eql(u8, from_hex, whole.sha256)) continue;
        const name = try patchName(a, whole.name, from_hex[0..16].*);
        var seen = false;
        for (list.items) |d| seen = seen or std.mem.eql(u8, d.name, name);
        if (seen) continue;

        const buf = try gpa.alloc(u8, zstd.compressBound(new.len));
        defer gpa.free(buf);
        const window = std.math.log2_int_ceil(u64, old.len + new.len);
        const n = try zstd.compress(gpa, buf, new, .{
            .level = level,
            .checksum = true,
            .advanced = .{ .window_log = @max(window, 10), .long_distance_matching = .enable },
            .dictionary = .{ .prefix = .{ .bytes = old } },
        });
        if (!pays(n, whole_stored)) continue;
        try swapping.writeWhole(io, to, name, buf[0..n]);
        try list.append(a, .{ .from_sha256 = from_hex, .name = name, .stored_size = n });
    }
    return list.items;
}

/// A patch of `patch` bytes is kept when it is at least `min_delta_gain_percent` smaller than `whole`.
fn pays(patch: u64, whole: u64) bool {
    return patch * 100 <= whole * (100 - min_delta_gain_percent);
}

test "pays: the margin is 10 percent, inclusive" {
    try std.testing.expect(pays(90, 100));
    try std.testing.expect(!pays(91, 100));
    try std.testing.expect(pays(0, 1));
    try std.testing.expect(!pays(100, 100));
}

/// The whole file, or null when it is empty or longer than `limit`.
fn readProgram(gpa: Allocator, io: Io, path: []const u8, limit: u64) !?[]u8 {
    const f = try Io.Dir.cwd().openFile(io, path, .{});
    defer f.close(io);
    const size = (try f.stat(io)).size;
    if (size == 0 or size > limit) return null;
    const bytes = try gpa.alloc(u8, @intCast(size));
    errdefer gpa.free(bytes);
    var r = f.reader(io, &.{});
    if (try r.interface.readSliceShort(bytes) != bytes.len) return error.FileChanged;
    return bytes;
}
