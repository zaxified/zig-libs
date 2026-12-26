// SPDX-License-Identifier: MIT
//! `/proc/self/mountinfo` parser (`proc(5)`) — the richer source, and per the
//! reasoning below, generally the better one for anything beyond a `df`-style
//! summary.
//!
//! **Why this file exists alongside `mounts.zig` instead of replacing it.**
//! `mountinfo` carries what `mounts` cannot: the mount ID and parent ID (a
//! real tree, not a flat list — `findmnt`/`libmount` build the mount tree
//! from exactly these two fields), the mount's *root within its filesystem*
//! (distinguishing a bind mount of a subdirectory from the whole
//! filesystem), and `major:minor` (identifies the underlying device/block
//! group without a second syscall). It is also what modern tooling actually
//! reads — `findmnt`, `libmount`, `systemd` all parse `mountinfo`, not
//! `mounts`. `mounts.zig` earns its place anyway: it is the simpler,
//! `fstab`/`mtab`(5)-shaped four-column format a "what is mounted" consumer
//! most often actually wants, it is what `mount`(8)'s traditional output and
//! `/etc/mtab` mirror, and its column order changes only if the kernel
//! breaks four decades of userspace, whereas `mountinfo`'s optional-fields
//! section has grown twice since Linux 2.6.26 introduced it. Cover both,
//! choose per need: `mounts` for "what's mounted and how full", `mountinfo`
//! for anything that needs the tree, the bind-mount root, or the device
//! number.

const std = @import("std");
const mounts = @import("mounts.zig");

/// One `/proc/self/mountinfo` row. String fields are allocator-owned and
/// already unescaped where the kernel escapes them (`root`, `mount_point`,
/// `mount_source` — see `mounts.unescapeOctal`); `options`/`optional_fields`/
/// `super_options` are handed back **raw, escapes and all**.
///
/// ⚠ This used to say those three "the kernel does not escape … (no
/// arbitrary path bytes can appear in them)", and that is false: option
/// values routinely carry paths. Measured on a live kernel — an overlay
/// mount whose `lowerdir` contains a space yields
/// `lowerdir=/…/low\040er` inside `super_options`. They are left raw
/// because unescaping must happen AFTER the caller splits on `,`, never
/// before: decode first and a `\040` becomes a real space that a
/// whitespace-splitting caller then mis-splits. So the recipe is
/// `splitScalar(u8, super_options, ',')` and then `mounts.unescapeOctal` on
/// whatever value you keep. (A path containing a literal comma is
/// unrepresentable in this format at all — the kernel escapes space, tab,
/// newline and backslash, and nothing else.) `super_options` is the whole rest
/// of the line, so it can also hold literal spaces that a filesystem did not
/// escape (WSL2's 9p, in `aname=…;path=…`).
pub const MountinfoEntry = struct {
    /// Unique ID for this mount (field 1) — not stable across
    /// unmount/remount, only within one `/proc/self/mountinfo` snapshot.
    mount_id: u32,
    /// ID of the parent mount (field 2); the ID of the mount at
    /// `mount_point`'s parent directory, or `mount_id` itself for the root
    /// of the mount namespace.
    parent_id: u32,
    /// Major device number (field 3, before the `:`).
    dev_major: u32,
    /// Minor device number (field 3, after the `:`).
    dev_minor: u32,
    /// Root of the mount *within its filesystem* (field 4) — `/` for a
    /// normal mount, a subdirectory for a bind mount of less than the whole
    /// filesystem.
    root: []u8,
    /// Mount point relative to the process's root (field 5).
    mount_point: []u8,
    /// Per-mount options (field 6, e.g. `rw,noatime`) — distinct from
    /// `super_options`, which are per-filesystem-instance.
    options: []u8,
    /// Optional fields (field 7, zero or more, e.g. `shared:2`,
    /// `master:1`, `propagate_from:3`, `unbindable`), space-joined verbatim
    /// as they appeared before the `-` separator; empty if none.
    optional_fields: []u8,
    /// Filesystem type (field 9, e.g. `ext4`, `overlay`).
    fs_type: []u8,
    /// Mount source (field 10) — device path or pseudo-name, same role as
    /// `mounts.MountEntry.device`.
    mount_source: []u8,
    /// Per-filesystem-instance super options (field 11, e.g.
    /// `rw,errors=continue`).
    super_options: []u8,

    pub fn free(self: MountinfoEntry, gpa: std.mem.Allocator) void {
        gpa.free(self.root);
        gpa.free(self.mount_point);
        gpa.free(self.options);
        gpa.free(self.optional_fields);
        gpa.free(self.fs_type);
        gpa.free(self.mount_source);
        gpa.free(self.super_options);
    }
};

pub fn freeAll(gpa: std.mem.Allocator, entries: []MountinfoEntry) void {
    for (entries) |e| e.free(gpa);
    gpa.free(entries);
}

/// Parses already-read `/proc/self/mountinfo`-shaped text. Offline, no I/O.
/// A malformed line (too few fields, a missing `-` separator, or a
/// non-numeric ID/major:minor) is skipped, not fatal — matching
/// `mounts.parseMounts` and `procnet`'s parsers.
pub fn parseMountinfo(gpa: std.mem.Allocator, text: []const u8) ![]MountinfoEntry {
    var out: std.ArrayList(MountinfoEntry) = .empty;
    // NOT `freeAll(gpa, out.toOwnedSlice(gpa) catch &.{})`: toOwnedSlice can
    // itself allocate (to shrink the backing buffer to `items.len`), so on
    // the exact same allocator-failure path this errdefer exists to guard
    // against, that call can *also* fail — the `catch &.{}` then silently
    // substitutes an empty slice and every already-collected entry leaks
    // (caught by the FailingAllocator sweep test below). Free `out.items`
    // directly and `deinit` the backing buffer instead: neither allocates,
    // so this cannot itself fail.
    errdefer {
        for (out.items) |e| e.free(gpa);
        out.deinit(gpa);
    }

    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (parseLine(gpa, line)) |entry| {
            // parseLine's own errdefers discharge (without firing) the
            // moment it returns successfully, so none of entry's seven
            // heap-owned fields have any cleanup registered here — arm one
            // before the fallible append, or a failed append leaks all
            // seven.
            errdefer entry.free(gpa);
            try out.append(gpa, entry);
        } else |err| switch (err) {
            // A malformed row is skipped; OutOfMemory is not a malformed row
            // (sweep DF-2): swallowing it returned a plausible short table.
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        }
    }
    return out.toOwnedSlice(gpa);
}

fn parseLine(gpa: std.mem.Allocator, line: []const u8) !MountinfoEntry {
    var toks = std.mem.tokenizeAny(u8, line, " \t");

    const mount_id = try std.fmt.parseInt(u32, toks.next() orelse return error.Malformed, 10);
    const parent_id = try std.fmt.parseInt(u32, toks.next() orelse return error.Malformed, 10);

    const maj_min = toks.next() orelse return error.Malformed;
    const colon = std.mem.findScalar(u8, maj_min, ':') orelse return error.Malformed;
    const dev_major = try std.fmt.parseInt(u32, maj_min[0..colon], 10);
    const dev_minor = try std.fmt.parseInt(u32, maj_min[colon + 1 ..], 10);

    const root_raw = toks.next() orelse return error.Malformed;
    const mount_point_raw = toks.next() orelse return error.Malformed;
    const options = toks.next() orelse return error.Malformed;

    // F8 audit finding: a real kernel-emitted row carries exactly ONE bare
    // "-" token (the mandated separator, proc(5)) — none of the optional
    // fields the kernel actually emits (`shared:N`, `master:N`,
    // `propagate_from:N`, `unbindable`) is ever literally "-". The old scan
    // stopped at the FIRST "-" and assumed it was the separator; a forged
    // row (this parser's own doc comment already names untrusted
    // bind-mounted/faked `/proc` and caller-supplied snapshot files as
    // reachable inputs) carrying a SECOND "-" earlier than the real one made
    // that assumption wrong silently: the real separator, fs_type,
    // mount_source and super_options all shifted by one field each, with the
    // genuine trailing tokens simply dropped unconsumed — not an error, a
    // well-formed WRONG row (the same shape `mounts.unescapeOctal`'s
    // out-of-range escape had before it was made to reject rather than
    // wrap). Counting first, over a copy of the iterator so the real scan
    // below is untouched, turns an ambiguous row into a rejected one instead
    // of a silently mis-parsed one.
    var dash_count: usize = 0;
    var probe = toks;
    while (probe.next()) |tok| {
        if (std.mem.eql(u8, tok, "-")) dash_count += 1;
    }
    if (dash_count != 1) return error.Malformed;

    // Zero or more optional fields, terminated by the bare "-" token just
    // counted above (uniqueness guarantees the first occurrence found here
    // is the only one, hence the real separator).
    var opt_start: ?usize = null;
    var opt_end: usize = 0;
    var found_sep = false;
    while (toks.next()) |tok| {
        if (std.mem.eql(u8, tok, "-")) {
            found_sep = true;
            break;
        }
        if (opt_start == null) opt_start = tokenOffset(line, tok);
        opt_end = tokenOffset(line, tok) + tok.len;
    }
    if (!found_sep) return error.Malformed;
    const optional_fields_raw = if (opt_start) |s| line[s..opt_end] else "";

    const fs_type = toks.next() orelse return error.Malformed;
    const mount_source_raw = toks.next() orelse return error.Malformed;
    // The last field runs to the end of the line: WSL2's 9p writes unescaped
    // spaces into it.
    const super_options = std.mem.trim(u8, toks.rest(), " \t");
    if (super_options.len == 0) return error.Malformed;

    const root = try mounts.unescapeOctal(gpa, root_raw);
    errdefer gpa.free(root);
    const mount_point = try mounts.unescapeOctal(gpa, mount_point_raw);
    errdefer gpa.free(mount_point);
    const mount_source = try mounts.unescapeOctal(gpa, mount_source_raw);
    errdefer gpa.free(mount_source);

    const options_dup = try gpa.dupe(u8, options);
    errdefer gpa.free(options_dup);
    const optional_fields_dup = try gpa.dupe(u8, optional_fields_raw);
    errdefer gpa.free(optional_fields_dup);
    const fs_type_dup = try gpa.dupe(u8, fs_type);
    errdefer gpa.free(fs_type_dup);
    const super_options_dup = try gpa.dupe(u8, super_options);

    return .{
        .mount_id = mount_id,
        .parent_id = parent_id,
        .dev_major = dev_major,
        .dev_minor = dev_minor,
        .root = root,
        .mount_point = mount_point,
        .options = options_dup,
        .optional_fields = optional_fields_dup,
        .fs_type = fs_type_dup,
        .mount_source = mount_source,
        .super_options = super_options_dup,
    };
}

/// Byte offset of `tok` within `line`, assuming `tok` is a slice of `line`
/// (always true for tokens returned by `std.mem.tokenizeAny` over `line`).
fn tokenOffset(line: []const u8, tok: []const u8) usize {
    return @intFromPtr(tok.ptr) - @intFromPtr(line.ptr);
}

/// Reads and parses `/proc/self/mountinfo`. `null` on a missing/unreadable
/// file (e.g. `/proc` not mounted) — not an error, matching
/// `mounts.readMounts`.
///
/// Size: capped at `mountinfo_read_limit` (1 MiB) -- about 10 000 rows of real
/// length, ~100 000+ of minimal length. A consumer that `statfs`-es every row
/// should dedupe and cap what it queries itself (sweep RV-DF-3).
pub fn readMountinfo(gpa: std.mem.Allocator, io: std.Io) !?[]MountinfoEntry {
    const text = try readVirtualFile(gpa, io, "/proc/self/mountinfo", mountinfo_read_limit) orelse return null;
    defer gpa.free(text);
    return try parseMountinfo(gpa, text);
}

/// A parsed mountinfo table and whether the read was cut at its limit.
pub const Read = struct {
    entries: []MountinfoEntry,
    /// The file was longer than the read limit; `entries` is a whole-line prefix.
    truncated: bool,

    pub fn deinit(r: Read, gpa: std.mem.Allocator) void {
        freeAll(gpa, r.entries);
    }
};

/// `readMountinfo` with a caller-chosen read `limit` that reports a cut.
pub fn readMountinfoLimited(gpa: std.mem.Allocator, io: std.Io, limit: usize) !?Read {
    var cut = false;
    const text = try readVirtualFileCut(gpa, io, "/proc/self/mountinfo", limit, &cut) orelse return null;
    defer gpa.free(text);
    return .{ .entries = try parseMountinfo(gpa, text), .truncated = cut };
}

/// `readMountinfo` for another process's mount namespace: `/proc/<pid>/mountinfo`
/// (`findmnt --task <pid>`, moby's `PidMountInfo`). `null` when that file cannot
/// be opened or read (no such process, no permission, `/proc` not mounted), as
/// `readMountinfo`. Mount points are relative to THAT process's root. Same 1 MiB
/// cap. `pid` 0 is refused as `null`, not read as `/proc/0/…`.
pub fn readMountinfoOf(gpa: std.mem.Allocator, io: std.Io, pid: u32) !?[]MountinfoEntry {
    if (pid == 0) return null;
    var buf: [48]u8 = undefined;
    const path = std.fmt.bufPrint(&buf, "/proc/{d}/mountinfo", .{pid}) catch unreachable; // 6 + 10 + 10 bytes at most
    const text = try readVirtualFile(gpa, io, path, mountinfo_read_limit) orelse return null;
    defer gpa.free(text);
    return try parseMountinfo(gpa, text);
}

/// Bound on how much of `/proc/self/mountinfo` is read — the same 1 MiB
/// headroom `mounts.mount_table_read_limit` documents, over a table whose
/// rows are longer. Named rather than inline so the number is visible, and
/// so a test can reason about it: past this the read TRUNCATES, it does not
/// fail — see `readVirtualFile`.
pub const mountinfo_read_limit = 1024 * 1024;

/// `mounts.readVirtualFile`, reused rather than copied.
///
/// ⚠ This file used to carry a byte-for-byte duplicate of it, and the
/// duplicate is why the truncation claim was wrong in two places at once:
/// both copies promised that the cut final row is "skipped as malformed by
/// the parser", and neither parser does that — see the account on
/// `mounts.readVirtualFile`. One copy, one fix.
const readVirtualFile = mounts.readVirtualFile;
const readVirtualFileCut = mounts.readVirtualFileCut;

const testing = std.testing;

test "parseMountinfo: real kernel capture" {
    const text = @embedFile("testdata/mountinfo_sample.txt");
    const entries = try parseMountinfo(testing.allocator, text);
    defer freeAll(testing.allocator, entries);

    try testing.expect(entries.len > 0);

    var found_root = false;
    for (entries) |e| {
        if (std.mem.eql(u8, e.mount_point, "/")) {
            found_root = true;
            try testing.expectEqualStrings("ext4", e.fs_type);
            try testing.expectEqualStrings("/", e.root);
            try testing.expect(std.mem.startsWith(u8, e.mount_source, "/dev/"));
            try testing.expect(e.mount_id > 0);
            try testing.expect(e.parent_id > 0);
        }
    }
    try testing.expect(found_root);
}

test "parseMountinfo: optional fields captured, and absent when the row has none" {
    const text = @embedFile("testdata/mountinfo_sample.txt");
    const entries = try parseMountinfo(testing.allocator, text);
    defer freeAll(testing.allocator, entries);

    var found_shared = false;
    var found_none = false;
    for (entries) |e| {
        if (std.mem.find(u8, e.optional_fields, "shared:") != null) found_shared = true;
        if (e.optional_fields.len == 0) found_none = true;
    }
    try testing.expect(found_shared);
    try testing.expect(found_none);
}

test "parseMountinfo: octal-escaped mount point with a space decodes correctly" {
    const text = @embedFile("testdata/mountinfo_escaped.txt");
    const entries = try parseMountinfo(testing.allocator, text);
    defer freeAll(testing.allocator, entries);

    try testing.expectEqual(@as(usize, 1), entries.len);
    try testing.expectEqualStrings("/mnt/My Backup Drive", entries[0].mount_point);
    try testing.expectEqualStrings("/dev/sdb1", entries[0].mount_source);
    try testing.expectEqual(@as(u32, 42), entries[0].mount_id);
    try testing.expectEqual(@as(u32, 8), entries[0].dev_major);
    try testing.expectEqual(@as(u32, 17), entries[0].dev_minor);
}

test "parseMountinfo: malformed line (no '-' separator) is skipped, not fatal" {
    const text =
        "36 35 98:0 / / rw,noatime shared:1 - ext3 /dev/root rw,errors=continue\n" ++
        "this is not a mountinfo line at all\n" ++
        "37 35 98:1 / /boot rw shared:2 - vfat /dev/root2 rw\n";
    const entries = try parseMountinfo(testing.allocator, text);
    defer freeAll(testing.allocator, entries);
    try testing.expectEqual(@as(usize, 2), entries.len);
}

test "F8 TEETH: a forged row with a second '-' token is rejected, not silently shifted" {
    // A genuine kernel row has exactly one bare "-" token. This one has two:
    // an extra "-" standing in for an optional field, BEFORE the real
    // separator. The old scan stopped at the first one and read
    // fs_type/mount_source/super_options off the wrong tokens — "shared:1"
    // as fs_type, the real separator "-" as mount_source, "ext4" (the real
    // fs_type) as super_options — with the genuine "/dev/sda1" and
    // "rw,relatime" silently dropped, unconsumed. That is a well-formed
    // WRONG row, not a rejected one, which is what made this worth a test:
    // the parser must now refuse it instead of returning it.
    const text = "1 2 8:1 / /mnt rw - shared:1 - ext4 /dev/sda1 rw,relatime\n";
    const entries = try parseMountinfo(testing.allocator, text);
    defer freeAll(testing.allocator, entries);
    try testing.expectEqual(@as(usize, 0), entries.len); // rejected, not shifted
}

test "F8 TEETH: a forged row whose second '-' lands exactly on the trailing fields is also rejected" {
    // The narrower case the leftover-token shape above cannot by itself
    // catch: the extra "-" replaces one of the three trailing fields
    // (super_options here) instead of leaving anything unconsumed, so the
    // token COUNT after the true separator still matches. Only counting all
    // bare "-" tokens up front (not just checking for leftovers) catches
    // this one.
    const text = "1 2 8:1 / /mnt rw shared:1 - ext4 /dev/sda1 -\n";
    const entries = try parseMountinfo(testing.allocator, text);
    defer freeAll(testing.allocator, entries);
    try testing.expectEqual(@as(usize, 0), entries.len);
}

test "F8 TEETH: positive control — a real single-separator row still parses" {
    // Must survive: this is the shape of every genuine kernel row (and the
    // existing `mountinfo_sample.txt`/`mountinfo_escaped.txt` goldens, which
    // stay green through this change too) — one "-" token, used once.
    const text = "36 35 98:0 / / rw,noatime shared:1 - ext3 /dev/root rw,errors=continue\n";
    const entries = try parseMountinfo(testing.allocator, text);
    defer freeAll(testing.allocator, entries);
    try testing.expectEqual(@as(usize, 1), entries.len);
    try testing.expectEqualStrings("ext3", entries[0].fs_type);
    try testing.expectEqualStrings("/dev/root", entries[0].mount_source);
    try testing.expectEqualStrings("rw,errors=continue", entries[0].super_options);
    try testing.expectEqualStrings("shared:1", entries[0].optional_fields);
}

test "parseMountinfo: empty text yields zero entries, not an error" {
    const entries = try parseMountinfo(testing.allocator, "");
    defer freeAll(testing.allocator, entries);
    try testing.expectEqual(@as(usize, 0), entries.len);
}

test "parseMountinfo: no leak whichever allocation fails, incl. the outer append" {
    // parseLine's own errdefers discharge (without firing) once it returns
    // successfully, so by the time control is back in parseMountinfo none of
    // the entry's seven heap fields have any cleanup registered at all. If
    // `out.append` then fails, all seven leaked — worse than mounts.zig's
    // single-field leak, since parseMountinfo registered nothing.
    const text = "36 35 98:0 / / rw,noatime shared:1 - ext3 /dev/root rw,errors=continue\n";

    // Discover exactly how many allocations one fully successful parse
    // makes, so the sweep below is complete without a guessed bound.
    var counter = std.testing.FailingAllocator.init(testing.allocator, .{});
    const baseline = try parseMountinfo(counter.allocator(), text);
    freeAll(testing.allocator, baseline);
    const total_allocs = counter.alloc_index;

    // Fail at every possible point in turn, including the very last
    // allocation (the outer `out.append` growth) — `std.testing.allocator`
    // is the real backing store under every FailingAllocator below and
    // reports any leak at test teardown.
    var fail_index: usize = 0;
    while (fail_index <= total_allocs) : (fail_index += 1) {
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        if (parseMountinfo(fa.allocator(), text)) |entries| {
            freeAll(testing.allocator, entries);
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
        }
    }
}

// `readMountinfo` is the live-file entry point (see README's API example) —
// same reasoning as `mounts.zig`'s `readMounts` test: `parseMountinfo` alone
// being exercised is exactly how this module shipped a compile error in
// `readVirtualFile`'s body, never forced into semantic analysis by any test.
// `/proc/self/mountinfo` is guaranteed present on this module's Linux-only
// target, same assumption `statfs.zig`'s live `query("/")` test makes.
test "readMountinfo: live /proc/self/mountinfo round-trips through the real Io reader" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const entries = try readMountinfo(testing.allocator, io) orelse
        return error.SkipZigTest; // /proc not mounted — not expected on this module's Linux-only target, but not this test's job to assert that
    defer freeAll(testing.allocator, entries);

    try testing.expect(entries.len > 0);
    var found_root = false;
    for (entries) |e| {
        if (std.mem.eql(u8, e.mount_point, "/")) found_root = true;
    }
    try testing.expect(found_root);
}

// The truncation test that used to sit here tested the duplicate above,
// and is now `mounts.zig`'s — one function, one test. Its old comment
// argued that "both copies get their own test because both are their own
// function", which was the right worry about the wrong arrangement.

// Same threat model as `mounts.zig`'s fuzz harness (see its doc comment):
// `/proc/self/mountinfo` is kernel-emitted but not trusted input in a
// bind-mounted/faked-`/proc` container, and this parser also accepts a
// caller-supplied snapshot file. The numeric-field parsing here
// (`mount_id`/`parent_id`/`major:minor`) is extra surface `mounts.zig`
// doesn't have, and the "-" separator scan is its own bounds-sensitive loop.
const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;
const fuzz_fixture = @embedFile("testdata/mountinfo_sample.txt");
const fuzz_fixture_escaped = @embedFile("testdata/mountinfo_escaped.txt");

/// Size of the one blob every decision in `shapeInput` is derived from.
const fuzz_input_len = 2048;

/// **Both** samples, because a mutation strategy is only as good as what it
/// mutates: the plain capture contains **zero backslashes**, so the escape
/// decoder was unreachable from it by any small number of byte flips. The
/// escaped fixture puts real `\ooo` sequences in front of the mutator, where
/// flipping one digit reaches the out-of-range case.
const fuzz_samples = [_][]const u8{ fuzz_fixture, fuzz_fixture_escaped };

test "fuzz: parseMountinfo never panics, OOB or leaks, arbitrary or mutated-real bytes" {
    try std.testing.fuzz({}, fuzzParseMountinfoNeverLeaks, .{ .corpus = &.{ fuzz_fixture, fuzz_fixture_escaped } });
}

fn fuzzParseMountinfoNeverLeaks(_: void, smith: *std.testing.Smith) !void {
    // The blob first, in one draw; the harness reads it back through a cursor.
    var raw: [fuzz_input_len]u8 = undefined;
    smith.bytes(&raw);
    var src: ScriptSource = .{ .cur = .{ .bytes = &raw } };
    try mountinfoHarness(ScriptSource, &src, testing.allocator);
}

/// `testing.fuzz`'s source: the blob `smith.bytes` produced, read by a cursor.
const ScriptSource = struct {
    cur: testkit.fuzz.Cursor,

    pub fn bytes(self: *ScriptSource, buf: []u8) void {
        for (buf) |*b| b.* = self.cur.byte();
    }
};

const FuzzLabel = enum { no_entries, entries, from_sample };
var fuzz_reach: [@typeInfo(FuzzLabel).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: FuzzLabel) void {
    fuzz_reach[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

/// The harness body, generic over its source of choices (`testing.fuzz`'s
/// `ScriptSource`, the driver's `fuzz_driver.Rng`).
fn mountinfoHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var raw: [fuzz_input_len]u8 = undefined;
    src.bytes(&raw);
    var buf: [fuzz_input_len]u8 = undefined;
    if (raw[0] & 3 != 0) mark(.from_sample);
    const entries = try parseMountinfo(gpa, shapeInput(&raw, &buf));
    if (entries.len == 0) mark(.no_entries) else mark(.entries);
    freeAll(gpa, entries);
}

test "fuzz driver: DISKFREE_FUZZ (mountinfo)" {
    try fuzz_driver.run(mountinfoHarness, .{ .prefix = "DISKFREE_FUZZ", .name = "diskfree-mountinfo" });
}

test "fuzz harness (mountinfo): 300 seeds in every test run, and they get everywhere" {
    fuzz_reach = @splat(0);
    for (0..300) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        mountinfoHarness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("diskfree mountinfo seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (fuzz_reach, 0..) |n, i| if (n == 0) {
        std.debug.print("reach: label {t} never hit in 300 seeds\n", .{@as(FuzzLabel, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}

/// Turns one blob of fuzzer/corpus bytes into a parser input: either the
/// bytes themselves, or a real `/proc` capture with byte-driven mutations.
///
/// ⚠ **Every decision here is read out of the blob, never drawn from a
/// range, and that is the whole point.** `Smith`'s ranged draws
/// (`valueRangeAtMost`, `index`, `value`) consume 8 bytes, read them as one
/// little-endian `u64`, and return the range's **minimum** unless that `u64`
/// already lies inside the range — no scaling, no modulo. ASCII text never
/// lands in a small range, so outside `zig build --fuzz` EVERY ranged draw
/// returned its minimum: the previous version of this harness picked branch
/// 0, drew length 0, and ran the parser on `""` — twice per gate run, and
/// nothing else. That is how the `\400` overflow in `unescapeOctal` survived
/// to this module's first audit. `Smith.bytes` copies the input
/// faithfully in both modes, so deriving from bytes is what makes a corpus
/// entry mean anything outside the fuzzer.
///
/// Measured, not inferred: with `Smith{ .in = "/dev/sda1 /mnt/x ext4 …" }`,
/// `valueRangeAtMost(u8, 0, 1)`, `valueRangeAtMost(u16, 0, 2048)`,
/// `value(u8)` and `index(165)` all return **0**; with an input crafted as
/// in-range little-endian `u64` words they return 1, 900, 200 and 77.
fn shapeInput(raw: *const [fuzz_input_len]u8, buf: []u8) []const u8 {
    const ctl = raw[0];
    const want = (@as(usize, raw[1]) << 8) | raw[2];
    const body = raw[3..];
    // One shape in four: the blob itself, at a byte-derived length.
    if (ctl & 3 == 0) return body[0 .. want % (body.len + 1)];

    const sample = fuzz_samples[(ctl >> 2) % fuzz_samples.len];
    const len = @min(sample.len, buf.len);
    if (len == 0) return buf[0..0];
    @memcpy(buf[0..len], sample[0..len]);
    // Up to 24 mutations, three bytes each: position high, position low,
    // replacement byte. A run of three zeros ends the walk, so a corpus
    // entry shorter than the blob mutates only as far as its own bytes
    // reach — `Smith.bytes` zero-pads the tail.
    var i: usize = 0;
    while (i + 3 <= body.len and i < 3 * 24) : (i += 3) {
        if (body[i] == 0 and body[i + 1] == 0 and body[i + 2] == 0) break;
        buf[((@as(usize, body[i]) << 8) | body[i + 1]) % len] = body[i + 2];
    }
    return buf[0..len];
}

test "super_options is the rest of the line, unescaped spaces included (WSL2 9p)" {
    // The row shape of prometheus/procfs's WSL2 fixture: a space in the Windows path.
    const text = "1 0 0:1 / /mnt/c rw,noatime - 9p C:\\134 rw,dirsync,aname=drvfs;path=C:\\Program Files;uid=1000,trans=fd \t\n";
    const entries = try parseMountinfo(testing.allocator, text);
    defer freeAll(testing.allocator, entries);
    try testing.expectEqual(@as(usize, 1), entries.len);
    try testing.expectEqualStrings("rw,dirsync,aname=drvfs;path=C:\\Program Files;uid=1000,trans=fd", entries[0].super_options);
    try testing.expectEqualStrings("C:\\", entries[0].mount_source);
}

test "a row whose super_options are only spaces is malformed and skipped" {
    const entries = try parseMountinfo(testing.allocator, "1 0 0:1 / /a rw - ext4 /dev/a  \t \n");
    defer freeAll(testing.allocator, entries);
    try testing.expectEqual(@as(usize, 0), entries.len);
}
