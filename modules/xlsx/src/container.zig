// SPDX-License-Identifier: MIT

//! What a file is that is no workbook: only enough of OLE's compound file (the
//! container of `.xls`, and of an encrypted `.xlsx`) to tell "it needs a
//! password" from "an old workbook". Written after MS-CFB.

const std = @import("std");
const zipstream = @import("zipstream");

pub const Kind = enum {
    /// Begins as a zip does.
    zip,
    /// A compound file with an encrypted package in it.
    encrypted,
    /// A workbook of Excel 97-2003 or older.
    xls,
    other,
};

const ole_signature = "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";
/// Sectors of an OLE directory looked at. Its entries come in no order, but no
/// real workbook has a thousand streams, and a chain may be a circle.
const max_directory_sectors = 256;

pub fn identify(source: zipstream.Source) error{ReadFailed}!Kind {
    var head: [512]u8 = @splat(0);
    const n = try source.readAt(0, &head);
    if (std.mem.startsWith(u8, head[0..n], "PK")) return .zip;
    if (std.mem.startsWith(u8, head[0..n], ole_signature)) return oleKind(source, &head);
    // A workbook without a container (Excel 2 to 5): a BOF record, its length, a version.
    const bof = n >= 8 and head[0] == 0x09 and switch (head[1]) {
        0, 2, 4, 8 => head[2] >= 4 and head[2] <= 16 and head[3] == 0,
        else => false,
    };
    return if (bof) .xls else .other;
}

fn oleKind(source: zipstream.Source, head: *const [512]u8) error{ReadFailed}!Kind {
    const shift: u6 = switch (std.mem.readInt(u16, head[30..32], .little)) {
        9 => 9,
        12 => 12,
        else => return .other,
    };
    var buf: [4096]u8 = undefined;
    const sector = buf[0 .. @as(usize, 1) << shift];
    var at = std.mem.readInt(u32, head[48..52], .little);
    for (0..max_directory_sectors) |_| {
        if (try source.readAt(sectorOffset(at, shift), sector) != sector.len) break;
        var i: usize = 0;
        while (i < sector.len) : (i += 128) {
            const entry = sector[i..][0..128];
            if (isNamed(entry, "EncryptedPackage")) return .encrypted;
            if (isNamed(entry, "Workbook") or isNamed(entry, "Book")) return .xls;
        }
        // The next sector of the directory, from the allocation table, whose
        // first 109 sectors the header lists.
        const per_sector = sector.len / 4;
        const list = at / per_sector;
        if (list >= 109) break;
        const table = std.mem.readInt(u32, head[76 + list * 4 ..][0..4], .little);
        var next: [4]u8 = undefined;
        if (try source.readAt(sectorOffset(table, shift) + at % per_sector * 4, &next) != 4) break;
        at = std.mem.readInt(u32, &next, .little);
    }
    return .other;
}

fn sectorOffset(n: u32, shift: u6) u64 {
    return (@as(u64, n) + 1) << shift;
}

/// The name is UTF-16, its length counts the 0 at the end. MS-CFB compares names
/// without case.
fn isNamed(entry: *const [128]u8, name: []const u8) bool {
    if (std.mem.readInt(u16, entry[64..66], .little) != (name.len + 1) * 2) return false;
    for (name, 0..) |c, i| {
        if (std.ascii.toLower(entry[i * 2]) != std.ascii.toLower(c) or entry[i * 2 + 1] != 0) return false;
    }
    return true;
}

const testing = std.testing;

fn kindOf(bytes: []const u8) !Kind {
    const m: zipstream.MemorySource = .{ .bytes = bytes };
    return identify(m.source());
}

/// A compound file of 512-byte sectors: the allocation table in sector 0, the
/// directory in sectors 1 and 2, `name` in the last entry.
pub fn oleFile(name: []const u8) [2048]u8 {
    var f: [2048]u8 = undefined;
    fillOle(&f, 9, name);
    return f;
}

/// Four pieces of `1 << shift` bytes: the header, the table, the directory.
fn fillOle(f: []u8, shift: u4, name: []const u8) void {
    @memset(f, 0);
    @memcpy(f[0..8], ole_signature);
    std.mem.writeInt(u16, f[30..32], shift, .little);
    std.mem.writeInt(u32, f[48..52], 1, .little);
    std.mem.writeInt(u32, f[76..80], 0, .little);
    const fat = f[@as(usize, 1) << shift ..];
    std.mem.writeInt(u32, fat[4..8], 2, .little);
    std.mem.writeInt(u32, fat[8..12], 0xFFFF_FFFE, .little);
    putName(f[f.len - 128 ..][0..128], name);
}

fn putName(entry: *[128]u8, name: []const u8) void {
    for (name, 0..) |c, i| entry[i * 2] = c;
    std.mem.writeInt(u16, entry[64..66], @intCast((name.len + 1) * 2), .little);
}

test "sectors of 4096 bytes, and a directory far into the file" {
    const f = try testing.allocator.alloc(u8, 4 * 4096);
    defer testing.allocator.free(f);
    fillOle(f, 12, "EncryptedPackage");
    try testing.expectEqual(Kind.encrypted, try kindOf(f));

    // The directory in sectors 200 and 201, which the second table (sector 7) lists.
    const far = try testing.allocator.alloc(u8, 203 * 512);
    defer testing.allocator.free(far);
    fillOle(far, 9, "Workbook");
    std.mem.writeInt(u32, far[48..52], 200, .little);
    std.mem.writeInt(u32, far[80..84], 7, .little);
    std.mem.writeInt(u32, far[8 * 512 + (200 - 128) * 4 ..][0..4], 201, .little);
    try testing.expectEqual(Kind.xls, try kindOf(far));

    // The last sector the header's tables can list, and the one after it.
    const huge = try testing.allocator.alloc(u8, (109 * 128 + 3) * 512);
    defer testing.allocator.free(huge);
    fillOle(huge, 9, "Workbook");
    @memset(huge[huge.len - 128 ..], 0);
    std.mem.writeInt(u32, huge[48..52], 109 * 128 - 1, .little);
    std.mem.writeInt(u32, huge[76 + 108 * 4 ..][0..4], 7, .little);
    std.mem.writeInt(u32, huge[8 * 512 + 127 * 4 ..][0..4], 109 * 128, .little);
    putName(huge[(109 * 128 + 2) * 512 - 128 ..][0..128], "Workbook");
    try testing.expectEqual(Kind.xls, try kindOf(huge));
    std.mem.writeInt(u32, huge[48..52], 109 * 128, .little);
    @memset(huge[(109 * 128 + 2) * 512 - 128 ..][0..128], 0);
    try testing.expectEqual(Kind.other, try kindOf(huge));
}

test "an encrypted package, an old workbook and neither" {
    try testing.expectEqual(Kind.encrypted, try kindOf(&oleFile("EncryptedPackage")));
    try testing.expectEqual(Kind.xls, try kindOf(&oleFile("Workbook")));
    try testing.expectEqual(Kind.xls, try kindOf(&oleFile("WORKBOOK")));
    try testing.expectEqual(Kind.xls, try kindOf(&oleFile("Book")));
    try testing.expectEqual(Kind.other, try kindOf(&oleFile("WordDocument")));
    try testing.expectEqual(Kind.other, try kindOf(&oleFile("Workbook2")));
    // A name whose characters are not all in the low bytes.
    var wide = oleFile("Book");
    wide[wide.len - 128 + 3] = 1;
    try testing.expectEqual(Kind.other, try kindOf(&wide));
    try testing.expectEqual(Kind.zip, try kindOf("PK\x05\x06"));
    try testing.expectEqual(Kind.xls, try kindOf("\x09\x08\x10\x00\x00\x06\x05\x00"));
    try testing.expectEqual(Kind.xls, try kindOf("\x09\x00\x04\x00\x02\x00\x10\x00"));
    try testing.expectEqual(Kind.xls, try kindOf("\x09\x02\x06\x00\x00\x00\x10\x00"));
    try testing.expectEqual(Kind.xls, try kindOf("\x09\x04\x10\x00\x00\x00\x10\x00"));
    for ([_][]const u8{
        "",                             "P",                                "a;b;c\n1;2;3\n",                   "\t1\t2\t3\t4\t5",                  "<html>",                           ole_signature,
        "\x09\x00\x04\x00\x02\x00\x10", "\x09\x00\x03\x00\x02\x00\x10\x00", "\x09\x00\x11\x00\x02\x00\x10\x00", "\x09\x00\x04\x01\x02\x00\x10\x00", "\x09\x01\x04\x00\x02\x00\x10\x00",
    }) |s|
        try testing.expectEqual(Kind.other, try kindOf(s));
}

test "a damaged compound file ends the search" {
    // A directory that is a circle.
    var circle = oleFile("WordDocument");
    std.mem.writeInt(u32, circle[512 + 8 ..][0..4], 1, .little);
    try testing.expectEqual(Kind.other, try kindOf(&circle));
    for ([_]usize{ 48, 76, 512 + 4 }) |field| {
        for ([_]u32{ 0xFFFF_FFFF, 0xFFFF_FFFE, 0x7FFF_FFFF, 109 * 128, 3 }) |n| {
            var f = oleFile("EncryptedPackage");
            std.mem.writeInt(u32, f[field..][0..4], n, .little);
            _ = try kindOf(&f);
        }
    }
    var sizes = oleFile("Workbook");
    std.mem.writeInt(u16, sizes[30..32], 63, .little);
    try testing.expectEqual(Kind.other, try kindOf(&sizes));
    // Cut anywhere.
    const whole = oleFile("Workbook");
    for (0..whole.len) |n| try testing.expectEqual(Kind.other, try kindOf(whole[0..n]));
}
