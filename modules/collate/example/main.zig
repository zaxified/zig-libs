// SPDX-License-Identifier: MIT

//! What a consumer of `collate` does: it sorts a list of Czech surnames the way a phone book
//! does ("č" after "c", "ch" after "h"), compares the same list under the root order to show
//! the difference, searches without regard to case and accents, ignores punctuation with the
//! shifted alternate handling, keeps sort keys for a database-style index, and handles a locale
//! the module refuses. Checks only what the module documents.
//!
//! This is an example in the gate sense -- it is built by `zig build check-examples` against
//! the PUBLISHED module (`deps` only, no `test_deps`, no access to anything the module does
//! not export).

const std = @import("std");
const collate = @import("collate");

/// A check that survives every optimize mode (the examples are RUN in the lane's mode; a
/// debug-only assert would vanish in ReleaseFast).
fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

/// A name with its precomputed sort key, as an index would keep them.
const Keyed = struct {
    name: []const u8,
    key: []u8,

    fn lessThan(_: void, a: Keyed, b: Keyed) bool {
        return std.mem.order(u8, a.key, b.key) == .lt;
    }
};

pub fn main() !void {
    var sa: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    defer if (sa.deinit() != 0) @panic("leak");
    const gpa = sa.allocator();

    // 1. The Czech order: c < č < d, and "ch" is a letter after h.
    const cs = try collate.Collator.init("cs-CZ", .{});
    must(std.mem.eql(u8, cs.locale(), "cs"), @src());
    var names = [_][]const u8{ "Novák", "Chalupa", "Černý", "Dvořák", "Hrubý", "Cibulka", "Čapek" };
    std.mem.sort([]const u8, &names, cs, collate.Collator.lessThan);
    const czech = [_][]const u8{ "Cibulka", "Čapek", "Černý", "Dvořák", "Hrubý", "Chalupa", "Novák" };
    for (czech, names) |want, got| must(std.mem.eql(u8, want, got), @src());

    // 2. The root order has no "ch" letter: Chalupa sorts before Cibulka.
    must(collate.Collator.root.compare("Chalupa", "Cibulka") == .lt, @src());
    must(cs.compare("Chalupa", "Cibulka") == .gt, @src());
    must(cs.compare("chata", "hrad") == .gt, @src());

    // 3. Strength: a search that ignores case and accents ("Zlín" == "zlin").
    const blind = try collate.Collator.init("cs", .{ .strength = .primary });
    must(blind.equal("Zlín", "zlin"), @src());
    must(blind.equal("PRAHA", "praha"), @src());
    must(!blind.equal("Praha", "Prahy"), @src());
    // the default (tertiary) strength tells them apart, accents before case
    must(!cs.equal("Zlín", "zlin"), @src());
    must(cs.compare("zlin", "Zlín") == .lt, @src());
    must(cs.compare("zlin", "Zlin") == .lt, @src());

    // 4. Shifted alternate handling: spaces and punctuation do not count at the first three
    // levels, so "de luca" = "deluca" = "de-luca"; the quaternary level still tells them apart.
    const shifted = try collate.Collator.init("root", .{ .alternate = .shifted });
    must(shifted.equal("de luca", "deluca"), @src());
    must(shifted.equal("de-luca", "de luca"), @src());
    const quaternary = shifted.withOptions(.{ .strength = .quaternary, .alternate = .shifted });
    must(quaternary.compare("deluca", "de luca") != .eq, @src());

    // 5. Sort keys: compare once per name, then compare bytes (the order is `compare`'s).
    var keyed: [names.len]Keyed = undefined;
    var made: usize = 0;
    defer for (keyed[0..made]) |k| gpa.free(k.key);
    const unsorted = [_][]const u8{ "Novák", "Chalupa", "Černý", "Dvořák", "Hrubý", "Cibulka", "Čapek" };
    for (unsorted, &keyed) |name, *k| {
        k.* = .{ .name = name, .key = try cs.sortKeyAlloc(gpa, name) };
        made += 1;
    }
    std.mem.sort(Keyed, &keyed, {}, Keyed.lessThan);
    for (czech, keyed) |want, got| must(std.mem.eql(u8, want, got.name), @src());
    // the same key through a writer
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try cs.sortKey(&out.writer, "Cibulka");
    must(std.mem.eql(u8, out.written(), keyed[0].key), @src());

    // 6. A locale is a BCP 47 tag or a POSIX name; an unknown language sorts as root.
    const posix = try collate.Collator.init("cs_CZ.UTF-8", .{});
    must(std.mem.eql(u8, posix.locale(), "cs"), @src());
    const unknown = try collate.Collator.init("xx", .{});
    must(std.mem.eql(u8, unknown.locale(), "root"), @src());

    // 7. A locale whose CLDR rules are not applied is refused, never sorted as root.
    must(collate.unsupportedLocales().len > 0, @src());
    must(collate.tailoredLocales().len > 0, @src());
    if (collate.Collator.init("ko", .{})) |_| must(false, @src()) else |err| must(err == error.UnsupportedLocale, @src());

    // 8. Numbers inside text by their value: invoice 2 before invoice 10.
    const numeric = cs.withOptions(.{ .numeric = true });
    must(cs.compare("Faktura 10", "Faktura 2") == .lt, @src());
    must(numeric.compare("Faktura 10", "Faktura 2") == .gt, @src());
    must(numeric.equal("Faktura 002", "Faktura 2"), @src());
    const by_name = try collate.Collator.init("cs-u-kn", .{});
    must(by_name.options.numeric, @src());

    // 9. Ill-formed UTF-8 counts as U+FFFD, so a damaged name still sorts, next to the
    // replacement character.
    must(cs.compare("a\xffb", "a\u{fffd}b") == .eq, @src());

    std.debug.print("collate example: ok\n", .{});
}
