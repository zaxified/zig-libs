// SPDX-License-Identifier: MIT

//! Review 2026-12-22: category answers written down by hand from UTS #35 part 3
//! and the CLDR rule text (not from the generated table), for the rule shapes the
//! sample files reach only through the generator's own reading of them: a
//! modulus of 100, `v` and `f` conditions, `or` of several `and`s, a compact
//! exponent, and the ordinal sets.

const std = @import("std");
const testing = std.testing;
const plural = @import("root.zig");
const Category = plural.Category;

fn card(locale: []const u8, number: []const u8) Category {
    return plural.rules(locale).?.cardinal(plural.Operands.parse(number).?);
}

fn ord(locale: []const u8, number: []const u8) Category {
    return plural.rules(locale).?.ordinal(plural.Operands.parse(number).?);
}

const Case = struct { []const u8, []const u8, Category };

test "cardinal rules by hand" {
    const cases = [_]Case{
        // ru: one = v=0 and i%10=1 and i%100!=11; few = 2..4 except 12..14; many the rest of integers
        .{ "ru", "1", .one },      .{ "ru", "21", .one },        .{ "ru", "11", .many },      .{ "ru", "2", .few },
        .{ "ru", "12", .many },    .{ "ru", "0", .many },        .{ "ru", "5", .many },       .{ "ru", "1.0", .other },
        .{ "ru", "1.5", .other },
        // pl
         .{ "pl", "1", .one },         .{ "pl", "2", .few },        .{ "pl", "12", .many },
        .{ "pl", "22", .few },     .{ "pl", "112", .many },      .{ "pl", "1.5", .other },    .{ "pl", "0", .many },
        // cs: decimals are `many`
        .{ "cs", "1.5", .many },   .{ "cs", "5", .other },
        // ar: all six
              .{ "ar", "0", .zero },       .{ "ar", "1", .one },
        .{ "ar", "2", .two },      .{ "ar", "3", .few },         .{ "ar", "10", .few },       .{ "ar", "11", .many },
        .{ "ar", "99", .many },    .{ "ar", "100", .other },     .{ "ar", "102", .other },    .{ "ar", "103", .few },
        .{ "ar", "111", .many },   .{ "ar", "0.5", .other },
        // cy
            .{ "cy", "0", .zero },       .{ "cy", "1", .one },
        .{ "cy", "2", .two },      .{ "cy", "3", .few },         .{ "cy", "6", .many },       .{ "cy", "4", .other },
        .{ "cy", "7", .other },
        // sl: `v != 0` is few
           .{ "sl", "1", .one },         .{ "sl", "101", .one },      .{ "sl", "2", .two },
        .{ "sl", "4", .few },      .{ "sl", "5", .other },       .{ "sl", "1.0", .few },
        // ga
             .{ "ga", "1", .one },
        .{ "ga", "2", .two },      .{ "ga", "6", .few },         .{ "ga", "7", .many },       .{ "ga", "10", .many },
        .{ "ga", "11", .other },
        // lv: the `f` conditions
          .{ "lv", "0", .zero },        .{ "lv", "11", .zero },      .{ "lv", "21", .one },
        .{ "lv", "1.0", .one },    .{ "lv", "2", .other },
        // he: `one` for i = 0 with decimals
              .{ "he", "1", .one },        .{ "he", "2", .two },
        .{ "he", "3", .other },    .{ "he", "0.5", .one },       .{ "he", "1.0", .other },
        // fr: 0 and 1.x are `one`; whole millions, also compact, are `many`
           .{ "fr", "0", .one },
        .{ "fr", "1.5", .one },    .{ "fr", "2", .other },       .{ "fr", "1000000", .many }, .{ "fr", "1c6", .many },
        .{ "fr", "1.5c6", .many }, .{ "fr", "1000001", .other }, .{ "fr", "0.5", .one },
        // es: the same, but 1.5 is `other`
             .{ "es", "1", .one },
        .{ "es", "1.5", .other },  .{ "es", "2000000", .many },  .{ "es", "1c3", .other },    .{ "es", "1c6", .many },
        // en: `1.0` is not one; compact `1c6` is other
        .{ "en", "1", .one },      .{ "en", "1.0", .other },     .{ "en", "0", .other },      .{ "en", "1c6", .other },
        // ja has one form
        .{ "ja", "1", .other },    .{ "ja", "1.5", .other },
        // pt: 0 and 1 are `one`; pt_PT only 1
            .{ "pt", "0", .one },        .{ "pt", "1.5", .one },
        .{ "pt_PT", "0", .other }, .{ "pt_PT", "1", .one },
    };
    for (cases) |c| {
        testing.expectEqual(c[2], card(c[0], c[1])) catch |err| {
            std.debug.print("cardinal {s} {s}\n", .{ c[0], c[1] });
            return err;
        };
    }
}

test "ordinal rules by hand" {
    const cases = [_]Case{
        .{ "en", "1", .one },     .{ "en", "2", .two },    .{ "en", "3", .few },     .{ "en", "11", .other },
        .{ "en", "21", .one },    .{ "en", "103", .few },  .{ "en", "112", .other }, .{ "sv", "1", .one },
        .{ "sv", "2", .one },     .{ "sv", "3", .other },  .{ "sv", "11", .other },  .{ "sv", "12", .other },
        .{ "sv", "21", .one },    .{ "sv", "22", .one },   .{ "it", "8", .many },    .{ "it", "11", .many },
        .{ "it", "80", .many },   .{ "it", "800", .many }, .{ "it", "9", .other },   .{ "hu", "1", .one },
        .{ "hu", "5", .one },     .{ "hu", "2", .other },  .{ "fr", "1", .one },     .{ "fr", "2", .other },
        .{ "ca", "1", .one },     .{ "ca", "2", .two },    .{ "ca", "3", .one },     .{ "ca", "4", .few },
        .{ "ca", "5", .other },   .{ "cy", "0", .zero },   .{ "cy", "7", .zero },    .{ "cy", "1", .one },
        .{ "cy", "2", .two },     .{ "cy", "4", .few },    .{ "cy", "5", .many },    .{ "cy", "6", .many },
        .{ "cy", "10", .other },  .{ "kk", "6", .many },   .{ "kk", "10", .many },   .{ "kk", "1", .other },
        // a fraction has no ordinal form but `other`; ca: 1 and 3 are `one` (1r, 3r)
        .{ "en", "1.5", .other },
    };
    for (cases) |c| {
        testing.expectEqual(c[2], ord(c[0], c[1])) catch |err| {
            std.debug.print("ordinal {s} {s}\n", .{ c[0], c[1] });
            return err;
        };
    }
}

test "the sign never changes a category, and no locale answers a category it does not list" {
    for ([_][]const u8{ "1", "2", "5", "21", "1.5" }) |n| {
        var neg: [8]u8 = undefined;
        const text = try std.mem.print(&neg, "-{s}", .{n});
        for ([_][]const u8{ "ru", "ar", "pl", "he" }) |l| try testing.expectEqual(card(l, n), card(l, text));
    }
    for (@import("cldr_plurals.zig").rows) |row| {
        const r: plural.Rules = .{ .row = &row };
        const set = r.cardinalCategories();
        for ([_][]const u8{ "0", "1", "2", "3", "5", "11", "21", "100", "0.5", "1.0", "1.5", "1000000", "1c6" }) |n| {
            try testing.expect(set.contains(r.cardinal(plural.Operands.parse(n).?)));
        }
    }
}
