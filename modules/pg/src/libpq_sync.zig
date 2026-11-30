// SPDX-License-Identifier: MIT

//! Upstream-commit sync ledger: every PostgreSQL commit that touched libpq (or
//! the parts of the tree it builds on) between one pin of this module and the
//! next, with what this module did about it. `tools/libpq-bump.sh` appends the
//! commits of a bump as `.open`; the test below fails until each one is
//! resolved. Only commit hashes and our own notes are recorded here; the
//! upstream subjects and diffs are read at bump time, not copied.

const std = @import("std");

pub const Disposition = union(enum) {
    /// Not reviewed yet. The test fails while any entry is open.
    open,
    /// Behaviour taken over in this module: our commit, or a short note
    /// naming the change.
    ported: []const u8,
    /// Reviewed, nothing to do here, and why.
    not_applicable: []const u8,
};

pub const Entry = struct {
    /// The libpq tag the bump moved TO; the commit is in (previous pin, this tag].
    tag: []const u8,
    /// Full upstream commit hash.
    commit: []const u8,
    disposition: Disposition,
};

/// The first pin. The module was written against this release itself, so
/// nothing before it is owed.
pub const first_pin = "REL_19_0";

pub const entries = [_]Entry{
    // tools/libpq-bump.sh appends here.
};

test "no upstream commit is left open, and every entry is well formed" {
    var open: usize = 0;
    for (entries, 0..) |e, i| {
        try std.testing.expect(std.mem.startsWith(u8, e.tag, "REL_"));
        try std.testing.expectEqual(@as(usize, 40), e.commit.len);
        for (e.commit) |c| try std.testing.expect(std.ascii.isHex(c) and !std.ascii.isUpper(c));
        for (entries[0..i]) |p| try std.testing.expect(!std.mem.eql(u8, p.commit, e.commit));
        switch (e.disposition) {
            .open => {
                std.debug.print("libpq sync: {s} ({s}) is open\n", .{ e.commit, e.tag });
                open += 1;
            },
            .ported, .not_applicable => |s| try std.testing.expect(s.len > 0),
        }
    }
    try std.testing.expectEqual(@as(usize, 0), open);
}
