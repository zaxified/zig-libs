// SPDX-License-Identifier: MIT

//! What a report-widget consumer does with `jsonshape`: reshape a raw JSON
//! feed (a `{items:[...]}`-style endpoint response) into a `dataframe.Frame`
//! two ways — a JSONPath filter expression, and the poc-compatible
//! `[x,y]` default — and cross-check the filtered row set against `jq`,
//! which most consumers of this shape reach for first.
//!
//! This is an example in the gate sense — it is built by
//! `zig build check-examples` against the PUBLISHED module (`deps` only, no
//! `test_deps`, no access to anything the module does not export).

const std = @import("std");
const jsonshape = @import("jsonshape");

/// A check that survives EVERY optimize mode, unlike a debug-only assert:
/// `-Doptimize=ReleaseFast` compiles those out, and `scripts/test.sh` does not
/// merely BUILD the examples, it RUNS them in the lane's own optimize mode --
/// so in a release lane the check vanished and the example went on printing
/// that it had passed. See `scripts/checks/check-example-assert.py`.
fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

// A sensor feed shaped like a real `getDataview`-style endpoint response.
// `jq -c '[.readings[] | select(.value > 5) | .sensor]'` on this document
// prints `["b","c"]` — the external oracle for the filter-expression case
// below (checked by hand against an installed `jq`; the resulting values
// are asserted directly here since the example itself must stay offline).
const feed =
    \\{"readings":[
    \\  {"sensor":"a","value":3.5},
    \\  {"sensor":"b","value":9.2},
    \\  {"sensor":"c","value":7.8}
    \\]}
;

pub fn main() !void {
    var da: std.heap.DebugAllocator(.{}) = .init;
    defer if (da.deinit() == .leak) @panic("leak");
    const gpa = da.allocator();

    // `shape` parses into and returns arena-scoped memory (README "Memory
    // model") — a caller supplies the arena, same contract as `dataframe`
    // itself.
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    // JSONPath-subset filter expression: only readings whose value exceeds
    // 5, projected to sensor name (text) + value (float). Matches `jq`'s
    // `select(.value > 5)` above.
    const cols = [_]jsonshape.JsonCol{
        .{ .name = "sensor", .key = "sensor", .type = .text },
        .{ .name = "value", .key = "value", .type = .float },
    };
    const filtered = try jsonshape.shape(a, feed, .{
        .path = "readings[?(@.value > 5)]",
        .columns = &cols,
    });
    must(filtered.rowCount() == 2, @src());
    must(std.mem.eql(u8, filtered.cell(0, "sensor").?.asText().?, "b"), @src());
    must(std.mem.eql(u8, filtered.cell(1, "sensor").?.asText().?, "c"), @src());
    std.debug.print("filter [?(@.value > 5)]: {d} rows, matches jq's select(.value > 5)\n", .{filtered.rowCount()});

    // The poc-compatible `[x,y]` default (no `columns`): x/y pulled
    // positionally from the wildcard-matched objects.
    const xy = try jsonshape.shape(a, feed, .{
        .path = "readings[*]",
        .x = "sensor",
        .y = "value",
    });
    must(xy.rowCount() == 3, @src());
    const series = try xy.seriesXY(a, "x", "y");
    std.debug.print("[x,y] default over readings[*]: {d} points, first=({d:.1})\n", .{ series.len, series[0][1] });

    // A path that resolves to nothing (wrong key) degrades to an empty
    // frame with the declared columns — not an error. This is the
    // documented behavior contract, exercised as an effect since it is not
    // a failure the module raises.
    const empty = try jsonshape.shape(a, feed, .{ .path = "no_such_key", .columns = &cols });
    // ⚠ These were debug-only assertions, and the refusal below was `unreachable`.
    // Both are compiled OUT in ReleaseFast, which is one of the two modes
    // `scripts/check-apps.sh` runs examples in — so in the mode that matters
    // this file asserted nothing at all. Returned errors instead.
    if (empty.rowCount() != 0) return error.MissingPathYieldedRows;
    if (empty.columns.len != 2) return error.DeclaredColumnsLost;
    std.debug.print("missing path: 0 rows, {d} declared columns preserved (not an error)\n", .{empty.columns.len});

    // Malformed JSON must be nameable from outside, and must actually be
    // refused: `if (shape(...)) |_| unreachable` reports nothing in ReleaseFast
    // if the parse were ever to succeed.
    if (jsonshape.shape(a, "{not valid json", .{})) |_| {
        return error.MalformedJsonAccepted;
    } else |err| switch (err) {
        error.BadJson => std.debug.print("malformed JSON correctly rejected: BadJson\n", .{}),
        error.OutOfMemory => return err,
        // A path this example never writes cannot match 65,536 nodes; the arm
        // exists because the error is part of the published surface.
        error.TooManyMatches => return err,
        // Likewise: this fixed input is tiny and shallow, so neither the
        // work budget, the nesting cap nor the (opt-in) node cap can trip here.
        error.WorkLimit, error.DepthLimit, error.NodeLimit => return err,
        // Likewise: only a path with functions of the caller's own can fail so.
        error.FunctionFailed => return err,
        // Likewise: the columns here are scalar.
        error.UnsupportedColumnType => return err,
        // Strict-mode path errors: this call leaves `.strict` off, so none of
        // them can occur here; the arm exists because they are published.
        error.PathSyntax, error.PathNotFound, error.NotAnArray => return err,
    }

    // And the bound itself, from outside: an operator-fixed path against a
    // document the caller does not control is refused rather than amplified.
    // This is the check a service doing untrusted projections needs.
    var hostile: std.ArrayList(u8) = .empty;
    try buildBranching(a, &hostile, 12, 2);
    if (jsonshape.shape(a, hostile.items, .{
        .path = "..a..a",
        .columns = &.{.{ .name = "v", .key = "", .type = .float }},
    })) |_| {
        return error.AmplifyingDocumentAccepted;
    } else |err| switch (err) {
        error.TooManyMatches => std.debug.print(
            "hostile {d} B document refused: TooManyMatches\n",
            .{hostile.items.len},
        ),
        else => return err,
    }
}

/// `{"a":[ <b copies> ]}` nested `d` deep. Branching is what amplifies here;
/// a chain of the same byte length does not.
fn buildBranching(a: std.mem.Allocator, out: *std.ArrayList(u8), d: usize, b: usize) !void {
    if (d == 0) {
        try out.appendSlice(a, "1");
        return;
    }
    try out.appendSlice(a, "{\"a\":[");
    for (0..b) |i| {
        if (i > 0) try out.append(a, ',');
        try buildBranching(a, out, d - 1, b);
    }
    try out.appendSlice(a, "]}");
}
