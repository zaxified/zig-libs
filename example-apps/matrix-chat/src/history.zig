//! What was written in a room before somebody was invited: whoever invites them
//! gives them the keys, in an encrypted file, and their client takes the keys of
//! the one whose invitation the user accepted.

const std = @import("std");
const matrix_client = @import("matrix-client");
const matrix_crypto = @import("matrix-crypto");
const application = @import("app.zig");
const term = @import("term.zig");

const Allocator = std.mem.Allocator;
const App = application.App;
const Clean = term.Clean;

/// A file with the keys of some ten thousand sessions.
const max_file = 16 << 20;

/// Gives the keys of the room to `user`, who is about to be invited. False: the user
/// has to decide something first, and was told what.
pub fn give(app: *App, a: Allocator, room: []const u8, user: []const u8) !bool {
    var file: matrix_crypto.attachment.File = undefined;
    const bundle = try app.machine.makeKeyBundle(a, app.io, room, user, &file) orelse return true;
    defer file.wipe();
    if (bundle.keys == 0) return true;
    try app.flush(a); // who their devices are
    const name: Clean = .{ .text = user };
    for (try app.machine.devices(a, user)) |d| {
        if (d.cross_signed) break;
    } else {
        try app.say("{f} will not be able to read what was written before: they have no device that they signed.", .{name});
        return true;
    }
    var source: std.Io.Reader = .fixed(bundle.data);
    const url = app.client.upload(a, null, "application/octet-stream", &source, bundle.data.len, &app.refusal) catch |err| return app.noAnswer(err);
    for (0..20) |_| {
        const s = try app.machine.shareKeyBundle(a, app.io, room, user, url, &file, .{});
        try app.flush(a);
        switch (s.state) {
            .send_outgoing => {},
            .queued => {
                for (s.left_out) |x| if (x.device) |d|
                    try app.say("{f} will not be able to read what was written before on the device {f}: {t}", .{ name, Clean{ .text = d }, x.why });
                return true;
            },
            .blocked => {
                try app.say("Not invited: {f} has new keys. Accept them with /trust {f}, and invite again", .{ name, name });
                return false;
            },
        }
    }
    return error.Offline;
}

/// Takes the keys that have come for rooms whose invitation the user accepted.
pub fn take(app: *App, a: Allocator) !void {
    var bundles = try app.machine.keyBundles(a, app.now());
    for (bundles) |b| if (b.state == .send_outgoing) { // who the sender is
        try app.flushQuietly(a);
        bundles = try app.machine.keyBundles(a, app.now());
        break;
    };
    for (bundles) |b| switch (b.state) {
        .send_outgoing => {}, // after the next sync
        .untrusted => {
            try app.machine.forgetKeyBundle(b.room);
            try app.say("The keys of older messages that {f} sent are not used: they have new keys themselves, or did not sign that device.", .{Clean{ .text = b.sender }});
        },
        .ready => fetch(app, a, b) catch |err| switch (err) {
            error.Offline => return, // and once more after the next sync
            error.Refused, error.TooLarge, error.MalformedAnswer, error.WrongHash, error.MalformedKeyBundle => {
                try app.machine.forgetKeyBundle(b.room);
                try app.complain("the keys for older messages", err);
            },
            else => return err,
        },
    };
}

fn fetch(app: *App, a: Allocator, b: matrix_crypto.WaitingKeyBundle) !void {
    var file: std.Io.Writer.Allocating = .init(a);
    _ = app.client.download(a, b.url, .{}, &file.writer, max_file, &app.refusal) catch |err| return app.noAnswer(err);
    const got = try app.machine.importKeyBundle(a, app.io, app.now(), b.room, file.written());
    if (got.keys.len == 0) return;
    try app.say("{f} gave you the keys of what was written in [{d}] before. Who wrote it is their word.", .{ Clean{ .text = b.sender }, app.number(b.room) orelse 0 });
    for (got.keys) |k| try app.readAgain(a, k.room, k.session_id);
    try app.flushQuietly(a); // into the backup
}
