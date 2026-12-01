// SPDX-License-Identifier: MIT

//! Test helpers: a `Config` from libpq's resolved configuration plus a few
//! fields set by name (an anonymous struct; a field of `Config.Tls` goes to
//! `cfg.tls`), and `connect` / `cancel` in that shape. The tests read their
//! scenarios as connection strings; the module connects from the `Config`
//! `Config.fromResolved` makes of them.

const std = @import("std");
const conn = @import("conn.zig");
const config = @import("config.zig");
const Config = @import("Config.zig");

/// `overrides`' fields set on `cfg` by name. A slice must be passed typed
/// (`&list`, not `&.{…}`): a tuple's pointer would become a slice here, of
/// a temporary gone once this returns.
pub fn apply(cfg: *Config, overrides: anytype) void {
    const info = @typeInfo(@TypeOf(overrides)).@"struct";
    inline for (info.field_names) |name| {
        if (comptime @hasField(Config.Tls, name)) {
            @field(cfg.tls, name) = @field(overrides, name);
        } else {
            @field(cfg, name) = @field(overrides, name);
        }
    }
}

fn envOf(overrides: anytype) config.Environment {
    return if (@hasField(@TypeOf(overrides), "env")) overrides.env else .none;
}

/// The configuration `r` stands for, with `overrides` set; `deinit` it.
pub fn of(gpa: std.mem.Allocator, r: *const config.Resolved, overrides: anytype) !Config {
    var cfg = try Config.fromResolved(gpa, r, envOf(overrides));
    apply(&cfg, overrides);
    return cfg;
}

pub fn connect(gpa: std.mem.Allocator, io: std.Io, r: *const config.Resolved, overrides: anytype, diag: ?*conn.Diagnostic) !*conn.Conn {
    var cfg = try of(gpa, r, overrides);
    defer cfg.deinit();
    return conn.connect(gpa, io, &cfg, diag);
}

pub fn cancel(gpa: std.mem.Allocator, io: std.Io, r: *const config.Resolved, overrides: anytype, token: *const conn.CancelToken, diag: ?*conn.Diagnostic) !void {
    var cfg = try of(gpa, r, overrides);
    defer cfg.deinit();
    return conn.cancel(gpa, io, &cfg, token, diag);
}
