// SPDX-License-Identifier: MIT

//! Builds every recipe in this directory, one executable each. A recipe is a
//! whole program meant to be copied; its `.imports` below are the lines a
//! copy needs.

const std = @import("std");

const recipes = [_]struct { name: []const u8, imports: []const []const u8 }{
    .{ .name = "url-shortener", .imports = &.{ "http", "router", "ratelimit", "filestore" } },
    .{ .name = "webhook-receiver", .imports = &.{ "http", "router", "webhooksig", "jsontext" } },
    .{ .name = "postgres-service", .imports = &.{ "http", "router", "pg", "pgpool", "pgmigrate" } },
    .{ .name = "https-static-site", .imports = &.{ "http", "router", "staticfiles", "security-headers", "tlsserver", "entropy" } },
    .{ .name = "https-json-get", .imports = &.{ "http", "jsonshape" } },
    .{ .name = "csv-report", .imports = &.{ "csvstream", "datefmt", "decimal" } },
    .{ .name = "zstd-file", .imports = &.{"zstd"} },
    .{ .name = "mqtt-to-timeseries", .imports = &.{ "mqtt", "tsdb", "kvtree", "http", "router", "jsontext" } },
};

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const libs = b.dependency("zig_libs", .{ .target = target, .optimize = optimize });

    for (recipes) |recipe| {
        const exe = b.addExecutable(.{
            .name = recipe.name,
            .root_module = b.createModule(.{
                .root_source_file = b.path(b.fmt("{s}.zig", .{recipe.name})),
                .target = target,
                .optimize = optimize,
            }),
            // self-hosted backend: Zig 0.17.1's own x86-64 backend, the default
            // in Debug builds, has miscompiled code of this collection without
            // an error, so everything here is built with LLVM. Keep this line
            // in a copy; drop it only for a toolchain built without LLVM.
            .use_llvm = true,
        });
        for (recipe.imports) |name| exe.root_module.addImport(name, libs.module(name));
        b.installArtifact(exe);
    }
}
