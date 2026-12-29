const std = @import("std");

// A consumer's build.zig, written the way a consumer writes one: zig-libs is a
// package dependency, and every module this binary needs is taken from it by
// name.
pub fn build(b: *std.Build) void {
    // LLVM unless -Dselfhosted: Zig 0.17.1's own x86-64 backend, the default
    // in Debug builds, has miscompiled code of the collection without an
    // error. It is for the edit loop only.
    const selfhosted = b.option(bool, "selfhosted", "Use Zig's self-hosted backend in Debug (edit loop only)") orelse false;
    const use_llvm: ?bool = if (selfhosted) null else true;
    const target = b.standardTargetOptions(.{});
    // ReleaseSafe by default: every safety check stays on in a network-facing
    // binary. (`standardOptimizeOption` with a preferred mode registers
    // `-Drelease`, not `-Doptimize`, and defaults to Debug.)
    const optimize = b.option(
        std.builtin.OptimizeMode,
        "optimize",
        "Prioritize performance, safety, or binary size (default: ReleaseSafe)",
    ) orelse .safe;

    const zig_libs = b.dependency("zig_libs", .{ .target = target, .optimize = optimize });

    const exe = b.addExecutable(.{
        .use_llvm = use_llvm,
        .name = "tls-static-site",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "http", .module = zig_libs.module("http") },
                .{ .name = "router", .module = zig_libs.module("router") },
                .{ .name = "staticfiles", .module = zig_libs.module("staticfiles") },
                .{ .name = "security-headers", .module = zig_libs.module("security-headers") },
                .{ .name = "tlsserver", .module = zig_libs.module("tlsserver") },
                .{ .name = "entropy", .module = zig_libs.module("entropy") },
            },
        }),
    });
    b.installArtifact(exe);

    const run = b.addRunArtifact(exe);
    run.step.dependOn(b.getInstallStep());
    run.addPassthruArgs();
    b.step("run", "Build and run (pass options after --, e.g. -- --cert cert.pem --key key.pem)").dependOn(&run.step);
}
