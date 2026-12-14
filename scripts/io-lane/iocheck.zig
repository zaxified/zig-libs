// SPDX-License-Identifier: MIT

//! Puts a check in front of every function of an `Io.VTable`: an operation that may
//! suspend the task must not be called while the thread holds a `std.atomic.Mutex`.
//! Under an `Io` that runs several tasks on a thread, the next task to want that lock
//! spins on the thread the holder needs to get it back.

const std = @import("std");
const VTable = std.Io.VTable;

var inner: *const VTable = undefined;

/// These answer without suspending in every implementation there is.
const harmless = [_][]const u8{ "crashHandler", "futexWake", "now", "clockResolution", "random", "recancel", "swapCancelProtection", "checkCancel", "fileMemoryMapRead", "tryLockStderr", "unlockStderr" };

pub fn wrap(table: *const VTable) VTable {
    inner = table;
    var out = table.*;
    @setEvalBranchQuota(100_000);
    inline for (comptime std.meta.fieldNames(VTable)) |name| {
        if (comptime !isHarmless(name)) @field(out, name) = Wrapped(name).f;
    }
    return out;
}

fn isHarmless(name: []const u8) bool {
    for (harmless) |h| if (std.mem.eql(u8, h, name)) return true;
    return false;
}

threadlocal var reporting = false;
var reports: std.atomic.Value(u32) = .init(0);

fn check(comptime name: []const u8, ret: usize) void {
    const held = std.atomic.laneHeld();
    if (held == 0 or reporting) return;
    reporting = true;
    defer reporting = false;
    if (reports.fetchAdd(1, .monotonic) >= 3) return;
    std.debug.print("\nHELD {s} with {d} lock(s) held\n", .{ name, held });
    std.debug.dumpCurrentStackTrace(.{ .first_address = ret });
}

fn Wrapped(comptime name: []const u8) type {
    const F = @typeInfo(@FieldType(VTable, name)).pointer.child;
    const P = @typeInfo(F).@"fn".param_types;
    const R = @typeInfo(F).@"fn".return_type.?;
    return switch (P.len) {
        1 => struct {
            fn f(a: P[0].?) R {
                check(name, @returnAddress());
                return @field(inner, name)(a);
            }
        },
        2 => struct {
            fn f(a: P[0].?, b: P[1].?) R {
                check(name, @returnAddress());
                return @field(inner, name)(a, b);
            }
        },
        3 => struct {
            fn f(a: P[0].?, b: P[1].?, c: P[2].?) R {
                check(name, @returnAddress());
                return @field(inner, name)(a, b, c);
            }
        },
        4 => struct {
            fn f(a: P[0].?, b: P[1].?, c: P[2].?, d: P[3].?) R {
                check(name, @returnAddress());
                return @field(inner, name)(a, b, c, d);
            }
        },
        5 => struct {
            fn f(a: P[0].?, b: P[1].?, c: P[2].?, d: P[3].?, e: P[4].?) R {
                check(name, @returnAddress());
                return @field(inner, name)(a, b, c, d, e);
            }
        },
        6 => struct {
            fn f(a: P[0].?, b: P[1].?, c: P[2].?, d: P[3].?, e: P[4].?, g: P[5].?) R {
                check(name, @returnAddress());
                return @field(inner, name)(a, b, c, d, e, g);
            }
        },
        7 => struct {
            fn f(a: P[0].?, b: P[1].?, c: P[2].?, d: P[3].?, e: P[4].?, g: P[5].?, h: P[6].?) R {
                check(name, @returnAddress());
                return @field(inner, name)(a, b, c, d, e, g, h);
            }
        },
        else => @compileError("arity of " ++ name),
    };
}
