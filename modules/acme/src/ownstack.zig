// SPDX-License-Identifier: MIT

//! Work whose frames do not fit a caller's stack runs on a thread of its own:
//! every ML-DSA operation on a secret key (`mldsa.zig`), and the loading and
//! generation of an RSA key (`rsa`'s clearing alone reaches 578 KiB).

const std = @import("std");
const builtin = @import("builtin");

pub const ThreadError = error{
    /// No memory for the thread's stack.
    OutOfMemory,
    /// The system gave no thread: a thread or process limit (RLIMIT_NPROC,
    /// a cgroup's pids.max), or kernel resources. With libc linked a stack that
    /// could not be mapped is reported here too (`pthread_create` says EAGAIN
    /// for both).
    ThreadUnavailable,
};

/// Stack of the thread an RSA key is loaded or generated on: `rsa` needs up to
/// 578 KiB (x86_64 ReleaseFast, `generate`), the rest is room for an unoptimized
/// build. Address space only: pages that are never touched are never backed.
pub const rsa_stack_size = 3 * 1024 * 1024;

/// Run `f(args)` on a thread started for it, and wait for it. `args` and `R`
/// hold pointers and public values, never a secret by value: they pass through
/// this frame and the thread's. An error means `f` has not run. The wait is no
/// cancelation point of `std.Io`: it lasts as long as `f` does (a few
/// milliseconds), and a cancel request is seen at the next `Io` call.
///
/// A single-threaded build has no threads: there `f` runs on the caller's
/// stack, which must hold `f`'s burn.
///
/// Not covered: a sandbox that answers the thread's creation with EPERM. Zig
/// 0.17.1's `std.Thread.spawn` takes that for impossible (a panic in a safe
/// build, undefined behaviour otherwise), as it does under `std.Io.Threaded`.
pub fn onOwnStack(comptime stack_size: usize, comptime R: type, comptime f: anytype, args: anytype) ThreadError!R {
    if (builtin.is_test and test_refuse_threads) return error.ThreadUnavailable;
    if (builtin.single_threaded) return @call(.never_inline, f, args);
    const Job = struct {
        args: @TypeOf(args),
        result: R,

        fn run(j: *@This()) void {
            j.result = @call(.never_inline, f, j.args);
        }
    };
    var job: Job = .{ .args = args, .result = undefined };
    const thread = std.Thread.spawn(.{ .stack_size = stack_size }, Job.run, .{&job}) catch |err| return threadError(err);
    thread.join();
    return job.result;
}

/// Tests only: `onOwnStack` answers as if the system gave no thread.
pub var test_refuse_threads: bool = false;

fn threadError(err: std.Thread.SpawnError) ThreadError {
    return switch (err) {
        error.OutOfMemory, error.LockedMemoryLimitExceeded => error.OutOfMemory,
        error.ThreadQuotaExceeded, error.SystemResources, error.Unexpected => error.ThreadUnavailable,
    };
}

test "threadError: missing memory and a refused thread are told apart" {
    try std.testing.expectEqual(error.OutOfMemory, threadError(error.OutOfMemory));
    try std.testing.expectEqual(error.OutOfMemory, threadError(error.LockedMemoryLimitExceeded));
    try std.testing.expectEqual(error.ThreadUnavailable, threadError(error.ThreadQuotaExceeded));
    try std.testing.expectEqual(error.ThreadUnavailable, threadError(error.SystemResources));
}
