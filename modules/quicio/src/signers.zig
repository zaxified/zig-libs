// SPDX-License-Identifier: MIT

//! Threads that compute the signature of a handshake, so that the worker whose connection it is goes on with
//! its other connections meanwhile. No sockets and no connections here: a job comes in with a key, a scheme
//! and what to sign, and goes back to whoever gave it through `Job.done`, on the signer's thread. The other
//! kind of job is the other side's half of the same wait: the chain of a server's certificates, which a
//! client's handshake has judged here (`tlsclient.quic.checkChain`).
//!
//! A worker never waits here: `submit` is a push on a list without a lock, and a wake if a signer sleeps. The
//! signers take from that list one after the other, under a lock that only they share, so the jobs are signed
//! in the order they came.
//!
//! The key is read where its owner keeps it, by as many threads as there are. Nothing of it is copied here;
//! what a signature leaves on a signer's stack `certverify` clears before it returns, and the randomness of
//! each signer is wiped when the pool stops.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const Value = std.atomic.Value;
const Allocator = std.mem.Allocator;
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const signal_mod = @import("signal.zig");
const certverify = tlsserver.certverify;

pub const Options = struct {
    /// How many threads sign for the workers of the group. 0: none, and a worker takes no signature on
    /// itself: `Notice.signature_needed` goes to the App, as without this.
    threads: u16 = 0,
    /// For each worker: how many of its signatures may be out at once, waiting or being computed. The
    /// handshake that would be one more is refused (CONNECTION_REFUSED), before anything is allocated for
    /// it. At least 1 with `threads`.
    waiting: u32 = 1024,
};

/// One piece of work: a signature, or a verdict on a chain. The memory is the giver's, also what `what` points
/// to, and nobody else's while it is here.
pub const Job = struct {
    /// The list's.
    next: ?*Job = null,
    /// On a signer's thread, once `result` says how it ended, or on that of `stop` for one nobody took.
    /// From this call on the job is the giver's again.
    done: *const fn (*Job) void,
    what: What,
    result: Result = .untaken,

    pub const What = union(enum) {
        /// A server's CertificateVerify.
        signature: Signature,
        /// The path of a server's certificate chain to what a client trusts.
        chain: Chain,
    };

    pub const Signature = struct {
        /// A `certverify.SignatureScheme`.
        scheme: u16,
        /// Borrowed, as `tlsserver.CertifiedKey.key` is.
        key: certverify.SecretKey,
        message: []const u8,
        /// Room for the signature: `certverify.maxSignatureLen` of the scheme.
        out: []u8,
        /// In `out`.
        made: []const u8 = &.{},
    };

    pub const Chain = struct {
        /// The chain in it is the giver's. The trust in it is read where the connection's TLS options keep it,
        /// under the bundle's lock.
        request: tlsclient.quic.ChainRequest,
        /// Whatever it says, the result is `.done`.
        verdict: tlsclient.quic.ChainVerdict = undefined,
    };

    pub const Result = enum {
        /// The pool stopped before a signer took it.
        untaken,
        /// The signature, or the verdict, is there.
        done,
        /// The key cannot sign this.
        refused,
    };
};

/// Signers only. 0: free; 1: held; 2: held, and somebody waits.
const Lock = struct {
    state: Value(u32) = .init(0),

    fn lock(l: *Lock) void {
        if (l.state.cmpxchgStrong(0, 1, .acquire, .monotonic) == null) return;
        while (l.state.swap(2, .acquire) != 0) wait(&l.state, 2);
    }

    fn unlock(l: *Lock) void {
        if (l.state.swap(0, .release) == 2) wake(&l.state, 1);
    }
};

/// Until a wake, or at once if the word is not `seen` any more. Four arguments: a wait reads the fourth as its
/// time limit, and the call with three leaves there whatever the register held.
fn wait(word: *const Value(u32), seen: u32) void {
    _ = linux.futex_4arg(&word.raw, .{ .cmd = .WAIT, .private = true }, seen, null);
}

fn wake(word: *const Value(u32), n: u32) void {
    _ = linux.futex_3arg(&word.raw, .{ .cmd = .WAKE, .private = true }, n);
}

pub const Pool = struct {
    gpa: Allocator,
    signers: []Signer,
    /// What the workers left, the newest first.
    intake: signal_mod.Tasks(Job) = .{},
    /// Taken out of `intake`, the oldest first. With `lock`.
    ready: ?*Job = null,
    lock: Lock = .{},
    /// Goes up with each job and with the stop: a signer with nothing to do sleeps on it.
    seq: Value(u32) align(std.atomic.cache_line) = .init(0),
    sleepers: Value(u32) = .init(0),
    stopping: Value(bool) = .init(false),
    /// Test seam: on the signer's thread, before it signs. It may wait, and change the job.
    hold: if (builtin.is_test) ?*const fn (*Job) void else void = if (builtin.is_test) null else {},

    /// Test seam: which thread cannot be made, from 1.
    pub var fail_thread: if (builtin.is_test) usize else void = if (builtin.is_test) 0 else {};
    /// Test seam: on a signer's thread, when it has found nothing and has not yet said that it sleeps. Set before `init`.
    pub var idle: if (builtin.is_test) ?*const fn (*Pool) void else void = if (builtin.is_test) null else {};

    const Signer = struct {
        pool: *Pool,
        thread: ?std.Thread = null,
        /// The salt of RSA-PSS and the blinding of the key come from it. This thread's alone.
        random: std.Random.DefaultCsprng,
    };

    pub const InitError = error{ OutOfMemory, SystemResources, EntropyUnavailable };

    /// In place: the threads point to it. `n` threads run when it returns; after an error none does.
    pub fn init(p: *Pool, gpa: Allocator, io: std.Io, n: u16) InitError!void {
        p.* = .{ .gpa = gpa, .signers = try gpa.alloc(Signer, n) };
        // All of them before the first thread: `deinit` looks at each.
        for (p.signers) |*s| s.* = .{ .pool = p, .random = .init(@splat(0)) };
        errdefer p.deinit();
        for (p.signers, 1..) |*s, i| {
            var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
            defer std.crypto.secureZero(u8, &seed);
            io.randomSecure(&seed) catch return error.EntropyUnavailable;
            s.random = .init(seed);
            if (builtin.is_test and fail_thread == i) return error.SystemResources;
            s.thread = std.Thread.spawn(.{}, run, .{s}) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.SystemResources,
            };
        }
    }

    /// `stop`, and the memory.
    pub fn deinit(p: *Pool) void {
        p.stop();
        p.gpa.free(p.signers);
        p.* = undefined;
    }

    /// Ends the threads and waits for them: a signature that is being computed is finished and handed back,
    /// those that wait are handed back unsigned, here. Then the signers' randomness is wiped. Again does nothing.
    pub fn stop(p: *Pool) void {
        p.stopping.store(true, .seq_cst);
        _ = p.seq.fetchAdd(1, .seq_cst);
        wake(&p.seq, std.math.maxInt(u31));
        for (p.signers) |*s| if (s.thread) |t| {
            t.join();
            s.thread = null;
        };
        const rest = p.ready;
        p.ready = null;
        giveBack(rest);
        // From here on `submit` is false.
        giveBack(p.intake.close());
        for (p.signers) |*s| std.crypto.secureZero(u8, std.mem.asBytes(&s.random));
    }

    fn giveBack(first: ?*Job) void {
        var next = first;
        while (next) |job| {
            next = job.next;
            job.next = null;
            job.result = .untaken;
            job.done(job);
        }
    }

    /// Any thread, without a lock; a system call only if a signer sleeps. False: the pool has stopped, and
    /// the job was not taken.
    pub fn submit(p: *Pool, job: *Job) bool {
        if (!p.intake.push(job)) return false;
        // This before the look at the sleepers, and a signer counts itself before it looks at this: one of the
        // two sees the other.
        _ = p.seq.fetchAdd(1, .seq_cst);
        if (p.sleepers.load(.seq_cst) != 0) wake(&p.seq, 1);
        return true;
    }

    fn run(s: *Signer) void {
        const p = s.pool;
        while (p.take()) |job| {
            if (builtin.is_test) if (p.hold) |f| f(job);
            work(job, s.random.random());
            job.done(job);
        }
    }

    /// The next job, when there is one. Null: the pool stops.
    fn take(p: *Pool) ?*Job {
        while (true) {
            const seen = p.seq.load(.seq_cst);
            if (p.stopping.load(.seq_cst)) return null;
            if (p.pop()) |job| return job;
            if (builtin.is_test) if (idle) |f| f(p);
            _ = p.sleepers.fetchAdd(1, .seq_cst);
            // Not if anything came since `seen` was read.
            wait(&p.seq, seen);
            _ = p.sleepers.fetchSub(1, .seq_cst);
        }
    }

    fn pop(p: *Pool) ?*Job {
        p.lock.lock();
        defer p.lock.unlock();
        if (p.ready == null) p.ready = p.intake.takeAll();
        const job = p.ready orelse return null;
        p.ready = job.next;
        job.next = null;
        return job;
    }

    fn work(job: *Job, random: std.Random) void {
        switch (job.what) {
            .signature => |*x| x.made = certverify.signContent(@fromBackingInt(x.scheme), x.key, x.message, random, x.out) catch {
                job.result = .refused;
                return;
            },
            .chain => |*x| x.verdict = tlsclient.quic.checkChain(&x.request),
        }
        job.result = .done;
    }
};

test "Lock: of threads that want it one is inside at a time, and one that slept for it is woken" {
    const Turns = struct {
        lock: Lock = .{},
        /// Read and written in two steps: two that are inside together lose a count.
        count: Value(u32) = .init(0),

        const rounds = 50_000;

        fn run(t: *@This()) void {
            for (0..rounds) |_| {
                t.lock.lock();
                const seen = t.count.load(.monotonic);
                std.atomic.spinLoopHint();
                t.count.store(seen + 1, .monotonic);
                t.lock.unlock();
            }
        }
    };
    var turns: Turns = .{};
    var threads: [4]std.Thread = undefined;
    var running: usize = 0;
    defer for (threads[0..running]) |t| t.join();
    for (&threads) |*t| {
        t.* = try std.Thread.spawn(.{}, Turns.run, .{&turns});
        running += 1;
    }
    for (threads) |t| t.join();
    running = 0;
    try std.testing.expectEqual(@as(u32, threads.len * Turns.rounds), turns.count.load(.acquire));
    try std.testing.expectEqual(@as(u32, 0), turns.lock.state.load(.acquire));
}

test {
    _ = @import("signers_test.zig");
}
