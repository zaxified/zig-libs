// SPDX-License-Identifier: MIT

//! ML-DSA (FIPS 204) keys for this module's two roles: the certificate key
//! (`KeyPair`, exported as `x509.MlDsaKeyPair`, RFC 9881) and the account key
//! (`Keys(set)`, exported as `jws.MlDsa44` / `MlDsa65` / `MlDsa87`, RFC 9964).
//! Both keep the 32-byte seed; the expanded key exists only inside a burned
//! frame. The signature algorithm is std's.
//!
//! Expanding a seed and signing take up to 1.3 MiB of stack (`burn.mldsa_burn`),
//! so everything the module does with such a key runs on a thread of its own
//! (`onOwnStack`) and a caller needs no more stack than for an ECDSA key. The two
//! methods of `KeyPair` are the exception: they run where they are called.

const std = @import("std");
const builtin = @import("builtin");
const burn = @import("burn.zig");

/// The ML-DSA parameter sets (the `x509` module's enum: ML-DSA-44, -65, -87).
pub const MlDsa = @import("x509").MlDsa;

/// Octets of the FIPS 204 seed `ξ`.
pub const seed_len = 32;

/// Octets of an encoded public key.
pub fn publicLen(comptime s: MlDsa) comptime_int {
    return s.Impl().PublicKey.encoded_length;
}

/// Octets of an encoded signature.
pub fn signatureLen(comptime s: MlDsa) comptime_int {
    return s.Impl().Signature.encoded_length;
}

/// An ML-DSA certificate key: the parameter set and the 32-byte FIPS 204 seed
/// `ξ`, nothing else. The expanded key (the matrix and secret vectors, 100+ KiB
/// for ML-DSA-87) is derived inside a burned frame whenever it is needed
/// (`publicKey`, `csrDer`) and never stored, so this struct is small enough to
/// live in a `Certificate` flow like an EC key, and is the form PKCS#8 writes
/// (`seed [0]`, RFC 9881 §6). Mint with `generateMlDsaKeyPair`, wipe with
/// `std.crypto.secureZero`.
pub const KeyPair = struct {
    set: MlDsa,
    seed: [seed_len]u8,

    /// The longest public key (ML-DSA-87) and signature, in octets.
    pub const max_public_len = 2592;
    pub const max_signature_len = 4627;

    /// The encoded public key (FIPS 204 `pkEncode`, what RFC 9881 puts in the
    /// SubjectPublicKeyInfo BIT STRING), written to the front of `out`. Runs on
    /// the caller's stack (`burn.mldsa_burn`: 448 / 704 / 1280 KiB).
    pub fn publicKey(kp: *const KeyPair, out: *[max_public_len]u8) []const u8 {
        switch (kp.set) {
            inline else => |s| {
                const n = comptime publicLen(s);
                publicBurned(s, &kp.seed, out[0..n]);
                return out[0..n];
            },
        }
    }

    /// Sign `msg` (pure ML-DSA, empty context, deterministic: the hedge noise
    /// is omitted because a certificate request is signed once and verified by
    /// whoever reads it). The signature goes to the front of `out`. Runs on the
    /// caller's stack (`burn.mldsa_burn`: 448 / 704 / 1280 KiB).
    pub fn sign(kp: *const KeyPair, msg: []const u8, out: *[max_signature_len]u8) error{SigningFailed}![]const u8 {
        switch (kp.set) {
            inline else => |s| {
                const n = comptime signatureLen(s);
                try signBurned(s, &kp.seed, msg, out[0..n]);
                return out[0..n];
            },
        }
    }
};

/// The account-key types of one parameter set, shaped like the ECDSA modules'
/// (`KeyPair` with `seed_length`, `public_key` and `generateDeterministicInto`).
pub fn Keys(comptime s: MlDsa) type {
    return struct {
        pub const set = s;
        /// Octets of a signature (FIPS 204 `sigEncode`).
        pub const signature_length = signatureLen(s);

        pub const PublicKey = struct {
            pub const encoded_length = publicLen(s);
            /// FIPS 204 `pkEncode`: the JWK `pub` (RFC 9964 §3) before base64url.
            bytes: [encoded_length]u8,
        };

        /// The seed (the secret) with its public key beside it: the thumbprint
        /// is needed for every challenge, and deriving the key each time
        /// would cost the expansion. Make one with `generateDeterministicInto`,
        /// so the two halves belong together.
        pub const KeyPair = struct {
            pub const seed_length = seed_len;
            pub const param_set = s;

            seed: [seed_len]u8,
            public_key: PublicKey,

            /// The pair of `seed` into `out` (zeroed on error). The expansion
            /// runs on a thread of its own (`onOwnStack`).
            pub fn generateDeterministicInto(out: *@This(), seed: *const [seed_len]u8) ThreadError!void {
                errdefer std.crypto.secureZero(u8, std.mem.asBytes(out));
                out.seed = seed.*;
                try publicOwnStack(s, &out.seed, &out.public_key.bytes);
            }

            /// Sign `msg` (pure ML-DSA, empty context as RFC 9964 §5 requires,
            /// deterministic) into `out`, on a thread of its own (`onOwnStack`).
            pub fn sign(kp: *const @This(), msg: []const u8, out: *[signature_length]u8) (ThreadError || error{SigningFailed})!void {
                return signOwnStack(s, &kp.seed, msg, out);
            }
        };
    };
}

// ── where the deep frames go ────────────────────────────────────────────────

pub const ThreadError = error{
    /// No memory for the thread's stack.
    OutOfMemory,
    /// The system gave no thread: a thread or process limit (RLIMIT_NPROC,
    /// a cgroup's pids.max), or kernel resources. With libc linked a stack that
    /// could not be mapped is reported here too (`pthread_create` says EAGAIN
    /// for both).
    ThreadUnavailable,
};

/// Room beyond the burn on the thread's stack: the deeper frames of an
/// unoptimized build (they outgrow the burn, which is measured in optimized
/// ones), the frames between the thread's entry and the burn, a signal handler of
/// the program, and what the C library takes from the same mapping (its guard page
/// and the program's TLS block).
const stack_margin = 2 * 1024 * 1024;

/// Stack of the thread one operation runs on. Address space only: pages that
/// are never touched are never backed.
pub fn stackSize(comptime s: MlDsa) usize {
    return burnOf(s) + stack_margin;
}

/// `publicBurned` on a thread of its own.
pub fn publicOwnStack(comptime s: MlDsa, seed: *const [seed_len]u8, out: *[publicLen(s)]u8) ThreadError!void {
    const Job = struct {
        fn run(sd: *const [seed_len]u8, pk: *[publicLen(s)]u8) void {
            publicBurned(s, sd, pk);
        }
    };
    return onOwnStack(stackSize(s), void, Job.run, .{ seed, out });
}

/// `signBurned` on a thread of its own.
pub fn signOwnStack(comptime s: MlDsa, seed: *const [seed_len]u8, msg: []const u8, out: *[signatureLen(s)]u8) (ThreadError || error{SigningFailed})!void {
    const Job = struct {
        fn run(sd: *const [seed_len]u8, m: []const u8, o: *[signatureLen(s)]u8) error{SigningFailed}!void {
            return signBurned(s, sd, m, o);
        }
    };
    const r = try onOwnStack(stackSize(s), error{SigningFailed}!void, Job.run, .{ seed, msg, out });
    return r;
}

/// `matchesBurned` on a thread of its own.
pub fn matchesOwnStack(comptime s: MlDsa, seed: *const [seed_len]u8, expanded: []const u8) ThreadError!bool {
    const Job = struct {
        fn run(sd: *const [seed_len]u8, e: []const u8) bool {
            return matchesBurned(s, sd, e);
        }
    };
    return onOwnStack(stackSize(s), bool, Job.run, .{ seed, expanded });
}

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

// ── the std calls, burned ───────────────────────────────────────────────────

fn burnOf(comptime s: MlDsa) usize {
    return @field(burn.mldsa_burn, @tagName(s));
}

/// The public key of `seed`, its frames zeroed.
pub fn publicBurned(comptime s: MlDsa, seed: *const [seed_len]u8, out: *[publicLen(s)]u8) void {
    burn.run(burnOf(s), void, Ops(s).publicKey, .{ seed, out });
}

/// A deterministic signature over `msg` with the empty context, its frames zeroed.
pub fn signBurned(comptime s: MlDsa, seed: *const [seed_len]u8, msg: []const u8, out: *[signatureLen(s)]u8) error{SigningFailed}!void {
    return burn.run(burnOf(s), error{SigningFailed}!void, Ops(s).sign, .{ seed, msg, out });
}

/// The `both` form's expanded key is the one `seed` derives.
pub fn matchesBurned(comptime s: MlDsa, seed: *const [seed_len]u8, expanded: []const u8) bool {
    return burn.run(burnOf(s), bool, Ops(s).bothMatches, .{ seed, expanded });
}

/// The std ML-DSA calls for one parameter set, each in a frame of its own so
/// `burn.run` wipes what it dirtied. `pub` for the stack probe, which measures
/// them without the burn.
pub fn Ops(comptime s: MlDsa) type {
    const Impl = s.Impl();
    return struct {
        pub fn publicKey(seed: *const [seed_len]u8, out: *[Impl.PublicKey.encoded_length]u8) void {
            const keys = Impl.newKeyFromSeed(seed);
            out.* = keys.pk.toBytes();
        }

        pub fn bothMatches(seed: *const [seed_len]u8, expanded: []const u8) bool {
            if (expanded.len != Impl.SecretKey.encoded_length) return false;
            const keys = Impl.newKeyFromSeed(seed);
            var own = keys.sk.toBytes();
            defer std.crypto.secureZero(u8, &own);
            return std.crypto.timing_safe.eql([Impl.SecretKey.encoded_length]u8, own, expanded[0..Impl.SecretKey.encoded_length].*);
        }

        pub fn sign(seed: *const [seed_len]u8, msg: []const u8, out: *[Impl.Signature.encoded_length]u8) error{SigningFailed}!void {
            const keys = Impl.newKeyFromSeed(seed);
            // The streaming signer reads the secret key in place; `KeyPair.sign`
            // would copy the pair by value (jwt/src/encode.zig `signMlDsa`).
            var st = keys.sk.signer(null) catch return error.SigningFailed;
            st.update(msg);
            out.* = st.finalize().toBytes();
        }
    };
}

pub const VerifyError = error{
    /// The public key does not have the set's length.
    InvalidKey,
    BadSignature,
};

/// Verify an ML-DSA signature (empty context) over `msg`. Public data only, on
/// the caller's stack.
pub fn verify(set: MlDsa, pk: []const u8, sig: []const u8, msg: []const u8) VerifyError!void {
    switch (set) {
        inline else => |s| {
            const Impl = s.Impl();
            if (pk.len != Impl.PublicKey.encoded_length) return error.InvalidKey;
            const pub_key = Impl.PublicKey.fromBytes(pk[0..Impl.PublicKey.encoded_length].*) catch return error.InvalidKey;
            if (sig.len != Impl.Signature.encoded_length) return error.BadSignature;
            const signature = Impl.Signature.fromBytes(sig[0..Impl.Signature.encoded_length].*) catch return error.BadSignature;
            signature.verify(msg, pub_key) catch return error.BadSignature;
        },
    }
}
