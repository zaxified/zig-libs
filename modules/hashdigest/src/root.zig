// SPDX-License-Identifier: MIT
//! hashdigest — streaming multi-algorithm digest helpers (one-shot, chunked, file).
//!
//! Thin over `std.crypto.hash` and the sibling `sha2` module (faster SHA-2 on
//! x86-64 without SHA-NI), plus an in-module vectorised BLAKE2b-256. The point
//! of the module over calling std directly:
//! lowercase-hex output, content-address `matches()`/`matchesAlgo()` helpers,
//! incremental hashers (`Hasher` for SHA-256, `MultiHasher` for any `Algorithm`),
//! and file hashing (`sha256File`/`hashFile`) **by reading to EOF** — so it is
//! correct on size-0 virtual files (e.g. `/proc/*`, `/sys/*`) whose
//! `stat().size == 0` but which still yield bytes. Never trust the reported size.
//!
//! Algorithms: SHA-224/256/384/512, SHA-512/224, SHA-512/256, SHA3-256/512, Keccak-256/512
//! (original padding), BLAKE2b-256, BLAKE2s-256,
//! BLAKE3 — SHA-2 from `sha2`, SHA-3/BLAKE3 from `std.crypto.hash`, BLAKE2b-256
//! from `blake2b.zig` (byte-identical to std's, tested). Also checksum files
//! (`checksum`: `sha256sum -c` parse/verify), SHAKE/BLAKE3 XOF and BLAKE3 keyed/derive.
//! The SHA-256 names (`sha256Hex`, `Hasher`, `sha256File`, ...) are kept as
//! stable conveniences; the `Algorithm`-parameterized API generalizes them.
//!
//! Provenance: original work of the zig-libs authors (MIT). The constructions
//! are the public SHA-2 / SHA-3 / BLAKE2 / BLAKE3 standards. On x86-64 SHA-2
//! comes from the sibling `sha2` module, whose compression function is
//! CRYPTOGAMS assembly (BSD-style licence, reproduced in `modules/sha2/NOTICE`;
//! a binary distribution that includes `sha2` carries that file); the rest is
//! `std.crypto`. `blake2b.zig` is written from RFC 7693 (streaming layout
//! follows std's, MIT). The test data are generated from foreign tools or
//! sliced from the official BLAKE3 vectors (see README "Provenance"). Model
//! after Go `crypto/sha256` streaming.

const std = @import("std");
const builtin = @import("builtin");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Streaming digests — one-shot, incremental, and file hashing; SHA-256 convenience plus a multi-algorithm SHA-2/SHA-3/BLAKE2b/BLAKE3 layer.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{ .linux64, .linux32 },
    .platform = .any, // file API goes through std.Io; pure hashing is allocation-free
    .role = .util,
    .concurrency = .reentrant, // one-shot fns are pure; Hasher/MultiHasher are single-owner
    .model_after = "Go crypto/sha256 streaming, generalized multi-algorithm over std.crypto.hash and sha2",
    .deps = .{"sha2"},
};

const blake2b = @import("blake2b.zig");
const sha2 = @import("sha2");

/// Engine choice by target, measured (SPEC "Performance"): the
/// sibling `sha2` module wins on x86-64 (run-time SHA-NI/AVX2 dispatch inside);
/// the vectorised BLAKE2b wins only when the build has AVX2 (baseline x86-64:
/// 1.25x Go vs std's ~1.21x). On 32-bit MIPS (qemu) both were slower and
/// larger than std's, so everywhere else std's engines are used and the
/// `sha2` import is never analysed.
const fast_engines = builtin.cpu.arch == .x86_64;
const Sha2Lib = if (fast_engines) sha2 else std.crypto.hash.sha2;
const Blake2b256Impl = if (fast_engines and std.Target.x86.featureSetHas(builtin.cpu.features, .avx2)) blake2b.Blake2b256 else std.crypto.hash.blake2.Blake2b256;
const Sha256 = Sha2Lib.Sha256;

/// Length of a lowercase-hex SHA-256 digest (64).
pub const hex_len = Sha256.digest_length * 2;

// ── one-shot ─────────────────────────────────────────────────────────────────

/// Write the lowercase-hex SHA-256 of `data` into `out`.
pub fn sha256Hex(out: *[hex_len]u8, data: []const u8) void {
    var raw: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(data, &raw, .{});
    out.* = std.fmt.bytesToHex(raw, .lower);
}

/// Return the lowercase-hex SHA-256 of `data` as an array (ergonomic form).
pub fn sha256HexBuf(data: []const u8) [hex_len]u8 {
    var out: [hex_len]u8 = undefined;
    sha256Hex(&out, data);
    return out;
}

/// True iff the lowercase-hex SHA-256 of `data` equals `announced`. A
/// content-address check (verify bytes against an announced digest). NOT
/// constant-time: do not use it to compare MACs or other secrets.
pub fn matches(data: []const u8, announced: []const u8) bool {
    if (announced.len != hex_len) return false;
    var hx: [hex_len]u8 = undefined;
    sha256Hex(&hx, data);
    return std.mem.eql(u8, &hx, announced);
}

// ── streaming ────────────────────────────────────────────────────────────────

/// Incremental hasher: feed chunks, then finalize to lowercase hex. Single-owner.
pub const Hasher = struct {
    inner: Sha256,

    pub fn init() Hasher {
        return .{ .inner = Sha256.init(.{}) };
    }

    /// Feed a chunk. Call any number of times.
    pub fn update(self: *Hasher, bytes: []const u8) void {
        self.inner.update(bytes);
    }

    /// Finalize into `out`: the digest of everything fed so far. Finalizes a
    /// COPY of the state, so the hasher stays usable: `update` may continue and
    /// `finalHex` may be called again.
    pub fn finalHex(self: *Hasher, out: *[hex_len]u8) void {
        var raw: [Sha256.digest_length]u8 = undefined;
        var copy = self.inner;
        copy.final(&raw);
        std.crypto.secureZero(u8, std.mem.asBytes(&copy));
        out.* = std.fmt.bytesToHex(raw, .lower);
    }
};

// ── file (size-0 / virtual-file safe) ─────────────────────────────────────────

/// The `null` of a file that could not be read. A `null` cannot say
/// `error.Canceled`, so a cancel request that stopped the call is left
/// pending for the caller's next cancelation point.
fn unreadable(io: std.Io, err: ?anyerror) ?u64 {
    if (err) |e| if (e == error.Canceled) io.recancel();
    return null;
}

/// Hash the file at `path` by streaming to EOF; write lowercase hex into `out`,
/// return the byte count, or `null` on open/read error. Correct on size-0 virtual
/// files (reads until EOF, does not trust `stat().size`).
///
/// Memory is constant (two 64 KiB stack buffers), but the TIME is the file's:
/// a path that never reaches EOF (`/dev/zero`, a FIFO whose writer stays open)
/// blocks forever, and there is no size or time limit. Call it only on paths
/// you trust to be regular files or finite virtual files, or use
/// `sha256FileMax`. The stack use is
/// about 128 KiB (two 64 KiB buffers).
pub fn sha256File(io: std.Io, path: []const u8, out: *[hex_len]u8) ?u64 {
    var file = std.Io.Dir.cwd().openFile(io, path, .{}) catch |e| return unreadable(io, e);
    defer file.close(io);
    var buf: [64 * 1024]u8 = undefined;
    var fr = std.Io.File.Reader.initStreaming(file, io, &buf);
    var h = Sha256.init(.{});
    var total: u64 = 0;
    var chunk: [64 * 1024]u8 = undefined;
    while (true) {
        const n = fr.interface.readSliceShort(&chunk) catch return unreadable(io, fr.err);
        if (n == 0) break;
        h.update(chunk[0..n]);
        total += n;
    }
    var raw: [Sha256.digest_length]u8 = undefined;
    h.final(&raw);
    out.* = std.fmt.bytesToHex(raw, .lower);
    return total;
}

/// `sha256File` with an optional size cap, see `hashFileMax`.
pub fn sha256FileMax(io: std.Io, path: []const u8, out: *[hex_len]u8, max_bytes: ?u64) error{FileTooLarge}!?u64 {
    return hashFileInMax(.sha256, io, std.Io.Dir.cwd(), path, out, max_bytes) catch |e| switch (e) {
        error.ShortBuffer => unreachable, // out is hex_len
        error.FileTooLarge => error.FileTooLarge,
    };
}

// ── multi-algorithm layer ────────────────────────────────────────────────────

/// Digest algorithms available through the unified API. Each maps 1:1 onto a
/// `std.crypto.hash` type (or the sibling `sha2`, or this module's own BLAKE2b-256 on
/// x86-64 with AVX2).
pub const Algorithm = enum {
    sha256,
    sha512,
    sha384,
    sha224,
    /// NIST SHA-512/256 (FIPS 180-4 distinct IV) — `std.crypto.hash.sha2.Sha512_256`,
    /// not the plain-truncation `Sha512T256`.
    sha512_256,
    sha3_256,
    sha3_512,
    blake2b256,
    blake3,
    /// NIST SHA-512/224 (FIPS 180-4 distinct IV; Go `New512_224`) — not the
    /// plain-truncation `Sha512T224`.
    sha512_224,
    /// BLAKE2s-256 (RFC 7693), unkeyed — `std.crypto.hash.blake2.Blake2s256`.
    blake2s256,
    /// Keccak-256 with the ORIGINAL (pre-NIST, `0x01`) padding, as used by
    /// Ethereum and Go `sha3.NewLegacyKeccak256`. NOT SHA3-256: same
    /// permutation, different domain padding, different digests.
    keccak256,
    /// Keccak-512, original padding (see `keccak256`); NOT SHA3-512.
    keccak512,

    /// The underlying hash type for `algo` (comptime): `sha2`, `std.crypto.hash` or this module's BLAKE2b.
    pub fn Impl(comptime algo: Algorithm) type {
        return switch (algo) {
            .sha256 => Sha2Lib.Sha256,
            .sha512 => Sha2Lib.Sha512,
            .sha384 => Sha2Lib.Sha384,
            .sha224 => Sha2Lib.Sha224,
            .sha512_256 => Sha2Lib.Sha512_256,
            .sha3_256 => std.crypto.hash.sha3.Sha3_256,
            .sha3_512 => std.crypto.hash.sha3.Sha3_512,
            .blake2b256 => Blake2b256Impl,
            .blake3 => std.crypto.hash.Blake3,
            .sha512_224 => Sha2Lib.Sha512_224,
            .blake2s256 => std.crypto.hash.blake2.Blake2s256,
            .keccak256 => std.crypto.hash.sha3.Keccak256,
            .keccak512 => std.crypto.hash.sha3.Keccak512,
        };
    }
};

/// Largest raw digest across all `Algorithm`s (bytes); `max_hex_len` = 2x.
/// Sized so a single stack buffer fits any algorithm's output.
pub const max_digest_len = blk: {
    var m: usize = 0;
    for (std.enums.values(Algorithm)) |a| m = @max(m, Algorithm.Impl(a).digest_length);
    break :blk m;
};
pub const max_hex_len = max_digest_len * 2;

/// Raw digest length of `algo` in bytes (runtime dispatch).
pub fn digestLength(algo: Algorithm) usize {
    return switch (algo) {
        inline else => |a| Algorithm.Impl(a).digest_length,
    };
}

/// Lowercase-hex digest length of `algo` (= 2 x `digestLength`).
pub fn hexLength(algo: Algorithm) usize {
    return digestLength(algo) * 2;
}

/// Fixed hex-array type for a comptime-known algorithm: `HexOf(.sha512)` is `[128]u8`.
pub fn HexOf(comptime algo: Algorithm) type {
    return [Algorithm.Impl(algo).digest_length * 2]u8;
}

/// One-shot lowercase hex for a comptime-known algorithm; returns a fixed array
/// (no allocation, no length check needed). Generalizes `sha256HexBuf`.
pub fn hexOf(comptime algo: Algorithm, data: []const u8) HexOf(algo) {
    const T = Algorithm.Impl(algo);
    var raw: [T.digest_length]u8 = undefined;
    T.hash(data, &raw, .{});
    return std.fmt.bytesToHex(raw, .lower);
}

/// One-shot lowercase hex of `data` under `algo`, written into `out` (which must
/// hold at least `hexLength(algo)` bytes — a `max_hex_len` buffer always fits).
/// Returns the written subslice of `out`, or `error.ShortBuffer` — never panics.
pub fn hex(algo: Algorithm, data: []const u8, out: []u8) error{ShortBuffer}![]u8 {
    switch (algo) {
        inline else => |a| {
            const hx = hexOf(a, data);
            if (out.len < hx.len) return error.ShortBuffer;
            @memcpy(out[0..hx.len], &hx);
            return out[0..hx.len];
        },
    }
}

/// One-shot lowercase hex of `data` under `algo` as a freshly allocated string
/// of exactly `hexLength(algo)` bytes. Caller owns the result (free with `gpa`).
pub fn hexAlloc(gpa: std.mem.Allocator, algo: Algorithm, data: []const u8) std.mem.Allocator.Error![]u8 {
    const out = try gpa.alloc(u8, hexLength(algo));
    _ = hex(algo, data, out) catch unreachable; // out is exactly hexLength(algo)
    return out;
}

/// True iff the lowercase-hex digest of `data` under `algo` equals `announced`.
/// Generalizes `matches` (which is fixed to SHA-256). Never panics on bad input.
/// NOT constant-time: do not use it to compare MACs or other secrets.
pub fn matchesAlgo(algo: Algorithm, data: []const u8, announced: []const u8) bool {
    if (announced.len != hexLength(algo)) return false;
    var buf: [max_hex_len]u8 = undefined;
    const hx = hex(algo, data, &buf) catch return false;
    return std.mem.eql(u8, hx, announced);
}

/// Incremental hasher with runtime algorithm dispatch. Same contract as `Hasher`
/// (feed chunks, finalize once, single-owner) for any `Algorithm`.
pub const MultiHasher = struct {
    state: State,

    const State = union(Algorithm) {
        sha256: Algorithm.Impl(.sha256),
        sha512: Algorithm.Impl(.sha512),
        sha384: Algorithm.Impl(.sha384),
        sha224: Algorithm.Impl(.sha224),
        sha512_256: Algorithm.Impl(.sha512_256),
        sha3_256: Algorithm.Impl(.sha3_256),
        sha3_512: Algorithm.Impl(.sha3_512),
        blake2b256: Algorithm.Impl(.blake2b256),
        blake3: Algorithm.Impl(.blake3),
        sha512_224: Algorithm.Impl(.sha512_224),
        blake2s256: Algorithm.Impl(.blake2s256),
        keccak256: Algorithm.Impl(.keccak256),
        keccak512: Algorithm.Impl(.keccak512),
    };

    pub fn init(algo: Algorithm) MultiHasher {
        switch (algo) {
            inline else => |a| return .{
                .state = @unionInit(State, @tagName(a), Algorithm.Impl(a).init(.{})),
            },
        }
    }

    /// The algorithm this hasher was initialized with.
    pub fn algorithm(self: *const MultiHasher) Algorithm {
        return self.state;
    }

    /// Feed a chunk. Call any number of times.
    pub fn update(self: *MultiHasher, bytes: []const u8) void {
        switch (self.state) {
            inline else => |*st| st.update(bytes),
        }
    }

    /// Finalize to lowercase hex in `out` (>= `hexLength(algorithm())` bytes;
    /// a `max_hex_len` buffer always fits). Returns the written subslice, or
    /// `error.ShortBuffer` — never panics. Finalizes a COPY of the state (the
    /// digest of everything fed so far), so the hasher stays usable: `update`
    /// may continue and `finalHex` may be called again. (Finalizing in place
    /// would make SHA-3 panic on a later `update`.)
    pub fn finalHex(self: *MultiHasher, out: []u8) error{ShortBuffer}![]u8 {
        switch (self.state) {
            inline else => |*st, tag| {
                const T = Algorithm.Impl(tag);
                const hl = T.digest_length * 2;
                if (out.len < hl) return error.ShortBuffer;
                var raw: [T.digest_length]u8 = undefined;
                var copy = st.*;
                copy.final(&raw);
                std.crypto.secureZero(u8, std.mem.asBytes(&copy));
                const hx = std.fmt.bytesToHex(raw, .lower);
                @memcpy(out[0..hl], &hx);
                return out[0..hl];
            },
        }
    }

    /// Finalize to a freshly allocated lowercase-hex string of exactly
    /// `hexLength(algorithm())` bytes. Caller owns the result.
    pub fn finalHexAlloc(self: *MultiHasher, gpa: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
        const out = try gpa.alloc(u8, hexLength(self.algorithm()));
        _ = self.finalHex(out) catch unreachable; // out is exactly hexLength
        return out;
    }
};

/// Hash the file at `path` under `algo` by streaming to EOF (same size-0
/// virtual-file semantics as `sha256File`). Writes lowercase hex into `out`
/// (>= `hexLength(algo)` bytes, checked — `error.ShortBuffer`, never panics).
/// Returns the byte count, or `null` on open/read error. Like `sha256File`, it
/// has no size or time limit: a path that never reaches EOF blocks forever
/// (`hashFileMax` adds a size cap).
pub fn hashFile(algo: Algorithm, io: std.Io, path: []const u8, out: []u8) error{ShortBuffer}!?u64 {
    return hashFileIn(algo, io, std.Io.Dir.cwd(), path, out);
}

/// `hashFile` with `path` relative to `dir` instead of the working directory.
pub fn hashFileIn(algo: Algorithm, io: std.Io, dir: std.Io.Dir, path: []const u8, out: []u8) error{ShortBuffer}!?u64 {
    return hashFileInMax(algo, io, dir, path, out, null) catch |e| switch (e) {
        error.ShortBuffer => error.ShortBuffer,
        error.FileTooLarge => unreachable, // no limit given
    };
}

/// `hashFile` with an optional size cap: `max_bytes` null is unlimited (the
/// default of every other entry point, as of `sha256sum` and `b3sum`); a
/// number makes the call return `error.FileTooLarge` as soon as the file
/// delivers more than that many bytes (a file of exactly `max_bytes` is fine),
/// so a `/dev/zero`-like path or an unexpectedly huge file ends after at most
/// `max_bytes` plus one read chunk. It bounds the BYTES, not the time: a FIFO
/// whose writer stays open and silent still blocks.
pub fn hashFileMax(algo: Algorithm, io: std.Io, path: []const u8, out: []u8, max_bytes: ?u64) error{ ShortBuffer, FileTooLarge }!?u64 {
    return hashFileInMax(algo, io, std.Io.Dir.cwd(), path, out, max_bytes);
}

/// `hashFileMax` with `path` relative to `dir`.
pub fn hashFileInMax(algo: Algorithm, io: std.Io, dir: std.Io.Dir, path: []const u8, out: []u8, max_bytes: ?u64) error{ ShortBuffer, FileTooLarge }!?u64 {
    if (out.len < hexLength(algo)) return error.ShortBuffer;
    var file = dir.openFile(io, path, .{}) catch |e| return unreadable(io, e);
    defer file.close(io);
    var buf: [64 * 1024]u8 = undefined;
    var fr = std.Io.File.Reader.initStreaming(file, io, &buf);
    var h = MultiHasher.init(algo);
    var total: u64 = 0;
    var chunk: [64 * 1024]u8 = undefined;
    while (true) {
        const n = fr.interface.readSliceShort(&chunk) catch return unreadable(io, fr.err);
        if (n == 0) break;
        if (max_bytes) |m| if (n > m - total) return error.FileTooLarge;
        h.update(chunk[0..n]);
        total += n;
    }
    _ = h.finalHex(out) catch unreachable; // length checked on entry
    return total;
}

// ── extendable output and keyed / derived modes ──────────────────────────────

/// Extendable-output functions: any output length, chosen by the caller.
pub const Xof = enum { shake128, shake256, blake3 };

/// Fill `out` (any length, including 0) with the `kind` XOF of `data`.
pub fn xof(kind: Xof, data: []const u8, out: []u8) void {
    switch (kind) {
        .shake128 => std.crypto.hash.sha3.Shake128.hash(data, out, .{}),
        .shake256 => std.crypto.hash.sha3.Shake256.hash(data, out, .{}),
        .blake3 => std.crypto.hash.Blake3.hash(data, out, .{}),
    }
}

/// BLAKE3 keyed hash (a MAC under a 32-byte key) of `data`, `out.len` bytes of output.
pub fn blake3Keyed(key: *const [32]u8, data: []const u8, out: []u8) void {
    defer burnStack();
    blake3KeyedBody(key, data, out);
}

/// `blake3Keyed`'s body one frame down, so the burn reaches the hasher's
/// key-derived chaining values (an inlined body would leave them in the
/// burning frame itself; rule `burnframe`, check-secret-api).
noinline fn blake3KeyedBody(key: *const [32]u8, data: []const u8, out: []u8) void {
    var k = key.*;
    var h = std.crypto.hash.Blake3.init(.{ .key = k });
    h.update(data);
    h.final(out);
    std.crypto.secureZero(u8, &k);
    std.crypto.secureZero(u8, std.mem.asBytes(&h));
}

/// BLAKE3 key derivation: `out.len` bytes from `material` under the
/// application-specific `context` string.
pub fn blake3DeriveKey(context: []const u8, material: []const u8, out: []u8) void {
    defer burnStack();
    blake3DeriveKeyBody(context, material, out);
}

/// `blake3DeriveKey`'s body one frame down (see `blake3KeyedBody`).
noinline fn blake3DeriveKeyBody(context: []const u8, material: []const u8, out: []u8) void {
    var h = std.crypto.hash.Blake3.initKdf(context, .{});
    h.update(material);
    h.final(out);
    std.crypto.secureZero(u8, std.mem.asBytes(&h));
}

/// Parameters of `blake2b` (RFC 7693 section 2.5): a MAC key of up to 64
/// bytes, a salt and a personalisation string of up to 16 bytes each (a
/// shorter one is zero-padded, as OpenSSL and the BLAKE2 reference do).
pub const Blake2bParams = struct {
    key: []const u8 = "",
    salt: []const u8 = "",
    personal: []const u8 = "",
};

pub const Blake2bError = error{
    /// `out` is empty or over 64 bytes.
    InvalidOutputLength,
    KeyTooLong,
    SaltTooLong,
    PersonalTooLong,
};

/// BLAKE2b (`blake2bVar`, as RustCrypto names it) with any output size from 1 to 64 bytes (`out.len`), optionally
/// keyed (a MAC) and with a salt and a personalisation string. The digest of
/// a given size is not a prefix of a longer one: the size is part of the
/// parameter block, as in RFC 7693 and in `b2sum -l`, OpenSSL and RustCrypto's
/// `Blake2bVar`. Without parameters and with a 32-byte `out` this is
/// `Algorithm.blake2b256`. Runs on `std`'s BLAKE2b (the in-module vectorised
/// engine behind `Algorithm.blake2b256` stays unkeyed 256-bit); the key and
/// the state are wiped afterwards, and a keyed call burns the dead stack as
/// `blake3Keyed` does.
pub fn blake2bVar(out: []u8, data: []const u8, params: Blake2bParams) Blake2bError!void {
    if (out.len == 0 or out.len > 64) return error.InvalidOutputLength;
    if (params.key.len > 64) return error.KeyTooLong;
    if (params.salt.len > 16) return error.SaltTooLong;
    if (params.personal.len > 16) return error.PersonalTooLong;
    blake2bVarBody(out, data, params);
    // The burn runs after the body's frame is dead: std's `Blake2b512.init` builds the padded key block as a local,
    // and a burn deferred inside the frame that holds it zeroes only below it (a stack probe found the key there).
    if (params.key.len != 0) burnStack();
}

noinline fn blake2bVarBody(out: []u8, data: []const u8, params: Blake2bParams) void {
    const keyed = params.key.len != 0;
    var salt: [16]u8 = @splat(0);
    var personal: [16]u8 = @splat(0);
    @memcpy(salt[0..params.salt.len], params.salt);
    @memcpy(personal[0..params.personal.len], params.personal);
    var h = std.crypto.hash.blake2.Blake2b512.init(.{
        .key = if (keyed) params.key else null,
        .salt = if (params.salt.len != 0) salt else null,
        .context = if (params.personal.len != 0) personal else null,
        .expected_out_bits = out.len * 8,
    });
    h.update(data);
    var full: [64]u8 = undefined;
    h.final(&full);
    @memcpy(out, full[0..out.len]);
    std.crypto.secureZero(u8, &full);
    std.crypto.secureZero(u8, std.mem.asBytes(&h));
}

/// Dead-stack burn for the keyed / derived entry points (CONVENTIONS 2.1.1):
/// zeroes `stack_burn` bytes below the caller's frame, where BLAKE3's state and
/// intermediates were. `noinline` is load-bearing. Its depth is checked by
/// `stackprobe_test.zig`.
const stack_burn = 16384;
noinline fn burnStack() void {
    const V = @Vector(2, u64);
    var buf: [stack_burn / @sizeOf(V)]V align(16) = undefined;
    const p: [*]align(16) volatile V = &buf;
    for (0..buf.len) |i| p[i] = @splat(0);
}

pub const checksum = @import("checksum.zig");

test {
    _ = @import("sweep_test.zig");
    _ = @import("blake2b.zig");
    _ = @import("checksum.zig");
    _ = @import("checksum_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("stackprobe_test.zig");
}

const empty_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const abc_hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

test "sha256Hex known-answer vectors, lowercase" {
    var out: [hex_len]u8 = undefined;

    sha256Hex(&out, "");
    try std.testing.expectEqualStrings(empty_hex, &out);

    sha256Hex(&out, "abc");
    try std.testing.expectEqualStrings(abc_hex, &out);

    // assert lowercase: no byte in A-F range
    for (out) |c| try std.testing.expect((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'));
}

test "a buffer one byte short of hexLength is ShortBuffer, exactly hexLength is enough" {
    // `hex` / `MultiHasher.finalHex` need room for the whole lowercase hex
    // digest (`hexLength(algo)` bytes); one byte less is `error.ShortBuffer`,
    // never a partial digest. Mutation: an off-by-one in either
    // check survived (it then wrote past the buffer).
    var buf: [hex_len]u8 = undefined;
    try std.testing.expectError(error.ShortBuffer, hex(.sha256, "abc", buf[0 .. hex_len - 1]));
    try std.testing.expectEqualStrings(abc_hex, try hex(.sha256, "abc", &buf));
    var h = MultiHasher.init(.sha256);
    h.update("abc");
    try std.testing.expectError(error.ShortBuffer, h.finalHex(buf[0 .. hex_len - 1]));
}

test "sha256HexBuf matches sha256Hex" {
    var out: [hex_len]u8 = undefined;
    sha256Hex(&out, "hello world");
    const buf = sha256HexBuf("hello world");
    try std.testing.expectEqualStrings(&out, &buf);
}

test "Hasher: chunked feed equals one-shot" {
    var h = Hasher.init();
    h.update("a");
    h.update("bc");
    var streamed: [hex_len]u8 = undefined;
    h.finalHex(&streamed);
    try std.testing.expectEqualStrings(abc_hex, &streamed);

    // empty stream (no update calls) equals one-shot of ""
    var h2 = Hasher.init();
    var empty_out: [hex_len]u8 = undefined;
    h2.finalHex(&empty_out);
    try std.testing.expectEqualStrings(empty_hex, &empty_out);
}

test "matches: right hex true; wrong, short, tampered false; no panic" {
    try std.testing.expect(matches("abc", abc_hex));
    try std.testing.expect(!matches("abc", empty_hex)); // wrong digest
    try std.testing.expect(!matches("abc", "deadbeef")); // short garbage — must not panic
    try std.testing.expect(!matches("abc", "")); // empty announced
    try std.testing.expect(!matches("abd", abc_hex)); // tampered data
    // right length but uppercase (we emit lowercase only)
    var upper: [hex_len]u8 = undefined;
    for (abc_hex, 0..) |c, i| upper[i] = std.ascii.toUpper(c);
    try std.testing.expect(!matches("abc", &upper));
}

test "sha256File: temp file matches in-memory hash and byte count" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const data = "The quick brown fox jumps over the lazy dog";
    try tmp.dir.writeFile(io, .{ .sub_path = "hashme.bin", .data = data });

    var path_buf: [128]u8 = undefined;
    const path = try std.mem.print(&path_buf, ".zig-cache/tmp/{s}/hashme.bin", .{&tmp.sub_path});

    var file_hex: [hex_len]u8 = undefined;
    const n = sha256File(io, path, &file_hex) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u64, data.len), n);

    var mem_hex: [hex_len]u8 = undefined;
    sha256Hex(&mem_hex, data);
    try std.testing.expectEqualStrings(&mem_hex, &file_hex);
}

test "sha256File: missing file returns null" {
    const io = std.testing.io;
    var out: [hex_len]u8 = undefined;
    try std.testing.expect(sha256File(io, "no/such/file.bin", &out) == null);
}

test "sha256File: reads size-0 virtual file to EOF (Linux /proc)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = std.testing.io;
    var out: [hex_len]u8 = undefined;
    // /proc/version reports stat().size == 0 but yields bytes until EOF.
    const n = sha256File(io, "/proc/version", &out) orelse return error.SkipZigTest;
    try std.testing.expect(n > 0);
    // the digest of a non-empty read must not be the empty-string digest
    try std.testing.expect(!std.mem.eql(u8, &out, empty_hex));
}

// ── multi-algorithm tests ────────────────────────────────────────────────────

// Official known-answer vectors: NIST FIPS 180-4 (SHA-2), FIPS 202 (SHA-3),
// RFC 7693 / BLAKE2 reference vectors (BLAKE2b-256), official BLAKE3 vectors.
const kat = [_]struct { algo: Algorithm, empty: []const u8, abc: []const u8 }{
    .{ .algo = .sha256, .empty = empty_hex, .abc = abc_hex },
    .{
        .algo = .sha512,
        .empty = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" ++
            "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        .abc = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" ++
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    },
    .{
        .algo = .sha384,
        .empty = "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
        .abc = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
    },
    .{
        .algo = .sha224,
        .empty = "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f",
        .abc = "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
    },
    .{
        .algo = .sha512_256,
        .empty = "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a",
        .abc = "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23",
    },
    .{
        .algo = .sha3_256,
        .empty = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        .abc = "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
    },
    .{
        .algo = .sha3_512,
        .empty = "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6" ++
            "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
        .abc = "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e" ++
            "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
    },
    .{
        .algo = .blake2b256,
        .empty = "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8",
        .abc = "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319",
    },
    .{
        .algo = .blake3,
        .empty = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        .abc = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
    },
    // FIPS 180-4 / NIST example values (SHA-512/224), RFC 7693 appendix B
    // (BLAKE2s-256 "abc"), the Keccak team's original-padding values.
    .{
        .algo = .sha512_224,
        .empty = "6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4",
        .abc = "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa",
    },
    .{
        .algo = .blake2s256,
        .empty = "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9",
        .abc = "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
    },
    .{
        .algo = .keccak256,
        .empty = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        .abc = "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
    },
    .{
        .algo = .keccak512,
        .empty = "0eab42de4c3ceb9235fc91acffe746b29c29a8c366b7c60e4e67c466f36a4304" ++
            "c00fa9caf9d87976ba469bcbe06713b435f091ef2769fb160cdab33d3670680e",
        .abc = "18587dc2ea106b9a1563e32b3312421ca164c7f1f07bc922a9c83d77cea3a1e5" ++
            "d0c69910739025372dc14ac9642629379540c17e2a65b19d77aa511a9d00bb96",
    },
};

test "hex: known-answer vectors, all algorithms, lowercase" {
    var buf: [max_hex_len]u8 = undefined;
    for (kat) |v| {
        const got_empty = try hex(v.algo, "", &buf);
        try std.testing.expectEqualStrings(v.empty, got_empty);
        const got_abc = try hex(v.algo, "abc", &buf);
        try std.testing.expectEqualStrings(v.abc, got_abc);
        for (got_abc) |c|
            try std.testing.expect((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'));
    }
}

test "hexAlloc: exact-length allocation, matches vectors" {
    const gpa = std.testing.allocator;
    for (kat) |v| {
        const got = try hexAlloc(gpa, v.algo, "abc");
        defer gpa.free(got);
        try std.testing.expectEqual(hexLength(v.algo), got.len);
        try std.testing.expectEqualStrings(v.abc, got);
    }
}

test "digestLength / hexLength / max_hex_len" {
    try std.testing.expectEqual(@as(usize, 32), digestLength(.sha256));
    try std.testing.expectEqual(@as(usize, 64), digestLength(.sha512));
    try std.testing.expectEqual(@as(usize, 48), digestLength(.sha384));
    try std.testing.expectEqual(@as(usize, 28), digestLength(.sha224));
    try std.testing.expectEqual(@as(usize, 32), digestLength(.sha512_256));
    try std.testing.expectEqual(@as(usize, 32), digestLength(.sha3_256));
    try std.testing.expectEqual(@as(usize, 64), digestLength(.sha3_512));
    try std.testing.expectEqual(@as(usize, 32), digestLength(.blake2b256));
    try std.testing.expectEqual(@as(usize, 32), digestLength(.blake3));
    try std.testing.expectEqual(@as(usize, 28), digestLength(.sha512_224));
    try std.testing.expectEqual(@as(usize, 32), digestLength(.blake2s256));
    try std.testing.expectEqual(@as(usize, 32), digestLength(.keccak256));
    try std.testing.expectEqual(@as(usize, 64), digestLength(.keccak512));
    for (std.enums.values(Algorithm)) |a| {
        try std.testing.expectEqual(digestLength(a) * 2, hexLength(a));
        try std.testing.expect(hexLength(a) <= max_hex_len);
    }
    try std.testing.expectEqual(@as(usize, 128), max_hex_len);
}

test "keccak is not sha3, sha512/224 is not a truncated sha512/256 or sha512 (distinct IV / padding)" {
    try std.testing.expect(!std.mem.eql(u8, &hexOf(.keccak256, "abc"), &hexOf(.sha3_256, "abc")));
    try std.testing.expect(!std.mem.eql(u8, &hexOf(.keccak512, "abc"), &hexOf(.sha3_512, "abc")));
    const full = hexOf(.sha512, "abc");
    try std.testing.expect(!std.mem.eql(u8, &hexOf(.sha512_224, "abc"), full[0..56]));
    const b2b = hexOf(.blake2b256, "abc");
    try std.testing.expect(!std.mem.eql(u8, &hexOf(.blake2s256, "abc"), &b2b));
}

test "hexOf comptime form: fixed array, matches runtime hex" {
    const fixed = hexOf(.sha3_256, "abc");
    try std.testing.expectEqual(@as(usize, 64), fixed.len);
    comptime std.debug.assert(HexOf(.sha3_256) == [64]u8);
    var buf: [max_hex_len]u8 = undefined;
    const rt = try hex(.sha3_256, "abc", &buf);
    try std.testing.expectEqualStrings(rt, &fixed);
    // and the multi sha256 path agrees with the legacy SHA-256 names
    const legacy = sha256HexBuf("abc");
    const multi = hexOf(.sha256, "abc");
    try std.testing.expectEqualStrings(&legacy, &multi);
}

test "hex: too-short buffer returns error.ShortBuffer, no panic" {
    var tiny: [10]u8 = undefined;
    try std.testing.expectError(error.ShortBuffer, hex(.sha256, "abc", &tiny));
    var zero: [0]u8 = undefined;
    try std.testing.expectError(error.ShortBuffer, hex(.blake3, "abc", &zero));
    // exactly hexLength is fine
    var exact: [64]u8 = undefined;
    _ = try hex(.sha256, "abc", &exact);
    // 64 is enough for sha256 but short for sha512
    try std.testing.expectError(error.ShortBuffer, hex(.sha512, "abc", &exact));
}

test "MultiHasher: chunked feed equals one-shot (sha512, blake3)" {
    var buf: [max_hex_len]u8 = undefined;
    inline for (.{ Algorithm.sha512, Algorithm.blake3, Algorithm.sha3_256 }) |algo| {
        var h = MultiHasher.init(algo);
        try std.testing.expectEqual(algo, h.algorithm());
        h.update("a");
        h.update("");
        h.update("bc");
        const streamed = try h.finalHex(&buf);
        var one_shot: [max_hex_len]u8 = undefined;
        try std.testing.expectEqualStrings(try hex(algo, "abc", &one_shot), streamed);
    }
    // empty stream equals one-shot of ""
    var h = MultiHasher.init(.blake2b256);
    var empty_out: [max_hex_len]u8 = undefined;
    try std.testing.expectEqualStrings(
        try hex(.blake2b256, "", &empty_out),
        try h.finalHex(&buf),
    );
    // short buffer on finalize errors, no panic
    var h2 = MultiHasher.init(.sha512);
    var tiny: [8]u8 = undefined;
    try std.testing.expectError(error.ShortBuffer, h2.finalHex(&tiny));
}

test "MultiHasher.finalHexAlloc" {
    const gpa = std.testing.allocator;
    var h = MultiHasher.init(.sha3_512);
    h.update("ab");
    h.update("c");
    const got = try h.finalHexAlloc(gpa);
    defer gpa.free(got);
    try std.testing.expectEqual(hexLength(.sha3_512), got.len);
    var buf: [max_hex_len]u8 = undefined;
    try std.testing.expectEqualStrings(try hex(.sha3_512, "abc", &buf), got);
}

test "matchesAlgo: right hex true; wrong, short, uppercase false; no panic" {
    for (kat) |v| {
        try std.testing.expect(matchesAlgo(v.algo, "abc", v.abc));
        try std.testing.expect(matchesAlgo(v.algo, "", v.empty));
        try std.testing.expect(!matchesAlgo(v.algo, "abd", v.abc)); // tampered data
        try std.testing.expect(!matchesAlgo(v.algo, "abc", "deadbeef")); // short garbage
        try std.testing.expect(!matchesAlgo(v.algo, "abc", "")); // empty announced
    }
    // wrong-algorithm digest of the right length is false (sha256 vs sha3_256)
    try std.testing.expect(!matchesAlgo(.sha3_256, "abc", abc_hex));
    // right length but uppercase (we emit lowercase only)
    var upper: [hex_len]u8 = undefined;
    for (abc_hex, 0..) |c, i| upper[i] = std.ascii.toUpper(c);
    try std.testing.expect(!matchesAlgo(.sha256, "abc", &upper));
    // matchesAlgo(.sha256, ...) agrees with legacy matches()
    try std.testing.expectEqual(matches("abc", abc_hex), matchesAlgo(.sha256, "abc", abc_hex));
}

test "hashFile: temp file matches in-memory digest (blake3), count correct" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const data = "The quick brown fox jumps over the lazy dog";
    try tmp.dir.writeFile(io, .{ .sub_path = "hashme3.bin", .data = data });

    var path_buf: [128]u8 = undefined;
    const path = try std.mem.print(&path_buf, ".zig-cache/tmp/{s}/hashme3.bin", .{&tmp.sub_path});

    var file_hex: [max_hex_len]u8 = undefined;
    const n = (try hashFile(.blake3, io, path, &file_hex)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u64, data.len), n);

    var mem_hex: [max_hex_len]u8 = undefined;
    try std.testing.expectEqualStrings(
        try hex(.blake3, data, &mem_hex),
        file_hex[0..hexLength(.blake3)],
    );
}

test "hashFile: missing file null; short buffer error; sha256 path matches sha256File" {
    const io = std.testing.io;
    var out: [max_hex_len]u8 = undefined;
    try std.testing.expect((try hashFile(.sha512, io, "no/such/file.bin", &out)) == null);
    var tiny: [16]u8 = undefined;
    try std.testing.expectError(error.ShortBuffer, hashFile(.sha512, io, "no/such/file.bin", &tiny));
    if (builtin.os.tag == .linux) {
        // same read-to-EOF semantics as sha256File on a size-0 virtual file
        var legacy: [hex_len]u8 = undefined;
        const n1 = sha256File(io, "/proc/version", &legacy) orelse return error.SkipZigTest;
        const n2 = (try hashFile(.sha256, io, "/proc/version", &out)) orelse return error.SkipZigTest;
        try std.testing.expectEqual(n1, n2);
        try std.testing.expectEqualStrings(&legacy, out[0..hex_len]);
    }
}

test "hashFileInMax / sha256FileMax: the cap is exact, over it is FileTooLarge, null is unlimited" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const big = try std.testing.allocator.alloc(u8, 64 * 1024 + 1); // one byte past a read chunk
    defer std.testing.allocator.free(big);
    @memset(big, 'x');
    try tmp.dir.writeFile(io, .{ .sub_path = "abc", .data = "abc" });
    try tmp.dir.writeFile(io, .{ .sub_path = "empty", .data = "" });
    try tmp.dir.writeFile(io, .{ .sub_path = "big", .data = big });
    var out: [max_hex_len]u8 = undefined;

    // exactly at the cap, one under, zero cap on an empty file, unlimited
    try std.testing.expectEqual(@as(?u64, 3), try hashFileInMax(.sha256, io, tmp.dir, "abc", &out, 3));
    try std.testing.expectEqualStrings("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", out[0..hex_len]);
    try std.testing.expectError(error.FileTooLarge, hashFileInMax(.sha256, io, tmp.dir, "abc", &out, 2));
    try std.testing.expectEqual(@as(?u64, 0), try hashFileInMax(.sha256, io, tmp.dir, "empty", &out, 0));
    try std.testing.expectError(error.FileTooLarge, hashFileInMax(.sha256, io, tmp.dir, "abc", &out, 0));
    try std.testing.expectEqual(@as(?u64, 3), try hashFileInMax(.sha256, io, tmp.dir, "abc", &out, null));
    // across the 64 KiB read chunk
    try std.testing.expectEqual(@as(?u64, big.len), try hashFileInMax(.blake3, io, tmp.dir, "big", &out, big.len));
    try std.testing.expectError(error.FileTooLarge, hashFileInMax(.blake3, io, tmp.dir, "big", &out, big.len - 1));
    try std.testing.expectError(error.FileTooLarge, hashFileInMax(.blake3, io, tmp.dir, "big", &out, 64 * 1024));
    // missing file is still null, a short buffer still an error, and the cap does not hide either
    try std.testing.expectEqual(@as(?u64, null), try hashFileInMax(.sha256, io, tmp.dir, "nope", &out, 1));
    var tiny: [4]u8 = undefined;
    try std.testing.expectError(error.ShortBuffer, hashFileInMax(.sha256, io, tmp.dir, "abc", &tiny, 100));

    // the cwd-relative and sha256 spellings
    var path_buf: [128]u8 = undefined;
    const path = try std.mem.print(&path_buf, ".zig-cache/tmp/{s}/abc", .{&tmp.sub_path});
    var hex256: [hex_len]u8 = undefined;
    try std.testing.expectEqual(@as(?u64, 3), try sha256FileMax(io, path, &hex256, 3));
    try std.testing.expectError(error.FileTooLarge, sha256FileMax(io, path, &hex256, 2));
    try std.testing.expectEqual(@as(?u64, 3), try hashFileMax(.sha256, io, path, &out, 3));
    try std.testing.expectError(error.FileTooLarge, hashFileMax(.sha256, io, path, &out, 2));
}

test "sha256FileMax: a path with no end stops at the cap (Linux /dev/zero)" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var hex_out: [hex_len]u8 = undefined;
    try std.testing.expectError(error.FileTooLarge, sha256FileMax(std.testing.io, "/dev/zero", &hex_out, 1 << 20));
}

test "blake2bVar: key, salt, personalisation and output sizes against OpenSSL's BLAKE2b (hashlib; tools/blake2b_param_vectors.py)" {
    const rows = @embedFile("testdata/blake2b_param_vectors.tsv");
    var data: [1000]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @intCast(i % 251);
    var n_rows: usize = 0;
    var lines = std.mem.splitScalar(u8, rows, '\n');
    while (lines.next()) |line| {
        if (line.len == 0 or line[0] == '#') continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        const out_len = try std.fmt.parseInt(usize, f.next().?, 10);
        var key: [64]u8 = undefined;
        var salt: [16]u8 = undefined;
        var person: [16]u8 = undefined;
        const k = try std.fmt.hexToBytes(&key, f.next().?);
        const sa = try std.fmt.hexToBytes(&salt, f.next().?);
        const pe = try std.fmt.hexToBytes(&person, f.next().?);
        const data_len = try std.fmt.parseInt(usize, f.next().?, 10);
        const want = f.next().?;
        var got: [64]u8 = undefined;
        try blake2bVar(got[0..out_len], data[0..data_len], .{ .key = k, .salt = sa, .personal = pe });
        var hx: [128]u8 = undefined;
        const text = try std.fmt.bufPrint(&hx, "{x}", .{got[0..out_len]});
        try std.testing.expectEqualStrings(want, text);
        n_rows += 1;
    }
    try std.testing.expectEqual(@as(usize, 36), n_rows);
}

test "blake2bVar: no parameters and 32 bytes is blake2b256; a smaller size is not a prefix; limits are typed errors" {
    var a: [32]u8 = undefined;
    try blake2bVar(&a, "abc", .{});
    const h = hexOf(.blake2b256, "abc");
    var want: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, &h);
    try std.testing.expectEqualSlices(u8, &want, &a);
    var short: [16]u8 = undefined;
    try blake2bVar(&short, "abc", .{});
    try std.testing.expect(!std.mem.eql(u8, &short, a[0..16]));
    // The key matters, and so do the salt and the personalisation string.
    var k1: [32]u8 = undefined;
    var k2: [32]u8 = undefined;
    try blake2bVar(&k1, "abc", .{ .key = "k" });
    try blake2bVar(&k2, "abc", .{ .key = "l" });
    try std.testing.expect(!std.mem.eql(u8, &k1, &k2) and !std.mem.eql(u8, &k1, &a));
    try blake2bVar(&k2, "abc", .{ .key = "k", .salt = "s" });
    try std.testing.expect(!std.mem.eql(u8, &k1, &k2));
    try blake2bVar(&k2, "abc", .{ .key = "k", .personal = "p" });
    try std.testing.expect(!std.mem.eql(u8, &k1, &k2));
    var big: [65]u8 = undefined;
    try std.testing.expectError(error.InvalidOutputLength, blake2bVar(big[0..0], "", .{}));
    try std.testing.expectError(error.InvalidOutputLength, blake2bVar(&big, "", .{}));
    const long: [65]u8 = @splat('x');
    try std.testing.expectError(error.KeyTooLong, blake2bVar(big[0..32], "", .{ .key = &long }));
    try std.testing.expectError(error.SaltTooLong, blake2bVar(big[0..32], "", .{ .salt = long[0..17] }));
    try std.testing.expectError(error.PersonalTooLong, blake2bVar(big[0..32], "", .{ .personal = long[0..17] }));
    // A key of exactly 64 bytes is the longest allowed.
    try blake2bVar(big[0..32], "", .{ .key = long[0..64] });
}
