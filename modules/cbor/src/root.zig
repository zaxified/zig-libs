// SPDX-License-Identifier: MIT
//! cbor — Concise Binary Object Representation (RFC 8949) codec, plus a
//! minimal COSE (RFC 9052) layer built on top (`cose.zig`): parsing
//! `COSE_Key` (EC2/OKP) and `COSE_Sign1`, and building the `Sig_structure`
//! bytes a signer/verifier needs. This is the keystone that unblocks
//! WebAuthn/FIDO2 (attestation objects, authenticator data, COSE public
//! keys) and any other CBOR/COSE-based wire format in this collection.
//!
//! **Decode → `Value`, a tagged union covering all 8 RFC 8949 major types**
//! (0 uint / 1 negint / 2 byte-string / 3 text-string / 4 array / 5 map /
//! 6 tag / 7 simple+float), both definite- and indefinite-length forms.
//! Indefinite byte/text/array/map are decoded into the same definite `Value`
//! shape as their definite counterparts (chunks concatenated, items
//! collected) — decode does not distinguish "was this indefinite on the
//! wire", by design (see README "Deferred"). `decode()` returns everything
//! newly allocated via the caller's `allocator` (arena-friendly, **not**
//! arena-required): the input `bytes` slice can be freed or reused the moment
//! `decode()` returns, and the tree itself is released either by freeing the
//! arena or — for a caller on a plain allocator — with the public
//! `freeValue(allocator, value)`.
//!
//! **Encode ← `Value`.** `encode()` always emits definite-length,
//! shortest-form integers/lengths (RFC 8949 §4.1 "preferred serialization").
//! `EncodeOptions.canonical = true` is RFC 8949 §4.2.1 Core Deterministic
//! Encoding: map entries sorted by the bytewise order of their *encoded*
//! keys, and every float in the shortest width that keeps its value (NaN as
//! `f97e00`). `shortest_floats = true` asks for the float rule alone. Without
//! either, a float keeps the width its `Value` variant names.
//!
//! **Strict decoding** (`DecodeOptions.reject_duplicate_keys`,
//! `reject_indefinite`, `deterministic`, or all three as `strict_options`)
//! accepts only what a COSE/CTAP2/dCBOR verifier should hash or sign; under
//! `deterministic` an input passes iff it is the canonical encoding of its
//! own value. **Also here:** CBOR Sequences (RFC 8742, `Sequence`), RFC 8949
//! §8 diagnostic notation (`diag`), a zero-allocation token `Reader` and a
//! push `Writer` onto any `std.Io.Writer` (`stream`), and comptime mapping
//! of Zig types (`typed`).
//!
//! **Untrusted-input hardening** (this parses hostile bytes, e.g. an
//! attacker-controlled WebAuthn attestation object): a nesting-depth cap
//! (`DecodeOptions.max_depth`, default 64) on arrays/maps/tags; byte/text
//! strings are sliced+duped from the *actual remaining input*, never
//! pre-allocated from an attacker-declared length header (a length of
//! `2^64-1` costs one bounds check, not a 16-exabyte allocation); arrays/
//! maps grow one decoded element at a time (`std.ArrayList.append`), so a
//! bogus huge element count is bounded by how many elements the input bytes
//! can actually supply, not by the declared count; every malformed/
//! truncated/trailing-garbage input is a typed `Error`, never a panic or
//! out-of-bounds read (see the fuzz tests and the hostile-input KATs in
//! `kat_test.zig`).
//!
//! Provenance: RFC 8949 (STD 94) is the normative spec; clean-room from the
//! spec text, no third-party CBOR implementation ported or consulted as a
//! design reference (merger doctrine — see CONVENTIONS.md §5 — no NOTICE
//! entry needed). RFC 9052 for the COSE layer in `cose.zig`.

const std = @import("std");
/// Test-only (`build.zig`'s `test_deps`, never `deps`): fuzz corpus framing
/// and the `Cursor` the generator harness below reads its script from.
const testkit = @import("testkit");
const Allocator = std.mem.Allocator;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "CBOR (RFC 8949) codec — all 8 major types, deterministic encoding and strict decoding, sequences, diagnostic notation, streaming reader/writer, typed struct mapping; untrusted-input hardened; plus a minimal COSE (RFC 9052) layer.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "RFC 8949 (CBOR) + RFC 9052 (COSE) — clean-room from the specs",
    .deps = .{"jsontext"},
};

// ── errors ──────────────────────────────────────────────────────────────────

/// Decode-time failures. Every one is fail-closed: a `Decode` error means
/// "this byte sequence is not valid CBOR" (or violates a hardening limit),
/// never a panic/OOB read. `OutOfMemory` is the allocator's, not the wire's.
pub const DecodeError = error{
    /// A header or content byte was needed but the input ended first
    /// (a truncated multi-byte length/argument, or a string/array/map
    /// whose declared or actual content runs past the end of `bytes`).
    Truncated,
    /// A syntactically-invalid encoding: a reserved additional-info value
    /// (28–30), an indefinite-length marker (31) on a major type that
    /// doesn't support it (uint/negint/tag), a "break" (0xff) outside an
    /// indefinite-length context, an indefinite byte/text-string chunk that
    /// is itself indefinite or of the wrong major type, or invalid UTF-8 in
    /// a text string.
    Malformed,
    /// Nesting (array/map/tag recursion) exceeded `DecodeOptions.max_depth`
    /// — the hostile-input depth-bomb guard.
    DepthLimitExceeded,
    /// `decode()` consumed a complete, valid CBOR item but bytes remained
    /// after it.
    TrailingGarbage,
    /// A map holds two keys that are equal in the CBOR data model, and
    /// `DecodeOptions.reject_duplicate_keys` (or `deterministic`) is set.
    /// RFC 8949 §5.6: such a map is not valid CBOR for most protocols.
    DuplicateKey,
    /// Well-formed CBOR in a form the strictness options forbid:
    /// an indefinite length under `reject_indefinite`/`deterministic`, or,
    /// under `deterministic`, anything RFC 8949 §4.2.1 Core Deterministic
    /// Encoding rules out (a longer-than-needed argument, a float that would
    /// fit a shorter width, a NaN other than `0xf97e00`, map keys out of
    /// bytewise order, a bignum that fits 64 bits or has leading zeros).
    NotDeterministic,
    OutOfMemory,
};

/// `InvalidSimpleValue`: a hand-built `.simple` in 20..31. RFC 8949 §3.3
/// gives 20..23 to false/true/null/undefined (their own `Value` variants) and
/// leaves 24..31 reserved; no encoding of them is well-formed (2026-11-27).
pub const EncodeError = Allocator.Error || error{InvalidSimpleValue};

// ── Value: the decoded-value representation ─────────────────────────────────

/// One CBOR item, decoded or hand-built for encoding. Owns no external
/// resources — `bytes`/`text`/`array`/`map` slices and `tag.value` are all
/// allocated via whatever `Allocator` produced them (the `allocator` you
/// pass to `decode`, typically an arena).
pub const Value = union(enum) {
    /// Major type 0 — an unsigned integer, value == the field directly.
    uint: u64,
    /// Major type 1 — a negative integer; the actual mathematical value is
    /// `-1 - negint` (RFC 8949 §3.1). Stored as the unsigned magnitude `n`
    /// (not `i65`) so every representable CBOR negint round-trips; use
    /// `toI64` for the common case where it fits an `i64`.
    negint: u64,
    /// Major type 2 — a byte string.
    bytes: []const u8,
    /// Major type 3 — a UTF-8 text string (validated on decode).
    text: []const u8,
    /// Major type 4 — an array of items, in order.
    array: []const Value,
    /// Major type 5 — a map, as an ordered list of entries (insertion/wire
    /// order preserved; see `MapEntry`). CBOR does not require unique keys;
    /// this type doesn't enforce it either — same "decode is lenient"
    /// stance as the rest of this module.
    map: []const MapEntry,
    /// Major type 6 — a tagged value.
    tag: Tag,
    /// Major type 7, simple value (not bool/null/undefined/float): either
    /// the direct 0–19 form or the 1-byte 32–255 form. 20–31 are reserved
    /// for bool/null/undefined/float/break and never appear here: `decode`
    /// never produces them, and `encode`/`Writer` refuse a hand-built one
    /// with `error.InvalidSimpleValue`.
    simple: u8,
    /// Major type 7 — `false`/`true`.
    bool: bool,
    /// Major type 7 — the `null` simple value (additional info 22).
    null_value,
    /// Major type 7 — the `undefined` simple value (additional info 23).
    undefined_value,
    /// Major type 7 — an IEEE 754 binary16 float (additional info 25).
    f16: f16,
    /// Major type 7 — an IEEE 754 binary32 float (additional info 26).
    f32: f32,
    /// Major type 7 — an IEEE 754 binary64 float (additional info 27).
    f64: f64,

    pub const Tag = struct {
        number: u64,
        value: *const Value,
    };

    /// The integer value as an `i64`, if it fits (covers both `uint` and
    /// `negint`); `null` for non-integer variants or magnitudes outside
    /// `i64`'s range. COSE labels/algorithm identifiers are always small
    /// signed integers, so this is the accessor the `cose` layer uses.
    pub fn toI64(self: Value) ?i64 {
        return switch (self) {
            .uint => |u| if (u <= @as(u64, @intCast(std.math.maxInt(i64)))) @intCast(u) else null,
            .negint => |n| if (n <= @as(u64, @intCast(std.math.maxInt(i64)))) -1 - @as(i64, @intCast(n)) else null,
            else => null,
        };
    }

    /// Build the `Value` for a signed label/integer `i`: `.uint` for `i >=
    /// 0`, `.negint` for `i < 0` (per the `-1 - negint` mapping). Used by
    /// the `cose` layer to build COSE integer map keys (labels are often
    /// negative, e.g. `crv` = -1) and can double as a small-integer
    /// constructor for hand-built `Value` trees.
    pub fn fromI64(i: i64) Value {
        if (i >= 0) return .{ .uint = @intCast(i) };
        return .{ .negint = @intCast(-1 - i) };
    }
};

pub const MapEntry = struct {
    key: Value,
    value: Value,
};

// ── decode ──────────────────────────────────────────────────────────────────

pub const DecodeOptions = struct {
    /// Cap on array/map/tag nesting depth — the depth-bomb guard against a
    /// maliciously deeply-nested input. RFC 8949 sets no limit; 64 comfortably
    /// covers every real CBOR/COSE structure in this collection (a COSE_Sign1
    /// carrying a COSE_Key is 3–4 levels deep) while bounding stack use.
    ///
    /// ⚠ **Raising this converts the guard into the thing it guards against.**
    /// `decodeValue` is recursive, so the cap is what keeps a depth bomb off
    /// the stack; past a few thousand levels the recursion overflows it and
    /// the process dies with SIGSEGV, which no `DecodeError` can report.
    /// Measured on the audited host (8 MiB stack, audit 2026-09-01) with
    /// nested `0x81` arrays and `max_depth` raised to match: **Debug 4096 OK /
    /// 8192 SIGSEGV, ReleaseFast 16384 OK / 32768 SIGSEGV.** The default
    /// leaves a 64–256× margin. A consumer that "generously" sets this to
    /// 10 000 has replaced a typed `DepthLimitExceeded` with a crash, on
    /// input an attacker chooses. Raise it only against a stack you have
    /// measured, and never past low thousands.
    max_depth: u32 = 64,
    /// Fail `error.DuplicateKey` when a map holds two keys that are equal in
    /// the CBOR data model (RFC 8949 §5.6) — `1` and `0x1801`, `1.0` as
    /// binary16 and as binary64, a byte string sent definite and chunked.
    /// Keys are compared through their deterministic encoding, so the check
    /// costs one re-encode of each key and a sort per map: O(n log n). All
    /// NaNs count as one key (the canonical encoder writes every NaN as
    /// `0xf97e00`). Off by default: RFC 8949 leaves duplicates to the
    /// protocol, and `Value.map` keeps every entry.
    reject_duplicate_keys: bool = false,
    /// Fail `error.NotDeterministic` on any indefinite-length string, array
    /// or map (CTAP2, COSE and dCBOR all require definite lengths).
    reject_indefinite: bool = false,
    /// Accept only RFC 8949 §4.2.1 Core Deterministic Encoding: shortest
    /// arguments, the shortest float width that keeps the value (NaN only
    /// as `0xf97e00`), definite lengths, and map keys strictly ascending in
    /// the bytewise order of their encodings — equal keys are
    /// `error.DuplicateKey`, out-of-order ones `error.NotDeterministic`.
    /// Exactly the bytes `encode(.., .{ .canonical = true })` produces: an
    /// input passes iff it is the canonical encoding of its own value.
    deterministic: bool = false,
};

/// Every strictness check on: what a COSE/CTAP2/dCBOR verifier wants before it
/// hashes or signs the bytes it was given.
pub const strict_options: DecodeOptions = .{ .reject_duplicate_keys = true, .reject_indefinite = true, .deterministic = true };

/// Recursively releases everything a decoded `Value` owns (`bytes`/`text`
/// slices, `array`/`map` backing storage and every element inside, `tag`'s
/// heap-allocated inner value) via `allocator` — which **must** be the same
/// allocator the `Value` was `decode`d with.
///
/// This is the counterpart to `decode`, and it is public because the module
/// claims to be *arena-friendly, not arena-required*. It was private, and the
/// only documented cleanup contract was "free the arena" — which meant that
/// posture was not actually deliverable: a caller on a plain allocator had no
/// supported way to release a decoded tree at all, and would have had to walk
/// the `Value` union themselves (and get `tag`'s heap-allocated inner value
/// and the `array`/`map` backing slices right) to avoid leaking.
///
/// Only call it on a `Value` that came out of `decode`. A `Value` a caller
/// built by hand may point at string literals or stack buffers, and a
/// `Value` returned by a *failed* `decode` does not exist — `decode` unwinds
/// its own partial tree before returning an error.
pub fn freeValue(allocator: Allocator, v: Value) void {
    switch (v) {
        .bytes, .text => |s| allocator.free(s),
        .array => |a| {
            for (a) |item| freeValue(allocator, item);
            allocator.free(a);
        },
        .map => |m| {
            for (m) |entry| {
                freeValue(allocator, entry.key);
                freeValue(allocator, entry.value);
            }
            allocator.free(m);
        },
        .tag => |t| {
            freeValue(allocator, t.value.*);
            allocator.destroy(t.value);
        },
        .uint, .negint, .simple, .bool, .null_value, .undefined_value, .f16, .f32, .f64 => {},
    }
}

/// Decode exactly one CBOR item from `bytes`. Fails `error.TrailingGarbage`
/// if bytes remain after the item (use a length-prefixing framing, e.g.
/// `framing`, if you need to pack multiple CBOR items back to back).
/// Everything in the returned `Value` tree is allocated via `allocator`;
/// `bytes` need not outlive the call. Release it with `freeValue(allocator,
/// value)`, or — if `allocator` is an arena — by freeing the arena. On an
/// error return there is nothing to release: the partial tree is unwound
/// before the error leaves this function.
///
/// Memory is bounded by the input only, at many bytes of tree per byte of it (a
/// one-byte item becomes a whole `Value`, or half a `MapEntry`): limit the
/// length of what a peer sends before decoding it.
pub fn decode(allocator: Allocator, bytes: []const u8, options: DecodeOptions) DecodeError!Value {
    var d: Decoder = .init(allocator, bytes, options);
    const v = try d.decodeValue(0);
    if (d.pos != bytes.len) {
        // A fully-decoded tree that turns out to have trailing garbage is
        // still an error return — free it rather than hand the caller
        // nothing while the allocator keeps it alive.
        freeValue(allocator, v);
        return error.TrailingGarbage;
    }
    return v;
}

/// One decoded item and the number of input bytes it occupied.
pub const Prefix = struct {
    value: Value,
    len: usize,
};

/// Decode the ONE CBOR item at the start of `bytes` and report how many bytes
/// it took; whatever follows is left to the caller. For formats that put a
/// CBOR item in front of other data with no length of its own — WebAuthn
/// `authenticatorData`'s credential public key followed by the extensions
/// map, or an RFC 8949 §5.1 CBOR sequence read item by item. Same limits,
/// allocation and cleanup contract as `decode`; `decode` is this plus the
/// no-trailing-bytes check.
pub fn decodePrefix(allocator: Allocator, bytes: []const u8, options: DecodeOptions) DecodeError!Prefix {
    var d: Decoder = .init(allocator, bytes, options);
    const v = try d.decodeValue(0);
    return .{ .value = v, .len = d.pos };
}

/// A CBOR Sequence (RFC 8742): zero or more CBOR items back to back, no
/// framing. `next()` decodes one item at a time with `decodePrefix`, so the
/// limits and the ownership contract are `decode`'s, per item (each returned
/// `Value` is the caller's to free). At the end of the input it returns
/// `null`. On an error it does not move: `pos` still points at the item that
/// failed, and the bytes before it were complete items. An empty input is
/// the empty sequence (RFC 8742 §2).
pub const Sequence = struct {
    bytes: []const u8,
    pos: usize = 0,
    allocator: Allocator,
    options: DecodeOptions = .{},

    pub fn init(allocator: Allocator, bytes: []const u8, options: DecodeOptions) Sequence {
        return .{ .bytes = bytes, .allocator = allocator, .options = options };
    }

    pub fn next(self: *Sequence) DecodeError!?Value {
        if (self.pos == self.bytes.len) return null;
        const p = try decodePrefix(self.allocator, self.bytes[self.pos..], self.options);
        self.pos += p.len;
        return p.value;
    }
};

const Arg = union(enum) { value: u64, indefinite };

const Decoder = struct {
    bytes: []const u8,
    pos: usize,
    allocator: Allocator,
    max_depth: u32,
    deterministic: bool,
    reject_indefinite: bool,
    reject_duplicate_keys: bool,

    fn init(allocator: Allocator, bytes: []const u8, options: DecodeOptions) Decoder {
        return .{
            .bytes = bytes,
            .pos = 0,
            .allocator = allocator,
            .max_depth = options.max_depth,
            .deterministic = options.deterministic,
            .reject_indefinite = options.reject_indefinite or options.deterministic,
            .reject_duplicate_keys = options.reject_duplicate_keys,
        };
    }

    fn readByte(self: *Decoder) DecodeError!u8 {
        if (self.pos >= self.bytes.len) return error.Truncated;
        const b = self.bytes[self.pos];
        self.pos += 1;
        return b;
    }

    fn peekByte(self: *Decoder) DecodeError!u8 {
        if (self.pos >= self.bytes.len) return error.Truncated;
        return self.bytes[self.pos];
    }

    fn readUintN(self: *Decoder, comptime nbytes: usize) DecodeError!u64 {
        if (nbytes > self.bytes.len - self.pos) return error.Truncated;
        const T = @Int(.unsigned, nbytes * 8);
        const v = std.mem.readInt(T, self.bytes[self.pos..][0..nbytes], .big);
        self.pos += nbytes;
        return @as(u64, v);
    }

    /// Slice+dupe `len` bytes from the current position. `len` is an
    /// attacker-declared u64 but we only ever bounds-check it against the
    /// *actual* remaining input before touching the allocator — a huge
    /// declared length costs one comparison, not an allocation attempt.
    fn readBytes(self: *Decoder, len: u64) DecodeError![]const u8 {
        const remaining = self.bytes.len - self.pos;
        if (len > remaining) return error.Truncated;
        const n: usize = @intCast(len);
        const start = self.pos;
        self.pos += n;
        return try self.allocator.dupe(u8, self.bytes[start..self.pos]);
    }

    /// Read the additional-info argument, allowing the major types (2/3/4/5)
    /// that permit indefinite length to report it.
    fn readArgFull(self: *Decoder, info: u5) DecodeError!Arg {
        const arg: Arg = switch (info) {
            0...23 => .{ .value = info },
            24 => .{ .value = try self.readUintN(1) },
            25 => .{ .value = try self.readUintN(2) },
            26 => .{ .value = try self.readUintN(4) },
            27 => .{ .value = try self.readUintN(8) },
            28, 29, 30 => return error.Malformed,
            31 => .indefinite,
        };
        switch (arg) {
            .indefinite => if (self.reject_indefinite) return error.NotDeterministic,
            // RFC 8949 §4.2.1: "0 to 23 and -1 to -24 MUST be expressed in
            // the same byte as the major type; 24 to 255 ... with an
            // additional uint8_t" and so on — the argument takes the
            // shortest of the five forms that holds it.
            .value => |v| if (self.deterministic and info >= 24 and v <= minForInfo(info)) return error.NotDeterministic,
        }
        return arg;
    }

    /// The largest argument the next-shorter form could have carried.
    fn minForInfo(info: u5) u64 {
        return switch (info) {
            24 => 23,
            25 => 0xff,
            26 => 0xffff,
            else => 0xffff_ffff,
        };
    }

    /// Read the argument for a major type that must be definite (0, 1, 6).
    fn readArg(self: *Decoder, info: u5) DecodeError!u64 {
        return switch (try self.readArgFull(info)) {
            .value => |v| v,
            .indefinite => error.Malformed,
        };
    }

    fn decodeValue(self: *Decoder, depth: u32) DecodeError!Value {
        if (depth > self.max_depth) return error.DepthLimitExceeded;
        const ib = try self.readByte();
        const major: u3 = @intCast(ib >> 5);
        const info: u5 = @intCast(ib & 0x1f);
        return switch (major) {
            0 => .{ .uint = try self.readArg(info) },
            1 => .{ .negint = try self.readArg(info) },
            2 => .{ .bytes = try self.readByteString(info) },
            3 => .{ .text = try self.readTextString(info) },
            4 => .{ .array = try self.readArray(info, depth) },
            5 => .{ .map = try self.readMap(info, depth) },
            6 => blk: {
                const tag_num = try self.readArg(info);
                const inner = try self.allocator.create(Value);
                errdefer self.allocator.destroy(inner);
                inner.* = try self.decodeValue(depth + 1);
                errdefer freeValue(self.allocator, inner.*);
                // `deterministic` accepts exactly what `canonical` writes,
                // and `canonical` writes a bignum that fits 64 bits (or
                // has leading zeros) as an integer / without them.
                if (self.deterministic and (tag_num == 2 or tag_num == 3)) {
                    switch (inner.*) {
                        .bytes => |mag| if (!bignumIsPreferred(mag)) return error.NotDeterministic,
                        else => {},
                    }
                }
                break :blk .{ .tag = .{ .number = tag_num, .value = inner } };
            },
            7 => try self.decodeSimpleOrFloat(info),
        };
    }

    fn readByteString(self: *Decoder, info: u5) DecodeError![]const u8 {
        switch (try self.readArgFull(info)) {
            .value => |len| return try self.readBytes(len),
            .indefinite => {
                var list: std.ArrayList(u8) = .empty;
                errdefer list.deinit(self.allocator);
                while (true) {
                    if (try self.peekByte() == 0xff) {
                        _ = try self.readByte();
                        break;
                    }
                    const chunk_head = try self.readByte();
                    const chunk_major: u3 = @intCast(chunk_head >> 5);
                    if (chunk_major != 2) return error.Malformed;
                    const chunk_info: u5 = @intCast(chunk_head & 0x1f);
                    const chunk_len = switch (try self.readArgFull(chunk_info)) {
                        .value => |v| v,
                        .indefinite => return error.Malformed, // chunks may not nest
                    };
                    const chunk = try self.readBytes(chunk_len);
                    // `chunk` is a standalone dupe; appendSlice copies its
                    // bytes into `list`'s own buffer and does not take
                    // ownership, so `chunk` must be freed here regardless of
                    // whether the append (or a later iteration) succeeds.
                    defer self.allocator.free(chunk);
                    try list.appendSlice(self.allocator, chunk);
                }
                return try list.toOwnedSlice(self.allocator);
            },
        }
    }

    fn readTextString(self: *Decoder, info: u5) DecodeError![]const u8 {
        switch (try self.readArgFull(info)) {
            .value => |len| {
                const s = try self.readBytes(len);
                if (!std.unicode.utf8ValidateSlice(s)) {
                    self.allocator.free(s);
                    return error.Malformed;
                }
                return s;
            },
            .indefinite => {
                var list: std.ArrayList(u8) = .empty;
                errdefer list.deinit(self.allocator);
                while (true) {
                    if (try self.peekByte() == 0xff) {
                        _ = try self.readByte();
                        break;
                    }
                    const chunk_head = try self.readByte();
                    const chunk_major: u3 = @intCast(chunk_head >> 5);
                    if (chunk_major != 3) return error.Malformed;
                    const chunk_info: u5 = @intCast(chunk_head & 0x1f);
                    const chunk_len = switch (try self.readArgFull(chunk_info)) {
                        .value => |v| v,
                        .indefinite => return error.Malformed,
                    };
                    const chunk = try self.readBytes(chunk_len);
                    defer self.allocator.free(chunk);
                    if (!std.unicode.utf8ValidateSlice(chunk)) return error.Malformed;
                    try list.appendSlice(self.allocator, chunk);
                }
                return try list.toOwnedSlice(self.allocator);
            },
        }
    }

    fn readArray(self: *Decoder, info: u5, depth: u32) DecodeError![]const Value {
        var list: std.ArrayList(Value) = .empty;
        // Any error from here on must not leak the elements already
        // decoded and appended (each may own further allocations of its
        // own — nested arrays/maps/tags/strings) nor the list's own
        // backing buffer.
        errdefer {
            for (list.items) |v| freeValue(self.allocator, v);
            list.deinit(self.allocator);
        }
        switch (try self.readArgFull(info)) {
            .value => |n| {
                var i: u64 = 0;
                // Bounded by actual input, not by `n`: each iteration must
                // consume >=1 real byte via decodeValue, so a bogus huge `n`
                // fails Truncated long before the allocator is stressed.
                while (i < n) : (i += 1) {
                    const item = try self.decodeValue(depth + 1);
                    errdefer freeValue(self.allocator, item);
                    try list.append(self.allocator, item);
                }
            },
            .indefinite => {
                while (try self.peekByte() != 0xff) {
                    const item = try self.decodeValue(depth + 1);
                    errdefer freeValue(self.allocator, item);
                    try list.append(self.allocator, item);
                }
                _ = try self.readByte();
            },
        }
        return try list.toOwnedSlice(self.allocator);
    }

    fn readMap(self: *Decoder, info: u5, depth: u32) DecodeError![]const MapEntry {
        var list: std.ArrayList(MapEntry) = .empty;
        errdefer {
            for (list.items) |e| {
                freeValue(self.allocator, e.key);
                freeValue(self.allocator, e.value);
            }
            list.deinit(self.allocator);
        }
        // Under `deterministic` every key must be strictly greater, bytewise,
        // than the one before it — on the WIRE bytes, which are the
        // deterministic encoding once every head has passed the shortest-form
        // check. Comparing neighbours needs no allocation.
        var prev_key: ?[]const u8 = null;
        switch (try self.readArgFull(info)) {
            .value => |n| {
                var i: u64 = 0;
                while (i < n) : (i += 1) {
                    const key_start = self.pos;
                    const k = try self.decodeValue(depth + 1);
                    errdefer freeValue(self.allocator, k);
                    if (self.deterministic) {
                        const key_bytes = self.bytes[key_start..self.pos];
                        if (prev_key) |p| switch (std.mem.order(u8, p, key_bytes)) {
                            .lt => {},
                            .eq => return error.DuplicateKey,
                            .gt => return error.NotDeterministic,
                        };
                        prev_key = key_bytes;
                    }
                    const v = try self.decodeValue(depth + 1);
                    errdefer freeValue(self.allocator, v);
                    try list.append(self.allocator, .{ .key = k, .value = v });
                }
            },
            .indefinite => {
                while (try self.peekByte() != 0xff) {
                    const k = try self.decodeValue(depth + 1);
                    errdefer freeValue(self.allocator, k);
                    const v = try self.decodeValue(depth + 1);
                    errdefer freeValue(self.allocator, v);
                    try list.append(self.allocator, .{ .key = k, .value = v });
                }
                _ = try self.readByte();
            },
        }
        if (self.reject_duplicate_keys and list.items.len > 1) try self.checkDuplicateKeys(list.items);
        return try list.toOwnedSlice(self.allocator);
    }

    /// Data-model key equality (RFC 8949 §5.6) through the deterministic
    /// encoding: two keys are equal iff their canonical encodings are equal
    /// bytes. Sort the encodings, compare neighbours: O(n log n), and the
    /// scratch is freed whatever happens.
    fn checkDuplicateKeys(self: *Decoder, entries: []const MapEntry) DecodeError!void {
        const a = self.allocator;
        const keys = try a.alloc([]u8, entries.len);
        defer a.free(keys);
        var built: usize = 0;
        defer for (keys[0..built]) |k| a.free(k);
        for (entries, 0..) |e, i| {
            // A decoded key never holds a `.simple` in 20..31 (decodeSimpleOrFloat refuses it).
            keys[i] = encode(a, e.key, .{ .canonical = true }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidSimpleValue => unreachable,
            };
            built = i + 1;
        }
        std.mem.sort([]u8, keys, {}, struct {
            fn lessThan(_: void, x: []u8, y: []u8) bool {
                return std.mem.order(u8, x, y) == .lt;
            }
        }.lessThan);
        for (keys[1..], keys[0 .. keys.len - 1]) |k, prev| {
            if (std.mem.eql(u8, k, prev)) return error.DuplicateKey;
        }
    }

    /// Under `deterministic`: a float must be in the width `shortestFloat`
    /// picks for it, and a NaN must be the one canonical NaN.
    fn checkFloat(self: *Decoder, x: f64, width: FloatWidth, f16_bits: u16) DecodeError!void {
        if (!self.deterministic) return;
        if (std.math.isNan(x)) {
            if (width != .f16 or f16_bits != canonical_nan_f16) return error.NotDeterministic;
            return;
        }
        if (shortestFloat(x) != width) return error.NotDeterministic;
    }

    fn decodeSimpleOrFloat(self: *Decoder, info: u5) DecodeError!Value {
        return switch (info) {
            0...19 => .{ .simple = info },
            20 => .{ .bool = false },
            21 => .{ .bool = true },
            22 => .null_value,
            23 => .undefined_value,
            24 => blk: {
                const b = try self.readUintN(1);
                // Values 0-31 must use the direct 1-byte-head form (info
                // 0-19) or a named form (20-23); re-encoding them via the
                // 1-byte-argument form (info 24) is non-canonical/invalid
                // per RFC 8949 §3.3.
                if (b < 32) return error.Malformed;
                break :blk .{ .simple = @intCast(b) };
            },
            25 => blk: {
                const bits: u16 = @intCast(try self.readUintN(2));
                const f: f16 = @bitCast(bits);
                try self.checkFloat(f, .f16, bits);
                break :blk .{ .f16 = f };
            },
            26 => blk: {
                const f: f32 = @bitCast(@as(u32, @intCast(try self.readUintN(4))));
                try self.checkFloat(f, .f32, 0);
                break :blk .{ .f32 = f };
            },
            27 => blk: {
                const f: f64 = @bitCast(try self.readUintN(8));
                try self.checkFloat(f, .f64, 0);
                break :blk .{ .f64 = f };
            },
            28, 29, 30 => error.Malformed,
            31 => error.Malformed, // "break" outside an indefinite-length context
        };
    }
};

// ── encode ──────────────────────────────────────────────────────────────────

pub const EncodeOptions = struct {
    /// RFC 8949 §4.2.1 core-deterministic map-key ordering: sort every
    /// map's entries by the bytewise order of their *encoded* key bytes.
    /// Default `false` preserves the `Value.map` slice's given order
    /// (typically wire/insertion order, e.g. after a decode round-trip).
    /// Length/integer encoding is always shortest-form and arrays/maps are
    /// always definite-length regardless of this flag (RFC 8949 §4.1
    /// "preferred serialization").
    ///
    /// Since 2026-10-04 `canonical` is the whole of RFC 8949 §4.2.1 Core
    /// Deterministic Encoding: it also implies `shortest_floats`, so a
    /// float is written in the shortest width that keeps its value and every
    /// NaN as `0xf97e00`, and a bignum (tag 2/3 over a byte string) without
    /// leading zero bytes, written as a major type 0/1 integer when it fits
    /// 64 bits (§3.4.3). `decode` with `.deterministic = true` accepts
    /// exactly this output.
    canonical: bool = false,
    /// RFC 8949 §4.1 preferred serialization for floats: write each float in
    /// the shortest of binary16/32/64 that represents it exactly (`1.5` →
    /// `f9 3e00`, `100000.0` → `fa 47c35000`, `1.1` stays `fb ...`), `-0.0`
    /// and the infinities included, and every NaN as `0xf97e00` (the NaN
    /// payload is dropped — RFC 8949 §4.2.2 leaves NaN to the protocol;
    /// this is the choice dCBOR and Python cbor2's canonical mode make).
    /// Off by default: a decoded `Value.f64` then re-encodes as 8 bytes.
    shortest_floats: bool = false,
};

/// Encode `value` to freshly `allocator`-owned bytes.
pub fn encode(allocator: Allocator, value: Value, options: EncodeOptions) EncodeError![]u8 {
    var list: std.ArrayList(u8) = .empty;
    // Without this, a failure anywhere inside `encodeInto` -- or in
    // `toOwnedSlice`'s own final resize -- returns `OutOfMemory` and abandons
    // every byte already produced. Third instance of this class in this
    // module: `decode`'s partial tree (audit 2026-08-06) and `encodeMap`'s
    // canonical scratch (`14ef4331`) were the first two, and this was the one
    // entry point left. Measured before the fix with
    // `std.testing.checkAllAllocationFailures`: 129 bytes allocated, 0 freed,
    // on both the plain and the canonical path.
    errdefer list.deinit(allocator);
    try encodeInto(&list, allocator, value, options);
    return try list.toOwnedSlice(allocator);
}

fn appendBE(list: *std.ArrayList(u8), a: Allocator, v: anytype) EncodeError!void {
    const T = @TypeOf(v);
    var buf: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &buf, v, .big);
    try list.appendSlice(a, &buf);
}

/// A head (initial byte + argument) in its shortest form, ready to copy.
pub const Head = struct {
    buf: [9]u8,
    len: u8,

    pub fn slice(self: *const Head) []const u8 {
        return self.buf[0..self.len];
    }
};

/// The shortest-form head for `major` with argument `arg` (RFC 8949 §4.1).
pub fn head(major: u3, arg: u64) Head {
    const mt: u8 = @as(u8, major) << 5;
    var h: Head = .{ .buf = undefined, .len = 0 };
    if (arg < 24) {
        h.buf[0] = mt | @as(u8, @intCast(arg));
        h.len = 1;
    } else if (arg <= 0xff) {
        h.buf[0] = mt | 24;
        h.buf[1] = @intCast(arg);
        h.len = 2;
    } else if (arg <= 0xffff) {
        h.buf[0] = mt | 25;
        std.mem.writeInt(u16, h.buf[1..3], @intCast(arg), .big);
        h.len = 3;
    } else if (arg <= 0xffff_ffff) {
        h.buf[0] = mt | 26;
        std.mem.writeInt(u32, h.buf[1..5], @intCast(arg), .big);
        h.len = 5;
    } else {
        h.buf[0] = mt | 27;
        std.mem.writeInt(u64, h.buf[1..9], arg, .big);
        h.len = 9;
    }
    return h;
}

/// Write a major-type head with shortest-form argument encoding.
fn writeHead(list: *std.ArrayList(u8), a: Allocator, major: u3, arg: u64) EncodeError!void {
    const h = head(major, arg);
    try list.appendSlice(a, h.slice());
}

// ── float width (preferred serialization) ──────────────────────────────────

pub const FloatWidth = enum { f16, f32, f64 };

/// The one NaN the canonical encoder writes: binary16 quiet NaN, `f9 7e00`.
pub const canonical_nan_f16: u16 = 0x7e00;

/// The shortest IEEE 754 width that holds `x` exactly (RFC 8949 §4.1:
/// "the shortest floating-point encoding that preserves its value"). Exact
/// means the bits survive the round trip — `-0.0` stays `-0.0`, a binary16
/// subnormal counts, a value that rounds is not shrunk. NaN is not asked
/// about here (callers write the canonical NaN).
pub fn shortestFloat(x: f64) FloatWidth {
    const as16: f16 = @floatCast(x);
    if (@as(u64, @bitCast(@as(f64, as16))) == @as(u64, @bitCast(x))) return .f16;
    const as32: f32 = @floatCast(x);
    if (@as(u64, @bitCast(@as(f64, as32))) == @as(u64, @bitCast(x))) return .f32;
    return .f64;
}

/// The preferred-serialization bytes of the float `x` (head included).
pub fn floatBytes(x: f64) Head {
    var h: Head = .{ .buf = undefined, .len = 0 };
    if (std.math.isNan(x)) {
        h.buf[0] = 0xf9;
        std.mem.writeInt(u16, h.buf[1..3], canonical_nan_f16, .big);
        h.len = 3;
        return h;
    }
    switch (shortestFloat(x)) {
        .f16 => {
            h.buf[0] = 0xf9;
            std.mem.writeInt(u16, h.buf[1..3], @bitCast(@as(f16, @floatCast(x))), .big);
            h.len = 3;
        },
        .f32 => {
            h.buf[0] = 0xfa;
            std.mem.writeInt(u32, h.buf[1..5], @bitCast(@as(f32, @floatCast(x))), .big);
            h.len = 5;
        },
        .f64 => {
            h.buf[0] = 0xfb;
            std.mem.writeInt(u64, h.buf[1..9], @bitCast(x), .big);
            h.len = 9;
        },
    }
    return h;
}

fn encodeInto(list: *std.ArrayList(u8), a: Allocator, value: Value, options: EncodeOptions) EncodeError!void {
    switch (value) {
        .uint => |v| try writeHead(list, a, 0, v),
        .negint => |v| try writeHead(list, a, 1, v),
        .bytes => |b| {
            try writeHead(list, a, 2, @intCast(b.len));
            try list.appendSlice(a, b);
        },
        .text => |t| {
            try writeHead(list, a, 3, @intCast(t.len));
            try list.appendSlice(a, t);
        },
        .array => |items| {
            try writeHead(list, a, 4, @intCast(items.len));
            for (items) |it| try encodeInto(list, a, it, options);
        },
        .map => |entries| try encodeMap(list, a, entries, options),
        .tag => |t| {
            if (options.canonical and (t.number == 2 or t.number == 3)) {
                switch (t.value.*) {
                    .bytes => |mag| {
                        // RFC 8949 §3.4.3 preferred serialization of a
                        // bignum: no leading zero bytes, and a value that
                        // fits major type 0/1 is written as that integer.
                        const m = bignumMagnitude(mag);
                        if (m.len <= 8) {
                            var v: u64 = 0;
                            for (m) |byte| v = (v << 8) | byte;
                            return writeHead(list, a, if (t.number == 2) 0 else 1, v);
                        }
                        try writeHead(list, a, 6, t.number);
                        try writeHead(list, a, 2, @intCast(m.len));
                        return list.appendSlice(a, m);
                    },
                    else => {},
                }
            }
            try writeHead(list, a, 6, t.number);
            try encodeInto(list, a, t.value.*, options);
        },
        .simple => |s| {
            if (s < 20) {
                try list.append(a, 0xe0 | s);
            } else if (s < 32) {
                return error.InvalidSimpleValue;
            } else {
                try list.append(a, 0xf8);
                try list.append(a, s);
            }
        },
        .bool => |b| try list.append(a, if (b) 0xf5 else 0xf4),
        .null_value => try list.append(a, 0xf6),
        .undefined_value => try list.append(a, 0xf7),
        .f16 => |f| if (shrinks(options)) try list.appendSlice(a, floatBytes(f).slice()) else {
            try list.append(a, 0xf9);
            try appendBE(list, a, @as(u16, @bitCast(f)));
        },
        .f32 => |f| if (shrinks(options)) try list.appendSlice(a, floatBytes(f).slice()) else {
            try list.append(a, 0xfa);
            try appendBE(list, a, @as(u32, @bitCast(f)));
        },
        .f64 => |f| if (shrinks(options)) try list.appendSlice(a, floatBytes(f).slice()) else {
            try list.append(a, 0xfb);
            try appendBE(list, a, @as(u64, @bitCast(f)));
        },
    }
}

/// A bignum payload without its leading zero bytes (RFC 8949 §3.4.3).
fn bignumMagnitude(bytes: []const u8) []const u8 {
    var i: usize = 0;
    while (i < bytes.len and bytes[i] == 0) i += 1;
    return bytes[i..];
}

/// Whether a tag 2/3 payload is in preferred serialization (§3.4.3): wider
/// than 64 bits, no leading zero byte. Anything else has a shorter encoding.
fn bignumIsPreferred(bytes: []const u8) bool {
    return bytes.len > 8 and bytes[0] != 0;
}

fn shrinks(options: EncodeOptions) bool {
    return options.canonical or options.shortest_floats;
}

fn encodeMap(list: *std.ArrayList(u8), a: Allocator, entries: []const MapEntry, options: EncodeOptions) EncodeError!void {
    try writeHead(list, a, 5, @intCast(entries.len));
    if (!options.canonical or entries.len < 2) {
        for (entries) |e| {
            try encodeInto(list, a, e.key, options);
            try encodeInto(list, a, e.value, options);
        }
        return;
    }

    // `pairs` and each `key_bytes` scratch buffer below are this function's
    // own allocations, not part of the returned CBOR bytes (which land in
    // `list`) — they must be freed here regardless of how this function
    // returns. Previously they were never freed at all; every module test
    // exercising this path used an ArenaAllocator (kat_test.zig), so the
    // leak was invisible there and only showed up under a plain allocator —
    // exactly the class of defect `example/main.zig`'s `DebugAllocator` is
    // for. `built` tracks how many `pairs[i].key_bytes` are actually owned
    // allocations at the time the deferred free runs, whether this function
    // returns normally or via an error partway through the build loop.
    const Pair = struct { key_bytes: []const u8, entry: MapEntry };
    const pairs = try a.alloc(Pair, entries.len);
    defer a.free(pairs);
    var built: usize = 0;
    defer for (pairs[0..built]) |p| a.free(p.key_bytes);
    for (entries, 0..) |e, i| {
        var kbuf: std.ArrayList(u8) = .empty;
        errdefer kbuf.deinit(a);
        try encodeInto(&kbuf, a, e.key, options);
        pairs[i] = .{ .key_bytes = try kbuf.toOwnedSlice(a), .entry = e };
        built = i + 1;
    }
    std.mem.sort(Pair, pairs, {}, struct {
        fn lessThan(_: void, x: Pair, y: Pair) bool {
            return std.mem.order(u8, x.key_bytes, y.key_bytes) == .lt;
        }
    }.lessThan);
    for (pairs) |p| {
        try list.appendSlice(a, p.key_bytes);
        try encodeInto(list, a, p.entry.value, options);
    }
}

// ── COSE (RFC 9052) — minimal COSE_Key + COSE_Sign1 layer ──────────────────

pub const cose = @import("cose.zig");

// ── streaming, diagnostic notation, typed mapping ──────────────────────────

/// Zero-allocation pull reader (tokens borrowed from the input) and a push
/// writer onto any `std.Io.Writer` (a caller buffer via `.fixed`).
pub const stream = @import("stream.zig");
pub const Reader = stream.Reader;
pub const Writer = stream.Writer;
pub const Token = stream.Token;
/// Callback decoder for input that arrives in chunks: `PushDecoder(max_depth)`.
pub const PushDecoder = stream.PushDecoder;

/// RFC 8949 §8 diagnostic notation.
pub const diag = @import("diag.zig");
pub const writeDiagnostic = diag.write;
pub const diagnostic = diag.alloc;

/// Comptime mapping between Zig types and CBOR.
pub const typed = @import("typed.zig");

// Dark-tests aggregator (CONVENTIONS.md §6.3): a bare re-export does not
// pull a submodule's tests into the test binary — this reference does.
test {
    _ = cose;
    _ = stream;
    _ = diag;
    _ = typed;
    _ = @import("push_test.zig");
    _ = @import("core_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("kat_test.zig");
    _ = @import("cose_kat_test.zig");
    _ = @import("mutation_test.zig");
}

// P-20: `decode` leaked the partially built tree on every error path with a
// non-arena allocator (no `errdefer` anywhere in `readArray`/`readMap`/
// `readByteString`/`readTextString`, nor around the tag `create`, nor at
// `decode`'s own `TrailingGarbage` check). All 12 hostile-input tests in
// `kat_test.zig` use an `ArenaAllocator`, so this class was invisible to the
// suite — `std.testing.allocator` fails the test on any leak, which is
// exactly what makes it the right oracle here.
test "decode does not leak on error paths with a non-arena allocator" {
    const a = std.testing.allocator;

    // The audit's reproducer: array(2) whose 2nd element is truncated.
    try std.testing.expectError(error.Truncated, decode(a, &[_]u8{ 0x82, 0x01 }, .{}));

    // A map whose value is truncated after the key decoded successfully.
    try std.testing.expectError(error.Truncated, decode(a, &[_]u8{ 0xa1, 0x01 }, .{}));

    // A tagged value whose inner item is truncated (exercises the
    // `allocator.create(Value)` for the tag's heap-allocated inner pointer).
    try std.testing.expectError(error.Truncated, decode(a, &[_]u8{ 0xc1, 0x18 }, .{}));

    // An indefinite byte string whose second chunk is truncated, after a
    // valid first chunk was already decoded, duped and appended.
    try std.testing.expectError(
        error.Truncated,
        decode(a, &[_]u8{ 0x5f, 0x41, 0xaa, 0x41 }, .{}),
    );

    // An indefinite text string whose second chunk is invalid UTF-8, after a
    // valid first chunk was already decoded, duped and appended.
    try std.testing.expectError(
        error.Malformed,
        decode(a, &[_]u8{ 0x7f, 0x61, 0x61, 0x61, 0xff }, .{}),
    );

    // A definite text string that is not valid UTF-8.
    try std.testing.expectError(error.Malformed, decode(a, &[_]u8{ 0x61, 0xff }, .{}));

    // array(2): a byte string that decodes fully, then a nested array whose
    // one declared element is missing entirely. The outer `list` already
    // holds the completed byte string when the second element fails, so its
    // errdefer must free that byte string's allocation too, not just the
    // outer list's own buffer.
    try std.testing.expectError(
        error.Truncated,
        decode(a, &[_]u8{ 0x82, 0x41, 0x61, 0x81 }, .{}),
    );

    // A fully-decoded byte string (an owned allocation) with trailing
    // garbage after it — exercises `decode()`'s own `TrailingGarbage` free;
    // an all-`uint` item here would own nothing to leak in the first place.
    try std.testing.expectError(
        error.TrailingGarbage,
        decode(a, &[_]u8{ 0x41, 0x61, 0x02 }, .{}),
    );
}

// ── the fuzz harness that can see a leak, and can see depth ────────────────
//
// W2 A3 (F5) recorded that the module's only harness lived in `kat_test.zig`,
// capped its input at 512 octets and ran `decode` against an `ArenaAllocator`.
// Both halves of that hid something. The arena hid the whole class the test
// above was written for — with an arena, an `errdefer` that stops freeing is
// invisible, because the arena frees it anyway. And a corpus of arbitrary
// octets essentially never spells a container nesting more than a handful of
// levels deep, so the depth guard, and the unwinding of a *deep* partially
// built tree, were unreachable however long the harness ran.
//
// This harness fixes both: `std.testing.allocator` (the fuzz runner checks it
// for leaks after every single input, and `freeValue` is in scope here, which
// is why the harness lives in this file rather than beside the other one), and
// a generator that emits nesting on purpose.
test "fuzz: decode releases every allocation it made, whatever the input" {
    try std.testing.fuzz({}, fuzzDecodeNoLeak, .{ .corpus = &cbor_seeds });
}

/// ⚠ The FIRST draw is the byte draw, deliberately. This harness generates a
/// shape rather than parsing a frame, and it used to open with
/// `smith.valueRangeAtMost(u8, 0, 4)` inside `buildNested` — a ranged draw,
/// which returns the range MINIMUM unless a whole eight-octet word happens to
/// land inside the range. Its five seeds each opened with a `u64` word chosen
/// to hit a mode, so the modes were reachable; but nothing else about the
/// shape was reviewable, every later knob was another `u64` word masked to
/// `& 0x7F`, and any word that fell out of range silently discarded the REST
/// of the seed. Reading the choices out of one `smith.slice` fixes both: the
/// gate is satisfied honestly, and a seed is now a short script anyone can
/// read against the layout below.
///
/// Script layout (`testkit.fuzz.Cursor`, cycling, all-zero when empty):
///   [0] mode: 0 = the rest of the script IS the CBOR input;
///             1..4 = a nesting run of `81`/`9f`/`a1`/`c1`
///   [1] depth cap: `max_depth = 1 + b % 96`
///   mode 0: [2..] the CBOR bytes verbatim
///   mode 1..4: [2] run length, [3..] the tail after the run
fn fuzzDecodeNoLeak(_: void, smith: *std.testing.Smith) !void {
    var script: [4096]u8 = undefined;
    const script_len: usize = smith.slice(&script);
    var cur: testkit.fuzz.Cursor = .{ .bytes = script[0..script_len] };

    const mode = cur.ranged(0, 4);
    // The depth cap is drawn too, so the boundary is approached from both
    // sides rather than only from far below a fixed 64.
    const opts = DecodeOptions{ .max_depth = cur.ranged(1, 96) };

    var buf: [4096]u8 = undefined;
    const input = buildNested(mode, &cur, script[0..script_len], &buf);

    const a = std.testing.allocator;
    const v = decode(a, input, opts) catch return;
    freeValue(a, v);
}

/// Either the script's own remaining octets as CBOR, or a run of container
/// headers with an arbitrary tail — `81` (array(1)), `9f` (indefinite array),
/// `a1` (map(1)) and `c1` (tag), the four openers whose bodies allocate and
/// therefore have something to leak when the item inside them turns out to be
/// malformed.
fn buildNested(mode: u32, cur: *testkit.fuzz.Cursor, script: []const u8, buf: []u8) []const u8 {
    const opener: u8 = switch (mode) {
        0 => return script[@min(cur.at, script.len)..],
        1 => 0x81,
        2 => 0x9f,
        3 => 0xa1,
        else => 0xc1,
    };
    // A one-octet run length reaches 255, comfortably past both the default
    // `max_depth` of 64 and the drawn cap's ceiling of 96.
    var n: usize = @min(@as(usize, cur.byte()), buf.len);
    @memset(buf[0..n], opener);
    const rest = script[@min(cur.at, script.len)..];
    const tail_len = @min(rest.len, buf.len - n);
    @memcpy(buf[n..][0..tail_len], rest[0..tail_len]);
    n += tail_len;
    return buf[0..n];
}

/// Without `--fuzz` the runner feeds only `options.corpus` plus one empty
/// input, and an empty script is every choice at its minimum: mode 0, depth
/// cap 1, nothing decoded. Each seed below is the script, not the CBOR.
const cbor_seeds = [_][]const u8{
    // mode 0: the script after the two header octets IS the CBOR. `a2 …` is
    // the map from the public-free test — text, array, byte string, and a tag
    // with a heap-allocated inner value, i.e. one value of every owning shape.
    testkit.fuzz.seed(&[_]u8{ 0, 64 } ++
        [_]u8{ 0xa2, 0x61, 'a', 0x82, 0x01, 0x42, 0x01, 0x02, 0x02, 0xd8, 0x18, 0x63, 't', 'x', 't' }),
    // mode 0, depth cap 1 against a two-level tree: the depth guard fires
    // after the outer array has already allocated, which is the unwind path.
    testkit.fuzz.seed(&[_]u8{ 0, 0, 0x81, 0x81, 0x01 }),
    // 32 `81` openers, then `01` — inside the default cap, decodes.
    testkit.fuzz.seed(&[_]u8{ 1, 64, 32, 0x01 }),
    // 120 `9f` openers and nothing to close them: over `max_depth = 96`, and
    // the unwind has 96 half-built indefinite arrays to release.
    testkit.fuzz.seed(&[_]u8{ 2, 95, 120 }),
    // 200 `a1` openers with a `break` tail: map nesting past every cap.
    testkit.fuzz.seed(&[_]u8{ 3, 64, 200, 0xff }),
    // 40 tag openers over an integer: tags allocate their inner value.
    testkit.fuzz.seed(&[_]u8{ 4, 64, 40, 0x01 }),
    // mode 4 with a run past the cap, so the tag chain unwinds too.
    testkit.fuzz.seed(&[_]u8{ 4, 30, 200, 0x01 }),
    // The empty script: mode 0, cap 1, empty input — the one input this
    // target's predecessor could ever have run on a collapsed draw.
    testkit.fuzz.seed(""),
};

test "corpus: every seed drives the generator, and the counts are pinned" {
    const a = std.testing.allocator;
    var nonempty: usize = 0;
    var accepted: usize = 0;
    // ⛔ The numbers an empty script cannot produce, and that `accepted > 0`
    // could not have held up: the total number of octets actually handed to
    // `decode`, and how many distinct modes ran. Reach, not legality.
    var input_octets: usize = 0;
    var modes_seen: [5]bool = @splat(false);
    for (cbor_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var script: [4096]u8 = undefined;
        const script_len: usize = smith.slice(&script);
        if (script_len != 0) nonempty += 1;
        var cur: testkit.fuzz.Cursor = .{ .bytes = script[0..script_len] };
        const mode = cur.ranged(0, 4);
        modes_seen[mode] = true;
        const opts = DecodeOptions{ .max_depth = cur.ranged(1, 96) };
        var buf: [4096]u8 = undefined;
        const input = buildNested(mode, &cur, script[0..script_len], &buf);
        input_octets += input.len;
        const v = decode(a, input, opts) catch continue;
        accepted += 1;
        freeValue(a, v);
    }
    try std.testing.expectEqual(cbor_seeds.len - 1, nonempty); // all but the empty seed
    try std.testing.expectEqual(@as(usize, 3), accepted);
    try std.testing.expectEqual(@as(usize, 614), input_octets);
    for (modes_seen) |m| try std.testing.expect(m);
}

test "smoke: encode/decode round-trip a small map" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const entries = [_]MapEntry{
        .{ .key = .{ .uint = 1 }, .value = .{ .text = "a" } },
        .{ .key = .{ .uint = 2 }, .value = .{ .bool = true } },
    };
    const v: Value = .{ .map = &entries };
    const bytes = try encode(aa, v, .{});
    const decoded = try decode(aa, bytes, .{});
    try std.testing.expect(decoded == .map);
    try std.testing.expectEqual(@as(usize, 2), decoded.map.len);
    try std.testing.expectEqualStrings("a", decoded.map[0].value.text);
}

test "decodePrefix: one item from the front, its length, the rest left alone" {
    const a = std.testing.allocator;
    // [1, {"a": h'0102'}] followed by 0xf5 (true) and a stray 0x00.
    const bytes = [_]u8{ 0x82, 0x01, 0xa1, 0x61, 'a', 0x42, 0x01, 0x02, 0xf5, 0x00 };
    const first = try decodePrefix(a, &bytes, .{});
    defer freeValue(a, first.value);
    try std.testing.expectEqual(@as(usize, 8), first.len);
    try std.testing.expectEqual(@as(usize, 2), first.value.array.len);
    // Read the next item of the sequence from where the first ended.
    const second = try decodePrefix(a, bytes[first.len..], .{});
    try std.testing.expectEqual(@as(usize, 1), second.len);
    try std.testing.expect(second.value.bool);
    // `decode` on the same bytes refuses the trailing data, as before.
    try std.testing.expectError(error.TrailingGarbage, decode(a, &bytes, .{}));
    // Without trailing bytes the two agree.
    const whole = try decodePrefix(a, bytes[0..8], .{});
    defer freeValue(a, whole.value);
    try std.testing.expectEqual(@as(usize, 8), whole.len);
    // A truncated item is still an error, not a short length.
    try std.testing.expectError(error.Truncated, decodePrefix(a, bytes[0..5], .{}));
    try std.testing.expectError(error.Truncated, decodePrefix(a, &.{}, .{}));
}
