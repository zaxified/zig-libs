// SPDX-License-Identifier: MIT
//! Raw `statfs(2)`/`statfs64(2)` syscall wrapper — no libc, no `std.c`.
//!
//! Why not just `std.posix`: 0.16's `std.posix`/`std.os.linux` carry no
//! `statfs` struct or wrapper at all (only the raw `SYS.statfs`/`SYS.statfs64`
//! syscall NUMBERS exist, per-arch, in `std.os.linux.syscalls`). This file is
//! the missing piece: the kernel-ABI struct layout, chosen per architecture,
//! plus the syscall invocation and errno mapping.
//!
//! **Why `statfs64`, not `statfs`, on 32-bit targets.** The plain `statfs`
//! syscall's struct uses 32-bit `long` counters on a 32-bit kernel ABI, which
//! silently wrap for any filesystem bigger than ~4GB (in block units, so in
//! practice far smaller than that for `f_files`/`f_ffree`). `statfs64` is the
//! kernel's own fix: same information, 64-bit counters, at the cost of an
//! extra `size_t sz` argument the kernel uses to validate the caller's struct
//! matches its own (`do_statfs64` returns `EINVAL` on a size mismatch — a
//! wrong struct size fails loudly, not silently). On a 64-bit target the
//! plain `statfs` struct already has 64-bit counters (`__BITS_PER_LONG == 64`
//! in the kernel's own `asm-generic/statfs.h`), so there is nothing `statfs64`
//! would add — this mirrors musl libc's own choice in
//! `src/stat/statvfs.c` (`__statfs`: `#ifdef SYS_statfs64` use it with
//! `sizeof(*buf)`, `#else` fall back to plain `statfs`), studied here as a
//! design reference (see `README.md`'s `Provenance:` line) — no source
//! copied, just the syscall-selection strategy.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;

comptime {
    if (builtin.os.tag != .linux)
        @compileError("diskfree.statfs is Linux-only (raw statfs/statfs64 syscalls, no portable fallback)");
}

/// Kernel `__kernel_fsid_t` — two opaque 32-bit words identifying the
/// filesystem instance; glibc/musl both just copy it through without
/// interpreting it. 8 bytes on every architecture.
pub const Fsid = extern struct { val: [2]i32 };

/// One `statfs(2)` result, already widened to 64-bit counters regardless of
/// which kernel-ABI struct family the target architecture actually uses.
pub const Usage = struct {
    /// Optimal I/O block size (`f_bsize`), bytes.
    block_size: i64,
    /// Fragment size (`f_frsize`). Some filesystems/kernels report 0 here —
    /// per musl's `statvfs` fixup (`f_frsize ? f_frsize : f_bsize`), treat
    /// `block_size` as the true unit when this is 0.
    fragment_size: i64,
    /// Total blocks (`f_blocks`), in units of `fragment_size` — or of
    /// `block_size` when `fragment_size` is 0 (see `unitBytes`).
    blocks_total: u64,
    /// Free blocks, **including** the filesystem's superuser-reserved margin
    /// (`f_bfree`). This is *not* what `df`'s "Avail" column reports — see
    /// `blocks_available`.
    blocks_free: u64,
    /// Free blocks available to an *unprivileged* caller (`f_bavail`). This
    /// is the number `df`(1) prints as "Available" and computes its
    /// use-percentage from. `blocks_free - blocks_available` is the margin
    /// reserved for root (ext-family: `tune2fs -m`; 0 on most non-ext
    /// filesystems, so the two are often equal there).
    blocks_available: u64,
    /// Total inodes (`f_files`); 0 on filesystems with no fixed inode count
    /// (some network/FUSE filesystems) — not an error.
    inodes_total: u64,
    /// Free inodes (`f_ffree`).
    inodes_free: u64,
    /// Raw `f_type` filesystem magic — see `statfs(2)`'s table (e.g.
    /// `0xEF53` = ext2/3/4, `0x01021994` = tmpfs, `0x9fa0` = proc). Not
    /// resolved to a name here: the kernel's list is long and grows, so a
    /// caller that cares compares against the specific constant it needs.
    fs_type_magic: u32,
    /// Maximum filename length the filesystem supports (`f_namelen`).
    name_max: i64,
    /// Mount flags as the kernel reports them in `f_flags` (`statfs(2)`: the
    /// `ST_*` bits, see `St`). The superblock-and-mount state of THIS mount,
    /// which can differ from the options text in `/proc/self/mounts` (a
    /// filesystem remounted read-only after an error shows `rw` there and
    /// `St.rdonly` here). 0 on a kernel older than 2.6.36, which never set it.
    /// Without the kernel's `ST_VALID` marker, so it equals glibc's `statvfs().f_flag` (measured).
    /// musl's `statvfs().f_flag` KEEPS the marker (measured with a static
    /// musl probe: `/` 4128 against this field's 4096): compare `flags | St.valid`.
    flags: u32 = 0,

    /// `blocks_total · unit`, saturating (never wraps on an
    /// adversarial/corrupt report) — `df -B1`'s "1B-blocks"/"Size".
    pub fn totalBytes(u: Usage) u64 {
        return u.blocks_total *| u.unitBytes();
    }
    /// `blocks_free · unit` — includes the root-reserved margin; see the
    /// field doc comment.
    pub fn freeBytes(u: Usage) u64 {
        return u.blocks_free *| u.unitBytes();
    }
    /// `blocks_available · unit` — `df`'s "Available".
    pub fn availableBytes(u: Usage) u64 {
        return u.blocks_available *| u.unitBytes();
    }
    /// `(blocks_total − blocks_free) · unit` — `df`'s "Used" (the reserved
    /// margin is neither used nor available, which is why Used + Available
    /// can fall short of Size on ext-family filesystems).
    pub fn usedBytes(u: Usage) u64 {
        return (u.blocks_total -| u.blocks_free) *| u.unitBytes();
    }
    /// `df`'s "Use%": used / (used + available), rounded UP to a whole
    /// percent (so any use at all shows at least 1 %), null when both are
    /// zero (`df` prints `-`). Pinned to captured `df` output.
    pub fn usePercent(u: Usage) ?u8 {
        const used: u128 = u.blocks_total -| u.blocks_free;
        const denom: u128 = used + u.blocks_available;
        if (denom == 0) return null;
        return @intCast((used * 100 + denom - 1) / denom);
    }

    /// The busybox `df` rule for the same percentage: used / (used + available)
    /// rounded to the NEAREST whole percent (half up), null when both are zero.
    /// What OpenWrt/embedded `df` prints (36.37 % -> 36, where `usePercent`
    /// gives 37); see SPEC "Use-percentage rounding".
    pub fn usePercentNearest(u: Usage) ?u8 {
        const used: u128 = u.blocks_total -| u.blocks_free;
        const denom: u128 = used + u.blocks_available;
        if (denom == 0) return null;
        return @intCast((used * 100 + denom / 2) / denom);
    }

    /// `St.rdonly` is set: the filesystem cannot be written to ("is this disk
    /// read-only" is the usual monitoring question; `f_flags`, unlike the mount
    /// options text, also reflects an error-forced read-only remount).
    pub fn isReadOnly(u: Usage) bool {
        return u.flags & St.rdonly != 0;
    }

    /// The byte size of one counted block: `fragment_size`, or `block_size`
    /// when the kernel reports a 0 fragment size. POSIX defines the
    /// `statvfs` counts in `f_frsize` units; musl's `statvfs` (and glibc's)
    /// copy the counts unchanged and fill `f_frsize` with `f_bsize` only when
    /// it is 0, and GNU `df` multiplies by that — so this is the unit that
    /// agrees with `df`. (Before the counts were multiplied by
    /// `block_size`: identical wherever the two sizes agree, which is every
    /// mount the `df` differential has seen, wrong where they differ.)
    /// A non-positive size (hostile/corrupt report) is clamped to 0 rather
    /// than trusted as a negative multiplier.
    pub fn unitBytes(u: Usage) u64 {
        const unit = if (u.fragment_size != 0) u.fragment_size else u.block_size;
        return if (unit > 0) @intCast(unit) else 0;
    }
};

/// The `ST_*` bits of `f_flags` (`statfs(2)`, `statvfs(3)`), the same values on
/// every architecture. Only the documented bits are named; others pass through
/// `Usage.flags` untouched.
pub const St = struct {
    pub const rdonly: u32 = 1;
    pub const nosuid: u32 = 2;
    pub const nodev: u32 = 4;
    pub const noexec: u32 = 8;
    pub const synchronous: u32 = 16;
    pub const mandlock: u32 = 64;
    pub const noatime: u32 = 1024;
    pub const nodiratime: u32 = 2048;
    pub const relatime: u32 = 4096;
    pub const nosymfollow: u32 = 8192;
    /// `ST_VALID`: the kernel sets it in `f_flags` to say the field is filled
    /// in (kernel 2.6.36+). `Usage.flags` does not carry it: glibc's `statvfs.f_flag`
    /// does not either (measured against Python's `os.statvfs`), musl's does.
    pub const valid: u32 = 32;
};

/// The kernel's `f_flags` word without `ST_VALID`.
fn statFlags(raw: u32) u32 {
    return raw & ~St.valid;
}

pub const StatfsError = error{
    FileNotFound,
    AccessDenied,
    NotDir,
    NameTooLong,
    TooManySymlinks,
    IoError,
    /// `fstatfs` only: the descriptor is not open (`EBADF`).
    BadFileDescriptor,
    Unexpected,
    /// `path` contains an embedded NUL byte. POSIX paths cannot represent
    /// one: the syscall below takes a NUL-terminated C string, so a NUL
    /// mid-slice is where the kernel's view of the path would silently stop
    /// while the caller's did not. Checked up front and reported, rather
    /// than left to `std.posix.toPosixPath` — which only asserts this in
    /// safety-checked builds (a crash, not an error) and does nothing at all
    /// in `ReleaseFast` (a silent truncation to whatever precedes the NUL).
    /// A public function that takes caller bytes and asks the kernel about
    /// them must not have a caller-reachable panic or a truncate-and-lie
    /// path. The sibling `diskusage` module refuses this identically
    /// (`stat.StatError.InvalidPath`), where a fuzz harness found it.
    InvalidPath,
};

// ── Kernel-ABI struct families ──────────────────────────────────────────────
//
// Every family below is transcribed field-for-field from a kernel UAPI header
// (cited per family) rather than assumed from the 64-bit-native shape. The
// kernel's own `do_statfs64` rejects a caller whose `sz` argument does not
// exactly equal its own struct's `sizeof` (`EINVAL`), so a wrong layout here
// fails the live syscall loudly on the real architecture rather than reading
// back silently-misaligned values — the `comptime` size asserts below catch
// the same mistake earlier, at compile time, on every architecture the
// collection ever targets (not just the one CI happens to build on).
//
// Every field 8 bytes wide or more carries an EXPLICIT `align(8)` (or, in
// `PackedGeneric32`, `align(4)`, matching the kernel's own packing). This is
// not decoration: `family`'s comptime-pruned `switch` means only the struct
// for the CURRENT build's own architecture is ever actually used at runtime,
// but the top-level `comptime {}` size-assert blocks below are NOT similarly
// pruned — Zig evaluates every top-level `comptime` block in a file once
// that file is analyzed at all, regardless of which target is active or
// which struct that target will end up using. `@sizeOf` of an `extern
// struct` with unforced ("natural") field alignment is a function of the
// CURRENT compilation target's C ABI, and at least one target this
// collection cross-compiles to disagrees with the others in exactly the way
// that matters here: the i386 SysV ABI aligns 8-byte scalars (`long long`)
// to 4 bytes, not 8, unlike every other target here. Left unforced, cross-
// compiling this file to `x86-linux-*` alone (a 32-bit target, hit while
// verifying `MipsStatfs64`/`NaturalGeneric32`'s sizes with `zig build-obj
// -target ...` against nine architectures) would have computed a SMALLER
// `@sizeOf(MipsStatfs64)`/`@sizeOf(NaturalGeneric32)` than on every other
// target and failed their assertions — not because those structs are wrong
// for MIPS/PowerPC/etc, but because a struct meant for one architecture was
// being SIZED under a different one's alignment rules. Forcing the
// alignment explicitly makes every struct's byte layout a fixed fact about
// the kernel ABI it was transcribed from, independent of whatever target
// happens to be active when the file is analyzed — which is what a
// `comptime` assert claiming to verify "the kernel's real struct layout"
// actually needs to mean.

/// `__BITS_PER_LONG == 64` shape of `include/uapi/asm-generic/statfs.h`,
/// used natively (via the plain `statfs`/`fstatfs` syscall, no `64` suffix,
/// no `sz` argument) on every 64-bit-pointer architecture this collection
/// targets: x86_64, aarch64, riscv64, loongarch64, and the 64-bit-native ABI
/// of powerpc64/s390x/sparc64/mips64 (n64). All eleven `long`-typed fields
/// are already 64 bits wide at this word size, so nothing here can silently
/// truncate a large filesystem — this *is* the "64-bit" struct, just spelled
/// `statfs` instead of `statfs64` because the kernel never needed a wider one
/// on these targets.
const Native64 = extern struct {
    type: i64 align(8),
    bsize: i64 align(8),
    blocks: u64 align(8),
    bfree: u64 align(8),
    bavail: u64 align(8),
    files: u64 align(8),
    ffree: u64 align(8),
    fsid: Fsid,
    namelen: i64 align(8),
    frsize: i64 align(8),
    flags: i64 align(8),
    spare: [4]i64 align(8),
};
comptime {
    std.debug.assert(@sizeOf(Native64) == 120); // 11 * 8 + spare[4] * 8
}

/// MIPS's *own* `statfs64` (`arch/mips/include/uapi/asm/statfs.h`) — the
/// kernel's asm-generic header explicitly carves MIPS out ("which I'm not
/// touching with a 10' pole"), and for good reason: field order and an
/// explicit padding word both differ from every other 32-bit architecture.
/// Shared, byte-for-byte, by the o32 (`_MIPS_SIM_ABI32`) and n32
/// (`_MIPS_SIM_NABI32`) ABIs — both are 32-bit-pointer targets in Zig terms
/// (`.mips`/`.mipsel`, and `.mips64`/`.mips64el` built for the n32 ABI). n64
/// mips64 does NOT use this — it takes the `Native64` path above, since its
/// `long` is already 64 bits.
const MipsStatfs64 = extern struct {
    type: u32,
    bsize: u32,
    frsize: u32,
    _pad: u32 = 0,
    blocks: u64 align(8),
    bfree: u64 align(8),
    files: u64 align(8),
    ffree: u64 align(8),
    bavail: u64 align(8),
    fsid: Fsid,
    namelen: u32,
    flags: u32,
    spare: [5]u32,
};
comptime {
    // 4*4 (type/bsize/frsize/_pad) + 5*8 (blocks/bfree/files/ffree/bavail)
    // + 8 (fsid) + 2*4 (namelen/flags) + 5*4 (spare) = 16+40+8+8+20 = 92,
    // rounded up to the struct's own 8-byte alignment (from the u64 fields).
    std.debug.assert(@sizeOf(MipsStatfs64) == 96);
}

/// asm-generic `statfs64` (`include/uapi/asm-generic/statfs.h`) as used
/// *packed* — `packed,aligned(4)` — which is what
/// `arch/arm/include/uapi/asm/statfs.h` sets directly via
/// `ARCH_PACK_STATFS64`, citing the reason: avoid 8-byte alignment padding
/// after the two leading 32-bit words so 32-bit and 64-bit userspace agree
/// on the layout.
///
/// **x86 is different, and it matters.** `arch/x86/include/uapi/asm/
/// statfs.h` never defines `ARCH_PACK_STATFS64` — it defines only
/// `ARCH_PACK_COMPAT_STATFS64`, which packs the *separate*
/// `compat_statfs64` struct (what a 32-bit process gets calling `statfs64`
/// under an x86_64 kernel's compat syscall layer). A native i386 kernel's
/// own `statfs64` therefore falls through to the generic header's unpacked
/// default — `NaturalGeneric32` below, not this struct. What IS packed on
/// x86, `compat_statfs64`, happens to share this exact field layout (same
/// fields, same order, same 84-byte packed size) — which is why `.x86` maps
/// here rather than to `NaturalGeneric32`, but the mapping is deliberately
/// modelling the compat-layer case (32-bit process, 64-bit kernel), not a
/// native 32-bit x86 kernel. See SPEC.md's "x86 compat-layer assumption"
/// note for why that is taken as the realistic `.x86` deployment (native
/// 32-bit x86 kernels are essentially extinct) and for the `EINVAL` safety
/// net if the assumption is ever wrong for a given target.
///
/// `align(4)` on the `u64` fields below reproduces the packing — without it
/// Zig's default `extern struct` layout would insert the same trailing pad
/// `NaturalGeneric32` has, which is wrong for both ARM's native `statfs64`
/// and x86's `compat_statfs64`.
const PackedGeneric32 = extern struct {
    type: u32,
    bsize: u32,
    blocks: u64 align(4),
    bfree: u64 align(4),
    bavail: u64 align(4),
    files: u64 align(4),
    ffree: u64 align(4),
    fsid: Fsid,
    namelen: u32,
    frsize: u32,
    flags: u32,
    spare: [4]u32,
};
comptime {
    // 2*4 + 5*8 + 8 + 3*4 + 4*4 = 8+40+8+12+16 = 84, and the forced align(4)
    // means the struct's own alignment is 4, so 84 (already a multiple of 4)
    // needs no trailing pad.
    std.debug.assert(@sizeOf(PackedGeneric32) == 84);
    std.debug.assert(@alignOf(PackedGeneric32) == 4);
}

/// The same asm-generic `statfs64` layout as `PackedGeneric32`, but taken
/// *without* an `ARCH_PACK_STATFS64` override — i.e. what every 32-bit
/// architecture gets that does not ship its own `arch/*/include/uapi/asm/
/// statfs.h` (no override file exists for these in the kernel tree, so the
/// generic header's `#ifndef ARCH_PACK_STATFS64 #define ARCH_PACK_STATFS64
/// #endif` leaves it empty and natural C alignment applies): powerpc(32),
/// m68k, sparc(32), xtensa, riscv32, loongarch32, arc, csky, hexagon, or1k —
/// and, at the header level, a *native* i386 kernel's own `statfs64` too:
/// `arch/x86/include/uapi/asm/statfs.h` never defines `ARCH_PACK_STATFS64`
/// (only `ARCH_PACK_COMPAT_STATFS64`, for the different `compat_statfs64`
/// struct), so a native i386 kernel falls through to this same unpacked
/// default. `family`'s `switch` does not route `.x86` here — see
/// `PackedGeneric32`'s doc comment and SPEC.md for why the compat-layer case
/// is taken as the realistic `.x86` deployment instead.
/// The two leading `u32` fields already sum to 8 bytes, so there is no
/// *internal* padding gap either way — the only difference from
/// `PackedGeneric32` is 4 bytes of *trailing* padding, because an
/// 8-byte-aligned struct (forced by the `u64` fields) must have a size that
/// is a multiple of 8, and 84 is not.
///
/// UNVERIFIED beyond this static reading of the generic header: none of
/// these architectures has a live kernel to syscall against in this
/// collection's CI (x86_64 + arm64 only), and none has its own
/// `arch/*/include/uapi/asm/statfs.h` to double-check against either — by
/// construction, since that absence is exactly why they fall into this
/// bucket. `do_statfs64`'s `sz` check means a wrong guess here fails loudly
/// (`EINVAL`) rather than corrupting output, on whichever of these targets
/// someone eventually runs this against for real.
const NaturalGeneric32 = extern struct {
    type: u32,
    bsize: u32,
    blocks: u64 align(8),
    bfree: u64 align(8),
    bavail: u64 align(8),
    files: u64 align(8),
    ffree: u64 align(8),
    fsid: Fsid,
    namelen: u32,
    frsize: u32,
    flags: u32,
    spare: [4]u32,
};
comptime {
    std.debug.assert(@sizeOf(NaturalGeneric32) == 88); // 84 + 4 trailing pad
    std.debug.assert(@alignOf(NaturalGeneric32) == 8);
}

/// MIPS n64 (`mips64`/`mips64el` with the default ABI) `struct statfs`
/// (`arch/mips/include/uapi/asm/statfs.h`, `_MIPS_SIM == _MIPS_SIM_ABI64`; its
/// `statfs64` is documented there as "Same as struct statfs"). It is NOT the
/// asm-generic `Native64`: MIPS keeps its own field order (`f_frsize` third,
/// `f_bavail` after `f_ffree`) and five spare words, 128 bytes against 120.
/// Read into `Native64` it was a wrong-values bug and an 8-byte write past a
/// 120-byte buffer (the plain `statfs` syscall has no size argument to catch it).
const MipsNative64 = extern struct {
    type: i64 align(8),
    bsize: i64 align(8),
    frsize: i64 align(8),
    blocks: u64 align(8),
    bfree: u64 align(8),
    files: u64 align(8),
    ffree: u64 align(8),
    bavail: u64 align(8),
    fsid: Fsid,
    namelen: i64 align(8),
    flags: i64 align(8),
    spare: [5]i64 align(8),
};
comptime {
    std.debug.assert(@sizeOf(MipsNative64) == 128); // 8*8 + 8 + 2*8 + 5*8
}

/// s390x `struct statfs` (`arch/s390/include/uapi/asm/statfs.h`, 64-bit
/// branch): 32-bit `f_type`/`f_bsize`/`f_namelen`/`f_frsize`/`f_flags` beside
/// 64-bit counters, 88 bytes, not asm-generic's 120. Read into `Native64` the
/// type and block size fuse into one wrong 64-bit word and every later field is
/// shifted. The header's `statfs64` is the same layout.
const S390x = extern struct {
    type: u32,
    bsize: u32,
    blocks: u64 align(8),
    bfree: u64 align(8),
    bavail: u64 align(8),
    files: u64 align(8),
    ffree: u64 align(8),
    fsid: Fsid,
    namelen: u32,
    frsize: u32,
    flags: u32,
    spare: [5]u32,
};
comptime {
    std.debug.assert(@sizeOf(S390x) == 88); // 8 + 5*8 + 8 + 3*4 + 5*4
}

// Field offsets, written out from the kernel headers' field order and widths
// (not from the declarations above): a struct with the right SIZE but a wrong
// order is how the old mips64 / s390x reading survived. Sources: asm-generic
// statfs.h (Native64, Packed/Natural32), arch/mips and arch/s390 statfs.h.
comptime {
    const o = struct {
        fn f(comptime T: type, comptime n: []const u8) usize {
            return @offsetOf(T, n);
        }
    }.f;
    // asm-generic, 64-bit longs: type bsize blocks bfree bavail files ffree fsid namelen frsize flags spare[4]
    std.debug.assert(o(Native64, "blocks") == 16 and o(Native64, "bfree") == 24 and o(Native64, "bavail") == 32);
    std.debug.assert(o(Native64, "files") == 40 and o(Native64, "ffree") == 48 and o(Native64, "fsid") == 56);
    std.debug.assert(o(Native64, "namelen") == 64 and o(Native64, "frsize") == 72 and o(Native64, "flags") == 80);
    // MIPS n64: type bsize frsize blocks bfree files ffree bavail fsid namelen flags spare[5] (8-byte longs)
    std.debug.assert(o(MipsNative64, "frsize") == 16 and o(MipsNative64, "blocks") == 24 and o(MipsNative64, "bfree") == 32);
    std.debug.assert(o(MipsNative64, "files") == 40 and o(MipsNative64, "ffree") == 48 and o(MipsNative64, "bavail") == 56);
    std.debug.assert(o(MipsNative64, "fsid") == 64 and o(MipsNative64, "namelen") == 72 and o(MipsNative64, "flags") == 80);
    // s390x: u32 type, u32 bsize, u64 blocks bfree bavail files ffree, fsid, u32 namelen frsize flags spare[5]
    std.debug.assert(o(S390x, "blocks") == 8 and o(S390x, "bfree") == 16 and o(S390x, "bavail") == 24);
    std.debug.assert(o(S390x, "files") == 32 and o(S390x, "ffree") == 40 and o(S390x, "fsid") == 48);
    std.debug.assert(o(S390x, "namelen") == 56 and o(S390x, "frsize") == 60 and o(S390x, "flags") == 64);
    // MIPS o32/n32 statfs64: u32 type bsize frsize pad; u64 blocks bfree files ffree bavail; fsid; u32 namelen flags spare[5]
    std.debug.assert(o(MipsStatfs64, "frsize") == 8 and o(MipsStatfs64, "blocks") == 16 and o(MipsStatfs64, "bfree") == 24);
    std.debug.assert(o(MipsStatfs64, "files") == 32 and o(MipsStatfs64, "ffree") == 40 and o(MipsStatfs64, "bavail") == 48);
    std.debug.assert(o(MipsStatfs64, "fsid") == 56 and o(MipsStatfs64, "namelen") == 64 and o(MipsStatfs64, "flags") == 68);
    // asm-generic statfs64, 32-bit words: type bsize; u64 blocks bfree bavail files ffree; fsid; namelen frsize flags spare[4]
    for (.{ PackedGeneric32, NaturalGeneric32 }) |T| {
        std.debug.assert(o(T, "blocks") == 8 and o(T, "bfree") == 16 and o(T, "bavail") == 24);
        std.debug.assert(o(T, "files") == 32 and o(T, "ffree") == 40 and o(T, "fsid") == 48);
        std.debug.assert(o(T, "namelen") == 56 and o(T, "frsize") == 60 and o(T, "flags") == 64);
    }
}

const Family = enum { native64, mips64, s390x, mips32, packed32, natural32 };

/// Which struct family a target uses — a function, not an inline `switch`,
/// so a host of ANY architecture can test the mapping. `null` means no
/// layout has been verified for that target.
///
/// ⚠ `.x86` is `.packed32` (84 B, `compat_statfs64`) deliberately, and this
/// module's first audit settled the question SPEC.md left open rather than
/// leaving it an assumption: a native i386 binary on an x86_64 host reaches
/// the kernel's compat entry point, and `do_statfs64` accepted `sz = 84` and
/// answered EINVAL for 88, 96, 120, 0 and 4096. A *native* i386 kernel would
/// want the unpacked 88-byte `natural32`; native 32-bit x86 kernels are the
/// case this module does not target. See SPEC.md, "x86 compat-layer
/// assumption".
fn familyFor(arch: std.Target.Cpu.Arch, abi: std.Target.Abi) ?Family {
    return switch (arch) {
        .x86_64 => switch (abi) {
            // x32 (ILP32 pointers over the x86_64 syscall ABI) is neither
            // verified nor targeted by this collection — refuse rather than
            // guess at a struct layout nobody has checked.
            .gnux32, .muslx32 => null,
            else => .native64,
        },
        .aarch64,
        .aarch64_be,
        .riscv64,
        .loongarch64,
        .powerpc64,
        .powerpc64le,
        .sparc64,
        => .native64,
        // s390x has its own header (32-bit type/bsize words beside 64-bit counters).
        .s390x => .s390x,
        .mips64, .mips64el => switch (abi) {
            // Mirrors std.os.linux.SYS's own dispatch: n32 shares MIPS's 32-bit
            // ABI struct; n64 has MIPS's own 128-byte `statfs` (NOT asm-generic).
            .gnuabin32, .muslabin32 => .mips32,
            else => .mips64,
        },
        .mips, .mipsel => .mips32,
        .arm, .armeb, .thumb, .thumbeb => .packed32,
        // .x86 (i386): `.packed32` here is `compat_statfs64` (32-bit process
        // under an x86_64 kernel's compat syscall layer), NOT a native i386
        // kernel's own `statfs64` (which is unpacked — see NaturalGeneric32).
        // Stated explicitly because the two are different kernel structs that
        // happen to share this one's byte layout: this module assumes the
        // compat case is the realistic `.x86` deployment (native 32-bit x86
        // kernels are essentially extinct) — SPEC.md's "x86 compat-layer
        // assumption" note has the full reasoning and the EINVAL safety net.
        .x86 => .packed32,
        .powerpc,
        .powerpcle,
        .m68k,
        .sparc,
        .xtensa,
        .xtensaeb,
        .riscv32,
        .loongarch32,
        .arc,
        .arceb,
        .csky,
        .hexagon,
        .or1k,
        => .natural32,
        else => null,
    };
}

const family: Family = familyFor(builtin.cpu.arch, builtin.abi) orelse switch (builtin.cpu.arch) {
    .x86_64 => @compileError("diskfree.statfs: x32 ABI statfs64 layout not verified — not a target of this collection"),
    else => @compileError("diskfree.statfs: no statfs64 struct layout verified for this target architecture"),
};

fn toUsage(comptime T: type, raw: T) Usage {
    return switch (T) {
        Native64, MipsNative64 => .{
            .block_size = raw.bsize,
            .fragment_size = raw.frsize,
            .blocks_total = raw.blocks,
            .blocks_free = raw.bfree,
            .blocks_available = raw.bavail,
            .inodes_total = raw.files,
            .inodes_free = raw.ffree,
            .fs_type_magic = @truncate(@as(u64, @bitCast(raw.type))),
            .name_max = raw.namelen,
            .flags = statFlags(@truncate(@as(u64, @bitCast(raw.flags)))),
        },
        MipsStatfs64, PackedGeneric32, NaturalGeneric32, S390x => .{
            .block_size = raw.bsize,
            .fragment_size = raw.frsize,
            .blocks_total = raw.blocks,
            .blocks_free = raw.bfree,
            .blocks_available = raw.bavail,
            .inodes_total = raw.files,
            .inodes_free = raw.ffree,
            .fs_type_magic = raw.type,
            .name_max = raw.namelen,
            .flags = statFlags(raw.flags),
        },
        else => @compileError("unreachable statfs struct family"),
    };
}

fn mapErrno(err: std.os.linux.E) StatfsError {
    return switch (err) {
        .NOENT => error.FileNotFound,
        .ACCES, .PERM => error.AccessDenied,
        .NOTDIR => error.NotDir,
        .NAMETOOLONG => error.NameTooLong,
        .LOOP => error.TooManySymlinks,
        .IO => error.IoError,
        .BADF => error.BadFileDescriptor,
        else => error.Unexpected,
    };
}

/// `statfs(2)` on `path`. Follows symlinks (kernel default); the path must
/// name an existing file or directory anywhere on the target filesystem, not
/// necessarily its mount point.
///
/// A `path` containing an embedded NUL is refused with `error.InvalidPath`
/// before `toPosixPath` ever sees it — see that error's doc comment for why
/// `toPosixPath`'s own `assert` is not a refusal.
pub fn query(path: []const u8) StatfsError!Usage {
    // Same check `diskusage`'s `stat.lstatPath`/`scan.scanAt` make, and for
    // the same reason: an embedded NUL is where `toPosixPath` either asserts
    // (safety-checked builds) or silently truncates the path (ReleaseFast)
    // rather than erroring — see `StatfsError.InvalidPath`'s doc comment.
    if (std.mem.findScalar(u8, path, 0) != null) return error.InvalidPath;
    const path_z = std.posix.toPosixPath(path) catch return error.NameTooLong;
    return run(.{ .path = &path_z });
}

/// `fstatfs(2)` on an open file descriptor: the same `Usage` and the same
/// errors as `query`, for a file or directory the caller already holds (so no
/// path lookup, no race between resolving a name and asking about it). Any
/// descriptor the kernel accepts works; a descriptor opened `O_PATH` is
/// answered too. A descriptor that is not open is `error.BadFileDescriptor`.
pub fn fstatfs(fd: std.posix.fd_t) StatfsError!Usage {
    return run(.{ .fd = fd });
}

const Target = union(enum) {
    path: [*:0]const u8,
    fd: std.posix.fd_t,
};

/// One kernel call for either target kind: the same buffer, the same result
/// mapping, only the syscall number (and the leading argument) differs.
fn run(target: Target) StatfsError!Usage {
    const arg0: usize = switch (target) {
        .path => |p| @intFromPtr(p),
        .fd => |fd| @as(usize, @bitCast(@as(isize, fd))),
    };
    switch (family) {
        inline .native64, .mips64, .s390x => |f| {
            const T = switch (f) {
                .native64 => Native64,
                .mips64 => MipsNative64,
                else => S390x,
            };
            var raw: T = std.mem.zeroes(T);
            const rc = switch (target) {
                .path => linux.syscall2(.statfs, arg0, @intFromPtr(&raw)),
                .fd => linux.syscall2(.fstatfs, arg0, @intFromPtr(&raw)),
            };
            if (linux.errno(rc) != .SUCCESS) return mapErrno(linux.errno(rc));
            return toUsage(T, raw);
        },
        inline .mips32, .packed32, .natural32 => |f| {
            const T = switch (f) {
                .mips32 => MipsStatfs64,
                .packed32 => PackedGeneric32,
                else => NaturalGeneric32,
            };
            var raw: T = std.mem.zeroes(T);
            const rc = switch (target) {
                .path => linux.syscall3(.statfs64, arg0, @sizeOf(T), @intFromPtr(&raw)),
                .fd => linux.syscall3(.fstatfs64, arg0, @sizeOf(T), @intFromPtr(&raw)),
            };
            if (linux.errno(rc) != .SUCCESS) return mapErrno(linux.errno(rc));
            return toUsage(T, raw);
        },
    }
}

const testing = std.testing;

test "query: root filesystem gives internally consistent numbers" {
    // No machine-specific constants — `/` exists on every host this test
    // runs on, but its size/fstype does not. Assert relationships that must
    // hold for ANY real filesystem instead.
    const u = try query("/");
    try testing.expect(u.blocks_total > 0);
    try testing.expect(u.block_size > 0);
    // available <= free <= total is the invariant the task description
    // calls out explicitly: f_bavail (unprivileged) <= f_bfree (raw free)
    // <= f_blocks (total), never the reverse.
    try testing.expect(u.blocks_available <= u.blocks_free);
    try testing.expect(u.blocks_free <= u.blocks_total);
    try testing.expect(u.availableBytes() <= u.freeBytes());
    try testing.expect(u.freeBytes() <= u.totalBytes());
    // name_max is meaningless as an absolute bound across filesystems, but
    // every real one reports a positive value.
    try testing.expect(u.name_max > 0);
}

fn openDir(path: [*:0]const u8) !std.posix.fd_t {
    const rc = linux.openat(linux.AT.FDCWD, path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    return @intCast(@as(isize, @bitCast(rc)));
}

test "fstatfs: a directory fd answers exactly what query answers for the same path" {
    // procfs and sysfs have constant counters (blocks and inodes are 0), so a
    // field-by-field equality cannot flake on a free-space change between the
    // two calls, which a disk-backed directory could.
    inline for (.{ "/proc", "/sys" }) |dir| {
        const fd = try openDir(dir);
        defer _ = linux.close(fd);
        const by_fd = try fstatfs(fd);
        const by_path = try query(dir);
        try testing.expectEqualDeep(by_path, by_fd);
    }
}

test "fstatfs: /proc reports the procfs magic from statfs(2)" {
    // PROC_SUPER_MAGIC 0x9fa0, from the statfs(2) filesystem-type table, not
    // from anything this module computes.
    const fd = try openDir("/proc");
    defer _ = linux.close(fd);
    const u = try fstatfs(fd);
    try testing.expectEqual(@as(u64, 0x9fa0), u.fs_type_magic);
}

test "fstatfs: a disk-backed directory fd and query agree on the stable fields" {
    const fd = try openDir("/");
    defer _ = linux.close(fd);
    const a = try fstatfs(fd);
    const b = try query("/");
    try testing.expectEqual(b.fs_type_magic, a.fs_type_magic);
    try testing.expectEqual(b.block_size, a.block_size);
    try testing.expectEqual(b.fragment_size, a.fragment_size);
    try testing.expectEqual(b.name_max, a.name_max);
    try testing.expectEqual(b.flags, a.flags);
    try testing.expectEqual(b.blocks_total, a.blocks_total);
    try testing.expect(a.blocks_available <= a.blocks_free);
    try testing.expect(a.blocks_free <= a.blocks_total);
}

test "fstatfs: a descriptor that is not open is BadFileDescriptor" {
    try testing.expectError(error.BadFileDescriptor, fstatfs(-1));
    // A descriptor that was open and is closed again, not just an absurd number.
    const fd = try openDir("/proc");
    _ = linux.close(fd);
    try testing.expectError(error.BadFileDescriptor, fstatfs(fd));
}

test "query: missing path returns FileNotFound, not a garbage Usage" {
    try testing.expectError(error.FileNotFound, query("/this/path/does/not/exist/diskfree-test"));
}

test "query: a path with an embedded NUL is refused, not silently answered about its prefix" {
    // `std.posix.toPosixPath` only `assert`s the absence of an embedded NUL,
    // so it is a refusal in neither optimization mode: in a safety-checked
    // build it PANICS (`query` is public API — a caller passing bytes it did
    // not construct is entitled to an error, not an abort), and in
    // `ReleaseFast` the assert compiles away entirely, the copy stops at the
    // NUL, and the kernel is asked about a SHORTER path than the caller gave.
    // Measured before this guard existed: in `ReleaseFast`,
    // `query("/\x00/definitely/not/a/real/path")` returned byte-identical
    // numbers to `query("/")` — a confident answer about a different path.
    try testing.expectError(error.InvalidPath, query("/\x00/definitely/not/a/real/path"));

    // The same defect in its friendlier shape: here the prefix is itself a
    // valid path, so the truncating build does not even fail — it succeeds,
    // about "/".
    try testing.expectError(error.InvalidPath, query("/\x00"));

    // ...and the guard must not have made a NUL-free path unanswerable.
    const u = try query("/");
    try testing.expect(u.blocks_total > 0);
}

test "toUsage: every field comes from the field it names, in all four families" {
    // TEETH. The only live `statfs` test asserts relationships
    // (`available <= free <= total`, `block_size > 0`, `name_max > 0`) and a
    // field mix-up satisfies every one of them. Measured during this module's
    // first audit: `.blocks_available = raw.bfree` — the exact `f_bfree` vs
    // `f_bavail` confusion SPEC.md devotes a section to preventing, worth
    // 25 GB of difference on the dev host — left the suite GREEN, as did
    // reading `block_size` from `f_frsize` and `name_max` from `f_flags`.
    // Distinct sentinels are what make a wrong mapping visible with no live
    // filesystem in play, and they cover the three inactive families too.
    inline for (.{ Native64, MipsNative64, S390x, MipsStatfs64, PackedGeneric32, NaturalGeneric32 }) |T| {
        var raw: T = std.mem.zeroes(T);
        raw.type = 0x11;
        raw.bsize = 0x22;
        raw.blocks = 0x33;
        raw.bfree = 0x44;
        raw.bavail = 0x55;
        raw.files = 0x66;
        raw.ffree = 0x77;
        raw.namelen = 0x88;
        raw.frsize = 0x99;
        raw.flags = 0xaa;
        const u = toUsage(T, raw);
        try testing.expectEqual(@as(u32, 0x11), u.fs_type_magic);
        try testing.expectEqual(@as(i64, 0x22), u.block_size);
        try testing.expectEqual(@as(u64, 0x33), u.blocks_total);
        try testing.expectEqual(@as(u64, 0x44), u.blocks_free);
        try testing.expectEqual(@as(u64, 0x55), u.blocks_available);
        try testing.expectEqual(@as(u64, 0x66), u.inodes_total);
        try testing.expectEqual(@as(u64, 0x77), u.inodes_free);
        try testing.expectEqual(@as(i64, 0x88), u.name_max);
        try testing.expectEqual(@as(i64, 0x99), u.fragment_size);
        try testing.expectEqual(@as(u32, 0xaa & ~St.valid), u.flags); // ST_VALID (0x20) is dropped
    }
}

test "familyFor: the architecture-to-layout mapping, x86's compat choice included" {
    // The mapping is a decision, and until this module's first audit nothing
    // held it: flipping `.x86` to `.natural32` — the very question SPEC.md
    // poses and does not close — cost nothing in the gate.
    try testing.expectEqual(@as(?Family, .native64), familyFor(.x86_64, .gnu));
    try testing.expectEqual(@as(?Family, null), familyFor(.x86_64, .gnux32));
    try testing.expectEqual(@as(?Family, .packed32), familyFor(.x86, .gnu));
    try testing.expectEqual(@as(?Family, .packed32), familyFor(.arm, .musleabi));
    try testing.expectEqual(@as(?Family, .mips32), familyFor(.mipsel, .gnueabi));
    try testing.expectEqual(@as(?Family, .mips32), familyFor(.mips64, .gnuabin32));
    try testing.expectEqual(@as(?Family, .mips64), familyFor(.mips64, .gnuabi64));
    try testing.expectEqual(@as(?Family, .mips64), familyFor(.mips64el, .muslabi64));
    try testing.expectEqual(@as(?Family, .s390x), familyFor(.s390x, .gnu));
    try testing.expectEqual(@as(?Family, .native64), familyFor(.powerpc64, .gnu));
    try testing.expectEqual(@as(?Family, .native64), familyFor(.sparc64, .gnu));
    try testing.expectEqual(@as(?Family, .natural32), familyFor(.powerpc, .gnu));
    try testing.expectEqual(@as(?Family, .native64), familyFor(.aarch64, .gnu));
    try testing.expectEqual(@as(?Family, null), familyFor(.wasm32, .none));
}

test "totalBytes: saturates on a block size the multiply can actually reach" {
    // TEETH for `*|`. The test below this one names saturation but sets
    // `block_size = -1`, which `blockSizeU64` clamps to 0 BEFORE the multiply
    // — so the product is 0 whether the operator saturates or wraps, and
    // `*|` -> `*%` survived it green. A test whose subject its own inputs
    // cannot reach. These inputs reach it.
    const u = Usage{
        .block_size = 4096,
        .fragment_size = 4096,
        .blocks_total = std.math.maxInt(u64),
        .blocks_free = std.math.maxInt(u64) / 2,
        .blocks_available = std.math.maxInt(u64) / 4,
        .inodes_total = 0,
        .inodes_free = 0,
        .fs_type_magic = 0,
        .name_max = 255,
    };
    try testing.expectEqual(std.math.maxInt(u64), u.totalBytes());
    try testing.expectEqual(std.math.maxInt(u64), u.freeBytes());
    try testing.expectEqual(std.math.maxInt(u64), u.availableBytes());
}

test "totalBytes/freeBytes/availableBytes: saturate rather than wrap on a corrupt block_size" {
    const u = Usage{
        .block_size = -1, // hostile/corrupt report — never a real value
        .fragment_size = 0,
        .blocks_total = std.math.maxInt(u64),
        .blocks_free = std.math.maxInt(u64),
        .blocks_available = std.math.maxInt(u64),
        .inodes_total = 0,
        .inodes_free = 0,
        .fs_type_magic = 0,
        .name_max = 0,
    };
    try testing.expectEqual(@as(u64, 0), u.totalBytes());
    try testing.expectEqual(@as(u64, 0), u.freeBytes());
    try testing.expectEqual(@as(u64, 0), u.availableBytes());
}

test "totalBytes: normal values multiply without saturating" {
    const u = Usage{
        .block_size = 4096,
        .fragment_size = 4096,
        .blocks_total = 1000,
        .blocks_free = 500,
        .blocks_available = 400,
        .inodes_total = 100,
        .inodes_free = 50,
        .fs_type_magic = 0xEF53,
        .name_max = 255,
    };
    try testing.expectEqual(@as(u64, 4096 * 1000), u.totalBytes());
    try testing.expectEqual(@as(u64, 4096 * 500), u.freeBytes());
    try testing.expectEqual(@as(u64, 4096 * 400), u.availableBytes());
}

test "unitBytes: f_frsize is the unit, f_bsize only when f_frsize is 0" {
    // POSIX statvfs: f_blocks/f_bfree/f_bavail count f_frsize-sized units.
    // A filesystem reporting bsize 4096 (preferred I/O size) and frsize 512
    // with 100 blocks is 51200 bytes, not 409600.
    var u = Usage{
        .block_size = 4096,
        .fragment_size = 512,
        .blocks_total = 100,
        .blocks_free = 40,
        .blocks_available = 30,
        .inodes_total = 0,
        .inodes_free = 0,
        .fs_type_magic = 0,
        .name_max = 255,
    };
    try testing.expectEqual(@as(u64, 51200), u.totalBytes());
    try testing.expectEqual(@as(u64, 20480), u.freeBytes());
    try testing.expectEqual(@as(u64, 15360), u.availableBytes());
    try testing.expectEqual(@as(u64, 30720), u.usedBytes()); // (100 − 40) · 512
    u.fragment_size = 0; // the fixup case: fall back to f_bsize
    try testing.expectEqual(@as(u64, 409600), u.totalBytes());
    u.fragment_size = -1; // corrupt: clamped, not used as a multiplier
    try testing.expectEqual(@as(u64, 0), u.totalBytes());
}

test "usePercent: df's rounding up, and its '-' for an empty filesystem" {
    const base = Usage{
        .block_size = 4096,
        .fragment_size = 4096,
        .blocks_total = 0,
        .blocks_free = 0,
        .blocks_available = 0,
        .inodes_total = 0,
        .inodes_free = 0,
        .fs_type_magic = 0,
        .name_max = 255,
    };
    var u = base;
    try testing.expectEqual(@as(?u8, null), u.usePercent()); // df prints "-"
    // 1 used of 1000 available: 0.0999 % rounds UP to 1 %.
    u.blocks_total = 1001;
    u.blocks_free = 1000;
    u.blocks_available = 1000;
    try testing.expectEqual(@as(?u8, 1), u.usePercent());
    // Reserved margin is excluded from the denominator: total 100, free 10,
    // available 5 → used 90 / (90 + 5) = 94.7 % → 95 %.
    u = base;
    u.blocks_total = 100;
    u.blocks_free = 10;
    u.blocks_available = 5;
    try testing.expectEqual(@as(?u8, 95), u.usePercent());
    // Read-only image: everything used, nothing available.
    u.blocks_free = 0;
    u.blocks_available = 0;
    try testing.expectEqual(@as(?u8, 100), u.usePercent());
    // Huge counts do not overflow the percentage arithmetic.
    u.blocks_total = std.math.maxInt(u64);
    u.blocks_free = 1;
    u.blocks_available = 1;
    try testing.expectEqual(@as(?u8, 100), u.usePercent());
    // A hostile report with free > total: used saturates at 0.
    u.blocks_total = 5;
    u.blocks_free = 9;
    u.blocks_available = 9;
    try testing.expectEqual(@as(?u8, 0), u.usePercent());
    try testing.expectEqual(@as(u64, 0), u.usedBytes());
}

test "usePercentNearest: busybox rounding; the OpenWrt /boot case; bounds" {
    var u = Usage{
        .block_size = 1024,
        .fragment_size = 1024,
        .blocks_total = 10000,
        .blocks_free = 6363, // used 3637, avail 6363 -> 36.37 %
        .blocks_available = 6363,
        .inodes_total = 0,
        .inodes_free = 0,
        .fs_type_magic = 0,
        .name_max = 255,
    };
    try testing.expectEqual(@as(?u8, 36), u.usePercentNearest());
    try testing.expectEqual(@as(?u8, 37), u.usePercent());
    u.blocks_free = 6350; // 36.50 % -> half up
    u.blocks_available = 6350;
    try testing.expectEqual(@as(?u8, 37), u.usePercentNearest());
    u.blocks_total = 0;
    u.blocks_free = 0;
    u.blocks_available = 0;
    try testing.expectEqual(@as(?u8, null), u.usePercentNearest());
    u.blocks_total = std.math.maxInt(u64);
    u.blocks_free = 0;
    try testing.expectEqual(@as(?u8, 100), u.usePercentNearest());
    u.blocks_free = std.math.maxInt(u64); // nothing used, nothing available
    try testing.expectEqual(@as(?u8, null), u.usePercentNearest());
    u.blocks_available = 1;
    try testing.expectEqual(@as(?u8, 0), u.usePercentNearest());
}

test "flags: St bits, isReadOnly, and the default 0" {
    var u = Usage{
        .block_size = 4096,
        .fragment_size = 4096,
        .blocks_total = 1,
        .blocks_free = 1,
        .blocks_available = 1,
        .inodes_total = 0,
        .inodes_free = 0,
        .fs_type_magic = 0,
        .name_max = 255,
    };
    try testing.expect(!u.isReadOnly());
    u.flags = St.rdonly | St.nosuid | St.relatime;
    try testing.expect(u.isReadOnly());
    u.flags = St.nosuid | St.nodev | St.noexec;
    try testing.expect(!u.isReadOnly());
    // Values pinned to the kernel's ST_* set (statfs(2)).
    try testing.expectEqual(@as(u32, 1), St.rdonly);
    try testing.expectEqual(@as(u32, 1024), St.noatime);
    try testing.expectEqual(@as(u32, 4096), St.relatime);
    try testing.expectEqual(@as(u32, 8192), St.nosymfollow);
}

test "df golden: Usage reproduces GNU df's columns from the same statfs numbers" {
    // `tools/capture-df-golden.sh`: raw statfs numbers (`stat -f`) and what
    // GNU df 9.7 printed for the same filesystem at the same moment, on a
    // dozen real mounts — ext4 with a root reserve, vfat (no inodes),
    // squashfs (full), tmpfs, efivarfs (1-byte blocks), and three empty
    // pseudo filesystems where df prints `-`.
    const golden = @embedFile("testdata/df_golden.txt");
    var lines = std.mem.splitScalar(u8, golden, '\n');
    var rows: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0 or line[0] == '#') continue;
        var parts = std.mem.splitSequence(u8, line, "\t|\t");
        var raw = std.mem.tokenizeScalar(u8, parts.next().?, ' ');
        var dfc = std.mem.tokenizeScalar(u8, parts.next().?, ' ');
        var r: [7]u64 = undefined;
        for (&r) |*x| x.* = try std.fmt.parseInt(u64, raw.next().?, 10);
        var d: [6]u64 = undefined;
        for (&d) |*x| x.* = try std.fmt.parseInt(u64, dfc.next().?, 10);
        const pcent = dfc.next().?;
        const u = Usage{
            .block_size = @intCast(r[0]),
            .fragment_size = @intCast(r[1]),
            .blocks_total = r[2],
            .blocks_free = r[3],
            .blocks_available = r[4],
            .inodes_total = r[5],
            .inodes_free = r[6],
            .fs_type_magic = 0,
            .name_max = 255,
        };
        try testing.expectEqual(d[0], u.totalBytes());
        try testing.expectEqual(d[1], u.usedBytes());
        try testing.expectEqual(d[2], u.availableBytes());
        try testing.expectEqual(d[3], u.inodes_total);
        try testing.expectEqual(d[4], u.inodes_total - u.inodes_free);
        try testing.expectEqual(d[5], u.inodes_free);
        if (std.mem.eql(u8, pcent, "-")) {
            try testing.expectEqual(@as(?u8, null), u.usePercent());
        } else {
            const want = try std.fmt.parseInt(u8, pcent[0 .. pcent.len - 1], 10);
            try testing.expectEqual(@as(?u8, want), u.usePercent());
        }
        rows += 1;
    }
    try testing.expectEqual(@as(usize, 12), rows);
}

test "mapErrno: each documented errno has its own error, everything else is Unexpected (whole-module mutation 2026-11-19)" {
    try testing.expectEqual(error.FileNotFound, mapErrno(.NOENT));
    try testing.expectEqual(error.AccessDenied, mapErrno(.ACCES));
    try testing.expectEqual(error.AccessDenied, mapErrno(.PERM));
    try testing.expectEqual(error.NotDir, mapErrno(.NOTDIR));
    try testing.expectEqual(error.NameTooLong, mapErrno(.NAMETOOLONG));
    try testing.expectEqual(error.TooManySymlinks, mapErrno(.LOOP));
    try testing.expectEqual(error.IoError, mapErrno(.IO));
    try testing.expectEqual(error.Unexpected, mapErrno(.NOMEM));
    try testing.expectEqual(error.Unexpected, mapErrno(.FAULT));
}
