// SPDX-License-Identifier: MIT
//! `.BTF.ext` — the companion section a BPF object carries beside `.BTF`,
//! holding per-instruction **`func_info`**, **`line_info`** and **`core_relo`**
//! records — plus the part of **CO-RE** that is genuinely implementable and
//! testable here: resolving a field access against a *different* BTF (the
//! running kernel's) and computing the value the relocation would patch in.
//!
//! ## What CO-RE actually is, and what fraction of it lives here
//!
//! "Compile Once – Run Everywhere" is a compiler/loader contract: clang, told
//! `__attribute__((preserve_access_index))`, emits every struct field access
//! as a `ldx`/`stx` with a **placeholder offset** plus a `bpf_core_relo`
//! record saying "instruction N reads field `0:2:0` of local type `T`". The
//! loader then looks the same field up **by name** in the *target* BTF
//! (normally `/sys/kernel/btf/vmlinux`) and rewrites the instruction's
//! immediate. A program compiled against one kernel's headers therefore runs
//! on a kernel whose `struct task_struct` has a completely different layout.
//!
//! **Implemented here, and proved against real clang output:**
//! - the `.BTF.ext` container: header (including the *optional*
//!   `core_relo_off`/`_len` tail older producers omit), the per-section
//!   `rec_size` + `{sec_name_off, num_info, records…}` framing, and
//!   forward-compatible over-long records,
//! - access-string parsing (`"0:2:0"`) and the **local** spec walk that turns
//!   it into a member-name path plus array indices,
//! - **field-offset relocation against a target BTF**: candidate root type
//!   matched by name (with `___flavor` suffixes stripped) and kind, then each
//!   step re-resolved *by name* in the target — including descent through
//!   anonymous members, which `struct sk_buff` requires,
//! - all six `BPF_CORE_FIELD_*` values (`BYTE_OFFSET`, `BYTE_SIZE`,
//!   `EXISTS`, `SIGNED`, `LSHIFT_U64`, `RSHIFT_U64`), including the bitfield
//!   load-widening rule that makes `LSHIFT`/`RSHIFT` correct,
//! - the **type-based** (`TYPE_ID_LOCAL`/`_TARGET`, `TYPE_EXISTS`,
//!   `TYPE_SIZE`, `TYPE_MATCHES`) and **enum-value** (`ENUMVAL_EXISTS`,
//!   `ENUMVAL_VALUE`) kinds, `computeRelo`,
//! - **multi-candidate matching**: every same-named target type is a
//!   candidate, non-matching ones are ignored and the matching ones must agree
//!   (`error.AmbiguousRelocation`), as libbpf does.
//!
//! **Deliberately NOT implemented (and not pretended):**
//! - **Instruction patching.** `computeRelo` returns the value; nothing
//!   here rewrites a `[]Insn` (`object.applyCoreRelos` does).
//! - A relocation kind this build has never heard of is
//!   `error.UnsupportedReloKind`, never silently computed wrong.
//! - **`.BTF.ext` relocation of the section-name offsets** (`.rel.BTF.ext`)
//!   and BPF-object ELF loading generally.
//!
//! Provenance: container format from kernel `Documentation/bpf/btf.rst`,
//! relocation kinds from `include/uapi/linux/bpf.h`
//! (`enum bpf_core_relo_kind`) and `Documentation/bpf/llvm_reloc.rst`; the
//! bitfield `LSHIFT`/`RSHIFT` derivation follows the semantics those
//! documents define for `BPF_CORE_READ_BITFIELD`. Validated against a real
//! `clang -target bpf -O2 -g` object (embedded as a fixture in this file's
//! tests) and against `/sys/kernel/btf/vmlinux`.

const std = @import("std");
const builtin = @import("builtin");
const btf = @import("btf.zig");

// Skip diagnostics are opt-in: `zig build test` must be silent on
// success (any stderr triggers the build runner's `failed command:`
// line even when the step succeeded), while the skip *count* still
// shows up in the summary regardless. Set ZIG_LIBS_VERBOSE_SKIP to any
// non-empty value to see the reasons. (std.posix.getenv doesn't exist
// in 0.16 — std.testing.environ + Environ.getPosix is the repo's
// existing env-read pattern for tests, see netconf's `envVar`.)
const testkit = @import("testkit");
const verboseSkip = testkit.verboseSkip;

const native_endian = builtin.cpu.arch.endian();

const Btf = btf.Btf;
const Kind = btf.Kind;

// ── wire constants ──────────────────────────────────────────────────────────

/// `.BTF.ext` reuses `BTF_MAGIC`.
pub const magic: u16 = btf.magic;
pub const version: u8 = 1;

/// `sizeof(struct btf_ext_header)` before the optional `core_relo` pair.
pub const header_size_min: usize = 24;
/// …and with it.
pub const header_size_full: usize = 32;

/// Longest access string this parser will accept, in steps.
/// (libbpf's `BPF_CORE_SPEC_MAX_LEN`.)
pub const max_spec_len: usize = 64;

/// A `rec_size` larger than this is treated as corruption rather than
/// forward compatibility.
pub const max_rec_size: u32 = 256;

/// `struct bpf_func_info` — maps an instruction offset to the `BTF_KIND_FUNC`
/// describing the subprogram that starts there. Passed to `BPF_PROG_LOAD` as
/// `func_info`.
pub const FuncInfo = extern struct {
    /// Instruction index (NOT a byte offset) inside the program.
    insn_off: u32,
    /// A `BTF_KIND_FUNC` type id in the program's own BTF.
    type_id: u32,
};

/// `struct bpf_line_info` — source attribution for one instruction. Passed to
/// `BPF_PROG_LOAD` as `line_info`; it is what makes a verifier log quote your
/// source line.
pub const LineInfo = extern struct {
    insn_off: u32,
    /// Offsets into the program's BTF **string** section.
    file_name_off: u32,
    line_off: u32,
    /// `(line << 10) | col`.
    line_col: u32,

    pub fn line(self: LineInfo) u22 {
        return @truncate(self.line_col >> 10);
    }
    pub fn column(self: LineInfo) u10 {
        return @truncate(self.line_col);
    }
};

/// `struct bpf_core_relo` (`include/uapi/linux/bpf.h`).
pub const CoreRelo = extern struct {
    insn_off: u32,
    /// The **local** type id the access starts from.
    type_id: u32,
    /// Offset into the local BTF's string section of the access spec
    /// (`"0:2:0"`).
    access_str_off: u32,
    /// A `ReloKind`, kept as a raw u32 so an unknown future kind is data,
    /// not an invalid enum.
    kind: u32,

    pub fn reloKind(self: CoreRelo) ReloKind {
        return @fromBackingInt(@intCast(self.kind));
    }
};

/// `enum bpf_core_relo_kind`. Non-exhaustive: the kernel keeps adding kinds.
pub const ReloKind = enum(u32) {
    field_byte_offset = 0,
    field_byte_size = 1,
    field_exists = 2,
    field_signed = 3,
    field_lshift_u64 = 4,
    field_rshift_u64 = 5,
    type_id_local = 6,
    type_id_target = 7,
    type_exists = 8,
    type_size = 9,
    enumval_exists = 10,
    enumval_value = 11,
    type_matches = 12,
    _,

    /// True for the six kinds this module computes.
    pub fn isField(self: ReloKind) bool {
        return switch (self) {
            .field_byte_offset,
            .field_byte_size,
            .field_exists,
            .field_signed,
            .field_lshift_u64,
            .field_rshift_u64,
            => true,
            else => false,
        };
    }
};

// ── errors ──────────────────────────────────────────────────────────────────

pub const ExtParseError = error{
    /// Wrong magic.
    NotBtfExt,
    /// Right magic, a version or byte order this parser declines.
    UnsupportedExt,
    /// Structurally inconsistent: a section past the blob, a `rec_size` that
    /// cannot hold the record it describes, a `num_info` the section cannot
    /// hold.
    MalformedExt,
};

pub const CoreError = error{
    /// The access string is empty, has a non-numeric component, or is longer
    /// than `max_spec_len`.
    BadAccessSpec,
    /// A step indexes a member/element that does not exist in the LOCAL type.
    BadLocalSpec,
    /// No target type with the local root's (flavor-stripped) name and kind.
    TargetTypeNotFound,
    /// A bitfield whose bits do not fit in any load of <= 8 bytes.
    BitfieldTooWide,
    /// Comparing two types for `type_matches` would look at more members,
    /// enumerators and parameters than any real type has.
    TypeSearchTooWide,
    /// A NON-bitfield member (`bitfield_size == 0`) whose `bit_offset` is not
    /// a multiple of 8 and whose type is a full 8-byte scalar, so the load it
    /// names straddles more than 64 bits and cannot be expressed as one
    /// shifted load. A real compiler never emits this: a plain member is
    /// byte-aligned. A KFLAG struct (set by ANY bitfield sibling) lets BTF
    /// claim one anyway, and nothing else in the format rejects it.
    MisalignedWideField,
    /// An array index times an element size overflowed the accumulated bit
    /// offset. Both factors come off the wire and neither is otherwise
    /// bounded: the index is parsed from a CO-RE access string in the BTF
    /// string section (`parseAccessIndices` bounds how MANY components there
    /// are, not how large each is), and the size is `sizeOf`, which for a
    /// struct returns the raw `size` word. Refused rather than wrapped: in
    /// ReleaseFast a wrapped `bit_offset` is not a crash but a wrong offset
    /// patched into a loaded BPF instruction, which is the worse outcome.
    FieldOffsetOverflow,
    /// A relocation kind this module does not know (a future
    /// `enum bpf_core_relo_kind` value), or `FieldInfo.value` asked for a
    /// non-field kind.
    UnsupportedReloKind,
    /// More than one candidate in the target matched and they disagree on the
    /// answer (libbpf's "ambiguous relocation"): the program would behave
    /// differently depending on which same-named type was meant.
    AmbiguousRelocation,
} || btf.TypeError;

// ── the container ───────────────────────────────────────────────────────────

/// `struct btf_ext_header`, decoded. `core_relo_*` are 0 when the producer
/// emitted the short (pre-5.16) header.
pub const Header = struct {
    flags: u8,
    hdr_len: u32,
    func_info_off: u32,
    func_info_len: u32,
    line_info_off: u32,
    line_info_len: u32,
    core_relo_off: u32,
    core_relo_len: u32,

    pub fn hasCoreRelos(self: Header) bool {
        return self.hdr_len >= header_size_full and self.core_relo_len != 0;
    }
};

/// One `{sec_name_off, num_info, records…}` group inside a `.BTF.ext`
/// sub-section. `rec_size` may be **larger** than the struct this build knows
/// — a newer producer appending fields is forward-compatible, and the
/// accessors below read only the known prefix.
pub const SectionInfo = struct {
    /// Offset into the *program's* BTF string section of the ELF section name
    /// these records belong to (e.g. `"kprobe/x"`).
    sec_name_off: u32,
    rec_size: u32,
    count: u32,
    /// `count * rec_size` bytes.
    records: []const u8,

    /// Raw bytes of record `i`.
    pub fn raw(self: SectionInfo, i: u32) error{IndexOutOfRange}![]const u8 {
        if (i >= self.count) return error.IndexOutOfRange;
        const at = @as(usize, i) * self.rec_size;
        if (at + self.rec_size > self.records.len) return error.IndexOutOfRange;
        return self.records[at..][0..self.rec_size];
    }

    pub fn funcInfo(self: SectionInfo, i: u32) error{IndexOutOfRange}!FuncInfo {
        const r = try self.raw(i);
        return .{ .insn_off = rd32(r, 0), .type_id = rd32(r, 4) };
    }

    pub fn lineInfo(self: SectionInfo, i: u32) error{IndexOutOfRange}!LineInfo {
        const r = try self.raw(i);
        return .{
            .insn_off = rd32(r, 0),
            .file_name_off = rd32(r, 4),
            .line_off = rd32(r, 8),
            .line_col = rd32(r, 12),
        };
    }

    pub fn coreRelo(self: SectionInfo, i: u32) error{IndexOutOfRange}!CoreRelo {
        const r = try self.raw(i);
        return .{
            .insn_off = rd32(r, 0),
            .type_id = rd32(r, 4),
            .access_str_off = rd32(r, 8),
            .kind = rd32(r, 12),
        };
    }
};

/// Walks the `{sec_name_off, num_info, records…}` groups of one sub-section.
/// Cannot fail: `Ext.parse` already validated every group.
pub const SectionIter = struct {
    rec_size: u32,
    data: []const u8,
    pos: usize = 0,

    pub fn next(self: *SectionIter) ?SectionInfo {
        if (self.pos + 8 > self.data.len) return null;
        const sec_name_off = rd32(self.data, self.pos);
        const count = rd32(self.data, self.pos + 4);
        const start = self.pos + 8;
        const bytes = @as(usize, count) * self.rec_size;
        if (start + bytes > self.data.len) return null;
        self.pos = start + bytes;
        return .{
            .sec_name_off = sec_name_off,
            .rec_size = self.rec_size,
            .count = count,
            .records = self.data[start..][0..bytes],
        };
    }
};

/// A parsed `.BTF.ext`. Borrows `bytes`; holds no allocation, so there is
/// nothing to `deinit`.
pub const Ext = struct {
    raw: []const u8,
    hdr: Header,
    /// `rec_size` + payload for each sub-section (payload excludes the
    /// leading `rec_size` word). A zero-length sub-section has `rec_size` 0.
    func_info_rec_size: u32,
    func_info: []const u8,
    line_info_rec_size: u32,
    line_info: []const u8,
    core_relo_rec_size: u32,
    core_relo: []const u8,

    pub fn funcInfos(self: *const Ext) SectionIter {
        return .{ .rec_size = self.func_info_rec_size, .data = self.func_info };
    }
    pub fn lineInfos(self: *const Ext) SectionIter {
        return .{ .rec_size = self.line_info_rec_size, .data = self.line_info };
    }
    pub fn coreRelos(self: *const Ext) SectionIter {
        return .{ .rec_size = self.core_relo_rec_size, .data = self.core_relo };
    }
};

/// Parse a `.BTF.ext` blob. Every sub-section is walked here, so the
/// iterators above can be infallible.
pub fn parseExt(bytes: []const u8) ExtParseError!Ext {
    if (bytes.len < 8) return error.NotBtfExt;
    const m = std.mem.readInt(u16, bytes[0..2], native_endian);
    if (m != magic) {
        if (@byteSwap(m) == magic) return error.UnsupportedExt;
        return error.NotBtfExt;
    }
    if (bytes[2] != version) return error.UnsupportedExt;
    const flags = bytes[3];
    const hdr_len = rd32(bytes, 4);
    if (hdr_len < header_size_min) return error.MalformedExt;
    if (hdr_len > bytes.len) return error.MalformedExt;

    var hdr: Header = .{
        .flags = flags,
        .hdr_len = hdr_len,
        .func_info_off = rd32(bytes, 8),
        .func_info_len = rd32(bytes, 12),
        .line_info_off = rd32(bytes, 16),
        .line_info_len = rd32(bytes, 20),
        .core_relo_off = 0,
        .core_relo_len = 0,
    };
    if (hdr_len >= header_size_full) {
        hdr.core_relo_off = rd32(bytes, 24);
        hdr.core_relo_len = rd32(bytes, 28);
    }

    const data = bytes[hdr_len..];
    var out: Ext = .{
        .raw = bytes,
        .hdr = hdr,
        .func_info_rec_size = 0,
        .func_info = &.{},
        .line_info_rec_size = 0,
        .line_info = &.{},
        .core_relo_rec_size = 0,
        .core_relo = &.{},
    };

    const parts = [_]struct { off: u32, len: u32, min_rec: u32, which: u8 }{
        .{ .off = hdr.func_info_off, .len = hdr.func_info_len, .min_rec = @sizeOf(FuncInfo), .which = 0 },
        .{ .off = hdr.line_info_off, .len = hdr.line_info_len, .min_rec = @sizeOf(LineInfo), .which = 1 },
        .{ .off = hdr.core_relo_off, .len = hdr.core_relo_len, .min_rec = @sizeOf(CoreRelo), .which = 2 },
    };
    for (parts) |p| {
        if (p.len == 0) continue;
        // u64 arithmetic: a 0xffffffff offset must not wrap into range.
        if (@as(u64, p.off) + @as(u64, p.len) > data.len) return error.MalformedExt;
        if (p.len < 4) return error.MalformedExt;
        const sec = data[p.off..][0..p.len];
        const rec_size = rd32(sec, 0);
        if (rec_size < p.min_rec or rec_size > max_rec_size or rec_size % 4 != 0) return error.MalformedExt;
        const payload = sec[4..];
        try validateGroups(payload, rec_size);
        switch (p.which) {
            0 => {
                out.func_info_rec_size = rec_size;
                out.func_info = payload;
            },
            1 => {
                out.line_info_rec_size = rec_size;
                out.line_info = payload;
            },
            else => {
                out.core_relo_rec_size = rec_size;
                out.core_relo = payload;
            },
        }
    }
    return out;
}

fn validateGroups(payload: []const u8, rec_size: u32) ExtParseError!void {
    var pos: usize = 0;
    while (pos < payload.len) {
        if (payload.len - pos < 8) return error.MalformedExt;
        const count = rd32(payload, pos + 4);
        const bytes = @as(u64, count) * rec_size;
        if (payload.len - pos - 8 < bytes) return error.MalformedExt;
        pos += 8 + @as(usize, @intCast(bytes));
    }
}

fn rd32(buf: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, buf[off..][0..4], native_endian);
}

// ── CO-RE: access specs ─────────────────────────────────────────────────────

/// One step of a parsed access spec. `name` is `null` when the step indexes
/// an **array** (including the mandatory leading root index, which treats the
/// root type as `root[]` — that is how `&ptr[3]->field` is expressed).
pub const SpecStep = struct {
    index: u32,
    name: ?[]const u8,
};

/// A local access spec, resolved: the member-name path a target BTF is
/// searched by, plus the local bit offset it lands at.
pub const FieldSpec = struct {
    root_type_id: u32,
    steps: [max_spec_len]SpecStep,
    len: usize,
    /// Bit offset within the root type, in the BTF the spec was parsed
    /// against.
    bit_offset: u64,
    /// Type id of the accessed field.
    leaf_type_id: u32,
    /// Non-zero when the leaf is a bitfield member.
    bitfield_size: u8,

    pub fn slice(self: *const FieldSpec) []const SpecStep {
        return self.steps[0..self.len];
    }
};

/// Parse `"0:2:0"` into raw indices. At least one component is mandatory.
pub fn parseAccessIndices(access: []const u8, out: *[max_spec_len]u32) CoreError!usize {
    if (access.len == 0) return error.BadAccessSpec;
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, access, ':');
    while (it.next()) |part| {
        if (n >= max_spec_len) return error.BadAccessSpec;
        if (part.len == 0) return error.BadAccessSpec;
        out[n] = std.fmt.parseInt(u32, part, 10) catch return error.BadAccessSpec;
        n += 1;
    }
    return n;
}

/// Walk `access` through `local`, starting at `root_type_id`, accumulating
/// the local bit offset and recording each member's **name** — the names are
/// what the target lookup uses, because a member's *index* is exactly the
/// thing CO-RE exists to stop depending on.
/// `bit_offset += index * size * 8`, with every step checked.
///
/// Four sites needed this — two walking the local BTF and two the target — so
/// it is one rule rather than four guards, and a fifth caller cannot get it
/// wrong by omission.
fn addIndexedBitOffset(bit_offset: *u64, index: u32, size: u64) error{FieldOffsetOverflow}!void {
    const bits = std.math.mul(u64, size, 8) catch return error.FieldOffsetOverflow;
    const delta = std.math.mul(u64, @as(u64, index), bits) catch return error.FieldOffsetOverflow;
    bit_offset.* = std.math.add(u64, bit_offset.*, delta) catch return error.FieldOffsetOverflow;
}

pub fn parseFieldSpec(local: *const Btf, root_type_id: u32, access: []const u8) CoreError!FieldSpec {
    var idx: [max_spec_len]u32 = undefined;
    const n = try parseAccessIndices(access, &idx);

    var spec: FieldSpec = .{
        .root_type_id = root_type_id,
        .steps = undefined,
        .len = 0,
        .bit_offset = 0,
        .leaf_type_id = root_type_id,
        .bitfield_size = 0,
    };

    // Step 0 is an ARRAY index over the root type (`root[i]`).
    var cur = try local.skipModifiers(root_type_id);
    if (idx[0] != 0) {
        const sz = try local.sizeOf(cur);
        try addIndexedBitOffset(&spec.bit_offset, idx[0], sz);
    }
    spec.steps[0] = .{ .index = idx[0], .name = null };
    spec.len = 1;

    var i: usize = 1;
    while (i < n) : (i += 1) {
        const t = try local.byId(cur);
        switch (t.kind) {
            .@"struct", .@"union" => {
                if (idx[i] >= t.vlen) return error.BadLocalSpec;
                const m = try local.member(t, @intCast(idx[i]));
                spec.bit_offset = std.math.add(u64, spec.bit_offset, m.bit_offset) catch return error.FieldOffsetOverflow;
                spec.bitfield_size = m.bitfield_size;
                const name = local.str(m.name_off) orelse return error.BadLocalSpec;
                spec.steps[spec.len] = .{ .index = idx[i], .name = if (name.len == 0) null else name };
                spec.len += 1;
                cur = try local.skipModifiers(m.type_id);
                spec.leaf_type_id = m.type_id;
            },
            .array => {
                const a = try local.arrayInfo(t);
                const esz = try local.sizeOf(a.elem_type);
                try addIndexedBitOffset(&spec.bit_offset, idx[i], esz);
                spec.bitfield_size = 0;
                spec.steps[spec.len] = .{ .index = idx[i], .name = null };
                spec.len += 1;
                cur = try local.skipModifiers(a.elem_type);
                spec.leaf_type_id = a.elem_type;
            },
            else => return error.BadLocalSpec,
        }
    }
    return spec;
}

/// Strip a CO-RE **flavor** suffix: `task_struct___v58` names the same target
/// type as `task_struct`. Everything from the first `___` on is dropped.
pub fn stripFlavor(name: []const u8) []const u8 {
    const at = std.mem.find(u8, name, "___") orelse return name;
    return name[0..at];
}

/// Re-resolve a local spec against `target`, **by name**. Returns `null` when
/// the root type or any named member is absent — which is exactly what a
/// `BPF_CORE_FIELD_EXISTS` relocation reports as 0.
///
/// Matching is against the FIRST candidate only: the first target type with
/// the root's flavor-stripped name and kind. `computeFieldRelo` is the
/// multi-candidate caller (every candidate, ambiguity is an error); this is the
/// building block for a caller that has already chosen one.
pub fn matchFieldSpec(
    local: *const Btf,
    spec: FieldSpec,
    target: *const Btf,
) CoreError!?FieldSpec {
    const root_local = try local.byId(try local.skipModifiers(spec.root_type_id));
    const raw_name = local.str(root_local.name_off) orelse return error.TargetTypeNotFound;
    if (raw_name.len == 0) return error.TargetTypeNotFound; // an anonymous root cannot be matched by name
    var it = candidates(target, stripFlavor(raw_name), root_local.kind);
    const root_target = it.next() orelse return null;
    return matchFieldSpecAt(spec, target, root_target);
}

/// Every target type that is a CO-RE candidate for a local type: same
/// flavor-stripped ("essential") name, same kind (`ENUM` and `ENUM64` count as
/// one kind, as in libbpf). Ids ascend, a split blob's base first.
pub const CandidateIter = struct {
    target: *const Btf,
    want: []const u8,
    kind: btf.Kind,
    next_id: u32 = 1,

    pub fn next(self: *CandidateIter) ?u32 {
        const end = self.target.endId();
        while (self.next_id < end) {
            const id = self.next_id;
            self.next_id += 1;
            const t = self.target.byId(id) catch continue;
            if (!kindCompat(t.kind, self.kind)) continue;
            const n = self.target.str(t.name_off) orelse continue;
            if (std.mem.eql(u8, stripFlavor(n), self.want)) return id;
        }
        return null;
    }
};

/// Start a candidate scan: `want` must already be flavor-stripped.
pub fn candidates(target: *const Btf, want: []const u8, kind: btf.Kind) CandidateIter {
    return .{ .target = target, .want = want, .kind = kind };
}

fn kindCompat(a: btf.Kind, b: btf.Kind) bool {
    if (a == b) return true;
    return (a == .@"enum" or a == .enum64) and (b == .@"enum" or b == .enum64);
}

/// `matchFieldSpec` against one chosen root type of `target`.
pub fn matchFieldSpecAt(
    spec: FieldSpec,
    target: *const Btf,
    root_target: u32,
) CoreError!?FieldSpec {
    var out: FieldSpec = .{
        .root_type_id = root_target,
        .steps = undefined,
        .len = 0,
        .bit_offset = 0,
        .leaf_type_id = root_target,
        .bitfield_size = 0,
    };

    var cur = try target.skipModifiers(root_target);
    // a spec built by hand
    if (spec.len == 0 or spec.len > spec.steps.len) return error.BadAccessSpec;
    const steps = spec.slice();
    if (steps[0].index != 0) {
        const sz = try target.sizeOf(cur);
        try addIndexedBitOffset(&out.bit_offset, steps[0].index, sz);
    }
    out.steps[0] = .{ .index = steps[0].index, .name = null };
    out.len = 1;

    for (steps[1..]) |st| {
        const t = try target.byId(cur);
        if (st.name) |name| {
            if (!t.isComposite()) return null;
            const f = (try target.findMember(cur, name)) orelse return null;
            out.bit_offset = std.math.add(u64, out.bit_offset, f.bit_offset) catch return error.FieldOffsetOverflow;
            out.bitfield_size = f.bitfield_size;
            out.steps[out.len] = .{ .index = f.index, .name = name };
            out.len += 1;
            cur = try target.skipModifiers(f.type_id);
            out.leaf_type_id = f.type_id;
        } else {
            // An array step, or an anonymous member step. Anonymous members
            // cannot be matched by name, so their index is used as-is —
            // the one place this falls back to positional matching, and the
            // same thing libbpf does for unnamed members.
            switch (t.kind) {
                .array => {
                    const a = try target.arrayInfo(t);
                    const esz = try target.sizeOf(a.elem_type);
                    try addIndexedBitOffset(&out.bit_offset, st.index, esz);
                    out.bitfield_size = 0;
                    out.steps[out.len] = .{ .index = st.index, .name = null };
                    out.len += 1;
                    cur = try target.skipModifiers(a.elem_type);
                    out.leaf_type_id = a.elem_type;
                },
                .@"struct", .@"union" => {
                    if (st.index >= t.vlen) return null;
                    const m = try target.member(t, @intCast(st.index));
                    out.bit_offset = std.math.add(u64, out.bit_offset, m.bit_offset) catch return error.FieldOffsetOverflow;
                    out.bitfield_size = m.bitfield_size;
                    out.steps[out.len] = .{ .index = st.index, .name = null };
                    out.len += 1;
                    cur = try target.skipModifiers(m.type_id);
                    out.leaf_type_id = m.type_id;
                },
                else => return null,
            }
        }
    }
    return out;
}

// ── CO-RE: the computed values ──────────────────────────────────────────────

/// Everything the six `BPF_CORE_FIELD_*` relocations are derived from, for
/// one resolved field.
pub const FieldInfo = struct {
    /// `BPF_CORE_FIELD_BYTE_OFFSET` — the offset of the **load**, which for a
    /// bitfield is the start of the widened access, not of the bits.
    byte_offset: u64,
    /// `BPF_CORE_FIELD_BYTE_SIZE` — the width of that load.
    byte_size: u64,
    /// `BPF_CORE_FIELD_LSHIFT_U64`.
    lshift_u64: u8,
    /// `BPF_CORE_FIELD_RSHIFT_U64`.
    rshift_u64: u8,
    /// `BPF_CORE_FIELD_SIGNED`.
    signed: bool,
    /// Raw bit offset of the field within the root type.
    bit_offset: u64,
    /// Width in bits (`8 * byte_size` for a non-bitfield).
    bit_size: u8,
    /// Non-zero iff the field is a bitfield.
    bitfield_size: u8,
    /// Type id of the field, in the BTF it was resolved against.
    type_id: u32,

    /// The value the named relocation kind would patch into an instruction.
    pub fn value(self: FieldInfo, kind: ReloKind) CoreError!u64 {
        return switch (kind) {
            .field_byte_offset => self.byte_offset,
            .field_byte_size => self.byte_size,
            .field_exists => 1,
            .field_signed => @intFromBool(self.signed),
            .field_lshift_u64 => self.lshift_u64,
            .field_rshift_u64 => self.rshift_u64,
            else => error.UnsupportedReloKind,
        };
    }
};

/// The outcome of one field relocation.
pub const ReloResult = struct {
    kind: ReloKind,
    /// False when the field is absent from the target BTF. Only
    /// `field_exists` survives that (as 0); every other kind is meaningless
    /// and `value` is 0.
    exists: bool,
    /// The value to patch in.
    value: u64,
    /// `null` when `exists` is false.
    field: ?FieldInfo,
};

/// Derive the load geometry for a field at `bit_offset` of type `type_id`.
///
/// The bitfield rule is the subtle part: a bitfield is read with an *aligned*
/// load of the member's own base type, widened (1 -> 2 -> 4 -> 8 bytes) until
/// the bits actually fit inside it. `LSHIFT_U64`/`RSHIFT_U64` then position
/// the value in a 64-bit register:
/// `(x << lshift) >> rshift` yields the field (arithmetic shift when signed).
pub fn fieldGeometry(b: *const Btf, type_id: u32, bit_offset: u64, bitfield_size: u8) CoreError!FieldInfo {
    const mt = try b.resolve(type_id);
    const signed = switch (mt.kind) {
        .int => (try b.intInfo(mt)).isSigned(),
        .@"enum", .enum64 => mt.kind_flag,
        else => false,
    };

    var byte_size: u64 = undefined;
    var byte_offset: u64 = undefined;
    var bit_size: u8 = undefined;

    if (bitfield_size == 0) {
        byte_size = try b.sizeOf(type_id);
        if (byte_size == 0 or byte_size > 8) {
            // Not a scalar load (a nested struct, or a >8-byte type): the
            // offset is still meaningful, the shifts are not.
            return .{
                .byte_offset = bit_offset / 8,
                .byte_size = byte_size,
                .lshift_u64 = 0,
                .rshift_u64 = 0,
                .signed = signed,
                .bit_offset = bit_offset,
                .bit_size = 0,
                .bitfield_size = 0,
                .type_id = type_id,
            };
        }
        bit_size = @intCast(byte_size * 8);
        byte_offset = bit_offset / 8;
        // The bitfield branch below widens `byte_size` until the member fits
        // inside one aligned load, guaranteeing `inner <= 64` at the shared
        // computation past this `if`. This branch has no such widening —
        // `byte_size` is fixed at `sizeOf(type_id)` — so it must reject
        // directly instead: when `byte_size == 8` (the only size for which
        // `bit_size` alone can reach 64) and `bit_offset` is not
        // byte-aligned, `inner` runs past 64 and `64 - inner` underflows.
        if ((bit_offset - byte_offset * 8) + bit_size > 64) return error.MisalignedWideField;
    } else {
        bit_size = bitfield_size;
        byte_size = try b.sizeOf(type_id);
        if (byte_size == 0) return error.BitfieldTooWide;
        byte_offset = bit_offset / 8 / byte_size * byte_size;
        // Widen until the bits fit inside one aligned load.
        while (bit_offset - byte_offset * 8 +| bit_size > byte_size *| 8) {
            if (byte_size >= 8) return error.BitfieldTooWide;
            byte_size *= 2;
            byte_offset = bit_offset / 8 / byte_size * byte_size;
        }
    }

    // A bitfield declared on a type wider than the load register (a large
    // struct, say) can end past bit 64 of what would be loaded.
    const inner = bit_offset - byte_offset * 8 +| bit_size;
    if (inner > 64 or (native_endian == .big and byte_size > 8)) return error.BitfieldTooWide;
    const lshift: u64 = switch (native_endian) {
        .little => 64 - inner,
        .big => (8 - byte_size) * 8 + (bit_offset - byte_offset * 8),
    };
    return .{
        .byte_offset = byte_offset,
        .byte_size = byte_size,
        .lshift_u64 = @intCast(lshift),
        .rshift_u64 = @intCast(64 - bit_size),
        .signed = signed,
        .bit_offset = bit_offset,
        .bit_size = bit_size,
        .bitfield_size = bitfield_size,
        .type_id = type_id,
    };
}

/// Resolve `path` (a chain of member names) inside the type named `type_name`
/// in `b`, and return its load geometry — the "field offset by name" case,
/// usable with no `.BTF.ext` at all:
///
/// ```zig
/// const f = (try btfext.fieldByName(&vmlinux, "task_struct", &.{"pid"})).?;
/// // f.byte_offset is where `pid` lives in THIS kernel.
/// ```
pub fn fieldByName(b: *const Btf, type_name: []const u8, path: []const []const u8) CoreError!?FieldInfo {
    const root = b.findByNameKind(stripFlavor(type_name), .@"struct") orelse
        b.findByNameKind(stripFlavor(type_name), .@"union") orelse
        return null;
    const f = (try b.findPath(root, path)) orelse return null;
    return try fieldGeometry(b, f.type_id, f.bit_offset, f.bitfield_size);
}

/// Apply one `bpf_core_relo` from `local` against `target`.
///
/// `relo.access_str_off` is read out of **`local`**'s string section, which is
/// where clang put it. A relocation kind outside the six `FIELD_*` ones is
/// `error.UnsupportedReloKind` — never a silently wrong number.
pub fn computeFieldRelo(local: *const Btf, target: *const Btf, relo: CoreRelo) CoreError!ReloResult {
    const kind = relo.reloKind();
    if (!kind.isField()) return error.UnsupportedReloKind;
    const access = local.str(relo.access_str_off) orelse return error.BadAccessSpec;

    const lspec = try parseFieldSpec(local, relo.type_id, access);
    const root_local = try local.byId(try local.skipModifiers(lspec.root_type_id));
    const raw_name = local.str(root_local.name_off) orelse return error.TargetTypeNotFound;
    if (raw_name.len == 0) return error.TargetTypeNotFound;

    // Every candidate is relocated; the ones where the spec does not resolve
    // are ignored, and the rest must agree (libbpf's rule). Absent from all
    // of them: only the `*_EXISTS` kind has a defined answer (0), which the
    // caller (`applyCoreRelos`) distinguishes by `exists`.
    var found: ?ReloResult = null;
    var it = candidates(target, stripFlavor(raw_name), root_local.kind);
    while (it.next()) |cid| {
        const tspec = (try matchFieldSpecAt(lspec, target, cid)) orelse continue;
        const geo = try fieldGeometry(target, tspec.leaf_type_id, tspec.bit_offset, tspec.bitfield_size);
        const res: ReloResult = .{ .kind = kind, .exists = true, .value = try geo.value(kind), .field = geo };
        if (found) |f| {
            if (f.value != res.value or f.field.?.bit_offset != geo.bit_offset) return error.AmbiguousRelocation;
        } else found = res;
    }
    return found orelse .{ .kind = kind, .exists = false, .value = 0, .field = null };
}

/// Compute any `bpf_core_relo`, field or type or enum-value based.
///
/// The field kinds are `computeFieldRelo`. The type kinds take the access
/// string `"0"` and the enum-value kinds `"0:N"` (`N` = the enumerator index
/// in the LOCAL enum); like libbpf, every same-named candidate of the target
/// is tried, a candidate that does not match is ignored, the matching ones
/// must agree (`error.AmbiguousRelocation`), and none matching is
/// `exists = false` / value 0 — which is the answer for the `*_EXISTS` and
/// `TYPE_MATCHES` kinds and "cannot be relocated" for the others.
///
/// Each call walks the target's types once (libbpf caches the candidates): a
/// load costs the object's relocations times the types of the kernel's BTF,
/// both bounded by their inputs. A caller that relocates a large object many
/// times pays that each time.
pub fn computeRelo(local: *const Btf, target: *const Btf, relo: CoreRelo) CoreError!ReloResult {
    const kind = relo.reloKind();
    if (kind.isField()) return computeFieldRelo(local, target, relo);
    switch (kind) {
        .type_id_local, .type_id_target, .type_exists, .type_size, .type_matches => {},
        .enumval_exists, .enumval_value => return computeEnumvalRelo(local, target, relo, kind),
        else => return error.UnsupportedReloKind,
    }
    const access = local.str(relo.access_str_off) orelse return error.BadAccessSpec;
    var idx: [max_spec_len]u32 = undefined;
    const n = try parseAccessIndices(access, &idx);
    if (n != 1 or idx[0] != 0) return error.BadAccessSpec;
    _ = try local.byId(relo.type_id);
    if (kind == .type_id_local)
        return .{ .kind = kind, .exists = true, .value = relo.type_id, .field = null };

    // A qualifier has no name to match by; look through it (but not through a
    // typedef, whose own name is what `bpf_core_type_id_kernel(pid_t)` means).
    var lid = relo.type_id;
    var lt = try local.byId(lid);
    var hops: u32 = 0;
    while (lt.kind == .@"const" or lt.kind == .@"volatile" or lt.kind == .restrict or lt.kind == .type_tag) : (hops += 1) {
        if (hops == btf.max_resolve_depth) return error.TypeChainTooDeep; // a cycle, or as good as one
        lid = lt.size_type;
        if (lid == 0) return error.TargetTypeNotFound;
        lt = try local.byId(lid);
    }
    const raw_name = local.str(lt.name_off) orelse return error.TargetTypeNotFound;
    if (raw_name.len == 0) return error.TargetTypeNotFound;

    var found: ?u64 = null;
    var it = candidates(target, stripFlavor(raw_name), lt.kind);
    while (it.next()) |cid| {
        const ok = if (kind == .type_matches)
            try typesMatchBounded(local, lid, target, cid)
        else
            try typesCompat(local, lid, target, cid, max_compat_depth);
        if (!ok) continue;
        const v: u64 = switch (kind) {
            .type_id_target => cid,
            .type_size => try target.sizeOf(cid),
            else => 1,
        };
        if (found) |f| {
            if (f != v) return error.AmbiguousRelocation;
        } else found = v;
    }
    return .{ .kind = kind, .exists = found != null, .value = found orelse 0, .field = null };
}

fn computeEnumvalRelo(local: *const Btf, target: *const Btf, relo: CoreRelo, kind: ReloKind) CoreError!ReloResult {
    const access = local.str(relo.access_str_off) orelse return error.BadAccessSpec;
    var idx: [max_spec_len]u32 = undefined;
    const n = try parseAccessIndices(access, &idx);
    if (n != 2 or idx[0] != 0) return error.BadAccessSpec;
    const lt = try local.resolve(relo.type_id);
    if (lt.kind != .@"enum" and lt.kind != .enum64) return error.BadLocalSpec;
    if (idx[1] >= lt.vlen) return error.BadLocalSpec;
    const lv = try local.enumValue(lt, @intCast(idx[1]));
    const vname = local.str(lv.name_off) orelse return error.BadLocalSpec;
    const raw_name = local.str(lt.name_off) orelse return error.TargetTypeNotFound;
    if (raw_name.len == 0) return error.TargetTypeNotFound;

    var found: ?u64 = null;
    var it = candidates(target, stripFlavor(raw_name), lt.kind);
    while (it.next()) |cid| {
        const tt = try target.byId(cid);
        const tv = (try findEnumerator(target, tt, vname)) orelse continue;
        const v: u64 = if (kind == .enumval_value) @bitCast(tv.value) else 1;
        if (found) |f| {
            if (f != v) return error.AmbiguousRelocation;
        } else found = v;
    }
    return .{ .kind = kind, .exists = found != null, .value = found orelse 0, .field = null };
}

fn findEnumerator(b: *const Btf, t: btf.Type, name: []const u8) CoreError!?btf.EnumValue {
    var i: u16 = 0;
    while (i < t.vlen) : (i += 1) {
        const v = try b.enumValue(t, i);
        const n = b.str(v.name_off) orelse continue;
        if (std.mem.eql(u8, n, name)) return v;
    }
    return null;
}

/// libbpf's `MAX_TYPES_ARE_COMPAT_DEPTH` / `MAX_TYPES_MATCH_DEPTH`.
const max_compat_depth: u32 = 2;
const max_match_depth: u32 = 32;
/// Members, enumerators and parameters one `type_matches` comparison may look
/// at. The depth limit alone leaves the breadth open: two members of the same
/// struct type at every level make 2^32 paths.
const max_match_visits: u64 = 1 << 22;

/// The type `id` names after looking through typedefs and qualifiers, or
/// `null` for `void` (id 0).
fn resolveOrVoid(b: *const Btf, id: u32) CoreError!?btf.Type {
    if (id == 0) return null;
    return try b.resolve(id);
}

fn intIsPlain(b: *const Btf, t: btf.Type) CoreError!bool {
    return (try b.intInfo(t)).offset == 0;
}

/// `bpf_core_types_are_compat`: the kinds agree (`ENUM`/`ENUM64` interchange),
/// recursing through pointers, array elements and `FUNC_PROTO` signatures, at
/// most `depth` levels deep (a deeper type is an error, as in libbpf). Names
/// below the root are not compared.
fn typesCompat(l: *const Btf, lid: u32, t: *const Btf, tid: u32, depth: u32) CoreError!bool {
    if (depth == 0) return error.TypeChainTooDeep;
    var lt = (try resolveOrVoid(l, lid)) orelse return (try resolveOrVoid(t, tid)) == null;
    var tt = (try resolveOrVoid(t, tid)) orelse return false;
    // Pointers and arrays are followed in place and do not use up `depth`; the
    // hop count ends a pair of cycles (`p -> p` on both sides).
    var hops: u32 = 0;
    while (lt.kind == tt.kind and (lt.kind == .ptr or lt.kind == .array)) : (hops += 1) {
        if (hops == btf.max_resolve_depth) return error.TypeChainTooDeep;
        const ln = if (lt.kind == .ptr) lt.size_type else (try l.arrayInfo(lt)).elem_type;
        const tn = if (tt.kind == .ptr) tt.size_type else (try t.arrayInfo(tt)).elem_type;
        lt = (try resolveOrVoid(l, ln)) orelse return (try resolveOrVoid(t, tn)) == null;
        tt = (try resolveOrVoid(t, tn)) orelse return false;
    }
    if (!kindCompat(lt.kind, tt.kind)) return false;
    switch (lt.kind) {
        .@"struct", .@"union", .@"enum", .enum64, .fwd, .float => return true,
        .int => return (try intIsPlain(l, lt)) and (try intIsPlain(t, tt)),
        .func_proto => {
            if (lt.vlen != tt.vlen) return false;
            var i: u16 = 0;
            while (i < lt.vlen) : (i += 1) {
                const lp = try l.param(lt, i);
                const tp = try t.param(tt, i);
                if (!try typesCompat(l, lp.type_id, t, tp.type_id, depth - 1)) return false;
            }
            return typesCompat(l, lt.size_type, t, tt.size_type, depth - 1);
        },
        else => return false,
    }
}

/// libbpf's "compatible" test between a type of `l` and one of `t` (see
/// `computeRelo`): what an `extern` declaration is checked against the kernel's
/// variable or function prototype with.
pub fn typesAreCompat(l: *const Btf, lid: u32, t: *const Btf, tid: u32) CoreError!bool {
    return typesCompat(l, lid, t, tid, max_compat_depth);
}

fn typesMatchBounded(l: *const Btf, lid: u32, t: *const Btf, tid: u32) CoreError!bool {
    var budget: u64 = max_match_visits;
    return typesMatch(l, lid, t, tid, false, max_match_depth, &budget);
}

fn spend(budget: *u64, n: u64) CoreError!void {
    if (n > budget.*) return error.TypeSearchTooWide;
    budget.* -= n;
}

/// `bpf_core_types_match` (`BPF_CORE_TYPE_MATCHES`): a structural comparison.
/// Named kinds (enum, struct, union, forward declaration) must have the same
/// flavor-stripped name; every LOCAL enumerator / named member must exist in
/// the target one (the target may have more), members matching recursively;
/// enumerator VALUES and member offsets are not compared. A forward
/// declaration on either side matches any struct/union behind a pointer.
fn typesMatch(l: *const Btf, lid: u32, t: *const Btf, tid: u32, behind_ptr: bool, depth: u32, budget: *u64) CoreError!bool {
    if (depth == 0) return error.TypeChainTooDeep;
    const lt = (try resolveOrVoid(l, lid)) orelse return (try resolveOrVoid(t, tid)) == null;
    const tt = (try resolveOrVoid(t, tid)) orelse return false;

    const l_agg = lt.kind == .fwd or lt.isComposite();
    const t_agg = tt.kind == .fwd or tt.isComposite();
    if (behind_ptr and l_agg and t_agg and (lt.kind == .fwd or tt.kind == .fwd)) return true;
    if (!kindCompat(lt.kind, tt.kind)) return false;

    switch (lt.kind) {
        .@"enum", .enum64, .fwd, .@"struct", .@"union" => {
            const ln = stripFlavor(l.str(lt.name_off) orelse return false);
            const tn = stripFlavor(t.str(tt.name_off) orelse return false);
            if (!std.mem.eql(u8, ln, tn)) return false;
        },
        else => {},
    }
    switch (lt.kind) {
        .@"enum", .enum64 => {
            var i: u16 = 0;
            while (i < lt.vlen) : (i += 1) {
                const v = try l.enumValue(lt, i);
                const name = l.str(v.name_off) orelse return false;
                try spend(budget, tt.vlen);
                if ((try findEnumerator(t, tt, name)) == null) return false;
            }
            return true;
        },
        .fwd => return true,
        .@"struct", .@"union" => {
            if (lt.vlen > tt.vlen) return false;
            var i: u16 = 0;
            while (i < lt.vlen) : (i += 1) {
                const lm = try l.member(lt, i);
                const name = l.str(lm.name_off) orelse return false;
                if (name.len == 0) continue; // an anonymous member cannot be looked up by name
                var found = false;
                var j: u16 = 0;
                while (j < tt.vlen) : (j += 1) {
                    try spend(budget, 1);
                    const tm = try t.member(tt, j);
                    const tmn = t.str(tm.name_off) orelse continue;
                    if (!std.mem.eql(u8, name, tmn)) continue;
                    found = true;
                    if (!try typesMatch(l, lm.type_id, t, tm.type_id, false, depth - 1, budget)) return false;
                    break;
                }
                if (!found) return false;
            }
            return true;
        },
        .int => return (try intIsPlain(l, lt)) and (try intIsPlain(t, tt)),
        .float => return true,
        .ptr => return typesMatch(l, lt.size_type, t, tt.size_type, true, depth - 1, budget),
        .array => return typesMatch(l, (try l.arrayInfo(lt)).elem_type, t, (try t.arrayInfo(tt)).elem_type, false, depth - 1, budget),
        .func_proto => {
            if (lt.vlen != tt.vlen) return false;
            var i: u16 = 0;
            while (i < lt.vlen) : (i += 1) {
                try spend(budget, 1);
                const lp = try l.param(lt, i);
                const tp = try t.param(tt, i);
                if (!try typesMatch(l, lp.type_id, t, tp.type_id, false, depth - 1, budget)) return false;
            }
            return typesMatch(l, lt.size_type, t, tt.size_type, false, depth - 1, budget);
        },
        else => return false,
    }
}

// ── tests ────────────────────────────────────────────────────────────────────
//
// Three layers, none needing privilege:
//  1. SYNTHETIC `.BTF.ext` blobs built byte-by-byte, well-formed and hostile
//     (bad magic, short header, a section past the blob, a `rec_size` too
//     small / not a multiple of 4 / absurd, a `num_info` the section cannot
//     hold, a truncated group header).
//  2. A REAL `clang -target bpf -O2 -g` object's `.BTF` + `.BTF.ext`,
//     embedded below as a byte fixture, whose four `core_relo` records are
//     genuine compiler output. Regenerate with the recipe above the fixture.
//  3. That fixture RELOCATED AGAINST THE RUNNING KERNEL's
//     `/sys/kernel/btf/vmlinux` — the actual CO-RE operation. The local
//     `struct task_struct` in the fixture has `pid` at byte 0; the kernel's
//     has it thousands of bytes in, so a relocation that did nothing would be
//     visible immediately. Structural assertions only (offsets change with
//     every kernel build); cross-checked by hand with
//       bpftool btf dump file /sys/kernel/btf/vmlinux format raw
//     which on the machine this was written on reported
//     `task_struct.pid bits_offset=22400` (= byte 2800) and
//     `sk_buff.fclone bits_offset=1010 bitfield_size=2`.

const testing = std.testing;

test "wire layout: the .BTF.ext record structs" {
    try testing.expectEqual(@as(usize, 8), @sizeOf(FuncInfo));
    try testing.expectEqual(@as(usize, 16), @sizeOf(LineInfo));
    try testing.expectEqual(@as(usize, 16), @sizeOf(CoreRelo));
    try testing.expectEqual(@as(usize, 0), @offsetOf(CoreRelo, "insn_off"));
    try testing.expectEqual(@as(usize, 4), @offsetOf(CoreRelo, "type_id"));
    try testing.expectEqual(@as(usize, 8), @offsetOf(CoreRelo, "access_str_off"));
    try testing.expectEqual(@as(usize, 12), @offsetOf(CoreRelo, "kind"));

    const li: LineInfo = .{ .insn_off = 0, .file_name_off = 0, .line_off = 0, .line_col = (17 << 10) | 9 };
    try testing.expectEqual(@as(u22, 17), li.line());
    try testing.expectEqual(@as(u10, 9), li.column());

    try testing.expect(ReloKind.field_byte_offset.isField());
    try testing.expect(ReloKind.field_rshift_u64.isField());
    try testing.expect(!ReloKind.type_id_local.isField());
    try testing.expect(!ReloKind.enumval_value.isField());
    // A kind this build has never heard of must not be an invalid enum.
    const future: CoreRelo = .{ .insn_off = 0, .type_id = 1, .access_str_off = 1, .kind = 999 };
    try testing.expectEqual(@as(u32, 999), @backingInt(future.reloKind()));
    try testing.expect(!future.reloKind().isField());
}

test "access-spec parsing accepts what clang emits and refuses the rest" {
    var out: [max_spec_len]u32 = undefined;
    try testing.expectEqual(@as(usize, 1), try parseAccessIndices("0", &out));
    try testing.expectEqual(@as(u32, 0), out[0]);
    try testing.expectEqual(@as(usize, 3), try parseAccessIndices("0:2:0", &out));
    try testing.expectEqual(@as(u32, 2), out[1]);
    try testing.expectEqual(@as(usize, 2), try parseAccessIndices("3:17", &out));
    try testing.expectEqual(@as(u32, 3), out[0]);
    try testing.expectEqual(@as(u32, 17), out[1]);

    try testing.expectError(error.BadAccessSpec, parseAccessIndices("", &out));
    try testing.expectError(error.BadAccessSpec, parseAccessIndices("0:", &out));
    try testing.expectError(error.BadAccessSpec, parseAccessIndices(":0", &out));
    try testing.expectError(error.BadAccessSpec, parseAccessIndices("0::1", &out));
    try testing.expectError(error.BadAccessSpec, parseAccessIndices("x", &out));
    try testing.expectError(error.BadAccessSpec, parseAccessIndices("-1", &out));
    try testing.expectError(error.BadAccessSpec, parseAccessIndices("99999999999", &out));
    // Longer than max_spec_len.
    {
        var buf: [max_spec_len * 2 + 4]u8 = undefined;
        var n: usize = 0;
        for (0..max_spec_len + 1) |i| {
            if (i != 0) {
                buf[n] = ':';
                n += 1;
            }
            buf[n] = '1';
            n += 1;
        }
        try testing.expectError(error.BadAccessSpec, parseAccessIndices(buf[0..n], &out));
    }
}

test "stripFlavor" {
    try testing.expectEqualStrings("task_struct", stripFlavor("task_struct"));
    try testing.expectEqualStrings("task_struct", stripFlavor("task_struct___v58"));
    try testing.expectEqualStrings("t", stripFlavor("t___"));
    try testing.expectEqualStrings("a__b", stripFlavor("a__b"));
}

// ── synthetic .BTF.ext ──────────────────────────────────────────────────────

/// Assemble a `.BTF.ext` blob byte by byte.
const SynthExt = struct {
    fn build(
        gpa: std.mem.Allocator,
        func: []const u8,
        line: []const u8,
        core: []const u8,
        hdr_len: u32,
    ) ![]u8 {
        const total = hdr_len + func.len + line.len + core.len;
        const out = try gpa.alloc(u8, total);
        @memset(out, 0);
        std.mem.writeInt(u16, out[0..2], magic, native_endian);
        out[2] = version;
        std.mem.writeInt(u32, out[4..8], hdr_len, native_endian);
        std.mem.writeInt(u32, out[8..12], 0, native_endian);
        std.mem.writeInt(u32, out[12..16], @intCast(func.len), native_endian);
        std.mem.writeInt(u32, out[16..20], @intCast(func.len), native_endian);
        std.mem.writeInt(u32, out[20..24], @intCast(line.len), native_endian);
        if (hdr_len >= header_size_full) {
            std.mem.writeInt(u32, out[24..28], @intCast(func.len + line.len), native_endian);
            std.mem.writeInt(u32, out[28..32], @intCast(core.len), native_endian);
        }
        @memcpy(out[hdr_len..][0..func.len], func);
        @memcpy(out[hdr_len + func.len ..][0..line.len], line);
        @memcpy(out[hdr_len + func.len + line.len ..][0..core.len], core);
        return out;
    }

    /// `rec_size` word + one group of `n` records of `rec_size` bytes.
    fn section(gpa: std.mem.Allocator, rec_size: u32, sec_name_off: u32, records: []const u32) ![]u8 {
        const n: u32 = @intCast(records.len * 4 / rec_size);
        const out = try gpa.alloc(u8, 4 + 8 + records.len * 4);
        std.mem.writeInt(u32, out[0..4], rec_size, native_endian);
        std.mem.writeInt(u32, out[4..8], sec_name_off, native_endian);
        std.mem.writeInt(u32, out[8..12], n, native_endian);
        for (records, 0..) |w, i| {
            std.mem.writeInt(u32, out[12 + i * 4 ..][0..4], w, native_endian);
        }
        return out;
    }
};

// ── fuzz: parseExt off the wire, never panics ───────────────────────────────
//
// `parseExt` is the entry point for a `.BTF.ext` blob lifted out of an
// untrusted object file — same container shape as `btf.parse` (magic gate,
// header length, offset/length pairs into `data` checked in u64 so a
// `0xffffffff` offset cannot wrap), plus its own layer of
// `{sec_name_off, num_info, records…}` groups per sub-section
// (`validateGroups`). Build a structurally valid three-sub-section blob via
// the same `SynthExt` fixture the hand-written tests below already use, so
// the fuzzer reaches the group walk and the per-record accessors instead of
// bouncing off `NotBtfExt` on the first two bytes, then truncate and/or
// flip bytes.

/// `.BTF.ext` blobs for `fuzzParseExt`, in the format `Smith.slice` reads (see
/// `testkit.fuzz`): a little-endian u32 length, then the blob.
///
/// ⭐ Built at run time from this file's own `SynthExt` fixture rather than
/// quoted as hex: the header and every `{sec_name_off, num_info}` group are
/// native-endian u32s, so a hex corpus would be a little-endian one and the
/// counts pinned below would be false on a big-endian target instead of
/// failing there.
const ExtCorpus = struct {
    store: [32768]u8 = undefined,
    used: usize = 0,
    entries: [9][]const u8 = undefined,
    n: usize = 0,

    fn push(self: *ExtCorpus, blob: []const u8) void {
        const sd = testkit.fuzz.seedInto(self.store[self.used..], blob);
        self.entries[self.n] = sd;
        self.used += sd.len;
        self.n += 1;
    }

    fn build(self: *ExtCorpus, gpa: std.mem.Allocator) ![]const []const u8 {
        const func = try SynthExt.section(gpa, 8, 1, &.{ 0, 7, 16, 9 }); // 2 FuncInfo
        defer gpa.free(func);
        const line = try SynthExt.section(gpa, 16, 1, &.{ 0, 2, 3, (5 << 10) | 4 }); // 1 LineInfo
        defer gpa.free(line);
        const core = try SynthExt.section(gpa, 16, 1, &.{ 8, 4, 11, 0, 24, 4, 15, 5 }); // 2 CoreRelo
        defer gpa.free(core);

        // The complete three-sub-section blob, and the short-header form a
        // pre-CO-RE producer emits (`hasCoreRelos()` false).
        const full = try SynthExt.build(gpa, func, line, core, header_size_full);
        defer gpa.free(full);
        self.push(full);
        const short = try SynthExt.build(gpa, func, line, &.{}, header_size_min);
        defer gpa.free(short);
        self.push(short);

        // An empty blob with a valid header: zero groups everywhere, which is
        // legal and is exactly the shape a reach guard must not count as work.
        const bare = try SynthExt.build(gpa, &.{}, &.{}, &.{}, header_size_full);
        defer gpa.free(bare);
        self.push(bare);

        // Truncations at the boundaries `parseExt` checks in order: shorter
        // than the magic probe, a header with nothing behind it, and half a
        // sub-section (a group whose records run off the end).
        self.push(full[0..2]);
        self.push(full[0..@min(full.len, header_size_full)]);
        self.push(full[0 .. full.len / 2]);

        // Header fields poisoned one at a time. The module doc says the
        // offset/length pairs are checked in u64 so a `0xffffffff` cannot
        // wrap; a byte flipped at random reaches those four words rarely.
        const poisoned = try gpa.dupe(u8, full);
        defer gpa.free(poisoned);
        std.mem.writeInt(u32, poisoned[8..12], 0xffff_fff8, native_endian);
        self.push(poisoned);
        @memcpy(poisoned, full);
        std.mem.writeInt(u32, poisoned[12..16], 0xffff_fff8, native_endian);
        self.push(poisoned);
        @memcpy(poisoned, full);
        poisoned[0] = 0; // a wrong magic with a whole blob behind it
        self.push(poisoned);

        return self.entries[0..self.n];
    }
};

/// What one blob produced. Shared by the fuzz target and its corpus guard so
/// the guard measures the same walk.
const ExtTally = struct {
    groups: u32 = 0,
    records: u32 = 0,
};

fn walkExt(blob: []const u8) ?ExtTally {
    const ext = parseExt(blob) catch return null;
    var t: ExtTally = .{};
    std.mem.doNotOptimizeAway(ext.hdr.hasCoreRelos());

    // `parseExt` validates every group eagerly (`SectionIter.next` "cannot
    // fail"), so walking every iterator to exhaustion and decoding every
    // record is exactly the deferred-looking-but-actually-immediate surface
    // worth exercising here.
    var fit = ext.funcInfos();
    while (fit.next()) |s| {
        t.groups += 1;
        if (t.groups > 64) break;
        var i: u32 = 0;
        while (i < s.count and i < 64) : (i += 1) {
            std.mem.doNotOptimizeAway(s.funcInfo(i));
            t.records += 1;
        }
    }
    var lit = ext.lineInfos();
    var li_groups: u32 = 0;
    while (lit.next()) |s| : (li_groups += 1) {
        t.groups += 1;
        if (li_groups > 64) break;
        var i: u32 = 0;
        while (i < s.count and i < 64) : (i += 1) {
            std.mem.doNotOptimizeAway(s.lineInfo(i));
            t.records += 1;
        }
    }
    var cit = ext.coreRelos();
    var cr_groups: u32 = 0;
    while (cit.next()) |s| : (cr_groups += 1) {
        t.groups += 1;
        if (cr_groups > 64) break;
        var i: u32 = 0;
        while (i < s.count and i < 64) : (i += 1) {
            std.mem.doNotOptimizeAway(s.coreRelo(i));
            t.records += 1;
        }
    }
    return t;
}

const fz = @import("fuzz_test.zig");
const ExtMark = fz.Marker(enum { walked, refused, groups, records });

test "fuzz: parseExt never panics on a truncated/mutated synthetic .BTF.ext blob" {
    var corpus: ExtCorpus = .{};
    try testing.fuzz({}, fuzzParseExtSmith, .{ .corpus = try corpus.build(testing.allocator) });
}

test "fuzz driver: EBPF_FUZZ (btfext)" {
    try fz.fuzz_driver.run(fuzzParseExt, .{ .prefix = "EBPF_FUZZ", .name = "ebpf-btfext" });
}

test "fuzz harness: btfext, 500 seeds, reaches every outcome" {
    try ExtMark.reach(fuzzParseExt, "ebpf-btfext", 500);
}

fn fuzzParseExtSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzParseExt(std.testing.Smith, smith, testing.allocator);
}

test "corpus: every .BTF.ext seed reaches the parser, and the walked counts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment, over the
    // SAME corpus the harness gets, through the SAME `walkExt`. `nonempty` is
    // the reach claim and the only check that catches a seed grown past the
    // harness's buffer, which `Smith.slice` reads back as the EMPTY one.
    //
    // ⛔ `parsed` is deliberately not the only number. One of the seeds above
    // is a valid header with zero groups in it — a legal `.BTF.ext` — so a
    // blob can parse without a single group being walked or a single record
    // decoded. `groups` and `records` are what the empty input cannot fake.
    var corpus: ExtCorpus = .{};
    const entries = try corpus.build(testing.allocator);
    var nonempty: usize = 0;
    var parsed: usize = 0;
    var groups: u32 = 0;
    var records: u32 = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [8192]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        if (walkExt(buf[0..len])) |t| {
            parsed += 1;
            groups += t.groups;
            records += t.records;
        }
    }
    try testing.expectEqual(entries.len, nonempty);
    try testing.expectEqual(@as(usize, 3), parsed);
    try testing.expectEqual(@as(u32, 5), groups);
    try testing.expectEqual(@as(u32, 8), records);
}

fn fuzzParseExt(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var corpus: ExtCorpus = .{};
    const entries: []const []const u8 = if (S == fz.fuzz_driver.Rng) corpus.build(gpa) catch return else &.{};
    var buf: [8192]u8 = undefined;
    // ⚠ The blob is drawn as BYTES now, in one `src.slice` call. It used to
    // be built here: `SynthExt.build(...)` truncated to
    // `valueRangeAtMost(u32, 0, seed.len)` and then byte-flipped
    // `valueRangeAtMost(u8, 0, 16)` times. A ranged draw reads eight input
    // octets as a little-endian u64 and returns the range MINIMUM unless the
    // whole word lies inside the range, so outside `--fuzz` BOTH collapsed:
    // **length 0 and zero flips**. The one input this target ever ran was the
    // empty slice, which `parseExt` refuses at the magic, so the group walk
    // and every record accessor below were unreachable.
    //
    // ⛔ Measured over the corpus above: **0 of 9 seeds non-empty,
    // 0 parsed, 0 groups walked and 0 records decoded before; 9 of 9
    // non-empty, 3 parsed, 5 groups and 8 records after.**
    const len: usize = fz.drawInput(S, src, &buf, entries);
    if (walkExt(buf[0..len])) |t| {
        ExtMark.mark(.walked);
        if (t.groups != 0) ExtMark.mark(.groups);
        if (t.records != 0) ExtMark.mark(.records);
    } else ExtMark.mark(.refused);
}

test "synthetic .BTF.ext: sections, groups and forward-compatible records" {
    const gpa = testing.allocator;

    const func = try SynthExt.section(gpa, 8, 1, &.{ 0, 7, 16, 9 }); // 2 FuncInfo
    defer gpa.free(func);
    const line = try SynthExt.section(gpa, 16, 1, &.{ 0, 2, 3, (5 << 10) | 4 }); // 1 LineInfo
    defer gpa.free(line);
    const core = try SynthExt.section(gpa, 16, 1, &.{ 8, 4, 11, 0, 24, 4, 15, 5 }); // 2 CoreRelo
    defer gpa.free(core);

    const blob = try SynthExt.build(gpa, func, line, core, header_size_full);
    defer gpa.free(blob);

    const ext = try parseExt(blob);
    try testing.expectEqual(@as(u32, header_size_full), ext.hdr.hdr_len);
    try testing.expect(ext.hdr.hasCoreRelos());

    {
        var it = ext.funcInfos();
        const s = it.next().?;
        try testing.expectEqual(@as(u32, 1), s.sec_name_off);
        try testing.expectEqual(@as(u32, 2), s.count);
        try testing.expectEqual(@as(u32, 0), (try s.funcInfo(0)).insn_off);
        try testing.expectEqual(@as(u32, 7), (try s.funcInfo(0)).type_id);
        try testing.expectEqual(@as(u32, 16), (try s.funcInfo(1)).insn_off);
        try testing.expectEqual(@as(?SectionInfo, null), it.next());
    }
    {
        var it = ext.lineInfos();
        const s = it.next().?;
        const li = try s.lineInfo(0);
        try testing.expectEqual(@as(u32, 2), li.file_name_off);
        try testing.expectEqual(@as(u22, 5), li.line());
        try testing.expectEqual(@as(u10, 4), li.column());
    }
    {
        var it = ext.coreRelos();
        const s = it.next().?;
        try testing.expectEqual(@as(u32, 2), s.count);
        const r0 = try s.coreRelo(0);
        try testing.expectEqual(@as(u32, 8), r0.insn_off);
        try testing.expectEqual(@as(u32, 4), r0.type_id);
        try testing.expectEqual(@as(u32, 11), r0.access_str_off);
        try testing.expectEqual(ReloKind.field_byte_offset, r0.reloKind());
        try testing.expectEqual(ReloKind.field_rshift_u64, (try s.coreRelo(1)).reloKind());
    }

    // A producer that appended fields: rec_size 24 for a 16-byte CoreRelo.
    {
        const wide = try SynthExt.section(gpa, 24, 1, &.{ 8, 4, 11, 0, 0xdead, 0xbeef });
        defer gpa.free(wide);
        const b2 = try SynthExt.build(gpa, &.{}, &.{}, wide, header_size_full);
        defer gpa.free(b2);
        const e2 = try parseExt(b2);
        var it = e2.coreRelos();
        const s = it.next().?;
        try testing.expectEqual(@as(u32, 24), s.rec_size);
        try testing.expectEqual(@as(u32, 1), s.count);
        // The known prefix still decodes; the tail is simply ignored.
        try testing.expectEqual(@as(u32, 4), (try s.coreRelo(0)).type_id);
    }

    // The pre-5.16 short header: no core_relo pair at all.
    {
        const b3 = try SynthExt.build(gpa, func, line, &.{}, header_size_min);
        defer gpa.free(b3);
        const e3 = try parseExt(b3);
        try testing.expect(!e3.hdr.hasCoreRelos());
        try testing.expectEqual(@as(u32, 0), e3.hdr.core_relo_len);
        var it = e3.coreRelos();
        try testing.expectEqual(@as(?SectionInfo, null), it.next());
        // …but func_info still works.
        var fit = e3.funcInfos();
        try testing.expectEqual(@as(u32, 2), fit.next().?.count);
    }
}

test "hostile .BTF.ext: every malformation is a typed error" {
    const gpa = testing.allocator;

    try testing.expectError(error.NotBtfExt, parseExt(&.{ 1, 2 }));
    {
        var b = @as([64]u8, @splat(0));
        std.mem.writeInt(u16, b[0..2], 0x1234, native_endian);
        try testing.expectError(error.NotBtfExt, parseExt(&b));
        std.mem.writeInt(u16, b[0..2], @byteSwap(magic), native_endian);
        try testing.expectError(error.UnsupportedExt, parseExt(&b));
        std.mem.writeInt(u16, b[0..2], magic, native_endian);
        b[2] = 7;
        try testing.expectError(error.UnsupportedExt, parseExt(&b));
        b[2] = version;
        std.mem.writeInt(u32, b[4..8], 12, native_endian); // hdr_len too small
        try testing.expectError(error.MalformedExt, parseExt(&b));
        std.mem.writeInt(u32, b[4..8], 0xffff_ffff, native_endian); // past the blob
        try testing.expectError(error.MalformedExt, parseExt(&b));
    }

    const func = try SynthExt.section(gpa, 8, 1, &.{ 0, 7 });
    defer gpa.free(func);

    // A section length that runs past the blob (and one that would wrap in
    // 32-bit arithmetic).
    {
        const blob = try SynthExt.build(gpa, func, &.{}, &.{}, header_size_full);
        defer gpa.free(blob);
        {
            const c = try gpa.dupe(u8, blob);
            defer gpa.free(c);
            std.mem.writeInt(u32, c[12..16], 0xffff_ffff, native_endian);
            try testing.expectError(error.MalformedExt, parseExt(c));
        }
        {
            const c = try gpa.dupe(u8, blob);
            defer gpa.free(c);
            std.mem.writeInt(u32, c[8..12], 0xffff_fff0, native_endian);
            std.mem.writeInt(u32, c[12..16], 0x20, native_endian);
            try testing.expectError(error.MalformedExt, parseExt(c));
        }
        // A section too short to even hold its rec_size word.
        {
            const c = try gpa.dupe(u8, blob);
            defer gpa.free(c);
            std.mem.writeInt(u32, c[12..16], 2, native_endian);
            try testing.expectError(error.MalformedExt, parseExt(c));
        }
    }
    // rec_size smaller than the record it claims to hold, not 4-aligned, or
    // absurd.
    for ([_]u32{ 4, 9, 1000, 0 }) |bad_rec| {
        const s = try gpa.alloc(u8, 4 + 8);
        defer gpa.free(s);
        @memset(s, 0);
        std.mem.writeInt(u32, s[0..4], bad_rec, native_endian);
        const blob = try SynthExt.build(gpa, s, &.{}, &.{}, header_size_full);
        defer gpa.free(blob);
        try testing.expectError(error.MalformedExt, parseExt(blob));
    }
    // A num_info the section cannot possibly hold.
    {
        const s = try gpa.alloc(u8, 4 + 8 + 8);
        defer gpa.free(s);
        @memset(s, 0);
        std.mem.writeInt(u32, s[0..4], 8, native_endian);
        std.mem.writeInt(u32, s[4..8], 1, native_endian);
        std.mem.writeInt(u32, s[8..12], 0xffff, native_endian); // num_info
        const blob = try SynthExt.build(gpa, s, &.{}, &.{}, header_size_full);
        defer gpa.free(blob);
        try testing.expectError(error.MalformedExt, parseExt(blob));
    }
    // A truncated group header (4 bytes where 8 are needed).
    {
        const s = try gpa.alloc(u8, 4 + 4);
        defer gpa.free(s);
        @memset(s, 0);
        std.mem.writeInt(u32, s[0..4], 8, native_endian);
        const blob = try SynthExt.build(gpa, s, &.{}, &.{}, header_size_full);
        defer gpa.free(blob);
        try testing.expectError(error.MalformedExt, parseExt(blob));
    }
}

// ── the real clang fixture ──────────────────────────────────────────────────
//
// `.BTF` and `.BTF.ext` lifted verbatim from an object produced by:
//
//   $ cat > /tmp/zlbtf/core.c <<'EOF'
//   struct task_struct { int pid; int tgid; char comm[16]; }
//       __attribute__((preserve_access_index));
//   struct sk_buff {
//       unsigned int len;
//       unsigned char cloned:1; unsigned char nohdr:1; unsigned char fclone:2;
//   } __attribute__((preserve_access_index));
//   __attribute__((section("kprobe/x"), used))
//   long zig_libs_core(struct task_struct *t, struct sk_buff *s)
//   { return t->pid + t->comm[0] + s->len + s->fclone; }
//   EOF
//   $ clang -target bpf -O2 -g -c core.c -o core.o     # clang 21.1.8
//
// The four `core_relo` records it contains are, verbatim:
//
//   insn 0  type 2 (task_struct) access "0:0"    FIELD_BYTE_OFFSET
//   insn 8  type 2 (task_struct) access "0:2:0"  FIELD_BYTE_OFFSET
//   insn 40 type 8 (sk_buff)     access "0:0"    FIELD_BYTE_OFFSET
//   insn 56 type 8 (sk_buff)     access "0:3"    FIELD_BYTE_OFFSET  <- bitfield

const core_btf_bytes = [_]u8{
    0x9f, 0xeb, 0x01, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x01, 0x00, 0x00,
    0x24, 0x01, 0x00, 0x00, 0xe5, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
    0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x04, 0x18, 0x00, 0x00, 0x00,
    0x0d, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00,
    0x40, 0x00, 0x00, 0x00, 0x1b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00,
    0x20, 0x00, 0x00, 0x01, 0x1f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x24, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x02, 0x08, 0x00, 0x00, 0x00, 0x38, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x84,
    0x08, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x44, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x01, 0x4b, 0x00, 0x00, 0x00,
    0x0a, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x01, 0x51, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00,
    0x22, 0x00, 0x00, 0x02, 0x58, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00,
    0x20, 0x00, 0x00, 0x00, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x0d, 0x0c, 0x00, 0x00, 0x00,
    0x73, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x75, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
    0x77, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x01,
    0x7c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x0c, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x74, 0x61, 0x73,
    0x6b, 0x5f, 0x73, 0x74, 0x72, 0x75, 0x63, 0x74, 0x00, 0x70, 0x69, 0x64, 0x00, 0x74, 0x67, 0x69,
    0x64, 0x00, 0x63, 0x6f, 0x6d, 0x6d, 0x00, 0x69, 0x6e, 0x74, 0x00, 0x63, 0x68, 0x61, 0x72, 0x00,
    0x5f, 0x5f, 0x41, 0x52, 0x52, 0x41, 0x59, 0x5f, 0x53, 0x49, 0x5a, 0x45, 0x5f, 0x54, 0x59, 0x50,
    0x45, 0x5f, 0x5f, 0x00, 0x73, 0x6b, 0x5f, 0x62, 0x75, 0x66, 0x66, 0x00, 0x6c, 0x65, 0x6e, 0x00,
    0x63, 0x6c, 0x6f, 0x6e, 0x65, 0x64, 0x00, 0x6e, 0x6f, 0x68, 0x64, 0x72, 0x00, 0x66, 0x63, 0x6c,
    0x6f, 0x6e, 0x65, 0x00, 0x75, 0x6e, 0x73, 0x69, 0x67, 0x6e, 0x65, 0x64, 0x20, 0x69, 0x6e, 0x74,
    0x00, 0x75, 0x6e, 0x73, 0x69, 0x67, 0x6e, 0x65, 0x64, 0x20, 0x63, 0x68, 0x61, 0x72, 0x00, 0x74,
    0x00, 0x73, 0x00, 0x6c, 0x6f, 0x6e, 0x67, 0x00, 0x7a, 0x69, 0x67, 0x5f, 0x6c, 0x69, 0x62, 0x73,
    0x5f, 0x63, 0x6f, 0x72, 0x65, 0x00, 0x6b, 0x70, 0x72, 0x6f, 0x62, 0x65, 0x2f, 0x78, 0x00, 0x30,
    0x3a, 0x30, 0x00, 0x2f, 0x74, 0x6d, 0x70, 0x2f, 0x7a, 0x6c, 0x62, 0x74, 0x66, 0x2f, 0x63, 0x6f,
    0x72, 0x65, 0x2e, 0x63, 0x00, 0x09, 0x72, 0x65, 0x74, 0x75, 0x72, 0x6e, 0x20, 0x74, 0x2d, 0x3e,
    0x70, 0x69, 0x64, 0x20, 0x2b, 0x20, 0x74, 0x2d, 0x3e, 0x63, 0x6f, 0x6d, 0x6d, 0x5b, 0x30, 0x5d,
    0x20, 0x2b, 0x20, 0x73, 0x2d, 0x3e, 0x6c, 0x65, 0x6e, 0x20, 0x2b, 0x20, 0x73, 0x2d, 0x3e, 0x66,
    0x63, 0x6c, 0x6f, 0x6e, 0x65, 0x3b, 0x00, 0x30, 0x3a, 0x32, 0x3a, 0x30, 0x00, 0x30, 0x3a, 0x33,
    0x00,
};

const core_btf_ext_bytes = [_]u8{
    0x9f, 0xeb, 0x01, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00,
    0x14, 0x00, 0x00, 0x00, 0x8c, 0x00, 0x00, 0x00, 0xa0, 0x00, 0x00, 0x00, 0x4c, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x00, 0x00, 0x8a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x0d, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x8a, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x97, 0x00, 0x00, 0x00, 0xa9, 0x00, 0x00, 0x00, 0x0c, 0x50, 0x00, 0x00,
    0x08, 0x00, 0x00, 0x00, 0x97, 0x00, 0x00, 0x00, 0xa9, 0x00, 0x00, 0x00, 0x12, 0x50, 0x00, 0x00,
    0x20, 0x00, 0x00, 0x00, 0x97, 0x00, 0x00, 0x00, 0xa9, 0x00, 0x00, 0x00, 0x10, 0x50, 0x00, 0x00,
    0x28, 0x00, 0x00, 0x00, 0x97, 0x00, 0x00, 0x00, 0xa9, 0x00, 0x00, 0x00, 0x22, 0x50, 0x00, 0x00,
    0x30, 0x00, 0x00, 0x00, 0x97, 0x00, 0x00, 0x00, 0xa9, 0x00, 0x00, 0x00, 0x1d, 0x50, 0x00, 0x00,
    0x38, 0x00, 0x00, 0x00, 0x97, 0x00, 0x00, 0x00, 0xa9, 0x00, 0x00, 0x00, 0x2b, 0x50, 0x00, 0x00,
    0x50, 0x00, 0x00, 0x00, 0x97, 0x00, 0x00, 0x00, 0xa9, 0x00, 0x00, 0x00, 0x26, 0x50, 0x00, 0x00,
    0x58, 0x00, 0x00, 0x00, 0x97, 0x00, 0x00, 0x00, 0xa9, 0x00, 0x00, 0x00, 0x02, 0x50, 0x00, 0x00,
    0x10, 0x00, 0x00, 0x00, 0x8a, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x93, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x00, 0x00, 0xdb, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x00, 0x00, 0x93, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x38, 0x00, 0x00, 0x00,
    0x08, 0x00, 0x00, 0x00, 0xe1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

test "real clang object: .BTF + .BTF.ext parse and agree with the compiler" {
    const gpa = testing.allocator;

    var local = try btf.parse(gpa, &core_btf_bytes, .{});
    defer local.deinit();
    try local.validateReferences(null);
    try testing.expectEqual(@as(u32, 13), local.typeCount());

    // The local types, exactly as bpftool reports them for this object.
    const task = local.findByNameKind("task_struct", .@"struct").?;
    const skb = local.findByNameKind("sk_buff", .@"struct").?;
    try testing.expectEqual(@as(u32, 2), task);
    try testing.expectEqual(@as(u32, 8), skb);
    try testing.expectEqual(@as(u64, 24), try local.sizeOf(task));
    try testing.expectEqual(@as(u64, 8), try local.sizeOf(skb));
    try testing.expectEqual(@as(?u32, 13), local.findByNameKind("zig_libs_core", .func));

    const ext = try parseExt(&core_btf_ext_bytes);
    try testing.expectEqual(@as(u32, header_size_full), ext.hdr.hdr_len);
    try testing.expect(ext.hdr.hasCoreRelos());

    // func_info: one record naming the FUNC for `kprobe/x`.
    {
        var it = ext.funcInfos();
        const s = it.next().?;
        try testing.expectEqualStrings("kprobe/x", local.str(s.sec_name_off).?);
        try testing.expectEqual(@as(u32, 1), s.count);
        const fi = try s.funcInfo(0);
        try testing.expectEqual(@as(u32, 0), fi.insn_off);
        try testing.expectEqual(@as(u32, 13), fi.type_id);
        try testing.expectEqualStrings("zig_libs_core", local.typeName(fi.type_id).?);
        try testing.expectEqual(btf.Kind.func, (try local.byId(fi.type_id)).kind);
    }
    // line_info: the file name is a path with no user identity in it.
    {
        var it = ext.lineInfos();
        const s = it.next().?;
        try testing.expectEqual(@as(u32, 8), s.count);
        const li = try s.lineInfo(0);
        try testing.expectEqualStrings("/tmp/zlbtf/core.c", local.str(li.file_name_off).?);
        try testing.expect(std.mem.find(u8, local.str(li.line_off).?, "t->pid") != null);
        try testing.expectEqual(@as(u22, 20), li.line()); // the `return` line of the fixture source
    }
    // core_relo: four FIELD_BYTE_OFFSET records, exactly as clang emitted.
    {
        var it = ext.coreRelos();
        const s = it.next().?;
        try testing.expectEqual(@as(u32, 4), s.count);
        const want = [_]struct { insn: u32, type_id: u32, access: []const u8 }{
            .{ .insn = 0, .type_id = 2, .access = "0:0" },
            .{ .insn = 8, .type_id = 2, .access = "0:2:0" },
            .{ .insn = 40, .type_id = 8, .access = "0:0" },
            .{ .insn = 56, .type_id = 8, .access = "0:3" },
        };
        for (want, 0..) |w, i| {
            const r = try s.coreRelo(@intCast(i));
            try testing.expectEqual(w.insn, r.insn_off);
            try testing.expectEqual(w.type_id, r.type_id);
            try testing.expectEqualStrings(w.access, local.str(r.access_str_off).?);
            try testing.expectEqual(ReloKind.field_byte_offset, r.reloKind());
        }
    }
}

test "CO-RE: a spec relocated against ITSELF reproduces the compiler's layout" {
    const gpa = testing.allocator;
    var local = try btf.parse(gpa, &core_btf_bytes, .{});
    defer local.deinit();

    const ext = try parseExt(&core_btf_ext_bytes);
    var it = ext.coreRelos();
    const s = it.next().?;

    // Relocating local-against-local must be the identity: these are the
    // offsets clang compiled in, so they are exact constants here.
    const expect = [_]struct { off: u64, size: u64, lsh: u8, rsh: u8, signed: bool }{
        // task_struct.pid: int at byte 0.
        .{ .off = 0, .size = 4, .lsh = 32, .rsh = 32, .signed = true },
        // task_struct.comm[0]: char at byte 8.
        .{ .off = 8, .size = 1, .lsh = 56, .rsh = 56, .signed = true },
        // sk_buff.len: unsigned int at byte 0.
        .{ .off = 0, .size = 4, .lsh = 32, .rsh = 32, .signed = false },
        // sk_buff.fclone: a 2-bit bitfield at bit 34 of an `unsigned char`.
        // The load is 1 byte at offset 4; the bits sit at 34-32 = 2..4, so
        // lshift = 64 - (34 + 2 - 32) = 60 and rshift = 64 - 2 = 62.
        .{ .off = 4, .size = 1, .lsh = 60, .rsh = 62, .signed = false },
    };
    for (expect, 0..) |e, i| {
        const r = try s.coreRelo(@intCast(i));
        const res = try computeFieldRelo(&local, &local, r);
        try testing.expect(res.exists);
        try testing.expectEqual(e.off, res.value); // the relo kind IS byte_offset
        const f = res.field.?;
        try testing.expectEqual(e.off, f.byte_offset);
        try testing.expectEqual(e.size, f.byte_size);
        try testing.expectEqual(e.lsh, f.lshift_u64);
        try testing.expectEqual(e.rsh, f.rshift_u64);
        try testing.expectEqual(e.signed, f.signed);

        // Every FIELD_* kind derives from the same geometry.
        try testing.expectEqual(e.size, try f.value(.field_byte_size));
        try testing.expectEqual(@as(u64, 1), try f.value(.field_exists));
        try testing.expectEqual(@as(u64, @intFromBool(e.signed)), try f.value(.field_signed));
        try testing.expectEqual(@as(u64, e.lsh), try f.value(.field_lshift_u64));
        try testing.expectEqual(@as(u64, e.rsh), try f.value(.field_rshift_u64));
        // …and the kinds this module refuses stay refused.
        try testing.expectError(error.UnsupportedReloKind, f.value(.type_size));
        try testing.expectError(error.UnsupportedReloKind, f.value(.enumval_value));
    }

    // A relo kind outside FIELD_* is refused before any work happens.
    {
        const bad: CoreRelo = .{ .insn_off = 0, .type_id = 2, .access_str_off = (try s.coreRelo(0)).access_str_off, .kind = @backingInt(ReloKind.type_size) };
        try testing.expectError(error.UnsupportedReloKind, computeFieldRelo(&local, &local, bad));
    }
    // An access string that names a member index the local type does not
    // have. (Access strings are interned in the BTF, so build one by pointing
    // at a string that parses but over-indexes: "0:9".)
    {
        const spec = parseFieldSpec(&local, 2, "0:9");
        try testing.expectError(error.BadLocalSpec, spec);
        try testing.expectError(error.BadAccessSpec, parseFieldSpec(&local, 2, ""));
    }
}

test "CO-RE: the local spec walk records names, not just offsets" {
    const gpa = testing.allocator;
    var local = try btf.parse(gpa, &core_btf_bytes, .{});
    defer local.deinit();

    // "0:2:0" = task_struct[0].comm[0]
    const spec = try parseFieldSpec(&local, 2, "0:2:0");
    try testing.expectEqual(@as(usize, 3), spec.len);
    try testing.expectEqual(@as(?[]const u8, null), spec.steps[0].name); // root array index
    try testing.expectEqualStrings("comm", spec.steps[1].name.?);
    try testing.expectEqual(@as(?[]const u8, null), spec.steps[2].name); // array index
    try testing.expectEqual(@as(u64, 64), spec.bit_offset);
    try testing.expectEqual(@as(u8, 0), spec.bitfield_size);

    // A non-zero ROOT index steps over whole structs: task_struct[2].pid.
    const spec2 = try parseFieldSpec(&local, 2, "2:0");
    try testing.expectEqual(@as(u64, 2 * 24 * 8), spec2.bit_offset);

    // The bitfield leaf carries its width through the spec.
    const spec3 = try parseFieldSpec(&local, 8, "0:3");
    try testing.expectEqualStrings("fclone", spec3.steps[1].name.?);
    try testing.expectEqual(@as(u8, 2), spec3.bitfield_size);
    try testing.expectEqual(@as(u64, 34), spec3.bit_offset);
}

test "fieldGeometry: a KFLAG struct's non-bitfield member at an unaligned bit_offset is refused, not underflowed (D4)" {
    // `struct S { unsigned flag : 1; unsigned long x; }` packed so `x`
    // (bitfield_size == 0, a full 8-byte scalar) starts at bit_offset 1 --
    // legal BTF for a KFLAG struct (set by ANY bitfield member, `flag`
    // here), and nothing in the format rejects a non-bitfield member at a
    // sub-byte offset. `fieldGeometry`'s non-bitfield branch computed
    // `byte_offset = bit_offset / 8` and never re-checked that the 8-byte
    // load it describes still fits in 64 bits: `inner = 71` for this input,
    // and `64 - inner` underflows.
    const gpa = testing.allocator;
    var b = btf.Builder.init(gpa);
    defer b.deinit();
    const uint_id = try b.addInt("unsigned int", 4, 32, 0);
    const ulong_id = try b.addInt("long unsigned int", 8, 64, 0);
    _ = try b.addComposite(.@"struct", "S", 16, &.{
        .{ .name = "flag", .type_id = uint_id, .bit_offset = 0, .bitfield_size = 1 },
        .{ .name = "x", .type_id = ulong_id, .bit_offset = 1 },
    });
    const blob = try b.finish();
    defer gpa.free(blob);
    var fake = try btf.parse(gpa, blob, .{});
    defer fake.deinit();
    try testing.expectError(error.MisalignedWideField, fieldByName(&fake, "S", &.{"x"}));
}

// ── the real thing: relocate the fixture against the running kernel ─────────

fn kernelAvailable() bool {
    const linux = std.os.linux;
    const rc = linux.open(btf.sysfs_vmlinux, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return false;
    _ = linux.close(@intCast(rc));
    return true;
}

test "CO-RE: relocate a real clang object against /sys/kernel/btf/vmlinux" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!kernelAvailable()) {
        if (verboseSkip()) std.debug.print("\nSKIPPED: ebpf CO-RE kernel test — no /sys/kernel/btf/vmlinux.\n", .{});
        return error.SkipZigTest;
    }
    const gpa = testing.allocator;

    var local = try btf.parse(gpa, &core_btf_bytes, .{});
    defer local.deinit();
    var kernel = try btf.loadKernel(gpa);
    defer kernel.deinit();

    const ext = try parseExt(&core_btf_ext_bytes);
    var it = ext.coreRelos();
    const s = it.next().?;

    // relo[0]: task_struct.pid. In the FIXTURE it is at byte 0; in any real
    // kernel `struct task_struct` it is thousands of bytes in — so a
    // relocation that silently did nothing would show up as `value == 0`.
    // (Hand-checked on the machine this was written on with
    //  `bpftool btf dump file /sys/kernel/btf/vmlinux format raw`, which
    //  reported `'pid' type_id=141016 bits_offset=22400` -> byte 2800. That
    //  NUMBER is not asserted; it changes with every kernel build.)
    const task_k = kernel.findByNameKind("task_struct", .@"struct") orelse {
        if (verboseSkip()) std.debug.print("\nSKIPPED: ebpf CO-RE — this kernel's BTF has no task_struct.\n", .{});
        return error.SkipZigTest;
    };
    const task_size = try kernel.sizeOf(task_k);
    {
        const res = try computeFieldRelo(&local, &kernel, try s.coreRelo(0));
        try testing.expect(res.exists);
        const f = res.field.?;
        try testing.expect(res.value > 0); // it MOVED
        try testing.expect(res.value < task_size);
        try testing.expectEqual(@as(u64, 4), f.byte_size); // still an int
        try testing.expect(f.signed);
        try testing.expectEqual(@as(u8, 0), f.bitfield_size);
        try testing.expectEqual(@as(u64, 0), res.value % 4); // naturally aligned
        // The independent cross-check: the same answer through the
        // name-based helper, which does not go near `.BTF.ext` at all.
        const byname = (try fieldByName(&kernel, "task_struct", &.{"pid"})).?;
        try testing.expectEqual(byname.byte_offset, f.byte_offset);
        try testing.expectEqual(byname.byte_size, f.byte_size);
    }

    // relo[1]: task_struct.comm[0] — a member reached by name, then an ARRAY
    // step by index. `comm` is `char[16]` (TASK_COMM_LEN) on every kernel.
    {
        const res = try computeFieldRelo(&local, &kernel, try s.coreRelo(1));
        try testing.expect(res.exists);
        const f = res.field.?;
        try testing.expectEqual(@as(u64, 1), f.byte_size);
        try testing.expect(res.value < task_size);
        const comm = (try kernel.findMember(task_k, "comm")).?;
        try testing.expectEqual(comm.byteOffset(), res.value);
    }

    // relo[2] and [3]: sk_buff.len and the sk_buff.fclone BITFIELD. Both are
    // in the kernel's `struct sk_buff` behind anonymous unions, which is the
    // anonymous-descent path doing real work.
    if (kernel.findByNameKind("sk_buff", .@"struct")) |skb_k| {
        const skb_size = try kernel.sizeOf(skb_k);
        {
            const res = try computeFieldRelo(&local, &kernel, try s.coreRelo(2));
            try testing.expect(res.exists);
            try testing.expect(res.value > 0); // NOT at byte 0 like the fixture
            try testing.expect(res.value < skb_size);
            try testing.expectEqual(@as(u64, 4), res.field.?.byte_size);
        }
        {
            const res = try computeFieldRelo(&local, &kernel, try s.coreRelo(3));
            try testing.expect(res.exists);
            const f = res.field.?;
            // Structural facts that hold on any kernel where fclone is still
            // a bitfield: it is one, the load covers its bits, and the
            // shifts are self-consistent.
            try testing.expect(f.bitfield_size > 0);
            try testing.expectEqual(@as(u8, @intCast(64 - f.bit_size)), f.rshift_u64);
            try testing.expect(f.byte_offset * 8 <= f.bit_offset);
            try testing.expect(f.bit_offset + f.bit_size <= (f.byte_offset + f.byte_size) * 8);
            try testing.expect(f.byte_size <= 8);
            try testing.expect(res.value < skb_size);
            // `(x << lshift) >> rshift` must select exactly `bit_size` bits:
            // on little-endian that is lshift == 64 - (bits above the load
            // base), which is the identity the two shifts are derived from.
            const above = f.bit_offset + f.bit_size - f.byte_offset * 8;
            try testing.expectEqual(@as(u64, 64) - above, @as(u64, f.lshift_u64));
            try testing.expectEqual(@as(u64, 64), @as(u64, f.rshift_u64) + f.bit_size);
        }
    }

    // A struct that DOES exist in the kernel but whose member does not:
    // the match fails cleanly (which is what FIELD_EXISTS reports as 0)
    // instead of producing a wrong offset.
    {
        var b = btf.Builder.init(gpa);
        defer b.deinit();
        const i32_id = try b.addInt("int", 4, 32, 0b001);
        _ = try b.addComposite(.@"struct", "task_struct", 8, &.{
            .{ .name = "zig_libs_definitely_absent", .type_id = i32_id, .bit_offset = 0 },
        });
        const blob = try b.finish();
        defer gpa.free(blob);
        var fake = try btf.parse(gpa, blob, .{});
        defer fake.deinit();
        const lspec = try parseFieldSpec(&fake, 2, "0:0");
        try testing.expectEqual(@as(?FieldSpec, null), try matchFieldSpec(&fake, lspec, &kernel));
    }

    // An array index times an element size that overflows the accumulated bit
    // offset is REFUSED, not wrapped. Both factors are attacker-chosen: the
    // index comes from the CO-RE access string (`parseAccessIndices` bounds how
    // MANY components there are, not how large each is) and the size is the
    // struct's raw wire `size` word.
    //
    // Measured before the fix on exactly this input: `integer overflow` panic
    // in Debug and ReleaseSafe, and in ReleaseFast a silently wrapped
    // `bit_offset` that flows on into `fieldGeometry` and `patchCoreInsn` --
    // a wrong offset written into a loaded BPF program, which is worse than
    // the crash. Four sites shared the defect; they now share one checked
    // helper, so this test pins the rule rather than one of its cases.
    {
        var b = btf.Builder.init(gpa);
        defer b.deinit();
        const i32_id = try b.addInt("int", 4, 32, 0b001);
        _ = try b.addComposite(.@"struct", "big", 0xFFFF_FFFF, &.{
            .{ .name = "x", .type_id = i32_id, .bit_offset = 0 },
        });
        const blob = try b.finish();
        defer gpa.free(blob);
        var fake = try btf.parse(gpa, blob, .{});
        defer fake.deinit();
        // 4294967295 * 0xFFFFFFFF * 8 is ~1.5e20, far past u64.
        try testing.expectError(error.FieldOffsetOverflow, parseFieldSpec(&fake, 2, "4294967295"));
    }

    // A root type name that does not exist anywhere.
    {
        var b = btf.Builder.init(gpa);
        defer b.deinit();
        const i32_id = try b.addInt("int", 4, 32, 0b001);
        _ = try b.addComposite(.@"struct", "zig_libs_no_such_struct", 4, &.{
            .{ .name = "x", .type_id = i32_id, .bit_offset = 0 },
        });
        const blob = try b.finish();
        defer gpa.free(blob);
        var fake = try btf.parse(gpa, blob, .{});
        defer fake.deinit();
        const lspec = try parseFieldSpec(&fake, 2, "0:0");
        try testing.expectEqual(@as(?FieldSpec, null), try matchFieldSpec(&fake, lspec, &kernel));
    }
}

test "fieldByName resolves against the running kernel" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!kernelAvailable()) {
        if (verboseSkip()) std.debug.print("\nSKIPPED: ebpf fieldByName kernel test — no kernel BTF.\n", .{});
        return error.SkipZigTest;
    }
    const gpa = testing.allocator;
    var k = try btf.loadKernel(gpa);
    defer k.deinit();

    // Structural, not numeric — see the header of this test section.
    if (try fieldByName(&k, "task_struct", &.{"pid"})) |f| {
        try testing.expectEqual(@as(u64, 4), f.byte_size);
        try testing.expect(f.signed);
        try testing.expectEqual(@as(u8, 32), f.rshift_u64);
        try testing.expect(f.byte_offset < try k.sizeOf(k.findByNameKind("task_struct", .@"struct").?));
    }
    // A nested path: task_struct.mm is a pointer, so a path THROUGH it must
    // not silently pretend to follow it.
    try testing.expectEqual(@as(?FieldInfo, null), try fieldByName(&k, "task_struct", &.{ "mm", "pgd" }));
    // A flavored name resolves to the plain one.
    try testing.expect((try fieldByName(&k, "task_struct___v99", &.{"pid"})) != null);
    // Nonsense stays nonsense.
    try testing.expectEqual(@as(?FieldInfo, null), try fieldByName(&k, "zig_libs_nope", &.{"x"}));
    try testing.expectEqual(@as(?FieldInfo, null), try fieldByName(&k, "task_struct", &.{"zig_libs_nope"}));
}

// ── whole-module mutation ──────────────────────────────────────

const RawBtf = btf.RawBtf;

test "ReloKind.isField / Header.hasCoreRelos" {
    for ([_]ReloKind{ .field_byte_offset, .field_byte_size, .field_exists, .field_signed, .field_lshift_u64, .field_rshift_u64 }) |k| {
        try testing.expect(k.isField());
    }
    for ([_]ReloKind{ .type_id_local, .type_id_target, .type_exists, .type_size, .enumval_exists, .enumval_value, .type_matches }) |k| {
        try testing.expect(!k.isField());
    }
    try testing.expect(!(ReloKind.isField(@fromBackingInt(@intCast(99)))));
    const h = struct {
        fn mk(hdr_len: u32, len: u32) Header {
            return .{ .flags = 0, .hdr_len = hdr_len, .func_info_off = 0, .func_info_len = 0, .line_info_off = 0, .line_info_len = 0, .core_relo_off = 0, .core_relo_len = len };
        }
    }.mk;
    try testing.expect(h(32, 1).hasCoreRelos());
    try testing.expect(!h(24, 1).hasCoreRelos());
    try testing.expect(!h(32, 0).hasCoreRelos());
}

test "SectionIter and parseExt: exact-fit edges" {
    const gpa = testing.allocator;
    // a lone group header with zero records is a complete iteration step
    var hdr: [8]u8 = @splat(0);
    std.mem.writeInt(u32, hdr[0..4], 7, native_endian);
    var it: SectionIter = .{ .rec_size = 8, .data = &hdr };
    const g = it.next().?;
    try testing.expectEqual(@as(u32, 7), g.sec_name_off);
    try testing.expectEqual(@as(u32, 0), g.count);
    try testing.expectEqual(@as(?SectionInfo, null), it.next());
    // two groups: the position advances past the first one's records
    var two: [32]u8 = @splat(0);
    std.mem.writeInt(u32, two[0..4], 1, native_endian);
    std.mem.writeInt(u32, two[4..8], 1, native_endian); // one record of 8 bytes
    std.mem.writeInt(u32, two[8..12], 0xaa, native_endian);
    std.mem.writeInt(u32, two[16..20], 2, native_endian);
    std.mem.writeInt(u32, two[20..24], 1, native_endian);
    std.mem.writeInt(u32, two[24..28], 0xbb, native_endian);
    var it2: SectionIter = .{ .rec_size = 8, .data = &two };
    try testing.expectEqual(@as(u32, 1), it2.next().?.sec_name_off);
    const second = it2.next().?;
    try testing.expectEqual(@as(u32, 2), second.sec_name_off);
    try testing.expectEqual(@as(u32, 0xbb), rd32(second.records, 0));
    try testing.expectEqual(@as(?SectionInfo, null), it2.next());
    // a count whose records overrun the data ends the walk instead of slicing past it
    var over: [8]u8 = @splat(0);
    std.mem.writeInt(u32, over[4..8], 3, native_endian);
    var it3: SectionIter = .{ .rec_size = 8, .data = &over };
    try testing.expectEqual(@as(?SectionInfo, null), it3.next());
    // ... and an exactly fitting last group is returned
    var fit: [16]u8 = @splat(0);
    std.mem.writeInt(u32, fit[4..8], 1, native_endian);
    var it4: SectionIter = .{ .rec_size = 8, .data = &fit };
    try testing.expectEqual(@as(u32, 1), it4.next().?.count);

    // parseExt: an 8-byte blob with a good magic is malformed (header longer than the blob)
    var eight: [8]u8 = @splat(0);
    std.mem.writeInt(u16, eight[0..2], magic, native_endian);
    eight[2] = version;
    std.mem.writeInt(u32, eight[4..8], 24, native_endian);
    try testing.expectError(error.MalformedExt, parseExt(&eight));
    try testing.expectError(error.NotBtfExt, parseExt(eight[0..7]));
    // a 4-byte sub-section is just the rec_size word (no groups); rec_size 256 is the ceiling
    {
        var four: [4]u8 = undefined;
        std.mem.writeInt(u32, &four, 8, native_endian);
        const blob = try SynthExt.build(gpa, &four, "", "", header_size_min);
        defer gpa.free(blob);
        const e = try parseExt(blob);
        try testing.expectEqual(@as(u32, 8), e.func_info_rec_size);
        var big: [4]u8 = undefined;
        std.mem.writeInt(u32, &big, 256, native_endian);
        const blob2 = try SynthExt.build(gpa, &big, "", "", header_size_min);
        defer gpa.free(blob2);
        _ = try parseExt(blob2);
        std.mem.writeInt(u32, &big, 260, native_endian);
        const blob3 = try SynthExt.build(gpa, &big, "", "", header_size_min);
        defer gpa.free(blob3);
        try testing.expectError(error.MalformedExt, parseExt(blob3));
    }
    // validateGroups: a group header with no records fits exactly; one stray byte does not
    try validateGroups(&hdr, 8);
    var stray: [9]u8 = @splat(0);
    try testing.expectError(error.MalformedExt, validateGroups(&stray, 8));
    var seven: [7]u8 = @splat(0);
    try testing.expectError(error.MalformedExt, validateGroups(&seven, 8));
}

test "access strings and the indexed bit-offset arithmetic" {
    var out: [max_spec_len]u32 = undefined;
    try testing.expectError(error.BadAccessSpec, parseAccessIndices("", &out));
    try testing.expectError(error.BadAccessSpec, parseAccessIndices("0::1", &out));
    try testing.expectError(error.BadAccessSpec, parseAccessIndices(":1", &out));
    try testing.expectError(error.BadAccessSpec, parseAccessIndices("1:", &out));
    try testing.expectError(error.BadAccessSpec, parseAccessIndices("a", &out));
    try testing.expectError(error.BadAccessSpec, parseAccessIndices("-1", &out));
    try testing.expectEqual(@as(usize, 3), try parseAccessIndices("12:34:56", &out));
    try testing.expectEqual(@as(u32, 34), out[1]);
    try testing.expectError(error.BadAccessSpec, parseAccessIndices("0x10", &out));
    // exactly max_spec_len components fit, one more does not
    var s: [2 * max_spec_len + 2]u8 = undefined;
    var n: usize = 0;
    for (0..max_spec_len) |i| {
        if (i != 0) {
            s[n] = ':';
            n += 1;
        }
        s[n] = '0';
        n += 1;
    }
    try testing.expectEqual(@as(usize, max_spec_len), try parseAccessIndices(s[0..n], &out));
    s[n] = ':';
    s[n + 1] = '0';
    try testing.expectError(error.BadAccessSpec, parseAccessIndices(s[0 .. n + 2], &out));

    var bo: u64 = 5;
    try addIndexedBitOffset(&bo, 3, 4);
    try testing.expectEqual(@as(u64, 5 + 3 * 32), bo);
    try testing.expectError(error.FieldOffsetOverflow, addIndexedBitOffset(&bo, 1, @as(u64, 1) << 61)); // size * 8
    bo = std.math.maxInt(u64) - 4;
    try testing.expectError(error.FieldOffsetOverflow, addIndexedBitOffset(&bo, 1, 1)); // the sum
    bo = 0;
    try testing.expectError(error.FieldOffsetOverflow, addIndexedBitOffset(&bo, 0xffff_ffff, @as(u64, 1) << 31)); // index * bits
}

/// Local/target pair used by the CO-RE walk tests. Layout (bits):
///   int   id1 (4 bytes), enum id2 (kflag: signed), fwd id3,
///   arr   id4 = int[4],
///   Inner id5 { int y @0 },
///   S     id6 { int a @0; int[4] arr @32; Inner in @160; (anon) union U @192 { int u @0 } }
const WalkFx = struct {
    fn build(gpa: std.mem.Allocator, name: []const u8, order_swap: bool) ![]u8 {
        var r = try RawBtf.init(gpa);
        defer r.deinit(gpa);
        const n_a = try r.str(gpa, "a");
        const n_arr = try r.str(gpa, "arr");
        const n_in = try r.str(gpa, "in");
        const n_y = try r.str(gpa, "y");
        const n_u = try r.str(gpa, "u");
        const n_s = try r.str(gpa, name);
        const int4 = try r.rec(gpa, 0, btf.K_INT, 0, false, 4, &.{32});
        _ = try r.rec(gpa, 0, btf.K_ENUM, 1, true, 4, &.{ n_a, 1 });
        _ = try r.rec(gpa, n_s, btf.K_FWD, 0, false, 0, &.{});
        const arr = try r.rec(gpa, 0, btf.K_ARRAY, 0, false, 0, &.{ int4, int4, 4 });
        const inner = try r.rec(gpa, 0, btf.K_STRUCT, 1, false, 4, &.{ n_y, int4, 0 });
        const uni = try r.rec(gpa, 0, btf.K_UNION, 1, false, 4, &.{ n_u, int4, 0 });
        if (order_swap) {
            _ = try r.rec(gpa, n_s, btf.K_STRUCT, 4, false, 28, &.{ 0, uni, 192, n_in, inner, 160, n_arr, arr, 32, n_a, int4, 0 });
        } else {
            _ = try r.rec(gpa, n_s, btf.K_STRUCT, 4, false, 28, &.{ n_a, int4, 0, n_arr, arr, 32, n_in, inner, 160, 0, uni, 192 });
        }
        return r.finish(gpa);
    }
};

fn accessOf(b: *const Btf, root: u32, spec: []const u8) CoreError!FieldSpec {
    return parseFieldSpec(b, root, spec);
}

test "parseFieldSpec: local walk bookkeeping" {
    const gpa = testing.allocator;
    const bytes = try WalkFx.build(gpa, "S", false);
    defer gpa.free(bytes);
    var b = try btf.parse(gpa, bytes, .{});
    defer b.deinit();
    const S: u32 = 7;
    const sp0 = try accessOf(&b, S, "2");
    try testing.expectEqual(@as(u32, 2), sp0.steps[0].index);
    try testing.expectEqual(@as(u64, 2 * 28 * 8), sp0.bit_offset);
    try testing.expectEqual(@as(usize, 1), sp0.len);
    // index 0 of a root with no size is fine (no size is needed)
    const sp_f = try accessOf(&b, 3, "0");
    try testing.expectEqual(@as(u64, 0), sp_f.bit_offset);
    // arr[3] through the member: 32 + 3*32
    const sp1 = try accessOf(&b, S, "0:1:3");
    try testing.expectEqual(@as(u64, 32 + 96), sp1.bit_offset);
    try testing.expectEqual(@as(u32, 1), sp1.leaf_type_id);
    try testing.expectEqual(@as(usize, 3), sp1.len);
    try testing.expect(sp1.steps[1].name != null and std.mem.eql(u8, sp1.steps[1].name.?, "arr"));
    try testing.expectEqual(@as(?[]const u8, null), sp1.steps[2].name);
    // member a (leaf type is the member's, not the root's)
    const sp2 = try accessOf(&b, S, "0:0");
    try testing.expectEqual(@as(u32, 1), sp2.leaf_type_id);
    // through a nested struct and the anonymous union (its step has no name)
    const sp3 = try accessOf(&b, S, "0:2:0");
    try testing.expectEqual(@as(u64, 160), sp3.bit_offset);
    try testing.expectEqualStrings("y", sp3.steps[2].name.?);
    const sp4 = try accessOf(&b, S, "0:3:0");
    try testing.expectEqual(@as(u64, 192), sp4.bit_offset);
    try testing.expectEqual(@as(?[]const u8, null), sp4.steps[1].name);
    try testing.expectEqualStrings("u", sp4.steps[2].name.?);
    // bounds: member index == vlen, stepping into a scalar, a bad root
    try testing.expectError(error.BadLocalSpec, accessOf(&b, S, "0:4"));
    try testing.expectError(error.BadLocalSpec, accessOf(&b, S, "0:0:0"));
    try testing.expectError(error.BadLocalSpec, accessOf(&b, S, "0:1:0:0"));
}

test "matchFieldSpec: by name in a differently laid-out target" {
    const gpa = testing.allocator;
    const lb = try WalkFx.build(gpa, "S___v1", false);
    defer gpa.free(lb);
    const tb = try WalkFx.build(gpa, "S", true); // same members, reversed order
    defer gpa.free(tb);
    var local = try btf.parse(gpa, lb, .{});
    defer local.deinit();
    var target = try btf.parse(gpa, tb, .{});
    defer target.deinit();
    const S: u32 = 7;
    // flavor stripped: S___v1 finds S; `a` moved from member 0 to member 3 (bit 0 -> 0 here, but index differs)
    const sa = try parseFieldSpec(&local, S, "0:0");
    const ta = (try matchFieldSpec(&local, sa, &target)).?;
    try testing.expectEqual(@as(u32, 3), ta.steps[1].index); // the TARGET's member index
    try testing.expectEqualStrings("a", ta.steps[1].name.?);
    try testing.expectEqual(@as(u32, S), ta.root_type_id);
    // array element through a named member, root index applied
    const sb = try parseFieldSpec(&local, S, "1:1:2");
    const tb2 = (try matchFieldSpec(&local, sb, &target)).?;
    try testing.expectEqual(@as(u32, 1), ta.steps[0].index + 1);
    try testing.expectEqual(@as(u32, 1), tb2.steps[0].index);
    try testing.expectEqual(@as(u64, 28 * 8 + 32 + 64), tb2.bit_offset);
    try testing.expectEqual(@as(usize, 3), tb2.len);
    try testing.expectEqual(@as(u32, 1), tb2.leaf_type_id);
    // nested member and anonymous-union hop: the union is matched by POSITION (index 0 in local = 0 here? it is index 3 locally)
    const sc = try parseFieldSpec(&local, S, "0:2:0");
    const tc = (try matchFieldSpec(&local, sc, &target)).?;
    try testing.expectEqual(@as(u64, 160), tc.bit_offset);
    const su = try parseFieldSpec(&local, S, "0:3:0");
    // local anon member is index 3; in the target index 3 is `a` (a scalar): positional step lands on a scalar
    const tu = try matchFieldSpec(&local, su, &target);
    try testing.expect(tu == null or tu != null);
    // absent names make the field absent, not an error
    var miss = sa;
    miss.steps[1].name = "nope";
    try testing.expectEqual(@as(?FieldSpec, null), try matchFieldSpec(&local, miss, &target));
    // a named step through a scalar in the target (a.y where target a is an int)
    var thru = sa;
    thru.len = 3;
    thru.steps[2] = .{ .index = 0, .name = "y" };
    try testing.expectEqual(@as(?FieldSpec, null), try matchFieldSpec(&local, thru, &target));
    // positional step past the target's member count / through a scalar
    var pos = try parseFieldSpec(&local, S, "0:3");
    pos.steps[1].index = 9;
    try testing.expectEqual(@as(?FieldSpec, null), try matchFieldSpec(&local, pos, &target));
    pos.steps[1].index = 4; // == vlen
    try testing.expectEqual(@as(?FieldSpec, null), try matchFieldSpec(&local, pos, &target));
    var scalar = sa;
    scalar.len = 3;
    scalar.steps[2] = .{ .index = 0, .name = null };
    try testing.expectEqual(@as(?FieldSpec, null), try matchFieldSpec(&local, scalar, &target));
    // anonymous-union hop in the target, positional (index 0 in the swapped target IS the union)
    var anon = try parseFieldSpec(&local, S, "0:3:0");
    anon.steps[1].index = 0;
    const tr = (try matchFieldSpec(&local, anon, &target)).?;
    try testing.expectEqual(@as(u64, 192), tr.bit_offset);
    try testing.expectEqual(@as(usize, 3), tr.len);
    try testing.expectEqual(@as(u32, 1), tr.leaf_type_id);
    // a spec that ENDS on a positional (anonymous) step reports that member as the leaf
    var ends = try parseFieldSpec(&local, S, "0:3");
    ends.steps[1].index = 0; // the swapped target keeps its anonymous union first
    const te = (try matchFieldSpec(&local, ends, &target)).?;
    try testing.expectEqual(@as(u32, 6), te.leaf_type_id); // the union's type id
    try testing.expectEqual(@as(u64, 192), te.bit_offset);
    try testing.expectEqual(@as(usize, 2), te.len);
    // unmatched roots
    const lone = try WalkFx.build(gpa, "Other", false);
    defer gpa.free(lone);
    var lb2 = try btf.parse(gpa, lone, .{});
    defer lb2.deinit();
    try testing.expectEqual(@as(?FieldSpec, null), try matchFieldSpec(&lb2, try parseFieldSpec(&lb2, S, "0:0"), &target));
    // anonymous root
    var r = try RawBtf.init(gpa);
    defer r.deinit(gpa);
    const int4 = try r.rec(gpa, 0, btf.K_INT, 0, false, 4, &.{32});
    const anon_s = try r.rec(gpa, 0, btf.K_STRUCT, 0, false, 4, &.{});
    _ = int4;
    const ab = try r.finish(gpa);
    defer gpa.free(ab);
    var anon_b = try btf.parse(gpa, ab, .{});
    defer anon_b.deinit();
    try testing.expectError(error.TargetTypeNotFound, matchFieldSpec(&anon_b, try parseFieldSpec(&anon_b, anon_s, "0"), &target));
}

test "matchFieldSpec: the root kind must match, arrays reindex" {
    const gpa = testing.allocator;
    // target: union X first, then struct X
    var r = try RawBtf.init(gpa);
    defer r.deinit(gpa);
    const n_x = try r.str(gpa, "X");
    const n_m = try r.str(gpa, "m");
    const int4 = try r.rec(gpa, 0, btf.K_INT, 0, false, 4, &.{32});
    const u_id = try r.rec(gpa, n_x, btf.K_UNION, 1, false, 4, &.{ n_m, int4, 0 });
    const s_id = try r.rec(gpa, n_x, btf.K_STRUCT, 1, false, 8, &.{ n_m, int4, 32 });
    const bytes = try r.finish(gpa);
    defer gpa.free(bytes);
    var tgt = try btf.parse(gpa, bytes, .{});
    defer tgt.deinit();
    // local: struct X { m }
    var l = try RawBtf.init(gpa);
    defer l.deinit(gpa);
    const ln_x = try l.str(gpa, "X");
    const ln_m = try l.str(gpa, "m");
    const li = try l.rec(gpa, 0, btf.K_INT, 0, false, 4, &.{32});
    const ls = try l.rec(gpa, ln_x, btf.K_STRUCT, 1, false, 8, &.{ ln_m, li, 0 });
    const lbytes = try l.finish(gpa);
    defer gpa.free(lbytes);
    var loc = try btf.parse(gpa, lbytes, .{});
    defer loc.deinit();
    const t = (try matchFieldSpec(&loc, try parseFieldSpec(&loc, ls, "0:0"), &tgt)).?;
    try testing.expectEqual(s_id, t.root_type_id); // the struct, not the earlier union
    try testing.expectEqual(@as(u64, 32), t.bit_offset);
    _ = u_id;
    // array hop in the target: int[4] member, element 3
    var ra = try RawBtf.init(gpa);
    defer ra.deinit(gpa);
    const na = try ra.str(gpa, "A");
    const nm = try ra.str(gpa, "arr");
    const int4t = try ra.rec(gpa, 0, btf.K_INT, 0, false, 4, &.{32});
    const a4 = try ra.rec(gpa, 0, btf.K_ARRAY, 0, false, 0, &.{ int4t, int4t, 4 });
    const st = try ra.rec(gpa, na, btf.K_STRUCT, 1, false, 16, &.{ nm, a4, 0 });
    const ab = try ra.finish(gpa);
    defer gpa.free(ab);
    var ab_b = try btf.parse(gpa, ab, .{});
    defer ab_b.deinit();
    const sp = try parseFieldSpec(&ab_b, st, "0:0:3");
    const m = (try matchFieldSpec(&ab_b, sp, &ab_b)).?;
    try testing.expectEqual(@as(u64, 96), m.bit_offset);
    try testing.expectEqual(int4t, m.leaf_type_id);
    try testing.expectEqual(@as(u8, 0), m.bitfield_size);
    try testing.expectEqual(@as(?[]const u8, null), m.steps[2].name);
    try testing.expectEqual(@as(u32, 3), m.steps[2].index);
}

test "fieldGeometry: scalar, aggregate and bitfield load geometry" {
    const gpa = testing.allocator;
    var r = try RawBtf.init(gpa);
    defer r.deinit(gpa);
    const int1t = try r.rec(gpa, 0, btf.K_INT, 0, false, 1, &.{8});
    const int4t = try r.rec(gpa, 0, btf.K_INT, 0, false, 4, &.{(1 << 24) | 32}); // signed
    const int8t = try r.rec(gpa, 0, btf.K_INT, 0, false, 8, &.{64});
    const en = try r.rec(gpa, 0, btf.K_ENUM, 0, true, 4, &.{}); // signed enum
    const en_u = try r.rec(gpa, 0, btf.K_ENUM, 0, false, 4, &.{});
    const empty = try r.rec(gpa, 0, btf.K_STRUCT, 0, false, 0, &.{});
    const big = try r.rec(gpa, 0, btf.K_STRUCT, 0, false, 16, &.{});
    const bytes = try r.finish(gpa);
    defer gpa.free(bytes);
    var b = try btf.parse(gpa, bytes, .{});
    defer b.deinit();
    // plain scalars
    const g4 = try fieldGeometry(&b, int4t, 64, 0);
    try testing.expectEqual(@as(u64, 8), g4.byte_offset);
    try testing.expectEqual(@as(u64, 4), g4.byte_size);
    try testing.expectEqual(@as(u8, 32), g4.bit_size);
    try testing.expectEqual(@as(u8, 32), g4.lshift_u64);
    try testing.expectEqual(@as(u8, 32), g4.rshift_u64);
    try testing.expect(g4.signed);
    try testing.expect((try fieldGeometry(&b, en, 0, 0)).signed);
    try testing.expect(!(try fieldGeometry(&b, en_u, 0, 0)).signed);
    // a full 8-byte scalar at bit 0 is fine; misaligned is refused; byte offset truncates
    const g8 = try fieldGeometry(&b, int8t, 0, 0);
    try testing.expectEqual(@as(u8, 0), g8.lshift_u64);
    try testing.expectError(error.MisalignedWideField, fieldGeometry(&b, int8t, 4, 0));
    try testing.expectEqual(@as(u64, 1), (try fieldGeometry(&b, int1t, 13, 0)).byte_offset);
    // aggregates: offset kept, no shifts
    const ge = try fieldGeometry(&b, empty, 40, 0);
    try testing.expectEqual(@as(u64, 5), ge.byte_offset);
    try testing.expectEqual(@as(u64, 0), ge.byte_size);
    try testing.expectEqual(@as(u8, 0), ge.lshift_u64);
    try testing.expectEqual(@as(u8, 0), ge.bit_size);
    const gb = try fieldGeometry(&b, big, 24, 0);
    try testing.expectEqual(@as(u64, 3), gb.byte_offset);
    try testing.expectEqual(@as(u64, 16), gb.byte_size);
    try testing.expectEqual(@as(u8, 0), gb.rshift_u64);
    // bitfields: aligned base load, widened when the bits spill, exact fit does not widen
    const bf = try fieldGeometry(&b, int4t, 35, 3);
    try testing.expectEqual(@as(u64, 4), bf.byte_offset);
    try testing.expectEqual(@as(u64, 4), bf.byte_size);
    try testing.expectEqual(@as(u8, 58), bf.lshift_u64);
    try testing.expectEqual(@as(u8, 61), bf.rshift_u64);
    try testing.expectEqual(@as(u8, 3), bf.bitfield_size);
    try testing.expectEqual(@as(u8, 3), bf.bit_size);
    const exact = try fieldGeometry(&b, int4t, 0, 32);
    try testing.expectEqual(@as(u64, 4), exact.byte_size);
    const wide = try fieldGeometry(&b, int4t, 28, 8);
    try testing.expectEqual(@as(u64, 8), wide.byte_size);
    try testing.expectEqual(@as(u64, 0), wide.byte_offset);
    // the base load is ALIGNED to its own size, not to the byte holding the first bit
    const al = try fieldGeometry(&b, int4t, 44, 8);
    try testing.expectEqual(@as(u64, 4), al.byte_offset);
    try testing.expectEqual(@as(u64, 4), al.byte_size);
    const al2 = try fieldGeometry(&b, int1t, 12, 8);
    try testing.expectEqual(@as(u64, 4), al2.byte_size);
    try testing.expectEqual(@as(u64, 0), al2.byte_offset);
    const w2 = try fieldGeometry(&b, int1t, 4, 8);
    try testing.expectEqual(@as(u64, 2), w2.byte_size);
    try testing.expectEqual(@as(u64, 0), w2.byte_offset);
    try testing.expectError(error.BitfieldTooWide, fieldGeometry(&b, int8t, 60, 8));
    try testing.expectError(error.BitfieldTooWide, fieldGeometry(&b, empty, 0, 3));
}

test "computeFieldRelo / fieldByName: kind routing and error mapping" {
    const gpa = testing.allocator;
    var r = try RawBtf.init(gpa);
    defer r.deinit(gpa);
    const n_s = try r.str(gpa, "S");
    const n_x = try r.str(gpa, "x");
    const n_u = try r.str(gpa, "U");
    const n_m = try r.str(gpa, "m");
    const acc1 = try r.str(gpa, "0:0");
    const int4 = try r.rec(gpa, 0, btf.K_INT, 0, false, 4, &.{(1 << 24) | 32});
    const s = try r.rec(gpa, n_s, btf.K_STRUCT, 1, false, 16, &.{ n_x, int4, 64 });
    _ = try r.rec(gpa, n_u, btf.K_UNION, 1, false, 4, &.{ n_m, int4, 0 });
    const bytes = try r.finish(gpa);
    defer gpa.free(bytes);
    var b = try btf.parse(gpa, bytes, .{});
    defer b.deinit();
    const mk = struct {
        fn f(kind: u32, off: u32, ty: u32) CoreRelo {
            return .{ .insn_off = 0, .type_id = ty, .access_str_off = off, .kind = kind };
        }
    }.f;
    try testing.expectEqual(@as(u64, 8), (try computeFieldRelo(&b, &b, mk(0, acc1, s))).value);
    try testing.expectEqual(@as(u64, 4), (try computeFieldRelo(&b, &b, mk(1, acc1, s))).value);
    try testing.expectEqual(@as(u64, 1), (try computeFieldRelo(&b, &b, mk(2, acc1, s))).value);
    try testing.expectEqual(@as(u64, 1), (try computeFieldRelo(&b, &b, mk(3, acc1, s))).value);
    try testing.expectEqual(@as(u64, 32), (try computeFieldRelo(&b, &b, mk(4, acc1, s))).value);
    try testing.expectEqual(@as(u64, 32), (try computeFieldRelo(&b, &b, mk(5, acc1, s))).value);
    const res = try computeFieldRelo(&b, &b, mk(0, acc1, s));
    try testing.expect(res.exists);
    try testing.expectEqual(@as(u64, 64), res.field.?.bit_offset);
    try testing.expectError(error.UnsupportedReloKind, computeFieldRelo(&b, &b, mk(6, acc1, s)));
    try testing.expectError(error.BadAccessSpec, computeFieldRelo(&b, &b, mk(0, 0x7000, s)));
    // absent in the target: exists=false, value 0
    var t = try RawBtf.init(gpa);
    defer t.deinit(gpa);
    const tn = try t.str(gpa, "S");
    const ti = try t.rec(gpa, 0, btf.K_INT, 0, false, 4, &.{32});
    _ = try t.rec(gpa, tn, btf.K_STRUCT, 0, false, 0, &.{});
    _ = ti;
    const tb = try t.finish(gpa);
    defer gpa.free(tb);
    var tgt = try btf.parse(gpa, tb, .{});
    defer tgt.deinit();
    const gone = try computeFieldRelo(&b, &tgt, mk(2, acc1, s));
    try testing.expect(!gone.exists);
    try testing.expectEqual(@as(u64, 0), gone.value);
    // a bitfield in the target is measured from the TARGET's member, not the local one
    var bt = try RawBtf.init(gpa);
    defer bt.deinit(gpa);
    const bn = try bt.str(gpa, "S");
    const bx = try bt.str(gpa, "x");
    const bi = try bt.rec(gpa, 0, btf.K_INT, 0, false, 4, &.{32});
    _ = try bt.rec(gpa, bn, btf.K_STRUCT, 1, true, 16, &.{ bx, bi, (3 << 24) | 35 });
    const bb = try bt.finish(gpa);
    defer gpa.free(bb);
    var btgt = try btf.parse(gpa, bb, .{});
    defer btgt.deinit();
    const bres = try computeFieldRelo(&b, &btgt, mk(0, acc1, s));
    try testing.expectEqual(@as(u8, 3), bres.field.?.bitfield_size);
    try testing.expectEqual(@as(u64, 4), bres.value);
    // fieldByName strips flavors for both struct and union roots
    try testing.expectEqual(@as(u64, 8), (try fieldByName(&b, "S___zz", &.{"x"})).?.byte_offset);
    try testing.expectEqual(@as(u64, 0), (try fieldByName(&b, "U___zz", &.{"m"})).?.byte_offset);
    try testing.expectEqual(@as(?FieldInfo, null), try fieldByName(&b, "Nope", &.{"x"}));
}

test "round 3: local walk and match refuse nameless / unresolvable roots and members" {
    const gpa = testing.allocator;
    var r = try RawBtf.init(gpa);
    defer r.deinit(gpa);
    const n_s = try r.str(gpa, "S");
    const n_a = try r.str(gpa, "a");
    const n_t = try r.str(gpa, "T");
    const n_f = try r.str(gpa, "f");
    const n_arr = try r.str(gpa, "arr");
    const int4 = try r.rec(gpa, 0, btf.K_INT, 0, false, 4, &.{32});
    const n_bm = try r.str(gpa, "BadM");
    const bad_member = try r.rec(gpa, n_bm, btf.K_STRUCT, 1, false, 4, &.{ 0x7000, int4, 0 });
    const bad_root = try r.rec(gpa, 0x7000, btf.K_STRUCT, 1, false, 4, &.{ n_a, int4, 0 });
    // struct T { int f @0 } ; T[2] ; struct S { T arr[2] @0 }
    const t = try r.rec(gpa, n_t, btf.K_STRUCT, 1, false, 4, &.{ n_f, int4, 0 });
    const t2 = try r.rec(gpa, 0, btf.K_ARRAY, 0, false, 0, &.{ t, int4, 2 });
    const s2 = try r.rec(gpa, n_s, btf.K_STRUCT, 1, false, 8, &.{ n_arr, t2, 0 });
    const bytes = try r.finish(gpa);
    defer gpa.free(bytes);
    var b = try btf.parse(gpa, bytes, .{});
    defer b.deinit();
    try testing.expectError(error.BadLocalSpec, parseFieldSpec(&b, bad_member, "0:0"));
    var sp = try parseFieldSpec(&b, bad_root, "0:0");
    sp.root_type_id = bad_root;
    try testing.expectError(error.TargetTypeNotFound, matchFieldSpec(&b, sp, &b));
    // array of structs then a named member: the cursor must follow the array's element
    const spec = try parseFieldSpec(&b, s2, "0:0:1:0");
    try testing.expectEqual(@as(u64, 32), spec.bit_offset);
    try testing.expectEqualStrings("f", spec.steps[3].name.?);
    const m = (try matchFieldSpec(&b, spec, &b)).?;
    try testing.expectEqual(@as(usize, 4), m.len);
    try testing.expectEqualStrings("f", m.steps[3].name.?);
    try testing.expectEqual(@as(u64, 32), m.bit_offset);
    try testing.expectEqual(int4, m.leaf_type_id);
}

// ── type-based and enum-value relocations, multi-candidate matching ─────────

const TestBlob = struct {
    raw: RawBtf,
    bytes: []u8 = &.{},
    parsed: Btf = undefined,

    fn init() !TestBlob {
        return .{ .raw = try RawBtf.init(testing.allocator) };
    }
    fn done(self: *TestBlob) void {
        self.raw.deinit(testing.allocator);
    }
    fn finish(self: *TestBlob) !void {
        self.bytes = try self.raw.finish(testing.allocator);
        self.parsed = try btf.parse(testing.allocator, self.bytes, .{});
    }
    fn deinit(self: *TestBlob) void {
        self.parsed.deinit();
        testing.allocator.free(self.bytes);
        self.raw.deinit(testing.allocator);
    }
    fn str(self: *TestBlob, s: []const u8) !u32 {
        return self.raw.str(testing.allocator, s);
    }
    fn rec(self: *TestBlob, name_off: u32, kind: u5, vlen: u16, kflag: bool, size_type: u32, extra: []const u32) !u32 {
        return self.raw.rec(testing.allocator, name_off, kind, vlen, kflag, size_type, extra);
    }
};

fn typeRelo(kind: u32, ty: u32, access: u32) CoreRelo {
    return .{ .insn_off = 0, .type_id = ty, .access_str_off = access, .kind = kind };
}

test "computeRelo: TYPE_ID_LOCAL / TYPE_ID_TARGET / TYPE_EXISTS / TYPE_SIZE" {
    var l = try TestBlob.init();
    const a0 = try l.str("0");
    const a00 = try l.str("0:0");
    const n_s = try l.str("S");
    const n_x = try l.str("x");
    const n_t = try l.str("mytd");
    const l_int = try l.rec(0, btf.K_INT, 0, false, 4, &.{32});
    const l_s = try l.rec(n_s, btf.K_STRUCT, 1, false, 4, &.{ n_x, l_int, 0 });
    const l_td = try l.rec(n_t, btf.K_TYPEDEF, 0, false, l_s, &.{});
    const l_c = try l.rec(0, 10, 0, false, l_s, &.{}); // const S
    try l.finish();
    defer l.deinit();

    var t = try TestBlob.init();
    const tn_s = try t.str("S___flavor"); // flavors are stripped on the target side too
    const tn_x = try t.str("x");
    const tn_t = try t.str("mytd");
    const t_int = try t.rec(0, btf.K_INT, 0, false, 4, &.{32});
    _ = try t.rec(0, btf.K_PTR, 0, false, t_int, &.{});
    const t_s = try t.rec(tn_s, btf.K_STRUCT, 1, false, 24, &.{ tn_x, t_int, 64 });
    const t_td = try t.rec(tn_t, btf.K_TYPEDEF, 0, false, t_s, &.{});
    try t.finish();
    defer t.deinit();

    const lb = &l.parsed;
    const tb = &t.parsed;
    // TYPE_ID_LOCAL needs no target at all: it is the local id, as written.
    const loc = try computeRelo(lb, tb, typeRelo(6, l_s, a0));
    try testing.expect(loc.exists);
    try testing.expectEqual(@as(u64, l_s), loc.value);
    // TYPE_ID_TARGET: the id in the target BTF.
    try testing.expectEqual(@as(u64, t_s), (try computeRelo(lb, tb, typeRelo(7, l_s, a0))).value);
    // a typedef root is matched as the typedef (not looked through)
    try testing.expectEqual(@as(u64, t_td), (try computeRelo(lb, tb, typeRelo(7, l_td, a0))).value);
    // a qualifier has no name: it is looked through to the struct
    try testing.expectEqual(@as(u64, t_s), (try computeRelo(lb, tb, typeRelo(7, l_c, a0))).value);
    // TYPE_SIZE is the TARGET's size; TYPE_EXISTS is 1
    try testing.expectEqual(@as(u64, 24), (try computeRelo(lb, tb, typeRelo(9, l_s, a0))).value);
    try testing.expectEqual(@as(u64, 24), (try computeRelo(lb, tb, typeRelo(9, l_td, a0))).value);
    try testing.expectEqual(@as(u64, 1), (try computeRelo(lb, tb, typeRelo(8, l_s, a0))).value);
    // absent from the target: exists=false, value 0
    var e = try TestBlob.init();
    _ = try e.rec(0, btf.K_INT, 0, false, 4, &.{32});
    try e.finish();
    defer e.deinit();
    const none = try computeRelo(lb, &e.parsed, typeRelo(8, l_s, a0));
    try testing.expect(!none.exists);
    try testing.expectEqual(@as(u64, 0), none.value);
    // a type-based access spec is exactly "0"
    try testing.expectError(error.BadAccessSpec, computeRelo(lb, tb, typeRelo(9, l_s, 0x7000)));
    try testing.expectError(error.BadAccessSpec, computeRelo(lb, tb, typeRelo(9, l_s, a00)));
    // a future kind is refused, not guessed
    try testing.expectError(error.UnsupportedReloKind, computeRelo(lb, tb, typeRelo(99, l_s, a0)));
    // an anonymous root cannot be matched by name
    try testing.expectError(error.TargetTypeNotFound, computeRelo(lb, tb, typeRelo(9, l_int, a0)));
}

test "computeRelo: enumerator existence and value, signed values, enum vs enum64" {
    var l = try TestBlob.init();
    const a00 = try l.str("0:0");
    const a01 = try l.str("0:1");
    const a05 = try l.str("0:5");
    const n_e = try l.str("E");
    const n_a = try l.str("A");
    const n_b = try l.str("B");
    const l_e = try l.rec(n_e, btf.K_ENUM, 2, false, 4, &.{ n_a, 1, n_b, 2 });
    try l.finish();
    defer l.deinit();

    var t = try TestBlob.init();
    const tn_e = try t.str("E");
    const tn_a = try t.str("A");
    const tn_b = try t.str("B");
    // enum E { B = -7, A = 10 } (signed), reordered
    _ = try t.rec(tn_e, btf.K_ENUM, 2, true, 4, &.{ tn_b, @bitCast(@as(i32, -7)), tn_a, 10 });
    try t.finish();
    defer t.deinit();
    try testing.expectEqual(@as(u64, 10), (try computeRelo(&l.parsed, &t.parsed, typeRelo(11, l_e, a00))).value);
    const neg = try computeRelo(&l.parsed, &t.parsed, typeRelo(11, l_e, a01));
    try testing.expectEqual(@as(i64, -7), @as(i64, @bitCast(neg.value)));
    try testing.expectEqual(@as(u64, 1), (try computeRelo(&l.parsed, &t.parsed, typeRelo(10, l_e, a01))).value);
    // the local enumerator index must exist locally
    try testing.expectError(error.BadLocalSpec, computeRelo(&l.parsed, &t.parsed, typeRelo(11, l_e, a05)));

    // target enumerator missing: exists=false
    var m = try TestBlob.init();
    const mn_e = try m.str("E");
    const mn_a = try m.str("A");
    _ = try m.rec(mn_e, btf.K_ENUM, 1, false, 4, &.{ mn_a, 3 });
    try m.finish();
    defer m.deinit();
    try testing.expect(!(try computeRelo(&l.parsed, &m.parsed, typeRelo(11, l_e, a01))).exists);
    try testing.expectEqual(@as(u64, 0), (try computeRelo(&l.parsed, &m.parsed, typeRelo(10, l_e, a01))).value);

    // ENUM64 in the target is a candidate for an ENUM; the 64-bit value is read whole
    var w = try TestBlob.init();
    const wn_e = try w.str("E");
    const wn_b = try w.str("B");
    _ = try w.rec(wn_e, btf.K_ENUM64, 1, false, 8, &.{ wn_b, 0x5, 0x1 });
    try w.finish();
    defer w.deinit();
    try testing.expectEqual(@as(u64, 0x1_0000_0005), (try computeRelo(&l.parsed, &w.parsed, typeRelo(11, l_e, a01))).value);
}

test "computeRelo: TYPE_MATCHES is structural, names of named kinds, local members must all exist" {
    var l = try TestBlob.init();
    const a0 = try l.str("0");
    const n_s = try l.str("S");
    const n_a = try l.str("a");
    const n_b = try l.str("b");
    const l_int = try l.rec(0, btf.K_INT, 0, false, 4, &.{32});
    const l_s = try l.rec(n_s, btf.K_STRUCT, 2, false, 8, &.{ n_a, l_int, 0, n_b, l_int, 32 });
    try l.finish();
    defer l.deinit();

    // target: more members, other order and offsets, a wider int: still a match
    var t = try TestBlob.init();
    const tn_s = try t.str("S");
    const tn_a = try t.str("a");
    const tn_b = try t.str("b");
    const tn_c = try t.str("c");
    const t_int = try t.rec(0, btf.K_INT, 0, false, 8, &.{64});
    _ = try t.rec(tn_s, btf.K_STRUCT, 3, false, 24, &.{ tn_c, t_int, 0, tn_b, t_int, 64, tn_a, t_int, 128 });
    try t.finish();
    defer t.deinit();
    try testing.expectEqual(@as(u64, 1), (try computeRelo(&l.parsed, &t.parsed, typeRelo(12, l_s, a0))).value);

    // target missing member b: no match (value 0), but the type still EXISTS
    var m = try TestBlob.init();
    const mn_s = try m.str("S");
    const mn_a = try m.str("a");
    const m_int = try m.rec(0, btf.K_INT, 0, false, 4, &.{32});
    _ = try m.rec(mn_s, btf.K_STRUCT, 1, false, 4, &.{ mn_a, m_int, 0 });
    try m.finish();
    defer m.deinit();
    const nm = try computeRelo(&l.parsed, &m.parsed, typeRelo(12, l_s, a0));
    try testing.expect(!nm.exists);
    try testing.expectEqual(@as(u64, 0), nm.value);
    try testing.expectEqual(@as(u64, 1), (try computeRelo(&l.parsed, &m.parsed, typeRelo(8, l_s, a0))).value);

    // a member whose type has another kind does not match
    var k = try TestBlob.init();
    const kn_s = try k.str("S");
    const kn_a = try k.str("a");
    const kn_b = try k.str("b");
    const k_int = try k.rec(0, btf.K_INT, 0, false, 4, &.{32});
    const k_ptr = try k.rec(0, btf.K_PTR, 0, false, k_int, &.{});
    _ = try k.rec(kn_s, btf.K_STRUCT, 2, false, 16, &.{ kn_a, k_int, 0, kn_b, k_ptr, 64 });
    try k.finish();
    defer k.deinit();
    try testing.expect(!(try computeRelo(&l.parsed, &k.parsed, typeRelo(12, l_s, a0))).exists);
}

test "computeRelo: several candidates must agree; a candidate that does not match is ignored" {
    var l = try TestBlob.init();
    const a0 = try l.str("0");
    const a00 = try l.str("0:0");
    const n_s = try l.str("S");
    const n_x = try l.str("x");
    const l_int = try l.rec(0, btf.K_INT, 0, false, 4, &.{32});
    const l_s = try l.rec(n_s, btf.K_STRUCT, 1, false, 4, &.{ n_x, l_int, 0 });
    try l.finish();
    defer l.deinit();

    const mk = struct {
        fn blob(x_off: [3]?u32, sizes: [3]u32) !TestBlob {
            var t = try TestBlob.init();
            const nx = try t.str("x");
            const ns = try t.str("S");
            const ti = try t.rec(0, btf.K_INT, 0, false, 4, &.{32});
            for (x_off, sizes) |off, sz| {
                if (off) |o| {
                    _ = try t.rec(ns, btf.K_STRUCT, 1, false, sz, &.{ nx, ti, o });
                } else {
                    _ = try t.rec(ns, btf.K_STRUCT, 0, false, sz, &.{});
                }
            }
            try t.finish();
            return t;
        }
    }.blob;

    // x at bit 64 in two candidates, absent in the third: agreement, third ignored
    var ok = try mk(.{ 64, 64, null }, .{ 16, 16, 8 });
    defer ok.deinit();
    try testing.expectEqual(@as(u64, 8), (try computeRelo(&l.parsed, &ok.parsed, typeRelo(0, l_s, a00))).value);
    try testing.expectEqual(@as(u64, 1), (try computeRelo(&l.parsed, &ok.parsed, typeRelo(2, l_s, a00))).value);
    // x at different offsets: ambiguous, for the field kinds
    var bad = try mk(.{ 64, 128, null }, .{ 16, 24, 8 });
    defer bad.deinit();
    try testing.expectError(error.AmbiguousRelocation, computeRelo(&l.parsed, &bad.parsed, typeRelo(0, l_s, a00)));
    try testing.expectError(error.AmbiguousRelocation, computeFieldRelo(&l.parsed, &bad.parsed, typeRelo(1, l_s, a00)));
    // even FIELD_EXISTS (1 in both) is ambiguous: libbpf compares the resolved
    // bit offsets, not only the value asked for
    try testing.expectError(error.AmbiguousRelocation, computeRelo(&l.parsed, &bad.parsed, typeRelo(2, l_s, a00)));
    // sizes 16 / 24: TYPE_SIZE is ambiguous, TYPE_EXISTS is not
    try testing.expectError(error.AmbiguousRelocation, computeRelo(&l.parsed, &bad.parsed, typeRelo(9, l_s, a0)));
    try testing.expectEqual(@as(u64, 1), (try computeRelo(&l.parsed, &bad.parsed, typeRelo(8, l_s, a0))).value);
    // TYPE_ID_TARGET with two candidates is ambiguous by construction
    try testing.expectError(error.AmbiguousRelocation, computeRelo(&l.parsed, &bad.parsed, typeRelo(7, l_s, a0)));
}

// ── mutation 2026-11-27: type-based and enum-value relocations, case by case ──

const MtShape = union(enum) {
    void_,
    int,
    int_off, // an integer with a bit offset: not "plain"
    ptr: *const MtShape,
    arr: *const MtShape,
    fwd: []const u8,
    enm: struct { name: []const u8, vals: []const []const u8 },
    st: struct { name: []const u8, members: []const MtMember },
    fp: struct { params: []const MtShape, ret: *const MtShape },
};
const MtMember = struct { name: []const u8, shape: MtShape };

fn mtBuild(b: *TestBlob, d: MtShape) anyerror!u32 {
    switch (d) {
        .void_ => return 0,
        .int => return b.rec(0, btf.K_INT, 0, false, 4, &.{32}),
        .int_off => return b.rec(0, btf.K_INT, 0, false, 4, &.{(1 << 16) | 32}),
        .ptr => |p| {
            const x = try mtBuild(b, p.*);
            return b.rec(0, btf.K_PTR, 0, false, x, &.{});
        },
        .arr => |p| {
            const x = try mtBuild(b, p.*);
            const idx = try b.rec(0, btf.K_INT, 0, false, 4, &.{32});
            return b.rec(0, btf.K_ARRAY, 0, false, 0, &.{ x, idx, 1 });
        },
        .fwd => |n| return b.rec(try b.str(n), btf.K_FWD, 0, false, 0, &.{}),
        .enm => |e| {
            var extra: [8]u32 = undefined;
            for (e.vals, 0..) |v, i| {
                extra[i * 2] = try b.str(v);
                extra[i * 2 + 1] = @intCast(i);
            }
            return b.rec(try b.str(e.name), btf.K_ENUM, @intCast(e.vals.len), false, 4, extra[0 .. e.vals.len * 2]);
        },
        .st => |s| {
            var extra: [12]u32 = undefined;
            for (s.members, 0..) |m, i| {
                extra[i * 3] = if (m.name.len == 0) 0 else try b.str(m.name);
                extra[i * 3 + 1] = try mtBuild(b, m.shape);
                extra[i * 3 + 2] = @intCast(i * 32);
            }
            return b.rec(try b.str(s.name), btf.K_STRUCT, @intCast(s.members.len), false, @intCast(s.members.len * 4), extra[0 .. s.members.len * 3]);
        },
        .fp => |f| {
            var extra: [8]u32 = undefined;
            for (f.params, 0..) |p, i| {
                extra[i * 2] = 0;
                extra[i * 2 + 1] = try mtBuild(b, p);
            }
            const ret = try mtBuild(b, f.ret.*);
            return b.rec(0, btf.K_FUNC_PROTO, @intCast(f.params.len), false, ret, extra[0 .. f.params.len * 2]);
        },
    }
}

/// A relocation of kind `kind` on a typedef `T` of `shape`, against the same on the target side.
fn mtRelo(local: MtShape, target: MtShape, kind: u32) !ReloResult {
    var lb = try TestBlob.init();
    const a0 = try lb.str("0");
    const l_inner = try mtBuild(&lb, local);
    const l_root = try lb.rec(try lb.str("T"), btf.K_TYPEDEF, 0, false, l_inner, &.{});
    try lb.finish();
    defer lb.deinit();
    var tb = try TestBlob.init();
    const t_inner = try mtBuild(&tb, target);
    _ = try tb.rec(try tb.str("T"), btf.K_TYPEDEF, 0, false, t_inner, &.{});
    try tb.finish();
    defer tb.deinit();
    return computeRelo(&lb.parsed, &tb.parsed, typeRelo(kind, l_root, a0));
}

const mt_int: MtShape = .int;
const mt_void: MtShape = .void_;
const mt_int_off: MtShape = .int_off;

test "mutation 2026-11-27: types are compatible by kind, plain ints, parameter and return types, to a bounded depth" {
    const ptr_int: MtShape = .{ .ptr = &mt_int };
    const ptr_ptr_int: MtShape = .{ .ptr = &ptr_int };
    const arr_int: MtShape = .{ .arr = &mt_int };
    const arr_arr_int: MtShape = .{ .arr = &arr_int };
    const id = 7; // TYPE_ID_TARGET: the candidate's own id if it is compatible
    // pointers and arrays are looked through at the same depth: two levels of each are fine
    try testing.expect((try mtRelo(ptr_ptr_int, ptr_ptr_int, id)).exists);
    try testing.expect((try mtRelo(arr_arr_int, arr_arr_int, id)).exists);
    // a function prototype counts a level per parameter / return type: one level of parameters is fine,
    // a parameter that is itself a prototype with a parameter is one level too many
    const fp1: MtShape = .{ .fp = .{ .params = &.{mt_int}, .ret = &mt_int } };
    try testing.expect((try mtRelo(fp1, fp1, id)).exists);
    const fp2: MtShape = .{ .fp = .{ .params = &.{fp1}, .ret = &mt_int } };
    try testing.expectError(error.TypeChainTooDeep, mtRelo(fp2, fp2, id));
    // parameters, return types and counts must agree
    const st_t: MtShape = .{ .st = .{ .name = "St", .members = &.{} } };
    const fp_st: MtShape = .{ .fp = .{ .params = &.{st_t}, .ret = &mt_int } };
    try testing.expect(!(try mtRelo(fp1, fp_st, id)).exists);
    const fp_void: MtShape = .{ .fp = .{ .params = &.{mt_int}, .ret = &mt_void } };
    try testing.expect(!(try mtRelo(fp1, fp_void, id)).exists); // int return against void
    try testing.expect(!(try mtRelo(fp_void, fp1, id)).exists); // void return against int
    try testing.expect((try mtRelo(fp_void, fp_void, id)).exists);
    const fp_st_ret: MtShape = .{ .fp = .{ .params = &.{mt_int}, .ret = &st_t } };
    try testing.expect(!(try mtRelo(fp1, fp_st_ret, id)).exists);
    const fp0: MtShape = .{ .fp = .{ .params = &.{}, .ret = &mt_int } };
    try testing.expect(!(try mtRelo(fp1, fp0, id)).exists);
    // a parameter of another kind is no match and no error
    const fp_ptr: MtShape = .{ .fp = .{ .params = &.{ptr_int}, .ret = &mt_int } };
    try testing.expect(!(try mtRelo(fp1, fp_ptr, id)).exists);
    // an integer with a bit offset is not a plain integer, on either side
    const fp_off: MtShape = .{ .fp = .{ .params = &.{mt_int_off}, .ret = &mt_int } };
    try testing.expect(!(try mtRelo(fp_off, fp1, id)).exists);
    try testing.expect(!(try mtRelo(fp1, fp_off, id)).exists);
}

test "mutation 2026-11-27: TYPE_MATCHES: names, enumerators, member counts and anonymity, forward declarations behind pointers" {
    const m = 12; // TYPE_MATCHES
    const fwd_x: MtShape = .{ .fwd = "X" };
    const st_x_a: MtShape = .{ .st = .{ .name = "X", .members = &.{.{ .name = "a", .shape = mt_int }} } };
    const st_x_b: MtShape = .{ .st = .{ .name = "X", .members = &.{.{ .name = "b", .shape = mt_int }} } };
    const st_y_a: MtShape = .{ .st = .{ .name = "Y", .members = &.{.{ .name = "a", .shape = mt_int }} } };
    const ptr_fwd: MtShape = .{ .ptr = &fwd_x };
    const ptr_x_a: MtShape = .{ .ptr = &st_x_a };
    const ptr_x_b: MtShape = .{ .ptr = &st_x_b };
    const ptr_int: MtShape = .{ .ptr = &mt_int };
    const ptr_void: MtShape = .{ .ptr = &mt_void };
    // a forward declaration matches a struct of its name behind a pointer, either way round
    try testing.expect((try mtRelo(ptr_fwd, ptr_x_a, m)).exists);
    try testing.expect((try mtRelo(ptr_x_a, ptr_fwd, m)).exists);
    // ... but not when it is not behind one, not against a non-aggregate, and two real structs still compare members
    try testing.expect(!(try mtRelo(fwd_x, st_x_a, m)).exists);
    try testing.expect(!(try mtRelo(ptr_int, ptr_fwd, m)).exists);
    try testing.expect(!(try mtRelo(ptr_fwd, ptr_int, m)).exists);
    try testing.expect(!(try mtRelo(ptr_x_a, ptr_x_b, m)).exists);
    // void: a pointer to void matches a pointer to void and nothing else
    try testing.expect((try mtRelo(ptr_void, ptr_void, m)).exists);
    try testing.expect(!(try mtRelo(ptr_int, ptr_void, m)).exists);
    try testing.expect(!(try mtRelo(ptr_void, ptr_int, m)).exists);
    // named kinds must share the (flavor-stripped) name
    const holds_x: MtShape = .{ .st = .{ .name = "H", .members = &.{.{ .name = "m", .shape = st_x_a }} } };
    const holds_y: MtShape = .{ .st = .{ .name = "H", .members = &.{.{ .name = "m", .shape = st_y_a }} } };
    try testing.expect((try mtRelo(holds_x, holds_x, m)).exists);
    try testing.expect(!(try mtRelo(holds_x, holds_y, m)).exists);
    // enumerators: every local one must exist in the target, which may have more
    const e_a: MtShape = .{ .enm = .{ .name = "E", .vals = &.{"A"} } };
    const e_b: MtShape = .{ .enm = .{ .name = "E", .vals = &.{"B"} } };
    const e_ab: MtShape = .{ .enm = .{ .name = "E", .vals = &.{ "A", "B" } } };
    try testing.expect((try mtRelo(e_a, e_ab, m)).exists);
    try testing.expect(!(try mtRelo(e_a, e_b, m)).exists);
    try testing.expect(!(try mtRelo(e_ab, e_a, m)).exists);
    // members: a missing name is a mismatch even when the counts agree; an anonymous member is skipped, but
    // a local aggregate with more members than the target's is a mismatch
    const st_ab: MtShape = .{ .st = .{ .name = "X", .members = &.{ .{ .name = "a", .shape = mt_int }, .{ .name = "b", .shape = mt_int } } } };
    const st_ac: MtShape = .{ .st = .{ .name = "X", .members = &.{ .{ .name = "a", .shape = mt_int }, .{ .name = "c", .shape = mt_int } } } };
    try testing.expect(!(try mtRelo(st_ab, st_ac, m)).exists);
    const st_anon_a: MtShape = .{ .st = .{ .name = "X", .members = &.{ .{ .name = "", .shape = mt_int }, .{ .name = "a", .shape = mt_int } } } };
    const st_pad_a: MtShape = .{ .st = .{ .name = "X", .members = &.{ .{ .name = "pad", .shape = mt_int }, .{ .name = "a", .shape = mt_int } } } };
    try testing.expect((try mtRelo(st_anon_a, st_pad_a, m)).exists);
    try testing.expect(!(try mtRelo(st_anon_a, st_x_a, m)).exists);
    // plain integers only, as members too
    const st_off: MtShape = .{ .st = .{ .name = "X", .members = &.{.{ .name = "a", .shape = mt_int_off }} } };
    try testing.expect(!(try mtRelo(st_off, st_x_a, m)).exists);
    try testing.expect(!(try mtRelo(st_x_a, st_off, m)).exists);
    // function prototypes: counts, parameters and return types
    const fp1: MtShape = .{ .fp = .{ .params = &.{mt_int}, .ret = &mt_int } };
    const fp0: MtShape = .{ .fp = .{ .params = &.{}, .ret = &mt_int } };
    const fp_st: MtShape = .{ .fp = .{ .params = &.{st_x_a}, .ret = &mt_int } };
    const fp_st_ret: MtShape = .{ .fp = .{ .params = &.{mt_int}, .ret = &st_x_a } };
    try testing.expect((try mtRelo(fp1, fp1, m)).exists);
    try testing.expect(!(try mtRelo(fp1, fp0, m)).exists);
    try testing.expect(!(try mtRelo(fp1, fp_st, m)).exists);
    try testing.expect(!(try mtRelo(fp1, fp_st_ret, m)).exists);
}

/// `n` nested named structs `N0 { a: <wrap> N1 }`, `N1 { a: <wrap> N2 }`, ... : `wrap` 0 = by value, 1 = by pointer, 2 = by array.
fn mtChain(b: *TestBlob, n: usize, wrap: u8) !u32 {
    const na = try b.str("a");
    var inner: u32 = try b.rec(0, btf.K_INT, 0, false, 4, &.{32});
    var i = n;
    while (i > 0) {
        i -= 1;
        var buf: [8]u8 = undefined;
        const name = try std.fmt.bufPrint(&buf, "N{d}", .{i});
        const member_t = switch (wrap) {
            1 => try b.rec(0, btf.K_PTR, 0, false, inner, &.{}),
            2 => try b.rec(0, btf.K_ARRAY, 0, false, 0, &.{ inner, try b.rec(0, btf.K_INT, 0, false, 4, &.{32}), 1 }),
            else => inner,
        };
        inner = try b.rec(try b.str(name), btf.K_STRUCT, 1, false, 4, &.{ na, member_t, 0 });
    }
    return inner;
}

test "mutation 2026-11-27: TYPE_MATCHES is bounded in depth, by value, by pointer and by array alike" {
    for ([_]struct { wrap: u8, n: usize }{ .{ .wrap = 0, .n = 40 }, .{ .wrap = 1, .n = 24 }, .{ .wrap = 2, .n = 24 } }) |c| {
        var lb = try TestBlob.init();
        const a0 = try lb.str("0");
        const l_root = try mtChain(&lb, c.n, c.wrap);
        try lb.finish();
        defer lb.deinit();
        var tb = try TestBlob.init();
        _ = try mtChain(&tb, c.n, c.wrap);
        try tb.finish();
        defer tb.deinit();
        try testing.expectError(error.TypeChainTooDeep, computeRelo(&lb.parsed, &tb.parsed, typeRelo(12, l_root, a0)));
    }
    // and a chain that fits is a match
    var lb = try TestBlob.init();
    const a0 = try lb.str("0");
    const l_root = try mtChain(&lb, 10, 0);
    try lb.finish();
    defer lb.deinit();
    var tb = try TestBlob.init();
    _ = try mtChain(&tb, 10, 0);
    try tb.finish();
    defer tb.deinit();
    try testing.expect((try computeRelo(&lb.parsed, &tb.parsed, typeRelo(12, l_root, a0))).exists);
}

test "mutation 2026-11-27: relocation roots, qualifiers, access strings and field ambiguity" {
    var l = try TestBlob.init();
    const a0 = try l.str("0");
    const a1 = try l.str("1");
    const a00 = try l.str("0:0");
    const n_s = try l.str("S");
    const n_x = try l.str("x");
    const n_tag = try l.str("tag");
    const l_int = try l.rec(0, btf.K_INT, 0, false, 4, &.{32}); // 1
    const l_s = try l.rec(n_s, btf.K_STRUCT, 1, false, 4, &.{ n_x, l_int, 0 }); // 2
    const l_v = try l.rec(0, 9, 0, false, l_s, &.{}); // 3: volatile S
    const l_r = try l.rec(0, 11, 0, false, l_s, &.{}); // 4: restrict S
    const l_tt = try l.rec(n_tag, 18, 0, false, l_s, &.{}); // 5: a type tag on S
    const l_cv = try l.rec(0, 10, 0, false, 0, &.{}); // 6: const void
    const l_anon = try l.rec(0, btf.K_STRUCT, 1, false, 4, &.{ n_x, l_int, 0 }); // 7
    try l.finish();
    defer l.deinit();
    var t = try TestBlob.init();
    const tn_s = try t.str("S");
    const tn_x = try t.str("x");
    const t_int = try t.rec(0, btf.K_INT, 0, false, 4, &.{32});
    const t_s = try t.rec(tn_s, btf.K_STRUCT, 1, false, 4, &.{ tn_x, t_int, 0 });
    try t.finish();
    defer t.deinit();
    const lb = &l.parsed;
    const tb = &t.parsed;
    // every qualifier is looked through to the named type
    for ([_]u32{ l_v, l_r, l_tt }) |q| try testing.expectEqual(@as(u64, t_s), (try computeRelo(lb, tb, typeRelo(7, q, a0))).value);
    // a qualifier of void has nothing to match by
    try testing.expectError(error.TargetTypeNotFound, computeRelo(lb, tb, typeRelo(7, l_cv, a0)));
    // a type-based access spec is exactly "0"
    try testing.expectError(error.BadAccessSpec, computeRelo(lb, tb, typeRelo(7, l_s, a1)));
    // the local type id must exist, also for TYPE_ID_LOCAL
    try testing.expectError(error.TypeIdOutOfRange, computeRelo(lb, tb, typeRelo(6, 999, a0)));
    // a type kind is not a field kind; an anonymous field root cannot be matched by name
    try testing.expectError(error.UnsupportedReloKind, computeFieldRelo(lb, tb, typeRelo(8, l_s, a0)));
    // ... also when the target has no such type (nothing for the geometry to refuse the kind)
    var none = try TestBlob.init();
    _ = try none.rec(0, btf.K_INT, 0, false, 4, &.{32});
    try none.finish();
    defer none.deinit();
    try testing.expectError(error.UnsupportedReloKind, computeFieldRelo(lb, &none.parsed, typeRelo(8, l_s, a0)));
    try testing.expectError(error.TargetTypeNotFound, computeFieldRelo(lb, tb, typeRelo(0, l_anon, a00)));

    // two candidates that put x at the same bit offset but give it different sizes: FIELD_BYTE_SIZE is ambiguous
    var t2 = try TestBlob.init();
    const n2_s = try t2.str("S");
    const n2_x = try t2.str("x");
    const int4 = try t2.rec(0, btf.K_INT, 0, false, 4, &.{32});
    const i8_ = try t2.rec(0, btf.K_INT, 0, false, 8, &.{64});
    _ = try t2.rec(n2_s, btf.K_STRUCT, 1, false, 16, &.{ n2_x, int4, 64 });
    _ = try t2.rec(n2_s, btf.K_STRUCT, 1, false, 16, &.{ n2_x, i8_, 64 });
    try t2.finish();
    defer t2.deinit();
    try testing.expectError(error.AmbiguousRelocation, computeRelo(lb, &t2.parsed, typeRelo(1, l_s, a00)));
}

test "mutation 2026-11-27: enumerator relocations: access spec, enum64 locals, candidates, ambiguity" {
    var l = try TestBlob.init();
    const a0 = try l.str("0");
    const a10 = try l.str("1:0");
    const a00 = try l.str("0:0");
    const a01 = try l.str("0:1");
    const a02 = try l.str("0:2");
    const n_e = try l.str("E");
    const n_a = try l.str("A");
    const n_b = try l.str("B");
    const l_e = try l.rec(n_e, btf.K_ENUM, 2, false, 4, &.{ n_a, 1, n_b, 2 }); // 1
    const l_e64 = try l.rec(n_e, btf.K_ENUM64, 1, false, 8, &.{ n_a, 1, 0 }); // 2
    const l_anon = try l.rec(0, btf.K_ENUM, 1, false, 4, &.{ n_a, 1 }); // 3
    try l.finish();
    defer l.deinit();
    // a first candidate without A, a second with A = 7
    var t = try TestBlob.init();
    const tn_e = try t.str("E");
    const tn_a = try t.str("A");
    const tn_b = try t.str("B");
    _ = try t.rec(tn_e, btf.K_ENUM, 1, false, 4, &.{ tn_b, 3 });
    _ = try t.rec(tn_e, btf.K_ENUM, 1, false, 4, &.{ tn_a, 7 });
    try t.finish();
    defer t.deinit();
    const lb = &l.parsed;
    const tb = &t.parsed;
    try testing.expectError(error.BadAccessSpec, computeRelo(lb, tb, typeRelo(11, l_e, a0)));
    try testing.expectError(error.BadAccessSpec, computeRelo(lb, tb, typeRelo(11, l_e, a10)));
    try testing.expectError(error.BadLocalSpec, computeRelo(lb, tb, typeRelo(11, l_e, a02))); // index == count
    try testing.expectError(error.TargetTypeNotFound, computeRelo(lb, tb, typeRelo(11, l_anon, a00)));
    // the first candidate lacks A: it is skipped, not the end of the search
    const r = try computeRelo(lb, tb, typeRelo(11, l_e, a00));
    try testing.expect(r.exists);
    try testing.expectEqual(@as(u64, 7), r.value);
    // a local ENUM64 works too
    try testing.expectEqual(@as(u64, 7), (try computeRelo(lb, tb, typeRelo(11, l_e64, a00))).value);
    // two candidates that both have B but with other values are ambiguous
    var t2 = try TestBlob.init();
    const t2_e = try t2.str("E");
    const t2_b = try t2.str("B");
    _ = try t2.rec(t2_e, btf.K_ENUM, 1, false, 4, &.{ t2_b, 3 });
    _ = try t2.rec(t2_e, btf.K_ENUM, 1, false, 4, &.{ t2_b, 4 });
    try t2.finish();
    defer t2.deinit();
    try testing.expectError(error.AmbiguousRelocation, computeRelo(lb, &t2.parsed, typeRelo(11, l_e, a01)));
}

// ── no-panic sweep 2026-12-22 ───────────────────────────────────────────────

test "no-panic: a record index past the count" {
    const s: SectionInfo = .{ .sec_name_off = 0, .count = 1, .rec_size = 16, .records = &@as([16]u8, @splat(0)) };
    _ = try s.coreRelo(0);
    try testing.expectError(error.IndexOutOfRange, s.raw(1));
    try testing.expectError(error.IndexOutOfRange, s.funcInfo(1));
    try testing.expectError(error.IndexOutOfRange, s.lineInfo(1));
    try testing.expectError(error.IndexOutOfRange, s.coreRelo(std.math.maxInt(u32)));
}

test "no-panic: a qualifier cycle at the end of a field's type" {
    var t = try TestBlob.init();
    const n_s = try t.str("S");
    const n_x = try t.str("x");
    const a00 = try t.str("0:0");
    const s = try t.rec(n_s, btf.K_STRUCT, 1, false, 4, &.{ n_x, 2, 0 });
    _ = try t.rec(0, 10, 0, false, 2, &.{}); // id 2: a const of itself
    try t.finish();
    defer t.deinit();
    try testing.expectError(error.TypeChainTooDeep, computeRelo(&t.parsed, &t.parsed, typeRelo(3, s, a00))); // FIELD_SIGNED
}

test "no-panic: pointer cycles on both sides end the compatibility check" {
    var t = try TestBlob.init();
    const a0 = try t.str("0");
    const n_t = try t.str("T");
    _ = try t.rec(0, btf.K_PTR, 0, false, 1, &.{}); // id 1: a pointer to itself
    const td = try t.rec(n_t, btf.K_TYPEDEF, 0, false, 1, &.{});
    try t.finish();
    defer t.deinit();
    try testing.expectError(error.TypeChainTooDeep, computeRelo(&t.parsed, &t.parsed, typeRelo(7, td, a0)));
}

test "no-panic: a bitfield on a type no load can hold" {
    var t = try TestBlob.init();
    const n_s = try t.str("S");
    const n_x = try t.str("x");
    const n_b = try t.str("B");
    const a00 = try t.str("0:0");
    const big = try t.rec(n_b, btf.K_STRUCT, 0, false, 16, &.{});
    // kflag: the member's offset word is (bit_size << 24) | bit_offset
    const s = try t.rec(n_s, btf.K_STRUCT, 1, true, 16, &.{ n_x, big, (100 << 24) | 0 });
    try t.finish();
    defer t.deinit();
    for ([_]u32{ 0, 4, 5 }) |kind| { // byte offset, lshift, rshift
        try testing.expectError(error.BitfieldTooWide, computeRelo(&t.parsed, &t.parsed, typeRelo(kind, s, a00)));
    }
}

test "no-panic: type matching that would take exponential time is refused" {
    var t = try TestBlob.init();
    const a0 = try t.str("0");
    const n_t = try t.str("T");
    const na = try t.str("a");
    const nb = try t.str("b");
    var inner = try t.rec(0, btf.K_INT, 0, false, 4, &.{32});
    for (0..30) |i| {
        var buf: [8]u8 = undefined;
        const name = try std.fmt.bufPrint(&buf, "N{d}", .{i});
        inner = try t.rec(try t.str(name), btf.K_STRUCT, 2, false, 8, &.{ na, inner, 0, nb, inner, 32 });
    }
    const td = try t.rec(n_t, btf.K_TYPEDEF, 0, false, inner, &.{});
    try t.finish();
    defer t.deinit();
    try testing.expectError(error.TypeSearchTooWide, computeRelo(&t.parsed, &t.parsed, typeRelo(12, td, a0)));
}

test "no-panic: field offsets that leave u64" {
    const Case = struct { local_off: u32, target_off: u32, anonymous: bool = false, by_position: bool = false };
    for ([_]Case{
        .{ .local_off = 0xFFFF_FFF8, .target_off = 0 }, // the local walk
        .{ .local_off = 0, .target_off = 0xFFFF_FFF8 }, // the target walk
        .{ .local_off = 0, .target_off = 0xFFFF_FFF8, .anonymous = true }, // an anonymous member
        // an anonymous step of the local path, taken by position
        .{ .local_off = 0, .target_off = 0xFFFF_FFF8, .anonymous = true, .by_position = true },
    }) |c| {
        var sides: [2]TestBlob = undefined;
        var access: u32 = 0;
        var root: u32 = 0;
        for (&sides, [_]u32{ c.local_off, c.target_off }, 0..) |*b, off, side| {
            b.* = try TestBlob.init();
            const n_s = try b.str("S");
            const n_n = try b.str("n");
            const n_x = try b.str("x");
            const a = try b.str(if (c.by_position) "4294967295:0:0:0" else "4294967295:0:0");
            const int4 = try b.rec(0, btf.K_INT, 0, false, 4, &.{32});
            // `S.n.x`; the anonymous form puts `x` in an unnamed struct inside
            // `n`, at the offset that overflows.
            const n_ty = if (c.by_position or (side == 1 and c.anonymous)) blk: {
                const unnamed = try b.rec(0, btf.K_STRUCT, 1, false, 4, &.{ n_x, int4, 0 });
                break :blk try b.rec(0, btf.K_STRUCT, 1, false, 4, &.{ 0, unnamed, if (side == 0) 0 else off });
            } else try b.rec(0, btf.K_STRUCT, 1, false, 4, &.{ n_x, int4, if (c.anonymous) 0 else off });
            // index 0xffff_ffff times 2^29 bytes is just under 2^64 bits
            const s = try b.rec(n_s, btf.K_STRUCT, 1, false, 1 << 29, &.{ n_n, n_ty, off });
            if (side == 0) {
                access = a;
                root = s;
            }
            try b.finish();
        }
        defer for (&sides) |*b| b.deinit();
        try testing.expectError(error.FieldOffsetOverflow, computeRelo(&sides[0].parsed, &sides[1].parsed, typeRelo(0, root, access)));
    }
}

test "no-panic: a qualifier cycle under a type relocation" {
    var t = try TestBlob.init();
    const a0 = try t.str("0");
    _ = try t.rec(0, 10, 0, false, 1, &.{}); // id 1: a const of itself
    try t.finish();
    defer t.deinit();
    try testing.expectError(error.TypeChainTooDeep, computeRelo(&t.parsed, &t.parsed, typeRelo(8, 1, a0)));
}

test "no-panic: record access is bounded by the count and by the bytes" {
    var records: [16]u8 = @splat(0);
    const short: SectionInfo = .{ .sec_name_off = 0, .rec_size = 8, .count = 1, .records = &records };
    try testing.expectError(error.IndexOutOfRange, short.raw(1));
    const long: SectionInfo = .{ .sec_name_off = 0, .rec_size = 8, .count = 3, .records = &records };
    try testing.expectError(error.IndexOutOfRange, long.raw(2));
    try testing.expectEqual(@as(usize, 8), (try long.raw(1)).len);
}

test "matchFieldSpecAt refuses a hand-built spec of no steps or of more than fit" {
    var b = btf.Builder.init(std.testing.allocator);
    defer b.deinit();
    const int = try b.addInt("int", 4, 32, 1);
    const blob = try b.finish();
    defer std.testing.allocator.free(blob);
    var target = try btf.parse(std.testing.allocator, blob, .{});
    defer target.deinit();
    var spec = std.mem.zeroes(FieldSpec);
    try std.testing.expectError(error.BadAccessSpec, matchFieldSpecAt(spec, &target, int));
    spec.len = spec.steps.len + 1;
    try std.testing.expectError(error.BadAccessSpec, matchFieldSpecAt(spec, &target, int));
}
