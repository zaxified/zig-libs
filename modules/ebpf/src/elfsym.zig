// SPDX-License-Identifier: MIT
//! Minimal ELF64 symbol resolution — exactly the slice a **uprobe** attach
//! needs and nothing more: given an executable or shared-library path and a
//! symbol name, produce the symbol's **file offset**, which is what the
//! uprobe PMU wants in `perf_event_attr.config2` (`uprobe_offset`).
//!
//! ## Why this is not just "read `st_value`"
//!
//! The symbol table stores a **virtual address** (`st_value`), i.e. an offset
//! into the object's own link-time address space. The kernel's uprobe
//! registration instead takes an **offset into the file** (it installs the
//! breakpoint by inode + offset, so that every process mapping that inode is
//! probed). For an object whose text happens to be mapped 1:1 those two
//! numbers coincide, which is why the bug hides: it only shows up for a
//! symbol in a segment where `p_vaddr != p_offset`.
//!
//! On any modern glibc that is a real, present case — e.g. on this machine
//! `libc.so.6`'s writable `PT_LOAD` is
//! `offset 0x20db98 -> vaddr 0x20eb98`, a 0x1000 skew introduced by the
//! linker's `-z separate-code`/RELRO padding. A data symbol resolved as
//! "st_value == file offset" would point one page past its real bytes.
//!
//! So the conversion is: find the `PT_LOAD` program header whose
//! **file-backed** range covers the address —
//! `p_vaddr <= st_value < p_vaddr + p_filesz` — and return
//! `p_offset + (st_value - p_vaddr)`. A symbol covered only by `p_memsz`
//! (i.e. `.bss`) has no file bytes at all and is reported as
//! `error.NoFileMapping` rather than silently given a bogus offset.
//!
//! ## Scope
//!
//! - **ELF64 only**, in the host's byte order. A 32-bit or foreign-endian
//!   object is `error.UnsupportedElf`, never a mis-parse — uprobes are
//!   registered against a file this process can also execute, so a
//!   cross-class object is a caller mistake, not a case to guess at.
//! - `.symtab` is searched first, then `.dynsym` (the order libbpf uses):
//!   a stripped shared library has only the latter, and where both exist
//!   `.symtab` additionally carries local/static functions.
//! - Versioned names: `.dynsym` entries normally carry the bare name
//!   (`malloc`), with the version in a parallel section, but some toolchains
//!   emit `name@VERSION` / `name@@VERSION` directly in the string table. A
//!   lookup for `malloc` therefore also matches `malloc@…`, matching what
//!   `bpftrace`/libbpf do.
//! - No BTF, no debug info, no DWARF line lookup, no symbol demangling.

const std = @import("std");
const builtin = @import("builtin");

// Skip diagnostics are opt-in: `zig build test` must be silent on
// success (any stderr triggers the build runner's `failed command:`
// line even when the step succeeded), while the skip *count* still
// shows up in the summary regardless. Set ZIG_LIBS_VERBOSE_SKIP to any
// non-empty value to see the reasons. (std.posix.getenv doesn't exist
// in 0.16 — std.testing.environ + Environ.getPosix is the repo's
// existing env-read pattern for tests, see netconf's `envVar`.)
const testkit = @import("testkit");
const verboseSkip = testkit.verboseSkip;
const linux = std.os.linux;
const elf = std.elf;

const native_endian = builtin.cpu.arch.endian();

// ── ELF64 field offsets (System V gABI + the ELF-64 supplement) ─────────────
//
// Parsed by explicit `readInt` at these offsets rather than by `@ptrCast`ing
// the buffer to `std.elf.Elf64_*`: those structs type several fields as
// non-exhaustive-looking enums (`e_type`, `e_machine`), and a hostile or
// merely unusual file must not be able to produce an invalid enum value in a
// safety-checked build. The offsets are asserted against std's structs in
// this file's tests, so a std layout change cannot silently desynchronize
// them.

const EHDR_SIZE: usize = 64;
const ehdr_type = 16;
const ehdr_machine = 18;
const ehdr_phoff = 32;
const ehdr_shoff = 40;
const ehdr_ehsize = 52;
const ehdr_phentsize = 54;
const ehdr_phnum = 56;
const ehdr_shentsize = 58;
const ehdr_shnum = 60;
const ehdr_shstrndx = 62;

const PHDR_SIZE: usize = 56;
const phdr_type = 0;
const phdr_offset = 8;
const phdr_vaddr = 16;
const phdr_filesz = 32;
const phdr_memsz = 40;

const SHDR_SIZE: usize = 64;
const shdr_name = 0;
const shdr_type = 4;
const shdr_flags = 8;
const shdr_addr = 16;
const shdr_offset = 24;
const shdr_size = 32;
const shdr_link = 40;
const shdr_info = 44;
const shdr_addralign = 48;
const shdr_entsize = 56;

const SYM_SIZE: usize = 24;
const sym_name = 0;
const sym_info = 4;
const sym_other = 5;
const sym_shndx = 6;
const sym_value = 8;
const sym_size = 16;

/// `Elf64_Rel` — a `SHT_REL` entry. BPF objects use REL, not RELA: the
/// addend lives inside the instruction stream, not in the relocation record.
const REL_SIZE: usize = 16;
const rel_offset = 0;
const rel_info = 8;

/// `PT_LOAD`, `SHT_SYMTAB`, `SHT_DYNSYM`, `STT_FUNC`, `STT_GNU_IFUNC`,
/// `SHN_UNDEF` — taken from std rather than re-declared.
const PT_LOAD: u32 = @backingInt(elf.PT.LOAD);
const SHT_SYMTAB: u32 = @backingInt(elf.SHT.SYMTAB);
const SHT_DYNSYM: u32 = @backingInt(elf.SHT.DYNSYM);
const STT_FUNC: u4 = @backingInt(elf.STT.FUNC);
const STT_GNU_IFUNC: u4 = @backingInt(elf.STT.GNU_IFUNC);
const STT_OBJECT: u4 = @backingInt(elf.STT.OBJECT);
const SHN_UNDEF: u16 = elf.SHN_UNDEF;

// ── sanity ceilings ─────────────────────────────────────────────────────────
//
// Every count below is read out of the file, so each gets an explicit bound:
// a corrupt `e_shnum`/`sh_size` must fail as a typed error, not as a
// multi-gigabyte allocation.

const max_sections: u64 = 1 << 16;
const max_segments: u64 = 1 << 12;
const max_table_bytes: u64 = 64 << 20;
/// A section or symbol name longer than this reads as "": every name is looked
/// up once per header or symbol, so its length must not grow with the file.
pub const max_name_bytes: usize = 16 << 10;

pub const ResolveError = error{
    FileOpenFailed,
    FileReadFailed,
    /// The file does not start with `\x7fELF`.
    NotAnElf,
    /// Well-formed ELF this reader deliberately does not handle: not
    /// ELFCLASS64, or not the host's byte order.
    UnsupportedElf,
    /// Structurally inconsistent: a header/table size or index that cannot
    /// describe a real object.
    MalformedElf,
    SymbolNotFound,
    /// The symbol exists but has no bytes in the file (a `.bss`/`SHN_UNDEF`
    /// symbol, or an address outside every `PT_LOAD`'s file-backed range).
    NoFileMapping,
    OutOfMemory,
};

/// Which symbol tables a lookup may consult, in order.
pub const Table = enum {
    /// `.symtab` first, then `.dynsym` — the default, and what libbpf does.
    any,
    /// `.symtab` only (fails on a stripped object).
    symtab,
    /// `.dynsym` only (exported symbols).
    dynsym,
};

/// A resolved symbol. `file_offset` is the value a uprobe attach needs;
/// `vaddr` is kept because it is what `nm`/`readelf -s` print, which is what
/// a human cross-checks against.
pub const Symbol = struct {
    /// `st_value` — the link-time virtual address.
    vaddr: u64,
    /// Byte offset of the symbol inside the file (the uprobe offset).
    file_offset: u64,
    /// `st_size` (0 when the producer did not record one).
    size: u64,
    /// `ELF64_ST_TYPE(st_info)`.
    kind: Kind,
    /// Which table it came from.
    table: Table,

    pub const Kind = enum { func, ifunc, object, other };
};

/// One `PT_LOAD`'s file-vs-memory mapping. Split out so the vaddr -> offset
/// conversion — the step this whole file exists for — is a pure function
/// testable without any file at all.
pub const Segment = struct {
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
};

/// Convert a link-time virtual address to a file offset using the object's
/// `PT_LOAD` segments. `null` when no segment's **file-backed** range covers
/// the address.
///
/// Deliberately checks `p_filesz`, not `p_memsz`: the tail of a segment
/// between `p_filesz` and `p_memsz` is `.bss`, which has no bytes in the file
/// and therefore no valid uprobe offset. Returning `p_offset + delta` there
/// would name some unrelated later section's bytes.
pub fn vaddrToFileOffset(segments: []const Segment, vaddr: u64) ?u64 {
    for (segments) |s| {
        if (s.p_filesz == 0) continue;
        if (vaddr < s.p_vaddr) continue;
        const delta = vaddr - s.p_vaddr;
        if (delta >= s.p_filesz) continue;
        return std.math.add(u64, s.p_offset, delta) catch null;
    }
    return null;
}

/// Resolve `name` in the object at `path`, returning its file offset and
/// virtual address. Searches `.symtab` then `.dynsym`.
pub fn resolve(gpa: std.mem.Allocator, path: []const u8, name: []const u8) ResolveError!Symbol {
    return resolveOpts(gpa, path, name, .{});
}

/// `resolve`, restricted to function symbols — what a uprobe almost always
/// wants (probing a data symbol installs a breakpoint on data, which the
/// kernel accepts and which then never fires or corrupts execution).
pub fn resolveFunc(gpa: std.mem.Allocator, path: []const u8, name: []const u8) ResolveError!Symbol {
    return resolveOpts(gpa, path, name, .{ .funcs_only = true });
}

/// Just the number a uprobe attach needs.
pub fn resolveFuncOffset(gpa: std.mem.Allocator, path: []const u8, name: []const u8) ResolveError!u64 {
    const sym = try resolveFunc(gpa, path, name);
    return sym.file_offset;
}

pub const Options = struct {
    table: Table = .any,
    /// Reject `STT_OBJECT`/other kinds — see `resolveFunc`.
    funcs_only: bool = false,
};

pub fn resolveOpts(
    gpa: std.mem.Allocator,
    path: []const u8,
    name: []const u8,
    opts: Options,
) ResolveError!Symbol {
    if (comptime builtin.os.tag != .linux)
        @compileError("ebpf.elfsym is Linux-only (raw open/pread syscalls)");
    if (name.len == 0) return error.SymbolNotFound;
    // `open` would read the path up to the NUL: another file.
    if (std.mem.findScalar(u8, path, 0) != null) return error.FileOpenFailed;

    const path_z = gpa.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
    defer gpa.free(path_z);

    var file = try File.open(path_z.ptr);
    defer file.close();

    var ehdr: [EHDR_SIZE]u8 = undefined;
    try file.readExact(0, &ehdr);
    if (!std.mem.eql(u8, ehdr[0..4], elf.MAGIC)) return error.NotAnElf;
    if (ehdr[elf.EI.CLASS] != @backingInt(elf.CLASS.@"64")) return error.UnsupportedElf;
    const want_data: u8 = switch (native_endian) {
        .little => @backingInt(elf.DATA.@"2LSB"),
        .big => @backingInt(elf.DATA.@"2MSB"),
    };
    if (ehdr[elf.EI.DATA] != want_data) return error.UnsupportedElf;
    if (rd(u16, &ehdr, ehdr_ehsize) < EHDR_SIZE) return error.MalformedElf;

    const segments = try readSegments(gpa, &file, &ehdr);
    defer gpa.free(segments);

    const sections = try readSections(gpa, &file, &ehdr);
    defer gpa.free(sections);

    // `.symtab` first, then `.dynsym` (see the header note). `any` walks
    // both; the explicit variants walk exactly one.
    const order: []const u32 = switch (opts.table) {
        .any => &.{ SHT_SYMTAB, SHT_DYNSYM },
        .symtab => &.{SHT_SYMTAB},
        .dynsym => &.{SHT_DYNSYM},
    };

    var saw_table = false;
    for (order) |want| {
        const tbl = findSection(sections, want) orelse continue;
        saw_table = true;
        const which: Table = if (want == SHT_SYMTAB) .symtab else .dynsym;
        if (try searchTable(gpa, &file, sections, tbl, name, opts, which, segments)) |sym| return sym;
    }
    if (!saw_table) return error.SymbolNotFound;
    return error.SymbolNotFound;
}

// ── internals ───────────────────────────────────────────────────────────────

fn rd(comptime T: type, buf: []const u8, off: usize) T {
    return std.mem.readInt(T, buf[off..][0..@divExact(@typeInfo(T).int.bits, 8)], native_endian);
}

/// One decoded `Elf64_Shdr`. Every field is kept (rather than only the five
/// the uprobe path needs) because the BPF-object loader in `object.zig`
/// keys off `sh_flags`/`sh_addralign`/`sh_info` as well — one decoder, two
/// consumers, rather than a second ELF parser.
pub const SectionHeader = struct {
    /// Index of this header in the section header table.
    index: u16,
    /// Offset into the **section-header string table**, not into `.strtab`.
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
};

/// Kept as the old private name so the uprobe path below reads unchanged.
const Section = SectionHeader;

fn readSegments(gpa: std.mem.Allocator, file: *File, ehdr: *const [EHDR_SIZE]u8) ResolveError![]Segment {
    const phoff = rd(u64, ehdr, ehdr_phoff);
    const phentsize = rd(u16, ehdr, ehdr_phentsize);
    const phnum = rd(u16, ehdr, ehdr_phnum);
    if (phnum == 0) return gpa.alloc(Segment, 0) catch error.OutOfMemory;
    if (phentsize < PHDR_SIZE) return error.MalformedElf;
    if (phnum > max_segments) return error.MalformedElf;

    var out: std.ArrayList(Segment) = .empty;
    errdefer out.deinit(gpa);

    var buf: [PHDR_SIZE]u8 = undefined;
    var i: u64 = 0;
    while (i < phnum) : (i += 1) {
        try file.readExact(phoff + i * phentsize, &buf);
        if (rd(u32, &buf, phdr_type) != PT_LOAD) continue;
        out.append(gpa, .{
            .p_offset = rd(u64, &buf, phdr_offset),
            .p_vaddr = rd(u64, &buf, phdr_vaddr),
            .p_filesz = rd(u64, &buf, phdr_filesz),
            .p_memsz = rd(u64, &buf, phdr_memsz),
        }) catch return error.OutOfMemory;
    }
    return out.toOwnedSlice(gpa) catch error.OutOfMemory;
}

fn readSections(gpa: std.mem.Allocator, file: *File, ehdr: *const [EHDR_SIZE]u8) ResolveError![]Section {
    const shoff = rd(u64, ehdr, ehdr_shoff);
    const shentsize = rd(u16, ehdr, ehdr_shentsize);
    var shnum: u64 = rd(u16, ehdr, ehdr_shnum);
    if (shoff == 0) return gpa.alloc(Section, 0) catch error.OutOfMemory;
    if (shentsize < SHDR_SIZE) return error.MalformedElf;

    var buf: [SHDR_SIZE]u8 = undefined;
    // The "more than 0xff00 sections" escape hatch: `e_shnum == 0` means the
    // real count lives in section 0's `sh_size` (gABI). Objects that big are
    // rare but real (heavily -ffunction-sections builds).
    if (shnum == 0) {
        try file.readExact(shoff, &buf);
        shnum = rd(u64, &buf, shdr_size);
    }
    if (shnum > max_sections) return error.MalformedElf;

    const out = gpa.alloc(Section, @intCast(shnum)) catch return error.OutOfMemory;
    errdefer gpa.free(out);
    var i: u64 = 0;
    while (i < shnum) : (i += 1) {
        try file.readExact(shoff + i * shentsize, &buf);
        out[@intCast(i)] = decodeShdr(&buf, @intCast(i));
    }
    return out;
}

fn decodeShdr(buf: *const [SHDR_SIZE]u8, index: u16) SectionHeader {
    return .{
        .index = index,
        .sh_name = rd(u32, buf, shdr_name),
        .sh_type = rd(u32, buf, shdr_type),
        .sh_flags = rd(u64, buf, shdr_flags),
        .sh_addr = rd(u64, buf, shdr_addr),
        .sh_offset = rd(u64, buf, shdr_offset),
        .sh_size = rd(u64, buf, shdr_size),
        .sh_link = rd(u32, buf, shdr_link),
        .sh_info = rd(u32, buf, shdr_info),
        .sh_addralign = rd(u64, buf, shdr_addralign),
        .sh_entsize = rd(u64, buf, shdr_entsize),
    };
}

fn findSection(sections: []const Section, sh_type: u32) ?usize {
    for (sections, 0..) |s, i| {
        if (s.sh_type == sh_type and s.sh_size != 0) return i;
    }
    return null;
}

fn searchTable(
    gpa: std.mem.Allocator,
    file: *File,
    sections: []const Section,
    tbl_idx: usize,
    name: []const u8,
    opts: Options,
    which: Table,
    segments: []const Segment,
) ResolveError!?Symbol {
    const tbl = sections[tbl_idx];
    const entsize = if (tbl.sh_entsize == 0) SYM_SIZE else tbl.sh_entsize;
    if (entsize < SYM_SIZE) return error.MalformedElf;
    if (tbl.sh_link >= sections.len) return error.MalformedElf;
    const strtab = sections[tbl.sh_link];
    if (strtab.sh_size == 0 or strtab.sh_size > max_table_bytes) return error.MalformedElf;
    if (tbl.sh_size > max_table_bytes) return error.MalformedElf;

    const strings = gpa.alloc(u8, @intCast(strtab.sh_size)) catch return error.OutOfMemory;
    defer gpa.free(strings);
    try file.readExact(strtab.sh_offset, strings);

    const count = tbl.sh_size / entsize;
    var buf: [SYM_SIZE]u8 = undefined;
    var i: u64 = 0;
    while (i < count) : (i += 1) {
        try file.readExact(tbl.sh_offset + i * entsize, &buf);
        const st_name = rd(u32, &buf, sym_name);
        if (st_name == 0) continue;
        if (st_name >= strings.len) continue;
        if (!nameMatches(strings[st_name..], name)) continue;

        // An undefined symbol (an import) has no address in THIS object.
        if (rd(u16, &buf, sym_shndx) == SHN_UNDEF) continue;

        const info = buf[sym_info];
        const kind: Symbol.Kind = switch (@as(u4, @truncate(info))) {
            STT_FUNC => .func,
            STT_GNU_IFUNC => .ifunc,
            STT_OBJECT => .object,
            else => .other,
        };
        if (opts.funcs_only and kind != .func and kind != .ifunc) continue;

        const vaddr = rd(u64, &buf, sym_value);
        const off = vaddrToFileOffset(segments, vaddr) orelse return error.NoFileMapping;
        return .{
            .vaddr = vaddr,
            .file_offset = off,
            .size = rd(u64, &buf, sym_size),
            .kind = kind,
            .table = which,
        };
    }
    return null;
}

/// True when the NUL-terminated string at `s` equals `want`, either exactly
/// or up to a `@`/`@@` version suffix.
fn nameMatches(s: []const u8, want: []const u8) bool {
    // `s` runs to the end of the string table: looking for its NUL first would
    // make a search over a table without NULs quadratic.
    if (!std.mem.startsWith(u8, s, want)) return false;
    if (std.mem.findScalar(u8, want, 0) != null) return false;
    if (s.len == want.len or s[want.len] == 0) return true;
    return s[want.len] == '@' and std.mem.findScalar(u8, want, '@') == null;
}

// ── whole-image reader: sections BY NAME ────────────────────────────────────
//
// The uprobe path above never needs a section's NAME — it walks section
// *types* (`SHT_SYMTAB`/`SHT_DYNSYM`). A BPF object loader needs the exact
// opposite: every interesting section (`xdp`, `kprobe/…`, `.maps`, `license`,
// `.BTF`, `.rodata`, `.rel<section>`) is identified purely by name, which
// lives in the section-header string table named by `e_shstrndx`.
//
// This reader is deliberately whole-image rather than `pread`-per-record: a
// relocatable `.o` is kilobytes, is read many times over (headers, names,
// symbols, relocations, instruction streams), and the loader must hand out
// slices of the instruction stream anyway.

pub const ImageError = error{
    NotAnElf,
    UnsupportedElf,
    MalformedElf,
    OutOfMemory,
};

pub const ImageOpenError = ImageError || error{ FileOpenFailed, FileReadFailed, FileTooLarge };

/// `SHN_XINDEX` — "the real value is elsewhere" escape for the 16-bit
/// `e_shstrndx`/`st_shndx` fields.
pub const SHN_XINDEX: u16 = 0xffff;
/// `SHN_LORESERVE` — `st_shndx` values at or above this are not section
/// indices (`SHN_ABS`, `SHN_COMMON`, `SHN_XINDEX`).
pub const SHN_LORESERVE: u16 = 0xff00;
/// `EM_BPF`.
pub const EM_BPF: u16 = 247;

/// One decoded `Elf64_Sym`.
pub const RawSymbol = struct {
    /// Index in the symbol table it came from — what a relocation names.
    index: u32,
    /// Offset into the string table `sh_link` of the symbol table points at.
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,

    /// `ELF64_ST_TYPE`.
    pub fn kind(self: RawSymbol) u4 {
        return @truncate(self.st_info);
    }
    /// `ELF64_ST_BIND`.
    pub fn bind(self: RawSymbol) u4 {
        return @truncate(self.st_info >> 4);
    }
    /// True when `st_shndx` names a real section (not `SHN_UNDEF`/`SHN_ABS`/…).
    pub fn hasSection(self: RawSymbol) bool {
        return self.st_shndx != SHN_UNDEF and self.st_shndx < SHN_LORESERVE;
    }
};

/// One decoded `Elf64_Rel`.
pub const Relocation = struct {
    r_offset: u64,
    /// `ELF64_R_SYM(r_info)` — an index into the relocation section's
    /// `sh_link` symbol table.
    sym: u32,
    /// `ELF64_R_TYPE(r_info)` — `R_BPF_64_*` for a BPF object.
    type: u32,
};

/// A whole ELF64 image held in memory, with its section names resolved.
///
/// Borrows or owns `bytes` (see `openImage`); every slice it hands back
/// points into that buffer, so the `Image` must outlive them.
pub const Image = struct {
    gpa: std.mem.Allocator,
    bytes: []const u8,
    owns_bytes: bool,
    e_type: u16,
    e_machine: u16,
    /// Section headers, in file order (`sections[i].index == i`).
    sections: []const SectionHeader,
    /// The section-header string table's bytes. Empty when the object has
    /// none (`e_shstrndx == SHN_UNDEF`), in which case every name is `""`.
    shstrtab: []const u8,

    pub fn deinit(self: *Image) void {
        self.gpa.free(self.sections);
        if (self.owns_bytes) self.gpa.free(self.bytes);
        self.* = undefined;
    }

    /// Name of section `i`, or `""` when the object carries no section-header
    /// string table or the offset is out of range. Never fails: a bogus name
    /// offset must not make the whole object unreadable, it must make that
    /// one section anonymous.
    pub fn sectionName(self: *const Image, i: usize) []const u8 {
        if (i >= self.sections.len) return "";
        return cstr(self.shstrtab, self.sections[i].sh_name);
    }

    /// The section's file bytes. `SHT_NOBITS` (`.bss`) occupies no file space
    /// and yields an empty slice rather than an error — its *size* is still
    /// `sh_size`, which is what an internal `.bss` map is sized from.
    pub fn sectionData(self: *const Image, i: usize) ImageError![]const u8 {
        if (i >= self.sections.len) return error.MalformedElf;
        const s = self.sections[i];
        if (s.sh_type == SHT_NOBITS) return self.bytes[0..0];
        if (s.sh_offset > self.bytes.len) return error.MalformedElf;
        if (s.sh_size > self.bytes.len - s.sh_offset) return error.MalformedElf;
        return self.bytes[@intCast(s.sh_offset)..][0..@intCast(s.sh_size)];
    }

    /// Index of the first section named `name`, or `null`.
    pub fn findSection(self: *const Image, name: []const u8) ?usize {
        for (0..self.sections.len) |i| {
            if (std.mem.eql(u8, self.sectionName(i), name)) return i;
        }
        return null;
    }

    /// Index of the first `SHT_SYMTAB` section, or `null` (a fully stripped
    /// relocatable object — which cannot be relocated at all).
    pub fn symtabIndex(self: *const Image) ?usize {
        for (self.sections, 0..) |s, i| {
            if (s.sh_type == SHT_SYMTAB and s.sh_size != 0) return i;
        }
        return null;
    }

    /// How many `Elf64_Sym` entries section `i` holds.
    pub fn symbolCount(self: *const Image, i: usize) ImageError!u32 {
        const data = try self.sectionData(i);
        const ent = self.entSize(i, SYM_SIZE);
        if (ent < SYM_SIZE) return error.MalformedElf;
        return @intCast(data.len / ent);
    }

    /// Decode symbol `n` of symbol-table section `i`.
    ///
    /// `n` is UNBOUNDED by contract: `object.zig`'s relocation walk passes
    /// `rel.sym`, which is the high half of a raw `r_info` straight off the
    /// wire, with no count check. See `entryOffset` for why that is safe.
    pub fn symbol(self: *const Image, i: usize, n: u32) ImageError!RawSymbol {
        const data = try self.sectionData(i);
        const at = try entryOffset(data.len, self.entSize(i, SYM_SIZE), n, SYM_SIZE);
        const r = data[@intCast(at)..][0..SYM_SIZE];
        return .{
            .index = n,
            .st_name = rd(u32, r, sym_name),
            .st_info = r[sym_info],
            .st_other = r[sym_other],
            .st_shndx = rd(u16, r, sym_shndx),
            .st_value = rd(u64, r, sym_value),
            .st_size = rd(u64, r, sym_size),
        };
    }

    /// The name of a symbol from table `i`, resolved through that table's
    /// `sh_link` string section.
    pub fn symbolName(self: *const Image, i: usize, sym: RawSymbol) []const u8 {
        if (i >= self.sections.len) return "";
        const link = self.sections[i].sh_link;
        if (link >= self.sections.len) return "";
        const strings = self.sectionData(link) catch return "";
        return cstr(strings, sym.st_name);
    }

    /// How many `Elf64_Rel` entries relocation section `i` holds.
    pub fn relocationCount(self: *const Image, i: usize) ImageError!u32 {
        const data = try self.sectionData(i);
        const ent = self.entSize(i, REL_SIZE);
        if (ent < REL_SIZE) return error.MalformedElf;
        return @intCast(data.len / ent);
    }

    /// Decode relocation `n` of `SHT_REL` section `i`. `n` is unbounded by
    /// contract, exactly as in `symbol` — same shape, same guard.
    pub fn relocation(self: *const Image, i: usize, n: u32) ImageError!Relocation {
        const data = try self.sectionData(i);
        const at = try entryOffset(data.len, self.entSize(i, REL_SIZE), n, REL_SIZE);
        const r = data[@intCast(at)..][0..REL_SIZE];
        const info = rd(u64, r, rel_info);
        return .{
            .r_offset = rd(u64, r, rel_offset),
            .sym = @intCast(info >> 32),
            .type = @truncate(info),
        };
    }

    fn entSize(self: *const Image, i: usize, dflt: usize) u64 {
        const e = self.sections[i].sh_entsize;
        return if (e == 0) dflt else e;
    }
};

/// Byte offset of entry `n` in a table of `len` bytes whose entries are
/// `ent` bytes wide and whose decoded record needs `min` bytes — or
/// `error.MalformedElf`.
///
/// **Why this is a function and not two lines in each accessor.** `symbol`
/// and `relocation` used to carry an identical copy of
///
/// ```zig
/// if (ent < min) return error.MalformedElf;
/// const at = @as(u64, n) * ent;          // ① overflows
/// if (at + min > data.len) return ...;   // ② also overflows
/// ```
///
/// and both were wrong the same way. `ent` is the section header's raw
/// `sh_entsize`, an unvalidated `u64` out of the file, bounded only from
/// BELOW; `n` is an unvalidated `u32` off the wire at `symbol`'s one
/// unbounded call site. `n * ent` overflows `u64`, and even with a
/// checked multiply the `at + min` in ② overflows whenever `at` lands near
/// `maxInt(u64)` — so a crafted `.o` PANICKED (`integer overflow`) where it
/// had to return a typed error. Two byte-identical bugs is what a copied
/// guard buys.
///
/// The repair does the whole check by DIVISION, so no product and no sum is
/// ever formed that could wrap: bound `ent` from above by the table itself
/// (`ent > len` is nonsense on its face), which also makes `len - min`
/// non-negative since `len >= ent >= min`; then `n <= (len - min) / ent` is
/// exactly `n * ent + min <= len`, decided without multiplying.
fn entryOffset(len: usize, ent: u64, n: u32, min: usize) ImageError!u64 {
    if (ent < min or ent > len) return error.MalformedElf;
    if (n > (len - min) / ent) return error.MalformedElf;
    const at = @as(u64, n) * ent; // < len by the line above; cannot wrap
    std.debug.assert(at + min <= len);
    return at;
}

/// `SHT_NOBITS` / `SHT_REL` / `SHT_STRTAB`, from std.
const SHT_NOBITS: u32 = @backingInt(elf.SHT.NOBITS);
pub const SHT_REL: u32 = @backingInt(elf.SHT.REL);
const SHT_STRTAB: u32 = @backingInt(elf.SHT.STRTAB);
/// `SHT_PROGBITS`.
pub const SHT_PROGBITS: u32 = @backingInt(elf.SHT.PROGBITS);

/// `SHF_ALLOC` / `SHF_EXECINSTR` — how a *program* section is told apart from
/// a data section without knowing its name.
pub const SHF_ALLOC: u64 = 0x2;
pub const SHF_EXECINSTR: u64 = 0x4;

fn cstr(strings: []const u8, off: u32) []const u8 {
    if (off >= strings.len) return "";
    const s = strings[off..];
    const window = s[0..@min(s.len, max_name_bytes + 1)];
    const end = std.mem.findScalar(u8, window, 0) orelse window.len;
    return if (end > max_name_bytes) "" else s[0..end];
}

/// Parse an ELF64 image already in memory. With `own_bytes`, the returned
/// `Image` frees `bytes` in `deinit`.
///
/// Only the header and the section-header table are validated eagerly; a
/// section whose `sh_offset`/`sh_size` runs past the end of the buffer is
/// caught when its data is asked for, so one bad section cannot make the
/// object unopenable.
pub fn openImage(gpa: std.mem.Allocator, bytes: []const u8, own_bytes: bool) ImageError!Image {
    errdefer if (own_bytes) gpa.free(@constCast(bytes));

    if (bytes.len < EHDR_SIZE) return error.NotAnElf;
    if (!std.mem.eql(u8, bytes[0..4], elf.MAGIC)) return error.NotAnElf;
    if (bytes[elf.EI.CLASS] != @backingInt(elf.CLASS.@"64")) return error.UnsupportedElf;
    const want_data: u8 = switch (native_endian) {
        .little => @backingInt(elf.DATA.@"2LSB"),
        .big => @backingInt(elf.DATA.@"2MSB"),
    };
    if (bytes[elf.EI.DATA] != want_data) return error.UnsupportedElf;
    const ehdr = bytes[0..EHDR_SIZE];
    if (rd(u16, ehdr, ehdr_ehsize) < EHDR_SIZE) return error.MalformedElf;

    const shoff = rd(u64, ehdr, ehdr_shoff);
    const shentsize = rd(u16, ehdr, ehdr_shentsize);
    var shnum: u64 = rd(u16, ehdr, ehdr_shnum);
    var shstrndx: u32 = rd(u16, ehdr, ehdr_shstrndx);

    var sections: []SectionHeader = &.{};
    if (shoff != 0) {
        if (shentsize < SHDR_SIZE) return error.MalformedElf;
        if (shoff >= bytes.len) return error.MalformedElf;
        // The ">= 0xff00 sections" escape: the real count is in section 0's
        // `sh_size`, and the real `e_shstrndx` in its `sh_link`.
        if (shnum == 0 or shstrndx == SHN_XINDEX) {
            if (shoff + SHDR_SIZE > bytes.len) return error.MalformedElf;
            const zero = decodeShdr(bytes[@intCast(shoff)..][0..SHDR_SIZE], 0);
            if (shnum == 0) shnum = zero.sh_size;
            if (shstrndx == SHN_XINDEX) shstrndx = zero.sh_link;
        }
        if (shnum > max_sections) return error.MalformedElf;
        // The whole table must be inside the file — this is the one bound
        // that has to be eager, since every later lookup indexes it.
        const table_bytes = shnum * @as(u64, shentsize);
        if (table_bytes > bytes.len or shoff > bytes.len - table_bytes) return error.MalformedElf;

        sections = gpa.alloc(SectionHeader, @intCast(shnum)) catch return error.OutOfMemory;
        for (0..@as(usize, @intCast(shnum))) |i| {
            const at: usize = @intCast(shoff + @as(u64, i) * shentsize);
            sections[i] = decodeShdr(bytes[at..][0..SHDR_SIZE], @intCast(i));
        }
    }
    errdefer gpa.free(sections);

    // A bogus `e_shstrndx` (past the table, or naming a non-STRTAB section)
    // costs the NAMES, not the object: every section then reads as "".
    var shstrtab: []const u8 = bytes[0..0];
    if (shstrndx != 0 and shstrndx < sections.len) {
        const s = sections[shstrndx];
        if (s.sh_type == SHT_STRTAB and
            s.sh_offset <= bytes.len and s.sh_size <= bytes.len - s.sh_offset)
        {
            shstrtab = bytes[@intCast(s.sh_offset)..][0..@intCast(s.sh_size)];
        }
    }

    return .{
        .gpa = gpa,
        .bytes = bytes,
        .owns_bytes = own_bytes,
        .e_type = rd(u16, ehdr, ehdr_type),
        .e_machine = rd(u16, ehdr, ehdr_machine),
        .sections = sections,
        .shstrtab = shstrtab,
    };
}

/// Read a whole file into memory (raw syscalls; this repo forbids libc).
/// Caller frees.
pub fn readFileAlloc(gpa: std.mem.Allocator, path: []const u8, max_bytes: usize) ImageOpenError![]u8 {
    if (comptime builtin.os.tag != .linux)
        @compileError("ebpf.elfsym is Linux-only (raw open/pread syscalls)");
    if (std.mem.findScalar(u8, path, 0) != null) return error.FileOpenFailed;

    const path_z = gpa.dupeSentinel(u8, path, 0) catch return error.OutOfMemory;
    defer gpa.free(path_z);

    var file = File.open(path_z.ptr) catch return error.FileOpenFailed;
    defer file.close();

    const len = file.size() catch return error.FileReadFailed;
    if (len > max_bytes) return error.FileTooLarge;
    const buf = gpa.alloc(u8, @intCast(len)) catch return error.OutOfMemory;
    errdefer gpa.free(buf);
    if (len != 0) file.readExact(0, buf) catch return error.FileReadFailed;
    return buf;
}

/// Read a whole file that does not report its size (`/proc` files).
pub fn readFileStreaming(gpa: std.mem.Allocator, path: [:0]const u8, max: usize) error{ OpenFailed, ReadFailed, TooLarge, OutOfMemory }![]u8 {
    if (comptime builtin.os.tag != .linux) @compileError("ebpf.kconfig is Linux-only");
    const rc = linux.open(path.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.OpenFailed;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var chunk: [16 * 1024]u8 = undefined;
    while (true) {
        const r = linux.read(fd, &chunk, chunk.len);
        switch (linux.errno(r)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.ReadFailed,
        }
        if (r == 0) break;
        if (out.items.len + r > max) return error.TooLarge;
        out.appendSlice(gpa, chunk[0..r]) catch return error.OutOfMemory;
    }
    return out.toOwnedSlice(gpa) catch return error.OutOfMemory;
}

/// Default ceiling for `openImageFile` — a relocatable BPF object is tens of
/// kilobytes; 256 MB is "something is wrong", not a real object.
pub const max_image_bytes: usize = 256 << 20;

/// `readFileAlloc` + `openImage`, with the resulting `Image` owning the bytes.
pub fn openImageFile(gpa: std.mem.Allocator, path: []const u8) ImageOpenError!Image {
    const bytes = try readFileAlloc(gpa, path, max_image_bytes);
    return openImage(gpa, bytes, true);
}

/// A read-only file, raw syscalls only (this repo forbids libc).
const File = struct {
    fd: linux.fd_t,

    fn open(path_z: [*:0]const u8) ResolveError!File {
        const rc = linux.open(path_z, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            else => return error.FileOpenFailed,
        }
        return .{ .fd = @intCast(rc) };
    }

    fn close(self: *File) void {
        _ = linux.close(self.fd);
        self.* = undefined;
    }

    /// Fill `buf` completely from `off`, or fail. A short read means the
    /// header pointed past the end of the file — a malformed object, not a
    /// transient condition.
    fn readExact(self: *File, off: u64, buf: []u8) ResolveError!void {
        if (off > std.math.maxInt(i64)) return error.MalformedElf;
        var n: usize = 0;
        while (n < buf.len) {
            const rc = linux.pread(self.fd, buf.ptr + n, buf.len - n, @intCast(off + n));
            switch (linux.errno(rc)) {
                .SUCCESS => {},
                .INTR => continue,
                else => return error.FileReadFailed,
            }
            if (rc == 0) return error.MalformedElf; // EOF mid-structure
            n += rc;
        }
    }

    fn size(self: *File) ResolveError!u64 {
        const rc = linux.lseek(self.fd, 0, linux.SEEK.END);
        switch (linux.errno(rc)) {
            .SUCCESS => return rc,
            else => return error.FileReadFailed,
        }
    }
};

// ── tests ────────────────────────────────────────────────────────────────────
//
// Three layers, none of them needing any privilege:
//  1. Pure: the vaddr -> file-offset conversion against hand-written
//     segments, including the skewed case that motivates this whole file.
//  2. A SYNTHETIC ELF64 built byte-by-byte in the test and written to a temp
//     file: full control over the layout, so the expected offsets are exact
//     constants rather than whatever the host's libc happens to look like.
//  3. A REAL on-disk library (`libc.so.6`), cross-checked by an INDEPENDENT
//     derivation — the section headers (`sh_addr`/`sh_offset`) rather than
//     the program headers this module uses. Both must agree; a
//     vaddr-vs-offset mix-up shows up as a mismatch. Skips (never fails) if
//     no such library is present.

const testing = std.testing;

test "ELF64 field offsets match std's struct layout" {
    try testing.expectEqual(EHDR_SIZE, @sizeOf(elf.Elf64_Ehdr));
    try testing.expectEqual(ehdr_type, @offsetOf(elf.Elf64_Ehdr, "e_type"));
    try testing.expectEqual(ehdr_phoff, @offsetOf(elf.Elf64_Ehdr, "e_phoff"));
    try testing.expectEqual(ehdr_shoff, @offsetOf(elf.Elf64_Ehdr, "e_shoff"));
    try testing.expectEqual(ehdr_ehsize, @offsetOf(elf.Elf64_Ehdr, "e_ehsize"));
    try testing.expectEqual(ehdr_phentsize, @offsetOf(elf.Elf64_Ehdr, "e_phentsize"));
    try testing.expectEqual(ehdr_phnum, @offsetOf(elf.Elf64_Ehdr, "e_phnum"));
    try testing.expectEqual(ehdr_shentsize, @offsetOf(elf.Elf64_Ehdr, "e_shentsize"));
    try testing.expectEqual(ehdr_shnum, @offsetOf(elf.Elf64_Ehdr, "e_shnum"));

    try testing.expectEqual(PHDR_SIZE, @sizeOf(elf.Elf64.Phdr));
    try testing.expectEqual(phdr_type, @offsetOf(elf.Elf64.Phdr, "type"));
    try testing.expectEqual(phdr_offset, @offsetOf(elf.Elf64.Phdr, "offset"));
    try testing.expectEqual(phdr_vaddr, @offsetOf(elf.Elf64.Phdr, "vaddr"));
    try testing.expectEqual(phdr_filesz, @offsetOf(elf.Elf64.Phdr, "filesz"));
    try testing.expectEqual(phdr_memsz, @offsetOf(elf.Elf64.Phdr, "memsz"));

    try testing.expectEqual(SHDR_SIZE, @sizeOf(elf.Elf64_Shdr));
    try testing.expectEqual(shdr_type, @offsetOf(elf.Elf64_Shdr, "sh_type"));
    try testing.expectEqual(shdr_offset, @offsetOf(elf.Elf64_Shdr, "sh_offset"));
    try testing.expectEqual(shdr_size, @offsetOf(elf.Elf64_Shdr, "sh_size"));
    try testing.expectEqual(shdr_link, @offsetOf(elf.Elf64_Shdr, "sh_link"));
    try testing.expectEqual(shdr_entsize, @offsetOf(elf.Elf64_Shdr, "sh_entsize"));

    try testing.expectEqual(SYM_SIZE, @sizeOf(elf.Elf64_Sym));
    try testing.expectEqual(sym_name, @offsetOf(elf.Elf64_Sym, "st_name"));
    try testing.expectEqual(sym_info, @offsetOf(elf.Elf64_Sym, "st_info"));
    try testing.expectEqual(sym_shndx, @offsetOf(elf.Elf64_Sym, "st_shndx"));
    try testing.expectEqual(sym_value, @offsetOf(elf.Elf64_Sym, "st_value"));
    try testing.expectEqual(sym_size, @offsetOf(elf.Elf64_Sym, "st_size"));
}

test "vaddrToFileOffset: the skewed segment is the whole point" {
    // Modeled on a real glibc layout: three 1:1 segments and one whose
    // vaddr runs 0x1000 ahead of its file offset.
    const segs = [_]Segment{
        .{ .p_offset = 0x0, .p_vaddr = 0x0, .p_filesz = 0x27000, .p_memsz = 0x27000 },
        .{ .p_offset = 0x28000, .p_vaddr = 0x28000, .p_filesz = 0x198000, .p_memsz = 0x198000 },
        .{ .p_offset = 0x20db98, .p_vaddr = 0x20eb98, .p_filesz = 0x4af0, .p_memsz = 0x121f8 },
    };

    // 1:1 segments.
    try testing.expectEqual(@as(?u64, 0x100), vaddrToFileOffset(&segs, 0x100));
    try testing.expectEqual(@as(?u64, 0xb5110), vaddrToFileOffset(&segs, 0xb5110));
    // The skewed one: offset = vaddr - 0x1000.
    try testing.expectEqual(@as(?u64, 0x20db98), vaddrToFileOffset(&segs, 0x20eb98));
    try testing.expectEqual(@as(?u64, 0x20eb98), vaddrToFileOffset(&segs, 0x20fb98));
    // Last byte still inside p_filesz.
    try testing.expectEqual(@as(?u64, 0x212687), vaddrToFileOffset(&segs, 0x213687));
    // One past p_filesz = .bss: no file bytes, must NOT fall through to
    // "offset + delta".
    try testing.expectEqual(@as(?u64, null), vaddrToFileOffset(&segs, 0x213688));
    // Between segments, and before everything.
    try testing.expectEqual(@as(?u64, null), vaddrToFileOffset(&segs, 0x27500));
    try testing.expectEqual(@as(?u64, null), vaddrToFileOffset(&segs, 0x400000));
    // A zero-filesz segment never matches.
    const empty = [_]Segment{.{ .p_offset = 0x10, .p_vaddr = 0x1000, .p_filesz = 0, .p_memsz = 0x2000 }};
    try testing.expectEqual(@as(?u64, null), vaddrToFileOffset(&empty, 0x1000));
}

test "nameMatches handles bare and version-suffixed symbol names" {
    try testing.expect(nameMatches("malloc\x00", "malloc"));
    try testing.expect(nameMatches("malloc@@GLIBC_2.2.5\x00", "malloc"));
    try testing.expect(nameMatches("malloc@GLIBC_2.2.5\x00", "malloc"));
    try testing.expect(!nameMatches("mallocx\x00", "malloc"));
    try testing.expect(!nameMatches("xmalloc\x00", "malloc"));
    try testing.expect(!nameMatches("\x00", "malloc"));
}

/// Build a small but structurally complete ELF64 shared object in memory.
/// Layout (all offsets are exact and asserted by the tests below):
///
/// ```text
/// 0x0000  Ehdr (64)
/// 0x0040  Phdr[0] PT_LOAD  off 0x0000 vaddr 0x0000 filesz 0x1000   (1:1)
/// 0x0078  Phdr[1] PT_LOAD  off 0x1000 vaddr 0x2000 filesz 0x0800   (skew 0x1000)
/// 0x0100  .strtab
/// 0x0200  .symtab (4 entries)
/// 0x0400  Shdr[0..4]
/// 0x1000  the second segment's bytes
/// ```
const SynthElf = struct {
    bytes: []u8,

    const strtab_off: usize = 0x100;
    const symtab_off: usize = 0x200;
    const shdr_off: usize = 0x400;
    const total: usize = 0x1800;

    // Symbols placed in the image.
    const flat_vaddr: u64 = 0x0400; // in segment 0 -> file offset 0x0400
    const skewed_vaddr: u64 = 0x2040; // in segment 1 -> file offset 0x1040
    const bss_vaddr: u64 = 0x2900; // past p_filesz -> no file mapping

    fn build(gpa: std.mem.Allocator) ![]u8 {
        const b = try gpa.alloc(u8, total);
        @memset(b, 0);

        // ── Ehdr ──
        @memcpy(b[0..4], elf.MAGIC);
        b[elf.EI.CLASS] = @backingInt(elf.CLASS.@"64");
        b[elf.EI.DATA] = switch (native_endian) {
            .little => @backingInt(elf.DATA.@"2LSB"),
            .big => @backingInt(elf.DATA.@"2MSB"),
        };
        b[elf.EI.VERSION] = 1;
        wr(u16, b, ehdr_type, 3); // ET_DYN
        wr(u64, b, ehdr_phoff, 0x40);
        wr(u64, b, ehdr_shoff, shdr_off);
        wr(u16, b, ehdr_ehsize, EHDR_SIZE);
        wr(u16, b, ehdr_phentsize, PHDR_SIZE);
        wr(u16, b, ehdr_phnum, 2);
        wr(u16, b, ehdr_shentsize, SHDR_SIZE);
        wr(u16, b, ehdr_shnum, 4);

        // ── Phdrs ──
        putPhdr(b, 0x40, 0x0000, 0x0000, 0x1000, 0x1000);
        putPhdr(b, 0x40 + PHDR_SIZE, 0x1000, 0x2000, 0x0800, 0x1000);

        // ── .strtab ── (index 0 must be the empty string)
        const names = "\x00flat_fn\x00skewed_fn\x00bss_obj\x00a_data_sym\x00";
        @memcpy(b[strtab_off..][0..names.len], names);
        const off_flat: u32 = 1;
        const off_skewed: u32 = 9;
        const off_bss: u32 = 19;
        const off_data: u32 = 27;

        // ── .symtab ── entry 0 is the reserved null symbol
        putSym(b, symtab_off + 1 * SYM_SIZE, off_flat, STT_FUNC, 1, flat_vaddr, 0x20);
        putSym(b, symtab_off + 2 * SYM_SIZE, off_skewed, STT_FUNC, 2, skewed_vaddr, 0x30);
        putSym(b, symtab_off + 3 * SYM_SIZE, off_bss, STT_OBJECT, 3, bss_vaddr, 8);
        putSym(b, symtab_off + 4 * SYM_SIZE, off_data, STT_OBJECT, 2, skewed_vaddr + 0x10, 4);

        // ── Shdrs ── 0 = null, 1 = .strtab, 2 = .symtab, 3 = a decoy
        putShdr(b, shdr_off + 1 * SHDR_SIZE, @backingInt(elf.SHT.STRTAB), strtab_off, names.len, 0, 0);
        putShdr(b, shdr_off + 2 * SHDR_SIZE, SHT_SYMTAB, symtab_off, 5 * SYM_SIZE, 1, SYM_SIZE);
        putShdr(b, shdr_off + 3 * SHDR_SIZE, @backingInt(elf.SHT.PROGBITS), 0x1000, 0x800, 0, 0);

        // Recognizable payload bytes at the two resolvable symbols, so a
        // test can prove the offset names the right place.
        b[0x0400] = 0xAA;
        b[0x1040] = 0xBB;
        return b;
    }

    fn wr(comptime T: type, buf: []u8, off: usize, v: T) void {
        std.mem.writeInt(T, buf[off..][0..@divExact(@typeInfo(T).int.bits, 8)], v, native_endian);
    }

    fn putPhdr(b: []u8, at: usize, p_off: u64, p_vaddr: u64, p_filesz: u64, p_memsz: u64) void {
        wr(u32, b, at + phdr_type, PT_LOAD);
        wr(u64, b, at + phdr_offset, p_off);
        wr(u64, b, at + phdr_vaddr, p_vaddr);
        wr(u64, b, at + phdr_filesz, p_filesz);
        wr(u64, b, at + phdr_memsz, p_memsz);
    }

    fn putSym(b: []u8, at: usize, st_name: u32, kind: u4, shndx: u16, value: u64, sz: u64) void {
        wr(u32, b, at + sym_name, st_name);
        b[at + sym_info] = (1 << 4) | @as(u8, kind); // STB_GLOBAL | kind
        wr(u16, b, at + sym_shndx, shndx);
        wr(u64, b, at + sym_value, value);
        wr(u64, b, at + sym_size, sz);
    }

    fn putShdr(b: []u8, at: usize, sh_ty: u32, off: u64, sz: u64, link: u32, ent: u64) void {
        wr(u32, b, at + shdr_type, sh_ty);
        wr(u64, b, at + shdr_offset, off);
        wr(u64, b, at + shdr_size, sz);
        wr(u32, b, at + shdr_link, link);
        wr(u64, b, at + shdr_entsize, ent);
    }
};

// ── fuzz: openImage off the wire, never panics ──────────────────────────────
//
// `openImage` is the entry point for a BPF loader's ELF64 container parse —
// bytes from a `.o` a caller asks to load, an attacker-supplied binary with
// offset/count tables (`e_shoff`/`e_shnum`, `sh_offset`/`sh_size`) that point
// into each other exactly like this file's own module doc warns about
// ("only the header and the section-header table are validated eagerly; a
// section whose sh_offset/sh_size runs past the end of the buffer is caught
// when its data is asked for"). Build a structurally valid image via the
// same `SynthElf` builder the round-trip tests above already use (so the
// fuzzer reaches the section-table walk and every accessor's deferred
// bounds-check, instead of bouncing off `NotAnElf` on the first four
// bytes), then truncate and/or flip bytes.
//
// NOTE: `readFileAlloc` (also named in the task this harness closes out) is
// deliberately NOT fuzzed here — it is a thin file-read wrapper (open +
// size-check against a caller-supplied cap + pread), not a parser; it never
// interprets the bytes it reads, so there is nothing structural to fuzz.
// `openImage` is the actual untrusted-container parser: it takes bytes
// directly with no file I/O at all, which is the real boundary and the
// target below.

/// A real clang-built BPF object, for the corpus below. `object.zig` embeds
/// the same file; this module is the layer under it, and the point of having
/// it here is that the synthetic fixture is 1 KiB of hand-written headers
/// while this is 4 KiB of what a compiler actually emits.
const fx_real_elf = @embedFile("testdata/xdp_pass.bpf.o");

/// ELF images for `fuzzOpenImage`, laid out the way its draws read them: a
/// `testkit.fuzz` slice seed (u32 length + image), then two eight-octet
/// little-endian words carrying the section index and the entry index the
/// accessor walk is asked about.
///
/// ⭐ Built at run time from this file's own `SynthElf` fixture and the real
/// object above rather than quoted as hex: an ELF header is a run of
/// native-width offsets, so a hex corpus would be a 64-bit little-endian one.
///
/// ⛔ The two index words are not decoration. `fuzzWalkAccessors` takes a
/// section index and an UNBOUNDED entry index, and the doc comment on it
/// explains at length why the entry index must be unbounded — that domain is
/// where the overflow lived. Both used to be drawn AFTER the input was spent,
/// so `i` was 0 (the null section, whose `sh_size` is 0 and whose accessors
/// return immediately) and `n` was 0 (the one index whose product with any
/// `sh_entsize` cannot overflow). The harness's own comment says the
/// unbounded index "is the point"; it had never once been unbounded.
const ElfCorpus = struct {
    store: [131072]u8 = undefined,
    used: usize = 0,
    entries: [10][]const u8 = undefined,
    sections: [10]u32 = undefined,
    indices: [10]u32 = undefined,
    n: usize = 0,

    fn push(self: *ElfCorpus, image: []const u8, section: u32, index: u32) void {
        const head = testkit.fuzz.seedInto(self.store[self.used..], image);
        std.mem.writeInt(u64, self.store[self.used + head.len ..][0..8], section, .little);
        std.mem.writeInt(u64, self.store[self.used + head.len + 8 ..][0..8], index, .little);
        self.entries[self.n] = self.store[self.used..][0 .. head.len + 16];
        self.sections[self.n] = section;
        self.indices[self.n] = index;
        self.used += head.len + 16;
        self.n += 1;
    }

    fn build(self: *ElfCorpus, gpa: std.mem.Allocator) ![]const []const u8 {
        const synth = try SynthElf.build(gpa);
        defer gpa.free(synth);

        // The synthetic image, asked about its symtab (section 2, 5 symbols)
        // and its relocation section (3), at both an in-range index and the
        // unbounded one the accessors' arithmetic must survive.
        self.push(synth, 2, 1);
        self.push(synth, 2, std.math.maxInt(u32));
        self.push(synth, 3, std.math.maxInt(u32));

        // ⭐ The hostile shape, pre-built rather than hoped for. `sh_entsize`
        // is a u64 the format never bounds from above; `1 << 62` times any
        // index above 3 exceeds `maxInt(u64)`, which is the product the reject
        // path must reach without ever forming. A fuzzer flipping bytes at
        // random in a 1 KiB image lands on those eight octets essentially
        // never, so it goes in the corpus.
        const huge = try gpa.dupe(u8, synth);
        defer gpa.free(huge);
        SynthElf.wr(u64, huge, SynthElf.shdr_off + 2 * SHDR_SIZE + shdr_entsize, 1 << 62);
        SynthElf.wr(u64, huge, SynthElf.shdr_off + 3 * SHDR_SIZE + shdr_entsize, 1 << 62);
        self.push(huge, 2, std.math.maxInt(u32));
        self.push(huge, 3, 4); // the smallest index whose product wraps

        // A real clang-built object: a section table nobody hand-wrote.
        self.push(fx_real_elf, 1, 0);
        self.push(fx_real_elf, 0xffff, std.math.maxInt(u32)); // a section past the end

        // Truncations at the boundaries `openImage` checks in order: shorter
        // than the four-octet magic, an `e_ident` with no `e_shoff` behind it,
        // and a section table running off the end of the file.
        self.push(synth[0..2], 0, 0);
        self.push(synth[0..48], 0, 0);
        self.push(synth[0..@min(synth.len, SynthElf.shdr_off + SHDR_SIZE)], 1, 0);

        return self.entries[0..self.n];
    }
};

const fz = @import("fuzz_test.zig");
const ElfMark = fz.Marker(enum { opened, refused, walked, symbols });

test "fuzz: openImage never panics on a truncated/mutated synthetic ELF image" {
    var corpus: ElfCorpus = .{};
    try testing.fuzz({}, fuzzOpenImageSmith, .{ .corpus = try corpus.build(testing.allocator) });
}

test "fuzz driver: EBPF_FUZZ (elf)" {
    try fz.fuzz_driver.run(fuzzOpenImage, .{ .prefix = "EBPF_FUZZ", .name = "ebpf-elf" });
}

test "fuzz harness: elf, 500 seeds, reaches every outcome" {
    try ElfMark.reach(fuzzOpenImage, "ebpf-elf", 500);
}

fn fuzzOpenImageSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzOpenImage(std.testing.Smith, smith, testing.allocator);
}

test "corpus: every ELF seed reaches openImage, and the walked counts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment, over the
    // SAME corpus the harness gets. `nonempty` is the reach claim and the only
    // check that catches a seed grown past the harness's buffer, which
    // `Smith.slice` reads back as the EMPTY one — and this corpus contains a
    // 4 KiB real object, so at the old 256-octet idiom it would have been the
    // empty seed even if the draw had worked.
    //
    // ⛔ `opened` is not the second number: an image can open with a section
    // table nobody walks. `walked` counts accessor calls actually made, and
    // `unbounded` counts the rounds where the entry index really was above
    // what any count check would allow — the domain this harness's own doc
    // comment says is the point of it, and which it never entered.
    var corpus: ElfCorpus = .{};
    const gpa = testing.allocator;
    const entries = try corpus.build(gpa);
    var nonempty: usize = 0;
    var opened: usize = 0;
    var walked: usize = 0;
    var unbounded: usize = 0;
    var words: usize = 0;
    for (entries, corpus.sections[0..corpus.n], corpus.indices[0..corpus.n]) |sd, want_sec, want_idx| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [16384]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const sec: u32 = @truncate(smith.value(u64));
        const idx: u32 = @truncate(smith.value(u64));
        if (sec == want_sec and idx == want_idx) words += 1;
        var image = openImage(gpa, buf[0..len], false) catch continue;
        defer image.deinit();
        opened += 1;
        if (image.sections.len > 0) {
            const i: usize = sec % image.sections.len;
            fuzzWalkAccessors(&image, i, idx);
            walked += 1;
            if (image.symbolCount(i) catch null) |cnt| {
                if (idx >= cnt) unbounded += 1;
            }
        }
        std.mem.doNotOptimizeAway(image.symtabIndex());
        std.mem.doNotOptimizeAway(image.findSection("license"));
    }
    try testing.expectEqual(entries.len, nonempty);
    try testing.expectEqual(entries.len, words);
    try testing.expectEqual(@as(usize, 7), opened);
    try testing.expectEqual(@as(usize, 7), walked);
    try testing.expectEqual(@as(usize, 5), unbounded);
}

fn fuzzOpenImage(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var corpus: ElfCorpus = .{};
    const entries: []const []const u8 = if (S == fz.fuzz_driver.Rng) corpus.build(gpa) catch return else &.{};
    // 16384, not a synthetic 1 KiB: the corpus carries a real 4 KiB clang
    // object, and a seed longer than the buffer is not a big seed —
    // `Smith.slice` reads it back as the EMPTY one.
    var buf: [16384]u8 = undefined;
    // ⚠ The image is drawn as BYTES now, in one `src.slice` call. It used to
    // be built here: `SynthElf.build()` truncated to
    // `valueRangeAtMost(u32, 0, seed.len)` and then byte-flipped
    // `valueRangeAtMost(u8, 0, 12)` times. A ranged draw reads eight input
    // octets as a little-endian u64 and returns the range MINIMUM unless the
    // whole word lies inside the range, so outside `--fuzz` BOTH collapsed:
    // **length 0 and zero flips**. The one input this target ever ran was the
    // empty slice, which `openImage` refuses at the magic.
    //
    // ⛔ Measured over the corpus above: **0 of 10 seeds non-empty,
    // 0 images opened and 0 accessor walks before; 10 of 10 non-empty, 7
    // opened, 7 accessor walks and 5 of them in the unbounded-index domain
    // this harness exists for, after.**
    const len: usize = fz.drawInput(S, src, &buf, entries);
    // ⚠ Both index words travel in the seed's tail. They used to be
    // `src.index(image.sections.len)` and `src.value(u32)`, drawn after
    // the input was spent — so the section was 0 (the null section) and the
    // entry index was 0, which is the one value whose product with any
    // `sh_entsize` cannot overflow. See `fuzzWalkAccessors`, whose whole doc
    // comment is about that index needing to be unbounded.
    const sec: u32 = @truncate(src.value(u64));
    const idx: u32 = @truncate(src.value(u64));

    var image = openImage(gpa, buf[0..len], false) catch {
        ElfMark.mark(.refused);
        return;
    };
    defer image.deinit();

    ElfMark.mark(.opened);
    if (image.sections.len > 0) {
        ElfMark.mark(.walked);
        if (image.symbolCount(sec % image.sections.len) catch null) |cnt| {
            if (cnt > 0) ElfMark.mark(.symbols);
        }
        fuzzWalkAccessors(&image, sec % image.sections.len, idx);
    }
    _ = image.symtabIndex();
    _ = image.findSection("license");
}

/// The accessor walk one fuzz iteration performs, factored out so the
/// reachability test below drives the SAME calls the fuzzer makes rather
/// than a look-alike. Every one of these must fail closed (a typed
/// `ImageError`), never panic, against a section table whose
/// `sh_offset`/`sh_size`/`sh_entsize` a mutation may have pushed anywhere.
///
/// **`n` is an UNBOUNDED `u32`, and that is the point.** This walk used to
/// draw its index as `smith.index(symbolCount(i))` — i.e. always
/// `n < data.len / ent`, which is precisely the constraint that makes
/// `n * ent` unable to overflow. The harness therefore excluded, by
/// construction, the one domain in which the accessors' index arithmetic
/// could go wrong; the overflow panic that lived there was found by reading
/// the code, not by this fuzzer, and `object.zig`'s relocation walk feeds
/// exactly that domain (`rel.sym`, the high half of a raw `r_info`).
/// The in-range case is kept too — reduced from the same draw so it costs
/// no extra entropy — because the success path has to stay covered.
fn fuzzWalkAccessors(image: *const Image, i: usize, n: u32) void {
    _ = image.sectionName(i);
    _ = image.sectionData(i) catch {};
    _ = image.symbol(i, n) catch {};
    _ = image.relocation(i, n) catch {};
    if (image.symbolCount(i) catch null) |cnt| {
        if (cnt > 0) _ = image.symbol(i, n % cnt) catch {};
    }
    if (image.relocationCount(i) catch null) |rcnt| {
        if (rcnt > 0) _ = image.relocation(i, n % rcnt) catch {};
    }
}

test "the elfsym fuzz harness reaches the unbounded entry-index domain (reachability)" {
    // Guards the harness that guards the parser. The hostile shape is a
    // `sh_entsize` the file format never bounds from above; combined with an
    // index straight off the wire it is the arithmetic that used to panic.
    const gpa = testing.allocator;
    const seed = try SynthElf.build(gpa);
    defer gpa.free(seed);

    // Non-vacuity first, on the UNPATCHED image: the same walk over the
    // synthetic symtab (section 2) really does reach working accessors and
    // decode a symbol, so this test is not merely watching everything fail.
    {
        var ok_image = try openImage(gpa, seed, false);
        defer ok_image.deinit();
        try testing.expectEqual(@as(u32, 5), try ok_image.symbolCount(2));
        const sym = try ok_image.symbol(2, 1);
        try testing.expectEqualStrings("flat_fn", ok_image.symbolName(2, sym));
        fuzzWalkAccessors(&ok_image, 2, std.math.maxInt(u32));
    }

    // `1 << 62` is chosen so that the product with any index above 3
    // exceeds `maxInt(u64)` — the value the reject path must reach without
    // ever forming that product.
    const huge: u64 = 1 << 62;
    SynthElf.wr(u64, seed, SynthElf.shdr_off + 2 * SHDR_SIZE + shdr_entsize, huge);
    SynthElf.wr(u64, seed, SynthElf.shdr_off + 3 * SHDR_SIZE + shdr_entsize, huge);

    var image = try openImage(gpa, seed, false);
    defer image.deinit();

    // The exact call `object.zig:collectRelocations` makes — an index with
    // no count check in front of it — on both accessors, because the two
    // are byte-identical in shape and only one of them had a caller.
    try testing.expectError(error.MalformedElf, image.symbol(2, std.math.maxInt(u32)));
    try testing.expectError(error.MalformedElf, image.relocation(3, std.math.maxInt(u32)));
    // And the boundary of the overflow itself: n = 4 is the smallest index
    // whose product with `1 << 62` wraps.
    try testing.expectError(error.MalformedElf, image.symbol(2, 4));
    try testing.expectError(error.MalformedElf, image.relocation(3, 4));

    // Finally the harness's own walk, with the same unbounded index, over
    // both patched sections: it returns, which is the whole claim.
    fuzzWalkAccessors(&image, 2, std.math.maxInt(u32));
    fuzzWalkAccessors(&image, 3, std.math.maxInt(u32));
}

/// Write `bytes` to a private temp path and return the path (caller frees).
/// Raw syscalls only — this module forbids libc, and `std.fs`'s 0.16 API
/// needs an `Io` this module deliberately does not take.
fn writeTempFile(gpa: std.mem.Allocator, tag: []const u8, bytes: []const u8) ![:0]u8 {
    const path = try gpa.printSentinel("/tmp/zig-libs-ebpf-{s}-{d}.bin", .{ tag, linux.getpid() }, 0);
    errdefer gpa.free(path);
    const rc = linux.open(path.ptr, .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .TRUNC = true,
        .CLOEXEC = true,
    }, 0o600);
    if (linux.errno(rc) != .SUCCESS) return error.TempFileFailed;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    var n: usize = 0;
    while (n < bytes.len) {
        const w = linux.write(fd, bytes.ptr + n, bytes.len - n);
        switch (linux.errno(w)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.TempFileFailed,
        }
        n += w;
    }
    return path;
}

test "synthetic ELF: symbol offsets, including the skewed segment" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const gpa = testing.allocator;

    const image = try SynthElf.build(gpa);
    defer gpa.free(image);
    const path = try writeTempFile(gpa, "synth", image);
    defer {
        _ = linux.unlink(path.ptr);
        gpa.free(path);
    }

    // A symbol in the 1:1 segment: offset == vaddr.
    const flat = try resolveFunc(gpa, path, "flat_fn");
    try testing.expectEqual(@as(u64, SynthElf.flat_vaddr), flat.vaddr);
    try testing.expectEqual(@as(u64, 0x0400), flat.file_offset);
    try testing.expectEqual(@as(u64, 0x20), flat.size);
    try testing.expectEqual(Symbol.Kind.func, flat.kind);
    try testing.expectEqual(Table.symtab, flat.table);
    try testing.expectEqual(@as(u8, 0xAA), image[@intCast(flat.file_offset)]);

    // The one that matters: vaddr 0x2040 in a segment mapped from 0x1000.
    const skew = try resolveFunc(gpa, path, "skewed_fn");
    try testing.expectEqual(@as(u64, SynthElf.skewed_vaddr), skew.vaddr);
    try testing.expectEqual(@as(u64, 0x1040), skew.file_offset);
    try testing.expect(skew.file_offset != skew.vaddr);
    try testing.expectEqual(@as(u8, 0xBB), image[@intCast(skew.file_offset)]);

    // A .bss-style symbol past p_filesz has no file bytes at all.
    try testing.expectError(error.NoFileMapping, resolve(gpa, path, "bss_obj"));

    // funcs_only filters data symbols out; the default does not.
    try testing.expectError(error.SymbolNotFound, resolveFunc(gpa, path, "a_data_sym"));
    const data = try resolve(gpa, path, "a_data_sym");
    try testing.expectEqual(Symbol.Kind.object, data.kind);
    try testing.expectEqual(@as(u64, 0x1050), data.file_offset);

    // Missing symbols and a .dynsym-only lookup on an object without one.
    try testing.expectError(error.SymbolNotFound, resolve(gpa, path, "nope"));
    try testing.expectError(
        error.SymbolNotFound,
        resolveOpts(gpa, path, "flat_fn", .{ .table = .dynsym }),
    );
    // The convenience wrapper agrees with the full result.
    try testing.expectEqual(@as(u64, 0x1040), try resolveFuncOffset(gpa, path, "skewed_fn"));
}

test "malformed inputs are typed errors, never a mis-parse" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const gpa = testing.allocator;

    try testing.expectError(error.FileOpenFailed, resolve(gpa, "/nonexistent/zig-libs-ebpf", "x"));

    // Not an ELF at all.
    {
        const path = try writeTempFile(gpa, "notelf", strRepeat("#!/bin/sh\necho hi\n", 8));
        defer {
            _ = linux.unlink(path.ptr);
            gpa.free(path);
        }
        try testing.expectError(error.NotAnElf, resolve(gpa, path, "x"));
    }
    // ELF magic, wrong class (32-bit).
    {
        const img = try SynthElf.build(gpa);
        defer gpa.free(img);
        img[elf.EI.CLASS] = @backingInt(elf.CLASS.@"32");
        const path = try writeTempFile(gpa, "elf32", img);
        defer {
            _ = linux.unlink(path.ptr);
            gpa.free(path);
        }
        try testing.expectError(error.UnsupportedElf, resolve(gpa, path, "x"));
    }
    // A section header table pointing past the end of the file.
    {
        const img = try SynthElf.build(gpa);
        defer gpa.free(img);
        SynthElf.wr(u64, img, ehdr_shoff, 0x100000);
        const path = try writeTempFile(gpa, "shoff", img);
        defer {
            _ = linux.unlink(path.ptr);
            gpa.free(path);
        }
        try testing.expectError(error.MalformedElf, resolve(gpa, path, "x"));
    }
    // An absurd section count.
    {
        const img = try SynthElf.build(gpa);
        defer gpa.free(img);
        SynthElf.wr(u16, img, ehdr_shnum, 0xffff);
        SynthElf.wr(u16, img, ehdr_shentsize, 0); // also under-sized
        const path = try writeTempFile(gpa, "shnum", img);
        defer {
            _ = linux.unlink(path.ptr);
            gpa.free(path);
        }
        try testing.expectError(error.MalformedElf, resolve(gpa, path, "x"));
    }
    // An empty name never resolves.
    try testing.expectError(error.SymbolNotFound, resolve(gpa, "/proc/self/exe", ""));
}

/// Independent oracle for the real-library test: derive a file offset from
/// the SECTION headers (`sh_addr` + `sh_offset`) instead of the program
/// headers `vaddrToFileOffset` uses. Two different tables that must agree.
fn fileOffsetViaSections(gpa: std.mem.Allocator, path: []const u8, vaddr: u64) !?u64 {
    const path_z = try gpa.dupeSentinel(u8, path, 0);
    defer gpa.free(path_z);
    var file = try File.open(path_z.ptr);
    defer file.close();

    var ehdr: [EHDR_SIZE]u8 = undefined;
    try file.readExact(0, &ehdr);
    const shoff = rd(u64, &ehdr, ehdr_shoff);
    const shentsize = rd(u16, &ehdr, ehdr_shentsize);
    const shnum = rd(u16, &ehdr, ehdr_shnum);

    var buf: [SHDR_SIZE]u8 = undefined;
    var i: u64 = 0;
    while (i < shnum) : (i += 1) {
        try file.readExact(shoff + i * shentsize, &buf);
        const sh_addr = rd(u64, &buf, 16); // sh_addr
        const sh_off = rd(u64, &buf, shdr_offset);
        const sh_size = rd(u64, &buf, shdr_size);
        const sh_ty = rd(u32, &buf, shdr_type);
        if (sh_addr == 0 or sh_size == 0) continue;
        if (sh_ty == 8) continue; // SHT_NOBITS = .bss, no file bytes
        if (vaddr < sh_addr or vaddr >= sh_addr + sh_size) continue;
        return sh_off + (vaddr - sh_addr);
    }
    return null;
}

test "the elfsym size ceilings are the shipped literals, and each one rejects BEFORE it allocates" {
    // These three are the only guards on allocations sized straight from
    // the file: `max_sections` bounds `gpa.alloc(Section, shnum)` in the
    // file-reading path (which, unlike `openImage`, has no "the table must
    // fit in the file" cross-check), and `max_table_bytes` is the ONLY
    // bound on `gpa.alloc(u8, strtab.sh_size)` — `sh_size` is never
    // compared to the file length before that allocation.
    //
    // Written as decimal literals rather than as `1 << 16` / `64 << 20`,
    // and never as `max_sections + 1`: a test phrased in terms of the
    // constant re-asserts whatever the constant happens to be and stays
    // green for any value at all.
    try testing.expectEqual(@as(u64, 65536), max_sections); // 1 << 16
    try testing.expectEqual(@as(u64, 4096), max_segments); // 1 << 12
    try testing.expectEqual(@as(u64, 67108864), max_table_bytes); // 64 << 20

    if (builtin.os.tag != .linux) return error.SkipZigTest;

    // Every oversized *read* in this file already ends in
    // `error.MalformedElf` (that is what `readExact` returns at EOF), so an
    // error code alone cannot tell "the ceiling refused it" from "it was
    // allowed through and died later". A budgeted allocator can: the whole
    // resolve runs inside 1 MiB, so anything that gets PAST a ceiling and
    // allocates from the file's own numbers comes back `OutOfMemory`
    // instead. That is the discriminator below.
    const budget = try testing.allocator.alloc(u8, 1 << 20);
    defer testing.allocator.free(budget);

    // Non-vacuity: an untouched image resolves inside that budget, so the
    // two `MalformedElf`s below are the ceilings and not the budget.
    {
        const img = try SynthElf.build(testing.allocator);
        defer testing.allocator.free(img);
        const path = try writeTempFile(testing.allocator, "capok", img);
        defer {
            _ = linux.unlink(path.ptr);
            testing.allocator.free(path);
        }
        var fba = std.heap.FixedBufferAllocator.init(budget);
        const sym = try resolve(fba.allocator(), path, "flat_fn");
        try testing.expectEqual(SynthElf.flat_vaddr, sym.vaddr);
    }

    // `max_sections`. `e_shnum == 0` is the gABI escape that moves the real
    // count into section 0's `sh_size`, so the count is a full u64 and this
    // ceiling is the only thing in its way. One past the shipped value.
    {
        const img = try SynthElf.build(testing.allocator);
        defer testing.allocator.free(img);
        SynthElf.wr(u16, img, ehdr_shnum, 0);
        SynthElf.wr(u64, img, SynthElf.shdr_off + shdr_size, 65537);
        const path = try writeTempFile(testing.allocator, "shcap", img);
        defer {
            _ = linux.unlink(path.ptr);
            testing.allocator.free(path);
        }
        var fba = std.heap.FixedBufferAllocator.init(budget);
        // With the ceiling: refused. Without it: 65537 `Section`s are
        // allocated from a 1 MiB budget and the answer is `OutOfMemory`.
        try testing.expectError(error.MalformedElf, resolve(fba.allocator(), path, "flat_fn"));
    }

    // `max_table_bytes`, same shape: the string table's `sh_size` is what
    // sizes the allocation, and nothing has compared it to the file length.
    {
        const img = try SynthElf.build(testing.allocator);
        defer testing.allocator.free(img);
        SynthElf.wr(u64, img, SynthElf.shdr_off + 1 * SHDR_SIZE + shdr_size, 67108865);
        const path = try writeTempFile(testing.allocator, "tblcap", img);
        defer {
            _ = linux.unlink(path.ptr);
            testing.allocator.free(path);
        }
        var fba = std.heap.FixedBufferAllocator.init(budget);
        try testing.expectError(error.MalformedElf, resolve(fba.allocator(), path, "flat_fn"));
    }
}

test "real library: resolved offsets agree with an independent derivation" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const gpa = testing.allocator;

    // Verified by hand on the machine this was written on:
    //   readelf -lW /lib/x86_64-linux-gnu/libc.so.6   # PT_LOAD table
    //   nm -D --defined-only /lib/x86_64-linux-gnu/libc.so.6 | grep -w malloc
    //     -> 00000000000b5110 T malloc@@GLIBC_2.2.5
    //   readelf -sW /lib/x86_64-linux-gnu/libc.so.6 | grep -w environ
    // The exact numbers are NOT asserted (they change with every libc
    // update); what is asserted is that this module's program-header
    // derivation matches the section-header derivation for the same symbol,
    // which is what a vaddr-vs-file-offset mix-up would break.
    const candidates = [_][]const u8{
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/usr/lib/x86_64-linux-gnu/libc.so.6",
        "/lib64/libc.so.6",
        "/usr/lib/libc.so.6",
        "/lib/aarch64-linux-gnu/libc.so.6",
    };
    const path: []const u8 = for (candidates) |c| {
        const rc = linux.open(@ptrCast(c.ptr), .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (linux.errno(rc) == .SUCCESS) {
            _ = linux.close(@intCast(rc));
            break c;
        }
    } else {
        if (verboseSkip()) std.debug.print("\nebpf elfsym real-library test SKIPPED: no libc.so.6 found.\n", .{});
        return error.SkipZigTest;
    };

    const sym = resolveFunc(gpa, path, "malloc") catch |e| {
        if (verboseSkip()) std.debug.print("\nebpf elfsym real-library test SKIPPED: malloc unresolvable ({s}).\n", .{@errorName(e)});
        return error.SkipZigTest;
    };
    try testing.expect(sym.vaddr != 0);
    try testing.expect(sym.kind == .func or sym.kind == .ifunc);

    const oracle = (try fileOffsetViaSections(gpa, path, sym.vaddr)) orelse {
        if (verboseSkip()) std.debug.print("\nebpf elfsym cross-check SKIPPED: no section covers malloc's vaddr.\n", .{});
        return error.SkipZigTest;
    };
    try testing.expectEqual(oracle, sym.file_offset);

    // The offset must also be inside the file.
    {
        const path_z = try gpa.dupeSentinel(u8, path, 0);
        defer gpa.free(path_z);
        var f = try File.open(path_z.ptr);
        defer f.close();
        try testing.expect(sym.file_offset < try f.size());
    }

    // Every exported function in .dynsym must convert consistently too —
    // a broader sweep than one hand-picked symbol, still free of hardcoded
    // numbers. (A handful of symbols legitimately live outside any
    // addressed section; those are skipped, not failed.)
    for ([_][]const u8{ "free", "calloc", "getpid", "strlen", "memcpy" }) |name| {
        const s = resolveFunc(gpa, path, name) catch continue;
        const o = (try fileOffsetViaSections(gpa, path, s.vaddr)) orelse continue;
        try testing.expectEqual(o, s.file_offset);
    }
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// ── whole-module mutation: header / table boundaries ───────────

/// `SynthElf` image grown to `len` bytes (zero padded), for boundary tests.
fn synthGrown(gpa: std.mem.Allocator, len: usize) ![]u8 {
    const base = try SynthElf.build(gpa);
    defer gpa.free(base);
    const out = try gpa.alloc(u8, len);
    @memset(out, 0);
    @memcpy(out[0..base.len], base);
    return out;
}

test "openImage: header checks each reject their own malformation" {
    const gpa = testing.allocator;
    const wr = SynthElf.wr;
    const img = try SynthElf.build(gpa);
    defer gpa.free(img);

    // A bare 64-byte header with no section table opens (len == EHDR_SIZE).
    {
        const b = try gpa.dupe(u8, img[0..EHDR_SIZE]);
        defer gpa.free(b);
        wr(u64, b, ehdr_shoff, 0);
        var im = try openImage(gpa, b, false);
        defer im.deinit();
        try testing.expectEqual(@as(usize, 0), im.sections.len);
    }
    // ... even though e_shnum says 4: shoff == 0 means "no table".
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        wr(u64, b, ehdr_shoff, 0);
        var im = try openImage(gpa, b, false);
        defer im.deinit();
        try testing.expectEqual(@as(usize, 0), im.sections.len);
    }
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        b[0] = 0;
        try testing.expectError(error.NotAnElf, openImage(gpa, b, false));
        b[0] = 0x7f;
        b[elf.EI.CLASS] = @backingInt(elf.CLASS.@"32");
        try testing.expectError(error.UnsupportedElf, openImage(gpa, b, false));
        b[elf.EI.CLASS] = @backingInt(elf.CLASS.@"64");
        b[elf.EI.DATA] = switch (native_endian) {
            .little => @backingInt(elf.DATA.@"2MSB"),
            .big => @backingInt(elf.DATA.@"2LSB"),
        };
        try testing.expectError(error.UnsupportedElf, openImage(gpa, b, false));
        b[elf.EI.DATA] = switch (native_endian) {
            .little => @backingInt(elf.DATA.@"2LSB"),
            .big => @backingInt(elf.DATA.@"2MSB"),
        };
        wr(u16, b, ehdr_ehsize, EHDR_SIZE - 1);
        try testing.expectError(error.MalformedElf, openImage(gpa, b, false));
        // The same four refusals through the path-based resolver.
        const path = try writeTempFile(gpa, "hdr", b);
        defer {
            _ = linux.unlink(path.ptr);
            gpa.free(path);
        }
        try testing.expectError(error.MalformedElf, resolve(gpa, path, "flat_fn"));
        wr(u16, b, ehdr_ehsize, EHDR_SIZE);
        b[elf.EI.CLASS] = @backingInt(elf.CLASS.@"32");
        const p2 = try writeTempFile(gpa, "hdr", b);
        defer gpa.free(p2);
        try testing.expectError(error.UnsupportedElf, resolve(gpa, p2, "flat_fn"));
        b[elf.EI.CLASS] = @backingInt(elf.CLASS.@"64");
        b[elf.EI.DATA] = switch (native_endian) {
            .little => @backingInt(elf.DATA.@"2MSB"),
            .big => @backingInt(elf.DATA.@"2LSB"),
        };
        const p3 = try writeTempFile(gpa, "hdr", b);
        defer gpa.free(p3);
        try testing.expectError(error.UnsupportedElf, resolve(gpa, p3, "flat_fn"));
        b[0] = 0;
        const p4 = try writeTempFile(gpa, "hdr", b);
        defer gpa.free(p4);
        try testing.expectError(error.NotAnElf, resolve(gpa, p4, "flat_fn"));
        try testing.expectError(error.SymbolNotFound, resolve(gpa, p4, ""));
    }
    // shoff at / past the end of the file.
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        wr(u64, b, ehdr_shoff, b.len);
        try testing.expectError(error.MalformedElf, openImage(gpa, b, false));
    }
}

test "openImage: the >0xff00-sections escape reads section 0, and is bounded" {
    const gpa = testing.allocator;
    const wr = SynthElf.wr;
    const img = try SynthElf.build(gpa);
    defer gpa.free(img);

    // e_shnum == 0 and e_shstrndx == SHN_XINDEX: both real values live in
    // section 0 (sh_size = 4, sh_link = 1). sh_info is a decoy.
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        const s0 = SynthElf.shdr_off;
        wr(u16, b, ehdr_shnum, 0);
        wr(u16, b, ehdr_shstrndx, SHN_XINDEX);
        wr(u64, b, s0 + shdr_size, 4);
        wr(u32, b, s0 + shdr_link, 1);
        wr(u32, b, s0 + shdr_info, 3);
        // name section 2 "flat_fn" (strtab offset 1)
        wr(u32, b, s0 + 2 * SHDR_SIZE + shdr_name, 1);
        var im = try openImage(gpa, b, false);
        defer im.deinit();
        try testing.expectEqual(@as(usize, 4), im.sections.len);
        try testing.expectEqualStrings("flat_fn", im.sectionName(2));
    }
    // Only the shnum half: shstrndx given directly.
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        const s0 = SynthElf.shdr_off;
        wr(u16, b, ehdr_shnum, 0);
        wr(u16, b, ehdr_shstrndx, 1);
        wr(u64, b, s0 + shdr_size, 4);
        wr(u32, b, s0 + shdr_link, 3); // must NOT be consulted
        wr(u32, b, s0 + 2 * SHDR_SIZE + shdr_name, 1);
        var im = try openImage(gpa, b, false);
        defer im.deinit();
        try testing.expectEqual(@as(usize, 4), im.sections.len);
        try testing.expectEqualStrings("flat_fn", im.sectionName(2));
    }
    // Only the shstrndx half: e_shnum given directly (sh_size of 0 must not win).
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        const s0 = SynthElf.shdr_off;
        wr(u16, b, ehdr_shstrndx, SHN_XINDEX);
        wr(u32, b, s0 + shdr_link, 1);
        wr(u64, b, s0 + shdr_size, 0);
        wr(u32, b, s0 + 2 * SHDR_SIZE + shdr_name, 1);
        var im = try openImage(gpa, b, false);
        defer im.deinit();
        try testing.expectEqual(@as(usize, 4), im.sections.len);
        try testing.expectEqualStrings("flat_fn", im.sectionName(2));
    }
    // The escape's own header must fit: exactly fits / one short.
    {
        const b = try gpa.alloc(u8, 4096);
        defer gpa.free(b);
        @memset(b, 0);
        @memcpy(b[0..EHDR_SIZE], img[0..EHDR_SIZE]);
        wr(u16, b, ehdr_shnum, 0);
        wr(u16, b, ehdr_shstrndx, 0);
        wr(u64, b, ehdr_shoff, b.len - SHDR_SIZE);
        var im = try openImage(gpa, b, false);
        im.deinit();
        wr(u64, b, ehdr_shoff, b.len - SHDR_SIZE + 1);
        try testing.expectError(error.MalformedElf, openImage(gpa, b, false));
    }
    // max_sections: 65536 sections open, 65537 do not (zeroed table is fine).
    {
        const len = (max_sections + 1) * SHDR_SIZE + 0x1000;
        const b = try synthGrown(gpa, len);
        defer gpa.free(b);
        wr(u64, b, ehdr_shoff, 0x1000);
        wr(u16, b, ehdr_shnum, 0);
        wr(u64, b, 0x1000 + shdr_size, max_sections);
        var im = try openImage(gpa, b, false);
        try testing.expectEqual(@as(usize, max_sections), im.sections.len);
        im.deinit();
        wr(u64, b, 0x1000 + shdr_size, max_sections + 1);
        try testing.expectError(error.MalformedElf, openImage(gpa, b, false));
        // and the path-based reader shares the ceiling
        const path = try writeTempFile(gpa, "maxsec", b);
        defer {
            _ = linux.unlink(path.ptr);
            gpa.free(path);
        }
        try testing.expectError(error.MalformedElf, resolve(gpa, path, "flat_fn"));
        wr(u64, b, 0x1000 + shdr_size, max_sections);
        const p2 = try writeTempFile(gpa, "maxsec", b);
        defer gpa.free(p2);
        try testing.expectError(error.SymbolNotFound, resolve(gpa, p2, "flat_fn"));
    }
}

test "openImage: section stride is e_shentsize, not sizeof(Elf64_Shdr)" {
    const gpa = testing.allocator;
    const wr = SynthElf.wr;
    const img = try SynthElf.build(gpa);
    defer gpa.free(img);
    const b = try synthGrown(gpa, 0x1800 + 0x400);
    defer gpa.free(b);
    // Re-lay the four headers at a stride of 80 at 0x1800.
    for (0..4) |i| {
        @memcpy(b[0x1800 + i * 80 ..][0..SHDR_SIZE], img[SynthElf.shdr_off + i * SHDR_SIZE ..][0..SHDR_SIZE]);
    }
    wr(u64, b, ehdr_shoff, 0x1800);
    wr(u16, b, ehdr_shentsize, 80);
    var im = try openImage(gpa, b, false);
    defer im.deinit();
    try testing.expectEqual(SHT_SYMTAB, im.sections[2].sh_type);
    try testing.expectEqual(@as(u64, SynthElf.symtab_off), im.sections[2].sh_offset);
    // The path-based resolver walks the same stride.
    const path = try writeTempFile(gpa, "stride", b);
    defer {
        _ = linux.unlink(path.ptr);
        gpa.free(path);
    }
    const s = try resolveFunc(gpa, path, "skewed_fn");
    try testing.expectEqual(@as(u64, 0x1040), s.file_offset);
}

test "openImage: a bogus section-header string table costs the names, never the object" {
    const gpa = testing.allocator;
    const wr = SynthElf.wr;
    const img = try SynthElf.build(gpa);
    defer gpa.free(img);
    const s = SynthElf.shdr_off;
    const Case = struct { ndx: u16, ty: u32, off: u64, size: u64, names: bool };
    const cases = [_]Case{
        .{ .ndx = 1, .ty = SHT_STRTAB, .off = 0x100, .size = 0x40, .names = true }, // control
        .{ .ndx = 0, .ty = SHT_STRTAB, .off = 0x100, .size = 0x40, .names = false }, // index 0 = none
        .{ .ndx = 4, .ty = SHT_STRTAB, .off = 0x100, .size = 0x40, .names = false }, // == sections.len
        .{ .ndx = 1, .ty = SHT_PROGBITS, .off = 0x100, .size = 0x40, .names = false }, // wrong type
        .{ .ndx = 1, .ty = SHT_STRTAB, .off = 0x1800 + 10, .size = 0, .names = false }, // offset past EOF
        .{ .ndx = 1, .ty = SHT_STRTAB, .off = 0x100, .size = 0x1800, .names = false }, // size past EOF
    };
    for (cases) |c| {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        wr(u16, b, ehdr_shstrndx, c.ndx);
        if (c.ndx == 0) {
            // section 0 itself is a (valid) string table: must still be ignored
            wr(u32, b, s + shdr_type, c.ty);
            wr(u64, b, s + shdr_offset, c.off);
            wr(u64, b, s + shdr_size, c.size);
        } else if (c.ndx < 4) {
            wr(u32, b, s + c.ndx * SHDR_SIZE + shdr_type, c.ty);
            wr(u64, b, s + c.ndx * SHDR_SIZE + shdr_offset, c.off);
            wr(u64, b, s + c.ndx * SHDR_SIZE + shdr_size, c.size);
        }
        wr(u32, b, s + 2 * SHDR_SIZE + shdr_name, 1);
        var im = try openImage(gpa, b, false);
        defer im.deinit();
        try testing.expectEqual(@as(usize, 4), im.sections.len);
        try testing.expectEqualStrings(if (c.names) "flat_fn" else "", im.sectionName(2));
    }
}

test "Image accessors: bounds, NOBITS, name lookup and the entry arithmetic" {
    const gpa = testing.allocator;
    const wr = SynthElf.wr;
    const img = try SynthElf.build(gpa);
    defer gpa.free(img);
    const s = SynthElf.shdr_off;
    const b = try gpa.dupe(u8, img);
    defer gpa.free(b);
    wr(u16, b, ehdr_shstrndx, 1);
    wr(u32, b, s + 1 * SHDR_SIZE + shdr_type, SHT_STRTAB);
    wr(u32, b, s + 2 * SHDR_SIZE + shdr_name, 1); // "flat_fn"
    wr(u32, b, s + 3 * SHDR_SIZE + shdr_name, 9); // "skewed_fn"
    var im = try openImage(gpa, b, false);
    defer im.deinit();

    // sectionName / findSection
    try testing.expectEqualStrings("", im.sectionName(4)); // == len
    try testing.expectEqualStrings("", im.sectionName(999));
    try testing.expectEqual(@as(?usize, 2), im.findSection("flat_fn"));
    try testing.expectEqual(@as(?usize, null), im.findSection("flat"));
    try testing.expectEqual(@as(?usize, null), im.findSection("flat_fn_"));
    // sectionData: index at len is an error; NOBITS is empty whatever its size.
    try testing.expectError(error.MalformedElf, im.sectionData(4));
    try testing.expectEqual(@as(usize, 5 * SYM_SIZE), (try im.sectionData(2)).len);
    wr(u32, b, s + 3 * SHDR_SIZE + shdr_type, SHT_NOBITS);
    wr(u64, b, s + 3 * SHDR_SIZE + shdr_size, 0x10_0000);
    var im2 = try openImage(gpa, b, false);
    defer im2.deinit();
    try testing.expectEqual(@as(usize, 0), (try im2.sectionData(3)).len);
    // offset == len with size 0 is fine; offset == len with size 1 is not.
    wr(u32, b, s + 3 * SHDR_SIZE + shdr_type, SHT_PROGBITS);
    wr(u64, b, s + 3 * SHDR_SIZE + shdr_offset, b.len);
    wr(u64, b, s + 3 * SHDR_SIZE + shdr_size, 0);
    var im3 = try openImage(gpa, b, false);
    defer im3.deinit();
    try testing.expectEqual(@as(usize, 0), (try im3.sectionData(3)).len);
    wr(u64, b, s + 3 * SHDR_SIZE + shdr_size, 1);
    var im4 = try openImage(gpa, b, false);
    defer im4.deinit();
    try testing.expectError(error.MalformedElf, im4.sectionData(3));
    wr(u64, b, s + 3 * SHDR_SIZE + shdr_offset, b.len + 1);
    wr(u64, b, s + 3 * SHDR_SIZE + shdr_size, 0);
    var im5 = try openImage(gpa, b, false);
    defer im5.deinit();
    try testing.expectError(error.MalformedElf, im5.sectionData(3));

    // symtabIndex skips an EMPTY symtab section and finds the next one.
    wr(u64, b, s + 2 * SHDR_SIZE + shdr_size, 0);
    wr(u32, b, s + 3 * SHDR_SIZE + shdr_type, SHT_SYMTAB);
    wr(u64, b, s + 3 * SHDR_SIZE + shdr_offset, SynthElf.symtab_off);
    wr(u64, b, s + 3 * SHDR_SIZE + shdr_size, 5 * SYM_SIZE);
    wr(u32, b, s + 3 * SHDR_SIZE + shdr_link, 1);
    var im6 = try openImage(gpa, b, false);
    defer im6.deinit();
    try testing.expectEqual(@as(?usize, 3), im6.symtabIndex());
}

test "Image.symbol / relocation: entry size, counts, field decode, symbolName" {
    const gpa = testing.allocator;
    const wr = SynthElf.wr;
    const img = try SynthElf.build(gpa);
    defer gpa.free(img);
    const s = SynthElf.shdr_off;
    const b = try gpa.dupe(u8, img);
    defer gpa.free(b);
    // symbol 1: info 0x12 (GLOBAL|FUNC), other 0x55 (visible), shndx 1
    b[SynthElf.symtab_off + SYM_SIZE + sym_other] = 0x55;
    var im = try openImage(gpa, b, false);
    defer im.deinit();
    const sy = try im.symbol(2, 1);
    try testing.expectEqual(@as(u32, 1), sy.index);
    try testing.expectEqual(@as(u32, 1), sy.st_name);
    try testing.expectEqual((@as(u8, 1) << 4) | @as(u8, STT_FUNC), sy.st_info);
    try testing.expectEqual(@as(u8, 0x55), sy.st_other);
    try testing.expectEqual(@as(u16, 1), sy.st_shndx);
    try testing.expectEqual(@as(u64, SynthElf.flat_vaddr), sy.st_value);
    try testing.expectEqual(@as(u64, 0x20), sy.st_size);
    try testing.expectEqual(@as(u4, STT_FUNC), sy.kind());
    try testing.expectEqual(@as(u4, 1), sy.bind());
    try testing.expectEqualStrings("flat_fn", im.symbolName(2, sy));
    try testing.expectEqualStrings("", im.symbolName(99, sy));
    try testing.expectEqualStrings("", im.symbolName(2, .{ .index = 0, .st_name = 0x7fff, .st_info = 0, .st_other = 0, .st_shndx = 0, .st_value = 0, .st_size = 0 }));
    // sh_link == sections.len -> "" (not an OOB index)
    wr(u32, b, s + 2 * SHDR_SIZE + shdr_link, 4);
    var im_l = try openImage(gpa, b, false);
    defer im_l.deinit();
    try testing.expectEqualStrings("", im_l.symbolName(2, sy));
    wr(u32, b, s + 2 * SHDR_SIZE + shdr_link, 1);

    // count: entsize defaulted when 0; stride read from sh_entsize otherwise
    try testing.expectEqual(@as(u32, 5), try im.symbolCount(2));
    wr(u64, b, s + 2 * SHDR_SIZE + shdr_entsize, 0);
    var im0 = try openImage(gpa, b, false);
    defer im0.deinit();
    try testing.expectEqual(@as(u32, 5), try im0.symbolCount(2));
    try testing.expectEqual(@as(u64, 0x20), (try im0.symbol(2, 1)).st_size);
    // ent below the record size is refused by count and by decode
    wr(u64, b, s + 2 * SHDR_SIZE + shdr_entsize, SYM_SIZE - 1);
    var im_s = try openImage(gpa, b, false);
    defer im_s.deinit();
    try testing.expectError(error.MalformedElf, im_s.symbolCount(2));
    try testing.expectError(error.MalformedElf, im_s.symbol(2, 0));
    // ent == record size is fine
    wr(u64, b, s + 2 * SHDR_SIZE + shdr_entsize, SYM_SIZE);
    var im_e = try openImage(gpa, b, false);
    defer im_e.deinit();
    _ = try im_e.symbol(2, 4);
    // the last entry is reachable, one past it is not
    try testing.expectError(error.MalformedElf, im_e.symbol(2, 5));

    // Relocation section: three REL entries at 0x600 (16 bytes each).
    const rel_off = 0x600;
    wr(u64, b, rel_off + 0, 0x1234);
    wr(u64, b, rel_off + 8, (@as(u64, 7) << 32) | 0x0102);
    wr(u64, b, rel_off + 16, 0x2000);
    wr(u64, b, rel_off + 24, (@as(u64, 3) << 32) | 1);
    wr(u32, b, s + 3 * SHDR_SIZE + shdr_type, SHT_REL);
    wr(u64, b, s + 3 * SHDR_SIZE + shdr_offset, rel_off);
    wr(u64, b, s + 3 * SHDR_SIZE + shdr_size, 3 * REL_SIZE);
    wr(u64, b, s + 3 * SHDR_SIZE + shdr_entsize, 0);
    var imr = try openImage(gpa, b, false);
    defer imr.deinit();
    try testing.expectEqual(@as(u32, 3), try imr.relocationCount(3));
    const r0 = try imr.relocation(3, 0);
    try testing.expectEqual(@as(u64, 0x1234), r0.r_offset);
    try testing.expectEqual(@as(u32, 7), r0.sym);
    try testing.expectEqual(@as(u32, 0x0102), r0.type);
    const r1 = try imr.relocation(3, 1);
    try testing.expectEqual(@as(u64, 0x2000), r1.r_offset);
    try testing.expectEqual(@as(u32, 3), r1.sym);
    try testing.expectEqual(@as(u32, 1), r1.type);
    try testing.expectError(error.MalformedElf, imr.relocation(3, 3));
    wr(u64, b, s + 3 * SHDR_SIZE + shdr_entsize, REL_SIZE - 1);
    var imr2 = try openImage(gpa, b, false);
    defer imr2.deinit();
    try testing.expectError(error.MalformedElf, imr2.relocationCount(3));
    try testing.expectError(error.MalformedElf, imr2.relocation(3, 0));
    wr(u64, b, s + 3 * SHDR_SIZE + shdr_entsize, 24); // stride from sh_entsize
    wr(u64, b, s + 3 * SHDR_SIZE + shdr_size, 3 * 24);
    wr(u64, b, rel_off + 24, 0x3000);
    wr(u64, b, rel_off + 32, (@as(u64, 9) << 32) | 2);
    var imr3 = try openImage(gpa, b, false);
    defer imr3.deinit();
    try testing.expectEqual(@as(u32, 3), try imr3.relocationCount(3));
    const rr = try imr3.relocation(3, 1);
    try testing.expectEqual(@as(u64, 0x3000), rr.r_offset);
    try testing.expectEqual(@as(u32, 9), rr.sym);
}

test "entryOffset: exact last entry, ent bounds, no wrap" {
    // 3 entries of 16 in 48 bytes, record needs 16
    try testing.expectEqual(@as(u64, 32), try entryOffset(48, 16, 2, 16));
    try testing.expectError(error.MalformedElf, entryOffset(48, 16, 3, 16));
    try testing.expectEqual(@as(u64, 0), try entryOffset(16, 16, 0, 16)); // ent == len
    try testing.expectError(error.MalformedElf, entryOffset(16, 17, 0, 16)); // ent > len
    try testing.expectEqual(@as(u64, 0), try entryOffset(16, 16, 0, 16)); // ent == min
    try testing.expectError(error.MalformedElf, entryOffset(48, 15, 0, 16)); // ent < min
    // ent larger than min: the record only needs `min` of the last stride
    try testing.expectEqual(@as(u64, 24), try entryOffset(40, 24, 1, 16));
    try testing.expectError(error.MalformedElf, entryOffset(40, 24, 2, 16));
    try testing.expectError(error.MalformedElf, entryOffset(48, 16, std.math.maxInt(u32), 16));
}

test "cstr / nameMatches edge cases" {
    try testing.expectEqualStrings("", cstr("abc", 3)); // off == len
    try testing.expectEqualStrings("", cstr("abc", 4));
    try testing.expectEqualStrings("bc", cstr("abc", 1)); // unterminated: to the end
    try testing.expectEqualStrings("b", cstr("ab\x00c", 1));
    // name with '@' but a different base must not match; a prefix must not match
    try testing.expect(!nameMatches("mallocx@@V\x00", "malloc"));
    try testing.expect(!nameMatches("mallo@V\x00", "malloc"));
    try testing.expect(nameMatches("malloc@V\x00", "malloc"));
    // no terminator: the whole slice is the name
    try testing.expect(nameMatches("abc", "abc"));
}

test "resolve: table selection, undefined/ifunc/kind filters and bad link/entsize" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const gpa = testing.allocator;
    const wr = SynthElf.wr;
    const img = try SynthElf.build(gpa);
    defer gpa.free(img);
    const s = SynthElf.shdr_off;
    const symtab = SynthElf.symtab_off;

    // helper: write bytes to a temp path, resolve, unlink
    const Ctx = struct {
        fn run(g: std.mem.Allocator, bytes: []const u8, name: []const u8, opts: Options) ResolveError!Symbol {
            const p = writeTempFile(g, "tbl", bytes) catch return error.FileOpenFailed;
            defer {
                _ = linux.unlink(p.ptr);
                g.free(p);
            }
            return resolveOpts(g, p, name, opts);
        }
    };

    // symbol 4 -> STT_GNU_IFUNC, 3 -> undefined function, 2 -> STT_OBJECT
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        b[symtab + 4 * SYM_SIZE + sym_info] = (1 << 4) | @as(u8, STT_GNU_IFUNC);
        const r = try Ctx.run(gpa, b, "a_data_sym", .{ .funcs_only = true });
        try testing.expectEqual(Symbol.Kind.ifunc, r.kind);
        const r2 = try Ctx.run(gpa, b, "a_data_sym", .{});
        try testing.expectEqual(Symbol.Kind.ifunc, r2.kind);
        // an OBJECT is refused by funcs_only, an IFUNC is not, an `other` is
        b[symtab + 4 * SYM_SIZE + sym_info] = (1 << 4) | 3; // STT_SECTION
        try testing.expectError(error.SymbolNotFound, Ctx.run(gpa, b, "a_data_sym", .{ .funcs_only = true }));
        const r3 = try Ctx.run(gpa, b, "a_data_sym", .{});
        try testing.expectEqual(Symbol.Kind.other, r3.kind);
    }
    // an undefined (SHN_UNDEF) symbol is skipped, so a later one wins / not found
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        wr(u16, b, symtab + 1 * SYM_SIZE + sym_shndx, 0);
        try testing.expectError(error.SymbolNotFound, Ctx.run(gpa, b, "flat_fn", .{}));
    }
    // symtab first, dynsym second: both tables carry "flat_fn", at different vaddrs
    {
        const b = try synthGrown(gpa, 0x1800 + 0x400);
        defer gpa.free(b);
        // clone symtab as section 3 (SHT_DYNSYM), with flat_fn moved to skewed_vaddr
        @memcpy(b[0x1800..][0 .. 5 * SYM_SIZE], b[symtab..][0 .. 5 * SYM_SIZE]);
        wr(u64, b, 0x1800 + 1 * SYM_SIZE + sym_value, SynthElf.skewed_vaddr);
        wr(u32, b, s + 3 * SHDR_SIZE + shdr_type, SHT_DYNSYM);
        wr(u64, b, s + 3 * SHDR_SIZE + shdr_offset, 0x1800);
        wr(u64, b, s + 3 * SHDR_SIZE + shdr_size, 5 * SYM_SIZE);
        wr(u32, b, s + 3 * SHDR_SIZE + shdr_link, 1);
        wr(u64, b, s + 3 * SHDR_SIZE + shdr_entsize, SYM_SIZE);
        const any = try Ctx.run(gpa, b, "flat_fn", .{});
        try testing.expectEqual(Table.symtab, any.table);
        try testing.expectEqual(@as(u64, 0x400), any.file_offset);
        const st = try Ctx.run(gpa, b, "flat_fn", .{ .table = .symtab });
        try testing.expectEqual(Table.symtab, st.table);
        const dy = try Ctx.run(gpa, b, "flat_fn", .{ .table = .dynsym });
        try testing.expectEqual(Table.dynsym, dy.table);
        try testing.expectEqual(@as(u64, 0x1040), dy.file_offset);
        // symtab only misses a name that exists only in dynsym
        wr(u32, b, s + 2 * SHDR_SIZE + shdr_type, @backingInt(elf.SHT.PROGBITS));
        const fb = try Ctx.run(gpa, b, "flat_fn", .{});
        try testing.expectEqual(Table.dynsym, fb.table);
        try testing.expectError(error.SymbolNotFound, Ctx.run(gpa, b, "flat_fn", .{ .table = .symtab }));
    }
    // sh_entsize 0 defaults to 24; < 24 is malformed
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        wr(u64, b, s + 2 * SHDR_SIZE + shdr_entsize, 0);
        _ = try Ctx.run(gpa, b, "skewed_fn", .{});
        wr(u64, b, s + 2 * SHDR_SIZE + shdr_entsize, SYM_SIZE - 1);
        try testing.expectError(error.MalformedElf, Ctx.run(gpa, b, "skewed_fn", .{}));
        wr(u64, b, s + 2 * SHDR_SIZE + shdr_entsize, SYM_SIZE);
        // sh_link == sections.len
        wr(u32, b, s + 2 * SHDR_SIZE + shdr_link, 4);
        try testing.expectError(error.MalformedElf, Ctx.run(gpa, b, "skewed_fn", .{}));
        wr(u32, b, s + 2 * SHDR_SIZE + shdr_link, 1);
        // empty string table
        wr(u64, b, s + 1 * SHDR_SIZE + shdr_size, 0);
        try testing.expectError(error.MalformedElf, Ctx.run(gpa, b, "skewed_fn", .{}));
    }
    // st_name pointing at / past the string table end is skipped, not read
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        const names_len = 0x26;
        wr(u64, b, s + 1 * SHDR_SIZE + shdr_size, names_len);
        wr(u32, b, symtab + 2 * SYM_SIZE + sym_name, names_len);
        try testing.expectError(error.SymbolNotFound, Ctx.run(gpa, b, "skewed_fn", .{}));
        // an empty-named (st_name -> NUL byte) symbol never matches an empty name request
        wr(u32, b, symtab + 2 * SYM_SIZE + sym_name, 8);
        try testing.expectError(error.SymbolNotFound, Ctx.run(gpa, b, "", .{}));
    }
    // a PT_LOAD table: phnum 0 -> no segments (NoFileMapping), phentsize < 56 malformed
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        wr(u16, b, ehdr_phentsize, PHDR_SIZE - 1);
        try testing.expectError(error.MalformedElf, Ctx.run(gpa, b, "flat_fn", .{}));
        wr(u16, b, ehdr_phnum, 0);
        wr(u16, b, ehdr_phentsize, 0);
        try testing.expectError(error.NoFileMapping, Ctx.run(gpa, b, "flat_fn", .{}));
    }
    // phentsize larger than 56: the second header is at phoff + phentsize
    {
        const b = try synthGrown(gpa, 0x1800 + 0x100);
        defer gpa.free(b);
        // move PT_LOAD #1 to phoff + 80 and make #0 a non-LOAD (PT_NULL)
        var tmp: [PHDR_SIZE]u8 = undefined;
        @memcpy(&tmp, b[0x40 + PHDR_SIZE ..][0..PHDR_SIZE]);
        @memset(b[0x40 + PHDR_SIZE ..][0..PHDR_SIZE], 0);
        @memcpy(b[0x40 + 80 ..][0..PHDR_SIZE], &tmp);
        wr(u16, b, ehdr_phentsize, 80);
        wr(u32, b, 0x40 + phdr_type, 0); // PT_NULL: must not be kept as a segment
        const r = try Ctx.run(gpa, b, "skewed_fn", .{});
        try testing.expectEqual(@as(u64, 0x1040), r.file_offset);
        // the dropped PT_NULL would have mapped flat_fn 1:1; with it gone
        // flat_fn (vaddr 0x400) has no file mapping
        try testing.expectError(error.NoFileMapping, Ctx.run(gpa, b, "flat_fn", .{}));
    }
    // phnum bound: 4096 program headers are accepted, 4097 are not
    {
        const b = try synthGrown(gpa, 0x2000 + (max_segments + 1) * PHDR_SIZE);
        defer gpa.free(b);
        @memcpy(b[0x2000..][0 .. 2 * PHDR_SIZE], img[0x40..][0 .. 2 * PHDR_SIZE]);
        wr(u64, b, ehdr_phoff, 0x2000);
        wr(u16, b, ehdr_phnum, max_segments);
        const r = try Ctx.run(gpa, b, "skewed_fn", .{});
        try testing.expectEqual(@as(u64, 0x1040), r.file_offset);
        wr(u16, b, ehdr_phnum, max_segments + 1);
        try testing.expectError(error.MalformedElf, Ctx.run(gpa, b, "skewed_fn", .{}));
    }
    // shoff == 0: no sections at all -> SymbolNotFound; shentsize < 64 malformed
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        wr(u16, b, ehdr_shentsize, SHDR_SIZE - 1);
        try testing.expectError(error.MalformedElf, Ctx.run(gpa, b, "flat_fn", .{}));
        wr(u16, b, ehdr_shentsize, SHDR_SIZE);
        wr(u64, b, ehdr_shoff, 0);
        try testing.expectError(error.SymbolNotFound, Ctx.run(gpa, b, "flat_fn", .{}));
    }
    // huge phoff: refused as malformed, not a panic
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        wr(u64, b, ehdr_phoff, std.math.maxInt(u64) - 8);
        try testing.expectError(error.MalformedElf, Ctx.run(gpa, b, "flat_fn", .{}));
    }
    // empty-section (sh_size 0) symtab is not "the" symtab
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        wr(u64, b, s + 2 * SHDR_SIZE + shdr_size, 0);
        try testing.expectError(error.SymbolNotFound, Ctx.run(gpa, b, "flat_fn", .{}));
    }
}

test "readFileAlloc: the size ceiling is inclusive, and the table ceilings" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const gpa = testing.allocator;
    const img = try SynthElf.build(gpa);
    defer gpa.free(img);
    const path = try writeTempFile(gpa, "rfa", img);
    defer {
        _ = linux.unlink(path.ptr);
        gpa.free(path);
    }
    const ok = try readFileAlloc(gpa, path, img.len);
    gpa.free(ok);
    try testing.expectError(error.FileTooLarge, readFileAlloc(gpa, path, img.len - 1));
    try testing.expectError(error.FileOpenFailed, readFileAlloc(gpa, "/nonexistent/zl-ebpf", 10));
    // empty file reads as an empty buffer
    const e = try writeTempFile(gpa, "rfa-empty", "");
    defer {
        _ = linux.unlink(e.ptr);
        gpa.free(e);
    }
    const eb = try readFileAlloc(gpa, e, 0);
    defer gpa.free(eb);
    try testing.expectEqual(@as(usize, 0), eb.len);
}

test "vaddrToFileOffset: segment edges" {
    const seg = [_]Segment{.{ .p_offset = 0x100, .p_vaddr = 0x1000, .p_filesz = 0x10, .p_memsz = 0x40 }};
    try testing.expectEqual(@as(?u64, 0x100), vaddrToFileOffset(&seg, 0x1000)); // first byte
    try testing.expectEqual(@as(?u64, 0x10f), vaddrToFileOffset(&seg, 0x100f)); // last file byte
    try testing.expectEqual(@as(?u64, null), vaddrToFileOffset(&seg, 0x1010)); // first .bss byte
    try testing.expectEqual(@as(?u64, null), vaddrToFileOffset(&seg, 0x103f)); // inside memsz only
    try testing.expectEqual(@as(?u64, null), vaddrToFileOffset(&seg, 0xfff));
    // the first segment that covers it wins; offset base is p_offset, not p_vaddr
    const two = [_]Segment{
        .{ .p_offset = 0x0, .p_vaddr = 0x0, .p_filesz = 0x10, .p_memsz = 0x10 },
        .{ .p_offset = 0x500, .p_vaddr = 0x8, .p_filesz = 0x20, .p_memsz = 0x20 },
    };
    try testing.expectEqual(@as(?u64, 0x9), vaddrToFileOffset(&two, 0x9));
    try testing.expectEqual(@as(?u64, 0x510), vaddrToFileOffset(&two, 0x18));
}

test "round 3: every section-header field decodes from its own offset; symbol table edges" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const gpa = testing.allocator;
    const wr = SynthElf.wr;
    const img = try SynthElf.build(gpa);
    defer gpa.free(img);
    const s = SynthElf.shdr_off + 3 * SHDR_SIZE;
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        wr(u32, b, s + shdr_name, 0x11);
        wr(u32, b, s + shdr_type, 0x22);
        wr(u64, b, s + shdr_flags, 0x33);
        wr(u64, b, s + shdr_addr, 0x44);
        wr(u64, b, s + shdr_offset, 0x55);
        wr(u64, b, s + shdr_size, 0x66);
        wr(u32, b, s + shdr_link, 0x77);
        wr(u32, b, s + shdr_info, 0x88);
        wr(u64, b, s + shdr_addralign, 0x99);
        wr(u64, b, s + shdr_entsize, 0xaa);
        var im = try openImage(gpa, b, false);
        defer im.deinit();
        const h = im.sections[3];
        try testing.expectEqual(@as(u16, 3), h.index);
        try testing.expectEqual(@as(u32, 0x11), h.sh_name);
        try testing.expectEqual(@as(u32, 0x22), h.sh_type);
        try testing.expectEqual(@as(u64, 0x33), h.sh_flags);
        try testing.expectEqual(@as(u64, 0x44), h.sh_addr);
        try testing.expectEqual(@as(u64, 0x55), h.sh_offset);
        try testing.expectEqual(@as(u64, 0x66), h.sh_size);
        try testing.expectEqual(@as(u32, 0x77), h.sh_link);
        try testing.expectEqual(@as(u32, 0x88), h.sh_info);
        try testing.expectEqual(@as(u64, 0x99), h.sh_addralign);
        try testing.expectEqual(@as(u64, 0xaa), h.sh_entsize);
    }
    const Ctx = struct {
        fn run(g: std.mem.Allocator, bytes: []const u8, name: []const u8, opts: Options) ResolveError!Symbol {
            const p = writeTempFile(g, "r3", bytes) catch return error.FileOpenFailed;
            defer {
                _ = linux.unlink(p.ptr);
                g.free(p);
            }
            return resolveOpts(g, p, name, opts);
        }
    };
    const symtab = SynthElf.symtab_off;
    // an EMPTY symtab section is skipped in favour of the next real one
    {
        const b = try synthGrown(gpa, 0x1800 + 0x400);
        defer gpa.free(b);
        @memcpy(b[0x1800..][0 .. 5 * SYM_SIZE], b[symtab..][0 .. 5 * SYM_SIZE]);
        wr(u64, b, SynthElf.shdr_off + 2 * SHDR_SIZE + shdr_size, 0);
        wr(u32, b, s + shdr_type, SHT_SYMTAB);
        wr(u64, b, s + shdr_offset, 0x1800);
        wr(u64, b, s + shdr_size, 5 * SYM_SIZE);
        wr(u32, b, s + shdr_link, 1);
        wr(u64, b, s + shdr_entsize, SYM_SIZE);
        wr(u64, b, s + shdr_addralign, 0);
        wr(u32, b, s + shdr_name, 0);
        wr(u64, b, s + shdr_flags, 0);
        wr(u64, b, s + shdr_addr, 0);
        wr(u32, b, s + shdr_info, 0);
        const r = try Ctx.run(gpa, b, "flat_fn", .{});
        try testing.expectEqual(@as(u64, 0x400), r.file_offset);
    }
    // a symbol sitting one slot past the table's end is not part of the table
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        @memcpy(b[symtab + 5 * SYM_SIZE ..][0..SYM_SIZE], b[symtab + 4 * SYM_SIZE ..][0..SYM_SIZE]);
        wr(u32, b, symtab + 4 * SYM_SIZE + sym_name, 0);
        try testing.expectError(error.SymbolNotFound, Ctx.run(gpa, b, "a_data_sym", .{}));
    }
    // sh_entsize is the stride (32): symbols re-laid at 32-byte steps
    {
        const b = try synthGrown(gpa, 0x1800 + 0x400);
        defer gpa.free(b);
        for ([_]usize{ 1, 2 }) |i| @memcpy(b[0x1800 + i * 32 ..][0..SYM_SIZE], b[symtab + i * SYM_SIZE ..][0..SYM_SIZE]);
        wr(u64, b, SynthElf.shdr_off + 2 * SHDR_SIZE + shdr_offset, 0x1800);
        wr(u64, b, SynthElf.shdr_off + 2 * SHDR_SIZE + shdr_entsize, 32);
        wr(u64, b, SynthElf.shdr_off + 2 * SHDR_SIZE + shdr_size, 3 * 32);
        const r = try Ctx.run(gpa, b, "skewed_fn", .{});
        try testing.expectEqual(@as(u64, 0x1040), r.file_offset);
    }
    // a st_name far past the string table is skipped, not sliced
    {
        const b = try gpa.dupe(u8, img);
        defer gpa.free(b);
        wr(u32, b, symtab + 2 * SYM_SIZE + sym_name, 0x7000);
        try testing.expectError(error.SymbolNotFound, Ctx.run(gpa, b, "skewed_fn", .{}));
    }
}

test "resolve: no section table means shentsize is not consulted" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const gpa = testing.allocator;
    const img = try SynthElf.build(gpa);
    defer gpa.free(img);
    SynthElf.wr(u64, img, ehdr_shoff, 0);
    SynthElf.wr(u16, img, ehdr_shentsize, 0);
    const path = try writeTempFile(gpa, "noshdr", img);
    defer {
        _ = linux.unlink(path.ptr);
        gpa.free(path);
    }
    try testing.expectError(error.SymbolNotFound, resolve(gpa, path, "flat_fn"));
}

test "no-panic: a load segment near the top of the file offsets" {
    const segs = [_]Segment{.{ .p_offset = std.math.maxInt(u64) - 4, .p_vaddr = 0x1000, .p_filesz = 0x100, .p_memsz = 0x100 }};
    try testing.expectEqual(@as(?u64, std.math.maxInt(u64) - 4), vaddrToFileOffset(&segs, 0x1000));
    try testing.expectEqual(@as(?u64, null), vaddrToFileOffset(&segs, 0x1008));
}

test "no-panic: matching and reading a name does not depend on the string table's length" {
    try testing.expect(nameMatches("foo\x00bar", "foo"));
    try testing.expect(nameMatches("foo", "foo"));
    try testing.expect(nameMatches("foo@@V1\x00", "foo"));
    try testing.expect(nameMatches("foo@@V1\x00", "foo@@V1"));
    try testing.expect(!nameMatches("foo@@V1\x00", "foo@"));
    try testing.expect(!nameMatches("foobar\x00", "foo"));
    try testing.expect(!nameMatches("fo\x00", "foo"));
    try testing.expect(!nameMatches("foo\x00bar", "foo\x00bar"));
    const long = try testing.allocator.alloc(u8, max_name_bytes + 2);
    defer testing.allocator.free(long);
    @memset(long, 'a');
    try testing.expectEqualStrings("", cstr(long, 0));
    try testing.expectEqual(max_name_bytes, cstr(long, 2).len);
    long[long.len - 1] = 0;
    try testing.expectEqualStrings("", cstr(long, 0));
    try testing.expectEqual(max_name_bytes, cstr(long, 1).len);
}

test "a path with a NUL is refused, not cut at it" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    // cut at the NUL both would open a file that exists
    const path = "/proc/self/exe\x00.so";
    try std.testing.expectError(error.FileOpenFailed, resolve(std.testing.allocator, path, "main"));
    try std.testing.expectError(error.FileOpenFailed, readFileAlloc(std.testing.allocator, path, 64 << 20));
}
