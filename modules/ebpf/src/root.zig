// SPDX-License-Identifier: MIT
//! ebpf — eBPF program generation, loading, attaching, and ring-buffer
//! consumption for a fixed, named set of small programs (`kprobe-counter`,
//! `xdp-filter`, `ringbuf-emit`). Built entirely on `std.os.linux.BPF`
//! (instruction encoders, the `bpf()` syscall's `Cmd`/`Attr` types, and the
//! working `map_create`/`prog_load`/`map_*_elem` wrappers std already
//! ships) plus this repo's sibling `netlink` module for the XDP attach
//! path — nothing here duplicates a std primitive.
//!
//! **Status: complete** — the four parts (build / load / attach / consume)
//! are all implemented; nothing in this module panics as a placeholder.
//! `attach` covers kprobe, uprobe, tracepoint, raw tracepoint, XDP and
//! cgroup, preferring `BPF_LINK_CREATE` where the kernel offers it (and
//! saying so, via `AttachPath`); `consume` covers both the ring buffer and
//! the older per-CPU perf buffer.
//!
//! - **`programs.zig`.** The genuinely hard part: three program builders
//!   (`kprobeCounter`, `xdpFilter`, `ringbufEmit`) whose instruction
//!   sequences satisfy the in-kernel verifier's constraints (stack-slot
//!   initialization before `bpf_map_lookup_elem`, mandatory null-checks on
//!   `PTR_TO_MAP_VALUE_OR_NULL`/`PTR_TO_ALLOC_MEM_OR_NULL`, XDP's
//!   bounds-check-dominance rule for direct packet access, ringbuf's
//!   whole-CFG "unreleased reference" tracking). Golden-vector tested.
//! - **`load.zig`.** `std.os.linux.BPF.prog_load` already implements
//!   `BPF_PROG_LOAD` end-to-end; this file is a thin wrapper over it
//!   (proven by its own tests against a real kernel, gated on CAP_BPF/root).
//! - **`attach.zig`.** Six hooks, one uniform `Link` handle:
//!   `perf_event_open` + link-or-`ioctl(SET_BPF)` + `ioctl(ENABLE)` for
//!   kprobe/kretprobe, uprobe/uretprobe and static tracepoints,
//!   `bpf(BPF_RAW_TRACEPOINT_OPEN)` for raw tracepoints, a nested netlink
//!   `RTM_SETLINK`/`IFLA_XDP` message for XDP, and the
//!   `BPF_PROG_ATTACH`/`_DETACH` wrapper std never grew for cgroups.
//!   Lifetime rules differ per hook (a perf/link fd close detaches; netlink
//!   XDP and cgroup `PROG_ATTACH` persist until explicitly detached) — see
//!   that file's header table.
//! - **`bpflink.zig`.** `BPF_LINK_CREATE`/`_UPDATE`/`_DETACH`/
//!   `_GET_FD_BY_ID`/`_GET_NEXT_ID`, including the per-attach-type union
//!   std's `LinkCreateAttr` predates, and a libbpf-style feature probe.
//! - **`elfsym.zig`.** The minimal ELF64 symbol reader a uprobe needs, whose
//!   whole reason to exist is converting `st_value` (a virtual address) into
//!   a FILE OFFSET through the containing `PT_LOAD`.
//! - **`ringbuf.zig`.** The `BPF_MAP_TYPE_RINGBUF` consumer: the kernel's
//!   mmap layout (consumer page / producer page / kernel-double-mapped data
//!   area), acquire/release-ordered position handling, bounds-checked record
//!   framing, and `epoll`-based polling.
//! - **`perfbuf.zig`.** The older per-CPU `BPF_MAP_TYPE_PERF_EVENT_ARRAY`
//!   consumer: one perf fd + `perf_event_mmap_page` ring per CPU,
//!   `data_head`/`data_tail` barriers, wrap reassembly (perf does NOT
//!   double-map), and `PERF_RECORD_LOST` surfaced rather than dropped.
//!
//! ```zig
//! const ebpf = @import("ebpf");
//!
//! const map_fd = try std.os.linux.BPF.map_create(.array, 4, 8, 1);
//! const prog = ebpf.Program{ .prog_type = .kprobe, .insns = ebpf.kprobeCounter(map_fd) };
//! const prog_fd = try ebpf.load(prog, "MIT");
//! var kp = try ebpf.attachKprobe(gpa, "do_sys_openat2", prog_fd);
//! defer kp.detach();
//! ```
//!
//! Provenance: clean-room from the kernel UAPI (`linux/bpf.h`,
//! `linux/perf_event.h`, `linux/if_link.h`) and public verifier-behavior
//! documentation (kernel `Documentation/bpf/`, `bpf-docs`); design modeled
//! after libbpf's shape (program builders + load + attach + ring-buffer
//! consumer as the four-part API) without porting any of its source — see
//! `NOTICE` if a specific design reference needs recording once
//! implemented.

const std = @import("std");
const linux = std.os.linux;
const BPF = linux.BPF;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "eBPF program generation over `std.os.linux.bpf` — bytecode builders (kprobe counter, XDP filter, ring-buffer emitter); real-kernel verifier acceptance unverified in CI",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "**linux**",
    .targets = .{.linux64},
    .platform = .linux, // raw std.os.linux.BPF syscalls — a conscious ceiling
    .role = .util,
    // One Reader/attach handle per owner; no shared globals. Not
    // .threadsafe (mmap'd ring-buffer state and perf/epoll fds are not
    // internally synchronized).
    .concurrency = .single_owner,
    .model_after = "libbpf (C) — program-builder + load + attach + ring-buffer-consumer API shape, design reference only, no source ported; wire ABI from linux/bpf.h + linux/perf_event.h + linux/if_link.h",
    .deps = .{"netlink"}, // XDP attach (RTM_SETLINK) reuses its nlmsghdr/nlattr codec
};

// ── public API ──────────────────────────────────────────────────────────────

/// `std.os.linux.BPF.Insn` — re-exported so callers don't need a second
/// import for it.
pub const Insn = BPF.Insn;

const programs = @import("programs.zig");
pub const Program = programs.Program;
pub const XdpFilterOptions = programs.XdpFilterOptions;
pub const RingbufEmitOptions = programs.RingbufEmitOptions;
pub const BuildError = programs.BuildError;

/// Build the `kprobe-counter` program — see `programs.zig`.
pub const kprobeCounter = programs.kprobeCounter;
/// Build the `xdp-filter` program — see `programs.zig`.
pub const xdpFilter = programs.xdpFilter;
/// Build the `ringbuf-emit` program — see `programs.zig`.
pub const ringbufEmit = programs.ringbufEmit;

const load_mod = @import("load.zig");
/// `BPF_PROG_LOAD` — see `load.zig`.
pub const load = load_mod.load;
/// `BPF_PROG_LOAD` capturing the verifier log — see `load.zig`.
pub const loadWithLog = load_mod.loadWithLog;

pub const attach = @import("attach.zig");

/// The uniform attachment handle: one `detach()`/`deinit()` for every hook.
/// See `attach.zig`'s header for the per-hook lifetime rules.
pub const Link = attach.Link;
pub const DetachError = attach.DetachError;
/// Which mechanism an `*Auto` attach ended up using — a fallback is always
/// reported, never silent.
pub const AttachPath = attach.AttachPath;
/// How hard to try for a `BPF_LINK_CREATE` attachment.
pub const LinkPreference = attach.LinkPreference;
pub const AttachOutcome = attach.AttachOutcome;

pub const KprobeHandle = attach.KprobeHandle;
pub const KprobeOptions = attach.KprobeOptions;
pub const KprobeAttachError = attach.KprobeAttachError;
pub const PerfEventHandle = attach.PerfEventHandle;
pub const PerfAttachError = attach.PerfAttachError;
pub const UprobeOptions = attach.UprobeOptions;
pub const UprobeAttachError = attach.UprobeAttachError;
pub const TracepointOptions = attach.TracepointOptions;
pub const TracepointAttachError = attach.TracepointAttachError;
pub const RawTracepointHandle = attach.RawTracepointHandle;
pub const RawTracepointAttachError = attach.RawTracepointAttachError;
pub const XdpHandle = attach.XdpHandle;
pub const XdpFlags = attach.XdpFlags;
pub const XdpAttachError = attach.XdpAttachError;
pub const CgroupHandle = attach.CgroupHandle;
pub const CgroupAttachFlags = attach.CgroupAttachFlags;
pub const CgroupAttachError = attach.CgroupAttachError;

/// Attach to a kernel function's entry (`perf_event_open` on the kprobe PMU).
pub const attachKprobe = attach.attachKprobe;
/// Attach to a kernel function's return.
pub const attachKretprobe = attach.attachKretprobe;
/// `attachKprobe` with every knob exposed (`KprobeOptions`).
pub const attachKprobeOpts = attach.attachKprobeOpts;
/// Attach to a symbol in a userspace binary/shared library (uprobe PMU;
/// the symbol is resolved to a FILE OFFSET via `elfsym`).
pub const attachUprobe = attach.attachUprobe;
/// Attach to a userspace function's return.
pub const attachUretprobe = attach.attachUretprobe;
/// `attachUprobe` with every knob exposed (`UprobeOptions`).
pub const attachUprobeOpts = attach.attachUprobeOpts;
/// Attach to a static tracepoint (`PERF_TYPE_TRACEPOINT`).
pub const attachTracepoint = attach.attachTracepoint;
/// `attachTracepoint` with every knob exposed (`TracepointOptions`).
pub const attachTracepointOpts = attach.attachTracepointOpts;
/// Read a tracepoint's kernel-assigned numeric id from tracefs.
pub const tracepointId = attach.tracepointId;
/// Attach to a raw tracepoint (`bpf(BPF_RAW_TRACEPOINT_OPEN)`).
pub const attachRawTracepoint = attach.attachRawTracepoint;
/// Bind an already-open perf event to a program, preferring a BPF link.
pub const bindPerfEvent = attach.bindPerfEvent;
/// Attach as an interface's XDP program (netlink `RTM_SETLINK`+`IFLA_XDP`).
pub const attachXdp = attach.attachXdp;
/// `attachXdp` preferring `BPF_LINK_CREATE`, reporting which path it took.
pub const attachXdpAuto = attach.attachXdpAuto;
/// Remove an interface's XDP program without holding its `XdpHandle`.
pub const detachXdp = attach.detachXdp;
/// Attach to a cgroup-v2 directory fd (`bpf(BPF_PROG_ATTACH)`).
pub const attachCgroup = attach.attachCgroup;
/// `attachCgroup` with explicit `BPF_F_ALLOW_*` semantics.
pub const attachCgroupOpts = attach.attachCgroupOpts;
/// `attachCgroup` preferring `BPF_LINK_CREATE`, reporting which path it took.
pub const attachCgroupAuto = attach.attachCgroupAuto;
/// `bpf(BPF_PROG_DETACH)` without holding the `CgroupHandle`.
pub const detachCgroup = attach.detachCgroup;

pub const bpflink = @import("bpflink.zig");
/// `bpf_iter` programs: attach, `BPF_ITER_CREATE`, read — see `iter.zig`.
pub const iter = @import("iter.zig");
/// A `bpf(BPF_LINK_CREATE)` link — see `bpflink.zig`.
pub const BpfLinkHandle = bpflink.LinkHandle;
pub const BpfLinkType = bpflink.LinkType;
pub const BpfLinkInfo = bpflink.Info;
pub const BpfLinkError = bpflink.LinkError;
pub const linkCreate = bpflink.linkCreate;
pub const linkCreatePerfEvent = bpflink.linkCreatePerfEvent;
pub const linkCreateCgroup = bpflink.linkCreateCgroup;
pub const linkCreateXdp = bpflink.linkCreateXdp;
pub const linkCreateNetns = bpflink.linkCreateNetns;
pub const linkCreateTracing = bpflink.linkCreateTracing;
/// One program on many kernel functions / file offsets in one call.
pub const linkCreateKprobeMulti = bpflink.linkCreateKprobeMulti;
pub const linkCreateUprobeMulti = bpflink.linkCreateUprobeMulti;
pub const KprobeMultiOptions = bpflink.KprobeMultiOptions;
pub const UprobeMultiOptions = bpflink.UprobeMultiOptions;
/// `tcx` / `netkit` links, with chain placement.
pub const linkCreateTcx = bpflink.linkCreateTcx;
pub const linkCreateNetkit = bpflink.linkCreateNetkit;
pub const MprogOptions = bpflink.MprogOptions;
pub const MprogPlacement = bpflink.Placement;
pub const MprogRelative = bpflink.Relative;
/// Pick the symbols of a tracefs `available_filter_functions` listing by glob.
pub const selectKprobeSymbols = bpflink.selectSymbols;
/// kprobe-multi over every function matching a glob (reads tracefs).
pub const linkCreateKprobeMultiGlob = bpflink.linkCreateKprobeMultiGlob;
pub const globMatch = bpflink.globMatch;
pub const linkUpdate = bpflink.linkUpdate;
pub const linkDetach = bpflink.linkDetach;
pub const linkGetFdById = bpflink.linkGetFdById;
pub const linkNextId = bpflink.linkNextId;
pub const linkInfo = bpflink.linkInfo;
/// Feature probe: does this kernel implement perf-event links (>= 5.15)?
pub const perfLinkSupport = bpflink.perfLinkSupport;

pub const bpfsys = @import("bpfsys.zig");
/// `BPF_OBJ_PIN` / `BPF_OBJ_GET` / unlink: pin a map, program or link into bpffs.
pub const objPin = bpfsys.objPin;
pub const objGet = bpfsys.objGet;
pub const objUnpin = bpfsys.objUnpin;
/// `BPF_BTF_GET_NEXT_ID` / `_GET_FD_BY_ID`, and reading a BTF object back.
pub const btfNextId = bpfsys.btfNextId;
pub const btfFdById = bpfsys.btfFdById;
pub const loadBtfById = bpfsys.loadBtfById;
pub const progBtfId = bpfsys.progBtfId;
pub const mapBtfId = bpfsys.mapBtfId;
/// `BPF_PROG_QUERY`: what is attached to a cgroup / netns / interface.
pub const progQuery = bpfsys.progQuery;
pub const ProgQueryResult = bpfsys.QueryResult;
pub const ProgQueryOptions = bpfsys.QueryOptions;
pub const BpfSysError = bpfsys.Error;

pub const map = @import("map.zig");
/// A map handle: lookup/update/delete/iterate, batch commands, per-CPU stride.
pub const Map = map.Map;
/// A comptime-typed `Map` — `ebpf.TypedMap(u32, u64).init(m)`.
pub const TypedMap = map.Typed;
pub const MapError = map.Error;
pub const MapUpdateFlags = map.UpdateFlags;
/// Attach an `xdp/devmap` / `xdp/cpumap` program through a map entry.
pub const devmapSet = map.devmapSet;
pub const cpumapSet = map.cpumapSet;

pub const usdt = @import("usdt.zig");
/// USDT / SystemTap probe discovery: `ebpf.usdt.discover(gpa, "/path/to/bin")`.
pub const UsdtProbe = usdt.Probe;
pub const UsdtProbeSet = usdt.ProbeSet;
pub const discoverUsdt = usdt.discover;

pub const btfsanitize = @import("btfsanitize.zig");
/// Downgrade BTF kinds an older kernel does not know (libbpf's `sanitize_btf`).
pub const sanitizeBtf = btfsanitize.sanitize;
pub const probeBtfFeatures = btfsanitize.probeFeatures;
pub const BtfFeatures = btfsanitize.Features;

pub const skeleton = @import("skeleton.zig");
/// Write a Zig skeleton (typed data sections, program/map enums, a
/// `Skeleton` wrapper) for an opened `Object`.
pub const generateSkeleton = skeleton.generate;

pub const kconfig = @import("kconfig.zig");

pub const btf = @import("btf.zig");
/// A parsed BTF blob (kernel or program-side) — see `btf.zig`.
pub const Btf = btf.Btf;
pub const BtfKind = btf.Kind;
pub const BtfType = btf.Type;
pub const BtfMember = btf.Member;
pub const BtfField = btf.Field;
pub const BtfIntInfo = btf.IntInfo;
pub const BtfArrayInfo = btf.ArrayInfo;
pub const BtfEnumValue = btf.EnumValue;
pub const BtfParam = btf.Param;
pub const BtfVarSecInfo = btf.VarSecInfo;
pub const BtfBuilder = btf.Builder;
pub const BtfParseError = btf.ParseError;
pub const BtfLoadError = btf.LoadError;
pub const BtfTypeError = btf.TypeError;
pub const BtfKernelLoadError = btf.KernelLoadError;
/// Parse a BTF blob (pass `.base` for a module's **split** BTF).
pub const parseBtf = btf.parse;
/// Parse `/sys/kernel/btf/vmlinux` — the source of every `attach_btf_id`.
pub const loadKernelBtf = btf.loadKernel;
/// Parse `/sys/kernel/btf/<module>` against a vmlinux base (split BTF).
pub const loadModuleBtf = btf.loadModule;
/// `bpf(BPF_BTF_LOAD)` — hand a blob to the kernel, get an fd back.
pub const loadBtfIntoKernel = btf.loadIntoKernel;

pub const btfext = @import("btfext.zig");
/// A parsed `.BTF.ext` (func_info / line_info / core_relos) — see
/// `btfext.zig`, including exactly how much of CO-RE is real.
pub const BtfExt = btfext.Ext;
pub const BtfFuncInfo = btfext.FuncInfo;
pub const BtfLineInfo = btfext.LineInfo;
pub const CoreRelo = btfext.CoreRelo;
pub const CoreReloKind = btfext.ReloKind;
pub const CoreFieldInfo = btfext.FieldInfo;
pub const CoreFieldSpec = btfext.FieldSpec;
pub const CoreReloResult = btfext.ReloResult;
pub const CoreError = btfext.CoreError;
pub const BtfExtParseError = btfext.ExtParseError;
/// Parse a `.BTF.ext` blob.
pub const parseBtfExt = btfext.parseExt;
/// Resolve a struct member by name and return its load geometry in the given
/// BTF — CO-RE field-offset resolution with no `.BTF.ext` involved.
pub const btfFieldByName = btfext.fieldByName;
/// Apply one `bpf_core_relo` from a program's BTF against a target BTF.
pub const computeCoreFieldRelo = btfext.computeFieldRelo;
/// Compute any `bpf_core_relo`: field, type-based and enum-value kinds, over
/// every same-named candidate of the target (ambiguity is an error).
pub const computeCoreRelo = btfext.computeRelo;

pub const tracing = @import("tracing.zig");
/// Which BTF-typed hook a name refers to (`fentry`, `tp_btf`, `lsm`, …).
pub const TracingTargetKind = tracing.TargetKind;
pub const TracingLink = tracing.TracingLink;
pub const TracingAttachOptions = tracing.AttachOptions;
pub const TracingAttachError = tracing.AttachError;
pub const TracingResolveError = tracing.ResolveError;
pub const ProgLoadOptions = tracing.LoadOptions;
pub const ProgLoadError = tracing.LoadProgError;
pub const LoadedTracing = tracing.LoadedTracing;
/// Resolve a name to the `attach_btf_id` the kernel matches a tracing
/// program by — the missing input `linkCreateTracing` was written against.
pub const resolveAttachId = tracing.resolveAttachId;
/// `resolveAttachId` loading `/sys/kernel/btf/vmlinux` itself.
pub const resolveKernelAttachId = tracing.resolveKernelAttachId;
/// Attach to a kernel function's entry, by name (`fentry`).
pub const attachFentry = tracing.attachFentry;
pub const attachFentryOpts = tracing.attachFentryOpts;
/// Attach to a kernel function's return, by name (`fexit`).
pub const attachFexit = tracing.attachFexit;
pub const attachFexitOpts = tracing.attachFexitOpts;
/// Attach a return-value-overriding program (`fmod_ret`).
pub const attachModifyReturn = tracing.attachModifyReturn;
/// Attach to a BTF-typed raw tracepoint, by bare name (`tp_btf`).
pub const attachTpBtf = tracing.attachTpBtf;
pub const attachTpBtfOpts = tracing.attachTpBtfOpts;
/// Attach to an LSM hook, by bare name (`lsm`).
pub const attachLsm = tracing.attachLsm;
pub const attachLsmOpts = tracing.attachLsmOpts;
/// `BPF_PROG_TYPE_EXT` — the one case where the link-time
/// `(target_fd, target_btf_id)` pair is meaningful.
pub const attachExt = tracing.attachExt;
/// `BPF_PROG_LOAD` with the BTF fields std's wrapper cannot express
/// (`expected_attach_type`, `attach_btf_id`, `prog_btf_fd`, `func_info`,
/// `line_info`).
pub const loadProgram = tracing.loadProgram;
/// Resolve a name, then load a program already targeted at it.
pub const loadTracing = tracing.loadTracing;

pub const elfsym = @import("elfsym.zig");
/// Resolve an ELF symbol to the FILE OFFSET a uprobe needs — see
/// `elfsym.zig` for why that is not simply `st_value`.
pub const resolveSymbol = elfsym.resolve;
pub const resolveFuncSymbol = elfsym.resolveFunc;
pub const resolveFuncOffset = elfsym.resolveFuncOffset;
pub const ElfSymbol = elfsym.Symbol;
pub const ElfResolveError = elfsym.ResolveError;
/// A whole ELF64 image with its section NAMES resolved — what a BPF object
/// loader needs and a uprobe attach never did.
pub const ElfImage = elfsym.Image;
pub const ElfSectionHeader = elfsym.SectionHeader;
pub const ElfRawSymbol = elfsym.RawSymbol;
pub const ElfRelocation = elfsym.Relocation;
pub const ElfImageError = elfsym.ImageError;
pub const ElfImageOpenError = elfsym.ImageOpenError;
/// Parse an ELF64 image already in memory.
pub const openElfImage = elfsym.openImage;
/// Read a `.o`/`.so` from disk and parse it.
pub const openElfImageFile = elfsym.openImageFile;

pub const object = @import("object.zig");
/// A parsed BPF object file — see `object.zig`.
pub const Object = object.Object;
pub const ObjectOpenOptions = object.OpenOptions;
pub const ObjectLoadOptions = object.LoadOptions;
pub const ObjectParseError = object.ParseError;
pub const ObjectOpenError = object.OpenError;
pub const ObjectLoadError = object.LoadError;
pub const ObjectRelocateError = object.RelocateError;
pub const ObjectCoreApplyError = object.CoreApplyError;
pub const MapSpec = object.MapSpec;
pub const MappedData = object.MappedData;
pub const MapDataError = object.MapDataError;
pub const DataVariable = object.Variable;
pub const MapOrigin = object.MapOrigin;
pub const ProgramSpec = object.ProgramSpec;
pub const ObjectRelo = object.Relo;
pub const ObjectReloKind = object.ReloKind;
pub const SectionDef = object.SectionDef;
pub const SectionKindInfo = object.SectionKindInfo;
/// The section-name -> `prog_type`/`expected_attach_type` table.
pub const sectionDefs = object.section_defs;
/// Resolve an ELF section name (`"kprobe/do_sys_openat2"`) to a program type.
pub const classifySection = object.classifySection;
/// Parse a BPF object already in memory (the bytes are copied).
pub const openObject = object.open;
/// Read and parse a `clang -target bpf` object from disk.
pub const openObjectFile = object.openFile;
/// Create the object's maps, relocate every program, and load them.
pub const loadObject = object.load;
/// Patch one program's instruction stream from created map fds — pure, so it
/// is testable without `CAP_BPF`.
pub const relocateProgram = object.relocateProgram;
/// **CO-RE instruction patching** — rewrite an instruction with a relocated
/// value (the half `btfext.computeFieldRelo` deliberately stopped short of).
pub const patchCoreInsn = object.patchCoreInsn;
/// Apply every CO-RE field relocation of a program against a target BTF.
pub const applyCoreRelos = object.applyCoreRelos;
/// Rewrite a clang blob's `DATASEC` sizes/offsets from the ELF symbol table —
/// mandatory before `BPF_BTF_LOAD`, which rejects a zero-size `DATASEC`.
pub const fixupBtfDatasecs = object.fixupDatasecs;

pub const perfbuf = @import("perfbuf.zig");
/// `BPF_MAP_TYPE_PERF_EVENT_ARRAY` consumer — see `perfbuf.zig`.
pub const PerfBuffer = perfbuf.PerfBuffer;
pub const PerfBufferOptions = perfbuf.Options;
pub const PerfBufferReader = perfbuf.Reader;
pub const PerfEvent = perfbuf.Event;
pub const PerfSampleFn = perfbuf.SampleFn;
pub const PerfLostFn = perfbuf.LostFn;
pub const PerfBufOpenError = perfbuf.OpenError;
/// Count of POSSIBLE CPUs — the number every per-CPU map's syscall transfer is
/// sized by. ⛔ Not `onlineCpus`: see `perfbuf.possibleCpuCount`.
pub const possibleCpuCount = perfbuf.possibleCpuCount;
pub const countCpuList = perfbuf.countCpuList;
pub const PerfBufPollError = perfbuf.PollError;
pub const PerfBufConsumeError = perfbuf.ConsumeError;

pub const ringbuf = @import("ringbuf.zig");
/// `BPF_MAP_TYPE_RINGBUF` consumer — see `ringbuf.zig`.
pub const RingbufReader = ringbuf.Reader;
pub const RingbufRecord = ringbuf.Record;
pub const RingbufAction = ringbuf.Action;
pub const RingbufSampleFn = ringbuf.SampleFn;
pub const RingbufOpenError = ringbuf.OpenError;
pub const RingbufPollError = ringbuf.PollError;
pub const RingbufConsumeError = ringbuf.ConsumeError;

// ── dark-tests aggregator (CONVENTIONS.md §6 step 3) ────────────────────────
//
// refAllDecls walks every pub declaration reachable from this file
// (including the sub-module re-exports above), which is what pulls
// programs.zig/load.zig/attach.zig/ringbuf.zig's own `test` blocks into
// `zig build test-ebpf` — a bare `pub const x = @import("x.zig")` alone
// does NOT do this (see CONVENTIONS.md's "dark-tests rule").

test {
    std.testing.refAllDecls(@This());
}

test "smoke: module imports and re-exports resolve" {
    try std.testing.expectEqual(@as(usize, 8), @sizeOf(Insn));
}
