# ebpf — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **BREAKING:** `btf.Builder.addComposite` returns `error.BitOffsetTooLarge` for a member
  offset of 2^24 or more beside a bitfield (the high bits were dropped silently).
- **2026-12-23** — **BEHAVIOURAL:** `Object.load` on an object that already holds descriptors is
  `error.InvalidArgument` (it lost them; `close` first). Paths with a NUL are `error.FileOpenFailed`, a licence
  over 127 bytes or with a NUL inside is `error.InvalidProgram`, a sysfs file longer than its buffer reads as
  unreadable, `skeleton.generate` writes types past 1 MiB of field names as byte arrays and no `seed<Section>`
  for a section without bytes.
- **2026-12-23** — **Fix:** `poll` of the ring and perf readers no longer restarts its whole timeout after a
  signal; out of memory while reading the kernel config is reported as such; module-BTF descriptors are no longer
  lost on a failed load; caller values too large for the kernel's fields are refused instead of wrapping or
  panicking.
- **2026-12-22** — **NO CONSUMER-VISIBLE CHANGE:** tests for the remaining limits of the no-panic sweep (field offsets past `u64`, map definition members, externs and kconfig area, subprogram copies); test code only. Follow-up tests from the mutation run (pin paths, batch and kconfig wraps, record bounds, relocation cycles, skeleton names).

- **2026-12-22** — **BREAKING:** `btfext.SectionInfo.raw`/`funcInfo`/`lineInfo`/`coreRelo` return `error{IndexOutOfRange}!T` (was an `assert`); `btfext.CoreError` gains `TypeSearchTooWide`.
- **2026-12-22** — **BEHAVIOURAL:** limits against crafted objects. BTF strings over `btf.max_string_len` (32 KiB) are `MalformedBtf`; qualifier and pointer cycles end with `TypeChainTooDeep`, `type_matches` has a visit budget, a bitfield on a type too wide for a load is `BitfieldTooWide`, offset sums that overflow are `FieldOffsetOverflow`, a `map_value` offset past `i32` is `RelocationOutOfRange` (was a panic), one object may declare at most 4096 maps, programs and externs, 4 MiB of kconfig externs and 8 Mi instructions; the DATASEC fixup and extern lookup are no longer quadratic.
- **2026-12-22** — **BEHAVIOURAL, SECURITY (path traversal):** Names in a crafted object file could make
  `unpin` delete a file outside the pin directory. Affected: tags 2026-11-25 to 2026-12-19.
  A map or program name that is empty, `.`, `..` or contains `/` or NUL is refused with
  `error.InvalidArgument` by `Object.pinMaps`/`pinPrograms`/`unpinMaps`/`unpinPrograms` and by by-name pinning
  in `load`. The names come from the object file; `unpin` could delete a file outside the pin directory.
- **2026-12-22** — **Fix, SECURITY (double free):** A BTF blob that did not parse was freed twice while an
  object was loaded or a type was fetched. Affected: tags 2026-11-25 to 2026-12-19.
  `bpfsys.loadBtfById` and the module-BTF lookup inside `Object.load` freed a fetched blob a second time when
  `btf.parse` refused it (a split BTF without its base, or out of memory). New `bpfsys.parseFetched`.
- **2026-12-22** — **BEHAVIOURAL, SECURITY:** A crafted ELF binary could crash or stall the process that reads
  its symbols to attach a probe. Affected: tags 2026-08-15 to 2026-12-19.
  Crafted ELF input. A load segment near the top of the file offsets no longer overflows (`vaddrToFileOffset`
  returns null), `symbol_offset` past `u64` is `error.ProbeSiteRejected`, symbol matching no longer scans the
  whole string table per symbol, section and symbol names longer than `elfsym.max_name_bytes` (16 KiB) read as
  empty, and `usdt` refuses note sections that together exceed the file (`error.MalformedNote`; aliasing
  headers multiplied the probes).
- **2026-12-22** — **Fix, SECURITY (code injection):** A crafted object file could inject code into the Zig
  source that `skeleton.generate` writes. Affected: tags 2026-11-25 to 2026-12-19.
  `skeleton.generate` pasted the object path, the import name and section and variable names (which come from
  the object file) unescaped into the generated Zig source; they are escaped now. A variable offset plus size
  past `u64` no longer overflows.
- **2026-12-22** — **BEHAVIOURAL:** `map.Map` refuses a per-CPU transfer with `ncpus == 0` (`error.BufferTooSmall`; the kernel writes one value per possible CPU regardless, past the caller's buffer), `TypedMap.get`/`put` refuse a per-CPU map with the same error instead of an `assert` (absent in ReleaseFast: a kernel write past `V`), `getPerCpu` on a plain map is `error.NotSupported`, and size products saturate instead of overflowing.
- **2026-12-22** — **Fix, SECURITY (use-after-free):** `linkCreateKprobeMultiGlob` read freed memory on an
  ordinary symbol listing and could crash. Affected: tags 2026-11-25 to 2026-12-19.
  `bpflink.selectSymbols` (and so `linkCreateKprobeMultiGlob`) kept its duplicate-check keys pointing into the
  growing result storage: a listing with more than a few matches read freed memory and could return duplicates
  or crash.
- **2026-12-13** — **NO CONSUMER-VISIBLE CHANGE:** the root-only `LIVE:` iterator tests skip only for a missing feature (no permission, no BTF target, `LinkNotSupported`), print the verifier log and fail otherwise; the cgroup `children` order is a test of its own; tests only.
- **2026-12-13** — **NO CONSUMER-VISIBLE CHANGE:** `iter.zig` gains root-only `LIVE:` tests that attach an iterator with a map, a task and a cgroup target and check the output against the map's keys, `/proc` and the cgroup directories' inode numbers, plus the delta mutation run over `iter.zig`; tests only.
- **2026-12-13** — **NEW (additive):** `bpf_iter` programs: `ebpf.iter` (`Target`, `LinkInfo`, `CgroupOrder`, `buildLinkInfo`, `buildAttachAttr`, `attachIter`, `IterCreateAttr`, `buildIterCreateAttr`, `create`, `Iter` with `read`/`readAll`/`close`). `bpflink.CreateExtra.iter` gained an explicit `_pad: u32 = 0` (the attr's tail is now always zero; existing initialisers compile unchanged). Attr bytes pinned to `<linux/bpf.h>` and to libbpf's `bpf_link_create`/`bpf_iter_create` under strace; the privileged VM lane ran load, attach, create and read of a parameterless `iter/task` program; the parameterised targets (map, cgroup, task selectors) and a record-writing program have not run live (SPEC *bpf_iter*).
- **2026-11-27** — **FIX (fd leak):** `Object.close` (and so `deinit`) never closed `module_btf_fds`, the kernel modules' BTF fds `load` opens for the kfuncs and ksyms the programs call: every such load leaked one fd per module until the process exited. They are closed now, and `fd_array`, which points at them, is dropped with them. Found by the 2026-11-27 follow-up mutation run (wave D35); test extended in `object.zig`.
- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** delta mutation run in two waves over everything since the 2026-11-18 card (826/939, 113 eq); 50 inline tests. Test only.
- **2026-11-21** — Fix: `bpfsys.objGet` / `objPin` (`BPF_OBJ_GET`/`BPF_OBJ_PIN`, so by-name map pinning in `load`) passed `@sizeOf(ObjAttr)` = 24 bytes, including 4 bytes of trailing struct padding that the union initializer leaves undefined; the kernel answers EINVAL for a non-zero byte after `path_fd`, so a pin lookup could fail with `InvalidArgument` instead of `NotFound`/`PermissionDenied` depending on stack contents (seen as the full CI [net] lane failure of the `load: refusals that need no privilege` test, which only ran green in isolation). They now pass the length up to the end of `path_fd` (`bpfsys.obj_attr_len`, 20). No API change.
- **2026-11-21** — New `bpflink.readFilterFunctions` / `linkCreateKprobeMultiGlob` (kprobe-multi over every function matching a glob, read from tracefs `available_filter_functions`) and `elfsym.readFileStreaming` (a whole-file read for files that report no size, such as `/proc` and tracefs). Purely additive. Documentation: the SPEC backlog is empty (every item is implemented and described in its section), the "Not provided" list is what is left out on purpose.
- **2026-11-21** — **Source-breaking, behaviour change:** externs. `__kconfig`, `__ksym` variables and kfuncs (`SHN_UNDEF` symbols described by the BTF `.kconfig` / `.ksyms` DATASECs) are collected at `open` (`Object.externs`, `Extern`, `ExternKind`, `ExternRef`, `ProgramSpec.extern_refs`, a synthesized `.kconfig` map) and resolved by `load` (`fillKconfig`, `resolveKernelExterns`, `patchExterns`, `Object.fd_array`/`module_btf_fds`, `LoadOptions.kconfig`/`.kernel_version`/`.search_modules`); the extern BTF is neutralized before `BPF_BTF_LOAD` (`btfsanitize.neutralizeExterns`). New `kconfig.zig` (`Config`, `parse`, `fill`, `readKernelConfig`, `kallsymsAddress`), `bpfsys.btfNameInfo`, `btfext.typesAreCompat`, `tracing.LoadOptions.fd_array`. `ExternSymbolUnsupported` now means "not described by the BTF"; new `ParseError.UnsupportedExternType`, `LoadError.ExternNotFound` and `.ExternTypeMismatch` (an exhaustive `switch` over these sets must add them). Fixed: the CO-RE "compatible" test counted a level for every pointer and array, so a prototype with a pointer to a struct parameter was refused; only prototype nesting counts now, as in libbpf.
- **2026-11-21** — **Source-breaking:** `struct_ops` maps. `.struct_ops` / `.struct_ops.link` variables become `MapOrigin.struct_ops` maps (`MapSpec.struct_ops_link`, `.struct_ops_progs`, `.struct_ops_plan`, `.struct_ops_value`) and their programs get `ProgramSpec.attach_btf_id` and the member index as `expected_attach_type`; `load` matches members by name and size against the kernel's BTF (`planStructOps`, `buildStructOpsValue`), creates the map, and `Object.attachStructOps` registers it (`StructOpsAttachment`, `StructOpsError`). A struct_ops program no map uses is no longer loaded. New `LoadError.StructOpsTypeNotFound` and `.StructOpsMemberMismatch` (an exhaustive `switch` over `LoadError` must add them), new `MapOrigin.struct_ops` (an exhaustive `switch` over `MapOrigin` too).
- **2026-11-21** — Global data and the skeleton. Internal data maps are created `BPF_F_MMAPABLE` (`LoadOptions.mmap_data`, default on, retried without the flag on `EINVAL`; `MapSpec.mmapable`); new `Object.initialData` (writable seed), `Object.dataVariables` (`Variable`), `Object.mapData` (`MappedData`, `MapDataError`), and `skeleton.zig` (`ebpf.generateSkeleton`: a Zig skeleton with typed data-section structs, `Program`/`Map` enums and a `Skeleton` wrapper). A map created with the extra flag shows `map_flags` with `BPF_F_MMAPABLE` set in `bpftool map show`.
- **2026-11-21** — **Behaviour change:** `.BTF` sanitization for older kernels. When `BPF_BTF_LOAD` rejects the object's BTF, `load` probes which kinds the kernel knows and retries with `DATASEC`/`VAR`/`FUNC`/`FUNC_PROTO`/`FLOAT`/`DECL_TAG`/`TYPE_TAG`/`ENUM64` (and global `FUNC` linkage) downgraded (new `btfsanitize.zig`: `sanitize`, `probeFeatures`, `Features`; `LoadOptions.sanitize_btf`, default on; `Object.btf_func_info`, `Object.btf_sanitized`). Before, the load failed with `error.BtfLoadFailed`.
- **2026-11-21** — New `usdt.zig` (`ebpf.usdt`, `UsdtProbe`, `UsdtProbeSet`, `discoverUsdt`): USDT / SystemTap probe discovery from `.note.stapsdt` with the prelink adjustment, probe and semaphore file offsets, and argument-descriptor splitting. Purely additive.
- **2026-11-21** — **Behaviour change (fix), additive API:** `linkCreateKprobeMulti`/`linkCreateUprobeMulti`/`linkCreateTcx`/`linkCreateNetkit` with `KprobeMultiOptions`, `UprobeMultiOptions`, `MprogOptions` (placement before/after/first/last by fd or id, `expected_revision`), `MultiLinkError`, the pure builders `buildKprobeMultiAttr`/`buildUprobeMultiAttr`/`buildMprog`, `WideCreateAttr`, `selectSymbols` (glob over `available_filter_functions`) and `globMatch`. Fixed: `CreateExtra.tcx` declared `relative_fd` and `relative_id` as two fields (id at the wrong offset); the kernel's are one union, so the arm is now `{ relative, expected_revision }` (a caller naming `.tcx.relative_fd` / `.relative_id` must use `.relative`).
- **2026-11-21** — New `map.zig` (re-exported as `ebpf.map`, `Map`, `TypedMap`, `MapError`, `MapUpdateFlags`): a map handle with lookup / lookup-and-delete / update / delete / next-key / freeze over size-checked byte slices, the four `BPF_MAP_*_BATCH` commands with the right resume-token size, the per-CPU value stride (`round_up(value_size, 8)` per possible CPU), a comptime-typed wrapper, and `devmapSet`/`cpumapSet` for `xdp/devmap`/`xdp/cpumap` programs. Purely additive.
- **2026-11-21** — **Behaviour change, source-breaking:** map-in-map and `PROG_ARRAY` population. A `values` member is parsed (an inner-map definition for `ARRAY_OF_MAPS`/`HASH_OF_MAPS`, a function type for `PROG_ARRAY`) and the `.rel.maps` initializer slots are collected; `load` creates the inner template map for `inner_map_fd` and fills every slot with the target's fd after all maps exist and programs are loaded. `error.MapInMapUnsupported` is removed (a `values` member on another map type, or of the wrong shape, is `MalformedMapDefinition`; an exhaustive `switch` naming it stops compiling). New `pub`: `MapSpec.inner`, `.has_values`, `.values_off`, `.init_slots`, `InitSlot`.
- **2026-11-21** — **Behaviour change, source-breaking:** bpffs pinning and the object-level syscalls. `pinning = LIBBPF_PIN_BY_NAME` (and the new `MapSpec.pin_path`) now reuses a compatible map pinned under `LoadOptions.pin_root` (default `/sys/fs/bpf`) or creates and pins it, instead of `error.PinningUnsupported` (which stays for any other `pinning` value); `Object.pinMaps`/`pinPrograms`/`unpinMaps`/`unpinPrograms`, `MapSpec.reused`, `object.pinnedMapMatches`. New `LoadError.PinFailed` and `.PinnedMapMismatch` (an exhaustive `switch` over `LoadError` must add them). New module file `bpfsys.zig` (re-exported from `root.zig`): `objPin`/`objGet`/`objUnpin`, `btfNextId`/`btfFdById`/`btfBlob`/`loadBtfById`, `progBtfId`/`mapBtfId`, `progQuery` (`BPF_PROG_QUERY`) with its own `Error` set.
- **2026-11-21** — **Source-breaking, behaviour change:** sub-program (`.text`) calls are linked: `open` appends each callee (global or static function, called with `R_BPF_64_32` or between two functions of one section) after every program that reaches it, patches the call to `BPF_PSEUDO_CALL` with the relative offset, turns a callback address (`LD_IMM64` against `.text`) into `BPF_PSEUDO_FUNC`, and carries the callee's map/data relocations, CO-RE relocations, `func_info` and `line_info` along. `error.SubprogramCallsUnsupported` is removed from `ParseError`/`LoadError` (an exhaustive `switch` naming it stops compiling); new `ParseError.ProgramTooLarge`; a `.text` section is now parsed at `open` (an unaligned one is `UnalignedInstructionSection`), a relocation whose type is `R_BPF_64_32` on a non-call or `R_BPF_64_64` on a call is `UnsupportedRelocation`, and a call into something that is not a function start is `UnresolvedRelocation`. New `pub`: `ProgramSpec.call_sites` (always empty after `open`), `CallSite`, `CallSiteKind`, `max_program_insns`.
- **2026-11-21** — **Source-breaking, behaviour change:** CO-RE is complete (`btfext.computeRelo`, `ebpf.computeCoreRelo`): the type-based kinds (`TYPE_ID_LOCAL`/`_TARGET`, `TYPE_EXISTS`, `TYPE_SIZE`, `TYPE_MATCHES`) and the enum-value kinds (`ENUMVAL_EXISTS`/`_VALUE`) are computed instead of refused with `UnsupportedReloKind`, and `object.applyCoreRelos` applies them. Matching is multi-candidate as in libbpf: every same-named target type is tried, non-matching ones are ignored, matching ones must agree. `computeFieldRelo` now behaves the same way, so a target with two same-named types that disagree on a field is the new `error.AmbiguousRelocation` where it used to take the first. New public errors: `CoreError.AmbiguousRelocation`, `CoreApplyError.CoreTypeNotFound` and `.CoreEnumvalNotFound` (an exhaustive `switch` over these sets must add them). `patchCoreInsn` also accepts a negative value that fits `i32` for an `ALU`/`ALU64` immediate (a signed enumerator). New `pub`: `btfext.CandidateIter`, `candidates`, `matchFieldSpecAt`.
- **2026-11-18** — **NO CONSUMER-VISIBLE CHANGE:** Whole-module mutation audit (SPEC "Audit 2026-11-18"): about 55 killing tests across `elfsym`, `object`, `btf`, `btfext`, `ringbuf`, `perfbuf`, `programs`, `tracing`, `bpflink` and `attach`, plus a test-only hand-assembled ELF builder. Test support: `btf.RawBtf` and its `K_*` kind constants are `pub` (no test-only namespace pattern exists in the repo) so the sibling test files can build hostile BTF; they are not re-exported from `root.zig` and nothing else outside test code changed. 1096 of 1233 mutants killed, 137 equivalent or unobservable without `CAP_BPF`.

- **2026-10-24** — **NO CONSUMER-VISIBLE CHANGE:** the `strRepeat` helper (the Zig 0.17 stand-in for `**`) builds its string with one `@splat` + `@bitCast` instead of a comptime loop, which Sema evaluated in O(n²) (http's test binary: 323 s → 13 s). Same bytes, faster compile.

- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Deprecated std names replaced by their Zig 0.17 spellings (`mem.indexOf*` -> `mem.find*`, `fmt.bufPrint` -> `mem.print`, `fmt.allocPrint(a, …)` -> `a.print(…)`, `bufPrintSentinel` -> `mem.printSentinel`, `@intFromEnum` -> `@backingInt`); the old names are aliases, so behaviour is identical.


- **2026-10-18** — **NO CONSUMER-VISIBLE CHANGE:** `zig fmt` (0.17) rewrote `@intFromEnum`/`@enumFromInt` to `@backingInt`/`@fromBackingInt` in sources and tests; same values, same behaviour.
- **2026-10-18** — Ported to Zig 0.17.0. bufPrintZ/dupeZ -> bufPrintSentinel/dupeSentinel; ELF program-header layout test uses `elf.Elf64.Phdr`. Also: comptime `strRepeat` helper quota raised.
- **2026-10-10** — Fixed: `fixupDatasecs` panicked (`@intCast` integer does not fit) on an object whose variable symbol has `st_value` or `st_size` above 32 bits; it now returns `error.MalformedElf` (found by the new `EBPF_FUZZ` driver, ebpf-object seed 1867; regression test added).
- **2026-10-10** — tests: deterministic fuzz driver `EBPF_FUZZ` over the existing harnesses (config shift, ELF image, .BTF.ext, ringbuf walk, BTF, BPF object (open + relocate + CO-RE + datasec fixup)); reach labels count real outcomes. No code or API change.
- **2026-09-10** — **BEHAVIOURAL, not breaking:** `object.open()` now
  rejects three more classes of malformed `.BTF`/`.BTF.ext`/ELF input it
  previously accepted or crashed on: a KFLAG struct's non-bitfield member at
  a sub-byte `bit_offset` that made `btfext.fieldGeometry` underflow
  (new `CoreError.MisalignedWideField`, additive); a map-value relocation
  landing exactly on the value-size boundary (`RelocationOutOfRange`,
  matching libbpf's own `>=`); a `.BTF.ext` func_info/line_info/core_relo
  record whose `insn_off` is not 8-aligned, previously silently rounded
  onto the wrong instruction (`RelocationOutOfRange`). No change for any
  object a real compiler emits — all three shapes are wire-level
  malformations a hostile or corrupt `.o` can carry, not something clang
  produces. Also: `parseLegacyMaps` is now O(maps + symbols) instead of
  O(maps * symbols) — same output, no behaviour change, only faster on an
  object with many legacy map defs.
- **2026-09-09** — `possibleCpuCount()` and `countCpuList()` are added (`perfbuf.zig`, re-exported from the module root). They report `/sys/devices/system/cpu/possible`, which is the number the kernel sizes **every per-CPU map's syscall transfer** by (`round_up(value_size, 8) * num_possible_cpus()`). ⛔ Deliberately distinct from the existing `onlineCpus`: a caller that sizes a per-CPU buffer from *online* CPUs — or from `std.Thread.getCpuCount()`, which is also online — under-allocates by the difference and the kernel writes past the end. Measured under QEMU on 2026-09-09 against `xdp-classifier`, whose 4-byte buffer took 8 bytes at 1 vCPU and 32 at 4. `countCpuList` is allocation-free because the callers that need it are sizing a buffer and have no allocator to hand; it is tested against `parseCpuList` on both accepted and rejected inputs, so the two cannot drift apart.

- **2026-09-09** — Docs: the seven `src/testdata/*.bpf.c` fixtures had no
  `SPDX-License-Identifier`; added (MIT — they are this repository's own BPF programs). Note
  that these files also set `_license = "GPL"`, which is a value the kernel's BPF verifier
  reads to decide which helpers a program may call, not a copyright notice — see this
  module's README and the root `NOTICE`. `zig build check-catalog` now enforces the SPDX
  header on every shipped source file.
- **2026-09-07** — All five fuzz targets were replaying one fixed input, and the module's most
  dangerous parser had no target at all. `btf.parse`, `btfext.parseExt` and `elfsym.openImage`
  built a synthetic blob and then drew both a truncation length and a byte-flip count with
  `valueRangeAtMost`; a ranged draw reads eight input octets as a little-endian u64 and returns
  the range minimum when fewer remain, so outside `--fuzz` the length was 0 and the flip count 0
  — the one input each ever ran was the empty slice, refused at the magic. `attach`'s
  `parseConfigShift` had the `bytes`-then-ranged-length shape (and cannot fail, so the collapse
  read as 100% healthy). `ringbuf` opened with a ranged draw and every later knob was its minimum
  too: a 64-octet all-zero ring with `producer_pos == consumer_pos == 0`, which walks **zero
  records**, so the bounds assertion the harness is built around was never evaluated. Each target
  now draws bytes first — `smith.slice`, or `testkit.fuzz.Cursor` for the ring's shape — carries a
  corpus, and is pinned by a guard counting work done rather than acceptance. Knobs that were
  drawn after the byte draw and were therefore 0 on every seed now travel in the seed's tail:
  `btf`'s type id (0 is the void pseudo-type, so `byId` returned null and the six accessors the
  harness exists to drive were never called), and `elfsym`'s section index and entry index — the
  latter is the unbounded domain whose own doc comment says being unbounded "is the point", and it
  had never once been unbounded.

- **2026-09-07** — **`object.zig` had no fuzz target**, and `check-fuzz-reach` could not say so:
  that gate judges the draw of the targets that exist, so a parser with no harness is invisible
  to it. `open()` is this module's documented untrusted-input entry point, needs no privilege,
  and is where the 2026-09-05 CRITICAL lived — a symbol's raw `st_size` summed into a bound that
  wrapped, reaching a `@memcpy` of 2^64-8 bytes (an out-of-bounds WRITE in ReleaseFast).
  `elfsym`'s target stops one layer below, at the section table. `fuzzOpenObject` now drives
  `open` over the seven real clang objects this module owns plus hostile variants built by the
  same patches the `hostile:` tests apply, and walks `relocateProgram`, `applyCoreRelos` and
  `fixupDatasecs` on what comes back. Verified by mutation: reverting the range check to its
  pre-fix `r.off + size > data.len` is caught, and so is weakening the instruction-section
  alignment check from `% 8` to `% 4`.

- **2026-09-04** — **Two live tests reported PASS where they meant SKIP**, and
  printed unconditionally while doing it (breaking the "a passing test stays
  silent" rule the driver enforces): the tracepoint legacy-path attach and
  `LINK_GET_FD_BY_ID`, both bare `return;` with the assertions below them
  un-run. Both are `return testkit.skip(...)` now. Latent on a host without
  CAP_BPF, where an earlier guard already skips the whole test. Found by the
  first audit of `testkit`.

- **2026-09-02** — Security audit: `findMember`/`findPath` are now bounded by the
  WORK they do, not only by how deep they recurse (new
  `TypeError.TypeSearchTooWide`, `max_member_visits`). `max_resolve_depth`
  bounded the stack; nothing bounded the breadth, and the search descends once
  per anonymous composite member — so a chain of 30 structs each holding two
  anonymous members of the level below is a 2^30-node tree, walked in full
  whenever the name is absent, which is the ordinary "this kernel does not have
  that field" answer CO-RE depends on. A blob under 4 KB was enough: with the
  bound removed again the new regression test does not finish in 45 seconds.
  No cycle is involved — the depth bound always caught those.

- **2026-09-02** — Security audit: **an attacker-supplied object file could reach a
  `@memcpy` of 2^64-8 bytes**. `splitProgramSection` bounded a symbol's `st_value`
  against the section but never its `st_size`, and wrote the range check as
  `r.off + size > data.len`, which wraps. `st_value = 8` with
  `st_size = 0xFFFF_FFFF_FFFF_FFF8` — a multiple of 8, so the alignment check
  ahead of it passes — sums to zero and was accepted. Measured on a crafted
  object: `integer overflow` panic in Debug and ReleaseSafe; in ReleaseFast,
  which has no overflow check at all, an out-of-bounds **write** (SIGSEGV).
  `open()` is the documented untrusted-input entry point and needs no privilege.
  Re-phrased by subtraction, the discipline `elfsym.entryOffset` already used.
- **2026-09-02** — Security audit: CO-RE field offsets no longer wrap. Four sites
  computed `index * size * 8` on two unbounded wire values — the index parsed
  from a BTF access string, the size the struct's raw `size` word. In
  ReleaseFast that is not a crash but a wrong `bit_offset` patched into a loaded
  BPF program, which is the worse outcome. All four now share one checked
  helper (new `CoreError.FieldOffsetOverflow`) so a fifth caller cannot omit it.

- **2026-08-11** — Security audit: six findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Modeled on libbpf (C)
  — program-builder + load API shape (design reference, not a test anchor).
- **2026-07-15** — New module: eBPF program generation over `std.os.linux.bpf`.
