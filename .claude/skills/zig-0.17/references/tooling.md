# Tooling: ZLS, version managers, code to study

## ZLS (Zig Language Server)
IDE support via Language Server Protocol. Provides autocomplete, go-to-definition, hover docs, diagnostics.

**Version matching rule:** Use ZLS release matching your Zig release (0.16.x ZLS for 0.16.x Zig). Nightly Zig needs nightly ZLS.

**Zig 0.17: ZLS 0.17.0 (released 2026-10-19), with regressions.** The configurer/maker split
removed the build-runner hook ZLS used; most of it came back through the build system
protocol, but per the ZLS 0.17.0 release notes (linked from https://github.com/zigtools/zls/releases/tag/0.17.0,
issue zigtools/zls#3277) type resolution of package imports inside `build.zig` and of modules
exported only with `b.addModule` (no compile step) regressed, and file watching on Windows
misses external changes. When the editor cannot resolve an import, compile (`zig build`) for the
real errors. (Not tried against 0.17.1 for this skill.)

**Installation:** the user's decision — point them at https://github.com/zigtools/zls
(releases, or the VS Code "Zig Language" extension, which bundles it); do not install it on
their behalf. Pick the ZLS release that matches the project's Zig release (ZLS 0.17.0 for Zig
0.17.x).

**Editor support:** VS Code, Neovim (nvim-lspconfig), Helix, JetBrains, Emacs (lsp-mode), Sublime Text, Kate.

**Key features:**
- Autocomplete with semantic analysis
- Go-to-definition, find references
- Hover documentation
- Diagnostics (compile errors inline)
- Filesystem completions inside `@import("")` strings
- `std` and `builtin` module path completions
- Snippets for common declarations

## zigup (Version Manager)
Manage multiple Zig versions side-by-side. Useful for migrating between versions.

**Source:** https://github.com/marler8997/zigup

**Installation:** the user's decision — point them at the source link above; do not install toolchains or version managers on their behalf.

**Usage:**
```bash
zigup fetch 0.16.0          # download without changing default
zigup fetch 0.17.1          # download without changing default
zigup list                  # show installed versions
zigup 0.17.1                # set as default
zigup run 0.16.0 build      # run specific version without changing default
zigup run 0.17.1 build test # test with specific version
zigup clean 0.16.0          # remove old version
```

**Migration workflow:**
```bash
zigup run 0.17.1 build 2>&1 | head -40  # try build with new version
# fix errors, re-run until clean
zigup 0.17.1                              # promote to default
```

## anyzig (Version Manager)
Universal Zig version manager — run any Zig version from any project. Replaces manual version switching.

**Source:** https://github.com/marler8997/anyzig

**How it works:**
1. Reads `minimum_zig_version` from `build.zig.zon` (searches up directory tree)
2. Auto-downloads needed compiler version into global cache
3. Invokes the correct `zig` transparently

**Installation:** the user's decision — point them at the source link above; do not install toolchains or version managers on their behalf.

**Usage:**
```bash
# Automatic — reads build.zig.zon minimum_zig_version:
cd myproject && zig build

# Manual version override:
zig 0.13.0 build-exe myproject.zig
zig 0.16.0 build

# Mach engine versions supported:
# Reads .mach_zig_version from build.zig.zon
# Format: 2024.10.0-mach

# anyzig-specific commands:
zig any --help
```

**build.zig.zon version field:**
```zig
.{
    .name = .myproject,
    .version = "0.1.0",
    .minimum_zig_version = "0.17.1",
    // ...
}
```

## Learning Resources

Production Zig codebases worth studying:
- **[Bun](https://github.com/oven-sh/bun)** — JS runtime (~200k+ lines), async I/O, FFI, system calls
- **[Ghostty](https://github.com/ghostty-org/ghostty)** — Terminal emulator, cross-platform, GPU rendering
- **[TigerBeetle](https://github.com/tigerbeetle/tigerbeetle)** — Financial DB, deterministic execution, VOPR fuzzing
- **[Mach Engine](https://github.com/hexops/mach)** — Game engine, graphics, ECS
- **[Sig](https://github.com/Syndica/sig)** — Solana validator, high-performance networking
