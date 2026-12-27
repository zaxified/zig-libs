// SPDX-License-Identifier: MIT
//! blobstore — content-addressed blob store (git-object / restic style):
//! atomic rename-on-commit, sha256 fan-out layout, dedup, namespaced blobs.
//!
//! Layout under `base` (each subdirectory below is created lazily, on that
//! layer's first write, not at `Store.init` time — a store that never
//! touches a layer never creates its directory):
//!  - `cas/<hh>/<hex>`   content-addressed store; a blob's bytes live once,
//!    keyed by their SHA-256 (`hh` = first two hex chars = 256-way fan-out so
//!    no directory holds the whole corpus, repeated per `Options.fanout`
//!    level for deeper nesting). Identical content dedups. A `<hex>.rc`
//!    sidecar next to each blob tracks its reference count, unless the store
//!    was opened with `Options.refcount = false` (see below).
//!  - `raw/<ns>/<key>`   a plain namespaced blob layer (name-addressed, not
//!    dedup'd) for when the caller owns the key.
//!  - `named/<ns>/<key>` small opaque byte records (manifests, indexes) under
//!    a `namespace/key` scheme.
//!  - `tmp/`             scratch space + in-flight ingest temps + the
//!    cross-process ingest lock file (`tmp/.ingest.lock`).
//!
//! **Crash safety.** Every write goes to a hidden `.part` temp and is made
//! visible by a single `rename(2)` — atomic on POSIX. A crash mid-write leaves
//! only a temp (swept as garbage); a live blob is never torn or partial. The
//! temp is `fsync`ed before the rename and the containing directory after it
//! (`renameDurable`), so a `put`/`commit` that RETURNED is on stable media —
//! neither sync is implied by `rename(2)`, whose atomicity is about what a
//! concurrent reader observes, not about persistence.
//!
//! **Path safety.** `ns` and `key` are single path segments validated by
//! `segmentSafe` ([A-Za-z0-9._-], no leading dot, no `.`/`..`), so a request
//! can never escape `base` — including the five public functions that take a
//! raw `hex`, which reach disk through `requireCasHex`, and `scratchCreate`,
//! which runs `segmentSafe` on its name. This paragraph used to exempt CAS hex
//! keys as "generated internally and always safe"; they are not, and
//! `casDelete("../victim")` wrote a sidecar outside the store until.
//!
//! **Reference counting + GC.** `put`/`casCommit` increment a per-blob
//! refcount sidecar (even on a dedup hit); `delete`/`casDelete` only
//! decrement it (floored at zero) — they never unlink the blob themselves.
//! `gc(keep)` is the sole reclaim path: it sweeps every CAS blob whose
//! refcount has reached zero and is not named in the caller-supplied `keep`
//! list, plus stale abandoned ingest temps. A blob with no `.rc` sidecar at
//! all (written before this feature, never `delete`d since) is treated as
//! still-referenced and left alone — see `gc`'s doc comment for the full
//! reachability contract and why refcounting (not pure mark-sweep) was
//! chosen. `Options.refcount = false` opts a store out of sidecars entirely
//! (rename-only `casCommit`, for a caller that never deletes and never calls
//! `gc`): every blob then permanently has the "no sidecar" always-referenced
//! status above, so `gc`'s CAS sweep is a true no-op on such a store and
//! `casDelete`/`delete` refuse with `error.RefcountDisabled` rather than
//! fabricating a sidecar on demand — see `Options.refcount`'s doc comment.
//!
//! **Cross-process ingest locking.** The commit-and-refcount-mutate section
//! of `put`/`casDelete`/`gc` is serialized across processes with an advisory
//! `flock` on `tmp/.ingest.lock` — see those functions' doc comments for the
//! exact boundary.
//!
//! Provenance: original work of the zig-libs authors (MIT). Provides the
//! raw/CAS/scratch/manifest layers and `segmentSafe`, `put` (single-pass
//! hash-while-write), `verify` (bit-rot detection), the `Digest` type,
//! segment validation on every entry point, a `named` record scheme
//! (arbitrary namespace/key), refcounted `gc`, configurable fan-out, and the
//! cross-process ingest lock. sha256 comes from the sibling `hashdigest`
//! module; nothing cryptographic is reimplemented here.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const hashdigest = @import("hashdigest");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Content-addressed blob store (git-object/restic style) with refcounted GC, configurable fan-out and a cross-process ingest lock, plus name-addressed and small named-record layers; crash-safe.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "posix",
    .targets = .{ .linux64, .linux32 }, // 32-bit: ingest counter is usize, built and tested for mips32 BE soft-float and arm under qemu
    .platform = .posix, // atomic rename-on-commit; advisory flock; std.Io filesystem API
    .role = .util,
    .concurrency = .reentrant, // shared state (refcounts, gc) is coordinated via advisory flock
    .model_after = "git object store / restic",
    .deps = .{"hashdigest"},
};

/// Errors specific to this module (I/O errors from `std.Io` are unioned in).
pub const Error = error{
    /// An `ns`/`key` argument is not a safe single path segment (`segmentSafe`).
    InvalidName,
    /// `verify`/`open` on a digest whose CAS blob does not exist.
    NotFound,
    /// `Options.fanout` is 0 or too large to leave room in a 64-char hex digest.
    InvalidFanout,
    /// `casDelete`/`delete` called on a store opened with `Options.refcount =
    /// false`. There is no sidecar to decrement, and writing one on demand
    /// would silently defeat the option (see `Options.refcount`'s doc
    /// comment) — a store that opts out of bookkeeping never gets a
    /// half-bookkept blob. Callers who never delete (the intended use of
    /// `refcount = false`) never hit this.
    RefcountDisabled,
    /// The ingest lock file was replaced underneath the locker repeatedly —
    /// see `lockIngest`. Something is churning `<base>/tmp`, and proceeding
    /// would mean entering the critical section holding a lock on an inode
    /// nobody else can see.
    IngestLockUnstable,
    /// `Options.lock_timeout_ns` elapsed while another process or thread held
    /// the ingest lock; nothing was changed.
    IngestLockTimeout,
    /// A refcount sidecar exists but does not hold a count. `delete` and
    /// `refcountOf` say so and write nothing: the true count is unknown, and
    /// reading it as low is how `gc` comes to remove a blob others still use.
    /// `gc` keeps such a blob and a dedup `put` leaves its sidecar alone. Removing
    /// the sidecar by hand gives the blob back its one implicit reference.
    CorruptSidecar,
    /// 64 temp names in a row already exist (see `createUniqueTemp`): an
    /// unusual amount of debris, or someone planting names. The counter has
    /// moved past them, so a retry draws fresh names; `gc` reaps stale temps.
    PathAlreadyExists,
    /// A path the store reads as a blob, sidecar or record exists but is not a
    /// regular file (a directory, FIFO, device, socket or symlink -- the
    /// store never creates any of these). Refusing to open it is what keeps
    /// a hostile or damaged store from hanging the caller on a FIFO or an
    /// endless `/dev/zero`.
    NotRegularFile,
    /// `putLimited` read past its `max_bytes`; `readNamed`/`putNamed` past the
    /// 64 MiB record limit.
    StreamTooLong,
    /// `GcOptions.stale_after_ns == 0`.
    StaleAfterTooSmall,
};

/// The ingest lock's file name inside `<base>/tmp`. Named rather than
/// spelled twice, because `scratchCreate` has to refuse it: handing a caller
/// a writable handle on the lock file (and `discardTemp` unlinks whatever
/// path it is given) is one way to replace it under a live holder.
const ingest_lock_name = ".ingest.lock";

/// How many times `lockIngest` re-opens after finding the file it locked is
/// no longer the file the path names. Small on purpose: one replacement is a
/// race worth retrying through, a stream of them is a broken environment and
/// should surface as an error rather than a spin.
const lock_inode_retries: u8 = 8;

/// Store construction options. Default matches the on-disk layout every
/// store has always used, so opening a store written before this option
/// existed needs no migration.
pub const Options = struct {
    /// How long `casCommit`, `casDelete` and `gc` wait for the cross-process
    /// ingest lock, in nanoseconds: 0 (the default) waits for as long as the
    /// holder keeps it (`gc` holds it for its whole walk), anything else
    /// retries a non-blocking lock every 5 ms and fails with
    /// `error.IngestLockTimeout` once the time is spent.
    lock_timeout_ns: u64 = 0,
    /// Number of leading 2-hex-char directory levels the CAS fan-out uses
    /// before the blob file itself, e.g. `fanout = 1` ⇒ `cas/<hh>/<hex>`
    /// (the historical, default layout); `fanout = 2` ⇒
    /// `cas/<hh>/<hh>/<hex>`. Deeper fan-out bounds directory size for
    /// stores with tens of millions of objects. Must be `1..=32` (a 64-char
    /// hex digest has 32 two-char groups). Changing `fanout` on a store that
    /// already has blobs on disk does *not* migrate them — pick it once at
    /// creation time.
    fanout: u8 = 1,
    /// Whether `casCommit` maintains a `<hex>.rc` refcount sidecar next to
    /// every blob. Default `true` matches every store this module has ever
    /// written. Set `false` for a store that never deletes and never calls
    /// `gc` — `casCommit` becomes rename-only (no sidecar write, no extra
    /// inode per blob) and behaves exactly like the pre-refcount `casCommit`
    /// this module shipped before refcounting existed.
    ///
    /// This is contract-compatible with the rest of the module, not a
    /// special case bolted on: `gc` already treats a CAS blob with **no**
    /// `.rc` sidecar at all as still-referenced and leaves it alone (see
    /// `gc`'s doc comment) — that rule predates this option and exists for
    /// stores written before refcounting shipped. `refcount = false` simply
    /// keeps every blob in that state permanently, so `gc` on such a store
    /// is a true, documented no-op on the CAS sweep (it still reaps stale
    /// ingest temps, which is unrelated bookkeeping) and reports it
    /// truthfully via `GcStats{ .blobs_removed = 0 }` rather than silently
    /// claiming success. `casDelete`/`delete` refuse with
    /// `error.RefcountDisabled` instead of fabricating a sidecar on demand —
    /// see `Error.RefcountDisabled`.
    ///
    /// **Do not flip this to `false` on a store that has ever been opened
    /// with `refcount = true`.** Such a store may already have `.rc`
    /// sidecars on disk — including some sitting at zero, already eligible
    /// for `gc` to reclaim. Reopening with `refcount = false` makes every
    /// blob permanently "no sidecar ⇒ still-referenced" (see above), so
    /// `gc`'s CAS sweep is skipped outright and those existing sidecars, zero
    /// or not, are **never collected again** — not a bug in the sweep, but a
    /// direct consequence of what `refcount = false` means, applied to a
    /// store it was not designed for. The direction is fail-safe (indefinite
    /// retention, never a premature delete), so this cannot corrupt data or
    /// delete something live, but it silently defeats `gc` on the store from
    /// then on. `false` is for a store created that way from the start —
    /// "never deletes, never calls `gc`" is the intended usage this option
    /// is designed around, not a runtime switch on an established store.
    /// `Store.hasAnyRcSidecar` is an opt-in check for exactly this
    /// situation — see its doc comment for why it is opt-in rather than
    /// automatic at `init`/`gc` time.
    ///
    /// The paragraph above discusses `true` → `false` and calls the direction
    /// fail-safe. **The reverse — a store used with `false` and later reopened
    /// with `true` — is the one that used to lose blobs**, and was documented
    /// nowhere. Its blobs carry no sidecars, and previously
    /// `casCommit`'s dedup branch read a missing sidecar as zero references
    /// instead of the one implicit reference `casDelete` and `gc` both assume:
    /// a second referrer's `put` wrote `1` for two live references, and the
    /// first `delete` made the blob collectible under the second. Both
    /// directions are safe now; the asymmetry is recorded because the option's
    /// docs invited exactly this migration.
    refcount: bool = true,
};

/// A content address: the lowercase-hex SHA-256 of a blob's bytes.
pub const Digest = struct {
    hex: [hashdigest.hex_len]u8,

    /// The 64-char lowercase hex string (borrowed from the digest).
    pub fn slice(self: *const Digest) []const u8 {
        return &self.hex;
    }

    /// Parse a 64-char lowercase-hex string into a `Digest`. Rejects wrong
    /// length or any non-`[0-9a-f]` byte (uppercase included) — never panics.
    pub fn fromHex(s: []const u8) Error!Digest {
        if (s.len != hashdigest.hex_len) return error.InvalidName;
        var d: Digest = .{ .hex = undefined };
        for (s, 0..) |c, i| {
            const ok = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
            if (!ok) return error.InvalidName;
            d.hex[i] = c;
        }
        return d;
    }
};

/// An open temp file plus its path; stream into `file`, then `commit`/`casCommit`
/// (rename into place) or `discardTemp` (remove) it.
pub const Temp = struct { file: std.Io.File, tmp: []const u8 };

/// An open scratch file plus its path — what `scratchCreate` returns. Unlike
/// `Temp`, a `Scratch` is never staged for `commit`/`casCommit`: it is not a
/// draft of something that gets renamed into another layer, it IS the thing —
/// the caller writes into `file` and then reads back (or streams out) `path`
/// directly. The caller owns it for as long as it's useful and removes it with
/// `discardTemp` (which only ever unlinks a path, so it works for either type).
pub const Scratch = struct { file: std.Io.File, path: []const u8 };

/// A raw-layer directory listing entry.
pub const Entry = struct { key: []const u8, bytes: u64 };

/// Process-local monotonically increasing counter for collision-free temp
/// names within a process. Temp *names* additionally fold in the PID
/// (`nextUniq`), but two processes can still draw the same PID and counter
/// (PID namespaces sharing one volume), and a crash leaves stale temps with
/// names a restarted process will draw again. So the module's own temps
/// (`putLimited`'s ingest, `putNamed`'s) are created EXCLUSIVELY
/// (`createUniqueTemp`): a name that exists is skipped and the next counter
/// value tried. Without that, two writers would share one file and a mixture
/// of their bytes would be renamed under a hash it does not match. The same
/// goes for `casCreateTemp(uniq)` and `createTemp`: the caller's name is only a
/// label inside the temp's name, because a caller's name repeats (a client
/// retrying an upload that is still running). `scratchCreate` alone keeps the
/// caller's exact name: a scratch file is never committed.
/// The commit-and-refcount step is further serialized cross-process by the
/// advisory ingest lock (see `lockIngest`).
var ingest_counter: std.atomic.Value(usize) = .init(0); // usize: a 32-bit target has no 64-bit atomics (mips32)

pub const Store = struct {
    io: std.Io,
    base: []const u8,
    /// CAS fan-out depth (2-hex-char directory levels); see `Options.fanout`.
    fanout: u8,
    /// Whether `casCommit` maintains `.rc` sidecars; see `Options.refcount`.
    refcount: bool,
    /// See `Options.lock_timeout_ns`.
    lock_timeout_ns: u64 = 0,

    /// Ensure `base` exists, with the default (historical) fan-out and
    /// refcounting on. Equivalent to `initOptions(io, base, .{})`.
    ///
    /// The `cas/`, `raw/`, `named/` and `tmp/` layer subdirectories are
    /// **not** created here — each is created lazily on its own first write
    /// (see e.g. `ensureCasTopDir`, `createTemp`, `putNamed`, `lockIngest`),
    /// so a store that only ever uses some of the four layers never leaves
    /// an empty directory on disk for the layers it doesn't touch. Every
    /// read path already tolerates a missing layer directory (treats it the
    /// same as "empty"/"not found"), so this costs nothing on read.
    pub fn init(io: std.Io, base: []const u8) !Store {
        return initOptions(io, base, .{});
    }

    /// Like `init`, but with configurable CAS fan-out depth and refcounting
    /// (see `Options`).
    pub fn initOptions(io: std.Io, base: []const u8, options: Options) !Store {
        if (options.fanout < 1 or options.fanout > 32) return error.InvalidFanout;
        try ensureDir(io, base);
        return .{ .io = io, .base = base, .fanout = options.fanout, .refcount = options.refcount, .lock_timeout_ns = options.lock_timeout_ns };
    }

    // ── content-addressed store (dedup at the file level) ──────────────────────
    // A blob's content lives once at `<base>/cas/<hex[0:2]>/<hex>` (2-char
    // fan-out so a directory never holds the whole corpus).

    /// The fan-out directory for `hex` (no trailing filename), e.g.
    /// `<base>/cas/<hh>` at the default `fanout = 1`, `<base>/cas/<hh>/<hh>`
    /// at `fanout = 2`.
    /// Every CAS path is built from `hex`, so this is the one place that has
    /// to be sure of it. It is not decoration: `casPath` interpolates `hex`
    /// verbatim and the fan-out loop below slices it two characters at a
    /// time, so an unvalidated `hex` of `"../victim"` yields a path that
    /// climbs out of `cas/` — and `casDelete` would then WRITE a `.rc`
    /// sidecar there. The five public entry points that take a raw `hex`
    /// (`casPath`, `casHas`, `casOpen`, `casCommit`, `casDelete`) all reach
    /// disk through here, which is why the check lives at the bottom rather
    /// than being repeated at each of them.
    ///
    /// It doubles as the fan-out loop's missing length precondition: a
    /// 64-character hex always has `2 * fanout` characters to slice for any
    /// `fanout <= 32`, so `hex[2 * i .. 2 * i + 2]` cannot run off the end.
    /// Without it a short `hex` panicked in Debug and, in ReleaseFast where
    /// the bounds check is gone, read adjacent stack bytes into a directory
    /// name.
    fn requireCasHex(hex: []const u8) Error!void {
        if (hex.len != hashdigest.hex_len) return error.InvalidName;
        for (hex) |c| {
            const ok = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
            if (!ok) return error.InvalidName;
        }
    }

    fn casDir(self: Store, buf: []u8, hex: []const u8) ![]const u8 {
        try requireCasHex(hex);
        if (self.fanout < 1 or self.fanout > 32) return error.InvalidFanout; // `fanout` is a public field
        var n = (try std.mem.print(buf, "{s}/cas", .{self.base})).len;
        var i: u8 = 0;
        while (i < self.fanout) : (i += 1) {
            const seg = try std.mem.print(buf[n..], "/{s}", .{hex[2 * i .. 2 * i + 2]});
            n += seg.len;
        }
        return buf[0..n];
    }

    /// `<base>/cas/<hh...>/<hex>` written into `buf` (`hex` is a 64-char
    /// sha256; the fan-out prefix repeats per `self.fanout`).
    pub fn casPath(self: Store, buf: []u8, hex: []const u8) ![]const u8 {
        const dir = try self.casDir(buf, hex);
        const rest = try std.mem.print(buf[dir.len..], "/{s}", .{hex});
        return buf[0 .. dir.len + rest.len];
    }

    /// `<base>/cas/<hh...>/<hex>.rc` — the refcount sidecar for a blob.
    fn casRefPath(self: Store, buf: []u8, hex: []const u8) ![]const u8 {
        const dir = try self.casDir(buf, hex);
        const rest = try std.mem.print(buf[dir.len..], "/{s}.rc", .{hex});
        return buf[0 .. dir.len + rest.len];
    }

    /// Ensure `<base>/cas` itself exists. Lazy: created on the first CAS
    /// write (`casCreateTemp`/`ensureCasDir`) rather than at `Store.init`
    /// time, so a store that never uses the CAS layer never creates the
    /// directory (see `init`'s doc comment).
    fn ensureCasTopDir(self: Store) !void {
        var buf: [512]u8 = undefined;
        try ensureDir(self.io, try std.mem.print(&buf, "{s}/cas", .{self.base}));
    }

    /// Create every fan-out directory level for `hex` if missing (including
    /// `<base>/cas` itself, lazily).
    fn ensureCasDir(self: Store, hex: []const u8) !void {
        try requireCasHex(hex);
        if (self.fanout < 1 or self.fanout > 32) return error.InvalidFanout;
        var buf: [640]u8 = undefined;
        var n = (try std.mem.print(&buf, "{s}/cas", .{self.base})).len;
        try ensureDir(self.io, buf[0..n]);
        var i: u8 = 0;
        while (i < self.fanout) : (i += 1) {
            const seg = try std.mem.print(buf[n..], "/{s}", .{hex[2 * i .. 2 * i + 2]});
            n += seg.len;
            try ensureDir(self.io, buf[0..n]);
        }
    }

    /// Read a refcount sidecar: `default_if_missing` when it is absent or not a
    /// regular file, `error.CorruptSidecar` when it holds no count, any other
    /// read error as it came.
    ///
    /// `Dir.readFile` fills `vbuf` and hands back only what fit — it does
    /// NOT error when the file is bigger than the buffer (A1 F5). `vbuf` is
    /// sized well past any legitimate `casRefWrite` output (max 20 decimal
    /// digits for a `u64`), so a read that fills it to the very last byte
    /// means the file is at least that long and its true contents were
    /// never fully seen; treating that truncated prefix as the value could
    /// silently read a five-referrer blob as zero.
    fn casRefRead(self: Store, hex: []const u8, default_if_missing: u64) !u64 {
        var pbuf: [800]u8 = undefined;
        const path = try self.casRefPath(&pbuf, hex);
        var vbuf: [32]u8 = undefined;
        const data = (try readSmallAt(self.io, std.Io.Dir.cwd(), path, &vbuf)) orelse return default_if_missing;
        if (data.len == vbuf.len) return error.CorruptSidecar;
        return std.fmt.parseInt(u64, std.mem.trim(u8, data, " \t\r\n"), 10) catch error.CorruptSidecar;
    }

    /// Overwrite a refcount sidecar with `count`, crash-atomically: the bytes
    /// land in a hidden sibling temp and become visible with one `rename(2)`,
    /// the same discipline every other write in this module uses.
    ///
    /// It used to be a bare `writeFile`, on the argument that a torn write
    /// "just falls back to `default_if_missing`, which is the safe direction
    /// (never worse than untracked)". That argument only holds for `gc`'s
    /// reader, which treats an unreadable sidecar as still-referenced. The
    /// INCREMENT path reads the same file with a default of one implicit
    /// reference — so a torn sidecar on a blob with five referrers came back
    /// as one, the next commit wrote two, and three references were gone.
    /// Untracked is not a neutral state; it means something different to
    /// every reader. Making the file untearable removes the question.
    ///
    /// The temp name is deterministic and every caller holds the ingest lock,
    /// so a crash leaves at most one stale temp per blob and the next write
    /// reuses that exact name — debris cannot accumulate. The leading dot
    /// keeps `gcWalk`'s hidden-file skip from ever mistaking it for a blob.
    fn casRefWrite(self: Store, hex: []const u8, count: u64) !void {
        var pbuf: [800]u8 = undefined;
        const path = try self.casRefPath(&pbuf, hex);
        var tbuf: [800]u8 = undefined;
        const dir = try self.casDir(&tbuf, hex);
        const tmp = try std.mem.print(tbuf[dir.len..], "/.{s}.rc.tmp", .{hex});
        const tmp_path = tbuf[0 .. dir.len + tmp.len];

        var vbuf: [24]u8 = undefined;
        const s = try std.mem.print(&vbuf, "{d}", .{count});
        const cwd = std.Io.Dir.cwd();
        try clearNonRegular(self.io, tmp_path);
        errdefer self.discardTemp(tmp_path);
        if (builtin.is_test and s.len > 1) {
            // A write can stop half way. The temp is the only file written to,
            // so a crash here leaves a short TEMP and the sidecar is whole.
            try cwd.writeFile(self.io, .{ .sub_path = tmp_path, .data = s[0..1] });
            try crashPoint();
        }
        try cwd.writeFile(self.io, .{ .sub_path = tmp_path, .data = s });
        try crashPoint(); // temp written, not yet synced or renamed
        try self.renameDurable(tmp_path, path);
    }

    /// `rename(tmp -> path)`, made durable: the temp is `fsync`ed before it
    /// becomes visible and the containing directory `fsync`ed after, so a
    /// `put`/`commit` that RETURNED survives a power loss.
    ///
    /// Neither sync is implied by `rename(2)`, whose atomicity is about what a
    /// concurrent READER can observe, not about persistence. Without the
    /// first, the new directory entry can point at blocks that were never
    /// written; without the second, the entry itself can be lost. This module
    /// fsynced only the streaming `put` path's temp (see `casCommit`'s caller)
    /// and never a directory -- the gap was found while auditing the sibling
    /// `filestore`, which called itself "durable" and fsynced nothing at all;
    /// both now do the same two syncs, and for the same reason.
    ///
    /// The directory must be re-opened with `.iterate = true`: std's default
    /// handle for a plain directory is `O_PATH`, which cannot be fsynced at
    /// all. Same workaround as `kv`'s `FsStorage.vSyncDir`.
    fn renameDurable(self: Store, tmp: []const u8, path: []const u8) !void {
        // The directory is derived from `path` itself rather than passed in:
        // it must be the one the rename lands in, and a caller re-deriving it
        // from `ns`/`hex` can disagree (the raw layer's directory is created
        // lazily, so a hand-built path can name a directory that is not there).
        const dir = std.fs.path.dirname(path) orelse ".";
        const cwd = std.Io.Dir.cwd();
        {
            const f = try cwd.openFile(self.io, tmp, .{});
            defer f.close(self.io);
            try f.sync(self.io);
        }
        try crashPoint(); // temp durable, not yet visible
        // From the rename on a cancel waits: a change already visible is made durable.
        const protection = self.io.swapCancelProtection(.blocked);
        defer _ = self.io.swapCancelProtection(protection);
        try cwd.rename(tmp, cwd, path, self.io);
        try crashPoint(); // visible, directory entry not yet durable
        try syncDirPath(self.io, dir);
        try crashPoint(); // durable
    }

    /// True if the content blob already exists (the dedup-hit check).
    pub fn casHas(self: Store, hex: []const u8) bool {
        const protection = self.io.swapCancelProtection(.blocked);
        defer _ = self.io.swapCancelProtection(protection);
        return self.casExists(hex) catch false;
    }

    /// `casHas` that reports an I/O failure instead of "no": the paths that
    /// decide a count (`casCommit`, `casDelete`, `refcountOf`) use this one.
    /// Existence is not enough: a directory, FIFO or symlink planted at the
    /// blob's path is not a dedup hit (see `openRegularAt`).
    fn casExists(self: Store, hex: []const u8) !bool {
        if (builtin.is_test and crash_hook.read_fault) return error.InputOutput;
        var buf: [768]u8 = undefined;
        const path = try self.casPath(&buf, hex);
        const kind = try kindOf(self.io, path);
        return kind != null and kind.? == .file;
    }

    /// Open a content blob for reading (caller closes), or null if absent.
    pub fn casOpen(self: Store, hex: []const u8) !?std.Io.File {
        var buf: [768]u8 = undefined;
        const path = try self.casPath(&buf, hex);
        return openRegularAt(self.io, std.Io.Dir.cwd(), path);
    }

    /// Create a uniquely-named temp under `cas/` to stream one blob's content
    /// into while hashing it (the content hash is unknown until the stream ends).
    /// `uniq` is a label and need not be unique: every call creates its own file,
    /// so two uploads under one label never share one and `casCommit`, which
    /// trusts the caller's hash, never renames a mixture. A crash leaves the temp
    /// behind; nothing reuses it, `gc` reaps it (on a `refcount = false` store too).
    pub fn casCreateTemp(self: Store, uniq: []const u8, tmp_buf: []u8) !Temp {
        // `uniq` is interpolated into the path: it must stay one path component.
        if (!uniqSafe(uniq)) return error.InvalidName;
        try self.ensureCasTopDir();
        var db: [640]u8 = undefined;
        const dir = try std.mem.print(&db, "{s}/cas", .{self.base});
        var pb: [ingest_prefix.len + temp_label_max + 1]u8 = undefined;
        const prefix = try std.mem.print(&pb, ingest_prefix ++ "{s}-", .{uniq[0..@min(uniq.len, temp_label_max)]});
        return createUniqueTemp(self, tmp_buf, dir, prefix, ingest_suffix);
    }

    /// Commit a hashed temp into the CAS as `<hex>`. Returns true if newly
    /// stored, false if the content already existed (dedup — the temp is
    /// removed). Runs under the cross-process ingest lock (see
    /// `lockIngest`) so the has-check and rename are atomic with respect to
    /// another process's `put`/`casDelete`/`gc`.
    ///
    /// When `self.refcount` is true (the default, `Options.refcount`), also
    /// bumps the blob's `.rc` sidecar (creating it at 1 if new, incrementing
    /// it if this is a dedup hit — every `put` of the same content counts as
    /// a live reference), atomically with the has-check/rename. When false,
    /// this is rename-only: no sidecar is read or written, matching the
    /// pre-refcount `casCommit` this module shipped before refcounting
    /// existed (see `Options.refcount`'s doc comment for why that is
    /// contract-compatible with `gc`).
    pub fn casCommit(self: Store, hex: []const u8, tmp: []const u8) !bool {
        try requireCasHex(hex);
        const lockf = try self.lockIngest();
        defer self.unlockIngest(lockf);
        const protection = self.io.swapCancelProtection(.blocked);
        defer _ = self.io.swapCancelProtection(protection);

        if (try self.casExists(hex)) {
            self.discardTemp(tmp);
            // `1`, not `0`, and the difference is a blob-losing bug. This is
            // the DEDUP branch: the content is already on disk, so somebody
            // already holds a reference to it. A missing sidecar means that
            // reference is untracked, which `casDelete` and `gc` both read as
            // exactly one implicit reference — reading it as zero here wrote
            // `1` for what are really two referrers, and the first `delete`
            // then took the count to zero and let `gc` unlink the blob under
            // the second. Reachable with no crash at all: any blob written
            // before refcounting existed, or any store reopened after a
            // `refcount = false` phase.
            //
            // Saturating, because the sidecar is a file anyone can corrupt: a
            // value of `maxInt(u64)` plus one wrapped to zero in ReleaseFast,
            // which is the collectible state.
            //
            // A corrupt sidecar stays as it is: the content is safe (`gc` keeps
            // the blob), and a count written over it would be a guess.
            if (self.refcount) {
                const cur = self.casRefRead(hex, 1) catch |e| switch (e) {
                    error.CorruptSidecar => return false,
                    else => return e,
                };
                try self.casRefWrite(hex, cur +| 1);
            }
            return false;
        }
        try self.ensureCasDir(hex);
        var pbuf: [768]u8 = undefined;
        const path = try self.casPath(&pbuf, hex);
        try self.renameDurable(tmp, path);
        // `0` is right HERE and only here: the blob did not exist a moment
        // ago, so there is no prior referrer to preserve. Contrast the dedup
        // branch above.
        // Exactly one reference, whatever a sidecar left by an interrupted `gc`
        // (blob unlinked, sidecar not yet) says: the blob did not exist.
        if (self.refcount) try self.casRefWrite(hex, 1);
        return true;
    }

    /// Decrement a content blob's refcount; returns false if the blob does
    /// not exist. **Does not unlink the blob** — a blob backing several
    /// `put`s (dedup) or referenced by more than one manifest survives until
    /// its refcount reaches zero, and even then physical reclaim only
    /// happens via `gc`, never here. A blob with no refcount sidecar yet
    /// (written before this feature existed) is assumed to carry exactly one
    /// implicit reference, so a single `casDelete` brings a never-before-put
    /// legacy blob to zero, matching the old unconditional-delete behavior
    /// for the common single-owner case. Runs under the cross-process
    /// ingest lock — see `casCommit`. `error.CorruptSidecar`, with nothing
    /// written, when the sidecar holds no count.
    ///
    /// Returns `error.RefcountDisabled` when `self.refcount` is false: there
    /// is no sidecar to decrement, and writing one on demand would silently
    /// defeat `Options.refcount = false` for every blob it ever touches. A
    /// caller that opted into rename-only `casCommit` because it never
    /// deletes should never reach this; one that does is told so loudly
    /// instead of getting a half-bookkept blob.
    pub fn casDelete(self: Store, hex: []const u8) !bool {
        try requireCasHex(hex);
        if (!self.refcount) return error.RefcountDisabled;
        const lockf = try self.lockIngest();
        defer self.unlockIngest(lockf);
        const protection = self.io.swapCancelProtection(.blocked);
        defer _ = self.io.swapCancelProtection(protection);

        if (!(try self.casExists(hex))) return false;
        const cur = try self.casRefRead(hex, 1);
        const next = if (cur == 0) 0 else cur - 1;
        try self.casRefWrite(hex, next);
        return true;
    }

    // ── high-level content-addressed API ───────────────────────────────────────

    /// Stream `reader` to EOF, hashing while writing (single pass), and commit the
    /// content under its SHA-256. Crash-safe: the bytes land in a temp and are
    /// made visible by one atomic rename; a partial ingest never becomes a live
    /// blob. Returns the content's `Digest` (whether newly stored or deduped).
    pub fn put(self: Store, reader: *std.Io.Reader) !Digest {
        return self.putLimited(reader, std.math.maxInt(u64));
    }

    /// Like `put`, but refuses a stream longer than `max_bytes` with
    /// `error.StreamTooLong`: the temp is removed and nothing is committed. Use
    /// it for any reader fed by an untrusted peer or file (a `/dev/zero`
    /// symlink, a socket that never ends) -- plain `put` streams to EOF, which
    /// is the caller's bound to set.
    pub fn putLimited(self: Store, reader: *std.Io.Reader, max_bytes: u64) !Digest {
        try self.ensureCasTopDir();
        var cbuf: [520]u8 = undefined;
        const casdir = try std.mem.print(&cbuf, "{s}/cas", .{self.base});
        var tmp_buf: [768]u8 = undefined;
        const tf = try createUniqueTemp(self, &tmp_buf, casdir, ingest_prefix, ingest_suffix);
        errdefer self.discardTemp(tf.tmp);

        var hex: [hashdigest.hex_len]u8 = undefined;
        {
            errdefer tf.file.close(self.io);
            var hasher = hashdigest.Hasher.init();
            // One 32 KiB buffer is all the stack this needs (the file is written
            // unbuffered from it): the target is a 32-bit router.
            var chunk: [32 * 1024]u8 = undefined;
            var total: u64 = 0;
            while (true) {
                const n = try reader.readSliceShort(&chunk);
                if (n == 0) break;
                if (n > max_bytes - total) return error.StreamTooLong;
                total += n;
                hasher.update(chunk[0..n]);
                try tf.file.writeStreamingAll(self.io, chunk[0..n]);
            }
            try crashPoint(); // written, not yet synced
            try tf.file.sync(self.io); // durability: fsync before it becomes visible
            try crashPoint(); // synced, not yet named
            tf.file.close(self.io);
            hasher.finalHex(&hex);
        }
        _ = try self.casCommit(&hex, tf.tmp);
        return .{ .hex = hex };
    }

    /// Put an in-memory slice (convenience over `put`).
    pub fn putBytes(self: Store, bytes: []const u8) !Digest {
        var reader: std.Io.Reader = .fixed(bytes);
        return self.put(&reader);
    }

    /// True if a blob with this digest is stored.
    pub fn has(self: Store, digest: Digest) bool {
        return self.casHas(&digest.hex);
    }

    /// Open a stored blob for reading (caller closes), or null if absent.
    pub fn open(self: Store, digest: Digest) !?std.Io.File {
        return self.casOpen(&digest.hex);
    }

    /// Delete a stored blob; false if it did not exist. See `casDelete` caveat.
    pub fn delete(self: Store, digest: Digest) !bool {
        return self.casDelete(&digest.hex);
    }

    /// The reference count `delete`/`gc` would act on: null if the blob is
    /// absent, 1 for a blob with no sidecar (the one implicit reference), else
    /// the sidecar's value (`error.CorruptSidecar` when it holds no count).
    /// `error.RefcountDisabled` on a store
    /// opened with `Options.refcount = false`. Runs under no lock: a
    /// snapshot, not a reservation.
    pub fn refcountOf(self: Store, digest: Digest) !?u64 {
        if (!self.refcount) return error.RefcountDisabled;
        const present = self.casExists(&digest.hex) catch |e| switch (e) {
            error.InvalidName => return null, // not a digest: nothing stored under it
            else => return e,
        };
        if (!present) return null;
        return try self.casRefRead(&digest.hex, 1);
    }

    /// Re-hash the stored content and compare against its address: true if intact,
    /// false if the bytes on disk no longer hash to `digest` (bit-rot / tamper).
    /// Returns `error.NotFound` if no such blob exists.
    pub fn verify(self: Store, digest: Digest) !bool {
        var buf: [768]u8 = undefined;
        const path = try self.casPath(&buf, &digest.hex);
        // Not `hashdigest.sha256File`: that follows symlinks and opens FIFOs,
        // and a store under verification is exactly where those get planted.
        const file = (try openRegularAt(self.io, std.Io.Dir.cwd(), path)) orelse return error.NotFound;
        defer file.close(self.io);
        var fr = file.reader(self.io, &.{});
        var hasher = hashdigest.Hasher.init();
        var chunk: [32 * 1024]u8 = undefined; // the only buffer: the target is a 32-bit router
        while (true) {
            const n = fr.interface.readSliceShort(&chunk) catch return fr.err orelse error.ReadFailed;
            if (n == 0) break;
            hasher.update(chunk[0..n]);
        }
        var got: [hashdigest.hex_len]u8 = undefined;
        hasher.finalHex(&got);
        return std.mem.eql(u8, &got, &digest.hex);
    }

    // ── raw namespaced blob layer (name-addressed, no dedup) ───────────────────
    // `<base>/raw/<ns>/<key>`; the caller owns the key. Atomic rename-on-commit
    // like the CAS layer, but keyed by a caller-chosen name instead of a hash.

    fn nsDir(self: Store, buf: []u8, ns: []const u8) ![]const u8 {
        return std.mem.print(buf, "{s}/raw/{s}", .{ self.base, ns });
    }

    /// `<base>/raw/<ns>/<key>` written into `buf`. Validates `ns`+`key`.
    pub fn blobPath(self: Store, buf: []u8, ns: []const u8, key: []const u8) ![]const u8 {
        if (!segmentSafe(ns) or !segmentSafe(key)) return error.InvalidName;
        return std.mem.print(buf, "{s}/raw/{s}/{s}", .{ self.base, ns, key });
    }

    /// Open a raw blob for reading (caller closes), or null if it does not exist.
    pub fn openBlob(self: Store, ns: []const u8, key: []const u8) !?std.Io.File {
        var buf: [768]u8 = undefined;
        const path = try self.blobPath(&buf, ns, key);
        return openRegularAt(self.io, std.Io.Dir.cwd(), path);
    }

    /// Create the ns dir and open a fresh temp to stream a raw blob into. Stream
    /// the body, flush, close, then `commit` to move it into place atomically (a
    /// failed/partial upload never leaves a live blob). Every call creates its own
    /// file, so two uploads of one key never mix: the last `commit` wins whole. A
    /// crash leaves the temp behind for `gc` to reap.
    pub fn createTemp(self: Store, ns: []const u8, key: []const u8, tmp_buf: []u8) !Temp {
        if (!segmentSafe(ns) or !segmentSafe(key)) return error.InvalidName;
        // Lazy: `<base>/raw` itself is created here, on first raw-layer
        // write, not at `Store.init` time — see `init`'s doc comment.
        var rbuf: [512]u8 = undefined;
        try ensureDir(self.io, try std.mem.print(&rbuf, "{s}/raw", .{self.base}));
        var dbuf: [640]u8 = undefined;
        const dir = try self.nsDir(&dbuf, ns);
        try ensureDir(self.io, dir);
        var pb: [temp_label_max + 2]u8 = undefined;
        const prefix = try std.mem.print(&pb, ".{s}-", .{key[0..@min(key.len, temp_label_max)]});
        return createUniqueTemp(self, tmp_buf, dir, prefix, ingest_suffix);
    }

    /// Move a fully-written temp into place as the live raw blob.
    pub fn commit(self: Store, ns: []const u8, key: []const u8, tmp: []const u8) !void {
        var buf: [768]u8 = undefined;
        const path = try self.blobPath(&buf, ns, key);
        try self.renameDurable(tmp, path);
    }

    /// Best-effort removal of a temp file (on a failed upload).
    pub fn discardTemp(self: Store, tmp: []const u8) void {
        const protection = self.io.swapCancelProtection(.blocked);
        defer _ = self.io.swapCancelProtection(protection);
        if (crashed()) return; // a simulated crash leaves its debris
        std.Io.Dir.cwd().deleteFile(self.io, tmp) catch {};
    }

    /// Delete a live raw blob; returns false if it did not exist.
    pub fn deleteBlob(self: Store, ns: []const u8, key: []const u8) !bool {
        var buf: [768]u8 = undefined;
        const path = try self.blobPath(&buf, ns, key);
        std.Io.Dir.cwd().deleteFile(self.io, path) catch |e| switch (e) {
            error.FileNotFound => return false,
            else => return e,
        };
        return true;
    }

    /// List a namespace's raw blobs (name + size). Missing ns dir ⇒ empty. Hidden
    /// files (our `.…​.part` temps) are skipped. Allocations in `arena`.
    pub fn list(self: Store, arena: std.mem.Allocator, ns: []const u8) ![]Entry {
        if (!segmentSafe(ns)) return error.InvalidName;
        var entries: std.ArrayList(Entry) = .empty;
        var dbuf: [640]u8 = undefined;
        const dir_path = try self.nsDir(&dbuf, ns);
        var dir = std.Io.Dir.cwd().openDir(self.io, dir_path, .{ .iterate = true }) catch |e| switch (e) {
            error.FileNotFound => return entries.toOwnedSlice(arena),
            else => return e,
        };
        defer dir.close(self.io);

        var it = dir.iterate();
        while (try it.next(self.io)) |entry| {
            if (entry.kind != .file) continue;
            if (entry.name.len > 0 and entry.name[0] == '.') continue; // temp
            const st = dir.statFile(self.io, entry.name, .{}) catch |e| if (e == error.Canceled) return error.Canceled else continue;
            try entries.append(arena, .{ .key = try arena.dupe(u8, entry.name), .bytes = st.size });
        }
        return entries.toOwnedSlice(arena);
    }

    // ── named records (opaque bytes under a namespace/key scheme) ──────────────
    // `<base>/named/<ns>/<key>`; any small byte record (manifest, index) under
    // an arbitrary namespace/key — not restricted to JSON.

    fn namedDir(self: Store, buf: []u8, ns: []const u8) ![]const u8 {
        return std.mem.print(buf, "{s}/named/{s}", .{ self.base, ns });
    }

    /// Write (overwrite) a named record. Validates `ns`+`key`. Atomic: the bytes
    /// land in a hidden temp and are made visible by one `rename(2)`, so a crash
    /// mid-write never leaves a torn record (matches the cas/raw layers).
    pub fn putNamed(self: Store, ns: []const u8, key: []const u8, bytes: []const u8) !void {
        if (!segmentSafe(ns) or !segmentSafe(key)) return error.InvalidName;
        // Accepted => readable: `readNamed` refuses more than this.
        if (bytes.len > max_record_bytes) return error.StreamTooLong;
        // Lazy: `<base>/named` itself is created here, on first named-record
        // write, not at `Store.init` time — see `init`'s doc comment.
        var nbuf: [512]u8 = undefined;
        try ensureDir(self.io, try std.mem.print(&nbuf, "{s}/named", .{self.base}));
        var dbuf: [640]u8 = undefined;
        const dir = try self.namedDir(&dbuf, ns);
        try ensureDir(self.io, dir);
        // Before the temp exists: a name too long for this buffer leaks nothing.
        var pbuf: [768]u8 = undefined;
        const path = try std.mem.print(&pbuf, "{s}/{s}", .{ dir, key });
        var tbuf: [820]u8 = undefined;
        const tf = try createUniqueTemp(self, &tbuf, dir, ".", ".part");
        const tmp = tf.tmp;
        errdefer self.discardTemp(tmp);
        {
            errdefer tf.file.close(self.io);
            try tf.file.writeStreamingAll(self.io, bytes);
        }
        tf.file.close(self.io);
        try crashPoint(); // temp written, not yet synced or renamed
        try self.renameDurable(tmp, path);
    }

    /// Read a named record (allocated in `arena`), or null if absent.
    pub fn readNamed(self: Store, arena: std.mem.Allocator, ns: []const u8, key: []const u8) !?[]u8 {
        if (!segmentSafe(ns) or !segmentSafe(key)) return error.InvalidName;
        var dbuf: [640]u8 = undefined;
        const dir = try self.namedDir(&dbuf, ns);
        var pbuf: [768]u8 = undefined;
        const path = try std.mem.print(&pbuf, "{s}/{s}", .{ dir, key });
        // `readFileAlloc` refuses a file that REACHES its limit: + 1 keeps a
        // record of exactly `max_record_bytes` (accepted by the put side) readable.
        const file = (try openRegularAt(self.io, std.Io.Dir.cwd(), path)) orelse return null;
        defer file.close(self.io);
        var fr = file.reader(self.io, &.{});
        return fr.interface.allocRemainingAlignedSentinel(arena, .limited(max_record_bytes + 1), .of(u8), null) catch |e| switch (e) {
            error.ReadFailed => return fr.err orelse error.ReadFailed,
            error.OutOfMemory, error.StreamTooLong => |x| return x,
        };
    }

    /// List a namespace's record keys. Missing ns dir ⇒ empty. Allocations in
    /// `arena`.
    pub fn listNamed(self: Store, arena: std.mem.Allocator, ns: []const u8) ![][]const u8 {
        if (!segmentSafe(ns)) return error.InvalidName;
        var keys: std.ArrayList([]const u8) = .empty;
        var dbuf: [640]u8 = undefined;
        const dir_path = try self.namedDir(&dbuf, ns);
        var dir = std.Io.Dir.cwd().openDir(self.io, dir_path, .{ .iterate = true }) catch |e| switch (e) {
            error.FileNotFound => return keys.toOwnedSlice(arena),
            else => return e,
        };
        defer dir.close(self.io);
        var it = dir.iterate();
        while (try it.next(self.io)) |entry| {
            if (entry.kind != .file) continue;
            if (entry.name.len > 0 and entry.name[0] == '.') continue;
            try keys.append(arena, try arena.dupe(u8, entry.name));
        }
        return keys.toOwnedSlice(arena);
    }

    /// Walk a namespace's names one at a time, in bounded memory: the paged
    /// alternative to `list`/`listNamed`, which materialise every name. Missing
    /// namespace ⇒ an iterator that yields nothing. Hidden temps, directories
    /// and every other non-regular entry are skipped, as in `list`.
    ///
    /// ```
    /// var it = try store.names(.raw, "photos");
    /// defer it.deinit();
    /// while (try it.next()) |e| use(e.key, e.bytes);
    /// ```
    pub fn names(self: Store, layer: Layer, ns: []const u8) !NameIterator {
        if (!segmentSafe(ns)) return error.InvalidName;
        var dbuf: [640]u8 = undefined;
        const dir_path = switch (layer) {
            .raw => try self.nsDir(&dbuf, ns),
            .named => try self.namedDir(&dbuf, ns),
        };
        const dir = std.Io.Dir.cwd().openDir(self.io, dir_path, .{ .iterate = true }) catch |e| switch (e) {
            error.FileNotFound, error.NotDir => return .{ .io = self.io, .dir = null, .it = undefined, .started = false },
            else => return e,
        };
        return .{ .io = self.io, .dir = dir, .it = undefined, .started = false };
    }

    /// Which name-addressed layer `names` walks.
    pub const Layer = enum { raw, named };

    /// What `names` returns. Not copyable once `next` has been called.
    pub const NameIterator = struct {
        io: std.Io,
        dir: ?std.Io.Dir,
        it: std.Io.Dir.Iterator,
        started: bool,

        /// The next regular, non-hidden entry, or null at the end. `key`
        /// is valid only until the following call.
        pub fn next(self: *NameIterator) !?Entry {
            const dir = self.dir orelse return null;
            if (!self.started) {
                self.it = dir.iterate();
                self.started = true;
            }
            while (try self.it.next(self.io)) |entry| {
                if (entry.kind != .file) continue;
                if (entry.name.len > 0 and entry.name[0] == '.') continue;
                const st = dir.statFile(self.io, entry.name, .{ .follow_symlinks = false }) catch |e| if (e == error.Canceled) return error.Canceled else continue;
                if (st.kind != .file) continue;
                return .{ .key = entry.name, .bytes = st.size };
            }
            return null;
        }

        pub fn deinit(self: *NameIterator) void {
            if (self.dir) |d| d.close(self.io);
            self.dir = null;
        }
    };

    // ── scratch space (reassemble large artifacts, then stream them out) ───────

    /// Create a uniquely-named scratch file under `<base>/tmp/`. Returns a
    /// `Scratch` (open file + its path); clean up with `discardTemp` when done.
    pub fn scratchCreate(self: Store, uniq: []const u8, path_buf: []u8) !Scratch {
        // `uniq` is interpolated straight into the path, so it needs the same
        // check every other segment-taking entry point runs — the docs said
        // it already did. `"../../x"` escaped the store entirely.
        if (!segmentSafe(uniq)) return error.InvalidName;
        // The ingest lock lives in this directory and is identified by path;
        // handing a caller a `Scratch` over it (and `discardTemp`, its
        // documented cleanup, unlinks whatever path it is given) is how the
        // lock file gets replaced underneath a live holder. `lockIngest`
        // re-checks the inode too — this refuses the in-module route outright.
        if (std.mem.eql(u8, uniq, ingest_lock_name)) return error.InvalidName;
        try self.ensureTmpTopDir();
        const path = try std.mem.print(path_buf, "{s}/tmp/{s}", .{ self.base, uniq });
        try clearNonRegular(self.io, path);
        const file = try std.Io.Dir.cwd().createFile(self.io, path, .{ .truncate = true });
        return .{ .file = file, .path = path };
    }

    // ── cross-process ingest lock ───────────────────────────────────────────────
    // A single advisory flock on `<base>/tmp/.ingest.lock` serializes the
    // commit-and-refcount-mutate section of `casCommit`/`casDelete`/`gc` across
    // processes (and threads sharing them). It does NOT cover the streaming
    // phase of `put` (hashing + writing the temp) — only the section that
    // touches shared on-disk state (the CAS entry + its `.rc` sidecar) needs
    // mutual exclusion; letting concurrent ingests stream into their own
    // (PID+counter-uniquified) temps in parallel is the whole point of
    // per-ingest temp files. The lock is released on every path (defer), so a
    // panic/early-return inside the critical section still drops it rather
    // than wedging every other process open on this store.

    /// Ensure `<base>/tmp` itself exists. Lazy: created on first use of the
    /// scratch/ingest-lock layer (`lockIngest`/`scratchCreate`) rather than
    /// at `Store.init` time — see `init`'s doc comment. In practice this
    /// directory is created by almost every store, since `casCommit`,
    /// `casDelete` and `gc` all take the ingest lock — but a store that uses
    /// only the `raw`/`named` layers (via `createTemp`/`putNamed`, neither
    /// of which locks) never creates it.
    fn ensureTmpTopDir(self: Store) !void {
        var buf: [512]u8 = undefined;
        try ensureDir(self.io, try std.mem.print(&buf, "{s}/tmp", .{self.base}));
    }

    /// Open (creating if needed) and exclusively lock `tmp/.ingest.lock`,
    /// blocking until any other process's/thread's lock on it is released.
    fn lockIngest(self: Store) !std.Io.File {
        try self.ensureTmpTopDir();
        var buf: [768]u8 = undefined;
        const path = try std.mem.print(&buf, "{s}/tmp/{s}", .{ self.base, ingest_lock_name });
        const cwd = std.Io.Dir.cwd();

        // An advisory lock is held on an INODE; the mutual exclusion it buys
        // is only as good as everyone agreeing which inode that is. Unlink
        // this path while a holder has it locked — an external `tmp/` cleaner,
        // a backup restore, an admin tidying scratch — and the next locker
        // creates a NEW inode, locks that, and walks straight into the
        // critical section beside the first. Measured: the second process
        // acquired "the" lock in 0 ms against a 1500 ms control.
        //
        // So after locking, check the descriptor still refers to what the
        // path names. If it does not, the file was replaced between open and
        // lock; drop it and try again. Bounded, because a caller looping on
        // unlink would otherwise spin here forever — and an error is the
        // right answer for a store whose lock file is being churned.
        var attempt: u8 = 0;
        while (attempt < lock_inode_retries) : (attempt += 1) {
            const f = try self.createLocked(cwd, path);
            const protection = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(protection);
            const held = f.stat(self.io) catch {
                f.unlock(self.io);
                f.close(self.io);
                continue;
            };
            const named = cwd.statFile(self.io, path, .{}) catch {
                f.unlock(self.io);
                f.close(self.io);
                continue;
            };
            if (held.inode == named.inode) {
                crashPoint() catch |e| { // locked, critical section not entered
                    f.unlock(self.io);
                    f.close(self.io);
                    return e;
                };
                return f;
            }
            f.unlock(self.io);
            f.close(self.io);
        }
        return error.IngestLockUnstable;
    }

    /// Create/open the lock file and take the exclusive flock: blocking, or
    /// (with `lock_timeout_ns`) a non-blocking retry loop that gives up with
    /// `error.IngestLockTimeout`.
    fn createLocked(self: Store, cwd: std.Io.Dir, path: []const u8) !std.Io.File {
        if (self.lock_timeout_ns == 0) return cwd.createFile(self.io, path, .{ .truncate = false, .lock = .exclusive });
        const start = std.Io.Timestamp.now(self.io, .awake);
        while (true) {
            return cwd.createFile(self.io, path, .{ .truncate = false, .lock = .exclusive, .lock_nonblocking = true }) catch |e| switch (e) {
                error.WouldBlock => {
                    const spent = start.durationTo(std.Io.Timestamp.now(self.io, .awake)).nanoseconds;
                    if (spent >= self.lock_timeout_ns) return error.IngestLockTimeout;
                    try self.io.sleep(.fromMilliseconds(5), .awake);
                    continue;
                },
                else => return e,
            };
        }
    }

    fn unlockIngest(self: Store, f: std.Io.File) void {
        f.unlock(self.io);
        f.close(self.io);
    }

    // ── garbage collection (refcounted reachability sweep) ─────────────────────

    /// Result of a `gc` sweep.
    pub const GcStats = struct {
        /// CAS blobs actually unlinked (refcount was zero, not in `keep`).
        blobs_removed: u64 = 0,
        /// Sum of the removed blobs' sizes.
        bytes_reclaimed: u64 = 0,
        /// Crash debris reaped: stale `.part` temps of all three layers,
        /// `.rc.tmp` sidecar temps, sidecars of blobs that are gone.
        temps_removed: u64 = 0,
    };

    /// Default `GcOptions.stale_after_ns` — see that field's doc for why 24
    /// hours, not the tighter value an earlier version of this module used.
    pub const default_stale_after_ns: u64 = 24 * std.time.ns_per_hour;

    pub const GcOptions = struct {
        /// Only reap an ingest temp whose mtime is at least this old, so `gc`
        /// never races a slow-but-live `put` that is still streaming into its
        /// temp on another process/thread.
        ///
        /// Default 24 hours (`default_stale_after_ns`). The sweep's only
        /// liveness signal is mtime — no open-fd check, no lock on the temp
        /// itself (A1 blobstore, confirmed by measurement: a `put` backdated
        /// 11 minutes with no other change is indistinguishable from crash
        /// debris and was reaped under the old 10-minute default). A safe
        /// default has to outlast any plausible single-ingest stall, not
        /// just a typical one, so it errs generous: a caller whose ingest
        /// workload reliably finishes in minutes and wants tighter routine
        /// reclaim sets a shorter value explicitly (the previous default,
        /// `10 * std.time.ns_per_min`, is still exactly as fast as before).
        ///
        /// MUST be nonzero: `reapStaleIngestTemps`'s age check is
        /// `age_ns < stale_after_ns`, and `age_ns` is never negative for an
        /// existing file, so `stale_after_ns = 0` disarms that guard
        /// entirely — every ingest temp, including one another
        /// thread/process is actively streaming into this instant, becomes
        /// eligible for deletion on the very next `gc` (A1 F3). `gc` refuses
        /// `stale_after_ns == 0` with `error.StaleAfterTooSmall` rather than
        /// silently running with the guard off.
        stale_after_ns: u64 = default_stale_after_ns,
    };

    /// Reachability sweep and the *only* path that physically reclaims CAS
    /// blobs. Design: **refcounting**, not mark-and-sweep over a full
    /// manifest walk — `put`/`casCommit` already touch every blob's refcount
    /// at the moment they establish a reference (including on a dedup hit),
    /// and `delete`/`casDelete` at the moment they drop one, so the store
    /// always has an accurate zero/nonzero signal without `gc` needing to
    /// know how to parse `named` manifests or any other caller-defined
    /// reference format. `keep` is *additive* on top of that: an explicit
    /// allow-list of digests that must survive this sweep regardless of
    /// their tracked refcount, for callers who want to double-check
    /// reachability against their own root set (e.g. digests pulled live out
    /// of `named` manifests) rather than trust bookkeeping alone — pass
    /// `&.{}` to rely purely on refcounts.
    ///
    /// A CAS blob with **no** `.rc` sidecar at all is left untouched (treated
    /// as still-referenced): sidecars only start existing once `put` or
    /// `delete` touches that digest, so a blob written by a store predating
    /// this feature — and never `delete`d since — has no zero/nonzero signal
    /// to sweep on. It becomes collectible the moment `delete` is called on
    /// it (see `casDelete`'s legacy-blob note).
    ///
    /// Also reaps abandoned `.part` temps of the `cas/`, `named/` and `raw/`
    /// layers older than `options.stale_after_ns`; that much also runs on a
    /// `refcount = false` store, and is the only thing that frees their space,
    /// since no temp name is ever reused. Runs the whole sweep under the ingest lock
    /// (see `lockIngest`) so it can't race a concurrent `put`/`casDelete`
    /// refcount mutation on the same store.
    ///
    /// `allocator` is used only for a scratch lookup table built and freed
    /// entirely within this call (to hold `keep`) — any allocator works,
    /// not just an arena; `gc` never leaks or retains it.
    ///
    /// On a store opened with `Options.refcount = false`, the CAS sweep is
    /// skipped entirely: no blob in such a store ever has a `.rc` sidecar,
    /// and (per the doc comment above) a sidecar-less blob is always treated
    /// as still-referenced, so the sweep could never find anything to
    /// collect. This is a documented, truthful no-op — `GcStats.blobs_removed`
    /// and `.bytes_reclaimed` come back `0` rather than a fabricated
    /// non-zero count — not a silent skip that would let a caller believe
    /// collection happened. The stale-ingest-temp reap still runs: it is
    /// unrelated to refcounting.
    pub fn gc(self: Store, allocator: std.mem.Allocator, keep: []const Digest, options: GcOptions) !GcStats {
        if (options.stale_after_ns == 0) return error.StaleAfterTooSmall;
        if (self.fanout < 1 or self.fanout > 32) return error.InvalidFanout;
        const lockf = try self.lockIngest();
        defer self.unlockIngest(lockf);
        const protection = self.io.swapCancelProtection(.blocked);
        defer _ = self.io.swapCancelProtection(protection);

        var stats: GcStats = .{};
        stats.temps_removed = try self.reapStaleIngestTemps(options.stale_after_ns);
        stats.temps_removed += try self.reapStaleParts("named", options.stale_after_ns);
        stats.temps_removed += try self.reapStaleParts("raw", options.stale_after_ns);
        if (!self.refcount) return stats;

        var keep_set: std.StringHashMapUnmanaged(void) = .empty;
        defer keep_set.deinit(allocator);
        // `keep` is caller-supplied: a length past u32 is an allocation failure,
        // not an unchecked narrowing.
        try keep_set.ensureTotalCapacity(allocator, std.math.cast(u32, keep.len) orelse return error.OutOfMemory);
        for (keep) |*d| keep_set.putAssumeCapacity(d.slice(), {});

        var dbuf: [768]u8 = undefined;
        const casdir = try std.mem.print(&dbuf, "{s}/cas", .{self.base});
        try self.gcWalk(casdir, self.fanout, &keep_set, &stats);
        return stats;
    }

    /// Opt-in check for the footgun documented on `Options.refcount`: a
    /// store opened with `refcount = false` that was previously opened with
    /// `refcount = true` may already carry `.rc` sidecars on disk, and once
    /// opened this way `gc`'s CAS sweep will never look at them again.
    /// Returns `true` the moment it finds any `<hex>.rc` file anywhere under
    /// `cas/` — a short-circuiting existence probe, not a count, so a single
    /// stray sidecar on an otherwise-huge store is found without walking the
    /// rest of the tree. `false` also on a store with no `cas/` directory yet
    /// (nothing ever committed).
    ///
    /// **NOT specifically "orphaned".** A store opened with the default
    /// `Options.refcount = true` has `.rc` sidecars on every ordinary blob
    /// the moment anything is `put` — this returns `true` for those too,
    /// not only for abandoned ones. It answers "is there a `.rc` file
    /// anywhere under `cas/`", full stop; the toggle-footgun use case below
    /// is the one case where that plain existence answer happens to be the
    /// question worth asking (A1 F4 — the old name `hasOrphanedRcSidecars`
    /// promised more precision than the check has ever had).
    ///
    /// **Why this is opt-in rather than automatic at `Store.init`/`gc`
    /// time.** `init`/`initOptions` currently do no CAS-tree I/O at all —
    /// every subdirectory is created lazily on first write (see the module
    /// doc comment) — and making construction pay for a directory walk would
    /// break that "opening a store is cheap" property for every caller, not
    /// only the ones toggling `refcount`. Running it inside `gc` instead
    /// would tax exactly the callers `refcount = false` is documented to
    /// exempt: "never deletes, never calls `gc`" is the stated precondition
    /// for the flag, so a store using it as intended mostly never calls `gc`
    /// at all, and `gc`'s existing `refcount = false` path is a *true*
    /// no-op specifically so a caller that does call it anyway is not
    /// surprised by hidden cost. The failure mode this guards against is
    /// also directionally safe already (indefinite retention, never a
    /// premature delete — see `Options.refcount`), so there is no
    /// correctness reason to force the check onto a path every consumer
    /// pays for; a caller who has reason to suspect a toggle happened (e.g.
    /// migrating an existing store's `Options`) can call this once,
    /// explicitly, instead.
    pub fn hasAnyRcSidecar(self: Store) !bool {
        if (self.fanout < 1 or self.fanout > 32) return error.InvalidFanout;
        var dbuf: [768]u8 = undefined;
        const casdir = try std.mem.print(&dbuf, "{s}/cas", .{self.base});
        return self.anyRcSidecarUnder(casdir, self.fanout);
    }

    /// Old name, kept for source compatibility. A1 F4: despite what this
    /// name promises, the check never distinguished an "orphaned" sidecar
    /// (one on a blob nothing references any more) from one on a perfectly
    /// live, still-referenced blob — a store run with `Options.refcount =
    /// true` has these on every ordinary blob, and this returned `true` for
    /// those too. `hasAnyRcSidecar` is the accurate name for exactly the
    /// same check; see its doc comment.
    pub fn hasOrphanedRcSidecars(self: Store) !bool {
        return self.hasAnyRcSidecar();
    }

    fn anyRcSidecarUnder(self: Store, dir_path: []const u8, depth_remaining: u8) !bool {
        var dir = std.Io.Dir.cwd().openDir(self.io, dir_path, .{ .iterate = true }) catch |e| switch (e) {
            error.FileNotFound => return false,
            else => return e,
        };
        defer dir.close(self.io);

        var it = dir.iterate();
        while (try it.next(self.io)) |entry| {
            if (depth_remaining > 0) {
                if (entry.kind != .directory) continue;
                var pbuf: [768]u8 = undefined;
                const sub = try std.mem.print(&pbuf, "{s}/{s}", .{ dir_path, entry.name });
                if (try self.anyRcSidecarUnder(sub, depth_remaining - 1)) return true;
                continue;
            }
            if (entry.kind != .file) continue;
            if (std.mem.endsWith(u8, entry.name, ".rc")) return true;
        }
        return false;
    }

    /// Recursively walk `self.fanout` levels of CAS fan-out directories,
    /// then sweep zero-refcount, non-`keep`'d blobs at the leaf level.
    fn gcWalk(
        self: Store,
        dir_path: []const u8,
        depth_remaining: u8,
        keep_set: *const std.StringHashMapUnmanaged(void),
        stats: *GcStats,
    ) !void {
        var dir = std.Io.Dir.cwd().openDir(self.io, dir_path, .{ .iterate = true }) catch |e| switch (e) {
            error.FileNotFound => return,
            else => return e,
        };
        defer dir.close(self.io);

        var it = dir.iterate();
        while (try it.next(self.io)) |entry| {
            if (depth_remaining > 0) {
                if (entry.kind != .directory) continue;
                var pbuf: [768]u8 = undefined;
                const sub = try std.mem.print(&pbuf, "{s}/{s}", .{ dir_path, entry.name });
                try self.gcWalk(sub, depth_remaining - 1, keep_set, stats);
                continue;
            }
            // Leaf level: blob files. Skip `.rc` sidecars and any hidden
            // (dot-prefixed) temp so a partially-ingested `.ingest-*.part`
            // that happens to live at this depth is never treated as a blob.
            if (entry.kind != .file) continue;
            if (entry.name.len == 0) continue;
            if (entry.name[0] == '.') {
                // `.<hex>.rc.tmp`: its writers hold the ingest lock, which this
                // sweep holds, so nothing live can own it. Reap without an age rule.
                if (std.mem.endsWith(u8, entry.name, ".rc.tmp")) {
                    if (dir.deleteFile(self.io, entry.name)) |_| {
                        stats.temps_removed += 1;
                    } else |_| {}
                }
                continue;
            }
            if (std.mem.endsWith(u8, entry.name, ".rc")) {
                // A sidecar whose blob is gone: `gc` was interrupted between
                // the two unlinks. (`casCommit` ignores it for a new blob.)
                const blob = entry.name[0 .. entry.name.len - 3];
                if (dir.statFile(self.io, blob, .{ .follow_symlinks = false })) |_| {} else |e| switch (e) {
                    error.FileNotFound => {
                        if (dir.deleteFile(self.io, entry.name)) |_| {
                            stats.temps_removed += 1;
                        } else |_| {}
                    },
                    else => {},
                }
                continue;
            }
            const hex = entry.name;
            if (keep_set.contains(hex)) continue;

            const rc = self.readRcInDir(dir, hex) orelse continue; // no sidecar ⇒ untracked, keep
            if (rc != 0) continue; // still referenced

            const size = if (dir.statFile(self.io, hex, .{}) catch null) |st| st.size else 0;
            dir.deleteFile(self.io, hex) catch continue;
            try crashPoint(); // blob unlinked, sidecar still there
            var rcbuf: [80]u8 = undefined;
            if (std.mem.print(&rcbuf, "{s}.rc", .{hex})) |rc_name| {
                dir.deleteFile(self.io, rc_name) catch {};
            } else |_| {}
            stats.blobs_removed += 1;
            stats.bytes_reclaimed += size;
        }
    }

    /// Read a blob's `.rc` sidecar relative to its already-open fan-out
    /// `dir`. Null means "no sidecar" (untracked/legacy), distinct from a
    /// tracked refcount of zero — `gcWalk` treats null as "still
    /// referenced, keep", the same safe direction as `casRefRead`'s
    /// `default_if_missing`.
    ///
    /// See `casRefRead`'s doc comment (A1 F5): `vbuf` is sized past any
    /// legitimate refcount text, so a read that fills it completely means
    /// the sidecar is longer than expected and its truncated prefix is
    /// never parsed as if it were the whole value — a truncated "00…005"
    /// read as "00…0" would otherwise make a still-referenced blob look
    /// collectible.
    fn readRcInDir(self: Store, dir: std.Io.Dir, hex: []const u8) ?u64 {
        var rcbuf: [80]u8 = undefined;
        const rc_name = std.mem.print(&rcbuf, "{s}.rc", .{hex}) catch return null;
        var vbuf: [32]u8 = undefined;
        const data = (readSmallAt(self.io, dir, rc_name, &vbuf) catch return null) orelse return null; // unknown: keep
        if (data.len == vbuf.len) return null; // oversized/corrupt sidecar, not a truncated guess
        return std.fmt.parseInt(u64, std.mem.trim(u8, data, " \t\r\n"), 10) catch null;
    }

    /// Reap `named/<ns>/.*.part` and `raw/<ns>/.*.part` temps (a `putNamed`
    /// that crashed; a raw upload abandoned) older than `stale_after_ns`.
    /// Same liveness signal and the same caveat as the ingest temps: mtime.
    fn reapStaleParts(self: Store, layer: []const u8, stale_after_ns: u64) !u64 {
        var pb: [600]u8 = undefined;
        const top = try std.mem.print(&pb, "{s}/{s}", .{ self.base, layer });
        var dir = std.Io.Dir.cwd().openDir(self.io, top, .{ .iterate = true }) catch |e| switch (e) {
            error.FileNotFound, error.NotDir => return 0,
            else => return e,
        };
        defer dir.close(self.io);
        const now = std.Io.Timestamp.now(self.io, .real);
        var removed: u64 = 0;
        var it = dir.iterate();
        while (try it.next(self.io)) |ns| {
            if (ns.kind != .directory) continue;
            var sub = dir.openDir(self.io, ns.name, .{ .iterate = true, .follow_symlinks = false }) catch continue;
            defer sub.close(self.io);
            var it2 = sub.iterate();
            while (try it2.next(self.io)) |e| {
                if (e.kind != .file) continue;
                if (e.name.len < 2 or e.name[0] != '.' or !std.mem.endsWith(u8, e.name, ".part")) continue;
                const st = sub.statFile(self.io, e.name, .{ .follow_symlinks = false }) catch continue;
                if (!oldEnough(st.mtime.durationTo(now).nanoseconds, stale_after_ns)) continue;
                sub.deleteFile(self.io, e.name) catch continue;
                removed += 1;
            }
        }
        return removed;
    }

    /// Reap `cas/.ingest-*.part` temps (abandoned mid-`put` streams) whose
    /// mtime is at least `stale_after_ns` old. Ingest temps always live
    /// directly under `cas/`, never inside a fan-out subdirectory, regardless
    /// of `self.fanout` (see `casCreateTemp`), so this needs no recursion.
    fn reapStaleIngestTemps(self: Store, stale_after_ns: u64) !u64 {
        var dbuf: [768]u8 = undefined;
        const casdir = try std.mem.print(&dbuf, "{s}/cas", .{self.base});
        var dir = std.Io.Dir.cwd().openDir(self.io, casdir, .{ .iterate = true }) catch |e| switch (e) {
            error.FileNotFound => return 0,
            else => return e,
        };
        defer dir.close(self.io);

        const now = std.Io.Timestamp.now(self.io, .real);
        var removed: u64 = 0;
        var it = dir.iterate();
        while (try it.next(self.io)) |entry| {
            if (entry.kind != .file) continue;
            if (!std.mem.startsWith(u8, entry.name, ".ingest-")) continue;
            const st = dir.statFile(self.io, entry.name, .{}) catch continue;
            const age_ns = st.mtime.durationTo(now).nanoseconds;
            if (!oldEnough(age_ns, stale_after_ns)) continue;
            dir.deleteFile(self.io, entry.name) catch continue;
            removed += 1;
        }
        return removed;
    }
};

/// Whether a temp of age `age_ns` may be reaped. Compared in the wide signed
/// domain: an ancient mtime (a file touched to year 1000 on a filesystem with
/// 64-bit times) makes the age exceed u64, and a narrowing cast panicked.
fn oldEnough(age_ns: i96, stale_after_ns: u64) bool {
    return age_ns >= 0 and age_ns >= @as(i96, stale_after_ns);
}

/// Longest file name the OS accepts (NAME_MAX).
const name_max = 255;
const ingest_prefix = ".ingest-";
const ingest_suffix = ".part";
/// How much of a caller's label goes into a temp's name. NAME_MAX (255) less
/// the prefix, the suffix and `-<pid>-<counter>`.
const temp_label_max = 210;

/// Whether `uniq` may be spliced into `cas/.ingest-<uniq>.part`: non-empty, no
/// path separator, no NUL, no leading dot, and the whole temp file name within
/// NAME_MAX -- exactly what the OS accepted before, minus separators. (Not
/// `segmentSafe`: a caller composing "{device}-{key}-{idx}" from two 128-char
/// segments legitimately exceeds 128.)
fn uniqSafe(uniq: []const u8) bool {
    if (uniq.len == 0 or uniq[0] == '.') return false;
    if (ingest_prefix.len + uniq.len + ingest_suffix.len > name_max) return false;
    for (uniq) |c| if (c == '/' or c == 0) return false;
    return true;
}

/// Largest record `putNamed` accepts and `readNamed` returns.
const max_record_bytes = 64 * 1024 * 1024;

/// A path segment is safe if it is non-empty, ≤128 chars, not `.`/`..`, has no
/// leading dot (reserves the `.part` temp convention), and contains only
/// `[A-Za-z0-9._-]` (so it cannot contain `/` or traverse the store).
pub fn segmentSafe(s: []const u8) bool {
    if (s.len == 0 or s.len > 128) return false;
    if (s[0] == '.') return false;
    for (s) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.';
        if (!ok) return false;
    }
    return true;
}

/// Create `<dir>/<prefix><pid>-<n><suffix>` EXCLUSIVELY, drawing the next
/// counter value whenever the name exists (a stale temp of a crashed run, a
/// planted file or FIFO, another namespace's process with the same PID). Bounded: 64
/// draws, then `error.PathAlreadyExists`; each draw is a fresh counter value,
/// so a stale temp can only ever cost one draw.
fn createUniqueTemp(self: Store, buf: []u8, dir: []const u8, prefix: []const u8, suffix: []const u8) !Temp {
    var attempt: u8 = 0;
    while (attempt < 64) : (attempt += 1) {
        var ub: [40]u8 = undefined;
        const uniq = nextUniq(&ub);
        const tmp = try std.mem.print(buf, "{s}/{s}{s}{s}", .{ dir, prefix, uniq, suffix });
        const file = std.Io.Dir.cwd().createFile(self.io, tmp, .{ .exclusive = true }) catch |e| switch (e) {
            error.PathAlreadyExists => continue,
            else => return e,
        };
        return .{ .file = file, .tmp = tmp };
    }
    return error.PathAlreadyExists;
}

/// What `path` is, without following a final symlink; null if it is absent
/// (or a component is not a directory).
fn kindOf(io: std.Io, path: []const u8) !?std.Io.File.Kind {
    const st = std.Io.Dir.cwd().statFile(io, path, .{ .follow_symlinks = false }) catch |e| switch (e) {
        error.FileNotFound, error.NotDir => return null,
        else => return e,
    };
    return st.kind;
}

/// Open `sub` (relative to `dir`) for reading if it is a regular file: null if
/// absent, `error.NotRegularFile` for anything else. A store is a directory
/// someone else may have written to, and `open(2)` on a FIFO blocks for ever
/// while a symlink to `/dev/zero` reads for ever; the path is `lstat`ed first
/// (no symlink is followed -- the store never creates one) and the opened
/// descriptor is checked again, so a name swapped in between is caught unless
/// it is a FIFO swapped in inside that window (a writer who can do that can
/// also just delete the blob; not a boundary this module claims).
fn openRegularAt(io: std.Io, dir: std.Io.Dir, sub: []const u8) !?std.Io.File {
    const st = dir.statFile(io, sub, .{ .follow_symlinks = false }) catch |e| switch (e) {
        error.FileNotFound, error.NotDir => return null,
        else => return e,
    };
    if (st.kind != .file) return error.NotRegularFile;
    // `follow_symlinks = false`: a symlink swapped in after the `lstat` is an
    // error (ELOOP), not a followed link. A FIFO swapped in after it would
    // still block `open`: `OpenFileOptions` has no non-blocking flag (only
    // `lock_nonblocking`), so that window stays a documented residual. `gc`
    // reads sidecars while holding the ingest lock, so a hung read there holds
    // every `put`/`delete` of every process on this store until it is killed.
    const f = dir.openFile(io, sub, .{ .follow_symlinks = false }) catch |e| switch (e) {
        error.FileNotFound => return null,
        else => return e,
    };
    errdefer f.close(io);
    const st2 = try f.stat(io);
    if (st2.kind != .file) return error.NotRegularFile;
    return f;
}

/// Read up to `buf.len` bytes of a small regular file (a refcount sidecar);
/// null when absent or not a regular file, an ERROR for any I/O failure (a
/// caller deciding a count must not mistake EIO for "no sidecar"). A result
/// as long as `buf` means the file may be longer.
fn readSmallAt(io: std.Io, dir: std.Io.Dir, sub: []const u8, buf: []u8) !?[]u8 {
    if (builtin.is_test and crash_hook.read_fault) return error.InputOutput;
    const f = (openRegularAt(io, dir, sub) catch |e| switch (e) {
        error.NotRegularFile => return null, // a planted FIFO/dir/link reads as "no sidecar"
        else => return e, // EMFILE, EIO ...: unknown, never "absent"
    }) orelse return null;
    defer f.close(io);
    var fr = f.reader(io, &.{});
    const n = fr.interface.readSliceShort(buf) catch return fr.err orelse error.ReadFailed;
    return buf[0..n];
}

/// Before a temp is created at `path`: if something that is not a regular file
/// sits there (a FIFO would block `open(O_WRONLY)` for ever), remove it. A
/// regular file is left for `createFile(.truncate)` as before.
fn clearNonRegular(io: std.Io, path: []const u8) !void {
    const kind = (try kindOf(io, path)) orelse return;
    if (kind == .file or kind == .directory) return; // a directory fails createFile with IsDir
    try std.Io.Dir.cwd().deleteFile(io, path);
}

// ── crash injection (tests only) ────────────────────────────────────────────
// Every step of the write sequence (temp written, synced, renamed, directory
// synced, sidecar written ...) calls `crashPoint`. A test arms `crash_hook.at`
// = k: the k-th call returns `error.SimulatedCrash`, and from then on
// `discardTemp` leaves its debris, so the directory is exactly what a process
// killed there would have left. Compiled out of every non-test build.

pub const crash_hook = if (builtin.is_test) struct {
    pub var at: ?u32 = null;
    pub var tick: u32 = 0;
    pub var tripped: bool = false;
    /// Make the sidecar / existence reads fail with `error.InputOutput`.
    pub var read_fault: bool = false;
    /// The next temp counter value (to plant colliding temps).
    pub fn nextCounter() usize {
        return ingest_counter.load(.monotonic);
    }
    pub fn arm(k: ?u32) void {
        at = k;
        tick = 0;
        tripped = false;
    }
} else struct {};

fn crashPoint() error{SimulatedCrash}!void {
    if (!builtin.is_test) return;
    if (crash_hook.at) |k| {
        if (crash_hook.tick == k) {
            crash_hook.tripped = true;
            crash_hook.tick += 1;
            return error.SimulatedCrash;
        }
        crash_hook.tick += 1;
    }
}

fn crashed() bool {
    return builtin.is_test and crash_hook.tripped;
}

/// Create `path` (one level) if missing. A directory this call really created
/// is not durable until its PARENT is `fsync`ed -- `renameDurable` syncs only
/// the directory a rename lands in -- so the parent is synced right after, at
/// every level (`cas/`, `cas/<hh>`, `named/<ns>`, ...). Steady state (the
/// directory exists) costs one failed `mkdir`, no sync. Residual: a process
/// killed between the `mkdir` and that sync leaves a directory whose entry
/// is not durable; the restart sees it as existing and does not sync it.
fn ensureDir(io: std.Io, path: []const u8) !void {
    std.Io.Dir.cwd().createDir(io, path, .default_dir) catch |e| switch (e) {
        error.PathAlreadyExists => return,
        else => return e,
    };
    try crashPoint(); // created, its entry in the parent not yet durable
    try syncDirPath(io, std.fs.path.dirname(path) orelse ".");
    try crashPoint();
}

/// `fsync` a directory by path. It must be re-opened with `.iterate = true`:
/// std's default handle for a plain directory is `O_PATH`, which cannot be
/// fsynced (same workaround as `kv`'s `FsStorage.vSyncDir`).
fn syncDirPath(io: std.Io, dir_path: []const u8) !void {
    var d = try std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
    defer d.close(io);
    const as_file = std.Io.File{ .handle = d.handle, .flags = .{ .nonblocking = false } };
    try as_file.sync(io);
}

fn nextUniq(buf: []u8) []const u8 {
    const n = ingest_counter.fetchAdd(1, .monotonic);
    // PID + process-local counter: makes the temp name unique across
    // processes too (not just within one), not only within a process.
    return std.mem.print(buf, "{d}-{d}", .{ linux.getpid(), n }) catch unreachable; // fits in 40
}

// ── tests ──────────────────────────────────────────────────────────────────────

const t = std.testing;

/// Open a fresh store rooted in a throwaway tmpdir. Returns the store and the
/// `.zig-cache/tmp/<sub>` base path; caller keeps `tmp` alive and cleans it up.
fn testStore(tmp: *std.testing.TmpDir, base_buf: []u8) !Store {
    const io = std.testing.io;
    const base = try std.mem.print(base_buf, ".zig-cache/tmp/{s}/store", .{&tmp.sub_path});
    return Store.init(io, base);
}

test "segmentSafe accepts blob names, rejects traversal" {
    try t.expect(segmentSafe("dev-SN-001"));
    try t.expect(segmentSafe("2026-06-28.tar.gz"));
    try t.expect(segmentSafe("config_backup.bin"));
    try t.expect(!segmentSafe(""));
    try t.expect(!segmentSafe(".."));
    try t.expect(!segmentSafe("."));
    try t.expect(!segmentSafe(".hidden"));
    try t.expect(!segmentSafe("a/b"));
    try t.expect(!segmentSafe("a b"));
    try t.expect(!segmentSafe("../etc/passwd"));
}

test "Digest.fromHex validates length and lowercase-hex alphabet" {
    const ok = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const d = try Digest.fromHex(ok);
    try t.expectEqualStrings(ok, d.slice());
    try t.expectError(error.InvalidName, Digest.fromHex("abc")); // too short
    try t.expectError(error.InvalidName, Digest.fromHex("x" ++ ok[1..])); // non-hex
    var upper: [64]u8 = undefined;
    for (ok, 0..) |c, i| upper[i] = std.ascii.toUpper(c);
    try t.expectError(error.InvalidName, Digest.fromHex(&upper)); // uppercase rejected
}

test "put: content-address round-trip (small + large > pipe buffer)" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);

    // small
    const small = "the quick brown fox";
    const ds = try store.putBytes(small);
    var want: [hashdigest.hex_len]u8 = undefined;
    hashdigest.sha256Hex(&want, small);
    try t.expectEqualStrings(&want, ds.slice());
    try t.expect(store.has(ds));

    // large: 1 MiB, well past any pipe/stack buffer, exercises multi-chunk stream
    const gpa = std.testing.allocator;
    const big = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(big);
    for (big, 0..) |*b, i| b.* = @truncate(i *% 2654435761);
    const dbig = try store.putBytes(big);
    hashdigest.sha256Hex(&want, big);
    try t.expectEqualStrings(&want, dbig.slice());

    // read the large blob back and assert byte-identity
    var f = (try store.open(dbig)).?;
    defer f.close(io);
    var rbuf: [64 * 1024]u8 = undefined;
    var fr = std.Io.File.Reader.initStreaming(f, io, &rbuf);
    const got = try fr.interface.allocRemaining(gpa, .unlimited);
    defer gpa.free(got);
    try t.expectEqualSlices(u8, big, got);
    try t.expect(try store.verify(dbig));
}

test "put: identical content dedups to one on-disk blob" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const io = std.testing.io;

    const data = "dedup me please";
    const d1 = try store.putBytes(data);
    const d2 = try store.putBytes(data);
    try t.expectEqualStrings(d1.slice(), d2.slice());

    // exactly one blob file in the fan-out dir cas/<hh>/ (plus its `.rc`
    // refcount sidecar, bumped to 2 by the second, deduped put).
    var fbuf: [300]u8 = undefined;
    const fan = try std.mem.print(&fbuf, "{s}/cas/{s}", .{ store.base, d1.hex[0..2] });
    var dir = try std.Io.Dir.cwd().openDir(io, fan, .{ .iterate = true });
    defer dir.close(io);
    var count: usize = 0;
    var rc_count: usize = 0;
    var it = dir.iterate();
    while (try it.next(io)) |e| {
        if (e.kind != .file) continue;
        if (std.mem.endsWith(u8, e.name, ".rc")) rc_count += 1 else count += 1;
    }
    try t.expectEqual(@as(usize, 1), count);
    try t.expectEqual(@as(usize, 1), rc_count);
    try t.expectEqual(@as(u64, 2), try store.casRefRead(&d1.hex, 0));

    // no leftover ingest temps in cas/
    var cbuf: [300]u8 = undefined;
    const casdir = try std.mem.print(&cbuf, "{s}/cas", .{store.base});
    var cd = try std.Io.Dir.cwd().openDir(io, casdir, .{ .iterate = true });
    defer cd.close(io);
    var temps: usize = 0;
    var cit = cd.iterate();
    while (try cit.next(io)) |e| {
        if (e.kind == .file and std.mem.startsWith(u8, e.name, ".ingest-")) temps += 1;
    }
    try t.expectEqual(@as(usize, 0), temps);
}

test "verify: detects deliberate corruption; NotFound on absent" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const io = std.testing.io;

    const d = try store.putBytes("content worth protecting");
    try t.expect(try store.verify(d));

    // flip the stored bytes behind the CAS's back → verify must catch it
    var pbuf: [768]u8 = undefined;
    const path = try store.casPath(&pbuf, &d.hex);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = "tampered!" });
    try t.expect(!try store.verify(d));

    // absent digest
    const absent = try Digest.fromHex("0000000000000000000000000000000000000000000000000000000000000000");
    try t.expectError(error.NotFound, store.verify(absent));
    try t.expect(!store.has(absent));
}

test "crash safety: an abandoned temp never becomes a live blob" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const io = std.testing.io;

    // a committed blob we will prove stays untouched
    const live = try store.putBytes("i am safely committed");

    // simulate a torn upload: create an ingest temp, write partial bytes, then
    // "crash" (never commit). Delete it as a crash-recovery sweep would.
    var tbuf: [768]u8 = undefined;
    const temp = try store.casCreateTemp("crashy", &tbuf);
    {
        var wbuf: [64]u8 = undefined;
        var fw = temp.file.writer(io, &wbuf);
        try fw.interface.writeAll("half-written garbage");
        try fw.interface.flush();
        temp.file.close(io);
    }
    // ── the ABANDONED state: a real crash runs no cleanup, so assert the
    // invariant while the temp is still on disk. Discarding it first (as the
    // recovery sweep does) would make every check below vacuous — the artifact
    // they are supposed to rule out would already be gone.
    //
    // CONTROL: the temp genuinely survived the "crash". Without this, the whole
    // block passes trivially whether or not a temp was ever left behind.
    try std.Io.Dir.cwd().access(io, temp.tmp, .{});

    // The abandoned temp is NOT content-addressable: hashing its partial bytes
    // and asking the store for them must miss. This is the actual failure mode
    // — a torn upload becoming readable under a digest someone can guess.
    const partial_hex = hashdigest.sha256HexBuf("half-written garbage");
    const partial: Digest = .{ .hex = partial_hex };
    try t.expect(!store.has(partial));
    try t.expectError(error.NotFound, store.verify(partial));
    try t.expect((try store.open(partial)) == null);

    // the previously committed blob is intact and still verifies
    try t.expect(store.has(live));
    try t.expect(try store.verify(live));
    // and nothing leaked into the fan-out as a live object other than `live`
    var fbuf: [300]u8 = undefined;
    const fan = try std.mem.print(&fbuf, "{s}/cas/{s}", .{ store.base, live.hex[0..2] });
    {
        var dir = try std.Io.Dir.cwd().openDir(io, fan, .{ .iterate = true });
        defer dir.close(io);
        var it = dir.iterate();
        while (try it.next(io)) |e| {
            if (e.kind != .file) continue;
            if (std.mem.endsWith(u8, e.name, ".rc")) continue; // refcount sidecar, not a blob
            try t.expectEqualStrings(&live.hex, e.name);
        }
    }
    // gc must not mistake the abandoned temp for a collectable blob, nor
    // resurrect it: it sweeps nothing and `live` survives.
    const gc_stats = try store.gc(std.testing.allocator, &.{}, .{});
    try t.expectEqual(@as(u64, 0), gc_stats.blobs_removed);
    try t.expect(store.has(live));
    try t.expect(!store.has(partial));

    // ── only NOW run the crash-recovery sweep that removes the stale temp.
    store.discardTemp(temp.tmp);
    try t.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, temp.tmp, .{}));
    try t.expect(store.has(live)); // the sweep touched nothing live
}

test "raw layer: create/commit/open/delete + traversal rejected" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const io = std.testing.io;
    const gpa = std.testing.allocator;

    // path-safety guards on every entry point
    try t.expectError(error.InvalidName, store.openBlob("..", "x"));
    var junk: [768]u8 = undefined;
    try t.expectError(error.InvalidName, store.createTemp("ns", "a/b", &junk));

    // atomic create → commit
    var tbuf: [768]u8 = undefined;
    const w = try store.createTemp("dev1", "backup.bin", &tbuf);
    {
        var wbuf: [64]u8 = undefined;
        var fw = w.file.writer(io, &wbuf);
        try fw.interface.writeAll("raw payload");
        try fw.interface.flush();
        w.file.close(io);
    }
    // not visible before commit
    try t.expect((try store.openBlob("dev1", "backup.bin")) == null);
    try store.commit("dev1", "backup.bin", w.tmp);

    var f = (try store.openBlob("dev1", "backup.bin")).?;
    var rbuf: [64]u8 = undefined;
    var fr = std.Io.File.Reader.initStreaming(f, io, &rbuf);
    const got = try fr.interface.allocRemaining(gpa, .unlimited);
    f.close(io);
    defer gpa.free(got);
    try t.expectEqualStrings("raw payload", got);

    // list shows it, hides temps
    const items = try store.list(gpa, "dev1");
    defer {
        for (items) |it| gpa.free(it.key);
        gpa.free(items);
    }
    try t.expectEqual(@as(usize, 1), items.len);
    try t.expectEqualStrings("backup.bin", items[0].key);
    try t.expectEqual(@as(u64, "raw payload".len), items[0].bytes);

    try t.expect(try store.deleteBlob("dev1", "backup.bin"));
    try t.expect(!try store.deleteBlob("dev1", "backup.bin"));
    try t.expect((try store.openBlob("dev1", "backup.bin")) == null);
}

test "named records: put/read/list, namespaced, missing ⇒ null/empty" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;

    try t.expect((try store.readNamed(gpa, "hostA", "snap-1")) == null);
    try t.expectError(error.InvalidName, store.putNamed("..", "k", "x"));

    try store.putNamed("hostA", "snap-1", "manifest bytes 1");
    try store.putNamed("hostA", "snap-2", "manifest bytes 2");
    try store.putNamed("hostB", "snap-1", "other host");

    const r = (try store.readNamed(gpa, "hostA", "snap-1")).?;
    defer gpa.free(r);
    try t.expectEqualStrings("manifest bytes 1", r);

    // overwrite semantics
    try store.putNamed("hostA", "snap-1", "rewritten");
    const r2 = (try store.readNamed(gpa, "hostA", "snap-1")).?;
    defer gpa.free(r2);
    try t.expectEqualStrings("rewritten", r2);

    const keys = try store.listNamed(gpa, "hostA");
    defer {
        for (keys) |k| gpa.free(k);
        gpa.free(keys);
    }
    try t.expectEqual(@as(usize, 2), keys.len);

    // listing an unknown namespace is empty, not an error
    const none = try store.listNamed(gpa, "nope");
    defer gpa.free(none);
    try t.expectEqual(@as(usize, 0), none.len);
}

test "gc: sweeps a zero-refcount orphan, keeps a live one AND an explicit keep" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;

    // live: put, never deleted ⇒ refcount 1, must survive gc untouched.
    const live = try store.putBytes("kept alive by a real reference");
    // orphan: put then deleted to zero ⇒ must be swept.
    const orphan = try store.putBytes("nobody references me anymore");
    try t.expect(try store.delete(orphan));
    // rescued: put then deleted to zero too, but named in `keep` ⇒ survives
    // despite a zero refcount (the mark-sweep escape hatch on top of
    // refcounting).
    const rescued = try store.putBytes("zero refcount but explicitly kept");
    try t.expect(try store.delete(rescued));

    try t.expect(store.has(live));
    try t.expect(store.has(orphan)); // not yet physically reclaimed
    try t.expect(store.has(rescued));

    const stats = try store.gc(gpa, &.{rescued}, .{});
    try t.expectEqual(@as(u64, 1), stats.blobs_removed);
    try t.expectEqual(@as(u64, "nobody references me anymore".len), stats.bytes_reclaimed);

    // positive control: the kept blobs are still readable end-to-end.
    try t.expect(store.has(live));
    var f = (try store.open(live)).?;
    const io = std.testing.io;
    var rbuf: [64]u8 = undefined;
    var fr = std.Io.File.Reader.initStreaming(f, io, &rbuf);
    const got = try fr.interface.allocRemaining(gpa, .unlimited);
    f.close(io);
    defer gpa.free(got);
    try t.expectEqualStrings("kept alive by a real reference", got);
    try t.expect(store.has(rescued));

    // the orphan is actually gone from disk, not just logically deleted.
    try t.expect(!store.has(orphan));
    var pbuf: [768]u8 = undefined;
    const orphan_path = try store.casPath(&pbuf, &orphan.hex);
    try t.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, orphan_path, .{}));

    // running gc again is a no-op (idempotent — nothing left to sweep).
    const stats2 = try store.gc(gpa, &.{rescued}, .{});
    try t.expectEqual(@as(u64, 0), stats2.blobs_removed);
}

test "F3: gc refuses stale_after_ns=0 instead of silently disarming the live-ingest guard" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // What a `stale_after_ns = 0` guard failure actually does: the private
    // sweep, called directly (bypassing `gc`'s guard), reaps a temp that
    // was created an instant ago — `age_ns < 0 or age_ns_u64 < 0` is never
    // true for an existing file, so nothing survives it.
    var tbuf1: [768]u8 = undefined;
    const live_temp = try store.casCreateTemp("just-started-streaming", &tbuf1);
    live_temp.file.close(io);
    try std.Io.Dir.cwd().access(io, live_temp.tmp, .{}); // CONTROL: it exists
    const reaped_unguarded = try store.reapStaleIngestTemps(0);
    try t.expectEqual(@as(u64, 1), reaped_unguarded);
    try t.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, live_temp.tmp, .{}));

    // `gc`, the only public entry point, refuses the same options outright
    // instead of running with the guard disarmed — nothing touched.
    var tbuf2: [768]u8 = undefined;
    const live_temp2 = try store.casCreateTemp("also-just-started", &tbuf2);
    live_temp2.file.close(io);
    try t.expectError(error.StaleAfterTooSmall, store.gc(gpa, &.{}, .{ .stale_after_ns = 0 }));
    try std.Io.Dir.cwd().access(io, live_temp2.tmp, .{}); // still there

    // Positive control: the DEFAULT options are accepted and correctly leave
    // a temp this young untouched.
    const stats = try store.gc(gpa, &.{}, .{});
    try t.expectEqual(@as(u64, 0), stats.temps_removed);
    try std.Io.Dir.cwd().access(io, live_temp2.tmp, .{});
}

/// Shared setup for the three F_Q8 tests below: an ingest temp that has
/// streamed some bytes (a real slow upload would have) and then stalled, its
/// mtime backdated by `age` -- the same on-disk state a real `age`-silent
/// writer leaves, produced without waiting or without injecting a fake clock
/// into `Store`. A second, freshly-created temp rides along untouched as an
/// internal negative control: if `gc` ever removed both, the caller's
/// assertion on `fresh_temp` surviving would say so.
///
/// `tbuf`/`tbuf2` are the caller's scratch buffers, not this function's: a
/// `Temp.tmp` path slices into whichever buffer `casCreateTemp` was given,
/// so those buffers must outlive the returned `Temp`s -- exactly why they
/// are parameters here rather than locals that would go out of scope with
/// this function's stack frame the moment it returned.
fn liveTempAged(store: Store, io: std.Io, age: u64, tbuf: []u8, tbuf2: []u8) !struct { live: Temp, fresh: Temp } {
    const live_temp = try store.casCreateTemp("slow-upload-still-streaming", tbuf);
    {
        var wbuf: [64]u8 = undefined;
        var fw = live_temp.file.writer(io, &wbuf);
        try fw.interface.writeAll("partial content from a stalled reader");
        try fw.interface.flush();
        live_temp.file.close(io);
    }
    try std.Io.Dir.cwd().access(io, live_temp.tmp, .{}); // CONTROL: it exists

    const old_ts = std.Io.Timestamp.now(io, .real).subDuration(.fromNanoseconds(age));
    try std.Io.Dir.cwd().setTimestamps(io, live_temp.tmp, .{ .modify_timestamp = .{ .new = old_ts } });

    const fresh_temp = try store.casCreateTemp("just-started-streaming-too", tbuf2);
    fresh_temp.file.close(io);
    return .{ .live = live_temp, .fresh = fresh_temp };
}

test "F_Q8: gc's new default (24h) no longer reaps an 11-minute-silent live put" {
    // A1 audit's open suspicion, now resolved by policy (round-2
    // decision Q8: safe default + switch for the exception). Under the OLD
    // 10-minute default this same setup was CONFIRMED to reap a genuinely
    // live, merely slow, put (see git history) -- the sweep's only liveness
    // signal is mtime, so a slow-but-alive ingest was indistinguishable from
    // abandoned crash debris once quiet for `stale_after_ns`. The new
    // default (`Store.default_stale_after_ns`, 24h) must not reap it.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tbuf: [768]u8 = undefined;
    var tbuf2: [768]u8 = undefined;
    const fx = try liveTempAged(store, io, 11 * std.time.ns_per_min, &tbuf, &tbuf2);

    // `gc` with the DEFAULT options -- nothing exotic, what any caller gets
    // by not overriding `GcOptions`.
    const stats = try store.gc(gpa, &.{}, .{});
    try t.expectEqual(@as(u64, 0), stats.temps_removed);
    try std.Io.Dir.cwd().access(io, fx.live.tmp, .{}); // still there: the safe default protected it
    try std.Io.Dir.cwd().access(io, fx.fresh.tmp, .{}); // and the untouched control too
}

test "F_Q8: an explicit shorter stale_after_ns (the switch) still reaps the same 11-minute-silent temp" {
    // The safe default is not a removal of capability: a caller that knows
    // its own ingest workload finishes fast and wants the old tight reclaim
    // dials `stale_after_ns` down explicitly -- exactly the value this
    // module used to default to.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tbuf: [768]u8 = undefined;
    var tbuf2: [768]u8 = undefined;
    const fx = try liveTempAged(store, io, 11 * std.time.ns_per_min, &tbuf, &tbuf2);

    const stats = try store.gc(gpa, &.{}, .{ .stale_after_ns = 10 * std.time.ns_per_min });
    try t.expectEqual(@as(u64, 1), stats.temps_removed);
    try t.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, fx.live.tmp, .{}));
    try std.Io.Dir.cwd().access(io, fx.fresh.tmp, .{}); // negative control: untouched, still fresh
}

test "F_Q8: gc's new default still reclaims debris that is actually abandoned" {
    // The safe default must not turn `gc` into a permanent no-op: crash
    // debris genuinely older than the new 24h threshold is still reaped.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tbuf: [768]u8 = undefined;
    var tbuf2: [768]u8 = undefined;
    const fx = try liveTempAged(store, io, 25 * std.time.ns_per_hour, &tbuf, &tbuf2);

    const stats = try store.gc(gpa, &.{}, .{});
    try t.expectEqual(@as(u64, 1), stats.temps_removed);
    try t.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, fx.live.tmp, .{}));
    try std.Io.Dir.cwd().access(io, fx.fresh.tmp, .{});
}

test "F5: an oversized refcount sidecar is never misread as a truncated smaller number" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const io = std.testing.io;
    const gpa = std.testing.allocator;

    // A genuinely-referenced blob: two puts of the same content dedup to
    // one blob at refcount 2.
    const d1 = try store.putBytes("shared content, referenced twice");
    _ = try store.putBytes("shared content, referenced twice");
    try t.expectEqual(@as(u64, 2), try store.casRefRead(&d1.hex, 0));

    // Corrupt the sidecar on disk: far more bytes than any legitimate
    // `casRefWrite` output, with the real digit trailing after a run of
    // zeros. A reader with too small a buffer sees only the truncated
    // all-zero PREFIX and, without this fix, would misparse it as the
    // valid (but wrong) refcount 0.
    var pbuf: [768]u8 = undefined;
    const rc_path = try store.casRefPath(&pbuf, &d1.hex);
    const oversized = (strRepeat("0", 40)) ++ "2";
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = rc_path, .data = oversized });

    // casRefRead says so rather than returning a truncated-prefix guess.
    try t.expectError(error.CorruptSidecar, store.casRefRead(&d1.hex, 99));

    // gcWalk reads the same sidecar via readRcInDir: it must land on
    // "untracked/keep" (null), never on a truncated "0" that would make a
    // still-referenced blob look collectible.
    const stats = try store.gc(gpa, &.{}, .{});
    try t.expectEqual(@as(u64, 0), stats.blobs_removed);
    try t.expect(store.has(d1));
}

test "refcount: survives repeated puts of the same content, only collectible at zero" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;

    const data = "deduped content, three live references";
    const d1 = try store.putBytes(data); // refcount 1
    const d2 = try store.putBytes(data); // dedup hit ⇒ refcount 2
    const d3 = try store.putBytes(data); // dedup hit ⇒ refcount 3
    try t.expectEqualStrings(d1.slice(), d2.slice());
    try t.expectEqualStrings(d1.slice(), d3.slice());

    // drop two of the three references; one remains ⇒ gc must NOT collect it.
    try t.expect(try store.delete(d1));
    try t.expect(try store.delete(d2));
    var stats = try store.gc(gpa, &.{}, .{});
    try t.expectEqual(@as(u64, 0), stats.blobs_removed);
    try t.expect(store.has(d3));

    // drop the last reference ⇒ now collectible.
    try t.expect(try store.delete(d3));
    stats = try store.gc(gpa, &.{}, .{});
    try t.expectEqual(@as(u64, 1), stats.blobs_removed);
    try t.expect(!store.has(d1));

    // deleting an absent digest is a no-op false, not an error.
    try t.expect(!try store.delete(d1));
}

test "configurable fan-out: round-trips at fanout=1 (default), 2, and 3" {
    const gpa = std.testing.allocator;
    inline for (.{ 1, 2, 3 }) |fanout| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var base_buf: [256]u8 = undefined;
        const base = try std.mem.print(&base_buf, ".zig-cache/tmp/{s}/store", .{&tmp.sub_path});
        const store = try Store.initOptions(std.testing.io, base, .{ .fanout = fanout });
        try t.expectEqual(@as(u8, fanout), store.fanout);

        const payload = "fan-out round-trip payload";
        const d = try store.putBytes(payload);

        // the blob physically lives `fanout` directories deep.
        var pbuf: [768]u8 = undefined;
        const path = try store.casPath(&pbuf, &d.hex);
        var want_buf: [768]u8 = undefined;
        var w: usize = (try std.mem.print(&want_buf, "{s}/cas", .{base})).len;
        var i: u8 = 0;
        while (i < fanout) : (i += 1) {
            w += (try std.mem.print(want_buf[w..], "/{s}", .{d.hex[2 * i .. 2 * i + 2]})).len;
        }
        w += (try std.mem.print(want_buf[w..], "/{s}", .{&d.hex})).len;
        try t.expectEqualStrings(want_buf[0..w], path);

        // and reads back byte-identical regardless of nesting depth.
        try t.expect(store.has(d));
        var f = (try store.open(d)).?;
        const io = std.testing.io;
        var rbuf: [64]u8 = undefined;
        var fr = std.Io.File.Reader.initStreaming(f, io, &rbuf);
        const got = try fr.interface.allocRemaining(gpa, .unlimited);
        f.close(io);
        defer gpa.free(got);
        try t.expectEqualStrings(payload, got);
    }
}

test "Store.init still opens a store written at the default (fanout=1) layout" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const base = try std.mem.print(&base_buf, ".zig-cache/tmp/{s}/store", .{&tmp.sub_path});

    // a store created the plain way (no Options) ...
    const store = try Store.init(std.testing.io, base);
    const d = try store.putBytes("back-compat payload");

    // ... reopens fine via init() and finds the same blob at cas/<hh>/<hex>,
    // proving the default fan-out is unchanged.
    const reopened = try Store.init(std.testing.io, base);
    try t.expectEqual(@as(u8, 1), reopened.fanout);
    try t.expect(reopened.has(d));
    var buf: [768]u8 = undefined;
    const path = try reopened.casPath(&buf, &d.hex);
    try t.expect(std.mem.find(u8, path, d.hex[0..2]) != null);
}

test "cross-process ingest lock: repeated put/delete/gc from one writer never deadlocks" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;

    // Each of put/delete/gc independently acquires-and-releases the ingest
    // lock; a single writer doing this in a tight sequence (including two
    // back-to-back lock acquisitions inside one gc call, and a gc that finds
    // nothing to do) must never hang. If the lock leaked instead of being
    // released, the second `putBytes` below would block forever and the test
    // would time out.
    var i: usize = 0;
    while (i < 5) : (i += 1) {
        const d = try store.putBytes("lock round-trip payload");
        try t.expect(try store.delete(d));
        _ = try store.gc(gpa, &.{}, .{});
    }
    // a second handle re-opened over the same base must also be able to
    // acquire the (now-existing) lock file without issue.
    const store2 = try Store.init(std.testing.io, store.base);
    const d2 = try store2.putBytes("second handle, same base");
    try t.expect(store2.has(d2));
}

test "Options.refcount = false: casCommit is rename-only — one file, no sidecar, still readable" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const base = try std.mem.print(&base_buf, ".zig-cache/tmp/{s}/store", .{&tmp.sub_path});
    const store = try Store.initOptions(std.testing.io, base, .{ .refcount = false });
    const io = std.testing.io;
    const gpa = std.testing.allocator;

    const d = try store.putBytes("no bookkeeping wanted here");

    // exactly ONE file in the fan-out dir: the blob itself, no `<hex>.rc`.
    var fbuf: [300]u8 = undefined;
    const fan = try std.mem.print(&fbuf, "{s}/cas/{s}", .{ store.base, d.hex[0..2] });
    var dir = try std.Io.Dir.cwd().openDir(io, fan, .{ .iterate = true });
    defer dir.close(io);
    var names: std.ArrayList([]const u8) = .empty;
    defer {
        for (names.items) |n| gpa.free(n);
        names.deinit(gpa);
    }
    var it = dir.iterate();
    while (try it.next(io)) |e| {
        if (e.kind != .file) continue;
        try names.append(gpa, try gpa.dupe(u8, e.name));
    }
    try t.expectEqual(@as(usize, 1), names.items.len);
    try t.expectEqualStrings(&d.hex, names.items[0]);

    // still readable via the normal read path, byte-identical.
    try t.expect(store.has(d));
    var f = (try store.open(d)).?;
    var rbuf: [64]u8 = undefined;
    var fr = std.Io.File.Reader.initStreaming(f, io, &rbuf);
    const got = try fr.interface.allocRemaining(gpa, .unlimited);
    f.close(io);
    defer gpa.free(got);
    try t.expectEqualStrings("no bookkeeping wanted here", got);
    try t.expect(try store.verify(d));
}

test "Options default (no Options passed): casCommit still writes a sidecar — regression guard" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf); // Store.init: no Options at all
    const io = std.testing.io;

    const d = try store.putBytes("historical behaviour must not change");

    var fbuf: [300]u8 = undefined;
    const fan = try std.mem.print(&fbuf, "{s}/cas/{s}", .{ store.base, d.hex[0..2] });
    var dir = try std.Io.Dir.cwd().openDir(io, fan, .{ .iterate = true });
    defer dir.close(io);
    var blob_count: usize = 0;
    var rc_count: usize = 0;
    var it = dir.iterate();
    while (try it.next(io)) |e| {
        if (e.kind != .file) continue;
        if (std.mem.endsWith(u8, e.name, ".rc")) rc_count += 1 else blob_count += 1;
    }
    try t.expectEqual(@as(usize, 1), blob_count);
    try t.expectEqual(@as(usize, 1), rc_count);
    try t.expectEqual(@as(u64, 1), try store.casRefRead(&d.hex, 0));
}

test "Options.refcount = false: gc's CAS sweep is a documented no-op; casDelete refuses" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const base = try std.mem.print(&base_buf, ".zig-cache/tmp/{s}/store", .{&tmp.sub_path});
    const store = try Store.initOptions(std.testing.io, base, .{ .refcount = false });
    const gpa = std.testing.allocator;

    const d = try store.putBytes("never deleted, never gc'd by design");
    try t.expect(store.has(d));

    // gc must not collect it (no sidecar ⇒ always-referenced) and must
    // truthfully report zero collected, not silently skip and stay quiet
    // about what it did.
    const stats = try store.gc(gpa, &.{}, .{});
    try t.expectEqual(@as(u64, 0), stats.blobs_removed);
    try t.expectEqual(@as(u64, 0), stats.bytes_reclaimed);
    try t.expect(store.has(d)); // still there

    // casDelete/delete refuse loudly instead of fabricating a sidecar.
    try t.expectError(error.RefcountDisabled, store.delete(d));
    try t.expect(store.has(d)); // untouched by the refused call
}

test "hasAnyRcSidecar: false on a fresh store, TRUE under ordinary refcount=true use (A1 F4: not actually orphan-specific)" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);

    // no cas/ directory at all yet.
    try t.expect(!(try store.hasAnyRcSidecar()));
    try t.expect(!(try store.hasOrphanedRcSidecars())); // old name, same answer

    // A live, referenced blob is not "orphaned" in any everyday sense, and
    // this must still report true for it — hasAnyRcSidecar only answers
    // "is there a .rc file on disk", which is expected and fine under
    // normal refcount = true use. (The old name `hasOrphanedRcSidecars`
    // used to make that sound like a bug; it never was one — see F4's
    // dispositions.)
    _ = try store.putBytes("normal refcounted blob");
    try t.expect(try store.hasAnyRcSidecar());
    try t.expect(try store.hasOrphanedRcSidecars()); // old name still an alias
}

test "hasOrphanedRcSidecars: catches the Options.refcount toggle footgun documented on the option" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const base = try std.mem.print(&base_buf, ".zig-cache/tmp/{s}/store", .{&tmp.sub_path});

    // Phase 1: a store run with refcount = true (the default), then a blob
    // deleted down to a zero-refcount .rc sidecar that gc has not yet swept.
    const d = blk: {
        const store1 = try Store.initOptions(std.testing.io, base, .{});
        const d1 = try store1.putBytes("blob whose refcount will hit zero");
        try t.expect(try store1.delete(d1)); // 1 -> 0, sidecar stays, unswept
        break :blk d1;
    };

    // Phase 2: the SAME base path reopened with refcount = false — the
    // documented footgun. The pre-existing zero sidecar is now permanently
    // invisible to gc's CAS sweep, but hasOrphanedRcSidecars still finds it.
    const store2 = try Store.initOptions(std.testing.io, base, .{ .refcount = false });
    try t.expect(try store2.hasOrphanedRcSidecars());

    const stats = try store2.gc(std.testing.allocator, &.{}, .{});
    try t.expectEqual(@as(u64, 0), stats.blobs_removed); // true no-op, sidecar untouched
    try t.expect(store2.has(d)); // blob (and its stale sidecar) still on disk
}

test "lazy layer creation: a store that never touches a layer never creates its directory" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const base = try std.mem.print(&base_buf, ".zig-cache/tmp/{s}/store", .{&tmp.sub_path});
    const io = std.testing.io;

    // right after Store.init: base exists, but none of the four layer
    // subdirectories do — nothing has been written yet.
    const store = try Store.init(io, base);
    var pbuf: [512]u8 = undefined;
    inline for (.{ "cas", "raw", "named", "tmp" }) |layer| {
        const p = try std.mem.print(&pbuf, "{s}/{s}", .{ base, layer });
        try t.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, p, .{}));
    }

    // touch only the raw layer (createTemp/commit) — this also proves the
    // parent `<base>/raw` gets created lazily, not just the `<ns>` subdir.
    var tbuf: [768]u8 = undefined;
    const w = try store.createTemp("dev1", "backup.bin", &tbuf);
    w.file.close(io);
    try store.commit("dev1", "backup.bin", w.tmp);

    // `raw/` now exists ...
    const raw_p = try std.mem.print(&pbuf, "{s}/raw", .{base});
    try std.Io.Dir.cwd().access(io, raw_p, .{});
    // ... but `cas/`, `named/` and `tmp/` still do not: nothing touched them.
    inline for (.{ "cas", "named", "tmp" }) |layer| {
        const p = try std.mem.print(&pbuf, "{s}/{s}", .{ base, layer });
        try t.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, p, .{}));
    }

    // and the raw blob itself is genuinely there and readable.
    var f = (try store.openBlob("dev1", "backup.bin")).?;
    f.close(io);
}

test "scratchCreate: returns a Scratch, not a Temp — write, read back via .path, discard" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const io = std.testing.io;

    var pbuf: [768]u8 = undefined;
    const s: Scratch = try store.scratchCreate("reassembly-1", &pbuf);

    // write into `.file`, then read the same bytes back through `.path`
    // directly — a scratch file is used in place, never renamed elsewhere.
    {
        var wbuf: [64]u8 = undefined;
        var fw = s.file.writer(io, &wbuf);
        try fw.interface.writeAll("reassembled artifact");
        try fw.interface.flush();
        s.file.close(io);
    }
    var rbuf: [64]u8 = undefined;
    const got = try std.Io.Dir.cwd().readFile(io, s.path, &rbuf);
    try t.expectEqualStrings("reassembled artifact", got);

    // `discardTemp` cleans up a `Scratch` too — it only ever unlinks a path.
    store.discardTemp(s.path);
    try t.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, s.path, .{}));
}

// ── audit: the guards nothing was holding ────────────────────────

test "SECURITY: a sidecar-less blob keeps every reference when a second referrer puts it" {
    // The whole store agreed a blob with no `.rc` sidecar carries one implicit
    // reference — `casDelete` read it that way, `gc` read it that way, and
    // three doc comments said so. `casCommit`'s dedup branch read it as ZERO.
    // So the second referrer's `put` wrote `1` for two live references, the
    // first referrer's `delete` took it to `0`, and `gc` unlinked the blob
    // under the second. No crash required: this is any blob written before
    // refcounting existed, or any store reopened after a `refcount = false`
    // phase.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const gpa = std.testing.allocator;

    // Phase 1: a store that writes no sidecars — exactly a pre-refcount store.
    const base = try std.mem.print(&base_buf, ".zig-cache/tmp/{s}/store", .{&tmp.sub_path});
    const legacy = try Store.initOptions(std.testing.io, base, .{ .refcount = false });
    const d = try legacy.putBytes("content two manifests both reference");
    try t.expect(legacy.has(d));

    // Phase 2: reopened WITH refcounting, as the option's docs invite. A
    // second referrer puts the same content (a dedup hit).
    const store = try Store.init(std.testing.io, base);
    _ = try store.putBytes("content two manifests both reference");

    // The first referrer drops its reference. One of two must survive.
    try t.expect(try store.delete(d));

    var stats = try store.gc(gpa, &.{}, .{});
    try t.expectEqual(@as(u64, 0), stats.blobs_removed);
    try t.expect(store.has(d));

    // And the second referrer dropping its own reference DOES make it
    // collectible — the fix must not simply make blobs immortal.
    try t.expect(try store.delete(d));
    stats = try store.gc(gpa, &.{}, .{});
    try t.expectEqual(@as(u64, 1), stats.blobs_removed);
    try t.expect(!store.has(d));
}

test "SECURITY: a saturated refcount never wraps back to collectible" {
    // The sidecar is a plain file. At `maxInt(u64)`, `+ 1` wrapped to zero in
    // ReleaseFast — where the overflow check is gone — and the next `gc`
    // reclaimed a blob whose count had just been at its maximum.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;

    const d = try store.putBytes("a blob whose bookkeeping was tampered with");
    try store.casRefWrite(&d.hex, std.math.maxInt(u64));
    _ = try store.putBytes("a blob whose bookkeeping was tampered with");

    try t.expectEqual(std.math.maxInt(u64), try store.casRefRead(&d.hex, 0));
    const stats = try store.gc(gpa, &.{}, .{});
    try t.expectEqual(@as(u64, 0), stats.blobs_removed);
    try t.expect(store.has(d));
}

test "SECURITY: gc never collects a blob with no sidecar (the always-referenced rule)" {
    // Stated in the module doc, in `gc`'s doc and in `Options.refcount`'s doc
    // — and pinned by nothing. Flipping `orelse continue` to `orelse 0` in
    // `gcWalk` turned the store's flagship fail-safe fully fail-open with the
    // suite still green in both optimisation modes.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;

    const d = try store.putBytes("a blob whose sidecar does not exist");
    // Remove the sidecar, leaving the blob: the pre-refcount on-disk shape.
    var pbuf: [800]u8 = undefined;
    const rc_path = try store.casRefPath(&pbuf, &d.hex);
    try std.Io.Dir.cwd().deleteFile(store.io, rc_path);

    const stats = try store.gc(gpa, &.{}, .{});
    try t.expectEqual(@as(u64, 0), stats.blobs_removed);
    try t.expect(store.has(d));
}

test "refcount floor: deleting past zero stays at zero, never wraps" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;

    const d = try store.putBytes("deleted more times than it was put");
    try t.expect(try store.delete(d)); // 1 -> 0
    try t.expect(try store.delete(d)); // 0 -> 0, must not wrap to maxInt
    try t.expectEqual(@as(u64, 0), try store.casRefRead(&d.hex, 7));

    // A wrapped count would read as maxInt and make the blob immortal.
    const stats = try store.gc(gpa, &.{}, .{});
    try t.expectEqual(@as(u64, 1), stats.blobs_removed);
}

test "refcount: a delete on a sidecar-less blob consumes its one implicit reference" {
    // The other half of the implicit-reference rule, and equally unpinned:
    // `casDelete`'s default of 1 is what lets a legacy blob ever be reclaimed.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;

    const d = try store.putBytes("legacy blob, single owner");
    var pbuf: [800]u8 = undefined;
    const rc_path = try store.casRefPath(&pbuf, &d.hex);
    try std.Io.Dir.cwd().deleteFile(store.io, rc_path);

    try t.expect(try store.delete(d)); // implicit 1 -> 0
    try t.expectEqual(@as(u64, 0), try store.casRefRead(&d.hex, 9));
    const stats = try store.gc(gpa, &.{}, .{});
    try t.expectEqual(@as(u64, 1), stats.blobs_removed);
}

test "SECURITY: every raw-hex CAS entry point rejects a hex that is not one" {
    // `casPath`/`casHas`/`casOpen`/`casCommit`/`casDelete` are public and take
    // `hex` verbatim; the docs claimed "CAS hex keys are generated internally
    // and always safe". `casDelete("../victim")` wrote `victim.rc` OUTSIDE the
    // store. The fan-out slicing is what turns a leading `..` into a real
    // directory climb.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);

    var pbuf: [800]u8 = undefined;
    for ([_][]const u8{ "../victim", "..", "", "abc", "/etc/passwd", strRepeat("AB", 32) }) |bad| {
        try t.expectError(error.InvalidName, store.casPath(&pbuf, bad));
        try t.expect(!store.casHas(bad));
        try t.expectError(error.InvalidName, store.casDelete(bad));
        try t.expectError(error.InvalidName, store.casOpen(bad));
    }
    // A short hex used to index off the end of the slice: a Debug panic, and
    // in ReleaseFast adjacent stack bytes read into a directory name.
    try t.expectError(error.InvalidName, store.casPath(&pbuf, "ab"));
}

test "SECURITY: scratchCreate validates its name, and refuses the ingest lock's" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);

    var pbuf: [800]u8 = undefined;
    // Traversal: this wrote a file two levels above the store root.
    try t.expectError(error.InvalidName, store.scratchCreate("../../escaped", &pbuf));
    try t.expectError(error.InvalidName, store.scratchCreate("a/b", &pbuf));
    try t.expectError(error.InvalidName, store.scratchCreate("", &pbuf));
    // The ingest lock is identified by path. Handing a caller a writable
    // handle on it — and `discardTemp` unlinks whatever path it is given — is
    // how the lock file gets replaced under a live holder.
    try t.expectError(error.InvalidName, store.scratchCreate(ingest_lock_name, &pbuf));
    // An ordinary name still works.
    var ok = try store.scratchCreate("work-1", &pbuf);
    ok.file.close(store.io);
    store.discardTemp(ok.path);
}

test "Options.fanout bounds are enforced, not merely documented" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const base = try std.mem.print(&base_buf, ".zig-cache/tmp/{s}/store", .{&tmp.sub_path});

    try t.expectError(error.InvalidFanout, Store.initOptions(std.testing.io, base, .{ .fanout = 0 }));
    // 33 levels would slice `hex[64..66]` out of a 64-character digest.
    try t.expectError(error.InvalidFanout, Store.initOptions(std.testing.io, base, .{ .fanout = 33 }));
    _ = try Store.initOptions(std.testing.io, base, .{ .fanout = 32 });
}

test "casRefWrite leaves no temp behind, and a stale one is never taken for a blob" {
    // The sidecar write is now temp+rename. Two properties follow: a
    // successful write leaves nothing extra on disk, and a temp left by a
    // crash is invisible to `gc` (the leading dot puts it under the
    // hidden-file skip) rather than being swept as if it were a blob.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;

    const d = try store.putBytes("a blob with a refcount");
    var dbuf: [800]u8 = undefined;
    const dir_path = try store.casDir(&dbuf, &d.hex);
    var tbuf: [900]u8 = undefined;
    const stale = try std.mem.print(&tbuf, "{s}/.{s}.rc.tmp", .{ dir_path, d.hex });

    // Nothing left over from the write that just happened.
    try t.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(store.io, stale, .{}));

    // Simulate a crash between write and rename, then check gc's verdict.
    try std.Io.Dir.cwd().writeFile(store.io, .{ .sub_path = stale, .data = "999" });
    const stats = try store.gc(gpa, &.{}, .{});
    try t.expectEqual(@as(u64, 0), stats.blobs_removed);
    try t.expect(store.has(d));
    try t.expectEqual(@as(u64, 1), try store.casRefRead(&d.hex, 0));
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

test {
    _ = @import("sweep_test.zig");
    _ = @import("crash_test.zig");
}

test "oldEnough: the wide signed comparison is exact at the boundary and beyond u64 (sweep audit GW-B1)" {
    try std.testing.expect(oldEnough(100, 100));
    try std.testing.expect(!oldEnough(99, 100));
    try std.testing.expect(!oldEnough(-1, 1));
    try std.testing.expect(!oldEnough(0, 1));
    try std.testing.expect(oldEnough(std.math.maxInt(u64), std.math.maxInt(u64)));
    try std.testing.expect(!oldEnough(std.math.maxInt(u64) - 1, std.math.maxInt(u64)));
    // an age past u64 nanoseconds (an mtime far in the past) is old, never a cast panic
    try std.testing.expect(oldEnough(@as(i96, 1) << 70, std.math.maxInt(u64)));
    try std.testing.expect(oldEnough(@as(i96, 1) << 64, 1));
}

// ── whole-module mutation audit: tests for the mutants that survived ──

fn openFdCount() !usize {
    var dir = try std.Io.Dir.openDirAbsolute(t.io, "/proc/self/fd", .{ .iterate = true });
    defer dir.close(t.io);
    var n: usize = 0;
    var it = dir.iterate();
    while (try it.next(t.io)) |_| n += 1;
    return n;
}

fn entryCount(path: []const u8) !usize {
    var dir = try std.Io.Dir.cwd().openDir(t.io, path, .{ .iterate = true });
    defer dir.close(t.io);
    var n: usize = 0;
    var it = dir.iterate();
    while (try it.next(t.io)) |_| n += 1;
    return n;
}

fn putTestFile(path: []const u8, data: []const u8) !void {
    try std.Io.Dir.cwd().writeFile(t.io, .{ .sub_path = path, .data = data });
}

test "hex validation: the characters just outside [0-9a-f] and lengths 63/65 are refused, the edge characters accepted" {
    const ok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    var pb: [768]u8 = undefined;
    for ("/:`g@GF") |bad| {
        for ([_]usize{ 0, 31, 63 }) |pos| {
            var h: [64]u8 = ok.*;
            h[pos] = bad;
            try t.expectError(error.InvalidName, Digest.fromHex(&h));
            try t.expectError(error.InvalidName, store.casPath(&pb, &h));
        }
    }
    for ("09af") |good| {
        for ([_]usize{ 0, 63 }) |pos| {
            var h: [64]u8 = ok.*;
            h[pos] = good;
            _ = try Digest.fromHex(&h);
            _ = try store.casPath(&pb, &h);
        }
    }
    var long: [65]u8 = undefined;
    @memcpy(long[0..64], ok);
    long[64] = '0';
    try t.expectError(error.InvalidName, Digest.fromHex(ok[0..63]));
    try t.expectError(error.InvalidName, store.casPath(&pb, ok[0..63]));
    try t.expectError(error.InvalidName, store.casPath(&pb, &long));
}

test "segmentSafe and uniqSafe: the length limits are exact" {
    const a128 = strRepeat("a", 128);
    const a129 = strRepeat("a", 129);
    try t.expect(segmentSafe(a128));
    try t.expect(!segmentSafe(a129));
    // temp name: ".ingest-" + uniq + ".part" must fit NAME_MAX (255)
    const ulen_ok = strRepeat("u", 242);
    const ulen_bad = strRepeat("u", 243);
    try t.expect(uniqSafe(ulen_ok));
    try t.expect(!uniqSafe(ulen_bad));
    try t.expect(!uniqSafe(""));
    try t.expect(!uniqSafe(".x"));
    try t.expect(!uniqSafe("a/b"));
    try t.expect(!uniqSafe("a\x00b"));
    try t.expect(uniqSafe("a.b-c"));
}

test "oldEnough: a negative age is never old, an age of zero is old for a zero threshold" {
    try t.expect(!oldEnough(-1, 0));
    try t.expect(oldEnough(0, 0));
}

test "sidecar text: whitespace trimmed, 31 digits parse, garbage is CorruptSidecar and kept by gc; a trimmed zero is collectible" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    const body = "sidecar text blob";
    const d = try store.putBytes(body);
    var pb: [800]u8 = undefined;
    const rc = try store.casRefPath(&pb, &d.hex);
    try putTestFile(rc, " 7\r\n");
    try t.expectEqual(@as(?u64, 7), try store.refcountOf(d));
    try putTestFile(rc, strRepeat("0", 30) ++ "5");
    try t.expectEqual(@as(?u64, 5), try store.refcountOf(d));
    try putTestFile(rc, "abc");
    try t.expectError(error.CorruptSidecar, store.refcountOf(d));
    try t.expectError(error.CorruptSidecar, store.casRefRead(&d.hex, 1));
    var stats = try store.gc(t.allocator, &.{}, .{});
    try t.expectEqual(@as(u64, 0), stats.blobs_removed);
    try t.expect(store.has(d));
    try putTestFile(rc, "0\n");
    stats = try store.gc(t.allocator, &.{}, .{});
    try t.expectEqual(@as(u64, 1), stats.blobs_removed);
    try t.expectEqual(@as(u64, body.len), stats.bytes_reclaimed);
    try t.expect(!store.has(d));
    try t.expectEqual(@as(?std.Io.File.Kind, null), try kindOf(t.io, rc)); // the sidecar went with the blob
}

test "casCommit: true for a new blob, false for a dedup; refcountOf: null when absent, 1 without a sidecar" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    const data = "casCommit return values";
    const hex = hashdigest.sha256HexBuf(data);
    const d: Digest = .{ .hex = hex };
    try t.expectEqual(@as(?u64, null), try store.refcountOf(d));
    var tb: [768]u8 = undefined;
    const tf = try store.casCreateTemp("a", &tb);
    try tf.file.writeStreamingAll(t.io, data);
    tf.file.close(t.io);
    try t.expect(try store.casCommit(&hex, tf.tmp));
    var tb2: [768]u8 = undefined;
    const tf2 = try store.casCreateTemp("b", &tb2);
    try tf2.file.writeStreamingAll(t.io, data);
    tf2.file.close(t.io);
    try t.expect(!(try store.casCommit(&hex, tf2.tmp)));
    try t.expectEqual(@as(?u64, 2), try store.refcountOf(d));
    var pb: [800]u8 = undefined;
    try std.Io.Dir.cwd().deleteFile(t.io, try store.casRefPath(&pb, &hex));
    try t.expectEqual(@as(?u64, 1), try store.refcountOf(d));
    // a delete on the sidecar-less blob leaves it at zero, and a dedup put on it counts two
    try t.expect(try store.delete(d));
    try t.expectEqual(@as(?u64, 0), try store.refcountOf(d));
}

test "Options.refcount = false: a dedup put and a second put write no sidecar" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const base = try std.mem.print(&bb, ".zig-cache/tmp/{s}/store", .{&tmp.sub_path});
    const store = try Store.initOptions(t.io, base, .{ .refcount = false });
    const d = try store.putBytes("no bookkeeping");
    _ = try store.putBytes("no bookkeeping");
    var pb: [800]u8 = undefined;
    try t.expectEqual(@as(?std.Io.File.Kind, null), try kindOf(t.io, try store.casRefPath(&pb, &d.hex)));
    try t.expect(!(try store.hasAnyRcSidecar())); // the blob itself is not a sidecar
    const stats = try store.gc(t.allocator, &.{}, .{});
    try t.expectEqual(@as(u64, 0), stats.blobs_removed);
}

test "putLimited: the limit is on the total, exclusive of nothing (exact fits, one less does not), across chunks" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    const gpa = std.testing.allocator;
    const data = try gpa.alloc(u8, 40_000); // two reads: 32768 + 7232
    defer gpa.free(data);
    for (data, 0..) |*b, i| b.* = @truncate(i *% 31);
    var r1: std.Io.Reader = .fixed(data);
    _ = try store.putLimited(&r1, 40_000);
    var r2: std.Io.Reader = .fixed(data);
    try t.expectError(error.StreamTooLong, store.putLimited(&r2, 39_999));
    var r3: std.Io.Reader = .fixed(data);
    try t.expectError(error.StreamTooLong, store.putLimited(&r3, 33_000));
}

test "no file descriptor is left open by put, a refused put, putNamed, names or a locked section" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    // warm up: lazily created directories and the lock file
    _ = try store.putBytes("warm");
    try store.putNamed("ns", "warm", "w");
    const before = try openFdCount();
    _ = try store.putBytes("one more blob");
    try t.expectEqual(before, try openFdCount());
    var r: std.Io.Reader = .fixed("0123456789");
    try t.expectError(error.StreamTooLong, store.putLimited(&r, 3));
    try t.expectEqual(before, try openFdCount());
    try store.putNamed("ns", "k", "v");
    try t.expectEqual(before, try openFdCount());
    var it = try store.names(.named, "ns");
    while (try it.next()) |_| {}
    it.deinit();
    try t.expectEqual(before, try openFdCount());
    _ = try store.gc(t.allocator, &.{}, .{});
    try t.expectEqual(before, try openFdCount());
}

test "list, listNamed and names skip directories and hidden files, report sizes, and keep the two layers apart" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var tb: [768]u8 = undefined;
    for ([_][]const u8{ "rk1", "rk2", "rk3" }) |k| {
        const tf = try store.createTemp("ns", k, &tb);
        try tf.file.writeStreamingAll(t.io, "four");
        tf.file.close(t.io);
        try store.commit("ns", k, tf.tmp);
    }
    try store.putNamed("ns", "nk", "ab");
    var pb: [800]u8 = undefined;
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(t.io, try std.mem.print(&pb, "{s}/raw/ns/subdir", .{store.base}));
    try putTestFile(try std.mem.print(&pb, "{s}/raw/ns/.hidden", .{store.base}), "h");
    try cwd.createDirPath(t.io, try std.mem.print(&pb, "{s}/named/ns/subdir", .{store.base}));
    try putTestFile(try std.mem.print(&pb, "{s}/named/ns/.hidden", .{store.base}), "h");

    const raw = try store.list(arena, "ns");
    try t.expectEqual(@as(usize, 3), raw.len);
    for (raw) |e| try t.expectEqual(@as(u64, 4), e.bytes);
    const named = try store.listNamed(arena, "ns");
    try t.expectEqual(@as(usize, 1), named.len);
    try t.expectEqualStrings("nk", named[0]);

    var it = try store.names(.raw, "ns");
    var n: usize = 0;
    while (try it.next()) |e| {
        try t.expect(std.mem.startsWith(u8, e.key, "rk"));
        try t.expectEqual(@as(u64, 4), e.bytes);
        n += 1;
    }
    it.deinit();
    try t.expectEqual(@as(usize, 3), n);
    var it2 = try store.names(.named, "ns");
    const only = (try it2.next()).?;
    try t.expectEqualStrings("nk", only.key);
    try t.expectEqual(@as(u64, 2), only.bytes);
    try t.expect((try it2.next()) == null);
    it2.deinit();
    try t.expectError(error.InvalidName, store.list(arena, "../x"));
    try t.expectError(error.InvalidName, store.listNamed(arena, "../x"));
}

test "raw and named entry points validate both ns and key" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    var pb: [768]u8 = undefined;
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    for ([_][2][]const u8{ .{ "../x", "k" }, .{ "ns", "../x" }, .{ "ns", ".k" }, .{ ".ns", "k" } }) |c| {
        try t.expectError(error.InvalidName, store.blobPath(&pb, c[0], c[1]));
        try t.expectError(error.InvalidName, store.createTemp(c[0], c[1], &pb));
        try t.expectError(error.InvalidName, store.putNamed(c[0], c[1], "x"));
        try t.expectError(error.InvalidName, store.readNamed(arena_state.allocator(), c[0], c[1]));
    }
}

test "scratchCreate truncates an existing scratch file and refuses the lock's name" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    var pb: [768]u8 = undefined;
    const s1 = try store.scratchCreate("scr", &pb);
    try s1.file.writeStreamingAll(t.io, "long long long content");
    s1.file.close(t.io);
    var pb2: [768]u8 = undefined;
    const s2 = try store.scratchCreate("scr", &pb2);
    s2.file.close(t.io);
    const st = try std.Io.Dir.cwd().statFile(t.io, s2.path, .{});
    try t.expectEqual(@as(u64, 0), st.size);
    store.discardTemp(s2.path);
    try t.expectEqual(@as(?std.Io.File.Kind, null), try kindOf(t.io, s2.path));
    try t.expectError(error.InvalidName, store.scratchCreate(ingest_lock_name, &pb));
    try t.expectError(error.InvalidName, store.scratchCreate("../x", &pb));
}

fn lockThread(store: Store, got: *std.atomic.Value(u32)) void {
    const f = store.lockIngest() catch return;
    got.store(1, .release);
    store.unlockIngest(f);
}

test "ingest lock: a second locker waits until the first lets go" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    const f = try store.lockIngest();
    var got = std.atomic.Value(u32).init(0);
    const th = try std.Thread.spawn(.{}, lockThread, .{ store, &got });
    try t.io.sleep(.fromMilliseconds(150), .awake);
    const early = got.load(.acquire);
    store.unlockIngest(f);
    th.join();
    try t.expectEqual(@as(u32, 0), early);
    try t.expectEqual(@as(u32, 1), got.load(.acquire));
}

test "ingest lock: with lock_timeout_ns a locker gives up with IngestLockTimeout; once free it succeeds; 0 still waits" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    var timed = store;
    timed.lock_timeout_ns = 50 * std.time.ns_per_ms;
    const f = try store.lockIngest();
    const t0 = std.Io.Timestamp.now(t.io, .awake);
    try t.expectError(error.IngestLockTimeout, timed.lockIngest());
    try t.expect(t0.durationTo(std.Io.Timestamp.now(t.io, .awake)).nanoseconds >= 50 * std.time.ns_per_ms);
    store.unlockIngest(f);
    const g = try timed.lockIngest();
    timed.unlockIngest(g);
}

test "mutation 2026-11-25: initOptions carries lock_timeout_ns into the store (a store opened with it times out)" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const plain = try testStore(&tmp, &bb);
    try t.expectEqual(@as(u64, 0), plain.lock_timeout_ns);
    const timed = try Store.initOptions(t.io, plain.base, .{ .lock_timeout_ns = 50 * std.time.ns_per_ms });
    try t.expectEqual(@as(u64, 50 * std.time.ns_per_ms), timed.lock_timeout_ns);
    const f = try plain.lockIngest();
    defer plain.unlockIngest(f);
    try t.expectError(error.IngestLockTimeout, timed.lockIngest());
}

test "gc: reaps exactly its own temps, counts each, and leaves strangers, young temps and live files alone" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    const cwd = std.Io.Dir.cwd();
    var pb: [900]u8 = undefined;
    const d = try store.putBytes("gc own temps");
    try store.putNamed("ns", "rec", "x");
    var tb: [768]u8 = undefined;
    const rt = try store.createTemp("rns", "live", &tb);
    rt.file.close(t.io);
    try store.commit("rns", "live", rt.tmp);
    // temps it owns
    try putTestFile(try std.mem.print(&pb, "{s}/named/ns/.k.part", .{store.base}), "x");
    try putTestFile(try std.mem.print(&pb, "{s}/raw/rns/.k.part", .{store.base}), "x");
    try putTestFile(try std.mem.print(&pb, "{s}/cas/.ingest-9-9.part", .{store.base}), "x");
    // names it must not touch
    try putTestFile(try std.mem.print(&pb, "{s}/raw/rns/plain.part", .{store.base}), "x"); // a live key that ends in .part
    try putTestFile(try std.mem.print(&pb, "{s}/raw/rns/.note", .{store.base}), "x"); // hidden, not a .part
    try putTestFile(try std.mem.print(&pb, "{s}/named/ns/plain.part", .{store.base}), "x");
    try putTestFile(try std.mem.print(&pb, "{s}/named/ns/.note", .{store.base}), "x");
    try putTestFile(try std.mem.print(&pb, "{s}/cas/stranger", .{store.base}), "x");
    var dbuf: [800]u8 = undefined;
    const fan = try store.casDir(&dbuf, &d.hex);
    var hb: [900]u8 = undefined;
    const hidden = try std.mem.print(&hb, "{s}/.keepme", .{fan});
    try putTestFile(hidden, "x");
    // a fresh temp survives the default threshold
    const young = try std.mem.print(&pb, "{s}/named/ns/.young.part", .{store.base});
    try putTestFile(young, "x");
    var stats = try store.gc(t.allocator, &.{}, .{});
    try t.expectEqual(@as(u64, 0), stats.temps_removed);
    try t.expect((try kindOf(t.io, young)) != null);
    stats = try store.gc(t.allocator, &.{}, .{ .stale_after_ns = 1 });
    try t.expectEqual(@as(u64, 4), stats.temps_removed); // named .k.part, named .young.part, raw .k.part, cas .ingest
    for ([_][]const u8{ "raw/rns/plain.part", "raw/rns/.note", "named/ns/plain.part", "named/ns/.note", "cas/stranger" }) |rel| {
        try t.expect((try kindOf(t.io, try std.mem.print(&pb, "{s}/{s}", .{ store.base, rel }))) != null);
    }
    try t.expect((try kindOf(t.io, hidden)) != null);
    try t.expect(store.has(d));
    _ = cwd;
}

test "gc: a sidecar temp and an orphan sidecar are reaped and counted; a live sidecar stays; each collected blob adds its size" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    const live = try store.putBytes("live blob");
    var dbuf: [800]u8 = undefined;
    const fan = try store.casDir(&dbuf, &live.hex);
    var pb: [900]u8 = undefined;
    const tmp_rc = try std.mem.print(&pb, "{s}/.{s}.rc.tmp", .{ fan, live.hex });
    try putTestFile(tmp_rc, "1");
    var pb2: [900]u8 = undefined;
    const other = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    const orphan = try std.mem.print(&pb2, "{s}/{s}.rc", .{ fan, other });
    try putTestFile(orphan, "1");
    var stats = try store.gc(t.allocator, &.{}, .{});
    try t.expectEqual(@as(u64, 2), stats.temps_removed);
    try t.expectEqual(@as(?std.Io.File.Kind, null), try kindOf(t.io, tmp_rc));
    try t.expectEqual(@as(?std.Io.File.Kind, null), try kindOf(t.io, orphan));
    try t.expectEqual(@as(?u64, 1), try store.refcountOf(live));
    // two collectible blobs: sizes add up
    const a = try store.putBytes("ten bytes!");
    const b = try store.putBytes("twenty bytes of data");
    _ = try store.delete(a);
    _ = try store.delete(b);
    stats = try store.gc(t.allocator, &.{}, .{});
    try t.expectEqual(@as(u64, 2), stats.blobs_removed);
    try t.expectEqual(@as(u64, 30), stats.bytes_reclaimed);
    try t.expect(store.has(live));
}

test "hasAnyRcSidecar ignores strangers at the top of cas/ and directories named like a sidecar" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const base = try std.mem.print(&bb, ".zig-cache/tmp/{s}/store", .{&tmp.sub_path});
    const store = try Store.initOptions(t.io, base, .{ .refcount = false });
    const d = try store.putBytes("no sidecars here");
    var pb: [900]u8 = undefined;
    try putTestFile(try std.mem.print(&pb, "{s}/cas/stranger", .{base}), "x");
    var dbuf: [800]u8 = undefined;
    const fan = try store.casDir(&dbuf, &d.hex);
    try std.Io.Dir.cwd().createDirPath(t.io, try std.mem.print(&pb, "{s}/looks.rc", .{fan}));
    try t.expect(!(try store.hasAnyRcSidecar()));
    try putTestFile(try std.mem.print(&pb, "{s}/real.rc", .{fan}), "1");
    try t.expect(try store.hasAnyRcSidecar());
}

test "a store whose cas/ is not a directory reads as empty, not as an error" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    var pb: [900]u8 = undefined;
    try putTestFile(try std.mem.print(&pb, "{s}/cas", .{store.base}), "not a directory");
    const d = try Digest.fromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    try t.expect(!store.has(d));
    try t.expect((try store.open(d)) == null);
    try t.expectEqual(@as(?u64, null), try store.refcountOf(d));
    try t.expectError(error.NotFound, store.verify(d));
}

test "putNamed onto a path that is a directory fails and leaves no temp behind" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    var pb: [900]u8 = undefined;
    try store.putNamed("ns", "other", "x");
    try std.Io.Dir.cwd().createDirPath(t.io, try std.mem.print(&pb, "{s}/named/ns/key", .{store.base}));
    const fds = try openFdCount();
    if (store.putNamed("ns", "key", "y")) |_| return error.TestExpectedError else |_| {}
    try t.expectEqual(fds, try openFdCount());
    try t.expectEqual(@as(usize, 2), try entryCount(try std.mem.print(&pb, "{s}/named/ns", .{store.base}))); // "other" and the directory
}

test "a sidecar path that is a directory: the dedup bump fails and leaves no .rc.tmp behind" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    const d = try store.putBytes("sidecar is a directory");
    var rb: [800]u8 = undefined;
    const rc = try store.casRefPath(&rb, &d.hex);
    try std.Io.Dir.cwd().deleteFile(t.io, rc);
    try std.Io.Dir.cwd().createDirPath(t.io, rc);
    var dbuf: [800]u8 = undefined;
    const fan = try store.casDir(&dbuf, &d.hex);
    const before = try entryCount(fan);
    if (store.casRefWrite(&d.hex, 2)) |_| return error.TestExpectedError else |_| {}
    try t.expectEqual(before, try entryCount(fan));
}

test "Digest.fromHex: a 65-character string is refused" {
    var long: [65]u8 = @splat('a');
    try t.expectError(error.InvalidName, Digest.fromHex(&long));
}

test "casCommit creates cas/ and the fan-out directories for a temp that came from elsewhere" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    const data = "committed from a scratch file";
    const hex = hashdigest.sha256HexBuf(data);
    var pb: [768]u8 = undefined;
    const s = try store.scratchCreate("src", &pb);
    try s.file.writeStreamingAll(t.io, data);
    s.file.close(t.io);
    var cb: [768]u8 = undefined;
    try t.expectEqual(@as(?std.Io.File.Kind, null), try kindOf(t.io, try std.mem.print(&cb, "{s}/cas", .{store.base})));
    try t.expect(try store.casCommit(&hex, s.path));
    try t.expect(try store.verify(.{ .hex = hex }));
    var tmp2 = std.testing.tmpDir(.{});
    defer tmp2.cleanup();
    var bb2: [256]u8 = undefined;
    const base2 = try std.mem.print(&bb2, ".zig-cache/tmp/{s}/store", .{&tmp2.sub_path});
    const deep = try Store.initOptions(t.io, base2, .{ .fanout = 3 });
    var pb2: [768]u8 = undefined;
    const s2 = try deep.scratchCreate("src", &pb2);
    try s2.file.writeStreamingAll(t.io, data);
    s2.file.close(t.io);
    try t.expect(try deep.casCommit(&hex, s2.path));
    try t.expect(try deep.verify(.{ .hex = hex }));
}

test "gc keeps a sidecar whose blob name is a dangling symlink (the orphan check does not follow links)" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    const d = try store.putBytes("carrier");
    var dbuf: [800]u8 = undefined;
    const fan = try store.casDir(&dbuf, &d.hex);
    const other = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    var lb: [900]u8 = undefined;
    const link = try std.mem.print(&lb, "{s}/{s}", .{ fan, other });
    std.Io.Dir.cwd().symLink(t.io, "/nonexistent/target", link, .{}) catch return error.SkipZigTest;
    var rb: [900]u8 = undefined;
    const rc = try std.mem.print(&rb, "{s}/{s}.rc", .{ fan, other });
    try putTestFile(rc, "1");
    const stats = try store.gc(t.allocator, &.{}, .{});
    try t.expectEqual(@as(u64, 0), stats.temps_removed);
    try t.expect((try kindOf(t.io, rc)) != null);
}

test "put skips 63 stale temp names and still succeeds, leaving the stale files untouched" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    _ = try store.putBytes("warm up: creates cas/");
    const next = crash_hook.nextCounter();
    const pid: usize = @intCast(linux.getpid());
    var i: usize = 0;
    while (i < 63) : (i += 1) {
        var nb: [400]u8 = undefined;
        try putTestFile(try std.mem.print(&nb, "{s}/cas/.ingest-{d}-{d}.part", .{ store.base, pid, next + i }), "stale");
    }
    const d = try store.putBytes("lands on the 64th draw");
    try t.expect(try store.verify(d));
    i = 0;
    while (i < 63) : (i += 1) {
        var nb: [400]u8 = undefined;
        var vb: [16]u8 = undefined;
        const got = try std.Io.Dir.cwd().readFile(t.io, try std.mem.print(&nb, "{s}/cas/.ingest-{d}-{d}.part", .{ store.base, pid, next + i }), &vb);
        try t.expectEqualStrings("stale", got);
    }
}

test "a dedup put on a corrupt sidecar reports 'not newly stored' and leaves the sidecar as it was" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    const data = "dedup onto a corrupt sidecar";
    const d = try store.putBytes(data);
    var rb: [800]u8 = undefined;
    const rc = try store.casRefPath(&rb, &d.hex);
    try putTestFile(rc, "abc");
    var tb: [768]u8 = undefined;
    const tf = try store.casCreateTemp("dup", &tb);
    try tf.file.writeStreamingAll(t.io, data);
    tf.file.close(t.io);
    try t.expect(!(try store.casCommit(&d.hex, tf.tmp)));
    var vb: [16]u8 = undefined;
    try t.expectEqualStrings("abc", try std.Io.Dir.cwd().readFile(t.io, rc, &vb));
}

test "putNamed's temp is hidden and ends in .part: a crash mid-write leaves nothing listable" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    try store.putNamed("ns", "warm", "w"); // creates named/ and named/ns
    crash_hook.arm(0); // the first crash point: temp written, not yet renamed
    defer crash_hook.arm(null);
    try t.expectError(error.SimulatedCrash, store.putNamed("ns", "crashed", "x"));
    const keys = try store.listNamed(arena_state.allocator(), "ns");
    try t.expectEqual(@as(usize, 1), keys.len);
    try t.expectEqualStrings("warm", keys[0]);
    var pb: [800]u8 = undefined;
    var dir = try std.Io.Dir.cwd().openDir(t.io, try std.mem.print(&pb, "{s}/named/ns", .{store.base}), .{ .iterate = true });
    defer dir.close(t.io);
    var it = dir.iterate();
    var temps: usize = 0;
    while (try it.next(t.io)) |e| {
        if (std.mem.eql(u8, e.name, "warm")) continue;
        try t.expect(e.name[0] == '.' and std.mem.endsWith(u8, e.name, ".part"));
        temps += 1;
    }
    try t.expectEqual(@as(usize, 1), temps);
}

test "a symlink at a blob path is not a blob: not present, not openable, even when it points at a regular file" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    const d = try store.putBytes("link target");
    var other_hex: [64]u8 = d.hex;
    other_hex[63] = if (other_hex[63] == '0') '1' else '0';
    const other: Digest = .{ .hex = other_hex };
    var target: [800]u8 = undefined;
    const tgt = try store.casPath(&target, &d.hex);
    var link: [800]u8 = undefined;
    const lnk = try store.casPath(&link, &other.hex);
    var abs_buf: [1024]u8 = undefined;
    const abs_tgt = try std.mem.print(&abs_buf, "{s}", .{std.fs.path.basename(tgt)}); // relative to the link's directory
    std.Io.Dir.cwd().symLink(t.io, abs_tgt, lnk, .{}) catch return error.SkipZigTest;
    try t.expect(!store.has(other));
    try t.expectError(error.NotRegularFile, store.open(other));
    try t.expectError(error.NotRegularFile, store.verify(other));
}

test "verify compares the whole digest: a copy stored under an id that shares the first 32 hex chars is corrupt" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bb: [256]u8 = undefined;
    const store = try testStore(&tmp, &bb);
    const data = "forged id, same prefix";
    const d = try store.putBytes(data);
    var forged_hex: [64]u8 = d.hex;
    forged_hex[63] = if (forged_hex[63] == '0') '1' else '0';
    var pb: [800]u8 = undefined;
    try putTestFile(try store.casPath(&pb, &forged_hex), data);
    try t.expect(try store.verify(d));
    try t.expect(!(try store.verify(.{ .hex = forged_hex })));
}

/// Runs `body(args)` in a task whose cancel request is pending, and checks that
/// it is still pending when `body` returns.
fn inCanceledTask(comptime body: anytype, args: anytype) !void {
    const Task = struct {
        fn run(a: @TypeOf(args)) anyerror!void {
            const tio = std.testing.io;
            while (true) tio.sleep(.fromSeconds(1), .awake) catch break;
            tio.recancel();
            try @call(.auto, body, a);
            try std.testing.expectError(error.Canceled, tio.checkCancel());
        }
    };
    var task = try std.testing.io.concurrent(Task.run, .{args});
    try task.cancel(std.testing.io);
}

/// Test aid: an `Io` on which the task's cancel request arrives at one chosen
/// call (after `skip` earlier ones of the hooked kinds). A call made with
/// cancelation blocked goes through and the request stays pending.
const Arrival = struct {
    var skip: usize = 0;
    var armed: bool = false;
    var vtable: std.Io.VTable = undefined;

    fn hook() std.Io {
        vtable = std.testing.io.vtable.*;
        vtable.dirDeleteFile = dirDeleteFile;
        vtable.dirRename = dirRename;
        vtable.dirStatFile = dirStatFile;
        return .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    }

    fn arrive(userdata: ?*anyopaque) void {
        if (!armed) return;
        if (skip > 0) {
            skip -= 1;
            return;
        }
        armed = false;
        std.testing.io.vtable.recancel(userdata);
    }

    fn dirDeleteFile(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8) std.Io.Dir.DeleteFileError!void {
        arrive(userdata);
        return std.testing.io.vtable.dirDeleteFile(userdata, dir, path);
    }

    fn dirRename(userdata: ?*anyopaque, from: std.Io.Dir, old: []const u8, to: std.Io.Dir, new: []const u8) std.Io.Dir.RenameError!void {
        arrive(userdata);
        return std.testing.io.vtable.dirRename(userdata, from, old, to, new);
    }

    fn dirStatFile(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8, options: std.Io.Dir.StatFileOptions) std.Io.Dir.StatFileError!std.Io.File.Stat {
        arrive(userdata);
        return std.testing.io.vtable.dirStatFile(userdata, dir, path, options);
    }
};

/// Runs `body(args)` in a canceled task, with the request due to arrive again
/// at the `skip`th hooked call on `Arrival.hook()`; checks that it arrived and
/// was not lost.
fn cancelArrivesAt(skip: usize, comptime body: anytype, args: anytype) !void {
    const Task = struct {
        fn run(n: usize, a: @TypeOf(args)) anyerror!void {
            const tio = std.testing.io;
            while (true) tio.sleep(.fromSeconds(1), .awake) catch break;
            Arrival.skip = n;
            Arrival.armed = true;
            defer Arrival.armed = false;
            try @call(.auto, body, a);
            try std.testing.expect(!Arrival.armed);
            try std.testing.expectError(error.Canceled, tio.checkCancel());
        }
    };
    var task = try std.testing.io.concurrent(Task.run, .{ skip, args });
    try task.cancel(std.testing.io);
}

fn canceledAnswers(store: Store, digest: Digest, tmp: []const u8) !void {
    try std.testing.expect(store.has(digest));
    store.discardTemp(tmp);
}

fn commitContent(store: Store, content: []const u8) !void {
    var tmp_buf: [800]u8 = undefined;
    var temp = try store.casCreateTemp("c", &tmp_buf);
    try temp.file.writeStreamingAll(std.testing.io, content);
    temp.file.close(std.testing.io);
    const hex = std.fmt.bytesToHex(sha256(content), .lower);
    try std.testing.expect(try store.casCommit(&hex, temp.tmp));
}

fn sha256(bytes: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &out, .{});
    return out;
}

fn listNames(store: Store) !void {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.Canceled, store.list(arena.allocator(), "ns"));
    // Delivered to this caller, so the check after the body needs it back.
    std.testing.io.recancel();
}

test "a pending cancel: no wrong answer, nothing left behind" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &buf);
    const digest = try store.putBytes("payload");
    var tmp_buf: [800]u8 = undefined;
    const left = try std.mem.print(&tmp_buf, "{s}/tmp/left.part", .{store.base});
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = left, .data = "x" });
    try inCanceledTask(canceledAnswers, .{ store, digest, left });
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(std.testing.io, left, .{}));
}

test "a cancel arriving mid-operation: a commit completes, a listing does not drop entries" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &buf);
    var tmp_buf: [800]u8 = undefined;
    var temp = try store.createTemp("ns", "k", &tmp_buf);
    temp.file.close(std.testing.io);
    try store.commit("ns", "k", temp.tmp);
    var hooked = store;
    hooked.io = Arrival.hook();
    // Arrives at each of the first calls inside the locked commit.
    for ([_][]const u8{ "a", "b", "c", "d" }, 0..) |content, at| {
        try cancelArrivesAt(at, commitContent, .{ hooked, content });
        const hex = std.fmt.bytesToHex(sha256(content), .lower);
        try std.testing.expectEqual(@as(?u64, 1), try store.refcountOf(try Digest.fromHex(&hex)));
    }
    // Arrives at the `stat` of a listed entry.
    try cancelArrivesAt(0, listNames, .{hooked});
}

fn deleteContent(store: Store, hex: []const u8) !void {
    try std.testing.expect(try store.casDelete(hex));
}

fn collect(store: Store) !void {
    _ = try store.gc(std.testing.allocator, &.{}, .{});
}

fn commitRaw(store: Store, key: []const u8) !void {
    var tmp_buf: [800]u8 = undefined;
    var temp = try store.createTemp("ns", key, &tmp_buf);
    temp.file.close(std.testing.io);
    try store.commit("ns", key, temp.tmp);
}

fn namesAreCanceled(store: Store) !void {
    var it = try store.names(.raw, "ns");
    defer it.deinit();
    try std.testing.expectError(error.Canceled, it.next());
    std.testing.io.recancel();
}

test "a cancel arriving mid-operation: casDelete, gc and a raw commit complete" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &buf);
    var hooked = store;
    hooked.io = Arrival.hook();
    // Arrives at the lock's check and inside the delete.
    for ([_][]const u8{ "a", "b" }, 0..) |content, at| {
        const d = try store.putBytes(content);
        try cancelArrivesAt(at, deleteContent, .{ hooked, d.slice() });
        try std.testing.expectEqual(@as(?u64, 0), try store.refcountOf(d));
    }
    // Arrives at each of the first calls inside the sweep of one dead blob.
    for ([_][]const u8{ "c", "d", "e" }, 0..) |content, at| {
        const d = try store.putBytes(content);
        _ = try store.casDelete(d.slice());
        try cancelArrivesAt(at, collect, .{hooked});
        try std.testing.expect(!store.has(d));
    }
    // Arrives at the rename of a raw commit.
    try cancelArrivesAt(0, commitRaw, .{ hooked, "k" });
    try cancelArrivesAt(0, namesAreCanceled, .{hooked});
}

test "list and names skip an entry that cannot be statted" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &buf);
    try commitRaw(store, "gone");
    const Gone = struct {
        fn statFile(_: ?*anyopaque, _: std.Io.Dir, _: []const u8, _: std.Io.Dir.StatFileOptions) std.Io.Dir.StatFileError!std.Io.File.Stat {
            return error.FileNotFound; // removed between the listing and the stat
        }
    };
    var vtable = std.testing.io.vtable.*;
    vtable.dirStatFile = Gone.statFile;
    store.io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqual(0, (try store.list(arena.allocator(), "ns")).len);
    var it = try store.names(.raw, "ns");
    defer it.deinit();
    try std.testing.expectEqual(null, try it.next());
}
