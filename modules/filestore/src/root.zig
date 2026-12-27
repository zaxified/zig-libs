// SPDX-License-Identifier: MIT
//! filestore — DB-less durable keyed document store: kind/key files with
//! atomic temp-then-rename writes + typed-JSON convenience. std-only.
//!
//! Layout: `<base>/<kind>/<key>` — one flat file per record, grouped under a
//! per-kind directory. `putBytes`/`getBytes`/`delete`/`list` are opaque bytes;
//! `put`/`get`/`listTyped` (typed JSON) round-trip through the very same files
//! — JSON encode/decode is the only difference, not a separate layout.
//!
//! **Crash safety.** Every write lands in a hidden `.part` temp (named with a
//! process-local ingest counter, so concurrent writers *within one process*
//! never collide on the same temp path) and is made visible by a single
//! `rename(2)` — atomic on POSIX. A crash mid-write leaves only an orphaned
//! temp (never listed, never read); a live record is never torn or partial.
//! The temp is `fsync`ed BEFORE the rename and the directory `fsync`ed
//! after it, so a `putBytes` that returned survives a power loss — without
//! those two, temp-then-rename buys tear avoidance only, and this module
//! issued neither previously while calling itself durable (measured
//! on its own example with `strace`: 5 renames, 0 fsyncs; now 5 and 10).
//!
//! **Path safety.** `kind` and `key` are each validated by `segmentSafe`
//! (`[A-Za-z0-9._-]`, no leading dot, no `.`/`..`, no `/`), checked on every
//! public entry point, so a request can never escape `base`.
//!
//! **TTL, CAS and locking (sidecars, not headers).** Three optional layers
//! sit beside the raw-bytes/typed-JSON layer, all keyed off the same
//! `kind`/`key` and stored as hidden per-key sidecar files next to the
//! record (never a header inside the record — so a plain `getBytes` on a
//! TTL'd or CAS'd record still returns exactly the caller's bytes, nothing
//! prepended):
//!   - `putWithTTL`/`sweep` — `.{key}.expiry` holds the absolute deadline
//!     (decimal ns since epoch, wall-clock via `Store.clock`). `get`/
//!     `getBytes` treat an expired record as absent (read-only — they never
//!     delete); `sweep` is the only thing that actually removes expired
//!     records. `putBytes`/`casPutBytes` do **not** touch a prior `.expiry`
//!     sidecar — see the doc comment on `putWithTTL` for the mixing caveat.
//!   - `casPutBytes`/`getBytesVersioned` — no sidecar at all: `Version` is a
//!     `Wyhash` fingerprint of the record's own bytes, recomputed on read,
//!     so there is nothing to keep in sync.
//!   - `lockKey` — `.{key}.lock`, an advisory `flock` held for the duration
//!     of a read-check-write. Used internally by `casPutBytes`/`putWithTTL`/
//!     `sweep`; exposed so callers doing their own multi-step
//!     read-modify-write across processes can serialize on it too. Plain
//!     `putBytes`/`getBytes`/`delete` stay lock-free (last-write-wins on the
//!     bare `rename(2)`, as before) — no perf cost for callers who never
//!     touch TTL/CAS.
//!
//! Provenance: original work of the zig-libs authors (MIT). A `kind/id.json`
//! layout with a read/list/delete shape, atomic temp-then-rename writes,
//! `segmentSafe` path validation (no traversal escape), a
//! raw-bytes-vs-typed-JSON split, and a `listTyped` skipped-count report
//! (unparseable files are tolerantly skipped but *counted*, never silently
//! dropped).

const std = @import("std");
const clock_lib = @import("clock");
const builtin = @import("builtin");
const linux = std.os.linux;

/// Test-only instrumentation: how many times `Store.syncDir` actually ran.
/// Guarded by `builtin.is_test` so it costs nothing (dead branch, eliminated
/// at comptime) in a real build — see the F1/F5 dispositions in the audit
/// record for what this proves (durable `delete`, and `putManyBytes`
/// amortizing the directory fsync across a batch instead of one per record).
var test_sync_dir_calls: std.atomic.Value(u32) = .init(0);

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "DB-less durable keyed document store — one atomically-written file per record, plus a typed-JSON convenience layer.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "posix",
    .targets = .{.linux64},
    .platform = .posix, // atomic rename-on-commit; std.Io filesystem API
    .role = .util,
    .concurrency = .reentrant, // no shared state bar a process-local ingest counter
    .model_after = "content-addressed / flat-file document store",
    .deps = .{"clock"},
};

/// Largest record `getBytes` returns; `putBytes`/`putManyBytes` refuse more
/// (`error.StreamTooLong`, the error `getBytes` itself gives), so an accepted
/// write is always readable -- and `casPutBytes` never wedges on its own record.
const max_record_bytes = 64 * 1024 * 1024;

pub const Error = error{
    /// A `kind`/`key` argument is not a safe single path segment (`segmentSafe`).
    InvalidName,
    /// `casPutBytes`: the record's current version did not match `expected`
    /// (or existed/didn't-exist opposite of what `expected` implied).
    VersionMismatch,
    /// `putWithTTL` called on a store opened with `Store.ttl = false`: that
    /// store's own `getBytes` never checks the `.expiry` sidecar this call
    /// would create, so the record it just wrote would never expire from
    /// this store's point of view — refused loudly instead of silently
    /// writing a sidecar the store will then ignore. See `Store.ttl`'s doc
    /// comment.
    TtlDisabled,
};

/// Process-local monotonically increasing counter for collision-free ingest
/// temp names within a process (mirrors the sibling `blobstore` module).
/// `nextUniq` mixes in the pid too, so this is collision-free *across*
/// processes as well — see `nextUniq`.
var ingest_counter: std.atomic.Value(u64) = .init(0);

// ── clock injection (deterministic under test) ──────────────────────────────

/// Wall-clock time source for TTL accounting, injected so tests are
/// deterministic. Unlike a monotonic clock, this must be wall-clock: the
/// store is durable on disk, so an expiry recorded before a process restart
/// must still compare sensibly against `now` after one.
pub const Clock = struct {
    ctx: ?*anyopaque = null,
    nowFn: *const fn (?*anyopaque) i64,

    /// The OS realtime clock (ns since the Unix epoch) — the production
    /// default and the only place the module reads a real clock.
    pub const wall_clock: Clock = .{ .nowFn = wallNow };

    fn now(c: Clock) i64 {
        return c.nowFn(c.ctx);
    }
};

fn wallNow(_: ?*anyopaque) i64 {
    return clock_lib.realtimeNs();
}

// ── version / ETag (content fingerprint, no sidecar needed) ────────────────

/// A record's version/ETag — a `Wyhash` fingerprint of its bytes, fixed-seed
/// so it is stable across process restarts (a caller may hold a `Version`
/// captured in a previous run). Two records with identical bytes always
/// compare equal: this is a *content* fingerprint (like an HTTP strong
/// ETag), not a monotonic counter — it detects "did the bytes change from
/// what I last saw", which is exactly what CAS needs, without needing any
/// extra on-disk state to keep in sync with the record.
pub const Version = u64;

/// Fixed seed ("filestor" as bytes) so `Version` is stable across process
/// restarts and Zig versions (not derived from ASLR/ptr/PID).
const version_seed: u64 = 0x66696c6573746f72;

pub fn versionOf(bytes: []const u8) Version {
    return std.hash.Wyhash.hash(version_seed, bytes);
}

pub const Store = struct {
    io: std.Io,
    base: []const u8,
    /// Time source for TTL accounting (injected in tests). Wall-clock by
    /// default — see `Clock`.
    clock: Clock = .wall_clock,
    /// Whether `getBytes` (and everything built on it — `get`/`listTyped`)
    /// checks the `.expiry` sidecar at all. Defaults to `true`, reproducing
    /// the original behaviour: every `getBytes` call opens/reads
    /// `.{key}.expiry` (an extra syscall that fails with `FileNotFound` for
    /// a key that was never `putWithTTL`'d) before it reads the record.
    ///
    /// Set `ttl = false` on a store that **never calls `putWithTTL`** to
    /// skip that probe on every `getBytes` — for a `list`-then-`get` sweep
    /// over a large roster this halves the syscall count. `putWithTTL`
    /// refuses with `error.TtlDisabled` on a `ttl = false` store (see its
    /// doc comment) rather than creating a sidecar the store's own
    /// `getBytes` would then never check — this closes off the "opted-out
    /// store resurrects its own TTL'd record" case by construction; it is
    /// not reachable. `sweep` is still unaffected either way (it does not
    /// consult this flag), so a store that already has TTL'd records from
    /// before it was reconfigured keeps its exact existing `sweep` behaviour.
    ///
    /// **Hazard, still reachable:** `ttl = false` does not delete or ignore
    /// an *existing* `.expiry` sidecar, it only stops `getBytes` from
    /// looking for one. A record TTL'd while `ttl` was `true` (or by a
    /// differently configured writer sharing the same `base`) and then read
    /// through a store later reconfigured to `ttl = false` will keep being
    /// returned by `getBytes` **after its deadline has passed** — silently,
    /// since the check that would report it absent never runs. Only opt out
    /// on a store you are certain has no pre-existing TTL'd records; `sweep`
    /// still physically removes expired records if called, but nothing
    /// calls it automatically.
    ttl: bool = true,
    /// Mode of every file the store creates — records, stream temps, `.expiry`
    /// and `.lock` sidecars (diskv's `FilePerm`). Default `0o666` before the
    /// process umask, as `open(2)`/`fopen`. A record keeps the mode of the temp
    /// it was renamed from, so a change applies to records written afterwards.
    /// Keep the owner-read bit: `commit` and `importFile` re-open the temp to
    /// `fsync` it, which a write-only mode (`0o200`) refuses.
    file_permissions: std.Io.File.Permissions = .default_file,
    /// Mode of the kind directories the store creates (diskv's `PathPerm`).
    /// Default `0o777` before the umask. `base` itself is created by `init`
    /// with the default; create it yourself first for another mode.
    dir_permissions: std.Io.File.Permissions = .default_dir,
    /// How hard every write, delete and commit pushes to stable media.
    /// Every level is ATOMIC (temp + `rename(2)`: a reader or a crash never
    /// sees a torn record); only what survives a power loss differs. See
    /// `Durability`. Default `.full`.
    durability: Durability = .full,

    /// What a returned write is guaranteed to survive.
    pub const Durability = enum {
        /// `fsync` of the record's bytes, then of the directory after the
        /// rename (and after a delete): a call that returned survives a power
        /// loss. The default, and the module's documented guarantee.
        full,
        /// `fsync` of the bytes only, no directory `fsync`: after a power
        /// loss the record is either the old one or the complete new one, but
        /// a rename or delete that returned may be lost. diskv's strongest
        /// mode (`TempDir` + `WriteStream(…, sync = true)`) is this level.
        data,
        /// No `fsync` at all, the page cache decides (diskv's `Write`, also
        /// with `TempDir`): still atomic against readers and crashes of the
        /// process, but a power loss can lose any recent write, or leave a
        /// renamed record whose blocks were never written (zero-length or
        /// zero-filled on ext4/xfs) — use only for data you can rebuild.
        none,
    };

    /// Ensure `base` exists.
    pub fn init(io: std.Io, base: []const u8) !Store {
        try ensureDir(io, base);
        return .{ .io = io, .base = base };
    }

    fn kindDir(self: Store, buf: []u8, kind: []const u8) ![]const u8 {
        return std.mem.print(buf, "{s}/{s}", .{ self.base, kind });
    }

    /// `<base>/<kind>/<key>` written into `buf`. Validates both segments.
    fn recordPath(self: Store, buf: []u8, kind: []const u8, key: []const u8) ![]const u8 {
        if (!segmentSafe(kind) or !segmentSafe(key)) return error.InvalidName;
        return std.mem.print(buf, "{s}/{s}/{s}", .{ self.base, kind, key });
    }

    /// `.{key}{suffix}` written into `buf` — the hidden sidecar filename
    /// convention for TTL (`.expiry`) and lock (`.lock`) metadata. A leading
    /// dot means it can never collide with a real key (`segmentSafe` forbids
    /// leading dots) and is already skipped by `list`'s hidden-file filter.
    fn sidecarName(buf: []u8, key: []const u8, comptime suffix: []const u8) ![]const u8 {
        return std.mem.print(buf, ".{s}" ++ suffix, .{key});
    }

    /// `<base>/<kind>/.<key>{suffix}` written into `buf`. `kind`/`key` are
    /// assumed already `segmentSafe`-validated by the caller.
    fn sidecarPath(self: Store, buf: []u8, kind: []const u8, key: []const u8, comptime suffix: []const u8) ![]const u8 {
        var dbuf: [640]u8 = undefined;
        const dir = try self.kindDir(&dbuf, kind);
        var nbuf: [160]u8 = undefined;
        const name = try sidecarName(&nbuf, key, suffix);
        return std.mem.print(buf, "{s}/{s}", .{ dir, name });
    }

    // ── raw bytes layer (atomic, opaque) ────────────────────────────────────

    /// Write `bytes` to `<dir>/<name>` atomically (temp + rename). `name` is
    /// used verbatim, not `segmentSafe`-checked — callers pre-validate (a
    /// real record's `key`) or build it internally (a `.`-prefixed sidecar
    /// name, which can never collide with a validated key). Shared by
    /// `putBytes` and the TTL/lock sidecar writers so there is exactly one
    /// temp-then-rename implementation.
    fn writeFileAtomicIn(self: Store, dir: []const u8, name: []const u8, bytes: []const u8) !void {
        try self.writeFileAtomicInEx(dir, name, bytes, .{ .sync_dir = self.durability == .full, .sync_file = self.durability != .none, .permissions = self.file_permissions });
    }

    /// Same as `writeFileAtomicIn`, but the directory fsync is optional —
    /// `putManyBytes` writes a whole batch with `.sync_dir = false` and syncs
    /// the directory itself exactly once, after the loop. Every other caller
    /// keeps `sync_dir = true` (one file, one fsync, same as before F5).
    fn writeFileAtomicInEx(self: Store, dir: []const u8, name: []const u8, bytes: []const u8, opts: AtomicWriteOptions) !void {
        try ensureDirMode(self.io, dir, self.dir_permissions);
        var pbuf: [896]u8 = undefined;
        const path = try std.mem.print(&pbuf, "{s}/{s}", .{ dir, name });
        try writeFileAtomic(self.io, std.Io.Dir.cwd(), path, bytes, opts);
    }

    /// `fsync` a directory, so a `rename` into it is durable — at
    /// `durability = .full` only; a no-op at the weaker levels.
    fn syncDir(self: Store, dir: []const u8) !void {
        if (self.durability != .full) return;
        try syncDirAt(self.io, std.Io.Dir.cwd(), dir);
    }

    /// Write (overwrite) `bytes` as `<base>/<kind>/<key>`, atomically (temp +
    /// rename). Crash-safe: a partial write never becomes a live record.
    ///
    /// Does **not** touch a `.expiry` sidecar left by a prior `putWithTTL` on
    /// the same key — if a key was ever TTL'd, calling plain `putBytes` on it
    /// again leaves the *old* deadline in force for the *new* bytes. Call
    /// `delete` first, or use `putWithTTL` consistently for keys whose TTL
    /// may be re-set, to avoid inheriting a stale expiry.
    pub fn putBytes(self: Store, kind: []const u8, key: []const u8, bytes: []const u8) !void {
        if (!segmentSafe(kind) or !segmentSafe(key)) return error.InvalidName;
        if (bytes.len > max_record_bytes) return error.StreamTooLong;
        var dbuf: [640]u8 = undefined;
        const dir = try self.kindDir(&dbuf, kind);
        try self.writeFileAtomicIn(dir, key, bytes);
    }

    /// A single `key`/`bytes` pair for `putManyBytes`.
    pub const Entry = struct { key: []const u8, bytes: []const u8 };

    /// Write every entry to `<base>/<kind>/<entry.key>`, same atomicity and
    /// per-file durability as `putBytes` (temp + `fsync` + rename), but with
    /// **one** directory `fsync` for the whole batch instead of one per
    /// record. Not atomic *across* entries — a crash partway through leaves
    /// whichever prefix of the batch had already been renamed durably
    /// committed, same as calling `putBytes` that many times in a row would.
    ///
    /// Exists because the per-record directory `fsync` is real, measured
    /// cost that a caller writing many records at once does not need to pay
    /// N times: audited at 98-112x plain-write throughput for durable
    /// `putBytes` on this module's own benchmark, with the directory
    /// `fsync` responsible for roughly half of that (the other half is the
    /// per-file `fsync`, still paid once per record here — batching cannot
    /// remove that half without giving up per-record durability). See the
    /// F5 disposition in the audit record for the measured fsync-count
    /// reduction this buys.
    pub fn putManyBytes(self: Store, kind: []const u8, entries: []const Entry) !void {
        if (!segmentSafe(kind)) return error.InvalidName;
        for (entries) |e| {
            if (!segmentSafe(e.key)) return error.InvalidName;
            if (e.bytes.len > max_record_bytes) return error.StreamTooLong;
        }
        var dbuf: [640]u8 = undefined;
        const dir = try self.kindDir(&dbuf, kind);
        for (entries) |e| {
            try self.writeFileAtomicInEx(dir, e.key, e.bytes, .{ .sync_dir = false, .sync_file = self.durability != .none, .permissions = self.file_permissions });
        }
        if (entries.len > 0) try self.syncDir(dir);
    }

    /// Read `<base>/<kind>/<key>` (allocated in `arena`), or null if absent
    /// *or expired* (a live `.expiry` sidecar whose deadline has passed,
    /// per `self.clock.now()`). Read-only: an expired record is reported as
    /// absent but not removed — see `sweep`.
    ///
    /// Skips the `.expiry` sidecar probe entirely when `self.ttl == false`
    /// — see the doc comment on `Store.ttl` for what that means for
    /// already-expired data.
    pub fn getBytes(self: Store, arena: std.mem.Allocator, kind: []const u8, key: []const u8) !?[]u8 {
        var pbuf: [768]u8 = undefined;
        const path = try self.recordPath(&pbuf, kind, key);
        if (self.ttl and try self.isExpired(kind, key)) return null;
        // `readFileAlloc` refuses a file that REACHES its limit: + 1 keeps a
        // record of exactly `max_record_bytes` (accepted by the put side) readable.
        return std.Io.Dir.cwd().readFileAlloc(self.io, path, arena, .limited(max_record_bytes + 1)) catch |e| switch (e) {
            error.FileNotFound => return null,
            else => return e,
        };
    }

    // ── streaming one record (diskv `ReadStream` / `WriteStream`) ───────────
    // Same shape as `blobstore`'s raw layer (`createTemp` / `commit` /
    // `discardTemp` / `openBlob`), so the collection has one streaming pattern.

    /// A temp file being streamed into — see `createTemp`.
    pub const Temp = struct { file: std.Io.File, tmp: []const u8 };

    /// Open a fresh hidden temp in `<base>/<kind>` to stream a record into
    /// (the path is written into `tmp_buf`, ≥ 1024 bytes is always enough).
    /// Write the body through `temp.file`, close it, then `commit` (or
    /// `discardTemp` on failure): a failed or partial upload never becomes a
    /// live record. The temp is hidden from `list`/`iterate`, unique per call
    /// (two writers of the same key never share one), and has no size limit —
    /// a record over `max_record_bytes` is readable through `openRecord` only
    /// (`getBytes` refuses it with `error.StreamTooLong`).
    pub fn createTemp(self: Store, kind: []const u8, key: []const u8, tmp_buf: []u8) !Temp {
        if (!segmentSafe(kind) or !segmentSafe(key)) return error.InvalidName;
        var dbuf: [640]u8 = undefined;
        const dir = try self.kindDir(&dbuf, kind);
        try ensureDirMode(self.io, dir, self.dir_permissions);
        var uniq_buf: [48]u8 = undefined;
        const tmp = try std.mem.print(tmp_buf, "{s}/.{s}-{s}.part", .{ dir, key, nextUniq(&uniq_buf) });
        const file = try std.Io.Dir.cwd().createFile(self.io, tmp, .{ .truncate = true, .permissions = self.file_permissions });
        return .{ .file = file, .tmp = tmp };
    }

    /// Make a fully written and CLOSED temp the live `<base>/<kind>/<key>`,
    /// durably: the temp is `fsync`ed, renamed over the record, and the
    /// directory `fsync`ed — the same guarantee as `putBytes`. Like `putBytes`
    /// it leaves an existing `.expiry` sidecar alone. On error the temp is
    /// left in place for `discardTemp`.
    pub fn commit(self: Store, kind: []const u8, key: []const u8, tmp: []const u8) !void {
        var pbuf: [768]u8 = undefined;
        const path = try self.recordPath(&pbuf, kind, key);
        const cwd = std.Io.Dir.cwd();
        if (self.durability != .none) {
            const f = try cwd.openFile(self.io, tmp, .{});
            defer f.close(self.io);
            try f.sync(self.io);
        }
        try cwd.rename(tmp, cwd, path, self.io);
        var dbuf: [640]u8 = undefined;
        try self.syncDir(try self.kindDir(&dbuf, kind));
    }

    pub const ImportOptions = struct {
        /// Move the source instead of copying it (diskv's `Import(…, move)`):
        /// one `rename(2)` when it is on the same filesystem as the store,
        /// else a copy followed by deleting the source.
        move: bool = false,
    };

    /// Make the existing file `src_path` (relative to `src_dir`) the record
    /// `<base>/<kind>/<key>` (diskv's `Import`), as durably as `putBytes`: the
    /// bytes are `fsync`ed before the rename and the kind directory after it.
    /// A copy streams through `createTemp`/`commit` (no size limit, the
    /// source is never held in memory) and gets `file_permissions`; a moved
    /// file keeps its own mode. Like `putBytes` it leaves an existing
    /// `.expiry` sidecar alone. A crash mid-copy leaves only a hidden temp.
    pub fn importFile(self: Store, kind: []const u8, key: []const u8, src_dir: std.Io.Dir, src_path: []const u8, opts: ImportOptions) !void {
        var pbuf: [768]u8 = undefined;
        const path = try self.recordPath(&pbuf, kind, key);
        // A directory, symlink, FIFO … is not a record: a moved directory
        // would become a key `list` hides and `getBytes` refuses, a moved
        // symlink could dangle (review).
        const st = try src_dir.statFile(self.io, src_path, .{ .follow_symlinks = false });
        if (st.kind != .file) return error.NotAFile;
        if (opts.move) moved: {
            if (self.durability != .none) {
                const f = try src_dir.openFile(self.io, src_path, .{});
                defer f.close(self.io);
                try f.sync(self.io);
            }
            var dbuf: [640]u8 = undefined;
            const dir = try self.kindDir(&dbuf, kind);
            try ensureDirMode(self.io, dir, self.dir_permissions);
            src_dir.rename(src_path, std.Io.Dir.cwd(), path, self.io) catch |e| switch (e) {
                error.CrossDevice => break :moved, // copy below, then delete
                else => return e,
            };
            try self.syncDir(dir);
            return;
        }
        var tbuf: [1024]u8 = undefined;
        const temp = try self.createTemp(kind, key, &tbuf);
        {
            errdefer {
                temp.file.close(self.io);
                self.discardTemp(temp.tmp);
            }
            const src = try src_dir.openFile(self.io, src_path, .{});
            defer src.close(self.io);
            var rbuf: [64 * 1024]u8 = undefined;
            var r = src.reader(self.io, &rbuf);
            var wbuf: [64 * 1024]u8 = undefined;
            var w = temp.file.writer(self.io, &wbuf);
            _ = try r.interface.streamRemaining(&w.interface);
            try w.interface.flush();
            temp.file.close(self.io);
        }
        self.commit(kind, key, temp.tmp) catch |e| {
            self.discardTemp(temp.tmp);
            return e;
        };
        if (opts.move) try src_dir.deleteFile(self.io, src_path);
    }

    /// Best-effort removal of a temp from `createTemp` (after a failed
    /// upload; close `temp.file` first).
    pub fn discardTemp(self: Store, tmp: []const u8) void {
        std.Io.Dir.cwd().deleteFile(self.io, tmp) catch {};
    }

    /// Open `<base>/<kind>/<key>` for streaming reads (caller closes), or null
    /// if absent or expired — the same answer `getBytes` gives, without the
    /// size limit. The handle keeps reading the bytes it opened even if the
    /// record is replaced or deleted meanwhile (`rename(2)` semantics).
    pub fn openRecord(self: Store, kind: []const u8, key: []const u8) !?std.Io.File {
        var pbuf: [768]u8 = undefined;
        const path = try self.recordPath(&pbuf, kind, key);
        if (self.ttl and try self.isExpired(kind, key)) return null;
        const f = std.Io.Dir.cwd().openFile(self.io, path, .{}) catch |e| switch (e) {
            error.FileNotFound => return null,
            else => return e,
        };
        errdefer f.close(self.io);
        // A directory at a record path is not a record: `error.IsDir`, the
        // same answer `getBytes` gives (review).
        if ((try f.stat(self.io)).kind == .directory) return error.IsDir;
        return f;
    }

    /// Like `getBytes`, but also returns the current `Version` (content
    /// fingerprint) — the value to pass back to `casPutBytes` to detect a
    /// lost update. Null if absent or expired, same as `getBytes`.
    pub fn getBytesVersioned(self: Store, arena: std.mem.Allocator, kind: []const u8, key: []const u8) !?struct { bytes: []u8, version: Version } {
        const bytes = try self.getBytes(arena, kind, key) orelse return null;
        return .{ .bytes = bytes, .version = versionOf(bytes) };
    }

    /// `putBytes`, returning the new record's `Version` (a cheap in-memory
    /// hash of what was just written — no extra I/O).
    pub fn putBytesVersioned(self: Store, kind: []const u8, key: []const u8, bytes: []const u8) !Version {
        try self.putBytes(kind, key, bytes);
        return versionOf(bytes);
    }

    /// Compare-and-swap write: writes `bytes` to `<base>/<kind>/<key>` only
    /// if the record's *current* version matches `expected` — `null` means
    /// "must not currently exist" (first-writer-wins create); a non-null
    /// `expected` means "must currently exist with exactly that version"
    /// (absent, or present-but-different, both fail). Returns
    /// `error.VersionMismatch` on failure — the caller should re-`get` and
    /// retry, never blindly overwrite.
    ///
    /// The whole read-check-write is serialized against other CAS/TTL
    /// writers to the same key via `lockKey` (an advisory cross-process
    /// `flock`), so the check is atomic across processes, not just within
    /// one — this is what makes CAS actually safe to rely on (see the
    /// module doc's "TTL, CAS and locking" section for the boundary: plain
    /// `getBytes`+`putBytes` readers/writers are *not* locked against this).
    /// Like `putBytes`, does not touch a prior `.expiry` TTL sidecar.
    pub fn casPutBytes(self: Store, arena: std.mem.Allocator, kind: []const u8, key: []const u8, bytes: []const u8, expected: ?Version) !Version {
        if (!segmentSafe(kind) or !segmentSafe(key)) return error.InvalidName;
        var kl = try self.lockKey(kind, key);
        defer kl.unlock();
        const protection = self.io.swapCancelProtection(.blocked);
        defer _ = self.io.swapCancelProtection(protection);

        const current = try self.getBytes(arena, kind, key);
        const current_version: ?Version = if (current) |b| versionOf(b) else null;
        if (!std.meta.eql(current_version, expected)) return error.VersionMismatch;

        // Over an EXPIRED record the old deadline must go: a CAS that returns
        // a Version leaves a readable record (unlike plain `putBytes`, which
        // keeps any deadline by contract). Under the key lock, so a concurrent
        // `putWithTTL` cannot interleave.
        if (current == null and self.ttl and try self.isExpired(kind, key)) self.clearExpiry(kind, key);
        try self.putBytes(kind, key, bytes);
        return versionOf(bytes);
    }

    /// Delete `<base>/<kind>/<key>` (and any `.expiry` TTL sidecar for it —
    /// `delete` always leaves no trace, so a later `putBytes` on the same
    /// key never inherits a stale deadline). Returns false if the record did
    /// not exist (a dangling sidecar alone, with no record, still counts as
    /// "did not exist").
    ///
    /// Durable, same as `putBytes`: the directory is `fsync`ed after the
    /// `unlinkat`(s), so a `delete` that returned survives a power loss too.
    /// Before this synced nothing — `putBytes`' fsync
    /// fix covered the write path only, and a deleted record could come back
    /// after a crash (measured: 20 `delete`s -> 40 `unlinkat`, 0 `fsync`).
    pub fn delete(self: Store, kind: []const u8, key: []const u8) !bool {
        const protection = self.io.swapCancelProtection(.blocked);
        defer _ = self.io.swapCancelProtection(protection);
        var pbuf: [768]u8 = undefined;
        const path = try self.recordPath(&pbuf, kind, key);
        const existed = blk: {
            std.Io.Dir.cwd().deleteFile(self.io, path) catch |e| switch (e) {
                error.FileNotFound => break :blk false,
                else => return e,
            };
            break :blk true;
        };
        self.clearExpiry(kind, key);
        var dbuf: [640]u8 = undefined;
        const dir = try self.kindDir(&dbuf, kind);
        // A kind that was never created has nothing to delete and nothing to
        // sync: `false`, not the directory open's `FileNotFound` (sweep GW
        // backlog; found again by the model fuzz harness).
        self.syncDir(dir) catch |e| switch (e) {
            error.FileNotFound => if (!existed) return false else return e,
            else => return e,
        };
        return existed;
    }

    // ── TTL / expiry (sidecar: `.<key>.expiry`) ─────────────────────────────

    /// Like `putBytes`, but also records an expiry `ttl_ns` nanoseconds from
    /// now (per `self.clock`, wall-clock by default; saturating add, so a
    /// huge `ttl_ns` clamps rather than overflowing). The expiry lives in a
    /// sidecar file `<base>/<kind>/.<key>.expiry` (decimal ns-since-epoch
    /// deadline) — the record itself is untouched raw bytes, so `getBytes`
    /// on a live (non-expired) TTL'd record returns exactly `bytes`, no
    /// header. `get`/`getBytes` treat an expired record as absent without
    /// deleting it; call `sweep` to actually reclaim expired records.
    ///
    /// The blob write and the sidecar write happen under the same `lockKey`
    /// hold, so a concurrent `sweep`/CAS on the same key never observes the
    /// pair half-updated. A plain concurrent `getBytes` reader is *not*
    /// blocked by that lock (readers stay lock-free) — it can observe the
    /// new blob a moment before or after the new deadline, which only
    /// affects expiry precision at the nanosecond scale, never torn bytes.
    ///
    /// **Crash between the two writes is fail-closed, not fail-open**: the
    /// `.expiry` sidecar is written *first*. A crash right after it leaves an
    /// orphaned sidecar with no record — `getBytes` reports absent either way
    /// (`FileNotFound`), so the caller sees exactly what it would see for a
    /// deadline that had already passed. The old order (record first, then
    /// sidecar) made the *opposite* failure reachable: a crash after the
    /// record write left a record with no deadline at all, i.e. a supposedly
    /// TTL'd record that in fact never expired — the wrong direction for a
    /// module documented as crash-safe. See the F4 disposition in the audit
    /// record for the measured before/after.
    ///
    /// Returns `error.TtlDisabled` when `self.ttl` is `false`: that store's
    /// own `getBytes` never checks the `.expiry` sidecar this call would
    /// create, so the record would be written with a deadline this store
    /// can never observe — refused instead of silently creating a sidecar
    /// that only makes the record resurrectable if the store is later
    /// reconfigured back to `ttl = true`. See `Store.ttl`.
    pub fn putWithTTL(self: Store, kind: []const u8, key: []const u8, bytes: []const u8, ttl_ns: i64) !void {
        if (!self.ttl) return error.TtlDisabled;
        if (!segmentSafe(kind) or !segmentSafe(key)) return error.InvalidName;
        var kl = try self.lockKey(kind, key);
        defer kl.unlock();
        const protection = self.io.swapCancelProtection(.blocked);
        defer _ = self.io.swapCancelProtection(protection);
        try self.writeExpiryAt(kind, key, self.clock.now() +| ttl_ns);
        try self.putBytes(kind, key, bytes);
    }

    /// Scan `<base>/<kind>` and delete every record (blob + `.expiry`
    /// sidecar) whose deadline has passed as of `self.clock.now()`. Records
    /// with no `.expiry` sidecar are never touched. Returns the count
    /// swept.
    ///
    /// A key is `lockKey`'d only once it looks like a candidate (an
    /// unlocked `isExpired` pre-check says so) — a `sweep` over keys with no
    /// TTL, or a live one, creates no `.lock` file for them at all. Before
    /// every listed key got a lock file up front regardless, so a
    /// `sweep` that reaped nothing still left one `.lock` per key behind
    /// forever (nothing ever cleans a held-then-released lock file — see
    /// `lockKey`'s doc comment). The deadline is still re-checked *after*
    /// the lock is held for a real candidate, so a sweep can never race a
    /// concurrent `putWithTTL` renewal into deleting a just-extended live
    /// record — the pre-check only decides who gets a lock at all, it is
    /// never trusted on its own to delete.
    pub fn sweep(self: Store, arena: std.mem.Allocator, kind: []const u8) !usize {
        if (!segmentSafe(kind)) return error.InvalidName;
        const keys = try self.list(arena, kind);
        var swept: usize = 0;
        for (keys) |key| {
            if (!try self.isExpired(kind, key)) continue;
            var kl = try self.lockKey(kind, key);
            defer kl.unlock();
            const protection = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(protection);
            if (try self.isExpired(kind, key)) {
                _ = try self.delete(kind, key);
                swept += 1;
            }
        }
        return swept;
    }

    fn writeExpiryAt(self: Store, kind: []const u8, key: []const u8, deadline_ns: i64) !void {
        var dbuf: [640]u8 = undefined;
        const dir = try self.kindDir(&dbuf, kind);
        var nbuf: [160]u8 = undefined;
        const name = try sidecarName(&nbuf, key, ".expiry");
        var vbuf: [24]u8 = undefined;
        const text = try std.mem.print(&vbuf, "{d}", .{deadline_ns});
        try self.writeFileAtomicIn(dir, name, text);
    }

    /// The absolute expiry deadline (ns since epoch) for `kind/key`, or null
    /// if it has no `.expiry` sidecar (never TTL'd, or `delete`d — sidecar
    /// and blob are removed together). Assumes `kind`/`key` are already
    /// `segmentSafe`-validated by the caller.
    fn readExpiry(self: Store, kind: []const u8, key: []const u8) !?i64 {
        var pbuf: [900]u8 = undefined;
        const path = try self.sidecarPath(&pbuf, kind, key, ".expiry");
        // A tiny, throwaway read (a decimal i64 fits in ~20 bytes): a fixed
        // stack buffer and a direct positional read, no allocator at all —
        // CONVENTIONS.md §1.2 rules out a hidden global allocator here, and
        // this size never needed one in the first place.
        var file = std.Io.Dir.cwd().openFile(self.io, path, .{}) catch |e| switch (e) {
            error.FileNotFound => return null,
            else => return e,
        };
        defer file.close(self.io);
        var buf: [32]u8 = undefined;
        const n = try file.readPositionalAll(self.io, &buf, 0);
        return try std.fmt.parseInt(i64, std.mem.trim(u8, buf[0..n], " \t\r\n"), 10);
    }

    /// A corrupt `.expiry` sidecar (truncated, non-numeric, overflowing —
    /// anything `readExpiry`'s `parseInt` rejects) is treated as "no TTL",
    /// the same as a missing sidecar, rather than propagating the parse
    /// error up through `getBytes`. Before it did the latter: one
    /// bad byte in the *sidecar* made an otherwise-healthy record
    /// unreadable through `getBytes`/`get`/`listTyped`, an error neither
    /// `Error` nor `getBytes`' doc comment ever named — and it was
    /// inconsistent with `listTyped`'s own stated policy of tolerating
    /// corrupt input rather than refusing a request over it.
    fn isExpired(self: Store, kind: []const u8, key: []const u8) !bool {
        const deadline = (self.readExpiry(kind, key) catch |e| switch (e) {
            error.InvalidCharacter, error.Overflow => return false,
            else => return e,
        }) orelse return false;
        return self.clock.now() >= deadline;
    }

    /// Best-effort removal of a `.expiry` sidecar; a missing sidecar (the
    /// common case — most records never had a TTL) is not an error.
    fn clearExpiry(self: Store, kind: []const u8, key: []const u8) void {
        var pbuf: [900]u8 = undefined;
        const path = self.sidecarPath(&pbuf, kind, key, ".expiry") catch return;
        std.Io.Dir.cwd().deleteFile(self.io, path) catch {};
    }

    // ── cross-process advisory locking (sidecar: `.<key>.lock`) ────────────

    /// A held advisory per-key lock — see `Store.lockKey`.
    pub const KeyLock = struct {
        file: std.Io.File,
        io: std.Io,

        pub fn unlock(kl: *KeyLock) void {
            kl.file.unlock(kl.io);
            kl.file.close(kl.io);
        }
    };

    /// Acquire an advisory `flock` (exclusive, blocking) on
    /// `<base>/<kind>/.<key>.lock`, creating it if needed. Serializes the
    /// read-check-write sequence of `casPutBytes`/`putWithTTL`/`sweep` for a
    /// given key *across processes* — the atomic `rename(2)` in `putBytes`
    /// already prevents a torn read of a single write, but does nothing to
    /// stop two processes' multi-step CAS/TTL sequences from interleaving.
    ///
    /// A caller doing its own multi-step read-modify-write across processes
    /// (e.g. `getBytes` then `putBytes`) should wrap it with
    /// `lockKey`/`.unlock()` too. Plain `putBytes`/`getBytes`/`delete` are
    /// intentionally *not* locked — single-shot writers pay no locking cost,
    /// and last-write-wins on a bare `rename(2)` (never a torn file) remains
    /// the documented behavior for them.
    ///
    /// The lock file itself is never deleted (an empty file persists per key
    /// that was ever locked) — harmless bookkeeping, hidden from `list`,
    /// cheaper than trying to clean it up racily against another locker.
    pub fn lockKey(self: Store, kind: []const u8, key: []const u8) !KeyLock {
        if (!segmentSafe(kind) or !segmentSafe(key)) return error.InvalidName;
        var dbuf: [640]u8 = undefined;
        const dir = try self.kindDir(&dbuf, kind);
        try ensureDirMode(self.io, dir, self.dir_permissions);
        var nbuf: [160]u8 = undefined;
        const name = try sidecarName(&nbuf, key, ".lock");
        var pbuf: [900]u8 = undefined;
        const path = try std.mem.print(&pbuf, "{s}/{s}", .{ dir, name });
        const file = try std.Io.Dir.cwd().createFile(self.io, path, .{ .lock = .exclusive, .permissions = self.file_permissions });
        return .{ .file = file, .io = self.io };
    }

    /// List a kind's record keys. Missing kind dir ⇒ empty. Hidden files (our
    /// `.<key>-<n>.part` ingest temps) are skipped, and so are FOREIGN names:
    /// a file whose name is not a `segmentSafe` key (a space, `~`, non-ASCII,
    /// over 128 bytes) cannot be addressed through this API, so it is not
    /// listed -- and cannot make `listTyped`/`sweep` fail for the whole kind.
    /// Allocations in `arena`.
    pub fn list(self: Store, arena: std.mem.Allocator, kind: []const u8) ![][]const u8 {
        return self.listPrefix(arena, kind, "");
    }

    /// `list`, keeping only the keys that start with `prefix` (diskv's
    /// `KeysPrefix`). An empty `prefix` lists everything. Allocations in `arena`.
    pub fn listPrefix(self: Store, arena: std.mem.Allocator, kind: []const u8, prefix: []const u8) ![][]const u8 {
        var it = try self.iteratePrefix(kind, prefix);
        defer it.deinit();
        var keys: std.ArrayList([]const u8) = .empty;
        while (try it.next()) |key| try keys.append(arena, try arena.dupe(u8, key));
        return keys.toOwnedSlice(arena);
    }

    /// A streaming walk over a kind's record keys — `list` without holding
    /// every name at once (diskv's `Keys`). Same filter as `list`: hidden
    /// files (temps, sidecars) and names that are not `segmentSafe` keys are
    /// skipped. Directory order, not sorted. A key added or removed during the
    /// walk may or may not be returned (`readdir` semantics). Call `deinit`.
    pub const KeyIterator = struct {
        io: std.Io,
        /// `null` when the kind directory does not exist: an empty walk.
        dir: ?std.Io.Dir,
        inner: std.Io.Dir.Iterator,
        prefix: []const u8,

        /// The next key, or null at the end. The slice is valid until the
        /// next call to `next` or `deinit`.
        pub fn next(it: *KeyIterator) !?[]const u8 {
            if (it.dir == null) return null;
            while (try it.inner.next(it.io)) |entry| {
                if (entry.name.len > 0 and entry.name[0] == '.') continue; // temp or sidecar
                // Some filesystems report no type in `readdir` (DT_UNKNOWN):
                // ask `stat`, or every record would be hidden.
                const is_file = if (entry.kind == .unknown) blk: {
                    const st = it.dir.?.statFile(it.io, entry.name, .{ .follow_symlinks = false }) catch |e|
                        if (e == error.Canceled) return error.Canceled else break :blk false;
                    break :blk st.kind == .file;
                } else entry.kind == .file;
                if (!is_file) continue;
                if (!segmentSafe(entry.name)) continue; // foreign name: not addressable
                if (!std.mem.startsWith(u8, entry.name, it.prefix)) continue;
                return entry.name;
            }
            return null;
        }

        pub fn deinit(it: *KeyIterator) void {
            if (it.dir) |d| d.close(it.io);
            it.dir = null;
        }
    };

    /// Walk a kind's record keys one at a time — see `KeyIterator`. A missing
    /// kind directory is an empty walk, not an error.
    pub fn iterate(self: Store, kind: []const u8) !KeyIterator {
        return self.iteratePrefix(kind, "");
    }

    /// `iterate`, keeping only keys that start with `prefix`. `prefix` is
    /// borrowed for the iterator's lifetime.
    pub fn iteratePrefix(self: Store, kind: []const u8, prefix: []const u8) !KeyIterator {
        if (!segmentSafe(kind)) return error.InvalidName;
        var dbuf: [640]u8 = undefined;
        const dir_path = try self.kindDir(&dbuf, kind);
        const dir = std.Io.Dir.cwd().openDir(self.io, dir_path, .{ .iterate = true }) catch |e| switch (e) {
            error.FileNotFound => return .{ .io = self.io, .dir = null, .inner = undefined, .prefix = prefix },
            else => return e,
        };
        return .{ .io = self.io, .dir = dir, .inner = dir.iterateAssumeFirstIteration(), .prefix = prefix };
    }

    /// Whether `<base>/<kind>/<key>` is a live record (diskv's `Has`): present
    /// and, unless `ttl = false`, not past its `.expiry` deadline — the same
    /// answer `getBytes` would give, without reading the bytes.
    pub fn has(self: Store, kind: []const u8, key: []const u8) !bool {
        var pbuf: [768]u8 = undefined;
        const path = try self.recordPath(&pbuf, kind, key);
        if (self.ttl and try self.isExpired(kind, key)) return false;
        const st = std.Io.Dir.cwd().statFile(self.io, path, .{}) catch |e| switch (e) {
            error.FileNotFound => return false,
            else => return e,
        };
        return st.kind == .file;
    }

    /// Delete every record of `kind` with its `.expiry` sidecar (diskv's
    /// `EraseAll`, scoped to one kind like `list`), then `fsync` the directory
    /// once. Returns the number of records deleted. Lock sidecars stay (see
    /// `lockKey`: removing one races a concurrent locker), so do in-flight
    /// ingest temps of other writers. Not atomic: a crash part-way leaves a
    /// subset deleted. A missing kind directory deletes nothing.
    pub fn eraseKind(self: Store, kind: []const u8) !usize {
        var it = try self.iterate(kind);
        defer it.deinit();
        const dir = it.dir orelse return 0;
        var erased: usize = 0;
        while (try it.next()) |key| {
            // The record and its sidecar go together; a cancel is taken between keys.
            const protection = self.io.swapCancelProtection(.blocked);
            defer _ = self.io.swapCancelProtection(protection);
            dir.deleteFile(self.io, key) catch |e| switch (e) {
                error.FileNotFound => continue, // raced a concurrent delete
                else => return e,
            };
            erased += 1;
            var nbuf: [160]u8 = undefined;
            const side = try sidecarName(&nbuf, key, ".expiry");
            dir.deleteFile(self.io, side) catch {};
        }
        if (erased > 0) {
            var dbuf: [640]u8 = undefined;
            try self.syncDir(try self.kindDir(&dbuf, kind));
        }
        return erased;
    }

    // ── typed JSON convenience (same files, JSON-encoded) ───────────────────

    /// Serialize `value` as JSON and write it as `<base>/<kind>/<key>` (via
    /// `putBytes` — same atomicity guarantee, no separate layout).
    pub fn put(self: Store, gpa: std.mem.Allocator, comptime T: type, kind: []const u8, key: []const u8, value: T) !void {
        const json = try std.json.Stringify.valueAlloc(gpa, value, .{});
        defer gpa.free(json);
        try self.putBytes(kind, key, json);
    }

    /// Read `<base>/<kind>/<key>` and parse it as `T`, or null if absent.
    /// Allocations (including `T`'s, e.g. any strings/slices it holds) live in
    /// `arena`.
    pub fn get(self: Store, comptime T: type, arena: std.mem.Allocator, kind: []const u8, key: []const u8) !?T {
        const bytes = try self.getBytes(arena, kind, key) orelse return null;
        return try std.json.parseFromSliceLeaky(T, arena, bytes, .{});
    }

    /// Parse every `<base>/<kind>/*` file as `T`. A missing kind dir ⇒ empty
    /// result, not an error. Unparseable files are tolerantly skipped — but
    /// *counted* (`skipped`), never silently discarded via a bare
    /// `catch continue`. Allocations in `arena`.
    pub fn listTyped(self: Store, comptime T: type, arena: std.mem.Allocator, kind: []const u8) !struct { items: []T, skipped: usize } {
        var it = try self.iterateTyped(T, kind);
        defer it.deinit();
        var items: std.ArrayList(T) = .empty;
        while (try it.next(arena)) |entry| try items.append(arena, entry.value);
        return .{ .items = try items.toOwnedSlice(arena), .skipped = it.skipped };
    }

    /// One record of a `TypedIterator`: its key (valid until the next call to
    /// `next` or `deinit`) and the parsed value (allocated in the arena given to `next`).
    pub fn TypedEntry(comptime T: type) type {
        return struct { key: []const u8, value: T };
    }

    /// `listTyped` one record at a time: only the current record's bytes and
    /// value are alive, so a caller with a per-record arena (reset between
    /// calls) walks a kind of any size in bounded memory. Same filter as
    /// `list`; unparseable records are skipped and counted in `skipped`, a
    /// record that vanished since the directory was read is skipped silently.
    /// Call `deinit`.
    pub fn TypedIterator(comptime T: type) type {
        return struct {
            store: Store,
            kind: []const u8,
            keys: KeyIterator,
            /// Records whose bytes did not parse as `T`, so far.
            skipped: usize = 0,

            /// The next record that parses, or null at the end. `arena` receives
            /// the record's bytes and everything `T` holds.
            pub fn next(it: *@This(), arena: std.mem.Allocator) !?TypedEntry(T) {
                while (try it.keys.next()) |key| {
                    // A key could vanish between the directory read and here
                    // (concurrent delete): "not present in this snapshot".
                    const bytes = (try it.store.getBytes(arena, it.kind, key)) orelse continue;
                    const value = std.json.parseFromSliceLeaky(T, arena, bytes, .{}) catch {
                        it.skipped += 1;
                        continue;
                    };
                    return .{ .key = key, .value = value };
                }
                return null;
            }

            pub fn deinit(it: *@This()) void {
                it.keys.deinit();
            }
        };
    }

    /// Walk a kind's records parsed as `T`, one at a time — see `TypedIterator`.
    /// A missing kind directory is an empty walk.
    pub fn iterateTyped(self: Store, comptime T: type, kind: []const u8) !TypedIterator(T) {
        return self.iterateTypedPrefix(T, kind, "");
    }

    /// `iterateTyped`, keeping only keys that start with `prefix` (borrowed for
    /// the iterator's lifetime).
    pub fn iterateTypedPrefix(self: Store, comptime T: type, kind: []const u8, prefix: []const u8) !TypedIterator(T) {
        return .{ .store = self, .kind = kind, .keys = try self.iteratePrefix(kind, prefix) };
    }
};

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

/// Encode ANY non-empty byte string as a `segmentSafe` key, reversibly
/// (`decodeKey`) — the role of diskv's `Transform`/`InverseTransform` pair,
/// for keys such as e-mail addresses, URLs or paths. Readable: `[A-Za-z0-9.-]`
/// pass through (a LEADING `.` does not), every other byte, `_` included,
/// becomes `_HH` (uppercase hex). Distinct inputs give distinct keys, and a
/// key that is already `segmentSafe` without `_` encodes to itself.
/// `error.InvalidName`: `raw` is empty, or the result would be `.`/`..`.
/// `error.NameTooLong`: the result exceeds 128 bytes (the `segmentSafe` cap)
/// or `buf`.
pub fn encodeKey(buf: []u8, raw: []const u8) error{ InvalidName, NameTooLong }![]const u8 {
    if (raw.len == 0) return error.InvalidName;
    const hex = "0123456789ABCDEF";
    var n: usize = 0;
    for (raw, 0..) |c, i| {
        const pass = std.ascii.isAlphanumeric(c) or c == '-' or (c == '.' and i != 0);
        const need: usize = if (pass) 1 else 3;
        if (n + need > @min(buf.len, 128)) return error.NameTooLong;
        if (pass) {
            buf[n] = c;
        } else {
            buf[n] = '_';
            buf[n + 1] = hex[c >> 4];
            buf[n + 2] = hex[c & 0x0f];
        }
        n += need;
    }
    const out = buf[0..n];
    // Only "." and ".." can fail here ('.' passes when not leading, so "a.."
    // is fine, but a leading '.' is always escaped): unreachable in practice,
    // kept as the contract.
    if (!segmentSafe(out)) return error.InvalidName;
    return out;
}

/// Invert `encodeKey`: the original bytes, written into `buf`.
/// `error.InvalidName`: `key` is not something `encodeKey` produces (not
/// `segmentSafe`, a bad or lowercase `_HH` escape, an escaped byte that would
/// have passed through) — so every decodable key has exactly one encoding.
/// `error.NameTooLong`: `buf` is too small.
pub fn decodeKey(buf: []u8, key: []const u8) error{ InvalidName, NameTooLong }![]const u8 {
    if (!segmentSafe(key)) return error.InvalidName;
    var n: usize = 0;
    var i: usize = 0;
    while (i < key.len) : (n += 1) {
        if (n >= buf.len) return error.NameTooLong;
        const c = key[i];
        if (c != '_') {
            buf[n] = c;
            i += 1;
            continue;
        }
        if (i + 3 > key.len) return error.InvalidName;
        const hi = upperHexVal(key[i + 1]) orelse return error.InvalidName;
        const lo = upperHexVal(key[i + 2]) orelse return error.InvalidName;
        const b = (hi << 4) | lo;
        // Canonical form only: a byte that encodeKey passes through must not
        // also be accepted escaped (two keys for one input).
        const passes = std.ascii.isAlphanumeric(b) or b == '-' or (b == '.' and n != 0);
        if (passes) return error.InvalidName;
        buf[n] = b;
        i += 3;
    }
    return buf[0..n];
}

fn upperHexVal(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

pub const AtomicWriteOptions = struct {
    /// `fsync` the parent directory after the rename, so the new name itself
    /// survives a power loss. Off only when the caller syncs it once for a
    /// batch (`Store.putManyBytes`).
    sync_dir: bool = true,
    /// `fsync` the temp before the rename, so the name never points at blocks
    /// that were not written. Off only for data that may be lost
    /// (`Store.durability = .none`); `sync_dir` without it is not durable.
    sync_file: bool = true,
    /// Mode of the new file (it replaces the old one, so the old mode is NOT
    /// kept). Default `0o666` before the process umask.
    permissions: std.Io.File.Permissions = .default_file,
};

/// Write `bytes` to `sub_path` (relative to `dir`) so that a crash leaves
/// either the old file or the new one, never a torn or missing one: a hidden
/// `.<name>-<pid>-<n>.part` temp in the same directory, `fsync`ed, renamed
/// over `sub_path`, then the directory `fsync`ed (`opts.sync_dir`). The
/// parent directory must exist. What `Store` writes every record with, for
/// files at a path of the caller's choosing (a target list, a state file).
///
/// `writeFile` + `rename` alone is NOT crash safety, only tear avoidance:
/// without an `fsync` of the temp before the rename, a crash can leave the
/// name pointing at blocks that were never written; without an `fsync` of
/// the DIRECTORY after it, the rename itself is not durable, so a write that
/// RETURNED can be missing after a power loss. This module issued neither
/// previously while calling itself durable (measured with `strace` on
/// its own example: 5 renames, 0 fsyncs).
///
/// `error.InvalidName`: the last component is empty, `.` or `..`.
/// `error.NoSpaceLeft`: `sub_path` is over 900 bytes.
pub fn writeFileAtomic(io: std.Io, dir: std.Io.Dir, sub_path: []const u8, bytes: []const u8, opts: AtomicWriteOptions) !void {
    const slash = std.mem.lastIndexOfScalar(u8, sub_path, '/');
    const parent: []const u8 = if (slash) |i| (if (i == 0) "/" else sub_path[0..i]) else ".";
    const name = if (slash) |i| sub_path[i + 1 ..] else sub_path;
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.InvalidName;
    if (sub_path.len > 900) return error.NoSpaceLeft;

    var uniq_buf: [48]u8 = undefined; // "{pid}-{u64}" fits well inside 48
    const uniq = nextUniq(&uniq_buf);
    var tbuf: [1024]u8 = undefined;
    const tmp = if (slash) |i|
        try std.mem.print(&tbuf, "{s}/.{s}-{s}.part", .{ sub_path[0..i], name, uniq })
    else
        try std.mem.print(&tbuf, ".{s}-{s}.part", .{ name, uniq });

    {
        const f = try dir.createFile(io, tmp, .{ .truncate = true, .permissions = opts.permissions });
        errdefer {
            f.close(io);
            dir.deleteFile(io, tmp) catch {};
        }
        var wbuf: [64 * 1024]u8 = undefined;
        var fw = f.writer(io, &wbuf);
        try fw.interface.writeAll(bytes);
        try fw.interface.flush();
        if (opts.sync_file) try f.sync(io);
        f.close(io);
    }
    // From the rename on a cancel waits: a change already visible is made durable.
    const protection = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(protection);
    dir.rename(tmp, dir, sub_path, io) catch |e| {
        dir.deleteFile(io, tmp) catch {};
        return e;
    };
    if (opts.sync_dir) try syncDirAt(io, dir, parent);
}

/// `fsync` the directory `sub_path` (relative to `dir`), so a `rename` into
/// it is durable. It is re-opened with `.iterate = true`: std's default for a
/// plain directory handle is `O_PATH`, which cannot be fsynced at all
/// (`EBADF`). Same workaround as `kv`'s `FsStorage.vSyncDir`.
fn syncDirAt(io: std.Io, dir: std.Io.Dir, sub_path: []const u8) !void {
    if (builtin.is_test) _ = test_sync_dir_calls.fetchAdd(1, .monotonic);
    var d = try dir.openDir(io, sub_path, .{ .iterate = true });
    defer d.close(io);
    const as_file = std.Io.File{ .handle = d.handle, .flags = .{ .nonblocking = false } };
    try as_file.sync(io);
}

fn ensureDir(io: std.Io, path: []const u8) !void {
    return ensureDirMode(io, path, .default_dir);
}

fn ensureDirMode(io: std.Io, path: []const u8, mode: std.Io.File.Permissions) !void {
    std.Io.Dir.cwd().createDir(io, path, mode) catch |e| switch (e) {
        error.PathAlreadyExists => {},
        else => return e,
    };
}

fn nextUniq(buf: []u8) []const u8 {
    return nextUniqFor(linux.getpid(), buf);
}

/// `nextUniq`'s actual formula, with the pid injectable — so a test can
/// prove two different *pids* never collide without needing to fork a real
/// second process (pid is otherwise unobservable/unfakeable from within one
/// process, since `nextUniq` itself always asks the kernel for its own).
///
/// PID + process-local counter: makes the temp name unique across processes
/// too, not only within one — see the F2 disposition in the audit record.
/// Before this was the counter alone, and every process's atomic
/// starts at 0: two processes `putBytes`ing the same key concurrently
/// produced identical `.rec-0.part` / `.rec-1.part` / ... temp paths, so the
/// loser's `rename` target was already gone (`error.FileNotFound`) instead
/// of the documented last-write-wins.
fn nextUniqFor(pid: linux.pid_t, buf: []u8) []const u8 {
    const n = ingest_counter.fetchAdd(1, .monotonic);
    return std.mem.print(buf, "{d}-{d}", .{ pid, n }) catch unreachable; // fits in 40
}

// ── tests ──────────────────────────────────────────────────────────────────────

const t = std.testing;

/// Open a fresh store rooted in a throwaway tmpdir. Returns the store; caller
/// keeps `tmp` alive and cleans it up.
fn testStore(tmp: *std.testing.TmpDir, base_buf: []u8) !Store {
    const io = std.testing.io;
    const base = try std.mem.print(base_buf, ".zig-cache/tmp/{s}/store", .{&tmp.sub_path});
    return Store.init(io, base);
}

test "segmentSafe accepts kind/key names, rejects traversal" {
    try t.expect(segmentSafe("devices"));
    try t.expect(segmentSafe("2026-06-28.snap"));
    try t.expect(segmentSafe("dev_SN-001"));
    try t.expect(!segmentSafe(""));
    try t.expect(!segmentSafe(".."));
    try t.expect(!segmentSafe("."));
    try t.expect(!segmentSafe(".hidden"));
    try t.expect(!segmentSafe("a/b"));
    try t.expect(!segmentSafe("a b"));
    try t.expect(!segmentSafe("../etc/passwd"));
}

test "segmentSafe rejects traversal on every public entry point" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;

    try t.expectError(error.InvalidName, store.putBytes("..", "k", "x"));
    try t.expectError(error.InvalidName, store.putBytes("k", "../../etc/passwd", "x"));
    try t.expectError(error.InvalidName, store.getBytes(gpa, "..", "k"));
    try t.expectError(error.InvalidName, store.delete("k", "a/b"));
    try t.expectError(error.InvalidName, store.list(gpa, "."));
}

test "writeFileAtomic: writes and replaces a file at the caller's path, leaves no temp, syncs the directory" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    try tmp.dir.createDir(io, "state", .default_dir);

    const before = test_sync_dir_calls.load(.monotonic);
    try writeFileAtomic(io, tmp.dir, "state/targets.json", "[1]", .{});
    try writeFileAtomic(io, tmp.dir, "state/targets.json", "[1,2]", .{});
    try writeFileAtomic(io, tmp.dir, "top", "x", .{ .sync_dir = false });
    try t.expectEqual(before + 2, test_sync_dir_calls.load(.monotonic));

    var buf: [16]u8 = undefined;
    try t.expectEqualStrings("[1,2]", try tmp.dir.readFile(io, "state/targets.json", &buf));
    try t.expectEqualStrings("x", try tmp.dir.readFile(io, "top", &buf));

    // Only the file itself: no `.part` left behind in either directory.
    var d = try tmp.dir.openDir(io, "state", .{ .iterate = true });
    defer d.close(io);
    var it = d.iterate();
    var n: usize = 0;
    while (try it.next(io)) |e| : (n += 1) try t.expectEqualStrings("targets.json", e.name);
    try t.expectEqual(@as(usize, 1), n);
}

test "writeFileAtomic: an empty, `.` or `..` last component is InvalidName; a missing parent is an error, not created" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    for ([_][]const u8{ "", "a/", "..", "a/.", "a/.." }) |p|
        try t.expectError(error.InvalidName, writeFileAtomic(io, tmp.dir, p, "x", .{}));
    try t.expectError(error.FileNotFound, writeFileAtomic(io, tmp.dir, "nodir/f", "x", .{}));
    var long: [901]u8 = @splat('a');
    try t.expectError(error.NoSpaceLeft, writeFileAtomic(io, tmp.dir, &long, "x", .{}));
}

test "putBytes/getBytes/list/delete round-trip" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;

    // absent ⇒ null, not error
    try t.expect((try store.getBytes(gpa, "devices", "dev-1")) == null);

    try store.putBytes("devices", "dev-1", "hello device");
    try store.putBytes("devices", "dev-2", "hello device 2");
    try store.putBytes("hosts", "host-1", "unrelated kind");

    const got = (try store.getBytes(gpa, "devices", "dev-1")).?;
    defer gpa.free(got);
    try t.expectEqualStrings("hello device", got);

    // overwrite semantics
    try store.putBytes("devices", "dev-1", "rewritten");
    const got2 = (try store.getBytes(gpa, "devices", "dev-1")).?;
    defer gpa.free(got2);
    try t.expectEqualStrings("rewritten", got2);

    // list is scoped per kind and hides nothing but temps
    const keys = try store.list(gpa, "devices");
    defer {
        for (keys) |k| gpa.free(k);
        gpa.free(keys);
    }
    try t.expectEqual(@as(usize, 2), keys.len);

    // missing kind ⇒ empty, not error
    const none = try store.list(gpa, "nope");
    defer gpa.free(none);
    try t.expectEqual(@as(usize, 0), none.len);

    try t.expect(try store.delete("devices", "dev-1"));
    try t.expect(!try store.delete("devices", "dev-1")); // already gone
    try t.expect((try store.getBytes(gpa, "devices", "dev-1")) == null);
}

test "iterate/listPrefix/has/eraseKind: streaming keys, prefix filter, TTL-aware has, one-kind erase" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;
    var clk = ManualClock{ .now_ns = 1_000 };
    store.clock = clk.clock();

    // A missing kind: empty walk, has() false, eraseKind() 0.
    var none = try store.iterate("devices");
    try t.expect((try none.next()) == null);
    none.deinit();
    try t.expect(!try store.has("devices", "dev-1"));
    try t.expectEqual(@as(usize, 0), try store.eraseKind("devices"));

    try store.putBytes("devices", "dev-1", "a");
    try store.putBytes("devices", "dev-2", "b");
    try store.putBytes("devices", "host-1", "c");
    try store.putWithTTL("devices", "dev-ttl", "d", 500);
    try store.putBytes("other", "dev-9", "e");
    // A sidecar, a temp and a foreign name are never keys.
    try writeFileAtomic(std.testing.io, std.Io.Dir.cwd(), try std.mem.print(base_buf[128..], "{s}/devices/.dev-1-x.part", .{store.base}), "t", .{});
    try writeFileAtomic(std.testing.io, std.Io.Dir.cwd(), try std.mem.print(base_buf[128..], "{s}/devices/a b", .{store.base}), "f", .{});

    var it = try store.iterate("devices");
    var seen: usize = 0;
    while (try it.next()) |k| {
        try t.expect(segmentSafe(k));
        seen += 1;
    }
    it.deinit();
    try t.expectEqual(@as(usize, 4), seen); // dev-1 dev-2 host-1 dev-ttl (TTL is not a list filter)

    const pre = try store.listPrefix(gpa, "devices", "dev-");
    defer {
        for (pre) |k| gpa.free(k);
        gpa.free(pre);
    }
    try t.expectEqual(@as(usize, 3), pre.len);
    for (pre) |k| try t.expect(std.mem.startsWith(u8, k, "dev-"));

    try t.expect(try store.has("devices", "dev-1"));
    try t.expect(!try store.has("devices", "dev-3"));
    try t.expect(try store.has("devices", "dev-ttl"));
    clk.now_ns = 1_500; // deadline reached: has() agrees with getBytes()
    try t.expect(!try store.has("devices", "dev-ttl"));
    try t.expect((try store.getBytes(gpa, "devices", "dev-ttl")) == null);
    try t.expectError(error.InvalidName, store.has("devices", "../x"));
    try t.expectError(error.InvalidName, store.iterate(".."));
    try t.expectError(error.InvalidName, store.eraseKind("a/b"));

    try t.expectEqual(@as(usize, 4), try store.eraseKind("devices"));
    try t.expect(!try store.has("devices", "dev-1"));
    const left = try store.list(gpa, "devices");
    defer gpa.free(left);
    try t.expectEqual(@as(usize, 0), left.len);
    // The erased TTL record's sidecar went with it; the other kind is untouched.
    var pb: [256]u8 = undefined;
    try t.expectError(error.FileNotFound, std.Io.Dir.cwd().statFile(std.testing.io, try std.mem.print(&pb, "{s}/devices/.dev-ttl.expiry", .{store.base}), .{}));
    try t.expect(try store.has("other", "dev-9"));
}

test "createTemp/commit/discardTemp/openRecord: streamed write is invisible until commit, durable, TTL-aware read" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &base_buf);
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var clk = ManualClock{ .now_ns = 1_000 };
    store.clock = clk.clock();

    try t.expectError(error.InvalidName, store.createTemp("k", "../x", &[_]u8{}));
    try t.expect((try store.openRecord("docs", "a")) == null);

    // Two temps for the same key do not collide.
    var b1: [1024]u8 = undefined;
    var b2: [1024]u8 = undefined;
    const t1 = try store.createTemp("docs", "a", &b1);
    const t2 = try store.createTemp("docs", "a", &b2);
    try t.expect(!std.mem.eql(u8, t1.tmp, t2.tmp));
    {
        var wbuf: [64]u8 = undefined;
        var w = t1.file.writer(io, &wbuf);
        try w.interface.writeAll("hello, ");
        try w.interface.writeAll("streamed record");
        try w.interface.flush();
    }
    t1.file.close(io);
    t2.file.close(io);
    // Before commit: not a record, not listed.
    try t.expect(!try store.has("docs", "a"));
    const before = try store.list(gpa, "docs");
    defer gpa.free(before);
    try t.expectEqual(@as(usize, 0), before.len);

    const syncs = test_sync_dir_calls.load(.monotonic);
    try store.commit("docs", "a", t1.tmp);
    try t.expectEqual(syncs + 1, test_sync_dir_calls.load(.monotonic));
    store.discardTemp(t2.tmp);
    store.discardTemp(t2.tmp); // twice: still no error

    const got = (try store.getBytes(gpa, "docs", "a")).?;
    defer gpa.free(got);
    try t.expectEqualStrings("hello, streamed record", got);
    const f = (try store.openRecord("docs", "a")).?;
    var rbuf: [64]u8 = undefined;
    const n = try f.readPositionalAll(io, &rbuf, 0);
    f.close(io);
    try t.expectEqualStrings("hello, streamed record", rbuf[0..n]);

    // Only the record is left in the kind directory: both temps are gone.
    var pb: [256]u8 = undefined;
    var d = try std.Io.Dir.cwd().openDir(io, try std.mem.print(&pb, "{s}/docs", .{store.base}), .{ .iterate = true });
    defer d.close(io);
    var it = d.iterate();
    var files: usize = 0;
    while (try it.next(io)) |e| : (files += 1) try t.expectEqualStrings("a", e.name);
    try t.expectEqual(@as(usize, 1), files);

    // TTL: an expired record opens as absent, like getBytes.
    try store.putWithTTL("docs", "b", "x", 100);
    (try store.openRecord("docs", "b")).?.close(io);
    clk.now_ns = 1_100;
    try t.expect((try store.openRecord("docs", "b")) == null);
}

test "encodeKey/decodeKey: any bytes round-trip to a segmentSafe key, one encoding per input" {
    var eb: [128]u8 = undefined;
    var db: [128]u8 = undefined;
    try t.expectEqualStrings("dev-1.json", try encodeKey(&eb, "dev-1.json"));
    try t.expectEqualStrings("alice_40example.com", try encodeKey(&eb, "alice@example.com"));
    try t.expectEqualStrings("_2Ehidden", try encodeKey(&eb, ".hidden"));
    try t.expectEqualStrings("a_5Fb_2F.._20_FF", try encodeKey(&eb, "a_b/.. \xff"));
    try t.expectEqualStrings("_2E", try encodeKey(&eb, "."));
    try t.expectEqualStrings("_2E.", try encodeKey(&eb, ".."));
    try t.expectError(error.InvalidName, encodeKey(&eb, ""));
    // Length cap: 128 encoded bytes; 43 escaped bytes need 129.
    const esc42: [42]u8 = @splat('/');
    try t.expectEqual(@as(usize, 126), (try encodeKey(&eb, &esc42)).len);
    const esc43: [43]u8 = @splat('/');
    try t.expectError(error.NameTooLong, encodeKey(&eb, &esc43));
    var small: [2]u8 = undefined;
    try t.expectError(error.NameTooLong, encodeKey(&small, "/"));

    // Exhaustive over every 1- and 2-byte input: round-trip, segmentSafe,
    // and injective (decode is the inverse, so equal keys mean equal inputs).
    var raw: [2]u8 = undefined;
    for (0..256) |a| {
        raw[0] = @intCast(a);
        for (0..257) |b| {
            const in: []const u8 = if (b == 256) raw[0..1] else blk: {
                raw[1] = @intCast(b);
                break :blk raw[0..2];
            };
            const k = try encodeKey(&eb, in);
            try t.expect(segmentSafe(k));
            try t.expectEqualSlices(u8, in, try decodeKey(&db, k));
        }
    }

    // Non-canonical or malformed keys are refused, so no input has two keys.
    for ([_][]const u8{ "_41", "_2D", "a_2E", "_2e", "_G0", "_4", "ab_", "_5f", ".x", "" }) |bad|
        try t.expectError(error.InvalidName, decodeKey(&db, bad));
    try t.expectEqualStrings(".", try decodeKey(&db, "_2E")); // leading '.' must be escaped: canonical
    try t.expectError(error.NameTooLong, decodeKey(&small, "abc"));
}

test "importFile: copy keeps the source, move removes it, both durable and readable; file/dir permissions apply" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &base_buf);
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    store.file_permissions = .fromMode(0o600);
    store.dir_permissions = .fromMode(0o700);

    try tmp.dir.writeFile(io, .{ .sub_path = "src-a", .data = "copied bytes" });
    try tmp.dir.writeFile(io, .{ .sub_path = "src-b", .data = "moved bytes" });
    try t.expectError(error.InvalidName, store.importFile("docs", "a/b", tmp.dir, "src-a", .{}));
    try t.expectError(error.FileNotFound, store.importFile("docs", "x", tmp.dir, "missing", .{}));

    const syncs = test_sync_dir_calls.load(.monotonic);
    try store.importFile("docs", "a", tmp.dir, "src-a", .{});
    try store.importFile("docs", "b", tmp.dir, "src-b", .{ .move = true });
    try t.expectEqual(syncs + 2, test_sync_dir_calls.load(.monotonic));

    const a = (try store.getBytes(gpa, "docs", "a")).?;
    defer gpa.free(a);
    try t.expectEqualStrings("copied bytes", a);
    const b = (try store.getBytes(gpa, "docs", "b")).?;
    defer gpa.free(b);
    try t.expectEqualStrings("moved bytes", b);
    _ = try tmp.dir.statFile(io, "src-a", .{}); // copy: source stays
    try t.expectError(error.FileNotFound, tmp.dir.statFile(io, "src-b", .{})); // move: gone
    const keys = try store.list(gpa, "docs");
    defer {
        for (keys) |k| gpa.free(k);
        gpa.free(keys);
    }
    try t.expectEqual(@as(usize, 2), keys.len); // no temp left behind

    // Modes: a copied record and a putBytes record get file_permissions, the
    // kind directory dir_permissions (0o600/0o700 survive any usual umask).
    try store.putBytes("docs", "c", "x");
    var pb: [256]u8 = undefined;
    for ([_][]const u8{ "a", "c" }) |k| {
        const st = try std.Io.Dir.cwd().statFile(io, try std.mem.print(&pb, "{s}/docs/{s}", .{ store.base, k }), .{});
        try t.expectEqual(@as(std.posix.mode_t, 0o600), st.permissions.toMode() & 0o777);
    }
    const dst = try std.Io.Dir.cwd().statFile(io, try std.mem.print(&pb, "{s}/docs", .{store.base}), .{});
    try t.expectEqual(@as(std.posix.mode_t, 0o700), dst.permissions.toMode() & 0o777);
    // writeFileAtomic on its own honours the option too.
    try writeFileAtomic(io, tmp.dir, "state", "s", .{ .permissions = .fromMode(0o640) });
    const sst = try tmp.dir.statFile(io, "state", .{});
    try t.expectEqual(@as(std.posix.mode_t, 0o640), sst.permissions.toMode() & 0o777); // no write bits for group/other: any usual umask keeps it
}

test "durability: .full syncs the directory on every write/delete/commit, .data and .none never; results identical" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;
    for ([_]Store.Durability{ .full, .data, .none }) |d| {
        store.durability = d;
        const before = test_sync_dir_calls.load(.monotonic);
        try store.putBytes("k", "a", "1");
        try store.putManyBytes("k", &.{ .{ .key = "b", .bytes = "2" }, .{ .key = "c", .bytes = "3" } });
        var tb: [1024]u8 = undefined;
        const tf = try store.createTemp("k", "d", &tb);
        tf.file.close(std.testing.io);
        try store.commit("k", "d", tf.tmp);
        try t.expect(try store.delete("k", "a"));
        try t.expectEqual(@as(usize, 3), try store.eraseKind("k"));
        const syncs = test_sync_dir_calls.load(.monotonic) - before;
        // putBytes 1, putManyBytes 1, commit 1, delete 1, eraseKind 1.
        try t.expectEqual(@as(u32, if (d == .full) 5 else 0), syncs);
        try t.expect((try store.getBytes(gpa, "k", "b")) == null);
    }
}

test "review 2026-11-01: importFile refuses a directory or symlink, CAS over an expired record leaves it readable, openRecord on a directory is IsDir" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &base_buf);
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var clk = ManualClock{ .now_ns = 1_000 };
    store.clock = clk.clock();

    try tmp.dir.createDir(io, "srcdir", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = "real", .data = "r" });
    try tmp.dir.symLink(io, "real", "link", .{});
    for ([_]bool{ false, true }) |move| {
        try t.expectError(error.NotAFile, store.importFile("k", "d", tmp.dir, "srcdir", .{ .move = move }));
        try t.expectError(error.NotAFile, store.importFile("k", "l", tmp.dir, "link", .{ .move = move }));
    }
    _ = try tmp.dir.statFile(io, "srcdir", .{}); // nothing was moved
    try t.expect(!try store.has("k", "d"));

    try store.putWithTTL("k", "e", "old", 10);
    clk.now_ns = 2_000; // expired, not swept
    const v = try store.casPutBytes(gpa, "k", "e", "new", null);
    try t.expectEqual(versionOf("new"), v);
    const got = (try store.getBytes(gpa, "k", "e")) orelse return error.TestUnexpectedResult;
    defer gpa.free(got);
    try t.expectEqualStrings("new", got);

    var pb: [256]u8 = undefined;
    try std.Io.Dir.cwd().createDir(io, try std.mem.print(&pb, "{s}/k/adir", .{store.base}), .default_dir);
    try t.expectError(error.IsDir, store.openRecord("k", "adir"));
}

test "atomicity-by-construction: a stray .part temp is invisible to list/get" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const io = std.testing.io;
    const gpa = std.testing.allocator;

    try store.putBytes("devices", "dev-1", "live record");

    // simulate a torn/abandoned ingest: write a hidden temp directly into the
    // kind dir, exactly like an in-flight `putBytes` that never reached rename.
    var pbuf: [768]u8 = undefined;
    const kind_dir = try std.mem.print(&pbuf, "{s}/devices", .{store.base});
    var tbuf: [800]u8 = undefined;
    const stray = try std.mem.print(&tbuf, "{s}/.dev-2-crashed.part", .{kind_dir});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = stray, .data = "half-written garbage" });

    // the stray temp's name is not even a valid key (leading dot) — rejected,
    // not silently treated as absent
    try t.expectError(error.InvalidName, store.getBytes(gpa, "devices", ".dev-2-crashed.part"));

    // and it is hidden from list
    const keys = try store.list(gpa, "devices");
    defer {
        for (keys) |k| gpa.free(k);
        gpa.free(keys);
    }
    try t.expectEqual(@as(usize, 1), keys.len);
    try t.expectEqualStrings("dev-1", keys[0]);

    // the live record is untouched
    const got = (try store.getBytes(gpa, "devices", "dev-1")).?;
    defer gpa.free(got);
    try t.expectEqualStrings("live record", got);
}

const TestRecord = struct {
    id: []const u8,
    count: u32,
};

test "typed JSON: put/get round-trip" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try t.expect((try store.get(TestRecord, arena, "records", "r1")) == null);

    try store.put(gpa, TestRecord, "records", "r1", .{ .id = "r1", .count = 7 });
    const rec = (try store.get(TestRecord, arena, "records", "r1")).?;
    try t.expectEqualStrings("r1", rec.id);
    try t.expectEqual(@as(u32, 7), rec.count);

    // overwrite
    try store.put(gpa, TestRecord, "records", "r1", .{ .id = "r1", .count = 8 });
    const rec2 = (try store.get(TestRecord, arena, "records", "r1")).?;
    try t.expectEqual(@as(u32, 8), rec2.count);
}

test "iterateTyped: one record at a time with a reset arena, prefix filter, skipped count, missing kind" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;
    try store.put(gpa, TestRecord, "records", "a1", .{ .id = "a1", .count = 1 });
    try store.put(gpa, TestRecord, "records", "a2", .{ .id = "a2", .count = 2 });
    try store.put(gpa, TestRecord, "records", "b1", .{ .id = "b1", .count = 3 });
    try store.putBytes("records", "a3", "{not json");

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    var it = try store.iterateTyped(TestRecord, "records");
    defer it.deinit();
    var sum: u64 = 0;
    var n: usize = 0;
    while (try it.next(arena_state.allocator())) |e| {
        try t.expectEqualStrings(e.value.id, e.key);
        sum += e.value.count;
        n += 1;
        _ = arena_state.reset(.retain_capacity); // only the current record is alive
    }
    try t.expectEqual(@as(usize, 3), n);
    try t.expectEqual(@as(u64, 6), sum);
    try t.expectEqual(@as(usize, 1), it.skipped);

    var pit = try store.iterateTypedPrefix(TestRecord, "records", "a");
    defer pit.deinit();
    var pn: usize = 0;
    while (try pit.next(arena_state.allocator())) |_| pn += 1;
    try t.expectEqual(@as(usize, 2), pn);
    try t.expectEqual(@as(usize, 1), pit.skipped);

    var none = try store.iterateTyped(TestRecord, "nope");
    defer none.deinit();
    try t.expect((try none.next(arena_state.allocator())) == null);
    try t.expectError(error.InvalidName, store.iterateTyped(TestRecord, "../x"));
}

test "listTyped: parses every record, tolerantly skips corrupt JSON, reports count" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try store.put(gpa, TestRecord, "records", "r1", .{ .id = "r1", .count = 1 });
    try store.put(gpa, TestRecord, "records", "r2", .{ .id = "r2", .count = 2 });
    // corrupt: not valid JSON for TestRecord at all
    try store.putBytes("records", "r3", "{not json");
    // corrupt: valid JSON but wrong shape (missing required fields)
    try store.putBytes("records", "r4", "{\"unexpected\":true}");

    const result = try store.listTyped(TestRecord, arena, "records");
    try t.expectEqual(@as(usize, 2), result.items.len);
    try t.expectEqual(@as(usize, 2), result.skipped);

    var seen1 = false;
    var seen2 = false;
    for (result.items) |r| {
        if (std.mem.eql(u8, r.id, "r1")) seen1 = true;
        if (std.mem.eql(u8, r.id, "r2")) seen2 = true;
    }
    try t.expect(seen1);
    try t.expect(seen2);

    // missing kind ⇒ empty, zero skipped, not an error
    const none = try store.listTyped(TestRecord, arena, "nope");
    try t.expectEqual(@as(usize, 0), none.items.len);
    try t.expectEqual(@as(usize, 0), none.skipped);
}

// ── TTL / expiry ─────────────────────────────────────────────────────────

/// Injectable fake clock (mirrors the sibling `idempotency` module's test
/// pattern) so TTL tests are deterministic instead of racing the wall clock.
const ManualClock = struct {
    now_ns: i64 = 0,
    fn clock(mc: *ManualClock) Clock {
        return .{ .ctx = mc, .nowFn = read };
    }
    fn read(ctx: ?*anyopaque) i64 {
        const mc: *ManualClock = @ptrCast(@alignCast(ctx.?));
        return mc.now_ns;
    }
};

test "putWithTTL: present before the deadline, absent (via get) after — but list still sees the unswept file" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &base_buf);
    var clk = ManualClock{ .now_ns = 1_000 };
    store.clock = clk.clock();
    const gpa = std.testing.allocator;

    try store.putWithTTL("sessions", "s1", "alive", 500); // deadline = 1500

    // just before the deadline: still present
    clk.now_ns = 1_499;
    {
        const got = (try store.getBytes(gpa, "sessions", "s1")).?;
        defer gpa.free(got);
        try t.expectEqualStrings("alive", got);
    }

    // at (>=) the deadline: get/getBytes report it absent...
    clk.now_ns = 1_500;
    try t.expect((try store.getBytes(gpa, "sessions", "s1")) == null);

    // ...but expiry is read-only: the file is still physically there until a
    // sweep, which `list` (a raw directory scan) faithfully reports — this
    // is the documented get-vs-list visibility split, not a bug.
    const keys = try store.list(gpa, "sessions");
    defer {
        for (keys) |k| gpa.free(k);
        gpa.free(keys);
    }
    try t.expectEqual(@as(usize, 1), keys.len);
    try t.expectEqualStrings("s1", keys[0]);
}

test "edges pinned by the 2026-10-04 mutation run" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &base_buf);
    var clk = ManualClock{ .now_ns = 1_000 };
    store.clock = clk.clock();
    const gpa = std.testing.allocator;

    // `segmentSafe`: 1..128 bytes.
    try t.expect(segmentSafe(strRepeat("k", 128)));
    try t.expect(!segmentSafe(strRepeat("k", 129)));

    // `putManyBytes` validates EVERY key before writing any (a bad key late
    // in the batch must not leave the earlier ones written, nor escape the
    // kind directory).
    try t.expectError(error.InvalidName, store.putManyBytes("batch", &.{
        .{ .key = "ok", .bytes = "1" },
        .{ .key = "../evil", .bytes = "2" },
    }));
    try t.expect((try store.getBytes(gpa, "batch", "ok")) == null);

    // `putBytes` doc: "Call `delete` first ... to avoid inheriting a stale
    // expiry" -- so `delete` must remove the `.expiry` sidecar too.
    try store.putWithTTL("s", "k", "old", 10);
    _ = try store.delete("s", "k");
    try store.putBytes("s", "k", "new");
    clk.now_ns = 1_000_000;
    {
        const got = (try store.getBytes(gpa, "s", "k")).?;
        defer gpa.free(got);
        try t.expectEqualStrings("new", got);
    }

    // The sidecar is a decimal text file; a trailing newline (an edited or
    // `echo`-written deadline) still parses -- `readExpiry` trims it.
    try store.putWithTTL("s", "e", "v", 10);
    var pbuf: [900]u8 = undefined;
    const sidecar = try store.sidecarPath(&pbuf, "s", "e", ".expiry");
    try std.Io.Dir.cwd().writeFile(std.testing.io, .{ .sub_path = sidecar, .data = "5\n" });
    try t.expect((try store.getBytes(gpa, "s", "e")) == null);

    // `list` reports records (regular files), not a subdirectory.
    var dbuf: [640]u8 = undefined;
    const kdir = try store.kindDir(&dbuf, "s");
    var sbuf: [700]u8 = undefined;
    try std.Io.Dir.cwd().createDir(std.testing.io, try std.mem.print(&sbuf, "{s}/sub", .{kdir}), .default_dir);
    const keys = try store.list(gpa, "s");
    defer {
        for (keys) |k| gpa.free(k);
        gpa.free(keys);
    }
    for (keys) |k| try t.expect(!std.mem.eql(u8, k, "sub"));

    // `version_seed` doc: "filestor" as bytes, so a `Version` is stable across
    // restarts -- pinned against the bytes, not against itself.
    try t.expectEqual(std.hash.Wyhash.hash(std.mem.readInt(u64, "filestor", .big), "abc"), versionOf("abc"));
}

test "sweep: removes only expired keys, leaves live-TTL and no-TTL keys untouched, returns the count" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &base_buf);
    var clk = ManualClock{ .now_ns = 1_000 };
    store.clock = clk.clock();
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try store.putWithTTL("cache", "expired-1", "old-1", 100); // deadline 1100
    try store.putWithTTL("cache", "expired-2", "old-2", 100); // deadline 1100
    try store.putWithTTL("cache", "still-live", "fresh", 10_000); // deadline 11000
    try store.putBytes("cache", "no-ttl", "forever"); // never expires

    clk.now_ns = 1_200; // past 1100, well before 11000

    const swept = try store.sweep(arena, "cache");
    try t.expectEqual(@as(usize, 2), swept);

    // expired keys are now GONE (not just get-hidden) — list confirms
    const keys = try store.list(arena, "cache");
    try t.expectEqual(@as(usize, 2), keys.len);

    try t.expect((try store.getBytes(gpa, "cache", "expired-1")) == null);
    try t.expect((try store.getBytes(gpa, "cache", "expired-2")) == null);
    {
        const live = (try store.getBytes(gpa, "cache", "still-live")).?;
        defer gpa.free(live);
        try t.expectEqualStrings("fresh", live);
    }
    {
        const perm = (try store.getBytes(gpa, "cache", "no-ttl")).?;
        defer gpa.free(perm);
        try t.expectEqualStrings("forever", perm);
    }

    // a second sweep is a no-op — nothing left to reap
    try t.expectEqual(@as(usize, 0), try store.sweep(arena, "cache"));
}

test "ttl=false: getBytes never opens the .expiry sidecar (observable via a corrupt sidecar the default path would choke on)" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &base_buf);
    store.ttl = false;
    const io = std.testing.io;
    const gpa = std.testing.allocator;

    try store.putBytes("sessions", "s1", "alive");

    // Write a sidecar directly (bypassing putWithTTL) as a DIRECTORY, not a
    // file — not a merely non-numeric string, because F6 made a
    // corrupt-but-parseable-shape sidecar (non-numeric text, overflow, …)
    // tolerated as "no TTL" rather than erroring (see the F6 test below), so
    // that shape no longer distinguishes "opened and tolerated" from "never
    // opened". Opening/reading a directory where a regular file is expected
    // still fails a different way, which F6's tolerance does not swallow.
    var pbuf: [900]u8 = undefined;
    const sidecar_path = try store.sidecarPath(&pbuf, "sessions", "s1", ".expiry");
    try std.Io.Dir.cwd().createDir(io, sidecar_path, .default_dir);

    const got = (try store.getBytes(gpa, "sessions", "s1")).?;
    defer gpa.free(got);
    try t.expectEqualStrings("alive", got);

    // Control: the identical store with ttl=true (the default) DOES open the
    // sidecar and fails on it — proving the opt-out above genuinely skipped
    // the probe rather than happening to tolerate it. The failure must not
    // be one of the two shapes F6 now tolerates (InvalidCharacter/Overflow),
    // or this control would no longer be proving what it claims to.
    var control = store;
    control.ttl = true;
    if (control.getBytes(gpa, "sessions", "s1")) |_| {
        return error.TestUnexpectedResult; // ttl=true must fail opening a directory as the sidecar
    } else |err| {
        try t.expect(err != error.InvalidCharacter and err != error.Overflow);
    }
}

test "putWithTTL refuses with error.TtlDisabled on a ttl=false store — no sidecar the store would then never check" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &base_buf);
    store.ttl = false;
    const gpa = std.testing.allocator;

    try t.expectError(error.TtlDisabled, store.putWithTTL("sessions", "s3", "nope", 500));

    // No record and no sidecar were created by the refused call.
    try t.expect((try store.getBytes(gpa, "sessions", "s3")) == null);
    var pbuf: [900]u8 = undefined;
    const sidecar_path = try store.sidecarPath(&pbuf, "sessions", "s3", ".expiry");
    try t.expectError(error.FileNotFound, std.Io.Dir.cwd().openFile(std.testing.io, sidecar_path, .{}));
}

test "ttl=false hazard, still reachable: a record TTL'd BEFORE the store opted out keeps being served past its deadline" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &base_buf);
    var clk = ManualClock{ .now_ns = 1_000 };
    store.clock = clk.clock();
    const gpa = std.testing.allocator;

    // ttl is still true here — this is the only way a `.expiry` sidecar can
    // come to exist at all now that putWithTTL refuses outright on a
    // ttl=false store (see the test above). Models a store TTL'd under one
    // configuration and later reconfigured, or a sidecar left by a
    // differently configured writer sharing the same base.
    try store.putWithTTL("sessions", "s2", "still-around", 500); // deadline 1500
    clk.now_ns = 2_000; // well past the deadline, never swept

    // Default (ttl=true): correctly reports it as absent.
    try t.expect((try store.getBytes(gpa, "sessions", "s2")) == null);

    // Opted out AFTER the sidecar already existed: the exact same on-disk
    // state, but getBytes resurrects the expired record instead of
    // reporting it absent — the one hazard `ttl = false` still carries,
    // since it cannot retroactively erase a pre-existing sidecar.
    store.ttl = false;
    const got = (try store.getBytes(gpa, "sessions", "s2")).?;
    defer gpa.free(got);
    try t.expectEqualStrings("still-around", got);

    // sweep is unaffected by the flag — it still reaps the expired record.
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    try t.expectEqual(@as(usize, 1), try store.sweep(arena_state.allocator(), "sessions"));
}

// ── ETag / version CAS ───────────────────────────────────────────────────

test "casPutBytes: create requires expected=null, update requires the current version, else VersionMismatch" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // "create" with a nonsense expected version on an absent key: mismatch
    try t.expectError(error.VersionMismatch, store.casPutBytes(arena, "accounts", "a1", "v1", 0xdead_beef));

    // "create" (expected=null ⇒ must not exist) succeeds
    const v1 = try store.casPutBytes(arena, "accounts", "a1", "v1", null);

    // creating again with expected=null now fails: it exists now
    try t.expectError(error.VersionMismatch, store.casPutBytes(arena, "accounts", "a1", "v1-again", null));

    // update with the correct current version succeeds, version changes
    const v2 = try store.casPutBytes(arena, "accounts", "a1", "v2", v1);
    try t.expect(v1 != v2);

    // update with the now-stale v1 fails
    try t.expectError(error.VersionMismatch, store.casPutBytes(arena, "accounts", "a1", "v3-stale", v1));

    // final state is v2, the rejected v3-stale write never landed
    const got = (try store.getBytes(gpa, "accounts", "a1")).?;
    defer gpa.free(got);
    try t.expectEqualStrings("v2", got);

    // getBytesVersioned reports a version matching what a fresh put returns
    const roundtrip = (try store.getBytesVersioned(arena, "accounts", "a1")).?;
    try t.expectEqual(v2, roundtrip.version);
    try t.expectEqual(versionOf("v2"), roundtrip.version);
}

test "positive control: plain putBytes silently loses a concurrent update; casPutBytes catches the same race" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // ── without CAS: two "writers" read the same base state, then both
    // write — the second plain putBytes silently clobbers the first with no
    // error, which is exactly the lost-update bug CAS exists to prevent.
    try store.putBytes("counters", "c1", "base");
    const r1 = (try store.getBytesVersioned(arena, "counters", "c1")).?; // writer 1's read
    const r2 = (try store.getBytesVersioned(arena, "counters", "c1")).?; // writer 2's read (same base)
    try t.expectEqual(r1.version, r2.version);

    try store.putBytes("counters", "c1", "writer-1-update"); // writer 1 commits
    try store.putBytes("counters", "c1", "writer-2-update"); // writer 2 clobbers, unaware

    const lost = (try store.getBytes(gpa, "counters", "c1")).?;
    defer gpa.free(lost);
    try t.expectEqualStrings("writer-2-update", lost); // writer-1's update: gone, silently, no error

    // ── same scenario with casPutBytes: writer 2's write is keyed off its
    // stale read and is rejected instead of clobbering writer 1's commit.
    try store.putBytes("counters", "c2", "base");
    const s1 = (try store.getBytesVersioned(arena, "counters", "c2")).?;
    const s2 = (try store.getBytesVersioned(arena, "counters", "c2")).?;

    _ = try store.casPutBytes(arena, "counters", "c2", "writer-1-update", s1.version); // writer 1 commits
    try t.expectError( // writer 2's stale-version write is rejected, not silently applied
        error.VersionMismatch,
        store.casPutBytes(arena, "counters", "c2", "writer-2-update", s2.version),
    );

    const safe = (try store.getBytes(gpa, "counters", "c2")).?;
    defer gpa.free(safe);
    try t.expectEqualStrings("writer-1-update", safe); // writer-1's commit survives, uncorrupted
}

// ── cross-process advisory locking ──────────────────────────────────────

test "lockKey: exclusive flock actually contends between independent file descriptors on the same path" {
    // A second, independent `openFile` of the exact same lock path stands in
    // for "a second process opening it" — flock contention is scoped to the
    // open file description, not to this process, so this genuinely
    // exercises the same kernel behavior a second process would hit.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const io = std.testing.io;

    var kl = try store.lockKey("locks", "resource-1");

    var pbuf: [900]u8 = undefined;
    const lock_path = try store.sidecarPath(&pbuf, "locks", "resource-1", ".lock");
    const rival = try std.Io.Dir.cwd().openFile(io, lock_path, .{});
    defer rival.close(io);

    // held by `kl` ⇒ the rival's non-blocking attempt must fail
    try t.expect(!(try rival.tryLock(io, .exclusive)));

    kl.unlock();

    // released ⇒ the rival can now get it
    try t.expect(try rival.tryLock(io, .exclusive));
    rival.unlock(io);
}

fn testSleepNs(ns: u64) void {
    var req: std.posix.timespec = .{
        .sec = @intCast(ns / std.time.ns_per_s),
        .nsec = @intCast(ns % std.time.ns_per_s),
    };
    var rem: std.posix.timespec = undefined;
    while (std.posix.errno(std.posix.system.nanosleep(&req, &rem)) == .INTR) req = rem;
}

/// Monotonic ns, for timing how long a test blocked (never for TTL — that
/// uses `Store.clock`, wall-clock, injected via `ManualClock`).
fn testMonoNs() i64 {
    var ts: std.posix.timespec = undefined;
    if (std.posix.errno(std.posix.system.clock_gettime(.MONOTONIC, &ts)) != .SUCCESS) return 0;
    return @as(i64, @intCast(ts.sec)) * std.time.ns_per_s + @as(i64, @intCast(ts.nsec));
}

/// The handshake between the lock holder and the waiter, so the test asserts
/// a *happens-before* relation rather than a stopwatch reading.
///
/// The old version of this test slept 20 ms to "give the thread a head start"
/// and then asserted `elapsed >= hold_ns / 2`. Both halves are wall-clock bets:
/// on a loaded machine the holder may not have the lock yet when the waiter
/// starts (so the waiter sails through and the assertion fires on a *correct*
/// implementation), and a descheduled waiter can inflate `elapsed` without
/// having blocked on anything. It flaked exactly that way during a full-suite
/// run with three other builds going.
const LockHandshake = struct {
    /// The holder has the flock. Published before the waiter is allowed to
    /// start, so "the lock was held when casPutBytes was called" is a fact.
    held: std.atomic.Value(bool) = .init(false),
    /// The waiter is about to call `casPutBytes`. The holder waits for this
    /// before starting its hold window, so the window always covers the call.
    waiter_started: std.atomic.Value(bool) = .init(false),
    /// The waiter's `casPutBytes` has returned.
    waiter_done: std.atomic.Value(bool) = .init(false),
    /// Sampled by the holder immediately before it unlocks: true means the
    /// waiter completed *while the lock was still held*, i.e. it never blocked.
    waiter_done_before_release: bool = false,
    /// Published by the holder immediately before it unlocks.
    released: std.atomic.Value(bool) = .init(false),
};

fn spinUntil(flag: *std.atomic.Value(bool)) void {
    while (!flag.load(.acquire)) testSleepNs(200 * std.time.ns_per_us);
}

/// Test-thread body: take the per-key lock, tell the waiter it may start, hold
/// for `hold_ns` *after* the waiter has begun, then release.
fn holdLockThenRelease(store: Store, hold_ns: u64, hs: *LockHandshake) void {
    var kl = store.lockKey("accounts", "a-locked") catch return;
    hs.held.store(true, .release);
    spinUntil(&hs.waiter_started);
    testSleepNs(hold_ns);
    // Read the waiter's completion flag while the lock is still ours: if it is
    // already set, `casPutBytes` did not block on this lock at all.
    hs.waiter_done_before_release = hs.waiter_done.load(.acquire);
    hs.released.store(true, .release);
    kl.unlock();
}

test "casPutBytes actually blocks on a lock held by another thread (real cross-holder serialization, not just tryLock contention)" {
    // casPutBytes acquires `lockKey` internally (blocking flock). The intent
    // is to prove a *real cross-holder* block — a second process-level flock
    // holder, not just a `tryLock` that returns false — so a refactor that
    // dropped the `lockKey` call would be caught.
    //
    // Proved by ordering, not by a stopwatch: the holder publishes "I have the
    // lock" before the waiter is allowed to call, and samples "has the waiter
    // finished?" while it still holds it. See `LockHandshake`.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    try store.putBytes("accounts", "a-locked", "base");
    const base_version = versionOf("base");

    const hold_ns: u64 = 150 * std.time.ns_per_ms;
    var hs = LockHandshake{};
    const th = try std.Thread.spawn(.{}, holdLockThenRelease, .{ store, hold_ns, &hs });

    // Not a sleep: wait until the holder has *actually* acquired the flock.
    spinUntil(&hs.held);

    hs.waiter_started.store(true, .release);
    const start_ns = testMonoNs();
    _ = try store.casPutBytes(arena, "accounts", "a-locked", "cas-write", base_version);
    const elapsed_ns: u64 = @intCast(testMonoNs() - start_ns);
    hs.waiter_done.store(true, .release);
    th.join();

    // Two independent order checks, no timing threshold anywhere:
    //
    //  1. The waiter observed the release. `released` is stored before
    //     `unlock()`, and the waiter can only take the lock after that unlock,
    //     so a `casPutBytes` that returns without the flag set never waited.
    //  2. The holder, still holding the lock, did not see the waiter finish.
    //     A `casPutBytes` that skipped `lockKey` would have completed in
    //     microseconds, well inside the hold window.
    //
    // Neither depends on how fast the machine is: the hold window is opened
    // *after* `waiter_started` and closed only by the holder, so load can only
    // make the test wait longer, never make it fail.
    try t.expect(hs.released.load(.acquire));
    try t.expect(!hs.waiter_done_before_release);
    // Kept as diagnostics only — never asserted on.
    if (elapsed_ns < hold_ns / 4) {
        std.debug.print(
            "note: casPutBytes returned after {d} ns (hold window {d} ns)\n",
            .{ elapsed_ns, hold_ns },
        );
    }

    const got = (try store.getBytes(gpa, "accounts", "a-locked")).?;
    defer gpa.free(got);
    try t.expectEqualStrings("cas-write", got);
}

// ── A1 fix campaign, ─────────────────────────────────────────

test "F1: delete durably syncs the directory, not just unlinkat — putBytes still syncs its own dir too" {
    // `test_sync_dir_calls` is a single process-wide counter shared by every
    // test in this binary (zig test runs them all in one process) — snapshot
    // it as a baseline and compare deltas, never assume it starts at 0.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);

    const before_put = test_sync_dir_calls.load(.monotonic);
    try store.putBytes("devices", "dev-1", "hello");
    // one record write -> one directory fsync (the file fsync inside
    // writeFileAtomicIn is not counted here, only syncDir calls)
    try t.expectEqual(@as(u32, 1), test_sync_dir_calls.load(.monotonic) - before_put);

    const before_delete = test_sync_dir_calls.load(.monotonic);
    try t.expect(try store.delete("devices", "dev-1"));
    // RED before the fix: this delta was 0 (delete never called
    // syncDir at all — measured externally via strace as 40 unlinkat, 0
    // fsync across 20 deletes). GREEN now: exactly 1, same shape as putBytes.
    try t.expectEqual(@as(u32, 1), test_sync_dir_calls.load(.monotonic) - before_delete);
}

test "F2: two different pids (simulating two real processes, whose ingest_counter both start at 0) never produce the same temp name" {
    // Two independent processes each have their own zero-initialized
    // `ingest_counter` — that IS the mechanism `nextUniqFor` closes over by
    // taking the pid as a parameter (real `nextUniq` always passes its own
    // real pid; a test cannot fake that from inside one process, so it goes
    // through `nextUniqFor` directly instead to supply two DIFFERENT pids,
    // reproducing exactly what two real processes' first N calls look like).
    var collisions: u32 = 0;
    const trials = 2000;
    var i: u32 = 0;
    while (i < trials) : (i += 1) {
        ingest_counter.store(0, .monotonic); // process A's counter, fresh
        var buf_a: [48]u8 = undefined;
        const a = nextUniqFor(1111, &buf_a);
        ingest_counter.store(0, .monotonic); // process B's counter, fresh
        var buf_b: [48]u8 = undefined;
        const b = nextUniqFor(2222, &buf_b);
        if (std.mem.eql(u8, a, b)) collisions += 1;
    }
    // GREEN: 0/2000 — the pid prefix differs ("1111-0" vs "2222-0", etc.)
    // even though both processes' counters produce the identical sequence
    // 0, 1, 2, ... The next test pins the RED number this replaced.
    try t.expectEqual(@as(u32, 0), collisions);
}

test "F2 mutation control: the pre-fix shape (counter only, no pid) DOES collide 2000/2000 under the same reset simulation" {
    // Same reproduction as above, but calling the OLD formula directly
    // (counter alone) to pin the exact RED number the fix closed, without
    // needing to check out the pre-fix commit.
    const oldNextUniq = struct {
        fn f(buf: []u8, counter: *std.atomic.Value(u64)) []const u8 {
            const n = counter.fetchAdd(1, .monotonic);
            return std.mem.print(buf, "{d}", .{n}) catch unreachable;
        }
    }.f;
    var counter: std.atomic.Value(u64) = .init(0);
    var collisions: u32 = 0;
    const trials = 2000;
    var i: u32 = 0;
    while (i < trials) : (i += 1) {
        counter.store(0, .monotonic);
        var buf_a: [24]u8 = undefined;
        const a = oldNextUniq(&buf_a, &counter);
        counter.store(0, .monotonic);
        var buf_b: [24]u8 = undefined;
        const b = oldNextUniq(&buf_b, &counter);
        if (std.mem.eql(u8, a, b)) collisions += 1;
    }
    try t.expectEqual(@as(u32, 2000), collisions);
}

test "F3: sweep does not lockKey (or leave a .lock file behind for) a key that was never a candidate" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // 20 records, none ever TTL'd.
    var buf: [16]u8 = undefined;
    var idx: u32 = 0;
    while (idx < 20) : (idx += 1) {
        const key = try std.mem.print(&buf, "k{d}", .{idx});
        try store.putBytes("nottl", key, "x");
    }

    const swept = try store.sweep(arena, "nottl");
    try t.expectEqual(@as(usize, 0), swept);

    // Raw directory scan (unlike `list`, does not hide hidden files) — this
    // is the audit's own measurement shape: 500 records / 0 TTL / one sweep
    // that reaped 0 still left 500 `.lock` files (1000 total) before the
    // fix. Here: 20 records in, 20 files out — GREEN means no `.lock` grew.
    var dbuf: [640]u8 = undefined;
    const dir_path = try std.mem.print(&dbuf, "{s}/nottl", .{store.base});
    var dir = try std.Io.Dir.cwd().openDir(store.io, dir_path, .{ .iterate = true });
    defer dir.close(store.io);
    var total: usize = 0;
    var it = dir.iterate();
    while (try it.next(store.io)) |entry| {
        if (entry.kind != .file) continue;
        total += 1;
    }
    // RED before the fix: 40 (20 records + 20 `.lock` files created by the
    // unconditional pre-delete lockKey). GREEN now: 20.
    try t.expectEqual(@as(usize, 20), total);
}

test "F4: crash between putWithTTL's two writes is fail-closed (no record), not fail-open (a permanent one)" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &base_buf);
    var clk = ManualClock{ .now_ns = 1_000 };
    store.clock = clk.clock();
    const gpa = std.testing.allocator;

    // Simulate a crash right after the FIRST of putWithTTL's two internal
    // writes by calling that first step directly and stopping — this is
    // exactly the state a real crash would leave on disk, without needing
    // to actually kill the process mid-call.
    //
    // New order: sidecar first. A crash after only the sidecar
    // write leaves no record at all.
    try store.writeExpiryAt("sessions", "crash-key", clk.now_ns +| 500);
    try t.expect((try store.getBytes(gpa, "sessions", "crash-key")) == null);

    // Old (pre-fix) order: record first. A crash after only the record
    // write left a record with NO deadline ever written — i.e. permanent,
    // the exact fail-open bug F4 reported. Reproduced directly (not by
    // reverting putWithTTL) to pin the contrast the reorder fixed.
    try store.putBytes("sessions", "old-order-crash-key", "permanent-by-accident");
    const resurrected = (try store.getBytes(gpa, "sessions", "old-order-crash-key")).?;
    defer gpa.free(resurrected);
    try t.expectEqualStrings("permanent-by-accident", resurrected);
    // No `.expiry` sidecar exists for it — under the OLD order this key,
    // meant to be short-lived, in fact never expires at all.
    var pbuf: [900]u8 = undefined;
    const sidecar_path = try store.sidecarPath(&pbuf, "sessions", "old-order-crash-key", ".expiry");
    try t.expectError(error.FileNotFound, std.Io.Dir.cwd().openFile(std.testing.io, sidecar_path, .{}));

    // Positive control: an uninterrupted putWithTTL still round-trips.
    try store.putWithTTL("sessions", "clean", "alive", 500);
    const clean = (try store.getBytes(gpa, "sessions", "clean")).?;
    defer gpa.free(clean);
    try t.expectEqualStrings("alive", clean);
}

test "F5: putManyBytes syncs the directory once per batch, not once per record — records still all readable" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const gpa = std.testing.allocator;

    const n = 20;
    var keybuf: [n][8]u8 = undefined;
    var entries: [n]Store.Entry = undefined;
    for (0..n) |i| {
        entries[i] = .{
            .key = std.mem.print(&keybuf[i], "k{d}", .{i}) catch unreachable,
            .bytes = "batched",
        };
    }

    test_sync_dir_calls.store(0, .monotonic);
    for (entries) |e| try store.putBytes("individually", e.key, e.bytes);
    const per_record_syncs = test_sync_dir_calls.load(.monotonic);
    try t.expectEqual(@as(u32, n), per_record_syncs);

    test_sync_dir_calls.store(0, .monotonic);
    try store.putManyBytes("batched", &entries);
    const batch_syncs = test_sync_dir_calls.load(.monotonic);
    // RED-equivalent (what calling putBytes n times costs): n directory
    // fsyncs. GREEN: putManyBytes over the same n records costs exactly 1 —
    // per the audit's own breakdown the directory fsync is roughly half of
    // durable-write cost, so this removes very close to (n-1)/n of that
    // half for a batch of n.
    try t.expectEqual(@as(u32, 1), batch_syncs);

    for (entries) |e| {
        const got = (try store.getBytes(gpa, "batched", e.key)).?;
        defer gpa.free(got);
        try t.expectEqualStrings("batched", got);
    }
}

test "F6: a corrupt .expiry sidecar is treated as no-TTL, not propagated as a read error on an otherwise-healthy record" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var base_buf: [256]u8 = undefined;
    const store = try testStore(&tmp, &base_buf);
    const io = std.testing.io;
    const gpa = std.testing.allocator;

    const shapes = [_][]const u8{
        "not-a-number",
        "",
        "99999999999999999999999999",
        "12 34",
        "\x00\x00",
    };
    var buf: [16]u8 = undefined;
    for (shapes, 0..) |shape, i| {
        const key = try std.mem.print(&buf, "k{d}", .{i});
        try store.putBytes("sessions", key, "still readable");
        var pbuf: [900]u8 = undefined;
        const sidecar_path = try store.sidecarPath(&pbuf, "sessions", key, ".expiry");
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = sidecar_path, .data = shape });

        // RED before the fix: each of these propagated error.InvalidCharacter
        // or error.Overflow out of getBytes. GREEN now: the record reads back
        // exactly as if it had never been TTL'd.
        const got = (try store.getBytes(gpa, "sessions", key)).?;
        defer gpa.free(got);
        try t.expectEqualStrings("still readable", got);
    }

    // Positive control: a well-formed but already-past sidecar still expires
    // the record — the tolerant path above did not disable TTL altogether.
    var store2 = store;
    var clk = ManualClock{ .now_ns = 1_000 };
    store2.clock = clk.clock();
    try store2.putWithTTL("sessions", "well-formed", "bye", 100); // deadline 1100
    clk.now_ns = 2_000;
    try t.expect((try store2.getBytes(gpa, "sessions", "well-formed")) == null);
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
    _ = @import("fuzz_test.zig");
    _ = @import("mutation_test.zig");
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

fn deleteTtlRecord(store: Store) !void {
    try std.testing.expect(try store.delete("k", "a"));
}

fn putTtlRecord(store: Store) !void {
    try store.putWithTTL("k", "b", "new", std.time.ns_per_hour);
}

test "a cancel arriving mid-operation leaves no half of a record and its expiry" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &buf);
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var hooked = store;
    hooked.io = Arrival.hook();

    // Arrives at the delete of the sidecar, after the record's: a sidecar left
    // behind would expire the next plain `putBytes` of the key.
    try store.putWithTTL("k", "a", "old", 0);
    try cancelArrivesAt(1, deleteTtlRecord, .{hooked});
    try store.putBytes("k", "a", "again");
    try std.testing.expectEqualStrings("again", (try store.getBytes(arena.allocator(), "k", "a")).?);

    // Arrives at the second rename, the record's: a deadline without it would
    // fall on the old bytes.
    try store.putBytes("k", "b", "old");
    try cancelArrivesAt(1, putTtlRecord, .{hooked});
    try std.testing.expectEqualStrings("new", (try store.getBytes(arena.allocator(), "k", "b")).?);
}

fn casPutOverExpired(store: Store) !void {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    _ = try store.casPutBytes(arena.allocator(), "k", "c", "new", null);
}

fn writeOneFile(io: std.Io, dir: std.Io.Dir) !void {
    try writeFileAtomic(io, dir, "f", "x", .{});
}

fn eraseInterrupted(store: Store) !void {
    try std.testing.expectError(error.Canceled, store.eraseKind("k"));
    std.testing.io.recancel();
}

test "a cancel arriving mid-operation: casPutBytes, putWithTTL and writeFileAtomic finish the change" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &buf);
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var hooked = store;
    hooked.io = Arrival.hook();

    // Arrives at the delete of the expired record's sidecar.
    try store.putWithTTL("k", "c", "old", 0);
    try cancelArrivesAt(0, casPutOverExpired, .{hooked});
    try std.testing.expectEqualStrings("new", (try store.getBytes(arena.allocator(), "k", "c")).?);

    // Arrives at the first rename, the sidecar's: the record follows.
    try store.putBytes("k", "b", "old");
    try cancelArrivesAt(0, putTtlRecord, .{hooked});
    try std.testing.expectEqualStrings("new", (try store.getBytes(arena.allocator(), "k", "b")).?);

    try cancelArrivesAt(0, writeOneFile, .{ Arrival.hook(), tmp.dir });
    var got: [4]u8 = undefined;
    try std.testing.expectEqualStrings("x", try tmp.dir.readFile(std.testing.io, "f", &got));
}

test "a cancel arriving inside eraseKind takes the sidecar with its record" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &buf);
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var hooked = store;
    hooked.io = Arrival.hook();

    try store.putWithTTL("k", "e", "old", 0);
    try cancelArrivesAt(0, eraseInterrupted, .{hooked});
    // A sidecar left behind would expire this record at once.
    try store.putBytes("k", "e", "again");
    try std.testing.expectEqualStrings("again", (try store.getBytes(arena.allocator(), "k", "e")).?);
}

/// Test aid: the cancel request arrives at the second open of a file.
const AtSecondOpen = struct {
    var opens: usize = 0;
    var vtable: std.Io.VTable = undefined;

    fn hook() std.Io {
        vtable = std.testing.io.vtable.*;
        vtable.dirOpenFile = dirOpenFile;
        return .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    }

    fn dirOpenFile(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8, options: std.Io.Dir.OpenFileOptions) std.Io.File.OpenError!std.Io.File {
        opens += 1;
        if (opens == 2) std.testing.io.vtable.recancel(userdata);
        return std.testing.io.vtable.dirOpenFile(userdata, dir, path, options);
    }
};

fn sweepOne(store: Store) !void {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqual(@as(usize, 1), try store.sweep(arena.allocator(), "k"));
}

test "a cancel arriving at sweep's second look at the deadline does not stop the removal" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &buf);
    var hooked = store;
    hooked.io = AtSecondOpen.hook();
    AtSecondOpen.opens = 0;

    try store.putWithTTL("k", "s", "old", 0);
    const Task = struct {
        fn run(s: Store) anyerror!void {
            const tio = std.testing.io;
            // Take the cancel, so that the hook can arm it again.
            while (true) tio.sleep(.fromSeconds(1), .awake) catch break;
            try sweepOne(s);
            try std.testing.expectError(error.Canceled, tio.checkCancel());
        }
    };
    var task = try std.testing.io.concurrent(Task.run, .{hooked});
    try task.cancel(std.testing.io);
}

test "an entry without a type is asked about, and a canceled question is not a missing record" {
    const Hook = struct {
        var vtable: std.Io.VTable = undefined;

        fn dirRead(userdata: ?*anyopaque, r: *std.Io.Dir.Reader, out: []std.Io.Dir.Entry) std.Io.Dir.Reader.Error!usize {
            const n = try std.testing.io.vtable.dirRead(userdata, r, out);
            for (out[0..n]) |*e| e.kind = .unknown;
            return n;
        }

        fn canceledStat(_: ?*anyopaque, _: std.Io.Dir, _: []const u8, _: std.Io.Dir.StatFileOptions) std.Io.Dir.StatFileError!std.Io.File.Stat {
            return error.Canceled;
        }
    };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    var store = try testStore(&tmp, &buf);
    try store.putBytes("k", "a", "x");

    Hook.vtable = std.testing.io.vtable.*;
    Hook.vtable.dirRead = Hook.dirRead;
    var hooked = store;
    hooked.io = .{ .userdata = std.testing.io.userdata, .vtable = &Hook.vtable };
    {
        var it = try hooked.iterate("k");
        defer it.deinit();
        try std.testing.expectEqualStrings("a", (try it.next()).?);
    }
    Hook.vtable.dirStatFile = Hook.canceledStat;
    var it = try hooked.iterate("k");
    defer it.deinit();
    try std.testing.expectError(error.Canceled, it.next());
}
