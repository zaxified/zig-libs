// SPDX-License-Identifier: MIT
//! The `du` traversal: walk a directory tree, `lstat` every entry, and
//! accumulate what it occupies — per subdirectory and in total.
//!
//! ## Where the traversal comes from
//!
//! `std.Io.Dir` in 0.16 offers `walk` and `walkSelectively`. This module
//! uses `walkSelectively` rather than hand-rolling a walker, and the choice
//! is not laziness — `walk` specifically would have been wrong:
//!
//!   * `walk` descends into every directory it finds, the moment it finds
//!     it. A one-filesystem boundary (`du -x`) is a decision made *between*
//!     seeing a directory and entering it, and only `walkSelectively`'s
//!     explicit `enter` provides that seam.
//!   * When `enter` fails — an unreadable directory, the single most
//!     ordinary failure a real `du` meets — nothing has been pushed, so the
//!     walk simply carries on in the parent. That is exactly `du`'s
//!     "complain and continue" behaviour, for free. With `walk`, the same
//!     failure surfaces from `next` and the caller cannot tell it apart
//!     from a failure to read the directory it was already inside.
//!   * `Walker.Entry` hands over the *open containing directory* plus a
//!     basename, which is what `stat.lstatAt` wants: one `fstatat` against
//!     an fd, instead of re-resolving every component of the path for every
//!     file, and no `PATH_MAX` ceiling on how deep a tree may be.
//!
//! What a hand-rolled walker would have added is a duplicate of std's stack
//! and name-buffer bookkeeping. What it would NOT have added is any of the
//! above.
//!
//! ⚠ One `walkSelectively` sharp edge this module has to work around:
//! `enter` refuses any entry whose `kind` is not `.directory`, and `kind`
//! comes from `getdents`' `d_type`, which several filesystems answer as
//! `.unknown`. A traversal that trusted it would silently never descend on
//! those. This module classifies from the `lstat` it performs anyway and
//! re-labels the entry before entering.

const std = @import("std");
const stat = @import("stat.zig");
const parallel = @import("parallel.zig");

const Allocator = std.mem.Allocator;

/// Everything one subtree occupies, in both of the units `du` can report.
///
/// **Both are always computed, in the same pass.** `du` makes this an
/// either/or flag (`--apparent-size`), but the two numbers come from two
/// fields of the same `lstat` — computing one and discarding the other buys
/// nothing, and forcing a caller to choose in advance means a caller that
/// wants both must walk the tree twice. Keeping both is also the only way
/// a caller can *see* the difference, which for a sparse file, a
/// tail-packed small file or a transparently compressed one is the whole
/// story.
pub const Totals = struct {
    /// Sum of `st_blocks * 512` — real allocation. This is what plain `du`
    /// reports.
    allocated_bytes: u64 = 0,
    /// Sum of `st_size` over everything that is **not a directory** — the
    /// apparent size, what `du --apparent-size` reports. For a sparse file
    /// this exceeds that file's `allocated_bytes` by the size of the hole.
    ///
    /// ⚠ **Directories contribute 0 here, and that is not an oversight.**
    /// A directory's own `st_size` is the size of the filesystem's index
    /// structure for it (4096 on ext4 for an empty one, a handful of bytes
    /// on tmpfs) — a property of the filesystem, not of "the data in this
    /// tree", which is what an apparent size is asking about. Both real
    /// implementations agree: measured here, `du --apparent-size -B1` and
    /// uutils' `du` each report `0` for an empty ext4 directory whose
    /// `st_size` is 4096, and both count symlinks, FIFOs and regular files
    /// by their `st_size` in the same run. Neither tool's documentation
    /// states this, so it is recorded as measured behaviour rather than
    /// cited. Including directories here — the obvious first
    /// implementation, and the one this module shipped for about an hour —
    /// makes every apparent-size total disagree with `du` by the sum of
    /// every directory's `st_size` in the tree.
    ///
    /// `allocated_bytes`, by contrast, DOES include directories: a
    /// directory really does occupy the blocks it occupies.
    apparent_bytes: u64 = 0,
    /// Number of entries whose sizes are included above.
    entries: u64 = 0,

    /// Internal: shared with `parallel.zig`.
    pub fn add(self: *Totals, other: Totals) void {
        self.allocated_bytes +|= other.allocated_bytes;
        self.apparent_bytes +|= other.apparent_bytes;
        self.entries +|= other.entries;
    }

    /// Internal: shared with `parallel.zig`.
    pub fn addEntry(self: *Totals, s: stat.FileStat) void {
        self.allocated_bytes +|= s.allocatedBytes();
        // See the `apparent_bytes` doc comment for why a directory's
        // st_size is excluded from this one sum and only this one.
        if (!s.isDir()) self.apparent_bytes +|= s.size;
        self.entries +|= 1;
    }
};

/// The result of one `scan`.
pub const Report = struct {
    /// The whole tree, root included.
    total: Totals = .{},
    /// The four kind counters below count exactly what was *counted*, so
    /// they always sum to `total.entries`. An entry dropped by hard-link
    /// de-duplication or by the one-filesystem boundary appears in neither,
    /// only in its own counter further down.
    directories: u64 = 0,
    regular_files: u64 = 0,
    symlinks: u64 = 0,
    /// Sockets, FIFOs, device nodes — counted, like `du` counts them, but
    /// tracked separately so a caller can see they were there.
    other: u64 = 0,
    /// Entries skipped because another link to the same `(dev, ino)` was
    /// already counted. Zero unless the tree actually contains hard links.
    hard_links_skipped: u64 = 0,
    /// Allocation that `hard_links_skipped` entries would have added had
    /// they been counted — i.e. exactly the difference between this scan
    /// and the same scan with `count_hard_links = true`.
    hard_link_bytes_skipped: u64 = 0,
    /// Entries — of any kind, not only directories — excluded because
    /// `one_file_system` was set and they live on a different device. They
    /// contribute nothing to any total; see `Options.one_file_system`.
    other_filesystems_skipped: u64 = 0,
    /// Directories `Options.should_descend` answered `.skip` or `.exclude`
    /// for. A `.skip` directory is also in `directories` and `total`; an
    /// `.exclude` one is only here.
    directories_pruned: u64 = 0,
    /// Entries that could not be stat'd or directories that could not be
    /// opened. Every one of them was also passed to `Options.on_error`.
    /// A nonzero value here is what a `du`-shaped tool turns into exit 1.
    errors: u64 = 0,
};

/// Called once per failure. Infallible on purpose: this is the reporting
/// channel for something that has already gone wrong, and a reporting
/// channel that can itself fail turns one failure into two.
///
/// `context` is carried through untouched — a bare function pointer with no
/// context forces a caller to keep its state in a file-scope global, which
/// is a defect this collection has paid for before.
pub const ErrorSink = struct {
    context: ?*anyopaque = null,
    func: *const fn (context: ?*anyopaque, path: []const u8, err: anyerror) void,

    fn report(self: ErrorSink, path: []const u8, err: anyerror) void {
        self.func(self.context, path, err);
    }
};

/// Called once per directory, after everything below it has been counted —
/// so subdirectories arrive before their parents and the scan root arrives
/// last. That is `du`'s own output order, and it is a consequence of the
/// traversal rather than a sort applied afterwards.
///
/// `path` is relative to the scan root, and is the empty string for the
/// root itself. It is borrowed: valid only for the duration of the call.
pub const DirSink = struct {
    context: ?*anyopaque = null,
    func: *const fn (context: ?*anyopaque, path: []const u8, depth: u32, totals: Totals) SinkError!void,

    fn report(self: DirSink, path: []const u8, depth: u32, totals: Totals) SinkError!void {
        return self.func(self.context, path, depth, totals);
    }
};

/// What a `FileSink` is told an entry is, by the same classification as the `Report` counters.
pub const FileKind = enum {
    /// `Report.regular_files`.
    regular,
    /// `Report.symlinks` (the link itself, never its target).
    symlink,
    /// `Report.other`: sockets, FIFOs, device nodes.
    other,
};

/// Called once per counted entry that is not a directory: `du -a`'s extra lines. `totals` is that
/// one entry's own contribution (`entries == 1`), so `du -a`'s size column is `allocated_bytes` and
/// `du -a --apparent-size`'s is `apparent_bytes`. An entry dropped by hard-link de-duplication or
/// by the one-filesystem boundary is not reported, exactly as it is not counted (`du -a` prints a
/// multiply linked file once, under whichever link it met first; `Options.count_hard_links` prints
/// every link). Called before the directory that holds it is reported to the `DirSink`.
///
/// `path` is relative to the scan root and borrowed (valid for the call); `depth` is 1 for a child
/// of the root. A scan root that is itself not a directory (`du FILE`) is reported to the
/// `DirSink` only, as one line, so that `-a` does not print it twice.
/// With `Options.threads != 1` the order among files and directories follows the walk (see SPEC
/// "Parallel traversal") and the callback still never runs concurrently.
pub const FileSink = struct {
    context: ?*anyopaque = null,
    func: *const fn (context: ?*anyopaque, path: []const u8, depth: u32, kind: FileKind, totals: Totals) SinkError!void,
};

/// The `FileKind` of a stat result that is not a directory.
pub fn fileKind(s: stat.FileStat) FileKind {
    if (s.isSymLink()) return .symlink;
    if (s.isRegular()) return .regular;
    return .other;
}

/// What `Options.should_descend` decides about one directory.
pub const Descend = enum {
    /// Enter it: the normal case.
    yes,
    /// Count the directory itself (its own size, one entry, reported to
    /// `on_directory` with just that) but never open it: `du -d N`'s shape.
    skip,
    /// Drop it as if it were not there — not counted, not reported, never
    /// opened: `du --exclude`'s shape.
    exclude,
};

/// Asked once per directory below the scan root, after the directory's own
/// `lstat` and the one-filesystem check and before it is opened — so a
/// subtree answered `.skip`/`.exclude` costs no `open`, no listing and no
/// `lstat` of anything inside it (a post-hoc filter over `DirSink` cannot
/// avoid those). `path` is relative to the scan root and borrowed;
/// `depth` is 1 for a child of the root. Files are not asked about.
///
/// With `Options.threads != 1` it is still never called concurrently.
pub const DescendFilter = struct {
    context: ?*anyopaque = null,
    func: *const fn (context: ?*anyopaque, path: []const u8, depth: u32) Descend,
};

/// A `DirSink` may fail (it usually writes somewhere). It reports that as
/// one closed error rather than `anyerror`, and keeps the detail in its own
/// `context` where the caller can retrieve it — so `scan`'s error set stays
/// something a caller can exhaustively switch on.
pub const SinkError = error{SinkFailed};

pub const Options = struct {
    /// `du` counts a file with more than one link only once per traversal,
    /// keyed by `(st_dev, st_ino)`; `du --count-links` turns that off. The
    /// default here matches `du`'s default, because a caller comparing a
    /// number against `du`'s will otherwise disagree on any tree that has
    /// ever seen a backup tool, a package manager or `cp -l`.
    ///
    /// Directories are never de-duplicated even when this is `true` — they
    /// cannot be hard-linked, and `du` does not check them either.
    count_hard_links: bool = false,
    /// `du -x`: exclude anything that lives on a different device from the
    /// scan root — not counted at all, not just not descended into.
    ///
    /// ⚠ **The two reference implementations disagree here, and this
    /// follows GNU.** Measured on a fixture with a `tmpfs` mount and a
    /// bind-mounted file inside a `tmpfs` tree:
    ///
    ///   * a cross-device *directory*: GNU `du -x` and uutils `du -x` both
    ///     drop it entirely — no line, and its own 4096 bytes excluded from
    ///     the parent's total. An implementation that merely declines to
    ///     descend, and still counts the mount point itself, disagrees with
    ///     both by the size of every boundary directory.
    ///   * a cross-device *file* (a bind-mounted file, the only way to get
    ///     one): GNU `du -x` drops it too — total 4096 where the plain run
    ///     said 65536. uutils `du -x` keeps it, applying the boundary to
    ///     directories only. This module follows GNU: `-x` means one
    ///     filesystem, and a file on another device is on another
    ///     filesystem regardless of how it got there.
    ///
    /// The rule is applied where `fts` applies `FTS_XDEV` — while building
    /// the directory listing, before `du` itself ever sees the entry — so a
    /// filtered entry also never joins the hard-link set.
    one_file_system: bool = false,
    /// Which stat backend to use. `null` probes once per scan. Overriding
    /// it is for tests and for a caller that already knows.
    backend: ?stat.Backend = null,
    on_error: ?ErrorSink = null,
    on_directory: ?DirSink = null,
    /// `du -a`: also report every counted non-directory entry; see `FileSink`. `null` (the
    /// default) reports none and costs nothing.
    on_file: ?FileSink = null,
    /// Prune predicate; see `DescendFilter`. `null` enters everything.
    should_descend: ?DescendFilter = null,
    /// Workers for the traversal, the calling thread included. `1` (the
    /// default) is the sequential walk; `0` means one per logical CPU; any
    /// other count walks directories concurrently through `std.Io` (the
    /// `Io` decides how many threads it really has — fewer only makes the
    /// run slower). The `Report` is identical to the sequential one; what
    /// may differ is documented in SPEC "Parallel traversal": the order of
    /// sibling directories at the sinks, and which link of a multiply linked
    /// file is the one counted. Every callback still runs one at a time.
    /// At most 1024 workers are started, whatever the number says.
    ///
    /// The sequential walk (`1`) holds one descriptor per level of the tree.
    /// A directory deeper than the process's descriptor limit allows cannot be
    /// opened: it is counted in `Report.errors` (and passed to `on_error`) and
    /// its content is missing from the totals. `du` reopens instead.
    threads: u32 = 1,
};

pub const ScanError = error{
    OutOfMemory,
    SinkFailed,
} || stat.StatError || std.Io.Dir.OpenError;

/// Scan `path`, resolved against `base`.
///
/// A `path` that is not a directory is not an error: it is stat'd and
/// reported on its own, which is what `du FILE` does.
///
/// Partial failure is the normal case, not an exception. An entry that
/// cannot be stat'd and a directory that cannot be opened are both counted
/// in `Report.errors`, passed to `Options.on_error`, and stepped over — the
/// scan still returns a total for everything it could read. Only a failure
/// on the scan root itself, and running out of memory, are fatal. That is
/// `du`'s behaviour (one stderr line per failure, exit 1, totals still
/// printed) and it is the behaviour the rest of this collection's
/// filesystem and `/proc` parsers already have.
pub fn scanAt(
    gpa: Allocator,
    io: std.Io,
    base: std.Io.Dir,
    path: []const u8,
    options: Options,
) ScanError!Report {
    const backend = options.backend orelse stat.detect();

    var report: Report = .{};

    // Same check `stat.lstatPath` makes, and for the same reason: an
    // embedded NUL is where `toPosixPath` either asserts (safety-checked
    // builds) or silently truncates the path (ReleaseFast) rather than
    // erroring — see `stat.StatError.InvalidPath`'s doc comment.
    if (std.mem.findScalar(u8, path, 0) != null) return error.InvalidPath;
    const path_z = std.posix.toPosixPath(path) catch return error.NameTooLong;
    const root_stat = try stat.lstatAt(backend, base.handle, &path_z);

    var links: std.AutoHashMapUnmanaged(stat.Id, void) = .empty;
    defer links.deinit(gpa);

    if (!root_stat.isDir()) {
        // `du FILE`. No traversal, no hard-link set: a single entry cannot
        // be a duplicate of anything.
        classify(&report, root_stat);
        report.total.addEntry(root_stat);
        if (options.on_directory) |sink| try sink.report("", 0, report.total);
        return report;
    }

    var dir = try base.openDir(io, path, .{ .iterate = true, .follow_symlinks = false });
    defer dir.close(io);

    if (options.threads != 1) return parallel.walk(gpa, io, dir, root_stat, backend, options, null);

    var walker = try dir.walkSelectively(gpa);
    defer {
        // `SelectiveWalker.deinit` frees its lists and closes nothing: every
        // directory still entered when the scan fails (a sink, out of
        // memory, a cancelation) is left first. `leave` closes all but the
        // root, which is `dir` above.
        while (walker.stack.items.len > 0) walker.leave(io);
        walker.deinit();
    }

    // Frame paths exist only to be handed to a sink; with neither sink set,
    // nothing can ever read them. See the note at the `dupe` below.
    const track_paths = options.on_directory != null or options.on_error != null;

    var frames: std.ArrayList(Frame) = .empty;
    defer frames.deinit(gpa);
    // The path of the deepest open directory. Every frame's path is a prefix
    // of it, so this one buffer holds them all.
    var path_buf: std.ArrayList(u8) = .empty;
    defer path_buf.deinit(gpa);

    {
        var root_totals: Totals = .{};
        root_totals.addEntry(root_stat);
        classify(&report, root_stat);
        try frames.append(gpa, .{ .path_len = 0, .totals = root_totals });
    }
    const root_device = root_stat.device();

    while (true) {
        const maybe_entry = walker.next(io) catch |err| {
            // `next` pops the directory it failed on, so the walk continues
            // in its parent — the depth bookkeeping below re-synchronises
            // by itself on the next entry. Out of memory is the one thing
            // that is not a per-entry problem.
            if (err == error.OutOfMemory) return error.OutOfMemory;
            // A cancelation is delivered once: counted as one more
            // unreadable directory it would be lost.
            if (err == error.Canceled) return error.Canceled;
            report.errors += 1;
            // The deepest directory still open is where `next` was reading.
            if (options.on_error) |sink| sink.report(path_buf.items, err);
            continue;
        };
        const entry = maybe_entry orelse break;
        const depth: u32 = @intCast(entry.depth());

        // Everything deeper than this entry's parent has finished.
        while (frames.items.len > depth) try closeFrame(&frames, &path_buf, options.on_directory);
        std.debug.assert(frames.items.len == depth);
        const parent = &frames.items[depth - 1];

        const st = stat.lstatAt(backend, entry.dir.handle, entry.basename) catch |err| {
            report.errors += 1;
            if (options.on_error) |sink| sink.report(entry.path, err);
            continue;
        };

        // The one-filesystem boundary, applied before anything else looks
        // at this entry: a filtered-out entry is not counted, not reported
        // to the directory sink, and never enters the hard-link set —
        // because in `fts` (which is what `du` walks with) `FTS_XDEV`
        // filters during the directory build, so `du` never sees it at all.
        // Applying it to EVERY kind, not just directories, is deliberate
        // and is the one place the two reference implementations disagree:
        // see `Options.one_file_system`.
        if (options.one_file_system and st.device() != root_device) {
            report.other_filesystems_skipped += 1;
            continue;
        }

        // The prune predicate, before anything is opened. `.exclude` drops
        // the directory as `du --exclude` does; `.skip` keeps it as an
        // entry and only declines to descend (handled at the `enter` below).
        var pruned = false;
        if (st.isDir()) if (options.should_descend) |f| switch (f.func(f.context, entry.path, depth)) {
            .yes => {},
            .skip => pruned = true,
            .exclude => {
                report.directories_pruned += 1;
                continue;
            },
        };

        // Hard-link de-duplication, exactly where `du` does it: only for
        // non-directories with more than one link, so an ordinary tree pays
        // nothing for the hash map at all.
        if (!options.count_hard_links and !st.isDir() and st.nlink > 1) {
            const gop = try links.getOrPut(gpa, st.id());
            if (gop.found_existing) {
                report.hard_links_skipped += 1;
                report.hard_link_bytes_skipped +|= st.allocatedBytes();
                continue;
            }
        }

        classify(&report, st);

        if (!st.isDir()) {
            if (options.on_file) |sink| {
                var one: Totals = .{};
                one.addEntry(st);
                try sink.func(sink.context, entry.path, depth, fileKind(st), one);
            }
            parent.totals.addEntry(st);
            continue;
        }

        // A directory. Its own size belongs to its own subtotal, which then
        // rolls into the parent when the frame closes.
        var sub: Totals = .{};
        sub.addEntry(st);

        // `enter` insists on `kind == .directory`, and `kind` comes from
        // `d_type`, which some filesystems report as `.unknown`. The stat
        // above already knows the truth, so say so.
        if (pruned) {
            report.directories_pruned += 1;
            if (options.on_directory) |sink| try sink.report(entry.path, depth, sub);
            parent.totals.add(sub);
            continue;
        }

        var dir_entry = entry;
        dir_entry.kind = .directory;
        walker.enter(io, dir_entry) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            if (err == error.Canceled) return error.Canceled;
            // The ordinary case: an unreadable directory. It is counted —
            // it is a real entry with a real size — and not descended.
            report.errors += 1;
            if (options.on_error) |sink| sink.report(entry.path, err);
            if (options.on_directory) |sink| try sink.report(entry.path, depth, sub);
            parent.totals.add(sub);
            continue;
        };

        // ⚠ TOCTOU, and the reason this check exists. The decision to
        // descend was made from the `lstat` above, which carries
        // `AT_SYMLINK_NOFOLLOW`; `enter` then performs a SECOND, independent
        // name resolution — `std.Io.Dir.SelectiveWalker.enter` calls
        // `openDir(..., .{ .iterate = true })`, and `OpenOptions
        // .follow_symlinks` defaults to TRUE, so that `openat` carries no
        // `O_NOFOLLOW`. Rename a directory away and a symlink into its place
        // between the two calls and the walk descends the symlink, out of the
        // scan root. `one_file_system` does not help: the boundary was
        // evaluated on the entry that no longer exists, not on the directory
        // that was opened.
        //
        // Measured before this check, against an attacker looping
        // `renameat2(RENAME_EXCHANGE)` over a directory and a symlink: the
        // scan escaped its root on **1108 of 4000 runs** (27 %), reporting
        // 17,297,408 bytes for a 512,000-byte tree — with `Report.errors`
        // sitting at **0** throughout, so nothing told the caller the answer
        // was about a different tree. SPEC's "Symlinks: never followed" was
        // true of the `lstat` and false of the `openat` one line later.
        //
        // std gives `enter` no `OpenOptions` seam, so what was opened is
        // re-identified instead — the answer GNU `fts` reaches in
        // `fts_safe_changedir`. The directory fd is pinned, so `"."`
        // resolves inside it and cannot be raced in turn.
        const opened_dir = walker.stack.items[walker.stack.items.len - 1].iter.reader.dir;
        if (!openedAsExpected(backend, opened_dir.handle, st.id())) {
            walker.leave(io);
            report.errors += 1;
            if (options.on_error) |sink| sink.report(entry.path, error.DirectoryChanged);
            if (options.on_directory) |sink| try sink.report(entry.path, depth, sub);
            parent.totals.add(sub);
            continue;
        }

        // Only the part below the parent's path is new. One buffer for all
        // frames keeps this linear in the depth: a copy per open directory
        // was O(depth^2) live bytes (1 GB at depth 30000).
        if (track_paths) try path_buf.appendSlice(gpa, entry.path[path_buf.items.len..]);
        try frames.append(gpa, .{ .path_len = path_buf.items.len, .totals = sub });
    }

    while (frames.items.len > 1) try closeFrame(&frames, &path_buf, options.on_directory);

    const root_frame = frames.pop().?;
    report.total = root_frame.totals;
    if (options.on_directory) |sink| try sink.report("", 0, root_frame.totals);

    return report;
}

/// Scan a path resolved against the current working directory (or an
/// absolute path).
pub fn scanPath(gpa: Allocator, io: std.Io, path: []const u8, options: Options) ScanError!Report {
    return scanAt(gpa, io, .cwd(), path, options);
}

/// One frame per directory currently open, indexed by depth: frame 0 is the
/// scan root. `path_len` is how much of `scanAt`'s shared path buffer is this
/// directory's path — a copy, because `Walker.Entry.path` is invalidated by
/// the next `next` call and a frame outlives many of those.
const Frame = struct {
    path_len: usize,
    totals: Totals,
};

/// Finish the deepest open directory: hand its subtotal to the sink, then
/// roll it into its parent. Never called on the root frame — the root is
/// closed by `scan` itself, after the loop, so that its subtotal is also
/// the `Report.total`.
fn closeFrame(frames: *std.ArrayList(Frame), path_buf: *std.ArrayList(u8), sink: ?DirSink) SinkError!void {
    const f = frames.pop().?;
    const depth: u32 = @intCast(frames.items.len);
    if (sink) |s| try s.report(path_buf.items[0..f.path_len], depth, f.totals);
    const parent = &frames.items[frames.items.len - 1];
    parent.totals.add(f.totals);
    path_buf.shrinkRetainingCapacity(parent.path_len);
}

/// Is the directory now open at `handle` the one the descent decision was
/// made on? A failure to stat it is a mismatch, never a pass: the point is
/// to descend only into something whose identity was confirmed.
///
/// Extracted from `scanAt` so the comparison has a test — the branch that
/// uses it is reachable only under a live race.
pub fn openedAsExpected(backend: stat.Backend, handle: i32, expected: stat.Id) bool {
    const opened_st = stat.lstatAt(backend, handle, ".") catch return false;
    return std.meta.eql(opened_st.id(), expected);
}

pub fn classify(report: *Report, s: stat.FileStat) void {
    if (s.isDir()) {
        report.directories +|= 1;
    } else if (s.isSymLink()) {
        report.symlinks +|= 1;
    } else if (s.isRegular()) {
        report.regular_files +|= 1;
    } else {
        report.other +|= 1;
    }
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const builtin = @import("builtin");
const linux = std.os.linux;

test "Totals: every accumulation saturates rather than wrapping" {
    // TEETH for SPEC's "every total saturates rather than wraps (`+|=`)".
    // That was true of `FileStat.allocatedBytes`, which has a maxInt test,
    // and untested at every accumulation site here: turning the `+|=` in
    // `Totals.add` and `Totals.addEntry` into `+%=` left the whole suite
    // green. `entries` was a plain `+=` besides — a saturating claim with a
    // silent exception in it.
    const max = std.math.maxInt(u64);
    var t: Totals = .{ .allocated_bytes = max, .apparent_bytes = max, .entries = max };
    t.add(.{ .allocated_bytes = 4096, .apparent_bytes = 4096, .entries = 1 });
    try testing.expectEqual(max, t.allocated_bytes);
    try testing.expectEqual(max, t.apparent_bytes);
    try testing.expectEqual(max, t.entries);

    var u: Totals = .{ .allocated_bytes = max, .apparent_bytes = max, .entries = max };
    u.addEntry(.{
        .mode = linux.S.IFREG | 0o644,
        .nlink = 1,
        .size = max,
        .blocks = max,
        .dev_major = 0,
        .dev_minor = 0,
        .ino = 1,
    });
    try testing.expectEqual(max, u.allocated_bytes);
    try testing.expectEqual(max, u.apparent_bytes);
    try testing.expectEqual(max, u.entries);
}

/// The fixture every traversal test below is built on, mirroring the tree
/// used to diff this module against real `du`:
///
///   plain/data.bin      5000 bytes of real content
///   sparse/hole.img     1 MiB apparent, one block allocated
///   links/a/orig.bin    20000 bytes, hard-linked as links/b/same.bin
///   syms/valid.lnk      symlink to ../plain/data.bin (never followed)
///   syms/loop.lnk       symlink to `..` — a directory, and a cycle if followed
///   empty/              an empty directory
///   odd/pipe            a FIFO (a kind that is neither file, dir nor symlink)
///
/// The unreadable directory is created only by the test that needs it, so
/// that every other test's `cleanup` can delete the tree.
const Fixture = struct {
    tmp: testing.TmpDir,
    io: std.Io,

    const hole_size = 1 << 20;
    const plain_size = 5000;
    const link_size = 20000;

    fn init(io: std.Io) !Fixture {
        var f: Fixture = .{ .tmp = testing.tmpDir(.{ .iterate = true }), .io = io };
        errdefer f.tmp.cleanup();
        const d = f.tmp.dir;

        try d.createDirPath(io, "plain");
        try d.writeFile(io, .{ .sub_path = "plain/data.bin", .data = &@as([plain_size]u8, @splat(0xab)) });

        try d.createDirPath(io, "sparse");
        {
            var file = try d.createFile(io, "sparse/hole.img", .{});
            defer file.close(io);
            // A pure hole: `setLength` past the end allocates no data
            // blocks on any filesystem this runs on, so st_size is a
            // megabyte and st_blocks stays near zero.
            try file.setLength(io, hole_size);
        }

        try d.createDirPath(io, "links/a");
        try d.createDirPath(io, "links/b");
        try d.writeFile(io, .{ .sub_path = "links/a/orig.bin", .data = &@as([link_size]u8, @splat(0xcd)) });
        try d.hardLink("links/a/orig.bin", d, "links/b/same.bin", io, .{});

        try d.createDirPath(io, "syms");
        try d.symLink(io, "../plain/data.bin", "syms/valid.lnk", .{});
        try d.symLink(io, "..", "syms/loop.lnk", .{});

        try d.createDirPath(io, "empty");

        try d.createDirPath(io, "odd");
        const rc = linux.mknodat(d.handle, "odd/pipe", linux.S.IFIFO | 0o644, 0);
        if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;

        return f;
    }

    fn deinit(f: *Fixture) void {
        f.tmp.cleanup();
    }
};

fn scanFixture(gpa: Allocator, f: *Fixture, options: Options) !Report {
    return scanAt(gpa, f.io, f.tmp.dir, ".", options);
}

test "hard links: a second link to the same (dev, ino) is counted once" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fixture.init(io);
    defer f.deinit();

    const deduped = try scanFixture(testing.allocator, &f, .{});
    const counted = try scanFixture(testing.allocator, &f, .{ .count_hard_links = true });

    // The tree has exactly one extra link.
    try testing.expectEqual(@as(u64, 1), deduped.hard_links_skipped);
    try testing.expectEqual(@as(u64, 0), counted.hard_links_skipped);

    // The two runs differ by exactly the skipped file's allocation — the
    // relationship, not a hardcoded number, so the assertion holds on any
    // filesystem's block size.
    try testing.expect(deduped.hard_link_bytes_skipped > 0);
    try testing.expectEqual(
        counted.total.allocated_bytes,
        deduped.total.allocated_bytes + deduped.hard_link_bytes_skipped,
    );
    // ...and the apparent totals differ by exactly the file's st_size.
    try testing.expectEqual(
        counted.total.apparent_bytes,
        deduped.total.apparent_bytes + Fixture.link_size,
    );
    // The de-duplicated entry is not counted at all: one fewer entry.
    try testing.expectEqual(counted.total.entries, deduped.total.entries + 1);
}

test "hard links: de-duplication keys on (dev, ino), not on inode alone" {
    // A directory is never de-duplicated even though many share a link
    // count above one (every directory with subdirectories does).
    //
    // ⚠ This comment used to claim that without the `!st.isDir()` half of
    // the guard, `links/` — nlink 4 — "would be dropped from its parent's
    // total". Measured during the first audit: it is not. De-duplication
    // only SKIPS on `found_existing`, and a walk that never follows a
    // symlink reaches a directory exactly once, so dropping that half costs
    // one hash insertion per multiply-linked directory and changes no
    // number anywhere — the mutation leaves the whole suite green. The half
    // is a COST guard, not a correctness one: it is why an ordinary tree
    // never touches the hash map at all. Stating the real purpose, because
    // a comment that names a consequence the code does not have puts the
    // next reader off the trail.
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fixture.init(io);
    defer f.deinit();

    const r = try scanFixture(testing.allocator, &f, .{});
    // 9 directories: root, plain, sparse, links, links/a, links/b, syms,
    // empty, odd.
    try testing.expectEqual(@as(u64, 9), r.directories);
    try testing.expectEqual(@as(u64, 1), r.hard_links_skipped);
}

test "sparse file: apparent size exceeds allocation by the size of the hole" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fixture.init(io);
    defer f.deinit();

    var sink: CollectSink = .{ .gpa = testing.allocator };
    defer sink.deinit();

    _ = try scanFixture(testing.allocator, &f, .{
        .on_directory = .{ .context = &sink, .func = CollectSink.onDirectory },
    });

    const sparse = sink.find("sparse") orelse return error.TestUnexpectedResult;
    // The whole megabyte is apparent...
    try testing.expectEqual(@as(u64, Fixture.hole_size), sparse.apparent_bytes);
    // ...and almost none of it is allocated. A traversal that summed
    // st_size and called it disk usage would report a megabyte here.
    try testing.expect(sparse.allocated_bytes < Fixture.hole_size / 16);
}

test "directories: counted in allocation, excluded from apparent size" {
    // The rule both real `du` implementations follow and neither documents.
    // `empty/` contains nothing, so every byte either total attributes to
    // it is the directory's own.
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fixture.init(io);
    defer f.deinit();

    var sink: CollectSink = .{ .gpa = testing.allocator };
    defer sink.deinit();

    _ = try scanFixture(testing.allocator, &f, .{
        .on_directory = .{ .context = &sink, .func = CollectSink.onDirectory },
    });

    const empty = sink.find("empty") orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 1), empty.entries);
    // Apparent size of a directory is always zero, whatever st_size says —
    // and st_size is nonzero for a directory on every filesystem (4096 on
    // ext4, tens of bytes on tmpfs).
    try testing.expectEqual(@as(u64, 0), empty.apparent_bytes);
}

test "symlinks: never followed, counted by their own size" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fixture.init(io);
    defer f.deinit();

    var sink: CollectSink = .{ .gpa = testing.allocator };
    defer sink.deinit();

    const r = try scanFixture(testing.allocator, &f, .{
        .on_directory = .{ .context = &sink, .func = CollectSink.onDirectory },
    });

    try testing.expectEqual(@as(u64, 2), r.symlinks);

    const syms = sink.find("syms") orelse return error.TestUnexpectedResult;
    // Three entries: the directory itself plus two links. If `syms/loop.lnk`
    // (which points at `..`) had been followed, the walk would have
    // re-entered the fixture root and this count would be far higher — or
    // the scan would not terminate at all.
    try testing.expectEqual(@as(u64, 3), syms.entries);
    // The apparent size of the two links is the length of their target
    // strings ("../plain/data.bin" = 17, ".." = 2), not the size of what
    // they point at (5000 bytes and a whole directory tree).
    try testing.expectEqual(@as(u64, 17 + 2), syms.apparent_bytes);
}

test "FIFOs and other kinds are counted, and classified apart" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fixture.init(io);
    defer f.deinit();

    const r = try scanFixture(testing.allocator, &f, .{});
    try testing.expectEqual(@as(u64, 1), r.other);
    // plain/data.bin, sparse/hole.img and ONE of the two hard-linked
    // copies: the kind counters count what was counted, so they always add
    // up to `total.entries`, which the de-duplicated link is also absent
    // from. Counting it here and not there would make the two disagree.
    try testing.expectEqual(@as(u64, 3), r.regular_files);
    try testing.expectEqual(
        r.total.entries,
        r.directories + r.regular_files + r.symlinks + r.other,
    );
}

test "unreadable directory: reported, counted, and stepped over" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fixture.init(io);
    defer f.deinit();

    const d = f.tmp.dir;
    try d.createDirPath(io, "locked");
    try d.writeFile(io, .{ .sub_path = "locked/secret.bin", .data = &@as([9000]u8, @splat(1)) });
    if (linux.errno(linux.fchmodat(d.handle, "locked", 0o000)) != .SUCCESS) return error.SkipZigTest;
    defer _ = linux.fchmodat(d.handle, "locked", 0o755); // so cleanup can delete it

    // Running as root defeats the whole premise.
    if (d.openDir(io, "locked", .{ .iterate = true })) |*probe| {
        @constCast(probe).close(io);
        return error.SkipZigTest;
    } else |_| {}

    var errs: ErrorCollector = .{};
    var sink: CollectSink = .{ .gpa = testing.allocator };
    defer sink.deinit();

    const r = try scanFixture(testing.allocator, &f, .{
        .on_error = .{ .context = &errs, .func = ErrorCollector.onError },
        .on_directory = .{ .context = &sink, .func = CollectSink.onDirectory },
    });

    // The scan did NOT abort: it still returned totals for everything else.
    try testing.expect(r.total.allocated_bytes > 0);
    try testing.expectEqual(@as(u64, 1), r.errors);
    try testing.expectEqual(@as(usize, 1), errs.count);
    try testing.expectEqual(anyerror.AccessDenied, errs.last_err.?);
    try testing.expectEqualStrings("locked", errs.last_path[0..errs.last_path_len]);

    // The directory itself is still counted — it is a real entry with a
    // real size — even though nothing inside it could be reached. The 9000
    // bytes inside are not.
    const locked = sink.find("locked") orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 1), locked.entries);
    try testing.expect(locked.allocated_bytes < 9000);
}

test "directory subtotals arrive post-order: children first, root last" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fixture.init(io);
    defer f.deinit();

    var sink: CollectSink = .{ .gpa = testing.allocator };
    defer sink.deinit();

    const r = try scanFixture(testing.allocator, &f, .{
        .on_directory = .{ .context = &sink, .func = CollectSink.onDirectory },
    });

    try testing.expectEqual(@as(usize, 9), sink.entries.items.len);
    // The root is last, is at depth 0, and its subtotal IS the report total.
    const last = sink.entries.items[sink.entries.items.len - 1];
    try testing.expectEqualStrings("", last.path);
    try testing.expectEqual(@as(u32, 0), last.depth);
    try testing.expectEqual(r.total.allocated_bytes, last.totals.allocated_bytes);
    try testing.expectEqual(r.total.apparent_bytes, last.totals.apparent_bytes);
    try testing.expectEqual(r.total.entries, last.totals.entries);

    // Every child appears before its parent.
    for (sink.entries.items, 0..) |e, i| {
        if (e.path.len == 0) continue;
        const parent_rel = std.fs.path.dirname(e.path) orelse "";
        const parent_index = sink.indexOf(parent_rel) orelse return error.TestUnexpectedResult;
        try testing.expect(parent_index > i);
    }

    // A parent's subtotal includes its children's: links = links/a + links/b
    // plus links' own size.
    const links = sink.find("links").?;
    const a = sink.find("links/a").?;
    const b = sink.find("links/b").?;
    try testing.expect(links.allocated_bytes >= a.allocated_bytes + b.allocated_bytes);
    try testing.expectEqual(links.entries, a.entries + b.entries + 1);
}

test "scanning a plain file is not an error" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fixture.init(io);
    defer f.deinit();

    var sink: CollectSink = .{ .gpa = testing.allocator };
    defer sink.deinit();

    const r = try scanAt(testing.allocator, io, f.tmp.dir, "plain/data.bin", .{
        .on_directory = .{ .context = &sink, .func = CollectSink.onDirectory },
    });
    try testing.expectEqual(@as(u64, 1), r.total.entries);
    try testing.expectEqual(@as(u64, 1), r.regular_files);
    try testing.expectEqual(@as(u64, 0), r.directories);
    try testing.expectEqual(@as(u64, Fixture.plain_size), r.total.apparent_bytes);
    // Even the degenerate case reports through the same sink, so a caller
    // does not need a second code path for it.
    try testing.expectEqual(@as(usize, 1), sink.entries.items.len);
}

test "a missing scan root is fatal, unlike a missing entry inside the tree" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fixture.init(io);
    defer f.deinit();

    try testing.expectError(error.FileNotFound, scanAt(testing.allocator, io, f.tmp.dir, "no-such-thing", .{}));
}

test "scanAt: a path with an embedded NUL is refused, not scanned as its prefix" {
    // `scanAt` does NOT reach `stat.lstatPath` — it makes its own NUL check
    // and its own `toPosixPath` call and then goes straight to
    // `stat.lstatAt`. So `stat.zig`'s fuzz harness, which covers
    // `lstatPath`, cannot reach this check at all: the SPEC claimed it
    // "shares the same entry point", and the mutation says otherwise —
    // making `scan.zig`'s check unreachable left `zig build test-diskusage`
    // at exit 0 while the same treatment of `stat.zig`'s gave exit 1. A
    // duplicated guard needs a duplicated test.
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fixture.init(io);
    defer f.deinit();

    // `plain` is a real directory in the fixture, so this is the shape that
    // hurts: a build which truncated at the NUL (`ReleaseFast`, where
    // `toPosixPath`'s `assert` compiles away) would not fail here — it would
    // return a perfectly successful `Report` for a path the caller never
    // asked about. In a safety-checked build the same input would abort.
    try testing.expectError(
        error.InvalidPath,
        scanAt(testing.allocator, io, f.tmp.dir, "plain\x00/no-such-thing", .{}),
    );
    try testing.expectError(
        error.InvalidPath,
        scanAt(testing.allocator, io, f.tmp.dir, "\x00", .{}),
    );

    // ...and the guard has not made a NUL-free path unscannable.
    const r = try scanAt(testing.allocator, io, f.tmp.dir, "plain", .{});
    try testing.expectEqual(@as(u64, 1), r.regular_files);
}

test "a failing DirSink stops the scan with SinkFailed" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fixture.init(io);
    defer f.deinit();

    var failer: FailingSink = .{};
    try testing.expectError(error.SinkFailed, scanFixture(testing.allocator, &f, .{
        .on_directory = .{ .context = &failer, .func = FailingSink.onDirectory },
    }));
    try testing.expect(failer.calls >= 1);
}

test "one_file_system: nothing is skipped when the tree is on one device" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fixture.init(io);
    defer f.deinit();

    const plain = try scanFixture(testing.allocator, &f, .{});
    const bounded = try scanFixture(testing.allocator, &f, .{ .one_file_system = true });
    try testing.expectEqual(@as(u64, 0), bounded.other_filesystems_skipped);
    try testing.expectEqual(plain.total.allocated_bytes, bounded.total.allocated_bytes);
    try testing.expectEqual(plain.total.entries, bounded.total.entries);
}

test "one_file_system: a real mount boundary is excluded, contents and all" {
    // `/sys/fs` is a plain sysfs directory whose children include several
    // mount points (cgroup2, bpf, pstore, ...) on their own devices. No
    // privileges are needed to walk it.
    //
    // ⚠ The skip condition below is deliberately established WITHOUT calling
    // `scanAt` — it counts the boundary children with `stat.lstatAt`
    // directly. An earlier version asked the scan itself
    // ("`other_filesystems_skipped == 0` ⇒ skip"), which meant that
    // disabling the boundary check made this test *skip* instead of fail:
    // it went green under exactly the mutation it exists to catch. A
    // precondition may never be read off the mechanism under test.
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const probe_root = "/sys/fs";
    const backend = stat.detect();
    const root_st = stat.lstatPath(backend, probe_root) catch return error.SkipZigTest;

    var dir = std.Io.Dir.cwd().openDir(io, probe_root, .{ .iterate = true }) catch return error.SkipZigTest;
    defer dir.close(io);

    var boundary_children: u64 = 0;
    var it = dir.iterate();
    while (it.next(io) catch return error.SkipZigTest) |entry| {
        const name_z = std.posix.toPosixPath(entry.name) catch continue;
        const st = stat.lstatAt(backend, dir.handle, &name_z) catch continue;
        if (st.device() != root_st.device()) boundary_children += 1;
    }
    if (boundary_children == 0) return error.SkipZigTest; // this host has no boundary there

    const plain = scanPath(testing.allocator, io, probe_root, .{}) catch return error.SkipZigTest;
    const bounded = try scanPath(testing.allocator, io, probe_root, .{ .one_file_system = true });

    // At least the children counted above; possibly more, since a mount can
    // itself contain a further mount that the unbounded scan descends into.
    try testing.expect(bounded.other_filesystems_skipped >= boundary_children);
    try testing.expect(bounded.total.entries < plain.total.entries);
    try testing.expect(bounded.directories < plain.directories);
}

test "allocation failure at any point leaks nothing and is reported" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fixture.init(io);
    defer f.deinit();

    // How many allocations a full run makes, then fail at each index in
    // turn. `std.testing.allocator` backs the failing allocator, so any
    // block not freed on the error path is reported at teardown.
    var counting = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = std.math.maxInt(usize) });
    _ = try scanFixture(counting.allocator(), &f, .{});
    const total_allocations = counting.allocations;
    try testing.expect(total_allocations > 0);

    var i: usize = 0;
    while (i < total_allocations) : (i += 1) {
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = i });
        const result = scanFixture(failing.allocator(), &f, .{});
        // Either it survived (the failed allocation was not on a path this
        // run took) or it reported out of memory. Never anything else.
        if (result) |_| {} else |err| try testing.expectEqual(error.OutOfMemory, err);
    }
}

test "allocation failure on a DEEP tree with a sink leaks nothing" {
    // `frames` and the path buffer grow only on a tree deeper than their
    // first capacity, so a failing growth is reachable only on a deep one. A
    // sink is required: without one no path is built.
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    var chain: [2 * 24]u8 = undefined;
    var n: usize = 0;
    while (n < chain.len) : (n += 2) {
        chain[n] = 'd';
        chain[n + 1] = '/';
    }
    try tmp.dir.createDirPath(io, chain[0 .. chain.len - 1]);

    const opts: Options = .{ .on_directory = .{ .func = ignoreDirectory } };

    var counting = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = std.math.maxInt(usize) });
    _ = try scanAt(counting.allocator(), io, tmp.dir, ".", opts);
    const total_allocations = counting.allocations;
    try testing.expect(total_allocations > 0);

    var i: usize = 0;
    while (i < total_allocations) : (i += 1) {
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = i });
        const result = scanAt(failing.allocator(), io, tmp.dir, ".", opts);
        if (result) |_| {} else |err| try testing.expectEqual(error.OutOfMemory, err);
    }
}

fn ignoreDirectory(_: ?*anyopaque, _: []const u8, _: u32, _: Totals) SinkError!void {}

test "the descent verifies WHICH directory it opened, not just that one opened" {
    // TEETH for the identity re-check that closes the `enter` TOCTOU. The
    // mismatch branch itself is only reachable under a live race, so the
    // comparison it turns on is what gets pinned here: the same directory
    // must compare equal to itself, and a different one must not.
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "one");
    try tmp.dir.createDirPath(io, "two");

    const backend = stat.detect();
    var one = try tmp.dir.openDir(io, "one", .{ .iterate = true });
    defer one.close(io);
    var two = try tmp.dir.openDir(io, "two", .{ .iterate = true });
    defer two.close(io);

    const id_one = (try stat.lstatAt(backend, one.handle, ".")).id();
    const id_two = (try stat.lstatAt(backend, two.handle, ".")).id();

    try testing.expect(openedAsExpected(backend, one.handle, id_one));
    try testing.expect(!openedAsExpected(backend, one.handle, id_two));
    // A handle that cannot be stat'd is a mismatch, never a pass.
    try testing.expect(!openedAsExpected(backend, -1, id_one));
}

// ── test helpers ────────────────────────────────────────────────────────────

/// Records every directory subtotal, in the order the sink delivered it.
const CollectSink = struct {
    gpa: Allocator,
    entries: std.ArrayList(Entry) = .empty,

    const Entry = struct { path: []u8, depth: u32, totals: Totals };

    fn deinit(self: *CollectSink) void {
        for (self.entries.items) |e| self.gpa.free(e.path);
        self.entries.deinit(self.gpa);
    }

    fn onDirectory(context: ?*anyopaque, path: []const u8, depth: u32, totals: Totals) SinkError!void {
        const self: *CollectSink = @ptrCast(@alignCast(context.?));
        const owned = self.gpa.dupe(u8, path) catch return error.SinkFailed;
        self.entries.append(self.gpa, .{ .path = owned, .depth = depth, .totals = totals }) catch {
            self.gpa.free(owned);
            return error.SinkFailed;
        };
    }

    fn find(self: *const CollectSink, path: []const u8) ?Totals {
        for (self.entries.items) |e| if (std.mem.eql(u8, e.path, path)) return e.totals;
        return null;
    }

    fn indexOf(self: *const CollectSink, path: []const u8) ?usize {
        for (self.entries.items, 0..) |e, i| if (std.mem.eql(u8, e.path, path)) return i;
        return null;
    }
};

/// Records the last failure without allocating, so it is safe to use on a
/// path that is already out of memory.
const ErrorCollector = struct {
    count: usize = 0,
    last_err: ?anyerror = null,
    last_path: [256]u8 = undefined,
    last_path_len: usize = 0,

    fn onError(context: ?*anyopaque, path: []const u8, err: anyerror) void {
        const self: *ErrorCollector = @ptrCast(@alignCast(context.?));
        self.count += 1;
        self.last_err = err;
        const n = @min(path.len, self.last_path.len);
        @memcpy(self.last_path[0..n], path[0..n]);
        self.last_path_len = n;
    }
};

const FailingSink = struct {
    calls: usize = 0,

    fn onDirectory(context: ?*anyopaque, path: []const u8, depth: u32, totals: Totals) SinkError!void {
        _ = path;
        _ = depth;
        _ = totals;
        const self: *FailingSink = @ptrCast(@alignCast(context.?));
        self.calls += 1;
        return error.SinkFailed;
    }
};

// ── whole-module mutation tests ────────────────────────────────

test "scanAt: a path longer than PATH_MAX is NameTooLong, not InvalidPath" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var long: [5000]u8 = @splat('a');
    try testing.expectError(error.NameTooLong, scanAt(testing.allocator, io, tmp.dir, &long, .{}));
}

test "scanning a plain file reports it once through the sink: empty path, depth 0, its own totals" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fixture.init(io);
    defer f.deinit();

    var sink: CollectSink = .{ .gpa = testing.allocator };
    defer sink.deinit();
    const r = try scanAt(testing.allocator, io, f.tmp.dir, "plain/data.bin", .{
        .on_directory = .{ .context = &sink, .func = CollectSink.onDirectory },
    });
    try testing.expectEqual(@as(usize, 1), sink.entries.items.len);
    const e = sink.entries.items[0];
    try testing.expectEqualStrings("", e.path);
    try testing.expectEqual(@as(u32, 0), e.depth);
    try testing.expectEqual(r.total, e.totals);
    try testing.expectEqual(@as(u64, 1), e.totals.entries);
    try testing.expectEqual(@as(u64, Fixture.plain_size), e.totals.apparent_bytes);
    try testing.expect(e.totals.allocated_bytes >= Fixture.plain_size);
}

/// `std.testing.io`'s vtable with a directory read that fails once, on the
/// `fail_at`-th call: a read error or a cancelation at a chosen point.
const FailingRead = struct {
    var real: *const std.Io.VTable = undefined;
    var calls: usize = 0;
    var fail_at: usize = 0;
    var failure: std.Io.Dir.Reader.Error = undefined;
    var table: std.Io.VTable = undefined;

    fn dirRead(userdata: ?*anyopaque, reader: *std.Io.Dir.Reader, entries: []std.Io.Dir.Entry) std.Io.Dir.Reader.Error!usize {
        const call = calls;
        calls += 1;
        if (call == fail_at) return failure;
        return real.dirRead(userdata, reader, entries);
    }

    fn io(base: std.Io, at: usize, err: std.Io.Dir.Reader.Error) std.Io {
        real = base.vtable;
        calls = 0;
        fail_at = at;
        failure = err;
        table = base.vtable.*;
        table.dirRead = dirRead;
        return .{ .userdata = base.userdata, .vtable = &table };
    }
};

test "a canceled directory read ends the scan with error.Canceled, at any read" {
    // The cancelation is delivered once: counted in `Report.errors` it was
    // lost, and the walk ran on to the end of the tree.
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();

    var f = try Fixture.init(threaded.io());
    defer f.deinit();

    for ([_]u32{ 1, 2 }) |threads| {
        var at: usize = 0;
        while (true) : (at += 1) {
            const io = FailingRead.io(threaded.io(), at, error.Canceled);
            const result = scanAt(testing.allocator, io, f.tmp.dir, ".", .{ .threads = threads });
            if (FailingRead.calls <= at) {
                _ = try result;
                break;
            }
            try testing.expectError(error.Canceled, result);
        }
        try testing.expect(at > 9);
    }
}

/// The same for a directory open.
const FailingOpen = struct {
    var real: *const std.Io.VTable = undefined;
    var calls: usize = 0;
    var fail_at: usize = 0;
    var table: std.Io.VTable = undefined;

    fn dirOpenDir(userdata: ?*anyopaque, dir: std.Io.Dir, path: []const u8, options: std.Io.Dir.OpenOptions) std.Io.Dir.OpenError!std.Io.Dir {
        const call = calls;
        calls += 1;
        if (call == fail_at) return error.Canceled;
        return real.dirOpenDir(userdata, dir, path, options);
    }

    fn io(base: std.Io, at: usize) std.Io {
        real = base.vtable;
        calls = 0;
        fail_at = at;
        table = base.vtable.*;
        table.dirOpenDir = dirOpenDir;
        return .{ .userdata = base.userdata, .vtable = &table };
    }
};

test "a canceled directory open ends the scan with error.Canceled, at any open" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();

    var f = try Fixture.init(threaded.io());
    defer f.deinit();

    for ([_]u32{ 1, 2 }) |threads| {
        var at: usize = 0;
        while (true) : (at += 1) {
            const io = FailingOpen.io(threaded.io(), at);
            const result = scanAt(testing.allocator, io, f.tmp.dir, ".", .{ .threads = threads });
            if (FailingOpen.calls <= at) {
                _ = try result;
                break;
            }
            try testing.expectError(error.Canceled, result);
        }
        try testing.expect(at >= 9);
    }
}

test "a failed directory read is reported under that directory's path" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(threaded.io(), "outer/inner");
    // An entry below `inner`, so a path left over from it would show.
    try tmp.dir.writeFile(threaded.io(), .{ .sub_path = "outer/inner/f", .data = "" });

    for ([_]u32{ 1, 2 }) |threads| {
        // Some read of the walk is inside `outer/inner`, some inside `outer`.
        var seen_outer = false;
        var seen_inner = false;
        var at: usize = 0;
        while (true) : (at += 1) {
            var errs: ErrorCollector = .{};
            const io = FailingRead.io(threaded.io(), at, error.AccessDenied);
            const r = try scanAt(testing.allocator, io, tmp.dir, ".", .{
                .threads = threads,
                .on_error = .{ .context = &errs, .func = ErrorCollector.onError },
            });
            if (FailingRead.calls <= at) break;
            try testing.expectEqual(@as(u64, 1), r.errors);
            const path = errs.last_path[0..errs.last_path_len];
            if (std.mem.eql(u8, path, "outer")) seen_outer = true else if (std.mem.eql(u8, path, "outer/inner")) seen_inner = true else try testing.expectEqualStrings("", path);
        }
        try testing.expect(seen_outer and seen_inner);
    }
}

test "a scan that fails deep in the tree closes every directory it had open" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "a/b/c/d");
    try tmp.dir.writeFile(io, .{ .sub_path = "a/b/c/d/file", .data = "x" });

    const Fail = struct {
        fn onFile(_: ?*anyopaque, _: []const u8, _: u32, _: FileKind, _: Totals) SinkError!void {
            return error.SinkFailed;
        }
    };
    for ([_]u32{ 1, 2 }) |threads| {
        const before = try openDescriptors(io);
        try testing.expectError(error.SinkFailed, scanAt(testing.allocator, io, tmp.dir, ".", .{
            .threads = threads,
            .on_file = .{ .func = Fail.onFile },
        }));
        try testing.expectEqual(before, try openDescriptors(io));
    }
}

/// How many descriptors this process has open.
fn openDescriptors(io: std.Io) !usize {
    var fds = try std.Io.Dir.openDirAbsolute(io, "/proc/self/fd", .{ .iterate = true });
    defer fds.close(io);
    var it = fds.iterate();
    var n: usize = 0;
    while (try it.next(io)) |_| n += 1;
    return n;
}

/// Counts the bytes live at once.
const PeakAllocator = struct {
    child: Allocator,
    live: std.atomic.Value(usize) = .init(0),
    peak: std.atomic.Value(usize) = .init(0),

    fn allocator(self: *PeakAllocator) Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn grow(self: *PeakAllocator, old: usize, new: usize) void {
        if (new < old) {
            _ = self.live.fetchSub(old - new, .monotonic);
            return;
        }
        const now = self.live.fetchAdd(new - old, .monotonic) + (new - old);
        _ = self.peak.fetchMax(now, .monotonic);
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *PeakAllocator = @ptrCast(@alignCast(ctx));
        const p = self.child.rawAlloc(len, a, ra) orelse return null;
        self.grow(0, len);
        return p;
    }
    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) bool {
        const self: *PeakAllocator = @ptrCast(@alignCast(ctx));
        if (!self.child.rawResize(m, a, len, ra)) return false;
        self.grow(m.len, len);
        return true;
    }
    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        const self: *PeakAllocator = @ptrCast(@alignCast(ctx));
        const p = self.child.rawRemap(m, a, len, ra) orelse return null;
        self.grow(m.len, len);
        return p;
    }
    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const self: *PeakAllocator = @ptrCast(@alignCast(ctx));
        self.grow(m.len, 0);
        self.child.rawFree(m, a, ra);
    }
};

test "a deep tree with sinks set costs memory linear in its depth" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();

    // 200 levels of 200-byte names: the deepest path is 40 KB, a copy of the
    // path at every level 4 MB.
    const depth = 200;
    const name = @as([200]u8, @splat('n'));
    {
        var at = try tmp.dir.openDir(io, ".", .{});
        defer at.close(io);
        for (0..depth) |_| {
            try at.createDir(io, &name, .default_dir);
            const next = try at.openDir(io, &name, .{});
            at.close(io);
            at = next;
        }
    }

    const Paths = struct {
        longest: usize = 0,
        bad: bool = false,
        fn onDirectory(context: ?*anyopaque, path: []const u8, level: u32, _: Totals) SinkError!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            if (path.len != if (level == 0) 0 else level * 201 - 1) self.bad = true;
            for (path, 0..) |c, i| {
                if (c != @as(u8, if (i % 201 == 200) '/' else 'n')) self.bad = true;
            }
            self.longest = @max(self.longest, path.len);
        }
    };
    for ([_]u32{ 1, 2 }) |threads| {
        var peak: PeakAllocator = .{ .child = testing.allocator };
        var paths: Paths = .{};
        const r = try scanAt(peak.allocator(), io, tmp.dir, ".", .{
            .threads = threads,
            .on_directory = .{ .context = &paths, .func = Paths.onDirectory },
        });
        try testing.expectEqual(@as(u64, depth + 1), r.directories);
        try testing.expectEqual(@as(u64, 0), r.errors);
        try testing.expect(!paths.bad);
        try testing.expectEqual(@as(usize, depth * 201 - 1), paths.longest);
        try testing.expect(peak.peak.load(.monotonic) < 1 << 20);
        try testing.expectEqual(@as(usize, 0), peak.live.load(.monotonic));
    }
}

/// While `should_descend` is being asked about `victim`, renames it away and
/// puts something else in its place: the race the identity re-check exists for,
/// made deterministic (the filter runs between the `lstat` and the open).
const Swapper = struct {
    dir: std.Io.Dir,
    io: std.Io,
    /// Replace by a symlink to `other` instead of by a fresh directory.
    symlink: bool,
    fired: bool = false,

    fn onDescend(ctx: ?*anyopaque, path: []const u8, _: u32) Descend {
        const self: *Swapper = @ptrCast(@alignCast(ctx.?));
        if (!self.fired and std.mem.eql(u8, path, "victim")) {
            self.fired = true;
            self.dir.rename("victim", self.dir, "victim.old", self.io) catch return .yes;
            if (self.symlink) {
                self.dir.symLink(self.io, "other", "victim", .{}) catch {};
            } else {
                self.dir.createDirPath(self.io, "victim") catch {};
                self.dir.writeFile(self.io, .{ .sub_path = "victim/marker", .data = "m" }) catch {};
            }
        }
        return .yes;
    }
};

fn swapFixture(io: std.Io, tmp: *testing.TmpDir) !void {
    try tmp.dir.createDirPath(io, "victim");
    try tmp.dir.writeFile(io, .{ .sub_path = "victim/original", .data = "o" });
    try tmp.dir.createDirPath(io, "other");
    try tmp.dir.writeFile(io, .{ .sub_path = "other/file", .data = "f" });
}

test "a directory swapped for another between lstat and open is refused: counted, reported, never entered" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    for ([_]bool{ false, true }) |symlink| {
        var tmp = testing.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        try swapFixture(io, &tmp);

        var swapper: Swapper = .{ .dir = tmp.dir, .io = io, .symlink = symlink };
        var errs: ErrorCollector = .{};
        var sink: CollectSink = .{ .gpa = testing.allocator };
        defer sink.deinit();
        const r = try scanAt(testing.allocator, io, tmp.dir, ".", .{
            .on_error = .{ .context = &errs, .func = ErrorCollector.onError },
            .on_directory = .{ .context = &sink, .func = CollectSink.onDirectory },
            .should_descend = .{ .context = &swapper, .func = Swapper.onDescend },
        });
        try testing.expect(swapper.fired);
        try testing.expectEqual(@as(u64, 1), r.errors);
        try testing.expectEqual(@as(usize, 1), errs.count);
        try testing.expectEqual(anyerror.DirectoryChanged, errs.last_err.?);
        try testing.expectEqualStrings("victim", errs.last_path[0..errs.last_path_len]);
        // The refused directory is still a real entry with its own size, reported
        // on its own and rolled into the root; what it now holds (the marker, or
        // `other` through the symlink) was never read.
        try testing.expectEqual(@as(u64, 1), (sink.find("victim") orelse return error.TestUnexpectedResult).entries);
        try testing.expectEqual(@as(u64, 3), r.directories); // root, victim, other
        try testing.expectEqual(@as(u64, 1), r.regular_files); // other/file only
        try testing.expectEqual(@as(u64, 4), r.total.entries);
    }
}

/// Fails exactly one allocation; `std.testing.FailingAllocator` keeps failing from its index on, so
/// a site that swallows the first failure is still rescued by a later one.
const OnceFailing = @import("testkit").fuzz.OnceFailing;

test "an induced allocation failure is always reported, never swallowed" {
    // The sweep above accepts a run that succeeded after a failure was
    // induced ("not on a path this run took"), and `FailingAllocator` keeps
    // failing once it has started, which rescues a site that swallows the
    // first failure. One failed allocation, then normal service: the only
    // acceptable answer is OutOfMemory.
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fixture.init(io);
    defer f.deinit();

    var counting: OnceFailing = .init(testing.allocator, std.math.maxInt(usize));
    _ = try scanFixture(counting.allocator(), &f, .{ .on_directory = .{ .func = ignoreDirectory } });
    const total_allocations = counting.count();
    try testing.expect(total_allocations > 0);

    var i: usize = 0;
    while (i < total_allocations) : (i += 1) {
        var failing: OnceFailing = .init(testing.allocator, i);
        const result = scanFixture(failing.allocator(), &f, .{ .on_directory = .{ .func = ignoreDirectory } });
        try testing.expect(failing.failed());
        try testing.expectError(error.OutOfMemory, result);
    }
}

/// Records files and directories in the order the sinks are called.
const FileCollect = struct {
    gpa: Allocator,
    items: std.ArrayList(Item) = .empty,
    fail_after: ?usize = null,

    const Item = struct { path: []u8, depth: u32, is_dir: bool, kind: FileKind, totals: Totals };

    fn deinit(self: *FileCollect) void {
        for (self.items.items) |e| self.gpa.free(e.path);
        self.items.deinit(self.gpa);
    }

    fn push(self: *FileCollect, path: []const u8, depth: u32, is_dir: bool, kind: FileKind, totals: Totals) SinkError!void {
        if (self.fail_after) |n| if (self.items.items.len >= n) return error.SinkFailed;
        const owned = self.gpa.dupe(u8, path) catch return error.SinkFailed;
        self.items.append(self.gpa, .{ .path = owned, .depth = depth, .is_dir = is_dir, .kind = kind, .totals = totals }) catch {
            self.gpa.free(owned);
            return error.SinkFailed;
        };
    }

    fn onDirectory(context: ?*anyopaque, path: []const u8, depth: u32, totals: Totals) SinkError!void {
        const self: *FileCollect = @ptrCast(@alignCast(context.?));
        try self.push(path, depth, true, .other, totals);
    }

    fn onFile(context: ?*anyopaque, path: []const u8, depth: u32, kind: FileKind, totals: Totals) SinkError!void {
        const self: *FileCollect = @ptrCast(@alignCast(context.?));
        try self.push(path, depth, false, kind, totals);
    }

    fn indexOf(self: *const FileCollect, path: []const u8, is_dir: bool) ?usize {
        for (self.items.items, 0..) |e, i| if (e.is_dir == is_dir and std.mem.eql(u8, e.path, path)) return i;
        return null;
    }

    fn fileCount(self: *const FileCollect) usize {
        var n: usize = 0;
        for (self.items.items) |e| n += @intFromBool(!e.is_dir);
        return n;
    }
};

fn expectFileReport(f: *Fixture, threads: u32, count_links: bool) !void {
    var c: FileCollect = .{ .gpa = testing.allocator };
    defer c.deinit();
    const r = try scanFixture(testing.allocator, f, .{
        .threads = threads,
        .count_hard_links = count_links,
        .on_directory = .{ .context = &c, .func = FileCollect.onDirectory },
        .on_file = .{ .context = &c, .func = FileCollect.onFile },
    });

    // One call per counted non-directory entry: the kind counters say how many there are.
    try testing.expectEqual(r.regular_files + r.symlinks + r.other, c.fileCount());
    try testing.expectEqual(@as(usize, if (count_links) 7 else 6), c.fileCount());

    // Each file's own totals: one entry, its own size; the sizes add up to the report's
    // apparent total (directories contribute 0 there).
    var apparent: u64 = 0;
    for (c.items.items) |e| {
        if (e.is_dir) continue;
        try testing.expectEqual(@as(u64, 1), e.totals.entries);
        apparent += e.totals.apparent_bytes;
    }
    try testing.expectEqual(r.total.apparent_bytes, apparent);

    const want = [_]struct { path: []const u8, kind: FileKind, apparent: u64 }{
        .{ .path = "plain/data.bin", .kind = .regular, .apparent = Fixture.plain_size },
        .{ .path = "sparse/hole.img", .kind = .regular, .apparent = Fixture.hole_size },
        .{ .path = "syms/valid.lnk", .kind = .symlink, .apparent = "../plain/data.bin".len },
        .{ .path = "syms/loop.lnk", .kind = .symlink, .apparent = "..".len },
        .{ .path = "odd/pipe", .kind = .other, .apparent = 0 },
    };
    for (want) |w| {
        const i = c.indexOf(w.path, false) orelse return error.TestUnexpectedResult;
        const e = c.items.items[i];
        try testing.expectEqual(w.kind, e.kind);
        try testing.expectEqual(w.apparent, e.totals.apparent_bytes);
        try testing.expectEqual(@as(u32, 2), e.depth);
        // A file is reported before the directory that holds it.
        const parent = c.indexOf(std.fs.path.dirname(w.path).?, true) orelse return error.TestUnexpectedResult;
        try testing.expect(i < parent);
    }
    // The multiply linked file: once by default (either link), both with count_hard_links.
    const a = c.indexOf("links/a/orig.bin", false) != null;
    const b = c.indexOf("links/b/same.bin", false) != null;
    if (count_links) {
        try testing.expect(a and b);
    } else {
        try testing.expect(a != b);
    }
    // The root directory line is still last and only directories carry no file report.
    const last = c.items.items[c.items.items.len - 1];
    try testing.expect(last.is_dir and last.path.len == 0);
}

test "on_file: every counted non-directory entry once, with its own totals and kind; sequential and parallel" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    var f = try Fixture.init(threaded.io());
    defer f.deinit();
    for ([_]u32{ 1, 3 }) |threads| {
        try expectFileReport(&f, threads, false);
        try expectFileReport(&f, threads, true);
    }
}

test "on_file: a one_file_system boundary and a pruned directory report no file of theirs; no sink, no change" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    var f = try Fixture.init(threaded.io());
    defer f.deinit();
    const Prune = struct {
        fn decide(_: ?*anyopaque, path: []const u8, _: u32) Descend {
            if (std.mem.eql(u8, path, "plain")) return .exclude;
            if (std.mem.eql(u8, path, "sparse")) return .skip;
            return .yes;
        }
    };
    for ([_]u32{ 1, 3 }) |threads| {
        var c: FileCollect = .{ .gpa = testing.allocator };
        defer c.deinit();
        const with = try scanFixture(testing.allocator, &f, .{
            .threads = threads,
            .should_descend = .{ .func = Prune.decide },
            .on_file = .{ .context = &c, .func = FileCollect.onFile },
        });
        try testing.expect(c.indexOf("plain/data.bin", false) == null);
        try testing.expect(c.indexOf("sparse/hole.img", false) == null);
        try testing.expect(c.indexOf("odd/pipe", false) != null);
        const without = try scanFixture(testing.allocator, &f, .{ .threads = threads, .should_descend = .{ .func = Prune.decide } });
        try testing.expectEqual(without, with);
    }
}

test "on_file: a failing sink stops the scan with SinkFailed, sequential and parallel; a plain-file root is reported to the DirSink only" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    var f = try Fixture.init(threaded.io());
    defer f.deinit();
    for ([_]u32{ 1, 3 }) |threads| {
        var c: FileCollect = .{ .gpa = testing.allocator, .fail_after = 2 };
        defer c.deinit();
        try testing.expectError(error.SinkFailed, scanFixture(testing.allocator, &f, .{
            .threads = threads,
            .on_file = .{ .context = &c, .func = FileCollect.onFile },
        }));
        try testing.expectEqual(@as(usize, 2), c.items.items.len);

        var d: FileCollect = .{ .gpa = testing.allocator };
        defer d.deinit();
        _ = try scanAt(testing.allocator, f.io, f.tmp.dir, "plain/data.bin", .{
            .threads = threads,
            .on_directory = .{ .context = &d, .func = FileCollect.onDirectory },
            .on_file = .{ .context = &d, .func = FileCollect.onFile },
        });
        try testing.expectEqual(@as(usize, 1), d.items.items.len);
        try testing.expect(d.items.items[0].is_dir and d.items.items[0].path.len == 0);
    }
}

test "on_file alone is enough to get paths: no other sink is needed to name the entries" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    var f = try Fixture.init(threaded.io());
    defer f.deinit();
    for ([_]u32{ 1, 3 }) |threads| {
        var c: FileCollect = .{ .gpa = testing.allocator };
        defer c.deinit();
        _ = try scanFixture(testing.allocator, &f, .{
            .threads = threads,
            .on_file = .{ .context = &c, .func = FileCollect.onFile },
        });
        try testing.expect(c.indexOf("plain/data.bin", false) != null);
        try testing.expect(c.indexOf("odd/pipe", false) != null);
    }
}

test "on_file: once a call has failed the sink is never called again (SPEC: callbacks stop being called)" {
    const Counter = struct {
        calls: usize = 0,
        fn onFile(context: ?*anyopaque, _: []const u8, _: u32, _: FileKind, _: Totals) SinkError!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.calls += 1;
            if (self.calls == 3) return error.SinkFailed;
        }
    };
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    var f = try Fixture.init(threaded.io());
    defer f.deinit();
    for ([_]u32{ 1, 3 }) |threads| {
        var c: Counter = .{};
        try testing.expectError(error.SinkFailed, scanFixture(testing.allocator, &f, .{
            .threads = threads,
            .on_file = .{ .context = &c, .func = Counter.onFile },
        }));
        try testing.expectEqual(@as(usize, 3), c.calls);
    }
}

test "classify saturates a counter a caller built at its end" {
    const top = std.math.maxInt(u64);
    var report: Report = .{ .directories = top, .regular_files = top, .symlinks = top, .other = top };
    for ([_]u32{ linux.S.IFDIR, linux.S.IFLNK, linux.S.IFREG, linux.S.IFIFO }) |mode| {
        var st = std.mem.zeroes(stat.FileStat);
        st.mode = @intCast(mode);
        classify(&report, st);
    }
    try testing.expectEqual(@as(u64, top), report.directories);
    try testing.expectEqual(@as(u64, top), report.symlinks);
    try testing.expectEqual(@as(u64, top), report.regular_files);
    try testing.expectEqual(@as(u64, top), report.other);
}
