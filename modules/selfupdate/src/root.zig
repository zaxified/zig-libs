// SPDX-License-Identifier: MIT

//! A program that replaces itself with a newer version of itself: a directory
//! (a shared folder, or the same files behind HTTPS) holds one manifest signed
//! with minisign and the program for each system; the running program reads
//! it, downloads, and swaps its own file by renaming. No service, no
//! installer, no elevation: a program its user may not write to is left alone.
//!
//!     // first thing in main, before anything is shown
//!     var u: selfupdate.Updater = try .init(gpa, io, .{
//!         .app = "billing", .version = "1.4.0",
//!         .source = "https://updates.example/billing",
//!         .public_keys = &.{"RWQ…"},
//!     }, state_dir);
//!     if (try u.begin() == .restart) try u.restart(args);
//!     …
//!     u.confirm();                              // it runs: the way back is not needed
//!     if (try u.check(arena)) |offer| {         // in a task of its own
//!         try u.download(&offer, &done);        // installed by the next `begin`
//!         try u.install(); try u.restart(args); // or now
//!     }
//!
//! Only the signature is trusted, never the place: `publish` makes the files.
//! With `public_keys_pq` a program also requires a post-quantum signature
//! (SLH-DSA, the format of minisign 2.0) beside it: `publishBoth`.

const std = @import("std");
const builtin = @import("builtin");
const minisign = @import("minisign");
const http = @import("http");
const zstd = @import("zstd");
const publishing = @import("publish.zig");
const swapping = @import("swap.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const Release = publishing.Release;
pub const PublishError = publishing.Error;
pub const publish = publishing.publish;
pub const publishBoth = publishing.publishBoth;
pub const signManifest = publishing.sign;
pub const signManifestPq = publishing.signPq;

pub const meta = .{
    .doc = "A program that updates itself from a shared folder or HTTPS: a manifest signed with minisign (two keys for rotation, a second post-quantum signature when the program asks for it, no downgrade, optional expiry), the download checked by size and SHA-256, the swap by renaming, the previous version kept until the new one has run and brought back when it does not; and the publishing half. Sparkle, Velopack and TUF as the model",
    .platform_note = "Linux, Windows (compiled, not yet run)",
    .targets = .{ .linux64, .windows },
    .platform = .any,
    .role = .client,
    .concurrency = .reentrant,
    .model_after = "Sparkle (a signed feed, the key in the program), Velopack (a folder or HTTP as the source, apply now or at the next start), TUF (rollback and freeze attacks)",
    .deps = .{ "http", "minisign", "zstd" },
};

pub const manifest_name = "manifest.json";
pub const signature_name = "manifest.json.minisig";
/// The SLH-DSA signature, as `minisign` 2.x names it.
pub const signature_pq_name = "manifest.json.minisig2";
/// A manifest and its signature are shorter than this.
pub const max_manifest = 256 * 1024;
/// The SLH-DSA signature file is shorter than this (10.5 KB and two comments).
pub const max_signature_pq = 32 * 1024;

/// `x86_64-linux`: what a build is for.
pub const native_target = @tagName(builtin.cpu.arch) ++ "-" ++ @tagName(builtin.os.tag);

/// What `manifest.json` says. Unknown fields are ignored.
pub const Manifest = struct {
    /// A program that knows only a lower one refuses the manifest.
    format: u32 = 1,
    app: []const u8,
    /// Semantic version: `1.4.0`, `2.0.0-rc.1`.
    version: []const u8,
    /// Programs older than this must update.
    min_version: ?[]const u8 = null,
    /// What is new, for the user; plain text.
    notes: []const u8 = "",
    /// Seconds since 1970.
    released: i64 = 0,
    /// After it the manifest is refused: an old one cannot be shown for ever
    /// by somebody who holds the place. Then it has to be signed again in time.
    expires: ?i64 = null,
    files: []const File,

    pub const File = struct {
        target: []const u8,
        /// In the same directory.
        name: []const u8,
        /// Of the program as it is installed: after decompression when `encoding` is set.
        size: u64,
        /// Hexadecimal, of the same bytes as `size`: the installed program, never the
        /// compressed file (the hash is checked again on `.new` before the swap).
        sha256: []const u8,
        /// How the file `name` is stored: null (as it is) or `"zstd"` (one or more
        /// zstd frames). Any other word makes the manifest `BadManifest`. A program
        /// older than this field ignores it and fails `BadDownload` on the hash.
        encoding: ?[]const u8 = null,
        /// The bytes of the file `name` itself; required with `encoding`, refused without.
        /// A bound on what is read from the source, before it is decoded.
        stored_size: ?u64 = null,
        /// Patches to this file from earlier builds (at most `max_deltas`); empty: none.
        /// Each is used only when the installed file's SHA-256 is its `from_sha256`; any
        /// failure falls back to the whole file. A program older than this field ignores it.
        deltas: []const Delta = &.{},

        /// A file stored as it is, with no patches, writes the four first fields only, so that
        /// the manifest of an uncompressed release is the one earlier versions wrote.
        pub fn jsonStringify(f: File, jw: anytype) !void {
            try jw.beginObject();
            inline for (.{ "target", "name", "size", "sha256" }) |field| {
                try jw.objectField(field);
                try jw.write(@field(f, field));
            }
            if (f.encoding) |e| {
                try jw.objectField("encoding");
                try jw.write(e);
            }
            if (f.stored_size) |n| {
                try jw.objectField("stored_size");
                try jw.write(n);
            }
            if (f.deltas.len != 0) {
                try jw.objectField("deltas");
                try jw.write(f.deltas);
            }
            try jw.endObject();
        }
    };

    /// A patch from one exact earlier file: a zstd frame of the new program made with the
    /// earlier program as a raw-content prefix (what `zstd --patch-from=<old> <new>` writes).
    /// The new file's signed `size` and `sha256` are what the result is checked against.
    pub const Delta = struct {
        /// Hexadecimal SHA-256 of the earlier program as it was installed.
        from_sha256: []const u8,
        /// In the same directory, as `File.name`.
        name: []const u8,
        /// The bytes of the file `name`; a bound on what is read before it is decoded.
        stored_size: u64,
    };
};

/// No more patches than this belong to a file: each is one more file a publisher keeps.
pub const max_deltas = 16;
/// A patch is offered and applied only for a program, old and new, of at most this many bytes:
/// the decoder holds the old file and the new one, and a window of both (at most 2^27, the
/// decoder's default limit). A larger program is always downloaded whole.
pub const max_delta_file: u64 = 64 << 20;

pub const Offer = struct {
    version: []const u8,
    notes: []const u8,
    released: i64,
    /// The running version is too old to go on with.
    required: bool,
    file: Manifest.File,
};

pub const CheckError = Allocator.Error || Io.Cancelable || error{
    /// The place cannot be read (no network, no such directory, 404).
    Unreachable,
    /// Not signed by a key of the program, or changed since; with
    /// `public_keys_pq` also when the second signature is not there.
    BadSignature,
    /// Signed, but not a manifest this version understands.
    BadManifest,
    /// Of another program.
    OtherApp,
    /// Past its `expires`.
    Stale,
    /// Newer than the running version, but older than one already seen here.
    Downgrade,
    /// Newer, but there is no build for this system.
    NoBuild,
};

pub const DownloadError = CheckError || error{
    /// Not the size or the content the manifest says.
    BadDownload,
    /// The program's directory cannot be written by this user, or is full.
    NotWritable,
    /// Another running copy of the program is downloading.
    Busy,
    /// What was done cannot be kept in the state directory.
    StateNotKept,
};

pub const InstallError = Allocator.Error || Io.Cancelable || error{
    /// Nothing was downloaded, or it was changed since.
    NothingReady,
    NotWritable,
    StateNotKept,
};

/// How `downloadVia` got the file.
pub const Via = enum {
    /// `<program>.new` was there already, checked: nothing was fetched.
    already_downloaded,
    /// The whole file (decoded when it is stored compressed): no patch fits the installed
    /// program, or the file is above `max_delta_file`.
    whole,
    /// A patch applied to the installed program.
    delta,
    /// A patch fitted the installed program but failed (missing, damaged, wrong result):
    /// the whole file was fetched instead.
    whole_after_failed_delta,
};

pub const Options = struct {
    /// The same in the manifest. Letters, digits, `.`, `_`, `-`.
    app: []const u8,
    /// Of the running program.
    version: []const u8,
    /// A directory, or a URL of one (`https://…`).
    source: []const u8,
    /// minisign public keys (the base64 line). Two while a key is changed:
    /// the version that knows both is signed with the old one.
    public_keys: []const []const u8,
    /// SLH-DSA public keys of minisign 2.x (the base64 line of `minisign2.pub`).
    /// Not empty: BOTH signatures must be good, each by a key of its own list,
    /// and a missing second one is `BadSignature`. Empty: the second file is not
    /// even asked for. A release that a program with this set is to take has to
    /// be made by `publishBoth`.
    public_keys_pq: []const []const u8 = &.{},
    target: []const u8 = native_target,
    max_size: u64 = 512 << 20,
    /// The program's file; null: this process's own. (The directory must be
    /// writable for an update; nothing is asked for.)
    program: ?[]const u8 = null,
    /// So many times a new version may start without `confirm`.
    max_starts: u8 = 2,
    /// The clock, for tests; null: the system's.
    now: ?i64 = null,
    /// The wait before a manifest with a wrong signature is read again: it
    /// may have been caught between its files.
    retry_ms: u32 = 1000,
    client: http.Client.Options = .{ .body_read_timeout_ms = 30_000 },
};

/// Kept in the state directory as `update.json`.
const State = struct {
    /// The highest version a valid manifest has named here.
    seen: []const u8 = "",
    ready: ?Ready = null,
    pending: ?Pending = null,
    /// Versions that did not run: never installed again.
    bad: []const []const u8 = &.{},

    const Ready = struct { version: []const u8, size: u64, sha256: []const u8 };
    const Pending = struct {
        version: []const u8,
        /// The file of the version before, beside the program.
        previous: []const u8,
        swapped: bool = false,
        starts: u8 = 0,
    };

    fn isBad(s: *const State, version: []const u8) bool {
        for (s.bad) |b| if (std.mem.eql(u8, b, version)) return true;
        return false;
    }
};

const state_name = "update.json";

pub const Begin = enum {
    run,
    /// The program's file is another version now: `restart`.
    restart,
};

/// Its functions may be called from several tasks. `check`, `download` and
/// `install` wait for the network or a disk.
pub const Updater = struct {
    gpa: Allocator,
    io: Io,
    options: Options,
    running: std.SemanticVersion,
    keys: []const minisign.RawPublicKey,
    keys_pq: []const minisign.RawPublicKey,
    /// Absolute, read once: after a swap the system would name the old file.
    program_path: []const u8,
    /// The program's directory and name.
    place: Io.Dir,
    name: []const u8,
    states: Io.Dir,
    /// Over `update.json`.
    mutex: Io.Mutex = .init,

    pub const InitError = Allocator.Error || Io.Cancelable || error{
        /// `version`, `app` or a key of the options is not one.
        BadOptions,
        /// The program's own file or the state directory is not found.
        NoPlace,
    };

    /// Keeps `options` and opens `state_dir` (made when it is not there; the
    /// user's own directory).
    pub fn init(gpa: Allocator, io: Io, options: Options, state_dir: []const u8) InitError!Updater {
        const running = publishing.parseVersion(options.version) orelse return error.BadOptions;
        if (!goodName(options.app) or options.public_keys.len == 0) return error.BadOptions;
        const keys = try gpa.alloc(minisign.RawPublicKey, options.public_keys.len);
        errdefer gpa.free(keys);
        for (options.public_keys, keys) |text, *k| k.* = minisign.parsePublicKeyBase64(text) catch return error.BadOptions;
        const keys_pq = try gpa.alloc(minisign.RawPublicKey, options.public_keys_pq.len);
        errdefer gpa.free(keys_pq);
        for (options.public_keys_pq, keys_pq) |text, *k| k.* = minisign.slh.parsePublicKeyBase64(text) catch return error.BadOptions;

        const path = if (options.program) |p| try gpa.dupe(u8, p) else blk: {
            var buf: [std.fs.max_path_bytes]u8 = undefined;
            const n = std.process.executablePath(io, &buf) catch |e| return if (e == error.Canceled) error.Canceled else error.NoPlace;
            break :blk try gpa.dupe(u8, buf[0..n]);
        };
        errdefer gpa.free(path);
        var place = Io.Dir.cwd().openDir(io, std.fs.path.dirname(path) orelse ".", .{ .iterate = true }) catch |e|
            return if (e == error.Canceled) error.Canceled else error.NoPlace;
        errdefer place.close(io);
        Io.Dir.cwd().createDirPath(io, state_dir) catch |e| return if (e == error.Canceled) error.Canceled else error.NoPlace;
        const states = Io.Dir.cwd().openDir(io, state_dir, .{}) catch |e| return if (e == error.Canceled) error.Canceled else error.NoPlace;
        return .{
            .gpa = gpa,
            .io = io,
            .options = options,
            .running = running,
            .keys = keys,
            .keys_pq = keys_pq,
            .program_path = path,
            .place = place,
            .name = std.fs.path.basename(path),
            .states = states,
        };
    }

    pub fn deinit(u: *Updater) void {
        u.place.close(u.io);
        u.states.close(u.io);
        u.gpa.free(u.keys);
        u.gpa.free(u.keys_pq);
        u.gpa.free(u.program_path);
        u.* = undefined;
    }

    // ---- at the start ----------------------------------------------------

    /// The first thing a program does, before it shows anything. Installs
    /// what was downloaded before, and brings the previous version back when
    /// this one has started `max_starts` times without `confirm`. A failure
    /// of either is not an error: the program as it is runs on.
    pub fn begin(u: *Updater) (Allocator.Error || Io.Cancelable)!Begin {
        var arena: std.heap.ArenaAllocator = .init(u.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        try u.mutex.lock(u.io);
        defer u.mutex.unlock(u.io);
        var s = try u.load(a);
        if (s.pending) |*p| {
            if (!std.mem.eql(u8, p.version, u.options.version)) {
                // swapped, and yet this is not it: the file said another
                // version than its manifest, or was put back by hand
                // `swapped` is stored after the swap and that store can fail:
                // the download gone and the old file kept say it happened
                const swapped = p.swapped or (u.isOld(p.previous) and
                    !try u.exists(try u.beside(a, "new")) and try u.exists(p.previous));
                if (swapped) try addBad(a, &s, p.version);
                s.pending = null;
                u.store(a, &s) catch |e| if (e != error.StateNotKept) return @errorCast(e);
            } else if (p.starts < u.options.max_starts) {
                p.starts += 1;
                u.store(a, &s) catch |e| if (e != error.StateNotKept) return @errorCast(e);
                return .run;
            } else {
                // the state file is the user's to write: only a file this
                // module makes beside the program is brought back
                const previous = p.previous;
                const known = u.isOld(previous);
                try addBad(a, &s, p.version);
                s.pending = null;
                // (kept first: a version marked bad and still running is
                // better than one brought back and installed again)
                // From the mark to the rollback a cancel waits: once marked,
                // no later start brings the old file back.
                const protection = u.io.swapCancelProtection(.blocked);
                defer _ = u.io.swapCancelProtection(protection);
                u.store(a, &s) catch |e| switch (e) {
                    error.StateNotKept => return .run,
                    else => |x| return x,
                };
                if (!known) return .run;
                swapping.back(u.files(), builtin.os.tag == .windows, u.name, previous, try u.beside(a, "bad.old")) catch return .run;
                return .restart;
            }
        }
        const r = s.ready orelse return .run;
        const newer = publishing.parseVersion(r.version);
        if (newer != null and newer.?.order(u.running) == .gt and !s.isBad(r.version)) {
            if (u.installReady(a, &s)) |_| return .restart else |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Canceled => return error.Canceled,
                else => {},
            }
            s = try u.load(a);
        }
        s.ready = null;
        u.place.deleteFile(u.io, try u.beside(a, "new")) catch |e| if (e == error.Canceled) return error.Canceled;
        u.store(a, &s) catch |e| if (e != error.StateNotKept) return @errorCast(e);
        return .run;
    }

    /// The running version works (it drew its window, it answered): what was
    /// kept for a return is deleted.
    pub fn confirm(u: *Updater) void {
        // There is no error to return a cancellation in: it stays pending.
        const protection = u.io.swapCancelProtection(.blocked);
        defer _ = u.io.swapCancelProtection(protection);
        var arena: std.heap.ArenaAllocator = .init(u.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        u.mutex.lockUncancelable(u.io);
        defer u.mutex.unlock(u.io);
        var s = u.load(a) catch return;
        if (s.pending) |p| {
            // (another copy of the program may have installed the next one)
            if (!std.mem.eql(u8, p.version, u.options.version)) return;
            s.pending = null;
            u.store(a, &s) catch return;
        }
        var it = u.place.iterate();
        while (it.next(u.io) catch null) |entry| {
            // (on Windows one that still runs stays until the next time)
            if (u.isOld(entry.name)) u.place.deleteFile(u.io, entry.name) catch {};
        }
    }

    /// A file this module makes beside the program: `<name>.<version>.old`
    /// (the version before) or `<name>.bad.old`. Nothing else is renamed back
    /// or deleted (`app.exe.config.old` is somebody else's).
    fn isOld(u: *const Updater, file: []const u8) bool {
        const rest = std.mem.cutPrefix(u8, file, u.name) orelse return false;
        const dotted = std.mem.cutPrefix(u8, rest, ".") orelse return false;
        const middle = std.mem.cutSuffix(u8, dotted, ".old") orelse return false;
        // (not `goodName(file)`: the program's own name may hold what a name of
        // the source may not, a space say; `middle` can hold no separator)
        if (std.mem.eql(u8, middle, "bad")) return true;
        _ = std.SemanticVersion.parse(middle) catch return false;
        return true;
    }

    /// Starts the program again with `args` (without its own name). On POSIX
    /// it does not return but with an error; on Windows the new process runs
    /// beside this one, which has to end.
    pub fn restart(u: *const Updater, args: []const []const u8) (Allocator.Error || std.process.ReplaceError || std.process.SpawnError)!void {
        const argv = try u.gpa.alloc([]const u8, args.len + 1);
        defer u.gpa.free(argv);
        argv[0] = u.program_path;
        @memcpy(argv[1..], args);
        if (builtin.os.tag == .windows) {
            _ = try std.process.spawn(u.io, .{ .argv = argv });
            return;
        }
        return std.process.replace(u.io, .{ .argv = argv });
    }

    // ---- what is new -----------------------------------------------------

    /// What the source offers this program; null: nothing newer (or only a
    /// version that did not run here). The offer lives in `arena`.
    pub fn check(u: *Updater, arena: Allocator) CheckError!?Offer {
        const m = u.manifest(arena) catch |e| switch (e) {
            error.BadSignature => blk: {
                try u.io.sleep(.fromMilliseconds(u.options.retry_ms), .awake);
                break :blk try u.manifest(arena);
            },
            else => |x| return x,
        };
        if (!std.mem.eql(u8, m.app, u.options.app)) return error.OtherApp;
        const now = u.options.now orelse Io.Clock.real.now(u.io).toSeconds();
        if (m.expires) |t| if (now >= t) return error.Stale;
        const version = publishing.parseVersion(m.version) orelse return error.BadManifest;
        const least: ?std.SemanticVersion = if (m.min_version) |v| publishing.parseVersion(v) orelse return error.BadManifest else null;

        {
            try u.mutex.lock(u.io);
            defer u.mutex.unlock(u.io);
            var s = try u.load(arena);
            if (publishing.parseVersion(s.seen)) |seen| {
                if (version.order(u.running) == .gt and version.order(seen) == .lt) return error.Downgrade;
                if (version.order(seen) == .gt) s.seen = m.version;
            } else s.seen = m.version;
            u.store(arena, &s) catch |e| if (e != error.StateNotKept) return @errorCast(e);
            if (version.order(u.running) != .gt or s.isBad(m.version)) return null;
        }
        for (m.files) |f| {
            if (!std.mem.eql(u8, f.target, u.options.target)) continue;
            if (!goodName(f.name) or f.sha256.len != 64 or f.size == 0 or f.size > u.options.max_size) return error.BadManifest;
            if (!goodEncoding(f) or !goodDeltas(f)) return error.BadManifest;
            return .{
                .version = m.version,
                .notes = m.notes,
                .released = m.released,
                .required = if (least) |l| u.running.order(l) == .lt else false,
                .file = f,
            };
        }
        return error.NoBuild;
    }

    fn manifest(u: *Updater, arena: Allocator) CheckError!Manifest {
        const text = u.fetch(arena, manifest_name, max_manifest) catch |e| return notThere(e);
        const signature = u.fetch(arena, signature_name, max_manifest) catch |e| return notThere(e);
        try checkSignature(arena, u.keys, text, signature);
        if (u.keys_pq.len != 0) {
            const second = u.fetch(arena, signature_pq_name, max_signature_pq) catch |e| return switch (e) {
                // not a source that is away: the release lacks what this program requires
                error.NotThere => error.BadSignature,
                else => |x| x,
            };
            try checkSignaturePq(arena, u.keys_pq, text, second);
        }
        return parse(arena, text);
    }

    const FetchError = Allocator.Error || Io.Cancelable || error{ Unreachable, NotThere };

    fn notThere(e: FetchError) CheckError {
        return switch (e) {
            error.NotThere => error.Unreachable,
            else => |x| x,
        };
    }

    fn isUrl(u: *const Updater) bool {
        return std.mem.startsWith(u8, u.options.source, "https://") or std.mem.startsWith(u8, u.options.source, "http://");
    }

    fn url(u: *const Updater, arena: Allocator, name: []const u8) ![]const u8 {
        return arena.print("{s}/{s}", .{ std.mem.trimEnd(u8, u.options.source, "/"), name });
    }

    fn fetch(u: *Updater, arena: Allocator, name: []const u8, limit: usize) FetchError![]const u8 {
        if (u.isUrl()) {
            var client: http.Client = .init(u.io, u.gpa, u.options.client);
            defer client.deinit();
            return get(&client, arena, try u.url(arena, name), limit) catch |e| switch (e) {
                error.OutOfMemory => error.OutOfMemory,
                error.Canceled => error.Canceled,
                error.NotThere => error.NotThere,
                else => error.Unreachable,
            };
        }
        var dir = Io.Dir.cwd().openDir(u.io, u.options.source, .{}) catch |e| return if (e == error.Canceled) error.Canceled else error.Unreachable;
        defer dir.close(u.io);
        try u.onlyFile(dir, name);
        return dir.readFileAlloc(u.io, name, arena, .limited(limit)) catch |e| switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled => error.Canceled,
            else => error.Unreachable,
        };
    }

    fn get(client: *http.Client, arena: Allocator, address: []const u8, limit: usize) ![]const u8 {
        var res = try client.request(.get, address, .{});
        defer res.deinit();
        if (res.status == 404 or res.status == 410) return error.NotThere;
        if (res.status < 200 or res.status >= 300) return error.UnexpectedStatus;
        return res.readAllAlloc(arena, limit);
    }

    /// A source file has to be a regular one: opening a FIFO for reading
    /// waits for a writer that need not come.
    fn onlyFile(u: *const Updater, dir: Io.Dir, name: []const u8) (Io.Cancelable || error{ Unreachable, NotThere })!void {
        const st = dir.statFile(u.io, name, .{}) catch |e| return switch (e) {
            error.Canceled => error.Canceled,
            error.FileNotFound => error.NotThere,
            else => error.Unreachable,
        };
        if (st.kind != .file) return error.Unreachable;
    }

    fn exists(u: *const Updater, name: []const u8) Io.Cancelable!bool {
        _ = u.place.statFile(u.io, name, .{}) catch |e| return if (e == error.Canceled) error.Canceled else false;
        return true;
    }

    // ---- the new file ----------------------------------------------------

    /// Puts the offered file beside the program, checked. The next `begin`
    /// installs it, or `install` now. `done` counts the bytes.
    pub fn download(u: *Updater, offer: *const Offer, done: ?*std.atomic.Value(u64)) DownloadError!void {
        _ = try u.downloadVia(offer, done);
    }

    /// `download`, and which way it went. With patches in the offer the installed program is
    /// hashed; a patch from exactly that file is downloaded and applied (the result is checked
    /// against the signed size and hash as a whole file is), and a failure of it (`BadDownload`,
    /// `Unreachable`) is followed by the whole file. `done` restarts at 0 then.
    pub fn downloadVia(u: *Updater, offer: *const Offer, done: ?*std.atomic.Value(u64)) DownloadError!Via {
        var arena: std.heap.ArenaAllocator = .init(u.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const new = try u.beside(a, "new");
        const ready: State.Ready = .{ .version = offer.version, .size = offer.file.size, .sha256 = offer.file.sha256 };
        if (done) |d| d.store(0, .monotonic);
        if (try u.holds(new, &ready)) {
            if (done) |d| d.store(ready.size, .monotonic);
            try u.keepReady(a, ready);
            return .already_downloaded;
        }
        const part = try u.beside(a, "new.part");
        var via: Via = .whole;
        const mode = if (u.place.statFile(u.io, u.name, .{})) |st| st.permissions else |_| Io.File.Permissions.executable_file;
        {
            const f = u.place.createFile(u.io, part, .{ .truncate = false, .permissions = mode, .lock = .exclusive, .lock_nonblocking = true }) catch |e| return switch (e) {
                error.Canceled => error.Canceled,
                error.WouldBlock => error.Busy,
                else => error.NotWritable,
            };
            defer f.close(u.io);
            errdefer u.place.deleteFile(u.io, part) catch {};
            f.setLength(u.io, 0) catch |e| return if (e == error.Canceled) error.Canceled else error.NotWritable;
            via = try u.fill(a, f, &offer.file, done);
            f.sync(u.io) catch |e| return if (e == error.Canceled) error.Canceled else error.NotWritable;
            // Renamed while the lock is held: after it another process could
            // empty the part and have it renamed in its place.
            u.place.rename(part, u.place, new, u.io) catch |e| return if (e == error.Canceled) error.Canceled else error.NotWritable;
        }
        try u.keepReady(a, ready);
        return via;
    }

    fn keepReady(u: *Updater, a: Allocator, ready: State.Ready) (Allocator.Error || Io.Cancelable || error{StateNotKept})!void {
        try u.mutex.lock(u.io);
        defer u.mutex.unlock(u.io);
        var s = try u.load(a);
        s.ready = ready;
        return u.store(a, &s);
    }

    /// A file of the source and how to read it: as it is, or as zstd frames of `stored_size`
    /// bytes, with `prefix` (the installed program) as the history of the first frame.
    const Form = struct {
        name: []const u8,
        stored_size: ?u64,
        prefix: []const u8 = &.{},
    };

    /// Fills `f` with the program: by a patch when one fits the installed file, else whole.
    fn fill(u: *Updater, a: Allocator, f: Io.File, want: *const Manifest.File, done: ?*std.atomic.Value(u64)) DownloadError!Via {
        var failed = false;
        if (want.deltas.len != 0 and want.size <= max_delta_file) {
            const old = try u.installedBytes();
            defer if (old) |o| u.gpa.free(o);
            if (old) |bytes| if (pickDelta(want, bytes)) |d| {
                const form: Form = .{ .name = d.name, .stored_size = d.stored_size, .prefix = bytes };
                if (u.stream(a, f, form, want, done)) |_| return .delta else |e| switch (e) {
                    error.BadDownload, error.Unreachable => failed = true,
                    else => |x| return x,
                }
                // (what the patch wrote is not kept: the whole file is written from the start)
                f.setLength(u.io, 0) catch |e| return if (e == error.Canceled) error.Canceled else error.NotWritable;
                if (done) |c| c.store(0, .monotonic);
            };
        }
        try u.stream(a, f, .{ .name = want.name, .stored_size = want.stored_size }, want, done);
        return if (failed) .whole_after_failed_delta else .whole;
    }

    /// The installed program, when it can be a patch's base: not empty, at most `max_delta_file`
    /// bytes, and read whole. Null: no patch.
    fn installedBytes(u: *Updater) (Allocator.Error || Io.Cancelable)!?[]u8 {
        const st = u.place.statFile(u.io, u.name, .{}) catch |e| return if (e == error.Canceled) error.Canceled else null;
        if (st.size == 0 or st.size > max_delta_file) return null;
        const f = u.place.openFile(u.io, u.name, .{}) catch |e| return if (e == error.Canceled) error.Canceled else null;
        defer f.close(u.io);
        const bytes = try u.gpa.alloc(u8, @intCast(st.size));
        errdefer u.gpa.free(bytes);
        var r = f.reader(u.io, &.{});
        const n = r.interface.readSliceShort(bytes) catch {
            try u.io.checkCancel();
            u.gpa.free(bytes);
            return null;
        };
        if (n != bytes.len) {
            u.gpa.free(bytes);
            return null;
        }
        return bytes;
    }

    fn stream(u: *Updater, a: Allocator, f: Io.File, form: Form, want: *const Manifest.File, done: ?*std.atomic.Value(u64)) DownloadError!void {
        if (u.isUrl()) {
            var client: http.Client = .init(u.io, u.gpa, u.options.client);
            defer client.deinit();
            var res = client.request(.get, try u.url(a, form.name), .{}) catch |e| return switch (e) {
                error.OutOfMemory => error.OutOfMemory,
                error.Canceled => error.Canceled,
                else => error.Unreachable,
            };
            defer res.deinit();
            if (res.status != 200) return error.Unreachable;
            return u.copy(res.reader(), f, form, want, done);
        }
        var dir = Io.Dir.cwd().openDir(u.io, u.options.source, .{}) catch |e| return if (e == error.Canceled) error.Canceled else error.Unreachable;
        defer dir.close(u.io);
        u.onlyFile(dir, form.name) catch |e| return if (e == error.Canceled) error.Canceled else error.Unreachable;
        const from = dir.openFile(u.io, form.name, .{}) catch |e| return if (e == error.Canceled) error.Canceled else error.Unreachable;
        defer from.close(u.io);
        var buf: [4096]u8 = undefined;
        var r = from.reader(u.io, &buf);
        return u.copy(&r.interface, f, form, want, done);
    }

    /// Writes what `from` gives to `to`, decoded when the form says the file is compressed;
    /// at most `want.size` bytes of it, whatever the source sends (a zstd bomb stops at one
    /// read past the declared size), and the SHA-256 of what was written must be the signed one.
    fn copy(u: *Updater, from: *Io.Reader, to: Io.File, form: Form, want: *const Manifest.File, done: ?*std.atomic.Value(u64)) DownloadError!void {
        const buf = try u.gpa.alloc(u8, 64 * 1024);
        defer u.gpa.free(buf);
        var w = to.writer(u.io, &.{});
        var hash: Sha256 = .init(.{});
        var left = want.size;

        // (only a compressed form) the stored bytes are cut at the signed `stored_size`, then decoded
        const compressed = form.stored_size != null;
        var no_buf: [0]u8 = .{};
        const packed_buf: []u8 = if (compressed) try u.gpa.alloc(u8, 64 * 1024) else &no_buf;
        defer if (compressed) u.gpa.free(packed_buf);
        var limited = from.limited(.limited64(form.stored_size orelse 0), packed_buf);
        var decoder: zstd.DecompressReader = undefined;
        if (compressed) decoder = zstd.DecompressReader.init(u.gpa, &limited.interface, &.{}, .{
            .prefix = if (form.prefix.len != 0) form.prefix else null,
        }) catch |e| return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.BadDownload,
        };
        defer if (compressed) decoder.deinit();
        const source: *Io.Reader = if (compressed) &decoder.interface else from;

        while (true) {
            // one byte more than is left: enough to see that the source has more
            const room = buf[0..@min(buf.len, left +| 1)];
            const n = source.readSliceShort(room) catch {
                try u.io.checkCancel();
                // a frame that does not decode is a bad file; a source that failed is not there
                if (compressed) if (decoder.err) |e| return if (e == error.OutOfMemory) error.OutOfMemory else error.BadDownload;
                return error.Unreachable;
            };
            if (n > left) return error.BadDownload;
            left -= n;
            hash.update(buf[0..n]);
            w.interface.writeAll(buf[0..n]) catch {
                try u.io.checkCancel();
                return error.NotWritable;
            };
            if (done) |d| _ = d.fetchAdd(n, .monotonic);
            if (n < room.len) break;
        }
        // (the stored file was all there: a shorter one ends inside the last frame or before `stored_size`)
        if (compressed and limited.remaining != .nothing) return error.BadDownload;
        if (left != 0 or !sameHash(&hash, want.sha256)) return error.BadDownload;
    }

    /// The file beside the program is that version, unchanged.
    fn holds(u: *Updater, name: []const u8, want: *const State.Ready) (Allocator.Error || Io.Cancelable)!bool {
        const f = u.place.openFile(u.io, name, .{}) catch |e| return if (e == error.Canceled) error.Canceled else false;
        defer f.close(u.io);
        const buf = try u.gpa.alloc(u8, 64 * 1024);
        defer u.gpa.free(buf);
        var r = f.reader(u.io, &.{});
        var hash: Sha256 = .init(.{});
        var size: u64 = 0;
        while (true) {
            const n = r.interface.readSliceShort(buf) catch {
                try u.io.checkCancel();
                return false;
            };
            size += n;
            if (size > want.size) return false;
            hash.update(buf[0..n]);
            if (n < buf.len) break;
        }
        return size == want.size and sameHash(&hash, want.sha256);
    }

    /// Makes the downloaded version the program's file; this process runs on
    /// as the old one until `restart`.
    pub fn install(u: *Updater) InstallError!void {
        var arena: std.heap.ArenaAllocator = .init(u.gpa);
        defer arena.deinit();
        try u.mutex.lock(u.io);
        defer u.mutex.unlock(u.io);
        var s = try u.load(arena.allocator());
        return u.installReady(arena.allocator(), &s);
    }

    fn installReady(u: *Updater, a: Allocator, s: *State) InstallError!void {
        const r = s.ready orelse return error.NothingReady;
        const new = try u.beside(a, "new");
        if (!try u.holds(new, &r)) return error.NothingReady;
        const previous = try u.beside(a, try a.print("{s}.old", .{u.options.version}));
        s.pending = .{ .version = r.version, .previous = previous };
        s.ready = null;
        // before the file: a version that does not start must be found here
        try u.store(a, s);
        // From here to the record of the swap nothing is left half done; a
        // cancellation requested meanwhile stays pending for the caller.
        const protection = u.io.swapCancelProtection(.blocked);
        defer _ = u.io.swapCancelProtection(protection);
        swapping.forward(u.files(), builtin.os.tag == .windows, u.name, new, previous) catch {
            s.pending = null;
            s.ready = r;
            u.store(a, s) catch {};
            return error.NotWritable;
        };
        try swapping.syncDir(u.io, u.place);
        s.pending.?.swapped = true;
        // Not an error: the program is swapped. `begin` reads the files too.
        u.store(a, s) catch {};
    }

    fn files(u: *Updater) swapping.Files {
        return .{ .io = u.io, .dir = u.place };
    }

    /// `billing.new`: beside the program, so that a rename is enough.
    fn beside(u: *const Updater, a: Allocator, suffix: []const u8) Allocator.Error![]const u8 {
        return a.print("{s}.{s}", .{ u.name, suffix });
    }

    // ---- the state -------------------------------------------------------

    /// What cannot be read is as if it were not there.
    fn load(u: *Updater, a: Allocator) (Allocator.Error || Io.Cancelable)!State {
        const text = u.states.readFileAlloc(u.io, state_name, a, .limited(64 * 1024)) catch |e| return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.Canceled => error.Canceled,
            else => .{},
        };
        return std.json.parseFromSliceLeaky(State, a, text, .{ .ignore_unknown_fields = true }) catch |e| return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            else => .{},
        };
    }

    const StoreError = Allocator.Error || Io.Cancelable || error{StateNotKept};

    fn store(u: *Updater, a: Allocator, s: *const State) StoreError!void {
        const text = try std.json.Stringify.valueAlloc(a, s.*, .{ .whitespace = .indent_2 });
        swapping.writeWhole(u.io, u.states, state_name, text) catch |e| return if (e == error.Canceled) error.Canceled else error.StateNotKept;
    }

    fn addBad(a: Allocator, s: *State, version: []const u8) Allocator.Error!void {
        if (s.isBad(version)) return;
        // (the last few are enough: an older one cannot come again)
        const keep = s.bad[s.bad.len -| 7..];
        const bad = try a.alloc([]const u8, keep.len + 1);
        @memcpy(bad[0..keep.len], keep);
        bad[keep.len] = version;
        s.bad = bad;
    }
};

pub const VerifyError = error{ OutOfMemory, BadSignature, BadManifest };

/// Parses a manifest after its signature was found good with one of `keys`.
/// A program that has a second key calls `verifyBoth`.
pub fn verify(arena: Allocator, keys: []const minisign.RawPublicKey, text: []const u8, signature: []const u8) VerifyError!Manifest {
    try checkSignature(arena, keys, text, signature);
    return parse(arena, text);
}

/// `verify` with the SLH-DSA signature required as well: one of `keys` and one
/// of `keys_pq` each. An empty list accepts nothing.
pub fn verifyBoth(
    arena: Allocator,
    keys: []const minisign.RawPublicKey,
    keys_pq: []const minisign.RawPublicKey,
    text: []const u8,
    signature: []const u8,
    signature_pq: []const u8,
) VerifyError!Manifest {
    try checkSignature(arena, keys, text, signature);
    try checkSignaturePq(arena, keys_pq, text, signature_pq);
    return parse(arena, text);
}

fn checkSignaturePq(arena: Allocator, keys: []const minisign.RawPublicKey, text: []const u8, signature: []const u8) error{ OutOfMemory, BadSignature }!void {
    const s = minisign.slh.parseSignatureFile(signature) catch return error.BadSignature;
    for (keys) |k| {
        if (!std.mem.eql(u8, &k.key_number, &s.signature.key_number)) continue;
        return minisign.slh.verifyFile(arena, k, text, &s) catch |e| if (e == error.OutOfMemory) error.OutOfMemory else error.BadSignature;
    }
    return error.BadSignature;
}

fn checkSignature(arena: Allocator, keys: []const minisign.RawPublicKey, text: []const u8, signature: []const u8) error{ OutOfMemory, BadSignature }!void {
    const s = minisign.parseSignatureFile(signature) catch return error.BadSignature;
    for (keys) |k| {
        if (!std.mem.eql(u8, &k.key_number, &s.signature.key_number)) continue;
        return minisign.verifyFile(arena, k, text, s) catch |e| if (e == error.OutOfMemory) error.OutOfMemory else error.BadSignature;
    }
    return error.BadSignature;
}

/// A manifest whose signatures are good.
fn parse(arena: Allocator, text: []const u8) error{ OutOfMemory, BadManifest }!Manifest {
    // (the number alone first: a later format may differ in anything else)
    const Head = struct { format: u32 = 1 };
    const head = std.json.parseFromSliceLeaky(Head, arena, text, .{ .ignore_unknown_fields = true }) catch |e| return if (e == error.OutOfMemory) error.OutOfMemory else error.BadManifest;
    if (head.format != 1) return error.BadManifest;
    return std.json.parseFromSliceLeaky(Manifest, arena, text, .{ .ignore_unknown_fields = true }) catch |e| if (e == error.OutOfMemory) error.OutOfMemory else error.BadManifest;
}

/// Longest a zstd frame may be beyond its input: `ZSTD_compressBound` is size + size/256 + a few
/// bytes per block; this is twice that, plus a constant for a small file.
fn storedAtMost(size: u64) u64 {
    return size +| (size >> 7) +| 1024;
}

/// `encoding` is null with no `stored_size`, or `"zstd"` with a `stored_size` that a
/// compressed form of `size` bytes can have. Nothing else is a manifest.
fn goodEncoding(f: Manifest.File) bool {
    const e = f.encoding orelse return f.stored_size == null;
    if (!std.mem.eql(u8, e, "zstd")) return false;
    const n = f.stored_size orelse return false;
    return n != 0 and n <= storedAtMost(f.size);
}

/// The patch made from exactly this program, if the manifest has one.
fn pickDelta(f: *const Manifest.File, installed: []const u8) ?Manifest.Delta {
    var digest: [32]u8 = undefined;
    Sha256.hash(installed, &digest, .{});
    for (f.deltas) |d| {
        var from: [32]u8 = undefined;
        const got = std.fmt.hexToBytes(&from, d.from_sha256) catch continue;
        if (std.mem.eql(u8, got, &digest)) return d;
    }
    return null;
}

/// The patches of a file the manifest offers are well formed: few, plain names of other files,
/// a hash of 64 hexadecimal digits, a stored size a frame of `size` bytes can have.
fn goodDeltas(f: Manifest.File) bool {
    if (f.deltas.len > max_deltas) return false;
    for (f.deltas) |d| {
        if (!goodName(d.name) or std.mem.eql(u8, d.name, f.name)) return false;
        var from: [32]u8 = undefined;
        const got = std.fmt.hexToBytes(&from, d.from_sha256) catch return false;
        if (got.len != 32) return false;
        if (d.stored_size == 0 or d.stored_size > storedAtMost(f.size)) return false;
    }
    return true;
}

/// A plain name of a file on every system, and as it stands in a URL.
pub fn goodName(name: []const u8) bool {
    if (name.len == 0 or name.len > 200 or name[0] == '.' or name[0] == '-' or name[name.len - 1] == '.') return false;
    for (name) |c| if (!std.ascii.isAlphanumeric(c) and c != '.' and c != '_' and c != '-' and c != '+') return false;
    return true;
}

fn sameHash(h: *Sha256, hex: []const u8) bool {
    var digest: [32]u8 = undefined;
    h.final(&digest);
    var want: [32]u8 = undefined;
    const got = std.fmt.hexToBytes(&want, hex) catch return false;
    return got.len == 32 and std.mem.eql(u8, &digest, &want);
}

test {
    _ = publishing;
    _ = swapping;
    _ = @import("tests.zig");
    _ = @import("fuzz_test.zig");
}
