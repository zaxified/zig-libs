// SPDX-License-Identifier: MIT

//! pgmigrate — versions of a PostgreSQL schema, carried inside the program
//! and applied by it: numbered SQL files, a history table with their
//! checksums, one advisory lock, a transaction per file, forward only.
//!
//!     const schema = pgmigrate.list(&.{
//!         .{ .file = "0001_init.sql", .sql = @embedFile("schema/0001_init.sql") },
//!         .{ .file = "0002_tags.sql", .sql = @embedFile("schema/0002_tags.sql") },
//!     });                                              // checked at compile time
//!     const o: pgmigrate.Options = .{ .component = "billing" };
//!     const r = try pgmigrate.inspect(conn, &schema, o);
//!     switch (r.state) {
//!         .current => {},
//!         .pending => if (r.may_apply) {
//!             var fault: pgmigrate.Fault = .{};
//!             _ = try pgmigrate.apply(conn, &schema, o, &fault);
//!         } else …,                                    // ask the administrator
//!         .newer => |n| if (!n.compatible) …,          // the program is old
//!         .unmanaged, .differs => …,                   // somebody has to look
//!     }
//!
//! A file's first comment lines may hold directives:
//! `-- pgmigrate: no-transaction` (one statement that cannot run in a
//! transaction, such as `CREATE INDEX CONCURRENTLY`; it may run twice, so it
//! has to be idempotent) and `-- pgmigrate: compatible` (programs that do not
//! know this version yet may go on working).
//!
//! A repeatable file (`R__name.sql`, `listRepeatable`, `Options.repeatable`) runs after
//! the versions whenever its text changes; each run is a row of a table of its own.
//! A version may be code instead of a file (`File.code`): a function that gets
//! the connection inside the version's transaction, for a data fix SQL cannot
//! say; its checksum is of a value the caller gives. `Options.target` stops `apply` after a version. `Options.placeholders`
//! replaces `${name}` in the files with the caller's values before they run
//! (Flyway's placeholders; the checksum stays that of the file as written).
//!
//! An applied file is never changed: a mistake is mended by the next one.

const std = @import("std");
const pg = @import("pg");

const Conn = pg.conn.Conn;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const meta = .{
    .doc = "PostgreSQL schema versions applied by the program that carries them: numbered SQL files checked at compile time, a history table with SHA-256 checksums, one session-level advisory lock, a transaction per file (or a marked statement outside one), the baseline of an existing database, programs older than the database, a script for an administrator; refinery, dbmate and Flyway as the model",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .client,
    .concurrency = .reentrant,
    .model_after = "refinery (Rust: embedded files, divergent and missing versions refused), dbmate (one advisory lock over all files, a transaction per file with an opt-out), Flyway (baseline, checksums)",
    .deps = .{"pg"}, // pg: the connection the files run on
};

// ---- the files -------------------------------------------------------------

/// A schema file as the program embeds it.
pub const File = struct {
    /// `0007_invoice_notes.sql`: the version and a name. A version that is code
    /// (`code` set) is `0008_fix_prices.code`, with `sql` empty.
    file: []const u8,
    sql: []const u8 = "",
    /// The body of the version, instead of SQL.
    code: ?Code = null,
};

/// A version whose body is a function of the caller's, for what SQL alone cannot say
/// (a data fix, a recomputation). It runs on the run's connection between `BEGIN`
/// and the history row's `INSERT`, in the version's transaction: what it did and the row
/// are committed together, and an error it returns rolls both back (the earlier versions stay).
/// It has the run's session settings (`statement_timeout` off, a short `lock_timeout`),
/// has to leave no result open and the transaction as it found it (a `COMMIT` or `ROLLBACK` is
/// `error.TransactionEnded`), and may run again when a table is in use (`Options.lock_tries`),
/// so it must not have effects outside the database that cannot be repeated.
pub const Code = struct {
    ctx: ?*anyopaque = null,
    /// `error.ServerError` and `error.Canceled` are returned by `apply` as they are
    /// (`Fault` has the server's message); any other error is `error.CodeFailed`, and
    /// `Fault.code_error` has its name.
    func: *const fn (ctx: ?*anyopaque, c: *Conn) anyerror!void,
    /// What the code is as a version: any text, kept by the program as long as the
    /// code does what it did. Its SHA-256 is the version's checksum, so changing it is
    /// `Differs` for a database that has the old one, as a changed file is. Not the
    /// code's bytes (the module cannot see them): a name and a number, `"fix-prices 1"`.
    identity: []const u8,
    /// As `-- pgmigrate: compatible` in a file.
    compatible: bool = false,
};

pub const Migration = struct {
    version: u32,
    name: []const u8,
    sql: []const u8,
    /// Runs inside a transaction together with its row of the history.
    transaction: bool = true,
    /// A program that does not know this version may go on working.
    compatible: bool = false,
    /// Set: the version is this function (and `sql` is empty).
    code: ?Code = null,
    /// `.repeatable` (from `R__<name>.sql`, `Options.repeatable`): not a version. `version` is 0,
    /// the file runs again after the versions whenever its checksum (of the text after the
    /// placeholders are replaced, as Flyway's) is not that of its latest run.
    kind: Kind = .versioned,

    pub const Kind = enum { versioned, repeatable };

    pub const ParseError = error{
        /// Not `<digits>_<a-z, 0-9, _>.sql`, or the version is 0.
        BadFileName,
        /// `-- pgmigrate: …` with a word it does not know.
        UnknownDirective,
    };

    pub fn parse(f: File) ParseError!Migration {
        if (std.mem.startsWith(u8, f.file, repeatable_prefix)) return parseRepeatable(f);
        const ext = if (f.code != null) ".code" else ".sql";
        // a version is a file or code, not both
        if (f.code != null and f.sql.len != 0) return error.BadFileName;
        const stem = if (std.mem.endsWith(u8, f.file, ext)) f.file[0 .. f.file.len - ext.len] else return error.BadFileName;
        const at = std.mem.findScalar(u8, stem, '_') orelse return error.BadFileName;
        var m: Migration = .{ .version = 0, .name = stem[at + 1 ..], .sql = f.sql };
        for (stem[0..at]) |ch| {
            if (ch < '0' or ch > '9') return error.BadFileName;
            m.version = m.version *| 10 +| (ch - '0');
        }
        if (m.version == 0 or m.version > max_version or !validName(m.name)) return error.BadFileName;
        if (f.code) |code| {
            m.code = code;
            m.compatible = code.compatible;
            return m;
        }
        try m.readDirectives();
        return m;
    }

    /// `R__<name>.sql`: Flyway's name of a repeatable migration. A directive `no-transaction` is
    /// read; `compatible` is for versions (a repeatable one is no version) and is `UnknownDirective`.
    fn parseRepeatable(f: File) ParseError!Migration {
        if (f.code != null or !std.mem.endsWith(u8, f.file, ".sql")) return error.BadFileName;
        const name = f.file[repeatable_prefix.len .. f.file.len - 4];
        if (!validName(name)) return error.BadFileName;
        var m: Migration = .{ .version = 0, .name = name, .sql = f.sql, .kind = .repeatable };
        try m.readDirectives();
        if (m.compatible) return error.UnknownDirective;
        return m;
    }

    /// Those of the comment lines before the first statement.
    fn readDirectives(m: *Migration) ParseError!void {
        var rest = body(m.sql);
        while (rest.len > 0) {
            const end = std.mem.findScalar(u8, rest, '\n') orelse rest.len;
            const line = std.mem.trim(u8, rest[0..end], " \t\r");
            rest = rest[@min(end + 1, rest.len)..];
            if (line.len == 0) continue;
            if (!std.mem.startsWith(u8, line, "--")) return;
            const text = std.mem.trimStart(u8, line[2..], " \t");
            if (!std.mem.startsWith(u8, text, directive)) continue;
            const word = std.mem.trim(u8, text[directive.len..], " \t");
            if (std.mem.eql(u8, word, "no-transaction")) {
                m.transaction = false;
            } else if (std.mem.eql(u8, word, "compatible")) {
                m.compatible = true;
            } else return error.UnknownDirective;
        }
    }

    pub const Checksum = [2 * Sha256.digest_length]u8;

    /// SHA-256 of the file, in hexadecimal. A byte order mark and the CR of a
    /// CRLF do not count: a checkout on Windows is the same file. Of code:
    /// SHA-256 of `Code.identity`.
    pub fn checksum(m: *const Migration) Checksum {
        // code: of the value the caller gave
        if (m.code) |code| {
            var h: Sha256 = .init(.{});
            h.update(code.identity);
            return std.fmt.bytesToHex(h.finalResult(), .lower);
        }
        var sum: Summer = .init();
        sum.feed(body(m.sql));
        return sum.finish();
    }
};

/// The checksum of a text as it is written: a CR before an LF does not count.
const Summer = struct {
    h: Sha256 = .init(.{}),
    /// A CR was seen and the byte after it was not yet.
    cr: bool = false,
    /// For `replacePlaceholders` to write the text into.
    w: std.Io.Writer,

    fn init() Summer {
        return .{ .w = .{ .buffer = &.{}, .vtable = &.{ .drain = drain } } };
    }

    fn feed(s: *Summer, bytes: []const u8) void {
        for (bytes) |b| {
            if (b == '\n') {
                s.cr = false; // CRLF is LF
                s.h.update("\n");
                continue;
            }
            if (s.cr) s.h.update("\r");
            s.cr = b == '\r';
            if (!s.cr) s.h.update(&.{b});
        }
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const s: *Summer = @alignCast(@fieldParentPtr("w", w));
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            s.feed(d);
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| s.feed(last);
        return n + last.len * splat;
    }

    fn finish(s: *Summer) Migration.Checksum {
        if (s.cr) s.h.update("\r");
        return std.fmt.bytesToHex(s.h.finalResult(), .lower);
    }
};

/// What a repeatable file's checksum is: of its text after the placeholders are replaced (Flyway's
/// `SqlMigrationResolver.getChecksumForLoadableResource`), so another value makes it run again.
pub fn repeatableChecksum(m: *const Migration, p: *const Placeholders) error{UnknownPlaceholder}!Migration.Checksum {
    var sum: Summer = .init();
    replacePlaceholders(&sum.w, body(m.sql), p.*, null) catch |e| switch (e) {
        error.UnknownPlaceholder => return error.UnknownPlaceholder,
        error.WriteFailed => unreachable, // the sum does not fail
    };
    return sum.finish();
}

const repeatable_prefix = "R__";
/// The repeatable table is the history table's name and this.
const repeatable_suffix = "_repeatable";

const directive = "pgmigrate:";
/// Of the history's `integer`.
const max_version = std.math.maxInt(i32);
/// What an identifier and a message keep of a name.
const max_name = 63;

/// The text the server gets: a byte order mark is no SQL.
fn body(sql: []const u8) []const u8 {
    return if (std.mem.startsWith(u8, sql, "\xEF\xBB\xBF")) sql[3..] else sql;
}

fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > max_name) return false;
    for (name) |ch| switch (ch) {
        'a'...'z', '0'...'9', '_' => {},
        else => return false,
    };
    return true;
}

pub const ListError = Migration.ParseError || error{
    /// The versions are not 1, 2, 3 … in this order.
    NotConsecutive,
};

/// The files as migrations; a wrong name, a directive it does not know or a
/// version missing in the row 1, 2, 3 … is a compile error.
pub fn list(comptime files: []const File) [files.len]Migration {
    const done = comptime blk: {
        @setEvalBranchQuota(1_000_000);
        var out: [files.len]Migration = undefined;
        for (files, &out) |f, *m| {
            m.* = Migration.parse(f) catch |e|
                @compileError("pgmigrate: " ++ f.file ++ ": " ++ @errorName(e));
            if (m.kind == .repeatable) @compileError("pgmigrate: " ++ f.file ++ ": a repeatable file goes through listRepeatable");
        }
        check(&out) catch |e| @compileError("pgmigrate: " ++ @errorName(e));
        break :blk out;
    };
    return done;
}

/// Flyway's repeatable migrations, `R__<name>.sql`: a list for `Options.repeatable`, in the
/// order of the names (they run in that order, after the versions), a wrong name, a
/// directive it does not know or a name twice a compile error.
pub fn listRepeatable(comptime files: []const File) [files.len]Migration {
    const done = comptime blk: {
        @setEvalBranchQuota(1_000_000);
        var out: [files.len]Migration = undefined;
        for (files, &out) |f, *m| {
            m.* = Migration.parse(f) catch |e|
                @compileError("pgmigrate: " ++ f.file ++ ": " ++ @errorName(e));
            if (m.kind != .repeatable) @compileError("pgmigrate: " ++ f.file ++ ": not a repeatable file (R__<name>.sql)");
        }
        // by name: the caller's order is no matter
        for (1..out.len) |i| {
            var j = i;
            while (j > 0 and std.mem.order(u8, out[j - 1].name, out[j].name) == .gt) : (j -= 1) {
                const t = out[j - 1];
                out[j - 1] = out[j];
                out[j] = t;
            }
        }
        checkRepeatable(&out) catch |e| @compileError("pgmigrate: repeatable files: " ++ @errorName(e) ++ " (a name twice?)");
        break :blk out;
    };
    return done;
}

/// What `listRepeatable` checks, for files read at run time: all `.repeatable`, valid names,
/// strictly ascending (so no name twice); `NotConsecutive` otherwise.
pub fn checkRepeatable(migrations: []const Migration) ListError!void {
    for (migrations, 0..) |*m, i| {
        if (m.kind != .repeatable or m.version != 0 or m.code != null or !validName(m.name)) return error.BadFileName;
        if (i > 0 and std.mem.order(u8, migrations[i - 1].name, m.name) != .lt) return error.NotConsecutive;
    }
}

/// What `list` checks, for files read at run time.
pub fn check(migrations: []const Migration) ListError!void {
    for (migrations, 1..) |*m, want| {
        if (m.version != want) return error.NotConsecutive;
        if (!validName(m.name)) return error.BadFileName;
    }
}

// ---- options, results ------------------------------------------------------

pub const Options = struct {
    /// Whose versions: several programs may keep theirs in one database.
    component: []const u8 = "main",
    /// The history table, one identifier in the current schema.
    table: []const u8 = "schema_history",
    /// Kept with each version this run applies.
    app_version: ?[]const u8 = null,
    /// How long to wait for another program that is applying versions.
    wait: std.Io.Duration = .fromSeconds(60),
    /// How long a statement of a file may wait for a table in use, and how
    /// many times the file is tried.
    lock_timeout_ms: u32 = 5000,
    lock_tries: u8 = 3,
    /// Told about the progress; `false` stops before the next file (or ends
    /// the waiting): `error.Stopped`.
    observer: ?Observer = null,
    /// Filled while another program holds the lock (before every `waiting`
    /// event, and before `Busy` is returned): who it is. Left untouched when
    /// the lock is free at once. The module does not log it.
    holder: ?*Holder = null,
    /// Flyway's `target`: `apply` stops after this version (and `inspect`
    /// counts only what lies up to it). `null`: the whole list. A target below
    /// the database's version applies nothing and is no error; a target above
    /// the last version of the list is the last version (an upper bound, as in
    /// Flyway); 0 applies nothing. A later `apply` without it (or with a higher
    /// one) goes on from where this one stopped.
    target: ?u32 = null,
    /// Values for `${name}` in the files (Flyway's placeholders), replaced in the
    /// text the server gets, before it runs. Empty (the default): the files go
    /// to the server byte for byte, `${` and all.
    placeholders: Placeholders = .{},
    /// Flyway's repeatable migrations (`listRepeatable`): after the versions, each one whose
    /// checksum (of its text after the placeholders) is not that of its latest run, in the
    /// order of the names, in a transaction of its own with its row in the table
    /// `<table>_repeatable` (made when the first one runs: the name of `table` is then at most
    /// 52 bytes, `BadOption` otherwise). Not held back by `target`. `apply` returns the versions only.
    repeatable: []const Migration = &.{},

    pub const Observer = struct {
        ctx: ?*anyopaque = null,
        func: *const fn (ctx: ?*anyopaque, e: Event) bool,
    };
};

pub const Placeholder = struct {
    /// Matched without regard to ASCII case (as Flyway does).
    name: []const u8,
    /// May be empty: the placeholder then disappears.
    value: []const u8,
};

/// Flyway's placeholders. Once `values` holds anything, every `prefix name
/// suffix` in a file has to name one of them (`error.UnknownPlaceholder`
/// otherwise, in comments and strings too); a later entry overrides an earlier
/// of the same name. A value is inserted as it is and not scanned again.
/// There is no escape for a literal prefix (Flyway has none either): choose a
/// prefix and suffix that the files do not hold.
pub const Placeholders = struct {
    values: []const Placeholder = &.{},
    prefix: []const u8 = "${",
    suffix: []const u8 = "}",

    fn lookup(p: Placeholders, name: []const u8) ?[]const u8 {
        var i = p.values.len;
        while (i > 0) {
            i -= 1;
            if (std.ascii.eqlIgnoreCase(p.values[i].name, name)) return p.values[i].value;
        }
        return null;
    }
};

pub const ReplaceError = std.Io.Writer.Error || error{
    /// A `prefix name suffix` whose name has no value, or a prefix that no
    /// suffix follows.
    UnknownPlaceholder,
};

/// Writes `text` with its placeholders replaced. With no values the text is
/// written as it is. On `UnknownPlaceholder`, `unknown` (if given) is set to
/// the name (for a prefix without a suffix: the rest of the text).
pub fn replacePlaceholders(w: *std.Io.Writer, text: []const u8, p: Placeholders, unknown: ?*[]const u8) ReplaceError!void {
    if (p.values.len == 0 or p.prefix.len == 0 or p.suffix.len == 0) return w.writeAll(text);
    var rest = text;
    while (std.mem.find(u8, rest, p.prefix)) |at| {
        try w.writeAll(rest[0..at]);
        const after = rest[at + p.prefix.len ..];
        const end = std.mem.find(u8, after, p.suffix) orelse {
            if (unknown) |u| u.* = after;
            return error.UnknownPlaceholder;
        };
        const value = p.lookup(after[0..end]) orelse {
            if (unknown) |u| u.* = after[0..end];
            return error.UnknownPlaceholder;
        };
        try w.writeAll(value);
        rest = after[end + p.suffix.len ..];
    }
    try w.writeAll(rest);
}

/// The session that holds the advisory lock, as `pg_locks` and
/// `pg_stat_activity` show it to the waiting one. A role that may not see
/// another role's session gets a pid and empty texts; texts are cut at
/// `Holder.max_text` bytes.
pub const Holder = struct {
    /// 0: nobody was found (it let go, or the role may not see it).
    pid: u32 = 0,
    application_name_buf: [max_text]u8 = undefined,
    application_name_len: u8 = 0,
    client_addr_buf: [max_text]u8 = undefined,
    client_addr_len: u8 = 0,
    backend_start_buf: [max_text]u8 = undefined,
    backend_start_len: u8 = 0,
    state_buf: [max_text]u8 = undefined,
    state_len: u8 = 0,
    query_start_buf: [max_text]u8 = undefined,
    query_start_len: u8 = 0,

    pub const max_text = 64;

    pub fn found(h: *const Holder) bool {
        return h.pid != 0;
    }
    pub fn applicationName(h: *const Holder) []const u8 {
        return h.application_name_buf[0..h.application_name_len];
    }
    /// The text of the address; empty on a Unix socket.
    pub fn clientAddr(h: *const Holder) []const u8 {
        return h.client_addr_buf[0..h.client_addr_len];
    }
    /// A timestamp as the server prints it.
    pub fn backendStart(h: *const Holder) []const u8 {
        return h.backend_start_buf[0..h.backend_start_len];
    }
    /// `active`, `idle`, `idle in transaction`...; empty when not visible.
    pub fn state(h: *const Holder) []const u8 {
        return h.state_buf[0..h.state_len];
    }
    pub fn queryStart(h: *const Holder) []const u8 {
        return h.query_start_buf[0..h.query_start_len];
    }

    /// From the text columns `holder_sql` returns: pid, application_name,
    /// client_addr, backend_start, state, query_start. A null or a pid that
    /// is no number leaves `pid` 0.
    pub fn fromColumns(cols: []const ?[]const u8) Holder {
        var h: Holder = .{};
        if (cols.len < 6) return h;
        h.pid = if (cols[0]) |t| std.fmt.parseInt(u32, t, 10) catch 0 else 0;
        h.application_name_len = copyText(&h.application_name_buf, cols[1]);
        h.client_addr_len = copyText(&h.client_addr_buf, cols[2]);
        h.backend_start_len = copyText(&h.backend_start_buf, cols[3]);
        h.state_len = copyText(&h.state_buf, cols[4]);
        h.query_start_len = copyText(&h.query_start_buf, cols[5]);
        return h;
    }

    fn copyText(buf: *[max_text]u8, v: ?[]const u8) u8 {
        const t = v orelse return 0;
        const n = @min(t.len, max_text);
        @memcpy(buf[0..n], t[0..n]);
        return @intCast(n);
    }
};

/// Who holds the advisory lock `$1` (a bigint key, one-key form: `objsubid` 1;
/// the key's high half is `classid`, the low half `objid`, the form of the
/// PostgreSQL documentation for `pg_locks`), in this database.
const holder_sql =
    "SELECT a.pid::text, a.application_name, a.client_addr::text, a.backend_start::text, a.state, a.query_start::text " ++
    "FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid " ++
    "WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 1 " ++
    "AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database()) " ++
    "AND ((l.classid::bigint << 32) | l.objid::bigint) = $1::bigint AND a.pid <> pg_backend_pid() LIMIT 1";

pub const Event = union(enum) {
    /// Another program holds the lock; told again with every try.
    waiting,
    applying: *const Migration,
    applied: struct { migration: *const Migration, millis: u32 },
    /// A table was in use (or a deadlock was broken); the file runs again.
    retrying: *const Migration,
};

pub const State = union(enum) {
    /// The database has exactly the versions the program knows.
    current,
    /// This many versions wait to be applied.
    pending: u32,
    /// There are tables and no history: not a fresh database, and nobody
    /// said which version it has (`baseline`).
    unmanaged,
    /// The database has versions the program does not know. `compatible`:
    /// all of them are marked so.
    newer: struct { version: u32, compatible: bool },
    /// A version of the database is not the program's.
    differs: Difference,
};

pub const Difference = struct {
    version: u32,
    what: enum {
        /// Applied under another name, from another text.
        name,
        checksum,
        /// Not applied, though a later one is.
        missing,
    },
    /// The name in the history.
    name_buf: [max_name]u8 = undefined,
    name_len: u8 = 0,

    pub fn name(d: *const Difference) []const u8 {
        return d.name_buf[0..d.name_len];
    }
};

pub const Report = struct {
    state: State,
    /// The database's version; 0: none.
    applied: u32 = 0,
    /// The role owns the history table (by membership too), or, before there
    /// is one, may create tables in the schema.
    may_apply: bool = false,
    /// How many of `Options.repeatable` would run (changed, or never run). Counted when `state` is
    /// `current` or `pending`; `state` itself is about the versions.
    repeatable_pending: u32 = 0,
};

/// Why a file failed, filled by `apply`.
pub const Fault = struct {
    version: u32 = 0,
    sqlstate: [5]u8 = "00000".*,
    /// Of the file, when the server said where; 0: it did not.
    line: u32 = 0,
    message_buf: [512]u8 = undefined,
    message_len: u16 = 0,
    /// `error.CodeFailed`: the name of the error the code returned. Static text.
    code_error: ?[]const u8 = null,
    /// The entry of the list that failed (a repeatable one has `version` 0).
    migration: ?*const Migration = null,

    /// The server's message.
    pub fn message(f: *const Fault) []const u8 {
        return f.message_buf[0..f.message_len];
    }

    /// An unknown placeholder: the message is `prefix name suffix`, the sqlstate stays 00000.
    fn setPlaceholder(f: *Fault, m: *const Migration, p: Placeholders, name: []const u8) void {
        f.* = .{ .version = m.version, .migration = m };
        var w: std.Io.Writer = .fixed(&f.message_buf);
        w.writeAll(p.prefix[0..cut(p.prefix, w.buffer.len)]) catch {};
        w.writeAll(name[0..cut(name, w.buffer.len - w.end)]) catch {};
        w.writeAll(p.suffix[0..cut(p.suffix, w.buffer.len - w.end)]) catch {};
        f.message_len = @intCast(w.end);
    }

    fn set(f: *Fault, m: *const Migration, c: *const Conn) void {
        f.* = .{ .version = m.version };
        const se = c.serverError() orelse return;
        f.sqlstate = se.sqlstate.code;
        const text = se.field('M') orelse "";
        f.message_len = @intCast(cut(text, f.message_buf.len));
        @memcpy(f.message_buf[0..f.message_len], text[0..f.message_len]);
        // (the position is in a statement of the code's, not in a file)
        if (m.code == null) if (se.field('P')) |p| {
            f.line = lineAt(body(m.sql), std.fmt.parseInt(usize, p, 10) catch 0);
        };
    }
};

/// How much of `text` fits in `max` bytes, whole characters only.
fn cut(text: []const u8, max: usize) usize {
    if (text.len <= max) return text.len;
    var n = max;
    while (n > 0 and text[n] & 0xC0 == 0x80) n -= 1;
    return n;
}

/// The line of the `position`-th character (from 1, as the server counts).
fn lineAt(sql: []const u8, position: usize) u32 {
    if (position == 0) return 0;
    var line: u32 = 1;
    var chars: usize = 0;
    for (sql) |b| {
        if (b & 0xC0 != 0x80) chars += 1;
        if (chars == position) return line;
        if (b == '\n') line += 1;
    }
    return line;
}

pub const Error = pg.conn.CallError || pg.conn.RowsError || std.Io.Cancelable || ListError || error{
    /// The history table's or the component's name is empty, longer than 63
    /// bytes or holds a NUL byte.
    BadOption,
    /// The role's `search_path` names no schema that exists.
    NoSchema,
    /// The connection is in a transaction: each file needs one of its own.
    InTransaction,
    /// Another program was applying versions all the time `Options.wait` gives.
    Busy,
    /// The observer said so.
    Stopped,
    /// `Report.may_apply` is false.
    NotOwner,
    /// As the states of the same names; nothing was applied.
    Unmanaged,
    Newer,
    Differs,
    /// `baseline`: the history has versions already.
    Managed,
    /// The file ended the transaction it ran in (COMMIT, ROLLBACK): what it
    /// did may stay, and the history does not say so.
    TransactionEnded,
    /// A `no-transaction` file said `CREATE INDEX CONCURRENTLY IF NOT EXISTS`
    /// and the index is invalid: a build that failed earlier left it, and the
    /// server skipped the statement. Drop the index and run again.
    InvalidIndex,
    /// The history table holds something this module did not write.
    BadHistory,
    /// `Options.placeholders` has values and a file to apply (or to write into
    /// a script) holds a placeholder without one; `Fault` names it. Nothing was applied.
    UnknownPlaceholder,
    /// The function of a code version returned an error other than `ServerError`
    /// and `Canceled`; `Fault.code_error` names it. The version's transaction was rolled back.
    CodeFailed,
};

// ---- what the database has -------------------------------------------------

/// The current schema and the history table in it, quoted: `"public"."schema_history"`.
const Place = struct {
    buf: [2 * (2 * max_name + 2) + 1]u8 = undefined,
    len: usize = 0,
    has_table: bool = false,
    /// Tables besides the history's.
    others: bool = false,
    may_apply: bool = false,
    /// `"schema"."table_repeatable"` (empty when the table's name is too long for it), and whether it exists.
    rbuf: [2 * (2 * max_name + 2) + 2 * repeatable_suffix.len + 1]u8 = undefined,
    rlen: usize = 0,
    has_rtable: bool = false,

    fn table(p: *const Place) []const u8 {
        return p.buf[0..p.len];
    }

    fn rtable(p: *const Place) []const u8 {
        return p.rbuf[0..p.rlen];
    }
};

/// How many versions of the list the run is to have applied.
fn goalOf(o: *const Options, len: usize) usize {
    const t = o.target orelse return len;
    return @min(@as(usize, t), len);
}

fn checkOptions(o: *const Options) Error!void {
    for ([_][]const u8{ o.table, o.component }) |s| {
        if (s.len == 0 or s.len > max_name or std.mem.findScalar(u8, s, 0) != null) return error.BadOption;
    }
    const p = o.placeholders;
    if (p.values.len > 0) {
        for ([_][]const u8{ p.prefix, p.suffix }) |s| if (s.len == 0) return error.BadOption;
    }
    if (o.repeatable.len > 0) {
        if (o.table.len + repeatable_suffix.len > max_name) return error.BadOption;
        try checkRepeatable(o.repeatable);
    }
}

fn locate(c: *Conn, o: *const Options) Error!Place {
    // objects of an extension are not the application's
    const sql =
        \\SELECT n.nspname, h.oid IS NOT NULL,
        \\       EXISTS (SELECT FROM pg_class t WHERE t.relnamespace = n.oid AND t.relkind IN ('r', 'p', 'v', 'm')
        \\                 AND t.relname <> $1 AND t.relname <> $2
        \\                 AND NOT EXISTS (SELECT FROM pg_depend d
        \\                                 WHERE d.classid = 'pg_class'::regclass AND d.objid = t.oid AND d.deptype = 'e')),
        \\       CASE WHEN h.oid IS NULL THEN has_schema_privilege(n.oid, 'CREATE')
        \\            ELSE pg_has_role(h.relowner, 'USAGE') END,
        \\       EXISTS (SELECT FROM pg_class r WHERE r.relnamespace = n.oid AND r.relname = $2 AND r.relkind IN ('r', 'p'))
        \\FROM pg_namespace n
        \\LEFT JOIN pg_class h ON h.relnamespace = n.oid AND h.relname = $1 AND h.relkind IN ('r', 'p')
        \\WHERE n.nspname = current_schema()
    ;
    // (the repeatable table's name, when the table's name leaves room for it)
    var rname_buf: [max_name]u8 = undefined;
    const rname: []const u8 = if (o.table.len + repeatable_suffix.len <= max_name)
        std.mem.print(&rname_buf, "{s}" ++ repeatable_suffix, .{o.table}) catch unreachable
    else
        "";
    var rows = try c.query(sql, .{ .values = &.{ o.table, rname } });
    defer rows.deinit();
    var p: Place = .{};
    var found = false;
    while (try rows.next()) |r| {
        found = true;
        var w: std.Io.Writer = .fixed(&p.buf);
        writeIdent(&w, r.get(0) orelse "") catch return error.BadOption;
        w.writeByte('.') catch return error.BadOption;
        writeIdent(&w, o.table) catch return error.BadOption;
        p.len = w.end;
        p.has_table = yes(r.get(1));
        p.others = yes(r.get(2));
        p.may_apply = yes(r.get(3));
        p.has_rtable = yes(r.get(4));
        if (rname.len > 0) {
            var rw: std.Io.Writer = .fixed(&p.rbuf);
            writeIdent(&rw, r.get(0) orelse "") catch return error.BadOption;
            rw.writeByte('.') catch return error.BadOption;
            writeIdent(&rw, rname) catch return error.BadOption;
            p.rlen = rw.end;
        }
    }
    return if (found) p else error.NoSchema;
}

fn yes(v: ?[]const u8) bool {
    return if (v) |x| std.mem.eql(u8, x, "t") else false;
}

/// How the database stands to the program's versions. Reads only; the role
/// needs SELECT on the history table, which `apply` grants to PUBLIC.
pub fn inspect(c: *Conn, migrations: []const Migration, o: Options) Error!Report {
    try checkOptions(&o);
    try check(migrations);
    const p = try locate(c, &o);
    return compare(c, migrations, &o, &p, true);
}

/// `with_repeatable`: also count which of `Options.repeatable` would run.
fn compare(c: *Conn, migrations: []const Migration, o: *const Options, p: *const Place, with_repeatable: bool) Error!Report {
    var r: Report = .{ .state = .current, .may_apply = p.may_apply };
    var newer: ?State = null;
    var differs: ?Difference = null;
    if (p.has_table) {
        var sql_buf: [400]u8 = undefined;
        const sql = std.mem.print(&sql_buf, "SELECT version, name, checksum, compatible FROM {s} WHERE component = $1 ORDER BY version", .{p.table()}) catch unreachable;
        var rows = try c.query(sql, .{ .values = &.{o.component} });
        defer rows.deinit();
        while (try rows.next()) |row| {
            const version = std.fmt.parseInt(u32, row.get(0) orelse return error.BadHistory, 10) catch return error.BadHistory;
            const name = row.get(1) orelse return error.BadHistory;
            const sum = row.get(2) orelse return error.BadHistory;
            if (version == 0) return error.BadHistory;
            if (differs == null and version != r.applied + 1) differs = .{ .version = r.applied + 1, .what = .missing };
            r.applied = version;
            if (version > migrations.len) {
                const fits = yes(row.get(3)) and (newer == null or newer.?.newer.compatible);
                newer = .{ .newer = .{ .version = version, .compatible = fits } };
                continue;
            }
            const m = &migrations[version - 1];
            if (differs != null) continue;
            const same_name = std.mem.eql(u8, m.name, name);
            if (same_name and std.mem.eql(u8, &m.checksum(), sum)) continue;
            var d: Difference = .{ .version = version, .what = if (same_name) .checksum else .name };
            d.name_len = @intCast(cut(name, d.name_buf.len));
            @memcpy(d.name_buf[0..d.name_len], name[0..d.name_len]);
            differs = d;
        }
    }
    if (differs) |d| {
        r.state = .{ .differs = d };
    } else if (newer) |n| {
        r.state = n;
    } else if (!p.has_table and p.others) {
        // (with a history table it is another component's database, and this
        // one's versions start here)
        r.state = .unmanaged;
    } else if (r.applied < goalOf(o, migrations.len)) {
        r.state = .{ .pending = @intCast(goalOf(o, migrations.len) - r.applied) };
    }
    if (with_repeatable and (r.state == .current or r.state == .pending)) {
        for (o.repeatable) |*m| {
            if (try repeatableDue(c, o, p, m)) r.repeatable_pending += 1;
        }
    }
    return r;
}

/// Whether a repeatable file has to run: it never did, or its checksum is not that of its latest
/// row (the greatest `id` of its name in this component).
fn repeatableDue(c: *Conn, o: *const Options, p: *const Place, m: *const Migration) Error!bool {
    const sum = try repeatableChecksum(m, &o.placeholders);
    if (!p.has_rtable) return true;
    var sql_buf: [600]u8 = undefined;
    const sql = std.mem.print(&sql_buf, "SELECT checksum FROM {s} WHERE component = $1 AND name = $2 ORDER BY id DESC LIMIT 1", .{p.rtable()}) catch unreachable;
    var rows = try c.query(sql, .{ .values = &.{ o.component, m.name } });
    defer rows.deinit();
    const row = (try rows.next()) orelse return true;
    const last = row.get(0) orelse return error.BadHistory;
    return !std.mem.eql(u8, last, &sum);
}

// ---- applying --------------------------------------------------------------

/// The number of the advisory lock: one key (a program's locks of two keys
/// are another space), from the table and the component.
pub fn lockKey(o: Options) i64 {
    var h: Sha256 = .init(.{});
    h.update("pgmigrate\x00");
    h.update(o.table);
    h.update("\x00");
    h.update(o.component);
    return std.mem.readInt(i64, h.finalResult()[0..8], .little);
}

/// The number of the lock held while a history table is made: one for every
/// table and component, because two components of one table hold two
/// different `lockKey`s, and two `CREATE TABLE IF NOT EXISTS` at once make
/// the second fail (23505 on `pg_type`, or 42P07). A lock of the transaction
/// the table is made in; never changes (programs of different ages meet at it).
pub fn historyLockKey() i64 {
    var h: Sha256 = .init(.{});
    h.update("pgmigrate\x00history table\x00");
    return std.mem.readInt(i64, h.finalResult()[0..8], .little);
}

/// Session settings the files run with; the caller's come back at the end.
const Session = struct {
    const names = [_][]const u8{ "search_path", "statement_timeout", "lock_timeout", "idle_in_transaction_session_timeout" };
    /// The caller's values, owned (`c.gpa`), of any length; freed by `end`.
    values: [names.len][]const u8 = @splat(""),
    c: *Conn,
    o: *const Options,
    locked: bool = false,
    /// The name of the error a code version returned (for `Fault`).
    code_error: ?[]const u8 = null,

    fn start(c: *Conn, o: *const Options) Error!Session {
        if (c.transactionStatus() != .idle) return error.InTransaction;
        var s: Session = .{ .c = c, .o = o };
        errdefer s.free();
        var rows = try c.query("SELECT current_setting($1), current_setting($2), current_setting($3), current_setting($4)", .{ .values = &names_opt });
        defer rows.deinit();
        while (try rows.next()) |r| for (&s.values, 0..) |*v, i| {
            const x = r.get(i) orelse "";
            const copy = try c.gpa.dupe(u8, x);
            c.gpa.free(v.*);
            v.* = copy;
        };
        return s;
    }

    fn free(s: *Session) void {
        for (&s.values) |*v| {
            s.c.gpa.free(v.*);
            v.* = &.{};
        }
    }

    const names_opt = blk: {
        var out: [names.len]?[]const u8 = undefined;
        for (names, &out) |n, *x| x.* = n;
        break :blk out;
    };

    fn set(s: *const Session, limits: [3][]const u8) Error!void {
        _ = try s.c.exec("SELECT set_config('search_path', $1, false), set_config('statement_timeout', $2, false), set_config('lock_timeout', $3, false), set_config('idle_in_transaction_session_timeout', $4, false)", .{
            .values = &.{ s.values[0], limits[0], limits[1], limits[2] },
        });
    }

    /// Before every file: the one before may have set something.
    fn forFile(s: *const Session) Error!void {
        var buf: [16]u8 = undefined;
        // a file runs as long as it needs, but does not hold up the others
        // waiting for a table
        try s.set(.{ "0", std.mem.print(&buf, "{d}", .{s.o.lock_timeout_ms}) catch unreachable, "0" });
    }

    fn end(s: *Session) void {
        defer s.free();
        // an error between BEGIN and COMMIT may leave the transaction open (or
        // failed): neither the unlock nor the settings would run in it
        if (s.c.transactionStatus() != .idle) rollback(s.c);
        // The rest of the clean-up runs through: a cancellation requested
        // meanwhile stays pending for the caller's next cancellation point.
        const protection = s.c.io.swapCancelProtection(.blocked);
        defer _ = s.c.io.swapCancelProtection(protection);
        if (s.locked) {
            var buf: [24]u8 = undefined;
            _ = s.c.exec("SELECT pg_advisory_unlock($1::bigint)", .{ .values = &.{s.key(&buf)} }) catch {};
        }
        s.set(.{ s.values[1], s.values[2], s.values[3] }) catch {};
    }

    fn key(s: *const Session, buf: *[24]u8) []const u8 {
        return std.mem.print(buf, "{d}", .{lockKey(s.o.*)}) catch unreachable;
    }

    /// Fills `Options.holder`, if there is one. A failed question is no
    /// reason to stop waiting (the next try finds out whether the connection
    /// is still there): the holder is then "nobody found".
    fn who(s: *Session, k: []const u8) Error!void {
        const out = s.o.holder orelse return;
        out.* = try s.holderOf(k);
    }

    fn holderOf(s: *Session, k: []const u8) error{Canceled}!Holder {
        var rows = s.c.query(holder_sql, .{ .values = &.{k} }) catch |e| return switch (e) {
            error.Canceled => error.Canceled,
            else => .{},
        };
        defer rows.deinit();
        const r = (rows.next() catch |e| return switch (e) {
            error.Canceled => error.Canceled,
            else => .{},
        }) orelse return .{};
        var cols: [6]?[]const u8 = undefined;
        for (&cols, 0..) |*c, i| c.* = r.get(i);
        return Holder.fromColumns(&cols);
    }

    /// Takes the lock for the whole run. Of the session, not of a
    /// transaction: `CREATE INDEX CONCURRENTLY` waits for every transaction
    /// older than itself, the one that held the lock among them.
    fn lock(s: *Session) Error!void {
        const io = s.c.io;
        const t0 = std.Io.Clock.awake.now(io);
        var buf: [24]u8 = undefined;
        const k = s.key(&buf);
        while (true) {
            if (try scalar(s.c, "SELECT pg_try_advisory_lock($1::bigint)", &.{k})) {
                s.locked = true;
                return;
            }
            try s.who(k);
            if (t0.durationTo(std.Io.Clock.awake.now(io)).nanoseconds >= s.o.wait.nanoseconds) return error.Busy;
            try tell(s.o, .waiting);
            try io.sleep(.fromMilliseconds(200), .awake);
        }
    }
};

fn scalar(c: *Conn, sql: []const u8, values: []const ?[]const u8) Error!bool {
    var rows = try c.query(sql, .{ .values = values });
    defer rows.deinit();
    var v = false;
    while (try rows.next()) |r| v = yes(r.get(0));
    return v;
}

fn tell(o: *const Options, e: Event) error{Stopped}!void {
    const ob = o.observer orelse return;
    if (!ob.func(ob.ctx, e)) return error.Stopped;
}

/// Applies the versions that wait, in their order, and returns how many. Of
/// several programs started at once one applies them, the others wait and find
/// nothing to do. A version that fails leaves nothing behind (but see
/// `Migration.transaction`) and the ones before it stay; `fault` says why.
/// A database whose newer versions are all compatible is left alone (0).
/// `Options.target` stops after that version; the database may be above it
/// (nothing is applied, no error).
///
/// The connection's settings `statement_timeout`, `lock_timeout`,
/// `idle_in_transaction_session_timeout` and `search_path` are set for the
/// files and set back.
pub fn apply(c: *Conn, migrations: []const Migration, o: Options, fault: ?*Fault) Error!u32 {
    try checkOptions(&o);
    try check(migrations);
    var s: Session = try .start(c, &o);
    defer s.end();
    // who may not apply does not make the others wait
    if (!(try locate(c, &o)).may_apply) return error.NotOwner;
    try s.lock();
    var p = try locate(c, &o); // (as another program left it)
    // every file that is to run has its placeholders before the first one runs
    try checkPlaceholders(o.repeatable, &o.placeholders, fault);
    const r = try compare(c, migrations, &o, &p, true);
    switch (r.state) {
        .current, .pending => {},
        .newer => |n| return if (n.compatible) 0 else error.Newer,
        .unmanaged => return error.Unmanaged,
        .differs => return error.Differs,
    }
    if (r.state == .current and r.repeatable_pending == 0) return 0;
    if (!p.may_apply) return error.NotOwner;
    const goal = goalOf(&o, migrations.len);
    const versions = migrations[@min(r.applied, goal)..goal];
    try checkPlaceholders(versions, &o.placeholders, fault);
    if (versions.len > 0) try createHistory(c, &p);
    if (r.repeatable_pending > 0) {
        try createRepeatable(c, &p);
        p.has_rtable = true;
    }
    const total = versions.len + r.repeatable_pending;
    var done: usize = 0;
    for (versions) |*m| {
        try tell(&o, .{ .applying = m });
        const millis = try run(&s, &p, m, fault);
        done += 1;
        // (applied is applied: stopping here is stopping before the next)
        if (o.observer) |ob| if (!ob.func(ob.ctx, .{ .applied = .{ .migration = m, .millis = millis } })) {
            if (done < total) return error.Stopped;
        };
    }
    if (r.repeatable_pending > 0) for (o.repeatable) |*m| {
        // (one that was due when the versions began is due now: nothing but this run changes it)
        if (!(try repeatableDue(c, &o, &p, m))) continue;
        try tell(&o, .{ .applying = m });
        const millis = try run(&s, &p, m, fault);
        done += 1;
        if (o.observer) |ob| if (!ob.func(ob.ctx, .{ .applied = .{ .migration = m, .millis = millis } })) {
            if (done < total) return error.Stopped;
        };
    };
    return @intCast(versions.len);
}

fn checkPlaceholders(migrations: []const Migration, p: *const Placeholders, fault: ?*Fault) Error!void {
    if (p.values.len == 0) return;
    for (migrations) |*m| {
        var sink: std.Io.Writer.Discarding = .init(&.{});
        var name: []const u8 = "";
        replacePlaceholders(&sink.writer, body(m.sql), p.*, &name) catch |e| switch (e) {
            error.UnknownPlaceholder => {
                if (fault) |f| f.setPlaceholder(m, p.*, name);
                return error.UnknownPlaceholder;
            },
            error.WriteFailed => unreachable, // a discarding writer does not fail
        };
    }
}

/// The text of a file as the server gets it. `owned` is set when it is a copy.
fn textOf(gpa: std.mem.Allocator, m: *const Migration, p: *const Placeholders, owned: *?[]u8) Error![]const u8 {
    if (p.values.len == 0) return body(m.sql);
    var out: std.Io.Writer.Allocating = .init(gpa);
    errdefer out.deinit();
    replacePlaceholders(&out.writer, body(m.sql), p.*, null) catch |e| switch (e) {
        error.UnknownPlaceholder => return error.UnknownPlaceholder,
        error.WriteFailed => return error.OutOfMemory,
    };
    owned.* = try out.toOwnedSlice();
    return owned.*.?;
}

fn createRepeatable(c: *Conn, p: *const Place) Error!void {
    if (p.has_rtable) return;
    var buf: [1600]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    writeRepeatableTable(&w, p.rtable()) catch unreachable;
    try script(c, w.buffered());
}

/// The table of the repeatable runs, under the lock of `historyLockKey` (as the history table is
/// made): one row per run, never changed; the latest row of a (component, name) is its state.
fn writeRepeatableTable(w: *std.Io.Writer, table: []const u8) std.Io.Writer.Error!void {
    try w.print("SELECT pg_advisory_xact_lock({d});\n", .{historyLockKey()});
    try w.print(
        \\CREATE TABLE IF NOT EXISTS {s} (
        \\    id          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        \\    component   text        NOT NULL,
        \\    name        text        NOT NULL,
        \\    checksum    text        NOT NULL,
        \\    applied_at  timestamptz NOT NULL DEFAULT now(),
        \\    applied_by  text        NOT NULL DEFAULT current_user,
        \\    app_version text,
        \\    millis      integer,
        \\    UNIQUE (component, name, id)
        \\);
        \\GRANT SELECT ON {s} TO PUBLIC;
        \\
    , .{ table, table });
}

fn createHistory(c: *Conn, p: *const Place) Error!void {
    if (p.has_table) return;
    var buf: [1200]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    writeHistory(&w, p.table()) catch unreachable;
    try script(c, w.buffered());
}

/// The history table, made under `historyLockKey` held for the transaction
/// the text runs in (one message of several statements is one transaction).
fn writeHistory(w: *std.Io.Writer, table: []const u8) std.Io.Writer.Error!void {
    try w.print("SELECT pg_advisory_xact_lock({d});\n", .{historyLockKey()});
    try w.print(
        \\CREATE TABLE IF NOT EXISTS {s} (
        \\    component   text        NOT NULL,
        \\    version     integer     NOT NULL CHECK (version > 0),
        \\    name        text        NOT NULL,
        \\    checksum    text        NOT NULL,
        \\    compatible  boolean     NOT NULL DEFAULT false,
        \\    applied_at  timestamptz NOT NULL DEFAULT now(),
        \\    applied_by  text        NOT NULL DEFAULT current_user,
        \\    app_version text,
        \\    millis      integer,
        \\    PRIMARY KEY (component, version)
        \\);
        \\GRANT SELECT ON {s} TO PUBLIC;
        \\
    , .{ table, table });
}

/// `ROLLBACK` on the way out of a failure, which keeps its own error. Under
/// cancel protection: a cancellation is not swallowed here but delivered at
/// the next cancellation point.
fn rollback(c: *Conn) void {
    const protection = c.io.swapCancelProtection(.blocked);
    defer _ = c.io.swapCancelProtection(protection);
    _ = c.exec("ROLLBACK", .{}) catch {};
}

/// Marks the transaction a file runs in. `SET LOCAL` lasts exactly as long as
/// the transaction, so the mark is gone after a `COMMIT` or `ROLLBACK` in the
/// file, also when a `BEGIN` follows it.
fn mark(c: *Conn) Error!void {
    _ = try c.exec("SET LOCAL pgmigrate.in_file = 'on'", .{});
}

fn stillMarked(c: *Conn) Error!void {
    if (c.transactionStatus() != .in_transaction) return error.TransactionEnded;
    if (!try scalar(c, "SELECT coalesce(current_setting('pgmigrate.in_file', true) = 'on', false)", &.{})) return error.TransactionEnded;
}

/// The name in `CREATE [UNIQUE] INDEX CONCURRENTLY IF NOT EXISTS name …`, as
/// the catalog spells it; null for any other statement.
fn concurrentIndexName(sql: []const u8, buf: *[max_name]u8) ?[]const u8 {
    var rest = sql;
    if (!std.ascii.eqlIgnoreCase(nextWord(&rest), "create")) return null;
    var w = nextWord(&rest);
    if (std.ascii.eqlIgnoreCase(w, "unique")) w = nextWord(&rest);
    if (!std.ascii.eqlIgnoreCase(w, "index")) return null;
    for ([_][]const u8{ "concurrently", "if", "not", "exists" }) |want| {
        if (!std.ascii.eqlIgnoreCase(nextWord(&rest), want)) return null;
    }
    skipBlank(&rest);
    var n: usize = 0;
    if (rest.len > 0 and rest[0] == '"') {
        var i: usize = 1;
        while (i < rest.len) : (i += 1) {
            if (rest[i] == '"') {
                i += 1;
                if (i >= rest.len or rest[i] != '"') break;
            }
            // PostgreSQL cuts a longer name; so does this.
            if (n < buf.len) {
                buf[n] = rest[i];
                n += 1;
            }
        }
    } else {
        const name = nextWord(&rest);
        n = @min(name.len, buf.len);
        _ = std.ascii.lowerString(buf[0..n], name[0..n]);
    }
    return if (n == 0) null else buf[0..n];
}

/// Blanks and both kinds of comment (`/* */` nests, as in PostgreSQL).
fn skipBlank(rest: *[]const u8) void {
    var s = rest.*;
    while (true) {
        s = std.mem.trimStart(u8, s, " \t\r\n\x0c");
        if (std.mem.startsWith(u8, s, "--")) {
            s = s[std.mem.findScalar(u8, s, '\n') orelse s.len ..];
        } else if (std.mem.startsWith(u8, s, "/*")) {
            var depth: usize = 0;
            var i: usize = 0;
            while (i < s.len) {
                if (std.mem.startsWith(u8, s[i..], "/*")) {
                    depth += 1;
                    i += 2;
                } else if (std.mem.startsWith(u8, s[i..], "*/")) {
                    depth -= 1;
                    i += 2;
                    if (depth == 0) break;
                } else i += 1;
            }
            s = s[i..];
        } else break;
    }
    rest.* = s;
}

fn nextWord(rest: *[]const u8) []const u8 {
    skipBlank(rest);
    const s = rest.*;
    var i: usize = 0;
    while (i < s.len and (std.ascii.isAlphanumeric(s[i]) or s[i] == '_' or s[i] == '$' or s[i] >= 0x80)) i += 1;
    rest.* = s[i..];
    return s[0..i];
}

/// Several statements in one message: one transaction when none is open.
fn script(c: *Conn, sql: []const u8) Error!void {
    var results = try c.simpleQuery(sql, .{});
    defer results.deinit();
    while (try results.next()) |rows| {
        while (try rows.next()) |_| {}
    }
}

fn run(s: *Session, p: *const Place, m: *const Migration, fault: ?*Fault) Error!u32 {
    const c = s.c;
    var left = @max(s.o.lock_tries, 1);
    while (true) {
        left -= 1;
        const t0 = std.Io.Clock.awake.now(c.io);
        return once(s, p, m, t0) catch |e| {
            var f: Fault = .{ .version = m.version };
            f.code_error = s.code_error;
            f.migration = m;
            // the server's last error is that of this file only when the server refused it
            if (e == error.ServerError) {
                f.set(m, c);
                f.migration = m;
            }
            if (fault) |x| x.* = f;
            if (c.transactionStatus() != .idle) rollback(c);
            const in_use = std.mem.eql(u8, &f.sqlstate, "55P03") or std.mem.eql(u8, &f.sqlstate, "40P01");
            if (e != error.ServerError or !in_use or left == 0) return e;
            try tell(s.o, .{ .retrying = m });
            try c.io.sleep(.fromMilliseconds(500), .awake);
            continue;
        };
    }
}

fn once(s: *Session, p: *const Place, m: *const Migration, t0: std.Io.Timestamp) Error!u32 {
    const c = s.c;
    try s.forFile();
    s.code_error = null;
    var owned: ?[]u8 = null;
    defer if (owned) |b| c.gpa.free(b);
    const text = try textOf(c.gpa, m, &s.o.placeholders, &owned);
    if (m.code) |code| {
        _ = try c.exec("BEGIN", .{});
        try mark(c);
        code.func(code.ctx, c) catch |e| switch (e) {
            error.ServerError => return error.ServerError,
            error.Canceled => return error.Canceled,
            else => {
                s.code_error = @errorName(e);
                return error.CodeFailed;
            },
        };
        try stillMarked(c);
    } else if (m.transaction) {
        _ = try c.exec("BEGIN", .{});
        try mark(c);
        try script(c, text);
        try stillMarked(c);
    } else {
        // the extended protocol takes one statement only, and that is what
        // runs outside a transaction
        _ = try c.exec(text, .{});
        // A transaction the file opened would take the record with it.
        if (c.transactionStatus() != .idle) return error.TransactionEnded;
        var name_buf: [max_name]u8 = undefined;
        if (concurrentIndexName(text, &name_buf)) |name| {
            if (try scalar(c, "SELECT EXISTS (SELECT FROM pg_index i JOIN pg_class r ON r.oid = i.indexrelid WHERE r.relname = $1 AND NOT i.indisvalid)", &.{name})) return error.InvalidIndex;
        }
    }
    const millis: u32 = @intCast(std.math.clamp(t0.durationTo(std.Io.Clock.awake.now(c.io)).toMilliseconds(), 0, std.math.maxInt(i32)));
    if (m.kind == .repeatable) {
        // (the text was replaced above: the same sum as the one that found it due)
        try recordRepeatable(c, p, s.o, m, &(repeatableChecksum(m, &s.o.placeholders) catch return error.UnknownPlaceholder), millis);
    } else {
        try record(c, p, s.o, m, millis);
    }
    if (m.transaction or m.code != null) _ = try c.exec("COMMIT", .{});
    return millis;
}

fn record(c: *Conn, p: *const Place, o: *const Options, m: *const Migration, millis: ?u32) Error!void {
    var sql_buf: [480]u8 = undefined;
    const sql = std.mem.print(&sql_buf, "INSERT INTO {s} (component, version, name, checksum, compatible, app_version, millis) VALUES ($1, $2, $3, $4, $5, $6, $7)", .{p.table()}) catch unreachable;
    var vb: [12]u8 = undefined;
    var mb: [12]u8 = undefined;
    _ = try c.exec(sql, .{ .values = &.{
        o.component,
        std.mem.print(&vb, "{d}", .{m.version}) catch unreachable,
        m.name,
        &m.checksum(),
        if (m.compatible) "t" else "f",
        o.app_version,
        if (millis) |x| std.mem.print(&mb, "{d}", .{x}) catch unreachable else null,
    } });
}

fn recordRepeatable(c: *Conn, p: *const Place, o: *const Options, m: *const Migration, sum: *const Migration.Checksum, millis: u32) Error!void {
    var sql_buf: [600]u8 = undefined;
    const sql = std.mem.print(&sql_buf, "INSERT INTO {s} (component, name, checksum, app_version, millis) VALUES ($1, $2, $3, $4, $5)", .{p.rtable()}) catch unreachable;
    var mb: [12]u8 = undefined;
    _ = try c.exec(sql, .{ .values = &.{ o.component, m.name, sum, o.app_version, std.mem.print(&mb, "{d}", .{millis}) catch unreachable } });
}

/// Says that a database which has tables and no history is at `version`:
/// the versions up to it are written into the history, not run. An
/// administrator's decision, never made by itself.
pub fn baseline(c: *Conn, migrations: []const Migration, version: u32, o: Options) Error!void {
    try checkOptions(&o);
    try check(migrations);
    if (version == 0 or version > migrations.len) return error.NotConsecutive;
    var s: Session = try .start(c, &o);
    defer s.end();
    if (!(try locate(c, &o)).may_apply) return error.NotOwner;
    try s.lock();
    const p = try locate(c, &o);
    if ((try compare(c, migrations, &o, &p, false)).applied != 0) return error.Managed;
    _ = try c.exec("BEGIN", .{});
    errdefer rollback(c);
    try createHistory(c, &p);
    for (migrations[0..version]) |*m| try record(c, &p, &o, m, null);
    _ = try c.exec("COMMIT", .{});
}

// ---- a script --------------------------------------------------------------

pub const ScriptError = std.Io.Writer.Error || ListError || error{
    BadOption,
    UnknownPlaceholder,
    /// A version is code: a script for `psql` cannot hold it.
    CodeMigration,
};

/// The versions after `applied` as a script for `psql -f`, for a customer
/// whose administrator runs what he has read. Each one checks first that the
/// version before it is the last, so a second run stops at once and changes
/// nothing. The history table is made in the schema psql finds first.
pub fn writeScript(w: *std.Io.Writer, migrations: []const Migration, applied: u32, o: Options) ScriptError!void {
    checkOptions(&o) catch |e| return switch (e) {
        error.NotConsecutive, error.BadFileName => |x| x, // the repeatable list
        else => error.BadOption,
    };
    try check(migrations);
    if (applied > migrations.len) return error.NotConsecutive;
    for (migrations[applied..]) |*m| if (m.code != null) return error.CodeMigration;
    if (o.app_version) |v| if (std.mem.findScalar(u8, v, 0) != null) return error.BadOption;
    // Both names stand inside a block quoted with this tag.
    for ([_][]const u8{ o.table, o.component }) |name| {
        if (std.mem.find(u8, name, "$pgmigrate$") != null) return error.BadOption;
    }
    var tbuf: [2 * max_name + 2]u8 = undefined;
    var tw: std.Io.Writer = .fixed(&tbuf);
    writeIdent(&tw, o.table) catch return error.BadOption;
    const table = tw.buffered();
    try w.writeAll("\\set ON_ERROR_STOP on\nSET lock_timeout = '5s';\nBEGIN;\n");
    try writeHistory(w, table);
    var rbuf: [2 * (max_name + repeatable_suffix.len) + 2]u8 = undefined;
    var rtable: []const u8 = "";
    if (o.repeatable.len > 0) {
        var rw: std.Io.Writer = .fixed(&rbuf);
        var rn: [max_name]u8 = undefined;
        writeIdent(&rw, std.mem.print(&rn, "{s}" ++ repeatable_suffix, .{o.table}) catch unreachable) catch return error.BadOption;
        rtable = rw.buffered();
        try writeRepeatableTable(w, rtable);
    }
    try w.writeAll("COMMIT;\n");
    for (migrations[applied..]) |*m| {
        try w.print("\n-- {d:0>4}_{s}\n", .{ m.version, m.name });
        if (m.transaction) try w.writeAll("BEGIN;\n");
        try w.print("DO $pgmigrate$ BEGIN\n  IF (SELECT coalesce(max(version), 0) FROM {s} WHERE component = ", .{table});
        try writeLiteral(w, o.component);
        try w.print(") <> {d} THEN\n    RAISE EXCEPTION 'version {d} is expected before {d}_{s}';\n  END IF;\nEND $pgmigrate$;\n", .{ m.version - 1, m.version - 1, m.version, m.name });
        // (its last line may be a comment, or lack the semicolon)
        try replacePlaceholders(w, body(m.sql), o.placeholders, null);
        try w.writeAll("\n;\n");
        try w.print("INSERT INTO {s} (component, version, name, checksum, compatible, app_version) VALUES (", .{table});
        try writeLiteral(w, o.component);
        try w.print(", {d}, '{s}', '{s}', {}, ", .{ m.version, m.name, m.checksum(), m.compatible });
        if (o.app_version) |v| try writeLiteral(w, v) else try w.writeAll("NULL");
        try w.writeAll(");\n");
        if (m.transaction) try w.writeAll("COMMIT;\n");
    }
    for (o.repeatable) |*m| {
        // psql decides: the run of a repeatable file is skipped when its latest row has its checksum
        const sum = repeatableChecksum(m, &o.placeholders) catch return error.UnknownPlaceholder;
        try w.print("\n-- R__{s}\n", .{m.name});
        try w.print("SELECT coalesce((SELECT checksum FROM {s} WHERE component = ", .{rtable});
        try writeLiteral(w, o.component);
        try w.print(" AND name = '{s}' ORDER BY id DESC LIMIT 1), '') <> '{s}' AS pgmigrate_run \\gset\n\\if :pgmigrate_run\n", .{ m.name, sum });
        if (m.transaction) try w.writeAll("BEGIN;\n");
        try replacePlaceholders(w, body(m.sql), o.placeholders, null);
        try w.writeAll("\n;\n");
        try w.print("INSERT INTO {s} (component, name, checksum, app_version) VALUES (", .{rtable});
        try writeLiteral(w, o.component);
        try w.print(", '{s}', '{s}', ", .{ m.name, sum });
        if (o.app_version) |v| try writeLiteral(w, v) else try w.writeAll("NULL");
        try w.writeAll(");\n");
        if (m.transaction) try w.writeAll("COMMIT;\n");
        try w.writeAll("\\endif\n");
    }
}

fn writeIdent(w: *std.Io.Writer, name: []const u8) std.Io.Writer.Error!void {
    try w.writeByte('"');
    for (name) |ch| {
        if (ch == '"') try w.writeByte('"');
        try w.writeByte(ch);
    }
    try w.writeByte('"');
}

/// Read the same whatever `standard_conforming_strings` says.
fn writeLiteral(w: *std.Io.Writer, text: []const u8) std.Io.Writer.Error!void {
    if (std.mem.findScalar(u8, text, '\\') != null) try w.writeAll(" E");
    try w.writeByte('\'');
    for (text) |ch| {
        if (ch == '\'' or ch == '\\') try w.writeByte(ch);
        try w.writeByte(ch);
    }
    try w.writeByte('\'');
}

test {
    _ = @import("tests.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("session_test.zig");
}

test "cut: whole characters only, the whole text when it fits" {
    const t = std.testing;
    try t.expectEqual(3, cut("abc", 3)); // as long as the buffer
    try t.expectEqual(3, cut("abc", 5));
    try t.expectEqual(3, cut("abcdef", 3)); // a boundary of characters: nothing to give back
    try t.expectEqual(1, cut("a\xC3\xA9", 2)); // the second byte of a character is not let in alone
    try t.expectEqual(3, cut("a\xC3\xA9", 3));
    try t.expectEqual(1, cut("a\xE2\x82\xAC", 3)); // 3 bytes, cut after the second
    try t.expectEqual(0, cut("\xE2\x82\xAC", 2));
    try t.expectEqual(0, cut("\xA9\xA9\xA9\xA9", 2)); // nothing but continuation bytes: nothing fits
    try t.expectEqual(0, cut("abc", 0));
}

test "lineAt: the position counts characters from 1, the line from 1" {
    const t = std.testing;
    try t.expectEqual(0, lineAt("a\nb", 0)); // the server said nothing
    try t.expectEqual(1, lineAt("a\nb", 1));
    try t.expectEqual(1, lineAt("a\nb", 2)); // the line feed ends its own line
    try t.expectEqual(2, lineAt("a\nb", 3));
    try t.expectEqual(1, lineAt("a\nb\nc", 1));
    try t.expectEqual(3, lineAt("a\nb\nc", 5));
    // a character of two bytes is one position
    try t.expectEqual(1, lineAt("\xC3\xA9\nx", 2));
    try t.expectEqual(2, lineAt("\xC3\xA9\nx", 3));
}

test "checkOptions: 63 bytes of a name fit, 64 do not" {
    const t = std.testing;
    const a63: [63]u8 = @splat('t');
    const a64: [64]u8 = @splat('t');
    try checkOptions(&.{ .table = &a63, .component = &a63 });
    try t.expectError(error.BadOption, checkOptions(&.{ .table = &a64 }));
    try t.expectError(error.BadOption, checkOptions(&.{ .component = &a64 }));
    try t.expectError(error.BadOption, checkOptions(&.{ .table = "" }));
}

test "Summer: several slices and a splat sum as the plain text" {
    var s: Summer = .init();
    var parts = [_][]const u8{ "ab", "c" };
    try s.w.writeSplatAll(&parts, 3);
    try s.w.writeAll("\r\nd");
    var plain: Summer = .init();
    try plain.w.writeAll("abccc\nd");
    try std.testing.expectEqualStrings(&plain.finish(), &s.finish());
}

test "concurrentIndexName reads the name of a repeatable concurrent index, and nothing else" {
    var buf: [max_name]u8 = undefined;
    const eq = std.testing.expectEqualStrings;
    try eq("a_t", concurrentIndexName("CREATE INDEX CONCURRENTLY IF NOT EXISTS a_t ON a (t);", &buf).?);
    try eq("a_t", concurrentIndexName("-- x\n/* /* y */ z */ create unique index concurrently if not exists A_T on a (t)", &buf).?);
    try eq("A \"b", concurrentIndexName("CREATE INDEX CONCURRENTLY IF NOT EXISTS \"A \"\"b\" ON a (t)", &buf).?);
    const long = "CREATE INDEX CONCURRENTLY IF NOT EXISTS " ++ @as([70]u8, @splat('n')) ++ " ON a (t)";
    try std.testing.expectEqual(@as(usize, max_name), concurrentIndexName(long, &buf).?.len);
    for ([_][]const u8{
        "",                                                "VACUUM a",
        "CREATE INDEX CONCURRENTLY a_t ON a (t)",          "CREATE INDEX IF NOT EXISTS a_t ON a (t)",
        "CREATE TABLE concurrently_if_not_exists (i int)", "/* never closed CREATE INDEX CONCURRENTLY IF NOT EXISTS a",
        "DROP INDEX CONCURRENTLY IF EXISTS a_t",           "CREATE INDEX CONCURRENTLY IF NOT EXISTS \"\" ON a (t)",
    }) |sql| try std.testing.expectEqual(@as(?[]const u8, null), concurrentIndexName(sql, &buf));
}
