// SPDX-License-Identifier: MIT

//! pgerrcode — PostgreSQL's SQLSTATE codes by name: a constant per code
//! (`pgerrcode.code.unique_violation` is "23505"), the condition name of a
//! code the server sent, its class and the class's description, and whether
//! it is an error, a warning or a success.
//!
//!     if (std.mem.eql(u8, &se.sqlstate.code, pgerrcode.code.unique_violation)) …
//!     if (pgerrcode.inClass(&se.sqlstate.code, pgerrcode.code.integrity_constraint_violation)) …
//!     log.warn("{s}", .{pgerrcode.name(&se.sqlstate.code) orelse "unknown"});
//!
//! `pg` passes the five characters through as libpq does (its SPEC refuses a
//! table); this module is the table, as Go's `pgerrcode` sits beside pgx. The
//! codes are generated from PostgreSQL's own list (`src/codes.zig`, recipe
//! `tools/gen-codes.py`), at the release `pg` follows. No dependency: a code
//! is a five-byte string, wherever it came from.

const std = @import("std");

pub const meta = .{
    .doc = "PostgreSQL SQLSTATE codes by name: a constant per code, the condition name of a code, its class with the class's description, error/warning/success; generated from PostgreSQL's errcodes.txt (REL_19_0); Go's pgerrcode and psycopg.errors as the model",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "jackc/pgerrcode (Go: a constant per SQLSTATE beside pgx); psycopg.errors.lookup (a code to its condition name); PL/pgSQL's condition names (plerrcodes.h) for the names",
    .deps = .{},
};

pub const Kind = enum { success, warning, err };

pub const Code = struct {
    sqlstate: [5]u8,
    kind: Kind,
    /// The PL/pgSQL condition name (`unique_violation`), or for an alias
    /// the C macro's name without `ERRCODE_`, lower-cased. Not unique: five
    /// names belong to two codes each (`string_data_right_truncation` is the
    /// warning 01004 and the error 22001); the constants in `code` are.
    name: []const u8,
    /// A second C name for a code listed again under its PL/pgSQL name.
    alias: bool,
};

pub const Class = struct {
    code: [2]u8,
    /// errcodes.txt's description, without its parenthesized remark:
    /// "Integrity Constraint Violation".
    description: []const u8,
};

/// The generated table: `code.all`, `code.classes`, `code.release`, and one
/// constant per code named after PostgreSQL's C macro without `ERRCODE_`.
pub const code = @import("codes.zig");

/// The code's entry (the one with a PL/pgSQL name where there are two), or
/// null for a code PostgreSQL does not define (an extension's, a newer
/// release's, a malformed one).
pub fn lookup(sqlstate: []const u8) ?*const Code {
    if (sqlstate.len != 5) return null;
    var alias: ?*const Code = null;
    for (&code.all) |*c| {
        if (!std.mem.eql(u8, &c.sqlstate, sqlstate)) continue;
        if (!c.alias) return c;
        alias = alias orelse c;
    }
    return alias;
}

/// The entry whose condition name is `cond_name` ("undefined_table"), compared
/// ASCII case-insensitively ("UNDEFINED_TABLE" works too), or null if no code
/// has that name. For configuration ("ignore these errors") and for readers of
/// logs; psycopg's `errors.lookup("UNDEFINED_TABLE")` is the model.
///
/// Five names belong to two codes each (see `Code.name`); the first row of
/// `code.all` wins and the other is reachable through `code.all`. The name of
/// an alias row (`undefined_cursor`, the second macro of 34000) is found too.
pub fn byName(cond_name: []const u8) ?*const Code {
    for (&code.all) |*c| if (std.ascii.eqlIgnoreCase(c.name, cond_name)) return c;
    return null;
}

/// The condition name of a code: "23505" → "unique_violation".
pub fn name(sqlstate: []const u8) ?[]const u8 {
    return if (lookup(sqlstate)) |c| c.name else null;
}

/// The class of a code (its first two characters), if PostgreSQL defines it.
pub fn classOf(sqlstate: []const u8) ?*const Class {
    if (sqlstate.len < 2) return null;
    for (&code.classes) |*k| if (std.mem.eql(u8, &k.code, sqlstate[0..2])) return k;
    return null;
}

/// Success, warning or error. A code the table lacks takes its class's
/// rule (the SQL standard's: class 00 success, 01 and 02 warnings), and any
/// other code is an error.
pub fn kindOf(sqlstate: []const u8) Kind {
    if (lookup(sqlstate)) |c| return c.kind;
    if (sqlstate.len >= 2 and sqlstate[0] == '0') switch (sqlstate[1]) {
        '0' => return .success,
        '1', '2' => return .warning,
        else => {},
    };
    return .err;
}

/// Whether `sqlstate` is in the class of `generic` (any code of the class,
/// usually its `…000` constant): `inClass(state, code.integrity_constraint_violation)`.
pub fn inClass(sqlstate: []const u8, generic: []const u8) bool {
    return sqlstate.len == 5 and generic.len >= 2 and std.mem.eql(u8, sqlstate[0..2], generic[0..2]);
}

/// Whether an error with this SQLSTATE is one where running the operation
/// again, later, can succeed without the caller changing it: a resource
/// limit, a server going away or not yet accepting connections, a lost
/// connection, a lock or a concurrent transaction in the way. Not "retry the
/// same transaction" (that is `pg.ServerError.isRetryable`, the two codes
/// 40001 and 40P01 the PostgreSQL documentation tells applications to rerun
/// as they were): after a connection error the whole operation, on a new
/// connection, is what is repeated, and a caller decides whether the work
/// is idempotent. A code outside the set, or one the table lacks, is false.
///
/// The set is Npgsql's `PostgresException.IsTransient` (22 codes, read from
/// its source 2026-12-21), each confirmed against PostgreSQL's documentation:
///   - 40001 serialization_failure, 40P01 deadlock_detected: the
///     transaction-isolation chapter ("applications using this level must be
///     prepared to retry transactions due to serialization failures") and the
///     deadlock section of the explicit-locking chapter.
///   - 55P03 lock_not_available (NOWAIT / lock_timeout), 55006 object_in_use,
///     55000 object_not_in_prerequisite_state: Appendix A, class 55; the
///     blocking session ends, or the prerequisite becomes true.
///   - 53000 insufficient_resources, 53100 disk_full, 53200 out_of_memory,
///     53300 too_many_connections, 53400 configuration_limit_exceeded:
///     Appendix A, class 53; a resource that is freed again.
///   - 57P01 admin_shutdown, 57P02 crash_shutdown, 57P03 cannot_connect_now
///     (startup, recovery, shutdown), 57P05 idle_session_timeout: Appendix A,
///     class 57; the server or session comes back on a new connection.
///   - 58000 system_error, 58030 io_error: Appendix A, class 58, errors
///     external to PostgreSQL (Npgsql counts them; they can clear).
///   - 08000, 08001, 08003, 08004, 08006, 08007: Appendix A, class 08
///     connection exceptions (08007 transaction_resolution_unknown: the
///     outcome of a commit is unknown, so only an idempotent operation may
///     be repeated). 08P01 protocol_violation is a bug, not transient.
/// Differences from Npgsql: none in the set; the SQLSTATE is given as a
/// string, so an extension's code is simply not in it.
pub fn isTransient(sqlstate: []const u8) bool {
    if (sqlstate.len != 5) return false;
    for (transient_codes) |t| if (std.mem.eql(u8, t, sqlstate)) return true;
    return false;
}

const transient_codes = [_][]const u8{
    code.t_r_serialization_failure,
    code.t_r_deadlock_detected,
    code.lock_not_available,
    code.object_in_use,
    code.object_not_in_prerequisite_state,
    code.insufficient_resources,
    code.disk_full,
    code.out_of_memory,
    code.too_many_connections,
    code.configuration_limit_exceeded,
    code.admin_shutdown,
    code.crash_shutdown,
    code.cannot_connect_now,
    code.idle_session_timeout,
    code.system_error,
    code.io_error,
    code.connection_exception,
    code.sqlclient_unable_to_establish_sqlconnection,
    code.connection_does_not_exist,
    code.sqlserver_rejected_establishment_of_sqlconnection,
    code.connection_failure,
    code.transaction_resolution_unknown,
};

// ── tests ─────────────────────────────────────────────────────────────────────
//
// The names are checked against a running server by `tools/interop.zig`
// (PL/pgSQL raises each condition by name, the server reports its SQLSTATE).
// These tests check the table's own shape and the lookups.

const testing = std.testing;

test {
    _ = @import("fuzz_test.zig");
}

test "names of codes, aliases behind their PL/pgSQL name" {
    try testing.expectEqualStrings("unique_violation", name("23505").?);
    try testing.expectEqualStrings("foreign_key_violation", name(code.foreign_key_violation).?);
    try testing.expectEqualStrings("query_canceled", name("57014").?);
    try testing.expectEqualStrings("lock_not_available", name("55P03").?);
    // 34000 is listed twice; the PL/pgSQL name wins over the second macro
    try testing.expectEqualStrings("invalid_cursor_name", name("34000").?);
    try testing.expectEqualStrings(code.invalid_cursor_name, code.undefined_cursor);
    // one condition name, two codes: the constants keep them apart
    try testing.expectEqualStrings("01004", code.warning_string_data_right_truncation);
    try testing.expectEqualStrings("22001", code.string_data_right_truncation);
    try testing.expectEqualStrings("string_data_right_truncation", name("01004").?);
    try testing.expect(name("ZZ999") == null);
    try testing.expect(name("2350") == null);
    try testing.expect(name("235050") == null);
}

test "classes and kinds" {
    try testing.expectEqualStrings("Integrity Constraint Violation", classOf("23505").?.description);
    try testing.expectEqualStrings("System Error", classOf("58030").?.description);
    try testing.expect(classOf("ZZ000") == null);
    try testing.expect(classOf("2") == null);
    try testing.expectEqual(Kind.success, kindOf("00000"));
    try testing.expectEqual(Kind.warning, kindOf("01004"));
    try testing.expectEqual(Kind.warning, kindOf("02000"));
    try testing.expectEqual(Kind.err, kindOf("23505"));
    // not in the table: by class
    try testing.expectEqual(Kind.warning, kindOf("01ZZZ"));
    try testing.expectEqual(Kind.err, kindOf("ZZ999"));
    try testing.expect(inClass("23505", code.integrity_constraint_violation));
    try testing.expect(!inClass("22001", code.integrity_constraint_violation));
    try testing.expect(!inClass("23", code.integrity_constraint_violation));
}

test "the table: well-formed codes, a class for each, a constant for each" {
    for (code.all) |c| {
        for (c.sqlstate) |ch| try testing.expect(std.ascii.isDigit(ch) or std.ascii.isUpper(ch));
        try testing.expect(classOf(&c.sqlstate) != null);
        // every class's generic code is a success, warning or error as the class says
        try testing.expectEqual(c.kind, kindOf(&c.sqlstate));
        const first = lookup(&c.sqlstate).?;
        try testing.expect(!first.alias);
    }
    // every class has codes, and its generic `…000` one, except class 10
    // (XQuery Error), which PostgreSQL lists with 10608 alone
    for (code.classes) |k| {
        var n: usize = 0;
        for (code.all) |c| n += @intFromBool(inClass(&c.sqlstate, &k.code));
        try testing.expect(n > 0);
        try testing.expect(lookup(&(k.code ++ "000".*)) != null or std.mem.eql(u8, &k.code, "10"));
    }
    // every constant names a code in the table, and every table row has one
    const info = @typeInfo(code).@"struct";
    var constants: usize = 0;
    inline for (info.decl_names) |d| {
        const v = @field(code, d);
        if (@TypeOf(v) == *const [5:0]u8) {
            constants += 1;
            try testing.expect(lookup(v) != null);
        }
    }
    try testing.expectEqual(code.all.len, constants);
}

test "a code the table lacks takes its class's rule: 00 success, 01 and 02 warning, the rest error" {
    // (SQL standard class values; errcodes.txt: Section 00 S, 01 W, 02 W, then E)
    try testing.expectEqual(Kind.success, kindOf("00ZZZ"));
    try testing.expectEqual(Kind.warning, kindOf("01ZZZ"));
    try testing.expectEqual(Kind.warning, kindOf("02ZZZ"));
    try testing.expectEqual(Kind.err, kindOf("03ZZZ"));
    try testing.expectEqual(Kind.err, kindOf("0AZZZ"));
    try testing.expectEqual(Kind.err, kindOf("10ZZZ"));
    try testing.expectEqual(Kind.err, kindOf("2QZZZ"));
    // too short to have a class
    try testing.expectEqual(Kind.err, kindOf(""));
    try testing.expectEqual(Kind.err, kindOf("0"));
    try testing.expectEqual(Kind.err, kindOf("1"));
    // every code of the table has the kind of its class: 00 success, 01 and 02 warning, else error
    for (code.all) |c| {
        const want: Kind = if (std.mem.eql(u8, c.sqlstate[0..2], "00")) .success else if (std.mem.eql(u8, c.sqlstate[0..2], "01") or std.mem.eql(u8, c.sqlstate[0..2], "02")) .warning else .err;
        try testing.expectEqual(want, c.kind);
    }
}

test "lookups are exact: five characters, and the whole code" {
    // a code that shares four characters with real ones is not a code
    try testing.expect(lookup("2350Z") == null);
    try testing.expect(lookup("2359") == null);
    try testing.expect(lookup("") == null);
    try testing.expect(lookup("23505 ") == null);
    try testing.expect(lookup("23505").?.sqlstate[4] == '5');
    try testing.expect(lookup("23P01") != null);
    try testing.expect(lookup("23P02") == null);
    // case matters: SQLSTATE letters are upper case
    try testing.expect(lookup("23p01") == null);
    // all aliases: the PL/pgSQL name, never the second macro
    try testing.expectEqualStrings("array_subscript_error", name("2202E").?);
    try testing.expectEqualStrings("datetime_field_overflow", name("22008").?);
    try testing.expectEqualStrings("invalid_sql_statement_name", name("26000").?);
    try testing.expectEqualStrings("invalid_catalog_name", name("3D000").?);
    try testing.expectEqualStrings("invalid_schema_name", name("3F000").?);
    try testing.expect(!lookup("3F000").?.alias);
}

test "classes: two characters are enough, fewer are not" {
    try testing.expectEqualStrings("Integrity Constraint Violation", classOf("23").?.description);
    try testing.expectEqualStrings("Integrity Constraint Violation", classOf("23ZZZ").?.description);
    try testing.expect(classOf("") == null);
    try testing.expect(classOf("3") == null);
    try testing.expect(classOf("32505") == null);
    try testing.expectEqualSlices(u8, "23", &classOf("23505").?.code);
    // a class is read from the front, not from the second character
    try testing.expect(classOf("X23") == null);
}

test "inClass: five characters against a generic code of two or more" {
    try testing.expect(inClass("23505", code.integrity_constraint_violation));
    try testing.expect(inClass("23505", "23"));
    try testing.expect(inClass("23505", "23505"));
    try testing.expect(inClass("23P01", "23000"));
    try testing.expect(!inClass("23505", "2"));
    try testing.expect(!inClass("23505", ""));
    try testing.expect(!inClass("23505", "32000"));
    try testing.expect(!inClass("23505", "24000"));
    try testing.expect(!inClass("23505", "13000"));
    try testing.expect(!inClass("235050", "23000"));
    try testing.expect(!inClass("2350", "23000"));
    try testing.expect(!inClass("", "23000"));
    // the characters after the class never matter, those before the third do
    try testing.expect(inClass("23ZZZ", "23AAA"));
}

test "byName: case-insensitive, exact, the first row of an ambiguous name" {
    try testing.expectEqualStrings("42P01", &byName("undefined_table").?.sqlstate);
    try testing.expectEqualStrings("42P01", &byName("UNDEFINED_TABLE").?.sqlstate);
    try testing.expectEqualStrings("23505", &byName("Unique_Violation").?.sqlstate);
    try testing.expect(byName("no_such_condition") == null);
    try testing.expect(byName("") == null);
    try testing.expect(byName("undefined_tabl") == null);
    try testing.expect(byName("undefined_table ") == null);
    try testing.expect(byName("undefined_tables") == null);
    // five names belong to two codes: errcodes.txt's first row wins (the warning)
    try testing.expectEqualStrings("01004", &byName("string_data_right_truncation").?.sqlstate);
    // an alias row's own name is found, and it is the alias
    try testing.expect(byName("undefined_cursor").?.alias);
    // every named row is found by its name, to a row of that very name
    for (code.all) |c| {
        const got = byName(c.name).?;
        try testing.expect(std.ascii.eqlIgnoreCase(got.name, c.name));
    }
}

test "isTransient: Npgsql's 22 codes, nothing near them" {
    const yes = [_][]const u8{
        "40001", "40P01", "55P03", "55006", "55000", "53000", "53100", "53200", "53300", "53400", "57P01",
        "57P02", "57P03", "57P05", "58000", "58030", "08000", "08001", "08003", "08004", "08006", "08007",
    };
    for (yes) |c| {
        try testing.expect(isTransient(c));
        try testing.expect(lookup(c) != null);
    }
    try testing.expectEqual(@as(usize, 22), transient_codes.len);
    const no = [_][]const u8{
        "23505", "42P01", "08P01", "57014", "57000",  "40000",  "40002", "40003", "55P02", "53500", "58P01",
        "58001", "00000", "",      "4000",  "40001 ", "400011", "40p01", "XX000", "53",
    };
    for (no) |c| try testing.expect(!isTransient(c));
    // the set is a subset of the table, and the two retry-the-transaction codes are in it
    for (transient_codes) |c| try testing.expect(lookup(c) != null);
}
