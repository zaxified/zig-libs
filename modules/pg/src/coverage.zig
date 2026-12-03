// SPDX-License-Identifier: MIT

//! Coverage ledger: every symbol the pinned libpq exports and every connection
//! option it reports (`libpq_reference`), with where this module stands on it.
//! The test at the bottom fails when the ledger and the pinned tables disagree,
//! so a bump of the pin that adds or removes something turns it into a work
//! item instead of a silent gap. Names are libpq's public API identifiers.
//!
//! `planned` phases are the ones in SPEC.md's Backlog: phase 1 aims at grade 3,
//! phase 2 at grade 2. A `refused` reason restates the decision recorded in
//! SPEC.md, "What is deliberately not done". `subsumed` names a capability
//! this module has in another shape (libpq's polling family is std.Io's job,
//! a reconnect is a new connect from the same configuration); `refused` then
//! means only "not provided at all".

const std = @import("std");

pub const Phase = enum { phase1, phase2 };

pub const Status = union(enum) {
    /// Implemented: the identifier in this module that covers it.
    done: []const u8,
    /// Not yet; the phase it is planned in.
    planned: Phase,
    /// Deliberately not done, and why.
    refused: []const u8,
    /// The capability exists in another shape: where, and why the libpq
    /// shape is not kept.
    subsumed: struct { by: []const u8, why: []const u8 },
};

pub const Entry = struct { name: []const u8, status: Status };

const p1: Status = .{ .planned = .phase1 };
const p2: Status = .{ .planned = .phase2 };
fn no(comptime why: []const u8) Status {
    return .{ .refused = why };
}
fn by(comptime what: []const u8, comptime why: []const u8) Status {
    return .{ .subsumed = .{ .by = what, .why = why } };
}

const openssl = "OpenSSL-specific; there is no OpenSSL, tlsclient's session view and this module's own key-passphrase option take its place";
const legacy_copy = "the obsolete line-based COPY interface; superseded by the CopyData calls (`libpq.putCopyData`, `putCopyEnd`, `getCopyData`)";
const expbuffer = "libpq's internal string builder, exported for its own tools; std.Io.Writer.Allocating fills that role";
const printer = "a legacy pretty-printer for psql-style output";
const cancel_obsolete = "obsolete since PostgreSQL 17 (libpq: \"Obsolete Functions for Sending Cancel Requests\"): a blocking call over an unencrypted socket; PQcancelCreate and the cancel-connection calls are the parity bar";
const polling = "a C library cannot own the event loop, so libpq hands out sockets and poll steps; in Zig the event loop is std.Io: a call on an evented Io does not block a thread, and concurrency is io.async / Io.Group";
const io_wait = "std.Io (a blocking-style call; an evented Io suspends the task)";
const io_cancel = "conn.cancel (blocking-style over std.Io; a CancelToken from another task)";
const reconnect = "conn.connect again from the same configuration (a Conn is not reused across connections)";
const thread_hook = "libpq's global-state locking hooks; this module keeps no global state";
const events_by = "the caller's own types around conn.Conn and query.Result, Config.after_connect";
const events_why = "libpq's event procs let a C library (libpqtypes) hang its state on a PGconn or PGresult and have it copied and freed along; in Zig the caller embeds a Conn or Result in a struct of its own, which owns that state, and pgtypes keeps its type registry outside the connection";
const build_by = "query.Result's public fields (owned by Result.gpa)";
const build_why = "libpq's PGresult is opaque, so building one (a server-side tool faking a result) needs setters; this Result is a plain struct a caller fills, allocating with the allocator it names";

pub const exports = [_]Entry{
    .{ .name = "PQbackendPID", .status = .{ .done = "conn.Conn.backend_pid" } },
    .{ .name = "PQbinaryTuples", .status = no("deprecated in libpq's documentation (formats can differ per column); each column's format is query.Field.format") },
    .{ .name = "PQcancel", .status = no(cancel_obsolete) },
    .{ .name = "PQcancelBlocking", .status = .{ .done = "conn.cancel" } },
    .{ .name = "PQcancelCreate", .status = .{ .done = "conn.Conn.cancelToken" } },
    .{ .name = "PQcancelErrorMessage", .status = by("conn.cancel's error and Diagnostic", "the cancel object's own status and text belong to the poll-driven cancel connection") },
    .{ .name = "PQcancelFinish", .status = by(io_cancel, polling) },
    .{ .name = "PQcancelPoll", .status = by(io_cancel, polling) },
    .{ .name = "PQcancelReset", .status = by(io_cancel, polling) },
    .{ .name = "PQcancelSocket", .status = by(io_cancel, polling) },
    .{ .name = "PQcancelStart", .status = by(io_cancel, polling) },
    .{ .name = "PQcancelStatus", .status = by(io_cancel, polling) },
    .{ .name = "PQchangePassword", .status = .{ .done = "libpq.changePassword (Conn.changePassword)" } },
    .{ .name = "PQclear", .status = .{ .done = "query.Result.deinit" } },
    .{ .name = "PQclientEncoding", .status = .{ .done = "libpq.clientEncoding (Conn.clientEncoding)" } },
    .{ .name = "PQclosePortal", .status = .{ .done = "libpq.closePortal" } },
    .{ .name = "PQclosePrepared", .status = .{ .done = "libpq.closePrepared" } },
    .{ .name = "PQcmdStatus", .status = .{ .done = "query.Result.command_status" } },
    .{ .name = "PQcmdTuples", .status = .{ .done = "query.Result.commandTuples" } },
    .{ .name = "PQconndefaults", .status = by("config.resolve over an empty connection string; libpq_reference.conndefaults", "the keywords, environment variables and compiled-in defaults are the table observed from libpq, and resolve fills the values as PQconndefaults does") },
    .{ .name = "PQconnectPoll", .status = by("conn.connect over " ++ io_wait, polling) },
    .{ .name = "PQconnectStart", .status = by("conn.connect over " ++ io_wait, polling) },
    .{ .name = "PQconnectStartParams", .status = by("conn.connect over " ++ io_wait, polling) },
    .{ .name = "PQconnectdb", .status = .{ .done = "conn.connect (after conninfo.parse + config.resolve)" } },
    .{ .name = "PQconnectdbParams", .status = .{ .done = "Config.fromParams (conninfo.parseParams, expand_dbname) + conn.connect" } },
    .{ .name = "PQconnectionNeedsPassword", .status = by("error.PasswordRequired from conn.connect", "a failed connect leaves no Conn to ask: the error says the server wanted a password and none was at hand") },
    .{ .name = "PQconnectionUsedGSSAPI", .status = .{ .done = "conn.Conn.used_gss" } },
    .{ .name = "PQconnectionUsedPassword", .status = .{ .done = "conn.Conn.used_password" } },
    .{ .name = "PQconninfo", .status = by("config.resolve, and the Conn accessors", "the effective options of a connection string, held to PQconninfo by the live effective-options differential; a connection's own through Conn.database/userName/host/port/options") },
    .{ .name = "PQconninfoFree", .status = .{ .done = "conninfo.Parsed.deinit" } },
    .{ .name = "PQconninfoParse", .status = .{ .done = "conninfo.parse" } },
    .{ .name = "PQconsumeInput", .status = .{ .done = "libpq.consumeInput" } },
    .{ .name = "PQcopyResult", .status = .{ .done = "query.Result.clone (every part; libpq's flags choose which, a caller drops what it does not want)" } },
    .{ .name = "PQdb", .status = .{ .done = "conn.Conn.database" } },
    .{ .name = "PQdefaultAuthDataHook", .status = by("Config.oauth_token", "libpq's hook is process-wide; this one is the connection's, and the built-in device flow it defaults to is not here (the token comes from the caller)") },
    .{ .name = "PQdefaultSSLKeyPassHook_OpenSSL", .status = no(openssl) },
    .{ .name = "PQdescribePortal", .status = .{ .done = "libpq.describePortal" } },
    .{ .name = "PQdescribePrepared", .status = .{ .done = "libpq.describePrepared" } },
    .{ .name = "PQdisplayTuples", .status = no(printer) },
    .{ .name = "PQdsplen", .status = no("in UTF-8 a character's display columns need Unicode's East Asian Width and combining-mark tables, which the module does not ship (Config.wide_char is the caller's); the other encodings' widths are encoding.Encoding.columns, the error cursor's; psql's printer, the one user, is not here either") },
    .{ .name = "PQencryptPassword", .status = no("deprecated, MD5 only and unaware of the server's password_encryption; PQencryptPasswordConn's equivalent is libpq.encryptPasswordConn") },
    .{ .name = "PQencryptPasswordConn", .status = .{ .done = "libpq.encryptPasswordConn (Conn.encryptPassword)" } },
    .{ .name = "PQendcopy", .status = no(legacy_copy) },
    .{ .name = "PQenterPipelineMode", .status = .{ .done = "libpq.enterPipelineMode" } },
    .{ .name = "PQenv2encoding", .status = .{ .done = "libpq.env2encoding" } },
    .{ .name = "PQerrorMessage", .status = .{ .done = "libpq.errorMessage" } },
    .{ .name = "PQescapeBytea", .status = no("the connection-less escape, unsafe without the connection's encoding and standard_conforming_strings; the Conn variant is the parity bar") },
    .{ .name = "PQescapeByteaConn", .status = .{ .done = "libpq.escapeByteaConn (escape.bytea)" } },
    .{ .name = "PQescapeIdentifier", .status = .{ .done = "libpq.escapeIdentifier (Conn.escapeIdentifier)" } },
    .{ .name = "PQescapeLiteral", .status = .{ .done = "libpq.escapeLiteral (Conn.escapeLiteral)" } },
    .{ .name = "PQescapeString", .status = no("the connection-less escape, unsafe without the connection's encoding; the Conn variant is the parity bar") },
    .{ .name = "PQescapeStringConn", .status = .{ .done = "libpq.escapeStringConn (escape.string)" } },
    .{ .name = "PQexec", .status = .{ .done = "libpq.exec" } },
    .{ .name = "PQexecParams", .status = .{ .done = "libpq.execParams" } },
    .{ .name = "PQexecPrepared", .status = .{ .done = "libpq.execPrepared" } },
    .{ .name = "PQexitPipelineMode", .status = .{ .done = "libpq.exitPipelineMode" } },
    .{ .name = "PQfformat", .status = .{ .done = "query.Field.format" } },
    .{ .name = "PQfinish", .status = .{ .done = "conn.Conn.close" } },
    .{ .name = "PQfireResultCreateEvents", .status = by(events_by, events_why) },
    .{ .name = "PQflush", .status = by(io_wait, "libpq's flush answers \"not all sent yet\" in nonblocking mode; a write through std.Io completes or fails") },
    .{ .name = "PQfmod", .status = .{ .done = "query.Field.type_modifier" } },
    .{ .name = "PQfn", .status = no("the fast-path interface, obsolete per libpq's documentation (a prepared statement does the same); large objects go through the server's lo_* SQL functions instead") },
    .{ .name = "PQfname", .status = .{ .done = "query.Result.fields[i].name" } },
    .{ .name = "PQfnumber", .status = .{ .done = "query.Result.fieldNumber" } },
    .{ .name = "PQfreeCancel", .status = no(cancel_obsolete) },
    .{ .name = "PQfreeNotify", .status = by("conn.Notification.deinit", "the allocator the caller passed frees it") },
    .{ .name = "PQfreemem", .status = by("the caller's allocator", "every buffer this module returns is freed with the allocator the call was given") },
    .{ .name = "PQfsize", .status = .{ .done = "query.Field.type_size" } },
    .{ .name = "PQftable", .status = .{ .done = "query.Field.table_oid" } },
    .{ .name = "PQftablecol", .status = .{ .done = "query.Field.column" } },
    .{ .name = "PQftype", .status = .{ .done = "query.Field.type_oid" } },
    .{ .name = "PQfullProtocolVersion", .status = .{ .done = "conn.Conn.protocol" } },
    .{ .name = "PQgetAuthDataHook", .status = by("Config.oauth_token", "libpq's hook is process-wide; this one is the connection's, and the built-in device flow it defaults to is not here (the token comes from the caller)") },
    .{ .name = "PQgetCancel", .status = no(cancel_obsolete) },
    .{ .name = "PQgetCopyData", .status = .{ .done = "libpq.getCopyData" } },
    .{ .name = "PQgetCurrentTimeUSec", .status = by("std.Io.Clock", "a clock helper for PQsocketPoll's caller loop") },
    .{ .name = "PQgetResult", .status = .{ .done = "libpq.getResult" } },
    .{ .name = "PQgetSSLKeyPassHook_OpenSSL", .status = no(openssl) },
    .{ .name = "PQgetThreadLock", .status = no(thread_hook) },
    .{ .name = "PQgetgssctx", .status = no("the GSS context belongs to the caller-supplied GSS provider, which already holds it") },
    .{ .name = "PQgetisnull", .status = .{ .done = "query.Result.isNull" } },
    .{ .name = "PQgetlength", .status = .{ .done = "query.Result.value(..).len" } },
    .{ .name = "PQgetline", .status = no(legacy_copy) },
    .{ .name = "PQgetlineAsync", .status = no(legacy_copy) },
    .{ .name = "PQgetssl", .status = no(openssl) },
    .{ .name = "PQgetvalue", .status = .{ .done = "query.Result.value" } },
    .{ .name = "PQgssEncInUse", .status = .{ .done = "conn.Conn.gssEncInUse" } },
    .{ .name = "PQhost", .status = .{ .done = "conn.Conn.host" } },
    .{ .name = "PQhostaddr", .status = .{ .done = "conn.Conn.hostaddr" } },
    .{ .name = "PQinitOpenSSL", .status = no(openssl) },
    .{ .name = "PQinitSSL", .status = no(openssl) },
    .{ .name = "PQinstanceData", .status = by(events_by, events_why) },
    .{ .name = "PQisBusy", .status = .{ .done = "libpq.isBusy" } },
    .{ .name = "PQisnonblocking", .status = by(io_wait, polling) },
    .{ .name = "PQisthreadsafe", .status = no("there is no build without thread safety to report; a connection is single-owner, see meta.concurrency") },
    .{ .name = "PQlibVersion", .status = .{ .done = "libpq_version" } },
    .{ .name = "PQmakeEmptyPGresult", .status = by(build_by, build_why) },
    .{ .name = "PQmblen", .status = .{ .done = "libpq.mblen (Encoding.charLength)" } },
    .{ .name = "PQmblenBounded", .status = .{ .done = "libpq.mblenBounded (Encoding.charLengthBounded)" } },
    .{ .name = "PQnfields", .status = .{ .done = "query.Result.nfields" } },
    .{ .name = "PQnotifies", .status = .{ .done = "conn.Conn.nextNotification" } },
    .{ .name = "PQnparams", .status = .{ .done = "query.Result.param_types.len" } },
    .{ .name = "PQntuples", .status = .{ .done = "query.Result.ntuples" } },
    .{ .name = "PQoidStatus", .status = no("deprecated in favour of PQoidValue") },
    .{ .name = "PQoidValue", .status = .{ .done = "query.Result.oidValue" } },
    .{ .name = "PQoptions", .status = .{ .done = "conn.Conn.options" } },
    .{ .name = "PQparameterStatus", .status = .{ .done = "conn.Conn.parameter" } },
    .{ .name = "PQparamtype", .status = .{ .done = "query.Result.param_types" } },
    .{ .name = "PQpass", .status = .{ .done = "conn.Conn.configuredPassword" } },
    .{ .name = "PQping", .status = .{ .done = "conn.ping" } },
    .{ .name = "PQpingParams", .status = .{ .done = "conn.pingConninfo" } },
    .{ .name = "PQpipelineStatus", .status = .{ .done = "libpq.pipelineStatus" } },
    .{ .name = "PQpipelineSync", .status = .{ .done = "libpq.pipelineSync" } },
    .{ .name = "PQport", .status = by("conn.Conn.port", "the port as a number: a Conn exists only once connected, and only to a port that is one") },
    .{ .name = "PQprepare", .status = .{ .done = "libpq.prepare" } },
    .{ .name = "PQprint", .status = no(printer) },
    .{ .name = "PQprintTuples", .status = no(printer) },
    .{ .name = "PQprotocolVersion", .status = by("conn.Conn.protocol", "its major version, which is always 3") },
    .{ .name = "PQputCopyData", .status = .{ .done = "libpq.putCopyData" } },
    .{ .name = "PQputCopyEnd", .status = .{ .done = "libpq.putCopyEnd" } },
    .{ .name = "PQputline", .status = no(legacy_copy) },
    .{ .name = "PQputnbytes", .status = no(legacy_copy) },
    .{ .name = "PQregisterEventProc", .status = by(events_by, events_why) },
    .{ .name = "PQregisterThreadLock", .status = no(thread_hook) },
    .{ .name = "PQrequestCancel", .status = no("deprecated: not thread-safe; the cancel-connection calls are the parity bar") },
    .{ .name = "PQresStatus", .status = .{ .done = "query.Status.name" } },
    .{ .name = "PQreset", .status = by(reconnect, "a reset is a close and a new connect with the same options") },
    .{ .name = "PQresetPoll", .status = by(reconnect, polling) },
    .{ .name = "PQresetStart", .status = by(reconnect, polling) },
    .{ .name = "PQresultAlloc", .status = by(build_by, build_why) },
    .{ .name = "PQresultErrorField", .status = .{ .done = "query.Result.errorField" } },
    .{ .name = "PQresultErrorMessage", .status = .{ .done = "query.Result.error_message" } },
    .{ .name = "PQresultInstanceData", .status = by(events_by, events_why) },
    .{ .name = "PQresultMemorySize", .status = .{ .done = "query.Result.memorySize" } },
    .{ .name = "PQresultSetInstanceData", .status = by(events_by, events_why) },
    .{ .name = "PQresultStatus", .status = .{ .done = "query.Result.status" } },
    .{ .name = "PQresultVerboseErrorMessage", .status = .{ .done = "query.Result.verboseErrorMessage" } },
    .{ .name = "PQsendClosePortal", .status = .{ .done = "libpq.sendClosePortal" } },
    .{ .name = "PQsendClosePrepared", .status = .{ .done = "libpq.sendClosePrepared" } },
    .{ .name = "PQsendDescribePortal", .status = .{ .done = "libpq.sendDescribePortal" } },
    .{ .name = "PQsendDescribePrepared", .status = .{ .done = "libpq.sendDescribePrepared" } },
    .{ .name = "PQsendFlushRequest", .status = .{ .done = "libpq.sendFlushRequest" } },
    .{ .name = "PQsendPipelineSync", .status = .{ .done = "libpq.sendPipelineSync" } },
    .{ .name = "PQsendPrepare", .status = .{ .done = "libpq.sendPrepare" } },
    .{ .name = "PQsendQuery", .status = .{ .done = "libpq.sendQuery" } },
    .{ .name = "PQsendQueryParams", .status = .{ .done = "libpq.sendQueryParams" } },
    .{ .name = "PQsendQueryPrepared", .status = .{ .done = "libpq.sendQueryPrepared" } },
    .{ .name = "PQserverVersion", .status = .{ .done = "conn.Conn.serverVersion" } },
    .{ .name = "PQsetAuthDataHook", .status = by("Config.oauth_token", "libpq's hook is process-wide; this one is the connection's, and the built-in device flow it defaults to is not here (the token comes from the caller)") },
    .{ .name = "PQsetChunkedRowsMode", .status = .{ .done = "conn.libpq.setChunkedRowsMode" } },
    .{ .name = "PQsetClientEncoding", .status = .{ .done = "libpq.setClientEncoding" } },
    .{ .name = "PQsetErrorContextVisibility", .status = .{ .done = "libpq.setErrorContextVisibility" } },
    .{ .name = "PQsetErrorVerbosity", .status = .{ .done = "libpq.setErrorVerbosity" } },
    .{ .name = "PQsetInstanceData", .status = by(events_by, events_why) },
    .{ .name = "PQsetNoticeProcessor", .status = by("conn.Options.notice_handler", "the historical second level under the notice receiver, which formats a text and hands only that over") },
    .{ .name = "PQsetNoticeReceiver", .status = .{ .done = "conn.Options.notice_handler" } },
    .{ .name = "PQsetResultAttrs", .status = by(build_by, build_why) },
    .{ .name = "PQsetSSLKeyPassHook_OpenSSL", .status = no(openssl) },
    .{ .name = "PQsetSingleRowMode", .status = .{ .done = "conn.libpq.setSingleRowMode" } },
    .{ .name = "PQsetTraceFlags", .status = .{ .done = "libpq.setTraceFlags (trace.Flags)" } },
    .{ .name = "PQsetdbLogin", .status = no("the legacy positional connect call; PQconnectdbParams' equivalent is the parity bar") },
    .{ .name = "PQsetnonblocking", .status = by(io_wait, polling) },
    .{ .name = "PQsetvalue", .status = by(build_by, build_why) },
    .{ .name = "PQsocket", .status = by(io_wait, polling) },
    .{ .name = "PQsocketPoll", .status = by(io_wait, polling) },
    .{ .name = "PQsslAttribute", .status = .{ .done = "conn.Conn.sslAttribute" } },
    .{ .name = "PQsslAttributeNames", .status = .{ .done = "conn.Conn.sslAttributeNames (conn.ssl_attribute_names)" } },
    .{ .name = "PQsslInUse", .status = .{ .done = "conn.Conn.sslInUse" } },
    .{ .name = "PQsslStruct", .status = no(openssl) },
    .{ .name = "PQstatus", .status = by("conn.Conn.status", "a Conn exists only once connected, so its status is ok or bad; the connect's in-between states belong to libpq's polling, which std.Io replaces") },
    .{ .name = "PQtrace", .status = .{ .done = "libpq.trace (Config.tracer, trace.LibpqText)" } },
    .{ .name = "PQtransactionStatus", .status = .{ .done = "conn.Conn.transactionStatus" } },
    .{ .name = "PQtty", .status = no("obsolete: the server ignores the tty option and libpq returns an empty string") },
    .{ .name = "PQunescapeBytea", .status = .{ .done = "libpq.unescapeBytea (escape.unescapeBytea)" } },
    .{ .name = "PQuntrace", .status = .{ .done = "libpq.untrace" } },
    .{ .name = "PQuser", .status = .{ .done = "conn.Conn.userName" } },
    .{ .name = "appendBinaryPQExpBuffer", .status = no(expbuffer) },
    .{ .name = "appendPQExpBuffer", .status = no(expbuffer) },
    .{ .name = "appendPQExpBufferChar", .status = no(expbuffer) },
    .{ .name = "appendPQExpBufferStr", .status = no(expbuffer) },
    .{ .name = "appendPQExpBufferVA", .status = no(expbuffer) },
    .{ .name = "createPQExpBuffer", .status = no(expbuffer) },
    .{ .name = "destroyPQExpBuffer", .status = no(expbuffer) },
    .{ .name = "enlargePQExpBuffer", .status = no(expbuffer) },
    .{ .name = "initPQExpBuffer", .status = no(expbuffer) },
    .{ .name = "lo_close", .status = .{ .done = "libpq.loClose (LargeObject.close)" } },
    .{ .name = "lo_creat", .status = .{ .done = "libpq.loCreat (largeobject.create)" } },
    .{ .name = "lo_create", .status = .{ .done = "libpq.loCreate (largeobject.create)" } },
    .{ .name = "lo_export", .status = .{ .done = "libpq.loExport over a Writer (largeobject.exportTo)" } },
    .{ .name = "lo_import", .status = .{ .done = "libpq.loImport over a Reader (largeobject.import)" } },
    .{ .name = "lo_import_with_oid", .status = .{ .done = "libpq.loImport with an OID" } },
    .{ .name = "lo_lseek", .status = .{ .done = "libpq.loLseek" } },
    .{ .name = "lo_lseek64", .status = .{ .done = "libpq.loLseek64 (LargeObject.seek)" } },
    .{ .name = "lo_open", .status = .{ .done = "libpq.loOpen (largeobject.open)" } },
    .{ .name = "lo_read", .status = .{ .done = "libpq.loRead (LargeObject.read / reader)" } },
    .{ .name = "lo_tell", .status = .{ .done = "libpq.loTell" } },
    .{ .name = "lo_tell64", .status = .{ .done = "libpq.loTell64 (LargeObject.tell)" } },
    .{ .name = "lo_truncate", .status = .{ .done = "libpq.loTruncate" } },
    .{ .name = "lo_truncate64", .status = .{ .done = "libpq.loTruncate64 (LargeObject.truncate)" } },
    .{ .name = "lo_unlink", .status = .{ .done = "libpq.loUnlink (largeobject.unlink)" } },
    .{ .name = "lo_write", .status = .{ .done = "libpq.loWrite (LargeObject.write / writer)" } },
    .{ .name = "pg_char_to_encoding", .status = .{ .done = "libpq.charToEncoding (Encoding.fromName)" } },
    .{ .name = "pg_encoding_to_char", .status = .{ .done = "libpq.encodingToChar (Encoding.name)" } },
    .{ .name = "pg_utf_mblen", .status = by("encoding.Encoding.utf8.charLength (libpq.mblen with UTF8)", "a libpq-internal helper that happens to be exported; PQmblen gives the same answer for UTF8") },
    .{ .name = "pg_valid_server_encoding", .status = .{ .done = "libpq.validServerEncoding" } },
    .{ .name = "pg_valid_server_encoding_id", .status = .{ .done = "libpq.validServerEncodingId (Encoding.isServerEncoding)" } },
    .{ .name = "pgresStatus", .status = no("a legacy exported array of status names; PQresStatus covers it") },
    .{ .name = "pqsignal", .status = no("a signal(2) wrapper for libpq's own client programs, not a database facility") },
    .{ .name = "printfPQExpBuffer", .status = no(expbuffer) },
    .{ .name = "resetPQExpBuffer", .status = no(expbuffer) },
    .{ .name = "termPQExpBuffer", .status = no(expbuffer) },
};

pub const options = [_]Entry{
    .{ .name = "service", .status = .{ .done = "config.resolve (service file)" } },
    .{ .name = "user", .status = .{ .done = "config.resolve + conn startup" } },
    .{ .name = "password", .status = .{ .done = "config.resolve + startup" } },
    .{ .name = "passfile", .status = .{ .done = "config.resolve (password file)" } },
    .{ .name = "channel_binding", .status = .{ .done = "startup (SCRAM-SHA-256-PLUS)" } },
    .{ .name = "connect_timeout", .status = .{ .done = "conn.connect (per address, bounded task)" } },
    .{ .name = "dbname", .status = .{ .done = "conn startup (database)" } },
    .{ .name = "host", .status = .{ .done = "conn.connect" } },
    .{ .name = "hostaddr", .status = .{ .done = "conn.connect" } },
    .{ .name = "port", .status = .{ .done = "conn.connect" } },
    .{ .name = "client_encoding", .status = .{ .done = "conn startup" } },
    .{ .name = "options", .status = .{ .done = "conn startup" } },
    .{ .name = "application_name", .status = .{ .done = "conn startup" } },
    .{ .name = "fallback_application_name", .status = .{ .done = "conn startup" } },
    .{ .name = "keepalives", .status = .{ .done = "Config.keepalives.enabled (applied to a TCP socket as it is made)" } },
    .{ .name = "keepalives_idle", .status = .{ .done = "Config.keepalives.idle" } },
    .{ .name = "keepalives_interval", .status = .{ .done = "Config.keepalives.interval" } },
    .{ .name = "keepalives_count", .status = .{ .done = "Config.keepalives.count" } },
    .{ .name = "tcp_user_timeout", .status = .{ .done = "Config.keepalives.user_timeout" } },
    .{ .name = "sslmode", .status = .{ .done = "conn.connect" } },
    .{ .name = "sslnegotiation", .status = .{ .done = "conn.connect" } },
    .{ .name = "sslcompression", .status = .{ .done = "accepted and ignored, as libpq ignores it (PostgreSQL removed TLS compression)" } },
    .{ .name = "sslcert", .status = .{ .done = "conn (ClientKeyPair)" } },
    .{ .name = "sslkey", .status = .{ .done = "conn (ClientKeyPair)" } },
    .{ .name = "sslcertmode", .status = .{ .done = "conn (AuthenticationOk check)" } },
    .{ .name = "sslpassword", .status = .{ .done = "conn (encrypted PKCS#8)" } },
    .{ .name = "sslrootcert", .status = .{ .done = "conn (roots)" } },
    .{ .name = "sslcrl", .status = .{ .done = "conn (x509.crl)" } },
    .{ .name = "sslcrldir", .status = .{ .done = "conn (x509.crl)" } },
    .{ .name = "sslsni", .status = .{ .done = "conn (tlsclient server_name)" } },
    .{ .name = "requirepeer", .status = .{ .done = "Config.require_peer (SO_PEERCRED + the password database through Config.env; Linux)" } },
    .{ .name = "require_auth", .status = .{ .done = "config + startup" } },
    .{ .name = "min_protocol_version", .status = .{ .done = "config + startup" } },
    .{ .name = "max_protocol_version", .status = .{ .done = "config + startup" } },
    .{ .name = "ssl_min_protocol_version", .status = .{ .done = "conn" } },
    .{ .name = "ssl_max_protocol_version", .status = .{ .done = "conn" } },
    .{ .name = "gssencmode", .status = .{ .done = "Config.gss_enc_mode (GSSENCRequest and the wrapped stream through Config.gss)" } },
    .{ .name = "krbsrvname", .status = .{ .done = "Config.krb_service_name (the GSS target's service)" } },
    .{ .name = "gsslib", .status = by("Config.gss", "libpq's choice of GSSAPI or SSPI on Windows; the caller's provider is the library") },
    .{ .name = "gssdelegation", .status = .{ .done = "Config.gss_delegation (gss.Target.delegate)" } },
    .{ .name = "replication", .status = .{ .done = "Config.replication + startup; Conn.copyBoth" } },
    .{ .name = "target_session_attrs", .status = .{ .done = "conn.connect (CONNECTION_CHECK_TARGET)" } },
    .{ .name = "load_balance_hosts", .status = .{ .done = "conn.connect" } },
    .{ .name = "scram_client_key", .status = .{ .done = "Config.scram_client_key → sasl Client.clientFinalWith" } },
    .{ .name = "scram_server_key", .status = .{ .done = "Config.scram_server_key → sasl Client.clientFinalWith" } },
    .{ .name = "oauth_issuer", .status = .{ .done = "Config.oauth_issuer" } },
    .{ .name = "oauth_client_id", .status = .{ .done = "Config.oauth_client_id" } },
    .{ .name = "oauth_client_secret", .status = .{ .done = "Config.oauth_client_secret (passed to the token hook)" } },
    .{ .name = "oauth_scope", .status = .{ .done = "Config.oauth_scope" } },
    .{ .name = "oauth_ca_file", .status = .{ .done = "Config.oauth_ca_file (passed to the token hook)" } },
    .{ .name = "sslkeylogfile", .status = .{ .done = "conn (KeyLogFile)" } },
};

/// Fails naming every name in `ledger` that `reference` lacks, every one it
/// has twice, and every reference name the ledger misses.
fn expectExact(ledger: []const Entry, reference: []const []const u8, what: []const u8, report: bool) !void {
    var bad: usize = 0;
    for (reference) |r| {
        var n: usize = 0;
        for (ledger) |e| n += @intFromBool(std.mem.eql(u8, e.name, r));
        if (n != 1) {
            if (report) std.debug.print("coverage: libpq {s} `{s}` is in the ledger {d} times (want 1)\n", .{ what, r, n });
            bad += 1;
        }
    }
    for (ledger) |e| {
        var found = false;
        for (reference) |r| found = found or std.mem.eql(u8, e.name, r);
        if (!found) {
            if (report) std.debug.print("coverage: ledger names `{s}`, which the pinned libpq does not have as a {s}\n", .{ e.name, what });
            bad += 1;
        }
        const empty = switch (e.status) {
            .done, .refused => |s| s.len == 0,
            .subsumed => |s| s.by.len == 0 or s.why.len == 0,
            .planned => false,
        };
        if (empty) {
            if (report) std.debug.print("coverage: `{s}` has an empty identifier or reason\n", .{e.name});
            bad += 1;
        }
    }
    if (bad != 0) return error.CoverageLedgerOutOfDate;
}

test "the coverage ledger names every libpq export exactly once, and nothing else" {
    try expectExact(&exports, &@import("gen/exports.zig").names, "export", true);
}

test "the coverage ledger names every libpq connection option exactly once, and nothing else" {
    const opts = @import("gen/conndefaults.zig").options;
    var names: [opts.len][]const u8 = undefined;
    for (opts, 0..) |o, i| names[i] = o.keyword;
    try expectExact(&options, &names, "connection option", true);
}

test "the ledger check fails on a missing, a doubled and an unknown name" {
    const reference = [_][]const u8{ "a", "b" };
    try std.testing.expectError(error.CoverageLedgerOutOfDate, expectExact(&.{.{ .name = "a", .status = p1 }}, &reference, "t", false));
    try std.testing.expectError(error.CoverageLedgerOutOfDate, expectExact(&.{
        .{ .name = "a", .status = p1 }, .{ .name = "a", .status = p1 }, .{ .name = "b", .status = p1 },
    }, &reference, "t", false));
    try std.testing.expectError(error.CoverageLedgerOutOfDate, expectExact(&.{
        .{ .name = "a", .status = p1 }, .{ .name = "b", .status = p1 }, .{ .name = "c", .status = p1 },
    }, &reference, "t", false));
    try expectExact(&.{ .{ .name = "b", .status = p1 }, .{ .name = "a", .status = p2 } }, &reference, "t", false);
    // An empty reason is a red ledger, for each kind that carries one.
    try std.testing.expectError(error.CoverageLedgerOutOfDate, expectExact(&.{
        .{ .name = "a", .status = .{ .subsumed = .{ .by = "x", .why = "" } } }, .{ .name = "b", .status = p1 },
    }, &reference, "t", false));
    try std.testing.expectError(error.CoverageLedgerOutOfDate, expectExact(&.{
        .{ .name = "a", .status = .{ .subsumed = .{ .by = "", .why = "y" } } }, .{ .name = "b", .status = p1 },
    }, &reference, "t", false));
    try std.testing.expectError(error.CoverageLedgerOutOfDate, expectExact(&.{
        .{ .name = "a", .status = no("") }, .{ .name = "b", .status = p1 },
    }, &reference, "t", false));
    try expectExact(&.{ .{ .name = "a", .status = by("x", "y") }, .{ .name = "b", .status = p1 } }, &reference, "t", false);
}

test "the polling family is subsumed by std.Io, not planned (decision D2)" {
    const polling_family = [_][]const u8{ "PQconnectStart", "PQconnectPoll", "PQresetStart", "PQresetPoll", "PQcancelStart", "PQcancelPoll", "PQcancelSocket", "PQcancelStatus", "PQcancelReset", "PQsocket", "PQsocketPoll", "PQsetnonblocking", "PQisnonblocking", "PQflush", "PQgetCurrentTimeUSec" };
    for (polling_family) |name| {
        var found = false;
        for (exports) |e| if (std.mem.eql(u8, e.name, name)) {
            found = true;
            try std.testing.expect(e.status == .subsumed);
        };
        try std.testing.expect(found);
    }
}
