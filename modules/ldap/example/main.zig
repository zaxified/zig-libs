// SPDX-License-Identifier: MIT

//! What an `ldap.Client` does, fully offline: the server is a fixed buffer of
//! scripted reply bytes (built here with the module's own BER writers) behind
//! a `std.Io.Reader`, the requests are captured by an allocating
//! `std.Io.Writer`. The scenario: an anonymous bind succeeds; a search with
//! the filter `(&(objectClass=person)(uid=jdoe))` asking for `cn` and `mail`
//! returns one entry and SearchResultDone(success); a second bind with a
//! wrong password comes back as `invalidCredentials` -- a returned
//! `ResultCode`, not an error; an invalid filter string is refused with
//! `error.InvalidFilter` before a single byte is written; then unbind.
//! Everything runs under a leak-checking allocator.
//!
//! This is an example in the gate sense -- it is built by
//! `zig build check-examples` against the PUBLISHED module (no private
//! declarations).

const std = @import("std");
const ldap = @import("ldap");
const ber = ldap.ber;

/// A check that survives EVERY optimize mode, unlike a debug-only assert.
fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

/// LDAPResult body: resultCode, matchedDN, diagnosticMessage.
fn resultBody(w: *std.Io.Writer, code: ldap.ResultCode, diag: []const u8) !void {
    try ber.writeInt(w, ber.tag.enumerated, @backingInt(code));
    try ber.writeOctets(w, ber.tag.octet_string, "");
    try ber.writeOctets(w, ber.tag.octet_string, diag);
}

/// One LDAPMessage: SEQUENCE { messageID INTEGER, protocolOp }.
fn message(w: *std.Io.Writer, id: i32, op: u8, body: []const u8) !void {
    try ber.writeHeader(w, ber.tag.sequence, ber.intSize(id) + ber.tlvSize(body.len));
    try ber.writeInt(w, ber.tag.integer, id);
    try ber.writeHeader(w, op, body.len);
    try w.writeAll(body);
}

/// A SearchResultEntry body with one `mail` and one `cn` attribute.
fn entryBody(w: *std.Io.Writer, dn: []const u8, cn: []const u8, mail: []const u8) !void {
    const cn_attr = ber.tlvSize(2) + ber.tlvSize(ber.tlvSize(cn.len));
    const mail_attr = ber.tlvSize(4) + ber.tlvSize(ber.tlvSize(mail.len));
    try ber.writeOctets(w, ber.tag.octet_string, dn);
    try ber.writeHeader(w, ber.tag.sequence, ber.tlvSize(cn_attr) + ber.tlvSize(mail_attr));
    for ([_]struct { t: []const u8, v: []const u8 }{
        .{ .t = "cn", .v = cn },
        .{ .t = "mail", .v = mail },
    }) |a| {
        try ber.writeHeader(w, ber.tag.sequence, ber.tlvSize(a.t.len) + ber.tlvSize(ber.tlvSize(a.v.len)));
        try ber.writeOctets(w, ber.tag.octet_string, a.t);
        try ber.writeHeader(w, ber.tag.set, ber.tlvSize(a.v.len));
        try ber.writeOctets(w, ber.tag.octet_string, a.v);
    }
}

pub fn main() !void {
    var da: std.heap.DebugAllocator(.{}) = .init;
    defer if (da.deinit() == .leak) @panic("leak");
    const gpa = da.allocator();

    // The scripted server: message ids follow the client's counter. bind = 1,
    // search = 2, bind = 3; the refused filter takes id 4 without a reply;
    // unbind = 5 has none.
    var script: std.Io.Writer.Allocating = .init(gpa);
    defer script.deinit();
    {
        var b: [256]u8 = undefined;
        var bw = std.Io.Writer.fixed(&b);
        try resultBody(&bw, .success, "");
        try message(&script.writer, 1, ldap.wire.op.bind_response, bw.buffered());

        bw = std.Io.Writer.fixed(&b);
        try entryBody(&bw, "uid=jdoe,ou=people,dc=example,dc=org", "John Doe", "jdoe@example.org");
        try message(&script.writer, 2, ldap.wire.op.search_entry, bw.buffered());

        bw = std.Io.Writer.fixed(&b);
        try resultBody(&bw, .success, "");
        try message(&script.writer, 2, ldap.wire.op.search_done, bw.buffered());

        bw = std.Io.Writer.fixed(&b);
        try resultBody(&bw, .invalid_credentials, "bad password");
        try message(&script.writer, 3, ldap.wire.op.bind_response, bw.buffered());
    }

    var reader = std.Io.Reader.fixed(script.written());
    var requests: std.Io.Writer.Allocating = .init(gpa);
    defer requests.deinit();
    var client = ldap.Client.init(&reader, &requests.writer);

    // 1. Anonymous bind.
    const anon = try client.bindSimple(gpa, "", "");
    must(anon.code == .success, @src());
    must(requests.written().len > 0 and requests.written()[0] == ber.tag.sequence, @src());
    std.debug.print("anonymous bind: {s}\n", .{anon.code.name()});

    // 2. Search.
    const before_search = requests.written().len;
    var res = try client.search(gpa, .{
        .base = "dc=example,dc=org",
        .scope = .whole_subtree,
        .filter = "(&(objectClass=person)(uid=jdoe))",
        .attributes = &.{ "cn", "mail" },
    });
    defer res.deinit();
    must(requests.written().len > before_search, @src());
    must(requests.written()[before_search] == ber.tag.sequence, @src());
    must(res.done.code == .success, @src());
    must(res.entries.len == 1, @src());
    must(res.references.len == 0, @src());
    const e = res.entries[0];
    must(std.mem.eql(u8, e.dn, "uid=jdoe,ou=people,dc=example,dc=org"), @src());
    const mail = e.values("MAIL").?; // attribute types compare case-insensitively
    must(mail.len == 1 and std.mem.eql(u8, mail[0], "jdoe@example.org"), @src());
    must(std.mem.eql(u8, e.values("cn").?[0], "John Doe"), @src());
    must(e.values("telephoneNumber") == null, @src());
    std.debug.print("search: {s} -> mail {s} ({s})\n", .{ e.dn, mail[0], res.done.code.name() });

    // 3. Wrong password: the server's refusal is a value, not an error.
    const bad = try client.bindSimple(gpa, "uid=jdoe,ou=people,dc=example,dc=org", "wrong");
    must(bad.code == .invalid_credentials, @src());
    must(std.mem.eql(u8, bad.diagnostic, "bad password"), @src());
    std.debug.print("bind with wrong password: {s} (\"{s}\")\n", .{ bad.code.name(), bad.diagnostic });

    // 4. An invalid filter is refused before anything is written.
    const before_bad = requests.written().len;
    if (client.search(gpa, .{ .base = "dc=example,dc=org", .scope = .base_object, .filter = "(uid=jdoe" })) |r| {
        var unexpected = r;
        unexpected.deinit();
        must(false, @src());
    } else |err| must(err == error.InvalidFilter, @src());
    must(requests.written().len == before_bad, @src());
    std.debug.print("invalid filter: error.InvalidFilter, 0 bytes written\n", .{});

    // 5. Unbind: one request, no response.
    try client.unbind();
    must(requests.written().len > before_bad, @src());
    must(requests.written()[before_bad] == ber.tag.sequence, @src());
    must(reader.bufferedLen() == 0, @src());
    std.debug.print("unbind sent; {d} request bytes captured in total\n", .{requests.written().len});
}
