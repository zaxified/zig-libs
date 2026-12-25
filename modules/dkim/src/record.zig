// SPDX-License-Identifier: MIT

//! The key record, the TXT record at `<selector>._domainkey.<domain>` (RFC 6376 §3.6.1,
//! RFC 8463 §4).

const std = @import("std");
const tags = @import("tags.zig");

/// Room for the decoded `p=`: an 8192-bit RSA key as SubjectPublicKeyInfo is 1062 bytes.
pub const max_key_len = 1200;

pub const KeyType = enum { rsa, ed25519, unknown };

pub const KeyRecord = struct {
    key_type: KeyType,
    /// `p=` decoded: for `rsa` a DER RSAPublicKey or SubjectPublicKeyInfo, for `ed25519` the 32
    /// key bytes. Empty means revoked.
    key_buf: [max_key_len]u8,
    key_len: usize,
    /// `h=` is absent or names sha256.
    sha256_allowed: bool,
    /// `s=` is absent or names `email` or `*`.
    email_allowed: bool,
    /// `t=y`: the domain is testing DKIM.
    testing: bool,
    /// `t=s`: `i=` must not name a subdomain of `d=`.
    no_subdomains: bool,

    pub fn key(r: *const KeyRecord) []const u8 {
        return r.key_buf[0..r.key_len];
    }

    pub const ParseError = error{
        /// Not a key record.
        Syntax,
        /// `v=` is not `DKIM1`, or is not the first tag.
        Version,
    };

    pub fn parse(out: *KeyRecord, text: []const u8) ParseError!void {
        var list: tags.List = .{};
        tags.parse(&list, text) catch return error.Syntax;
        if (list.get("v")) |v| {
            if (!std.mem.eql(u8, list.items[0].name, "v") or !std.mem.eql(u8, v.value, "DKIM1")) return error.Version;
        }
        out.key_type = .rsa;
        out.key_len = 0;
        out.sha256_allowed = true;
        out.email_allowed = true;
        out.testing = false;
        out.no_subdomains = false;
        if (list.get("k")) |k| {
            out.key_type = if (std.ascii.eqlIgnoreCase(k.value, "rsa"))
                .rsa
            else if (std.ascii.eqlIgnoreCase(k.value, "ed25519"))
                .ed25519
            else
                .unknown;
        }
        const p = list.get("p") orelse return error.Syntax;
        out.key_len = (tags.base64Decode(p.value, &out.key_buf) catch return error.Syntax).len;
        if (list.get("h")) |h| out.sha256_allowed = contains(h.value, "sha256");
        if (list.get("s")) |s| out.email_allowed = contains(s.value, "email") or contains(s.value, "*");
        if (list.get("t")) |t| {
            out.testing = contains(t.value, "y");
            out.no_subdomains = contains(t.value, "s");
        }
    }

    fn contains(value: []const u8, want: []const u8) bool {
        var it: tags.ColonList = .init(value);
        while (it.next()) |item| if (std.ascii.eqlIgnoreCase(item, want)) return true;
        return false;
    }
};

const testing = std.testing;

test "key record" {
    var r: KeyRecord = undefined;
    try KeyRecord.parse(&r, "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=");
    try testing.expectEqual(KeyType.ed25519, r.key_type);
    try testing.expectEqual(@as(usize, 32), r.key().len);
    try testing.expect(r.sha256_allowed and r.email_allowed and !r.testing and !r.no_subdomains);

    try KeyRecord.parse(&r, "p=; h=sha1; s=tlsrpt; t=y : s; n=note=20here; zz=1");
    try testing.expectEqual(KeyType.rsa, r.key_type);
    try testing.expectEqual(@as(usize, 0), r.key().len);
    try testing.expect(!r.sha256_allowed and !r.email_allowed and r.testing and r.no_subdomains);

    try KeyRecord.parse(&r, "k=foo; p=AAAA; h=sha1:sha256; s=a:*;");
    try testing.expectEqual(KeyType.unknown, r.key_type);
    try testing.expect(r.sha256_allowed and r.email_allowed);

    try testing.expectError(error.Version, KeyRecord.parse(&r, "v=DKIM2; p=AAAA"));
    try testing.expectError(error.Version, KeyRecord.parse(&r, "p=AAAA; v=DKIM1"));
    try testing.expectError(error.Syntax, KeyRecord.parse(&r, "v=DKIM1; k=rsa"));
    try testing.expectError(error.Syntax, KeyRecord.parse(&r, "v=DKIM1; p=@@@@"));
    try testing.expectError(error.Syntax, KeyRecord.parse(&r, "google-site-verification"));
}
