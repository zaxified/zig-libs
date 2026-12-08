# ldap

**A minimal LDAPv3 client core:** simple bind (anonymous included), search, unbind
(RFC 4511), with its own BER encoder/decoder and RFC 4515 string-filter parser. The caller
owns the connection; the module only reads and writes through a `*std.Io.Reader` and a
`*std.Io.Writer`.

- **Model after:** RFC 4511, RFC 4515, X.690. **Platform:** any. **Role:** client.
  **Concurrency:** reentrant (one `Client` per connection, one request at a time).
  **Deps:** `asn1ber`, `sasl`.
- **Also here:** controls and paged search, Add/Modify/Delete/ModifyDN/Compare, Extended (Password Modify, WhoAmI), SASL binds (`bindSasl`, `bindExternal`, `bindPlain`, `bindScram`), StartTLS as a transport hook (the TLS handshake is the caller's).
- **Not included:** the TLS handshake itself, following referrals (their URLs are reported), Abandon/Cancel, transactions, DIGEST-MD5 and GSSAPI.

## Usage

```zig
const ldap = @import("ldap");

// `reader`/`writer` sit on a connected socket the caller opened (and put deadlines on).
var c = ldap.Client.init(reader, writer);

const bound = try c.bindSimple(gpa, "", ""); // anonymous
if (bound.code != .success) return error.BindRefused; // bound.code.name(), bound.diagnostic

var res = try c.search(gpa, .{
    .base = "dc=example,dc=com",
    .scope = .whole_subtree,
    .filter = "(&(objectClass=person)(uid=jdoe))",
    .attributes = &.{ "cn", "mail" },
});
defer res.deinit();
if (res.done.code != .success) return error.SearchFailed;
for (res.entries) |e| {
    const mail = e.values("mail") orelse continue; // attribute names compare case-insensitively
    std.debug.print("{s}: {s}\n", .{ e.dn, mail[0] });
}

try c.unbind(); // then close the connection yourself
```

A server's refusal is a returned `ResultCode`, never an error; `ldap.Error` covers an invalid
filter (nothing is sent), a malformed response, a response over `Client.max_message_size`
(16 MiB by default) and a lost connection (including a Notice of Disconnection). After an
error, close the connection.

`bindSimple`'s result strings live in the `Client` until the next call (truncated to 256
bytes); a search result owns its memory until `deinit`.

Filters can be encoded on their own with `ldap.writeFilter(writer, "(cn=a*b)")`.

A value from outside goes into a filter through `ldap.escapeFilterValue(writer, value)` (or
`allocEscapedFilterValue(gpa, value)`), which escapes NUL, `(`, `)`, `*` and `\` per RFC 4515, so
`(uid=<escaped>)` matches exactly that value. A search that ends in a `referral` result has the
server's URLs in `res.done.referrals`; continuation references are in `res.references`. Neither
is followed. `SearchRequest.deref_aliases` (`.never` by default) asks the server to follow aliases.

Provenance: written from the RFCs and X.690; see `NOTICE`.
