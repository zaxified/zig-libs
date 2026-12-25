# dkim

**DKIM mail signatures** (RFC 6376 with the updates of RFC 8301 and RFC 8463): sign and verify
`rsa-sha256` and `ed25519-sha256`, `simple` and `relaxed` canonicalization, the body in pieces
of any size and never stored.

- **Model after:** `github.com/emersion/go-msgauth/dkim`; `mail-auth`; `dkimpy`.
  **Platform:** any. **Role:** both. **Concurrency:** reentrant. **Deps:** `rsa`, `ct25519`, `unitext` (IDNA, linked only for a
  caller that names `idnaToAscii`).
- **No I/O inside:** the caller gives the key record for a name, the time, and the private key.
- **Status: in development** (a new module).

## Verify

```zig
const dkim = @import("dkim");

fn txt(context: ?*anyopaque, name: []const u8, buf: []u8) dkim.Answer {
    // ask your resolver for the TXT record of `name`
}

var verdicts = try dkim.verify(gpa, message, .{ .context = resolver, .lookupFn = txt }, now, .{});
defer verdicts.deinit();
for (verdicts.results) |r| {
    // r.status: .pass, .permfail, .tempfail; r.reason says why; r.domain signed it
}
```

A message in pieces: `dkim.Verifier.init`, `update` (header section first), `finish`, `deinit`.
It must be in its network form: CRLF line ends, dot-stuffing removed.

### The lookup, with the `dns` module

```zig
fn txt(context: ?*anyopaque, name: []const u8, buf: []u8) dkim.Answer {
    const resolver: *dns.Resolver = @ptrCast(@alignCast(context.?));
    var reply = resolver.resolve(name, .txt) catch return .temporary_failure;
    defer reply.deinit();
    switch (reply.rcode()) {
        .no_error => {},
        .nx_domain => return .none,
        else => return .temporary_failure,
    }
    var found: ?[]const []const u8 = null;
    for (reply.answers) |rec| {
        if (rec.data != .txt) continue; // a CNAME on the way
        if (found != null) return .none; // two records: meaning undefined (§3.6.2.2)
        found = rec.data.txt;
    }
    var n: usize = 0;
    for (found orelse return .none) |part| { // the strings of one record, nothing between
        if (part.len > buf.len - n) return .none;
        @memcpy(buf[n..][0..part.len], part);
        n += part.len;
    }
    return .{ .record = buf[0..n] };
}
```

Two or more TXT records at a name are answered `none`. With the
[`mailauth`](../mailauth/README.md) module one lookup serves SPF, DMARC and this module:
`mailauth.Lookup.forDkim`.

### Internationalized mail (RFC 8616)

In such a message `d=`, `s=` and `i=` may hold U-labels. That needs the IDNA tables, so it is
asked for: `.{ .idna = dkim.idnaToAscii }` in `VerifyOptions` and in `SignOptions`. The key is
asked for under the A-labels; `Result.domain` is as written, `Result.domain_ascii` is the form to
compare with another domain. Without the option such a signature is a `syntax_error`.

### What the caller still has to judge

- **`domain` is not the sender.** A pass says that `d=` signed the message. Comparing it with
  the domain of the `From` address (DMARC alignment) is the work of the
  [`mailauth`](../mailauth/README.md) module; this one does not parse addresses.
  `Verification.from` is the value of the `From` field when there is exactly one.
- **`testing`** (the record has `t=y`): RFC 6376 asks that such a message be treated as unsigned,
  whatever `status` says.
- `Result.signature` is the `b=` value, to tell two signatures of one domain apart.
- Which signed headers you require (`Result.signed_headers`), and how old a signature may be
  (`timestamp`).

### Refused by default

- `l=` that leaves part of the body unsigned: `body_partly_unsigned`
  (`VerifyOptions.allow_unsigned_body` turns it into a pass with `unsigned_body_bytes`).
- More `From` fields than the signature covers: `from_unsigned_instance`.
- `rsa-sha1`, RSA keys under 1024 bits, `h=` without `From`, `x=` in the past.

## Sign

```zig
var signature = try dkim.sign(gpa, message, .{
    .domain = "example.com",
    .selector = "s2026",
    .key = .{ .ed25519 = &pair }, // or .{ .rsa = .{ .secret = &sk, .blinding = .{ .csprng = rng } } }
    .expires_after = 7 * 24 * 3600,
}, now);
defer signature.deinit();
// send signature.field, then message
```

With the `smtp` module, pass it as a header that must not change:
`.{ .name = dkim.Signature.name, .value = signature.value(), .verbatim = true }` — but sign the
bytes that will be sent: a message rendered without the signature and then rendered again with it
must otherwise be the same (same date, `Message-ID` and MIME boundaries).

`.copied_headers = &.{ "From", "Subject" }` writes `z=`, a copy of those fields for diagnosis
(at most `max_copied_bytes`, 4096). Verifiers do not use it, and it repeats whatever is in the
named fields.

Defaults: `relaxed/relaxed`; the fields of RFC 6376 §5.4.1 that the message has
(`default_signed_headers`); `From` oversigned, so that a second one added later breaks the
signature. RSA keys under 2048 bits are refused. Publish the public key as a TXT record at
`<selector>._domainkey.<domain>`: `v=DKIM1; k=rsa; p=<base64 of the DER SubjectPublicKeyInfo>`,
or `v=DKIM1; k=ed25519; p=<base64 of the 32 key bytes>`.

Provenance: from RFC 6376, RFC 8301 and RFC 8463; API shape after go-msgauth. Test data: the
messages and keys quoted from the RFCs, and messages signed by dkimpy from our own input and
keys (see [`NOTICE`](NOTICE)).
