# mailauth

**What a receiver of mail asks next to DKIM:** SPF (RFC 7208), DMARC (RFC 9989), ARC
(RFC 8617) and the `Authentication-Results` field (RFC 8601). With the [`dkim`](../dkim/README.md) module this is
the check of an incoming message.

- **Model after:** `mail-auth`; `go-msgauth`; `blitiri.com.ar/go/spf`.
  **Platform:** any. **Role:** both. **Concurrency:** reentrant. **Deps:** `dkim`, `netaddr`.
- **No I/O inside:** one `Lookup` from the caller answers every DNS question, those of `dkim`
  too; the time is a parameter.
- **Status: in development** (a new module).

## At the border

```zig
const mailauth = @import("mailauth");
const dkim = @import("dkim");

const lookup: mailauth.Lookup = .{ .context = &dns_context, .lookupFn = dnsLookup };

// 1. SPF, at MAIL FROM
var spf = try mailauth.spf.check(gpa, lookup, .{ .ip = client_ip, .helo = helo, .mail_from = mail_from }, now, .{});
defer spf.deinit();

// 2. DKIM, over the message as it came
var signatures = try dkim.verify(gpa, message, lookup.forDkim(), now, .{});
defer signatures.deinit();

// 3. DMARC, from both
var dmarc = try mailauth.dmarc.check(gpa, lookup, .{
    .from = signatures.from,
    .spf = &spf,
    .dkim = signatures.results,
}, .{});
defer dmarc.deinit();

// 4. ARC: what servers on the way found out
var arc = try mailauth.arc.verify(gpa, message, lookup, now, .{});
defer arc.deinit();

// 5. fields that pretend to be ours go out, ours goes in, above everything else
var clean = try mailauth.authres.strip(gpa, header_section, &.{"mx.example.net"});
defer clean.deinit();
var builder: mailauth.authres.Builder = try .init(gpa, "mx.example.net");
defer builder.deinit();
try builder.addSpf(&spf);
try builder.addDkim(signatures.results);
try builder.addDmarc(&dmarc);
try builder.addArc(&arc, client_ip);
var field = try builder.finish();
defer field.deinit();
```

The whole of it, with a DNS in memory, is [`example/main.zig`](example/main.zig)
(`zig build run-example-mailauth`).

### The lookup, with the `dns` module

```zig
const Dns = struct {
    resolver: *dns.Resolver, // with .use_search = false: these names are complete
    canceled: bool = false,

    fn lookup(context: ?*anyopaque, name: []const u8, kind: mailauth.RecordType, out: *mailauth.Records) mailauth.Answer {
        const self: *Dns = @ptrCast(@alignCast(context.?));
        var reply = self.resolver.resolve(name, switch (kind) {
            .txt => .txt,
            .a => .a,
            .aaaa => .aaaa,
            .mx => .mx,
            .ptr => .ptr,
        }) catch |err| switch (err) {
            error.BadName, error.NameTooLong => return .no_such_name,
            error.Canceled => {
                self.canceled = true; // for the caller to look at after the check
                return .temporary_failure;
            },
            else => return .temporary_failure,
        };
        defer reply.deinit();
        switch (reply.rcode()) {
            .no_error => {},
            .nx_domain => return .no_such_name,
            else => return .temporary_failure,
        }
        for (reply.answers) |rec| switch (rec.data) { // a CNAME on the way is passed over
            .txt => |strings| out.txt(strings),
            .a => |ip| out.ip4(ip),
            .aaaa => |ip| out.ip6(ip),
            .mx => |mx| out.mx(mx.preference, mx.exchange),
            .ptr => |host| out.ptr(host),
            else => {},
        };
        return .records; // none of the kind asked for counts as .no_data
    }
};
```

`Records` keeps only what the question needs, so a large answer costs no memory. The names asked
for come partly from the message: they are printable ASCII without `\`, but quote them in a log.
One check may ask up to `spf.max_queries` (123), `dmarc.max_queries` (81) or `arc.max_queries` (51) questions, one after
another; bound the time of the whole in your lookup (RFC 7208 §4.6.4 suggests 20 seconds at
least) and answer `.temporary_failure` once it is used up. A cache belongs there too.

## SPF

`spf.check` gives a `status` (`none`, `neutral`, `pass`, `fail`, `softfail`, `temperror`,
`permerror`), a `reason` with one name for each limit, the `term` that decided and where it
stands, and for a `fail` the `explanation` the domain publishes.

- Only the domain decides `none`. The HELO name and the local part are the client's: a long one
  is evaluated, and the macros see its first 512 bytes.
- With an empty `mail_from` (a bounce) the HELO name is checked. To check HELO on its own as
  well, call `check` a second time; do not give that result to DMARC.
- An `explanation` is a stranger's text (printable ASCII, at most 512 bytes): say so when you put
  it into an SMTP reply. RFC 7372 has the codes: `550 5.7.23` for a `fail`.
- `%{r}` in it is `Options.receiver`.

## DMARC

`dmarc.check` takes the value of the `From` field and the two results. `disposition` is what the
owner of the domain asks for this message: `none`, `quarantine` or `reject`, one level lower with
`t=y`. It is a request: by RFC 9989 §7.4 a receiver **MUST NOT reject** a message solely because
of `p=reject` and, with no other knowledge and analysis, **MUST treat** such failing mail as if the
policy were `quarantine` (mailing lists break signatures).

**A `permerror` with a `from_*` reason (or `no_single_from`) is chosen by the sender.** Do not
deliver it as if DMARC had no opinion: `From: [x] <a@bank.example>` is not a valid field, and mail
programs show `bank.example` all the same (RFC 9989 §11.5). Reject or quarantine it by your own
rule.

- The organizational domain comes from the tree walk of RFC 9989. There is no public suffix list.
- `dkim_testing`: the pass rests on a signature whose key is in test mode (`t=y`).
- A `From` with several addresses of one domain is that domain; of several domains, a
  `permerror` (`from_several_domains`). So is a missing or a second `From`.
- Reports are not written; the addresses are in `record`.

## ARC

`arc.verify` (`arc.Verifier` for a message in pieces) says `none`, `pass` or `fail`, and for a
`pass` gives the sets: who sealed, and what that server had found out (`results`, for
`authres.parse`).

- **A pass is no reason to trust anybody.** Everyone can seal a made-up story with their own key.
  It says that `domain` said so; whether you believe that domain is a list you keep. The usual use:
  DMARC failed, and a mailing list you trust saw it pass.
- **Never override DMARC with a chain whose `from_signed` is false.** A chain can pass although the
  newest message signature does not cover `From` (the test suite wants it so), and then anybody may
  have replaced or added the author since:
  `if (arc.status == .pass and arc.from_signed and trusted(arc.sets[arc.sets.len - 1].domain))`.
- A `fail` counts like no chain at all. A DNS failure is a `fail` too (RFC 8617 §5.2.1);
  `key_reason == .key_unavailable` tells you, if you would rather answer 4xx.

A server that passes the message on seals it, after every other change:

```zig
// `arc` is the result above, `field` the field above; `outgoing` holds the ARC fields that came
var set = try mailauth.arc.seal(gpa, outgoing, field, .{
    .domain = "lists.example.org",
    .selector = "s2026",
    .key = .{ .ed25519 = &pair },
    .received = arc.status,
}, now);
defer set.deinit();
// send set.fields, then outgoing
```

A chain that came broken gets one last set with `cv=fail`; after that `seal` answers
`error.AlreadyFailed`, and the message goes on without a new set.

## `Authentication-Results`

- `addDkim` writes `header.b` (RFC 6008): the first 8 characters of each signature, more when two
  begin alike.
- `authres.receivedSpf` writes the older `Received-SPF` field (RFC 7208 §9.1), without the
  comment; values that cannot be carried are left out.
- `strip` removes the fields that carry one of your names, and those that cannot be read far
  enough to tell; control octets in the field name do not hide it. Do it after the DKIM check, since a signature may cover such a field.
- `Builder` quotes every value that is not a plain word and refuses what quoting cannot carry,
  or what would make a line longer than 998 octets.
  Other methods go in with `add`.
- `parse` reads a field. Trust it only if your own server wrote it.

## Names

All names are compared as ASCII, without regard to case. For internationalized mail (RFC 8616)
pass `dkim.idnaToAscii` as `idna` to `spf.check`, `dmarc.check` and `dkim.verify`: U-labels are then
compared and asked for as A-labels. Without it a `From` domain that is not ASCII is
`from_non_ascii_domain`, and such a MAIL FROM domain `none`. A UTF-8 local part matches no SPF term
that uses `%{s}` or `%{l}`. `arc.verify` reads ASCII names only.

Provenance: from RFC 7208, RFC 9989, RFC 8617 and RFC 8601. `mail-auth`, `go-msgauth` and
`blitiri.com.ar/go/spf` were studied, nothing was copied. The SPF test suite of the OpenSPF
project and the ARC test suite of ValiMail are test data under their own licences (see
[`NOTICE`](NOTICE)).
