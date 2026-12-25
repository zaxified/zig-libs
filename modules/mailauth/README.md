# mailauth

**What a receiver of mail asks next to DKIM:** SPF (RFC 7208). With the [`dkim`](../dkim/README.md) module this is
the start of the check of an incoming message.

- **Model after:** `mail-auth`; `go-msgauth`; `blitiri.com.ar/go/spf`.
  **Platform:** any. **Role:** both. **Concurrency:** reentrant. **Deps:** `dkim`, `netaddr`.
- **No I/O inside:** one `Lookup` from the caller answers every DNS question, those of `dkim`
  too; the time is a parameter.
- **Status: in development** (a new module).

## At the border

```zig
const mailauth = @import("mailauth");

const lookup: mailauth.Lookup = .{ .context = &dns_context, .lookupFn = dnsLookup };

var spf = try mailauth.spf.check(gpa, lookup, .{ .ip = client_ip, .helo = helo, .mail_from = mail_from }, now, .{});
defer spf.deinit();
```

With a DNS in memory: [`example/main.zig`](example/main.zig)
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
One check may ask up to `spf.max_queries` (123) questions, one after
another; bound the time of the whole in your lookup (RFC 7208 §4.6.4 suggests 20 seconds at
least) and answer `.temporary_failure` once it is used up. A cache belongs there too.

## SPF

`spf.check` gives a `status` (`none`, `neutral`, `pass`, `fail`, `softfail`, `temperror`,
`permerror`), a `reason` with one name for each limit, the `term` that decided and where it
stands, and for a `fail` the `explanation` the domain publishes.

- With an empty `mail_from` (a bounce) the HELO name is checked. To check HELO on its own as
  well, call `check` a second time.
- An `explanation` is a stranger's text (printable ASCII, at most 512 bytes): say so when you put
  it into an SMTP reply. RFC 7372 has the codes: `550 5.7.23` for a `fail`.
- `%{r}` in it is `Options.receiver`.

## Names

All names are compared as ASCII, without regard to case. **There is no IDNA conversion inside:**
give U-labels as A-labels (`xn--…`).

Provenance: from RFC 7208. `mail-auth`, `go-msgauth` and
`blitiri.com.ar/go/spf` were studied, nothing was copied. The SPF test suite of the OpenSPF
project is test data under its own licence (see [`NOTICE`](NOTICE)).
