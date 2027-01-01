# netconf

A **NETCONF client** (RFC 6241) over SSH (the sibling `ssh` module) or TLS, with Call
Home, in pure Zig — the full
RFC 6242 framing (both dialects), the `<hello>` capability exchange, every standard
protocol operation, and typed `<rpc-reply>` / `<rpc-error>` parsing.

- **RFC 6242 framing, both dialects, as one pure state machine** — the legacy
  end-of-message mechanism (`]]>]]>`, §4.3) used for the hello exchange and for
  `:base:1.0` sessions, and the chunked mechanism (`\n#<len>\n…\n##\n`, §4.2) that becomes
  mandatory when both peers advertise `urn:ietf:params:netconf:base:1.1`. The switch is an
  explicit guarded transition at a message boundary, decided by capability intersection
  and nowhere else.
- **`<hello>` capability exchange** (§8.1) — `<session-id>` rules enforced in both
  directions, standard capabilities resolved (`:candidate`, `:confirmed-commit`,
  `:validate`, `:startup`, `:writable-running`, `:rollback-on-error`, `:url`, `:xpath`,
  `:notification`, `:interleave`), YANG module capabilities kept verbatim, and RFC 6241
  §8.1's "compare only the part before the `?parameters`" rule.
- **Every standard operation** — `get`, `get-config`, `edit-config` (with
  `default-operation` / `test-option` / `error-option` and the `operation=` attribute),
  `copy-config`, `delete-config`, `lock`/`unlock`, `commit` (incl. confirmed commit with
  `confirm-timeout`/`persist`), `cancel-commit` (optional `persist-id`), the RFC 6243
  `with-defaults` parameter on `get`/`get-config`/`copy-config`, `discard-changes`, `validate`, `close-session`,
  `kill-session`, RFC 5277 `create-subscription`, and RFC 6022 `get-schema` plus a
  parsed `/netconf-state/schemas` list (`Client.getSchema` / `Client.listSchemas`) — and a `raw` escape hatch that puts
  caller-supplied operation XML inside the correlated `<rpc>` envelope.
- **Typed replies** — `<ok>`, `<data>`, or one-or-more `<rpc-error>` with every field
  (`error-type`, `error-tag`, `error-severity`, `error-app-tag`, `error-path`,
  `error-message` + `xml:lang`, `error-info` as verbatim XML). An error is a typed Zig
  error **and** retained structured detail; a reply is never silently dropped.
- **Correlation** — `message-id` is allocated monotonically and every reply is checked
  against the outstanding request. A missing or mismatched id is `error.MessageIdMismatch`.
  Interleaved RFC 5277 notifications are queued, not mistaken for a reply.

- **NETCONF over TLS** (RFC 7589) — `TlsTransport(Tls)` over a TLS client session;
  the sibling `tlsclient.Client` fits, and no TLS library is a dependency of this module.
- **Call Home** (RFC 8071) — a listener for devices that connect to us (ports 4334 SSH,
  4335 TLS) with a cap on unfinished connections and a deadline per handshake, and the
  only proof of who calls: a pinned host key, a pinned certificate or a name under a CA.
  No trust on first use.

XML is parsed with the sibling `xml` module (C14N-grade, DOCTYPE rejected by default, so
XXE and billion-laughs are shut off) — this module contains no second XML parser.

Consumers: network-device automation and fleet simulation (the same place `tc`,
`netlink` and `ssh` are used), config push/pull against real routers and switches, and
anywhere you would otherwise shell out to `ncclient`.

## Import

```zig
const netconf = @import("netconf");
```

## Usage

Over SSH (RFC 6242 §2 — subsystem `netconf`):

```zig
// 1. A normal SSH session from the sibling module, up to the subsystem request.
var t = try ssh.transport.connect(&reader, &writer, gpa, verifyHostKey);
try t.requestService("ssh-userauth", &scratch);
try ssh.userauth.authenticatePassword(&t, gpa, user, password, .{});

var session = try ssh.openSession(&t, gpa, .{});
defer session.deinit();
try session.subsystem("netconf");

// 2. NETCONF on top of it.
var adapter: netconf.SshTransport = .init(&session);
var c = try netconf.Client.init(gpa, adapter.transport(), .{});
defer c.deinit();

try c.hello();                       // capability exchange + dialect switch
std.debug.print("session {?d}, {s} framing\n", .{ c.sessionId(), @tagName(c.dialect()) });

// 3. Read the running configuration under a subtree filter.
var r = try c.getConfig(.running, .{ .subtree =
    \\<top xmlns="http://example.com/schema/1.2/config">
    \\  <users/>
    \\</top>
});
defer r.deinit();
const data = try r.expectData();     // error.RpcError keeps the detail in `r.errors`

// 4. Change something on <candidate> and commit it.
var e = try c.editConfig(.{
    .target = .candidate,
    .default_operation = .merge,
    .error_option = .rollback_on_error,
    .payload = .{ .config =
        \\<top xmlns="http://example.com/schema/1.2/config">
        \\  <interface><name>eth0</name><mtu>1500</mtu></interface>
        \\</top>
    },
});
defer e.deinit();
try e.expectOk();

var k = try c.commit(.{ .confirmed = true, .confirm_timeout = 120 });
defer k.deinit();
try k.expectOk();

try c.closeSession();
```

Deleting a node uses the RFC 6241 §7.2 `operation` attribute; the `nc` prefix is bound on
`<config>` for you:

```zig
const body = try std.fmt.allocPrint(gpa,
    "<top xmlns=\"urn:example\"><interface{s}><name>eth0</name></interface></top>",
    .{netconf.Operation.delete.attribute()});
```

The framer alone, with no session and no I/O:

```zig
var f: netconf.Framer = .init(gpa, .end_of_message, .{});
defer f.deinit();
try f.feed(bytes_from_anywhere);          // one byte or one megabyte, same result
while (try f.next()) |msg| { ... }        // valid until the next call
try f.setDialect(.chunked);               // only legal at a message boundary
```

### Read timeouts

`ssh.Session.pumpOnce` blocks, and this module deliberately does **not** wrap it in a
thread or a timer. Exactly one call here blocks — `Client.pumpOnce`, which performs one
`Transport.read` — and everything below it is the pure `Framer`. To bound a wait,
implement `Transport.read` with the deadline you want:

```zig
fn readFn(ctx: *anyopaque, buf: []u8) netconf.TransportError!usize {
    const self: *MyTransport = @ptrCast(@alignCast(ctx));
    // poll()/std.Io on the SSH socket fd first...
    if (!try self.waitReadable(self.deadline_ns)) return 0;  // 0 = nothing this round
    return self.inner.read(buf);
}
```

This recipe is for a transport of your own over SSH. Over TLS it does not apply: see [NETCONF over TLS](#netconf-over-tls).

`read` returning **0 means "no data this round"**, not end of stream (that is
`error.EndOfStream`), so a timed-out read leaves any half-received message intact and the
caller decides whether to wait again or give up. `SshTransport` is the un-timed
reference implementation of the same seam.

⚠ If `Transport.read` returns 0 without actually waiting — the shape a buggy or hostile
implementation of the recipe above can produce — `Client.receive`'s loop would call it again
immediately, forever (measured at 116,275,395 reads/second, 100% of a CPU core, with no timeout
of its own to blame). `Options.max_idle_reads` (default 300000) bounds consecutive zero-byte
reads with `error.IdleTimeout`; a correctly-implemented `Transport.read`, which returns 0 only
after an actual bounded wait, would need thousands of real wait cycles to ever reach it.

### Capability checking

RFC 6241/5277 gate several operations behind a capability the peer must advertise in its
`<hello>`: `:candidate` (§8.3) for anything naming `.candidate` as a source/target,
`:startup` (§8.7) for `.startup`, `:url` (§8.8) for a `Datastore.url`/`EditPayload.url`,
`:confirmed-commit` (§8.4; version 1.0 or 1.1) for `commit(.{.confirmed = true})`, `:validate` (§8.6; version
1.0 or 1.1) for `validate`, `:confirmed-commit:1.1` for `cancelCommit` and for a commit carrying `persist` or
`persist_id` (RFC 6241 §8.4.1 introduces them in 1.1), RFC 6243's `:with-defaults` for any
`with_defaults` parameter, and RFC 5277 §3.1's `:notification` for `createSubscription`. By default (
`Options.check_capabilities = true`) `Client.send` checks the peer's parsed `<hello>`
(`Client.serverCapabilities()`) against this list before writing anything to the wire, and
fails locally with `error.CapabilityNotAdvertised` rather than round-tripping to find out
from an `<rpc-error>`. Some NETCONF servers implement an operation without advertising the
capability that announces it; for those, construct the `Client` with
`.check_capabilities = false` to fall back to "try it, let the peer decide".

## API

### Client

| Call | Meaning |
|---|---|
| `Client.init(gpa, transport, Options)` / `.deinit()` | one session; `Options` carries framing `limits` and the capabilities we advertise |
| `.hello()` | RFC 6241 §8.1 exchange, RFC 6242 §4.1 dialect switch |
| `.sessionId()` / `.serverCapabilities()` / `.dialect()` / `.state` | what the exchange produced |
| `.pumpOnce() !usize` | **the one blocking call** — one `Transport.read`, fed to the framer |
| `.receive() ![]const u8` | next complete message (loops `pumpOnce`) |
| `.send(Rpc) !u64` / `.receiveReply(id) !Reply` | pipelining seam; returns/consumes the `message-id`; replies for other ids are buffered |
| `.receiveAnyReply() !Completed` / `.outstandingCount()` | the reply dispatcher: the next reply of any outstanding request, in arrival order, with its `message-id` |
| `.call(Rpc) !Reply` | send + correlated receive |
| `.callOk(Rpc, ?*?Reply) !void` | `call` + `expectOk`, handing the failed reply back |
| `.get` `.getConfig` `.editConfig` `.copyConfig` `.deleteConfig` `.lock` `.unlock` `.commit` `.cancelCommit` `.discardChanges` `.validate` `.killSession` `.createSubscription` `.raw` | one wrapper per RFC 6241 §7/§8 operation |
| `.getSchema(GetSchema) ![]u8` | RFC 6022 §3.1 `<get-schema>`; the schema text (caller frees), `error.RpcError` if unknown/ambiguous |
| `.listSchemas() !SchemaList` | RFC 6022 §2.1.3 `<get>` of `/netconf-state/schemas` parsed into `{identifier, version, format, namespace, locations}` (`.deinit()`); bounded by `reply.max_schemas` / `max_locations` (`error.TooManyEntries`) |
| `.closeSession()` | §7.8 graceful close |
| `.nextNotification()` / `.awaitNotification()` | RFC 5277 events (queued while waiting for replies) |

### Types

- `Transport` — `{ ctx, vtable{ read, write } }`; `SshTransport.init(&ssh_session)` is the
  ready-made one. `TransportError` = `ReadFailed` / `WriteFailed` / `EndOfStream` /
  `Canceled` — the last is part of the vtable contract for a transport that owns a socket
  and can recover a `std.Io` cancellation from it; `SshTransport` owns none and never
  produces it.
- `Framer` — `init(gpa, dialect, Limits)`, `feed`, `next`, `setDialect`, `atBoundary`;
  `framing.writeMessage` / `writeChunked` / `frameAlloc` on the encode side. `Limits`
  bounds message size, chunk size and un-terminated pending input.
- `Rpc` — the request union; `Datastore` (`.running`/`.candidate`/`.startup`/`.url`),
  `ConfigSource` (adds `.config`), `Filter` (`.none`/`.subtree`/`.xpath`), `EditConfig`,
  `CopyConfig`, `Commit`, `CreateSubscription`, `Operation`, `DefaultOperation`,
  `TestOption`, `ErrorOption`. XML payloads (filters, `<config>` bodies) are passed
  **verbatim**; scalar values are XML-escaped.
- `Reply` — `.message_id`, `.ok`, `.data` (+ `.data_element` for namespace-correct
  walking), `.body`, `.errors`; `expectOk()`, `expectData()`, `expectMessageId()`,
  `firstError()`. `RpcError` carries `tag`/`tag_text`, `error_type`, `severity`,
  `app_tag`, `path`, `message`, `message_lang`, `info` (verbatim XML) and
  `info_session_id`.
- `Capabilities` — `has()` (RFC 6241 §8.1 `?parameters`-insensitive), `hasExact()`,
  `.list` (verbatim, YANG module capabilities included) and the resolved standard flags.
- `Notification` — `.event_time`, `.event` (verbatim XML).

Errors: `SessionError` unions the transport, framer, hello, reply-parse and
correlation errors, so one `catch` covers a call. The interesting ones are
`error.RpcError` (peer said no — detail retained), `error.MessageIdMismatch`,
`error.NoCommonBaseVersion`, `error.MalformedChunkHeader` / `InvalidChunkSize` /
`ChunkTooLarge` / `EmptyChunkedMessage` / `ExpectedChunkHeader` (hostile framing) and
`error.DelimiterInPayload` (refusing to send a payload that would forge `]]>]]>`).

## NETCONF over TLS

The TLS handshake is the caller's; RFC 7589 wants mutual certificates and the server's
name checked, so with `tlsclient`:

```zig
var keys: tlsclient.ClientKeyPair = undefined;
try keys.fromPem(gpa, client_pem, client_key, null);
var tls: tlsclient.Client = undefined;
// `bundle` holds the CA certificates, `bundle_lock` is a `std.Io.RwLock`.
// `net_reader`, `net_writer`: the socket's `std.Io.net.Stream.Reader` and `Writer`.
try tlsclient.Client.initInto(&tls, &net_reader.interface, &net_writer.interface, .{
    .host = .{ .explicit = "device1.example" },   // SAN check, RFC 9525
    .ca = .{ .bundle = .{ .gpa = gpa, .io = io, .lock = &bundle_lock, .bundle = &bundle } },
    .client_auth = keys.clientAuth(),             // RFC 7589 mutual authentication
    .read_buffer = &tls_in, .write_buffer = &tls_out,
    .entropy = &entropy, .realtime_now = std.Io.Clock.real.now(io),
});
var adapter: netconf.TlsTransport(tlsclient.Client) = .init(&tls, &net_writer.interface);
adapter.net_reader = &net_reader; // so that a cancel arrives as error.Canceled
adapter.net_writer = &net_writer;
var c = try netconf.Client.init(gpa, adapter.transport(), .{});
defer c.deinit();
// Bound every exchange: a peer that stalls would hold it for ever.
try deadline.run(io, deadline.fromMillis(io, 30_000), netconf.Client.hello, .{&c});
var reply = try deadline.run(io, deadline.fromMillis(io, 30_000), netconf.Client.call, .{ &c, netconf.Rpc{ .lock = .running } });
defer reply.deinit();
try reply.expectOk();
// ...
try c.closeSession();
try adapter.close(); // close_notify; the socket stays yours
```

Port 6513 (`callhome.netconf_tls_port`). A connection that ends without close_notify is
`error.ReadFailed`, not an end of stream.

A TLS read never returns "nothing this round", so `Options.max_idle_reads` and the recipe under *Read timeouts* cannot
bound a wait: a peer that stalls after the handshake holds `hello` or a reply for ever. Run them under `deadline.run`
with `net_reader` and `net_writer` set, as above (`error.Timeout`; the session is then unusable, close the socket), or
shut the socket down from another task. A call-home `Incoming.run` bounds the handshake only.

## Call Home

The device opens the TCP connection; we are still the SSH or TLS client.

```zig
const devices = [_]netconf.callhome.Device{
    .{ .id = "core1", .proof = .{ .name = "core1.example" } },     // TLS, under the CA
    .{ .id = "edge7", .proof = .{ .certificate = sha256_of_der } }, // TLS, pinned
    .{ .id = "edge9", .proof = .{ .host_key = sha256_of_blob } },   // SSH
};
var listener = try netconf.callhome.Listener.init(io, address, .{}); // port 4334 or 4335
defer listener.deinit(io);
var incoming = try listener.accept(io);
defer incoming.close(io);

// TLS: a function of yours that makes the stream's reader and writer and calls
const device = try netconf.callhome.connectTls(
    tlsclient.Client, &tls, &net_reader.interface, &net_writer.interface, options, &devices);
// SSH:
var pin: netconf.callhome.HostKeyPin = try .init(&devices);
var t = try ssh.transport.connect(&net_reader.interface, &net_writer.interface, gpa, .{ .verifier = pin.verifier() });
```

Run either through `incoming.run(io, timeout_ms, handshake, args)`, which bounds the whole
handshake, and call `incoming.established()` after it. `accept` never waits for a peer to
speak, so run each handshake on a task of its own; beyond `max_pending` unfinished ones a
connection is closed and counted (`listener.refused()`).

One address has a share of the unfinished connections: an IPv4 address, or the first 64 bits
of an IPv6 address, at any port. By default it is a quarter of `max_pending` and at least 1
(4 of 16), so connections from one address that say nothing leave the other places to the
devices. The address's next connection is closed and counted in
`listener.refusedForAddress()`. Devices that call from behind one address (a site behind one
NAT) share it: set `max_pending_per_address` for them, or 0 to count no addresses. Several
addresses that say nothing can still hold every place until their deadlines;
`incoming.peer()` is there before the handshake for a block list of your own.

`connectTls` sets `host`, `verify_connection`, the session cache, ECH and
`allow_truncation_attacks` itself and demands a client certificate. An unknown device is
`error.TlsConnectionRejected`, before our certificate or any `<hello>` is sent. With
`ca = .bundle` every certificate, a pinned one too, must chain to it.

"Demands a client certificate" means the option has to be set. A server that sends no CertificateRequest (or a
`client_auth_select` that picks none) still gives a working session without the mutual authentication of RFC 7589:
enforcing it is the server's part.

A `HostKeyPin` keeps the answer in `matched`, so use **one pin for each connection**; handshakes that run at the same
time must not share one. A fingerprint does not say what type of key it is of. A device with several host keys shows the
one that `Transport.algorithms.host_keys` names first (P-384 before Ed25519): list it once for each key, under the same
`id`, or set that list to the types you pinned.

## Interop

| Peer | What ran | How |
|---|---|---|
| netopeer2 2.1.49 (libnetconf2) | NETCONF over TLS with a client certificate in both framings; TLS call home; SSH call home with a pinned `ecdsa-sha2-nistp256` host key; SSH with a password | `tools/netopeer2_interop.py` |
| OpenSSL 3.5.5 `s_server` | the TLS half: TLS 1.3, TLS 1.2 call home, an unlisted device | `tools/openssl_interop.py` |
| Python `netconf` 2.1.0 | NETCONF over SSH in both framings | the `NETCONF_TEST_*` variables below |

Against netopeer2: `get` with a subtree filter, `lock` / `unlock`, `edit-config` and `get-config`, a refused value
decoded from its `<rpc-error>`, `lock-denied` naming the holder's session, `create-subscription` and the
`netconf-config-change` notification, `close-session`. One thing to know: netopeer2 answers a second `lock` by the
session that already holds it with `operation-failed`, not `lock-denied`.

## Verify

```sh
zig build test-netconf                 # unit/golden/fuzz; the live tests are counted skips without a server
zig build test-netconf --release=fast  # same, optimized

# With a real NETCONF server reachable over SSH:
NETCONF_TEST_SERVER=127.0.0.1:8300 \
NETCONF_TEST_USER=admin NETCONF_TEST_PASSWORD=admin \
  zig build test-netconf               # + live hello → get-config → get → rpc-error → close-session,
                                       #   run twice: chunked (:base:1.1) and end-of-message (:base:1.0)
```

NETCONF over TLS and Call Home against OpenSSL's TLS stack (needs `openssl`, from the
repository root): `python3 -I modules/netconf/tools/openssl_interop.py`.

Against netopeer2 (needs `podman`, the image `docker.io/sysrepo/sysrepo-netopeer2` and `openssl`; prints `SKIP`
without them): `python3 -I modules/netconf/tools/netopeer2_interop.py`. It makes its keys at run time, publishes on
127.0.0.1 only and removes its container.

Note that OpenSSH alone does **not** provide a `netconf` subsystem — a NETCONF server
(netopeer2, sysrepo, yuma123 `netconfd`, or a Python `netconf`/paramiko server) has to be
running behind it. SPEC.md records exactly which server the live run was verified against
and which goldens come from which RFC section.

## Not provided

No server side (so no `cert-to-name`, RFC 7407), no YANG model or XPath evaluation, no typed builders for `:partial-lock` or NMDA (reachable through `Rpc.raw`): SPEC *What is
deliberately not done* gives the reasons.

Provenance: clean-room from RFC 6241 / RFC 6242 / RFC 5277 / RFC 7589 / RFC 8071. No third-party source was
ported or studied, so there is no `/NOTICE` entry — the RFC citations live in SPEC.md. The test
certificates and keys in `src/testdata/` were generated by us with OpenSSL; nobody else uses them.
