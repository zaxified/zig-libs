# crowdsec

Connects a server to the CrowdSec installation beside it, in both directions: the addresses the daemon has a verdict on
are refused when they connect, and what the server saw goes back to the daemon. `abuseguard` judges by what one process
saw; CrowdSec adds what other machines and other people's machines saw. The two work side by side.

The module speaks to the daemon's local API (its "LAPI") over HTTP and to nobody else. It holds no list of its own and
comes with none.

- **Model after:** `crowdsecurity/go-cs-bouncer` (the stream bouncer) and the usage metrics of `cs-firewall-bouncer`.
- **Platform:** posix. **Role:** client of the daemon, hooks for servers. **Concurrency:** threadsafe; the tasks need an
  `Io` that runs tasks concurrently.
- **Deps:** `http` (the client to the daemon, and the hook of its server), `router` (`Guard`), `netaddr`, `clock`,
  `keyedhash` (the table of verdicts is filled by strangers' addresses).

Provenance: original work of the zig-libs authors (MIT). Written from CrowdSec's public API documentation and from the
answers of a live daemon (`tools/`); no source of CrowdSec was ported, so no `NOTICE` entry is required (root
[`NOTICE`](../../NOTICE) §0). Data: the two YAML files in `tools/` are fixtures of our own tooling for running a daemon, and the answers in
the tests are written by hand after what a daemon run as a black box said, with addresses for documentation; no address,
scenario or parser of CrowdSec's is in them.

## Parts

| Part | What | The daemon gives it |
|---|---|---|
| `Bouncer` | keeps the verdicts in memory, answers `refuses(ip)` and `find(ip)`, tells the daemon how much was refused | a key: `cscli bouncers add my-server` |
| `Guard` | a `router` middleware: 403 to a refused client behind a proxy | |
| `Signals` | sends finished judgements as alerts, which the daemon's profiles turn into bans | a login: `cscli machines add my-server --password …` |
| `Events` | a `std.Io.Writer` of log lines to the daemon's HTTP data source, for its scenarios to judge | a header: `tools/acquis-http.yaml` |
| `Decisions` | the set of verdicts alone: addresses and prefixes with an end | |

`Bouncer` alone is a complete use. `Events` is the better way back for anything that is in an access log: CrowdSec's own
scenarios judge it. `Signals` is for what no log shows.

## Refusing

```zig
const crowdsec = @import("crowdsec");

var client: http.Client = .init(io, gpa, .{});
defer client.deinit();

var bouncer: crowdsec.Bouncer = undefined; // stays where it is
try bouncer.init(gpa, io, &client, .{ .api_key = key }); // http://127.0.0.1:8080
defer bouncer.deinit();
_ = bouncer.pull() catch |err| std.log.warn("crowdsec: {t}", .{err}); // optional: know them before the first client
try bouncer.start(); // and then every 10 s

var server: http.Server = .init(io, gpa, .{
    .handler = handler,
    .on_connect = bouncer.onConnect(),
    .on_connect_ctx = &bouncer,
});
```

`http.Server` has one place for such a hook. With `abuseguard` in use, chain it:
`.next = .{ .on_connect = guard.onConnect(), .ctx = &guard }`. It is asked about those the bouncer admits.

Other servers ask in a line of their own:

```zig
// http3: Options.admission. Nothing needs to be proved for a refusal: a forged address costs its owner nothing here.
fn admit(ctx: ?*anyopaque, _: usize, c: *const http3.Admission.Client) http3.Admission.Verdict {
    const b: *crowdsec.Bouncer = @ptrCast(@alignCast(ctx.?));
    return if (b.refuses(.fromStd(c.address))) .refuse else .{ .accept = .{} };
}

// quicio: App.incoming
if (bouncer.refuses(.fromStd(in.remote))) return .ignore;

// ssh, mqtt, anything with an accept of its own: before the first octet is read
if (bouncer.refuses(.fromStd(stream.socket.address))) return stream.close(io);
```

An IPv4 client of a socket for both families (`::ffff:192.0.2.1`) is found as the IPv4 address it is.

**Behind a proxy** every connection is the proxy's, so the question belongs to the request:

```zig
fn clientOf(_: ?*anyopaque, req: *const http.Server.Request) ?netaddr.Ip {
    return ratelimit.clientIp(req, .loopback); // the proxies that are trusted
}
var guard: crowdsec.Guard = .{ .bouncer = &bouncer, .address = clientOf };
try r.use(guard.middleware()); // first
```

What to know:

- **`refuses` asks nobody and takes no memory.** It is a few looks into a hash table.
- **A connection that is open stays open** when its address gets a verdict. `Guard` refuses its next request; `onConnect`
  sees only new connections.
- **The daemon is down:** what is known stays in force, and each verdict ends when it was to end. Before the first answer
  everybody is let in; `.until_known = .refuse` keeps everybody out instead.
- **After any failure the whole list is asked for.** The daemon says each change once, and one that was lost with a
  broken answer would be lost for good.
- **All verdicts refuse**, also captchas and types the module does not know, as with CrowdSec's own components.
  `.refuse = .bans` is for a server that handles the others itself, by `find(ip).?.kind`.
- **Verdicts on countries and networks (AS) are passed over** and counted in `Pulled.passed`.
- **`max_decisions`** (500 000) bounds the memory: what comes above is left out, counted in `stats().left_out`, and said in
  `on_event`. Community lists have tens of thousands of entries.
- **The API key goes in clear over `http://`**, and so do the password of `Signals` and the header of `Events`. That is for
  a daemon on the same machine; for any other use `https://`.
- One key for each process: the daemon remembers for each key and address what it has told it, so two processes with
  the same key on one machine would each get half of the changes.

`stats()` has what was asked, refused and is known, and `age_ms`, the time since the last answer, which is the one
to watch. The daemon is told the same every 30 minutes (`cscli metrics show bouncers`).

## Telling: log lines

```zig
var events: crowdsec.Events = undefined;
try events.init(gpa, &client, .{
    .url = "http://127.0.0.1:8081/logs",
    .header = .{ .name = "X-Log-Key", .value = log_key },
});
defer events.deinit();
var log: accesslog.AsyncSink = undefined; // the queue: a request never waits for the daemon
try log.init(gpa, io, events.writer(), .{ .format = .combined });
defer log.deinit();
```

The daemon needs two small files from `tools/`: `acquis-http.yaml` opens the data source, and `00-zig-libs-message.yaml`
is a parser that takes the line out of its JSON wrapping, which no parser of CrowdSec's hub does. Keep its name: the
parsers of a stage run in the order of their file names, and this one has to be the first. With
`cscli collections install crowdsecurity/nginx` the lines are then read as nginx's are, HTTP/2 and HTTP/3 included.

Lines that were lost are in `log.dropped()` (the queue was full) and `events.stats().lost` (the daemon did not take
them).

## Telling: alerts

```zig
var signals: crowdsec.Signals = undefined;
try signals.init(gpa, io, &client, .{ .machine_id = "my-server", .password = password, .bouncer = &bouncer });
defer signals.deinit();
try signals.start();

_ = signals.report(.{
    .address = ip,
    .proof = .connected,
    .scenario = "my-server/slow-handshake",
    .message = "5 handshakes not finished in 60 s",
    .events = 5,
});
```

An alert is a judgement: the daemon's default profile makes a ban of 4 hours of each one. Count first (or let
`abuseguard` count, and report from its `on_event`), then report.

Three things are seen to by the module:

- **Only an address that was proved is reported.** `proof` has no default, and `.none` is refused. The source of a UDP
  packet can be anybody's: reported, it would have a stranger banned. For QUIC: `in.validated.proved()` in `quicio`,
  `client.proved` in `http3`. Behind a proxy it is `.trusted_proxy`, and the address is the client's, not the proxy's.
- **A refusal is no offence.** An address with a verdict is not reported (give `Options.bouncer`), or a ban would
  prolong itself for as long as the client tries.
- **`report` never waits.** It notes the offence in a table of a fixed size, and a task sends. The same offence of the same
  address is one alert a minute, with a count.

Loopback is never reported; add your own proxies and monitors to `Options.never`.

With `.remediation = false` the daemon notes the alert and does nothing; with `.ban_s` the ban is of that length.

The machine login can do more than the key of a bouncer, for one delete verdicts: keep it out of processes that only
refuse.

## Terms

CrowdSec's software is MIT. **The addresses it hands out are not.** Its EULA forbids handing on the data that come
from CrowdSec (the community list, subscribed lists), for money or not, and says for what they may be used; read it before
you build a service on them. This module keeps verdicts in memory for the answers of its own process and has no
function that writes them out. Do not write one.

What you report goes to your own daemon. Whether that passes alerts on to CrowdSec's central service is set there
(`cscli console status`), and addresses are personal data in many countries.
