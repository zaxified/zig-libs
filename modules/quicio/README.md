# quicio

QUIC over UDP sockets. [`quic`](../quic/README.md) has the protocol and knows no
sockets; `quicio.Group(App)` runs its `Endpoint` on one or more threads, each
with a socket of its own on the same port, and asks an `App`, a type of yours,
when something happens at a connection.

- **Status:** new module.
- **Model after:** quic-go's `Transport` and quinn's `Endpoint`, behaviour only.
- **Platform:** Linux.

What it does so that you do not have to: `SO_REUSEPORT` and steering by
connection ID, the hand-over of datagrams that arrive at the wrong thread, GSO,
GRO and ECN, a socket that is full, timers, wake-ups from other threads, and a
stop that tells every peer.

## Use

An `App` is one value for each worker, and all its functions are called on that
worker's thread only:

```zig
const App = struct {
    tls: tlsserver.Config,

    /// What it keeps for a connection. Made and freed by quicio, never moved.
    pub const Conn = struct { … };

    /// A new client: `.accept`, `.refuse`, `.retry` or `.ignore`.
    pub fn incoming(a: *App, in: *const quic.endpoint.Incoming) quicio.Decision {
        return .{ .accept = .{ .tls = &a.tls } };
    }
    /// The connection is there. `Conn` is undefined: fill it in. May return an error.
    pub fn open(a: *App, s: *Conn, c: *quic.Connection, l: *quicio.Link, arg: ?*anyopaque) void { … }
    /// Something has happened: take `c.event()` until null, read and write streams. What it returns is when
    /// it wants its next turn: `.{ .wait = null }` when something happens again, `.{ .wait = t }` at `t` at the latest.
    pub fn drive(a: *App, s: *Conn, c: *quic.Connection, now: quic.Instant) quicio.Turn { … }
    /// The last call.
    pub fn gone(a: *App, s: *Conn) void { … }
};

var apps: [4]App = …; // as many workers
var g: quicio.Group(App) = undefined; // stays where it is
try g.init(gpa, io, &apps, .{
    .address = .{ .ip6 = .unspecified(443) },
    .endpoint = .{ .connection = &config, .server = true, .max_connections = 10_000, .unix_at_zero = 0 },
});
defer g.deinit();
try g.start();
// …
g.stop(.{ .grace_ns = 5 * std.time.ns_per_s }); // any thread, or a signal handler
try g.wait(); // the error that ended the group, if one did
// Before `deinit` nobody may be inside a call of the group any more: see "The end".
```

[`example/main.zig`](example/main.zig) is a whole program: a server with two
workers and a client, datagrams that somebody forged, and a stop with a grace
(`zig build run-example-quicio`).

A **client** connects on a worker's thread, so from a task:

```zig
const Dial = struct {
    task: quicio.Group(App).Task = .{ .func = run },
    fn run(t: *quicio.Group(App).Task, w: *quicio.Group(App).Worker) void {
        const d: *Dial = @fieldParentPtr("task", t);
        w.connect(.{ .remote = server, .tls = &client_tls }, d) catch …; // `open` gets `d` as `arg`
    }
};
if (!g.post(0, &dial.task)) …; // the group has stopped, and the task was not taken
```

For any thread:

| | |
|---|---|
| `Link.wake()` | the connection gets a turn. No lock, no allocation; a system call only if the worker sleeps. Copy the `Link` in `open`; it may be used until `Group.deinit`, also when its connection is no more |
| `quicio.Link.wakeOpaque` | the same as a callback with a context |
| `Group.post(worker, task)` | runs a function on a worker's thread; false: not taken, and yours to free |
| `Group.setAddressCheck(check)`, `addressCheck()` | for clients that come from now on: from how many handshakes under way a Retry is sent, how much goes to an address before it is proved, and how many Retry packets a worker sends in a second (`quic.endpoint.AddressCheck`; all three are stored, one left out is its default) |
| `Group.stop`, `draining`, `now`, `stats`, `address` | |

A worker number that is not below `apps.len` is a mistake of the program and
panics, in every build mode; so does `run` or `turn` of a worker that has a
thread of `start`.

## In a loop of your own

If your threads have a loop already (a ring, an epoll instance, fibers), it can
drive the workers instead of `start`. `turn` never blocks, does a bounded share
of what there is (`Options.share_ns`: 1 ms of each kind of work, less if the
loop's other work cannot wait so long), and says what to wait for:

```zig
while (true) switch (try g.turn(worker)) {
    .again => others.run(), // more to do: let others have their turn, then again
    .wait => |w| _ = try std.posix.poll(&w.fds, …until w.until, on the clock of g.now()…),
    .left => break, // the group has stopped
};
```

- Wait for both descriptors by level; -1 means there is nothing to wait for. Both
  numbers stay the same, unless you `move`; the events of the first one change. Then call `turn`: it
  need not know what happened, and to call it too early does no harm.
- One thread may drive several workers, but a worker always has the same thread.
- After its first turn a worker is driven until `.left` or an error. The others
  leave together with it. If your loop cannot go on: `stop`, and then `turn`
  without waiting. If nobody is there any more: `deinit` ends the worker.
- Every worker needs a loop: the kernel spreads clients over all of them.

## A socket you made yourself

For socket activation, another network namespace, `SO_MARK` or
`SO_BINDTODEVICE`, or a port bound before you gave a privilege up:

```zig
try g.initSockets(gpa, io, &apps, &fds, .{ .endpoint = endpoint }); // `address` stays null
```

One socket for each worker; several workers on one port need several sockets
bound to it with `SO_REUSEPORT`, in the order of the workers. If you are given
only one socket (socket activation with one descriptor), pass it alone with
several Apps: the first worker then reads for all and gives each datagram to
the worker it belongs to, new clients spread over all of them; every worker
still sends by itself. Reading is one thread's work that way, so prefer a
socket for each worker where you can make them. Each is UDP, bound
and not connected. quicio sets on them what QUIC needs (local address and ECN of
each datagram, no fragments, GRO, GSO, buffers) and clears what would get in the
way; other options stay, the DSCP included, and a buffer you made larger is not
shrunk. You close them, after `deinit` and also after an error. With several
workers on one port `steering = .auto` attaches quicio's filter in place of one of
yours: **the sockets you give must then be the whole `SO_REUSEPORT` group**, in the
order you bound them; where another process shares the port, say `.off`.

**Over a restart.** A server that tells returning clients by the first use of
their address token (`quic.UsedTokens` in `Options.endpoint.used_tokens`) can
keep that table in a file, so that it outlives the process and the processes of
one host share it:

```zig
var tokens = try quicio.TokenFile.open(io, dir, "tokens", 100_000); // made if missing, mode 0600
defer tokens.close();
endpoint.used_tokens = &tokens.used; // with the same `keys.token` as before the restart
```

It holds until the machine reboots; keep it in a directory only the server
writes (`/run/<service>`).

## What is not QUIC on the same port

STUN, DTLS or RTP beside HTTP/3: give the App a hook, and turn `grease` off in
every `quic.connection.Config` (RFC 9443; `init` says `InvalidConfig` if not).

```zig
pub fn nonQuic(a: *App, w: *quicio.Group(App).Worker, d: *const quicio.NonQuic) void {
    // `d.data` is borrowed. Answer from the same port:
    w.sendNonQuic(d.remote, d.local, reply) catch {};
}
```

It gets datagrams whose first octet is 0x00 to 0x3f, or 0x80 to 0xbf unless the
four after it are zero (that is a Version Negotiation of QUIC's). TURN channel
data (0x40 to 0x4f) cannot be told from QUIC and is not handed over. With
several workers a datagram may come to any of them. **The source is not proved**:
do not send more to an address than it has sent, until your protocol has shown
that the address receives. `sendNonQuic` works from any call of the App and from
a `Task`, never waits, and says `WouldBlock` when the socket is full; nothing
tells when there is room, so try again later by a timer or a task. A server that
greased before should turn `grease` off seven days before it adds the hook: until
then a client with a token may clear the fixed bit in its first packets (RFC 9287
section 3.1).

## When the client's network changes

```zig
// On the worker's thread: in a `Task` or a call of the App, as `connect`.
const done = try w.move(.{ .address = null }); // or a local address, or `.{ .socket = fd }`
```

Each client connection of the worker moves to the new socket, with what it has under way. `done.stayed` of them could
not (handshake not confirmed, migration forbidden by the server, no spare connection ID, a server's connection); they
stay where they are, and an App with `stayed(a, conn, c, why)` is told. Nothing moves by itself: the program has to
know that its address changed. A new way that does not answer is given up and the connection goes back
(`Notice.migrated` with `proved` false), while connections made meanwhile are on the new socket until you move again.
The old socket is read until no connection needs it, then closed (one of yours is only let go). A move while two
sockets are open drops one of them: the current one if nothing was proved on it, else the older one, whose
connections that cannot leave are closed. That is also the end of a connection that a client of yours opened at the socket
that goes: it knows no other address. With `Options.kept_sockets = n` such a socket is not dropped while a connection
is there that cannot leave it: up to `n` of them (8 at the most) stay open beside the two, each until its last connection has
gone, so a long answer of a server that forbids migration survives every later move. A group with several workers on one port refuses (`SharedPort`), and a socket on every
address may not have the port of another one here (`InvalidSocket`).

After the first move `Wait.fds[0]` is another descriptor (an `epoll` instance that holds the sockets): a loop of your
own takes it from each turn's answer.

## Signatures on other threads

A worker drives all of its connections on one thread. A server's handshake signs once with the certificate's key
(the CertificateVerify), and while an RSA key signs, every other connection of that worker waits. With signers the
worker hands that signature to another thread and goes on:

```zig
var tls: tlsserver.Config = .{ .certificate = .{ .fixed = &certified_key }, … };
tls.sign_elsewhere = .{ .rsa = true };          // which kinds of key; the others sign in the handshake
try group.init(gpa, io, &apps, .{
    .address = address,
    .endpoint = endpoint,
    .signers = .{ .threads = 2, .waiting = 1024 },
});
```

Nothing else changes for the App: it is not told, and the handshake goes on when the signature is back. What to know:

- **The key lives until `Group.deinit`.** A signer reads it where the `CertifiedKey` keeps it, without a copy, and
  may do so after the connection has gone. A configuration that an App makes for one client and frees with it
  must not name `sign_elsewhere`.
- **`waiting` is for each worker**: so many of its signatures may be out. The handshake that would be one more is
  refused (CONNECTION_REFUSED), not signed on the worker. `Stats.signatures_refused` counts them: when it grows,
  handshakes come faster than the threads sign.
- **A signature that comes back for a connection that has ended is dropped** (`Stats.signatures_late`), and one for
  a key that refused ends that handshake alone (`Stats.signatures_failed`). `Stats.signatures_out` is how many are
  out now.
- Without `threads` (the default) nothing is taken: `Notice.signature_needed` goes to `App.notice`, as for a key
  that is not in the configuration at all (an HSM), which stays the App's to answer with or without signers.

**A client's side** has no signature that costs, but the check of every server's chain. The same threads take it
for a connection whose TLS options say so, and nothing else changes for the App:

```zig
var tls: tlsclient.quic.Options = .{ .host = …, .ca = .{ .bundle = … }, … };
tls.chain_elsewhere = true;
try group.init(gpa, io, &apps, .{ .address = address, .endpoint = endpoint, .signers = .{ .threads = 2 } });
```

- **The trust lives until `Group.deinit`**: the bundle and the `anchors` of those options are read by a signer, also
  after the connection has gone.
- **Nothing is refused**: without threads, with `waiting` jobs of the worker out, or without memory for the job, the
  worker checks the chain itself, as without the option (`Stats.chains_here`; `Stats.chains` are those a signer
  judged, `Stats.chains_late` the verdicts whose connection had ended).

SPEC.md, "Signatures on other threads", has the order of the end and what is measured.

## The end

`stop`, `post` and `Link.wake` still touch the group after what they do can be
seen: a worker they rang may be gone before they return. So `deinit` comes when
every such call has **returned**, not only when `wait` has. With a signal
handler, in this order:

```zig
var act: std.posix.Sigaction = .{ .handler = .{ .handler = onTerm }, … }; // calls `g.stop`
var before: std.posix.Sigaction = undefined;
std.posix.sigaction(.TERM, &act, &before);
const ended = g.wait();
std.posix.sigaction(.TERM, &before, null); // 1. no handler runs from here on, …
// 2. … threads of yours that wake connections or post tasks are joined, …
g.deinit(); // 3. … and only then
```

A handler runs on whatever thread the kernel picks. If your program has threads
beside the one that calls `sigaction`, block the signal in them, or have the
handler only write to a pipe or an eventfd that one thread waits for, and let
that thread call `stop`: then there is only that thread to wait for.

## Things to know

- **`drive` never blocks.** All connections of its worker wait as long as it
  does: nothing is received, acknowledged or sent again for any of them, and
  what arrives fills the socket's buffer and then is dropped. The other workers
  go on; they drop what they would hand to it once its ring is full. A call of
  50 ms makes round trips of its neighbours up to 50 ms longer; one longer than
  a peer's idle timeout ends connections. Work that takes long belongs on
  another thread, which calls `wake` when it is done.
- **Timeouts of yours** are the time in `.{ .wait = t }`, on the clock of `now` in
  `drive` (nanoseconds; `Group.now` for other threads). Each turn says it anew:
  the last answer holds, and null takes the time away. A turn may come earlier
  for another reason, so compare with `now`, do what is due, and only then say
  the next time: one that is over gives a turn at once, as `.again` does. While
  the socket is full a turn, and so the time, waits until there is room.
- **`.done` gives the place of a connection back**, at once after `closed`. An App
  that says `.wait` instead has it until the connection is finished, which is
  some round trips later, and one turn more; then comes `gone` all the same.
- **What `connect` is given stays yours**, and has to be there: what `tls`
  points to (host, ALPN names, certificates, `connection_info`) until the
  handshake is done, `tls.session_cache` and `config` until the connection is
  gone. A session cache used at several workers needs its `lock`.
- **An IPv4 peer at a dual-stack socket** (`ip6_only = false`) has the address
  `::ffff:a.b.c.d` for the App, in `Incoming.remote` and in the connection's
  `path.remote`, also when `connect` was given the IPv4 address. A peer whose
  family the socket never reaches is `error.AddressFamilyUnsupported`.
- **One group for a port.** The kernel lets several programs of one user share
  it, with one filter for all of their sockets, that of the last one: packets of
  the one then go to the other. `init` refuses a port that is taken
  (`AddressInUse`), and one the kernel chooses is nobody else's. A program that comes later and shares without asking, it
  cannot prevent.
- **Tickets need the same keys at all workers.** A client that comes back may
  come to any of them; with keys of its own for each worker, resumption works
  in one of N cases, and nothing says so. Share one `tlsresume` key ring and let
  one thread rotate it.
- **0-RTT needs one replay register for all workers**, with a lock. With one for
  each, a recorded first flight is accepted once by every worker.
- **`tlsserver.Config.random` is not for several threads**: each App has its own.
- **An App that connects from a group with a shared port** (a server that is
  also a client, say): what a server answers during the handshake is steered by
  addresses and mostly comes to the wrong worker. It is handed over, at most
  2,000 such datagrams a second. A program that connects a lot has a group of
  its own for that with `shared_port = false`, a port for each worker. Such a
  group sets `icmp = true`: a connection to an address where nobody is
  (a closed port, no route) then ends at once with `Closed.peer_unreachable`
  and the next address can be tried, where it waited for its handshake
  timeout.
- **Clients behind an address that changes** arrive at another worker until they
  use a connection ID that is steered; the hand-over carries them.
- **`recv_buffer`** asks for 4 MiB, and the kernel gives what
  `net.core.rmem_max` allows, on many systems 208 KiB: about a hundred
  datagrams. Look at `Stats.kernel_drops`.
- **Clients that forge addresses.** `Stats.unproved_octets_sent` to
  `unproved_octets_received` is what the server is worth to them: at most 3 to 1
  as it is, at most 1 to 1 with `unproved_factor = 1`. Below 3 both figures
  have the headers of IP and UDP in them, as the limit has.
- **`stop` takes as long as `grace_ns + close_ns`** at the most (less when no
  peer is there any more, SPEC "Start and stop"), and what `gone` takes: an
  App that waits in `gone` holds the thread, and nothing here can end it.
- **A grace waits for connections whose handshake is done** and that have not
  ended, not for those in the middle of it: they get the close with the others
  when the last of the first kind has gone, or when the grace is over.
- **A fatal error of one worker stops the group.** Its socket would go on
  getting its share of all new clients, and nobody would answer them. `wait`
  returns the error.

A framework with an event loop of its own drives the workers with `Group.turn`
(above), or takes `quic.Endpoint` alone and brings the sockets itself.

Provenance: written from `socket(7)`, `udp(7)`, `ip(7)`, `ipv6(7)` and the
kernel's documentation of socket filters; the protocol is `quic`'s. quic-go
(MIT) and quinn (MIT or Apache-2.0) are design references, for behaviour only;
no third-party source ported. The only data files, `tools/hqgo/go.mod` and
`go.sum`, are generated data: the Go tool wrote them for our own `main.go`.
