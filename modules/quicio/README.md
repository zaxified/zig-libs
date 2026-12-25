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
    /// Something has happened: take `c.event()` until null, read and write streams.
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
| `Group.post(worker, task)` | runs a function on a worker's thread; false: not taken, and yours to free |
| `Group.stop`, `draining`, `now`, `stats`, `address` | |

## Things to know

- **`drive` never blocks.** All connections of its worker wait as long as it
  does: nothing is received, acknowledged or sent again for any of them, and
  what arrives fills the socket's buffer and then is dropped. The other workers
  go on; they drop what they would hand to it once its ring is full. A call of
  50 ms makes round trips of its neighbours up to 50 ms longer; one longer than
  a peer's idle timeout ends connections. Work that takes long belongs on
  another thread, which calls `wake` when it is done.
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
  its own for that with `shared_port = false`, a port for each worker.
- **Clients behind an address that changes** arrive at another worker until they
  use a connection ID that is steered; the hand-over carries them.
- **`recv_buffer`** asks for 4 MiB, and the kernel gives what
  `net.core.rmem_max` allows, on many systems 208 KiB: about a hundred
  datagrams. Look at `Stats.kernel_drops`.
- **`stop` takes as long as `grace_ns + close_ns`**, and what `gone` takes: an
  App that waits in `gone` holds the thread, and nothing here can end it.
- **A fatal error of one worker stops the group.** Its socket would go on
  getting its share of all new clients, and nobody would answer them. `wait`
  returns the error.

A framework with an event loop of its own takes `quic.Endpoint` alone.
