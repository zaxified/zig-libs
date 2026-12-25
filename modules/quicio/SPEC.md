# `quicio` — specification

## Maturity

**Grade:** *(written by `zig build gen-catalog` — never by hand)*

**Scope:** core — quic-go v0.60.0 `Transport` (surveyed 2026-12-25)

**Audit:** review none · mutation none · src ?

**Hardening:** fuzz n/a — it parses nothing: what arrives goes to `quic` as it came · ct n/a — keys are drawn here and used in `quic`

**Performance:** not measured

**Known defects:** none recorded

**Downstream consumer:** no

## What this module is, and what it is not

What stands between `quic.Endpoint`, which knows no sockets, and a program: sockets, threads, sleep and wake, start and
stop. It parses nothing and keeps no protocol state. `quic` does not depend on it: a framework with an event loop or a
ring of its own takes `quic.Endpoint` alone.

**Threads of its own, not tasks of `std.Io`.** A worker waits for its socket to have something, for its socket to have
room, for a wake and for a time, all at once. `std.Io` has no such wait: it would take three tasks and a lock around the
endpoint, and a switch between them for every datagram. So a worker blocks in one `ppoll(2)`. `Io` is used for the clock,
for randomness and to close sockets, and `Group.run` lets the caller bring the threads.

## Who owns what

| | belongs to | others may |
|---|---|---|
| socket, endpoint, connections, `App`, `Conn`, buffers | one worker's thread | nothing |
| `Signal`: one word and an eventfd | the group | `ring` |
| `Marks`: a cell for each place of a connection, and a stack of the marked | the group | `mark`, by `Link.wake` |
| `Tasks`: a list with a last, closed state | the group | `push`, by `Group.post` |
| `Handover`: a ring of filled slabs, a stack of free ones | the group | `push` (the other workers) |
| `stop_at`, two counts of workers, the first error | the group | read and set by atomics |
| `Stats` | the worker writes | read, each number for itself |

Marks lie in an array by place, not in the connection: a late `wake` through the `Link` of a connection that is no more
gives whoever has the place now a turn for nothing, and touches no freed memory until `Group.deinit`.

The free slabs are a stack and not a second ring, because to give a slab back must never fail. A bounded queue refuses a push
while a thread that took from that place has not said so yet, and that thread may be preempted: slabs would be lost, one by
one, until nothing is handed over any more. The head of the stack is one word, the slab on top and a count of changes, so
that a thread which slept in a `pop` cannot take a slab that went and came back meanwhile (it would have to sleep through
2^32 changes exactly).

## A turn of a worker

1. The signal is cleared, then the time is read; `App` and `quic` see this time in the whole turn.
2. The one batch the socket did not take is sent. When all of it has left, `Endpoint.writable`.
3. Handed datagrams, at most 64. Then the socket: at most 64 datagrams or 1 ms. An answer without a connection is sent or
   lost; a new client is decided about at once; a datagram for another worker is copied into its ring.
4. Marked connections are woken. Then tasks run, at most 64 or 1 ms, and one at least; the rest keeps its order for the next
   turn. Then the phase of a stop is looked at.
5. Connections whose turn it is, at most 64 or 1 ms: notices, `App.drive`, then one `transmit` of at most 64 KiB, sent
   with one system call. While the socket is full nothing is transmitted: the connection is held.
6. Nothing left to do: sleep.

So no connection, no flood and no heap of tasks keeps the others waiting for more than about 3 ms, 1 ms for each of 3 to 5,
and the longest call of an App or of a task.

## What sleeps on what

A worker sleeps in one place, `ppoll` on the socket (`POLLIN`; `POLLOUT` only while it is full) and its eventfd, until
the endpoint's next deadline: the earliest of all connections, of each the protocol's own or the one its App named, if that
is earlier. The App's is asked for in every turn and handed to `Endpoint.rearm` at the end of it, and nowhere else, so an old
one never comes back. A time that is over makes the connection ask for a turn at once, behind the others that wait; the
share of 5 holds, so it costs its worker time and nobody a turn.

| somebody | leaves | then |
|---|---|---|
| `Link.wake` | the mark of the place; the first one puts it on the stack | `ring` |
| another worker | a filled slab in the ring | `ring` |
| `Group.post` | the task in the list | `ring` |
| `Group.stop` | `stop_at` | `ring` at every worker |

`ring` swaps the word to *pending* and writes the eventfd only if it was *asleep*. To fall asleep is a compare-and-swap
from 0 to *asleep*: it fails if somebody rang since the turn began. Both are read-modify-write operations on one word, so one
of them comes first, and in both orders the worker has another turn. What is left before `ring` is seen after `take`.

## Start and stop

`init` draws the keys, binds in the order of the workers (the first one resolves port 0, and shares the port when it has
it), makes endpoints and signals and attaches the filter; `start` makes the threads. A failure at any step gives back all
before it. Datagrams that come between the two wait in the kernel.

| phase | until | what happens |
|---|---|---|
| open | `stop` | |
| draining | the grace is over, or the worker has no connection | `Group.draining` is true and each connection gets a turn to see it; new clients are refused, `connect` gives `Closing` |
| closing | each connection is over, at most `close_ns` | a CONNECTION_CLOSE to each |
| leaving | all workers have come here | datagrams for the others are still handed over |

`stop` may be called from any thread and from a signal handler, before `start` (the threads end as soon as they begin) and
again (the earliest end holds). `wait` without a `stop` waits until somebody stops the group or an error does. `deinit`
stops what still runs and waits for it. All calls of other threads have to have returned before `deinit`, and a signal handler
that calls `stop` has to be removed: `stop`, `post` and `wake` ring a worker as their last step, and it may be gone by then
(README, "The end"). **The bound of a stop is `grace_ns + close_ns` and what the App's `gone` takes**, the
one part that cannot be bounded here: a function that does not return cannot be ended.

A task that `post` took is run in any case, by the worker, or by `deinit` if the worker never ran. `deinit` ends every worker
before it destroys the first, so a task that runs there may post to any of them: it is run too, or `post` says no.

A connection that is finished holds its place until the App says `.done`, or for one more turn after a `.wait`.

## Errors

| | |
|---|---|
| no way to the peer, refused, too large for the way (`EMSGSIZE`), no memory in the kernel | the batch is lost as on a network and counted (`lost`, `oversize`); recovery sends again |
| the socket is full | the rest is kept, connections are held |
| a failed receive | counted; unless it is about something sent, the socket is not listened to for 10 ms |
| `accept`: junk, gone, too many, no memory, an invalid configuration | that client is forgotten, each reason has a count, the worker goes on |
| `App.open` fails | the connection is closed with INTERNAL_ERROR; `gone` is not called |
| `connect` to an address of a family the socket never reaches | `AddressFamilyUnsupported`, at once |
| another socket has the port, that of another group too | `init`: `AddressInUse`, see "One group for a port" |
| `ppoll` refused; the descriptor is no socket; a hundred failed receives in a row | the worker tells each of its peers, whatever became of the send to another; the whole group closes, `wait` returns the error |

## Limits

| | |
|---|---|
| workers | 256, the octet of a connection ID the kernel steers by |
| connections | `max_connections` for each worker; a connection counts until its App is done with it |
| datagrams waiting for another worker | `handed` (256), the next one is dropped and counted: nobody waits for a slow worker |
| receive slots | `receive_slots` (8) of 64 KiB, a GRO run each |
| unsent | one batch of 64 KiB for each worker |

Sockets never fragment (`IP_PMTUDISC_PROBE`): the search for the MTU of a path would find nothing else out.

**One group for a port** (Linux, the only system there is a driver for). The socket of the first worker is bound without
`SO_REUSEPORT`: that fails if anybody has the port, and for port 0 the kernel gives one that nobody has. A socket that asks to
share before it is bound may be given, for port 0 too, a port that sharing sockets of the same user hold. The option is set
on the first socket when it is bound, and the others are bound after that, with the option. Another process of the same user
that binds this port

- between the bind and the option gets `EADDRINUSE`, whether it asks to share or not;
- after the option gets `EADDRINUSE` if it does not ask to share. If it does, it is let in, and the kernel tells nobody: the
  filter then counts its socket among the workers, and packets go to it that are lost there. That holds between the workers'
  binds too, and nothing here can prevent it.

Both were tried on kernel 7.3 with IPv4 and IPv6. That a process of another user is never let in is what `socket(7)` says,
not tried here.

**Addresses.** What a dual-stack socket gets from an IPv4 peer comes from `::ffff:a.b.c.d`, and `quic` compares addresses as
they are. So `connect` turns an IPv4 address into that form when the socket is of family IPv6, and the App sees it so in both
directions.

**Steering.** The kernel sends a packet with a short header to the worker named in its connection ID (classic BPF, one
octet, masked). Packets with a long header go by the hash of the addresses, so all of a client's first flight comes to one
worker, which then puts its number into the connection ID. Without the filter, after a change of the client's address, and for
the handshakes of connections begun from a shared port, a datagram may come to the wrong worker, which finds out whose it is
and hands it over. For a packet with a short header that costs one copy and one wake. For one with a long header the
receiving endpoint has to open it to know, which it does at most 2,000 times a second (`quic`, "trials"); more are dropped.
A program that connects a lot therefore uses `shared_port = false`.

## Plaintext

`quic` opens packets in place. So the receive slots and the slabs of the hand-over hold what peers sent, decrypted, until the
next datagram covers it, a whole GRO run at the most; the rest of a slot keeps what an earlier, longer run left. They are
wiped when the group ends and are never given to anybody. The send buffer holds sealed packets only. Keys the group draws
(tokens, resets) are wiped in `deinit`.

## Compared with

Surveyed 2026-12-25 against quic-go v0.60.0 (`Transport`, `Listener`, source read for behaviour).

| quic-go | verdict |
|---|---|
| listen and dial on one socket | done (`connect` from a group that is a server) |
| `VerifySourceAddress` | done: `incoming` answers `.retry` for one client; `quic.endpoint.Config` does it by load |
| `ConnContext`: refuse or prepare for a client by its address | done: `incoming`, `open` |
| `StatelessResetKey`, `TokenGeneratorKey`, `MaxTokenAge` | done: `quic.endpoint.Config` |
| `Accept` gives a connection when its handshake is done | done: `notice(.connected)`; without 0-RTT nothing happens before |
| GSO, GRO, ECN, a larger receive buffer | done; the buffer is asked for with `SO_RCVBUF` only, not with the privileged `SO_RCVBUFFORCE` |
| `Close` ends all connections without a word | differs: `stop` sends CONNECTION_CLOSE, after a grace if wanted |
| `ReadNonQUICPacket`, `WriteTo`: another protocol on the same port | backlog |
| `ConnectionIDGenerator` | not done: connection IDs carry the worker's number and a keyed hash |
| `Tracer` (qlog) | not done: `quic` has no trace |
| a socket the caller made | backlog |
| macOS, Windows, BSD | not done: Linux only |

Not in quic-go: several sockets and threads for one port, steering, the hand-over.

## Measured

`zig build bench-quicio`, 2026-12-25, kernel 7.3, i7-7920HQ, loopback, on three cores kept free by a bench shield while other
builds ran on the fourth (shared cache and memory): best of three rounds, 1 GB for each transfer, one connection with one
stream, datagrams of 1200 octets, AES-128-GCM. The CPU is that of the server's threads, system calls included.

| | Gbit/s | server CPU, ns/octet | ns/datagram |
|---|---|---|---|
| to the client, GSO and GRO | 8.8 | 0.90 | 1050 |
| to the client, a system call for each datagram | 1.8 | 4.53 | 5300 |
| from the client, GSO and GRO | 8.5 | 0.86 | 1010 |
| from the client, a system call for each datagram | 6.3 | 1.26 | 1480 |
| from the client, two workers, each packet at its own | 8.8 | 0.84 | 990 |
| from the client, two workers, **every packet handed over** | 8.1 | 1.19 | 1400 |

- **A hand-over costs about 0.4 us of CPU for each datagram**, both workers together, and 7 % of the throughput. It is the
  normal way for a client whose address changed.
- Handshakes: 4,600 a second with one worker (Ed25519 certificate, X25519), 167 us of its CPU each.
- Memory: 886 KB for a worker with 1024 places and nothing to do, of which 524 KB are the receive slots and 66 KB the send
  buffer; with several workers another 512 KB of slabs for the hand-over. 8.2 KB for a connection with nothing to do,
  72 octets of `Conn` among them.
- An App call of 50 ms, ten times a second: the round trips of a neighbour at the same worker stay at 32 us in the middle and
  0.1 ms at p99, and the longest takes 50 ms. All connections of the worker stand still as long as the call takes.

- Beside ngtcp2: its example client fetched 1 GB over HTTP/0.9 from this module's server (`tools/interop.zig -endpoint`,
  ReleaseFast) and from ngtcp2's example server (wolfSSL, as built in its interop image, flags unknown), three times each in
  one container on the same shielded cores. Server CPU 1.06 to 1.29 s against 2.44 to 2.49 s; time 2.3 to 2.7 s against
  2.6 s, where the client is what limits both. An example server, not a library at its best.

## Threat model

Peers control what arrives and when. What they can cost: a turn, a place in a ring, a trial, each with a bound above.
Everything about addresses, amplification and handshakes is `quic.Endpoint`'s. The App is trusted: one that blocks stops its
worker, one that always answers `.again` or with a time that is over costs its worker's time but not the turns of others. Who may send UDP can make workers
hand packets to each other as fast as the kernel delivers them: that costs a copy and a wake each, and what does not fit is
dropped.

## Verification

- **Units without sockets**: signal, marks, tasks and the hand-over, with threads against each other. Three and sixteen
  producers at one ring, preempted anywhere: afterwards each slab is there once.
- **Loopback**, IPv4 and IPv6, by an App that sends a pattern and compares the echo: one worker, several, with and without
  GSO/GRO, wildcard address, steering off, *every* packet at the wrong worker, a ring of two places, an App that does not
  return, clients that come back to another worker with and without 0-RTT and with ClientHellos of one datagram and of two,
  both roles in one group, a flood of packets from outside that name other workers (100,000 handed over, `QUICIO_FLOOD`;
  then all slabs are counted), IPv4 peers of a dual-stack socket on both ways, 200 connections at once (`QUICIO_CONNECTIONS`), 5 MB each way (`QUICIO_OCTETS`), 20,000 wakes
  between which the worker sleeps (`QUICIO_WAKES`), deadlines of the App on silent connections. Every wait of a test ends by state, or after 20 s with the state of all
  workers.
- **What arrives**: the shares of a turn, in number and in time; receives that fail, a hundred in a row and fewer; what the
  kernel dropped; clients that are ignored, sent a Retry, junk, or not to be accepted, after each of which the endpoint is
  asked whether a place is still taken; a full socket, also when what it had not taken is lost.
- **Start and stop**: each step of the start fails once and nothing is left; stop under load, twice, before the start,
  without a wait; tasks that post tasks while `deinit` runs them; a socket that breaks, also of a worker that waits for the
  others already; a worker that may not wait any more, with a full socket and without; what clients sent is searched in every block given back.
- **A private network namespace**: a full socket (a slow `tbf` queue: loopback itself never fills a send buffer), loss and
  reordering by `netem`. These skip by name where namespaces are not permitted.
- **Foreign implementations** (`zig build interop-quicio`): 50 cases against quic-go v0.60.0 and ngtcp2 (wolfSSL, its
  interop image by digest), our side as server and as client: handshake, transfer over IPv4 and IPv6, 10 MB, Retry,
  resumption, 0-RTT, a key update that we begin (before the hundredth packet, where quic-go would) and one that the peer
  begins, a ticket that comes three seconds after our client began, and 0-RTT with it (wolfSSL refuses the session if the
  age is wrong by that much; Go does not look), 30 connections, QUIC v2, ChaCha20-Poly1305, and a relay that loses,
  doubles, swaps and damages datagrams. Not covered: ChaCha20 with a quic-go server (Go gives its user no choice), the change of
  version inside a handshake (RFC 9368, not in `quic`), migration and rebinding (not in `quic` yet).
- **The QUIC interop runner**: `tools/runner/` builds an endpoint for it, whose program ran as both ends in one
  container. The runner itself, with its simulator, has not been run: it wants `docker compose` and `NET_ADMIN`.

## Anchoring

**Anchor grade:** class B · oracle EXTERNAL

- **Class B** — RFC 9000 and 9001 say what has to be on the wire, and are `quic`'s; what is this module's own is how it uses
  sockets.
- **Oracle EXTERNAL** — quic-go and ngtcp2 in `tools/interop.zig`.

## Backlog / deferred

- **Deciding about a client later**: `incoming` answers at once. For an App that has to ask somebody else first.
- **Another protocol on the same port**, and a socket the caller made.
- **Hand-over in batches**: a GRO run that belongs to another worker is copied and announced datagram by datagram.
