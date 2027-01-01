# quicio — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-01** — **NEW** (`Options.signers`, a client's side): the signers judge the chain of a server's
  certificate for a client connection whose TLS options say `tlsclient.quic.Options.chain_elsewhere`. The worker
  answers `quic`'s `Notice.chain_needed` itself and the App is never told: with signers, a place among the worker's
  `waiting` jobs and memory it hands a copy of the chain to them and goes on, and the verdict comes back as a task
  for the connection with the same handle; otherwise it checks the chain itself, as without the option. No
  handshake is refused for it. **`Stats.chains`** (judged by a signer), **`chains_late`** (the connection had ended)
  and **`chains_here`** (judged by the worker); `Stats.signatures_out` counts signatures and chains that are out,
  and `waiting` bounds both together. The trust of such options (the bundle, `anchors`) is read by a signer and
  lives until `Group.deinit`. A group whose connections never set the option is unchanged. SPEC, "Signatures on
  other threads", "A client's chain".
- **2026-12-31** — **FIXED** (in `Options.signers`, before any release had it): a signer with nothing to do sleeps.
  Its wait gave the kernel no time limit of its own (`futex_3arg` with `WAIT` leaves the fourth argument to whatever
  the register held), so after its first signature a signer could return from the wait at once, again and again, and
  use a whole processor; what was signed was never wrong. Found while tests were written for the surviving mutants
  of the signers; the test lets the signers sign, then asks that they stay asleep and use no processor time. Two
  seams of the test build are new: `Pool.idle` (a signer that has found nothing and has not yet counted itself
  asleep) and `Shared.signing_fails` (no memory for a signature's block).
- **2026-12-31** — **ADDED:** `Options.signers` (`Signers`: `threads`, 0 by default, and `waiting`, 1024): threads
  that compute the signature of a server's handshake in place of the workers, for a key that the connection's
  `tlsserver.Config` holds and names with `sign_elsewhere`. The worker copies what is to be signed into one block,
  hands it to the signers and goes on with its other connections; the signature comes back as a task and is given
  to the connection its `quic.endpoint.Handle` names, or dropped if that one has ended or its place is another's.
  Each worker may have `waiting` signatures out; the handshake beyond that is refused with CONNECTION_REFUSED
  before anything is allocated. A block is counted where the App counts (`App.ceiling`), so the endpoint's ceiling
  bounds it. `Stats` has `signatures`, `signatures_late`, `signatures_refused`, `signatures_failed` and
  `signatures_out`. `Group.end` and `deinit` end and join the signers after the workers' threads and before any
  worker is destroyed. The key has to live until `Group.deinit`. Without `threads` nothing changes:
  `Notice.signature_needed` goes to the App as before.

- **2026-12-31** — **ADDED**, two things for a server that is restarted or handed its socket.
  `TokenFile.open(io, dir, name, tokens)`: the table of used address tokens (`quic.UsedTokens`) in a file that
  every server process of the host maps, so that a token is used once whichever process sees it, also one given
  before a restart; the table holds for the current boot (a file of another boot is emptied and gets a new ID, a
  file that is no table is refused untouched). And **one socket of the caller's for several workers**:
  `Group.initSockets` with one descriptor and several Apps, which was `InvalidConfig`. The first worker reads the
  socket for all: a packet with a long header goes to the worker its connection ID names, a new client's to one a
  keyed hash of the ID picks, the rest to the worker whose connection it is, and every worker sends by itself.
  Reading is one thread's and each datagram for another worker is copied once, so sockets with `SO_REUSEPORT`, one
  for each worker, stay the faster way where the port can have them. Nothing changes for groups as they were set
  up before; `Handover.pushPlaced` and `Role` are the new pieces inside.

- **2026-12-31** — **NO CONSUMER-VISIBLE CHANGE:** `tools/link.zig`, files over links that have a rate, a delay, a
  queue and loss (`zig build interop-quicio -- -link [link…]`): three network namespaces and netem for each transfer,
  without root, ours with CUBIC and with BBR and quic-go as senders, ours and quic-go as receivers. Seven links; what
  they showed is in `quic`'s changelog of the same day (what one stream holds, and a burst of loss taken for a
  narrow path) and in SPEC, "Over a link". `tools/hqgo` takes `-any` for a server address that is not loopback.

- **2026-12-30** — **ADDED**: `Stats.unsaid` and `Stats.unsaid_address`, copied from the endpoint as the other figures
  of it are: answers without a connection that the rates left out, and those among them that were one host's share
  (`quic.endpoint.Config.answers_per_address`, new the same day and on by default: a quarter of `answers_per_second`).

- **2026-12-30** — **FIXED**, from the review of `Options.kept_sockets` below, before any release had it: a kept socket
  was held for ever by a connection the worker had taken as a server while that socket was the current one, though
  nobody was at it; a first packet that came to a kept socket began a connection there; a connection that was over
  already (closing or draining) took a place among the kept sockets for three probe timeouts; and a receive that failed
  for want of memory at a kept socket woke the worker again at once, where it now reads nothing for 10 ms.

- **2026-12-30** — **ADDED:** `Options.kept_sockets` (0 by default, `max_kept_sockets` = 8 at the most, more is
  `InvalidConfig`). A worker has two sockets after a move, and at the next move a connection that could neither move
  nor return from the one given up was closed: a client's whose server forbids migration lost what it had under way
  at the second change of network. With the option that socket is kept beside the two, for those connections alone,
  until the last of them has gone or is proved elsewhere; `App.stayed` hears of them at every later move. What such
  a socket does not take at once is lost and sent again by recovery. Nothing begins there: a first packet that comes
  to a kept socket is refused. Nothing changes for a group that leaves it at 0.

- **2026-12-30** — **ADDED:** the group's address check carries `quic`'s new `AddressCheck.retries_per_second`: it
  begins with `Options.endpoint.retries_per_second` (as before, 100,000 for each worker) and `Group.setAddressCheck`
  changes it while the group runs. `Stats.fresh_tokens`: first uses of a token that proved an address
  (`Options.endpoint.used_tokens`). **CHANGED:** `setAddressCheck` stores all three members, so a call that names two
  sets the rate of Retries to its default.

- **2026-12-30** — NO CONSUMER-VISIBLE CHANGE. Tests for `Options.icmp` from its mutation run (`icmp_test.zig`): which
  ICMP and ICMPv6 types count as "nobody is there", the bound of eight looks when many reports wait at once, a report
  about a server that has answered (counted, ends nothing), the App hearing in the turn of the report, and reports at
  the socket before a move and at the new one. `saysUnreachable` moved out of the worker's type for the first of them.

- **2026-12-30** — **ADDED:** `Options.icmp` (off by default): the sockets hear what the network reports about datagrams
  they sent (`IP_RECVERR`), and a connection this group began ends at once, with `quic`'s new `Closed.peer_unreachable`,
  when ICMP says that its server's address cannot be reached and nothing of the server has come yet. Before, it waited
  for its handshake timeout. For groups that connect: the next address can be tried at once. A connection that has
  heard its server is never ended so (`quic.Connection.peerUnreachable`). `Stats.icmp_reports` and `Stats.icmp_ended`
  count; SPEC "What the network reports". With the option, `initSockets` leaves `IP_RECVERR` on. Several workers on
  one port (`shared_port`) with it are `InvalidConfig`: the kernel gives a report to any socket of the port. A closed
  port of a live host and a route a router lacks are reported in a round trip; a host that is down on the machine's
  own network only after the lookup of its hardware address fails (seconds), a firewall that drops never.

- **2026-12-29** — **BEHAVIOURAL:** a stop with a grace returns earlier. It no longer waits for connections whose handshake is not
  done: it waited for every connection, so a server under a flood of first packets took the whole grace to stop. It waits for those
  whose handshake is done and that have not ended, also those that finish it while the worker drains; the others get the close when
  those are gone. A connection that the peer has closed no longer holds up the grace either, also when the App has not said `done`
  to it yet: the grace now waits for the kind of connection the closing phase waits for (SPEC "Start and stop").
- **2026-12-28** — **Fix (security):** with `shared_port = false` and several workers, whoever saw a connection ID could end that connection. All workers
  had one key for stateless resets, so a packet with the ID, sent to the port of another worker, was answered with the token that ends it. Each has a key of its own now,
  derived by its index where the caller gives `endpoint.keys.reset`. Servers on one port, `http3.Server` among them, were not affected.
- **2026-12-28** — **Fix:** connections have the whole of their share of a turn (`Options.share_ns`), also while datagrams keep arriving. It was
  counted from the start of the turn, so a worker busy with new clients let one connection answer for each client it took in: under
  load clients that had been accepted waited for seconds, and some gave up (`handshake_timeout`) without having heard anything.
- **2026-12-28** — **NO CONSUMER-VISIBLE CHANGE:** a panic sweep of any options and sockets of the caller, and of calls in any order
  from the test and from the App's hooks (`sweep_test.zig`, `QUICIO_OPTIONS_FUZZ`, `QUICIO_CALLS_FUZZ`).
- **2026-12-28** — **Fix** (in `Worker.move`, not yet released): what came together with the peer's close, and the App had not
  read yet, was thrown away if the socket went in the same turn. After a move out of `App.stayed` a connection that did move
  was still told that it had stayed.
- **2026-12-27** — **Fix** (in `Worker.move`, not yet released): after a connection had come back to the socket before, a
  worker that takes clients could end by an overflow, and one that does not could close a good connection. One that is
  only asking at a socket that goes, and is proved at another, goes back there and is not closed. A socket of the
  caller's given back does not add its old drops to `Stats.kernel_drops` again; `ip6_only` holds for one of the caller's
  too; a client taken by an `App.incoming` that moves does not keep its place at a socket that has gone.
- **2026-12-27** — **Fix** (in `Worker.move`, not yet released): an IPv6 worker asked to move to an IPv4 address was bound to
  another one, or to all; a connection that a client had opened at the socket of a move was left without one when that
  socket went, and is now closed and told; at a worker that takes clients a listener that had broken was not noticed
  while the other socket went on hearing; `NonQuic.local` was a wildcard at a client on two sockets, and a client that
  had moved to a wildcard answered from the kernel's choice of address, as did a worker on `::ffff:0.0.0.0`;
  `sendNonQuic` refused an address that only the socket before can reach; `Stats.kernel_drops` could go back; `ip6_only`
  was forgotten by a move from one address to all, or from IPv4; the close of a connection that the App had done with
  was lost if its socket went before it left. A socket on the port of a wildcard one, or a wildcard on the port of
  one that is there, is `InvalidSocket`: the two could not be told apart.
- **2026-12-27** — a receive error that carries an ICMP report (new names in `udpio`) is counted and otherwise
  ignored, as `ConnectionRefused` is.
- **2026-12-27** — **ADDED:** `Options.share_ns`, how long a turn is at each kind of its work while there is more: 1 ms as before by default, 1 ns to 100 ms, anything else is `InvalidConfig`. Less is for a loop that
  drives workers beside other work.
- **2026-12-27** — **ADDED:** `Options.endpoint.ceiling`, for each worker: the most its connections may hold together (`quic.endpoint.Ceiling`). An App with a `pub fn ceiling(*App) *quic.endpoint.Ceiling.Shared` adds what it
  holds for them itself; a `shared` in the options is `InvalidConfig`. `Stats.memory_held` (of now), `memory_refused`, `memory_closed`.

- **2026-12-27** — `Stats.unproved_octets_received` and `unproved_octets_sent` (not yet released) count the headers of IP and UDP with an `unproved_factor` below 3, as the limit does.
- **2026-12-26** — **ADDED:** `Group.setAddressCheck` and `Group.addressCheck`, from any thread while the group runs: when new clients have to prove their address, and how much goes there before. It begins
  with `Options.endpoint.retry_from.handshakes` and `unproved_factor`; an `address_check` of the caller's in `Options.endpoint` is `InvalidConfig`.
- **2026-12-26** — **ADDED:** `Stats.unproved_octets_received`, `unproved_octets_sent` and `retry_clients`.
- **2026-12-26** — **Fix** (in `Worker.move`, not yet released): several moves in a row closed a connection that had a good
  path; a failed move could leave one on a socket already closed, or send from another address than the App was told; a
  worker that takes clients and had moved to a wildcard answered from the listener; a kept batch and the close of a
  connection left from the wrong socket; a broken socket of a move ended a worker that takes clients; `App.stayed` could
  be given a connection that was not open yet.
- **2026-12-26** — **Fix:** one worker on a socket of the caller's with `SO_REUSEPORT` attached the steering filter to a port
  it did not own, and connections of others stalled. It is attached only for several workers that share the port.
- **2026-12-26** — **Fix:** packets of a worker's last turn were missing in `Stats`; one call of `stats` could show
  `established` above `accepted`.
- **2026-12-26** — **NO CONSUMER-VISIBLE CHANGE:** the classifier of what is not QUIC is file-public for its fuzz
  harness (`QUICIO_FUZZ`), and a private method was renamed for `check-hasdecl-pub`.
- **2026-12-26** — **ADDED:** `Worker.move` with `Move`, `Moved` and `MoveError`: a client's connections go on from another
  socket (a new local address, the kernel's choice, or one of the caller's); `App.stayed` with `StayError` hears of those
  that could not.
- **2026-12-26** — **BEHAVIOURAL** (only after `move`): `Wait.fds[0]` of `advance` and `Group.turn` is an `epoll` instance
  over the sockets, no longer the socket.
- **2026-12-26** — **ADDED:** `Group.initSockets` with `InitSocketsError`, over sockets the caller made and closes;
  `App.nonQuic` with `NonQuic`, `Worker.sendNonQuic`, `SendError` and `Stats.non_quic` for datagrams on the port that are
  not QUIC (RFC 9443; `Config.grease` has to be false then).
- **2026-12-26** — **BREAKING** (only for code that reads `Options.address` as an `Address`): it is `?Address` and may be
  left out; `init` without one is `InvalidConfig`. A literal compiles as before.
- **2026-12-26** — **Fix:** calls that ended the program or read freed memory: `Worker.endpointStats` and `Worker.connect`
  after the worker has left (now the last counts, and `Closing`), `Link.wakeOpaque(null)` (does nothing). `init` checks
  the endpoint's configuration before it allocates by it (`max_connections` of 2^32-1 asked for 32 GB).
- **2026-12-26** — **BEHAVIOURAL:** `start` after a `turn` is `AlreadyStarted`; `run`, `turn`, `post` and `stats` with a
  worker that is not there, and `run` or `turn` beside a thread of `start`, panic with a message in every build mode.
- **2026-12-26** — **ADDED:** `Stats` has `packets_sent`, `packets_received`, `packets_lost`, `octets_sent`, `octets_received`
  (sums over all connections, closed ones too) and the endpoint's `accepted`, `established`, `token_clients`, `refusals`,
  `retries`, `resets`, `bad_tokens`, `dropped_full`, readable from any thread.
- **2026-12-26** — **BEHAVIOURAL:** the end of a group no longer waits for peers that have closed themselves, nor for connections whose
  handshake is not done: those are told once. One client that had begun and gone away could hold a stop for all of `close_ns`.
- **2026-12-26** — **NO CONSUMER-VISIBLE CHANGE:** tests of `Group.turn` with loops of the caller's, and README and SPEC about it
  ("In a loop of your own", "In somebody else's loop"); the declarations are those of the test's App.
- **2026-12-26** — **BREAKING** (only for code that names `quic.endpoint.Accept` as the type in `Decision`: it is `quicio.Accept` now) and **ADDED: `Group.turn`**, one turn of a worker that never blocks and says what to wait for (`Next`, `Wait`), for a loop
  of the caller's that has other things to do as well; `Group.run` and the threads of `start` are built on it. `Group.end`. `Accept`
  takes the place of `quic.endpoint.Accept` in `Decision` and has an `arg` for `App.open`; an App may declare `unopened`
  (an accepted client got no connection) and `idle` (what it still waits for before its worker may leave). A literal
  `.{ .accept = .{ .tls = … } }` compiles as before.
- **2026-12-26** — **BEHAVIOURAL:** when a group ends, a worker calls `App.gone` for what is left before it runs the last tasks, not after.
- **2026-12-25** — BEHAVIOURAL, by `quic`: a `Config.max_datagram` above the MTU does not fail the connection any more, the
  probes of that size are lost and it goes on with smaller ones. Tests with an MTU of 1500, 1228 and 1227 octets;
  `zig build interop-quicio` has a case in which the port of the client changes again and again.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** tests for what the second set of mutants survived: wakes and the turn at
  a stop of connections that rest, a worker that breaks with connections held and one peer out of reach, buffer sizes; the keys in memory after the end.
- **2026-12-25** — **Fix** (before its first release): a group on port 0 with several workers could get the port of another
  group of the same user, whose packets then went to both. The first socket is bound alone and shares the port afterwards.
- **2026-12-25** — BEHAVIOURAL, found by mutants. A worker that cannot go on tells each peer: it stopped at the first send that
  failed. While a failed receive is waited out, a socket with an error does not keep the worker from sleep. `Stats.sends`
  counts sends of which the socket took something, answers without a connection among them; `Stats.truncated` is gone, for a
  slot holds any datagram. Tests of shares, failing sockets, unwelcome clients and what the group fills in.
- **2026-12-25** — **Fix** (before its first release): a client that comes back milliseconds after its ticket came resumes.
  `Worker.connect` gave `quic` the time its turn had begun and the present wall clock, so the ticket was dated ahead.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** `zig build interop-quicio` has two cases more: our client gets its ticket three
  seconds after it began, and comes back with 0-RTT.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** the key-update cases of `zig build interop-quicio` fail if we do not begin
  the update; quic-go makes one by itself, which counted before.
- **2026-12-25** — BREAKING: `Turn.wait` carries a time, or null: when the App wants a turn if nothing happens before.
- **2026-12-25** — BEHAVIOURAL, from two reviews. The hand-over between workers could lose its slabs for good when a thread was
  preempted at the wrong place, until nothing was handed over any more: fixed. `connect` reaches an IPv4 peer from a
  dual-stack socket, and gives `AddressFamilyUnsupported` for one the socket never reaches. `init` refuses a port another
  group has. A task that `deinit` runs may post to other workers. Tasks have a share of each turn. A finished connection is
  `gone` after one more turn even if the App does not say `.done`.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** README, SPEC with measured numbers, an example, and
  `zig build bench-quicio`.
- **2026-12-25** — BEHAVIOURAL: `Options.recv_buffer` asks for 4 MiB, not for the system's default, which many clients
  that come at once overflow. From the return of `stop` on no new client is taken, not from the worker's next turn on.
  Tests of clients that come back to any worker, with and without 0-RTT. `tlsserver` is among the dependencies.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** `zig build interop-quicio`: 48 cases against quic-go and ngtcp2, as
  server and as client, and the endpoint of the QUIC interop runner (`tools/runner/`).
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** tests of groups of several workers, of their start and of their stop,
  and two seams that exist in test builds only.
- **2026-12-25** — New module (ADDITIVE): `Group`, workers that run `quic.Endpoint` over UDP sockets, each with a
  thread, a socket and an App of the caller; steering by connection ID, hand-over between workers, stop with a grace.
