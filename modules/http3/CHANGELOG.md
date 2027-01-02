# `http3` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-02** — **BEHAVIOURAL** (server): `on_error` says why a request was refused, by a name of `http.Server.RefusedError` (`error.MissingHost`, `error.TrailersTooLarge`, `error.UnexpectedDatagram` …) where `err` was null, and it is also called for the requests that were refused in silence: answered at their head (400, 413, 414, 415, 501) or reset (status 0). Once for a request, and `limits.resets` bounds how many of those that are reset before their answer a client can cause. `http`'s changelog has the rest.
- **2027-01-02** — **BREAKING** (for an exhaustive `switch` over `Session(T).Event`): there is a new event, `request_fault` (server only). It says which rule a request broke whose stream the session reset, and asks for nothing.
- **2027-01-02** — **ADDITIVE** (server): **`serve.Options.on_error_of`** (with `on_error_of_ctx`) is `http.on_error` with the token of the connection (`Admission.Accept.token`), so that a refused request or a failed handler can be held against its client. `http.on_error` stays and is called too where both are set.
- **2027-01-02** — **ADDITIVE** (server): **`Admission.gone_why`** is told how each accepted connection ended, right before `gone`: `Admission.End` has who ended it (`us`, `peer`, `timeout`), the layer (`transport`, `application`), the code of the close if there was one, whether the handshake was over, and the TLS alert if the code is one. `gone` is as before, and either may be null.
- **2027-01-02** — **BEHAVIOURAL** (types only): `server.DetachedEvent` is `http.mux.DetachedEvent` now, with the same tags, so one function may be `on_detached` of HTTP/2 and of HTTP/3. Code that names either type goes on as it was, but for a program that kept the two apart by their type.
- **2027-01-01** — **ADDITIVE:** `capsule.Assembler` puts capsules (RFC 9297) together from octets that are pushed to it, cut anywhere, for who cannot wait for them in a `Reader` (`http.Server.LeftTunnel.on_data`). A value longer than its buffer is told of by its first eight octets and thrown away as it comes.
- **2027-01-01** — **BEHAVIOURAL** (client, with `tls.early_data`): a request with `http.RequestOptions.no_early_data` is never sent as 0-RTT; it goes when the handshake is over. `http.ProxyHandler` sets that on every request, so a proxy over this client takes no risk its own client did not take (RFC 8470 section 5.2).
- **2027-01-01** — **BEHAVIOURAL** (client), three changes of what a request does when its connection cannot take it or loses it. (1) **A second connection beside a full one.** New `Options.connections.per_server` (**2 by default**, 1 to 16, else `InvalidOptions`) and `more_after_ms` (100): when requests have waited that long for a stream of a connection whose server lets no more in at once, one more connection is made at the same address, and both take requests until each has been idle for `idle_ms`. Before, such requests went over TCP after `discovery.full_ms` (`discover`) or waited for as long as they might take (`http3_only`). None is made for a server that took no request, where the worker has `connections.max`, or again after one that did not come up. **`per_server = 1` is the behaviour before**, and what RFC 9114 section 3.3 recommends (a SHOULD NOT). New `Stats.connections_beside`. (2) **The race with TCP is timed by the path**: to a server the client has had a connection to (this process, the address that answered last, the same network), TCP is begun after one and a half of the round trip that connection measured and 10 ms, not after `discovery.race_ms`, which stays the time for a server not visited before; `race_ms = 0` still means no race. (3) **A request that may be made twice is made again, once, when its connection ends before an answer has begun**: an idempotent method or an `Idempotency-Key` header (`http.Method.isRepeatable`, as `http.Client` does over TCP), a body that is in memory, no tunnel. It goes over HTTP/3 again if that connection had answered some request, else over TCP (`discover`) or a new connection (`http3_only`); `Stats.repeated` counts the ones over HTTP/3. **Before, every such request failed with `error.ConnectionClosed`**, and a POST without the header, a body read from a reader and a tunnel still do. A request that was made again and fails has the error of its second attempt: after a server that fell silent that is the time a new connection may take, and `error.Timeout`. No API was removed or renamed.
- **2027-01-01** — **NO CONSUMER-VISIBLE CHANGE** (tests only): `server_declared_test.zig`. A request whose head declares more octets than its limit allows (`content-length` over the route's `max_bytes` of `Options.body_limits`, or else over `max_body_bytes`) is answered 413 when the head is taken in, its handler does not run, its stream alone is asked to stop (`H3_NO_ERROR`) and the connection serves the next request; a body that is here whole before the answer leaves nothing to stop. The rule is `http`'s (`mux`, 2026-12-30) and had tests over HTTP/1.1 and HTTP/2 only.
- **2027-01-01** — **ADDITIVE** (client): **`Options.tls.chain_threads`** (0 by default, 256 at the most, else `InvalidOptions`): threads that check the chain of a server's certificate, its path to a root with every signature on it, in place of the workers. A worker hands the chain over and goes on with its other connections; the handshake goes on when the verdict is back, and a chain that is not trusted is `TlsFailed` as before. For a client that opens many connections to many servers. A connection that comes back with a ticket has no chain to hand over, and a chain for which a worker has no memory to hand it over is checked by the worker. **`Stats.chains_elsewhere`** counts the chains those threads judged. Without the option nothing changes.
- **2027-01-01** — **NO CONSUMER-VISIBLE CHANGE** (tests only): a wait of the test client that runs out prints how the visit stands (`Client.stuck` of `serve_harness.zig`: the visit's state and calls, its connection's packets at its last turn, how long ago that was and the time it asked for, the counts of the client's worker and of the server), without waiting for a lock that is held; and the rigs ask for a stack trace at a crash in every build mode (`testkit.crashTraces`). For the page visit that stood still once on a loaded machine (2026-12-29) and left nothing to read.
- **2027-01-01** — **BEHAVIOURAL** (server): the memory of all connections is bounded **by default**. **`Options.connections.max_memory` is `?u64` now** (it was `u64`, default 0): null, the default, is 1 GiB divided by `workers` and 64 MiB at least for each (`Connections.memory(workers)` says what it comes to); a number is each worker's as before; 0 is no bound and counts nothing, which was the default. Before, a server that did not set it could be made to hold some 5 MiB of answers and 16 MiB of unread requests for each of its 10,000 connections. **What to change:** code that reads the field as a number unwraps it; a server with four workers or more that wants all `connections.max` idle connections at each (some 280 MiB for 10,000) sets a number, because the default has room for fewer (2,300 for each 64 MiB); and whoever measured with the old default and wants the same again sets 0.

- **2027-01-01** — **BEHAVIOURAL** (server): one client address (an IPv4 address or an IPv6 /64, at any port) has a share of a worker's connections and of the handler pool, **by default**. **`Options.connections.per_address`** (`?u32`, null: a quarter of `max`, so 2,500; 0: no bound): a client whose address is proved with its first packet and whose host is at the bound is refused, and one that proves it by its handshake is closed then with H3_EXCESSIVE_LOAD before a request of it is taken. **`Options.handlers.per_address`** (`?u32`, null: all `threads` but a quarter, so 24 of 32; 0: no share): handlers of one address at once, over all its connections and those that wait for a thread included; a request above it is rejected with H3_REQUEST_REJECTED as when the pool is full, and a connection alone gets no more handlers at once than that, so its other requests wait. New figures `Stats.refused_address` and `Stats.rejected_address`. Before, one host could hold every connection place of a worker with PINGs, and four connections of eight answers that their client does not take held all 32 threads. **What to change:** a server behind a proxy of its own, and a load test from one machine, have all clients at one address: set both to 0 there (or to what the proxy needs), or requests are rejected once three quarters of the pool are busy. `admission` is not asked about a client the server refuses for this, and its `proved` is not called for one it closes for this (`gone` is). With the caller's `http.dispatcher` and with `Driver.loops` there is no share of handlers.

- **2026-12-31** — **ADDED** (server): `Options.signers` (`.{ .threads, .waiting, .keys }`, type `serve.Signers`) has the handshake's signature (CertificateVerify) made on other threads, so that a key that is slow to sign does not hold the worker's other connections. Off by default (`threads = 0`): every key signs on its worker as before. With threads, RSA keys go to them and the others stay (`keys`, a `tlsserver.Config.SignElsewhere`); at most `waiting` signatures of a worker (1024) are out, the handshake beyond is refused with CONNECTION_REFUSED, and `threads` with `waiting = 0` is `InvalidOptions`. The signature finds its connection by place and generation, so one whose connection went meanwhile is dropped. `Server.stats().transport` gained `signatures`, `signatures_late`, `signatures_refused`, `signatures_failed` and `signatures_out`. `Options.tls.sign_elsewhere` is not read (the server sets it in its copy), and a configuration from `Admission.Accept.tls` signs on the worker. Measured (ReleaseFast, 2026-12-31, SPEC "Signatures on other threads"): RSA-2048 816.8 µs a signature, P-256 25.0 µs; under 400 RSA handshakes in bursts the 99th percentile of a request on an open connection went from 22.5 and 24.6 ms to 5.5 and 5.2 ms with two signers.

- **2026-12-31** — **BEHAVIOURAL** (client, `discover` mode): TCP is made ready beside a new connection of HTTP/3, a request leaves a connection that has no stream for it, and the addresses are looked up once. **`Options.Discovery.race_ms`** (100): when a new HTTP/3 connection has taken that long, a connection over TCP is made ready beside it (`http.Client.warm`), and the request goes over whichever stands first; `fallback_ms` stays the longest it waits for HTTP/3. Where UDP is blocked the request is over TCP about 200 ms sooner with the defaults; where HTTP/3 takes longer than 100 ms to stand, the server sees the start of a TCP connection that is given up. 0, or a value not below `fallback_ms`, is the behaviour before; so it is with `RequestOptions.addresses`, with `inline_blocking`, and when the client for TCP has no pool. **`Options.Discovery.full_ms`** (1000): a request behind a connection whose streams are all in use went on waiting until `total_timeout_ms`; it goes over TCP after `full_ms` now, and the origin keeps its HTTP/3 (0: it waits as before; `http3_only` is unchanged). **Addresses:** what HTTP/3 looked up for the origin's own name, and what the question to the DNS beside an HTTPS record found, is handed to the client for TCP as `RequestOptions.address_hint` when a request goes there, so an origin without HTTP/3 costs its first request one lookup, not two; with the record there before the addresses the request waits for them for `HttpsRecords.wait_ms` at most. Tests: `src/client_race_test.zig`, two in `src/client_dns_test.zig`.
- **2026-12-31** — **ADDED** (server): `Options.remembered_tokens_file` (`.{ .dir, .name }`) keeps the table of used address tokens in a file instead of this process's memory. With `host_key` (the key the tokens are sealed with, the same before and after) a token that a client was given before a restart proves its address at its first use after it, and only once, in whichever server process of the host that shares the file and the key: a returning client is taken as proved after a restart too, where before every token of the old process counted as one of a server without memory. The file is 64 octets and 16 to 32 for each of `remembered_tokens` (the size the table has in memory), made with mode 0600 where it is missing, valid for the current boot (after a reboot it is emptied and gets a new ID, because its last writes may be lost: tokens of before then prove nothing, as after a restart without the file). `InvalidOptions` without `host_key` or `remembered_tokens`, for a file that is something else, and where the boot cannot be told. Default null: as before.

- **2026-12-31** — **ADDED** (server and client), HTTP datagrams (RFC 9297): `Datagrams.receiveBy(buf, timeout_ms)` (`error.Timeout` when none came, and the request goes on), `Datagrams.sendBy(bytes, timeout_ms)` (waits for room in the request's queue where `send` says `QueueFull`; the owner of the connection wakes it when it has taken a datagram out) and `Datagrams.listen(?datagram.Listener)`: while a listener is set, each datagram is given to it by the task that drives the connection, with the connection's lock held, and the receiving queue is off; what waited there is told inside the call, and `listen(null)` gives the queue back. New names: `datagram.Listener`, `datagram.Wait`, `datagram.SendByError`, `datagram.ReceiveByError`, `session.Ahead`, `session.Limits.datagrams_ahead`, `datagram.Options.ahead` and `ahead_wait_ms`. **CONSUMER-VISIBLE** (server; a behaviour, and a signature): a datagram that reaches the server ahead of its request (the stream is not open yet, or its head is not read) was dropped and is now kept for the head, as RFC 9297 section 2.1 allows: 4 datagrams and 16 KiB of a connection at once, half a second each, told in their order before what came behind them when the head is read. `.datagrams = .{ .ahead = 0 }` is the old behaviour. For a server this is up to 16 KiB more that one client can make it hold for each connection, on top of `connection_octets`. `datagram.Datagrams.Table`, for somebody who made a handle of their own: `send` and `receive` take a `datagram.Wait` and may say `Timeout`, and there is a `listen` entry. Not in this change: a tunnel that outlives its handler (a detached response has no datagrams; the reason is in the SPEC's backlog). Run against quic-go v0.60.0 in both directions (`tools/interop.zig`, `tools/interop_client.zig`, case `datagrams`).

- **2026-12-30** — **CONSUMER-VISIBLE** (server; a behaviour that comes with `quic`'s new default, and two figures): of the stateless resets, refusals and Version Negotiations a worker gives in a second (a hundred of each), one client address, an IPv4 address or an IPv6 /64 at any port, now has a quarter: 25 at once and 25 a second. Before, one sender of junk could use up a worker's whole rate, and the clients of a server that had restarted did not hear that their connections were gone. Retries are not counted. `stats().transport` has `unsaid` (answers the rates left out) and `unsaid_address` (those among them that one address asked for above its share). No option: the numbers are `quic.endpoint.Config`'s defaults (backlog). A test sends junk from one socket to a running server and reads the figures.

- **2026-12-30** — **FIXED** (server), from the mutation run over `Options.body_limits`, before any release had it: on a server with `limits.body_rate`, a request whose route had no rate of its own (`BodyLimits.rate = 0`) and whose body was collected was counted at every look the connection took at its other bodies, and nothing began that count anew. After 256 looks (sixteen windows of another body that kept its rate) the count overflowed: a panic in the safe build modes. A client could bring that about alone, with two uploads on one connection. A body without a rate is no longer looked at.

- **2026-12-30** — **FIXED** (client), from the review of the three entries below, before any release had them: when the system had no answer about the router at the moment of a move, `moveIfChanged` forgot the router it knew, and the next one at the same address passed for the first that was ever heard of (no move). `left_behind_ms` is answered by an acknowledgement of what was sent after the move and no longer by a packet that still waited in the socket of the network that went (`quic` `expectAnswer`).

- **2026-12-30** — **FIXED** (client): a connection that could not come along at a change of network (its server forbids migration, as many behind a load balancer do) lost the requests it had under way at the *second* change, once a new connection had been made in between: the worker kept one socket behind the current one and closed who was at the one it gave up. The client's workers now keep the socket of such a connection until it has ended (`quicio` `Options.kept_sockets`, four here), so a long download or stream goes on through later moves for as long as its server answers.

- **2026-12-30** — **BEHAVIOURAL** (client): `moveIfChanged` (and with it `connections.watch_network`) sees a change of network that keeps the machine's address, as between two home networks with the same range, in two ways. It asks the system not only where it would send from to each server but through which interface and router (`ip route get` over rtnetlink, a socket of each worker, no privilege needed; unknown where a sandbox forbids it), and another interface or router's address is a move. And a call that finds no way to a server makes the next call that finds one a move, whatever the address: between two networks the machine has none for a moment, which the watch sees. A cable that is pulled and put back costs a move for that (a path validation, or a new connection behind a server that forbids migration). Not seen: the same address, interface and router's address with no call in between.

- **2026-12-30** — **ADDED** (client): `Options.connections.left_behind_ms` (3000 by default; 0: off). **BEHAVIOURAL** (client): a connection that could not come along at a change of network (`Moved.stayed`: its server forbids migration, or left no connection ID for it) is on a network that may be gone, and the requests it had under way waited there for `silence_ms` (30 s by default) before they failed. Now its server is asked for a sign of life at once (`quic` `Connection.expectAnswer`) and has `left_behind_ms` for it, three probe timeouts of the connection at the least; without one the connection counts as lost and those requests fail then. The sign is an acknowledgement of what was sent after the move, not a packet that was on its way before it. A server that answers keeps the connection as before, until its requests have ended.

- **2026-12-30** — **ADDED** (server): `server.Options.body_limits` (`serve.Options.http.body_limits`), the limits of a request's body for one route: asked once for every request but an extended CONNECT, with the decoded fields, it answers `http.mux.BodyLimits{ timeout, rate, max_bytes }` in place of `limits.body_timeout`, `limits.body_rate` and `max_body_bytes` for that request; a field left null keeps the connection's. `timeout = 0`: no clock for that body, for a route whose client may be quiet for a long time. A route may have a rate where the connection has none. Without the hook nothing changes.

- **2026-12-30** — **ADDED** (server): two options against forged addresses. `Options.remembered_tokens` (0 by default): so many clients that come back with the token of an earlier visit are remembered, in one table for all workers (16 to 32 octets each), and the first use of a token then proves where its client is, so a first flight of more than three datagrams (a long certificate chain, post-quantum keys) does not wait a round trip. `Admission.Client.proved` is true for such a client in `admit`, and `Admission.proved` is not called for it; what is proved is the host (the IPv4 address or the /64 of the IPv6 address, at any port), so a gate counts clients of IPv6 by their /64, and that its client was there within the day: with the option on, an address check of `retry_from` 0 and factor 1 no longer means that no address ever gets more than came in its name. A later use of the token, one of before a restart and one the table has no room for prove nothing, as before. `AddressCheck.retries_per_second` (100,000 for each worker, as it was): how many Retry packets go out, at `init` and by `Server.setAddressCheck`. `Stats.transport.fresh_tokens` counts the first uses. **CHANGED:** `setAddressCheck` stores all of its argument, so a call written before this that names two members sets the rate of Retries to its default, which is what it was.

- **2026-12-30** — **FIXED** (client): a connection that already took no more requests (the server's GOAWAY, requests still under way) and then stayed behind at a change of network (`Client.move`, `moveIfChanged`, `connections.watch_network`) called the server's address useless when it was lost there with a request unanswered, and counted against the patience of those who waited. It is no word about the server, as for every other connection that stays: `Pool.stayed` marks it as left behind whether it was retired before or not. Found by the test for a surviving mutant of the delta mutation run. Tests for the other survivors: the wake of a connection that stays, the address an attempt is begun again at, an end decided before the move, a move while the machine has no way, a move that fails for want of a descriptor or of the address (the client goes on, and the next change is seen), `attempt_delay_ms = 10`, `network_moves` of a move at which everything stayed, `server.Own.load` below zero, the block of a head kept and not kept (`session`), and in a network namespace how soon the watch asks after a burst and that it asks during changes that do not stop.

- **2026-12-30** — **NO CONSUMER-VISIBLE CHANGE:** tests only. `dns`'s Resolver asks over this client when `http3.Client.roundTripper()` is its new `Options.doh_round_tripper` (DoH3): the test is here (`src/client_dns_test.zig`, a `/dns-query` path in the test server that counts POST and GET), because `dns` does not depend on this module.

- **2026-12-30** — **ADDED** (client): `Options.connections.watch_network` (off by default; Linux): the client hears from the system when addresses or routes change (rtnetlink, no privilege needed) and moves by itself. `Client.moveIfChanged()`, for a program that is told only that something may have changed: a worker moves, as by `move(null)`, when the machine would now send from another address to a server it is connected to, and does nothing else. `Stats.network_checks`, `Stats.network_moves`. **BEHAVIOURAL** (client): a connection that could not move at a `move` (its server forbids migration, no connection ID is left, the handshake is not confirmed) takes no more requests, ends what it has and is closed; the next request has a new connection from the new socket. Before, it stayed in use, and on a network that was gone its requests waited for `silence_ms`. An attempt that was not up at a move is begun again from the new socket. The socket a retired connection is on is kept for one move: a second move before it has ended closes it, and what it still had fails with `ConnectionClosed`; until it has ended it is one of `connections.max`. After `move(address)` the client stays on that address, and `moveIfChanged` and the watch do nothing until `move(null)`. The watch also hears policy rules change; `init` with it fails where the process may not open a netlink socket. **New dependency:** `netlink` (for the watch's socket).

- **2026-12-30** — Performance (server): the fields of a request are scanned once. `message.check` in the session held them to the rules of octets, and `http.mux.checkHead` did the same again; the server's session now declares `fields_checked`, and the multiplexer looks only at what `message.check` does not prove (a host and an authority by the stricter rule of HTTP/1.1, the shape of the head, the length). `message_mux_test.zig` holds the two together: every request the model test of `message.check` makes that passes gets the same from `checkHead` scanned and not scanned. No change of behaviour.

- **2026-12-30** — Performance (server, `connections.max_memory`): the thread of a worker counts what it allocates for its connections without a locked instruction. An allocation and its free cost four before, on any thread; nearly all are made by the worker's own thread (all of them where handlers are fibers of a loop). That thread's part of a connection's count is its own (`server.Own.mine`), and its part of the worker's sum is added before the endpoint weighs it again: at the end of each callback of the worker, and with `Driver.loops` at the start of `turn`. The sum is whole at every look, as before. Other threads count as they did. **CHANGED:** `server.Options.own` is `?*const server.Own` (two numbers and `load()`), no longer a pointer to one atomic; `Own.set` is for a caller that counts in one number. `serve.Server.turn` says what a turn on another thread than the worker's costs: the sum is late, nothing is unsafe. In debug builds the engine asserts at `deinit` that every octet it counted for a connection was counted back.

- **2026-12-30** — **BEHAVIOURAL** (client): an address where the network says that nobody is no longer costs a wait. The client hears ICMP "destination unreachable" (`quicio` `Options.icmp`): an attempt that has heard nothing of its server ends when the report comes, the next address of the name begins without waiting 250 ms, and with no other address the request fails with `ConnectFailed`, where it was `Timeout` after `connect_timeout_ms`; under discovery it goes over TCP. The report takes a round trip for a closed port of a live host or a route a router lacks, and seconds for a host that is down on the machine's own network; a firewall that drops sends none, and is as before. A connection whose server has answered is never ended by ICMP. **ADDED:** `Options.connections.attempt_delay_ms` (250; below 10 is `InvalidOptions`), the time an address has before the next is tried beside it (RFC 8305 section 5). `transport.Closed` has the new value `refused`: a transport of the caller's own that switches over it needs the case.

- **2026-12-29** — Performance (session): the block of a head that a body follows stays for the header of the body's first DATA frame, when it is at most 256 octets. An answer of one frame allocated twice for its framing (the head, then the header of the body); now once. The block goes with the first `sendData` or `sendPart`, with trailers, or when the writing ends; a stream whose head is out and whose body has not begun (a tunnel, a stream of events before its first) holds up to 256 octets more until then.

- **2026-12-29** — Performance (server and client session): a field section of at most 1,024 octets that comes in one piece is decoded from the stack, so a request's head takes no block of its own; and `tellDetached` takes the connection's gate once a round to learn that no stream is detached, where it took it once for each stream. With the `qpack` change of the same day a GET of 480 octets takes 2.6 % fewer instructions and 3.4 % fewer cycles in user space (a web server on these modules, one worker, 32 connections with 8 requests each; 14 allocations a request where there were 18).

- **2026-12-29** — Tests: what a server holds is measured over an allocator that makes no small block a large one in place (`serve_harness.steady`), as `std.heap.smp_allocator`; `std.testing.allocator` does so on aarch64 now and then, and a handler took 22 to 54 KB. Ceilings grow with the size of a connection, which is larger without AES of the CPU. The sweep of a client's datagram options is skipped without TLS (`-Dprofile=small`), where it did not compile.

- **2026-12-28** — **Fix (server, `connections.max_memory`, not yet released): the buffer of a request body doubled whatever was free,** so one piece of an upload could add 512 KiB at once, and the ceiling was passed by up to 20 % by clients that uploaded near `max_body_bytes`. It grows by a quarter of the
  allowance now, and by an eighth of itself at least. Without `max_memory` it doubles as before.
- **2026-12-28** — Tests: a storm (`serve_storm_test`, `HTTP3_STORM=<ms>`), clients that do everything at once against a ceiling. SPEC says how far they pass it, and why.
- **2026-12-28** — **Fix (server, `connections.max_memory`, not yet released): a connection that is over kept two more things as long as a handler of it ran:** heads of requests that were not whole, where the server had closed it, and
  datagrams nobody had read, whoever had. The heads go now, and of the datagrams all but the newest, up to 4 KiB a request: a handler that reads on after the end may miss the older ones. Without `max_memory` all stay.
- **2026-12-28** — **BEHAVIOURAL, Fix (server, `Options.allow_connect`; by `http.mux`): a CONNECT that was answered with a 2xx is a tunnel, and no limit of a request's body holds for it any more,** as for one with `:protocol`: not `max_body_bytes`, 1 MiB by default,
  and no clock of `body_rate`. The transport is asked to keep its connection. **Nothing else of ours bounds a quiet one: a handler that wants a bound has to set it itself.** Until the 2xx is out it is a request with a body as before.
- **2026-12-28** — **Fix (server, `connections.max_memory`): what a client had sent and nobody had read stayed with its connection after the client closed, as long as a handler of it ran,** and counted against the ceiling: a client that filled its
  window, closed and came again made the ceiling close others. The server now tells the transport in the turn it hears of the end that it reads no more. For a transport of your own: `close` may come after `closed`.
- **2026-12-28** — **Fix (server, `connections.max_memory`, not yet released): a client that asks and resets at once got a handler for each request past the allowance.** One that began past it held up the next only while the client wanted
  its answer, and what a handler had of a request that was reset did not count. Now it holds up the next until its handler has returned or its first second is over, and what it has counts until it returns.
- **2026-12-28** — **Fix (server, `connections.max_memory`): where answers waited at `max_staged`, more handlers began at once than there was memory for.** Each may leave 4 KiB more past that, which the short way in `begin` did not count.
- **2026-12-28** — **Fix (server, `connections.max_memory`): what the client had acknowledged before a handler began by the short way was taken for room made since,** so one more began past the allowance.
- **2026-12-28** — **Fix (server, `session.Limits.body_rate`, not yet released): a handler that answered first and read on had no clock for the body,** so a client that sent nothing more kept its thread for ever. Its read fails now and the client gets STOP_SENDING; the answer stays.
- **2026-12-28** — **Fix (server): such a handler was also not seen as one that waits when requests without a handler had filled the shared window,** and with `unread_timeout` they did not give way to it. With `body_rate` only: without it nobody tells the server whether a
  handler that has answered still reads, and they stay.
- **2026-12-28** — **Fix (server, `connections.max_memory`): when an answer that held up the next request was given up, or its last octets went to a transport without `Caps.send_progress`, the next one did not begin** before something came from the client.
- **2026-12-27** — **Fix (`Client`): requests after an error of the client's own socket.** The error ends the client's worker, and nobody told those who asked later, or whose
  name was being looked up then: they waited for their time limit, or for ever without one. Now they get `ConnectionClosed` at once, and in the mode `.discover` they go over TCP.
- **2026-12-27** — **ADDED (`Server`): `engine.user.share_ns`,** how long a turn is at each kind of its work while there is more (`quicio.Options.share_ns`): 1 ms as before by default, 1 ns to 100 ms, anything else is `InvalidOptions`.
- **2026-12-27** — Under `connections.max_memory` (not yet released) an upload is closed no more for octets that are on their way back, nor for less than a 32nd of the ceiling (by `quic`).
- **2026-12-27** — **Under `connections.max_memory` (not yet released) handlers that wait for a thread count for all connections:** 900 clients with 32 threads held 131.8 of 64 MiB, now at most 58.1 MB. And a download the client paused does not hold up its next request, as long as handlers and their answers are within half of the allowance.
  **ADDED:** `server.Soon` and `server.Options.soon`, for a caller that drives `ServerConnection` itself with a `ceiling`.
- **2026-12-27** — **ADDED (`Server`): `connections.max_memory`,** the most all connections of a worker may hold together, 0 (none) by default. A connection may hold an eighth of what is free; past that its requests begin one at a time. Those that wait for a handler may hold a quarter of it, and four small ones in any case; the newest past that get H3_REQUEST_REJECTED, and their client may send them again. Datagrams nobody has read go first, and a lost request gives back at once what its handler has not read. From half
  of it on nothing is kept ready that cannot go soon, with next to nothing free new clients are refused, above it connections are closed with H3_EXCESSIVE_LOAD for request octets nobody has read, those with the most first. `Stats.transport.memory_held`, `memory_refused`, `memory_closed`.
  `server.Options.ceiling` and `own`, `rejected` (requests rejected for memory; `Stats.rejected` of `Server` has them too), `ServerConnection.queued` (`Queued`), `server.waiting_aside`, `server.handlerOwn`, `Session.stream_size` and `Session.nth`: for a caller that drives `ServerConnection` itself. An idle connection needs its state and 16 KiB: see `max_memory` for how many have a place.

- **2026-12-27** — **ADDED: figures of a connection.** `Server.connectionInfo(req)` gives a handler round trip, window and counters of its connection
  (`http3.ConnectionInfo`, which is `quic.connection.Info`), read by the worker during the call; `ServerConnection(T).infoOf(req)` and `awaitInfo`, `askInfo`, `takeInfo` for a caller that drives the connection itself. A transport offers it by a `pub fn info`.
  `Client.stats().transport` (`client.Traffic`): packets and octets both ways, losses, datagrams the kernel dropped.
- **2026-12-27** — SPEC has a section "Performance": the server side measured against nghttp3 1.20.0, 0.20 to 1.09 times its time in `Session`.
- **2026-12-27** — One block for the headers of all DATA frames a `sendData` writes, not one for each: an answer of 64 KiB in `Session` takes about 4 % less time.
- **2026-12-27** — **Faster large answers (server):** what a handler wrote waits in blocks of at most 16 KiB instead of one that grows, so no memory is mapped and unmapped for each answer. An answer of 64 KiB takes a ninth of
  the time it took; the octets sent are the same, and what was written is still zeroed before a block goes back. A stream with nothing to send keeps no block any more. **ADDED: `Session.sendPart`,** `sendData` for octets that lie in pieces.
- **2026-12-27** — **Faster check of a field section** (`message.check`, what is read and what is sent), with the same verdict on every section: values are scanned 16 octets at a time, names looked at
  by their length and a table. A request and its answer in `Session` take about a quarter less time.
- **2026-12-27** — **BEHAVIOURAL (server): a client that acknowledges no octet of any answer for a `write_timeout`, while some are out, has its connection closed** with H3_EXCESSIVE_LOAD. Before, one answer was reset after `write_timeout`, or after `delivery_timeout` if the transport had it whole, and the next one
  began and was held as long. With and without `max_memory`; `write_timeout = 0` turns it off. A client that withholds only credit loses the answer, as before. `transport.SendProgress.out_all` (0 by default) says what is out: a transport of your own that leaves it 0 keeps the old behaviour.
- **2026-12-27** — **BEHAVIOURAL (server): `write_timeout` and `delivery_timeout` count only time in which the client holds the answer up.** An answer that waits for its turn behind another one of the same client was
  reset after `write_timeout` though the client read as fast as it could; now all answers of the connection are judged together while one waits. An answer the client gives no credit for is late as before.
- **2026-12-27** — **ADDED: `transport.Caps.send_progress`** (false by default) and with it `sendProgress(StreamId) ?transport.SendProgress`: what the peer acknowledged of a stream, and whether the rest waits for its turn or for
  the peer. A transport without it works as before, and there every answer is judged by itself.
- **2026-12-27** — **ADDED (server): `session.Limits.body_rate` and `server.Options.write_rate`,** octets a second, 0 (off) by default. With them `body_timeout` and `write_timeout` are windows, and one octet
  now and then does not renew them: a body has to bring the rate while somebody waits for it, also one that a handler reads as it comes, which had no limit here; an answer is late when the client acknowledged less than
  the rate and less than what there was when the window began, also when the transport has all of it (`delivery_timeout` is not used then). The stream is reset, the connection goes on. `body_rate` is the rule of `http.h2_server.Limits.body_rate`; a `Session` used without the server does not look at it. While octets of another request are held back here a body is not judged, for `unread_timeout` at most in a window: one that brings less than the rate only because those fill the shared window is ended after that and one window. A handler that begins to wait while the owner is at work has its clock as well: the owner comes back for it.
- **2026-12-27** — **`Admission.proved` (not yet released):** it names the first address the client proved. A client whose address changed during the handshake and that proves none is ended after another `handshake_timeout_ms`.
  Documented: a client that came back from any Retry, also one the server sent by itself, has `Client.proved` in `admit` and is counted there; the gate of the README counts in both places.
- **2026-12-27** — `AddressCheck.retry_from`, not yet released: from 2000 handshakes under way on every new client is asked, whatever it says. `stats().transport.unproved_octets_*` count headers where the limit does.
- **2026-12-26** — **ADDED (`Server`): `Options.address_check`** (`http3.AddressCheck`: `retry_from`, `unproved_factor`) and `Server.setAddressCheck`, which changes it while the server runs: from how many handshakes
  under way new clients prove their address first, or always, and whether an address gets 3, 2 or 1 times what came from it before. The defaults are as before.
- **2026-12-26** — **ADDED (`Server`): `Admission.proved`,** told once when a client that was accepted with an unproved address has proved it; false ends the connection. Limits by address no longer need the round trip of `.prove`.
- **2026-12-26** — **ADDED (server): `server.Options.request_idle_timeout`:** a connection without a request for so long is drained, whatever PINGs come. 0, off, by default.
- **2026-12-26** — **ADDED (`Server`):** `Options.Connections.migration` and `Options.engine.user.gso`, both on as before; `stats().transport` has `retry_handshakes`, `unproved_octets_received`, `unproved_octets_sent`.
- **2026-12-26** — **BEHAVIOURAL**, by `quic`: another port of a client's address has the ordinary limit during the handshake, a datagram of fewer than 43 octets gets no stateless reset, and a token for later visits is given only for a proved address.
- **2026-12-26** — **ADDED (`Client.move`, not yet released):** it returns `Moved`, how many connections moved and stayed.
- **2026-12-26** — **ADDED (`Client`): `move`** with `MoveError`: after a change of network the HTTP/3 connections and the
  requests under way go on from another socket.
- **2026-12-26** — **BREAKING** for an exhaustive `switch` in `server.Options.on_detached`: `server.DetachedEvent` has
  the new tag `room`, told after a `Detached.push` said `WouldBlock`, when the response has room for that push again.
- **2026-12-26** — **ADDED: HTTP datagrams** (RFC 9297) for requests of extended CONNECT: `server.Options.datagrams` with
  `Server.datagrams(req)`, `client.Options.datagrams` with `Client.datagrams(&response)`, `http3.capsule` for the same over
  the stream, `error_code.datagram_error`. Off by default. **BREAKING** for who drives `session.Session` or writes a
  transport: the event union has the new tag `datagram` (with `session.Limits.datagrams`), `transport.Caps` has
  `datagrams`, false by default, and with it four functions to implement. A server holds at most
  `datagram.Options.connection_octets` unread for a connection.
- **2026-12-26** — **Fix:** a `STOP_SENDING` that a write inside `Session.next` found first was never told, and a
  detached response stayed until `write_timeout`. A `Detached.push` that can never fit (`max_staged` below
  `max_staged_stream`) says `Overloaded` instead of `WouldBlock`.
- **2026-12-26** — **ADDED (server): extended CONNECT of any protocol the server names** (RFC 9220): `server.Options.connect_protocols`.
  A handler sees `Request.connect_protocol`, accepts with `ResponseWriter.upgrade` and has the stream both ways; a protocol not named
  gets 501. Empty by default. The client could ask for any name already (`RequestOptions.upgrade`).
- **2026-12-26** — **ADDED (`Server`): `Options.host_key`,** one secret from which the keys of stateless resets and address
  tokens are derived, so that after a restart old clients are reset at their next request and their tokens taken. Null (as before): drawn.
- **2026-12-26** — **ADDED (`Server`): figures of the transport in `stats`:** `transport.sent`, `received`, `lost` (packets),
  `octets_sent`, `octets_received`, `handshakes`, `handshakes_done`, `handshakes_refused`, `retries`, `resets`, `bad_tokens`,
  `token_handshakes`, `kernel_drops`, `no_room`. Sums over the workers that keep what closed connections did.
- **2026-12-26** — **BEHAVIOURAL** (none of it in a release yet)**:** `Admission.Client.proved` is true only for a client that has just come back from a
  `.prove`, not for one with a token of an earlier visit, which others can send too. With `Driver.loops`, `wait` returns only after a stop or
  an error, also when no loop has attached yet; after it `attach` gives the new error `Stopped`. `turn` for a worker that is not
  attached panics in every mode. A stop is faster when nobody is there any more (`quicio`).
- **2026-12-26** — **ADDED (`Server`): `timeLeft`**, what is left of the `until` of a turn, for loops with relative timeouts.
- **2026-12-26** — **ADDED (`Server`): a loop of the caller's can drive the workers.** `serve.Options.driver = .loops`, then `attach`, `turn` and
  `now` in place of `start`: a turn never blocks and says what to wait for. Each worker may have a dispatcher of its own, whose
  handlers may be fibers of the loop's thread. The server makes no thread then.
- **2026-12-26** — **ADDED (`Server`): `serve.Options.admission`** is asked about each new client before it costs anything: accept (with a TLS
  configuration and a token of its own), refuse, let it prove its address, ignore; and is told when nothing of an accepted
  one is left. `Server.peerOf` tells a handler the name its client asked for, its certificate, cipher suite and that token.
- **2026-12-26** — **BREAKING:** `serve.StartError` has `InvalidOptions`, for a server whose `driver` is `.loops`.
- **2026-12-25** — **ADDED (`Server`):** a dispatcher of the caller hears of the end of each handler (`http.mux.Dispatcher.finished`).
- **2026-12-25** — **BEHAVIOURAL, SECURITY (defence in depth, server):** a `:path` with a `#` in it is malformed (H3_MESSAGE_ERROR), as in
  `http`; `%23` is data.
- **2026-12-25** — **Fix (in `http`):** `ResponseWriter.commitHead` sends the head at once, and `flush` gets through response compression; live tests for both here.
- **2026-12-25** — **ADDED (`Client`): `http.Client.RequestOptions.addresses`**, and whether HTTP/3 works is remembered for each such list
  apart: one without it takes it from nobody else. The connection goes to the addresses the caller gives, over HTTP/3 and over TCP, without
  a lookup or a question to the DNS; an `Alt-Svc` or HTTPS record that leads elsewhere is not followed. A connection made so serves only
  requests with the same list, and none without one.
- **2026-12-25** — **BEHAVIOURAL (fix, server): `Options.http.compression` alone compresses.** It did nothing, without a word, unless
  `gzip_scratch` was set as well, which nobody used. Whoever set only the first now sends gzip to clients that accept it, as
  `http.Server` does.
- **2026-12-25** — **BUG FIX (`Client`): interim responses (103 Early Hints) reach `http.Client.RequestOptions.interim`** over HTTP/3, too, as over
  HTTP/1.1 and HTTP/2, where they were dropped without a word.
- **2026-12-25** — **ADDED (`Client`): discovery by DNS** (HTTPS records, RFC 9460). With `Discovery.https_records`, a function
  that asks the DNS, the first request to an origin can go over HTTP/3; an answer that does not come costs it at most 50 ms and
  a second lookup of the addresses. A place it names need not have the name of a host (`_8443._https.a.example`). Off by default, and
  then nothing changes. New: `client.Options.HttpsRecords`,
  `client.HttpsAnswer`. `dns` is a dependency of the tests alone.
- **2026-12-25** — **ADDED (`Client`): IPv4 and IPv6 in turn, for ten minutes the address that answered last in front** (RFC 8305, RFC 6555
  section 4.2). The addresses of a name are sorted by RFC 6724 and tried with the families taking turns, where they were tried as the
  lookup gave them, all of one family first; the attempts that lost are closed as soon as one address is up, where they went on until
  their time was over; and the addresses not tried yet are tried also when the request has gone over TCP meanwhile, unless another
  request needs their place at the limit of connections. A server that has an IPv6 address and does not answer there is reached 250 ms
  later than before once in ten minutes, and at once in between, with early data where that is on. New dependency: `netaddr`.
- **2026-12-25** — **BUG FIX** (`Client`, not in a release yet): a request that was canceled, or whose time was over, before
  the thread of the connections had seen it kept every later request to the same origin from getting a connection, until the
  client's end. Also: an alternative that answered 421 is left alone for `broken_ms`, where the origin's next answer over
  TCP brought it back at once; one that ends its connections before any answer is no longer taken for good again at the next
  handshake, and after three such connections whoever still waits gets an error, or goes over TCP; and a connection that
  comes up in the moment it is given up for another address takes no requests.
- **2026-12-25** — **BEHAVIOURAL (fix, server): uploads that wait for a handler no longer stop the ones that have one.** Their
  octets could fill the connection's window, which began with 1 MiB for up to 100 streams of 256 KiB, and then nothing
  moved until `unread_timeout` (60 s) rejected them. A stream begins with its share now, seven eighths of
  `connections.max_connection_window` / `limits.max_streams_bidi` (143 KiB at the defaults, at most 256 KiB), and the
  connection with 8/7 of the sum of all shares, so that nothing depends on a client that says it is blocked. A
  `max_connection_window` with less than an octet for each stream is `InvalidOptions`.
  **Memory:** a client can have `max_connection_window` (16 MiB) of octets nobody reads lie at the server at once; before,
  that window had to be read open first. 0-RTT with a ticket of before the update is refused once, since the first window
  of a stream is smaller.
- **2026-12-25** — **BUG FIX** (`Client`, not in a release yet): a request could wait without an end when the connection it
  waited for ended without taking it (a server that says GOAWAY at once), and a new connection was made each time. After
  three it gets an error, or goes over TCP; between them its clocks run. Under discovery a server that rejects a request
  twice, or ends its connection before any answer, is left alone for `broken_ms` (the rejected request goes over TCP if it
  can be repeated); at the limit of connections a request falls back after `fallback_ms`; an `Alt-Svc` in a 421 is not
  taken; and the answer that refuses a tunnel is read under `body_read_timeout_ms` again.
- **2026-12-25** — Internal: the priority of RFC 9218 (type, parser, order) comes from `http.priority`, which HTTP/2 uses too.
  `transport.Priority` keeps its name and its form.
- **2026-12-25** — **ADDED (client):** a request that goes over TCP takes `http.Client.RequestOptions.interim` and
  `whole_server` (`OPTIONS *`) with it.
- **2026-12-25** — **ADDED: WebSocket over HTTP/3 (RFC 9220), server and client.** `server.Options.websocket` (off by
  default) announces `SETTINGS_ENABLE_CONNECT_PROTOCOL` and takes an extended CONNECT, which the handler sees as over the
  other two protocols of `http`; the idle timeout does not end a connection with one open whose client is there.
  `Client` carries `http.Client`'s `RequestOptions.upgrade` where the server offers it, else over TCP. In the session:
  `Limits.connect_protocol`, `Session.offersConnect`, `:protocol` in `message`. **BREAKING for an own transport** (not in a
  release yet): it needs `keepAlive(on)`.
- **2026-12-25** — **BUG FIX** (`Client`, not in a release yet): `trust = .insecure` takes a certificate of any name, as it
  says; it still compared the name. Such a connection leaves no ticket behind.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** a test of `Client` froze its scripted server before that one was
  done with the connection before, and then waited for ever; the harness counts the connections it has forgotten.
- **2026-12-25** — **BEHAVIOURAL** (`Client`, not in a release yet): a server may have 8 unidirectional streams open
  at once instead of 3, room for streams of reserved and extension types (RFC 9114 section 6.2).
- **2026-12-25** — **Fix** (`Client`, not in a release yet): `Response.trailer` could answer null for a trailer that
  was on its way, when the answer declared its length: the body ends with the last octet of that length, the
  trailers come behind it. It now waits for the end of the stream, at most `body_read_timeout_ms` and once for a
  response; with no such limit (the default) as long as the connection lives.
- **2026-12-25** — **ADDED, BEHAVIOURAL** (`Server`): a client may have 8 unidirectional streams open at once instead
  of 3, settable as `serve.Options.connections.max_streams_uni` (under 3: `InvalidOptions`). Room for streams of
  reserved and extension types (RFC 9114 section 6.2).
- **2026-12-25** — **ADDED:** `Client`: HTTP/3 behind `http.Client` (`Client.roundTripper` for its `Options.round_tripper`),
  one connection for each origin, bodies streamed both ways, resumption by ticket, 0-RTT when asked for, and discovery
  by `Alt-Svc` with TCP as the way back (Linux). The module now depends on `tlsclient` and `deadline` too; who uses only
  a session or the server compiles neither the client nor these.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** tests of `Client` (content, life of connections, discovery), and what
  they found in it before any release: a connection attempt in the way of the next address at the limit of connections, a
  request that waited for ever for a place, the reason given for a request cut by the end of its connection, one
  unsendable request that marked its server as broken. Addresses without a route are skipped at once.
- **2026-12-25** — **BUG FIX** (`Client`, not in a release yet): a request whose early data was not taken could keep
  all requests to its origin waiting when that connection took none after it; an early request did not fall back to TCP
  when no connection came. `alt-svc` in several lines is read as one list.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** the transport over a connection of `quic` moved to `carrier.zig`,
  unchanged, so that a client can share it.
- **2026-12-25** — **ADDED:** `Server`: HTTP/3 at a UDP port, with the handlers of `http` on a pool of threads, 0-RTT,
  a graceful stop and counts (Linux). `altSvc`, the header by which the other two protocols name it. `connectionOf`, by which
  a handler that leaves its answer open finds it again in `on_detached`. The module now depends on `quicio`,
  `workerpool`, `tlsserver` and `tlsresume` too; who uses only a session compiles none of them.
- **2026-12-25** — **BEHAVIOURAL:** `ServerConnection` answers a request that came in early data (0-RTT) with 425 when
  its method is not safe (GET, HEAD, OPTIONS, TRACE and QUERY are), and no handler sees it: whoever recorded it could
  send it again. **ADDED:** `server.Options.early_unsafe`; `.serve` is what was before.
- **2026-12-25** — **ADDED:** a handler's `ResponseWriter.sendInterim` (`103 Early Hints`, `100 Continue`) goes out ahead
  of the response. One that is larger than the client's `SETTINGS_MAX_FIELD_SECTION_SIZE` is left out.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** follows `http.mux`, which now counts a streamed body against its
  declared `content-length` as well. The requests of `http.mux_scenarios` have more of them with a length that is wrong,
  and run over HTTP/1.1 too.
- **2026-12-25** — **BEHAVIOURAL (fix):** a request whose head does not come within `head_timeout` is reset with
  H3_REQUEST_REJECTED, not H3_REQUEST_CANCELLED: no application has seen it, and the client may send it again
  (RFC 9114 section 4.1.1).
- **2026-12-23** — **BUG FIX:** a client was told the end of a request twice, as `reset` or `end` and then as
  `failed`, when a GOAWAY that did not take the request came behind that end while the request was still being sent.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** tests of the server that wait for a thread give up after
  20 s and say how things stand, not after a number of turns; one runs an owner that sleeps until it is woken.
- **2026-12-23** — **BUG FIX:** `ServerConnection` cancelled a request after 10 s whose head was cut in two by
  a window the server itself kept shut (octets of other requests that wait for a handler). `head_timeout` stands still
  now while octets are left in the transport, for `unread_timeout` at most. **ADDED:** `Session.holdHeads`, for a
  server that leaves octets in the transport.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** three thread tests of the server that assumed an
  order wait for what they need, and `HTTP3_LATE=<n>` makes the handlers of the tests late on purpose.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** statements of `ServerConnection` that no test could
  tell from their absence are gone; more tests, among them each call `http.mux` makes, one by one.
  A push to a response left open takes a block of 256 octets where it took one of 2 KiB.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE** (code of this section): in `ServerConnection` a
  request that waited too long for a handler can no longer get one after it was rejected as not
  processed; an answer with `connection: close` stops the upload behind it, so the drain ends;
  half of a turn is kept for bodies.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** the requests that every protocol of `http.mux`
  answers alike run over `ServerConnection` too, beside a real HTTP/2 run of each; a 431
  carries the fields of every answer (`date`, `server`, `alt-svc`).
- **2026-12-23** — **ADDED:** `ServerConnection(T)`, the server side of one connection:
  handlers `fn (*Request, *ResponseWriter)` of `http` run over HTTP/3 as they do over
  HTTP/1.1 and 2, on threads or fibers, with streamed bodies, trailers, responses that stay
  open, back pressure and draining. Over any transport of the contract; it brings no socket,
  timer or listener. The module now depends on `http`; `session.zig`, `message.zig` and `transport.zig` do not import it.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** the owner's loop is described as it has to
  be: `event` has the last word, also after a `next` that gave null. A loop that stopped
  when both had nothing could leave octets in a transport that receives for all streams at
  once. `.head`'s `end` is described once. **ADDED:** `Session.priorityOf`, `Session.sending`.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** the session's fuzz harness also puts a
  server with a QPACK dynamic table against bare octets, heard partly after a close.
- **2026-12-23** — **BUG FIX:** `Session` forgets the PRIORITY_UPDATE of a request whose head
  was never read; `max_priority_updates` of them made it drop every later early one.
- **2026-12-23** — **BUG FIX:** `Session`: what was sent of its QPACK and control streams is
  freed also while something is still waiting; a slow peer made the buffer grow without end.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** the SPEC and the declarations say what an
  error of `sendData` may leave owed, that an untaken answer has no clock, and what `.head`
  with `end` does not promise.
- **2026-12-23** — **BUG FIX:** `Session`: a write the transport refuses as stopped ends the
  writing there and tells `.stopped`. Before, the session waited for a `stop_sending` that
  could have gone by already (a stream accepted late), and the stream stayed for ever.
- **2026-12-23** — **BEHAVIOURAL:** `Session.readBody` goes on over the DATA frames that
  follow while `out` has room, so a body cut into tiny frames no longer costs a turn of
  `next` per frame.
- **2026-12-23** — **BUG FIX:** `Session`: a refused CONNECT may have trailers (the client
  closed the connection with H3_FRAME_UNEXPECTED); a finished answer is no longer reset when
  the client resets only its request.
- **2026-12-23** — **BUG FIX:** `Session` with a QPACK dynamic table: after the peer closed,
  acknowledgments waiting to be sent no longer drop the heads and trailers read then (their
  memory was lost too). After a close of its own the session tells no `.head`.
- **2026-12-23** — **BUG FIX (security):** `Session`: a message the server gives up because of
  what the client sent counts against `Limits.resets` like the client's own reset. Before, a
  client could start handlers without end by sending requests the server had to reset
  (MadeYouReset, CVE-2025-8671).
- **2026-12-23** — **BUG FIX:** `Session`: a lack of memory while a head or trailer section
  is queued no longer leaves the QPACK encoder counting that section as sent.
- **2026-12-23** — **BUG FIX:** `Session`: a PRIORITY_UPDATE that arrives before the
  request's head is read is no longer overwritten by the head's `priority` field.
- **2026-12-23** — **BUG FIX:** `Session` applies `body_timeout` to a request whose trailers
  wait for the QPACK table; such a stream had no clock and was held for as long as the
  connection lived.
- **2026-12-23** — **BUG FIX:** `Session`: an error of the peer found in what had arrived
  before the peer closed now ends that stream (`.failed`). Before, a message cut inside a
  frame got no event at all, and octets behind or inside a forbidden frame were read on, so
  that `.head`, `.body` or `.goaway` could come out of them.
- **2026-12-23** — **BUG FIX:** `Session.sendData` no longer returns an error after it
  took a part of the octets (a caller offering them again sent them twice): it returns
  how many it took.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** more tests of the session: refused
  early data, ends of streams and connections, the clocks, lack of memory, and the
  field and message parsers at their bounds.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** `Session` loses statements that
  changed nothing: its own timer and queue counter (`next` and `nextDeadline` now read
  the clocks of the streams alone), and state set again where it already stood.
- **2026-12-23** — **BUG FIX:** `Session` enforces `body_timeout` on a request whose
  trailers waited for the QPACK table for longer than the timeout; before, such a
  stream was never timed out and `nextDeadline` kept returning a time already past.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** the session is tested against
  frames written by another implementation, quic-go.
- **2026-12-23** — **ADDITIVE:** `Limits.max_decoder_backlog`, the QPACK
  acknowledgments a peer may leave untaken. An idle session takes under 1 KiB: the
  QPACK decoder is made only with a dynamic table or instructions from the peer.
- **2026-12-23** — **ADDITIVE:** `Session(T)`, HTTP/3 over a transport for both sides:
  control and QPACK streams, frames, field sections, SETTINGS, GOAWAY, priorities,
  bounds on what a peer can cost. New dependency: `qpack`.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** less code in the test session, more
  tests of it.
- **2026-12-23** — **BEHAVIOURAL, not breaking:** the contract's rules say more of a
  session: take octets aside also while waiting for `writable` and whatever the
  caps say, bound by its own clock how long octets stay unread, bound what is
  lent, open the first streams when the limits are known.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** the test session asks and answers
  at both ends, echoes, and gives up what nobody reads.
- **2026-12-23** — New module (ADDITIVE): `transport`, the contract a QUIC
  transport has to meet to carry HTTP/3, with a compile-time check; no HTTP yet.
