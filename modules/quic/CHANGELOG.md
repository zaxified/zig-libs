# `quic` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-01** — **CHANGED (CUBIC and NewReno on slow paths):** after slow start the pacer's bucket is ten datagrams
  only as far as they are no more than 20 ms of a window per round trip, two datagrams at least; BBR has had that bound
  since 2026-12-31. On the simulated link of 1 Mbit/s with a queue of one bandwidth delay product the bursts of an
  application lose 9 to 10 of 400 packets under CUBIC and 13 to 16 under NewReno (23 both). Above 4.8 Mbit/s (datagrams
  of 1200) nothing changes, nor does slow start. How near the window a refusal of the pacer counts for its growth is
  ten datagrams as before. SPEC, *BBR*, at low rates.
- **2027-01-01** — **NEW (a classic ECN queue is noticed, with `Config.marks = .l4s`):** a queue of RFC 3168 marks a
  packet where it would have dropped it, and a sender that answers by the share of marks takes the link from the flows
  beside it: 3 to 13 % were left to CUBIC or NewReno on the simulated link. BBR with marks the L4S way now counts the
  packets that waited long and came without a mark against the marks (`classic_queue.zig`), and answers each mark with
  70 % of the window while the first are more; the other flow then has 24 to 44 %, about what it has beside BBR with
  classic marks. Packets go on as ECT(1). This is the detection RFC 9331 §4.3 (3) requires on the open Internet, with
  limits: where a flow's fair share is below half a megabit or so a classic queue is not told, and a path with 10 ms
  of jitter of its own is taken for one. All of it was measured on simulated links. The model
  grew from 512 to 536 octets; `congestion.Acked` has `path_rtt`, `Rtt` has `latestWithout`. Without the option nothing
  changes. SPEC, *Which kind of queue it is*.
- **2027-01-01** — **NEW (a client's check of the server's chain, made elsewhere):** with
  `tlsclient.quic.Options.chain_elsewhere` in a client connection's TLS options, `Connection.notice` gives the new
  `Notice.chain_needed` when the server's flight is here and the path of its chain to a root is still owed.
  `Connection.chainRequest()` gives what is to be judged, `tlsclient.quic.checkChain` judges it on any thread, and
  `Connection.provideChain(&verdict)` (or `chainFailed()`) goes on: `connected`, or a close with the alert the check
  in the handshake gives. Nothing of the client's last flight goes out before the verdict; the handshake timeout
  holds meanwhile, and the TLS state stays until the answer. Also `handshake.Progress.chain_needed`,
  `Handshake.chainRequest`, `chainOwed`, `provideChain`. Without the option nothing changes. **BREAKING only for** an
  exhaustive `switch` over `connection.Notice` (one new member; a caller that never sets the option can leave its
  arm empty). SPEC, "A chain that is judged elsewhere".
- **2027-01-01** — **NEW (a share of the handshakes for one host; CHANGED default):** one host that answered every
  Retry and then said nothing (some 400 Initials a second) filled `drop_from` within the handshake timeout, and from
  then on no new client was answered, whoever it was (exposure audit of 2026-12-31). New
  `endpoint.Config.handshakes_per_address: ?Load`: what the clients of one host (an IPv4 address or an IPv6 /64, at any
  port) may have of the handshakes under way, those that wait for `accept` included, in handshakes and in the octets
  they hold. Null, the default: a quarter of `drop_from`, one handshake at least. From there on the host's new clients
  are not answered, as past `drop_from` (`Stats.dropped_address`, counted in `dropped_full` too), and the rest stays the
  others'. Counted are clients whose Initial brought a token, of a Retry or of an earlier visit; an address that
  proved nothing can be forged and has `retry_from` for its bound. **What changes for a caller:** a server whose
  clients all come from one address (a load generator, a proxy in front of all clients) and that has more than a
  quarter of `drop_from` in handshakes at once sets `handshakes_per_address` to a number of its own, or to
  `.{ .handshakes = 0, .octets = 0 }` for no share. 16 KiB more in an `Endpoint`, nothing allocated.
- **2027-01-01** — **FIXED (a server that found fault in an honest client):** `Endpoint.accept` returns `Junk`, and
  makes and says nothing, when what waited authenticates as Initial packets but brings no octet of a ClientHello. A
  server that had given a handshake up (its first flight arrived after the handshake timeout) got the client's answer,
  an ACK and padding with the Retry's token still good, as the first datagram of somebody new: it made a connection,
  found an ACK of packets it never sent, closed with PROTOCOL_VIOLATION and kept the connection through its closing
  period. Found by the endpoint's fuzz driver (seed 8899 of a run from 7000; the routine 120 seeds do not reach it).
  A forged Initial without CRYPTO now costs a decryption and no state, where it cost a closing connection and an
  answer. `AcceptError.Junk`'s meaning is wider by that; callers that treat it as ordinary need no change.
- **2027-01-01** — **NEW (marks the L4S way, with BBR):** `Config.marks` and `Recovery.Options.marks`
  (`congestion.Marks`: `classic`, the default, or `l4s`). With `l4s` under BBR packets leave as ECT(1) (RFC 9331), the
  peer's ECT(1) count is the one validated, the model answers the share of CE marks once per round trip in place of
  70 % of the window per marked round trip (`Bbr.onCounts`; a third of the smoothed share off what may be in flight,
  half a round trip marked while probing ends the probe, two such round trips end Startup), and the pacer's bucket is
  a millisecond of the rate, one datagram at least. On the simulated link of 10 Mbit/s with a queue that marks from
  one packet waiting, one flow keeps 95 % of the link (classic 16 %), from two packets 97 to 98 % (83 %); two flows 30
  to 33 % each (9 %). Where nothing marks it costs what the small bucket costs: 81 % instead of 84 at 1 % random loss,
  52 % instead of 58 at 2 %. **For networks known to mark the L4S way only**: the detection of a classic ECN queue
  that RFC 9331 §4.3 requires on the open Internet is not there, and nothing was run through a real L4S queue (SPEC,
  *Marks the L4S way*). With another controller the option changes nothing. **CHANGED:** `Pacer.setRate` takes an
  optional quantum (null: a millisecond of the rate, one datagram at least), `Controller.sendQuantum` is null for a
  BBR that answers by share, `recovery_path.EcnState.mark` became `marks` (a bool; the codepoint is the recovery's),
  `PacketSpace.ect0_sent` and `ect0_seen` are `ect_sent` and `ect_seen`, the flag `ect0` of a sent packet is `ect`.
- **2026-12-31** — **CHANGED (BBR on slow paths):** under BBR the pacer's bucket is ten datagrams only as far as they
  are no more than 20 ms of the pacing rate (`pacer.burst_ms`), and the model's send quantum where that is more
  (`Controller.sendQuantum`, `Bbr.sendQuantum`; `Pacer.setRate` takes it). Ten datagrams at once are a tenth of a second
  of a link of 1 Mbit/s, and after every pause of the application they left back to back: on the simulated link of
  1 Mbit/s the bursts of an application lost 78 of 400 packets at a queue of one bandwidth delay product, now 6, and
  the longest queue fell from 13 packets to 6. From 4.8 Mbit/s up nothing changes (the figures of the bottleneck at
  10 Mbit/s are the same, six seeds). The send quantum alone was measured too and not taken: it cost 6 to 9 points of
  the link at 1 to 2 % random loss (SPEC, *BBR*, at low rates). CUBIC and NewReno keep their ten datagrams (backlog).

- **2026-12-31** — **CHANGED (memory):** a client whose TLS options name a session cache frees its TLS object when the
  handshake is confirmed, as every other connection does, and reads the server's tickets with a reader of 3.4 KB
  (`handshake.Tickets`, on `tlsclient.quic.TicketReader`) in place of the 52 KB object and its 20 KB of buffers that
  stayed for the connection's life. Tickets go into the cache as before, one that was half read at that moment
  included, with the same date and the same errors. Without memory for the reader the connection goes on and keeps no
  ticket. A NewSessionTicket of more than 2,560 octets is passed over unread (no session keeps one that long).
  `Handshake.wantsTickets` is gone, `Handshake.tickets` makes the reader.
- **2026-12-31** — **ADDED:** `Connection.signatureFailed()`: whoever was asked for the signature of a handshake
  (`Notice.signature_needed`) cannot make it, and the connection ends with the alert internal_error (0x150), as
  after a signature that is wrong. It does nothing when no signature is awaited or the connection is over. With
  `tlsserver.Config.sign_elsewhere` the notice comes for a key the configuration holds as well, and
  `signatureRequest().key` names it; nothing changes without that option.
- **2026-12-31** — **ADDED:** `Config.ack_frequency.ask_delay` (false by default): a peer that takes ACK_FREQUENCY
  (draft-ietf-quic-ack-frequency-14) is asked to let an acknowledgement wait a quarter of the smoothed round trip,
  never less than its `min_ack_delay` nor more than the `max_ack_delay` it said, and again when that moved by half.
  The probe timeout counts with the longest delay the peer may still use (§7 of the draft): the longer of the
  delay before and the one asked from the moment a frame leaves, the newest frame's once it is acknowledged. On
  the bench the lost last packet of an answer came again after 22.0 ms instead of 49.6. **CHANGED** for a peer that
  has sent an ACK_FREQUENCY frame: an ack-eliciting packet that comes when no ACK frame of ours was written for
  longer than the smoothed round trip, or than the delay it asked for where that is longer, is acknowledged at
  once (§6.1); a peer that sent none is acknowledged as before. A client that moves to another address says
  IMMEDIATE_ACK in the first packet from there that asks for an acknowledgement, to a server that sent
  `min_ack_delay` (§8.4), and an end that asked for anything asks again when the path in use is proved. `Recovery`:
  `ackFrequency` takes the time as its second argument, and `setPeerAckDelay(ns)` is new. An idle connection holds
  16 octets more (8,715 at a client; the bound a test holds is 8,768).
- **2026-12-31** — **ADDED:** `UsedTokens.adopt(buckets, id)` takes up a table of used address tokens as it is,
  under the ID its tokens carry, where `init` empties one and draws a new ID: for a table that outlives the process
  (a file mapped into every server process of a host), so that a token given before a restart proves its client's
  address once after it, whichever process sees it. Nothing is checked or emptied; memory that may have lost
  writes must not be taken up, because a lost entry makes a used token new again. And `Endpoint.workerOf(dcid)`:
  the worker of the group that a destination connection ID names, this one included, for whoever reads one socket
  for several endpoints and places a datagram before any of them sees it. No behaviour changes.

- **2026-12-31** — Fix: a burst of loss at a full queue was taken for a path that carries less, and the datagram size
  went back to 1200 octets for a minute. The rule counted six large packets lost with no later large one
  acknowledged, and gave its verdict when a short datagram behind a dropped batch was acknowledged, before the large
  ones under way had the time to arrive. Now one of the six has to have been sent when the first was known to be
  lost. Found over a link of 100 Mbit/s with a queue of 200 packets (`quicio`'s `tools/link.zig`): 5 of 43 downloads
  with CUBIC ended slow start that way, and sent 34,600 packets instead of 28,600 for 40 MB.

- **2026-12-31** — **BEHAVIOURAL:** a stream holds up to two congestion windows of unacknowledged and unsent octets
  where that is more than `streams.Config.send_stream_cap`, as far as the peer's credit for the stream lets them go;
  `send_conn_cap` and the endpoint's allowance bound the connection as before, and a stream whose peer gives no credit
  holds the cap and no more. Found on a link with netem between network namespaces (`quicio`'s `tools/link.zig`):
  with the cap alone one stream sent 256 KiB in a round trip whatever the link carried (4 MB over 10 Mbit/s and a
  round trip of 300 ms: 6.6 to 6.7 s, quic-go 5.0 to 5.3 s; now 5.5 to 6.1 s), and what each acknowledgement freed went out
  as it came, in datagrams that were not full (40 MB over 100 Mbit/s: 37,600 packets of 1,090 to 1,313 octets, now
  28,300 of 1,451). In the simulation 10 MiB over a round trip of 100 ms take 1.26 s instead of 4.56 s. What it
  costs: a megabyte asks the allocator 316 times instead of 149 (the pool keeps 128 KiB free), and one answer of a
  client that took fast and then acknowledges little can hold what before took sixteen.

- **2026-12-31** — **NO CONSUMER-VISIBLE CHANGE:** tests for the rules of the BBR model that the links held against
  ngtcp2 do not come by one at a time (in `congestion_bbr.zig` and `delivery_rate.zig`, beside the code they call),
  after a mutation run; two statements without effect removed (`Bbr.onPacketLost` copied a window that a lost packet
  does not change, `Path.pacerHeldBack` returned early for BBR, which reads nothing of what it sets).

- **2026-12-31** — Fix: after `handleTimeout`, `nextTimeout` could name a time that had passed, with the connection
  still open. The idle timeout is never less than three probe timeouts of the path in use; when a path with a long
  round trip was given up for want of proof and the path before taken again, the timeout could be over at that
  moment, and only the next call ended the connection. It ends in the same call now (`Closed.idle_timeout`). A
  caller that arms its timer from `nextTimeout` was told to fire at once and lost nothing but that call. Found by
  the connection fuzz driver (seed 30682); the test is in `connection_paths_test`.

- **2026-12-30** — **ADDED**, BBR version 3 (draft-ietf-ccwg-bbr) as a third congestion controller:
  `Config.algorithm = .bbr` (`congestion.Algorithm.bbr`). Off by default; with CUBIC or NewReno nothing changes on
  the wire, and a connection is 16 octets larger. BBR models the path (the highest delivery rate seen and the
  shortest round trip) and paces at that rate instead of filling the queue until a packet is dropped. On the
  simulated bottleneck (10 Mbit/s, 40 ms, 30 s) it carries 98 % of the link with a mean queue of 5 packets where
  the queue may hold ten round trips (CUBIC 100 %, 350 packets), 82 % at 1 % random loss (CUBIC 27 %) and 96 % at
  0.1 % (CUBIC 92 %). Two BBR flows share evenly; beside one CUBIC flow at a queue of one round trip it takes 65
  to 70 %, and at a queue of a quarter round trip its Startup drops 219 packets where CUBIC drops 41: the reasons
  it is not the default. Cost: 512 octets a path from the first packet sent, and 72 octets instead of 32 for a
  packet in flight; `Recovery.reserve` makes room for the model with the packet's place, so its promise that a
  `packetSent` then does not fail for memory holds with BBR too. New: `congestion.bbr` (`Model`, `Bbr`, `State`, `Pcg32`), `Controller.pacingRate` and
  `deliveryRate`, `Pacer.setRate`, `Recovery.outOfData`, `Path.windowHeldBack` and `markEvent`,
  `SentPackets.sampled` and `snapshot`, and `Info.delivery_rate` (octets per second that the path was seen to
  deliver; null with the other controllers). **Changed signatures** (`quic.congestion`, for callers that drive a
  controller themselves): `Controller.onCongestion(now, max_datagram)` and
  `onPersistentCongestion(max_datagram, in_flight)`; `Acked` has `delivered`, `newest`, `in_flight` and `min_rtt`.
  **Provenance changed:** `src/congestion_bbr.zig` and `src/delivery_rate.zig` are ported from ngtcp2 v1.27.0
  (MIT), so `NOTICE` is now a third-party attribution that must stay with the module (ngtcp2's notice and PCG's).
  The model is held against ngtcp2 on seven scripted links (`tools/ngtcp2-bbr`, `src/bbr_vectors.zig`): 693
  samples, every one in its state, 675 with its window and pacing rate to the octet, 18 under 0.01 % off. Both fuzz
  harnesses now choose BBR a third of the time. Found on the way, in the connection fuzz harness and not in the
  library: its count of what a server may send to an unproved address did not see a PATH_CHALLENGE answered on the
  client's former path (seed 1515, `Amplification`); it does now.

- **2026-12-30** — **CONSUMER-VISIBLE, a default that changes behaviour:** the answers an endpoint gives without a
  connection have a share for one host. New `endpoint.Config.answers_per_address: ?u32` (null, the default: a quarter
  of `answers_per_second`, one at least; a number: so many a second; 0: no share, as before) and `Stats.unsaid_address`
  (counted in `unsaid` too). Of each kind (Version Negotiation, stateless reset, refusal) one host, an IPv4 address or
  an IPv6 /64 at any port, now has 25 a second with the defaults, a second's worth of them at once, and what it asks
  for above that is not taken from the others: before, a hundred junk datagrams a second from one sender used up all
  resets, and the clients of a restarted server were not told (amplification review 2026-12-27, L4). Retries are not
  counted. The shares are 512 places of 8 octets inside `Endpoint` (4 KiB more in the struct, nothing allocated),
  found by the routes' keyed hash; two hosts in one place share it. A value above 10^9 is `InvalidConfig`.
  **Who has to do something:** a server that answers one address with more than a quarter of its rate on purpose (a
  load generator, a proxy in front of all clients) sets `answers_per_address = 0` or a number. One test of the suite
  changed for it: "endpoint: full means refused for who has proved its address, and silence for others" asks for
  the whole rate of refusals from one host and now says `answers_per_address = 0` (the same scenario with the share
  is in the new `endpoint_hosts_test.zig`: 50 answers where the kind alone gives 110). No other test's figure moved.

- **2026-12-30** — Fix, of the entry below (not released), from its review; that entry describes the result. Where a
  peer asked that gaps wait, more ranges than an ACK frame names (32) could become new before an ACK was due and the
  oldest packets were never acknowledged: an ACK leaves as well after 15 packets that each may have begun a range.
  `ask_packets` of 1, and any number while the congestion window holds under 32 packets, asks nothing (it asked for
  the path's distance for gaps, against what was written). While more than RFC 9000's count is asked, the last
  packet of what there is to send says IMMEDIATE_ACK, so the acknowledgement of a short answer does not wait for the
  peer's delay. A CE mark on an ACK of the peer no longer uses up the one acknowledgement at once of a row of marks.
  ACK_FREQUENCY with the largest sequence number, sent twice, is taken once. The figures now say which come from a
  model without frames and which from two connections.

- **2026-12-30** — **ADDED, BEHAVIOURAL**, how often packets are acknowledged (draft-ietf-quic-ack-frequency-14;
  provisional codepoints: transport parameter `min_ack_delay` 0xff04de1b, frames ACK_FREQUENCY 0xaf and
  IMMEDIATE_ACK 0x1f). New `Config.ack_frequency` (`Config.AckFrequency`).
  **On the wire by default:** every connection now sends `min_ack_delay` (1 ms, never above its `max_ack_delay`)
  and does what a peer's ACK_FREQUENCY asks: after how many ack-eliciting packets an ACK leaves, how long one may
  wait, how far behind a missing packet is before the gap hurries one; IMMEDIATE_ACK is answered at once. Where
  gaps wait, an ACK leaves as well after 15 packets that each may have begun a range, so that every packet is
  in two frames before the 32 ranges of a frame have no room for it; of CE marks in a row the first on an ack-eliciting packet has its ACK at once. A delay
  below what we said or of 2^14 ms and more closes with PROTOCOL_VIOLATION; an older or repeated frame counts as
  useless. `min_ack_delay_us = null` restores the old wire: no parameter, and either frame is FRAME_ENCODING_ERROR
  as before. Without a frame from the peer nothing changes, except that the delay of an ACK that waits now runs
  from the first packet that waits, not from the last one (they were the same while every second packet was
  acknowledged at once).
  **Off by default:** `ask_packets` (0 and 1 ask nothing). With a larger number, a peer that sent `min_ack_delay`
  is asked to let up to so many packets go unacknowledged (a sixteenth of the congestion window; nothing while the
  window holds under 32 packets, and RFC 9000's rules are asked back when it falls there) and to hurry for a gap
  only at the path's packet threshold; one frame in flight at a time, and a change of what is wanted makes at most
  one a round trip. From the first frame on, probes, keep-alives and probes for the datagram size say IMMEDIATE_ACK
  instead of PING, and while more than RFC 9000's count is asked, so does the last packet of what there is to send
  (not more often than RFC 9000 would have acknowledged), so a short answer does not wait for the peer's delay.
  Measured with two connections over a simulated bottleneck of 10 Mbit/s, 8 MiB, one run each: the receiver sent
  42 % of the datagrams in the same time (queue of a window), 64 % in 3.7 % more time (queue of a quarter); a model
  without frames at 100 Mbit/s: 18 % of the acknowledgements at the same use of the link (SPEC, *How often packets
  are acknowledged*).
  **Also new: `Connection.acknowledgeNow()`**: the acknowledgement that waits for its delay leaves with the next
  `transmit` (for a caller that is about to put a connection away for a while; nothing waits, nothing is sent);
  `Recovery.acknowledgeNow`, the tracker's `hurry`.
  New in the parts: `frame.Kind.ack_frequency`, `.immediate_ack`, `frame.AckFrequency`, `frame.ack_frequency_type`,
  `transport_params.Parameters.min_ack_delay_us` (refused above `max_ack_delay`), `Recovery.ackFrequency`,
  `Recovery.ackAtOnce`, the tracker's `ask` and `immediate`, `ack_tracker.reordering_threshold`, qlog frames
  `ack_frequency` and `immediate_ack`. **Changed meaning:** `ack_tracker.eliciting_threshold` is 1, the packets
  that may go without an ACK (was 2, the packet that gets one); a parser that got type 0x1f or 0x40 0xaf answers
  with a frame where it said `UnknownFrame`.

- **2026-12-30** — NO CONSUMER-VISIBLE CHANGE. Tests only, from the mutation run over the two entries below (the
  memory of packets given up, the time threshold, persistent congestion taken back): a run alone is something to look
  for; the window of bits moves by whole words and each word keeps its bits and its time; the last number of the
  window, a range that begins in a word without bits, a piece across two words; the front, the back and the middle of
  a run; a number of the other path that follows is a run of its own; a round trip below the granularity teaches the
  clock nothing; 127 and 128 packets behind; persistent congestion on the path that was left does not mark the
  reduction of the one in use. The model test runs with a window of one word and of two. One branch of
  `LostRuns.take` that did what the branch after it does is gone.

- **2026-12-30** — **REMOVED, FIXED**, from the review of the entry below, before any release had it.
  `recovery_path.Rtt.lossDelay()` is gone: nothing but tests called it once the threshold became the path's, and the
  9/8 rule stood twice; `Path.lossDelay()` is the one. Persistent congestion that is taken back no longer counts the
  silence as time on the curve of CUBIC (RFC 9438 §5.8): the stage that comes back stands still from the reduction
  on, also with packets in flight (before: with some in flight the seconds between counted, and the window that had
  just come back could grow by half each round trip). The window of bits is the last 449 to 512 numbers, not 512: it
  goes by whole words of 64 (the texts said 512).

- **2026-12-30** — **BEHAVIOURAL, ADDED**, loss recovery, the second half of the entry of 2026-12-29 (a loss that
  proves spurious): a packet that is late by time is waited for once the path has shown one, single late packets far
  apart are all recognised, and persistent congestion over packets that all arrived is taken back.
  **The time threshold of a path rises** (RFC 9002 §6.1.2; `recovery.Options.adapt_reordering`, on by default): a
  packet the clock gave up that is acknowledged after all makes the clock wait as many eighths of the round trip as
  that packet took, from 9/8 up to 16/8; later than two round trips, or 128 and more packets behind, changes nothing.
  On a simulated 10 Mbit/s path of 40 ms where one packet in a hundred is up to 30 ms late, 10 (NewReno) and 6
  (CUBIC) packets of 31,000 sent in 30 s are given up though they arrived, where it was 213 (NewReno), each of them
  sent again and its reduction taken back; with packets up to 8 ms late, 4 where it was 19 and 13. **The price:** a
  packet truly lost with fewer packets behind it than the packet threshold is found up to 7/8 of a round trip later
  on a path that taught its clock to wait; a path that showed no such packet keeps 9/8.
  **The memory of packets given up holds a bit for each of the last 449 to 512 numbers** beside its four runs, and the time
  the newest of every 64 was sent. With 2 % of the packets up to 3 ms late at 500 Mbit/s the sender now recognises
  every such packet (522 of 522; 442 of 531 before), so `Stats.packets_lost_spurious` is what happened; with 5 % up
  to 60 ms late 713 of 4,117 (75 before). That last case is not cured: a packet 3,100 numbers behind is given up
  by the packet threshold at its cap (SPEC, backlog).
  **Persistent congestion is taken back** with the reduction it followed (RFC 9438 §4.9.1; `Options.undo_spurious`)
  when every packet given up in that period is acknowledged after all: the window from before comes back in place of
  the minimum, unless slow start has passed it. Rare: it needs packets held back for more than three probe timeouts
  while a later one gets through.
  New: `recovery_path.Path.reorder_time`, `Path.lossDelay`, `Path.late`, `Path.time_threshold`,
  `Path.max_time_threshold`, `Path.Undo.collapsed`; `lost_runs.LostRunsOf`, `lost_runs.Kept`, `LostRuns.isEmpty`,
  `Run.sent`. **Changed signatures** (inside the module's own parts, none of them a call of a connection's owner):
  `Path.persistentCongestion(undo)` takes the reduction that is remembered or null; `LostRuns.add(pn, path, sent)`
  takes the send time; `LostRuns.slice()` gives `Kept`.
  **Cost:** a connection is 144 octets larger, all of it in `Recovery` (136 the bits and their times, 8 the mark of
  a collapse): idle 8,587 octets at a client and 8,436 at a server, and the bound the test holds is 8,704 where it
  was 8,448. The figures of 2026-12-29 (8,331 and 8,180) were 112 octets behind by today (8,443 and 8,292 measured
  before this change): what the changes in between added was not written down.

- **2026-12-30** — **CHANGED** (connection), from the mutation run over `probe`, before any release had it: `probe` at
  the label the connection moved from, while that move is not proved, is `error.SamePath` (before: it began a look
  there, which was at the label of the path in use once the move failed or was abandoned). A look no longer makes the
  endpoint build its rows of reset tokens anew: it changes none of them. Tests for the mutants that had survived,
  among them the late answer of a look that left no path behind, the back-off of its questions, the server's
  choice of the client's ID at the look's label, and `expectAnswer` asked twice, at a time after the connection's own, and with longer than
  the idle timeout.
- **2026-12-30** — **CHANGED** (connection), from the review of the two entries below, before any release had them:
  `expectAnswer` is answered only by an acknowledgement of the PING or of something sent after the call (before: by any
  packet of the peer, also one sent before or one that waited in a socket), and asks nothing during the handshake. A
  `probe` that holds the server's only unused connection ID no longer blocks every `migrate` and `probe` elsewhere:
  that call is `NoConnectionId` once and gives the look up. When the server retires all its IDs, the path to return to
  gets a new one before a look does. An answer to the look before the last one no longer costs a glitch. The new
  `Connection.answered` is for the module's own receive path.

- **2026-12-30** — **ADDED** (connection): `Connection.probe(now, local)`, for a client that has two ways at once and
  wants to know that the other one carries before it moves there (RFC 9000 §9.1). A PATH_CHALLENGE leaves from `local`
  in a datagram of its own, under a connection ID of the server's that no packet went to, three times at the most,
  while the path in use goes on untouched; the new `Notice.probed` says whether the server answered (`proved`) or
  nobody did in three probe timeouts. A `migrate` to a label that was proved so is proved in the call and keeps no path
  to go back to; one to a label that is still asked is a move as before, with the look's connection ID. New
  `Connection.ProbeError` (`MigrateError` and `SamePath`). When no unused connection ID is left, a `migrate` or `probe`
  elsewhere gives up the look that holds one and is `NoConnectionId` this once: the server gives another for it. **A
  `switch` over `Notice` needs an arm for `probed`**; it comes only to who calls `probe`. `migrate` without `probe` is
  unchanged.

- **2026-12-30** — **ADDED** (connection): `Connection.expectAnswer(now, within)`, for an owner that has reason to
  doubt that the peer is still reached (a client whose machine changed network under a connection that may not
  move). A PING goes out with the next `transmit`, and if the peer acknowledges nothing sent after the call within
  `within` nanoseconds, three probe timeouts at the least, the connection is over as `Closed.idle_timeout`; such an
  acknowledgement answers, by whichever path it comes, and the idle timeout alone holds again. What the peer sent
  before, or what waited in a socket, is no answer. Asked again before an answer, the earlier end stays; during the
  handshake nothing is asked. Nothing changes for who does not call it.

- **2026-12-30** — **CHANGED** (endpoint): `AddressCheck` has a third member, `retries_per_second` (`u24`, 100,000 by
  default, in the bits that were spare), so the rate of Retry packets can change while endpoints run. **With
  `Config.address_check` the rate is the value's and no longer `Config.retries_per_second`**: who set that beside a shared
  value says it in the value now, or gets the default of 100,000. Without `address_check` nothing changes
  (`Config.retries_per_second` above 16,777,215 counts as that, which no endpoint reaches).

- **2026-12-30** — NO CONSUMER-VISIBLE CHANGE. Tests only, from the mutation run over this week's changes (a spurious
  loss taken back, the memory of used tokens, the stream table): a Handshake acknowledgement says nothing of 1-RTT
  packets given up, the packet threshold grows by the distance to the largest acknowledged before the late packet's
  frame, the pacer follows a window that comes back, a Retry forgets the packets given up before it, and what a client
  with a fresh token sends while it waits is not counted as from an unproved address, nor is the refusal sent to it; a
  path waits for as many packets as it has learned itself, not the path beside it. For `peerUnreachable`: a server
  that has heard nothing refuses it too, and `qlog` tells its `connection_closed` without an initiator.

- **2026-12-30** — **ADDED:** `Connection.peerUnreachable()`, for an owner of the socket that hears ICMP "destination
  unreachable" about a connection's datagrams: a client that has heard nothing of its server yet (and no Retry) is over
  at once, nothing more is sent, and `closed` says the new `Closed.peer_unreachable`. Later the call does nothing, so a
  forged message ends no connection that is under way (SPEC "The size of datagrams" has the reasons). The engine itself
  still sees no ICMP. **Changed for callers:** a `switch` over `connection.Closed` needs the new case; `qlog`'s
  `connection_closed` has the trigger `peer_unreachable`.

- **2026-12-30** — Fix, of the used-token entry of 2026-12-29 (not released), from its review. On processors that do not order a write to one place with a read of another (arm64, not x86-64), two threads that showed one token at the turn of an hour could each be told it was new: the exchange and the look after it are sequentially consistent now. Not reproduced, the reasoning is in `used_tokens.zig`. `Endpoint.retry` gives no Retry to a client whose token was fresh (its address is proved; the count of octets from unproved addresses went wrong by that client's). New tests: a handshake that completes with a fresh token, and a used token that stays used after hours and after a bucket's worth of others; both fail without the lines they guard.

- **2026-12-29** — **ADDED**, server: the first use of a NEW_TOKEN token can prove the client's address (RFC 9000 §8.1.4), so a first flight of more than three datagrams (a long certificate chain, post-quantum keys) goes out at once to a client that was here within the day, where it waited a round trip. Off by default: give `endpoint.Config.used_tokens` a `UsedTokens` (`used_tokens.zig`), a table of the tokens that were shown, the caller's memory, one for all endpoints of the process; `UsedTokens.bucketsFor(n)` sizes it at 16 to 32 octets for each client that comes back within 25 hours. A token is new once, also to two threads at one moment; a later use, a full table, a token of another process or of before a restart spare the Retry as before and nothing more. What a first use proves is what a token names: the IPv4 address or the /64 of an IPv6 address, at any port (a Retry proves address and port). `Stats.fresh_tokens` counts the first uses; `Endpoint.retry` gives such a client none.
  **Changed for callers:** `endpoint.Incoming.validated` is `Incoming.Validated` and has a fourth value, `fresh_token`: a `switch` over it needs the case, and "proved" is `validated.proved()`, no longer `== .retry`. `token.sealNewToken` takes the id of the table (0 without one) and `token.Verdict.new_token` carries it with the time the token ends at. The token is as long as it was (49 octets) and tokens given out before are taken; a host with the older code does not take a token that names a table (it reads a time that is far off), so in a service that is upgraded host by host such a client is there a client without a token.
  Not measured: how much the first use saves with a real chain. Not built: a memory shared by hosts or kept over a restart (SPEC backlog).

- **2026-12-29** — Performance, of the spurious-loss entry of 2026-12-29 (not released): a connection that had given up a packet walked every later ACK frame's ranges against the runs it remembers (`LostRuns.take`), for as long as it lived, because a packet that was truly lost stays remembered. A frame of one range above everything remembered, the usual one, is no longer looked at (`LostRuns.top`). Found by reading; not measured. (A consumer's count of instructions first pointed here, wrongly: its bench loses no packet, and with or without the whole spurious-loss change it counts the same, 41.75 against 41.82 thousand instructions a request.)

- **2026-12-29** — **Fix** of the entry below, before any release, from its review: a reduction taken back with nothing in flight brings the epoch of CUBIC back paused (RFC 9438 §5.8; without it a silence after the undo counted as time on the curve, and the window could grow by half each round trip afterwards); it is taken back also when the window is exactly the saved one (a reduction at the minimum window lowered only the threshold, which stayed low); a CE mark reported by the frame that brings the last late packet keeps the reduction, where it was taken back, made again and counted as undone; a late packet of a path that is not in use no longer raises that path's packet threshold by the number of packets sent on the other one. `Controller.restore` takes the time since which the path is idle, `Path.lossTakenBack` the time.

- **2026-12-29** — **BEHAVIOURAL, ADDED**, loss recovery: a loss that proves spurious no longer costs the window, and is not repeated. A packet given up and then acknowledged after all had arrived; until now nothing noticed, the window stayed reduced and the next packet that late was given up again. On a simulated 10 Mbit/s path of 40 ms where one packet in a hundred is up to 8 ms late and nothing is lost, a sender used 35 % (NewReno) and 37 % (CUBIC) of the link; it uses 99 and 100 % now, with a fifth to a third of the needless retransmissions.
  Two answers, both on by default: the reduction is taken back when every packet given up in its recovery period was acknowledged (RFC 9438 §4.9.2, with NewReno too; `recovery.Options.undo_spurious`), and the packet threshold of the path rises to where that packet would have been waited for, from 3 up to 128 (RFC 9002 §6.1.1; `Options.adapt_reordering`). The time threshold stays 9/8, so a true loss is found 1/8 of a round trip late at most. Not taken back: after an ECN mark or persistent congestion in that period, for Initial and Handshake packets, on a path that is not the one in use.
  New: `Recovery.Outcome.spurious` and `.undone`; `Stats.packets_lost_spurious` and `Stats.reductions_undone` of a connection; `recovery_path.Path.reorder`, `Path.Undo`, `Path.lossEvent`, `Path.lossTakenBack`, `Path.reordered`, `Path.packet_threshold`, `Path.max_packet_threshold`; `congestion.Saved`, `Controller.save`, `Controller.restore`; `lost_runs.LostRuns` (the last four runs of numbers given up, 72 octets). `recovery.packet_threshold` is where a path begins, no longer what always holds.
  **Cost:** a connection is 208 octets larger (192 in `Recovery`, 16 in `Stats`): idle 8,331 octets at a client and 8,180 at a server, and the bound the test holds is 8,448 where it was 8,192. Under reordering by time the packet threshold cannot help: with 5 % of the packets up to 60 ms late on a 100 ms path 4.1 % of what is sent is still given up needlessly (4.3 % before), and of single late packets far apart the four runs remember few (SPEC backlog: a time threshold that adapts).

- **2026-12-29** — **Fix**, streams: the order in which a peer makes our streams ready no longer costs anything. The non-incremental streams of one urgency were a sorted list searched from its tail, so a peer that opened stream credit in descending id order made each stream walk the whole list: n²/2 steps a round (5e7 at 10 000 waiting streams; nothing to see at the default of 100). They are a pairing heap now (`ready_heap.zig`), through fields of the stream and without memory of its own: one comparison to put a stream in, a logarithmic number over any run of calls to take one out. The order on the wire is the same, lowest id first. **A stream's state grows by one pointer: at most 264 octets where it was 256** (a stream that carries data holds about 3.5 KiB with its buffers). Forms that keep the old size were weighed and left: a tree without the third link needs a secret of the connection to stay balanced against a chosen order, and a list that is searched lazily is quadratic again by another road.

- **2026-12-29** — Tests: the unoptimized build runs fewer repeated cases (seeds of two reach harnesses, of the towns, of the buffer models and of two handshake sweeps with a small factor; paths that are one case under a ceiling of 1452; every other pair of lost handshake datagrams). Optimized builds, and Debug with `QUIC_FUZZ`, run all of them; the towns follow the build mode and `QUIC_ENDPOINT_SEEDS`. No source of the library changed.

- **2026-12-29** — Tests: the ceilings of `endpoint_ceiling_test` and of the endpoint fuzz harness grow with `@sizeOf(Connection)`. Without AES of the CPU (`-Dcpu=x86_64`, an aarch64 model that does not name `aes`) a connection is 26 KiB, not 7.5, and five tests met refusals they did not mean. New: `Ceiling.least` has room for one connection with its handshake, with either AES.

- **2026-12-28** — **BEHAVIOURAL, Fix**, `quic.Endpoint`: the ceiling (not yet released) closes nobody because the worker is late. What is too much was taken for stuck after 10 ms of the clock, also when the worker had been busy or its thread had not run, and honest uploads were closed for octets that were on their way back.
  Now all that waited for a turn have had it, and between two looks 1 ms counts at most. The 3 ms for what grows are for more than an eighth of the ceiling only (`Ceiling.waits_to`, new). While it waits `nextTimeout` is 1 ms ahead, before it was 10.
- **2026-12-28** — **Fix**, `quic.Endpoint`: built for size (ReleaseSmall), `init` left the seed of its generator and the key that names connections on the stack below it. The clearing behind each draw is 3 KiB there, not 1, and that key is handed over by pointer. Other builds left nothing.
- **2026-12-28** — **Performance:** a packet takes the record of its frames in registers, not from memory just written: up to 0.9 % fewer cycles.
- **2026-12-28** — **Performance:** an ACK frame is written without reading the bits of its first range again, up to 128 words each time: about 3 % fewer cycles for requests with small answers.
- **2026-12-28** — **Performance:** the flags of a stream are changed together where one change was read back at once: 0.8 to 1.4 % fewer cycles for requests with small answers.
- **2026-12-28** — **Performance:** `recv_buffer.RecvBuffer` divides by the chunk size only when octets are not for its last chunk: 0.4 to 1.3 % fewer cycles for larger transfers.
- **2026-12-28** — **CHANGED, Performance:** `send_buffer.SendBuffer.copyOut` takes a `*SendBuffer`, not a `*const` one: it begins to look at the piece it stopped at last. Up to 2.4 % fewer cycles with much data waiting.
- **2026-12-28** — **Performance:** the clearing of the stack behind each packet stores 32 octets at a time (`quic-crypto` too): 1.4 to 2.9 % fewer cycles. As much is cleared as before, in the same place, in each optimized mode: `burn_test.zig` looks, on a stack of its own.
- **2026-12-28** — **Performance:** varints and packet numbers are written and read with one access of their width, not octet by octet through a buffer: a transfer costs 1.5 to 2.8 % fewer cycles. The octets are the same.
- **2026-12-28** — **BEHAVIOURAL**, `quic.Endpoint`: `Config.retries_per_second` is 100,000 by default (was 10,000), more than one worker gets done. In a flood of first packets every new client shares that number with the flood: with a
  server of two workers, always asking for a Retry, and 71,000 datagrams a second one of five honest clients ran out of its 5 s and others waited for up to 3 s; without the limit all five were served in 100 ms at 85,000 a second.
- **2026-12-28** — **BEHAVIOURAL, Fix**, `quic.Endpoint`: where `Config.connection.grease` is on (the default), a packet with a short header for a connection that is no more is answered with a stateless reset also when its
  fixed bit is clear, within the same limits. A peer that makes use of `grease_quic_bit` in all it sends, as ngtcp2 does on half of its connections, waited for its idle timeout after a restart of the server.
- **2026-12-28** — **Fix**, `quic.Connection`: the closing and the draining period last 10 s at most (`quic.connection.closing_most`). They were three probe timeouts whatever those were, and a client that announced a `max_ack_delay` of 16,383 ms and closed kept its state and its place in `max_connections` for 49 s. RFC 9000 §10.2 says SHOULD; SPEC names the departure.
- **2026-12-28** — **Fix**, `quic.Connection`: one that was over before its handshake was confirmed kept its TLS object, 17 KB of a server, until `deinit`, three probe timeouts later, and it counted against a `Config.ceiling`. It goes with the next `transmit` now. What `signatureRequest` gave out stays until `deinit`; `alpn` is empty then if the handshake was not done.
- **2026-12-28** — **BEHAVIOURAL, Fix**, `quic.Endpoint`: a server answers a Handshake packet for a connection it does not have with a stateless reset, as it does a packet with a short header: from 43 octets on, within
  `answers_per_second`, counted in `Stats.resets`. Before, a client that was through while its server had given up the handshake (`handshake_timeout_ms`) heard nothing and stood still until its idle timeout.
- **2026-12-28** — **Fix**, `quic.Connection.close`: after `Event.closed` was taken it did nothing, so what a peer that had closed left unread stayed until `deinit`, three probe timeouts later, and against a `Config.ceiling` other connections were closed for it. It now frees streams, borrowed pieces and received datagrams, without a packet or an event.
- **2026-12-27** — Tests only: the simulation counted octets to an address as too many when the answer that proved it had come from another one. The endpoint was right (RFC 9000 §8.2.3).
- **2026-12-27** — **The ceiling (not yet released) closes nobody for less than a 32nd of it (`Ceiling.closes_from`), nor while what is too much goes down by itself.** Before, uploads were closed for octets that were on their way back. The first closing comes 3 to 10 ms after the ceiling was passed; `nextTimeout` names that moment.
- **2026-12-27** — **ADDED (the ceiling, not yet released): `Ceiling.Shared.soon`,** octets an owner will need and does not hold yet. They make the allowance smaller, ask nobody and close nobody. And nobody is closed any more when all that is unread together would not bring the endpoint below its ceiling.
- **2026-12-27** — **ADDED: what an owner lets wait counts against the ceiling.** `Connection.Beside.waiting` (it takes at most half of the 16 KiB laid aside, and the peer gets less credit for it: `Streams.waits`) and `Beside.spare`, what the owner can give back: above the ceiling (`Ceiling.Shared.over`) it has a turn for that before anybody is closed.
  A writer past its allowance is woken by credit of its stream also without pressure; before it could sleep for good.
- **2026-12-27** — **ADDED: a ceiling on the memory of all connections together,** `quic.endpoint.Config.ceiling` (`quic.endpoint.Ceiling`; null, the default, is none). A connection may hold an eighth of what is free; from half of the
  ceiling on it holds no more octets to send than two congestion windows, or what the peer gives credit for, and 16 KiB. With an allowance of 64 KiB new clients get CONNECTION_REFUSED; above the ceiling the owners of connections are asked for what they can give back
  (`Connection.Beside.spare`), then connections are closed for received octets nobody read, those with the most first. `Stats.memory_held`, `memory_refused`, `memory_closed`; `quic.Connection.beside` (`Connection.Beside`), `Connection.holds` and `Ceiling.shared` (`octets`, `allowance`, `pressed`, `over`) for an owner that holds memory for connections itself.
  `quic.streams.Config.within`. The tables of an endpoint take 8 octets more for each of `max_connections`.
- **2026-12-27** — **ADDED:** `quic.Connection.sendProgress(id)` (`quic.connection.SendProgress`; the same of `quic.streams.Streams`): octets of a stream written and acknowledged, those acknowledged and those out on all streams, and whether the rest
  waits for its turn (priority, congestion window, the connection's credit) or for the peer.
- **2026-12-27** — **BEHAVIOURAL**, `quic.Connection`: a client whose handshake ended without a proof of any address, because its address changed on the way, has `handshake_timeout_ms` for the first
  proof, then the connection is over (`path_lost`). Before, one that went back and forth between two addresses and answered no question was kept for as long as it liked.
- **2026-12-27** — **BEHAVIOURAL**, `quic.Endpoint`: clients that proved nothing are sent a Retry at the latest from half of `drop_from.handshakes` on. A `retry_from` above `drop_from` asked nobody.
- **2026-12-27** — **Fix**, `quic.Endpoint`: a client whose address was proved only after the handshake got no NEW_TOKEN token when just its port had changed, or when it was back at its first one.
- **2026-12-27** — **Fix**, `quic.Connection`: with an `unproved_factor` below 3 the octets kept for later questions fell short when the packet number needed one more.
- **2026-12-27** — The figures `unproved_octets_received` and `unproved_octets_sent` (not yet released) count headers where the limit does, and have what an `accept` that ended in `Junk` had taken off them.
- **2026-12-26** — **ADDED:** `quic.connection.Config.migration`; false: a server tells clients not to move (`disable_active_migration`) and drops what comes from another IP address.
- **2026-12-26** — **ADDED:** how much goes to an address before it is proved: `quic.endpoint.Config.unproved_factor` and `quic.connection.Options.unproved_factor`, 1 to
  3 times what came from there (3, the default, is RFC 9000 §8.1 as before; below it the IP and UDP headers count). `quic.endpoint.AddressCheck` and `Config.address_check`: this and
  the number of handshakes from which a Retry is sent, as one value that may change while endpoints run. `retry_from.handshakes` 0 asks every new client.
- **2026-12-26** — **ADDED:** `quic.Connection.provedAddress`: from the end of the handshake on, the first address the peer has shown to receive at.
- **2026-12-26** — **ADDED:** `Stats.unproved_octets_received` and `unproved_octets_sent` of a connection and of an endpoint, `quic.endpoint.Stats.retry_clients`.
- **2026-12-26** — **NO CONSUMER-VISIBLE CHANGE:** the simulated networks and the fuzz harness keep a book of their own of what went to addresses that proved nothing.
- **2026-12-26** — **Fix**, `quic.Connection`: during the handshake another port of a host that had proved itself had no limit. It has
  the one of any address that is not proved (three times what came from it, RFC 9000 §8.1) and is asked after the handshake.
  The price: with long certificates a client that stops its timer as early as RFC 9002 lets it, and whose NAT changes its port during
  the handshake, may not finish it (85 of 200 such runs, as after a change of host; SPEC, "Paths").
- **2026-12-26** — **Fix**, `quic.Endpoint`: a NEW_TOKEN token names an address only when it is proved. A copy of the client's last handshake
  packet, sent from elsewhere, got one for that address before; now the token waits for the proof.
- **2026-12-26** — **BEHAVIOURAL**, `quic.Endpoint`: a datagram of fewer than 43 octets gets no stateless reset. Before, one of 22 or more
  got one that was an octet shorter. A client that sends only such small packets learns by its idle timer that its connection is gone.
- **2026-12-26** — **ADDED:** `Connection.abandonMigration` gives up a `migrate` that is not proved yet: the path before is
  in use again, and the connection IDs of the attempt are retired.
- **2026-12-26** — **Changed:** the spin bit, which does not spin, is now another random value for each connection ID of the peer
  (RFC 9000 §17.4), so that it does not link a connection across `migrate`.
- **2026-12-26** — **ADDED:** a client moves by its own will. `quic.Connection.migrate` takes the time and a new local address: a new
  connection ID, congestion and round trip anew, PATH_CHALLENGE, and back to the path before when nobody answers.
  `Stats.paths_followed`, `paths_validated` and `paths_failed` count a client's moves too.
  **BREAKING:** `quic.connection.Notice` has a member `migrated` (a `switch` over it needs the arm).
- **2026-12-26** — **ADDED:** connection IDs of the caller's layout, for a balancer that routes by them:
  `quic.endpoint.Config.cid_generator` (`quic.endpoint.CidGenerator`), `quic.endpoint.cid_tries`, `Stats.cid_fallbacks`.
  Null by default: connection IDs are as before.
- **2026-12-26** — **ADDED:** `quic.endpoint.Stats.established` (handshakes of a server that came to an end) and `token_clients`
  (accepted with the address proved by a NEW_TOKEN token).
- **2026-12-26** — **ADDED:** a client's key log. `quic.connection.Config.client_key_log` takes a `tlsserver.KeyLog` and is given each
  traffic secret of a client's connection (RFC 9850; not the exporter secret). Whoever reads them reads the traffic. Null by default.
- **2026-12-26** — **ADDED:** `quic.Connection.info`, the figures of a live connection (`quic.connection.Info`): round trip (null until
  measured), congestion window, octets in flight, slow-start threshold, datagram size in use, and the counters of `Stats`.
- **2026-12-26** — `peekDatagram` returns `ReceivedDatagram` (`bytes`, `early` for 0-RTT). A datagram that can never
  be sent is `TooLarge`, not queued; unsent ones are dropped when the connection closes or idles out. Metrics are told
  once per received packet, and every qlog record names its connection (`group_id`).
- **2026-12-26** — **ADDED:** qlog. `quic.connection.Config.qlog` takes a `quic.qlog.Sink`, told of each packet sent, received and lost, the
  transport parameters, state changes, recovery metrics and the close, without any key, token or content; `quic.qlog.Writer` writes a
  file that qvis reads (`qlog_version` 0.3, JSON-SEQ). Off by default.
- **2026-12-26** — **ADDED:** DATAGRAM frames (RFC 9221). Off by default: `quic.connection.Config.datagrams.max_frame_size`
  says what is taken, the peer's parameter what may be sent. A received datagram says whether it came in 0-RTT (`early`). New: `Connection.sendDatagram`, `maxDatagramPayload`, `peekDatagram`,
  `consumeDatagram`, `Notice.datagram_room`, `Stats.datagram_frames_received`, `datagram_frames_sent`,
  `datagrams_dropped_receive`, `datagrams_dropped_send`, `transport_params.Parameters.max_datagram_frame_size`.
  **BREAKING:** `quic.frame.Kind` and `Frame` have a member `datagram`, `Notice` a member `datagram_room` (a `switch` over them
  needs the arm), and `frame.Error.DatagramRefused` is gone: the codec reads the frame, the connection refuses it.
  **BEHAVIOURAL:** a session ticket carries the datagram limit, so tickets issued before are taken without their 0-RTT.
- **2026-12-26** — **Fix**, `quic.Connection` (before the first release; found by the stack probe in a build for x86-64-v3): the first
  16 octets of a connection's seed, the key of the packet numbers it skips, stayed on the stack after `init`. That stack is overwritten now.
- **2026-12-25** — **ADDED:** `quic.connection.Config.streams.say_blocked` (default true, as before): off, the connection does not
  send DATA_BLOCKED and STREAM_DATA_BLOCKED. For tests of a receiver, which must not depend on them. `flow.zig` says what
  the first windows of streams that nobody reads may sum up to: 7/8 of `max_data`.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** tests only, for their run time: the no-panic frame sweep rotates the fill octet instead of taking the product (all in an optimized build and with `QUIC_FUZZ`), the path-shrink test keeps two of three sizes, the second receive-buffer pass runs 150 seeds.
- **2026-12-25** — **ADDED:** `quic.Connection.keepAlive(on)`: while it is on, a silent peer is asked with a PING within a
  third of the idle timeout, whatever `Config.keep_alive_ms` says.
- **2026-12-25** — **Fix**, `quic.Connection` (before the first release; found by the fuzz test): a Handshake packet proved the address
  where a connection began though its Initial packets had gone to another port of the host too and may have been read only there. The limit of three times what came is
  now lifted for that host until the handshake is over, and the address is asked after it.
- **2026-12-25** — **Fix**, `quic.Connection` (before the first release; found by review): after 7 moves of a peer that failed, each with a
  connection ID of its own, no other was followed; the path in use now changes its connection ID before the list of those given up is full.
- **2026-12-25** — **Fix**, `quic.Connection` (before the first release; found by review): a late answer
  from an address the connection had gone back to put that address to the proof again, and could end the connection with
  `Closed.path_lost`, or told `Notice.path_changed` for an address that had not changed. The address where a connection began is no
  longer told either when it is proved only after the handshake. A second change of address just before the end of a proof has all of its time.
- **2026-12-25** — **Fix**, `quic.Connection` (before the first release; found by review): the key that path challenges are made with is cleared with the
  connection, and what its making leaves on the stack is overwritten.
- **2026-12-25** — **Fix**, `quic.Connection` (before the first release; found by review): after a lost datagram in the handshake no size of
  datagrams above 1200 octets was ever looked for: a probe still owed for Initial or Handshake packets, whose keys are gone, stood in the way.
  `transmit` with `max_datagrams = 0` gives nothing; it could give a single probe or an answer to another address.
- **2026-12-25** — **Fix**, `quic.Connection` (before the first release): a server whose client has a new address and waits in silence always asks
  it, as long as three times what came pays for a challenge. A challenge that the congestion window held back lost its octets to an ACK and
  the probe timeout with them; session tickets filled the datagram that was meant for it; the address where the connection began had to pay for
  1200 octets after the handshake too; and a proof that came by a third address left the probe timeout stopped.
- **2026-12-25** — **BEHAVIOURAL**, `quic.Connection`: datagrams grow from 1200 octets to what the path carries, up to
  `Config.max_datagram`, which is a ceiling now and 1452 by default (was the size in use, 1200). While data is under way single
  probes ask for a size (RFC 8899), and six large packets lost in a row, or two probe timeouts, take it back to 1200. **The socket has to
  be one that does not fragment**; where that cannot be had, `max_datagram = 1200` ends the search. `transmit` with a buffer shorter than the size in use gives
  datagrams that fit it. `max_udp_payload_size` says the chunk size of the pool. New: `Stats.mtu_probes`, `mtu_probes_lost`, `mtu_black_holes`.
- **2026-12-25** — **BEHAVIOURAL**, `quic.recovery`: an ACK over packets of two paths says nothing about ECN on the path in use, and
  neither does one over packets of a path that was given up.
- **2026-12-25** — **BEHAVIOURAL**, `quic.Connection`: a server follows a client whose address changes, in the handshake too, and
  proves the new address with PATH_CHALLENGE (RFC 9000 §8.2, §9). Until then it sends there at most three times what came
  from there; a packet from the old address, or no answer, takes it back, and what had gone elsewhere is sent again at once. Before, a datagram from another address was dropped, and the
  connection ended with its idle timeout. New: `Notice.path_changed`, `Closed.path_lost`, `Stats.paths_followed`,
  `paths_validated`, `paths_failed` and `paths_refused`. A switch over `Notice` or `Closed` needs the new members.
- **2026-12-25** — **BEHAVIOURAL**, `quic.Endpoint`: a client is found from its new address too: a stateless reset of it counts from
  the address in use and, while that is not proved, from the one before, each with its token; a client that proved another host
  gets a new NEW_TOKEN token. The table of names has a row more for each connection of a server. A server no longer sends `disable_active_migration`.
- **2026-12-25** — **BEHAVIOURAL**, `quic.Connection`: a client whose handshake is not confirmed goes on probing, also after the first
  ACK of a Handshake packet (`recovery.Options.patient`), and a probe of the handshake carries one in 1-RTT. Without them a
  change of address right after the handshake could leave both ends waiting for each other.
- **2026-12-25** — **BREAKING** (before the first release): `recovery.Recovery` holds one path; `leavePath`, `returnToPath`, `replacePath` and
  `forgetPath` take the place of `openPath`, `usePath` and `Sent.path`, and the path that was left lies in memory of the caller. An idle connection is 240 octets smaller.
- **2026-12-25** — **Fix**, `quic.Connection`: a NEW_CONNECTION_ID that comes again for a connection ID retired before a lower one is
  nothing new. It could end the connection with CONNECTION_ID_LIMIT_ERROR.
- **2026-12-25** — **ADDITIVE:** `Notice.connected` has `resumed`: whether the handshake took up the session of a ticket, at
  both ends, also when 0-RTT was refused or not asked for.
- **2026-12-25** — **Fix**, `quic.Connection` (before its first release; found against ngtcp2 and quic-go): a client dates a
  ticket by its arrival: `realtime_now` plus the time since `init`. Before, every ticket had the time of `init`, so the
  next ClientHello said too great an age, and a server refused 0-RTT when the ticket had come later than it tolerates.
- **2026-12-24** — **NO CONSUMER-VISIBLE CHANGE:** the tests of `quic.Endpoint` compile for 32-bit targets.
- **2026-12-24** — **Fix**, `quic.Connection` (before its first release): handshake data that waits for the congestion window
  while nothing of its packet number space is in flight has a probe timer, and goes out as a probe. Before, a server
  that had filled the window with answers to 0-RTT and lost one of its two Initial packets never sent it again,
  and the handshake ended after `handshake_timeout_ms`. The same for a client whose certificate takes two packets. New:
  `Recovery.heldBack`, for owners of a `Recovery` to call when `mayTransmit` keeps something back.
- **2026-12-24** — **Change**, `quic.Endpoint` (before its first release): `rearm` takes a second time, `also`, of what the
  owner runs over the connection, or null. The earlier of the two is in the endpoint's one deadline.
- **2026-12-24** — **Fix**, `quic.Endpoint` (before its first release; found by review): 0-RTT packets that arrive before their
  ClientHello is whole count against `Config.retry_from` with all they may make a handshake hold; before, the datagram
  that completed the ClientHello had all of them read at once, past both limits. A token from NEW_TOKEN spares a client
  the Retry and no longer lifts the limit against amplification (RFC 9000 §8.1.4). A Retry is asked before half of the
  places in `max_connections` are taken by clients that proved nothing. A connection that ends with the client's Finished no
  longer counts as a handshake. New: `Connection.refuse_early`, `connection.Stats.dropped_early`.
- **2026-12-24** — **NO CONSUMER-VISIBLE CHANGE:** two more stack probes of `quic.Endpoint`: the keys it draws when it is made, and
  the seed it gives a new connection.
- **2026-12-24** — **NO CONSUMER-VISIBLE CHANGE:** tests of `quic.Endpoint` for what no test noticed the absence of (mutation):
  names and reset tokens whose hashes collide, seeds and nonces that differ, sizes at their limits, what a call
  allocates while another handshake is measured, the counters. Two checks that said something twice are gone.
- **2026-12-24** — **Fix**, `quic.Endpoint` (before its first release): a handshake goes on when the group of workers changes in the
  middle of it. An Initial that names another worker is tried with the keys of a new client, and handed over if they do
  not fit; before, the worker it arrived at took it for a new client, and a handshake that had lost a packet failed after
  ten seconds. `Outcome.other_worker` has a `batch` to pass on, with `Batch.handed` set, instead of a `datagram`; new are
  `Config.trials_per_second` and `Stats.trials`, `untried` and `dropped_handed`.
- **2026-12-24** — **NO CONSUMER-VISIBLE CHANGE:** the constant-time harness drives an endpoint too: tokens and stateless
  resets with both keys tainted, no branch on a key, natively and on a CPU without AES instructions.
- **2026-12-24** — **ADDITIVE:** `quic.Endpoint`: what one UDP socket, or one worker's share of a port, needs around
  its connections, without I/O. Routing by connection ID, first Destination Connection ID, reset token or address;
  new clients to `accept`, `refuse`, `retry` or `ignore`; tokens for Retry and NEW_TOKEN, Version Negotiation,
  stateless resets, each within a rate; connection IDs that name a worker; turns, one deadline, a full socket; bounds
  for what handshakes hold in memory. The module depends on `keyedhash` and `chachapoly` now.
- **2026-12-24** — **ADDITIVE:** `connection.Options.versions`: what a server offers, version 1 and 2 as before.
  An endpoint that speaks only one of them and says so in a Version Negotiation packet needs it: a client that came
  back after one found the other version in the transport parameters and closed with VERSION_NEGOTIATION_ERROR.
  `connection.Config.check` is what `init` refuses, for a caller that wants to know before its first connection.
- **2026-12-23** — **BREAKING** (before the first release): `Connection.finishStream` is `finish`. `init` refuses
  (`InvalidConfig`) numbers of `Config` that no connection can work with; before, `glitch_rate` above 10^9 divided by
  zero at the first useless frame, others were changed silently.
- **2026-12-23** — **Fix**, `quic.Connection`: a client on version 1 goes on after a Version Negotiation when the server
  sends no `version_information` (RFC 9368 §8); drops a server's Initial with a token; takes a Retry token of up to
  1024 octets (was 512); looks for the reset tokens only of connection IDs it has used; CRYPTO that is left over when the
  next level's keys come is a PROTOCOL_VIOLATION (RFC 9001 §4.1.3), and as much is buffered during the handshake as one
  message may have. A probe goes past PINGs to the data behind them. The allowance for useless frames comes back at the
  configured rate. `close` while a `closed` of the peer waits drops the events before it.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** `quic.Connection` before its first release: statements
  without effect removed after mutation testing, and a test for each rule that had none.
  `quic.handshake.Handshake.provideSignature` returns nothing: there was never anything to say.
- **2026-12-23** — **ADDITIVE:** `Config.send_stream_share` (16 KiB): what each stream may hold even when others have filled
  `send_conn_cap`. **Fix:** 16 streams whose data the peer did not take kept every other stream of the connection at 0 octets.
- **2026-12-23** — **BUG FIX:** `SendBuffer.write` joined copied data across two chunks of the pool when the
  allocator had put the second directly behind the first (`std.heap.smp_allocator` does, the testing
  allocator never). Neither chunk was wiped or given back, and `Pool.deinit` failed its assertion.
- **2026-12-23** — **Fix:** `Connection.transmit` counts each datagram of a batch against the amplification
  limit; before, every one of them had the whole credit. A packet too short for its header protection is
  padded before the next one is written behind it (an assertion failed, or the two overlapped).
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** an idle connection holds under 8 KiB: the CRYPTO streams of
  the handshake go with it. Tests of `quic.Connection`: every network profile of the rig with 10 000
  seeds, the attack scripts, memory, dead stack, constant time, a fuzz harness; `tools/interop.zig`
  against quic-go, `example/main.zig` with a connection.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** what is idle holds less: the smallest table of sent
  packets has 8 places (was 32), the table of stream frames in flight is given back when it had more
  than 8 (was 64).
- **2026-12-23** — **ADDITIVE:** `quic.Connection`: one QUIC connection, client or server, without I/O.
  `receive`, `transmit`, `handleTimeout`, `nextTimeout`; `notice` and `event`; streams that can be read,
  written, lent, reset, stopped and given a priority. TLS 1.3 through `tlsserver` and `tlsclient`
  (`quic.handshake`, usable on its own), packet protection keys with key update (`quic.keys`), 0-RTT,
  session tickets, client certificates, versions 1 and 2, Retry and Version Negotiation at a client.
  The module depends on `tlsserver` and `tlsclient` now.
- **2026-12-23** — **ADDITIVE:** `quic.recovery.Recovery.wouldReceive` says what `packetReceived` would
  say without changing anything, and `largestReceived` gives the number to decode the next one against:
  a connection can process the frames of a packet before it records the packet.
- **2026-12-23** — **ADDITIVE:** `quic.recovery.Recovery.probeTimeout`, the PTO with the peer's
  `max_ack_delay`. Documented: what `seed` must be, the range of the ACK delay parameters, up to how
  many packets in flight the bitmap of received numbers serves.
- **2026-12-23** — Fix: `quic.recovery`: ECN validation judges only the test packets whose loss it can
  see, so test packets with nothing but an ACK no longer keep a path that drops marks "unknown".
- **2026-12-23** — Fix: `quic.ack_tracker` keeps the lowest unreported straggler and reports it also
  after an older ACK was acknowledged; a second straggler made the first one vanish from reports.
- **2026-12-23** — **BEHAVIOURAL:** `quic.recovery`: an ACK stays owed until `packetSent` has the
  packet that carries it (`acked`), not until `writeAck`. Fix: a frame that never left lost the schedule.
- **2026-12-23** — **BREAKING** (before the first release): `quic.recovery`: a discarded space stays
  discarded. `Reception.discarded`, `error.SpaceDiscarded` from `packetSent`, ACKs ignored. Fix: the
  space could be used again, and old packet numbers were new again.
- **2026-12-23** — **BREAKING** (before the first release): `quic.recovery`: `Sent.number` is required
  and checked (`error.WrongPacketNumber`), and `reserve` takes a count. A packet number could be used
  twice without notice, which is AEAD nonce reuse.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** documented and pinned by a test: an ACK whose largest
  number is a packet with nothing but an ACK gives `quic.recovery` no RTT sample.
- **2026-12-23** — **ADDITIVE:** `quic.recovery.Sent.mtu_probe`: the loss of a path MTU probe is
  reported without a congestion reaction (RFC 9000 §14.4).
- **2026-12-23** — **BEHAVIOURAL:** `quic.recovery.setMaxDatagram` with a larger size lifts the window
  to the minimum window of that size. Fix: a raise above the window stopped the connection for good.
- **2026-12-23** — **BEHAVIOURAL:** `quic.recovery`: a refusal of the pacer marks the window as in full
  use only when the window is nearly used. Fix: a sender of bursts grew its window without bound.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** the constructor of recovery's skipped numbers is no
  longer `pub`; the type around it never was, so nothing outside could name it.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** `quic.recovery` before its first release: statements
  without effect removed after mutation testing, tests for the limits of HyStart++, the pacer and what a
  Retry, a discarded space and a change of path leave behind; 32-bit targets build.
- **2026-12-23** — **ADDITIVE:** `quic.recovery`: loss detection, probe timeouts, congestion control,
  pacing and ECN validation of a connection's three packet number spaces (RFC 9002), sans-I/O. A
  packet carries a caller's record of up to 8 octets that comes back with its verdict.
- **2026-12-23** — **ADDITIVE:** `quic.congestion` (NewReno and CUBIC with HyStart++ behind one
  union, integers only) and `quic.ack_tracker` (duplicates, ranges, ECN counts and due time of the
  packets received), with the table of sent packets, round trip and pacer they are used with.
- **2026-12-23** — `flow`, `streams`, before the first release: octets that nobody reads no longer stop the
  connection once they are half of its window (or half of the stream's). An update is also sent when the
  peer has less credit left than it would get, and on DATA_BLOCKED and STREAM_DATA_BLOCKED at the current limit.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** test-only simulation rig in `src/sim/` (a
  network over `netsim` with queue, ECN, damage and rebinding, invariants checked after every event,
  a toy subject, an adversary with one script per transport attack, boundary tests for every invariant, reached from the test root only; described in the SPEC.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** receiving a frame divides by the chunk size once
  again, not three times (about 40 cycles a packet).
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** tests of the block set of ranges and its split, small writes,
  an exhausted connection credit, a repeated STOP_SENDING and rejected 0-RTT.
- **2026-12-23** — Streams, before the first release, after review. API: `onFrame` takes the frame
  type as received, `RecvBuffer.insert` takes the window and returns a `Mark`, `max_gaps` is gone;
  new `takeTinyFragments`, `rejectEarlyData`, `acceptEarlyData`. Fixed: an honest peer on a lossy
  path with a large window was closed after 256 gaps (the bound now follows the window); a stream
  could starve its neighbours when connection credit or send room came in small steps; a small
  header before each borrowed piece held a chunk each; no STOP_SENDING when only the size was
  known; a chunk written before a failed allocation was not wiped; no `writable` after a write cut
  short by lack of memory.
- **2026-12-23** — Performance: the pool keeps freed stream state and short lists for reuse, so a
  warm connection does not call the allocator per packet or per stream.
- **2026-12-23** — ADDITIVE: `streams`, the streams of one connection: state machines of RFC 9000
  §3, flow control in both directions, stream limits, RFC 9218 scheduling, events, and the frames of
  a packet as an 8-octet record. No connection yet.
- **2026-12-23** — ADDITIVE: the buffers of the streams: `recv_buffer` (out-of-order reassembly with
  at most 256 gaps, also for CRYPTO data), `send_buffer` (copied and borrowed pieces, loss and
  acknowledgement in any order), `flow` (window updates) and the chunk `pool`.
- **2026-12-23** — `frame.Iterator.frameType` reads the type of the last frame when asked, instead
  of the iterator keeping it in a field.
- **2026-12-23** — New module: the wire codecs of QUIC (RFC 9000, version 2 of RFC 9369): varints,
  packet numbers, headers with coalescing, every frame, the frame-by-packet-type table, transport
  parameters. No connection yet. Verified against the RFC 9000, 9001 and 9369 appendices and against
  octets written by quic-go.
- **2026-12-23** — Before the first release, after review: parsed packets are views of a mutable
  buffer; a coalesced walk goes past an unusable packet that has a Length; `packet_number.read` and
  `decodeBytes`, `rules.PacketType.of`, `Iterator.frameType`, `Kind.wireType`, `packet.minPayload`
  and an iterator over `version_information`; Version Negotiation sets 0x40; a `preferred_address`
  from a server with an empty connection ID is refused.
