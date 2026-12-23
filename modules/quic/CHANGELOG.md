# `quic` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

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
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** test-only simulation rig in `src/sim/` (a
  network over `netsim` with queue, ECN, damage and rebinding, invariants checked after every event,
  a toy subject, an adversary with one script per transport attack, boundary tests for every invariant, reached from the test root only; described in the SPEC.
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
