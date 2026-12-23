# iec104 — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — Fix: a too short `ft12.Framer` buffer is a `@panic` in every build mode (undefined behaviour in ReleaseFast before).

- **2026-12-22** — **BEHAVIOURAL (fix):** no-panic sweep. The `state` machine adds t0..t3 to the caller's u64 clock with saturation (`+|`): a timeout of `maxInt(u64)` ("never") or a clock near the top panicked in Debug/ReleaseSafe and wrapped to "already expired" in ReleaseFast. `file.Sender` no longer overflows u32 arithmetic when a file length is close to 4 GiB; such a file (above the 24-bit file-length field of the protocol) is refused with `FileLengthOutOfRange`.
- **2026-12-15** — Fix: a `Builder.add` that fails leaves the builder unchanged; it used to keep the address and `finish()` gave an ASDU that does not decode.
- **2026-11-21** — File transfer (type ids 120-127): `asdu.TypeId` `f_fr_na_1` .. `f_sc_nb_1`, eight new `ElementKind`/`Element` variants (`file_ready`, `section_ready`, `file_call`, `file_last`, `file_ack`, `file_segment`, `file_directory`, `query_log`), the variable-length `F_SG_NA_1` element (`asdu.max_segment_len`, `maxSegmentLen`), the qualifiers in `info` (`Scq`, `Lsq`, `Afq`, `Frq`, `Srq`, `Sof`, `FileError`, `readU24`/`writeU24`), the sans-I/O `file.Sender` / `file.Receiver` (root `file`), `Outstation` `Options.files` / `file_sink` / `file_section_len` / `file_ioa` with `abortFiles` / `takeFileResult`, and `Client.requestDirectory` / `queryLog` / `fetchFile` / `sendFile` / `takeFileResult` / `abortFiles`. **Source-breaking:** `asdu.Error` gains `SegmentTooLong` and `FileLengthOutOfRange`, `client.Error` gains `FileTransferBusy` and `FileNotFound`, `ElementKind`/`Element` and `TypeId` gain members; an exhaustive `switch` over them needs the new prongs. **Behaviour change:** the type ids 120-127 used to be `error.UnsupportedTypeId` (the client reported them as `Incoming.unsupported_asdu`, the outstation answered cause 44); they now decode, the client reports them as `Incoming.asdu`, and the outstation still answers cause 44 unless `Options.files` / `file_sink` is set. Envelope checked with c104 (`tools/file_transfer_explain.py`); the element octets follow the standard and lib60870's documentation, no live file peer was available.
- **2026-11-21** — **Additive:** `redundancy` (`Arbiter`: redundancy groups of a controlled station, one active connection per group, takeover by a later `STARTDT`, groups by client address; `Server.deactivate` and `state.Connection.deactivate` stop data transfer without a frame) and `ft12` (the IEC 60870-5-101 serial link frame format FT1.2: single, fixed and variable frames, control field, checksum, resynchronising `Framer`).
- **2026-11-21** — **Behaviour change (source-breaking for code naming the type):** `TcpTransport` bounds its reads with `io.operateTimeout` through its own `std.Io.Reader` instead of `poll(2)` on the raw descriptor, so a simulated `std.Io` (a deterministic simulation, a test `Io`) sees the wait and a cancel ends it at once. Under `std.Io.Threaded` the results are the same. The public field `reader` is now a private `TimedReader` instead of `std.Io.net.Stream.Reader` (code that read `reader.?.err` still can; one that passed it as a `Stream.Reader` cannot).
- **2026-11-18** — **Behaviour change:** the outstation no longer reports protection-equipment event points (types 17-19, 38-40) in a station, group or counter interrogation; the type/cause table of IEC 60870-5-101/-104 allows them with cause 3 only. `reportSpontaneous` still sends them. New `TypeId.isSpontaneousOnly`. Only points of those types, which were not representable before today, are affected. Delta mutation: 7 mutants, 6 killed, 1 equivalent (card 941/963, 22 eq).
- **2026-11-18** — **Protection-equipment events (additive):** types 17-19 and 38-40 (`M_EP_TA_1` … `M_EP_TF_1`) are in the shape table (`TypeId.m_ep_ta_1` … `m_ep_tf_1`), with element kinds `protection_event` (SEP + CP16Time2a), `protection_start` (SPE + QDP + CP16Time2a) and `protection_output` (OCI + QDP + CP16Time2a), the new `info.Sep`/`Spe`/`Oci`/`Qdp`, and the CP24/CP56 tag as the time tag. Before, they decoded as `UnsupportedTypeId`. Tests carry hand-built standard octets for all six in both directions plus the wrong-length refusal. Delta mutation: 60 mutants over the new code, 60 killed (card counts cumulative: 935/956, 21 eq).
- **2026-11-17** — **Fix (behaviour change):** `P_ME_NC_1` (type 112) now has the standard element, an IEEE short float plus QPM (5 octets), as the new `ElementKind.parameter_float` / `Element.parameter_float = .{ .value, .qpm }`; before, it shared the 3-octet integer-parameter element, so a standard type-112 ASDU was refused as `ObjectCountMismatch` and a 3-octet one accepted. Additive API; 110/111 are unchanged. SPEC no longer claims protection-event types 17-19/38-40 are in the shape table (they decode as `UnsupportedTypeId`; Backlog).
- **2026-11-17** — Whole-module mutation of `apci`, `asdu`, `info`, `state`, `client`, `outstation` and `transport` (896 mutants, 875 killed, 21 EQUIVALENT/UNOBSERVABLE; the card now carries whole-module counts). Tests added in `src/mutation_test.zig` and `src/transport.zig` (header and reserved-octet edges, `Config.validate` boundaries, timer re-arm/clear points, the whole shape table, element/time-tag bit positions, QOI group edges, cause/negative pairs, reply-queue exact fit and compaction, socket framing); no other behaviour change.
- **2026-10-24** — **NO CONSUMER-VISIBLE CHANGE:** the `strRepeat` helper (the Zig 0.17 stand-in for `**`) builds its string with one `@splat` + `@bitCast` instead of a comptime loop, which Sema evaluated in O(n²) (http's test binary: 323 s → 13 s). Same bytes, faster compile.

- **2026-10-18** — **NO CONSUMER-VISIBLE CHANGE:** `zig fmt` (0.17) rewrote `@intFromEnum`/`@enumFromInt` to `@backingInt`/`@fromBackingInt` in sources and tests; same values, same behaviour.
- **2026-10-10** — tests: deterministic fuzz driver `IEC104_FUZZ` over the existing harnesses (now generic over their choice source; the driver draws a corpus entry with 0-3 octets damaged, maybe truncated) with an in-suite reach test per harness. Harnesses: `apci-decode`, `apci-framer`, `asdu`, `info-time`, `outstation-handle`. Verdict: 200,000 runs each, ReleaseSafe, clean.

- **2026-09-10** — **A1 fix campaign, F8/F9 (test teeth).** F8: the wrap-replay golden test
  called `state.Connection.tick` for its side effects (`_ = c.tick(now);`) and skipped every
  `tx` row in `wrap_table` outright (`if (g.dir != .rx) continue`), so the N(R) this module
  actually chose for its own acks was never compared against what the real `lib60870-C`
  outstation put on the wire — the doc comment's claim that "the w=8 ack cadence the capture
  shows is reproduced rather than assumed" was false the day it was written. The test now
  walks the table in order, tracks `tick`'s pending `send_s_frame` action, and checks it
  against each `tx` row's own `f.control.s.recv_seq` when that row arrives (also caught: the
  capture window does not open on a w=8 cycle boundary — `unacked_rx` had to be fast-forwarded
  to 4, derived from the captured cadence itself, not guessed). Verified with a mutant
  (`+% 1` on the acked N(R)): 6/140 tests failed, including this one, at the exact
  `expectEqual` this fix added; reverted, back to 137/140 (3 skip).

  F9: `outstation.fuzzHandle` ended `o.handle(...) catch return`, so the only failure class it
  could ever report was a panic — structurally blind to a legal, fully-decodable request that
  `handle` itself fails to answer (F3's shape: a decoder that accepted SQ=1 addresses the
  encoder then refused). Added a second oracle: a throwaway pre-walk of the same request
  (`asdu.decode` + drain the object iterator) decides whether the request was well-formed
  end-to-end, including object-level errors raised lazily per object (`ImpossibleTime`, a
  legitimate rejection `handle` is allowed to return even though the header decoded fine);
  when that walk is clean, any `handle` error other than the harness's own `SinkFull` capacity
  limit is now propagated so `std.testing.fuzz` records it as a finding instead of discarding
  it. Verified with a mutant (`onInterrogation` unconditionally returning
  `AddressOutOfRange` for a well-formed general-interrogation request): 11/140 tests failed,
  including the fuzz test itself, propagating the injected error through the new check;
  reverted, back to 137/140 (3 skip). Neither mutant changed production behaviour — both were
  reverted before commit; the numbers above are the RED/GREEN measurement the campaign
  requires, not a shipped change.

- **2026-09-07** — Fuzz reach: all four harnesses drew their input and then threw it away.
  Each opened with `smith.bytes(&buf)` followed by `smith.valueRangeAtMost(u16, 0, buf.len)`;
  a ranged draw reads eight octets as a little-endian u64 and returns the range MINIMUM when
  fewer than eight remain, and `bytes` had already eaten the seed — so `len` was **0 on every
  input**, for ever. `apci.fuzzDecode`, `asdu.fuzzAsdu` and `outstation.fuzzHandle` were called
  with an empty slice; `apci.fuzzFramer` was worse still, because there `len` bounds the
  `while (off < len)` that feeds the framer, so the framer was handed **nothing at all** while
  the test's name promised it never hangs. All four now draw with one `smith.slice(&buf)` and
  carry a corpus of real frames, each seed commented with what it is, plus a corpus guard that
  pins two measured numbers rather than asserting `> 0`. Measured 2026-09-07, before → after:
  `apci.fuzzDecode` 0/19 seeds non-empty and 0 decoded → 19/19 and 6; `apci.fuzzFramer` 0/8
  reaching `feed` and 0 frames yielded → 8/8 and 13; `asdu.fuzzAsdu` 0/12 and 0 objects walked
  → 12/12 and 134; `outstation.fuzzHandle` 0/15 and 0 replies emitted → 15/15 and 19.
  ⛔ `asdu.fuzzAsdu` also drew its three `Params` widths *after* the bytes, i.e. after the input
  was exhausted, so it always ran 1/1/2 — no ASDU this module encodes (`default_params` is
  3/2/2) could be decoded by its own fuzz harness, the header lengths disagreed. The widths now
  travel in the seed as a `value(u64)` word and the guard pins that they arrive as written.

- **2026-09-02** — Drift re-audit (W2, window `d163578..HEAD`). Nine findings, seven fixed:

  - **HIGH, remote stall:** `TcpTransport`'s read timeout bounded only the fully-idle case. It
    polled once — and `poll` returns as soon as **one** octet is readable — after which both
    `readSliceAll`s blocked in the kernel with no deadline at all. A peer that sends one byte, or
    a complete and legal `68 FD` header promising 253 more, parked the read **forever**, and with
    it every t1/t2/t3 timer, because `poll` calls `transport.read` synchronously and `conn.tick`
    never runs again. Cost to the attacker: one connection and one octet; measured still parked at
    10× the configured timeout. The budget is now carried through the whole frame.
    ⚠ Both cancellation tests added in this window use a peer that sends **nothing**, so the
    fixture could not express the hostile input and the timeout was only ever exercised on the one
    path where it worked. ⚠ And `readSliceShort` is short *only at end of stream* — it loops until
    the buffer is full — so the first fix attempt reintroduced the block; it takes `readVec`.
  - **MEDIUM/HIGH, actuation ordering:** the outstation wrote `p.element` — i.e. fired the output
    — and only then built the activation confirmation, which can fail on a full reply sink. The
    breaker had moved, the master was told nothing, and the error then tore the connection down so
    it was never told later either: the HMI keeps showing the pre-command state while the field
    device has moved. The confirmation is now reserved before the output fires.
  - **MEDIUM, remote DoS:** with SQ = 1 the information-object addresses are **synthesised**
    (`base + i`), not read off the wire, and nothing bounded them. A base at the ceiling produced
    addresses this module's own encoder refuses with `AddressOutOfRange`, on the reply path of
    essentially every request type — so one legal 17-octet APDU dropped the connection. Refused at
    decode time now: a frame the decoder accepts must be one the encoder can echo.
  - **MEDIUM, guard disarmed by configuration `init` accepted:** a station configured with the
    reserved all-ones common address silently disabled the **entire** §7.2.4 broadcast guard
    (`isBroadcast` ends in `and self.opts.common_address != bc`), re-opening "stop broadcasting
    actuation" in full — the exact octets the regression test proves are dropped operated the
    point. ⚠ It was pinned as intended by a test whose fixture uses `C_IC_NA_1` only, so it could
    not see that the command case went with it. `init` refuses that address, and an address wider
    than the configured CA size, now.
  - **MEDIUM:** `frame_buf` at the documented minimum (`max_apdu_len`) could not survive ordinary
    TCP segmentation — a partial frame plus a full chunk overflowed it and `feed` returned
    `BufferTooSmall`, an error whose own doc comment said that could not happen. Both `poll`s cap
    the read at `capacity() - pending()`.
  - **LOW:** the reply queue was never compacted after a partial drain, so already-sent octets
    stayed dead space and the queue's effective capacity became "bytes queued since the last
    **complete** drain" — which no caller can size for, and which a master pipelining
    interrogations (legal) turns into `error.SinkFull` out of `poll`, i.e. a dropped connection
    rather than backpressure.
  - **LOW:** an I-format APDU with **no ASDU** was accepted; §5.1 gives it one by definition. It
    was caught downstream, but only after the state machine had counted the frame and advanced
    `recv_seq`. The S- and U-formats already rejected a body they did not expect.

  Recorded, not fixed: the wrap-replay golden test discards `tick`'s action and never compares the
  seven captured S-frames to anything, though the capture contains the w=8 ack cadence; and
  `fuzzHandle` ends in `catch return`, so it can only see a panic — it cannot see "a frame the
  decoder accepted made `handle` return an encoder-side error", which is what the SQ finding is.

- **2026-08-22** — `TcpTransport` now surfaces `error.Canceled` (a new
  `TransportError` variant) instead of `error.ReadFailed`/`error.WriteFailed`
  when a blocked read or write is interrupted by `std.Io`'s `Future.cancel`.
  Covers both the direct blocking read and the `read_timeout_ms` poll path,
  which is not itself a `std.Io` cancellation point and needed an explicit
  `checkCancel` after the wait to see the request at all.
- **2026-08-06** — Security audit: six findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Verified against a
  live capture from `lib60870-C` (and its `c104` Python binding).
- **2026-07-23** — New module: IEC 60870-5-104 telecontrol — APCI/APDU framing, I/S/U
  formats with k/w flow control, ASDU codec for the common type IDs, and a
  transport-agnostic master (controlling station).
