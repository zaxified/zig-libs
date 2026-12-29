# `qpack` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-30** — Performance (decoder): the test whether a section's string
  storage has room is made where the string is copied, not behind a call. After
  the change of 2026-12-29 below the compiler no longer put it there, and an
  ordinary request made ten calls where it had made four: 300 instructions a
  request in a web server on these modules (ReleaseFast), of which this takes
  back 220.

- **2026-12-29** — Performance: the string storage of a section no longer
  grows one step past the 4096 octets a decoder keeps while those are enough.
  With the first size taken from the section (the entry below) a decoder that
  lives on would have freed its storage after every section that decodes to
  more than four times its length, and taken it again for the next.
- **2026-12-29** — Performance: a decoder with nothing kept takes its string
  storage and its list of fields at once, by the size of the section: four
  allocations where there were seven for the request that was measured, when
  the section comes whole (`decodeSection`) and decodes to no more than four
  times its length. An embedder that makes a decoder for each section
  (HTTP/3 without a dynamic table) paid that for every request.
- **2026-12-27** — Fix: `SectionReader.finish` called again after it had
  returned a result reached `unreachable`; it is `StreamCancelled` now.
- **2026-12-27** — Performance: encoding takes 0.41–0.83× the cycles of ls-qpack
  2.7.1 (was 0.50–1.22×) and decoding 0.86–0.91× (was 1.03–1.32×). The Huffman
  coder reads and writes whole words, a string is coded in one pass, and static
  names are found without a search. The octets sent are the same. A list that
  `encodeSection` appends to may grow by the raw length of a string and a few
  octets more than it ends up holding.
- **2026-12-26** — Fix: a reader that started blocked stops counting against
  `max_blocked_bytes` once its entries are there; a waiting reader counts
  against `max_blocked_streams`; `cancelStream` cancels an open reader
  (`StreamCancelled`); `sectionReader` may return `OutOfMemory`; a `no_index`
  field is no longer copied by a Duplicate.
- **2026-12-26** — Fix: after long churn the encoder's lookups walked most of
  its maps (std keeps removed slots); they are rehashed now and then.
- **2026-12-26** — `Decoder.sectionReader` / `SectionReader`: decode a field
  section as its octets arrive, with the limits, errors and result of
  `decodeSection`; only the line in progress is buffered. A reader that waits
  for entries counts against the blocked-stream limit, and `cancelStream`
  cancels an open reader.
- **2026-12-26** — `Encoder.encodeSectionWith`: `SectionOptions` limits the
  encoder stream octets written (RFC 9204 2.1.3 flow control, down to 0) and
  marks fields that are never inserted into the dynamic table, without the
  never-indexed bit.
- **2026-12-26** — Performance: `Encoder.encodeSection` no longer walks every
  unacknowledged section to count the streams at risk of blocking or to find
  the oldest referenced entry, so a peer that never acknowledges costs nothing
  extra per section.
- **2026-12-23** — New module: QPACK field compression for HTTP/3 (RFC 9204),
  encoder and decoder, sans-I/O: static and dynamic table, both instruction
  streams in any chunking, blocked streams, limits and exact error codes.
  Verified against the RFC 9204 Appendix B exchange octet for octet.
- **2026-12-23** — Decoding is faster: Huffman strings are looked up 11 bits at a
  time instead of 4, and a decoder keeps its working buffers (up to 4 KiB)
  between field sections. Benchmark `zig build bench-qpack` against ls-qpack.
- **2026-12-23** — Fix: on a 32-bit target, measuring the Huffman length of a
  string above 143 MiB overflowed; it is counted in 64 bits.
- **2026-12-23** — Fix: an allocation failure inside an insert left half an
  instruction for the peer. `instructions` now holds whole instructions and
  `section` is unchanged after `OutOfMemory`; the encoder stays usable.
- **2026-12-23** — `nextUnblocked` returns `error{DecoderStreamBacklog,
  OutOfMemory}!?Unblocked` and keeps the section on those two (it was lost).
  `cancelStream` drops the blocked section before it queues the instruction.
- **2026-12-23** — A Duplicate or a name reference no longer copies what it
  refers to (table names and values are reference counted), and the decoder's
  working buffers follow the instruction's length.
- **2026-12-23** — `Decoder.settings` returns what to put into SETTINGS.
- **2026-12-23** — `setPeerSettings` may be called again (0-RTT): capacity 0 may
  become non-zero and blocked streams may rise; another change is
  `DecoderStreamError` or `SettingsReduced`. `setTableCapacity` with no table is
  `NotEnabled` instead of writing an instruction.
