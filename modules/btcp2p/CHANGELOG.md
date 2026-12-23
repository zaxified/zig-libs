# btcp2p — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — Fix: the doc comments of `message.Reader.pos`, `serializeInventoryList` and `serializeAddr` state the caller contracts.
- **2026-12-22** — **BEHAVIOURAL (no-panic sweep):** `addrv2.Entry.usable` is `false` and `toTimedNetAddr` is `null` for a hand-built entry whose `addr` has the wrong length for its network (`cjdns`, `ipv6`, `ipv4` read past it, undefined behaviour in ReleaseFast; a short `torv3`/`i2p`/`ipv4` address counted as usable). Decoded entries are unaffected. **Fix:** `decodeBlock` no longer leaks the transaction just decoded when growing its list fails.
- **2026-12-15** — **NO CONSUMER-VISIBLE CHANGE:** whole-module mutation run, 306 of 306 killed; 18 tests added at the edges of the count, length and index bounds (remaining-bytes divisors, caps, BIP152 indexes, addrv2 `usable()` prefixes, trailing-octet refusals); no source line outside tests changed.

- **2026-11-21** — **ADDITIVE:** `addrv2` (BIP155: `addrv2.decodeAddrV2`/`serializeAddrV2`, network ids, checked lengths, `Entry.usable`, conversion to and from `TimedNetAddr`), the six BIP157 compact-filter messages and `filterHash`/`filterHeader` (`compact_filters`), and BIP152 `cmpctblock`/`getblocktxn`/`blocktxn` with `shortIdKey`/`shortId` (`compact_block`). New modules `addrv2`, `compact_filters`, `compact_block` are exported from the root.

- **2026-10-10** — tests: deterministic fuzz driver `BTCP2P_FUZZ` over the existing harnesses (header, block, relay, varbytes, addr, reject, netaddr, version, inventory, locator, headers, envelope); reach labels count real outcomes. No code or API change.
- **2026-10-05** — Mutation run: 41 of 41 killed, 0 equivalent; 6 tests added (command
  printable-range edges and a 12-byte command, `MAX_PAYLOAD_LENGTH` edge on decode and refusal
  on encode, `consumed` across two frames, `MAX_INV_ENTRIES` isolated and its edge,
  `MAX_ADDR_ENTRIES` edge, a minimal `MIN_TX_LEN` transaction). No code change.
- **2026-10-05** — Scope re-surveyed (SPEC `## Compared with`), verdict unchanged at **mvp**. The
  2026-09-30 survey still listed `sendheaders`, `wtxidrelay`, `feefilter`, `sendcmpct`, `mempool` as
  missing although `relay.zig` had landed the same day; SPEC, README and the Backlog now agree with
  the code. What keeps the scope at mvp is named: no `addrv2` (a crawler misses Tor v3/I2P/CJDNS
  peers, most of the reachable network) and no BIP157 filter messages (a light client has no
  protocol); compact blocks and BIP324 are filed as Backlog-grade, BIP37 bloom as not doing. Table
  re-checked, bitcoinj and NBitcoin added. Docs only.

- **2026-09-30** — New `relay` messages every current Core peer sends around the handshake:
  `sendheaders`, `wtxidrelay`, `sendaddrv2`, `mempool` (names in `relay.command`, payload checked by
  `expectEmpty`), `feefilter` (`decodeFeeFilter`/`serializeFeeFilter`, fee rate within `MAX_MONEY`) and
  `sendcmpct` (`decodeSendCmpct`/`serializeSendCmpct`). Ordering rules (e.g. `wtxidrelay` before `verack`)
  are documented and stay the caller's. `addrv2` and the compact-block messages themselves remain backlog.

- **2026-09-14** — **BREAKING (error set widened):** `serializeBlock` returns
  `bitcointx.SerializeError` instead of `Allocator.Error`, following `bitcointx` audit M3: a
  hand-built `Block.txns` entry declaring `has_witness` without one witness stack per input is now
  `error.WitnessCountMismatch` rather than a ReleaseFast SIGSEGV or a silently truncated block.

- **2026-09-08** — **The two `--fuzz` aids in `fuzzDecodeBlock` and `fuzzDecodeMessage` still
  had not run once in the ordinary lane.** Both are knobs drawn AFTER the byte draw, and
  `Smith.slice` leaves the seed exhausted, so `smith.value(bool)` returned its weight minimum:
  measured 2026-09-08, the block's transaction-count bias fired on **0 of 6** seeds and the
  envelope's magic stamp on **0 of 14**. (The 2026-09-07 entry below records the same branches
  being unreachable for a different reason and fixing only the first half.) Seeds carrying a
  `u64` word per knob now make each branch do visible work: `genesis_bad_count` is the genesis
  block with its `01` transaction count replaced by a `0xfd` CompactSize prefix — refused as it
  stands, accepted once the bias rewrites offset 80 — and three magic-less veracks are each
  accepted by exactly one network once the stamp runs. Both corpus guards replay the knobs and
  pin them as exact counts (`biased`/`txns`, `stamped`/`stamped_accepted`), never `> 0`, because
  an empty block and a bad-magic refusal both score the same on `accepted` alone. Tests only.

- **2026-09-07** — **All eleven fuzz harnesses now receive their input; none of
  them did before.** Every one opened `smith.bytes(&buf)` and then drew the
  length with a ranged draw. `bytes` takes `@min(buf.len, in.len)` octets, so
  the ranged draw found fewer than the eight it needs and returned the range
  MINIMUM — the length was **0**, and the decoder was called with an empty
  slice while the input sat unread in the buffer. Measured directly over every
  buffer size and frame length this module uses (24…344 octets against buffers
  of 64/96/256/512): the drawn length is 0 in all twelve combinations. Each now
  draws with one `smith.slice`.
  This mattered more here than in a text protocol. `decodeMessage` is the
  module's untrusted-input boundary and it gates on a 4-octet magic, an
  `IsCommandValid()`-shaped command field, and a 4-octet `sha256d` prefix over
  the payload: undirected octets reach the checksum comparison with probability
  ~2^-32 and pass it with ~2^-32 more, so no amount of fuzzing gets past the
  envelope. Every harness now carries a corpus taken from this module's own
  externally anchored value tests — the wiki's verack and 60002 version
  envelopes, the genesis block and its header, the `addr` and `net_addr`
  hexdumps, and the `inv` payload Wireshark's dissector read for us — plus one
  frame per typed refusal each decoder names. Those anchors were moved to
  container-level constants so the corpus seeds the SAME octets the anchor
  tests assert on, not a re-transcription of them.
  ⭐ `fuzzDecodeVersion`'s buffer was **256 octets, and could not have reached
  `error.SubversionTooLong` no matter what it was fed**: `max_subversion_length`
  is 256, so the shortest `version` payload that triggers it is 344 octets, and
  a seed longer than the buffer does not arrive truncated — it arrives EMPTY.
  Buffer raised to 512; both the at-cap and the one-over user agents are now in
  the corpus.
  ⭐ Two comments in these harnesses described behaviour that had never once
  happened. `envelope.fuzzDecodeMessage` said it stamped a real magic into the
  frame "half the time" — the guard was `bytes.len >= 4`, and `bytes` was always
  empty. `block.fuzzDecodeBlock` said it biased the `txn_count` octet "half the
  time" — that guard tested `buf.len` (a compile-time 512, so always true) where
  it meant the drawn length, and the `value(bool)` beside it came after a draw
  that had already eaten the input, so it was false on every execution. The
  block bias is now bounded by the drawn length, so it can only rewrite an octet
  the decoder will actually read.
  ⭐ The nine corpus guards are the part worth keeping: each asserts that every
  seed reads back non-empty (a seed longer than the harness's buffer silently
  reads back EMPTY — exactly what the two 34x-octet version seeds would have
  done against the old buffer) and pins how many the decoder accepts, because
  acceptance is not reach. Measured: envelope 6 of 14, message 4 of 12,
  net_addr 4 of 6, block_header 4 of 6, block 2 of 6, handshake 4 of 7,
  addr 3 of 7, reject 4 of 8, inventory 3 of 7, locator 2 of 5, headers 3 of 6.
- **2026-08-23** — Fixed `Message.commandName()`: its receiver was `self: Message`
  (by value), but `command` is a `[COMMAND_LEN]u8` embedded in `Message` itself, so
  the returned slice pointed into the callee's own stack-local copy — dangling the
  instant the function returned. A caller reading the result immediately in the
  same expression could get away with it; one intervening call (e.g.
  `std.debug.print`) was enough to read back poisoned/garbage bytes instead of the
  command. Receiver is now `self: *const Message`. Regression test added
  (`envelope.zig`, "F2 regression").
- **2026-08-06** — Security audit: four findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Verified: Four
  genuinely external anchors, all byte-exact.
- **2026-07-29** — New module: Bitcoin P2P wire-message codec — the message envelope
  (4-byte network magic for mainnet/testnet3/regtest/signet, 12-byte NUL-padded command,
  little-endian length, double-SHA256 checksum).
