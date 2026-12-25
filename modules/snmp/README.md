# snmp

Pure-Zig **SNMP v1 / v2c / v3 manager**: a BER/ASN.1 codec, OID handling, the
SNMP message/PDU model, a transport-agnostic client, and a complete SNMPv3 USM
stack (authentication, privacy, discovery, anti-replay). Feeds the
network-device management work (alongside `netlink`, `nftables`, `icmp`).

- No mature pure-Zig SNMP implementation exists.
- **Deps:** `aes192` (the AES-192/256 block cipher for the privacy modes; std has none).
- **Platform:** any (codec, OID, message model and clients are pure
  computation; only the optional `UdpTransport` adapter touches
  `std.Io.net`).
- **Model after:** SNMP v1 RFC 1157 + v2c RFC 3416/1905 + v3 RFC 3412/3414/3826
  + RFC 7860; net-snmp behavior.
- **Scope:**
  - **BER codec** (`ber`): the ITU-T X.690 subset SNMP needs — definite
    lengths only (short + long form, indefinite rejected), single-byte tags,
    INTEGER, OCTET STRING, NULL, OBJECT IDENTIFIER, SEQUENCE, the RFC 2578
    application types (IpAddress [APPLICATION 0], Counter32 [1],
    Gauge32/Unsigned32 [2], TimeTicks [3], Opaque [4], Counter64 [6]) and
    the v2c varbind exceptions (noSuchObject / noSuchInstance /
    endOfMibView as context tags). One-pass backwards encoder; fully
    bounds-checked decoder — malformed input is a typed error, never a
    panic.
  - **OID** (`oid.Oid`): bounded arc count (64), dotted-decimal
    parse/format, `eql` / `startsWith` / `order` / `append`; BER wire form
    (40*x+y first octet, base-128 subidentifiers, overlong-padding
    rejection) in the codec.
  - **Messages** (`message`): `SEQUENCE { version, community, PDU }` with
    all v1 + v2c PDUs — GetRequest [0], GetNextRequest [1], Response [2],
    SetRequest [3], v1 Trap [4] (decode + `encodeTrapV1`), GetBulkRequest [5],
    InformRequest [6], SNMPv2-Trap [7], Report [8]. Lazy typed varbind
    iteration; GetBulk's non-repeaters/max-repetitions handled per RFC 3416
    (negatives clamp to 0).
  - **Client** (`Client`): manager behind a `Transport` seam ("send request
    bytes, receive reply bytes"), so everything is offline-testable —
    `get`, `getNext`, `getBulk` (v2c), `set`, request-id allocation and
    matching, error-status surfacing, a retry policy (`Options.retries`, default 5, same id re-sent on timeout), notification sending (`trapV1`, `trapV2`, `inform`; `V3Client.inform`; `sysUpTime.0` + `snmpTrapOID.0` inserted for v2), and a GetNext `walker` and a
    GETBULK `bulkWalker` with subtree, endOfMibView/noSuchName, and
    OID-not-increasing guards. `UdpTransport`
    is an optional real `std.Io.net` adapter (UDP/161); tests never send.
  - **SNMPv3 framing** (`v3`): the RFC 3412 message envelope
    (`msgID` / `msgMaxSize` / `msgFlags` / `msgSecurityModel`), the opaque
    `msgSecurityParameters` OCTET STRING, and the ScopedPDU
    (`contextEngineID`, `contextName`, PDU) in both the plaintext and the
    encrypted branch of the `ScopedPduData` CHOICE.
  - **USM** (`usm`): the `UsmSecurityParameters` (de)serializer — a BER
    SEQUENCE **nested inside** the envelope's OCTET STRING; the RFC 3414 §A.2
    password→`Ku`→`Kul` derivation (1 MB expansion + `H(Ku ‖ engineID ‖ Ku)`);
    and authentication for **six** protocols: HMAC-MD5-96 and HMAC-SHA-1-96
    (RFC 3414 §6/§7) plus HMAC-SHA-224/256/384/512 (RFC 7860) with their
    differing truncation lengths (12/12/16/24/32/48). The digest is computed
    over the whole datagram with `msgAuthenticationParameters` **zero-filled to
    its final length** and written back in place, and verification compares in
    **constant time** (`std.crypto.timing_safe`).
  - **Privacy** (`priv`, `des`): CBC-DES (RFC 3414 §8, on a from-scratch FIPS
    46-3 DES — see the note below), AES-128-CFB128 (RFC 3826) and AES-192/256-CFB128
    (`aes192_cfb`/`aes256_cfb` draft-blumenthal, `aes192_cisco_cfb`/`aes256_cisco_cfb`
    Reeder/Cisco key extension — net-snmp's four variants; `priv.localizeKey` derives
    the extended key), with the correct key/pre-IV/salt derivation and the
    boots‖time‖salt IV.
    `priv.encrypt` takes a `priv.SaltSource`, **not** a salt: the library draws
    `msgPrivacyParameters` from a never-repeating counter and hands it back in
    `Encrypted.salt`, so no caller can accidentally reuse one. Pinning a salt to
    reproduce a published vector or a captured datagram is the explicit opt-in
    `priv.SaltSource.fixedForInterop`. What the counter cannot supply on its
    own is where it *starts*: RFC 3826 §3.1.2.1 requires a pseudo-random
    boot-time value, and this module owns neither an RNG nor a clock, so an
    authPriv `V3Client` must name one —
    `.{ .salt_seed = .{ .csprng = <64 bits from your CSPRNG> } }`. Leaving it
    out is not a default, it is `error.SaltSeedRequired` on the first encrypted
    message; `.fixed_for_test` is the reproducible-vector arm. See SPEC.md for
    what the guarantee covers, what it does not, and what a shared seed costs
    per cipher mode.
  - **Anti-replay** (`timewin`): the RFC 3414 §3.2 ±150 s window with
    per-engine boots/time state, in both the authoritative and
    non-authoritative roles. **Report-PDUs are held to the same window** as
    data (an authenticated Report about the engine we already hold a clock
    for is dated before it is acted on), and the non-authoritative clock is
    only ever LATCHED FORWARD — RFC 3414 §3.2's update rule: adopt the
    larger boots, and at equal boots the larger `engineTime`. The window is
    measured against the notion `engine_time`, which `timewin.advance` (or
    `advanceEngineTime`) moves. Nothing a peer
    sends can move `latestReceivedEngineTime` backwards, so no Report can
    lower the replay floor. The cost of that is stated plainly: a client
    whose cached clock has been driven too far AHEAD (only reachable through
    the unauthenticated discovery probe) cannot be walked back down by a
    Report — it has to re-discover.
  - **Reports** (`report`): the Report-PDU is the engine's error channel, not
    data. Every RFC 3414 §5 `usmStats*` counter and RFC 3412 §5.2
    `snmpUnknown*` counter is classified into a typed `Reason`/error
    (`UnknownEngineId`, `NotInTimeWindow`, `WrongDigest`, `UnknownUserName`,
    `UnsupportedSecLevel`, `DecryptionError`, …), with `unknown` for anything
    outside the modelled set.
  - **v3 client** (`V3Client`): over the *same* `Transport` seam as `Client`.
    `noAuthNoPriv` / `authNoPriv` / `authPriv`; the RFC 3414 §4 **engine
    discovery** handshake exposed as a public `discover` (plus `seedEngine` for
    a caller-driven or cached identity); one RFC-sanctioned retry after a
    recoverable Report; downgrade rejection; `get`/`getNext`/`getBulk`/`set`
    a v3 `walker` and `bulkWalker`. Makes no time-of-day calls — a stale clock self-corrects
    from the engine's authenticated `notInTimeWindows` Report.
  - **v3 notification receiver** (`V3Receiver`, sans-I/O): authenticated and
    encrypted SNMPv2-Trap and InformRequest. `rx.receive(datagram, .{ .boots,
    .time })` returns the event and, for an inform, the Response to send back —
    or the reason and the RFC 3414 Report (discovery, time synchronisation,
    bad credentials). The user table is yours (`ReceiverUser.init`, passwords or
    localized keys, optionally pinned to an engine id), as is the fixed-size
    cache of trap senders (`[]EngineSlot`): a flood of made-up engine ids
    writes nothing into it. A message must arrive at exactly the user's
    security level. The window of a trap sender ages with the `LocalClock` you
    pass (its newest time plus the seconds elapsed here), so pass a clock that
    advances. A replay is still accepted inside that window, for a suppressed
    trap newer than everything received, and as the first message of an engine
    (`Received.first_contact`: after a start, `flush` or eviction).

    ```zig
    var users: [1]snmp.ReceiverUser = undefined;
    try users[0].init(.{ .name = "ops", .level = .auth_priv, .auth_protocol = .hmac_sha256,
        .auth = .{ .password = auth_pw }, .priv = .{ .password = priv_pw } });
    var cache: [64]snmp.EngineSlot = undefined;
    var rx = try snmp.V3Receiver.init(.{ .users = &users, .cache = &cache,
        .engine_id = my_engine_id, .salt_seed = .{ .csprng = seed64 } });
    switch (try rx.receive(datagram, .{ .boots = boots, .time = uptime_s })) {
        .notification => |n| { handle(n); if (n.reply) |r| try send(r); },
        .rejected => |x| if (x.reply) |r| try send(r), // a Report; rate-limit as you like
    }
    ```
  - **DES note.** Zig's `std.crypto` has no DES, so this module carries its own
    (`des.zig`, from FIPS 46-3). It is provided **for interop with legacy
    agents only and is not a recommendation** — single DES has a 56-bit key and this implementation is table-driven, not constant time.
    Prefer AES-128-CFB (RFC 3826), and prefer the RFC 7860 SHA-2 auth
    protocols over MD5/SHA-1.
## Not provided

No agent/engine (server) side, no MIB/SMI parsing, no SNMPv3 over TLS/DTLS (RFC 6353). What is
deferred is in SPEC *Roadmap*.

**Notification receipt** is checked against net-snmp 5.9.4.pre2 (`snmptrap`, `snmpinform`, `snmptrapd`,
every auth x privacy pair, both directions): `zig build interop-snmp`.

**Verified against a real agent.** The v3 stack is checked three ways: the
RFC 3414 Appendix A.3 key-derivation KATs; byte-exact goldens captured from
net-snmp 5.9.4's own `snmpget -v3 -d` (whose digests we both *verify* and
*regenerate bit-for-bit*); and a gated live test that runs discovery + an
authPriv GET + a walk against a real `snmpd`. See `SPEC.md` for the exact
matrix and how to re-run it.

Provenance: clean-room from RFC 1157 (SNMPv1), RFC 1905/3416 (SNMPv2c
protocol operations), RFC 2578 (SMI types), ITU-T X.690 (BER), RFC 3412
(SNMPv3 message processing / ScopedPDU), RFC 3414 (USM: security parameters +
§8 DES-CBC privacy + §3.2 time-window), RFC 3826 (AES-128-CFB privacy),
RFC 7860 (SHA-2 auth), FIPS PUB 46-3 (DES, public domain) and NIST SP 800-38A
(CFB mode), both KAT-verified — original work of the zig-libs authors (MIT).
net-snmp (BSD-like license) is cited as a behavior reference and is otherwise
used as a black-box interop oracle (run it, capture its packets, compare) and,
for the AES-192/256 privacy key extension and variant OIDs (draft-blumenthal-aes-usm-04
plus the Reeder/Cisco extension), its `keytools.c`/`snmpusm.c` were read for the
algorithm — no code copied, so it carries no attribution obligation.