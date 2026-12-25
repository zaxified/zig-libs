# l2disco

A pure-Zig **Layer-2 / neighbor-discovery codec** — parse *and* build the
wire formats a host or switch uses to announce and learn about its
neighbours. It is a codec only: it works on frame-payload byte buffers and
never opens a socket (raw capture via AF_PACKET / BPF is a separate module).

Scope: a spec-complete pure-Zig LLDP / CDP / ARP / DHCPv4 / DHCPv6 / ICMPv6 ND codec;
it feeds network-discovery tooling that previously only faked these frames.

## What's in it

| Sub | Protocol | Coverage |
|-----|----------|----------|
| `lldp` | IEEE 802.1AB LLDPDU | 7-bit-type / 9-bit-length TLV stream; mandatory Chassis ID (MAC / network-address / interface-name subtypes), Port ID, TTL, End-of-LLDPDU; optional Port Description, System Name/Description, System Capabilities (+ enabled), Management Address; org-specific (type 127) with IEEE 802.1 (port VLAN, port+protocol VLAN, VLAN name, protocol identity, VID usage digest, management VID, link aggregation, DCBX PFC and application priority), 802.3 (MAC/PHY, power via MDI incl. 802.3at, link aggregation, max frame size) and LLDP-MED / TIA-1057 (capabilities, network policy = voice VLAN, location (with `MedLocation.coordinate()`, `civic()`, `elin()`, which return an error for a malformed LCI and null for another format), extended power, inventory) decoding; unknown TLVs pass through raw. Typed `Lldpdu` model + iterators + `Builder`. |
| `cdp` | Cisco Discovery Protocol | version/holdtime/checksum header + type/length TLVs (Device ID, Addresses, Port ID, Capabilities, Software Version, Platform, VTP domain, Native VLAN, Duplex, VoIP VLAN reply, power consumption, MTU, trust, CoS, system name, management addresses, location); RFC 1071 checksum compute/verify; unknown TLV passthrough. Typed `Frame` + `Builder`. |
| `arp` | RFC 826 | generic `Packet` (variable hardware/protocol address lengths) plus the typed Ethernet+IPv4 `EthIpv4` request/reply/gratuitous/probe case. |
| `dhcp` | RFC 2131 + options RFC 2132 | fixed header + magic cookie + options TLV list (message type, requested IP, server id, lease time, subnet mask, routers, DNS servers, domain/host name, parameter request list, client id, NTP servers (42), vendor-specific (43), vendor class (60), TFTP server / bootfile (66/67), relay agent info (82, sub-option iterator), domain search (119, RFC 1035 compression), classless static routes (121, RFC 3442), End/Pad); captive portal (114, RFC 8910), typed fields also filled from overloaded `file`/`sname`; unknown option passthrough. Typed `Message` + `Builder`. |
| `dhcp6` | DHCPv6 (RFC 8415) | client/server and relay headers; option framing checked at parse; typed DUID (LLT/EN/LL/UUID), elapsed time, preference, rapid commit, status code, IA_NA / IA_TA / IA_PD with IA Address and IA Prefix, option request, DNS and SNTP servers, domain list, Client FQDN (partial names flagged), Vendor and User Class (all instances), Reconfigure Message / Accept, IA prefix exclude, captive portal; `Message.unwrap` peels relay chains iteratively with a depth limit; `Builder` with nested options (`begin`/`end`). Other options pass through raw. |
| `nd` | IPv6 Neighbor Discovery (RFC 4861) | RS/RA/NS/NA/redirect bodies, option walk (source/target link-layer address, prefix information, MTU, RDNSS, captive portal), the SNAC Router flag, the ICMPv6 checksum, solicited-node address + its multicast MAC, and NS/RS builders — the IPv6 counterpart of `arp`. |
| `mac` | — | small 48-bit EUI-48 helper: `aa:bb:cc:dd:ee:ff` parse/format + broadcast/multicast/locally-administered predicates. |

Everything is bounds-checked: malformed or truncated input is a typed error,
except `lldp.OrgSpecific.decode`, which returns null for a value it cannot read as
well as for one it does not recognize. Builder contract violations are typed
errors too (`dhcp.BuildError.InvalidOptionCode` / `InvalidAddressList`,
`arp.EncodeError.InvalidLength`); the only checked panics are an out-of-range index in
`dhcp.Ip4List.at` / `nd.Rdnss.at` and a short buffer in `Mac.format`. Parsing allocates
nothing (iterators slice the input buffer); builders write into a caller-provided buffer.

**`cdp.Frame.parse` verifies the RFC 1071 checksum by default.** That is correct — this codec
should catch corrupted or spoofed traffic — but a lot of real gear, and virtually every hand-rolled
test injector, emits a zero checksum. If parsing is failing with `ParseError.BadChecksum` on a
frame you built by hand or captured from an odd device, pass `.{ .verify_checksum = false }`; the
default itself is not going to change.

## Tolerant parsing (opt-in)

Both `lldp` and `cdp` are strict by default: a malformed TLV anywhere in the input discards the
whole parse. That is the right default — a codec that silently drops bytes it disagrees with is
not trustworthy — but for on-the-wire neighbour discovery ("which switch and port am I wired to?"),
losing an entire neighbour because one non-identifying TLV from a cheap device is malformed is a
real loss too. Two options exist for that, both opt-in, both defaulting to the strict behaviour:

- **`lldp.ParseOptions.tolerant_optionals`** (default `false`): when `true`, a malformed *optional*
  TLV (System Capabilities of the wrong length, an internally-inconsistent Management Address) is
  skipped instead of aborting the parse; `Lldpdu.skipped_optionals` counts how many were dropped.
  The mandatory Chassis ID / Port ID / TTL trio — and its ordering — is never relaxed by this option
  and always still fails the parse if malformed, in both modes.
- **`cdp.ParseOptions.tolerant_trailing_tlv`** (default `false`): when `true`, a truncated or
  malformed *trailing* TLV — the shape real 802.3 zero-padding to the 60-byte Ethernet minimum
  produces once the TLV walk reaches it — stops the walk and returns what parsed instead of failing
  the whole frame; `Frame.trailing_tlv_truncated` reports whether this happened.

## Not provided

802.1Qbg CDCP and the final-standard EVB TLV, builders for the remaining 802.1 TLVs (VLAN name, protocol identity, ...),
and the vendor discovery protocols (EDP/FDP/SONMP): see SPEC.md
*What is deliberately not done* and *Backlog / deferred*.

## Depends on

- `netaddr` — `Ip` parse/format for LLDP/CDP management, ARP and DHCP
  addresses.
- `icmp` — the RFC 1071 checksum for CDP and the ICMPv6 ND checksum.

## Test

```
zig build test-l2disco
```

Each protocol has golden-byte KATs (transcribed from the specs) asserting
the parsed typed model and round-tripping build → parse, plus
malformed-input and 1000-iteration garbage-sweep tests.

Provenance: clean-room from the specifications: IEEE 802.1AB (LLDP) and the
IEEE 802.1 / 802.3 organizationally-specific TLV definitions, the publicly
documented Cisco CDP frame format (a Cisco-proprietary but publicly
described / reverse-engineered format — behaviour reference only), RFC 826
(ARP), and RFC 2131 / RFC 2132 (DHCP). Test data is a separate matter and is
answered in [`NOTICE`](NOTICE) beside this file: the module vendors real
tcpdump `tests/*.pcap` capture frames (BSD-3-Clause), which carry required
attribution, and that file is where the obligation lives. No third-party dissector source
(Wireshark, lldpd, net-snmp, tcpdump) was consulted or copied. `src/testdata/tcpdump_facts.zig`
(`tools/tcpdump_oracle.py`) holds frames built from the standards and the facts the `tcpdump`
program printed for them — observed output of a black-box tool, exempt per root `NOTICE` §0.
DHCPv6 and the LLDP-MED location decoders are clean-room from RFC 8415, RFC 3646, RFC 4075, RFC 3825 and RFC 4776; the gopacket v1.7.2/v1.7.5 and insomniacslk/dhcp sources (both BSD-3-Clause) were read for their feature lists only and nothing was ported (gopacket's `lldp.go` was also read for the byte layouts of the EVB, Cisco PoE and Profinet TLVs, which are facts about the wire; `tools/go_orgtlv/` runs gopacket as a black-box oracle on them). `tools/go_bench/` holds a Go benchmark program written for this repository (BSD-3-Clause header); its `go.mod` names gopacket v1.7.5 and insomniacslk/dhcp c6bb46ad3f3a, and its `go.sum` was produced on 2026-11-04 by `go build -mod=mod` against proxy.golang.org with the checksum database on (so the hashes are the sum database's), after the sources were swept for exec, cgo, net/http and init.
License: MIT.
