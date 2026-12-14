# conntrack

Linux **ctnetlink** client (`NETLINK_NETFILTER` / `NFNL_SUBSYS_CTNETLINK`) — the real netlink
API of the kernel connection tracker, the one `conntrack -L/-G/-I/-D/-E` speaks. Dump the flow
table, look a flow up by tuple, insert, delete, flush, and subscribe to the conntrack event
multicast groups. Pure Zig raw syscalls: no libc, no `conntrack` shell-out, no
libnetfilter_conntrack.

The sibling `procnet` module only *reads* `/proc/net/nf_conntrack`, a lossy text view that many
kernels no longer build at all (`CONFIG_NF_CONNTRACK_PROCFS=n`). ctnetlink is the supported
interface and carries what the text file cannot: 64-bit counters, connmark, zone, entry id,
TCP state, timestamps — and it is writable and event-driven.

Wire framing, TLV walking **and the socket transport** are the `netlink` module's: `nlmsghdr`,
the `nlattr` walkers, `nestBegin`/`nestEnd`, the big-endian attribute accessors every netfilter
family needs, the multi-part dump triage, the typed errno mapping and extended-ACK strings — plus
the socket itself, opened with `netlink.Socket.openProtocolGroups(gpa, NETLINK.NETFILTER, groups)`,
which carries bind, port-id capture, `NETLINK_EXT_ACK`, sequence allocation, the
`MSG_PEEK|MSG_TRUNC` receive-sizing loop and the ACK engine. This module adds the `nfgenmsg`
header, the CTA_* attribute tree and the ctnetlink policy on top. Addresses are `netaddr.Ip`.

## Import

```zig
const conntrack = @import("conntrack");
```

## Usage

```zig
var sock = try conntrack.Socket.open(gpa);
defer sock.close();

// Dump every tracked flow (needs CAP_NET_ADMIN in the netns).
const flows = try sock.dump(.unspec);   // or .ipv4 / .ipv6
defer gpa.free(flows);                  // Flow is pointer-free: one free()
for (flows) |f| {
    if (f.hasStatus(conntrack.IPS.ASSURED)) {
        std.debug.print("{d} -> {d} timeout={d}s\n", .{
            f.orig.src_port.?, f.orig.dst_port.?, f.timeout.?,
        });
    }
}

// Look one flow up by its original tuple.
const key: conntrack.Tuple = .{
    .src = .{ .v4 = .{ 10, 0, 0, 1 } },
    .dst = .{ .v4 = .{ 10, 0, 0, 2 } },
    .proto = conntrack.IPPROTO.UDP,
    .src_port = 5353,
    .dst_port = 53,
};
if (try sock.get(.ipv4, .orig, key)) |f| {
    // …and delete exactly that entry (compare-and-delete on its id).
    try sock.delete(.ipv4, .orig, key, f.id);
}

// Insert a synthetic flow (what `conntrack -I` does).
try sock.insert(.ipv4, .{
    .orig = key,
    .reply = key.invert(),
    .timeout = 120,
    .mark = 0x5a5a,
});

// Events: the blocking read is one call, so the caller owns the loop.
var evs = try conntrack.Socket.openEvents(gpa, conntrack.Group.all_conntrack);
defer evs.close();
while (true) {
    var it = try evs.nextEvents();          // blocks; or poll evs.handle() first
    while (try it.next()) |ev| switch (ev.kind) {
        .new, .update, .destroy => { … ev.flow … },
    };
}
```

## API

- `Socket.open(gpa)` / `.close()` — one `NETLINK_NETFILTER` socket per thread/loop.
- `Socket.openEvents(gpa, groups)` — the same socket bound to conntrack multicast groups
  (`Group.CONNTRACK_NEW/_UPDATE/_DESTROY`, or `Group.all_conntrack`). Needs `CAP_NET_ADMIN`.
- `Socket.dump(family) DumpError![]Flow` — `IPCTNL_MSG_CT_GET` + `NLM_F_DUMP`, restarted on
  `NLM_F_DUMP_INTR`. Free with one `gpa.free`.
- `Socket.dumpWith(FlowQuery) DumpError![]Flow` / `.dumpEachWith(...)` — the same dump with a
  query: `kind` = `.table` / `.zero_counters` (`conntrack -L -z`) / `.dying` / `.unconfirmed`, and a
  `DumpFilter` (`mark` + mask, `status` + mask, `zone`). The filter goes to the kernel and is
  **applied again to every decoded flow**: a kernel too old for an attribute (mark 4.20, status
  5.15, zone 6.8) answers an unfiltered dump, and a caller who asked for one mark never gets all
  of them. Filtered *flush* is not offered (see SPEC "Compared with"). `.zero_counters` is never
  retried and refused with a filter; `FlowQuery.max_flows` bounds the flows returned (`dumpWith`) or delivered to the visitor (`dumpEachWith`, then `error.TooManyMessages` once the dump is drained).
- `Socket.nextExpectEvents()` — `nextEvents` for `Group.CONNTRACK_EXP_*` (`ExpectEventIterator`).
- `Socket.statsCpu()` / `.statsGlobal()` / `.statsExpect()` — `conntrack -S`, `-C`, `-S expect`.
- `Socket.dumpExpect(family) DumpError![]Expect` — the expectation table (`conntrack -L expect`).
- `Socket.createExpect(family, ExpectSpec)` / `.updateExpect(family, ExpectSpec)` /
  `.deleteExpect(family, ExpectKey)` / `.deleteExpectsByHelper(family, name)` /
  `.flushExpect(family)` — `conntrack -I/-D/-F expect`; `NewSpec.helper` attaches a helper to an inserted flow. Creating needs a master flow that has a
  helper, so on a host without a loaded helper module (`nf_conntrack_ftp`, …) it answers
  `error.NotSupported`; the builders refuse a tuple of the wrong family or without the fields its
  protocol needs before the kernel sees it. Delete and flush are separate names, as for flows.
- `Socket.setRecvBuffer(bytes)` / `.recvBufferSize()` — a bigger event-socket buffer postpones
  `error.Overrun`. `NETLINK_NO_ENOBUFS` is deliberately not offered: it would turn lost events
  into a quiet stream.
- `Socket.get(family, dir, tuple) WriteError!?Flow` — one entry by tuple, `null` if untracked.
- `Socket.delete(family, dir, tuple, expect_id) WriteError!void` — delete by tuple;
  `expect_id` (from a previous dump/get) makes it a compare-and-delete.
- `Socket.flush(family) WriteError!void` — drop the whole table. Deliberately a separate name:
  in the kernel a *tuple-less* delete **is** a flush, and no caller should reach that by accident.
- `Socket.insert(family, NewSpec)` / `.update(family, NewSpec)` — `IPCTNL_MSG_CT_NEW` with and
  without `NLM_F_CREATE|NLM_F_EXCL`.
- `Socket.nextEvents() RecvError!EventIterator` — the **only** blocking call in the event path;
  `Socket.handle()` and `Socket.setRecvTimeout(ms)` let a caller drive it from poll/epoll.
- `Socket.lastErrorMessage()` — the kernel's extended-ACK reason for the last failure.
- `Flow` — `family` (the carrying message's `nfgen_family`), `orig`/`reply` tuples plus `status`, `timeout`, `mark`, `id`, `use`, `zone`,
  `counters_orig`/`_reply` (64-bit), `tcp_state`, `tcp_wscale_*`, `tcp_flags_*`,
  `timestamp_start`/`_stop`, `tuple_master`, `helper`, `labels`, `seq_adj_orig`/`_reply`,
  `synproxy`, `sctp`, `dccp`. Every field except `family`, `orig` and `reply` is optional: present iff the kernel sent it. (NAT
  translations show in `reply`: the kernel never sends `CTA_NAT_SRC/DST` in a flow.)
- `Tuple` — `src`/`dst` (`netaddr.Ip`), `proto`, `src_port`/`dst_port` **or**
  `icmp_id`/`icmp_type`/`icmp_code`, plus `isComplete()` and `invert()`.
- `wire` — the whole I/O-free layer (`decodeFlow`, `buildDumpRequest`, `buildGetRequest`,
  `buildDeleteRequest`, `buildNewRequest`, every CTA_*/IPS_* constant), usable without a socket.

Two kernel behaviours worth knowing, both verified live and covered by tests:

- **`CTA_STATUS` on a write is a diff, not an assignment.** The kernel refuses (`EBUSY` →
  `error.Busy`) any request whose status would clear `IPS_CONFIRMED`, `IPS_SEEN_REPLY`,
  `IPS_ASSURED`, `IPS_EXPECTED` or `IPS_DYING`. An insert that sends a status at all must
  therefore include `IPS.CONFIRMED`; sending no status is always safe.
- **`CTA_ID` is not a lookup key.** The kernel finds the entry by tuple and only then compares
  the id — so a delete still needs a tuple, and the id turns it into a compare-and-delete.
- **`error.SubsystemUnavailable` means "no ctnetlink here", not "malformed request".** `dump`/
  `dumpEach`/`flush` send no caller-controlled content (`Family` only), so the kernel's `EINVAL`
  for "no `nf_conntrack_netlink` registered" (e.g. stock OpenWRT) is distinguished from
  `error.InvalidRequest`. `get`/`delete`/`insert`/`update` carry a caller-supplied `Tuple`/
  `NewSpec`, so `EINVAL` there stays `error.InvalidRequest` — it can still mean a malformed
  request (e.g. an insert with no `timeout`). See SPEC.md "EINVAL vs subsystem absent".

## Not provided

No filtered flush, expectation update and delete-by-helper, label writes, `CTA_NAT_*`/`CTA_SECCTX`/`CTA_FILTER` attributes or `NETLINK_NO_ENOBUFS`, and no `nfnetlink_cttimeout`/`cthelper`/`acct`: the reasons are in SPEC *What is deliberately not done*, the open items in *Backlog / deferred*.

## Verify

```sh
zig build test-conntrack                       # goldens + decoder + fuzz; live tests skip
unshare -rn zig build test-conntrack           # + live insert/get/dump/delete + event round-trip
```

Every live test prints `SKIPPED: …` and **passes** when the ctnetlink socket cannot be opened,
`nf_conntrack` is missing, or `CAP_NET_ADMIN` is not held — an unprivileged `zig build test`
stays green. See SPEC.md for the full verification story (byte-exact captures of real
conntrack-tools traffic, the capture command and the live tests).

Provenance: the committed `tools/go_bench/go.sum` was produced by `go mod tidy` for the pinned
`github.com/ti-mo/conntrack v0.6.0` (MIT; the comparative bench's reference, not shipped); the
bench corpus is generated by `tools/bench.zig`, no data file is committed. Clean-room from the kernel UAPI headers
(`linux/netfilter/nfnetlink.h`, `nfnetlink_conntrack.h`,
`nf_conntrack_common.h`, `nf_conntrack_tcp.h`; GPL-2.0 WITH Linux-syscall-note)
plus on-the-wire captures — only the uncopyrightable ABI facts they document are
used, the same Linux-syscall-note mechanism `netlink`/`ebpf`/`tc` rely on.
`conntrack-tools` / `libnetfilter_conntrack` (**GPL-2.0**) are named for WIRE
BEHAVIOR observed by capture; no source was read or ported, and this module
derives nothing from that codebase.