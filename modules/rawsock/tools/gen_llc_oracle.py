#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Recipe for src/testdata/llc_oracle.zig: the LLC, OSI and legacy Ethernet filter words.

Builds an Ethernet savefile of 802.3 frames (an LLC header after a length field), EtherType frames,
SNAP frames, VLAN-tagged forms of both and truncated frames, then asks `tcpdump -n -tt -r` (libpcap,
black box) which frames each expression selects. `filter.compile` + `run` must select the same, and
must refuse what libpcap refuses.

    python3 -I modules/rawsock/tools/gen_llc_oracle.py OUTDIR      # from the repository root
    zig fmt OUTDIR/llc_oracle.zig                                  # then copy it into src/testdata/

Needs tcpdump (libpcap 1.10.x). No privileges. Frame i is stamped at second 1000 + i.

Not in the table: the length primitives (`greater`, `less`, `len`): libpcap measures the frame as it
was on the wire, `run` as it was captured, and this corpus has truncated frames. Expressions libpcap's optimiser proves empty (`decnet and ip`: tcpdump then says
"expression rejects all packets" and exits; filter.compile has no optimiser and builds the program
that matches nothing).
"""
import os, struct, subprocess, sys

D = sys.argv[1].rstrip('/') + '/'
os.makedirs(D, exist_ok=True)

SRC = bytes.fromhex('001122334455')
DSTS = [bytes.fromhex(x) for x in ('ffffffffffff', '0180c2000000', '01005e000001', '00aabbccddee', '09002b000004')]


def eth(dst, tl, payload, tags=()):
    h = dst + SRC
    for tpid, tci in tags:
        h += struct.pack('>HH', tpid, tci)
    return h + struct.pack('>H', tl) + payload


def pad(b, n=46):
    return b + bytes(max(0, n - len(b)))


def llc(dsap, ssap, ctrl, rest=b''):
    return pad(bytes([dsap, ssap, ctrl]) + rest)


def f8023(dst, payload, tags=()):
    return eth(dst, len(payload), payload, tags)


def snap(oui, pid, data=b''):
    return llc(0xaa, 0xaa, 0x03, bytes(oui) + struct.pack('>H', pid) + data)


def isis(pdu, nlpid=0x83):
    # LLC FE FE 03, NLPID at 17, header length, version, id length, PDU type at 21
    return llc(0xfe, 0xfe, 0x03, bytes([nlpid, 0x1b, 0x01, 0x00, pdu, 0x01, 0x00, 0x00]) + bytes(20))


frames = []  # (bytes, caplen)


def add(b, cap=None):
    frames.append((b, len(b) if cap is None else cap))


d = DSTS[0]
# EtherType frames
for ety in (0x0800, 0x86dd, 0x0806, 0x8137, 0x809b, 0x80f3, 0x6001, 0x6002, 0x6003, 0x6004, 0x6007, 0x8100, 0x8847, 0x0600, 0x05dd):
    add(eth(d, ety, bytes(46)))
add(eth(DSTS[1], 0x6003, bytes(46)))
add(eth(DSTS[4], 0x6003, bytes(46)))
add(eth(DSTS[2], 0x0800, bytes(46)))
# STP, NetBEUI, ISO
add(f8023(DSTS[1], llc(0x42, 0x42, 0x03, bytes(35))))
add(f8023(DSTS[1], llc(0x42, 0x42, 0x03, bytes(35))[:10]))
add(f8023(d, llc(0xf0, 0xf0, 0x00, bytes(10))))
add(f8023(d, llc(0xf0, 0xf0, 0x03, bytes(10))))
add(f8023(d, llc(0xfe, 0xfe, 0x03, bytes([0x81]) + bytes(30))))
add(f8023(d, llc(0xfe, 0xfe, 0x03, bytes([0x82]) + bytes(30))))
add(f8023(d, llc(0xfe, 0xfe, 0x03, bytes([0x80]) + bytes(30))))
add(f8023(d, llc(0xfe, 0xfe, 0x03, bytes([0x00]) + bytes(30))))
add(f8023(d, llc(0xfe, 0xfe, 0x03, bytes([0x83]) + bytes(30))))
add(f8023(d, llc(0xfe, 0xfe, 0x03)[:6]))
for pdu in (0x01, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x20):
    add(f8023(d, isis(pdu)))
add(f8023(d, isis(0x11, 0x81)))
add(f8023(d, isis(0x11, 0x82)))
# IPX in its four framings, and near misses
add(f8023(d, llc(0xff, 0xff, 0xff, bytes(40))))
add(f8023(d, llc(0xe0, 0xe0, 0x03, bytes(40))))
add(f8023(d, llc(0xe0, 0xe1, 0x03, bytes(40))))
add(f8023(d, snap((0, 0, 0), 0x8137)))
add(f8023(d, snap((1, 0, 0), 0x8137)))
add(f8023(d, snap((8, 0, 7), 0x8137)))
add(f8023(d, snap((0, 0, 0), 0x8138)))
add(f8023(d, llc(0xff, 0xfe, 0xff, bytes(40))))
# AppleTalk and AARP
add(f8023(d, snap((8, 0, 7), 0x809b)))
add(f8023(d, snap((0x12, 0, 7), 0x809b)))
add(f8023(d, snap((0, 0, 0), 0x809b)))
add(f8023(d, snap((0, 0, 0), 0x80f3)))
add(f8023(d, snap((8, 0, 7), 0x80f3)))
add(f8023(d, snap((1, 0, 0), 0x80f3)))
# LLC control fields (DSAP/SSAP 04): every kind, with and without the poll/final bit
for ctrl in (0x00, 0x02, 0x04, 0x01, 0x05, 0x09, 0x0d, 0x11, 0x15, 0x03, 0x13, 0x6f, 0x7f, 0xaf, 0xbf, 0xe3, 0xf3, 0x43, 0x53, 0x63, 0x73, 0x0f, 0x1f, 0x87, 0x97, 0x17, 0xff):
    add(f8023(d, llc(0x04, 0x04, ctrl, bytes(8))))
# the length field at its edge
for tl in (0x05dc, 0x05dd, 0x0600, 0x0000):
    add(eth(d, tl, llc(0x42, 0x42, 0x03, bytes(35))))
# 802.1Q (and the two other tag types) in front of EtherType and 802.3 forms
for tpid in (0x8100, 0x88a8, 0x9100):
    tag = [(tpid, 5)]
    add(eth(d, 0x6003, bytes(46), tag))
    add(eth(d, 0x0800, bytes(46), tag))
    add(f8023(DSTS[1], llc(0x42, 0x42, 0x03, bytes(35)), tag))
    add(f8023(d, llc(0x04, 0x04, 0x03, bytes(8)), tag))
    add(f8023(d, snap((0, 0, 0), 0x8137), tag))
    add(f8023(d, isis(0x12), tag))
add(eth(d, 0x6003, bytes(46), [(0x8100, 9)]))
add(f8023(d, llc(0x04, 0x04, 0x03, bytes(8)), [(0x8100, 9)]))
# truncated frames: every captured length from 10 to 24 of six base frames
bases = [
    f8023(DSTS[1], llc(0x42, 0x42, 0x03, bytes(35))),
    f8023(d, snap((0, 0, 0), 0x8137)),
    f8023(d, snap((8, 0, 7), 0x809b)),
    f8023(d, isis(0x12)),
    f8023(d, llc(0x04, 0x04, 0x03, bytes(8))),
    eth(d, 0x6003, bytes(46)),
    f8023(d, llc(0xe0, 0xe0, 0x03, bytes(40))),
    eth(d, 0x8137, bytes(46)),
    f8023(d, llc(0x04, 0x04, 0x03, bytes(8)), [(0x8100, 5)]),
]
for b in bases:
    for cap in range(10, 25):
        add(b, cap)

# a SAP test at the edge of the length field (`ether proto 1500` is an LLC SAP test, 1501 an EtherType)
add(eth(d, 0x05dc, llc(0xdc, 0xdc, 0x03, bytes(35))))
add(eth(d, 0x05dd, llc(0xdc, 0xdc, 0x03, bytes(35))))

pcap = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1)
for i, (b, cap) in enumerate(frames):
    pcap += struct.pack('<IIII', 1000 + i, 0, cap, len(b)) + b[:cap]
path = D + 'llc.pcap'
open(path, 'wb').write(pcap)

WORDS = ['stp', 'netbeui', 'iso', 'clnp', 'esis', 'isis', 'l1', 'l2', 'iih', 'lsp', 'snp', 'csnp', 'psnp', 'ipx', 'atalk', 'aarp',
         'decnet', 'lat', 'moprc', 'mopdl', 'sca', 'llc']
LLC_TYPES = ['i', 's', 'u', 'rr', 'rnr', 'rej', 'ui', 'ua', 'disc', 'dm', 'sabme', 'test', 'xid', 'frmr']
EXPRS = list(WORDS) + ['not ' + w for w in WORDS]
EXPRS += ['llc ' + t for t in LLC_TYPES] + ['llc UI', 'llc Sabme', 'not llc i', 'not llc ui', 'not llc xid']
EXPRS += ['iso proto 5', 'iso proto \\clnp', 'iso proto \\esis', 'iso proto \\isis', 'iso proto 0x83', 'iso proto 300', 'iso proto 0']
EXPRS += ['ether proto \\' + n for n in ('stp', 'iso', 'ipx', 'atalk', 'aarp', 'netbeui', 'decnet', 'lat', 'sca', 'moprc', 'mopdl')]
EXPRS += ['ether proto 0x8137', 'ether proto 0x6003', 'ether proto 0x809b', 'ether proto 0x80f3']
EXPRS += [
    'stp or ipx', 'stp and not ipx', 'llc and not stp', 'llc or stp', 'llc and not iso', 'not (stp or llc)', 'iso and not clnp',
    'isis and not (l1 or l2)', 'l1 or l2', 'l1 and l2', 'iih or lsp or snp', 'snp and not csnp', 'not (csnp or psnp) and isis',
    '(ipx or atalk) and not aarp', 'ipx and not aarp or atalk', 'atalk or aarp', 'decnet or lat or moprc or mopdl or sca',
    'not (decnet or sca)', 'ip or llc', 'llc or arp', 'llc and ip', 'not llc and not ip and not ip6',
    'llc rr or llc rnr or llc rej', 'llc u and not llc ui', 'llc i or llc s', 'llc s or llc u or llc i', 'llc and not llc i and not llc s',
    'llc ui or sabme' if False else 'llc ui or llc sabme',
    'ether dst 01:80:c2:00:00:00 and stp', 'ether multicast and llc', 'broadcast and decnet', 'ether src 00:11:22:33:44:55 and not llc',
    'vlan and stp', 'vlan and llc', 'vlan and not llc', 'vlan 5 and decnet', 'vlan and llc ui', 'vlan and isis', 'vlan and ipx', 'vlan and l2',
    'vlan and llc and not stp', 'vlan or llc', 'vlan and (stp or ipx or atalk)',
    'fddi proto 0x800', 'tr proto 0x806', 'fddi proto \\stp', 'fddi host 00:11:22:33:44:55', 'fddi src 00:11:22:33:44:55', 'tr dst host ff:ff:ff:ff:ff:ff',
    'fddi broadcast', 'tr multicast', 'fddi multicast and not llc', 'tr src host 00:11:22:33:44:55 and llc', 'fddi dst 01:80:c2:00:00:00',
    'fddi proto \\decnet or tr proto \\lat',
    'stp && llc', 'stp || ipx', 'llc && stp', 'llc || stp', 'ether proto 1500', 'ether proto 1501',
    'host 10.0.0.1 or llc', 'host 10.0.0.1 or stp', 'tcp or llc', 'ip proto 6 or l1',
]
REFUSED = [  # libpcap refuses these (an error from the compiler, not a syntax error)
    'llc foo', 'llc 3x', 'stp proto 5', 'l1 proto 5', 'ipx host 5', 'aarp src 1', 'atalk proto 1', 'iso src 1', 'iso host 1',
    'decnet proto 6', 'clnp proto 5', 'iso proto \\foo', 'ether proto \\isis', 'ether proto \\clnp', 'ether proto \\llc', 'ether proto \\l1',
    'mpls and stp', 'mpls and decnet', 'pppoes and llc',
]
SYNTAX = [  # libpcap's parser rejects these
    'stp ip', 'llc ip', 'llc host 1.2.3.4', 'llc 3', 'llc rr rr', 'STP', 'Llc', 'IPX', 'DECNET', 'L1', 'ether stp', 'ether llc', 'ip llc',
    'iso proto', 'llc ui sabme', 'lat src', 'decnet less 5', 'fddi stp', 'ether iso', 'llc not', 'fddi', 'tr', 'ether',
]
NOT_BUILT = [  # libpcap compiles these; this compiler does not build them (DECnet addresses, other links)
    'decnet host 1.5', 'decnet src 1.5', 'decnet dst host 1.5', 'decnet net 1', 'mpls and llc', 'pppoes and stp', 'geneve and stp', 'pppoes and ether proto 5', 'geneve and ether proto 5', 'geneve and llc',
]


def esc(e):
    return e.replace('\\', '\\\\')


def run(e, extra=()):
    r = subprocess.run(['tcpdump', '-Z', 'root', *extra, '-n', '-tt', '-r', path, e], capture_output=True, text=True)
    return r


def verdicts(e):
    r = run(e)
    if r.returncode != 0:
        return None
    return sorted(int(float(l.split()[0])) - 1000 for l in r.stdout.splitlines() if l and l[0].isdigit())


def refused(e):
    r = run(e)
    return r.returncode != 0 and 'rejects all packets' not in r.stderr


h = pcap.hex()
z = '// SPDX-License-Identifier: MIT\n// Generated by tools/gen_llc_oracle.py (tcpdump -r, libpcap 1.10.6). Do not edit.\n\n'
z += 'pub const Row = struct { []const u8, []const usize };\n\npub const corpus =\n'
lines = [h[i:i + 100] for i in range(0, len(h), 100)]
for j, l in enumerate(lines):
    z += '    "%s"%s\n' % (l, ' ++' if j < len(lines) - 1 else ';')
z += '\npub const oracle = [_]Row{\n'
seen = set()
nonempty = 0
for e in EXPRS:
    if e in seen:
        continue
    seen.add(e)
    v = verdicts(e)
    if v is None:
        print('NOT IN THE TABLE (libpcap refuses or rejects all):', e, file=sys.stderr)
        continue
    nonempty += bool(v)
    z += '    .{ "%s", &.{%s} },\n' % (esc(e), ('%d' % v[0]) if len(v) == 1 else ' ' + ', '.join(map(str, v)) + ' ')
z += '};\n'
for name, lst in (('refused', REFUSED), ('syntax', SYNTAX), ('not_built', NOT_BUILT)):
    z += '\npub const %s = [_][]const u8{\n' % name
    for e in lst:
        if name == 'not_built':
            ok = verdicts(e) is not None
        else:
            ok = refused(e)
        if ok:
            z += '    "%s",\n' % esc(e)
        else:
            print('NOT REFUSED BY LIBPCAP, left out of %s:' % name, e, file=sys.stderr)
    z += '};\n'
open(D + 'llc_oracle.zig', 'w').write(z)
print('%d frames, %d rows (%d select something)' % (len(frames), len(seen), nonempty), file=sys.stderr)
