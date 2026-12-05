// SPDX-License-Identifier: MIT
//
// Rust side of `zig build bench-netlink -- --vs=rust`
// (modules/netlink/tools/bench.zig): netlink-packet-route 0.33.0 (MIT), the
// typed message model of the rust-netlink project, over the corpus the Zig
// program wrote, doing the same work as `go_bench/main.go`.
//
//   rust_bench <work dir> <workload>    name \t ns/op \t count
//
// Workloads dec_link, dec_addr, dec_route, dec_neigh, enc_route (one op = the
// 64 inputs). The decoders run `<Message>::parse` on the payload that follows
// the 16-byte netlink header (the family header plus attributes), into the
// crate's typed enums, and add up exactly the fields the Go and Zig sides add
// up; the encoder builds a `RouteNetlinkMessage::NewRoute` inside a
// `NetlinkMessage`, finalizes and serializes it (what rtnetlink does before it
// sends) and adds the length plus every byte after the header. The counts must
// equal the Zig side's: that is the interop gate.
use netlink_packet_core::{NetlinkHeader, NetlinkMessage, NetlinkPayload, Parseable};
use netlink_packet_route::address::{AddressAttribute, AddressMessage};
use netlink_packet_route::link::{InfoData, InfoVlan, InfoVxlan, LinkAttribute, LinkInfo, LinkMessage};
use netlink_packet_route::neighbour::{NeighbourAddress, NeighbourAttribute, NeighbourMessage};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteMetric, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

fn die(m: &str) -> ! {
    eprintln!("{m}");
    std::process::exit(1)
}

fn sum(b: &[u8]) -> u64 {
    b.iter().map(|&c| c as u64).sum()
}

fn ip_sum(a: &IpAddr) -> u64 {
    match a {
        IpAddr::V4(v) => sum(&v.octets()),
        IpAddr::V6(v) => sum(&v.octets()),
    }
}

fn decode_link(m: &[u8]) -> u64 {
    let l = LinkMessage::parse(m).unwrap_or_else(|e| die(&format!("link: {e}")));
    let mut t = l.header.index as u64;
    for a in &l.attributes {
        match a {
            LinkAttribute::Mtu(v) => t += *v as u64,
            LinkAttribute::TxQueueLen(v) => t += *v as u64,
            LinkAttribute::OperState(s) => t += u8::from(*s) as u64,
            LinkAttribute::Link(v) => t += *v as u64,
            LinkAttribute::Controller(v) => t += *v as u64,
            LinkAttribute::IfName(n) => t += sum(n.as_bytes()),
            LinkAttribute::Address(mac) => t += sum(mac),
            LinkAttribute::Stats64(s) => t = t.wrapping_add(s.rx_bytes).wrapping_add(s.tx_bytes),
            LinkAttribute::LinkInfo(infos) => {
                for i in infos {
                    if let LinkInfo::Data(d) = i {
                        match d {
                            InfoData::Vlan(vs) => {
                                for v in vs {
                                    if let InfoVlan::Id(id) = v {
                                        t += *id as u64;
                                    }
                                }
                            }
                            InfoData::Vxlan(vs) => {
                                for v in vs {
                                    match v {
                                        InfoVxlan::Id(x) => t += *x as u64,
                                        InfoVxlan::Port(x) => t += *x as u64,
                                        InfoVxlan::Ttl(x) => t += *x as u64,
                                        InfoVxlan::Group(g) => t += sum(&g.octets()),
                                        InfoVxlan::Link(x) => t += *x as u64,
                                        _ => {}
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    t
}

fn decode_addr(m: &[u8]) -> u64 {
    let a = AddressMessage::parse(m).unwrap_or_else(|e| die(&format!("addr: {e}")));
    let mut t = a.header.index as u64 + a.header.prefix_len as u64 + u8::from(a.header.scope) as u64;
    for at in &a.attributes {
        match at {
            AddressAttribute::Address(ip) => t += ip_sum(ip),
            AddressAttribute::Label(l) => t += sum(l.as_bytes()),
            AddressAttribute::CacheInfo(c) => t += c.ifa_valid as u64 + c.ifa_preferred as u64,
            AddressAttribute::Flags(f) => t += f.bits() as u64,
            _ => {}
        }
    }
    t
}

fn route_addr_sum(a: &RouteAddress) -> u64 {
    match a {
        RouteAddress::Inet(v) => sum(&v.octets()),
        RouteAddress::Inet6(v) => sum(&v.octets()),
        _ => 0,
    }
}

fn decode_route(m: &[u8]) -> u64 {
    let r = RouteMessage::parse(m).unwrap_or_else(|e| die(&format!("route: {e}")));
    let mut table = r.header.table as u64;
    let mut t = 0u64;
    for a in &r.attributes {
        match a {
            RouteAttribute::Oif(v) => t += *v as u64,
            RouteAttribute::Priority(v) => t += *v as u64,
            RouteAttribute::Table(v) => table = *v as u64,
            RouteAttribute::Gateway(g) | RouteAttribute::PrefSource(g) | RouteAttribute::Destination(g) => {
                t += route_addr_sum(g)
            }
            RouteAttribute::Metrics(ms) => {
                for x in ms {
                    if let RouteMetric::Mtu(v) = x {
                        t += *v as u64;
                    }
                }
            }
            RouteAttribute::MultiPath(hops) => {
                for h in hops {
                    t += h.interface_index as u64 + h.hops as u64 + 1;
                    for a in &h.attributes {
                        if let RouteAttribute::Gateway(g) = a {
                            t += route_addr_sum(g);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    t + table
}

fn decode_neigh(m: &[u8]) -> u64 {
    let n = NeighbourMessage::parse(m).unwrap_or_else(|e| die(&format!("neigh: {e}")));
    let mut t = n.header.ifindex as u64
        + u16::from(n.header.state) as u64
        + n.header.flags.bits() as u64
        + u8::from(n.header.kind) as u64;
    for a in &n.attributes {
        match a {
            NeighbourAttribute::Destination(NeighbourAddress::Inet(v)) => t += sum(&v.octets()),
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(v)) => t += sum(&v.octets()),
            NeighbourAttribute::LinkLayerAddress(b) => t += sum(b),
            _ => {}
        }
    }
    t
}

fn read_msgs(path: &str) -> Vec<Vec<u8>> {
    let b = std::fs::read(path).unwrap_or_else(|e| die(&format!("{path}: {e}")));
    let mut out = Vec::new();
    let mut p = 0;
    while p < b.len() {
        let n = (b[p] as usize) << 8 | b[p + 1] as usize;
        out.push(b[p + 2..p + 2 + n].to_vec());
        p += 2 + n;
    }
    out
}

// One encode record: dst[4] plen gw[4] oif prio table mtu (u32s little-endian).
const REC_LEN: usize = 4 + 1 + 4 + 4 + 4 + 4 + 4;

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}

struct Rec {
    dst: Ipv4Addr,
    plen: u8,
    gw: Ipv4Addr,
    oif: u32,
    prio: u32,
    table: u32,
    mtu: u32,
}

fn encode_route(r: &Rec) -> u64 {
    let mut header = RouteHeader::default();
    header.address_family = AddressFamily::Inet;
    header.destination_prefix_length = r.plen;
    header.table = if r.table <= 255 { r.table as u8 } else { RouteHeader::RT_TABLE_UNSPEC };
    header.protocol = RouteProtocol::Boot;
    header.scope = RouteScope::Universe;
    header.kind = RouteType::Unicast;
    let mut attributes = vec![
        RouteAttribute::Destination(RouteAddress::Inet(r.dst)),
        RouteAttribute::Gateway(RouteAddress::Inet(r.gw)),
        RouteAttribute::Oif(r.oif),
        RouteAttribute::Priority(r.prio),
    ];
    if r.mtu != 0 {
        attributes.push(RouteAttribute::Metrics(vec![RouteMetric::Mtu(r.mtu)]));
    }
    if r.table > 255 {
        attributes.push(RouteAttribute::Table(r.table));
    }
    let mut h = NetlinkHeader::default();
    h.flags = 0x1 | 0x400 | 0x200 | 0x4; // REQUEST | CREATE | EXCL | ACK
    let mut rm = RouteMessage::default();
    rm.header = header;
    rm.attributes = attributes;
    let mut msg = NetlinkMessage::new(h, NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(rm)));
    msg.finalize();
    let mut buf = vec![0u8; msg.buffer_len()];
    msg.serialize(&mut buf);
    buf.len() as u64 + sum(&buf[16..])
}

fn time_it(mut f: impl FnMut() -> u64) -> (f64, u64) {
    let mut sink = 0u64;
    let mut n = 1u64;
    loop {
        let t = Instant::now();
        for _ in 0..n {
            sink = sink.wrapping_add(f());
        }
        if t.elapsed().as_millis() > 100 {
            break;
        }
        n *= 2;
    }
    black_box(sink);
    let mut best = f64::INFINITY;
    let mut count = 0;
    for _ in 0..5 {
        let t = Instant::now();
        for _ in 0..n {
            count = f();
        }
        best = best.min(t.elapsed().as_nanos() as f64);
    }
    (best / n as f64, count)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 3 {
        die("usage: rust_bench <work dir> <workload>");
    }
    let (dir, name) = (&a[1], a[2].as_str());
    eprintln!("netlink-packet-route 0.33.0 (netlink-packet-core 0.9.0)");
    let dec: Option<fn(&[u8]) -> u64> = match name {
        "dec_link" => Some(decode_link),
        "dec_addr" => Some(decode_addr),
        "dec_route" => Some(decode_route),
        "dec_neigh" => Some(decode_neigh),
        _ => None,
    };
    let (ns, count) = if let Some(dec) = dec {
        let msgs = read_msgs(&format!("{dir}/{name}.bin"));
        time_it(|| msgs.iter().map(|m| dec(black_box(m))).fold(0u64, |t, x| t.wrapping_add(x)))
    } else if name == "enc_route" {
        let b = std::fs::read(format!("{dir}/enc_route.bin")).unwrap_or_else(|e| die(&e.to_string()));
        let recs: Vec<Rec> = b
            .chunks_exact(REC_LEN)
            .map(|r| Rec {
                dst: Ipv4Addr::new(r[0], r[1], r[2], r[3]),
                plen: r[4],
                gw: Ipv4Addr::new(r[5], r[6], r[7], r[8]),
                oif: le32(&r[9..]),
                prio: le32(&r[13..]),
                table: le32(&r[17..]),
                mtu: le32(&r[21..]),
            })
            .collect();
        time_it(|| recs.iter().map(|r| encode_route(black_box(r))).fold(0u64, |t, x| t.wrapping_add(x)))
    } else {
        die("unknown workload")
    };
    println!("{name}\t{ns:.1}\t{count}");
}
