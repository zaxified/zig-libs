// SPDX-License-Identifier: MIT

// quic-go's CONNECT-IP (connect-ip-go) as the other end of `tools/interop.zig`:
//
//	connectipgo proxy CERT.pem KEY.pem
//	connectipgo client PROXY_HOST:PORT
//
// `proxy` serves the template https://localhost:PORT/vpn over HTTP/3, prints "port N", and is there until its
// standard input ends. Each client is given 10.9.0.2 and fd00:9::2 and the routes 192.0.2.0/24 (every protocol),
// 198.51.100.0/24 (UDP) and 2001:db8::/32 (every protocol). The network behind the proxy is the proxy itself: a
// packet that passes its checks goes back with its addresses, and the ports of UDP, in each other's place. A
// request for an address is granted when it asks for one address of 10.9.0.0/24, and refused otherwise.
//
// `client` asks the proxy at the default template of RFC 9484 for a tunnel to everything, waits for its addresses
// and its routes, which have to be the three above, field by field; sends UDP packets of both families to routed
// addresses and expects each back turned around, two hops poorer (its own as the packet goes into the tunnel, and
// the proxy's as the answer does: RFC 9484 section 7.2 takes none on the way out of one); asks for the address it
// has and for one it cannot have; then asks for a tunnel of protocol 300, which the proxy has to refuse. It prints
// "ok", its two addresses, the count of routes and the status of that refusal.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

var (
	given  = []netip.Prefix{netip.MustParsePrefix("10.9.0.2/32"), netip.MustParsePrefix("fd00:9::2/128")}
	pool   = netip.MustParsePrefix("10.9.0.0/24")
	routes = []connectip.IPRoute{
		{StartIP: netip.MustParseAddr("192.0.2.0"), EndIP: netip.MustParseAddr("192.0.2.255")},
		{StartIP: netip.MustParseAddr("198.51.100.0"), EndIP: netip.MustParseAddr("198.51.100.255"), IPProtocol: 17},
		{StartIP: netip.MustParseAddr("2001:db8::"), EndIP: netip.MustParseAddr("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")},
	}
	payloads = [][]byte{[]byte("one"), {}, bytes.Repeat([]byte{'x'}, 1000)}
)

// sum is the Internet checksum's sum over b, not yet complemented.
func sum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

// udp is a whole UDP packet of the family of its addresses, with every checksum.
func udp(src, dst netip.Addr, from, to uint16, hops byte, payload []byte) []byte {
	l := 8 + len(payload)
	var p, u []byte
	if src.Is4() {
		p = make([]byte, 20+l)
		p[0] = 0x45
		binary.BigEndian.PutUint16(p[2:], uint16(20+l))
		p[8], p[9] = hops, 17
		copy(p[12:], src.AsSlice())
		copy(p[16:], dst.AsSlice())
		binary.BigEndian.PutUint16(p[10:], ^sum(p[:20]))
		u = p[20:]
	} else {
		p = make([]byte, 40+l)
		p[0] = 0x60
		binary.BigEndian.PutUint16(p[4:], uint16(l))
		p[6], p[7] = 17, hops
		copy(p[8:], src.AsSlice())
		copy(p[24:], dst.AsSlice())
		u = p[40:]
	}
	binary.BigEndian.PutUint16(u[0:], from)
	binary.BigEndian.PutUint16(u[2:], to)
	binary.BigEndian.PutUint16(u[4:], uint16(l))
	copy(u[8:], payload)
	// The pseudo-header of either family adds up to the same: the addresses, the protocol and the length.
	pseudo := append(append(src.AsSlice(), dst.AsSlice()...), 0, 17, byte(l>>8), byte(l))
	c := ^sum(append(pseudo, u...))
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:], c)
	return p
}

func swap(a, b []byte) {
	for i := range a {
		a[i], b[i] = b[i], a[i]
	}
}

// turn makes of a packet the one that answers it: the addresses change places, and so do the ports of UDP. Every
// checksum stays good, because no sum depends on the order of its words.
func turn(p []byte) bool {
	switch {
	case len(p) >= 20 && p[0]>>4 == 4:
		h := int(p[0]&0x0f) * 4
		swap(p[12:16], p[16:20])
		if p[9] == 17 && len(p) >= h+4 {
			swap(p[h:h+2], p[h+2:h+4])
		}
	case len(p) >= 40 && p[0]>>4 == 6:
		swap(p[8:24], p[24:40])
		if p[6] == 17 && len(p) >= 44 {
			swap(p[40:42], p[42:44])
		}
	default:
		return false
	}
	return true
}

func serve(conn *connectip.Conn) {
	defer conn.Close()
	if conn.AssignAddresses(given) != nil || conn.AdvertiseRoute(routes) != nil {
		return
	}
	go func() {
		for {
			asked, err := conn.ReceiveAddressRequest(context.Background())
			if err != nil {
				return
			}
			answers := make([]netip.Prefix, len(asked.Prefixes))
			for i, want := range asked.Prefixes {
				if want.Addr().Is4() && want.Bits() == 32 && pool.Contains(want.Addr()) {
					answers[i] = want
				}
			}
			if asked.Respond(answers, given) != nil {
				return
			}
		}
	}()
	buf := make([]byte, 2000)
	for {
		n, err := conn.ReadPacket(buf)
		if err != nil {
			return
		}
		if !turn(buf[:n]) {
			continue
		}
		if _, err := conn.WritePacket(buf[:n]); err != nil {
			return
		}
	}
}

func proxy(args []string) error {
	pair, err := tls.LoadX509KeyPair(args[0], args[1])
	if err != nil {
		return err
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	port := socket.LocalAddr().(*net.UDPAddr).Port
	template, err := uritemplate.New(fmt.Sprintf("https://localhost:%d/vpn", port))
	if err != nil {
		return err
	}
	var p connectip.Proxy
	mux := http.NewServeMux()
	mux.HandleFunc("/vpn", func(w http.ResponseWriter, r *http.Request) {
		req, err := connectip.ParseProxyRequest(r, template)
		if err != nil {
			var parse *connectip.ProxyRequestParseError
			if errors.As(err, &parse) {
				w.WriteHeader(parse.HTTPStatus)
			} else {
				w.WriteHeader(http.StatusInternalServerError)
			}
			return
		}
		conn, err := p.Proxy(w, req)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		serve(conn)
	})
	server := &http3.Server{
		Handler:         mux,
		TLSConfig:       http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{pair}}),
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
	}
	go server.Serve(socket)
	fmt.Printf("port %d\n", port)
	io.Copy(io.Discard, os.Stdin)
	return nil
}

func dial(url string) (*connectip.Conn, *http.Response, error) {
	template, err := uritemplate.New(url)
	if err != nil {
		return nil, nil, err
	}
	// The request's context is the tunnel's too: the program's own limit bounds both.
	req, err := connectip.NewRequest(context.Background(), template)
	if err != nil {
		return nil, nil, err
	}
	transport := &connectip.Transport{
		// The certificate was made a moment ago for this run.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}},
	}
	return transport.Dial(req)
}

func client(args []string) error {
	time.AfterFunc(40*time.Second, func() {
		fmt.Fprintln(os.Stderr, "no end within 40 s: a packet or a capsule never came")
		os.Exit(3)
	})
	base := "https://" + args[0] + "/.well-known/masque/ip/"
	conn, rsp, err := dial(base + "*/*/")
	if err != nil {
		return err
	}
	defer conn.Close()
	if rsp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", rsp.StatusCode)
	}
	ctx := context.Background()
	assigned, err := conn.ReceiveAddressAssignment(ctx)
	if err != nil {
		return err
	}
	var mine4, mine6 netip.Addr
	for _, a := range assigned {
		if a.RequestID != 0 || a.Rejected() || !a.IPPrefix.IsSingleIP() {
			return fmt.Errorf("assigned %v", assigned)
		}
		if a.IPPrefix.Addr().Is4() {
			mine4 = a.IPPrefix.Addr()
		} else {
			mine6 = a.IPPrefix.Addr()
		}
	}
	if len(assigned) != 2 || !mine4.IsValid() || !mine6.IsValid() {
		return fmt.Errorf("assigned %v", assigned)
	}
	reached, err := conn.Routes(ctx)
	if err != nil {
		return err
	}
	if len(reached) != len(routes) {
		return fmt.Errorf("routes %v", reached)
	}
	for i, r := range reached {
		if r != routes[i] {
			return fmt.Errorf("route %d is %v, not %v", i, r, routes[i])
		}
	}

	far4, far6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	buf := make([]byte, 2000)
	exchange := func(src, dst netip.Addr, m []byte) error {
		if _, err := conn.WritePacket(udp(src, dst, 4000, 7, 64, m)); err != nil {
			return err
		}
		n, err := conn.ReadPacket(buf)
		if err != nil {
			return err
		}
		if want := udp(dst, src, 7, 4000, 62, m); !bytes.Equal(buf[:n], want) {
			return fmt.Errorf("%d octets came back from %s, not the packet expected:\n%x\n%x", n, dst, buf[:n], want)
		}
		return nil
	}
	for i, m := range payloads {
		if err := exchange(mine4, far4, m); err != nil {
			return fmt.Errorf("payload %d: %w", i, err)
		}
		if err := exchange(mine6, far6, m); err != nil {
			return fmt.Errorf("payload %d: %w", i, err)
		}
	}
	// The route for one protocol carries that protocol.
	if err := exchange(mine4, netip.MustParseAddr("198.51.100.1"), payloads[0]); err != nil {
		return fmt.Errorf("by the route for UDP: %w", err)
	}

	ids, err := conn.RequestAddresses([]netip.Prefix{netip.PrefixFrom(mine4, 32), netip.MustParsePrefix("10.200.0.1/32")})
	if err != nil {
		return err
	}
	answer, err := conn.ReceiveAddressAssignment(ctx)
	if err != nil {
		return err
	}
	granted, refused, kept := 0, 0, 0
	for _, a := range answer {
		switch {
		case a.RequestID == ids[0] && a.IPPrefix == netip.PrefixFrom(mine4, 32):
			granted++
		case a.RequestID == ids[1] && a.Rejected():
			refused++
		case a.RequestID == 0 && a.IPPrefix == netip.PrefixFrom(mine6, 128):
			kept++
		}
	}
	if len(answer) != 3 || granted != 1 || refused != 1 || kept != 1 {
		return fmt.Errorf("the answer to the request for addresses: %v", answer)
	}
	// The address that was granted again is still one to send from.
	if err := exchange(mine4, far4, payloads[0]); err != nil {
		return fmt.Errorf("after the request: %w", err)
	}
	conn.Close()

	other, rsp, err := dial(base + "*/300/")
	if err == nil {
		other.Close()
		return fmt.Errorf("protocol 300 was accepted")
	}
	status := 0
	if rsp != nil {
		status = rsp.StatusCode
	}
	fmt.Printf("ok %s %s %d %d\n", mine4, mine6, len(reached), status)
	return nil
}

func main() {
	// connect-ip-go logs each packet it drops; the cases say what has to be dropped.
	log.SetOutput(io.Discard)
	var err error
	switch {
	case len(os.Args) == 4 && os.Args[1] == "proxy":
		err = proxy(os.Args[2:])
	case len(os.Args) == 3 && os.Args[1] == "client":
		err = client(os.Args[2:])
	default:
		err = fmt.Errorf("usage: connectipgo proxy CERT KEY | connectipgo client PROXY")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
