// SPDX-License-Identifier: MIT

// The quic-go side of `tools/bench_vs.zig`: a server on a loopback address, ALPN "hq-interop".
//
//	gobench -cert HEXDER -scalar HEXSCALAR
//
// A stream says "G <n>\n" and gets n zero octets, or "P <n>\n" followed by n octets and FIN and gets
// one octet. The program prints "port N PID" and ends when its input does. Everything is quic-go's default
// but: no session tickets (the other side gives none), and no first-byte limits of its own.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/quic-go/quic-go"
)

var zeros [64 * 1024]byte

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error", err)
		os.Exit(1)
	}
}

func stream(s *quic.Stream) {
	r := bufio.NewReaderSize(s, 4096)
	line, err := r.ReadString('\n')
	if err != nil {
		return
	}
	f := strings.Fields(line)
	if len(f) != 2 {
		return
	}
	n, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil {
		return
	}
	if f[0] == "P" {
		if _, err := io.Copy(io.Discard, r); err != nil {
			return
		}
		s.Write([]byte{'k'})
	} else {
		for n > 0 {
			m := min(n, int64(len(zeros)))
			if _, err := s.Write(zeros[:m]); err != nil {
				return
			}
			n -= m
		}
	}
	s.Close()
}

func serve(c *quic.Conn) {
	for {
		s, err := c.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go stream(s)
	}
}

func main() {
	certHex := flag.String("cert", "", "")
	scalarHex := flag.String("scalar", "", "")
	flag.Parse()
	der, err := hex.DecodeString(*certHex)
	must(err)
	scalar, err := hex.DecodeString(*scalarHex)
	must(err)
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
	must(err)
	t := &tls.Config{
		Certificates:           []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:             []string{"hq-interop"},
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	tr := &quic.Transport{Conn: u}
	l, err := tr.Listen(t, &quic.Config{})
	must(err)
	fmt.Println("port", u.LocalAddr().(*net.UDPAddr).Port, os.Getpid())
	go func() {
		for {
			c, err := l.Accept(context.Background())
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	io.Copy(io.Discard, os.Stdin)
}
