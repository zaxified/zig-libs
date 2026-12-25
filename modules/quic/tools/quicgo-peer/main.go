// SPDX-License-Identifier: MIT

// quic-go as the other end of `tools/interop.zig`, over UDP on the loopback address.
//
// On every bidirectional stream the client sends an 8-octet big-endian number and then octets of a
// pattern; the server answers with that many octets of the pattern. Both check what they read.
//
//	quicgo-peer -server [-versions 1,2] [-p256] [-retry] [-early] [-client-cert]
//	quicgo-peer -client 127.0.0.1:PORT [-versions 1] [-p256] [-early] [-move] [-requests N] [-up N] [-down N]
//
// A server prints "port N" first, then a line for every connection; it ends when its input does. A
// client prints a line for every connection and "ok".
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251)
	}
	return b
}

func check(b []byte) error {
	for i, x := range b {
		if x != byte(i%251) {
			return fmt.Errorf("octet %d is wrong", i)
		}
	}
	return nil
}

func certificate() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	t := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &t, &t, &key.PublicKey, key)
	must(err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func must(err error) {
	if err != nil {
		fmt.Println("error", err)
		os.Exit(1)
	}
}

func describe(c *quic.Conn) string {
	s := c.ConnectionState()
	return fmt.Sprintf("version %d resumed %t early %t certificates %d", versionNumber(s.Version), s.TLS.DidResume, s.Used0RTT, len(s.TLS.PeerCertificates))
}

func versionNumber(v quic.Version) int {
	if v == quic.Version2 {
		return 2
	}
	return 1
}

func serve(c *quic.Conn) {
	for {
		s, err := c.AcceptStream(context.Background())
		if err != nil {
			var app *quic.ApplicationError
			if errors.As(err, &app) {
				fmt.Println(describe(c), "closed", uint64(app.ErrorCode), app.ErrorMessage)
			} else {
				fmt.Println(describe(c), "failed", err)
			}
			return
		}
		go func() {
			b, err := io.ReadAll(s)
			if err != nil || len(b) < 8 {
				fmt.Println("stream", err, len(b))
				return
			}
			if err := check(b[8:]); err != nil {
				fmt.Println("stream", err)
			}
			s.Write(pattern(int(binary.BigEndian.Uint64(b))))
			s.Close()
		}()
	}
}

func request(c *quic.Conn, up, down int) error {
	s, err := c.OpenStreamSync(context.Background())
	if err != nil {
		return err
	}
	go func() {
		s.Write(append(binary.BigEndian.AppendUint64(nil, uint64(down)), pattern(up)...))
		s.Close()
	}()
	b, err := io.ReadAll(s)
	if err != nil {
		return err
	}
	if len(b) != down {
		return fmt.Errorf("%d octets of %d", len(b), down)
	}
	return check(b)
}

func main() {
	server := flag.Bool("server", false, "")
	client := flag.String("client", "", "")
	versions := flag.String("versions", "1", "")
	p256 := flag.Bool("p256", false, "")
	retry := flag.Bool("retry", false, "")
	early := flag.Bool("early", false, "")
	clientCert := flag.Bool("client-cert", false, "")
	requests := flag.Int("requests", 1, "")
	up := flag.Int("up", 100, "")
	down := flag.Int("down", 100, "")
	move := flag.Bool("move", false, "the client goes to another port in the middle, and proves the way first")
	flag.Parse()

	conf := &quic.Config{Allow0RTT: *early, MaxIdleTimeout: 10 * time.Second}
	for _, v := range strings.Split(*versions, ",") {
		if v == "2" {
			conf.Versions = append(conf.Versions, quic.Version2)
		} else {
			conf.Versions = append(conf.Versions, quic.Version1)
		}
	}
	t := &tls.Config{NextProtos: []string{"interop"}, MinVersion: tls.VersionTLS13}
	if *p256 {
		t.CurvePreferences = []tls.CurveID{tls.CurveP256}
	}

	if *server {
		t.Certificates = []tls.Certificate{certificate()}
		if *clientCert {
			t.ClientAuth = tls.RequireAnyClientCert
		}
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		must(err)
		tr := &quic.Transport{Conn: u, VerifySourceAddress: func(net.Addr) bool { return *retry }}
		l, err := tr.ListenEarly(t, conf)
		must(err)
		fmt.Println("port", u.LocalAddr().(*net.UDPAddr).Port)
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
		return
	}

	t.InsecureSkipVerify = true
	t.ServerName = "localhost"
	t.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	times := 1
	if *early {
		times = 2
	}
	for i := 0; i < times; i++ {
		dial := func() (*quic.Conn, error) { return quic.DialAddrEarly(ctx, *client, t, conf) }
		if *move {
			// DialAddr uses empty connection IDs, and a second socket could not tell whose a packet is.
			dial = func() (*quic.Conn, error) {
				u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				must(err)
				to, err := net.ResolveUDPAddr("udp4", *client)
				must(err)
				return (&quic.Transport{Conn: u}).DialEarly(ctx, to, t, conf)
			}
		}
		c, err := dial()
		must(err)
		if !*early {
			<-c.HandshakeComplete()
		}
		var wg sync.WaitGroup
		for j := 0; j < *requests; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				must(request(c, *up, *down))
			}()
		}
		if *move {
			time.Sleep(5 * time.Millisecond)
			u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			must(err)
			p, err := c.AddPath(&quic.Transport{Conn: u})
			must(err)
			must(p.Probe(ctx))
			must(p.Switch())
		}
		wg.Wait()
		// A ticket may still be on its way.
		time.Sleep(100 * time.Millisecond)
		fmt.Println(describe(c))
		c.CloseWithError(7, "enough")
		time.Sleep(50 * time.Millisecond)
	}
	fmt.Println("ok")
}
