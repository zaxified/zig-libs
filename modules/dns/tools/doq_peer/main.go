// SPDX-License-Identifier: MIT

// quic-go as a DNS over QUIC server (RFC 9250), the other end of `tools/doq_interop.zig`, on a loopback address.
//
//	doq_peer -listen 127.0.0.1:0 -cert-out FILE
//
// It makes a certificate for `localhost` that signs itself, writes it to FILE as PEM, prints "port N" and ends
// when its input does. What it answers:
//   - an A question: 192.0.2.1; for a name whose first label is "conns", the number of connections accepted so
//     far, as an address; for one whose first label is "session", what the connection of the query is, as an
//     address: 1 if it was made with a session ticket, plus 2 if its 0-RTT data was taken, plus 4 if this query
//     was read before the handshake was complete;
//   - a TXT question: twenty strings of 255 octets, so the reply needs several packets;
//   - anything else: no record.
//
// What it holds a client to (RFC 9250 section 4.3.3), closing the connection with DOQ_PROTOCOL_ERROR otherwise:
// one message a stream, a length that agrees, Message ID 0, one question. It reads up to the stream's end, so a
// client that does not end the stream gets no answer. It gives session tickets and takes 0-RTT data with them.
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
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

const protocolError = 2

var conns atomic.Uint32

func must(err error) {
	if err != nil {
		fmt.Println("error", err)
		os.Exit(1)
	}
}

func certificate(out string) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "doq_peer"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	must(err)
	must(os.WriteFile(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// reply is the framed answer to q, nil if q is no query this server takes. session is what a "session" name
// is answered with.
func reply(q []byte, session uint32) []byte {
	if len(q) < 12+5 || binary.BigEndian.Uint16(q[0:2]) != 0 || binary.BigEndian.Uint16(q[4:6]) != 1 {
		return nil
	}
	end := 12
	for end < len(q) && q[end] != 0 {
		end += 1 + int(q[end])
	}
	end += 5
	if end > len(q) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(q[end-4 : end-2])
	var answers []byte
	count := 0
	switch qtype {
	case 1:
		address := []byte{192, 0, 2, 1}
		if q[12] == 5 && string(q[13:18]) == "conns" {
			binary.BigEndian.PutUint32(address, conns.Load())
		}
		if len(q) >= 20 && q[12] == 7 && string(q[13:20]) == "session" {
			binary.BigEndian.PutUint32(address, session)
		}
		answers = append(answers, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		answers = append(answers, address...)
		count = 1
	case 16:
		for i := 0; i < 20; i++ {
			answers = append(answers, 0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60, 1, 0, 255)
			for j := 0; j < 255; j++ {
				answers = append(answers, byte('a'+i))
			}
		}
		count = 20
	}
	out := make([]byte, 2, 2+end+len(answers))
	out = append(out, 0, 0, 0x81, 0x80, 0, 1, 0, byte(count), 0, 0, 0, 0)
	out = append(out, q[12:end]...)
	out = append(out, answers...)
	binary.BigEndian.PutUint16(out[0:2], uint16(len(out)-2))
	return out
}

func serve(c *quic.Conn) {
	for {
		s, err := c.AcceptStream(context.Background())
		if err != nil {
			return
		}
		var session uint32
		select {
		case <-c.HandshakeComplete():
		default:
			session = 4
		}
		go func() {
			state := c.ConnectionState()
			if state.TLS.DidResume {
				session |= 1
			}
			if state.Used0RTT {
				session |= 2
			}
			// Up to the stream's end: a client that does not end it gets no answer.
			b, err := io.ReadAll(io.LimitReader(s, 2+65535+1))
			if err != nil {
				return
			}
			if len(b) < 2 || int(binary.BigEndian.Uint16(b[0:2])) != len(b)-2 {
				c.CloseWithError(protocolError, "length")
				return
			}
			out := reply(b[2:], session)
			if out == nil {
				c.CloseWithError(protocolError, "message")
				return
			}
			fmt.Println("query of", len(b)-2, "octets")
			s.Write(out)
			s.Close()
		}()
	}
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "")
	certOut := flag.String("cert-out", "", "")
	flag.Parse()
	if *certOut == "" {
		must(fmt.Errorf("-cert-out FILE is needed"))
	}

	a, err := net.ResolveUDPAddr("udp", *listen)
	must(err)
	if !a.IP.IsLoopback() {
		must(fmt.Errorf("%s is not a loopback address", *listen))
	}
	u, err := net.ListenUDP("udp", a)
	must(err)
	t := &tls.Config{
		Certificates: []tls.Certificate{certificate(*certOut)},
		NextProtos:   []string{"doq"},
		MinVersion:   tls.VersionTLS13,
	}
	// RFC 9250 section 4.2: a client opens bidirectional streams only.
	conf := &quic.Config{MaxIdleTimeout: 10 * time.Second, MaxIncomingUniStreams: -1, Versions: []quic.Version{quic.Version1}, Allow0RTT: true}
	// Early: a connection is handed over before its handshake is complete, so that a query in 0-RTT data is read
	// when it comes.
	l, err := (&quic.Transport{Conn: u}).ListenEarly(t, conf)
	must(err)
	fmt.Println("port", u.LocalAddr().(*net.UDPAddr).Port)
	go func() {
		for {
			c, err := l.Accept(context.Background())
			if err != nil {
				return
			}
			conns.Add(1)
			go serve(c)
		}
	}()
	io.Copy(io.Discard, os.Stdin)
}
