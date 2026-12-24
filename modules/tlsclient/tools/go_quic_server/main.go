// SPDX-License-Identifier: MIT

// Go's crypto/tls QUIC server (RFC 9001, tls.QUICServer) for the QUIC cases
// of `tools/quic_interop.zig`. There is no QUIC transport: handshake data
// goes over stdin (from the client) and stdout (to it) in frames of one
// octet, a 4-octet big-endian length and the data. The octet is the
// encryption level (0 Initial, 1 Early, 2 Handshake, 3 Application), or
//
//	0xfc  (to the client) nothing more until the client's next frame
//	0xfe  (to the client) a report, one line of text:
//	        secret <read|write> <level> <suite hex> <secret hex>
//	        peer_tp <hex>
//	        done <alpn> <resumed> <hello retry> <client certificates> <exporter hex>
//	        error <text>
//	0xff  (from the client) this connection is over, the next one begins
//
// The connections of one run share the ticket key.
//
//	go-quic-server -cert chain.pem -key key.pem -tp HEX [-alpn h3]
//	    [-groups P-256] [-second-groups P-256] [-client-ca ca.pem]
//	    [-tickets] [-early] [-refuse-early] [-ech-config HEX -ech-key HEX]
//	    [-suite 4866]
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	_ "unsafe" // for go:linkname
)

// The server's TLS 1.3 suites in its order, which crypto/tls gives no option
// for: on a CPU with AES instructions it is AES-128 for every client here.
//
//go:linkname defaultCipherSuitesTLS13 crypto/tls.defaultCipherSuitesTLS13
var defaultCipherSuitesTLS13 []uint16

var groupNames = map[string]tls.CurveID{
	"X25519MLKEM768": tls.X25519MLKEM768,
	"X25519":         tls.X25519,
	"P-256":          tls.CurveP256,
	"P-384":          tls.CurveP384,
}

const (
	frameIdle   = 0xfc
	frameReport = 0xfe
	frameNext   = 0xff
	ekmLabel    = "EXPORTER-zl-quic-interop"
)

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "go-quic-server: "+format+"\n", a...)
	os.Exit(1)
}

func parseGroups(s string) []tls.CurveID {
	if s == "" {
		return nil
	}
	var out []tls.CurveID
	for _, g := range strings.Split(s, ",") {
		id, ok := groupNames[g]
		if !ok {
			fail("unknown group %s", g)
		}
		out = append(out, id)
	}
	return out
}

func unhex(name, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		fail("%s: %v", name, err)
	}
	return b
}

var (
	in  = bufio.NewReader(os.Stdin)
	out = bufio.NewWriter(os.Stdout)
)

func writeFrame(kind byte, data []byte) {
	var h [5]byte
	h[0] = kind
	binary.BigEndian.PutUint32(h[1:], uint32(len(data)))
	out.Write(h[:])
	if _, err := out.Write(data); err != nil {
		fail("write: %v", err)
	}
}

func report(format string, a ...any) { writeFrame(frameReport, []byte(fmt.Sprintf(format, a...))) }

func main() {
	certFile := flag.String("cert", "", "certificate chain (PEM)")
	keyFile := flag.String("key", "", "its private key (PEM)")
	tpHex := flag.String("tp", "", "this server's transport parameters (hex)")
	alpn := flag.String("alpn", "h3", "ALPN protocols, comma-separated")
	groups := flag.String("groups", "", "key-exchange groups, comma-separated")
	second := flag.String("second-groups", "", "the groups from the second connection on")
	clientCA := flag.String("client-ca", "", "require a client certificate from this CA (PEM)")
	tickets := flag.Bool("tickets", false, "send a session ticket")
	early := flag.Bool("early", false, "the ticket allows 0-RTT")
	refuse := flag.Bool("refuse-early", false, "refuse 0-RTT on a resumption")
	echConfig := flag.String("ech-config", "", "ECHConfig (hex)")
	echKey := flag.String("ech-key", "", "its X25519 private key (hex)")
	suite := flag.Uint("suite", 0, "the only cipher suite, as its number (4866 is TLS_AES_256_GCM_SHA384)")
	flag.Parse()
	if *suite != 0 {
		defaultCipherSuitesTLS13 = []uint16{uint16(*suite)}
	}

	pair, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		fail("certificate: %v", err)
	}
	conf := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{pair},
		NextProtos:       strings.Split(*alpn, ","),
		CurvePreferences: parseGroups(*groups),
	}
	conf.SetSessionTicketKeys([][32]byte{{1, 2, 3}})
	if *clientCA != "" {
		pem, err := os.ReadFile(*clientCA)
		if err != nil {
			fail("read %s: %v", *clientCA, err)
		}
		conf.ClientCAs = x509.NewCertPool()
		if !conf.ClientCAs.AppendCertsFromPEM(pem) {
			fail("%s: no certificate", *clientCA)
		}
		conf.ClientAuth = tls.RequireAndVerifyClientCert
	}
	if *echConfig != "" {
		conf.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{{
			Config: unhex("-ech-config", *echConfig), PrivateKey: unhex("-ech-key", *echKey), SendAsRetry: true,
		}}
	}
	tp := unhex("-tp", *tpHex)
	for n := 0; ; n++ {
		if n == 1 && *second != "" {
			conf = conf.Clone()
			conf.CurvePreferences = parseGroups(*second)
		}
		if !serve(conf, tp, *tickets, *early, *refuse) {
			return
		}
	}
}

// serve runs one connection; false when the client closed stdin.
func serve(conf *tls.Config, tp []byte, tickets, early, refuse bool) bool {
	q := tls.QUICServer(&tls.QUICConfig{TLSConfig: conf, EnableSessionEvents: true})
	defer q.Close()
	q.SetTransportParameters(tp)
	if err := q.Start(context.Background()); err != nil {
		fail("start: %v", err)
	}
	dead := false
	for {
		for !dead {
			ev := q.NextEvent()
			if ev.Kind == tls.QUICNoEvent {
				break
			}
			switch ev.Kind {
			case tls.QUICSetReadSecret, tls.QUICSetWriteSecret:
				dir := "read"
				if ev.Kind == tls.QUICSetWriteSecret {
					dir = "write"
				}
				report("secret %s %d %04x %x", dir, ev.Level, ev.Suite, ev.Data)
			case tls.QUICWriteData:
				writeFrame(byte(ev.Level), ev.Data)
			case tls.QUICTransportParameters:
				report("peer_tp %x", ev.Data)
			case tls.QUICResumeSession:
				if refuse && ev.SessionState != nil {
					ev.SessionState.EarlyData = false
				}
			case tls.QUICHandshakeDone:
				cs := q.ConnectionState()
				ekm, err := cs.ExportKeyingMaterial(ekmLabel, []byte("context"), 32)
				if err != nil {
					fail("exporter: %v", err)
				}
				report("done %s %v %v %d %x", cs.NegotiatedProtocol, cs.DidResume, cs.HelloRetryRequest, len(cs.PeerCertificates), ekm)
				if tickets {
					if err := q.SendSessionTicket(tls.QUICSessionTicketOptions{EarlyData: early}); err != nil {
						fail("ticket: %v", err)
					}
				}
			}
		}
		writeFrame(frameIdle, nil)
		if err := out.Flush(); err != nil {
			fail("flush: %v", err)
		}
		var h [5]byte
		if _, err := io.ReadFull(in, h[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return false
			}
			fail("read: %v", err)
		}
		data := make([]byte, binary.BigEndian.Uint32(h[1:]))
		if _, err := io.ReadFull(in, data); err != nil {
			fail("read: %v", err)
		}
		if h[0] == frameNext {
			return true
		}
		if dead {
			continue
		}
		if err := q.HandleData(tls.QUICEncryptionLevel(h[0]), data); err != nil {
			report("error %v", err)
			dead = true
		}
	}
}
