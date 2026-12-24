// Writes ../../src/testdata/quicgo_vectors.txt: the octets quic-go's HTTP/3 puts on its streams.
//
//	go run . > ../../src/testdata/quicgo_vectors.txt
//
// The client side is quic-go's HTTP/3 client talking to a plain QUIC server that records what it is
// sent. The server side is quic-go's HTTP/3 server answering a plain QUIC client that sends those
// recorded octets back to it. Everything runs on the loopback address.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func certificate() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	check(err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// What has come on a stream until its end, or until nothing more comes.
func drain(s interface {
	io.Reader
	SetReadDeadline(time.Time) error
}) []byte {
	var all []byte
	buf := make([]byte, 4096)
	for {
		check(s.SetReadDeadline(time.Now().Add(300 * time.Millisecond)))
		n, err := s.Read(buf)
		all = append(all, buf[:n]...)
		if err != nil {
			return all
		}
	}
}

func line(name string, b []byte) { fmt.Printf("%s %s\n", name, hex.EncodeToString(b)) }

// The control stream among the peer's unidirectional streams.
func control(ctx context.Context, c *quic.Conn) []byte {
	for {
		s, err := c.AcceptUniStream(ctx)
		check(err)
		b := drain(s)
		if len(b) > 0 && b[0] == 0 {
			return b
		}
	}
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	serverTLS := &tls.Config{Certificates: []tls.Certificate{certificate()}, NextProtos: []string{http3.NextProtoH3}}
	clientTLS := &tls.Config{InsecureSkipVerify: true, ServerName: "localhost", NextProtos: []string{http3.NextProtoH3}}

	// The client's octets.
	listener, err := quic.ListenAddr("127.0.0.1:0", serverTLS, nil)
	check(err)
	transport := &http3.Transport{TLSClientConfig: clientTLS}
	go func() {
		request, err := http.NewRequestWithContext(ctx, "POST", "https://"+listener.Addr().String()+"/upload?q=1",
			strings.NewReader("a request body from quic-go"))
		check(err)
		request.Header.Set("User-Agent", "vectors")
		request.Header.Set("X-Repeated", "a value that is worth an entry")
		// Never answered: the connection ends with the program.
		_, _ = transport.RoundTrip(request)
	}()
	conn, err := listener.Accept(ctx)
	check(err)
	clientControl := control(ctx, conn)
	stream, err := conn.AcceptStream(ctx)
	check(err)
	clientRequest := drain(stream)
	line("client-control", clientControl)
	line("client-request", clientRequest)

	// The server's octets.
	server := &http3.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		check(err)
		w.Header().Set("Link", "</style.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Date", "Wed, 23 Dec 2026 00:00:00 GMT")
		w.Header().Set("Trailer", "X-Checksum")
		w.WriteHeader(http.StatusOK)
		_, err = io.WriteString(w, "an answer from quic-go, ")
		check(err)
		w.(http.Flusher).Flush()
		_, err = io.WriteString(w, "in two DATA frames")
		check(err)
		w.Header().Set("X-Checksum", "0123456789")
	})}
	second, err := quic.ListenAddr("127.0.0.1:0", serverTLS, nil)
	check(err)
	go func() {
		c, err := second.Accept(ctx)
		check(err)
		_ = server.ServeQUICConn(c)
	}()
	client, err := quic.DialAddr(ctx, second.Addr().String(), clientTLS, nil)
	check(err)
	own, err := client.OpenUniStreamSync(ctx)
	check(err)
	_, err = own.Write(clientControl)
	check(err)
	asked, err := client.OpenStreamSync(ctx)
	check(err)
	_, err = asked.Write(clientRequest)
	check(err)
	check(asked.Close())
	line("server-control", control(ctx, client))
	line("server-response", drain(asked))
}
