// SPDX-License-Identifier: MIT

// quic-go's HTTP/3 server, and Go's own over TCP at the same port number, as the other end of
// `tools/interop_client.zig`:
//
//	h3go serve CERT.pem KEY.pem [tcp-only | datagrams]
//
// It prints "port N", and is there until its standard input ends. `/stop` has the HTTP/3 server say farewell
// (GOAWAY) and another one take its place at the same port. With "tcp-only" there is nobody at the UDP port, and
// `alt-svc` says there is. With "datagrams" it takes HTTP datagrams (RFC 9297), for `/chat`.
package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type site struct {
	port  int
	conns atomic.Int64
	stop  func()
}

func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Alt-Svc", fmt.Sprintf(`h3=":%d"; ma=60`, s.port))
	switch r.URL.Path {
	case "/hello":
		fmt.Fprintf(w, "hello %s", r.Proto)
	case "/early":
		fmt.Fprintf(w, "early %t", !r.TLS.HandshakeComplete)
	case "/head":
		fmt.Fprintf(w, "%s %s %q %q %q", r.Method, r.Host, r.UserAgent(), r.Header.Get("Cookie"), r.Header.Get("Alt-Used"))
	case "/bytes":
		n, _ := strconv.Atoi(r.URL.RawQuery)
		io.Copy(w, &pattern{n: n})
	case "/count":
		b, err := io.ReadAll(r.Body)
		right := err == nil
		for i, x := range b {
			right = right && x == octet(i)
		}
		fmt.Fprintf(w, "%d %t", len(b), right)
	case "/hints":
		w.Header().Set("Link", "</a.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set("Trailer", "X-Sum")
		io.WriteString(w, "page")
		w.Header().Set("X-Sum", "4")
	case "/endless":
		for {
			if _, err := w.Write(make([]byte, 4096)); err != nil {
				return
			}
		}
	case "/chat":
		// An extended CONNECT with HTTP datagrams (RFC 9297): each one goes back, until the client ends its side.
		if r.Method != http.MethodConnect || r.Proto != "chat" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		str := w.(http3.HTTPStreamer).HTTPStream()
		defer str.Close()
		io.WriteString(str, "h3dg ")
		ctx, end := context.WithCancel(r.Context())
		go func() {
			io.Copy(io.Discard, str)
			end()
		}()
		for {
			b, err := str.ReceiveDatagram(ctx)
			if err != nil || str.SendDatagram(b) != nil {
				return
			}
		}
	case "/conns":
		fmt.Fprint(w, s.conns.Load())
	case "/stop":
		s.stop()
		io.WriteString(w, "bye")
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func serve(args []string) error {
	pair, err := tls.LoadX509KeyPair(args[0], args[1])
	if err != nil {
		return err
	}
	config := &tls.Config{Certificates: []tls.Certificate{pair}}
	var tcp net.Listener
	var udp net.PacketConn
	// A port that is free for TCP is so for UDP too, mostly.
	for range 10 {
		if tcp, err = net.Listen("tcp4", "127.0.0.1:0"); err != nil {
			return err
		}
		if udp, err = net.ListenPacket("udp4", tcp.Addr().String()); err == nil {
			break
		}
		tcp.Close()
	}
	if err != nil {
		return err
	}
	s := &site{port: tcp.Addr().(*net.TCPAddr).Port}
	if dgrams := len(args) == 3 && args[2] == "datagrams"; len(args) == 2 || dgrams {
		// A new server takes the place of the one that says farewell. The first listener is closed, which leaves the
		// connections that came by it alone.
		transport := &quic.Transport{Conn: udp}
		listen := func() (*http3.Server, *quic.EarlyListener) {
			listener, err := transport.ListenEarly(http3.ConfigureTLSConfig(config), &quic.Config{Allow0RTT: true, MaxIncomingStreams: 20, EnableDatagrams: dgrams})
			if err != nil {
				panic(err)
			}
			server := &http3.Server{Handler: s, EnableDatagrams: dgrams, ConnContext: func(ctx context.Context, _ *quic.Conn) context.Context {
				s.conns.Add(1)
				return ctx
			}}
			go server.ServeListener(listener)
			return server, listener
		}
		now, door := listen()
		s.stop = func() {
			go func(old *http3.Server) {
				ctx, end := context.WithTimeout(context.Background(), 5*time.Second)
				defer end()
				old.Shutdown(ctx)
			}(now)
			door.Close()
			now, door = listen()
		}
	}
	classic := &http.Server{Handler: s, TLSConfig: config}
	go classic.ServeTLS(tcp, "", "")
	fmt.Printf("port %d\n", s.port)
	io.Copy(io.Discard, os.Stdin)
	return nil
}
