// SPDX-License-Identifier: MIT

// github.com/coder/websocket over HTTP/2 (RFC 8441, golang.org/x/net/http2) and
// over HTTP/3 (RFC 9220, github.com/quic-go/quic-go/http3), both ways:
//
//	go_oracle serve-over CERT.pem KEY.pem
//	go_oracle client-over <h2|h3> <wss-url> <scenario>
//
// The library speaks frames over whatever `Accept` hijacks and `Dial` gets as a
// response body, so the two adapters here turn an extended CONNECT into the
// Upgrade it knows and back; the frames, HTTP/2 and HTTP/3 are the libraries'
// own. `serve-over` prints
//
//	READY h2=<port> h3=<port> report=<port>
//
// and has the paths and records of `serve`. Go offers extended CONNECT over
// HTTP/2 with GODEBUG=http2xconnect=1 only.
package main

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

func acceptKey(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// ── server ──────────────────────────────────────────────────────────────

// tunnel is a net.Conn over the two halves of one stream.
type tunnel struct {
	r     io.Reader
	w     io.Writer
	flush func() error
}

func (t tunnel) Read(p []byte) (int, error) { return t.r.Read(p) }
func (t tunnel) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	if err == nil && t.flush != nil {
		err = t.flush()
	}
	return n, err
}
func (t tunnel) Close() error                     { return nil } // the handler's return ends it
func (t tunnel) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (t tunnel) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (t tunnel) SetDeadline(time.Time) error      { return nil }
func (t tunnel) SetReadDeadline(time.Time) error  { return nil }
func (t tunnel) SetWriteDeadline(time.Time) error { return nil }

// upgrading shows the handler of `serve` an Upgrade request and answers its 101
// with the 200 that accepts an extended CONNECT.
type upgrading struct {
	http.ResponseWriter
	conn tunnel
}

func (u *upgrading) WriteHeader(status int) {
	if status == http.StatusSwitchingProtocols {
		for _, name := range []string{"Upgrade", "Connection", "Sec-Websocket-Accept"} {
			u.Header().Del(name)
		}
		status = http.StatusOK
	}
	u.ResponseWriter.WriteHeader(status)
	http.NewResponseController(u.ResponseWriter).Flush()
}

func (u *upgrading) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return u.conn, bufio.NewReadWriter(bufio.NewReader(u.conn), bufio.NewWriter(u.conn)), nil
}

func overHandler(next http.Handler, protocol func(*http.Request) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || protocol(r) != "websocket" {
			http.Error(w, "no extended CONNECT", http.StatusBadRequest)
			return
		}
		r2 := r.Clone(r.Context())
		r2.Method = http.MethodGet
		r2.Proto, r2.ProtoMajor, r2.ProtoMinor = "HTTP/1.1", 1, 1
		r2.Header.Set("Upgrade", "websocket")
		r2.Header.Set("Connection", "Upgrade")
		r2.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		next.ServeHTTP(&upgrading{w, tunnel{r.Body, w, http.NewResponseController(w).Flush}}, r2)
	})
}

func serveOver(cert, key string) {
	pair, err := tls.LoadX509KeyPair(cert, key)
	must(err)
	rep := newReports()
	next := coderHandler(rep)

	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	h2 := &http2.Server{}
	handler := overHandler(next, func(r *http.Request) string { return r.Header.Get(":protocol") })
	config := &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"h2"}}
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				t := tls.Server(c, config)
				if t.Handshake() == nil {
					h2.ServeConn(t, &http2.ServeConnOpts{Handler: handler})
				}
			}()
		}
	}()

	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	must(err)
	h3 := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{pair}}),
		Handler:   overHandler(next, func(r *http.Request) string { return r.Proto }),
	}
	go h3.Serve(udp)

	lr, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	go http.Serve(lr, next)
	fmt.Printf("READY h2=%d h3=%d report=%d\n", tcp.Addr().(*net.TCPAddr).Port, udp.LocalAddr().(*net.UDPAddr).Port, lr.Addr().(*net.TCPAddr).Port)
	select {}
}

// ── client ──────────────────────────────────────────────────────────────

// asUpgrade answers what `coder.Dial` asks with an extended CONNECT.
type asUpgrade func(*http.Request) (*http.Response, io.ReadWriteCloser, error)

func (connect asUpgrade) RoundTrip(r *http.Request) (*http.Response, error) {
	key := r.Header.Get("Sec-WebSocket-Key")
	r2 := r.Clone(context.Background())
	r2.Method = http.MethodConnect
	for _, name := range []string{"Upgrade", "Connection", "Sec-WebSocket-Key"} {
		r2.Header.Del(name)
	}
	resp, both, err := connect(r2)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusOK {
		resp.StatusCode = http.StatusSwitchingProtocols
		resp.Header.Set("Upgrade", "websocket")
		resp.Header.Set("Connection", "Upgrade")
		resp.Header.Set("Sec-WebSocket-Accept", acceptKey(key))
		resp.Body = both
	}
	return resp, nil
}

// halves waits in Close for the server's end, as `ended` does over HTTP/3: x/net
// writes what it was given on a goroutine of its own, and the process exits
// right behind Close.
type halves struct {
	io.ReadCloser
	up io.WriteCloser
}

func (h halves) Write(p []byte) (int, error) { return h.up.Write(p) }
func (h halves) Close() error {
	h.up.Close()
	time.AfterFunc(2*time.Second, func() { h.ReadCloser.Close() })
	io.Copy(io.Discard, h.ReadCloser)
	return nil
}

func overH2(r *http.Request) (*http.Response, io.ReadWriteCloser, error) {
	t := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	up, down := io.Pipe()
	r.Header[":protocol"] = []string{"websocket"}
	r.Body, r.ContentLength = up, -1
	resp, err := t.RoundTrip(r)
	if err != nil {
		return nil, nil, err
	}
	return resp, halves{resp.Body, down}, nil
}

func overH3(r *http.Request) (*http.Response, io.ReadWriteCloser, error) {
	conn, err := quic.DialAddr(context.Background(), r.URL.Host, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}}, nil)
	if err != nil {
		return nil, nil, err
	}
	c := (&http3.Transport{}).NewClientConn(conn)
	select {
	case <-c.ReceivedSettings():
	case <-time.After(5 * time.Second):
		return nil, nil, errors.New("no SETTINGS")
	}
	if !c.Settings().EnableExtendedConnect {
		return nil, nil, errors.New("extended CONNECT is not offered")
	}
	s, err := c.OpenRequestStream(context.Background())
	if err != nil {
		return nil, nil, err
	}
	r.Proto = "websocket"
	if err := s.SendRequestHeader(r); err != nil {
		return nil, nil, err
	}
	resp, err := s.ReadResponse()
	if err != nil {
		return nil, nil, err
	}
	return resp, ended{s}, nil
}

// ended is a stream whose Close waits for the server's end: nothing else would
// send what quic-go still holds before the process exits. The server stops
// reading when its handler returns, which quic-go's own Close calls an error.
type ended struct{ *http3.RequestStream }

func (e ended) Close() error {
	e.RequestStream.Close()
	e.SetReadDeadline(time.Now().Add(2 * time.Second))
	io.Copy(io.Discard, e.RequestStream)
	return nil
}

func clientOver(version, url, scenario string) string {
	switch version {
	case "h2":
		over = &http.Client{Transport: asUpgrade(overH2)}
	case "h3":
		over = &http.Client{Transport: asUpgrade(overH3)}
	default:
		fmt.Fprintln(os.Stderr, "go_oracle: h2 or h3")
		os.Exit(2)
	}
	return coderClient(url, scenario)
}
