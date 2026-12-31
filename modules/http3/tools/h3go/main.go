// SPDX-License-Identifier: MIT

// quic-go's HTTP/3 client as the other end of `tools/interop.zig`:
//
//	h3go HOST:PORT CASE
//
// It asks the handler there, compares every octet, and prints "ok" or what was wrong (exit 1). `h3go serve` is in
// `server.go`.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

var base string

// Every client of the case. It closes its connections at the end, as a client that ends well does.
var clients []*client

func octet(i int) byte { return byte(uint32(i) * 2654435761 >> 13) }

// A body of n octets, and a check of one.
type pattern struct{ at, n int }

func (p *pattern) Read(b []byte) (int, error) {
	n := min(len(b), p.n-p.at)
	for i := range n {
		b[i] = octet(p.at + i)
	}
	p.at += n
	if p.at == p.n {
		return n, io.EOF
	}
	return n, nil
}

func same(r io.Reader, n int) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if len(b) != n {
		return fmt.Errorf("%d octets, not %d", len(b), n)
	}
	for i, x := range b {
		if x != octet(i) {
			return fmt.Errorf("octet %d differs", i)
		}
	}
	return nil
}

type client struct {
	http.Client
	transport *http3.Transport
	conns     []*quic.Conn
	config    *tls.Config
}

func trust() *tls.Config {
	// The certificate was made a moment ago for this run.
	return &tls.Config{InsecureSkipVerify: true, ServerName: "localhost", ClientSessionCache: tls.NewLRUClientSessionCache(4)}
}

func h3(config *tls.Config) *client {
	c := &client{config: config}
	c.transport = &http3.Transport{TLSClientConfig: config, Dial: func(ctx context.Context, addr string, t *tls.Config, q *quic.Config) (*quic.Conn, error) {
		conn, err := quic.DialAddrEarly(ctx, addr, t, q)
		if err == nil {
			c.conns = append(c.conns, conn)
		}
		return conn, err
	}}
	c.Transport = c.transport
	clients = append(clients, c)
	return c
}

func (c *client) text(method, path string, body io.Reader) (*http.Response, string, error) {
	req, err := http.NewRequest(method, base+path, body)
	if err != nil {
		return nil, "", err
	}
	res, err := c.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	return res, string(b), err
}

func (c *client) want(method, path string, body io.Reader, want string) error {
	res, got, err := c.text(method, path, body)
	if err != nil {
		return err
	}
	if res.StatusCode != 200 || got != want {
		return fmt.Errorf("%s %s: %d %q", method, path, res.StatusCode, got)
	}
	return nil
}

func download(c *client, n int) error {
	res, err := c.Get(fmt.Sprintf("%s/bytes?%d", base, n))
	if err != nil {
		return err
	}
	defer res.Body.Close()
	return same(res.Body, n)
}

func early() error {
	config := trust()
	for i := range 2 {
		c := h3(config)
		if err := c.want(http3.MethodGet0RTT, "/early", nil, fmt.Sprintf("early %t", i == 1)); err != nil {
			return err
		}
		if used := c.conns[0].ConnectionState().Used0RTT; used != (i == 1) {
			return fmt.Errorf("connection %d: 0-RTT %t", i, used)
		}
		// The ticket may still be on its way.
		time.Sleep(100 * time.Millisecond)
		c.transport.Close()
	}
	return nil
}

func hints() error {
	got := ""
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
			got = fmt.Sprintf("%d %s", code, h.Get("Link"))
			return nil
		},
	})
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/hints", nil)
	res, err := h3(trust()).Do(req)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if got != "103 </a.css>; rel=preload" || string(b) != "page" || res.Trailer.Get("X-Sum") != "4" {
		return fmt.Errorf("%q, %q, trailers %v", got, b, res.Trailer)
	}
	return nil
}

func upload() error {
	c := h3(trust())
	req, _ := http.NewRequest("POST", base+"/count", &pattern{n: 5_000_000})
	req.Trailer = http.Header{"X-End": {"yes"}}
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	b, err := io.ReadAll(res.Body)
	if err != nil || string(b) != "5000000 true yes" {
		return fmt.Errorf("%q %v", b, err)
	}
	return nil
}

func many() error {
	c := h3(trust())
	var wait sync.WaitGroup
	errs := make([]error, 200)
	for i := range errs {
		wait.Add(1)
		go func() {
			defer wait.Done()
			errs[i] = download(c, 100+i*37)
		}()
	}
	wait.Wait()
	if len(c.conns) != 1 {
		return fmt.Errorf("%d connections", len(c.conns))
	}
	return errors.Join(errs...)
}

// Gives a download up in the middle; the connection goes on.
func cancel() error {
	c := h3(trust())
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/endless", nil)
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	if _, err := io.ReadFull(res.Body, make([]byte, 100_000)); err != nil {
		return err
	}
	stop()
	res.Body.Close()
	if err := c.want("GET", "/hello", nil, "hello h3"); err != nil {
		return err
	}
	if len(c.conns) != 1 {
		return fmt.Errorf("%d connections", len(c.conns))
	}
	return nil
}

func events() error {
	res, err := h3(trust()).Get(base + "/events")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	lines := bufio.NewScanner(res.Body)
	for n := 0; n < 3; {
		if !lines.Scan() {
			return fmt.Errorf("ended after %d: %v", n, lines.Err())
		}
		if lines.Text() == fmt.Sprintf("data: %d", n) {
			n++
		}
	}
	return nil
}

// The same handler over TCP, and then where `alt-svc` says.
func three() error {
	for _, two := range []bool{false, true} {
		t := &http.Transport{TLSClientConfig: trust(), ForceAttemptHTTP2: two}
		c := &client{Client: http.Client{Transport: t}}
		res, got, err := c.text("GET", "/hello", nil)
		if err != nil {
			return err
		}
		want := map[bool]string{false: "hello h1", true: "hello h2"}[two]
		port := base[strings.LastIndex(base, ":"):]
		if alt := res.Header.Get("Alt-Svc"); got != want || alt != `h3="`+port+`"; ma=60` {
			return fmt.Errorf("%q, alt-svc %q", got, alt)
		}
	}
	return h3(trust()).want("GET", "/hello", nil, "hello h3")
}

// `restart`: asks, says "ready", waits for a line, asks again on the same client and says when and how the
// first connection ended. The server is another one by then.
func restart() error {
	c := h3(trust())
	if err := c.want("GET", "/hello", nil, "hello h3"); err != nil {
		return fmt.Errorf("first: %w", err)
	}
	fmt.Println("ready")
	bufio.NewReader(os.Stdin).ReadString('\n')
	began := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/hello", nil)
	_, err := c.Do(req)
	fmt.Printf("second request after %d ms: %v, %d connections\n", time.Since(began).Milliseconds(), err, len(c.conns))
	select {
	case <-c.conns[0].Context().Done():
		fmt.Printf("first connection over after %d ms: %v\n", time.Since(began).Milliseconds(), context.Cause(c.conns[0].Context()))
	case <-ctx.Done():
		fmt.Println("first connection still alive after 8 s")
	}
	return nil
}

// `handshake`: one request, however long it takes (8 s), and how it ended.
func handshake() error {
	c := h3(trust())
	began := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/hello", nil)
	_, err := c.Do(req)
	fmt.Printf("request after %d ms: %v, %d connections\n", time.Since(began).Milliseconds(), err, len(c.conns))
	for _, q := range c.conns {
		if cause := context.Cause(q.Context()); cause != nil {
			fmt.Printf("connection: %v\n", cause)
		}
	}
	return nil
}

// An extended CONNECT with HTTP datagrams (RFC 9297). The first datagram leaves before the request does, so it is
// at the server ahead of the head it belongs to; the handler sends each one back.
func datagrams() error {
	config := trust()
	config.NextProtos = []string{http3.NextProtoH3}
	ctx, end := context.WithTimeout(context.Background(), 20*time.Second)
	defer end()
	conn, err := quic.DialAddr(ctx, strings.TrimPrefix(base, "https://"), config, &quic.Config{EnableDatagrams: true})
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0x100, "")
	c := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
	select {
	case <-c.ReceivedSettings():
	case <-ctx.Done():
		return errors.New("no SETTINGS")
	}
	if s := c.Settings(); !s.EnableDatagrams || !s.EnableExtendedConnect {
		return fmt.Errorf("settings: %+v", s)
	}
	str, err := c.OpenRequestStream(ctx)
	if err != nil {
		return err
	}
	long := make([]byte, 1000)
	for i := range long {
		long[i] = octet(i)
	}
	all := [][]byte{[]byte("ahead"), []byte("one"), {}, long}
	if err := str.SendDatagram(all[0]); err != nil {
		return err
	}
	// In a packet of its own: one with the request in it too is not ahead of anything.
	time.Sleep(50 * time.Millisecond)
	req, _ := http.NewRequest(http.MethodConnect, base+"/chat", nil)
	req.Proto = "chat"
	if err := str.SendRequestHeader(req); err != nil {
		return err
	}
	res, err := str.ReadResponse()
	if err != nil {
		return err
	}
	said := make([]byte, 5)
	if _, err := io.ReadFull(str, said); err != nil || res.StatusCode != 200 || string(said) != "h3dg " {
		return fmt.Errorf("%d %q %v", res.StatusCode, said, err)
	}
	for i, m := range all {
		if i != 0 {
			if err := str.SendDatagram(m); err != nil {
				return err
			}
		}
		got, err := str.ReceiveDatagram(ctx)
		if err != nil || string(got) != string(m) {
			return fmt.Errorf("datagram %d: %d octets, not %d: %v", i, len(got), len(m), err)
		}
	}
	// Our side is over, and then so is the handler's.
	str.Close()
	if rest, err := io.ReadAll(str); err != nil || len(rest) != 0 {
		return fmt.Errorf("the end: %q %v", rest, err)
	}
	return nil
}

func main() {
	if os.Args[1] == "serve" {
		if err := serve(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	base = "https://" + os.Args[1]
	cases := map[string]func() error{
		"get":    func() error { return h3(trust()).want("GET", "/hello", nil, "hello h3") },
		"large":  func() error { return download(h3(trust()), 20_000_000) },
		"upload": upload, "many": many, "early": early, "hints": hints, "cancel": cancel, "events": events, "three": three,
		"restart": restart, "handshake": handshake, "datagrams": datagrams,
	}
	time.AfterFunc(35*time.Second, func() { fmt.Println("too late"); os.Exit(1) })
	if err := cases[os.Args[2]](); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	for _, c := range clients {
		c.transport.Close()
		// Also those of `Dial`, which are the caller's.
		for _, conn := range c.conns {
			conn.CloseWithError(0x100, "")
		}
	}
	fmt.Println("ok")
}
