// SPDX-License-Identifier: MIT

// quic-go as the other end of `tools/interop.zig`: HTTP/0.9 over QUIC, on loopback addresses.
//
//	hqgo -listen 127.0.0.1:0 -www DIR -key FILE -cert FILE [-retry] [-v2] [-any]
//	hqgo -connect 127.0.0.1:PORT -out DIR [-connections N] [-resume] [-early] [-v2] NAME...
//
// A server prints "port N" and ends when its input does. A client prints a line for each connection:
// "resumed B early B version N". With -connections the names are divided among them. With -any the
// server's address need not be a loopback address: whoever says so has made a network namespace for
// it (`tools/link.zig`).
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

func must(err error) {
	if err != nil {
		fmt.Println("error", err)
		os.Exit(1)
	}
}

func serve(c *quic.Conn, www string) {
	for {
		s, err := c.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go func() {
			line, _ := bufio.NewReader(s).ReadString('\n')
			name := strings.TrimPrefix(strings.TrimSpace(line), "GET /")
			b, err := os.ReadFile(filepath.Join(www, filepath.Base(name)))
			if err == nil {
				s.Write(b)
			}
			s.Close()
		}()
	}
}

func fetch(c *quic.Conn, name, out string) error {
	s, err := c.OpenStreamSync(context.Background())
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(s, "GET /%s\r\n", name); err != nil {
		return err
	}
	s.Close()
	b, err := io.ReadAll(s)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, name), b, 0o600)
}

func main() {
	listen := flag.String("listen", "", "")
	connect := flag.String("connect", "", "")
	www := flag.String("www", "", "")
	key := flag.String("key", "", "")
	cert := flag.String("cert", "", "")
	out := flag.String("out", "", "")
	retry := flag.Bool("retry", false, "")
	v2 := flag.Bool("v2", false, "")
	resume := flag.Bool("resume", false, "")
	early := flag.Bool("early", false, "")
	connections := flag.Int("connections", 1, "")
	anyAddress := flag.Bool("any", false, "")
	flag.Parse()

	conf := &quic.Config{Allow0RTT: true, MaxIdleTimeout: 10 * time.Second, Versions: []quic.Version{quic.Version1}}
	if *v2 {
		conf.Versions = []quic.Version{quic.Version2, quic.Version1}
	}
	t := &tls.Config{NextProtos: []string{"hq-interop"}, MinVersion: tls.VersionTLS13}

	if *listen != "" {
		pair, err := tls.LoadX509KeyPair(*cert, *key)
		must(err)
		t.Certificates = []tls.Certificate{pair}
		a, err := net.ResolveUDPAddr("udp", *listen)
		must(err)
		if !a.IP.IsLoopback() && !*anyAddress {
			must(fmt.Errorf("%s is not a loopback address", *listen))
		}
		u, err := net.ListenUDP("udp", a)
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
				go serve(c, *www)
			}
		}()
		io.Copy(io.Discard, os.Stdin)
		return
	}

	t.InsecureSkipVerify = true
	t.ServerName = "localhost"
	if *resume || *early {
		t.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	names := flag.Args()
	each := (len(names) + *connections - 1) / *connections
	for len(names) > 0 {
		n := min(each, len(names))
		dial := quic.DialAddr
		if *early {
			dial = quic.DialAddrEarly
		}
		c, err := dial(ctx, *connect, t, conf)
		must(err)
		var wg sync.WaitGroup
		for _, name := range names[:n] {
			wg.Add(1)
			go func() {
				defer wg.Done()
				must(fetch(c, name, *out))
			}()
		}
		wg.Wait()
		if *resume || *early {
			// The ticket may still be on its way.
			time.Sleep(100 * time.Millisecond)
		}
		s := c.ConnectionState()
		version := 1
		if s.Version == quic.Version2 {
			version = 2
		}
		fmt.Println("resumed", s.TLS.DidResume, "early", s.Used0RTT, "version", version)
		c.CloseWithError(0, "")
		names = names[n:]
	}
}
