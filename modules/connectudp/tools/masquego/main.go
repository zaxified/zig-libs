// SPDX-License-Identifier: MIT

// quic-go's CONNECT-UDP (masque-go) as the other end of `tools/interop.zig`:
//
//	masquego proxy CERT.pem KEY.pem
//	masquego client PROXY_HOST:PORT TARGET_HOST:PORT REFUSED_HOST:PORT
//	masquego client-h2 PROXY_HOST:PORT TARGET_HOST:PORT REFUSED_HOST:PORT
//
// `proxy` serves the template https://localhost:PORT/masque?h={target_host}&p={target_port} over HTTP/3, prints
// "port N", and is there until its standard input ends. `client` asks the proxy at the default template of RFC 9298
// for a tunnel to the target, which has to send back what it gets, then for one to the refused target, which the
// proxy has to refuse, and prints "ok" and the status of that refusal. `client-h2` does the same over HTTP/2
// (`over_h2.go`).
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

func proxy(args []string) error {
	pair, err := tls.LoadX509KeyPair(args[0], args[1])
	if err != nil {
		return err
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	port := udp.LocalAddr().(*net.UDPAddr).Port
	template, err := uritemplate.New(fmt.Sprintf("https://localhost:%d/masque?h={target_host}&p={target_port}", port))
	if err != nil {
		return err
	}
	var p masque.Proxy
	mux := http.NewServeMux()
	mux.HandleFunc("/masque", func(w http.ResponseWriter, r *http.Request) {
		req, err := masque.ParseProxyRequest(r, template)
		if err != nil {
			var parse *masque.ProxyRequestParseError
			if errors.As(err, &parse) {
				w.WriteHeader(parse.HTTPStatus)
			} else {
				w.WriteHeader(http.StatusInternalServerError)
			}
			return
		}
		p.Proxy(r.Context(), w, req)
	})
	server := &http3.Server{
		Handler:         mux,
		TLSConfig:       http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{pair}}),
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
	}
	go server.Serve(udp)
	fmt.Printf("port %d\n", port)
	io.Copy(io.Discard, os.Stdin)
	return nil
}

func dial(template *uritemplate.Template, target string) (*masque.Conn, *http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := masque.NewRequest(ctx, template, target)
	if err != nil {
		return nil, nil, err
	}
	transport := &masque.Transport{
		// The certificate was made a moment ago for this run.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}},
		QUICConfig:      &quic.Config{EnableDatagrams: true},
	}
	return transport.Dial(req)
}

func client(args []string) error {
	template, err := uritemplate.New("https://" + args[0] + "/.well-known/masque/udp/{target_host}/{target_port}/")
	if err != nil {
		return err
	}
	conn, rsp, err := dial(template, args[1])
	if err != nil {
		return err
	}
	defer conn.Close()
	if rsp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", rsp.StatusCode)
	}
	buf := make([]byte, 2000)
	for i, m := range [][]byte{[]byte("one"), {}, bytes.Repeat([]byte{'x'}, 1000)} {
		if _, err := conn.WriteTo(m, nil); err != nil {
			return fmt.Errorf("payload %d: %w", i, err)
		}
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return fmt.Errorf("payload %d: %w", i, err)
		}
		if !bytes.Equal(buf[:n], m) {
			return fmt.Errorf("payload %d: %d octets came back, not the %d sent", i, n, len(m))
		}
	}
	refused, rsp, err := dial(template, args[2])
	if err == nil {
		refused.Close()
		return fmt.Errorf("the refused target was accepted")
	}
	status := 0
	if rsp != nil {
		status = rsp.StatusCode
	}
	fmt.Printf("ok %d\n", status)
	return nil
}

func main() {
	var err error
	switch {
	case len(os.Args) == 4 && os.Args[1] == "proxy":
		err = proxy(os.Args[2:])
	case len(os.Args) == 5 && os.Args[1] == "client":
		err = client(os.Args[2:])
	case len(os.Args) == 5 && os.Args[1] == "client-h2":
		err = clientH2(os.Args[2:])
	default:
		err = fmt.Errorf("usage: masquego proxy CERT KEY | masquego client|client-h2 PROXY TARGET REFUSED")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
