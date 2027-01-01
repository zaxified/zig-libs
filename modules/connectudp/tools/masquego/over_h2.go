// SPDX-License-Identifier: MIT

// CONNECT-UDP over HTTP/2, which masque-go does not speak: the extended CONNECT of RFC 8441 by golang.org/x/net/http2
// and the capsules of RFC 9297 by quic-go's http3 package. Only the octet of the Context ID is written here.
package main

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

const datagram = http3.CapsuleType(0)

// open asks for a tunnel to target at the default template. The tunnel is the response's body one way and up the
// other.
func open(t *http2.Transport, proxy, target string) (*http.Response, io.WriteCloser, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, nil, err
	}
	down, up := io.Pipe()
	req, err := http.NewRequest(http.MethodConnect, "https://"+proxy+"/.well-known/masque/udp/"+host+"/"+port+"/", down)
	if err != nil {
		return nil, nil, err
	}
	req.Header[":protocol"] = []string{"connect-udp"}
	req.Header.Set("Capsule-Protocol", "?1")
	req.ContentLength = -1
	rsp, err := t.RoundTrip(req)
	return rsp, up, err
}

func clientH2(args []string) error {
	// An answer that never comes ends the program.
	time.AfterFunc(30*time.Second, func() { panic("masquego: nothing came for 30 s") })
	// The certificate was made a moment ago for this run.
	t := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer t.CloseIdleConnections()
	rsp, up, err := open(t, args[0], args[1])
	if err != nil {
		return err
	}
	if rsp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", rsp.StatusCode)
	}
	back := http3.NewCapsuleParser(rsp.Body)
	for i, m := range [][]byte{[]byte("one"), {}, bytes.Repeat([]byte{'x'}, 1000)} {
		var c bytes.Buffer
		if err := http3.WriteCapsule(&c, datagram, append([]byte{0}, m...)); err != nil {
			return err
		}
		// In two writes, so that a capsule comes in two DATA frames.
		if _, err := up.Write(c.Next(c.Len() / 2)); err != nil {
			return fmt.Errorf("payload %d: %w", i, err)
		}
		if _, err := up.Write(c.Bytes()); err != nil {
			return fmt.Errorf("payload %d: %w", i, err)
		}
		kind, value, err := back.Next()
		if err != nil {
			return fmt.Errorf("payload %d: %w", i, err)
		}
		got, err := io.ReadAll(value)
		if err != nil {
			return fmt.Errorf("payload %d: %w", i, err)
		}
		if kind != datagram || len(got) == 0 || got[0] != 0 || !bytes.Equal(got[1:], m) {
			return fmt.Errorf("payload %d: a capsule of type %d with %d octets came back", i, kind, len(got))
		}
	}
	// On the same connection, beside the tunnel.
	refused, _, err := open(t, args[0], args[2])
	if err != nil {
		return err
	}
	if refused.StatusCode == http.StatusOK {
		return errors.New("the refused target was accepted")
	}
	// Our end in order is answered with the proxy's.
	up.Close()
	if _, err := io.Copy(io.Discard, rsp.Body); err != nil {
		return fmt.Errorf("the end: %w", err)
	}
	fmt.Printf("ok %d\n", refused.StatusCode)
	return nil
}
