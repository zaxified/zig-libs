// SPDX-License-Identifier: MIT

// The grpc-go end of `zig build interop-grpc-client` (`../interop_client.zig`):
// a server for this module's `Client` ("server"), or a client for its server
// ("client"). No generated code: the messages are the wrapper type StringValue,
// `{ string value = 1; }`, and the service is described by hand.
//
// Every line on stdout is one fact the driver compares. The server ends when
// its stdin does; the line "graceful" on it asks for GracefulStop first.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type text = wrapperspb.StringValue

var outMu sync.Mutex

func say(format string, args ...any) {
	outMu.Lock()
	defer outMu.Unlock()
	fmt.Printf(format+"\n", args...)
}

func must(err error) {
	if err != nil {
		say("FATAL %v", err)
		os.Exit(1)
	}
}

// ── server ──────────────────────────────────────────────────────────────────

func meta(ctx context.Context, name string) string {
	md, _ := metadata.FromIncomingContext(ctx)
	return strings.Join(md.Get(name), ",")
}

// unary answers with the message, or with what "x-do" asks for:
// "fail N": UNAVAILABLE until N earlier attempts; "slow MS"; "who": the
// authority, the earlier attempts and whether there is a deadline.
func unary(ctx context.Context, in *text) (*text, error) {
	do := strings.Fields(meta(ctx, "x-do"))
	if len(do) == 0 {
		return in, nil
	}
	before, _ := strconv.Atoi(meta(ctx, "grpc-previous-rpc-attempts"))
	switch do[0] {
	case "fail":
		n, _ := strconv.Atoi(do[1])
		if before < n {
			return nil, status.Errorf(codes.Unavailable, "attempt %d", before)
		}
		return in, nil
	case "slow":
		ms, _ := strconv.Atoi(do[1])
		say("slow began")
		select {
		case <-time.After(time.Duration(ms) * time.Millisecond):
			return in, nil
		case <-ctx.Done():
			say("slow canceled")
			return nil, ctx.Err()
		}
	case "who":
		_, has := ctx.Deadline()
		return wrapperspb.String(fmt.Sprintf("%s %d %v", meta(ctx, ":authority"), before, has)), nil
	}
	return nil, status.Error(codes.Unimplemented, "x-do")
}

func bidi(_ any, s grpc.ServerStream) error {
	for {
		in := new(text)
		if err := s.RecvMsg(in); err == io.EOF {
			s.SetTrailer(metadata.Pairs("x-end", "yes"))
			return nil
		} else if err != nil {
			return err
		}
		if err := s.SendMsg(in); err != nil {
			return err
		}
	}
}

var service = grpc.ServiceDesc{
	ServiceName: "s.S",
	HandlerType: (*any)(nil),
	Methods: []grpc.MethodDesc{{
		MethodName: "M",
		Handler: func(_ any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
			in := new(text)
			if err := dec(in); err != nil {
				return nil, err
			}
			return unary(ctx, in)
		},
	}},
	Streams: []grpc.StreamDesc{{StreamName: "Bidi", Handler: bidi, ServerStreams: true, ClientStreams: true}},
}

// counter says how many connections there were.
type counter struct{ n atomic.Int32 }

func (*counter) TagRPC(c context.Context, _ *stats.RPCTagInfo) context.Context   { return c }
func (*counter) HandleRPC(context.Context, stats.RPCStats)                       {}
func (*counter) TagConn(c context.Context, _ *stats.ConnTagInfo) context.Context { return c }
func (c *counter) HandleConn(_ context.Context, s stats.ConnStats) {
	switch s.(type) {
	case *stats.ConnBegin:
		say("connection %d", c.n.Add(1))
	}
}

func selfSigned() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	t := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "peer"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IsCA:         true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	must(err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func serve(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:0", "")
	age := fs.Duration("age", 0, "MaxConnectionAge")
	ping := fs.Duration("ping", 0, "keepalive Time of the server")
	streams := fs.Uint("streams", 0, "MaxConcurrentStreams")
	secure := fs.Bool("tls", false, "")
	must(fs.Parse(args))
	opts := []grpc.ServerOption{grpc.StatsHandler(new(counter))}
	kp := keepalive.ServerParameters{MaxConnectionAge: *age, Time: *ping, Timeout: time.Second}
	opts = append(opts, grpc.KeepaliveParams(kp))
	if *streams != 0 {
		opts = append(opts, grpc.MaxConcurrentStreams(uint32(*streams)))
	}
	if *secure {
		cert := selfSigned()
		say("cert %s", hex.EncodeToString(cert.Certificate[0]))
		opts = append(opts, grpc.Creds(credentials.NewServerTLSFromCert(&cert)))
	}
	l, err := net.Listen("tcp", *addr)
	must(err)
	s := grpc.NewServer(opts...)
	s.RegisterService(&service, nil)
	say("listening %d", l.Addr().(*net.TCPAddr).Port)
	go func() {
		in := bufio.NewScanner(os.Stdin)
		for in.Scan() {
			if in.Text() == "graceful" {
				s.GracefulStop()
				say("stopped")
			}
		}
		os.Exit(0)
	}()
	must(s.Serve(l))
	select {} // until stdin ends
}

// ── client ──────────────────────────────────────────────────────────────────

const policy = `{"methodConfig":[{"name":[{}],"waitForReady":true,"retryPolicy":{
 "maxAttempts":3,"initialBackoff":"0.01s","maxBackoff":"0.05s","backoffMultiplier":2,"retryableStatusCodes":["UNAVAILABLE"]}}]}`

func call(args []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := grpc.NewClient(args[0],
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultServiceConfig(policy),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 10 * time.Second, Timeout: 5 * time.Second, PermitWithoutStream: true}))
	must(err)
	defer c.Close()

	var wg sync.WaitGroup
	var bad atomic.Int32
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			want := strings.Repeat("u", i*1000)
			out := new(text)
			if err := c.Invoke(ctx, "/s.S/M", wrapperspb.String(want), out); err != nil || out.Value != want {
				if bad.Add(1) == 1 {
					fmt.Fprintf(os.Stderr, "a call of %d octets: %v\n", len(want), err)
				}
			}
		}()
	}
	wg.Wait()
	say("unary %d", bad.Load())

	st, err := c.NewStream(ctx, &service.Streams[0], "/s.S/Bidi")
	must(err)
	for i := range 20 {
		want := strings.Repeat("b", i*7000)
		must(st.SendMsg(wrapperspb.String(want)))
		out := new(text)
		must(st.RecvMsg(out))
		if out.Value != want {
			bad.Add(1)
		}
	}
	must(st.CloseSend())
	say("bidi %d %v", bad.Load(), st.RecvMsg(new(text)) == io.EOF)

	out := new(text)
	err = c.Invoke(ctx, "/s.S/Flaky", wrapperspb.String("again"), out)
	say("retried %v %s", err, out.Value)
	err = c.Invoke(ctx, "/s.S/Missing", wrapperspb.String(""), out)
	say("missing %v", status.Code(err))
	short, done := context.WithTimeout(ctx, 50*time.Millisecond)
	defer done()
	err = c.Invoke(short, "/s.S/Slow", wrapperspb.String(""), out)
	say("deadline %v", status.Code(err))
}

func main() {
	switch {
	case len(os.Args) > 1 && os.Args[1] == "server":
		serve(os.Args[2:])
	case len(os.Args) > 2 && os.Args[1] == "client":
		call(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "usage: go_peer server [flags] | client host:port")
		os.Exit(2)
	}
}
