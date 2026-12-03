// SPDX-License-Identifier: MIT

// The reference side of `tools/bench.zig`: jackc/pgx v5 `pgxpool`, the pool
// the card compares with. It reads the connection string `bench.zig` wrote
// into the work directory, makes a pool of 4 connections, warms all four, and
// times one workload: `acquire_release` (Acquire + Release on one goroutine),
// `contended` (8 goroutines, 500 Acquire + Release each, over the 4
// connections) or `exec` (`Pool.Exec` of a one-parameter SELECT). It prints
// `name \t ns/op \t count`, its banner on stderr.
//
// usage: go_bench <work dir> <workload>
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	poolSize = 4
	workers  = 8
	perTask  = 500
)

var sink int

func timeIt(f func() uint64) (float64, uint64) {
	n := 1
	for {
		t := time.Now()
		for i := 0; i < n; i++ {
			sink += int(f())
		}
		if time.Since(t) > 100*time.Millisecond {
			break
		}
		n *= 2
	}
	best := time.Duration(1<<63 - 1)
	var count uint64
	for k := 0; k < 5; k++ {
		t := time.Now()
		for i := 0; i < n; i++ {
			count = f()
		}
		if d := time.Since(t); d < best {
			best = d
		}
	}
	return float64(best.Nanoseconds()) / float64(n), count
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func main() {
	dir, name := os.Args[1], os.Args[2]
	ci, err := os.ReadFile(filepath.Join(dir, "conninfo"))
	must(err)
	cfg, err := pgxpool.ParseConfig(strings.TrimSpace(string(ci)))
	must(err)
	cfg.MaxConns = poolSize
	ctx := context.Background()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	must(err)
	defer pool.Close()
	// All four connected and idle before the timing.
	held := make([]*pgxpool.Conn, poolSize)
	for i := range held {
		held[i], err = pool.Acquire(ctx)
		must(err)
	}
	for _, c := range held {
		c.Release()
	}

	var f func() uint64
	switch name {
	case "acquire_release":
		f = func() uint64 {
			c, err := pool.Acquire(ctx)
			must(err)
			c.Release()
			return 1
		}
	case "contended":
		f = func() uint64 {
			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := 0; i < perTask; i++ {
						c, err := pool.Acquire(ctx)
						must(err)
						c.Release()
					}
				}()
			}
			wg.Wait()
			return workers * perTask
		}
	case "exec":
		f = func() uint64 {
			_, err := pool.Exec(ctx, "SELECT $1::int4", 1)
			must(err)
			return 1
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown workload", name)
		os.Exit(2)
	}
	ns, count := timeIt(f)
	version := "?"
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "github.com/jackc/pgx/v5" {
				version = d.Version
			}
		}
	}
	fmt.Fprintf(os.Stderr, "jackc/pgx %s pgxpool, %s\n", version, runtime.Version())
	fmt.Printf("%s\t%.3f\t%d\n", name, ns, count)
}
