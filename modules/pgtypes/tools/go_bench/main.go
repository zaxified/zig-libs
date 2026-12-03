// SPDX-License-Identifier: MIT

// The reference side of `tools/bench.zig`: jackc/pgx v5 `pgtype`, the closest
// in shape to pgtypes (binary codecs per OID, typed scan targets). It reads the
// binary values `bench.zig` wrote into the work directory and decodes them
// through `Map.PlanScan` plans (what `pgx.Rows.Scan` caches per column) or
// encodes them through `Map.Encode` (what pgx's extended-query builder calls per
// parameter), then prints `name \t ns/op \t count`.
//
// usage: go_bench <work dir> <workload>
package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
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

// values reads `<dir>/<name>.bin`: a sequence of [u32 big-endian length][bytes].
func values(dir, name string) [][]byte {
	b, err := os.ReadFile(filepath.Join(dir, name+".bin"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var out [][]byte
	for len(b) > 0 {
		n := binary.BigEndian.Uint32(b)
		out = append(out, b[4:4+n])
		b = b[4+n:]
	}
	return out
}

func plan(m *pgtype.Map, oid uint32, dst any) pgtype.ScanPlan {
	return m.PlanScan(oid, pgtype.BinaryFormatCode, dst)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

const (
	oidBool        = 16
	oidInt8        = 20
	oidInt4        = 23
	oidText        = 25
	oidFloat8      = 701
	oidInt4Array   = 1007
	oidDate        = 1082
	oidTimestamptz = 1184
	oidInterval    = 1186
	oidNumeric     = 1700
	oidUUID        = 2950
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: go_bench <work dir> <workload>")
		os.Exit(2)
	}
	dir, name := os.Args[1], os.Args[2]
	version := "?"
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "github.com/jackc/pgx/v5" {
				version = d.Version
			}
		}
	}
	fmt.Fprintf(os.Stderr, "pgx %s pgtype\n", version)
	m := pgtype.NewMap()
	var f func() uint64
	switch name {
	case "scan_scalars":
		v := values(dir, name)
		var a int32
		var b int64
		var c float64
		var d bool
		pa, pb, pc, pd := plan(m, oidInt4, &a), plan(m, oidInt8, &b), plan(m, oidFloat8, &c), plan(m, oidBool, &d)
		f = func() uint64 {
			var sum uint64
			for i := 0; i+4 <= len(v); i += 4 {
				must(pa.Scan(v[i], &a))
				must(pb.Scan(v[i+1], &b))
				must(pc.Scan(v[i+2], &c))
				must(pd.Scan(v[i+3], &d))
				sum += uint64(int64(a)) + uint64(b) + uint64(int64(c))
				if d {
					sum++
				}
			}
			return sum
		}
	case "scan_text":
		v := values(dir, name)
		var s string
		var u [16]byte
		ps, pu := plan(m, oidText, &s), plan(m, oidUUID, &u)
		f = func() uint64 {
			var sum uint64
			for i := 0; i+2 <= len(v); i += 2 {
				must(ps.Scan(v[i], &s))
				must(pu.Scan(v[i+1], &u))
				sum += uint64(len(s)) + uint64(u[0])
			}
			return sum
		}
	case "scan_numeric":
		v := values(dir, name)
		var n pgtype.Numeric
		pn := plan(m, oidNumeric, &n)
		f = func() uint64 {
			var sum uint64
			for i := range v {
				must(pn.Scan(v[i], &n))
				sum++
				if n.Int.Sign() < 0 {
					sum += 1000
				}
			}
			return sum
		}
	case "scan_time":
		v := values(dir, name)
		var ts, d time.Time
		var iv pgtype.Interval
		pt, pd, pi := plan(m, oidTimestamptz, &ts), plan(m, oidDate, &d), plan(m, oidInterval, &iv)
		f = func() uint64 {
			var sum uint64
			for i := 0; i+3 <= len(v); i += 3 {
				must(pt.Scan(v[i], &ts))
				must(pd.Scan(v[i+1], &d))
				must(pi.Scan(v[i+2], &iv))
				sum += 1 + uint64(iv.Months)
			}
			return sum
		}
	case "scan_array":
		v := values(dir, name)
		var a []int32
		pa := plan(m, oidInt4Array, &a)
		f = func() uint64 {
			var sum uint64
			for i := range v {
				must(pa.Scan(v[i], &a))
				for _, x := range a {
					sum += uint64(int64(x))
				}
			}
			return sum
		}
	case "bind":
		// The same values as the scan workloads, decoded once outside the
		// timing, then encoded per row as eight parameters.
		type row struct {
			a   int32
			b   int64
			c   float64
			s   string
			n   pgtype.Numeric
			ts  time.Time
			u   [16]byte
			arr []int32
		}
		sc, tx, nu, tm, ar := values(dir, "scan_scalars"), values(dir, "scan_text"), values(dir, "scan_numeric"), values(dir, "scan_time"), values(dir, "scan_array")
		rows := make([]row, len(nu))
		for i := range rows {
			r := &rows[i]
			must(m.Scan(oidInt4, pgtype.BinaryFormatCode, sc[4*i], &r.a))
			must(m.Scan(oidInt8, pgtype.BinaryFormatCode, sc[4*i+1], &r.b))
			must(m.Scan(oidFloat8, pgtype.BinaryFormatCode, sc[4*i+2], &r.c))
			must(m.Scan(oidText, pgtype.BinaryFormatCode, tx[2*i], &r.s))
			must(m.Scan(oidNumeric, pgtype.BinaryFormatCode, nu[i], &r.n))
			must(m.Scan(oidTimestamptz, pgtype.BinaryFormatCode, tm[3*i], &r.ts))
			must(m.Scan(oidUUID, pgtype.BinaryFormatCode, tx[2*i+1], &r.u))
			must(m.Scan(oidInt4Array, pgtype.BinaryFormatCode, ar[i], &r.arr))
		}
		buf := make([]byte, 0, 1<<16)
		f = func() uint64 {
			var sum uint64
			for i := range rows {
				r := &rows[i]
				// One buffer per row, as pgx's ExtendedQueryBuilder appends
				// every parameter of a query to one []byte.
				buf = buf[:0]
				var err error
				buf, err = m.Encode(oidInt4, pgtype.BinaryFormatCode, r.a, buf)
				must(err)
				buf, err = m.Encode(oidInt8, pgtype.BinaryFormatCode, r.b, buf)
				must(err)
				buf, err = m.Encode(oidFloat8, pgtype.BinaryFormatCode, r.c, buf)
				must(err)
				buf, err = m.Encode(oidText, pgtype.TextFormatCode, r.s, buf)
				must(err)
				before := len(buf)
				buf, err = m.Encode(oidNumeric, pgtype.BinaryFormatCode, r.n, buf)
				must(err)
				// numeric counts 1: pgx sends a trailing zero digit the
				// server's form (ours) strips, the same value either way.
				numLen := len(buf) - before
				buf, err = m.Encode(oidTimestamptz, pgtype.BinaryFormatCode, r.ts, buf)
				must(err)
				buf, err = m.Encode(oidUUID, pgtype.BinaryFormatCode, r.u, buf)
				must(err)
				buf, err = m.Encode(oidInt4Array, pgtype.BinaryFormatCode, r.arr, buf)
				must(err)
				sum += uint64(len(buf)-numLen) + 1
			}
			return sum
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown workload", name)
		os.Exit(2)
	}
	ns, count := timeIt(f)
	fmt.Printf("%s\t%.3f\t%d\n", name, ns, count)
}
