// Verdicts of go-playground/validator v10.30.6 on postcodes, written as
// src/go_postcode_vectors.zig. Stdin: the table as TSV, "CC<TAB>pattern" per line
// (tools/postcode_oracle.sh produces it from src/postcode_table.zig). For every
// country the corpus is:
//   - strings generated from the country's own regex (they match),
//   - mutations of those (character deleted, inserted, replaced, swapped, the
//     string truncated, lower-cased, padded), which mostly do not match,
//   - a few crafted strings (empty, whitespace, newline, non-ASCII), and
//   - another country's valid code.
//
// Each string is judged twice: `postcode_iso3166_alpha2=CC` through validate.Var
// and `postcode_iso3166_alpha2_field=Country` through validate.Struct. Seeded; no
// network (GOPROXY=off, the module cache of go_formats/).
package main

import (
	"fmt"
	"io"
	"math/rand"
	"os"
	"regexp/syntax"
	"sort"
	"strings"

	"github.com/go-playground/validator/v10"
)

func gen(r *rand.Rand, re *syntax.Regexp, sb *strings.Builder) {
	switch re.Op {
	case syntax.OpLiteral:
		for _, c := range re.Rune {
			sb.WriteRune(c)
		}
	case syntax.OpCharClass:
		var total int
		for i := 0; i < len(re.Rune); i += 2 {
			total += int(re.Rune[i+1]-re.Rune[i]) + 1
		}
		n := r.Intn(total)
		for i := 0; i < len(re.Rune); i += 2 {
			w := int(re.Rune[i+1]-re.Rune[i]) + 1
			if n < w {
				sb.WriteRune(re.Rune[i] + rune(n))
				return
			}
			n -= w
		}
	case syntax.OpConcat, syntax.OpCapture:
		for _, s := range re.Sub {
			gen(r, s, sb)
		}
	case syntax.OpAlternate:
		gen(r, re.Sub[r.Intn(len(re.Sub))], sb)
	case syntax.OpQuest:
		if r.Intn(2) == 0 {
			gen(r, re.Sub[0], sb)
		}
	case syntax.OpStar, syntax.OpPlus:
		min := 0
		if re.Op == syntax.OpPlus {
			min = 1
		}
		for i := min + r.Intn(3); i > 0; i-- {
			gen(r, re.Sub[0], sb)
		}
	case syntax.OpRepeat:
		max := re.Max
		if max < 0 {
			max = re.Min + 2
		}
		for i := re.Min + r.Intn(max-re.Min+1); i > 0; i-- {
			gen(r, re.Sub[0], sb)
		}
	}
}

const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ -abz\n"

func mutate(r *rand.Rand, s string) string {
	b := []byte(s)
	switch r.Intn(8) {
	case 0:
		if len(b) > 0 {
			i := r.Intn(len(b))
			b = append(b[:i], b[i+1:]...)
		}
	case 1:
		i := r.Intn(len(b) + 1)
		b = append(b[:i], append([]byte{alphabet[r.Intn(len(alphabet))]}, b[i:]...)...)
	case 2:
		if len(b) > 0 {
			b[r.Intn(len(b))] = alphabet[r.Intn(len(alphabet))]
		}
	case 3:
		if len(b) > 1 {
			i := r.Intn(len(b) - 1)
			b[i], b[i+1] = b[i+1], b[i]
		}
	case 4:
		if len(b) > 0 {
			b = b[:r.Intn(len(b))]
		}
	case 5:
		return strings.ToLower(s)
	case 6:
		return []string{" ", "\n", "\t", "-"}[r.Intn(4)] + s
	case 7:
		return s + []string{" ", "\n", "\t", "-", "0", "A"}[r.Intn(6)]
	}
	return string(b)
}

type row struct {
	cc, s    string
	val, fld bool
}

// zq quotes s as a Zig string literal.
func zq(s string) string {
	var sb strings.Builder
	sb.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			sb.WriteByte('\\')
			sb.WriteByte(c)
		case c == '\n':
			sb.WriteString("\\n")
		case c == '\t':
			sb.WriteString("\\t")
		case c < 0x20 || c >= 0x7f:
			fmt.Fprintf(&sb, "\\x%02x", c)
		default:
			sb.WriteByte(c)
		}
	}
	sb.WriteByte('"')
	return sb.String()
}

type holder struct {
	Country string
	Code    string `validate:"postcode_iso3166_alpha2_field=Country"`
}

func main() {
	pats := map[string]string{}
	var ccs []string
	buf, err := io.ReadAll(os.Stdin)
	if err != nil {
		panic(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(buf)), "\n") {
		f := strings.SplitN(line, "\t", 2)
		pats[f[0]] = f[1]
		ccs = append(ccs, f[0])
	}
	sort.Strings(ccs)
	v := validator.New(validator.WithRequiredStructEnabled())
	r := rand.New(rand.NewSource(20261212))
	var rows []row
	seen := map[string]bool{}
	add := func(cc, s string) {
		k := cc + "\x00" + s
		if seen[k] {
			return
		}
		seen[k] = true
		val := v.Var(s, "postcode_iso3166_alpha2="+cc) == nil
		fld := v.Struct(holder{Country: cc, Code: s}) == nil
		rows = append(rows, row{cc, s, val, fld})
	}
	for _, cc := range ccs {
		re, err := syntax.Parse(pats[cc], syntax.Perl)
		if err != nil {
			panic(err)
		}
		pos, per := 14, 28
		if cc == "GB" {
			pos, per = 120, 240
		}
		var good []string
		for i := 0; i < pos; i++ {
			var sb strings.Builder
			gen(r, re, &sb)
			good = append(good, sb.String())
			add(cc, sb.String())
		}
		for i := 0; i < per; i++ {
			add(cc, mutate(r, good[r.Intn(len(good))]))
		}
		for _, s := range []string{"", " ", "\n", "0", "00000", "A", "AAAA", "12345\n", "1234 5", "\xff", "é1234"} {
			add(cc, s)
		}
		other := ccs[r.Intn(len(ccs))]
		var sb strings.Builder
		o, err := syntax.Parse(pats[other], syntax.Perl)
		if err != nil {
			panic(err)
		}
		gen(r, o, &sb)
		add(cc, sb.String())
	}
	// Countries the table lacks, spelled many ways.
	for _, cc := range []string{"", "us", "Us", "ZZ", "XX", "USA", "U", "GB ", " GB", "gb", "KP", "PE", "HK", "AE"} {
		for _, s := range []string{"12345", "", "SW1A 1AA", "D02 X285"} {
			add(cc, s)
		}
	}
	fmt.Println("// SPDX-License-Identifier: MIT")
	fmt.Println("// GENERATED by tools/go_postcode (seeded) -- do not edit by hand.")
	fmt.Println("// go-playground/validator v10.30.6 verdicts: `value` is validate.Var(code,")
	fmt.Println("// \"postcode_iso3166_alpha2=<country>\"), `field` is validate.Struct on a struct whose")
	fmt.Println("// `Code` carries `postcode_iso3166_alpha2_field=Country`.")
	fmt.Println()
	fmt.Println("pub const Case = struct { country: []const u8, code: []const u8, value: bool, field: bool };")
	fmt.Println()
	fmt.Println("pub const cases = [_]Case{")
	for _, x := range rows {
		fmt.Printf("    .{ .country = %s, .code = %s, .value = %v, .field = %v },\n", zq(x.cc), zq(x.s), x.val, x.fld)
	}
	fmt.Println("};")
}
