// Differential oracle for encoding.pages: dumps the decode table of every charmap
// that the opt-in pages mirror (golang.org/x/text, BSD-3-Clause), one line per byte:
// name TAB byte TAB code point (-1 = none). Driven by tools/gen_extra_oracle.py.
package main

import (
	"fmt"

	"golang.org/x/text/encoding/charmap"
)

func main() {
	for _, c := range []struct {
		n string
		m *charmap.Charmap
	}{{"cp855", charmap.CodePage855}, {"cp858", charmap.CodePage858}, {"cp860", charmap.CodePage860}, {"cp862", charmap.CodePage862}, {"cp863", charmap.CodePage863}, {"cp865", charmap.CodePage865}, {"ibm037", charmap.CodePage037}, {"ibm1047", charmap.CodePage1047}, {"ibm1140", charmap.CodePage1140}} {
		d := c.m.NewDecoder()
		for b := 0; b < 256; b++ {
			out, err := d.String(string([]byte{byte(b)}))
			r := []rune(out)
			cp := -1
			if err == nil && len(r) == 1 && r[0] != 0xFFFD {
				cp = int(r[0])
			}
			fmt.Printf("%s\t%d\t%d\n", c.n, b, cp)
		}
	}
}
