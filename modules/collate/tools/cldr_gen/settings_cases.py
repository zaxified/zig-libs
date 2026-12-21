#!/usr/bin/env python3
"""Writes src/settings_test.zig: pairs of strings under the CLDR settings `[reorder]`,
`[caseFirst]`, `[backwards 2]` and `[suppressContractions]`, and in locales whose rules the
generator once missed, each with the order ICU gives it.

Every expected order comes from ICU, never from this module: the script sends each pair to a
PostgreSQL server built with ICU (a nondeterministic ICU collation per locale tag; the tags carry
`-u-kk` because this module always normalizes) and writes the answer into the test.

    python3 -I settings_cases.py --psql 'psql -h HOST -U postgres -At' > ../../src/settings_test.zig

The server's `select icu_unicode_version()` and ICU version go into the file header.
"""

import argparse
import shlex
import subprocess
import sys

E80 = "e" * 80
# (ICU locale tag, first, second, what the pair shows); the module gets the same tag
CASES = [
    # [reorder Cyrl]: Cyrillic before Latin, the special groups still first, the other groups in root order
    ("ru-u-kk", "я", "a", "Cyrillic before Latin"),
    ("ru-u-kk", "1", "я", "digits stay before every script"),
    ("ru-u-kk", "!", "я", "punctuation stays first"),
    ("ru-u-kk", "$", "я", "currency stays first"),
    ("ru-u-kk", "α", "a", "Greek keeps its place after Latin"),
    ("ru-u-kk", "ა", "α", "unlisted groups keep the root order"),
    ("ru-u-kk", "一", "丁", "Han stays in code point order"),
    ("ru-u-kk", "一", "a", "Han after Latin"),
    ("ru-u-kk", "\U00017000", "a", "Tangut after Latin"),
    ("ru-u-kk", "\U00050000", "一", "unassigned code points stay last"),
    ("ru-u-kk-kn", "я2", "я10", "numbers inside reordered text"),
    ("uk-u-kk", "ґ", "a", "Ukrainian"),
    ("bg-u-kk", "ж", "z", "Bulgarian"),
    ("be-u-kk", "ў", "a", "Belarusian"),
    ("mk-u-kk", "ѓ", "д", "Macedonian ѓ is a letter after д"),
    ("kk-u-kk", "ә", "a", "Kazakh"),
    ("ky-u-kk", "ң", "a", "Kyrgyz"),
    ("mn-u-kk", "ᠠ", "a", "[reorder Cyrl Mong]: Mongolian before Latin"),
    ("mn-u-kk", "ж", "ᠠ", "Cyrillic before Mongolian"),
    ("sr-u-kk", "ђ", "a", "Serbian"),
    ("el-u-kk", "α", "a", "Greek before Latin"),
    ("el-u-kk", "ⲁ", "a", "Coptic is a group of its own: it does not move with Greek"),
    ("el-u-kk", "ж", "a", "Cyrillic stays after Latin"),
    ("am-u-kk", "ሀ", "a", "Ethiopic before Latin"),
    ("am-u-kk", "ܐ", "a", "Syriac does not move with Ethiopic"),
    ("he-u-kk", "א", "a", "Hebrew"),
    ("he-u-kk", "ࠀ", "a", "Samaritan does not move with Hebrew"),
    ("yi-u-kk", "א", "a", "Yiddish"),
    ("ar-u-kk", "ب", "a", "Arabic: refused (the tailoring has [before 2]); pair kept for the oracle"),
    ("fa-u-kk", "ب", "a", "Persian"),
    ("ur-u-kk", "ب", "a", "Urdu"),
    ("ps-u-kk", "ب", "a", "Pashto"),
    ("ug-u-kk", "ب", "a", "Uyghur"),
    ("ka-u-kk", "ა", "a", "Georgian"),
    ("hy-u-kk", "ա", "a", "Armenian"),
    ("chr-u-kk", "Ꭰ", "a", "Cherokee"),
    ("km-u-kk", "ក", "a", "Khmer"),
    ("lo-u-kk", "ກ", "a", "Lao"),
    ("bo-u-kk", "ཀ", "a", "Tibetan"),
    ("bo-u-kk", "།", "ཀ", "[before 1] the first Tibetan letter stays in the Tibetan group"),
    ("bo-u-kk", "།", "a", "… so before Latin"),
    ("bo-u-kk", "།", "ກ", "… and before Lao"),
    ("dz-u-kk", "ཀ", "a", "Dzongkha"),
    ("hi-u-kk", "क", "a", "Devanagari before Latin"),
    ("hi-u-kk", "ক", "a", "the other Indic scripts too"),
    ("hi-u-kk", "क", "ক", "in the listed order"),
    ("hi-u-kk", "一", "a", "Han stays after Latin"),
    ("mr-u-kk", "क", "a", "Marathi"),
    ("ne-u-kk", "क", "a", "Nepali"),
    ("kok-u-kk", "क", "a", "Konkani"),
    ("bn-u-kk", "ক", "क", "Bengali first"),
    ("as-u-kk", "ক", "क", "Assamese"),
    ("gu-u-kk", "ક", "क", "Gujarati first"),
    ("pa-u-kk", "ਕ", "क", "Punjabi first"),
    ("pa-u-kk", "ب", "a", "… Arabic listed last, still before Latin"),
    ("or-u-kk", "କ", "क", "Odia first"),
    ("ta-u-kk", "க", "क", "Tamil first"),
    ("te-u-kk", "క", "क", "Telugu first"),
    ("kn-u-kk", "ಕ", "क", "Kannada first"),
    ("si-u-kk", "ක", "क", "Sinhala first"),
    ("ml-u-kk", "a", "क", "[reorder Mlym Latn Deva Arab …]: Latin before Devanagari"),
    ("ml-u-kk", "ക", "a", "Malayalam first"),
    ("ml-u-kk", "அ", "ب", "Arabic before Tamil"),
    ("ml-u-kk", "ب", "क", "Devanagari before Arabic"),
    ("az-u-kk", "ж", "α", "[reorder Latn Cyrl]: Cyrillic before Greek"),
    ("az-u-kk", "a", "ж", "Latin before Cyrillic"),
    ("sr-Latn-u-kk", "ж", "α", "sr-Latn: [reorder Latn Cyrl]"),
    ("bs-Cyrl-u-kk", "ж", "a", "bs-Cyrl"),
    ("kk-Arab-u-kk", "ب", "a", "kk-Arab"),
    # locales whose CLDR rules follow an XML comment (sorted as root before 2026-12-21)
    ("fi-u-kk", "å", "z", "Finnish: å after z"),
    ("fi-u-kk", "ä", "å", "Finnish: ä after å"),
    ("fi-u-kk", "w", "v", "Finnish w and v"),
    ("fi-u-kk-ks-level1", "w", "v", "… at the primary level"),
    ("et-u-kk", "š", "z", "Estonian: š after s, before z"),
    ("et-u-kk", "õ", "w", "Estonian: õ after w"),
    ("et-u-kk", "ü", "y", "Estonian: ü before x and y"),
    ("fy-u-kk", "ij", "z", "Western Frisian ij"),
    ("fy-u-kk-ks-level1", "ij", "y", "… against y at the primary level"),
    ("ku-u-kk", "ç", "d", "Kurdish: ç after c"),
    ("ku-u-kk", "ب", "α", "Kurdish: [reorder Latn Arab] puts Arabic before Greek"),
    ("ky-u-kk", "ё", "ж", "Kyrgyz: ё a letter after е"),
    # [suppressContractions]: the root contraction и + U+0306 is not used
    ("sr-u-kk", "йа", "иб", "Serbian й is и with a breve, not a letter of its own"),
    ("sr-u-kk-ks-level1", "й", "и", "… equal at the primary level"),
    ("und-u-kk", "йа", "иб", "root: й is a letter of its own"),
    ("ru-u-kk", "йа", "иб", "Russian too"),
    # [caseFirst upper]
    ("da-u-kk", "A", "a", "Danish: uppercase first"),
    ("da-u-kk", "Aa", "AA", "mixed case after uppercase"),
    ("da-u-kk", "aa", "Aa", "lowercase after mixed case"),
    ("da-u-kk", "Aa", "å", "Danish aa is å"),
    ("da-u-kk", "AA", "Å", "AA and Å"),
    ("da-u-kk-ks-level2", "A", "a", "case is tertiary"),
    ("da-u-kk-kf-false", "A", "a", "kf-false turns it off"),
    ("da-u-kk-kf-lower", "A", "a", "kf-lower"),
    ("mt-u-kk", "Ċ", "ċ", "Maltese: uppercase first"),
    ("mt-u-kk", "Ċ", "c", "Maltese ċ is a letter of its own"),
    ("en-u-kk-kf-upper", "A", "a", "kf-upper"),
    ("en-u-kk-kf-upper", "ab", "Ab", "the first case difference decides"),
    ("en-u-kk-kf-upper", "aB", "Ab", "… from the start"),
    ("en-u-kk-kf-upper", "ª", "a", "ª is lowercase with a tertiary difference"),
    ("en-u-kk-kf-upper", "ǅ", "Ǆ", "ǅ is mixed: after Ǆ"),
    ("en-u-kk-kf-upper", "ǅ", "ǆ", "… and before ǆ"),
    ("en-u-kk-kf-lower", "ǅ", "ǆ", "kf-lower: ǅ after ǆ"),
    ("en-u-kk-kf-lower", "ª", "A", "kf-lower: ª before A"),
    ("en-u-kk", "ª", "A", "off: ª after A"),
    ("en-u-kk-kf-upper", "Ⓐ", "ⓐ", "circled letters"),
    ("en-u-kk-kf-upper", "ＡＢ", "ａｂ", "fullwidth letters"),
    ("en-u-kk-kf-upper", "ß", "SS", "ß against SS"),
    ("en-u-kk-kf-upper", "a\u0301", "A\u0301", "accents do not change the case"),
    ("en-u-kk-kf-upper-ka-shifted", "a-b", "A-b", "shifted"),
    ("cs-u-kk-kf-upper", "ch", "Ch", "a tailored contraction gets the case of its letters"),
    ("cs-u-kk-kf-upper", "Ch", "CH", "… mixed before upper"),
    ("cs-u-kk-kf-upper", "CH", "h", "… still after h"),
    ("km-u-kk", "a\u17B4", "a", "km: U+17B4 is ignorable at every level"),
    ("ur-u-kk", "a\u0610b", "aB", "ur: a mark reset to [last tertiary ignorable] is tertiary"),
    ("ur-u-kk", "a\u0610b", "aｂ", "… above every other tertiary weight"),
    ("ur-u-kk-kf-upper", "a\u0610b", "aB", "… with uppercase first too"),
    ("ur-u-kk-kf-upper", "a\u0610", "a", "… alone"),
    # [backwards 2]
    ("fr-CA-u-kk", "cote", "côte", "French Canadian: accents compared from the end"),
    ("fr-CA-u-kk", "côte", "coté", "côte before coté"),
    ("fr-CA-u-kk", "coté", "côté", "coté before côté"),
    ("fr-u-kk", "côte", "coté", "French: accents from the start"),
    ("fr-u-kk-kb", "côte", "coté", "kb turns it on"),
    ("fr-CA-u-kk-kb-false", "côte", "coté", "kb-false turns it off"),
    ("fr-CA-u-kk-ks-level2", "côte", "coté", "secondary strength"),
    ("fr-CA-u-kk", "é\ufffee", "e\ufffeé", "U+FFFE separates the backward segments"),
    ("fr-CA-u-kk", "e\ufffeé", "é\ufffee", "… the other way round"),
    ("fr-CA-u-kk", "e\ufffee", "e\u0301\ufffee", "… an accent in the first segment"),
    ("fr-CA-u-kk-ka-shifted", "-\u0301e", "e\u0301", "shifted: a variable's accent is ignored"),
    ("fr-CA-u-kk", "é" + E80, E80 + "é", "longer than one backward chunk"),
    ("fr-CA-u-kk", "é" + E80 + "x", E80 + "éx", "longer than one backward chunk, differing late"),
    ("fr-CA-u-kk-kf-upper", "Côte", "côte", "backwards and uppercase first together"),
    ("fr-CA-u-kk", "cœur", "coeur", "an expansion"),
    ("fr-CA-u-kk", "e\ufffee", "\u0301e\ufffee", "a segment that ends first is less"),
    ("pa-u-kk-kb", "\u0002\u0a3c", "\u0a3c\u0a70", "marks with only a secondary weight, from the end (U+0002: no shared prefix)"),
    # pairs the delta mutation of 2026-12-21 asked for
    ("ru-u-kk", "\u2ce3", "z", "the last Coptic primary moves with its range"),
    ("ru-u-kk-ka-shifted", "я", "a", "[reorder] with shifted"),
    ("ru-u-kk-kn", "2105344", "2301952", "the digits of a number are not reordered"),
    ("to-u-kk", "á", "à", "a tailored secondary against a root one"),
    ("pa-u-kk", "a\u0a70", "a\u1b03", "a tailored secondary just after a root one, before the next"),
    ("da-u-kk", "TH", "Þ", "a tailored uppercase element against root uppercase"),
    ("da-u-kk", "Th", "Þ", "… against mixed case"),
    ("da-u-kk", "Þ", "th", "… against lowercase"),
    ("en-u-kk-kf-upper", "a\u0001b", "ab", "a completely ignorable character under case first"),
    ("km-u-kk-kf-upper", "a\u17b4", "a", "… reset to [last tertiary ignorable]"),
    ("ur-u-kk-kf-upper", "a\u0610b", "ab", "a tertiary element after lowercase under uppercase first"),
    ("ur-u-kk-kb", "a\u0610", "a", "a tertiary element has no secondary weight backwards"),
    # the identical level: U+FFFE before every other code point, after the end of the string
    ("und-u-kk-ks-identic", "a\ufffe", "a\u0001\ufffe", "U+FFFE before U+0001"),
    ("und-u-kk-ks-identic", "a", "a\ufffe", "the end before U+FFFE"),
    ("km-u-kk-ks-identic", "a\ufffe", "a\u17b4\ufffe", "U+FFFE before an ignorable letter"),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--psql", required=True, help="the psql command, e.g. 'psql -h HOST -U postgres -At'")
    a = ap.parse_args()
    psql = shlex.split(a.psql)

    def q(sql):
        return subprocess.run(psql, input=sql, capture_output=True, text=True, check=True).stdout.strip()

    q(
        "create or replace function cmp(a text, b text, loc text) returns int language plpgsql as $$\n"
        "declare r int; begin\n"
        "  execute format('create collation if not exists %I (provider=icu, locale=%L, deterministic=false)', 'x_'||md5(loc), loc);\n"
        "  execute format('select case when $1 < $2 collate %I then -1 when $1 = $2 collate %I then 0 else 1 end', 'x_'||md5(loc), 'x_'||md5(loc)) into r using a, b;\n"
        "  return r; end $$;"
    )

    def lit(s):
        return "U&'" + "".join(c if c.isascii() and c.isalnum() else f"\\+{ord(c):06X}" for c in s) + "'"

    sql = "\n".join(f"select cmp({lit(x)}, {lit(y)}, '{loc}');" for loc, x, y, _ in CASES)
    got = [int(line) for line in q("set client_min_messages = warning;\n" + sql).splitlines() if line != "SET"]
    assert len(got) == len(CASES)
    version = q("select version();").split(",")[0]
    icu = q("select collversion from pg_collation where collname = 'und-x-icu';")

    def zs(s):
        return '"' + "".join(c if c.isascii() and c.isprintable() and c not in '"\\' else f"\\u{{{ord(c):X}}}" for c in s) + '"'

    o = sys.stdout
    o.write("// Generated by tools/cldr_gen/settings_cases.py; do not edit.\n")
    o.write(f"// Every expected order is ICU's ({version}, ICU collation version {icu}).\n\n")
    o.write('const std = @import("std");\nconst testing = std.testing;\nconst collate = @import("root.zig");\n\n')
    o.write("const Case = struct { locale: []const u8, a: []const u8, b: []const u8, icu: std.math.Order, what: []const u8 };\n\n")
    o.write("const cases = [_]Case{\n")
    for (loc, x, y, what), r in zip(CASES, got):
        order = {-1: ".lt", 0: ".eq", 1: ".gt"}[r]
        o.write(f"    .{{ .locale = {zs(loc)}, .a = {zs(x)}, .b = {zs(y)}, .icu = {order}, .what = {zs(what)} }},\n")
    o.write("};\n\n")
    o.write(
        """test "CLDR settings ([reorder], [caseFirst], [backwards 2], [suppressContractions]) order as ICU does" {
    const gpa = testing.allocator;
    var refused: usize = 0;
    for (cases) |c| {
        const coll = collate.Collator.init(c.locale, .{}) catch |err| {
            try testing.expectEqual(error.UnsupportedLocale, err);
            refused += 1;
            continue;
        };
        const got = coll.compare(c.a, c.b);
        if (got != c.icu) {
            std.debug.print("{s}: {s} vs {s}: ICU {t}, collate {t} ({s})\\n", .{ c.locale, c.a, c.b, c.icu, got, c.what });
            return error.TestUnexpectedResult;
        }
        try testing.expectEqual(c.icu.invert(), coll.compare(c.b, c.a));
        const ka = try coll.sortKeyAlloc(gpa, c.a);
        defer gpa.free(ka);
        const kb = try coll.sortKeyAlloc(gpa, c.b);
        defer gpa.free(kb);
        try testing.expectEqual(c.icu, std.mem.order(u8, ka, kb));
    }
    // ar is the one refused locale in the table ([before 2])
    try testing.expectEqual(@as(usize, 1), refused);
}
"""
    )


if __name__ == "__main__":
    main()
