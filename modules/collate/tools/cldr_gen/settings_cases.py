#!/usr/bin/env python3
"""Writes src/settings_test.zig: pairs of strings under the CLDR settings `[reorder]`,
`[caseFirst]`, `[backwards 2]`, `[suppressContractions]`, `[before 2]` and `[last secondary
ignorable]` (Arabic), `[alternate shifted]` (Thai), in a gap of more tailored primaries than one
byte holds (Burmese), under the keywords `kc`, `kv` and `kr`, and in locales whose rules the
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
    ("ar-u-kk", "ب", "a", "Arabic"),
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
    ("ur-u-kk", "a\u0610b", "a\u1d2e", "… above the highest root tertiary weight (modifier capital B)"),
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
    # [before 2] (ar): an item right before the common secondary weight of a letter
    ("ar-u-kk", "\u0629", "\u062a", "Arabic: teh marbuta secondary before teh"),
    ("ar-u-kk-ks-level1", "\u0629", "\u062a", "… the same primary"),
    ("ar-u-kk", "\u0629\u0628", "\u062a\u0627", "… so a later letter decides"),
    ("ar-u-kk", "\u0629", "\u062a\u064e", "… before teh with a vowel mark"),
    ("ar-u-kk", "\u062b", "\u0629", "… and after the letter before teh"),
    ("ar-u-kk", "\u06cc", "\u0649", "a second [before 2]: Farsi yeh before alef maksura"),
    ("ar-u-kk", "\u0649", "\u064a", "… both before yeh"),
    ("ar-u-kk", "\u06cc", "\u064a", "… Farsi yeh before yeh"),
    ("ar-u-kk-ks-level2", "\u0649", "\u064a", "… at the secondary level"),
    ("ar-u-kk-kb", "\u0629\u062a", "\u062a\u0629", "backwards: the last secondary weight first"),
    ("ar-u-kk-kf-upper", "\u0629", "\u062a", "uppercase first"),
    ("ar-u-kk-ka-shifted-ks-level4", "\u0629-", "\u062a", "shifted"),
    # ar: hamza forms as secondary differences, alef among them, alef with madda as an expansion
    ("ar-u-kk", "\u0621", "\u0623", "hamza before alef with hamza above"),
    ("ar-u-kk-ks-level1", "\u0621", "\u0627", "alef has hamza's primary"),
    ("ar-u-kk", "\u0626", "\u0627", "yeh with hamza before alef"),
    ("ar-u-kk", "\u0627", "\u0628", "alef before beh"),
    ("ar-u-kk", "\u0621\u0627", "\u0622", "alef with madda after hamza + alef"),
    ("ar-u-kk", "\u0622", "\u0621\u0628", "… which is an expansion"),
    # [last secondary ignorable] (ar): vowel marks as tertiary elements
    ("ar-u-kk", "\u0628\u064b", "\u0628\u064c", "fathatan before dammatan"),
    ("ar-u-kk-ks-level2", "\u0628\u064b", "\u0628", "a vowel mark has no secondary weight"),
    ("ar-u-kk", "a\u064bb", "aB", "above every other tertiary weight"),
    ("ar-u-kk", "a\u064bb", "a\uff42", "… above a fullwidth letter too"),
    ("ar-u-kk", "a\u064bb", "a\u1d2e", "… above the highest root tertiary weight (modifier capital B)"),
    ("ar-u-kk", "a\u0670", "a\u064b", "the last mark of the list after the first"),
    ("ar-u-kk-kf-upper", "a\u064bb", "aB", "… with uppercase first"),
    ("ar-u-kk", "\ufdf2", "\u0627\u0644\u0644\u0647", "presentation forms: a ligature a tertiary difference"),
    ("ar-u-kk", "\ufe91", "\u0628", "… an initial form identical"),
    ("ar-u-kk-ks-identic", "\ufe91", "\u0628", "… up to the identical level"),
    # my: some 265 tailored primaries after one root letter (U+1034), more than one byte holds
    ("my-u-kk", "\u1034", "\u1036", "Burmese: the root letter before the first item of the gap"),
    ("my-u-kk", "\u1036", "\u102d\u102f", "the first two items"),
    ("my-u-kk", "\u1031\u102c\u1011\u1039", "\u102d\u102f\u1011\u1039", "items 126 and 127"),
    ("my-u-kk", "\u102d\u102f\u1011\u1039", "\u1012\u1039", "items 127 and 128"),
    ("my-u-kk", "\u1012\u1039", "\u102c\u1012\u1039", "items 128 and 129"),
    ("my-u-kk", "\u1031\u1011\u1039", "\u1012\u1039", "items 125 and 128"),
    ("my-u-kk", "\u103b\u103d\u103e", "\u103c\u103d\u103e", "the last two items"),
    ("my-u-kk", "\u103c\u103d\u103e", "\u1062", "the last item before the next root letter"),
    ("my-u-kk", "\u1034\u4e00", "\u1036", "the root letter and Han against the first item"),
    ("my-u-kk-kb", "\u1000\u103a\u1036\u1000\u1039", "\u1000\u1039\u1036\u1000\u103a", "backwards across the first item of the gap"),
    ("my-u-kk", "\u1000\u1037\u1038", "\u1000\u1038\u1037", "a key that starts with a mark and ends in the next segment"),
    ("my-u-kk", "\u1000\u1037\u103a\u1038", "\u1000\u1037\u1038", "… with a mark between"),
    ("my-u-kk", "\u1000\u1037\u108c", "\u1000\u1038", "… and without its second code point"),
    ("my-u-kk", "\u102d\u102fa", "\u102d\u102f\u1000\u1039", "a shorter item and a letter against a longer item"),
    ("my-u-kk", "\u1036\u1036", "\u102d\u102f", "two items against one"),
    ("my-u-kk", "\u1000\u1039", "\u1000\u103a", "a secondary difference inside the gap"),
    ("my-u-kk-ks-level1", "\u1000\u1039", "\u1000\u103a", "… equal at the primary level"),
    ("my-u-kk", "\u102c\u1000\u103a", "\u102b\u1000\u1039", "a chain of secondary differences"),
    ("my-u-kk", "\u1021\u102d\u1000\u1039", "\u1023\u1000\u1039", "a tertiary difference after an item"),
    ("my-u-kk", "\u1000", "a", "[reorder Mymr]: Burmese before Latin"),
    ("my-u-kk-kf-upper", "\u1000\u1039A", "\u1000\u1039a", "uppercase first after an item"),
    ("my-u-kk-kb", "\u1000\u1039\u1000\u103a", "\u1000\u103a\u1000\u1039", "backwards after items"),
    ("my-u-kk-ka-shifted-ks-level4", "\u1000\u1039-", "\u1000\u1039", "shifted after an item"),
    ("my-u-kk-ka-shifted", "-\u1036", "\u1036", "shifted before an item"),
    ("my-u-kk-kn", "\u1000\u10392", "\u1000\u103910", "a number after an item"),
    ("my-u-kk-ks-identic", "\u1000\u1039", "\u1000\u103a", "the identical level"),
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
    # th: [alternate shifted] as the locale's default (2026-12-22)
    ("th-u-kk", "a-b", "ab", "Thai: punctuation ignorable by default"),
    ("th-u-kk-ka-noignore", "a-b", "ab", "… unless ka-noignore"),
    ("th-u-kk-ks-level4", "a-b", "ab", "… and counted at the quaternary level"),
    ("th-u-kk-kv-space", "a-b", "ab", "… or only spaces are variable"),
    ("th-u-kk", "\u0e2f", "\u0e5a", "[before 1] a punctuation mark: PAIYANNOI is variable"),
    ("th-u-kk", "\u0e2f", "\u0e01", "… before the letters"),
    ("th-u-kk", "\u0e01\u0e33", "\u0e01\u0e32\u0e4d", "SARA AM a tertiary variant of SARA AA + NIKHAHIT"),
    ("th-u-kk", "\u0e01\u0e4d", "\u0e01\u0e30", "NIKHAHIT before SARA A"),
    ("th-u-kk", "\u0e3a", "\u0e44", "PHINTHU after SARA AI MAIMALAI"),
    ("th-u-kk", "\u0e01", "a", "[reorder Thai]"),
    # -u-kc: the case level (2026-12-22)
    ("und-u-kk-kc-ks-level1", "a", "A", "case level at primary strength: case counts"),
    ("und-u-kk-kc-ks-level1", "a", "\u00e1", "… accents do not"),
    ("und-u-kk-kc-ks-level1", "\u00e1", "A", "… so the case decides"),
    ("und-u-kk-kc-ks-level1", "aB", "Ab", "… the first case difference, lowercase included"),
    ("und-u-kk-kc-ks-level2", "\u00e1", "A", "at secondary strength the accent comes first"),
    ("und-u-kk-kc-ks-level2", "a", "A", "… then the case"),
    ("und-u-kk-kc-kf-upper-ks-level1", "a", "A", "uppercase first on the case level"),
    ("und-u-kk-kc", "aB", "\uff41b", "the case level before the tertiary one"),
    ("und-u-kk", "aB", "\uff41b", "… which alone orders the other way"),
    ("und-u-kk-kc-kf-upper", "aB", "\uff41b", "… and uppercase first"),
    ("und-u-kk-kc", "\u01c5", "\u01c4", "mixed case before uppercase"),
    ("und-u-kk-kc-ks-level1", "\u01c5", "\u01c6", "mixed case after lowercase"),
    ("und-u-kk-kc-kf-lower", "\u01c5", "\u01c6", "kf-lower is the default order"),
    ("und-u-kk-kc-ka-shifted-ks-level1", "a-B", "ab", "shifted: a variable has no case, the B has"),
    ("und-u-kk-kc-ka-shifted", "a-B", "Ab", "… the first case difference decides"),
    ("und-u-kk-kc-ks-level1", "\u4e00A", "\u4e00a", "an implicit weight: one case for both its elements"),
    ("und-u-kk-kc-kn-ks-level1", "a12B", "a12b", "a number has one lowercase element"),
    ("und-u-kk-kc", "a\u0001B", "aB", "a completely ignorable character has no case"),
    ("da-u-kk-kc-ks-level1", "a", "A", "Danish [caseFirst upper] on the case level"),
    ("da-u-kk-kc", "\u00e5", "AA", "… with a tailored contraction"),
    ("my-u-kk-kc-ks-level1", "\u1031\u1011\u1039A", "\u1031\u1011\u1039a", "a long gap: its second element has no case"),
    # -u-kv: the last variable group (2026-12-22)
    ("und-u-kk-ka-shifted-kv-space", "a-b", "ab", "kv-space: punctuation counts"),
    ("und-u-kk-ka-shifted-kv-space", "a b", "ab", "… spaces do not"),
    # U+034F: a strcoll fast path does not make U+00A0 variable under kv-space; its sort keys do
    ("und-u-kk-ka-shifted-kv-space", "\u034fa\u00a0b", "ab", "… nor no-break spaces"),
    ("und-u-kk-ka-shifted-kv-symbol", "a+b", "ab", "kv-symbol: symbols are ignorable"),
    ("und-u-kk-ka-shifted-kv-symbol", "a$b", "ab", "… currency signs are not"),
    ("und-u-kk-ka-shifted-kv-currency", "a$b", "ab", "kv-currency: currency signs are ignorable"),
    ("und-u-kk-ka-shifted-kv-currency", "a\u20c0b", "ab", "… up to the last one"),
    ("und-u-kk-ka-shifted-kv-currency", "a1b", "ab", "… digits are not"),
    ("und-u-kk-ka-shifted-kv-currency-kn", "a$12", "a12", "… nor numbers"),
    ("und-u-kk-ka-shifted-kv-currency-kn-ks-level4", "a$12", "a12", "… at the quaternary level the sign counts"),
    ("und-u-kk-ka-shifted-kv-symbol-kn", "a2105344", "a$2301952", "the digits of a number are never variable"),
    ("und-u-kk-ka-shifted-kv-symbol-kn", "a20000000000000", "a20000000000001", "\u2026 nor are digits of a small value"),
    ("und-u-kk-ka-shifted-kv-currency-ks-level4", "a$b", "a+b", "quaternary weights keep the root order"),
    ("und-u-kk-ka-noignore-kv-currency", "a$b", "ab", "kv has no effect without shifted"),
    # -u-kr: a script order of the caller's own (2026-12-22)
    ("en-u-kk-kr-grek", "\u03b1", "a", "Greek first"),
    ("en-u-kk-kr-latn-digit", "\u0661", "a", "a special group named: digits after Latin"),
    # ICU's strcoll compares ASCII digits it reorders on its fast Latin path, which leaves them in
    # their root place ("1" < "a" here, while ORDER BY, from ICU's sort keys, puts 1 after a); a
    # completely ignorable U+034F at the start keeps it on the full path
    ("en-u-kk-kr-latn-digit", "\u034f1", "a", "… ASCII digits too"),
    ("en-u-kk-kr-latn-digit-kn", "12", "a", "… numbers too"),
    ("en-u-kk-kr-latn-digit-kn", "a2", "a10", "… in order of their value"),
    ("en-u-kk-kr-zzzz-latn", "a", "\u03b1", "Zzzz: Latin after the others"),
    ("en-u-kk-kr-zzzz-latn", "a", "\u4e00", "… after Han too"),
    ("en-u-kk-kr-grek-zzzz-cyrl", "\u0436", "\u4e00", "named after Zzzz: last"),
    ("en-u-kk-kr-zzzz-latn", "a", "\U0010fffd", "\u2026 after the last code point too"),
    ("en-u-kk-kr-zzzz-latn", "a", "\U00050000", "… after unassigned code points too"),
    ("en-u-kk-kr-hani-zzzz-cyrl", "\U00050000", "\u0436", "… which follow the others"),
    ("en-u-kk-kr-hani", "\U00050000", "\u4e00", "unassigned code points stay after the groups not named"),
    ("en-u-kk-kr-grek-zzzz-cyrl", "\u03b1", "a", "named before it: first"),
    ("en-u-kk-kr-zzzz-latn-grek", "\u03b1", "a", "two named after Zzzz, in the order given"),
    ("en-u-kk-kr-latn-zzzz", "1", "a", "the special groups not named stay first"),
    ("ru-u-kk-kr-latn", "\u044f", "a", "kr replaces the locale's [reorder]"),
    ("ru-u-kk-kr-zzzz", "\u044f", "a", "… Zzzz alone is the root order"),
    ("en-u-kk-kr-hani", "\u4e00", "a", "Han first"),
    ("en-u-kk-kr-hant", "\u4e00", "a", "\u2026 Hant names it too"),
    ("en-u-kk-kr-latn-digit", "\u20c0", "a", "the last currency sign stays with the currency signs"),
    ("en-u-kk-kr-latn-digit-kn", "\u034f" + "1" * 254, "a", "the longest number moves with the digits"),
    ("en-u-kk-kr-punct-space", "-", " ", "punctuation before spaces"),
    ("en-u-kk-kr-digit", "1", "-", "digits after the special groups not named"),
    ("en-u-kk-kr-digit-kn", "12", "-", "… numbers too"),
    ("en-u-kk-kr-currency-digit", "$", "-", "currency named, punctuation not"),
    ("en-u-kk-kr-kana", "\u3042", "a", "Kana moves Hiragana: one group"),
    ("en-u-kk-kr-hrkt", "\u3042", "a", "… and so does Hrkt"),
    ("bo-u-kk-kr-latn", "\u0f0d", "\u0f40", "a [before 1] item stays with its group"),
    ("cs-u-kk-kr-grek", "ch", "h", "tailored letters keep their place"),
    ("cs-u-kk-kr-grek", "\u03b1", "ch", "… after a moved group"),
    # the identical level: U+FFFE before every other code point, after the end of the string
    ("und-u-kk-ks-identic", "a\ufffe", "a\u0001\ufffe", "U+FFFE before U+0001"),
    ("und-u-kk-ks-identic", "a", "a\ufffe", "the end before U+FFFE"),
    ("km-u-kk-ks-identic", "a\ufffe", "a\u17b4\ufffe", "U+FFFE before an ignorable letter"),
    # collation variants (-u-co-): the built ones, a parent's, none in the chain
    ("de-u-kk-co-phonebk", "\u00e4", "ad", "phonebook German: \u00e4 is ae"),
    ("de-u-kk-co-phonebk-ks-level1", "\u00c4", "ae", "\u2026 equal at the primary level"),
    ("de-u-kk-co-phonebk-kf-upper", "\u00c4", "\u00e4", "\u2026 with an option"),
    ("de-CH-u-kk-co-phonebk", "\u00e4", "ad", "a locale without its own variant: its parent's"),
    ("de-AT-u-kk-co-phonebk", "\u00e4", "az", "Austrian phonebook: \u00e4 a letter after a"),
    ("fr-u-kk-co-phonebk", "\u00e4", "ad", "no locale of the chain has it: the standard order"),
    ("es-u-kk-co-phonebk", "\u00f1", "nz", "\u2026 a tailored one"),
    ("es-u-kk-co-trad", "chico", "cuna", "traditional Spanish: ch after c"),
    ("es-u-kk-co-trad", "llama", "luz", "\u2026 ll after l"),
    ("es-u-kk-co-trad", "\u00f1", "nz", "\u2026 \u00f1 as in the standard order"),
    ("fi-u-kk-co-trad-ks-level1", "wa", "vb", "traditional Finnish: w is v"),
    ("sv-u-kk-co-trad-ks-level1", "wa", "vb", "traditional Swedish too"),
    ("vi-u-kk-co-trad", "cha", "cz", "traditional Vietnamese: ch after c"),
    ("vi-u-kk-co-trad", "a\u0309", "a\u0303", "\u2026 its tone order"),
    ("ar-u-kk-co-compat", "\u0629", "\u062a", "compat Arabic: teh marbuta after teh"),
    ("ar-u-kk-co-compat", "\u0627", "a", "\u2026 Arabic before Latin"),
    ("si-u-kk-co-dict", "\u0da5", "\u0da2\u0dca\u0da4", "dictionary Sinhala: \u0da5 a secondary of \u0da2\u0dca\u0da4"),
    ("si-u-kk-co-dict", "\u0d85", "a", "\u2026 Sinhala before Latin"),
    ("ln-u-kk-co-phonetic", "gb", "gz", "phonetic Lingala: gb a letter after g"),
    ("ln-u-kk-co-phonetic", "\u025b", "f", "\u2026 \u025b after e"),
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
    o.write("// SPDX-License-Identifier: MIT\n")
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
        """test "CLDR settings ([reorder], [caseFirst], [backwards 2], [suppressContractions], [before 2], [alternate shifted]), long gaps and the kc, kv and kr keywords order as ICU does" {
    const gpa = testing.allocator;
    for (cases) |c| {
        const coll = try collate.Collator.init(c.locale, .{});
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
}
"""
    )


if __name__ == "__main__":
    main()
