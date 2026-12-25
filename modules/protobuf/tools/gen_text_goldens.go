// SPDX-License-Identifier: MIT

// Recipe for src/testdata/text_goldens.zig: what protobuf-go's prototext reads,
// over TestAllTypesProto3 of the official conformance suite. Uses the public
// API only (dynamicpb over a descriptor set), so no generated Go code is
// needed. How to run it: README.md in this directory.
package main

import (
	"fmt"
	"os"
	"strings"

	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

// quote writes s as a Zig string literal.
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c >= 0x20 && c < 0x7f:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "\\x%02x", c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// field makes one document per value: name: value
func field(name string, values ...string) (out []string) {
	for _, v := range values {
		out = append(out, name+": "+v)
	}
	return out
}

func reads() (out []string) {
	numbers := []string{"0", "-0", "1", "-1", "- 1", "-#c\n1", "007", "00", "08", "0x1F", "0X1f", "-0x80000000", "0x80000000", "017777777777", "020000000000",
		"2147483647", "2147483648", "-2147483648", "-2147483649", "4294967295", "4294967296", "9223372036854775807", "9223372036854775808",
		"-9223372036854775808", "-9223372036854775809", "18446744073709551615", "18446744073709551616", "1.0", "1.", ".5", "-.5", ".", "1e3", "1E+3", "1e-3", "1e", "1e+",
		"1f", "1.5F", "0f", "0x1f", "1.5e3f", "1a", "1 2", "1-2", "1.2.3", "+1", "inf", "-inf", "Inf", "INFINITY", "-Infinity", "nan", "NaN", "-nan", "infinit",
		"1e39", "3.4028235e+38", "1e400", "-1e400", "1e-400", "1e18446744073709551616", "\"1\"", "true", "{}", "[1]", ""}
	for _, f := range []string{"optional_int32", "optional_uint32", "optional_int64", "optional_uint64", "optional_sint32", "optional_fixed64",
		"optional_float", "optional_double"} {
		out = append(out, field(f, numbers...)...)
	}
	out = append(out, field("optional_bool", "true", "True", "t", "false", "False", "f", "TRUE", "1", "0", "0x1", "01", "00", "2", "-1", "-0", "1.0", "yes", "\"true\"")...)
	strs := []string{`""`, `''`, `"a"`, `'a'`, `"a" "b"`, `"a" 'b'  "c"`, "\"a\"#c\n\"b\"", `"a""b"`, `"\a\b\f\n\r\t\v\?\\\'\""`,
		`"\0"`, `"\12"`, `"\1234"`, `"\341\210\264"`, `"\300"`, `"\400"`, `"\8"`, `"\x4"`, `"\x41F"`, `"\X41"`, `"\x"`, `"\xc0"`, `"\xe1\x88\xb4"`,
		`"\u1234"`, `"\u12"`, `"\U00010437"`, `"\U0010FFFF"`, `"\U00110000"`, `"\ud800"`, `"\udc00"`, `"\U0000d800"`,
		"\"a\nb\"", "\"a\x00b\"", "\"a\tb\"", "\"\xff\"", "\"é😁\"", `"\"`, `"a`, `"a'`, `"\z"`, `"\/"`, "a", "1"}
	out = append(out, field("optional_string", strs...)...)
	out = append(out, field("optional_bytes", strs...)...)
	out = append(out, field("optional_aliased_enum", "ALIAS_FOO", "ALIAS_BAZ", "MOO", "moo", "bAz", "baz", "2", "0x2", "77", "-1", "2147483648", "2.0", "\"MOO\"", "true", "-MOO")...)
	out = append(out, field("optional_nested_enum", "FOO", "NEG", "-1", "42", "NOPE")...)
	out = append(out, field("optional_nested_message", "{}", "<>", "{ a: 1 }", "< a: 1 >", "{ a: 1 >", "< a: 1 }", "{ a: 1, }", "{ a: 1; }", "{ a: 1,, }", "{ , }", "1", "[{}]", "{ nope: 1 }", "{ a: 1 a: 1 }")...)
	out = append(out, field("repeated_int32", "1", "[]", "[1]", "[1,2]", "[1 2]", "[1;2]", "[1,]", "[,1]", "[1,,2]", "[[1]]", "[{}]", "{}")...)
	out = append(out, field("repeated_string", `["a","b"]`, `["a" "b"]`, `[]`)...)
	out = append(out, field("repeated_nested_message", "[]", "[{}]", "[{a:1},<a:2>]", "[{}{}]", "[{},]", "{}")...)
	out = append(out, field("repeated_nested_enum", "[FOO, BAR, 7]", "[NOPE]", "BAZ")...)
	const url = "type.googleapis.com/"
	const self = "protobuf_test_messages.proto3.TestAllTypesProto3"
	for _, v := range []string{"{}", "{ [" + url + self + "] {} }", "{ [" + url + self + "]: { optional_int32: 5 } }", "{ [" + url + self + "] < optional_int32: 5 > }",
		"{ [x/" + self + "] { optional_int32: 5 } }", "{ [" + self + "] {} }", "{ [/" + self + "] {} }", "{ [//x/" + self + "] {} }",
		"{ [ type . googleapis . com / proto buf_test_messages.proto3.TestAll\tTypesProto3 ] {} }", "{ [ty#c\npe.googleapis.com/" + self + "] {} }",
		"{ [a/%2F/~!$&()*+,;=/" + self + "] {} }", "{ [a/%ZZ/" + self + "] {} }", "{ [a?b/" + self + "] {} }", "{ [" + url + "nope.Nope] {} }",
		"{ [" + url + self + "] {} [" + url + self + "] {} }", "{ type_url: \"x/y\" value: \"\\010\\001\" }", "{ type_url: \"x/y\" [" + url + self + "] {} }",
		"{ [" + url + self + "] {} value: \"\" }", "{ value: \"a\" }", "{ [" + url + self + "] 1 }", "{ nope: 1 }"} {
		out = append(out, "optional_any: "+v, "optional_any "+v)
	}
	return append(out,
		"", " ", "\n", "# c", "# c\n", "\v\f", "\xef\xbb\xbf", "{}", "<>", "[]", "1", "a", ":", ",", ";",
		"optional_int32 1", "optional_int32 : 1", "optional_int32:1", "optional_int32: 1,", "optional_int32: 1;", "optional_int32: 1,,", ",optional_int32: 1",
		"optional_int32: 1 optional_int64: 2", "optional_int32: 1optional_int64: 2", "optional_int32:1optional_int64:2", "optional_int32: 1 optional_int32: 1",
		"OptionalInt32: 1", "optionalInt32: 1", "nope: 1", "nope { a: [1, {b: 2}] } optional_int32: 1", "nope 1", "nope: [1, 2]", "nope [ {} ]", "nope [1]", "1: 1", "01: 1", "99999: 'a'",
		"-1: 1", "[a.b]: 1", "[a.b] { c: 1 }", "reserved_field: 1", "reserved_field { a: 1 }", "reserved_field: [1, \"a\"]", "reserved_field 1",
		"oneof_uint32: 1 oneof_string: \"a\"", "oneof_uint32: 0", "oneof_nested_message {}", "oneof_string: \"a\" oneof_string: \"b\"",
		"map_int32_int32 { key: 1 value: 2 }", "map_int32_int32: { key: 1 value: 2 }", "map_int32_int32 [{ key: 1 value: 2 }, { key: 3 }]", "map_int32_int32 []",
		"map_int32_int32 { }", "map_int32_int32 { value: 2 }", "map_int32_int32 { key: 1 key: 1 }", "map_int32_int32 { key: 1 value: 2 } map_int32_int32 { key: 1 value: 3 }",
		"map_int32_int32 { nope: 1 }", "map_int32_int32: 1", "map_string_nested_message { key: \"a\" value { a: 1 } }", "map_string_nested_message { key: \"a\" }",
		"map_bool_bool { key: t value: f }", "optional_nested_message { corecursive { optional_int32: 2 } }",
		"recursive_message { recursive_message { optional_int32: 1 } }", "Data {}", "fieldname1: 1 field_name2: 2 _field_name3: 3",
		"optional_nested_message {", "}", "optional_int32:", "optional_int32", "optional_string: \"a\" }",
	)
}

func main() {
	raw, err := os.ReadFile(os.Args[1])
	check(err)
	var set descriptorpb.FileDescriptorSet
	check(proto.Unmarshal(raw, &set))
	files, err := protodesc.NewFiles(&set)
	check(err)
	desc, err := files.FindDescriptorByName("protobuf_test_messages.proto3.TestAllTypesProto3")
	check(err)
	md := desc.(protoreflect.MessageDescriptor)
	types := dynamicpb.NewTypes(files)

	wire := func(m proto.Message) string {
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
		check(err)
		return string(b)
	}
	parse := func(text string, discard bool) (proto.Message, error) {
		m := dynamicpb.NewMessage(md)
		return m, prototext.UnmarshalOptions{DiscardUnknown: discard, Resolver: types}.Unmarshal([]byte(text), m)
	}

	fmt.Printf(`// SPDX-License-Identifier: MIT

//! GENERATED by tools/gen_text_goldens.go -- do not edit. What protobuf-go
//! %s prototext reads, as TestAllTypesProto3 of the conformance suite.

`, os.Args[2])
	fmt.Println("/// `wire` is the message prototext read from `text`, null when it refused it;")
	fmt.Println("/// `ignored` the same with DiscardUnknown, given where it differs.")
	fmt.Println("pub const Read = struct { text: []const u8, wire: ?[]const u8 = null, ignored: ?[]const u8 = null };")
	fmt.Println("pub const reads = [_]Read{")
	for _, text := range reads() {
		fmt.Printf("    .{ .text = %s", quote(text))
		m, err := parse(text, false)
		if err == nil {
			fmt.Printf(", .wire = %s", quote(wire(m)))
		} else if m, err := parse(text, true); err == nil {
			fmt.Printf(", .ignored = %s", quote(wire(m)))
		}
		fmt.Println(" },")
	}
	fmt.Println("};")
}
