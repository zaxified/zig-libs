// SPDX-License-Identifier: MIT

// Recipe for src/testdata/json_goldens.zig: what protobuf-go's protojson reads
// and writes, over TestAllTypesProto3 of the official conformance suite. Uses
// the public API only (dynamicpb over a descriptor set), so no generated Go
// code is needed. How to run it: README.md in this directory.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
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

// field makes one document per value: {"name":value}.
func field(name string, values ...string) (out []string) {
	for _, v := range values {
		out = append(out, `{"`+name+`":`+v+`}`)
	}
	return out
}

// quoted wraps each value in quotes.
func quoted(values ...string) (out []string) {
	for _, v := range values {
		out = append(out, `"`+v+`"`)
	}
	return out
}

func reads() (out []string) {
	numbers := []string{"0", "-0", "1", "-1", "1.0", "1.5", "1e2", "1E+2", "1.25e2", "1.25e1", "100e-2", "1e-1", "0.0e9", "0e-9",
		"2147483647", "2147483648", "-2147483648", "-2147483649", "4294967295", "4294967296",
		"9007199254740993", "9223372036854775807", "9223372036854775808", "-9223372036854775808", "-9223372036854775809",
		"18446744073709551615", "18446744073709551616", "1e19", "1e20", "1e400", "-1e400", "1e-400", "3.4028235e38", "3.5e38",
		"1.7976931348623157e308", "1.8e308", "01", "+1", "1.", ".1", "1e", "-", "0x1", "true", "null", "[]", "{}", "NaN",
		`"1"`, `"-0"`, `"1.0"`, `"1e2"`, `"1.5"`, `" 1"`, `"1 "`, `"+1"`, `"01"`, `"1."`, `".1"`, `""`, `"null"`, `"0x1"`, `"1_0"`,
		`"NaN"`, `"nan"`, `"Infinity"`, `"-Infinity"`, `"+Infinity"`, `"inf"`, `"1e400"`, `"\u0031"`}
	for _, f := range []string{"optionalInt32", "optionalUint32", "optionalInt64", "optionalUint64", "optionalFixed64", "optionalSint32", "optionalFloat", "optionalDouble",
		"optionalInt32Wrapper", "optionalUint64Wrapper", "optionalDoubleWrapper"} {
		out = append(out, field(f, numbers...)...)
	}
	out = append(out, field("optionalBool", "true", "false", "null", `"true"`, "1", "0", `""`)...)
	out = append(out, field("optionalString", `""`, `"a"`, "1", "null", "true", `"\u0000"`, `"\ud83d\ude01"`, `"\ud83d"`, `"\ude01\ud83d"`, `"\ud83dx"`, "\"\xff\"", "\"\xed\xa0\x80\"", "\"\x01\"", `"\x"`, `"\/"`)...)
	bin := quoted("", "AA==", "AA", "AA=", "AAA=", "AAA", "AAAA", "A", "A===", "=", "AAAA=", "-_8=", "-_8", "-_", "-_9", "+/8=", "+/8", "+/9=", "-/8=", "+_8", "AA==AA==", "AA AA", "AA\\nAA", "AAAA\\n", "é")
	out = append(out, field("optionalBytes", append(bin, "1", "null", "[]")...)...)
	out = append(out, field("optionalAliasedEnum", `"ALIAS_BAZ"`, `"MOO"`, `"moo"`, `"bAz"`, `"baz"`, `"moO"`, `""`, `"2"`, "2", "2.0", "0.5", "77", "-1", "2147483648", "null", "true")...)
	out = append(out, field("optionalTimestamp", append(quoted(
		"1970-01-01T00:00:00Z", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59.999999999Z", "0000-12-31T23:59:59Z", "10000-01-01T00:00:00Z",
		"0001-01-01T00:00:00+00:01", "9999-12-31T23:59:59-00:01", "1970-01-01T00:00:00+01:30", "1970-01-01T00:00:00-08:00", "1970-01-01T00:00:00+0100",
		"1970-01-01T00:00:00+24:00", "1970-01-01T00:00:00+23:59", "1970-01-01T00:00:00+00:60",
		"1970-01-01T00:00:00.1Z", "1970-01-01T00:00:00.123456789Z", "1970-01-01T00:00:00.1234567890Z", "1970-01-01T00:00:00.Z", "1970-01-01T00:00:00,1Z",
		"1970-01-01t00:00:00Z", "1970-01-01T00:00:00z", "1970-01-01 00:00:00Z", "1970-01-01T00:00:00", "1970-01-01", "",
		"1970-1-1T00:00:00Z", "1970-02-29T00:00:00Z", "2000-02-29T00:00:00Z", "1900-02-29T00:00:00Z", "1970-13-01T00:00:00Z", "1970-04-31T00:00:00Z",
		"1970-01-01T24:00:00Z", "1970-01-01T23:60:00Z", "1970-01-01T23:59:60Z", "2016-12-31T23:59:60Z", "1970-01-01T0:00:00Z", " 1970-01-01T00:00:00Z"), "0", "null", "{}")...)...)
	out = append(out, field("optionalDuration", append(quoted("0s", "-0s", "1s", "+1s", "1.5s", "-1.5s", "1.s", ".5s", "-.5s", ".s", "s", "", "1", "01s", "00s", "0.5s", "1.123456789s", "1.1234567890s", "1.000s",
		"315576000000s", "315576000001s", "-315576000000.999999999s", "99999999999999999999s", "1e3s", "1 s", " 1s", "1S", "1ms", "--1s", "1.-5s"), "1", "null", "{}")...)...)
	out = append(out, field("optionalFieldMask", append(quoted("", "a", "a,b", "fooBar", "foo_bar", "FooBar", "a.b", "a.fooBar.c", "a,", ",", ",a", "a,,b", " a", "a ", "a, b", "a b", "1a", "a1", ".a", "a.", "a..b", "a-b", "é", "_a", "a_"), "[]", "null", "{}")...)...)
	out = append(out, field("optionalStruct", "{}", `{"a":null}`, `{"a":[1,{"b":"c"},true]}`, "[]", "null", "1", `{"a":1e999}`, `{"a":1,"a":2}`)...)
	out = append(out, field("optionalValue", "null", "1", "-0", `"NaN"`, "true", "[]", "{}", "[null]", "1e999", `"1"`)...)
	out = append(out, field("repeatedListValue", "[]", "[[]]", "[[null,[1]]]", "[null]", "[{}]")...)
	out = append(out, field("repeatedValue", "[null,1,null]", "null", "[[],{}]")...)
	out = append(out, field("optionalNullValue", "null", `"NULL_VALUE"`, "0", "1", `"null"`, "false")...)
	out = append(out, field("optionalEmpty", "{}", "null", "[]", `{"a":1}`)...)
	out = append(out, field("optionalBoolWrapper", "true", "false", "null", `"true"`, "{}", `{"value":true}`)...)
	out = append(out, field("optionalStringWrapper", `""`, `"a"`, "1", "null")...)
	out = append(out, field("optionalBytesWrapper", `""`, `"-_8"`, "1", "null")...)
	out = append(out, field("oneofNullValue", "null", `"NULL_VALUE"`)...)
	out = append(out, field("repeatedInt32", "[]", "[1,2.0]", "[1,null]", "1", "{}", "null", "[[1]]", `["1"]`)...)
	out = append(out, field("repeatedNestedEnum", `["FOO","NEG",7]`, "[null]")...)
	out = append(out, field("repeatedForeignMessage", "[{}]", `[{"c":1},{}]`, "[null]")...)
	out = append(out, field("repeatedTimestamp", "[null]", `["1970-01-01T00:00:01Z"]`)...)
	out = append(out, field("mapInt32Int32", "{}", `{"1":2}`, `{"-1":2}`, `{"1":null}`, `{"a":1}`, `{"":1}`, `{"01":1}`, `{"+1":1}`, `{"-0":1}`, `{"1.0":1}`, `{"2147483648":1}`, `{" 1":1}`, `{"1":1,"1":2}`, "[]", "null")...)
	out = append(out, field("mapBoolBool", `{"true":true}`, `{"false":false}`, `{"True":true}`, `{"1":true}`, `{"true":true,"true":true}`)...)
	out = append(out, field("mapStringNestedEnum", `{"a":"BAR"}`, `{"a":null}`, `{"a":"NOPE"}`)...)
	out = append(out, field("mapStringForeignMessage", `{"":{}}`, `{"a":{"c":1}}`, `{"a":null}`)...)
	const url = "type.googleapis.com/"
	const self = url + "protobuf_test_messages.proto3.TestAllTypesProto3"
	out = append(out, field("optionalAny", "{}", "null", "[]",
		`{"@type":"`+self+`"}`, `{"@type":"`+self+`","optionalInt32":5}`, `{"optionalInt32":5,"@type":"`+self+`"}`, `{"optionalInt32":5}`,
		`{"@type":""}`, `{"@type":1}`, `{"@type":null}`, `{"@type":"`+url+`nope.Nope"}`, `{"@type":"/protobuf_test_messages.proto3.TestAllTypesProto3"}`,
		`{"@type":"protobuf_test_messages.proto3.TestAllTypesProto3"}`,
		`{"@type":"`+self+`","@type":"`+self+`"}`, `{"@type":"`+self+`","nope":5}`,
		`{"@type":"`+url+`google.protobuf.Duration","value":"1s"}`, `{"value":"1s","@type":"`+url+`google.protobuf.Duration"}`,
		`{"@type":"`+url+`google.protobuf.Duration"}`, `{"@type":"`+url+`google.protobuf.Duration","value":"1s","value":"1s"}`,
		`{"@type":"`+url+`google.protobuf.Duration","value":"1s","nope":1}`, `{"@type":"`+url+`google.protobuf.Duration","value":null}`,
		`{"@type":"`+url+`google.protobuf.Int32Value","value":5}`, `{"@type":"`+url+`google.protobuf.Value","value":null}`, `{"@type":"`+url+`google.protobuf.Value"}`,
		`{"@type":"`+url+`google.protobuf.Struct","value":{"a":1}}`,
		`{"@type":"`+url+`google.protobuf.Empty"}`, `{"@type":"`+url+`google.protobuf.Empty","value":{}}`,
		`{"@type":"`+url+`google.protobuf.Any","value":{}}`, `{"@type":"`+url+`google.protobuf.Any","value":{"@type":"`+self+`","optionalInt32":5}}`,
	)...)
	return append(out,
		"", " ", "{}", " {} ", "{} {}", "{},", "[]", "null", "1", `""`, "{", "{]", `{"a"}`, `{,}`, "\ufeff{}", "{/**/}", "{optionalInt32:1}", `{'optionalInt32':1}`,
		`{"optionalInt32":1,}`, `{"optionalInt32":1 "optionalInt64":1}`,
		`{"optional_int32":1}`, `{"OptionalInt32":1}`, `{"optionalInt32":1,"optionalInt32":1}`, `{"optionalInt32":1,"optional_int32":1}`, `{"optionalInt32":null,"optionalInt32":1}`,
		`{"nope":1}`, `{"nope":{"a":[1,{"b":null}]},"optionalInt32":1}`, `{"nope":[}`, `{"nope":1,"nope":2}`,
		`{"oneofUint32":1,"oneofString":"a"}`, `{"oneofUint32":1,"oneofString":null}`, `{"oneofUint32":null,"oneofString":"a"}`, `{"oneofUint32":0,"oneofNullValue":null}`,
		`{"optionalNestedEnum":"NOPE"}`, `{"optionalNestedEnum":"NOPE","optionalInt32":1}`, `{"repeatedNestedEnum":["FOO","NOPE","BAR"]}`, `{"oneofEnum":"NOPE"}`,
		`{"fieldname1":1,"fieldName2":2,"FieldName3":3,"fieldName4":4,"field0name5":5,"field0Name6":6,"fieldName7":7,"FieldName8":8,"fieldName9":9,"FieldName10":10,"FIELDNAME11":11,"FIELDName12":12}`,
		`{"FieldName13":13,"FieldName14":14,"fieldName15":15,"fieldName16":16,"fieldName17":17,"FieldName18":18}`,
		`{"optionalNestedMessage":{"a":1,"corecursive":{"optionalInt32":2}}}`,
	)
}

const populated = `{"optionalInt32":-1,"optionalInt64":"-2","optionalUint32":3,"optionalUint64":"4","optionalFloat":0.1,"optionalDouble":1e-7,"optionalBool":true,` +
	`"optionalString":"\u0000\u001f\"\\/\u007f\u0080\u2028\u2029<>&\ud83d\ude01\b\f\n\r\t","optionalBytes":"+/8=","optionalNestedMessage":{"a":1},"optionalForeignMessage":{},` +
	`"optionalNestedEnum":"NEG","optionalAliasedEnum":2,"repeatedInt64":[1,2],"repeatedNestedEnum":[1,99,0],"repeatedForeignMessage":[{"c":1},{}],` +
	`"mapInt64Int64":{"-1":1,"2":2},"mapBoolBool":{"false":true,"true":false},"mapStringNestedEnum":{"":"BAR","a":77},"oneofEnum":"FOO",` +
	`"optionalBoolWrapper":false,"optionalInt64Wrapper":5,"repeatedStringWrapper":["","a"],"optionalDuration":"-1.5s","optionalTimestamp":"2024-02-29T12:00:00.00001Z","optionalFieldMask":"aB,c.dE",` +
	`"optionalStruct":{"a":[1,null,{"b":true}]},"optionalValue":null,"optionalEmpty":{},` +
	`"optionalAny":{"@type":"type.googleapis.com/protobuf_test_messages.proto3.TestAllTypesProto3","optionalNestedEnum":"BAR","fieldName2":1},"fieldName2":3}`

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
	var _ protoregistry.MessageTypeResolver = types

	wire := func(m proto.Message) string {
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
		check(err)
		return string(b)
	}
	parse := func(text string, discard bool) (proto.Message, error) {
		m := dynamicpb.NewMessage(md)
		return m, protojson.UnmarshalOptions{DiscardUnknown: discard, Resolver: types}.Unmarshal([]byte(text), m)
	}
	write := func(m proto.Message, o protojson.MarshalOptions) string {
		o.Resolver = types
		b, err := o.Marshal(m)
		check(err)
		var c bytes.Buffer // protojson puts in random spaces on purpose
		check(json.Compact(&c, b))
		return c.String()
	}

	fmt.Printf(`// SPDX-License-Identifier: MIT

//! GENERATED by tools/gen_json_goldens.go -- do not edit. What protobuf-go
//! %s protojson reads and writes, as TestAllTypesProto3 of the
//! conformance suite.

`, os.Args[2])
	fmt.Println("/// `wire` is the message protojson read from `text`, null when it refused it;")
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

	fmt.Println("\npub const Unset = enum { omit, default_values, unpopulated };")
	fmt.Println("pub const Write = struct { wire: []const u8, unset: Unset = .omit, proto_names: bool = false, enum_numbers: bool = false, text: []const u8 };")
	fmt.Println("pub const writes = [_]Write{")
	for _, text := range []string{"{}", populated} {
		m, err := parse(text, false)
		check(err)
		for _, o := range []struct {
			zig string
			o   protojson.MarshalOptions
		}{
			{"", protojson.MarshalOptions{}},
			{", .unset = .default_values", protojson.MarshalOptions{EmitDefaultValues: true}},
			{", .unset = .unpopulated", protojson.MarshalOptions{EmitUnpopulated: true}},
			{", .proto_names = true, .enum_numbers = true", protojson.MarshalOptions{UseProtoNames: true, UseEnumNumbers: true}},
		} {
			fmt.Printf("    .{ .wire = %s%s, .text = %s },\n", quote(wire(m)), o.zig, quote(write(m, o.o)))
		}
	}
	fmt.Println("};")

	number := func(name string, v protoreflect.Value) string {
		m := dynamicpb.NewMessage(md)
		m.Set(md.Fields().ByName(protoreflect.Name(name)), v)
		s := write(m, protojson.MarshalOptions{EmitDefaultValues: false})
		if s == "{}" {
			return "0"
		}
		return s[strings.IndexByte(s, ':')+1 : len(s)-1]
	}
	fmt.Println("\npub const Float = struct { bits: u64, text: []const u8 };")
	doubles := []float64{math.Copysign(0, -1), 1, 0.1, 1e20, 1e21, 123456789012345678901, 1e-6, 9.99e-7, 1e-7, 1e100, 5e-324, 2.2250738585072014e-308, math.MaxFloat64, 9007199254740993, 1.0 / 3, math.Pi * 1e20, math.Pi * 1e21, math.NaN(), math.Inf(1), math.Inf(-1)}
	floats := []float32{float32(math.Copysign(0, -1)), 1, 0.1, 1e20, 1e21, 1e-6, 9.99e-7, 1e-7, 1e-45, 1.1754944e-38, math.MaxFloat32, 16777216, 1.0 / 3, 3.1415927e20, 3.1415927e21}
	x := uint64(0x9e3779b97f4a7c15)
	for i := 0; i < 120; i++ { // xorshift64: every exponent, all digits
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		if d := math.Float64frombits(x); !math.IsNaN(d) && !math.IsInf(d, 0) {
			doubles = append(doubles, d)
		}
		if f := math.Float32frombits(uint32(x)); f == f && !math.IsInf(float64(f), 0) {
			floats = append(floats, f)
		}
	}
	fmt.Println("pub const doubles = [_]Float{")
	for _, d := range doubles {
		fmt.Printf("    .{ .bits = 0x%x, .text = %s },\n", math.Float64bits(d), quote(number("optional_double", protoreflect.ValueOfFloat64(d))))
	}
	fmt.Println("};\npub const floats = [_]Float{")
	for _, f := range floats {
		fmt.Printf("    .{ .bits = 0x%x, .text = %s },\n", math.Float32bits(f), quote(number("optional_float", protoreflect.ValueOfFloat32(f))))
	}
	fmt.Println("};")
}
