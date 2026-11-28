// SPDX-License-Identifier: MIT

//! Tests added by the delta mutation run of the multi-language / NFKD layer of
//! `bip39.zig` (2026-11-28). Public API only; expected values come from the
//! BIP-39 text (NFKD of the mnemonic and passphrase, typed errors) and from the
//! module's own inverse functions, never from the output of the code under test.

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const bip39 = @import("bip39.zig");
const lang_vectors = @import("bip39_lang_vectors.zig");

test "mutation 2026-11-28: a lone continuation byte is InvalidUtf8, never taken for ASCII" {
    const a = testing.allocator;
    var seed: [64]u8 = undefined;
    var ent: [32]u8 = undefined;
    // 0x80 is not a valid UTF-8 sequence on its own; NFKD is defined on text only.
    try testing.expectError(error.InvalidUtf8, bip39.mnemonicToSeedNormalized(a, "abandon", "\x80", &seed));
    try testing.expectError(error.InvalidUtf8, bip39.mnemonicToSeedNormalized(a, "\x80", "", &seed));
    try testing.expectError(error.InvalidUtf8, bip39.mnemonicToEntropyIn(a, .english, "\x80", &ent));
}

test "mutation 2026-11-28: normalisation maps an allocation failure to OutOfMemory, in every entry point" {
    var ent: [32]u8 = undefined;
    var seed: [64]u8 = undefined;
    // Non-ASCII text goes through unitext; the first allocation fails.
    var f1 = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, bip39.mnemonicToEntropyIn(f1.allocator(), .french, "\u{e9}t\u{e9}", &ent));
    var f2 = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, bip39.mnemonicToSeedNormalized(f2.allocator(), "abandon", "\u{e9}t\u{e9}", &seed));
    // The passphrase is normalised second: the mnemonic's copy is freed when it fails.
    var f3 = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 1 });
    try testing.expectError(error.OutOfMemory, bip39.mnemonicToSeedNormalized(f3.allocator(), "abandon", "\u{e9}t\u{e9}", &seed));
}

test "mutation 2026-11-28: a normalisation segment past unitext's cap is TooLarge" {
    const a = testing.allocator;
    // 'a' followed by 2^24 + 100 combining acute accents: one segment of more
    // than 2^24 code points, the cap `unitext.Options.max_segment` documents.
    const marks: usize = (1 << 24) + 100;
    const text = try a.alloc(u8, 1 + 2 * marks);
    defer a.free(text);
    text[0] = 'a';
    for (0..marks) |i| text[1 + 2 * i ..][0..2].* = "\u{301}".*;
    var seed: [64]u8 = undefined;
    try testing.expectError(error.TooLarge, bip39.mnemonicToSeedNormalized(a, "abandon", text, &seed));
}

test "mutation 2026-11-28: validateMnemonicIn validates in the language it is given" {
    const a = testing.allocator;
    for (lang_vectors.cross) |v| {
        const lang = std.meta.stringToEnum(bip39.Language, v.language).?;
        try bip39.validateMnemonicIn(a, lang, v.mnemonic);
        try bip39.validateMnemonicIn(a, lang, v.mnemonic_composed);
    }
    // The French vector's words are not English words.
    for (lang_vectors.cross) |v| {
        if (!std.mem.eql(u8, v.language, "french")) continue;
        try testing.expectError(error.WordNotInList, bip39.validateMnemonicIn(a, .english, v.mnemonic));
        break;
    }
}

const needle_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const needle_pass = "needle-passphrase-0123456789";

var wipe_heap: [8192]u8 = undefined;

fn heapHas(needle: []const u8) bool {
    return std.mem.indexOf(u8, &wipe_heap, needle) != null;
}

test "mutation 2026-11-28: the normalised copies are wiped before they are freed (ReleaseFast, scanning the heap)" {
    // Safe builds poison a freed block themselves, which hides a missing wipe.
    if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
    var ent: [32]u8 = undefined;
    var seed: [64]u8 = undefined;

    // Positive control: a copy that is freed without a wipe stays readable.
    @memset(&wipe_heap, 0);
    {
        var fba = std.heap.FixedBufferAllocator.init(&wipe_heap);
        const c = try fba.allocator().dupe(u8, needle_mnemonic);
        fba.allocator().free(c);
    }
    try testing.expect(heapHas(needle_mnemonic));

    // mnemonicToEntropyIn: the copy of the mnemonic.
    @memset(&wipe_heap, 0);
    {
        var fba = std.heap.FixedBufferAllocator.init(&wipe_heap);
        _ = try bip39.mnemonicToEntropyIn(fba.allocator(), .english, needle_mnemonic, &ent);
    }
    try testing.expect(!heapHas("abandon abandon"));
    try testing.expect(!heapHas("about"));

    // validateMnemonicIn goes through the same call.
    @memset(&wipe_heap, 0);
    {
        var fba = std.heap.FixedBufferAllocator.init(&wipe_heap);
        try bip39.validateMnemonicIn(fba.allocator(), .english, needle_mnemonic);
    }
    try testing.expect(!heapHas("abandon abandon"));

    // mnemonicToSeedNormalized: the copies of the mnemonic and of the passphrase.
    @memset(&wipe_heap, 0);
    {
        var fba = std.heap.FixedBufferAllocator.init(&wipe_heap);
        try bip39.mnemonicToSeedNormalized(fba.allocator(), needle_mnemonic, needle_pass, &seed);
    }
    try testing.expect(!heapHas("abandon abandon"));
    try testing.expect(!heapHas("needle-passphrase"));

    // The same with text that does not take the ASCII shortcut (unitext's result; a fullwidth
    // letter shrinks under NFKD, so unitext reallocates nothing and leaves no stray copy).
    @memset(&wipe_heap, 0);
    {
        var fba = std.heap.FixedBufferAllocator.init(&wipe_heap);
        try bip39.mnemonicToSeedNormalized(fba.allocator(), "\u{ff21}needle-mnemonic-0123456789", "\u{ff21}needle-passphrase-0123456789", &seed);
    }
    try testing.expect(!heapHas("needle-mnemonic"));
    try testing.expect(!heapHas("needle-passphrase"));
}
