// SPDX-License-Identifier: MIT
//! xml — namespace-aware, security-hardened XML 1.0 parser producing a
//! canonicalization-ready infoset tree.
//!
//! This module is the foundation of a SAML / XML-DSig cluster: the tree it
//! produces preserves exactly the information that Canonical XML (C14N /
//! exclusive C14N) and XML-Signature reference resolution need — qualified
//! names with resolved namespace URIs, the ORIGINAL namespace prefixes, raw
//! attribute order, comments, PIs, document order, and per-node byte spans.
//!
//! Threat model: input comes from an untrusted external IdP. Hardening is a
//! primary requirement, not optional — see SPEC.md. In one line: no external
//! entities / no external DTD fetch (XXE-proof), no user-defined general
//! entities (billion-laughs-proof), DOCTYPE rejected by default, bounded
//! nesting depth, bounded attribute counts, typed errors, never panics.
//!
//! Reference: W3C "Extensible Markup Language (XML) 1.0 (Fifth Edition)" +
//! "Namespaces in XML 1.0 (Third Edition)". NOT a validating parser (no DTD
//! content-model validation); no XML 1.1; no XPath. Input in UTF-8, UTF-16
//! (BOM or Appendix F detection), ISO-8859-1 or US-ASCII, transcoded to UTF-8
//! up front; internal DTD general entities expand only when asked for
//! (`DoctypePolicy.internal_entities`, text-only, bounded). Output: `Writer`
//! and `writeDocument` (`writer.zig`).

const std = @import("std");
const keyedhash = @import("keyedhash");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Namespace-aware, security-hardened XML 1.0 parser → C14N-ready infoset tree, and a pull reader for documents too large for one; DOCTYPE-reject default blocks XXE/billion-laughs/depth-bomb. Foundation for `xmldsig`/`saml`",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "W3C XML 1.0 (5th ed.) + Namespaces in XML 1.0; hardened per OWASP XXE guidance",
    .deps = .{"keyedhash"},
};

// ── namespace constants ─────────────────────────────────────────────────────

/// The reserved `xml` prefix is implicitly bound to this URI (Namespaces §3).
pub const xml_ns = "http://www.w3.org/XML/1998/namespace";
/// The reserved `xmlns` prefix is implicitly bound to this URI.
pub const xmlns_ns = "http://www.w3.org/2000/xmlns/";

// ── tree types ──────────────────────────────────────────────────────────────

/// Byte range `[start, end)` of a node in the ORIGINAL source document.
/// For an element this spans from its opening `<` to just past the `>` that
/// closes it (the `/>` of an empty element, or the `>` of its end-tag). Lets
/// the xmldsig layer locate / raw-slice a specific subtree.
pub const Span = struct {
    start: usize,
    end: usize,

    pub fn slice(self: Span, source: []const u8) []const u8 {
        return source[self.start..self.end];
    }
};

/// A namespace declaration (`xmlns=...` or `xmlns:prefix=...`) that appears
/// literally ON an element. `prefix` is "" for the default-namespace
/// declaration (`xmlns=...`). `uri` may be "" only for the default declaration
/// `xmlns=""` (undeclaring the default namespace).
pub const NsDecl = struct {
    prefix: []const u8,
    uri: []const u8,
};

/// A non-namespace attribute. `prefix`/`local` are the original lexical parts;
/// `uri` is the resolved namespace ("" = no namespace — unprefixed attributes
/// are NEVER in the default namespace, per Namespaces §6.2). `value` is the
/// entity-expanded, XML-attribute-normalized value. `span` covers the whole
/// `name="value"` in the source.
pub const Attribute = struct {
    prefix: []const u8,
    local: []const u8,
    uri: []const u8,
    value: []const u8,
    span: Span,
};

/// A processing instruction `<?target data?>`.
pub const Pi = struct {
    target: []const u8,
    data: []const u8,
};

/// One child node, tagged by kind, in document order. Text nodes carry the
/// entity-expanded, line-ending-normalized character content; CDATA carries
/// verbatim content (no entity expansion, line ends normalized like every
/// other part of the document, XML 1.0 §2.11) but is otherwise a text node for
/// C14N purposes. Comments and PIs are preserved so both with-comments and
/// without-comments C14N modes are expressible.
pub const Child = struct {
    content: Content,
    span: Span,

    pub const Content = union(enum) {
        element: *Element,
        text: []const u8,
        cdata: []const u8,
        comment: []const u8,
        pi: Pi,
    };
};

/// The namespace bindings in force at an element, as a chain that skips every
/// ancestor which declares nothing. The parser links one of these onto each
/// element so `resolveNs` — a PUBLIC entry point that `c14n`/`xmldsig` call
/// once per attribute — does not have to rescan the parent axis element by
/// element and declaration by declaration.
///
/// Two things make the chain cheap:
///  - an element that declares no namespace SHARES its parent's scope, so a
///    subtree nested 4000 deep under a root that declares `p` is one hop from
///    the binding, not 4000;
///  - an element carrying more than `dup_scan_threshold` declarations gets a
///    prefix index, so the per-level scan is a probe rather than a walk.
///
/// It answers exactly what the parent-axis walk answers, in the same
/// nearest-declaration-wins order: a prefix declared twice on one element is
/// rejected at parse, so each level holds at most one binding per prefix.
pub const NsScope = struct {
    /// Declarations made literally on the element that introduced this scope.
    decls: []const NsDecl,
    /// prefix → uri over `decls`, built only when `decls` is long enough that
    /// scanning it would dominate. Null means "scan `decls`".
    index: ?*const PrefixIndex = null,
    /// Scope of the nearest ancestor that declares any namespace.
    outer: ?*const NsScope = null,

    pub const PrefixIndex = std.HashMap([]const u8, []const u8, keyedhash.StringContext, std.hash_map.default_max_load_percentage);
};

/// The scope of an element that declares nothing and has no declaring
/// ancestor. Shared, so "no namespaces anywhere" costs no allocation — and so
/// `Element.ns_scope == null` means unambiguously "not computed".
const empty_ns_scope: NsScope = .{ .decls = &.{} };

/// An element node. Preserves the original prefix, the resolved namespace URI,
/// the namespace declarations made on this element, all attributes in original
/// order, and children in document order. `parent` enables the inherited
/// namespace axis needed by inclusive C14N and prefix resolution.
pub const Element = struct {
    prefix: []const u8,
    local: []const u8,
    uri: []const u8,
    ns_decls: []const NsDecl,
    attributes: []const Attribute,
    children: []const Child,
    parent: ?*Element,
    span: Span,
    /// Accelerator for `resolveNs`, owned by the Document's arena. The parser
    /// sets it on every element it builds. `null` means "not computed" — a
    /// hand-assembled tree keeps working, on the plain parent-axis walk.
    ns_scope: ?*const NsScope = null,

    /// Resolve a namespace prefix to a URI using the in-scope namespaces at
    /// this element (nearest declaration wins).
    /// - `"xml"` and `"xmlns"` resolve to their reserved URIs.
    /// - The default prefix `""` resolves to the in-scope default namespace, or
    ///   "" (no namespace) when none is in scope. So a "" result for `""` means
    ///   "no namespace", never "unresolved".
    /// - Any other prefix returns null when not declared anywhere in scope.
    pub fn resolveNs(self: *const Element, prefix: []const u8) ?[]const u8 {
        var probes: usize = 0;
        return self.resolveNsCounted(prefix, &probes);
    }

    /// `resolveNs`, with a work counter. Test-only seam, exactly like
    /// `parseCounted`: it lets a regression test pin the *complexity* of
    /// prefix resolution with a deterministic number instead of a stopwatch.
    /// One probe = one prefix comparison on the scan path, or one hash lookup
    /// on the indexed path.
    fn resolveNsCounted(self: *const Element, prefix: []const u8, probes: *usize) ?[]const u8 {
        if (std.mem.eql(u8, prefix, "xml")) return xml_ns;
        if (std.mem.eql(u8, prefix, "xmlns")) return xmlns_ns;
        if (self.ns_scope) |scope| {
            var cur: ?*const NsScope = scope;
            while (cur) |s| : (cur = s.outer) {
                probes.* += 1;
                if (s.index) |ix| {
                    // "" uri for a prefixed decl can't happen (rejected at
                    // parse). For the default prefix, "" means undeclared.
                    if (ix.get(prefix)) |uri| return uri;
                } else {
                    for (s.decls) |d| {
                        probes.* += 1;
                        if (std.mem.eql(u8, d.prefix, prefix)) return d.uri;
                    }
                }
            }
        } else {
            var cur: ?*const Element = self;
            while (cur) |el| : (cur = el.parent) {
                probes.* += 1;
                for (el.ns_decls) |d| {
                    probes.* += 1;
                    if (std.mem.eql(u8, d.prefix, prefix)) return d.uri;
                }
            }
        }
        if (prefix.len == 0) return ""; // default namespace absent = no namespace
        return null;
    }

    /// Collect every namespace binding in scope at this element (the inherited
    /// namespace axis for inclusive C14N), nearest-declaration-wins. The
    /// default namespace is included only when it is actually in force (a
    /// `xmlns=""` that undeclares it is not emitted). Result is owned by the
    /// caller-supplied allocator. Order is arbitrary; C14N sorts by prefix
    /// itself.
    pub fn inScopeNamespaces(self: *const Element, alloc: std.mem.Allocator) ![]NsDecl {
        var probes: usize = 0;
        return self.inScopeNamespacesCounted(alloc, &probes);
    }

    /// `inScopeNamespaces`, with a work counter — test-only seam, exactly like
    /// `resolveNsCounted`. One probe = one prefix comparison against an
    /// already-collected declaration on the scan path. (F1: this used to be an
    /// O(out.items)-per-declaration rescan, i.e. O(k^2) in the number of
    /// declarations on the axis — measured 6.485s CPU on a 2.83 MB document
    /// with 102,400 declarations, 163x the cost of parsing the same document.
    /// Now a seen-set keyed by prefix, O(k).)
    fn inScopeNamespacesCounted(self: *const Element, alloc: std.mem.Allocator, probes: *usize) ![]NsDecl {
        var out: std.ArrayList(NsDecl) = .empty;
        errdefer out.deinit(alloc);
        // Keyed: the prefixes are the document's choice.
        const ctx: keyedhash.StringContext = .{ .key = .fromAddress(@intFromPtr(self)) };
        var seen: keyedhash.StringHashMap(void) = .empty;
        defer seen.deinit(alloc);
        var cur: ?*const Element = self;
        while (cur) |el| : (cur = el.parent) {
            for (el.ns_decls) |d| {
                probes.* += 1;
                if (seen.containsContext(d.prefix, ctx)) continue; // a nearer declaration already won
                if (d.prefix.len == 0 and d.uri.len == 0) continue; // undeclared default
                try seen.putContext(alloc, d.prefix, {}, ctx);
                try out.append(alloc, d);
            }
        }
        return out.toOwnedSlice(alloc);
    }

    /// Value of the attribute with the given namespace URI and local name, or
    /// null. Use `uri == ""` for a no-namespace (unprefixed) attribute.
    pub fn attr(self: *const Element, uri: []const u8, local: []const u8) ?[]const u8 {
        for (self.attributes) |a| {
            if (std.mem.eql(u8, a.uri, uri) and std.mem.eql(u8, a.local, local)) return a.value;
        }
        return null;
    }

    /// Iterator over child elements only (skips text/comment/PI), in order.
    pub fn elementIterator(self: *const Element) ElementIterator {
        return .{ .children = self.children };
    }

    /// First child element, or null.
    pub fn firstElementChild(self: *const Element) ?*Element {
        var it = self.elementIterator();
        return it.next();
    }

    /// Concatenated text content of this element's subtree (text + CDATA of all
    /// descendants, in document order). Result owned by the caller allocator.
    pub fn textContent(self: *const Element, alloc: std.mem.Allocator) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(alloc);

        // F5: was a native recursion (one machine-stack frame per nesting
        // level) that SIGSEGV'd at depth ~500,000 in ReleaseFast/ReleaseSafe
        // and ~35,000 in Debug — reachable because `xmldsig`'s own C14N
        // comment claimed raising `xml.Options.max_depth` was "safe for
        // `xml`" and it is not, for this call, the way it is for `parse`
        // itself (an explicit heap stack already, per SPEC.md). Now an
        // explicit heap stack too: each entry is the REMAINING children
        // slice at one level of the subtree, so recursing into an element
        // is "push its children", returning from it is "pop an emptied
        // slice" — same depth-first, document-order output as the old
        // recursive walk, bounded by the allocator, not by `ulimit -s`.
        var stack: std.ArrayList([]const Child) = .empty;
        defer stack.deinit(alloc);
        try stack.append(alloc, self.children);
        while (stack.items.len > 0) {
            const top = &stack.items[stack.items.len - 1];
            if (top.len == 0) {
                _ = stack.pop();
                continue;
            }
            const c = top.*[0];
            top.* = top.*[1..];
            switch (c.content) {
                .text => |t| try out.appendSlice(alloc, t),
                .cdata => |t| try out.appendSlice(alloc, t),
                .element => |e| try stack.append(alloc, e.children),
                .comment, .pi => {},
            }
        }
        return out.toOwnedSlice(alloc);
    }
};

pub const ElementIterator = struct {
    children: []const Child,
    idx: usize = 0,

    pub fn next(self: *ElementIterator) ?*Element {
        while (self.idx < self.children.len) {
            const c = self.children[self.idx];
            self.idx += 1;
            switch (c.content) {
                .element => |e| return e,
                else => {},
            }
        }
        return null;
    }
};

/// A parsed document. Owns all node memory via an internal arena; `deinit`
/// frees the whole tree at once (arena-per-document — subtrees stay valid for
/// the life of the Document, which is exactly what a C14N pass over a subtree
/// needs).
pub const Document = struct {
    arena: std.heap.ArenaAllocator,
    /// The UTF-8 text every `Span` indexes. The caller's input itself unless
    /// it was UTF-16 / ISO-8859-1 (then a transcoded copy owned by the
    /// document — see `source_encoding`).
    source: []const u8,
    /// What the input bytes were, as detected (BOM, XML 1.0 Appendix F) and
    /// confirmed by the encoding declaration.
    source_encoding: SourceEncoding = .utf8,
    root: *Element,
    /// Comments/PIs before the root element (document prolog misc), in order.
    prolog: []const Child,
    /// Comments/PIs after the root element (document epilog misc), in order.
    epilog: []const Child,
    /// From the XML declaration, if present. `encoding` is "" when unspecified.
    version: []const u8,
    encoding: []const u8,
    standalone: ?bool,
    /// ID value -> element. For lookups and iteration only: the map lives in
    /// the document's arena and cannot be written to.
    ids: IdMap,

    pub const IdMap = std.HashMap([]const u8, *Element, keyedhash.StringContext, std.hash_map.default_max_load_percentage);

    pub fn deinit(self: *Document) void {
        self.arena.deinit();
    }

    /// Look up an element by its ID value. An attribute is treated as an ID if
    /// it is `xml:id` (the xml-namespace `id`) or its unqualified local name is
    /// one of `Options.id_attr_names` (default `ID`/`Id`/`id`). First match in
    /// document order wins, but a SECOND declaration of the same ID is
    /// rejected at parse time (`error.DuplicateId`), so reaching this call
    /// means the value is unique among the ID-typed attributes this parse
    /// recognized. The xmldsig layer resolving `URI="#foo"` uses this.
    pub fn getElementById(self: *const Document, id: []const u8) ?*Element {
        return self.ids.get(id);
    }

    /// Depth-first search for the first element carrying an attribute
    /// (`uri`,`local`) equal to `value`. `uri == ""` matches an unprefixed
    /// attribute. Gives the dsig layer full control over which attribute is the
    /// ID, independent of the ID heuristic — in particular, a PREFIXED
    /// attribute (e.g. `s:ID` under a non-default namespace) is never treated
    /// as ID-typed by `getElementById`/`DuplicateId`, only by this call.
    ///
    /// ⚠ Unlike `getElementById`, this does NOT check for a second element
    /// with the same (uri, local, value): it returns the first match in
    /// document order and is silent about whether a later one exists. A
    /// caller for whom a second, uninspected match would be a forged
    /// signature-wrapping envelope (the property `getElementById` gets from
    /// the parser's `DuplicateId` guard) MUST enforce uniqueness itself before
    /// trusting the result — see `xmldsig`'s own `resolveReference`, which
    /// does exactly that and does not rely on this function for it.
    ///
    /// Takes an allocator (F5-zbytek, audit A1 audit): this walk used to
    /// recurse on the machine stack, one frame per nesting level, and
    /// SIGSEGV'd well inside `Options.max_depth`'s range (same defect class as
    /// `textContent`, fixed earlier as F5). It now walks an explicit heap
    /// stack of "remaining siblings at this level" — same shape as
    /// `textContent` — bounded by the allocator, not by `ulimit -s`. Breaking
    /// change for the three in-repo callers (`xmldsig`, `saml`, `netconf`);
    /// fixed in the same commit.
    pub fn findByAttr(self: *const Document, alloc: std.mem.Allocator, uri: []const u8, local: []const u8, value: []const u8) std.mem.Allocator.Error!?*Element {
        if (self.root.attr(uri, local)) |v| {
            if (std.mem.eql(u8, v, value)) return self.root;
        }
        var stack: std.ArrayList([]const Child) = .empty;
        defer stack.deinit(alloc);
        try stack.append(alloc, self.root.children);
        while (stack.items.len > 0) {
            const top = &stack.items[stack.items.len - 1];
            if (top.len == 0) {
                _ = stack.pop();
                continue;
            }
            const c = top.*[0];
            top.* = top.*[1..];
            switch (c.content) {
                .element => |el| {
                    if (el.attr(uri, local)) |v| {
                        if (std.mem.eql(u8, v, value)) return el;
                    }
                    try stack.append(alloc, el.children);
                },
                else => {},
            }
        }
        return null;
    }
};

// ── options & errors ────────────────────────────────────────────────────────

/// The encodings `parse` reads. Everything else is `UnsupportedEncoding`.
pub const SourceEncoding = enum {
    utf8,
    utf16le,
    utf16be,
    /// ISO-8859-1 (`latin1`): every byte is the code point of the same value.
    latin1,
    /// US-ASCII: a byte >= 0x80 is `InvalidCharacter`.
    ascii,
};

pub const DoctypePolicy = enum {
    /// Reject any `<!DOCTYPE ...>` with error.DoctypeForbidden (default, safest
    /// — an external subset can never even be looked at).
    reject,
    /// Skip the DOCTYPE (including any internal subset) WITHOUT parsing it: no
    /// entity declarations are honored, no external subset is fetched. Any
    /// later reference to a non-predefined entity therefore fails with
    /// error.UndefinedEntity. Still XXE- and billion-laughs-proof.
    ignore,
    /// Read the internal subset's general entity declarations
    /// (`<!ENTITY name "text">`) and expand references to them in content and
    /// attribute values — the roxmltree/expat feature, opt-in. Bounded:
    /// nesting of references ≤ `Options.max_entity_depth`, a reference loop is
    /// `EntityLoop`, and the TOTAL bytes produced by expansion over the whole
    /// document ≤ `Options.max_entity_expansion` (`EntityLimit`) — the
    /// billion-laughs shape stops at the cap, not in the allocator. Never
    /// read: external entities (`SYSTEM`/`PUBLIC` — declared, but a reference
    /// is `UnsupportedEntity`; nothing is fetched, ever), parameter entities (a
    /// `%name;` reference is `UnsupportedEntity`), and replacement text
    /// containing markup (`<`) — `UnsupportedEntity`: text-only entities.
    internal_entities,
};

pub const Options = struct {
    /// Maximum element nesting depth (root = depth 1). Guards against stack /
    /// resource exhaustion from adversarial nesting.
    max_depth: usize = 256,
    /// Maximum number of elements, comments, processing instructions and CDATA
    /// sections in the document, together. Text is not counted and need not be:
    /// `n` of those have at most `2n + 1` runs of text between them.
    ///
    /// ⚠ `max_depth` bounds nesting and bounds nothing about breadth. A flat
    /// document is the cheap shape: `<a/>` repeated is 4 source bytes per
    /// element and builds an `Element` plus its children/attribute slices.
    /// Measured in ReleaseFast, peak LIVE bytes of `parse` alone:
    ///
    /// | source | peak live | ratio |
    /// |---:|---:|---:|
    /// | 64 KiB | 6,339,414 B | 96.7x |
    /// | 256 KiB | 32,177,512 B | 122.7x |
    /// | 1 MiB | 163,139,946 B | **155.6x** |
    ///
    /// — and superlinear, so a caller who bounds the SOURCE has not bounded the
    /// TREE. `saml`'s HTTP-Redirect binding capped the inflated octets at 1 MiB
    /// and reached 163 MB from ~1.5 KB of query string, pre-authentication.
    ///
    /// 1,048,576 is generous for every document this repo parses (a SAML
    /// response is hundreds of elements) while keeping the worst case
    /// **bounded rather than unbounded**. Measured the same way at the cap: up to 1.2 KB per
    /// counted node (`<a/>x` and `x<!---->`, repeated), so 1.24 GB for the
    /// default, from 5 MB of source, and 9.5 MB for 8192. Attributes add to it.
    /// A caller facing untrusted input should set it far lower — `saml` sets
    /// 8192. For a document too large for a tree there is `Reader`.
    max_elements: usize = 1 << 20,
    /// Maximum number of attributes on a single element.
    max_attributes: usize = 4096,
    /// Maximum length in bytes of any single Name (element/attr/PI target).
    max_name_len: usize = 1 << 20,
    /// DOCTYPE handling. See DoctypePolicy.
    doctype: DoctypePolicy = .reject,
    /// `.internal_entities` only: how deeply entity references may nest
    /// inside replacement text.
    max_entity_depth: u8 = 8,
    /// `.internal_entities` only: total bytes all entity expansions in the
    /// document may produce, plus one per reference expanded (expat's
    /// amplification guard, as a hard number).
    max_entity_expansion: usize = 1 << 20,
    /// Refuse anything but UTF-8 input (`UnsupportedEncoding`) — for a
    /// consumer that does not want a transcoding step in front of, e.g., a
    /// signature check. Default false: UTF-16, ISO-8859-1 and US-ASCII are
    /// read, as libxml2 and expat read them.
    utf8_only: bool = false,
    /// Unqualified attribute local names treated as ID-typed for
    /// `getElementById`. `xml:id` is ALWAYS treated as an ID regardless.
    id_attr_names: []const []const u8 = &.{ "ID", "Id", "id" },
};

pub const ParseError = error{
    UnexpectedEof,
    UnexpectedChar,
    InvalidName,
    NameTooLong,
    MismatchedTag,
    UnclosedElement,
    DuplicateAttribute,
    TooManyAttributes,
    UndefinedEntity,
    InvalidCharRef,
    InvalidCharacter,
    UndeclaredNamespacePrefix,
    NamespaceError,
    DoctypeForbidden,
    UnsupportedEncoding,
    UnsupportedVersion,
    MaxDepthExceeded,
    /// More nodes than `Options.max_elements`.
    TooManyElements,
    MalformedComment,
    MalformedPI,
    MalformedCData,
    NoRootElement,
    MultipleRootElements,
    TrailingContent,
    DuplicateId,
    /// A reference to an external or parameter entity, or to one whose
    /// replacement text holds markup (`DoctypePolicy.internal_entities`).
    UnsupportedEntity,
    /// An entity whose expansion refers back to itself.
    EntityLoop,
    /// Entity expansion past `max_entity_depth` / `max_entity_expansion`.
    EntityLimit,
} || std.mem.Allocator.Error;

// ── entry point ─────────────────────────────────────────────────────────────

/// Parse a UTF-8 XML document. On success the returned Document owns all the
/// memory allocated for it (an arena whose child allocator is `gpa`); call
/// `Document.deinit`. Names, PI targets and `Document.source` are slices of
/// `source`, which must outlive the Document. On error nothing is leaked.
pub fn parse(gpa: std.mem.Allocator, source: []const u8, options: Options) ParseError!Document {
    return parseCounted(gpa, source, options, null);
}

/// `parse`, with an optional work counter. Test-only seam: it lets a regression
/// test pin the *complexity* of duplicate detection with a deterministic number
/// instead of a stopwatch. `stats == null` is the production path.
fn parseCounted(gpa: std.mem.Allocator, input: []const u8, options: Options, stats: ?*Stats) ParseError!Document {
    var arena = std.heap.ArenaAllocator.init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();

    const enc = try detectEncoding(input);
    if (options.utf8_only and enc != .utf8) return error.UnsupportedEncoding;
    const source: []const u8 = switch (enc) {
        .utf8, .ascii => input,
        .utf16le, .utf16be => try utf16ToUtf8(a, input, enc),
        .latin1 => try latin1ToUtf8(a, input),
    };
    if (enc == .ascii) {
        for (source) |c| if (c >= 0x80) return error.InvalidCharacter;
    }
    if (!std.unicode.utf8ValidateSlice(source)) return error.InvalidCharacter;

    var p: Parser = .{
        .src = source,
        .source_encoding = enc,
        .i = 0,
        .a = a,
        .opts = options,
        .key = .fromAddress(@intFromPtr(source.ptr)),
        .ids = .empty,
        .stats = stats,
    };

    // Optional UTF-8 BOM.
    if (std.mem.startsWith(u8, source, "\xEF\xBB\xBF")) p.i = 3;

    var version: []const u8 = "1.0";
    var encoding: []const u8 = "";
    var standalone: ?bool = null;
    try p.parseXmlDecl(&version, &encoding, &standalone);

    var prolog: std.ArrayList(Child) = .empty;
    var epilog: std.ArrayList(Child) = .empty;
    var root: ?*Element = null;

    try p.parseDocument(&prolog, &epilog, &root);

    const r = root orelse return error.NoRootElement;

    return .{
        .arena = arena,
        .source = source,
        .source_encoding = enc,
        .root = r,
        .prolog = try prolog.toOwnedSlice(a),
        .epilog = try epilog.toOwnedSlice(a),
        .version = version,
        .encoding = encoding,
        .standalone = standalone,
        // The arena moves with the returned value, so the map keeps no allocator.
        .ids = p.ids.promoteContext(.failing, .{ .key = p.key }),
    };
}

// ── input encodings ─────────────────────────────────────────────────────────

/// XML 1.0 §4.3.3 + Appendix F: a byte-order mark names UTF-16 (or UTF-8);
/// without one, `3C 00 3F 00` / `00 3C 00 3F` is UTF-16 LE / BE; otherwise
/// the input is ASCII-compatible and the encoding declaration (read here
/// from the first bytes, before any decoding) picks UTF-8, ISO-8859-1 or
/// US-ASCII. The declaration is checked against what was detected again
/// when it is parsed properly (`Parser.parseXmlDecl`).
fn detectEncoding(input: []const u8) ParseError!SourceEncoding {
    if (std.mem.startsWith(u8, input, "\xFE\xFF")) return .utf16be;
    if (std.mem.startsWith(u8, input, "\xFF\xFE")) return .utf16le;
    if (std.mem.startsWith(u8, input, "\x3C\x00\x3F\x00")) return .utf16le;
    if (std.mem.startsWith(u8, input, "\x00\x3C\x00\x3F")) return .utf16be;
    const body = if (std.mem.startsWith(u8, input, "\xEF\xBB\xBF")) input[3..] else input;
    const decl = declaredEncoding(body) orelse return .utf8;
    if (asciiEqualIgnoreCase(decl, "iso-8859-1") or asciiEqualIgnoreCase(decl, "latin1") or
        asciiEqualIgnoreCase(decl, "iso_8859-1"))
    {
        if (body.len != input.len) return error.UnsupportedEncoding; // a UTF-8 BOM says otherwise
        return .latin1;
    }
    if (asciiEqualIgnoreCase(decl, "us-ascii") or asciiEqualIgnoreCase(decl, "ascii")) {
        if (body.len != input.len) return error.UnsupportedEncoding;
        return .ascii;
    }
    return .utf8;
}

/// The value of `encoding="…"` in an XML declaration at the very start of
/// `s`, by a plain ASCII scan bounded to the declaration — or null.
fn declaredEncoding(s: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, s, "<?xml") or s.len < 6 or !isWs(s[5])) return null;
    const end = std.mem.find(u8, s[0..@min(s.len, 512)], "?>") orelse return null;
    const decl = s[0..end];
    const at = std.mem.find(u8, decl, "encoding") orelse return null;
    var i = at + "encoding".len;
    while (i < decl.len and isWs(decl[i])) i += 1;
    if (i >= decl.len or decl[i] != '=') return null;
    i += 1;
    while (i < decl.len and isWs(decl[i])) i += 1;
    if (i >= decl.len or (decl[i] != '"' and decl[i] != '\'')) return null;
    const q = decl[i];
    const close = std.mem.findScalarPos(u8, decl, i + 1, q) orelse return null;
    return decl[i + 1 .. close];
}

/// UTF-16 → UTF-8, the BOM (if any) dropped. Odd length or an unpaired
/// surrogate is `InvalidCharacter`.
fn utf16ToUtf8(a: std.mem.Allocator, input: []const u8, enc: SourceEncoding) ParseError![]const u8 {
    var body = input;
    if (body.len >= 2 and ((body[0] == 0xFE and body[1] == 0xFF) or (body[0] == 0xFF and body[1] == 0xFE))) body = body[2..];
    if (body.len % 2 != 0) return error.InvalidCharacter;
    const units = try a.alloc(u16, body.len / 2);
    defer a.free(units);
    // `utf16LeToUtf8Alloc` reads each unit as little-endian in memory.
    for (units, 0..) |*u, k| u.* = std.mem.nativeToLittle(u16, if (enc == .utf16be)
        std.mem.readInt(u16, body[2 * k ..][0..2], .big)
    else
        std.mem.readInt(u16, body[2 * k ..][0..2], .little));
    return std.unicode.utf16LeToUtf8Alloc(a, units) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidCharacter,
    };
}

fn latin1ToUtf8(a: std.mem.Allocator, input: []const u8) ParseError![]const u8 {
    var n: usize = input.len;
    for (input) |c| {
        if (c >= 0x80) n += 1;
    }
    const out = try a.alloc(u8, n);
    var j: usize = 0;
    for (input) |c| {
        if (c < 0x80) {
            out[j] = c;
            j += 1;
        } else {
            out[j] = 0xC0 | (c >> 6);
            out[j + 1] = 0x80 | (c & 0x3F);
            j += 2;
        }
    }
    return out;
}

// ── parser ──────────────────────────────────────────────────────────────────

const Open = struct {
    el: *Element,
    children: std.ArrayList(Child),
};

const Name = struct {
    prefix: []const u8,
    local: []const u8,
};

/// Deterministic work counters. `dup_compares` counts the units of work spent
/// on per-element duplicate detection: one per name comparison on the direct
/// scan, one per hash-set probe on the hashed path. A regression test asserts a
/// linear bound on it, which pins the complexity class without a stopwatch.
const Stats = struct {
    dup_compares: usize = 0,
};

/// Duplicate detection rescans the list it is building, which is O(k²) in the
/// number of attributes (or namespace declarations) on one element — and
/// `Options.max_attributes` caps that count, not the CPU it costs. Above this
/// many entries the scan runs through a hash set instead, which is O(k); below
/// it the direct scan wins, because a hash set costs an allocation and the
/// overwhelming majority of real elements carry a handful of attributes.
const dup_scan_threshold = 16;

/// An attribute's expanded name (namespace URI + local name), hashed as a unit
/// so the duplicate check needs no concatenated key and so no allocation.
const ExpandedName = struct {
    uri: []const u8,
    local: []const u8,

    const Context = struct {
        key: keyedhash.Key,

        pub fn hash(self: Context, k: ExpandedName) u64 {
            var h = self.key.hasher();
            h.update(k.uri);
            h.update(&[_]u8{0}); // separator: ("a","bc") must not hash as ("ab","c")
            h.update(k.local);
            return h.finalInt();
        }
        pub fn eql(_: Context, a: ExpandedName, b: ExpandedName) bool {
            keyedhash.countCompare();
            return std.mem.eql(u8, a.uri, b.uri) and std.mem.eql(u8, a.local, b.local);
        }
    };

    const Set = std.HashMapUnmanaged(ExpandedName, void, Context, std.hash_map.default_max_load_percentage);
};

const Parser = struct {
    src: []const u8,
    i: usize,
    a: std.mem.Allocator,
    opts: Options,
    /// The key every table of this parse hashes under: the document chooses
    /// the names, prefixes and IDs that go into them.
    key: keyedhash.Key,
    ids: keyedhash.StringHashMap(*Element),
    stack: std.ArrayList(Open) = .empty,
    stats: ?*Stats = null,
    /// A DOCTYPE declaration has been read (a document has at most one).
    doctype_seen: bool = false,
    /// Elements seen so far — the breadth counterpart to `stack.items.len`.
    /// Nodes counted against `Options.max_elements`.
    n_nodes: usize = 0,
    source_encoding: SourceEncoding = .utf8,
    /// An attribute value with nothing to expand or normalize is returned as
    /// a slice of `src` instead of a copy. For `reader.zig`; the attribute
    /// values of a tree never alias the caller's input.
    borrow_values: bool = false,
    /// `.internal_entities`: name → replacement text (character references
    /// already expanded, per XML §4.5), or null for a declared external
    /// entity. First declaration wins (XML §4.2).
    entities: keyedhash.StringHashMap(?[]const u8) = .empty,
    /// Bytes produced by entity expansion so far, against
    /// `max_entity_expansion`.
    entity_bytes: usize = 0,

    fn countCompares(self: *Parser, n: usize) void {
        if (self.stats) |s| s.dup_compares += n;
    }

    fn countCompare(self: *Parser) void {
        self.countCompares(1);
    }

    /// Has `pfx` already been declared on this element? `use_hash` selects the
    /// O(1) set over the O(d) rescan; both answer identically.
    fn nsAlreadyDeclared(
        self: *Parser,
        seen: *keyedhash.StringHashMap(void),
        use_hash: bool,
        decls: []const NsDecl,
        pfx: []const u8,
    ) ParseError!bool {
        self.countCompare();
        if (use_hash) return (try seen.getOrPutContext(self.a, pfx, .{ .key = self.key })).found_existing;
        for (decls) |d| {
            self.countCompare();
            if (std.mem.eql(u8, d.prefix, pfx)) return true;
        }
        return false;
    }

    fn eof(self: *Parser) bool {
        return self.i >= self.src.len;
    }

    fn peek(self: *Parser) ?u8 {
        return if (self.i < self.src.len) self.src[self.i] else null;
    }

    fn starts(self: *Parser, s: []const u8) bool {
        return std.mem.startsWith(u8, self.src[self.i..], s);
    }

    pub fn skipWs(self: *Parser) void {
        while (self.i < self.src.len) : (self.i += 1) {
            switch (self.src[self.i]) {
                ' ', '\t', '\r', '\n' => {},
                else => return,
            }
        }
    }

    fn requireWs(self: *Parser) ParseError!void {
        const before = self.i;
        self.skipWs();
        if (self.i == before) return error.UnexpectedChar;
    }

    // ── XML declaration ─────────────────────────────────────────────────────
    // Only valid at byte 0 (after BOM): `<?xml version="1.0" ...?>`.
    pub fn parseXmlDecl(self: *Parser, version: *[]const u8, encoding: *[]const u8, standalone: *?bool) ParseError!void {
        if (!self.starts("<?xml")) return;
        // Must be followed by whitespace to be the DECLARATION. If it isn't,
        // "<?xml" is just the start of some OTHER PI target -- "xmlfoo" or
        // the W3C-recommended "xml-stylesheet" -- and this function consumes
        // nothing at all, leaving the ordinary parseMarkup -> parsePi path to
        // pick it up. XML 1.0 §7 reserves the target name "xml" (any ASCII
        // case) EXACTLY, not every name that merely starts with those three
        // letters -- libxml2 and expat both agree (audit A1 audit F7). The
        // degenerate exact-target case ("<?xml?>", "<?xml ?>" with no
        // VersionInfo) still ends up rejected: parsePi's own
        // `asciiEqualIgnoreCase(target, "xml")` check catches it once the
        // ordinary PI path reaches it, since this function returned early
        // without consuming anything.
        const after = self.i + 5;
        if (after >= self.src.len or !isWs(self.src[after])) return;
        self.i = after;
        self.skipWs();

        // version (required, must be 1.0)
        if (!self.starts("version")) return error.UnsupportedVersion;
        const ver = try self.parsePseudoAttr("version");
        if (!isVersionNum(ver) or std.mem.eql(u8, ver, "1.1")) return error.UnsupportedVersion;
        version.* = ver;

        // Grammar: XMLDecl ::= '<?xml' VersionInfo (S EncodingDecl)?
        // (S SDDecl)? S? '?>' -- S is REQUIRED immediately before EncodingDecl
        // or SDDecl when either is present, but only OPTIONAL before the
        // final '?>' when neither follows. skipWs() alone can't tell those
        // apart, so track whether whitespace was actually consumed and
        // require it retroactively once we know what comes next (xmlconf
        // not-wf-sa-096: `version="1.0"encoding="UTF-8"` must be rejected).
        var had_ws = blk: {
            const before = self.i;
            self.skipWs();
            break :blk self.i != before;
        };
        if (self.starts("encoding")) {
            if (!had_ws) return error.MalformedPI;
            const enc = try self.parsePseudoAttr("encoding");
            if (!declMatches(enc, self.source_encoding)) return error.UnsupportedEncoding;
            encoding.* = enc;
            const before = self.i;
            self.skipWs();
            had_ws = self.i != before;
        }
        if (self.starts("standalone")) {
            if (!had_ws) return error.MalformedPI;
            const sa = try self.parsePseudoAttr("standalone");
            if (std.mem.eql(u8, sa, "yes")) {
                standalone.* = true;
            } else if (std.mem.eql(u8, sa, "no")) {
                standalone.* = false;
            } else return error.MalformedPI;
            self.skipWs();
        }
        if (!self.starts("?>")) return error.MalformedPI;
        self.i += 2;
    }

    /// XML 1.0 5th ed. [26] VersionNum ::= '1.' [0-9]+ (every `1.x` is read as
    /// 1.0, as libxml2 does; `1.1` itself is refused, see Backlog).
    fn isVersionNum(v: []const u8) bool {
        if (v.len < 3 or v[0] != '1' or v[1] != '.') return false;
        for (v[2..]) |c| if (c < '0' or c > '9') return false;
        return true;
    }

    /// Does the declared `encoding` name the encoding the bytes were
    /// detected in? (A UTF-16 document declaring "UTF-8", or an
    /// ASCII-compatible one declaring "UTF-16", is refused.)
    fn declMatches(enc: []const u8, detected: SourceEncoding) bool {
        return switch (detected) {
            .utf8 => asciiEqualIgnoreCase(enc, "utf-8"),
            .utf16le, .utf16be => asciiEqualIgnoreCase(enc, "utf-16") or
                asciiEqualIgnoreCase(enc, if (detected == .utf16le) "utf-16le" else "utf-16be"),
            .latin1 => asciiEqualIgnoreCase(enc, "iso-8859-1") or asciiEqualIgnoreCase(enc, "latin1") or
                asciiEqualIgnoreCase(enc, "iso_8859-1"),
            .ascii => asciiEqualIgnoreCase(enc, "us-ascii") or asciiEqualIgnoreCase(enc, "ascii"),
        };
    }

    fn parsePseudoAttr(self: *Parser, key: []const u8) ParseError![]const u8 {
        if (!self.starts(key)) return error.MalformedPI;
        self.i += key.len;
        self.skipWs();
        if (self.peek() != '=') return error.MalformedPI;
        self.i += 1;
        self.skipWs();
        const q = self.peek() orelse return error.UnexpectedEof;
        if (q != '"' and q != '\'') return error.MalformedPI;
        self.i += 1;
        const start = self.i;
        while (self.i < self.src.len and self.src[self.i] != q) self.i += 1;
        if (self.eof()) return error.UnexpectedEof;
        const val = self.src[start..self.i];
        self.i += 1; // closing quote
        return val;
    }

    // ── document level ──────────────────────────────────────────────────────
    fn parseDocument(self: *Parser, prolog: *std.ArrayList(Child), epilog: *std.ArrayList(Child), root: *?*Element) ParseError!void {
        while (!self.eof()) {
            const c = self.src[self.i];
            if (c == '<') {
                try self.parseMarkup(prolog, epilog, root);
            } else if (self.stack.items.len == 0) {
                // Outside any element: only inter-element whitespace is allowed
                // (and ignored — it is not part of any canonicalized subtree).
                // Any other character data at the document level is an error.
                if (isWs(c)) {
                    self.i += 1;
                } else {
                    return error.TrailingContent;
                }
            } else {
                // Inside an element ALL character data — including leading /
                // whitespace-only runs — is significant content and must be
                // preserved verbatim (C14N is whitespace-sensitive here).
                try self.parseText();
            }
        }
        if (self.stack.items.len != 0) return error.UnclosedElement;
        if (root.* == null) return error.NoRootElement;
    }

    // Dispatch on what follows '<'.
    fn parseMarkup(self: *Parser, prolog: *std.ArrayList(Child), epilog: *std.ArrayList(Child), root: *?*Element) ParseError!void {
        std.debug.assert(self.src[self.i] == '<');
        const next = if (self.i + 1 < self.src.len) self.src[self.i + 1] else return error.UnexpectedEof;
        switch (next) {
            '?' => {
                const child = try self.parsePi();
                try self.addMisc(child, prolog, epilog, root.*);
            },
            '!' => {
                if (self.starts("<!--")) {
                    const child = try self.parseComment();
                    try self.addMisc(child, prolog, epilog, root.*);
                } else if (self.starts("<![CDATA[")) {
                    if (self.stack.items.len == 0) return error.TrailingContent;
                    try self.parseCData();
                } else if (self.starts("<!DOCTYPE")) {
                    // XML 1.0 [22]: one doctypedecl, in the prolog, before the root.
                    if (self.stack.items.len != 0 or root.* != null or self.doctype_seen) return error.UnexpectedChar;
                    try self.parseDoctype();
                } else return error.UnexpectedChar;
            },
            '/' => try self.parseEndTag(root),
            else => try self.parseStartTag(root),
        }
    }

    fn addMisc(self: *Parser, child: Child, prolog: *std.ArrayList(Child), epilog: *std.ArrayList(Child), root: ?*Element) ParseError!void {
        if (self.stack.items.len != 0) {
            var top = &self.stack.items[self.stack.items.len - 1];
            try top.children.append(self.a, child);
        } else if (root == null) {
            try prolog.append(self.a, child);
        } else {
            try epilog.append(self.a, child);
        }
    }

    // ── DOCTYPE ─────────────────────────────────────────────────────────────
    fn parseDoctype(self: *Parser) ParseError!void {
        if (self.opts.doctype == .reject) return error.DoctypeForbidden;
        self.doctype_seen = true;
        // .ignore: skip the whole declaration without ever parsing entity decls
        // or touching an external subset. Balances a `[ internal subset ]`.
        self.i += "<!DOCTYPE".len;
        // [28] 'DOCTYPE' S Name: the root's name is required.
        try self.requireWs();
        _ = try self.parseNameRaw();
        var skip: DoctypeSkip = .{};
        while (!self.eof()) {
            const c = self.src[self.i];
            self.i += 1;
            if (c == '[' and self.opts.doctype == .internal_entities and skip.outside()) {
                try self.parseInternalSubset();
            } else if (try skip.push(c)) return;
        }
        return error.UnexpectedEof;
    }

    /// `.internal_entities`: the internal subset, up to and including its
    /// `]`. General entity declarations are recorded; ELEMENT / ATTLIST /
    /// NOTATION declarations, comments and PIs are skipped (quote-aware);
    /// a parameter-entity reference is `UnsupportedEntity` (its text could
    /// declare anything, and it may be external).
    fn parseInternalSubset(self: *Parser) ParseError!void {
        while (true) {
            self.skipWs();
            if (self.eof()) return error.UnexpectedEof;
            const c = self.src[self.i];
            if (c == ']') {
                self.i += 1;
                return;
            }
            if (c == '%') return error.UnsupportedEntity;
            if (self.starts("<!--")) {
                _ = try self.parseComment();
            } else if (self.starts("<?")) {
                _ = try self.parsePi();
            } else if (self.starts("<!ENTITY")) {
                try self.parseEntityDecl();
            } else if (self.starts("<!ELEMENT") or self.starts("<!ATTLIST") or self.starts("<!NOTATION")) {
                self.i += 2;
                var quote: ?u8 = null;
                while (true) {
                    if (self.eof()) return error.UnexpectedEof;
                    const cc = self.src[self.i];
                    self.i += 1;
                    if (quote) |q| {
                        if (cc == q) quote = null;
                    } else if (cc == '"' or cc == '\'') {
                        quote = cc;
                    } else if (cc == '>') break;
                }
            } else return error.UnexpectedChar;
        }
    }

    /// `<!ENTITY S Name S EntityValue S? '>'` (internal general entity),
    /// `<!ENTITY S Name S ExternalID NDataDecl? S? '>'` (external: recorded
    /// as such, never read), `<!ENTITY S '%' S Name S PEDef S? '>'`
    /// (parameter: skipped).
    fn parseEntityDecl(self: *Parser) ParseError!void {
        self.i += "<!ENTITY".len;
        try self.requireWs();
        var parameter = false;
        if (self.peek() == '%') {
            parameter = true;
            self.i += 1;
            try self.requireWs();
        }
        const name = try self.parseNameRaw();
        if (std.mem.findScalar(u8, name, ':') != null) return error.NamespaceError;
        try self.requireWs();
        const q = self.peek() orelse return error.UnexpectedEof;
        var value: ?[]const u8 = null;
        if (q == '"' or q == '\'') {
            self.i += 1;
            const start = self.i;
            const close = std.mem.findScalarPos(u8, self.src, start, q) orelse return error.UnexpectedEof;
            const raw = self.src[start..close];
            self.i = close + 1;
            // Both kinds are read: a `%name;` inside the value of ANY entity
            // declaration in the internal subset is refused (XML 1.0 4.1 WFC
            // "PEs in Internal Subset"), as libxml2 and expat do.
            const v = try self.entityValue(raw);
            if (!parameter) value = v;
        } else {
            // ExternalID ('SYSTEM' literal | 'PUBLIC' literal literal), maybe
            // NDATA name: skipped to '>' with quote awareness. Not fetched.
            var quote: ?u8 = null;
            while (true) {
                if (self.eof()) return error.UnexpectedEof;
                const cc = self.src[self.i];
                if (quote) |qq| {
                    if (cc == qq) quote = null;
                } else if (cc == '"' or cc == '\'') {
                    quote = cc;
                } else if (cc == '>') break;
                self.i += 1;
            }
        }
        self.skipWs();
        if (self.peek() != '>') return error.UnexpectedChar;
        self.i += 1;
        if (parameter) return;
        // XML §4.6: the predefined five may be (re)declared; the built-in
        // meaning stays. XML §4.2: the first declaration of a name binds.
        if (predefinedEntity(name) != null) return;
        const gop = try self.entities.getOrPutContext(self.a, name, .{ .key = self.key });
        if (!gop.found_existing) gop.value_ptr.* = value;
    }

    /// An EntityValue's replacement text (XML §4.5): character references
    /// expanded now, general entity references kept for expansion at use,
    /// a parameter-entity reference refused (not allowed inside a markup
    /// declaration of the internal subset).
    fn entityValue(self: *Parser, raw: []const u8) ParseError![]const u8 {
        try self.validateChars(raw);
        const lit = try normalizeLineEndings(self.a, raw);
        var out: std.ArrayList(u8) = .empty;
        var k: usize = 0;
        while (k < lit.len) {
            const c = lit[k];
            if (c == '%') return error.UnsupportedEntity;
            if (c == '&') {
                const semi = std.mem.findScalarPos(u8, lit, k + 1, ';') orelse return error.UndefinedEntity;
                const ref = lit[k + 1 .. semi];
                if (ref.len == 0) return error.UndefinedEntity;
                if (ref[0] == '#') {
                    try appendCodepoint(self.a, &out, try charRefValue(ref));
                } else {
                    // A general entity reference must at least be a Name.
                    _ = try nameLen(ref);
                    try out.appendSlice(self.a, lit[k .. semi + 1]);
                }
                k = semi + 1;
            } else {
                try out.append(self.a, c);
                k += 1;
            }
        }
        return out.toOwnedSlice(self.a);
    }

    /// Expand entity `name`'s replacement text into `out`, recursively.
    /// `in_attr`: XML §3.3.3 — white space in replacement text becomes a
    /// space, and `<` is not allowed. In content, `<` would be markup, which
    /// this text-only expander refuses.
    fn expandEntity(self: *Parser, name: []const u8, out: *std.ArrayList(u8), in_attr: bool, depth: u8, chain: *[16][]const u8) ParseError!void {
        const entry = self.entities.getContext(name, .{ .key = self.key }) orelse return error.UndefinedEntity;
        // Every reference costs at least one unit of the budget, even one
        // whose replacement text is empty: otherwise ten levels of ten
        // references to "" are 10^10 expansions that charge nothing.
        try self.chargeEntity(1);
        const text = entry orelse return error.UnsupportedEntity; // external
        if (depth >= self.opts.max_entity_depth or depth >= chain.len) return error.EntityLimit;
        for (chain[0..depth]) |n| if (std.mem.eql(u8, n, name)) return error.EntityLoop;
        chain[depth] = name;
        var k: usize = 0;
        while (k < text.len) {
            const c = text[k];
            if (c == '<') return if (in_attr) error.UnexpectedChar else error.UnsupportedEntity;
            if (c == '&') {
                const semi = std.mem.findScalarPos(u8, text, k + 1, ';') orelse return error.UndefinedEntity;
                const ref = text[k + 1 .. semi];
                if (ref.len == 0) return error.UndefinedEntity;
                if (ref[0] == '#') {
                    try self.chargeEntity(4);
                    try appendCodepoint(self.a, out, try charRefValue(ref));
                } else if (predefinedEntity(ref)) |ch| {
                    try self.chargeEntity(1);
                    try out.append(self.a, ch);
                } else {
                    try self.expandEntity(ref, out, in_attr, depth + 1, chain);
                }
                k = semi + 1;
                continue;
            }
            try self.chargeEntity(1);
            try out.append(self.a, if (in_attr and (c == '\t' or c == '\n' or c == '\r')) ' ' else c);
            k += 1;
        }
    }

    fn chargeEntity(self: *Parser, n: usize) ParseError!void {
        self.entity_bytes += n;
        if (self.entity_bytes > self.opts.max_entity_expansion) return error.EntityLimit;
    }

    // ── comment / PI / CDATA ────────────────────────────────────────────────
    fn parseComment(self: *Parser) ParseError!Child {
        try self.countNode();
        const start = self.i;
        self.i += "<!--".len;
        const body_start = self.i;
        while (self.i + 2 < self.src.len) : (self.i += 1) {
            if (self.src[self.i] == '-' and self.src[self.i + 1] == '-') {
                // "--" may only appear as the closing "-->".
                if (self.src[self.i + 2] != '>') return error.MalformedComment;
                const body = self.src[body_start..self.i];
                try self.validateChars(body);
                const normalized = try normalizeLineEndings(self.a, body);
                self.i += 3; // -->
                return .{ .content = .{ .comment = normalized }, .span = .{ .start = start, .end = self.i } };
            }
        }
        return error.MalformedComment;
    }

    fn parsePi(self: *Parser) ParseError!Child {
        try self.countNode();
        const start = self.i;
        self.i += 1; // '?'  (we entered at '<', so consume '<?')
        self.i += 1;
        const target = try self.parsePiTarget();
        var data: []const u8 = "";
        if (!self.starts("?>")) {
            try self.requireWs();
            const ds = self.i;
            while (self.i + 1 < self.src.len and !(self.src[self.i] == '?' and self.src[self.i + 1] == '>')) self.i += 1;
            if (self.i + 1 >= self.src.len) return error.MalformedPI;
            const raw_data = self.src[ds..self.i];
            try self.validateChars(raw_data);
            data = try normalizeLineEndings(self.a, raw_data);
        }
        if (!self.starts("?>")) return error.MalformedPI;
        self.i += 2;
        return .{ .content = .{ .pi = .{ .target = target, .data = data } }, .span = .{ .start = start, .end = self.i } };
    }

    /// A PI's target: a Name with no colon that is not `xml`.
    pub fn parsePiTarget(self: *Parser) ParseError![]const u8 {
        const target = try self.parseNameRaw();
        if (asciiEqualIgnoreCase(target, "xml")) return error.MalformedPI; // reserved
        // Namespaces in XML 1.0 §7 "Conformance of Documents", verbatim:
        // "It follows that in a namespace-well-formed document: ... No entity
        // names, processing instruction targets, or notation names contain any
        // colons." (Audit BD-26: cited as "Section 8 (Namespace Constraints)"
        // before — §8 is "Conformance of Processors", and the rule is a
        // consequence stated in §7, not a named Namespace Constraint.)
        // This module always applies namespace
        // processing, so this NSC is enforced unconditionally (xmlconf
        // rmt-ns10-042, errata NE08).
        if (std.mem.findScalar(u8, target, ':') != null) return error.NamespaceError;
        return target;
    }

    fn parseCData(self: *Parser) ParseError!void {
        try self.countNode();
        const start = self.i;
        self.i += "<![CDATA[".len;
        const body_start = self.i;
        // The loop runs exactly while a 3-byte "]]>" read at `self.i` is
        // in bounds — one guard, not three overlapping reformulations of
        // it (the previous shape mixed a `+ 1`-fudged outer bound with two
        // more bound checks and a separate inner `break`, which read as
        // safe but was one edit away from an OOB slice).
        while (self.i + 3 <= self.src.len) : (self.i += 1) {
            if (std.mem.eql(u8, self.src[self.i .. self.i + 3], "]]>")) {
                const body = self.src[body_start..self.i];
                try self.validateChars(body);
                // XML 1.0 §2.11 normalizes line ends in the whole entity, CDATA
                // sections included (libxml2 does too); keeping the CR changed the
                // infoset xmldsig's C14N digests.
                const normalized = try normalizeLineEndings(self.a, body);
                self.i += 3;
                var top = &self.stack.items[self.stack.items.len - 1];
                try top.children.append(self.a, .{ .content = .{ .cdata = normalized }, .span = .{ .start = start, .end = self.i } });
                return;
            }
        }
        return error.MalformedCData;
    }

    // ── text / character data ───────────────────────────────────────────────
    fn parseText(self: *Parser) ParseError!void {
        const start = self.i;
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.a);
        while (self.i < self.src.len and self.src[self.i] != '<') {
            const c = self.src[self.i];
            if (c == '&') {
                try self.decodeReference(&out);
            } else if (c == ']' and self.starts("]]>")) {
                // Literal "]]>" is forbidden in character data (XML §2.4).
                return error.MalformedCData;
            } else if (c == '\r') {
                // Line-ending normalization: \r\n and \r → \n.
                try out.append(self.a, '\n');
                self.i += 1;
                if (self.i < self.src.len and self.src[self.i] == '\n') self.i += 1;
            } else if (c < 0x80) {
                if (c < 0x20 and c != '\t' and c != '\n') return error.InvalidCharacter;
                try out.append(self.a, c);
                self.i += 1;
            } else {
                // Multi-byte UTF-8: the whole source was already validated as
                // well-formed UTF-8 (parse()'s utf8ValidateSlice), but that
                // says nothing about the XML Char production itself, which
                // additionally excludes the Unicode noncharacters #xFFFE and
                // #xFFFF (xmlconf not-wf-sa-166/167/171-174: a LITERAL
                // (non-charref) #xFFFF/#xFFFE in content must still be
                // rejected, same as the already-enforced numeric-charref
                // path in decodeReference/isXmlChar).
                const len = std.unicode.utf8ByteSequenceLength(c) catch return error.InvalidCharacter;
                if (self.i + len > self.src.len) return error.InvalidCharacter;
                const seq = self.src[self.i .. self.i + len];
                const cp = std.unicode.utf8Decode(seq) catch return error.InvalidCharacter;
                if (!isXmlChar(cp)) return error.InvalidCharacter;
                try out.appendSlice(self.a, seq);
                self.i += len;
            }
        }
        const text = try out.toOwnedSlice(self.a);
        var top = &self.stack.items[self.stack.items.len - 1];
        try top.children.append(self.a, .{ .content = .{ .text = text }, .span = .{ .start = start, .end = self.i } });
    }

    /// Decode `&...;` at self.i into `out`. Only the 5 predefined entities and
    /// numeric character references are supported — any other name fails with
    /// error.UndefinedEntity (this is what makes user-defined entities, and
    /// therefore billion-laughs and external-entity XXE, impossible).
    fn decodeReference(self: *Parser, out: *std.ArrayList(u8)) ParseError!void {
        return self.decodeReferenceIn(out, false);
    }

    fn decodeReferenceIn(self: *Parser, out: *std.ArrayList(u8), in_attr: bool) ParseError!void {
        std.debug.assert(self.src[self.i] == '&');
        const semi = std.mem.findScalarPos(u8, self.src, self.i + 1, ';') orelse return error.UndefinedEntity;
        const name = self.src[self.i + 1 .. semi];
        if (name.len == 0) return error.UndefinedEntity;
        if (name[0] != '#' and predefinedEntity(name) == null and self.opts.doctype == .internal_entities) {
            var chain: [16][]const u8 = undefined;
            try self.expandEntity(name, out, in_attr, 0, &chain);
            self.i = semi + 1;
            return;
        }
        if (name[0] == '#') {
            try appendCodepoint(self.a, out, try charRefValue(name));
        } else {
            try out.append(self.a, predefinedEntity(name) orelse return error.UndefinedEntity);
        }
        self.i = semi + 1;
    }

    /// The breadth guard, for every node that is not text: see
    /// `Options.max_elements`.
    fn countNode(self: *Parser) ParseError!void {
        self.n_nodes += 1;
        if (self.n_nodes > self.opts.max_elements) return error.TooManyElements;
    }

    // ── start tag ───────────────────────────────────────────────────────────
    fn parseStartTag(self: *Parser, root: *?*Element) ParseError!void {
        const start = self.i;
        self.i += 1; // '<'
        const name = try self.parseName();

        // depth guard (root = depth 1)
        if (self.stack.items.len + 1 > self.opts.max_depth) return error.MaxDepthExceeded;
        // `max_depth` says nothing about breadth.
        try self.countNode();

        var raw: std.ArrayList(RawAttr) = .empty;
        defer raw.deinit(self.a);
        try self.parseRawAttrs(self.a, &raw);

        const el = try self.a.create(Element);

        var ns_decls: std.ArrayList(NsDecl) = .empty;
        var attrs: std.ArrayList(Attribute) = .empty;
        try self.splitAttrs(self.a, raw.items, &ns_decls, &attrs);

        el.* = .{
            .prefix = name.prefix,
            .local = name.local,
            .uri = "",
            .ns_decls = try ns_decls.toOwnedSlice(self.a),
            .attributes = &.{},
            .children = &.{},
            .parent = if (self.stack.items.len != 0) self.stack.items[self.stack.items.len - 1].el else null,
            .span = .{ .start = start, .end = 0 },
        };

        // Link this element into the namespace scope chain BEFORE resolving
        // anything: `resolveNs` reads it, and both the parser and every
        // downstream consumer (`c14n` calls it once per attribute) then pay
        // O(declaring ancestors) instead of O(decls × depth). See `NsScope`.
        try self.linkNsScope(el);

        // Resolve element namespace.
        if (std.mem.eql(u8, name.prefix, "xmlns")) return error.NamespaceError;
        var probes: usize = 0;
        el.uri = el.resolveNsCounted(name.prefix, &probes) orelse return error.UndeclaredNamespacePrefix;
        self.countCompares(probes);

        // Resolve attribute namespaces; unprefixed attr → no namespace. With
        // the scope chain in place this is O(attrs), not the O(attrs × decls)
        // it used to be — the indexing lives in `resolveNs` now, so there is
        // one implementation of the precedence rules rather than two.
        //
        // The real probe count is folded into `dup_compares` rather than a
        // flat 1 per attribute: this loop is one of the three sites that
        // test's linear bound is written about, and charging it a constant
        // would make the bound blind to exactly the regression it exists to
        // catch.
        for (attrs.items) |*at| {
            if (at.prefix.len == 0) {
                at.uri = "";
            } else if (std.mem.eql(u8, at.prefix, "xmlns")) {
                return error.NamespaceError;
            } else {
                probes = 0;
                at.uri = el.resolveNsCounted(at.prefix, &probes) orelse return error.UndeclaredNamespacePrefix;
                self.countCompares(probes);
            }
        }
        try self.checkDuplicateAttrs(attrs.items);
        el.attributes = try attrs.toOwnedSlice(self.a);

        // Register ID-typed attributes for getElementById.
        try self.registerIds(el);

        // Self-closing or open?
        if (try self.parseTagEnd()) {
            el.span.end = self.i;
            try self.attachFinished(el, root);
        } else {
            try self.stack.append(self.a, .{ .el = el, .children = .empty });
        }
    }

    /// The `>` or `/>` that `parseRawAttrs` stopped at. True: an empty element.
    pub fn parseTagEnd(self: *Parser) ParseError!bool {
        const c = self.peek() orelse return error.UnexpectedEof;
        const empty = c == '/';
        if (empty) {
            self.i += 1;
            if (self.peek() != '>') return error.UnexpectedChar;
        }
        self.i += 1;
        return empty;
    }

    /// The attributes of a start tag (`xmlns` declarations included), up to
    /// its `>` or `/`, which is not consumed.
    pub fn parseRawAttrs(self: *Parser, list_gpa: std.mem.Allocator, raw: *std.ArrayList(RawAttr)) ParseError!void {
        while (true) {
            const before_ws = self.i;
            self.skipWs();
            const c = self.peek() orelse return error.UnexpectedEof;
            if (c == '>' or c == '/') return;
            // XML 1.0 §3.1: `STag ::= '<' Name (S Attribute)* S? '>'` -- each
            // Attribute (including the first) is preceded by *required*
            // whitespace S, not the optional S? that only precedes the closing
            // '>'. `skipWs` above is a no-op on zero bytes of whitespace, so
            // without this check `<a b="1"c="2"/>` silently accepted "c" as a
            // second attribute with none consumed between it and the previous
            // value -- this is the check that actually enforces it, not just
            // the presence of a `skipWs` call.
            if (self.i == before_ws) return error.UnexpectedChar;
            if (raw.items.len >= self.opts.max_attributes) return error.TooManyAttributes;
            const attr_start = self.i;
            const an = try self.parseName();
            self.skipWs();
            if (self.peek() != '=') return error.UnexpectedChar;
            self.i += 1;
            self.skipWs();
            const value = try self.parseAttrValue();
            try raw.append(list_gpa, .{ .name = an, .value = value, .span = .{ .start = attr_start, .end = self.i } });
        }
    }

    /// Split raw attributes into namespace declarations (checked against the
    /// constraints of Namespaces in XML 1.0) and real attributes, whose `uri`
    /// is left "" for the caller to resolve.
    pub fn splitAttrs(self: *Parser, list_gpa: std.mem.Allocator, raw: []const RawAttr, ns_decls: *std.ArrayList(NsDecl), attrs: *std.ArrayList(Attribute)) ParseError!void {
        var seen_ns: keyedhash.StringHashMap(void) = .empty;
        defer seen_ns.deinit(self.a);
        const hash_ns = raw.len > dup_scan_threshold;
        for (raw) |ra| {
            if (ra.name.prefix.len == 0 and std.mem.eql(u8, ra.name.local, "xmlns")) {
                // default namespace declaration
                if (try self.nsAlreadyDeclared(&seen_ns, hash_ns, ns_decls.items, "")) return error.NamespaceError;
                // xmlns="..." — value may be "" (undeclare). May not be the
                // reserved xmlns URI.
                if (std.mem.eql(u8, ra.value, xmlns_ns)) return error.NamespaceError;
                // NSC "Reserved Prefixes and Namespace Names": the XML namespace is
                // bound to `xml` only, never as the default.
                if (std.mem.eql(u8, ra.value, xml_ns)) return error.NamespaceError;
                try ns_decls.append(list_gpa, .{ .prefix = "", .uri = ra.value });
            } else if (std.mem.eql(u8, ra.name.prefix, "xmlns")) {
                // prefixed namespace declaration
                const pfx = ra.name.local;
                if (std.mem.eql(u8, pfx, "xmlns")) return error.NamespaceError;
                if (ra.value.len == 0) return error.NamespaceError; // cannot undeclare a prefix in 1.0
                if (std.mem.eql(u8, pfx, "xml")) {
                    if (!std.mem.eql(u8, ra.value, xml_ns)) return error.NamespaceError;
                } else {
                    if (std.mem.eql(u8, ra.value, xml_ns)) return error.NamespaceError; // xml URI reserved
                    if (std.mem.eql(u8, ra.value, xmlns_ns)) return error.NamespaceError;
                }
                if (try self.nsAlreadyDeclared(&seen_ns, hash_ns, ns_decls.items, pfx)) return error.NamespaceError;
                try ns_decls.append(list_gpa, .{ .prefix = pfx, .uri = ra.value });
            } else {
                try attrs.append(list_gpa, .{
                    .prefix = ra.name.prefix,
                    .local = ra.name.local,
                    .uri = "",
                    .value = ra.value,
                    .span = ra.span,
                });
            }
        }
    }

    /// No two attributes share an expanded name (uri, local). O(k) above
    /// `dup_scan_threshold`, direct scan below it — see that constant.
    pub fn checkDuplicateAttrs(self: *Parser, attrs: []const Attribute) ParseError!void {
        if (attrs.len > dup_scan_threshold) {
            var seen: ExpandedName.Set = .empty;
            defer seen.deinit(self.a);
            const ctx: ExpandedName.Context = .{ .key = self.key };
            try seen.ensureTotalCapacityContext(self.a, @intCast(attrs.len), ctx);
            for (attrs) |at| {
                self.countCompare();
                const gop = seen.getOrPutAssumeCapacityContext(.{ .uri = at.uri, .local = at.local }, ctx);
                if (gop.found_existing) return error.DuplicateAttribute;
            }
        } else {
            for (attrs, 0..) |a1, idx| {
                for (attrs[idx + 1 ..]) |a2| {
                    self.countCompare();
                    if (std.mem.eql(u8, a1.uri, a2.uri) and std.mem.eql(u8, a1.local, a2.local)) {
                        return error.DuplicateAttribute;
                    }
                }
            }
        }
    }

    /// Attach the namespace scope in force at `el`. An element that declares
    /// nothing shares its parent's scope — no allocation, and the parent-axis
    /// walk in `resolveNs` skips it entirely.
    fn linkNsScope(self: *Parser, el: *Element) ParseError!void {
        const outer: ?*const NsScope = if (el.parent) |p| p.ns_scope else null;
        if (el.ns_decls.len == 0) {
            el.ns_scope = outer orelse &empty_ns_scope;
            return;
        }
        const s = try self.a.create(NsScope);
        s.* = .{ .decls = el.ns_decls, .index = null, .outer = outer };
        if (el.ns_decls.len > dup_scan_threshold) {
            const ix = try self.a.create(NsScope.PrefixIndex);
            var map: keyedhash.StringHashMap([]const u8) = .empty;
            const ctx: keyedhash.StringContext = .{ .key = self.key };
            try map.ensureTotalCapacityContext(self.a, @intCast(el.ns_decls.len), ctx);
            // A prefix declared twice on one element was rejected above, so
            // there is exactly one entry per prefix and no first-wins tie.
            for (el.ns_decls) |d| map.putAssumeCapacityContext(d.prefix, d.uri, ctx);
            ix.* = map.promoteContext(.failing, ctx);
            s.index = ix;
        }
        el.ns_scope = s;
    }

    fn registerIds(self: *Parser, el: *Element) ParseError!void {
        for (el.attributes) |at| {
            var is_id = false;
            if (std.mem.eql(u8, at.uri, xml_ns) and std.mem.eql(u8, at.local, "id")) {
                is_id = true;
            } else if (at.uri.len == 0) {
                for (self.opts.id_attr_names) |nm| {
                    if (std.mem.eql(u8, at.local, nm)) {
                        is_id = true;
                        break;
                    }
                }
            }
            if (!is_id) continue;
            const gop = try self.ids.getOrPutContext(self.a, at.value, .{ .key = self.key });
            if (gop.found_existing) return error.DuplicateId;
            gop.value_ptr.* = el;
        }
    }

    // ── end tag ─────────────────────────────────────────────────────────────
    fn parseEndTag(self: *Parser, root: *?*Element) ParseError!void {
        const name = try self.parseEndTagName();
        if (self.stack.items.len == 0) return error.MismatchedTag;
        var top = self.stack.items[self.stack.items.len - 1];
        if (!std.mem.eql(u8, top.el.prefix, name.prefix) or !std.mem.eql(u8, top.el.local, name.local)) {
            return error.MismatchedTag;
        }
        _ = self.stack.pop();
        top.el.children = try top.children.toOwnedSlice(self.a);
        top.el.span.end = self.i;
        try self.attachFinished(top.el, root);
    }

    /// `</name S? >`, the whole tag.
    pub fn parseEndTagName(self: *Parser) ParseError!Name {
        self.i += 2; // '</'
        const name = try self.parseName();
        self.skipWs();
        if (self.peek() != '>') return error.UnexpectedChar;
        self.i += 1;
        return name;
    }

    // Attach a finished element to its parent (or record it as the root).
    fn attachFinished(self: *Parser, el: *Element, root: *?*Element) ParseError!void {
        if (self.stack.items.len == 0) {
            if (root.* != null) return error.MultipleRootElements;
            root.* = el;
        } else {
            var top = &self.stack.items[self.stack.items.len - 1];
            try top.children.append(self.a, .{ .content = .{ .element = el }, .span = el.span });
        }
    }

    // ── names & attribute values ────────────────────────────────────────────
    pub const RawAttr = struct { name: Name, value: []const u8, span: Span };

    pub fn parseName(self: *Parser) ParseError!Name {
        const raw = try self.parseNameRaw();
        // Split on a single colon (QName, Namespaces in XML 1.0 [7]). Zero or
        // one colon allowed; both parts must be an NCName when it is present.
        if (std.mem.findScalar(u8, raw, ':')) |ci| {
            const prefix = raw[0..ci];
            const local = raw[ci + 1 ..];
            if (prefix.len == 0 or local.len == 0) return error.InvalidName;
            if (std.mem.findScalar(u8, local, ':') != null) return error.InvalidName;
            // [4] NCName: the local part starts like a Name of its own, so
            // `a:1b` is no QName. `parseNameRaw` has decoded these bytes.
            const len = std.unicode.utf8ByteSequenceLength(local[0]) catch return error.InvalidName;
            const first = std.unicode.utf8Decode(local[0..len]) catch return error.InvalidName;
            if (!isNameStartChar(first)) return error.InvalidName;
            return .{ .prefix = prefix, .local = local };
        }
        return .{ .prefix = "", .local = raw };
    }

    pub fn parseNameRaw(self: *Parser) ParseError![]const u8 {
        const start = self.i;
        {
            const c0 = self.peek() orelse return error.UnexpectedEof;
            if (c0 < 0x80) {
                if (!isNameStartChar(c0)) return error.InvalidName;
                self.i += 1;
            } else {
                // Decode rather than accept any byte >= 0x80 as-is: the source
                // was already checked as well-formed UTF-8 as a WHOLE (see
                // `parseCounted`'s `utf8ValidateSlice`), but that is a single
                // point of enforcement this function used to depend on
                // entirely without any decode of its own (audit A1 audit F9
                // sub-finding M16) -- and, independently of well-formedness,
                // a validly-encoded non-ASCII codepoint still has to fall
                // inside the real NameStartChar ranges, not just be "some
                // byte >= 0x80" (audit A1 audit F4).
                const len = std.unicode.utf8ByteSequenceLength(c0) catch return error.InvalidName;
                if (self.i + len > self.src.len) return error.InvalidName;
                const cp = std.unicode.utf8Decode(self.src[self.i .. self.i + len]) catch return error.InvalidName;
                if (!isNameStartChar(cp)) return error.InvalidName;
                self.i += len;
            }
        }
        while (self.i < self.src.len) {
            const c = self.src[self.i];
            if (c < 0x80) {
                if (!isNameChar(c)) break;
                self.i += 1;
            } else {
                const len = std.unicode.utf8ByteSequenceLength(c) catch break;
                if (self.i + len > self.src.len) break;
                const cp = std.unicode.utf8Decode(self.src[self.i .. self.i + len]) catch break;
                if (!isNameChar(cp)) break;
                self.i += len;
            }
        }
        const name = self.src[start..self.i];
        if (name.len > self.opts.max_name_len) return error.NameTooLong;
        return name;
    }

    fn parseAttrValue(self: *Parser) ParseError![]const u8 {
        const q = self.peek() orelse return error.UnexpectedEof;
        if (q != '"' and q != '\'') return error.UnexpectedChar;
        self.i += 1;
        if (self.borrow_values) {
            var end = self.i;
            while (end < self.src.len and plain_value[self.src[end]]) end += 1;
            if (end < self.src.len and self.src[end] == q) {
                defer self.i = end + 1;
                return self.src[self.i..end];
            }
        }
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.a);
        while (self.i < self.src.len and self.src[self.i] != q) {
            const c = self.src[self.i];
            if (c == '<') return error.UnexpectedChar; // '<' illegal in attr value
            if (c == '&') {
                try self.decodeReferenceIn(&out, true);
            } else if (c == '\t' or c == '\n') {
                // Attribute-value normalization: literal whitespace → space.
                try out.append(self.a, ' ');
                self.i += 1;
            } else if (c == '\r') {
                // \r and \r\n normalize to a single space (line-ending then ws
                // normalization; the ref-introduced case is handled above).
                try out.append(self.a, ' ');
                self.i += 1;
                if (self.i < self.src.len and self.src[self.i] == '\n') self.i += 1;
            } else if (c < 0x80) {
                if (c < 0x20) return error.InvalidCharacter;
                try out.append(self.a, c);
                self.i += 1;
            } else {
                // See parseText's identical branch: a well-formed-UTF-8 byte
                // sequence can still decode to a codepoint the XML Char
                // production forbids (#xFFFE, #xFFFF).
                const len = std.unicode.utf8ByteSequenceLength(c) catch return error.InvalidCharacter;
                if (self.i + len > self.src.len) return error.InvalidCharacter;
                const seq = self.src[self.i .. self.i + len];
                const cp = std.unicode.utf8Decode(seq) catch return error.InvalidCharacter;
                if (!isXmlChar(cp)) return error.InvalidCharacter;
                try out.appendSlice(self.a, seq);
                self.i += len;
            }
        }
        if (self.eof()) return error.UnexpectedEof;
        self.i += 1; // closing quote
        return out.toOwnedSlice(self.a);
    }

    /// XML 1.0 §2.11: a conforming processor MUST behave as if every literal
    /// "\r\n" and every remaining literal "\r" in the entity were replaced by
    /// a single "\n", BEFORE any other processing. `parseText`/`parseAttrValue`
    /// already normalize inline as they scan; comment and PI bodies used to
    /// carry a raw "\r" straight through (audit A1 audit F3) -- reachable
    /// downstream through xmldsig's inclusive-with-comments C14N, which reads
    /// straight from these fields and so produced a canonical form one byte
    /// off from libxml2 for any document with a CR inside a comment or PI.
    /// Allocates only when the body actually contains a `\r`, so the common
    /// case (none) still returns the original slice unchanged.
    fn normalizeLineEndings(a: std.mem.Allocator, s: []const u8) std.mem.Allocator.Error![]const u8 {
        if (std.mem.findScalar(u8, s, '\r') == null) return s;
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(a);
        var idx: usize = 0;
        while (idx < s.len) {
            const c = s[idx];
            if (c == '\r') {
                try out.append(a, '\n');
                idx += 1;
                if (idx < s.len and s[idx] == '\n') idx += 1;
            } else {
                try out.append(a, c);
                idx += 1;
            }
        }
        return out.toOwnedSlice(a);
    }

    fn validateChars(self: *Parser, s: []const u8) ParseError!void {
        _ = self;
        // Reject control chars other than tab/LF/CR, and Unicode
        // noncharacters #xFFFE/#xFFFF, in comment/PI/CDATA bodies (XML Char
        // production, XML §2.2).
        var idx: usize = 0;
        while (idx < s.len) {
            const c = s[idx];
            if (c < 0x80) {
                if (c < 0x20 and c != '\t' and c != '\n' and c != '\r') return error.InvalidCharacter;
                idx += 1;
            } else {
                const len = std.unicode.utf8ByteSequenceLength(c) catch return error.InvalidCharacter;
                if (idx + len > s.len) return error.InvalidCharacter;
                const cp = std.unicode.utf8Decode(s[idx .. idx + len]) catch return error.InvalidCharacter;
                if (!isXmlChar(cp)) return error.InvalidCharacter;
                idx += len;
            }
        }
    }
};

/// The bytes that stand for themselves in an attribute value (either quote).
const plain_value: [256]bool = blk: {
    var t: [256]bool = @splat(false);
    for (0x20..0x80) |c| t[c] = c != '<' and c != '&' and c != '"' and c != '\'';
    break :blk t;
};

// ── byte helpers ────────────────────────────────────────────────────────────

fn isWs(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\r' or c == '\n';
}

/// XML 1.0 (5th ed.) NameStartChar production, verbatim:
///   ":" | [A-Z] | "_" | [a-z] | [#xC0-#xD6] | [#xD8-#xF6] | [#xF8-#x2FF] |
///   [#x370-#x37D] | [#x37F-#x1FFF] | [#x200C-#x200D] | [#x2070-#x218F] |
///   [#x2C00-#x2FEF] | [#x3001-#xD7FF] | [#xF900-#xFDCF] | [#xFDF0-#xFFFD] |
///   [#x10000-#xEFFFF]
/// Takes a decoded codepoint, not a raw byte -- see `parseNameRaw`, which
/// used to accept ANY byte >= 0x80 here without decoding at all (audit
/// A1 audit F4, F9 sub-finding M16).
pub fn isNameStartChar(cp: u32) bool {
    return switch (cp) {
        ':', 'A'...'Z', '_', 'a'...'z' => true,
        0xC0...0xD6, 0xD8...0xF6, 0xF8...0x2FF, 0x370...0x37D, 0x37F...0x1FFF, 0x200C...0x200D, 0x2070...0x218F, 0x2C00...0x2FEF, 0x3001...0xD7FF, 0xF900...0xFDCF, 0xFDF0...0xFFFD, 0x10000...0xEFFFF => true,
        else => false,
    };
}

/// NameChar ::= NameStartChar | "-" | "." | [0-9] | #xB7 | [#x0300-#x036F] |
/// [#x203F-#x2040]
pub fn isNameChar(cp: u32) bool {
    if (isNameStartChar(cp)) return true;
    return switch (cp) {
        '-', '.', '0'...'9', 0xB7, 0x300...0x36F, 0x203F, 0x2040 => true,
        else => false,
    };
}

/// Finds the end of a DOCTYPE declaration, one byte at a time, starting after
/// the root's name; nothing in it is interpreted.
///
/// Quotes and comments are tracked for the ENTIRE declaration: a `>` in a
/// SYSTEM/PUBLIC literal (`SYSTEM "a>b"`, audit A1 audit F10) does not end it, and a
/// `]` in a literal or comment (`<!ENTITY rsqb "]">`, xmlconf
/// valid-sa-114/117/118) does not end the internal subset.
const DoctypeSkip = struct {
    in_subset: bool = false,
    /// The delimiter of the literal we are in, else 0.
    quote: u8 = 0,
    in_comment: bool = false,
    /// How much of `<!--` (outside a comment) or `--` (inside) was just seen.
    seen: u8 = 0,

    /// Not in a literal or a comment.
    fn outside(self: DoctypeSkip) bool {
        return self.quote == 0 and !self.in_comment;
    }

    /// True when `c` is the `>` that ends the declaration.
    pub fn push(self: *DoctypeSkip, c: u8) ParseError!bool {
        if (self.quote != 0) {
            if (c == self.quote) self.quote = 0;
            return false;
        }
        if (self.in_comment) {
            if (c == '-') {
                self.seen = @min(self.seen + 1, 2);
            } else {
                if (c == '>' and self.seen == 2) self.in_comment = false;
                self.seen = 0;
            }
            return false;
        }
        const open = "<!--";
        if (c == open[self.seen]) {
            self.seen += 1;
            if (self.seen == open.len) {
                self.in_comment = true;
                self.seen = 0;
            }
            return false;
        }
        self.seen = @intFromBool(c == '<');
        switch (c) {
            '"', '\'' => self.quote = c,
            '[' => self.in_subset = true,
            ']' => {
                // A `]` with no open `[`.
                if (!self.in_subset) return error.UnexpectedChar;
                self.in_subset = false;
            },
            '>' => return !self.in_subset,
            else => {},
        }
        return false;
    }
};

fn predefinedEntity(name: []const u8) ?u8 {
    if (std.mem.eql(u8, name, "lt")) return '<';
    if (std.mem.eql(u8, name, "gt")) return '>';
    if (std.mem.eql(u8, name, "amp")) return '&';
    if (std.mem.eql(u8, name, "apos")) return '\'';
    if (std.mem.eql(u8, name, "quot")) return '"';
    return null;
}

/// The value of a character reference, one character of its body at a time.
/// CharRef ::= '&#' [0-9]+ ';' | '&#x' [0-9a-fA-F]+ ';' -- the 'x' is
/// lowercase only; '&#X41;' is not-wf (xmlconf not-wf-sa-093).
const CharRef = struct {
    cp: u32 = 0,
    hex: bool = false,
    digits: bool = false,

    /// The next character after `&#`, the `;` excluded.
    pub fn push(self: *CharRef, c: u8) ParseError!void {
        if (c == 'x' and !self.hex and !self.digits) {
            self.hex = true;
            return;
        }
        const base: u32 = if (self.hex) 16 else 10;
        const v = hexVal(c) orelse return error.InvalidCharRef;
        if (v >= base) return error.InvalidCharRef;
        // `cp` is at most 0x10FFFF here, so this cannot overflow.
        self.cp = self.cp * base + v;
        if (self.cp > 0x10FFFF) return error.InvalidCharRef;
        self.digits = true;
    }

    /// The code point, once the `;` is reached.
    pub fn finish(self: CharRef) ParseError!u21 {
        // No digits at all leave U+0000, which is no `Char`.
        if (!isXmlChar(self.cp)) return error.InvalidCharRef;
        return @intCast(self.cp);
    }
};

/// The code point of a character reference body (`#65`, `#x41`).
fn charRefValue(ref: []const u8) ParseError!u21 {
    var r: CharRef = .{};
    for (ref[1..]) |c| try r.push(c);
    return r.finish();
}

fn appendCodepoint(a: std.mem.Allocator, out: *std.ArrayList(u8), cp: u21) ParseError!void {
    var buf: [4]u8 = undefined;
    const n = std.unicode.utf8Encode(cp, &buf) catch return error.InvalidCharRef;
    try out.appendSlice(a, buf[0..n]);
}

/// Length of the XML Name at the start of `s` if `s` is exactly one Name.
fn nameLen(s: []const u8) ParseError!usize {
    var view = std.unicode.Utf8View.init(s) catch return error.InvalidName;
    var it = view.iterator();
    const first = it.nextCodepoint() orelse return error.InvalidName;
    if (!isNameStartChar(first)) return error.InvalidName;
    while (it.nextCodepoint()) |cp| if (!isNameChar(cp)) return error.InvalidName;
    return s.len;
}

fn hexVal(c: u8) ?u32 {
    const d = std.fmt.charToDigit(c, 16) catch return null;
    return d;
}

/// XML 1.0 `Char`: the code points a document may contain.
pub fn isXmlChar(cp: u32) bool {
    return cp == 0x9 or cp == 0xA or cp == 0xD or
        (cp >= 0x20 and cp <= 0xD7FF) or
        (cp >= 0xE000 and cp <= 0xFFFD) or
        (cp >= 0x10000 and cp <= 0x10FFFF);
}

const asciiEqualIgnoreCase = std.ascii.eqlIgnoreCase;

// ── writer ──────────────────────────────────────────────────────────────────

/// XML output: a push `Writer` and tree serialization (`writer.zig`).
pub const writer = @import("writer.zig");
pub const Writer = writer.Writer;
pub const WriteError = writer.Error;
pub const writeDocument = writer.writeDocument;
pub const writeElement = writer.writeElement;

// ── pull reader ─────────────────────────────────────────────────────────────

/// A pull reader over a `std.Io.Reader`, for documents too large for a tree
/// (`reader.zig`).
pub const reader = @import("reader.zig");
pub const Reader = reader.Reader;

/// The grammar `reader.zig` shares with the tree parser. Not part of the API.
pub const internal = struct {
    pub const TagParser = Parser;
    pub const Reference = CharRef;
    pub const DoctypeEnd = DoctypeSkip;
    pub const entity = predefinedEntity;
    pub const whitespace = isWs;
    pub const encodingOf = detectEncoding;
};

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

test {
    _ = writer;
    _ = @import("core_test.zig");
    _ = @import("reader_test.zig");
    _ = @import("boundary_test.zig");
    _ = @import("fuzz_test.zig");
}

test "smoke: minimal document" {
    var doc = try parse(testing.allocator, "<root/>", .{});
    defer doc.deinit();
    try testing.expectEqualStrings("root", doc.root.local);
    try testing.expectEqual(@as(usize, 0), doc.root.children.len);
}

test "W3C valid: nested elements, attributes, document order" {
    const src =
        \\<?xml version="1.0" encoding="UTF-8"?>
        \\<catalog><book id="b1"><title>Zig</title><price>0</price></book></catalog>
    ;
    var doc = try parse(testing.allocator, src, .{});
    defer doc.deinit();
    try testing.expectEqualStrings("catalog", doc.root.local);
    const book = doc.root.firstElementChild().?;
    try testing.expectEqualStrings("book", book.local);
    try testing.expectEqualStrings("b1", book.attr("", "id").?);
    // document order preserved: title then price
    var it = book.elementIterator();
    try testing.expectEqualStrings("title", it.next().?.local);
    try testing.expectEqualStrings("price", it.next().?.local);
    try testing.expect(it.next() == null);
    const title = book.firstElementChild().?;
    const txt = try title.textContent(testing.allocator);
    defer testing.allocator.free(txt);
    try testing.expectEqualStrings("Zig", txt);
}

test "namespaces: default, prefixed, scoping, shadowing, resolution" {
    const src =
        \\<a xmlns="urn:d" xmlns:x="urn:x">
        \\  <x:b attr="v" x:attr="w"/>
        \\  <c xmlns="urn:d2"><d/></c>
        \\</a>
    ;
    var doc = try parse(testing.allocator, src, .{});
    defer doc.deinit();
    const a = doc.root;
    try testing.expectEqualStrings("urn:d", a.uri);
    try testing.expectEqualStrings("", a.prefix);

    var it = a.elementIterator();
    const b = it.next().?;
    try testing.expectEqualStrings("x", b.prefix);
    try testing.expectEqualStrings("b", b.local);
    try testing.expectEqualStrings("urn:x", b.uri);
    // unprefixed attribute → NO namespace (not the default)
    try testing.expectEqualStrings("v", b.attr("", "attr").?);
    // prefixed attribute → x namespace
    try testing.expectEqualStrings("w", b.attr("urn:x", "attr").?);

    const c = it.next().?;
    // default namespace shadowed on <c>
    try testing.expectEqualStrings("urn:d2", c.uri);
    const d = c.firstElementChild().?;
    try testing.expectEqualStrings("urn:d2", d.uri);
    // prefix x still in scope inside <c> via inheritance
    try testing.expectEqualStrings("urn:x", d.resolveNs("x").?);
    // default at <d> is d2
    try testing.expectEqualStrings("urn:d2", d.resolveNs("").?);
}

// W2-B/xml-F3: `parseCData`'s old loop bound was three overlapping
// reformulations of "room for a 3-byte read" (a `+1`-fudged outer `while`,
// two more inline checks, and a separate inner `break`) — the audit called
// it "one edit away from an OOB". No existing test ever drove an
// *unterminated* CDATA section at all, so a bound that was off by one in
// either direction would not have been caught. This tries every truncation
// length near the boundary and requires a typed error, never a panic.
test "parseCData: unterminated CDATA is MalformedCData (never a panic) at every truncation length near the boundary" {
    const gpa = testing.allocator;
    var len: usize = 0;
    while (len <= 12) : (len += 1) {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(gpa);
        try buf.appendSlice(gpa, "<doc><![CDATA[");
        var i: usize = 0;
        while (i < len) : (i += 1) try buf.append(gpa, 'x');
        // Deliberately no closing "]]>" (and no "</doc>" either — parseCData
        // must fail on its own bound, not on a later well-formedness check).
        try testing.expectError(error.MalformedCData, parse(gpa, buf.items, .{}));
    }
}

test "infoset fidelity: prefixes, comments, PIs, CDATA, mixed content" {
    const src =
        \\<?pi-before yes?>
        \\<doc xmlns:h="urn:h"><!-- c1 -->text<h:e/>more<![CDATA[<raw> & ]]><?pi inside?></doc>
        \\<?pi-after no?>
    ;
    var doc = try parse(testing.allocator, src, .{});
    defer doc.deinit();
    // prolog & epilog PIs preserved
    try testing.expectEqual(@as(usize, 1), doc.prolog.len);
    try testing.expectEqualStrings("pi-before", doc.prolog[0].content.pi.target);
    try testing.expectEqual(@as(usize, 1), doc.epilog.len);
    try testing.expectEqualStrings("pi-after", doc.epilog[0].content.pi.target);

    // children in document order with kinds preserved
    const kids = doc.root.children;
    try testing.expectEqualStrings(" c1 ", kids[0].content.comment);
    try testing.expectEqualStrings("text", kids[1].content.text);
    try testing.expectEqualStrings("e", kids[2].content.element.local);
    try testing.expectEqualStrings("urn:h", kids[2].content.element.uri);
    try testing.expectEqualStrings("h", kids[2].content.element.prefix); // ORIGINAL prefix kept
    try testing.expectEqualStrings("more", kids[3].content.text);
    try testing.expectEqualStrings("<raw> & ", kids[4].content.cdata); // CDATA verbatim
    try testing.expectEqualStrings("pi", kids[5].content.pi.target);

    // byte span of <h:e/> round-trips to the source
    try testing.expectEqualStrings("<h:e/>", kids[2].span.slice(src));
}

test "entities: predefined + numeric char refs, decimal and hex" {
    var doc = try parse(testing.allocator, "<t>&lt;&amp;&gt;&#65;&#x42;&apos;&quot;</t>", .{});
    defer doc.deinit();
    const txt = try doc.root.textContent(testing.allocator);
    defer testing.allocator.free(txt);
    try testing.expectEqualStrings("<&>AB'\"", txt);
}

test "attribute value normalization: whitespace and refs" {
    var doc = try parse(testing.allocator, "<t a=\"x\ty\nz\" b=\"&#9;\"/>", .{});
    defer doc.deinit();
    // literal tab/newline → space; but a char-ref tab stays a tab
    try testing.expectEqualStrings("x y z", doc.root.attr("", "a").?);
    try testing.expectEqualStrings("\t", doc.root.attr("", "b").?);
}

test "content whitespace preserved: leading + whitespace-only runs (C14N-critical regression)" {
    // Regression: leading/whitespace-only character data INSIDE an element is
    // significant content and must survive verbatim — dropping it breaks XML-DSig
    // canonicalization (the signer's whitespace is part of the signed octets).
    // Document-level inter-element whitespace stays ignored.
    var doc = try parse(testing.allocator, "  <e>\n   text\n</e>  ", .{});
    defer doc.deinit();
    const txt = try doc.root.textContent(testing.allocator);
    defer testing.allocator.free(txt);
    try testing.expectEqualStrings("\n   text\n", txt);
}

test "getElementById + findByAttr" {
    const src =
        \\<r xmlns:xml="http://www.w3.org/XML/1998/namespace">
        \\  <a ID="assertion-1"><b xml:id="inner"/></a>
        \\</r>
    ;
    var doc = try parse(testing.allocator, src, .{});
    defer doc.deinit();
    try testing.expectEqualStrings("a", doc.getElementById("assertion-1").?.local);
    try testing.expectEqualStrings("b", doc.getElementById("inner").?.local); // xml:id
    try testing.expectEqualStrings("a", (try doc.findByAttr(testing.allocator, "", "ID", "assertion-1")).?.local);
    try testing.expect(doc.getElementById("nope") == null);
}

test "inScopeNamespaces returns inherited axis" {
    const src = "<a xmlns:p=\"urn:p\"><b xmlns:q=\"urn:q\"><c/></b></a>";
    var doc = try parse(testing.allocator, src, .{});
    defer doc.deinit();
    const c = doc.root.firstElementChild().?.firstElementChild().?;
    const ns = try c.inScopeNamespaces(testing.allocator);
    defer testing.allocator.free(ns);
    // both p and q are in scope at <c>
    try testing.expectEqual(@as(usize, 2), ns.len);
    var have_p = false;
    var have_q = false;
    for (ns) |d| {
        if (std.mem.eql(u8, d.prefix, "p")) have_p = std.mem.eql(u8, d.uri, "urn:p");
        if (std.mem.eql(u8, d.prefix, "q")) have_q = std.mem.eql(u8, d.uri, "urn:q");
    }
    try testing.expect(have_p and have_q);
}

test "inScopeNamespaces: PIN — exact set and order ahead of the O(k) rewrite" {
    // Pins today's output byte-for-byte (prefix, uri, and position) before
    // `inScopeNamespaces` is rewritten from the O(k^2) `out.items` rescan to
    // a linear seen-set (F1). Covers: nearest-declaration-wins on a repeated
    // prefix ("p" redeclared on <b>), a plain pass-through prefix ("q"), and
    // a default-namespace undeclaration nearer than its declaration ("a"
    // sets a default, <c> undeclares it with xmlns=""). Must still pass,
    // unchanged, after the rewrite — including the undeclared-default entry
    // never being marked "seen", which lets the ancestor's default ("a") show
    // up at position 2 even though the nearer <c> undeclared it; this test
    // intentionally freezes that behaviour rather than judges it, per the
    // fixer brief: "same set, same order". Not filed as a new finding here —
    // out of scope for F1, which is a complexity fix, not a semantics audit.
    const src = "<a xmlns:p=\"urn:p1\" xmlns=\"urn:d1\">" ++
        "<b xmlns:q=\"urn:q\" xmlns:p=\"urn:p2\">" ++
        "<c xmlns=\"\"/>" ++
        "</b></a>";
    var doc = try parse(testing.allocator, src, .{});
    defer doc.deinit();
    const c = doc.root.firstElementChild().?.firstElementChild().?;
    const ns = try c.inScopeNamespaces(testing.allocator);
    defer testing.allocator.free(ns);

    try testing.expectEqual(@as(usize, 3), ns.len);
    try testing.expectEqualStrings("q", ns[0].prefix);
    try testing.expectEqualStrings("urn:q", ns[0].uri);
    try testing.expectEqualStrings("p", ns[1].prefix);
    try testing.expectEqualStrings("urn:p2", ns[1].uri);
    try testing.expectEqualStrings("", ns[2].prefix);
    try testing.expectEqualStrings("urn:d1", ns[2].uri);
}

test "complexity: Element.inScopeNamespaces is O(k) in declaration count, not O(k^2)" {
    // F1 (HIGH): the original body rescanned `out.items` (already-collected
    // declarations) for every declaration on the axis — O(k) work per
    // declaration, O(k^2) total. Reachable pre-authentication: `xmldsig`
    // calls this at the C14N apex, before the signature it canonicalizes for
    // is checked. Measured before this fix (ReleaseFast, single call):
    // 1,024 decls 0.805 ms -> 102,400 decls 6,485 ms, cleanly quadratic
    // (2x input => 4.0-4.7x time).
    //
    // Assert the complexity, not the wall clock, exactly like
    // "complexity: Element.resolveNs is O(1)...": `inScopeNamespacesCounted`
    // reports prefix probes, one per declaration examined, so this pins the
    // class deterministically. Before the fix this assertion fails outright
    // (k=4096 costs ~2^23 probes, not <= 6*k); after it, the seen-set makes
    // each declaration cost O(1) amortized.
    const gpa = testing.allocator;
    const k = 4096;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    try buf.appendSlice(gpa, "<r");
    for (0..k) |i| try buf.print(gpa, " xmlns:p{d}=\"urn:x{d}\"", .{ i, i });
    try buf.appendSlice(gpa, "/>");

    var doc = try parse(gpa, buf.items, .{ .max_attributes = k + 4 });
    defer doc.deinit();

    var probes: usize = 0;
    const ns = try doc.root.inScopeNamespacesCounted(gpa, &probes);
    defer gpa.free(ns);
    try testing.expectEqual(k, ns.len);
    try testing.expect(probes <= 4 * k);
}

// ── W3C-pattern not-well-formed vectors (modeled on xmlconf not-wf/sa) ────────

test "not-wf: mismatched end tag" {
    try testing.expectError(error.MismatchedTag, parse(testing.allocator, "<a></b>", .{}));
}

test "not-wf: end tag matching local name but not prefix is still a mismatch (F9 M27)" {
    // XML §3 EndTag matches the STag by the full (possibly-prefixed) name,
    // never by local name alone -- `parseEndTag` compares both `.prefix` and
    // `.local`. A mutation limiting that comparison to `.local` survived
    // audit A1 audit's mutation sweep untested (F9 M27); this pins it.
    try testing.expectError(
        error.MismatchedTag,
        parse(testing.allocator, "<p:a xmlns:p=\"urn:p\"></a>", .{}),
    );
    try testing.expectError(
        error.MismatchedTag,
        parse(testing.allocator, "<a xmlns:p=\"urn:p\"></p:a>", .{}),
    );
}

test "not-wf: unclosed element" {
    try testing.expectError(error.UnclosedElement, parse(testing.allocator, "<a><b></b>", .{}));
}

test "not-wf: bad nesting overlap" {
    try testing.expectError(error.MismatchedTag, parse(testing.allocator, "<a><b></a></b>", .{}));
}

test "not-wf: duplicate attribute" {
    try testing.expectError(error.DuplicateAttribute, parse(testing.allocator, "<a x=\"1\" x=\"2\"/>", .{}));
}

test "not-wf: literal ']]>' in character data is forbidden (XML sec2.4, F9 M15)" {
    // `parseText`'s guard against a bare "]]>" outside a CDATA section
    // survived audit A1 audit's mutation sweep untested (F9 M15); this pins
    // it, at the start of the text run and after other content.
    try testing.expectError(error.MalformedCData, parse(testing.allocator, "<a>]]></a>", .{}));
    try testing.expectError(error.MalformedCData, parse(testing.allocator, "<a>x]]>y</a>", .{}));
    // The same three bytes ARE legal once actually inside a CDATA section's
    // own delimiters -- this is not a blanket ban on the substring.
    var doc = try parse(testing.allocator, "<a><![CDATA[x]]]]><![CDATA[>y]]></a>", .{});
    defer doc.deinit();
}

test "not-wf: a Name longer than max_name_len is rejected at the boundary (F9 M19)" {
    // `parseNameRaw`'s length guard survived audit A1 audit's mutation sweep
    // untested (F9 M19, "max_name_len doubled and no test noticed"). Pin
    // both sides of the boundary, not just "some long name fails".
    const gpa = testing.allocator;
    const opts: Options = .{ .max_name_len = 8 };
    var ok_buf: [1 + 8]u8 = undefined;
    ok_buf[0] = '<';
    @memset(ok_buf[1..9], 'a');
    var ok_src: [11]u8 = undefined;
    @memcpy(ok_src[0..9], &ok_buf);
    ok_src[9] = '/';
    ok_src[10] = '>';
    var ok = try parse(gpa, &ok_src, opts); // exactly 8 bytes: at the limit
    defer ok.deinit();
    try testing.expectEqualStrings("aaaaaaaa", ok.root.local);

    var over_buf: [1 + 9]u8 = undefined;
    over_buf[0] = '<';
    @memset(over_buf[1..10], 'a');
    var over_src: [12]u8 = undefined;
    @memcpy(over_src[0..10], &over_buf);
    over_src[10] = '/';
    over_src[11] = '>';
    try testing.expectError(error.NameTooLong, parse(gpa, &over_src, opts)); // 9 bytes: one over
}

test "wf: a reserved PI target is reserved in every ASCII case, not just lowercase (F9 M24)" {
    // `parsePi` compares the target with `asciiEqualIgnoreCase(target, "xml")`,
    // not a case-sensitive `eql` -- audit A1 audit's F9 filed this as M24, a
    // surviving mutation ("`<?XML ?>` would pass"), but the case-insensitive
    // compare was already there in the module's first commit (c4dafb09); the
    // gap was in test coverage, not in the parser. Pin every case combination
    // XML Namespaces reserves, and confirm a target that merely STARTS WITH
    // "xml" (not equal to it) is unaffected -- see F7 for that boundary.
    //
    // Placed AFTER the root start tag, not before it: an exact-case
    // "<?xml" at byte 0 of the document is the XML declaration
    // (`parseXmlDecl`, a different code path with its own grammar), not a
    // ordinary PI, so testing the lowercase form at document start would
    // exercise the wrong function entirely.
    const gpa = testing.allocator;
    for ([_][]const u8{ "xml", "xmL", "xMl", "xML", "Xml", "XmL", "XMl", "XML" }) |t| {
        var src_buf: [32]u8 = undefined;
        const src = try std.mem.print(&src_buf, "<a><?{s} d?></a>", .{t});
        try testing.expectError(error.MalformedPI, parse(gpa, src, .{}));
    }
    var doc = try parse(gpa, "<a><?xmlfoo d?></a>", .{}); // NOT reserved: not equal to "xml"
    defer doc.deinit();
}

test "wf: an element may carry more than one distinct ID-typed attribute (F9 M03)" {
    // `registerIds` loops over every attribute and registers each ID-typed
    // one it finds -- it does not stop after the first. Audit A1 audit's F9
    // filed a surviving mutation (M03, "register only the first ID attribute
    // on an element") as untested; this pins that BOTH `xml:id` and a
    // configured `id_attr_names` entry on the SAME element resolve
    // independently, with different values.
    const gpa = testing.allocator;
    var doc = try parse(gpa, "<a xml:id=\"p\" ID=\"q\"><b/></a>", .{});
    defer doc.deinit();
    try testing.expectEqual(doc.root, doc.getElementById("p").?);
    try testing.expectEqual(doc.root, doc.getElementById("q").?);
}

test "not-wf: missing whitespace between attributes (XML 1.0 sec3.1: STag ::= '<' Name (S Attribute)* S? '>')" {
    // Every Attribute, including the first, is preceded by REQUIRED
    // whitespace (S), not the optional S? that precedes only the closing
    // '>'/'/'. libxml2, xmlsec1 and expat all reject this; the xmlconf
    // xmltest sub-suite that would cover it is excluded from this repo's
    // vendored W3C corpus on licensing grounds (see README/SPEC), so this is
    // a hand-written regression instead.
    try testing.expectError(error.UnexpectedChar, parse(testing.allocator, "<a b=\"1\"c=\"2\"/>", .{}));
    // The well-formed sibling must still parse (this is not just "reject
    // everything with two attributes").
    var doc = try parse(testing.allocator, "<a b=\"1\" c=\"2\"/>", .{});
    defer doc.deinit();
}

test "not-wf: undeclared entity" {
    try testing.expectError(error.UndefinedEntity, parse(testing.allocator, "<a>&undefined;</a>", .{}));
}

test "not-wf: raw < in text" {
    // A bare '<' in content starts a tag; the following space is not a valid
    // name start, so the document is rejected (well-formedness violated).
    try testing.expectError(error.InvalidName, parse(testing.allocator, "<a>a < b</a>", .{}));
}

test "not-wf: no root element" {
    try testing.expectError(error.NoRootElement, parse(testing.allocator, "<!-- only a comment -->", .{}));
}

test "not-wf: multiple root elements" {
    try testing.expectError(error.MultipleRootElements, parse(testing.allocator, "<a/><b/>", .{}));
}

test "not-wf: text at top level" {
    try testing.expectError(error.TrailingContent, parse(testing.allocator, "<a/>garbage", .{}));
}

test "not-wf: bad comment with double hyphen" {
    try testing.expectError(error.MalformedComment, parse(testing.allocator, "<a><!-- a--b --></a>", .{}));
}

test "not-wf: undeclared namespace prefix" {
    try testing.expectError(error.UndeclaredNamespacePrefix, parse(testing.allocator, "<x:a/>", .{}));
}

test "not-wf: cannot undeclare prefix (Namespaces 1.0)" {
    try testing.expectError(error.NamespaceError, parse(testing.allocator, "<a xmlns:p=\"\"/>", .{}));
}

test "not-wf: invalid name start" {
    try testing.expectError(error.InvalidName, parse(testing.allocator, "<1a/>", .{}));
}

test "not-wf: char ref out of Unicode range" {
    try testing.expectError(error.InvalidCharRef, parse(testing.allocator, "<a>&#x110000;</a>", .{}));
}

test "not-wf: char ref onto a lone UTF-16 surrogate is rejected" {
    // D800..DFFF is carved out of XML 1.0's Char production (a lone surrogate
    // is not a valid Unicode scalar value) — the gap between isXmlChar's two
    // adjoining ranges (0x20..D7FF, E000..FFFD) exists precisely for this.
    // NOTE: `std.unicode.utf8Encode` also independently rejects a surrogate
    // half, so a mutation that widened isXmlChar's ranges to cover D800..DFFF
    // is an equivalent mutant for THIS call site today — the encode step
    // catches it regardless. The assertion is kept anyway: it pins the
    // documented spec contract (isXmlChar's own job, not an accident of
    // which stdlib helper happens to run after it), and it stops being
    // redundant the moment either check changes.
    try testing.expectError(error.InvalidCharRef, parse(testing.allocator, "<a>&#xD800;</a>", .{})); // low end
    try testing.expectError(error.InvalidCharRef, parse(testing.allocator, "<a>&#xDFFF;</a>", .{})); // high end
    try testing.expectError(error.InvalidCharRef, parse(testing.allocator, "<a>&#55296;</a>", .{})); // decimal 0xD800
    // The adjoining valid boundaries must still be accepted.
    var lo = try parse(testing.allocator, "<a>&#xD7FF;</a>", .{});
    defer lo.deinit();
    var hi = try parse(testing.allocator, "<a>&#xE000;</a>", .{});
    defer hi.deinit();
}

test "not-wf: char ref onto a forbidden control character is rejected" {
    // XML 1.0's Char production excludes every C0 control code except TAB
    // (x9), LF (xA) and CR (xD) — unlike the surrogate case above, nothing
    // downstream (`std.unicode.utf8Encode` happily encodes a NUL byte) backs
    // this up, so isXmlChar's low bound (`cp >= 0x20`) is the ONLY guard.
    try testing.expectError(error.InvalidCharRef, parse(testing.allocator, "<a>&#x0;</a>", .{})); // NUL
    try testing.expectError(error.InvalidCharRef, parse(testing.allocator, "<a>&#x1;</a>", .{}));
    try testing.expectError(error.InvalidCharRef, parse(testing.allocator, "<a>&#xB;</a>", .{})); // vertical tab
    try testing.expectError(error.InvalidCharRef, parse(testing.allocator, "<a>&#x1F;</a>", .{})); // last forbidden C0
    // The explicitly-whitelisted C0 controls and the adjoining valid boundary
    // must still be accepted.
    var tab = try parse(testing.allocator, "<a>&#x9;</a>", .{});
    defer tab.deinit();
    var space = try parse(testing.allocator, "<a>&#x20;</a>", .{});
    defer space.deinit();
}

// The four regressions below were each found by running a slice of the W3C
// xmlconf corpus once vendored here. The specific xmlconf cases that caught
// them (xmltest not-wf-sa-093/096/166-174, valid-sa-114/117/118) belong to the
// James Clark `xmltest` sub-suite; no part of the suite is vendored any more
// (see NOTICE), so these hand-written regressions pin each fix against silent
// regression. `tools/xmlconf_run.zig` can re-run the real suite on demand.

test "not-wf: hex char ref must use lowercase 'x' (uppercase 'X' rejected)" {
    // CharRef ::= '&#' [0-9]+ ';' | '&#x' [0-9a-fA-F]+ ';' — the 'x' itself is
    // fixed lowercase in the grammar; only the hex digits may vary case.
    try testing.expectError(error.InvalidCharRef, parse(testing.allocator, "<a>&#X41;</a>", .{}));
    var ok = try parse(testing.allocator, "<a>&#x41;</a>", .{});
    defer ok.deinit();
}

test "not-wf: XMLDecl requires whitespace before encoding/standalone" {
    // XMLDecl ::= '<?xml' VersionInfo (S EncodingDecl)? (S SDDecl)? S? '?>' —
    // S is required immediately before EncodingDecl/SDDecl when present, but
    // only optional before the final '?>' when neither follows.
    try testing.expectError(error.MalformedPI, parse(testing.allocator, "<?xml version=\"1.0\"encoding=\"UTF-8\"?><a/>", .{}));
    try testing.expectError(error.MalformedPI, parse(testing.allocator, "<?xml version=\"1.0\" encoding=\"UTF-8\"standalone=\"no\"?><a/>", .{}));
    // No encoding/standalone at all: no whitespace required before '?>'.
    var ok = try parse(testing.allocator, "<?xml version=\"1.0\"?><a/>", .{});
    defer ok.deinit();
}

test "not-wf: literal noncharacter U+FFFE/U+FFFF rejected in text, attr value, comment, PI" {
    // isXmlChar already excluded #xFFFE/#xFFFF for numeric character
    // references (decodeReference), but plain text/attribute/comment/PI
    // parsing only checked raw bytes < 0x20 and let any well-formed-UTF-8
    // multi-byte sequence through unchecked — so a LITERAL (non-charref)
    // U+FFFF in content slipped past every existing guard.
    try testing.expectError(error.InvalidCharacter, parse(testing.allocator, "<a>\u{FFFF}</a>", .{}));
    try testing.expectError(error.InvalidCharacter, parse(testing.allocator, "<a>\u{FFFE}</a>", .{}));
    try testing.expectError(error.InvalidCharacter, parse(testing.allocator, "<a x=\"\u{FFFF}\"/>", .{}));
    try testing.expectError(error.InvalidCharacter, parse(testing.allocator, "<a><!--\u{FFFF}--></a>", .{}));
    try testing.expectError(error.InvalidCharacter, parse(testing.allocator, "<a><?pi \u{FFFF}?></a>", .{}));
    // The adjoining valid boundary must still be accepted.
    var ok = try parse(testing.allocator, "<a>\u{FFFD}</a>", .{});
    defer ok.deinit();
}

test "DOCTYPE: one, named, in the prolog, under both accepting policies" {
    const bad = [_][]const u8{
        "<!DOCTYPE a><!DOCTYPE a><a/>",
        "<a/><!DOCTYPE a>",
        "<!DOCTYPE a><a><!DOCTYPE a></a>",
        "<!DOCTYPE><a/>",
        "<!DOCTYPEa><a/>",
        "<!DOCTYPE a ]><a/>",
    };
    for (bad) |src| {
        try testing.expectError(error.UnexpectedChar, parse(testing.allocator, src, .{ .doctype = .ignore }));
        const r = parse(testing.allocator, src, .{ .doctype = .internal_entities });
        try testing.expect(std.meta.isError(r));
    }
    var ok = try parse(testing.allocator, "<!-- c --><!DOCTYPE a [<!ENTITY e \"x\">]><a>&e;</a>", .{ .doctype = .internal_entities });
    ok.deinit();
}

test "xmlns bound to the XML namespace URI as the default is refused" {
    try testing.expectError(error.NamespaceError, parse(testing.allocator, "<a xmlns=\"" ++ xml_ns ++ "\"/>", .{}));
}

test "doctype=.ignore: internal subset skip is quote- and comment-aware" {
    // parseDoctype's `[ ... ]` skip used to stop at the FIRST raw ']' byte,
    // even inside a quoted literal or a comment — so an internal subset
    // containing e.g. `<!ENTITY rsqb "]">` truncated the subset early and
    // misparsed everything after it as document content (TrailingContent),
    // instead of skipping the whole subset and reaching &rsqb; as an
    // (expected, unsupported) UndefinedEntity.
    const quoted = "<!DOCTYPE doc [<!ELEMENT doc (#PCDATA)><!ENTITY rsqb \"]\">]><doc>&rsqb;</doc>";
    try testing.expectError(error.UndefinedEntity, parse(testing.allocator, quoted, .{ .doctype = .ignore }));
    const double_bracket = "<!DOCTYPE doc [<!ELEMENT doc (#PCDATA)><!ENTITY rsqb \"]]\">]><doc>&rsqb;</doc>";
    try testing.expectError(error.UndefinedEntity, parse(testing.allocator, double_bracket, .{ .doctype = .ignore }));
    const bracket_in_comment = "<!DOCTYPE doc [<!-- ] --><!ELEMENT doc (#PCDATA)>]><doc/>";
    var ok = try parse(testing.allocator, bracket_in_comment, .{ .doctype = .ignore });
    defer ok.deinit();
}

test "not-wf: line-ending normalization (XML 2.11) applies inside comments and PIs too" {
    // XML 1.0 2.11: an XML processor MUST normalize every literal "\r\n" and
    // every remaining literal "\r" to a single "\n", applied to the entire
    // entity before any other processing -- not just to text and attribute
    // values. `parseText`/`parseAttrValue` already did this; comment and PI
    // content did not, so xmldsig's inclusive-with-comments C14N produced a
    // canonical form one byte off from libxml2/expat for any document with a
    // raw CR inside a comment or PI (audit A1 audit F3).
    var doc = try parse(testing.allocator, "<a><!--x\r\ny--><?t x\r\ny?></a>", .{});
    defer doc.deinit();
    const kids = doc.root.children;
    try testing.expectEqualStrings("x\ny", kids[0].content.comment);
    try testing.expectEqualStrings("x\ny", kids[1].content.pi.data);

    // Lone \r (no following \n) normalizes too.
    var doc2 = try parse(testing.allocator, "<a><!--x\ry--></a>", .{});
    defer doc2.deinit();
    try testing.expectEqualStrings("x\ny", doc2.root.children[0].content.comment);

    // No CR at all: unaffected (and, structurally, must not now require an
    // allocation it didn't need before -- same slice bytes either way).
    var doc3 = try parse(testing.allocator, "<a><!--xy--></a>", .{});
    defer doc3.deinit();
    try testing.expectEqualStrings("xy", doc3.root.children[0].content.comment);
}

test "not-wf: line-ending normalization (XML 2.11) in character data" {
    // The test above pins the comment and PI paths F3 added; this pins the
    // original one in `parseText`, which nothing held (audit A1 audit F11:
    // deleting it left the whole suite green).
    var doc = try parse(testing.allocator, "<a>x\r\ny\rz</a>", .{});
    defer doc.deinit();
    try testing.expectEqualStrings("x\ny\nz", doc.root.children[0].content.text);
}

test "line-ending normalization (XML 2.11) inside CDATA sections, as libxml2 does" {
    // Kept the CR earlier (an `OURS` leniency in gen_wf_vectors.py);
    // C14N then digested a different infoset than libxml2-based verifiers.
    var doc = try parse(testing.allocator, "<a><![CDATA[a\rb\r\nc]]><![CDATA[\r]]></a>", .{});
    defer doc.deinit();
    try testing.expectEqualStrings("a\nb\nc", doc.root.children[0].content.cdata);
    try testing.expectEqualStrings("\n", doc.root.children[1].content.cdata);
}

test "wf/not-wf: Name characters follow the actual XML NameStartChar/NameChar grammar, not >= 0x80" {
    // `isNameStartByte` used to accept ANY byte >= 0x80 as a name-start byte
    // without decoding UTF-8 or checking it against the real Unicode
    // NameStartChar production -- so this parser accepted four measured
    // shapes that both libxml2 and Python's expat reject (audit A1 audit
    // F4), and, independently, never validated that a non-ASCII byte
    // sequence inside a name was even well-formed UTF-8 in the first place
    // (audit A1 audit F9 sub-finding M16) -- both close via the same
    // decode-based rewrite of parseNameRaw.
    //
    // U+00B7 MIDDLE DOT is NameChar but never NameStartChar.
    try testing.expectError(error.InvalidName, parse(testing.allocator, "<\u{B7}a/>", .{}));
    // U+0300 COMBINING GRAVE ACCENT is NameChar (combining diacritic range)
    // but never NameStartChar.
    try testing.expectError(error.InvalidName, parse(testing.allocator, "<\u{0300}a/>", .{}));
    // U+00D7 MULTIPLICATION SIGN is not a Name character at all, start or
    // not -- it just ends the name one byte earlier than a byte-range check
    // would, so the SPECIFIC error varies with what the grammar expects
    // next (element name vs. attribute name), but both must still reject.
    if (parse(testing.allocator, "<a\u{D7}b/>", .{})) |doc| {
        var d = doc;
        d.deinit();
        return error.TestUnexpectedSuccess;
    } else |_| {}
    if (parse(testing.allocator, "<a b\u{D7}c=\"1\"/>", .{})) |doc| {
        var d = doc;
        d.deinit();
        return error.TestUnexpectedSuccess;
    } else |_| {}
    // The valid boundary must still be accepted: U+00B7 mid-name (NameChar,
    // just not NameStartChar) and a real non-ASCII NameStartChar (U+00C0).
    var mid = try parse(testing.allocator, "<a\u{B7}b/>", .{});
    defer mid.deinit();
    var start = try parse(testing.allocator, "<\u{C0}b/>", .{});
    defer start.deinit();
}

test "not-wf: a PI target starting with 'xml' is treated identically at byte 0 and later" {
    // `parseXmlDecl` used to require whitespace immediately after an exact
    // byte-0 "<?xml", and errored MalformedPI otherwise -- even when what
    // followed was a DIFFERENT, non-reserved PI target like
    // "xml-stylesheet" or "xmlfoo". `parsePi` elsewhere only reserves the
    // EXACT target "xml" (any ASCII case), so the same construct one byte
    // later in the same document was accepted. libxml2 and expat agree with
    // the permissive reading (audit A1 audit F7): only the exact name
    // "xml" is reserved, not every name that merely starts with it.
    var byte0 = try parse(testing.allocator, "<?xml-stylesheet href=\"a.xsl\"?><a/>", .{});
    defer byte0.deinit();
    var byte0b = try parse(testing.allocator, "<?xmlfoo bar?><a/>", .{});
    defer byte0b.deinit();
    // The exact reserved name is still rejected at byte 0 too (this is the
    // XMLDecl-without-VersionInfo degenerate case, not a real declaration).
    try testing.expectError(error.MalformedPI, parse(testing.allocator, "<?xml?><a/>", .{}));
    // And a REAL XML declaration at byte 0 is unaffected.
    var decl = try parse(testing.allocator, "<?xml version=\"1.0\"?><a/>", .{});
    defer decl.deinit();
}

test "doctype=.ignore: quote state is tracked outside the internal subset too" {
    // parseDoctype's ".ignore" skip tracked quotes/comments only inside a
    // `[ ... ]` internal subset; a literal '>' inside a SYSTEM/PUBLIC
    // literal in the EXTERNAL part ended the skip early and the rest of the
    // declaration was mis-parsed as document content (typically
    // TrailingContent) instead of being skipped whole, as `.ignore`
    // promises (audit A1 audit F10). libxml2/expat both skip past it.
    const sys_quote = "<!DOCTYPE r SYSTEM \"a>b\"><r/>";
    var doc = try parse(testing.allocator, sys_quote, .{ .doctype = .ignore });
    defer doc.deinit();
    const pub_quote = "<!DOCTYPE r PUBLIC \"-//x>y//EN\" \"a>b\"><r/>";
    var doc2 = try parse(testing.allocator, pub_quote, .{ .doctype = .ignore });
    defer doc2.deinit();
    // A genuinely truncated/unterminated literal still fails, just later.
    try testing.expectError(error.UnexpectedEof, parse(testing.allocator, "<!DOCTYPE r SYSTEM \"a", .{ .doctype = .ignore }));
}

test "wf control: default-namespace undeclaration IS allowed" {
    var doc = try parse(testing.allocator, "<a xmlns=\"urn:d\"><b xmlns=\"\"/></a>", .{});
    defer doc.deinit();
    const b = doc.root.firstElementChild().?;
    try testing.expectEqualStrings("", b.uri); // back to no namespace
}

// ── security tests (with positive controls) ──────────────────────────────────

test "security XXE: DOCTYPE rejected by default (no file access possible)" {
    const payload =
        "<?xml version=\"1.0\"?>" ++
        "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>" ++
        "<foo>&xxe;</foo>";
    // Default policy: the DOCTYPE itself is refused before any entity is seen.
    try testing.expectError(error.DoctypeForbidden, parse(testing.allocator, payload, .{}));
}

test "security XXE: with doctype=ignore, external entity is inert (undefined)" {
    const payload =
        "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>" ++
        "<foo>&xxe;</foo>";
    // The DTD is skipped without parsing entity decls; the reference is thus
    // undefined — no file is ever opened (the parser has no filesystem access
    // path at all). Rejected, not expanded.
    try testing.expectError(error.UndefinedEntity, parse(testing.allocator, payload, .{ .doctype = .ignore }));
}

test "security XXE positive control: same doc without DOCTYPE parses" {
    var doc = try parse(testing.allocator, "<foo>plain</foo>", .{});
    defer doc.deinit();
    const t = try doc.root.textContent(testing.allocator);
    defer testing.allocator.free(t);
    try testing.expectEqualStrings("plain", t);
}

test "security billion-laughs: rejected without blowup (default reject DOCTYPE)" {
    const bomb =
        "<?xml version=\"1.0\"?>" ++
        "<!DOCTYPE lolz [" ++
        "<!ENTITY lol \"lol\">" ++
        "<!ENTITY lol2 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">" ++
        "<!ENTITY lol3 \"&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;\">" ++
        "]>" ++
        "<lolz>&lol3;</lolz>";
    try testing.expectError(error.DoctypeForbidden, parse(testing.allocator, bomb, .{}));
}

test "security billion-laughs: also inert under doctype=ignore" {
    const bomb =
        "<!DOCTYPE lolz [" ++
        "<!ENTITY lol \"lol\">" ++
        "<!ENTITY lol2 \"&lol;&lol;\">" ++
        "]>" ++
        "<lolz>&lol2;</lolz>";
    // Custom entities are never defined → the reference is undefined; no
    // expansion, no memory growth.
    try testing.expectError(error.UndefinedEntity, parse(testing.allocator, bomb, .{ .doctype = .ignore }));
}

test "security depth: nesting past the cap is rejected" {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    const n = 300;
    var k: usize = 0;
    while (k < n) : (k += 1) try buf.appendSlice(testing.allocator, "<a>");
    while (k > 0) : (k -= 1) try buf.appendSlice(testing.allocator, "</a>");
    try testing.expectError(error.MaxDepthExceeded, parse(testing.allocator, buf.items, .{ .max_depth = 256 }));
}

test "security depth positive control: at-limit nesting is accepted" {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    const n = 200;
    var k: usize = 0;
    while (k < n) : (k += 1) try buf.appendSlice(testing.allocator, "<a>");
    while (k > 0) : (k -= 1) try buf.appendSlice(testing.allocator, "</a>");
    var doc = try parse(testing.allocator, buf.items, .{ .max_depth = 256 });
    defer doc.deinit();
    try testing.expectEqualStrings("a", doc.root.local);
}

test "security depth: exact boundary — max_depth levels accepted, max_depth+1 rejected" {
    // The existing "positive control" test checks depth 200 against a cap of
    // 256 — nowhere near the boundary, so an off-by-one in the depth guard
    // (rejecting one level early, or accepting one level too many) would not
    // be caught there. Pin the boundary itself, at a small cap so the
    // buffers stay readable.
    const gpa = testing.allocator;
    const cap = 5;

    var at_cap: std.ArrayList(u8) = .empty;
    defer at_cap.deinit(gpa);
    var k: usize = 0;
    while (k < cap) : (k += 1) try at_cap.appendSlice(gpa, "<a>");
    while (k > 0) : (k -= 1) try at_cap.appendSlice(gpa, "</a>");
    var doc = try parse(gpa, at_cap.items, .{ .max_depth = cap });
    defer doc.deinit();
    try testing.expectEqualStrings("a", doc.root.local);

    var over_cap: std.ArrayList(u8) = .empty;
    defer over_cap.deinit(gpa);
    k = 0;
    while (k < cap + 1) : (k += 1) try over_cap.appendSlice(gpa, "<a>");
    while (k > 0) : (k -= 1) try over_cap.appendSlice(gpa, "</a>");
    try testing.expectError(error.MaxDepthExceeded, parse(gpa, over_cap.items, .{ .max_depth = cap }));
}

test "security bounds: too many attributes rejected" {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(testing.allocator);
    try buf.appendSlice(testing.allocator, "<a");
    var k: usize = 0;
    while (k < 20) : (k += 1) {
        try buf.print(testing.allocator, " a{d}=\"v\"", .{k});
    }
    try buf.appendSlice(testing.allocator, "/>");
    try testing.expectError(error.TooManyAttributes, parse(testing.allocator, buf.items, .{ .max_attributes = 8 }));
}

test "security bounds: exact boundary — max_attributes accepted, max_attributes+1 rejected" {
    // The existing test checks 20 attributes against a cap of 8 — nowhere
    // near the boundary, so an off-by-one (allowing one attribute too many,
    // or rejecting one too few) would not be caught there.
    const gpa = testing.allocator;
    const cap = 4;

    var at_cap: std.ArrayList(u8) = .empty;
    defer at_cap.deinit(gpa);
    try at_cap.appendSlice(gpa, "<a");
    var k: usize = 0;
    while (k < cap) : (k += 1) try at_cap.print(gpa, " a{d}=\"v\"", .{k});
    try at_cap.appendSlice(gpa, "/>");
    var doc = try parse(gpa, at_cap.items, .{ .max_attributes = cap });
    defer doc.deinit();
    try testing.expectEqual(@as(usize, cap), doc.root.attributes.len);

    var over_cap: std.ArrayList(u8) = .empty;
    defer over_cap.deinit(gpa);
    try over_cap.appendSlice(gpa, "<a");
    k = 0;
    while (k < cap + 1) : (k += 1) try over_cap.print(gpa, " a{d}=\"v\"", .{k});
    try over_cap.appendSlice(gpa, "/>");
    try testing.expectError(error.TooManyAttributes, parse(gpa, over_cap.items, .{ .max_attributes = cap }));
}

test "security bounds: per-element duplicate detection is linear in k, not quadratic" {
    // `max_attributes` caps how many attributes an element may carry; it does
    // not cap what they cost. Every duplicate check here used to rescan the
    // list it was building, so one element at the default cap of 4096 spent
    // k(k-1)/2 ≈ 8.4 M name comparisons — measured at 89 ms of CPU for a
    // single 127 KB element, on a parser that runs *before* authentication and
    // that xmldsig/xmlenc/saml all sit on top of.
    //
    // Assert the complexity, not the wall clock: `Stats.dup_compares` counts
    // the comparisons/probes the three duplicate-detection sites perform, so
    // this pins O(k) deterministically instead of flaking on a loaded CI box.
    const gpa = testing.allocator;
    const k = 2048;

    // (a) plain attributes — the expanded-name duplicate check.
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(gpa);
        try buf.appendSlice(gpa, "<r");
        for (0..k) |i| try buf.print(gpa, " a{d}=\"v\"", .{i});
        try buf.appendSlice(gpa, "/>");

        var st: Stats = .{};
        var doc = try parseCounted(gpa, buf.items, .{}, &st);
        defer doc.deinit();
        try testing.expectEqual(@as(usize, k), doc.root.attributes.len);
        try testing.expect(st.dup_compares <= 6 * k);
    }

    // (b) namespace declarations, plus the per-attribute prefix resolution
    //     that scans them — same quadratic shape, reached by a document that
    //     declares k prefixes and then uses each of them once.
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(gpa);
        try buf.appendSlice(gpa, "<r");
        for (0..k) |i| try buf.print(gpa, " xmlns:p{d}=\"urn:x{d}\"", .{ i, i });
        for (0..k) |i| try buf.print(gpa, " p{d}:a=\"v\"", .{i});
        try buf.appendSlice(gpa, "/>");

        var st: Stats = .{};
        var doc = try parseCounted(gpa, buf.items, .{}, &st);
        defer doc.deinit();
        try testing.expectEqual(@as(usize, k), doc.root.ns_decls.len);
        try testing.expectEqualStrings("urn:x7", doc.root.attributes[7].uri);
        try testing.expect(st.dup_compares <= 6 * k);
    }

    // The behaviour these fast paths replace must be unchanged: duplicates are
    // still rejected, on both sides of `dup_scan_threshold`, and both by
    // expanded name rather than by spelling.
    try testing.expectError(error.DuplicateAttribute, parse(gpa, "<r a=\"1\" a=\"2\"/>", .{}));
    try testing.expectError(error.NamespaceError, parse(gpa, "<r xmlns:p=\"urn:a\" xmlns:p=\"urn:b\"/>", .{}));
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(gpa);
        try buf.appendSlice(gpa, "<r xmlns:p=\"urn:x\" xmlns:q=\"urn:x\"");
        for (0..k) |i| try buf.print(gpa, " a{d}=\"v\"", .{i});
        // Distinct spellings, one expanded name — must still be a duplicate.
        try buf.appendSlice(gpa, " p:dup=\"1\" q:dup=\"2\"/>");
        try testing.expectError(error.DuplicateAttribute, parse(gpa, buf.items, .{}));
    }
    {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(gpa);
        try buf.appendSlice(gpa, "<r");
        for (0..k) |i| try buf.print(gpa, " xmlns:p{d}=\"urn:x{d}\"", .{ i, i });
        try buf.appendSlice(gpa, " xmlns:p0=\"urn:again\"/>");
        try testing.expectError(error.NamespaceError, parse(gpa, buf.items, .{}));
    }
    {
        // Above the threshold, a prefix declared on an *ancestor* must still
        // resolve, and an undeclared one must still be refused.
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(gpa);
        try buf.appendSlice(gpa, "<r xmlns:up=\"urn:up\"><c");
        for (0..k) |i| try buf.print(gpa, " xmlns:p{d}=\"urn:x{d}\"", .{ i, i });
        try buf.appendSlice(gpa, " up:a=\"1\" xml:lang=\"en\"/></r>");
        var doc = try parse(gpa, buf.items, .{});
        defer doc.deinit();
        const c = doc.root.children[0].content.element;
        try testing.expectEqualStrings("urn:up", c.attributes[0].uri);
        try testing.expectEqualStrings(xml_ns, c.attributes[1].uri);

        var bad: std.ArrayList(u8) = .empty;
        defer bad.deinit(gpa);
        try bad.appendSlice(gpa, "<r><c");
        for (0..k) |i| try bad.print(gpa, " xmlns:p{d}=\"urn:x{d}\"", .{ i, i });
        try bad.appendSlice(gpa, " nope:a=\"1\"/></r>");
        try testing.expectError(error.UndeclaredNamespacePrefix, parse(gpa, bad.items, .{}));
    }
}

/// The parent-axis walk `resolveNs` used to be, kept as a differential oracle:
/// the scope chain must answer identically, including precedence and the
/// null/"" distinction. Deliberately NOT written in terms of `NsScope`.
fn resolveNsReference(el: *const Element, prefix: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, prefix, "xml")) return xml_ns;
    if (std.mem.eql(u8, prefix, "xmlns")) return xmlns_ns;
    var cur: ?*const Element = el;
    while (cur) |e| : (cur = e.parent) {
        for (e.ns_decls) |d| {
            if (std.mem.eql(u8, d.prefix, prefix)) return d.uri;
        }
    }
    if (prefix.len == 0) return "";
    return null;
}

fn checkResolveAgreesEverywhere(el: *const Element, prefixes: []const []const u8) !void {
    for (prefixes) |p| {
        const got = el.resolveNs(p);
        const want = resolveNsReference(el, p);
        if (want == null or got == null) {
            try testing.expect((want == null) == (got == null));
        } else {
            try testing.expectEqualStrings(want.?, got.?);
        }
    }
    for (el.children) |c| switch (c.content) {
        .element => |e| try checkResolveAgreesEverywhere(e, prefixes),
        else => {},
    };
}

test "complexity: Element.resolveNs is O(1) in depth and in declaration count" {
    // `resolveNs` is a PUBLIC entry point, and `c14n`/`xmldsig` call it once
    // per attribute per element. The parser's own duplicate/namespace paths
    // were indexed earlier; `resolveNs` itself stayed a linear walk of every
    // declaration on every ancestor, so a consumer calling it per attribute
    // kept exactly the O(decls × depth) shape the parser had shed — reachable
    // pre-authentication through SAML/xmldsig, like every other bound here.
    //
    // Assert the complexity, not the wall clock: `resolveNsCounted` reports
    // prefix probes, so this pins the class deterministically. (Measured for
    // the record: a 4000-deep document costs 51.4 ms of consumer-side
    // resolution before this change and 0.13 ms after; exclusive C14N over
    // the same document, 31.6 ms -> 1.1 ms.)
    const gpa = testing.allocator;

    // (a) Depth. The prefix is declared once at the root and used far below.
    // Every element in between declares nothing, so the answer is one hop
    // away no matter how deep the use site is.
    {
        const depth = 2048;
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(gpa);
        try buf.appendSlice(gpa, "<r xmlns:p=\"urn:p\">");
        for (0..depth) |_| try buf.appendSlice(gpa, "<e>");
        try buf.appendSlice(gpa, "<leaf p:a=\"1\"/>");
        for (0..depth) |_| try buf.appendSlice(gpa, "</e>");
        try buf.appendSlice(gpa, "</r>");

        var doc = try parse(gpa, buf.items, .{ .max_depth = depth + 4 });
        defer doc.deinit();

        var leaf: *const Element = doc.root;
        while (leaf.firstElementChild()) |c| leaf = c;
        try testing.expectEqualStrings("leaf", leaf.local);
        try testing.expectEqualStrings("urn:p", leaf.attributes[0].uri);

        var probes: usize = 0;
        try testing.expectEqualStrings("urn:p", leaf.resolveNsCounted("p", &probes).?);
        try testing.expect(probes <= 8);

        // A prefix that is nowhere in scope must also cost O(1): it is the
        // miss, not the hit, that walks the whole axis.
        probes = 0;
        try testing.expect(leaf.resolveNsCounted("nope", &probes) == null);
        try testing.expect(probes <= 8);
    }

    // (b) Width. k declarations on one element, each prefix resolved once —
    // O(k) in total, not O(k²).
    {
        const k = 2048;
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(gpa);
        try buf.appendSlice(gpa, "<r");
        for (0..k) |i| try buf.print(gpa, " xmlns:p{d}=\"urn:x{d}\"", .{ i, i });
        try buf.appendSlice(gpa, "/>");

        var doc = try parse(gpa, buf.items, .{});
        defer doc.deinit();

        var name: [32]u8 = undefined;
        var total: usize = 0;
        for (0..k) |i| {
            const pfx = try std.mem.print(&name, "p{d}", .{i});
            var probes: usize = 0;
            const uri = doc.root.resolveNsCounted(pfx, &probes) orelse return error.TestUnexpectedResult;
            var want: [32]u8 = undefined;
            try testing.expectEqualStrings(try std.mem.print(&want, "urn:x{d}", .{i}), uri);
            total += probes;
        }
        try testing.expect(total <= 6 * k);
    }
}

test "hardening: Element.textContent does not recurse on the machine stack (F5)" {
    // `appendTextContent` used to be one native-recursion frame per nesting
    // level, and `xmldsig`'s own C14N comment claimed raising
    // `xml.Options.max_depth` was "safe for `xml`" for exactly this reason
    // (it is safe for `parse` itself, which already uses an explicit heap
    // stack per SPEC.md -- it was not safe for this read API).
    //
    // Measured (Debug, this probe's own OLD recursive body, before the
    // fix): depth 100,000 succeeds, depth 200,000 SIGSEGVs. This test picks
    // a depth two orders of magnitude past the default `max_depth` (256)
    // as a cheap-to-run regression guard; the crash-boundary numbers
    // themselves live in the fix commit message, reproduced from a
    // one-off probe, not in the permanent suite (a 200k-deep parse on
    // every `modtest xml` run would not be a cheap guard).
    const gpa = testing.allocator;
    const depth = 10_000;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    for (0..depth) |_| try buf.appendSlice(gpa, "<e>");
    try buf.appendSlice(gpa, "leaf");
    for (0..depth) |_| try buf.appendSlice(gpa, "</e>");

    var doc = try parse(gpa, buf.items, .{ .max_depth = depth + 4 });
    defer doc.deinit();
    const txt = try doc.root.textContent(gpa);
    defer gpa.free(txt);
    try testing.expectEqualStrings("leaf", txt);
}

test "hardening: Document.findByAttr does not recurse on the machine stack (F5-zbytek)" {
    // `findByAttrRec` had the identical recursion shape as `textContent`
    // above (one native-recursion frame per nesting level) and the same fix:
    // an explicit heap stack. `xmldsig`'s own `c14n.zig` test raises
    // `max_depth` to 4008 with a comment claiming it is "safe for `xml`" --
    // true for `parse` itself, and now finally true for this read API too
    // (audit A1 audit F5-zbytek). Depth picked two orders of magnitude past
    // the default `max_depth` (256), same rationale as the textContent guard
    // above: cheap enough to run on every `modtest xml`, well past where the
    // old recursive body crashed.
    const gpa = testing.allocator;
    const depth = 10_000;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    for (0..depth) |_| try buf.appendSlice(gpa, "<e>");
    try buf.appendSlice(gpa, "<leaf target=\"here\"/>");
    for (0..depth) |_| try buf.appendSlice(gpa, "</e>");

    var doc = try parse(gpa, buf.items, .{ .max_depth = depth + 4 });
    defer doc.deinit();
    const found = try doc.findByAttr(gpa, "", "target", "here");
    try testing.expect(found != null);
    try testing.expectEqualStrings("leaf", found.?.local);
    // Negative control: a value that is not present anywhere must still
    // walk the whole tree and come back null, not short-circuit.
    const miss = try doc.findByAttr(gpa, "", "target", "not-here");
    try testing.expect(miss == null);
}

test "behaviour: resolveNs answers exactly what the parent-axis walk answers" {
    // The accelerator must not move a single answer: nearest declaration wins,
    // `xml`/`xmlns` outrank any declaration, `xmlns=""` undeclares the default,
    // an unknown prefix is null while an absent default is "".
    const gpa = testing.allocator;
    const src =
        \\<r xmlns="urn:d" xmlns:a="urn:a1" xmlns:b="urn:b">
        \\  <m xmlns:a="urn:a2"><deep a:x="1" b:y="2"/></m>
        \\  <n xmlns=""><plain/></n>
        \\  <o><p xmlns:c="urn:c"><q/></p></o>
        \\</r>
    ;
    var doc = try parse(gpa, src, .{});
    defer doc.deinit();

    const prefixes = [_][]const u8{ "", "a", "b", "c", "xml", "xmlns", "zz" };
    try checkResolveAgreesEverywhere(doc.root, &prefixes);

    // Spot-check the specific rules rather than trusting the differential
    // alone (a reference that is wrong in the same way proves nothing).
    const m = doc.root.children[1].content.element;
    try testing.expectEqualStrings("m", m.local);
    const deep = m.firstElementChild().?;
    try testing.expectEqualStrings("urn:a2", deep.resolveNs("a").?); // shadowed
    try testing.expectEqualStrings("urn:b", deep.resolveNs("b").?); // inherited
    try testing.expectEqualStrings("urn:d", deep.resolveNs("").?);
    try testing.expectEqualStrings(xml_ns, deep.resolveNs("xml").?);
    try testing.expect(deep.resolveNs("c") == null); // declared on a sibling axis

    const n = doc.root.children[3].content.element;
    try testing.expectEqualStrings("n", n.local);
    try testing.expectEqualStrings("", n.firstElementChild().?.resolveNs("").?); // undeclared default

    // A hand-assembled tree carries no scope chain; it must still resolve.
    var root: Element = .{
        .prefix = "",
        .local = "r",
        .uri = "",
        .ns_decls = &.{.{ .prefix = "h", .uri = "urn:h" }},
        .attributes = &.{},
        .children = &.{},
        .parent = null,
        .span = .{ .start = 0, .end = 0 },
    };
    var child: Element = root;
    child.local = "c";
    child.ns_decls = &.{};
    child.parent = &root;
    try testing.expect(child.ns_scope == null);
    try testing.expectEqualStrings("urn:h", child.resolveNs("h").?);
    try testing.expect(child.resolveNs("zz") == null);
}

test "security: duplicate ID rejected (signature-wrapping guard)" {
    try testing.expectError(error.DuplicateId, parse(testing.allocator, "<r><a ID=\"x\"/><b ID=\"x\"/></r>", .{}));
}

test "security: invalid UTF-8 rejected" {
    try testing.expectError(error.InvalidCharacter, parse(testing.allocator, "<a>\xFF\xFE</a>", .{}));
}

test "unsupported: an encoding outside UTF-8/16, ISO-8859-1, US-ASCII is rejected" {
    try testing.expectError(error.UnsupportedEncoding, parse(testing.allocator, "<?xml version=\"1.0\" encoding=\"Shift_JIS\"?><a/>", .{}));
}

test "unsupported: XML 1.1 version rejected" {
    try testing.expectError(error.UnsupportedVersion, parse(testing.allocator, "<?xml version=\"1.1\"?><a/>", .{}));
}

// ── fuzz: document parse off arbitrary bytes, never panics ─────────────────
//
// `parse` is the canonical XML fuzz target: this collection's own
// `xmldsig`/`saml`/`xmlenc` all sit on top of it, so a crash here is a
// crash in every one of them too. Bias the byte pool toward XML's own
// syntax characters (`<>/="'&;`) so the fuzzer reaches the tag/attribute/
// entity state machines instead of bouncing off "doesn't even start with
// `<`" on the first byte.

// ⚠ This harness opened with `smith.bytes(&buf)` followed by
// `smith.valueRangeAtMost(u16, 0, buf.len)`. `bytes` copies `min(buf.len,
// in.len)` octets and the ranged draw then reads EIGHT more as a little-endian
// u64, returning the range minimum when fewer remain — so `len` was 0 on every
// input a corpus can carry and `parse` was handed an empty document. The
// biasing loop above is inside `buf[0..len]`, so with `len == 0` it never ran
// either: the paragraph promising a byte pool biased toward XML syntax was
// describing code that had never executed. It also had no corpus, so outside
// `--fuzz` the target ran exactly one input for ever — `parse("")`, which is
// rejected on the first byte.
//
// The biasing stays, because under `--fuzz` it is doing real work, but it is
// now inert on a corpus replay by construction: `boolWeighted` after an
// exhausted input returns false, so a seed reaches `parse` verbatim. The guard
// below pins that, because a biasing loop that DID fire would silently corrupt
// every seed into something the parser rejects.

/// `testkit.fuzz.seed`, aliased so the corpus reads as the documents it is. A
/// corpus entry is not the document: `Smith.slice` reads a little-endian `u32`
/// length first, so raw source would arrive minus its own first four octets.
const seed = @import("testkit").fuzz.seed;

/// XML documents, in the format the length draw reads: the constructs the value
/// tests above pin, and the refusals this module exists to make — the duplicate
/// `ID` signature-wrapping guard, invalid UTF-8, a non-UTF-8 encoding
/// declaration, XML 1.1, and the structural bounds.
const parse_seeds = [_][]const u8{
    seed("<a/>"), // the smallest well-formed document
    seed("<?xml version=\"1.0\" encoding=\"UTF-8\"?><r><a x=\"1\"/><b>text</b></r>"), // prolog, attributes, text
    seed("<r><![CDATA[<not><markup/>]]></r>"), // a CDATA section carrying markup characters
    seed("<r>&amp;&lt;&gt;&quot;&apos;&#65;&#x41;</r>"), // every predefined entity plus both numeric forms
    seed("<r xmlns:h=\"urn:h\" xmlns=\"urn:d\"><h:a/><b/></r>"), // namespace declarations, prefixed and default
    seed("<r><!-- comment --><?pi data?><a/></r>"), // comments and processing instructions
    seed("<r>\xc3\xa1\xc4\x8d\xc5\xbe</r>"), // multi-byte UTF-8 in content
    seed("<r><a ID=\"x\"/><b ID=\"x\"/></r>"), // duplicate ID → the signature-wrapping refusal
    seed("<a>\xff\xfe</a>"), // invalid UTF-8 → InvalidCharacter
    seed("<?xml version=\"1.0\" encoding=\"Shift_JIS\"?><a/>"), // → UnsupportedEncoding
    seed("<?xml version=\"1.1\"?><a/>"), // → UnsupportedVersion
    seed("<a><b></a>"), // mismatched end tag
    seed("<a"), // truncated inside the start tag
    seed("<a b=\"unterminated"), // truncated inside an attribute value
    seed("<r>&nosuch;</r>"), // an entity reference that is not defined
    seed("not markup at all"), // no '<' anywhere
};

test "fuzz: parse never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzParse, .{ .corpus = &parse_seeds });
}

const fuzz_alphabet = "<>/=\"'&;! ?abcCDATA0123\n\t";

fn fuzzParse(_: void, smith: *std.testing.Smith) !void {
    var buf: [512]u8 = undefined;
    const len: usize = smith.slice(&buf);
    for (buf[0..len]) |*c| {
        if (smith.boolWeighted(1, 3)) c.* = fuzz_alphabet[c.* % fuzz_alphabet.len];
    }

    var doc = parse(testing.allocator, buf[0..len], .{}) catch return;
    defer doc.deinit();
    var walked: usize = 0;
    countElements(doc.root, &walked);
}

fn countElements(el: *const Element, n: *usize) void {
    n.* += 1;
    for (el.children) |c| switch (c.content) {
        .element => |child| countElements(child, n),
        else => {},
    };
}

test "corpus: every seed reaches the parser unmangled, and the elements built are pinned" {
    // ⭐ Three numbers, and only the last two are about reach.
    //
    // `mangled` guards the biasing loop: it must be 0 on a replay, otherwise the
    // corpus is not the corpus — a seed would arrive with a quarter of its bytes
    // replaced and every document would be a syntax error, which is precisely
    // the kind of silent nothing this whole exercise is about.
    //
    // Elements built is the number that matters. `parse("")` is an error here,
    // so acceptance is not degenerate the way it is in a lenient parser — but an
    // accepted document can still be a bare `<a/>`, so element count is what
    // separates "the parser ran" from "the parser ran on something".
    var nonempty: usize = 0;
    var mangled: usize = 0;
    var accepted: usize = 0;
    var elements: usize = 0;
    for (parse_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        for (buf[0..len]) |*c| {
            if (smith.boolWeighted(1, 3)) {
                c.* = fuzz_alphabet[c.* % fuzz_alphabet.len];
                mangled += 1;
            }
        }
        var doc = parse(testing.allocator, buf[0..len], .{}) catch continue;
        defer doc.deinit();
        accepted += 1;
        countElements(doc.root, &elements);
    }
    try testing.expectEqual(parse_seeds.len, nonempty);
    try testing.expectEqual(@as(usize, 0), mangled);
    // Measured: with the collapsing draw, 0 of 16 seeds arrived
    // non-empty, 0 were accepted and 0 elements were built. After: 16 / 7 / 12,
    // and `mangled` measured 0 — the biasing loop is confirmed inert on a replay.
    try testing.expectEqual(@as(usize, 7), accepted);
    try testing.expectEqual(@as(usize, 12), elements);
}

// ── own well-formedness vectors, verdicts from libxml2 ──────────────────────
// See wf_test.zig / wf_vectors.zig (generated by tools/gen_wf_vectors.py). The
// W3C suite itself is fetched, never vendored: tools/xmlconf_fetch.sh.
test {
    _ = @import("wf_test.zig");
}

test "TEETH: max_elements bounds BREADTH, which max_depth does not" {
    // `max_depth` was the only structural bound, and a flat document is the
    // cheap shape: `<a/>` is four source bytes per element and builds an
    // `Element` plus its slices. Measured in ReleaseFast, peak LIVE bytes of
    // `parse` alone: 64 KiB of source → 6.3 MB (96.7x), 256 KiB → 32.2 MB
    // (122.7x), 1 MiB → 163.1 MB (155.6x) — superlinear, so a caller who bounds
    // the SOURCE has not bounded the TREE. `saml`'s redirect binding capped the
    // inflated octets at 1 MiB and reached 163 MB from ~1.5 KB of query string,
    // before authenticating anything.
    const gpa = testing.allocator;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    try buf.appendSlice(gpa, "<r>");
    for (0..64) |_| try buf.appendSlice(gpa, "<a/>");
    try buf.appendSlice(gpa, "</r>");

    // 65 elements: the root plus 64 children.
    try testing.expectError(error.TooManyElements, parse(gpa, buf.items, .{ .max_elements = 64 }));

    // The boundary itself is accepted — the bound is where it claims to be, not
    // one either side.
    var doc = try parse(gpa, buf.items, .{ .max_elements = 65 });
    defer doc.deinit();
    try testing.expectEqual(@as(usize, 64), doc.root.children.len);

    // ⚠ And the depth bound cannot stand in for it: this document is 2 deep, so
    // any `max_depth` at all admits every one of those 64 elements. Without
    // this arm the test above could be passing on the wrong guard.
    try testing.expectError(error.TooManyElements, parse(gpa, buf.items, .{ .max_depth = 2, .max_elements = 64 }));
    var deep_ok = try parse(gpa, buf.items, .{ .max_depth = 2, .max_elements = 65 });
    defer deep_ok.deinit();
}

test "max_elements counts comments, processing instructions and CDATA sections too" {
    // They were free: 4 MiB of `x<!---->` passed the default cap as one element
    // and built a 550 MB tree.
    const gpa = testing.allocator;
    for ([_][]const u8{
        "<r>x<!---->y<!---->z</r>",
        "<r>x<?p?>y<?p d?>z</r>",
        "<r>x<![CDATA[]]>y<![CDATA[]]>z</r>",
        "<!----><r/><!---->",
        "<?p?><r/><?p?>",
        "<r><!----><a/></r>",
    }) |s| {
        try testing.expectError(error.TooManyElements, parse(gpa, s, .{ .max_elements = 2 }));
        var doc = try parse(gpa, s, .{ .max_elements = 3 });
        doc.deinit();
    }
}

/// `count` distinct names that share the low 12 bits of the unseeded Wyhash
/// these tables used, so that all of them fall into one probe chain.
fn collidingNames(gpa: std.mem.Allocator, count: usize) ![][8]u8 {
    const names = try gpa.alloc([8]u8, count);
    var have: usize = 0;
    var i: u64 = 0;
    while (have < count) : (i += 1) {
        var name: [8]u8 = undefined;
        var x = i;
        for (&name) |*c| {
            c.* = 'a' + @as(u8, @intCast(x % 26));
            x /= 26;
        }
        if (std.hash.Wyhash.hash(0, &name) & 0xfff != 0) continue;
        names[have] = name;
        have += 1;
    }
    return names;
}

test "hash flooding: IDs, prefixes and entity names chosen to collide stay cheap" {
    const gpa = testing.allocator;
    const n = 2000;
    const names = try collidingNames(gpa, n);
    defer gpa.free(names);
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);

    try src.appendSlice(gpa, "<r>");
    for (names) |x| try src.print(gpa, "<e id='{s}'/>", .{x});
    try src.appendSlice(gpa, "</r>");
    keyedhash.test_compares = 0;
    var d = try parse(gpa, src.items, .{});
    for (names) |x| try testing.expectEqualStrings("e", d.getElementById(&x).?.local);
    try testing.expectEqual(@as(u32, n), d.ids.count());
    try testing.expect(keyedhash.test_compares >= n and keyedhash.test_compares < 2 * n);
    d.deinit();

    // Declarations of one element: the duplicate set, the prefix index and the
    // in-scope walk.
    src.clearRetainingCapacity();
    try src.appendSlice(gpa, "<r");
    for (names) |x| try src.print(gpa, " xmlns:{s}='u'", .{x});
    try src.appendSlice(gpa, "/>");
    keyedhash.test_compares = 0;
    d = try parse(gpa, src.items, .{ .max_attributes = n });
    for (names) |x| try testing.expectEqualStrings("u", d.root.resolveNs(&x).?);
    const in_scope = try d.root.inScopeNamespaces(gpa);
    gpa.free(in_scope);
    try testing.expectEqual(@as(usize, n), in_scope.len);
    try testing.expect(keyedhash.test_compares >= n and keyedhash.test_compares < 2 * n);
    d.deinit();

    // Attribute names of one element.
    src.clearRetainingCapacity();
    try src.appendSlice(gpa, "<r");
    for (names) |x| try src.print(gpa, " {s}=''", .{x});
    try src.appendSlice(gpa, "/>");
    keyedhash.test_compares = 0;
    d = try parse(gpa, src.items, .{ .max_attributes = n });
    try testing.expect(keyedhash.test_compares < n / 4);
    d.deinit();

    // Entity declarations.
    src.clearRetainingCapacity();
    try src.appendSlice(gpa, "<!DOCTYPE r [");
    for (names) |x| try src.print(gpa, "<!ENTITY {s} ''>", .{x});
    try src.appendSlice(gpa, "]><r/>");
    keyedhash.test_compares = 0;
    d = try parse(gpa, src.items, .{ .doctype = .internal_entities });
    try testing.expect(keyedhash.test_compares < n / 4);
    d.deinit();

    // The streaming reader's bindings.
    src.clearRetainingCapacity();
    try src.appendSlice(gpa, "<r");
    for (names) |x| try src.print(gpa, " xmlns:{s}='u'", .{x});
    try src.appendSlice(gpa, "/>");
    var input: std.Io.Reader = .fixed(src.items);
    var r: Reader = .init(gpa, &input, .{ .max_attributes = n });
    defer r.deinit();
    while (try r.next() != .element_start) {}
    keyedhash.test_compares = 0;
    for (names) |x| try testing.expectEqualStrings("u", r.resolveNs(&x).?);
    try testing.expect(keyedhash.test_compares >= n and keyedhash.test_compares < 4 * n);
}
