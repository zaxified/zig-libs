// SPDX-License-Identifier: MIT

//! Writes PDF 1.7 documents: pages with text in embedded TrueType or CFF fonts,
//! lines, rectangles, images, links and bookmarks.
//!
//! The caller lays the page out; this module only writes down what stands
//! where. Coordinates are points (1/72 inch) from the **upper left corner** of
//! the page, y down, as layouts count them; a text's y is its baseline.
//!
//! The document goes to a `std.Io.Writer` object by object while it is made,
//! so only one page, the fonts and the images' numbers are in memory. The
//! same calls give the same bytes: nothing here reads a clock or chance.
//!
//! Text can be searched and copied, whatever its script: every font carries
//! the characters of its glyphs (`ToUnicode`).
//!
//! `Options.tagged` makes a tagged PDF (ISO 32000-1 14.7-14.8) that screen
//! readers follow: the caller opens structure elements (`Page.tagOpen`), what
//! it draws inside them is marked content, and page decoration is an artifact
//! (`Page.artifactOpen`). In such a document drawing outside both is an error.

const std = @import("std");
const fontsubset = @import("fontsubset");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

pub const meta = .{
    .doc = "PDF 1.7 writer: pages of text in embedded, subset TrueType and CFF fonts (Identity-H with ToUnicode, so any script can be searched and copied), lines, rectangles, Bezier paths (ellipses, arcs, rounded rectangles), rotated text, axial, radial and sweep gradients, clipping, stroke caps and joins, opacity and blend modes, tiling patterns, RGB/grey/alpha images, PNG (interlaced and animated too) and JPEG files, links to addresses, pages and named destinations, nested bookmarks, page labels, document information, PDF/A-2 and -3 (levels B, U, A; attached files under -3), annotations (links, text notes, free-text boxes, highlight, underline, strike-out, line, square, circle; each with an appearance), opt-in tagged PDF (structure tree, marked content, artifacts; PDF/UA-1 claim); streams to a std.Io.Writer, deterministic; typst's pdf-writer/krilla as the model",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .codec,
    .concurrency = .single_owner,
    .model_after = "typst/pdf-writer and krilla (Rust)",
    .deps = .{"fontsubset"},
};

pub const Error = Allocator.Error || Writer.Error || fontsubset.SubsetError || error{
    /// Text that is not UTF-8.
    InvalidUtf8,
    /// A position, size or width that is not a number, or past ±1e9; a width
    /// or dash below zero, a dash of nothing but zeros; a date that is none.
    BadNumber,
    /// The pixels do not fit the width and height, a JPEG that is damaged
    /// or of a kind PDF viewers do not show alike (CMYK, 12 bits), or a PNG
    /// that is damaged or past the size limits.
    BadImage,
    /// `popClip` without a clip of this page to end.
    NoClip,
    /// PDF/A: the colour profile is not one a PDF/A-3 output intent may hold
    /// (an RGB profile of a version 2 or 4 file).
    BadProfile,
    /// PDF/A: a text with a character XML 1.0 forbids, or a block of XMP that
    /// is not balanced markup.
    BadMetadata,
    /// An attached file whose name, media type, description or date cannot
    /// be written, or whose name is already taken.
    BadAttachment,
    /// A path that does not begin with a move, or a pie of no angle or more
    /// than a full turn; a negative radius.
    BadPath,
    /// A gradient whose stops do not run from offset 0 to 1 in order (each
    /// at least 0.0001 after the one before), a radius below zero, or both
    /// ends of an axial gradient at one point.
    BadShading,
    /// Tagged PDF: drawing, or a link, outside a structure element that can
    /// hold content and outside an artifact.
    Untagged,
    /// Tagged PDF: a tag call that does not fit (no tagged document, no open
    /// element to close, an element in a parent that cannot hold it, a figure
    /// in an artifact), a tagged document without a language, PDF/A level A or
    /// PDF/UA without tagging, or a PDF/UA claim without title and language.
    BadTag,
    /// A figure without an alternative text.
    MissingAlt,
    /// Tagged or PDF/A level U/A: a text with a character the font lacks (it
    /// would be drawn as the "missing" box and copy as nothing) or one a
    /// `ToUnicode` map may not hold (U+0000, U+FFFE, U+FFFF).
    UnmappedText,
    /// A named destination whose name is empty, has a character outside
    /// printable ASCII or is already taken; or a link to a page that does not
    /// exist yet, or to a name that no destination of the document has.
    BadDestination,
    /// A tiling pattern the module cannot make: a tile or a step that is not
    /// above zero, a matrix that cannot be inverted, a path given both a
    /// colour and a pattern to fill with, a pattern that is not this
    /// document's; or something a tile cannot hold: text, a link, a
    /// destination, a bookmark, a structure tag, an artifact, another pattern.
    BadPattern,
    /// An annotation the module cannot make: a markup without a rectangle, or
    /// with one whose width or height is not above zero.
    BadAnnotation,
    /// A `FontId` that is not this document's.
    BadFont,
    /// `end` of a page that has ended, `finish` of a finished document.
    Finished,
};

pub const Color = struct {
    r: u8 = 0,
    g: u8 = 0,
    b: u8 = 0,

    pub const black: Color = .{};
    pub const white: Color = .gray(255);

    pub fn gray(v: u8) Color {
        return .{ .r = v, .g = v, .b = v };
    }
};

pub const Rect = struct { x: f64, y: f64, w: f64, h: f64 };

/// A place on the page, in points from the upper left corner, y down.
pub const Point = struct { x: f64, y: f64 };

/// One step of a path (ISO 32000-1 8.5.2). The first of a path is a `move`.
pub const Segment = union(enum) {
    /// `m`: starts a new subpath.
    move: Point,
    /// `l`: a straight line from the current point.
    line: Point,
    /// `c` (8.5.2.2): a cubic Bezier curve from the current point to `to`,
    /// leaving towards `c1` and arriving from `c2`.
    curve: struct { c1: Point, c2: Point, to: Point },
    /// `v`: a cubic curve whose first control point is the current point.
    curve_v: struct { c2: Point, to: Point },
    /// `y`: a cubic curve whose second control point is its end.
    curve_y: struct { c1: Point, to: Point },
    /// `h`: a line back to the start of the subpath.
    close,
};

/// How a path is painted (ISO 32000-1 8.5.3): filled, stroked, or both.
/// With neither, the path paints nothing.
pub const PathStyle = struct {
    fill: ?Color = null,
    /// Fill with this tiling pattern instead of a colour (ISO 32000-1 8.7.3,
    /// `/Pattern cs` and `scn`); with `fill` also set, the call is `BadPattern`.
    /// The even-odd rule applies as for a colour.
    pattern: ?PatternId = null,
    stroke: ?Stroke = null,
    /// The even-odd rule (`f*`) instead of the nonzero winding one (`f`).
    even_odd: bool = false,
};

/// A colour at a place along a gradient: `offset` 0 at its start, 1 at its end.
pub const Stop = struct { offset: f64, color: Color };

/// A gradient along the line from (`x0`, `y0`) to (`x1`, `y1`), in page
/// coordinates (ISO 32000-1 8.7.4.5.3, shading type 2). The stops run from
/// offset 0 to 1, each at least 0.0001 after the one before; a hard edge is
/// two stops that close. `extend_*`: go on painting the end colour beyond it.
pub const Axial = struct {
    x0: f64,
    y0: f64,
    x1: f64,
    y1: f64,
    stops: []const Stop,
    extend_start: bool = true,
    extend_end: bool = true,
};

/// A gradient between the circle at (`x0`, `y0`) of radius `r0` and the one at
/// (`x1`, `y1`) of radius `r1` (ISO 32000-1 8.7.4.5.4, shading type 3).
pub const Radial = struct {
    x0: f64,
    y0: f64,
    r0: f64,
    x1: f64,
    y1: f64,
    r1: f64,
    stops: []const Stop,
    extend_start: bool = true,
    extend_end: bool = true,
};

/// A gradient that turns about the centre (`cx`, `cy`), in page coordinates
/// (shading type 1 with a PostScript calculator function, the way krilla does
/// it; the PDF has no sweep of its own). Angles are in degrees, counterclockwise
/// as seen from the +x direction (the page's y is down). The stops run over
/// `start_angle` to `end_angle`, at most 360 degrees apart (null: one full
/// turn, `start_angle` + 360); beyond `end_angle` the last colour goes on. The shading
/// paints only inside `area` (a function shading has a finite domain), so give
/// it what the gradient is to cover. At most 97 stops.
pub const Sweep = struct {
    cx: f64,
    cy: f64,
    start_angle: f64 = 0,
    end_angle: ?f64 = null,
    area: Rect,
    stops: []const Stop,
};

/// A page's width and height in points.
pub const Size = struct {
    w: f64,
    h: f64,

    pub const a3: Size = .mm(297, 420);
    pub const a4: Size = .mm(210, 297);
    pub const a5: Size = .mm(148, 210);
    pub const letter: Size = .{ .w = 612, .h = 792 };
    pub const legal: Size = .{ .w = 612, .h = 1008 };

    pub fn mm(w: f64, h: f64) Size {
        return .{ .w = w * 72 / 25.4, .h = h * 72 / 25.4 };
    }

    pub fn landscape(s: Size) Size {
        return .{ .w = s.h, .h = s.w };
    }
};

pub const Date = struct {
    year: u16,
    month: u8,
    day: u8,
    hour: u8 = 0,
    minute: u8 = 0,
    second: u8 = 0,
    /// Minutes east of UTC, less than a day; null: unknown.
    offset: ?i16 = null,

    /// Every field has the digits the file gives it.
    fn valid(c: Date) bool {
        if (c.offset) |o| if (@abs(o) >= 24 * 60) return false;
        return c.year <= 9999 and c.month >= 1 and c.month <= 12 and c.day >= 1 and c.day <= 31 and
            c.hour <= 23 and c.minute <= 59 and c.second <= 59;
    }
};

/// How an attached file relates to the document (`AFRelationship`, ISO
/// 19005-3 6.8): a Factur-X invoice's XML is `.data`, or `.alternative` for
/// another rendering of the same content.
pub const Relationship = enum { source, data, alternative, supplement, unspecified };

/// A file carried inside the document (an invoice's XML). The caller makes the
/// bytes; the module only wraps them.
pub const Attachment = struct {
    /// Printable ASCII without `/` and `\`, unique in the document.
    name: []const u8,
    data: []const u8,
    /// `type/subtype` of letters, digits and `.+-_`: "text/xml".
    media_type: []const u8 = "application/octet-stream",
    description: []const u8 = "",
    relationship: Relationship = .unspecified,
    /// When the file was last changed.
    modified: ?Date = null,
};

/// Conformance level of ISO 19005-3: B (visually reproducible), U (B and every
/// text maps to Unicode) or A (U and tagged: `Options.tagged` is required).
pub const Conformance = enum { b, u, a };

/// The standard structure types of ISO 32000-1 14.8.4 the module writes, as
/// `/S` values. The `Document` element at the root is always there.
pub const Role = enum { sect, h1, h2, h3, h4, h5, h6, p, l, li, lbl, lbody, table, tr, th, td, figure, link, span, annot };

/// What a header cell heads (`Scope` attribute of the table layout, 14.8.5.7).
pub const Scope = enum { column, row, both };

/// What a structure element carries besides its type.
pub const Tag = struct {
    /// Alternative text; required for a `figure`; for a `link` it is the
    /// annotation's `/Contents`, and for an `annot` the `/Contents` of a note
    /// or markup that has none of its own.
    alt: []const u8 = "",
    /// Language of this element's text ("cs-CZ") where it differs from the
    /// document's.
    lang: []const u8 = "",
    /// For `th` and `td` only.
    scope: ?Scope = null,
};

/// What an artifact is (ISO 32000-1 14.8.2.2): `plain` writes none of its
/// type.
pub const ArtifactKind = enum { plain, pagination, layout, page, background };

/// The icon name a text note carries (`/Name`, ISO 32000-1 12.5.6.4). The
/// picture is the module's own appearance stream, the same for each; the name
/// is what a viewer that makes its own icon, or a reader of the file, goes by.
pub const NoteIcon = enum { note, comment, key, help, insert, paragraph };

/// The text markup annotations (ISO 32000-1 12.5.6.10): the background of the
/// text is coloured, a line runs under it, a line runs through it.
pub const MarkupKind = enum { highlight, underline, strike_out };

/// What a text note or a markup carries besides its place.
pub const AnnotSpec = struct {
    /// The text of a note or the comment on a markup (`/Contents`); UTF-16BE
    /// where it holds more than ASCII. A tagged document with a PDF/UA claim
    /// needs one, from here or from the `Annot` element's `alt` (`MissingAlt`).
    contents: []const u8 = "",
    /// Who made it (`/T`, the title of the popup of a viewer).
    author: []const u8 = "",
    /// When it was last changed (`/M`).
    modified: ?Date = null,
    /// The colour of the note's icon or of the markup; null: yellow for a note
    /// and a highlight, green for an underline, red for a strike-out.
    color: ?Color = null,
};

/// What a free-text box (`Page.freeText`) looks like.
pub const FreeTextStyle = struct {
    /// The font and the em of the text, in points; the size is above 0.
    font: FontId,
    size: f64,
    color: Color = .black,
    /// The colour of the frame; null draws none.
    border: ?Color = null,
    /// The thickness of the frame, in points: above 0 and under half the
    /// shorter side of the box.
    border_width: f64 = 1,
    /// The background of the box; null leaves it clear.
    fill: ?Color = null,
};

/// The look of a line, square or circle annotation.
pub const ShapeStyle = struct {
    /// The colour of the outline (`/C`).
    color: Color = .{ .r = 220 },
    /// The thickness of the outline, above 0 (`BadAnnotation` otherwise).
    width: f64 = 1,
    /// Lengths of a dash and the gap behind it (`/BS /D`).
    dash: ?[2]f64 = null,
    /// The inside of a square or circle (`/IC`); a line has none.
    fill: ?Color = null,
};

/// The side of a text note's icon, in points.
pub const note_size: f64 = 20;

/// Which part of ISO 19005 is written: 2 (PDF/A-2) or 3 (PDF/A-3). Part 3 is
/// the only one that lets a file carry attachments, which need not be PDF/A
/// themselves; part 2 allows an embedded file only if it is PDF/A, which the
/// module cannot prove, so `Document.attach` refuses it there.
pub const Part = enum { two, three };

/// Asks for a PDF/A file (ISO 19005-3 by default, level B by default). The module writes the XMP
/// metadata, the output intent, the identifier and a list of the attached
/// files; it embeds every font. Every colour it draws is in a device space,
/// which PDF/A allows only against an output intent, so the profile is
/// required. What cannot be made conforming is refused by `Document.init`.
pub const PdfA = struct {
    /// The part of the standard: `pdfaid:part` says it. Part 2 has no
    /// attachments (`BadAttachment`) and no `AF` entries; the rest is alike.
    part: Part = .three,
    /// B, U or A. U and A make `Page.text` refuse a character that has no
    /// Unicode value (`UnmappedText`); A needs `Options.tagged`.
    conformance: Conformance = .b,
    /// Also claim PDF/UA-1 (ISO 14289-1) in the XMP, with its extension
    /// schema. Needs `Options.tagged`, a title and a language; the module
    /// writes the rest PDF/UA asks of a document it makes (marked, `Tabs`,
    /// `DisplayDocTitle`, alternative texts), the caller's structure is the
    /// caller's.
    pdfua: bool = false,
    /// An ICC profile of the RGB colours drawn, normally sRGB; the bytes
    /// outlive the document. The module ships none (as it ships no font).
    profile: []const u8,
    /// `OutputConditionIdentifier`, the name of the profile.
    condition: []const u8 = "sRGB IEC61966-2.1",
    /// Items `<rdf:li rdf:parseType="Resource">…</rdf:li>` of a `pdfaSchema`
    /// list, declaring the properties of `properties`; XMP's own schemas
    /// (dc, pdf, xmp, pdfaid) need none. A sanity check on the tags is made,
    /// not a validation: a tag's attribute values hold no `>`.
    extension_schemas: []const u8 = "",
    /// `<rdf:Description rdf:about="" xmlns:p="…">…</rdf:Description>` blocks
    /// with the properties of a schema declared above (Factur-X's).
    properties: []const u8 = "",

    fn check(pa: PdfA, o: *const Options) Error!void {
        return checkPdfA(pa, o);
    }
};

pub const Options = struct {
    /// Make a PDF/A-3 file; null: a plain PDF 1.7.
    pdfa: ?PdfA = null,
    title: []const u8 = "",
    author: []const u8 = "",
    subject: []const u8 = "",
    /// The program the document was made in.
    creator: []const u8 = "",
    created: ?Date = null,
    /// The language of the text, "cs-CZ": screen readers go by it.
    language: []const u8 = "",
    /// Make a tagged PDF: see `Page.tagOpen`. Needs `language`. Text then
    /// maps to Unicode as PDF/A level U wants (`UnmappedText`).
    tagged: bool = false,
    /// Deflate the contents; off to read them while debugging.
    compress: bool = true,
    /// Keep the fonts' instructions for coarse pixel grids; paper and
    /// today's viewers do without.
    hinting: bool = false,
};

pub const FontId = enum(u16) { _ };
pub const ImageId = enum(u32) { _ };
pub const ShadingId = enum(u32) { _ };
/// A tiling pattern made by `Document.beginPattern` and `Tile.finish`.
pub const PatternId = enum(u32) { _ };

/// An affine transformation in the PDF's notation (ISO 32000-1 8.3.3): a point
/// (x, y) goes to (`a` x + `c` y + `e`, `b` x + `d` y + `f`). The identity by default.
pub const Matrix = struct {
    a: f64 = 1,
    b: f64 = 0,
    c: f64 = 0,
    d: f64 = 1,
    e: f64 = 0,
    f: f64 = 0,
};

/// A tiling pattern's cell and how it is laid out (ISO 32000-1 8.7.3.1,
/// `PatternType 1`, coloured: `PaintType 1`).
pub const PatternSpec = struct {
    /// The cell, in points: what the tile draws is clipped to
    /// `0..width` by `0..height` (the `/BBox`), y down from its upper left.
    width: f64,
    height: f64,
    /// The distance between cells (`/XStep`, `/YStep`); null is the cell's own
    /// size, so the cells touch. Above the size they leave gaps, below it they overlap.
    x_step: ?f64 = null,
    y_step: ?f64 = null,
    /// Where the cells lie on the page, in the page's own coordinates (y down,
    /// from its upper left, like everything the module draws): with the
    /// identity, a cell's upper left corner is the page's. The pattern is fixed
    /// to the page, not to the path it fills.
    matrix: Matrix = .{},
};

pub const TextStyle = struct {
    font: FontId,
    /// The em, in points.
    size: f64,
    color: Color = .black,
    /// Kern the pairs as the font says (`fontsubset.Kerning`, script `latn`):
    /// `Page.text` and `textRotated` place the glyphs with `TJ`, and
    /// `Document.textWidth` measures the same. A font whose layout tables
    /// cannot be read is `BadFont` then.
    kerning: bool = false,
};

/// How the open end of a stroked line is finished (`J`, ISO 32000-1 8.4.3.3).
pub const Cap = enum {
    /// Square off at the end point (the PDF default, `0 J`).
    butt,
    /// A half circle of the line's width round the end point (`1 J`).
    round,
    /// Square off half the line's width beyond the end point (`2 J`).
    projecting_square,
};

/// How two stroked segments meet at a corner (`j`, ISO 32000-1 8.4.3.4).
pub const Join = enum {
    /// Extend the outer edges to a point, up to `Stroke.miter_limit` (the PDF default, `0 j`).
    miter,
    /// A circular arc round the corner (`1 j`).
    round,
    /// Cut the corner off flat (`2 j`).
    bevel,
};

pub const Stroke = struct {
    width: f64 = 0.5,
    color: Color = .black,
    /// Lengths of a dash and the gap behind it.
    dash: ?[2]f64 = null,
    /// The end of an open line or a dash. An operator is written only when it
    /// differs from the PDF default, and undone after the stroke.
    cap: Cap = .butt,
    /// The corners of a line. Same rule as `cap`.
    join: Join = .miter,
    /// A mitered corner sharper than this ratio of miter length to line width
    /// (ISO 32000-1 8.4.3.5) is bevelled instead. Not below 1 (`BadNumber`: the PDF defines nothing lower)
    /// and finite; the default is the PDF's 10.
    miter_limit: f64 = 10,
};

/// How the numbers of a range of pages are written (`/S` of ISO 32000-1
/// 12.4.2): 1 2 3, I II III, i ii iii, A B C ... Z AA BB, a b c ... z aa bb.
pub const LabelStyle = enum { decimal, roman_upper, roman_lower, letters_upper, letters_lower };

/// The labels of a run of pages from a first one on, up to the next
/// `Document.setPageLabel` (ISO 32000-1 12.4.2).
pub const PageLabel = struct {
    /// Null: the label is the prefix alone.
    style: ?LabelStyle = .decimal,
    /// Text before the number ("A-"); UTF-8.
    prefix: []const u8 = "",
    /// The number of the first page of the run, from 1 to 10^9.
    start: u32 = 1,
};

/// How what is painted is combined with what is below it (ISO 32000-1 11.3.5,
/// the separable and non-separable blend modes).
pub const BlendMode = enum {
    normal,
    multiply,
    screen,
    overlay,
    darken,
    lighten,
    color_dodge,
    color_burn,
    hard_light,
    soft_light,
    difference,
    exclusion,
    hue,
    saturation,
    color,
    luminosity,
};

/// Opacity and blend mode of what is painted until `Page.popGraphicsState`
/// (`ca`, `CA`, `BM` of an `/ExtGState`, ISO 32000-1 8.4.5, 11.6.4.4). Null
/// leaves that setting as it is. Fills, text and images take `fill`; strokes
/// take `stroke`. Opacities are 0 (invisible) to 1, written with four decimals.
pub const Transparency = struct {
    fill: ?f64 = null,
    stroke: ?f64 = null,
    blend: ?BlendMode = null,
};

/// Pixels row by row from the top, no padding between rows, 8 bits a channel.
pub const Image = struct {
    width: u32,
    height: u32,
    pixels: union(enum) {
        gray: []const u8,
        rgb: []const u8,
        /// Alpha last, not multiplied into the colours.
        rgba: []const u8,
    },
};

const Font = struct {
    font: fontsubset.Font,
    used: fontsubset.GlyphSet,
    /// The character each glyph of the subset stands for; 0 for none.
    chars: std.ArrayList(u21),
    /// A text names it, if only with characters it lacks.
    named: bool = false,
    /// The pairs of the font; null when its layout tables are damaged.
    kerning: ?fontsubset.Kerning,
};

const Attached = struct { name: []u8, spec: u32 };

const Label = struct { page: u32, style: ?LabelStyle, prefix: []u8, start: u32 };

/// An `/ExtGState`: opacities in ten-thousandths, as they are written.
const GState = struct { fill: ?u16, stroke: ?u16, blend: ?BlendMode };

/// A named destination: the page object, and y counted from the page's bottom.
const Dest = struct { name: []u8, page: u32, y: f64 };

const Bookmark = struct { level: u8, title: []u8, page: u32, y: f64 };

const Kid = union(enum) {
    elem: u32,
    mcr: struct { page: u32, mcid: u32 },
    objr: struct { page: u32, annot: u32 },
};

/// A structure element; index 0 is the `Document`, whose `role` is null.
const Elem = struct {
    role: ?Role,
    parent: u32,
    alt: []const u8,
    lang: []const u8,
    scope: ?Scope,
    kids: std.ArrayList(Kid) = .empty,
};

/// A number of the parent tree: a page's marked contents (the element of each
/// MCID) or a link annotation's element.
const ParentEntry = struct {
    key: u32,
    page: u32,
    value: union(enum) { mcids: []u32, annot: u32 },
};

/// The resources a tile's content named: indexes into the document's lists.
const TileResources = struct {
    images: std.ArrayList(u32) = .empty,
    shadings: std.ArrayList(u32) = .empty,
    gstates: std.ArrayList(u32) = .empty,

    fn note(r: *TileResources, gpa: Allocator, list: *std.ArrayList(u32), v: u32) Allocator.Error!void {
        _ = r;
        for (list.items) |x| if (x == v) return;
        try list.append(gpa, v);
    }

    fn deinit(r: *TileResources, gpa: Allocator) void {
        r.images.deinit(gpa);
        r.shadings.deinit(gpa);
        r.gstates.deinit(gpa);
    }
};

/// A pattern as defined: the cell's content and the resources it names.
const PatternDef = struct {
    content: []u8,
    width: f64,
    height: f64,
    x_step: f64,
    y_step: f64,
    matrix: Matrix,
    images: []u32,
    shadings: []u32,
    gstates: []u32,

    fn deinit(x: *PatternDef, gpa: Allocator) void {
        gpa.free(x.content);
        gpa.free(x.images);
        gpa.free(x.shadings);
        gpa.free(x.gstates);
    }

    fn same(a: PatternDef, b: PatternDef) bool {
        return std.mem.eql(u8, a.content, b.content) and a.width == b.width and a.height == b.height and
            a.x_step == b.x_step and a.y_step == b.y_step and std.meta.eql(a.matrix, b.matrix) and
            std.mem.eql(u32, a.images, b.images) and std.mem.eql(u32, a.shadings, b.shadings) and
            std.mem.eql(u32, a.gstates, b.gstates);
    }
};

/// A pattern's object for pages of one height.
const PatternUse = struct { def: u32, height: f64, id: u32 };

const id_catalog = 1;
const id_pages = 2;
const id_resources = 3;
const id_info = 4;

pub const Document = struct {
    gpa: Allocator,
    out: *Writer,
    opts: Options,
    /// Bytes written so far.
    pos: u64 = 0,
    hash: std.crypto.hash.sha2.Sha256 = .init(.{}),
    /// Where object `i + 1` starts; 0 while it is not written.
    offsets: std.ArrayList(u64) = .empty,
    /// One object, before it goes out.
    scratch: Writer.Allocating,
    window: []u8,
    fonts: std.ArrayList(Font) = .empty,
    images: std.ArrayList(u32) = .empty,
    shadings: std.ArrayList(u32) = .empty,
    /// The tiling patterns as defined, and the objects made of them (one for
    /// each page height they are used on: the matrix is in the stream's dictionary).
    patterns: std.ArrayList(PatternDef) = .empty,
    pattern_uses: std.ArrayList(PatternUse) = .empty,
    pages: std.ArrayList(u32) = .empty,
    /// The height of each page of `pages`, for a link that goes there.
    heights: std.ArrayList(f64) = .empty,
    labels: std.ArrayList(Label) = .empty,
    gstates: std.ArrayList(GState) = .empty,
    dests: std.ArrayList(Dest) = .empty,
    /// The names in `dests`, borrowed from it.
    dest_names: std.StringHashMapUnmanaged(void) = .empty,
    /// The names links go to, to check that each has a destination at `finish`.
    dest_refs: std.ArrayList([]u8) = .empty,
    bookmarks: std.ArrayList(Bookmark) = .empty,
    attachments: std.ArrayList(Attached) = .empty,
    /// Tagged: the structure elements, the open ones (a stack of indexes) and
    /// the parent tree's entries; the next key of its number tree.
    elems: std.ArrayList(Elem) = .empty,
    open_tags: std.ArrayList(u32) = .empty,
    parents: std.ArrayList(ParentEntry) = .empty,
    next_key: u32 = 0,
    /// A free-text annotation names a font in its `/DA`: the catalog then has
    /// an `/AcroForm` whose `/DR` holds the fonts.
    has_free_text: bool = false,
    /// `finish` has written the file.
    finished: bool = false,

    /// Starts the document. `out` and the strings of `opts` must outlive it.
    /// A call refused for what it was given (any error but `OutOfMemory` and
    /// `WriteFailed`) leaves the document as it was; after those two, or an
    /// error of `finish`, it is good only for `deinit`.
    pub fn init(gpa: Allocator, out: *Writer, opts: Options) Error!Document {
        for ([_][]const u8{ opts.title, opts.author, opts.subject, opts.creator, opts.language }) |s|
            if (!std.unicode.utf8ValidateSlice(s)) return error.InvalidUtf8;
        if (opts.created) |c| if (!c.valid()) return error.BadNumber;
        if (opts.pdfa) |pa| try pa.check(&opts);
        if (opts.tagged and opts.language.len == 0) return error.BadTag;
        const window = try gpa.alloc(u8, if (opts.compress) std.compress.flate.max_window_len else 0);
        errdefer gpa.free(window);
        var d: Document = .{
            .gpa = gpa,
            .out = out,
            .opts = opts,
            // the compressor wants a buffer to start with
            .scratch = try .initCapacity(gpa, 4096),
            .window = window,
        };
        errdefer d.scratch.deinit();
        errdefer d.offsets.deinit(gpa);
        if (opts.tagged) {
            try d.elems.append(gpa, .{ .role = null, .parent = 0, .alt = &.{}, .lang = &.{}, .scope = null });
        }
        errdefer d.elems.deinit(gpa);
        for (0..id_info) |_| _ = try d.newId();
        // bytes past 0x7f in the second line tell programs the file is binary
        try d.emit("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n");
        return d;
    }

    pub fn deinit(d: *Document) void {
        const gpa = d.gpa;
        for (d.fonts.items) |*f| {
            f.used.deinit(gpa);
            f.chars.deinit(gpa);
            if (f.kerning) |*k| k.deinit();
        }
        d.fonts.deinit(gpa);
        for (d.bookmarks.items) |b| gpa.free(b.title);
        d.bookmarks.deinit(gpa);
        for (d.attachments.items) |a| gpa.free(a.name);
        d.attachments.deinit(gpa);
        for (d.elems.items) |*e| {
            gpa.free(e.alt);
            gpa.free(e.lang);
            e.kids.deinit(gpa);
        }
        d.elems.deinit(gpa);
        d.open_tags.deinit(gpa);
        for (d.parents.items) |e| switch (e.value) {
            .mcids => |m| gpa.free(m),
            .annot => {},
        };
        d.parents.deinit(gpa);
        d.images.deinit(gpa);
        d.shadings.deinit(gpa);
        for (d.patterns.items) |*x| x.deinit(gpa);
        d.patterns.deinit(gpa);
        d.pattern_uses.deinit(gpa);
        d.pages.deinit(gpa);
        d.heights.deinit(gpa);
        for (d.labels.items) |l| gpa.free(l.prefix);
        d.labels.deinit(gpa);
        d.gstates.deinit(gpa);
        for (d.dests.items) |x| gpa.free(x.name);
        d.dests.deinit(gpa);
        d.dest_names.deinit(gpa);
        for (d.dest_refs.items) |x| gpa.free(x);
        d.dest_refs.deinit(gpa);
        d.offsets.deinit(gpa);
        d.scratch.deinit();
        gpa.free(d.window);
        d.* = undefined;
    }

    /// Takes a font into the document, TrueType or CFF (version 1) outlines;
    /// its bytes must outlive it. A TrueType subset goes in as `/FontFile2`
    /// under a CIDFontType2, a CFF one, CID-keyed, as `/FontFile3`
    /// `/CIDFontType0C` under a CIDFontType0 (ISO 32000-1 9.7.4, 9.9).
    /// Only the glyphs used go into the file, nothing when no text names it.
    pub fn addFont(d: *Document, bytes: []const u8, face: u32) Error!FontId {
        const font: fontsubset.Font = try .parse(bytes, face);
        if (!font.embedding.allowsSubset()) return error.EmbeddingForbidden;
        try d.fonts.ensureUnusedCapacity(d.gpa, 1);
        var used: fontsubset.GlyphSet = try .init(d.gpa);
        errdefer used.deinit(d.gpa);
        var chars: std.ArrayList(u21) = .empty;
        errdefer chars.deinit(d.gpa);
        try chars.append(d.gpa, 0);
        const kerning: ?fontsubset.Kerning = fontsubset.Kerning.init(d.gpa, &font, .{}) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => null, // damaged layout tables only refuse a kerned text
        };
        d.fonts.appendAssumeCapacity(.{ .font = font, .used = used, .chars = chars, .kerning = kerning });
        return @fromBackingInt(@intCast(d.fonts.items.len - 1));
    }

    /// The font as read: its metrics, and whether it has a character. `id` is one
    /// this document's `addFont` gave; another is `BadFont`.
    pub fn fontInfo(d: *const Document, id: FontId) error{BadFont}!*const fontsubset.Font {
        if (@backingInt(id) >= d.fonts.items.len) return error.BadFont;
        return &d.fonts.items[@backingInt(id)].font;
    }

    /// The glyphs of a text's characters, for `Kerning`; a copy starts again.
    const Glyphs = struct {
        font: *const fontsubset.Font,
        it: std.unicode.Utf8Iterator,

        pub fn next(g: *Glyphs) ?u16 {
            return g.font.glyph(g.it.nextCodepoint() orelse return null) orelse 0;
        }
    };

    /// The codes of the characters left in `it`, four hex digits each, and the
    /// subset's record of the glyphs and what they stand for. With `adjust`
    /// (font units, one per character) the string is broken where the pen
    /// moves, inside a `TJ` array the caller opens and closes.
    fn writeGlyphs(d: *Document, f: *Font, w: *Writer, it: *std.unicode.Utf8Iterator, adjust: ?[]const i32) Error!void {
        var i: usize = 0;
        while (it.nextCodepoint()) |cp| : (i += 1) {
            // Before the glyph: what the pair it closes moves the pen by. TJ
            // counts thousandths of the em, to the left.
            if (adjust) |a| if (i != 0 and a[i - 1] != 0) {
                try w.writeAll("> ");
                try writeNumber(w, @as(f64, @floatFromInt(-@as(i64, a[i - 1]))) * 1000 / @as(f64, @floatFromInt(f.font.units_per_em)));
                try w.writeAll(" <");
            };
            const gid = f.font.glyph(cp) orelse 0;
            try f.chars.ensureUnusedCapacity(d.gpa, 1);
            const id = try f.used.add(d.gpa, gid);
            // two characters can share a glyph (a space and a no-break
            // space): copied text gets the one met first
            if (id == f.chars.items.len) f.chars.appendAssumeCapacity(cp);
            try w.print("{x:0>4}", .{id});
        }
    }

    /// How wide the text will be, in points.
    pub fn textWidth(d: *const Document, style: TextStyle, text: []const u8) error{ InvalidUtf8, BadFont }!f64 {
        const f = try d.fontInfo(style.font);
        var units: i64 = 0;
        var it = (try std.unicode.Utf8View.init(text)).iterator();
        if (style.kerning) {
            const kerning = if (d.fonts.items[@backingInt(style.font)].kerning) |*k| k else return error.BadFont;
            units = kerning.total(Glyphs{ .font = f, .it = it }) catch return error.BadFont;
        }
        while (it.nextCodepoint()) |cp| units +|= f.advance(f.glyph(cp) orelse 0);
        return @as(f64, @floatFromInt(units)) * style.size / @as(f64, @floatFromInt(f.units_per_em));
    }

    /// Writes an image into the document; it can be drawn any number of times.
    pub fn addImage(d: *Document, img: Image) Error!ImageId {
        const count = @as(u64, img.width) * img.height;
        const data: []const u8, const channels: u64 = switch (img.pixels) {
            .gray => |p| .{ p, 1 },
            .rgb => |p| .{ p, 3 },
            .rgba => |p| .{ p, 4 },
        };
        if (count == 0 or data.len != count *| channels) return error.BadImage;
        if (channels != 4) {
            const space = if (channels == 1) "/DeviceGray" else "/DeviceRGB";
            return d.imageObject(img.width, img.height, space, null, data, .deflate);
        }
        const n: usize = data.len / 4;
        const split = try d.gpa.alloc(u8, data.len);
        defer d.gpa.free(split);
        var opaque_all = true;
        for (0..n) |i| {
            split[i * 3 ..][0..3].* = data[i * 4 ..][0..3].*;
            split[n * 3 + i] = data[i * 4 + 3];
            opaque_all = opaque_all and data[i * 4 + 3] == 255;
        }
        var mask: ?u32 = null;
        if (!opaque_all) {
            const id = try d.imageObject(img.width, img.height, "/DeviceGray", null, split[n * 3 ..], .deflate);
            mask = d.images.pop().?; // it is drawn only through its image
            std.debug.assert(@backingInt(id) == d.images.items.len);
        }
        return d.imageObject(img.width, img.height, "/DeviceRGB", mask, split[0 .. n * 3], .deflate);
    }

    /// The same for a JPEG file, which goes in as it is.
    pub fn addJpeg(d: *Document, bytes: []const u8) Error!ImageId {
        const info = try jpegInfo(bytes);
        return d.imageObject(info.width, info.height, if (info.channels == 1) "/DeviceGray" else "/DeviceRGB", null, bytes, .jpeg);
    }

    /// The same for a PNG file (ISO/IEC 15948): grey, RGB, palette, grey with
    /// alpha and RGBA, of 1, 2, 4, 8 or 16 bits. The picture is decoded and
    /// written as 8 bits a channel (16 bits are rounded to 8), palettes
    /// expanded; alpha, or a `tRNS` chunk, becomes a soft mask unless
    /// everything is opaque. Colour management chunks (`gAMA`, `iCCP`, ...)
    /// are ignored. Interlaced (Adam7) files are read; an animated (APNG)
    /// file is drawn as its default image (`IDAT`), its animation chunks
    /// being checked for their CRC and skipped. Refused with `BadImage`: a bad
    /// signature, chunk order or CRC, truncated or inconsistent data, more
    /// than `png_max_side` pixels a side or `png_max_pixels` in all. The document is as it was after a refusal.
    pub fn addPng(d: *Document, bytes: []const u8) Error!ImageId {
        const img = try decodePng(d.gpa, bytes);
        defer img.deinit(d.gpa);
        var mask: ?u32 = null;
        if (img.alpha) |a| if (!std.mem.allEqual(u8, a, 255)) {
            const id = try d.imageObject(img.width, img.height, "/DeviceGray", null, a, .deflate);
            mask = d.images.pop().?; // it is drawn only through its image
            std.debug.assert(@backingInt(id) == d.images.items.len);
        };
        return d.imageObject(img.width, img.height, if (img.channels == 1) "/DeviceGray" else "/DeviceRGB", mask, img.color, .deflate);
    }

    /// A gradient along a line, to be painted with `Page.shade` or
    /// `Page.fillShading` (ISO 32000-1 8.7.4.5.3). Two stops make a type 2
    /// function of the colours (7.10.3), more a type 3 stitching of those
    /// (7.10.4); the colours are DeviceRGB, which PDF/A takes against its output
    /// intent.
    pub fn addAxialShading(d: *Document, a: Axial) Error!ShadingId {
        try checkNumbers(&.{ a.x0, a.y0, a.x1, a.y1 });
        try checkStops(a.stops);
        if (a.x0 == a.x1 and a.y0 == a.y1) return error.BadShading; // paints nothing
        try d.shadings.ensureUnusedCapacity(d.gpa, 1);
        const id = try d.newId();
        const w = d.begin();
        try w.writeAll("<< /ShadingType 2 /ColorSpace /DeviceRGB /Coords [");
        // the shading is drawn in a space turned y down by `Page`, so the
        // coordinates stay the caller's
        try writeNumbers(w, &.{ a.x0, a.y0, a.x1 });
        try writeNumber(w, a.y1);
        try w.writeAll("] /Function ");
        try writeFunction(w, a.stops);
        try writeExtend(w, a.extend_start, a.extend_end);
        try d.end(id);
        d.shadings.appendAssumeCapacity(id);
        return @fromBackingInt(@intCast(d.shadings.items.len - 1));
    }

    /// A gradient between two circles, painted the same way (ISO 32000-1
    /// 8.7.4.5.4). Equal centres and radii 0 and `r` make the usual round one.
    pub fn addRadialShading(d: *Document, r: Radial) Error!ShadingId {
        try checkNumbers(&.{ r.x0, r.y0, r.r0, r.x1, r.y1, r.r1 });
        try checkStops(r.stops);
        if (r.r0 < 0 or r.r1 < 0 or (r.r0 == 0 and r.r1 == 0)) return error.BadShading;
        try d.shadings.ensureUnusedCapacity(d.gpa, 1);
        const id = try d.newId();
        const w = d.begin();
        try w.writeAll("<< /ShadingType 3 /ColorSpace /DeviceRGB /Coords [");
        try writeNumbers(w, &.{ r.x0, r.y0, r.r0, r.x1, r.y1 });
        try writeNumber(w, r.r1);
        try w.writeAll("] /Function ");
        try writeFunction(w, r.stops);
        try writeExtend(w, r.extend_start, r.extend_end);
        try d.end(id);
        d.shadings.appendAssumeCapacity(id);
        return @fromBackingInt(@intCast(d.shadings.items.len - 1));
    }

    /// An angular gradient (see `Sweep`): a type 1 shading whose type 4
    /// function (ISO 32000-1 7.10.5) turns the point into an angle, then into
    /// the colour between the two stops around it. PDF/A-2 and -3 allow type 4
    /// functions; the colours are DeviceRGB as in the other gradients.
    pub fn addSweepShading(d: *Document, s: Sweep) Error!ShadingId {
        try checkNumbers(&.{ s.cx, s.cy, s.start_angle, s.end_angle orelse 0 });
        try checkRect(s.area);
        try checkStops(s.stops);
        const span = if (s.end_angle) |e| e - s.start_angle else 360;
        if (!(span >= 0.01 and span <= 360) or s.stops.len > max_sweep_stops) return error.BadShading;
        if (!(s.area.w > 0 and s.area.h > 0)) return error.BadShading;
        try d.shadings.ensureUnusedCapacity(d.gpa, 1);
        var code: std.Io.Writer.Allocating = .init(d.gpa);
        defer code.deinit();
        try writeSweepCode(&code.writer, s, span);
        const fid = try d.newId();
        const sid = try d.newId();
        // the domain is the area, so the function takes the page's own x and y
        var dict: [160]u8 = undefined;
        var dw: Writer = .fixed(&dict);
        dw.writeAll("/FunctionType 4 /Domain [") catch unreachable;
        try writeNumbers(&dw, &.{ s.area.x, s.area.x + s.area.w, s.area.y });
        try writeNumber(&dw, s.area.y + s.area.h);
        dw.writeAll("] /Range [0 1 0 1 0 1]") catch unreachable;
        try d.writeStream(fid, dw.buffered(), code.written(), .deflate);
        const w = d.begin();
        try w.writeAll("<< /ShadingType 1 /ColorSpace /DeviceRGB /Domain [");
        try writeNumbers(w, &.{ s.area.x, s.area.x + s.area.w, s.area.y });
        try writeNumber(w, s.area.y + s.area.h);
        try w.print("] /Function {d} 0 R >>", .{fid});
        try d.end(sid);
        d.shadings.appendAssumeCapacity(sid);
        return @fromBackingInt(@intCast(d.shadings.items.len - 1));
    }

    /// Starts a tiling pattern (ISO 32000-1 8.7.3, `PatternType 1`, coloured:
    /// `PaintType 1`): a cell that repeats over what is filled with it. Draw the
    /// cell on `Tile.page` with the calls of `Page` (paths, rectangles, lines,
    /// ellipses, images, gradients, clips, opacity), in the cell's own
    /// coordinates (y down from its upper left, `spec.width` by `spec.height`),
    /// then `Tile.finish` gives the `PatternId` to fill paths with
    /// (`PathStyle.pattern`, `Page.fillPattern`). The cell is not a page: it
    /// holds no text, link, destination, bookmark, tag or artifact and no other
    /// pattern (`BadPattern`), and in a tagged document its content is not
    /// marked (a pattern is how the filled shape is painted, not content of
    /// its own). The pattern is fixed to the page by `spec.matrix`; the same
    /// pattern used on pages of different heights is written once for each
    /// height. A refused call leaves the document as it was.
    pub fn beginPattern(d: *Document, spec: PatternSpec) Error!Tile {
        const m = spec.matrix;
        try checkNumbers(&.{ spec.width, spec.height, spec.x_step orelse 1, spec.y_step orelse 1, m.a, m.b, m.c, m.d, m.e, m.f });
        const xs = spec.x_step orelse spec.width;
        const ys = spec.y_step orelse spec.height;
        if (!(spec.width > 0 and spec.height > 0 and xs > 0 and ys > 0)) return error.BadPattern;
        if (!(@abs(m.a * m.d - m.b * m.c) > 1e-9)) return error.BadPattern;
        // `patternUse` writes these two. A product of two checked numbers can pass
        // what `writeNumber` converts (about 9e14); 1e14 leaves room for the page height.
        for ([_]f64{ m.c * spec.height + m.e, m.d * spec.height + m.f }) |v| {
            if (@abs(v) > 1e14) return error.BadNumber;
        }
        const res = try d.gpa.create(TileResources);
        res.* = .{};
        return .{
            .page = .{ .doc = d, .size = .{ .w = spec.width, .h = spec.height }, .id = 0, .content = .init(d.gpa), .tile = res },
            .spec = spec,
        };
    }

    /// The name number (`/P<k>`) of the pattern for a page `height` high, its
    /// object written when it is the first use at that height.
    fn patternUse(d: *Document, id: PatternId, height: f64) Error!u32 {
        const def_index: u32 = @backingInt(id);
        for (d.pattern_uses.items, 0..) |u, k| if (u.def == def_index and u.height == height) return @intCast(k);
        const x = d.patterns.items[def_index];
        try d.pattern_uses.ensureUnusedCapacity(d.gpa, 1);
        var dict: Writer.Allocating = .init(d.gpa);
        defer dict.deinit();
        const w = &dict.writer;
        try w.writeAll("/Type /Pattern /PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 ");
        try writeNumbers(w, &.{x.width});
        try writeNumber(w, x.height);
        try w.writeAll("] /XStep ");
        try writeNumber(w, x.x_step);
        try w.writeAll(" /YStep ");
        try writeNumber(w, x.y_step);
        // the tile's own space is y up from its lower left: the cell is turned
        // to y down, the caller's matrix applied, and the page turned to y up
        // again (the page's height is why one object is written per height)
        const m = x.matrix;
        try w.writeAll(" /Matrix [");
        try writeNumbers(w, &.{ m.a, -m.b, -m.c, m.d, m.c * x.height + m.e });
        try writeNumber(w, height - m.d * x.height - m.f);
        try w.writeAll("] /Resources <<");
        if (x.images.len > 0) {
            try w.writeAll(" /XObject <<");
            for (x.images) |i| try w.print(" /I{d} {d} 0 R", .{ i, d.images.items[i] });
            try w.writeAll(" >>");
        }
        if (x.shadings.len > 0) {
            try w.writeAll(" /Shading <<");
            for (x.shadings) |i| try w.print(" /Sh{d} {d} 0 R", .{ i, d.shadings.items[i] });
            try w.writeAll(" >>");
        }
        if (x.gstates.len > 0) {
            try w.writeAll(" /ExtGState <<");
            for (x.gstates) |i| try writeGState(w, d.gstates.items[i], i);
            try w.writeAll(" >>");
        }
        try w.writeAll(" >>");
        const obj = try d.newId();
        try d.writeStream(obj, dict.written(), x.content, .deflate);
        d.pattern_uses.appendAssumeCapacity(.{ .def = def_index, .height = height, .id = obj });
        return @intCast(d.pattern_uses.items.len - 1);
    }

    /// Labels the pages from page `first_page` (counted from 0) on, up to the
    /// next label: roman front matter, "A-1" (`/PageLabels`, ISO 32000-1
    /// 12.4.2). A viewer shows the label next to the page number. Pages before
    /// the first label are numbered 1, 2, 3; a second call for the same page
    /// replaces the first. Labels may be set before the pages exist; one for a
    /// page the document does not have at `finish` (or gave up) is left out.
    /// `first_page` and `start` are at most 10^9 and `start` at least 1
    /// (`BadNumber`); the prefix is UTF-8 (`InvalidUtf8`).
    pub fn setPageLabel(d: *Document, first_page: u32, label: PageLabel) Error!void {
        if (label.start < 1 or label.start > 1_000_000_000 or first_page > 1_000_000_000) return error.BadNumber;
        if (!std.unicode.utf8ValidateSlice(label.prefix)) return error.InvalidUtf8;
        try d.labels.ensureUnusedCapacity(d.gpa, 1);
        const prefix = try d.gpa.dupe(u8, label.prefix);
        const entry: Label = .{ .page = first_page, .style = label.style, .prefix = prefix, .start = label.start };
        for (d.labels.items) |*l| if (l.page == first_page) {
            d.gpa.free(l.prefix);
            l.* = entry;
            return;
        };
        d.labels.appendAssumeCapacity(entry);
    }

    /// The `/ExtGState` of the document that says `t`, made when there is none.
    fn gstateIndex(d: *Document, t: Transparency) Error!usize {
        const q = struct {
            fn of(v: ?f64) ?u16 {
                return @intFromFloat(@round((v orelse return null) * 10000));
            }
        }.of;
        const g: GState = .{ .fill = q(t.fill), .stroke = q(t.stroke), .blend = t.blend };
        for (d.gstates.items, 0..) |x, i| if (std.meta.eql(x, g)) return i;
        try d.gstates.append(d.gpa, g);
        return d.gstates.items.len - 1;
    }

    /// Puts a file into the document. It is listed in the catalog's `AF`
    /// array and `EmbeddedFiles` names, as PDF/A-3 wants for every file; viewers
    /// offer it for saving. A refused file leaves the document as it was.
    pub fn attach(d: *Document, a: Attachment) Error!void {
        if (d.opts.pdfa) |pa| if (pa.part == .two) return error.BadAttachment;
        try checkAttachment(a);
        for (d.attachments.items) |x| if (std.mem.eql(u8, x.name, a.name)) return error.BadAttachment;
        try d.attachments.ensureUnusedCapacity(d.gpa, 1);
        const name = try d.gpa.dupe(u8, a.name);
        errdefer d.gpa.free(name);

        const file_id = try d.newId();
        var buf: [512]u8 = undefined;
        var w: Writer = .fixed(&buf);
        // the media type is a name: its slash is written as #2F
        w.writeAll("/Type /EmbeddedFile /Subtype /") catch unreachable;
        for (a.media_type) |c| if (c == '/') w.writeAll("#2F") catch unreachable else w.writeByte(c) catch unreachable;
        w.print(" /Params << /Size {d}", .{a.data.len}) catch unreachable;
        if (a.modified) |m| {
            w.writeAll(" /ModDate ") catch unreachable;
            writePdfDate(&w, m) catch unreachable;
        }
        w.writeAll(" >>") catch unreachable;
        try d.writeStream(file_id, w.buffered(), a.data, .deflate);

        const spec = try d.newId();
        const s = d.begin();
        try s.writeAll("<< /Type /Filespec /F ");
        try writeString(s, a.name);
        try s.writeAll(" /UF ");
        try writeString(s, a.name);
        if (a.description.len > 0) {
            try s.writeAll(" /Desc ");
            try writeString(s, a.description);
        }
        try s.print(" /AFRelationship /{s} /EF << /F {d} 0 R /UF {d} 0 R >> >>", .{ relationshipName(a.relationship), file_id, file_id });
        try d.end(spec);
        d.attachments.appendAssumeCapacity(.{ .name = name, .spec = spec });
    }

    /// Starts a page. Finish it with `Page.end` before the next one; a page
    /// freed without it is not in the document, nor are its bookmarks.
    pub fn addPage(d: *Document, size: Size) Error!Page {
        try checkNumbers(&.{ size.w, size.h });
        if (size.w <= 0 or size.h <= 0) return error.BadNumber;
        const id = try d.newId();
        var key: u32 = 0;
        if (d.opts.tagged) {
            key = d.next_key;
            d.next_key += 1;
        }
        return .{ .doc = d, .size = size, .id = id, .content = .init(d.gpa), .struct_key = key };
    }

    /// The structure element that content drawn now belongs to: the innermost
    /// open one, the `Document` when none is.
    fn currentElem(d: *const Document) u32 {
        return d.open_tags.getLastOrNull() orelse 0;
    }

    /// The innermost open element of this role, if any.
    fn openRole(d: *const Document, role: Role) ?u32 {
        var i = d.open_tags.items.len;
        while (i > 0) {
            i -= 1;
            const e = d.open_tags.items[i];
            if (d.elems.items[e].role == role) return e;
        }
        return null;
    }

    /// A page freed without `end` takes its marked contents and annotations
    /// out of the structure: the page is not in the file.
    fn dropPage(d: *Document, page: u32) void {
        for (d.elems.items) |*e| {
            var keep: usize = 0;
            for (e.kids.items) |k| {
                const gone = switch (k) {
                    .elem => false,
                    .mcr => |m| m.page == page,
                    .objr => |o| o.page == page,
                };
                if (!gone) {
                    e.kids.items[keep] = k;
                    keep += 1;
                }
            }
            e.kids.shrinkRetainingCapacity(keep);
        }
        var keep: usize = 0;
        for (d.parents.items) |e| {
            if (e.page == page) {
                if (e.value == .mcids) d.gpa.free(e.value.mcids);
            } else {
                d.parents.items[keep] = e;
                keep += 1;
            }
        }
        d.parents.shrinkRetainingCapacity(keep);
    }

    /// Whether text must map to Unicode: PDF/A levels U and A, and every
    /// tagged document.
    fn unicodeText(d: *const Document) bool {
        if (d.opts.tagged) return true;
        return if (d.opts.pdfa) |pa| pa.conformance != .b else false;
    }

    /// Writes the fonts, the page tree and the table of objects, and flushes
    /// the writer. The document is complete then; only `deinit` may follow.
    pub fn finish(d: *Document) Error!void {
        const gpa = d.gpa;
        if (d.finished) return error.Finished;
        // before anything is written: a link to a name nobody defined is the caller's slip
        for (d.dest_refs.items) |ref| {
            if (!d.dest_names.contains(ref)) return error.BadDestination;
        }
        if (d.pages.items.len == 0) { // a document has at least a page
            var p = try d.addPage(.a4);
            defer p.deinit();
            try p.end();
        }
        const font_ids = try gpa.alloc(u32, d.fonts.items.len);
        defer gpa.free(font_ids);
        for (d.fonts.items, font_ids) |*f, *id| id.* = if (f.named) try d.writeFont(f) else 0;

        {
            const w = d.begin();
            try w.writeAll("<< /Font <<");
            for (font_ids, 0..) |id, i| if (id != 0) try w.print(" /F{d} {d} 0 R", .{ i, id });
            try w.writeAll(" >> /XObject <<");
            for (d.images.items, 0..) |id, i| try w.print(" /I{d} {d} 0 R", .{ i, id });
            try w.writeAll(" >>");
            if (d.shadings.items.len > 0) {
                try w.writeAll(" /Shading <<");
                for (d.shadings.items, 0..) |id, i| try w.print(" /Sh{d} {d} 0 R", .{ i, id });
                try w.writeAll(" >>");
            }
            if (d.gstates.items.len > 0) {
                try w.writeAll(" /ExtGState <<");
                for (d.gstates.items, 0..) |g, i| try writeGState(w, g, i);
                try w.writeAll(" >>");
            }
            if (d.pattern_uses.items.len > 0) {
                try w.writeAll(" /Pattern <<");
                for (d.pattern_uses.items, 0..) |u, i| try w.print(" /P{d} {d} 0 R", .{ i, u.id });
                try w.writeAll(" >>");
            }
            try w.writeAll(" >>");
            try d.end(id_resources);
        }
        {
            const w = d.begin();
            try w.writeAll("<< /Type /Pages /Kids [");
            for (d.pages.items, 0..) |id, i| try w.print("{s}{d} 0 R", .{ if (i == 0) "" else " ", id });
            try w.print("] /Count {d} >>", .{d.pages.items.len});
            try d.end(id_pages);
        }
        const outline = try d.writeBookmarks();
        const struct_root: u32 = if (d.opts.tagged) try d.writeStructure() else 0;
        {
            const w = d.begin();
            try w.writeAll("<<");
            const o = &d.opts;
            for ([_]struct { []const u8, []const u8 }{
                .{ "Title", o.title }, .{ "Author", o.author }, .{ "Subject", o.subject }, .{ "Creator", o.creator },
            }) |e| if (e[1].len > 0) {
                try w.print(" /{s} ", .{e[0]});
                try writeString(w, e[1]);
            };
            if (o.created) |c| {
                try w.writeAll(" /CreationDate ");
                try writePdfDate(w, c);
            }
            try w.writeAll(" >>");
            try d.end(id_info);
        }
        var metadata_id: u32 = 0;
        var intent_id: u32 = 0;
        if (d.opts.pdfa) |pa| {
            metadata_id = try d.writeXmp(pa);
            intent_id = try d.writeOutputIntent(pa);
        }
        // a name tree is sorted by its keys
        std.mem.sort(Attached, d.attachments.items, {}, struct {
            fn less(_: void, a: Attached, b: Attached) bool {
                return std.mem.lessThan(u8, a.name, b.name);
            }
        }.less);
        {
            const w = d.begin();
            try w.print("<< /Type /Catalog /Pages {d} 0 R", .{id_pages});
            if (metadata_id != 0) try w.print(" /Metadata {d} 0 R /OutputIntents [{d} 0 R]", .{ metadata_id, intent_id });
            if (d.attachments.items.len > 0) {
                try w.writeAll(" /AF [");
                for (d.attachments.items, 0..) |a, i| try w.print("{s}{d} 0 R", .{ if (i == 0) "" else " ", a.spec });
                try w.writeAll("]");
            }
            if (d.attachments.items.len > 0 or d.dests.items.len > 0) {
                try w.writeAll(" /Names <<");
                if (d.dests.items.len > 0) {
                    std.mem.sort(Dest, d.dests.items, {}, struct {
                        fn less(_: void, a: Dest, b: Dest) bool {
                            return std.mem.lessThan(u8, a.name, b.name);
                        }
                    }.less);
                    try w.writeAll(" /Dests << /Names [");
                    for (d.dests.items, 0..) |x, i| {
                        if (i > 0) try w.writeByte(' ');
                        try writeString(w, x.name);
                        try w.print(" [{d} 0 R /XYZ null ", .{x.page});
                        try writeNumber(w, x.y);
                        try w.writeAll(" null]");
                    }
                    try w.writeAll("] >>");
                }
                if (d.attachments.items.len > 0) {
                    try w.writeAll(" /EmbeddedFiles << /Names [");
                    for (d.attachments.items, 0..) |a, i| {
                        if (i > 0) try w.writeByte(' ');
                        try writeString(w, a.name);
                        try w.print(" {d} 0 R", .{a.spec});
                    }
                    try w.writeAll("] >>");
                }
                try w.writeAll(" >>");
            }
            try d.writeLabels(w);
            if (struct_root != 0) try w.print(" /MarkInfo << /Marked true >> /StructTreeRoot {d} 0 R", .{struct_root});
            if (outline) |id| try w.print(" /Outlines {d} 0 R /PageMode /UseOutlines", .{id});
            if (d.opts.language.len > 0) {
                try w.writeAll(" /Lang ");
                try writeString(w, d.opts.language);
            }
            if (d.has_free_text) {
                // the fonts a free text's `/DA` may name (ISO 32000-2 12.5.6.6)
                try w.writeAll(" /AcroForm << /Fields [] /DR << /Font <<");
                for (font_ids, 0..) |id, i| if (id != 0) try w.print(" /F{d} {d} 0 R", .{ i, id });
                try w.writeAll(" >> >> >>");
            }
            if (d.opts.title.len > 0) try w.writeAll(" /ViewerPreferences << /DisplayDocTitle true >>");
            try w.writeAll(" >>");
            try d.end(id_catalog);
        }

        const table_at = d.pos;
        var h = d.hash;
        const digest = h.finalResult();
        const w = d.begin();
        try w.print("xref\n0 {d}\n0000000000 65535 f \n", .{d.offsets.items.len + 1});
        for (d.offsets.items) |off| {
            // a page that was not ended left its number free
            if (off == 0) try w.writeAll("0000000000 65535 f \n") else try w.print("{d:0>10} 00000 n \n", .{off});
        }
        try w.print("trailer\n<< /Size {d} /Root {d} 0 R /Info {d} 0 R /ID [<{x}> <{x}>] >>\nstartxref\n{d}\n%%EOF\n", .{
            d.offsets.items.len + 1, id_catalog, id_info, digest[0..16], digest[0..16], table_at,
        });
        try d.emit(d.scratch.written());
        try d.out.flush();
        d.finished = true;
    }

    // ── objects ─────────────────────────────────────────────────────────────

    fn newId(d: *Document) Error!u32 {
        try d.offsets.append(d.gpa, 0);
        return @intCast(d.offsets.items.len);
    }

    fn emit(d: *Document, bytes: []const u8) Error!void {
        try d.out.writeAll(bytes);
        d.hash.update(bytes);
        d.pos += bytes.len;
    }

    /// Empties the scratch buffer for one object's text.
    fn begin(d: *Document) *Writer {
        d.scratch.clearRetainingCapacity();
        return &d.scratch.writer;
    }

    /// Writes the scratch buffer as object `id`.
    fn end(d: *Document, id: u32) Error!void {
        std.debug.assert(d.offsets.items[id - 1] == 0);
        d.offsets.items[id - 1] = d.pos;
        var buf: [32]u8 = undefined;
        try d.emit(std.mem.print(&buf, "{d} 0 obj\n", .{id}) catch unreachable);
        try d.emit(d.scratch.written());
        try d.emit("\nendobj\n");
    }

    const Filter = enum { deflate, jpeg, raw };

    /// Writes a stream object. `dict` is the inside of its dictionary without
    /// the length and the filter.
    fn writeStream(d: *Document, id: u32, dict: []const u8, data: []const u8, filter: Filter) Error!void {
        var filter_name: []const u8 = "";
        var body = data;
        switch (filter) {
            .jpeg => filter_name = " /Filter /DCTDecode",
            .raw => {},
            .deflate => if (d.opts.compress) {
                d.scratch.clearRetainingCapacity();
                const w = &d.scratch.writer;
                var c = try std.compress.flate.Compress.init(w, d.window, .zlib, .default);
                try c.writer.writeAll(data);
                try c.finish();
                filter_name = " /Filter /FlateDecode";
                body = d.scratch.written();
            },
        }
        std.debug.assert(d.offsets.items[id - 1] == 0);
        d.offsets.items[id - 1] = d.pos;
        var buf: [32]u8 = undefined;
        try d.emit(std.mem.print(&buf, "{d} 0 obj\n<< ", .{id}) catch unreachable);
        try d.emit(dict);
        var buf2: [64]u8 = undefined;
        try d.emit(std.mem.print(&buf2, " /Length {d}{s} >>\nstream\n", .{ body.len, filter_name }) catch unreachable);
        try d.emit(body);
        try d.emit("\nendstream\nendobj\n");
    }

    fn imageObject(d: *Document, width: u32, height: u32, space: []const u8, mask: ?u32, data: []const u8, filter: Filter) Error!ImageId {
        try d.images.ensureUnusedCapacity(d.gpa, 1);
        const id = try d.newId();
        var buf: [256]u8 = undefined;
        var w: Writer = .fixed(&buf);
        w.print("/Type /XObject /Subtype /Image /Width {d} /Height {d} /ColorSpace {s} /BitsPerComponent 8", .{ width, height, space }) catch unreachable;
        if (mask) |m| w.print(" /SMask {d} 0 R", .{m}) catch unreachable;
        try d.writeStream(id, w.buffered(), data, filter);
        d.images.appendAssumeCapacity(id);
        return @fromBackingInt(@intCast(d.images.items.len - 1));
    }

    fn writeFont(d: *Document, f: *Font) Error!u32 {
        const gpa = d.gpa;
        const font = &f.font;
        const sfnt = try fontsubset.subset(gpa, font, &f.used, .{ .hinting = d.opts.hinting });
        defer gpa.free(sfnt);
        // a CFF subset is an sfnt wrapper (`OTTO`) round the CID-keyed `CFF `
        // table, which is what `/FontFile3` /CIDFontType0C holds
        const is_cff = font.outlines == .cff;
        const program: []const u8 = if (is_cff) blk: {
            const sub: fontsubset.Font = try .parse(sfnt, 0);
            break :blk sub.cff orelse return error.Malformed;
        } else sfnt;

        // "ABCDEF+Name": the letters tell two subsets of one font apart
        var name_buf: [7 + 63 * 3]u8 = undefined;
        var nw: Writer = .fixed(&name_buf);
        var h = std.hash.Wyhash.hash(0, program);
        for (0..6) |_| {
            nw.writeByte('A' + @as(u8, @intCast(h % 26))) catch unreachable;
            h /= 26;
        }
        nw.writeByte('+') catch unreachable;
        var ps_buf: [63]u8 = undefined;
        for (font.postscriptName(&ps_buf) orelse "Font") |c| {
            if (c == '#') nw.writeAll("#23") catch unreachable else nw.writeByte(c) catch unreachable;
        }
        const name = nw.buffered();

        const file_id = try d.newId();
        var len_buf: [32]u8 = undefined;
        const file_dict = if (is_cff)
            "/Subtype /CIDFontType0C"
        else
            std.mem.print(&len_buf, "/Length1 {d}", .{program.len}) catch unreachable;
        try d.writeStream(file_id, file_dict, program, .deflate);

        const descriptor_id = try d.newId();
        const mille = struct {
            fn of(units: i32, upem: u16) f64 {
                return @as(f64, @floatFromInt(units)) * 1000 / @as(f64, @floatFromInt(upem));
            }
        }.of;
        const upem = font.units_per_em;
        {
            const w = d.begin();
            // 4: not one of the standard Latin character sets
            const flags: u32 = 4 | @as(u32, @intFromBool(font.fixed_pitch)) | (if (font.italic_angle != 0) @as(u32, 64) else 0);
            try w.print("<< /Type /FontDescriptor /FontName /{s} /Flags {d} /FontBBox [", .{ name, flags });
            for (font.bbox, 0..) |v, i| {
                if (i > 0) try w.writeByte(' ');
                try writeNumber(w, mille(v, upem));
            }
            try w.writeAll("] /ItalicAngle ");
            try writeNumber(w, font.italic_angle);
            try w.writeAll(" /Ascent ");
            try writeNumber(w, mille(font.ascent, upem));
            try w.writeAll(" /Descent ");
            try writeNumber(w, mille(font.descent, upem));
            try w.writeAll(" /CapHeight ");
            try writeNumber(w, mille(font.cap_height orelse font.ascent, upem));
            // the width of a stem is not in the font: a guess by the weight,
            // used only where the font program cannot be
            try w.print(" /StemV {d} /FontFile{s} {d} 0 R >>", .{ @as(u32, font.weight) / 5, if (is_cff) "3" else "2", file_id });
            try d.end(descriptor_id);
        }
        const cid_id = try d.newId();
        {
            const w = d.begin();
            // CIDToGIDMap belongs to Type 2 only; a CFF subset has CID = glyph id
            try w.print("<< /Type /Font /Subtype /{s} /BaseFont /{s} /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor {d} 0 R{s} /DW 1000 /W [0 [", .{
                if (is_cff) "CIDFontType0" else "CIDFontType2",
                name,
                descriptor_id,
                if (is_cff) "" else " /CIDToGIDMap /Identity",
            });
            for (f.used.glyphs(), 0..) |gid, i| {
                if (i > 0) try w.writeByte(' ');
                try writeNumber(w, mille(font.advance(gid), upem));
            }
            try w.writeAll("]] >>");
            try d.end(cid_id);
        }
        const unicode_id = try d.newId();
        {
            var map: Writer.Allocating = .init(gpa);
            defer map.deinit();
            try writeToUnicode(&map.writer, f.chars.items);
            try d.writeStream(unicode_id, "/Type /CMap /CMapName /Adobe-Identity-UCS", map.written(), .deflate);
        }
        const id = try d.newId();
        const w = d.begin();
        try w.print("<< /Type /Font /Subtype /Type0 /BaseFont /{s} /Encoding /Identity-H /DescendantFonts [{d} 0 R] /ToUnicode {d} 0 R >>", .{ name, cid_id, unicode_id });
        try d.end(id);
        return id;
    }

    /// The XMP packet (ISO 19005-3 6.6.2): not filtered, so any reader sees it.
    fn writeXmp(d: *Document, pa: PdfA) Error!u32 {
        var xmp: Writer.Allocating = .init(d.gpa);
        defer xmp.deinit();
        try writeXmpPacket(&xmp.writer, &d.opts, pa);
        const id = try d.newId();
        try d.writeStream(id, "/Type /Metadata /Subtype /XML", xmp.written(), .raw);
        return id;
    }

    /// The output intent with its profile (6.2.2); returns the intent's number.
    fn writeOutputIntent(d: *Document, pa: PdfA) Error!u32 {
        const profile = try d.newId();
        // N: the profile's channels, which `check` made sure are three
        try d.writeStream(profile, "/N 3 /Alternate /DeviceRGB", pa.profile, .deflate);
        const id = try d.newId();
        const w = d.begin();
        try w.writeAll("<< /Type /OutputIntent /S /GTS_PDFA1 /OutputConditionIdentifier ");
        try writeString(w, pa.condition);
        try w.writeAll(" /Info ");
        try writeString(w, pa.condition);
        try w.print(" /DestOutputProfile {d} 0 R >>", .{profile});
        try d.end(id);
        return id;
    }

    /// The structure tree and its parent tree (ISO 32000-1 14.7.2, 14.7.4.4);
    /// returns the number of the `StructTreeRoot`.
    fn writeStructure(d: *Document) Error!u32 {
        const root_id = try d.newId();
        const tree_id = try d.newId();
        const base = try d.newId();
        for (1..d.elems.items.len) |_| _ = try d.newId();
        for (d.elems.items, 0..) |e, i| {
            const w = d.begin();
            try w.print("<< /Type /StructElem /S /{s} /P {d} 0 R", .{
                if (e.role) |r| roleName(r) else "Document",
                if (i == 0) root_id else base + e.parent,
            });
            if (e.alt.len > 0) {
                try w.writeAll(" /Alt ");
                try writeString(w, e.alt);
            }
            if (e.lang.len > 0) {
                try w.writeAll(" /Lang ");
                try writeString(w, e.lang);
            }
            if (e.scope) |sc| try w.print(" /A << /O /Table /Scope /{s} >>", .{switch (sc) {
                .column => "Column",
                .row => "Row",
                .both => "Both",
            }});
            if (e.kids.items.len > 0) {
                try w.writeAll(" /K [");
                for (e.kids.items, 0..) |k, j| {
                    if (j > 0) try w.writeByte(' ');
                    switch (k) {
                        .elem => |c| try w.print("{d} 0 R", .{base + c}),
                        .mcr => |m| try w.print("<< /Type /MCR /Pg {d} 0 R /MCID {d} >>", .{ m.page, m.mcid }),
                        .objr => |o| try w.print("<< /Type /OBJR /Pg {d} 0 R /Obj {d} 0 R >>", .{ o.page, o.annot }),
                    }
                }
                try w.writeByte(']');
            }
            try w.writeAll(" >>");
            try d.end(base + @as(u32, @intCast(i)));
        }
        // a number tree is sorted by its keys
        std.mem.sort(ParentEntry, d.parents.items, {}, struct {
            fn less(_: void, a: ParentEntry, b: ParentEntry) bool {
                return a.key < b.key;
            }
        }.less);
        {
            const w = d.begin();
            try w.writeAll("<< /Nums [");
            for (d.parents.items, 0..) |e, i| {
                if (i > 0) try w.writeByte(' ');
                try w.print("{d} ", .{e.key});
                switch (e.value) {
                    .mcids => |m| {
                        try w.writeByte('[');
                        for (m, 0..) |c, j| try w.print("{s}{d} 0 R", .{ if (j == 0) "" else " ", base + c });
                        try w.writeByte(']');
                    },
                    .annot => |c| try w.print("{d} 0 R", .{base + c}),
                }
            }
            try w.writeAll("] >>");
            try d.end(tree_id);
        }
        const w = d.begin();
        try w.print("<< /Type /StructTreeRoot /K {d} 0 R /ParentTree {d} 0 R /ParentTreeNextKey {d} >>", .{ base, tree_id, d.next_key });
        try d.end(root_id);
        return root_id;
    }

    /// `/PageLabels`: a number tree of the labels in page order, one for each
    /// run. Page 0 always has one (the default numbering where the caller gave
    /// none). Nothing when no label is left for a page that is in the document.
    fn writeLabels(d: *Document, w: *Writer) Error!void {
        std.mem.sort(Label, d.labels.items, {}, struct {
            fn less(_: void, a: Label, b: Label) bool {
                return a.page < b.page;
            }
        }.less);
        var n: usize = 0; // those of pages that exist
        while (n < d.labels.items.len and d.labels.items[n].page < d.pages.items.len) n += 1;
        if (n == 0) return;
        try w.writeAll(" /PageLabels << /Nums [");
        if (d.labels.items[0].page != 0) try w.writeAll("0 << /S /D >> ");
        for (d.labels.items[0..n], 0..) |l, i| {
            if (i > 0) try w.writeByte(' ');
            try w.print("{d} << ", .{l.page});
            if (l.style) |st| try w.print("/S /{c} ", .{@as(u8, switch (st) {
                .decimal => 'D',
                .roman_upper => 'R',
                .roman_lower => 'r',
                .letters_upper => 'A',
                .letters_lower => 'a',
            })});
            if (l.prefix.len > 0) {
                try w.writeAll("/P ");
                try writeString(w, l.prefix);
                try w.writeByte(' ');
            }
            if (l.start != 1) try w.print("/St {d} ", .{l.start});
            try w.writeAll(">>");
        }
        try w.writeAll("] >>");
    }

    /// The tree of bookmarks; null without any.
    fn writeBookmarks(d: *Document) Error!?u32 {
        const list = d.bookmarks.items;
        if (list.len == 0) return null;
        const Node = struct { parent: u32 = 0, prev: u32 = 0, next: u32 = 0, first: u32 = 0, last: u32 = 0, below: u32 = 0 };
        // node 0 is the root; a bookmark's node is its index + 1
        const nodes = try d.gpa.alloc(Node, list.len + 1);
        defer d.gpa.free(nodes);
        @memset(nodes, .{});
        // the last node at each depth, the root at 0
        var path: [256]u32 = @splat(0);
        var depth: usize = 0;
        for (list, 1..) |b, n| {
            const i: u32 = @intCast(n);
            depth = @min(@as(usize, b.level), depth) + 1; // never more than one level down
            const parent = path[depth - 1];
            path[depth] = i;
            nodes[i].parent = parent;
            nodes[i].prev = nodes[parent].last;
            if (nodes[parent].last != 0) nodes[nodes[parent].last].next = i else nodes[parent].first = i;
            nodes[parent].last = i;
        }
        var k = list.len;
        while (k > 0) : (k -= 1) nodes[nodes[k].parent].below += nodes[k].below + 1;

        const base = try d.newId();
        for (list) |_| _ = try d.newId();
        for (nodes, 0..) |n, i| {
            const w = d.begin();
            if (i == 0) {
                try w.print("<< /Type /Outlines /First {d} 0 R /Last {d} 0 R /Count {d} >>", .{ base + n.first, base + n.last, n.below });
            } else {
                const b = list[i - 1];
                try w.writeAll("<< /Title ");
                try writeString(w, b.title);
                try w.print(" /Parent {d} 0 R", .{base + n.parent});
                if (n.prev != 0) try w.print(" /Prev {d} 0 R", .{base + n.prev});
                if (n.next != 0) try w.print(" /Next {d} 0 R", .{base + n.next});
                if (n.first != 0) try w.print(" /First {d} 0 R /Last {d} 0 R /Count {d}", .{ base + n.first, base + n.last, n.below });
                try w.print(" /Dest [{d} 0 R /XYZ null ", .{b.page});
                try writeNumber(w, b.y);
                try w.writeAll(" null] >>");
            }
            try d.end(base + @as(u32, @intCast(i)));
        }
        return base;
    }
};

/// One page being written. `end` puts it into the document; `deinit` frees it
/// in either case.
pub const Page = struct {
    doc: *Document,
    size: Size,
    id: u32,
    content: Writer.Allocating,
    /// The annotations of the page: links, notes, markups.
    annots: std.ArrayList(u32) = .empty,
    clips: u32 = 0,
    /// Tagged: the key of this page in the parent tree, the element of each
    /// marked content of the page (its MCID is the index), and the artifact
    /// being drawn, if any.
    struct_key: u32 = 0,
    mcids: std.ArrayList(u32) = .empty,
    artifact: ?ArtifactKind = null,
    /// Set for the page of a `Tile`: the resources it uses. Such a page has no
    /// object, no marked content and no text, links or tags.
    tile: ?*TileResources = null,

    pub fn deinit(p: *Page) void {
        if (p.tile != null) return; // `Tile.deinit` frees a tile's page
        const d = p.doc;
        if (d.offsets.items[p.id - 1] == 0) while (d.bookmarks.getLastOrNull()) |b| {
            if (b.page != p.id) break;
            d.gpa.free(b.title);
            _ = d.bookmarks.pop();
        };
        if (d.opts.tagged and d.offsets.items[p.id - 1] == 0) d.dropPage(p.id);
        p.content.deinit();
        p.annots.deinit(p.doc.gpa);
        p.mcids.deinit(d.gpa);
        p.* = undefined;
    }

    /// Text on one line: its left end at `x`, its baseline at `y`. A
    /// character the font lacks is drawn as the font's "missing" box; ask
    /// `Document.fontInfo` first. Line breaks are the caller's.
    pub fn text(p: *Page, style: TextStyle, x: f64, y: f64, s: []const u8) Error!void {
        return p.showText(style, x, y, null, s);
    }

    /// The same turned by `degrees` counterclockwise as the page is seen, about
    /// its start (`x`, `y`) on the baseline: 90 reads upwards. The text matrix
    /// is the rotation of ISO 32000-1 8.3.4 set with `Tm` (9.4.2).
    pub fn textRotated(p: *Page, style: TextStyle, x: f64, y: f64, degrees: f64, s: []const u8) Error!void {
        try checkNumbers(&.{degrees});
        return p.showText(style, x, y, degrees, s);
    }

    fn showText(p: *Page, style: TextStyle, x: f64, y: f64, degrees: ?f64, s: []const u8) Error!void {
        try checkNumbers(&.{ style.size, x, y });
        if (p.tile != null) return error.BadPattern; // the fonts' objects do not exist before `finish`
        const d = p.doc;
        if (@backingInt(style.font) >= d.fonts.items.len) return error.BadFont;
        const f = &d.fonts.items[@backingInt(style.font)];
        var it = (try std.unicode.Utf8View.init(s)).iterator();
        if (s.len == 0) return;
        if (d.unicodeText()) while (it.nextCodepoint()) |cp| {
            if ((f.font.glyph(cp) orelse 0) == 0 or !unicodeAllowed(cp)) return error.UnmappedText;
        };
        it = (try std.unicode.Utf8View.init(s)).iterator();
        // Everything that can refuse the kerned text comes before the content.
        var adjust: []i32 = &.{};
        defer d.gpa.free(adjust);
        if (style.kerning) {
            const kerning = if (f.kerning) |*k| k else return error.BadFont;
            var glyphs: std.ArrayList(u16) = .empty;
            defer glyphs.deinit(d.gpa);
            var source: Document.Glyphs = .{ .font = &f.font, .it = it };
            while (source.next()) |g| try glyphs.append(d.gpa, g);
            adjust = try d.gpa.alloc(i32, glyphs.items.len);
            kerning.adjust(glyphs.items, adjust) catch return error.BadFont;
        }
        // Without a pair that moves, the bytes are the unkerned ones.
        const kerned = adjust.len > 1 and !std.mem.allEqual(i32, adjust[0 .. adjust.len - 1], 0);
        const marked = try p.beginContent();
        f.named = true;
        const w = &p.content.writer;
        try writeColor(w, style.color, false);
        try w.print(" BT /F{d} ", .{@backingInt(style.font)});
        try writeNumbers(w, &.{style.size});
        try w.writeAll("Tf ");
        if (degrees) |deg| {
            const t = std.math.degreesToRadians(deg);
            const c = @cos(t);
            const sn = @sin(t);
            try writeNumbers(w, &.{ c, sn, -sn, c, x, p.size.h - y });
            try w.writeAll("Tm ");
        } else {
            try writeNumbers(w, &.{ x, p.size.h - y });
            try w.writeAll("Td ");
        }
        try w.writeAll(if (kerned) "[<" else "<");
        try d.writeGlyphs(f, w, &it, if (kerned) adjust else null);
        try w.writeAll(if (kerned) ">] TJ ET\n" else "> Tj ET\n");
        try p.endContent(marked);
    }

    // ── tagged PDF ──────────────────────────────────────────────────────────

    /// Opens a structure element (ISO 32000-1 14.8.4) as a child of the
    /// innermost open one, the `Document` when none is; what is drawn until
    /// the matching `tagClose` belongs to it, in the order it is drawn (the
    /// reading order). Elements stay open across pages. Only for a document
    /// with `Options.tagged`; every refusal leaves the document as it was.
    ///
    /// `BadTag`: `li` only in `l`, `lbl` and `lbody` in `li`, `tr` in `table`,
    /// `th` and `td` in `tr`; `l`, `li`, `table` and `tr` hold nothing else,
    /// nor can anything be drawn directly in them (`Untagged`); no element
    /// opens inside an artifact. A `figure` needs `alt` (`MissingAlt`).
    pub fn tagOpen(p: *Page, role: Role, tag: Tag) Error!void {
        const d = p.doc;
        if (p.tile != null) return error.BadPattern;
        if (!d.opts.tagged or p.artifact != null) return error.BadTag;
        if (!std.unicode.utf8ValidateSlice(tag.alt) or !std.unicode.utf8ValidateSlice(tag.lang)) return error.InvalidUtf8;
        if (tag.scope != null and role != .th and role != .td) return error.BadTag;
        const parent = d.currentElem();
        if (!childAllowed(d.elems.items[parent].role, role)) return error.BadTag;
        if (role == .figure and tag.alt.len == 0) return error.MissingAlt;
        try d.elems.ensureUnusedCapacity(d.gpa, 1);
        try d.open_tags.ensureUnusedCapacity(d.gpa, 1);
        try d.elems.items[parent].kids.ensureUnusedCapacity(d.gpa, 1);
        const alt = try d.gpa.dupe(u8, tag.alt);
        errdefer d.gpa.free(alt);
        const lang = try d.gpa.dupe(u8, tag.lang);
        const index: u32 = @intCast(d.elems.items.len);
        d.elems.appendAssumeCapacity(.{ .role = role, .parent = parent, .alt = alt, .lang = lang, .scope = tag.scope });
        d.elems.items[parent].kids.appendAssumeCapacity(.{ .elem = index });
        d.open_tags.appendAssumeCapacity(index);
    }

    /// Closes the innermost open structure element (`BadTag` with none).
    /// Elements still open when the document is finished close then.
    pub fn tagClose(p: *Page) Error!void {
        if (p.tile != null) return error.BadPattern;
        if (p.doc.open_tags.pop() == null) return error.BadTag;
    }

    /// What is drawn until `artifactClose` is not content but decoration (a
    /// page number, a rule, a background): ISO 32000-1 14.8.2.2, marked as an
    /// artifact so a screen reader skips it. It takes precedence over the open
    /// elements. `BadTag` in an untagged document or inside an artifact.
    pub fn artifactOpen(p: *Page, kind: ArtifactKind) Error!void {
        if (p.tile != null) return error.BadPattern;
        if (!p.doc.opts.tagged or p.artifact != null) return error.BadTag;
        p.artifact = kind;
    }

    /// Ends the artifact (`BadTag` with none). One still open when the page
    /// ends ends with it.
    pub fn artifactClose(p: *Page) Error!void {
        if (p.tile != null) return error.BadPattern;
        if (p.artifact == null) return error.BadTag;
        p.artifact = null;
    }

    /// Starts the marked-content sequence of one drawing call; true if `EMC`
    /// must follow. Nothing in an untagged document. In a tagged one the call
    /// is an artifact or content of the innermost element, which gets the
    /// page's next MCID as a kid; elsewhere it is `Untagged`. Called after
    /// the call's arguments are checked, before it changes anything.
    fn beginContent(p: *Page) Error!bool {
        const d = p.doc;
        if (!d.opts.tagged or p.tile != null) return false; // a tile is no page content
        const w = &p.content.writer;
        if (p.artifact) |kind| {
            if (kind == .plain) try w.writeAll("/Artifact BMC ") else try w.print("/Artifact << /Type /{s} >> BDC ", .{artifactName(kind)});
            return true;
        }
        const cur = d.currentElem();
        const role = d.elems.items[cur].role orelse return error.Untagged;
        switch (role) {
            .l, .li, .table, .tr => return error.Untagged,
            else => {},
        }
        const kids = &d.elems.items[cur].kids;
        try kids.ensureUnusedCapacity(d.gpa, 1);
        try p.mcids.ensureUnusedCapacity(d.gpa, 1);
        const mcid: u32 = @intCast(p.mcids.items.len);
        p.mcids.appendAssumeCapacity(cur);
        kids.appendAssumeCapacity(.{ .mcr = .{ .page = p.id, .mcid = mcid } });
        try w.print("/{s} << /MCID {d} >> BDC ", .{ roleName(role), mcid });
        return true;
    }

    fn endContent(p: *Page, marked: bool) Error!void {
        if (marked) try p.content.writer.writeAll("EMC\n");
    }

    /// A path of lines and curves, painted as `style` says (ISO 32000-1
    /// 8.5.2, 8.5.3). It must begin with a `move`; a `Segment.close` is needed
    /// only for a stroke that should join its ends.
    pub fn path(p: *Page, segs: []const Segment, style: PathStyle) Error!void {
        try checkPath(segs);
        if (style.stroke) |s| try checkStroke(s);
        if (style.pattern != null and (style.fill != null or p.tile != null)) return error.BadPattern;
        if (style.pattern) |id| if (@backingInt(id) >= p.doc.patterns.items.len) return error.BadPattern;
        const filled = style.fill != null or style.pattern != null;
        if (segs.len == 0 or (!filled and style.stroke == null)) return;
        const marked = try p.beginContent();
        const pat: ?u32 = if (style.pattern) |id| try p.doc.patternUse(id, p.size.h) else null;
        const w = &p.content.writer;
        if (style.fill) |c| {
            try writeColor(w, c, false);
            try w.writeByte(' ');
        }
        if (pat) |k| try w.print("/Pattern cs /P{d} scn ", .{k});
        if (style.stroke) |s| try p.beginStroke(s);
        try p.segments(segs);
        const star: []const u8 = if (style.even_odd) "*" else "";
        if (filled and style.stroke != null) {
            try w.print("B{s}\n", .{star});
        } else if (filled) {
            try w.print("f{s}\n", .{star});
        } else try w.writeAll("S\n");
        if (style.stroke) |s| try p.endStroke(s);
        try p.endContent(marked);
    }

    /// What follows is drawn only inside the path (and inside those already
    /// pushed) until `popClip` (ISO 32000-1 8.5.4).
    pub fn pushClipPath(p: *Page, segs: []const Segment, even_odd: bool) Error!void {
        try checkPath(segs);
        if (segs.len == 0) return;
        const w = &p.content.writer;
        try w.writeAll("q ");
        try p.segments(segs);
        try w.writeAll(if (even_odd) "W* n\n" else "W n\n");
        p.clips += 1;
    }

    /// An ellipse inside the rectangle, of four Bezier curves (the standard
    /// approximation, its control points 4/3 tan(pi/8) of a radius out).
    pub fn ellipse(p: *Page, r: Rect, style: PathStyle) Error!void {
        try checkRect(r);
        var buf: [6]Segment = undefined;
        return p.path(arcSegments(&buf, r.x + r.w / 2, r.y + r.h / 2, @abs(r.w) / 2, @abs(r.h) / 2, 0, 360, true), style);
    }

    /// A part of an ellipse about (`cx`, `cy`) with radii `rx`, `ry`: from
    /// `start` degrees (0 at the right, counterclockwise as seen) for `sweep`
    /// degrees (negative: clockwise), at most a full turn. A piece of at
    /// most 90 degrees is one curve. Filled, it is closed by a chord.
    pub fn arc(p: *Page, cx: f64, cy: f64, rx: f64, ry: f64, start: f64, sweep: f64, style: PathStyle) Error!void {
        try checkNumbers(&.{ cx, cy, rx, ry, start, sweep });
        if (rx < 0 or ry < 0 or sweep == 0 or @abs(sweep) > 360) return error.BadPath;
        var buf: [6]Segment = undefined;
        return p.path(arcSegments(&buf, cx, cy, rx, ry, start, sweep, false), style);
    }

    /// A rectangle with corners of the given radius (cut to half the shorter
    /// side), each a quarter of the ellipse in one curve.
    pub fn roundedRect(p: *Page, r: Rect, radius: f64, style: PathStyle) Error!void {
        try checkRect(r);
        try checkNumbers(&.{radius});
        if (radius < 0) return error.BadPath;
        const x0 = @min(r.x, r.x + r.w);
        const y0 = @min(r.y, r.y + r.h);
        const w = @abs(r.w);
        const h = @abs(r.h);
        const k = @min(radius, @min(w, h) / 2);
        var buf: [10]Segment = undefined;
        var n: usize = 0;
        buf[0] = .{ .move = .{ .x = x0 + k, .y = y0 } };
        n = 1;
        // clockwise as seen: along an edge, then the corner after it
        const corners = [4]struct { Point, Point, f64 }{
            .{ .{ .x = x0 + w - k, .y = y0 }, .{ .x = x0 + w - k, .y = y0 + k }, 90 },
            .{ .{ .x = x0 + w, .y = y0 + h - k }, .{ .x = x0 + w - k, .y = y0 + h - k }, 0 },
            .{ .{ .x = x0 + k, .y = y0 + h }, .{ .x = x0 + k, .y = y0 + h - k }, -90 },
            .{ .{ .x = x0, .y = y0 + k }, .{ .x = x0 + k, .y = y0 + k }, 180 },
        };
        for (corners) |c| {
            buf[n] = .{ .line = c[0] };
            n += 1;
            if (k > 0) appendArc(&buf, &n, c[1].x, c[1].y, k, k, c[2], -90);
        }
        buf[n] = .close;
        n += 1;
        return p.path(buf[0..n], style);
    }

    /// Paints the gradient over the whole of what is not clipped away (ISO
    /// 32000-1 8.7.4.2, `sh`). Its coordinates are the page's, y down: the
    /// page is turned for the call.
    pub fn shade(p: *Page, id: ShadingId) Error!void {
        try p.checkShading(id);
        const marked = try p.beginContent();
        try p.shadeOps(id);
        try p.endContent(marked);
    }

    fn checkShading(p: *const Page, id: ShadingId) error{BadShading}!void {
        if (@backingInt(id) >= p.doc.shadings.items.len) return error.BadShading;
    }

    fn shadeOps(p: *Page, id: ShadingId) Error!void {
        if (p.tile) |t| try t.note(p.doc.gpa, &t.shadings, @backingInt(id));
        const w = &p.content.writer;
        try w.writeAll("q 1 0 0 -1 0 ");
        try writeNumbers(w, &.{p.size.h});
        try w.print("cm /Sh{d} sh Q\n", .{@backingInt(id)});
    }

    /// The gradient inside the rectangle only.
    pub fn fillShading(p: *Page, r: Rect, id: ShadingId) Error!void {
        try checkRect(r);
        try p.checkShading(id);
        const marked = try p.beginContent();
        const w = &p.content.writer;
        try w.writeAll("q ");
        try p.rectPath(r);
        try w.writeAll("W n ");
        try p.shadeOps(id);
        try w.writeAll("Q\n");
        try p.endContent(marked);
    }

    /// The rectangle filled with the tiling pattern (the same as `path` of its
    /// four sides with `PathStyle.pattern`).
    pub fn fillPattern(p: *Page, r: Rect, id: PatternId) Error!void {
        try checkRect(r);
        return p.path(&.{
            .{ .move = .{ .x = r.x, .y = r.y } },
            .{ .line = .{ .x = r.x + r.w, .y = r.y } },
            .{ .line = .{ .x = r.x + r.w, .y = r.y + r.h } },
            .{ .line = .{ .x = r.x, .y = r.y + r.h } },
            .close,
        }, .{ .pattern = id });
    }

    pub fn line(p: *Page, x1: f64, y1: f64, x2: f64, y2: f64, stroke: Stroke) Error!void {
        try checkNumbers(&.{ x1, y1, x2, y2 });
        try checkStroke(stroke);
        const marked = try p.beginContent();
        const w = &p.content.writer;
        try p.beginStroke(stroke);
        try writeNumbers(w, &.{ x1, p.size.h - y1 });
        try w.writeAll("m ");
        try writeNumbers(w, &.{ x2, p.size.h - y2 });
        try w.writeAll("l S\n");
        try p.endStroke(stroke);
        try p.endContent(marked);
    }

    /// The outline of a rectangle; half the stroke lies outside of it.
    pub fn strokeRect(p: *Page, r: Rect, stroke: Stroke) Error!void {
        try checkRect(r);
        try checkStroke(stroke);
        const marked = try p.beginContent();
        try p.beginStroke(stroke);
        try p.rectPath(r);
        try p.content.writer.writeAll("S\n");
        try p.endStroke(stroke);
        try p.endContent(marked);
    }

    pub fn fillRect(p: *Page, r: Rect, color: Color) Error!void {
        return p.fillRects(&.{r}, color);
    }

    /// Rectangles filled as one shape: no hairlines between neighbours, which
    /// matters for bar codes.
    pub fn fillRects(p: *Page, rects: []const Rect, color: Color) Error!void {
        if (rects.len == 0) return;
        for (rects) |r| try checkRect(r);
        const marked = try p.beginContent();
        const w = &p.content.writer;
        try writeColor(w, color, false);
        try w.writeByte(' ');
        for (rects) |r| try p.rectPath(r);
        try w.writeAll("f\n");
        try p.endContent(marked);
    }

    pub fn image(p: *Page, id: ImageId, r: Rect) Error!void {
        try checkRect(r);
        if (@backingInt(id) >= p.doc.images.items.len) return error.BadImage;
        if (p.tile) |t| try t.note(p.doc.gpa, &t.images, @backingInt(id));
        const marked = try p.beginContent();
        const w = &p.content.writer;
        try w.writeAll("q ");
        try writeNumbers(w, &.{ r.w, 0, 0, r.h, r.x, p.size.h - r.y - r.h });
        try w.print("cm /I{d} Do Q\n", .{@backingInt(id)});
        try p.endContent(marked);
    }

    /// What follows is drawn only inside the rectangle (and inside those
    /// already pushed) until `popClip`.
    pub fn pushClip(p: *Page, r: Rect) Error!void {
        try checkRect(r);
        try p.content.writer.writeAll("q ");
        try p.rectPath(r);
        try p.content.writer.writeAll("W n\n");
        p.clips += 1;
    }

    pub fn popClip(p: *Page) Error!void {
        if (p.clips == 0) return error.NoClip;
        p.clips -= 1;
        try p.content.writer.writeAll("Q\n");
    }

    /// What follows is painted with the opacity and blend mode of `t` (fills,
    /// text and images by `t.fill`, strokes by `t.stroke`) until `popGraphicsState`
    /// (`gs` with an `/ExtGState`, ISO 32000-1 8.4.5; the states are shared
    /// by the whole document and written once each). An opacity outside 0 to 1
    /// is `BadNumber`. States and clips nest in one stack, and the ones left
    /// open close with the page. Masks are not here. With none of the three set
    /// it only saves the state.
    pub fn pushGraphicsState(p: *Page, t: Transparency) Error!void {
        try checkNumbers(&.{ t.fill orelse 0, t.stroke orelse 0 });
        for ([_]?f64{ t.fill, t.stroke }) |v| if (v) |o| if (o < 0 or o > 1) return error.BadNumber;
        const w = &p.content.writer;
        if (t.fill == null and t.stroke == null and t.blend == null) {
            try w.writeAll("q\n");
        } else {
            const i = try p.doc.gstateIndex(t);
            if (p.tile) |tr| try tr.note(p.doc.gpa, &tr.gstates, @intCast(i));
            try w.print("q /GS{d} gs\n", .{i});
        }
        p.clips += 1;
    }

    /// Ends the innermost `pushGraphicsState` or `pushClip` (`NoClip` with
    /// none): the opacity and the clip of before are back.
    pub fn popGraphicsState(p: *Page) Error!void {
        return p.popClip();
    }

    /// Opens the address when the rectangle is clicked. Bytes an address cannot
    /// have (spaces, controls, anything past ASCII) are percent-coded.
    pub fn link(p: *Page, r: Rect, uri: []const u8) Error!void {
        return p.addLink(r, .{ .uri = uri });
    }

    /// Jumps to a page of this document, to the height `y` of it (as bookmarks
    /// do, `/Dest [page /XYZ null y null]`), when the rectangle is clicked.
    /// `page_index` counts from 0 and names a page already ended or this one;
    /// a page further on is `BadDestination` (point to it by name, see
    /// `destination` and `linkToName`). `y` is in the target page's own
    /// coordinates, from its top. In a tagged document it is a `Link` element's
    /// annotation like `link`.
    pub fn linkToPage(p: *Page, r: Rect, page_index: u32, y: f64) Error!void {
        try checkRect(r);
        try checkNumbers(&.{y});
        const d = p.doc;
        if (page_index > d.pages.items.len) return error.BadDestination;
        const here = page_index == d.pages.items.len;
        const id = if (here) p.id else d.pages.items[page_index];
        const h = if (here) p.size.h else d.heights.items[page_index];
        return p.addLink(r, .{ .page = .{ .id = id, .y = h - y } });
    }

    /// Jumps to the named destination `name` (`destination`, on this page or
    /// any other, before or after this call) when the rectangle is clicked.
    /// `Document.finish` refuses a document with a link to a name that no
    /// destination has (`BadDestination`). The name is printable ASCII.
    pub fn linkToName(p: *Page, r: Rect, name: []const u8) Error!void {
        try checkRect(r);
        if (!destName(name)) return error.BadDestination;
        return p.addLink(r, .{ .name = name });
    }

    /// Gives the height `y` of this page (from its top) the name `name`, for
    /// `linkToName`; viewers list and jump to them as well (`/Names /Dests`,
    /// ISO 32000-1 12.3.2.3). A name is 1 or more characters of printable
    /// ASCII and unique in the document (`BadDestination`).
    pub fn destination(p: *Page, name: []const u8, y: f64) Error!void {
        try checkNumbers(&.{y});
        if (!destName(name)) return error.BadDestination;
        if (p.tile != null) return error.BadPattern;
        const d = p.doc;
        if (d.dest_names.contains(name)) return error.BadDestination;
        try d.dests.ensureUnusedCapacity(d.gpa, 1);
        try d.dest_names.ensureUnusedCapacity(d.gpa, 1);
        const copy = try d.gpa.dupe(u8, name);
        d.dest_names.putAssumeCapacity(copy, {});
        d.dests.appendAssumeCapacity(.{ .name = copy, .page = p.id, .y = p.size.h - y });
    }

    /// A text note (`/Text`, ISO 32000-1 12.5.6.4): an icon of `note_size`
    /// points with its top left corner at `at`, which a viewer opens to show
    /// `spec.contents`. The annotation has the print flag (PDF/A needs it) and
    /// does not zoom or turn with the page, and an appearance stream (`/AP /N`)
    /// that draws the icon, as PDF/A needs of every annotation but a link.
    /// In a tagged document it is a kid of the open `annot` element, like a
    /// link of its `link` one (`Untagged` with none); `annot` is a tag of its
    /// own, and holds no content of its own. Texts that are not UTF-8 are
    /// `InvalidUtf8`; `BadNumber` for a place that is none or a date that is none.
    pub fn note(p: *Page, at: Point, icon: NoteIcon, spec: AnnotSpec) Error!void {
        try checkNumbers(&.{ at.x, at.y });
        const h = p.size.h;
        const color = spec.color orelse Color{ .r = 255, .g = 214 };
        var ap: Writer.Allocating = .init(p.doc.gpa);
        defer ap.deinit();
        const w = &ap.writer;
        try writeColor(w, color, false);
        try w.writeAll(" 0 G 1 w 0.5 0.5 19 19 re B 0 G 4 14 m 16 14 l 4 10 m 16 10 l 4 6 m 12 6 l S\n");
        var extra: Writer.Allocating = .init(p.doc.gpa);
        defer extra.deinit();
        try extra.writer.print(" /Name /{s} /Open false", .{switch (icon) {
            .note => "Note",
            .comment => "Comment",
            .key => "Key",
            .help => "Help",
            .insert => "Insert",
            .paragraph => "Paragraph",
        }});
        return p.addAnnot(.{
            .subtype = "Text",
            .rect = .{ at.x, h - at.y - note_size, at.x + note_size, h - at.y },
            .flags = 4 + 8 + 16, // print, no zoom, no rotate
            .extra = extra.written(),
            .ap_content = ap.written(),
            .ap_resources = "",
            .color = color,
        }, spec);
    }

    /// A text markup (`/Highlight`, `/Underline` or `/StrikeOut`, ISO 32000-1
    /// 12.5.6.10) over the rectangles `rects`, one per line of text (each with
    /// a width and a height above zero, else `BadAnnotation`; at least one).
    /// `/QuadPoints` holds one quadrilateral per rectangle in the order
    /// viewers read them, top left, top right, bottom left, bottom right
    /// (not the counterclockwise order the standard's text says: Acrobat and
    /// every viewer after it go by this one); `/Rect` is the union. The
    /// appearance stream paints what the kind says (a highlight multiplies, so
    /// the text shows through). Flags, tagging and texts as for `note`.
    pub fn markup(p: *Page, kind: MarkupKind, rects: []const Rect, spec: AnnotSpec) Error!void {
        if (rects.len == 0) return error.BadAnnotation;
        for (rects) |r| {
            try checkRect(r);
            if (!(r.w > 0 and r.h > 0)) return error.BadAnnotation;
        }
        const h = p.size.h;
        const color = spec.color orelse switch (kind) {
            .highlight => Color{ .r = 255, .g = 235 },
            .underline => Color{ .g = 160 },
            .strike_out => Color{ .r = 220 },
        };
        var lo: [2]f64 = .{ rects[0].x, h - rects[0].y - rects[0].h };
        var hi: [2]f64 = .{ rects[0].x + rects[0].w, h - rects[0].y };
        for (rects[1..]) |r| {
            lo = .{ @min(lo[0], r.x), @min(lo[1], h - r.y - r.h) };
            hi = .{ @max(hi[0], r.x + r.w), @max(hi[1], h - r.y) };
        }
        var ap: Writer.Allocating = .init(p.doc.gpa);
        defer ap.deinit();
        const w = &ap.writer;
        switch (kind) {
            .highlight => {
                try w.writeAll("/G0 gs ");
                try writeColor(w, color, false);
                try w.writeByte('\n');
                for (rects) |r| {
                    try writeNumbers(w, &.{ r.x, h - r.y - r.h, r.w, r.h });
                    try w.writeAll("re f\n");
                }
            },
            else => {
                try writeColor(w, color, true);
                try w.writeAll(" 1 w\n");
                for (rects) |r| {
                    const bottom = h - r.y - r.h;
                    const y = if (kind == .underline) bottom + 1 else bottom + r.h / 2;
                    try writeNumbers(w, &.{ r.x, y });
                    try w.writeAll("m ");
                    try writeNumbers(w, &.{ r.x + r.w, y });
                    try w.writeAll("l S\n");
                }
            },
        }
        var extra: Writer.Allocating = .init(p.doc.gpa);
        defer extra.deinit();
        const e = &extra.writer;
        try e.writeAll(" /QuadPoints [");
        for (rects) |r| {
            const top = h - r.y;
            const bottom = h - r.y - r.h;
            try writeNumbers(e, &.{ r.x, top, r.x + r.w, top, r.x, bottom, r.x + r.w, bottom });
        }
        try e.writeByte(']');
        return p.addAnnot(.{
            .subtype = switch (kind) {
                .highlight => "Highlight",
                .underline => "Underline",
                .strike_out => "StrikeOut",
            },
            .rect = .{ lo[0], lo[1], hi[0], hi[1] },
            .flags = 4,
            .extra = extra.written(),
            .ap_content = ap.written(),
            .ap_resources = if (kind == .highlight) " /Resources << /ExtGState << /G0 << /Type /ExtGState /BM /Multiply >> >> >>" else "",
            .color = color,
        }, spec);
    }

    /// A box of text (`/FreeText`, ISO 32000-1 12.5.6.6) on the rectangle `r`:
    /// `words` (UTF-8; `\n` ends a line, a `\r` before it is dropped) is its
    /// `/Contents` and is drawn left aligned from the top of the box in the
    /// font of `style`, which the document embeds (only the glyphs used). Lines
    /// are the caller's: none is wrapped, and what does not fit is cut off at
    /// the frame. The appearance stream (`/AP /N`) draws the background, the
    /// frame and the text with the document's font object (the shared
    /// resources of the page, written by `Document.finish`); `/DA` names that
    /// font, so `finish` adds an `/AcroForm` without fields whose `/DR` holds
    /// the fonts (ISO 32000-2 12.5.6.6 finds a `/DA` font there).
    /// `BadAnnotation` for no text, a size or a rectangle that is not above 0,
    /// a font that is not the document's, a frame that is not above 0 or is
    /// thicker than half the shorter side; `UnmappedText` as `Page.text` has it.
    /// `spec.contents` and `spec.color` are not used; the rest, the flags and
    /// the tagging are as for `note`.
    pub fn freeText(p: *Page, r: Rect, words: []const u8, style: FreeTextStyle, spec: AnnotSpec) Error!void {
        try checkRect(r);
        try checkNumbers(&.{ style.size, style.border_width });
        if (!(r.w > 0 and r.h > 0) or !(style.size > 0) or words.len == 0) return error.BadAnnotation;
        const d = p.doc;
        if (@backingInt(style.font) >= d.fonts.items.len) return error.BadAnnotation;
        const bw: f64 = if (style.border != null) style.border_width else 0;
        if (style.border != null and !(bw > 0 and bw * 2 < @min(r.w, r.h))) return error.BadAnnotation;
        // everything that can be refused is refused before a glyph is recorded
        try p.annotPreflight(spec);
        if (!std.unicode.utf8ValidateSlice(words)) return error.InvalidUtf8;
        const f = &d.fonts.items[@backingInt(style.font)];
        if (d.unicodeText()) {
            var chk = (try std.unicode.Utf8View.init(words)).iterator();
            while (chk.nextCodepoint()) |cp| {
                if (cp == '\n' or cp == '\r') continue;
                if ((f.font.glyph(cp) orelse 0) == 0 or !unicodeAllowed(cp)) return error.UnmappedText;
            }
        }
        const upem: f64 = @floatFromInt(f.font.units_per_em);
        const ascent = @as(f64, @floatFromInt(f.font.ascent)) * style.size / upem;
        var lead = @as(f64, @floatFromInt(@as(i32, f.font.ascent) - f.font.descent + f.font.line_gap)) * style.size / upem;
        if (!(lead > 0)) lead = style.size * 1.2;
        const x = r.x;
        const y = p.size.h - r.y - r.h;
        // the annotation's own rectangle, which `addAnnot` checks after the glyphs
        try checkNumbers(&.{ x, y, x + r.w, y + r.h });
        const pad = 2 + bw;

        var ap: Writer.Allocating = .init(d.gpa);
        defer ap.deinit();
        const w = &ap.writer;
        try w.writeAll("q\n");
        if (style.fill) |c| {
            try writeColor(w, c, false);
            try w.writeByte(' ');
            try writeNumbers(w, &.{ x, y, r.w, r.h });
            try w.writeAll("re f\n");
        }
        if (style.border) |c| {
            try writeColor(w, c, true);
            try w.writeByte(' ');
            try writeNumbers(w, &.{bw});
            try w.writeAll("w ");
            try writeNumbers(w, &.{ x + bw / 2, y + bw / 2, r.w - bw, r.h - bw });
            try w.writeAll("re S\n");
        }
        try writeNumbers(w, &.{ x + bw, y + bw, r.w - 2 * bw, r.h - 2 * bw });
        try w.writeAll("re W n\n");
        try writeColor(w, style.color, false);
        try w.print(" BT /F{d} ", .{@backingInt(style.font)});
        try writeNumbers(w, &.{style.size});
        try w.writeAll("Tf ");
        try writeNumbers(w, &.{ x + pad, y + r.h - pad - ascent });
        try w.writeAll("Td\n");
        var lines = std.mem.splitScalar(u8, words, '\n');
        var first = true;
        while (lines.next()) |raw| {
            if (!first) {
                try writeNumbers(w, &.{ 0, -lead });
                try w.writeAll("Td ");
            }
            first = false;
            const row = if (raw.len > 0 and raw[raw.len - 1] == '\r') raw[0 .. raw.len - 1] else raw;
            if (row.len == 0) continue;
            var it = (try std.unicode.Utf8View.init(row)).iterator();
            try w.writeByte('<');
            try d.writeGlyphs(f, w, &it, null);
            try w.writeAll("> Tj\n");
        }
        try w.writeAll("ET\nQ\n");
        f.named = true;
        d.has_free_text = true;

        var extra: Writer.Allocating = .init(d.gpa);
        defer extra.deinit();
        const e = &extra.writer;
        try e.print(" /DA (/F{d} ", .{@backingInt(style.font)});
        try writeNumbers(e, &.{style.size});
        try e.writeAll("Tf ");
        try writeColor(e, style.color, false);
        try e.print(") /Q 0 /BS << /Type /Border /W ", .{});
        try writeNumber(e, bw);
        try e.writeAll(" /S /S >>");
        var res: [32]u8 = undefined;
        var s2 = spec;
        s2.contents = words;
        return p.addAnnot(.{
            .subtype = "FreeText",
            .rect = .{ x, y, x + r.w, y + r.h },
            .flags = 4,
            .extra = extra.written(),
            .ap_content = ap.written(),
            .ap_resources = std.mem.print(&res, " /Resources {d} 0 R", .{id_resources}) catch unreachable,
            .color = null,
        }, s2);
    }

    /// A rectangle annotation (`/Square`, ISO 32000-1 12.5.6.8) on `r`; the
    /// outline lies inside it. `BadAnnotation` for a rectangle that is not
    /// above 0, an outline that is not above 0 or is thicker than half the
    /// shorter side, a dash that is none. Flags, texts, tagging as for `note`.
    pub fn annotSquare(p: *Page, r: Rect, style: ShapeStyle, spec: AnnotSpec) Error!void {
        return p.shape(.square, r, style, spec);
    }

    /// An ellipse annotation (`/Circle`) inscribed in `r`; as `annotSquare`.
    pub fn annotCircle(p: *Page, r: Rect, style: ShapeStyle, spec: AnnotSpec) Error!void {
        return p.shape(.circle, r, style, spec);
    }

    /// A straight line annotation (`/Line`, ISO 32000-1 12.5.6.7) between two
    /// points, with plain ends and no caption; `style.fill` is not used.
    /// `BadAnnotation` for two points that are one or an outline that is not
    /// above 0. Flags, texts, tagging as for `note`.
    pub fn annotLine(p: *Page, from: Point, to: Point, style: ShapeStyle, spec: AnnotSpec) Error!void {
        try checkNumbers(&.{ from.x, from.y, to.x, to.y });
        try checkShapeStyle(style);
        if (from.x == to.x and from.y == to.y) return error.BadAnnotation;
        const h = p.size.h;
        const x1 = from.x;
        const y1 = h - from.y;
        const x2 = to.x;
        const y2 = h - to.y;
        const pad = style.width;
        var ap: Writer.Allocating = .init(p.doc.gpa);
        defer ap.deinit();
        const w = &ap.writer;
        try writeShapeStart(w, style);
        try writeNumbers(w, &.{ x1, y1 });
        try w.writeAll("m ");
        try writeNumbers(w, &.{ x2, y2 });
        try w.writeAll("l S\n");
        var extra: Writer.Allocating = .init(p.doc.gpa);
        defer extra.deinit();
        try extra.writer.writeAll(" /L [");
        try writeNumbers(&extra.writer, &.{ x1, y1, x2, y2 });
        try extra.writer.writeAll("] /LE [/None /None]");
        try writeBorderStyle(&extra.writer, style);
        return p.addAnnot(.{
            .subtype = "Line",
            .rect = .{ @min(x1, x2) - pad, @min(y1, y2) - pad, @max(x1, x2) + pad, @max(y1, y2) + pad },
            .flags = 4,
            .extra = extra.written(),
            .ap_content = ap.written(),
            .ap_resources = "",
            .color = style.color,
        }, spec);
    }

    fn shape(p: *Page, kind: enum { square, circle }, r: Rect, style: ShapeStyle, spec: AnnotSpec) Error!void {
        try checkRect(r);
        try checkShapeStyle(style);
        // the outline above 0 and inside the box: a box with no area or a negative side fails this too
        if (!(style.width * 2 < @min(r.w, r.h))) return error.BadAnnotation;
        const hw = style.width / 2;
        const x = r.x + hw;
        const y = p.size.h - r.y - r.h + hw;
        const w2 = r.w - style.width;
        const h2 = r.h - style.width;
        var ap: Writer.Allocating = .init(p.doc.gpa);
        defer ap.deinit();
        const w = &ap.writer;
        try writeShapeStart(w, style);
        if (kind == .square) {
            try writeNumbers(w, &.{ x, y, w2, h2 });
            try w.writeAll("re ");
        } else {
            // four Beziers, k the control distance of a quarter circle
            const k = 0.5522847498;
            const cx = x + w2 / 2;
            const cy = y + h2 / 2;
            const rx = w2 / 2;
            const ry = h2 / 2;
            try writeNumbers(w, &.{ cx + rx, cy });
            try w.writeAll("m ");
            const q = [_][2]f64{ .{ 1, 0 }, .{ 0, 1 }, .{ -1, 0 }, .{ 0, -1 }, .{ 1, 0 } };
            for (q[0..4], q[1..5]) |a, b| {
                try writeNumbers(w, &.{
                    cx + rx * (a[0] + k * b[0]), cy + ry * (a[1] + k * b[1]),
                    cx + rx * (b[0] + k * a[0]), cy + ry * (b[1] + k * a[1]),
                    cx + rx * b[0],              cy + ry * b[1],
                });
                try w.writeAll("c ");
            }
            try w.writeAll("h ");
        }
        try w.writeAll(if (style.fill != null) "B\n" else "S\n");
        var extra: Writer.Allocating = .init(p.doc.gpa);
        defer extra.deinit();
        const e = &extra.writer;
        try writeBorderStyle(e, style);
        if (style.fill) |c| {
            try e.writeAll(" /IC [");
            try writeNumbers(e, &.{ @as(f64, @floatFromInt(c.r)) / 255, @as(f64, @floatFromInt(c.g)) / 255, @as(f64, @floatFromInt(c.b)) / 255 });
            try e.writeByte(']');
        }
        return p.addAnnot(.{
            .subtype = if (kind == .square) "Square" else "Circle",
            .rect = .{ r.x, p.size.h - r.y - r.h, r.x + r.w, p.size.h - r.y },
            .flags = 4,
            .extra = extra.written(),
            .ap_content = ap.written(),
            .ap_resources = "",
            .color = style.color,
        }, spec);
    }

    /// What `addAnnot` refuses for the spec, asked first by a call that
    /// records glyphs before it gets there.
    fn annotPreflight(p: *Page, spec: AnnotSpec) Error!void {
        if (p.tile != null) return error.BadPattern;
        if (!std.unicode.utf8ValidateSlice(spec.author)) return error.InvalidUtf8;
        if (spec.modified) |m| if (!m.valid()) return error.BadNumber;
        if (p.doc.opts.tagged and p.doc.openRole(.annot) == null) return error.Untagged;
    }

    const AnnotParts = struct {
        subtype: []const u8,
        /// Lower left and upper right, in PDF's coordinates.
        rect: [4]f64,
        flags: u8,
        /// Entries of the dictionary that only this kind has.
        extra: []const u8,
        ap_content: []const u8,
        /// ` /Resources << … >>` or nothing.
        ap_resources: []const u8,
        /// `/C`; null writes none.
        color: ?Color,
    };

    /// Writes an annotation that is not a link: its appearance stream, then
    /// its dictionary, and gives it to the page and, tagged, to its element.
    fn addAnnot(p: *Page, a: AnnotParts, spec: AnnotSpec) Error!void {
        if (p.tile != null) return error.BadPattern;
        const d = p.doc;
        try checkNumbers(&a.rect);
        if (!std.unicode.utf8ValidateSlice(spec.contents) or !std.unicode.utf8ValidateSlice(spec.author)) return error.InvalidUtf8;
        if (spec.modified) |m| if (!m.valid()) return error.BadNumber;
        var owner: u32 = 0;
        var contents = spec.contents;
        if (d.opts.tagged) {
            owner = d.openRole(.annot) orelse return error.Untagged;
            if (contents.len == 0) contents = d.elems.items[owner].alt;
            try d.parents.ensureUnusedCapacity(d.gpa, 1);
            try d.elems.items[owner].kids.ensureUnusedCapacity(d.gpa, 1);
        }
        if (d.opts.pdfa) |pa| if (pa.pdfua and contents.len == 0) return error.MissingAlt;
        try p.annots.ensureUnusedCapacity(d.gpa, 1);
        const ap_id = try d.newId();
        var dict: [256]u8 = undefined;
        var dw: Writer = .fixed(&dict);
        dw.writeAll("/Type /XObject /Subtype /Form /BBox [") catch unreachable;
        try writeNumbers(&dw, &a.rect);
        dw.writeByte(']') catch unreachable;
        if (a.ap_resources.len > 0) dw.writeAll(a.ap_resources) catch unreachable;
        try d.writeStream(ap_id, dw.buffered(), a.ap_content, .deflate);
        const id = try d.newId();
        const w = d.begin();
        try w.print("<< /Type /Annot /Subtype /{s} /F {d} /Rect [", .{ a.subtype, a.flags });
        try writeNumbers(w, &a.rect);
        try w.writeByte(']');
        if (a.color) |c| {
            try w.writeAll(" /C [");
            try writeNumbers(w, &.{ @as(f64, @floatFromInt(c.r)) / 255, @as(f64, @floatFromInt(c.g)) / 255, @as(f64, @floatFromInt(c.b)) / 255 });
            try w.writeByte(']');
        }
        if (contents.len > 0) {
            try w.writeAll(" /Contents ");
            try writeString(w, contents);
        }
        if (spec.author.len > 0) {
            try w.writeAll(" /T ");
            try writeString(w, spec.author);
        }
        if (spec.modified) |m| {
            try w.writeAll(" /M ");
            try writePdfDate(w, m);
        }
        var key: u32 = 0;
        if (d.opts.tagged) {
            key = d.next_key;
            d.next_key += 1;
            try w.print(" /StructParent {d}", .{key});
        }
        try w.writeAll(a.extra);
        try w.print(" /AP << /N {d} 0 R >> >>", .{ap_id});
        try d.end(id);
        p.annots.appendAssumeCapacity(id);
        if (d.opts.tagged) {
            d.elems.items[owner].kids.appendAssumeCapacity(.{ .objr = .{ .page = p.id, .annot = id } });
            d.parents.appendAssumeCapacity(.{ .key = key, .page = p.id, .value = .{ .annot = owner } });
        }
    }

    /// Everything a link annotation can go to.
    const Action = union(enum) {
        uri: []const u8,
        page: struct { id: u32, y: f64 },
        name: []const u8,
    };

    /// Makes `action` happen when the rectangle is clicked.
    fn addLink(p: *Page, r: Rect, action: Action) Error!void {
        try checkRect(r);
        if (p.tile != null) return error.BadPattern;
        const d = p.doc;
        // tagged: the annotation is a kid of the open `Link` element
        var owner: u32 = 0;
        if (d.opts.tagged) {
            owner = d.openRole(.link) orelse return error.Untagged;
            try d.parents.ensureUnusedCapacity(d.gpa, 1);
            try d.elems.items[owner].kids.ensureUnusedCapacity(d.gpa, 1);
        }
        try p.annots.ensureUnusedCapacity(d.gpa, 1);
        var ref: []u8 = &.{};
        if (action == .name) {
            try d.dest_refs.ensureUnusedCapacity(d.gpa, 1);
            ref = try d.gpa.dupe(u8, action.name);
        }
        errdefer d.gpa.free(ref);
        const id = try d.newId();
        const w = d.begin();
        try w.writeAll("<< /Type /Annot /Subtype /Link /F 4 /Border [0 0 0] /Rect [");
        try writeNumbers(w, &.{ r.x, p.size.h - r.y - r.h, r.x + r.w, p.size.h - r.y });
        try w.writeByte(']');
        var key: u32 = 0;
        if (d.opts.tagged) {
            key = d.next_key;
            d.next_key += 1;
            try w.print(" /StructParent {d}", .{key});
            const alt = d.elems.items[owner].alt;
            if (alt.len > 0) {
                try w.writeAll(" /Contents ");
                try writeString(w, alt);
            }
        }
        switch (action) {
            .uri => |uri| {
                try w.writeAll(" /A << /S /URI /URI ");
                try w.writeByte('(');
                for (uri) |c| switch (c) {
                    '(', ')', '\\' => try w.writeAll(&.{ '\\', c }),
                    '!'...'\'', '*'...'[', ']'...'~' => try w.writeByte(c),
                    else => try w.print("%{X:0>2}", .{c}),
                };
                try w.writeByte(')');
                try w.writeAll(" >>");
            },
            .page => |t| {
                try w.print(" /Dest [{d} 0 R /XYZ null ", .{t.id});
                try writeNumber(w, t.y);
                try w.writeAll(" null]");
            },
            .name => |n| {
                try w.writeAll(" /Dest ");
                try writeString(w, n);
            },
        }
        try w.writeAll(" >>");
        try d.end(id);
        if (action == .name) d.dest_refs.appendAssumeCapacity(ref);
        p.annots.appendAssumeCapacity(id);
        if (d.opts.tagged) {
            d.elems.items[owner].kids.appendAssumeCapacity(.{ .objr = .{ .page = p.id, .annot = id } });
            d.parents.appendAssumeCapacity(.{ .key = key, .page = p.id, .value = .{ .annot = owner } });
        }
    }

    /// A bookmark that goes to this height of the page. Level 0 is the
    /// outermost; a level that skips some counts as the next one down.
    pub fn bookmark(p: *Page, level: u8, title: []const u8, y: f64) Error!void {
        try checkNumbers(&.{y});
        if (!std.unicode.utf8ValidateSlice(title)) return error.InvalidUtf8;
        if (p.tile != null) return error.BadPattern;
        const d = p.doc;
        try d.bookmarks.ensureUnusedCapacity(d.gpa, 1);
        d.bookmarks.appendAssumeCapacity(.{ .level = @min(level, 254), .title = try d.gpa.dupe(u8, title), .page = p.id, .y = p.size.h - y });
    }

    /// Writes the page into the document.
    pub fn end(p: *Page) Error!void {
        if (p.tile != null) return error.BadPattern; // `Tile.finish` ends a tile
        const d = p.doc;
        if (d.offsets.items[p.id - 1] != 0) return error.Finished;
        while (p.clips > 0) try p.popClip();
        p.artifact = null;
        try d.pages.ensureUnusedCapacity(d.gpa, 1);
        try d.heights.ensureUnusedCapacity(d.gpa, 1);
        const has_content = p.mcids.items.len > 0;
        if (has_content) {
            try d.parents.ensureUnusedCapacity(d.gpa, 1);
            const owned = try p.mcids.toOwnedSlice(d.gpa);
            d.parents.appendAssumeCapacity(.{ .key = p.struct_key, .page = p.id, .value = .{ .mcids = owned } });
        }
        const content_id = try d.newId();
        try d.writeStream(content_id, "", p.content.written(), .deflate);
        const w = d.begin();
        try w.print("<< /Type /Page /Parent {d} 0 R /MediaBox [0 0 ", .{id_pages});
        try writeNumbers(w, &.{ p.size.w, p.size.h });
        try w.print("] /Resources {d} 0 R /Contents {d} 0 R", .{ id_resources, content_id });
        if (d.opts.tagged) {
            if (has_content) try w.print(" /StructParents {d}", .{p.struct_key});
            try w.writeAll(" /Tabs /S");
        }
        if (p.annots.items.len > 0) {
            try w.writeAll(" /Annots [");
            for (p.annots.items) |id| try w.print("{d} 0 R ", .{id});
            try w.writeByte(']');
        }
        try w.writeAll(" >>");
        try d.end(p.id);
        d.pages.appendAssumeCapacity(p.id);
        d.heights.appendAssumeCapacity(p.size.h);
    }

    /// The path construction operators, y turned up.
    fn segments(p: *Page, segs: []const Segment) Error!void {
        const w = &p.content.writer;
        const h = p.size.h;
        for (segs) |seg| switch (seg) {
            .move => |a| {
                try writeNumbers(w, &.{ a.x, h - a.y });
                try w.writeAll("m ");
            },
            .line => |a| {
                try writeNumbers(w, &.{ a.x, h - a.y });
                try w.writeAll("l ");
            },
            .curve => |c| {
                try writeNumbers(w, &.{ c.c1.x, h - c.c1.y, c.c2.x, h - c.c2.y, c.to.x, h - c.to.y });
                try w.writeAll("c ");
            },
            .curve_v => |c| {
                try writeNumbers(w, &.{ c.c2.x, h - c.c2.y, c.to.x, h - c.to.y });
                try w.writeAll("v ");
            },
            .curve_y => |c| {
                try writeNumbers(w, &.{ c.c1.x, h - c.c1.y, c.to.x, h - c.to.y });
                try w.writeAll("y ");
            },
            .close => try w.writeAll("h "),
        };
    }

    fn rectPath(p: *Page, r: Rect) Error!void {
        const w = &p.content.writer;
        try writeNumbers(w, &.{ r.x, p.size.h - r.y - r.h, r.w, r.h });
        try w.writeAll("re ");
    }

    fn beginStroke(p: *Page, s: Stroke) Error!void {
        const w = &p.content.writer;
        try writeColor(w, s.color, true);
        try w.writeByte(' ');
        try writeNumbers(w, &.{s.width});
        try w.writeAll("w ");
        if (s.dash) |dash| {
            try w.writeByte('[');
            try writeNumbers(w, &dash);
            try w.writeAll("] 0 d ");
        }
        // the graphics state outlives the call: `endStroke` puts these back
        if (s.cap != .butt) try w.print("{d} J ", .{@as(u8, if (s.cap == .round) 1 else 2)});
        if (s.join != .miter) try w.print("{d} j ", .{@as(u8, if (s.join == .round) 1 else 2)});
        if (s.miter_limit != 10) {
            try writeNumber(w, s.miter_limit);
            try w.writeAll(" M ");
        }
    }

    /// Undoes what `beginStroke` set that the next drawing call would inherit.
    fn endStroke(p: *Page, s: Stroke) Error!void {
        const w = &p.content.writer;
        if (s.dash != null) try w.writeAll("[] 0 d\n");
        if (s.cap != .butt) try w.writeAll("0 J\n");
        if (s.join != .miter) try w.writeAll("0 j\n");
        if (s.miter_limit != 10) try w.writeAll("10 M\n");
    }
};

/// A tiling pattern's cell while it is drawn (`Document.beginPattern`).
pub const Tile = struct {
    /// The cell as a page of `spec.width` by `spec.height`: draw it with the
    /// calls of `Page`; do not call `Page.end` or `Page.deinit` on it (`end` is
    /// `BadPattern`).
    page: Page,
    spec: PatternSpec,

    /// Gives the cell up (also after `finish`): nothing of it is in the document.
    pub fn deinit(t: *Tile) void {
        const gpa = t.page.doc.gpa;
        t.page.tile.?.deinit(gpa);
        gpa.destroy(t.page.tile.?);
        t.page.content.deinit();
        t.page.annots.deinit(gpa);
        t.page.mcids.deinit(gpa);
        t.* = undefined;
    }

    /// Takes the cell as drawn into the document and returns its pattern; a
    /// cell the same as one made before (same content, size, steps, matrix and
    /// resources) is the same `PatternId`. Clips and opacity states still open
    /// close with the cell. Nothing is written until the pattern is first used
    /// on a page.
    pub fn finish(t: *Tile) Error!PatternId {
        const p = &t.page;
        const d = p.doc;
        const gpa = d.gpa;
        while (p.clips > 0) try p.popClip();
        const res = p.tile.?;
        std.mem.sort(u32, res.images.items, {}, std.sort.asc(u32));
        std.mem.sort(u32, res.shadings.items, {}, std.sort.asc(u32));
        std.mem.sort(u32, res.gstates.items, {}, std.sort.asc(u32));
        var def: PatternDef = .{
            .content = p.content.written(),
            .width = t.spec.width,
            .height = t.spec.height,
            .x_step = t.spec.x_step orelse t.spec.width,
            .y_step = t.spec.y_step orelse t.spec.height,
            .matrix = t.spec.matrix,
            .images = res.images.items,
            .shadings = res.shadings.items,
            .gstates = res.gstates.items,
        };
        for (d.patterns.items, 0..) |x, i| if (x.same(def)) return @fromBackingInt(@intCast(i));
        try d.patterns.ensureUnusedCapacity(gpa, 1);
        const content = try gpa.dupe(u8, def.content);
        errdefer gpa.free(content);
        const images = try gpa.dupe(u32, def.images);
        errdefer gpa.free(images);
        const shadings = try gpa.dupe(u32, def.shadings);
        errdefer gpa.free(shadings);
        const gstates = try gpa.dupe(u32, def.gstates);
        def.content = content;
        def.images = images;
        def.shadings = shadings;
        def.gstates = gstates;
        d.patterns.appendAssumeCapacity(def);
        return @fromBackingInt(@intCast(d.patterns.items.len - 1));
    }
};

// ── tagged PDF ──────────────────────────────────────────────────────────────

/// The structure type's name, ISO 32000-1 14.8.4.
fn roleName(r: Role) []const u8 {
    return switch (r) {
        .sect => "Sect",
        .h1 => "H1",
        .h2 => "H2",
        .h3 => "H3",
        .h4 => "H4",
        .h5 => "H5",
        .h6 => "H6",
        .p => "P",
        .l => "L",
        .li => "LI",
        .lbl => "Lbl",
        .lbody => "LBody",
        .table => "Table",
        .tr => "TR",
        .th => "TH",
        .td => "TD",
        .figure => "Figure",
        .link => "Link",
        .span => "Span",
        .annot => "Annot",
    };
}

/// One entry of an `/ExtGState` resource dictionary.
fn writeGState(w: *Writer, g: GState, i: usize) Error!void {
    try w.print(" /GS{d} << /Type /ExtGState", .{i});
    if (g.stroke) |v| {
        try w.writeAll(" /CA ");
        try writeNumber(w, @as(f64, @floatFromInt(v)) / 10000);
    }
    if (g.fill) |v| {
        try w.writeAll(" /ca ");
        try writeNumber(w, @as(f64, @floatFromInt(v)) / 10000);
    }
    if (g.blend) |b| try w.print(" /BM /{s}", .{blendName(b)});
    try w.writeAll(" >>");
}

/// A destination's name: 1 or more characters of printable ASCII.
fn destName(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| if (c < 0x20 or c > 0x7e) return false;
    return true;
}

fn blendName(b: BlendMode) []const u8 {
    return switch (b) {
        .normal => "Normal",
        .multiply => "Multiply",
        .screen => "Screen",
        .overlay => "Overlay",
        .darken => "Darken",
        .lighten => "Lighten",
        .color_dodge => "ColorDodge",
        .color_burn => "ColorBurn",
        .hard_light => "HardLight",
        .soft_light => "SoftLight",
        .difference => "Difference",
        .exclusion => "Exclusion",
        .hue => "Hue",
        .saturation => "Saturation",
        .color => "Color",
        .luminosity => "Luminosity",
    };
}

fn artifactName(k: ArtifactKind) []const u8 {
    return switch (k) {
        .plain => "",
        .pagination => "Pagination",
        .layout => "Layout",
        .page => "Page",
        .background => "Background",
    };
}

/// Whether a ToUnicode map may name the character (ISO 19005-3 6.2.11.7.2
/// forbids U+0000, U+FFFE and U+FFFF there).
fn unicodeAllowed(cp: u21) bool {
    return cp != 0 and cp != 0xfffe and cp != 0xffff;
}

/// Whether `child` may stand in `parent` (null: the `Document`): the
/// structure of lists and tables (14.8.4.3, 14.8.4.4) is fixed, the rest free.
fn childAllowed(parent: ?Role, child: Role) bool {
    const needs: ?Role = switch (child) {
        .li => .l,
        .lbl, .lbody => .li,
        .tr => .table,
        .th, .td => .tr,
        else => null,
    };
    if (needs) |n| return parent == n;
    return switch (parent orelse return true) {
        .l, .li, .table, .tr => false,
        else => true,
    };
}

// ── curves and gradients ────────────────────────────────────────────────────

/// The distance of a Bezier control point from its end, in radii, for an arc
/// of `angle` radians: 4/3 tan(angle / 4), which is 0.5523 for a quarter.
fn arcHandle(angle: f64) f64 {
    return 4.0 / 3.0 * @tan(angle / 4);
}

/// Appends a curve for each piece of at most 90 degrees of the arc about
/// (`cx`, `cy`); angles count counterclockwise as seen, so the page's y runs
/// the other way. The current point is taken to be the arc's start.
fn appendArc(buf: []Segment, n: *usize, cx: f64, cy: f64, rx: f64, ry: f64, start: f64, sweep: f64) void {
    const pieces: usize = @intFromFloat(@ceil(@abs(sweep) / 90));
    const step = std.math.degreesToRadians(sweep) / @as(f64, @floatFromInt(pieces));
    const k = arcHandle(step);
    var t = std.math.degreesToRadians(start);
    for (0..pieces) |_| {
        const t1 = t + step;
        buf[n.*] = .{ .curve = .{
            .c1 = .{ .x = cx + rx * (@cos(t) - k * @sin(t)), .y = cy - ry * (@sin(t) + k * @cos(t)) },
            .c2 = .{ .x = cx + rx * (@cos(t1) + k * @sin(t1)), .y = cy - ry * (@sin(t1) - k * @cos(t1)) },
            .to = .{ .x = cx + rx * @cos(t1), .y = cy - ry * @sin(t1) },
        } };
        n.* += 1;
        t = t1;
    }
}

/// A `move` to the start of the arc, its curves, and a `close` if asked.
/// `buf` holds the most: a move, four curves, a close.
fn arcSegments(buf: *[6]Segment, cx: f64, cy: f64, rx: f64, ry: f64, start: f64, sweep: f64, close: bool) []const Segment {
    const t = std.math.degreesToRadians(start);
    buf[0] = .{ .move = .{ .x = cx + rx * @cos(t), .y = cy - ry * @sin(t) } };
    var n: usize = 1;
    appendArc(buf, &n, cx, cy, rx, ry, start, sweep);
    if (close) {
        buf[n] = .close;
        n += 1;
    }
    return buf[0..n];
}

fn checkPath(segs: []const Segment) error{ BadNumber, BadPath }!void {
    if (segs.len > 0 and segs[0] != .move) return error.BadPath;
    for (segs) |seg| switch (seg) {
        .move, .line => |a| try checkNumbers(&.{ a.x, a.y }),
        .curve => |c| try checkNumbers(&.{ c.c1.x, c.c1.y, c.c2.x, c.c2.y, c.to.x, c.to.y }),
        .curve_v => |c| try checkNumbers(&.{ c.c2.x, c.c2.y, c.to.x, c.to.y }),
        .curve_y => |c| try checkNumbers(&.{ c.c1.x, c.c1.y, c.to.x, c.to.y }),
        .close => {},
    };
}

fn checkStops(stops: []const Stop) error{ BadNumber, BadShading }!void {
    if (stops.len < 2) return error.BadShading;
    if (stops[0].offset != 0 or stops[stops.len - 1].offset != 1) return error.BadShading;
    // the offsets as they are written must still be apart
    for (stops[1..], stops[0 .. stops.len - 1]) |b, a| {
        if (!(@round(b.offset * 10000) > @round(a.offset * 10000))) return error.BadShading;
    }
}

const max_sweep_stops = 97;

/// The calculator function of a sweep: from x y to the angle about the
/// centre, brought into 0..span as a fraction t of the sweep, then one
/// `ifelse` per pair of stops that blends the colours by t (past the last
/// stop it is the last colour).
fn writeSweepCode(w: *Writer, s: Sweep, span: f64) Error!void {
    const part = struct {
        fn of(v: u8) f64 {
            return @as(f64, @floatFromInt(v)) / 255;
        }
    }.of;
    try w.writeAll("{ ");
    try writeNumbers(w, &.{s.cy});
    try w.writeAll("sub neg exch ");
    try writeNumbers(w, &.{s.cx});
    try w.writeAll("sub atan ");
    try writeNumbers(w, &.{s.start_angle});
    try w.writeAll("sub dup 360 div floor 360 mul sub ");
    try writeNumbers(w, &.{span});
    try w.writeAll("div\n");
    for (s.stops[1..], s.stops[0 .. s.stops.len - 1]) |b, a| {
        try w.writeAll("dup ");
        try writeNumbers(w, &.{b.offset});
        try w.writeAll("lt { ");
        try writeNumbers(w, &.{a.offset});
        try w.writeAll("sub ");
        try writeNumbers(w, &.{b.offset - a.offset});
        try w.writeAll("div ");
        // the colour a + u * (b - a), one channel after the other
        const ca = [3]u8{ a.color.r, a.color.g, a.color.b };
        const cb = [3]u8{ b.color.r, b.color.g, b.color.b };
        for (ca, cb, 0..) |x, y, i| {
            if (i < 2) try w.writeAll("dup ");
            try writeNumbers(w, &.{part(y) - part(x)});
            try w.writeAll("mul ");
            try writeNumbers(w, &.{part(x)});
            try w.writeAll("add ");
            if (i < 2) try w.writeAll("exch ");
        }
        try w.writeAll("} {\n");
    }
    const last = s.stops[s.stops.len - 1].color;
    try w.writeAll("pop ");
    try writeNumbers(w, &.{ part(last.r), part(last.g), part(last.b) });
    for (0..s.stops.len - 1) |_| try w.writeAll("} ifelse ");
    try w.writeAll("}");
}

/// `/Extend [a b]` and the end of the shading dictionary.
fn writeExtend(w: *Writer, start: bool, end: bool) Error!void {
    try w.print(" /Extend [{s} {s}] >>", .{ if (start) "true" else "false", if (end) "true" else "false" });
}

/// A type 2 function from one colour to another (ISO 32000-1 7.10.3).
fn writeBlend(w: *Writer, a: Color, b: Color) Error!void {
    const part = struct {
        fn of(v: u8) f64 {
            return @as(f64, @floatFromInt(v)) / 255;
        }
    }.of;
    try w.writeAll("<< /FunctionType 2 /Domain [0 1] /C0 [");
    try writeNumbers(w, &.{ part(a.r), part(a.g) });
    try writeNumber(w, part(a.b));
    try w.writeAll("] /C1 [");
    try writeNumbers(w, &.{ part(b.r), part(b.g) });
    try writeNumber(w, part(b.b));
    try w.writeAll("] /N 1 >>");
}

/// The colours between the stops: a type 2 function for two, else a type 3
/// function stitching one per pair (ISO 32000-1 7.10.4).
fn writeFunction(w: *Writer, stops: []const Stop) Error!void {
    if (stops.len == 2) return writeBlend(w, stops[0].color, stops[1].color);
    try w.writeAll("<< /FunctionType 3 /Domain [0 1] /Functions [");
    for (stops[1..], stops[0 .. stops.len - 1], 0..) |b, a, i| {
        if (i > 0) try w.writeByte(' ');
        try writeBlend(w, a.color, b.color);
    }
    try w.writeAll("] /Bounds [");
    for (stops[1 .. stops.len - 1], 0..) |s, i| {
        if (i > 0) try w.writeByte(' ');
        try writeNumber(w, s.offset);
    }
    try w.writeAll("] /Encode [");
    for (0..stops.len - 1) |i| try w.writeAll(if (i > 0) " 0 1" else "0 1");
    try w.writeAll("] >>");
}

// ── JPEG ────────────────────────────────────────────────────────────────────

pub const JpegInfo = struct { width: u32, height: u32, channels: u8 };

/// The size of a JPEG picture and its channels, 1 or 3.
pub fn jpegInfo(bytes: []const u8) error{BadImage}!JpegInfo {
    if (bytes.len < 4 or bytes[0] != 0xff or bytes[1] != 0xd8) return error.BadImage;
    var pos: usize = 2;
    while (pos + 4 <= bytes.len) {
        if (bytes[pos] != 0xff) return error.BadImage;
        const marker = bytes[pos + 1];
        if (marker == 0xff) { // filling between segments
            pos += 1;
            continue;
        }
        pos += 2;
        switch (marker) {
            0x01, 0xd0...0xd7 => continue, // no length behind them
            0xd9, 0xda => return error.BadImage, // the end, or pixels before a header
            else => {},
        }
        const len: usize = std.mem.readInt(u16, bytes[pos..][0..2], .big);
        if (len < 2 or len > bytes.len - pos) return error.BadImage;
        switch (marker) {
            // lossless, hierarchical and arithmetic frames: not for DCTDecode
            0xc3, 0xc5...0xc7, 0xc9...0xcb, 0xcd...0xcf => return error.BadImage,
            0xc0...0xc2 => {
                if (len < 8) return error.BadImage;
                const s = bytes[pos + 2 ..];
                const info: JpegInfo = .{
                    .height = std.mem.readInt(u16, s[1..3], .big),
                    .width = std.mem.readInt(u16, s[3..5], .big),
                    .channels = s[5],
                };
                if (s[0] != 8 or info.width == 0 or info.height == 0 or (info.channels != 1 and info.channels != 3)) return error.BadImage;
                if (len != 8 + 3 * @as(usize, info.channels)) return error.BadImage; // three bytes for each
                return info;
            },
            else => pos += len,
        }
    }
    return error.BadImage;
}

// ── PNG ─────────────────────────────────────────────────────────────────────

/// The longest side of a PNG that `addPng` takes.
pub const png_max_side: u32 = 16384;
/// The most pixels (width times height) of a PNG that `addPng` takes: the
/// inflated data of the largest one is 128 MiB.
pub const png_max_pixels: u64 = 1 << 24;

pub const PngColor = enum(u8) { grey = 0, rgb = 2, palette = 3, grey_alpha = 4, rgba = 6 };

/// What the header of a PNG says (`pngInfo`).
pub const PngInfo = struct {
    width: u32,
    height: u32,
    bit_depth: u8,
    color: PngColor,
    /// Adam7 interlacing (interlace method 1).
    interlaced: bool = false,
};

const png_signature = "\x89PNG\r\n\x1a\n";

const PngChunk = struct { kind: [4]u8, data: []const u8 };

/// The chunks of a PNG file, each with its length and CRC checked.
const PngChunks = struct {
    rest: []const u8,

    fn next(r: *PngChunks) error{BadImage}!?PngChunk {
        if (r.rest.len == 0) return null;
        if (r.rest.len < 12) return error.BadImage;
        const len = std.mem.readInt(u32, r.rest[0..4], .big);
        if (len > r.rest.len - 12) return error.BadImage;
        const kind = r.rest[4..8].*;
        for (kind) |c| if (!std.ascii.isAlphabetic(c)) return error.BadImage;
        const crc = std.mem.readInt(u32, r.rest[8 + len ..][0..4], .big);
        if (std.hash.Crc32.hash(r.rest[4 .. 8 + len]) != crc) return error.BadImage;
        const data = r.rest[8..][0..len];
        r.rest = r.rest[12 + len ..];
        return .{ .kind = kind, .data = data };
    }
};

fn pngChannels(c: PngColor) u8 {
    return switch (c) {
        .grey, .palette => 1,
        .grey_alpha => 2,
        .rgb => 3,
        .rgba => 4,
    };
}

fn pngHeader(bytes: []const u8) error{BadImage}!struct { PngInfo, PngChunks } {
    if (!std.mem.startsWith(u8, bytes, png_signature)) return error.BadImage;
    var r: PngChunks = .{ .rest = bytes[png_signature.len..] };
    const c = (try r.next()) orelse return error.BadImage;
    if (!std.mem.eql(u8, &c.kind, "IHDR") or c.data.len != 13) return error.BadImage;
    const d = c.data;
    const color: PngColor = switch (d[9]) {
        0 => .grey,
        2 => .rgb,
        3 => .palette,
        4 => .grey_alpha,
        6 => .rgba,
        else => return error.BadImage,
    };
    const depth = d[8];
    const depth_ok = switch (color) {
        .grey => depth == 1 or depth == 2 or depth == 4 or depth == 8 or depth == 16,
        .palette => depth == 1 or depth == 2 or depth == 4 or depth == 8,
        .rgb, .grey_alpha, .rgba => depth == 8 or depth == 16,
    };
    if (!depth_ok) return error.BadImage;
    // Compression and filter method 0 only; interlace method 0 (none) or 1 (Adam7).
    if (d[10] != 0 or d[11] != 0 or d[12] > 1) return error.BadImage;
    const width = std.mem.readInt(u32, d[0..4], .big);
    const height = std.mem.readInt(u32, d[4..8], .big);
    if (width == 0 or height == 0 or width > png_max_side or height > png_max_side) return error.BadImage;
    if (@as(u64, width) * height > png_max_pixels) return error.BadImage;
    return .{ .{ .width = width, .height = height, .bit_depth = depth, .color = color, .interlaced = d[12] == 1 }, r };
}

/// The size, depth and colour type of a PNG from its header chunk (signature,
/// `IHDR`, CRC), refusing what `addPng` refuses in the header.
pub fn pngInfo(bytes: []const u8) error{BadImage}!PngInfo {
    return (try pngHeader(bytes))[0];
}

const DecodedPng = struct {
    width: u32,
    height: u32,
    /// 1 (grey) or 3 (RGB): the colour plane, 8 bits, pixel by pixel.
    channels: u8,
    color: []u8,
    alpha: ?[]u8,

    fn deinit(p: DecodedPng, gpa: Allocator) void {
        gpa.free(p.color);
        if (p.alpha) |a| gpa.free(a);
    }
};

fn pngSample(row: []const u8, depth: u8, i: usize) u16 {
    return switch (depth) {
        16 => std.mem.readInt(u16, row[i * 2 ..][0..2], .big),
        8 => row[i],
        else => {
            const per: usize = 8 / depth;
            const shift: u3 = @intCast((per - 1 - i % per) * depth);
            return (row[i / per] >> shift) & ((@as(u8, 1) << @as(u3, @intCast(depth))) - 1);
        },
    };
}

fn pngTo8(v: u16, depth: u8) u8 {
    return switch (depth) {
        8 => @intCast(v),
        16 => @intCast((@as(u32, v) * 255 + 32767) / 65535),
        else => @intCast(@as(u32, v) * 255 / ((@as(u32, 1) << @as(u5, @intCast(depth))) - 1)),
    };
}

fn paeth(a: u8, b: u8, c: u8) u8 {
    const p = @as(i32, a) + b - c;
    const pa = @abs(p - a);
    const pb = @abs(p - b);
    const pc = @abs(p - c);
    if (pa <= pb and pa <= pc) return a;
    return if (pb <= pc) b else c;
}

/// One Adam7 pass (PNG 3rd edition, section 8.2): the pixels at x0 + k*dx, y0 + j*dy.
const PngPass = struct {
    x0: usize,
    y0: usize,
    dx: usize,
    dy: usize,

    /// Pixels a row of this pass has in an image `w` wide (0 when none).
    fn width(ps: PngPass, w: usize) usize {
        return if (w > ps.x0) (w - ps.x0 + ps.dx - 1) / ps.dx else 0;
    }

    /// Rows this pass has in an image `h` high (0 when none).
    fn height(ps: PngPass, h: usize) usize {
        return if (h > ps.y0) (h - ps.y0 + ps.dy - 1) / ps.dy else 0;
    }
};

const adam7 = [7]PngPass{
    .{ .x0 = 0, .y0 = 0, .dx = 8, .dy = 8 },
    .{ .x0 = 4, .y0 = 0, .dx = 8, .dy = 8 },
    .{ .x0 = 0, .y0 = 4, .dx = 4, .dy = 8 },
    .{ .x0 = 2, .y0 = 0, .dx = 4, .dy = 4 },
    .{ .x0 = 0, .y0 = 2, .dx = 2, .dy = 4 },
    .{ .x0 = 1, .y0 = 0, .dx = 2, .dy = 2 },
    .{ .x0 = 0, .y0 = 1, .dx = 1, .dy = 2 },
};

/// Pixel `x` of an unfiltered `row` goes to pixel number `p` of the planes.
fn pngPixel(
    color: PngColor,
    depth: u8,
    row: []const u8,
    x: usize,
    p: usize,
    col: []u8,
    alpha: ?[]u8,
    palette: ?[]const u8,
    trns: ?[]const u8,
    key: [3]u16,
) error{BadImage}!void {
    switch (color) {
        .grey => {
            const v = pngSample(row, depth, x);
            col[p] = pngTo8(v, depth);
            if (alpha) |a| a[p] = if (v == key[0]) 0 else 255;
        },
        .grey_alpha => {
            col[p] = pngTo8(pngSample(row, depth, 2 * x), depth);
            alpha.?[p] = pngTo8(pngSample(row, depth, 2 * x + 1), depth);
        },
        .rgb, .rgba => {
            const k: usize = pngChannels(color);
            var same = true;
            for (0..3) |j| {
                const v = pngSample(row, depth, k * x + j);
                col[p * 3 + j] = pngTo8(v, depth);
                same = same and v == key[j];
            }
            if (color == .rgba) {
                alpha.?[p] = pngTo8(pngSample(row, depth, 4 * x + 3), depth);
            } else if (alpha) |a| a[p] = if (same) 0 else 255;
        },
        .palette => {
            const idx = pngSample(row, depth, x);
            const pal = palette.?;
            if (idx >= pal.len / 3) return error.BadImage;
            col[p * 3 ..][0..3].* = pal[idx * 3 ..][0..3].*;
            if (alpha) |a| a[p] = if (idx < trns.?.len) trns.?[idx] else 255;
        },
    }
}

fn decodePng(gpa: Allocator, bytes: []const u8) Error!DecodedPng {
    const info, var chunks = try pngHeader(bytes);
    const w: usize = info.width;
    const h: usize = info.height;
    const depth = info.bit_depth;
    const color = info.color;

    var idat: std.ArrayList(u8) = .empty;
    defer idat.deinit(gpa);
    var palette: ?[]const u8 = null;
    var trns: ?[]const u8 = null;
    var stage: enum { before, inside, after } = .before; // the IDAT run
    var ended = false;
    while (try chunks.next()) |c| {
        if (ended) return error.BadImage; // nothing behind IEND
        if (std.mem.eql(u8, &c.kind, "IDAT")) {
            if (stage == .after) return error.BadImage; // the IDAT chunks are one run
            stage = .inside;
            try idat.appendSlice(gpa, c.data);
            continue;
        }
        if (stage == .inside) stage = .after;
        if (std.mem.eql(u8, &c.kind, "IEND")) {
            if (c.data.len != 0) return error.BadImage;
            ended = true;
        } else if (std.mem.eql(u8, &c.kind, "PLTE")) {
            const entries = c.data.len / 3;
            if (palette != null or trns != null or stage != .before) return error.BadImage;
            if (color == .grey or color == .grey_alpha) return error.BadImage;
            if (c.data.len % 3 != 0 or entries == 0 or entries > @as(usize, 1) << @intCast(@min(depth, 8))) return error.BadImage;
            palette = c.data;
        } else if (std.mem.eql(u8, &c.kind, "tRNS")) {
            if (trns != null or stage != .before) return error.BadImage;
            switch (color) {
                .grey => if (c.data.len != 2) return error.BadImage,
                .rgb => if (c.data.len != 6) return error.BadImage,
                .palette => if (palette == null or c.data.len > palette.?.len / 3) return error.BadImage,
                .grey_alpha, .rgba => return error.BadImage, // they have an alpha channel
            }
            trns = c.data;
        } else if (std.mem.eql(u8, &c.kind, "IHDR")) {
            return error.BadImage; // a second header
        } else if (std.ascii.isUpper(c.kind[0])) {
            return error.BadImage; // a critical chunk this reader does not know
        }
        // Any other ancillary chunk is ignored, the animation chunks (`acTL`,
        // `fcTL`, `fdAT`) too: `IDAT` is the default image.
    }
    if (!ended or stage == .before) return error.BadImage;
    if (color == .palette and palette == null) return error.BadImage;

    // The inflated size is known: a row is a filter byte and its samples; an
    // interlaced image is seven reduced images (passes), each with its own rows.
    const bits_pp: usize = @as(usize, pngChannels(color)) * depth;
    const passes: []const PngPass = if (info.interlaced) &adam7 else &[1]PngPass{.{ .x0 = 0, .y0 = 0, .dx = 1, .dy = 1 }};
    var total: usize = 0;
    for (passes) |ps| {
        const pw = ps.width(w);
        const ph = ps.height(h);
        if (pw == 0 or ph == 0) continue;
        total += ph * ((pw * bits_pp + 7) / 8 + 1);
    }
    const raw = try gpa.alloc(u8, total);
    defer gpa.free(raw);
    {
        var in: std.Io.Reader = .fixed(idat.items);
        var window: [std.compress.flate.max_window_len]u8 = undefined;
        var dec: std.compress.flate.Decompress = .init(&in, .zlib, &window);
        dec.reader.readSliceAll(raw) catch return error.BadImage; // damaged, or too short
        var more: [1]u8 = undefined;
        // Longer than the size says (a bomb) or damaged ending: refused; this also reads the footer.
        const extra = dec.reader.readSliceShort(&more) catch return error.BadImage;
        if (extra != 0 or in.seek != idat.items.len) return error.BadImage;
        if (dec.container_metadata.zlib.adler != std.hash.Adler32.hash(raw)) return error.BadImage;
    }

    // Undo the filters of every pass in place.
    const bpp = @max(1, bits_pp / 8);
    {
        var off: usize = 0;
        for (passes) |ps| {
            const pw = ps.width(w);
            const ph = ps.height(h);
            if (pw == 0 or ph == 0) continue;
            const row_bytes = (pw * bits_pp + 7) / 8;
            var prev: ?[]const u8 = null;
            for (0..ph) |y| {
                const line = raw[off + y * (row_bytes + 1) ..][0 .. row_bytes + 1];
                const row = line[1..];
                const ft = line[0];
                if (ft > 4) return error.BadImage;
                for (row, 0..) |*b, i| {
                    const a: u8 = if (i >= bpp) row[i - bpp] else 0;
                    const up: u8 = if (prev) |p| p[i] else 0;
                    const cc: u8 = if (i >= bpp and prev != null) prev.?[i - bpp] else 0;
                    b.* +%= switch (ft) {
                        0 => 0,
                        1 => a,
                        2 => up,
                        3 => @intCast((@as(u16, a) + up) / 2),
                        4 => paeth(a, up, cc),
                        else => unreachable,
                    };
                }
                prev = row;
            }
            off += ph * (row_bytes + 1);
        }
    }

    const out_channels: u8 = switch (color) {
        .grey, .grey_alpha => 1,
        .rgb, .rgba, .palette => 3,
    };
    const n = w * h;
    const col = try gpa.alloc(u8, n * out_channels);
    errdefer gpa.free(col);
    const alpha: ?[]u8 = if (color == .grey_alpha or color == .rgba or trns != null) try gpa.alloc(u8, n) else null;
    errdefer if (alpha) |a| gpa.free(a);

    const mask: u16 = if (depth == 16) 0xffff else (@as(u16, 1) << @as(u4, @intCast(depth))) - 1;
    var key: [3]u16 = .{ 0, 0, 0 };
    if (trns) |t| if (color == .grey or color == .rgb) {
        for (0..t.len / 2) |j| key[j] = std.mem.readInt(u16, t[j * 2 ..][0..2], .big) & mask;
    };
    var off: usize = 0;
    for (passes) |ps| {
        const pw = ps.width(w);
        const ph = ps.height(h);
        if (pw == 0 or ph == 0) continue;
        const row_bytes = (pw * bits_pp + 7) / 8;
        for (0..ph) |py| {
            const row = raw[off + py * (row_bytes + 1) + 1 ..][0..row_bytes];
            for (0..pw) |px| {
                const p = (ps.y0 + py * ps.dy) * w + ps.x0 + px * ps.dx;
                try pngPixel(color, depth, row, px, p, col, alpha, palette, trns, key);
            }
        }
        off += ph * (row_bytes + 1);
    }
    return .{ .width = info.width, .height = info.height, .channels = out_channels, .color = col, .alpha = alpha };
}

// ── PDF/A ───────────────────────────────────────────────────────────────────

fn relationshipName(r: Relationship) []const u8 {
    return switch (r) {
        .source => "Source",
        .data => "Data",
        .alternative => "Alternative",
        .supplement => "Supplement",
        .unspecified => "Unspecified",
    };
}

/// A name the file system of any viewer takes, and a key of the name tree.
fn checkAttachment(a: Attachment) error{BadAttachment}!void {
    if (a.name.len == 0 or a.name.len > 200) return error.BadAttachment;
    for (a.name) |c| if (c < ' ' or c > '~' or c == '/' or c == '\\') return error.BadAttachment;
    if (!std.unicode.utf8ValidateSlice(a.description)) return error.BadAttachment;
    if (a.modified) |m| if (!m.valid()) return error.BadAttachment;
    const mt = a.media_type;
    if (mt.len > 127) return error.BadAttachment;
    const slash = std.mem.findScalar(u8, mt, '/') orelse return error.BadAttachment;
    if (slash == 0 or slash == mt.len - 1) return error.BadAttachment;
    for (mt, 0..) |c, i| switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9', '.', '+', '-', '_' => {},
        '/' => if (i != slash) return error.BadAttachment,
        else => return error.BadAttachment,
    };
}

/// A date as PDF writes it, in parentheses: `(D:20261219093000+01'00')`.
fn writePdfDate(w: *Writer, c: Date) Error!void {
    try w.print("(D:{d:0>4}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}", .{ c.year, c.month, c.day, c.hour, c.minute, c.second });
    if (c.offset) |off| {
        const m = @abs(off);
        if (m == 0) try w.writeByte('Z') else try w.print("{c}{d:0>2}'{d:0>2}'", .{ @as(u8, if (off < 0) '-' else '+'), m / 60, m % 60 });
    }
    try w.writeByte(')');
}

/// A date as XMP writes it (ISO 8601): `2026-12-19T09:30:00+01:00`; without a
/// zone when the offset is unknown.
fn writeXmpDate(w: *Writer, c: Date) Error!void {
    try w.print("{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}", .{ c.year, c.month, c.day, c.hour, c.minute, c.second });
    if (c.offset) |off| {
        const m = @abs(off);
        if (m == 0) try w.writeByte('Z') else try w.print("{c}{d:0>2}:{d:0>2}", .{ @as(u8, if (off < 0) '-' else '+'), m / 60, m % 60 });
    }
}

/// Characters XML 1.0 allows.
fn xmlChars(s: []const u8) bool {
    var it = (std.unicode.Utf8View.init(s) catch return false).iterator();
    while (it.nextCodepoint()) |cp| switch (cp) {
        0x9, 0xa, 0xd, 0x20...0xd7ff, 0xe000...0xfffd, 0x10000...0x10ffff => {},
        else => return false,
    };
    return true;
}

/// Text inside an element or an attribute.
fn writeXml(w: *Writer, s: []const u8) Error!void {
    for (s) |c| switch (c) {
        '&' => try w.writeAll("&amp;"),
        '<' => try w.writeAll("&lt;"),
        '>' => try w.writeAll("&gt;"),
        '"' => try w.writeAll("&quot;"),
        '\'' => try w.writeAll("&apos;"),
        else => try w.writeByte(c),
    };
}

/// Elements only, opened and closed in order, XML characters: what can be put
/// inside the packet without breaking it. Comments, processing instructions and
/// CDATA are refused; entities and attribute values are not looked into.
fn checkFragment(s: []const u8) error{BadMetadata}!void {
    if (!xmlChars(s)) return error.BadMetadata;
    var stack: [32][]const u8 = undefined;
    var depth: usize = 0;
    var at: usize = 0;
    while (std.mem.findScalarPos(u8, s, at, '<')) |lt| {
        const gt = std.mem.findScalarPos(u8, s, lt, '>') orelse return error.BadMetadata;
        const tag = s[lt + 1 .. gt];
        at = gt + 1;
        if (tag.len == 0 or tag[0] == '!' or tag[0] == '?') return error.BadMetadata;
        if (tag[0] == '/') {
            const name = std.mem.trimEnd(u8, tag[1..], " \t\r\n");
            if (depth == 0 or !std.mem.eql(u8, name, stack[depth - 1])) return error.BadMetadata;
            depth -= 1;
            continue;
        }
        const name = tag[0 .. std.mem.findAny(u8, tag, " \t\r\n") orelse tag.len];
        if (name.len == 0) return error.BadMetadata;
        if (tag[tag.len - 1] == '/') continue; // an empty element
        if (depth == stack.len) return error.BadMetadata;
        stack[depth] = name;
        depth += 1;
    }
    if (depth != 0) return error.BadMetadata;
}

/// An ICC profile of RGB colours that ISO 19005-3 6.2.2 lets an output intent
/// carry (ICC.1:2001-04 or ICC.1:2010 header): its size, "acsp", a colour
/// space of three channels, and a class that describes a device.
fn checkProfile(p: []const u8) error{BadProfile}!void {
    if (p.len < 128 or std.mem.readInt(u32, p[0..4], .big) != p.len) return error.BadProfile;
    if (!std.mem.eql(u8, p[36..40], "acsp") or !std.mem.eql(u8, p[16..20], "RGB ")) return error.BadProfile;
    if (p[8] != 2 and p[8] != 4) return error.BadProfile;
    for ([_][]const u8{ "mntr", "prtr", "scnr", "spac" }) |class| {
        if (std.mem.eql(u8, p[12..16], class)) return;
    }
    return error.BadProfile;
}

fn checkPdfA(pa: PdfA, o: *const Options) Error!void {
    try checkProfile(pa.profile);
    if ((pa.conformance == .a or pa.pdfua) and !o.tagged) return error.BadTag;
    // (a language is needed by every tagged document, which `init` checks)
    if (pa.pdfua and o.title.len == 0) return error.BadTag;
    if (!std.unicode.utf8ValidateSlice(pa.condition)) return error.InvalidUtf8;
    // the strings of `o` become XML text
    for ([_][]const u8{ o.title, o.author, o.subject, o.creator, o.language, pa.condition }) |s|
        if (!xmlChars(s)) return error.BadMetadata;
    try checkFragment(pa.extension_schemas);
    try checkFragment(pa.properties);
}

/// Text of one property: `<tag>text</tag>`, or the language alternative or the
/// sequence XMP has for it.
fn writeXmpProperty(w: *Writer, tag: []const u8, container: []const u8, s: []const u8) Error!void {
    if (s.len == 0) return;
    try w.print("   <{s}>", .{tag});
    if (container.len == 0) {
        try writeXml(w, s);
    } else {
        try w.print("<rdf:{s}><rdf:li", .{container});
        if (std.mem.eql(u8, container, "Alt")) try w.writeAll(" xml:lang=\"x-default\"");
        try w.writeByte('>');
        try writeXml(w, s);
        try w.writeAll("</rdf:li>");
        try w.print("</rdf:{s}>", .{container});
    }
    try w.print("</{s}>\n", .{tag});
}

/// The extension schema that declares `pdfuaid:part`, as the PDF/UA-1
/// specification (ISO 14289-1, 5) gives it.
const pdfua_schema =
    \\<rdf:li rdf:parseType="Resource">
    \\ <pdfaSchema:schema>PDF/UA identification schema</pdfaSchema:schema>
    \\ <pdfaSchema:namespaceURI>http://www.aiim.org/pdfua/ns/id/</pdfaSchema:namespaceURI>
    \\ <pdfaSchema:prefix>pdfuaid</pdfaSchema:prefix>
    \\ <pdfaSchema:property><rdf:Seq>
    \\  <rdf:li rdf:parseType="Resource"><pdfaProperty:name>part</pdfaProperty:name><pdfaProperty:valueType>Integer</pdfaProperty:valueType><pdfaProperty:category>internal</pdfaProperty:category><pdfaProperty:description>Indicates, which part of ISO 14289 standard is followed</pdfaProperty:description></rdf:li>
    \\ </rdf:Seq></pdfaSchema:property>
    \\</rdf:li>
    \\
;

/// The packet: `pdfaid` part 3, its conformance level (ISO 19005-3 6.6.4), the
/// document's information in `dc` and `xmp`, then the caller's schemas.
fn writeXmpPacket(w: *Writer, o: *const Options, pa: PdfA) Error!void {
    try w.writeAll("<?xpacket begin=\"\u{feff}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n");
    try w.writeAll(
        \\<x:xmpmeta xmlns:x="adobe:ns:meta/">
        \\ <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
        \\  <rdf:Description rdf:about="" xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/">
        \\   <pdfaid:part>
    );
    try w.writeByte(switch (pa.part) {
        .two => '2',
        .three => '3',
    });
    try w.writeAll(
        \\</pdfaid:part>
        \\   <pdfaid:conformance>
    );
    try w.writeByte(switch (pa.conformance) {
        .b => 'B',
        .u => 'U',
        .a => 'A',
    });
    try w.writeAll(
        \\</pdfaid:conformance>
        \\  </rdf:Description>
        \\
    );
    if (pa.pdfua) try w.writeAll(
        \\  <rdf:Description rdf:about="" xmlns:pdfuaid="http://www.aiim.org/pdfua/ns/id/">
        \\   <pdfuaid:part>1</pdfuaid:part>
        \\  </rdf:Description>
        \\
    );
    try w.writeAll(
        \\  <rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/">
        \\
    );
    try writeXmpProperty(w, "dc:title", "Alt", o.title);
    try writeXmpProperty(w, "dc:creator", "Seq", o.author);
    try writeXmpProperty(w, "dc:description", "Alt", o.subject);
    try w.writeAll("  </rdf:Description>\n  <rdf:Description rdf:about=\"\" xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\">\n");
    try writeXmpProperty(w, "xmp:CreatorTool", "", o.creator);
    if (o.created) |c| for ([_][]const u8{ "xmp:CreateDate", "xmp:ModifyDate", "xmp:MetadataDate" }) |tag| {
        try w.print("   <{s}>", .{tag});
        try writeXmpDate(w, c);
        try w.print("</{s}>\n", .{tag});
    };
    try w.writeAll("  </rdf:Description>\n");
    if (pa.extension_schemas.len > 0 or pa.pdfua) {
        try w.writeAll(
            \\  <rdf:Description rdf:about="" xmlns:pdfaExtension="http://www.aiim.org/pdfa/ns/extension/" xmlns:pdfaSchema="http://www.aiim.org/pdfa/ns/schema#" xmlns:pdfaProperty="http://www.aiim.org/pdfa/ns/property#">
            \\   <pdfaExtension:schemas><rdf:Bag>
        );
        if (pa.pdfua) try w.writeAll(pdfua_schema);
        try w.writeAll(pa.extension_schemas);
        try w.writeAll("</rdf:Bag></pdfaExtension:schemas>\n  </rdf:Description>\n");
    }
    if (pa.properties.len > 0) {
        try w.writeAll(pa.properties);
        try w.writeByte('\n');
    }
    try w.writeAll(" </rdf:RDF>\n</x:xmpmeta>\n<?xpacket end=\"w\"?>");
}

// ── text of the file ────────────────────────────────────────────────────────

fn checkNumbers(values: []const f64) error{BadNumber}!void {
    for (values) |v| if (!(@abs(v) <= 1e9)) return error.BadNumber;
}

fn checkRect(r: Rect) error{BadNumber}!void {
    return checkNumbers(&.{ r.x, r.y, r.w, r.h });
}

fn checkStroke(s: Stroke) error{BadNumber}!void {
    try checkNumbers(&.{ s.width, s.miter_limit });
    if (s.width < 0 or s.miter_limit < 1) return error.BadNumber;
    const dash = s.dash orelse return;
    try checkNumbers(&dash);
    // a dash of 0 as it is written would be one, too
    if (dash[0] < 0 or dash[1] < 0 or dash[0] + dash[1] < 0.001) return error.BadNumber;
}

/// At most four decimals, no exponent: PDF knows none. `v` is a number that
/// was checked, or a sum of up to three of them.
fn writeNumber(w: *Writer, v: f64) Error!void {
    const n: i64 = @intFromFloat(@round(v * 10000));
    const a = @abs(n);
    if (n < 0) try w.writeByte('-');
    try w.print("{d}", .{a / 10000});
    var rest = a % 10000;
    if (rest == 0) return;
    var digits: usize = 4;
    while (rest % 10 == 0) : (digits -= 1) rest /= 10;
    try w.writeByte('.');
    try w.print("{[v]d:0>[n]}", .{ .v = rest, .n = digits });
}

fn writeNumbers(w: *Writer, values: []const f64) Error!void {
    for (values) |v| {
        try writeNumber(w, v);
        try w.writeByte(' ');
    }
}

fn checkShapeStyle(s: ShapeStyle) Error!void {
    try checkNumbers(&.{s.width});
    if (!(s.width > 0)) return error.BadAnnotation;
    const dash = s.dash orelse return;
    try checkNumbers(&dash);
    if (dash[0] < 0 or dash[1] < 0 or dash[0] + dash[1] < 0.001) return error.BadAnnotation;
}

/// The colours, the thickness and the dash of a shape's appearance stream.
fn writeShapeStart(w: *Writer, s: ShapeStyle) Error!void {
    if (s.fill) |c| {
        try writeColor(w, c, false);
        try w.writeByte(' ');
    }
    try writeColor(w, s.color, true);
    try w.writeByte(' ');
    try writeNumbers(w, &.{s.width});
    try w.writeAll("w ");
    if (s.dash) |dash| {
        try w.writeByte('[');
        try writeNumbers(w, &dash);
        try w.writeAll("] 0 d ");
    }
}

/// ` /BS << … >>`: solid, or dashed with the pattern.
fn writeBorderStyle(w: *Writer, s: ShapeStyle) Error!void {
    try w.writeAll(" /BS << /Type /Border /W ");
    try writeNumber(w, s.width);
    if (s.dash) |dash| {
        try w.writeAll(" /S /D /D [");
        try writeNumbers(w, &dash);
        try w.writeByte(']');
    } else try w.writeAll(" /S /S");
    try w.writeAll(" >>");
}

fn writeColor(w: *Writer, c: Color, stroke: bool) Error!void {
    const part = struct {
        fn of(v: u8) f64 {
            return @as(f64, @floatFromInt(v)) / 255;
        }
    }.of;
    if (c.r == c.g and c.g == c.b) {
        try writeNumbers(w, &.{part(c.r)});
        return w.writeAll(if (stroke) "G" else "g");
    }
    try writeNumbers(w, &.{ part(c.r), part(c.g), part(c.b) });
    try w.writeAll(if (stroke) "RG" else "rg");
}

/// A string for people: ASCII as it is, anything else in UTF-16.
fn writeString(w: *Writer, s: []const u8) Error!void {
    for (s) |c| {
        if (c >= 0x80) break;
    } else return writeBytes(w, s);
    try w.writeAll("<feff");
    var it = (try std.unicode.Utf8View.init(s)).iterator();
    while (it.nextCodepoint()) |cp| try writeUtf16(w, cp);
    try w.writeByte('>');
}

fn writeBytes(w: *Writer, s: []const u8) Error!void {
    try w.writeByte('(');
    for (s) |c| switch (c) {
        '(', ')', '\\' => {
            try w.writeByte('\\');
            try w.writeByte(c);
        },
        ' '...'\'', '*'...'[', ']'...'~' => try w.writeByte(c),
        else => try w.print("\\{o:0>3}", .{c}),
    };
    try w.writeByte(')');
}

fn writeUtf16(w: *Writer, cp: u21) Error!void {
    if (cp < 0x10000) return w.print("{x:0>4}", .{cp});
    const v = cp - 0x10000;
    try w.print("{x:0>4}{x:0>4}", .{ 0xd800 + (v >> 10), 0xdc00 + (v & 0x3ff) });
}

/// Which character each glyph of the font stands for.
fn writeToUnicode(w: *Writer, chars: []const u21) Error!void {
    try w.writeAll(
        \\/CIDInit /ProcSet findresource begin
        \\12 dict begin
        \\begincmap
        \\/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def
        \\/CMapName /Adobe-Identity-UCS def
        \\/CMapType 2 def
        \\1 begincodespacerange
        \\<0000> <ffff>
        \\endcodespacerange
        \\
    );
    var i: usize = 1; // glyph 0 stands for no character
    while (i < chars.len) {
        const n = @min(chars.len - i, 100); // the most a block may hold
        try w.print("{d} beginbfchar\n", .{n});
        for (chars[i..][0..n], i..) |cp, gid| {
            try w.print("<{x:0>4}> <", .{gid});
            try writeUtf16(w, cp);
            try w.writeAll(">\n");
        }
        try w.writeAll("endbfchar\n");
        i += n;
    }
    try w.writeAll("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");
}

/// What the tests beside this file reach into; not part of the API.
pub const test_hooks = if (@import("builtin").is_test) struct {
    pub const number = writeNumber;
    pub const toUnicode = writeToUnicode;
    pub const xmpPacket = writeXmpPacket;
    pub const fragment = checkFragment;
    pub const profile = checkProfile;
    pub const xmpDate = writeXmpDate;
    pub const unicodeOk = unicodeAllowed;
} else struct {};

test {
    _ = @import("tests.zig");
    _ = @import("pdfa_tests.zig");
    _ = @import("annot_tests.zig");
    _ = @import("freetext_tests.zig");
    _ = @import("graphics_tests.zig");
    _ = @import("tagged_tests.zig");
    _ = @import("features_tests.zig");
    _ = @import("png_tests.zig");
    _ = @import("pattern_tests.zig");
    _ = @import("sweep_tests.zig");
    _ = @import("fuzz_test.zig");
}
