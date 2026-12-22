# SPDX-License-Identifier: MIT
"""PNG files of every colour type and depth, written here with zlib and struct
from the PNG specification (W3C Recommendation, third edition), and the pixels
a viewer must show for each. Used by `verapdf_check.py`; it needs no Pillow to
write them, but uses Pillow, when it is installed, to read them back (a second
reader of the files) and to write a few more (a foreign writer).
"""
import random
import struct
import zlib


def flat_data(im):
    return getattr(im, "get_flattened_data", im.getdata)()


def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)


def pack_row(samples, depth):
    if depth == 16:
        return b"".join(struct.pack(">H", s) for s in samples)
    if depth == 8:
        return bytes(samples)
    out, acc, bits = bytearray(), 0, 0
    for s in samples:
        acc = (acc << depth) | s
        bits += depth
        if bits == 8:
            out.append(acc)
            acc, bits = 0, 0
    if bits:
        out.append(acc << (8 - bits))
    return bytes(out)


def paeth(a, b, c):
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    return a if pa <= pb and pa <= pc else (b if pb <= pc else c)


CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}


ADAM7 = ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2))


def filtered(packed, bpp):
    """One (sub)image's rows, row y filtered with type y % 5."""
    raw = bytearray()
    for y, row in enumerate(packed):
        f = y % 5
        raw.append(f)
        for i, byte in enumerate(row):
            a = row[i - bpp] if i >= bpp else 0
            b = packed[y - 1][i] if y else 0
            c = packed[y - 1][i - bpp] if y and i >= bpp else 0
            pred = (0, a, b, (a + b) // 2, paeth(a, b, c))[f]
            raw.append((byte - pred) & 255)
    return raw


def image_data(w, h, depth, ct, rows, interlace=False):
    """The inflated IDAT data: plain, or the seven Adam7 passes (PNG 3rd edition, 8.2)."""
    n = CHANNELS[ct]
    bpp = max(1, n * depth // 8)
    if not interlace:
        return filtered([pack_row(r, depth) for r in rows], bpp)
    raw = bytearray()
    for x0, y0, dx, dy in ADAM7:
        sub = [[s for x in range(x0, w, dx) for s in rows[y][x * n:(x + 1) * n]] for y in range(y0, h, dy)]
        if sub and sub[0]:
            raw += filtered([pack_row(r, depth) for r in sub], bpp)
    return raw


def write_png(w, h, depth, ct, rows, plte=None, trns=None, interlace=False, apng_rows=None):
    """`rows`: h lists of w * channels samples. Row y is filtered with type y % 5. With
    `apng_rows` the file is an APNG: its IDAT is the default image `rows`, a second frame
    (fcTL, fdAT of those rows) follows."""
    raw = image_data(w, h, depth, ct, rows, interlace)
    out = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, depth, ct, 0, 0, int(interlace)))
    out += chunk(b"gAMA", struct.pack(">I", 45455))
    if apng_rows:
        out += chunk(b"acTL", struct.pack(">II", 2, 0))
        out += chunk(b"fcTL", struct.pack(">IIIIIHHBB", 0, w, h, 0, 0, 1, 10, 0, 0))
    if plte:
        out += chunk(b"PLTE", bytes(plte))
    if trns:
        out += chunk(b"tRNS", bytes(trns))
    z = zlib.compress(bytes(raw), 9)
    half = len(z) // 2
    out += chunk(b"IDAT", z[:half]) + chunk(b"IDAT", z[half:])
    if apng_rows:
        z2 = zlib.compress(bytes(image_data(w, h, depth, ct, apng_rows)), 9)
        out += chunk(b"fcTL", struct.pack(">IIIIIHHBB", 1, w, h, 0, 0, 1, 10, 0, 0))
        out += chunk(b"fdAT", struct.pack(">I", 2) + z2)
    return out + chunk(b"IEND", b"")


def to8(v, depth):
    if depth == 16:
        return (v * 255 + 32767) // 65535
    return v * 255 // ((1 << depth) - 1)


def expected(w, h, depth, ct, rows, plte=None, trns=None):
    """The RGBA of every pixel, row by row: what the picture says."""
    out = []
    for r in rows:
        line = []
        for x in range(w):
            if ct == 0:
                v = r[x]
                g = to8(v, depth)
                key = struct.unpack(">H", bytes(trns))[0] & ((1 << depth) - 1) if trns else None
                line.append((g, g, g, 0 if v == key else 255))
            elif ct == 2:
                v = r[3 * x:3 * x + 3]
                key = [k & ((1 << depth) - 1) for k in struct.unpack(">HHH", bytes(trns))] if trns else None
                line.append((*[to8(s, depth) for s in v], 0 if list(v) == key else 255))
            elif ct == 3:
                i = r[x]
                a = trns[i] if trns and i < len(trns) else 255
                line.append((*plte[3 * i:3 * i + 3], a))
            elif ct == 4:
                g = to8(r[2 * x], depth)
                line.append((g, g, g, to8(r[2 * x + 1], depth)))
            else:
                v = r[4 * x:4 * x + 4]
                line.append(tuple(to8(s, depth) for s in v))
        out.append(line)
    return out


def over_white(px):
    r, g, b, a = px
    return tuple((c * a + 255 * (255 - a) + 127) // 255 for c in (r, g, b))


def cases(size=4):
    """[(name, png bytes, expected RGBA rows)] in the order they are drawn."""
    rnd = random.Random(20261222)
    result = []

    def add(name, depth, ct, plte=None, trns=None, w=size, h=size, interlace=False, apng=False):
        n = CHANNELS[ct]
        top = (1 << depth)
        rows = []
        for _ in range(h):
            rows.append([rnd.randrange(len(plte) // 3) if ct == 3 else rnd.randrange(top) for _ in range(w * n)])
        if ct in (0, 2) and trns:  # make sure some pixel is the transparent key
            key = struct.unpack(">" + "H" * (len(trns) // 2), bytes(trns))
            rows[0][0:n] = [k & (top - 1) if depth < 16 else k for k in key]
        other = None
        if apng:  # a second frame that must not be drawn
            other = [[rnd.randrange(top) for _ in range(w * n)] for _ in range(h)]
        png = write_png(w, h, depth, ct, rows, plte, trns, interlace, other)
        result.append((name, png, expected(w, h, depth, ct, rows, plte, trns)))

    for d in (1, 2, 4, 8, 16):
        add("grey%d" % d, d, 0)
    for d in (8, 16):
        add("rgb%d" % d, d, 2)
    pal = [200, 30, 30, 30, 200, 30, 30, 30, 200, 240, 240, 20, 10, 10, 10, 250, 250, 250, 120, 60, 200, 0, 120, 120]
    for d in (1, 2, 4, 8):
        add("palette%d" % d, d, 3, plte=pal[:3 * min(8, 1 << d)])
    add("palette2 with tRNS", 2, 3, plte=pal[:12], trns=[0, 100, 200])
    add("palette8 with tRNS", 8, 3, plte=pal, trns=[255, 0, 128])
    for d in (8, 16):
        add("grey+alpha%d" % d, d, 4)
        add("rgba%d" % d, d, 6)
    add("grey8 key", 8, 0, trns=list(struct.pack(">H", 77)))
    add("grey2 key", 2, 0, trns=list(struct.pack(">H", 2)))
    add("rgb8 key", 8, 2, trns=list(struct.pack(">HHH", 10, 20, 30)))
    # Adam7: 9 by 9 pixels, so that no pass is empty and every pass has rows of unequal length
    for d in (1, 8, 16):
        add("interlaced grey%d" % d, d, 0, w=9, h=9, interlace=True)
    for d in (8, 16):
        add("interlaced rgb%d" % d, d, 2, w=9, h=9, interlace=True)
    add("interlaced palette4 with tRNS", 4, 3, plte=pal[:24] + [1, 2, 3] * 8, trns=[0, 50, 255], w=9, h=9, interlace=True)
    add("interlaced grey+alpha8", 8, 4, w=9, h=9, interlace=True)
    add("interlaced rgba16", 16, 6, w=9, h=9, interlace=True)
    add("APNG rgba8", 8, 6, apng=True)
    return result


def pillow_cases(size=4):
    """Files written by Pillow, with the picture Pillow reads back as the expectation."""
    try:
        import io
        from PIL import Image
    except ImportError:
        return []
    rnd = random.Random(7)
    out = []
    for mode, name in (("RGBA", "RGBA"), ("LA", "LA"), ("L", "L"), ("RGB", "RGB"), ("P", "P with transparency")):
        im = Image.new(mode, (size, size))
        n = len(mode) if mode != "P" else 1
        im.putdata([tuple(rnd.randrange(256) for _ in range(n)) if n > 1 else rnd.randrange(8) for _ in range(size * size)])
        buf = io.BytesIO()
        if mode == "P":
            im.putpalette([rnd.randrange(256) for _ in range(24)])
            im.save(buf, "PNG", transparency=1)
        else:
            im.save(buf, "PNG")
        data = buf.getvalue()
        rgba = Image.open(io.BytesIO(data)).convert("RGBA")
        px = list(flat_data(rgba))
        out.append(("Pillow " + name, data, [px[y * size:(y + 1) * size] for y in range(size)]))
    # an animated PNG written by Pillow: the file shows its first frame, the default image
    frames = []
    for _ in range(3):
        fr = Image.new("RGBA", (size, size))
        fr.putdata([tuple(rnd.randrange(256) for _ in range(4)) for _ in range(size * size)])
        frames.append(fr)
    buf = io.BytesIO()
    frames[0].save(buf, "PNG", save_all=True, append_images=frames[1:], duration=100, loop=0)
    data = buf.getvalue()
    if b"acTL" in data:
        px = list(flat_data(frames[0]))
        out.append(("Pillow APNG", data, [px[y * size:(y + 1) * size] for y in range(size)]))
    return out


def pillow_reads(png, exp):
    """True when Pillow reads the file as `exp` (None without Pillow, for 16 bits)."""
    try:
        import io
        from PIL import Image
    except ImportError:
        return None
    im = Image.open(io.BytesIO(png))
    if im.mode in ("I;16", "I", "RGB;16"):
        return None
    px = list(flat_data(im.convert("RGBA")))
    flat = [p for row in exp for p in row]
    return px == flat
