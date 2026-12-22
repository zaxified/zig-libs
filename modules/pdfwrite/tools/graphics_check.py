#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Where the pixels of rotated text, curves and gradients land, as two other
renderers (poppler, ghostscript) draw the example's first page. Expected
positions and colours come from the maths of ISO 32000-1 (the shading functions
of 7.10 and 8.7.4.5, the Bezier curve of 8.5.2.2, the rotation matrix of
8.3.4), computed here from the example's numbers, never read back from our file.

    python3 modules/pdfwrite/tools/graphics_check.py <example binary> <font.ttf>

Exit status 0: every claim holds. Run at 72 dpi: a pixel is a point, and the
page's y counts from the top as the example's does.
"""
import math
import os
import re
import subprocess
import sys
import tempfile

example, font = sys.argv[1:3]
failed = []


def claim(what, ok, got=""):
    print("ok  " if ok else "FAIL", what)
    if not ok:
        failed.append(what)
        print("     " + str(got)[:600])


def near(a, b, tol):
    return all(abs(i - j) <= tol for i, j in zip(a, b))


def lerp(a, b, t):
    return tuple(x + (y - x) * t for x, y in zip(a, b))


# --- what the example draws (example/main.zig, `graphics`) -------------------
BAR = [(0.0, (255, 0, 0)), (0.5, (255, 255, 0)), (1.0, (0, 0, 255))]
POINTS = [(50, 380), (100, 300), (150, 360), (200, 260), (250, 340), (300, 280)]
RING = (470, 330, 40)  # centre and radius of the ellipse's 80 x 80 box


def stitched(stops, t):
    """ISO 32000-1 7.10.4: the type 3 function over type 2 pieces (N = 1)."""
    for (t0, c0), (t1, c1) in zip(stops, stops[1:]):
        if t <= t1:
            return lerp(c0, c1, (t - t0) / (t1 - t0))
    return stops[-1][1]


def bezier(p0, c1, c2, p3, t):
    u = 1 - t
    return tuple(u ** 3 * a + 3 * u * u * t * b + 3 * u * t * t * c + t ** 3 * d for a, b, c, d in zip(p0, c1, c2, p3))


def spline():
    """The example's Catmull-Rom pieces as four points each (ISO 8.5.2.2)."""
    out = []
    n = len(POINTS)
    for i in range(n - 1):
        p0, p1, p2, p3 = POINTS[max(i - 1, 0)], POINTS[i], POINTS[i + 1], POINTS[min(i + 2, n - 1)]
        c1 = tuple(a + (b - c) / 6 for a, b, c in zip(p1, p2, p0))
        c2 = tuple(b - (d - a) / 6 for a, b, d in zip(p1, p2, p3))
        out.append((p1, c1, c2, p2))
    return out


def axis_degrees(at, x0, x1, y0, y1):
    """Direction of the ink's long axis, degrees counterclockwise as seen (0..180),
    its centroid, and its weight."""
    pts = []
    for y in range(y0, y1):
        for x in range(x0, x1):
            w = 765 - sum(at(x, y))
            if w > 300:
                pts.append((x + 0.5, y + 0.5, w))
    total = sum(w for _, _, w in pts)
    if total == 0:
        return None
    mx = sum(x * w for x, _, w in pts) / total
    my = sum(y * w for _, y, w in pts) / total
    sxx = sum((x - mx) ** 2 * w for x, _, w in pts) / total
    syy = sum((y - my) ** 2 * w for _, y, w in pts) / total
    sxy = sum((x - mx) * (my - y) * w for x, y, w in pts) / total  # y up
    return (math.degrees(0.5 * math.atan2(2 * sxy, sxx - syy)) % 180, (mx, my), len(pts))


def blue_rows(at, x, y_lo, y_hi):
    rows = [y for y in range(y_lo, y_hi) if at(x, y)[2] >= 120 and at(x, y)[0] <= 130 and at(x, y)[2] - at(x, y)[0] >= 60]
    return rows


with tempfile.TemporaryDirectory() as tmp:
    pdf = os.path.join(tmp, "x.pdf")
    subprocess.run([example, font, pdf], check=True)
    subprocess.run(["pdftoppm", "-r", "72", "-f", "1", "-l", "1", "-singlefile", pdf, os.path.join(tmp, "poppler")], check=True)
    subprocess.run(["gs", "-q", "-dSAFER", "-dBATCH", "-dNOPAUSE", "-sDEVICE=ppmraw", "-r72", "-dFirstPage=1", "-dLastPage=1",
                    "-dTextAlphaBits=4", "-dGraphicsAlphaBits=4", "-sOutputFile=" + os.path.join(tmp, "gs.ppm"), pdf], check=True)

    def ppm(name):
        data = open(os.path.join(tmp, name), "rb").read()
        m = re.match(rb"P6\s+(?:#[^\n]*\n)?(\d+)\s+(\d+)\s+255\s", data)
        w, h = int(m[1]), int(m[2])
        px = data[m.end():]
        return lambda x, y: tuple(px[(y * w + x) * 3:][:3])

    for name in ("poppler.ppm", "gs.ppm"):
        at = ppm(name)
        tag = name.split(".")[0] + ": "

        # an axial gradient: the colour at each pixel's centre follows the function
        for x in (60, 100, 175, 250, 290):
            t = (x + 0.5 - 50) / 250
            want = stitched(BAR, t)
            claim(tag + "axial gradient at t=%.3f" % t, near(at(x, 215), want, 9), (at(x, 215), want))
        claim(tag + "axial gradient is clipped to its rectangle", at(49, 215) == (255, 255, 255) and at(301, 215) == (255, 255, 255) and at(175, 231) == (255, 255, 255), (at(49, 215), at(301, 215), at(175, 231)))

        # a radial one: grey falls linearly with the distance from the centre, black beyond it (extended)
        for x in (371, 380, 395, 410):
            d = math.hypot(x + 0.5 - 370, 250.5 - 250)
            g = round(255 * (1 - d / 50))
            claim(tag + "radial gradient at distance %.1f" % d, near(at(x, 250), (g, g, g), 9), (at(x, 250), g))
        claim(tag + "radial gradient extends its end colour", near(at(419, 299), (0, 0, 0), 4), at(419, 299))

        # a ring of four curves: on the circle at every 30 degrees, empty inside and outside
        cx, cy, r = RING
        bad = []
        for deg in range(0, 360, 30):
            px, py = int(cx + r * math.cos(math.radians(deg))), int(cy - r * math.sin(math.radians(deg)))
            p = at(px, py)
            if not (p[0] >= 150 and p[1] <= 120 and p[2] <= 120):
                bad.append((deg, p))
        claim(tag + "ellipse: the stroke is on the circle at 12 angles", not bad, bad)
        inner = int(cx + 20), int(cy)
        outer = int(cx + 48 * math.cos(math.pi / 4)), int(cy - 48 * math.sin(math.pi / 4))
        claim(tag + "ellipse: white in the middle and outside the ring", at(cx, cy) == (255, 255, 255) and at(*inner) == (255, 255, 255) and at(*outer) == (255, 255, 255), (at(cx, cy), at(*inner), at(*outer)))

        # a rounded rectangle: grey inside, the corner cut away
        claim(tag + "rounded rectangle: grey inside, white where the corner is cut", near(at(490, 410), (200, 200, 200), 6) and near(at(445, 395), (200, 200, 200), 6)
              and at(441, 391) == (255, 255, 255) and near(at(460, 391), (200, 200, 200), 6), (at(490, 410), at(445, 395), at(441, 391), at(460, 391)))

        # the chart line: a column through each piece's t = 1/4, 1/2, 3/4 finds the stroke where the cubic is
        off = []
        for p0, c1, c2, p3 in spline():
            for t in (0.25, 0.5, 0.75):
                bx, by = bezier(p0, c1, c2, p3, t)
                # the cubic where it crosses the middle of that pixel column (x grows with t here)
                want_x, lo, hi = int(bx) + 0.5, 0.0, 1.0
                for _ in range(40):
                    mid_t = (lo + hi) / 2
                    if bezier(p0, c1, c2, p3, mid_t)[0] < want_x:
                        lo = mid_t
                    else:
                        hi = mid_t
                bx, by = bezier(p0, c1, c2, p3, lo)
                rows = blue_rows(at, int(bx), int(by) - 8, int(by) + 8)
                mid = sum(rows) / len(rows) + 0.5 if rows else None
                if mid is None or abs(mid - by) > 1.3:
                    off.append((round(bx, 1), round(by, 1), mid))
        claim(tag + "curve: the stroke is on the cubic at 15 places", not off, off)
        claim(tag + "curve: through every data point", all(blue_rows(at, x - (1 if x == 300 else 0), y - 2, y + 3) for x, y in POINTS), [(x, y) for x, y in POINTS if not blue_rows(at, x - (1 if x == 300 else 0), y - 2, y + 3)])

        # rotated text: the ink's long axis lies at the angle, and starts at the text's origin
        up = axis_degrees(at, 20, 48, 300, 402)
        claim(tag + "text at 90 degrees stands upright above its start", up is not None and abs(up[0] - 90) < 3 and up[1][1] < 395 and 28 < up[1][0] < 42, up)
        sl = axis_degrees(at, 312, 430, 395, 480)
        claim(tag + "text at 30 degrees rises to the right of its start", sl is not None and abs(sl[0] - 30) < 4 and sl[1][0] > 330 and sl[1][1] < 465, sl)

sys.exit(1 if failed else 0)
