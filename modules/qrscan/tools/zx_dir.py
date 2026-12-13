# SPDX-License-Identifier: MIT
"""zxing-cpp over every PGM in a directory: name, number of QR codes, their texts (the oracle of `tilt.zig`)."""
import glob
import os
import sys

import zxingcpp
from PIL import Image

d, out = sys.argv[1], sys.argv[2]
with open(out, "w") as o:
    for p in sorted(glob.glob(d + "/*.pgm")):
        rs = zxingcpp.read_barcodes(Image.open(p), formats=zxingcpp.BarcodeFormat.QRCode)
        o.write(f"{os.path.basename(p)[:-4]}\t{len(rs)}\t{'|'.join(r.text for r in rs)}\n")
