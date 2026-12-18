"""Build the placeholder fonts of ``repo_sanitizer/redaction/blank_fonts.py`` (run once; the bytes are embedded there).

    uv run --no-project --with fonttools --with brotli python scripts/make_stub_fonts.py

One empty font: only `.notdef` (no outline) and `space`, family "Placeholder". A browser that loads it finds no glyph for
the banner text and falls back, character by character, to the next font of the CSS stack, so text stays readable and
nothing of the original typeface — outlines, name table, licence, vendor — ships. The blanker writes the base64 in the
escaping style of the run it replaces (JSON `\\/`, `\\u002F`, URL `%2B`). Prints the Python constants."""
from __future__ import annotations

import base64
import io
import struct

from fontTools.fontBuilder import FontBuilder
from fontTools.pens.t2CharStringPen import T2CharStringPen
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTCollection, TTFont

FAMILY = "Placeholder"


def _names(n: int) -> dict:
    return {"familyName": FAMILY, "styleName": "Regular", "uniqueFontIdentifier": f"{FAMILY}-{n}",
            "fullName": f"{FAMILY} Regular", "psName": f"{FAMILY}-Regular", "version": f"Version 1.{n:03d}",
            "copyright": "", "trademark": "", "manufacturer": "", "designer": "", "description": "",
            "vendorURL": "", "designerURL": "", "licenseDescription": "", "licenseInfoURL": ""}


def build(cff: bool, n: int) -> TTFont:
    fb = FontBuilder(1000, isTTF=not cff)
    order = [".notdef", "space"]
    fb.setupGlyphOrder(order)
    fb.setupCharacterMap({0x20: "space"})
    if cff:
        cs = {}
        for g in order:
            pen = T2CharStringPen(500, None)
            cs[g] = pen.getCharString()
        fb.setupCFF(f"{FAMILY}-Regular", {"FullName": f"{FAMILY} Regular"}, cs, {})
    else:
        glyphs = {}
        for g in order:
            glyphs[g] = TTGlyphPen(None).glyph()
        fb.setupGlyf(glyphs)
    fb.setupHorizontalMetrics({g: (500, 0) for g in order})
    fb.setupHorizontalHeader(ascent=800, descent=-200)
    fb.setupNameTable({k: v for k, v in _names(n).items() if v})
    fb.setupOS2(sTypoAscender=800, sTypoDescender=-200, usWinAscent=800, usWinDescent=200, achVendID="NONE", fsType=0)
    fb.setupPost()
    return fb.font


def to_bytes(font: TTFont, flavor: str | None) -> bytes:
    font.flavor = flavor
    buf = io.BytesIO()
    font.save(buf)
    return buf.getvalue()


def eot(ttf: bytes) -> bytes:
    """EOT version 0x00010000, no compression / XOR: the header (MS spec) followed by the TrueType data."""
    def utf16(s: str) -> bytes:
        return s.encode("utf-16-le")
    fam, sty, ver, full = utf16(FAMILY), utf16("Regular"), utf16("Version 1.000"), utf16(f"{FAMILY} Regular")
    font = TTFont(io.BytesIO(ttf))
    os2, head = font["OS/2"], font["head"]
    panose = bytes([os2.panose.bFamilyType, os2.panose.bSerifStyle, os2.panose.bWeight, os2.panose.bProportion,
                    os2.panose.bContrast, os2.panose.bStrokeVariation, os2.panose.bArmStyle, os2.panose.bLetterForm,
                    os2.panose.bMidline, os2.panose.bXHeight])
    body = b"".join([
        struct.pack("<H", 0), struct.pack("<H", len(fam)), fam,
        struct.pack("<H", 0), struct.pack("<H", len(sty)), sty,
        struct.pack("<H", 0), struct.pack("<H", len(ver)), ver,
        struct.pack("<H", 0), struct.pack("<H", len(full)), full,
    ])
    fixed = struct.pack("<IIII", 0, len(ttf), 0x00010000, 0) + panose + struct.pack(
        "<BBIHH", 1, 0, os2.usWeightClass, os2.fsType, 0x504C) + struct.pack(
        "<IIIIII", os2.ulUnicodeRange1, os2.ulUnicodeRange2, os2.ulUnicodeRange3, os2.ulUnicodeRange4,
        os2.ulCodePageRange1, os2.ulCodePageRange2) + struct.pack("<I", head.checkSumAdjustment) + b"\x00" * 16
    total = len(fixed) + len(body) + len(ttf)
    return struct.pack("<I", total) + fixed[4:] + body + ttf


def ttc(ttf: bytes) -> bytes:
    coll = TTCollection()
    coll.fonts = [TTFont(io.BytesIO(ttf))]
    buf = io.BytesIO()
    coll.save(buf)
    return buf.getvalue()


def main() -> None:
    makers = {
        "TTF": lambda n: to_bytes(build(False, n), None),
        "OTF": lambda n: to_bytes(build(True, n), None),
        "WOFF": lambda n: to_bytes(build(False, n), "woff"),
        "WOFF2": lambda n: to_bytes(build(False, n), "woff2"),
        "EOT": lambda n: eot(to_bytes(build(False, n), None)),
        "TTC": lambda n: ttc(to_bytes(build(False, n), None)),
    }
    for fmt, make in makers.items():
        data = make(0)
        if fmt == "TTC":
            TTCollection(io.BytesIO(data))
        elif fmt != "EOT":
            TTFont(io.BytesIO(data))                              # it must load back
        print(f'    "{fmt}": b"{base64.b64encode(data).decode()}",  # {len(data)} bytes')


if __name__ == "__main__":
    main()
