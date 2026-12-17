"""White raster files for the formats Pillow cannot write (OpenEXR, Photoshop PSD / PSB, Radiance HDR) and header readers for
the pixel size of those and of TGA / DDS, which Pillow writes but does not always size.

2026-12-17, c37df32d: a Unity game shipped 443 EXR lightmaps, 303 TGA textures and its PSD sources as they were — 5.3 GB of a
6.6 GB bundle, over the 5 GiB single-PUT limit of the result upload — because the blanker knew none of these formats ("pictures
do not ship at all", user 2026-09-03). The writers below never build the pixel data: it is run-length or zlib coded from the
start: a 10 000 × 10 000 placeholder is 0.6 MB as EXR and about 5-6 MB as PSD / PSB / HDR (git packs the repeated runs
to almost nothing), and no pixel buffer is ever held."""
from __future__ import annotations

import re
import struct
import zlib

EXR_MAGIC = b"\x76\x2f\x31\x01"
PSD_MAGIC = b"8BPS"
HDR_HEADS = (b"#?RADIANCE", b"#?RGBE")
HDR_MAGIC_RE = re.compile(rb"#\?(?:RADIANCE|RGBE)\r?\n")
DDS_MAGIC = b"DDS \x7c\x00\x00\x00"                    # magic + the fixed header size 124
TGA_FOOTER = b"TRUEVISION-XFILE.\x00"
TGA_EXTENSIONS = (".tga", ".vda", ".icb", ".vst")


# ── sizes ──────────────────────────────────────────────────────────────────────

def exr_size(data: bytes) -> "tuple[int, int] | None":
    """(width, height) from the `dataWindow` of the first header, or None."""
    if not data.startswith(EXR_MAGIC) or len(data) < 8:
        return None
    pos = 8
    for _ in range(512):
        end = data.find(b"\x00", pos, pos + 256)
        if end < 0 or end == pos:                         # no name or the end of the header: no data window
            return None
        tend = data.find(b"\x00", end + 1, end + 257)
        if tend < 0 or tend + 5 > len(data):
            return None
        (size,) = struct.unpack_from("<i", data, tend + 1)
        vpos = tend + 5
        if size < 0 or vpos + size > len(data):
            return None
        if data[pos:end] == b"dataWindow" and data[end + 1:tend] == b"box2i" and size == 16:
            x0, y0, x1, y1 = struct.unpack_from("<4i", data, vpos)
            w, h = x1 - x0 + 1, y1 - y0 + 1
            return (w, h) if w > 0 and h > 0 else None
        pos = vpos + size
    return None


def psd_size(data: bytes) -> "tuple[int, int] | None":
    if len(data) < 26 or not data.startswith(PSD_MAGIC):
        return None
    h, w = struct.unpack_from(">II", data, 14)
    return (w, h) if w > 0 and h > 0 else None


def psd_version(data: bytes) -> int:
    return 2 if data[4:6] == b"\x00\x02" else 1


_HDR_RES_RE = re.compile(rb"\r?\n\r?\n[ \t]*([-+])([XY])[ \t]+(\d{1,7})[ \t]+([-+])([XY])[ \t]+(\d{1,7})[ \t]*\r?\n")


def hdr_size(data: bytes) -> "tuple[int, int] | None":
    if not HDR_MAGIC_RE.match(data):
        return None
    m = _HDR_RES_RE.search(data, 0, 65536)               # the first empty line ends the header; the resolution line follows
    if m is None or m.group(2) == m.group(5):
        return None
    first, second = int(m.group(3)), int(m.group(6))
    w, h = (second, first) if m.group(2) == b"Y" else (first, second)     # `-Y rows +X columns`; X first = a turned image
    return (w, h) if w > 0 and h > 0 else None


def _tga_pixels_end(data: bytes, start: int, kind: int, pixels: int, size: int) -> int:
    """Offset where the pixel data of ``pixels`` pixels of ``size`` bytes ends, or -1 when the data runs out first."""
    if kind in (1, 2, 3):
        end = start + pixels * size
        return end if end <= len(data) else -1
    pos, left, n = start, pixels, len(data)
    while left > 0:                                   # RLE packets: a header byte, then one pixel (run) or k pixels (raw)
        if pos >= n:
            return -1
        head = data[pos]
        k = (head & 0x7F) + 1
        if k > left:
            return -1
        pos += 1 + (size if head & 0x80 else k * size)
        left -= k
    return pos if pos <= n else -1


def tga_size(data: bytes, path: str = "") -> "tuple[int, int] | None":
    """TGA has no magic. A v2 file ends with its footer; under a TGA file name (``path``) a sane 18-byte header is enough;
    without either (the history rewrite does not always know the path) the pixel data must end exactly where the file does."""
    if len(data) < 18:
        return None
    footer, named = data.endswith(TGA_FOOTER), path.lower().endswith(TGA_EXTENSIONS)
    id_len, cmap, kind = data[0], data[1], data[2]
    if cmap not in (0, 1) or kind not in (1, 2, 3, 9, 10, 11) or (kind in (1, 9) and cmap != 1):
        return None
    cmap_len, cmap_bits = struct.unpack_from("<H", data, 5)[0], data[7]
    w, h = struct.unpack_from("<HH", data, 12)
    bpp, desc = data[16], data[17]
    if not w or not h or bpp not in (8, 15, 16, 24, 32) or desc & 0xC0:
        return None
    if cmap and cmap_len and cmap_bits not in (15, 16, 24, 32):     # an empty colour map (length 0) may carry bits 0
        return None
    start = 18 + id_len + (cmap_len * ((cmap_bits + 7) // 8) if cmap else 0)
    if start > len(data):
        return None
    if footer or named:
        if kind in (1, 2, 3) and _tga_pixels_end(data, start, kind, w * h, (bpp + 7) // 8) < 0:
            return None                                  # raw pixels: the file holds them all
        return (w, h)
    if w * h > 64_000_000:
        return None
    return (w, h) if _tga_pixels_end(data, start, kind, w * h, (bpp + 7) // 8) == len(data) else None


def dds_size(data: bytes) -> "tuple[int, int] | None":
    if len(data) < 128 or not data.startswith(DDS_MAGIC):
        return None
    h, w = struct.unpack_from("<II", data, 12)
    return (w, h) if w > 0 and h > 0 else None


# ── writers ────────────────────────────────────────────────────────────────────

def _exr_attr(name: bytes, kind: bytes, value: bytes) -> bytes:
    return name + b"\x00" + kind + b"\x00" + struct.pack("<i", len(value)) + value


def white_exr(w: int, h: int) -> bytes:
    """A scan-line OpenEXR file, channels B G R as HALF 1.0, ZIP compression (16 lines a block)."""
    chans = b"".join(c + b"\x00" + struct.pack("<iB3xii", 1, 0, 1, 1) for c in (b"B", b"G", b"R")) + b"\x00"
    window = struct.pack("<4i", 0, 0, w - 1, h - 1)
    header = (EXR_MAGIC + struct.pack("<i", 2)
              + _exr_attr(b"channels", b"chlist", chans)
              + _exr_attr(b"compression", b"compression", b"\x03")
              + _exr_attr(b"dataWindow", b"box2i", window)
              + _exr_attr(b"displayWindow", b"box2i", window)
              + _exr_attr(b"lineOrder", b"lineOrder", b"\x00")
              + _exr_attr(b"pixelAspectRatio", b"float", struct.pack("<f", 1.0))
              + _exr_attr(b"screenWindowCenter", b"v2f", struct.pack("<2f", 0.0, 0.0))
              + _exr_attr(b"screenWindowWidth", b"float", struct.pack("<f", 1.0))
              + b"\x00")
    payloads: dict[int, bytes] = {}
    blocks = []
    for y in range(0, h, 16):
        lines = min(16, h - y)
        payload = payloads.get(lines)
        if payload is None:
            half = 3 * w * lines                     # HALF 1.0 = 0x3C00, little endian: the raw block is `00 3C` repeated
            # the ZIP coder splits the bytes (even ones first: all 00, then all 3C) and stores each as a difference to the
            # one before it plus 128: 00, 80…, BC, 80…
            coded = b"\x00" + b"\x80" * (half - 1) + b"\xbc" + b"\x80" * (half - 1)
            packed = zlib.compress(coded, 9)
            payload = packed if len(packed) < 2 * half else b"\x00\x3c" * half
            payloads[lines] = payload
        blocks.append(struct.pack("<ii", y, len(payload)) + payload)
    pos = len(header) + 8 * len(blocks)
    table = bytearray()
    for block in blocks:
        table += struct.pack("<Q", pos)
        pos += len(block)
    return header + bytes(table) + b"".join(blocks)


def _packbits_run(value: int, n: int) -> bytes:
    out = bytearray()
    while n > 0:
        k = min(128, n)
        out += bytes(((257 - k) & 0xFF, value))     # 257 - k: a run of k (k = 1 → 0, a literal of one byte)
        n -= k
    return bytes(out)


def white_psd(w: int, h: int, version: int = 1) -> bytes:
    """An 8-bit RGB Photoshop file (version 2 = PSB), no layers, the merged image white and RLE coded."""
    big = version == 2
    head = PSD_MAGIC + struct.pack(">H6xHIIHH", 2 if big else 1, 3, h, w, 8, 3)
    head += struct.pack(">II", 0, 0) + (struct.pack(">Q", 0) if big else struct.pack(">I", 0))
    row = _packbits_run(0xFF, w)
    counts = (struct.pack(">I", len(row)) if big else struct.pack(">H", len(row))) * (3 * h)
    return head + struct.pack(">H", 1) + counts + row * (3 * h)


def _rle_run(value: int, n: int) -> bytes:
    out = bytearray()
    while n > 0:
        k = min(127, n)
        out += bytes((128 + k, value))
        n -= k
    return bytes(out)


def white_hdr(w: int, h: int) -> bytes:
    """A Radiance RGBE file of 1.0 everywhere (128 128 128 129), new-style run-length scan lines when the width allows it."""
    head = b"#?RADIANCE\nFORMAT=32-bit_rle_rgbe\n\n-Y %d +X %d\n" % (h, w)
    if 8 <= w <= 0x7FFF:
        rgb = _rle_run(128, w)
        line = bytes((2, 2, w >> 8, w & 0xFF)) + rgb + rgb + rgb + _rle_run(129, w)
    else:
        line = b"\x80\x80\x80\x81" * w
    return head + line * h
