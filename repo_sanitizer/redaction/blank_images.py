"""White placeholders for raster images (rulepack policy `blank_raster_images: true`, off by default) — every
png/jpeg/gif/webp/bmp/ico/tiff/heic/avif/tga/dds/exr/psd/psb/hdr blob in the WHOLE history is replaced
by a blank white image of the SAME format and pixel size under the same path (user decision 2026-09-03: the client
does not need the pictures; the build must not break; nothing of the original picture may ship — logos, photos,
map screenshots, EXIF/XMP metadata with author names and paths all go with it). SVG is text and is NOT touched
(the sweep scrubs its text). Detection is by magic bytes, not by extension, so `.JPG`, mis-named files and
data blobs without an extension are covered; anything Pillow cannot size becomes a 1×1 white image of the
detected format. Rendered bytes are cached per (format, size): a gallery of 800 same-size photos costs one encode."""
from __future__ import annotations

import io
import re
from collections import Counter

from repo_sanitizer.redaction import raster_writers as RW

MAGIC = (
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"GIF87a", "GIF"),
    (b"GIF89a", "GIF"),
    (b"BM", "BMP"),
    (b"\x00\x00\x01\x00", "ICO"),
    (b"II*\x00", "TIFF"),
    (b"MM\x00*", "TIFF"),
)
MAX_PIXELS = 100_000_000      # above this the placeholder keeps the aspect ratio at 8192 on the long side (memory)
# DDS is written as DXT1 from an RGB image (3 bytes a pixel while it is coded; a grey DDS is not read by every decoder)
_MAX_PIXELS_OF = {"DDS": 16_777_216}
# the longest side a placeholder may have (a corrupt header must not plan a 463 409 500 × 1 image): PSD v1 allows 30 000,
# a run-length HDR scan line 32 767, TGA 65 535
_MAX_SIDE = 65_535
_MAX_SIDE_OF = {"PSD": 30_000, "HDR": 32_767}
FORMATS = ("PNG", "JPEG", "GIF", "WEBP", "BMP", "ICO", "TIFF", "AVIF", "HEIF", "TGA", "DDS", "EXR", "PSD", "PSB", "HDR")
# 2026-12-17 (c37df32d): the texture formats of game repositories. Pillow writes TGA and DDS; the white EXR, PSD / PSB and
# HDR files come from ``raster_writers``, and so do their sizes (Pillow cannot open EXR or HDR at all).
_OWN_SIZE = {"EXR": RW.exr_size, "PSD": RW.psd_size, "PSB": RW.psd_size, "HDR": RW.hdr_size, "DDS": RW.dds_size}
# ISO-BMFF still images (8e432e91: an iPhone IMG_*.heic shipped a real photo — heic/avif are allowed binary extensions but
# had no magic here): `....ftyp<brand>` with an IMAGE major brand. Video brands (isom, mp41, mp42, qt, M4V …) are not here.
# Pillow writes AVIF when built with libavif; HEIF has no writer → the PNG fallback (a white PNG under the old name).
_HEIF_BRANDS = {b"heic": "HEIF", b"heix": "HEIF", b"hevc": "HEIF", b"hevx": "HEIF", b"heim": "HEIF", b"heis": "HEIF",
                b"hevm": "HEIF", b"hevs": "HEIF", b"mif1": "HEIF", b"msf1": "HEIF", b"avif": "AVIF", b"avis": "AVIF"}


def sniff(data: bytes, path: str = "") -> str | None:
    """Raster format by magic bytes, or None (text, SVG, PDF, fonts, archives, video, …). TGA has no magic: its footer or,
    under a TGA file name (``path``), a header only a TGA writer makes."""
    if len(data) < 4:
        return None
    if data.startswith(RW.EXR_MAGIC):
        return "EXR"
    if data.startswith(RW.PSD_MAGIC) and data[4:6] in (b"\x00\x01", b"\x00\x02"):
        return "PSB" if data[4:6] == b"\x00\x02" else "PSD"
    if RW.HDR_MAGIC_RE.match(data):                      # an unreadable resolution line: unsized, a 1 × 1 HDR
        return "HDR"
    if data.startswith(RW.DDS_MAGIC):
        return "DDS"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    if data[4:8] == b"ftyp" and data[8:12] in _HEIF_BRANDS:
        return _HEIF_BRANDS[data[8:12]]
    for magic, fmt in MAGIC:
        if data.startswith(magic):
            return fmt
    if RW.tga_size(data, path):
        return "TGA"
    return None


# a raster embedded in a TEXT blob as `data:image/png;base64,…` (CSS background, inline <img>, JSON fixture): the blob
# blanker never sees it because the blob is text. Every such payload becomes this 1×1 white PNG (3a8089e9: a studio
# logo rode along inside a vendored CSS blob — "pictures do not ship at all" applies to those too). SVG stays text.
# JSON-escaped text (2d67cdf4: a face photo inside a JSON fixture, ~97 % of it survived): a JSON serializer may write every
# `/` as `\/` — in the mime (`image\/png`), in the JPEG signature (`\/9j\/4`) and all through the payload — and .NET's
# encoder writes `+` / `/` / `=` as `\u002B` / `\u002F` / `\u003D`. The run used to stop at the first escape, so only the
# head of the picture was blanked. `_B64_UNIT` is one base64 character in any of these spellings; the whole run goes.
_SLASH = rb"(?:/|\\/|\\u002[fF])"                                  # `/`, JSON `\/`, `\u002F`
_B64_UNIT = rb"(?:[A-Za-z0-9+/]|\\/|\\u002[bBfF])"                  # one base64 char (padding not included)
_B64_PAD = rb"(?:=|\\u003[dD])"
_DATA_URI_IMG_RE = re.compile(
    rb"data:image(?P<sl>" + _SLASH + rb")(?:png|jpe?g|gif|webp|bmp|x-icon|vnd\.microsoft\.icon|tiff?)(?:;[a-z0-9=\-]+)*;base64,"
    rb"(?:" + _B64_UNIT + rb"|" + _B64_PAD + rb"|%2B|%2F|%3D|\s|\\[rnt]){64,}",
    re.I)
WHITE_1X1_PNG_B64 = (b"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAAAAAA6fptVAAAACklEQVR4nGP4DwABAQEAWk1v8QAAAABJRU5ErkJggg==")
# A raster stored as a BARE base64 attribute value (UiPath `ImageBase64="iVBOR…"`, e92caaeb: 10 screenshots came through
# byte-identical): the run must START with a raster signature — PNG `iVBORw0KGgo`, JPEG `/9j/4`, GIF `R0lGOD`, WebP
# `UklGRi` — and be at least 200 base64 chars; a signature inside a longer run (a base64 zip holding a JPEG) is left alone.
_JPEG_SIG = _SLASH + rb"9j" + _SLASH + rb"4"
_BARE_B64_IMG_RE = re.compile(rb"(?<![A-Za-z0-9+/])(?:iVBORw0KGgo|" + _JPEG_SIG + rb"|R0lGOD[dl]h|UklGRi)"
                              + _B64_UNIT + rb"{200,}" + _B64_PAD + rb"{0,2}")
_BARE_B64_HINTS = (b"iVBORw0KGgo", b"9j/4", b"9j\\/4", b"9j\\u002f4", b"9j\\u002F4", b"R0lGOD", b"UklGRi")


class Blanker:
    def __init__(self) -> None:
        self.cache: dict[tuple[str, tuple[int, int]], bytes] = {}
        self.stats: Counter = Counter()          # format -> blobs replaced
        self.data_uris: int = 0                  # base64 data-URI rasters inside text blobs replaced by a 1×1 white PNG
        self.unsized: int = 0                    # blobs Pillow could not size (→ 1×1)
        self.fallback_png: int = 0               # containers Pillow could not write (→ PNG bytes under the old name)
        self.bytes_in = 0
        self.bytes_out = 0

    def size_of(self, data: bytes, fmt: str = "", path: str = "") -> tuple[int, int] | None:
        if fmt == "TGA":
            return RW.tga_size(data, path)
        own = _OWN_SIZE.get(fmt)                          # DDS too: Pillow refuses some DX10 pixel formats it could size
        if own is not None:
            return own(data)
        try:
            from PIL import Image
            with Image.open(io.BytesIO(data)) as im:   # lazy: reads the header only
                w, h = im.size
            return (int(w), int(h)) if w > 0 and h > 0 else None
        except Exception:  # noqa: BLE001 — corrupt / truncated / bomb-guarded → unsized
            return None

    def blank(self, data: bytes, path: str = "") -> bytes | None:
        """Bytes of a white image like `data` (same format and size), or None when `data` is not a raster image. ``path``
        (when the caller knows it) lets a TGA without its footer be recognised by its file name."""
        fmt = sniff(data, path)
        if fmt is None:
            return None
        size = self.size_of(data, fmt, path)
        if size is None:
            self.unsized += 1
            size = (1, 1)
        if fmt == "ICO":
            size = (min(size[0], 256), min(size[1], 256))
        cap = _MAX_PIXELS_OF.get(fmt, MAX_PIXELS)
        if size[0] * size[1] > cap:
            scale = (cap / (size[0] * size[1])) ** 0.5
            size = (max(1, int(size[0] * scale)), max(1, int(size[1] * scale)))
        side = _MAX_SIDE_OF.get(fmt, _MAX_SIDE)
        size = (min(size[0], side), min(size[1], side))
        key = (fmt, size)
        out = self.cache.get(key)
        if out is None:
            try:
                out = self._render(fmt, size)
            except Exception:  # noqa: BLE001 — never fail the history rewrite on a picture: a 1 × 1 one of its format
                self.unsized += 1
                out = self._render(fmt, (1, 1))
            self.cache[key] = out
        self.stats[fmt] += 1
        self.bytes_in += len(data)
        self.bytes_out += len(out)
        return out

    def _render(self, fmt: str, size: tuple[int, int]) -> bytes:
        if fmt == "EXR":
            return RW.white_exr(*size)
        if fmt in ("PSD", "PSB"):
            return RW.white_psd(*size, version=2 if fmt == "PSB" else 1)
        if fmt == "HDR":
            return RW.white_hdr(*size)
        from PIL import Image
        if fmt == "DDS":
            buf = io.BytesIO()
            try:                                          # DXT1 writing needs Pillow 11+ (the server runs 12.3)
                Image.new("RGB", size, (255, 255, 255)).save(buf, format="DDS", pixel_format="DXT1")
                return buf.getvalue()
            except Exception:  # noqa: BLE001 — an older Pillow: the generic path below (L, then the PNG fallback)
                pass
        im = Image.new("L", size, 255)           # 1 byte per pixel: a 24 MP photo costs 24 MB transiently
        buf = io.BytesIO()
        kwargs = ({"quality": 40} if fmt == "JPEG" else {"sizes": [size]} if fmt == "ICO"
                  else {"compression": "tga_rle"} if fmt == "TGA" else {})
        try:
            im.save(buf, format=fmt, **kwargs)
        except Exception:  # noqa: BLE001 — a container Pillow cannot write here: still a valid picture, as PNG
            buf = io.BytesIO()
            im.save(buf, format="PNG")
            self.fallback_png += 1
        return buf.getvalue()

    def blank_data_uris(self, data: bytes) -> bytes:
        r"""Replace every base64 raster data URI inside a TEXT blob by a 1×1 white PNG data URI (mime kept as PNG), and
        every BARE base64 raster payload (an attribute value with no data: prefix) by the bare 1×1 white PNG. A JSON
        `\/` / `\u002F` escape anywhere in the URI or the run is part of it; the replacement has no `/`, `+` or `\`,
        so it is valid inside a JSON string as it stands."""
        if b"base64," in data:
            def repl(m):
                self.data_uris += 1
                self.bytes_in += len(m.group(0))
                out = b"data:image" + m.group("sl") + b"png;base64," + WHITE_1X1_PNG_B64   # keep the `\/` escape style
                self.bytes_out += len(out)
                return out
            data = _DATA_URI_IMG_RE.sub(repl, data)
        if any(h in data for h in _BARE_B64_HINTS):
            def repl_bare(m):
                self.data_uris += 1
                self.bytes_in += len(m.group(0))
                self.bytes_out += len(WHITE_1X1_PNG_B64)
                return WHITE_1X1_PNG_B64
            data = _BARE_B64_IMG_RE.sub(repl_bare, data)
        return data

    def report(self) -> dict:
        return {"blobs": sum(self.stats.values()), "by_format": dict(sorted(self.stats.items())),
                "unsized": self.unsized, "fallback_png": self.fallback_png, "data_uris": self.data_uris,
                "bytes_in": self.bytes_in, "bytes_out": self.bytes_out, "svg": "untouched (text)"}
