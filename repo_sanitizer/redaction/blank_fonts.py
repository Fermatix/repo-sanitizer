"""Placeholder fonts (rulepack policy `blank_fonts: true`, off by default) — every TrueType / OpenType / WOFF / WOFF2 /
EOT / TTC blob in the WHOLE history is replaced by an EMPTY font of the same format under the same path, and every font
embedded as base64 in a text blob (`@font-face { src: url(data:font/woff2;base64,…) }`, a bare `"d09GMgAB…"` run) by the
same empty font in base64 (user decision 2026-12-18). A client's corporate typeface ships its family name, copyright,
vendor and licence inside the binary name table — text rules cannot reach it and the client must not get the licensed
file. The placeholder holds only `.notdef` and `space` (family "Placeholder"): a browser finds no glyph for the text and
falls back, character by character, to the next font of the CSS stack, so the build keeps working and the text stays
readable. Detection is by magic bytes plus a sanity check of the table directory, never by extension. The bytes come
from ``scripts/make_stub_fonts.py`` (fontTools; not needed at run time)."""
from __future__ import annotations

import base64
import re
import struct
from collections import Counter

_STUB_B64 = {
    "TTF": b"AAEAAAAKAIAAAwAgT1MvMlQCUsAAAAEoAAAAYGNtYXAADABzAAABkAAAADRnbHlmAAAAAAAAAcwAAAABaGVhZC2s+WoAAACsAAAANmhoZWEDIgEuAAAA5AAAACRobXR4AfQAAAAAAYgAAAAGbG9jYQAAAAAAAAHEAAAABm1heHAAAwACAAABCAAAACBuYW1lEFtf1AAAAdAAAAGMcG9zdAAHAAAAAANcAAAAJgABAAAAAQAAdys/iF8PPPUAAwPoAAAAAOdLXEUAAAAA50tcRQAAAAAAAAAAAAAAAwACAAAAAAAAAAEAAAMg/zgAAAH0AAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAEAAAACAAAAAAAAAAAAAgAAAAAAAAAAAAAAAAAAAAAAAwH0AZAABQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAATk9ORQAAACAAIAMg/zgAAAMgAMgAAAAAAAAAAAAAAAAAAAAgAAAB9AAAAAAAAAAAAAIAAAADAAAAFAADAAEAAAAUAAQAIAAAAAQABAABAAAAIP//AAAAIP///+EAAQAAAAAAAAAAAAAAAAAAAAAAAAAMAJYAAQAAAAAAAQALAAAAAQAAAAAAAgAHAAsAAQAAAAAAAwANABIAAQAAAAAABAATAB8AAQAAAAAABQANADIAAQAAAAAABgATAD8AAwABBAkAAQAWAFIAAwABBAkAAgAOAGgAAwABBAkAAwAaAHYAAwABBAkABAAmAJAAAwABBAkABQAaALYAAwABBAkABgAmANBQbGFjZWhvbGRlclJlZ3VsYXJQbGFjZWhvbGRlci0wUGxhY2Vob2xkZXIgUmVndWxhclZlcnNpb24gMS4wMDBQbGFjZWhvbGRlci1SZWd1bGFyAFAAbABhAGMAZQBoAG8AbABkAGUAcgBSAGUAZwB1AGwAYQByAFAAbABhAGMAZQBoAG8AbABkAGUAcgAtADAAUABsAGEAYwBlAGgAbwBsAGQAZQByACAAUgBlAGcAdQBsAGEAcgBWAGUAcgBzAGkAbwBuACAAMQAuADAAMAAwAFAAbABhAGMAZQBoAG8AbABkAGUAcgAtAFIAZQBnAHUAbABhAHIAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAwAA",  # 900 bytes
    "OTF": b"T1RUTwAJAIAAAwAQQ0ZGIKLH3vUAAANAAAAAUU9TLzJUAlLAAAABAAAAAGBjbWFwAAwAcwAAAuwAAAA0aGVhZC2s+WoAAACcAAAANmhoZWEDIgEuAAAA1AAAACRobXR4AfQAAAAAA5QAAAAGbWF4cAACUAAAAAD4AAAABm5hbWUQW1/UAAABYAAAAYxwb3N0AAMAAAAAAyAAAAAgAAEAAAABAABy6CHMXw889QADA+gAAAAA50tcRQAAAADnS1xFAAAAAAAAAAAAAAADAAIAAAAAAAAAAQAAAyD/OAAAAfQAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAFAAAAIAAAADAfQBkAAFAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAAAAAABOT05FAAAAIAAgAyD/OAAAAyAAyAAAAAAAAAAAAAAAAAAAACAAAAAAAAwAlgABAAAAAAABAAsAAAABAAAAAAACAAcACwABAAAAAAADAA0AEgABAAAAAAAEABMAHwABAAAAAAAFAA0AMgABAAAAAAAGABMAPwADAAEECQABABYAUgADAAEECQACAA4AaAADAAEECQADABoAdgADAAEECQAEACYAkAADAAEECQAFABoAtgADAAEECQAGACYA0FBsYWNlaG9sZGVyUmVndWxhclBsYWNlaG9sZGVyLTBQbGFjZWhvbGRlciBSZWd1bGFyVmVyc2lvbiAxLjAwMFBsYWNlaG9sZGVyLVJlZ3VsYXIAUABsAGEAYwBlAGgAbwBsAGQAZQByAFIAZQBnAHUAbABhAHIAUABsAGEAYwBlAGgAbwBsAGQAZQByAC0AMABQAGwAYQBjAGUAaABvAGwAZABlAHIAIABSAGUAZwB1AGwAYQByAFYAZQByAHMAaQBvAG4AIAAxAC4AMAAwADAAUABsAGEAYwBlAGgAbwBsAGQAZQByAC0AUgBlAGcAdQBsAGEAcgAAAAIAAAADAAAAFAADAAEAAAAUAAQAIAAAAAQABAABAAAAIP//AAAAIP///+EAAQAAAAAAAwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEABAEAAQEBFFBsYWNlaG9sZGVyLVJlZ3VsYXIAAQEBC/gbAosPi9wS0BEAAQEBFFBsYWNlaG9sZGVyIFJlZ3VsYXIAAAACAQEEB/iIDviIDgAAAAH0AAAAAAAA",  # 924 bytes
    "WOFF": b"d09GRgABAAAAAAKcAAoAAAAAA4QAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAABPUy8yAAABXAAAAC4AAABgVAJSwGNtYXAAAAGUAAAAKQAAADQADABzZ2x5ZgAAAcgAAAABAAAAAQAAAABoZWFkAAAA9AAAADYAAAA2Laz5amhoZWEAAAEsAAAAGwAAACQDIgEuaG10eAAAAYwAAAAGAAAABgH0AABsb2NhAAABwAAAAAYAAAAGAAAAAG1heHAAAAFIAAAAEwAAACAAAwACbmFtZQAAAcwAAAC+AAABjBBbX9Rwb3N0AAACjAAAAA8AAAAmAAcAAAABAAAAAQAAdys/iF8PPPUAAwPoAAAAAOdLXEUAAAAA50tcRQAAAAAAAAAAAAAAAwACAAAAAAAAeJxjYGRgYFb4b8HAwPiFAQIYGVABIwBAwQJTAHicY2BkYGBgYoABBAsKAACXAAYAeJxjYGb8wjiBgZWBGMCIzPHz93MFUgoMCswK/y0YGJgVGE6gqVdgYAAA+A0FZQAAAfQAAAAAAAB4nGNgYGBiYGBgBmIRIMkIplkYFIA0CxCC+Ar//0PI/w/BfAYAT+IGfAAAAAAAAAAAAAAAAAAAAHicdY49CoNAEIWfvyHkp0jAIk2s0q2suUCuIBb2oosKi8KKOUeqHCXnyJEymilMwCmWb743DxbAFk9YGMfCZnrHsbGi7csOdjgwuzjizOyRvzL75G90ablrMgFSZht71MwOTrgzu7jgweyRfzH75N+JzgtVd7pUJlXVoHMzM0LOlpDzTJm+6dowjqSc54JzJNDIUUDRbzriksjQLxUqDFO2dCMgF5Lwr59NtkdDNy2lMSLqysW++O1/AMYGQ2QAAHicY2BiwA9A8swAAH0ACAA=",  # 668 bytes
    "WOFF2": b"d09GMgABAAAAAAFwAAoAAAAAA4QAAAEoAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAABmAANAoBLAE2AiQDBgsGAAQgBYMMByYb8QIAHgfOmS8gHAavcwgR2vlVPE+u3PtJep9qVQ9wKKQDqRDCwvii9+fP9ZMHuAfyC2hNVZqXLTyjAz685OEKn7p5/qOxzuOJUZ51AUW2aSzSQJ6jzv88kSUQaWTb022iHgoiCDaJjo6OiOZW88qCMyU6fmG8iZAOVOg/oXD4IQA6e0HFPo9amQ7S+kHX9xSKtsAXPo2n+SIIX++O21v+x7T+wW9cxDsAVQFh5WpeMAHKoFpQyErhqHM/MIgZAoqRmYBqYQuDZseGwcDCBwyGdhxU2kQcVaoVS99adfXRmptFG7j6Todu/ve9sseoyNGx0F5CT3YuDRipNRJ/CBVORrO1nauTlbWHytrW28moj0bQ6BDM0XWQE3rau7oAhqRp5CKoESnbjQA=",  # 368 bytes
    "EOT": b"SAQAAIQDAAAAAAEAAAAAAAAAAAAAAAAAAAABAJABAAAAAExQAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAiD8rdwAAAAAAAAAAAAAAAAAAAAAAABYAUABsAGEAYwBlAGgAbwBsAGQAZQByAAAADgBSAGUAZwB1AGwAYQByAAAAGgBWAGUAcgBzAGkAbwBuACAAMQAuADAAMAAwAAAAJgBQAGwAYQBjAGUAaABvAGwAZABlAHIAIABSAGUAZwB1AGwAYQByAAABAAAACgCAAAMAIE9TLzJUAlLAAAABKAAAAGBjbWFwAAwAcwAAAZAAAAA0Z2x5ZgAAAAAAAAHMAAAAAWhlYWQtrPlqAAAArAAAADZoaGVhAyIBLgAAAOQAAAAkaG10eAH0AAAAAAGIAAAABmxvY2EAAAAAAAABxAAAAAZtYXhwAAMAAgAAAQgAAAAgbmFtZRBbX9QAAAHQAAABjHBvc3QABwAAAAADXAAAACYAAQAAAAEAAHcrP4hfDzz1AAMD6AAAAADnS1xFAAAAAOdLXEUAAAAAAAAAAAAAAAMAAgAAAAAAAAABAAADIP84AAAB9AAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAQABAAAAAgAAAAAAAAAAAAIAAAAAAAAAAAAAAAAAAAAAAAMB9AGQAAUAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAE5PTkUAAAAgACADIP84AAADIADIAAAAAAAAAAAAAAAAAAAAIAAAAfQAAAAAAAAAAAACAAAAAwAAABQAAwABAAAAFAAEACAAAAAEAAQAAQAAACD//wAAACD////hAAEAAAAAAAAAAAAAAAAAAAAAAAAADACWAAEAAAAAAAEACwAAAAEAAAAAAAIABwALAAEAAAAAAAMADQASAAEAAAAAAAQAEwAfAAEAAAAAAAUADQAyAAEAAAAAAAYAEwA/AAMAAQQJAAEAFgBSAAMAAQQJAAIADgBoAAMAAQQJAAMAGgB2AAMAAQQJAAQAJgCQAAMAAQQJAAUAGgC2AAMAAQQJAAYAJgDQUGxhY2Vob2xkZXJSZWd1bGFyUGxhY2Vob2xkZXItMFBsYWNlaG9sZGVyIFJlZ3VsYXJWZXJzaW9uIDEuMDAwUGxhY2Vob2xkZXItUmVndWxhcgBQAGwAYQBjAGUAaABvAGwAZABlAHIAUgBlAGcAdQBsAGEAcgBQAGwAYQBjAGUAaABvAGwAZABlAHIALQAwAFAAbABhAGMAZQBoAG8AbABkAGUAcgAgAFIAZQBnAHUAbABhAHIAVgBlAHIAcwBpAG8AbgAgADEALgAwADAAMABQAGwAYQBjAGUAaABvAGwAZABlAHIALQBSAGUAZwB1AGwAYQByAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAAMAAA==",  # 1096 bytes
    "TTC": b"dHRjZgABAAAAAAABAAAAEAABAAAACgCAAAMAIE9TLzJUAlLAAAABTAAAAGBjbWFwAAwAcwAAAawAAAA0Z2x5ZgAAAAAAAAC8AAAAAWhlYWQtrPlqAAAA6AAAADZoaGVhAyIBLgAAASgAAAAkaG10eAH0AAAAAAEgAAAABmxvY2EAAAAAAAAA4AAAAAZtYXhwAAMAAgAAAMAAAAAgbmFtZRBbX9QAAAHgAAABjHBvc3QABwAAAAADbAAAACYAAAAAAAEAAAACAAAAAAAAAAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAQAAdytBTF8PPPUAAwPoAAAAAOdLXEUAAAAA50tcRQAAAAAAAAAAAAAAAwACAAAAAAAAAfQAAAAAAAAAAQAAAyD/OAAAAfQAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAEAAwH0AZAABQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAATk9ORQAAACAAIAMg/zgAAAMgAMgAAAAAAAAAAAAAAAAAAAAgAAAAAAACAAAAAwAAABQAAwABAAAAFAAEACAAAAAEAAQAAQAAACD//wAAACD////hAAEAAAAAAAAADACWAAEAAAAAAAEACwAAAAEAAAAAAAIABwALAAEAAAAAAAMADQASAAEAAAAAAAQAEwAfAAEAAAAAAAUADQAyAAEAAAAAAAYAEwA/AAMAAQQJAAEAFgBSAAMAAQQJAAIADgBoAAMAAQQJAAMAGgB2AAMAAQQJAAQAJgCQAAMAAQQJAAUAGgC2AAMAAQQJAAYAJgDQUGxhY2Vob2xkZXJSZWd1bGFyUGxhY2Vob2xkZXItMFBsYWNlaG9sZGVyIFJlZ3VsYXJWZXJzaW9uIDEuMDAwUGxhY2Vob2xkZXItUmVndWxhcgBQAGwAYQBjAGUAaABvAGwAZABlAHIAUgBlAGcAdQBsAGEAcgBQAGwAYQBjAGUAaABvAGwAZABlAHIALQAwAFAAbABhAGMAZQBoAG8AbABkAGUAcgAgAFIAZQBnAHUAbABhAHIAVgBlAHIAcwBpAG8AbgAgADEALgAwADAAMABQAGwAYQBjAGUAaABvAGwAZABlAHIALQBSAGUAZwB1AGwAYQByAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAAMAAA==",  # 916 bytes
}
STUBS = {k: base64.b64decode(v) for k, v in _STUB_B64.items()}

_SFNT_TAG_RE = re.compile(rb"[\x20-\x7e]{4}")


def _sfnt_ok(data: bytes, off: int = 0) -> bool:
    """A plausible sfnt table directory at ``off``: 1–64 tables, printable tags, every table inside the data (FreeType
    loads unsorted directories too, so the order is not checked)."""
    if len(data) < off + 12:
        return False
    num = struct.unpack_from(">H", data, off + 4)[0]
    if not 1 <= num <= 64 or len(data) < off + 12 + 16 * num:
        return False
    for i in range(num):
        tag, _cs, toff, tlen = struct.unpack_from(">4sIII", data, off + 12 + 16 * i)
        if not _SFNT_TAG_RE.fullmatch(tag) or toff + tlen > len(data) + 3:
            return False
    return True


_WOFF_FLAVORS = (b"\x00\x01\x00\x00", b"OTTO", b"true", b"typ1", b"ttcf")


def _woff_ok(data: bytes) -> bool:
    """WOFF / WOFF2 header: a known flavor, 1–64 tables, reserved 0, a total length within 4 bytes of the blob (a trailing
    newline or padding byte must not let a real font through)."""
    if len(data) < 16 or data[4:8] not in _WOFF_FLAVORS:
        return False
    length, num, reserved = struct.unpack_from(">IHH", data, 8)
    return 1 <= num <= 64 and reserved == 0 and abs(len(data) - length) <= 4


def sniff(data: bytes) -> str | None:
    """Font format by magic bytes (and a structural check), or None."""
    if len(data) < 12:
        return None
    head = data[:4]
    if head == b"wOF2":
        return "WOFF2" if _woff_ok(data) else None
    if head == b"wOFF":
        return "WOFF" if _woff_ok(data) else None
    if head == b"OTTO":
        return "OTF" if _sfnt_ok(data) else None
    if head in (b"\x00\x01\x00\x00", b"true", b"typ1"):
        return "TTF" if _sfnt_ok(data) else None
    if head == b"ttcf":
        n = struct.unpack_from(">I", data, 8)[0]
        if 1 <= n <= 256 and len(data) >= 12 + 4 * n:
            first = struct.unpack_from(">I", data, 12)[0]
            return "TTC" if _sfnt_ok(data, first) else None
        return None
    if len(data) >= 36 and data[34:36] == b"LP" and struct.unpack_from("<I", data, 0)[0] == len(data) \
            and struct.unpack_from("<I", data, 8)[0] in (0x00010000, 0x00020001, 0x00020002):
        return "EOT"
    return None


# base64 of the first bytes of each format: what a bare run (no data: prefix) has to start with. The 6th character of a
# WOFF / WOFF2 run already depends on the flavor (`d09GMk9U` = WOFF2 of a CFF font), so those heads have 5 characters.
_B64_HEADS = {b"d09GM": "WOFF2", b"d09GR": "WOFF", b"T1RUTw": "OTF", b"AAEAAA": "TTF", b"dHRjZg": "TTC", b"dHJ1ZQ": "TTF"}
_MIME_FMT = ((b"woff2", "WOFF2"), (b"woff", "WOFF"), (b"opentype", "OTF"), (b"otf", "OTF"), (b"ttf", "TTF"),
             (b"truetype", "TTF"), (b"sfnt", "TTF"), (b"collection", "TTC"), (b"fontobject", "EOT"), (b"eot", "EOT"))
_SLASH = rb"(?:/|\\/|\\u002[fF]|%2[fF])"
_UNIT = rb"(?:[A-Za-z0-9+/]|\\/|\\u002[bBfF]|%2[bBfF])"
_PAD = rb"(?:=|\\u003[dD]|%3[dD])"
# one UNBROKEN stretch of base64 (possessive: an 8 MB inline font must not keep a backtrack frame per character); a run
# wrapped over lines is continued in code (`_extend`), never by letting whitespace into the class (it ate `\nNEXT=1`)
_DATA_URI_FONT_RE = re.compile(
    rb"data:(?P<mime>(?:font|application)" + _SLASH + rb"(?:x-)?(?:font-)?[a-z0-9.+\-]{2,40})"
    rb"(?P<params>(?:;(?!base64,)[a-z0-9=\-]+)*+);base64,(?P<run>" + _UNIT + rb"{16,}+" + _PAD + rb"{0,2}+)", re.I)
_BARE_RE = re.compile(rb"(?<![A-Za-z0-9+/])(?:" + b"|".join(re.escape(h) for h in _B64_HEADS) + rb")"
                      + _UNIT + rb"{40,}+" + _PAD + rb"{0,2}+")
_SEG_RE = re.compile(_UNIT + rb"++" + _PAD + rb"{0,2}+")
_BREAK_RE = re.compile(rb"(?:\r?\n|\\r\\n|\\n)[ \t]*")
_BARE_MIN = 300                    # base64 characters of a bare run before it counts (a short `AAEAAA…` is anything)


def _extend(data: bytes, start: int, end: int, uri: bool = False) -> int:
    """End of a base64 run that is WRAPPED at a fixed width (MIME 64 / 76, or up to 2000 columns): continue over a line
    break while every line has exactly the first line's width, counted in base64 characters (a JSON `\\/` escape is one
    character, review N2); a data URI whose prefix took columns of the first line takes the width from the second (N3).
    A shorter line ends the run only when it closes it (padding, or 16+ characters: a lone short word after a full line
    is text, N1), the total is whole base64 quads and the line ends there. A single-line run (over 2000 characters, or
    ending in padding) is never continued, so `\\ntitle: x` after an unquoted run stays text (review F3)."""
    width = len(_plain(data[start:end]))
    if width > 2000 or data[end - 1:end] == b"=":
        return end
    lines = 1
    while True:
        br = _BREAK_RE.match(data, end)
        if not br:
            return end
        seg = _SEG_RE.match(data, br.end())
        if not seg:
            return end
        n = len(_plain(seg.group()))
        if uri and lines == 1 and width < n <= 2000:
            width = n
        if width < 40 or width % 4 or n > width:
            return end
        if n == width:
            end, lines = seg.end(), lines + 1
            if data[end - 1:end] == b"=":
                return end
            continue
        closes = data[seg.end() - 1:seg.end()] == b"=" or n >= 16
        tail_ok = data[seg.end():seg.end() + 1] in _RUN_END
        whole = len(_plain(data[start:seg.end()])) % 4 == 0
        return seg.end() if closes and tail_ok and whole else end


_RUN_END = (b"", b"\n", b"\r", b'"', b"'", b"`", b")", b"\\", b" ", b"\t", b",", b";", b"<")


def _plain(run: bytes) -> bytes:
    r"""The base64 alphabet of a run as written in JSON (`\/`, `/`), URL-encoded (`%2F`) or wrapped text."""
    run = re.sub(rb"\\u002[bB]|%2[bB]", b"+", run)
    run = re.sub(rb"\\/|\\u002[fF]|%2[fF]", b"/", run)
    run = re.sub(rb"\\u003[dD]|%3[dD]", b"=", run)
    return re.sub(rb"\s|\\[rnt]", b"", run)


def _styled(b64: bytes, like: bytes) -> bytes:
    """``b64`` in the escaping style of the run it replaces, so the text around it stays valid."""
    if re.search(rb"%2[bBfF]|%3[dD]", like):
        return b64.replace(b"+", b"%2B").replace(b"/", b"%2F").replace(b"=", b"%3D")
    if re.search(rb"\\u002[bBfF]|\\u003[dD]", like):
        return b64.replace(b"/", b"\\u002F").replace(b"+", b"\\u002B").replace(b"=", b"\\u003D")
    if b"\\/" in like:
        return b64.replace(b"/", b"\\/")
    return b64


def _sniff_b64(run: bytes) -> str | None:
    plain = _plain(run[:240])[:96]
    plain = plain[: len(plain) - len(plain) % 4]
    try:
        head = base64.b64decode(plain, validate=False)
    except Exception:  # noqa: BLE001
        return None
    if head[:4] in (b"wOF2", b"wOFF") and len(head) >= 8 and head[4:8] in _WOFF_FLAVORS:
        return "WOFF2" if head[:4] == b"wOF2" else "WOFF"
    if head[:4] == b"OTTO":
        return "OTF"
    if head[:4] == b"ttcf":
        return "TTC"
    if len(head) >= 36 and head[34:36] == b"LP" and struct.unpack_from("<I", head, 8)[0] in (0x00010000, 0x00020001, 0x00020002):
        return "EOT"
    if head[:4] in (b"\x00\x01\x00\x00", b"true") and len(head) >= 12:
        num = struct.unpack_from(">H", head, 4)[0]
        tags = [head[12 + 16 * i: 16 + 16 * i] for i in range((len(head) - 12) // 16)]
        if 1 <= num <= 64 and tags and all(_SFNT_TAG_RE.fullmatch(t) for t in tags):
            return "TTF"
    return None


class FontBlanker:
    def __init__(self) -> None:
        self.stats: Counter = Counter()          # format -> font blobs replaced
        self.embedded: Counter = Counter()       # format -> base64 fonts inside text blobs replaced
        self.bytes_in = 0
        self.bytes_out = 0
        self.failed = 0                          # blobs a blanker exception left unblanked (Scrubber._font_step)

    def blank(self, data: bytes) -> bytes | None:
        """The placeholder font of the same format, or None when ``data`` is not a font."""
        fmt = sniff(data)
        if fmt is None:
            return None
        out = STUBS[fmt]
        if out == data:
            return None                           # already the placeholder (a re-run)
        self.stats[fmt] += 1
        self.bytes_in += len(data)
        self.bytes_out += len(out)
        return out

    def blank_text(self, data: bytes) -> bytes:
        """Every base64 font inside a TEXT blob → the placeholder of the same format, in the same escaping style."""
        if b"base64," in data:
            data = self._scan(data, _DATA_URI_FONT_RE, uri=True)
        if any(h in data for h in _B64_HEADS):
            data = self._scan(data, _BARE_RE, uri=False)
        return data

    def _scan(self, data: bytes, rx: "re.Pattern", uri: bool) -> bytes:
        out, pos = [], 0
        for m in rx.finditer(data):
            if m.start() < pos:
                continue                                  # inside a run a previous match already extended over
            rs = m.start("run") if uri else m.start()
            re_ = _extend(data, rs, m.end(), uri)
            run = data[rs:re_]
            fmt = _sniff_b64(run)
            if fmt is None and uri:
                mime = m.group("mime").lower()
                if b"font" in mime:
                    fmt = next((f for k, f in _MIME_FMT if k in mime), None)
            if fmt is None or (not uri and len(_plain(run)) < _BARE_MIN):
                continue                                  # not a font (octet-stream zip, an AAEAAA run of anything)
            b64 = base64.b64encode(STUBS[fmt])
            if _plain(run) == b64:
                continue                                  # already the placeholder (a re-run)
            stub = _styled(b64, run)
            out += [data[pos:rs], stub]
            pos = re_
            self.embedded[fmt] += 1
            self.bytes_in += len(run)
            self.bytes_out += len(stub)
        if not out:
            return data
        out.append(data[pos:])
        return b"".join(out)

    def report(self) -> dict:
        return {"blobs": sum(self.stats.values()), "by_format": dict(sorted(self.stats.items())),
                "embedded": sum(self.embedded.values()), "embedded_by_format": dict(sorted(self.embedded.items())),
                "bytes_in": self.bytes_in, "bytes_out": self.bytes_out, "failed": self.failed}
