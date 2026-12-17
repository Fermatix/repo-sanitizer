"""2026-12-17 (c37df32d): game textures the blanker did not know (EXR, TGA, PSD / PSB, HDR, DDS) and animation key times of
ASCII FBX models masked as phone numbers."""
from __future__ import annotations

import io
import os
import re
import struct
import zlib
from pathlib import Path

import pytest

from repo_sanitizer.buildsafe import in_unity_id_context, is_fbx_text
from repo_sanitizer.redaction import raster_writers as RW
from repo_sanitizer.redaction.blank_images import Blanker, sniff
from repo_sanitizer.redaction.history_ops import Scrubber

SALT = b"salt-20261217"
PACK = Path(__file__).resolve().parents[3] / "rulepack/regex/pii_patterns.yaml"


def _defs():
    yaml = pytest.importorskip("yaml")
    if not PACK.is_file():
        pytest.skip("the rulepack lives in the parent repository")
    return [(d["name"], d["pattern"], d.get("exclude_globs") or []) for d in yaml.safe_load(PACK.read_text(encoding="utf-8"))["patterns"]]


# ── a reader of the files the writers make, from the format specifications ────────────────────────────────────────

def read_exr(data: bytes):
    """(width, height, every pixel value of every channel) of a scan-line EXR with HALF channels, NO or ZIP compression."""
    assert data[:4] == RW.EXR_MAGIC and struct.unpack_from("<i", data, 4)[0] == 2
    pos, attrs = 8, {}
    while data[pos] != 0:
        end = data.index(b"\x00", pos); tend = data.index(b"\x00", end + 1)
        (size,) = struct.unpack_from("<i", data, tend + 1)
        attrs[data[pos:end]] = (data[end + 1:tend], data[tend + 5:tend + 5 + size])
        pos = tend + 5 + size
    pos += 1
    x0, y0, x1, y1 = struct.unpack("<4i", attrs[b"dataWindow"][1])
    w, h = x1 - x0 + 1, y1 - y0 + 1
    chans, cpos, cl = [], 0, attrs[b"channels"][1]
    while cl[cpos] != 0:
        e = cl.index(b"\x00", cpos); chans.append(cl[cpos:e]); assert struct.unpack_from("<i", cl, e + 1)[0] == 1; cpos = e + 17
    assert chans == sorted(chans)
    comp = attrs[b"compression"][1][0]
    per = {0: 1, 3: 16}[comp]
    blocks = -(-h // per)
    offsets = struct.unpack_from("<%dQ" % blocks, data, pos)
    values = set()
    for i, off in enumerate(offsets):
        y, n = struct.unpack_from("<ii", data, off)
        assert y == i * per
        lines = min(per, h - y)
        raw_len = lines * len(chans) * w * 2
        payload = data[off + 8:off + 8 + n]
        if n < raw_len:
            t = bytearray(zlib.decompress(payload))
            for j in range(1, len(t)):
                t[j] = (t[j - 1] + t[j] - 128) & 0xFF
            half = (len(t) + 1) // 2
            raw = bytearray(len(t)); raw[0::2] = t[:half]; raw[1::2] = t[half:]
        else:
            raw = payload
        assert len(raw) == raw_len
        values |= set(struct.unpack("<%dH" % (raw_len // 2), raw))
    return w, h, values


def read_hdr(data: bytes):
    w, h = RW.hdr_size(data)
    pos = data.index(b"\n", data.index(b"\n\n") + 2) + 1
    pixels = set()
    for _ in range(h):
        if data[pos:pos + 2] == b"\x02\x02":
            assert (data[pos + 2] << 8 | data[pos + 3]) == w
            pos += 4
            comps = []
            for _c in range(4):
                got = bytearray()
                while len(got) < w:
                    k = data[pos]
                    if k > 128:
                        got += bytes([data[pos + 1]]) * (k - 128); pos += 2
                    else:
                        got += data[pos + 1:pos + 1 + k]; pos += 1 + k
                assert len(got) == w
                comps.append(got)
            pixels |= set(zip(*comps))
        else:
            pixels |= {tuple(data[pos + 4 * i:pos + 4 * i + 4]) for i in range(w)}; pos += 4 * w
    assert pos == len(data)
    return w, h, pixels


def _old_exr(w, h):
    """An EXR as a renderer writes it: other attributes, other channel set, random pixels without compression."""
    chans = b"".join(c + b"\x00" + struct.pack("<iB3xii", 1, 0, 1, 1) for c in (b"A", b"B", b"G", b"R")) + b"\x00"
    head = (RW.EXR_MAGIC + struct.pack("<i", 2) + RW._exr_attr(b"owner", b"string", b"Somebody")
            + RW._exr_attr(b"channels", b"chlist", chans) + RW._exr_attr(b"compression", b"compression", b"\x00")
            + RW._exr_attr(b"dataWindow", b"box2i", struct.pack("<4i", 10, 20, 10 + w - 1, 20 + h - 1)) + b"\x00")
    rows = [struct.pack("<ii", 20 + y, 8 * w) + os.urandom(8 * w) for y in range(h)]
    pos = len(head) + 8 * h
    table = b""
    for r in rows:
        table += struct.pack("<Q", pos); pos += len(r)
    return head + table + b"".join(rows)


def test_exr_is_found_sized_and_replaced_by_a_valid_white_exr():
    old = _old_exr(37, 21)
    assert sniff(old) == "EXR" and RW.exr_size(old) == (37, 21)
    b = Blanker()
    new = b.blank(old)
    assert new != old and b"Somebody" not in new and b.stats["EXR"] == 1 and b.unsized == 0
    assert read_exr(new) == (37, 21, {0x3C00})
    assert read_exr(RW.white_exr(5, 33)) == (5, 33, {0x3C00}), "a last block of one line"
    big = RW.white_exr(16384, 8192)
    assert len(big) < 1_500_000 and read_exr(big)[:2] == (16384, 8192)


def test_psd_and_psb_are_replaced_by_white_rgb_files():
    from PIL import Image
    src = io.BytesIO()
    Image.new("RGB", (40, 30), (10, 200, 30)).save(src, format="PNG")
    old = RW.white_psd(40, 30)[:26] + os.urandom(200)            # the header of a 40 × 30 PSD, anything after it
    assert sniff(old) == "PSD"
    new = Blanker().blank(old)
    with Image.open(io.BytesIO(new)) as im:
        im.load()
        assert im.format == "PSD" and im.size == (40, 30) and im.mode == "RGB"
        assert im.getextrema() == ((255, 255),) * 3
    psb = b"8BPS\x00\x02" + RW.white_psd(70, 9, version=2)[6:26] + b"\x00" * 64
    assert sniff(psb) == "PSB"
    white = Blanker().blank(psb)
    assert white[4:6] == b"\x00\x02" and RW.psd_size(white) == (70, 9)
    # PSB: four-byte section and row lengths; every row a run of 255
    body = white[26 + 4 + 4 + 8:]
    assert body[:2] == b"\x00\x01"
    counts = struct.unpack_from(">%dI" % (3 * 9), body, 2)
    rows = body[2 + 4 * 27:]
    assert sum(counts) == len(rows) and rows[:counts[0]] == b"\xbb\xff"     # 257 - 70 = 187: a run of 70


def test_hdr_is_replaced_by_rgbe_ones():
    old = b"#?RADIANCE\nFORMAT=32-bit_rle_rgbe\nEXPOSURE=1.2\n\n-Y 12 +X 300\n" + os.urandom(3600)
    assert sniff(old) == "HDR" and RW.hdr_size(old) == (300, 12)
    new = Blanker().blank(old)
    assert read_hdr(new) == (300, 12, {(128, 128, 128, 129)})
    assert read_hdr(RW.white_hdr(5, 3)) == (5, 3, {(128, 128, 128, 129)}), "flat scan lines below 8 columns"
    assert RW.hdr_size(b"#?RADIANCE\n\n+X 640 -Y 480\n") == (640, 480)
    assert sniff(b"#?RADIANCE but this is a note about the format\n") is None


def test_tga_by_footer_or_by_name_and_dds_by_magic():
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (17, 9), (1, 2, 3)).save(buf, format="TGA")
    v1 = buf.getvalue()
    v1 = v1[:-26] if v1.endswith(RW.TGA_FOOTER) else v1                # Pillow writes the v2 footer: cut it
    assert sniff(v1) == "TGA", "no footer, no name: the pixel data ends where the file does"
    assert sniff(v1 + b"\x00") is None and sniff(v1[:-1]) is None, "one byte more or less: not a TGA without its name"
    assert sniff(v1 + b"\x00", "x.TGA") == "TGA"
    rle = io.BytesIO()
    Image.new("RGB", (40, 3), (7, 7, 7)).save(rle, format="TGA", compression="tga_rle")
    rle = rle.getvalue()[:-26]
    assert rle[2] == 10 and sniff(rle) == "TGA" and sniff(rle[:-1]) is None
    assert sniff(v1, "Assets/Textures/Skin_D.TGA") == "TGA"
    assert sniff(b"\x00\x00\x02" + b"\x00" * 9 + struct.pack("<HH", 17, 9) + b"\x18\x00", "a.tga") is None, "pixels missing"
    assert sniff(b"just some text in a file called .tga", "x.tga") is None
    with_footer = v1 + b"\x00" * 8 + RW.TGA_FOOTER
    assert sniff(with_footer) == "TGA"
    empty_map = b"\x00\x01\x02" + b"\x00" * 9 + struct.pack("<HH", 2, 2) + b"\x18\x00" + b"\x01" * 12
    assert sniff(empty_map) == "TGA" and sniff(empty_map + b"\x00" * 8 + RW.TGA_FOOTER) == "TGA", "colour map type 1, empty"
    b = Blanker()
    new = b.blank(v1, "a/b.tga")
    with Image.open(io.BytesIO(new)) as im:
        im.load()
        assert im.format == "TGA" and im.size == (17, 9) and im.getextrema() == (255, 255)
    dds = io.BytesIO()
    Image.new("RGBA", (12, 20), (9, 9, 9, 9)).save(dds, format="DDS")
    assert sniff(dds.getvalue()) == "DDS"
    with Image.open(io.BytesIO(b.blank(dds.getvalue()))) as im:
        im.load()
        assert im.format == "DDS" and im.size == (12, 20) and set(im.getextrema()) == {(255, 255)}
    assert b.stats["TGA"] == 1 and b.stats["DDS"] == 1 and b.fallback_png == 0


def test_the_scrubber_blanks_a_footerless_tga_by_its_path():
    from PIL import Image
    buf = io.BytesIO()
    Image.new("L", (8, 8), 3).save(buf, format="TGA")
    v1 = buf.getvalue()[:-26]
    s = Scrubber(SALT, blank_raster_images=True)
    s._where = "path:Assets/Art/logo.tga"
    out = s.scrub_bytes(v1)
    with Image.open(io.BytesIO(out)) as im:
        assert im.size == (8, 8) and im.getextrema() == (255, 255)
    s._where = "blob:abc"
    assert s.scrub_bytes(v1) != v1, "without a path: the exact length"
    assert s.scrub_bytes(v1 + b"\x00\x00") == v1 + b"\x00\x00", "without a path the header alone is not enough"


FBX = (b"; FBX 7.4.0 project file\n; Copyright (C) 1997-2015 Autodesk Inc. and/or its licensors.\n\n"
       b"Objects:  {\n\tAnimationCurve: 2512, \"AnimCurve::\", \"\" {\n\t\tDefault: 0\n\t\tKeyVer: 4009\n"
       b"\t\tKeyTime: *6 {\n\t\t\ta: 0,1924423250,3848846500,84691236000,86615659250,78991234567\n\t\t} \n"
       b"\t\tP: \"Comment\", \"KString\", \"\", \"\", \"call 89991234567\"\n\t}\n}\n")


def test_fbx_animation_key_times_are_not_phones_and_a_string_still_is():
    assert is_fbx_text(FBX) and is_fbx_text(FBX.decode()) and not is_fbx_text(b"Kaydara FBX Binary  \x00")
    s = Scrubber(SALT, pii_pattern_defs=_defs())
    out = s.scrub_bytes(FBX)
    assert b"84691236000,86615659250,78991234567" in out, out
    assert b"89991234567" not in out and b"call REDACTED" in out, out
    plain = FBX.replace(b"; FBX 7.4.0 project file", b"; notes")
    assert b"84691236000" not in s.scrub_bytes(plain), "outside an FBX the same digits stay a phone"
    pos = FBX.index(b"84691236000")
    assert in_unity_id_context(FBX, pos) and in_unity_id_context(FBX.decode(), pos)
    assert not in_unity_id_context(FBX, FBX.index(b"89991234567"))


def test_fbx_guard_in_chunks_and_on_long_lines(monkeypatch):
    monkeypatch.setenv("RS_SCRUB_CHUNK_MB", "0.01")                 # ~10 KB chunks
    s = Scrubber(SALT, pii_pattern_defs=_defs())
    times = b",".join(b"%d" % (84691236000 + 7 * i) for i in range(3000))
    big = FBX.replace(b"84691236000,86615659250,78991234567", times)
    assert len(big) > 30_000
    out = s.scrub_bytes(big)
    assert s._chunked["blobs"] == 1, "the chunked path ran"
    assert times in out and b"89991234567" not in out
    quoted = b"; FBX 7.4.0 project file\n\tP: \"" + b"x" * 15_000 + b" 89991234567\"\n"
    assert in_unity_id_context(quoted, quoted.index(b"89991234567")) is False, "inside a long string"
    after = b"; FBX 7.4.0 project file\n\tP: \"" + b"x" * 15_000 + b"\", 89991234567\n"
    assert in_unity_id_context(after, after.index(b"89991234567")) is True, "after the string closed"
    array = b"; FBX 7.4.0 project file\n\ta: " + b"1," * 15_000 + b"89991234567\n"
    assert in_unity_id_context(array, array.index(b"89991234567")) is True


def test_a_corrupt_header_never_fails_the_rewrite_nor_plans_a_huge_picture():
    b = Blanker()
    psd = b"8BPS\x00\x01" + b"\x00" * 6 + b"\x00\x03" + struct.pack(">II", 1, 5_000_000) + b"\x00\x08\x00\x03" + b"\x00" * 40
    exr = (RW.EXR_MAGIC + struct.pack("<i", 2)
           + RW._exr_attr(b"dataWindow", b"box2i", struct.pack("<4i", 0, 0, 2 ** 31 - 2, 0)) + b"\x00")
    dds = RW.DDS_MAGIC + b"\x00" * 4 + struct.pack("<II", 1, 0xFFFFFFFF) + b"\x00" * 108
    hdr = b"#?RADIANCE\nFORMAT=32-bit_rle_rgbe\n\n-Y 100 +X 999999\n" + b"\x00" * 10
    for old in (psd, exr, dds, hdr):
        out = b.blank(old)
        assert out is not None and len(out) < 30_000_000, (old[:8], len(out))
    assert RW.psd_size(b.blank(psd)) == (30_000, 1) and RW.exr_size(b.blank(exr)) == (65_535, 1)
    assert RW.hdr_size(b.blank(hdr)) == (32_767, 100)


def test_hdr_headers_with_crlf_wide_spacing_or_no_readable_size_are_still_pictures():
    crlf = b"#?RADIANCE\r\nFORMAT=32-bit_rle_rgbe\r\n\r\n-Y  12   +X 300\r\n" + os.urandom(100)
    assert sniff(crlf) == "HDR" and RW.hdr_size(crlf) == (300, 12)
    odd = b"#?RGBE\n" + b"# " * 6000 + b"\n" + os.urandom(64)
    b = Blanker()
    assert sniff(odd) == "HDR" and read_hdr(b.blank(odd)) == (1, 1, {(128, 128, 128, 129)}) and b.unsized == 1


def test_fbx_comment_lines_and_long_strings_are_still_scrubbed():
    head = b"; FBX 7.4.0 project file\n"
    comment = head + b"; Created by somebody, tel 89991234567\n"
    assert not in_unity_id_context(comment, comment.index(b"89991234567"))
    long_string = head + b'\tP: "Comment", "KString", "", "", "' + b"x" * 25_000 + b' 89991234567"\n'
    assert not in_unity_id_context(long_string, long_string.index(b"89991234567"))
    long_array = head + b"\t\t\ta: " + b"-1.5e-3,7," * 3000 + b"89991234567\n"
    assert in_unity_id_context(long_array, long_array.index(b"89991234567"))
    s = Scrubber(SALT, pii_pattern_defs=_defs())
    assert b"89991234567" not in s.scrub_bytes(comment)
