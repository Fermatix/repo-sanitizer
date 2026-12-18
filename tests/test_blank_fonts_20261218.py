"""rulepack `blank_fonts` (user, 2026-12-18): a client's corporate typeface names the client inside its binary name table;
every font blob and every base64 font in a text blob becomes an empty font of the same format."""
from __future__ import annotations

import base64
import json
import struct
import urllib.parse

from repo_sanitizer.redaction import blank_fonts as B
from repo_sanitizer.redaction.history_ops import Scrubber

SALT = b"test-salt-blank-fonts"
BRAND = b"Zephyrix Sans Corporate (c) Zephyrix LLC"


def sfnt(magic: bytes = b"\x00\x01\x00\x00", extra: bytes = b"") -> bytes:
    name = b"\x00\x00\x00\x01\x00\x12" + b"\x00" * 12 + BRAND + extra
    tables = [(b"cmap", b"\x00" * 20), (b"head", b"\x00" * 54), (b"name", name)]
    off = 12 + 16 * len(tables)
    dirs, body = b"", b""
    for tag, data in tables:
        dirs += struct.pack(">4sIII", tag, 0, off + len(body), len(data))
        body += data + b"\x00" * (-len(data) % 4)
    return magic + struct.pack(">HHHH", len(tables), 32, 1, 16)[0:8] + dirs + body


def woff(sig: bytes = b"wOFF") -> bytes:
    payload = b"\x00\x01\x00\x00" + b"\x00" * 32 + BRAND * 3
    total = 12 + len(payload)
    return sig + b"\x00\x01\x00\x00" + struct.pack(">I", total) + payload


def eot() -> bytes:
    ttf = sfnt()
    hdr = bytearray(82)
    struct.pack_into("<I", hdr, 4, len(ttf))
    struct.pack_into("<I", hdr, 8, 0x00010000)
    hdr[34:36] = b"LP"
    names = b"".join(b"\x00\x00" + struct.pack("<H", len(s)) + s for s in (BRAND, b"", b"", BRAND))
    data = bytes(hdr) + names + ttf
    return struct.pack("<I", len(data)) + data[4:]


def test_every_font_format_becomes_the_empty_font_of_its_format():
    cases = {"TTF": sfnt(), "OTF": sfnt(b"OTTO"), "WOFF": woff(), "WOFF2": woff(b"wOF2"), "EOT": eot(),
             "TTC": b"ttcf\x00\x01\x00\x00" + struct.pack(">II", 1, 16) + sfnt()}
    fb = B.FontBlanker()
    for fmt, data in cases.items():
        assert B.sniff(data) == fmt, fmt
        out = fb.blank(data)
        assert out == B.STUBS[fmt] and BRAND not in out and B.sniff(out) == fmt, fmt
        assert fb.blank(out) is None, "the placeholder is not replaced again"
    assert fb.report()["blobs"] == 6


def test_non_fonts_are_left_alone():
    for data in (b"\x00\x01\x00\x00" + b"\xff" * 40,            # sfnt magic, no table directory
                 b"wOFF" + b"\x00" * 4 + struct.pack(">I", 999) + b"\x00" * 20,   # WOFF length does not match
                 b"\x89PNG\r\n\x1a\n" + b"\x00" * 40, b"plain text", b"OTTO is a name"):
        assert B.sniff(data) is None, data[:12]


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def test_data_uri_fonts_in_css_in_every_escaping_style():
    font = woff(b"wOF2")
    raw = _b64(font)
    css = ("@font-face{font-family:Corp;src:url(data:font/woff2;base64," + raw + ") format('woff2')}\n"
           ".a{background:url(data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAAAAAA6fptVAAAACklEQVR4nGP4DwABAQEAWk1v8QAAAABJRU5ErkJggg==)}\n").encode()
    fb = B.FontBlanker()
    out = fb.blank_text(css)
    stub = _b64(B.STUBS["WOFF2"]).encode()
    assert stub in out and raw.encode() not in out and b"data:image/png;base64,iVBOR" in out, "images are not ours"
    assert out.endswith(b"format('woff2')}\n.a{background:url(data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAAAAAA6fptVAAAACklEQVR4nGP4DwABAQEAWk1v8QAAAABJRU5ErkJggg==)}\n")
    # JSON-escaped (`\/`) inside a JSON string: the result must still parse and decode to the stub
    js = json.dumps({"css": "src:url(data:application/x-font-woff2;charset=utf-8;base64," + raw + ")"}).replace("/", "\\/").encode()
    out = fb.blank_text(js)
    inner = json.loads(out)["css"]
    assert _b64(B.STUBS["WOFF2"]) in inner and raw not in inner, inner[:80]
    # URL-encoded payload inside an SVG/HTML attribute
    enc = ("<link href=\"data:font/ttf;base64," + urllib.parse.quote(_b64(sfnt()), safe="") + "\">").encode()
    out = fb.blank_text(enc)
    got = urllib.parse.unquote(out.decode()).split("base64,")[1].split('"')[0]
    assert base64.b64decode(got) == B.STUBS["TTF"], got[:40]


def test_octet_stream_only_when_the_payload_is_a_font():
    fb = B.FontBlanker()
    font_uri = b"url(data:application/octet-stream;base64," + base64.b64encode(sfnt(b"OTTO")) + b")"
    assert base64.b64encode(B.STUBS["OTF"]) in fb.blank_text(font_uri)
    zip_uri = b"url(data:application/octet-stream;base64," + base64.b64encode(b"PK\x03\x04" + b"\x00" * 200) + b")"
    assert fb.blank_text(zip_uri) == zip_uri


def test_a_bare_base64_font_run_in_js():
    fb = B.FontBlanker()
    js = b'var fonts = {"Corp.woff": "' + base64.b64encode(woff()[:12] + b"\x00" * 300) + b'"};\n'
    out = fb.blank_text(js)
    assert b'"Corp.woff": "' + base64.b64encode(B.STUBS["WOFF"]) + b'"' in out, out[:120]
    not_font = b'x = "AAEAAA' + b"Z" * 400 + b'";'
    assert fb.blank_text(not_font) == not_font, "an AAEAAA run whose table directory is not printable is not a font"


def test_the_scrubber_policy_switch():
    class Blob:
        def __init__(self, data: bytes) -> None:
            self.data = data
    on = Scrubber(SALT, blank_fonts=True)
    b = Blob(sfnt()); on.blob(b)
    assert b.data == B.STUBS["TTF"]
    css = Blob(b"src:url(data:font/woff;base64," + base64.b64encode(woff()) + b")")
    on.blob(css)
    assert base64.b64encode(B.STUBS["WOFF"]) in css.data
    rep = on.blank_report()
    assert "blank_fonts: 1 font blob(s)" in rep and "base64 fonts in text blobs: 1" in rep, rep
    off = Scrubber(SALT)
    keep = Blob(sfnt()); off.blob(keep)
    assert keep.data == sfnt() and off.blank_report() == "blank_raster_images: off"


# ── review 2026-12-18 (F1–F8) ──────────────────────────────────────────────────────────────────────────────────────


def test_f1_eot_data_uri_and_a_garbage_font_payload_do_not_crash_and_are_blanked():
    fb = B.FontBlanker()
    css = b"@font-face{src:url(data:application/vnd.ms-fontobject;base64," + base64.b64encode(eot()) + b")}"
    out = fb.blank_text(css)
    assert base64.b64encode(B.STUBS["EOT"]) in out and BRAND not in base64.b64decode(out.split(b"base64,")[1][:-2])
    junk = b"src:url(data:font/woff2;base64," + b"Q" * 64 + b")"
    assert base64.b64encode(B.STUBS["WOFF2"]) in fb.blank_text(junk), "a font mime with an unreadable payload → by mime"
    on = Scrubber(SALT, blank_fonts=True)
    assert base64.b64encode(B.STUBS["EOT"]) in on.scrub_bytes(css)


def test_f1_a_blanker_exception_never_costs_the_blob_its_scrub(monkeypatch):
    on = Scrubber(SALT, blank_fonts=True)
    def boom(_data):
        raise RuntimeError("synthetic")
    monkeypatch.setattr(on._font_blanker, "blank_text", boom)
    text = b"contact: ivan.petrov@example.org, 91.108.4.10\n"
    assert on.scrub_bytes(text) == Scrubber(SALT).scrub_bytes(text), "everything after the font step still ran"
    assert on._font_blanker.failed == 1 and "FAILED on 1 blob" in on.blank_report()


def test_f2_a_big_inline_font_is_linear_in_memory():
    import tracemalloc
    raw = base64.b64encode(woff(b"wOF2")[:16] + bytes(range(256)) * 12000)   # ~4 MB of base64
    css = b"src:url(data:font/woff2;base64," + raw + b")"
    tracemalloc.start()
    out = B.FontBlanker().blank_text(css)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert base64.b64encode(B.STUBS["WOFF2"]) in out and len(out) < 2000
    assert peak < 40 * len(css), f"peak {peak} for {len(css)} bytes"


def test_f3_an_unquoted_run_never_eats_the_text_after_it():
    fb = B.FontBlanker()
    raw = base64.b64encode(woff(b"wOF2")).decode()
    for tail in ("\nNEXT=1\nDEBUG=true\nAPI_URL=x\n", "\ntitle: Hello\n", " as shown above and then\n"):
        src = ("FONT=data:font/woff2;base64," + raw + tail).encode()
        out = fb.blank_text(src)
        assert out == ("FONT=data:font/woff2;base64," + base64.b64encode(B.STUBS["WOFF2"]).decode() + tail).encode(), out[-60:]


def test_f4_bare_runs_of_cff_and_true_flavoured_woff():
    fb = B.FontBlanker()
    for sig, flavor, fmt in ((b"wOF2", b"OTTO", "WOFF2"), (b"wOFF", b"OTTO", "WOFF"), (b"wOF2", b"true", "WOFF2")):
        font = sig + flavor + struct.pack(">IHH", 400, 3, 0) + b"\x00" * 384
        js = b'f="' + base64.b64encode(font) + b'";'
        assert fb.blank_text(js) == b'f="' + base64.b64encode(B.STUBS[fmt]) + b'";', (sig, flavor)
        assert B.sniff(font) == fmt


def test_f5_a_wrapped_bare_run_is_replaced_whole_and_the_next_line_stays():
    fb = B.FontBlanker()
    raw = base64.b64encode(woff() + b"\x00" * 600)
    for width in (64, 76, 1000):
        lines = [raw[i:i + width] for i in range(0, len(raw), width)]
        for nl in (b"\n", b"\r\n"):
            src = b"const F = `\n" + nl.join(lines) + nl + b"`;\nconst NEXT = 1;\n"
            out = fb.blank_text(src)
            assert out == b"const F = `\n" + base64.b64encode(B.STUBS["WOFF"]) + nl + b"`;\nconst NEXT = 1;\n", (width, out[-80:])
    pem = b"-----BEGIN X-----\n" + b"\n".join(raw[i:i + 64] for i in range(0, len(raw), 64)) + b"\n-----END X-----\n"
    assert fb.blank_text(pem).endswith(b"\n-----END X-----\n")


def test_f6_unsorted_directories_and_a_trailing_byte_are_still_fonts():
    data = bytearray(sfnt())
    # swap the first two directory entries (cmap, head) → an unsorted directory FreeType still loads
    e0, e1 = bytes(data[12:28]), bytes(data[28:44])
    data[12:28], data[28:44] = e1, e0
    assert B.sniff(bytes(data)) == "TTF"
    assert B.sniff(woff() + b"\n") == "WOFF" and B.sniff(woff(b"wOF2") + b"\x00\x00") == "WOFF2"
    assert B.sniff(woff()[:-9]) is None, "a length field far from the blob size is not a font"


def test_f7_eot_behind_an_octet_stream_mime():
    fb = B.FontBlanker()
    uri = b"url(data:application/octet-stream;base64," + base64.b64encode(eot()) + b")"
    assert base64.b64encode(B.STUBS["EOT"]) in fb.blank_text(uri)


def test_f8_a_run_longer_than_a_chunk_is_blanked_whole(tmp_path, monkeypatch):
    monkeypatch.setenv("RS_SCRUB_SPOOL_DIR", str(tmp_path))
    monkeypatch.setenv("RS_SCRUB_CHUNK_MB", "0.2")
    on = Scrubber(SALT, blank_fonts=True)
    assert on._chunk_threshold and on._chunk_threshold < 300_000
    raw = base64.b64encode(woff(b"wOF2")[:16] + bytes(range(256)) * 1500)       # ~512 KB of base64, longer than a chunk
    css = b"a{color:red}\n" * 20000 + b"src:url(data:font/woff2;base64," + raw + b")\n" + b"b{color:blue}\n" * 20000
    out = on.scrub_bytes(css)
    assert raw[-400:] not in out and raw[:400] not in out and base64.b64encode(B.STUBS["WOFF2"]) in out
    assert out.endswith(b"b{color:blue}\n") and on._font_blanker.report()["embedded"] == 1


def test_idempotent_on_its_own_output():
    fb = B.FontBlanker()
    css = b"src:url(data:font/woff;base64," + base64.b64encode(woff()) + b")"
    once = fb.blank_text(css)
    n = fb.report()["embedded"]
    assert fb.blank_text(once) == once and fb.report()["embedded"] == n


def test_n1_n4_second_review_round():
    fb = B.FontBlanker()
    raw = base64.b64encode(woff() + b"\x00" * 2000)
    # N1: a short word after the last full-width line is text
    lines = [raw[i:i + 76] for i in range(0, len(raw), 76)]
    full = [ln for ln in lines if len(ln) == 76]
    src = b"A=" + b"\n".join(full[:6]) + b"\nrest\n"
    assert fb.blank_text(src).endswith(b"\nrest\n")
    # N2: 76-column wrapped base64 inside a JSON string with `\/` escapes (PHP json_encode(chunk_split(...)))
    js = json.dumps({"f": b"\n".join(lines).decode()}).replace("/", "\\/").encode()
    out = json.loads(fb.blank_text(js))["f"]
    assert base64.b64decode(out) == B.STUBS["WOFF"], out[:60]
    # N3: a folded data URI whose first line is shorter than the rest
    uri = b"src:url(data:font/woff;base64," + raw[:54] + b"\n" + b"\n".join(raw[54 + i:54 + i + 76] for i in range(0, len(raw) - 54, 76)) + b")"
    out = fb.blank_text(uri)
    assert out == b"src:url(data:font/woff;base64," + base64.b64encode(B.STUBS["WOFF"]) + b")", out[-80:]
