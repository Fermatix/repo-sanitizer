"""Bare base64 raster payloads inside text blobs are blanked like data URIs (e92caaeb)."""
import base64

from repo_sanitizer.redaction.blank_images import Blanker, WHITE_1X1_PNG_B64


def _png_b64(n: int = 400) -> bytes:
    return base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * n)


def test_bare_base64_attribute_is_blanked_and_signature_inside_a_longer_run_is_not():
    b = Blanker()
    png = _png_b64()
    xaml = b'<ui:Click ImageBase64="' + png + b'" Text="ok" />\n<other>' + base64.b64encode(b"ZIP" * 300 + b"\x89PNG" + bytes(200)) + b"</other>"
    out = b.blank_data_uris(xaml)
    assert png not in out and b'ImageBase64="' + WHITE_1X1_PNG_B64 + b'"' in out
    assert base64.b64encode(b"ZIP" * 300 + b"\x89PNG" + bytes(200)) in out, "a non-image base64 run is untouched"
    assert b.data_uris == 1
    jpg = base64.b64encode(b"\xff\xd8\xff\xe0" + bytes(range(256)) * 300)
    assert jpg.startswith(b"/9j/4")
    out2 = b.blank_data_uris(b"img: " + jpg + b"\n")
    assert jpg not in out2 and WHITE_1X1_PNG_B64 in out2
    assert b.blank_data_uris(b"nothing here /9j/4short") == b"nothing here /9j/4short"


def _json_escaped(b64: bytes) -> bytes:
    """PHP json_encode / many JSON writers: every `/` becomes `\\/`."""
    return b64.replace(b"/", b"\\/")


def _photo_b64() -> bytes:
    # a JPEG-ish payload whose base64 is dense in `/` (0xff bytes encode to `/`), like a real photo
    return base64.b64encode(b"\xff\xd8\xff\xe0" + (bytes(range(256)) + b"\xff" * 64) * 300)


def test_json_escaped_bare_jpeg_run_is_blanked_whole():
    """2d67cdf4: a face photo inside a JSON string (`"photo": "\\/9j\\/4AAQ…"`) — the JPEG signature and the payload carry
    the JSON `\\/` escape; the run used to stop at the first `\\/` and ~97 % of the photo survived. The whole run goes, the
    replacement is valid JSON as it stands, and the neighbouring keys are untouched."""
    import json
    b = Blanker()
    photo = _photo_b64()
    assert b"/" in photo[:40]
    esc = _json_escaped(photo)
    doc = b'{"name": "x", "photo": "' + esc + b'", "other": "a\\/b"}'
    out = b.blank_data_uris(doc)
    parsed = json.loads(out)
    assert parsed["photo"] == WHITE_1X1_PNG_B64.decode()
    assert parsed["name"] == "x" and parsed["other"] == "a/b"
    assert esc[300:360] not in out and b.data_uris == 1


def test_json_escaped_bare_png_run_is_blanked_whole():
    b = Blanker()
    png = base64.b64encode(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + (b"\xff" * 30 + bytes(range(256))) * 200)
    esc = _json_escaped(png)
    assert b"\\/" in esc[:300], "the escape sits inside the first 200 chars: the old regex matched nothing"
    out = b.blank_data_uris(b'["' + esc + b'"]')
    assert out == b'["' + WHITE_1X1_PNG_B64 + b'"]'


def test_unicode_escaped_plus_slash_and_padding_are_part_of_the_run():
    """.NET System.Text.Json writes `+` as `\\u002B`; some writers escape `/` as `\\u002F` and `=` as `\\u003D`."""
    b = Blanker()
    jpg = _photo_b64()
    raw = jpg + b"" if jpg.endswith(b"=") else jpg[:-4] + b"AA=="
    esc = raw.replace(b"+", b"\\u002B").replace(b"/", b"\\u002F").replace(b"=", b"\\u003D")
    out = b.blank_data_uris(b'{"img":"' + esc + b'"}')
    assert out == b'{"img":"' + WHITE_1X1_PNG_B64 + b'"}'


def test_json_escaped_data_uri_mime_and_payload_are_blanked_with_the_escape_style_kept():
    import json
    b = Blanker()
    photo = _photo_b64()
    doc = b'{"avatar": "data:image\\/jpeg;base64,' + _json_escaped(photo) + b'"}'
    out = b.blank_data_uris(doc)
    assert json.loads(out)["avatar"] == "data:image/png;base64," + WHITE_1X1_PNG_B64.decode()
    assert out.startswith(b'{"avatar": "data:image\\/png;base64,'), "the `\\/` style of the file is kept"
    # unescaped mime, escaped payload (a writer that escapes only inside the value)
    doc2 = b'{"a": "data:image/png;base64,' + _json_escaped(photo) + b'", "b": 1}'
    assert json.loads(b.blank_data_uris(doc2)) == {"a": "data:image/png;base64," + WHITE_1X1_PNG_B64.decode(), "b": 1}


def test_non_image_base64_runs_with_escapes_stay():
    """No raster signature at the start of the run → untouched, escaped or not (a base64 zip, a key, a font)."""
    b = Blanker()
    blob = _json_escaped(base64.b64encode(b"PK\x03\x04" + b"\xff" * 900))
    doc = b'{"zip": "' + blob + b'", "jpg_inside": "' + _json_escaped(base64.b64encode(b"ZIP" * 100 + b"\xff\xd8\xff" + b"\xff" * 600)) + b'"}'
    assert b.blank_data_uris(doc) == doc and b.data_uris == 0
    svg = b'{"i": "data:image\\/svg+xml;base64,' + _json_escaped(base64.b64encode(b"<svg>" + b"\xff" * 300)) + b'"}'
    assert b.blank_data_uris(svg) == svg, "SVG data URIs stay, escaped or not"


def test_heic_and_avif_blobs_are_blanked_but_mp4_is_not():
    """8e432e91: an iPhone IMG_*.heic shipped a real photo — ISO-BMFF image brands are rasters; video brands are not."""
    from repo_sanitizer.redaction.blank_images import sniff
    heic = b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic" + b"\x01" * 4000
    mif1 = b"\x00\x00\x00\x1cftypmif1\x00\x00\x00\x00mif1heic" + b"\x01" * 4000
    avif = b"\x00\x00\x00\x1cftypavif\x00\x00\x00\x00avifmif1" + b"\x01" * 4000
    mp4 = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2" + b"\x01" * 4000
    assert sniff(heic) == "HEIF" and sniff(mif1) == "HEIF" and sniff(avif) == "AVIF" and sniff(mp4) is None
    b = Blanker()
    out = b.blank(heic)
    assert out is not None and heic[100:200] not in out and b"\x01" * 64 not in out
    assert b.blank(mp4) is None
    out_avif = b.blank(avif)
    assert out_avif is not None and b"\x01" * 64 not in out_avif
