"""Where a private key written as base64 text ends.

The rulepack pattern ``private_key_der`` finds the beginning by its fixed bytes and follows the lines or quoted pieces of the text. It
cannot know whether the next word is one more piece or the next argument, the next variable, the next element of the list. The key
knows: a DER structure and an OpenSSH key state their own length (1.5.88)."""
from __future__ import annotations

import base64
import re

# what lies between two pieces, read as a unit so that its letters and signs (`b"`, `& _`, `//`) are not counted as base64
_BREAK = rb"\\{1,8}[nrt]|%0[AaDd]|&#1[03];|<br ?/?>"
_TOKEN = re.compile(rb"""(?P<slash>%2[Ff]|\\/)|(?P<plus>%2[Bb])|(?P<pad>(?:=|%3[Dd])+)|(?P<glue>["'`](?:""" + _BREAK + rb"""|[\s+.\\&|_,-])*[bfruRL@$]{0,2}["'`]|""" + _BREAK
                    + rb"""|(?<=\s)(?://|(?:--?|[#*>;])(?=[ \t]))|[,;](?=\s)|[\s"'`]+|\\)|(?P<run>[A-Za-z0-9+/_-]+)""")
_PAD = re.compile(rb"(?:=|%3[Dd]){1,2}")
_INSIDE = re.compile(rb"[A-Za-z0-9+/]")
_URL = bytes.maketrans(b"-_", b"+/")
_HEAD = 4096                    # characters that hold every length field (an OpenSSH key states the last one after its public part)


def _length(raw: bytes) -> "int | None":
    """Bytes of the key that ``raw`` begins with, as far as its own header says."""
    if raw[:1] == b"\x30" and len(raw) > 4:
        n = raw[1]
        if n < 0x80:
            return 2 + n
        k = n & 0x7f
        return 2 + k + int.from_bytes(raw[2:2 + k], "big") if 1 <= k <= 3 else None
    if raw[:15] == b"openssh-key-v1\0":
        at = 15
        for _ in range(3):                                  # cipher, key derivation, its options
            at += 4 + int.from_bytes(raw[at:at + 4], "big")
        count = int.from_bytes(raw[at:at + 4], "big"); at += 4
        for _ in range(min(count, 100) + 1):                # public keys, private part
            if at + 4 > len(raw):
                return None
            at += 4 + int.from_bytes(raw[at:at + 4], "big")
        return at
    return None


def _tokens(text: bytes, sign: bytes):
    """(kind, start, end) of the base64 runs, glue and padding. ``sign``: the key stands in a patch, every line begins with it."""
    at = 0
    while at < len(text):
        m = _TOKEN.match(text, at)
        if m is None:
            return
        start, at, kind = m.start(), m.end(), m.lastgroup
        if kind == "run" and sign and text[start:start + 1] == sign and text[start - 1:start] == b"\n" and start:
            yield "glue", start, start + 1
            start += 1
        yield kind, start, at


def key_end(text: bytes, sign: bytes = b"") -> int:
    """Offset in ``text`` (a match of the pattern, it begins with the key) right after the last character of the key. When the
    length is not known or the text is too short, a short last word without padding is not taken for a piece."""
    head = bytearray()
    for kind, a, b in _tokens(text, sign):
        if kind == "pad" or len(head) >= _HEAD:
            break
        if kind != "glue":
            head += {"plus": b"+", "slash": b"/"}.get(kind) or text[a:min(b, a + _HEAD)].translate(_URL)
    try:
        want = _length(base64.b64decode(bytes(head[:min(len(head), _HEAD) // 4 * 4])))
    except ValueError:
        want = None
    need = -(-want * 4 // 3) if want else None
    got = run = safe = before = 0                       # `before`: where the piece before the current one ended
    last = 0
    for kind, a, b in _tokens(text, sign):
        if kind == "pad":
            safe = b
            break
        if kind == "glue":
            before, run = last if run else before, 0
            continue
        n = b - a if kind == "run" else 1
        if need and got + n >= need:
            end = a + need - got if kind == "run" else b
            if _INSIDE.match(text, end):                # the count ends in the middle of a word: the key was cut short, the word is not its piece
                return before or end
            pad = _PAD.match(text, end) if want % 3 else None
            return pad.end() if pad else end
        got += n; run += n; last = b
        if run >= 16:
            safe = b
    return safe or len(text)
