"""UUIDs. One names no company, person or machine by itself, and code depends on it: a project GUID of a solution, `[Guid("…")]` of a COM
interface, the GUID of the WebSocket handshake, a Bluetooth service, an input action of Unity. A marker in its place broke all of them
(e60148a7, 49449b29, 94d2786d). But it can be an account or a key (a Yandex Maps key, an sms.ru api_id, an Azure tenant), so a UUID that
is not public is replaced by another one of the same shape: the same value gets the same replacement everywhere, the version stays."""
import hashlib
import hmac
import re

_HEX = re.compile(r"[0-9a-f]{32}\Z")
# public constants: the WebSocket handshake, DRM systems, common project types, examples of documentation, disk partitions, roles of Azure, beacons
_PUBLIC = frozenset("""
258eafa5-e914-47da-95ca-c5ab0dc85b11
edef8ba9-79d6-4ace-a3c8-27dcd51d21ed 9a04f079-9840-4286-ab92-e65be0885f95 e2719d58-a985-b3c9-781a-b030af78d30e
1077efec-c0b2-4d02-ace3-3c1e52e2fb4b 94ce86fb-07ff-4f43-adb8-93d2fa968ca2
fae04ec0-301f-11d3-bf4b-00c04f79efbc 9a19103f-16f7-4668-be54-9a1e7a4f7556 f184b08f-c81c-45f6-a57f-5abd9991f28f
8bc9ceb8-8b4a-11d0-8d11-00a0c91bc942 2150e333-8fdc-42a3-9474-1a3956d46de8 f2a71f9b-5d33-465a-a702-920d77279786
550e8400-e29b-41d4-a716-446655440000 123e4567-e89b-12d3-a456-426614174000 123e4567-e89b-12d3-a456-426655440000
f81d4fae-7dec-11d0-a765-00a0c91e6bf6 f47ac10b-58cc-4372-a567-0e02b2c3d479 109156be-c4fb-41ea-b1b4-efe1671c5836
9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d 1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed
c12a7328-f81f-11d2-ba4b-00a0c93ec93b 0fc63daf-8483-4772-8e79-3d69d8477de4 ebd0a0a2-b9e5-4433-87c0-68b6b72699c7
b24988ac-6180-42a0-ab88-20f7382dd24c acdd72a7-3385-48ef-bd42-f606fba81ae7 8e3af657-a8ff-443c-a75c-2fe8c4bcb635
7f951dda-4ed3-4680-a7ca-43fe172d538d ba92f5b4-2d11-453d-a403-e96b0029c9fe 04b07795-8ddb-461a-bbee-02f9e1bf7b46
b9407f30-f5f8-466e-aff9-25556b57fe6d e2c56db5-dffb-48d2-b060-d0f5a71096e0 fda50693-a4e2-4fb1-afcf-c6eb07647825
""".split())
# families: every Bluetooth SIG number, Nordic UART, COM, the name spaces of RFC 4122, first-party applications of Microsoft, and the
# interfaces of Windows: version-1 UUIDs of 1993-2001 that end in the network card of a Microsoft machine. A later date is a machine of today.
_FAMILY = re.compile(r"[0-9a-f]{8}-0000-1000-8000-00805f9b34fb|6e40[0-9a-f]{4}-b5a3-f393-e0a9-e50e24dcca9e|[0-9a-f]{8}-0000-0000-c000-[0-9a-f]{12}"
                     r"|6ba7b81[0-9a-f]-9dad-11d1-80b4-00c04fd430c8|[0-9a-f]{8}-[0-9a-f]{4}-1(?:0[0-9a-f]{2}|1c[d-f]|1d[0-5])-[0-9a-f]{4}-(?:00c04f|00aa00|00a0c9|0080c7|08002b|00805f)[0-9a-f]{6}")
# where the system or a tool reads a type of somebody else: an interface imported from COM, a system header, the kind of a project, the
# versions of Windows in a manifest. `[Guid("…")]` of an own class is replaced, like its entry in the registry script.
_TYPE_BEFORE = re.compile(rb"""(?<![\w])(?:__declspec\(\s{0,4}uuid|DECLSPEC_UUID|MIDL_INTERFACE)\(\s{0,4}"\{?\Z|\bProject\("\{\Z|<ProjectTypeGuids>[^<]{0,300}\Z"""
                          rb"""|<(?:\w{1,10}:)?supportedOS\s{1,20}Id=["']\{?\Z""")
_ATTRIBUTE_BEFORE = re.compile(rb"""(?:\[|<)(?:[^\[\]\n"]{0,120}[,;]\s{0,4}|[\w.]{1,60}\.)?Guid(?:Attribute)?\(\s{0,4}"\{?\Z""")
_IMPORT = re.compile(rb"\b(?:ComImport|GeneratedComInterface)(?:Attribute)?\b")
_LONG_NUMBER = re.compile(r"(?:\d-?){9}")
_CHECK = 6


def _plain(value: str) -> str:
    return value.lower().replace("-", "")


def _patterned(h: str) -> bool:
    """`00000000-…-0001`, `11111111-2222-…`, `12345678-1234-…`, `00112233-4455-…`, `a1b2c3d4-e5f6-7890-…`: written by hand. A random
    one has 14 different digits and about 7 such steps in 31."""
    if len(set(h)) <= 7:
        return True
    d = [int(c, 16) for c in h]
    step = lambda i, k: i >= k and (d[i] - d[i - k] in (0, 1) or (d[i - k], d[i]) == (9, 0))
    return sum(step(i, 1) or step(i, 2) for i in range(1, 32)) >= 20


def _check(body: str) -> str:
    return hashlib.sha256(b"uuid:" + body.encode()).hexdigest()[:_CHECK]


def is_replaced(value: str) -> bool:
    h = _plain(value)
    return _HEX.match(h) is not None and _check(h[:-_CHECK]) == h[-_CHECK:]


def is_public(value: str) -> bool:
    v = value.lower()
    return v in _PUBLIC or _FAMILY.fullmatch(v) is not None or _patterned(_plain(v))


def names_a_type(text: bytes, start: int, end: int) -> bool:
    before = text[max(0, start - 360):start]
    if _TYPE_BEFORE.search(before):
        return True
    return _ATTRIBUTE_BEFORE.search(before) is not None and (_IMPORT.search(before[-200:]) or _IMPORT.search(text[end:end + 200])) is not None


def is_settled(value: str, in_paths=frozenset()) -> bool:
    """Nothing to do for this value wherever it stands."""
    return value.lower() in in_paths or is_replaced(value) or is_public(value)


def replace(value: str, key: bytes) -> str:
    """Another UUID of the same version and letter case, recognised by ``is_replaced``. No long number inside: the rules for phones and
    cards would take a part of it."""
    h = _plain(value)
    for n in range(256):
        r = hmac.new(key, b"uuid:%d:" % n + h.encode(), hashlib.sha256).hexdigest()
        body = r[:12] + h[12] + r[12:15] + h[16] + r[15:15 + 15 - _CHECK]
        out = body + _check(body)
        out = "-".join((out[:8], out[8:12], out[12:16], out[16:20], out[20:]))
        if not _LONG_NUMBER.search(out) and not out[:8].isdigit() and not is_public(out):
            break
    return out.upper() if value != value.lower() else out
