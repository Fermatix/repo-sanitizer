"""UUIDs keep their shape (94d2786d and others): public ones stay, the rest become another UUID, the same one everywhere."""
import os
import re
import subprocess
import time
import uuid
from pathlib import Path

import pytest
import yaml

from repo_sanitizer.buildsafe import in_unity_id_context
from repo_sanitizer.redaction import uuids
from repo_sanitizer.redaction.history_ops import Scrubber

PAT = next(p["pattern"] for p in yaml.safe_load((Path(__file__).parents[3] / "rulepack/regex/pii_patterns.yaml").read_text(encoding="utf-8"))["patterns"] if p["name"] == "uuid") \
    if (Path(__file__).parents[3] / "rulepack/regex/pii_patterns.yaml").exists() else r"(?<![0-9a-fA-F])[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}(?![0-9a-fA-F])"
U = "c9d27f0e-51b8-4a6c-9e03-7bd4f1628a95"
UUID_RE = re.compile(PAT)


def scrubber(**kw):
    return Scrubber(b"salt", pii_pattern_defs=[("uuid", PAT), ("phone", r"(?<!\d)[78]-?\d{3}-?\d{3}-?\d{4}(?!\d)")], **kw)


def scrub(text, **kw):
    return scrubber(**kw)._scrub_nonbrand(text.encode()).decode()


def test_another_uuid_of_the_same_shape():
    out = scrub(f'a = "{U}"; b = "{{{U.upper()}}}"; c = "{uuid.uuid5(uuid.NAMESPACE_DNS, "a")}"')
    a, b, c = UUID_RE.findall(out)
    assert a != U and b == a.upper() and uuid.UUID(a).version == 4 and uuid.UUID(c).version == 5 and "REDACTED" not in out
    assert a[14] == "4" and a[19] == U[19] and uuids.is_replaced(a) and uuids.is_replaced(b) and not uuids.is_replaced(U)
    assert scrub(out) == out, "a second pass changes nothing"


def test_the_replacement_depends_on_the_key_and_is_unique():
    made = {uuids.replace(str(uuid.uuid4()), b"k") for _ in range(20_000)}
    assert len(made) == 20_000 and not any(re.search(r"(?:\d-?){9}", u) or uuids.is_public(u) for u in made)
    assert uuids.replace(U, b"k") != uuids.replace(U, b"l")


@pytest.mark.parametrize("value", [
    "00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff", "00000000-0000-0000-0000-000000000042", "11111111-2222-3333-4444-555555555555",
    "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "12345678-1234-1234-1234-123456789012", "12345678-1234-5678-1234-567812345678", "00112233-4455-6677-8899-aabbccddeeff",
    "01234567-89ab-cdef-0123-456789abcdef", "a1b2c3d4-e5f6-7890-abcd-ef1234567890", "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", "0000180f-0000-1000-8000-00805f9b34fb",
    "6e400002-b5a3-f393-e0a9-e50e24dcca9e", "6ba7b810-9dad-11d1-80b4-00c04fd430c8", "00000003-0000-0000-c000-000000000000", "00000000-0000-0000-C000-000000000046",
    "fae04ec0-301f-11d3-bf4b-00c04f79efbc", "550e8400-e29b-41d4-a716-446655440000",
])
def test_public_and_handwritten_ones_stay(value):
    assert scrub(f'x = "{value}"') == f'x = "{value}"'


def test_random_ones_are_never_taken_for_handwritten():
    assert not any(uuids.is_public(str(uuid.uuid4())) or uuids.is_replaced(str(uuid.uuid4())) for _ in range(60_000))


@pytest.mark.parametrize("line", [
    f'[ComImport, Guid("{U}"), InterfaceType(1)]', f'[ComImport]\n[Guid("{U}")]\ninterface IA {{', f'[Guid("{U}"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown), ComImport]',
    f'<ComImport(), Guid("{U}")>', f'[<ComImport; Guid("{U}")>]', f'[GeneratedComInterface, Guid("{U}")]', f'[ComImport]\n[System.Runtime.InteropServices.Guid("{U}")]', f'MIDL_INTERFACE("{U}")', f'struct __declspec(uuid("{U}")) A;', f'Project("{{{U}}}") = "A", "A.csproj"',
    f"<ProjectTypeGuids>{{{U}}};{{{U}}}</ProjectTypeGuids>", f'<supportedOS Id="{{{U}}}" />',
])
def test_the_number_of_a_type_of_others_stays(line):
    assert scrub(line) == line


@pytest.mark.parametrize("line", [
    f'var t = new Guid("{U}");', f'tenantId: "{U}"', f'ymaps?apikey={U}&lang=ru', f'Project("{{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}}") = "A", "A.csproj", "{{{U}}}"', f"api_id={U}",
    f'[Guid(Ids.A)] class B {{ string t = "{U}"; }}', f"/v1/{U}/items", f"id: {U}\n", f'tenant = uuid.UUID("{U}")', f"TENANT_ID = UUID('{U}')", f'const id = uuid("{U}")', f"SELECT uuid('{U}')",
    f'Guid[] ids = [new Guid("{U}"), new Guid("{U}")];', f"// interface\\{U}", f'[assembly: Guid("{U}")]', f'[Guid("{U}")]\npublic class Own', f"HKCR,CLSID\\{{{U}}}", f"user_{U}", f"%22{U}%22",
    f"%7B{U}%7D", f"%252F{U}", f'"\\u0022{U}\\u0022"', f"'\\x22{U}'", f"{U}_2", f"a-{U}",
])
def test_the_rest_is_replaced_in_place(line):
    out = scrub(line)
    assert U not in out and uuids.replace(U, b"salt") in out and re.sub(re.escape(uuids.replace(U, b"salt")), U, out) == line


def test_the_network_card_of_a_machine_of_today_goes():
    for value in ("3f2a9c1e-7b4d-11ec-9a3b-00c04f8d2e17", "3f2a9c1e-7b4d-11e8-9a3b-00a0c98d2e17"):
        assert scrub(value) != value
    assert scrub("20D04FE0-3AEA-1069-A2D8-08002B30309D") == "20D04FE0-3AEA-1069-A2D8-08002B30309D"


def test_digits_of_a_uuid_are_no_phone():
    value = "c9d27f0e-8912-4555-8123-4567f1628a95"
    assert UUID_RE.fullmatch(scrub(value).strip())


def test_a_uuid_in_a_path_stays_in_the_text(tmp_path):
    from repo_sanitizer.steps.history_rewrite import _uuids_in_paths
    env = {**os.environ, "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@b.c", "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@b.c"}
    git = lambda *a: subprocess.run(["git", "-C", str(tmp_path), *a], check=True, capture_output=True, env=env)
    git("init", "-q", "-b", "main"); (tmp_path / "img").mkdir(); (tmp_path / "img" / f"{U.upper()}.txt").write_text("x")
    git("add", "-A"); git("commit", "-qm", "a"); git("rm", "-q", "-r", "img"); (tmp_path / "b").write_text("y"); git("add", "-A"); git("commit", "-qm", "b")
    keep = _uuids_in_paths(str(tmp_path))
    assert keep == {U} and _uuids_in_paths(str(tmp_path), lambda p: p.endswith(b".txt")) == set()
    text = f"img/{U}.txt {U.upper()}"
    assert scrub(text, keep_uuids=sorted(keep)) == text


def test_the_detector_reports_what_the_scrubber_would_still_replace():
    from repo_sanitizer.detectors.base import ScanTarget
    from repo_sanitizer.detectors.regex_pii import RegexPIIDetector
    from repo_sanitizer.rulepack import PIIPattern
    d = RegexPIIDetector([PIIPattern("uuid", re.compile(PAT), "DICTIONARY", "LOW")])
    found = lambda text: [f.matched_value for f in d.detect(ScanTarget(file_path="a.cs", content=text))]
    assert found(f"é {U}") == [U] and not found(scrub(f"é {U}")) and not found('"00000000-0000-0000-0000-000000000000"')
    assert not found(f'éé [ComImport, Guid("{U}")]') and found(f'[Guid("{U}")]') == [U]
    d.path_uuids = {U}
    assert not found(U.upper())


def test_a_branch_named_by_a_uuid(monkeypatch):
    from types import SimpleNamespace as NS
    from repo_sanitizer.rulepack import PIIPattern
    from repo_sanitizer.steps import gate
    other = str(uuid.uuid4()); names = [f"fix/{uuids.replace(U, b'k')}", f"fix/{U}", f"fix/{other}"]
    ctx = NS(rulepack=NS(pii_patterns=[PIIPattern("uuid", re.compile(PAT), "DICTIONARY", "LOW")], dictionaries={}), _path_uuids=frozenset({U}))
    monkeypatch.setattr(gate, "_list_refs", lambda c, p: names)
    assert gate._check_ref_names(ctx) == [f"fix/{other}"]


def test_lines_of_uuids_stay_fast():
    s = scrubber(); data = "".join(f"{uuid.uuid4()}\n" for _ in range(60_000)).encode()
    began = time.perf_counter(); s._scrub_nonbrand(data)
    s._scrub_nonbrand(b"<ProjectTypeGuids>" * 20_000); s._scrub_nonbrand(("[" * 300 + f'"{U}"\n').encode() * 3000)
    s._scrub_nonbrand(f'[a, Guid("{U}")] '.encode() * 20_000)
    assert time.perf_counter() - began < 8
    began = time.perf_counter(); many = scrubber(keep_uuids=[str(uuid.uuid4()) for _ in range(50_000)], scrub_urls=True)
    many._scrub_nonbrand(b"".join(b"https://h%d.example-client.ru/a\n" % n for n in range(5000)))
    assert time.perf_counter() - began < 4, "the UUIDs of paths are no hosts"


HEAD = "%YAML 1.1\n%TAG !u! tag:unity3d.com,2011:\n--- !u!90 &9000000\nAvatar:\n  m_TOS:\n"


@pytest.mark.parametrize("line, stays", [("    4000123456: Root/Hips\n", True), ("    4000123456: \n", True), ("    targetPrefab: 4000123456\n", True),
                                         ("    phone: 4000123456\n", False), ("    4000123456\n", False), ("4000123456: a\n", False),
                                         ("    1: a\n    4000123456: b\n", True), ("  m_Text: 'a\n\n    4000123456: Ivan'\n", False)])
def test_bone_hashes_of_an_avatar_are_ids(line, stays):
    for text in (HEAD + line, (HEAD + line).encode()):
        digits = "4000123456" if isinstance(text, str) else b"4000123456"
        assert in_unity_id_context(text, text.index(digits)) is stays
    assert not in_unity_id_context("a:\n" + line, ("a:\n" + line).index("4000123456"))
