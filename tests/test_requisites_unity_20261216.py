"""37516fcb (2026-12-16): ids of a Unity scene are not requisites, a real record is found as before, and a scene with 100,000 ids is
scanned in linear time."""
import random
import time

from repo_sanitizer.detectors.base import ScanTarget
from repo_sanitizer.detectors.legal_id import is_valid_ru_legal_id
from repo_sanitizer.detectors.requisites import WINDOW, RuRequisitesDetector

HEAD = "%YAML 1.1\n%TAG !u! tag:unity3d.com,2011:\n"
INN = "7707083893"


def found(text):
    return [f.matched_value for f in RuRequisitesDetector().detect(ScanTarget(file_path="a", content=text))]


def test_scene_ids_are_not_requisites():
    assert is_valid_ru_legal_id("1655123453")
    text = HEAD + "--- !u!1 &1655123453\nGameObject:\n  - component: {fileID: 123456789}\n  m_Father: {fileID: 987654321}\n  m_Other: 123456789\n"
    assert found(text) == []


def test_a_record_inside_a_scene_is_still_found():
    text = HEAD + f"--- !u!1 &1655123453\nMonoBehaviour:\n  m_Script: {{fileID: 123456789}}\n  inn: {INN}\n  code: 770701001\n"
    assert found(text) == ["770701001"]


def test_the_window_is_as_before():
    for d in range(1, WINDOW + 3):
        for text in (f"{INN}" + "\n" * d + "770701001", "770701001" + "\n" * d + INN):
            assert found(text) == (["770701001"] if d <= WINDOW else []), d
    assert found(f"a\n{INN}\n" + "x\n" * 50 + "БИК 044525225\n") == ["044525225"]


def test_many_anchors_are_linear():
    rnd = random.Random(1)
    text = "\n".join(f"v{i} {rnd.randrange(10 ** 9, 10 ** 10)} {rnd.randrange(10 ** 8, 10 ** 9)}" for i in range(100_000))
    t = time.time(); n = len(found(text))
    assert n > 10_000 and time.time() - t < 10
