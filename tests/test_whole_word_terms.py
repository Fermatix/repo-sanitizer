"""`=abcd` in a brand dictionary is a whole word for every gate detector (a 4-letter ticker is not in `reward`, a9a2b0f1)."""
from types import SimpleNamespace

from repo_sanitizer.detectors.base import ScanTarget
from repo_sanitizer.detectors.brand_structural import BrandMatcher
from repo_sanitizer.detectors.dictionary import DictionaryDetector
from repo_sanitizer.steps.scan import build_brand_terms

HIT = ["ward", "WARD token", "x ward.", "ward_id", "my-ward", "wardHeader", "myWard", "ward2"]
MISS = ["reward", "wardrobe", "middleward", "REWARD", "wards"]


def test_whole_word_terms():
    for text in HIT + MISS:
        want = text in HIT
        got = DictionaryDetector({"brands": ["=ward"]}).detect(ScanTarget(file_path="a.txt", content=text))
        assert bool(got) is want and bool(BrandMatcher(["=ward"]).find(text)) is want, text
        assert DictionaryDetector({"brands": ["ward"]}).detect(ScanTarget(file_path="a.txt", content=text)), "a plain term stays a substring"
        for terms in (["=ward", "ward"], ["ward", "=ward"]):
            assert BrandMatcher(terms).find(text), "the plain entry wins"


def test_turkish_dotted_i_does_not_shift_the_offsets():
    for text, want in {"\u0130\u0130\u0130\u0130 ward": True, "\u0130\u0130\u0130\u0130\u0130\u0130 x reward": False}.items():
        assert bool(BrandMatcher(["=ward"]).find(text)) is want
        assert bool(DictionaryDetector({"brands": ["=ward"]}).detect(ScanTarget(file_path="a.txt", content=text))) is want


def test_the_mark_survives_variant_expansion():
    terms, _keep = build_brand_terms(SimpleNamespace(dictionaries={"brands": ["=ward", "Zephyrix"], "keep": []}))
    assert "=ward" in {t.lower() for t in terms} and "ward" not in {t.lower() for t in terms} and "Zephyrix" in terms
    terms, _keep = build_brand_terms(SimpleNamespace(dictionaries={"brands": ["=ward", "ward"], "keep": []}))
    assert "ward" in {t.lower() for t in terms} and "=ward" not in {t.lower() for t in terms}
