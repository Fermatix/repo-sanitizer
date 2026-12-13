"""Bounded-memory Pass-1 on data-heavy histories (2026-12-12).

8d69835f (1.17 M generated-JSON blobs) grew ~0.5 MB RSS per scanned blob because the history blob scan kept every
finding of the whole history in a list; faa1d264 (840 MB SQL dump) and f583d728 (753 MB plugin log) were OOM-killed in
the filter-repo rewrite, which ran every regex pass over the whole blob at once. These tests pin the replacements:
the streamed findings report (same bytes), the FindingTally (same counts, gates and literal values), and the chunked
scrub of oversized blobs (same bytes as the whole-blob scrub on line-oriented text)."""
from __future__ import annotations

import json
import random
import subprocess
from pathlib import Path

import pytest

import repo_sanitizer.redaction.history_ops as ho
from repo_sanitizer.context import RunContext
from repo_sanitizer.detectors.base import Category, Finding, ScanTarget, Severity
from repo_sanitizer.finding_log import (
    FindingReportWriter,
    FindingTally,
    category_counts,
    count_matching,
    write_findings_report,
)
from repo_sanitizer.rulepack import load_rulepack

RULES_DIR = Path(__file__).parent.parent / "repo_sanitizer" / "rules"
SALT = b"test-salt-12345"
ENV = {"GIT_AUTHOR_NAME": "Dev", "GIT_AUTHOR_EMAIL": "dev@example.com", "GIT_COMMITTER_NAME": "Dev",
       "GIT_COMMITTER_EMAIL": "dev@example.com", "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"}


def _f(det, cat, sev, path, value, line=1, start=0):
    f = Finding(det, cat, sev, path, line, start, start + len(value), value)
    f.compute_hash(SALT)
    return f


FINDINGS = [
    _f("EndpointDetector", Category.ENDPOINT, Severity.MEDIUM, "<history:ab12cd34/π “x”.json>", "git.corp.local"),
    _f("RegexPIIDetector", Category.DICTIONARY, Severity.LOW, "a/b.json", "123e4567-e89b-12d3-a456-000000000001", 2, 5),
    _f("RegexPIIDetector", Category.DICTIONARY, Severity.LOW, "a/b.json", "123e4567-e89b-12d3-a456-000000000002", 3, 9),
    _f("EndpointDetector", Category.ENDPOINT, Severity.MEDIUM, "c\\d\"e", "git.corp.local", 7, 40),
    _f("SecretsDetector", Category.SECRET, Severity.CRITICAL, "s.env", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
    _f("RegexPIIDetector", Category.PII, Severity.HIGH, "p.txt", "ivan@corp.example"),
]


# ── streamed report ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("n", [0, 1, 2, len(FINDINGS)])
def test_report_writer_bytes_equal_json_dumps(tmp_path, n):
    write_findings_report(tmp_path / "r.json", FINDINGS[:n])
    expected = json.dumps([f.to_report() for f in FINDINGS[:n]], indent=2, ensure_ascii=False)
    assert (tmp_path / "r.json").read_text(encoding="utf-8") == expected


def test_report_cap_keeps_secret_rows_and_writes_overflow(tmp_path):
    with FindingReportWriter(tmp_path / "h.json", max_rows=2) as w:
        for f in FINDINGS:
            w.write(f)
    rows = json.loads((tmp_path / "h.json").read_text(encoding="utf-8"))
    assert [r["category"] for r in rows] == ["ENDPOINT", "DICTIONARY", "SECRET"]      # SECRET is never omitted
    over = json.loads((tmp_path / "h.overflow.json").read_text(encoding="utf-8"))
    assert over["rows_written"] == 3 and over["rows_omitted"] == 3 and over["findings_total"] == 6
    assert over["omitted_by_category"] == {"DICTIONARY": 1, "ENDPOINT": 1, "PII": 1}


def test_report_without_cap_has_no_overflow(tmp_path):
    with FindingReportWriter(tmp_path / "h.json") as w:
        for f in FINDINGS:
            w.write(f)
    assert not (tmp_path / "h.overflow.json").exists()


# ── FindingTally ───────────────────────────────────────────────────────────────

def test_tally_counts_and_groups():
    t = FindingTally(FINDINGS)
    assert len(t) == 6 and bool(t) and not FindingTally()
    # the two uuids (RegexPII, value not kept) collapse into one group; the endpoint value is kept and deduplicated
    assert t.group_count == 4
    values = {f.matched_value for f in t if f.detector in ("EndpointDetector", "SecretsDetector")}
    assert values == {"git.corp.local", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"}
    assert category_counts(t) == category_counts(FINDINGS)
    for pred in (lambda f: f.category == Category.ENDPOINT, lambda f: f.category == Category.DICTIONARY,
                 lambda f: f.category == Category.PII and f.severity in (Severity.HIGH, Severity.CRITICAL)):
        assert count_matching(t, pred) == count_matching(FINDINGS, pred)


def test_tally_concatenation_with_lists():
    t = FindingTally(FINDINGS[:3])
    assert isinstance([] + t, FindingTally) and len(FINDINGS[3:] + t) == 6 and len(t + FINDINGS[3:]) == 6
    assert len(t) == 3                                     # + never mutates the operand


def test_gate_counts_a_tally_like_the_list(tmp_path):
    from repo_sanitizer.steps.gate import GATE_DEFINITIONS
    t = FindingTally(FINDINGS)
    for name, g in GATE_DEFINITIONS.items():
        assert count_matching(t, g["check"]) == sum(1 for f in FINDINGS if g["check"](f)), name


# ── history blob scan ──────────────────────────────────────────────────────────

def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=ENV)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "work"; repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    for i in range(5):
        (repo / f"data_{i}.json").write_text(json.dumps(
            [{"url": f"https://git.corp-internal.ru/p/{i}/{k}", "mail": f"u{k}@corp-internal.ru"} for k in range(30)]))
        _git(repo, "add", "-A"); _git(repo, "commit", "-q", "-m", f"c{i}")
    (repo / "big.log").write_text("contact admin@corp-internal.ru\n" * 40000)      # ~1.2 MB, above max_file_mb=1
    _git(repo, "add", "-A"); _git(repo, "commit", "-q", "-m", "big")
    return repo


def _ctx(tmp_path, repo):
    rp = load_rulepack(RULES_DIR)
    rp.max_file_mb = 1
    art = tmp_path / "artifacts"; art.mkdir(exist_ok=True)
    return RunContext(salt=SALT, work_dir=repo, out_dir=tmp_path / "out", artifacts_dir=art,
                      rulepack_path=RULES_DIR, rulepack=rp)


def test_history_blob_scan_returns_tally_matching_report(tmp_path):
    from repo_sanitizer.steps.history_blob_scan import build_history_detectors, run_history_blob_scan
    repo = _repo(tmp_path)
    ctx = _ctx(tmp_path, repo)
    tally = run_history_blob_scan(ctx, build_history_detectors(ctx.rulepack), "history_blob_scan_pre.json")
    rows = json.loads((ctx.artifacts_dir / "history_blob_scan_pre.json").read_text(encoding="utf-8"))
    assert isinstance(tally, FindingTally) and len(tally) == len(rows) > 0
    assert category_counts(tally)["PII"] == sum(1 for r in rows if r["category"] == "PII")
    assert not any("big.log" in r["file_path"] for r in rows)        # oversized: skipped from its size
    assert {f.matched_value for f in tally if f.detector == "EndpointDetector"} >= {"git.corp-internal.ru"}


class _FakeNER:
    """detect_batch stand-in: one PII finding per target, in target order."""

    def __init__(self):
        self.calls = []

    def detect_batch(self, targets):
        self.calls.append(len(targets))
        return [Finding("NERDetector", Category.PII, Severity.HIGH, t.file_path, 1, 0, 4, "Ivan Petrov") for t in targets]


def test_ner_history_batches_keep_rows_after_blob_rows(tmp_path, monkeypatch):
    import repo_sanitizer.steps.history_blob_scan as hbs
    monkeypatch.setattr(hbs, "NER_HISTORY_BATCH", 2)
    repo = _repo(tmp_path)
    ctx = _ctx(tmp_path, repo)
    ner = _FakeNER()
    tally = hbs.run_history_blob_scan(ctx, hbs.build_history_detectors(ctx.rulepack), "h.json", ner_detector=ner)
    rows = json.loads((ctx.artifacts_dir / "h.json").read_text(encoding="utf-8"))
    kinds = [r["detector"] == "NERDetector" for r in rows]
    first_ner = kinds.index(True)
    assert all(kinds[first_ner:]) and not any(kinds[:first_ner])       # every NER row after every per-blob row
    assert ner.calls and max(ner.calls) <= 2 and sum(ner.calls) == sum(kinds)
    assert len(tally) == len(rows)


# ── chunked scrub of oversized blobs ───────────────────────────────────────────

PEM = ("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAx" + "A" * 60 + "\n" + "B" * 64
       + "\n-----END RSA PRIVATE KEY-----")


def _scrubber(monkeypatch, threshold_mb: str, target: int | None = None, extra_defs=()):
    monkeypatch.setenv("RS_SCRUB_CHUNK_MB", threshold_mb)
    rp = load_rulepack(RULES_DIR)
    defs = [(p.name, p.pattern.pattern, list(p.exclude_globs)) for p in rp.pii_patterns] + list(extra_defs)
    sc = ho.Scrubber(SALT, pii_pattern_defs=defs, secret_literals=["S3cr3tPass1234", PEM],
                     person_literals=["Иванов Иван", "Petrov"], scrub_public_ips=True, scrub_urls=True,
                     blank_raster_images=True)
    if target:
        sc._chunk_target = target
    return sc


def _text(seed: int, size: int) -> bytes:
    rnd = random.Random(seed)
    lines = [
        "ERROR request to https://erp.corp-internal.ru/api/orders/{n} failed from {ip}: timeout\n",
        "WARN cannot deliver to manager{n}@corp-internal.ru (Иванов Иван Иванович), phone +7 (912) 345-67-{a:02d}\n",
        "INFO jdbc:postgresql://db-prod.corp.local:5432/shop?user=shop password=S3cr3tPass1234\n",
        "  apiKey = \"AKIA{n:016d}\"\n",
        "token=ghp_" + "x" * 36 + " card 4111 1111 1111 1111\n",
        "<img src=\"data:image/png;base64,iVBORw0KGgo" + "A" * 300 + "\">\n",
        PEM + "\n",
        "password =\n  \"multi-line-secret-{n}\"\n",
        "Petrov: see http://10.0.0.5/x and 2001:db8::1 and 8.8.8.8\n",
    ]
    out, total, n = [], 0, 0
    while total < size:
        n += 1
        s = rnd.choice(lines).format(n=n, a=n % 100, ip=f"{11 + n % 180}.{n % 256}.{(n >> 8) % 256}.{1 + n % 250}")
        if rnd.random() < 0.002:      # a giant line (no newline for 4+ chunks) → separator cuts inside it
            s = s.rstrip("\n") + " " + "lorem ipsum, " * rnd.randrange(1, 25_000) + "tail@corp-internal.ru\n"
        b = s.encode("utf-8")
        out.append(b); total += len(b)
    return b"".join(out)


@pytest.mark.parametrize("seed,target", [(1, 64 * 1024), (2, 16 * 1024)])
def test_chunked_scrub_equals_whole_blob_scrub(monkeypatch, seed, target):
    data = _text(seed, 3 * 1024 * 1024)
    whole = _scrubber(monkeypatch, "0").scrub_bytes(data)
    sc = _scrubber(monkeypatch, "1", target)
    chunked = sc.scrub_bytes(data)
    assert sc._chunked["blobs"] == 1 and sc._chunked["chunks"] > 10
    assert whole != data and chunked == whole


def test_chunked_scrub_cp1251_blob(monkeypatch):
    data = ("Иванов Иван, ИНН 7707083893, mail ivan@corp-internal.ru\n" * 60000).encode("cp1251")
    whole = _scrubber(monkeypatch, "0").scrub_bytes(data)
    chunked = _scrubber(monkeypatch, "1", 64 * 1024).scrub_bytes(data)
    assert chunked == whole and "Иванов Иван".encode("cp1251") not in chunked


def test_chunked_scrub_svg_decision_is_whole_blob(monkeypatch):
    svg_ip = [("ipv4_svg_test", r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", ["*.svg"])]
    head = b'<?xml version="1.0"?>\n<svg xmlns="http://www.w3.org/2000/svg">\n'
    body = b'<path d="M 11.2.3.4 L 52.14.226.9"/>\n' * 30000
    data = head + body + b"</svg>\n"
    whole = _scrubber(monkeypatch, "0", extra_defs=svg_ip).scrub_bytes(data)
    chunked = _scrubber(monkeypatch, "1", 64 * 1024, extra_defs=svg_ip).scrub_bytes(data)
    assert chunked == whole


def test_cut_never_splits_a_multiline_match(monkeypatch):
    sc = _scrubber(monkeypatch, "1", 4096)
    sc._prepare_cut_patterns()
    filler = b"x" * 1000 + b"\n"
    data = filler * 10 + PEM.encode() + b"\n" + filler * 10
    pem_at = len(filler) * 10
    inside = pem_at + data[pem_at:].index(b"\n") + 1
    assert sc._straddle_end(data, inside) == pem_at + len(PEM)
    assert sc._safe_cut(data, pem_at + 1, len(data)) == pem_at + len(PEM) + 1
    grouped = filler * 5 + b'  password =\n  "multi-line-secret-1"\n' + filler * 5
    assert sc._straddle_end(grouped, len(filler) * 5 + len(b"  password =\n")) is not None


def test_threshold_routes_and_binary_untouched(monkeypatch):
    sc = _scrubber(monkeypatch, "1")
    called = []
    monkeypatch.setattr(sc, "_scrub_chunked", lambda d: called.append(len(d)) or d)
    small = b"mail ivan@corp-internal.ru\n" * 1000
    sc.scrub_bytes(small)
    assert not called                                         # at or below the threshold: the old whole-blob path
    big = b"mail ivan@corp-internal.ru\n" * 50000
    sc.scrub_bytes(big)
    assert called == [len(big)]
    binary = b"\x00\xff\xfe" * 600000                         # NUL head + invalid UTF-8: binary, never scrubbed
    assert sc.scrub_bytes(binary) is binary
    off = _scrubber(monkeypatch, "0")
    assert off._chunk_threshold == 0


def test_decodes_as_text_large_blob():
    ok = "я".encode("utf-8") * (9 * 1024 * 1024)               # 18 MB, crosses the 16 MB step inside a character
    assert ho._decodes_as_text(ok) is True
    assert ho._decodes_as_text(ok[:-1]) is False               # truncated final character
    assert ho._decodes_as_text(b"a" * (17 * 1024 * 1024) + b"\xff") is False


def test_chunk_report_line(monkeypatch):
    sc = _scrubber(monkeypatch, "1", 64 * 1024)
    assert "0 text blob(s)" in sc.chunk_report()
    sc.scrub_bytes(b"mail ivan@corp-internal.ru\n" * 50000)
    assert "1 text blob(s) above 1 MB" in sc.chunk_report()


def test_chunking_error_falls_back_to_whole_blob_scrub(monkeypatch):
    """The legacy blob callback swallows exceptions and keeps the ORIGINAL bytes: a chunking bug must never ship an
    oversized blob unscrubbed — it falls back to the whole-blob scrub."""
    data = b"mail ivan@corp-internal.ru\n" * 50000
    whole = _scrubber(monkeypatch, "0").scrub_bytes(data)
    sc = _scrubber(monkeypatch, "1", 64 * 1024)

    def boom(_data):
        raise RuntimeError("synthetic chunking bug")

    monkeypatch.setattr(sc, "_chunk_spans", boom)
    assert sc.scrub_bytes(data) == whole != data
    assert sc._chunked.get("failed") == 1 and "1 fell back to the whole-blob scrub" in sc.chunk_report()
