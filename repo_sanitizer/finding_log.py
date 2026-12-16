"""Bounded-memory findings for whole-history scans (2026-12-12).

A history blob scan used to keep every ``Finding`` of the whole history in one list and then build the JSON report in
memory. On a data-heavy history (8d69835f: 1.17 M unique blobs of generated JSON, ~1000 URL / e-mail / uuid findings per
blob) that grew ~0.5 MB RSS per scanned blob and was OOM-killed at 19 GiB after ~49 k blobs. What later steps actually
read from those findings is small:

* the count and the per-category counts (log lines, ``result.json`` summary);
* the gate counts — every gate predicate looks at ``category`` / ``severity`` / ``detector`` only;
* the distinct matched VALUES of a few detectors, which become exact literals for the history rewrite and the branch
  name scrub (``history_rewrite._collect_secret_literals`` / ``_collect_person_literals``,
  ``ref_reconcile._build_ref_scrubber``).

``FindingTally`` keeps exactly that: a count per (detector, category, severity) and, for ``VALUE_DETECTORS`` only, a
count per distinct value — so ten million distinct uuids collapse into one group. Iterating a
tally yields the representatives (one per group), which is what the literal collectors need; anything that COUNTS must
use ``count_matching`` / ``category_counts`` (gate.py and pipeline._finding_summary do).

``FindingReportWriter`` streams the report rows to disk and writes the same bytes as
``json.dumps([f.to_report() for f in findings], indent=2, ensure_ascii=False)``. For the history blob reports it can
stop writing rows after ``max_rows`` (``RS_HISTORY_REPORT_MAX_ROWS``, default 1 000 000 ≈ 330 MB; ``0`` = no cap);
SECRET rows are always written, and the omitted rows are summarised in a ``<report>.overflow.json`` sidecar. Normal
histories stay far below the cap, so their report is byte-identical. Nothing downstream reads the history blob reports
(only ``scan_report_pre.json`` and ``redaction_manifest.json``, which are never capped).
"""
from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional

from repo_sanitizer.detectors.base import Category, Finding

# detectors whose matched VALUES a later step reads (literal collection for the history rewrite and the ref scrubber)
VALUE_DETECTORS: frozenset[str] = frozenset({
    "SecretsDetector", "EndpointDetector", "RuLegalIdDetector", "RuRequisitesDetector", "NERDetector", "WalletKeyDetector",
})

HISTORY_REPORT_MAX_ROWS_DEFAULT = 1_000_000


def history_report_max_rows() -> Optional[int]:
    """Row cap for the history blob scan reports: ``RS_HISTORY_REPORT_MAX_ROWS`` (default 1 000 000; ``0`` = none)."""
    raw = (os.environ.get("RS_HISTORY_REPORT_MAX_ROWS", "") or "").strip().lower()
    if raw in ("0", "none", "off", "unlimited"):
        return None
    try:
        return max(1, int(raw)) if raw else HISTORY_REPORT_MAX_ROWS_DEFAULT
    except ValueError:
        return HISTORY_REPORT_MAX_ROWS_DEFAULT


class FindingTally:
    """Bounded-memory stand-in for the ``list[Finding]`` of a whole-history scan (see the module docstring).

    ``len()`` is the number of findings added; iteration yields one representative per group; ``+`` with a list or
    another tally returns a new tally. Storage: one ``[first Finding, count]`` per (detector, category, severity) for
    detectors whose values nobody reads, and one ``value -> count`` dict entry per distinct value for
    ``VALUE_DETECTORS`` (~100 bytes a value, not a whole Finding); their representatives are built on iteration and
    carry only detector / category / severity / matched_value (path ``<history>``, line and offsets 0)."""

    def __init__(self, findings: Iterable[Finding] = ()) -> None:
        self._total = 0
        self._plain: dict[tuple, list] = {}                 # (detector, category, severity) -> [first Finding, count]
        self._valued: dict[tuple, dict[str, int]] = {}      # (detector, category, severity) -> {value: count}
        self.extend(findings)

    def add(self, f: Finding, count: int = 1) -> None:
        sig = (f.detector, f.category, f.severity)
        if f.detector in VALUE_DETECTORS:
            values = self._valued.get(sig)
            if values is None:
                values = self._valued[sig] = {}
            values[f.matched_value] = values.get(f.matched_value, 0) + count
        else:
            g = self._plain.get(sig)
            if g is None:
                self._plain[sig] = [f, count]
            else:
                g[1] += count
        self._total += count

    def extend(self, findings: Iterable[Finding]) -> None:
        if isinstance(findings, FindingTally):
            for rep, n in findings.groups():
                self.add(rep, n)
            return
        for f in findings:
            self.add(f)

    def groups(self) -> Iterator[tuple[Finding, int]]:
        for rep, n in self._plain.values():
            yield rep, n
        for (det, cat, sev), values in self._valued.items():
            for value, n in values.items():
                yield Finding(det, cat, sev, "<history>", 0, 0, 0, value), n

    def __len__(self) -> int:
        return self._total

    def __bool__(self) -> bool:
        return self._total > 0

    def __iter__(self) -> Iterator[Finding]:
        for rep, _n in self.groups():
            yield rep

    def __add__(self, other: Iterable[Finding]) -> "FindingTally":
        out = FindingTally(self)
        out.extend(other)
        return out

    def __radd__(self, other: Iterable[Finding]) -> "FindingTally":
        out = FindingTally(other)
        out.extend(self)
        return out

    def count_where(self, pred: Callable[[Finding], bool]) -> int:
        """Findings satisfying ``pred`` — evaluated once per (detector, category, severity), so ``pred`` may look at
        those three fields only (every gate predicate does)."""
        total = sum(n for rep, n in self._plain.values() if pred(rep))
        for (det, cat, sev), values in self._valued.items():
            if values and pred(Finding(det, cat, sev, "<history>", 0, 0, 0, next(iter(values)))):
                total += sum(values.values())
        return total

    def category_counts(self) -> Counter:
        c: Counter = Counter()
        for rep, n in self._plain.values():
            c[rep.category] += n
        for (_det, cat, _sev), values in self._valued.items():
            c[cat] += sum(values.values())
        return c

    @property
    def group_count(self) -> int:
        return len(self._plain) + sum(len(v) for v in self._valued.values())


def count_matching(findings: Iterable[Finding], pred: Callable[[Finding], bool]) -> int:
    """How many findings satisfy ``pred`` — a plain list is counted one by one, a ``FindingTally`` by its groups."""
    if isinstance(findings, FindingTally):
        return findings.count_where(pred)
    return sum(1 for f in findings if pred(f))


def category_counts(findings: Iterable[Finding]) -> Counter:
    if isinstance(findings, FindingTally):
        return findings.category_counts()
    return Counter(f.category for f in findings)


class FindingReportWriter:
    """Stream a findings report: the same bytes as ``json.dumps([f.to_report() ...], indent=2, ensure_ascii=False)``.

    ``max_rows`` (None = no cap) stops writing non-SECRET rows once that many rows are written; ``close()`` then
    writes ``<report stem>.overflow.json`` with the totals of what was omitted."""

    def __init__(self, path: Path, max_rows: Optional[int] = None) -> None:
        self.path = Path(path)
        self.max_rows = max_rows
        self.rows = 0
        self.omitted = 0
        self.total = 0
        self._omitted_by_category: Counter = Counter()
        self._omitted_by_detector: Counter = Counter()
        self._fh = open(self.path, "w", encoding="utf-8")

    def write(self, f: Finding) -> None:
        self.write_row(f.to_report())

    def write_row(self, row: dict) -> None:
        self.total += 1
        if self.max_rows is not None and self.rows >= self.max_rows and row.get("category") != Category.SECRET.value:
            self.omitted += 1
            self._omitted_by_category[row.get("category", "")] += 1
            self._omitted_by_detector[row.get("detector", "")] += 1
            return
        text = json.dumps(row, indent=2, ensure_ascii=False)
        self._fh.write(("[\n  " if self.rows == 0 else ",\n  ") + text.replace("\n", "\n  "))
        self.rows += 1

    def close(self) -> None:
        if self._fh.closed:
            return
        self._fh.write("[]" if self.rows == 0 else "\n]")
        self._fh.close()
        if self.omitted:
            sidecar = self.path.with_name(self.path.stem + ".overflow.json")
            sidecar.write_text(json.dumps({
                "report": self.path.name,
                "rows_written": self.rows,
                "rows_omitted": self.omitted,
                "findings_total": self.total,
                "max_rows": self.max_rows,
                "omitted_by_category": dict(sorted(self._omitted_by_category.items())),
                "omitted_by_detector": dict(sorted(self._omitted_by_detector.items())),
                "note": "row cap RS_HISTORY_REPORT_MAX_ROWS reached; SECRET rows are never omitted; counts, gates and "
                        "rewrite literals still use every finding",
            }, indent=2, ensure_ascii=False), encoding="utf-8")

    def __enter__(self) -> "FindingReportWriter":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def write_findings_report(path: Path, findings: Iterable[Finding]) -> None:
    """Uncapped streaming replacement for ``path.write_text(json.dumps([f.to_report() for f in findings], indent=2,
    ensure_ascii=False))`` — same bytes, without the list of dicts and the whole JSON string in memory."""
    with FindingReportWriter(path) as w:
        for f in findings:
            w.write(f)
