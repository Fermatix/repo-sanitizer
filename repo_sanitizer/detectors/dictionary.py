from __future__ import annotations

import ahocorasick

from repo_sanitizer.detectors.base import (
    Category,
    Detector,
    Finding,
    ScanTarget,
    Severity,
    line_at,
    lower_aligned,
    word_bounded,
)


class DictionaryDetector(Detector):
    """Detect corporate dictionary terms using Aho-Corasick.

    ``keep`` is a set of lowercased terms to never flag — used to exempt
    universal public platforms / OSS frameworks / the app's own framework
    (Bitrix, 1C, Yandex, Telegram, …) that would otherwise be over-matched.
    A term written ``=abcd`` counts as a whole word only (a 4-letter ticker is not in `reward`, a9a2b0f1).
    """

    def __init__(
        self,
        dictionaries: dict[str, list[str]],
        keep: set[str] | None = None,
    ) -> None:
        self.keep = keep or set()
        self.automaton = ahocorasick.Automaton()
        self._terms: dict[str, str] = {}
        idx = 0
        for dict_name, terms in dictionaries.items():
            for term in terms:
                if not term:
                    continue
                whole = term.startswith("=")
                term = term.removeprefix("=")
                key = term.lower()
                if not key or key in self.keep or (whole and key in self._terms):     # a plain entry of the same term is wider
                    continue
                self.automaton.add_word(key, (whole, term, dict_name))
                self._terms[key] = dict_name
                idx += 1
        if idx > 0:
            self.automaton.make_automaton()
        self._has_terms = idx > 0

    def detect(self, target: ScanTarget) -> list[Finding]:
        if not self._has_terms:
            return []
        findings = []
        content_lower = lower_aligned(target.content)
        for end_idx, (whole, term, dict_name) in self.automaton.iter(content_lower):
            start = end_idx - len(term) + 1
            end = end_idx + 1
            if whole and not word_bounded(target.content, start, end):
                continue
            if not self._in_zones(target, start, end):
                continue
            original = target.content[start:end]
            line = line_at(target.content, start)
            findings.append(
                Finding(
                    detector="DictionaryDetector",
                    category=Category.DICTIONARY,
                    severity=Severity.HIGH,
                    file_path=target.file_path,
                    line=line,
                    offset_start=start,
                    offset_end=end,
                    matched_value=original,
                )
            )
        return findings

    @staticmethod
    def _in_zones(target: ScanTarget, start: int, end: int) -> bool:
        if not target.is_zoned:
            return True
        return any(z.start <= start and end <= z.end for z in target.zones)
