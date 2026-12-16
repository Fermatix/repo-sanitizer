"""Seed phrases and private keys of wallets (see ``repo_sanitizer.wallet_keys``). Zone-free: a key in a README is as live as one in code."""
from __future__ import annotations

from repo_sanitizer.detectors.base import Category, Detector, Finding, ScanTarget, Severity, line_at
from repo_sanitizer.wallet_keys import find


class WalletKeyDetector(Detector):
    def detect(self, target: ScanTarget) -> list[Finding]:
        return [Finding(detector="WalletKeyDetector", category=Category.SECRET, severity=Severity.CRITICAL, file_path=target.file_path,
                        line=line_at(target.content, h.start), offset_start=h.start, offset_end=h.end, matched_value=target.content[h.start:h.end])
                for h in find(target.content, target.file_path)]
