from __future__ import annotations

import re

from repo_sanitizer.redaction import uuids
from repo_sanitizer.buildsafe import contains_mask, in_unity_id_context, is_template, is_variable_slot, luhn_ok, parse_endpoint, split_endpoints
from repo_sanitizer.detectors.base import (
    Category,
    Detector,
    Finding,
    ScanTarget,
    Severity,
    line_at,
)
from repo_sanitizer.detectors.endpoint import _is_kept_url_host
from repo_sanitizer.rulepack import PIIPattern

# Connection-string / non-http URL endpoint patterns whose host the scrubber
# KEEPS when it is universal/private/localhost (see history_ops._mask_endpoint_url).
# The detector must agree — else a `redis://localhost` is flagged forever while the
# scrubber correctly leaves it, and the gate never reaches zero. basic_auth_in_url
# is deliberately ABSENT (it always carries credentials → always a leak).
_KEEPABLE_CONN_STRING_NAMES = frozenset({
    "db_connection_postgresql", "db_connection_mysql", "db_connection_mongodb",
    "db_connection_redis", "db_connection_amqp", "jdbc_url",
    "https_url",          # host-only + keep-aware in the scrubber since 2026-09-06: a kept host is left, so don't flag it
})
# every pattern the scrubber routes through Scrubber._mask_endpoint_url: is the string a template, judged by PART
_URL_LIKE_NAMES = _KEEPABLE_CONN_STRING_NAMES | {"internal_corp_url", "basic_auth_in_url"}


def pattern_excluded(globs, file_path: str) -> bool:
    """Is `file_path` covered by one of the pattern's exclude_globs? A history-scan virtual path
    (`<history:abcdef12/icons/x.svg>`) is reduced to its real path first; each glob is matched against the
    full path and the basename, case-insensitively (2026-09-05: ipv4 inside SVG path data, 15e13bdb)."""
    import fnmatch
    path = file_path or ""
    if path.startswith("<history:"):
        path = path[len("<history:"):].rstrip(">")
        path = path.split("/", 1)[1] if "/" in path else path
    low = path.lower()
    base = low.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(low, g.lower()) or fnmatch.fnmatch(base, g.lower()) for g in globs)


class RegexPIIDetector(Detector):
    """Detect PII using regex patterns from rulepack."""

    def __init__(self, patterns: list[PIIPattern], keep: set[str] | None = None) -> None:
        self.patterns = patterns
        self.keep = keep or set()
        self.path_uuids: "set[str] | frozenset[str]" = frozenset()

    @staticmethod
    def _bytes_at(text: str, start: int, end: int) -> tuple[int, int]:
        at = len(text[max(0, start - 360):start].encode("utf-8", "replace"))
        return at, at + end - start

    def detect(self, target: ScanTarget) -> list[Finding]:
        findings = []
        for pat in self.patterns:
            if pat.exclude_globs and pattern_excluded(pat.exclude_globs, target.file_path):
                continue
            for m in pat.pattern.finditer(target.content):
                start, end = m.start(), m.end()
                if not self._in_zones(target, start, end):
                    continue
                value = m.group()
                if pat.name == "uuid" and (uuids.is_settled(value, self.path_uuids)
                                           or uuids.names_a_type(target.content[max(0, start - 360):end + 200].encode("utf-8", "replace"), *self._bytes_at(target.content, start, end))):
                    continue            # what redaction/history_ops.py leaves or has replaced by one of the same shape
                # A connection string is judged by part: one masked host says nothing about the next one, one `%s` nothing
                # about the host beside it.
                if pat.name in _URL_LIKE_NAMES:
                    if self._endpoint_is_clean(value, pat.name in _KEEPABLE_CONN_STRING_NAMES):
                        continue
                # Idempotency: a structure-preserving mask keeps the pattern shape (apiKey="REDACTED_<hash>"), so skip a match that
                # is already one of our placeholders — otherwise the pattern re-fires forever and the gate never reaches zero.
                # A format-string / interpolation TEMPLATE (?token={{$t}}) is not a real secret and the scrubber leaves it.
                elif contains_mask(value) or is_template(value):
                    continue
                # `$DB_PASS@db.example.com`: a variable before a public host, left by the scrubber (history_ops._mask_email)
                if pat.name == "email" and target.content[start - 1:start] == "$" and is_variable_slot(value.partition("@")[0]) \
                        and _is_kept_url_host(value.rpartition("@")[2], self.keep):
                    continue
                if in_unity_id_context(target.content, start):
                    continue    # a Unity object id, left alone by the scrubber as well
                # A card-shaped match that fails Luhn is numeric DATA (a float /
                # Unity fileID / model weight), not a card — not masked, not gated.
                if pat.name == "credit_card" and not luhn_ok(value):
                    continue
                line = line_at(target.content, start)
                findings.append(
                    Finding(
                        detector="RegexPIIDetector",
                        category=Category(pat.category)
                        if pat.category in Category.__members__
                        else Category.PII,
                        severity=Severity(pat.severity)
                        if pat.severity in Severity.__members__
                        else Severity.HIGH,
                        file_path=target.file_path,
                        line=line,
                        offset_start=start,
                        offset_end=end,
                        matched_value=m.group(),
                    )
                )
        return findings

    def _endpoint_is_clean(self, value: str, keepable: bool) -> bool:
        """The scrubber's own rule (history_ops._mask_one_endpoint): nothing to report when every endpoint of the match is a bare
        template, already masked, or — for the host-only patterns — points at a host the scrubber keeps. A credential before a
        template host, the second member of a replica set and the real domain behind an interpolation are leaks even when
        another part of the same string is masked."""
        for part in split_endpoints(value):
            ep = parse_endpoint(part)
            if ep is None:
                if not (contains_mask(part) or is_template(part)):
                    return False
                continue
            hosts = [h for h in (part[a:b].strip("[]") for a, b in ep.hosts) if h != "example.invalid" and not h.endswith(".example.invalid")]
            if (ep.secrets and not hosts) or (ep.templated and ep.login_leaks):
                return False
            # basic_auth_in_url is not keepable for its credentials; with references only (`oauth2:$CI_JOB_TOKEN@gitlab.com`) nothing is left
            if hosts and not ((keepable or (ep.templated and not ep.secrets)) and all(_is_kept_url_host(h, self.keep) for h in hosts)):
                return False
        return True

    @staticmethod
    def _in_zones(target: ScanTarget, start: int, end: int) -> bool:
        if not target.is_zoned:
            return True
        return any(z.start <= start and end <= z.end for z in target.zones)
