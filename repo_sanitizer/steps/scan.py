from __future__ import annotations

import logging
import time
from pathlib import Path

from repo_sanitizer.context import FileAction, FileCategory, RunContext
from repo_sanitizer.detectors.base import Detector, Finding, ScanTarget, Zone
from repo_sanitizer.encoding import read_text_detect
from repo_sanitizer.extractors.fallback import FallbackExtractor
from repo_sanitizer.extractors.treesitter import TreeSitterExtractor, check_grammar_packages
from repo_sanitizer.finding_log import write_findings_report
from repo_sanitizer.rulepack import Rulepack

logger = logging.getLogger(__name__)


# Dictionary keys that are NOT brand terms: the keep-list (allowlist) and the
# domains list (fed to EndpointDetector only — feeding bare hostnames like
# `mail`/`admin`/`jira` to the brand matcher floods it with substring matches).
_NON_BRAND_DICTS = ("keep", "domains")


def build_brand_terms(rulepack: Rulepack) -> tuple[list[str], set[str]]:
    """Return (variant-expanded brand terms, lowercased keep-set).

    The brand terms are every dictionary EXCEPT `keep` and `domains`, each run
    through variant expansion (separator / Cyrillic / mojibake forms), deduped,
    with any term that is itself on the keep-list dropped. Single source of
    truth shared by the literal DictionaryDetector and the structural
    path/identifier brand passes. A dictionary line ``=abcd`` (whole word only) keeps its ``=`` on every variant.
    """
    from repo_sanitizer.variants import expand_term

    # Variant-expand the keep-list too, so a kept term's Cyrillic / mojibake /
    # separator forms are also exempt (and so they win over a brand dictionary
    # that lists the same term in another script).
    keep: set[str] = set()
    for term in rulepack.dictionaries.get("keep", []):
        for variant in expand_term(term):
            keep.add(variant.lower())
    out: list[str] = []
    seen: set[str] = set()
    for name, terms in rulepack.dictionaries.items():
        if name in _NON_BRAND_DICTS:
            continue
        for term in sorted(terms, key=lambda t: t.startswith("=")):          # a plain entry of the same word is wider: first
            mark = "=" if term.startswith("=") else ""
            for variant in expand_term(term.removeprefix("=")):
                key = variant.lower()
                if not key or key in keep or key in seen:
                    continue
                seen.add(key)
                out.append(mark + variant)
    return out, keep


def build_detectors(
    rulepack: Rulepack,
    ner_service_url: str | None = None,
    ner_scope: str = "head",
) -> list[Detector]:
    """Build the working-tree detector list.

    ``ner_scope`` controls whether the (expensive) NER model is wired in at all:
    ``"off"`` omits ``NERDetector`` entirely (the model never loads — no download,
    fastest); ``"head"``/``"all"`` append it. WHERE the appended NER detector then
    runs (working tree only vs. also history) is decided by the pipeline, not here.
    """
    from repo_sanitizer.detectors.secrets import SecretsDetector
    from repo_sanitizer.detectors.regex_pii import RegexPIIDetector
    from repo_sanitizer.detectors.dictionary import DictionaryDetector
    from repo_sanitizer.detectors.endpoint import EndpointDetector
    from repo_sanitizer.detectors.legal_id import RuLegalIdDetector
    from repo_sanitizer.detectors.requisites import RuRequisitesDetector
    from repo_sanitizer.detectors.wallet import WalletKeyDetector
    from repo_sanitizer.detectors.ner import NERDetector

    brand_terms, keep = build_brand_terms(rulepack)

    detectors: list[Detector] = []
    detectors.append(SecretsDetector())
    if rulepack.pii_patterns:
        detectors.append(RegexPIIDetector(rulepack.pii_patterns, keep=keep))
    detectors.append(RuLegalIdDetector())
    detectors.append(RuRequisitesDetector())      # КПП / accounts / лицевой счёт next to a valid ИНН (2026-09-03)
    detectors.append(WalletKeyDetector())         # seed phrases, 32-byte private keys, ed25519 pairs (2026-12-16)
    if brand_terms:
        detectors.append(DictionaryDetector({"brands": brand_terms}, keep=keep))
    domain_list = rulepack.dictionaries.get("domains", [])
    detectors.append(EndpointDetector(domain_list, keep=keep))
    if ner_scope != "off":
        if getattr(rulepack.ner, "backend", "hf") == "natasha":
            # Lightweight CPU Russian NER (no torch/GPU). Emits PERSON findings as
            # NERDetector/PII, so the existing person-literal collection + ANON_PER
            # redaction pick them up unchanged.
            from repo_sanitizer.detectors.ner_natasha import NatashaNERDetector
            detectors.append(NatashaNERDetector(keep=keep))
        else:
            detectors.append(NERDetector(rulepack.ner, service_url=ner_service_url, keep=keep))
    return detectors


_FONT_EXTS = frozenset({".otf", ".ttf", ".ttc", ".woff", ".woff2", ".eot"})
_FONT_MAGIC = (b"OTTO", b"\x00\x01\x00\x00", b"true", b"ttcf", b"wOFF", b"wOF2")


def is_font_file(path: Path) -> bool:
    """A font by extension AND content (an .eot carries its magic ``LP`` at offset 34). Four 4 MB .otf files decoded as text held
    one Pass-1 for 2.5 h per tree scan (5abdb99a): glyph tables are one "identifier" of 400k characters. The history scan and
    the rewrite never read fonts either; their name tables are still swept for mapped names (final_sweep, `bin`)."""
    ext = path.suffix.lower()
    if ext not in _FONT_EXTS:
        return False
    try:
        with open(path, "rb") as f:
            head = f.read(36)
    except OSError:
        return False
    return head[34:36] == b"LP" if ext == ".eot" else head.startswith(_FONT_MAGIC)


def _warn_missing_grammars(rulepack: Rulepack) -> None:
    """Log warnings for grammar packages not installed; called once before scan."""
    statuses = check_grammar_packages(rulepack.extractor)
    missing = [s for s in statuses if not s.installed or s.missing_attribute]
    if not missing:
        return
    logger.warning(
        "Some grammar packages are not installed — affected files will use fallback extractor. "
        "Run: repo-sanitizer install-grammars --rulepack <path>"
    )
    for s in missing:
        if not s.installed:
            logger.warning("  ✗ %s (pip install %s)", s.language_id, s.grammar_package)
        else:
            logger.warning(
                "  ✗ %s: package '%s' installed but missing attribute '%s'",
                s.language_id,
                s.grammar_package,
                s.missing_attribute,
            )


def run_scan(
    ctx: RunContext,
    detectors: list[Detector],
    report_name: str = "scan_report_pre.json",
) -> list[Finding]:
    from repo_sanitizer.detectors.brand_structural import (
        BrandMatcher,
        BrandPathDetector,
        BrandStructuralDetector,
    )
    from repo_sanitizer.detectors.secrets import SecretsDetector

    rulepack: Rulepack = ctx.rulepack
    ts_extractor = TreeSitterExtractor(rulepack.extractor)
    fb_extractor = FallbackExtractor(rulepack.extractor.fallback_comment_patterns)

    _warn_missing_grammars(rulepack)

    # Structural brand passes (detection-only; gated, never rewritten — Pass-2
    # owns the coherent rename). Share one automaton built from the same
    # variant-expanded, keep-filtered brand terms as the literal DictionaryDetector.
    brand_terms, keep = build_brand_terms(rulepack)
    brand_matcher = BrandMatcher(brand_terms, keep)
    path_detector = BrandPathDetector(brand_matcher)
    struct_detector = BrandStructuralDetector(brand_matcher)

    all_findings: list[Finding] = []
    detector_times: dict[str, float] = {type(d).__name__: 0.0 for d in detectors}
    detector_times.setdefault("BrandStructuralDetector", 0.0)
    detector_times.setdefault("BrandPathDetector", 0.0)
    # Stats: counts per extractor type for CODE files
    ts_files: list[str] = []
    fallback_files: list[str] = []

    # Batch gitleaks: one scan over a neutral staging tree built from exactly the
    # SCAN set, instead of a subprocess PER FILE (× convergence passes). A
    # detector exposing prescan_tree caches its findings by path; its detect()
    # then serves from the cache (per-file-equivalent — see prescan_tree). On
    # failure we log and leave the cache unset → that detector falls back to
    # per-file. Passing the SCAN-path list (not the raw tree) is what makes the
    # batched scan match the per-file path exactly.
    scan_paths = [i.path for i in ctx.inventory if i.action == FileAction.SCAN]
    for d in detectors:
        if hasattr(d, "prescan_tree"):
            try:
                d.prescan_tree(ctx.work_dir, scan_paths)
            except Exception as e:
                logger.warning("gitleaks tree prescan failed (per-file fallback): %s", e)

    t_scan0 = t_last_log = time.perf_counter()
    fonts_skipped = 0
    for n_done, item in enumerate(i for i in ctx.inventory if i.action == FileAction.SCAN):
        file_path = ctx.work_dir / item.path
        if not file_path.exists():
            continue
        now = time.perf_counter()
        if now - t_last_log >= 300:             # a silent half hour reads as a stall to whoever watches the log
            t_last_log = now
            logger.info("tree scan: %d/%d files, %dm elapsed, now %s", n_done, len(scan_paths), int((now - t_scan0) // 60), item.path)
        if is_font_file(file_path):
            fonts_skipped += 1
            continue

        try:
            content, _enc = read_text_detect(file_path)
        except Exception as e:
            logger.warning("Cannot read %s: %s", item.path, e)
            continue

        zones = None
        used_fallback = False
        if item.category == FileCategory.CODE:
            zones = ts_extractor.extract_zones(item.path, content)
            if zones is None and rulepack.extractor.fallback_enabled:
                zones = fb_extractor.extract_zones(content)
                used_fallback = True
            if zones is not None:
                if used_fallback:
                    fallback_files.append(item.path)
                else:
                    ts_files.append(item.path)

        target = ScanTarget(
            file_path=item.path,
            content=content,
            zones=zones,
        )

        for detector in detectors:
            t0 = time.perf_counter()
            try:
                findings = detector.detect(target)
                for f in findings:
                    f.compute_hash(ctx.salt)
                all_findings.extend(findings)
            except Exception as e:
                # FAIL CLOSED for secret detection: a SecretsDetector failure
                # (gitleaks didn't complete → missing/empty/corrupt report) must
                # NOT be swallowed, or the file ships unscanned for secrets.
                # Abort the run so the operator fixes gitleaks and re-runs; other
                # detectors keep the warn-and-continue behavior.
                if isinstance(detector, SecretsDetector):
                    raise
                logger.warning(
                    "Detector %s failed on %s: %s",
                    type(detector).__name__,
                    item.path,
                    e,
                )
            finally:
                detector_times[type(detector).__name__] += time.perf_counter() - t0

        # Structural brand pass (4b): brands in code identifiers / package
        # declarations. Only over TREE-SITTER zones (real string/comment zones
        # available to exclude — never over the regex fallback, which would
        # miscategorize brands inside string literals). Under the default
        # on_parse_error=fallback a missing grammar yields the regex fallback
        # (used_fallback True) and is skipped here; the scan logs a "grammar
        # packages are not installed" warning — install them
        # (repo-sanitizer install-grammars) for full brand-in-identifier coverage.
        if (
            brand_matcher.has_terms
            and item.category == FileCategory.CODE
            and zones is not None
            and not used_fallback
        ):
            t0 = time.perf_counter()
            try:
                package_spans = ts_extractor.extract_identifier_zones(item.path, content)
                # None = second parse failed / no grammar. Normally unreachable
                # under on_parse_error=fallback (the first parse already
                # succeeded), but REACHABLE under on_parse_error=skip, where a
                # parse failure makes extract_zones return [] (so zones is not
                # None and used_fallback stays False). The guard is load-bearing
                # either way — do not remove it.
                if package_spans is not None:
                    struct_findings = struct_detector.detect(
                        item.path, content, zones, package_spans
                    )
                    for f in struct_findings:
                        f.compute_hash(ctx.salt)
                    all_findings.extend(struct_findings)
            except Exception as e:
                logger.warning("BrandStructuralDetector failed on %s: %s", item.path, e)
            finally:
                detector_times["BrandStructuralDetector"] += time.perf_counter() - t0

    # Path brand pass (4a): brands in file/dir names. Over EVERY inventory item
    # (a brand directory leaks regardless of the file's SCAN/DELETE/SKIP action).
    if brand_matcher.has_terms:
        t0 = time.perf_counter()
        path_findings = path_detector.detect_inventory(ctx.inventory)
        for f in path_findings:
            f.compute_hash(ctx.salt)
        all_findings.extend(path_findings)
        detector_times["BrandPathDetector"] += time.perf_counter() - t0

    if fonts_skipped:
        logger.info("tree scan: %d font file(s) not read as text", fonts_skipped)
    _log_extractor_summary(ts_files, fallback_files)
    scan_key = report_name.removesuffix(".json")
    ctx.timings.setdefault("detectors", {})[scan_key] = {
        k: round(v, 3) for k, v in detector_times.items()
    }

    # streamed (same bytes): the list of row dicts plus the whole JSON string doubled the peak of a 1.4 M-finding
    # working tree (scan_report_pre.json was 107 MB on 8d69835f). Never capped — steps.py reads its SECRET rows.
    write_findings_report(ctx.artifacts_dir / report_name, all_findings)

    logger.debug("Scan '%s': %d findings", report_name, len(all_findings))
    return all_findings


def _log_extractor_summary(ts_files: list[str], fallback_files: list[str]) -> None:
    """Log a summary table of tree-sitter vs fallback coverage."""
    total = len(ts_files) + len(fallback_files)
    if total == 0:
        return

    # Group fallback files by extension to show which languages fell back
    from collections import Counter
    from pathlib import Path as _Path

    fallback_by_ext: Counter = Counter(
        _Path(f).suffix.lower() or "(no ext)" for f in fallback_files
    )

    ts_pct = 100 * len(ts_files) // total if total else 0
    fb_summary = (
        "  Fallback extensions: "
        + ", ".join(f"{ext}×{n}" for ext, n in fallback_by_ext.most_common())
        if fallback_files
        else ""
    )
    logger.debug(
        "Extractor summary: tree-sitter=%d/%d files (%d%%), fallback=%d%s",
        len(ts_files),
        total,
        ts_pct,
        len(fallback_files),
        fb_summary,
    )
