from __future__ import annotations

import json
import logging
import multiprocessing
import os
import subprocess
import tempfile
import threading
import time
from collections import Counter, deque
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from repo_sanitizer.context import RunContext
from repo_sanitizer.detectors.base import Detector, Finding, ScanTarget
from repo_sanitizer.encoding import decode_bytes_detect
from repo_sanitizer.finding_log import FindingReportWriter, FindingTally, history_report_max_rows
from repo_sanitizer.rulepack import Rulepack

if TYPE_CHECKING:
    from repo_sanitizer.detectors.ner import NERDetector

logger = logging.getLogger(__name__)

# --ner-scope all: text blobs per NER inference call (one call for a smaller history, as before); bounds the decoded
# contents held for NER — the old single call kept every decoded blob of the whole history in memory
NER_HISTORY_BATCH = 2000


def build_history_detectors(rulepack: Rulepack) -> list[Detector]:
    """Detectors for history blob scanning (per-blob inner loop).

    SecretsDetector (gitleaks) is excluded: calling it once per blob via
    subprocess would be prohibitively slow for large histories.
    NERDetector is excluded here too — it is run once in batch after the loop
    via ``run_history_blob_scan(ner_detector=...)``.

    Uses the same keep-list / domains-split / variant-expanded brand terms as
    the working-tree ``build_detectors`` so history and working tree agree on
    what is (and is not) a leak. Brand-in-identifier / brand-in-path structural
    passes are working-tree-only (not run over history blobs).
    """
    from repo_sanitizer.detectors.regex_pii import RegexPIIDetector
    from repo_sanitizer.detectors.dictionary import DictionaryDetector
    from repo_sanitizer.detectors.endpoint import EndpointDetector
    from repo_sanitizer.detectors.legal_id import RuLegalIdDetector
    from repo_sanitizer.detectors.requisites import RuRequisitesDetector
    from repo_sanitizer.detectors.wallet import WalletKeyDetector
    from repo_sanitizer.steps.scan import build_brand_terms

    brand_terms, keep = build_brand_terms(rulepack)

    detectors: list[Detector] = []
    if rulepack.pii_patterns:
        detectors.append(RegexPIIDetector(rulepack.pii_patterns, keep=keep))
    detectors.append(RuLegalIdDetector())
    detectors.append(RuRequisitesDetector())      # КПП / accounts / лицевой счёт next to a valid ИНН (2026-09-03)
    detectors.append(WalletKeyDetector())         # seed phrases, 32-byte private keys, ed25519 pairs (2026-12-16)
    if brand_terms:
        detectors.append(DictionaryDetector({"brands": brand_terms}, keep=keep))
    domain_list = rulepack.dictionaries.get("domains", [])
    detectors.append(EndpointDetector(domain_list, keep=keep))
    return detectors


# ---------------------------------------------------------------- parallel scan (RS_HISTORY_SCAN_JOBS, 2026-12-16)
# Opt-in: unset or 1 = the sequential loop. A 1.17 M-blob history (8d69835f) needed ~35 h sequentially for the gate alone.
# The per-blob work is pure (read blob, zones, detectors); with N>1 jobs forked workers take ordered chunks and return a
# per-chunk FindingTally plus the report rows. The parent consumes the chunks IN ORDER, so the tally (first
# representative of every group, value order) and the report bytes equal the sequential scan. NER stays sequential.
_PAR: dict = {}
_PAR_CHUNK = 32
_PAR_MIN_BLOBS = 2000           # a smaller history is scanned faster than a pool of workers starts to pay off

def history_scan_jobs() -> int:
    raw = (os.environ.get("RS_HISTORY_SCAN_JOBS", "") or "").strip()
    try:
        return max(1, int(raw)) if raw else 1
    except ValueError:
        return 1


def _read_blob_target(blob_sha: str, path: str, size) -> "tuple[Optional[ScanTarget], Optional[str]]":
    """(target, None) or (None, skip kind) — the same skip rules as the sequential loop."""
    rulepack: Rulepack = _PAR["rulepack"]
    ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
    if ext in rulepack.binary_deny_extensions or ext in rulepack.binary_allow_extensions:
        return None, "binary"
    if size is not None and size > _PAR["max_bytes"]:
        return None, "large"
    result = subprocess.run(["git", "cat-file", "blob", blob_sha], cwd=_PAR["work_dir"], capture_output=True)
    if result.returncode != 0:
        return None, "unreadable"
    raw = result.stdout
    if b"\x00" in raw[:8192]:
        return None, "binary"
    if len(raw) > _PAR["max_bytes"]:
        return None, "large"
    content, _enc = decode_bytes_detect(raw)
    zones = None
    if Path(path).suffix.lower() in _PAR["code_ext"]:
        zones = _PAR["ts"].extract_zones(path, content)
        if zones is None and rulepack.extractor.fallback_enabled:
            zones = _PAR["fb"].extract_zones(content)
    return ScanTarget(file_path=f"<history:{blob_sha[:8]}/{path}>", content=content, zones=zones), None


def _die_with_parent(parent: int) -> None:
    """Pool initializer: a worker whose parent was killed blocks on the call queue forever, holding its memory."""
    def watch() -> None:
        while os.getppid() == parent:
            time.sleep(2)
        os._exit(1)
    threading.Thread(target=watch, daemon=True).start()


def _scan_chunk(chunk: list, want_rows: bool) -> tuple:
    tally = FindingTally()
    rows: list = []
    dropped: Counter = Counter()            # (category, detector) of rows not returned (cap already reached)
    skipped: Counter = Counter()
    times: Counter = Counter()
    for blob_sha, path, size in chunk:
        target, skip = _read_blob_target(blob_sha, path, size)
        if target is None:
            skipped[skip] += 1
            continue
        for detector in _PAR["detectors"]:
            name = type(detector).__name__
            t0 = time.perf_counter()
            try:
                for f in detector.detect(target):
                    f.compute_hash(_PAR["salt"])
                    tally.add(f)
                    row = f.to_report()
                    if want_rows or row.get("category") == "SECRET":
                        rows.append(row)
                    else:
                        dropped[(row.get("category", ""), row.get("detector", ""))] += 1
            except Exception as e:
                logger.debug("Detector %s failed on blob %s: %s", name, blob_sha[:8], e)
            finally:
                times[name] += time.perf_counter() - t0
    return tally, rows, dropped, skipped, times


def _run_parallel(ctx: RunContext, detectors: list, blobs: list, report: FindingReportWriter, tally: FindingTally,
                  jobs: int, ts_extractor, fb_extractor, code_ext, max_bytes: int, detector_times: dict) -> tuple[int, int]:
    _PAR.update(rulepack=ctx.rulepack, work_dir=str(ctx.work_dir), salt=ctx.salt, detectors=detectors,
                ts=ts_extractor, fb=fb_extractor, code_ext=code_ext, max_bytes=max_bytes)
    chunks = [blobs[i:i + _PAR_CHUNK] for i in range(0, len(blobs), _PAR_CHUNK)]
    logger.info("history blob scan: %d blobs in %d chunks, %d parallel jobs", len(blobs), len(chunks), jobs)
    skipped: Counter = Counter()
    t0 = time.perf_counter()
    t_last = t0
    done_blobs = 0
    mp = multiprocessing.get_context("fork")
    pool = ProcessPoolExecutor(max_workers=jobs, mp_context=mp, initializer=_die_with_parent, initargs=(os.getpid(),))
    try:
        pending: deque = deque()
        nxt = 0
        broken = False
        while nxt < len(chunks) or pending:
            while not broken and nxt < len(chunks) and len(pending) < jobs * 3:
                cap_open = report.max_rows is None or report.rows < report.max_rows
                try:
                    pending.append((chunks[nxt], cap_open, pool.submit(_scan_chunk, chunks[nxt], cap_open)))
                except BrokenProcessPool:
                    broken = True
                    break
                nxt += 1
            if pending:
                chunk, cap_open, fut = pending.popleft()
            else:                                           # the pool is gone: the rest of the history, one chunk at a time
                chunk, cap_open, fut = chunks[nxt], True, None
                nxt += 1
            n = len(chunk)
            try:
                result = fut.result() if fut is not None else _scan_chunk(chunk, cap_open)
            except BrokenProcessPool:
                # a worker was killed (out of memory): every pending chunk is lost with it. The chunks are consumed in order,
                # so scanning the lost ones here gives the same report — slower, never shorter
                if not broken:
                    logger.warning("history blob scan: a parallel worker died; the remaining blobs are scanned sequentially")
                broken = True
                result = _scan_chunk(chunk, cap_open)
            ctally, rows, dropped, cskip, ctimes = result
            tally.extend(ctally)
            for row in rows:
                report.write_row(row)
            for (cat, det), k in dropped.items():
                report.total += k
                report.omitted += k
                report._omitted_by_category[cat] += k
                report._omitted_by_detector[det] += k
            skipped.update(cskip)
            for name, secs in ctimes.items():
                detector_times[name] = detector_times.get(name, 0.0) + secs
            done_blobs += n
            now = time.perf_counter()
            if now - t_last >= 60 or done_blobs == len(blobs):
                t_last = now
                el = now - t0
                eta = el / max(1, done_blobs) * (len(blobs) - done_blobs)
                logger.info("history blob scan: %d/%d blobs (%d%%), %dm elapsed, ~%dm left [%d jobs]",
                            done_blobs, len(blobs), 100 * done_blobs // max(1, len(blobs)), int(el // 60), int(eta // 60), jobs)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
        _PAR.clear()
    return skipped["binary"], skipped["large"]


def run_history_blob_scan(
    ctx: RunContext,
    detectors: list[Detector],
    report_name: str = "history_blob_scan_pre.json",
    ner_detector: Optional["NERDetector"] = None,
) -> FindingTally:
    """Scan file contents of every unique blob reachable from any branch or tag.

    ``detectors`` runs per-blob (fast, subprocess-free detectors only).
    ``ner_detector``, when provided, is applied in batched inference calls of
    ``NER_HISTORY_BATCH`` blobs (one call for a history below that), after the
    per-blob loop has seen them.

    Bounded memory (2026-12-12): the findings are never held as a list. Each
    finding is streamed to the report as it is found and folded into a
    ``FindingTally`` (counts + the distinct values later steps read, see
    ``repo_sanitizer.finding_log``); a blob above ``max_file_mb`` is skipped from
    its size, without reading it. A data-heavy history (8d69835f, ~1000 findings
    per blob) used to grow ~0.5 MB RSS per blob and was OOM-killed at 19 GiB.
    """
    rulepack: Rulepack = ctx.rulepack
    work_dir = ctx.work_dir

    # Zone-aware history scanning: mirror the working-tree path (steps/scan.py) so a
    # zone-restricted detector (Endpoint / Dictionary / RegexPII) behaves IDENTICALLY
    # over history blobs and the working tree. Without zones, a CODE identifier that
    # collides with a domain-list word (e.g. `restTemplate.exchange` vs the `exchange`
    # domains.txt entry) or a brand term gets matched OUTSIDE any string/comment zone
    # and rewritten across all of history — breaking the delivered HEAD build — while
    # the working-tree scan (zoned) never flagged it. CODE blobs get tree-sitter zones
    # (regex fallback when no grammar); non-code blobs stay zone-less (scan everywhere),
    # exactly as the working tree does.
    from repo_sanitizer.extractors.fallback import FallbackExtractor
    from repo_sanitizer.extractors.treesitter import TreeSitterExtractor
    from repo_sanitizer.steps.inventory import CODE_EXTENSIONS

    ts_extractor = TreeSitterExtractor(rulepack.extractor)
    fb_extractor = FallbackExtractor(rulepack.extractor.fallback_comment_patterns)

    blobs = _collect_all_blobs(work_dir, with_sizes=True)
    logger.info("Scanning %d blobs...", len(blobs))

    tally = FindingTally()
    report = FindingReportWriter(ctx.artifacts_dir / report_name, max_rows=history_report_max_rows())
    max_bytes = rulepack.max_file_mb * 1024 * 1024
    detector_times: dict[str, float] = {type(d).__name__: 0.0 for d in detectors}
    if ner_detector is not None:
        detector_times["NERDetector"] = 0.0
    skipped_binary = 0
    skipped_large = 0
    ner_targets: list[ScanTarget] = []
    # NER rows go AFTER every per-blob row in the report (the order of the old single batch call): spool them
    ner_spool = tempfile.TemporaryFile("w+", encoding="utf-8") if ner_detector is not None else None

    def _ner_flush() -> None:
        if not ner_targets:
            return
        logger.info("Running NER on %d history blobs...", len(ner_targets))
        t0 = time.perf_counter()
        try:
            ner_findings = ner_detector.detect_batch(ner_targets)
            for f in ner_findings:
                f.compute_hash(ctx.salt)
                tally.add(f)
                ner_spool.write(json.dumps(f.to_report(), ensure_ascii=False) + "\n")
        except Exception as e:
            logger.warning("NER history blob scan failed: %s", e)
        finally:
            detector_times["NERDetector"] += time.perf_counter() - t0
            ner_targets.clear()

    jobs = history_scan_jobs()
    if jobs > 1 and ner_detector is None and len(blobs) >= _PAR_MIN_BLOBS:
        skipped_binary, skipped_large = _run_parallel(ctx, detectors, blobs, report, tally, jobs, ts_extractor,
                                                      fb_extractor, CODE_EXTENSIONS, max_bytes, detector_times)
        blobs = []                               # the sequential loop below has nothing left to do
    t_scan0 = time.perf_counter()
    t_last_log = t_scan0
    for i, (blob_sha, path, size) in enumerate(blobs, 1):
        # progress every 1000 blobs or 5 minutes: a 4.8k-commit history scans for hours and used to be silent
        now = time.perf_counter()
        if i % 1000 == 0 or now - t_last_log >= 300:
            t_last_log = now
            elapsed = now - t_scan0
            eta = elapsed / i * (len(blobs) - i) if i else 0.0
            logger.info("history blob scan: %d/%d blobs (%d%%), %dm elapsed, ~%dm left",
                        i, len(blobs), 100 * i // max(1, len(blobs)), int(elapsed // 60), int(eta // 60))
        ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""

        # Skip known binary extensions
        if ext in rulepack.binary_deny_extensions or ext in rulepack.binary_allow_extensions:
            skipped_binary += 1
            continue

        # Skip oversized blobs from their size, before reading them: a 840 MB SQL dump used to be read whole into
        # this process only to be skipped (the history rewrite still scrubs it, in bounded chunks — history_ops)
        if size is not None and size > max_bytes:
            skipped_large += 1
            continue

        result = subprocess.run(
            ["git", "cat-file", "blob", blob_sha],
            cwd=str(work_dir),
            capture_output=True,
        )
        if result.returncode != 0:
            continue

        raw = result.stdout

        # Skip binary blobs (null bytes in first 8 KB)
        if b"\x00" in raw[:8192]:
            skipped_binary += 1
            continue

        # Skip oversized blobs
        if len(raw) > max_bytes:
            skipped_large += 1
            continue

        content, _enc = decode_bytes_detect(raw)

        # Compute tree-sitter zones for CODE blobs so zone-restricted detectors only
        # match inside string/comment zones (mirrors the working-tree scan); non-code
        # blobs stay zone-less. See the note at the top of run_history_blob_scan.
        zones = None
        if Path(path).suffix.lower() in CODE_EXTENSIONS:
            zones = ts_extractor.extract_zones(path, content)
            if zones is None and rulepack.extractor.fallback_enabled:
                zones = fb_extractor.extract_zones(content)

        # Use a virtual path that indicates this is a historical blob
        virtual_path = f"<history:{blob_sha[:8]}/{path}>"
        target = ScanTarget(file_path=virtual_path, content=content, zones=zones)

        for detector in detectors:
            t0 = time.perf_counter()
            try:
                findings = detector.detect(target)
                for f in findings:
                    f.compute_hash(ctx.salt)
                    tally.add(f)
                    report.write(f)
            except Exception as e:
                logger.debug(
                    "Detector %s failed on blob %s: %s",
                    type(detector).__name__,
                    blob_sha[:8],
                    e,
                )
            finally:
                detector_times[type(detector).__name__] += time.perf_counter() - t0

        if ner_detector is not None:
            ner_targets.append(target)
            if len(ner_targets) >= NER_HISTORY_BATCH:
                _ner_flush()

    # NER batch pass — the blobs not flushed yet (all of them, for a history below NER_HISTORY_BATCH text blobs)
    if ner_detector is not None:
        _ner_flush()
        ner_spool.seek(0)
        for line in ner_spool:
            report.write_row(json.loads(line))
        ner_spool.close()
    report.close()
    if report.omitted:
        logger.warning("History blob scan '%s': %d findings, report capped at %d rows (RS_HISTORY_REPORT_MAX_ROWS); "
                       "%d rows omitted, summary in %s", report_name, len(tally), report.max_rows, report.omitted,
                       Path(report_name).stem + ".overflow.json")

    scan_key = report_name.removesuffix(".json")
    ctx.timings.setdefault("detectors", {})[scan_key] = {
        k: round(v, 3) for k, v in detector_times.items()
    }
    logger.debug(
        "History blob scan '%s': %d findings in %d groups  (skipped: %d binary, %d oversized)",
        report_name,
        len(tally),
        tally.group_count,
        skipped_binary,
        skipped_large,
    )
    return tally


def _collect_all_blobs(work_dir: Path, with_sizes: bool = False) -> list[tuple]:
    """Return unique (blob_sha, path) pairs reachable from any ref — (blob_sha, path, size) with ``with_sizes``.

    Uses a single git pipeline:
        git rev-list --objects --all
        | git cat-file --batch-check='%(objecttype) %(objectname) %(objectsize) %(rest)'

    This is O(total_objects) and avoids one subprocess call per commit.
    Each unique blob is returned once, even if it appears in many commits.
    The pipe is read line by line (a 1.2 M-blob history no longer holds the
    whole listing as one buffer, its decoded copy and a list of lines at once).
    """
    rev_list = subprocess.Popen(
        ["git", "rev-list", "--objects", "--all"],
        stdout=subprocess.PIPE,
        cwd=str(work_dir),
    )
    cat_file = subprocess.Popen(
        ["git", "cat-file", "--batch-check=%(objecttype) %(objectname) %(objectsize) %(rest)"],
        stdin=rev_list.stdout,
        stdout=subprocess.PIPE,
        cwd=str(work_dir),
    )
    # Allow rev_list to receive SIGPIPE if cat_file exits early
    assert rev_list.stdout is not None
    rev_list.stdout.close()

    seen: set[str] = set()
    blobs: list[tuple] = []

    assert cat_file.stdout is not None
    for raw_line in cat_file.stdout:
        # Format: "blob <sha> <size> <path>" | "tree <sha> <size> <path>" | "commit <sha> <size>"
        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
        parts = line.split(" ", 3)
        if len(parts) == 4 and parts[0] == "blob":
            blob_sha = parts[1]
            path = parts[3].strip()
            if path and blob_sha not in seen:
                seen.add(blob_sha)
                if with_sizes:
                    try:
                        size: Optional[int] = int(parts[2])
                    except ValueError:
                        size = None
                    blobs.append((blob_sha, path, size))
                else:
                    blobs.append((blob_sha, path))
    cat_file.wait()
    rev_list.wait()

    return blobs
