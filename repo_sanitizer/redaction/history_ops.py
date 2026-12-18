"""Pure byte/str scrubbing primitives for the git-history rewrite.

The git-filter-repo callbacks need to run in a separate subprocess (where
``git_filter_repo`` is imported). To keep that logic testable WITHOUT
git-filter-repo installed, the actual transformation lives here as a plain,
importable :class:`Scrubber` plus a few free functions; the generated filter
script (see ``steps/history_rewrite.py``) is a thin wrapper that imports this
module, builds a ``Scrubber`` from repr-injected rulepack data + the salt, and
wires its methods as the filter-repo callbacks.

Two distinct replacement modes:
  * **NON-brand** scrubbing (emails / phones / all rulepack PII patterns /
    gitleaks secret literals) — applied in Pass-1 ``sanitize``. Deterministic,
    salted, idempotent (email mask uses ``@example.invalid`` which the rulepack
    email pattern's ``(?!invalid\\b)`` lookahead refuses to re-match).
  * **brand** scrubbing — applied ONLY in Pass-3 ``apply-map`` from a tiered
    brand map produced by Pass-2 (Claude + codex). Pass-1 leaves brands in place
    (detection-only) so the brand gates stay RED as the Pass-2 worklist.
"""

from __future__ import annotations

import codecs
import csv
import hmac
import io
import ipaddress
import json
import logging
import os
import re
import tempfile
from fnmatch import fnmatch
from pathlib import Path
from typing import Callable, Optional, Union

# Single source of truth for "which IP is worth redacting". endpoint imports only
# stdlib + the lightweight detectors.base, so this is safe to import inside the
# git-filter-repo subprocess (where Scrubber is instantiated).
from repo_sanitizer import wallet_keys
from repo_sanitizer.buildsafe import (
    contains_mask,
    doc_ipv4,
    doc_ipv6,
    fbx_blob,
    in_unity_id_context,
    is_fbx_text,
    in_version_context,
    is_identifier,
    is_template,
    is_variable_slot,
    luhn_ok,
    parse_endpoint,
    split_userinfo,
    split_endpoints,
)
from repo_sanitizer.redaction import uuids
from repo_sanitizer.redaction.key_text import key_end
from repo_sanitizer.detectors.endpoint import (
    IPV4_PATTERN,
    IPV6_PATTERN,
    URL_HOST_PATTERN,
    URL_INTERPOLATION,
    URL_TEMPLATED_HOST_PATTERN,
    _is_kept_url_host,
    _is_public_ip,
)
from repo_sanitizer.detectors.legal_id import is_valid_ru_legal_id
_SVG_DATA_ATTR_B = re.compile(rb"""[\s<](?:d|points|values|keyTimes|keySplines|viewBox)\s*=\s*$""")   # = buildsafe._SVG_DATA_ATTR

logger = logging.getLogger(__name__)

# ── Build-safe routing of PII/secret patterns (by rulepack NAME) ───────────────
# The whole-blob history scrub must never splice a syntactically-invalid token into
# code/config. Three patterns demand structure-preserving handling instead of the
# generic "[name:hash]" marker (which breaks YAML/compose/nginx/JSON and orphans
# format-string args):
#
#  * URL / connection-string patterns → mask only the HOST (keep scheme/port/path),
#    and SKIP format-string templates (amqp://%s:%s@…). Result stays a valid,
#    parseable connection string. (http(s) URLs are already host-masked by the
#    dedicated _scrub_url_hosts_bytes pass, so only the non-http schemes route here.)
_URL_ENDPOINT_NAMES = frozenset({
    "db_connection_postgresql", "db_connection_mysql", "db_connection_mongodb",
    "db_connection_redis", "db_connection_amqp", "jdbc_url",
    # http(s) credential / internal-TLD URLs: also host-masked (keep scheme so
    # nginx proxy_pass / YAML stay valid; userinfo credentials are dropped).
    "internal_corp_url", "basic_auth_in_url",
    # the tracked rulepack's blanket `https_url` (any non-allowlisted http(s) URL): host-only + keep-aware here too,
    # so a client host becomes <hash>.example.invalid with its path intact while public hosts the pattern does not
    # allowlist (phpunit.de schema, php.net docs, YUI licence) stay whole — the blanket REDACTED_HTTPS_URL_… marker
    # broke schema validation, README links and Gemfile sources (954e2780, 602be7b0, 7ea11a64)
    "https_url",
})
#  * Grouped secret patterns whose match wraps the secret VALUE in keyword + quotes
#    (apiKey = "VALUE", AWS_SECRET_ACCESS_KEY=VALUE) → replace ONLY the captured
#    value group, keeping the surrounding declaration intact (and skip templates).
_GROUPED_SECRET_NAMES = frozenset({
    "generic_api_key", "aws_secret_key", "config_assignment_secret",
    # XML credential carriers (Maven settings.xml <password>/<passphrase>/httpHeaders name+value, NuGet.config
    # <add key="ClearTextPassword" value=…>, Ant/Spring <property name=… value=…>): the element/attribute stays, the
    # value becomes REDACTED_<hash> (rulepack 1.5.13 — a cleartext deploy token shipped in every commit of 7d703873).
    "xml_secret_element", "xml_secret_property", "xml_secret_attribute",
    "android_meta_data_secret",   # <meta-data android:name="…API_KEY" android:value="…"/> (1d4ed640)
    "gcp_private_key_id", "gcp_client_id",   # service-account JSON ids next to an already-redacted key (339c3e2a)
    "cli_password",               # sshpass -p / --password= / PGPASSWORD= on a command line (3a3e4a62)
    "oauth_client_id",            # client / app id in clear next to its redacted secret (6ad46232)
    "rpc_node_key",               # https://<node provider>/v3/<key> of a blockchain project (e0980841)
    "braintree_credentials",      # Braintree private / public key / merchant id: bare alphanumerics (9240a8d2)
})
#  * wp_salt (WordPress define('AUTH_KEY', '…') key/salt block, rulepack 1.5.25) → value only, like the grouped
#    secrets, but WITHOUT the template check: a 64-char salt is random punctuation (`{`, `}`, `$`, `%`, `<`) that
#    is_template() reads as a placeholder, so 5 of 8 constants shipped live in 69d097e9 / 0d4692eb.
_RAW_GROUPED_NAMES = frozenset({"wp_salt", "secret_assignment", "phone_ru_keyed"})   # secret_assignment: punctuation-rich passwords are not templates (eee4fbaa); phone_ru_keyed: the key stays (fb91bb8c)
#  * credit_card → mask only if the digit run passes the Luhn checksum; a 16-digit
#    float / Unity fileID / model weight that merely looks card-shaped is left
#    intact (it is numeric DATA, masking it breaks the asset/model/JSON).
_LUHN_NAMES = frozenset({"credit_card"})
#  * secret_url_param ("?token=VALUE") → keep the "?name=" prefix, mask only the value.
#
# Everything else (jwt, aws_access_key_id, github/gitlab/slack/stripe tokens, ssn,
# credit_card, iban, passport_ru, inn_ru, …) is masked to an IDENTIFIER-SAFE token
# "REDACTED_<NAME>_<hash>" (letters/digits/underscore only — a valid bare YAML
# scalar / JSON-string content), never a "[name:hash]" bracket marker.

# A connection string / URL is taken apart by buildsafe.parse_endpoint (userinfo, every literal host, interpolations).


_PRINTF_VERB_RE = re.compile(rb"%[-+0-9.]*[sdvq]\Z")
_URL_INTERPOLATION_B_RE = re.compile(URL_INTERPOLATION.encode())


def hash12(salt: bytes, value: bytes, length: int = 12) -> str:
    """HMAC-SHA256 of ``value`` under ``salt``, hex-truncated (matches replacements.py)."""
    return hmac.new(salt, value, "sha256").hexdigest()[:length]


def _hash12s(salt: bytes, value: str, length: int = 12) -> str:
    """``hash12`` for a str value (utf-8 encoded) — used by the str-mode decoded
    PII pass so its masks match the byte-mode ones for the same value."""
    return hmac.new(salt, value.encode("utf-8"), "sha256").hexdigest()[:length]


_SVG_HEAD_RE = re.compile(rb"<svg[\s>]", re.IGNORECASE)


def _looks_like_svg(data: bytes) -> bool:
    """An SVG document: `<svg` tag within the first 4 KB (after an optional BOM / XML prolog / DOCTYPE / comments)."""
    return _SVG_HEAD_RE.search(data[:4096]) is not None


def _decodes_as_text(data: bytes) -> bool:
    """True if ``data`` decodes as UTF-8 (a NUL is valid UTF-8, so a NUL-bearing
    source file passes; a real binary's invalid byte sequences fail). Tells a
    text-file-with-a-stray-NUL apart from a real binary in the blob callback."""
    if len(data) <= _UTF8_CHECK_STEP:
        try:
            data.decode("utf-8")
            return True
        except UnicodeDecodeError:
            return False
    # same answer without a str of the whole blob (an 840 MB dump decoded whole is up to 3.4 GB of str)
    dec = codecs.getincrementaldecoder("utf-8")("strict")
    mv = memoryview(data)
    try:
        for i in range(0, len(data), _UTF8_CHECK_STEP):
            dec.decode(mv[i:i + _UTF8_CHECK_STEP], final=i + _UTF8_CHECK_STEP >= len(data))
        return True
    except UnicodeDecodeError:
        return False


_UTF8_CHECK_STEP = 16 * 1024 * 1024


# ──────────────────────────────────────────────────────────────────────────────
# Brand map (the Pass-2 → Pass-3 contract)
# ──────────────────────────────────────────────────────────────────────────────
#
# A brand map is a list of rows; each row:
#   pattern        : str   — the matcher (a regex when is_regex, else a literal)
#   replacement    : str   — what to substitute (always treated as a LITERAL,
#                            never a regex template, so backslashes/`\1`/`&` are safe)
#   is_regex       : bool  — default True. Pass-2 compiles its tiers
#                            (substring / word-boundary / CamelCase-only /
#                            context-anchored / case-preserving) into the regex
#                            string here; this module just compiles + applies it.
#   preserve_case  : bool  — default False. When True the replacement adopts the
#                            matched text's case (UPPER / lower / Title).


def load_brand_map(path: Union[str, Path]) -> list[dict]:
    """Load a brand map from JSON (list, or ``{"rules": [...]}``) or CSV.

    CSV header must include ``pattern`` and ``replacement`` (``is_regex`` /
    ``preserve_case`` optional). Rows missing a pattern are skipped.
    """
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    raw_rows: list[dict]
    if p.suffix.lower() == ".json":
        data = json.loads(text)
        if isinstance(data, dict):
            data = data.get("rules", data.get("map", []))
        if not isinstance(data, list):
            raise ValueError(f"Brand map JSON must be a list (or {{'rules': [...]}}): {p}")
        raw_rows = [r for r in data if isinstance(r, dict)]
    else:
        reader = csv.DictReader(io.StringIO(text))
        raw_rows = list(reader)

    rows: list[dict] = []
    for r in raw_rows:
        pattern = (r.get("pattern") or "").strip() if isinstance(r.get("pattern"), str) else r.get("pattern")
        if not pattern:
            continue
        rows.append(
            {
                "pattern": pattern,
                "replacement": r.get("replacement", "") or "",
                "is_regex": _as_bool(r.get("is_regex"), default=True),
                "preserve_case": _as_bool(r.get("preserve_case"), default=False),
                "priority": _as_int(r.get("priority"), default=100),
            }
        )
    # Validate every row compiles NOW so a bad Pass-2 pattern fails loudly here,
    # before any history is touched (compile_brand_map raises on a bad regex).
    compile_brand_map(rows)
    return rows


def _as_bool(value: object, default: bool) -> bool:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "y", "on")


def _as_int(value: object, default: int) -> int:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def compile_brand_map(rows: list[dict]) -> list[tuple[re.Pattern, str, bool]]:
    """Compile brand rows → ``[(compiled, replacement, preserve_case)]``.

    Ordered by ``(priority ASC, pattern-length DESC)``. Within one priority a
    longer brand (``extyl``) is masked before a shorter prefix (``ext``) —
    sequential ``re.sub`` passes, so order matters. ``priority`` (default 100)
    lets a row jump the length sort: a SECRET/PII redaction row given a small
    priority is applied BEFORE any brand substring rule, so a brand pattern that
    is a longer STRING than the secret literal (``(?i)lkka`` vs the password
    ``LKKA1``) can no longer mangle the secret before it is redacted. With every
    row at the default, ordering is identical to the previous length-DESC behavior.
    Literal (``is_regex=False``) patterns get ``re.escape`` + ``IGNORECASE``;
    regex patterns are compiled verbatim (Pass-2 embeds its own ``(?i)`` / ``\\b``).
    A row that fails to compile RAISES ``ValueError`` — silently skipping it would
    let a mapped brand survive in all history while apply-map exits 0.
    """
    compiled: list[tuple[re.Pattern, str, bool]] = []
    for row in sorted(
        rows, key=lambda r: (_as_int(r.get("priority"), 100), -len(r.get("pattern", "")))
    ):
        pattern = row.get("pattern", "")
        if not pattern:
            continue
        try:
            if row.get("is_regex", True):
                rx = re.compile(pattern)
            else:
                rx = re.compile(re.escape(pattern), re.IGNORECASE)
        except re.error as e:
            raise ValueError(f"invalid brand-map regex {pattern!r}: {e}") from e
        compiled.append((rx, row.get("replacement", ""), bool(row.get("preserve_case", False))))
    return compiled


def detect_brand_map_collisions(rows: list[dict]) -> dict[str, list[str]]:
    """Group brand-map rows by their replacement; return only the replacements
    that ≥2 DISTINCT patterns map to (``{replacement: [pattern, ...]}``).

    A collision is the signal for the Pass-2 failure mode where distinct brands
    were collapsed onto one ``acmeN`` placeholder (dup identifiers / consts /
    ``<string name>`` / invalid ``acme1,`` JSON) — things ``json.loads`` cannot
    see. NOT necessarily a bug: a tiered map legitimately reuses one placeholder
    across its own tiers (substring + word-boundary forms of the SAME brand), so
    this is advisory (the caller logs a WARNING, never hard-fails)."""
    by_replacement: dict[str, set[str]] = {}
    for row in rows:
        replacement = (row.get("replacement") or "").strip()
        pattern = row.get("pattern") or ""
        if not replacement or not pattern:
            continue
        by_replacement.setdefault(replacement, set()).add(pattern)
    return {
        repl: sorted(pats)
        for repl, pats in by_replacement.items()
        if len(pats) >= 2
    }


def _match_case(matched: str, replacement: str) -> str:
    """Return ``replacement`` recased to mirror ``matched`` (UPPER/lower/Title)."""
    if not matched or not replacement:
        return replacement
    if matched.isupper():
        return replacement.upper()
    if matched.islower():
        return replacement.lower()
    if matched[:1].isupper() and matched[1:].islower():
        return replacement[:1].upper() + replacement[1:].lower()
    return replacement


def apply_brand_map(text: str, compiled: list[tuple[re.Pattern, str, bool]]) -> str:
    """Apply a compiled brand map to a unicode string."""
    for rx, replacement, preserve in compiled:
        if preserve:
            text = rx.sub(lambda m: _match_case(m.group(0), replacement), text)
        else:
            # function form → replacement is a LITERAL (no regex backref expansion)
            text = rx.sub(lambda m: replacement, text)
    return text


def apply_brand_map_bytes(data: bytes, compiled: list[tuple[re.Pattern, str, bool]]) -> bytes:
    """Apply a compiled brand map to bytes, trying utf-8 then cp1251.

    Brand matching is done on decoded text so ``re.IGNORECASE`` folds Cyrillic
    (Я↔я), which byte-regex IGNORECASE does not. cp1251 is the documented Bitrix
    PHP encoding — without this fallback a brand in a cp1251 blob/path would be
    DETECTED by the (encoding-aware) scan but left in place by the rewrite.
    Genuinely binary blobs fail both decodes (cp1251 rejects undefined bytes like
    0x98) and are returned unchanged; ASCII placeholder replacements re-encode
    cleanly and untouched text round-trips its original encoding.
    """
    if not compiled:
        return data
    for enc in ("utf-8", "cp1251"):
        try:
            text = data.decode(enc)
        except UnicodeDecodeError:
            continue
        return apply_brand_map(text, compiled).encode(enc, errors="replace")
    return data


# ──────────────────────────────────────────────────────────────────────────────
# Oversized blobs: chunked scrub (2026-12-12)
# ──────────────────────────────────────────────────────────────────────────────
#
# Every regex pass over a whole blob makes a full-size copy, the Cyrillic pass decodes it to a str of up to 4 bytes
# per character, and a pass with millions of matches builds a list of millions of pieces: on an 840 MB SQL dump
# (faa1d264) and a 753 MB / 13.7 M-line plugin log (f583d728) the filter-repo process was OOM-killed mid-rewrite
# (git fast-import: "stream ends early", no Python traceback). A text blob above RS_SCRUB_CHUNK_MB (default 32 MB;
# 0 = never chunk) is scrubbed in ~8 MB chunks instead: the SAME transforms, every byte, and the result is spooled
# through an anonymous temp file in the repo's .git dir (RS_SCRUB_SPOOL_DIR overrides; not a tmpfs /tmp), so the
# process holds about twice the blob size instead of many times it.
#
# Policy, documented in docs/troubleshooting.md of lord-of-the-repos:
#   * a chunk ends right after a newline, never inside a line, unless one line runs longer than 4 chunks (a one-line
#     minified dump): then the cut falls on a space / tab / , ; > or, failing that, a character boundary outside an
#     identifier;
#   * a cut point is skipped when any scrub pattern (secret / person literal forms, every PII byte regex, the Cyrillic
#     str patterns, the URL / IP / data-URI patterns, the brand map) matches ACROSS it in a 64 KB window each side, so
#     a multi-line match (a PEM key, `password =\n "…"`, a wrapped base64 data URI) stays in one chunk;
#   * the encoding of the Cyrillic / brand passes is decided per chunk (a mixed utf-8 / cp1251 log gets each part
#     decoded right); whether the blob is SVG and whether it is binary are decided once, on the whole blob;
#   * blobs at or below the threshold take the unchanged whole-blob path, byte for byte.
# A blob is never passed through unscrubbed because of its size.

SCRUB_CHUNK_THRESHOLD_MB_DEFAULT = 32
_SCRUB_CHUNK_TARGET = 8 * 1024 * 1024
_CUT_GUARD = 64 * 1024
_CUT_FALLBACK_SEPS = (b" ", b"\t", b"\r", b",", b";", b">")
_WORDISH = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
_NON_WORD_B = re.compile(rb"[^A-Za-z0-9_]")


def scrub_spool_dir() -> Optional[str]:
    """Where the chunked scrub spools its output: ``RS_SCRUB_SPOOL_DIR``, else the ``.git`` dir of the cwd (the
    filter-repo driver runs inside the repo being rewritten — on disk, unlike a tmpfs ``/tmp`` that would put the
    spooled blob straight back into RAM), else the system temp dir. The file is anonymous (unlinked at once)."""
    env = (os.environ.get("RS_SCRUB_SPOOL_DIR", "") or "").strip()
    if env and os.path.isdir(env):
        return env
    git_dir = os.path.join(os.getcwd(), ".git")
    return git_dir if os.path.isdir(git_dir) else None


def scrub_chunk_threshold() -> int:
    """Bytes above which a blob is scrubbed in chunks: ``RS_SCRUB_CHUNK_MB`` (default 32; ``0`` = never)."""
    raw = (os.environ.get("RS_SCRUB_CHUNK_MB", "") or "").strip().lower()
    if raw in ("0", "none", "off", "never"):
        return 0
    try:
        mb = float(raw) if raw else SCRUB_CHUNK_THRESHOLD_MB_DEFAULT
    except ValueError:
        mb = SCRUB_CHUNK_THRESHOLD_MB_DEFAULT
    return max(1, int(mb * 1024 * 1024))


# ──────────────────────────────────────────────────────────────────────────────
# Scrubber — the filter-repo callback bundle
# ──────────────────────────────────────────────────────────────────────────────

_PHONE_NAMES = ("phone_e164", "phone_ru", "phone")
_PHONE_MASK = b"+0000000000"
_PHONE_MASK_INT = "10000000000"           # an unquoted 11-digit number: a valid integer that no phone pattern matches again
_PHONE_KEYED_NAMES = frozenset({"phone_ru_keyed"})
# grouped patterns whose source is NOT ASCII (`(?:phone|tel|телефон)…(\d{11})`) run on the decoded text, where the whole match
# used to be replaced: `phone: '79991234567'` became `REDACTED_PHONE_RU_KEYED_…'` — the key and the opening quote were gone and the
# file no longer parsed (c7d01b7b: five TypeScript lines at HEAD)
_DECODED_GROUPED = _GROUPED_SECRET_NAMES | _RAW_GROUPED_NAMES


def _literal_mask(salt: bytes, value: str, prefix: str) -> bytes:
    """``<prefix><hash>``; a seed phrase or a 32-byte key becomes another one of the same shape, so `uint256 pk = 0x…;` still compiles."""
    if prefix == "REDACTED_":
        shaped = wallet_keys.same_shape(salt, value)
        if shaped is not None:
            return shaped.encode()
    return (prefix + hash12(salt, value.encode("utf-8"))).encode()


def _literal_repl(salt: bytes, values, prefix: str) -> list[tuple[object, bytes]]:
    """Build (matcher, mask) replacements for literal scrubbing.

    Each value gets a single stable mask ``<prefix><hash(utf-8 value)>``. The
    matcher is:
      * a WORD-BOUNDARIED compiled byte-regex when the value is a bare ASCII
        identifier — so a standalone token is masked but a SUBSTRING of a larger
        identifier is NOT (a literal ``Queue`` must not clobber ``QueueDeclare``,
        ``com`` must not clobber ``components``); this was the dominant
        secret/person-literal build break;
      * else the raw bytes in BOTH utf-8 AND cp1251 forms (a Cyrillic name/secret
        in a cp1251 Bitrix blob would miss a utf-8-only literal), exact-replaced.
    Longest value first so a longer value containing a shorter one is masked first.
    """
    out: list[tuple[object, bytes]] = []
    for v in sorted({s for s in (values or []) if s}, key=len, reverse=True):
        mask = _literal_mask(salt, v, prefix)
        if v.isdigit():
            # a legal id / account number (RuLegalIdDetector, RuRequisitesDetector): DIGIT-boundaried, or the
            # ИНН 7707083893 masks the head of the unrelated order number 77070838930000 → "REDACTED_…0000"
            # (caught by the lord-of-the-repos selftest decoy, 2026-09-03)
            out.append((re.compile(rb"(?<!\d)" + re.escape(v.encode()) + rb"(?!\d)"), mask))
            continue
        if is_identifier(v):
            out.append((
                re.compile(rb"(?<![A-Za-z0-9_])" + re.escape(v.encode()) + rb"(?![A-Za-z0-9_])"),
                mask,
            ))
            continue
        forms: set[bytes] = set()
        for enc in ("utf-8", "cp1251"):
            try:
                forms.add(v.encode(enc))
            except UnicodeEncodeError:
                pass
        for raw in forms:
            out.append((raw, mask))
    return out


def _apply_literal(data: bytes, matcher: object, repl: bytes) -> bytes:
    """Apply one (matcher, mask) from ``_literal_repl``: a compiled byte-regex
    (word-boundaried identifier) → ``sub``; raw bytes → exact ``replace``."""
    if isinstance(matcher, bytes):
        return data.replace(matcher, repl) if matcher in data else data
    return matcher.sub(lambda _m: repl, data)


_SECRET_JOURNAL_MAX = 20_000
_WORDS_RE = re.compile(r"[^\W\d_]+(?:[\s'’.,:;!?…()/-]+(?:[^\W\d_]+|\Z))*")


_SAMPLE_RUN_RE = re.compile(rb"0123|1234|abcd|(.)\1{3}", re.IGNORECASE)


def _looks_generated(value: bytes) -> bool:
    """Random characters of a key generator: nobody types them as a sample, not even in an `.env.example`."""
    return any(len(set(run)) >= 10 and sum(c in b"0123456789" for c in run) >= 3 and not _SAMPLE_RUN_RE.search(run)
               for run in re.findall(rb"[A-Za-z0-9]{16,}", value))


def _reads_like_words(value: bytes) -> bool:
    """`Password`, `Пароль`, `Enter your password`: a label or a sample under a password-named key. Masked all the same, but the
    rotation list names it apart from real credentials (773 translation labels of one repo buried its one live key, f74956df).
    When in doubt it is a credential: a long run of Latin letters, capitals inside a word, the 4×4 groups of an app password."""
    try:
        text = value.decode("utf-8").strip()
    except UnicodeDecodeError:
        return False
    if len(text) > 400 or not _WORDS_RE.fullmatch(text) or re.fullmatch(r"[a-z]{4}(?: [a-z]{4}){3}", text):
        return False
    return all(len(w) <= (11 if w.isascii() else 24) and (w[1:].islower() or w.isupper() or len(w) == 1) for w in re.findall(r"[^\W\d_]+", text))


_HEX64_RUN = re.compile(rb"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_DIGIT_RUN = re.compile(rb"(?<!\d)\d+(?!\d)")                       # a maximal digit run
_WORD_RUN = re.compile(rb"(?<![A-Za-z0-9_])[A-Za-z0-9_]+(?![A-Za-z0-9_])")  # a maximal identifier run


# One Unix timestamp in eleven passes the ИНН checksum. Between quotes or in a text the marker does no harm; `new BN(REDACTED_…)` or
# `"createdAt": REDACTED_…` does not parse (a8cd69b5), and an ИНН of regions 10–19 looks just the same, so the number cannot stay.
_TIMESTAMP_RE = re.compile(rb"1\d{9}")
_NUMBER_BEFORE_RE = re.compile(
    rb"""(?:[(\[{?]|=>|(?<![=!<>])[=!<>]?={1,3}|[ \t][<>+*/%-](?=[ \t])|[\w)\]][*%]|["'\w\])]:|&&|\|\||\b(?:return|case|AND|OR|LIMIT)(?=[ \t])"""
    rb"""|\#define[ \t]+\w+(?=[ \t])|[(\[{].*,)[ \t]*-?\Z""", re.DOTALL)
_NUMBER_AFTER_RE = re.compile(
    rb"(?:n|[uU]?[lL]{1,2}|[uU][lL]{0,2}|_?[ui](?:32|64|128))?(?![A-Za-z0-9_.])"
    rb"[ \t]*(?:[)\],;}?:]|[<>=!+*%&|-]|/[/*\d]|/[ \t]|\#|\Z|(?i:as|if|else|and|or|where|limit|order|then|end)\b)")
# Cyrillic in both cases and encodings by hand: a byte pattern folds ASCII only. `inn` is a word of its own (`pinnedAt`, `winner`, `innerHTML`)
_LEGAL_LABEL_RE = re.compile(
    b"|".join(re.escape(w.encode(enc)) for enc in ("utf-8", "cp1251") for x in ("инн", "огрн", "кпп") for w in (x, x.upper(), x.capitalize()))
    + rb"|(?<![A-Za-z])(?i:inn|ogrn(?:ip)?|kpp|tin|tax(?:[ _-]?(?:id|number|payer\w*))?)(?![a-z])|[a-z](?:Inn|INN|Ogrn|OGRN|Kpp|KPP)(?![a-z])")
_STRING_OR_QUOTE_RE = re.compile(rb""""(?:[^"\\]|\\.)*+"|'(?:[^'\\]|\\.)*+'|`(?:[^`\\]|\\.)*+`|(["'`])""", re.DOTALL)
_NUMBER_WINDOW = 400


def _number_in_code(data: bytes, start: int, end: int) -> bool:
    """Is the number at ``data[start:end]`` an unquoted number of a program or a JSON / YAML document? Judged by its own line; when
    in doubt no — a CSV row, a sentence, a markup text and a line that names a tax id keep the marker."""
    low = max(0, start - _NUMBER_WINDOW)
    a = data.rfind(b"\n", low, start) + 1
    whole_line = a > 0 or low == 0
    if not whole_line:
        a = low                             # a minified file: the line began long ago, and whether inside a string is unknown
    b = data.find(b"\n", end, end + 40)
    before, after = data[a:start], data[end:b if b >= 0 else end + 40].rstrip(b"\r")
    if not _NUMBER_AFTER_RE.match(after):
        return False
    if not before.strip():                  # alone on its line: an element of an array, or one of a list of tax ids
        return whole_line and data[max(0, a - 200):a].rstrip()[-1:] in (b",", b"[", b"(")
    return _NUMBER_BEFORE_RE.search(before) is not None and not _LEGAL_LABEL_RE.search(before) \
        and not (whole_line and any(m.group(1) for m in _STRING_OR_QUOTE_RE.finditer(before)))


def _dummy_timestamp(salt: bytes, value: bytes) -> bytes:
    """Another moment of 2017–2027: fits an int32, fails the ИНН checksum."""
    n = int(hash12(salt, b"timestamp:" + value), 16)
    while True:
        out = b"%d" % (1_500_000_000 + n % 300_000_000)
        if out != value and not is_valid_ru_legal_id(out.decode()):
            return out
        n += 1


class LiteralScrubber:
    """Batched application of the literal masks of ``_literal_repl`` — same result, one pass per class.

    The per-literal loop (one compiled regex ``.sub()`` per value per blob) is O(values × blobs × size): a repo
    whose history carries a legal-id dump produced 23k digit literals × 62k blobs ≈ 1.5 billion buffer scans
    (Pass-1 at ~1 MB/hour, f1d76c04, 2026-09-04). A digit literal ``(?<!\\d)V(?!\\d)`` matches exactly a MAXIMAL
    digit run equal to V, and an identifier literal ``(?<![A-Za-z0-9_])V(?![A-Za-z0-9_])`` exactly a maximal
    identifier run equal to V — so one regex over the maximal runs plus a dict lookup is equivalent and O(size).
    Raw (non-identifier) forms stay exact byte replaces, longest first. Order raw → identifiers → digits keeps
    the old longest-first semantics for the overlaps that can occur (a raw value containing a digit run, an
    identifier value containing digits)."""

    def __init__(self, salt: bytes, values, prefix: str, on_hit=None, credential_masks=()) -> None:
        self.salt, self.credential_masks = salt, credential_masks        # a credential always becomes a marker
        self.on_hit = on_hit                      # called with the mask of every literal that was replaced (rotation journal)
        self.digits: dict[bytes, bytes] = {}
        self.idents: dict[bytes, bytes] = {}
        self.raw: list[tuple[bytes, bytes]] = []
        self.hex_keys: dict[bytes, tuple[bytes, bytes]] = {}        # 64 digits in lower case -> (their replacement, the mask the journal knows)
        for v in sorted({s for s in (values or []) if s}, key=len, reverse=True):
            mask = _literal_mask(salt, v, prefix)
            digits = wallet_keys.hex_key(v) if prefix == "REDACTED_" else None
            if digits is not None:                  # every spelling of the key: with and without 0x, in capitals (review of 1.5.84)
                self.hex_keys.setdefault(digits.encode(), (wallet_keys.hex_replacement(salt, digits).encode(), mask))
            elif v.isdigit():
                self.digits[v.encode()] = mask
            elif is_identifier(v):
                self.idents[v.encode()] = mask
            else:
                for enc in ("utf-8", "cp1251"):
                    try:
                        self.raw.append((v.encode(enc), mask))
                    except UnicodeEncodeError:
                        pass
        self.count = len(self.digits) + len(self.idents) + len(self.raw) + len(self.hex_keys)

    def apply(self, data: bytes) -> bytes:
        if not self.count:
            return data
        for raw, mask in self.raw:
            if raw in data:
                data = data.replace(raw, mask)
                if self.on_hit is not None:
                    self.on_hit(mask)
        if self.hex_keys:
            hex_keys, hit = self.hex_keys, self.on_hit

            def _hex(m):
                got = hex_keys.get(m.group(0).lower())
                if got is None:
                    return m.group(0)
                if hit is not None:
                    hit(got[1])
                return got[0]
            data = _HEX64_RUN.sub(_hex, data)
        if self.idents:
            idents, on_hit = self.idents, self.on_hit

            def _ident(m):
                mask = idents.get(m.group(0))
                if mask is None:
                    return m.group(0)
                if on_hit is not None:
                    on_hit(mask)
                return mask
            data = _WORD_RUN.sub(_ident, data)
        if self.digits:
            digits, on_hit = self.digits, self.on_hit

            def _digit(m):
                mask = digits.get(m.group(0))
                if mask is None or in_unity_id_context(m.string, m.start()):
                    return m.group(0)
                if on_hit is not None:
                    on_hit(mask)
                if _TIMESTAMP_RE.fullmatch(m.group(0)) and mask not in self.credential_masks and _number_in_code(m.string, *m.span()):
                    return _dummy_timestamp(self.salt, m.group(0))
                return mask
            data = _DIGIT_RUN.sub(_digit, data)
        return data


_PEM_LINE_RE = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----|REDACTED_PEM_PRIVATE_KEY_")
_FIRST_NAMES = frozenset({"private_key_der"})


def holds_private_key(data: bytes) -> bool:
    """A Java or PKCS#12 key store with a private key inside, whatever its file is called (`keystore/release` without an extension,
    bc4faca7). A trust store of public certificates is not one."""
    if data[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):           # JKS, JCEKS
        version, count = int.from_bytes(data[4:8], "big"), int.from_bytes(data[8:12], "big")
        if version not in (1, 2) or not count:
            return False
        at = 12
        for _ in range(min(count, 10_000)):
            tag = int.from_bytes(data[at:at + 4], "big")
            if tag != 2:
                return tag in (1, 3)                                   # a private key, a secret key
            at += 4
            at += 2 + int.from_bytes(data[at:at + 2], "big") + 8       # alias, date
            if version == 2:
                at += 2 + int.from_bytes(data[at:at + 2], "big")       # certificate type
            at += 4 + int.from_bytes(data[at:at + 4], "big")
        return False
    # PFX: version 3, authenticated content, and a (shrouded) key bag
    return (data[:1] == b"\x30" and b"\x02\x01\x03\x30" in data[:12] and b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01" in data[:64]
            and any(b"\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01" + k in data for k in (b"\x01", b"\x02")))


class Scrubber:
    """Holds compiled scrubbing state and exposes git-filter-repo callbacks.

    Construct once per rewrite (the generated script does this with repr-injected
    rulepack data and the salt), then pass the bound methods as callbacks.
    """

    def __init__(
        self,
        salt: bytes,
        *,
        pii_pattern_defs: Optional[list] = None,
        secret_literals: Optional[list] = None,
        person_literals: Optional[list] = None,
        brand_map_rows: Optional[list] = None,
        deny_globs: Optional[list] = None,
        binary_deny_extensions: Optional[list] = None,
        allow_suffixes: Optional[list] = None,
        rewrite_authors: bool = True,
        keep: Optional[list] = None,
        scrub_public_ips: bool = False,
        scrub_urls: bool = False,
        blank_raster_images: bool = False,
        blank_fonts: bool = False,
        credential_literals: Optional[list] = None,
        keep_uuids: Optional[list] = None,
    ) -> None:
        self.salt = salt
        self._keep_uuids = frozenset(keep_uuids or ())
        self._uuid_cache: dict[bytes, bytes] = {}
        # Rotation journal: what was masked as a CREDENTIAL, by value hash and place, never the value. The history rewrite is
        # the only step that sees a secret of an old commit; without it the partner's list of keys to rotate missed ~50 repos.
        self._secrets_seen: dict[tuple[str, str], dict] = {}
        self._secrets_dropped = 0
        self._where = ""
        self._secret_names: set[str] = set()                    # patterns of category SECRET
        self._rx_name: dict[re.Pattern, str] = {}
        self._cred_masks = {_literal_mask(salt, v, "REDACTED_"): (hash12(salt, v.encode("utf-8")), v.encode("utf-8"))
                            for v in (credential_literals or []) if v}
        # rulepack policy `blank_raster_images`: every png/jpeg/gif/webp/bmp/ico/tiff blob (by magic bytes) becomes a
        # white image of the same format and size — no logo, photo, map screenshot or EXIF/XMP ships; SVG is text
        self._blanker = None
        if blank_raster_images:
            from repo_sanitizer.redaction.blank_images import Blanker
            self._blanker = Blanker()
        # rulepack policy `blank_fonts` (2026-12-18): every font blob and every base64 font inside a text blob becomes an
        # empty font of the same format — a client's corporate typeface names the client in its binary name table
        self._font_blanker = None
        if blank_fonts:
            from repo_sanitizer.redaction.blank_fonts import FontBlanker
            self._font_blanker = FontBlanker()
        self.rewrite_authors = rewrite_authors

        # Allowlisted IP/domain literals (lowercased), exempt from the IP/URL pass.
        self._keep = {k.lower() for k in (keep or [])}
        # Public-IP scrubbing replaces the removed regex `ipv4` rulepack pattern.
        # Enabled ONLY for the Pass-1 sanitize rewrite; the Pass-3 apply-map pass
        # stays brand-only. Byte regexes compiled from the (str) endpoint patterns
        # — pure-ASCII, so .encode() round-trips; \w is ASCII in byte mode.
        self._scrub_public_ips = bool(scrub_public_ips)
        if self._scrub_public_ips:
            self._ipv4_re = re.compile(IPV4_PATTERN.pattern.encode())
            self._ipv6_re = re.compile(IPV6_PATTERN.pattern.encode())
        # URL-host scrubbing: mask the host of any http(s) URL that is not
        # universal public infra (see endpoint._is_kept_url_host). Pass-1 only.
        self._scrub_urls = bool(scrub_urls)
        if self._scrub_urls:
            self._url_re = re.compile(URL_HOST_PATTERN.pattern.encode(), re.IGNORECASE)
            self._url_tpl_re = re.compile(URL_TEMPLATED_HOST_PATTERN.pattern.encode(), re.IGNORECASE)

        # PII/secret patterns compiled as BYTE regexes (applied to raw blob bytes),
        # routed by NAME so each produces a build-SAFE replacement (see the
        # _URL_ENDPOINT_NAMES / _GROUPED_SECRET_NAMES notes above).
        self._email_re: Optional[re.Pattern] = None
        self._phone_res: list[re.Pattern] = []
        self._url_endpoint_res: list[re.Pattern] = []           # host-mask, template-skip
        self._grouped_secret_res: list[re.Pattern] = []         # mask group(1) only
        self._rpc_key_res: list[re.Pattern] = []                # … before the hosts are masked
        self._raw_grouped_res: list[re.Pattern] = []            # mask group(1) only, no template check (wp_salt)
        self._secret_url_re: Optional[re.Pattern] = None        # keep "?name=", mask value
        self._luhn_res: list[tuple[bytes, re.Pattern]] = []     # mask only if Luhn-valid
        self._first_res: list[re.Pattern] = []
        self._uuid_re: Optional[re.Pattern] = None
        self._other_pii: list[tuple[bytes, re.Pattern]] = []    # REDACTED_<NAME>_<hash>
        # Cyrillic-bearing patterns (fio_ru / ogrn_ru / kpp_ru / inn_ru): a BYTE
        # regex cannot express a Cyrillic char class / lookbehind (each char is 2
        # UTF-8 bytes), so a byte pass silently never matches — DETECTING the ФИО on
        # the (decoded) scan but never REDACTING it in history. These compile as STR
        # regexes and run over DECODED text (utf-8 → cp1251) in _scrub_nonbrand.
        self._decoded_pii_res: list[tuple[str, re.Pattern]] = []  # str-mode → REDACTED_<NAME>_<hash>
        # rulepack `exclude_globs`: the blob callback knows no path, but an SVG blob is recognisable by content, so a
        # pattern excluded for "*.svg" is skipped on SVG blobs (ipv4 inside path data, 15e13bdb: 2,153 markers in 12 icons)
        self._svg_skip_names: set[bytes] = set()
        for item in (pii_pattern_defs or []):
            name, pattern = item[0], item[1]
            globs = list(item[2]) if len(item) > 2 and item[2] else []
            if len(item) > 3 and item[3] == "SECRET":
                self._secret_names.add(name)
            if any(g.lower().endswith(".svg") for g in globs):
                self._svg_skip_names.add(name.encode())
            # A non-ASCII (Cyrillic) pattern source must be matched in str mode.
            if not pattern.isascii():
                try:
                    self._decoded_pii_res.append((name, re.compile(pattern, re.MULTILINE)))
                except re.error:
                    pass
                continue
            try:
                rx = re.compile(pattern.encode(), re.MULTILINE)
            except re.error:
                continue
            self._rx_name[rx] = name
            if name == "email":
                self._email_re = rx
            elif name in _PHONE_NAMES:
                self._phone_res.append(rx)
            elif name in _URL_ENDPOINT_NAMES:
                self._url_endpoint_res.append(rx)
            elif name == "secret_url_param":
                self._secret_url_re = rx
            elif name in _GROUPED_SECRET_NAMES:
                (self._rpc_key_res if name == "rpc_node_key" else self._grouped_secret_res).append(rx)
            elif name in _RAW_GROUPED_NAMES:
                self._raw_grouped_res.append(rx)
            elif name in _LUHN_NAMES:
                self._luhn_res.append((name.encode(), rx))
            elif name == "uuid":
                self._uuid_re = rx
            else:
                self._other_pii.append((name.encode(), rx))
                if name in _FIRST_NAMES:
                    self._first_res.append(rx)

        # Secret literals → REDACTED_<hash>, exact byte replace (utf-8 + cp1251).
        self._secret_scrub = LiteralScrubber(salt, secret_literals, "REDACTED_",
                                             on_hit=self._note_mask if self._cred_masks else None, credential_masks=self._cred_masks)
        self._secret_repl = []   # legacy per-literal list, superseded by _secret_scrub (kept for callers that read it)
        # NER person names → ANON_PER_<hash> (matches replacements.mask_person).
        # Closes the leak where filter-repo resets the working tree from
        # blob_callback output (no NER) and a working-tree-redacted name would
        # reappear in the shipped HEAD.
        self._person_scrub = LiteralScrubber(salt, person_literals, "ANON_PER_")
        self._person_repl = []

        self._brands = compile_brand_map(brand_map_rows or [])
        # the filename callback matches a deny glob by its LAST segment (a path-less basename match): a glob ending in `**`
        # or `*` (`**/.sass-cache/**`) would match every path and delete the whole tree — refuse those instead
        self._deny_globs = [g for g in (deny_globs or []) if str(g).split("/")[-1] not in ("*", "**")]
        if len(self._deny_globs) != len(deny_globs or []):
            logging.getLogger(__name__).warning("deny glob(s) ending in * / ** ignored (would delete every path): %s",
                                                [g for g in deny_globs if str(g).split("/")[-1] in ("*", "**")])
        self._binary_deny = {e.lower().lstrip(".") for e in (binary_deny_extensions or [])}
        self._removed_paths: set[str] = set()      # every history path deleted by deny globs / denied extensions (capped)
        self._allow_suffixes = tuple(allow_suffixes or [])

        # oversized blobs (see "Oversized blobs: chunked scrub" above)
        self._chunk_threshold = scrub_chunk_threshold()
        self._chunk_target = _SCRUB_CHUNK_TARGET
        self._chunked = {"blobs": 0, "bytes": 0, "largest": 0, "chunks": 0, "cuts_moved": 0, "fallback_cuts": 0}
        self._cut_ready = False
        self._cut_byte_res: list[re.Pattern] = []
        self._cut_str_res: list[re.Pattern] = []
        self._cut_literals: list[bytes] = []

    def _prepare_cut_patterns(self) -> None:
        """Every pattern a chunk cut must not split (built lazily: only an oversized blob needs them)."""
        if self._cut_ready:
            return
        self._cut_ready = True
        byte_res: list[re.Pattern] = []
        if self._email_re is not None:
            byte_res.append(self._email_re)
        byte_res += self._phone_res + self._rpc_key_res + self._url_endpoint_res + self._grouped_secret_res + self._raw_grouped_res
        if self._secret_url_re is not None:
            byte_res.append(self._secret_url_re)
        byte_res += [rx for _n, rx in self._luhn_res] + [rx for _n, rx in self._other_pii] + [rx for rx in (self._uuid_re,) if rx is not None]
        if self._scrub_urls:
            byte_res += [self._url_re, self._url_tpl_re]
        if self._scrub_public_ips:
            byte_res += [self._ipv4_re, self._ipv6_re]
        if self._blanker is not None:
            from repo_sanitizer.redaction import blank_images
            byte_res += [rx for rx in (getattr(blank_images, "_DATA_URI_IMG_RE", None),
                                       getattr(blank_images, "_BARE_B64_IMG_RE", None)) if rx is not None]
        self._cut_byte_res = byte_res
        self._cut_str_res = [rx for _n, rx in self._decoded_pii_res] + [rx for rx, _r, _p in self._brands]
        # identifier / digit literals never contain a newline or a separator; raw forms (PEM keys, URLs) can
        self._cut_literals = [raw for raw, _m in self._secret_scrub.raw + self._person_scrub.raw]

    # ── author identity ──────────────────────────────────────────────────────

    # ── rotation journal ───────────────────────────────────────────────────────

    def _note(self, kind: str, value: bytes) -> None:
        """Record a masked credential. ``value`` is hashed the way its mask is, so a line of the list can be found in the result."""
        if len(value) < 3 or b"REDACTED" in value:
            return
        self._note_hash(kind, hash12(self.salt, value), value)

    def _note_mask(self, mask: bytes) -> None:
        got = self._cred_masks.get(mask)
        if got is not None:
            self._note_hash("secret_scanner" if mask.startswith(b"REDACTED_") else "wallet_key", *got)

    def _note_hash(self, kind: str, digest: str, value: bytes) -> None:
        e = self._secrets_seen.get((kind, digest))
        if e is None:
            if len(self._secrets_seen) >= _SECRET_JOURNAL_MAX:
                self._secrets_dropped += 1
                return
            e = self._secrets_seen[(kind, digest)] = {"kind": kind, "hash": digest, "where": [], "random": _looks_generated(value),
                                                         "words": kind != "wallet_key" and _reads_like_words(value)}
        if len(e["where"]) < 6 and self._where not in e["where"]:
            e["where"].append(self._where)

    def _note_userinfo(self, userinfo: str) -> None:
        """`login:password@` and `token@` are credentials, a bare login is not."""
        login, colon, password = split_userinfo(userinfo.rstrip("@"))
        if len(userinfo) <= 400 and is_template(password or login):       # (its patterns are quadratic on a long run of braces)
            return
        if colon and password:
            self._note("url_credentials", password.encode("utf-8", "surrogateescape"))
        elif not colon and len(login) >= 16:
            self._note("url_credentials", login.encode("utf-8", "surrogateescape"))

    def secret_report(self) -> dict:
        """For the orchestrator's rotation list: hashes and places (``blob:<original id>``, ``path:<name>``, ``message``)."""
        return {"secrets": list(self._secrets_seen.values()), "dropped": self._secrets_dropped,
                "removed_paths": sorted(self._removed_paths)}

    def author_name(self, name: bytes) -> bytes:
        return b"Author_" + hash12(self.salt, name).encode()

    def author_email(self, email: bytes) -> bytes:
        return b"author_" + hash12(self.salt, email).encode() + b"@example.invalid"

    # ── content scrubbing ──────────────────────────────────────────────────────

    def _scrub_nonbrand(self, data: bytes, is_svg: Optional[bool] = None) -> bytes:
        """gitleaks secret literals → REDACTED_<hash>, NER person names →
        ANON_PER_<hash>, email → user_<hash>@example.invalid, phone → +0…, and the
        remaining PII/secret patterns to BUILD-SAFE placeholders (no brands).

        Every replacement is syntactically inert in its landing context — the
        cardinal rule learnt auditing delivered batches (18/27 repos were
        build-broken by a placeholder spliced into syntax it didn't fit):
          * connection-string / URL endpoints → mask only the HOST (keep scheme/
            port/path), and SKIP format-string templates (amqp://%s:%s@…);
          * grouped secrets (apiKey="VALUE") → mask only the value group;
          * secret URL params (?token=VALUE) → keep "?name=", mask only the value;
          * public IPs → a valid documentation-range IP literal (not a bracket marker);
          * everything else → an identifier-safe REDACTED_<NAME>_<hash> token, never
            a "[name:hash]" marker (which breaks YAML/compose/nginx/JSON).

        Secret/person literals are applied FIRST (identifier values word-boundaried,
        everything else exact bytes) so a secret which happens to contain an email/IP
        substring is masked entirely.

        ``is_svg`` — the chunked path passes the decision made once on the whole blob
        (a chunk past the first never starts with ``<svg``); None = decide on ``data``."""
        for rx in self._first_res:                  # a key in pieces: the first one alone is a "secret literal" or the value of `PRIVATE_KEY =`
            data = self._mask_keys(rx, data, under_header=False)
        data = self._secret_scrub.apply(data)
        data = self._person_scrub.apply(data)
        if self._uuid_re is not None:               # before the rules that could take the digits of one for a phone
            data = self._uuid_re.sub(self._mask_uuid, data)
        for rx in self._rpc_key_res:                # recognised by the provider's host, which the next step masks
            data = rx.sub(self._mask_grouped, data)
        # Connection-string / URL endpoints: host-only mask, placeholders stay. BEFORE the e-mail pass: `%s@db7.client.ru` inside
        # `mongodb://%s:%s@db7.client.ru/%s` is an "address" to it, and the format slot was gone with the host.
        for rx in self._url_endpoint_res:
            data = rx.sub(self._mask_endpoint_url_match, data)
        if self._scrub_urls and b"@" in data:       # `https://%s:%s@github.com/…`: no endpoint pattern matches a public host
            data = self._url_re.sub(self._mask_url_with_templated_userinfo, data)
        if self._email_re is not None:
            data = self._email_re.sub(self._mask_email, data)
        for rx in self._phone_res:
            data = rx.sub(lambda m: m.group() if in_unity_id_context(m.string, m.start()) else _PHONE_MASK, data)
        # Grouped secrets (apiKey="VALUE"): mask the captured value group only.
        for rx in self._grouped_secret_res:
            data = rx.sub(self._mask_grouped, data)
        for rx in self._raw_grouped_res:
            data = rx.sub(lambda m: self._mask_grouped(m, template_check=False), data)
        # Secret URL param (?token=VALUE): keep "?name=", mask the value only.
        if self._secret_url_re is not None:
            data = self._secret_url_re.sub(self._mask_url_param, data)
        # credit_card: mask only a Luhn-valid run (a card-shaped numeric-DATA run —
        # Unity fileID / model weight / FBX coord — is left intact so the asset
        # stays parseable/compilable).
        for name, rx in self._luhn_res:
            data = rx.sub(lambda m, _n=name: self._mask_if_luhn(m, _n), data)
        # Remaining PII/secret patterns → identifier-safe token (no "[…]" marker).
        if is_svg is None:
            is_svg = bool(self._svg_skip_names) and _looks_like_svg(data)
        for name, rx in self._other_pii:
            if is_svg and name in self._svg_skip_names or name == b"private_key_der" and b"-----" not in data:     # done above
                continue
            data = (self._mask_keys(rx, data, under_header=True) if name == b"private_key_der"
                    else rx.sub(lambda m, _n=name: self._mask_whole(m, _n), data))
        # Cyrillic PII (fio_ru / ogrn_ru / kpp_ru / inn_ru): byte regexes cannot
        # match Cyrillic, so decode once (utf-8 → cp1251) and apply the str-mode
        # patterns, re-encoding in the same encoding (the masks are ASCII, so the
        # round-trip is exact). Skipped for a blob that decodes as neither.
        if self._decoded_pii_res:
            for enc in ("utf-8", "cp1251"):
                try:
                    text = data.decode(enc)
                except UnicodeDecodeError:
                    continue
                for name, rx in self._decoded_pii_res:
                    if name in _DECODED_GROUPED:
                        text = rx.sub(lambda m, _n=name: self._mask_grouped_text(m, _n), text)
                        continue
                    text = rx.sub(
                        lambda m, _n=name: m.group() if in_unity_id_context(m.string, m.start())
                        else "REDACTED_" + _n.upper() + "_" + _hash12s(self.salt, m.group()[:64]),
                        text,
                    )
                data = text.encode(enc, errors="replace")
                break
        if self._scrub_urls:
            data = self._scrub_url_hosts_bytes(data)
        if self._scrub_public_ips:
            data = self._scrub_public_ip_bytes(data)
        return data

    def _mask_endpoint_url_match(self, m: "re.Match[bytes]") -> bytes:
        return self._mask_endpoint_url(m.group())

    def _mask_endpoint_url(self, raw: bytes) -> bytes:
        """Mask a connection-string / URL's userinfo+host while KEEPING the scheme,
        port, path and query — so it stays a valid, parseable connection string
        (postgres://…, jdbc:…://…, amqp://…, http(s) credential/internal URLs).
        A format-string TEMPLATE (amqp://%s:%s@%s/%s, ${HOST}, {db}) is left
        untouched (it carries no real host; masking it orphans the args). A kept
        host (localhost / private IP / generic service name / allowlisted) with NO
        credentials is left as-is; credentials (userinfo) are always dropped."""
        return "".join(map(self._mask_one_endpoint, split_endpoints(raw.decode("utf-8", "surrogateescape")))).encode(
            "utf-8", "surrogateescape")

    def _mask_one_endpoint(self, s: str) -> str:
        """With an interpolation anywhere the string is judged by part: the placeholders stay (their args would be orphaned),
        a literal credential (``postgres://app:s3cret@${HOST}/db``) and every real, not kept host
        (``mongodb://%s:%s@db.client.ru/%s``, ``db-$ENV.client.ru``) are masked. Without one the userinfo goes as a whole."""
        ep = parse_endpoint(s)
        if ep is None:
            return s
        keep = [_is_kept_url_host(s[a:b].strip("[]"), self._keep) for a, b in ep.hosts]
        drop_userinfo = not ep.templated and ep.start != ep.host_start and bool(ep.hosts)
        if drop_userinfo:
            keep[0] = False
            self._note_userinfo(s[ep.start:ep.host_start])
        else:
            for a, b in ep.secrets:
                self._note("url_credentials", s[a:b].encode("utf-8", "surrogateescape"))
        edits = [(a, b, self._hash_str(s[a:b]) + ".example.invalid") for (a, b), k in zip(ep.hosts, keep) if not k]
        if drop_userinfo:
            edits.append((ep.start, ep.host_start, ""))
        else:
            edits += [(a, b, "REDACTED_" + self._hash_str(s[a:b])) for a, b in ep.secrets]
            if ep.login and (ep.login_leaks or not all(keep)):
                edits.append((*ep.login, "user_" + self._hash_str(s[slice(*ep.login)])))
        out, at = [], 0
        for a, b, new in sorted(edits):
            out += [s[at:a], new]
            at = b
        return "".join(out) + s[at:]

    def _mask_email(self, m: "re.Match[bytes]") -> bytes:
        """`%s@mail.client.ru`, `ssh $USER@host.client.ru`, `$DB_USER:$DB_PASS@db.example.com`: the slot stays (its argument would be
        orphaned), the domain goes unless it is public."""
        raw = m.group()
        local, _at, domain = raw.rpartition(b"@")
        if _PRINTF_VERB_RE.match(local) or (m.string[m.start() - 1:m.start()] == b"$" and is_variable_slot(local.decode("ascii", "replace"))):
            if _is_kept_url_host(domain.decode("utf-8", "replace"), self._keep):
                return raw
            return local + b"@" + hash12(self.salt, domain).encode() + b".example.invalid"
        return b"user_" + hash12(self.salt, raw).encode() + b"@example.invalid"

    def _mask_url_with_templated_userinfo(self, m: "re.Match[bytes]") -> bytes:
        """`https://x-access-token:${{ secrets.T }}@github.com` stays as it is, `https://$USER:$PASS@git.client.ru` loses its host."""
        if m.group(2) and _URL_INTERPOLATION_B_RE.search(m.group(2)):
            return self._mask_endpoint_url(m.group(0))
        return m.group(0)

    def _hash_str(self, value: str) -> str:
        return hash12(self.salt, value.encode("utf-8", "surrogateescape"))

    def _mask_uuid(self, m: "re.Match[bytes]") -> bytes:
        """`keep_uuids`: the ones that stand in paths, a file named by one must still be found by the code that names it."""
        raw = m.group(); new = self._uuid_cache.get(raw)
        if new is None:
            value = raw.decode("ascii")
            new = raw if uuids.is_settled(value, self._keep_uuids) else uuids.replace(value, self.salt).encode()
            if len(self._uuid_cache) >= 300_000:
                self._uuid_cache.clear()
            self._uuid_cache[raw] = new
        return raw if new != raw and uuids.names_a_type(m.string, m.start(), m.end()) else new

    def _mask_whole(self, m: "re.Match[bytes]", name: bytes) -> bytes:
        raw = m.group()
        if in_unity_id_context(m.string, m.start()):
            return raw
        if name.decode() in self._secret_names:
            self._note(name.decode(), raw[:64])
        return b"REDACTED_" + name.upper() + b"_" + hash12(self.salt, raw[:64]).encode()

    def _mask_keys(self, rx: "re.Pattern[bytes]", data: bytes, under_header: bool) -> bytes:
        """Private keys without a PEM header. The text of a match after the end of the key stays and is searched again. A key under its
        header is left to the literal of the secret scanner, which takes the header as well; what the scanner missed goes in the late
        pass (``under_header``), the header line is in the rotation journal already."""
        out, at = [], 0
        while True:
            m = rx.search(data, at)
            if m is None:
                break
            sign = data[m.start() - 1:m.start()] if m.start() and data[m.start() - 2:m.start() - 1] in (b"\n", b"") else b""
            end = m.start() + max(1, key_end(m.group(), sign if sign in (b"+", b"-") else b""))
            near = data[max(0, m.start() - 160):m.start()]; headed = b"-----" in near[-12:]
            if headed and not under_header:
                out.append(data[at:end])
            else:
                value = data[m.start():end]
                header = next(iter(reversed(list(_PEM_LINE_RE.finditer(near)))), None)
                if header is None or b"-----END" in near[header.end():]:
                    self._note("private_key_der", value[:64])
                out += [data[at:m.start()], b"REDACTED_PRIVATE_KEY_DER_" + hash12(self.salt, value[:64]).encode()]
            at = end
        return b"".join(out) + data[at:] if out else data

    def _mask_if_luhn(self, m: "re.Match[bytes]", name: bytes) -> bytes:
        """Mask a card-shaped match only if its digits pass Luhn; otherwise leave it
        (numeric DATA, not a card)."""
        raw = m.group()
        if luhn_ok(raw.decode("ascii", "ignore")) and not in_unity_id_context(m.string, m.start()):
            return b"REDACTED_" + name.upper() + b"_" + hash12(self.salt, raw[:64]).encode()
        return raw

    def _mask_grouped(self, m: "re.Match[bytes]", template_check: bool = True) -> bytes:
        """Replace ONLY the captured secret value (group 1) with REDACTED_<hash>,
        leaving the surrounding declaration (keyword, quotes, assignment) intact so
        the file still parses/compiles. Templates are left untouched (unless the
        pattern is a raw-grouped one whose values are random punctuation, wp_salt)."""
        whole = m.group(0)
        if m.lastindex is None or m.group(1) is None:
            return whole
        val = m.group(1)
        if val.startswith(b"REDACTED_PRIVATE_KEY_DER_"):        # masked (and journalled) by the first pass
            return whole
        if b"deadbeefdeadbeef" in val and contains_mask(val.decode("latin-1")):       # the literal pass has already replaced this key
            return whole
        if template_check:
            try:
                if is_template(val.decode("utf-8")):
                    return whole
            except UnicodeDecodeError:
                pass
        s, e = m.start(1) - m.start(0), m.end(1) - m.start(0)
        name = self._rx_name.get(m.re, "")
        if name in self._secret_names:
            self._note(name, val)
        return whole[:s] + b"REDACTED_" + hash12(self.salt, val).encode() + whole[e:]

    def _mask_grouped_text(self, m: "re.Match[str]", name: str) -> str:
        """The str-mode twin of ``_mask_grouped``: only group 1 is replaced. A keyed phone takes the phone mask, and an
        UNQUOTED one a plain integer, so a JSON / TypeScript / SQL number stays a number."""
        whole = m.group(0)
        if m.lastindex is None or m.group(1) is None:
            return whole
        s, e = m.start(1) - m.start(0), m.end(1) - m.start(0)
        if "deadbeefdeadbeef" in m.group(1) and contains_mask(m.group(1)):
            return whole
        if name in _PHONE_KEYED_NAMES:
            quoted = s > 0 and whole[s - 1] in "\"'"
            mask = _PHONE_MASK.decode() if quoted or m.group(1).startswith("+") else _PHONE_MASK_INT
        else:
            mask = "REDACTED_" + _hash12s(self.salt, m.group(1))
            if name in self._secret_names:
                self._note(name, m.group(1).encode("utf-8"))
        return whole[:s] + mask + whole[e:]

    def _mask_url_param(self, m: "re.Match[bytes]") -> bytes:
        """Keep the "?name="/"&name=" prefix of a secret-bearing URL parameter and
        mask only its value → "?token=REDACTED_<hash>" (a still-valid URL query).
        A templated value ("?token={{$t}}") is left untouched."""
        raw = m.group(0)
        eq = raw.find(b"=")
        if eq < 0:
            return raw
        name, val = raw[: eq + 1], raw[eq + 1:]
        try:
            if is_template(val.decode("utf-8")):
                return raw
        except UnicodeDecodeError:
            pass
        self._note("secret_url_param", val)
        return name + b"REDACTED_" + hash12(self.salt, val).encode()

    def _scrub_url_hosts_bytes(self, data: bytes) -> bytes:
        """Mask a URL's userinfo+host when the host is not universal public infra
        / kept (endpoint._is_kept_url_host) OR userinfo is present →
        `<hash>.example.invalid`, keeping scheme/path/query and the surrounding
        file structure intact (no `[...]` token, so YAML/XML stay parseable; a
        bracketed IPv6 host is captured whole so it never becomes `[[ipv6:…]]`).
        Runs over EVERY history blob — incl. SVG/oversized blobs the
        inventory-bound scan skips. A host that does not decode as UTF-8 (or any
        non-ASCII IDN host) is masked, not passed through."""
        def _repl(m: "re.Match[bytes]") -> bytes:
            scheme, userinfo, host = m.group(1), m.group(2), m.group(3)
            if userinfo and _URL_INTERPOLATION_B_RE.search(userinfo):
                return self._mask_endpoint_url(m.group(0))
            try:
                host_str = host.decode("utf-8")
            except UnicodeDecodeError:
                host_str = None
            if not userinfo and host_str is not None and _is_kept_url_host(host_str, self._keep):
                return m.group(0)
            if userinfo:
                self._note_userinfo(userinfo.decode("utf-8", "surrogateescape"))
            return scheme + hash12(self.salt, host).encode() + b".example.invalid"

        data = self._url_re.sub(_repl, data)
        # `https://${TENANT}.client.ru/api`: the pattern above stops at a template host, and its real domain shipped
        return self._url_tpl_re.sub(self._mask_endpoint_url_match, data)

    def _scrub_public_ip_bytes(self, data: bytes) -> bytes:
        """Mask globally-routable IPv4/IPv6 literals (deployment fingerprints) with
        a VALID documentation-range literal (203.0.113.x / 2001:db8::x), KEEPING
        private/loopback/reserved/CGNAT/doc-range and allowlisted IPs.

        Using a real doc-range IP (not a `[ipv4:hash]` bracket marker) keeps
        docker-compose port-specs / k8s / nginx / YAML / JSON parseable where the
        marker broke them, and is itself non-global so a re-scan never re-flags it.
        This is the ONLY public-IP coverage for blobs the inventory-bound
        EndpointDetector scan skips (SVG, binary-allow, oversized text): the
        rulepack `ipv4` regex was removed (it over-masked private build infra), so
        this keep-aware, public-ONLY pass replaces it across every history blob.
        "Which IP is worth redacting" stays defined once in endpoint._is_public_ip.
        Runs LAST in the non-brand scrub, after any connection-string / URL pattern
        has claimed its full match."""
        def _repl(m: "re.Match[bytes]", masker, version_aware: bool) -> bytes:
            raw = m.group()
            try:
                value = raw.decode("ascii")
            except UnicodeDecodeError:
                return raw
            if value.lower() in self._keep:
                return raw
            try:
                ip = ipaddress.ip_address(value)
            except ValueError:
                return raw
            if not _is_public_ip(ip):
                return raw
            # A 4-part dotted version (AssemblyVersion="4.0.0.0", mscorlib
            # Version=4.0.0.0) is a valid public IPv4 — don't mask it as an IP.
            if version_aware:
                pre = m.string[max(0, m.start() - 400):m.start()].decode("ascii", "replace")
                if in_version_context(pre + value + m.string[m.end():m.end() + 8].decode("ascii", "replace"), len(pre), window=28):
                    return raw
                # inline-SVG path / points data (`<path d="… 3.2.1.4 …">` in HTML/JSX, 2348a140): coordinates, not an address
                lo = max(0, m.start() - 200_000)
                q = max(m.string.rfind(b'"', lo, m.start()), m.string.rfind(b"'", lo, m.start()))
                if q > 0 and _SVG_DATA_ATTR_B.search(m.string, max(lo, q - 40), q):
                    return raw
            return masker(self.salt, raw)

        data = self._ipv4_re.sub(lambda m: _repl(m, doc_ipv4, True), data)
        data = self._ipv6_re.sub(lambda m: _repl(m, doc_ipv6, False), data)
        return data

    def message(self, message: bytes) -> bytes:
        """Commit-message callback: full non-brand scrub + brand map."""
        self._where = "message"
        out = self._scrub_nonbrand(message)
        out = apply_brand_map_bytes(out, self._brands)
        return out

    def blob(self, blob, callback_data=None) -> None:
        """Blob callback: skip GENUINELY-binary blobs, else non-brand scrub +
        brand map in place.

        A raw NUL in the first 8 KB is NOT sufficient to call a blob binary: a TEXT
        file with a stray NUL (a minified bundle, a generated source) decodes as
        UTF-8 and must still be scrubbed — else a brand / secret in it survives
        untouched in history (the documented `notarize.js` leak rode along under a
        NUL). Skip only when a NUL is present AND the bytes do not decode as UTF-8
        (a real binary / image / compiled artifact)."""
        oid = getattr(blob, "original_id", None)
        self._where = "blob:" + oid.decode() if isinstance(oid, bytes) else "blob"
        try:
            blob.data = self.scrub_bytes(blob.data)
        except Exception:
            pass

    def scrub_bytes(self, data: bytes) -> bytes:
        """Shared content transform for blob and path-aware file callbacks.

        The legacy blob callback keeps its exception behavior. The new config
        callback calls this directly so a failed transformation fails the run.
        """
        if self._blanker is not None:
            white = self._blanker.blank(data, self._where[5:] if self._where.startswith("path:") else "")
            if white is not None:
                return white
        if self._font_blanker is not None:
            empty = self._font_step(self._font_blanker.blank, data)
            if empty is not None:
                return empty
        if b"\x00" in data[:8192] and not _decodes_as_text(data):
            if holds_private_key(data):
                self._note("key_store", data)
                return b"REDACTED\n"
            return data
        if self._font_blanker is not None:
            # fonts embedded as base64 in CSS / HTML / JS text — on the WHOLE blob, before any chunking: a run longer
            # than a chunk-cut window would otherwise keep its tail as raw base64 in the next chunk
            got = self._font_step(self._font_blanker.blank_text, data)
            if got is not None:
                data = got
        if self._chunk_threshold and len(data) > self._chunk_threshold:
            try:
                return self._scrub_chunked(data)        # oversized text blob: same transforms, bounded memory
            except MemoryError:
                raise
            except Exception as e:  # noqa: BLE001 — never let a chunking bug ship a blob unscrubbed: the legacy blob
                # callback swallows exceptions and keeps the ORIGINAL bytes, so fall back to the whole-blob scrub
                logging.getLogger(__name__).warning("chunked scrub failed (%s: %s); whole-blob scrub of %d bytes",
                                                    type(e).__name__, e, len(data))
                self._chunked["failed"] = self._chunked.get("failed", 0) + 1
        if self._blanker is not None:
            data = self._blanker.blank_data_uris(data)      # rasters embedded as base64 data URIs in text (3a8089e9)
        return apply_brand_map_bytes(self._scrub_nonbrand(data), self._brands)

    def _font_step(self, fn, data: bytes):
        """A font-blanker call that can never cost the blob the rest of its scrub: the legacy blob callback swallows an
        exception and keeps the ORIGINAL bytes (no PII / secret / brand pass at all), so a font bug is logged, counted
        and the blob goes on unblanked."""
        try:
            return fn(data)
        except Exception as e:  # noqa: BLE001 — MemoryError included: the scrub below still has to run
            logger.warning("blank_fonts failed (%s: %s) on %d bytes; blob kept unblanked", type(e).__name__, e, len(data))
            self._font_blanker.failed += 1
            return None

    # ── oversized blobs ────────────────────────────────────────────────────────

    def _scrub_chunked(self, data: bytes) -> bytes:
        """``scrub_bytes`` for a text blob above the chunk threshold: the same transforms chunk by chunk (cuts from
        ``_chunk_spans``), the output spooled through a temp file — about 2× the blob size in memory, not many times."""
        self._prepare_cut_patterns()
        is_svg = bool(self._svg_skip_names) and _looks_like_svg(data)
        spans = self._chunk_spans(data)
        with tempfile.TemporaryFile(dir=scrub_spool_dir()) as out, fbx_blob(is_fbx_text(data)):
            for start, end in spans:
                chunk = data[start:end]
                if self._blanker is not None:
                    chunk = self._blanker.blank_data_uris(chunk)
                out.write(apply_brand_map_bytes(self._scrub_nonbrand(chunk, is_svg=is_svg), self._brands))
                del chunk
            out.seek(0)
            result = out.read()
        st = self._chunked
        st["blobs"] += 1
        st["bytes"] += len(data)
        st["largest"] = max(st["largest"], len(data))
        st["chunks"] += len(spans)
        return result

    def _chunk_spans(self, data: bytes) -> list[tuple[int, int]]:
        """(start, end) chunks covering ``data`` exactly, each ending at a safe cut (``_safe_cut``)."""
        n, target = len(data), self._chunk_target
        spans: list[tuple[int, int]] = []
        start = 0
        while start < n:
            if n - start <= target + target // 2:
                spans.append((start, n))
                break
            cut = self._safe_cut(data, start + target, n)
            if cut <= start:                    # defensive: never loop on a zero-length chunk
                cut = n
            spans.append((start, cut))
            start = cut
        return spans

    def _safe_cut(self, data: bytes, pos: int, n: int) -> int:
        """The first position at or after ``pos`` that is right after a newline and splits no scrub match; failing
        that within 4 chunks (one giant line), a separator / character-boundary cut that splits no match."""
        limit = min(n, pos + 4 * self._chunk_target)
        p = pos
        for _ in range(256):
            nl = data.find(b"\n", p, limit)
            if nl < 0:
                break
            cut = nl + 1
            if cut >= n:
                return n
            end = self._straddle_end(data, cut)
            if end is None:
                return cut
            self._chunked["cuts_moved"] += 1
            p = max(end - 1, cut)
        # one line longer than 4 chunks: cut on a separator, else on a character boundary outside an identifier
        self._chunked["fallback_cuts"] += 1
        p = pos
        for _ in range(256):
            if p >= n:
                return n
            seps = [i for i in (data.find(sep, p, min(n, p + _CUT_GUARD)) for sep in _CUT_FALLBACK_SEPS) if i >= 0]
            cut = (min(seps) + 1) if seps else p
            while cut < n and (data[cut] & 0xC0) == 0x80:       # never inside a UTF-8 sequence
                cut += 1
            if 0 < cut < n and data[cut - 1] in _WORDISH and data[cut] in _WORDISH:     # not inside an identifier:
                m = _NON_WORD_B.search(data, cut, min(n, cut + 4096))               # move to its end (a run over
                if m:                                                               # 4 KB — a base64 / hex blob —
                    cut = m.start()                                                 # is cut where it is)
            if cut >= n:
                return n
            end = self._straddle_end(data, cut)
            if end is None:
                return cut
            self._chunked["cuts_moved"] += 1
            p = max(end, cut + 1)
        return min(n, p)

    def _straddle_end(self, data: bytes, cut: int) -> Optional[int]:
        """End (absolute) of a scrub-pattern match that crosses ``cut`` within ±64 KB, or None when nothing does."""
        n = len(data)
        lo, hi = max(0, cut - _CUT_GUARD), min(n, cut + _CUT_GUARD)
        while lo < cut and (data[lo] & 0xC0) == 0x80:      # window edges on UTF-8 character boundaries, so the
            lo += 1                                         # Cyrillic patterns see the window decoded right
        while hi < n and (data[hi] & 0xC0) == 0x80:
            hi += 1
        window = data[lo:hi]
        rel = cut - lo
        for raw in self._cut_literals:
            i = window.find(raw, max(0, rel - len(raw) + 1), rel - 1 + len(raw))
            if i != -1:
                return lo + i + len(raw)
        for rx in self._cut_byte_res:
            for m in rx.finditer(window):
                if m.start() >= rel:
                    break
                if m.end() > rel:
                    return lo + m.end()
        if self._cut_str_res:
            left, right = window[:rel], window[rel:]
            try:
                lt, rt = left.decode("utf-8"), right.decode("utf-8")
                enc = "utf-8"
            except UnicodeDecodeError:
                lt, rt = left.decode("cp1251", "replace"), right.decode("cp1251", "replace")
                enc = "cp1251"
            text, srel = lt + rt, len(lt)
            for rx in self._cut_str_res:
                for m in rx.finditer(text):
                    if m.start() >= srel:
                        break
                    if m.end() > srel:
                        return cut + len(text[srel:m.end()].encode(enc, "replace"))
        return None

    def chunk_report(self) -> str:
        """One line for the rewrite log: oversized text blobs scrubbed in chunks."""
        st = self._chunked
        if not st["blobs"] and not st.get("failed"):
            return f"oversized_blobs: 0 text blob(s) above {self._chunk_threshold // (1024 * 1024)} MB (chunked scrub not needed)"
        return (f"oversized_blobs: {st['blobs']} text blob(s) above {self._chunk_threshold // (1024 * 1024)} MB scrubbed in "
                f"{st['chunks']} chunk(s) ({st['bytes'] // (1024 * 1024)} MB, largest {st['largest'] // (1024 * 1024)} MB; "
                f"cuts moved off a match {st['cuts_moved']}, separator cuts {st['fallback_cuts']}"
                + (f"; {st['failed']} fell back to the whole-blob scrub" if st.get("failed") else "") + ")")

    def blank_report(self) -> str:
        """The rewrite-log line(s): raster image blobs that became white placeholders; when the font policy is on, a
        second line with the fonts that became empty fonts."""
        if self._blanker is None:
            line = "blank_raster_images: off"
        else:
            r = self._blanker.report()
            line = (f"blank_raster_images: {r['blobs']} raster image blob(s) replaced by white placeholders {r['by_format']} "
                    f"(unsized {r['unsized']}, png-fallback {r['fallback_png']}, {r['bytes_in'] // 1024} KB -> {r['bytes_out'] // 1024} KB); "
                    f"data-URI rasters in text blobs: {r.get('data_uris', 0)}; svg untouched")
        if self._font_blanker is not None:
            f = self._font_blanker.report()
            line += (f"\nblank_fonts: {f['blobs']} font blob(s) replaced by empty fonts {f['by_format']}; "
                     f"base64 fonts in text blobs: {f['embedded']} {f['embedded_by_format']} "
                     f"({f['bytes_in'] // 1024} KB -> {f['bytes_out'] // 1024} KB)"
                     + (f"; FAILED on {f['failed']} blob(s), kept unblanked" if f.get("failed") else ""))
        return line

    # ── path handling ──────────────────────────────────────────────────────────

    def should_remove_path(self, path: bytes) -> bool:
        path_str = path.decode("utf-8", errors="replace")
        # Allow-suffixed files (config.yaml.example, .env.template, …) are KEPT
        # and scanned by inventory — history must agree, or a file present in the
        # delivered working tree would be missing from every old commit.
        if any(path_str.endswith(s) for s in self._allow_suffixes):
            return False
        name = path_str.split("/")[-1]
        for g in self._deny_globs:
            if fnmatch(name, g.split("/")[-1]):
                self._note_removed(path_str)
                return True
        ext = path_str.rsplit(".", 1)[-1].lower() if "." in path_str else ""
        if ext in self._binary_deny:
            self._note_removed(path_str)
            return True
        return False

    def _note_removed(self, path_str: str) -> None:
        if len(self._removed_paths) < 5000:
            self._removed_paths.add(path_str)

    def removed_report(self) -> str:
        """One line for the rewrite log: which paths the deny rules deleted from history. A purged TLS private key or
        `.env` never reaches any scan report, so the orchestrator's rotation list could not name it (69e40881)."""
        if not self._removed_paths:
            return "deny_paths: 0 path(s) deleted from history"
        paths = sorted(self._removed_paths)
        shown = ", ".join(paths[:500]) + (f", … (+{len(paths) - 500} more)" if len(paths) > 500 else "")
        return f"deny_paths: {len(paths)} path(s) deleted from history: {shown}"

    def filename(self, path: bytes) -> bytes:
        """Filename callback: delete deny/binary paths, else rename brand segments
        (same brand map as content → ``package == dir`` stays coherent)."""
        if self.should_remove_path(path):
            return b""
        return apply_brand_map_bytes(path, self._brands)


class ConfigHistoryScrubber:
    """Path-aware content callback for the opt-in config-values pass.

    Used with the existing filename callback (also handles deletion records),
    but WITHOUT a blob callback: filter-repo exports original object IDs and
    its file-info helper reads original bytes through one cat-file process.
    Cache only result IDs, never whole repositories' contents in memory.
    """

    def __init__(self, scrubber: Scrubber):
        from repo_sanitizer.redaction.conf_keys import ConfigMasker
        self.scrubber = scrubber
        self.masker = ConfigMasker(scrubber._allow_suffixes)
        self._cache: dict[tuple[bytes, bytes, bytes], object] = {}

    def file_info(self, filename, mode, blob_id, value):
        # A gitlink points to a commit, not a blob. Symlink target text still
        # gets the legacy scrub, but is never interpreted as config contents.
        if mode == b"160000":
            return filename, mode, blob_id
        key = (blob_id, filename, mode)
        if key not in self._cache:
            original = value.get_contents_by_identifier(blob_id)
            if original is None:
                raise RuntimeError("Cannot read history blob for config-value redaction")
            data = original
            if mode in (b"100644", b"100755"):
                data = self.masker.mask(data, filename.decode("utf-8", "surrogateescape"))
            self.scrubber._where = "path:" + filename.decode("utf-8", "replace")
            data = self.scrubber.scrub_bytes(data)
            self._cache[key] = (
                value.insert_file_with_contents(data) if data != original else blob_id
            )
        return filename, mode, self._cache[key]
