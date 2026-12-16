"""Engine gaps found by the anonymization fleet, fixed 2026-12-16: template hosts cut at whitespace, live passwords in templated
connection strings, keyed phones that lost their key, Unity object ids taken for cards / ИНН, fonts scanned as text, and the
opt-in parallel history scan."""
import json
import os
import subprocess
import types
from pathlib import Path

import pytest

from repo_sanitizer.buildsafe import in_unity_id_context, luhn_ok, parse_endpoint, userinfo_secrets
from repo_sanitizer.detectors.base import ScanTarget
from repo_sanitizer.detectors.legal_id import RuLegalIdDetector, is_valid_ru_legal_id
from repo_sanitizer.detectors.regex_pii import RegexPIIDetector
from repo_sanitizer.redaction.history_ops import LiteralScrubber, Scrubber

SALT = b"test-salt-32-bytes-long-padding!"
PATTERNS = [
    ("email", r"""(?<![a-zA-Z0-9_.+%-])[a-zA-Z0-9_.+%-]++@(?:[a-zA-Z0-9-]++\.)+?(?!invalid\b)[a-zA-Z]{2,}+(?![a-zA-Z0-9-]|\.[a-zA-Z0-9-])""", []),
    ("https_url", r"""https?://(?!(?:[a-z0-9-]+\.)*(?:github\.com|example\.invalid)(?:[:/]|$))[^\s"'<>{}]+""", []),
    ("github_token", r"""gh[pousr]_[A-Za-z0-9]{36}""", []),
    ("db_connection_redis", r"""rediss?://[^\s"'<>]+""", []),
    ("jdbc_url", r"""jdbc:[a-z]+://[^\s"'<>]+""", []),
    ("db_connection_postgresql", r"""postgres(?:ql)?://[^\s"'<>]+""", []),
    ("db_connection_mongodb", r"""mongodb(?:\+srv)?://[^\s"'<>]+""", []),
    ("phone_ru_keyed", r"""(?i)(?:phone|tel|mobile|телефон|моб)[A-Za-z0-9_]*["']?\s*(?:[:=]|=>)\s*["']?(?!REDACTED_)(\+?[78]\d{10})(?!\d)""", []),
    ("phone_ru", r"""(?<!\d)(?:8|\+7)\d{10}(?!\d)""", []),
    ("credit_card", r"""(?<![\d.])\b(?:4\d{3}|5[1-5]\d{2})[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{3,4}\b(?![\d.]\d)""", []),
]


def scrub(text, **kw):
    return Scrubber(SALT, pii_pattern_defs=PATTERNS, **kw).scrub_bytes(text.encode()).decode()


def regex_findings(text):
    import re
    pats = [types.SimpleNamespace(name=n, pattern=re.compile(p), exclude_globs=[], category="PII", severity="HIGH") for n, p, _g in PATTERNS]
    return RegexPIIDetector(pats).detect(ScanTarget(file_path="a.yaml", content=text))


# ── template hosts ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("line", [
    "url: jdbc:postgresql://{{ .Values.db_host }}:5432/app",       # Helm with spaces: the match stops at `{{`
    "url: jdbc:postgresql://{{.Values.db_host}}:5432/app",
    "url: jdbc:mysql://$(DB_HOST):3306/app",
    "url: postgres://$DB_HOST/app",
    "url: postgres://${DB_USER}:${DB_PASS}@${DB_HOST}/app",
    "url: postgres://%s:%s@%s/%s",
    "url: postgres://<user>:<password>@<host>/db",
])
def test_template_host_is_untouched_and_not_reported(line):
    assert scrub(line) == line
    assert regex_findings(line) == []


@pytest.mark.parametrize("host", ["{{ .Values.h }}", "${HOST}", "$HOST"])
def test_literal_password_before_a_template_host_is_masked(host):
    line = f"url: postgres://app:s3cr3tPass@{host}/db"
    assert regex_findings(line)
    out = scrub(line)
    assert "s3cr3tPass" not in out
    assert out.startswith("url: postgres://app:REDACTED_") and out.endswith(f"@{host}/db")
    assert regex_findings(out) == []
    assert scrub(out) == out


def test_real_host_with_a_templated_path_is_masked_and_keeps_its_slots():
    line = "uri = 'mongodb://%s:%s@db7.client-corp.ru:27017/%s'"
    assert regex_findings(line)
    out = scrub(line)
    assert "client-corp" not in out
    assert out.startswith("uri = 'mongodb://%s:%s@") and out.endswith(".example.invalid:27017/%s'")
    assert regex_findings(out) == []


def test_kept_host_with_a_templated_path_stays():
    line = "postgres://localhost:5432/${DB}"
    assert scrub(line) == line


@pytest.mark.parametrize("ui,expected", [("app:s3cret", "s3cret"), ("app:%40dmin%21x", "%40dmin%21x"), ("app:%s", ""), ("app:${P}", ""),
                                         ("app:{{", ""), ("app:", ""), ("app", ""), ("app:REDACTED_0123456789ab", ""), ("app:$PASS", ""), ("app:$dbPassword", ""), ("app:$pass", ""),
                                         ("app:$tr0ngPass9", "$tr0ngPass9"), ("app:<s3cretPw1>", "<s3cretPw1>"), ("app:<your password>", "")])
def test_userinfo_secrets(ui, expected):
    assert "".join(ui[a:b] for a, b in userinfo_secrets(ui)) == expected


@pytest.mark.parametrize("ui,expected", [
    ("0123456789abcdef0123456789abcdef", ["0123456789abcdef0123456789abcdef"]), ("ghp_abcDEF0123456789", ["ghp_abcDEF0123456789"]),
    ("0123456789abcdef:", ["0123456789abcdef"]), ("glpat9XYZabc1234:x-oauth-basic", ["glpat9XYZabc1234"]),
    ("deploy", []), ("oauth2", []), ("x-access-token", []), ("gitlab-ci-token", []), ("$TOKEN_0123456789", []), ("%s", []), ("REDACTED_0123456789ab", []),
])
def test_a_lone_token_in_userinfo_is_a_secret_and_a_login_is_not(ui, expected):
    assert [ui[a:b] for a, b in userinfo_secrets(ui)] == expected


@pytest.mark.parametrize("auth,hosts", [
    ("{{", []), ("db-${env}", []), ("<host>", []), ("$HOST", []), ("$(HOST)", []), ("{host}", []), ("%s", []), ("${a.b.c", []), ("$HOST.local", []),
    ("db7.client-corp.ru", ["db7.client-corp.ru"]), ("localhost:80", ["localhost"]), ("db-$ENV.client-corp.ru", ["client-corp.ru"]),
    ("cache-${STAGE}.eu.client-corp.ru:6379", ["eu.client-corp.ru"]), ("db(1).client-corp.ru", ["client-corp.ru"]), ("$A.client.local", ["client.local"]),
    ("${BUCKET}.s3.eu-west-1.amazonaws.com", []), ("$ID.mongodb.net", []), ("${svc}.default.svc.cluster.local", []),
    ("db.client-corp.ru.$X", ["db.client-corp.ru"]), ("db.client-corp.ru${X}", ["db.client-corp.ru"]), ("postgres.default.$DOMAIN", []),
    ("$H.Client-Corp.RU,db2.client-corp.ru:1,$P", ["Client-Corp.RU", "db2.client-corp.ru"]), ("a.x.ru:1,b.x.ru:2,[::1]:3", ["a.x.ru", "b.x.ru", "[::1]"]),
    ("${H:-db.client-corp.ru}", ["db.client-corp.ru"]), ("${H:db.client-corp.ru}:5432", ["db.client-corp.ru"]), ("${V:latest.build}", []), ("${H:-db}", []),
    ("пример-${E}.клиент.рф", ["клиент.рф"]), ("db.x.ru,1433", ["db.x.ru"]), ("cache:6379,abortConnect=false,ssl=true", ["cache"]), ("db.client.local.$X", ["db.client.local"]), ("db.client.solutions.$X", ["db.client.solutions"]),
    ("pg.prod.svc.$X", []), ("${{ env.H }}.client.ru", ["client.ru"]), ("[2001:db8::1", []), ("m1,m2", ["m1", "m2"]), ("h.x.ru).", ["h.x.ru"]), (").", []), ("db.x.ru:${PORT}", ["db.x.ru"]),
])
def test_the_literal_hosts_of_an_authority(auth, hosts):
    url = "x://" + auth
    assert [url[a:b] for a, b in parse_endpoint(url).hosts] == hosts


@pytest.mark.parametrize("line", [
    "postgres://db-$ENV.client-corp.ru:5432/app", "redis://cache-${STAGE}.client-corp.ru:6379", "http://$SUB.client-corp.ru/api", "http://$HOST.client-corp.local/x",
    "postgres://app:s3cretPw1@db(1).client-corp.ru/app",
])
def test_the_real_domain_behind_an_interpolation_is_masked(line):
    assert regex_findings(line)
    out = scrub(line, scrub_urls=True)
    assert "client-corp" not in out and "s3cretPw1" not in out and ".example.invalid" in out
    for slot in ("$ENV", "${STAGE}", "$SUB", "$HOST", "db(1)"):
        assert (slot in line) == (slot in out)
    assert regex_findings(out) == [] and scrub(out, scrub_urls=True) == out


@pytest.mark.parametrize("host", ["${CI_SERVER_HOST}", "{{ host }}", "$CI_SERVER_HOST"])
def test_a_password_before_a_template_host_in_an_https_url(host):
    line = f"git clone https://deploy:s3cretPw1x@{host}/g/p.git"
    assert regex_findings(line)
    out = scrub(line, scrub_urls=True)
    assert out.startswith("git clone https://deploy:REDACTED_") and out.endswith(f"@{host}/g/p.git")
    assert regex_findings(out) == [] and scrub(out, scrub_urls=True) == out


@pytest.mark.parametrize("line,expected", [
    ("templates (amqp://%s:%s@…). Next", None), ("(redis://localhost). Next", None), ("[postgres://db:5432/x]", None), ("a redis://[::1]:6379/0 b", None),
    ("(postgres://db7.client-corp.ru).", "(postgres://HASH.example.invalid)."), ("see redis://$ENV.client-corp.ru), or", "see redis://$ENV.HASH.example.invalid), or"),
])
def test_the_punctuation_around_a_url_is_not_part_of_the_host(line, expected):
    import re
    pats = PATTERNS + [("db_connection_amqp", r"""amqps?://[^\s"'<>]+""", [])]
    out = Scrubber(SALT, pii_pattern_defs=pats).scrub_bytes(line.encode()).decode()
    assert re.sub(r"\b[0-9a-f]{12}\.example", "HASH.example", out) == (expected or line)


def test_an_at_sign_in_the_query_does_not_hide_the_host():
    out = scrub("see https://shop.client-corp.ru?mail=a@${x}", scrub_urls=True)
    assert "client-corp" not in out


@pytest.mark.parametrize("line,secret", [
    ("internalID: ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789", "ghp_"), ("fileID: +79991234567", "+7999"),
    ("user_fileID: " + "4000001234567899"[:0] + "4111111111111111", "4111"), ("x timeCreated: 4111111111111111", "4111"), ("PathID: 4111111111111111", "4111"),
])
def test_only_digits_under_unity_keys_are_spared(line, secret):
    assert secret in line and secret not in scrub(line)


# ── keyed phones ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("line,expected", [
    ("  phone: '79991234567',", "  phone: '+0000000000',"),
    ('  "phone": "89991234567"', '  "phone": "+0000000000"'),
    ('  "phone": 79991234567,', '  "phone": 10000000000,'),
    ("телефон: 79991234567", "телефон: 10000000000"),
])
def test_keyed_phone_keeps_its_key_and_quote(line, expected):
    assert scrub(line) == expected
    assert scrub(expected) == expected
    assert regex_findings(expected) == []


def test_unquoted_phone_in_json_still_parses():
    doc = '{"name": "x", "phone": 79991234567, "n": 1}'
    assert json.loads(scrub(doc))["n"] == 1


# ── Unity object ids ────────────────────────────────────────────────────────

CARD = next(f"40000123456789{i:02d}" for i in range(100) if luhn_ok(f"40000123456789{i:02d}"))
INN = "7707083893"


@pytest.mark.parametrize("template", [
    "  m_Father: {{fileID: {n}}}", "  m_Father: {{fileID: -{n}}}", "--- !u!4 &{n}", "--- !u!4 &{n} stripped", "  m_LocalIdentfierInFile: {n}",
    "    internalID: {n}", 'm_Json: "{{\\"fileID\\":{n},\\"type\\":3}}"', '{{"m_FileID": {n}, "m_PathID": 0}}', "timeCreated: {n}",
])
@pytest.mark.parametrize("number", [CARD, INN, "89991234567"])
def test_unity_ids_survive(template, number):
    line = template.format(n=number)
    assert is_valid_ru_legal_id(INN) and luhn_ok(CARD)
    assert scrub(line, secret_literals=[INN]) == line
    assert RuLegalIdDetector().detect(ScanTarget(file_path="a.unity", content=line)) == []
    assert regex_findings(line) == []


def test_the_same_numbers_outside_unity_keys_are_masked():
    text = f"m_Text: {CARD}\ninn: {INN}\nfileID: 1 {CARD}\nprofileID: {INN}\n"
    out = scrub(text, secret_literals=[INN])
    assert CARD not in out and INN not in out
    assert len(RuLegalIdDetector().detect(ScanTarget(file_path="a", content=text))) == 2


SCENE, META = "%YAML 1.1\n%TAG !u! tag:unity3d.com,2011:\n--- !u!1 &5\nGameObject:\n", "fileFormatVersion: 2\nguid: 0a\n"
UNITY_FIELDS = [
    (SCENE, "  hashCode: -@\n"), (SCENE, "  m_HashCode: @\n"), (SCENE, "  materialHashCode: -@\n"), (SCENE, "  m_TextStyleHashCode: @\n"),
    (SCENE, "  randomSeed: @\n"), (SCENE, "  UniqueID: -@\n"), (SCENE, "  references:\n    rid: @\n"), (SCENE, "    - rid: @\n"),
    (META, "  - first:\n      213: -@\n    second: a_0\n"), (SCENE, "      propertyPath: randomSeed\n      value: -@\n"),
    (SCENE, "      propertyPath: m_textInfo.materialHashCode\r\n      value: @\n"), (SCENE, "      propertyPath: items.Array.data[3].UniqueID\n      value: @\n"),
    (SCENE, "    - path: @\n      attribute: 1\n"), (SCENE, "    - path: 5\n      attribute: @\n"),
    (SCENE, "    - serializedVersion: 2\n      path: @\n      attribute: 1\n"), (SCENE, "    - serializedVersion: 2\r\n      path: 5\r\n      attribute: @\r\n"),
    (META, "    nameFileIdTable:\n      hero_0: 5\n      big hero_1: -@\n  spritePackingTag: \n"), ("﻿" + META, "    nameFileIdTable:\n      hero_0: @\n")]
NUMBERS = ["1655123453", "4111111111111111", "79991234567", "89991234567"]


def leaks(text):
    content = ScanTarget(file_path="a.yaml", content=text)
    return [f.matched_value for f in RuLegalIdDetector().detect(content) + regex_findings(text)]


@pytest.mark.parametrize("number", NUMBERS)
@pytest.mark.parametrize("head, body", [("", "  mainObjectFileID: @\n"), ("", "  mainObjectFileID: -@\n"), ("", "  m_SortingLayerID: -@\n"),
                                        ("", "  m_ComponentGlyphIDs: @\n")] + UNITY_FIELDS)
def test_unity_hashes_seeds_and_overrides_survive(head, body, number):
    text = head + body.replace("@", number)
    assert scrub(text, secret_literals=[number]) == text and leaks(text) == []


@pytest.mark.parametrize("number", NUMBERS)
@pytest.mark.parametrize("text", [b for _h, b in UNITY_FIELDS] + [
    '{"UniqueID": @, "name": "x"}', "Create(UniqueID: @, name: x)", "\nrid: @\n", "2026-01-01 INFO\nrid: @ user=1\n", "phones:\n  first:\n    1: @\n",
    '{"hashCode": @}', "\nrandomSeed: @\n", "contact:\n  propertyPath: owner.UniqueID\n  value: @\n", "#" + SCENE + "  UniqueID: @\n",
    SCENE + "  m_Text: @\n", SCENE + "      propertyPath: m_text\n      value: @\n", SCENE + "      propertyPath: phone\n      value: @\n",
    SCENE + "  grid: @\n", SCENE + "  randomSeed: 5\n  phone: @\n", SCENE + "      propertyPath: randomSeed\n      note: a\n      value: @\n",
    META + "    nameFileIdTable:\n      a_0: 5\n  phone: @\n", META + "    nameFileIdTable:\n      a_0: 5\n  user:\n      phone: @\n", META + "      phone: @\n",
    SCENE + "    nameFileIdTable:\n      a_0: @\n"])
def test_the_same_numbers_elsewhere_are_masked(text, number):
    out = scrub(text.replace("@", number), secret_literals=[number])
    assert number not in out
    assert leaks(out) == []


def test_unity_context_is_fast():
    import time
    table = META + "    nameFileIdTable:\n" + "".join(f"      hero_{i}: 1655123453\n" for i in range(3000))
    seeds = SCENE + "  randomSeed: 1655123453\n" * 100_000
    other = SCENE + "      a: 1655123453\n" * 100_000
    for text in (table, seeds, other):
        t = time.time(); out = scrub(text, secret_literals=["1655123453"])
        assert time.time() - t < 10 and (out == text) is (text is not other)


def test_unity_context_works_on_str_and_bytes():
    s = "a: {fileID: 123"
    assert in_unity_id_context(s, len(s) - 3) and in_unity_id_context(s.encode(), len(s) - 3)
    assert not in_unity_id_context("order: 123", 7)


def test_literal_scrubber_still_masks_digit_literals():
    ls = LiteralScrubber(SALT, [INN], "REDACTED_")
    assert INN.encode() not in ls.apply(b"inn=" + INN.encode())


# ── fonts ───────────────────────────────────────────────────────────────────

def test_font_is_recognised_by_extension_and_content(tmp_path):
    from repo_sanitizer.steps.scan import is_font_file
    otf = tmp_path / "a.otf"; otf.write_bytes(b"OTTO" + b"\x00" * 60)
    eot = tmp_path / "a.eot"; eot.write_bytes(b"\x01" * 34 + b"LP" + b"\x00" * 60)
    fake = tmp_path / "notes.ttf"; fake.write_bytes(b"admin@client.ru\n")
    text = tmp_path / "a.txt"; text.write_bytes(b"OTTO is a name")
    assert is_font_file(otf) and is_font_file(eot)
    assert not is_font_file(fake) and not is_font_file(text) and not is_font_file(tmp_path / "missing.ttf")


# ── parallel history scan ───────────────────────────────────────────────────

def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=a", "-c", "user.email=a@b.c", *args], cwd=cwd, check=True, capture_output=True)


class _Killer(RuLegalIdDetector):
    """Kills its own process on one blob — in a forked worker only, as an out-of-memory kill would."""
    parent = os.getpid()

    def detect(self, target):
        if "f77.txt" in target.file_path and os.getpid() != self.parent:
            os._exit(9)
        return super().detect(target)


@pytest.mark.parametrize("cap,detector", [("0", RuLegalIdDetector), ("40", RuLegalIdDetector), ("0", _Killer), ("40", _Killer)])
def test_parallel_history_scan_equals_the_sequential_one(tmp_path, monkeypatch, cap, detector):
    from repo_sanitizer.steps import history_blob_scan as h
    repo = tmp_path / "repo"; repo.mkdir(); _git(repo, "init", "-q")
    for i in range(150):
        (repo / f"f{i}.txt").write_text(f"mail{i % 7}@client{i % 5}.ru\ninn {INN}\nhttp://10.0.0.{i}/x\nphone: '7999123{i:04d}'\n", encoding="utf-8")
    (repo / "bin.dat").write_bytes(b"\x00\x01" * 50)
    _git(repo, "add", "-A"); _git(repo, "commit", "-qm", "x")
    import re
    pats = [types.SimpleNamespace(name="email", pattern=re.compile(r"[\w.]+@[\w.]+\.[a-z]+"), exclude_globs=[], category="PII", severity="HIGH")]
    monkeypatch.setattr(h, "_PAR_MIN_BLOBS", 10)
    monkeypatch.setenv("RS_HISTORY_REPORT_MAX_ROWS", cap)
    rulepack = types.SimpleNamespace(extractor=types.SimpleNamespace(fallback_comment_patterns=[], fallback_enabled=False, languages=[], on_parse_error="fallback"),
                                     max_file_mb=5, binary_deny_extensions=set(), binary_allow_extensions=set())
    monkeypatch.setattr("repo_sanitizer.extractors.treesitter.TreeSitterExtractor.__init__", lambda self, cfg: None)
    monkeypatch.setattr("repo_sanitizer.extractors.fallback.FallbackExtractor.__init__", lambda self, cfg: None)
    got = {}
    for jobs in ("1", "3"):
        monkeypatch.setenv("RS_HISTORY_SCAN_JOBS", jobs)
        out = tmp_path / f"out{jobs}"; out.mkdir()
        ctx = types.SimpleNamespace(rulepack=rulepack, work_dir=repo, artifacts_dir=out, salt=SALT, timings={})
        tally = h.run_history_blob_scan(ctx, [RegexPIIDetector(pats), detector()], report_name="r.json")
        groups = [(f.detector, f.category, f.severity, f.file_path, f.matched_value, n) for f, n in tally.groups()]
        files = {p.name: p.read_bytes() for p in sorted(out.iterdir())}
        got[jobs] = (len(tally), groups, files)
    assert got["1"][0] == 300
    assert got["1"] == got["3"]
    assert ("r.overflow.json" in got["1"][2]) == (cap == "40")


# ── public names of smart contracts ─────────────────────────────────────────

def test_token_standards_and_vrf_key_hashes_are_not_secrets():
    from repo_sanitizer.detectors.secrets import is_public_chain_constant, looks_like_code_expression
    key = "0x" + "c251acd21ec4fb7f" * 4
    for name in ("ERC721Holder", "ERC1155Receiver", "IERC20Metadata", "EIP712", "BEP20Token"):
        assert looks_like_code_expression(name) and is_public_chain_constant(name)
    for match in (f"KeyHash = {key};", f'DEFAULT_KEY_HASH = "{key}"'):
        assert is_public_chain_constant(key, match)
    assert not is_public_chain_constant(key, f"keyHash, privKey = 0x{'1' * 64}, {key}")
    assert not is_public_chain_constant(key, f'PRIVATE_KEY = "{key}"') and not is_public_chain_constant(key)
    assert not looks_like_code_expression("ERCx9Kd8sLw0Zx7Pq2Rt5") and not is_public_chain_constant("Zx9kLm2pQ7")
