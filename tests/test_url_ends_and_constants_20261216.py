"""d1d6c728 (2026-12-16): a host ends at a backtick, a table bar or an HTML entity; socket addresses are masked like web addresses;
protocol constants are not tax ids."""
import re
import time
from pathlib import Path

import pytest

from repo_sanitizer.detectors.base import ScanTarget
from repo_sanitizer.detectors.endpoint import EndpointDetector
from repo_sanitizer.detectors.legal_id import RuLegalIdDetector
from repo_sanitizer.redaction.history_ops import Scrubber

SALT = b"test-salt-32-bytes-long-padding!"
MASK = r"[0-9a-f]{12}\.example\.invalid"


def scrub(text, **kw):
    return Scrubber(SALT, scrub_urls=True, **kw).scrub_bytes(text.encode()).decode()


def production(text):
    """The way Pass-1 runs: the patterns of the tracked rulepack come before the host pass."""
    yaml = pytest.importorskip("yaml")
    pack = Path(__file__).resolve().parents[3] / "rulepack/regex/pii_patterns.yaml"
    if not pack.is_file():
        pytest.skip("the rulepack lives in the parent repository")
    if not hasattr(production, "s"):
        defs = [(p["name"], p["pattern"], p.get("exclude_globs") or []) for p in yaml.safe_load(pack.read_text(encoding="utf-8"))["patterns"]]
        production.s = Scrubber(SALT, scrub_urls=True, pii_pattern_defs=defs)
    return production.s.scrub_bytes(text.encode()).decode()


def ids(text):
    return [f.matched_value for f in RuLegalIdDetector().detect(ScanTarget(file_path="a.ts", content=text))]


@pytest.mark.parametrize("text", [
    "const a = `@`;", "fetch(`@`, b)", "`@` + `${x}`", "see `@`.", "| a | @|b|", "|@|${x}|", "**@**", "href=&quot;@&quot; x", "@&amp;a=1", "'@'", "(@)", "<@>",
    "`@:8080`", "`@/a/${id}`", "`@?a=1`", "@.", "[a](@).",
])
@pytest.mark.parametrize("scheme", ["https", "http", "wss", "ws", "ftp", "sftp", "rtsp", "mqtt"])
def test_only_the_host_is_replaced(text, scheme):
    url = f"{scheme}://api.zephyrix-corp.ru"
    for run in (scrub, production):
        out = run(text.replace("@", url))
        assert re.fullmatch(re.escape(text).replace("@", scheme + "://" + MASK), out), out
        assert run(out) == out
    det = EndpointDetector(set())
    assert det.detect(ScanTarget(file_path="a.ts", content=text.replace("@", url))) and not det.detect(ScanTarget(file_path="a.ts", content=out))


@pytest.mark.parametrize("text", [
    "ws://localhost:3000", "`wss://${host}/ws`", "ws://backend:8080/a", "wss://${location.host}`", "`ws://127.0.0.1`", "wss://stream.binance.com:9443/ws",
    "const u = `https://github.com`;", "news://api.zephyrix-corp.ru", "`https://${host}`", "ws://%s:%d", "mqtt://mosquitto:1883",
])
def test_generic_addresses_stay(text):
    assert scrub(text) == text


@pytest.mark.parametrize("text", ["wss://deploy:Xk9vQ2mLp7@ws.zephyrix-corp.ru/a", "sftp://ivan:Xk9vQ2mLp7@files.zephyrix-corp.ru", "ws://${tenant}.zephyrix-corp.ru`",
                                  "rtsp://admin:Xk9vQ2mLp7@${CAM}/1"])
def test_secrets_and_domains_of_other_schemes_go(text):
    out = scrub(text)
    assert "zephyrix" not in out and "Xk9vQ2mLp7" not in out and "ivan" not in out, out


@pytest.mark.parametrize("line", ["CONSTRUCTOR_ID: @;", "static CONSTRUCTOR_ID = @;", "x.SUBCLASS_OF_ID === @", "if (a.SUBCLASS_OF_ID == @)", "constructorId: @,", "a.CONSTRUCTOR_ID !== @", '"CONSTRUCTOR_ID": @'])
def test_telegram_protocol_constants_stay(line):
    for n in ("1655123453", "7707083893"):
        text = line.replace("@", n)
        assert scrub(text, secret_literals=[n]) == text and ids(text) == []
    assert "7707083893" not in scrub("COMPANY_ID: 7707083893; MY_CONSTRUCTOR_IDS = 7707083893", secret_literals=["7707083893"])


@pytest.mark.parametrize("text", ["connect-src https://*.@ wss://*.@;", "ws://*.@:8080", "`https://*.@/*`", "https://*.@,", "`https://${t}.@` | x", "https://*@", "https://**.@/a", "wss://*.*.@", "https://*@,"])
def test_wildcard_hosts_go(text):
    for run in (scrub, production):
        out = run(text.replace("@", "zephyrix-corp.ru"))
        assert "zephyrix" not in out and out.count("`") == text.count("`"), out


@pytest.mark.parametrize("word", ["x-oauth-basic", "x-access-token"])
def test_the_fixed_password_of_git_hosts_stays(word):
    line = f'RUN git config --global url."https://${{GIT_TOKEN}}:{word}@github.com/".insteadOf "https://github.com/"'
    for run in (scrub, production):
        assert run(line) == line
        out = run(f"https://Xk9vQ2mLp7aB3cD4:{word}@github.com/a https://$T:{word}@git.zephyrix-corp.ru/a ivan.{word}@zephyrix-corp.ru" if run is production else
                  f"https://Xk9vQ2mLp7aB3cD4:{word}@github.com/a https://$T:{word}@git.zephyrix-corp.ru/a")
        assert "zephyrix" not in out and "Xk9vQ2mLp7aB3cD4" not in out and "ivan" not in out, out


@pytest.mark.parametrize("text", ["$TOKEN:@", "@:team/repo.git", "ssh://@/r.git", '"https://" + token + ":@/a.git"'])
def test_the_fixed_word_does_not_hide_a_private_host(text):
    assert production("git@github.com:team/repo.git. git@gitlab.com.") == "git@github.com:team/repo.git. git@gitlab.com."
    for word in ("x-oauth-basic", "x-access-token", "x-oauth-token", "git"):
        for host in ("git.zephyrix-corp.ru", "github.com.zephyrix-corp.ru", "github.com-zephyrix.ru"):
            assert "zephyrix" not in production(text.replace("@", f"{word}@{host}"))


def test_a_refresh_token_and_an_integrity_hash():
    token = "1//0" + "gAbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    for text in (f"token={token}", f'"{token}"', f"x/{token}"):
        assert token not in production(text)
    line = '"integrity": "sha512-Ab3dEf6hIj9lMn2pQr5tUv8x' + token + 'Zz1yXw=="'
    assert production(line) == line


def test_findings_do_not_contain_each_other():
    text = "https://ivan@85.143.7.9/x http://db.zephyrix.internal https://zephyrix-corp.ru 85.143.7.9 " * 3
    got = EndpointDetector(set()).detect(ScanTarget(file_path="a", content=text))
    spans = [(f.offset_start, f.offset_end) for f in got]
    assert len(got) == 12 and not any(a <= c and d <= b for i, (a, b) in enumerate(spans) for j, (c, d) in enumerate(spans) if i != j)
    many = ScanTarget(file_path="a", content="wss://api.zephyrix-corp.ru/a\n" * 100_000)
    t = time.time(); assert len(EndpointDetector(set()).detect(many)) == 100_000
    assert time.time() - t < 30


def test_speed():
    for text in ("a" * 2_000_000, "a: " * 700_000, "`https://api.zephyrix-corp.ru`" * 60_000, "wss://" * 300_000, "https://" + "a`" * 500_000):
        t = time.time(); ids(text); scrub(text)
        assert time.time() - t < 15, text[:20]
