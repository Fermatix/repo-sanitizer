"""a8cd69b5, 651da709 (2026-12-16): a timestamp taken for an ИНН in code stays a number, a file name after a variable is not a host,
public blockchain hosts are kept."""
import json
import re
import time

import pytest

from repo_sanitizer.buildsafe import parse_endpoint
from repo_sanitizer.detectors.endpoint import _is_kept_url_host
from repo_sanitizer.detectors.legal_id import is_valid_ru_legal_id
from repo_sanitizer.redaction.history_ops import LiteralScrubber, Scrubber

SALT = b"test-salt-32-bytes-long-padding!"
TS = next(str(n) for n in range(1_655_123_450, 1_655_123_500) if is_valid_ru_legal_id(str(n)))


def sub(text, **kw):
    return LiteralScrubber(SALT, [TS, "7707083893"], "REDACTED_", **kw).apply(text.encode()).decode()


@pytest.mark.parametrize("line", [
    "await program.methods.create(new BN(@), user)", "const START = @;", "start_at = @", "x = [1, 2, @, 4]", '{"createdAt": @, "id": 7}',
    "  created: @", "if (now >= @) {", "return @;", "  startsAt: @,", "foo('a', @)", "x = now - @", "T = @  # start", "T = @ // start",
    "INSERT INTO t VALUES (1, 'a', @);", "int a = @;\r",
    "'created_at' => @,", "return ['ts' => @];", "const f = () => @;", "const winnerDeadline = @;", "pinnedAt = @;", "let inner = @;",
    "spinner.start(@);", "el.innerHTML = String(@);", "x = @/2", "x = 1000*@", "x = -@", "const a = @n;", "let a: u64 = @u64;", "let b = @ as u64;",
    "x = @ if y else 0", "#define START @", "case @:", "<Timer ts={@} />", "UPDATE t SET ts=@ WHERE id=1;", "SELECT 1 WHERE a = 2 AND b > @ AND c",
    "long a = @L;", "tax = @;".replace("tax", "taxi"),
])
def test_a_timestamp_in_code_stays_a_number(line):
    out = sub("a\n" + line.replace("@", TS) + "\nb")
    n = re.findall(r"\d{10}", out)
    assert len(n) == 1 and out == "a\n" + line.replace("@", n[0]) + "\nb" and n[0] != TS, out
    assert int(n[0]) < 2 ** 31 and not is_valid_ru_legal_id(n[0])


@pytest.mark.parametrize("line", [
    'x = "@"', "x = '@'", "x = `@`", "реквизиты @, адрес", "1,ООО Ромашка,@,Казань", "<td>@</td>", "ИНН: @", '{"inn": @}', "INN = @", "taxId: @",
    "company_inn = @", "companyInn = @;", "orgINN = @;", "ИНН = @", '"ИНН": @,', "$arr['Инн'] = @;", 'print("ОГРН", @)', "КПП=@", "tax_id = @;",
    "версия 1.@.2", "path/to/@/x", "https://a.ru/?id=@&x", "see @", "name @ surname", "don't (@)", "0x@", "a@b = 1",
])
def test_elsewhere_it_is_a_marker(line):
    out = sub(line.replace("@", TS))
    assert TS not in out
    if line not in ("https://a.ru/?id=@&x",):
        assert "REDACTED_" in out, out


def test_a_column_of_numbers_keeps_the_marker():
    assert sub(f"{TS}\n{TS}\n").count("REDACTED_") == 2 and sub(f"ИНН\n{TS}\n").count("REDACTED_") == 1
    assert "REDACTED" not in sub(f"x = [\n  {TS},\n  {TS}\n]")


def test_only_timestamps_and_never_credentials():
    assert "REDACTED_" in sub("x = 7707083893")
    from repo_sanitizer.redaction.history_ops import hash12
    mask = b"REDACTED_" + hash12(SALT, TS.encode()).encode()
    assert "REDACTED_" in sub(f"x = {TS}", credential_masks={mask: False})
    s = Scrubber(SALT, secret_literals=[TS], credential_literals=[TS])
    assert b"REDACTED_" in s.scrub_bytes(f"pin = {TS};".encode()) and s.secret_report()["secrets"]


def test_a_label_in_cp1251_is_a_label():
    out = LiteralScrubber(SALT, [TS], "REDACTED_").apply(f"ИНН = {TS}\nсрок = {TS}".encode("cp1251")).decode("cp1251")
    assert out.startswith("ИНН = REDACTED_") and out.count("REDACTED_") == 1


@pytest.mark.parametrize("indent", [None, 0, 1])
def test_json_still_parses_and_the_result_is_stable(indent):
    doc = {"items": [{"id": i, "name": f"n{i}", "createdAt": int(TS)} for i in range(60)], "a": [int(TS), 5], "b": {"c": int(TS)}}
    out = sub(json.dumps(doc, indent=indent))
    got = json.loads(out)
    assert got["a"][0] == got["b"]["c"] == got["items"][59]["createdAt"] != int(TS) and sub(out) == out


def test_the_same_in_chunks(monkeypatch):
    """Wherever a big file is cut, the value is gone; a number at the very start of a chunk may become a marker."""
    text = "".join(f"  start_{i} = {TS};\n" for i in range(3000)).encode()
    whole = Scrubber(SALT, secret_literals=[TS]).scrub_bytes(text)
    monkeypatch.setenv("RS_SCRUB_CHUNK_MB", "0.01")
    parts = Scrubber(SALT, secret_literals=[TS]).scrub_bytes(text)
    assert TS.encode() not in whole + parts and b"REDACTED" not in whole and parts.count(b"REDACTED") < 30


def test_the_new_hosts_are_in_the_rulepack_too():
    from pathlib import Path
    pack = Path(__file__).resolve().parents[3] / "rulepack/regex/pii_patterns.yaml"
    if not pack.is_file():
        pytest.skip("the rulepack lives in the parent repository")
    text = pack.read_text(encoding="utf-8")
    for h in ("solana.com", "apr.dev", "etherscan.io", "binance.org", "uniswap.org", "coingecko.com"):
        assert h.replace(".", "\\.") in text, h


def test_the_number_context_is_linear():
    for unit in ('"', "'", "(", "[", ",", "\\\\", "a:", "= ", '"a', "{", "{,", "(a,", "#define ", " ", "a"):
        line = unit * (390 // len(unit)) + TS + ";"
        for text in ((line + "\n") * 5000, line * 5000, unit * (200_000 // len(unit)) + TS + ";"):     # ~2 MB each
            t = time.time(); sub(text)
            assert time.time() - t < 3, unit


@pytest.mark.parametrize("url", [
    "http://{$domain}{$path}wp-activate.php", "https://${BASE}remoteEntry.js", "http://%s%sindex.html", "https://${HOST}${PATH}app.min.css",
])
def test_a_file_after_a_variable_is_not_a_host(url):
    assert parse_endpoint(url).hosts == []


@pytest.mark.parametrize("url, host", [
    ("https://${TENANT}.client.ru/a.php", "client.ru"), ("https://{s}.tile.client.sh/x", "tile.client.sh"), ("https://${X}.acme.rs", "acme.rs"),
    ("https://${X}client.ru", "client.ru"),
])
def test_a_domain_after_a_variable_is_a_host(url, host):
    assert [url[a:b] for a, b in parse_endpoint(url).hosts] == [host]


@pytest.mark.parametrize("host", ["api.devnet.solana.com", "explorer.solana.com", "anchor.projectserum.apr.dev", "api.etherscan.io",
                                  "bsc-dataseed.binance.org", "fapi.binance.com", "api.coingecko.com"])
def test_public_chain_hosts_are_kept(host):
    assert _is_kept_url_host(host, set())


@pytest.mark.parametrize("host", ["acme.solana-mainnet.quiknode.pro", "solana.client.ru", "client-solana.com", "eth.client.io"])
def test_private_nodes_are_masked(host):
    assert not _is_kept_url_host(host, set())
