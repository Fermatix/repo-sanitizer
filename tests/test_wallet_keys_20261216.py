"""4c10d0a0, 4cc9b9ed (2026-12-16): seed phrases, 32-byte private keys and Solana key pairs are found without a name beside them and
replaced by values of the same shape. Every secret here is derived at run time from a counter."""
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from repo_sanitizer import wallet_keys as W
from repo_sanitizer.bip39 import WORDS
from repo_sanitizer.buildsafe import contains_mask
from repo_sanitizer.detectors.base import ScanTarget
from repo_sanitizer.detectors.regex_pii import RegexPIIDetector
from repo_sanitizer.detectors.wallet import WalletKeyDetector
from repo_sanitizer.redaction.history_ops import Scrubber

SALT = b"test-salt-32-bytes-long-padding!"


def key(n):
    return hashlib.sha256(b"key%d" % n).hexdigest()


def phrase(n, size=12):
    entropy = hashlib.sha256(b"phrase%d" % n).digest()[:size * 4 // 3]
    bits = int.from_bytes(entropy, "big") << size // 3 | hashlib.sha256(entropy).digest()[0] >> 8 - size // 3
    return " ".join(WORDS[bits >> 11 * (size - 1 - i) & 2047] for i in range(size))


def broken(n):
    """Twelve list words whose checksum does not fit."""
    for w in WORDS:
        words = phrase(n).split()[:11] + [w]
        if not W._checksum_fits(words):
            return " ".join(words)


def pair(n):
    seed = hashlib.sha256(b"pair%d" % n).digest()
    return seed + W._ed_public(seed)


def _production():
    """The scrubber with the tracked rulepack, from the neighbouring test file."""
    spec = importlib.util.spec_from_file_location("url_ends", Path(__file__).with_name("test_url_ends_and_constants_20261216.py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod.production


def found(text, path="a.ts"):
    return [text[h.start:h.end] for h in W.find(text, path)]


def wif(n, version=0x80, compressed=True):
    body = bytes([version]) + hashlib.sha256(b"wif%d" % n).digest() + (b"\1" if compressed else b"")
    return W._b58encode(body + hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4])


def test_the_word_list_is_the_official_one():
    assert hashlib.sha256(("\n".join(WORDS) + "\n").encode()).hexdigest() == "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"


def test_the_key_derivation_is_rfc_8032():
    for seed, public in (("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
                         ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")):
        assert W._ed_public(bytes.fromhex(seed)).hex() == public


@pytest.mark.parametrize("size", [12, 15, 18, 21, 24])
def test_a_seed_phrase_needs_no_name(size):
    for n in range(5):
        p = phrase(n, size)
        for text in (p, f'"{p}"', f"MNEMONIC={p}\nA=1", f"// {p}", f"x: {p}.", f"{p} something", f"my wallet {p}", f"the {p} is", f"`{p}`", f"secret seed phrase {p}", f"key {p} wallet",
                     json.dumps(p.split()), ",".join(p.split()), p.replace(" ", "  "), p.replace(" ", "\n"), "\n".join(f"{i}. {w}" for i, w in enumerate(p.split(), 1)) + "\n"):
            got = found(text)
            assert len(got) == 1 and re.findall("[a-z]+", got[0]) == p.split(), (text, got)


def test_a_phrase_with_a_wrong_checksum_needs_a_name():
    b = broken(1)
    assert found(f'const note = "{b}"') == []
    for text in (f"MNEMONIC={b}", f'mnemonic: "{b}"', f"seed phrase: {b}", f'Wallet.fromMnemonic("{b}")', f"WALLET_SEED='{b}'"):
        assert found(text) == [b], text
    for text in (f"phrase\n{b}", f"sudden hand seed\n{b}", f"a seed of doubt that grew into something else, {b}"):
        assert found(text) == [], text


@pytest.mark.parametrize("text", [
    "the quick brown fox jumps over the lazy dog and then it runs away from the farm", " ".join(WORDS), "\n".join(WORDS), json.dumps(WORDS), ", ".join(WORDS[:100]),
    "test test test test test test test test test test test junk", "abandon " * 11 + "about", "legal winner thank year wave sausage worth useful legal winner thank yellow",
    "bottom drive obey lake curtain smoke basket hold race lonely fit walk", "const a = " + "x y z " * 400,
])
def test_prose_word_lists_and_published_phrases_stay(text):
    assert found(text) == [] and found("MNEMONIC=" + text if len(text) < 200 and "fox" not in text and " y " not in text else "") == []


@pytest.mark.parametrize("text", [
    "PRIVATE_KEY=0x@", "DEPLOYER_PK=@", "Private key: 0x@", "**Private Key**: `@`", "the private key is 0x@", "secret key = @", "uint256 pk = 0x@;", "sk = '@'", 'privateKey: "0x@"', "private_key = '@'", 'new ethers.Wallet("0x@", provider)', "new Wallet(`0x@`)", "privateKeyToAccount('0x@')",
    "vm.startBroadcast(0x@);", "vm.addr(0x@)", "vm.sign(0x@, digest)", "cast send --private-key 0x@ --rpc", "--private-key=@", "uint256 internal constant deployerPk = 0x@;",
    'const pk: Hex = "0x@";', 'let w: LocalWallet = "@".parse()?;', '"0x@".parse::<PrivateKeySigner>()', 'PrivateKeySigner::from_str("0x@")', 'Account.from_key("0x@")',
    'crypto.HexToECDSA("@")', 'SigningKey::from_bytes(&hex!("@"))', 'ECPair.fromPrivateKey(Buffer.from("@", "hex"))', "wallet.add('0x@')", "SIGNER_KEY: '0x@'",
    '{"address": "0x52908400098527886E0F7030069857D2E4169EE7", "privateKey": "@"}', "address,private key\n0x52908400098527886E0F7030069857D2E4169EE7,0x@",
    'networks: { main: { chainId: 1, accounts: ["0x@"] } }', "// hardhat\naccounts: [\n  '0x@', // one\n  '@',\n]", 'gasPrice: 1, accounts: process.env.K ? "a" : ["@"]', "PRIVATE_KEYS=0x@,0x@",
    'const PRIVATE_KEYS: string[] = ["0x@", "0x@"]', 'let private_keys: &[&str] = &["@"]', 'var privateKeys = []string{"@", "@"}', 'let private_keys = vec!["@"]', 'uint256[2] memory privateKeys = [0x@, 0x@]',
    'networks: { a: { accounts: process.env.K !== undefined ? [process.env.K] : ["0x@"] } }', 'networks: { a: { accounts: (process.env.PK !== undefined) ? [process.env.PK] : ["0x@", "0x@"] } }',
    'networks: {a: 1}, accounts: isProd() ? ["0x@"] : ["0x@"],', 'const privateKeys = loadKeys() || ["0x@", "0x@"];', 'const privateKeys = Object.freeze(["0x@", "0x@"]);', 'const secretKeys = new Set(["@", "@"]);',
    'const privateKeys = z.array(z.string()).parse(["0x@", "0x@"]);', 'privateKeys: [["@", "@"]]', 'networks: 1, accounts: [...base, "0x@"]', 'networks: 1, accounts: [process.env.PK, "0x@"]',
    'networks: { a: { accounts:\n  process.env.K !== undefined\n    ? [process.env.K]\n    : ["0x@"] } }', 'privateKeys:\n  [\n    "@",\n    "@"\n  ]',
    'PRIVATE_KEYS = ("@", "@")', 'private_keys:\n  - "@"\n  - "@"\n  - 0x@ # three\n  - @\n', "const privateKeys = [\n  '0x@',\n  '0x@',\n] as const",
 'networks: { a: { url: "u", chainId: 1, accounts: ["0x@"] } }',
    'import { ethers } from "ethers"\nconst WALLETS = ["0x@", "0x@"]', '// TODO move this to env\nchainId: 1, accounts: ["0x@"]', 'networks: { main: { url: u, accounts: ["0x@"] } }',
    'secret_key: &str = "@"', "ownerKey := \"@\"", "export BOT_PRIVATE_KEY='0x@'", "config.wallet.privateKey = '@'", '"private_keys": ["@",\n"@"]',
])
def test_a_key_in_a_context_is_found(text):
    keys = iter(map(key, range(9)))
    text = re.sub("@", lambda _m: next(keys), text)
    want = re.findall(r"(?:0x)?[0-9a-f]{64}", text)
    assert found(text) == want, text


@pytest.mark.parametrize("text", [
    'const txHash = "0x@"', "bytes32 public constant MINTER_ROLE = 0x@;", 'topics: ["0x@", "0x@"]', "sha256:@", '"integrity": "@"', "PUBLIC_KEY=@", 'publicKey: "0x@"', "bytes32 salt = 0x@;",
    'export const pk = "@"', '{"pk": "@"}', "user_pk = '@'", "bytes32 internal constant OWNER_KEY = 0x@;", "bytes32 private constant _ADMIN_KEY = 0x@;", "accountCacheKey: '@'", "MAIN_KEY = '@'",
    'accounts: ["0x@"]', 'const signers = ["0x@"]', '// sui, ethers\nconst wallets = ["0x@"]', 'getWallet("0x@")', 'trackWallet("0x@")', 'api.wallet("0x@")', 'expected_shared_secret = "@"',
    'secret_version = "@"', 'encryptedPrivateKey: "@"', "0x52908400098527886E0F7030069857D2E4169EE7,0x@\n", "0x@\n0x@\n", "@", "@\n\n@\n", 'getPublicKey("@")', 'map.from_key("@")',
    'hashes:\n  - "@"\n  - "@"\n', 'networks: 1, accounts:a,hashes:["@","@"]', 'var secretKey=f(1);g(["@","@"])', 'sk=1;T=["@","@"]', '{privateKey:x,points:[["@","@"]]}', 'if (a.secret) { run(["@"]) }',
    'SECRET_KEY = os.environ["SECRET_KEY"]\nALLOWED_HASHES = [\n  "@",\n  "@",\n]', 'const privateKey = process.env.PK\nconst digests = ["@", "@"]', 'private_key = read()\nx = 1\nroots = ["@"]',
    'secretKey=a\nT=[["@","@"]]', 'secret = ("sha256", "@")', 'private_key:\n  file: a\ndigests:\n  - "@"\n  - "@"\n',
    'storageKeys: ["0x@"]', '"0x52908400098527886E0F7030069857D2E4169EE7": "0x@",', "@  dist/app.js\n", "a @ b", 'proof: ["0x@", "0x@"]', 'hash("0x@")', "bytes32 root = 0x@;", "privateKeyHash: '@'",
    "PRIVATE_KEY=0x" + "0" * 63 + "1", "PRIVATE_KEY=0x" + "1" * 64, "PRIVATE_KEY=0x" + "0123456789abcdef" * 4, "PRIVATE_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    'accounts: ["0x4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d"]', "PRIVATE_KEY=0x@ab", "new Wallet(process.env.PRIVATE_KEY)", 'receipts["0x@"]', 'Digest = hex"@";',
])
def test_hashes_public_keys_and_published_keys_stay(text):
    keys = iter(map(key, range(9)))
    assert found(re.sub("@", lambda _m: next(keys), text)) == []


def test_the_row_of_an_accounts_list_ends_with_the_list():
    a, b, c = map(key, range(3))
    assert found(f'chainId: 1, accounts: ["0x{a}"],\nhash: "0x{b}",\nroots: ["0x{c}"]') == ["0x" + a]
    assert found(f'chainId: 1, accounts: ["0x{a}", "0x{b}"], salt: "0x{c}"') == ["0x" + a, "0x" + b]


@pytest.mark.parametrize("text", ["vm.sign(0x@, 0x#)", "cast send --private-key 0x@ 0x#", "PRIVATE_KEY=0x@\n0x#", 'private_key = "@"\n"#"', 'new ethers.Wallet("0x@", "0x#")', "the private key is 0x@, 0x#"])
def test_the_value_after_a_key_is_not_a_key(text):
    assert found(text.replace("@", key(1)).replace("#", key(2))) == [x for x in ("0x" + key(1), key(1)) if x in text.replace("@", key(1))][:1]


@pytest.mark.parametrize("path,ours", [("keys.txt", True), ("data/private_keys.csv", True), ("keys/deployer.txt", True), ("pk.txt", True), ("wallets/1.txt", True), ("secrets/deployer", True), ("publisher_private_key.txt", True),
                                       ("cache-keys.txt", False), ("public_keys/a.txt", False), ("primary_keys/ids.txt", False), ("src/wallet/checksums.txt", False),
                                       ("secrets/txids.txt", False), ("privacy/blocklist.txt", False), ("private/etag.txt", False), ("db/seeds/001.txt", False), ("ssh_keys/known_hosts", False),
                                       ("keys/hashes.txt", False), ("my_private-keys", True), ("walletKeys.txt", True), ("bot/secret_ids.txt", True), ("secret.sha256", False), ("keys/app.sha256", False), ("keys/a/b.txt", False), ("wallets.txt", True), (".secret", True), ("<history:ab12/bot/my_keys.txt>", True), ("app.sha256", False),
                                       ("txs.txt", False), ("public_keys.txt", False), ("pubkeys.txt", False), ("wallet.sha256", False), ("wallet_txs.txt", False), ("monkeys.txt", False)])
def test_a_file_of_bare_values_needs_a_name(path, ours):
    a, b = key(1), key(2)
    assert found(f"0x{a}\n{b}\n", path) == (["0x" + a, b] if ours else []), path
    assert found(f"0x52908400098527886E0F7030069857D2E4169EE7,{a}\n", path) == ([a] if ours else []), path


@pytest.mark.parametrize("head", ["module.exports={doubles:{step:4,points:[[", "points: [[", "x=[", "}]);var t=[", "f(e,[", "points:["])
@pytest.mark.parametrize("before", ['var o={secret:e,privateKey:n};', 'a.privateKey=b,', 'web3.accounts=[];', 'PRIVATE_KEYS:[a],', 'secret:function(e){return e},'])
def test_a_list_belongs_to_the_nearest_name(before, head):
    rows = ",".join(f'["{key(i)}","{key(i + 50)}"]' for i in range(20)).lstrip("[") if "[[" in head else ",".join(f'"{key(i)}"' for i in range(20))
    assert found(before + head + rows + "]}") == [], (before, head)


def test_word_lists_in_rows_are_not_phrases():
    for size in (12, 13, 15, 16, 18, 21, 24, 25):
        rows = [WORDS[i:i + size] for i in range(0, 2048, size)]
        for sep, left, right in ((" ", "", ""), (", ", "", ","), ('", "', '"', '",')):
            assert found("\n".join(left + sep.join(r) + right for r in rows)) == [], (size, sep)
    shuffled = sorted(WORDS, key=lambda w: hashlib.sha256(w.encode()).digest())
    assert found("\n".join(" ".join(shuffled[i:i + 12]) for i in range(0, 2040, 12))) == []
    assert found("\n".join(shuffled)) == []
    good = "\n".join(phrase(i) for i in range(40))
    assert len(found(good)) == 40, "a file of real phrases"
    named = "\n".join(" ".join(shuffled[i:i + 12]) for i in range(0, 2040, 12)) + f"\n\nMNEMONIC={phrase(1)}\n"
    assert found(named) == [phrase(1)], "a named phrase beside a word list"


def test_a_key_pair_is_proved():
    p = pair(1)
    good = [json.dumps(list(p)), json.dumps(list(p), indent=2), str(list(p)).replace(" ", ""), W._b58encode(p), p.hex(), "0x" + p.hex().upper()]
    for text in good:
        assert found(f"x = {text};") == [text]
    wrong = bytes([p[0] ^ 1]) + p[1:]
    table = list(range(64))
    for text in (json.dumps(list(wrong)), W._b58encode(wrong), wrong.hex(), hashlib.sha512(b"x").hexdigest(), json.dumps(table), json.dumps([300] + list(p)[1:]), json.dumps(list(p)[:63]), json.dumps(list(p) + [1]), "[" + "0," * 63 + "0]"):
        assert found(f"x = {text};") == [], text


def test_a_bitcoin_key_is_proved():
    for n, (version, compressed) in enumerate(((0x80, True), (0x80, False), (0xEF, True), (0xEF, False))):
        w = wif(n, version, compressed)
        assert found(f"key: {w};") == [w] and found(w[:-1] + ("a" if w[-1] != "a" else "b")) == []
        out = W.same_shape(SALT, w)
        assert out != w and len(out) == len(w) and contains_mask(out) and found(out) == []


def test_a_dump_of_signatures_is_given_up_and_a_key_among_a_few_is_not():
    sig = lambda n: hashlib.sha512(b"sig%d" % n).digest()
    assert found("\n".join([*(W._b58encode(sig(n)) for n in range(50)), W._b58encode(pair(3))])) == [W._b58encode(pair(3))]
    t = time.perf_counter()
    assert found("\n".join(sig(n).hex() for n in range(30_000))) == []
    assert time.perf_counter() - t < 4


def test_the_replacement_has_the_same_shape_and_stays():
    values = ["0x" + key(1), key(2).upper(), phrase(1), phrase(2, 24), json.dumps(phrase(3, 15).split())[1:-1].strip('"'), json.dumps(list(pair(1)), indent=1), W._b58encode(pair(2))]
    for v in values:
        out = W.same_shape(SALT, v)
        assert out != v and out == W.same_shape(SALT, v) and contains_mask(out), v
        assert re.sub("[0-9a-zA-Z]+", "#", out) == re.sub("[0-9a-zA-Z]+", "#", v), "the same separators"
        for text in (f"PRIVATE_KEY={out}", f'accounts: ["{out}"]', f"MNEMONIC={out}", out, f"keypair = {out}"):
            assert found(text) == [], (v, text)
    assert W.same_shape(SALT, "0x" + key(1))[2:] == W.same_shape(SALT, key(1).upper()) == W.hex_replacement(SALT, key(1))
    assert W._checksum_fits(W.same_shape(SALT, phrase(1)).split()) and W._checksum_fits(W.same_shape(SALT, phrase(2, 24)).split())
    p = pair(4)
    for other in (p.hex(), "0x" + p.hex().upper(), W._b58encode(p)):
        assert W.pair_bytes(W.same_shape(SALT, other)) == W.pair_bytes(W.same_shape(SALT, json.dumps(list(p)))), "one key, one replacement"
    assert set(W.spellings(json.dumps(list(p)))) == set(W.spellings(W._b58encode(p))) and p[:32].hex() in W.spellings(p.hex()) and W.spellings("0x" + key(1)) == []
    assert contains_mask(W.same_shape(SALT, "\n".join(f"{i}. {w}" for i, w in enumerate(phrase(9).split(), 1))))
    masked = bytes(json.loads(W.same_shape(SALT, json.dumps(list(pair(1))))))
    assert masked[32:] == W._ed_public(masked[:32])
    assert W.same_shape(SALT, phrase(1)) != W.same_shape(SALT, phrase(2)) and W.same_shape(SALT, "0x" + key(1)) != W.same_shape(SALT, "0x" + key(2))
    assert W.same_shape(SALT, "Xk9vQ2mLp7") is None and W.same_shape(SALT, " ".join(["zzz"] * 12)) is None


def test_a_found_value_goes_everywhere_and_the_rules_keep_the_replacement():
    yaml = pytest.importorskip("yaml")
    pack = Path(__file__).resolve().parents[3] / "rulepack/regex/pii_patterns.yaml"
    if not pack.is_file():
        pytest.skip("the rulepack lives in the parent repository")
    defs = yaml.safe_load(pack.read_text(encoding="utf-8"))["patterns"]
    k, p, kp = "0x" + key(5), phrase(5), json.dumps(list(pair(5)))
    text = f'PRIVATE_KEY={k}\nconst privateKey = "{k}";\nassert_eq!(decrypt(x), "{k}");\nuint256 pk = {k};\nMNEMONIC="{p}"\nseed = {p}\nid = {kp}\nsecret_key: "{k}"\n'
    s = Scrubber(SALT, scrub_urls=True, pii_pattern_defs=[(d["name"], d["pattern"], d.get("exclude_globs") or []) for d in defs], secret_literals=[k, p, kp], credential_literals=[k, p, kp])
    out = s.scrub_bytes(text.encode()).decode()
    assert k not in out and key(5) not in out and p not in out and kp not in out and "REDACTED" not in out, out
    assert out.count(W.same_shape(SALT, k)) == 5 and s.scrub_bytes(out.encode()).decode() == out
    target = ScanTarget(file_path="a.ts", content=out)
    assert WalletKeyDetector().detect(target) == []
    from repo_sanitizer.rulepack import load_rulepack
    assert [f.matched_value for f in RegexPIIDetector(load_rulepack(pack.parents[1]).pii_patterns).detect(target)] == []


@pytest.mark.parametrize("literal", ["0x" + key(8), key(8), "0x" + key(8).upper(), key(8).upper()])
def test_every_spelling_of_a_found_key_goes(literal):
    k = key(8)
    s = Scrubber(SALT, secret_literals=[literal], credential_literals=[literal])
    text = f"0x{k} {k} 0x{k.upper()} 0X{k} {k.upper()} k_{k}_x log:{k}.\n{k}0 {key(9)}"
    out = s.scrub_bytes(text.encode()).decode()
    m = W.hex_replacement(SALT, k)
    assert out == f"0x{m} {m} 0x{m} 0X{m} {m} k_{m}_x log:{m}.\n{k}0 {key(9)}"
    assert [e["kind"] for e in s.secret_report()["secrets"]] == ["wallet_key"]


@pytest.mark.parametrize("line", ["https://gateway.thegraph.com/api/@/subgraphs/id/5zvR82QoaXYFyDEKLZ9t6v9adgnptxYpKpSbxtgVENFV", "https://gateway-arbitrum.network.thegraph.com/api/@/subgraphs/id/x",
                                  "https://pro-api.llama.fi/@/api/protocols", "wss://relay.walletconnect.com/?projectId=@", "https://rpc.walletconnect.org/v1/?chainId=eip155:1&projectId=@"])
def test_the_key_behind_a_public_host_goes(line):
    production = _production()
    k = key(3)[:32]
    out = production(line.replace("@", k))
    assert re.fullmatch(re.escape(line).replace("@", "REDACTED_[0-9a-f]{12}"), out), out


def test_public_addresses_without_a_key_stay():
    production = _production()
    for line in ("https://relay.flashbots.net", "https://api.thegraph.com/subgraphs/name/uniswap/uniswap-v3", "https://book.getfoundry.sh/anvil", "KAFKA_CLIENT_ID=bsc.acme1.sniper.events.v2",
                 "kafka-client-id: orders.service.production2"):
        assert production(line) == line
    assert "orders.service.production2" not in production("OAUTH_CLIENT_ID=orders.service.production2")


def test_the_journal_names_a_wallet_key():
    k, p, w = key(7), phrase(7), "Qx7" + "mP2vLk9RtZ8wNb4"
    s = Scrubber(SALT, secret_literals=[k, p, w], credential_literals=[k, p, w])
    s.scrub_bytes(f"{k} {p} {w}".encode())
    got = {e["kind"]: e for e in s.secret_report()["secrets"]}
    assert set(got) == {"wallet_key", "secret_scanner"} and len(s.secret_report()["secrets"]) == 3
    assert not any(e["words"] for e in got.values()) and got["secret_scanner"]["random"]
    assert k not in json.dumps(s.secret_report()) and p not in json.dumps(s.secret_report())


@pytest.mark.parametrize("value,random", [("a1b2c3d4e5f6a7b8c9d0e1f2", True), ("your_api_key_here", False), ("xxxxxxxxxxxxxxxx1234", False), ("0123456789abcdef0123", False),
                                          ("ChangeMePlease", False), ("sk_test_" + "4eC39HqLyjWDarjtT1", True), ("000000000000000000", False)])
def test_what_looks_generated(value, random):
    from repo_sanitizer.redaction.history_ops import _looks_generated
    assert _looks_generated(value.encode()) is random


@pytest.mark.parametrize("text", [
    "word " * 400_000, '"abc", ' * 300_000, "[" * 1_000_000, "1," * 1_000_000, "[" + "1, " * 700_000, "0x" + "a" * 2_000_000, (key(1) + "\n") * 30_000, (key(1) + " ") * 30_000,
    'chainId accounts: [' + f'"0x{key(1)}", ' * 25_000 + "]", "\n".join(WORDS) * 120, "1. a\n" * 300_000, "ripple\n" * 400_000, key(1) * 2 + " " + (key(1) + key(2) + "\n") * 20_000, "K" * 2_000_000, "secret:1,points:[" + f'["{key(1)}","{key(2)}"],' * 12_000 + "]", "[" * 400_000 + f'"{key(1)}"', f'a[1]=["{key(1)}"];' * 15_000, f'(["{key(1)}"' * 15_000, "private_keys:\n" + f"  - {key(1)}\n" * 20_000,
    (W._b58encode(hashlib.sha512(b"q").digest()) + "\n") * 15_000, "private key " * 200_000, "--private-key " * 150_000, "new Wallet(" * 200_000, "0x52908400098527886E0F7030069857D2E4169EE7," * 50_000, "5" * 2_000_000, f'a("0x{key(1)}"); ' * 25_000, "a: " * 700_000 + key(1), " ".join(WORDS) * 120, ("[" + "7," * 63 + "7]") * 10_000,
    "abandon " * 250_000, '"' + " " * 1_000_000 + '"', "zoo\t \t" * 300_000,
])
def test_long_inputs_are_linear(text):
    t = time.perf_counter()
    W.find(text)
    assert time.perf_counter() - t < 6


@pytest.mark.skipif(not shutil.which("gitleaks"), reason="needs gitleaks")
def test_the_whole_history_is_rewritten(tmp_path, monkeypatch):
    pytest.importorskip("git_filter_repo")
    from repo_sanitizer.pipeline import run_sanitize
    monkeypatch.setenv("REPO_SANITIZER_SALT", SALT.decode())
    repo = tmp_path / "r"; repo.mkdir()
    env = {**os.environ, **{f"GIT_{r}_{k}": v for r in ("AUTHOR", "COMMITTER") for k, v in (("NAME", "Dev"), ("EMAIL", "dev@zephyrix-corp.ru"))}}
    git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, env=env)
    git("init", "-q", "-b", "main")
    k, p, kp = "0x" + key(11), phrase(11), json.dumps(list(pair(11)))
    (repo / "hardhat.config.js").write_text(f'module.exports = {{ networks: {{ main: {{ accounts: ["{k}"] }} }} }};\n')
    (repo / "seed.md").write_text(f"Deploy wallet: {p}\n")
    (repo / "id.json").write_text(kp + "\n")
    git("add", "."); git("commit", "-qm", "one")
    (repo / "hardhat.config.js").write_text("module.exports = { networks: {} };\n"); (repo / "seed.md").unlink(); (repo / "id.json").unlink()
    (repo / "a.test.js").write_text(f'expect(decrypt(x)).toBe("{k}");\n')
    (repo / "deploy.log").write_text(f"imported {k[2:]}\nIMPORTED {k[2:].upper()}\n")
    (repo / "half.ts").write_text(f'const seed = "{pair(11)[:32].hex()}"; const both = "{W._b58encode(pair(11))}";\n')
    (repo / "app.sha256").write_text(key(12) + "\n"); (repo / "Dockerfile").write_text(f'RUN echo "{key(12)}  app" | sha256sum -c -\n')
    git("add", "-A"); git("commit", "-qm", "two")
    out = tmp_path / "out"
    run_sanitize(source=str(repo), out_dir=out, rulepack_path=Path(__file__).parent.parent / "repo_sanitizer" / "rules", salt_env="REPO_SANITIZER_SALT")
    log = subprocess.run(["git", "-C", str(out / "work"), "log", "--all", "-p"], capture_output=True, text=True, check=True).stdout
    assert k not in log and p not in log and kp not in log and "deadbeef" in log and "abandon abandon" in log and "222, 173, 190, 239" in log, log
    assert "REDACTED" not in log and k[2:] not in log.lower() and log.count(key(12)) == 2 and pair(11)[:32].hex() not in log and W._b58encode(pair(11)) not in log
    journal = json.loads((out / "artifacts" / "history_secrets.json").read_text())
    assert [e["kind"] for e in journal["secrets"]].count("wallet_key") == 4, "the key, the phrase and two notations of the pair"


def test_the_path_of_a_translation_is_a_name():
    production = _production()
    for line in ("invalidToken = 'error.invalid_token',", "resetPassword: 'auth.resetPassword.title',", 'wrongToken: "errors.wrong-token",', 'token: "messages.tokenExpired"'):
        assert production(line) == line
    for value in ("a8f3k2.token9q7z1x5c4", "eyJhbGciOi.token", "Xk9vQ2.mLp7token", "q8zr.lmtc.vwqp"):
        assert value not in production(f'apiToken = "{value}"'), value
    t = time.perf_counter(); production('token = "' + "a" * 300_000 + '.token!"'); production('token = "' + "aB" * 150_000 + '!"')
    assert time.perf_counter() - t < 6


def test_the_hash_of_a_file_is_no_key():
    """a1a5e40d: a manifest of documents and their sha256, one of them about private keys."""
    for name in ("docs/security/private-key-handling.md", "src/wallet/privateKey.ts", "secrets.json", "PRIVATE_KEY.md", "owner_key.py", "wallet-secret.test.tsx"):
        for text in (f'{{"{name}": "{key(21)}"}}', f"{name}: {key(21)}", f'"{name}" => "{key(21)}"'):
            assert not list(W.find(text, "manifest.json")), text
    for name in ("OWNER_PRIVATE_KEY", "keys/owner.key", "wallet.privateKey", "config.owner.secretKey", "private_key.main"):
        assert [h.kind for h in W.find(f'{{"{name}": "{key(21)}"}}', "config.json")] == ["private_key"], name
