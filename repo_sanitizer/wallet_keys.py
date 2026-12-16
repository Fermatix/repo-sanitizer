"""Wallet secrets of blockchain projects: seed phrases, 32-byte private keys, Solana key pairs (4c10d0a0, 4cc9b9ed, fd7f9df5).

gitleaks names a 64-digit hex value only next to a word like `key = `: `new Wallet("0x…")`, `accounts: ["0x…"]`, a key list in a text
file and every 12-word phrase shipped until an auditor saw them. What can be proved is proved, and needs no name beside it:

* a seed phrase: 12/15/18/21/24 words of the public BIP-39 list whose checksum fits (1 in 16 random rows of list words does);
* an ed25519 key pair, 64 bytes as a JSON array, base58 or hex: its second half is the public key of the first. A transaction signature, a
  quantization table and a hash have the same length and fail;
* a Bitcoin key in wallet import format, by its checksum.

A bare 64-digit hex value proves nothing (transaction hash, role id, storage slot, checksum, a Sui or Aptos address), so it needs a context:
the call that takes a private key, a name that says so, the `accounts` of an EVM configuration, a command-line flag, or a file that is named
after keys. What is found is replaced in the whole history, so a doubtful context is left to the auditor.

The replacement keeps the shape, so the code still compiles and a test still finds a well-formed key; it is recognisable and stays as it is
on a second pass. Keys and phrases published in tool documentation (Hardhat, Ganache, Substrate…) protect nothing and stay.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from functools import lru_cache
from typing import Iterator, NamedTuple, Optional

from repo_sanitizer.bip39 import INDEX, WORDS


class Hit(NamedTuple):
    start: int
    end: int
    kind: str           # "seed_phrase" | "private_key" | "key_pair"


_MARK = bytes.fromhex("deadbeef")
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58)}

# the first 16 digits of the keys of the Hardhat/Anvil, Ganache and Truffle test phrases
_PUBLIC_KEYS = frozenset("""
ac0974bec39a17e3 59c6995e998f97a5 5de4111afa1a4b94 7c852118294e51e6 47e179ec19748859 8b3a350cf5c34c91 92db14e403b83dfe 4bbbf85ce3377467
dbda1821b80551c9 2a871d0798f97d79 f214f2b2cd398c80 701b615bbdfb9de6 a267530f49f82802 47c99abed3324a27 c526ee95bf44d8fc 8166f546bab6da52
ea6c44ac03bff858 689af8efa8c651a9 de9be858da4a4752 df57089febbacf7b
4f3edf983ac636a6 6cbed15c793ce576 6370fd033278c143 646f1ce2fdad0e6d add53f9a7e588d00 395df67f0c2d2d9f e485d098507f54e7 a453611d9419d0e5
829e924fdf021ba3 b0057716d5917bad
c87509a1c067bbde ae6ae8e5ccbfb045 0dbbe8e4ae425a6d c88b703fb08cbea8 388c684f0ba1ef50 659cbb0e2411a44d 82d052c865f5763a aa3680d5d48a8283
0f62d96d6675f326 8d5366123cb560bb
""".split())
# the first four words of phrases printed in the documentation of wallets, SDKs and test tools
_PUBLIC_PHRASES = frozenset(tuple(x.split()) for x in """
legal winner thank year|letter advice cage absurd|myth like bonus scare|candy maple cake sugar|announce room limb pattern|quality vacuum heart guard
symbol force gallery make|bounce success option birth|second render cat sing|guard cream sadness conduct|bottom drive obey lake|pill tomorrow foster begin
radar blur cabbage chef|ozone drill grab fiber|gravity machine north sort|hamster diagram private dutch|scheme spot photo card|horn tenant knee talent
void come effort suffer|cat swing flag economy|all hour make first|panda eyebrow bullet gorilla|vessel ladder alter error
""".strip().replace("\n", "|").split("|"))


# ---------------------------------------------------------------- ed25519 public key (RFC 8032), enough to recognise a pair
_P = 2 ** 255 - 19
_D = -121665 * pow(121666, -1, _P) % _P
_BASE_Y = 4 * pow(5, -1, _P) % _P
_BASE_X = 15112221349535400772501151409588531511454012693041857206046113283949847762202


def _ed_add(a: tuple, b: tuple) -> tuple:
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    q, r, s, u = (y1 - x1) * (y2 - x2) % _P, (y1 + x1) * (y2 + x2) % _P, 2 * t1 * t2 * _D % _P, 2 * z1 * z2 % _P
    e, f, g, h = r - q, u - s, u + s, r + q
    return e * f % _P, g * h % _P, f * g % _P, e * h % _P


@lru_cache(maxsize=1)
def _ed_table() -> list:
    """d·16^i·B for the 64 half-bytes of a scalar: a derivation is 64 additions (0.2 ms), a file may hold thousands of signatures."""
    table, point = [], (_BASE_X, _BASE_Y, 1, _BASE_X * _BASE_Y % _P)
    for _ in range(64):
        row = [(0, 1, 1, 0)]
        for _d in range(15):
            row.append(_ed_add(row[-1], point))
        table.append(row)
        point = _ed_add(row[-1], point)
    return table


@lru_cache(maxsize=4096)
def _ed_public(seed: bytes) -> bytes:
    k = int.from_bytes(hashlib.sha512(seed).digest()[:32], "little") & ((1 << 254) - 8) | (1 << 254)
    out = (0, 1, 1, 0)
    for row in _ed_table():
        out, k = _ed_add(out, row[k & 15]), k >> 4
    inv = pow(out[2], -1, _P)
    return (out[1] * inv % _P | (out[0] * inv % _P & 1) << 255).to_bytes(32, "little")


def _is_pair(raw: bytes) -> bool:
    """64 random bytes have a high one among them and 40 or more different ones; a table of small numbers is out before the arithmetic."""
    return len(raw) == 64 and max(raw) > 127 and len(set(raw)) >= 32 and not raw.startswith(_MARK * 4) and _ed_public(raw[:32]) == raw[32:]


def _b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        n = n * 58 + _B58_INDEX[c]
    return b"\0" * (len(s) - len(s.lstrip("1"))) + n.to_bytes((n.bit_length() + 7) // 8, "big")


def _b58encode(raw: bytes) -> str:
    n, out = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


# ---------------------------------------------------------------- seed phrases
_SIZES = (24, 21, 18, 15, 12)
_GAP = r"""(?:[ \t]{1,3}+|["'`]\s{0,12}+,\s{0,12}+["'`]|,[ \t]?)"""
_ROW_RE = re.compile(r"(?<![A-Za-z])[a-z]{3,8}+(?:" + _GAP + r"[a-z]{3,8}+){11,}+")
_LINES_RE = re.compile(r"(?<![^\n])(?:[ \t]{0,12}+(?:[-*][ \t]{1,3}+|\d{1,2}[.):]?[ \t]{1,3}+)?[a-z]{3,8}+[ \t]{0,8}+(?:\r?\n|\Z)){12,}+")
_WORD_RE = re.compile(r"[a-z]+")
# the name stands on the same line, or ends with `:`, `=`, `(`, `[` on the line above: `seed` and `phrase` are list words themselves
_PHRASE_NAME_RE = re.compile(r"(?:mnemonic|seed|phrase|recovery|bip_?39)\w{0,20}(?:[^\w\n]{1,12}\w{1,20}){0,3}[^\w\n]{0,12}(?:[:=(\[]\s{0,12}[\"'`(\[]{0,3})?(?:[-*]|1[.):]?)?[ \t]?\Z",
                             re.IGNORECASE)


def _checksum_fits(words: list) -> bool:
    bits = 0
    for w in words:
        bits = bits << 11 | INDEX[w]
    check = len(words) // 3
    entropy = (bits >> check).to_bytes(len(words) * 4 // 3, "big")
    return hashlib.sha256(entropy).digest()[0] >> (8 - check) == bits & ((1 << check) - 1)


def _is_published(words: list) -> bool:
    return len(set(words)) <= 4 or words.count("abandon") * 2 > len(words) or tuple(words[:4]) in _PUBLIC_PHRASES


def _phrases(text: str) -> Iterator[Hit]:
    """Rows of list words. The checksum fits one random row in sixteen, so a file with many rows and few fits is a word list or a corpus."""
    rows, named, proved = 0, [], []
    for regex in (_ROW_RE, _LINES_RE):
        for m in regex.finditer(text):
            tokens = list(_WORD_RE.finditer(text, m.start(), m.end()))
            if regex is _ROW_RE and text[m.end():m.end() + 1].isalpha():
                tokens.pop()            # the first letters of a longer word
            run: list = []
            for t in [*tokens, None]:
                if t is not None and t.group() in INDEX:
                    run.append(t)
                    continue
                if len(run) >= 12:
                    rows += 1
                    words = [x.group() for x in run]
                    if len(run) <= 27 and words != sorted(words):
                        name = _PHRASE_NAME_RE.search(text, max(0, run[0].start() - 80), run[0].start()) is not None
                        # the whole row, or a row with up to three words in front of the phrase (`seed phrase ripple …`) or behind it
                        for size, a in dict.fromkeys((n, a) for n in _SIZES if 0 <= len(run) - n <= 3 for a in (len(run) - n, 0)):
                            if not _checksum_fits(words[a:a + size]) and not (name and len(run) == size):
                                continue
                            if not _is_published(words[a:a + size]):
                                (named if name else proved).append(Hit(run[a].start(), run[a + size - 1].end(), "seed_phrase"))
                            break
                run = []
    yield from named
    if rows < 6 or len(proved) * 3 >= rows:
        yield from proved


# ---------------------------------------------------------------- 32-byte private keys
_HEX_RE = re.compile(r"(?<![0-9A-Za-z_])(?:0[xX])?([0-9a-fA-F]{64})(?![0-9A-Za-z_])")
_NESTED = r"""\(\s{0,8}(?:&?[A-Za-z_][\w.:!]{0,40}\(\s{0,8}){0,2}&?[bh]?["'`]?\Z"""
_CALL_RE = re.compile(
    r"""(?<![A-Za-z0-9])(?:(?-i:new\s{1,8}(?:\w{1,20}\.)?\w{0,20}Wallet|(?:ethers\.)?Wallet)|PrivateKeySigner(?:::\w+)?|LocalWallet::\w+|SigningKey(?:::\w+)?"""
    r"""|SecretKey(?:::\w+)?|PrivateKey(?:::\w+|\.\w+)?|(?:secp256k1|secp|ed25519|ed|schnorr)\.getPublicKey|privateKeyTo\w{1,24}|from_?private_?key"""
    r"""|from_?secret_?key|\w{0,12}account\.from_key|hexToECDSA|startBroadcast|rememberKey|import_?(?:private_?)?key|import_?account"""
    r"""|(?:vm|hevm|cheats)\.(?:addr|sign)|wallets?\.add)\s{0,4}""" + _NESTED, re.IGNORECASE)
_TYPED_RE = re.compile(r"""(?:LocalWallet|PrivateKeySigner|SecretKey|SigningKey)>?\s{0,4}=\s{0,8}["']\Z""")
_PARSED_RE = re.compile(r"""["']\s{0,8}\)?\s{0,8}\.parse::<\s?(?:\w+::)*(?:LocalWallet|PrivateKeySigner|SecretKey|SigningKey)""")
_FLAG_RE = re.compile(r"""(?<![\w-])--?(?:[a-z0-9]{1,16}-){0,3}(?:private|secret|priv)[-_]?keys?(?:[ \t]{1,4}|=)["']?\Z""", re.IGNORECASE)
_PROSE_RE = re.compile(r"""(?<![A-Za-z])(?:private|secret) keys?[ \t]{0,3}["'`*]{0,3}[ \t]{0,3}(?:[:=-]|is)[ \t]{0,3}["'`*]{0,3}\Z""", re.IGNORECASE)
_NAME = r"""([A-Za-z_$][\w$.\-]{0,79})["'`]?\]?\s{0,8}(?::\s{0,8}([\w<>\[\]&' ]{1,40}?)\s{0,8})?(?::=|=>|[:=])\s{0,12}"""
_NAME_RE = re.compile(r"(?<![\w$.\-])" + _NAME + r"""(?:(?:&?[A-Za-z_][\w.:!]{0,40})?\(\s{0,8}){0,2}&?[bh]?["'`]?\Z""")
_LIST_NAME_RE = re.compile(r"(?<![\w$.\-])" + _NAME)
_GROUP_RE = re.compile(r"\[[^\[\]()]*+\]|\([^\[\]()]*+\)")          # `string[]`, `&[&str] = &[`, `[process.env.KEY]`, `isProd()`
_YAML_LIST_RE = re.compile(r"""(?<![\w.\-])([A-Za-z_][\w.\-]{0,79})["']?:[ \t]{0,4}\r?\n(?:[ \t]{0,40}-[ \t][^\n]{0,90}\n){0,2}[ \t]{0,40}-[ \t]{1,4}["']?\Z""")
_SOLIDITY_RE = re.compile(r"(bytes32|uint256)[ \t]+(?:(?:public|private|internal|constant|immutable)[ \t]+)*\Z")
_ITEM_GAP_RE = re.compile(r"""["'`]?\s{0,20},\s{0,40}(?:(?://|\#)[^\n]{0,200}\n\s{0,40}){0,4}["'`]?\Z|["']?[ \t]{0,20}(?:\#[^\n]{0,200})?\r?\n[ \t]{0,40}-[ \t]{1,4}["']?\Z""")
_PAIR_BEFORE_RE = re.compile(r"""(?:\A|\n)[ \t]{0,20}["']?0x[0-9a-fA-F]{40}["']?[ \t]{0,4}[,;|\t :][ \t]{0,4}["']?\Z""")
_PAIR_AFTER_RE = re.compile(r"""["']?[ \t]{0,4}(?:[,;|\t :][ \t]{0,4}["']?0x[0-9a-fA-F]{40}["']?)?[ \t]{0,4}[,;]?[ \t]{0,20}(?:\r?\n|\Z)""")
_KEY_FILE_RE = re.compile(r"\s*+(?:(?:0[xX])?[0-9a-fA-F]{64}(?:\s++|\Z))++\Z")
# the file, or the folder it lies in: `keys/deployer.txt`
_START = r"(?:(?<![A-Za-z])|(?-i:(?<=[a-z])(?=[A-Z])))"
_KEY_PATH_RE = re.compile(r"(?i)" + _START + r"(?:(?:keys?|pks?|secrets?|priv(?:ate)?[ _-]?keys?|wallet\w*|seeds?|mnemonics?)(?![A-Za-z0-9])[^/]*"
                          r"|(?:keys?|pks?|secrets?|priv(?:ate)?[ _-]?keys?|wallets?|mnemonics?)/[^/]*)\Z")
_CHECKSUM_PATH_RE = re.compile(r"(?i)\.(?:sha\d*|sums?|hash|md5|asc|sig|lock)>?\Z")
_HASH_PATH_RE = re.compile(r"(?i)pub|tx(?!t)|hash|cache|checksum|digest|etag|primary|foreign|known_hosts|(?<![a-z])ids?(?![a-z])[^/]*\Z")
_SURE_PATH_RE = re.compile(r"(?i)(?:priv|secret)[^/]*\Z")
_KEY_HEADER_RE = re.compile(r"(?i)priv\w{0,3}[ _-]?key|secret")
_EVM_RE = re.compile(r"(?i)chainid|gasprice|hardhat|truffle|foundry|solidity|ethers|web3|viem|networks|rpc_?url|infura|alchemy|mnemonic|private[ _]?key")
_WIDE_ADDRESS_RE = re.compile(r"(?i)(?<![a-z])(?:sui|aptos|starknet)(?![a-z])")
_WORDS_OF_NAME_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")

_SECRET_WORDS = frozenset(("private", "priv", "pvt", "privkey", "privatekey", "secret", "seckey", "secretkey", "pvk", "pkey"))
_OWNER_WORDS = frozenset(("wallet", "signer", "deployer", "owner", "operator", "relayer", "minter", "treasury", "funder", "sender", "buyer", "seller", "bot",
                          "admin", "executor", "keeper", "liquidator", "faucet", "payer", "sniper", "trader", "alice", "bob"))
_NOT_A_KEY = frozenset(("public", "pub", "hash", "hashes", "address", "addr", "topic", "topics", "salt", "id", "ids", "root", "commitment", "nullifier", "digest",
                        "signature", "sig", "tx", "txid", "storage", "slot", "selector", "role", "checksum", "sha", "version", "encrypted", "cipher", "ciphertext",
                        "cache", "shared", "expected", "name", "path", "index", "block", "leaf", "merkle", "event", "type", "prefix", "namespace"))


def _words(name: str) -> list:
    return [w.lower() for w in _WORDS_OF_NAME_RE.findall(name)]


# `"docs/private-key-handling.md": "<sha256>"`: a manifest of files and their hashes (a1a5e40d)
_FILE_NAME_RE = re.compile(r"(?i)\.(?:mdx?|txt|rst|adoc|html?|[cm]?[jt]sx?|py|go|rs|java|kts?|sol|cs|rb|php|json\d?|ya?ml|toml|s?css|sh|sql|png|svg|swift|cpp|vue|svelte|snap|lock)\Z")


def _names_a_key(name: str, declared: str = "") -> bool:
    """`deployerPrivateKey`, `OWNER_KEY`, `deployerPk`. `pk` alone is a public key as often as a private one: Solidity keeps a private key in
    a `uint256` and a slot or a role in a `bytes32`."""
    words = _words(name)
    if not words or _NOT_A_KEY.intersection(words) or _FILE_NAME_RE.search(name):
        return False
    if _SECRET_WORDS.intersection(words) or words[-1] == "sk":
        return True
    owner = _OWNER_WORDS.intersection(words) != set()
    if words[-1] in ("pk", "pks"):
        return owner or declared in ("uint256", "Hex")
    return words[-1] in ("key", "keys") and owner and declared != "bytes32"


def _is_sample(digits: str) -> bool:
    """Zeros, a counter, a repeated pattern, our own mask or a key printed in a tool's documentation."""
    h = digits.lower()
    return h.startswith("deadbeef" * 4) or h[:16] in _PUBLIC_KEYS or len(set(h)) <= 4 or h.startswith("0" * 32) \
        or any(h == h[:p] * (64 // p) for p in (8, 16))


def _list_name(before: str) -> Optional[str]:
    """The name of the list a value stands in: `accounts: isProd() ? […] : [a, "0x…`. Only that one: in a minified file `secret:` of another
    object stands on the same line as the table of curve points of the elliptic library (5f5ec851)."""
    text = before.replace("[]string{", "[")             # Go
    for _ in range(3):
        text = _GROUP_RE.sub("", text)
    start = text.rfind("[")
    if start < 0 or any(c in text[start:] for c in ";{}"):
        return None
    while text[:start].rstrip()[-1:] in ("[", "("):      # `[["…`, `Object.freeze(["…`
        start = len(text[:start].rstrip()) - 1
    head = text[:start]
    head = head[max(map(head.rfind, ";{},")) + 1:]
    for line in reversed(head.split("\n")):              # the nearest line with a name: `SECRET_KEY = x` above `HASHES = [` is another statement
        names = [n.group(1) for n in _LIST_NAME_RE.finditer(line)]
        if names:
            return next((n for n in names if _names_a_key(n)), names[0])
    return None


def _private_keys(text: str, path: str) -> Iterator[Hit]:
    facts: dict = {}

    def fact(name: str, make) -> bool:              # a property of the whole file, looked up once and only when a value asks for it
        if name not in facts:
            facts[name] = bool(make())
        return facts[name]

    def evm() -> bool:
        return fact("evm", lambda: (_EVM_RE.search(text) or _EVM_RE.search(path)) and not _WIDE_ADDRESS_RE.search(text))

    def key_path() -> bool:
        near = "/".join(path.split("/")[-2:])
        return fact("path", lambda: _KEY_PATH_RE.search(path) and not _CHECKSUM_PATH_RE.search(path) and (not _HASH_PATH_RE.search(near) or _SURE_PATH_RE.search(path)))

    last_end, in_row = -1, False            # `accounts: ["0x…", "0x…"]`, `KEYS=0x…,0x…`: the decision of the first value holds for the row
    for m in _HEX_RE.finditer(text):
        s, e = m.span()
        before = text[max(0, s - 240):s]
        row = in_row and s - last_end < 400 and _ITEM_GAP_RE.match(text, last_end, s) is not None
        if not row:
            name = _NAME_RE.search(before)
            if name is not None:
                solidity = _SOLIDITY_RE.search(before, 0, name.start(1))
                row = _names_a_key(name.group(1), solidity.group(1) if solidity else (name.group(2) or "").strip())
        if not row:
            owner = _list_name(before)
            row = owner is not None and (_names_a_key(owner) or _words(owner)[-1:] in (["accounts"], ["wallets"], ["signers"]) and not _NOT_A_KEY.intersection(_words(owner)) and evm())
        if not row:
            block = _YAML_LIST_RE.search(before)
            row = block is not None and _names_a_key(block.group(1))
        in_row, last_end = row, e
        found = row or any(rx.search(before) for rx in (_CALL_RE, _FLAG_RE, _TYPED_RE, _PROSE_RE)) or _PARSED_RE.match(text, e, e + 120) is not None
        if not found and _PAIR_BEFORE_RE.search(before) and _PAIR_AFTER_RE.match(text, e):
            found = key_path() or fact("header", lambda: _KEY_HEADER_RE.search(text[:300]))      # `address,hash` lists look the same
        if not found and key_path():
            found = fact("file", lambda: _KEY_FILE_RE.match(text))
        if found and not _is_sample(m.group(1)):
            yield Hit(s, e, "private_key")


# ---------------------------------------------------------------- key pairs
_ARRAY_RE = re.compile(r"\[\s*+(?:\d{1,3}\s*+,\s*+){63}\d{1,3}\s*+,?\s*+\]")
_B58_RE = re.compile(r"(?<![0-9A-Za-z])[1-9A-HJ-NP-Za-km-z]{86,88}(?![0-9A-Za-z])")
_HEX_PAIR_RE = re.compile(r"(?<![0-9A-Za-z])(?:0x)?([0-9a-fA-F]{128})(?![0-9A-Za-z])")
_WIF_RE = re.compile(r"(?<![0-9A-Za-z+/])[5KL9c][1-9A-HJ-NP-Za-km-z]{50,51}(?![0-9A-Za-z+/=])")
_NUMBER_RE = re.compile(r"\d+")
_MAX_FAILURES = 3000        # a dump of transaction signatures: every one costs 0.2 ms, and a file of them holds no key


def _wif_fits(raw: bytes) -> bool:
    return len(raw) in (37, 38) and raw[0] in (0x80, 0xEF) and (len(raw) == 37 or raw[33] == 1) and not raw.startswith(_MARK * 4, 1) \
        and hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:]


def _pairs(text: str) -> Iterator[Hit]:
    for regex, decode in ((_ARRAY_RE, lambda m: bytes(v) if max(v := [int(x) for x in _NUMBER_RE.findall(m.group())]) < 256 else b""),
                          (_B58_RE, lambda m: _b58decode(m.group())), (_HEX_PAIR_RE, lambda m: bytes.fromhex(m.group(1)))):
        failures = 0
        for m in regex.finditer(text):
            if _is_pair(decode(m)):
                failures = -_MAX_FAILURES * 10
                yield Hit(m.start(), m.end(), "key_pair")
            else:
                failures += 1
                if failures > _MAX_FAILURES:
                    break
    for m in _WIF_RE.finditer(text):
        if _wif_fits(_b58decode(m.group())):
            yield Hit(m.start(), m.end(), "private_key")


# ---------------------------------------------------------------- public API
def find(text: str, path: str = "") -> list:
    """Every wallet secret of a text, in order."""
    return sorted([*_phrases(text), *_private_keys(text, path), *_pairs(text)])


def hex_key(value: str) -> Optional[str]:
    """The 64 digits of a 32-byte key in lower case; None for anything else."""
    m = _HEX_RE.fullmatch(value)
    return m.group(1).lower() if m else None


def hex_replacement(salt: bytes, digits: str) -> str:
    """One replacement for every spelling of a key: `0xAB…`, `ab…`."""
    return (_MARK * 8)[:26].hex() + hmac.new(salt, digits.encode(), "sha256").hexdigest()[:12]


def pair_bytes(value: str) -> Optional[bytes]:
    """The 64 bytes of a key pair in any of its notations; None for anything else."""
    if _ARRAY_RE.fullmatch(value):
        numbers = [int(x) for x in _NUMBER_RE.findall(value)]
        return bytes(numbers) if max(numbers) < 256 else None
    m = _HEX_PAIR_RE.fullmatch(value)
    raw = bytes.fromhex(m.group(1)) if m else _b58decode(value) if _B58_RE.fullmatch(value) else None
    return raw if raw is not None and len(raw) == 64 else None


def spellings(value: str) -> list:
    """Other notations of a found key pair, its private half among them. The 64 digits of a single key need none: they are matched in any case."""
    raw = pair_bytes(value)
    return [] if raw is None else [raw.hex(), raw.hex().upper(), _b58encode(raw), str(list(raw)), str(list(raw)).replace(" ", ""), raw[:32].hex()]


def same_shape(salt: bytes, value: str) -> Optional[str]:
    """The replacement of a wallet secret; None when the value is not shaped like one. The same value gives the same replacement."""
    digits = hex_key(value)
    if digits is not None:
        return value[:len(value) - 64] + hex_replacement(salt, digits)
    raw = pair_bytes(value)          # one replacement for the three notations of a key pair
    digest = hmac.new(salt, raw or value.encode("utf-8", "surrogateescape"), "sha256").digest()
    seed = (_MARK * 8)[:26] + digest[:6]
    if _ROW_RE.fullmatch(value) or _LINES_RE.fullmatch(value) or _LINES_RE.fullmatch("- " + value):
        tokens = _WORD_RE.findall(value)
        n = len(tokens)
        if n not in _SIZES or any(t not in INDEX for t in tokens):
            return None
        check = n // 3
        entropy = bytes(n * 4 // 3 - 3) + digest[:3]
        bits = int.from_bytes(entropy, "big") << check | hashlib.sha256(entropy).digest()[0] >> (8 - check)
        words = iter([WORDS[bits >> 11 * (n - 1 - i) & 2047] for i in range(n)])
        return _WORD_RE.sub(lambda _m: next(words), value)
    if _WIF_RE.fullmatch(value) and _wif_fits(key := _b58decode(value)):
        body = key[:1] + seed + key[33:-4]
        return _b58encode(body + hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4])
    if raw is not None:
        pair = seed + _ed_public(seed)
        if value[0] == "[":
            numbers = iter(pair)
            return _NUMBER_RE.sub(lambda _m: str(next(numbers)), value)
        return value[:len(value) - 128] + pair.hex() if len(value) >= 128 else _b58encode(pair)
    return None
