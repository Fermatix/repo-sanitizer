"""Build-safety helpers for redaction.

The cardinal failure mode found auditing delivered batches: a redaction placeholder
spliced into a position that demanded specific syntax breaks the build (an unquoted
YAML scalar, a JSON string, a connection-string format template, an IP-literal field,
a code identifier). This module holds the small, pure, importable primitives that keep
replacements *syntactically inert in their landing context*:

  * ``is_template`` — a URL / connection-string / secret value that is actually a
    printf/interpolation TEMPLATE (``amqp://%s:%s@%s/%s``, ``?token={{$x}}``,
    ``${DB_URL}``), which must be left untouched (masking it orphans the args).
  * ``doc_ipv4`` / ``doc_ipv6`` — replace a public IP with a *valid* documentation-range
    literal instead of a ``[ipv4:hash]`` bracket marker, so YAML/compose/nginx still parse.
  * ``parse_status`` — parse-validity of every structured config in a tree, so the gate
    can flag a file that redaction turned from valid → invalid (the build-smoke gate).

Imports nothing from the package, so it is safe to use inside the git-filter-repo
subprocess (where the Scrubber lives) as well as in the gate.
"""

from __future__ import annotations

import contextlib
import contextvars
import hmac
import json
import math
import os
import re
from typing import NamedTuple
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

try:  # PyYAML is a runtime dep; guard so a stripped env degrades to "can't check"
    import yaml
except Exception:  # noqa: BLE001
    yaml = None  # type: ignore

try:  # tomllib is stdlib on 3.11+
    import tomllib
except Exception:  # noqa: BLE001
    tomllib = None  # type: ignore


def _hash(salt: bytes, value: bytes, length: int = 12) -> str:
    return hmac.new(salt, value, "sha256").hexdigest()[:length]


# ──────────────────────────────────────────────────────────────────────────────
# Format-string / interpolation template detection
# ──────────────────────────────────────────────────────────────────────────────
# A connection string / URL / secret value carrying a printf verb or an
# interpolation placeholder is a CODE TEMPLATE, not a real endpoint or credential:
#   fmt.Sprintf("amqp://%s:%s@%s:%s/%s", …)   <- the host is a runtime arg
#   "jdbc:postgresql://{host}:{port}/{db}"     <- str.format placeholders
#   "{{config('app.url')}}/reset?token={{$t}}" <- blade/mustache interpolation
#   "postgres://${USER}:${PASS}@${HOST}/db"    <- env interpolation
# Masking these splices a placeholder into the template, orphaning the printf args
# / breaking the interpolation → the build or runtime dial fails. So we LEAVE them
# untouched (they carry no real host/credential anyway — those arrive at runtime).
_TEMPLATE_RE = re.compile(
    r"""(?x)
      %[#0\-\ +']?[0-9.*]*[a-zA-Z@]   # printf / Go / ObjC verb:  %s %d %v %@ %02d %#v
    | \{\{.*?\}\}                      # mustache / blade / jinja  {{ x }}
    | \$\{[^}]*\}                      # shell / JS / gradle       ${VAR}
    | \#\{[^}]*\}                      # ruby / kotlin / scala     #{x}
    | \{[A-Za-z0-9_.]+\}               # str.format / C# / slf4j   {name} {0}
    | <[A-Za-z0-9_./%:\-]+>            # angle placeholder         <host>
    """
)


def is_template(value: str) -> bool:
    """True if ``value`` contains a printf verb or an interpolation placeholder
    (so it is a code template that must not be masked)."""
    return bool(_TEMPLATE_RE.search(value))


# A connection-string match stops at whitespace, so `jdbc:postgresql://{{ .Values.db_host }}:5432/x` (Helm / Jinja written with
# spaces) arrives here as `jdbc:postgresql://{{`: no COMPLETE placeholder, is_template() said no and the `{{` was masked as the
# host — the chart no longer rendered (1e0843dd, 6d767fdb). Shell forms `$HOST` / `$(DB_HOST)` had the same fate. Every
# interpolation of a HOST, the last alternative being an opener that the match cut off:
_HOST_INTERPOLATION_RE = re.compile(
    r"\$?\{\{.*?\}\}|\$\{[^}]*\}|\$\([^)]*\)|\{\{.*?\}\}|\#\{[^}]*\}|\{[^{}]*\}|<[^>]*>|\$[A-Za-z_]\w*(?:(?:->|::)\$?\w+|\[[^\]\n]{0,80}\]|\{[^{}\n]{0,80}\})*|__[A-Z][A-Z0-9_]*__|![A-Z_]{3,80}!"
    r"|%\([^)]*\)[sd]|%[A-Za-z_][\w.():\-]{2,}%|%(?:\[\d+\])?[-+0-9.]*[sdvq@]|\\?\([^)]*\)|(?:[${(<]|%\[).*\Z", re.DOTALL)
_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."
                        "абвгдеёжзийклмнопрстуфхцчшщъыьэюяАБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ")
# a domain in FRONT of an interpolation or inside its default (`db.client.ru.$X`, `${H:-db.client.ru}`) needs a real TLD:
# `postgres.default.$DOMAIN`, `${V:latest.build}` are names of services and tags
_KNOWN_TLDS = frozenset(
    "com net org info biz io dev app pro online site store shop tech cloud ai me tv cc co digital agency studio group team media "
    "space website club xyz moscow tatar москва онлайн сайт рф дети рус ru su by kz ua uz kg am ge az md lv lt ee fi se no dk de at "
    "ch fr es pt it nl be pl cz sk hu ro bg gr tr il ae in cn jp kr hk sg id th vn au nz us ca mx br ar cl eu uk ie to "
    "internal corp local lan intra intranet".split())
# no TLD is called like that: `http://{$domain}{$path}wp-activate.php`, `https://${BASE}remoteEntry.js` end with a file
_FILE_SUFFIXES = frozenset(
    "php phtml js mjs cjs jsx ts tsx html htm xhtml json xml css scss less aspx asp ashx jsp txt csv png jpg jpeg gif svg webp ico pdf "
    "yml yaml ini conf log wasm woff woff2 ttf rss map webmanifest xlsx docx".split())
_K8S_LABELS = frozenset({"svc", "pod", "default"})      # `pg.prod.svc.$DOMAIN` is a service address, not a domain
# the customer part of these hosts IS the interpolation (`${BUCKET}.s3.amazonaws.com`): what is left names a public cloud
_TEMPLATED_PROVIDERS = (
    "amazonaws.com", "cloudfront.net", "googleapis.com", "appspot.com", "run.app", "cloudfunctions.net", "firebaseio.com",
    "firebaseapp.com", "web.app", "windows.net", "azurewebsites.net", "azure.com", "mongodb.net", "yandexcloud.net",
    "herokuapp.com", "vercel.app", "netlify.app", "github.io", "gitlab.io", "supabase.co", "myshopify.com", "atlassian.net",
    "zendesk.com", "auth0.com", "okta.com", "bitrix24.ru", "bitrix24.com", "amocrm.ru", "digitaloceanspaces.com",
    "svc.cluster.local", "cluster.local",
)


_VARIABLE_SLOT_RE = re.compile(r"(?:[A-Z_][A-Z0-9_]*|user|username|login|name|email|mail)\Z")


def is_variable_slot(name: str) -> bool:
    """`$DB_PASS@host`, `$login@host`: a variable. `US$ivan@client.ru` is a dollar sign and a person."""
    return _VARIABLE_SLOT_RE.match(name) is not None


def trim_host(host: str) -> str:
    """``host`` without the punctuation of the sentence around the URL: a connection-string match runs to the next space or quote,
    so `(postgres://localhost/…` fine, but `(amqp://%s:%s@…).` and `see redis://db.client.ru).` carry `).` into the host and the
    mask swallowed it. A bracketed IPv6 literal keeps its `]`."""
    return host if host.startswith("[") else host.rstrip(")]},;.")


def _literal_domain(text: str, known_tld: bool) -> "tuple[int, int] | None":
    """The domain ``text`` ends with, as offsets — None when there is none or it names a public cloud."""
    i = len(text)
    while i and text[i - 1] in _HOST_CHARS:
        i -= 1
    while i < len(text) and text[i] in "-_.":
        i += 1
    labels = text[i:].lower().split(".")
    if len(labels) < 2 or not all(labels) or len(labels[-1]) < 2 or not labels[-1].isalpha() or labels[-1] in _FILE_SUFFIXES:
        return None
    if known_tld and labels[-1] not in _KNOWN_TLDS and (len(labels) < 3 or labels[-1] in _K8S_LABELS):
        return None         # three labels are a domain whatever the TLD (`db.client.solutions.$X`), two may be `postgres.staging`
    dom = ".".join(labels)
    return None if any(dom == p or dom.endswith("." + p) for p in _TEMPLATED_PROVIDERS) else (i, len(text))


# a further member of a host list has the shape of a host: `abortConnect=false` after `redis://cache:6379,` is an option
_LIST_MEMBER_RE = re.compile(r"(?:\[[0-9A-Fa-f:.]+\]|[\w.\-]+)(?::\d*)?[)\]};.]*\Z")


# what ends the host of a web address: the quote of a JS template literal, a table bar, a markdown mark, an HTML entity (`&quot;`)
_HOST_END_RE = re.compile(r"[`|*&]")


def _authority_hosts(auth: str, members: bool = True) -> "tuple[list[tuple[int, int]], bool]":
    """(offsets of every LITERAL host in a URL authority, is there an interpolation). Covers a replica set
    (`db1.client.ru:27017,db2.client.ru:27017` — only the first member was masked before), the real domain around an
    interpolation (`db-$ENV.client.ru`, `db.client.ru.$X`) and the default inside one (`${DB_HOST:-db.client.ru}`). What is only a
    template, or names a public cloud (`${BUCKET}.s3.amazonaws.com`), is not in the list. ``members=False`` (http): a URL has one
    host, what follows a comma is the next column or the rest of the sentence — unless it is a domain too."""
    spans: list = []
    tokens = [m.span() for m in _HOST_INTERPOLATION_RE.finditer(auth)]
    pos = 0
    for k in range(len(tokens) + 1):
        a, b = tokens[k] if k < len(tokens) else (len(auth), len(auth))
        off, pieces, cut = pos, auth[pos:a].split(","), False
        if not members:         # `https://a.client.ru,b.client.ru`: bare domains go on, the first other word ends the URL
            n = 1
            while n < len(pieces) and _LIST_MEMBER_RE.match(pieces[n]) and _literal_domain(trim_host(pieces[n].partition(":")[0]), known_tld=True):
                n += 1
            pieces, cut = pieces[:n], n < len(pieces)
            for i, piece in enumerate(pieces):
                end = _HOST_END_RE.search(piece, len(piece) - len(piece.lstrip("*.")))       # `*.`, `**.`, `*.*.` begin a wildcard host
                if end:
                    pieces, cut = pieces[:i] + [piece[:end.start()]], True
                    break
        for i, piece in enumerate(pieces):
            left = k > 0 and i == 0                                     # an interpolation right before this piece
            right = k < len(tokens) and i == len(pieces) - 1 and not cut    # … right after it
            if piece.startswith("["):
                host = piece[:piece.find("]") + 1]      # no `]`: the pattern stopped inside an IPv6 literal, the URL-host pass has it whole
            else:
                host, colon, _port = piece.partition(":")
                right = right and not colon
                host = trim_host(host)
            if not left and not right:
                if any(c.isalnum() for c in host) and not (i and (host.isdigit() or not _LIST_MEMBER_RE.match(piece))):
                    spans.append((off, off + len(host)))
            else:
                d = _literal_domain(host, known_tld=right)
                if d:
                    spans.append((off + d[0], off + d[1]))
            off += len(piece) + 1
        if cut:
            break
        m = _HOST_DEFAULT_RE.match(auth, a, b)
        d = m and _literal_domain(m.group(2), known_tld=True)
        if d:
            spans.append((m.start(2) + d[0], m.start(2) + d[1]))
        pos = b
    return spans, bool(tokens)


_HOST_DEFAULT_RE = re.compile(r"(\$\{[\w.]+:[-=?]?)([^\s:/{}]+)(?=[:}])")
# An interpolation may hold spaces, `/` and `?` (`${isProd ? a : b}`): it is one piece of the authority. A password may hold `?`
# or `#` (the second userinfo form), a port followed by a query may not be read as one (`shop.ru:80?mail=a@b`).
# Possessive runs (`*+`): `${a}` can be read as one interpolation or letter by letter, and without them a URL of 25 interpolations
# and no `@` took 2^25 steps.
# `%@` (ObjC) ends with the very `@` that closes a userinfo: it counts only before a separator, `pa%@host` is a password and a host.
_ENDPOINT_PIECE = r"\$?\{\{[^{}\n]{0,200}\}\}|[$#]\{[^{}\n]{0,200}\}|%@(?=[:@/%]|\Z)"
_ENDPOINT_RE = re.compile(
    r"(?:[A-Za-z][\w+.\-]*:)?[A-Za-z][\w+.\-]*://"
    rf"(?:(?P<userinfo>(?:(?:{_ENDPOINT_PIECE}|[^/\s?#@])*+@)*(?:{_ENDPOINT_PIECE}|[^/\s?#@])*+|[^/@\s?#:]*:(?!\d+[?#,])[^/@\s]*)@)?"
    rf"(?P<auth>(?:{_ENDPOINT_PIECE}|[^/\s?#])*+)")
_ONE_HOST_SCHEMES = frozenset({"http", "https", "ws", "wss", "ftp", "ftps", "sftp", "rtsp", "rtsps", "mqtt", "mqtts"})     # no list of members
_NEXT_ENDPOINT_RE = re.compile(r"(?<=[,;|])(?=(?:[A-Za-z][\w+.\-]{0,40}:)?[A-Za-z][\w+.\-]{0,40}://)")


class Endpoint(NamedTuple):
    """One URL / connection string judged by part; every offset is into the string it was parsed from."""
    start: int                      # where the authority begins (userinfo included)
    host_start: int
    hosts: "list[tuple[int, int]]"
    secrets: "list[tuple[int, int]]"
    templated: bool                 # an interpolation that is not just a %-escape inside the password
    login: "tuple[int, int] | None"  # a literal login that is not a role: it may name a person or a company
    login_leaks: bool               # … and has to go even when no host of the string is masked


# logins of git hosts, registries and bots: they name a role, and CI scripts need them as they are
_SERVICE_LOGINS = frozenset(
    "admin api apikey app bot build ci ci-bot deploy deployer git github github-actions gitlab gitlab-ci-token guest login name oauth "
    "oauth2 password pat root runner service test token user username x-access-token x-oauth-basic x-oauth-token x-token-auth _json_key "
    "__token__ aws nexus jenkins postgres mysql mariadb mongo mongodb redis rabbitmq sa default".split())
_MASKED_LOGIN_RE = re.compile(r"(?:user|REDACTED)_[0-9a-f]{12}\Z")


def split_endpoints(value: str) -> "list[str]":
    """`redis://a.ru:1,redis://b.ru:2` is ONE regex match and two endpoints."""
    return _NEXT_ENDPOINT_RE.split(value)


def parse_endpoint(value: str) -> "Endpoint | None":
    """The scrubber and the detector both judge a connection string by THIS, so they cannot disagree on what is a leak."""
    m = _ENDPOINT_RE.match(value)
    if not m:
        return None
    u0, u1 = m.span("userinfo")
    base = m.start("auth")
    http = value.partition("://")[0].lower() in _ONE_HOST_SCHEMES
    hosts, interpolated = _authority_hosts(m.group("auth"), members=not http)
    secrets = [(u0 + a, u0 + b) for a, b in userinfo_secrets(m.group("userinfo"), interpolated and not hosts)] if u0 >= 0 else []
    rest, at = "", 0
    for a, b in secrets:
        rest, at = rest + value[at:a] + "x", b
    if u0 >= 0 and _HOST_INTERPOLATION_RE.search((rest + value[at:max(at, u1)])[u0:]):       # `https://$USER:$PASS@host`, `{}:{}@`
        interpolated = True
    login = None
    user = split_userinfo(m.group("userinfo") or "")[0]
    if user and re.fullmatch(r"[\w.+\-]+", user) and user.lower() not in _SERVICE_LOGINS \
            and not _MASKED_LOGIN_RE.match(user) and not _VARIABLES_RE.match(user[:_MAX_PLACEHOLDER]) and not any(a == u0 for a, _b in secrets):
        login = (u0, u0 + len(user))
    return Endpoint(u0 if u0 >= 0 else base, base, [(base + a, base + b) for a, b in hosts], secrets,
                    interpolated or not m.group("auth") or is_template(rest + value[at:]), login,
                    # a database login has to match the POSTGRES_USER of the same compose file: alone it goes only when it reads
                    # like a person (`ivan.petrov`)
                    bool(login) and (http or "." in user))


# A userinfo password that is nothing but a placeholder: `%s`, `${PASS}`, `{{` (cut at a space), `<password>`, `$DB_PASS`, and what a
# language puts into a string: `{self.db_password}`, `{config['pw']}` (Python, C#), `$this->pass`, `$cfg['pw']` (PHP), `\\(pass)`
# (Swift), `%db_password%` (Symfony, Windows), `%[2]s` (Go). 2026-12-16: only `{name}` was known, and `{self.db_password}` in an
# f-string was masked as a password.
# Next to a literal login or host it has to LOOK like one: `$tr0ngPass9`, `$monkey`, `%Winter2024%`, `{Xk9!vQ2#m}` are passwords.
_PASSWORD_PLACEHOLDER_RE = re.compile(
    r"(?:%[#0\-\ +']?[0-9.*]*[sdvqrf@]|%\[\d+\][sdvq]|%\([^)]*\)[sdr]|%(?:[A-Za-z_.]{3,80}|env\([\w:.]{1,80}\))%"
    r"|\$\{[^}]*\}?|\$?\{\{.*|\$\([^)]*\)?|\#\{.*|<[A-Za-z_\- .]*>?|\*+|__[A-Z][A-Z0-9_]*__|![A-Z_]{3,80}!"
    r"|\{\w*\}|\{\$?[A-Za-z_][\w.$>:\-]*(?:[\[(][^{}]*[\])])?(?:\.\w+(?:\(\))?)*(?:![rsa])?(?::[^{}]{0,20})?\}"
    r"|\\\([A-Za-z_.]+(?:\([^()]*\))?\)"
    r"|\$\d|\$[A-Z_][A-Z0-9_]*|\$env:\w+|\$[A-Za-z_]\w*(?:(?:->|::)\$?[A-Za-z_]+(?:\(\))?|\[(?:'[^']{0,80}'|\"[^\"]{0,80}\"|[a-z_]{2,40}|\d+)\]"
    r"|\{[A-Z_][A-Z0-9_]*\})+"
    r"|\$(?:[a-z]+_)*(?:db|user|my|mysql|pg|postgres|redis|mongo)?(?:[pP]ass(?:word|wd)?|[pP]wd?|[sS]ecret|[tT]oken)"
    r"|)\Z", re.DOTALL)
# Between a login and a host that are variables themselves any variable is a placeholder: `$user:$pw@$host`, `$u:$p@$h`.
_VARIABLES_RE = re.compile(
    r"(?:\$\{[^{}]*\}|\$?\{\{[^{}]*\}\}|\#\{[^{}]*\}|\{[^{}]*\}|\$\([^()]*\)|<[^<>]*>|\$\$?[A-Za-z_]\w*(?:(?:->|::)\$?\w+(?:\(\))?|\[[^\[\]]{0,80}\]"
    r"|\{[^{}]{0,80}\})*|\$env:\w+|\$\d|%[A-Za-z_][\w.():\-]{2,80}%|%\([^()]*\)[sdr]|%(?:\[\d+\])?[sdvq@]|\\\([^()]*(?:\([^()]*\))?\)"
    r"|__[A-Z][A-Z0-9_]*__|![A-Z_]{3,80}!)++\Z")      # possessive: `$a{b}` is one variable or two, 2^n readings of a run of them
_MAX_PLACEHOLDER = 400          # nobody writes a longer one, and the patterns above run over every blob


def _is_literal_secret(value: str, among_variables: bool = False) -> bool:
    if value.lower() in ("x-oauth-basic", "x-access-token", "x-oauth-token"):     # `https://$TOKEN:x-oauth-basic@github.com`: the fixed word of git hosts
        return False
    if value == "REDACTED" or value.startswith("REDACTED_") or _MASKED_LOGIN_RE.match(value):
        return False
    if len(value) > _MAX_PLACEHOLDER:
        return True
    return not (_PASSWORD_PLACEHOLDER_RE.match(value) or (among_variables and _VARIABLES_RE.match(value)))


def _looks_like_token(user: str) -> bool:
    """`https://0123456789abcdef@${SENTRY_HOST}/1`: a lone userinfo is a key, not a login. `deploy`, `oauth2`, `x-access-token` are logins."""
    if len(user) < 12 or not re.fullmatch(r"[\w.~+=\-]+", user, re.ASCII) or not re.search("[A-Za-z]", user):
        return False
    return any(c.isdigit() for c in user) or (len(user) >= 20 and user.isalpha())


# a `:` inside an interpolation does not separate: `${DB_USER:-app}:${DB_PASS}`, `$env:DB_USER:$env:DB_PASS`, `{cfg['a:b']}:…`
_USERINFO_LOGIN_RE = re.compile(rf"(?:{_ENDPOINT_PIECE}|\{{[^{{}}\n]*\}}|\$env:\w+|%env\([^)]*\)%|\$\w+\{{[^{{}}\n]{{0,80}}\}}|[^:])*+")


def split_userinfo(userinfo: str) -> "tuple[str, str, str]":
    """``str.partition(":")`` for `login:password`."""
    i = _USERINFO_LOGIN_RE.match(userinfo).end()
    return userinfo[:i], userinfo[i:i + 1], userinfo[i + 1:]


def userinfo_secrets(userinfo: str, host_is_variable: bool = False) -> "list[tuple[int, int]]":
    """Offsets of the LITERAL credentials in ``user:password`` / ``token`` — placeholders (`%s`, `${PASS}`, `{{`) are not.
    ``postgres://app:s3cret@${HOST}/db`` is a template by its host, yet it carries a live password."""
    user, sep, pwd = split_userinfo(userinfo)
    out = []
    if _looks_like_token(user) and _is_literal_secret(user):
        out.append((0, len(user)))
    if sep and _is_literal_secret(pwd, host_is_variable and (not user or (len(user) <= _MAX_PLACEHOLDER and bool(_VARIABLES_RE.match(user))))):
        out.append((len(user) + 1, len(userinfo)))
    return out


# ──────────────────────────────────────────────────────────────────────────────
# Unity serialized object ids (numeric PII detectors must leave them alone)
# ──────────────────────────────────────────────────────────────────────────────
# Scenes, prefabs, assets and .meta files address objects by number: `{fileID: 4000012345678905}`, `--- !u!4 &4000012345678905`,
# `timeCreated: 1533829834`. A 16-digit Transform id always starts with its class id 4 (= the Visa prefix) and one in ten passes
# Luhn; a 10-digit one is a checksum-valid ИНН one time in eleven. Masked, the reference no longer resolves: 22k–112k markers per
# project at HEAD, every scene and prefab broken (cb3bc525, 980c34f2, 93e29dfa, dba729aa). Key-scoped on purpose: the same
# number anywhere else in the file (a phone in `m_Text`, a card in a JSON asset) is still masked.
_UNITY_ID_CTX = (r"(?:(?<![A-Za-z0-9_])(?:fileID|mainObjectFileID|internalID|m_FileID|m_PathID|m_LocalIdent(?:if|f)ierInFile|m_SortingLayerID"
                 r"|m_ComponentGlyphIDs)(?:\\?[\"'])?[ \t]*:[ \t]*-?"
                 r"|--- !u!\d{1,10} &-?|(?:\A|\n)timeCreated:[ \t]*"
                 # constants of the public Telegram protocol in every copy of GramJS (d1d6c728: 650 of them, the library could not work)
                 r"|(?<![A-Za-z0-9_])(?:(?:CONSTRUCTOR|SUBCLASS_OF)_ID|constructorId|subclassOfId)[\"']?[ \t]*(?::|[=!]?={1,2})[ \t]*-?)\Z")
# Only in a file that begins like a Unity one, the names are too common for any other (d7dd1738, 37516fcb, 2026-12-16): name hashes of
# TextMesh Pro, particle seeds, scene object ids, SerializeReference ids, hashes of animated properties, the id table of a .meta file,
# and the same fields as a prefab override (`propertyPath: …` + `value:` on the next line).
# packed colours and every other number under a field of Unity itself (`m_fileSize`, 601b359f), unless the field holds a text
_UNITY_OWN_FIELD = (r"m_(?![A-Za-z0-9_]*(?i:text|name|string|value|title|label|phone|inn|account|card|number|contact|tooltip|description|content"
                    r"|token|key|secret|pass|pwd|auth|pin|pan|tel|mobile|whatsapp|viber|support|ogrn|kpp|snils|bik|iban|requisit|mail|login|user|owner))[A-Za-z0-9_]{1,60}")
_UNITY_FILE_CTX = (r"(?:\n[ \t]*(?:-[ \t]+)?(?:(?:[A-Za-z_]{1,24}H|h)ashCode|randomSeed|[Uu]niqueID|rid|rgba|targetPrefab|" + _UNITY_OWN_FIELD + r"):[ \t]*-?|\n[ \t]*(?:-[ \t]+)?first:\r?\n[ \t]+\d{1,4}:[ \t]*-?"
                   r"|\n[ \t]*-[ \t]+(?:serializedVersion:[ \t]*\d{1,2}\r?\n[ \t]+)?path:[ \t]*(?:\d{1,10}\r?\n[ \t]+attribute:[ \t]*)?"
                   r"|\n[ \t]*propertyPath:[ \t]*[\w.\[\]]{0,100}(?:[hH]ashCode|randomSeed|m_SortingLayerID|[Uu]niqueID|\.rgba)\r?\n[ \t]*value:[ \t]*-?)\Z")
_UNITY_FILE_HEAD = r"(?:%YAML 1\.1\r?\n%TAG !u! |fileFormatVersion: \d+\r?\n)"
_UNITY_NAME_TABLE = r"\n {6,}[^\r\n:]{1,160}:[ \t]*-?\Z"          # `nameFileIdTable:` of a sprite sheet: sprite name → its id


def _str_and_bytes(rx: str, head: str = "", bom: str = "") -> "tuple[re.Pattern, re.Pattern]":
    return re.compile(head + bom + rx), re.compile((head + (r"(?:\xef\xbb\xbf)?" if bom else "") + rx).encode("ascii"))


_UNITY_ID_RX = _str_and_bytes(_UNITY_ID_CTX)
_UNITY_FILE_RX = _str_and_bytes(_UNITY_FILE_CTX)
_UNITY_HEAD_RX = _str_and_bytes(_UNITY_FILE_HEAD, r"\A", "﻿?")
_UNITY_TABLE_RX = _str_and_bytes(_UNITY_NAME_TABLE)
_UNITY_OUT_RX = _str_and_bytes(r"\n(?! {6})")           # a line that leaves the table
_UNITY_KEY_BEFORE, _UNITY_KEY_AFTER = _str_and_bytes(r"\n {4}\Z"), _str_and_bytes(r"\d{1,20}:(?: |\r?\n)")      # `m_TOS:` of an avatar, hash of a bone: its path (94d2786d)
_UNITY_TOS_OUT = _str_and_bytes(r"\n(?! {4})")
# An ASCII FBX model (2026-12-17, c37df32d: 406 631 animation key times of 120 character animations — `KeyTime: *N { a:
# 0,1924423250,…,84691236000,… }`, 46 186 158 000 ticks a second — became REDACTED_PHONE_RU_…): every number outside a
# quoted string is model data. A string (`P: "Comment", "KString", "", "", "…"`) is still scrubbed.
_FBX_HEAD_RX = _str_and_bytes(r"; FBX \d+\.\d+\.\d+ project file", r"\A", "\ufeff?")
_FBX_BLOB: "contextvars.ContextVar[bool]" = contextvars.ContextVar("fbx_blob", default=False)


def is_fbx_text(data) -> bool:
    """True for the text of an ASCII FBX file (str or bytes); a binary FBX starts with `Kaydara FBX Binary`."""
    return bool(_FBX_HEAD_RX[isinstance(data, (bytes, bytearray))].match(data[:96]))


@contextlib.contextmanager
def fbx_blob(flag: bool):
    """While a big FBX text is scrubbed in chunks, the chunks after the first have no head: say what the blob is."""
    token = _FBX_BLOB.set(bool(flag))
    try:
        yield
    finally:
        _FBX_BLOB.reset(token)


_FBX_NUMBERS_ONLY = _str_and_bytes(r"[0-9,.+\-eE \t]*\Z")


def _fbx_line_data(line, q, semi) -> bool:
    """Not a `;` comment line, and an even number of `"` before the digits (outside a string)."""
    return not line.lstrip().startswith(semi) and line.count(q) % 2 == 0


def _fbx_data(text, start: int, k: bool) -> bool:
    """The digits at ``start`` are model data: outside a quoted string and outside a `;` comment line."""
    q, nl, semi = (b'"', b"\n", b";") if k else ('"', "\n", ";")
    lo = max(0, start - 400)
    seg = text[lo:start]
    i = seg.rfind(nl)
    if i >= 0 or lo == 0:
        return _fbx_line_data(seg[i + 1:], q, semi)
    if _FBX_NUMBERS_ONLY[k].match(seg):              # inside a long array line: nothing but numbers before
        return True
    ls = text.rfind(nl, max(0, start - 20_000), lo)
    if ls >= 0 or start <= 20_000:
        return _fbx_line_data(text[ls + 1:start], q, semi)
    return False                                       # a long line that is not a run of numbers: the safe side
_UNITY_ID_WINDOW = 192

# Adobe Animate XFL shape data (`LIBRARY/*.xml`, `DOMDocument.xml`): `<Edge edges="!6024 2840|5961 2840!…"/>`,
# `cubics="…"` — runs of coordinates that read as a card / phone number. Pass-1 put REDACTED markers into them and the shapes
# broke (e35f867f, a87ef758, 18.12). Only inside such an attribute OF AN `<Edge` TAG in a file that starts as an XFL document:
# frame ActionScript (`<script><![CDATA[var edges="…"`) and `selectededges="…"` stay scrubbed (review).
_XFL_HEAD_RX = _str_and_bytes(r"\s*(?:<\?xml[^>]{0,200}\?>\s*)?(?:<!--(?:(?!-->)(?s:.)){0,500}-->\s*)*<DOM(?:SymbolItem|Document|Timeline)\b",
                              r"\A", "\ufeff?")
_XFL_ATTR_RX = _str_and_bytes(r"\s(?:edges|cubics)=\Z")
_XFL_EDGE_TAG_RX = _str_and_bytes(r"<Edge\s[^<>]*\Z")
_XFL_WINDOW = 1_000_000
_xfl_memo: list = [None]        # (the text itself, opening quote, closing quote, verdict): one `re.sub` walks a long value;
                                # the object, not its id — a freed blob's id is reused by the next one (review)


def in_xfl_vector_data(text, start: int) -> bool:
    """True if ``start`` lies inside an `edges="…"` / `cubics="…"` attribute value of an `<Edge` tag in an Animate XFL
    document (str or bytes)."""
    k = isinstance(text, (bytes, bytearray))
    if not _XFL_HEAD_RX[k].match(text[:2048]):
        return False
    memo = _xfl_memo[0]
    if memo is not None and memo[0] is text and memo[1] < start < memo[2]:
        return memo[3]
    quote = b'"' if k else '"'
    q = text.rfind(quote, max(0, start - _XFL_WINDOW), start)
    close = text.find(quote, start)
    if q < 0:           # no quote in the window: nor for any later start before the next quote — memoised (review 3)
        _xfl_memo[0] = (text, start - 1, len(text) if close < 0 else close, False)
        return False
    lt = text.rfind(b"<" if k else "<", max(0, q - 1000), q)
    ok = lt >= 0 and bool(_XFL_ATTR_RX[k].search(text, max(lt, q - 8), q)) and bool(_XFL_EDGE_TAG_RX[k].match(text, lt, q))
    if close < 0:
        close = len(text)
    if ok and text.find(b"<" if k else "<", q, close) >= 0:       # an unclosed value runs into the next tags: not data
        ok = False
    _xfl_memo[0] = (text, q, close, ok)
    return ok


def in_unity_id_context(text, start: int) -> bool:
    """True if the DIGITS at ``start`` of ``text`` (str or bytes) are a Unity object id / creation time — or an Animate XFL
    shape coordinate (`in_xfl_vector_data`). Anything that does not start with a digit — a token, a JWT, `+7…` — is never an
    id, whatever key it sits under."""
    if not text[start:start + 1].isdigit():
        return False
    if in_xfl_vector_data(text, start):
        return True
    k = isinstance(text, (bytes, bytearray))
    if _FBX_BLOB.get() or _FBX_HEAD_RX[k].match(text[:96]):
        return _fbx_data(text, start, k)
    pre = text[max(0, start - _UNITY_ID_WINDOW):start]
    if _UNITY_ID_RX[k].search(pre):
        return True
    head = _UNITY_HEAD_RX[k].match(text)
    if not head:                                    # (a later chunk of a huge scene has no head: masked, the safe side)
        return False
    if _UNITY_FILE_RX[k].search(pre):
        return True
    if _UNITY_KEY_BEFORE[k].search(pre) and _UNITY_KEY_AFTER[k].match(text, start):
        p = text.rfind(b"\n  m_TOS:" if k else "\n  m_TOS:", max(0, start - 200_000), start)
        return p >= 0 and not _UNITY_TOS_OUT[k].search(text, p + 1, start)
    if (b"%YAML" if k else "%YAML") in head.group() or not _UNITY_TABLE_RX[k].search(pre):      # only a .meta file has the table
        return False
    p = text.rfind(b"\n    nameFileIdTable:" if k else "\n    nameFileIdTable:", max(0, start - 200_000), start)
    return p >= 0 and not _UNITY_OUT_RX[k].search(text, p + 1, start)


# ──────────────────────────────────────────────────────────────────────────────
# Our own placeholder shapes (so detectors treat an already-masked value as clean)
# ──────────────────────────────────────────────────────────────────────────────
# The structure-preserving masks (REDACTED_<hash> inside apiKey="…", a
# <hash>.example.invalid host inside postgres://…) intentionally keep enough
# syntax that the SAME regex-PII pattern would otherwise re-match the masked value
# (generic_api_key on REDACTED_<hash>, db_connection_* on the masked host),
# spinning the convergence loop and failing the gate forever. The detector must
# recognise our placeholders as already sanitised — the analogue of the gitleaks
# mask-allowlist. These shapes match replacements.py + history_ops.py exactly and
# are distinctive enough that a REAL secret/endpoint never contains one.
_MASK_TOKEN_RE = re.compile(
    r"REDACTED_(?:[A-Z0-9_]+_)?[0-9a-fA-F]{12}"
    r"|REDACTED_(?:EMAIL_|IP_|JWT_|URL_)?[0-9a-fA-F]{12}"
    r"|ANON_(?:PER|ORG)_[0-9a-fA-F]{12}"
    r"|TERM_[0-9a-fA-F]{12}"
    r"|Author_[0-9a-fA-F]{12}"
    r"|(?:user|author)_[0-9a-fA-F]{12}@example\.invalid"
    r"|[0-9a-fA-F]{8}\.example\.invalid"
)


# The same-shape replacements of wallet secrets (``wallet_keys.same_shape``). Here, not there: the key scanner's allow list reads them too.
WALLET_MASK_PATTERNS = (
    r"(?:deadbeef){6}dead[0-9a-f]{12}",
    r"(?:abandon[\W\d]{1,12}){9}",
    r"5TDjQ1E6gk2iHD9FrF32YUuzk4vGRu|5KWMcKxLvqmxBP5u6GcycvpJUdcA|L4gZxvfGxeHQYpUcvFwnuaXn8xaB|93GzC4mtX4r69SbBicWtVXNG8Hxs|cV3ZRqf8PhyfiFwtJfkvGu2qmBsa",
    r"(?:222\s*,\s*173\s*,\s*190\s*,\s*239\s*,\s*){4}",
)
_WALLET_MASK_RE = re.compile("|".join(WALLET_MASK_PATTERNS))


def contains_mask(value: str) -> bool:
    """True if ``value`` already contains one of our redaction placeholders.

    Used to make the regex-PII detectors idempotent: a structure-preserving mask
    (``postgres://<hash>.example.invalid``, ``apiKey="REDACTED_<hash>"``) keeps the
    pattern shape, so without this guard the same pattern re-fires on the masked
    value and the gate never reaches zero."""
    return ".example.invalid" in value or bool(_MASK_TOKEN_RE.search(value)) or bool(_WALLET_MASK_RE.search(value))


# ──────────────────────────────────────────────────────────────────────────────
# Literal-replace safety (so a secret/person EXACT-replace never clobbers code)
# ──────────────────────────────────────────────────────────────────────────────
# A gitleaks/NER hit is exact-byte-replaced tree-wide. Without a guard this stamps
# REDACTED_<hash> / ANON_PER_<hash> over things that are NOT credentials/people but
# are load-bearing for the build: a dotted assembly version (4.0.0.0), a public
# domain / package / module name (lodash, google.com), a file/dir basename used in
# import paths, or a low-entropy plain identifier / dictionary word (Dashboard,
# Queue, blockchain). Dropping such a literal is SAFE: a value we wrongly skip that
# really is a secret is re-caught by the fail-closed post-rewrite gitleaks gate, so
# this can never cause a SILENT leak — at worst it surfaces on the Pass-2 worklist.

_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_DOTTED_VERSION_RE = re.compile(r"\d+(\.\d+){1,3}")
_BARE_DOMAIN_RE = re.compile(
    r"(?=.{4,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+"
)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def is_identifier(value: str) -> bool:
    """A bare code identifier — masking it inside a LARGER identifier (substring)
    would corrupt code, so its literal replace must be word-boundaried."""
    return bool(_IDENT_RE.fullmatch(value))


def is_dotted_version(value: str) -> bool:
    return bool(_DOTTED_VERSION_RE.fullmatch(value))


# A 4-part dotted version (4.0.0.0, 1.2.3.4) is a VALID public IPv4 — masking it as
# an IP rewrites an assembly/package version and breaks .NET/Unity reference
# resolution. Skip a dotted quad whose CURRENT FIELD is a version context.
_VERSION_CTX_RE = re.compile(
    r"(?i)(version|assembly|<reference|packagereference|packageref|targetframework"
    r"|runtimeversion|frameworkversion|\bver\b|v\s*=|mscorlib|netstandard|netcoreapp)"
)
# A dependency PIN immediately before the quad — `clickhouse-cityhash==1.0.2.3` (requirements.txt, c9c2f50c: pip install
# broken), `~=` / `>=` / `<=` / `!=`, Gemfile.lock / Podfile.lock `name (7.0.4.3)` / `(= 7.0.4.3)` / `(~> 7.0.4.3)`,
# Anchored at the quad, so it is checked on the UNCUT window (`>` of `>=` / `~>` is itself a
# field-closing delimiter). The rulepack `ipv4` pattern carries the same guards; this pass has its own regex.
# NOT `@`: `pkg@1.2.3.4` is rare, while `ubuntu@52.14.226.9:/var/www` (scp / ssh / rsync destinations) is a deployment
# fingerprint — treating `@` as a pin hid three public IPs in a Jenkinsfile (499deb7d)
_PIN_RE = re.compile(r"(?:[=~<>!]=|~>|\(\s*(?:[=~<>!]+)?)\s*\Z")
# A User-Agent PRODUCT TOKEN glued to the quad — Gecko `rv:1.9.2.3`, `Firefox/3.6.3.1`, `Trident/4.0.0.1` (a vendored
# phpQuery UA string became `rv:203.0.113.17`, f16608f2). Immediately adjacent only: `rsync dist/ 52.14.226.9:` keeps the
# space between the path and the deployment IP, so it is still an IP.
_UA_PRODUCT_RE = re.compile(r"(?:\brv:|\b[A-Za-z][A-Za-z0-9_.+-]{0,40}/)\Z")
_FIELD_CLOSE_RE = re.compile(r"[)\]};>,\n]")


_HOST_TAILS = frozenset("com org net io ru dev local internal lan app cloud tech site online info biz su ua by kz vn cn de fr uk eu us me co ai".split())
# a word that says the quad after it is a machine: `com.acme.app:host:52…`, `proxy-52…`
_MACHINES = frozenset("host hosts hostname server servers db database master slave replica primary secondary proxy node nodes ip ips addr address url uri endpoint "
                      "defaultzone gateway dns cdn web api backend frontend upstream peer listen bind redis mysql postgres remote target".split())
# the same for the artifact of a Maven coordinate; modules are called `server`, `api`, `redis`, `web` there
_NOT_ARTIFACTS = frozenset("host hosts hostname ip ips addr address url uri endpoint proxy dns defaultzone listen bind master slave replica db node".split())
_MAVEN_RE = re.compile(r"""(?:^|[\s"'(=,\[])([A-Za-z][\w.-]*):([A-Za-z][\w.-]*):\Z""")
_IMAGE = r"(?P<image>\w[\w.-]*(?::\d+)?(?:/[\w.-]+)*):\Z"
_IMAGE_RES = (re.compile(r"""(?:^|[\s{,"'])image["']?\s*[:=]\s*["']?""" + _IMAGE), re.compile(r"^\s*FROM\s+(?:--\S+\s+){0,3}" + _IMAGE))
_CONTAINER_RE = re.compile(r"\b(?:docker|podman|nerdctl)\s+(?:image\s+|container\s+|buildx\s+)?(pull|push|run|create|tag|build)\s+([^\n;&|]*)\Z")
_VALUE_OPTIONS = frozenset("--add-host --link -e --env -v --volume -p --publish --network --net --dns -h --hostname --name --target --ip --mount --label -l -w --workdir "
                           "--entrypoint --device --volumes-from --env-file -u --user --tmpfs --dns-search --log-opt --host --expose --cidfile --network-alias --health-cmd --pull --platform --restart".split())
_BARE_FLAGS = re.compile(r"-[ditP]+\Z|-q\Z|--(?:rm|init|privileged|detach|interactive|tty|publish-all|read-only|quiet|all-tags|no-healthcheck)\Z")
_COMPOSER_RE = re.compile(r"""(?i)"[a-z0-9_-]+/([a-z0-9_.-]+)"\s*:\s*"((?:(?:[\^~]|[<>]=?|!=|v)\s*)?)\Z""")
_COMPOSER_REQUIRE_RE = re.compile(r"""(?i)"require(?:-dev)?"\s*:\s*\{[^{}]*\Z""")
_HOST_WORDS = frozenset("host hosts hostname ip ips addr address url uri proxy endpoint dns".split())
_COMPOSER_NEAR_RE = re.compile(r"""(?i)"require(?:-dev)?"\s*:\s*\{|"(?:php|ext-[a-z]+|composer-plugin-api)"\s*:|"[a-z0-9_-]+/[a-z0-9_.-]+"\s*:\s*"(?:dev-|[\^~]|[<>]=?|v?\d+\.(?:\d+|\*)(?:\.(?:\d+|\*))?")""")
# `tag:` of helm and kustomize, `IMAGE_TAG=`, `imageTag:`, `:tag =>`; not `etag`, `vlan-tag`, `route_tag`
_TAG_RE = re.compile(r"""(?:(?:^|[\s{,])["']?tag["']?\s*:|(?:^|[\s{(,;"'])(?:[A-Za-z0-9_.-]*[_.-])?(?i:image|docker|container|release|build|app|new|base|chart)(?:_|\.|-)?(?i:tag)["']?\s*(?::|=>|=)|:tag\s*=>|(?:^|[\s{(,;"'])(?:(?!(?:[A-Z0-9]+_)*(?:ROUTE|VLAN|CONSUL|LOG|SYSLOG|HOST|IP|ADDR|URL|PROXY|SERVER|DNS|NODE|GEO|ASSET)_)[A-Z0-9_]+_)?TAG["']?\s*(?::|=)|^[ \t]*tag[ \t]*=)\s*["']?v?\Z""")
_VER_RE = re.compile(r"""(?:^|[\s{(,;"'])([A-Za-z0-9.-]+(?:[_.-][A-Za-z0-9]+)*)[_.-](?i:ver)["']?\s*[:=]\s*["']?v?\Z""")
_DEPENDENCY_RES = tuple(re.compile(p) for p in (
    r"""<(?:(?![\w.:-]*(?:host|ip|addr|url|server)[._:-])[\w.:-]*[._:-])?(?:[vV]ersion|VERSION)\s*>\s*\Z|<(?!Sub|ip|host|addr|server|url)[\w.:-]*[a-z]Version\s*>\s*\Z""",      # pom.xml, .csproj
    r"""(?i)<\w+\s[^<>\n]{0,200}\b(?:name|key|id)\s*=\s*["'][\w.:-]*version["'][^<>\n]{0,200}>\s*\Z""",         # <string name="app_version">
    r"""(?i)\bVALUE\s+"(?:File|Product)Version"\s*,\s*"\Z""",                                                   # Windows resources
    r"""(?i)(?:^|[\s.])(?:gem|pod|add_(?:runtime_|development_)?dependency)[\s(]{1,9}["'][^"'\n]+["'](?:\s*,\s*["'][^"'\n]*["']){0,4}\s*,\s*["'](?:[~<>=!^]{1,2}\s*)?\Z""",
    r"""(?i)\b(?:gem|choco|cargo)\s+install\s[^\n;&|]*\s(?:-v|--version)[ =]\s*["']?\Z""",
    r"""["']\s*%{1,3}\s*["'][\w.-]+["']\s*%\s*["']\Z""",                                                      # sbt: "org" %% "name" % "…"
    r"""^\s*\w+\.dependency\s+["'][^"'\n]+["']\s*,\s*["'](?:[~<>=]{1,2}\s*)?\Z""",                              # podspec
))
_PACKAGE_RE = re.compile(r"""\b(?:apt|apt-get|aptitude|apk|yum|dnf|microdnf|zypper)\s[^\n;&|]*\b(?:install|add)\s(?:[^\n;&|]*\s)?["']?([a-z0-9][a-z0-9.+-]*)[=-]\Z""")


def _is_image(line: str) -> bool:
    for r in _IMAGE_RES:
        m = r.search(line)
        if m:
            return m.group("image").lower() not in _MACHINES
    m = _CONTAINER_RE.search(line)
    if not m or not re.fullmatch(r"[\w.-]+(?::\d+)?(?:/[\w.-]+)+:", (m.group(2).split() or [""])[-1]) or m.group(2)[-1:].isspace():
        return False
    before = m.group(2).split()[:-1]
    if m.group(1) == "build":
        return before[-1:] in (["-t"], ["--tag"])
    if m.group(1) == "tag":
        return len(before) <= 1
    if before[-1:] and before[-1] in _VALUE_OPTIONS:
        return False
    # the first word that is neither an option nor the value of one is the image; everything after it belongs to the command inside
    return all(w.startswith("-") or (k > 0 and before[k - 1].startswith("-") and "=" not in before[k - 1] and not _BARE_FLAGS.match(before[k - 1]))
               for k, w in enumerate(before))


def _is_dependency(pre: str) -> bool:
    """Does the line before a dotted quad name a library, a package or an image whose version the quad is? `'com.acme:core:7.1.2.3'` in
    build.gradle became 203.0.113.x and gradle could not resolve it (fd21a63e)."""
    bare = pre.rstrip(" \t\r\n")
    if bare[-1:] not in (tuple("<>=~^!:v") if bare != pre else tuple(":\"'<>=~^!v-")):           # a log line, a list of hosts
        return False
    cut = pre.rfind("\n")
    while cut > 0 and pre[:cut].rstrip(" \t\r").endswith("\\"):           # a shell line goes on: `apt-get install \`
        cut = pre.rfind("\n", 0, cut)
    line = re.sub(r"\\[ \t\r]*\n", " ", pre[cut + 1:])
    m = _MAVEN_RE.search(line)
    if m and m.group(2).lower() not in _NOT_ARTIFACTS:
        group = m.group(1).lower().split(".")
        if m.group(1) == m.group(2) or (len(group) > 1 and (group[0] in _HOST_TAILS or group[-1] not in _HOST_TAILS)):
            return True
    m = _PACKAGE_RE.search(line)
    if m:
        return not {"host", "ip", "addr", "address", "url", "proxy", "endpoint", "server" if m.group(1) == "server" else ""}.intersection(re.split(r"[.+-]", m.group(1)))
    m = _COMPOSER_RE.search(line)
    if m:
        if re.match(r"[\^~]", m.group(2)) or _COMPOSER_REQUIRE_RE.search(pre):                # `"react/dns": "^1.2.3.4"`
            return True
        return m.group(1).lower() not in _MACHINES and bool(m.group(2) or _COMPOSER_NEAR_RE.search(pre))
    m = _VER_RE.search(line)
    if m:
        return m.group(1).lower() not in ("server", "gateway") and not _HOST_WORDS.intersection(re.split(r"[_.-]", m.group(1).lower()))         # `mysql_ver`, `node_ver` are versions
    return bool(_TAG_RE.search(line)) or _is_image(line) or any(r.search(line) for r in _DEPENDENCY_RES)


# `52.1.2.3:5000/acme/web` is a registry whatever stands before it; a port or a path alone only outside the old keyword rules
# (`…/version/1.2.3.4/file.zip` is a download)
_REGISTRY_RE = re.compile(r"[\d.]{7,15}:\d{2,5}/\w")
_SERVER_TAIL_RE = re.compile(r"[\d.]{7,15}(?::\d{2}|/)")


def in_version_context(text: str, start: int, window: int = 48) -> bool:
    """True if the dotted quad at ``start`` sits in a version FIELD (so it is a
    version literal, not a deployment IP). Looks back ``window`` chars but only
    within the current field — the lookback is cut at the last field-closing
    delimiter, so a version keyword from a PREVIOUS field can't protect a later IP."""
    if _REGISTRY_RE.match(text, start):
        return False
    pre = text[max(0, start - window):start]
    if _PIN_RE.search(pre) or _UA_PRODUCT_RE.search(pre):
        return True
    if not _SERVER_TAIL_RE.match(text, start) and _is_dependency(text[max(0, start - 400):start]):
        return True
    cut = max((m.end() for m in _FIELD_CLOSE_RE.finditer(pre)), default=0)
    return bool(_VERSION_CTX_RE.search(pre[cut:]))


_SVG_DATA_ATTR = re.compile(r"""[\s<](?:d|points|values|keyTimes|keySplines|viewBox)\s*=\s*$""")


def in_svg_path_data(text: str, start: int, window: int = 200_000) -> bool:
    """True if the position sits inside an SVG DATA attribute value (`d="…"`, `points="…"`, `viewBox="…"`, …): the value
    starts at the last quote before `start`, and the text before that quote ends with ` d=`. A dotted quad of coordinates
    (`3.2.1.4` after `M12`) is not an IP — the stock Angular welcome page shipped a 203.0.113.x literal (2348a140).
    Path data can run for kilobytes, so the search window is wide but bounded."""
    lo = start - window if start > window else 0
    q = max(text.rfind('"', lo, start), text.rfind("'", lo, start))
    if q < 0:
        return False
    return bool(_SVG_DATA_ATTR.search(text, max(lo, q - 40), q))


def is_bare_domain(value: str) -> bool:
    """A hostname / package-with-dots (foo.com, cloud.google.com) — not a secret."""
    return ("." in value and not value.replace(".", "").isdigit()
            and bool(_BARE_DOMAIN_RE.fullmatch(value)))


def looks_low_value_identifier(value: str) -> bool:
    """A plain identifier / dictionary word that is almost never a real secret —
    short, or low-entropy (lodash, Dashboard, blockchain, acme3, Queue, com).
    Applied to SECRET literals only (a short real surname must not be dropped from
    PERSON literals)."""
    if not is_identifier(value):
        return False
    return len(value) < 6 or shannon_entropy(value) < 3.2


def luhn_ok(value: str) -> bool:
    """Luhn checksum over the digits of ``value`` — distinguishes a real card number
    from a 16-digit float/fileID/model-weight run in numeric data (Unity prefabs,
    CatBoost models, FBX/SVG coords) that the credit_card regex otherwise mangles."""
    ds = [int(c) for c in value if c.isdigit()]
    if len(ds) < 12:
        return False
    total, alt = 0, False
    for d in reversed(ds):
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


# ──────────────────────────────────────────────────────────────────────────────
# Value-kind-preserving placeholders (a redacted IP stays a VALID IP literal)
# ──────────────────────────────────────────────────────────────────────────────


def doc_ipv4(salt: bytes, raw: bytes) -> bytes:
    """A deterministic RFC5737 TEST-NET-3 literal (``203.0.113.1``–``.254``).

    A VALID IPv4 that keeps YAML / docker-compose port-specs / nginx / JSON
    parseable where a ``[ipv4:hash]`` bracket marker breaks them, stays
    recognisably a redacted address, and is itself non-global so a re-scan never
    re-flags it (avoiding a convergence loop)."""
    n = int(_hash(salt, raw, 6), 16) % 254 + 1
    return f"203.0.113.{n}".encode()


def doc_ipv6(salt: bytes, raw: bytes) -> bytes:
    """A deterministic RFC3849 documentation literal (``2001:db8::/32``)."""
    return f"2001:db8::{_hash(salt, raw, 4)}".encode()


# ──────────────────────────────────────────────────────────────────────────────
# Structured-config parse-validity (the PARSEABLE_CONFIGS build-smoke gate)
# ──────────────────────────────────────────────────────────────────────────────

# JSONC (comments / trailing commas) — json.loads would false-fail these.
_JSONC_NAMES = {"tsconfig.json", "jsconfig.json"}

# XML-family build/project descriptors.
_XML_EXTS = {
    ".xml", ".csproj", ".vbproj", ".fsproj", ".props", ".targets", ".nuspec",
    ".plist", ".resx", ".wsdl", ".xsd", ".xaml", ".storyboard", ".xib",
    ".pom", ".svg",
}
_XML_NAMES = {"pom.xml"}

# Directories that are vendored / generated — never our regression to worry about,
# and walking them is wasteful.
_SKIP_DIRS = {
    ".git", "node_modules", "vendor", "bower_components", ".gradle", "Pods",
    "Carthage", "dist", "build", ".next", ".nuxt", ".venv", "__pycache__",
    "DerivedData", ".terraform", "target",
}


def _kind(path: Path) -> str | None:
    """Which strict parser applies to ``path`` (or None to skip)."""
    name = path.name.lower()
    suf = path.suffix.lower()
    if suf == ".json":
        if name in _JSONC_NAMES or name.endswith(".jsonc"):
            return None
        return "json"
    if suf in (".yml", ".yaml"):
        return "yaml"
    if suf == ".toml":
        return "toml"
    if suf in _XML_EXTS or name in _XML_NAMES:
        return "xml"
    return None


def _parse_ok(path: Path, kind: str) -> bool:
    """Best-effort parse. A read/decode failure returns True (not a redaction
    regression — we only care about valid→invalid transitions). A parser absent
    from the environment also returns True (cannot judge → do not block)."""
    try:
        raw = path.read_bytes()
    except OSError:
        return True
    if not raw.strip():
        return True
    for enc in ("utf-8-sig", "utf-8", "cp1251"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            text = None
    if text is None:
        return True
    text = text.lstrip("﻿")
    try:
        if kind == "json":
            json.loads(text)
        elif kind == "yaml":
            if yaml is None:
                return True
            list(yaml.safe_load_all(text))
        elif kind == "toml":
            if tomllib is None:
                return True
            tomllib.loads(text)
        elif kind == "xml":
            ET.fromstring(text)
        return True
    except Exception:  # noqa: BLE001 — any parser error == "does not parse"
        return False


def parse_status(work_dir) -> dict[str, bool]:
    """Map ``relpath → parses?`` for every structured config kind under ``work_dir``.

    Used by the build-smoke gate: snapshot before redaction, re-check after, and a
    path that was True and is now False is a redaction-induced build break.
    """
    root = Path(work_dir)
    out: dict[str, bool] = {}
    if not root.is_dir():
        return out
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            kind = _kind(p)
            if kind is None:
                continue
            out[os.path.relpath(p, root)] = _parse_ok(p, kind)
    return out


def config_parse_regressions(pre: dict[str, bool], post: dict[str, bool]) -> list[str]:
    """Paths that parsed before redaction and do NOT parse after (build breaks).

    Only valid→invalid transitions count: a file that was already broken, or that
    was intentionally deleted (absent from ``post``), is not a regression.
    """
    return sorted(
        path for path, ok_pre in pre.items()
        if ok_pre and post.get(path) is False
    )
