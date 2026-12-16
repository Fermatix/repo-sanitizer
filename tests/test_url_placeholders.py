"""Connection strings whose every part is a placeholder stay byte for byte; a literal password among placeholders goes.

2026-12-16: `f"postgresql://{self.db_user}:{self.db_password}@{self.db_host}"` came out with the password slot replaced by a
REDACTED marker — the tests knew `{name}`, `${X}` and `%s` only. One row per language."""
from pathlib import Path

import pytest
import yaml

from repo_sanitizer.redaction.history_ops import Scrubber

PACK = Path(__file__).resolve().parents[3] / "rulepack/regex/pii_patterns.yaml"
PLACEHOLDERS = {       # (user, password, host)
    "python f-string": ("{self.db_user}", "{self.db_password}", "{self.db_host}"),
    "python settings": ("{settings.POSTGRES_USER}", "{settings.POSTGRES_PASSWORD}", "{settings.POSTGRES_SERVER}"),
    "python subscript": ("{cfg['user']}", "{cfg['password']}", "{cfg['host']}"),
    "python call": ("{quote_plus(user)}", "{quote_plus(self.password)}", "{host}"),
    "python format": ("{}", "{}", "{}"),
    "python numbered": ("{0}", "{1}", "{2}"),
    "python percent": ("%s", "%s", "%s"),
    "python named percent": ("%(user)s", "%(password)s", "%(host)s"),
    "rust": ("{user}", "{password}", "{host}"),
    "go": ("%s", "%s", "%s"),
    "go indexed": ("%[1]s", "%[2]s", "%[3]s"),
    "js": ("${user}", "${process.env.DB_PASS}", "${host}"),
    "js call": ("${user}", "${encodeURIComponent(pass)}", "${config.db.host}"),
    "ruby": ("#{user}", "#{ENV['DB_PASS']}", "#{host}"),
    "php": ("$user", "$password", "$host"),
    "php property": ("$this->user", "$this->password", "$this->host"),
    "php braces": ("{$this->user}", "{$this->password}", "{$this->host}"),
    "php array": ("$db['user']", "$db['password']", "$db['host']"),
    "kotlin": ("$dbUser", "$dbPassword", "$dbHost"),
    "scala": ("$rabbitUser", "$rabbitPassword", "$rabbitHost"),
    "swift": ("\\(user)", "\\(password)", "\\(host)"),
    "c#": ("{_options.User}", "{_options.Password}", "{_options.Host}"),
    "shell": ("$DB_USER", "$DB_PASS", "$DB_HOST"),
    "shell lower": ("$db_user", "$db_password", "$db_host"),
    "shell positional": ("$1", "$2", "$3"),
    "shell default": ("${DB_USER:-app}", "${DB_PASS}", "${DB_HOST:-localhost}"),
    "make": ("$(DB_USER)", "$(DB_PASS)", "$(DB_HOST)"),
    "compose escape": ("$$DB_USER", "$$DB_PASS", "$$DB_HOST"),
    "helm": ("{{.Values.db.user}}", "{{.Values.db.password}}", "{{.Values.db.host}}"),
    "symfony": ("%db_user%", "%db_password%", "%db_host%"),
    "symfony env": ("%env(DB_USER)%", "%env(DB_PASSWORD)%", "%env(DB_HOST)%"),
    "windows": ("%DB_USER%", "%DB_PASS%", "%MYSQL_HOST%"),
    "powershell": ("$env:DB_USER", "$env:DB_PASS", "$env:DB_HOST"),
    "shell short": ("$u", "$p", "$h"),
    "shell pw": ("$user", "$pw", "$host"),
    "kotlin odd": ("$username", "$credentials", "$hostname"),
    "perl": ("$ENV{DB_USER}", "$ENV{DB_PASS}", "$ENV{DB_HOST}"),
    "objc": ("%@", "%@", "%@"),
    "batch delayed": ("!DB_USER!", "!DB_PASS!", "!DB_HOST!"),
    "build tokens": ("__DB_USER__", "__DB_PASSWORD__", "__DB_HOST__"),
    "python conversion": ("{user!r}", "{self.password!r}", "{host:s}"),
    "docs": ("<user>", "<password>", "<host>"),
}
SCHEMES = ("postgresql", "postgresql+asyncpg", "mysql", "mongodb", "mongodb+srv", "redis", "amqp", "https")


@pytest.fixture(scope="module")
def scrub():
    if not PACK.is_file():
        pytest.skip("the tracked rulepack lives in the parent repository")
    defs = [(p["name"], p["pattern"], p.get("exclude_globs") or [], p["category"])
            for p in yaml.safe_load(PACK.read_text(encoding="utf-8"))["patterns"]]
    s = Scrubber(b"unit-test-salt-unit-test", pii_pattern_defs=defs, scrub_urls=True, scrub_public_ips=True)
    return lambda t: s.scrub_bytes(t.encode()).decode()


@pytest.mark.parametrize("lang", PLACEHOLDERS)
def test_a_string_of_placeholders_stays(lang, scrub):
    user, pwd, host = PLACEHOLDERS[lang]
    for scheme in SCHEMES:
        for tail in ("/db", ":5432/db", "", "/{}".format(host)):
            for head in (f"{user}:{pwd}@", f":{pwd}@", f"{user}@", ""):
                text = f'url = f"{scheme}://{head}{host}{tail}"\n'
                assert scrub(text) == text, (lang, scheme)


@pytest.mark.parametrize("lang", sorted(set(PLACEHOLDERS) - {"docs"}))
def test_a_literal_password_or_host_among_placeholders_goes(lang, scrub):
    user, pwd, host = PLACEHOLDERS[lang]
    secret, domain = "hunter2" + "Zq9x", "db7.zephyrix-corp.ru"
    for scheme in SCHEMES:
        assert secret not in scrub(f'url = "{scheme}://{user}:{secret}@{host}/db"'), (lang, scheme)
        assert "zephyrix" not in scrub(f'url = "{scheme}://{user}:{pwd}@{domain}/db"'), (lang, scheme)


def test_an_already_masked_password_is_not_masked_again(scrub):
    assert scrub('u = "amqp://guest:REDACTED@{host}/x"') == 'u = "amqp://guest:REDACTED@{host}/x"'


def test_hosts_around_a_printf_verb(scrub):
    assert scrub('u = "https://%s/api"') == 'u = "https://%s/api"' and scrub('u = "https://%s:%d/api"') == 'u = "https://%s:%d/api"'
    out = scrub('u = "https://%s.zephyrix-corp.ru/api"')
    assert "zephyrix" not in out and "https://%s." in out
    for host in ("%d0%bf%d1%80.zephyrix-corp.ru", "%D0%BF%D1%80.zephyrix-corp.ru"):
        assert host not in scrub(f'u = "https://{host}/api"') and "zephyrix" not in scrub(f'u = "https://{host}/api"')


@pytest.mark.parametrize("text", [
    'a=postgresql://cache/0{ "replica": "postgresql://app:Xk9vQ2mLp7zz@pgprod01:5432/y" }',
    "const u=`mongodb://${h}/${db}?o={w:1, alt:'mongodb://root:Xk9vQ2mLp7zz@pgprod01/y'}`",
    'a=redis://cache/0{ "replica": "redis://:Xk9vQ2mLp7zz@db9.zephyrix-corp.ru:5432/y" }',
    'a=https://cache.example.com/0{ "replica": "https://app:Xk9vQ2mLp7zz@db9.zephyrix-corp.ru/y" }'])
def test_a_second_connection_string_inside_braces_is_judged_too(text, scrub):
    out = scrub(text)
    assert "Xk9vQ2mLp7zz" not in out and "pgprod01" not in out and "zephyrix" not in out


def test_hostile_one_line_input_stays_linear(scrub):
    import time
    for unit in ("$a[", "{", "%a", "${", "{{", "$a{", "\\(", "!A", "__A", "%@", "{a:", "$a->"):
        for text in ("https://" + unit * 20000, "https://u:" + unit * 20000 + "@host/x", "postgres://u:" + unit * 20000 + "@host/x"):
            t = time.time(); scrub(text)
            assert time.time() - t < 2, (unit, text[:14])


def test_a_short_run_of_variables_does_not_backtrack(scrub):
    import time
    for unit in ("$h{k}", "{a}", "$a", "${a}", "{{a}}", "$a->b", "$a[b]", "%s", "\\(a)", "__A__", "$(a)", "<a>", "#{a}", "!ABC!", "$a::b"):
        for tail in ("!", "x", "{", "$", ""):
            text = f"mysql://$u:{(unit * 400)[:390]}{tail}@$host/db"
            t = time.time(); scrub(text)
            assert time.time() - t < 0.5, (unit, tail)


@pytest.mark.parametrize("pwd", ["$monkey", "$hockey", "$masterkey", "$compass", "$uperSecret", "$ecretPass", "$abcToken", "$myKey", "%Winter2024%",
                                 "%Xk9vQ2mLp7%", "{Xk9!vQ2#mLp7}", "\\(Xk9vQ2)", "$abc[Xk9vQ2mLp7]", "$$ECRET", "Xk9vQ2%", "$tr0ngPass9", "pa$$w0rdX1", "{notclosed9Zx", "a{b}c9Zx", "%41bc9Zx%21", "p%db9Zx", "Zx9(abc)", "{a}9Zx{b}"])
def test_passwords_with_template_characters_still_go(pwd, scrub):
    assert pwd not in scrub(f'url = "postgres://app:{pwd}@db7.zephyrix-corp.ru/x"')
    assert pwd not in scrub(f'url = "postgres://app:{pwd}@${{DB_HOST}}/x"')
