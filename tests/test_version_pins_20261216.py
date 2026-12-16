"""fd21a63e (2026-12-16): `'group:artifact:7.1.2.3'` in build.gradle became a documentation-range address and gradle could not resolve the
library. The same held for pom.xml, Gemfile, Podfile, image tags, apt pins, sbt and composer.json. A deployment address stays masked."""
import re

import pytest

from repo_sanitizer import buildsafe
from repo_sanitizer.buildsafe import in_version_context
from repo_sanitizer.detectors.base import ScanTarget
from repo_sanitizer.detectors.endpoint import EndpointDetector
from repo_sanitizer.redaction.history_ops import Scrubber

QUAD = re.compile(r"\d+\.\d+\.\d+\.\d+")
KEPT = [
    "implementation 'com.acme.sdk:core-ui:7.12.30.4'",
    '    implementation "org.apache.poi:ooxml-schemas:21.40.10.19"',
    "compile group: 'a', name: 'b', version: '7.12.30.4'",
    'implementation("commons-io:commons-io:22.14.2.1@aar")',
    "api 'com.github.user:Repo:22.14.2.1:sources@jar'",
    "gem 'rails', '7.10.4.3'",
    'gem "rails", "~> 7.10.4.3"',
    "gem 'rails', '>= 6', '< 7.10.4.3'",
    "  s.add_dependency 'rails', '7.10.4.3'",
    '  spec.add_runtime_dependency "rails", "= 7.10.4.3"',
    "pod 'GoogleMaps', '7.10.4.3'",
    "pod 'GoogleMaps', '~> 7.10.4.3'",
    'FROM clickhouse/clickhouse-server:21.80.10.19',
    'FROM --platform=linux/amd64 registry.example.com:5000/ch/server:21.80.10.19-alpine',
    '    image: clickhouse/clickhouse-server:21.80.10.19',
    '    image: "yandex/clickhouse-server:21.80.10.19"',
    'docker run -d yandex/clickhouse-server:21.80.10.19',
    'RUN apt-get install -y clickhouse-client=21.80.10.19 clickhouse-server=21.80.10.19',
    'libraryDependencies += "org.x" %% "y" % "21.80.10.19"',
    '<version>21.80.10.19</version>',
    '<PackageReference Include="X" Version="21.80.10.19" />',
    '[assembly: AssemblyVersion("21.80.10.19")]',
    'foo==21.80.10.19',
    "classpath 'com.google.gms:google-services:21.80.10.19'",
    "RUN apt-get update && apt-get install -y \\\n      curl \\\n      clickhouse-client=21.80.10.19",
    '  "require": {"yiisoft/yii2": "21.80.10.19"',
    '  "yiisoft/yii2": "~21.80.10.19",',
    "<kotlin.version>21.80.10.19</kotlin.version>",
    '<string name="app_version">21.80.10.19</string>',
    'VALUE "FileVersion", "21.80.10.19"',
    "    image:\n      repository: clickhouse/clickhouse-server\n      tag: 21.80.10.19",
    '  newTag: "21.80.10.19"',
    "IMAGE_TAG=21.80.10.19",
    "TAG=21.80.10.19",
    "export TAG=21.80.10.19",
    "ARG TAG=21.80.10.19",
    "CLICKHOUSE_TAG=21.80.10.19",
    'tag = "21.80.10.19"',
    "clickhouse-server_ver: 21.80.10.19",
    "mysql_ver=21.80.10.19",
    'api_ver = "21.80.10.19"',
    '  "acme/api": "^21.80.10.19"',
    '  "require": {\n    "php": ">=8",\n    "react/dns": "21.80.10.19"',
    "<VERSION>21.80.10.19</VERSION>",
    "curl -O https://x.example/version/21.80.10.19/file.zip",
    "  imageTag: v21.80.10.19",
    "docker_tag: '21.80.10.19'",
    "pod 'X', :git => 'a', :tag => '21.80.10.19'",
    "CLICKHOUSE_VER=21.80.10.19",
    "lib_ver=21.80.10.19",
    "implementation 'com.acme:redis:21.80.10.19'",
    "implementation 'org.acme:server:21.80.10.19'",
    "<spring-version>21.80.10.19</spring-version>",
    "docker run -it --rm --name x acme/tool:21.80.10.19",
    "docker run --init -d -w /a acme/tool:21.80.10.19",
    '  "vendor/pkg": "^21.80.10.19"',
    "docker build -t acme/tool:21.80.10.19 .",
    "docker build --pull -t acme/tool:21.80.10.19 .",
    "docker tag acme/tool:latest acme/tool:21.80.10.19",
    "docker run --rm -e A=b -v /a:/b acme/tool:21.80.10.19 deploy",
    "podman pull acme/tool:21.80.10.19",
    "s.dependency 'X', '21.80.10.19'",
    "gem install rails -v 21.80.10.19",
    '  "require": {"php": ">=7", "yiisoft/yii2": "21.80.10.19"',
    '    "monolog/monolog": "1.0.*",\n    "yiisoft/yii2": "21.80.10.19"',
    "yum install -y clickhouse-client-21.80.10.19",
    "<FileVersion>21.80.10.19</FileVersion>",
]
MASKED = [
    'DB_HOST=21.80.10.19',
    'host: 21.80.10.19',
    '"server": "21.80.10.19"',
    'extra_hosts: ["db.acme.com:21.80.10.19"]',
    'ssh ubuntu@21.80.10.19',
    'url = "http://21.80.10.19:8080"',
    'proxy:http:21.80.10.19',
    "'host:port:21.80.10.19'",
    "servers: { main: '21.80.10.19' }",
    'allow 21.80.10.19;',
    'print("host %s" % "21.80.10.19")',
    'apt-get install -o Acquire::http::Proxy=21.80.10.19 curl',
    '--add-host db:21.80.10.19',
    'gem install x; ping 21.80.10.19',
    'docker run -e HOST=21.80.10.19 app',
    'FROM_ADDR: 21.80.10.19',
    '-p 21.80.10.19:80:80',
    'redis:6379:21.80.10.19',
    '["pod", "21.80.10.19"]',
    'image_host: 21.80.10.19',
    'kubectl exec pod 21.80.10.19',
    'docker run --network host app:latest 21.80.10.19',
    "RUN apt-get install -y curl\nRUN curl http://21.80.10.19/x",
    '  "main/db-host": "21.80.10.19"',
    '  "servers/eu-1": "21.80.10.19"',
    '  "servers/eu-1": "20.80.10.19",\n  "servers/eu-2": "21.80.10.19"',
    '  "redis/master": "21.80.10.19"',
    '<ip-address version="4">21.80.10.19</ip-address>',
    '<address type="ipv4" version="4">21.80.10.19</address>',
    '<entry key="api.version.host">21.80.10.19</entry>',
    '<param name="conversionServer">21.80.10.19</param>',
    "<Subversion>21.80.10.19</Subversion>",
    "com.acme.app:host:21.80.10.19",
    "redis.sentinel:mymaster=a:21.80.10.19",
    "eureka.client:defaultZone:21.80.10.19",
    "docker run --rm acme/tool:1 deploy --target prod/web:21.80.10.19",
    "docker run acme/tool:1 prod/web:21.80.10.19",
    "docker run -v a/b:21.80.10.19 acme/tool:1",
    "docker run --add-host a/b:21.80.10.19 acme/tool:1",
    "RUN apt-get install -y curl \\\n HOST=21.80.10.19 ./run",
    "zypper install -y pkg proxy-21.80.10.19",
    "apt-get install -y curl; ping host=21.80.10.19",
    "From prod/web:21.80.10.19 to stage",
    'image = "cdn:21.80.10.19"',
    "stage: 21.80.10.19",
    "IMAGE_TAG: 21.80.10.19:5000/acme/web:latest",
    "IMAGE_TAG=21.80.10.19:5000/acme/web",
    'CONTAINER_TAG: "21.80.10.19:5000/acme/web:$CI_COMMIT_SHA"',
    "docker build --tag=21.80.10.19:5000/acme/web:1 .",
    'tag: "21.80.10.19/acme/web"',
    "image: acme/web:21.80.10.19/x",
    "route_tag: 21.80.10.19",
    "VLAN_TAG=21.80.10.19",
    "DB_HOST_TAG=21.80.10.19",
    "IMAGE_VERSION: 21.80.10.19:5000/acme/web",
    "x==21.80.10.19:5000/a",
    "host_ver=21.80.10.19",
    "server_ver: 21.80.10.19",
    "<ipVersion>21.80.10.19</ipVersion>",
    "<ip-version>21.80.10.19</ip-version>",
    "docker run --pull a/b:21.80.10.19 acme/tool:1",
    '  "require": {"php": "8"},\n  "acme/proxy": "21.80.10.19"',
    "vlan-tag: 21.80.10.19",
    "consul_tag=21.80.10.19",
    'log_tag => "21.80.10.19"',
    "syslog-tag: 21.80.10.19",
    'etag: "21.80.10.19"',
    "hashtag: 21.80.10.19",
    "Montag: 21.80.10.19 down",
    '<a tag="21.80.10.19">',
    "PROXY_VER=21.80.10.19",
    "server: 21.80.10.19",
    '  "db/port": "5432",\n  "db/host": "21.80.10.19"',
    '  "api/version": "2", "api/host": "21.80.10.19"',
    '  "cache/ttl": "60",\n  "cache/redis": "21.80.10.19"',
    '  "require": true,\n  "db/primary": "21.80.10.19"',
    '  "dc1/web01": "=21.80.10.19"',
    '  "vendor/pkg": "1.0",\n  "redis/master": "21.80.10.19"',
    "docker run --rm acme/deployer --host prod/web:21.80.10.19",
    "docker run --rm acme/tool:1 -z cache/redis:21.80.10.19",
    "docker run --entrypoint a/b:21.80.10.19 acme/tool:1",
    "docker run --x=y a/b:21.80.10.19:80 c",
    "docker build . x/y:21.80.10.19",
    "docker tag a/b:latest c/d:latest e/f:21.80.10.19",
    "docker pull acme/tool:1 a/b: 21.80.10.19",
    "dependency 'db', '21.80.10.19'",
    'resolve.dependency("db", "21.80.10.19")',
    "<conversion>21.80.10.19</conversion>",
    "<ipversion>21.80.10.19</ipversion>",
    '<entry title="the version">21.80.10.19</entry>',
    "apt-get install -y db-host=21.80.10.19",
    "apt-get install -y curl && a=21.80.10.19",
    "ssh install -v 21.80.10.19",
    "server=21.80.10.19",
    "docker run -d a/b:latest; curl c/d:21.80.10.19",
    '  "app.example.com/endpoint": "21.80.10.19"',
    "'db.example.com:replica:21.80.10.19'",
    "<host>21.80.10.19</host>",
    "<version>1.0</version><host>21.80.10.19</host>",
    "gem 'rails', '7.0'\nserver '21.80.10.19'",
    "docker run --add-host db:21.80.10.19 a/b:latest",
    "docker run -d a/b:latest --master 21.80.10.19",
]


@pytest.mark.parametrize("text", KEPT)
def test_a_version_stays(text):
    for m in QUAD.finditer(text):
        assert in_version_context("a\n" + text, m.start() + 2), m.group()


@pytest.mark.parametrize("text", MASKED)
def test_an_address_does_not(text):
    for m in QUAD.finditer(text):
        assert not in_version_context("a\n" + text, m.start() + 2), m.group()


@pytest.mark.parametrize("text, kept", [*((t, True) for t in KEPT), *((t, False) for t in MASKED)])
def test_detector_and_history_agree(text, kept):
    seen = [f for f in EndpointDetector().detect(ScanTarget(file_path="a.txt", content="a\n" + text + "\n")) if QUAD.fullmatch(f.matched_value)]
    out = Scrubber(b"x" * 16, scrub_public_ips=True)._scrub_public_ip_bytes(("a\n" + text + "\n").encode()).decode()
    assert (not seen) is kept, seen
    assert (out == "a\n" + text + "\n") is kept, out


def test_many_addresses_stay_fast():
    import time
    text = "".join(f"{i} GET /a/b:c 21.80.{i % 250}.19 version image: x\n" for i in range(30_000)).encode()
    text += "".join(f'"docker run -a b c/d:{i}": "21.80.{i % 250}.19",\n' for i in range(30_000)).encode(); began = time.monotonic()
    Scrubber(b"x" * 16, scrub_public_ips=True)._scrub_public_ip_bytes(text + b"a" * 400 + b" \\\n" * 2000 + b"21.80.10.19")
    assert time.monotonic() - began < 15


# ── numbers of Unity files (601b359f) ────────────────────────────────────────────────────────────────────────────────────────────
INN = "1234567894"          # ten digits with a valid checksum, belongs to nobody
HEAD = "%YAML 1.1\n%TAG !u! tag:unity3d.com,2011:\n--- !u!114 &1\nMonoBehaviour:\n"


@pytest.mark.parametrize("line", [f"    rgba: {INN}", f"    m_fileSize: {INN}", f"  - m_fileWriteTS: {INN}", f"    m_Color: -{INN}",
                                  f"    - target: 1\n      propertyPath: m_fontColor32.rgba\n      value: {INN}"])
def test_numbers_of_unity_fields_stay(line):
    for head in (HEAD, HEAD.replace("\n", "\r\n"), "﻿" + HEAD):
        text = head + line.replace("\n", "\r\n" if "\r" in head else "\n") + "\n"
        for data in (text, text.encode()):
            at = data.index(INN if isinstance(data, str) else INN.encode())
            assert buildsafe.in_unity_id_context(data, at), line


@pytest.mark.parametrize("line", [f"  m_Text: {INN}", f"  m_text: {INN}", f"  m_PhoneNumber: {INN}", f"  m_companyInn: {INN}", f"  m_Name: {INN}", f"  m_StringArgument: {INN}",
                                  *(f"  m_{w}: {INN}" for w in ("BotToken", "Tel", "Mobile", "SupportWhatsapp", "Ogrn", "Kpp", "Snils", "Passport", "Iban", "Secret", "Password", "Pan", "ApiKey")),
                                  f"  m_CardId: {INN}", f"  inn: {INN}", f"  company: {INN}", f"  m_Title: {INN}", f"  m_size: x {INN}",
                                  f"      propertyPath: m_text\n      value: {INN}", f"  phone_rgba: {INN}"])
def test_texts_of_unity_files_do_not(line):
    assert not buildsafe.in_unity_id_context(HEAD + line + "\n", (HEAD + line).index(INN))


def test_the_same_fields_outside_a_unity_file():
    for text in (f"a: 1\n    rgba: {INN}\n", f"a: 1\n  m_fileSize: {INN}\n"):
        assert not buildsafe.in_unity_id_context(text, text.index(INN))


def test_the_detector_accepts_what_the_history_pass_leaves():
    """The history pass reads bytes around the value as ASCII: a foreign letter may cost a version, but never a finding nobody can fix."""
    s = Scrubber(b"test-salt-32-bytes-long-padding!", scrub_public_ips=True)
    for text in ("gem '\u0438\u043c\u044f', '21.80.10.19'", "image: \u0438\u043c\u044f/app:21.80.10.19", "tag: \u00ab21.80.10.19\u00bb"):
        kept = "21.80.10.19" in s.scrub_bytes(text.encode()).decode()
        assert not kept or in_version_context(text, text.index("21.80")), text
