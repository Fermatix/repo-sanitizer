from __future__ import annotations

import importlib
import logging
import os
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from repo_sanitizer.detectors.base import Zone
from repo_sanitizer.rulepack import ExtractorConfig, ExtractorLanguage

logger = logging.getLogger(__name__)


@dataclass
class GrammarStatus:
    language_id: str
    grammar_package: str
    installed: bool
    missing_attribute: str | None = None  # set when pkg installed but fn missing
    via_language_pack: bool = False  # True when provided by tree-sitter-language-pack


# Some lang.id values don't match tree-sitter-language-pack identifiers.
_LANGUAGE_PACK_ID_OVERRIDES: dict[str, str] = {
    # extractors.yaml uses the standalone-package id "c_sharp"; the language
    # pack registers C# as "csharp". Without this, C# falls back to the regex
    # extractor (no string/comment zones, no brand-in-identifier detection).
    "c_sharp": "csharp",
}


def _try_language_pack(lang_id: str):
    """Try to load a Language from tree-sitter-language-pack. Returns Language or None."""
    try:
        from tree_sitter_language_pack import get_language  # type: ignore[import]
        pack_id = _LANGUAGE_PACK_ID_OVERRIDES.get(lang_id, lang_id)
        return get_language(pack_id)
    except Exception:
        return None


def _reset_parser(parser) -> None:
    """After a failed/timed-out parse, drop the half-parsed document state."""
    try:
        parser.reset()
    except Exception:
        pass


def check_grammar_packages(config: ExtractorConfig) -> list[GrammarStatus]:
    """Check which grammar packages from the extractor config are installed."""
    statuses = []
    for lang in config.languages:
        pkg_name = lang.grammar_package.replace("-", "_")
        try:
            mod = importlib.import_module(pkg_name)
            fn_name = _GRAMMAR_FN_OVERRIDES.get(lang.id, "language")
            if not hasattr(mod, fn_name):
                statuses.append(
                    GrammarStatus(
                        language_id=lang.id,
                        grammar_package=lang.grammar_package,
                        installed=True,
                        missing_attribute=fn_name,
                    )
                )
            else:
                statuses.append(
                    GrammarStatus(
                        language_id=lang.id,
                        grammar_package=lang.grammar_package,
                        installed=True,
                    )
                )
        except ImportError:
            lp_lang = _try_language_pack(lang.id)
            statuses.append(
                GrammarStatus(
                    language_id=lang.id,
                    grammar_package=lang.grammar_package,
                    installed=lp_lang is not None,
                    via_language_pack=lp_lang is not None,
                )
            )
    return statuses

# Some grammar packages don't export the generic `language()` function.
# Map language id → actual exported function name.
_GRAMMAR_FN_OVERRIDES: dict[str, str] = {
    "typescript":       "language_typescript",
    "tsx":              "language_tsx",
    "ocaml":            "language_ocaml",
    "ocaml_interface":  "language_ocaml_interface",
    "xml":              "language_xml",
    "dtd":              "language_dtd",
    "markdown":         "language_markdown",
    "wat":              "language_wat",
    "apex":             "language_apex",
    "php":              "language_php",
}

NODE_TYPE_MAP = {
    # ── Python ────────────────────────────────────────────────────────────
    "python": {
        "comment_line":  ["comment"],
        "comment_block": ["comment"],
        "docstring":     ["string", "concatenated_string"],
        "string_literal":["string", "concatenated_string"],
    },
    # ── JavaScript / TypeScript ───────────────────────────────────────────
    "javascript": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string", "string_fragment"],
        "template_literal": ["template_string"],
    },
    "typescript": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string", "string_fragment"],
        "template_literal": ["template_string"],
    },
    "tsx": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string", "string_fragment"],
        "template_literal": ["template_string"],
    },
    # ── Web UI ────────────────────────────────────────────────────────────
    "html": {
        "comment_block":  ["comment"],
        "string_literal": ["attribute_value", "raw_text"],
    },
    "css": {
        "comment_block":  ["comment"],
        "string_literal": ["string_value"],
    },
    "scss": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_value"],
    },
    "svelte": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
        "template_literal": ["template_string"],
    },
    "vue": {
        "comment_block":  ["comment"],
        "string_literal": ["attribute_value", "string"],
        "template_literal": ["template_string"],
    },
    "astro": {
        "comment_block":  ["comment"],
        "string_literal": ["string"],
        "template_literal": ["template_string"],
    },
    "twig": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "heex": {
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "embedded_template": {
        "string_literal": ["string"],
    },
    # ── C family ─────────────────────────────────────────────────────────
    "c": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_literal", "concatenated_string"],
    },
    "cpp": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_literal", "concatenated_string", "raw_string_literal"],
    },
    "c_sharp": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_literal", "verbatim_string_expression",
                           "interpolated_verbatim_string_expression"],
    },
    "cuda": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_literal", "concatenated_string"],
    },
    "objc": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_literal", "ns_string_expression"],
    },
    # ── Systems ───────────────────────────────────────────────────────────
    "rust": {
        "comment_line":   ["line_comment"],
        "comment_block":  ["block_comment"],
        "string_literal": ["string_literal", "raw_string_literal"],
    },
    "go": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["interpreted_string_literal", "raw_string_literal"],
    },
    "zig": {
        "comment_line":   ["comment", "line_comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_literal", "multiline_string_literal"],
    },
    "odin": {
        "comment_line":   ["comment"],
        "comment_block":  ["block_comment"],
        "string_literal": ["interpreted_string_literal", "raw_string_literal"],
    },
    "v": {
        "comment_line":   ["comment"],
        "comment_block":  ["block_comment"],
        "string_literal": ["interpreted_string", "c_string", "raw_string"],
    },
    "nim": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_literal"],
    },
    "d": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "hare": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "asm": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    # ── JVM ───────────────────────────────────────────────────────────────
    "java": {
        "comment_line":   ["line_comment"],
        "comment_block":  ["block_comment"],
        "string_literal": ["string_literal"],
    },
    "kotlin": {
        "comment_line":   ["line_comment"],
        "comment_block":  ["multiline_comment"],
        "string_literal": ["string_literal", "multiline_string_literal"],
    },
    "scala": {
        "comment_line":   ["comment"],
        "comment_block":  ["block_comment"],
        "string_literal": ["string", "multiline_string_literal"],
    },
    "groovy": {
        "comment_line":   ["line_comment"],
        "comment_block":  ["block_comment"],
        "string_literal": ["string_literal"],
        "template_literal": ["gstring"],
    },
    # ── Apple / Mobile ────────────────────────────────────────────────────
    "swift": {
        "comment_line":   ["comment"],
        "comment_block":  ["multiline_comment"],
        "string_literal": ["line_string_literal", "multi_line_string_literal"],
    },
    "dart": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_literal"],
    },
    # ── Scripting ─────────────────────────────────────────────────────────
    "ruby": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string", "heredoc_body"],
    },
    "php": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string", "encapsed_string", "heredoc_body", "nowdoc_body"],
    },
    "perl": {
        "comment_line":   ["comment"],
        "string_literal": ["string_single_quoted", "string_double_quoted", "heredoc_body"],
    },
    "lua": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "luau": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "tcl": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "gdscript": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "qmljs": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
        "template_literal": ["template_string"],
    },
    "squirrel": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    # ── Shell ─────────────────────────────────────────────────────────────
    "bash": {
        "comment_line":   ["comment"],
        "string_literal": ["string", "raw_string", "ansi_c_string"],
    },
    "fish": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "powershell": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["single_quoted_string", "double_quoted_string",
                           "expandable_string_literal"],
    },
    # ── Functional ────────────────────────────────────────────────────────
    "haskell": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "ocaml": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "ocaml_interface": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "fsharp": {
        "comment_line":   ["comment", "line_comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "elixir": {
        "comment_line":   ["comment"],
        "docstring":      ["string"],
        "string_literal": ["string", "charlist"],
    },
    "erlang": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "elm": {
        "comment_line":   ["comment"],
        "comment_block":  ["block_comment"],
        "string_literal": ["string", "triple_string"],
    },
    "purescript": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "clojure": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "scheme": {
        "comment_line":   ["comment"],
        "comment_block":  ["block_comment"],
        "string_literal": ["string"],
    },
    "racket": {
        "comment_line":   ["comment"],
        "comment_block":  ["block_comment"],
        "string_literal": ["string"],
    },
    "commonlisp": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "fennel": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "janet": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "elisp": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "haxe": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "gleam": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "pony": {
        "comment_line":   ["comment"],
        "comment_block":  ["block_comment"],
        "string_literal": ["string"],
    },
    "agda": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "hack": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    # ── Data science / Scientific ─────────────────────────────────────────
    "r": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "julia": {
        "comment_line":   ["comment"],
        "comment_block":  ["block_comment"],
        "docstring":      ["string_literal"],
        "string_literal": ["string_literal"],
    },
    "matlab": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    # ── Legacy ────────────────────────────────────────────────────────────
    "cobol": {
        "comment_line":   ["comment"],
        "string_literal": ["string_literal"],
    },
    "fortran": {
        "comment_line":   ["comment"],
        "string_literal": ["string_literal"],
    },
    "ada": {
        "comment_line":   ["comment"],
        "string_literal": ["string_literal"],
    },
    "pascal": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "actionscript": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    # ── Enterprise / Platforms ────────────────────────────────────────────
    "apex": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_literal"],
    },
    "bsl": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "arduino": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_literal"],
    },
    "magik": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    # ── Build / Config ────────────────────────────────────────────────────
    "gomod": {
        "comment_line":   ["comment"],
        "string_literal": ["interpreted_string"],
    },
    "gosum": {
        "string_literal": ["string"],
    },
    "cmake": {
        "comment_line":   ["line_comment"],
        "comment_block":  ["bracket_comment"],
        "string_literal": ["quoted_argument", "bracket_argument"],
    },
    "make": {
        "comment_line":   ["comment"],
        "string_literal": [],
    },
    "meson": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "ninja": {
        "comment_line":   ["comment"],
        "string_literal": [],
    },
    "starlark": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "nix": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_expression", "indented_string_expression"],
    },
    "bitbake": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "puppet": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "gn": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "hcl": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["template_literal", "literal_value"],
    },
    "bicep": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "prisma": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "rego": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "dockerfile": {
        "comment_line":   ["comment"],
        "string_literal": ["double_quoted_string", "single_quoted_string", "unquoted_string"],
    },
    "beancount": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    # ── Data formats ──────────────────────────────────────────────────────
    "yaml": {
        "comment_line":   ["comment"],
        "string_literal": ["block_scalar", "string_scalar",
                           "double_quote_scalar", "single_quote_scalar"],
    },
    "toml": {
        "comment_line":   ["comment"],
        "string_literal": ["string", "literal_string",
                           "multiline_basic_string", "multiline_literal_string"],
    },
    "json": {
        "string_literal": ["string"],
    },
    "jsonnet": {
        "comment_line":   ["comment"],
        "comment_block":  ["block_comment"],
        "string_literal": ["string"],
    },
    "ini": {
        "comment_line":   ["comment"],
        "string_literal": ["value"],
    },
    "properties": {
        "comment_line":   ["comment"],
        "string_literal": ["value"],
    },
    "ron": {
        "comment_line":   ["line_comment"],
        "comment_block":  ["block_comment"],
        "string_literal": ["string"],
    },
    "kdl": {
        "comment_line":   ["single_line_comment"],
        "comment_block":  ["multi_line_comment"],
        "string_literal": ["string"],
    },
    # ── Query / Schema ────────────────────────────────────────────────────
    "sql": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "graphql": {
        "comment_line":   ["comment"],
        "string_literal": ["string_value", "description"],
    },
    "sparql": {
        "comment_line":   ["comment"],
        "string_literal": ["string_literal"],
    },
    "proto": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "smithy": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "thrift": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_literal"],
    },
    "capnp": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    # ── Markup / Docs ─────────────────────────────────────────────────────
    "xml": {
        "comment_block":  ["comment"],
        "string_literal": ["attribute_value", "content"],
    },
    "dtd": {
        "comment_block":  ["pi"],
        "string_literal": ["quoted_value"],
    },
    "markdown": {
        "comment_block":  ["html_block"],
        "string_literal": ["code_span"],
    },
    "latex": {
        "comment_line":   ["comment"],
        "string_literal": ["text", "curly_group"],
    },
    "rst": {
        "comment_line":   ["comment"],
        "string_literal": ["inline_markup"],
    },
    "org": {
        "comment_line":   ["comment"],
        "string_literal": ["str"],
    },
    "bibtex": {
        "comment_line":   ["comment"],
        "string_literal": ["string_value"],
    },
    "po": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    # ── Shader / GPU ──────────────────────────────────────────────────────
    "glsl": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_literal"],
    },
    "hlsl": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_literal"],
    },
    "wgsl": {
        "comment_line":   ["comment"],
        "comment_block":  ["block_comment"],
    },
    "slang": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_literal"],
    },
    # ── Hardware / EDA ────────────────────────────────────────────────────
    "verilog": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string_literal"],
    },
    "vhdl": {
        "comment_line":   ["comment"],
        "string_literal": ["string_literal"],
    },
    "llvm": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    # ── WebAssembly ───────────────────────────────────────────────────────
    "wat": {
        "comment_line":   ["comment"],
        "comment_block":  ["block_comment"],
        "string_literal": ["string"],
    },
    # ── Blockchain ────────────────────────────────────────────────────────
    "solidity": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "cairo": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    "clarity": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "func": {
        "comment_line":   ["comment"],
        "comment_block":  ["comment"],
        "string_literal": ["string"],
    },
    # ── Other ─────────────────────────────────────────────────────────────
    "rbs": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "pem": {
        "string_literal": ["data"],
    },
    "vim": {
        "comment_line":   ["comment"],
        "string_literal": ["string", "literal_string"],
    },
    "smali": {
        "comment_line":   ["comment"],
        "string_literal": ["string"],
    },
    "typst": {
        "comment_line":   ["comment"],
        "comment_block":  ["block_comment"],
        "string_literal": ["string"],
    },
}


# Whole-statement node types for package / namespace / import declarations,
# per language. Used by extract_identifier_zones (Change 4b) to categorize a
# brand match as PACKAGE_NAMESPACE vs BRAND_IDENTIFIER. The exact node-type
# strings were verified against live parses of tree-sitter-language-pack
# grammars (not assumed). Languages whose imports are STRING literals
# (go/python/js/ts module paths) still have their path strings covered by the
# string-literal DictionaryDetector; here those statements are included so a
# brand in a non-string import IDENTIFIER (e.g. a default import name) is
# categorized too — the string parts are excluded as DictionaryDetector's job.
PACKAGE_NODE_TYPES: dict[str, list[str]] = {
    "java":       ["package_declaration", "import_declaration"],
    "php":        ["namespace_definition", "namespace_use_declaration"],
    "kotlin":     ["package_header", "import_header"],
    "go":         ["package_clause", "import_declaration"],
    "c_sharp":    ["namespace_declaration", "file_scoped_namespace_declaration",
                   "using_directive"],
    "python":     ["import_statement", "import_from_statement"],
    "javascript": ["import_statement", "export_statement"],
    "typescript": ["import_statement", "export_statement"],
    "tsx":        ["import_statement", "export_statement"],
}


def _is_docstring(node, source_bytes: bytes) -> bool:
    if node.type != "string" and node.type != "expression_statement":
        return False
    parent = node.parent
    if parent is None:
        return False
    if parent.type == "expression_statement":
        gp = parent.parent
        if gp and gp.type in ("module", "function_definition", "class_definition"):
            children = [
                c
                for c in gp.children
                if c.type not in ("decorator", "comment", "newline")
            ]
            for i, c in enumerate(children):
                if c.type == "block":
                    block_children = list(c.children)
                    if block_children and block_children[0].id == parent.id:
                        return True
                if c.id == parent.id and i == 0:
                    return True
    return False


class TreeSitterExtractor:
    """Extract scannable zones from source code using tree-sitter."""

    def __init__(self, config: ExtractorConfig) -> None:
        self.config = config
        self._parsers: dict[str, tuple] = {}
        self._ext_map: dict[str, ExtractorLanguage] = {}
        for lang in config.languages:
            for ext in lang.file_extensions:
                self._ext_map[ext] = lang

    def get_language_for_file(self, file_path: str) -> Optional[ExtractorLanguage]:
        ext = Path(file_path).suffix.lower()
        return self._ext_map.get(ext)

    def _get_parser(self, lang: ExtractorLanguage):
        if lang.id in self._parsers:
            return self._parsers[lang.id]
        try:
            import tree_sitter
        except ImportError:
            raise RuntimeError(
                "tree-sitter is not installed. Install with: pip install tree-sitter"
            )
        pkg_name = lang.grammar_package.replace("-", "_")
        try:
            grammar_module = importlib.import_module(pkg_name)
            fn_name = _GRAMMAR_FN_OVERRIDES.get(lang.id, "language")
            if not hasattr(grammar_module, fn_name):
                raise RuntimeError(
                    f"Grammar package '{lang.grammar_package}' has no attribute '{fn_name}'. "
                    f"Available: {[a for a in dir(grammar_module) if not a.startswith('_')]}"
                )
            ts_language = tree_sitter.Language(getattr(grammar_module, fn_name)())
        except ImportError:
            ts_language = _try_language_pack(lang.id)
            if ts_language is None:
                raise RuntimeError(
                    f"Grammar package '{lang.grammar_package}' is not installed "
                    f"(pip install {lang.grammar_package}) and language '{lang.id}' "
                    f"is not available in tree-sitter-language-pack "
                    f"(pip install tree-sitter-language-pack)"
                )
        # The standalone-package path (above) wraps a PyCapsule with the locally
        # installed tree_sitter, so ts_language is always THIS process's
        # tree_sitter.Language. The language-pack fallback, however, returns a
        # Language minted by its own bundled tree-sitter build; if that build's
        # ABI diverges from the installed tree-sitter the object is a foreign
        # `builtins.Language`, and tree_sitter.Parser(ts_language) raises a
        # TypeError. That TypeError is not a RuntimeError, so it would escape
        # extract_zones' RuntimeError-only handler and abort the whole scan
        # instead of degrading to the regex fallback. Validate the type and
        # guard construction, re-raising as RuntimeError so on_parse_error is
        # honored and the operator gets an actionable message.
        if not isinstance(ts_language, tree_sitter.Language):
            ts_version = getattr(tree_sitter, "__version__", "unknown")
            raise RuntimeError(
                f"Grammar for '{lang.id}' produced a "
                f"{type(ts_language).__module__}.{type(ts_language).__qualname__}, "
                f"not this process's tree_sitter.Language — a tree-sitter ABI "
                f"mismatch (commonly tree-sitter-language-pack built against a "
                f"different tree-sitter than the installed {ts_version}). Reinstall "
                f"matched grammars (e.g. `pip install --force-reinstall "
                f"tree-sitter-language-pack`) or add the standalone grammar "
                f"'{lang.grammar_package}'."
            )
        try:
            parser = tree_sitter.Parser(ts_language)
        except TypeError as e:
            raise RuntimeError(
                f"Failed to construct a tree-sitter Parser for '{lang.id}': {e}. "
                f"Likely a tree-sitter ABI mismatch on the grammar object — reinstall "
                f"'{lang.grammar_package}' / tree-sitter-language-pack against the "
                f"installed tree-sitter."
            ) from e
        # meta-fleet hotfix 2026-12-09: bound one parse. A pathological input
        # (vendored bower-asset/punycode/tests/data.js, 18.5 MB) sends
        # tree-sitter-javascript into superlinear error recovery for hours. On
        # timeout parse() raises ValueError -> on_parse_error fallback; the
        # parser is reset there, or the next parse would RESUME the old document.
        _ts_timeout_s = float(os.environ.get("RS_TS_PARSE_TIMEOUT_S", "120") or 0)
        if _ts_timeout_s > 0:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                parser.timeout_micros = int(_ts_timeout_s * 1_000_000)
        self._parsers[lang.id] = (parser, ts_language, lang)
        return self._parsers[lang.id]

    def extract_zones(self, file_path: str, content: str) -> Optional[list[Zone]]:
        lang = self.get_language_for_file(file_path)
        if lang is None:
            return None
        try:
            parser, ts_language, _ = self._get_parser(lang)
        except RuntimeError as e:
            if self.config.on_parse_error == "fail":
                raise
            if self.config.on_parse_error == "skip":
                logger.warning("Skipping %s: %s", file_path, e)
                return []
            logger.warning("Falling back for %s: %s", file_path, e)
            return None

        source_bytes = content.encode("utf-8")
        try:
            tree = parser.parse(source_bytes)
        except Exception as e:
            _reset_parser(parser)
            if self.config.on_parse_error == "fail":
                raise RuntimeError(f"Tree-sitter parse error for {file_path}: {e}")
            if self.config.on_parse_error == "skip":
                logger.warning("Skipping %s due to parse error: %s", file_path, e)
                return []
            logger.warning("Falling back for %s due to parse error: %s", file_path, e)
            return None

        wanted_node_types = set()
        is_python = lang.id == "python"
        has_docstring = "docstring" in lang.extract_zones
        has_string = "string_literal" in lang.extract_zones

        type_map = NODE_TYPE_MAP.get(lang.id, {})
        for zone_type in lang.extract_zones:
            if zone_type == "docstring" and is_python:
                continue
            for nt in type_map.get(zone_type, []):
                wanted_node_types.add(nt)

        zones = []
        self._walk_tree(
            tree.root_node,
            source_bytes,
            wanted_node_types,
            zones,
            is_python,
            has_docstring,
            has_string,
        )

        if not self.config.redact_string_literals:
            zones = [z for z in zones if z.end - z.start >= 0]

        zones = self._filter_min_length(zones)
        zones = self._merge_zones(zones)
        # tree-sitter reports BYTE offsets, but every downstream consumer
        # (each detector's _in_zones, the NER zone slice, the redact-time
        # re-filter in steps/redact.py, and redaction/applier.py) indexes the
        # Python str by CHARACTER. On multibyte UTF-8 (e.g. Cyrillic) byte and
        # char offsets diverge, which silently drops or misslices in-zone
        # findings. Normalize to character offsets once here so all consumers
        # agree. (The regex FallbackExtractor already emits char offsets.)
        return self._byte_zones_to_char(content, zones)

    def extract_identifier_zones(
        self, file_path: str, content: str
    ) -> Optional[list[Zone]]:
        """Return char-offset spans of package/namespace/import DECLARATIONS.

        Used by the structural brand pass (4b) to categorize a code-region
        brand match as PACKAGE_NAMESPACE vs BRAND_IDENTIFIER. Returns:

        * a (possibly empty) list of spans when the file parses — empty either
          because the language has no package-declaration node map or the file
          has none; the caller still runs BRAND_IDENTIFIER detection over the
          non-string code regions;
        * ``None`` when there is no grammar for the file or it cannot be parsed
          (the caller then skips the structural pass entirely).
        """
        lang = self.get_language_for_file(file_path)
        if lang is None:
            return None
        wanted = PACKAGE_NODE_TYPES.get(lang.id)
        if not wanted:
            # No package map → no PACKAGE_NAMESPACE split needed, and a second
            # parse would be wasted (BRAND_IDENTIFIER needs no package spans).
            return []
        try:
            parser, _ts_language, _ = self._get_parser(lang)
        except RuntimeError:
            return None
        source_bytes = content.encode("utf-8")
        try:
            tree = parser.parse(source_bytes)
        except Exception:
            _reset_parser(parser)
            return None

        wanted_set = set(wanted)
        spans: list[Zone] = []
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            if node.type in wanted_set:
                spans.append(Zone(start=node.start_byte, end=node.end_byte))
                continue  # prune: inner identifiers belong to this declaration
            stack.extend(reversed(node.children))

        spans = self._merge_zones(spans)
        # tree-sitter emits BYTE offsets; normalize to character offsets to match
        # every other consumer (same fix as extract_zones).
        return self._byte_zones_to_char(content, spans)

    def _walk_tree(
        self,
        node,
        source_bytes: bytes,
        wanted_types: set[str],
        zones: list[Zone],
        is_python: bool,
        has_docstring: bool,
        has_string: bool,
    ) -> None:
        stack = [node]
        while stack:
            current = stack.pop()
            if current.type in wanted_types:
                if current.type == "comment":
                    zones.append(Zone(start=current.start_byte, end=current.end_byte))
                elif is_python and current.type in ("string", "concatenated_string"):
                    is_doc = _is_docstring(current, source_bytes)
                    if is_doc and has_docstring:
                        zones.append(Zone(start=current.start_byte, end=current.end_byte))
                    elif not is_doc and has_string and self.config.redact_string_literals:
                        if current.end_byte - current.start_byte >= self.config.min_string_length:
                            zones.append(Zone(start=current.start_byte, end=current.end_byte))
                else:
                    if current.end_byte - current.start_byte >= self.config.min_string_length:
                        zones.append(Zone(start=current.start_byte, end=current.end_byte))

            stack.extend(reversed(current.children))

    def _filter_min_length(self, zones: list[Zone]) -> list[Zone]:
        return [
            z
            for z in zones
            if z.end - z.start >= self.config.min_string_length or z.end - z.start > 0
        ]

    @staticmethod
    def _merge_zones(zones: list[Zone]) -> list[Zone]:
        if not zones:
            return zones
        zones.sort(key=lambda z: z.start)
        merged = [zones[0]]
        for z in zones[1:]:
            if z.start <= merged[-1].end:
                merged[-1] = Zone(
                    start=merged[-1].start, end=max(merged[-1].end, z.end)
                )
            else:
                merged.append(z)
        return merged

    @staticmethod
    def _byte_zones_to_char(content: str, zones: list[Zone]) -> list[Zone]:
        """Convert byte-offset zones (from tree-sitter) to character offsets.

        ASCII content has byte == char, so it is returned unchanged (the common
        case, at zero cost). Otherwise a single pass maps each zone boundary's
        UTF-8 byte offset to its character index. The per-code-point UTF-8 byte
        length is derived from ord() rather than encoding each char, to stay
        cheap on large files. A byte offset that lands mid-character (should not
        happen for tree-sitter node boundaries in valid UTF-8) maps to the
        nearest following character start; an offset at/after EOF maps to
        len(content). The mapping is monotonic, so zone order and
        non-overlap (already established by _merge_zones) are preserved.
        """
        if not zones or content.isascii():
            return zones

        targets = sorted({z.start for z in zones} | {z.end for z in zones})
        byte_to_char: dict[int, int] = {}
        n = len(targets)
        ti = 0
        byte_pos = 0
        for char_idx, ch in enumerate(content):
            while ti < n and targets[ti] <= byte_pos:
                byte_to_char[targets[ti]] = char_idx
                ti += 1
            if ti >= n:
                break
            cp = ord(ch)
            if cp < 0x80:
                byte_pos += 1
            elif cp < 0x800:
                byte_pos += 2
            elif cp < 0x10000:
                byte_pos += 3
            else:
                byte_pos += 4
        while ti < n:  # boundaries at/after EOF
            byte_to_char[targets[ti]] = len(content)
            ti += 1

        return [
            Zone(start=byte_to_char[z.start], end=byte_to_char[z.end])
            for z in zones
        ]
