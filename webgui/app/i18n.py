"""Bilingual WebGUI support (German default, English catalog).

The German templates in ``templates/`` are the source of truth.  For English
requests a small loader translates literal text nodes and user-facing
attributes before Jinja renders the template; Jinja expressions, control
blocks and formatting stay untouched.  A runtime catalog additionally covers
titles, flash messages and common dynamic labels coming from Python code.

No external gettext tooling is required; adding a language string means
adding one entry to ``i18n_catalog.py``.
"""

from __future__ import annotations

import html
import re
from pathlib import Path
from typing import Iterable

try:  # pragma: no cover - jinja2 is installed on the appliance
    from jinja2 import Environment, FileSystemLoader, select_autoescape
except ImportError:  # pragma: no cover - allow pure-Python unit tests
    class FileSystemLoader:  # type: ignore[no-redef]
        def __init__(self, *args, **kwargs):
            raise RuntimeError("jinja2 is required for template loading")

    Environment = None  # type: ignore[assignment]
    select_autoescape = None  # type: ignore[assignment]

try:  # pragma: no cover - the catalog exists in the full tree
    from i18n_catalog import PATTERNS_EN, PHRASES_EN, RUNTIME_EN, TEXT_EN
except ImportError:  # pragma: no cover
    TEXT_EN: dict[str, str] = {}
    RUNTIME_EN: dict[str, str] = {}
    PHRASES_EN: list[tuple[str, str]] = []
    PATTERNS_EN: list[tuple[str, str]] = []

SUPPORTED_LANGUAGES = ("de", "en")
DEFAULT_LANGUAGE = "de"
LANGUAGE_COOKIE = "scutarius_lang"
LANGUAGE_COOKIE_MAX_AGE = 365 * 24 * 3600

_JINJA_RE = re.compile(r"(\{\{.*?\}\}|\{%.*?%\}|\{#.*?#\})", re.S)
_MARKER_RE = re.compile(r"\x00J(\d+)\x00")
_TAG_RE = re.compile(r"<[^>]*>", re.S)
_ATTR_RE = re.compile(
    r"\b(placeholder|title|aria-label|data-confirm|alt)=([\"'])(.*?)\2", re.S
)
_TRANSLATABLE_ATTRS = {"placeholder", "title", "aria-label", "data-confirm", "alt"}


def normalize_language(value: object) -> str:
    lang = str(value or "").strip().lower()
    if lang.startswith("de"):
        return "de"
    if lang.startswith("en"):
        return "en"
    return DEFAULT_LANGUAGE


def get_request_language(request) -> str:
    try:
        return normalize_language(request.cookies.get(LANGUAGE_COOKIE))
    except Exception:  # noqa: BLE001 - request-like objects in tests
        return DEFAULT_LANGUAGE


def _mask_jinja(source: str) -> tuple[str, list[str]]:
    tokens: list[str] = []

    def repl(match: re.Match) -> str:
        tokens.append(match.group(0))
        return f"\x00J{len(tokens) - 1}\x00"

    return _JINJA_RE.sub(repl, source), tokens


def _unmask(text: str, tokens: list[str]) -> str:
    return _MARKER_RE.sub(lambda m: tokens[int(m.group(1))], text)


def _localize_fragment(text: str, markers: list[str]) -> tuple[str, str, str]:
    """Return (key, leading whitespace, trailing whitespace)."""
    stripped = text.strip()
    if not stripped:
        return "", "", ""
    lead = text[: len(text) - len(text.lstrip())]
    trail = text[len(text.rstrip()):]
    index = 0

    def repl(match: re.Match) -> str:
        nonlocal index
        marker = match.group(0)
        markers.append(marker)
        token = f"§{index}§"
        index += 1
        return token

    converted = _MARKER_RE.sub(repl, stripped)
    key = " ".join(converted.split())
    return key, lead, trail


def _apply_translation(template: str, markers: list[str]) -> str:
    # markers contains the full ``\x00Jn\x00`` markers in local order.
    result = template
    for idx, marker in enumerate(markers):
        result = result.replace(f"{{{idx}}}", marker)
    return result


def _translate_text(raw: str, catalog: dict[str, str]) -> str:
    markers: list[str] = []
    key, lead, trail = _localize_fragment(raw, markers)
    if not key:
        return raw
    translation = catalog.get(key) or catalog.get(html.unescape(key))
    if translation is None:
        return raw
    return lead + _apply_translation(translation, markers) + trail


def _translate_tag(tag: str, catalog: dict[str, str]) -> str:
    def repl(match: re.Match) -> str:
        name, quote, raw = match.groups()
        if name not in _TRANSLATABLE_ATTRS:
            return match.group(0)
        markers: list[str] = []
        key, lead, trail = _localize_fragment(raw, markers)
        if not key:
            return match.group(0)
        translation = catalog.get(key) or catalog.get(html.unescape(key))
        if translation is None:
            return match.group(0)
        value = lead + _apply_translation(translation, markers) + trail
        return f'{name}={quote}{value}{quote}'

    return _ATTR_RE.sub(repl, tag)


def translate_template_source(source: str, lang: str, catalog: dict[str, str] | None = None) -> str:
    """Translate literal template text/attributes to English at load time."""
    if normalize_language(lang) != "en":
        return source
    catalog = TEXT_EN if catalog is None else catalog
    masked, tokens = _mask_jinja(source)
    out: list[str] = []
    last = 0
    skip_text = False
    for match in _TAG_RE.finditer(masked):
        chunk = masked[last : match.start()]
        if not skip_text and chunk:
            out.append(_translate_text(chunk, catalog))
        tag = match.group(0)
        lowered = tag.lower()
        if lowered.startswith("</script") or lowered.startswith("</style"):
            skip_text = False
        out.append(_translate_tag(tag, catalog))
        if lowered.startswith("<script") or lowered.startswith("<style"):
            # self-closing tags do not occur for script/style; opening tag
            # only starts skipping when it has no closing slash.
            skip_text = True
        last = match.end()
    chunk = masked[last:]
    if chunk and not skip_text:
        out.append(_translate_text(chunk, catalog))
    return _unmask("".join(out), tokens)


def extract_template_keys(source: str) -> list[str]:
    """Extract all literal text/attr keys from a template source."""
    masked, _tokens = _mask_jinja(source)
    keys: list[str] = []
    last = 0
    skip_text = False
    for match in _TAG_RE.finditer(masked):
        chunk = masked[last : match.start()]
        if not skip_text and chunk:
            markers: list[str] = []
            key, _lead, _trail = _localize_fragment(chunk, markers)
            if key:
                keys.append(key)
        tag = match.group(0)
        lowered = tag.lower()
        if lowered.startswith("</script") or lowered.startswith("</style"):
            skip_text = False
        for attr in _ATTR_RE.finditer(tag):
            if attr.group(1) not in _TRANSLATABLE_ATTRS:
                continue
            markers: list[str] = []
            key, _lead, _trail = _localize_fragment(attr.group(3), markers)
            if key:
                keys.append(key)
        if lowered.startswith("<script") or lowered.startswith("<style"):
            skip_text = True
        last = match.end()
    chunk = masked[last:]
    if chunk and not skip_text:
        markers = []
        key, _lead, _trail = _localize_fragment(chunk, markers)
        if key:
            keys.append(key)
    return keys


def _phrase_replacement(text: str) -> str:
    if not PHRASES_EN:
        return text
    ordered = sorted(PHRASES_EN, key=lambda pair: len(pair[0]), reverse=True)
    mapping = dict(ordered)
    alternation = "|".join(re.escape(key) for key, _ in ordered)
    pattern = re.compile(
        r"(?<![A-Za-zÄÖÜäöüß0-9_])(" + alternation + r")(?![A-Za-zÄÖÜäöüß0-9_])"
    )
    return pattern.sub(lambda match: mapping[match.group(1)], text)


def translate_runtime(text: object, lang: str) -> str:
    """Translate titles, flash messages and dynamic strings from Python."""
    if normalize_language(lang) != "en":
        return str(text or "")
    value = str(text or "")
    if not value:
        return value
    if value in RUNTIME_EN:
        return RUNTIME_EN[value]
    trimmed = value.strip()
    if trimmed in RUNTIME_EN:
        lead = value[: len(value) - len(value.lstrip())]
        trail = value[len(value.rstrip()) :]
        return lead + RUNTIME_EN[trimmed] + trail
    for pattern, replacement in PATTERNS_EN:
        try:
            updated, count = re.subn(pattern, replacement, value)
        except re.error:
            continue
        if count:
            value = updated
            break
    if value in RUNTIME_EN:
        return RUNTIME_EN[value]
    if value.strip() in RUNTIME_EN:
        trimmed = value.strip()
        lead = value[: len(value) - len(value.lstrip())]
        trail = value[len(value.rstrip()) :]
        return lead + RUNTIME_EN[trimmed] + trail
    return _phrase_replacement(value)


def _translate_runtime_fragment(raw: str, exact_only: bool = False) -> str:
    stripped = raw.strip()
    if not stripped:
        return raw
    lead = raw[: len(raw) - len(raw.lstrip())]
    trail = raw[len(raw.rstrip()) :]
    key = " ".join(stripped.split())
    translation = RUNTIME_EN.get(key) or RUNTIME_EN.get(html.unescape(key))
    if translation is None:
        if exact_only:
            return raw
        translated = translate_runtime(key, "en")
        if translated == key:
            return raw
        translation = translated
    return lead + translation + trail


def translate_rendered_html(source: str, lang: str) -> str:
    """Translate dynamic text/labels left in already rendered English HTML.

    Template literal text is translated by the loader; this pass covers labels
    produced by Jinja expressions (``{{ 'aktiv' if ... }}``) and attribute
    values without touching Jinja/code blocks (there are none at this stage).
    """
    if normalize_language(lang) != "en":
        return source
    out: list[str] = []
    last = 0
    skip_text = False
    for match in _TAG_RE.finditer(source):
        chunk = source[last : match.start()]
        if chunk and not skip_text:
            out.append(_translate_runtime_fragment(chunk, exact_only=True))
        tag = match.group(0)
        lowered = tag.lower()
        if lowered.startswith("</script") or lowered.startswith("</style"):
            skip_text = False
        if lowered.startswith("<script") or lowered.startswith("<style"):
            out.append(tag)
            skip_text = True
        else:
            out.append(_translate_runtime_tag(tag))
        last = match.end()
    chunk = source[last:]
    if chunk and not skip_text:
        out.append(_translate_runtime_fragment(chunk, exact_only=True))
    return "".join(out)


def _translate_runtime_tag(tag: str) -> str:
    def repl(match: re.Match) -> str:
        name, quote, raw = match.groups()
        if name not in _TRANSLATABLE_ATTRS:
            return match.group(0)
        stripped = raw.strip()
        if not stripped:
            return match.group(0)
        key = " ".join(stripped.split())
        translation = RUNTIME_EN.get(key) or RUNTIME_EN.get(html.unescape(key))
        if translation is None:
            return match.group(0)
        lead = raw[: len(raw) - len(raw.lstrip())]
        trail = raw[len(raw.rstrip()) :]
        return f"{name}={quote}{lead}{translation}{trail}{quote}"

    return _ATTR_RE.sub(repl, tag)


class TranslatedLoader(FileSystemLoader):
    """Jinja loader that translates literal template text for one language."""

    def __init__(self, searchpath: str | Path, lang: str = "en"):
        super().__init__(str(searchpath))
        self.lang = normalize_language(lang)

    def get_source(self, environment, template):  # type: ignore[override]
        source, filename, uptodate = super().get_source(environment, template)
        if self.lang == "en" and template.endswith(".html"):
            source = translate_template_source(source, "en")
        return source, filename, uptodate


def make_environment(template_dir: str | Path, lang: str) -> Environment:
    loader = TranslatedLoader(template_dir, lang)
    env = Environment(loader=loader, autoescape=select_autoescape(["html", "xml"]))
    return env


def language_options() -> Iterable[tuple[str, str]]:
    return (("de", "Deutsch"), ("en", "English"))
