"""Phase 85 unit tests: multi-theme system with five designs and dark/light variants."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {str(detail)[:1600]}")
        FAILURES.append(name)


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def main() -> int:
    config = load("config")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")

    css = (APP / "static" / "style.css").read_text(encoding="utf-8")
    theme_js = (APP / "static" / "theme.js").read_text(encoding="utf-8")
    base = (APP / "templates" / "base.html").read_text(encoding="utf-8")
    top_actions = (APP / "templates" / "_top_actions.html").read_text(encoding="utf-8")
    login = (APP / "templates" / "login.html").read_text(encoding="utf-8")
    system_html = (APP / "templates" / "system.html").read_text(encoding="utf-8")
    main_py = (APP / "main.py").read_text(encoding="utf-8")

    check("product version is 0.8.59", config.PRODUCT_VERSION == "0.8.59", config.PRODUCT_VERSION)

    # ------------------------------------------------------------- token sets
    check(
        "all five designs define dark and light token blocks",
        all(
            selector in css
            for selector in (
                'html[data-design="nightwatch"] {',
                'html[data-design="nightwatch"][data-theme="light"] {',
                'html[data-design="daylight"] {',
                'html[data-design="daylight"][data-theme="dark"] {',
                'html[data-design="ironclad"] {',
                'html[data-design="ironclad"][data-theme="light"] {',
                'html[data-design="terra"] {',
                'html[data-design="terra"][data-theme="dark"] {',
            )
        ),
        "missing theme selector",
    )
    check(
        "theme palettes and typography tokens are present",
        all(
            snippet in css
            for snippet in (
                "--ds-bg: #040a13;",
                "--ds-accent: #2bd9fe;",
                "--ds-accent-ink: #04121c;",
                "--ds-bg: #eaf2f8;",
                "--ds-bg: #f3f6fb;",
                "--ds-bg: #0c1320;",
                "--ds-bg: #11130e;",
                "--ds-accent: #b5ef4b;",
                "--ds-bg: #eef0e4;",
                "--ds-font-sans: \"Fira Code\"",
                "--ds-bg: #f3eee4;",
                "--ds-accent-solid: #b23a26;",
                "--ds-bg: #171310;",
            )
        ),
        "missing palette token",
    )
    check(
        "theme component rules cover tabs, serif titles, monospace UI and previews",
        "Georgia, \"Iowan Old Style\", \"Times New Roman\", serif" in css
        and 'html[data-design="ironclad"] h1' in css
        and 'html[data-design="ironclad"] .ds-tabs .tab' in css
        and 'html[data-design="daylight"] .ds-tabs .tab' in css
        and 'html[data-design="terra"] .ds-tabs .tab' in css
        and ".theme-grid {" in css
        and '.theme-card[data-active="true"]' in css
        and ".theme-preview-half" in css
        and "var(--ds-accent-ink" in css,
    )
    check(
        "default stylesheet tokens and flat design constraints remain intact",
        "--ds-bg: #0a1020;" in css
        and "--ds-accent-solid: #2563eb;" in css
        and "--ds-bg: #f2f5fa;" in css
        and "--ds-accent-ink: #ffffff;" in css
        and "box-shadow: none" in css
        and "linear-gradient" not in css
        and "radial-gradient" not in css
        and "@keyframes" not in css
        and "backdrop-filter" not in css
        and "glow" not in css.lower()
        and len(re.findall(r"^:root,\s*$", css, re.M)) == 1
        and len(re.findall(r'^html\[data-theme="light"\]\s*\{', css, re.M)) == 1,
    )

    # ------------------------------------------------------------------ JS
    check(
        "theme.js persists design and mode separately and applies them before paint",
        'var STORAGE_KEY = "scutarius-theme";' in theme_js
        and 'var DESIGN_KEY = "scutarius-design";' in theme_js
        and 'var DESIGNS = ["ops", "nightwatch", "daylight", "ironclad", "terra"];' in theme_js
        and "localStorage.setItem(DESIGN_KEY" in theme_js
        and "localStorage.setItem(STORAGE_KEY" in theme_js
        and 'root.setAttribute("data-design"' in theme_js
        and 'document.querySelectorAll("[data-design-select]")' in theme_js
        and 'document.querySelectorAll("[data-theme-pick]")' in theme_js
        and 'document.querySelectorAll("[data-theme-card]")' in theme_js
        and "applyTheme(savedTheme() || systemTheme(), savedDesign());" in theme_js
        and "textContent" not in theme_js,
    )
    check(
        "header quick picker offers all five themes and keeps the theme toggle",
        'data-design-select aria-label="Theme auswählen"' in top_actions
        and all(f'<option value="{tid}">' in top_actions for tid in ("ops", "nightwatch", "daylight", "ironclad", "terra"))
        and 'data-theme-toggle aria-label="Farbschema wechseln"' in top_actions
        and "theme-icon-sun" in top_actions
        and "theme-icon-moon" in top_actions,
    )

    # ------------------------------------------------------------ System tab
    check(
        "System page adds Appearance tab with five theme cards and dark/light buttons",
        'href="/system?tab=design" data-sys-tab="design"' in system_html
        and 'data-sys-panel="design"' in system_html
        and 'data-theme-card="{{ tid }}"' in system_html
        and system_html.count("data-theme-pick") == 2
        and all(f"('{tid}'," in system_html for tid in ("ops", "nightwatch", "daylight", "ironclad", "terra"))
        and 'data-mode="dark"' in system_html
        and 'data-mode="light"' in system_html
        and 'if tab not in ("users", "gui", "design", "ssh", "cluster", "update", "ntp", "monitoring", "backup", "pki", "certs", "control"):' in main_py,
    )
    check(
        "login keeps the simple theme-aware card and mode toggle",
        '<div class="brand-mark big">S</div>' in login
        and "theme-icon-sun" in login
        and "theme-icon-moon" in login
        and "data-theme-toggle" in login,
    )

    # ---------------------------------------------------------------- i18n/html
    all_templates = {p.name: p.read_text(encoding="utf-8") for p in (APP / "templates").glob("*.html")}
    check(
        "all template keys including theme picker texts are translated",
        all(
            key in i18n_catalog.TEXT_EN
            for text in all_templates.values()
            for key in i18n.extract_template_keys(text)
        )
        and i18n_catalog.TEXT_EN.get("Theme auswählen") == "Select theme"
        and i18n_catalog.TEXT_EN.get("§0§ Darstellung") == "{0} Appearance"
        and i18n_catalog.TEXT_EN.get("Wird in diesem Browser gespeichert.") == "Stored in this browser."
        and i18n_catalog.TEXT_EN.get("Dunkel") == "Dark"
        and i18n_catalog.TEXT_EN.get("Hell") == "Light"
        and i18n_catalog.TEXT_EN.get("Refined Flat Ops") == "Refined Flat Ops",
    )
    check(
        "changed templates stay balanced and no external resources were added",
        all(
            text.count("<div") == text.count("</div>")
            and text.count("<section") == text.count("</section>")
            and text.count("<form") == text.count("</form>")
            and text.count("{% if") == text.count("{% endif %}")
            and text.count("{% for") == text.count("{% endfor %}")
            for text in (base, top_actions, login, system_html)
        )
        and not any(
            re.search(r'(?:src|href)=["\']https?://', text) for text in (base, top_actions, login, system_html)
        ),
    )

    # ---------------------------------------------------------------- docs
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
    check(
        "changelog, READMEs, agenda, docs and wiki record Phase 85 / 0.8.59",
        "## 0.8.59" in changelog
        and "Phase 85" in changelog
        and "`0.8.59`" in (REPO / "README.md").read_text(encoding="utf-8")
        and "`0.8.59`" in (REPO / "README.en.md").read_text(encoding="utf-8")
        and "Phase 85" in agenda
        and "0.8.59" in agenda
        and all(
            "Phase 85" in (REPO / "docs" / name).read_text(encoding="utf-8")
            for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md")
        )
        and "Theme-Auswahl (0.8.59)" in (REPO / "wiki" / "Betrieb-DE.md").read_text(encoding="utf-8")
        and "Theme selection (0.8.59)" in (REPO / "wiki" / "Operations-EN.md").read_text(encoding="utf-8"),
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 85 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
