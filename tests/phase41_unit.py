"""Phase 41 unit tests: umlaut fixes, bilingual installer/WebGUI, disabled
default blocklists and versioning 0.8.x."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(repo / "webgui" / "app"))
import blocklists as bl  # noqa: E402
import config  # noqa: E402
import i18n  # noqa: E402
import i18n_catalog  # noqa: E402
import migrations  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


# ----------------------------------------------------------- umlaut/encoding
ids_html = (repo / "webgui" / "app" / "templates" / "ids.html").read_text(encoding="utf-8")
check(
    "IDS category texts use proper UTF-8 umlauts (no ? replacement)",
    all(
        text in ids_html
        for text in (
            "Wählt Basis-Regelkategorien aus",
            "Änderungen erzeugen den Basissatz",
            "Kategorien nicht verfügbar",
            "nach Prüfung",
            "Ausgewählt:",
            "Keine Basiskategorien verfügbar",
            "ca. 15–20 s",
        )
    )
    and not any(token in ids_html for token in ("W?hlt", "?nderungen", "verf?gbar", "Pr?fung", "Ausgew?hlt", "15?20")),
)
bad_utf8 = []
for template in sorted((repo / "webgui" / "app" / "templates").glob("*.html")):
    try:
        text = template.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        bad_utf8.append(f"{template.name}: {exc}")
        continue
    if "\ufffd" in text or "Ã" in text or "Â" in text:
        bad_utf8.append(template.name)
check("all WebGUI templates are valid UTF-8 without mojibake", not bad_utf8, str(bad_utf8))

# --------------------------------------------------------------- i18n basics
check(
    "language normalization supports de/en and defaults to German",
    i18n.normalize_language("en") == "en"
    and i18n.normalize_language("en-US") == "en"
    and i18n.normalize_language("de-DE") == "de"
    and i18n.normalize_language("fr") == "de",
)
sample = '<p>Hallo {{ name }}</p><input placeholder="Suchen"><div>{% if x %}<span>Text</span>{% endif %}</div>'
translated = i18n.translate_template_source(
    sample,
    "en",
    {"Hallo §0§": "Hello {0}", "Suchen": "Search", "Text": "Text EN"},
)
check(
    "template loader translates text/attrs and keeps Jinja expressions intact",
    translated
    == '<p>Hello {{ name }}</p><input placeholder="Search"><div>{% if x %}<span>Text EN</span>{% endif %}</div>',
    translated,
)
check(
    "runtime catalog translates titles, messages, phrases and dynamic labels",
    i18n.translate_runtime("Einrichtung", "en") == "Setup"
    and i18n.translate_runtime("CSRF-Token ungueltig", "en") == "Invalid CSRF token"
    and i18n.translate_runtime("Blockliste Test angelegt - mit 'Quellen aktualisieren' laden", "en")
    == "Blocklist Test created - load it with 'Refresh sources'"
    and i18n.translate_runtime("Blockliste aktiviert", "en") == "Blocklist enabled"
    and i18n.translate_runtime("Blocklisten aktualisiert: 2 Quelle(n) geladen, 1 Fehler", "en")
    == "Blocklists updated: 2 source(s) loaded, 1 error(s)"
    and i18n.translate_runtime("Hochsichere IP-Blockliste (FireHOL Level 1, IPv4)", "en").startswith("High-security")
    and i18n.translate_runtime("Einrichtung", "de") == "Einrichtung",
)
rendered = i18n.translate_rendered_html(
    '<span class="badge">aktiv</span><span>aus</span><button>Deaktivieren</button>', "en"
)
check(
    "rendered HTML fallback translates dynamic labels only",
    rendered == '<span class="badge">active</span><span>off</span><button>Disable</button>',
    rendered,
)

template_keys = set()
for template in sorted((repo / "webgui" / "app" / "templates").glob("*.html")):
    template_keys.update(
        i18n.extract_template_keys(template.read_text(encoding="utf-8"))
    )
check(
    "English template catalog is populated and valid",
    len(i18n_catalog.TEXT_EN) >= 1000
    and all(key in i18n_catalog.TEXT_EN for key in ("Abmelden", "Speichern", "Bearbeiten", "Blocklisten"))
    and all(
        bool(value.strip())
        and len(re.findall(r"\{(\d+)\}", value))
        >= len(set(re.findall("§([0-9]+)§", key)))
        for key, value in i18n_catalog.TEXT_EN.items()
        if "§" in key
    ),
    f"entries={len(i18n_catalog.TEXT_EN)}",
)
missing_examples = [key for key in ("Abmelden", "Speichern", "Bearbeiten") if key not in i18n_catalog.TEXT_EN]
check("representative template texts have English translations", not missing_examples, str(missing_examples))

# --------------------------------------------------- noalert drop-category fix
import suricata as sur  # noqa: E402

noalert_rules = (
    'alert tcp any any -> any any (msg:"ET EXPLOIT A"; flowbits:noalert; sid:11; rev:1;)\n'
    'alert tcp any any -> any any (msg:"ET MALWARE B"; noalert; sid:12; rev:1;)\n'
)
check(
    "Suricata drop-category check ignores noalert rules (ET EXPLOIT/KIT/MALWARE bug)",
    sur.categories_still_alert(noalert_rules, {"ET EXPLOIT", "ET MALWARE"}) == []
    and sur.categories_still_alert(
        noalert_rules + 'alert tcp any any -> any any (msg:"ET EXPLOIT real"; sid:13; rev:1;)\n',
        {"ET EXPLOIT"},
    )
    == ["ET EXPLOIT"],
)

# --------------------------------------------------------------- product version
check("product version is 0.8.27", config.PRODUCT_VERSION == "0.8.27", config.PRODUCT_VERSION)
readme_de = (repo / "README.md").read_text(encoding="utf-8")
readme_en = (repo / "README.en.md").read_text(encoding="utf-8")
check(
    "README files document version 0.8.27 and patch versioning",
    "`0.8.27`" in readme_de
    and "`0.8.27`" in readme_en
    and "letzte Stelle" in readme_de
    and "last digit" in readme_en,
)

# ------------------------------------------------------ default blocklists
default_bl = bl.default_state()
check(
    "common blocklists are preconfigured disabled and empty",
    len(default_bl["lists"]) >= 4
    and all(not item["enabled"] and item["entries"] == [] for item in default_bl["lists"])
    and all("description_en" in preset for preset in bl.PRESETS),
)

with tempfile.TemporaryDirectory(prefix="scutarius-p41-mig-") as tmp:
    state = Path(tmp)
    (state / "schema.json").write_text(json.dumps({"version": 22}), encoding="utf-8")
    (state / "blocklists.json").write_text(json.dumps({"version": 1, "lists": []}), encoding="utf-8")
    version = migrations.ensure_current(state)
    migrated = json.loads((state / "blocklists.json").read_text(encoding="utf-8"))
    check(
        "migration v23 seeds disabled default blocklists for existing empty state",
        version == migrations.CURRENT_SCHEMA == 27
        and (state / "geoip.json").is_file()
        and (state / "filter-rules.json").is_file()
        and len(migrated["lists"]) >= 4
        and all(not item["enabled"] and item["entries"] == [] for item in migrated["lists"]),
        str(migrated)[:300],
    )

    state2 = Path(tmp) / "custom"
    state2.mkdir()
    (state2 / "schema.json").write_text(json.dumps({"version": 22}), encoding="utf-8")
    custom = {
        "version": 1,
        "lists": [
            {
                "id": "custom1",
                "name": "Custom Feed",
                "url": "https://example.org/list.txt",
                "family": "ipv4",
                "enabled": True,
                "entries": ["1.2.3.0/24"],
            }
        ],
    }
    (state2 / "blocklists.json").write_text(json.dumps(custom), encoding="utf-8")
    migrations.ensure_current(state2)
    kept = json.loads((state2 / "blocklists.json").read_text(encoding="utf-8"))
    check(
        "migration v23 preserves existing configured blocklists",
        len(kept["lists"]) == 1
        and kept["lists"][0]["id"] == "custom1"
        and kept["lists"][0]["enabled"] is True,
        str(kept),
    )

# --------------------------------------------------------- GUI language switch
base_html = (repo / "webgui" / "app" / "templates" / "base.html").read_text(encoding="utf-8")
top_actions_html = (repo / "webgui" / "app" / "templates" / "_top_actions.html").read_text(encoding="utf-8")
login_html = (repo / "webgui" / "app" / "templates" / "login.html").read_text(encoding="utf-8")
main_text = (repo / "webgui" / "app" / "main.py").read_text(encoding="utf-8")
app_js = (repo / "webgui" / "app" / "static" / "app.js").read_text(encoding="utf-8")
check(
    "WebGUI templates expose DE/EN language switch and lang attribute",
    '<html lang="{{ lang or \'de\' }}">' in base_html
    and "data-lang=\"{{ lang or 'de' }}\"" in base_html
    and 'href="/language/de?next=' in top_actions_html
    and 'href="/language/en?next=' in top_actions_html
    and 'class="lang-switch ds-btn-group"' in top_actions_html
    and '{% include "_top_actions.html" %}' in base_html
    and '/language/en?next=%2Flogin' in login_html
    and 'class="login-lang"' in login_html,
)
check(
    "Web app stores language cookie, renders English template env and translates HTML",
    '@app.get("/language/{code}")' in main_text
    and "i18n.LANGUAGE_COOKIE" in main_text
    and "i18n.TranslatedLoader" in main_text
    and "i18n.translate_rendered_html" in main_text
    and "templates_for(request).TemplateResponse" in main_text
    and "i18n.get_request_language(request)" in main_text,
)
check(
    "static JavaScript uses language-aware messages",
    "function tr(de, en)" in app_js
    and "Saving order..." in app_js
    and "Torch unavailable:" in app_js,
)

# ------------------------------------------------------- bilingual installer
install_text = (repo / "provision" / "install.sh").read_text(encoding="utf-8")
wizard_text = (repo / "provision" / "console_wizard.sh").read_text(encoding="utf-8")
check(
    "installer defaults to English and supports --de/--en",
    "LANG_DE=0" in install_text
    and "--de|--deutsch) LANG_DE=1" in install_text
    and "--en|--english) LANG_DE=0" in install_text
    and "Scutarius installer (Ubuntu 26.04 LTS, run as root/sudo)" in install_text
    and "Scutarius Installer (Ubuntu 26.04 LTS, als root/sudo ausfuehren)" in install_text
    and 't() {' in install_text
    and '$(t "' in wizard_text
    and "Pre-install backup" in install_text
    and "Pre-install backup" in wizard_text
    and "No existing Scutarius installation found" in install_text
    and "Welcome to the Scutarius installer" in wizard_text,
)
bad_calls = [
    line.strip()
    for line in install_text.splitlines()
    if re.search(r'^\s*(?:step|ok|warn|die) "', line)
    and '$(t "' not in line
]
check("all installer output calls are language-wrapped", not bad_calls, str(bad_calls[:3]))

bash = shutil.which("bash")
if bash:
    env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
    en = subprocess.run([bash, str(repo / "provision" / "install.sh"), "--help"], capture_output=True, text=True, timeout=30)
    de = subprocess.run(
        [bash, str(repo / "provision" / "install.sh"), "--de", "--help"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    check(
        "installer --help is English by default and German with --de",
        en.returncode == 0
        and "Usage:" in en.stdout
        and "Aufruf:" not in en.stdout
        and "--de" in en.stdout
        and de.returncode == 0
        and "Aufruf:" in de.stdout
        and "Usage:" not in de.stdout,
        f"en={en.returncode} de={de.returncode}",
    )
else:
    check("installer --help runtime check skipped (bash not available)", True)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 41 unit tests passed.")
