"""Phase 83 unit tests: Refined Flat Ops UI with locally bundled Fira fonts."""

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
        print(f"FAIL {name} {str(detail)[:1500]}")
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
    fonts_dir = APP / "static" / "fonts"
    base = (APP / "templates" / "base.html").read_text(encoding="utf-8")
    login = (APP / "templates" / "login.html").read_text(encoding="utf-8")
    dashboard = (APP / "templates" / "dashboard.html").read_text(encoding="utf-8")
    account = (APP / "templates" / "account.html").read_text(encoding="utf-8")
    install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
    verify_sh = (REPO / "provision" / "verify.sh").read_text(encoding="utf-8")

    check("product version is 0.8.44", config.PRODUCT_VERSION == "0.8.44", config.PRODUCT_VERSION)

    # ------------------------------------------------------------ fonts
    woff2 = sorted(p.name for p in fonts_dir.glob("*.woff2"))
    referenced = [name for name in woff2 if f"/static/fonts/{name}" in css]
    check(
        "Fira Sans and Fira Code are bundled locally as WOFF2 with OFL licenses",
        len(woff2) == 10
        and sum(1 for n in woff2 if n.startswith("fira-sans-")) == 8
        and sum(1 for n in woff2 if n.startswith("fira-code-")) == 2
        and (fonts_dir / "FiraSans-OFL.txt").stat().st_size > 500
        and (fonts_dir / "FiraCode-OFL.txt").stat().st_size > 500
        and len(referenced) == len(woff2),
        f"woff2={woff2} referenced={referenced}",
    )
    check(
        "stylesheet uses local @font-face rules without external font/CDN requests",
        css.count("@font-face") >= 10
        and 'font-family: "Fira Sans"' in css
        and 'font-family: "Fira Code"' in css
        and "fonts.googleapis" not in css
        and "fonts.gstatic" not in css
        and "http://" not in css
        and "https://" not in css,
    )
    check(
        "typography tokens select Fira Sans and Fira Code",
        '--ds-font-sans: "Fira Sans"' in css and '--ds-font-mono: "Fira Code"' in css,
    )

    # ------------------------------------------------------ design tokens/classes
    check(
        "Slate + electric blue tokens and flat design constraints remain intact",
        "--ds-bg: #0a1020" in css
        and "--ds-accent-solid: #2563eb" in css
        and "--ds-bg: #f2f5fa" in css
        and "--ds-accent: #1d4ed8" in css
        and "linear-gradient" not in css
        and "radial-gradient" not in css
        and "@keyframes" not in css
        and "backdrop-filter" not in css
        and "glow" not in css.lower()
        and "box-shadow: none" in css
        and len(re.findall(r"^:root,\s*$", css, re.M)) == 1,
    )
    check(
        "Refined Flat Ops components are styled",
        all(
            sel in css
            for sel in (
                ".ds-page-title-icon",
                ".ds-stat-strip",
                ".ds-stat",
                ".ds-terminal",
                ".ds-tab-count",
                ".ds-form-columns",
                ".dash-service-row",
                ".sidebar .sidebar-close",
                ".login-box",
                ".login-card",
                "details.ds-help > summary::before",
                ".ds-country-grid .ds-check:has(input:checked)",
                "@media (pointer: coarse)",
            )
        ),
    )
    check(
        "flattened help boxes and old inline flat overrides were removed from templates",
        'style="margin-top:0;border-top:0;padding-top:0;"' not in "".join(
            p.read_text(encoding="utf-8") for p in (APP / "templates").glob("*.html")
        ),
    )

    # ------------------------------------------------------------- shell/login
    check(
        "base shell keeps navigation/header hooks and adds page title icons",
        "ds-page-title-icon" in base
        and "page_icons.get(page" in base
        and 'href="/firewall"' in base
        and "{% block page_header %}" in base
        and "{% block page_description %}" in base
        and "{% block page_status %}" in base
        and "{% block actions %}" in base
        and '{% include "_top_actions.html" %}' in base,
    )
    check(
        "sidebar keeps scrollable nav and fixed user footer on desktop and mobile",
        ".sidebar .nav {" in css
        and "overflow-y: auto" in css
        and ".sidebar .sidebar-close { display: none; }" in css
        and ".sidebar .sidebar-close { display: inline-flex;" in css,
    )
    check(
        "login is a reduced card with brand and no marketing copy",
        '<div class="brand-mark big">S</div>' in login
        and "{{ product_name }} by {{ product_vendor }} · {{ product_version }}" in login
        and 'class="login-box"' in login
        and "theme-icon-sun" in login
        and "theme-icon-moon" in login
        and 'action="/login"' in login
        and all(
            phrase not in login
            for phrase in (
                "Sicherer Zugriff auf Ihre Appliance.",
                "Willkommen zurück",
                "Rollenbasierte WebGUI",
                "Bestätigungsfenster und Rollback",
                "IDS/IPS, Blocklisten und Geo-IP",
                "Firewall · VPN · IDS/IPS",
            )
        )
        and "Nur LAN/VPN · Fehlversuche werden protokolliert." in login,
    )
    check(
        "dashboard and account are simplified without duplicate live/meta copy",
        "Status, Traffic und Systemressourcen." in dashboard
        and '<span class="live-pill"><span class="live-dot"></span>Live-Telemetrie</span>' not in dashboard
        and '<div class="ds-section-head">\n      <h2 id="dash-ops-title">Operativer Zustand</h2>' in dashboard
        and "dash-card" in dashboard
        and "Passwortmanager" not in account
        and "Das WebGUI-Konto ist unabhängig" not in account
        and "ds-profile-line" in account
        and "Linux/SSH: separat: fwadmin mit SSH-Key" in account,
    )

    # ---------------------------------------------------------------- pages
    specialist_pages = (
        "firewall.html",
        "interfaces.html",
        "ids.html",
        "routing.html",
        "system.html",
        "diagnose.html",
        "openconnect.html",
        "openvpn.html",
        "wireguard.html",
        "ipsec.html",
        "dhcp.html",
        "dns.html",
        "qos.html",
        "scripts.html",
        "blocklists.html",
        "geoip.html",
        "multiwan.html",
    )
    pages = {name: (APP / "templates" / name).read_text(encoding="utf-8") for name in specialist_pages}
    check(
        "all specialist pages use stat strips and refreshed card structure",
        all('class="ds-stat-strip"' in text for text in pages.values())
        and all("ds-card" in text for name, text in pages.items() if name not in ("dhcp.html", "dns.html")),
    )
    check(
        "terminal panels are used for logs, diagnostics, scripts, firewall and routing",
        all(
            "ds-terminal" in (APP / "templates" / name).read_text(encoding="utf-8")
            for name in ("logs.html", "diagnose.html", "scripts.html", "firewall.html", "routing.html")
        )
    )
    check(
        "custom page headers use the title icon tile",
        all(
            'class="ds-page-title-icon"' in (APP / "templates" / name).read_text(encoding="utf-8")
            for name in ("firewall.html", "openconnect.html", "openvpn.html")
        )
    )
    check(
        "tabs carry icons and counters where useful",
        'data-ids-tab="status">{{ ui.icon(' in pages["ids.html"]
        and 'data-net-tab="ifaces">{{ ui.icon(' in pages["interfaces.html"]
        and 'data-dhcp-tab="v4">{{ ui.icon(' in pages["dhcp.html"]
        and 'data-dns-tab="server">{{ ui.icon(' in pages["dns.html"]
        and 'ds-tab-count' in pages["ids.html"],
    )
    check(
        "redundant header badges were removed where stat strips already show the values",
        "Filterregeln:</span>" not in pages["firewall.html"]
        and "BGP-Nachbarn:</span>" not in pages["routing.html"]
        and "Benutzer:</span> {{ users|length }}" not in pages["system.html"]
        and "Monitore:</span>" not in pages["diagnose.html"]
        and "User-Port:</span>" not in pages["openvpn.html"]
        and "Statische Leases:</span>" not in pages["dhcp.html"]
        and "Wirksam:</span>" not in pages["blocklists.html"]
        and "Länder:</span>" not in pages["geoip.html"]
        and "Proposals:</span>" not in pages["ipsec.html"],
    )
    check(
        "all templates stay balanced in HTML and Jinja blocks",
        all(
            text.count("<div") == text.count("</div>")
            and text.count("<section") == text.count("</section>")
            and text.count("<form") == text.count("</form>")
            and text.count("{% if") == text.count("{% endif %}")
            and text.count("{% for") == text.count("{% endfor %}")
            for text in (
                base,
                login,
                dashboard,
                account,
                *pages.values(),
                (APP / "templates" / "logs.html").read_text(encoding="utf-8"),
            )
        ),
    )
    check(
        "no external network resources are referenced by any template",
        not any(
            re.search(r'(?:src|href)=["\']https?://', p.read_text(encoding="utf-8"))
            for p in (APP / "templates").glob("*.html")
        ),
    )

    # ----------------------------------------------------------------- i18n
    check(
        "all template keys including simplified texts are translated",
        all(
            key in i18n_catalog.TEXT_EN
            for page in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(page.read_text(encoding="utf-8"))
        )
        and i18n_catalog.TEXT_EN.get("Status, Traffic und Systemressourcen.") == "Status, traffic and system resources."
        and i18n_catalog.TEXT_EN.get("Nur LAN/VPN · Fehlversuche werden protokolliert.") == "LAN/VPN only · failed attempts are logged."
        and i18n_catalog.RUNTIME_EN.get("Verbunden") == "Connected"
        and i18n_catalog.RUNTIME_EN.get("inaktiv") == "inactive",
    )

    # ------------------------------------------------------ provisioning/docs
    check(
        "installer copies the webgui app and verify checks bundled fonts",
        'cp -a "$SRC/webgui/app" /opt/scutarius/app' in install_sh
        and "FONT_WOFF2=" in verify_sh
        and "static/fonts" in verify_sh
        and "Lokale Fira-Schriften gebuendelt" in verify_sh
        and "fonts.googleapis" in verify_sh,
    )
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    readme_en = (REPO / "README.en.md").read_text(encoding="utf-8")
    agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
    check(
        "changelog, READMEs, agenda and docs record Phase 83 / 0.8.44",
        "## 0.8.44" in changelog
        and "Phase 83" in changelog
        and "Refined Flat Ops" in changelog
        and "`0.8.44`" in readme
        and "`0.8.44`" in readme_en
        and "Phase 83" in agenda
        and "0.8.44" in agenda
        and all(
            "Phase 83" in (REPO / "docs" / name).read_text(encoding="utf-8")
            for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md")
        )
        and all(
            "0.8.44" in (REPO / "wiki" / name).read_text(encoding="utf-8")
            for name in ("Betrieb-DE.md", "Operations-EN.md", "Home.md")
        ),
    )
    check(
        "wiki DE/EN describe bundled Fira fonts and Refined Flat Ops",
        "Fira Sans" in (REPO / "wiki" / "Betrieb-DE.md").read_text(encoding="utf-8")
        and "Refined Flat Ops" in (REPO / "wiki" / "Betrieb-DE.md").read_text(encoding="utf-8")
        and "Fira Sans" in (REPO / "wiki" / "Operations-EN.md").read_text(encoding="utf-8")
        and "Refined Flat Ops" in (REPO / "wiki" / "Operations-EN.md").read_text(encoding="utf-8"),
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 83 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
