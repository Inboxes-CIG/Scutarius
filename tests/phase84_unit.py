"""Phase 84 unit tests: stat strips removed and tab bars back at the top."""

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
    templates = {p.name: p.read_text(encoding="utf-8") for p in (APP / "templates").glob("*.html")}
    css = (APP / "static" / "style.css").read_text(encoding="utf-8")

    check("product version is 0.8.49", config.PRODUCT_VERSION == "0.8.49", config.PRODUCT_VERSION)

    check(
        "no stat strip markup remains in any template",
        all(not re.search(r"ds-stat(?!us)", text) for text in templates.values()),
    )
    check(
        "stat strip styles were removed from the stylesheet",
        not re.search(r"\.ds-stat(?!us)", css),
    )

    # Tab pages: tab bar appears before the panels/content they switch.
    tab_checks = {
        "firewall.html": ('<nav class="ds-tabs"', 'data-fw-panel="filter"'),
        "interfaces.html": ('<nav class="tabs ds-tabs" data-net-tabs', 'data-net-panel="ifaces"'),
        "ids.html": ('<nav class="tabs ds-tabs" data-ids-tabs', 'data-ids-panel="status"'),
        "routing.html": ('<nav class="tabs ds-tabs" data-fw-tabs', 'data-fw-panel="bgp"'),
        "system.html": ('<nav class="tabs ds-tabs" data-sys-tabs', 'data-sys-panel="users"'),
        "diagnose.html": ('<nav class="tabs ds-tabs" data-fw-tabs', 'data-fw-panel="terminal"'),
        "openconnect.html": ('<nav class="tabs ds-tabs" data-oc-tabs', 'data-oc-panel="server"'),
        "openvpn.html": ('<nav class="tabs ds-tabs" data-ovpn-tabs', 'data-ovpn-panel="user"'),
        "wireguard.html": ('<nav class="tabs ds-tabs" data-fw-tabs', 'data-fw-panel="interfaces"'),
        "ipsec.html": ('<nav class="tabs ds-tabs" data-ipsec-tabs', 'data-ipsec-panel="s2s"'),
        "dhcp.html": ('<nav class="tabs ds-tabs" data-dhcp-tabs', 'data-dhcp-panel="v4"'),
        "dns.html": ('<nav class="tabs ds-tabs" data-dns-tabs', 'data-dns-panel="server"'),
        "scripts.html": ('<nav class="tabs ds-tabs" data-fw-tabs', 'data-fw-panel="scripts"'),
        "logs.html": ('<nav class="tabs ds-tabs"', '{% if tab == \'blocks\' %}'),
    }
    positions = {}
    ok = True
    for name, (nav_marker, content_marker) in tab_checks.items():
        text = templates[name]
        a = text.find(nav_marker)
        b = text.find(content_marker)
        positions[name] = (a, b)
        if a == -1 or b == -1 or a > b:
            ok = False
    check("tab bars sit above the tab panels/content on all tabbed pages", ok, positions)

    check(
        "pages without tab bars no longer compute stat strip helper variables",
        all(
            token not in templates[name]
            for name in ("blocklists.html", "geoip.html", "multiwan.html", "qos.html")
            for token in ("qos_counts", "mw_timer_state", "mw_timer_display", "ds-stat-strip")
        ),
    )
    check(
        "templates stay balanced and all keys translated",
        all(
            text.count("<div") == text.count("</div>")
            and text.count("<section") == text.count("</section>")
            and text.count("<form") == text.count("</form>")
            and text.count("{% if") == text.count("{% endif %}")
            and text.count("{% for") == text.count("{% endfor %}")
            for text in templates.values()
        )
        and all(
            key in i18n_catalog.TEXT_EN
            for text in templates.values()
            for key in i18n.extract_template_keys(text)
        ),
    )

    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
    check(
        "changelog, READMEs, agenda, docs and wiki record Phase 84 / 0.8.49",
        "## 0.8.49" in changelog
        and "Phase 84" in changelog
        and "`0.8.49`" in (REPO / "README.md").read_text(encoding="utf-8")
        and "`0.8.49`" in (REPO / "README.en.md").read_text(encoding="utf-8")
        and "Phase 84" in agenda
        and "0.8.49" in agenda
        and all(
            "Phase 84" in (REPO / "docs" / name).read_text(encoding="utf-8")
            for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md")
        )
        and "UI-Feinschliff (0.8.49)" in (REPO / "wiki" / "Betrieb-DE.md").read_text(encoding="utf-8")
        and "UI cleanup (0.8.49)" in (REPO / "wiki" / "Operations-EN.md").read_text(encoding="utf-8"),
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 84 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
