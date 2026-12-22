"""Phase 45 unit tests: Geo-IP country search (localized + bilingual) and
Suricata local systemd unit (no legacy /var/run PIDFile log spam).
"""

from __future__ import annotations

import importlib.util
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
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def main() -> int:
    geoip = load("geoip")
    sur = load("suricata")
    i18n = load("i18n")
    i18n_catalog = load("i18n_catalog")
    config = load("config")

    # ------------------------------------------- Geo-IP country search
    de_choices = geoip.country_choices("de")
    by_code_de = {item["code"]: item for item in de_choices}
    check(
        "German country choices localize names and keep bilingual search",
        "de" in by_code_de
        and by_code_de["de"]["name"] in ("Deutschland", "Germany")
        and "deutschland" in by_code_de["de"]["search"].lower()
        and "germany" in by_code_de["de"]["search"].lower()
        and "de" in by_code_de["de"]["search"].lower().split(),
        str(by_code_de.get("de")),
    )
    en_choices = geoip.country_choices("en")
    by_code_en = {item["code"]: item for item in en_choices}
    check(
        "English country choices show English names and still match German",
        by_code_en["de"]["name"] == "Germany"
        and "deutschland" in by_code_en["de"]["search"].lower()
        and by_code_en["fr"]["name"] == "France"
        and "frankreich" in by_code_en["fr"]["search"].lower(),
        str(by_code_en.get("de")),
    )
    check(
        "all country choices carry code and searchable names",
        len(de_choices) >= 10
        and all(
            item.get("search") and item["code"] in item["search"].lower()
            for item in de_choices
        ),
    )
    matches_de = [
        item["code"] for item in de_choices
        if "deutschland" in item["search"].lower()
    ]
    matches_en = [
        item["code"] for item in en_choices
        if "germany" in item["search"].lower()
    ]
    check(
        "searching Deutschland/Germany finds Germany",
        "de" in matches_de and "de" in matches_en,
    )

    # ------------------------------------------- template / JS / cache-busting
    geo_html = (APP / "templates" / "geoip.html").read_text(encoding="utf-8")
    app_js = (APP / "static" / "app.js").read_text(encoding="utf-8")
    base_html = (APP / "templates" / "base.html").read_text(encoding="utf-8")
    login_html = (APP / "templates" / "login.html").read_text(encoding="utf-8")
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    check(
        "Geo-IP template uses bilingual search data and empty hint",
        'data-geoip-country="{{ c.search|lower }}"' in geo_html
        and "Keine Länder gefunden." in geo_html
        and 'placeholder="z. B. Deutschland, Germany, CN"' in geo_html
        and 'data-geoip-empty' in geo_html
        and 'geomod.country_choices(i18n.get_request_language(request))' in main_py,
    )
    check(
        "Geo-IP JS filter listens to input/search/keyup and hides reliably",
        'input.addEventListener("input", applyGeoFilter)' in app_js
        and 'input.addEventListener("search", applyGeoFilter)' in app_js
        and 'input.addEventListener("keyup", applyGeoFilter)' in app_js
        and 'label.style.display = match ? "" : "none"' in app_js
        and "data-geoip-empty" in app_js,
    )
    check(
        "static assets are versioned to avoid stale browser JS",
        '/static/app.js?v={{ product_version }}' in base_html
        and '/static/theme.js?v={{ product_version }}' in base_html
        and '/static/style.css?v={{ product_version }}' in base_html
        and '/static/app.js?v={{ product_version }}' not in login_html
        and '/static/theme.js?v={{ product_version }}' in login_html,
    )
    check(
        "missing template translations added for Geo-IP search",
        i18n_catalog.TEXT_EN.get("Keine Länder gefunden.") == "No countries found."
        and "z. B. Deutschland, Germany, CN" in i18n_catalog.TEXT_EN
        and all(
            key in i18n_catalog.TEXT_EN
            for template in (APP / "templates").glob("*.html")
            for key in i18n.extract_template_keys(template.read_text(encoding="utf-8"))
        ),
    )

    # ------------------------------------------- Suricata systemd unit
    unit_ips = sur.render_systemd_unit("ips", "wan0")
    unit_ids = sur.render_systemd_unit("ids", "lan0.20")
    check(
        "local suricata.service unit runs simple foreground and avoids /var/run",
        "Type=simple" in unit_ips
        and "ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml -q 0" in unit_ips
        and "PIDFile=" not in unit_ips
        and "/var/run" not in unit_ips
        and "WantedBy=multi-user.target" in unit_ips
        and "ExecReload=/usr/bin/suricatasc -c reload-rules" in unit_ips,
        unit_ips,
    )
    check(
        "local suricata.service unit switches IDS capture interface",
        "ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml --af-packet=lan0.20" in unit_ids
        and "-q 0" not in unit_ids,
    )
    for mode, iface, label in (("tap", "wan0", "invalid mode"), ("ids", "bad iface", "invalid iface")):
        try:
            sur.render_systemd_unit(mode, iface)
            rejected = False
        except sur.SuricataError:
            rejected = True
        check(f"local suricata.service unit rejects {label}", rejected)
    override_ips = sur.render_systemd_override("ips", "wan0")
    check(
        "legacy override drop-in remains compatible",
        "ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml -q 0" in override_ips
        and "Type=simple" in override_ips,
    )
    provision_unit = (REPO / "provision" / "systemd" / "suricata.service").read_text(encoding="utf-8")
    install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    backup_py = (APP / "configbackup.py").read_text(encoding="utf-8")
    wizard_sh = (REPO / "provision" / "console_wizard.sh").read_text(encoding="utf-8")
    check(
        "installer and root helper manage local suricata.service unit",
        "Type=simple" in provision_unit
        and "/var/run" not in provision_unit
        and "/etc/systemd/system/suricata.service" in install_sh
        and "SURICATA_UNIT = Path(surmod.SERVICE_UNIT_FILE)" in root_py
        and "write_file(SURICATA_UNIT, unit_new, 0o644)" in root_py
        and '"/etc/systemd/system/suricata.service"' in backup_py
        and "etc/systemd/system/suricata.service" in wizard_sh,
    )
    check("product version is 0.8.14", config.PRODUCT_VERSION == "0.8.14", config.PRODUCT_VERSION)

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 45 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
