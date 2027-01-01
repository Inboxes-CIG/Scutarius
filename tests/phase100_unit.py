"""Phase 100 unit tests: DHCP default-route option (on/off) per interface."""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import i18n  # noqa: E402
import i18n_catalog  # noqa: E402
import interfaces as ifc  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


def base_state(wan_extra: dict | None = None, lan_extra: dict | None = None) -> dict:
    wan = {
        "name": "wan0",
        "kind": "physical",
        "zone": "wan",
        "mac": "08:00:27:aa:00:01",
        "dhcp4": True,
    }
    wan.update(wan_extra or {})
    lan = {
        "name": "lan0",
        "kind": "physical",
        "zone": "lan",
        "mac": "08:00:27:aa:00:02",
        "addresses": ["192.168.56.10/24"],
    }
    lan.update(lan_extra or {})
    return {
        "version": 5,
        "adopted": True,
        "zones": ifc.default_zones(),
        "interfaces": [wan, lan],
        "vrrp": [],
        "dhcp_static": [],
        "dns_static": [],
        "dns": {"upstream": ["1.1.1.1"]},
    }


def main() -> int:
    readme_de = (REPO / "README.md").read_text(encoding="utf-8")
    readme_en = (REPO / "README.en.md").read_text(encoding="utf-8")
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    template = (APP / "templates" / "interfaces.html").read_text(encoding="utf-8")
    app_js = (APP / "static" / "app.js").read_text(encoding="utf-8")

    check("product version is 0.8.63", config.PRODUCT_VERSION == "0.8.63", config.PRODUCT_VERSION)
    check(
        "README files document 0.8.63",
        "`0.8.63`" in readme_de and "`0.8.63`" in readme_en,
    )
    check(
        "changelog records release 0.8.63 / Phase 100 and keeps 0.8.60",
        "## 0.8.63 - " in changelog
        and "Phase 100" in changelog
        and "## 0.8.60 - " in changelog
        and "use-routes" in changelog,
    )
    check(
        "agenda records Phase 100 / 0.8.63",
        "Phase 100" in agenda and "0.8.63" in agenda and "Phasen 0–101" in agenda,
    )
    for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md"):
        text = (REPO / "docs" / name).read_text(encoding="utf-8")
        check(f"docs/{name} documents Phase 100", "Phase 100" in text and "0.8.63" in text)

    norm_default = ifc.normalize_state(base_state(), None)
    wan_default = next(i for i in norm_default["interfaces"] if i["name"] == "wan0")
    check("dhcp_use_routes defaults to true", wan_default["dhcp_use_routes"] is True)

    norm_off = ifc.normalize_state(
        base_state({"dhcp4": True, "dhcp6": True, "dhcp_use_routes": False}), None
    )
    wan_off = next(i for i in norm_off["interfaces"] if i["name"] == "wan0")
    check("dhcp_use_routes false is preserved", wan_off["dhcp_use_routes"] is False)
    norm_alias = ifc.normalize_state(
        base_state({"dhcp4": True, "dhcp_default_route": False}), None
    )
    check(
        "legacy dhcp_default_route alias is accepted",
        next(i for i in norm_alias["interfaces"] if i["name"] == "wan0")[
            "dhcp_use_routes"
        ]
        is False,
    )

    netplan_off = ifc.render_netplan(norm_off)
    netplan_on = ifc.render_netplan(norm_default)
    check(
        "netplan renders dhcp4/dhcp6 use-routes false only when disabled",
        "dhcp4-overrides:" in netplan_off
        and "dhcp6-overrides:" in netplan_off
        and netplan_off.count("use-routes: false") == 2
        and "use-routes" not in netplan_on,
        netplan_off,
    )
    norm_dhcp4_only = ifc.normalize_state(
        base_state({"dhcp4": True, "dhcp6": False, "dhcp_use_routes": False}), None
    )
    netplan4 = ifc.render_netplan(norm_dhcp4_only)
    check(
        "netplan only adds override for active DHCP family",
        "dhcp4-overrides:" in netplan4
        and "dhcp6-overrides:" not in netplan4
        and netplan4.count("use-routes: false") == 1,
    )

    original_merge = ifc._merge_netplan
    try:
        ifc._merge_netplan = lambda: {
            "ethernets": {
                "wan0": {
                    "dhcp4": True,
                    "dhcp4-overrides": {"use-routes": False},
                    "match": {"macaddress": "08:00:27:aa:00:01"},
                },
                "lan0": {
                    "addresses": ["192.168.56.10/24"],
                    "match": {"macaddress": "08:00:27:aa:00:02"},
                },
            }
        }
        parsed = ifc.state_from_netplan(
            [
                {"name": "wan0", "kind": "physical", "mac": "08:00:27:aa:00:01"},
                {"name": "lan0", "kind": "physical", "mac": "08:00:27:aa:00:02"},
            ]
        )
    finally:
        ifc._merge_netplan = original_merge
    parsed_wan = next(i for i in parsed["interfaces"] if i["name"] == "wan0")
    check(
        "state_from_netplan reads use-routes false from dhcp4-overrides",
        parsed_wan["dhcp_use_routes"] is False,
        str(parsed_wan),
    )

    check(
        "forms expose Default-Route (DHCP) on/off and JS toggles it with DHCP clients",
        template.count('name="dhcp_use_routes"') >= 5
        and template.count("data-dhcp-route") >= 5
        and "Default-Route (DHCP)" in template
        and 'data-dhcp-route' in app_js
        and 'form[action="/interfaces/update"]' in app_js
        and "dhcp_use_routes" in main_py,
    )
    check(
        "i18n covers new DHCP default-route UI",
        "Default-Route (DHCP)" in i18n_catalog.TEXT_EN
        and "An" in i18n_catalog.TEXT_EN
        and "Aus" in i18n_catalog.TEXT_EN,
    )
    missing = []
    for page in sorted((APP / "templates").glob("*.html")):
        keys = i18n.extract_template_keys(page.read_text(encoding="utf-8"))
        missing.extend(k for k in keys if k and k not in i18n_catalog.TEXT_EN)
    check("all template texts including default-route labels are translated", not missing, str(missing[:5]))

    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + ", ".join(FAILURES))
        return 1
    print("All Phase 100 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
