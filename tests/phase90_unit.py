"""Phase 90 unit tests: wiki, installer, README and WebGUI texts are up to date."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import i18n  # noqa: E402
import i18n_catalog  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {str(detail)[:1800]}")
        FAILURES.append(name)


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def main() -> int:
    config = load("config")
    check("product version is 0.8.57", config.PRODUCT_VERSION == "0.8.57", config.PRODUCT_VERSION)

    readme_de = (REPO / "README.md").read_text(encoding="utf-8")
    readme_en = (REPO / "README.en.md").read_text(encoding="utf-8")
    check(
        "READMEs describe current firewall defaults, protocols, themes and VPN defaults",
        "invalid/established/untracked" not in readme_de
        and "invalid/established/untracked" not in readme_en
        and "TCP-Flags gesetzt/nicht gesetzt" in readme_de
        and "TCP flags set/not set" in readme_en
        and "BGP-Filter ueber Route-Maps" in readme_de
        and "BGP filters via route maps" in readme_en
        and "next-hop-self" in readme_de
        and "next-hop-self" in readme_en
        and all(t in readme_de for t in ("Refined Flat Ops", "Nightwatch", "Daylight", "Ironclad", "Terra"))
        and all(t in readme_en for t in ("Refined Flat Ops", "Nightwatch", "Daylight", "Ironclad", "Terra"))
        and "WireGuard, IPsec, OpenVPN und OpenConnect werden im Installer nicht abgefragt"
        in " ".join(readme_de.split())
        and "WireGuard, IPsec, OpenVPN and OpenConnect are not asked about in the installer"
        in " ".join(readme_en.split()),
    )

    # ------------------------------------------------------------------ wiki
    func_de = (REPO / "wiki" / "Funktionen-DE.md").read_text(encoding="utf-8")
    feat_en = (REPO / "wiki" / "Features-EN.md").read_text(encoding="utf-8")
    check(
        "wiki feature overviews include BGP filters, themes and current firewall capabilities",
        "BGP-Filter über Route-Maps" in func_de
        and "next-hop-self" in func_de
        and "fünf Themes" in func_de
        and "TCP-Flags" in func_de
        and "kein pauschales `untracked`-Accept" in func_de
        and "BGP filters via route maps" in feat_en
        and "next-hop-self" in feat_en
        and "five themes" in feat_en
        and "TCP flags" in feat_en
        and "no blanket `untracked` accept" in feat_en
        and "invalid/established/untracked" not in func_de
        and "invalid/established/untracked" not in feat_en,
    )
    install_de = (REPO / "wiki" / "Installation-DE.md").read_text(encoding="utf-8")
    install_en = (REPO / "wiki" / "Installation-EN.md").read_text(encoding="utf-8")
    install_de_flat = " ".join(install_de.split())
    install_en_flat = " ".join(install_en.split())
    check(
        "wiki installation pages match the wizard order and VPN/OpenConnect defaults",
        "6. WebGUI-Port" in install_de
        and "7. Admin-Benutzer" in install_de
        and "8. Admin-Benutzer" not in install_de
        and "6. WebGUI port" in install_en
        and "7. Admin user" in install_en
        and "8. Admin user" not in install_en
        and "WireGuard, IPsec, OpenVPN und OpenConnect werden nicht abgefragt"
        in install_de_flat
        and "WireGuard, IPsec, OpenVPN and OpenConnect are not asked about"
        in install_en_flat
        and "TCP/UDP 443" in install_de_flat
        and "TCP/UDP 443" in install_en_flat
        and "OpenVPN" in install_de
        and "OpenVPN" in install_en,
    )
    home = (REPO / "wiki" / "Home.md").read_text(encoding="utf-8")
    ipsec_de = (REPO / "wiki" / "IPsec-DE.md").read_text(encoding="utf-8")
    ipsec_en = (REPO / "wiki" / "IPsec-EN.md").read_text(encoding="utf-8")
    backup_de = (REPO / "wiki" / "Backup-und-Restore-DE.md").read_text(encoding="utf-8")
    backup_en = (REPO / "wiki" / "Backup-and-Restore-EN.md").read_text(encoding="utf-8")
    check(
        "wiki Home, IPsec and Backup pages reflect current defaults",
        "BGP-/OSPF-Filter" in home
        and "BGP/OSPF filters" in home
        and "keine VPN-Einstellungen" in home
        and "no VPN settings" not in home  # German phrase check below
        and "does **not ask for VPN settings**" in home
        and "dort sind" not in home
        and "WireGuard/IPsec bereits konfiguriert" not in home
        and "Legacy-`ipsec_pool`" in ipsec_de
        and "no legacy `ipsec_pool`" in ipsec_en
        and "WireGuard, IPsec und OpenVPN bleiben" in backup_de
        and "WireGuard, IPsec and OpenVPN stay" in backup_en,
    )
    betr_de = (REPO / "wiki" / "Betrieb-DE.md").read_text(encoding="utf-8")
    ops_en = (REPO / "wiki" / "Operations-EN.md").read_text(encoding="utf-8")
    check(
        "wiki operations pages contain Phase 89 and no stale stat-strip claims",
        "Phase 89" in betr_de
        and "Phase 89" in ops_en
        and "BGP-Filter & next-hop-self" in betr_de
        and "BGP filters & next-hop-self" in ops_en
        and "Icon-Kachel, Kennzahlenleisten" not in betr_de
        and "Status- und Kennzahlenleisten" not in betr_de
        and "stat strips, terminal panels" not in ops_en
        and "status/stat strips and terminal" not in ops_en,
    )

    # ------------------------------------------------------------ installer
    install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
    wizard = (REPO / "provision" / "console_wizard.sh").read_text(encoding="utf-8")
    verify_sh = (REPO / "provision" / "verify.sh").read_text(encoding="utf-8")
    get_sh = (REPO / "get.sh").read_text(encoding="utf-8")
    step_lines = [line for line in install_sh.splitlines() if line.lstrip().startswith("step ")]
    check(
        "installer step and verify section texts no longer expose development phase numbers",
        all("(Phase " not in line for line in step_lines)
        and "(Phase " not in verify_sh
        and "## Phase 78" not in get_sh,
        str([line for line in step_lines if "(Phase " in line][:3]),
    )
    check(
        "installer texts describe NAT, VPN defaults, OpenConnect and schema 29 current state",
        "NAT fuer LAN/WG/VPN-Clients; IPsec-Policy-Netze ausgenommen" in install_sh
        and "NAT for LAN/WG/VPN clients; IPsec policy nets excluded" in install_sh
        and "NAT fuer LAN/WG/IPsec" not in install_sh
        and ".version >= 29" in install_sh
        and ".version >= 24" not in install_sh
        and ".version >= 29" in verify_sh
        and ".version >= 24" not in verify_sh
        and "State-Schema Phase 43" not in verify_sh
        and "OpenVPN" in install_sh.split("Installs and configures:", 1)[1].split("set -Eeuo pipefail", 1)[0]
        and "Standard deaktiviert bis Konfiguration in der WebGUI (User-VPN/Site-to-Site)" in wizard
        and "Standard deaktiviert bis Konfiguration in der WebGUI (kein Standardbenutzer, Konten dort anlegen)" in wizard
        and "WireGuard, IPsec, OpenVPN und OpenConnect sind standardmaessig deaktiviert" in wizard
        and "OpenConnect hat keinen Standardbenutzer und wird erst in der WebGUI aktiviert" in wizard,
    )

    # --------------------------------------------------------------- WebGUI
    firewall_html = (APP / "templates" / "firewall.html").read_text(encoding="utf-8")
    routing_html = (APP / "templates" / "routing.html").read_text(encoding="utf-8")
    wireguard_html = (APP / "templates" / "wireguard.html").read_text(encoding="utf-8")
    check(
        "WebGUI texts for NAT, BGP filters and WireGuard defaults are current",
        "Outbound-NAT fuer LAN/WG/VPN-Clients; IPsec-Policy-Netze ausgenommen" in firewall_html
        and "Outbound-NAT fuer LAN/WG/IPsec" not in firewall_html
        and "BGP-Filter in/out" in routing_html
        and "Route-Maps als BGP-Filter (z. B. Inline-Prefix, Prefix-/Community-Listen)" in routing_html
        and "fuer BGP-Filter, Attribute/Redistribution" in routing_html
        and "VPN-Netz (Standard)" in wireguard_html
        and "Listen-Port (Standard)" in wireguard_html
        and "Legacy/Default" not in wireguard_html,
    )
    all_template_keys = set()
    for item in sorted((APP / "templates").glob("*.html")):
        all_template_keys.update(i18n.extract_template_keys(item.read_text(encoding="utf-8")))
    check(
        "all changed WebGUI texts have English translations",
        all(key in i18n_catalog.TEXT_EN for key in all_template_keys)
        and i18n_catalog.TEXT_EN.get("Outbound-NAT fuer LAN/WG/VPN-Clients; IPsec-Policy-Netze ausgenommen")
        == "Outbound NAT for LAN/WG/VPN clients; IPsec policy nets excluded"
        and i18n_catalog.TEXT_EN.get("BGP-Filter in/out") == "BGP filter in/out"
        and i18n_catalog.TEXT_EN.get("VPN-Netz (Standard)") == "VPN network (default)"
        and i18n_catalog.TEXT_EN.get("Listen-Port (Standard)") == "Listen port (default)"
        and "Outbound-NAT fuer LAN/WG/IPsec" not in i18n_catalog.TEXT_EN
        and "VPN-Netz (Legacy/Default)" not in i18n_catalog.TEXT_EN,
    )

    # ------------------------------------------------------------------ docs
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
    check(
        "changelog, READMEs, agenda, docs and wiki record Phase 90 / 0.8.57",
        "## 0.8.57" in changelog
        and "Phase 90" in changelog
        and "`0.8.57`" in readme_de
        and "`0.8.57`" in readme_en
        and "Phase 90" in agenda
        and "0.8.57" in agenda
        and "0.8.57" in home
        and all(
            "Phase 90" in (REPO / "docs" / name).read_text(encoding="utf-8")
            for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md")
        ),
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 90 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
