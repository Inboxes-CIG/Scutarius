"""Phase 91 unit tests: OpenConnect is disabled by default until configured."""

from __future__ import annotations

import importlib.util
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


def flat(text: str) -> str:
    """Collapse Markdown whitespace and blockquote markers for phrase checks."""
    lines = [line.lstrip().removeprefix(">").strip() for line in text.splitlines()]
    return " ".join(" ".join(lines).split())


def main() -> int:
    config = load("config")
    oc = load("openconnect")
    rules = load("rules")

    check("product version is 0.8.59", config.PRODUCT_VERSION == "0.8.59", config.PRODUCT_VERSION)

    # ------------------------------------------------------------- defaults
    defaults = oc.default_settings()
    normalized_default = oc.normalize_settings({})
    check(
        "OpenConnect defaults to disabled",
        defaults["enabled"] is False
        and normalized_default["enabled"] is False
        and normalized_default["port"] == 443
        and normalized_default["network"] == "10.30.0.0/24",
        f"defaults={defaults} normalized={normalized_default}",
    )
    check(
        "OpenConnect can still be enabled or explicitly disabled",
        oc.normalize_settings({"enabled": True})["enabled"] is True
        and oc.normalize_settings({"enabled": False})["enabled"] is False
        and oc.normalize_settings({"enabled": "on"})["enabled"] is True,
    )

    cfg = {
        "wan_if": "wan0",
        "lan_if": "lan0",
        "gui_port": 8443,
        "ipsec_configured": False,
        "wireguard": {"enabled": False},
    }
    fw_state = {
        "adopted": True,
        "zones": {
            "wan": {"outbound": False, "management": False},
            "lan": {"outbound": True, "management": True},
        },
        "interfaces": [
            {
                "name": "wan0",
                "kind": "physical",
                "zone": "wan",
                "addresses": ["203.0.113.2/24"],
                "dhcp4": False,
                "dhcp_server": {"enabled": False},
                "dns": {"enabled": False},
            },
            {
                "name": "lan0",
                "kind": "physical",
                "zone": "lan",
                "addresses": ["192.168.56.1/24"],
                "dhcp4": False,
                "dhcp_server": {"enabled": False},
                "dns": {"enabled": False},
            },
        ],
        "management": {"interface": "lan0", "ip": "192.168.56.1"},
    }
    fw_off = rules.render_firewall(
        cfg, [], [], state=fw_state, ocserv=defaults
    )
    fw_on = rules.render_firewall(
        cfg,
        [],
        [],
        state=fw_state,
        ocserv=oc.normalize_settings({"enabled": True}),
    )
    check(
        "disabled OpenConnect opens no firewall ports by default",
        "openconnect tls" not in fw_off
        and "openconnect dtls" not in fw_off
        and "openconnect tls" in fw_on
        and "openconnect dtls" in fw_on,
    )

    # ------------------------------------------------------------ installer
    install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
    seed_start = install_sh.index('write_if_missing(\n    "openconnect.json"')
    seed_end = install_sh.index("# Default VPN group + LDAP/AD defaults", seed_start)
    seed = install_sh[seed_start:seed_end]
    check(
        "installer seeds openconnect.json disabled and preserves existing state",
        '"enabled": False' in seed
        and '"enabled": True' not in seed
        and "def write_if_missing(name, text):" in install_sh
        and "if not path.exists():" in install_sh,
        seed[:400],
    )
    check(
        "installer header, status and final output describe OpenConnect as off by default",
        "OpenConnect are disabled by default until configured in the WebGUI" in install_sh
        and "OpenConnect deaktiviert (Standard; Aktivierung/Konfiguration in der WebGUI)" in install_sh
        and "OpenConnect disabled (default; enable/configure in the WebGUI)" in install_sh
        and 'check "$(t "OpenConnect deaktiviert (Standard)" "OpenConnect disabled (default)")" bash -c \'! systemctl is-active --quiet ocserv\'' in install_sh
        and "VPN    : WireGuard/IPsec/OpenVPN/OpenConnect (Standard aus, Konfiguration in der WebGUI)" in install_sh
        and "OpenConnect TCP/UDP ${OC_PORT_SHOW}" not in install_sh
        and 'deaktiviert (Standard; Aktivierung/Konfiguration in der WebGUI)' in install_sh,
    )
    check(
        "installer keeps the no-default-user summary for an enabled OpenConnect",
        "keine Standard-Benutzer; Konten in der WebGUI anlegen" in install_sh
        and "no default users; create accounts in the WebGUI" in install_sh,
    )

    wizard = (REPO / "provision" / "console_wizard.sh").read_text(encoding="utf-8")
    check(
        "console wizard summary and prompts describe OpenConnect as disabled by default",
        "Standard deaktiviert bis Konfiguration in der WebGUI (kein Standardbenutzer, Konten dort anlegen)" in wizard
        and "disabled by default until configured in the WebGUI (no default user, create accounts there)" in wizard
        and "WireGuard, IPsec, OpenVPN und OpenConnect sind standardmaessig deaktiviert" in wizard
        and "WireGuard, IPsec, OpenVPN and OpenConnect are disabled by default" in wizard
        and "OpenConnect hat keinen Standardbenutzer und wird erst in der WebGUI aktiviert" in wizard
        and "OpenConnect has no default user and is only enabled in the WebGUI" in wizard
        and "TCP/UDP 443 aktiv" not in wizard
        and "active on TCP/UDP 443" not in wizard,
    )

    verify_sh = (REPO / "provision" / "verify.sh").read_text(encoding="utf-8")
    check(
        "verify.sh reports the disabled default and requires ocserv to be stopped",
        'pass "OpenConnect deaktiviert (Standard; Aktivierung in der WebGUI)"' in verify_sh
        and 'pass "OpenConnect deaktiviert (Zustand)"' not in verify_sh
        and 'fail "ocserv laeuft trotz deaktiviertem Zustand"' in verify_sh,
    )

    # --------------------------------------------------------------- WebGUI
    template = (APP / "templates" / "openconnect.html").read_text(encoding="utf-8")
    hint = (
        "Standardmäßig deaktiviert: Erst nach dem Aktivieren und Speichern startet "
        "ocserv, lauscht auf dem konfigurierten Port und die Firewall öffnet ihn im WAN."
    )
    help_key = (
        "OpenConnect ist standardmäßig deaktiviert. Wenn aktiviert, lauscht der Dienst "
        "auf TCP/UDP §0§. Die Firewall öffnet den Port im WAN und erlaubt"
    )
    confirm_key = (
        "OpenConnect-Einstellungen anwenden? Der Dienst wird dabei neu gestartet oder gestoppt."
    )
    check(
        "OpenConnect page documents the disabled default and conditional activation",
        hint in template
        and "OpenConnect ist standardmäßig deaktiviert. Wenn aktiviert, lauscht der Dienst auf TCP/UDP {{ settings.port }}." in template
        and '{% if settings.enabled %}checked{% endif %}' in template
        and confirm_key in template
        and "; im WAN freigegeben, wenn aktiviert)" in template
        and "im WAN freigegeben)" not in template,
    )
    check(
        "new OpenConnect UI texts have English translations",
        i18n_catalog.TEXT_EN.get(hint)
        == "Disabled by default: only after enabling and saving does ocserv start, listen on the configured port and have the firewall open it in the WAN."
        and i18n_catalog.TEXT_EN.get(help_key)
        == "OpenConnect is disabled by default. When enabled, the service listens on TCP/UDP {0}. The firewall opens the port in the WAN and allows"
        and i18n_catalog.TEXT_EN.get(confirm_key)
        == "Apply OpenConnect settings? The service will be restarted or stopped."
        and i18n_catalog.TEXT_EN.get("; im WAN freigegeben, wenn aktiviert)")
        == "; allowed in the WAN when enabled)"
        and i18n_catalog.TEXT_EN.get(
            "AnyConnect-kompatibler SSL-VPN-Server (ocserv), standardmäßig deaktiviert, mit lokalen, LDAP/AD- und RADIUS-Benutzern, Gruppen-Policies und TOTP."
        )
        == "AnyConnect-compatible SSL VPN server (ocserv), disabled by default, with local, LDAP/AD and RADIUS users, group policies and TOTP.",
    )
    all_template_keys = set()
    for page in sorted((APP / "templates").glob("*.html")):
        all_template_keys.update(i18n.extract_template_keys(page.read_text(encoding="utf-8")))
    check(
        "all OpenConnect template texts are translated",
        all(key in i18n_catalog.TEXT_EN for key in all_template_keys)
        and i18n_catalog.TEXT_EN.get(
            "OpenConnect ist standardmäßig deaktiviert. Wenn aktiviert, lauscht der Dienst auf TCP/UDP §0§. Die Firewall öffnet den Port im WAN und erlaubt"
        )
        is not None
        and "Der Dienst lauscht auf TCP/UDP §0§. Die Firewall öffnet den Port im WAN und erlaubt"
        not in i18n_catalog.TEXT_EN,
    )

    # ------------------------------------------------------------ docs/wiki
    readme_de = (REPO / "README.md").read_text(encoding="utf-8")
    readme_en = (REPO / "README.en.md").read_text(encoding="utf-8")
    readme_de_flat = flat(readme_de)
    readme_en_flat = flat(readme_en)
    check(
        "READMEs document OpenConnect as disabled by default until enabled in the WebGUI",
        "WireGuard, IPsec, OpenVPN und OpenConnect sind standardmäßig deaktiviert" in readme_de_flat
        and "WireGuard, IPsec, OpenVPN and OpenConnect are disabled by default" in readme_en_flat
        and "OpenConnect bleibt deaktiviert (kein ocserv-Dienst, keine Firewall-Freigabe für den konfigurierten Port)" in readme_de_flat
        and "OpenConnect stays disabled (no ocserv service, no firewall allowance for the configured port)" in readme_en_flat
        and "OpenConnect-Server aktiv" in readme_de
        and "OpenConnect server active" in readme_en
        and "OpenConnect ist auf TCP/UDP 443 aktiv" not in readme_de
        and "OpenConnect is active on TCP/UDP 443" not in readme_en,
    )

    install_de = (REPO / "wiki" / "Installation-DE.md").read_text(encoding="utf-8")
    install_en = (REPO / "wiki" / "Installation-EN.md").read_text(encoding="utf-8")
    home = (REPO / "wiki" / "Home.md").read_text(encoding="utf-8")
    func_de = (REPO / "wiki" / "Funktionen-DE.md").read_text(encoding="utf-8")
    feat_en = (REPO / "wiki" / "Features-EN.md").read_text(encoding="utf-8")
    oc_de = (REPO / "wiki" / "OpenConnect-DE.md").read_text(encoding="utf-8")
    oc_en = (REPO / "wiki" / "OpenConnect-EN.md").read_text(encoding="utf-8")
    betr_de = (REPO / "wiki" / "Betrieb-DE.md").read_text(encoding="utf-8")
    ops_en = (REPO / "wiki" / "Operations-EN.md").read_text(encoding="utf-8")
    install_de_flat = flat(install_de)
    install_en_flat = flat(install_en)
    home_flat = flat(home)
    oc_de_flat = flat(oc_de)
    oc_en_flat = flat(oc_en)
    check(
        "wiki installation, home and feature pages describe OpenConnect as disabled by default",
        "WireGuard, IPsec, OpenVPN und OpenConnect sind nach" in install_de_flat
        and "WireGuard, IPsec, OpenVPN and OpenConnect are disabled after a fresh installation"
        in install_en_flat
        and "OpenConnect** bleibt deaktiviert (kein ocserv-Dienst, keine Firewall-Freigabe" in install_de_flat
        and "**OpenConnect** stays disabled (no ocserv service, no firewall allowance" in install_en_flat
        and "OpenConnect-Server aktiv" in install_de_flat
        and "OpenConnect server active" in install_en_flat
        and "**WireGuard, IPsec, OpenVPN und OpenConnect sind nach einer Neuinstallation deaktiviert**" in home_flat
        and "**WireGuard, IPsec, OpenVPN and OpenConnect are disabled after a fresh installation**" in home_flat
        and "OpenConnect" in func_de and "**standardmäßig deaktiviert**" in func_de.split("| OpenConnect |", 1)[1].split("\n", 1)[0]
        and "OpenConnect" in feat_en and "**disabled by default**" in feat_en.split("| OpenConnect |", 1)[1].split("\n", 1)[0]
        and "OpenConnect ist auf TCP/UDP 443 aktiv" not in install_de
        and "OpenConnect is active on TCP/UDP 443" not in install_en
        and "**OpenConnect** ist auf TCP/UDP 443" not in home
        and "**OpenConnect** is active on TCP/UDP 443" not in home,
    )
    check(
        "OpenConnect wiki pages explain activation before first use",
        "OpenConnect ist nach einer Neuinstallation **deaktiviert**" in oc_de_flat
        and "**OpenConnect-Server aktiv** anhaken und speichern" in oc_de_flat
        and "**OpenConnect → Lokale Benutzer**" in oc_de_flat
        and "OpenConnect is **disabled** after a fresh installation" in oc_en_flat
        and "**OpenConnect server active** and save" in oc_en_flat
        and "**OpenConnect → Local users**" in oc_en_flat
        and "kein ocserv-Dienst" in oc_de_flat
        and "no ocserv service runs" in oc_en_flat,
    )
    check(
        "operations wiki pages document the new default and activation check",
        "OpenConnect standardmäßig deaktiviert (0.8.59)" in betr_de
        and "OpenConnect disabled by default (0.8.59)" in ops_en
        and "OpenConnect → Server** aktiviert" in betr_de
        and "OpenConnect → Server** and is ocserv running" in ops_en
        and "| `strongswan`, `ocserv`, `wg-quick@wg0` |" in betr_de
        and "| `strongswan`, `ocserv`, `wg-quick@wg0` |" in ops_en,
    )

    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
    check(
        "changelog, READMEs, agenda, docs and wiki record Phase 91 / 0.8.59",
        "## 0.8.59" in changelog
        and "Phase 91" in changelog
        and "`0.8.59`" in readme_de
        and "`0.8.59`" in readme_en
        and "Phase 91" in agenda
        and "0.8.59" in agenda
        and "0.8.59" in home
        and all(
            "Phase 91" in (REPO / "docs" / name).read_text(encoding="utf-8")
            for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md")
        ),
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 91 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
