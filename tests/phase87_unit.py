"""Phase 87 unit tests: legacy IPsec pool removed from NAT and related paths."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import multiwan as mw  # noqa: E402
import rules  # noqa: E402
import suricata as sur  # noqa: E402
import wireguard as wg  # noqa: E402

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
    check("product version is 0.8.61", config.PRODUCT_VERSION == "0.8.61", config.PRODUCT_VERSION)
    check(
        "default config no longer seeds legacy ipsec_pool",
        "ipsec_pool" not in config.DEFAULT_CONFIG
        and config.DEFAULT_CONFIG.get("wg_net") == "10.10.0.0/24",
    )

    legacy_cfg = {
        "wan_if": "wan0",
        "lan_if": "lan0",
        "lan_net": "192.168.56.0/24",
        "wg_net": "10.10.0.0/24",
        "wg_port": 51820,
        "gui_port": 8443,
        "ipsec_pool": "10.20.0.0/24",
    }
    zone_state = {
        "adopted": True,
        "zones": {
            "wan": {"outbound": False, "management": False},
            "lan": {"outbound": True, "management": True},
        },
        "interfaces": [
            {"name": "wan0", "zone": "wan", "kind": "physical"},
            {"name": "lan0", "zone": "lan", "kind": "physical", "addresses": ["192.168.56.10/24"]},
        ],
    }

    zone_plain = rules.render_firewall(legacy_cfg, [], [], zone_state)
    check(
        "zone masquerade has no legacy IPsec pool exclusion",
        'oifname "wan0" masquerade' in zone_plain
        and "ip daddr !=" not in zone_plain
        and "10.20.0.0/24" not in zone_plain,
        zone_plain[:1600],
    )
    legacy_plain = rules.render_firewall(legacy_cfg, [], [], None)
    check(
        "legacy masquerade uses only LAN and WireGuard sources",
        'oifname "wan0" ip saddr { 192.168.56.0/24, 10.10.0.0/24 } masquerade' in legacy_plain
        and "ip daddr !=" not in legacy_plain
        and "10.20.0.0/24" not in legacy_plain,
        legacy_plain[:1600],
    )

    zone_policy_one = rules.render_firewall(
        legacy_cfg, [], [], zone_state, ipsec_policy_nets=["192.168.42.0/24"]
    )
    check(
        "zone masquerade exempts enabled policy remote net only",
        'oifname "wan0" ip daddr != 192.168.42.0/24 masquerade' in zone_policy_one
        and "10.20.0.0/24" not in zone_policy_one,
        zone_policy_one[:1600],
    )
    zone_policy_two = rules.render_firewall(
        legacy_cfg,
        [],
        [],
        zone_state,
        ipsec_policy_nets=["192.168.42.0/24", "192.168.78.0/24", "bad; rule", "0.0.0.0/0"],
    )
    check(
        "zone masquerade renders set of policy remote nets without legacy pool",
        'oifname "wan0" ip daddr != { 192.168.42.0/24, 192.168.78.0/24 } masquerade'
        in zone_policy_two
        and "10.20.0.0/24" not in zone_policy_two
        and "bad; rule" not in zone_policy_two
        and "0.0.0.0/0" not in zone_policy_two,
        zone_policy_two[:1600],
    )
    legacy_policy = rules.render_firewall(
        legacy_cfg, [], [], None, ipsec_policy_nets=["192.168.42.0/24"]
    )
    check(
        "legacy masquerade exempts policy remote net and not legacy pool",
        "oifname \"wan0\" ip saddr { 192.168.56.0/24, 10.10.0.0/24 } "
        "ip daddr != 192.168.42.0/24 masquerade" in legacy_policy
        and "10.20.0.0/24" not in legacy_policy,
        legacy_policy[:1600],
    )

    # ------------------------------------------- policy state extraction
    ipsec_state = {
        "connections": [
            {
                "enabled": True,
                "mode": "policy",
                "remote_ts": ["192.168.42.5/24", "192.168.42.0/24", "fd00:42::/64", "0.0.0.0/0"],
            },
            {"enabled": False, "mode": "policy", "remote_ts": ["192.168.99.0/24"]},
            {"enabled": True, "mode": "vti", "remote_ts": ["192.168.98.0/24"]},
            {"enabled": True, "remote_ts": ["192.168.43.0/24"]},
        ]
    }
    check(
        "policy NAT exemption helper only returns enabled policy IPv4 remote_ts",
        rules.ipsec_policy_nets_from_state(ipsec_state) == ["192.168.42.0/24"]
        and rules.ipsec_policy_nets_from_state(None) == []
        and rules.ipsec_policy_nets_from_state("bad") == [],
        str(rules.ipsec_policy_nets_from_state(ipsec_state)),
    )

    # ------------------------------------------------------------ multiwan
    mw_state = mw.default_state()
    mw_plain = mw.render_apply_script(mw_state, set(), [])
    check(
        "multiwan helper no longer has legacy pool parameter or default exclusion",
        "ipsec_pool" not in mw_plain
        and "10.20.0.0/24" not in mw_plain
        and "ipsec_pool" not in mw.render_apply_script.__code__.co_varnames,
        mw_plain[:800],
    )
    mw_state = mw.normalize_state(
        {
            "mode": "failover",
            "providers": [
                {
                    "id": "wan1-fiber",
                    "name": "Fiber",
                    "iface": "wan0",
                    "gateway": "203.0.113.1",
                    "enabled": True,
                }
            ],
        },
        ["wan0", "wan1", "lan0", "wg0"],
    )
    mw_policy = mw.render_apply_script(
        mw_state,
        {"wan1-fiber"},
        ["lan0"],
        extra_exempt_nets=["192.168.42.0/24", "192.168.78.0/24"],
    )
    check(
        "multiwan masquerade exempts configured policy nets only",
        "oifname wan0 ip daddr != { 192.168.42.0/24, 192.168.78.0/24 } masquerade"
        in mw_policy
        and "10.20.0.0/24" not in mw_policy,
        mw_policy[:1200],
    )
    mw_none = mw.render_apply_script(mw_state, {"wan1-fiber"}, ["lan0"])
    check(
        "multiwan without policy nets uses plain masquerade",
        "oifname wan0 masquerade" in mw_none and "ip daddr !=" not in mw_none,
        mw_none[:1200],
    )

    # ------------------------------------------------------------ Suricata
    home = sur.collect_home_networks(
        {"adopted": True, "interfaces": [
            {"name": "lan0", "zone": "lan", "kind": "physical", "addresses": ["192.168.56.1/24"]},
        ]},
        cfg={"lan_net": "192.168.56.0/24", "ipsec_pool": "10.20.0.0/24"},
    )
    check(
        "Suricata HOME_NET ignores legacy ipsec_pool config",
        home == ["192.168.56.0/24"] and "10.20.0.0/24" not in home,
        str(home),
    )

    # ----------------------------------------------------------- WireGuard
    wg_state = wg.normalize_state(
        {"interfaces": [{"name": "wg0", "port": 51820, "network": "10.20.0.0/24", "endpoint": "x.example"}]},
        {"lan_net": "192.168.56.0/24", "ipsec_pool": "10.20.0.0/24", "wg_net": "10.10.0.0/24",
         "wg_port": 51820, "wg_endpoint": "192.168.56.10"},
    )
    check(
        "WireGuard ignores legacy ipsec_pool overlap and reservation",
        wg_state["interfaces"][0]["network"] == "10.20.0.0/24",
    )

    # ------------------------------------------------------ source wiring
    app_files = list((APP / "templates").glob("*.html"))
    provision_files = [
        REPO / "provision" / "install.sh",
        REPO / "provision" / "console_wizard.sh",
        REPO / "provision" / "verify.sh",
    ]
    app_texts = {
        p.name: p.read_text(encoding="utf-8")
        for p in list(APP.glob("*.py")) + app_files
    }
    provision_texts = {p.name: p.read_text(encoding="utf-8") for p in provision_files}
    check(
        "no active webgui/provision code references legacy ipsec_pool or 10.20.0.0/24",
        all(
            "ipsec_pool" not in text and "10.20.0.0/24" not in text
            for text in list(app_texts.values()) + list(provision_texts.values())
        ),
    )
    main_py = (APP / "main.py").read_text(encoding="utf-8")
    firewall_html = (APP / "templates" / "firewall.html").read_text(encoding="utf-8")
    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    check(
        "firewall page computes and displays actual policy NAT exemptions",
        "nat_exempt_nets = fwrules.ipsec_policy_nets_from_state(ipsec_state_raw)" in main_py
        and "nat_exempt_nets=nat_exempt_nets" in main_py
        and "nat_exempt_nets" in firewall_html
        and "cfg.ipsec_pool" not in firewall_html
        and "return rules.ipsec_policy_nets_from_state(state)" in root_py
        and "render_apply_script(\n        state, healthy_ids, sources, extra_exempt_nets=extra_exempt_nets\n    )"
        in root_py,
    )
    check(
        "installer, console wizard and verify no longer seed or reserve ipsec_pool",
        "IPSEC_POOL" not in provision_texts["install.sh"]
        and "ipsec_pool" not in provision_texts["install.sh"]
        and "IPSEC_POOL" not in provision_texts["console_wizard.sh"]
        and "ipsec_pool" not in provision_texts["console_wizard.sh"]
        and "ipsec_pool" not in provision_texts["verify.sh"],
    )

    # --------------------------------------------------------------- docs
    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
    check(
        "changelog, READMEs, agenda, docs and wiki record Phase 87 / 0.8.61",
        "## 0.8.61" in changelog
        and "Phase 87" in changelog
        and "`0.8.61`" in (REPO / "README.md").read_text(encoding="utf-8")
        and "`0.8.61`" in (REPO / "README.en.md").read_text(encoding="utf-8")
        and "Phase 87" in agenda
        and "0.8.61" in agenda
        and all(
            "Phase 87" in (REPO / "docs" / name).read_text(encoding="utf-8")
            for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md")
        )
        and "Phase 87" in (REPO / "wiki" / "Betrieb-DE.md").read_text(encoding="utf-8")
        and "Phase 87" in (REPO / "wiki" / "Operations-EN.md").read_text(encoding="utf-8"),
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 87 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
