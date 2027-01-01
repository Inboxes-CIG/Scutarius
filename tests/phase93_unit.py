"""Phase 93 unit tests: remove LAN/VPN WebGUI claims and exclude rsyslog traffic."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import i18n  # noqa: E402
import i18n_catalog  # noqa: E402
import monitoring as mon  # noqa: E402
import rules  # noqa: E402
import suricata as sur  # noqa: E402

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
    check("product version is 0.8.63", config.PRODUCT_VERSION == "0.8.63", config.PRODUCT_VERSION)

    base = (APP / "templates" / "base.html").read_text(encoding="utf-8")
    login = (APP / "templates" / "login.html").read_text(encoding="utf-8")
    dashboard = (APP / "templates" / "dashboard.html").read_text(encoding="utf-8")
    check(
        "footer and login no longer claim WebGUI reachability via LAN/VPN",
        "WebGUI nur im LAN/VPN erreichbar" not in base
        and "LAN/VPN" not in base
        and "{{ product_name }} by {{ product_vendor }} · {{ product_version }} · {{ cfg.site_name }} · {{ cfg.lan_ip }}"
        in base
        and "Nur LAN/VPN" not in login
        and "Fehlversuche werden protokolliert." in login,
    )
    check(
        "dashboard management access shows LAN/Management instead of LAN/VPN for WebGUI",
        "nur LAN/Management" in dashboard
        and "nur LAN/VPN" not in dashboard
        and '<span class="muted">SSH</span><span>LAN/VPN</span>' in dashboard,
    )
    check(
        "English translations cover the corrected footer, login note and dashboard value",
        i18n_catalog.TEXT_EN.get("§0§ by §1§ · §2§ · §3§ · §4§")
        == "{0} by {1} · {2} · {3} · {4}"
        and i18n_catalog.TEXT_EN.get("Fehlversuche werden protokolliert.")
        == "Failed attempts are logged."
        and i18n_catalog.TEXT_EN.get("§0§§1§ Quelle(n)§2§nur LAN/Management§3§")
        == "{0}{1} source(s){2}LAN/Management only{3}",
    )
    stale = (
        "WebGUI nur im LAN/VPN erreichbar",
        "Nur LAN/VPN · Fehlversuche werden protokolliert.",
        "WebGUI nur im LAN/VPN erreichbar · §0§",
        "§0§ by §1§ · §2§ · §3§ · §4§ · WebGUI nur im LAN/VPN erreichbar",
        "Zugriff nur aus dem LAN oder über VPN. Fehlversuche werden protokolliert.",
        "Zentrale Verwaltung für Interfaces, Firewall, VPN, Routing und Sicherheitsdienste – ausschließlich aus dem LAN oder über VPN.",
        "§0§§1§ Quelle(n)§2§nur LAN/VPN§3§",
    )
    all_template_text = "\n".join(
        p.read_text(encoding="utf-8") for p in sorted((APP / "templates").glob("*.html"))
    )
    check(
        "stale LAN/VPN WebGUI claims are removed from templates and i18n catalog",
        all(item not in all_template_text for item in stale)
        and all(item not in i18n_catalog.TEXT_EN for item in stale),
    )
    all_template_keys = set()
    for page in sorted((APP / "templates").glob("*.html")):
        all_template_keys.update(i18n.extract_template_keys(page.read_text(encoding="utf-8")))
    check(
        "all template texts still have English translations",
        all(key in i18n_catalog.TEXT_EN for key in all_template_keys),
    )

    # ------------------------------------------------ rsyslog log-loop exclusion
    cfg = {
        "wan_if": "wan0",
        "lan_if": "lan0",
        "lan_net": "192.168.56.0/24",
        "gui_port": 8443,
        "ipsec_configured": False,
    }
    fw_ips = rules.render_firewall(cfg, [], [], suricata_ips=True)
    fw_ids = rules.render_firewall(cfg, [], [], suricata_ips=False)
    ips_out = fw_ips.split("chain ips_output {", 1)[1].split("}", 1)[0]
    out_chain = fw_ips.split("chain output {", 1)[1].split("}", 1)[0]
    ids_out = fw_ids.split("chain output {", 1)[1].split("}", 1)[0]
    check(
        "firewall excludes local rsyslog traffic from output filtering/logging and NFQUEUE",
        fw_ips.count('meta skuid "syslog" return') == 2
        and 'meta skuid "syslog" return' in ips_out
        and 'meta skuid "syslog" return' in out_chain,
        out_chain[:600],
    )
    user_out = rules.normalize_filter_rule(
        {
            "id": "u-out",
            "chain": "output",
            "action": "accept",
            "proto": "tcp",
            "dport": "514",
            "log": True,
            "desc": "out test",
        },
        [],
    )
    fw_user_out = rules.render_firewall(cfg, [], [], filter_rules=[user_out])
    out_chain_user = fw_user_out.split("chain output {", 1)[1].split("}", 1)[0]
    check(
        "firewall output chain bypasses rsyslog before user/blocklist rules",
        out_chain_user.index('meta skuid "syslog" return')
        < out_chain_user.index('log prefix "scutarius:RULE:'),
        out_chain_user[:600],
    )
    check(
        "IDS mode keeps rsyslog output bypass without NFQUEUE chains",
        fw_ids.count('meta skuid "syslog" return') == 1
        and 'meta skuid "syslog" return' in ids_out
        and "chain ips_output {" not in fw_ids,
    )

    syslog_state = mon.default_state()
    syslog_state["syslog"] = {
        "targets": [
            {
                "id": "target0001",
                "name": "A",
                "enabled": True,
                "host": "192.0.2.1",
                "port": 514,
                "proto": "udp",
                "sources": ["all"],
            },
            {
                "id": "target0002",
                "name": "B",
                "enabled": True,
                "host": "192.0.2.2",
                "port": 5514,
                "proto": "tcp",
                "sources": ["ids"],
            },
            {
                "id": "target0003",
                "name": "C",
                "enabled": False,
                "host": "192.0.2.3",
                "port": 6514,
                "proto": "tcp",
                "sources": ["all"],
            },
        ]
    }
    syslog_state = mon.normalize_state(syslog_state)
    check(
        "monitoring derives syslog destination ports and Suricata BPF filter",
        mon.syslog_target_ports(syslog_state) == [514, 5514]
        and mon.syslog_bpf_filter(syslog_state) == "not (dst port 514 or dst port 5514)"
        and mon.syslog_bpf_filter(mon.default_state()) == "",
    )
    yaml_sample = (
        "%YAML 1.1\n"
        "af-packet:\n"
        "  - interface: eth0\n"
        "    cluster-id: 99\n"
        "    cluster-type: cluster_flow\n"
        "    defrag: yes\n"
        "outputs: []\n"
    )
    yaml_filtered = sur.update_af_packet(
        yaml_sample, ["wan0", "lan0"], mon.syslog_bpf_filter(syslog_state)
    )
    check(
        "Suricata AF_PACKET config carries the syslog BPF filter and remains idempotent",
        yaml_filtered.count('bpf-filter: "not (dst port 514 or dst port 5514)"') == 2
        and sur.parse_af_packet_bpf_filter(yaml_filtered)
        == "not (dst port 514 or dst port 5514)"
        and sur.parse_af_packet_interfaces(yaml_filtered) == ["lan0", "wan0"]
        and sur.update_af_packet(
            yaml_filtered, ["wan0", "lan0"], mon.syslog_bpf_filter(syslog_state)
        )
        == yaml_filtered
        and sur.parse_af_packet_bpf_filter(
            sur.update_af_packet(yaml_filtered, ["wan0", "lan0"], "")
        )
        == "",
    )
    root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
    install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
    verify_sh = (REPO / "provision" / "verify.sh").read_text(encoding="utf-8")
    system_html = (APP / "templates" / "system.html").read_text(encoding="utf-8")
    check(
        "root helper, installer and verify sync the syslog capture filter",
        "def _suricata_syslog_bpf_filter() -> str:" in root_py
        and "monmod.syslog_bpf_filter(state)" in root_py
        and "suricata_changed" in root_py
        and "monitoring.syslog_bpf_filter(monitoring_state)" in install_sh
        and "Suricata Syslog-BPF-Filter synchron zu monitoring.json" in verify_sh
        and "parse_af_packet_bpf_filter(text)" in verify_sh,
    )
    syslog_help = (
        "Ausgehender rsyslog-Traffic wird von Firewall-Logging und Suricata ausgenommen, "
        "damit keine Log-Schleife entsteht (Output-Bypass per UID syslog, IDS-BPF-Filter auf die Zielports)."
    )
    check(
        "monitoring UI documents rsyslog log-loop exclusion",
        syslog_help in system_html
        and i18n_catalog.TEXT_EN.get(syslog_help)
        == "Outgoing rsyslog traffic is excluded from firewall logging and Suricata to avoid a log loop (output bypass for UID syslog, IDS BPF filter on target ports).",
    )

    readme_de = (REPO / "README.md").read_text(encoding="utf-8")
    readme_en = (REPO / "README.en.md").read_text(encoding="utf-8")
    check(
        "READMEs keep the correct WebGUI scope (LAN/management only, not VPN)",
        "nur im LAN bzw. Management-Netz erreichbar, nie direkt am WAN" in readme_de
        and "reachable only from the LAN/management network, never directly from the WAN" in readme_en
        and "WebGUI nur im LAN/VPN" not in readme_de
        and "WebGUI nur im LAN/VPN" not in readme_en,
    )

    changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
    agenda = (REPO / "AGENDA.md").read_text(encoding="utf-8")
    check(
        "changelog, READMEs, agenda, docs and wiki record Phase 93 / 0.8.63",
        "## 0.8.63" in changelog
        and "Phase 93" in changelog
        and "`0.8.63`" in readme_de
        and "`0.8.63`" in readme_en
        and "Phase 93" in agenda
        and "0.8.63" in agenda
        and "0.8.63" in (REPO / "wiki" / "Home.md").read_text(encoding="utf-8")
        and all(
            "Phase 93" in (REPO / "docs" / name).read_text(encoding="utf-8")
            for name in ("ARCHITECTURE.md", "CAPABILITIES.md", "OPERATIONS.md")
        ),
    )

    print()
    if FAILURES:
        print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All Phase 93 unit tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
