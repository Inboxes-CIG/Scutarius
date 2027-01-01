"""Phase 81 unit tests: Suricata local traffic inspection and IDS all interfaces."""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import i18n  # noqa: E402
import i18n_catalog  # noqa: E402
import rules  # noqa: E402
import suricata as sur  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


# --------------------------------------------------------- IPS local traffic
cfg = {
    "wan_if": "wan0",
    "lan_if": "lan0",
    "lan_net": "192.168.56.0/24",
    "wg_net": "10.10.0.0/24",
    "ipsec_pool": "10.20.0.0/24",
    "wg_port": 51820,
    "gui_port": 8443,
}
fw_ips = rules.render_firewall(cfg, [], [], None, suricata_ips=True)
fw_ids = rules.render_firewall(cfg, [], [], None, suricata_ips=False)
check(
    "IPS mode queues forwarded traffic via chain ips",
    "chain ips {" in fw_ips
    and "type filter hook forward priority -10; policy accept;" in fw_ips
    and "queue flags bypass to 0" in fw_ips,
)
check(
    "IPS mode queues local input/output traffic except loopback",
    "chain ips_input {" in fw_ips
    and "type filter hook input priority -10; policy accept;" in fw_ips
    and "iifname != \"lo\" queue flags bypass to 0" in fw_ips
    and "chain ips_output {" in fw_ips
    and "type filter hook output priority -10; policy accept;" in fw_ips
    and "oifname != \"lo\" queue flags bypass to 0" in fw_ips,
)
check(
    "IPS chains use priority -10 before filter-policy chains and keep bypass/fail-open",
    fw_ips.count("queue flags bypass to 0") == 3
    and "type filter hook forward priority -10; policy accept;" in fw_ips
    and "type filter hook input priority -10; policy accept;" in fw_ips
    and "type filter hook output priority -10; policy accept;" in fw_ips
    and "type filter hook input priority filter; policy drop;" in fw_ips
    and "type filter hook output priority filter; policy accept;" in fw_ips,
)
check(
    "IDS mode renders no NFQUEUE chains or queue rules",
    all(
        token not in fw_ids
        for token in (
            "chain ips {",
            "chain ips_input {",
            "chain ips_output {",
            "queue flags bypass to 0",
        )
    ),
)
zone_state = {
    "adopted": True,
    "zones": {
        "wan": {"management": False, "outbound": False},
        "lan": {"management": True, "outbound": True},
    },
    "interfaces": [
        {"name": "wan0", "kind": "physical", "zone": "wan"},
        {"name": "lan0", "kind": "physical", "zone": "lan"},
    ],
}
fw_zone = rules.render_firewall(cfg, [], [], zone_state, suricata_ips=True)
check(
    "Zone firewall IPS includes forward/input/output queues",
    fw_zone.count("queue flags bypass to 0") == 3
    and "chain ips_input {" in fw_zone
    and "chain ips_output {" in fw_zone,
)

# ------------------------------------------------------- IDS all interfaces
IFACES = ["wan0", "lan0", "lan0.20"]
check(
    "State accepts ids_interface=all (lowercased) in IDS and IPS mode",
    sur.normalize_state({"mode": "ids", "ids_interface": "ALL"}, IFACES)["ids_interface"]
    == "all"
    and sur.normalize_state({"mode": "ids", "ids_interface": "all"}, [])[
        "ids_interface"
    ]
    == "all"
    and sur.normalize_state({"mode": "ips", "ids_interface": "all"}, ["wan0"])[
        "ids_interface"
    ]
    == "all",
)
default = sur.default_state()
check(
    "Default state still selects wan0 for compatibility",
    default["ids_interface"] == "wan0",
    str(default),
)
ov_all = sur.render_systemd_override("ids", "all")
unit_all = sur.render_systemd_unit("ids", "all")
check(
    "IDS all renders --af-packet without device (uses yaml interface list)",
    "ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml --af-packet\n"
    in ov_all
    and "ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml --af-packet\n"
    in unit_all
    and "--af-packet=all" not in ov_all
    and "--af-packet=all" not in unit_all,
)
check(
    "Specific IDS interface rendering remains unchanged",
    "ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml --af-packet=lan0.20"
    in sur.render_systemd_override("ids", "lan0.20")
    and "ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml --af-packet=lan0.20"
    in sur.render_systemd_unit("ids", "lan0.20"),
)
try:
    sur.render_systemd_override("ids", "lo")
except sur.SuricataError:
    lo_rejected = True
except Exception:  # noqa: BLE001
    lo_rejected = False
else:
    lo_rejected = False
check("Loopback is rejected as explicit IDS interface", lo_rejected)

yaml_sample = (
    "%YAML 1.1\n"
    "vars:\n"
    "  address-groups:\n"
    '    HOME_NET: "[192.168.56.0/24]"\n'
    "af-packet:\n"
    "  - interface: eth0\n"
    "    cluster-id: 99\n"
    "    cluster-type: cluster_flow\n"
    "    defrag: yes\n"
    "  - interface: default\n"
    "# Linux high speed af-xdp capture support\n"
    "af-xdp:\n"
    "  - interface: default\n"
    "outputs: []\n"
)
updated = sur.update_af_packet(yaml_sample, ["wan0", "lan0", "br0", "lan0.20"])
check(
    "update_af_packet replaces eth0/default with sorted live interfaces",
    "  - interface: br0\n" in updated
    and "  - interface: lan0\n" in updated
    and "  - interface: lan0.20\n" in updated
    and "  - interface: wan0\n" in updated
    and "interface: eth0" not in updated
    and "interface: default\n    cluster" not in updated
    and updated.endswith("outputs: []\n"),
    updated,
)
check(
    "AF_PACKET parse returns sorted interfaces",
    sur.parse_af_packet_interfaces(updated) == ["br0", "lan0", "lan0.20", "wan0"],
    str(sur.parse_af_packet_interfaces(updated)),
)
check(
    "update_af_packet is idempotent and preserves unrelated YAML sections",
    sur.update_af_packet(updated, ["wan0", "lan0", "br0", "lan0.20"]) == updated
    and 'HOME_NET: "[192.168.56.0/24]"' in updated
    and "af-xdp:\n  - interface: default" in updated,
)
cluster_lines = [line.strip() for line in updated.splitlines() if "cluster-id:" in line]
check(
    "Each AF_PACKET interface gets a unique cluster-id",
    len(cluster_lines) == 4 and len(set(cluster_lines)) == 4,
    str(cluster_lines),
)
yaml_no_block = "%YAML 1.1\nvars:\n  address-groups:\n    HOME_NET: any\noutputs: []\n"
inserted = sur.update_af_packet(yaml_no_block, ["wan0", "lan0"])
check(
    "update_af_packet inserts af-packet block before outputs when missing",
    "af-packet:\n" in inserted
    and "  - interface: lan0\n" in inserted
    and "  - interface: wan0\n" in inserted
    and inserted.index("af-packet:") < inserted.index("outputs: []")
    and sur.parse_af_packet_interfaces(inserted) == ["lan0", "wan0"],
    inserted,
)
check(
    "update_af_packet leaves YAML unchanged for empty/invalid interface lists",
    sur.update_af_packet(yaml_sample, []) == yaml_sample
    and sur.update_af_packet(yaml_sample, ["lo", "all", "bad iface"]) == yaml_sample,
)
check(
    "normalize_capture_interfaces filters loopback/all/invalid and sorts",
    sur.normalize_capture_interfaces(
        ["lo", "all", "wan0", "LAN0", "lan0", "bad iface", "wg0"]
    )
    == ["lan0", "wan0", "wg0"],
)
_capture_names = None
try:
    _capture_names = sur.socket.if_nameindex
    sur.socket.if_nameindex = lambda: [(1, "lo"), (2, "wan0"), (3, "br0"), (4, "dmz0")]
    live = sur.live_capture_interfaces()
finally:
    if _capture_names is not None:
        sur.socket.if_nameindex = _capture_names
check(
    "live_capture_interfaces excludes loopback and returns sorted names",
    "lo" not in live
    and live == sorted(live)
    and {"br0", "wan0"}.issubset(set(live))
    and set(live).issubset({"br0", "dmz0", "wan0"}),
    str(live),
)

# --------------------------------------------------------------- GUI/wiring
ids_html = (APP / "templates" / "ids.html").read_text(encoding="utf-8")
main_py = (APP / "main.py").read_text(encoding="utf-8")
root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
verify_sh = (REPO / "provision" / "verify.sh").read_text(encoding="utf-8")

missing_i18n = [
    (tp.name, key)
    for tp in (APP / "templates").glob("*.html")
    for key in i18n.extract_template_keys(tp.read_text(encoding="utf-8"))
    if key and key not in i18n_catalog.TEXT_EN
]
check(
    "IDS template exposes all-interfaces option and updated local-traffic help",
    'value="all"' in ids_html
    and "Alle Interfaces (außer Loopback)" in ids_html
    and "ips_input" in ids_html
    and "ips_output" in ids_html
    and "lokaler Input-/Output-Traffic" in ids_html,
)
check(
    "New IDS strings are translated to English",
    not missing_i18n
    and i18n_catalog.TEXT_EN.get("Alle Interfaces (außer Loopback)")
    == "All interfaces (except loopback)"
    and i18n.translate_runtime(
        "Suricata auf IDS (AF_PACKET, alle Interfaces, alert-only) umgestellt", "en"
    )
    == "Switched Suricata to IDS (AF_PACKET, all interfaces, alert-only)",
    str(missing_i18n[:5]),
)
check(
    "Main returns all-interfaces message for IDS all",
    'elif normalized["ids_interface"] == surmod.ALL_INTERFACES:' in main_py
    and "Suricata auf IDS (AF_PACKET, alle Interfaces, alert-only) umgestellt"
    in main_py,
)
check(
    "Root helper syncs HOME_NET and AF_PACKET list in apply/sync paths",
    root_py.count("surmod.update_af_packet(") >= 2
    and "capture_interfaces = surmod.live_capture_interfaces()" in root_py
    and '"capture_interfaces": capture_interfaces' in root_py,
)
check(
    "Installer and verify cover AF_PACKET list sync and IPS local chains",
    "suricata.update_af_packet(" in install_sh
    and "monitoring.syslog_bpf_filter(monitoring_state)" in install_sh
    and "suricata.parse_af_packet_interfaces(text)" in verify_sh
    and "Suricata AF_PACKET-Interfaces synchron" in verify_sh
    and "chain ips_input {" in verify_sh
    and "chain ips_output {" in verify_sh
    and "AF_PACKET auf allen Interfaces" in verify_sh,
)

check(
    "product version is 0.8.62",
    config.PRODUCT_VERSION == "0.8.62",
    config.PRODUCT_VERSION,
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 81 unit tests passed.")
