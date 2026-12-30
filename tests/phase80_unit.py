"""Phase 80 unit tests: dynamic Suricata HOME_NET from interfaces and VPNs."""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "webgui" / "app"
sys.path.insert(0, str(APP))

import config  # noqa: E402
import suricata as sur  # noqa: E402

FAILURES: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        FAILURES.append(name)


INTERFACES_STATE = {
    "adopted": True,
    "zones": {
        "wan": {"management": False, "outbound": False},
        "lan": {"management": True, "outbound": True},
        "dmz": {"management": False, "outbound": True},
        "mgmt": {"management": True, "outbound": False},
        "iot": {"management": False, "outbound": True},
    },
    "interfaces": [
        {
            "name": "wan0",
            "kind": "physical",
            "zone": "wan",
            "addresses": ["198.51.100.10/24", "2001:db8:1::10/64"],
        },
        {
            "name": "lan0",
            "kind": "physical",
            "zone": "lan",
            "addresses": ["192.168.56.10/24", "fd00:56::1/64"],
        },
        {
            "name": "dmz0",
            "kind": "physical",
            "zone": "dmz",
            "addresses": [],
        },
        {
            "name": "br0",
            "kind": "bridge",
            "zone": "dmz",
            "members": ["dmz0"],
            "addresses": ["192.168.88.1/24", "fd00:88::1/64"],
        },
        {
            "name": "lan0.20",
            "kind": "vlan",
            "zone": "iot",
            "addresses": ["192.168.20.1/24"],
        },
        {
            "name": "eth9",
            "kind": "physical",
            "zone": "lan",
            "addresses": ["10.99.0.1/24"],
        },
        {
            "name": "bond0",
            "kind": "bond",
            "zone": "lan",
            "slaves": ["eth9"],
            "addresses": ["10.0.0.1/24"],
        },
        {
            "name": "mgmt0",
            "kind": "physical",
            "zone": "mgmt",
            "addresses": ["10.50.1.1/24", "fe80::1/64"],
        },
        {
            "name": "wild0",
            "kind": "physical",
            "zone": "lan",
            "addresses": ["0.0.0.0/0", "::/0", "127.0.0.1/8"],
        },
    ],
}

BASE_EXPECTED = [
    "10.0.0.0/24",
    "10.50.1.0/24",
    "192.168.20.0/24",
    "192.168.56.0/24",
    "192.168.88.0/24",
    "fd00:56::/64",
    "fd00:88::/64",
]

# ---------------------------------------------------------------- interface derivation
base_nets = sur.collect_home_networks(
    INTERFACES_STATE, cfg={"lan_net": "10.250.0.0/24", "ipsec_pool": ""}
)
check(
    "HOME_NET uses all non-WAN L3 interface nets (IPv4 + IPv6), skips slaves/wildcards",
    base_nets == BASE_EXPECTED,
    str(base_nets),
)
check(
    "adopted interface state ignores stale config lan_net",
    "10.250.0.0/24" not in base_nets
    and "10.99.0.0/24" not in base_nets
    and not any("198.51.100" in item or "2001:db8" in item for item in base_nets),
    str(base_nets),
)
check(
    "unadopted state falls back to config lan_net",
    sur.collect_home_networks(None, cfg={"lan_net": "192.168.77.0/24"})
    == ["192.168.77.0/24"]
    and sur.collect_home_networks(
        {"adopted": False, "interfaces": INTERFACES_STATE["interfaces"]},
        cfg={"lan_net": "192.168.77.0/24"},
    )
    == ["192.168.77.0/24"],
)

wireguard = {
    "interfaces": [
        {"name": "wg0", "network": "10.10.0.0/24", "enabled": True},
        {"name": "wg1", "network": "10.11.0.0/24", "enabled": False},
    ]
}
openconnect = {
    "enabled": True,
    "network": "10.30.0.0/24",
    "ipv6_network": "fd30::/48",
}
groups = {
    "groups": [
        {"id": "default", "network": "10.30.0.0/28", "ipv6_network": "fd30:0:0:1::/64"},
        {"id": "guest", "network": "10.31.0.0/28", "ipv6_network": ""},
    ]
}
openvpn = {
    "user_vpn": {
        "enabled": True,
        "network": "10.40.0.0/24",
        "ipv6_network": "fd40::/64",
        "routes": ["10.200.0.0/24"],
    },
    "s2s": {
        "enabled": True,
        "network": "10.50.0.0/24",
        "ipv6_network": "fd50::/64",
        "local_networks": ["10.60.0.0/24", "0.0.0.0/0"],
    },
}
ipsec = {
    "connections": [
        {
            "enabled": True,
            "local_ts": ["10.70.0.0/24", "fd70::/64"],
            "remote_ts": ["10.80.0.0/24", "fd80::/64"],
        },
        {
            "enabled": False,
            "local_ts": ["10.71.0.0/24"],
            "remote_ts": ["10.81.0.0/24"],
        },
    ]
}
merged = sur.collect_home_networks(
    INTERFACES_STATE,
    cfg={"lan_net": "10.250.0.0/24", "ipsec_pool": "10.20.0.0/24"},
    wireguard_state=wireguard,
    openconnect_state=openconnect,
    openconnect_groups=groups,
    openvpn_state=openvpn,
    ipsec_state=ipsec,
)
# Canonical order: IPv4 by network address, then IPv6 by network address.
expected_merged = [
    "10.0.0.0/24",
    "10.10.0.0/24",
    "10.20.0.0/24",
    "10.30.0.0/24",
    "10.31.0.0/28",
    "10.40.0.0/24",
    "10.50.0.0/24",
    "10.50.1.0/24",
    "10.60.0.0/24",
    "10.70.0.0/24",
    "192.168.20.0/24",
    "192.168.56.0/24",
    "192.168.88.0/24",
    "fd00:56::/64",
    "fd00:88::/64",
    "fd30::/48",
    "fd40::/64",
    "fd50::/64",
    "fd70::/64",
]
check(
    "VPN pools/local_ts are added; disabled, remote_ts and wildcard nets excluded",
    merged == expected_merged,
    str(merged),
)
check(
    "OpenConnect group subnets contained in the global pool are collapsed",
    "10.30.0.0/28" not in merged
    and "fd30:0:0:1::/64" not in merged
    and "10.31.0.0/28" in merged,
    str(merged),
)
check(
    "remote IPsec/OpenVPN partner networks are never HOME_NET",
    all(
        net not in merged
        for net in (
            "10.80.0.0/24",
            "fd80::/64",
            "10.81.0.0/24",
            "10.71.0.0/24",
            "10.200.0.0/24",
            "10.11.0.0/24",
        )
    ),
    str(merged),
)

disabled_vpn = sur.collect_home_networks(
    INTERFACES_STATE,
    cfg={"ipsec_pool": ""},
    wireguard_state={
        "interfaces": [{"name": "wg0", "network": "10.10.0.0/24", "enabled": False}]
    },
    openconnect_state={
        "enabled": False,
        "network": "10.30.0.0/24",
        "ipv6_network": "fd30::/48",
    },
    openconnect_groups=groups,
    openvpn_state={
        "user_vpn": {
            "enabled": False,
            "network": "10.40.0.0/24",
            "ipv6_network": "fd40::/64",
        },
        "s2s": {
            "enabled": False,
            "network": "10.50.0.0/24",
            "ipv6_network": "fd50::/64",
            "local_networks": ["10.60.0.0/24"],
        },
    },
    ipsec_state={"connections": []},
)
check(
    "disabled VPN services do not contribute HOME_NET entries",
    disabled_vpn == BASE_EXPECTED,
    str(disabled_vpn),
)

check(
    "normalize_home_networks canonicalises addresses, dedupes and strips special nets",
    sur.normalize_home_networks(
        [
            "192.168.56.10/24",
            "192.168.56.0/24",
            "192.168.56.0/25",
            "10.0.0.0/8",
            "10.1.0.0/16",
            "0.0.0.0/0",
            "::/0",
            "fe80::1/64",
            "127.0.0.1/8",
            "fd00::1/64",
            "bogus",
        ]
    )
    == ["10.0.0.0/8", "192.168.56.0/24", "fd00::/64"],
)

# ------------------------------------------------------------------ YAML update
yaml_sample = (
    "%YAML 1.1\n"
    "---\n"
    "vars:\n"
    "  address-groups:\n"
    '    HOME_NET: "[192.168.56.0/24,10.10.0.0/24,10.30.0.0/24]"\n'
    '    #HOME_NET: "[10.0.0.0/8]"\n'
    '    EXTERNAL_NET: "!$HOME_NET"\n'
    "rule-files:\n"
    "  - suricata.rules\n"
)
updated = sur.update_home_net(
    yaml_sample, ["fd00:60::/64", "192.168.60.10/24", "192.168.60.0/24"]
)
check(
    "update_home_net rewrites active HOME_NET and keeps comments/other lines",
    '    HOME_NET: "[192.168.60.0/24,fd00:60::/64]"\n' in updated
    and '    #HOME_NET: "[10.0.0.0/8]"\n' in updated
    and '    EXTERNAL_NET: "!$HOME_NET"\n' in updated
    and updated.endswith("\n"),
    updated,
)
check("update_home_net is idempotent", sur.update_home_net(updated, ["192.168.60.0/24", "fd00:60::/64"]) == updated)
check(
    "parse_home_net returns canonical list",
    sur.parse_home_net(updated) == ["192.168.60.0/24", "fd00:60::/64"],
    str(sur.parse_home_net(updated)),
)
check(
    "update_home_net leaves YAML untouched for empty network list",
    sur.update_home_net(yaml_sample, []) == yaml_sample
    and sur.update_home_net(yaml_sample, ["0.0.0.0/0", "::/0"]) == yaml_sample,
)
check(
    "parse_home_net handles single unquoted values and missing lines",
    sur.parse_home_net('vars:\n  address-groups:\n    HOME_NET: 192.168.9.0/24\n')
    == ["192.168.9.0/24"]
    and sur.parse_home_net('vars:\n  address-groups:\n    HOME_NET: "any"\n') == []
    and sur.parse_home_net("outputs: []\n") == [],
)

yaml_no_line = (
    "%YAML 1.1\n"
    "vars:\n"
    "  address-groups:\n"
    '    #HOME_NET: "[10.0.0.0/8]"\n'
    '    EXTERNAL_NET: "!$HOME_NET"\n'
)
inserted_line = sur.update_home_net(yaml_no_line, ["192.168.42.0/24"])
check(
    "update_home_net inserts active HOME_NET into address-groups when missing",
    '    HOME_NET: "[192.168.42.0/24]"\n    #HOME_NET: "[10.0.0.0/8]"\n' in inserted_line
    and sur.parse_home_net(inserted_line) == ["192.168.42.0/24"],
    inserted_line,
)
inserted_groups = sur.update_home_net(
    'vars:\n  other: value\noutputs: []\n', ["192.168.43.0/24"]
)
check(
    "update_home_net inserts address-groups under existing vars when missing",
    "vars:\n  address-groups:\n    HOME_NET: \"[192.168.43.0/24]\"\n  other: value\n"
    in inserted_groups
    and sur.parse_home_net(inserted_groups) == ["192.168.43.0/24"],
    inserted_groups,
)
appended = sur.update_home_net("%YAML 1.1\noutputs: []\n", ["192.168.44.0/24"])
check(
    "update_home_net appends vars/address-groups when no vars block exists",
    "vars:\n  address-groups:\n    HOME_NET: \"[192.168.44.0/24]\"" in appended
    and sur.parse_home_net(appended) == ["192.168.44.0/24"],
    appended,
)
combined = sur.ensure_custom_rule_file(updated)
combined = sur.update_home_net(combined, ["192.168.60.0/24", "fd00:60::/64"])
check(
    "HOME_NET update combines idempotently with custom rule file registration",
    combined == sur.ensure_custom_rule_file(updated)
    and "/etc/suricata/rules/scutarius-custom.rules" in combined
    and sur.parse_home_net(combined) == ["192.168.60.0/24", "fd00:60::/64"],
)

# -------------------------------------------------------------------- wiring
root_py = (APP / "roothelper.py").read_text(encoding="utf-8")
main_py = (APP / "main.py").read_text(encoding="utf-8")
install_sh = (REPO / "provision" / "install.sh").read_text(encoding="utf-8")
verify_sh = (REPO / "provision" / "verify.sh").read_text(encoding="utf-8")

check(
    "suricata_apply derives HOME_NET and validates candidate YAML",
    "home_networks = _suricata_home_networks(config(), network_state)" in root_py
    and "yaml_new = surmod.update_home_net(yaml_old, home_networks)" in root_py
    and '"home_net": home_networks' in root_py
    and "def _validate_suricata_yaml_text(" in root_py
    and 'cmd = [surmod.SURICATA_BIN, "-T", "-c", str(candidate)]' in root_py
    and "rules_path=SURICATA_CANDIDATE_RULES" in root_py,
)
check(
    "interface apply updates HOME_NET after state write; rollback re-syncs it",
    "home_result = _sync_suricata_home_net(network_state=state)" in root_py
    and "if not initial:" in root_py
    and "home = _sync_suricata_home_net(network_state=state)" in root_py
    and 'raise HelperError(\n                    "Suricata HOME_NET: "' in root_py,
)
check(
    "all VPN apply paths and the dedicated sync helper are wired",
    root_py.count("_sync_suricata_home_net(") >= 7
    and "def _sync_suricata_home_net(" in root_py
    and "def _suricata_home_networks(" in root_py
    and "wireguard_state=_load_wireguard_state(cfg)" in root_py
    and "openconnect_groups=_load_groups_state(oc_state)" in root_py,
)
check(
    "installer derives HOME_NET dynamically and verify.sh checks synchronisation",
    "192.168.56.0/24,10.10.0.0/24,10.20.0.0/24,10.30.0.0/24" not in install_sh
    and "suricata.collect_home_networks(" in install_sh
    and "suricata.update_home_net(text, home_networks)" in install_sh
    and "suricata.parse_home_net(text)" in verify_sh
    and "Suricata HOME_NET synchron" in verify_sh,
)

check(
    "product version is 0.8.46",
    config.PRODUCT_VERSION == "0.8.46",
    config.PRODUCT_VERSION,
)

print()
if FAILURES:
    print(f"FAILURES ({len(FAILURES)}): " + "; ".join(FAILURES))
    raise SystemExit(1)
print("All Phase 80 unit tests passed.")
